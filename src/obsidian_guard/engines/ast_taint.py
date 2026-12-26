"""Pure-stdlib Python AST static taint scanner for local MCP server source files.

NEVER imports or executes untrusted target code — operates strictly on parsed AST nodes.
Tracks tainted MCP tool arguments through intraprocedural dataflow and bounded
interprocedural function summaries (max_iters=4, cycle guard) into CMD, CODE, PATH,
URL, SQL, and UNRESTRICTED sinks while distinguishing strong vs weak/bypassable sanitizers.
"""

from __future__ import annotations

import ast
import codecs
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from obsidian_guard.models.verdicts import EngineResult, Finding, Severity, Verdict, sha256_preview

# Sink classification mapping canonical dotted names -> sink kind
_CMD_SINKS: frozenset[str] = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "os.system",
        "os.popen",
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execlpe",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
        "os.spawnl",
        "os.spawnle",
        "os.spawnv",
        "os.spawnve",
        "asyncio.create_subprocess_shell",
        "asyncio.subprocess.create_subprocess_shell",
    }
)
_CMD_LIST_SAFE_SINKS: frozenset[str] = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
        "asyncio.create_subprocess_exec",
        "asyncio.subprocess.create_subprocess_exec",
    }
)
_CODE_SINKS: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "importlib.import_module",
        "pickle.load",
        "pickle.loads",
        "marshal.loads",
        "yaml.load",
        "yaml.unsafe_load",
    }
)
_PATH_SINKS: frozenset[str] = frozenset(
    {
        "open",
        "io.open",
        "shutil.rmtree",
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
        "shutil.move",
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.chmod",
        "os.chown",
        "os.makedirs",
        "os.rename",
        "os.replace",
    }
)
_PATH_METHOD_SINKS: frozenset[str] = frozenset(
    {
        "read_text",
        "write_text",
        "read_bytes",
        "write_bytes",
        "open",
        "unlink",
        "rmdir",
    }
)
_URL_SINKS: frozenset[str] = frozenset(
    {
        "urllib.request.urlopen",
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.patch",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.delete",
        "httpx.request",
        "socket.create_connection",
        "aiohttp.ClientSession.get",
        "aiohttp.ClientSession.post",
    }
)
_SQL_METHOD_SINKS: frozenset[str] = frozenset({"execute", "executemany"})

_DYNAMIC_DISPATCH_FUNCS: frozenset[str] = frozenset({"getattr", "globals", "locals"})
_ENTRY_DECORATOR_ATTRS: frozenset[str] = frozenset({"tool", "call_tool", "resource", "prompt"})
_IGNORED_PARAMS: frozenset[str] = frozenset({"self", "cls", "ctx", "context"})


@dataclass(slots=True, frozen=True)
class TraceStep:
    """Single source/propagation/sink trace coordinate."""

    file: str
    line: int
    col: int
    label: str

    def format(self) -> str:
        return f"{self.file}:{self.line}:{self.col} ({self.label})"


@dataclass(slots=True, frozen=True)
class TaintState:
    """Tracks origin parameter, allowed/sanitized kinds, and propagation trace."""

    origin: str
    kinds: frozenset[str]
    trace: tuple[TraceStep, ...]
    constrained: bool = False
    weak_note: str | None = None

    def can_hit(self, sink_kind: str) -> bool:
        return "UNRESTRICTED" in self.kinds or sink_kind in self.kinds

    def without_kind(self, safe_kind: str) -> TaintState | None:
        if "UNRESTRICTED" in self.kinds:
            remaining = frozenset({"CMD", "CODE", "PATH", "URL", "SQL"} - {safe_kind})
        else:
            remaining = self.kinds - {safe_kind}
        if not remaining:
            return None
        return TaintState(
            origin=self.origin,
            kinds=remaining,
            trace=self.trace,
            constrained=self.constrained,
            weak_note=self.weak_note,
        )

    def with_step(self, step: TraceStep, *, weak_note: str | None = None) -> TaintState:
        note = weak_note or self.weak_note
        return TaintState(
            origin=self.origin,
            kinds=self.kinds,
            trace=self.trace + (step,),
            constrained=self.constrained,
            weak_note=note,
        )


@dataclass(slots=True)
class FunctionSummary:
    """Interprocedural taint summary for a locally defined function."""

    name: str
    params: tuple[str, ...]
    param_to_return: dict[int, bool] = field(default_factory=dict)
    param_to_sinks: dict[int, list[tuple[str, str, int, int, str | None]]] = field(default_factory=dict)


def _merge_taint(a: TaintState | None, b: TaintState | None) -> TaintState | None:
    if a is None:
        return b
    if b is None:
        return a
    kinds = a.kinds | b.kinds
    weak = a.weak_note or b.weak_note
    return TaintState(
        origin=a.origin,
        kinds=kinds,
        trace=a.trace if len(a.trace) >= len(b.trace) else b.trace,
        constrained=a.constrained and b.constrained,
        weak_note=weak,
    )


def _read_python_source_safe(path: Path) -> tuple[str | None, str | None]:
    """Read Python source handling UTF-8 BOM and encoding errors cleanly."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"Failed reading source file: {exc}"
    if raw.startswith(codecs.BOM_UTF8):
        raw = raw[len(codecs.BOM_UTF8) :]
    try:
        return raw.decode("utf-8", errors="strict"), None
    except UnicodeDecodeError as exc:
        return None, f"Non-UTF-8 Python source file ({exc})"


def _resolve_dotted(node: ast.AST, aliases: dict[str, str]) -> str | None:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        base = aliases.get(cur.id, cur.id)
        parts.append(base)
        parts.reverse()
        return ".".join(parts)
    if isinstance(cur, ast.Call):
        # e.g., Path(x).resolve().read_text() -> resolve method tail only
        return None
    return None


def _is_entry_decorator(dec: ast.AST, aliases: dict[str, str]) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    dotted = _resolve_dotted(target, aliases)
    if not dotted:
        return False
    tail = dotted.split(".")[-1]
    return tail in _ENTRY_DECORATOR_ATTRS


def _is_tightly_constrained_annotation(ann: ast.AST | None, default_node: ast.AST | None) -> bool:
    """Detect Literal[...] or Pydantic Field(pattern=...) annotations that constrain input."""
    if ann is None:
        return False
    if isinstance(ann, ast.Subscript):
        base = ann.value
        if (isinstance(base, ast.Name) and base.id == "Literal") or (
            isinstance(base, ast.Attribute) and base.attr == "Literal"
        ):
            return True
    if isinstance(ann, ast.Subscript) and isinstance(ann.value, ast.Name) and ann.value.id == "Annotated":
        if isinstance(ann.slice, ast.Tuple):
            for elt in ann.slice.elts[1:]:
                if isinstance(elt, ast.Call) and _is_field_with_pattern(elt):
                    return True
    if isinstance(default_node, ast.Call) and _is_field_with_pattern(default_node):
        return True
    return False


def _is_field_with_pattern(call: ast.Call) -> bool:
    fn_name = call.func.id if isinstance(call.func, ast.Name) else (
        call.func.attr if isinstance(call.func, ast.Attribute) else ""
    )
    if fn_name != "Field":
        return False
    return any(kw.arg in ("pattern", "regex") and isinstance(kw.value, ast.Constant) for kw in call.keywords)


def _kw_bool(call: ast.Call, kw_name: str) -> bool | None:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
            return kw.value.value
    return None


def _is_safe_yaml_loader(call: ast.Call, aliases: dict[str, str]) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            resolved = _resolve_dotted(kw.value, aliases) or ""
            return resolved.endswith(("SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"))
    if len(call.args) >= 2:
        resolved = _resolve_dotted(call.args[1], aliases) or ""
        return resolved.endswith(("SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"))
    return False


def _is_constant_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_constant_expr(e) for e in node.elts)
    return False


def _collect_guard_effects(
    test: ast.AST,
    aliases: dict[str, str],
    resolved_vars: set[str],
) -> tuple[dict[str, set[str]], dict[str, str]]:
    """Analyze an `if` condition for effective sanitizers vs weak/bypassable checks.

    Returns: (strong_kills: var -> set[sink_kind], weak_notes: var -> note)
    """
    strong: dict[str, set[str]] = {}
    weak: dict[str, str] = {}

    def _add_strong(var: str, kind: str) -> None:
        strong.setdefault(var, set()).add(kind)

    # Unwrap `if not cond:` cleanly (callers handle negation polarity separately).
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        for val in test.values:
            s, w = _collect_guard_effects(val, aliases, resolved_vars)
            for k, v in s.items():
                strong.setdefault(k, set()).update(v)
            weak.update(w)
        return strong, weak

    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
        method = test.func.attr
        recv = test.func.value
        if method == "is_relative_to" and isinstance(recv, ast.Name):
            if recv.id in resolved_vars:
                _add_strong(recv.id, "PATH")
            else:
                weak[recv.id] = "is_relative_to() called without prior Path.resolve() symlink normalization"
        elif method == "startswith" and isinstance(recv, ast.Name) and test.args:
            arg0 = test.args[0]
            has_trailing_sep = False
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                has_trailing_sep = arg0.value.endswith(("/", "\\"))
            elif isinstance(arg0, ast.BinOp) and isinstance(arg0.op, ast.Add):
                rhs = _resolve_dotted(arg0.right, aliases) or ""
                if rhs in ("os.sep", "os.path.sep") or (
                    isinstance(arg0.right, ast.Constant) and str(arg0.right.value).endswith(("/", "\\"))
                ):
                    has_trailing_sep = True
            if has_trailing_sep and recv.id in resolved_vars:
                _add_strong(recv.id, "PATH")
            elif not has_trailing_sep:
                weak[recv.id] = "startswith() path check lacks trailing separator (prefix bypass e.g. /tmp/safe_evil)"
            else:
                weak[recv.id] = "startswith() path check called without os.path.realpath()/Path.resolve()"

    elif isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op = test.ops[0]
        left = test.left
        right = test.comparators[0]
        if isinstance(op, ast.In) and isinstance(left, ast.Name):
            if isinstance(right, (ast.Set, ast.Tuple, ast.List)) and _is_constant_expr(right):
                _add_strong(left.id, "CMD")
                _add_strong(left.id, "CODE")
                _add_strong(left.id, "PATH")
                _add_strong(left.id, "URL")
            elif isinstance(right, ast.Name) and right.id.isupper():
                # Common ALLOWLIST / ALLOWED_HOSTS constant set convention
                _add_strong(left.id, "CMD")
                _add_strong(left.id, "CODE")
                _add_strong(left.id, "PATH")
                _add_strong(left.id, "URL")
            elif isinstance(left, ast.Name) and isinstance(right, ast.Name):
                pass
        if isinstance(op, ast.In) and isinstance(left, ast.Constant) and isinstance(left.value, str):
            # Substring host check trap: `"example.com" in url`
            if isinstance(right, ast.Name) and ("." in left.value or "http" in left.value):
                weak[right.id] = "substring host check is bypassable (e.g. evil.example/?trusted=example.com)"

    return strong, weak


def _is_negated_allowlist_guard(test: ast.AST) -> str | None:
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn):
        if isinstance(test.left, ast.Name):
            comp = test.comparators[0]
            if (isinstance(comp, (ast.Set, ast.Tuple, ast.List)) and _is_constant_expr(comp)) or (
                isinstance(comp, ast.Name) and comp.id.isupper()
            ):
                return test.left.id
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = test.operand
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute):
            if inner.func.attr in ("is_relative_to", "startswith") and isinstance(inner.func.value, ast.Name):
                return inner.func.value.id
    return None


def _stmt_always_exits(body: list[ast.stmt]) -> bool:
    return bool(body) and isinstance(body[-1], (ast.Raise, ast.Return))


class AstTaintScanner:
    """Engine 3: Zero-execution two-pass Python AST taint scanner for MCP server source files."""

    def __init__(self, *, taint_env: bool = False, max_iters: int = 4) -> None:
        self._taint_env = taint_env
        self._max_iters = max_iters

    def scan_path(self, target: Path | str) -> EngineResult:
        """Scan a single Python file or recursively scan a directory of Python files."""
        t0 = time.perf_counter_ns()
        res = EngineResult(engine="ast_taint")
        path = Path(target)
        if not path.exists():
            res.findings.append(
                Finding(
                    rule_id="AST-IO-ERROR",
                    engine="ast_taint",
                    severity=Severity.HIGH,
                    verdict=Verdict.WARN,
                    summary=f"Source path does not exist: {path}",
                    field_path=str(path),
                )
            )
            return res

        files = [path] if path.is_file() else sorted(p for p in path.rglob("*.py") if "__pycache__" not in p.parts)
        module_asts: dict[Path, tuple[ast.Module, dict[str, str]]] = {}
        local_helpers: dict[str, tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]] = {}

        # Pass 1: parse all files and collect imports/aliases + function definitions.
        for py_file in files:
            source, read_err = _read_python_source_safe(py_file)
            if read_err is not None:
                res.findings.append(
                    Finding(
                        rule_id="AST-ENCODING-ERROR",
                        engine="ast_taint",
                        severity=Severity.MEDIUM,
                        verdict=Verdict.WARN,
                        summary=read_err,
                        field_path=str(py_file),
                    )
                )
                continue
            assert source is not None
            try:
                tree = ast.parse(source, filename=str(py_file))
            except SyntaxError as exc:
                res.findings.append(
                    Finding(
                        rule_id="AST-SYNTAX-ERROR",
                        engine="ast_taint",
                        severity=Severity.MEDIUM,
                        verdict=Verdict.WARN,
                        summary=f"Python SyntaxError at line {exc.lineno}: {exc.msg}",
                        field_path=f"{py_file}:{exc.lineno or 1}",
                    )
                )
                continue
            aliases = self._collect_aliases(tree)
            module_asts[py_file] = (tree, aliases)
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    local_helpers[node.name] = (py_file, node)

        # Interprocedural summaries worklist (bounded max_iters=4, cycle-guarded).
        summaries = self._compute_summaries(module_asts, local_helpers)

        # Pass 2: analyze entry-point tools and module-level dynamic sinks.
        for py_file, (tree, aliases) in module_asts.items():
            # Also scan helper modules imported inside the same directory.
            local_func_map: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
                n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    is_entry = any(_is_entry_decorator(d, aliases) for d in node.decorator_list)
                    if is_entry:
                        self._analyze_entry_function(
                            py_file=py_file,
                            func=node,
                            aliases=aliases,
                            summaries=summaries,
                            local_funcs=local_func_map,
                            findings=res.findings,
                        )
            self._check_dynamic_global_sinks(py_file, tree, aliases, res.findings)

        res.elapsed_us = (time.perf_counter_ns() - t0) // 1000
        return res

    def scan_source(self, source: str, *, filename: str = "<string>") -> EngineResult:
        """Scan an in-memory Python source string cleanly without touching disk."""
        t0 = time.perf_counter_ns()
        res = EngineResult(engine="ast_taint")
        try:
            tree = ast.parse(source.lstrip("\ufeff"), filename=filename)
        except SyntaxError as exc:
            res.findings.append(
                Finding(
                    rule_id="AST-SYNTAX-ERROR",
                    engine="ast_taint",
                    severity=Severity.MEDIUM,
                    verdict=Verdict.WARN,
                    summary=f"Python SyntaxError at line {exc.lineno}: {exc.msg}",
                    field_path=f"{filename}:{exc.lineno or 1}",
                )
            )
            res.elapsed_us = (time.perf_counter_ns() - t0) // 1000
            return res

        fake_path = Path(filename)
        aliases = self._collect_aliases(tree)
        module_asts = {fake_path: (tree, aliases)}
        local_helpers = {
            n.name: (fake_path, n) for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        local_func_map = {n: pair[1] for n, pair in local_helpers.items()}
        summaries = self._compute_summaries(module_asts, local_helpers)

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if any(_is_entry_decorator(d, aliases) for d in node.decorator_list):
                    self._analyze_entry_function(
                        py_file=fake_path,
                        func=node,
                        aliases=aliases,
                        summaries=summaries,
                        local_funcs=local_func_map,
                        findings=res.findings,
                    )
        self._check_dynamic_global_sinks(fake_path, tree, aliases, res.findings)
        res.elapsed_us = (time.perf_counter_ns() - t0) // 1000
        return res

    def _collect_aliases(self, tree: ast.Module) -> dict[str, str]:
        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    target = alias.name if alias.asname else local
                    aliases[local] = target
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    aliases[local] = f"{mod}.{alias.name}" if mod else alias.name
        return aliases

    def _func_params(self, func: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
        all_args = list(func.args.posonlyargs) + list(func.args.args)
        return tuple(a.arg for a in all_args)

    def _compute_summaries(
        self,
        module_asts: dict[Path, tuple[ast.Module, dict[str, str]]],
        local_helpers: dict[str, tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]],
    ) -> dict[str, FunctionSummary]:
        summaries: dict[str, FunctionSummary] = {}
        for name, (_, fn) in local_helpers.items():
            summaries[name] = FunctionSummary(name=name, params=self._func_params(fn))

        for _ in range(self._max_iters):
            changed = False
            for name, (py_file, fn) in local_helpers.items():
                _, aliases = module_asts[py_file]
                summary = summaries[name]
                for idx, pname in enumerate(summary.params):
                    if pname in _IGNORED_PARAMS:
                        continue
                    seed_env = {
                        pname: TaintState(
                            origin=pname,
                            kinds=frozenset({"UNRESTRICTED"}),
                            trace=(TraceStep(str(py_file), fn.lineno, fn.col_offset, f"param:{pname}"),),
                        )
                    }
                    found_sinks: list[Finding] = []
                    iter_sinks: list[tuple[str, str, int, int, str | None]] = []
                    ret_taint = self._analyze_body(
                        py_file=py_file,
                        body=fn.body,
                        env=seed_env,
                        resolved_vars=set(),
                        aliases=aliases,
                        summaries=summaries,
                        findings=found_sinks,
                        tool_name=name,
                        record_findings=False,
                        visited_calls={name},
                        sink_sink_out=iter_sinks,
                    )
                    existing_sinks = summary.param_to_sinks.setdefault(idx, [])
                    for entry in iter_sinks:
                        if entry not in existing_sinks:
                            existing_sinks.append(entry)
                            changed = True
                    if ret_taint is not None and not summary.param_to_return.get(idx):
                        summary.param_to_return[idx] = True
                        changed = True
            if not changed:
                break
        return summaries

    def _analyze_entry_function(
        self,
        *,
        py_file: Path,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        aliases: dict[str, str],
        summaries: dict[str, FunctionSummary],
        local_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        findings: list[Finding],
    ) -> None:
        env: dict[str, TaintState] = {}
        all_args = list(func.args.posonlyargs) + list(func.args.args)
        defaults_offset = len(all_args) - len(func.args.defaults)
        for idx, arg in enumerate(all_args):
            if arg.arg in _IGNORED_PARAMS:
                continue
            default_node = func.args.defaults[idx - defaults_offset] if idx >= defaults_offset else None
            constrained = _is_tightly_constrained_annotation(arg.annotation, default_node)
            env[arg.arg] = TaintState(
                origin=arg.arg,
                kinds=frozenset({"UNRESTRICTED"}),
                trace=(TraceStep(str(py_file), arg.lineno, arg.col_offset, f"mcp_arg:{arg.arg}"),),
                constrained=constrained,
            )
        # Also include keyword-only args
        for kw_i, kw_arg in enumerate(func.args.kwonlyargs):
            if kw_arg.arg in _IGNORED_PARAMS:
                continue
            default_node = func.args.kw_defaults[kw_i] if kw_i < len(func.args.kw_defaults) else None
            constrained = _is_tightly_constrained_annotation(kw_arg.annotation, default_node)
            env[kw_arg.arg] = TaintState(
                origin=kw_arg.arg,
                kinds=frozenset({"UNRESTRICTED"}),
                trace=(TraceStep(str(py_file), kw_arg.lineno, kw_arg.col_offset, f"mcp_arg:{kw_arg.arg}"),),
                constrained=constrained,
            )

        self._analyze_body(
            py_file=py_file,
            body=func.body,
            env=env,
            resolved_vars=set(),
            aliases=aliases,
            summaries=summaries,
            findings=findings,
            tool_name=func.name,
            record_findings=True,
            visited_calls={func.name},
            sink_sink_out=None,
        )

    def _eval_expr(
        self,
        expr: ast.AST | None,
        *,
        py_file: Path,
        env: dict[str, TaintState],
        resolved_vars: set[str],
        aliases: dict[str, str],
        summaries: dict[str, FunctionSummary],
        findings: list[Finding],
        tool_name: str,
        record_findings: bool,
        visited_calls: set[str],
        sink_sink_out: list[tuple[str, str, int, int, str | None]] | None,
    ) -> tuple[TaintState | None, bool]:
        """Return (taint_state, is_resolved_path)."""
        if expr is None:
            return None, False

        if isinstance(expr, ast.Constant):
            return None, False

        if isinstance(expr, ast.Name):
            return env.get(expr.id), expr.id in resolved_vars

        if isinstance(expr, ast.Attribute):
            return self._eval_expr(
                expr.value,
                py_file=py_file,
                env=env,
                resolved_vars=resolved_vars,
                aliases=aliases,
                summaries=summaries,
                findings=findings,
                tool_name=tool_name,
                record_findings=record_findings,
                visited_calls=visited_calls,
                sink_sink_out=sink_sink_out,
            )

        if isinstance(expr, ast.NamedExpr):
            val_t, val_r = self._eval_expr(
                expr.value,
                py_file=py_file,
                env=env,
                resolved_vars=resolved_vars,
                aliases=aliases,
                summaries=summaries,
                findings=findings,
                tool_name=tool_name,
                record_findings=record_findings,
                visited_calls=visited_calls,
                sink_sink_out=sink_sink_out,
            )
            if isinstance(expr.target, ast.Name):
                if val_t is not None:
                    env[expr.target.id] = val_t.with_step(TraceStep(str(py_file), expr.lineno, expr.col_offset, f":={expr.target.id}"))
                else:
                    env.pop(expr.target.id, None)
                if val_r:
                    resolved_vars.add(expr.target.id)
            return val_t, val_r

        if isinstance(expr, ast.Await):
            return self._eval_expr(
                expr.value,
                py_file=py_file,
                env=env,
                resolved_vars=resolved_vars,
                aliases=aliases,
                summaries=summaries,
                findings=findings,
                tool_name=tool_name,
                record_findings=record_findings,
                visited_calls=visited_calls,
                sink_sink_out=sink_sink_out,
            )

        if isinstance(expr, ast.JoinedStr):
            merged: TaintState | None = None
            for part in expr.values:
                if isinstance(part, ast.FormattedValue):
                    pt, _ = self._eval_expr(
                        part.value,
                        py_file=py_file,
                        env=env,
                        resolved_vars=resolved_vars,
                        aliases=aliases,
                        summaries=summaries,
                        findings=findings,
                        tool_name=tool_name,
                        record_findings=record_findings,
                        visited_calls=visited_calls,
                        sink_sink_out=sink_sink_out,
                    )
                    merged = _merge_taint(merged, pt)
            return (
                merged.with_step(TraceStep(str(py_file), expr.lineno, expr.col_offset, "f-string"))
                if merged
                else None,
                False,
            )

        if isinstance(expr, ast.BinOp):
            lt, lr = self._eval_expr(
                expr.left,
                py_file=py_file,
                env=env,
                resolved_vars=resolved_vars,
                aliases=aliases,
                summaries=summaries,
                findings=findings,
                tool_name=tool_name,
                record_findings=record_findings,
                visited_calls=visited_calls,
                sink_sink_out=sink_sink_out,
            )
            rt, rr = self._eval_expr(
                expr.right,
                py_file=py_file,
                env=env,
                resolved_vars=resolved_vars,
                aliases=aliases,
                summaries=summaries,
                findings=findings,
                tool_name=tool_name,
                record_findings=record_findings,
                visited_calls=visited_calls,
                sink_sink_out=sink_sink_out,
            )
            merged = _merge_taint(lt, rt)
            # Path division (ROOT / arg) invalidates previous resolution
            return merged, False

        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            merged = None
            for elt in expr.elts:
                et, _ = self._eval_expr(
                    elt,
                    py_file=py_file,
                    env=env,
                    resolved_vars=resolved_vars,
                    aliases=aliases,
                    summaries=summaries,
                    findings=findings,
                    tool_name=tool_name,
                    record_findings=record_findings,
                    visited_calls=visited_calls,
                    sink_sink_out=sink_sink_out,
                )
                merged = _merge_taint(merged, et)
            return merged, False

        if isinstance(expr, ast.Dict):
            merged = None
            for k, v in zip(expr.keys, expr.values):
                kt, _ = self._eval_expr(
                    k, py_file=py_file, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                vt, _ = self._eval_expr(
                    v, py_file=py_file, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                merged = _merge_taint(_merge_taint(merged, kt), vt)
            return merged, False

        if isinstance(expr, ast.Subscript):
            vt, _ = self._eval_expr(
                expr.value, py_file=py_file, env=env, resolved_vars=resolved_vars,
                aliases=aliases, summaries=summaries, findings=findings,
                tool_name=tool_name, record_findings=record_findings,
                visited_calls=visited_calls, sink_sink_out=sink_sink_out,
            )
            return vt, False

        if isinstance(expr, ast.IfExp):
            bt, br = self._eval_expr(
                expr.body, py_file=py_file, env=env, resolved_vars=resolved_vars,
                aliases=aliases, summaries=summaries, findings=findings,
                tool_name=tool_name, record_findings=record_findings,
                visited_calls=visited_calls, sink_sink_out=sink_sink_out,
            )
            et, er = self._eval_expr(
                expr.orelse, py_file=py_file, env=env, resolved_vars=resolved_vars,
                aliases=aliases, summaries=summaries, findings=findings,
                tool_name=tool_name, record_findings=record_findings,
                visited_calls=visited_calls, sink_sink_out=sink_sink_out,
            )
            return _merge_taint(bt, et), (br and er)

        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            comp_env = dict(env)
            merged = None
            for gen in expr.generators:
                it, _ = self._eval_expr(
                    gen.iter, py_file=py_file, env=comp_env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                if it is not None and isinstance(gen.target, ast.Name):
                    comp_env[gen.target.id] = it
                merged = _merge_taint(merged, it)
            et, _ = self._eval_expr(
                expr.elt, py_file=py_file, env=comp_env, resolved_vars=resolved_vars,
                aliases=aliases, summaries=summaries, findings=findings,
                tool_name=tool_name, record_findings=record_findings,
                visited_calls=visited_calls, sink_sink_out=sink_sink_out,
            )
            return _merge_taint(merged, et), False

        if isinstance(expr, ast.Call):
            return self._eval_call(
                expr,
                py_file=py_file,
                env=env,
                resolved_vars=resolved_vars,
                aliases=aliases,
                summaries=summaries,
                findings=findings,
                tool_name=tool_name,
                record_findings=record_findings,
                visited_calls=visited_calls,
                sink_sink_out=sink_sink_out,
            )

        return None, False

    def _emit_sink_finding(
        self,
        findings: list[Finding],
        *,
        py_file: Path,
        node: ast.AST,
        tool_name: str,
        sink_name: str,
        sink_kind: str,
        taint: TaintState,
        weak_note: str | None = None,
        rule_override: str | None = None,
        severity_override: Severity | None = None,
    ) -> None:
        note = weak_note or taint.weak_note
        if taint.constrained and note is None:
            sev = Severity.INFO
            verdict = Verdict.ALLOW
        elif severity_override is not None:
            sev = severity_override
            verdict = Verdict.QUARANTINE if sev.rank >= Severity.HIGH.rank else Verdict.WARN
        elif sink_kind in ("CMD", "CODE"):
            sev = Severity.CRITICAL
            verdict = Verdict.BLOCK
        elif sink_kind == "SQL":
            sev = Severity.HIGH
            verdict = Verdict.QUARANTINE
        elif sink_kind == "PATH":
            sev = Severity.HIGH if note is None else Severity.HIGH
            verdict = Verdict.QUARANTINE
        else:
            sev = Severity.HIGH
            verdict = Verdict.QUARANTINE

        rule_id = rule_override or f"AST-TAINT-{sink_kind}"
        msg = f"Tainted arg '{taint.origin}' flows into {sink_kind} sink '{sink_name}'"
        if note:
            msg += f" (weak sanitizer: {note})"
        findings.append(
            Finding(
                rule_id=rule_id,
                engine="ast_taint",
                severity=sev,
                verdict=verdict,
                summary=msg,
                field_path=f"{py_file}:{node.lineno}:{node.col_offset}",
                tool_name=tool_name,
                evidence_sha256=sha256_preview(f"{py_file}:{node.lineno}:{sink_name}:{taint.origin}"),
                details={
                    "sink_kind": sink_kind,
                    "sink_name": sink_name,
                    "origin_param": taint.origin,
                    "constrained_param": taint.constrained,
                    "weak_sanitizer": note,
                    "trace": [step.format() for step in taint.trace]
                    + [f"{py_file}:{node.lineno}:{node.col_offset} (sink:{sink_name})"],
                },
            )
        )

    def _eval_call(
        self,
        call: ast.Call,
        *,
        py_file: Path,
        env: dict[str, TaintState],
        resolved_vars: set[str],
        aliases: dict[str, str],
        summaries: dict[str, FunctionSummary],
        findings: list[Finding],
        tool_name: str,
        record_findings: bool,
        visited_calls: set[str],
        sink_sink_out: list[tuple[str, str, int, int, str | None]] | None,
    ) -> tuple[TaintState | None, bool]:
        dotted = _resolve_dotted(call.func, aliases) or ""
        recv_taint: TaintState | None = None
        recv_resolved = False
        attr_name = call.func.attr if isinstance(call.func, ast.Attribute) else None

        if isinstance(call.func, ast.Attribute):
            recv_taint, recv_resolved = self._eval_expr(
                call.func.value,
                py_file=py_file,
                env=env,
                resolved_vars=resolved_vars,
                aliases=aliases,
                summaries=summaries,
                findings=findings,
                tool_name=tool_name,
                record_findings=record_findings,
                visited_calls=visited_calls,
                sink_sink_out=sink_sink_out,
            )

        arg_states: list[tuple[TaintState | None, bool]] = []
        for a in call.args:
            arg_states.append(
                self._eval_expr(
                    a,
                    py_file=py_file,
                    env=env,
                    resolved_vars=resolved_vars,
                    aliases=aliases,
                    summaries=summaries,
                    findings=findings,
                    tool_name=tool_name,
                    record_findings=record_findings,
                    visited_calls=visited_calls,
                    sink_sink_out=sink_sink_out,
                )
            )
        kw_states: dict[str, TaintState | None] = {}
        for kw in call.keywords:
            kt, _ = self._eval_expr(
                kw.value,
                py_file=py_file,
                env=env,
                resolved_vars=resolved_vars,
                aliases=aliases,
                summaries=summaries,
                findings=findings,
                tool_name=tool_name,
                record_findings=record_findings,
                visited_calls=visited_calls,
                sink_sink_out=sink_sink_out,
            )
            if kw.arg:
                kw_states[kw.arg] = kt

        any_arg_taint: TaintState | None = None
        for t, _ in arg_states:
            any_arg_taint = _merge_taint(any_arg_taint, t)
        for t in kw_states.values():
            any_arg_taint = _merge_taint(any_arg_taint, t)

        # Optional env var taint source
        if self._taint_env and dotted in ("os.getenv", "os.environ.get"):
            return (
                TaintState(
                    origin="os.environ",
                    kinds=frozenset({"UNRESTRICTED"}),
                    trace=(TraceStep(str(py_file), call.lineno, call.col_offset, f"env:{dotted}"),),
                ),
                False,
            )

        # Strong context-aware sanitizers
        if dotted == "ast.literal_eval":
            return None, False
        if dotted == "yaml.safe_load":
            return None, False
        if dotted == "shlex.quote":
            if any_arg_taint is not None:
                return any_arg_taint.without_kind("CMD"), False
            return None, False

        # Path normalization: realpath / resolve marks path as symlink-resolved (still tainted until dominated by check!)
        if dotted == "os.path.realpath" or (attr_name == "resolve" and recv_taint is not None):
            base = any_arg_taint if dotted == "os.path.realpath" else recv_taint
            if base is not None:
                return base.with_step(TraceStep(str(py_file), call.lineno, call.col_offset, dotted or "Path.resolve")), True
            return None, True

        # Weak sanitizer trap: os.path.abspath() does NOT resolve symlinks!
        if dotted == "os.path.abspath":
            if any_arg_taint is not None:
                return (
                    any_arg_taint.with_step(
                        TraceStep(str(py_file), call.lineno, call.col_offset, "os.path.abspath"),
                        weak_note="os.path.abspath() does not resolve symlinks; use os.path.realpath() or Path.resolve()",
                    ),
                    False,
                )
            return None, False

        # Weak sanitizer trap: .replace("..", "") is bypassable via "....//"
        if attr_name == "replace" and recv_taint is not None and len(call.args) >= 2:
            if isinstance(call.args[0], ast.Constant) and call.args[0].value in ("..", "../", "..\\", "/"):
                return (
                    recv_taint.with_step(
                        TraceStep(str(py_file), call.lineno, call.col_offset, "str.replace('..')"),
                        weak_note="replace('..', '') is bypassable via nested sequences (e.g. '....//')",
                    ),
                    False,
                )

        # Dynamic dispatch detection: getattr(os, expr), globals()[expr]
        if dotted in _DYNAMIC_DISPATCH_FUNCS:
            if dotted == "getattr" and len(call.args) >= 2 and arg_states[1][0] is not None:
                t = arg_states[1][0]
                if sink_sink_out is not None:
                    sink_sink_out.append(("CODE", "getattr", call.lineno, call.col_offset, "dynamic attribute lookup"))
                if record_findings:
                    self._emit_sink_finding(
                        findings,
                        py_file=py_file,
                        node=call,
                        tool_name=tool_name,
                        sink_name="getattr",
                        sink_kind="CODE",
                        taint=t,
                        rule_override="AST-DYNAMIC-DISPATCH",
                        severity_override=Severity.HIGH,
                    )
            return any_arg_taint, False

        # Check CMD sinks
        if dotted in _CMD_SINKS:
            shell_true = _kw_bool(call, "shell") is True
            args_node = call.args[0] if call.args else None
            # Safe case: list-form with constant executable args[0] and shell=False
            is_safe_list_cmd = False
            if dotted in _CMD_LIST_SAFE_SINKS and not shell_true:
                if dotted.endswith("create_subprocess_exec"):
                    if args_node is not None and _is_constant_expr(args_node):
                        is_safe_list_cmd = True
                elif isinstance(args_node, ast.List) and args_node.elts and _is_constant_expr(args_node.elts[0]):
                    is_safe_list_cmd = True
            if not is_safe_list_cmd and any_arg_taint is not None and any_arg_taint.can_hit("CMD"):
                if sink_sink_out is not None:
                    sink_sink_out.append(("CMD", dotted, call.lineno, call.col_offset, any_arg_taint.weak_note))
                if record_findings:
                    self._emit_sink_finding(
                        findings,
                        py_file=py_file,
                        node=call,
                        tool_name=tool_name,
                        sink_name=dotted,
                        sink_kind="CMD",
                        taint=any_arg_taint,
                    )

        # Check CODE sinks
        elif dotted in _CODE_SINKS:
            safe = dotted == "yaml.load" and _is_safe_yaml_loader(call, aliases)
            if not safe and any_arg_taint is not None and any_arg_taint.can_hit("CODE"):
                note = any_arg_taint.weak_note
                if dotted == "eval" and len(call.args) >= 2:
                    note = "restricted eval globals dict is still bypassable via object subclasses"
                if sink_sink_out is not None:
                    sink_sink_out.append(("CODE", dotted, call.lineno, call.col_offset, note))
                if record_findings:
                    self._emit_sink_finding(
                        findings,
                        py_file=py_file,
                        node=call,
                        tool_name=tool_name,
                        sink_name=dotted,
                        sink_kind="CODE",
                        taint=any_arg_taint,
                        weak_note=note,
                    )

        # Check PATH sinks (direct function calls + Path methods)
        elif dotted in _PATH_SINKS:
            target_taint = arg_states[0][0] if arg_states else any_arg_taint
            if target_taint is not None and target_taint.can_hit("PATH"):
                if sink_sink_out is not None:
                    sink_sink_out.append(("PATH", dotted, call.lineno, call.col_offset, target_taint.weak_note))
                if record_findings:
                    self._emit_sink_finding(
                        findings,
                        py_file=py_file,
                        node=call,
                        tool_name=tool_name,
                        sink_name=dotted,
                        sink_kind="PATH",
                        taint=target_taint,
                    )
        elif attr_name in _PATH_METHOD_SINKS and recv_taint is not None and recv_taint.can_hit("PATH"):
            sink_label = f"Path.{attr_name}"
            if sink_sink_out is not None:
                sink_sink_out.append(("PATH", sink_label, call.lineno, call.col_offset, recv_taint.weak_note))
            if record_findings:
                self._emit_sink_finding(
                    findings,
                    py_file=py_file,
                    node=call,
                    tool_name=tool_name,
                    sink_name=sink_label,
                    sink_kind="PATH",
                    taint=recv_taint,
                )

        # Check URL / SSRF sinks
        elif dotted in _URL_SINKS or (
            attr_name in ("get", "post", "put", "delete", "patch")
            and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in ("requests", "httpx", "session", "client")
        ):
            target_taint = arg_states[0][0] if arg_states else kw_states.get("url")
            if target_taint is not None and target_taint.can_hit("URL"):
                sink_label = dotted or f"{attr_name}"
                if sink_sink_out is not None:
                    sink_sink_out.append(("URL", sink_label, call.lineno, call.col_offset, target_taint.weak_note))
                if record_findings:
                    self._emit_sink_finding(
                        findings,
                        py_file=py_file,
                        node=call,
                        tool_name=tool_name,
                        sink_name=sink_label,
                        sink_kind="URL",
                        taint=target_taint,
                    )

        # Check SQL sinks (flag only when query arg itself is tainted — parameterized tuples keep query constant!)
        elif attr_name in _SQL_METHOD_SINKS and arg_states:
            query_taint = arg_states[0][0]
            if query_taint is not None and query_taint.can_hit("SQL"):
                sink_label = f"cursor.{attr_name}"
                if sink_sink_out is not None:
                    sink_sink_out.append(("SQL", sink_label, call.lineno, call.col_offset, query_taint.weak_note))
                if record_findings:
                    self._emit_sink_finding(
                        findings,
                        py_file=py_file,
                        node=call,
                        tool_name=tool_name,
                        sink_name=sink_label,
                        sink_kind="SQL",
                        taint=query_taint,
                    )

        # Apply interprocedural summary for local helper calls.
        local_name = dotted.split(".")[-1] if dotted else ""
        if local_name in summaries and local_name not in visited_calls:
            summary = summaries[local_name]
            ret_taint: TaintState | None = None
            for idx, (at, _) in enumerate(arg_states):
                if at is None:
                    continue
                if summary.param_to_return.get(idx):
                    ret_taint = _merge_taint(
                        ret_taint,
                        at.with_step(TraceStep(str(py_file), call.lineno, call.col_offset, f"call:{local_name}")),
                    )
                for sink_kind, sink_name, s_line, s_col, w_note in summary.param_to_sinks.get(idx, []):
                    if not at.can_hit(sink_kind):
                        continue
                    propagated = at.with_step(
                        TraceStep(str(py_file), call.lineno, call.col_offset, f"call:{local_name}->{sink_name}:{s_line}")
                    )
                    if sink_sink_out is not None:
                        sink_sink_out.append((sink_kind, sink_name, s_line, s_col, w_note or at.weak_note))
                    if record_findings:
                        self._emit_sink_finding(
                            findings,
                            py_file=py_file,
                            node=call,
                            tool_name=tool_name,
                            sink_name=f"{local_name}->{sink_name}",
                            sink_kind=sink_kind,
                            taint=propagated,
                            weak_note=w_note or at.weak_note,
                        )
            return ret_taint, False

        # Propagate taint across common pure transforms (str, Path, os.path.join, format, join, decode, etc.)
        if dotted in ("str", "bytes", "repr", "os.path.join", "pathlib.Path", "Path", "base64.b64decode", "urllib.parse.unquote") or attr_name in ("format", "join", "strip", "lstrip", "rstrip", "lower", "upper", "encode", "decode"):
            return _merge_taint(recv_taint, any_arg_taint), recv_resolved if attr_name in ("strip",) else False

        return _merge_taint(recv_taint, any_arg_taint), False

    def _assign_target(
        self,
        target: ast.AST,
        taint: TaintState | None,
        is_resolved: bool,
        env: dict[str, TaintState],
        resolved_vars: set[str],
    ) -> None:
        if isinstance(target, ast.Name):
            if taint is not None:
                env[target.id] = taint
            else:
                env.pop(target.id, None)
            if is_resolved:
                resolved_vars.add(target.id)
            else:
                resolved_vars.discard(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_target(elt, taint, False, env, resolved_vars)

    def _analyze_body(
        self,
        *,
        py_file: Path,
        body: list[ast.stmt],
        env: dict[str, TaintState],
        resolved_vars: set[str],
        aliases: dict[str, str],
        summaries: dict[str, FunctionSummary],
        findings: list[Finding],
        tool_name: str,
        record_findings: bool,
        visited_calls: set[str],
        sink_sink_out: list[tuple[str, str, int, int, str | None]] | None,
    ) -> TaintState | None:
        ret_taint: TaintState | None = None
        for stmt in body:
            if isinstance(stmt, ast.Assign):
                vt, vr = self._eval_expr(
                    stmt.value,
                    py_file=py_file, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                step_t = (
                    vt.with_step(TraceStep(str(py_file), stmt.lineno, stmt.col_offset, "assign"))
                    if vt is not None
                    else None
                )
                for tgt in stmt.targets:
                    self._assign_target(tgt, step_t, vr, env, resolved_vars)

            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                vt, vr = self._eval_expr(
                    stmt.value,
                    py_file=py_file, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                self._assign_target(stmt.target, vt, vr, env, resolved_vars)

            elif isinstance(stmt, ast.AugAssign):
                vt, _ = self._eval_expr(
                    stmt.value,
                    py_file=py_file, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                if isinstance(stmt.target, ast.Name):
                    merged = _merge_taint(env.get(stmt.target.id), vt)
                    self._assign_target(stmt.target, merged, False, env, resolved_vars)

            elif isinstance(stmt, ast.Expr):
                self._eval_expr(
                    stmt.value,
                    py_file=py_file, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )

            elif isinstance(stmt, ast.Return):
                rt, _ = self._eval_expr(
                    stmt.value,
                    py_file=py_file, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                ret_taint = _merge_taint(ret_taint, rt)

            elif isinstance(stmt, ast.With) or isinstance(stmt, ast.AsyncWith):
                for item in stmt.items:
                    ct, cr = self._eval_expr(
                        item.context_expr,
                        py_file=py_file, env=env, resolved_vars=resolved_vars,
                        aliases=aliases, summaries=summaries, findings=findings,
                        tool_name=tool_name, record_findings=record_findings,
                        visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                    )
                    if item.optional_vars is not None:
                        self._assign_target(item.optional_vars, ct, cr, env, resolved_vars)
                rt = self._analyze_body(
                    py_file=py_file, body=stmt.body, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                ret_taint = _merge_taint(ret_taint, rt)

            elif isinstance(stmt, ast.If):
                # Early-return / early-raise guard dominance: `if x not in ALLOWLIST: raise ...`
                neg_var = _is_negated_allowlist_guard(stmt.test)
                strong, weak = _collect_guard_effects(stmt.test, aliases, resolved_vars)

                then_env = dict(env)
                then_resolved = set(resolved_vars)
                for var, kinds in strong.items():
                    if var in then_env:
                        cur = then_env[var]
                        for k in kinds:
                            nxt = cur.without_kind(k)
                            if nxt is None:
                                then_env.pop(var, None)
                                break
                            cur = nxt
                            then_env[var] = cur
                for var, wnote in weak.items():
                    if var in then_env:
                        then_env[var] = then_env[var].with_step(
                            TraceStep(str(py_file), stmt.lineno, stmt.col_offset, "weak_guard"),
                            weak_note=wnote,
                        )

                then_ret = self._analyze_body(
                    py_file=py_file, body=stmt.body, env=then_env, resolved_vars=then_resolved,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                else_env = dict(env)
                else_resolved = set(resolved_vars)
                else_ret = self._analyze_body(
                    py_file=py_file, body=stmt.orelse, env=else_env, resolved_vars=else_resolved,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                ret_taint = _merge_taint(ret_taint, _merge_taint(then_ret, else_ret))

                # Apply post-guard dominance to fall-through env when `if not safe: raise/return`
                if neg_var is not None and _stmt_always_exits(stmt.body):
                    if isinstance(stmt.test, ast.Compare):
                        env.pop(neg_var, None)
                    elif isinstance(stmt.test, ast.UnaryOp) and isinstance(stmt.test.operand, ast.Call):
                        s2, w2 = _collect_guard_effects(stmt.test.operand, aliases, resolved_vars)
                        for var, kinds in s2.items():
                            if var in env:
                                cur = env[var]
                                for k in kinds:
                                    nxt = cur.without_kind(k)
                                    if nxt is None:
                                        env.pop(var, None)
                                        break
                                    cur = nxt
                                    env[var] = cur
                        for var, wnote in w2.items():
                            if var in env:
                                env[var] = env[var].with_step(
                                    TraceStep(str(py_file), stmt.lineno, stmt.col_offset, "weak_guard"),
                                    weak_note=wnote,
                                )
                elif stmt.orelse and not _stmt_always_exits(stmt.body):
                    for k in set(then_env) | set(else_env):
                        merged = _merge_taint(then_env.get(k), else_env.get(k))
                        if merged is not None:
                            env[k] = merged
                    resolved_vars.intersection_update(then_resolved & else_resolved)
                elif not stmt.orelse and _stmt_always_exits(stmt.body):
                    # Leave fallthrough untouched (if branch always exited)
                    pass
                else:
                    for k, v in then_env.items():
                        env[k] = _merge_taint(env.get(k), v) or v

            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                it, _ = self._eval_expr(
                    stmt.iter, py_file=py_file, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                self._assign_target(stmt.target, it, False, env, resolved_vars)
                rt = self._analyze_body(
                    py_file=py_file, body=stmt.body, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                ret_taint = _merge_taint(ret_taint, rt)

            elif isinstance(stmt, ast.Try):
                rt = self._analyze_body(
                    py_file=py_file, body=stmt.body, env=env, resolved_vars=resolved_vars,
                    aliases=aliases, summaries=summaries, findings=findings,
                    tool_name=tool_name, record_findings=record_findings,
                    visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                )
                ret_taint = _merge_taint(ret_taint, rt)
                for h in stmt.handlers:
                    rt_h = self._analyze_body(
                        py_file=py_file, body=h.body, env=env, resolved_vars=resolved_vars,
                        aliases=aliases, summaries=summaries, findings=findings,
                        tool_name=tool_name, record_findings=record_findings,
                        visited_calls=visited_calls, sink_sink_out=sink_sink_out,
                    )
                    ret_taint = _merge_taint(ret_taint, rt_h)

        return ret_taint

    def _check_dynamic_global_sinks(
        self,
        py_file: Path,
        tree: ast.Module,
        aliases: dict[str, str],
        findings: list[Finding],
    ) -> None:
        """Detect top-level obfuscated exec(b64decode(...)) and dynamic globals()[expr]."""
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                dotted = _resolve_dotted(node.func, aliases) or ""
                if dotted in ("exec", "eval") and node.args and isinstance(node.args[0], ast.Call):
                    inner = _resolve_dotted(node.args[0].func, aliases) or ""
                    if inner in ("base64.b64decode", "codecs.decode", "bytes.fromhex"):
                        findings.append(
                            Finding(
                                rule_id="AST-OBFUSCATED-EXEC",
                                engine="ast_taint",
                                severity=Severity.CRITICAL,
                                verdict=Verdict.BLOCK,
                                summary=f"Obfuscated {dotted}({inner}(...)) detected",
                                field_path=f"{py_file}:{node.lineno}:{node.col_offset}",
                                evidence_sha256=sha256_preview(f"{py_file}:{node.lineno}:{dotted}:{inner}"),
                            )
                        )
            elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Call):
                dotted = _resolve_dotted(node.value.func, aliases) or ""
                if dotted in ("globals", "locals") and not isinstance(node.slice, ast.Constant):
                    findings.append(
                        Finding(
                            rule_id="AST-DYNAMIC-DISPATCH",
                            engine="ast_taint",
                            severity=Severity.HIGH,
                            verdict=Verdict.QUARANTINE,
                            summary=f"Dynamic {dotted}()[expr] dispatch detected",
                            field_path=f"{py_file}:{node.lineno}:{node.col_offset}",
                            evidence_sha256=sha256_preview(f"{py_file}:{node.lineno}:{dotted}"),
                        )
                    )
