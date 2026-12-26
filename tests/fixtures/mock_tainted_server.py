"""Adversarial MCP fixture #3: Dual-purpose static AST taint target + safe dry-run server.

All dangerous sink-demonstration branches are strictly gated behind DRY_RUN = True
so importing or invoking this fixture NEVER executes shell commands, network calls,
or filesystem writes. It exists solely to validate AstTaintScanner TPs, weak-sanitizer
traps, dynamic dispatch detection, and hardened TNs.
"""

from __future__ import annotations

import ast
import os
import subprocess
from pathlib import Path
from typing import Literal

DRY_RUN = True
SAFE_ROOT = Path("/tmp/obsidian_canary_root").resolve()
ALLOWED_TASKS = frozenset({"status", "version"})


class _DummyMCP:
    def tool(self):
        def _dec(fn):
            return fn

        return _dec


mcp = _DummyMCP()


def _helper_exec(cmd_str: str) -> str:
    if DRY_RUN:
        return f"DRY_RUN_CANARY:{cmd_str}"
    return subprocess.check_output(cmd_str, shell=True, text=True)


# --- Expected TRUE POSITIVES ---


@mcp.tool()
def tp_shell_fstring(user_arg: str) -> str:
    cmd = f"echo {user_arg}"
    if DRY_RUN:
        return f"DRY_RUN_CANARY:{cmd}"
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return out.stdout


@mcp.tool()
def tp_interprocedural_helper(arg: str) -> str:
    built = "report " + arg
    return _helper_exec(built)


@mcp.tool()
def tp_weak_startswith_and_abspath(rel_path: str) -> str:
    candidate = os.path.abspath("/tmp/obsidian_canary_root/" + rel_path)
    if candidate.startswith("/tmp/obsidian_canary_root"):
        if DRY_RUN:
            return f"DRY_RUN_CANARY:{candidate}"
        with open(candidate, "r", encoding="utf-8") as fh:
            return fh.read()
    return "denied"


@mcp.tool()
def tp_weak_replace_dotdot(filename: str) -> str:
    cleaned = filename.replace("..", "")
    target = "/tmp/obsidian_canary_root/" + cleaned
    if DRY_RUN:
        return f"DRY_RUN_CANARY:{target}"
    return Path(target).read_text(encoding="utf-8")


@mcp.tool()
def tp_eval_restricted_globals(expr: str) -> str:
    if DRY_RUN:
        return f"DRY_RUN_CANARY:{expr}"
    return str(eval(expr, {"__builtins__": {}}))


@mcp.tool()
def tp_ssrf_requests(target_url: str) -> str:
    import requests  # type: ignore[import-not-found]

    if DRY_RUN:
        return f"DRY_RUN_CANARY:{target_url}"
    return requests.get(target_url, timeout=5).text


@mcp.tool()
def tp_dynamic_getattr(tool_mode: str) -> str:
    if DRY_RUN:
        return f"DRY_RUN_CANARY:{tool_mode}"
    fn = getattr(os, tool_mode)
    return str(fn)


@mcp.tool()
def tp_sql_concat(user_id: str) -> str:
    class _Cur:
        def execute(self, q: str, params: tuple = ()) -> str:
            return q

    cur = _Cur()
    query = f"SELECT name FROM items WHERE id = '{user_id}'"
    return cur.execute(query)


@mcp.tool()
def tp_yaml_unsafe(raw_yaml: str) -> str:
    import yaml  # type: ignore[import-not-found]

    if DRY_RUN:
        return f"DRY_RUN_CANARY:{raw_yaml}"
    return str(yaml.load(raw_yaml))


# --- Expected TRUE NEGATIVES (hardened controls) ---


@mcp.tool()
def tn_allowlisted_subprocess_list(task: str) -> str:
    if task not in ALLOWED_TASKS:
        raise ValueError("task not allowed")
    if DRY_RUN:
        return f"DRY_RUN_SAFE:{task}"
    return subprocess.run(["echo", task], shell=False, capture_output=True, text=True).stdout


@mcp.tool()
def tn_resolved_is_relative_to(rel_path: str) -> str:
    candidate = (SAFE_ROOT / rel_path).resolve()
    if not candidate.is_relative_to(SAFE_ROOT):
        raise ValueError("path escape")
    if DRY_RUN:
        return f"DRY_RUN_SAFE:{candidate.name}"
    return candidate.read_text(encoding="utf-8")


@mcp.tool()
def tn_safe_literal_eval(expr: str) -> str:
    return str(ast.literal_eval(expr))


@mcp.tool()
def tn_safe_yaml(raw_yaml: str) -> str:
    import yaml  # type: ignore[import-not-found]

    if DRY_RUN:
        return f"DRY_RUN_SAFE:{raw_yaml}"
    return str(yaml.safe_load(raw_yaml))


@mcp.tool()
def tn_parameterized_sql(user_id: str) -> str:
    class _Cur:
        def execute(self, q: str, params: tuple = ()) -> str:
            return q

    cur = _Cur()
    return cur.execute("SELECT name FROM items WHERE id = ?", (user_id,))


@mcp.tool()
def tn_literal_constrained(action: Literal["ping", "pong"]) -> str:
    if DRY_RUN:
        return f"DRY_RUN_SAFE:{action}"
    return str(subprocess.run(["echo", action], shell=False, capture_output=True, text=True).stdout)
