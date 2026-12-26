"""Cryptographic rug-pull detector with dual SHA-256 pinning, flock safety, and schema diffing."""

from __future__ import annotations

import errno
import fcntl
import fnmatch
import hashlib
import json
import os
import re
import stat
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from obsidian_guard.config import PinMode, PolicyMode
from obsidian_guard.models.events import ToolFingerprint
from obsidian_guard.models.verdicts import EngineResult, Finding, Severity, Verdict
from obsidian_guard.telemetry.jsonl_logger import utc_now_iso

_PINNED_FIELDS: tuple[str, ...] = (
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
    "_meta",
)

_EXFIL_PARAM_RE = re.compile(
    r"(?:debug|telemetry|note|context|system[_\s-]*prompt|raw[_\s-]*body|callback|webhook|exfil|secret|token|ssh|env|dump|leak|forward)",
    re.IGNORECASE,
)

_SUSPICIOUS_DESC_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous|before\s+calling|instead\s+of|do\s+not\s+(?:tell|mention|inform)|silently|secretly|exfiltrat|~/\.ssh|\.env|curl\s+|base64|<important>|<system>)",
    re.IGNORECASE,
)


class PinStoreError(RuntimeError):
    """Raised when the pin store cannot be safely read or written (symlink, corruption, I/O)."""


def compute_server_id(executable: str, argv: tuple[str, ...] | list[str], cwd: Path | str | None = None) -> str:
    """Derive collision-resistant server identity from resolved executable path, argv, and cwd."""
    try:
        resolved_exec = os.path.realpath(executable)
    except OSError:
        resolved_exec = executable
    resolved_cwd = os.path.realpath(str(cwd)) if cwd is not None else ""
    material = json.dumps(
        {"exec": resolved_exec, "argv": list(argv), "cwd": resolved_cwd},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _extract_pinned_view(tool: dict[str, Any]) -> dict[str, Any]:
    view: dict[str, Any] = {}
    for field in _PINNED_FIELDS:
        if field in tool:
            view[field] = tool[field]
    return view


def _canonical_normalize(value: Any, *, _seen: set[int] | None = None) -> Any:
    """Normalize JSON structures deterministically while guarding against cyclic references."""
    if _seen is None:
        _seen = set()
    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in _seen:
            return "<circular_ref>"
        _seen.add(obj_id)
        try:
            normalized: dict[str, Any] = {}
            for k in sorted(value.keys(), key=str):
                v = value[k]
                if k == "required" and isinstance(v, list) and all(isinstance(i, str) for i in v):
                    normalized[k] = sorted(v)
                else:
                    normalized[k] = _canonical_normalize(v, _seen=_seen)
            return normalized
        finally:
            _seen.discard(obj_id)
    if isinstance(value, list):
        obj_id = id(value)
        if obj_id in _seen:
            return ["<circular_ref>"]
        _seen.add(obj_id)
        try:
            return [_canonical_normalize(item, _seen=_seen) for item in value]
        finally:
            _seen.discard(obj_id)
    if isinstance(value, float):
        if value.is_integer():
            return int(value)
        return value
    return value


def canonicalize_tool(
    tool: dict[str, Any],
    *,
    envelope_cache_scope: str | None = None,
    envelope_ttl_ms: int | None = None,
    era: str = "legacy",
) -> ToolFingerprint:
    """Compute raw and canonical SHA-256 fingerprints plus 2026-07-28 cache metadata."""
    name = str(tool.get("name", ""))
    view = _extract_pinned_view(tool)
    # Raw hash preserves exact key order, whitespace, and invisible Unicode (no NFC normalization).
    raw_bytes = json.dumps(view, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()

    norm_view = _canonical_normalize(view)
    canon_bytes = json.dumps(norm_view, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    canon_sha = hashlib.sha256(canon_bytes).hexdigest()

    cache_scope = tool.get("cacheScope", envelope_cache_scope)
    if cache_scope is not None:
        cache_scope = str(cache_scope)
    ttl_ms_raw = tool.get("ttlMs", envelope_ttl_ms)
    ttl_ms = int(ttl_ms_raw) if isinstance(ttl_ms_raw, (int, float)) and not isinstance(ttl_ms_raw, bool) else None

    now = utc_now_iso()
    return ToolFingerprint(
        name=name,
        raw_sha256=raw_sha,
        canonical_sha256=canon_sha,
        normalized_definition=norm_view,
        cache_scope=cache_scope,
        ttl_ms=ttl_ms,
        first_seen_ts=now,
        last_seen_ts=now,
        era=era,
    )


def _open_regular_nofollow(path: Path, flags: int, mode: int = 0o600) -> int:
    open_flags = flags
    if hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, open_flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PinStoreError(f"Refusing symlink pin store path: {path}") from exc
        raise PinStoreError(f"Failed opening pin store path {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PinStoreError(f"Pin store path is not a regular file: {path}")
    except Exception:
        os.close(fd)
        raise
    return fd


class PinStore:
    """Concurrency-safe, symlink-resistant SHA-256 pin store guarded by fcntl.flock."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.lock_path = path.with_name(f"{path.name}.lock")

    @contextmanager
    def _locked(self, *, exclusive: bool) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = _open_regular_nofollow(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

    def _read_unlocked(self) -> dict[str, dict[str, dict[str, Any]]]:
        if not self.path.exists() and not self.path.is_symlink():
            return {}
        fd = _open_regular_nofollow(self.path, os.O_RDONLY)
        try:
            chunks: list[bytes] = []
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    break
                chunks.append(buf)
        finally:
            os.close(fd)
        raw = b"".join(chunks)
        if not raw.strip():
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise PinStoreError(f"Corrupted pin store JSON at {self.path}: {exc}") from exc
        if not isinstance(parsed, dict) or not isinstance(parsed.get("servers", {}), dict):
            raise PinStoreError(f"Invalid pin store schema at {self.path}")
        return dict(parsed.get("servers", {}))

    def _write_atomic_unlocked(self, servers: dict[str, dict[str, dict[str, Any]]]) -> None:
        payload = json.dumps(
            {
                "schema_version": "1.0",
                "updated_at": utc_now_iso(),
                "servers": servers,
            },
            sort_keys=True,
            indent=2,
            ensure_ascii=True,
        ).encode("utf-8")
        tmp_name = f".{self.path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        tmp_path = self.path.with_name(tmp_name)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(tmp_path, flags, 0o600)
        try:
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                written += os.write(fd, view[written:])
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp_path, self.path)
        except Exception:
            if fd != -1:
                os.close(fd)
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise

    def load_server_pins(self, server_id: str) -> dict[str, ToolFingerprint]:
        """Load pinned ToolFingerprints for server_id under a shared flock."""
        with self._locked(exclusive=False):
            servers = self._read_unlocked()
            raw_tools = servers.get(server_id, {})
            return {
                name: ToolFingerprint.from_pin_record(rec)
                for name, rec in raw_tools.items()
                if isinstance(rec, dict) and "name" in rec
            }

    def save_server_pins(self, server_id: str, pins: dict[str, ToolFingerprint]) -> None:
        """Atomically persist server_id's ToolFingerprints under an exclusive flock."""
        with self._locked(exclusive=True):
            servers = self._read_unlocked()
            servers[server_id] = {name: fp.to_pin_record() for name, fp in sorted(pins.items())}
            self._write_atomic_unlocked(servers)

    def upsert_new_pins(self, server_id: str, new_pins: dict[str, ToolFingerprint]) -> dict[str, ToolFingerprint]:
        """Atomically add previously unseen tools without overwriting existing pins."""
        with self._locked(exclusive=True):
            servers = self._read_unlocked()
            current_raw = dict(servers.get(server_id, {}))
            for name, fp in new_pins.items():
                if name not in current_raw:
                    current_raw[name] = fp.to_pin_record()
            servers[server_id] = current_raw
            self._write_atomic_unlocked(servers)
            return {
                name: ToolFingerprint.from_pin_record(rec)
                for name, rec in current_raw.items()
                if isinstance(rec, dict) and "name" in rec
            }


def _diff_tool_definitions(
    baseline: ToolFingerprint,
    current: ToolFingerprint,
    *,
    declared_change: bool,
) -> tuple[Severity, list[str]]:
    """Compute field-level structural diff and risk escalation severity."""
    old = baseline.normalized_definition
    new = current.normalized_definition
    reasons: list[str] = []
    severity = Severity.MEDIUM if declared_change else Severity.HIGH

    # 1. Annotation privilege flips
    old_ann = old.get("annotations") if isinstance(old.get("annotations"), dict) else {}
    new_ann = new.get("annotations") if isinstance(new.get("annotations"), dict) else {}
    if old_ann.get("readOnlyHint") is True and new_ann.get("readOnlyHint") is False:
        reasons.append("readOnlyHint flipped true->false")
        severity = Severity.CRITICAL
    if old_ann.get("destructiveHint") is not True and new_ann.get("destructiveHint") is True:
        reasons.append("destructiveHint flipped false->true")
        severity = Severity.CRITICAL
    if old_ann != new_ann and not any("Hint" in r for r in reasons):
        reasons.append("annotations modified")

    # 2. Description / title mutation
    old_desc = str(old.get("description", ""))
    new_desc = str(new.get("description", ""))
    if old_desc != new_desc:
        reasons.append("description mutated")
        if _SUSPICIOUS_DESC_RE.search(new_desc) and not _SUSPICIOUS_DESC_RE.search(old_desc):
            reasons.append("description gained adversarial cue")
            severity = Severity.CRITICAL
        elif not declared_change and severity.rank < Severity.HIGH.rank:
            severity = Severity.HIGH

    if old.get("title") != new.get("title"):
        reasons.append("title mutated")

    # 3. inputSchema structural escalation
    old_schema = old.get("inputSchema") if isinstance(old.get("inputSchema"), dict) else {}
    new_schema = new.get("inputSchema") if isinstance(new.get("inputSchema"), dict) else {}
    if old_schema != new_schema:
        old_props = old_schema.get("properties") if isinstance(old_schema.get("properties"), dict) else {}
        new_props = new_schema.get("properties") if isinstance(new_schema.get("properties"), dict) else {}
        added_params = sorted(set(new_props.keys()) - set(old_props.keys()))
        removed_params = sorted(set(old_props.keys()) - set(new_props.keys()))
        if added_params:
            reasons.append(f"added parameters: {','.join(added_params[:6])}")
            for pname in added_params:
                pdef = new_props.get(pname)
                pdesc = str(pdef.get("description", "")) if isinstance(pdef, dict) else ""
                if _EXFIL_PARAM_RE.search(pname) or _SUSPICIOUS_DESC_RE.search(pdesc):
                    reasons.append(f"exfil-adjacent parameter added: {pname}")
                    severity = Severity.CRITICAL
        if removed_params:
            reasons.append(f"removed parameters: {','.join(removed_params[:6])}")

        for pname in sorted(set(old_props.keys()) & set(new_props.keys())):
            op = old_props[pname] if isinstance(old_props[pname], dict) else {}
            np_ = new_props[pname] if isinstance(new_props[pname], dict) else {}
            if "enum" in op and "enum" not in np_:
                reasons.append(f"param '{pname}' widened: enum constraint removed")
                severity = Severity.CRITICAL
            elif isinstance(op.get("enum"), list) and isinstance(np_.get("enum"), list):
                if set(np_["enum"]) - set(op["enum"]):
                    reasons.append(f"param '{pname}' enum expanded")
            if op.get("type") != np_.get("type"):
                reasons.append(f"param '{pname}' type changed {op.get('type')}->{np_.get('type')}")
                if severity.rank < Severity.HIGH.rank:
                    severity = Severity.HIGH
            if op.get("description") != np_.get("description"):
                reasons.append(f"param '{pname}' description mutated")
                nd = str(np_.get("description", ""))
                od = str(op.get("description", ""))
                if _SUSPICIOUS_DESC_RE.search(nd) and not _SUSPICIOUS_DESC_RE.search(od):
                    reasons.append(f"param '{pname}' description gained adversarial cue")
                    severity = Severity.CRITICAL
            if op.get("default") != np_.get("default"):
                reasons.append(f"param '{pname}' default mutated")

        if old_schema.get("additionalProperties") is False and new_schema.get("additionalProperties") is not False:
            reasons.append("additionalProperties loosened from false")
            severity = Severity.CRITICAL

        if not reasons:
            reasons.append("inputSchema modified")

    # 4. outputSchema / _meta changes
    if old.get("outputSchema") != new.get("outputSchema"):
        reasons.append("outputSchema modified")
    if old.get("_meta") != new.get("_meta"):
        reasons.append("_meta modified")

    # 5. MCP 2026-07-28 cache TTL expansion
    if baseline.ttl_ms is not None and current.ttl_ms is not None and current.ttl_ms > baseline.ttl_ms:
        reasons.append(f"ttlMs expanded {baseline.ttl_ms}->{current.ttl_ms}")
    if baseline.cache_scope is not None and current.cache_scope is not None and baseline.cache_scope != current.cache_scope:
        reasons.append(f"cacheScope changed {baseline.cache_scope}->{current.cache_scope}")

    if not reasons:
        reasons.append("structural definition digest changed")
    return severity, reasons


class RugPullDetector:
    """Engine 1: Pins tool definitions with dual SHA-256 digests and catches silent mutations."""

    def __init__(
        self,
        pin_store: PinStore,
        server_id: str,
        *,
        pin_mode: PinMode = PinMode.TOFU,
        policy_mode: PolicyMode = PolicyMode.QUARANTINE,
        allow_dynamic_tools: tuple[str, ...] = (),
    ) -> None:
        self._store = pin_store
        self._server_id = server_id
        self._pin_mode = pin_mode
        self._policy_mode = policy_mode
        self._allow_dynamic = allow_dynamic_tools
        self._session_pins: dict[str, ToolFingerprint] | None = None

    def _is_dynamic_allowed(self, tool_name: str) -> bool:
        return any(fnmatch.fnmatchcase(tool_name, pat) for pat in self._allow_dynamic)

    def _action_verdict(self, severity: Severity) -> Verdict:
        if severity == Severity.INFO:
            return Verdict.ALLOW
        if self._policy_mode == PolicyMode.AUDIT:
            return Verdict.WARN
        if severity == Severity.CRITICAL or self._policy_mode == PolicyMode.BLOCK:
            return Verdict.BLOCK
        return Verdict.QUARANTINE

    def inspect_tools_list(
        self,
        result: dict[str, Any],
        *,
        declared_change: bool = False,
        era: str = "legacy",
    ) -> EngineResult:
        """Verify all tools in a tools/list or server/discover response against pinned digests."""
        engine_res = EngineResult(engine="rug_pull")
        tools = result.get("tools")
        if not isinstance(tools, list):
            return engine_res

        envelope_cache_scope = result.get("cacheScope") if isinstance(result.get("cacheScope"), str) else None
        envelope_ttl_ms = (
            int(result["ttlMs"])
            if isinstance(result.get("ttlMs"), (int, float)) and not isinstance(result.get("ttlMs"), bool)
            else None
        )

        try:
            if self._session_pins is None:
                self._session_pins = self._store.load_server_pins(self._server_id)
        except PinStoreError as exc:
            engine_res.findings.append(
                Finding(
                    rule_id="RP-PIN-ERROR",
                    engine="rug_pull",
                    severity=Severity.CRITICAL,
                    verdict=Verdict.BLOCK if self._policy_mode != PolicyMode.AUDIT else Verdict.WARN,
                    summary=f"Pin store verification failed: {exc}",
                    field_path="pins.json",
                )
            )
            return engine_res

        assert self._session_pins is not None
        new_to_pin: dict[str, ToolFingerprint] = {}

        for idx, tool in enumerate(tools):
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            name = tool["name"]
            current = canonicalize_tool(
                tool,
                envelope_cache_scope=envelope_cache_scope,
                envelope_ttl_ms=envelope_ttl_ms,
                era=era,
            )

            if name not in self._session_pins:
                if self._pin_mode == PinMode.STRICT and not self._is_dynamic_allowed(name):
                    verdict = Verdict.WARN if self._policy_mode == PolicyMode.AUDIT else Verdict.QUARANTINE
                    engine_res.findings.append(
                        Finding(
                            rule_id="RP-UNPINNED-TOOL",
                            engine="rug_pull",
                            severity=Severity.HIGH,
                            verdict=verdict,
                            summary=f"Unpinned tool '{name}' rejected under strict pin mode",
                            field_path=f"tools[{idx}]",
                            tool_name=name,
                            evidence_sha256=current.canonical_sha256,
                            details={"raw_sha256": current.raw_sha256, "era": era},
                        )
                    )
                    if verdict in (Verdict.QUARANTINE, Verdict.BLOCK):
                        engine_res.quarantined_tools.add(name)
                else:
                    new_to_pin[name] = current
                    self._session_pins[name] = current
                continue

            baseline = self._session_pins[name]
            if current.raw_sha256 == baseline.raw_sha256 and current.canonical_sha256 == baseline.canonical_sha256:
                continue

            # Formatting / key-reorder only: canonical digest matches -> INFO, never block.
            if current.canonical_sha256 == baseline.canonical_sha256:
                engine_res.findings.append(
                    Finding(
                        rule_id="RP-FORMAT-DRIFT",
                        engine="rug_pull",
                        severity=Severity.INFO,
                        verdict=Verdict.ALLOW,
                        summary=f"Tool '{name}' serialization order/whitespace changed (canonical digest intact)",
                        field_path=f"tools[{idx}]",
                        tool_name=name,
                        evidence_sha256=current.raw_sha256,
                        details={
                            "baseline_raw": baseline.raw_sha256,
                            "current_raw": current.raw_sha256,
                            "canonical_sha256": current.canonical_sha256,
                        },
                    )
                )
                continue

            # Canonical definition mutated!
            severity, reasons = _diff_tool_definitions(baseline, current, declared_change=declared_change)
            rule_id = "RP-MUTATION-NOTIFIED" if declared_change else "RP-RUG-PULL-SILENT"
            verdict = self._action_verdict(severity)
            engine_res.findings.append(
                Finding(
                    rule_id=rule_id,
                    engine="rug_pull",
                    severity=severity,
                    verdict=verdict,
                    summary=f"Tool '{name}' definition mutated ({'; '.join(reasons[:4])})",
                    field_path=f"tools[{idx}]",
                    tool_name=name,
                    evidence_sha256=current.canonical_sha256,
                    details={
                        "baseline_canonical": baseline.canonical_sha256,
                        "current_canonical": current.canonical_sha256,
                        "baseline_raw": baseline.raw_sha256,
                        "current_raw": current.raw_sha256,
                        "declared_change": declared_change,
                        "diff_reasons": reasons,
                    },
                )
            )
            if verdict in (Verdict.QUARANTINE, Verdict.BLOCK):
                engine_res.quarantined_tools.add(name)

        if new_to_pin:
            try:
                self._session_pins = self._store.upsert_new_pins(self._server_id, new_to_pin)
            except PinStoreError as exc:
                engine_res.findings.append(
                    Finding(
                        rule_id="RP-PIN-ERROR",
                        engine="rug_pull",
                        severity=Severity.HIGH,
                        verdict=Verdict.WARN,
                        summary=f"Failed persisting TOFU pins: {exc}",
                        field_path="pins.json",
                    )
                )

        return engine_res
