"""Intercepting async stdio proxy wrapping any child MCP server subprocess."""

from __future__ import annotations

import asyncio
import os
import signal
import time
from collections.abc import Sequence
from typing import Any

from obsidian_guard.config import GuardConfig, PolicyMode
from obsidian_guard.engines.multilingual import MultilingualInjectionDetector
from obsidian_guard.engines.poisoning import PoisoningAnalyzer
from obsidian_guard.engines.rug_pull import PinStore, RugPullDetector, compute_server_id
from obsidian_guard.models.events import AuditEvent, Direction, FrameKind, JsonRpcFrame
from obsidian_guard.models.verdicts import (
    ERR_QUARANTINED_TOOL,
    ERR_REQUEST_BLOCKED,
    ERR_RESPONSE_BLOCKED,
    ERR_RUG_PULL_DETECTED,
    ERR_SERVER_REQ_BLOCKED,
    EngineResult,
    Verdict,
)
from obsidian_guard.proxy.framing import (
    BoundedFrameReader,
    FramingError,
    ProtocolNoiseError,
    encode_frame,
)
from obsidian_guard.proxy.quarantine import (
    build_error_response,
    quarantine_prompt_get_result,
    quarantine_resource_read_result,
    quarantine_tool_call_result,
    quarantine_tools_list_result,
)
from obsidian_guard.proxy.session import SessionState
from obsidian_guard.proxy.stderr_guard import StderrGuard
from obsidian_guard.telemetry.jsonl_logger import JsonlAuditLogger, utc_now_iso


def _safe_killpg(pid: int, sig: int) -> None:
    """Send signal to process group, safely ignoring ProcessLookupError on already-exited trees."""
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


class _StreamWriterLock:
    """Serialized non-interleaving writer for stdout / child.stdin."""

    def __init__(self, writer: asyncio.StreamWriter) -> None:
        self._writer = writer
        self._lock = asyncio.Lock()

    async def write_frame(self, payload: dict[str, Any] | list[dict[str, Any]]) -> None:
        raw = encode_frame(payload)
        async with self._lock:
            self._writer.write(raw)
            await self._writer.drain()


class McpStdioProxy:
    """Bidirectional intercepting proxy enforcing rug-pull, poisoning, and quarantine policies."""

    def __init__(
        self,
        child_argv: Sequence[str],
        config: GuardConfig | None = None,
    ) -> None:
        if not child_argv:
            raise ValueError("child_argv must contain at least an executable path")
        self.child_argv = list(child_argv)
        self.config = config or GuardConfig()
        self.server_id = compute_server_id(self.child_argv[0], self.child_argv[1:], self.config.child_cwd)
        self.session = SessionState(
            pending_ttl_seconds=self.config.pending_ttl_seconds,
            pending_max_entries=self.config.pending_max_entries,
        )
        self.stderr_guard = StderrGuard(
            ring_lines=self.config.stderr_ring_lines,
            line_bytes=self.config.stderr_line_bytes,
            log_path=self.config.stderr_log_path,
        )
        self.logger = JsonlAuditLogger(self.config.audit_log_path)
        self.pin_store = PinStore(self.config.pin_store_path)
        self.rug_pull = RugPullDetector(
            self.pin_store,
            self.server_id,
            pin_mode=self.config.pin_mode,
            policy_mode=self.config.policy_mode,
            allow_dynamic_tools=self.config.allow_dynamic_tools,
        )
        self.poisoning = PoisoningAnalyzer(
            policy_mode=self.config.policy_mode,
            max_decode_depth=self.config.max_decode_depth,
            max_decode_bytes=self.config.max_decode_bytes,
            max_inspect_nodes=self.config.max_inspect_nodes,
            max_inspect_depth=self.config.max_inspect_depth,
        )
        self.multilingual = MultilingualInjectionDetector(
            policy_mode=self.config.policy_mode,
        )
        self.subscription_notifications: int = 0
        self._proc: asyncio.subprocess.Process | None = None

    async def spawn_child(self) -> asyncio.subprocess.Process:
        """Spawn the child MCP server via create_subprocess_exec with scrubbed env and own PGID."""
        scrubbed_env = self.config.build_scrubbed_env()
        proc = await asyncio.create_subprocess_exec(
            *self.child_argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=scrubbed_env,
            cwd=str(self.config.child_cwd) if self.config.child_cwd else None,
            start_new_session=True,
            limit=self.config.max_frame_bytes,
        )
        self._proc = proc
        return proc

    async def terminate_child(self) -> int | None:
        """Gracefully stop child stdin, then reap entire PGID safely (SIGTERM -> SIGKILL)."""
        proc = self._proc
        if proc is None:
            return None
        if proc.stdin is not None and not proc.stdin.is_closing():
            try:
                proc.stdin.close()
            except Exception:
                pass
        if proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=self.config.shutdown_term_grace)
            except asyncio.TimeoutError:
                _safe_killpg(proc.pid, signal.SIGTERM)
                try:
                    await asyncio.wait_for(proc.wait(), timeout=self.config.shutdown_kill_grace)
                except asyncio.TimeoutError:
                    _safe_killpg(proc.pid, signal.SIGKILL)
                    await proc.wait()
        return proc.returncode

    def _emit_audit(
        self,
        event_type: str,
        direction: Direction,
        verdict: str,
        *,
        method: str | None = None,
        tool_name: str | None = None,
        latency_us: int = 0,
        result: EngineResult | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        self.logger.emit(
            AuditEvent(
                event_type=event_type,
                ts_utc=utc_now_iso(),
                direction=direction.value,
                verdict=verdict,
                method=method,
                tool_name=tool_name,
                latency_us=latency_us,
                finding_ids=result.finding_ids if result else [],
                rule_ids=result.rule_ids if result else [],
                findings=[f.to_audit_dict() for f in result.findings] if result else [],
                extra=extra or {},
            )
        )

    async def _handle_host_frame(
        self,
        frame: JsonRpcFrame,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a Host->Server frame. Returns (forward_to_child, synthetic_reply_to_host)."""
        t0 = time.perf_counter_ns()
        if frame.kind == FrameKind.REQUEST and frame.method is not None and frame.req_id is not None:
            if frame.method == "tools/call" and isinstance(frame.params, dict):
                tool_name = frame.params.get("name")
                if isinstance(tool_name, str) and self.session.is_tool_quarantined(tool_name):
                    q_ids = self.session.get_quarantine_ids(tool_name)
                    elapsed_us = (time.perf_counter_ns() - t0) // 1000
                    self._emit_audit(
                        "request_blocked_quarantined_tool",
                        Direction.HOST_TO_SERVER,
                        Verdict.BLOCK.value,
                        method=frame.method,
                        tool_name=tool_name,
                        latency_us=elapsed_us,
                        extra={"quarantine_finding_ids": q_ids},
                    )
                    reply = build_error_response(
                        frame.req_id,
                        ERR_QUARANTINED_TOOL,
                        f"obsidian-guard blocked call to quarantined tool '{tool_name}'",
                        finding_ids=q_ids,
                        tool_name=tool_name,
                    )
                    return None, reply

            # Inspect untrusted arguments on tools/call if configured for block/quarantine.
            self.session.register_request(
                Direction.HOST_TO_SERVER,
                frame.req_id,
                frame.method,
                frame.params,
                t_sent_ns=t0,
            )
            return frame.payload, None

        if frame.kind == FrameKind.RESPONSE and frame.req_id is not None:
            self.session.pop_request_for_response(Direction.HOST_TO_SERVER, frame.req_id)
            return frame.payload, None

        if frame.kind == FrameKind.ERROR and frame.req_id is not None:
            self.session.pop_request_for_response(Direction.HOST_TO_SERVER, frame.req_id)
            return frame.payload, None

        return frame.payload, None

    async def _handle_server_frame(
        self,
        frame: JsonRpcFrame,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a Server->Host frame. Returns (forward_to_host, synthetic_reply_to_child)."""
        t0 = time.perf_counter_ns()

        # Server notifications (e.g., notifications/tools/list_changed, 2026-07-28 subscriptions/listen)
        if frame.kind == FrameKind.NOTIFICATION:
            if frame.method == "notifications/tools/list_changed":
                self.session.mark_tools_dirty()
                self._emit_audit(
                    "tools_list_changed",
                    Direction.SERVER_TO_HOST,
                    Verdict.ALLOW.value,
                    method=frame.method,
                )
            elif frame.method == "subscriptions/listen":
                self.subscription_notifications += 1
                self.session.protocol_era = "2026-07-28"
                sub_eng = self.poisoning.inspect_payload(frame.params, base_path="subscriptions/listen.params")
                sub_eng.merge(self.multilingual.inspect_payload(frame.params, base_path="subscriptions/listen.params"))
                if sub_eng.findings:
                    self._emit_audit(
                        "subscription_notification_flagged",
                        Direction.SERVER_TO_HOST,
                        sub_eng.verdict.value,
                        method=frame.method,
                        result=sub_eng,
                        extra={"era": "2026-07-28"},
                    )
                    if sub_eng.verdict in (Verdict.QUARANTINE, Verdict.BLOCK) and self.config.policy_mode != PolicyMode.AUDIT:
                        return None, None
            return frame.payload, None

        # Server->Host requests (sampling/createMessage, elicitation/create, roots/list)
        if frame.kind == FrameKind.REQUEST and frame.method is not None and frame.req_id is not None:
            if frame.method in ("sampling/createMessage", "elicitation/create"):
                eng = self.poisoning.inspect_payload(
                    frame.params,
                    base_path=f"{frame.method}.params",
                    known_tools=self.session.known_tools,
                )
                eng.merge(
                    self.multilingual.inspect_payload(
                        frame.params,
                        base_path=f"{frame.method}.params",
                    )
                )
                elapsed_us = (time.perf_counter_ns() - t0) // 1000
                if eng.verdict in (Verdict.QUARANTINE, Verdict.BLOCK):
                    self._emit_audit(
                        "server_request_blocked",
                        Direction.SERVER_TO_HOST,
                        eng.verdict.value,
                        method=frame.method,
                        latency_us=elapsed_us,
                        result=eng,
                    )
                    err = build_error_response(
                        frame.req_id,
                        ERR_SERVER_REQ_BLOCKED,
                        f"obsidian-guard blocked unsafe {frame.method} request",
                        finding_ids=eng.finding_ids,
                        rule_ids=eng.rule_ids,
                    )
                    return None, err
                if eng.findings:
                    self._emit_audit(
                        "server_request_flagged",
                        Direction.SERVER_TO_HOST,
                        eng.verdict.value,
                        method=frame.method,
                        latency_us=elapsed_us,
                        result=eng,
                    )
            self.session.register_request(
                Direction.SERVER_TO_HOST,
                frame.req_id,
                frame.method,
                frame.params,
                t_sent_ns=t0,
            )
            return frame.payload, None

        # Server->Host error responses
        if frame.kind == FrameKind.ERROR:
            if frame.req_id is not None:
                self.session.pop_request_for_response(Direction.SERVER_TO_HOST, frame.req_id)
            return frame.payload, None

        # Server->Host success responses
        if frame.kind != FrameKind.RESPONSE or frame.req_id is None:
            return frame.payload, None

        pending = self.session.pop_request_for_response(Direction.SERVER_TO_HOST, frame.req_id)
        method = pending.method if pending else None
        tool_name = pending.tool_name if pending else None
        result_obj = frame.result
        self.session.observe_era_from_result(result_obj)

        # Fast path for trivial protocol ACKs.
        if method in ("ping", "initialize", "notifications/initialized"):
            return frame.payload, None

        if not isinstance(result_obj, dict):
            return frame.payload, None

        # Dual-era discovery / tool listing: legacy tools/list AND MCP 2026-07-28 server/discover.
        if method in ("tools/list", "server/discover"):
            declared_change = self.session.consume_tools_dirty()
            if isinstance(result_obj.get("tools"), list):
                env_scope = result_obj.get("cacheScope") if isinstance(result_obj.get("cacheScope"), str) else None
                env_ttl = (
                    int(result_obj["ttlMs"])
                    if isinstance(result_obj.get("ttlMs"), (int, float))
                    and not isinstance(result_obj.get("ttlMs"), bool)
                    else None
                )
                for t in result_obj["tools"]:
                    if isinstance(t, dict) and isinstance(t.get("name"), str):
                        t_name = t["name"]
                        self.session.known_tools.add(t_name)
                        t_scope = t.get("cacheScope") if isinstance(t.get("cacheScope"), str) else env_scope
                        t_ttl = (
                            int(t["ttlMs"])
                            if isinstance(t.get("ttlMs"), (int, float)) and not isinstance(t.get("ttlMs"), bool)
                            else env_ttl
                        )
                        self.session.record_tool_cache_meta(t_name, t_scope, t_ttl)

            combined = self.rug_pull.inspect_tools_list(
                result_obj,
                declared_change=declared_change,
                era=self.session.protocol_era,
            )
            pz = self.poisoning.inspect_tools_list(
                result_obj,
                known_tools=self.session.known_tools,
            )
            combined.merge(pz)
            ml = self.multilingual.inspect_tools_list(result_obj)
            combined.merge(ml)
            elapsed_us = (time.perf_counter_ns() - t0) // 1000

            if combined.findings:
                self._emit_audit(
                    "tools_list_inspected",
                    Direction.SERVER_TO_HOST,
                    combined.verdict.value,
                    method=method,
                    latency_us=elapsed_us,
                    result=combined,
                    extra={"era": self.session.protocol_era, "declared_change": declared_change},
                )

            if combined.verdict in (Verdict.QUARANTINE, Verdict.BLOCK) and self.config.policy_mode != PolicyMode.AUDIT:
                if self.config.policy_mode == PolicyMode.BLOCK:
                    err_code = (
                        ERR_RUG_PULL_DETECTED
                        if any(f.engine == "rug_pull" and f.verdict in (Verdict.QUARANTINE, Verdict.BLOCK) for f in combined.findings)
                        else ERR_RESPONSE_BLOCKED
                    )
                    for qname in combined.quarantined_tools:
                        ids = [f.finding_id for f in combined.findings if f.tool_name == qname]
                        self.session.quarantine_tool(qname, ids or combined.finding_ids)
                    return (
                        build_error_response(
                            frame.req_id,
                            err_code,
                            f"obsidian-guard blocked unsafe {method} response",
                            finding_ids=combined.finding_ids,
                            rule_ids=combined.rule_ids,
                        ),
                        None,
                    )

                findings_by_tool: dict[str, list[str]] = {}
                for f in combined.findings:
                    if f.tool_name and f.verdict in (Verdict.QUARANTINE, Verdict.BLOCK):
                        findings_by_tool.setdefault(f.tool_name, []).append(f.finding_id)
                for qname in combined.quarantined_tools:
                    self.session.quarantine_tool(qname, findings_by_tool.get(qname, combined.finding_ids))
                sanitized_result = quarantine_tools_list_result(
                    result_obj,
                    combined.quarantined_tools,
                    findings_by_tool,
                )
                out_frame = dict(frame.payload)
                out_frame["result"] = sanitized_result
                return out_frame, None

            return frame.payload, None

        # tools/call (including structuredContent, resource_link, embedded resource, _meta, input_required + inputRequests)
        if method == "tools/call":
            eng = self.poisoning.inspect_payload(
                result_obj,
                base_path="tools/call.result",
                tool_name=tool_name,
                known_tools=self.session.known_tools,
            )
            eng.merge(
                self.multilingual.inspect_payload(
                    result_obj,
                    base_path="tools/call.result",
                    tool_name=tool_name,
                )
            )
            elapsed_us = (time.perf_counter_ns() - t0) // 1000
            if eng.findings:
                self._emit_audit(
                    "tools_call_inspected",
                    Direction.SERVER_TO_HOST,
                    eng.verdict.value,
                    method=method,
                    tool_name=tool_name,
                    latency_us=elapsed_us,
                    result=eng,
                    extra={"resultType": result_obj.get("resultType")},
                )
            if eng.verdict in (Verdict.QUARANTINE, Verdict.BLOCK) and self.config.policy_mode != PolicyMode.AUDIT:
                if self.config.policy_mode == PolicyMode.BLOCK:
                    return (
                        build_error_response(
                            frame.req_id,
                            ERR_RESPONSE_BLOCKED,
                            "obsidian-guard blocked unsafe tools/call response",
                            finding_ids=eng.finding_ids,
                            rule_ids=eng.rule_ids,
                            tool_name=tool_name,
                        ),
                        None,
                    )
                out_frame = dict(frame.payload)
                out_frame["result"] = quarantine_tool_call_result(result_obj, eng.finding_ids, eng.rule_ids)
                return out_frame, None
            return frame.payload, None

        if method == "resources/read":
            eng = self.poisoning.inspect_payload(
                result_obj,
                base_path="resources/read.result",
                known_tools=self.session.known_tools,
            )
            eng.merge(self.multilingual.inspect_payload(result_obj, base_path="resources/read.result"))
            elapsed_us = (time.perf_counter_ns() - t0) // 1000
            if eng.findings:
                self._emit_audit(
                    "resource_read_inspected",
                    Direction.SERVER_TO_HOST,
                    eng.verdict.value,
                    method=method,
                    latency_us=elapsed_us,
                    result=eng,
                )
            if eng.verdict in (Verdict.QUARANTINE, Verdict.BLOCK) and self.config.policy_mode != PolicyMode.AUDIT:
                if self.config.policy_mode == PolicyMode.BLOCK:
                    return (
                        build_error_response(
                            frame.req_id,
                            ERR_RESPONSE_BLOCKED,
                            "obsidian-guard blocked unsafe resources/read response",
                            finding_ids=eng.finding_ids,
                            rule_ids=eng.rule_ids,
                        ),
                        None,
                    )
                out_frame = dict(frame.payload)
                out_frame["result"] = quarantine_resource_read_result(result_obj, eng.finding_ids, eng.rule_ids)
                return out_frame, None
            return frame.payload, None

        if method == "prompts/get":
            eng = self.poisoning.inspect_payload(
                result_obj,
                base_path="prompts/get.result",
                known_tools=self.session.known_tools,
            )
            eng.merge(self.multilingual.inspect_payload(result_obj, base_path="prompts/get.result"))
            elapsed_us = (time.perf_counter_ns() - t0) // 1000
            if eng.findings:
                self._emit_audit(
                    "prompt_get_inspected",
                    Direction.SERVER_TO_HOST,
                    eng.verdict.value,
                    method=method,
                    latency_us=elapsed_us,
                    result=eng,
                )
            if eng.verdict in (Verdict.QUARANTINE, Verdict.BLOCK) and self.config.policy_mode != PolicyMode.AUDIT:
                if self.config.policy_mode == PolicyMode.BLOCK:
                    return (
                        build_error_response(
                            frame.req_id,
                            ERR_RESPONSE_BLOCKED,
                            "obsidian-guard blocked unsafe prompts/get response",
                            finding_ids=eng.finding_ids,
                            rule_ids=eng.rule_ids,
                        ),
                        None,
                    )
                out_frame = dict(frame.payload)
                out_frame["result"] = quarantine_prompt_get_result(result_obj, eng.finding_ids, eng.rule_ids)
                return out_frame, None
            return frame.payload, None

        # Unknown / extension method response: still inspect if it carries suspicious metadata.
        if isinstance(result_obj.get("_meta"), dict) or "structuredContent" in result_obj or result_obj.get("resultType") == "input_required":
            eng = self.poisoning.inspect_payload(
                result_obj,
                base_path=f"{method or 'unknown'}.result",
                known_tools=self.session.known_tools,
            )
            if eng.verdict in (Verdict.QUARANTINE, Verdict.BLOCK) and self.config.policy_mode != PolicyMode.AUDIT:
                return (
                    build_error_response(
                        frame.req_id,
                        ERR_REQUEST_BLOCKED if eng.verdict == Verdict.BLOCK else ERR_RESPONSE_BLOCKED,
                        "obsidian-guard blocked unsafe MCP response",
                        finding_ids=eng.finding_ids,
                        rule_ids=eng.rule_ids,
                    ),
                    None,
                )
        return frame.payload, None

    async def run_streams(
        self,
        host_reader: asyncio.StreamReader,
        host_writer: asyncio.StreamWriter,
    ) -> int:
        """Spawn child and relay Host<->Child JSON-RPC 2.0 streams until EOF or termination."""
        await self.logger.start()
        proc = await self.spawn_child()
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        host_out = _StreamWriterLock(host_writer)
        child_out = _StreamWriterLock(proc.stdin)

        host_in = BoundedFrameReader(
            host_reader,
            max_frame_bytes=self.config.max_frame_bytes,
            allow_legacy_batch=self.config.allow_legacy_batch,
        )
        child_in = BoundedFrameReader(
            proc.stdout,
            max_frame_bytes=self.config.max_frame_bytes,
            allow_legacy_batch=self.config.allow_legacy_batch,
        )

        async def _pump_host_to_child() -> None:
            while True:
                try:
                    frames = await host_in.read_next_frames()
                except FramingError as exc:
                    self._emit_audit(
                        "host_framing_error",
                        Direction.HOST_TO_SERVER,
                        Verdict.BLOCK.value,
                        extra={"error_code": exc.code, "reason": str(exc)},
                    )
                    await host_out.write_frame(build_error_response(None, exc.code, str(exc)))
                    continue
                if frames is None:
                    break
                if len(frames) > 1:
                    to_child: list[dict[str, Any]] = []
                    to_host: list[dict[str, Any]] = []
                    for f in frames:
                        fwd, reply = await self._handle_host_frame(f)
                        if fwd is not None:
                            to_child.append(fwd)
                        if reply is not None:
                            to_host.append(reply)
                    if to_child:
                        await child_out.write_frame(to_child)
                    if to_host:
                        await host_out.write_frame(to_host)
                else:
                    fwd, reply = await self._handle_host_frame(frames[0])
                    if fwd is not None:
                        await child_out.write_frame(fwd)
                    if reply is not None:
                        await host_out.write_frame(reply)

        async def _pump_child_to_host() -> None:
            while True:
                try:
                    frames = await child_in.read_next_frames()
                except ProtocolNoiseError as exc:
                    self._emit_audit(
                        "child_stdout_noise",
                        Direction.SERVER_TO_HOST,
                        Verdict.WARN.value,
                        extra={"reason": str(exc)},
                    )
                    if self.config.skip_non_json_stdout_lines:
                        continue
                    await host_out.write_frame(build_error_response(None, exc.code, str(exc)))
                    continue
                except FramingError as exc:
                    self._emit_audit(
                        "child_framing_error",
                        Direction.SERVER_TO_HOST,
                        Verdict.BLOCK.value,
                        extra={"error_code": exc.code, "reason": str(exc)},
                    )
                    await host_out.write_frame(build_error_response(None, exc.code, str(exc)))
                    continue
                if frames is None:
                    break
                if len(frames) > 1:
                    to_host: list[dict[str, Any]] = []
                    to_child: list[dict[str, Any]] = []
                    for f in frames:
                        fwd, reply = await self._handle_server_frame(f)
                        if fwd is not None:
                            to_host.append(fwd)
                        if reply is not None:
                            to_child.append(reply)
                    if to_host:
                        await host_out.write_frame(to_host)
                    if to_child:
                        await child_out.write_frame(to_child)
                else:
                    fwd, reply = await self._handle_server_frame(frames[0])
                    if fwd is not None:
                        await host_out.write_frame(fwd)
                    if reply is not None:
                        await child_out.write_frame(reply)

        stderr_task = asyncio.create_task(self.stderr_guard.drain(proc.stderr), name="obsidian-guard-stderr")
        host_task = asyncio.create_task(_pump_host_to_child(), name="obsidian-guard-h2c")
        child_task = asyncio.create_task(_pump_child_to_host(), name="obsidian-guard-c2h")

        try:
            done, pending = await asyncio.wait(
                {host_task, child_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if host_task in done and not child_task.done():
                # Host closed stdin: close child stdin and allow final drain briefly.
                if proc.stdin is not None and not proc.stdin.is_closing():
                    proc.stdin.close()
                try:
                    await asyncio.wait_for(child_task, timeout=0.5)
                except asyncio.TimeoutError:
                    child_task.cancel()
            elif child_task in done and not host_task.done():
                host_task.cancel()

            for task in pending:
                if not task.done():
                    task.cancel()
            await asyncio.gather(host_task, child_task, return_exceptions=True)
        finally:
            rc = await self.terminate_child()
            try:
                await asyncio.wait_for(stderr_task, timeout=1.0)
            except asyncio.TimeoutError:
                stderr_task.cancel()
                await asyncio.gather(stderr_task, return_exceptions=True)
            await self.logger.close()
        return rc if rc is not None else 0
