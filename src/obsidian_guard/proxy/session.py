"""Collision-proof request correlator, protocol-era tracker, and quarantine registry."""

from __future__ import annotations

import hashlib
import time
from typing import Any

from obsidian_guard.config import DEFAULT_PENDING_MAX_ENTRIES, DEFAULT_PENDING_TTL_SECONDS
from obsidian_guard.models.events import (
    CorrelationKey,
    Direction,
    JsonRpcId,
    PendingRequest,
    make_correlation_key,
)


def _digest_params(params: Any) -> str | None:
    if params is None:
        return None
    raw = repr(params).encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()[:16]


class SessionState:
    """Tracks in-flight requests, protocol era, tool cache metadata, and quarantined tools."""

    def __init__(
        self,
        *,
        pending_ttl_seconds: float = DEFAULT_PENDING_TTL_SECONDS,
        pending_max_entries: int = DEFAULT_PENDING_MAX_ENTRIES,
    ) -> None:
        self._pending_ttl_ns = int(pending_ttl_seconds * 1_000_000_000)
        self._pending_max_entries = pending_max_entries
        self._pending: dict[CorrelationKey, PendingRequest] = {}
        self.quarantined_tools: dict[str, set[str]] = {}
        self.known_tools: set[str] = set()
        self.tool_cache_meta: dict[str, dict[str, Any]] = {}
        self.tools_dirty: bool = False
        self.protocol_era: str = "legacy"
        self.negotiated_protocol_version: str | None = None
        self.expired_pending_count: int = 0
        self.evicted_pending_count: int = 0
        self.last_list_changed_ns: int | None = None

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def mark_tools_dirty(self) -> None:
        """Record a server-emitted notifications/tools/list_changed notification."""
        self.tools_dirty = True
        self.last_list_changed_ns = time.monotonic_ns()

    def consume_tools_dirty(self) -> bool:
        """Read and clear the dirty flag once the refreshed tools/list or discover arrives."""
        was_dirty = self.tools_dirty
        self.tools_dirty = False
        return was_dirty

    def observe_era_from_method(self, method: str) -> None:
        """Detect MCP 2026-07-28 stateless discovery vs legacy initialize handshake."""
        if method == "server/discover":
            self.protocol_era = "2026-07-28"

    def observe_era_from_result(self, result: Any) -> None:
        """Detect MCP 2026-07-28 result envelopes (input_required, cacheScope, ttlMs)."""
        if not isinstance(result, dict):
            return
        if "protocolVersion" in result and isinstance(result["protocolVersion"], str):
            self.negotiated_protocol_version = result["protocolVersion"]
            if result["protocolVersion"] >= "2026-":
                self.protocol_era = "2026-07-28"
        if result.get("resultType") == "input_required" or "cacheScope" in result or "ttlMs" in result:
            self.protocol_era = "2026-07-28"

    def record_tool_cache_meta(self, tool_name: str, cache_scope: str | None, ttl_ms: int | None) -> None:
        """Track cacheScope and ttlMs (MCP 2026-07-28) for a tool."""
        if cache_scope is not None or ttl_ms is not None:
            self.protocol_era = "2026-07-28"
            self.tool_cache_meta[tool_name] = {
                "cacheScope": cache_scope,
                "ttlMs": ttl_ms,
            }

    def register_request(
        self,
        direction: Direction,
        req_id: JsonRpcId,
        method: str,
        params: Any = None,
        *,
        t_sent_ns: int | None = None,
    ) -> PendingRequest:
        """Track an in-flight request under (direction, type(req_id).__name__, req_id)."""
        now_ns = time.monotonic_ns() if t_sent_ns is None else t_sent_ns
        self._sweep_expired(now_ns)
        if len(self._pending) >= self._pending_max_entries:
            oldest_key = min(self._pending, key=lambda k: self._pending[k].t_sent_ns)
            del self._pending[oldest_key]
            self.evicted_pending_count += 1

        self.observe_era_from_method(method)
        key = make_correlation_key(direction, req_id)
        tool_name: str | None = None
        resource_uri: str | None = None
        if isinstance(params, dict):
            if method == "tools/call" and isinstance(params.get("name"), str):
                tool_name = params["name"]
            elif method == "resources/read" and isinstance(params.get("uri"), str):
                resource_uri = params["uri"]
            elif method == "prompts/get" and isinstance(params.get("name"), str):
                tool_name = params["name"]

        req = PendingRequest(
            key=key,
            direction=direction,
            req_id=req_id,
            method=method,
            t_sent_ns=now_ns,
            tool_name=tool_name,
            params_digest=_digest_params(params),
            resource_uri=resource_uri,
        )
        self._pending[key] = req
        return req

    def pop_request_for_response(
        self,
        response_direction: Direction,
        req_id: JsonRpcId,
    ) -> PendingRequest | None:
        """Pop the matching request sent in the opposite direction of this response."""
        origin = (
            Direction.HOST_TO_SERVER
            if response_direction is Direction.SERVER_TO_HOST
            else Direction.SERVER_TO_HOST
        )
        key = make_correlation_key(origin, req_id)
        return self._pending.pop(key, None)

    def quarantine_tool(self, tool_name: str, finding_ids: list[str] | set[str]) -> None:
        """Record a stripped/poisoned tool so subsequent tools/call requests are auto-blocked."""
        bucket = self.quarantined_tools.setdefault(tool_name, set())
        bucket.update(finding_ids)

    def is_tool_quarantined(self, tool_name: str) -> bool:
        """Return True if the tool was previously stripped or flagged for quarantine."""
        return tool_name in self.quarantined_tools

    def get_quarantine_ids(self, tool_name: str) -> list[str]:
        """Return sorted finding IDs associated with a quarantined tool."""
        return sorted(self.quarantined_tools.get(tool_name, set()))

    def clear_quarantine(self, tool_name: str) -> None:
        """Explicitly remove a tool from quarantine (e.g., after verified clean re-pin)."""
        self.quarantined_tools.pop(tool_name, None)

    def _sweep_expired(self, now_ns: int) -> None:
        cutoff = now_ns - self._pending_ttl_ns
        stale = [k for k, v in self._pending.items() if v.t_sent_ns < cutoff]
        for key in stale:
            del self._pending[key]
            self.expired_pending_count += 1
