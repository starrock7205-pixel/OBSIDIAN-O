"""Protocol frame, correlation key, tool fingerprint, and audit event models."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

JsonRpcId = str | int | float
# Keyed by (direction, type(req_id).__name__, req_id) to prevent 1 == 1.0 and cross-namespace collisions.
CorrelationKey = tuple[str, str, str | int | float]


class Direction(str, Enum):
    """Message direction across the intercepting stdio proxy."""

    HOST_TO_SERVER = "host_to_server"
    SERVER_TO_HOST = "server_to_host"


class FrameKind(str, Enum):
    """JSON-RPC 2.0 frame classification."""

    REQUEST = "request"
    NOTIFICATION = "notification"
    RESPONSE = "response"
    ERROR = "error"


def make_correlation_key(direction: Direction | str, req_id: JsonRpcId) -> CorrelationKey:
    """Construct a collision-proof correlation key distinguishing int/float/str and direction."""
    dir_val = direction.value if isinstance(direction, Direction) else str(direction)
    return (dir_val, type(req_id).__name__, req_id)


@dataclass(slots=True)
class JsonRpcFrame:
    """Validated JSON-RPC 2.0 message wrapper."""

    kind: FrameKind
    payload: dict[str, Any]
    raw_bytes: bytes = b""
    req_id: JsonRpcId | None = None
    method: str | None = None
    is_batch_member: bool = False

    @property
    def params(self) -> Any:
        return self.payload.get("params")

    @property
    def result(self) -> Any:
        return self.payload.get("result")


@dataclass(slots=True)
class PendingRequest:
    """In-flight request tracked so responses can be correlated back to their method."""

    key: CorrelationKey
    direction: Direction
    req_id: JsonRpcId
    method: str
    t_sent_ns: int
    tool_name: str | None = None
    params_digest: str | None = None
    resource_uri: str | None = None


@dataclass(slots=True)
class ToolFingerprint:
    """Dual cryptographic fingerprint and cache metadata for a single MCP tool definition."""

    name: str
    raw_sha256: str
    canonical_sha256: str
    normalized_definition: dict[str, Any]
    cache_scope: str | None = None
    ttl_ms: int | None = None
    first_seen_ts: str = ""
    last_seen_ts: str = ""
    era: str = "legacy"

    def to_pin_record(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "raw_sha256": self.raw_sha256,
            "canonical_sha256": self.canonical_sha256,
            "definition": self.normalized_definition,
            "cache_scope": self.cache_scope,
            "ttl_ms": self.ttl_ms,
            "first_seen_ts": self.first_seen_ts,
            "last_seen_ts": self.last_seen_ts,
            "era": self.era,
        }

    @classmethod
    def from_pin_record(cls, data: dict[str, Any]) -> ToolFingerprint:
        return cls(
            name=str(data["name"]),
            raw_sha256=str(data["raw_sha256"]),
            canonical_sha256=str(data["canonical_sha256"]),
            normalized_definition=dict(data.get("definition", {})),
            cache_scope=data.get("cache_scope"),
            ttl_ms=data.get("ttl_ms"),
            first_seen_ts=str(data.get("first_seen_ts", "")),
            last_seen_ts=str(data.get("last_seen_ts", "")),
            era=str(data.get("era", "legacy")),
        )


@dataclass(slots=True)
class AuditEvent:
    """Structured out-of-band JSONL event record."""

    event_type: str
    ts_utc: str
    direction: str
    verdict: str
    method: str | None = None
    tool_name: str | None = None
    latency_us: int = 0
    finding_ids: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "type": self.event_type,
            "ts_utc": self.ts_utc,
            "direction": self.direction,
            "verdict": self.verdict,
            "method": self.method,
            "tool_name": self.tool_name,
            "latency_us": self.latency_us,
            "finding_ids": self.finding_ids,
            "rule_ids": self.rule_ids,
            "findings": self.findings,
        }
        if self.extra:
            doc["meta"] = self.extra
        return doc
