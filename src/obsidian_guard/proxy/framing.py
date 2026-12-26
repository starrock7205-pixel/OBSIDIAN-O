"""Bounded newline-delimited JSON-RPC 2.0 framing for dual-era MCP stdio transport.

Supports:
- Legacy MCP (2024-11-05 .. 2025-11-25) and Current MCP (2026-07-28)
- 16 MiB default frame cap without relying on asyncio.StreamReader.readline()'s 64 KiB limit
- Optional orjson fast path with pure-stdlib json fallback
- JSON-RPC batch arrays disabled by default (re-enabled only with allow_legacy_batch=True)
"""

from __future__ import annotations

import asyncio
import json
import math
from typing import Any

from obsidian_guard.config import DEFAULT_MAX_FRAME_BYTES
from obsidian_guard.models.events import FrameKind, JsonRpcFrame, JsonRpcId
from obsidian_guard.models.verdicts import (
    ERR_BATCH_DISABLED,
    ERR_MALFORMED_FRAME,
    ERR_OVERSIZED_FRAME,
)

try:
    import orjson as _orjson  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional extra
    _orjson = None

_READ_CHUNK_BYTES = 65536


class FramingError(Exception):
    """Base error for malformed or disallowed JSON-RPC stdio frames."""

    def __init__(self, message: str, *, code: int = ERR_MALFORMED_FRAME) -> None:
        super().__init__(message)
        self.code = code


class OversizedFrameError(FramingError):
    """Raised when a single newline-delimited frame exceeds max_frame_bytes."""

    def __init__(self, observed_bytes: int, max_bytes: int) -> None:
        super().__init__(
            f"JSON-RPC frame exceeded limit ({observed_bytes} > {max_bytes} bytes)",
            code=ERR_OVERSIZED_FRAME,
        )
        self.observed_bytes = observed_bytes
        self.max_bytes = max_bytes


class BatchDisabledError(FramingError):
    """Raised when a JSON-RPC batch array arrives while legacy batching is disabled."""

    def __init__(self) -> None:
        super().__init__(
            "JSON-RPC batch arrays are disabled (removed in MCP 2025-06-18); enable --allow-legacy-batch to permit",
            code=ERR_BATCH_DISABLED,
        )


class ProtocolNoiseError(FramingError):
    """Raised on non-JSON / non-UTF-8 lines emitted onto stdout."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code=ERR_MALFORMED_FRAME)


class MalformedFrameError(FramingError):
    """Raised on structurally invalid JSON-RPC 2.0 objects."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code=ERR_MALFORMED_FRAME)


def _reject_json_constant(token: str) -> Any:
    raise MalformedFrameError(f"Non-standard JSON numeric constant rejected: {token}")


def json_loads(data: bytes | str) -> Any:
    """Parse JSON strictly rejecting NaN/Infinity constants."""
    if _orjson is not None:
        raw = data if isinstance(data, (bytes, bytearray)) else data.encode("utf-8")
        try:
            return _orjson.loads(raw)
        except Exception as exc:
            raise ProtocolNoiseError(f"Invalid JSON payload: {exc}") from exc
    if isinstance(data, (bytes, bytearray)):
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ProtocolNoiseError(f"Invalid UTF-8 frame bytes: {exc}") from exc
    else:
        text = data
    try:
        return json.loads(text, parse_constant=_reject_json_constant)
    except MalformedFrameError:
        raise
    except ValueError as exc:
        raise ProtocolNoiseError(f"Invalid JSON payload: {exc}") from exc


def json_dumps_bytes(obj: Any) -> bytes:
    """Serialize JSON object to compact UTF-8 bytes without embedded raw newlines."""
    if _orjson is not None:
        return _orjson.dumps(obj, option=_orjson.OPT_NON_STR_KEYS)
    return json.dumps(
        obj,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def encode_frame(payload: dict[str, Any] | list[dict[str, Any]]) -> bytes:
    """Encode a JSON-RPC 2.0 message (or batch) as a single newline-delimited UTF-8 frame."""
    return json_dumps_bytes(payload) + b"\n"


def _validate_id(value: Any, *, allow_null: bool) -> JsonRpcId | None:
    if value is None:
        if allow_null:
            return None
        raise MalformedFrameError("JSON-RPC request id must not be null")
    # Python bool is a subclass of int — reject explicitly.
    if isinstance(value, bool):
        raise MalformedFrameError("JSON-RPC id must not be a boolean")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise MalformedFrameError("JSON-RPC float id must be finite")
        return value
    if isinstance(value, str):
        return value
    raise MalformedFrameError(f"Invalid JSON-RPC id type: {type(value).__name__}")


def validate_jsonrpc_message(
    obj: Any,
    *,
    raw_bytes: bytes = b"",
    is_batch_member: bool = False,
) -> JsonRpcFrame:
    """Validate a single decoded JSON object as a JSON-RPC 2.0 frame."""
    if not isinstance(obj, dict):
        raise MalformedFrameError("JSON-RPC message must be a JSON object")
    if obj.get("jsonrpc") != "2.0":
        raise MalformedFrameError('Missing or invalid "jsonrpc": "2.0" member')

    has_method = "method" in obj
    has_id = "id" in obj
    has_result = "result" in obj
    has_error = "error" in obj

    if has_method:
        if has_result or has_error:
            raise MalformedFrameError("Message cannot contain both method and result/error")
        method = obj["method"]
        if not isinstance(method, str) or not method:
            raise MalformedFrameError("JSON-RPC method must be a non-empty string")
        if "params" in obj and not isinstance(obj["params"], (dict, list)):
            raise MalformedFrameError("JSON-RPC params must be an object or array")
        if has_id:
            req_id = _validate_id(obj["id"], allow_null=False)
            return JsonRpcFrame(
                kind=FrameKind.REQUEST,
                payload=obj,
                raw_bytes=raw_bytes,
                req_id=req_id,
                method=method,
                is_batch_member=is_batch_member,
            )
        return JsonRpcFrame(
            kind=FrameKind.NOTIFICATION,
            payload=obj,
            raw_bytes=raw_bytes,
            method=method,
            is_batch_member=is_batch_member,
        )

    if has_result and has_error:
        raise MalformedFrameError("JSON-RPC response cannot contain both result and error")
    if not has_result and not has_error:
        raise MalformedFrameError("JSON-RPC frame must contain method, result, or error")
    if not has_id:
        raise MalformedFrameError("JSON-RPC response/error must include an id field")

    if has_result:
        req_id = _validate_id(obj["id"], allow_null=False)
        return JsonRpcFrame(
            kind=FrameKind.RESPONSE,
            payload=obj,
            raw_bytes=raw_bytes,
            req_id=req_id,
            is_batch_member=is_batch_member,
        )

    err = obj["error"]
    if not isinstance(err, dict) or not isinstance(err.get("code"), int) or isinstance(err.get("code"), bool):
        raise MalformedFrameError("JSON-RPC error must be an object with an integer code")
    if not isinstance(err.get("message"), str):
        raise MalformedFrameError("JSON-RPC error must include a string message")
    req_id = _validate_id(obj["id"], allow_null=True)
    return JsonRpcFrame(
        kind=FrameKind.ERROR,
        payload=obj,
        raw_bytes=raw_bytes,
        req_id=req_id,
        is_batch_member=is_batch_member,
    )


def decode_frame_line(
    line: bytes,
    *,
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
    allow_legacy_batch: bool = False,
) -> list[JsonRpcFrame]:
    """Decode and validate one newline-delimited frame line into 1+ JsonRpcFrame items."""
    stripped = line.rstrip(b"\r\n")
    if not stripped:
        return []
    if len(stripped) > max_frame_bytes:
        raise OversizedFrameError(len(stripped), max_frame_bytes)
    if b"\n" in stripped:
        raise MalformedFrameError("Embedded raw newline inside single JSON-RPC frame")

    # Guard against LSP-style Content-Length headers mistakenly sent over stdio.
    if stripped.lower().startswith(b"content-length:"):
        raise ProtocolNoiseError("LSP Content-Length header unsupported; MCP stdio requires newline-delimited JSON")

    decoded = json_loads(stripped)
    if isinstance(decoded, list):
        if not allow_legacy_batch:
            raise BatchDisabledError()
        if not decoded:
            raise MalformedFrameError("Empty JSON-RPC batch array is invalid")
        return [
            validate_jsonrpc_message(item, raw_bytes=b"", is_batch_member=True)
            for item in decoded
        ]
    return [validate_jsonrpc_message(decoded, raw_bytes=stripped, is_batch_member=False)]


class BoundedFrameReader:
    """Incremental chunked reader enforcing max_frame_bytes without 64 KiB readline limits."""

    def __init__(
        self,
        stream: asyncio.StreamReader,
        *,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
        allow_legacy_batch: bool = False,
        chunk_bytes: int = _READ_CHUNK_BYTES,
    ) -> None:
        self._stream = stream
        self._max_frame_bytes = max_frame_bytes
        self._allow_legacy_batch = allow_legacy_batch
        self._chunk_bytes = chunk_bytes
        self._buf = bytearray()
        self._discarding_oversized = False
        self._discarded_bytes = 0
        self._eof = False

    @property
    def buffer_size(self) -> int:
        return len(self._buf)

    async def read_next_frames(self) -> list[JsonRpcFrame] | None:
        """Read and decode the next complete frame line. Returns None cleanly on EOF."""
        while True:
            nl_idx = self._buf.find(b"\n")
            if nl_idx != -1:
                if self._discarding_oversized:
                    total = self._discarded_bytes + nl_idx
                    del self._buf[: nl_idx + 1]
                    self._discarding_oversized = False
                    self._discarded_bytes = 0
                    raise OversizedFrameError(total, self._max_frame_bytes)
                raw_line = bytes(self._buf[:nl_idx])
                del self._buf[: nl_idx + 1]
                if not raw_line.strip():
                    continue
                if len(raw_line.rstrip(b"\r")) > self._max_frame_bytes:
                    raise OversizedFrameError(len(raw_line), self._max_frame_bytes)
                return decode_frame_line(
                    raw_line,
                    max_frame_bytes=self._max_frame_bytes,
                    allow_legacy_batch=self._allow_legacy_batch,
                )

            if self._discarding_oversized:
                self._discarded_bytes += len(self._buf)
                self._buf.clear()
            elif len(self._buf) > self._max_frame_bytes:
                self._discarding_oversized = True
                self._discarded_bytes = len(self._buf)
                self._buf.clear()

            if self._eof:
                if self._discarding_oversized:
                    total = self._discarded_bytes
                    self._discarding_oversized = False
                    self._discarded_bytes = 0
                    raise OversizedFrameError(total, self._max_frame_bytes)
                if self._buf:
                    tail = bytes(self._buf)
                    self._buf.clear()
                    if not tail.strip():
                        return None
                    return decode_frame_line(
                        tail,
                        max_frame_bytes=self._max_frame_bytes,
                        allow_legacy_batch=self._allow_legacy_batch,
                    )
                return None

            chunk = await self._stream.read(self._chunk_bytes)
            if not chunk:
                self._eof = True
                continue
            self._buf.extend(chunk)
