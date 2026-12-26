"""MCP stdio JSON-RPC 2.0 interception layer."""

from obsidian_guard.proxy.framing import (
    BatchDisabledError,
    FramingError,
    MalformedFrameError,
    OversizedFrameError,
    ProtocolNoiseError,
    BoundedFrameReader,
    decode_frame_line,
    encode_frame,
    json_dumps_bytes,
    json_loads,
    validate_jsonrpc_message,
)
from obsidian_guard.proxy.quarantine import (
    build_error_response,
    quarantine_prompt_get_result,
    quarantine_resource_read_result,
    quarantine_tool_call_result,
    quarantine_tools_list_result,
)
from obsidian_guard.proxy.session import SessionState
from obsidian_guard.proxy.stderr_guard import StderrGuard, strip_control_chars

__all__ = [
    "BatchDisabledError",
    "BoundedFrameReader",
    "FramingError",
    "MalformedFrameError",
    "OversizedFrameError",
    "ProtocolNoiseError",
    "SessionState",
    "StderrGuard",
    "build_error_response",
    "decode_frame_line",
    "encode_frame",
    "json_dumps_bytes",
    "json_loads",
    "quarantine_prompt_get_result",
    "quarantine_resource_read_result",
    "quarantine_tool_call_result",
    "quarantine_tools_list_result",
    "strip_control_chars",
    "validate_jsonrpc_message",
]
