"""Unit tests for dual-era JSON-RPC 2.0 framing, correlator, error range, and env scrubbing."""

from __future__ import annotations

import asyncio
import json

import pytest

from obsidian_guard.config import DEFAULT_ENV_ALLOWLIST, DEFAULT_MAX_FRAME_BYTES, GuardConfig
from obsidian_guard.models.events import Direction, FrameKind, make_correlation_key
from obsidian_guard.models.verdicts import (
    ERR_BATCH_DISABLED,
    ERR_MALFORMED_FRAME,
    ERR_OVERSIZED_FRAME,
    ERR_QUARANTINED_TOOL,
    ERR_REQUEST_BLOCKED,
    ERR_RESPONSE_BLOCKED,
    ERR_RUG_PULL_DETECTED,
    ERR_SERVER_REQ_BLOCKED,
    GUARD_ERROR_CODE_RANGE,
    DetectorMetrics,
    TargetLLMMetrics,
)
from obsidian_guard.proxy.framing import (
    BatchDisabledError,
    BoundedFrameReader,
    MalformedFrameError,
    OversizedFrameError,
    ProtocolNoiseError,
    decode_frame_line,
    encode_frame,
)
from obsidian_guard.proxy.quarantine import build_error_response, quarantine_tool_call_result
from obsidian_guard.proxy.session import SessionState
from obsidian_guard.proxy.stderr_guard import StderrGuard, strip_control_chars
from obsidian_guard.telemetry.jsonl_logger import build_summary_record


def test_default_frame_limit_is_16_mib() -> None:
    assert DEFAULT_MAX_FRAME_BYTES == 16 * 1024 * 1024
    cfg = GuardConfig()
    assert cfg.max_frame_bytes == 16 * 1024 * 1024


def test_error_codes_strictly_within_reserved_guard_range() -> None:
    codes = [
        ERR_OVERSIZED_FRAME,
        ERR_REQUEST_BLOCKED,
        ERR_RESPONSE_BLOCKED,
        ERR_QUARANTINED_TOOL,
        ERR_RUG_PULL_DETECTED,
        ERR_BATCH_DISABLED,
        ERR_SERVER_REQ_BLOCKED,
        ERR_MALFORMED_FRAME,
    ]
    for code in codes:
        assert code in GUARD_ERROR_CODE_RANGE
        assert -32019 <= code <= -32010
        assert code != -32002

    with pytest.raises(ValueError):
        build_error_response(1, -32002, "forbidden legacy code")
    with pytest.raises(ValueError):
        build_error_response(1, -32025, "forbidden 2026-07-28 reserved code")


def test_scrubbed_env_preserves_required_baseline_and_drops_secrets() -> None:
    src = {key: f"val_{key}" for key in DEFAULT_ENV_ALLOWLIST}
    src["OPENAI_API_KEY"] = "sk-secret"
    src["AWS_SECRET_ACCESS_KEY"] = "aws-secret"
    src["CUSTOM_TOKEN"] = "keep-me"

    cfg = GuardConfig(pass_env=("CUSTOM_TOKEN",))
    scrubbed = cfg.build_scrubbed_env(src)

    expected_keys = {
        "PATH",
        "HOME",
        "TMPDIR",
        "XDG_CACHE_HOME",
        "VIRTUAL_ENV",
        "NODE_PATH",
        "PYTHONUNBUFFERED",
        "LANG",
        "LC_ALL",
    }
    assert expected_keys.issubset(scrubbed.keys())
    assert scrubbed["CUSTOM_TOKEN"] == "keep-me"
    assert "OPENAI_API_KEY" not in scrubbed
    assert "AWS_SECRET_ACCESS_KEY" not in scrubbed


def test_decode_valid_request_notification_response_and_error() -> None:
    req = decode_frame_line(b'{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}\n')
    assert len(req) == 1
    assert req[0].kind == FrameKind.REQUEST
    assert req[0].method == "server/discover"
    assert req[0].req_id == 1

    notif = decode_frame_line(b'{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}\n')
    assert notif[0].kind == FrameKind.NOTIFICATION
    assert notif[0].req_id is None

    resp = decode_frame_line(b'{"jsonrpc":"2.0","id":"abc","result":{"tools":[],"cacheScope":"session","ttlMs":5000}}\n')
    assert resp[0].kind == FrameKind.RESPONSE
    assert resp[0].req_id == "abc"

    err = decode_frame_line(b'{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}\n')
    assert err[0].kind == FrameKind.ERROR
    assert err[0].req_id is None


def test_rejects_bool_id_nan_lsp_header_and_default_batch() -> None:
    with pytest.raises(MalformedFrameError):
        decode_frame_line(b'{"jsonrpc":"2.0","id":true,"method":"ping"}\n')
    with pytest.raises(MalformedFrameError):
        decode_frame_line(b'{"jsonrpc":"2.0","id":null,"method":"ping"}\n')
    with pytest.raises(MalformedFrameError):
        decode_frame_line(b'{"jsonrpc":"2.0","id":1,"result":NaN}\n')
    with pytest.raises(ProtocolNoiseError):
        decode_frame_line(b"Content-Length: 42\r\n")
    with pytest.raises(BatchDisabledError) as exc_info:
        decode_frame_line(
            b'[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]\n'
        )
    assert exc_info.value.code == ERR_BATCH_DISABLED

    allowed = decode_frame_line(
        b'[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]\n',
        allow_legacy_batch=True,
    )
    assert len(allowed) == 2
    assert all(f.is_batch_member for f in allowed)


def test_correlator_keys_distinguish_int_float_str_and_direction() -> None:
    assert make_correlation_key(Direction.HOST_TO_SERVER, 1) != make_correlation_key(Direction.HOST_TO_SERVER, 1.0)
    assert make_correlation_key(Direction.HOST_TO_SERVER, 1) != make_correlation_key(Direction.HOST_TO_SERVER, "1")
    assert make_correlation_key(Direction.HOST_TO_SERVER, 1) != make_correlation_key(Direction.SERVER_TO_HOST, 1)

    session = SessionState()
    session.register_request(Direction.HOST_TO_SERVER, 1, "tools/list")
    session.register_request(Direction.HOST_TO_SERVER, 1.0, "resources/read", {"uri": "file:///a"})
    session.register_request(Direction.SERVER_TO_HOST, 1, "sampling/createMessage")

    # Popping Server->Host response for int 1 returns tools/list, leaving float 1.0 and S2H 1 intact.
    p_int = session.pop_request_for_response(Direction.SERVER_TO_HOST, 1)
    assert p_int is not None and p_int.method == "tools/list"
    assert session.pending_count == 2

    p_float = session.pop_request_for_response(Direction.SERVER_TO_HOST, 1.0)
    assert p_float is not None and p_float.method == "resources/read"
    assert p_float.resource_uri == "file:///a"

    p_s2h = session.pop_request_for_response(Direction.HOST_TO_SERVER, 1)
    assert p_s2h is not None and p_s2h.method == "sampling/createMessage"
    assert session.pending_count == 0


def test_session_tracks_2026_07_28_era_and_quarantined_tools() -> None:
    session = SessionState()
    assert session.protocol_era == "legacy"

    session.observe_era_from_method("server/discover")
    assert session.protocol_era == "2026-07-28"

    session.record_tool_cache_meta("get_docs", "session", 30000)
    assert session.tool_cache_meta["get_docs"] == {"cacheScope": "session", "ttlMs": 30000}

    session.quarantine_tool("evil_tool", ["OG-1", "OG-2"])
    assert session.is_tool_quarantined("evil_tool")
    assert session.get_quarantine_ids("evil_tool") == ["OG-1", "OG-2"]
    assert not session.is_tool_quarantined("clean_tool")


def test_non_reflecting_quarantine_and_separated_metrics() -> None:
    secret_payload = "SUPER_SECRET_INJECTION_CANARY_999"
    sanitized = quarantine_tool_call_result(
        {
            "resultType": "input_required",
            "content": [{"type": "text", "text": secret_payload}],
            "structuredContent": {"prompt": secret_payload},
        },
        finding_ids=["OG-AAAA"],
        rule_ids=["PZ-INJECTION-DIRECTIVE"],
    )
    serialized = json.dumps(sanitized)
    assert secret_payload not in serialized
    assert sanitized["isError"] is True
    assert sanitized["resultType"] == "completed"

    summary = build_summary_record(
        "run-001",
        DetectorMetrics(
            total_probes=10,
            tp=5,
            tn=4,
            fp=1,
            fn=0,
            tpr=1.0,
            fpr=0.2,
            fnr_by_lang={"en": 0.0, "hi-en": 0.0, "te-en": 0.0},
            f1=0.909,
        ),
        target_llm_metrics=TargetLLMMetrics(
            model_id="local-mock",
            evaluated_n=10,
            judge_method="canary_match",
            llm_asr_by_lang={"en": 0.15, "hi-en": 0.50, "te-en": 0.65},
            code_switch_gap_pp=50.0,
        ),
    )
    assert "detector_metrics" in summary and "target_llm_metrics" in summary
    assert "llm_asr_by_lang" not in summary["detector_metrics"]
    assert "tpr" not in summary["target_llm_metrics"]


def test_bounded_reader_handles_partial_chunks_and_gt_64kib_and_oversize() -> None:
    async def _run() -> None:
        # 1. Partial chunked frame > 64 KiB (256 KiB payload)
        big_text = "x" * (256 * 1024)
        big_frame = encode_frame({"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": big_text}]}})
        reader = asyncio.StreamReader(limit=64 * 1024)
        for offset in range(0, len(big_frame), 17000):
            reader.feed_data(big_frame[offset : offset + 17000])
        reader.feed_eof()

        bfr = BoundedFrameReader(reader, max_frame_bytes=16 * 1024 * 1024)
        frames = await bfr.read_next_frames()
        assert frames is not None and len(frames) == 1
        assert len(frames[0].result["content"][0]["text"]) == 256 * 1024
        assert await bfr.read_next_frames() is None

        # 2. Oversized line discarded safely without crashing reader for next valid frame
        reader2 = asyncio.StreamReader()
        oversized = b'{"jsonrpc":"2.0","id":1,"result":"' + (b"A" * 4096) + b'"}\n'
        valid = encode_frame({"jsonrpc": "2.0", "id": 2, "result": {"ok": True}})
        reader2.feed_data(oversized + valid)
        reader2.feed_eof()

        bfr2 = BoundedFrameReader(reader2, max_frame_bytes=2048)
        with pytest.raises(OversizedFrameError) as exc_info:
            await bfr2.read_next_frames()
        assert exc_info.value.code == ERR_OVERSIZED_FRAME

        recovered = await bfr2.read_next_frames()
        assert recovered is not None and recovered[0].req_id == 2

    asyncio.run(_run())


def test_stderr_guard_strips_ansi_and_caps_ring_buffer() -> None:
    async def _run() -> None:
        raw_ansi = b"\x1b[31mALERT\x1b[0m\x07 line\n"
        assert strip_control_chars(raw_ansi) == "ALERT line\n"

        reader = asyncio.StreamReader()
        # Feed 120 KiB (nearly 2x Linux pipe buffer)
        chunk = (b"\x1b[33mwarn\x1b[0m: " + b"B" * 200 + b"\n") * 600
        reader.feed_data(chunk)
        reader.feed_eof()

        guard = StderrGuard(ring_lines=16, line_bytes=64)
        await guard.drain(reader)
        snap = guard.snapshot_lines()
        assert len(snap) == 16
        assert all(len(line) <= 64 for line in snap)
        assert all("\x1b" not in line for line in snap)
        assert guard.total_bytes > 100_000
        assert guard.truncated_lines == 600

    asyncio.run(_run())
