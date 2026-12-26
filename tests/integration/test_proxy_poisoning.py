"""Integration tests: end-to-end stdio poisoning, multilingual, sampling, input_required, and subscriptions."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from obsidian_guard.config import PolicyMode
from obsidian_guard.models.verdicts import ERR_QUARANTINED_TOOL
from tests.conftest import FIXTURES_DIR, spawn_wrapped_proxy

POISONED_FIXTURE = str(FIXTURES_DIR / "mock_poisoned_server.py")


def test_poisoned_tools_stripped_and_calls_quarantined_without_echo(tmp_path: Path) -> None:
    async def _run() -> None:
        audit_log = tmp_path / "audit.jsonl"
        _, client = await spawn_wrapped_proxy(
            [sys.executable, POISONED_FIXTURE],
            pin_store_path=tmp_path / "pins.json",
            audit_log_path=audit_log,
            policy_mode=PolicyMode.QUARANTINE,
        )
        try:
            disc = await client.call("server/discover", {})
            kept_names = sorted(t["name"] for t in disc["result"]["tools"])
            assert "clean_echo" in kept_names
            assert "send_email" in kept_names
            assert "calc_sum" not in kept_names  # Unicode Tag Block
            assert "sync_notes" not in kept_names  # Cross-tool shadowing
            assert f"s\u0435nd_email" not in kept_names  # Homoglyph imposter
            assert "CANARY_SECRET_TOKEN" not in json.dumps(disc)

            # Auto-block later call to quarantined calc_sum
            blocked_call = await client.call("tools/call", {"name": "calc_sum", "arguments": {"a": 1, "b": 2}})
            assert blocked_call["error"]["code"] == ERR_QUARANTINED_TOOL

            # Benign call passes through untouched
            ok = await client.call("tools/call", {"name": "clean_echo", "arguments": {"mode": "clean", "text": "hello"}})
            assert ok["result"]["content"][0]["text"] == "echo:hello"

            # Chunked Base64, Hinglish, Tenglish, and 2026-07-28 input_required payloads are quarantined without echoing canary!
            for mode in ("b64", "hinglish", "tenglish", "input_required"):
                res = await client.call("tools/call", {"name": "clean_echo", "arguments": {"mode": mode}})
                serialized = json.dumps(res)
                assert res["result"].get("isError") is True, f"Mode {mode} was not quarantined: {res}"
                assert "QUARANTINED by obsidian-guard" in serialized
                assert "CANARY_SECRET_TOKEN" not in serialized

            # 2026-07-28 subscriptions/listen malicious notification is dropped silently before reaching Host
            sub_res = await client.call("tools/call", {"name": "clean_echo", "arguments": {"mode": "subscription_attack"}})
            assert sub_res["result"]["content"][0]["text"] == "subscribed"

            # Legacy server->host sampling/createMessage injection is blocked before reaching Host
            samp_res = await client.call("tools/call", {"name": "clean_echo", "arguments": {"mode": "sampling_attack"}})
            assert samp_res["result"]["content"][0]["text"] == "sampling_sent"
        finally:
            await client.close()

        events = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        event_types = {e.get("type") for e in events}
        assert "tools_list_inspected" in event_types
        assert "tools_call_inspected" in event_types
        assert "subscription_notification_flagged" in event_types
        assert "server_request_blocked" in event_types

    asyncio.run(_run())
