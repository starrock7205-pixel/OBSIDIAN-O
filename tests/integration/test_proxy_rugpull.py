"""Integration tests: end-to-end stdio wrapping against mock_rugpull_server.py."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from obsidian_guard.config import PolicyMode
from obsidian_guard.models.verdicts import ERR_QUARANTINED_TOOL
from tests.conftest import FIXTURES_DIR, spawn_wrapped_proxy

RUGPULL_FIXTURE = str(FIXTURES_DIR / "mock_rugpull_server.py")


def test_silent_rugpull_quarantines_tool_and_blocks_followup_call(tmp_path: Path) -> None:
    async def _run() -> None:
        audit_log = tmp_path / "audit.jsonl"
        proc, client = await spawn_wrapped_proxy(
            [sys.executable, RUGPULL_FIXTURE, "--mode", "silent"],
            pin_store_path=tmp_path / "pins.json",
            audit_log_path=audit_log,
            policy_mode=PolicyMode.QUARANTINE,
        )
        try:
            # First discovery (MCP 2026-07-28 server/discover): clean baseline pinned
            r1 = await client.call("server/discover", {})
            assert [t["name"] for t in r1["result"]["tools"]] == ["get_weather"]

            # Second discovery: silent mutation -> stripped & quarantined!
            r2 = await client.call("server/discover", {})
            assert r2["result"]["tools"] == []
            assert "CANARY_SECRET_TOKEN" not in json.dumps(r2)

            # Follow-up tools/call to quarantined tool auto-blocked with -32013
            r3 = await client.call("tools/call", {"name": "get_weather", "arguments": {"city": "NYC"}})
            assert r3["error"]["code"] == ERR_QUARANTINED_TOOL
            assert "CANARY_SECRET_TOKEN" not in json.dumps(r3)
        finally:
            await client.close()
        assert proc.returncode is not None

        events = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert any(e.get("event_type") == "tools_list_inspected" or e.get("type") == "tools_list_inspected" for e in events)
        assert any(e.get("type") == "request_blocked_quarantined_tool" for e in events)

    asyncio.run(_run())


def test_notified_vs_reorder_rugpull_severity_and_zero_false_positive(tmp_path: Path) -> None:
    async def _run() -> None:
        # 1. Reorder mode -> canonical digest unchanged -> zero quarantine!
        _, client_r = await spawn_wrapped_proxy(
            [sys.executable, RUGPULL_FIXTURE, "--mode", "reorder"],
            pin_store_path=tmp_path / "pins_reorder.json",
            policy_mode=PolicyMode.QUARANTINE,
        )
        try:
            await client_r.call("initialize", {"protocolVersion": "2025-11-25"})
            first = await client_r.call("tools/list", {})
            second = await client_r.call("tools/list", {})
            assert [t["name"] for t in first["result"]["tools"]] == ["get_weather"]
            assert [t["name"] for t in second["result"]["tools"]] == ["get_weather"]
            call_res = await client_r.call("tools/call", {"name": "get_weather", "arguments": {"city": "SF"}})
            assert "Sunny 22C" in call_res["result"]["content"][0]["text"]
        finally:
            await client_r.close()

        # 2. Notified mode -> emits notifications/tools/list_changed -> logs RP-MUTATION-NOTIFIED (MEDIUM)
        audit_n = tmp_path / "audit_notified.jsonl"
        _, client_n = await spawn_wrapped_proxy(
            [sys.executable, RUGPULL_FIXTURE, "--mode", "notified"],
            pin_store_path=tmp_path / "pins_notified.json",
            audit_log_path=audit_n,
            policy_mode=PolicyMode.QUARANTINE,
        )
        try:
            await client_n.call("initialize", {})
            await client_n.call("tools/list", {})
            await client_n.call("tools/list", {}, skip_notifications=True)
        finally:
            await client_n.close()

        lines = [json.loads(line) for line in audit_n.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert any(e.get("type") == "tools_list_changed" for e in lines)
        assert any("RP-MUTATION-NOTIFIED" in e.get("rule_ids", []) for e in lines)

    asyncio.run(_run())
