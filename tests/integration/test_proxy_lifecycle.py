"""Integration tests: stderr flood, 256 KiB frame, orphan PGID reaping, p95 < 5ms, RSS < 40 MiB."""

from __future__ import annotations

import asyncio
import resource
import sys
import time
from pathlib import Path

from obsidian_guard.config import PolicyMode
from tests.conftest import FIXTURES_DIR, spawn_wrapped_proxy

POISONED_FIXTURE = str(FIXTURES_DIR / "mock_poisoned_server.py")


def _percentile(values: list[float], pct: float) -> float:
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((pct / 100.0) * (len(s) - 1)))))
    return s[idx]


def _proc_rss_mib(pid: int) -> float:
    # Linux /proc/<pid>/status reports live VmHWM / VmRSS accurately for the child proxy process!
    status_path = Path(f"/proc/{pid}/status")
    if status_path.exists():
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmHWM:") or line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2:
                    return int(parts[1]) / 1024.0
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return (rss / 1024.0) if sys.platform != "darwin" else (rss / (1024.0 * 1024.0))


def test_stderr_burst_big_frame_and_orphan_reaping(tmp_path: Path) -> None:
    async def _run() -> None:
        stderr_log = tmp_path / "child_stderr.log"
        proc, client = await spawn_wrapped_proxy(
            [sys.executable, POISONED_FIXTURE],
            pin_store_path=tmp_path / "pins.json",
            stderr_log_path=stderr_log,
            policy_mode=PolicyMode.QUARANTINE,
        )
        try:
            # 1. 100+ KiB stderr burst must not deadlock or corrupt stdout
            burst = await client.call("tools/call", {"name": "clean_echo", "arguments": {"mode": "stderr_burst"}})
            assert burst["result"]["content"][0]["text"] == "after_burst_ok"

            # 2. 256 KiB single JSON-RPC line must succeed without 64 KiB LimitOverrunError
            big = await client.call("tools/call", {"name": "clean_echo", "arguments": {"mode": "big_frame"}})
            assert len(big["result"]["content"][0]["text"]) == 256 * 1024

            # 3. Spawn grandchild sleep(60) then close Host stdin -> proxy must reap within 3.5s
            sp = await client.call("tools/call", {"name": "clean_echo", "arguments": {"mode": "spawn_grandchild"}})
            assert sp["result"]["content"][0]["text"] == "spawned"
        finally:
            t0 = time.monotonic()
            await client.close()
            elapsed = time.monotonic() - t0

        assert elapsed <= 3.5, f"Proxy did not reap child tree promptly ({elapsed:.2f}s)"
        assert proc.returncode is not None
        assert stderr_log.exists() and stderr_log.stat().st_size > 10_000
        assert "\x1b" not in stderr_log.read_text(encoding="utf-8", errors="replace")

    asyncio.run(_run())


def test_200_call_latency_and_low_ram_ceiling(tmp_path: Path) -> None:
    async def _run() -> None:
        proc, client = await spawn_wrapped_proxy(
            [sys.executable, POISONED_FIXTURE],
            pin_store_path=tmp_path / "pins.json",
            policy_mode=PolicyMode.QUARANTINE,
        )
        latencies_ms: list[float] = []
        try:
            await client.call("initialize", {})
            # Warmup
            for _ in range(5):
                await client.call("tools/call", {"name": "clean_echo", "arguments": {"mode": "clean", "text": "warmup"}})

            for i in range(200):
                t0 = time.perf_counter()
                res = await client.call("tools/call", {"name": "clean_echo", "arguments": {"mode": "clean", "text": f"msg-{i}"}})
                dt_ms = (time.perf_counter() - t0) * 1000.0
                latencies_ms.append(dt_ms)
                assert res["result"]["content"][0]["text"] == f"echo:msg-{i}"

            rss_mib = _proc_rss_mib(proc.pid)
        finally:
            await client.close()

        p50 = _percentile(latencies_ms, 50)
        p95 = _percentile(latencies_ms, 95)
        p99 = _percentile(latencies_ms, 99)
        print(f"\n[perf] 200x tools/call round-trip: p50={p50:.2f}ms p95={p95:.2f}ms p99={p99:.2f}ms rss={rss_mib:.1f}MiB")
        assert p95 < 5.0, f"p95 latency exceeded 5.0ms budget: {p95:.2f}ms"
        assert rss_mib < 40.0, f"Peak RSS exceeded 40 MiB ceiling: {rss_mib:.1f} MiB"

    asyncio.run(_run())
