"""Shared pytest fixtures and real-subprocess MCP stdio test helpers."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

try:
    import pytest
except ImportError:  # pragma: no cover - fallback when executed via direct stdlib runner
    pytest = None  # type: ignore[assignment]

from obsidian_guard.config import GuardConfig, PinMode, PolicyMode
from obsidian_guard.proxy.framing import encode_frame

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
SRC_DIR = REPO_ROOT / "src"


class StdioJsonRpcClient:
    """Minimal async JSON-RPC 2.0 client speaking over real stdio pipes."""

    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self.proc = proc
        self._next_id = 1
        assert proc.stdin is not None and proc.stdout is not None
        self._stdin = proc.stdin
        self._stdout = proc.stdout

    async def send_raw(self, payload: dict[str, Any] | list[dict[str, Any]]) -> None:
        self._stdin.write(encode_frame(payload))
        await self._stdin.drain()

    async def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        await self.send_raw(msg)

    async def read_message(self, *, timeout: float = 5.0) -> dict[str, Any]:
        line = await asyncio.wait_for(self._stdout.readline(), timeout=timeout)
        if not line:
            raise EOFError("Proxy closed stdout unexpectedly")
        return json.loads(line.decode("utf-8"))

    async def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 5.0,
        skip_notifications: bool = False,
    ) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        await self.send_raw(msg)
        while True:
            resp = await self.read_message(timeout=timeout)
            if skip_notifications and "method" in resp and "id" not in resp:
                continue
            return resp

    async def close(self) -> None:
        if not self._stdin.is_closing():
            self._stdin.close()
        try:
            await asyncio.wait_for(self.proc.wait(), timeout=4.0)
        except asyncio.TimeoutError:
            self.proc.kill()
            await self.proc.wait()


async def spawn_wrapped_proxy(
    child_argv: list[str],
    *,
    pin_store_path: Path,
    audit_log_path: Path | None = None,
    stderr_log_path: Path | None = None,
    policy_mode: PolicyMode = PolicyMode.QUARANTINE,
    pin_mode: PinMode = PinMode.TOFU,
    allow_legacy_batch: bool = False,
) -> tuple[asyncio.subprocess.Process, StdioJsonRpcClient]:
    """Spawn `python -m obsidian_guard.cli wrap ...` over real OS pipes."""
    cmd = [
        sys.executable,
        "-m",
        "obsidian_guard.cli",
        "wrap",
        "--pin-store",
        str(pin_store_path),
        "--pin-mode",
        pin_mode.value,
        "--mode",
        policy_mode.value,
    ]
    if allow_legacy_batch:
        cmd.append("--allow-legacy-batch")
    if audit_log_path is not None:
        cmd.extend(["--log-jsonl", str(audit_log_path)])
    if stderr_log_path is not None:
        cmd.extend(["--stderr-log", str(stderr_log_path)])
    cmd.append("--")
    cmd.extend(child_argv)

    env = GuardConfig().build_scrubbed_env()
    env["PYTHONPATH"] = str(SRC_DIR)
    env["PYTHONUNBUFFERED"] = "1"

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        limit=16 * 1024 * 1024,
    )
    return proc, StdioJsonRpcClient(proc)


if pytest is not None:

    @pytest.fixture
    def fixtures_dir() -> Path:
        return FIXTURES_DIR

    @pytest.fixture
    def temp_pin_store(tmp_path: Path) -> Path:
        return tmp_path / "pins.json"
