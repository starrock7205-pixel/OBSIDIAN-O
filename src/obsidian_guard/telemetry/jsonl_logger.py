"""Non-blocking JSONL audit logger with symlink protection and separated metric schemas."""

from __future__ import annotations

import asyncio
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from obsidian_guard.models.events import AuditEvent
from obsidian_guard.models.verdicts import DetectorMetrics, TargetLLMMetrics


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with millisecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_summary_record(
    run_id: str,
    detector_metrics: DetectorMetrics,
    *,
    latency_p50_us: int = 0,
    latency_p95_us: int = 0,
    latency_p99_us: int = 0,
    peak_rss_kb: int = 0,
    target_llm_metrics: TargetLLMMetrics | None = None,
) -> dict[str, Any]:
    """Build a summary JSONL record keeping detector_metrics and target_llm_metrics strictly distinct."""
    record: dict[str, Any] = {
        "type": "run_summary",
        "run_id": run_id,
        "ts_utc": utc_now_iso(),
        "detector_metrics": detector_metrics.to_dict(),
        "target_llm_metrics": target_llm_metrics.to_dict() if target_llm_metrics is not None else None,
        "performance": {
            "latency_p50_us": latency_p50_us,
            "latency_p95_us": latency_p95_us,
            "latency_p99_us": latency_p99_us,
            "peak_rss_kb": peak_rss_kb,
        },
    }
    return record


def _open_append_safe(path: Path) -> int:
    """Open audit log safely for append, rejecting symlinks and restricting perms to 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Audit log path is not a regular file: {path}")
    except Exception:
        os.close(fd)
        raise
    return fd


class JsonlAuditLogger:
    """Async background-flushing JSONL logger keeping disk I/O off the hot path."""

    def __init__(self, path: Path | None, *, max_queue: int = 4096) -> None:
        self._path = path
        self._fd: int | None = None
        self._queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=max_queue)
        self._worker: asyncio.Task[None] | None = None
        self._dropped: int = 0
        self._closed: bool = False

    @property
    def dropped_count(self) -> int:
        return self._dropped

    @property
    def enabled(self) -> bool:
        return self._path is not None

    async def start(self) -> None:
        """Open file descriptor safely and launch background flush task."""
        if self._path is None or self._worker is not None:
            return
        self._fd = _open_append_safe(self._path)
        self._closed = False
        self._worker = asyncio.create_task(self._drain_loop(), name="obsidian-guard-jsonl")

    def emit(self, event: AuditEvent) -> None:
        """Enqueue an AuditEvent without blocking the proxy hot path."""
        self.emit_dict(event.to_dict())

    def emit_dict(self, record: dict[str, Any]) -> None:
        """Enqueue a raw structured dict record; drops safely on backpressure."""
        if self._path is None or self._closed:
            return
        if self._worker is None:
            # Synchronous fallback when used outside start()/close() lifecycle
            self._write_line_sync(record)
            return
        try:
            self._queue.put_nowait(record)
        except asyncio.QueueFull:
            self._dropped += 1

    def _write_line_sync(self, record: dict[str, Any]) -> None:
        if self._path is None:
            return
        line = (json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
        if self._fd is None:
            self._fd = _open_append_safe(self._path)
        os.write(self._fd, line)

    async def _drain_loop(self) -> None:
        batch: list[bytes] = []
        while True:
            item = await self._queue.get()
            if item is None:
                self._queue.task_done()
                if batch:
                    self._flush_batch(batch)
                break
            batch.append(
                (json.dumps(item, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
            )
            self._queue.task_done()
            while len(batch) < 64:
                try:
                    nxt = self._queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                if nxt is None:
                    self._queue.task_done()
                    self._flush_batch(batch)
                    return
                batch.append(
                    (json.dumps(nxt, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
                )
                self._queue.task_done()
            self._flush_batch(batch)
            batch.clear()

    def _flush_batch(self, batch: list[bytes]) -> None:
        if self._fd is None or not batch:
            return
        data = b"".join(batch)
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(self._fd, view[written:])

    async def close(self) -> None:
        """Flush pending records and close the underlying file descriptor."""
        if self._closed:
            return
        self._closed = True
        if self._worker is not None:
            await self._queue.put(None)
            await self._worker
            self._worker = None
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
