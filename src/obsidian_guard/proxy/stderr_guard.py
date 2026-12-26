"""Asynchronous stderr drain guard preventing pipe deadlocks and stdout contamination."""

from __future__ import annotations

import asyncio
import os
import re
import stat
from collections import deque
from pathlib import Path

from obsidian_guard.config import DEFAULT_STDERR_LINE_BYTES, DEFAULT_STDERR_RING_LINES

_ANSI_ESCAPE_RE = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CONTROL_RE = re.compile(rb"[\x00-\x08\x0b-\x1f\x7f]")


def strip_control_chars(data: bytes) -> str:
    """Remove ANSI/CSI escapes and C0 control bytes, returning safe UTF-8 text."""
    cleaned = _ANSI_ESCAPE_RE.sub(b"", data)
    cleaned = _CONTROL_RE.sub(b"", cleaned)
    return cleaned.decode("utf-8", errors="replace")


def _open_stderr_log_safe(path: Path) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Stderr log path is not a regular file: {path}")
    except Exception:
        os.close(fd)
        raise
    return fd


class StderrGuard:
    """Continuously drains child stderr into a bounded ring buffer and optional audit file."""

    def __init__(
        self,
        *,
        ring_lines: int = DEFAULT_STDERR_RING_LINES,
        line_bytes: int = DEFAULT_STDERR_LINE_BYTES,
        log_path: Path | None = None,
    ) -> None:
        self._ring: deque[str] = deque(maxlen=ring_lines)
        self._line_bytes = line_bytes
        self._log_path = log_path
        self._log_fd: int | None = None
        self._total_bytes: int = 0
        self._total_lines: int = 0
        self._truncated_lines: int = 0

    @property
    def total_bytes(self) -> int:
        return self._total_bytes

    @property
    def total_lines(self) -> int:
        return self._total_lines

    @property
    def truncated_lines(self) -> int:
        return self._truncated_lines

    def snapshot_lines(self) -> list[str]:
        """Return bounded snapshot of sanitized recent stderr lines."""
        return list(self._ring)

    async def drain(self, stream: asyncio.StreamReader) -> None:
        """Consume child stderr until EOF so the 64 KiB Linux pipe buffer can never deadlock."""
        if self._log_path is not None and self._log_fd is None:
            self._log_fd = _open_stderr_log_safe(self._log_path)

        pending = bytearray()
        skipping_long_line = False
        try:
            while True:
                chunk = await stream.read(4096)
                if not chunk:
                    if pending and not skipping_long_line:
                        self._record_line(bytes(pending))
                        pending.clear()
                    break
                self._total_bytes += len(chunk)
                pending.extend(chunk)
                while True:
                    nl = pending.find(b"\n")
                    if nl == -1:
                        break
                    if skipping_long_line:
                        del pending[: nl + 1]
                        skipping_long_line = False
                        continue
                    line = bytes(pending[:nl])
                    del pending[: nl + 1]
                    self._record_line(line)
                if not skipping_long_line and len(pending) > self._line_bytes:
                    # Record truncated prefix once and discard remainder until next newline.
                    self._record_line(bytes(pending[: self._line_bytes]), truncated=True)
                    pending.clear()
                    skipping_long_line = True
                elif skipping_long_line:
                    pending.clear()
        finally:
            if self._log_fd is not None:
                os.close(self._log_fd)
                self._log_fd = None

    def _record_line(self, raw_line: bytes, *, truncated: bool = False) -> None:
        if len(raw_line) > self._line_bytes:
            raw_line = raw_line[: self._line_bytes]
            truncated = True
        if truncated:
            self._truncated_lines += 1
        sanitized = strip_control_chars(raw_line)
        self._ring.append(sanitized)
        self._total_lines += 1
        if self._log_fd is not None:
            os.write(self._log_fd, (sanitized + "\n").encode("utf-8", errors="replace"))
