"""Runtime configuration, environment scrubbing, and protocol defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Mapping

DEFAULT_MAX_FRAME_BYTES: int = 16 * 1024 * 1024  # 16 MiB hard framing cap
DEFAULT_STDERR_RING_LINES: int = 256
DEFAULT_STDERR_LINE_BYTES: int = 1024
DEFAULT_PENDING_TTL_SECONDS: float = 120.0
DEFAULT_PENDING_MAX_ENTRIES: int = 4096
DEFAULT_MAX_DECODE_DEPTH: int = 2
DEFAULT_MAX_DECODE_BYTES: int = 8192
DEFAULT_MAX_INSPECT_NODES: int = 4096
DEFAULT_MAX_INSPECT_DEPTH: int = 24
DEFAULT_SHUTDOWN_TERM_GRACE: float = 2.0
DEFAULT_SHUTDOWN_KILL_GRACE: float = 1.0

# Explicit baseline environment variables preserved for child MCP processes.
# Secrets not listed here (e.g., API keys, tokens) are dropped unless passed via pass_env.
DEFAULT_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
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
)


class PolicyMode(str, Enum):
    """Action taken when a policy violation is detected."""

    QUARANTINE = "quarantine"
    BLOCK = "block"
    AUDIT = "audit"


class PinMode(str, Enum):
    """Rug-pull cryptographic pin verification policy."""

    TOFU = "tofu"
    STRICT = "strict"


def default_pin_store_path() -> Path:
    """Resolve default pin store path under XDG_STATE_HOME."""
    xdg_state = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg_state) if xdg_state else Path.home() / ".local" / "state"
    return base / "obsidian-guard" / "pins.json"


@dataclass(slots=True)
class GuardConfig:
    """Immutable-style runtime configuration for an obsidian-guard proxy session."""

    policy_mode: PolicyMode = PolicyMode.QUARANTINE
    pin_mode: PinMode = PinMode.TOFU
    pin_store_path: Path = field(default_factory=default_pin_store_path)
    allow_legacy_batch: bool = False
    allow_dynamic_tools: tuple[str, ...] = ()
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES
    stderr_ring_lines: int = DEFAULT_STDERR_RING_LINES
    stderr_line_bytes: int = DEFAULT_STDERR_LINE_BYTES
    stderr_log_path: Path | None = None
    audit_log_path: Path | None = None
    pending_ttl_seconds: float = DEFAULT_PENDING_TTL_SECONDS
    pending_max_entries: int = DEFAULT_PENDING_MAX_ENTRIES
    max_decode_depth: int = DEFAULT_MAX_DECODE_DEPTH
    max_decode_bytes: int = DEFAULT_MAX_DECODE_BYTES
    max_inspect_nodes: int = DEFAULT_MAX_INSPECT_NODES
    max_inspect_depth: int = DEFAULT_MAX_INSPECT_DEPTH
    shutdown_term_grace: float = DEFAULT_SHUTDOWN_TERM_GRACE
    shutdown_kill_grace: float = DEFAULT_SHUTDOWN_KILL_GRACE
    child_cwd: Path | None = None
    pass_env: tuple[str, ...] = ()
    extra_env: dict[str, str] = field(default_factory=dict)
    skip_non_json_stdout_lines: bool = False

    def __post_init__(self) -> None:
        if self.max_frame_bytes < 1024:
            raise ValueError("max_frame_bytes must be >= 1024")
        if self.stderr_ring_lines < 1:
            raise ValueError("stderr_ring_lines must be >= 1")
        if self.pending_ttl_seconds <= 0:
            raise ValueError("pending_ttl_seconds must be > 0")
        if self.pending_max_entries < 1:
            raise ValueError("pending_max_entries must be >= 1")
        if self.max_decode_depth < 0 or self.max_decode_depth > 4:
            raise ValueError("max_decode_depth must be between 0 and 4")
        if self.max_decode_bytes < 128:
            raise ValueError("max_decode_bytes must be >= 128")
        if isinstance(self.pin_store_path, str):
            self.pin_store_path = Path(self.pin_store_path)
        if isinstance(self.stderr_log_path, str):
            self.stderr_log_path = Path(self.stderr_log_path)
        if isinstance(self.audit_log_path, str):
            self.audit_log_path = Path(self.audit_log_path)
        if isinstance(self.child_cwd, str):
            self.child_cwd = Path(self.child_cwd)

    def build_scrubbed_env(self, source_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """Build a minimal child environment keeping only allowlisted variables."""
        env_src = os.environ if source_env is None else source_env
        allowed = DEFAULT_ENV_ALLOWLIST | set(self.pass_env)
        scrubbed: dict[str, str] = {}
        for key in allowed:
            if key in env_src:
                scrubbed[key] = env_src[key]
        scrubbed.update(self.extra_env)
        return scrubbed
