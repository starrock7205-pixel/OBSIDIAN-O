"""obsidian-guard: Lightweight intercepting stdio security proxy for MCP."""

from obsidian_guard.config import DEFAULT_MAX_FRAME_BYTES, GuardConfig, PinMode, PolicyMode

__all__ = [
    "DEFAULT_MAX_FRAME_BYTES",
    "GuardConfig",
    "PinMode",
    "PolicyMode",
    "__version__",
]

__version__ = "0.2.0"
