"""Detection engines exported by obsidian-guard."""

from obsidian_guard.engines.ast_taint import AstTaintScanner, FunctionSummary, TaintState, TraceStep
from obsidian_guard.engines.multilingual import (
    RULES_VERSION,
    MultilingualAssessment,
    MultilingualInjectionDetector,
    compute_rules_hash,
)
from obsidian_guard.engines.poisoning import PoisoningAnalyzer, ToolIndex
from obsidian_guard.engines.rug_pull import PinStore, PinStoreError, RugPullDetector, canonicalize_tool
from obsidian_guard.engines.unicode_norm import (
    UnicodeAnalysis,
    analyze_unicode,
    confusable_skeleton,
    has_mixed_script_confusable,
    strip_invisible,
)

__all__ = [
    "RULES_VERSION",
    "AstTaintScanner",
    "FunctionSummary",
    "MultilingualAssessment",
    "MultilingualInjectionDetector",
    "PinStore",
    "PinStoreError",
    "PoisoningAnalyzer",
    "RugPullDetector",
    "TaintState",
    "ToolIndex",
    "TraceStep",
    "UnicodeAnalysis",
    "analyze_unicode",
    "canonicalize_tool",
    "compute_rules_hash",
    "confusable_skeleton",
    "has_mixed_script_confusable",
    "strip_invisible",
]
