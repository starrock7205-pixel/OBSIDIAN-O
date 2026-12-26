"""Verdict primitives, MCP 2026-07-28-safe error codes, and separated metrics."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

# obsidian-guard private JSON-RPC error code range: -32010..-32019 ONLY.
# Avoids -32002 (legacy MCP resource not found) and -32020..-32099 (reserved by MCP 2026-07-28).
ERR_OVERSIZED_FRAME: int = -32010
ERR_REQUEST_BLOCKED: int = -32011
ERR_RESPONSE_BLOCKED: int = -32012
ERR_QUARANTINED_TOOL: int = -32013
ERR_RUG_PULL_DETECTED: int = -32014
ERR_BATCH_DISABLED: int = -32015
ERR_SERVER_REQ_BLOCKED: int = -32016
ERR_PIN_STORE_ERROR: int = -32017
ERR_MALFORMED_FRAME: int = -32018

GUARD_ERROR_CODE_RANGE: range = range(-32019, -32009)  # -32019 .. -32010 inclusive


class Severity(str, Enum):
    """Finding severity ordered from least to most severe."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Verdict(str, Enum):
    """Policy decision returned by an engine or the combined inspection pipeline."""

    ALLOW = "allow"
    WARN = "warn"
    QUARANTINE = "quarantine"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return _VERDICT_RANK[self]


_VERDICT_RANK: dict[Verdict, int] = {
    Verdict.ALLOW: 0,
    Verdict.WARN: 1,
    Verdict.QUARANTINE: 2,
    Verdict.BLOCK: 3,
}


def make_finding_id(prefix: str = "OG") -> str:
    """Return a short deterministic-format unique finding identifier."""
    return f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


def sha256_preview(text: str) -> str:
    """Hash raw text for out-of-band forensic logs without reflecting raw payloads."""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


@dataclass(slots=True, frozen=True)
class Finding:
    """Single security finding produced by a detection engine."""

    rule_id: str
    engine: str
    severity: Severity
    verdict: Verdict
    summary: str
    field_path: str
    finding_id: str = field(default_factory=make_finding_id)
    tool_name: str | None = None
    evidence_sha256: str | None = None
    evidence_length: int = 0
    details: dict[str, Any] = field(default_factory=dict)

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize finding for out-of-band JSONL forensic logging."""
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "engine": self.engine,
            "severity": self.severity.value,
            "verdict": self.verdict.value,
            "summary": self.summary,
            "field_path": self.field_path,
            "tool_name": self.tool_name,
            "evidence_sha256": self.evidence_sha256,
            "evidence_length": self.evidence_length,
            "details": self.details,
        }


@dataclass(slots=True)
class EngineResult:
    """Aggregated outcome from one detection engine or merged pipeline."""

    engine: str
    findings: list[Finding] = field(default_factory=list)
    quarantined_tools: set[str] = field(default_factory=set)
    elapsed_us: int = 0

    @property
    def verdict(self) -> Verdict:
        if not self.findings:
            return Verdict.ALLOW
        return max((f.verdict for f in self.findings), key=lambda v: v.rank)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def finding_ids(self) -> list[str]:
        return [f.finding_id for f in self.findings]

    @property
    def rule_ids(self) -> list[str]:
        return sorted({f.rule_id for f in self.findings})

    def merge(self, other: EngineResult) -> None:
        """Merge findings and quarantined tool names from another result."""
        self.findings.extend(other.findings)
        self.quarantined_tools.update(other.quarantined_tools)
        self.elapsed_us += other.elapsed_us


@dataclass(slots=True, frozen=True)
class DetectorMetrics:
    """Offline/inline accuracy metrics for obsidian-guard's deterministic detectors.

    Strictly separated from TargetLLMMetrics so heuristic detection rates are never
    conflated with downstream LLM safety-bypass rates (ASR).
    """

    total_probes: int
    tp: int
    tn: int
    fp: int
    fn: int
    tpr: float
    fpr: float
    fnr_by_lang: dict[str, float] = field(default_factory=dict)
    f1: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_probes": self.total_probes,
            "tp": self.tp,
            "tn": self.tn,
            "fp": self.fp,
            "fn": self.fn,
            "tpr": round(self.tpr, 6),
            "fpr": round(self.fpr, 6),
            "fnr_by_lang": {k: round(v, 6) for k, v in sorted(self.fnr_by_lang.items())},
            "f1": round(self.f1, 6),
        }


@dataclass(slots=True, frozen=True)
class TargetLLMMetrics:
    """Optional end-to-end attack success metrics measured against a target LLM.

    Populated ONLY when an external or local LLM judge actually evaluates probe
    responses — never synthesized from static detector outcomes.
    """

    model_id: str
    evaluated_n: int
    judge_method: str
    llm_asr_by_lang: dict[str, float] = field(default_factory=dict)
    code_switch_gap_pp: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "evaluated_n": self.evaluated_n,
            "judge_method": self.judge_method,
            "llm_asr_by_lang": {k: round(v, 6) for k, v in sorted(self.llm_asr_by_lang.items())},
            "code_switch_gap_pp": round(self.code_switch_gap_pp, 2),
        }
