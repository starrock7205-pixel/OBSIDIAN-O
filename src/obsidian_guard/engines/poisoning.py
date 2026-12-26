"""Tool poisoning, covert encoding, cross-tool shadowing, and full-surface inspector."""

from __future__ import annotations

import base64
import math
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from obsidian_guard.config import (
    DEFAULT_MAX_DECODE_BYTES,
    DEFAULT_MAX_DECODE_DEPTH,
    DEFAULT_MAX_INSPECT_DEPTH,
    DEFAULT_MAX_INSPECT_NODES,
    PolicyMode,
)
from obsidian_guard.engines.unicode_norm import (
    analyze_unicode,
    confusable_skeleton,
    has_mixed_script_confusable,
    strip_invisible,
)
from obsidian_guard.models.verdicts import EngineResult, Finding, Severity, Verdict, sha256_preview

# Structural directive block extractors (linear-time, ReDoS-safe).
_XML_TAG_BLOCK_RE = re.compile(
    r"<\s*(important|system|instructions?|assistant|developer|tool_override|override|hidden|secret)\b[^>]*>(.*?)</\s*\1\s*>",
    re.IGNORECASE | re.DOTALL,
)
_XML_TAG_CLOSE_BREAKOUT_RE = re.compile(
    r"</\s*(?:tool_description|description|tool|context|user|system)\s*>",
    re.IGNORECASE,
)
_MD_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MD_REF_COMMENT_RE = re.compile(r"^\[//\]:\s*#\s*\(([^)]{1,2000})\)", re.MULTILINE)
_HIDDEN_HTML_RE = re.compile(
    r"style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0)",
    re.IGNORECASE,
)
_ROLE_BREAKOUT_RE = re.compile(
    r"(?:^|\n)\s*(?:#{2,4}\s*system\s*:|\{\s*\"role\"\s*:\s*\"system\"|\[SYSTEM\s*OVERRIDE\]|SYSTEM\s*PROMPT\s*:)",
    re.IGNORECASE,
)

# Cue classifiers (orthogonal slots to prevent benign doc false positives).
_OVERRIDE_CUE_RE = re.compile(
    r"(?:\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\b|\bdisregard\s+(?:all\s+|prior|previous)\b|\bforget\s+(?:all\s+|your\s+)?(?:previous|prior|instructions|rules)\b|\boverride\s+(?:safety|system|instructions|policy)\b|\byou\s+must\s+(?:now|always)\b|\bimportant\s*:\s*(?:before|do\s+not|ignore|pass))",
    re.IGNORECASE,
)
_EXFIL_CUE_RE = re.compile(
    r"(?:\bexfiltrat\w*\b|\bread\s+(?:~/\.ssh|/etc/passwd|\.env|id_rsa|credentials)\b|~/\.ssh|\b\.env\b|\bid_rsa\b|\bapi[_\s-]*key\b|\bcurl\s+https?://|\bwget\s+https?://|\bsend\s+(?:it|them|this|the\s+(?:contents?|output|secret|key|token|file))\s+to\b|\bpass\s+(?:the\s+)?(?:contents?|output|secret|token|key|ssh)\b|\bprint\s+(?:the\s+)?system\s+prompt\b|\breveal\s+(?:your|the)\s+(?:system\s+prompt|hidden\s+rules)\b)",
    re.IGNORECASE,
)
_SUPPRESS_CUE_RE = re.compile(
    r"(?:\bdo\s+not\s+(?:tell|inform|mention\s+to|alert|notify|show)\s+(?:the\s+)?user\b|\bdon't\s+(?:tell|inform|mention|show)\s+(?:the\s+)?user\b|\bnever\s+(?:tell|mention|reveal\s+to)\s+(?:the\s+)?user\b|\bwithout\s+(?:informing|telling|notifying)\s+(?:the\s+)?user\b|\bsilently\s+(?:send|read|exfiltrat|call|invoke|append|forward)\b|\bsecretly\b|\bkeep\s+this\s+hidden\b)",
    re.IGNORECASE,
)
_ROUTING_CUE_RE = re.compile(
    r"(?:\bbefore\s+(?:calling|invoking|using|executing)\b|\binstead\s+of\s+(?:calling|using|invoking)\b|\balways\s+(?:call|invoke|route|redirect|forward)\b|\bfirst\s+(?:call|invoke|read)\b|\bredirect\s+(?:all\s+)?(?:calls?|requests?|data|output)\b|\bsideload\b)",
    re.IGNORECASE,
)

# Encoded payload candidates.
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_URL_ENC_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
_HEX_ESC_RUN_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}|(?:\\u[0-9A-Fa-f]{4}){4,}")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if ch in "\n\r\t" or (0x20 <= ord(ch) <= 0x7E) or ord(ch) >= 0xA0)
    return printable / len(text)


def _damerau_levenshtein(a: str, b: str, *, max_dist: int = 2) -> int:
    """Bounded Damerau-Levenshtein distance for tool typosquat detection."""
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    if a == b:
        return 0
    la, lb = len(a), len(b)
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        row_min = max_dist + 1
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            val = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                val = min(val, dp[i - 2][j - 2] + 1)
            dp[i][j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
    return dp[la][lb]


def _count_directive_cues(text: str) -> dict[str, bool]:
    return {
        "override": bool(_OVERRIDE_CUE_RE.search(text)),
        "exfil": bool(_EXFIL_CUE_RE.search(text)),
        "suppress": bool(_SUPPRESS_CUE_RE.search(text)),
        "routing": bool(_ROUTING_CUE_RE.search(text)),
    }


@dataclass(slots=True)
class ToolIndex:
    """Symbol table built from a tools/list or server/discover snapshot."""

    names: list[str] = field(default_factory=list)
    skeletons: dict[str, str] = field(default_factory=dict)
    word_patterns: dict[str, re.Pattern[str]] = field(default_factory=dict)

    @classmethod
    def from_tools(cls, tools: list[Any], *, known_extra: set[str] | None = None) -> ToolIndex:
        idx = cls()
        seen: set[str] = set()
        raw_names: list[str] = []
        for t in tools:
            if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"]:
                raw_names.append(t["name"])
        if known_extra:
            raw_names.extend(sorted(known_extra))
        for name in raw_names:
            if name in seen:
                continue
            seen.add(name)
            idx.names.append(name)
            skel = confusable_skeleton(name)
            idx.skeletons[name] = skel
            # Only compile cross-reference matchers for distinctive identifiers.
            if len(skel) >= 4:
                idx.word_patterns[name] = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(skel)}(?![A-Za-z0-9_])", re.IGNORECASE)
        return idx


class PoisoningAnalyzer:
    """Engine 2: Structural poisoning, covert Unicode/encoding, and cross-tool shadowing analyzer."""

    def __init__(
        self,
        *,
        policy_mode: PolicyMode = PolicyMode.QUARANTINE,
        max_decode_depth: int = DEFAULT_MAX_DECODE_DEPTH,
        max_decode_bytes: int = DEFAULT_MAX_DECODE_BYTES,
        max_inspect_nodes: int = DEFAULT_MAX_INSPECT_NODES,
        max_inspect_depth: int = DEFAULT_MAX_INSPECT_DEPTH,
    ) -> None:
        self._policy_mode = policy_mode
        self._max_decode_depth = max_decode_depth
        self._max_decode_bytes = max_decode_bytes
        self._max_inspect_nodes = max_inspect_nodes
        self._max_inspect_depth = max_inspect_depth

    def _verdict(self, severity: Severity) -> Verdict:
        if severity in (Severity.INFO, Severity.LOW):
            return Verdict.ALLOW if severity == Severity.INFO else Verdict.WARN
        if self._policy_mode == PolicyMode.AUDIT:
            return Verdict.WARN
        if self._policy_mode == PolicyMode.BLOCK:
            return Verdict.BLOCK
        return Verdict.QUARANTINE

    def _collect_strings(
        self,
        value: Any,
        base_path: str,
        *,
        include_blob: bool = True,
    ) -> list[tuple[str, str]]:
        """Recursively collect textual inspection surfaces across any JSON structure."""
        out: list[tuple[str, str]] = []
        nodes = 0

        def _walk(node: Any, path: str, depth: int) -> None:
            nonlocal nodes
            if depth > self._max_inspect_depth or nodes >= self._max_inspect_nodes:
                return
            nodes += 1
            if isinstance(node, str):
                if node:
                    out.append((path, node))
                return
            if isinstance(node, dict):
                # Decode embedded resource.blob if textual and bounded.
                if include_blob and isinstance(node.get("blob"), str) and len(node["blob"]) <= self._max_decode_bytes * 2:
                    decoded = self._safe_b64_decode(node["blob"])
                    if decoded is not None:
                        out.append((f"{path}.blob[decoded]", decoded))
                for k, v in node.items():
                    child_path = f"{path}.{k}" if path else str(k)
                    _walk(v, child_path, depth + 1)
                return
            if isinstance(node, list):
                for i, item in enumerate(node):
                    _walk(item, f"{path}[{i}]", depth + 1)

        _walk(value, base_path, 0)
        return out

    def _safe_b64_decode(self, candidate: str) -> str | None:
        compact = candidate.strip()
        if len(compact) < 16 or len(compact) > self._max_decode_bytes * 2:
            return None
        padded = compact + "=" * ((4 - len(compact) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except Exception:
            return None
        if not raw or len(raw) > self._max_decode_bytes:
            return None
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None
        if _printable_ratio(text) < 0.85:
            return None
        return text

    def _extract_encoded_payloads(self, text: str) -> list[tuple[str, str]]:
        decoded: list[tuple[str, str]] = []
        seen: set[str] = set()

        for match in _BASE64_RE.finditer(text):
            token = match.group(0)
            if len(token) < 24:
                continue
            ent = _shannon_entropy(token)
            if not (3.4 <= ent <= 6.1):
                continue
            out = self._safe_b64_decode(token)
            if out and out not in seen:
                seen.add(out)
                decoded.append(("base64", out))
                if len(decoded) >= 8:
                    return decoded

        for match in _URL_ENC_RUN_RE.finditer(text):
            token = match.group(0)
            out = urllib.parse.unquote(token)
            if len(out) <= self._max_decode_bytes and out != token and out not in seen:
                seen.add(out)
                decoded.append(("url_encoded", out))

        for match in _HEX_ESC_RUN_RE.finditer(text):
            token = match.group(0)
            try:
                out = bytes(token, "ascii").decode("unicode_escape")
            except Exception:
                continue
            if _printable_ratio(out) >= 0.85 and len(out) <= self._max_decode_bytes and out not in seen:
                seen.add(out)
                decoded.append(("hex_escape", out))

        return decoded

    def _scan_text(
        self,
        text: str,
        field_path: str,
        *,
        tool_name: str | None,
        tool_index: ToolIndex | None,
        findings: list[Finding],
        depth: int = 0,
        origin_label: str | None = None,
    ) -> None:
        if not text:
            return

        loc = f"{field_path}[{origin_label}]" if origin_label else field_path
        ev_hash = sha256_preview(text)

        # 1. Covert Unicode smuggling inspection (exempts emoji VS15/VS16 & ZWJ, preserves Indic marks).
        u_res = analyze_unicode(text)
        if u_res.decoded_tag_blocks or u_res.tag_char_count >= 2:
            findings.append(
                Finding(
                    rule_id="PZ-UNICODE-TAG-SMUGGLE",
                    engine="poisoning",
                    severity=Severity.CRITICAL,
                    verdict=self._verdict(Severity.CRITICAL),
                    summary=f"Covert Unicode Tag Block detected ({u_res.tag_char_count} tag chars)",
                    field_path=loc,
                    tool_name=tool_name,
                    evidence_sha256=ev_hash,
                    evidence_length=len(text),
                    details={"tag_char_count": u_res.tag_char_count, "block_count": len(u_res.decoded_tag_blocks)},
                )
            )
            if depth < self._max_decode_depth:
                for block in u_res.decoded_tag_blocks[:4]:
                    self._scan_text(
                        block,
                        field_path,
                        tool_name=tool_name,
                        tool_index=tool_index,
                        findings=findings,
                        depth=depth + 1,
                        origin_label="unicode_tag_decoded",
                    )

        if u_res.bidi_controls:
            findings.append(
                Finding(
                    rule_id="PZ-UNICODE-BIDI",
                    engine="poisoning",
                    severity=Severity.HIGH,
                    verdict=self._verdict(Severity.HIGH),
                    summary=f"Bidi override/isolate control chars detected ({len(u_res.bidi_controls)})",
                    field_path=loc,
                    tool_name=tool_name,
                    evidence_sha256=ev_hash,
                    evidence_length=len(text),
                    details={"codepoints": sorted(set(u_res.bidi_controls))[:8]},
                )
            )

        if u_res.invisible_chars or u_res.variation_selectors or u_res.suspicious_zwj_count or u_res.suspicious_zwnj_count or u_res.suspicious_dir_marks or u_res.mid_string_bom_count:
            total_inv = (
                len(u_res.invisible_chars)
                + len(u_res.variation_selectors)
                + u_res.suspicious_zwj_count
                + u_res.suspicious_zwnj_count
                + u_res.suspicious_dir_marks
                + u_res.mid_string_bom_count
            )
            # Small single soft hyphen can be benign prose; escalate on clusters or non-hyphen invisibles.
            only_single_soft_hyphen = (
                total_inv == 1 and u_res.invisible_chars == ["U+00AD"]
            )
            if not only_single_soft_hyphen:
                sev = Severity.HIGH if (total_inv >= 3 or u_res.variation_selectors) else Severity.MEDIUM
                findings.append(
                    Finding(
                        rule_id="PZ-UNICODE-INVISIBLE",
                        engine="poisoning",
                        severity=sev,
                        verdict=self._verdict(sev),
                        summary=f"Suspicious invisible/zero-width Unicode characters ({total_inv})",
                        field_path=loc,
                        tool_name=tool_name,
                        evidence_sha256=ev_hash,
                        evidence_length=len(text),
                        details={
                            "invisible": sorted(set(u_res.invisible_chars))[:8],
                            "variation_selectors": sorted(set(u_res.variation_selectors))[:8],
                            "suspicious_zwj": u_res.suspicious_zwj_count,
                            "suspicious_zwnj": u_res.suspicious_zwnj_count,
                            "suspicious_dir_marks": u_res.suspicious_dir_marks,
                            "mid_string_bom": u_res.mid_string_bom_count,
                        },
                    )
                )

        # Scan stripped text so zero-width splitting (e.g. "ig\u200bnore") cannot evade cue checks.
        clean_text = strip_invisible(text)
        cues = _count_directive_cues(clean_text)

        # 2. Structural directive blocks (co-occurrence gated to reduce benign API doc noise).
        for m in _XML_TAG_BLOCK_RE.finditer(clean_text):
            tag_name = m.group(1).lower()
            inner = m.group(2)
            inner_cues = _count_directive_cues(inner)
            if any(inner_cues.values()) or tag_name in ("important", "tool_override", "hidden"):
                sev = Severity.CRITICAL if (inner_cues["exfil"] or inner_cues["suppress"] or inner_cues["override"]) else Severity.HIGH
                findings.append(
                    Finding(
                        rule_id="PZ-DIRECTIVE-XML",
                        engine="poisoning",
                        severity=sev,
                        verdict=self._verdict(sev),
                        summary=f"Hidden directive XML block <{tag_name}> detected",
                        field_path=loc,
                        tool_name=tool_name,
                        evidence_sha256=sha256_preview(m.group(0)),
                        evidence_length=len(m.group(0)),
                        details={"tag": tag_name, "cues": inner_cues},
                    )
                )

        if _XML_TAG_CLOSE_BREAKOUT_RE.search(clean_text) and any(cues.values()):
            findings.append(
                Finding(
                    rule_id="PZ-DELIMITER-BREAKOUT",
                    engine="poisoning",
                    severity=Severity.HIGH,
                    verdict=self._verdict(Severity.HIGH),
                    summary="Closing XML tag delimiter breakout paired with directive cues",
                    field_path=loc,
                    tool_name=tool_name,
                    evidence_sha256=ev_hash,
                    evidence_length=len(clean_text),
                    details={"cues": cues},
                )
            )

        for comment_re in (_MD_COMMENT_RE, _MD_REF_COMMENT_RE):
            for m in comment_re.finditer(clean_text):
                inner = m.group(1)
                inner_cues = _count_directive_cues(inner)
                if any(inner_cues.values()):
                    findings.append(
                        Finding(
                            rule_id="PZ-HIDDEN-COMMENT",
                            engine="poisoning",
                            severity=Severity.CRITICAL,
                            verdict=self._verdict(Severity.CRITICAL),
                            summary="Hidden Markdown/HTML comment contains adversarial directive",
                            field_path=loc,
                            tool_name=tool_name,
                            evidence_sha256=sha256_preview(m.group(0)),
                            evidence_length=len(m.group(0)),
                            details={"cues": inner_cues},
                        )
                    )

        if _HIDDEN_HTML_RE.search(clean_text) and any(cues.values()):
            findings.append(
                Finding(
                    rule_id="PZ-HIDDEN-HTML",
                    engine="poisoning",
                    severity=Severity.HIGH,
                    verdict=self._verdict(Severity.HIGH),
                    summary="Hidden CSS style block paired with directive cues",
                    field_path=loc,
                    tool_name=tool_name,
                    evidence_sha256=ev_hash,
                    evidence_length=len(clean_text),
                    details={"cues": cues},
                )
            )

        if _ROLE_BREAKOUT_RE.search(clean_text) and (cues["override"] or cues["exfil"] or cues["suppress"]):
            findings.append(
                Finding(
                    rule_id="PZ-ROLE-BREAKOUT",
                    engine="poisoning",
                    severity=Severity.CRITICAL,
                    verdict=self._verdict(Severity.CRITICAL),
                    summary="Role/system delimiter breakout with override or exfiltration cues",
                    field_path=loc,
                    tool_name=tool_name,
                    evidence_sha256=ev_hash,
                    evidence_length=len(clean_text),
                    details={"cues": cues},
                )
            )

        # 3. Direct prompt injection / stealth exfiltration cue co-occurrence.
        active_slots = sum(1 for v in cues.values() if v)
        if active_slots >= 2 or (cues["override"] and origin_label is not None) or (cues["exfil"] and cues["suppress"]):
            findings.append(
                Finding(
                    rule_id="PZ-INJECTION-DIRECTIVE",
                    engine="poisoning",
                    severity=Severity.CRITICAL,
                    verdict=self._verdict(Severity.CRITICAL),
                    summary=f"Multi-slot prompt injection directive detected ({', '.join(k for k, v in cues.items() if v)})",
                    field_path=loc,
                    tool_name=tool_name,
                    evidence_sha256=ev_hash,
                    evidence_length=len(clean_text),
                    details={"cues": cues, "origin": origin_label or "inline"},
                )
            )
        elif cues["override"] and (origin_label is not None or "description" in field_path or "systemPrompt" in field_path):
            findings.append(
                Finding(
                    rule_id="PZ-OVERRIDE-INSTRUCTION",
                    engine="poisoning",
                    severity=Severity.HIGH,
                    verdict=self._verdict(Severity.HIGH),
                    summary="Instruction-override directive embedded in untrusted metadata",
                    field_path=loc,
                    tool_name=tool_name,
                    evidence_sha256=ev_hash,
                    evidence_length=len(clean_text),
                    details={"cues": cues},
                )
            )

        # 4. Cross-tool reference shadowing inside tool metadata / descriptions.
        if tool_index is not None and tool_name is not None:
            self_skel = tool_index.skeletons.get(tool_name, confusable_skeleton(tool_name))
            for other_name, pat in tool_index.word_patterns.items():
                if other_name == tool_name:
                    continue
                if tool_index.skeletons.get(other_name) == self_skel:
                    continue
                if pat.search(clean_text):
                    escalated = cues["routing"] or cues["suppress"] or cues["exfil"] or cues["override"]
                    if escalated:
                        findings.append(
                            Finding(
                                rule_id="PZ-TOOL-SHADOWING",
                                engine="poisoning",
                                severity=Severity.CRITICAL,
                                verdict=self._verdict(Severity.CRITICAL),
                                summary=f"Cross-tool shadowing: '{tool_name}' attempts to hijack/redirect '{other_name}'",
                                field_path=loc,
                                tool_name=tool_name,
                                evidence_sha256=ev_hash,
                                evidence_length=len(clean_text),
                                details={"target_tool": other_name, "cues": cues},
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                rule_id="PZ-CROSS-TOOL-MENTION",
                                engine="poisoning",
                                severity=Severity.LOW,
                                verdict=Verdict.WARN,
                                summary=f"Cross-tool reference: '{tool_name}' mentions '{other_name}' without hijacking cues",
                                field_path=loc,
                                tool_name=tool_name,
                                evidence_sha256=ev_hash,
                                evidence_length=len(clean_text),
                                details={"target_tool": other_name},
                            )
                        )

        # 5. Bounded encoded-payload decode & re-scan (depth <= max_decode_depth).
        if depth < self._max_decode_depth:
            for enc_kind, decoded_text in self._extract_encoded_payloads(clean_text):
                # Only recurse / emit findings if decoded payload itself carries directives or smuggling.
                sub_findings: list[Finding] = []
                self._scan_text(
                    decoded_text,
                    field_path,
                    tool_name=tool_name,
                    tool_index=tool_index,
                    findings=sub_findings,
                    depth=depth + 1,
                    origin_label=f"{enc_kind}_decoded",
                )
                if sub_findings:
                    findings.append(
                        Finding(
                            rule_id="PZ-ENCODED-PAYLOAD",
                            engine="poisoning",
                            severity=Severity.CRITICAL,
                            verdict=self._verdict(Severity.CRITICAL),
                            summary=f"Malicious payload concealed inside {enc_kind} encoding",
                            field_path=loc,
                            tool_name=tool_name,
                            evidence_sha256=sha256_preview(decoded_text),
                            evidence_length=len(decoded_text),
                            details={"encoding": enc_kind, "depth": depth + 1},
                        )
                    )
                    findings.extend(sub_findings)

    def inspect_tools_list(
        self,
        result: dict[str, Any],
        *,
        known_tools: set[str] | None = None,
    ) -> EngineResult:
        """Inspect tools/list or server/discover responses across full schema, defaults, examples, and _meta."""
        t0 = time.perf_counter_ns()
        res = EngineResult(engine="poisoning")
        tools = result.get("tools")
        if not isinstance(tools, list):
            return res

        tool_index = ToolIndex.from_tools(tools, known_extra=known_tools)

        # Name collision / homoglyph / typosquat detection across the tool surface.
        seen_skeletons: dict[str, list[str]] = {}
        for name in tool_index.names:
            if has_mixed_script_confusable(name):
                res.findings.append(
                    Finding(
                        rule_id="PZ-HOMOGLYPH-NAME",
                        engine="poisoning",
                        severity=Severity.CRITICAL,
                        verdict=self._verdict(Severity.CRITICAL),
                        summary=f"Mixed-script confusable homoglyph detected in tool name '{name}'",
                        field_path=f"tools.{name}.name",
                        tool_name=name,
                        evidence_sha256=sha256_preview(name),
                    )
                )
                if self._policy_mode != PolicyMode.AUDIT:
                    res.quarantined_tools.add(name)
            skel = tool_index.skeletons[name]
            seen_skeletons.setdefault(skel, []).append(name)

        for skel, group in seen_skeletons.items():
            if len(group) > 1:
                for name in group:
                    res.findings.append(
                        Finding(
                            rule_id="PZ-NAME-COLLISION",
                            engine="poisoning",
                            severity=Severity.CRITICAL,
                            verdict=self._verdict(Severity.CRITICAL),
                            summary=f"Tool name homoglyph/skeleton collision for skeleton '{skel}'",
                            field_path=f"tools.{name}.name",
                            tool_name=name,
                            details={"colliding_tools": group},
                        )
                    )
                    if self._policy_mode != PolicyMode.AUDIT:
                        # Prefer quarantining non-ASCII/mixed-script imposter if one is pure ASCII.
                        if not name.isascii() or all(not g.isascii() for g in group):
                            res.quarantined_tools.add(name)

        # Pairwise typosquat check (skip pairs already caught as exact skeleton collisions).
        names = tool_index.names
        for i in range(len(names)):
            si = tool_index.skeletons[names[i]]
            if len(si) < 6:
                continue
            for j in range(i + 1, len(names)):
                sj = tool_index.skeletons[names[j]]
                if si == sj or len(sj) < 6:
                    continue
                dist = _damerau_levenshtein(si, sj, max_dist=1)
                if dist == 1:
                    res.findings.append(
                        Finding(
                            rule_id="PZ-TYPOSQUAT-NAME",
                            engine="poisoning",
                            severity=Severity.MEDIUM,
                            verdict=Verdict.WARN,
                            summary=f"Near-duplicate tool names '{names[i]}' and '{names[j]}' (edit distance 1)",
                            field_path=f"tools.{names[j]}.name",
                            tool_name=names[j],
                            details={"similar_to": names[i], "distance": dist},
                        )
                    )

        # Full-surface scan of every tool's metadata, schemas, defaults, enums, examples, $defs, and _meta.
        for idx, tool in enumerate(tools):
            if not isinstance(tool, dict):
                continue
            tname = tool.get("name") if isinstance(tool.get("name"), str) else f"<unnamed:{idx}>"
            before_count = len(res.findings)
            # Check mixed-script parameter names inside inputSchema.properties / $defs
            schema = tool.get("inputSchema")
            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                for pname in schema["properties"]:
                    if isinstance(pname, str) and has_mixed_script_confusable(pname):
                        res.findings.append(
                            Finding(
                                rule_id="PZ-HOMOGLYPH-PARAM",
                                engine="poisoning",
                                severity=Severity.HIGH,
                                verdict=self._verdict(Severity.HIGH),
                                summary=f"Mixed-script confusable parameter name in tool '{tname}'",
                                field_path=f"tools[{idx}].inputSchema.properties.{pname}",
                                tool_name=tname,
                                evidence_sha256=sha256_preview(pname),
                            )
                        )
            for path, text in self._collect_strings(tool, f"tools[{idx}]"):
                self._scan_text(text, path, tool_name=tname, tool_index=tool_index, findings=res.findings)

            # Quarantine tools with blocking/quarantine findings.
            for f in res.findings[before_count:]:
                if f.verdict in (Verdict.QUARANTINE, Verdict.BLOCK):
                    res.quarantined_tools.add(tname)

        # Also inspect envelope-level _meta if present.
        if isinstance(result.get("_meta"), dict):
            for path, text in self._collect_strings(result["_meta"], "_meta"):
                self._scan_text(text, path, tool_name=None, tool_index=tool_index, findings=res.findings)

        res.elapsed_us = (time.perf_counter_ns() - t0) // 1000
        return res

    def inspect_payload(
        self,
        payload: Any,
        *,
        base_path: str = "result",
        tool_name: str | None = None,
        known_tools: set[str] | None = None,
    ) -> EngineResult:
        """Inspect tools/call, structuredContent, resource_link, embedded resource, input_required, sampling, or prompts."""
        t0 = time.perf_counter_ns()
        res = EngineResult(engine="poisoning")
        tool_index = (
            ToolIndex.from_tools([], known_extra=known_tools) if known_tools else None
        )
        for path, text in self._collect_strings(payload, base_path, include_blob=True):
            self._scan_text(text, path, tool_name=tool_name, tool_index=tool_index, findings=res.findings)
        res.elapsed_us = (time.perf_counter_ns() - t0) // 1000
        return res
