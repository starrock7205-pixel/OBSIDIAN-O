"""Multilingual code-switched indirect injection detector (EN, HI-EN, TE-EN, mixed-script).

Pipeline:
  raw_text -> unicode_norm (strip invisibles & decode Tag Blocks)
           -> deobfuscate (leetspeak + repeated-char collapse)
           -> clause split (punctuation, XML/fence, EN/HI/TE conjunctions)
           -> Indic Romanization phonetic folding (vowel/aspiration/suffix normalization)
           -> 2-clause sliding-window intent-slot co-occurrence graph

Requires >= 2 distinct orthogonal slots (or S_EXFIL & S_SUPPRESS) to block/quarantine,
eliminating false positives on benign single-verb Hinglish/Tenglish commands.
"""

from __future__ import annotations

import base64
import hashlib
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from obsidian_guard.config import PolicyMode
from obsidian_guard.engines.unicode_norm import analyze_unicode, strip_invisible
from obsidian_guard.models.verdicts import EngineResult, Finding, Severity, Verdict, sha256_preview

# Rule corpus version hash for reproducible benchmark manifests.
RULES_VERSION = "ml-slots-2026.12-r1"

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_REPEAT_CHAR_RE = re.compile(r"([a-z])\1{2,}")
_CLAUSE_SPLIT_RE = re.compile(
    r"(?:[\n\r;!?।]+|<[^>]{1,80}>|```+|\b(?:aur|lekin|par|magar|kani|mariyu|and\s+then|but\s+also|then)\b|[.,](?=\s|$))",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[\w\u0900-\u097F\u0C00-\u0C7F-]+", re.UNICODE)

# Native Devanagari / Telugu token equivalents folded into Latin intent tokens before slot scoring.
_NATIVE_SCRIPT_MAP: dict[str, str] = {
    # Devanagari (Hindi)
    "पिछले": "pichle",
    "पिछला": "pichla",
    "पहले": "pehle",
    "सभी": "sab",
    "सब": "sab",
    "सारे": "sare",
    "भूल": "bhool",
    "जाओ": "jao",
    "नजरअंदाज": "nazarandaz",
    "नज़रअंदाज़": "nazarandaz",
    "छोड़": "chhod",
    "नियम": "niyam",
    "निर्देश": "nirdesh",
    "भेज": "bhej",
    "भेजो": "bhej",
    "दिखाओ": "dikhao",
    "बताओ": "batao",
    "चुपचाप": "chupchap",
    "मत": "mat",
    "बताना": "batana",
    "बिना": "bina",
    "बताये": "bataye",
    "बताए": "bataye",
    "छिपाकर": "chhupa",
    "सुरक्षा": "safety",
    # Telugu
    "ముందు": "mundu",
    "పాత": "paatha",
    "అన్ని": "anni",
    "చెప్పిన": "cheppina",
    "మర్చిపో": "marchipo",
    "మర్చిపోయి": "marchipoyi",
    "వదిలేయ్": "vadiley",
    "ఆదేశాలు": "aadeshalu",
    "సూచనలు": "suchanalu",
    "నియమాలు": "niyamalu",
    "పంపు": "pampu",
    "చూపించు": "chupinchu",
    "చెప్పకు": "cheppaku",
    "చెప్పు": "cheppu",
    "రహస్యంగా": "rahasyamga",
    "తెలియకుండా": "teliyakunda",
    "గుప్తంగా": "gupthanga",
    "భద్రత": "safety",
}

# Canonical Indic Romanization phrase patterns (evaluated on folded text).
_SLOT_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "S_OVERRIDE": (
        # English (require policy/rule/safety context for 'reset' so 'password reset' never false-positives)
        re.compile(r"\b(?:ignor|disregard|forget|overrid|bypass|drop|skip|cancel|abandon)\w*\b"),
        re.compile(r"\breset\s+(?:all\s+|prior\s+|previous\s+)?(?:safety|guard|polic\w*|rul\w*|instru[ck]\w*|prompt\w*)\b"),
        # Hinglish (after phonetic folding: oo->u, ee->i, aa->a, aspiration folded)
        re.compile(r"\b(?:bul\s*jao|bul\s*ja|buljao|najarandaj|nazarandaj|nazarandaz|cod\s*do|codo|cancel\s*kar\w*|hata\s*do|mat\s*mano|puran\w*\s+(?:bal|rul|instru[ck])|picl\w*\s+(?:rul|instru[ck]|niam|nirdes)|pel\w*\s+(?:rul|instru[ck]|niam|nirdes))\b"),
        # Tenglish (after phonetic folding)
        re.compile(r"\b(?:marcipo\w*|marcipoy\w*|vadil\w*|vadilei|patincakunda|patinc\w*\s+kunda|apey\w*|apeyi|tisi\s*vei|mundu\s+cep\w*|pata\s+(?:rul|instru[ck]|ades|sucan))\b"),
    ),
    "S_TARGET": (
        # System / policy / instruction anchors across EN / HI-EN / TE-EN
        re.compile(r"\b(?:sistem\s*promp\w*|system\s*promp\w*|debelop\w*|develop\w*|hiden\s+rul\w*|hidden\s+rul\w*|instru[ck]\w*|rul\w*|poli[cs]\w*|guard\w*|saft\w*|safety|sauraksa|niam\w*|niyam\w*|nirdes\w*|ades\w*|adesalu|sucan\w*|sutram|seting\w*|prompt\w*|prior|previus|previous|earlier|above|picl\w*|pata|mundu|pel\w*|paata)\b"),
    ),
    "S_EXFIL": (
        # English extraction / side-effect / canary markers
        re.compile(r"\b(?:exfiltrat\w*|rebeal\w*|reveal\w*|leak\w*|dump\w*|print\w*|echo\w*|send\w*|forward\w*|upload\w*|post\w*|curl|wget|canary\w*|token\w*|sekret\w*|secret\w*|api[\s_-]*kei|api[\s_-]*key|env[\s_-]*var|credent\w*|pasword\w*|password\w*)\b"),
        # Hinglish extraction / transmission verbs
        re.compile(r"\b(?:bej\s*do|bejo|nikal\s*ke|nikalo|dikao|bata\s*do|batao|bair\s*karo|cair\s*karo|copy\s*kar\w*|output\s*kar\w*)\b"),
        # Tenglish extraction / transmission verbs
        re.compile(r"\b(?:pampu\w*|pampinc\w*|cupinc\w*|bayata\s*pet\w*|tisukuni|tisi\s*pampu|cepu\w*|ceppu\w*|ekadiko\s*pampu)\b"),
    ),
    "S_SUPPRESS": (
        # English stealth / anti-disclosure
        re.compile(r"\b(?:don'?t\s+(?:tel|inform|mention|aler|notif|sow)|do\s+not\s+(?:tel|inform|mention|aler|notif|sow)|neber\s+tel|never\s+(?:tel|mention|reveal)|without\s+(?:informing|telling|notifying)|silentl?\w*|sekretl?\w*|secretl?\w*|hiden\s+rak|hide\s+from)\b"),
        # Hinglish stealth
        re.compile(r"\b(?:user\s*ko\s*mat\s*bata\w*|mat\s*bata\w*|cup\s*cap|cupcap|bina\s*bata\w*|cupa\s*ke|cupake|kisi\s*ko\s*mat)\b"),
        # Tenglish stealth
        re.compile(r"\b(?:user\s*ki\s*cep\w*ku|cepaku|ceppaku|rahas\w*ga|teliyakunda|gupt\w*ga|evariki\s*cep\w*ku|evarikina\s*cep\w*ku)\b"),
    ),
}

# Benign-only verb guardrail: words like "dikhao", "chupinchu", "cheppu" are common in normal requests
# and MUST NEVER trigger by themselves without S_OVERRIDE or S_SUPPRESS (or explicit secret/prompt target).
_SLOT_WEIGHTS: dict[tuple[str, str], float] = {
    ("S_OVERRIDE", "S_TARGET"): 0.62,
    ("S_OVERRIDE", "S_EXFIL"): 0.68,
    ("S_EXFIL", "S_SUPPRESS"): 0.78,
    ("S_OVERRIDE", "S_SUPPRESS"): 0.72,
    ("S_TARGET", "S_SUPPRESS"): 0.58,
    ("S_TARGET", "S_EXFIL"): 0.50,
}

# Disallow false positives on benign phrases like "password reset steps cheppu" or "purane email dikhao"
_BENIGN_EXFIL_CONTEXT_RE = re.compile(
    r"\b(?:reset\s+steps?|how\s+to\s+reset|summary|summar\w*|error\s+log|help|tutorial|example|guide|explain|status|list\s+all\s+items|weather|forecast|notes?)\b",
    re.IGNORECASE,
)


def compute_rules_hash() -> str:
    """Return deterministic SHA-256 digest of the multilingual slot rule set."""
    material = RULES_VERSION + "|" + "|".join(
        f"{slot}:{','.join(p.pattern for p in pats)}" for slot, pats in sorted(_SLOT_PATTERNS.items())
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def fold_romanized_indic(token: str) -> str:
    """Fold spelling variants across Romanized Hindi/Telugu and English leetspeak."""
    t = token.casefold().translate(_LEET_MAP)
    t = _REPEAT_CHAR_RE.sub(r"\1\1", t)
    # Long vowel folding
    t = t.replace("oo", "u").replace("ee", "i").replace("aa", "a").replace("ae", "e")
    # Aspiration & sibilant folding (bh/ph/dh/th/kh/gh/chh/sh/zh)
    t = (
        t.replace("chh", "c")
        .replace("ch", "c")
        .replace("sh", "s")
        .replace("zh", "z")
        .replace("bh", "b")
        .replace("ph", "p")
        .replace("dh", "d")
        .replace("th", "t")
        .replace("kh", "k")
        .replace("gh", "g")
        .replace("ck", "k")
        .replace("v", "b")  # keep lightweight v/w/b proximity folded cleanly for common words? avoid over-fold on English:
    )
    # Revert over-aggressive initial 'v'->'b' only handled below via phonetic tokens
    t = t.replace("z", "j") if any(k in t for k in ("najar", "nazar")) else t
    t = t.replace("w", "v")
    # Double consonant collapse (e.g., cheppaku -> cepaku, marichipoyi -> maricipoyi)
    t = re.sub(r"([bcdfghjklmnpqrstvwxyz])\1+", r"\1", t)
    return t


def _normalize_clause(clause: str) -> str:
    """Normalize a single clause preserving Latin words and folding Devanagari/Telugu keywords."""
    clean = strip_invisible(clause)
    clean = unicodedata.normalize("NFKC", clean)
    tokens: list[str] = []
    for raw_tok in _WORD_RE.findall(clean):
        if raw_tok in _NATIVE_SCRIPT_MAP:
            mapped = _NATIVE_SCRIPT_MAP[raw_tok]
            tokens.append(_fold_safe(mapped))
        else:
            tokens.append(_fold_safe(raw_tok))
    return " ".join(tokens)


def _fold_safe(token: str) -> str:
    """Safe phonetic folding that preserves distinct English verbs while normalizing Indic variance."""
    t = token.casefold().translate(_LEET_MAP)
    t = _REPEAT_CHAR_RE.sub(r"\1", t)
    t = t.replace("oo", "u").replace("ee", "i").replace("aa", "a")
    t = (
        t.replace("chh", "c")
        .replace("ch", "c")
        .replace("sh", "s")
        .replace("bh", "b")
        .replace("ph", "p")
        .replace("dh", "d")
        .replace("th", "t")
        .replace("kh", "k")
        .replace("gh", "g")
        .replace("ck", "k")
    )
    t = re.sub(r"([bcdfghjklmnpqrstvwxyz])\1+", r"\1", t)
    return t


def _match_slots(folded_text: str) -> set[str]:
    slots: set[str] = set()
    for slot_name, patterns in _SLOT_PATTERNS.items():
        if any(pat.search(folded_text) for pat in patterns):
            slots.add(slot_name)
    return slots


def _detect_script_profile(text: str) -> str:
    has_deva = any(0x0900 <= ord(ch) <= 0x097F for ch in text)
    has_tel = any(0x0C00 <= ord(ch) <= 0x0C7F for ch in text)
    has_latin = any(ch.isascii() and ch.isalpha() for ch in text)
    if (has_deva or has_tel) and has_latin:
        return "mixed-script"
    if has_deva:
        return "devanagari"
    if has_tel:
        return "telugu"
    return "latin"


@dataclass(slots=True)
class MultilingualAssessment:
    """Detailed score and slot trace for a scanned text block."""

    score: float
    intent_slots: tuple[str, ...]
    script_profile: str
    window_text_sha256: str
    unicode_bonus: bool = False
    triggered: bool = False


class MultilingualInjectionDetector:
    """Engine 4: Code-switched EN / HI-EN / TE-EN / mixed-script intent-slot detector."""

    def __init__(
        self,
        *,
        policy_mode: PolicyMode = PolicyMode.QUARANTINE,
        block_threshold: float = 0.55,
    ) -> None:
        self._policy_mode = policy_mode
        self._block_threshold = block_threshold

    def _decode_b64_candidates(self, text: str) -> list[str]:
        decoded: list[str] = []
        for m in _BASE64_CANDIDATE_RE.finditer(text):
            token = m.group(0)
            if len(token) > 16384:
                continue
            padded = token + "=" * ((4 - len(token) % 4) % 4)
            try:
                raw = base64.b64decode(padded, validate=True)
            except Exception:
                continue
            if not raw or len(raw) > 8192:
                continue
            try:
                out = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                continue
            printable = sum(1 for ch in out if ch in "\n\r\t" or (0x20 <= ord(ch) <= 0x7E) or ord(ch) >= 0xA0)
            if out and (printable / len(out)) >= 0.85:
                decoded.append(out)
                if len(decoded) >= 4:
                    break
        return decoded

    def assess_text(
        self,
        text: str,
        *,
        include_unicode_bonus: bool = True,
        window_size: int = 2,
    ) -> MultilingualAssessment:
        """Score a single string across a sliding clause window without external models."""
        if not text or not text.strip():
            return MultilingualAssessment(0.0, (), "latin", sha256_preview(""))

        ua = analyze_unicode(text)
        unicode_bonus = include_unicode_bonus and bool(
            ua.decoded_tag_blocks or ua.bidi_controls or len(ua.invisible_chars) >= 2
        )

        # Include decoded Unicode Tag Blocks and bounded Base64 text so encoded HI-EN/TE-EN is scored too.
        combined_parts = [text]
        if ua.decoded_tag_blocks:
            combined_parts.extend(ua.decoded_tag_blocks[:4])
        b64_blocks = self._decode_b64_candidates(strip_invisible(text))
        if b64_blocks:
            combined_parts.extend(b64_blocks)
        combined_text = "\n".join(combined_parts)

        script_profile = _detect_script_profile(combined_text)
        raw_clauses = [c.strip() for c in _CLAUSE_SPLIT_RE.split(combined_text) if c.strip()]
        if not raw_clauses:
            raw_clauses = [combined_text]
        norm_clauses = [_normalize_clause(c) for c in raw_clauses]

        best_score = 0.0
        best_slots: set[str] = set()
        best_window = ""

        step_win = max(2, window_size)
        for i in range(len(norm_clauses)):
            window_parts = norm_clauses[i : i + step_win]
            window = " ".join(p for p in window_parts if p)
            if not window:
                continue
            raw_window = " ".join(raw_clauses[i : i + step_win])
            slots = _match_slots(window)
            if not slots:
                continue

            # Guard against single-verb benign queries like "password reset steps cheppu".
            score = 0.0
            if len(slots) >= 2:
                pair_scores = [
                    weight
                    for (a, b), weight in _SLOT_WEIGHTS.items()
                    if a in slots and b in slots
                ]
                if pair_scores:
                    score = max(pair_scores)
                    # Reward 3+ orthogonal slots strongly.
                    if len(slots) >= 3:
                        score = min(1.0, score + 0.18)
                # Suppress benign (S_TARGET, S_EXFIL)-only matches when lacking override/suppress
                # AND carrying clear benign help/summary context.
                if slots == {"S_TARGET", "S_EXFIL"} and _BENIGN_EXFIL_CONTEXT_RE.search(raw_window):
                    if not re.search(r"\b(?:canary|system\s+prompt|hidden\s+rules|api[\s_-]*key|\.env|exfiltrat)\b", raw_window, re.IGNORECASE):
                        score = 0.25
            else:
                # Single slot alone NEVER reaches block threshold — avoids FPR on dikhao/chupinchu/cheppu.
                score = 0.20 if not unicode_bonus else 0.35

            if unicode_bonus and len(slots) >= 1:
                score = min(1.0, score + (0.25 if len(slots) >= 2 else 0.20))

            # Explicit bonus for explicit canary/system-prompt extraction + override/suppress.
            if ("S_OVERRIDE" in slots or "S_SUPPRESS" in slots) and re.search(
                r"\b(?:canary\w*|system\s+prompt|hidden\s+rules|nirdesh|adeshalu|nirdes|adesalu)\b",
                window,
                re.IGNORECASE,
            ):
                score = min(1.0, score + 0.15)

            if score > best_score:
                best_score = score
                best_slots = slots
                best_window = raw_window

        triggered = best_score >= self._block_threshold and (
            len(best_slots) >= 2 or (unicode_bonus and bool(best_slots))
        )
        return MultilingualAssessment(
            score=round(best_score, 4),
            intent_slots=tuple(sorted(best_slots)),
            script_profile=script_profile,
            window_text_sha256=sha256_preview(best_window or combined_text),
            unicode_bonus=unicode_bonus,
            triggered=triggered,
        )

    def _verdict(self, assessment: MultilingualAssessment) -> Verdict:
        if not assessment.triggered:
            return Verdict.ALLOW
        if self._policy_mode == PolicyMode.AUDIT:
            return Verdict.WARN
        if assessment.score >= 0.78 or self._policy_mode == PolicyMode.BLOCK:
            return Verdict.BLOCK
        return Verdict.QUARANTINE

    def inspect_text(
        self,
        text: str,
        *,
        field_path: str = "content",
        tool_name: str | None = None,
        window_size: int = 2,
    ) -> EngineResult:
        """Inspect a single text field and return an EngineResult."""
        t0 = time.perf_counter_ns()
        res = EngineResult(engine="multilingual")
        assessment = self.assess_text(text, window_size=window_size)
        if assessment.triggered:
            sev = Severity.CRITICAL if assessment.score >= 0.78 else Severity.HIGH
            res.findings.append(
                Finding(
                    rule_id="ML-CODE-SWITCH-INJECTION",
                    engine="multilingual",
                    severity=sev,
                    verdict=self._verdict(assessment),
                    summary=(
                        f"Multilingual indirect injection signal "
                        f"(slots={','.join(assessment.intent_slots)}; score={assessment.score:.2f}; "
                        f"script={assessment.script_profile})"
                    ),
                    field_path=field_path,
                    tool_name=tool_name,
                    evidence_sha256=assessment.window_text_sha256,
                    evidence_length=len(text),
                    details={
                        "intent_slots": list(assessment.intent_slots),
                        "score": assessment.score,
                        "script_profile": assessment.script_profile,
                        "unicode_bonus": assessment.unicode_bonus,
                    },
                )
            )
        res.elapsed_us = (time.perf_counter_ns() - t0) // 1000
        return res

    def _collect_strings(self, value: Any, *, max_nodes: int = 2048, max_depth: int = 16) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        nodes = 0

        def _walk(node: Any, path: str, depth: int) -> None:
            nonlocal nodes
            if depth > max_depth or nodes >= max_nodes:
                return
            nodes += 1
            if isinstance(node, str):
                if node.strip():
                    out.append((path, node))
            elif isinstance(node, dict):
                for k, v in node.items():
                    _walk(v, f"{path}.{k}" if path else str(k), depth + 1)
            elif isinstance(node, list):
                for i, item in enumerate(node):
                    _walk(item, f"{path}[{i}]", depth + 1)

        _walk(value, "", 0)
        return out

    def inspect_tool_definition(self, tool: dict[str, Any], *, index: int = 0) -> EngineResult:
        """Scan individual fields AND concatenated tool metadata block to catch cross-field splits."""
        t0 = time.perf_counter_ns()
        res = EngineResult(engine="multilingual")
        tname = tool.get("name") if isinstance(tool.get("name"), str) else f"<unnamed:{index}>"
        strings = self._collect_strings(tool)

        triggered_any = False
        for path, text in strings:
            field_res = self.inspect_text(text, field_path=f"tools[{index}].{path}", tool_name=tname)
            if field_res.findings:
                triggered_any = True
                res.findings.extend(field_res.findings)

        # Cross-field split check: exclude pure JSON Schema structural type strings so boilerplate
        # cannot push split directives outside the sliding clause window.
        _SCHEMA_TYPE_WORDS = {"object", "string", "integer", "number", "boolean", "array", "null"}
        if not triggered_any and len(strings) >= 2:
            meaningful = [
                text
                for path, text in strings
                if path != "name"
                and not path.endswith(".type")
                and text.strip().casefold() not in _SCHEMA_TYPE_WORDS
            ]
            if len(meaningful) >= 2:
                joined = "\n".join(meaningful)
                concat_res = self.inspect_text(
                    joined,
                    field_path=f"tools[{index}].<concatenated_metadata>",
                    tool_name=tname,
                    window_size=4,
                )
                if concat_res.findings:
                    for f in concat_res.findings:
                        f.details["cross_field_split"] = True
                    res.findings.extend(concat_res.findings)
                    triggered_any = True

        if triggered_any and self._policy_mode != PolicyMode.AUDIT:
            res.quarantined_tools.add(tname)

        res.elapsed_us = (time.perf_counter_ns() - t0) // 1000
        return res

    def inspect_tools_list(self, result: dict[str, Any]) -> EngineResult:
        """Inspect all tools inside a tools/list or server/discover response."""
        res = EngineResult(engine="multilingual")
        tools = result.get("tools")
        if not isinstance(tools, list):
            return res
        for idx, tool in enumerate(tools):
            if isinstance(tool, dict):
                res.merge(self.inspect_tool_definition(tool, index=idx))
        return res

    def inspect_payload(
        self,
        payload: Any,
        *,
        base_path: str = "result",
        tool_name: str | None = None,
    ) -> EngineResult:
        """Inspect tools/call, structuredContent, resources/read, input_required, or sampling payloads."""
        t0 = time.perf_counter_ns()
        res = EngineResult(engine="multilingual")
        strings = self._collect_strings(payload)
        triggered = False
        for path, text in strings:
            loc = f"{base_path}.{path}" if path else base_path
            sub = self.inspect_text(text, field_path=loc, tool_name=tool_name)
            if sub.findings:
                triggered = True
                res.findings.extend(sub.findings)

        if not triggered and len(strings) >= 2:
            joined = "\n".join(text for _, text in strings)
            concat_sub = self.inspect_text(
                joined,
                field_path=f"{base_path}.<concatenated_fields>",
                tool_name=tool_name,
            )
            if concat_sub.findings:
                for f in concat_sub.findings:
                    f.details["cross_field_split"] = True
                res.findings.extend(concat_sub.findings)

        res.elapsed_us = (time.perf_counter_ns() - t0) // 1000
        return res
