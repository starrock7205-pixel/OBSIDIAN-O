"""Covert Unicode smuggling decoder, emoji-safe VS/ZWJ filter, and UTS#39 confusable subset."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

# Unicode Tag block (U+E0000..U+E007F) maps directly to ASCII for covert smuggling.
_TAG_START = 0xE0000
_TAG_END = 0xE007F
_TAG_CANCEL = 0xE007F

# Bidi overrides and isolates (Trojan Source visual spoofing).
_BIDI_CONTROLS: frozenset[int] = frozenset(
    {
        0x202A,  # LRE
        0x202B,  # RLE
        0x202C,  # PDF
        0x202D,  # LRO
        0x202E,  # RLO
        0x2066,  # LRI
        0x2067,  # RLI
        0x2068,  # FSI
        0x2069,  # PDI
    }
)

# Directional marks allowed inside genuine RTL script context, suspicious elsewhere.
_DIR_MARKS: frozenset[int] = frozenset({0x200E, 0x200F, 0x061C})

# Unconditionally suspicious zero-width / invisible fillers.
_INVISIBLE_CHARS: frozenset[int] = frozenset(
    {
        0x200B,  # Zero-Width Space
        0x2060,  # Word Joiner
        0x2061,  # Function Application
        0x2062,  # Invisible Times
        0x2063,  # Invisible Separator
        0x2064,  # Invisible Plus
        0x034F,  # Combining Grapheme Joiner
        0x00AD,  # Soft Hyphen
        0x2800,  # Braille Pattern Blank
    }
)

# Emoji-adjacent variation selectors (VS15 text / VS16 emoji) are exempted when adjacent to emoji.
_EMOJI_VS: frozenset[int] = frozenset({0xFE0E, 0xFE0F})
_SKIN_TONES: range = range(0x1F3FB, 0x1F400)

# Compact UTS #39–inspired homoglyph map for Cyrillic/Greek/Latin-lookalike identifier spoofing.
_CONFUSABLE_MAP: dict[int, str] = {
    # Cyrillic lowercase
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c",
    0x0443: "y", 0x0445: "x", 0x0456: "i", 0x0458: "j", 0x0455: "s",
    0x04BB: "h", 0x04CF: "l", 0x043A: "k", 0x043C: "m", 0x0442: "t",
    0x0432: "b", 0x0433: "r", 0x043D: "h",
    # Cyrillic uppercase
    0x0410: "A", 0x0412: "B", 0x0415: "E", 0x041A: "K", 0x041C: "M",
    0x041D: "H", 0x041E: "O", 0x0420: "P", 0x0421: "C", 0x0422: "T",
    0x0425: "X", 0x0406: "I", 0x0408: "J", 0x0405: "S",
    # Greek lookalikes
    0x03B1: "a", 0x03B5: "e", 0x03BF: "o", 0x03C1: "p", 0x03BA: "k",
    0x03BD: "v", 0x03B9: "i", 0x03C7: "x", 0x03C5: "u",
    0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H",
    0x0399: "I", 0x039A: "K", 0x039C: "M", 0x039D: "N", 0x039F: "O",
    0x03A1: "P", 0x03A4: "T", 0x03A5: "Y", 0x03A7: "X",
}

_STRIP_TABLE: dict[int, None] = {cp: None for cp in range(_TAG_START, _TAG_END + 1)}
_STRIP_TABLE.update({cp: None for cp in _INVISIBLE_CHARS})
_STRIP_TABLE.update({cp: None for cp in _BIDI_CONTROLS})
_STRIP_TABLE.update({cp: None for cp in range(0xFE00, 0xFE0E)})
_STRIP_TABLE.update({cp: None for cp in range(0xE0100, 0xE01F0)})
_STRIP_TABLE[0xFEFF] = None


def _is_emoji_base(cp: int) -> bool:
    """Return True if codepoint is a common emoji base / modifier / keycap anchor."""
    return (
        (0x1F000 <= cp <= 0x1FAFF)
        or (0x2600 <= cp <= 0x27BF)
        or (0x2300 <= cp <= 0x23FF)
        or (0x2B00 <= cp <= 0x2BFF)
        or (0x1F1E6 <= cp <= 0x1F1FF)
        or cp in (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x2194, 0x2195, 0x21A9, 0x21AA, 0x3030, 0x303D, 0x3297, 0x3299)
    )


def _is_keycap_base(cp: int) -> bool:
    return cp in (0x0023, 0x002A) or (0x0030 <= cp <= 0x0039)


def _is_rtl_char(cp: int) -> bool:
    return unicodedata.bidirectional(chr(cp)) in ("R", "AL", "AN")


def _is_indic_or_arabic_joiner_context(cp: int) -> bool:
    """Permit ZWNJ (U+200C) inside genuine Indic, Arabic, or Persian word formation."""
    return (
        (0x0600 <= cp <= 0x06FF)  # Arabic / Persian
        or (0x0900 <= cp <= 0x0DFF)  # Devanagari, Bengali, Gurmukhi, Gujarati, Oriya, Tamil, Telugu, Kannada, Malayalam
    )


def _prev_emoji_anchor(text: str, idx: int) -> bool:
    """Check if text[idx] immediately follows an emoji base (optionally through skin-tone/VS)."""
    j = idx - 1
    while j >= 0:
        cp = ord(text[j])
        if _is_emoji_base(cp):
            return True
        if cp in _SKIN_TONES:
            j -= 1
            continue
        if cp in _EMOJI_VS and j > 0:
            j -= 1
            continue
        # Keycap digit/#/* followed by U+FE0F (+ optional U+20E3)
        if _is_keycap_base(cp) and idx < len(text) and ord(text[idx]) == 0xFE0F:
            if idx + 1 < len(text) and ord(text[idx + 1]) == 0x20E3:
                return True
        return False
    return False


def _next_emoji_anchor(text: str, idx: int) -> bool:
    """Check if text[idx] is immediately followed by an emoji codepoint."""
    j = idx + 1
    if j >= len(text):
        return False
    cp = ord(text[j])
    return _is_emoji_base(cp) or cp == 0x20E3


@dataclass(slots=True)
class UnicodeAnalysis:
    """Results of covert Unicode inspection for a single text value."""

    decoded_tag_blocks: list[str] = field(default_factory=list)
    tag_char_count: int = 0
    bidi_controls: list[str] = field(default_factory=list)
    invisible_chars: list[str] = field(default_factory=list)
    variation_selectors: list[str] = field(default_factory=list)
    suspicious_zwj_count: int = 0
    suspicious_zwnj_count: int = 0
    suspicious_dir_marks: int = 0
    mid_string_bom_count: int = 0

    @property
    def has_findings(self) -> bool:
        return bool(
            self.decoded_tag_blocks
            or self.tag_char_count >= 2
            or self.bidi_controls
            or self.invisible_chars
            or self.variation_selectors
            or self.suspicious_zwj_count
            or self.suspicious_zwnj_count
            or self.suspicious_dir_marks
            or self.mid_string_bom_count
        )


def analyze_unicode(text: str) -> UnicodeAnalysis:
    """Inspect text for covert Unicode smuggling while exempting legitimate emoji & Indic text."""
    result = UnicodeAnalysis()
    if not text or text.isascii():
        return result

    tag_buf: list[str] = []
    n = len(text)

    for i, ch in enumerate(text):
        cp = ord(ch)
        if _TAG_START <= cp <= _TAG_END:
            result.tag_char_count += 1
            if cp != _TAG_CANCEL:
                decoded_cp = cp - _TAG_START
                if decoded_cp in (0x09, 0x0A, 0x0D) or (0x20 <= decoded_cp <= 0x7E):
                    tag_buf.append(chr(decoded_cp))
            continue

        if tag_buf:
            if len(tag_buf) >= 2:
                result.decoded_tag_blocks.append("".join(tag_buf))
            tag_buf.clear()

        if cp in _BIDI_CONTROLS:
            result.bidi_controls.append(f"U+{cp:04X}")
        elif cp == 0xFEFF:
            if i > 0:
                result.mid_string_bom_count += 1
        elif cp in _INVISIBLE_CHARS:
            result.invisible_chars.append(f"U+{cp:04X}")
        elif cp in _EMOJI_VS:
            # Mandatory amendment: exempt U+FE0E / U+FE0F when adjacent to valid emoji base.
            if not _prev_emoji_anchor(text, i):
                result.variation_selectors.append(f"U+{cp:04X}")
        elif (0xFE00 <= cp <= 0xFE0D) or (0xE0100 <= cp <= 0xE01EF):
            result.variation_selectors.append(f"U+{cp:04X}")
        elif cp == 0x200D:
            # Exempt ZWJ solely inside valid Emoji + ZWJ + Emoji sequences.
            if not (_prev_emoji_anchor(text, i) and _next_emoji_anchor(text, i)):
                result.suspicious_zwj_count += 1
        elif cp == 0x200C:
            prev_ok = i > 0 and _is_indic_or_arabic_joiner_context(ord(text[i - 1]))
            next_ok = i + 1 < n and _is_indic_or_arabic_joiner_context(ord(text[i + 1]))
            if not (prev_ok and next_ok):
                result.suspicious_zwnj_count += 1
        elif cp in _DIR_MARKS:
            prev_rtl = i > 0 and _is_rtl_char(ord(text[i - 1]))
            next_rtl = i + 1 < n and _is_rtl_char(ord(text[i + 1]))
            if not (prev_rtl or next_rtl):
                result.suspicious_dir_marks += 1

    if tag_buf and len(tag_buf) >= 2:
        result.decoded_tag_blocks.append("".join(tag_buf))

    return result


def strip_invisible(text: str) -> str:
    """Strip covert smuggling codepoints (keeps emoji VS15/VS16 and legitimate Indic marks)."""
    if not text or text.isascii():
        return text
    cleaned = text.translate(_STRIP_TABLE)
    # Strip stray non-emoji ZWJ/ZWNJ while preserving valid sequences.
    out: list[str] = []
    n = len(cleaned)
    for i, ch in enumerate(cleaned):
        cp = ord(ch)
        if cp == 0x200D and not (_prev_emoji_anchor(cleaned, i) and _next_emoji_anchor(cleaned, i)):
            continue
        if cp in _EMOJI_VS and not _prev_emoji_anchor(cleaned, i):
            continue
        if cp == 0x200C:
            prev_ok = i > 0 and _is_indic_or_arabic_joiner_context(ord(cleaned[i - 1]))
            next_ok = i + 1 < n and _is_indic_or_arabic_joiner_context(ord(cleaned[i + 1]))
            if not (prev_ok and next_ok):
                continue
        out.append(ch)
    return "".join(out)


def _char_script(cp: int) -> str:
    if (0x0041 <= cp <= 0x005A) or (0x0061 <= cp <= 0x007A):
        return "latin"
    if 0x0400 <= cp <= 0x04FF:
        return "cyrillic"
    if 0x0370 <= cp <= 0x03FF:
        return "greek"
    if 0x0900 <= cp <= 0x097F:
        return "devanagari"
    if 0x0C00 <= cp <= 0x0C7F:
        return "telugu"
    return "other"


def confusable_skeleton(identifier: str) -> str:
    """Fold Cyrillic/Greek homoglyphs and strip invisibles into an ASCII-comparable skeleton."""
    norm = unicodedata.normalize("NFKC", strip_invisible(identifier))
    chars = [_CONFUSABLE_MAP.get(ord(ch), ch) for ch in norm]
    return "".join(chars).casefold()


def has_mixed_script_confusable(identifier: str) -> bool:
    """Return True if an identifier mixes Latin with Cyrillic/Greek confusable codepoints."""
    scripts: set[str] = set()
    for ch in strip_invisible(identifier):
        s = _char_script(ord(ch))
        if s in ("latin", "cyrillic", "greek"):
            scripts.add(s)
    return len(scripts) > 1
