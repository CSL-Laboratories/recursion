"""S0 Unicode safety: injective canonical authority lines, UTS #39 confusable checks and UTS #46 Punycode.

Additive security projection derived from the same immutable approval values; never replaces or mutates
the core effect digest (RPrompt643 Section 7). Pure standard library, pure ASCII source.
"""

from __future__ import annotations

import re
import unicodedata

__all__ = [
    "CONFUSABLE_TO_LATIN",
    "UNICODE_SAFETY_PROFILE",
    "canonical_authority_line",
    "decode_canonical_authority_line",
    "format_authority_host",
    "inspect_unicode_safety",
    "is_bidi_control",
    "is_highly_restrictive_scripts",
    "is_invisible_ignorable",
    "is_lone_surrogate",
    "is_unicode_tag",
    "s0_authority_lines",
    "script_of",
    "uts39_skeleton",
]

UNICODE_SAFETY_PROFILE = "csl-s0-unicode-safety/v1"

_BIDI_POINTS = frozenset({
    0x061C, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
})

_IGNORABLE_RANGES = (
    (0x0000, 0x001F), (0x007F, 0x009F), (0x00AD, 0x00AD), (0x034F, 0x034F),
    (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
    (0x200B, 0x200F), (0x2028, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE007F), (0xE0100, 0xE01EF),
)

# High-risk UTS #39 Cyrillic and Greek Latin homoglyphs (Unicode 17 confusables.txt).
CONFUSABLE_TO_LATIN: dict[int, str] = {
    # Cyrillic lowercase
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c",
    0x0443: "y", 0x0445: "x", 0x0455: "s", 0x0456: "i", 0x0458: "j",
    0x04BB: "h", 0x0501: "d", 0x051B: "q", 0x051D: "w",
    # Cyrillic uppercase
    0x0410: "A", 0x0412: "B", 0x0415: "E", 0x041A: "K", 0x041C: "M",
    0x041D: "H", 0x041E: "O", 0x0420: "P", 0x0421: "C", 0x0422: "T",
    0x0425: "X", 0x0405: "S", 0x0406: "I", 0x0408: "J",
    # Greek lowercase
    0x03B1: "a", 0x03B5: "e", 0x03B9: "i", 0x03BA: "k", 0x03BD: "v",
    0x03BF: "o", 0x03C1: "p", 0x03C5: "u", 0x03C7: "x",
    # Greek uppercase
    0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H",
    0x0399: "I", 0x039A: "K", 0x039C: "M", 0x039D: "N", 0x039F: "O",
    0x03A1: "P", 0x03A4: "T", 0x03A5: "Y", 0x03A7: "X",
}

_TAG_TOKEN = re.compile(r"<U\+([0-9A-F]{4,6})>")
_ASCII_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def is_unicode_tag(point: int) -> bool:
    """True for the entire Unicode Tag block U+E0000..U+E007F (including unassigned U+E0000)."""
    return 0xE0000 <= point <= 0xE007F


def is_bidi_control(point: int) -> bool:
    """True for UAX #9 directional marks, embeddings, overrides and isolates."""
    return point in _BIDI_POINTS


def is_lone_surrogate(point: int) -> bool:
    """True for UTF-16 surrogate code points U+D800..U+DFFF."""
    return 0xD800 <= point <= 0xDFFF


def is_invisible_ignorable(point: int) -> bool:
    """True for controls, Default_Ignorable invisible selectors, tags and variation selectors."""
    return any(first <= point <= last for first, last in _IGNORABLE_RANGES)


def canonical_authority_line(text: str) -> str:
    """Injective ASCII authority projection (RPrompt643 Section 7.5).

    Every character outside printable ASCII 0x21..0x7E, and the badge delimiters '<', '>' and '\\',
    is encoded as '<U+XXXX>' (4+ uppercase hex digits). No normalization is performed, so the mapping
    is strictly injective over Unicode scalar sequences (including literal '<U+202E>' vs U+202E).
    """
    if type(text) is not str:
        raise TypeError("text must be str")
    out: list[str] = []
    for ch in text:
        o = ord(ch)
        if 0x21 <= o <= 0x7E and ch not in "<>\\":
            out.append(ch)
        else:
            out.append(f"<U+{o:04X}>")
    return "".join(out)


def decode_canonical_authority_line(encoded: str) -> str:
    """Exact left-to-right inverse of ``canonical_authority_line``."""
    if type(encoded) is not str:
        raise TypeError("encoded must be str")
    out: list[str] = []
    i = 0
    n = len(encoded)
    while i < n:
        ch = encoded[i]
        o = ord(ch)
        if ch == "<":
            match = _TAG_TOKEN.match(encoded, i)
            if match is None:
                raise ValueError(f"malformed canonical tag at offset {i}")
            point = int(match.group(1), 16)
            if point > 0x10FFFF:
                raise ValueError(f"code point out of range at offset {i}")
            expected = f"<U+{point:04X}>"
            if match.group(0) != expected:
                raise ValueError(f"non-canonical tag spelling at offset {i}")
            if 0x21 <= point <= 0x7E and chr(point) not in "<>\\":
                raise ValueError(f"unnecessarily escaped ASCII at offset {i}")
            out.append(chr(point))
            i = match.end()
        elif 0x21 <= o <= 0x7E and ch not in "<>\\":
            out.append(ch)
            i += 1
        else:
            raise ValueError(f"unexpected raw character at offset {i}")
    return "".join(out)


def script_of(ch: str) -> str:
    """Coarse UTS #39 script family for mixed-script and homoglyph inspection."""
    o = ord(ch)
    if (0x0041 <= o <= 0x005A or 0x0061 <= o <= 0x007A or 0x00C0 <= o <= 0x024F
            or 0x1E00 <= o <= 0x1EFF):
        return "Latin"
    if 0x0400 <= o <= 0x052F or 0x2DE0 <= o <= 0x2DFF or 0xA640 <= o <= 0xA69F:
        return "Cyrillic"
    if 0x0370 <= o <= 0x03FF or 0x1F00 <= o <= 0x1FFF:
        return "Greek"
    if 0x3040 <= o <= 0x309F:
        return "Hiragana"
    if 0x30A0 <= o <= 0x30FF or 0x31F0 <= o <= 0x31FF:
        return "Katakana"
    if 0xAC00 <= o <= 0xD7AF or 0x1100 <= o <= 0x11FF or 0x3130 <= o <= 0x318F:
        return "Hangul"
    if 0x4E00 <= o <= 0x9FFF or 0x3400 <= o <= 0x4DBF or 0x20000 <= o <= 0x2EBEF:
        return "Han"
    if 0x0600 <= o <= 0x06FF or 0x0750 <= o <= 0x077F or 0x08A0 <= o <= 0x08FF:
        return "Arabic"
    if 0x0590 <= o <= 0x05FF:
        return "Hebrew"
    if 0x0900 <= o <= 0x097F:
        return "Devanagari"
    if is_lone_surrogate(o) or is_invisible_ignorable(o) or o < 0x80:
        return "Common"
    cat = unicodedata.category(ch)
    if cat.startswith(("P", "S", "N", "Z", "C")):
        return "Common"
    return "Other"


def is_highly_restrictive_scripts(scripts: frozenset[str] | set[str]) -> bool:
    """UTS #39 Highly Restrictive script set test (permits legitimate Japanese and Korean mixes)."""
    resolved = frozenset(s for s in scripts if s != "Common")
    if len(resolved) <= 1:
        return True
    if resolved <= frozenset({"Latin", "Han", "Hiragana", "Katakana"}):
        return True
    if resolved <= frozenset({"Latin", "Han", "Hangul"}):
        return True
    return False


def uts39_skeleton(text: str) -> str:
    """Deterministic UTS #39 confusable skeleton (maps Cyrillic/Greek/fullwidth lookalikes to Latin)."""
    out: list[str] = []
    for ch in text:
        o = ord(ch)
        if is_lone_surrogate(o) or is_invisible_ignorable(o):
            continue
        if o in CONFUSABLE_TO_LATIN:
            out.append(CONFUSABLE_TO_LATIN[o])
        elif 0xFF01 <= o <= 0xFF5E:
            out.append(chr(o - 0xFEE0))
        else:
            out.append(ch)
    return "".join(out)


def inspect_unicode_safety(text: str) -> dict:
    """Inspect ``text`` for hidden/BiDi/Tag/confusable/mixed-script risks and compute canonical line."""
    if type(text) is not str:
        raise TypeError("text must be str")
    flags: set[str] = set()
    scripts: set[str] = set()
    for ch in text:
        o = ord(ch)
        if o > 0x7F:
            flags.add("non_ascii")
        if is_lone_surrogate(o):
            flags.add("lone_surrogate")
            continue
        if is_unicode_tag(o):
            flags.add("unicode_tag")
        if is_bidi_control(o):
            flags.add("bidi_control")
        if is_invisible_ignorable(o):
            flags.add("invisible_ignorable")
        if o in CONFUSABLE_TO_LATIN or (0xFF01 <= o <= 0xFF5E):
            flags.add("confusable_latin")
        sc = script_of(ch)
        if sc != "Common":
            scripts.add(sc)
    if not is_highly_restrictive_scripts(scripts):
        flags.add("mixed_script")
    canonical = canonical_authority_line(text)
    sorted_flags = sorted(flags)
    return {
        "canonical_line": canonical,
        "flags": sorted_flags,
        "profile": UNICODE_SAFETY_PROFILE,
        "requires_authority_line": bool(sorted_flags) or canonical != text,
        "scripts": sorted(scripts),
        "skeleton": uts39_skeleton(text),
    }


def _punycode_label(label: str) -> str:
    if not label:
        raise ValueError("invalid_authority_host: empty label")
    for ch in label:
        o = ord(ch)
        if is_lone_surrogate(o) or is_invisible_ignorable(o) or is_bidi_control(o) or is_unicode_tag(o):
            raise ValueError("invalid_authority_host: forbidden invisible or control character")
        if ch.isspace() or ch in "/\\:@?#[]":
            raise ValueError("invalid_authority_host: forbidden delimiter in host")
    if label.isascii():
        lowered = label.lower()
        if not _ASCII_LABEL.fullmatch(lowered):
            raise ValueError("invalid_authority_host: invalid ASCII label")
        if lowered.startswith("xn--"):
            try:
                decoded = lowered[4:].encode("ascii").decode("punycode")
            except UnicodeError as exc:
                raise ValueError("invalid_authority_host: invalid punycode label") from exc
            if not decoded or decoded.isascii():
                raise ValueError("invalid_authority_host: non-canonical punycode label")
        return lowered
    lowered = label.lower()
    if lowered.startswith("-") or lowered.endswith("-"):
        raise ValueError("invalid_authority_host: label starts or ends with hyphen")
    try:
        encoded = lowered.encode("punycode").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("invalid_authority_host: punycode encoding failed") from exc
    a_label = "xn--" + encoded
    if len(a_label) > 63 or not _ASCII_LABEL.fullmatch(a_label):
        raise ValueError("invalid_authority_host: encoded label exceeds bounds")
    return a_label


def format_authority_host(host: str) -> dict:
    """UTS #46 / RFC 3492 Punycode canonical authority host formatter (RPrompt643 Section 7.7).

    Never accepts filesystem paths or URLs with schemes/user-info/ports. Always emits both the
    injective canonical code-point spelling and the ASCII-compatible Punycode host.
    """
    if type(host) is not str or not host:
        raise ValueError("invalid_authority_host: empty host")
    if "/" in host or "\\" in host or ":" in host or "@" in host:
        raise ValueError("invalid_authority_host: path or URL delimiter not allowed")
    raw = host[:-1] if host.endswith(".") else host
    if not raw or raw.startswith(".") or ".." in raw:
        raise ValueError("invalid_authority_host: empty label")
    labels = raw.split(".")
    ascii_labels = [_punycode_label(lbl) for lbl in labels]
    ascii_host = ".".join(ascii_labels)
    if len(ascii_host) > 253:
        raise ValueError("invalid_authority_host: host exceeds 253 octets")
    info = inspect_unicode_safety(host)
    return {
        "ascii_host": ascii_host,
        "canonical_host": info["canonical_line"],
        "flags": info["flags"],
        "profile": UNICODE_SAFETY_PROFILE,
        "scripts": info["scripts"],
        "skeleton_host": info["skeleton"],
    }


def s0_authority_lines(
    fields: dict[str, str],
    *,
    host_keys: frozenset[str] = frozenset({"host", "domain", "authority_host"}),
) -> list[dict]:
    """Build deterministic S0 canonical authority line records for approval display."""
    rows: list[dict] = []
    for key in sorted(fields):
        value = fields[key]
        if type(key) is not str or type(value) is not str:
            raise TypeError("approval fields must be str -> str")
        info = inspect_unicode_safety(value)
        row = {
            "canonical_line": info["canonical_line"],
            "field": key,
            "flags": info["flags"],
            "profile": UNICODE_SAFETY_PROFILE,
            "readable": value,
            "requires_authority_line": info["requires_authority_line"],
            "scripts": info["scripts"],
            "skeleton": info["skeleton"],
        }
        if key in host_keys:
            row["ascii_host"] = format_authority_host(value)["ascii_host"]
        rows.append(row)
    return rows
