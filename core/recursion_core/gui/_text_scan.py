"""Sparse scans for S1 text. Only printable ASCII is independent of the Unicode profile.

Also what the workspace's stream reader needs for engine records: a strict decoder, a depth check and
surrogate repair.
"""

import json
import re

# The admitted projections also need whole-string checks for their ASCII shortcuts.
_PRINTABLE = r"\x20-\x7e"
_LITERAL = r"\x20-\x5b\x5d-\x7e"  # Backslash introduces a reversible escape.
PRINTABLE_ASCII = re.compile(f"[{_PRINTABLE}]*")
CLEAN_ASCII = re.compile(f"[{_LITERAL}]*")
_NON_PRINTABLE_ASCII = re.compile(f"[^{_PRINTABLE}]")
_ESCAPE_RUN = re.compile(f"[^{_LITERAL}]+")


def all_displayable(text: str, displayable) -> bool:
    """Check a string, stopping at the first refusal even for large max_len."""
    if type(text) is not str:
        text = str.__str__(text)  # a subclass may answer len() and comparisons as it likes
    if len(text) == 1:
        return " " <= text <= "~" or displayable(text)
    for match in _NON_PRINTABLE_ASCII.finditer(text):
        if not displayable(match[0]):
            return False
    return True


def _unicode_escape(ch):
    cp = ord(ch)
    return ("\\u%04x" if cp <= 0xFFFF else "\\U%08x") % cp


def escape_char(ch, ascii_only, displayable):
    if ch == "\\":
        return "\\\\"
    if not displayable(ch) or (ascii_only and ord(ch) > 0x7E):
        return _unicode_escape(ch)
    return ch


def escape_sparse(text: str, ascii_only: bool, displayable) -> str:
    if type(text) is not str:
        text = str.__str__(text)  # or isascii(), isprintable() and replace()
    # A single replace also handles long runs of backslashes in printable ASCII.
    if text.isascii() and text.isprintable():
        return text.replace("\\", "\\\\")

    # One callback per run, with replacements shared only within this scan.
    replacements = {"\\": "\\\\"}

    def replace_run(match):
        out = []
        for ch in match[0]:
            replacement = replacements.get(ch)
            if replacement is None:
                # Apart from backslash, every match needs escaping in ASCII mode.
                replacement = _unicode_escape(ch) if ascii_only else escape_char(ch, False, displayable)
                if len(replacements) < 1024:  # Bound storage even for unadmitted text.
                    replacements[ch] = replacement
            out.append(replacement)
        return "".join(out)

    return _ESCAPE_RUN.sub(replace_run, text)


def escape_iterable(text, ascii_only, displayable) -> str:
    # Preserve custom iteration and the order and number of truth tests on ascii_only.
    out = []
    for ch in text:
        out.append(escape_char(ch, ascii_only, displayable))
    return "".join(out)


def well_formed(text: str) -> str:
    """``text`` with split surrogate pairs joined and every lone surrogate as U+FFFD, so it always encodes."""
    if text.isascii():
        return text
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return text


def deeper_than(value, levels: int) -> bool:
    """Whether dicts and lists nest more than ``levels`` deep in ``value``. Never recurses."""
    nodes = [value] if type(value) is dict or type(value) is list else []
    for _ in range(levels):
        nodes = [kid for node in nodes for kid in (node.values() if type(node) is dict else node)
                 if type(kid) is dict or type(kid) is list]
        if not nodes:
            return False
    return bool(nodes)


def _unique(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def _no_constant(_token):
    raise ValueError("not JSON")


_DECODE = json.JSONDecoder(object_pairs_hook=_unique, parse_constant=_no_constant).decode  # built once, not per record


def decode_strict(raw):
    """``json.loads`` for one str or bytes record, with ValueError for a repeated key, NaN or Infinity too."""
    if type(raw) is str:
        return _DECODE(raw)
    return json.loads(raw, object_pairs_hook=_unique, parse_constant=_no_constant)
