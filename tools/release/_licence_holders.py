"""Pure text/holder/policy evaluators for release licence checks (no subprocess/os exec)."""
from __future__ import annotations

import bisect
import re
from typing import Callable

if __package__:
    from . import _licence_markdown as _md
else:
    import _licence_markdown as _md

# U+00A9, or a character reference a reader sees as it (HTML takes `&copy` without its semicolon).
_SIGN = r"(?:\u00a9|&copy(?:;|(?![=A-Za-z0-9]))|&\#0*169(?:;|(?![0-9]))|&\#x0*a9(?:;|(?![0-9a-f])))"
# Match copyright lines with a 4-digit year, or with (c) / U+00A9 even without a year.
COPYRIGHT_LINE = re.compile(
    rf"(?:\bcopyright\s*(?:(?:\(c\)|{_SIGN})(?:\s*[0-9]{{4}})?|[0-9]{{4}})|{_SIGN}(?:\s*[0-9]{{4}})?)",
    re.I,
)
HOLDER_STATEMENT = re.compile(r"\bcopyright\s+(?:holder\s+is|holders\s+are)\s+", re.I)


def notice_problems_from_data(data: bytes | None, *, notice_text: str) -> list[str]:
    found: list[str] = []
    if data is not None and _md._text(data) != notice_text:
        have, want = _md._text(data).splitlines(), notice_text.splitlines()
        line = next((i for i, (a, b) in enumerate(zip(have, want)) if a != b), min(len(have), len(want)))
        found.append(f"NOTICE is not NOTICE_TEXT (from line {line + 1}): the holder is HOLDER and nothing is added")
    return found


def contributing_problems_from_data(
    data: bytes | None, *, sign_off_heading: str, sign_off: str,
) -> list[str]:
    found: list[str] = []
    if data is None:
        return found
    text = _md._text(data)
    if text.count(sign_off_heading) != 1:
        found.append("CONTRIBUTING.md does not have exactly one sign-off section")
        return found
    if "\n" + sign_off_heading not in "\n" + _md._visible(text):
        found.append("CONTRIBUTING.md's sign-off heading is not a line of its own outside comments and fences")
    if text.split(sign_off_heading, 1)[1].split("\n## ", 1)[0] != sign_off:
        found.append("CONTRIBUTING.md's sign-off section is not SIGN_OFF word for word")
    return found


def _reading(seen: list[tuple[str, str]], contact: str) -> tuple[str, str, bool]:
    """Join `seen` as written and again as read (escapes and references decoded): both, and if all are `contact`."""
    written = "".join(piece for _, piece in seen)
    spans = _md._addresses(written)
    read_parts: list[str] = []
    literal: list[int] = []
    done = ahead = size = 0
    for kind, piece in seen:
        piece_start = done
        last = done + len(piece)
        attrs = (
            [(piece_start + a, piece_start + b) for a, b in _md._attribute_spans(piece, markdown=True) if a < b]
            if kind in ("shown", "reference") and "<" in piece and "=" in piece
            else []
        )
        attr_i = 0
        while done < last:
            while ahead < len(spans) and spans[ahead][1] <= done:
                ahead += 1
            while attr_i < len(attrs) and attrs[attr_i][1] <= done:
                attr_i += 1
            start, end = spans[ahead] if ahead < len(spans) else (last, last)
            if kind == "code" or start <= done:
                cut = last if kind == "code" else min(end, last)
                part = written[done:cut]
            elif kind == "raw":
                cut = min(start, last)
                part = _md._decoded_html5(written[done:cut], size, literal)
            elif attr_i < len(attrs) and attrs[attr_i][0] <= done:
                cut = min(start, attrs[attr_i][1], last)
                part = _md._decoded_html5(written[done:cut], size, literal)
            else:
                next_attr = attrs[attr_i][0] if attr_i < len(attrs) else last
                cut = min(start, next_attr, last)
                part = _md._decoded(written[done:cut], size, literal)
            read_parts.append(part)
            size, done = size + len(part), cut
    read = "".join(read_parts)

    def marks(start: int, end: int) -> set[int]:
        return {at - start for at in literal[bisect.bisect_left(literal, start):bisect.bisect_left(literal, end)]}

    return written, read, (
        all(_md._is_contact(written[s:e], contact, {0} if _md._escaped(written, s) else set()) for s, e in spans)
        and all(_md._is_contact(read[s:e], contact, marks(s, e)) for s, e in _md._addresses(read))
    )


def security_problems_from_data(
    data: bytes | None,
    *,
    contact: str,
    security_parts: tuple[str, ...],
    public_issue: str,
) -> list[str]:
    found: list[str] = []
    if data is None:
        return found
    source = _md._text(data)
    # Single Markdown/HTML AST parse reused across visibility and address checks.
    pieces = _md._pieces(source)
    text = "\n" + _md._visible_from_pieces(pieces, include_indented=False)
    for part in security_parts:
        if "\n" + part not in text:
            found.append(f"SECURITY.md has no {part.strip()!r}")
        elif part.startswith("## ") and not all(
            section.split("\n## ", 1)[0].strip() for section in text.split("\n" + part)[1:]
        ):
            found.append(f"SECURITY.md's section {part.strip()!r} is empty")
    if re.search(r"(?m)^[ \t]*>[ \t]*\*\*Draft\.\*\*", _md._visible_from_pieces(pieces, include_indented=True)):
        found.append("SECURITY.md still carries a draft banner")
    found += [
        f"SECURITY.md does not say {sentence!r}"
        for sentence in (f"Report it privately to {contact}.", public_issue)
        if sentence not in text
    ]

    # A link reference definition renders as nothing, but its destination and title are read as text is.
    read_kinds = ("shown", "code", "raw", "reference")
    seen = [(kind, piece) for kind, piece in pieces if kind in read_kinds]
    written, read, named = _reading(seen, contact)
    # An address may be split by tags or links that a reader does not see (`a<b></b>@c.example`).
    joined = [(k, _md._joined(p, k == "shown") if k in ("shown", "raw") else p) for k, p in seen]

    def bad_mailto(blob: str) -> bool:
        for chunk in _md._mailto_targets(blob):
            if any(chunk[s:e] != contact for s, e in _md._addresses(chunk)):
                return True
        return False

    unseen = [piece for kind, piece in pieces if kind not in read_kinds]
    if (
        not named
        or (joined != seen and not _reading(joined, contact)[2])
        or any(piece[s:e] != contact for piece in unseen for s, e in _md._addresses(piece))
        or bad_mailto(written)
        or bad_mailto(read)
        or any(bad_mailto(piece) for piece in unseen)
    ):
        found.append("SECURITY.md holds an e-mail address that is not its contact (CONTACT)")
    return found


def holder_problems_from_data(
    files: tuple[str, ...],
    get_data: Callable[[str], bytes | None],
    *,
    copyright_line: str,
    holder: str,
) -> list[str]:
    """Check every copyright line and holder statement in O(N) time per file."""
    found: list[str] = []
    holder_words = r"\s*" + r"\s+".join(re.escape(w) for w in holder.split())
    if holder.endswith("."):
        holder_re = re.compile(holder_words)
        # Reject glued text, same-paragraph lowercase conjunctions/delimiters, or same-line extra words after a
        # period-ending HOLDER (capitalized next-line sentences such as "\nOr see NOTICE." pass by design).
        period_bad_tail = re.compile(r"(?:[^\s.\-)]|[ \t]*(?:\n[ \t]*)?(?:[,;&/]|(?:and|or|with)\b)|[ \t]+[A-Za-z])")
    else:
        holder_re = re.compile(holder_words + r"\s*\.")
        period_bad_tail = None
    for rel in files:
        data = get_data(rel)
        if data is None:
            continue
        text = _md._text(data)
        line_no, prev_pos = 1, 0
        for mark in COPYRIGHT_LINE.finditer(text):
            start = mark.start()
            line_no += text.count("\n", prev_pos, start)
            prev_pos = start
            limit = min(len(text), start + len(copyright_line) + 64)
            end = text.find("\n", start, limit)
            if end < 0 and limit < len(text):
                found.append(f"{rel} has a copyright line that is not COPYRIGHT (line {line_no})")
                continue
            rest = text[start:limit if end < 0 else end].rstrip(" \t")
            if rest.endswith("-->"):
                rest = rest[:-3].rstrip(" \t")
            if rest != copyright_line:
                found.append(f"{rel} has a copyright line that is not COPYRIGHT (line {line_no})")
        line_no, prev_pos = 1, 0
        for mark in HOLDER_STATEMENT.finditer(text):
            start = mark.start()
            line_no += text.count("\n", prev_pos, start)
            prev_pos = start
            window = text[mark.end():mark.end() + 4 * len(holder) + 64]
            matched = holder_re.match(window)
            if not matched:
                found.append(f"{rel} names a copyright holder that is not HOLDER (line {line_no})")
            elif period_bad_tail is not None:
                tail = window[matched.end():]
                if tail.startswith("."):
                    tail = tail[1:]
                if period_bad_tail.match(tail):
                    found.append(f"{rel} names a copyright holder that is not HOLDER (line {line_no})")
    return found
