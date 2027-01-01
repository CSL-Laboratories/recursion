"""Thin view layer: a frame is a list of (text, style) rows (CSL-799, candidate).

The app builds frames from sanitized text only; this module turns a frame into plain text (tests,
screen readers), into one full-screen ANSI repaint, or into inline paints that keep scrollback.
Colour is decoration on top of text labels, never the only signal, and is off when ``NO_COLOR`` is set
to a non-empty value (https://no-color.org). Swapping the toolkit later means replacing this module and ``term.py`` only.

This is the last step before the terminal, so it does not rely on its callers: ``inert`` lets no control, bidi or
invisible character of a row through, ``checked_rows`` takes a frame only as rows of real text, and a size that is
not a positive whole number counts as unknown, which clears the screen and never leaves an old cell on it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

from recursion_core.tui.sanitize import _EXTRA, _POST_15_0_RANGES, _marked, _next_marked, cell_width

Row = tuple[str, str | None]

_SGR = {"header": "1", "REFUSED": "1;31", "UNAVAILABLE": "1;31", "UNCERTAIN": "1;33", "STALE": "1;35",
        "UNRECONCILED": "1;33", "error": "1;31", "selected": "7", "prompt": "1"}


# The characters the sanitizer marks that ``str.isprintable`` passes on some supported Python: the fillers, the
# variation selectors, and what newer Unicode data assigns. ``inert`` asks ``_marked`` about any row that has one.
_PRINTABLE_MARKED = re.compile("[%s\ufe00-\ufe0f\U000e0100-\U000e01ef%s]" % (
    "".join(sorted(_EXTRA)), "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in _POST_15_0_RANGES)))


def exact_text(value: str) -> str:
    """``value`` as a plain ``str``: a subclass cannot answer for its text with methods of its own."""

    return value if type(value) is str else str.__str__(value)  # a TypeError for anything that is not text


def inert(text: str) -> str:
    """``text`` with every character the sanitizer would mark (a control, a bidi or an invisible character, a lone
    surrogate) shown as U+FFFD in the same number of cells. Sanitized text has none and comes back as it is."""

    text = exact_text(text)
    if text.isprintable() and (text.isascii() or _PRINTABLE_MARKED.search(text) is None):
        return text
    if _next_marked(text, 0) == len(text):  # a wide or no-break space is not printable, and is not marked
        return text
    return "".join("\ufffd" * cell_width(ch) if _marked(ch) else ch for ch in text)


def checked_rows(frame: Iterable[Row]) -> list[Row]:
    """The rows of ``frame`` in a new list, each a tuple of plain text and a style. A string is not a frame and not a
    row: it would be read as its characters."""

    if isinstance(frame, (str, bytes)):
        raise TypeError("a frame is a list of rows, not one string")
    rows = list(frame)
    for row in rows:  # every frame of the app passes here, so the usual row costs only these type checks
        if type(row) is tuple:
            text, style = row
            if type(text) is str and (style is None or type(style) is str):
                continue
        return [_checked_row(row) for row in rows]
    return rows


def _checked_row(row: Row) -> Row:
    if isinstance(row, (str, bytes)):
        raise TypeError("a row is a (text, style) pair, not one string")
    text, style = row
    return exact_text(text), None if style is None else exact_text(style)


def _checked_lines(lines: Iterable[str]) -> list[str]:
    if isinstance(lines, (str, bytes)):
        raise TypeError("finished lines are a list of lines, not one string")
    return [inert(line) for line in lines]


def _size(value: int | None) -> int | None:
    """A terminal dimension, or None (unknown) for anything but a positive whole number (a bool is not one)."""

    return value if type(value) is int and value > 0 else None


def color_enabled(environ: Mapping[str, str]) -> bool:
    return not environ.get("NO_COLOR") and environ.get("TERM") != "dumb"


def to_text(frame: list[Row]) -> str:
    return "\n".join(inert(text).rstrip() for text, _ in checked_rows(frame))


# Skin tones, regional indicators, and the Hangul vowel and trailing jamo of both blocks.
_UNCERTAIN = re.compile(r"[\U0001f3fb-\U0001f3ff\U0001f1e6-\U0001f1ff\u1160-\u11ff\ud7b0-\ud7ff]")


def _row_width(text: str) -> int:
    if type(text) is str and text.isascii():  # every ASCII character is one cell (``cell_width``)
        return len(text)
    return sum(1 if ch < "\x80" else cell_width(ch) for ch in text)


def has_uncertain_width(text: str) -> bool:
    """True when ``text`` contains clusters whose physical column width varies across terminals."""
    text = exact_text(text)
    return not text.isascii() and _UNCERTAIN.search(text) is not None


def _cell_clusters(text: str) -> list[tuple[str, int]]:
    starts: list[int] = []  # where each cluster starts: one slice a cluster, however many marks it holds
    widths: list[int] = []
    for i, ch in enumerate(text):
        w = 1 if ch < "\x80" else cell_width(ch)
        if w or not starts:
            starts.append(i)
            widths.append(w)
    return [(text[start:end], w) for start, end, w in zip(starts, [*starts[1:], len(text)], widths)]


def _window_command_prompt(text: str, width: int, cursor_mark: str) -> str:
    clusters = _cell_clusters(text)
    if not clusters or width <= 0:
        return ""
    anchor = len(clusters) - 1
    if cursor_mark and cursor_mark in text:
        for idx, (chunk, _w) in enumerate(clusters):
            if cursor_mark in chunk:
                anchor = idx
                break
    if width == 1:
        chunk, cw = clusters[anchor]
        return chunk if cw <= 1 else "\u2026"
    # Cursor near the start: keep the prefix and anchor visible with a trailing ellipsis.
    prefix_w = sum(w for _, w in clusters[:anchor + 1])
    if anchor < len(clusters) - 1 and prefix_w <= width - 1:
        hi = anchor + 1
        used = prefix_w
        while hi < len(clusters) and used + clusters[hi][1] <= width - 1:
            used += clusters[hi][1]
            hi += 1
        return "".join(c for c, _ in clusters[:hi]) + "\u2026"
    # Cursor at or near the end: keep the trailing end visible with a leading ellipsis.
    suffix_w = sum(w for _, w in clusters[anchor:])
    if suffix_w <= width - 1:
        lo = anchor
        used = suffix_w
        while lo > 0 and used + clusters[lo - 1][1] <= width - 1:
            lo -= 1
            used += clusters[lo][1]
        return "\u2026" + "".join(c for c, _ in clusters[lo:])
    # Cursor in the middle of a long input: keep cursor plus surrounding context visible.
    right_ell = width >= 3
    budget = width - (2 if right_ell else 1)
    lo, hi = anchor, anchor + 1
    used = clusters[anchor][1]
    if used > budget:
        if used <= width:
            return clusters[anchor][0]
        return "\u2026"
    right_goal = max(1, budget // 4)
    right_used = 0
    while hi < len(clusters) and right_used + clusters[hi][1] <= right_goal and used + clusters[hi][1] <= budget:
        used += clusters[hi][1]
        right_used += clusters[hi][1]
        hi += 1
    while lo > 0 and used + clusters[lo - 1][1] <= budget:
        lo -= 1
        used += clusters[lo][1]
    while hi < len(clusters) and used + clusters[hi][1] <= budget:
        used += clusters[hi][1]
        hi += 1
    tail = "\u2026" if right_ell and hi < len(clusters) else ""
    return "\u2026" + "".join(c for c, _ in clusters[lo:hi]) + tail


def clip_prompt_row(
    text: str,
    width: int,
    *,
    command: bool,
    hints: bool = False,
    clip_fn,
    cursor_mark: str = "\u258f",
) -> str:
    """Clip a bottom prompt row at full width, preserving active input or clean whole key hints."""
    if type(width) is not int:
        raise ValueError("width is not a whole number of cells")
    text = exact_text(text)
    if width <= 0:
        return ""
    if _row_width(text) <= width:
        return text
    if command:
        return _window_command_prompt(text, width, cursor_mark)
    if hints and text.startswith("recursion: ") and "  " in text and width > len("recursion: "):
        parts = text[len("recursion: "):].split("  ")
        budget = width - 1
        shown: list[str] = []
        used = len("recursion: ")
        for item in parts:
            add = _row_width(item) + (2 if shown else 0)
            if used + add > budget:
                break
            shown.append(item)
            used += add
        return "recursion: " + "  ".join(shown)
    return clip_fn(text, width)


def _row(text: str, style: str | None, color: bool, *, erase_end: bool = True, clear_before: bool = False) -> str:
    text = inert(text)
    code = _SGR.get(style or "") if color else None
    prefix = "\x1b[K" if clear_before else ""
    suffix = "\x1b[K" if erase_end else ""
    if code:
        return f"{prefix}\x1b[{code}m{text}\x1b[0m{suffix}"
    return f"{prefix}{text}{suffix}" if prefix or suffix else text


def to_ansi(
    frame: list[Row],
    color: bool,
    *,
    width: int | None = None,
    height: int | None = None,
) -> str:
    """Alternate screen: home the cursor and repaint every row. Rows are already sanitized and clipped. Rows past
    ``height`` are not written: each would scroll the first ones away."""
    frame, width, height = checked_rows(frame), _size(width), _size(height)
    if height is not None and len(frame) > height:
        frame = frame[:height]
    if not frame:
        return "\x1b[H\x1b[J"
    last = frame[-1][0]
    if width is None or (height is None and (_row_width(last) >= width or has_uncertain_width(last))):
        return "\x1b[H\x1b[J" + "\r\n".join(_row(text, style, color, erase_end=False) for text, style in frame)
    parts = ["\x1b[H"]
    for text, style in frame:
        if text.isascii():
            erase, pre_clear = len(text) < width, False
        else:
            erase = not has_uncertain_width(text) and _row_width(text) < width
            pre_clear = not erase
        parts.append(_row(text, style, color, erase_end=erase, clear_before=pre_clear))
        parts.append("\r\n")
    if erase:
        parts[-1] = "\x1b[J"
    elif height is not None and len(frame) < height:
        parts.append("\x1b[J")
    else:
        parts.pop()
    return "".join(parts)


class InlinePainter:
    """``--no-alt-screen``: the normal buffer keeps its scrollback. Unlike ``to_ansi`` this never homes
    the cursor or clears above its own live region. Each finished line is written once, above the live
    region, and scrolls away as plain text; only the few live rows at the bottom are redrawn. ``live_height``
    changes only once the whole output is made, so a paint that fails leaves the live region to the next one."""

    def __init__(self, color: bool) -> None:
        self.color = color
        self.live_height = 0

    def _erase_live(self) -> str:
        if not self.live_height:
            return ""
        up = f"\x1b[{self.live_height - 1}A" if self.live_height > 1 else ""
        return f"\r{up}\x1b[J"  # back to the first live row, clear from there down

    def paint(self, finished: list[str], live: list[Row]) -> str:
        """Rows in ``live`` must already be clipped to less than the terminal width (no autowrap)."""

        rows = checked_rows(live)
        out = self._erase_live() + "".join(f"{line}\r\n" for line in _checked_lines(finished))
        out += "\r\n".join(_row(text, style, self.color) for text, style in rows)
        self.live_height = len(rows)
        return out

    def end(self, finished: list[str]) -> str:
        """The last finished lines, then no live region, so the shell prompt follows the output."""

        out = self._erase_live() + "".join(f"{line}\r\n" for line in _checked_lines(finished))
        self.live_height = 0
        return out
