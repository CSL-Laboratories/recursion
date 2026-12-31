"""Row-level damage plans for the full-screen frame (CSL-238, W1.2, candidate). Used when ``frame_hz=120``.

``plan(previous, frame, width, height)`` compares the frame painted last with the next one and returns a
``Plan``: the damaged row regions (at most ``MAX_REGIONS``, merged by the smallest gaps, so a few scattered
changes never become a repaint of the whole surface) and the commands that repaint them. A command is a
``clear`` (one row, or the whole screen when its row is None) or a ``text`` (a row's text from one column on).
On a changed row whose style is the same, the text starts at the first character that differs; its column is
counted in terminal cells with ``sanitize.cell_width``, so a wide or combining character keeps its cells.

Commands are ordered by painter: ``chrome`` (the header), ``transcript`` (runs, output and other rows),
``pins`` (conditions and the error row) and ``overlays`` (the prompt), then by row.

``apply_ansi(plan, color)`` turns a plan into cursor-addressed updates. Applied over the screen the previous
frame left, they leave exactly the cells (characters and styles) that ``view.to_ansi`` of the new frame
would: each row is written with the same ``view`` row encoding and ends with an erase to the end of the row.
A first frame, a new size, a width of 0 (unknown) or a forced repaint (a stopped epoch) is a full plan: clear the
screen, write every row. A plan never holds a row past ``height``: the terminal would write it over the last one.
"""

from __future__ import annotations

import heapq
from typing import NamedTuple

from recursion_core.tui.sanitize import cell_width
from recursion_core.tui.view import Row, _row, checked_rows, has_uncertain_width

MAX_REGIONS = 8
_SPAN = 16  # characters of a row compared one by one; a longer shared start is compared as whole strings
CHROME, TRANSCRIPT, PINS, OVERLAYS = "chrome", "transcript", "pins", "overlays"
PAINTERS = (CHROME, TRANSCRIPT, PINS, OVERLAYS)  # the order commands are painted in
_RANK = {layer: i for i, layer in enumerate(PAINTERS)}
_PIN_STYLES = frozenset({"REFUSED", "UNAVAILABLE", "UNCERTAIN", "STALE", "UNRECONCILED", "error"})


class Command(NamedTuple):
    op: str  # "clear" or "text"
    row: int | None  # 0-based; None with "clear" is the whole screen
    col: int  # 0-based cell column the text starts at
    text: str
    style: str | None
    layer: str


class Plan(NamedTuple):
    width: int
    height: int
    damage: tuple[tuple[int, int], ...]  # half-open row ranges [top, bottom)
    commands: tuple[Command, ...]

    @property
    def full(self) -> bool:
        return bool(self.commands) and self.commands[0].op == "clear" and self.commands[0].row is None


def layer_of(style: str | None) -> str:
    if style == "header":
        return CHROME
    if style in _PIN_STYLES:
        return PINS
    if style == "prompt":
        return OVERLAYS
    return TRANSCRIPT


def merge_regions(changed: list[int], limit: int = MAX_REGIONS) -> list[tuple[int, int]]:
    """Runs of changed rows as half-open ranges; while there are more than ``limit``, the two with the
    smallest gap between them (the first such pair on a tie) become one."""

    if type(limit) is not int:  # infinity would merge nothing
        raise ValueError("limit is not a whole number of regions")
    rows = sorted(set(changed))
    if not {int}.issuperset(map(type, rows)):
        raise ValueError("a changed row is not a whole number")
    runs: list[tuple[int, int]] = []
    for r in rows:
        if runs and runs[-1][1] == r:
            runs[-1] = (runs[-1][0], r + 1)
        else:
            runs.append((r, r + 1))
    cap = max(1, limit)
    if len(runs) <= cap:
        return runs
    if cap == 1:
        return [(runs[0][0], runs[-1][1])]
    # Merging removes the smallest gap (lowest index first); equivalently, retain the largest gaps (highest index first).
    cuts = sorted(heapq.nlargest(cap - 1, range(len(runs) - 1), key=lambda i: (runs[i + 1][0] - runs[i][1], i)))
    out: list[tuple[int, int]] = []
    start = runs[0][0]
    for cut in cuts:
        out.append((start, runs[cut][1]))
        start = runs[cut + 1][0]
    out.append((start, runs[-1][1]))
    return out


def _columns(text: str) -> int:
    """Terminal cells ``text`` takes; every ASCII character is one cell (``cell_width``)."""

    if type(text) is str and text.isascii():
        return len(text)
    return sum(1 if ch < "\x80" else cell_width(ch) for ch in text)


def _same_prefix(old: str, new: str) -> int:
    """Characters ``old`` and ``new`` share at the start, backed off so no cell is split: the first character
    written is never a combining one, and the last one kept is never followed by one."""

    k, n = 0, min(len(old), len(new))
    if type(old) is str and type(new) is str and old.isascii() and new.isascii():
        # No ASCII character is combining, so the first mismatch is the answer. String equality skips a long shared
        # start in spans that double, so a mismatch near the start never copies more than a few characters.
        if n > _SPAN and old[:_SPAN] == new[:_SPAN]:
            k, end = _SPAN, 2 * _SPAN
            while old[k:end] == new[k:end]:
                if end >= n:
                    return n
                k, end = end, 2 * end
            n = min(n, end)
            while n - k > 4:  # the first mismatch is in [k, n]; it is n only where the shorter string ends
                mid = (k + n) // 2
                if old[k:mid] == new[k:mid]:
                    k = mid
                else:
                    n = mid
        while k < n and old[k] == new[k]:
            k += 1
        return k
    while k < n and old[k] == new[k]:
        k += 1
    while k > 0 and ((k < len(new) and cell_width(new[k]) == 0) or (k < len(old) and cell_width(old[k]) == 0)):
        k -= 1
    return k


def _by_painter(commands: list[Command]) -> tuple[Command, ...]:
    # Both callers emit in row order, which a stable sort preserves within each layer.
    commands.sort(key=lambda c: _RANK[c.layer])
    return tuple(commands)


def plan(previous: list[Row] | None, frame: list[Row], width: int, height: int, *, full: bool = False) -> Plan:
    """The plan that turns the screen ``previous`` left into ``frame`` (``height`` rows of at most ``width``
    cells). ``previous`` None, of another height, or ``full`` gives a full plan. A size that is not a whole number, 0
    or more, is a ValueError: no comparison with NaN holds, so rows would keep old cells."""

    if type(width) is not int or type(height) is not int or width < 0 or height < 0:
        raise ValueError("width and height are not whole numbers of cells, 0 or more")
    rows = checked_rows(frame)
    if len(rows) > height:
        rows = rows[:height]
    previous = None if previous is None else checked_rows(previous)
    if full or previous is None or not width or len(previous) != len(rows) or len(rows) != height:
        cleared = Command("clear", None, 0, "", None, CHROME)
        commands = [Command("text", r, 0, text, style, layer_of(style)) for r, (text, style) in enumerate(rows)]
        return Plan(width, height, ((0, len(rows)),) if rows else (), (cleared, *_by_painter(commands)))
    if rows == previous:
        return Plan(width, height, (), ())
    changed = [r for r in range(len(rows)) if rows[r] != previous[r]]
    regions = merge_regions(changed)
    commands = []
    for top, bottom in regions:
        for r in range(top, bottom):
            text, style = rows[r]
            old_text, old_style = previous[r]
            layer = layer_of(style)
            if rows[r] == previous[r]:  # inside a merged region: written again as it is
                commands.append(Command("text", r, 0, text, style, layer))
            elif not text:
                commands.append(Command("clear", r, 0, "", None, layer))
            else:
                k = col = 0
                if style == old_style and not has_uncertain_width(old_text):
                    if text.isascii():
                        col = k = _same_prefix(old_text, text)
                    elif not has_uncertain_width(text) and _columns(text) < width:
                        k = _same_prefix(old_text, text)
                        col = _columns(text[:k])
                commands.append(Command("text", r, col, text[k:], style, layer))
    return Plan(width, height, tuple(regions), _by_painter(commands))


def apply_ansi(p: Plan, color: bool) -> str:
    """The plan as terminal output: cursor-addressed rows, each ending with an erase to the row's end."""

    out = []
    for c in p.commands:
        if c.op == "clear" and c.row is None:
            out.append("\x1b[2J")
        elif c.op == "clear":
            out.append(f"\x1b[{c.row + 1};1H\x1b[K")
        else:
            end_col = c.col + _columns(c.text)
            uncertain = c.col == 0 and has_uncertain_width(c.text)
            pre_clear = (not p.full) and (uncertain or (end_col >= p.width and not c.text.isascii()))
            out.append(
                f"\x1b[{c.row + 1};{c.col + 1}H"
                + _row(
                    c.text,
                    c.style,
                    color,
                    erase_end=end_col < p.width and not uncertain,
                    clear_before=pre_clear,
                )
            )
    return "".join(out)
