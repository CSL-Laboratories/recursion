"""W1.2 (CSL-238): row-level damage plans and their cursor-addressed paint.

A small cell emulator (characters, wide-cell continuations, combining marks and SGR per cell) is fed the full
``view.to_ansi`` repaint of every frame on one screen and the damage paints on another; after every frame of a
110-frame sequence (resizes and a forced repaint included) the two screens hold the same cells.
"""

from __future__ import annotations

import random
import re
import unittest

from recursion_core.tui import damage
from recursion_core.tui.sanitize import cell_width, clip
from recursion_core.tui.view import to_ansi

_TOKEN = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])|(\r)|(\n)|(.)", re.S)
STYLES = (None, None, None, "header", "error", "UNCERTAIN", "prompt", "selected", "STALE")
POOL = ("a", "b", "c", " ", "-", "|", "\u4e2d", "\u00e9", "e\u0301", "xy", "\u65e5")


class Screen:
    def __init__(self, width: int, height: int) -> None:
        self.width, self.height = width, height
        self.cells = [[(" ", None)] * width for _ in range(height)]
        self.row = self.col = 0
        self.sgr = None

    def _erase(self, row: int, start: int) -> None:
        for c in range(max(0, start), self.width):
            self.cells[row][c] = (" ", None)

    def feed(self, text: str) -> None:
        for m in _TOKEN.finditer(text):
            params, final, cr, lf, ch = m.groups()
            if final:
                if final == "H":
                    r, _, c = (params or "1;1").partition(";")
                    self.row, self.col = int(r or 1) - 1, int(c or 1) - 1
                elif final == "K":
                    self._erase(self.row, self.col)
                elif final == "J" and params == "2":
                    for r in range(self.height):
                        self._erase(r, 0)
                elif final == "J":
                    self._erase(self.row, self.col)
                    for r in range(self.row + 1, self.height):
                        self._erase(r, 0)
                elif final == "m":
                    self.sgr = None if params in ("", "0") else params
                # other modes (?1049h, ?25l, ...) leave the cells alone
            elif cr:
                self.col = 0
            elif lf:
                self.row = min(self.row + 1, self.height - 1)
            else:
                w = cell_width(ch)
                if w == 0:  # a combining mark joins the cell before it
                    j = self.col - 1
                    while j > 0 and self.cells[self.row][j][0] == "":
                        j -= 1
                    if j >= 0 and self.col > 0:
                        base, style = self.cells[self.row][j]
                        self.cells[self.row][j] = (base + ch, style)
                    continue
                if self.col + w <= self.width:
                    self.cells[self.row][self.col] = (ch, self.sgr)
                    if w == 2:
                        self.cells[self.row][self.col + 1] = ("", self.sgr)
                self.col += w


def random_row(rng: random.Random, width: int) -> tuple[str, str | None]:
    text = "".join(rng.choice(POOL) for _ in range(rng.randint(0, width)))
    return clip(text, width), rng.choice(STYLES)


def edit(rng: random.Random, frame: list, width: int, changes: int) -> list:
    frame = list(frame)
    for _ in range(changes):
        r = rng.randrange(len(frame))
        text, style = frame[r]
        kind = rng.randrange(5)
        if kind == 0:
            frame[r] = random_row(rng, width)
        elif kind == 1:
            frame[r] = (clip(text + rng.choice(POOL), width), style)
        elif kind == 2:
            frame[r] = (text[:rng.randint(0, len(text))], style)
        elif kind == 3:
            frame[r] = (text, rng.choice(STYLES))
        else:
            cut = rng.randint(0, len(text))
            frame[r] = (clip(text[:cut] + rng.choice(POOL) + text[cut + 1:], width), style)
    return frame


class DamageTests(unittest.TestCase):
    def test_damage_matches_full_repaint(self) -> None:
        for color in (True, False):
            rng = random.Random(20261214 + color)
            width, height = 30, 12
            frame = [random_row(rng, width) for _ in range(height)]
            full_screen, damage_screen = Screen(width, height), Screen(width, height)
            previous, full_bytes, damage_bytes, partial_plans = None, 0, 0, 0
            for n in range(110):
                resized = False
                if n == 50:  # a new size: both terminals start blank at it
                    width, height, resized = 22, 9, True
                    frame = [random_row(rng, width) for _ in range(height)]
                    full_screen, damage_screen = Screen(width, height), Screen(width, height)
                elif n:
                    frame = edit(rng, frame, width, rng.choice((0, 1, 2, 3, 12)))
                full = n == 80  # a stopped epoch forces the next presentation to repaint everything
                ref = ("\x1b[2J" if resized else "") + to_ansi(frame, color)
                full_screen.feed(ref)
                p = damage.plan(None if resized else previous, frame, width, height, full=full)
                out = damage.apply_ansi(p, color)
                damage_screen.feed(out)
                with self.subTest(color=color, frame=n):
                    self.assertEqual(damage_screen.cells, full_screen.cells)
                    self.assertLessEqual(len(p.damage), damage.MAX_REGIONS)
                    self.assertEqual(p.full, bool(previous is None or resized or full))
                full_bytes += len(ref)
                damage_bytes += len(out)
                partial_plans += not p.full
                previous = frame
            self.assertGreater(partial_plans, 100)
            self.assertLess(damage_bytes, full_bytes)

    def test_damage_bounded_regions(self) -> None:
        width, height = 20, 40
        base = [(f"row {i}", None) for i in range(height)]

        def changed(rows: list[int]) -> list:
            return [(f"row {i}X", None) if i in rows else base[i] for i in range(height)]

        p = damage.plan(base, changed([0, 3, 6]), width, height)
        self.assertEqual(p.damage, ((0, 1), (3, 4), (6, 7)))
        self.assertEqual(len(p.commands), 3)
        self.assertFalse(p.full)

        scattered = list(range(0, height, 2))  # 20 runs of one row
        p = damage.plan(base, changed(scattered), width, height)
        self.assertEqual(len(p.damage), damage.MAX_REGIONS)
        self.assertNotEqual(p.damage, ((0, height),))
        covered = {r for top, bottom in p.damage for r in range(top, bottom)}
        self.assertLessEqual(set(scattered), covered)
        self.assertLess(len(covered), height)
        self.assertEqual({c.row for c in p.commands}, covered)

        p = damage.plan(base, changed(list(range(10, 21))), width, height)
        self.assertEqual(p.damage, ((10, 21),))
        self.assertEqual(damage.plan(base, list(base), width, height), damage.Plan(width, height, (), ()))

        # A changed row is written from its first differing cell, counted in cells.
        wide = [("\u4e2d\u4e2dab", None)] + base[1:]
        p = damage.plan(wide, [("\u4e2d\u4e2dac", None)] + base[1:], width, height)
        self.assertEqual([(c.op, c.row, c.col, c.text) for c in p.commands], [("text", 0, 5, "c")])
        p = damage.plan(base, [("", None)] + base[1:], width, height)
        self.assertEqual([(c.op, c.row) for c in p.commands], [("clear", 0)])

    def test_painter_order(self) -> None:
        rows = [("> type", "prompt"), ("UNCERTAIN: r1", "UNCERTAIN"), ("out 1", None), ("-- header", "header"),
                ("error 1: x", "error"), ("out 2", None)]
        expect = ["chrome", "transcript", "pins", "overlays"]
        self.assertEqual(list(damage.PAINTERS), expect)

        def layers(p) -> list[str]:
            seen: list[str] = []
            for c in p.commands:
                if c.row is not None and (not seen or seen[-1] != c.layer):
                    seen.append(c.layer)
            return seen

        full = damage.plan(None, rows, 20, len(rows))
        self.assertEqual((full.commands[0].op, full.commands[0].row), ("clear", None))
        self.assertEqual(layers(full), expect)
        self.assertEqual([c.row for c in full.commands[1:]], [3, 2, 5, 1, 4, 0])
        changed = [(text + "!", style) for text, style in rows]
        partial = damage.plan(rows, changed, 20, len(rows))
        self.assertFalse(partial.full)
        self.assertEqual(layers(partial), expect)
        self.assertEqual([c.row for c in partial.commands], [3, 2, 5, 1, 4, 0])


if __name__ == "__main__":
    unittest.main()
