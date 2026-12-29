#!/usr/bin/env python3
"""Regression tests for full-width TUI rendering, prompt clipping, width oracle, and damage merging."""

from __future__ import annotations

import random
import re
import unicodedata
import unittest
from collections.abc import Callable
from unittest import mock

from recursion_core.tui import damage, sanitize, view
from recursion_core.tui.app import TuiApp
from recursion_core.tui.sanitize import clip
from recursion_core.tui.tests.fakes import Clock, FakeDriver

_ANSI_TOKEN = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])|(\r)|(\n)|(.)", re.S)


def _wcwidth_char_width(ch: str, *, jamo_zero_width: bool = True) -> int:
    """Independent wcwidth-aligned cell-width oracle (does not call sanitize.cell_width)."""
    o = ord(ch)
    if jamo_zero_width and (0x1160 <= o <= 0x11FF or 0xD7B0 <= o <= 0xD7FF):
        return 0
    cat = unicodedata.category(ch)
    if cat in ("Mn", "Me", "Cf") or unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def _is_skin_tone(ch: str) -> bool:
    return 0x1F3FB <= ord(ch) <= 0x1F3FF


class DelayedWrapScreen:
    """Independent VT100/xterm delayed-autowrap (xenl) terminal model with CHA and wide-cell overwrite."""

    def __init__(
        self,
        width: int,
        height: int,
        *,
        combine_emoji_modifiers: bool = True,
        jamo_zero_width: bool = True,
        char_width_fn: Callable[[str], int] | None = None,
    ) -> None:
        self.width = width
        self.height = height
        self.combine_emoji_modifiers = combine_emoji_modifiers
        self.char_width_fn = char_width_fn or (
            lambda ch: _wcwidth_char_width(ch, jamo_zero_width=jamo_zero_width)
        )
        self.cells: list[list[tuple[str, str | None]]] = [
            [(" ", None) for _ in range(width)] for _ in range(height)
        ]
        self.row = 0
        self.col = 0
        self.pending_wrap = False
        self.sgr: str | None = None
        self.scrolls = 0

    def _clear_broken_wide(self, row: int, col: int) -> None:
        if not (0 <= col < self.width):
            return
        ch, _ = self.cells[row][col]
        if ch == "" and col > 0:
            self.cells[row][col - 1] = (" ", None)
        elif col + 1 < self.width and self.cells[row][col + 1][0] == "":
            self.cells[row][col + 1] = (" ", None)

    def _erase_row_from(self, row: int, start_col: int) -> None:
        c0 = max(0, start_col)
        if c0 < self.width and self.cells[row][c0][0] == "" and c0 > 0:
            self.cells[row][c0 - 1] = (" ", None)
        for c in range(c0, self.width):
            self.cells[row][c] = (" ", None)

    def _newline(self) -> None:
        self.pending_wrap = False
        if self.row + 1 < self.height:
            self.row += 1
        else:
            self.scrolls += 1
            self.cells.pop(0)
            self.cells.append([(" ", None) for _ in range(self.width)])

    def _attach_to_prev(self, ch: str) -> None:
        target = self.col if self.pending_wrap else self.col - 1
        while target > 0 and self.cells[self.row][target][0] == "":
            target -= 1
        if 0 <= target < self.width:
            base, style = self.cells[self.row][target]
            self.cells[self.row][target] = (base + ch, style)

    def feed(self, text: str) -> None:
        for match in _ANSI_TOKEN.finditer(text):
            params, final, cr, lf, ch = match.groups()
            if final:
                if final == "H":
                    r_part, _, c_part = (params or "1;1").partition(";")
                    self.row = max(0, min(self.height - 1, int(r_part or 1) - 1))
                    self.col = max(0, min(self.width - 1, int(c_part or 1) - 1))
                    self.pending_wrap = False
                elif final == "G":
                    self.col = max(0, min(self.width - 1, int(params or 1) - 1))
                    self.pending_wrap = False
                elif final == "K":
                    self.pending_wrap = False
                    self._erase_row_from(self.row, self.col)
                elif final == "J" and params == "2":
                    self.pending_wrap = False
                    for r in range(self.height):
                        self._erase_row_from(r, 0)
                elif final == "J":
                    self.pending_wrap = False
                    self._erase_row_from(self.row, self.col)
                    for r in range(self.row + 1, self.height):
                        self._erase_row_from(r, 0)
                elif final == "m":
                    self.sgr = None if params in ("", "0") else params
            elif cr:
                self.col = 0
                self.pending_wrap = False
            elif lf:
                self._newline()
            else:
                if self.combine_emoji_modifiers and _is_skin_tone(ch):
                    self._attach_to_prev(ch)
                    continue
                w = self.char_width_fn(ch)
                if w == 0:
                    self._attach_to_prev(ch)
                    continue
                if self.pending_wrap:
                    self._newline()
                    self.col = 0
                if w == 2 and self.width == 1:
                    # 1-column fallback policy: store the wide glyph in col 0 with pending_wrap, no OOB continuation.
                    self.cells[self.row][0] = (ch, self.sgr)
                    self.col = 0
                    self.pending_wrap = True
                    continue
                if w == 2 and self.col + 2 > self.width:
                    self._newline()
                    self.col = 0
                self._clear_broken_wide(self.row, self.col)
                if w == 2:
                    self._clear_broken_wide(self.row, self.col + 1)
                self.cells[self.row][self.col] = (ch, self.sgr)
                if w == 2:
                    self.cells[self.row][self.col + 1] = ("", self.sgr)
                if self.col + w >= self.width:
                    self.col = self.width - 1
                    self.pending_wrap = True
                else:
                    self.col += w

    def row_text(self, row: int) -> str:
        return "".join(ch for ch, _ in self.cells[row])


def _expected_cells(
    frame: list[view.Row],
    width: int,
    height: int,
    color: bool,
    *,
    combine_emoji_modifiers: bool = True,
    jamo_zero_width: bool = True,
    char_width_fn: Callable[[str], int] | None = None,
) -> list[list[tuple[str, str | None]]]:
    measure = char_width_fn or (lambda ch: _wcwidth_char_width(ch, jamo_zero_width=jamo_zero_width))
    grid: list[list[tuple[str, str | None]]] = [
        [(" ", None) for _ in range(width)] for _ in range(height)
    ]
    for r, (text, style) in enumerate(frame[:height]):
        sgr = view._SGR.get(style or "") if color else None
        col = 0
        for ch in text:
            if combine_emoji_modifiers and _is_skin_tone(ch):
                t = col - 1
                while t > 0 and grid[r][t][0] == "":
                    t -= 1
                if t >= 0:
                    base, st = grid[r][t]
                    grid[r][t] = (base + ch, st)
                continue
            w = measure(ch)
            if w == 0:
                t = col - 1
                while t > 0 and grid[r][t][0] == "":
                    t -= 1
                if t >= 0:
                    base, st = grid[r][t]
                    grid[r][t] = (base + ch, st)
                continue
            if w == 2 and width == 1 and col == 0:
                grid[r][0] = (ch, sgr)
                col = 1
                break
            if col + w > width:
                break
            grid[r][col] = (ch, sgr)
            if w == 2:
                grid[r][col + 1] = ("", sgr)
            col += w
    return grid


def _reference_merge_regions(changed: list[int], limit: int = damage.MAX_REGIONS) -> list[tuple[int, int]]:
    runs: list[list[int]] = []
    for r in sorted(set(changed)):
        if runs and runs[-1][1] == r:
            runs[-1][1] = r + 1
        else:
            runs.append([r, r + 1])
    while len(runs) > max(1, limit):
        gaps = [runs[i + 1][0] - runs[i][1] for i in range(len(runs) - 1)]
        i = gaps.index(min(gaps))
        runs[i:i + 2] = [[runs[i][0], runs[i + 1][1]]]
    return [(a, b) for a, b in runs]


class TuiFullWidthRightmostCellTests(unittest.TestCase):
    def test_tui_app_ten_column_output_row_preserves_rightmost_cell(self) -> None:
        driver = FakeDriver()
        run_id = driver.start_run()
        app = TuiApp(driver.api, clock=Clock(), environ={}, width=10, height=16)
        app.open()
        app.on_event({"run_id": run_id, "text": "abcdefgh\n"})
        app.attached = run_id
        frame = app.frame()
        target_row = next(i for i, (text, _) in enumerate(frame) if text == "\u2502 abcdefgh")

        for color in (False, True):
            with self.subTest(color=color):
                expected = _expected_cells(frame, app.width, app.height, color)

                full_unsized = DelayedWrapScreen(app.width, app.height)
                full_unsized.feed(view.to_ansi(frame, color))
                self.assertEqual(full_unsized.row_text(target_row), "\u2502 abcdefgh")
                self.assertEqual(full_unsized.cells, expected)
                self.assertEqual(full_unsized.scrolls, 0)

                full_sized = DelayedWrapScreen(app.width, app.height)
                full_sized.feed(view.to_ansi(frame, color, width=app.width, height=app.height))
                self.assertEqual(full_sized.row_text(target_row), "\u2502 abcdefgh")
                self.assertEqual(full_sized.cells, expected)
                self.assertEqual(full_sized.scrolls, 0)

                dmg = DelayedWrapScreen(app.width, app.height)
                plan_full = damage.plan(None, frame, app.width, app.height)
                dmg.feed(damage.apply_ansi(plan_full, color))
                self.assertEqual(dmg.row_text(target_row), "\u2502 abcdefgh")
                self.assertEqual(dmg.cells, expected)
                self.assertEqual(dmg.scrolls, 0)

                updated = list(frame)
                updated[target_row] = ("\u2502 abcdefgZ", None)
                plan_diff = damage.plan(frame, updated, app.width, app.height)
                dmg.feed(damage.apply_ansi(plan_diff, color))
                self.assertEqual(dmg.row_text(target_row), "\u2502 abcdefgZ")
                self.assertEqual(dmg.cells, _expected_cells(updated, app.width, app.height, color))
                self.assertEqual(dmg.scrolls, 0)

    def test_bottom_row_command_mode_preserves_exact_fit_and_keeps_active_input_visible(self) -> None:
        # Width 12 with input 'x' -> exact 'recursion: x'; width 48 with 37 'x' -> exact 48-cell prompt.
        for width, typed in ((12, "x"), (48, "x" * 37)):
            with self.subTest(width=width, typed_len=len(typed)):
                app = TuiApp(FakeDriver().api, clock=Clock(), environ={}, width=width, height=14)
                app.open()
                app.mode = "command"
                app.line_kind = ":"
                app.line = typed
                app.cursor = len(typed)
                frame = app.frame()
                expected_prompt = "recursion: " + typed
                self.assertEqual(frame[-1][0], expected_prompt)
                for color in (False, True):
                    scr = DelayedWrapScreen(width, 14)
                    scr.feed(view.to_ansi(frame, color, width=width, height=14))
                    self.assertEqual(scr.row_text(13), expected_prompt)
                    self.assertEqual(scr.scrolls, 0)

        # Overflowing command mode keeps active tail visible when cursor is at the end.
        app_long = TuiApp(FakeDriver().api, clock=Clock(), environ={}, width=20, height=10)
        app_long.open()
        app_long.mode = "command"
        app_long.line_kind = ":"
        app_long.line = "start --prompt hello_world_end"
        app_long.cursor = len(app_long.line)
        prompt_tail = app_long.frame()[-1][0]
        self.assertLessEqual(sum(sanitize.cell_width(c) for c in prompt_tail), 20)
        self.assertTrue(prompt_tail.endswith("world_end"), prompt_tail)
        self.assertTrue(prompt_tail.startswith("\u2026"), prompt_tail)

        # Overflowing command mode keeps cursor mark visible when editing in the middle.
        app_long.cursor = 15
        prompt_mid = app_long.frame()[-1][0]
        self.assertLessEqual(sum(sanitize.cell_width(c) for c in prompt_mid), 20)
        self.assertIn("\u258f", prompt_mid)

        # Idle hint bar at width 48 fits clean whole hints with trailing CSI J preserved.
        app_idle = TuiApp(FakeDriver().api, clock=Clock(), environ={}, width=48, height=14)
        app_idle.open()
        idle_frame = app_idle.frame()
        self.assertLess(sum(sanitize.cell_width(c) for c in idle_frame[-1][0]), 48)
        sized = view.to_ansi(idle_frame, True, width=48, height=14)
        self.assertTrue(sized.startswith("\x1b[H") and sized.endswith("\x1b[J"))

    def test_enclosing_marks_and_emoji_skin_tone_clusters_leave_no_stale_cells(self) -> None:
        # U+20DD (Me, ccc=0) is zero-width; a\u20dd over XX must clear col 1 across all painters.
        self.assertEqual(sanitize.cell_width("\u20dd"), 0)
        prev_me: list[view.Row] = [("XX", None)]
        next_me: list[view.Row] = [("a\u20dd", None)]
        for color in (False, True):
            exp = _expected_cells(next_me, 2, 1, color)
            for mode in ("unsized", "sized", "damage"):
                with self.subTest(case="me", color=color, mode=mode):
                    scr = DelayedWrapScreen(2, 1)
                    scr.feed(view.to_ansi(prev_me, color))
                    if mode == "unsized":
                        scr.feed(view.to_ansi(next_me, color))
                    elif mode == "sized":
                        scr.feed(view.to_ansi(next_me, color, width=2, height=1))
                    else:
                        scr.feed(damage.apply_ansi(damage.plan(prev_me, next_me, 2, 1), color))
                    self.assertEqual(scr.cells, exp)
                    self.assertEqual(scr.row_text(0), "a\u20dd ")
                    self.assertEqual(scr.scrolls, 0)

        # Emoji skin-tone modifier cluster U+1F44D + U+1F3FD over XXXX works on BOTH 2-cell and 4-cell terminals.
        prev_em: list[view.Row] = [("XXXX", None)]
        next_em: list[view.Row] = [("\U0001f44d\U0001f3fd", None)]
        for combine in (True, False):
            for color in (False, True):
                exp = _expected_cells(next_em, 4, 1, color, combine_emoji_modifiers=combine)
                for mode in ("unsized", "sized", "damage"):
                    with self.subTest(case="emoji_mod", combine=combine, color=color, mode=mode):
                        scr = DelayedWrapScreen(4, 1, combine_emoji_modifiers=combine)
                        scr.feed(view.to_ansi(prev_em, color))
                        if mode == "unsized":
                            scr.feed(view.to_ansi(next_em, color))
                        elif mode == "sized":
                            scr.feed(view.to_ansi(next_em, color, width=4, height=1))
                        else:
                            scr.feed(damage.apply_ansi(damage.plan(prev_em, next_em, 4, 1), color))
                        self.assertEqual(scr.cells, exp)
                        self.assertNotIn("X", scr.row_text(0))
                        self.assertEqual(scr.scrolls, 0)

        # Sized to_ansi with height=None and uncertain-width last row does not TypeError.
        out_none_h = view.to_ansi([("a\U0001f44d\U0001f3fd", None)], False, width=6, height=None)
        self.assertTrue(out_none_h.startswith("\x1b[H\x1b[J"))

    def test_nfd_hangul_jamo_and_non_ascii_width_disagreement_clear_stale_rightmost_cells(self) -> None:
        # cell_width keeps Hangul vowel/trailing jamo conservative (1 cell) so wrap/clip never overflows on
        # nonzero-width jamo terminals, while has_uncertain_width pre-clears so wcwidth terminals leave no stale X.
        nfd_han = unicodedata.normalize("NFD", "\ud55c")
        self.assertEqual([ord(ch) for ch in nfd_han], [0x1112, 0x1161, 0x11AB])
        for cp in (0x1161, 0x11AB, 0x11FF, 0xD7B0, 0xD7CB, 0xD7FF):
            self.assertEqual(sanitize.cell_width(chr(cp)), 1)
            self.assertTrue(view.has_uncertain_width(chr(cp)))

        # Three NFD Hangul syllables clipped to width 6 followed by a prompt must NOT overflow or scroll on
        # either nonzero-width jamo terminals (4 cells/syllable) or wcwidth zero-width jamo terminals (2 cells/syllable).
        three_nfd = nfd_han * 3
        clipped_nfd = sanitize.clip(three_nfd, 6)
        self.assertLessEqual(sum(_wcwidth_char_width(ch, jamo_zero_width=False) for ch in clipped_nfd), 6)
        self.assertLessEqual(sum(_wcwidth_char_width(ch, jamo_zero_width=True) for ch in clipped_nfd), 6)
        wrapped_nfd = sanitize.wrap(three_nfd, 6)
        self.assertGreater(len(wrapped_nfd), 1)
        for row in wrapped_nfd:
            self.assertLessEqual(sum(_wcwidth_char_width(ch, jamo_zero_width=False) for ch in row), 6)
            self.assertLessEqual(sum(_wcwidth_char_width(ch, jamo_zero_width=True) for ch in row), 6)
        prev_six: list[view.Row] = [("XXXXXX", None), ("YYYYYY", None)]
        next_six: list[view.Row] = [(clipped_nfd, None), ("cmd>", "prompt")]
        for jamo_zero in (False, True):
            for color in (False, True):
                exp_six = _expected_cells(next_six, 6, 2, color, jamo_zero_width=jamo_zero)
                for mode in ("unsized", "sized", "damage"):
                    with self.subTest(case="three_nfd_clip_no_scroll", jamo_zero=jamo_zero, color=color, mode=mode):
                        scr = DelayedWrapScreen(6, 2, jamo_zero_width=jamo_zero)
                        scr.feed(view.to_ansi(prev_six, color))
                        if mode == "unsized":
                            scr.feed(view.to_ansi(next_six, color))
                        elif mode == "sized":
                            scr.feed(view.to_ansi(next_six, color, width=6, height=2))
                        else:
                            scr.feed(damage.apply_ansi(damage.plan(prev_six, next_six, 6, 2), color))
                        self.assertEqual(scr.cells, exp_six)
                        self.assertEqual(scr.row_text(1).rstrip(), "cmd>")
                        self.assertNotIn("X", scr.row_text(0))
                        self.assertNotIn("Y", scr.row_text(1))
                        self.assertEqual(scr.scrolls, 0)

        jamo_cases = (
            ("nfd_single_row", [("XXXX", None)], [(nfd_han, None)], 4, 1),
            ("nfd_top_of_two", [("XXXX", None), ("YYYY", None)], [(nfd_han, None), ("ok", None)], 4, 2),
            ("ext_b_jamo", [("XXXX", None)], [("\u1100\ud7b0\ud7cb", None)], 4, 1),
        )
        for name, prev_frame, next_frame, width, height in jamo_cases:
            for jamo_zero in (True, False):
                for color in (False, True):
                    exp = _expected_cells(next_frame, width, height, color, jamo_zero_width=jamo_zero)
                    for mode in ("unsized", "sized", "damage"):
                        with self.subTest(case=name, jamo_zero=jamo_zero, color=color, mode=mode):
                            scr = DelayedWrapScreen(width, height, jamo_zero_width=jamo_zero)
                            scr.feed(view.to_ansi(prev_frame, color))
                            if mode == "unsized":
                                scr.feed(view.to_ansi(next_frame, color))
                            elif mode == "sized":
                                scr.feed(view.to_ansi(next_frame, color, width=width, height=height))
                            else:
                                scr.feed(damage.apply_ansi(damage.plan(prev_frame, next_frame, width, height), color))
                            self.assertEqual(scr.cells, exp)
                            self.assertNotIn("X", scr.row_text(0))
                            self.assertEqual(scr.scrolls, 0)

        # General non-ASCII full-width pre-clear: even when a terminal disagrees on an arbitrary non-ASCII
        # glyph not listed in has_uncertain_width (model measures 4 cells, terminal renders 2), no stale X stays.
        ambiguous_row = "a\u00e9\u00e9b"
        self.assertFalse(view.has_uncertain_width(ambiguous_row))
        self.assertEqual(sum(sanitize.cell_width(ch) for ch in ambiguous_row), 4)
        narrow_oracle = lambda ch: 0 if ch == "\u00e9" else _wcwidth_char_width(ch)
        prev_amb: list[view.Row] = [("XXXX", None)]
        next_amb: list[view.Row] = [(ambiguous_row, None)]
        for color in (False, True):
            exp_amb = _expected_cells(next_amb, 4, 1, color, char_width_fn=narrow_oracle)
            for mode in ("unsized", "sized", "damage"):
                with self.subTest(case="non_ascii_disagree", color=color, mode=mode):
                    scr = DelayedWrapScreen(4, 1, char_width_fn=narrow_oracle)
                    scr.feed(view.to_ansi(prev_amb, color))
                    if mode == "unsized":
                        scr.feed(view.to_ansi(next_amb, color))
                    elif mode == "sized":
                        scr.feed(view.to_ansi(next_amb, color, width=4, height=1))
                    else:
                        scr.feed(damage.apply_ansi(damage.plan(prev_amb, next_amb, 4, 1), color))
                    self.assertEqual(scr.cells, exp_amb)
                    self.assertEqual(scr.row_text(0), "a\u00e9\u00e9b  ")
                    self.assertNotIn("X", scr.row_text(0))
                    self.assertEqual(scr.scrolls, 0)

    def test_exact_width_wide_combining_styled_and_bottom_right_cell_plus_shortening(self) -> None:
        width, height = 10, 5
        frame_full: list[view.Row] = [
            ("0123456789", "header"),
            ("abcdefgh\u4e2d", "selected"),
            ("abcdefghie\u0301", None),
            ("012345678X", "error"),
            ("BOTTOM999!", "prompt"),
        ]
        frame_short: list[view.Row] = [
            ("hdr", "header"),
            ("abcdefgha", "selected"),
            ("short", None),
            ("", None),
            ("cmd>", "prompt"),
        ]
        frame_shorter_height: list[view.Row] = [
            ("0123456789", "header"),
            ("BOTTOM999!", "prompt"),
        ]

        for color in (False, True):
            with self.subTest(color=color):
                scr_unsized = DelayedWrapScreen(width, height)
                scr_sized = DelayedWrapScreen(width, height)
                scr_dmg = DelayedWrapScreen(width, height)

                scr_unsized.feed(view.to_ansi(frame_full, color))
                scr_sized.feed(view.to_ansi(frame_full, color, width=width, height=height))
                scr_dmg.feed(damage.apply_ansi(damage.plan(None, frame_full, width, height), color))

                exp1 = _expected_cells(frame_full, width, height, color)
                for scr in (scr_unsized, scr_sized, scr_dmg):
                    self.assertEqual(scr.cells, exp1)
                    self.assertEqual(scr.row_text(4), "BOTTOM999!")
                    self.assertEqual(scr.scrolls, 0)

                scr_unsized.feed(view.to_ansi(frame_short, color))
                scr_sized.feed(view.to_ansi(frame_short, color, width=width, height=height))
                scr_dmg.feed(damage.apply_ansi(damage.plan(frame_full, frame_short, width, height), color))

                exp2 = _expected_cells(frame_short, width, height, color)
                for scr in (scr_unsized, scr_sized, scr_dmg):
                    self.assertEqual(scr.cells, exp2)
                    self.assertEqual(scr.scrolls, 0)

                scr_dmg.feed(damage.apply_ansi(damage.plan(frame_short, frame_full, width, height), color))
                self.assertEqual(scr_dmg.cells, exp1)
                self.assertEqual(scr_dmg.scrolls, 0)

                scr_unsized.feed(view.to_ansi(frame_full, color))
                scr_unsized.feed(view.to_ansi(frame_shorter_height, color))
                scr_sized.feed(view.to_ansi(frame_full, color, width=width, height=height))
                scr_sized.feed(view.to_ansi(frame_shorter_height, color, width=width, height=height))
                exp4 = _expected_cells(frame_shorter_height, width, height, color)
                self.assertEqual(scr_unsized.cells, exp4)
                self.assertEqual(scr_sized.cells, exp4)
                self.assertEqual(scr_unsized.scrolls, 0)
                self.assertEqual(scr_sized.scrolls, 0)

    def test_terminal_oracle_one_column_wide_char_cha_and_wide_overwrite(self) -> None:
        # 1x1 wide character fallback does not IndexError; CHA and wide overwrite work cleanly.
        one = DelayedWrapScreen(1, 1)
        one.feed("\u4e2d")
        self.assertEqual(one.row_text(0), "\u4e2d")
        self.assertTrue(one.pending_wrap)
        self.assertEqual(one.scrolls, 0)

        scr = DelayedWrapScreen(6, 2)
        scr.feed("\u4e2d\u6587ab")
        # CHA to col 2 (second half of first wide glyph) clears lead half at col 0.
        scr.feed("\x1b[2GZ")
        self.assertEqual(scr.row_text(0), " Z\u6587ab")
        # CHA to col 3 (lead half of second wide glyph) clears continuation half at col 4.
        scr.feed("\x1b[3GY")
        self.assertEqual(scr.row_text(0), " ZY ab")

    def test_randomized_delayed_wrap_parity_full_and_damage(self) -> None:
        nfd_han = unicodedata.normalize("NFD", "\ud55c")
        pool = ("a", "Z", " ", "|", "\u4e2d", "e\u0301", "a\u20dd", "\u65e5", "\U0001f44d\U0001f3fd", nfd_han, "9")
        styles = (None, "header", "selected", "error", "prompt")
        width, height = 14, 6
        for jamo_zero in (True, False):
            for combine in (True, False):
                for color in (False, True):
                    rng = random.Random(20261229 + int(color) + 2 * int(combine) + 4 * int(jamo_zero))
                    scr_unsized = DelayedWrapScreen(
                        width, height, combine_emoji_modifiers=combine, jamo_zero_width=jamo_zero,
                    )
                    scr_sized = DelayedWrapScreen(
                        width, height, combine_emoji_modifiers=combine, jamo_zero_width=jamo_zero,
                    )
                    scr_dmg = DelayedWrapScreen(
                        width, height, combine_emoji_modifiers=combine, jamo_zero_width=jamo_zero,
                    )
                    prev: list[view.Row] | None = None
                    for step in range(30):
                        frame = [
                            (clip("".join(rng.choice(pool) for _ in range(rng.randint(0, width + 4))), width),
                             rng.choice(styles))
                            for _ in range(height)
                        ]
                        exp = _expected_cells(
                            frame, width, height, color,
                            combine_emoji_modifiers=combine, jamo_zero_width=jamo_zero,
                        )
                        scr_unsized.feed(view.to_ansi(frame, color))
                        scr_sized.feed(view.to_ansi(frame, color, width=width, height=height))
                        plan = damage.plan(prev, frame, width, height)
                        scr_dmg.feed(damage.apply_ansi(plan, color))
                        with self.subTest(jamo_zero=jamo_zero, combine=combine, color=color, step=step):
                            self.assertEqual(scr_unsized.cells, exp)
                            self.assertEqual(scr_sized.cells, exp)
                            self.assertEqual(scr_dmg.cells, exp)
                            self.assertEqual(scr_unsized.scrolls, 0)
                            self.assertEqual(scr_sized.scrolls, 0)
                            self.assertEqual(scr_dmg.scrolls, 0)
                        prev = frame

    def test_merge_regions_matches_reference_tie_breaking_and_scales_linearly(self) -> None:
        # Exact equivalence across random patterns + deterministic linear key-evaluation count (no wall-clock flake).
        rng = random.Random(1337)
        for _ in range(250):
            n = rng.randint(0, 60)
            rows = [rng.randint(0, 120) for _ in range(n)]
            for lim in (0, 1, 2, 4, 8, 16):
                self.assertEqual(damage.merge_regions(rows, lim), _reference_merge_regions(rows, lim))

        for height in (800, 4000):
            alt_rows = list(range(0, height, 2))
            expected = _reference_merge_regions(alt_rows, damage.MAX_REGIONS) if height <= 800 else None
            key_calls = 0
            real_nlargest = damage.heapq.nlargest

            def counting_nlargest(k, iterable, key=None):
                nonlocal key_calls

                def tracked(item):
                    nonlocal key_calls
                    key_calls += 1
                    return key(item)

                return real_nlargest(k, iterable, key=tracked)

            with mock.patch.object(damage.heapq, "nlargest", side_effect=counting_nlargest):
                got = damage.merge_regions(alt_rows, damage.MAX_REGIONS)
            if expected is not None:
                self.assertEqual(got, expected)
            self.assertEqual(len(got), damage.MAX_REGIONS)
            self.assertEqual(key_calls, len(alt_rows) - 1)


if __name__ == "__main__":
    unittest.main()
