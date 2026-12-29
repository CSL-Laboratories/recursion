"""Seeded terminal properties using public TUI operations and in-memory frames."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import random
import re
import threading
import unittest

from recursion_core.tui import damage, sanitize, view
from recursion_core.tui.app import TuiApp
from recursion_core.tui.tests.test_damage import Screen


# Independent cell counts for the alphabet used below. The TUI measures each
# jamo individually, including the medial and final in a decomposed syllable.
WIDE = "\u754c\u65e5\uff21\U0001f600\U0001f680\u1100\u1112"
MARKS = "\u0300\u0301\u0327"
NARROW = "\u1161\u11a8\u00e9\u2502\u2026\u27e6\u27e7"
UNITS = ("z", "5", " ", "~", "e\u0301", "a\u0327\u0300", *WIDE, *NARROW[:3])
WIDTHS = {chr(i): 1 for i in range(32, 127)}
WIDTHS.update(dict.fromkeys(NARROW, 1))
WIDTHS.update(dict.fromkeys(WIDE, 2))
WIDTHS.update(dict.fromkeys(MARKS, 0))
BAR = "\u2502"


def cells(text: str) -> int:
    return sum(WIDTHS[ch] for ch in text)


def marker(label: str) -> str:
    return "\u27e6" + label + "\u27e7"


class SanitizerProperties(unittest.TestCase):
    def test_composed_controls_preserve_exact_text_and_are_idempotent(self):
        rng = random.Random(0x5A17)
        bidi = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
        pairs = [
            ("\x1bc", marker("ESC")), ("\x1b(B", marker("ESC")),
            ("\x1b[?25l", marker("CSI")), ("\x9b38;5;120m", marker("CSI")),
            ("\x1b[23\x1b[H", marker("CSI aborted") + marker("CSI")),
            ("\x1b]52;c;hidden\x07", marker("OSC 52")), ("\x9d2;title\x9c", marker("OSC 2")),
            ("\x1b]8;;hidden\x1b\\", marker("OSC 8")), ("\x9d0;title\x18", marker("OSC 0 aborted")),
            ("\x1bPdata\x07more\x1b\\", marker("DCS")), ("\x90data\x9c", marker("DCS")),
            ("\x90hidden\x1a", marker("DCS aborted")), ("\x1b_abc\x9c", marker("APC")),
            ("\x98abc\x9c", marker("SOS")), ("\x9eabc\x9c", marker("PM")),
            ("\t", "    "), ("\r\n", "\n"), ("\r", marker("CR")), ("\n", "\n"),
            ("\x00", marker("^@")), ("\x08", marker("BS")), ("\x7f", marker("DEL")),
            ("\x85", marker("C1 85")), ("\x9c", marker("C1 9C")),
        ]
        pairs.extend((ch, marker(f"U+{ord(ch):04X}")) for ch in bidi + "\u200d\u2028\u115f\ufe0f")
        tails = [("", ""), ("\x1b", marker("ESC unterminated")), ("\x9b3", marker("CSI unterminated")),
                 ("\x1b]52;c;hidden", marker("OSC 52 unterminated")), ("\x90data\x1b", marker("DCS unterminated"))]
        for case in range(320):
            # Visible delimiters give each control a known parser boundary.
            pieces = [pairs[case % len(pairs)], *rng.sample(pairs, rng.randint(4, 16))]
            pieces.append(rng.choice(tails))
            sep = f"|{case}{rng.choice(UNITS)}|"
            raw, expected = (sep.join(parts) for parts in zip(*pieces))
            with self.subTest(case=case):
                clean = sanitize.sanitize(raw)
                self.assertEqual(clean, expected)
                self.assertEqual(sanitize.sanitize(clean), clean)
                self.assertEqual(sanitize.field(raw), clean.replace("\n", marker("LF")))
                data = raw.encode("utf-8")
                step = rng.randint(1, 9)
                stream = sanitize.OutputSanitizer()
                chunks = (data[i:i + step] for i in range(0, len(data), step))
                self.assertEqual("".join(map(stream.feed, chunks)) + stream.flush(), expected)
                self.assertEqual(stream.flush(), "")

    def test_unframed_control_noise_is_inert(self):
        rng = random.Random(0xC0C1)
        controls = "".join(map(chr, [*range(32), *range(127, 160)]))
        noise = controls + "\u202e\u2066\u2069\u200f\u2029\udfff\ufe0f"
        alphabet = (*noise, *UNITS, "\x1b[", "\x1b]", "\x1bP", "\x1b\\", ";1m", "52;")
        for case in range(256):
            raw = "head" + noise[case % len(noise)] + "".join(rng.choices(alphabet, k=64))
            with self.subTest(case=case):
                clean = sanitize.sanitize(raw)
                self.assertTrue(clean.startswith("head"))
                self.assertGreater(len(clean), 4)
                self.assertFalse(set(clean).intersection(noise.replace("\n", "")))
                self.assertEqual(sanitize.sanitize(clean), clean)
                self.assertEqual(sanitize.printable_only(clean), clean.replace("\n", " "))

    def test_control_length_limit_resumes_at_the_first_unconsumed_character(self):
        for intro, prefix, fill, end, label in (
            ("\x1b[", "", "3", "m", "CSI"),
            ("\x9d", "52;", "x", "\x07", "OSC 52"),
            ("\x1bP", "", "x", "\x1b\\", "DCS"),
        ):
            body = prefix + fill * (sanitize.MAX_SEQ - len(prefix))
            with self.subTest(label=label):
                self.assertEqual(sanitize.sanitize(intro + body + end + "ok"), marker(label) + "ok")
                over = intro + body + fill + "ok"
                expected = marker(label + " overlong") + "ok"
                self.assertEqual(sanitize.sanitize(over), expected)
                self.assertEqual(sanitize.sanitize(expected), expected)

    def test_concurrent_feed_and_flush_have_a_serial_order(self):
        # Each pair of results (feed, flush) must match one complete ordering
        # even when the two calls race over unfinished parser or decoder state.
        cases = [
            (b"\xf0\x9f", b"\x98\x80", ("\U0001f600", ""), ("\ufffd\ufffd", "\ufffd")),
            (b"\x1b[31", b"mred", (marker("CSI") + "red", ""), ("mred", marker("CSI unterminated"))),
            (b"\x1b]52;c;ab", b"cd\x07", (marker("OSC 52"), ""),
             ("cd" + marker("BEL"), marker("OSC 52 unterminated"))),
            (b"\r", b"\n", ("\n", ""), ("\n", marker("CR"))),
        ]
        start = threading.Barrier(2, timeout=30)

        def race(method, *args):
            start.wait()
            return method(*args)

        with ThreadPoolExecutor(max_workers=2) as pool:
            for head, tail, feed_first, flush_first in cases * 20:
                stream = sanitize.OutputSanitizer()
                self.assertEqual(stream.feed(head), "")
                feed = pool.submit(race, stream.feed, tail)
                flush = pool.submit(race, stream.flush)
                self.assertIn((feed.result(), flush.result()), (feed_first, flush_first))
                self.assertEqual(stream.flush(), "")


class WidthProperties(unittest.TestCase):
    def test_cell_counts_and_decomposed_syllables(self):
        for ch, expected in WIDTHS.items():
            with self.subTest(code=ord(ch)):
                self.assertEqual(sanitize.cell_width(ch), expected)
        syllable = "\u1100\u1161\u11a8"
        self.assertEqual(sanitize.wrap(syllable * 2, 4), [syllable, syllable])
        self.assertEqual(sanitize.wrap(syllable, 2), [syllable[:1], syllable[1:]])

    def test_greedy_rows_preserve_text_and_fit_the_budget(self):
        rng = random.Random(0xC311)
        ascii_units = tuple(chr(i) for i in range(32, 127))
        for units in (ascii_units, tuple(u for u in UNITS if cells(u) == 1), UNITS):
            # A lossless row must have room for its widest indivisible character.
            minimum = max(map(cells, units))
            for case in range(80):
                line = "".join(rng.choices(units, k=case))
                for width in range(minimum, 10):
                    with self.subTest(case=case, width=width, minimum=minimum):
                        rows = sanitize.wrap(line, width)
                        self.assertEqual("".join(rows), line)
                        self.assertEqual(sanitize.clip(line, width), rows[0])
                        if not line:
                            self.assertEqual(rows, [""])
                        for i, row in enumerate(rows):
                            self.assertLessEqual(cells(row), width)
                            if line:
                                self.assertTrue(row)
                                self.assertNotIn(row[0], MARKS)
                            if i:
                                self.assertGreater(cells(rows[i - 1]) + cells(row[0]), width)

    def test_one_cell_output_pane_clips_indivisible_wide_characters(self):
        # wrap and clip can return a two-cell character alone at width one.
        # Check the actual one-cell viewport after the app clips the output.
        app = pager()
        app.resize(3, 32)
        line = "x" + WIDE + "y"
        raw_rows = sanitize.wrap(line, 1)
        self.assertEqual("".join(raw_rows), line)
        for row in raw_rows:
            self.assertEqual(sanitize.clip(row, 1), row)
            if cells(row) > 1:
                self.assertEqual(len(row), 1)
                self.assertIn(row, WIDE)
        app.on_event({"run_id": "r", "text": line})
        rows = [text[2:] for text, _ in app.frame() if text.startswith(BAR + " ")]
        self.assertEqual(rows, ["x"] + ["\u2026"] * len(WIDE) + ["y"])
        for row in rows:
            self.assertLessEqual(cells(row), 1)


def regions(changed: list[int], limit: int) -> list[tuple[int, int]]:
    """Keep the largest gaps, preferring later gaps on ties."""
    points = sorted(set(changed))
    if not points:
        return []
    gaps = [(b - a - 1, a, b) for a, b in zip(points, points[1:]) if b > a + 1]
    keep = sorted(sorted(gaps, reverse=True)[:max(0, limit - 1)], key=lambda gap: gap[1])
    starts = [points[0], *(b for _, _, b in keep)]
    stops = [*(a + 1 for _, a, _ in keep), points[-1] + 1]
    return list(zip(starts, stops, strict=True))


def covered(ranges) -> set[int]:
    return {r for start, stop in ranges for r in range(start, stop)}


class DamageProperties(unittest.TestCase):
    def test_coalescing_is_canonical_idempotent_and_nested_by_limit(self):
        rng = random.Random(0xC0A1)
        for case in range(100):
            height = rng.randint(1, 175)
            changed = rng.sample(range(height), rng.randint(0, height))
            noisy = changed + changed[::2]
            rng.shuffle(noisy)
            previous = set(range(height))
            for limit in (0, 1, 2, 4, 8, height + 8):
                with self.subTest(case=case, limit=limit):
                    actual = damage.merge_regions(noisy, limit)
                    self.assertEqual(actual, regions(changed, limit))
                    painted = covered(actual)
                    self.assertLessEqual(set(changed), painted)
                    self.assertLessEqual(painted, previous)
                    self.assertEqual(damage.merge_regions(sorted(painted), limit), actual)
                    previous = painted
            self.assertEqual(previous, set(changed))

    def test_more_updates_never_shrink_the_hull_or_total_painted_area(self):
        # Gap choices can move as new points arrive. Extra rows painted to
        # bridge a gap need not stay painted, but every real update must.
        rng = random.Random(0xA8EA)
        for limit in (1, 2, 5, damage.MAX_REGIONS):
            order = rng.sample(range(256), 90)
            area = 0
            for count in range(1, len(order) + 1):
                changed = order[:count]
                actual = damage.merge_regions(changed, limit)
                painted = covered(actual)
                with self.subTest(limit=limit, count=count):
                    self.assertLessEqual(set(changed), painted)
                    self.assertGreaterEqual(len(painted), area)
                    self.assertEqual((actual[0][0], actual[-1][1]), (min(changed), max(changed) + 1))
                area = len(painted)

    def test_damage_starts_at_the_base_cell_and_stays_inside_the_viewport(self):
        rng = random.Random(0xB45E)
        # Medial and final jamo can require repainting from column zero.
        stable_units = tuple(unit for unit in UNITS if unit not in NARROW[:2])
        for case in range(100):
            prefix = "".join(rng.choices(stable_units, k=rng.randrange(16)))
            base = rng.choice(WIDE + "e")
            old = prefix + base + "\u0327\u0300"
            new = prefix + base + "\u0327\u0301"
            previous = [(old, None), (new, "prompt"), (old, None), (old, None), (old, None)]
            frame = [(new, None), (new, "header"), ("", None), (prefix + base, None), (old, None)]
            width = cells(old) + 1
            plan = damage.plan(previous, frame, width, len(frame))
            with self.subTest(case=case):
                self.assertFalse(plan.full)
                self.assertEqual(plan.damage, ((0, 4),))
                self.assertEqual([(c.row, c.op, c.col, c.text) for c in plan.commands], [
                    (1, "text", 0, new), (0, "text", cells(prefix), base + "\u0327\u0301"),
                    (2, "clear", 0, ""), (3, "text", cells(prefix), base),
                ])
                for cmd in plan.commands:
                    self.assertLessEqual(cmd.col + cells(cmd.text), width)
                col = cells(prefix) + 1
                self.assertEqual(damage.apply_ansi(plan, False), (
                    f"\x1b[2;1H{new}\x1b[K\x1b[1;{col}H{base}\u0327\u0301\x1b[K"
                    f"\x1b[3;1H\x1b[K\x1b[4;{col}H{base}\x1b[K"
                ))

    def test_scattered_updates_have_bounded_cost_and_linear_output(self):
        rng = random.Random(0x5000)
        changed = [4 * i + rng.randrange(3) for i in range(5000)]
        height = 20_000

        class PreviousFrame(list):
            reads = 0

            def __getitem__(self, index):
                self.reads += 1
                return super().__getitem__(index)

        previous = PreviousFrame([("x", None)] * height)
        frame = previous.copy()
        for r in changed:
            frame[r] = ("xy", None)
        plan = damage.plan(previous, frame, 3, height)
        ansi = damage.apply_ansi(plan, False)
        # Linear row access budget for finding, comparing and painting rows.
        self.assertLessEqual(previous.reads, 3 * height)
        self.assertFalse(plan.full)
        self.assertEqual(len(plan.damage), damage.MAX_REGIONS)
        self.assertEqual(list(plan.damage), regions(changed, damage.MAX_REGIONS))
        self.assertEqual([c.row for c in plan.commands], sorted(covered(plan.damage)))
        self.assertEqual([c.row for c in plan.commands if (c.col, c.text) == (1, "y")], changed)
        self.assertLessEqual(len(plan.commands), height)
        self.assertLessEqual(len(ansi), 16 * height)
        self.assertEqual(ansi.count("\x1b[K"), len(plan.commands))


def pager(hz: int = 0) -> TuiApp:
    # Select a local output buffer directly so no control API or TTY is needed.
    app = TuiApp(None, clock=lambda: 0.0, environ={}, frame_hz=hz)
    app.attached = "r"
    app.press("tab")
    return app


def display_rows(lines: list[list[str]], width: int) -> list[str]:
    """Pack whole base-plus-accent units into a flat history for the pager."""
    rows = []
    for line in lines:
        rows.append("")
        remaining = width
        for unit in line:
            if cells(unit) > remaining:
                rows.append("")
                remaining = width
            rows[-1] += unit
            remaining -= cells(unit)
    return rows


class ViewProperties(unittest.TestCase):
    def check_render(self, frame: list[view.Row]):
        plain = "\n".join(text.rstrip() for text, _ in frame)
        self.assertEqual(view.to_text(frame), plain)
        # Leave a dirty column and row beyond the frame to catch stale cells.
        width = max((cells(text) for text, _ in frame), default=0) + 1
        height = len(frame) + 1
        expected = Screen(width, height)
        expected.feed("\r\n".join(text for text, _ in frame))
        for color in (False, True):
            ansi = view.to_ansi(frame, color)
            self.assertTrue(ansi.startswith("\x1b[H"))
            if color:
                self.assertEqual(ansi.count("\x1b[0m"), sum(style is not None for _, style in frame))
                ansi = re.sub(r"\x1b\[[0-9;]+m", "", ansi)
            screen = Screen(width, height)
            screen.cells = [[("#", None)] * width for _ in range(height)]
            screen.feed(ansi)
            self.assertEqual(screen.cells, expected.cells)

    def test_full_and_inline_rendering_follow_changing_live_heights(self):
        rng = random.Random(0x1A7E)
        painter = view.InlinePainter(color=False)
        old = 0
        for height in [0, 1, 5, 1, 0, *rng.choices(range(9), k=60)]:
            frame = [("".join(rng.choices(UNITS, k=12)) + "  ", rng.choice((None, "prompt", "error")))
                     for _ in range(height)]
            with self.subTest(old=old, height=height):
                self.check_render(frame)
                up = f"\x1b[{old - 1}A" if old > 1 else ""
                erase = "\r" + up + "\x1b[J" if old else ""
                live = "\r\n".join(text + "\x1b[K" for text, _ in frame)
                self.assertEqual(painter.paint(["done"], frame), erase + "done\r\n" + live)
                self.assertEqual(painter.live_height, height)
            old = height
        painter.paint([], [("last", None)])
        self.assertEqual(painter.end(["bye"]), "\r\x1b[Jbye\r\n")
        self.assertEqual(painter.end([]), "")

    def test_clipped_frames_bound_damage_across_resizes(self):
        rng = random.Random(0xB0A)
        app = pager(120)
        sizes = [(0, 0), (-1, 1), (1, 23), (2, 1), (3, 24), (5, 24), (80, 1), (80, 30)]
        sizes.extend((rng.randint(1, 65), rng.randint(1, 35)) for _ in range(50))
        previous = None
        for columns, lines in sizes:
            width, height = max(1, columns), max(1, lines)
            changed_size = (width, height) != (app.width, app.height)
            resized = app.resize(columns, lines)
            self.assertEqual(resized, changed_size)
            self.assertEqual((app.width, app.height), (width, height))
            self.assertFalse(app.resize(width, height))
            # The caller requests a full repaint even for width-only resizes.
            for full in (resized, False):
                app.on_event({"run_id": "r", "text": "".join(rng.choices(UNITS, k=36)) + "\n"})
                frame = app.frame()
                with self.subTest(size=(columns, lines), full=full):
                    self.assertEqual(len(frame), height)
                    self.assertTrue(all(cells(text) <= width for text, _ in frame))
                    self.assertTrue(all(cells(text) < width for text, _ in app.live_rows()))
                    self.check_render(frame)
                    plan = damage.plan(None if full else previous, frame, width, height)
                    self.assertEqual((plan.width, plan.height, plan.full), (width, height, full))
                    if full:
                        expected = [(0, height)]
                    else:
                        changed = [i for i, row in enumerate(frame) if row != previous[i]]
                        expected = regions(changed, damage.MAX_REGIONS)
                    self.assertEqual(list(plan.damage), expected)
                    commands = plan.commands[1:] if full else plan.commands
                    self.assertEqual(sorted(c.row for c in commands), sorted(covered(expected)))
                    for cmd in commands:
                        self.assertTrue(0 <= cmd.row < height)
                        self.assertTrue(0 <= cmd.col < width)
                        self.assertLessEqual(cmd.col + cells(cmd.text), width)
                    again = app.frame()
                    self.assertEqual(again, frame)
                    steady = damage.plan(frame, again, width, height)
                    self.assertEqual((steady.damage, steady.commands, damage.apply_ansi(steady, True)), ((), (), ""))
                previous = frame

    def test_scroll_clamps_to_reflowed_history_and_shows_exact_slice(self):
        rng = random.Random(0xFA6E)
        history = [rng.choices(UNITS, k=n) for n in (39, 0, 9, 12, 5, 73, 1, 16)]
        sizes = [(4, 17), (60, 29), (6, 22), (80, 18)]
        sizes.extend((rng.randint(4, 38), rng.randint(17, 32)) for _ in range(14))
        for hz in (0, 120):
            for lines in ([], [["e\u0301"]], history):
                app = pager(hz)
                if lines:
                    # The final line stays unfinished across every resize.
                    app.on_event({"run_id": "r", "text": "\n".join(map("".join, lines))})
                self.assertEqual(app.focus, "output")
                offset = 0
                for width, height in sizes:
                    app.resize(width, height)
                    rows = display_rows(lines, width - 2)
                    top = max(0, len(rows) - 1)
                    # With no conditions, 16 rows hold chrome, run slots and footer.
                    capacity = height - 16
                    half = max(1, capacity // 2)
                    steps = {"j": -1, "k": 1, "ctrl+d": -half, "ctrl+u": half, "home": top, "end": -top}
                    for key in (None, "end", "j", *rng.choices(tuple(steps), k=3), "home", "k"):
                        if key:
                            app.press(key)
                            offset += steps[key]
                        offset = min(top, max(0, offset))
                        frame = app.frame()
                        stop = len(rows) - offset
                        window = rows[max(0, stop - capacity):stop]
                        expected = [BAR + " " + text for text in window] + [BAR] * (capacity - len(window))
                        with self.subTest(hz=hz, lines=len(lines), size=(width, height), key=key):
                            self.assertEqual(app.scroll, offset)
                            self.assertEqual([t for t, _ in frame if t.startswith(BAR)], expected)
                            self.assertEqual(len(frame), height)

    def test_concurrent_resizes_publish_only_complete_rendered_frames(self):
        sizes = ((4, 18), (11, 31), (37, 20), (80, 25))
        app = pager(120)
        app.on_event({"run_id": "r", "text": (WIDE + "e\u0301\x1b[0m\n") * 15})
        expected = {}
        for size in sizes:
            app.resize(*size)
            expected[size[1]] = view.to_ansi(app.frame(), True)
        start = threading.Barrier(len(sizes), timeout=30)

        def render(worker):
            start.wait()
            for i in range(60):
                app.resize(*sizes[(i + worker) % len(sizes)])
                # Another thread may resize between these two locked calls.
                frame = app.frame()
                if view.to_ansi(frame, True) != expected[len(frame)]:
                    raise AssertionError(f"mixed frame at worker {worker}, step {i}")
            return worker

        with ThreadPoolExecutor(max_workers=len(sizes)) as pool:
            self.assertEqual(list(pool.map(render, range(len(sizes)))), list(range(len(sizes))))


if __name__ == "__main__":
    unittest.main()
