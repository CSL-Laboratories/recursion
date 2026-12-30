"""Text, layout, viewport and stream contracts shared by the GUI projections and the TUI.

Expected values are literals or come from the small models below (an escape decoder, a cell-width
table and a delayed-wrap terminal), never from the production helper under test. In memory only.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import random
import re
import unittest
from unittest import mock

from recursion_core.gui import _surface_project as project
from recursion_core.gui import agent_stories as stories
from recursion_core.gui import surface_ir as ir
from recursion_core.gui import surface_render_plan as rp
from recursion_core.gui import workspace_stream as ws
from recursion_core.tui import damage, sanitize, swar, view
from recursion_core.tui.app import TuiApp, _clip_row, _Output
from recursion_core.tui.tests.fakes import Clock, FakeDriver

WIDE = "\u4e2d\u65e5\uac00\uff21\U0001f600"
MARKS = "\u0301\u0308\u20dd"
MIXED = "ab \u0416\xe9" + WIDE + MARKS
PRINTABLE = "".join(map(chr, range(0x20, 0x7F)))
ESCAPERS = (ir.escape_text, project._fast_escape)
GUARDS = (ir.guard_text, project._guard_text_fast)
SGR = {"header": "1", "REFUSED": "1;31", "selected": "7", None: None}
TOKEN = re.compile(r"\x1b\[([0-9;]*)([A-Za-z])|(.)", re.S)


def cells(text):
    return sum(0 if ch in MARKS else 2 if ch in WIDE else 1 for ch in text)


def unescape(text):
    return re.sub(r"\\(?:(\\)|u([0-9a-f]{4})|U([0-9a-f]{8}))",
                  lambda m: "\\" if m[1] else chr(min(int(m[2] or m[3], 16), 0x10FFFF)), text)


def refusal(fn, *args, **kwargs):
    """The message of a refusal, or None when the value was admitted."""
    try:
        fn(*args, **kwargs)
    except ir.AdmissionError as exc:
        return str(exc)
    except stories.AgentStoryError as exc:
        return exc.detail
    return None


def fit(text, width):
    """The longest prefix of whole clusters that takes at most ``width`` cells."""
    while cells(text) > width:
        text = text[:-1]
    return text


def random_text(rng, size, alphabet=MIXED):
    return "a" + "".join(rng.choice(alphabet) for _ in range(size))


def surface(title="Notes", claim="A claim.", quote=None):
    return {
        "version": "s1.widgets/1", "scope": "#workspace",
        "theme": {"background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959", "ui": "#767676",
                  "large_pt": 18, "large_bold": False},
        "widgets": [{
            "type": "CitationCard", "id": "cite", "title": title, "live": "off", "claim": claim,
            "url": "https://venue.example.org/hours", "published_at": "2026-11-30T08:00:00Z",
            "retrieved_at": "2026-12-01T09:30:00Z", "badge": "PARTIAL", "quote": quote,
            "action_id": "open_cite", "target": {"width": 44, "height": 44}}],
    }


def story(items=1, label="An update", **extra):
    return {"id": "st_0123456789abcdef", "project_id": "p1", "author_principal": "agent:a1",
            "archetype": "digest_list", "ring_state": "unseen", "created_at_ms": 1,
            "body": {"items": [{"event_id": f"e{i}", "label": label} for i in range(items)]}, **extra}


class Terminal:
    """A delayed-wrap terminal: a row's last cell leaves the cursor on it, so an erase there clears it."""

    def __init__(self, width, height):
        self.width, self.height = width, height
        self.grid = [[(" ", None)] * width for _ in range(height)]
        self.row = self.col = self.scrolls = 0
        self.sgr, self.pending = None, False

    def erase(self, row, col):
        self.grid[row][col:] = [(" ", None)] * (self.width - col)

    def newline(self):
        self.row += 1
        if self.row == self.height:
            self.row, self.scrolls = self.row - 1, self.scrolls + 1
            self.grid = [*self.grid[1:], [(" ", None)] * self.width]

    def put(self, ch):
        size = cells(ch)
        if size == 0:
            col = self.col if self.pending else self.col - 1
            while col > 0 and self.grid[self.row][col][0] == "":
                col -= 1
            base, style = self.grid[self.row][max(col, 0)]
            self.grid[self.row][max(col, 0)] = (base + ch, style)
            return
        if self.pending or self.col + size > self.width:
            self.newline()
            self.col = 0
        self.grid[self.row][self.col:self.col + size] = [(ch, self.sgr), ("", self.sgr)][:size]
        self.pending = self.col + size == self.width
        self.col = min(self.col + size, self.width - 1)

    def feed(self, text):
        for params, final, ch in TOKEN.findall(text):
            if final == "m":
                self.sgr = None if params in ("", "0") else params
            elif ch and ch not in "\r\n":
                self.put(ch)
            else:
                self.pending = False
                if final == "H":
                    row, _, col = (params or "1;1").partition(";")
                    self.row, self.col = int(row) - 1, int(col) - 1
                elif final == "A":
                    self.row = max(0, self.row - int(params))
                elif final in ("J", "K"):
                    self.erase(self.row, 0 if params == "2" else self.col)
                    if final == "J":
                        for row in range(0 if params == "2" else self.row + 1, self.height):
                            self.erase(row, 0)
                elif ch == "\r":
                    self.col = 0
                elif ch == "\n":
                    self.newline()
        return self

    def text(self):
        return ["".join(ch for ch, _ in row).rstrip() for row in self.grid]


def expected_grid(frame, width, color):
    grid = []
    for text, style in frame:
        row = []
        for ch in text:
            if ch in MARKS:
                at = -2 if row[-1][0] == "" else -1
                row[at] = (row[at][0] + ch, row[at][1])
            else:
                row += [(ch, SGR[style] if color else None), ("", SGR[style] if color else None)][:cells(ch)]
        grid.append(row + [(" ", None)] * (width - len(row)))
    return grid


class GuiTextContractTests(unittest.TestCase):
    def test_printable_ascii_is_kept_and_each_backslash_is_doubled(self):
        for escape, mode in itertools.product(ESCAPERS, (False, True)):
            for ch in PRINTABLE:
                self.assertEqual(escape(ch, ascii_only=mode), "\\\\" if ch == "\\" else ch)
            self.assertEqual(escape(PRINTABLE, ascii_only=mode), PRINTABLE[:60] + "\\\\" + PRINTABLE[61:])
            for n in (2, 3, 17):
                self.assertEqual(escape("C:" + "\\" * n + "x", ascii_only=mode), "C:" + "\\" * (2 * n) + "x")

    def test_mixed_scripts_have_exact_escapes(self):
        table = (
            ("go \u4e2d\u0416", "go \u4e2d\u0416", "go \\u4e2d\\u0416"),
            ("e\u0301", "e\u0301", "e\\u0301"),
            ("\U0001d11e", "\U0001d11e", "\\U0001d11e"),
            ("ok \U0001f600", "ok \\U0001f600", "ok \\U0001f600"),
            ("\ud83d\ude00", "\\ud83d\\ude00", "\\ud83d\\ude00"),
            ("a\x00\t\n\x1b[m\x7f\x9b", "a\\u0000\\u0009\\u000a\\u001b[m\\u007f\\u009b"),
            ("x\xa0\u200b\u202ey", "x\\u00a0\\u200b\\u202ey"),
        )
        for escape in ESCAPERS:
            for text, readable, *ascii_form in table:
                with self.subTest(text=ascii(text)):
                    self.assertEqual(ascii(escape(text)), ascii(readable))
                    self.assertEqual(ascii(escape(text, ascii_only=True)), ascii((ascii_form or [readable])[0]))

    def test_escapes_decode_to_the_source_and_lookalikes_stay_distinct(self):
        for raw, lookalike in (("\x00", "\\u0000"), ("\ud800", "\\ud800"), ("\U0001f600", "\\U0001f600")):
            self.assertNotEqual(ir.escape_text(raw + "\xe9"), ir.escape_text(lookalike + "\xe9"))
        rng = random.Random(41)
        for _ in range(200):
            text = random_text(rng, 40, MIXED + "\\\\u0U\x00\x1b\x85\ud800\udfff\u202e")
            for escape, mode in itertools.product(ESCAPERS, (False, True)):
                shown = escape(text, ascii_only=mode)
                self.assertEqual(ascii(unescape(shown)), ascii(text))
                self.assertIsNone(re.search("[\x00-\x1f\x7f-\x9f\ud800-\udfff\u202e]", shown), ascii(shown))

    def test_more_distinct_characters_than_the_replacement_store_holds(self):
        private = range(0xE000, 0xE000 + 1500)
        text = "".join(map(chr, private))
        expected = "".join(f"\\u{cp:04x}" for cp in private)
        for mode in (False, True):
            self.assertEqual(ir.escape_text(text + "-" + text, ascii_only=mode), expected + "-" + expected)

    def test_guard_refuses_a_hidden_character_at_any_position(self):
        clean = "caf\xe9 \u4e2d\u6587 plain"
        reason = "$.title: control, format, invisible or unassigned character"
        for guard in GUARDS:
            self.assertIs(guard(clean, "$.title"), clean)
            for bad in "\x00\n\x1b\x7f\x9b\xa0\u200b\u2028\u202e\ufeff\ud800\U0001f600":
                for at in (0, 4, 6, len(clean)):
                    with self.subTest(bad=ascii(bad), at=at):
                        self.assertEqual(refusal(guard, clean[:at] + bad + clean[at:], "$.title"), reason)

    def test_invisible_ranges_end_exactly_at_their_edges(self):
        hidden = "\xad\u034f\u115f\u1160\u17b4\u17b5\u3164\ufe00\ufe0f\uffa0\U0001d173\U0001d17a"
        shown = "\xac\xae\u034e\u1161\u17b3\u17b6\u3163\u3165\uff9f\uffa1\ufffc\U0001d172\U0001d17b"
        self.assertEqual([ascii(ch) for ch in hidden if ir.displayable(ch)], [])
        self.assertEqual([ascii(ch) for ch in shown if not ir.displayable(ch)], [])
        self.assertEqual(ir.escape_text("-\xad-"), "-\\u00ad-")

    def test_projections_quote_and_escape_admitted_text(self):
        doc = surface("\u0416 \\ map", 'say "hi" \\ \u4e2d', "\xe9\"")
        plain = ('[CitationCard cite] \\u0416 \\\\ map', 'claim: "say \\"hi\\" \\\\ \\u4e2d"', 'quote: "\\u00e9\\""')
        readable = ('[CitationCard cite] \u0416 \\\\ map', 'claim: "say \\"hi\\" \\\\ \u4e2d"', 'quote: "\xe9\\""')
        admitted = ir.admit_document(doc)
        for source, render in ((doc, ir.render_plain), (admitted, project.render_plain_admitted)):
            for mode, expected in ((True, plain), (False, readable)):
                lines = render(source, ascii_only=mode).split("\n")
                self.assertEqual((lines[0], lines[1], lines[4]), expected)
                self.assertEqual(len(lines), 6)
        for nodes in (ir.render_desktop(doc), project.render_desktop_admitted(admitted)):
            kids = nodes[0]["children"]
            self.assertEqual([kids[i]["textContent"] for i in (0, 1, 4)],
                             ["\u0416 \\\\ map", '"say \\"hi\\" \\\\ \u4e2d"', '"\xe9\\""'])

    def test_draw_text_is_inert_printable_ascii(self):
        table = (
            (PRINTABLE[:28], PRINTABLE[:28]), ("<b>\\", "\\u003cb\\u003e\\\\"), ("\u4e2d", "\\u4e2d"),
            ("\U0001f600", "\\U0001f600"), ("\x1b[31mred", "\\u27e6CSI\\u27e7red"),
            ("\x00", "\\u27e6^@\\u27e7"), ("\ud800", "\\u27e6U+D800\\u27e7"), ("a\nb", "a\\u000ab"),
        )
        for span in (rp.text_span, project._fast_text_span):
            for text, expected in table:
                self.assertEqual(span(text), expected)


class GuiViewContractTests(unittest.TestCase):
    @staticmethod
    def plans(doc, width, height, scroll=0):
        port, admitted = rp.Viewport(width, height), ir.admit_document(doc)
        yield rp.compile_surface_plan(doc, port, target="canvas2d", scroll_y=scroll)
        yield project.compile_surface_plan_admitted(admitted, port, scroll_y=scroll)[0]

    def test_wrapped_text_keeps_every_character_until_the_line_cap(self):
        short, long = "\u4e2d ab" * 5, "word " * 60
        for plan in self.plans(surface(claim=short), 200, 600):  # 200 px less two pads a side: 21 columns
            runs = [c["text"] for c in plan.commands if c["kind"] == "text_run"]
            shown = "claim: " + "\\u4e2d ab" * 5
            self.assertEqual(runs[1:4], [shown[0:21], shown[21:42], shown[42:63]])
        for plan in self.plans(surface(claim=long), 200, 600):
            runs = [c["text"] for c in plan.commands if c["kind"] == "text_run"]
            shown = "claim: " + long
            self.assertEqual(runs[1:9], [shown[i * 21:i * 21 + 21] for i in range(7)] + [shown[147:165] + "..."])
            self.assertTrue(runs[9].startswith("source status"), runs[9])

    def test_every_command_stays_inside_the_viewport_at_any_scroll(self):
        doc = surface(claim="\u4e2d words " * 20, quote="quoted " * 20)
        for (width, height), scroll in itertools.product(((1, 1), (17, 9), (90, 40), (200, 100)), (0, 13, 9999)):
            for plan in self.plans(doc, width, height, scroll):
                with self.subTest(size=(width, height), scroll=scroll):
                    self.assertEqual(plan.commands[0]["rect"], [0, 0, width, height])
                    for cmd in plan.commands:
                        (x, y, w, h), (sx, sy, sw, sh) = cmd["rect"], cmd["scissor"]
                        self.assertTrue(0 <= sx <= x and x + w <= sx + sw <= width, cmd)
                        self.assertTrue(0 <= sy <= y and y + h <= sy + sh <= height, cmd)
                        if cmd["kind"] == "text_run":
                            self.assertEqual(w, 8 * len(cmd["text"]))

    def test_damage_rectangles_are_disjoint_bounded_and_cover_every_change(self):
        rng = random.Random(7)
        for count, limit, span in itertools.product((1, 5, 30, 90), (1, 3, 7, 8), (8, 50)):
            rects = []
            for _ in range(count):
                x, y = rng.randrange(span), rng.randrange(span)
                rects.append((x, y, rng.randint(1, min(5, 60 - x)), rng.randint(1, min(4, 50 - y))))
            regions = rp._coalesce(rects, limit, 50)
            painted = [(x, y) for left, top, w, h in regions
                       for x in range(left, left + w) for y in range(top, top + h)]
            dirty = {(x, y) for left, top, w, h in rects
                     for x in range(left, left + w) for y in range(top, top + h)}
            with self.subTest(count=count, limit=limit, span=span):
                self.assertTrue(1 <= len(regions) <= limit, regions)
                self.assertEqual(len(painted), len(set(painted)))
                self.assertEqual(dirty - set(painted), set())
                self.assertTrue(all(0 <= x < 60 and 0 <= y < 50 for x, y in painted))

    def test_repainting_only_the_damage_equals_a_full_repaint(self):
        docs = [surface(claim=c) for c in ("long claim text \u4e2d", "long", "long claim", "lung")]
        plans = [next(self.plans(doc, 160, 200)) for doc in docs]
        for before, after in itertools.permutations(plans, 2):
            patch = rp.diff_render_plans(before, after)
            self.assertEqual((patch.full, patch.reason), (False, "damage"))
            painted = rp.apply_damage_patch(rp.rasterize_commands(before), before, after, patch)
            self.assertTrue(painted == rp.rasterize_commands(after), "stale pixels left outside the damage")

    def test_story_size_limit_is_exact_and_text_is_kept_verbatim(self):
        label = "\u4e2d\u0416\U0001f600\ud800\x00\\<b>"
        source = story(label=label)
        size = len(json.dumps(source, sort_keys=True, separators=(",", ":")))
        source["body"]["items"][0]["label"] += "x" * (16384 - size)
        self.assertIsNone(refusal(stories.validate_story, source))
        kept = stories.validate_story(source)
        source["body"]["items"][0]["label"] += "x"  # the admitted copy does not follow this edit
        self.assertEqual(ascii(kept["body"]["items"][0]["label"]), ascii(label + "x" * (16384 - size)))
        self.assertEqual(refusal(stories.validate_story, source), "story exceeds size limit")

    def test_story_views_hold_seven_items_and_eight_helpers(self):
        def helpers(count):
            return [{"helper_id": f"h{i}", "fate": "used"} for i in range(count)]
        for value, reason in ((story(7), None), (story(8), "invalid digest"), (story(helpers=helpers(8)), None),
                              (story(helpers=helpers(9)), "invalid helper count"),
                              (story(label=" \t"), "invalid digest item")):
            self.assertEqual(refusal(stories.validate_story, value), reason)

    def test_story_quote_names_an_inclusive_one_based_line_span(self):
        source = "one\r\n\u4e2d\u6587\r\nthree\nfour"
        digest = "sha256:" + hashlib.sha256("\u4e2d\u6587\nthree".encode("utf-8")).hexdigest()
        for start, end, reason in ((2, 3, None), (1, 3, "quote digest mismatch"), (3, 3, "quote digest mismatch"),
                                   (2, 5, "source unavailable"), (0, 3, "invalid quote span")):
            quoted = dict(story(), archetype="source_quote_in_place", body={
                "source_ref": "doc", "line_start": start, "line_end": end, "quote_digest": digest})
            with self.subTest(span=(start, end)):
                self.assertEqual(refusal(stories.validate_story, quoted, source_reader=lambda ref: source), reason)


class WorkspaceStreamContractTests(unittest.TestCase):
    @staticmethod
    def output(texts, *, end=1, upto=None, complete=False):
        lines = [json.dumps({"type": "text", "text": t}, ensure_ascii=False) for t in texts[:upto]]
        return {"lines": lines[-50:], "bytes": sum(len(line.encode("utf-8")) + end for line in lines),
                "complete": complete}

    def test_overlapping_tails_are_read_once_at_every_poll_size(self):
        texts = [f"\u4e2d{i}" for i in range(20)] + ["\u4e2d\u0416"] * 80 + ["\U0001f600", "end"]
        for end, step in itertools.product((1, 2), (1, 7, 49, 50)):
            with self.subTest(end=end, step=step):
                stream = ws.StreamAccumulator()
                for upto in [*range(step, len(texts), step), len(texts)]:
                    seen = stream.ingest(self.output(texts, end=end, upto=upto))
                    self.assertEqual(seen["lines"], upto)
                self.assertEqual(seen["text"].split("\n\n"), texts)

    def test_a_shorter_snapshot_neither_rewinds_nor_replays(self):
        stream, texts = ws.StreamAccumulator(), ["one", "\u4e8c", "three"]
        current = stream.ingest(self.output(texts))
        self.assertEqual(stream.ingest(self.output(texts, upto=1, complete=True)), current)
        self.assertEqual(stream.ingest(self.output([*texts, "four"], complete=True))["text"],
                         "one\n\n\u4e8c\n\nthree\n\nfour")

    def test_an_interrupted_batch_is_not_complete_and_resumes_where_it_stopped(self):
        stream, output = ws.StreamAccumulator(), self.output(["a", "b", "c", "d"], complete=True)
        feed = stream._reader.feed

        def failing(raw):
            if '"c"' in raw:
                raise MemoryError
            feed(raw)

        with mock.patch.object(stream._reader, "feed", failing), self.assertRaises(MemoryError):
            stream.ingest(output)
        held = stream.snapshot()
        self.assertEqual((held["text"], held["lines"], held["complete"]), ("a\n\nb", 2, False))
        done = stream.ingest(output)
        self.assertEqual((done["text"], done["lines"], done["complete"]), ("a\n\nb\n\nc\n\nd", 4, True))

    def test_answer_text_is_cut_only_past_the_cap(self):
        full = "\u4e2d" * 65536
        self.assertEqual(ws.read_stream(self.output([full]))["text"], full)
        for extra in ("x", "x" * 9000):
            shown = ws.read_stream(self.output([full + extra]))["text"]
            self.assertEqual(shown[65536:], "\n[... answer shortened by the workspace]")
            self.assertTrue(shown.startswith(full))


class TuiLayoutContractTests(unittest.TestCase):
    STYLES = (None, None, "header", "REFUSED", "selected")

    def test_wrapped_rows_are_lossless_full_and_never_start_with_a_mark(self):
        rng = random.Random(3)
        for width, alphabet in itertools.product(range(2, 14), (MIXED, "abc ")):
            for size in (0, 5, 40):
                line = random_text(rng, size, alphabet)
                rows = sanitize.wrap(line, width)
                self.assertEqual("".join(rows), line)
                self.assertEqual(sanitize.clip(line, width), rows[0])
                for row, after in itertools.pairwise(rows):
                    self.assertNotIn(after[0], MARKS)
                    self.assertLessEqual(cells(row), width)
                    self.assertGreater(cells(row + after[0]), width)
                self.assertLessEqual(cells(rows[-1]), width)

    def test_a_row_is_shortened_only_when_it_overflows(self):
        for text, width, expected in (
                ("abcd", 4, "abcd"), ("abcde", 4, "abc\u2026"), ("\u4e2d\u65e5", 4, "\u4e2d\u65e5"),
                ("\u4e2d\u65e5a", 4, "\u4e2d\u2026"), ("abce\u0301", 4, "abce\u0301"),
                ("abe\u0301cd", 4, "abe\u0301\u2026"), ("ab", 1, "\u2026"), ("", 1, "")):
            with self.subTest(text=ascii(text), width=width):
                self.assertEqual(_clip_row(text, width), expected)

    def test_full_repaint_keeps_the_rightmost_column(self):
        frame = [("abcdef", None), ("ab\u4e2d\u65e5", "header"), ("abcde\u0301f\u0308", "REFUSED"),
                 ("short", None), ("\u4e2d\u4e2d\u4e2d", None), ("uvwxyz", "selected")]
        for color, size in itertools.product((False, True), ({}, {"width": 6, "height": 6})):
            with self.subTest(color=color, size=size):
                screen = Terminal(6, 6).feed("\x1b[1;1H" + "\r\n".join(["######"] * 6))
                screen.feed(view.to_ansi(frame, color, **size))
                self.assertEqual(screen.grid, expected_grid(frame, 6, color))
                self.assertEqual(screen.scrolls, 0)

    def test_damage_paints_leave_exactly_the_next_frame(self):
        rng = random.Random(11)
        for color in (False, True):
            screen, previous, partial = Terminal(9, 7), None, 0
            for step in range(150):
                frame = list(previous or [("", None)] * 7)
                for _ in range(rng.randint(0, 4)):
                    row = rng.randrange(7)
                    kept = frame[row][0][:rng.randint(0, 9)]
                    text = fit(kept + random_text(rng, rng.randint(0, 12), rng.choice((MIXED, "abc"))), 9)
                    frame[row] = (rng.choice((text, text, "")), rng.choice(self.STYLES))
                plan = damage.plan(previous, frame, 9, 7)
                screen.feed(damage.apply_ansi(plan, color))
                partial += not plan.full
                with self.subTest(color=color, step=step):
                    self.assertEqual(screen.grid, expected_grid(frame, 9, color))
                previous = frame
            self.assertEqual((partial, screen.scrolls), (149, 0))

    def test_damage_text_starts_on_a_whole_cell(self):
        for old, new, col, text in (
                ("e\u0301x", "e\u0308x", 0, "e\u0308x"), ("ab", "ab\u0301", 1, "b\u0301"),
                ("ab\u0301", "abc", 1, "bc"), ("\u4e2d\u65e5a", "\u4e2d\u65e5b", 4, "b")):
            (command,) = damage.plan([(old, None)], [(new, None)], 20, 1).commands
            self.assertEqual((command.op, command.col, command.text), ("text", col, text))

    def test_damage_rows_cover_changes_with_the_fewest_extra_rows(self):
        rng = random.Random(5)
        for limit in (1, 2, 3, 5):
            for _ in range(40):
                changed = sorted(rng.sample(range(18), rng.randint(1, 9)))
                regions = damage.merge_regions([*reversed(changed), changed[0]], limit)
                covered = [row for top, bottom in regions for row in range(top, bottom)]
                gaps = sorted((b - a - 1 for a, b in itertools.pairwise(changed) if b - a > 1), reverse=True)
                self.assertLessEqual(len(regions), limit)
                self.assertEqual(covered, sorted(set(covered)))
                self.assertLessEqual(set(changed), set(covered))
                self.assertEqual(len(covered), len(changed) + sum(gaps[limit - 1:]))

    def test_every_style_is_reset_before_an_erase_a_move_or_the_end(self):
        frame = [("title", "header"), ("full-width", "REFUSED"), ("pick \u4e2d", "selected"), ("body", None)]
        for color in (False, True):
            live = view.InlinePainter(color)
            for out in (view.to_ansi(frame, color), view.to_ansi(frame, color, width=10, height=4),
                        damage.apply_ansi(damage.plan([("", None)] * 4, frame, 10, 4), color),
                        live.paint(["done"], frame) + live.end([])):
                sgr, opened = None, []
                for params, final, ch in TOKEN.findall(out):
                    if final == "m":
                        sgr = None if params in ("", "0") else params
                        opened += [sgr] if sgr else []
                    elif final or ch in "\r\n":
                        self.assertIsNone(sgr, ascii(out))
                self.assertIsNone(sgr, ascii(out))
                self.assertEqual(sorted(opened), ["1", "1;31", "7"] if color else [])

    def test_inline_paint_redraws_only_its_live_rows(self):
        painter, screen = view.InlinePainter(False), Terminal(12, 8).feed("shell\r\n")
        screen.feed(painter.paint(["one"], [("live a", None), ("live b", None), ("live c", None)]))
        self.assertEqual(screen.text(), ["shell", "one", "live a", "live b", "live c", "", "", ""])
        screen.feed(painter.paint(["two"], [("next", None)]))
        self.assertEqual(screen.text(), ["shell", "one", "two", "next", "", "", "", ""])
        screen.feed(painter.end(["three"]))
        self.assertEqual(screen.text(), ["shell", "one", "two", "three", "", "", "", ""])

    def test_engine_output_is_the_same_inert_text_split_anywhere(self):
        raw = "\u4e2d\x1b[31mred\x1b[0m\x1b]52;c;QQ==\x07\r\nx\u202e\x00\U0001f600\r".encode("utf-8")
        shown = ("\u4e2d\u27e6CSI\u27e7red\u27e6CSI\u27e7\u27e6OSC 52\u27e7\nx\u27e6U+202E\u27e7\u27e6^@\u27e7"
                 "\U0001f600\u27e6CR\u27e7")
        for make, cut in itertools.product((sanitize.OutputSanitizer, swar.SwarSanitizer), range(len(raw) + 1)):
            parser = make()
            self.assertEqual(parser.feed(raw[:cut]) + parser.feed(raw[cut:]) + parser.flush(), shown)

    def test_frames_fit_every_viewport_and_the_output_pane_loses_nothing(self):
        driver, line = FakeDriver(), "ab\u4e2d\u65e5e\u0301fgh \u0416 the end"
        run_id = driver.start_run()
        for width, height in ((1, 1), (2, 3), (9, 24), (10, 24), (33, 16), (80, 24)):
            app = TuiApp(driver.api, clock=Clock(), environ={}, width=width, height=height)
            app.open()
            app.on_event({"run_id": run_id, "text": line + "\n"})
            app.attached = run_id
            rows = [text for text, _ in app.frame()]
            with self.subTest(size=(width, height)):
                self.assertEqual(len(rows), height)
                self.assertLessEqual(max(map(cells, rows)), width)
                if height > 14:
                    self.assertEqual("".join(r[2:] for r in rows if r.startswith("\u2502 ")), line)

    def test_every_scroll_offset_shows_its_slice_of_the_wrapped_history(self):
        output = _Output(50, "run-1")
        output.feed("first \u4e2d\u65e5\nab\u4e2d\u65e5e\u0301fgh\n\nlast line\npartial")
        every = ["first ", "\u4e2d\u65e5", "ab\u4e2d\u65e5", "e\u0301fgh", "", "last l", "ine", "partia", "l"]
        for rows, offset in itertools.product(range(1, 11), range(10)):
            end = len(every) - offset
            self.assertEqual(output.tail(rows, 6, offset), every[max(0, end - rows):end])


if __name__ == "__main__":
    unittest.main()
