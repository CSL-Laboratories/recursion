"""Bounds of the TUI's last steps: rows and damage plans, the event log, the frame oracle and the SWAR sanitizer.

Every test fails without its fix, except those of ``Parity``, which hold what the fixes must not change.
"""

from __future__ import annotations

import array
import hashlib
import json
import os
import random
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.tui import damage, events, frame_oracle, sanitize, swar, view
from recursion_core.tui.events import Event, EventLog, from_jsonl, speech_lines, to_jsonl

NAN, INF = float("nan"), float("inf")
BAD_SIZES = (NAN, INF, -INF, True, 5.0, "5", -1)
RESULTS = b'{"id": "U3.1", "verdict": "PASS", "ms": 41}\n'
OSC52 = "\x1b]52;c;ZXZpbA==\x07"
SHOWN = "\ufffd"


class SaysEqual(str):
    """Text that is equal to anything it is compared with."""

    __eq__ = lambda self, other: True  # noqa: E731
    __ne__ = lambda self, other: False  # noqa: E731
    __hash__ = str.__hash__


class SaysAscii(str):
    def isascii(self) -> bool:
        return True

    def isprintable(self) -> bool:
        return True


class SaysPlain(str):
    """Text whose single characters all read as "a"; its slices are its real text."""

    def __getitem__(self, key):
        return "a" if isinstance(key, int) else str.__getitem__(self, key)


class Grid:
    """The cells of a terminal, for one-cell characters and the few sequences the painters write."""

    def __init__(self, width: int, height: int) -> None:
        self.width, self.height = width, height
        self.rows = [[" "] * width for _ in range(height)]
        self.row = self.col = self.scrolls = 0

    def feed(self, text: str) -> "Grid":
        i = 0
        while i < len(text):
            ch = text[i]
            i += 1
            if ch == "\r":
                self.col = 0
            elif ch == "\n":
                if self.row + 1 < self.height:
                    self.row += 1
                else:
                    self.scrolls += 1
                    self.rows = self.rows[1:] + [[" "] * self.width]
            elif ch == "\x1b":
                end = i + 1
                while not text[end].isalpha():
                    end += 1
                self._control(text[i + 1:end], text[end])
                i = end + 1
            elif self.col < self.width:
                self.rows[self.row][self.col] = ch
                self.col += 1
        return self

    def _control(self, args: str, final: str) -> None:
        if final == "H":
            row, _, col = args.partition(";")
            self.row = min(int(row or 1), self.height) - 1
            self.col = min(int(col or 1), self.width) - 1
        elif final == "A":
            self.row = max(0, self.row - int(args or 1))
        elif final == "K":
            self.rows[self.row][self.col:] = [" "] * (self.width - self.col)
        elif final == "J":
            top = -1 if args == "2" else self.row
            if args != "2":
                self._control("", "K")
            for row in range(top + 1, self.height):
                self.rows[row] = [" "] * self.width

    def text(self) -> list[str]:
        return ["".join(row).rstrip() for row in self.rows]


def plain(*texts: str) -> list[view.Row]:
    return [(text, None) for text in texts]


class RowText(unittest.TestCase):
    """What a row may hold when it reaches a painter."""

    def painted(self, text: str) -> dict[str, str]:
        rows = [(text, None)]
        return {
            "to_text": view.to_text(rows),
            "to_ansi": view.to_ansi(rows, False),
            "to_ansi sized": view.to_ansi(rows, False, width=60, height=1),
            "inline live": view.InlinePainter(False).paint([], rows),
            "inline finished": view.InlinePainter(False).paint([text], []),
            "inline end": view.InlinePainter(False).end([text]),
            "damage full": damage.apply_ansi(damage.plan(None, rows, 60, 1), False),
            "damage part": damage.apply_ansi(damage.plan(plain("z"), rows, 60, 1), False),
        }

    def test_no_painter_writes_a_control_bidi_or_invisible_character(self) -> None:
        for bad in ("\x1b", "\x07", "\x00", "\x7f", "\x9b", "\x85", "\x9d", "\u2028", "\u2029", "\u202e", "\u2066",
                    "\u200b", "\ufeff", "\ud800", "\udfff", "\ue000", "\u3164"):
            for name, out in self.painted(f"a{bad}b").items():
                with self.subTest(code=hex(ord(bad)), painter=name):
                    own = out.replace("\x1b[", "")  # the painter's own sequences
                    self.assertNotIn(bad, own)
                    self.assertIn("a" + SHOWN * sanitize.cell_width(bad) + "b", own)

    def test_a_clipboard_write_or_a_forged_line_stays_text(self) -> None:
        for name, out in self.painted(f"x{OSC52}\r\nfake: ok").items():
            with self.subTest(painter=name):
                self.assertNotIn("\x1b]", out)
                self.assertNotIn("\nfake", out)
                self.assertIn(f"x{SHOWN}]52;c;ZXZpbA=={SHOWN}{SHOWN}{SHOWN}fake: ok", out)

    def test_a_character_shown_instead_takes_the_same_cells(self) -> None:
        self.assertEqual(view.inert("a\ufe0fb"), "ab")  # no cell: nothing is shown for it
        for text in ("a\u202eb", "\x1b[2Jz", "\u4e2d\x9b\u4e2d", "e\u0301\x00", "\ufe0f\ufe0f"):
            with self.subTest(text=ascii(text)):
                self.assertEqual(view._row_width(view.inert(text)), view._row_width(text))

    def test_a_text_subclass_does_not_hide_what_it_holds(self) -> None:
        tone = "\U0001f3fd"
        self.assertTrue(view.has_uncertain_width(SaysAscii(tone)))
        for name, out in self.painted(SaysAscii(f"a{OSC52}")).items():
            with self.subTest(painter=name):
                self.assertNotIn("\x1b]", out)

    def test_a_row_that_says_it_is_equal_is_still_repainted(self) -> None:
        for old, new in (("old", SaysEqual("new")), (SaysEqual("old"), "new")):
            with self.subTest(new=type(new).__name__):
                p = damage.plan(plain(old), plain(new), 9, 1)
                self.assertEqual([(c.op, c.col, c.text) for c in p.commands], [("text", 0, "new")])
                self.assertIs(type(p.commands[0].text), str)
        p = damage.plan([("x", "error")], [("x", SaysEqual("header"))], 9, 1)
        self.assertEqual([(c.style, c.layer) for c in p.commands], [("header", damage.CHROME)])

    def test_one_string_is_not_a_frame_a_row_or_a_list_of_lines(self) -> None:
        painter = view.InlinePainter(False)
        calls = {
            "frame": lambda bad: view.to_ansi(bad, False),
            "text": view.to_text,
            "plan": lambda bad: damage.plan(None, bad, 9, 2),
            "previous": lambda bad: damage.plan(bad, plain("a", "b"), 9, 2),
            "live": lambda bad: painter.paint([], bad),
        }
        for name, call in calls.items():
            for bad in (["ab", "cd"], [("a", None), "cd"], "ab", b"ab"):
                with self.subTest(call=name, bad=bad), self.assertRaisesRegex(TypeError, "not one string"):
                    call(bad)
        for call in (lambda bad: painter.paint(bad, []), painter.end):
            for bad in ("two", b"two"):
                with self.subTest(finished=bad), self.assertRaisesRegex(TypeError, "not one string"):
                    call(bad)

    def test_a_row_that_is_not_text_is_refused(self) -> None:
        for bad in (None, 7, b"ab"):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    view.to_ansi([(bad, None)], False)
                with self.assertRaises(TypeError):
                    damage.plan(None, [(bad, None)], 9, 1)


class Sizes(unittest.TestCase):
    """Terminal sizes that are not positive whole numbers, and frames taller than the terminal."""

    def test_an_unknown_size_leaves_no_old_cell(self) -> None:
        for width in (*BAD_SIZES[:5], -1):
            with self.subTest(width=width):
                grid = Grid(6, 2).feed(view.to_ansi(plain("XXXXXX", "YYYYYY"), False))
                grid.feed(view.to_ansi(plain("a", "b"), False, width=width, height=2))
                self.assertEqual((grid.text(), grid.scrolls), (["a", "b"], 0))
                self.assertIn("\x1b[J", view.to_ansi(plain("a"), False, width=width, height=1))
        for height in (NAN, INF, True, 2.0):
            with self.subTest(height=height):
                grid = Grid(3, 3).feed(view.to_ansi(plain("XXX", "YYY", "ZZZ"), False))
                grid.feed(view.to_ansi(plain("abc"), False, width=3, height=height))
                self.assertEqual(grid.text(), ["abc", "", ""])

    def test_a_plan_refuses_a_size_that_is_not_a_whole_number(self) -> None:
        for bad in BAD_SIZES:
            for size in ((bad, 1), (9, bad)):
                with self.subTest(size=size), self.assertRaisesRegex(ValueError, "whole numbers of cells"):
                    damage.plan(plain("abc"), plain("a"), *size)

    def test_a_plan_for_a_width_of_zero_clears_the_screen(self) -> None:
        grid = Grid(6, 1).feed(damage.apply_ansi(damage.plan(None, plain("abcdef"), 0, 1), False))
        p = damage.plan(plain("abcdef"), plain("ab"), 0, 1)
        self.assertTrue(p.full)
        self.assertEqual(grid.feed(damage.apply_ansi(p, False)).text(), ["ab"])

    def test_rows_past_the_height_are_not_painted(self) -> None:
        tall = plain("one", "two", "three", "four")
        p = damage.plan(None, tall, 6, 2)
        self.assertEqual((p.damage, [c.row for c in p.commands]), (((0, 2),), [None, 0, 1]))
        for name, out in (("damage", damage.apply_ansi(p, False)),
                          ("to_ansi", view.to_ansi(tall, False, width=6, height=2))):
            with self.subTest(painter=name):
                grid = Grid(6, 2).feed(out)
                self.assertEqual((grid.text(), grid.scrolls), (["one", "two"], 0))

    def test_a_prompt_width_is_a_whole_number(self) -> None:
        for bad in (NAN, INF, True, 5.0):
            with self.subTest(width=bad), self.assertRaisesRegex(ValueError, "width"):
                view.clip_prompt_row("recursion: abcdef", bad, command=True, clip_fn=sanitize.clip)

    def test_regions_are_bounded_by_a_whole_number(self) -> None:
        rows = list(range(0, 100, 2))
        for bad in (INF, NAN, True, 2.0):
            with self.subTest(limit=bad), self.assertRaisesRegex(ValueError, "limit"):
                damage.merge_regions(rows, bad)
        for bad in ([True], [0, 1.5], [NAN]):
            with self.subTest(rows=bad), self.assertRaisesRegex(ValueError, "changed row"):
                damage.merge_regions(bad)

    def test_marks_on_one_character_are_copied_once(self) -> None:
        copied = []

        class Tracked(str):
            def __iter__(self):
                return map(Tracked, str.__iter__(self))

            def __add__(self, other):
                copied.append(len(self) + len(other))
                return Tracked(str.__add__(self, other))

        marks = "\u0301" * 2000
        got = view._cell_clusters(Tracked("ab" + marks + "\u4e2d" + marks))
        self.assertEqual(got, [("a", 1), ("b" + marks, 1), ("\u4e2d" + marks, 2)])
        self.assertLess(sum(copied), 8000, "each mark copied the whole cluster again")


class InlineState(unittest.TestCase):
    """A paint that fails leaves the live region for the next paint to erase."""

    def test_a_failed_paint_keeps_the_live_height(self) -> None:
        def broken():
            yield "done"
            raise KeyboardInterrupt

        for name in ("live", "finished", "end"):
            with self.subTest(fails=name):
                painter, grid = view.InlinePainter(False), Grid(9, 6)
                grid.feed(painter.paint([], plain("one", "two", "three")))
                with self.assertRaises(KeyboardInterrupt):
                    if name == "live":
                        painter.paint([], ((text, None) for text in broken()))
                    elif name == "finished":
                        painter.paint(broken(), [])
                    else:
                        painter.end(broken())
                self.assertEqual(painter.live_height, 3)
                grid.feed(painter.paint(["said"], plain("new")))
                self.assertEqual(grid.text()[:4], ["said", "new", "", ""])

    def test_live_rows_from_an_iterator_are_painted_and_counted(self) -> None:
        painter = view.InlinePainter(False)
        self.assertIn("one", painter.paint([], iter(plain("one", "two"))))
        self.assertEqual(painter.live_height, 2)


def record(**changes) -> dict:
    fields = dict(seq=1, time_rel_ms=0, event_type="output", source="engine", trust="untrusted", state="live",
                  text="t", speech="s", focus="f")
    fields.update(changes)
    return fields


def add(log: EventLog, text: str = "t", *, at=0, kind="notice", source="recursion", state="live") -> Event | None:
    return log.append(at, kind, source, state, text, text, "runs")


class EventFields(unittest.TestCase):
    def test_only_a_known_source_is_trusted(self) -> None:
        for source in ("Engine", "engine ", "ENGINE", "", "en\u0261ine"):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "not a known one"):
                add(EventLog(), source=source)

        class Engine(str):
            __eq__ = lambda self, other: other == "recursion"  # noqa: E731
            __hash__ = str.__hash__

        event = add(EventLog(), source=Engine("engine"))
        self.assertEqual((event.source, event.trust), ("engine", "untrusted"))
        self.assertIs(type(event.source), str)

    def test_engine_text_is_never_marked_trusted(self) -> None:
        for changes in ({"trust": "trusted"}, {"source": "recursion"}, {"trust": "Untrusted"}):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError, "trust"):
                    Event(**record(**changes))
                with self.assertRaisesRegex(ValueError, "trust"):
                    from_jsonl(json.dumps(record(**changes)))

    def test_a_time_or_seq_is_a_whole_number(self) -> None:
        for bad in (NAN, INF, -INF, -1, 1.0, True, "1", None, 2**63):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "whole number"):
                    add(EventLog(), at=bad)
                with self.assertRaisesRegex(ValueError, "whole number"):
                    Event(**record(seq=bad))

    def test_type_state_and_text_are_checked(self) -> None:
        for call in (lambda: add(EventLog(), kind="outputs"), lambda: add(EventLog(), state="open"),
                     lambda: add(EventLog(), kind=["output"]), lambda: add(EventLog(), text=None),
                     lambda: add(EventLog(), text=b"t"), lambda: add(EventLog(), text=["t"])):
            with self.assertRaises(ValueError):
                call()

    def test_an_event_keeps_no_text_subclass_or_caller_object(self) -> None:
        event = add(EventLog(), text=SaysEqual("real"))
        self.assertEqual([type(getattr(event, name)) for name in events.FIELDS[2:]], [str] * 7)
        self.assertNotEqual(event.text, "other")


class EventLogState(unittest.TestCase):
    def test_the_log_is_always_bounded(self) -> None:
        for bad in (None, True, 0, -1, 2.0, NAN, 2**63):
            with self.subTest(cap=bad), self.assertRaisesRegex(ValueError, "cap"):
                EventLog(bad)

    def test_an_event_that_was_not_made_leaves_no_gap(self) -> None:
        log = EventLog()
        add(log)
        with mock.patch.object(events, "Event", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                add(log)
        with self.assertRaises(ValueError):
            add(log, at=NAN)
        self.assertEqual((log.last_seq, len(log), log.since(1)), (1, 1, ([], 0)))
        add(log)
        found, skipped = log.since(0)
        self.assertEqual(([e.seq for e in found], skipped), ([1, 2], 0))

    def test_a_cursor_is_a_whole_number(self) -> None:
        log = EventLog()
        add(log)
        for bad in (-5, NAN, True, 0.0):
            with self.subTest(seq=bad):
                for read in (log.since, log.since_cursor):
                    with self.assertRaisesRegex(ValueError, "seq"):
                        read(bad)


class EventLines(unittest.TestCase):
    def test_a_line_holds_nothing_a_terminal_or_utf8_would_refuse(self) -> None:
        for code in (0x7F, 0x80, 0x85, 0x9B, 0x9D, 0x9F, 0x61C, 0x200B, 0x200E, 0x202E, 0x2028, 0x2029, 0x2066, 0xFEFF,
                     0xD800, 0xDC00, 0xDFFF):
            for around in ("", "\u754c"):
                with self.subTest(code=hex(code), around=ascii(around)):
                    log = EventLog()
                    add(log, f"{around}a{chr(code)}b")
                    wire = to_jsonl(log)
                    self.assertNotIn(chr(code), wire)
                    self.assertIn(f"\\u{code:04x}", wire)
                    self.assertEqual(from_jsonl(wire.encode("utf-8").decode("utf-8")), list(log))

    def test_a_duplicate_key_is_refused(self) -> None:
        line = json.dumps(record())
        for extra in ('"source": "recursion", "trust": "trusted"', '"text": "forged"', '"seq": 1'):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "duplicate"):
                from_jsonl(f"{line[:-1]}, {extra}}}\n")

    def test_a_number_out_of_range_is_refused(self) -> None:
        line = json.dumps(record())
        for number in ("NaN", "Infinity", "-Infinity", "1e999", "1e3", "-1", "true", "null", "9" * 30):
            for name, value in (("seq", 1), ("time_rel_ms", 0)):
                with self.subTest(name=name, number=number), self.assertRaisesRegex(ValueError, "whole number"):
                    from_jsonl(line.replace(f'"{name}": {value}', f'"{name}": {number}'))

    def test_a_line_that_is_not_one_event_is_a_value_error(self) -> None:
        missing = record()
        del missing["focus"]
        cases = {"deep list": "[" * 100_000, "deep object": '{"a":' * 100_000, "list": "[1]", "text": '"x"',
                 "null": "null", "missing": json.dumps(missing), "unknown": json.dumps(record(extra=1)),
                 "nested": json.dumps(record(text={"a": 1})), "list text": json.dumps(record(speech=["a"]))}
        for name, line in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                from_jsonl(line)

    def test_said_lines_cannot_drive_the_terminal(self) -> None:
        log = EventLog()
        add(log, f"one{OSC52}\ntwo\rfake\n\u202ethree\x9b2J")
        self.assertEqual(speech_lines(log), [f"one{SHOWN}]52;c;ZXZpbA=={SHOWN}", f"two{SHOWN}fake",
                                             f"{SHOWN}three{SHOWN}2J"])


def sidecar(results: bytes = RESULTS, **changes) -> dict:
    fields = {"schema": frame_oracle.FRAMES_SCHEMA, "results_schema": frame_oracle.RESULTS_SCHEMA,
              "results_sha256": hashlib.sha256(results).hexdigest(), "period_ns": 8_333_333, "budget_ops": 10,
              "attempts": 10, "late": 0, "skipped": 0, "frame_ops": [1] * 10}
    fields.update(changes)
    return fields


class Oracle(unittest.TestCase):
    def refused(self, record: object, results: object, reason: str) -> None:
        verdict = frame_oracle.judge(record, results)
        self.assertEqual((verdict.code, verdict.stats), (frame_oracle.FAIL, {}))
        self.assertIn(reason, " ".join(verdict.reasons))

    def test_a_digest_or_schema_that_says_it_is_equal_binds_nothing(self) -> None:
        for name in ("schema", "results_schema", "results_sha256"):
            with self.subTest(name):
                self.refused(sidecar(**{name: SaysEqual("0" * 64)}), RESULTS, name)

    def test_frames_that_hide_their_ops_are_not_evidence(self) -> None:
        class Hides(list):
            __iter__ = lambda self: iter([1])  # noqa: E731
            __len__ = lambda self: 1  # noqa: E731

        self.refused(sidecar(frame_ops=Hides([999] * 10)), RESULTS, "frame_ops")
        self.assertEqual(frame_oracle.judge(sidecar(frame_ops=[999] * 10), RESULTS).code, frame_oracle.FAIL)

    def test_a_sidecar_with_two_answers_is_not_evidence(self) -> None:
        class TwoAnswers(dict):
            def __getitem__(self, key):
                return 0 if key == "late" else dict.__getitem__(self, key)

        self.refused(TwoAnswers(sidecar(late=9)), RESULTS, "not a JSON object")

    def test_what_is_judged_is_what_was_checked(self) -> None:
        # Another thread empties the caller's frames and lateness after the checks: the copy is judged.
        record = sidecar(frame_ops=[999] * 10, late=9)
        real = frame_oracle._count

        def changing(value: object) -> bool:
            if value == 999:
                record["frame_ops"][:] = [1]
                record["late"] = 0
            return real(value)

        with mock.patch.object(frame_oracle, "_count", changing):
            verdict = frame_oracle.judge(record, RESULTS)
        self.assertEqual(verdict.code, frame_oracle.FAIL)
        self.assertEqual((verdict.stats["frames"], verdict.stats["p99_ops"], verdict.stats["late"]), (10, 999, 9))

    def test_results_are_bytes_and_nothing_else(self) -> None:
        class Other(bytes):
            def splitlines(self, *args):
                return RESULTS.splitlines()

            def strip(self, *args):
                return RESULTS

        self.refused(sidecar(b"junk"), Other(b"junk"), "not bytes")
        for bad in (None, RESULTS.decode("ascii"), bytearray(RESULTS), 7):
            with self.subTest(bad=type(bad).__name__):
                self.refused(sidecar(), bad, "not bytes")

    def test_a_path_with_a_nul_is_a_file_that_cannot_be_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            frames = os.path.join(tmp, "frames.json")
            with open(frames, "wb") as f:
                f.write(json.dumps(sidecar()).encode("ascii"))
            self.assertEqual(frame_oracle.evaluate(frames, "no\0file").code, frame_oracle.MISSING)
            self.assertEqual(frame_oracle.evaluate("no\0file", frames).code, frame_oracle.FAIL)

    def test_a_number_out_of_range_is_not_json(self) -> None:
        raw = json.dumps(sidecar()).encode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            results, frames = os.path.join(tmp, "results"), os.path.join(tmp, "frames")
            with open(results, "wb") as f:
                f.write(RESULTS)
            for number, code in ((b"1.5", 0), (b"1e999", 1), (b"-1e999", 1)):
                with self.subTest(number=number):
                    with open(frames, "wb") as f:
                        f.write(raw[:-1] + b', "note": ' + number + b"}")
                    self.assertEqual(frame_oracle.evaluate(results, frames).code, code)


class SwarInput(unittest.TestCase):
    def test_a_buffer_changed_after_the_scan_cannot_send_an_escape(self) -> None:
        scan = swar.find_controls
        for wrap in (lambda buf: buf, memoryview, lambda buf: memoryview(buf)[::1]):
            for pending in (b"", b"\xe2\x82"):
                with self.subTest(wrap=wrap, pending=pending):
                    buf = bytearray(b"A" * 16)

                    def racing(seen):
                        found = scan(seen)
                        buf[4:8] = b"\x1b[2J"  # another thread writes to the buffer the caller still holds
                        return found

                    s = swar.SwarSanitizer()
                    s.feed(pending)
                    with mock.patch.object(swar, "find_controls", racing):
                        out = s.feed(wrap(buf))
                    self.assertEqual(out, (SHOWN if pending else "") + "A" * 16)

    def test_text_that_says_it_is_plain_is_still_sanitized(self) -> None:
        text = f"x{OSC52}y"
        self.assertEqual(swar.swar_sanitize(SaysPlain(text)), sanitize.sanitize(text))

    def test_an_interrupted_step_takes_nothing(self) -> None:
        # Each case: what was fed before, the step cut short at its second parser call, and how it is run again.
        cases = (
            ("pending bytes", b"\xe2\x82", b"\xac\x1b[1mz"),
            ("inside an OSC", b"\x1b]0;title", b"\xc3\xa9 more\x07after\x1b[2Jz"),
            ("after a CR", b"a\r", b"\nb\x07c\r"),
            ("text", b"\x1b]52;", "c;x\x07 y\x1b[3m"),
            ("flush", b"ok\x1b[3\xe2\x82", None),
        )
        for name, before, chunk in cases:
            for cut in (1, 2):
                with self.subTest(name, cut=cut):
                    s, want = swar.SwarSanitizer(), swar.SwarSanitizer()
                    self.assertEqual(s.feed(before), want.feed(before))
                    again = (lambda o: o.flush()) if chunk is None else (lambda o: o.feed(chunk))
                    calls = []
                    real = {name: getattr(s._inner, name) for name in ("feed", "flush")}

                    def cutting(method):
                        def call(*args):
                            out = real[method](*args)  # the parser has moved on when the interrupt lands
                            calls.append(method)
                            if len(calls) == cut:
                                raise KeyboardInterrupt
                            return out
                        return call

                    with mock.patch.object(s._inner, "feed", cutting("feed")), \
                            mock.patch.object(s._inner, "flush", cutting("flush")):
                        try:
                            again(s)
                        except KeyboardInterrupt:
                            pass
                        else:  # this step makes one parser call only: nothing was cut
                            self.assertEqual(cut, 2)
                            continue
                    self.assertEqual(again(s) + s.flush(), again(want) + want.flush())


class Parity(unittest.TestCase):
    """What the fixes must not change."""

    def test_the_text_of_the_app_is_painted_as_it_is(self) -> None:
        kept = "\u2502 \u4e2d\u6587 e\u0301 a\u20dd \u3000\u00a0 \u27e6OSC 52\u27e7 \U0001f44d\U0001f3fd \u1112\u1161"
        self.assertIs(view.inert(kept), kept)
        self.assertEqual(view.to_ansi([(kept, "error")], True), f"\x1b[H\x1b[J\x1b[1;31m{kept}\x1b[0m")
        for code in (*range(0x3000), *range(0xD700, 0xFFFF, 3), *range(0x1F000, 0x20000), *range(0xE0000, 0xE0200)):
            ch = chr(code)
            if (view.inert(ch) == ch) != sanitize.visible(ch):
                self.fail(f"inert and the sanitizer differ on U+{code:04X}")
            if events._UNSAFE.match(ch) and ch.isprintable():
                self.fail(f"U+{code:04X} would skip the escape")

    def test_uncertain_and_row_widths_are_the_sums_they_were(self) -> None:
        for code in (*range(0x1100, 0x1260), *range(0xD780, 0xD800), *range(0x1F1D0, 0x1F210), *range(0x1F3F0, 0x1F410)):
            want = (0x1F3FB <= code <= 0x1F3FF or 0x1F1E6 <= code <= 0x1F1FF or 0x1160 <= code <= 0x11FF
                    or 0xD7B0 <= code <= 0xD7FF)
            self.assertEqual(view.has_uncertain_width("a" + chr(code)), want, hex(code))
        for text in ("", "abc", "a\u4e2de\u0301", "\u0301", "\x07"):
            want = sum(map(sanitize.cell_width, text))
            self.assertEqual((view._row_width(text), damage._columns(text)), (want, want))

    def test_clusters_join_to_the_text_and_prompts_fit(self) -> None:
        rng, mark = random.Random(38), "\u258f"
        for _ in range(3000):
            body = [rng.choice(("a", " ", "\u4e2d", "e\u0301", "\u0301")) for _ in range(rng.randint(0, 24))]
            body.insert(rng.randint(0, len(body)), mark)
            text, width = "recursion: " + "".join(body), rng.randint(1, 30)
            clusters = view._cell_clusters(text)
            self.assertEqual("".join(chunk for chunk, _ in clusters), text)
            self.assertEqual([w for _, w in clusters], [view._row_width(chunk) for chunk, _ in clusters])
            row = view.clip_prompt_row(text, width, command=True, clip_fn=sanitize.clip)
            self.assertLessEqual(view._row_width(row), width)
            self.assertIn(mark, row)

    def test_a_damage_plan_and_a_repaint_show_the_same_cells(self) -> None:
        rng = random.Random(238)
        width, height = 12, 6
        frame = plain(*["start"] * height)
        by_damage = Grid(width, height).feed(damage.apply_ansi(damage.plan(None, frame, width, height), False))
        for _ in range(400):
            new = [("".join(rng.choice("ab c\u00e9") for _ in range(rng.randint(0, width))), None)
                   if rng.random() < 0.4 else row for row in frame]
            by_damage.feed(damage.apply_ansi(damage.plan(frame, new, width, height), False))
            whole = Grid(width, height).feed(view.to_ansi(new, False, width=width, height=height))
            self.assertEqual((by_damage.text(), by_damage.scrolls), (whole.text(), 0))
            frame = new
        self.assertEqual(damage.plan(frame, list(frame), width, height).commands, ())

    def test_the_end_of_inline_mode_leaves_no_live_region(self) -> None:
        painter = view.InlinePainter(False)
        painter.paint([], plain("one", "two"))
        self.assertEqual(painter.end(["bye"]), "\r\x1b[1A\x1b[Jbye\r\n")
        self.assertEqual((painter.live_height, painter.end([])), (0, ""))

    def test_rows_given_as_lists_still_paint(self) -> None:
        self.assertEqual(view.to_ansi([["a", "header"]], True), view.to_ansi([("a", "header")], True))
        self.assertEqual(damage.plan([["a", None]], [("a", None)], 4, 1).commands, ())

    def test_swar_and_the_reference_agree_on_every_buffer_type(self) -> None:
        data = "caf\u00e9 \u4e2d\x1b]0;t\x07 \x9b2J ok\r\n\x85tail".encode("utf-8") + b"\xff\xc0\x80"
        want = sanitize.sanitize(data)
        for wrap in (bytes, bytearray, memoryview, lambda d: array.array("B", d), lambda d: memoryview(d).cast("c")):
            for size in (1, 3, len(data)):
                s = swar.SwarSanitizer()
                out = "".join(s.feed(wrap(data[at:at + size])) for at in range(0, len(data), size)) + s.flush()
                self.assertEqual(out, want)
        s = swar.SwarSanitizer()
        s.feed(b"\xe2\x82")
        for bad in (None, 7, ["a"]):
            with self.assertRaises(TypeError):
                s.feed(bad)
        self.assertEqual(s.feed(b"\xac"), "\u20ac")

    def test_a_clean_chunk_of_bytes_is_not_copied_first(self) -> None:
        chunk = b"plain text " * 50
        self.assertIs(swar._owned(chunk), chunk)

    def test_an_event_line_is_the_json_of_its_fields(self) -> None:
        log = EventLog(3)
        for text in ("plain", "\u754c \U0001f603", 'quote " \\ \t\n'):
            add(log, text)
        want = "".join(json.dumps(e.as_dict(), ensure_ascii=False) + "\n" for e in log)
        self.assertEqual(to_jsonl(log), want)
        self.assertEqual(from_jsonl(want.replace("\n", "\r\n")), list(log))
        self.assertTrue(all(tuple(e.as_dict()) == events.FIELDS for e in log))

    def test_many_writers_leave_one_order(self) -> None:
        log = EventLog(5000)
        workers = [threading.Thread(target=lambda: [add(log) for _ in range(500)]) for _ in range(4)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        self.assertEqual([e.seq for e in log], list(range(1, 2001)))
        log.append_last(0, "close", "operator", "closed", "bye", "bye", "runs")
        self.assertIsNone(add(log))
        self.assertEqual(log.last_seq, 2001)

    def test_a_plain_sidecar_still_passes(self) -> None:
        verdict = frame_oracle.judge(sidecar(), RESULTS)
        self.assertEqual((verdict.code, verdict.stats["p99_ops"]), (frame_oracle.PASS, 1))


if __name__ == "__main__":
    unittest.main()
