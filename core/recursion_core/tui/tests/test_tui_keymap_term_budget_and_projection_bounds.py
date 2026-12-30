"""Bounds of the TUI's key input, frame budget, row index and terminal teardown. Every test fails without its fix."""

from __future__ import annotations

import collections
import contextlib
import io
import os
import threading
import unittest
from unittest import mock

from recursion_core.tui import term
from recursion_core.tui.frame_budget import SLOT_NS_120HZ, FrameScheduler, VirtualClock
from recursion_core.tui.keymap import Keymap, load
from recursion_core.tui.keys import KeyDecoder, Paste
from recursion_core.tui.projection import RowIndex
from recursion_core.tui.tests.fakes import Clock, FakeDriver

NAN, INF = float("nan"), float("inf")
RESTORE = "\x1b[?2004l\x1b[?25h\x1b[?1049l"  # paste mode off, cursor shown, alternate screen left


def nothing(_offset: int, _count: int) -> None:
    pass


class FrameBudgetBounds(unittest.TestCase):
    def test_history_is_a_bounded_count(self) -> None:
        for bad in (None, True, -1, 1.5, 10**400):
            with self.subTest(bad=str(bad)[:8]), self.assertRaisesRegex(ValueError, "history"):
                FrameScheduler(history=bad)
        self.assertEqual(FrameScheduler(history=3).frame_ops.maxlen, 3)

    def test_an_op_that_never_fits_a_slot_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "cost_ns_per_op"):
            FrameScheduler(cost_ns_per_op=SLOT_NS_120HZ + 1)
        sched = FrameScheduler(cost_ns_per_op=SLOT_NS_120HZ, clock=VirtualClock())
        sched.offer("viewport", "one", 1, nothing)
        self.assertEqual(sched.run_frame(), 1)

    def test_only_an_integer_names_an_epoch(self) -> None:
        for bad in (True, 1.0):
            with self.subTest(bad=bad):
                sched = FrameScheduler(clock=VirtualClock())
                self.assertFalse(sched.offer("viewport", "x", 1, nothing, epoch=bad))
                self.assertFalse(sched.note_token(epoch=bad))
                self.assertEqual((sched.refused, sched.pending()), (2, 0))
                sched.stop()
                self.assertFalse(sched.retired(bad))
                self.assertTrue(sched.retired(1))

    def test_a_bad_clock_reading_does_not_poison_the_budget(self) -> None:
        for bad in (NAN, INF, -INF, True, None):
            with self.subTest(bad=bad):
                now = [0]
                sched = FrameScheduler(clock=lambda: now[0], budget_ops=1)
                sched.offer("viewport", "two", 2, nothing)
                now[0] = bad
                with self.assertRaisesRegex(ValueError, "clock"):
                    sched.run_frame()
                self.assertEqual((sched._last_slot, sched.pending()), (None, 1))
                for slot in (0, 1):
                    now[0] = slot * SLOT_NS_120HZ
                    self.assertEqual(sched.run_frame(), 1)

    def test_work_and_accounting_survive_a_clock_that_fails_in_the_frame(self) -> None:
        for script, ran in (([0, NAN, 0], 0), ([0, 0, NAN], 1)):  # start, share, end
            with self.subTest(script=script):
                readings = iter(script)
                sched = FrameScheduler(clock=lambda: next(readings), cost_ns_per_op=1)
                sched.offer("viewport", "one", 1, nothing)
                with self.assertRaisesRegex(ValueError, "clock"):
                    sched.run_frame()
                self.assertEqual((list(sched.frame_ops), sched.attempts, sched.pending()), ([ran], 1, 1 - ran))

    def test_a_clock_that_steps_back_does_not_starve_the_lanes(self) -> None:
        now = [100 * SLOT_NS_120HZ]
        sched = FrameScheduler(clock=lambda: now[0], budget_ops=1)
        sched.offer("input_echo", "keys", 4, nothing)
        self.assertEqual(sched.run_frame(), 1)
        now[0] = 99 * SLOT_NS_120HZ  # jitter at a boundary earns no second budget
        self.assertEqual(sched.run_frame(), 0)
        now[0] = 5 * SLOT_NS_120HZ
        self.assertEqual((sched.run_frame(), sched.run_frame()), (1, 0))
        now[0] = 6 * SLOT_NS_120HZ
        self.assertEqual(sched.run_frame(), 1)
        self.assertEqual((sched.slots_elapsed, sched.skipped), (3, 0))

    def test_stats_never_sees_half_a_frame(self) -> None:
        sched = FrameScheduler(clock=VirtualClock())
        seen, readers = [], []

        class Ops(collections.deque):
            def append(self, value) -> None:
                reader = threading.Thread(target=lambda: seen.append(sched.stats()), daemon=True)
                readers.append(reader)
                reader.start()
                reader.join(0.3)  # ends here only when stats() reads in the middle of the accounting
                super().append(value)

        sched.frame_ops = Ops()
        sched.run_frame()
        readers[0].join(10)
        self.assertEqual([(s["attempts"], len(s["frame_ops"])) for s in seen], [(1, 1)])


class KeyInputBounds(unittest.TestCase):
    def decode(self, data: bytes, step: int) -> tuple[list, KeyDecoder]:
        decoder, out = KeyDecoder(), []
        for i in range(0, len(data), step):
            out += decoder.feed(data[i:i + step])
        return out, decoder

    def test_linux_console_function_keys_type_nothing(self) -> None:
        for step in (1, 99):
            with self.subTest(step=step):
                out, decoder = self.decode(b"\x1b[[A\x1b[[B\x1b[[C\x1b[[D\x1b[[Ej\x1b[[1Aj", step)
                self.assertEqual(out, ["f1", "f2", "f3", "f4", "f5", "j", "j"])
                self.assertEqual((decoder.discarded, decoder.waiting), (1, False))

    def test_terminal_answers_are_not_typed(self) -> None:
        answers = (b"\x1b]11;rgb:0000/1111/2222\x1b\\", b"\x1b]10;rgb:ffff/ffff/ffff\x07",
                   b"\x1b]lsession: stop\x1b\\", b"\x1bP>|xterm(390)\x1b\\", b"\x1bP1$r0m\x1b\\",
                   b"\x1b_Gi=1;OK\x1b\\", b"\x1b]4;1;" + b"s" * 100_000 + b"\x07")
        for answer in answers:
            for step in (1, 4096):
                with self.subTest(answer=answer[:12], step=step):
                    out, decoder = self.decode(answer + b"j", step)
                    self.assertEqual(out, ["j"])
                    self.assertEqual((decoder.discarded, decoder._seq), (1, ""))

    def test_a_broken_answer_gives_the_keys_back(self) -> None:
        for data, keys in ((b"\x1b]11;rgb\x03q", ["ctrl+c", "q"]), (b"\x1b]11;x\x1b[A", ["up"]),
                           (b"\x1b]0;x\x1b[200~s\x1b[201~", [Paste("s")]), (b"\x1bP1\x1b\x1b[B", ["esc", "down"])):
            with self.subTest(data=data):
                self.assertEqual(self.decode(data, 1)[0], keys)
        out, decoder = self.decode(b"\x1b]11;rgb", 1)
        self.assertEqual((out, decoder.waiting, decoder.timeout(), decoder.feed(b"q")), ([], True, [], ["q"]))

    def test_the_alt_keys_that_start_like_an_answer_stay_keys(self) -> None:
        for ch in "]P_":  # the answer beside each shows the two are told apart
            with self.subTest(ch=ch):
                decoder = KeyDecoder()
                self.assertEqual(decoder.feed("\x1b" + ch) + decoder.timeout(), ["alt+" + ch])
                self.assertEqual(decoder.feed("\x1b" + ch + "j"), ["alt+" + ch, "j"])
                self.assertEqual(decoder.feed("\x1b" + ch + {"]": "0", "P": "0", "_": "G"}[ch] + "s\x1b\\"), [])


class CountedKey(str):
    compared = 0
    __hash__ = str.__hash__

    def __eq__(self, other: object) -> bool:
        CountedKey.compared += 1
        return str.__eq__(self, other)


class KeymapBounds(unittest.TestCase):
    def test_the_view_read_on_every_key_is_linear_in_the_bindings(self) -> None:
        count = 400
        km = Keymap(bindings={"help": {(CountedKey(f"k{i}"), "x"): "help.close" for i in range(count)}})
        CountedKey.compared = 0
        self.assertEqual(len(km.view("help")), count)
        self.assertLess(CountedKey.compared, 20 * count)

    def test_a_file_the_parser_cannot_hold_leaves_the_defaults(self) -> None:
        for text, reason in (("version = " + "1" * 5000, "ValueError"),
                             ("version = 1\nx = " + "[" * 100_000, "RecursionError")):
            with self.subTest(reason=reason):
                km = load(text)
                self.assertEqual(km.bindings, Keymap.default().bindings)
                self.assertIn(reason, " ".join(km.notes))


class ProjectionBounds(unittest.TestCase):
    def test_only_whole_numbers_size_and_address_rows(self) -> None:
        index = RowIndex(10)
        index.extend(["a", "b", "c"])
        before = index.snapshot()
        calls = {"width": lambda v: RowIndex(v), "set_width": index.set_width, "keep_last": index.keep_last,
                 "first_row": index.first_row, "locate": index.locate,
                 "offset": lambda v: index.project(v, 1, 5), "rows": lambda v: index.project(0, v, 5),
                 "project width": lambda v: index.project(0, 1, v)}
        for name, call in calls.items():
            for bad in (NAN, INF, -INF, 0.5, True):
                with self.subTest(name=name, bad=bad), self.assertRaisesRegex(ValueError, "must be an integer"):
                    call(bad)
        self.assertEqual((index.width, index.snapshot()), (10, before))
        self.assertEqual(index.project(-(10**400), 10**400, 10**400)[1], ["a", "b", "c"])

    def test_a_refused_batch_leaves_no_trace(self) -> None:
        index = RowIndex(4)
        index.append("first")
        before = index.snapshot()
        with self.assertRaises(TypeError):
            index.extend(["x"] * 100 + [None])
        self.assertEqual((index.snapshot(), len(index._texts)), (before, 1))
        index.append("last")
        self.assertEqual(index.project(0, 9, 4)[1], ["firs", "t", "last"])


class FakeTty:
    burst = eof = False

    def __init__(self, keys=()) -> None:
        self.keys = list(keys)

    def size(self) -> os.terminal_size:
        return os.terminal_size((60, 12))

    def cbreak(self):
        return contextlib.nullcontext()

    def read_key(self, _timeout: float):
        return self.keys.pop(0) if self.keys else None


class TerminalBounds(unittest.TestCase):
    def test_an_interrupt_while_closing_still_restores_the_screen(self) -> None:
        for hz in (0, 120):
            for owner, name in ((term.Loop, "shutdown"), (term.TuiApp, "close")):
                with self.subTest(hz=hz, name=name):
                    real, out, apps, raised = getattr(owner, name), io.StringIO(), [], []

                    def interrupted(this, *args):
                        result = real(this, *args)
                        if not raised:
                            raised.append(name)
                            raise KeyboardInterrupt
                        return result

                    tty = FakeTty()
                    tty.eof = True  # the terminal ended: closing is left to the driver
                    with mock.patch.object(owner, name, interrupted), self.assertRaises(KeyboardInterrupt):
                        term.interactive(FakeDriver().api, out, {}, tty, on_app=apps.append, frame_hz=hz)
                    self.assertTrue(out.getvalue().endswith(RESTORE), out.getvalue()[-60:])
                    self.assertTrue(apps[0].closed)

    def test_a_size_no_display_has_is_cut(self) -> None:
        tty = object.__new__(term.Tty)
        huge = {"COLUMNS": "9" * 400, "LINES": "9" * 400}
        for live in (os.terminal_size((0, 0)), os.terminal_size((65535, 65535))):
            with self.subTest(live=live), mock.patch.dict(os.environ, huge), \
                    mock.patch.object(term.os, "get_terminal_size", return_value=live):
                size = tty.size()
                self.assertLessEqual(max(size), 4096)
                self.assertGreater(min(size), 0)
        with mock.patch.object(term.os, "get_terminal_size", return_value=os.terminal_size((200, 50))):
            self.assertEqual(tuple(tty.size()), (200, 50))

    def test_line_mode_closes_the_app_however_it_ends(self) -> None:
        def not_text():
            yield "help\n"
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

        for name, stdin, error in (("interrupt", ["status x\n"], KeyboardInterrupt), ("input", not_text(), None)):
            with self.subTest(name=name):
                app, out = term.TuiApp(FakeDriver().api, clock=Clock(), environ={}), io.StringIO()
                if error is None:
                    with self.assertRaises(UnicodeDecodeError):
                        term.plain(None, stdin, out, {}, app=app)
                else:
                    with mock.patch.object(app, "command", side_effect=error):
                        try:
                            code = term.plain(None, stdin, out, {}, app=app)
                        except KeyboardInterrupt:  # unittest would end the whole run on it
                            self.fail("Ctrl-C during a command left line mode without closing the app")
                    self.assertEqual(code, 0)
                    self.assertIn("closed: no request sent", out.getvalue())
                self.assertTrue(app.closed)


if __name__ == "__main__":
    unittest.main()
