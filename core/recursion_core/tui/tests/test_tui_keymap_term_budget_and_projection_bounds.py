"""Bounds of the TUI's key input, frame budget, row index and terminal teardown. Every test fails without its fix."""

from __future__ import annotations

import collections
import contextlib
import errno
import io
import itertools
import os
import random
import signal
import sys
import threading
import time
import tracemalloc
import unittest
from unittest import mock

from recursion_core.tui import damage, term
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

    def test_a_number_with_its_own_comparisons_does_not_pass_the_fence(self) -> None:
        class Epoch(int):
            __ne__ = __le__ = lambda self, other: False
            __eq__ = __ge__ = __gt__ = lambda self, other: True
            __hash__ = int.__hash__

        sched, ran = FrameScheduler(clock=VirtualClock()), []
        sched.stop()
        for active in (None, 2):
            with self.subTest(active=active):
                self.assertEqual(sched.active, active)
                self.assertFalse(sched.offer("viewport", "x", 1, lambda *_: ran.append(1), epoch=Epoch(1)))
                self.assertFalse(sched.note_token(epoch=Epoch(1)))
                self.assertEqual((sched.pending(), sched.run_frame(), ran), (0, 0, []))
                self.assertEqual((sched.retired(Epoch(1)), sched.retired(Epoch(3))), (True, False))
                sched.resume()
        self.assertTrue(sched.offer("viewport", "x", 1, nothing, epoch=Epoch(2)))
        self.assertIs(type(sched._lanes["viewport"][0].epoch), int)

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

    def test_stats_agree_at_every_moment_of_a_frame(self) -> None:
        now, seen = [0], []

        def clock() -> int:
            seen.append(sched.stats())
            return now[0]

        sched = FrameScheduler(clock=clock, cost_ns_per_op=1)
        for slot in (0, 6, 7, 2):
            now[0] = slot * SLOT_NS_120HZ
            sched.offer("viewport", "one", 1, lambda _at, _ops: seen.append(sched.stats()))
            sched.run_frame()
        seen.append(sched.stats())
        for s in seen:
            self.assertEqual((len(s["frame_ops"]), s["slots_elapsed"]), (s["attempts"], s["attempts"] + s["skipped"]))
        self.assertEqual((seen[-1]["attempts"], seen[-1]["slots_elapsed"], seen[-1]["skipped"]), (4, 9, 5))

    def test_stats_read_while_a_patch_runs_count_no_part_of_its_frame(self) -> None:
        sched, seen = FrameScheduler(clock=VirtualClock()), []
        fails = [False, True, False]

        def on_patch() -> None:
            seen.append(sched.stats())
            if fails[len(seen) - 1]:
                raise OSError("the paint failed")

        sched.on_patch = on_patch
        for bad in fails:
            sched.note_token()
            with self.assertRaises(OSError) if bad else contextlib.nullcontext():
                sched.run_frame()
        seen.append(sched.stats())
        self.assertEqual([(s["patches"], s["attempts"], len(s["frame_ops"])) for s in seen],
                         [(n, n, n) for n in range(4)])
        self.assertEqual(list(sched.frame_patches), [1, 1, 1])

    def test_jitter_back_over_a_boundary_keeps_the_deadline(self) -> None:
        readings = iter([10, 10, 9, 10, 11])
        sched = FrameScheduler(period_ns=10, cost_ns_per_op=1, clock=lambda: next(readings))
        self.assertEqual(sched.run_frame(), 0)
        sched.offer("viewport", "one", 1, nothing)
        self.assertEqual((sched.run_frame(), sched.pending(), sched.late), (1, 0, 0))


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

    def test_the_one_byte_terminator_ends_an_answer(self) -> None:
        for data in (b"\x1b]0;name\x9cq", b"\x1b]0;\xe2\x9c\x93\x9cq", b"\x1b]0;\xff\x9cq", b"\x1bP1$r0m\x9cq"):
            for step in (1, 99):
                with self.subTest(data=data, step=step):
                    out, decoder = self.decode(data, step)
                    self.assertEqual((out + decoder.timeout(), decoder.discarded), (["q"], 1))

    def test_a_character_that_holds_the_terminator_byte_stays_whole(self) -> None:
        for char in (b"\xe2\x9c\x93", b"\xc3\x9c", b"\xf0\x9f\x9c\x80"):  # check mark, U umlaut, alchemy
            for step in (1, 99):
                with self.subTest(char=char, step=step):
                    self.assertEqual(self.decode(b"\x1b]0;" + char + b"name\x07q", step)[0], ["q"])
                    self.assertEqual(self.decode(char, step)[0], [char.decode()])
                    self.assertEqual(self.decode(b"\x1b[200~" + char + b"\x9c\x1b[201~", step)[0],
                                     [Paste(char.decode() + "\ufffd")])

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

    def test_the_view_of_a_long_binding_is_small(self) -> None:
        km = load('version = 1\n[bindings.help]\n"' + " ".join("x" * 4096) + '" = "help.close"\n')
        km.view("help")
        traced = tracemalloc.is_tracing()
        if not traced:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            before = tracemalloc.get_traced_memory()[0]
            table = km.view("help")
            peak = tracemalloc.get_traced_memory()[1] - before
        finally:
            if not traced:
                tracemalloc.stop()
        self.assertEqual(table[("x",) * 4096], "help.close")
        self.assertLess(peak, 64 * 1024)

    def test_the_view_scales_with_the_bindings_in_any_order(self) -> None:
        def cost(count: int) -> float:
            km, best = Keymap(bindings={"help": dict.fromkeys(ranked[-count:][::-1], "help.close")}), 1e9
            for _ in range(7):
                start = time.perf_counter()
                table = km.view("help")
                best = min(best, time.perf_counter() - start)
            self.assertEqual(list(table), ranked[-count:][::-1])
            return best

        ranked = list(itertools.product("abcdefgh", repeat=5))  # sorted; read last to first
        self.assertEqual(len(ranked), 32768)
        ratios = []
        for _ in range(3):  # 8 times the bindings: about 8 times the time, or about 30 when it is quadratic
            ratios.append(cost(32768) / cost(4096))
            if ratios[-1] < 16:
                return
        self.fail(f"not linear: {ratios}")

    def test_the_view_drops_exactly_what_overlaps(self) -> None:
        rng = random.Random(238)
        for _ in range(1500):
            tables = {context: {tuple(rng.choices("abc", k=rng.randint(1, 4))): context for _ in range(6)}
                      for context in ("runs", "global")}
            want: dict = {}
            for seq, action in [*tables["runs"].items(), *tables["global"].items()]:
                if not any(s[:len(seq)] == seq or seq[:len(s)] == s for s in want):
                    want[seq] = action
            self.assertEqual(list(Keymap(bindings=tables).view("runs").items()), list(want.items()))

    def test_a_file_the_parser_cannot_hold_leaves_the_defaults(self) -> None:
        self.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
        sys.set_int_max_str_digits(4300)  # Python's default, whatever -X int_max_str_digits says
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
        for good in (1, 100):  # added one by one, and as one build
            with self.subTest(good=good):
                index = RowIndex(4)
                index.append("first")
                before = index.snapshot()
                with self.assertRaises(TypeError):
                    index.extend(["x"] * good + [None])
                self.assertEqual((index.snapshot(), len(index._texts)), (before, 1))
                index.extend(["last"])
                self.assertEqual(index.project(0, 9, 4)[1], ["firs", "t", "last"])

    def test_a_batch_holds_text_only(self) -> None:
        for bad in ([], b"", (), {}, bytearray(), ["a"], b"a"):
            for good in (1, 100):  # added one by one, and as one build
                with self.subTest(bad=bad, good=good):
                    index = RowIndex(4)
                    index.append("first")
                    before = index.snapshot()
                    with self.assertRaisesRegex(TypeError, "must be text"):
                        index.extend(["x"] * good + [bad])
                    with self.assertRaisesRegex(TypeError, "must be text"):
                        index.append(bad)
                    self.assertEqual((index.snapshot(), len(index._texts)), (before, 1))

    def test_a_number_with_its_own_arithmetic_is_read_as_a_plain_one(self) -> None:
        class Width(int):
            def __rfloordiv__(self, other: object) -> int:
                return 0

            def __index__(self) -> int:
                return 7

            __int__ = __index__

        index = RowIndex(Width(2))
        index.append("abcd")
        self.assertEqual(index.project(Width(0), Width(2), Width(2)), ([(0, 0), (0, 1)], ["ab", "cd"]))
        index.set_width(Width(3))
        self.assertEqual((index.total_rows(), index.width, type(index.width)), (2, 3, int))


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

    def test_nothing_is_painted_after_the_screen_is_restored(self) -> None:
        # Ctrl-C lands in the wait for a paint that is under way: in the scheduler's, and in the loop's own.
        for hz, painter, name, owner, wait in ((120, damage, "apply_ansi", FrameScheduler, "_wait_idle"),
                                               (0, term, "to_ansi", term.Loop, "shutdown")):
            with self.subTest(hz=hz):
                under_way, release, threads, cut = threading.Event(), threading.Event(), [], []
                real, out = getattr(owner, wait), io.StringIO()

                def held(*_args, **_kwargs) -> str:
                    threads.append(threading.current_thread())
                    under_way.set()
                    release.wait(10)
                    return "PAINT"

                def interrupted(this):
                    if cut:
                        return real(this)
                    cut.append(under_way.is_set() and not release.is_set())
                    threading.Timer(0.2, release.set).start()
                    raise KeyboardInterrupt

                class Ends(FakeTty):
                    def read_key(self, _timeout: float):
                        self.eof = under_way.wait(10)

                with mock.patch.object(painter, name, held), mock.patch.object(owner, wait, interrupted), \
                        self.assertRaises(KeyboardInterrupt):
                    term.interactive(FakeDriver().api, out, {}, Ends(), frame_hz=hz)
                threads[0].join(10)
                self.assertEqual((cut, threads[0].is_alive()), ([True], False))
                self.assertTrue(out.getvalue().endswith("PAINT" + RESTORE), out.getvalue()[-60:])

    def test_one_failed_write_does_not_skip_the_rest_of_the_restore(self) -> None:
        class Busy(io.StringIO):
            def write(self, text: str) -> int:
                if text == term.PASTE_OFF:
                    raise BlockingIOError(errno.EAGAIN, "try again")
                return super().write(text)

        for hz in (0, 120):
            with self.subTest(hz=hz):
                out, tty, apps = Busy(), FakeTty(), []
                tty.eof = True
                with self.assertRaises(BlockingIOError):
                    term.interactive(FakeDriver().api, out, {}, tty, on_app=apps.append, frame_hz=hz)
                self.assertTrue(out.getvalue().endswith("\x1b[?25h\x1b[?1049l"), out.getvalue()[-60:])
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


class RepeatedInterrupts(unittest.TestCase):
    """Ctrl-C again and again while the terminal closes: a real SIGINT, raised at the exact step."""

    def setUp(self) -> None:
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        self.out, self.apps, self.loops = io.StringIO(), [], []

    def drive(self, hz: int, tty: FakeTty | None = None, halt: type = threading.Event, out=None) -> None:
        test = self

        class Watched(term.Loop):
            def __init__(self, *args, **kwargs) -> None:
                super().__init__(*args, **kwargs)
                self._halt = halt()
                test.loops.append(self)

        if tty is None:
            tty = FakeTty()
            tty.eof = True
        with mock.patch.object(term, "Loop", Watched):
            term.interactive(FakeDriver().api, out or self.out, {}, tty, on_app=self.apps.append, frame_hz=hz)

    def check_closed(self) -> None:
        self.assertTrue(self.out.getvalue().endswith(RESTORE), self.out.getvalue()[-60:])
        self.assertTrue(self.apps[-1].closed)
        self.assertEqual(len(self.loops[-1]._threads), 3)
        self.assertEqual([t for t in self.loops[-1]._threads if t.is_alive()], [])
        self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)

    def test_interrupts_in_the_wait_for_a_paint_and_in_its_retry(self) -> None:
        for hz, painter, name in ((0, term, "to_ansi"), (120, damage, "apply_ansi")):
            with self.subTest(hz=hz):
                (under_way, release, closing), hits = (threading.Event() for _ in range(3)), []
                real_stop, real_shutdown = FrameScheduler.stop, term.Loop.shutdown

                def interrupt() -> None:
                    if closing.is_set() and threading.current_thread() not in self.loops[-1]._threads:
                        hits.append(1)
                        signal.raise_signal(signal.SIGINT)

                class Halt(threading.Event):
                    def is_set(self) -> bool:  # what the retry asks first
                        interrupt()
                        return super().is_set()

                def held(*_args, **_kwargs) -> str:
                    under_way.set()
                    release.wait(10)
                    return "PAINT"

                def begin(real, this):
                    if not closing.is_set():
                        closing.set()
                        threading.Timer(0.2, release.set).start()
                    interrupt()
                    return real(this)

                class Ends(FakeTty):
                    def read_key(self, _timeout: float):
                        self.eof = under_way.wait(10)

                with mock.patch.object(painter, name, held), \
                        mock.patch.object(FrameScheduler, "stop", lambda this: begin(real_stop, this)), \
                        mock.patch.object(term.Loop, "shutdown", lambda this: begin(real_shutdown, this)), \
                        self.assertRaises(KeyboardInterrupt):
                    self.drive(hz, Ends(), Halt)
                self.assertGreater(len(hits), 0)
                self.assertTrue(self.out.getvalue().endswith("PAINT" + RESTORE), self.out.getvalue()[-60:])
                self.check_closed()

    def test_an_interrupt_between_any_two_steps_skips_none(self) -> None:
        real = term._run_all
        for hz, steps in ((0, 5), (120, 6)):
            for at in range(steps):
                with self.subTest(hz=hz, at=at):
                    calls = []

                    def between(*args):
                        calls.append(1)
                        if len(calls) > at:  # before this step, and before each one after it
                            signal.raise_signal(signal.SIGINT)
                        return real(*args)

                    with mock.patch.object(term, "_run_all", between), self.assertRaises(KeyboardInterrupt):
                        self.drive(hz)
                    self.assertEqual(len(calls), steps)
                    self.check_closed()

    def test_an_interrupt_before_the_workers_are_told_to_end_leaves_none(self) -> None:
        def raised() -> None:
            raise KeyboardInterrupt

        for name, cut in (("signal", lambda: signal.raise_signal(signal.SIGINT)), ("raised", raised)):
            for hz in (0, 120):
                for times in (1, 3):
                    with self.subTest(name=name, hz=hz, times=times):
                        left = [times]

                        class Halt(threading.Event):
                            def set(self) -> None:
                                super().set()
                                if left[0]:
                                    left[0] -= 1
                                    cut()

                        with self.assertRaises(KeyboardInterrupt):
                            self.drive(hz, halt=Halt)
                        self.check_closed()

    def test_an_interrupt_while_the_mode_is_put_back(self) -> None:
        restored = []

        class Mode(FakeTty):
            eof = True

            @contextlib.contextmanager
            def cbreak(self):
                yield
                signal.raise_signal(signal.SIGINT)
                restored.append(True)

        with self.assertRaises(KeyboardInterrupt):
            self.drive(0, Mode())
        self.assertEqual(restored, [True])
        self.check_closed()

    def test_the_first_failure_outlives_a_held_interrupt(self) -> None:
        class Busy(io.StringIO):
            def write(self, text: str) -> int:
                if text == term.PASTE_OFF:
                    signal.raise_signal(signal.SIGINT)
                    raise BlockingIOError(errno.EAGAIN, "try again")
                return super().write(text)

        out = Busy()
        with self.assertRaises(BlockingIOError):
            self.drive(0, out=out)
        self.assertTrue(out.getvalue().endswith("\x1b[?25h\x1b[?1049l"), out.getvalue()[-60:])
        self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)

    def test_the_wait_for_the_teardown_outlasts_every_interrupt(self) -> None:
        main, real = threading.get_ident(), threading.Lock
        for cuts in (1, 2, 50):
            with self.subTest(cuts=cuts):
                left, ran, until = [0], [], threading.Event()

                class Cut:
                    def __init__(self) -> None:
                        self.lock = real()
                        self.locked, self.release = self.lock.locked, self.lock.release

                    def acquire(self, blocking: bool = True) -> bool:
                        if left[0] and threading.get_ident() == main:
                            left[0] -= 1
                            raise KeyboardInterrupt
                        return self.lock.acquire(blocking)

                with mock.patch.object(threading, "Lock", Cut):
                    finish = term._uninterrupted(lambda: ran.append(until.wait(10)))
                left[0] = cuts
                threading.Timer(0.1, until.set).start()
                with self.assertRaises(KeyboardInterrupt):
                    finish()
                self.assertEqual((left, ran), ([0], [True]))
                finish()  # nothing is left to run or to raise
                self.assertEqual(ran, [True])

    def test_a_storm_of_interrupts_neither_ends_nor_blocks_the_teardown(self) -> None:
        interrupt = lambda main=threading.get_ident(): (  # noqa: E731 - POSIX: breaks into the wait itself
            signal.pthread_kill(main, signal.SIGINT) if hasattr(signal, "pthread_kill")
            else signal.raise_signal(signal.SIGINT))
        for _ in range(20):
            ran = []

            def work() -> None:
                for _ in range(20):
                    interrupt()
                    time.sleep(0.0005)
                ran.append(True)

            with self.assertRaises(KeyboardInterrupt):
                term._uninterrupted(work)()
            self.assertEqual(ran, [True])

    def test_teardown_runs_even_when_no_thread_can_start(self) -> None:
        ran = []
        with mock.patch.object(term._thread, "start_new_thread", side_effect=RuntimeError("no thread")):
            term._uninterrupted(lambda: ran.append(True))()
        self.assertEqual(ran, [True])

    def test_off_the_main_thread_no_handler_is_touched(self) -> None:
        ended = []

        class Halt(threading.Event):
            def set(self) -> None:
                super().set()
                if not ended:
                    ended.append("cut")
                    raise KeyboardInterrupt

        def run() -> None:
            try:
                self.drive(0, halt=Halt)
            except KeyboardInterrupt:
                ended.append("raised")

        (worker := threading.Thread(target=run, daemon=True)).start()
        worker.join(30)
        self.assertEqual(ended, ["cut", "raised"])
        self.check_closed()


if __name__ == "__main__":
    unittest.main()
