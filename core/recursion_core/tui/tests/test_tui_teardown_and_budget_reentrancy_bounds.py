"""Closing the terminal on a host that gives no more threads, and a frame scheduler called back from its own work.

Every test fails without its fix. No test waits on a clock to pass; the joins with a limit end early unless the
code under test is stuck."""

from __future__ import annotations

import contextlib
import errno
import io
import os
import signal
import sys
import threading
import unittest
import weakref
from unittest import mock

from recursion_core.tui import term
from recursion_core.tui.frame_budget import SLOT_NS_120HZ, FrameScheduler, VirtualClock
from recursion_core.tui.tests.fakes import FakeDriver

try:  # POSIX only; the Windows refusal is tested in test_windows_refusal
    import pty
    import termios
except ImportError:  # pragma: no cover - Windows
    pty = termios = None

RESTORE = "\x1b[?2004l\x1b[?25h\x1b[?1049l"  # paste mode off, cursor shown, alternate screen left
STUCK_S = 20


def nothing(_offset: int, _count: int) -> None:
    pass


def interrupt() -> None:
    signal.raise_signal(signal.SIGINT)


class ThreadLimit:
    """The host refuses new threads with ``error`` while ``armed``: a real audit hook, so whatever starts them. The
    TUI's own loop still gets its three. An audit hook stays for the life of the process: this one is made once."""

    def __init__(self) -> None:
        self.armed, self.error, self.asked = False, None, 0
        sys.addaudithook(self.hook)

    def hook(self, event: str, args: tuple) -> None:
        if not self.armed or event not in ("_thread.start_new_thread", "_thread.start_joinable_thread"):
            return
        thread = getattr(args[0], "__self__", None)
        if isinstance(getattr(getattr(thread, "_target", None), "__self__", None), term.Loop):
            return
        self.asked += 1
        if self.error is not None and self.asked <= 100:  # code that asks for ever fails its test, not the run
            raise self.error("no thread for you")

    @contextlib.contextmanager
    def __call__(self, error: type[Exception] | None):
        self.armed, self.error, self.asked = True, error, 0
        try:
            yield self
        finally:
            self.armed = False


limit = ThreadLimit()


class Screen:
    """Mixed into a terminal: it paints a frame or more, then Ctrl-C, and ``restored`` as soon as its mode is back."""

    burst = eof = False
    painted = restored = staticmethod(lambda: None)

    def size(self) -> os.terminal_size:
        return os.terminal_size((60, 12))

    def cbreak(self):
        return self.watched(super().cbreak() if isinstance(self, term.Tty) else contextlib.nullcontext())

    @contextlib.contextmanager
    def watched(self, mode):
        with mode:
            yield
        self.restored()

    def read_key(self, _timeout: float):
        self.painted()
        interrupt()


class FakeTty(Screen):
    pass


class RealTty(Screen, term.Tty):
    pass


class TeardownCase(unittest.TestCase):
    def setUp(self) -> None:
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        self.apps, self.threads = [], []

    def drive(self, hz: int, tty: Screen, out, *, inline: bool = False) -> None:
        test, first = self, threading.Event()

        class Watched(term.Loop):
            def start(self) -> None:
                super().start()
                test.threads.append(list(self._threads))

            def tick(self, **kwargs) -> None:
                super().tick(**kwargs)
                first.set()

        tty.painted = lambda: self.assertTrue(first.wait(STUCK_S))
        with mock.patch.object(term, "Loop", Watched):
            term.interactive(FakeDriver().api, out, {}, tty, on_app=self.apps.append, frame_hz=hz,
                             alt_screen=not inline)

    def check_closed(self) -> None:
        self.assertTrue(self.apps[-1].closed)
        self.assertEqual([t.is_alive() for t in self.threads[-1]], [False] * 3)
        self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)


class NoThreadLeft(TeardownCase):
    """The host gives the closing TUI no thread, and Ctrl-C comes again and again."""

    @contextlib.contextmanager
    def interrupted_everywhere(self):
        """A real SIGINT before and after each closing step, three times each."""

        def around(owner, name):
            real, before, after = getattr(owner, name), [3], [3]

            def once(left) -> None:
                if left[0]:
                    left[0] -= 1
                    interrupt()

            def call(this, *args, **kwargs):
                once(before)
                result = real(this, *args, **kwargs)
                once(after)
                return result

            return mock.patch.object(owner, name, call)

        with around(FrameScheduler, "stop"), around(term.Loop, "shutdown"), around(term.TuiApp, "close"):
            yield

    def test_ctrl_c_once_the_mode_is_back_skips_no_step(self) -> None:
        for error in (RuntimeError, PermissionError):
            for hz in (0, 120):
                for inline in (False, True):
                    with self.subTest(error=error.__name__, hz=hz, inline=inline):
                        out, tty = io.StringIO(), FakeTty()
                        tty.restored = interrupt
                        with limit(error), self.assertRaises(KeyboardInterrupt):
                            self.drive(hz, tty, out, inline=inline)
                        self.assertEqual(limit.asked, 1)
                        self.check_closed()
                        ending = out.getvalue()
                        self.assertIn(term.PASTE_OFF, ending)
                        if not inline:
                            self.assertTrue(ending.endswith(RESTORE), ending[-60:])

    def test_ctrl_c_around_every_step_skips_none(self) -> None:
        for hz in (0, 120):
            with self.subTest(hz=hz):
                out, tty = io.StringIO(), FakeTty()
                tty.restored = interrupt
                with self.interrupted_everywhere(), limit(RuntimeError), self.assertRaises(KeyboardInterrupt):
                    self.drive(hz, tty, out)
                self.check_closed()
                self.assertTrue(out.getvalue().endswith(RESTORE), out.getvalue()[-60:])

    @unittest.skipIf(pty is None, "needs POSIX terminals")
    def test_a_real_terminal_is_put_back(self) -> None:
        for hz in (0, 120):
            for error in (RuntimeError, PermissionError):
                with self.subTest(hz=hz, error=error.__name__):
                    master, slave = pty.openpty()
                    got: list[bytes] = []

                    def drain() -> None:
                        with contextlib.suppress(OSError):  # EIO: the other end is closed
                            while data := os.read(master, 65536):
                                got.append(data)

                    reader = threading.Thread(target=drain, daemon=True)
                    reader.start()
                    try:
                        before = termios.tcgetattr(slave)
                        with open(slave, "w", encoding="utf-8", newline="", closefd=False) as out:
                            tty = RealTty(out)
                            tty.restored = interrupt
                            with self.interrupted_everywhere(), limit(error), self.assertRaises(KeyboardInterrupt):
                                self.drive(hz, tty, out)
                            self.check_closed()
                            after = termios.tcgetattr(slave)
                            after[3] &= ~getattr(termios, "PENDIN", 0)  # macOS sets it on every such restore
                            before[3] &= ~getattr(termios, "PENDIN", 0)
                            self.assertEqual(after, before)
                    finally:
                        os.close(slave)
                        reader.join(STUCK_S)
                        os.close(master)
                    self.assertTrue(b"".join(got).endswith(RESTORE.encode()), b"".join(got)[-60:])

    def test_the_main_thread_closes_only_when_there_is_no_other(self) -> None:
        # The main thread is where an interrupt can leave a lock held. Here ``shutdown`` would wait on its own.
        real, ran_on, main = term.TuiApp.close, [], threading.current_thread()

        def close(this) -> None:
            ran_on.append(threading.current_thread())
            real(this)

        for hz in (0, 120):
            with self.subTest(hz=hz), mock.patch.object(term.TuiApp, "close", close), limit(PermissionError):
                self.drive(hz, FakeTty(), io.StringIO())
                self.check_closed()
                self.assertIs(ran_on[-1], self.threads[-1][2])
                out = io.StringIO()
                with mock.patch.object(term.Loop, "start", side_effect=PermissionError("none at all")), \
                        self.assertRaisesRegex(PermissionError, "none at all"):
                    term.interactive(FakeDriver().api, out, {}, FakeTty(), frame_hz=hz)
                self.assertIs(ran_on[-1], main)
                self.assertTrue(out.getvalue().endswith(RESTORE), out.getvalue()[-60:])

    def test_a_refusal_of_any_kind_is_taken_once(self) -> None:
        for error in (RuntimeError, PermissionError, MemoryError, OSError):
            with self.subTest(error=error.__name__):
                ran = []
                with limit(error):
                    term._uninterrupted(lambda: ran.append(True))()
                self.assertEqual((ran, limit.asked), ([True], 1))

    def test_a_step_that_interrupts_itself_for_ever_does_not_hold_up_the_rest(self) -> None:
        def always() -> None:
            tried.append(True)
            raise KeyboardInterrupt

        for error in (None, RuntimeError):
            with self.subTest(error=error):
                tried, ran = [], []
                with mock.patch.object(term, "MAX_TRY_S", 0), limit(error), self.assertRaises(KeyboardInterrupt):
                    term._uninterrupted(always, lambda: ran.append(True))()
                self.assertEqual((len(tried), ran), (term.MAX_TRIES, [True]))


class Teardown(TeardownCase):
    def test_a_burst_of_ctrl_c_as_closing_begins_skips_nothing(self) -> None:
        # A real SIGINT at each of ``count`` lines in a row, from every one of the first lines of the closing.
        events, tool, main, lines, at = sys.monitoring.events, 3, threading.get_ident(), [0], []

        def on_line(code, _line) -> None:
            if at and threading.get_ident() == main and code.co_filename == term.__file__:
                lines[0] += 1
                if lines[0] in at[0]:
                    interrupt()

        sys.monitoring.use_tool_id(tool, "ctrl-c")
        self.addCleanup(sys.monitoring.free_tool_id, tool)
        self.addCleanup(sys.monitoring.set_events, tool, events.NO_EVENTS)
        sys.monitoring.register_callback(tool, events.LINE, on_line)
        sys.monitoring.set_events(tool, events.LINE)
        for error, hz, count in ((None, 0, 2), (None, 120, 10), (PermissionError, 0, 10), (PermissionError, 120, 2)):
            for first in range(1, 13):
                with self.subTest(error=error, hz=hz, count=count, first=first):
                    out, tty = io.StringIO(), FakeTty()

                    def read_key(_timeout: float) -> None:
                        tty.painted()
                        lines[0] = 0
                        at.append(range(first, first + count))
                        raise KeyboardInterrupt

                    tty.read_key = read_key
                    try:
                        with limit(error), contextlib.suppress(KeyboardInterrupt):
                            self.drive(hz, tty, out)
                    finally:
                        at.clear()
                    self.check_closed()
                    self.assertIn(RESTORE, out.getvalue())
                    self.assertNotIn("\x1b[K", out.getvalue().partition(RESTORE)[2])  # no paint after it

    def test_no_thread_is_asked_for_once_the_terminal_is_touched(self) -> None:
        for hz in (0, 120):
            with self.subTest(hz=hz):
                asked = []

                class Out(io.StringIO):
                    def write(self, text: str) -> int:
                        asked.append(limit.asked)
                        return super().write(text)

                with limit(None):
                    self.drive(hz, FakeTty(), out := Out())
                self.assertEqual((asked[0], asked[-1], limit.asked), (1, 1, 1))
                self.check_closed()
                self.assertTrue(out.getvalue().endswith(RESTORE), out.getvalue()[-60:])

    def test_a_step_cut_short_is_made_again(self) -> None:
        # An interrupt that is raised in the step itself, whatever thread it is on, before the step did anything.
        for error, kind in ((None, KeyboardInterrupt), (RuntimeError, KeyboardInterrupt), (RuntimeError, SystemExit)):
            for hz, owner, name in ((120, FrameScheduler, "stop"), (0, term.Loop, "shutdown"), (0, term.TuiApp, "close"),
                                    (120, term.TuiApp, "close")):
                with self.subTest(error=error, kind=kind, hz=hz, name=name):
                    real, left, out = getattr(owner, name), [3], io.StringIO()

                    def cut(this):
                        if left[0]:
                            left[0] -= 1
                            raise kind
                        return real(this)

                    with mock.patch.object(owner, name, cut), limit(error), self.assertRaises(kind):
                        self.drive(hz, FakeTty(), out)
                    self.assertEqual(left, [0])
                    self.check_closed()
                    self.assertTrue(out.getvalue().endswith(RESTORE), out.getvalue()[-60:])

    def test_closing_leaves_no_thread_record(self) -> None:
        # A thread that ``threading`` did not start is a dummy record, which 3.12 keeps for good.
        real, ran_on, before = term.TuiApp.close, [], threading.enumerate()

        def close(this):
            ran_on.append(threading.current_thread())
            return real(this)

        for hz in (0, 120):
            with self.subTest(hz=hz), mock.patch.object(term.TuiApp, "close", close):
                self.drive(hz, FakeTty(), io.StringIO())
                self.check_closed()
                self.assertNotIsInstance(ran_on[-1], threading._DummyThread)
                self.assertFalse(ran_on[-1].is_alive())
                self.assertEqual([t for t in threading.enumerate() if t not in before], [])

    def test_ctrl_c_while_the_thread_is_reserved_runs_the_steps_once(self) -> None:
        real = threading.Thread.start
        for started in (False, True):  # before the thread is there, and when it is but the caller does not know
            with self.subTest(started=started):
                threads, ran = [], []

                def start(this) -> None:
                    threads.append(this)
                    if started:
                        real(this)
                    interrupt()

                closing = term._uninterrupted(lambda: ran.append(threading.get_ident()), lambda: ran.append("last"))
                with mock.patch.object(threading.Thread, "start", start), self.assertRaises(KeyboardInterrupt):
                    closing.reserve()
                closing()
                self.assertIn(ran, ([threading.get_ident(), "last"], [threads[0].ident, "last"]))
                if started:
                    threads[0].join(STUCK_S)
                self.assertFalse(threads[0].is_alive())

    def test_ctrl_c_while_the_workers_start_leaves_none(self) -> None:
        # The worker is there, but its start is cut short before the loop has listed it.
        real = threading.Thread.start
        for hz in (0, 120):
            for nth in (1, 2, 3):
                with self.subTest(hz=hz, nth=nth):
                    started, out = [], io.StringIO()

                    def start(this) -> None:
                        real(this)
                        if isinstance(getattr(this._target, "__self__", None), term.Loop):
                            started.append(this)
                            if len(started) == nth:
                                interrupt()

                    with mock.patch.object(threading.Thread, "start", start):
                        self.drive(hz, FakeTty(), out)
                    for worker in started:
                        worker.join(STUCK_S)
                    self.assertEqual([t.is_alive() for t in started], [False] * nth)
                    self.assertTrue(self.apps[-1].closed)
                    self.assertTrue(out.getvalue().endswith(RESTORE), out.getvalue()[-60:])

    @unittest.skipIf(pty is None, "needs POSIX terminals")
    def test_a_mode_restore_cut_short_is_made_again(self) -> None:
        real = termios.tcsetattr
        for cut in (KeyboardInterrupt(), termios.error(errno.EINTR, "Interrupted system call")):
            with self.subTest(cut=type(cut).__name__):
                left = [cut]

                def tcsetattr(fd, when, mode):
                    if when == termios.TCSADRAIN and left:
                        raise left.pop()
                    return real(fd, when, mode)

                master, slave = pty.openpty()
                try:
                    before = termios.tcgetattr(slave)
                    with open(slave, "w", encoding="utf-8", closefd=False) as stream:
                        tty = RealTty(stream)
                    with mock.patch.object(termios, "tcsetattr", tcsetattr), \
                            contextlib.suppress(KeyboardInterrupt):
                        self.drive(0, tty, io.StringIO())
                    after = termios.tcgetattr(slave)
                    self.assertEqual((left, after[0], after[2], after[3] & termios.ICANON),
                                     ([], before[0], before[2], before[3] & termios.ICANON))
                    self.check_closed()
                finally:
                    os.close(master)
                    os.close(slave)


class Key:
    pass


class SchedulerCalledBack(unittest.TestCase):
    def not_stuck(self, call) -> None:
        worker = threading.Thread(target=call, daemon=True)
        worker.start()
        worker.join(STUCK_S)
        self.assertFalse(worker.is_alive(), "a finalizer waits for the lock its own thread holds")

    def watched(self, sched: FrameScheduler, seen: list) -> Key:
        key = Key()
        weakref.finalize(key, lambda: seen.append(sched.stats())).atexit = False
        return key

    def test_a_finalizer_of_dropped_work_may_read_the_counters(self) -> None:
        sched, seen = FrameScheduler(clock=VirtualClock()), []
        for lane in ("viewport", "housekeeping"):
            sched.offer(lane, self.watched(sched, seen), 1, nothing)
        self.not_stuck(sched.stop)
        self.assertEqual([s["dropped"] for s in seen], [2, 2])
        self.assertEqual((sched.active, sched.pending(), sched.retired(1)), (None, 0, True))

    def test_a_finalizer_of_finished_work_may_read_the_counters(self) -> None:
        sched, seen = FrameScheduler(clock=VirtualClock(), history=0), []
        for _ in range(3):
            sched.offer("viewport", self.watched(sched, seen), 1, nothing)
        self.not_stuck(sched.run_frame)
        self.assertEqual((len(seen), sched.stats()["frame_ops"], sched.attempts), (3, [], 1))

    def test_a_finalizer_of_work_stopped_at_its_start_may_read_the_counters(self) -> None:
        readings, seen = [], []

        def clock() -> int:
            readings.append(1)
            if len(readings) == 2:  # between the choice of the work and its start
                sched.stop()
            return 0

        sched = FrameScheduler(clock=clock, cost_ns_per_op=1)
        sched.offer("viewport", self.watched(sched, seen), 1, nothing)
        self.not_stuck(sched.run_frame)
        self.assertEqual([s["dropped"] for s in seen], [1])

    def test_a_frame_run_from_its_own_patch_is_counted_once(self) -> None:
        sched = FrameScheduler(clock=VirtualClock(), budget_ops=1)
        sched.on_patch = sched.run_frame
        sched.note_token()
        self.assertEqual(sched.run_frame(), 1)
        stats = sched.stats()
        self.assertEqual((stats["patches"], stats["attempts"], stats["frame_ops"]), (1, 1, [1]))
        self.assertEqual((list(sched.frame_patches), stats["slots_elapsed"]), ([1], 1))

    def test_a_callback_cannot_spend_more_than_the_slot_has(self) -> None:
        clock = VirtualClock()
        for elsewhere in (False, True):  # from the callback itself, and from a thread it waits for
            with self.subTest(elsewhere=elsewhere):
                sched, ran, nested = FrameScheduler(clock=clock, budget_ops=1), [], []

                def again() -> None:
                    nested.append(sched.run_frame())

                def first(_offset: int, _count: int) -> None:
                    ran.append("first")
                    sched.offer("input_echo", "more", 1, lambda *_: ran.append("more"))
                    if elsewhere:
                        self.not_stuck(again)
                    else:
                        again()

                sched.offer("viewport", "first", 1, first)
                self.assertEqual((sched.run_frame(), ran, nested, sched.pending()), (1, ["first"], [0], 1))
                self.assertEqual((sched.run_frame(), ran), (0, ["first"]))  # the same slot: it is spent
                clock.advance(SLOT_NS_120HZ)
                self.assertEqual((sched.run_frame(), ran), (1, ["first", "more"]))
                self.assertEqual(list(sched.frame_ops), [1, 0, 1])

    def test_a_frame_that_failed_does_not_shut_out_the_next(self) -> None:
        sched, nested = FrameScheduler(clock=VirtualClock()), []

        def fails(_offset: int, _count: int) -> None:
            nested.append(sched.run_frame())
            raise OSError("the paint failed")

        sched.offer("viewport", "bad", 1, fails)
        with self.assertRaises(OSError):
            sched.run_frame()
        sched.offer("viewport", "good", 1, nothing)
        self.assertEqual((nested, sched.run_frame(), sched.attempts), ([0], 1, 2))


if __name__ == "__main__":
    unittest.main()
