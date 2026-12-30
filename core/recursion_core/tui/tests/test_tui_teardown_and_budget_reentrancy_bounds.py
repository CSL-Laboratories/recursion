"""Closing the terminal on a host that gives no more threads, and a frame scheduler called back from its own work.

Every test fails without its fix. No test waits on a clock to pass; the joins with a limit end early unless the
code under test is stuck. A test that could be stuck on its main thread runs in a process of its own (``guarded``)."""

from __future__ import annotations

import contextlib
import errno
import functools
import io
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
import weakref
from pathlib import Path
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
CHILD = "RECURSION_TUI_TEARDOWN_CHILD"  # set in the process that runs the body of a guarded test


def nothing(_offset: int, _count: int) -> None:
    pass


def interrupt() -> None:
    signal.raise_signal(signal.SIGINT)


def guarded(test):
    """Run the test in a process of its own, killed after 20 s: a closing that waits for ever swallows whatever is
    raised in its thread, so nothing in the process could end it."""

    @functools.wraps(test)
    def run(self) -> None:
        if os.environ.get(CHILD):
            return test(self)
        env = {**os.environ, CHILD: "1", "PYTHONPATH": str(Path(term.__file__).resolve().parents[2])}
        command = [sys.executable, "-B", str(Path(__file__).resolve()), f"{type(self).__name__}.{test.__name__}"]
        try:
            done = subprocess.run(command, env=env, capture_output=True, timeout=20, check=False)
        except subprocess.TimeoutExpired:
            self.fail("stuck: killed after 20 s")
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace")[-4000:])

    return run


class ThreadLimit:
    """The host refuses new threads with ``error`` while ``armed``: a real audit hook, so whatever starts them. The
    TUI's own loop still gets its three; or, with ``room``, whoever asks first gets one, until that many more live.
    An audit hook stays for the life of the process: this one is made once."""

    def __init__(self) -> None:
        self.armed, self.error, self.asked, self.most = False, None, 0, None
        sys.addaudithook(self.hook)

    def hook(self, event: str, args: tuple) -> None:
        if not self.armed or event not in ("_thread.start_new_thread", "_thread.start_joinable_thread"):
            return
        if self.most is not None and threading.active_count() <= self.most:  # the one that starts is in the count
            return
        thread = getattr(args[0], "__self__", None)
        if self.most is None and isinstance(getattr(getattr(thread, "_target", None), "__self__", None), term.Loop):
            return
        self.asked += 1
        if self.error is not None and self.asked <= 100:  # code that asks for ever fails its test, not the run
            raise self.error("no thread for you")

    @contextlib.contextmanager
    def __call__(self, error: type[Exception] | None, room: int | None = None):
        self.error, self.asked, self.most = error, 0, None if room is None else threading.active_count() + room
        self.armed = True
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

    def drive(self, hz: int, tty: Screen, out, *, inline=False, stalled=False, held=False) -> None:
        """``stalled``: the loop's first tick lasts until ``app.close()``. ``held``: so do its other workers' first
        requests."""

        test, first = self, threading.Event()

        def until_closed() -> None:
            while not self.apps[-1].closed:
                time.sleep(0.001)

        class Watched(term.Loop):
            def start(self) -> None:
                if stalled:
                    self.join_timeout_s = 0.002 if held else 0.02
                super().start()
                test.threads.append(list(self._threads))

            def _lane(self, q) -> None:
                if held:
                    until_closed()
                super()._lane(q)

            def tick(self, **kwargs) -> None:
                if stalled:
                    first.set()
                    until_closed()
                super().tick(**kwargs)
                first.set()

        tty.painted = lambda: self.assertTrue(first.wait(STUCK_S))
        with mock.patch.object(term, "Loop", Watched):
            term.interactive(FakeDriver().api, out, {}, tty, on_app=self.apps.append, frame_hz=hz,
                             alt_screen=not inline)

    @contextlib.contextmanager
    def real_terminal(self, got: list[bytes]):
        """A pseudoterminal: what it shows goes to ``got``, and in the end its mode must be the one it had."""

        master, slave = pty.openpty()

        def drain() -> None:
            with contextlib.suppress(OSError):  # EIO: the other end is closed
                while data := os.read(master, 65536):
                    got.append(data)

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            before = termios.tcgetattr(slave)
            with open(slave, "w", encoding="utf-8", newline="", closefd=False) as out:
                yield RealTty(out), out
                after = termios.tcgetattr(slave)
                after[3] &= ~getattr(termios, "PENDIN", 0)  # macOS sets it on every such restore
                before[3] &= ~getattr(termios, "PENDIN", 0)
                self.assertEqual(after, before)
        finally:
            os.close(slave)
            reader.join(STUCK_S)
            os.close(master)

    @contextlib.contextmanager
    def interrupted_at(self, wanted, each: int = 1, files: tuple[str, ...] = (term.__file__,)):
        """``each`` real SIGINTs at the ``wanted`` lines of ``files`` that the main thread runs after ``begin()``."""

        events, tool, main, lines, at = sys.monitoring.events, 3, threading.get_ident(), [0], []

        def on_line(code, _line) -> None:
            if at and threading.get_ident() == main and code.co_filename in files:
                lines[0] += 1
                cut = None
                for _ in range(each if lines[0] in wanted else 0):
                    try:
                        interrupt()
                    except KeyboardInterrupt as exc:
                        cut = exc
                if cut is not None:
                    raise cut

        sys.monitoring.use_tool_id(tool, "ctrl-c")
        try:
            sys.monitoring.register_callback(tool, events.LINE, on_line)
            sys.monitoring.set_events(tool, events.LINE)
            yield lambda: at.append(True)
        finally:
            at.clear()
            sys.monitoring.set_events(tool, events.NO_EVENTS)
            sys.monitoring.free_tool_id(tool)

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
    @guarded
    def test_a_real_terminal_is_put_back(self) -> None:
        for hz in (0, 120):
            for error in (RuntimeError, PermissionError):
                with self.subTest(hz=hz, error=error.__name__):
                    got: list[bytes] = []
                    with self.real_terminal(got) as (tty, out):
                        tty.restored = interrupt
                        with self.interrupted_everywhere(), limit(error), self.assertRaises(KeyboardInterrupt):
                            self.drive(hz, tty, out)
                        self.check_closed()
                    self.assertTrue(b"".join(got).endswith(RESTORE.encode()), b"".join(got)[-60:])

    def stalled_tick(self, hz: int, error: type[Exception] | None, tty: Screen, out) -> None:
        real, ran_on = term.TuiApp.close, []

        def close(this) -> None:
            ran_on.append(threading.current_thread())
            real(this)

        with mock.patch.object(term.TuiApp, "close", close), limit(error):
            self.drive(hz, tty, out, stalled=True)
        for worker in self.threads[-1]:  # close() has let the tick go on, just now
            worker.join(STUCK_S)
        self.check_closed()
        self.assertEqual(len(ran_on), 1)
        self.assertIsNot(ran_on[0], self.threads[-1][2])  # it was held up

    @guarded
    def test_a_stalled_tick_does_not_hold_up_the_closing(self) -> None:
        # The loop's thread could close the TUI, but it waits for what only the closing gives it.
        for hz in (0, 120):
            for error in (PermissionError, RuntimeError, None):
                with self.subTest(hz=hz, error=error):
                    out = io.StringIO()
                    self.stalled_tick(hz, error, FakeTty(), out)
                    self.assertTrue(out.getvalue().endswith(RESTORE), out.getvalue()[-60:])

    @unittest.skipIf(pty is None, "needs POSIX terminals")
    @guarded
    def test_a_stalled_tick_does_not_leave_the_terminal_raw(self) -> None:
        for hz in (0, 120):
            for error in (PermissionError, RuntimeError):
                with self.subTest(hz=hz, error=error.__name__):
                    got: list[bytes] = []
                    with self.real_terminal(got) as (tty, out):
                        self.stalled_tick(hz, error, tty, out)
                    self.assertTrue(b"".join(got).endswith(RESTORE.encode()), b"".join(got)[-60:])

    @guarded
    def test_a_host_with_three_threads_runs_the_tui(self) -> None:
        for hz in (0, 120):
            for error in (RuntimeError, PermissionError):
                with self.subTest(hz=hz, error=error.__name__):
                    out = io.StringIO()
                    with limit(error, room=3):
                        self.drive(hz, FakeTty(), out)
                    self.assertEqual(limit.asked, 1)  # refused once: the thread that only helps to close
                    self.check_closed()
                    self.assertIn("\x1b[H" if hz == 0 else "\x1b[1;1H", out.getvalue())
                    self.assertTrue(out.getvalue().endswith(RESTORE), out.getvalue()[-60:])

    def every_other_held_up(self, hz: int) -> None:
        # Ctrl-C three times in a row, from every one of the first lines that the main thread runs once the mode is
        # back. One that comes in a lock's own code leaves the lock held.
        for first in range(80):  # 0: no Ctrl-C
            with self.subTest(first=first):
                out, tty = io.StringIO(), FakeTty()
                wanted = range(first, first + 3) if first else ()
                with self.interrupted_at(wanted, files=(threading.__file__, term.__file__)) as begin:
                    tty.restored = begin
                    with limit(PermissionError), contextlib.suppress(KeyboardInterrupt):
                        self.drive(hz, tty, out, stalled=True, held=True)
                for worker in self.threads[-1]:
                    worker.join(STUCK_S)
                self.check_closed()
                self.assertIn(RESTORE, out.getvalue())  # a step cut short is made again

    @guarded
    def test_the_main_thread_closes_when_every_other_is_held_up(self) -> None:
        self.every_other_held_up(0)

    @guarded
    def test_the_main_thread_closes_when_every_other_is_held_up_at_120_hz(self) -> None:
        self.every_other_held_up(120)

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
                self.assertIn(ran_on[-1], self.threads[-1])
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
        for error, hz, count in ((None, 0, 2), (None, 120, 10), (PermissionError, 0, 10), (PermissionError, 120, 2)):
            for first in range(1, 13):
                with self.subTest(error=error, hz=hz, count=count, first=first):
                    out = io.StringIO()
                    self.burst(hz, error, range(first, first + count), FakeTty(), out)
                    self.assertIn(RESTORE, out.getvalue())
                    self.assertNotIn("\x1b[K", out.getvalue().partition(RESTORE)[2])  # no paint after it

    def burst(self, hz: int, error: type[Exception] | None, wanted: range, tty: Screen, out, *, each: int = 1) -> None:
        with self.interrupted_at(wanted, each) as begin:
            def read_key(_timeout: float) -> None:
                tty.painted()
                begin()
                raise KeyboardInterrupt

            tty.read_key = read_key
            with limit(error), contextlib.suppress(KeyboardInterrupt):
                self.drive(hz, tty, out)
        self.check_closed()

    def many(self, tty_and_out) -> None:
        """More SIGINTs in a row than there are nested tries at closing. The host's handler gets every one."""

        for hz in (0, 120):
            for error in (None, PermissionError):
                for count in (32, 64):
                    with self.subTest(hz=hz, error=error, count=count):
                        came = []

                        def host(signum, frame) -> None:
                            came.append(signum)
                            signal.default_int_handler(signum, frame)

                        signal.signal(signal.SIGINT, host)
                        try:
                            with tty_and_out() as (tty, out):
                                with mock.patch.object(self, "check_closed"):  # the handler is not the usual one
                                    self.burst(hz, error, range(1, count + 1), tty, out, each=2)
                            self.assertIs(signal.getsignal(signal.SIGINT), host)
                        finally:
                            signal.signal(signal.SIGINT, signal.default_int_handler)
                        self.assertGreaterEqual(len(came), count)
                        self.check_closed()

    @guarded
    def test_more_ctrl_c_than_tries_skip_nothing(self) -> None:
        @contextlib.contextmanager
        def fake():
            out = io.StringIO()
            yield FakeTty(), out
            self.assertIn(RESTORE, out.getvalue())

        self.many(fake)

    @unittest.skipIf(pty is None, "needs POSIX terminals")
    @guarded
    def test_more_ctrl_c_than_tries_do_not_leave_the_terminal_raw(self) -> None:
        self.many(lambda: self.real_terminal([]))

    def test_the_thread_is_asked_for_once_and_after_the_loops_own(self) -> None:
        for hz in (0, 120):
            with self.subTest(hz=hz):
                asked, real = [], term.Loop.start

                def start(this) -> None:
                    real(this)
                    asked.append(limit.asked)

                class Out(io.StringIO):
                    def write(self, text: str) -> int:
                        if text == term.PASTE_OFF:  # closing asks for none
                            asked.append(limit.asked)
                        return super().write(text)

                with mock.patch.object(term.Loop, "start", start), limit(None):
                    self.drive(hz, FakeTty(), out := Out())
                self.assertEqual((asked, limit.asked), ([0, 1], 1))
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
        self.assertFalse(worker.is_alive(), "a call back in waits for the lock its own thread holds")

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

    def test_work_that_compares_as_it_likes_may_read_the_counters(self) -> None:
        sched, seen = FrameScheduler(clock=VirtualClock()), []

        class Curious:
            def __call__(self, _offset: int, _count: int) -> None:
                seen.append("ran")

            def __eq__(self, other: object) -> bool:
                seen.append(sched.stats())
                return True

            def __hash__(self) -> int:
                seen.append(sched.stats())
                return 1

        work = Curious()
        sched.note_token()  # the patch runs first: work that claims to be one too must still be served
        self.assertTrue(sched.offer("viewport", work, 1, work))
        self.not_stuck(sched.run_frame)
        self.assertEqual((seen, sched.pending(), sched.stats()["frame_ops"]), (["ran"], 0, [2]))

    def test_a_lane_or_an_epoch_with_its_own_methods_may_read_the_counters(self) -> None:
        sched, ran = FrameScheduler(clock=VirtualClock()), []

        class Lane(str):
            def __hash__(self) -> int:
                sched.stats()
                return super().__hash__()

            def __eq__(self, other: object) -> bool:
                sched.stats()
                return super().__eq__(other)

        class Epoch:
            @property
            def __class__(self):
                sched.stats()
                return int

        self.not_stuck(lambda: sched.offer(Lane("viewport"), "x", 300, lambda *_: ran.append(1)))
        self.not_stuck(lambda: sched.offer("viewport", "y", 1, nothing, epoch=Epoch()))
        self.not_stuck(sched.run_frame)  # two slices: the first is put back in its lane
        self.assertEqual((ran, sched.refused, sched.pending()), ([1, 1], 1, 0))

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
