"""SIGTERM/SIGINT must stop ``daemon.__main__.main`` without a ``threading`` lock in the signal handler.

Python runs a signal handler on the main thread between two bytecodes. When that thread is inside
``Event.wait()`` it can hold the Event's own non-reentrant lock, so a handler that calls ``Event.set()``
waits for itself for ever. The tests that could hang run ``main`` in a child process with a time limit.
The host checks, lock, registry, daemon and GUI are stand-ins; signals, sockets and threads are real.
"""
import _thread
import contextlib
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock
import warnings
import weakref

CORE = Path(__file__).resolve().parents[3]
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

from recursion_core.daemon import __main__ as entry  # noqa: E402

CHILD = "--signal-wakeup-child"
MARK = "SIGNAL-WAKEUP "
LONG_S = 120.0  # a sweep interval no test may sit out
PROMPT_S = 20.0  # far below LONG_S, far above a slow host's wakeup
CHILD_LIMIT_S = 30  # five hung children still end inside the 180 s the CI gate gives one file
SIGNALS = (signal.SIGTERM, signal.SIGINT)


class Host:
    """``main`` with its host-facing names replaced. ``order`` records the calls the contract orders."""

    def __init__(self, sweep=None, lock_error=None):
        self.order = []
        self.sweeps = 0
        self.sweep = sweep
        self.lock_error = lock_error
        self.daemon = mock.Mock()
        self.daemon.sweep.side_effect = self._sweep
        self.daemon.close.side_effect = lambda: self.order.append("daemon.close")
        self.gui = mock.Mock()
        self.gui.__enter__ = lambda _: self.order.append("gui.enter")
        self.gui.__exit__ = lambda *_: self.order.append("gui.exit")

    def _sweep(self):
        self.sweeps += 1
        self.order.append("sweep")
        if self.sweep is not None:
            self.sweep(self)

    @contextlib.contextmanager
    def _lock(self, _runtime):
        if self.lock_error is not None:
            raise self.lock_error
        self.order.append("lock")
        try:
            yield
        finally:
            self.order.append("unlock")

    def run(self, **kwargs):
        platform = mock.Mock()
        platform.return_value.runtime_dir.return_value = "."
        kwargs = {"client": object(), "door": bool, "port": 0, "sweep_seconds": LONG_S, **kwargs}
        with mock.patch.multiple(
                entry, require_posix=mock.Mock(), require_free_threaded=mock.Mock(),
                refuse_engine_user=mock.Mock(), check_operator_linger=mock.Mock(), getpass=mock.Mock(),
                logging=mock.Mock(), log=mock.Mock(), select=platform, state_dir=mock.Mock(),
                settings=mock.MagicMock(), accept_risk=mock.MagicMock(), UserLock=self._lock,
                Registry=mock.Mock(), SystemdUserManager=mock.Mock(),
                Daemon=mock.Mock(return_value=self.daemon), LoopbackGUI=mock.Mock(return_value=self.gui)):
            entry.main(**kwargs)


class LockedEvent(threading.Event):
    """An Event whose wait receives real signals while this thread holds the Event's lock."""
    numbers = ()

    def wait(self, timeout=None):
        numbers, LockedEvent.numbers = LockedEvent.numbers, ()
        with self._cond:
            for number in numbers:
                signal.raise_signal(number)
        return super().wait(timeout)


def child_locked(numbers):
    """The defect itself: the handler runs on the thread that holds the Event's lock."""
    LockedEvent.numbers = numbers
    host = Host()
    with mock.patch.object(entry.threading, "Event", LockedEvent):
        host.run()
    if LockedEvent.numbers:
        raise AssertionError("the signals were never raised")
    return host


def child_other_thread(numbers):
    """The system delivers the signals to a thread that is not the main thread, in a long wait."""
    waiting = _thread.allocate_lock()
    waiting.acquire()

    class Announced(threading.Event):
        def wait(self, timeout=None):
            waiting.release()
            return super().wait(timeout)

    def send():
        waiting.acquire()
        time.sleep(0.3)  # the main thread is in the lock wait by now
        for number in numbers:
            signal.raise_signal(number)

    helper = threading.Thread(target=send, daemon=True)
    helper.start()
    host = Host()
    with mock.patch.object(entry.threading, "Event", Announced):
        host.run()
    helper.join(PROMPT_S)
    return host


def child_no_socket(numbers):
    """No socket pair on this host: the wait is cut in short pieces that read the flag."""
    with mock.patch.object(entry.socket, "socketpair", side_effect=OSError("no sockets")):
        return child_other_thread_plain(numbers)


def child_other_thread_plain(numbers):
    def send():
        time.sleep(0.3)
        for number in numbers:
            signal.raise_signal(number)

    helper = threading.Thread(target=send, daemon=True)
    host = Host(sweep=lambda _: helper.start())
    host.run()
    helper.join(PROMPT_S)
    return host


CHILDREN = {"locked": child_locked, "other_thread": child_other_thread, "no_socket": child_no_socket}


def child_main(argv):
    before = [signal.getsignal(number) for number in SIGNALS]
    began = time.monotonic()
    host = CHILDREN[argv[0]](tuple(int(number) for number in argv[1:]))
    out = {"elapsed": time.monotonic() - began, "order": host.order,
           "handlers_restored": before == [signal.getsignal(number) for number in SIGNALS],
           "wakeup_fd": signal.set_wakeup_fd(-1)}
    print(MARK + json.dumps(out), flush=True)
    return 0


class ChildTests(unittest.TestCase):
    def child(self, scenario, *numbers):
        command = [sys.executable, "-X", "utf8=%d" % sys.flags.utf8_mode, "-B", str(Path(__file__).resolve()),
                   CHILD, scenario, *(str(int(number)) for number in numbers)]
        try:
            done = subprocess.run(command, capture_output=True, timeout=CHILD_LIMIT_S, check=False,
                                  stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            self.fail(f"{scenario} {numbers}: main() did not stop in {CHILD_LIMIT_S} s (deadlock)")
        text = done.stdout.decode("ascii", "replace")
        self.assertEqual(0, done.returncode, done.stderr.decode("ascii", "replace")[-4000:])
        line, = (row for row in text.splitlines() if row.startswith(MARK))
        result = json.loads(line[len(MARK):])
        self.assertLess(result["elapsed"], PROMPT_S)
        self.assertEqual(["lock", "sweep", "gui.enter", "gui.exit", "daemon.close", "unlock"], result["order"])
        self.assertTrue(result["handlers_restored"])
        self.assertEqual(-1, result["wakeup_fd"])

    def test_a_signal_while_the_waiting_thread_holds_the_event_lock(self):
        for number in SIGNALS:
            with self.subTest(number=number):
                self.child("locked", number)

    def test_back_to_back_signals_while_the_waiting_thread_holds_the_event_lock(self):
        self.child("locked", *(SIGNALS * 3))

    def test_a_signal_delivered_to_another_thread_ends_a_long_wait(self):
        self.child("other_thread", signal.SIGTERM)

    def test_a_host_without_a_socket_pair_still_stops_promptly(self):
        self.child("no_socket", signal.SIGTERM, signal.SIGTERM)


class RecordingEvent(threading.Event):
    """Records which thread sets it: never the one the signal handlers run on."""
    made = None

    def __init__(self):
        super().__init__()
        self.setters = []
        RecordingEvent.made = self

    def set(self):
        self.setters.append(_thread.get_ident())
        super().set()


class TeardownTests(unittest.TestCase):
    def setUp(self):
        self.handlers = {number: signal.getsignal(number) for number in SIGNALS}
        self.wakeup = signal.set_wakeup_fd(-1)
        self.addCleanup(signal.set_wakeup_fd, self.wakeup)
        self.pairs = []
        real = socket.socketpair

        def recorded(*args, **kwargs):
            self.pairs.append(real(*args, **kwargs))
            return self.pairs[-1]

        patcher = mock.patch.object(entry.socket, "socketpair", side_effect=recorded)
        patcher.start()
        self.addCleanup(patcher.stop)

    def assert_clean(self, wakeup=-1):
        self.assertEqual(self.handlers, {number: signal.getsignal(number) for number in SIGNALS})
        self.assertEqual(wakeup, signal.set_wakeup_fd(-1))
        self.assertTrue(self.pairs)
        self.assertEqual([-1, -1] * len(self.pairs), [end.fileno() for pair in self.pairs for end in pair])

    def in_use_pair(self):
        reader, writer = socket.socketpair()
        self.addCleanup(reader.close)
        self.addCleanup(writer.close)
        self.pairs.clear()
        writer.setblocking(False)
        reader.settimeout(PROMPT_S)
        return reader, writer

    def test_the_handler_never_sets_the_event_and_a_stop_keeps_the_cleanup_order(self):
        def sweep(host):
            for number in SIGNALS * 2:
                signal.raise_signal(number)
            host.order.append("signalled")

        host = Host(sweep)
        with mock.patch.object(entry.threading, "Event", RecordingEvent):
            host.run()
        # A signal during startup lets startup finish, then the loop ends before a second sweep.
        self.assertEqual(["lock", "sweep", "signalled", "gui.enter", "gui.exit", "daemon.close", "unlock"], host.order)
        self.assertNotIn(_thread.get_ident(), RecordingEvent.made.setters)
        self.assertTrue(RecordingEvent.made.setters)
        host.daemon.stop.assert_not_called()  # independent runs live on
        self.assert_clean()

    def test_sweeps_go_on_until_the_signal(self):
        def sweep(host):
            if host.sweeps == 3:
                signal.raise_signal(signal.SIGTERM)

        host = Host(sweep)
        host.run(sweep_seconds=0.01)
        self.assertEqual(3, host.sweeps)
        self.assert_clean()

    def test_the_handler_is_the_lock_free_one_and_the_wakeup_fd_is_the_daemons(self):
        seen = []

        def sweep(_host):
            fd = signal.set_wakeup_fd(-1)
            signal.set_wakeup_fd(fd, warn_on_full_buffer=False)
            seen.append((fd, [signal.getsignal(number) for number in SIGNALS]))
            signal.raise_signal(signal.SIGINT)

        Host(sweep).run()
        (fd, handlers), = seen
        self.assertNotEqual(-1, fd)
        self.assertEqual({"handler"}, {handler.__name__ for handler in handlers})
        self.assert_clean()

    def test_a_wakeup_fd_in_use_stays_with_its_owner(self):
        reader, writer = self.in_use_pair()
        signal.set_wakeup_fd(writer.fileno())
        seen = []

        def sweep(_host):
            fd = signal.set_wakeup_fd(-1)
            signal.set_wakeup_fd(fd)
            seen.append(fd)
            signal.raise_signal(signal.SIGTERM)

        with mock.patch.object(entry.threading, "Event", RecordingEvent):
            Host(sweep).run()
        self.assertEqual([writer.fileno()], seen)
        self.assertEqual(bytes([signal.SIGTERM]), reader.recv(1))  # the owner still hears its signals
        self.assertTrue(RecordingEvent.made.setters)  # and the daemon's own byte set the Event
        self.assert_clean(wakeup=writer.fileno())

    def test_an_earlier_wakeup_fd_that_is_closed_is_replaced_until_the_end(self):
        with mock.patch.object(entry.signal, "set_wakeup_fd", side_effect=[99, ValueError("closed"), 7]) as calls:
            Host(lambda _: signal.raise_signal(signal.SIGTERM)).run()
        self.assertEqual([99, -1], [call.args[0] for call in calls.call_args_list[1:]])
        self.assert_clean()

    def test_a_refused_lock_and_an_interrupt_leave_nothing_behind(self):
        def interrupt(_host):
            raise KeyboardInterrupt

        for host, kind in ((Host(lock_error=BlockingIOError()), BlockingIOError), (Host(interrupt), KeyboardInterrupt)):
            with self.subTest(kind=kind), self.assertRaises(kind):
                host.run()
            self.assert_clean()

    def test_ctrl_c_after_the_daemon_is_a_keyboard_interrupt_again(self):
        old = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, old)
        Host(lambda _: signal.raise_signal(signal.SIGINT)).run()
        with self.assertRaises(KeyboardInterrupt):
            signal.raise_signal(signal.SIGINT)

    def test_off_the_main_thread_main_refuses_as_before_and_closes_its_sockets(self):
        caught = []

        def run():
            try:
                Host().run()
            except BaseException as exc:  # noqa: BLE001  the refusal is the result
                caught.append(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(PROMPT_S)
        self.assertFalse(thread.is_alive())
        self.assertEqual([ValueError], [type(exc) for exc in caught])
        self.assert_clean()

    def test_no_thread_to_be_had_closes_the_sockets_and_still_stops(self):
        with mock.patch.object(entry._thread, "start_new_thread", side_effect=RuntimeError("can't start new thread")):
            host = Host(lambda _: signal.raise_signal(signal.SIGTERM))
            host.run()
        self.assertEqual(1, host.sweeps)
        self.assert_clean()


class StopRequestTests(unittest.TestCase):
    def test_a_byte_of_an_unrelated_signal_does_not_stop(self):
        stopped = threading.Event()
        with entry._StopRequest(stopped) as stop:
            stop._writer.send(b"\x7f")
            self.assertFalse(stop.wait(0.05))
        self.assertFalse(stopped.is_set())  # the reader has ended, after reading that byte
        self.assertFalse(stop.requested)

    def test_the_handler_survives_a_full_or_closed_socket_and_a_late_call(self):
        for error in (BlockingIOError(), OSError("closed")):
            stop = entry._StopRequest(threading.Event())
            stop._writer = mock.Mock()
            stop._writer.send.side_effect = error
            stop.handler(signal.SIGTERM, None)
            self.assertTrue(stop.requested)
        with entry._StopRequest(threading.Event()) as stop:
            pass
        stop.handler(signal.SIGTERM, None)
        self.assertTrue(stop.requested)

    def test_the_wait_without_a_socket_keeps_its_interval_in_short_pieces(self):
        stopped = mock.Mock()
        stopped.wait.side_effect = lambda seconds: time.sleep(seconds)
        stop = entry._StopRequest(stopped)
        began = time.monotonic()
        with mock.patch.object(entry._StopRequest, "POLL_S", 0.05):
            self.assertFalse(stop.wait(0.2))
        self.assertGreaterEqual(time.monotonic() - began, 0.2)
        self.assertLessEqual(max(call.args[0] for call in stopped.wait.call_args_list), 0.05)


class InterruptTests(unittest.TestCase):
    """``__exit__`` does not run when ``__enter__`` raises, so a Ctrl-C in there must not leave anything behind."""

    def setUp(self):
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        self.addCleanup(signal.set_wakeup_fd, signal.set_wakeup_fd(-1))
        self.handlers = {number: signal.getsignal(number) for number in SIGNALS}
        self.threads = _thread._count()
        self.ends = []  # weak: a pair dropped before anyone could store it is closed by its last reference
        real = socket.socketpair

        def recorded():
            self.ends += map(weakref.ref, pair := real())
            return pair

        patcher = mock.patch.object(entry.socket, "socketpair", recorded)
        patcher.start()
        self.addCleanup(patcher.stop)

    def assert_clean(self, wakeup=-1):
        self.assertEqual(self.handlers, {number: signal.getsignal(number) for number in SIGNALS})
        self.assertEqual(wakeup, signal.set_wakeup_fd(-1))
        ends, self.ends = [end() for end in self.ends], []  # read once: the thread may drop the last reference
        self.assertEqual([], [end for end in ends if end is not None and end.fileno() != -1])
        deadline = time.monotonic() + 5  # the thread has let go of its lock, and now ends
        while _thread._count() > self.threads and time.monotonic() < deadline:
            time.sleep(0.001)
        self.assertEqual(self.threads, _thread._count())

    def interrupted(self, module, name, *, at=1, done):
        """``module.name`` with a Ctrl-C in its call number ``at``, before or after the real work is done."""
        real, calls = getattr(module, name), []

        def call(*args, **kwargs):
            calls.append(args)
            if len(calls) != at:
                return real(*args, **kwargs)
            if done:
                real(*args, **kwargs)
            raise KeyboardInterrupt
        return mock.patch.object(module, name, call)

    def test_an_interrupt_in_any_setup_call_of_main_leaves_nothing_behind(self):
        for module, name, at in ((entry.signal, "set_wakeup_fd", 1), (entry._thread, "start_new_thread", 1),
                                 (entry.signal, "signal", 1), (entry.signal, "signal", 2)):
            for done in (False, True):
                host = Host()
                with self.subTest(name=name, at=at, done=done), mock.patch.object(entry._StopRequest, "JOIN_S", 0.5):
                    with self.interrupted(module, name, at=at, done=done), self.assertRaises(KeyboardInterrupt):
                        host.run()
                    self.assertEqual([], host.order)
                    self.assertTrue(self.ends)
                    self.assert_clean()

    def test_an_interrupt_gives_an_earlier_wakeup_fd_back_to_its_owner(self):
        reader, writer = socket.socketpair()
        self.addCleanup(reader.close)
        self.addCleanup(writer.close)
        self.ends.clear()
        writer.setblocking(False)
        for name, at, done in (("set_wakeup_fd", 1, False), ("set_wakeup_fd", 2, False), ("set_wakeup_fd", 2, True),
                               ("signal", 1, True)):
            signal.set_wakeup_fd(writer.fileno())
            with self.subTest(name=name, at=at, done=done):
                with self.interrupted(entry.signal, name, at=at, done=done), self.assertRaises(KeyboardInterrupt):
                    entry._StopRequest(threading.Event()).__enter__()
                self.assert_clean(wakeup=writer.fileno())

    def test_an_interrupt_at_any_instruction_leaves_nothing_behind(self):
        """Every bytecode of setup and teardown at which SIGINT still, or again, raises KeyboardInterrupt."""
        def interrupted_at(at):
            stop, seen = entry._StopRequest(threading.Event()), 0

            def trace(frame, event, _arg):
                nonlocal seen
                if frame.f_code.co_filename != entry.__file__:
                    return None
                frame.f_trace_opcodes = True
                if event == "opcode" and signal.getsignal(signal.SIGINT) != stop.handler:
                    seen += 1
                    if seen == at:
                        raise KeyboardInterrupt
                return trace

            sys._getframe().f_trace_opcodes = True  # 3.12 looks for this once, in settrace
            sys.settrace(trace)
            try:
                with stop:
                    return False
            except KeyboardInterrupt:
                return True
            finally:
                sys.settrace(None)

        at = 1
        with warnings.catch_warnings(), mock.patch.object(entry._StopRequest, "JOIN_S", 0.2):
            warnings.simplefilter("ignore", ResourceWarning)
            while interrupted_at(at):
                self.assert_clean()  # no subTest: the first leak ends the test, the next ones would only wait
                at += 1
        self.assertGreater(at, 100)
        self.assert_clean()

    def test_a_socket_error_in_teardown_drops_no_restoration(self):
        for name in ("shutdown", "close"):
            with self.subTest(name=name):
                stop = entry._StopRequest(threading.Event()).__enter__()
                for end in ("_reader", "_writer"):
                    def refuse(*_, real=getattr(stop, end)):
                        if name == "close":  # the system closes the fd and reports an error all the same
                            real.close()
                        raise OSError("refused")
                    setattr(stop, end, mock.Mock(wraps=getattr(stop, end), **{name + ".side_effect": refuse}))
                stop.__exit__(None, None, None)
                self.assert_clean()


if __name__ == "__main__":
    if sys.argv[1:2] == [CHILD]:
        raise SystemExit(child_main(sys.argv[2:]))
    unittest.main()
