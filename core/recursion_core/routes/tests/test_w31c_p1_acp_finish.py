"""Real ACP pipes must keep flowing after the terminal frame."""

import ctypes
import errno
import gc
import io
import os
import selectors
import subprocess
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest import mock

from recursion_core.fleet import wire_admission as wire
from recursion_core.routes import acp_adapter
from recursion_core.routes.acp_adapter import AcpAdapter, AcpSession, _drain_fds


TERMINAL = {"jsonrpc": "2.0", "id": 3, "result": {"stopReason": "end_turn"}}
SUCCESS = wire.TerminalResult(True, 0, TERMINAL, "end_turn")
CHILD = r"""
import json
import os
import sys
import threading
import time

# An unbounded parent wait must fail the test even on the original adapter.
watchdog = threading.Timer(20, os._exit, args=(91,))
watchdog.daemon = True
watchdog.start()

def request(number, method):
    msg = json.loads(sys.stdin.readline())
    if (msg["jsonrpc"], msg["id"], msg["method"]) != ("2.0", number, method):
        raise ValueError(msg)

request(1, "initialize")
print('{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":2}}', flush=True)
request(2, "session/new")
print('{"jsonrpc":"2.0","id":2,"result":{"sessionId":"s"}}', flush=True)
request(3, "session/prompt")

terminal = b'{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}\n'
note = b'{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s","update":{}}}'
payload = (note.ljust(1023) + b"\n") * 512
if sys.argv[1] == "immediate":
    sys.stdout.buffer.write(terminal + payload)
    sys.stdout.buffer.flush()
elif sys.argv[1] == "bad_utf8":
    sys.stdout.buffer.write(terminal)
    sys.stdout.buffer.flush()
    sys.stdin.read()
    sys.stderr.buffer.write(b"\xff" + b"x" * (4 * 1024 * 1024))
    sys.stderr.buffer.flush()
elif sys.argv[1] == "orphan":
    import subprocess as sp
    grandchild = sp.Popen([sys.executable, "-B", "-c", "import time; time.sleep(5)"], close_fds=False)
    sys.stdout.buffer.write(terminal)
    sys.stdout.buffer.flush()
    sys.stdin.read()
else:
    sys.stdout.buffer.write(terminal)
    sys.stdout.buffer.flush()
    if sys.argv[1] == "hang":
        time.sleep(60)
    if sys.stdin.read():
        raise ValueError("expected EOF")
    sys.stdout.buffer.write(payload)
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(b"x" * (256 * 1024))
    sys.stderr.buffer.flush()
"""


@contextmanager
def running_session(mode):
    cmd = [sys.executable, "-X", "utf8", "-B"]
    if sys._xoptions.get("gil") == "0":
        cmd.extend(["-X", "gil=0"])
    with subprocess.Popen(
        [*cmd, "-c", CHILD, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        encoding="utf-8", env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
    ) as child:
        try:
            adapter = AcpAdapter(reader=child.stdout, writer=child.stdin)
            session = adapter.start(wire.SpawnSlot("one", workdir="work"))
            session.process = child
            adapter.send(session, wire.TurnInput("t", "summarize"))
            yield adapter, session
        finally:
            if child.poll() is None:
                child.kill()


class AcpFinishTests(unittest.TestCase):
    def complete(self, mode, barrier=None):
        with running_session(mode) as (adapter, session):
            self.assertTrue(list(adapter.events(session))[-1].is_terminal)
            if barrier is not None:
                barrier.wait()
            start = time.monotonic()
            self.assertEqual(adapter.finish(session), SUCCESS)
            self.assertLess(time.monotonic() - start, 5.0)
            self.assertEqual(session.process.poll(), 0)
            self.assertTrue(session.writer.closed)
            self.assertTrue(session.reader.closed)
            self.assertTrue(session.process.stderr.closed)

    def test_large_stdout_and_stderr_after_stdin_eof(self):
        self.complete("after_eof")

    def test_win_peek_requires_native_windows(self):
        with mock.patch.object(acp_adapter, "_WIN_PEEK", None):
            with mock.patch.object(os, "name", "posix"), mock.patch.object(ctypes, "WinDLL", create=True):
                self.assertIsNone(acp_adapter._win_peek())
            with mock.patch.object(os, "name", "nt"), mock.patch.dict(sys.modules, ctypes=object()):
                self.assertIsNone(acp_adapter._win_peek())

    @unittest.skipIf(hasattr(ctypes, "WinDLL"), "requires POSIX pipes")
    def test_simulated_windows_drains_with_selector(self):
        with running_session("after_eof") as (adapter, session):
            self.assertTrue(list(adapter.events(session))[-1].is_terminal)
            with (
                mock.patch.object(os, "name", "nt"),
                mock.patch.object(acp_adapter, "_WIN_PEEK", None),
                mock.patch.object(selectors, "DefaultSelector", wraps=selectors.DefaultSelector) as factory,
                mock.patch("builtins.__import__", wraps=__import__) as imports,
            ):
                self.assertEqual(adapter.finish(session), SUCCESS)
            factory.assert_called_once_with()
            self.assertNotIn("msvcrt", [call.args[0] for call in imports.call_args_list])

    def test_large_stdout_with_terminal_before_stdin_eof(self):
        self.complete("immediate")

    def test_timeout_kills_and_reaps_after_terminal(self):
        with running_session("hang") as (adapter, session):
            self.assertTrue(list(adapter.events(session))[-1].is_terminal)
            start = time.monotonic()
            with self.assertRaises(wire.WireAdmissionError) as caught:
                adapter.finish(session, timeout_s=0.3)
            self.assertLess(time.monotonic() - start, 3.0)
            self.assertEqual(caught.exception.code, wire.E_WIRE_EXIT_AFTER_TERMINAL)
            self.assertEqual(caught.exception.terminal_frame, TERMINAL)
            self.assertIsNotNone(session.process.returncode)
            self.assertIsNotNone(session.process.poll())
            self.assertEqual(session.exit_code, session.process.returncode)
            self.assertNotEqual(session.exit_code, 0)

    def test_six_concurrent_shutdowns(self):
        barrier = threading.Barrier(6, timeout=10)
        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(self.complete, "after_eof", barrier) for _ in range(6)]
            for future in futures:
                future.result()

    def test_invalid_utf8_four_mib_stderr_still_drains(self):
        self.complete("bad_utf8")

    def test_orphaned_grandchild_pipes_close_without_thread_or_fd_leak(self):
        before_threads = set(threading.enumerate())
        with running_session("orphan") as (adapter, session):
            self.assertTrue(list(adapter.events(session))[-1].is_terminal)
            self.assertEqual(adapter.finish(session, timeout_s=5.0), SUCCESS)
            self.assertEqual(session.exit_code, 0)
            self.assertEqual(session.process.poll(), 0)
            self.assertTrue(session.writer.closed)
            self.assertTrue(session.reader.closed)
            self.assertTrue(session.process.stderr.closed)
        gc.collect()
        self.assertEqual(set(threading.enumerate()) - before_threads, set())

    @unittest.skipUnless(os.name == "posix", "POSIX pipe selector")
    def test_selector_drops_bad_fd_and_drains_healthy_pipe(self):
        def pipe():
            reader, writer = os.pipe()
            self.addCleanup(os.close, reader)
            with os.fdopen(writer, "wb") as stream:
                stream.write(b"tail")
            return reader

        for operation in ("register", "read", "unregister"):
            for error in (OSError(errno.EBADF, "bad descriptor"), ValueError("closed")):
                with self.subTest(operation=operation, error=error):
                    bad, healthy = pipe(), pipe()
                    selector = selectors.DefaultSelector()
                    target = os if operation == "read" else selector
                    original = getattr(target, operation)

                    def fail_one(fd, *args):
                        if fd == bad:
                            if operation == "unregister":
                                original(fd, *args)
                            raise error
                        return original(fd, *args)

                    with (
                        mock.patch.object(selectors, "DefaultSelector", return_value=selector) as factory,
                        mock.patch("select.select", side_effect=AssertionError("unexpected select.select")),
                        mock.patch.object(target, operation, side_effect=fail_one) as patched,
                    ):
                        _drain_fds([bad, healthy], threading.Event(), time.monotonic() + 2)
                    factory.assert_called_once_with()
                    self.assertTrue(any(call.args[0] == bad for call in patched.call_args_list))
                    self.assertIsNone(selector.get_map())
                    self.assertEqual(os.read(healthy, 4), b"")

    def test_shutdown_timeout_bounds(self):
        adapter = AcpAdapter()
        session = AcpSession(terminal_frame=TERMINAL, stop_reason="end_turn")
        for timeout in (4294967.296, 3600.1, 1e300):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    AcpAdapter(shutdown_timeout_s=timeout)
                with self.assertRaises(ValueError):
                    adapter.finish(session, timeout_s=timeout)
        for timeout in (3600.0, 0):
            with self.subTest(timeout=timeout):
                self.assertEqual(AcpAdapter(shutdown_timeout_s=timeout).shutdown_timeout_s, timeout)
                self.assertEqual(adapter.finish(session, timeout_s=timeout), SUCCESS)

    def test_invalid_timeouts_rejected_and_legacy_wait_and_kill_errors_handled(self):
        for bad in (None, float("nan"), float("inf"), float("-inf"), -1, True, False, "1"):
            with self.subTest(init_timeout=bad):
                with self.assertRaises(ValueError):
                    AcpAdapter(shutdown_timeout_s=bad)
        adapter = AcpAdapter()
        for bad in (float("nan"), float("inf"), float("-inf"), -0.1, True, False, "1"):
            with self.subTest(finish_timeout=bad):
                proc = mock.Mock()
                session = AcpSession(terminal_frame=TERMINAL, stop_reason="end_turn", process=proc, writer=io.StringIO())
                with self.assertRaises(ValueError):
                    adapter.finish(session, timeout_s=bad)
                proc.wait.assert_not_called()

        class LegacyWaitProc:
            def __init__(self):
                self.stdout = io.BytesIO(b"tail")
                self.stderr = io.BytesIO(b"err")
                self.waited = 0

            def wait(self):
                self.waited += 1
                return 0

        legacy = LegacyWaitProc()
        session = AcpSession(terminal_frame=TERMINAL, stop_reason="end_turn", process=legacy, reader=legacy.stdout, writer=io.StringIO())
        self.assertEqual(adapter.finish(session), SUCCESS)
        self.assertEqual(legacy.waited, 1)
        self.assertTrue(legacy.stdout.closed and legacy.stderr.closed)

        proc = mock.Mock()
        proc.stdout, proc.stderr = io.BytesIO(), io.BytesIO()
        proc.wait.side_effect = [subprocess.TimeoutExpired("x", 0.1), -9]
        proc.kill.side_effect = ProcessLookupError()
        session = AcpSession(terminal_frame=TERMINAL, stop_reason="end_turn", process=proc, reader=proc.stdout, writer=io.StringIO())
        with self.assertRaises(wire.WireAdmissionError) as caught:
            adapter.finish(session, timeout_s=0.1)
        self.assertEqual(caught.exception.code, wire.E_WIRE_EXIT_AFTER_TERMINAL)
        self.assertEqual(proc.wait.call_count, 2)
        self.assertTrue(proc.stdout.closed and proc.stderr.closed)

        with running_session("hang") as (live_adapter, live_session):
            self.assertTrue(list(live_adapter.events(live_session))[-1].is_terminal)
            with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("thread cap")):
                with self.assertRaisesRegex(RuntimeError, "thread cap"):
                    live_adapter.finish(live_session, timeout_s=0.3)
            self.assertIsNotNone(live_session.process.poll())
            self.assertTrue(live_session.writer.closed)
            self.assertTrue(live_session.reader.closed)
            self.assertTrue(live_session.process.stderr.closed)


if __name__ == "__main__":
    unittest.main()
