"""An accept that finds no free file descriptor pauses the loop; it does not spin, and close() ends the pause.

Every socket, selector and clock here is a stand-in, so the same tests run on Windows and Linux.
"""

from __future__ import annotations

import errno
import os
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control_transport import _unix_server_lifecycle as lifecycle
from recursion_core.control_transport import unix
from recursion_core.control_transport.peercred import PeerCred

EXHAUSTED = (errno.EMFILE, errno.ENFILE)
# Absolute on both systems, and never opened: nothing here binds or starts a server.
DIRECTORY = os.path.abspath(os.sep + "stand-in")
RAMP = [0.002, 0.004, 0.008, 0.016, 0.032, 0.05, 0.05, 0.05]


class _RecordingStop:
    """A stop event that records each pause, takes no time, and is set after ``stop_after`` pauses."""

    def __init__(self, stop_after: int | None = None) -> None:
        self.pauses: list[float] = []
        self._stop_after = stop_after
        self._set = False

    def is_set(self) -> bool:
        return self._set

    def set(self) -> None:
        self._set = True

    def wait(self, timeout: float | None = None) -> bool:
        assert timeout is not None, "a pause must be bounded"
        self.pauses.append(timeout)
        if self._stop_after is not None and len(self.pauses) >= self._stop_after:
            self._set = True
        return self._set


class _StubListener:
    """``accept()`` plays ``script``: an int is raised as that errno, anything else is the connection. The last
    entry repeats. After ``limit`` calls it stops the server, so a loop that never pauses still ends."""

    def __init__(self, script: list[object], stop: object, limit: int = 200) -> None:
        self._script, self._stop, self._limit = list(script), stop, limit
        self.calls = 0

    def accept(self) -> tuple[object, object]:
        self.calls += 1
        if self.calls >= self._limit:
            self._stop.set()  # type: ignore[attr-defined]
        step = self._script.pop(0) if len(self._script) > 1 else self._script[0]
        if isinstance(step, int):
            raise OSError(step, "stand-in")
        return step, None

    def close(self) -> None:
        pass


def _ready_selector() -> mock.Mock:
    """A selector whose listener is always ready, as it is while a connection waits in the listen queue."""
    selector = mock.Mock()
    selector.select.return_value = [(SimpleNamespace(data=None), 1)]
    return selector


def _conn() -> mock.Mock:
    conn = mock.Mock()
    conn.recv.side_effect = BlockingIOError(errno.EAGAIN, "stand-in")
    return conn


def _server(stop: object) -> unix.UnixControlServer:
    cred = PeerCred(pid=1, uid=1000, gid=1000)
    with (
        mock.patch.object(unix, "require_unix_transport"),
        mock.patch.object(unix.os, "geteuid", return_value=1000, create=True),
    ):
        server = unix.UnixControlServer(DIRECTORY, lambda _m, _c: {"ok": True}, peer_cred=lambda _s: cred)
    server._stop = stop  # type: ignore[assignment]
    return server


class AcceptBackoffTests(unittest.TestCase):
    def _run_loop(self, script: list[object], stop: _RecordingStop) -> tuple[unix.UnixControlServer, _StubListener]:
        server = _server(stop)
        listener = _StubListener(script, stop)
        server._sock = listener  # type: ignore[assignment]
        server._accept_loop(_ready_selector())
        return server, listener

    def test_each_failed_accept_pauses_once_and_the_pause_doubles_to_its_cap(self) -> None:
        for code in EXHAUSTED:
            with self.subTest(errno=errno.errorcode[code]):
                stop = _RecordingStop(stop_after=len(RAMP))
                server, listener = self._run_loop([code], stop)
                self.assertEqual(stop.pauses, RAMP)
                self.assertEqual(listener.calls, len(RAMP), "one accept for each pause: no spin")
                self.assertEqual((server.accepted, server.refused), (0, []))

    def test_successful_accept_resets_the_pause(self) -> None:
        stop = _RecordingStop(stop_after=5)
        script = [errno.EMFILE, errno.ENFILE, errno.EMFILE, _conn(), errno.EMFILE, errno.ENFILE]
        server, listener = self._run_loop(script, stop)
        self.assertEqual(stop.pauses, [0.002, 0.004, 0.008, 0.002, 0.004])
        self.assertEqual((server.accepted, listener.calls), (1, 6))

    def test_other_accept_errors_do_not_pause_or_reset(self) -> None:
        stop = _RecordingStop(stop_after=2)
        _, listener = self._run_loop([errno.EMFILE, errno.ECONNABORTED, errno.EAGAIN, errno.EMFILE], stop)
        self.assertEqual(stop.pauses, [0.002, 0.004])
        self.assertEqual(listener.calls, 4)

    def test_pause_leaves_a_staged_request_time_to_be_read(self) -> None:
        for left, expected in ((10.0, 0.05), (0.04, 0.02), (0.0, 0.0), (-1.0, 0.0)):
            with self.subTest(left=left):
                stop = _RecordingStop()
                server = _server(stop)
                server._accept_delay = lifecycle.ACCEPT_BACKOFF_MAX_S
                server._stage = {
                    1: SimpleNamespace(deadline=100.0 + left),  # type: ignore[dict-item]
                    2: SimpleNamespace(deadline=500.0),  # type: ignore[dict-item]
                }
                with mock.patch.object(lifecycle.time, "monotonic", return_value=100.0):
                    lifecycle.pause_failed_accept(server, OSError(errno.EMFILE, "stand-in"))
                self.assertEqual(len(stop.pauses), 1)
                self.assertAlmostEqual(stop.pauses[0], expected)
                self.assertEqual(server._accept_delay, 0.05, "a shortened pause does not restart the ramp")

    def test_close_ends_a_pause_in_progress(self) -> None:
        # The pause is made 30 s long, so only an interrupted one lets close() return within the test.
        for code in EXHAUSTED:
            with self.subTest(errno=errno.errorcode[code]):
                stop, pausing = threading.Event(), threading.Event()
                server = _server(stop)
                listener = _StubListener([code], stop)
                server._sock = listener  # type: ignore[assignment]
                real_wait = stop.wait

                def _wait(timeout: float | None = None, wait=real_wait, entered=pausing) -> bool:
                    entered.set()
                    return wait(timeout)

                stop.wait = _wait  # type: ignore[method-assign]
                thread = threading.Thread(target=server._accept_loop, args=(_ready_selector(),), daemon=True)
                server._thread = thread
                with (
                    mock.patch.object(lifecycle, "ACCEPT_BACKOFF_MIN_S", 30.0),
                    mock.patch.object(lifecycle, "ACCEPT_BACKOFF_MAX_S", 30.0),
                ):
                    thread.start()
                    self.addCleanup(thread.join, 1.0)
                    self.addCleanup(stop.set)
                    self.assertTrue(pausing.wait(5.0), "the loop never paused")
                    server.close()
                self.assertFalse(thread.is_alive())
                self.assertEqual(listener.calls, 1)
                self.assertIsNone(server._sock)


if __name__ == "__main__":
    unittest.main()
