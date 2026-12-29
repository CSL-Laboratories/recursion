"""Cross-OS regression tests for control_transport lifecycle, rollback, deadlines, and shutdown."""

from __future__ import annotations

import errno
import socket
import struct
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control_transport import _unix_server_lifecycle as lifecycle
from recursion_core.control_transport import framing, unix
from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.handlers import Connection
from recursion_core.control_transport.peercred import PeerCred


class _FakeClockSock:
    def __init__(self, chunks: list[bytes], clock: list[float], advance: float) -> None:
        self._chunks = list(chunks)
        self._clock = clock
        self._advance = advance
        self.timeouts: list[float] = []

    def settimeout(self, val: float) -> None:
        self.timeouts.append(val)

    def recv(self, _n: int) -> bytes:
        self._clock[0] += self._advance
        return self._chunks.pop(0) if self._chunks else b""


class FramingDeadlineHardeningTests(unittest.TestCase):
    def test_recv_exact_and_buffered_reject_frame_completed_past_deadline(self) -> None:
        frame = framing.encode_frame({"op": "ping"})
        for mode in ("unbuffered", "buffered_single", "buffered_split"):
            with self.subTest(mode=mode):
                clock = [9.0]
                if mode == "unbuffered":
                    sock = _FakeClockSock([frame[:4], frame[4:]], clock, advance=1.0)
                    with mock.patch.object(framing.time, "monotonic", side_effect=lambda: clock[0]):
                        with self.assertRaises(TimeoutError):
                            framing.read_frame(sock, deadline=10.0)  # type: ignore[arg-type]
                elif mode == "buffered_single":
                    sock = _FakeClockSock([frame], clock, advance=2.0)
                    with mock.patch.object(framing.time, "monotonic", side_effect=lambda: clock[0]):
                        with self.assertRaises(TimeoutError):
                            framing.read_frame_buffered(sock, bytearray(), deadline=10.0)  # type: ignore[arg-type]
                else:
                    sock = _FakeClockSock([frame[:6], frame[6:]], clock, advance=0.6)
                    with mock.patch.object(framing.time, "monotonic", side_effect=lambda: clock[0]):
                        with self.assertRaises(TimeoutError):
                            framing.read_frame_buffered(sock, bytearray(), deadline=10.0)  # type: ignore[arg-type]

    def test_clean_eof_and_truncated_preserved_under_deadline(self) -> None:
        clock = [9.0]
        eof_sock = _FakeClockSock([b""], clock, advance=2.0)
        with mock.patch.object(framing.time, "monotonic", side_effect=lambda: clock[0]):
            self.assertIsNone(framing.read_frame(eof_sock, deadline=10.0))  # type: ignore[arg-type]

        clock = [9.0]
        trunc_sock = _FakeClockSock([struct.pack(">I", 10), b""], clock, advance=0.4)
        with mock.patch.object(framing.time, "monotonic", side_effect=lambda: clock[0]):
            with self.assertRaises(FrameError):
                framing.read_frame(trunc_sock, deadline=10.0)  # type: ignore[arg-type]


class LifecycleAndRollbackHardeningTests(unittest.TestCase):
    def test_open_private_dir_closes_fd_on_fstat_error(self) -> None:
        with (
            mock.patch.object(lifecycle.os, "O_DIRECTORY", 0x10000, create=True),
            mock.patch.object(lifecycle.os, "O_CLOEXEC", 0x80000, create=True),
            mock.patch.object(lifecycle.os, "open", return_value=77),
            mock.patch.object(lifecycle.os, "fstat", side_effect=OSError(errno.EIO, "fstat")),
            mock.patch.object(lifecycle.os, "close") as close_fn,
            self.assertRaises(OSError),
        ):
            lifecycle.open_private_dir("/tmp/private")
        close_fn.assert_called_once_with(77)

    def test_rollback_server_start_closes_lock_even_when_unlink_and_sock_close_fail(self) -> None:
        sock = mock.Mock()
        sock.close.side_effect = OSError("sock close")
        selector = mock.Mock()
        selector.close.side_effect = OSError("sel close")
        with (
            mock.patch.object(lifecycle.os, "unlink", side_effect=PermissionError("unlink")) as unlink_fn,
            mock.patch.object(lifecycle.os, "close") as close_fn,
        ):
            lifecycle.rollback_server_start(sock, selector, "control.sock", "/tmp/run/control.sock", 10, True, 42, False)
        selector.close.assert_called_once_with()
        sock.close.assert_called_once_with()
        unlink_fn.assert_called_once_with("control.sock", dir_fd=10)
        close_fn.assert_called_once_with(42)

        # Prelocked fd must NOT be closed on rollback.
        with (
            mock.patch.object(lifecycle.os, "unlink"),
            mock.patch.object(lifecycle.os, "close") as close_pre,
        ):
            lifecycle.rollback_server_start(mock.Mock(), mock.Mock(), "control.sock", "/tmp/run/control.sock", 10, True, 42, True)
        close_pre.assert_not_called()

    def test_deferred_lock_teardown_records_cleanup_error_until_release_lock(self) -> None:
        sock = mock.Mock()
        sock.close.side_effect = OSError(errno.EIO, "close failed")
        server = SimpleNamespace(
            _lock=threading.Lock(),
            _cleanup_lock=threading.Lock(),
            _stop=threading.Event(),
            _thread=None,
            _workers=set(),
            _worker_conns={},
            _conns=set(),
            _sock=sock,
            _bound=(1, 2),
            _path="/tmp/control.sock",
            _lock_fd=99,
            _close_on_retire=None,
            _idle_timeout_s=0.1,
        )
        with (
            mock.patch.object(lifecycle.os, "lstat", side_effect=FileNotFoundError),
            mock.patch.object(lifecycle.os, "close") as close_fn,
        ):
            lifecycle.close_server(server, release_lock=False)
            self.assertEqual(server._lock_fd, 99)
            close_fn.assert_not_called()
            with self.assertRaises(OSError) as err:
                lifecycle.release_server_lock(server)
            self.assertEqual(err.exception.errno, errno.EIO)
            close_fn.assert_called_once_with(99)
            self.assertIsNone(server._lock_fd)
            # Second release_lock is idempotent and does not re-raise.
            lifecycle.release_server_lock(server)
            close_fn.assert_called_once_with(99)

    def test_close_server_wakes_worker_connections_even_when_accept_thread_is_alive(self) -> None:
        release_accept = threading.Event()
        accept_thread = threading.Thread(target=release_accept.wait, args=(5.0,), daemon=True)
        accept_thread.start()
        self.addCleanup(release_accept.set)
        worker_conn = mock.Mock()
        server = SimpleNamespace(
            _lock=threading.Lock(),
            _cleanup_lock=threading.Lock(),
            _stop=threading.Event(),
            _thread=accept_thread,
            _workers={mock.Mock(is_alive=lambda: True, ident=1)},
            _worker_conns={},
            _conns={worker_conn},
            _sock=mock.Mock(),
            _bound=(1, 2),
            _path="/tmp/control.sock",
            _lock_fd=55,
            _close_on_retire=None,
            _idle_timeout_s=0.05,
        )
        with mock.patch.object(accept_thread, "join", return_value=None):
            lifecycle.close_server(server, release_lock=True)
        worker_conn.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        self.assertTrue(server._close_on_retire)
        release_accept.set()
        accept_thread.join(2.0)

    def test_close_server_uses_single_aggregate_worker_drain_deadline(self) -> None:
        joined_timeouts: list[float] = []
        now = [100.0]

        class _SlowWorker:
            ident = 1

            def join(self, timeout: float | None = None) -> None:
                assert timeout is not None
                joined_timeouts.append(round(timeout, 3))
                now[0] += 0.6

            def is_alive(self) -> bool:
                return True

        workers = [_SlowWorker(), _SlowWorker(), _SlowWorker()]
        server = SimpleNamespace(
            _lock=threading.Lock(),
            _cleanup_lock=threading.Lock(),
            _stop=threading.Event(),
            _thread=None,
            _workers=set(workers),
            _worker_conns={},
            _conns=set(),
            _sock=mock.Mock(),
            _bound=(1, 2),
            _path="/tmp/control.sock",
            _lock_fd=55,
            _close_on_retire=None,
            _idle_timeout_s=0.05,
        )
        with mock.patch.object(lifecycle.time, "monotonic", side_effect=lambda: now[0]):
            lifecycle.close_server(server, release_lock=True)
        # Aggregate deadline is 1.05s: 1.05, 0.45, 0.0 (never 3 x 1.05s).
        self.assertEqual(joined_timeouts, [1.05, 0.45, 0.0])

    def test_serve_stops_before_handler_when_stop_set_during_read(self) -> None:
        client_sock, server_sock = socket.socketpair()
        self.addCleanup(client_sock.close)
        self.addCleanup(server_sock.close)
        called = []
        srv = object.__new__(unix.UnixControlServer)
        srv._slots = threading.BoundedSemaphore(1)
        srv._slots.acquire()
        srv._stop = threading.Event()
        srv._lock = threading.Lock()
        srv._cleanup_lock = threading.Lock()
        srv._sock = None
        srv._bound = None
        srv._lock_fd = None
        srv._thread = None
        srv._close_on_retire = None
        srv._workers = {threading.current_thread()}
        srv._worker_conns = {threading.current_thread(): server_sock}
        srv._conns = {server_sock}
        srv._idle_timeout_s = 1.0
        srv._reserved_timeout_s = 1.0
        srv._max_frame_bytes = 65536
        srv._handler = lambda req, _conn: (called.append(req), {"ok": True})[1]
        srv.refused = []

        def _read_then_stop(_s, **_kw):
            srv._stop.set()
            return {"op": "ping"}

        conn = Connection(conn_id=1, peer=PeerCred(pid=1, uid=1000, gid=1000))
        with mock.patch.object(unix, "read_frame", side_effect=_read_then_stop):
            srv._serve(server_sock, conn, srv._slots)
        self.assertEqual(called, [])

    def test_accept_loop_survives_memory_error_on_worker_start(self) -> None:
        srv = object.__new__(unix.UnixControlServer)
        srv._stop = threading.Event()
        srv._lock = threading.Lock()
        srv._cleanup_lock = threading.Lock()
        srv._sock = mock.Mock()
        srv._bound = None
        srv._lock_fd = None
        srv._thread = threading.current_thread()
        srv._close_on_retire = None
        srv._workers = set()
        srv._worker_conns = {}
        srv._conns = set()
        srv._stage = {}
        srv._holders = {}
        srv.refused = []
        accept_calls = [0]

        def _accept_one(_sock, _sel):
            accept_calls[0] += 1
            if accept_calls[0] == 1:
                raise MemoryError("oom")
            srv._stop.set()

        fake_key = SimpleNamespace(data=None)
        fake_selector = mock.Mock()
        fake_selector.select.return_value = [(fake_key, 1)]
        srv._accept_one = _accept_one  # type: ignore[method-assign]
        srv._accept_loop(fake_selector)
        self.assertEqual(accept_calls[0], 2)
        self.assertIn("worker_start_failed", srv.refused)
        fake_selector.close.assert_called_once_with()

    def test_client_write_timeout_skips_extra_pending_refusal_read(self) -> None:
        sock = mock.Mock()
        sock.sendall.side_effect = TimeoutError("write timed out")
        client = object.__new__(unix.UnixControlClient)
        client._timeout_s = 0.2
        client._max_frame_bytes = 65536
        client._lock = threading.Lock()
        client._sock = sock
        with (
            mock.patch.object(unix, "_pending_refusal") as pending,
            self.assertRaises(TimeoutError),
        ):
            client.request({"op": "ping"})
        pending.assert_not_called()
        sock.close.assert_called_once_with()

    def test_start_rollback_after_thread_start_stops_and_joins_orphan_outside_lock(self) -> None:
        srv = object.__new__(unix.UnixControlServer)
        srv.directory = "/tmp/private"
        srv._path = "/tmp/private/control.sock"
        srv._name = "control.sock"
        srv._uid = 1000
        srv._listen_backlog = 8
        srv._lock = threading.Lock()
        srv._cleanup_lock = threading.Lock()
        srv._stop = threading.Event()
        srv._sock = None
        srv._bound = None
        srv._lock_fd = None
        srv._thread = None
        srv._close_on_retire = None
        srv._stage = {}
        srv._holders = {}
        srv._workers = set()
        srv._worker_conns = {}
        srv._conns = set()

        fake_sock = mock.Mock()
        fake_sel = mock.Mock()
        fake_st = SimpleNamespace(st_mode=0o140600, st_uid=1000, st_dev=1, st_ino=2)
        rollback_done = threading.Event()
        thread_errors: list[BaseException] = []
        orphan_finished = threading.Event()
        real_thread = threading.Thread

        class _DelayedInterruptThread(real_thread):
            def run(self) -> None:
                # Delay entry until after rollback clears srv._sock = None, then exercise REAL _accept_loop.
                rollback_done.wait(5.0)
                try:
                    super().run()
                except BaseException as exc:  # noqa: BLE001
                    thread_errors.append(exc)
                finally:
                    orphan_finished.set()

            def start(self) -> None:
                super().start()
                raise KeyboardInterrupt("interrupted right after thread start")

        def _fake_rollback(*_args):
            rollback_done.set()

        with (
            mock.patch.object(unix.socket, "AF_UNIX", 1, create=True),
            mock.patch.object(unix.socket, "socket", return_value=fake_sock),
            mock.patch.object(unix, "ensure_private_dir"),
            mock.patch.object(unix, "_open_private_dir", return_value=11),
            mock.patch.object(unix, "_acquire_lock", return_value=22),
            mock.patch.object(unix, "_clear_stale_socket"),
            mock.patch.object(unix.os, "lstat", return_value=fake_st),
            mock.patch.object(unix.os, "chmod"),
            mock.patch.object(unix.os, "close"),
            mock.patch.object(unix.selectors, "DefaultSelector", return_value=fake_sel),
            mock.patch.object(unix.threading, "Thread", _DelayedInterruptThread),
            mock.patch.object(unix, "rollback_server_start", side_effect=_fake_rollback) as rb,
            self.assertRaises(KeyboardInterrupt),
        ):
            srv.start()

        self.assertTrue(srv._stop.is_set())
        self.assertTrue(orphan_finished.is_set())
        self.assertEqual(thread_errors, [])
        self.assertIsNone(srv._sock)
        self.assertIsNone(srv._bound)
        self.assertIsNone(srv._thread)
        self.assertIsNone(srv._lock_fd)
        rb.assert_called_once_with(fake_sock, fake_sel, "control.sock", "/tmp/private/control.sock", -1, True, 22, False)


if __name__ == "__main__":
    unittest.main()
