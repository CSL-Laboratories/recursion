"""Hardening regression tests for daemon compose lifecycle, loopback lock retirement, and systemd cgroup2 proof."""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.control_transport import _unix_server_lifecycle as unix_life
from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.daemon import _compose_lifecycle as lifecycle
from recursion_core.daemon import _local_endpoint as ep_mod
from recursion_core.daemon import _systemd as systemd_mod
from recursion_core.daemon._local_transport import LocalControlClient, LocalControlServer

_NATIVE_WIN32 = ep_mod.is_native_win32()
_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and ep_mod.fcntl is not None
_HAS_REAL_OS_LOCK = _NATIVE_WIN32 or _POSIX_HOST


class ComposeTeardownLockReleaseTests(unittest.TestCase):
    def test_teardown_releases_deferred_locks_when_close_raises(self) -> None:
        cases = (
            ("mcp_close_raises", "mcp", PermissionError("chmod denied")),
            ("server_close_raises", "server", OSError("unlink failed")),
        )
        for name, failing, exc in cases:
            with self.subTest(case=name):
                parent = mock.Mock()
                hooks = parent.hooks
                door = parent.door
                plugins = parent.plugins
                breaker = parent.breaker
                hostos_svc = parent.hostos_svc
                mcp_server = parent.mcp
                server = parent.server
                mcp_server.SUPPORTS_DEFERRED_LOCK_RELEASE = True
                server.SUPPORTS_DEFERRED_LOCK_RELEASE = True
                if failing == "mcp":
                    mcp_server.close.side_effect = exc
                else:
                    server.close.side_effect = exc

                with self.assertRaises(type(exc)) as caught:
                    lifecycle.teardown_composition(
                        hooks=hooks,
                        context=object(),
                        server=server,
                        mcp_server=mcp_server,
                        door=door,
                        plugins=plugins,
                        breaker=breaker,
                        hostos_svc=hostos_svc,
                    )
                self.assertIs(caught.exception, exc)

                calls = parent.mock_calls
                hostos_idx = calls.index(mock.call.hostos_svc.release_for_composition())
                mcp_rel_idx = calls.index(mock.call.mcp.release_lock())
                srv_rel_idx = calls.index(mock.call.server.release_lock())
                self.assertGreater(mcp_rel_idx, hostos_idx)
                self.assertGreater(srv_rel_idx, mcp_rel_idx)

    def test_non_deferred_server_closes_without_release_lock(self) -> None:
        server = mock.Mock()
        server.SUPPORTS_DEFERRED_LOCK_RELEASE = False
        lifecycle.teardown_composition(
            hooks=None,
            context=None,
            server=server,
            door=None,
            plugins=None,
            breaker=None,
            hostos_svc=None,
            mcp_server=None,
        )
        server.close.assert_called_once_with()
        server.release_lock.assert_not_called()

    def test_teardown_releases_real_unix_lifecycle_lock_after_interrupted_close(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-r3-p2-2-") as tmp:
            lock_path = Path(tmp) / "sock.lock"
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            fake_sock = mock.Mock()
            fake_sock.closed = False

            def close_sock() -> None:
                fake_sock.closed = True

            fake_sock.close.side_effect = close_sock

            class _UnixLikeServer:
                SUPPORTS_DEFERRED_LOCK_RELEASE = True

                def __init__(self) -> None:
                    self._lock = threading.Lock()
                    self._cleanup_lock = threading.Lock()
                    self._stop = threading.Event()
                    self._sock = fake_sock
                    self._bound = None
                    self._path = str(Path(tmp) / "missing.sock")
                    self._lock_fd: int | None = lock_fd
                    self._close_on_retire = None
                    self._workers: set[threading.Thread] = set()
                    self._worker_conns: dict = {}
                    self._conns: set = set()
                    self._idle_timeout_s = 0.05
                    self._thread: threading.Thread | None = None

                def close(self, *, release_lock: bool = True) -> None:
                    unix_life.close_server(self, release_lock=release_lock)

                def release_lock(self) -> None:
                    unix_life.release_server_lock(self)

            srv = _UnixLikeServer()
            ready = threading.Event()

            def accept_fn() -> None:
                ready.set()
                srv._stop.wait(5.0)
                unix_life.retire_server_thread(srv)

            accept = threading.Thread(target=accept_fn, daemon=True)
            srv._thread = accept
            accept.start()
            self.assertTrue(ready.wait(5.0))
            real_join = accept.join
            interrupted = {"done": False}

            def interrupt_after_join(timeout=None) -> None:
                real_join(timeout=timeout)
                if not interrupted["done"]:
                    interrupted["done"] = True
                    raise KeyboardInterrupt("interrupted right after join")

            with mock.patch.object(accept, "join", interrupt_after_join):
                with self.assertRaises(KeyboardInterrupt):
                    lifecycle.teardown_composition(
                        hooks=None,
                        context=None,
                        server=srv,
                        door=None,
                        plugins=None,
                        breaker=None,
                        hostos_svc=None,
                        mcp_server=None,
                    )
            self.assertTrue(interrupted["done"])
            self.assertIsNone(srv._sock)
            self.assertTrue(fake_sock.closed)
            self.assertIsNone(srv._lock_fd)
            with self.assertRaises(OSError):
                os.fstat(lock_fd)


@unittest.skipUnless(_HAS_REAL_OS_LOCK, "requires native Win32 or POSIX OS lock backend")
class LoopbackLockOutlivesHandlerTests(unittest.TestCase):
    def _run_scenario(self, *, deferred: bool) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-dm2-") as tmp:
            entered = threading.Event()
            gate = threading.Event()
            reply_box: list[object] = []

            def blocking_handler(message: dict, _conn) -> dict:
                entered.set()
                gate.wait(timeout=10.0)
                return {"ok": True, "result": {"code": "ok"}}

            srv = LocalControlServer(tmp, blocking_handler, transport="loopback_auth", idle_timeout_s=0.5)
            srv.start()

            def send_req() -> None:
                try:
                    client = LocalControlClient(srv.path, timeout_s=5.0)
                    try:
                        reply_box.append(client.request({"op": "control", "method": "ping", "params": {}}))
                    finally:
                        client.close()
                except Exception as exc:  # noqa: BLE001 - connection may close during server shutdown
                    reply_box.append(exc)

            req_thread = threading.Thread(target=send_req, daemon=True)
            req_thread.start()
            try:
                self.assertTrue(entered.wait(timeout=5.0), "handler did not enter")
                if deferred:
                    srv.close(release_lock=False)
                    srv.release_lock()
                else:
                    srv.close()

                rival = LocalControlServer(tmp, lambda m, c: {"ok": True}, transport="loopback_auth")
                with self.assertRaises(InsecureSocketPath):
                    rival.acquire_lock()
            finally:
                gate.set()

            deadline = time.monotonic() + 5.0
            while srv._backend._wake_users > 0 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(srv._backend._wake_users, 0)
            req_thread.join(timeout=5.0)

            rival2 = LocalControlServer(tmp, lambda m, c: {"ok": True}, transport="loopback_auth")
            acquired = False
            lock_deadline = time.monotonic() + 5.0
            while time.monotonic() < lock_deadline:
                try:
                    rival2.acquire_lock()
                    acquired = True
                    break
                except InsecureSocketPath:
                    time.sleep(0.01)
            self.assertTrue(acquired, "lock was not released after handler retired")
            rival2.release_lock()

    def test_deferred_release_lock_waits_for_in_flight_handler(self) -> None:
        self._run_scenario(deferred=True)

    def test_plain_close_waits_to_release_lock_until_handler_retires(self) -> None:
        self._run_scenario(deferred=False)


@unittest.skipUnless(_HAS_REAL_OS_LOCK, "requires native Win32 or POSIX OS lock backend")
class AcceptThreadPublicationTests(unittest.TestCase):
    def _server(self, tmp: str):
        srv = LocalControlServer(tmp, lambda m, c: {"ok": True}, transport="loopback_auth")
        self.addCleanup(srv.close)
        return srv, srv._backend

    def _gate_accept(self, backend):
        entered, gate, real = threading.Event(), threading.Event(), backend._accept_loop

        def gated(*args):
            entered.set()
            gate.wait(10.0)
            return real(*args)

        backend._accept_loop = gated  # start() reads self._accept_loop
        self.addCleanup(gate.set)
        return entered, gate

    def _rival_acquires(self, tmp: str) -> bool:
        rival = LocalControlServer(tmp, lambda m, c: {"ok": True}, transport="loopback_auth")
        try:
            rival.acquire_lock()
        except InsecureSocketPath:
            return False
        rival.release_lock()
        return True

    def test_published_accept_thread_late_to_its_first_look_still_retires_the_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-dm4-") as tmp:
            srv, be = self._server(tmp)
            entered, gate = self._gate_accept(be)
            srv.start()
            self.assertTrue(entered.wait(5.0))
            accept = be._thread
            with mock.patch.object(accept, "join", lambda timeout=None: None):  # close()'s 5 s join runs out
                srv.close()
            self.assertIsNone(be._thread)
            self.assertEqual((be._wake_users, be._release_on_retire), (1, True))
            self.assertFalse(self._rival_acquires(tmp))
            gate.set()
            accept.join(5.0)
            self.assertFalse(accept.is_alive())
            self.assertEqual(
                (be._wake_users, be._wake_r, be._release_on_retire, be._has_lock_locked()),
                (0, None, False, False),
            )
            self.assertTrue(self._rival_acquires(tmp))

    def test_rolled_back_accept_thread_never_touches_a_restarted_server(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-dm5-") as tmp:
            srv, be = self._server(tmp)
            entered, gate = self._gate_accept(be)
            spawned: list[threading.Thread] = []
            real_start = threading.Thread.start

            def spawn_then_fail(thread):
                real_start(thread)
                spawned.append(thread)
                raise RuntimeError("interrupted after spawn")

            with (
                mock.patch.object(threading.Thread, "start", spawn_then_fail),
                self.assertRaisesRegex(RuntimeError, "after spawn"),
            ):
                srv.start()
            self.assertTrue(entered.wait(5.0))
            self.assertEqual((be._wake_users, be._sock, be._thread), (0, None, None))
            self.assertTrue(self._rival_acquires(tmp))
            del be._accept_loop  # the restart runs the real loop
            srv.start()
            live = be._thread
            gate.set()
            spawned[0].join(5.0)
            self.assertFalse(spawned[0].is_alive())
            self.assertTrue(live.is_alive())
            self.assertEqual(be._wake_users, 1)  # stale thread retired nothing and closed nothing
            self.assertNotEqual(be._wake_r.fileno(), -1)
            self.assertFalse(self._rival_acquires(tmp))
            srv.close()
            self.assertEqual(be._wake_users, 0)
            self.assertTrue(self._rival_acquires(tmp))

    def test_cancellation_right_after_publication_leaves_no_ownership_claim(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-dm6-") as tmp:
            srv, be = self._server(tmp)
            entered, gate = self._gate_accept(be)
            gated, stale, fired = be._accept_loop, [], []

            def tracked(*args):
                stale.append(threading.current_thread())
                return gated(*args)

            be._accept_loop = tracked
            start_code = type(be).start.__code__

            def cancel_on_publication(frame, event, arg):
                if (event == "c_return" and not fired and frame.f_code is start_code
                        and getattr(arg, "__name__", None) == "append"):
                    fired.append(True)  # published.append(True) just returned
                    raise KeyboardInterrupt("cancelled right after publication")

            sys.setprofile(cancel_on_publication)
            try:
                with self.assertRaises(KeyboardInterrupt):
                    srv.start()
            finally:
                sys.setprofile(None)
            self.assertEqual(fired, [True])  # anti-vacuity: cancellation landed on the marker
            self.assertTrue(entered.wait(5.0))
            self.assertEqual((be._wake_users, be._sock, be._thread), (0, None, None))
            self.assertTrue(self._rival_acquires(tmp))
            del be._accept_loop
            srv.start()
            live = be._thread
            gate.set()
            stale[0].join(5.0)
            self.assertFalse(stale[0].is_alive())
            self.assertTrue(live.is_alive())
            self.assertEqual(be._wake_users, 1)
            self.assertNotEqual(be._wake_r.fileno(), -1)
            self.assertFalse(self._rival_acquires(tmp))
            srv.close()
            self.assertEqual(be._wake_users, 0)
            self.assertTrue(self._rival_acquires(tmp))


class SystemdRecordedCgroupAbsenceProofTests(unittest.TestCase):
    def _bare_manager(self, root: Path) -> systemd_mod.SystemdUserManager:
        mgr = object.__new__(systemd_mod.SystemdUserManager)
        mgr.cgroup_root = root
        mgr.recorded_kill_wait_s = 0.05
        return mgr

    def test_default_root_enoent_requires_cgroup2_proof(self) -> None:
        mgr = self._bare_manager(Path("/sys/fs/cgroup"))
        unit = "recursion-run-x.service"
        group = f"/app.slice/{unit}"
        with mock.patch.object(Path, "lstat", side_effect=FileNotFoundError(2, "No such file")):
            with mock.patch.object(mgr, "_absence_is_proof", return_value=False):
                self.assertIsNone(mgr.recorded_cgroup_clear(unit, group))
            with mock.patch.object(mgr, "_absence_is_proof", return_value=True):
                self.assertTrue(mgr.recorded_cgroup_clear(unit, group))

    def test_absence_is_proof_refuses_non_cgroup2_default_root(self) -> None:
        mgr = self._bare_manager(Path("/sys/fs/cgroup"))
        if hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
            for verdict in (False, True):
                with self.subTest(held_cgroup2_mount=verdict):
                    with (
                        mock.patch.object(os, "open", return_value=123),
                        mock.patch.object(os, "close") as close_spy,
                        mock.patch("recursion_core.daemon.held_cgroup2_mount", return_value=verdict),
                        mock.patch.object(systemd_mod, "held_cgroup2_mount", return_value=verdict),
                    ):
                        self.assertIs(mgr._absence_is_proof(), verdict)
                    close_spy.assert_called_once_with(123)
        else:
            # Windows lacks O_NOFOLLOW/O_DIRECTORY so default root cannot be proven cgroup2.
            self.assertFalse(mgr._absence_is_proof())

    def test_injected_non_default_root_keeps_absent_clear_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-dm3-") as tmp:
            mgr = self._bare_manager(Path(tmp) / "missing-cgroup-root")
            unit = "recursion-run-x.service"
            group = f"/app.slice/{unit}"
            self.assertTrue(mgr.recorded_cgroup_clear(unit, group))


if __name__ == "__main__":
    unittest.main()
