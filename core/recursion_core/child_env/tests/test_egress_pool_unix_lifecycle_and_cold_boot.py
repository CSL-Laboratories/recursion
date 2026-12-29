"""Regression tests for entrypoint cold boot, launch umask isolation, egress pool TLS/weakref locking,
and descriptor-pinned Unix control server cleanup."""

from __future__ import annotations

import contextlib
import errno
import gc
import io
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import _entrypoints as entry
from recursion_core.child_env import EnvRefused, _egress_pool as pool_mod, egress_broker as broker_mod, launch, policy
from recursion_core.control_transport import _unix_server_lifecycle as lifecycle
from recursion_core.control_transport.errors import InsecureSocketPath

CORE_ROOT = Path(__file__).resolve().parents[3]


def _child_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
    env["PYTHONPATH"] = str(CORE_ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _py_flags() -> list[str]:
    flags = ["-X", "utf8", "-B"]
    is_gil_enabled = getattr(sys, "_is_gil_enabled", None)
    if callable(is_gil_enabled) and not is_gil_enabled():
        flags.extend(["-X", "gil=0"])
    return flags


class EntrypointsColdBootTests(unittest.TestCase):
    def _run_child_script(self, script: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, *_py_flags(), "-c", script, *args],
            env=_child_env(),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_help_and_version_defer_setup_and_daemon_install_imports(self) -> None:
        script = (
            "import contextlib, io, json, sys\n"
            "from unittest import mock\n"
            "import recursion_core._entrypoints as entry\n"
            "argv = json.loads(sys.argv[1])\n"
            "linux_flag = json.loads(sys.argv[2])\n"
            "out, err = io.StringIO(), io.StringIO()\n"
            "with mock.patch.object(entry, '_linux', return_value=linux_flag), \\\n"
            "        contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):\n"
            "    rc = entry.main(argv)\n"
            "loaded = sorted(m for m in sys.modules if m.startswith('recursion_core') or m == 'sqlite3')\n"
            "print(json.dumps({'rc': rc, 'out': out.getvalue(), 'err': err.getvalue(), 'loaded': loaded}))\n"
        )
        for argv, linux_flag, expected_rc in (
            (["--help"], False, 0),
            (["--help"], True, 0),
            (["install", "--help"], True, 0),
            (["upgrade", "--help"], True, 0),
            (["uninstall", "--help"], True, 0),
            (["--version"], False, 0),
            (["frobnicate"], True, 2),
        ):
            with self.subTest(argv=argv, linux=linux_flag):
                done = self._run_child_script(script, json.dumps(argv), json.dumps(linux_flag))
                self.assertEqual(done.returncode, 0, done.stderr)
                data = json.loads(done.stdout.strip().splitlines()[-1])
                self.assertEqual(data["rc"], expected_rc)
                loaded = set(data["loaded"])
                self.assertNotIn("recursion_core.control.commands.setup", loaded)
                self.assertNotIn("recursion_core.daemon_install", loaded)
                self.assertNotIn("recursion_core.daemon_install.install", loaded)
                self.assertNotIn("sqlite3", loaded)
                if argv == ["--help"]:
                    for cmd in ("install", "upgrade", "uninstall", "doctor", "local-doctor", "local-serve"):
                        self.assertIn(cmd, data["out"])
                elif argv == ["install", "--help"]:
                    self.assertIn("per-user systemd unit", data["out"])

    def test_setup_specs_match_setup_module_help_verbatim(self) -> None:
        from recursion_core.control.commands import setup

        expected = tuple((name, setup._HELP[name]) for name in setup.NAMES)
        self.assertEqual(entry._SETUP_SPECS, expected)
        self.assertEqual(entry._SETUP_COMMANDS, frozenset(setup.NAMES))

    def test_linux_setup_commands_dispatch_lazily_to_setup(self) -> None:
        payload = json.dumps({"code": "ok", "action": "install"}) + "\n"
        for argv, expected_cmd in ((["install"], "install"), (["--human", "upgrade"], "upgrade")):
            with self.subTest(argv=argv):
                seen = []

                def fake_dispatch(args, client):
                    seen.append((args.command, client))
                    args.out.write(payload)
                    return 0

                out, err = io.StringIO(), io.StringIO()
                with (
                    mock.patch.object(entry, "_linux", return_value=True),
                    mock.patch("recursion_core.control.commands.setup.dispatch", side_effect=fake_dispatch),
                    contextlib.redirect_stdout(out),
                    contextlib.redirect_stderr(err),
                ):
                    rc = entry.main(argv)
                self.assertEqual((rc, err.getvalue()), (0, ""))
                self.assertEqual(seen, [(expected_cmd, None)])


class LaunchUmaskIsolationTests(unittest.TestCase):
    def test_umask_is_forbidden_and_refused_before_popen(self) -> None:
        self.assertIn("umask", launch._FORBIDDEN)
        if os.name != "nt":
            from recursion_core.child_env.tests import cells

            home_dir = cells.owned_tmpdir("launch-umask-home-")
            self.addCleanup(shutil.rmtree, home_dir, True)
            env = policy.build_child_env("codex", home=home_dir, auth_mode="subscription", parent={})
        else:
            td = tempfile.TemporaryDirectory(prefix="launch-umask-")
            self.addCleanup(td.cleanup)
            home = Path(td.name) / "home"
            home.mkdir()
            env = policy.build_child_env("codex", home=str(home), auth_mode="subscription", parent={})
        popen = mock.Mock(name="Popen")
        for kwargs, expected_cause in (
            ({"umask": 0o000}, "launch_option_denied:umask"),
            ({"umask": 0o022}, "launch_option_denied:umask"),
            ({"umask": -1}, "launch_option_denied:umask"),
            ({"umask": 0, "shell": True}, "launch_option_denied:shell,umask"),
        ):
            with self.subTest(kwargs=kwargs):
                with (
                    mock.patch.object(launch, "_posix_supported", return_value=True),
                    mock.patch.object(launch, "_resolve_executable", side_effect=AssertionError("should refuse first")),
                    self.assertRaises(EnvRefused) as caught,
                ):
                    launch.spawn(["fake-engine"], env, popen=popen, **kwargs)
                self.assertEqual(caught.exception.cause, expected_cause)
        popen.assert_not_called()

    @unittest.skipIf(os.name == "nt", "POSIX real launch path")
    def test_posix_real_spawn_rejects_umask_and_allows_clean_call(self) -> None:
        from recursion_core.child_env.tests import cells

        home = cells.owned_tmpdir("launch-umask-home-")
        bindir = cells.owned_tmpdir("launch-umask-bin-")
        self.addCleanup(shutil.rmtree, home, True)
        self.addCleanup(shutil.rmtree, bindir, True)
        exe = Path(bindir) / "fake-engine"
        exe.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        exe.chmod(0o755)
        env = policy.build_child_env("codex", home=home, auth_mode="subscription", parent={"PATH": f"{bindir}:/usr/bin:/bin"})
        popen = mock.Mock(name="Popen")
        with self.assertRaises(EnvRefused) as caught:
            launch.spawn(["fake-engine"], env, popen=popen, umask=0o000)
        self.assertEqual(caught.exception.cause, "launch_option_denied:umask")
        popen.assert_not_called()
        launch.spawn(["fake-engine"], env, popen=popen)
        popen.assert_called_once()


class EgressPoolTlsAndWeakrefLockTests(unittest.TestCase):
    KEY = ("https", "https://api.example.com", ("93.184.216.34",), 443, None, None, "default")

    def test_send_all_track_zero_maps_tls_eof_errors_at_zero_bytes_only(self) -> None:
        for exc_factory in (
            lambda: ssl.SSLEOFError(8, "EOF occurred in violation of protocol"),
            lambda: ssl.SSLZeroReturnError(6, "TLS/SSL connection has been closed"),
        ):
            with self.subTest(exc=exc_factory().__class__.__name__, phase="zero_bytes"):
                class _ZeroFailSock:
                    def send(self, _buf: memoryview) -> int:
                        raise exc_factory()

                with self.assertRaises(pool_mod.StalePooledWriteError):
                    pool_mod.send_all_track_zero(_ZeroFailSock(), b"GET / HTTP/1.1\r\n\r\n")  # type: ignore[arg-type]

            with self.subTest(exc=exc_factory().__class__.__name__, phase="after_partial_write"):
                calls = [0]

                class _PartialFailSock:
                    def send(self, _buf: memoryview) -> int:
                        calls[0] += 1
                        if calls[0] == 1:
                            return 4
                        raise exc_factory()

                expected_cls = exc_factory().__class__
                with self.assertRaises(expected_cls):
                    pool_mod.send_all_track_zero(_PartialFailSock(), b"GET / HTTP/1.1\r\n\r\n")  # type: ignore[arg-type]

        for other_exc in (
            ssl.SSLCertVerificationError("bad cert"),
            ssl.SSLWantReadError("want read"),
            ssl.SSLError("generic tls fault"),
        ):
            with self.subTest(other=type(other_exc).__name__):
                class _OtherTlsSock:
                    def send(self, _buf: memoryview) -> int:
                        raise other_exc

                with self.assertRaises(type(other_exc)):
                    pool_mod.send_all_track_zero(_OtherTlsSock(), b"hello")  # type: ignore[arg-type]

    def test_send_all_track_zero_keeps_ssl_cold_for_plain_sockets(self) -> None:
        script = (
            "import errno, json, sys\n"
            "from recursion_core.child_env import _egress_pool as p\n"
            "class _PlainErr:\n"
            "    def send(self, _buf): raise OSError(errno.EIO, 'io')\n"
            "try:\n"
            "    p.send_all_track_zero(_PlainErr(), b'hi')\n"
            "except OSError as exc:\n"
            "    kind = type(exc).__name__\n"
            "print(json.dumps({'ssl_loaded': 'ssl' in sys.modules, 'kind': kind}))\n"
        )
        done = subprocess.run(
            [sys.executable, *_py_flags(), "-c", script],
            env=_child_env(),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout.strip())
        self.assertFalse(data["ssl_loaded"])
        self.assertEqual(data["kind"], "OSError")

    def test_weakref_callback_respects_pool_lock_and_never_deadlocks_when_locked(self) -> None:
        class _DummySock:
            def fileno(self) -> int:
                return 10

            def close(self) -> None:
                pass

        class _LockCheckedDict(dict):
            def __init__(self, lock: threading.Lock) -> None:
                super().__init__()
                self._lock = lock
                self.unlocked_pops = 0
                self.locked_pops = 0

            def pop(self, *args, **kwargs):
                if self._lock.locked():
                    self.locked_pops += 1
                else:
                    self.unlocked_pops += 1
                return super().pop(*args, **kwargs)

        pool = pool_mod.EgressConnectionPool()
        self.addCleanup(pool.close)
        checked = _LockCheckedDict(pool._lock)
        pool._weak_socks = checked

        # Case 1: lock is free when socket dies -> weakref callback acquires pool._lock before pop().
        s1 = _DummySock()
        with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
            self.assertTrue(pool.checkin(self.KEY, s1))  # type: ignore[arg-type]
        self.assertEqual(len(checked), 1)
        with pool._lock:
            pool._buckets.clear()
            pool._total = 0
        del s1
        gc.collect()
        self.assertEqual(checked.unlocked_pops, 0)
        self.assertGreaterEqual(checked.locked_pops, 1)
        self.assertEqual(len(checked), 0)
        self.assertEqual(len(pool._dead_weak_ids), 0)

        # Case 2: pool._lock is ALREADY held on the same thread when socket dies -> no deadlock,
        # no unlocked dict mutation, and queued key drains cleanly on the next locked operation.
        s2 = _DummySock()
        with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
            self.assertTrue(pool.checkin(self.KEY, s2))  # type: ignore[arg-type]
        self.assertEqual(len(checked), 1)
        with pool._lock:
            pool._buckets.clear()
            pool._total = 0
            del s2
            gc.collect()
            self.assertEqual(checked.unlocked_pops, 0)
            self.assertEqual(len(pool._dead_weak_ids), 1)
            self.assertEqual(len(checked), 1)
        self.assertIsNone(pool.checkout(self.KEY))
        self.assertEqual(checked.unlocked_pops, 0)
        self.assertEqual(len(pool._dead_weak_ids), 0)
        self.assertEqual(len(checked), 0)

    def test_concurrent_checkin_checkout_gc_and_close_stress(self) -> None:
        class _StressSock:
            def fileno(self) -> int:
                return 11

            def close(self) -> None:
                pass

        def _always_healthy(_sock: object) -> bool:
            return True

        pool = pool_mod.EgressConnectionPool(max_total=16, max_per_key=8)
        self.addCleanup(pool.close)
        errors: list[BaseException] = []
        cb_lock = threading.Lock()
        cb_count = [0]
        real_cb = pool_mod._on_weak_sock_dead

        def _counting_cb(ref, ws, key, lock, dead) -> None:
            with cb_lock:
                cb_count[0] += 1
            real_cb(ref, ws, key, lock, dead)

        worker_count = 8
        barrier = threading.Barrier(worker_count + 1)
        close_ready = threading.Event()

        def worker(idx: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                key = ("https", f"https://host-{idx % 3}.example", ("93.184.216.34",), 443, None, None, "default")
                for step in range(30):
                    sock = _StressSock()
                    stored = pool.checkin(key, sock)  # type: ignore[arg-type]
                    if stored and step % 3 == 0:
                        # Drop the bucket's strong reference while keeping _weak_socks populated
                        # so GC fires _on_weak_sock_dead concurrently with active pool operations.
                        with pool._lock:
                            bucket = pool._buckets.get(key)
                            if bucket:
                                bucket.pop()
                                pool._total -= 1
                                if not bucket:
                                    pool._buckets.pop(key, None)
                    else:
                        got = pool.checkout(key)
                        del got
                    del sock
                    if step == 12:
                        close_ready.set()
                    if step % 5 == 0:
                        gc.collect()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def closer() -> None:
            try:
                barrier.wait(timeout=5.0)
                close_ready.wait(timeout=5.0)
                pool.close()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        with (
            mock.patch.object(pool_mod, "is_idle_socket_healthy", _always_healthy),
            mock.patch.object(pool_mod, "_on_weak_sock_dead", _counting_cb),
        ):
            threads = [threading.Thread(target=worker, args=(i,)) for i in range(worker_count)]
            threads.append(threading.Thread(target=closer))
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15.0)
                self.assertFalse(t.is_alive(), "stress thread deadlocked")
            gc.collect()
        self.assertEqual(errors, [])
        self.assertGreater(cb_count[0], 0, "expected real weakref callbacks under concurrent stress")
        self.assertEqual(pool.idle_count(), 0)
        self.assertEqual(len(pool._weak_socks), 0)
        self.assertEqual(len(pool._dead_weak_ids), 0)


class EgressBrokerCancellableTlsRetryTests(unittest.TestCase):
    def _make_sock(self, send_fn, *, timeout: float):
        class _SelectableTlsSock:
            def __init__(self) -> None:
                self._timeout = timeout
                self.blocking_calls: list[bool] = []
                self.closed = False

            def fileno(self) -> int:
                return 42

            def gettimeout(self) -> float:
                return self._timeout

            def settimeout(self, val: float | None) -> None:
                self._timeout = 0.0 if val is None else val

            def setblocking(self, flag: bool) -> None:
                self.blocking_calls.append(flag)

            def send(self, buf: memoryview) -> int:
                return send_fn(buf)

            def shutdown(self, _how: int) -> None:
                pass

            def close(self) -> None:
                self.closed = True

        return _SelectableTlsSock()

    def test_send_all_cancellable_maps_tls_eof_on_both_timeout_branches(self) -> None:
        cancel = threading.Event()
        eof_factories = (
            ("SSLEOFError", lambda: ssl.SSLEOFError(8, "EOF occurred in violation of protocol")),
            ("SSLZeroReturnError", lambda: ssl.SSLZeroReturnError(6, "TLS/SSL connection has been closed")),
        )
        for timeout_label, init_timeout in (("fast_path", 0.01), ("loop_path", 1.0)):
            for exc_name, exc_factory in eof_factories:
                with self.subTest(branch=timeout_label, exc=exc_name, mode="zero_tracked"):
                    sock = self._make_sock(lambda _buf, f=exc_factory: (_ for _ in ()).throw(f()), timeout=init_timeout)
                    with self.assertRaises(pool_mod.StalePooledWriteError):
                        broker_mod._send_all_cancellable(
                            sock, b"GET / HTTP/1.1\r\n\r\n", cancel_event=cancel,
                            timeout_s=3.0, clock=time.monotonic, track_zero_send=True,
                        )
                with self.subTest(branch=timeout_label, exc=exc_name, mode="zero_untracked"):
                    sock = self._make_sock(lambda _buf, f=exc_factory: (_ for _ in ()).throw(f()), timeout=init_timeout)
                    with self.assertRaises(type(exc_factory())):
                        broker_mod._send_all_cancellable(
                            sock, b"GET / HTTP/1.1\r\n\r\n", cancel_event=cancel,
                            timeout_s=3.0, clock=time.monotonic, track_zero_send=False,
                        )
                with self.subTest(branch=timeout_label, exc=exc_name, mode="after_partial_write"):
                    calls = [0]

                    def _partial(_buf, f=exc_factory, c=calls) -> int:
                        c[0] += 1
                        if c[0] == 1:
                            return 4
                        raise f()

                    sock = self._make_sock(_partial, timeout=init_timeout)
                    with self.assertRaises(type(exc_factory())):
                        broker_mod._send_all_cancellable(
                            sock, b"GET / HTTP/1.1\r\n\r\n", cancel_event=cancel,
                            timeout_s=3.0, clock=time.monotonic, track_zero_send=True,
                        )

        # Non-EOF TLS errors remain untranslated; WANT_READ / WANT_WRITE still retry cleanly.
        for init_timeout in (0.01, 1.0):
            for other in (ssl.SSLCertVerificationError("bad cert"), ssl.SSLError("tls fault")):
                with self.subTest(timeout=init_timeout, other=type(other).__name__):
                    sock = self._make_sock(lambda _buf, e=other: (_ for _ in ()).throw(e), timeout=init_timeout)
                    with self.assertRaises(type(other)):
                        broker_mod._send_all_cancellable(
                            sock, b"hello", cancel_event=cancel,
                            timeout_s=3.0, clock=time.monotonic, track_zero_send=True,
                        )
        sent_chunks = bytearray()
        want_calls = [0]

        def _want_then_ok(buf: memoryview) -> int:
            want_calls[0] += 1
            if want_calls[0] == 1:
                raise ssl.SSLWantReadError("want read")
            if want_calls[0] == 2:
                raise ssl.SSLWantWriteError("want write")
            sent_chunks.extend(buf)
            return len(buf)

        want_sock = self._make_sock(_want_then_ok, timeout=0.01)
        with mock.patch.object(broker_mod, "_wait_socket") as wait_fn:
            broker_mod._send_all_cancellable(
                want_sock, b"payload", cancel_event=cancel,
                timeout_s=3.0, clock=time.monotonic, track_zero_send=True,
            )
        self.assertEqual(bytes(sent_chunks), b"payload")
        self.assertEqual(wait_fn.call_count, 1)

    def test_local_uds_client_retries_cancellable_stale_tls_zero_byte_eof_only(self) -> None:
        from recursion_core.routes.engines.local_uds import LocalUdsClient

        body = json.dumps({"choices": [{"message": {"content": "retried-ok"}, "finish_reason": "stop"}]}).encode("utf-8")
        http_reply = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Connection: close\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )
        target = broker_mod.EgressTarget(
            transport="https",
            scheme="https",
            host="api.openai.com",
            port=443,
            path="/v1/chat/completions",
            origin="https://api.openai.com",
            uds_path=None,
            resolved_ips=("93.184.216.34",),
        )
        for init_timeout in (0.01, 1.0):
            for exc_factory in (
                lambda: ssl.SSLEOFError(8, "EOF"),
                lambda: ssl.SSLZeroReturnError(6, "zero return"),
            ):
                with self.subTest(timeout=init_timeout, exc=exc_factory().__class__.__name__):
                    fresh_client, fresh_peer = socket.socketpair()
                    self.addCleanup(pool_mod.close_socket_quietly, fresh_client)
                    self.addCleanup(pool_mod.close_socket_quietly, fresh_peer)
                    fresh_peer.sendall(http_reply)
                    fresh_peer.shutdown(socket.SHUT_WR)
                    stale_sock = self._make_sock(
                        lambda _buf, f=exc_factory: (_ for _ in ()).throw(f()), timeout=init_timeout,
                    )
                    opens: list[bool] = []
                    broker = broker_mod.EgressBroker()
                    self.addCleanup(broker.close)
                    client = LocalUdsClient(broker=broker)

                    def fake_open(_ep, *, allow_pooled=True, **_kw):
                        opens.append(allow_pooled)
                        if len(opens) == 1:
                            return stale_sock, target, True
                        return fresh_client, target, False

                    with mock.patch.object(client, "_open_for_stream", side_effect=fake_open):
                        chunks = list(client.stream_chat_completion(
                            "https://api.openai.com/v1/chat/completions",
                            {"model": "gpt-test", "messages": [{"role": "user", "content": "hi"}]},
                            cancel_event=threading.Event(),
                        ))
                    self.assertEqual(opens, [True, False])
                    self.assertTrue(stale_sock.closed)
                    self.assertTrue(any(c.text == "retried-ok" for c in chunks), chunks)

        # Partial write failure must NOT retry a duplicate request.
        partial_calls = [0]

        def _partial_eof(_buf: memoryview) -> int:
            partial_calls[0] += 1
            if partial_calls[0] == 1:
                return 4
            raise ssl.SSLEOFError(8, "EOF mid-request")

        partial_sock = self._make_sock(_partial_eof, timeout=1.0)
        opens_partial: list[bool] = []
        broker2 = broker_mod.EgressBroker()
        self.addCleanup(broker2.close)
        client2 = LocalUdsClient(broker=broker2)

        def fake_open_once(_ep, *, allow_pooled=True, **_kw):
            opens_partial.append(allow_pooled)
            return partial_sock, target, True

        with (
            mock.patch.object(client2, "_open_for_stream", side_effect=fake_open_once),
            self.assertRaises(ssl.SSLEOFError),
        ):
            list(client2.stream_chat_completion(
                "https://api.openai.com/v1/chat/completions",
                {"model": "gpt-test", "messages": [{"role": "user", "content": "hi"}]},
                cancel_event=threading.Event(),
            ))
        self.assertEqual(opens_partial, [True])


class UnixServerLifecycleDirFdTests(unittest.TestCase):
    def _mock_server(self, *, directory: str = "/run/rec", name: str = "control.sock", bound=(7, 99)):
        return SimpleNamespace(
            directory=directory,
            _name=name,
            _path=f"{directory}/{name}",
            _lock=threading.Lock(),
            _cleanup_lock=threading.Lock(),
            _stop=threading.Event(),
            _thread=None,
            _workers=set(),
            _worker_conns={},
            _conns=set(),
            _sock=mock.Mock(),
            _bound=bound,
            _lock_fd=55,
            _close_on_retire=None,
            _idle_timeout_s=0.1,
        )

    def test_finish_close_pins_directory_fd_with_nofollow_and_verifies_socket_identity(self) -> None:
        o_rdonly, o_dir, o_nofollow, o_cloexec = 0, 0x10000, 0x20000, 0x80000
        dir_st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=1000)
        sock_st = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_dev=7, st_ino=99, st_uid=1000)

        stat_mock = mock.Mock(return_value=sock_st)
        unlink_mock = mock.Mock()
        fake_os = SimpleNamespace(
            name="posix",
            O_RDONLY=o_rdonly,
            O_DIRECTORY=o_dir,
            O_NOFOLLOW=o_nofollow,
            O_CLOEXEC=o_cloexec,
            supports_dir_fd={stat_mock, unlink_mock},
            supports_follow_symlinks={stat_mock},
            open=mock.Mock(return_value=123),
            fstat=mock.Mock(return_value=dir_st),
            geteuid=mock.Mock(return_value=1000),
            stat=stat_mock,
            unlink=unlink_mock,
            lstat=mock.Mock(side_effect=AssertionError("must not use full-path lstat")),
            close=mock.Mock(),
        )
        server = self._mock_server()
        with mock.patch.object(lifecycle, "os", fake_os):
            lifecycle.close_server(server, release_lock=True)

        fake_os.open.assert_called_once_with("/run/rec", o_rdonly | o_dir | o_nofollow | o_cloexec)
        stat_mock.assert_called_once_with("control.sock", dir_fd=123, follow_symlinks=False)
        unlink_mock.assert_called_once_with("control.sock", dir_fd=123)
        self.assertEqual(fake_os.close.call_args_list, [mock.call(123), mock.call(55)])

        # Reused inode that is now a regular file (not a socket) must NOT be unlinked.
        reg_st = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=7, st_ino=99, st_uid=1000)
        stat_mock.reset_mock()
        unlink_mock.reset_mock()
        fake_os.open.reset_mock()
        fake_os.close.reset_mock()
        stat_mock.return_value = reg_st
        server2 = self._mock_server()
        with mock.patch.object(lifecycle, "os", fake_os):
            lifecycle.close_server(server2, release_lock=True)
        unlink_mock.assert_not_called()
        self.assertEqual(fake_os.close.call_args_list, [mock.call(123), mock.call(55)])

        # Group/other-writable directory (0o777) refuses unlink and closes both dir_fd and lock_fd.
        fake_os.fstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=1000)
        stat_mock.reset_mock()
        unlink_mock.reset_mock()
        fake_os.close.reset_mock()
        server3 = self._mock_server()
        with mock.patch.object(lifecycle, "os", fake_os), self.assertRaises(PermissionError):
            lifecycle.close_server(server3, release_lock=True)
        stat_mock.assert_not_called()
        unlink_mock.assert_not_called()
        self.assertEqual(fake_os.close.call_args_list, [mock.call(123), mock.call(55)])

        # Foreign-owned socket directory refuses unlink and closes both dir_fd and lock_fd.
        fake_os.fstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=9999)
        fake_os.close.reset_mock()
        server4 = self._mock_server()
        with mock.patch.object(lifecycle, "os", fake_os), self.assertRaises(PermissionError):
            lifecycle.close_server(server4, release_lock=True)
        stat_mock.assert_not_called()
        unlink_mock.assert_not_called()
        self.assertEqual(fake_os.close.call_args_list, [mock.call(123), mock.call(55)])

        # Trailing slashes and terminal '.' normalize before os.open so O_NOFOLLOW checks the real leaf;
        # root '/' and intermediate 'link/..' are preserved, while terminal '..' is refused.
        fake_os.fstat.return_value = dir_st
        stat_mock.return_value = sock_st
        for raw_dir, expected_open in (
            ("/run/rec/", "/run/rec"),
            ("/run/rec///", "/run/rec"),
            ("/run/rec/.", "/run/rec"),
            ("/run/rec/./", "/run/rec"),
            ("/tmp/link/../realdir/sock/", "/tmp/link/../realdir/sock"),
            ("///", "/"),
            ("/.", "/"),
        ):
            with self.subTest(raw_dir=raw_dir):
                fake_os.open.reset_mock()
                stat_mock.reset_mock()
                unlink_mock.reset_mock()
                fake_os.close.reset_mock()
                srv_norm = self._mock_server(directory=raw_dir)
                with mock.patch.object(lifecycle, "os", fake_os):
                    lifecycle.close_server(srv_norm, release_lock=True)
                fake_os.open.assert_called_once_with(expected_open, o_rdonly | o_dir | o_nofollow | o_cloexec)
                unlink_mock.assert_called_once_with("control.sock", dir_fd=123)

        for bad_dir in ("/run/rec/..", "/run/rec/../", "..", "."):
            with self.subTest(bad_dir=bad_dir):
                fake_os.open.reset_mock()
                unlink_mock.reset_mock()
                fake_os.close.reset_mock()
                srv_bad = self._mock_server(directory=bad_dir)
                with mock.patch.object(lifecycle, "os", fake_os), self.assertRaises(OSError) as err:
                    lifecycle.close_server(srv_bad, release_lock=True)
                self.assertEqual(err.exception.errno, errno.EINVAL)
                fake_os.open.assert_not_called()
                unlink_mock.assert_not_called()
                fake_os.close.assert_called_once_with(55)
                with mock.patch.object(lifecycle, "os", fake_os), self.assertRaises(InsecureSocketPath):
                    lifecycle.open_private_dir(bad_dir)

    @unittest.skipUnless(
        os.name == "posix"
        and hasattr(socket, "AF_UNIX")
        and hasattr(os, "O_DIRECTORY")
        and os.stat in getattr(os, "supports_dir_fd", ())
        and os.unlink in getattr(os, "supports_dir_fd", ()),
        "needs real POSIX AF_UNIX and dir_fd support",
    )
    def test_real_posix_dir_swap_toctou_and_symlink_directory_refusal(self) -> None:
        from recursion_core.control_transport import with_ping_health
        from recursion_core.control_transport.unix import UnixControlServer

        base = tempfile.mkdtemp(prefix="ulife-", dir="/tmp" if os.path.isdir("/tmp") else None)
        self.addCleanup(shutil.rmtree, base, True)

        # 1. Directory swap between stat(dir_fd) and unlink(dir_fd) must never unlink decoy file.
        run_dir = os.path.join(base, "run1")
        moved_dir = os.path.join(base, "run1_moved")
        srv = UnixControlServer(run_dir, with_ping_health(lambda req, _conn: {"ok": True}))
        self.addCleanup(srv.close)
        srv.start()
        real_stat = os.stat
        swapped = [False]

        def swap_after_stat(path, *args, **kwargs):
            res = real_stat(path, *args, **kwargs)
            if not swapped[0] and path == srv._name and kwargs.get("dir_fd") is not None:
                swapped[0] = True
                os.rename(run_dir, moved_dir)
                os.mkdir(run_dir, 0o700)
                Path(run_dir, srv._name).write_text("decoy", encoding="ascii")
            return res

        with mock.patch.object(lifecycle.os, "stat", side_effect=swap_after_stat):
            srv.close()
        self.assertTrue(swapped[0])
        self.assertFalse(os.path.lexists(os.path.join(moved_dir, srv._name)))
        self.assertEqual(Path(run_dir, srv._name).read_text(encoding="ascii"), "decoy")

        # 2. Replacing socket directory with a symlink before close must fail closed across equivalent
        # spellings (bare, trailing slash, redundant slashes, and terminal '.') and leave target untouched.
        victim_dir = os.path.join(base, "victim")
        os.mkdir(victim_dir, 0o700)
        victim_file = Path(victim_dir, "control.sock")
        victim_file.write_text("keep", encoding="ascii")
        for idx, suffix in enumerate(("", "/", "///", "/.", "/./")):
            with self.subTest(suffix=suffix):
                raw_dir = os.path.join(base, f"run_{idx}")
                os.mkdir(raw_dir, 0o700)
                moved = os.path.join(base, f"run_{idx}_moved")
                spelled = raw_dir + suffix
                srv2 = UnixControlServer(spelled, with_ping_health(lambda req, _conn: {"ok": True}))
                self.addCleanup(srv2.close)
                srv2.start()
                os.rename(raw_dir, moved)
                os.symlink(victim_dir, raw_dir)
                with self.assertRaises(OSError) as caught:
                    srv2.close()
                self.assertIn(caught.exception.errno, (errno.ELOOP, errno.ENOTDIR))
                self.assertEqual(victim_file.read_text(encoding="ascii"), "keep")
                self.assertIsNone(srv2._lock_fd)
                # Startup open_private_dir also refuses the symlinked spelling with trailing '/' or '/.'.
                with self.assertRaises(InsecureSocketPath):
                    lifecycle.open_private_dir(spelled)


if __name__ == "__main__":
    unittest.main()
