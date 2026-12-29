"""Regression tests for cross-OS CLI signal-safe shutdown, stdin-EOF monitoring, and output safety."""

from __future__ import annotations

import contextlib, contextvars, io, json, os, signal, socket, subprocess, sys, tempfile, threading, time, types, unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon import _crossos_cli as cli
from recursion_core.daemon import _crossos_stdin as stdin_mod
from recursion_core.events import db as events_db
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.hostos.persistence import is_native_win32

_CORE_DIR = Path(__file__).resolve().parents[3]
_NATIVE_WIN32 = is_native_win32()
_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and events_db.fcntl is not None
_HAS_REAL_OS_LOCK = _NATIVE_WIN32 or _POSIX_HOST


class _DummyRuntime:
    def __init__(self, state_dir: str, runtime_dir: str, *, on_enter=None, on_exit_exc=None) -> None:
        self.server = type("_Server", (), {"path": os.path.join(runtime_dir, "control.endpoint")})()
        self.transport_kind = "loopback_auth" if _NATIVE_WIN32 else "unix"
        self.state_dir, self.runtime_dir = Path(state_dir), Path(runtime_dir)
        self.gui = self.gui_token_path = None
        self.entered = self.exited = False
        self._on_enter, self._on_exit_exc = on_enter, on_exit_exc

    def __enter__(self) -> _DummyRuntime:
        self.entered = True
        if self._on_enter is not None:
            self._on_enter()
        return self

    def __exit__(self, *exc: object) -> None:
        self.exited = True
        if self._on_exit_exc is not None:
            raise self._on_exit_exc


def _live_stdin_watchers() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "crossos-stdin-eof" and t.is_alive()]


def _wait_until(predicate, *, timeout_s: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return bool(predicate())


def _close_quiet(*items: object) -> None:
    for item in items:
        if item is not None:
            with contextlib.suppress(OSError):
                os.close(item) if isinstance(item, int) else item.close()  # type: ignore[attr-defined]


@contextlib.contextmanager
def _open_pipe(mode: str = "r", **open_kw):
    r_fd, w_fd = os.pipe()
    lock, done = threading.Lock(), [False]

    def close_w() -> None:
        with lock:
            if done[0]:
                return
            done[0] = True
        _close_quiet(w_fd)

    inp = os.fdopen(r_fd, mode, **open_kw)
    try:
        yield inp, w_fd, close_w
    finally:
        close_w()
        _close_quiet(inp)


def _child_env(stub_dir: str | None = None, *, drop_pythonutf8: bool = False) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    if drop_pythonutf8:
        env.pop("PYTHONUTF8", None)
    env["PYTHONPATH"] = str(_CORE_DIR) if stub_dir is None else f"{stub_dir}{os.pathsep}{_CORE_DIR}"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


@contextlib.contextmanager
def _serve_harness(
    state_dir: str, runtime_dir: str, *, event: object | None = None, on_enter=None,
    on_exit_exc=None, timeout_s: float = 5.0, on_timeout=None, intercept_signals: bool = True,
):
    orig_event, claimed = threading.Event, [False]
    stop_ev = orig_event() if event is None else event

    def _event_factory():
        if not claimed[0]:
            claimed[0] = True
            return stop_ev
        return orig_event()

    prior, registered, restored = object(), {}, []

    def _fake_signal(sig_val: int, handler: object) -> object:
        if handler is prior:
            restored.append((sig_val, handler))
            return registered.get(sig_val, prior)
        registered[sig_val] = handler
        return prior

    rt, timed_out = _DummyRuntime(state_dir, runtime_dir, on_enter=on_enter, on_exit_exc=on_exit_exc), [False]

    def _trip() -> None:
        timed_out[0] = True
        if on_timeout is not None:
            with contextlib.suppress(Exception):
                on_timeout()
        with contextlib.suppress(Exception):
            stop_ev.set()

    timer = threading.Timer(timeout_s, _trip)
    timer.daemon = True
    timer.start()
    try:
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(cli, "opt_out_win32_ecoqos"))
            stack.enter_context(mock.patch.object(cli, "_ensure_parent_exists"))
            stack.enter_context(mock.patch.object(cli.threading, "Event", side_effect=_event_factory))
            if intercept_signals:
                stack.enter_context(mock.patch.object(cli.signal, "getsignal", return_value=prior))
                stack.enter_context(mock.patch.object(cli.signal, "signal", side_effect=_fake_signal))
            stack.enter_context(mock.patch("recursion_core.daemon.crossos_runtime.compose_local_runtime", return_value=rt))
            yield types.SimpleNamespace(
                rt=rt, event=stop_ev, registered=registered, restored=restored, prior=prior, timed_out=timed_out,
            )
    finally:
        timer.cancel()


class _NonReentrantEvent:
    """Bounded Event substitute backed by a strict non-reentrant lock."""

    def __init__(self, *, on_wait_locked=None, on_set_locked=None, max_waits: int = 8) -> None:
        self._lock, self._flag = threading.Lock(), False
        self._on_wait_locked, self._on_set_locked, self._max_waits = on_wait_locked, on_set_locked, max_waits
        self.reentrant_calls: list[str] = []
        self.wait_calls = self.set_calls = 0

    def _lock_or_fail(self, op: str) -> None:
        if not self._lock.acquire(blocking=False):
            self.reentrant_calls.append(op)
            raise AssertionError(f"reentrant Event.{op}() while Event lock is held")

    def is_set(self) -> bool:
        self._lock_or_fail("is_set")
        try:
            return self._flag
        finally:
            self._lock.release()

    def set(self) -> None:
        self._lock_or_fail("set")
        try:
            self.set_calls += 1
            self._flag = True
            if self._on_set_locked is not None:
                cb, self._on_set_locked = self._on_set_locked, None
                cb()
        finally:
            self._lock.release()

    def wait(self, timeout: float | None = None) -> bool:
        self._lock_or_fail("wait")
        try:
            self.wait_calls += 1
            if self.wait_calls > self._max_waits:
                raise AssertionError(f"Event.wait() exceeded bound ({self._max_waits})")
            if self._on_wait_locked is not None:
                cb, self._on_wait_locked = self._on_wait_locked, None
                cb()
            return self._flag
        finally:
            self._lock.release()


def _start_signal_helper(holder: dict[str, object], wait_fn) -> threading.Thread:
    def _run() -> None:
        wait_fn()
        fn = holder["registered"].get(signal.SIGINT)
        if callable(fn):
            fn(signal.SIGINT, None)

    t = threading.Thread(target=_run, daemon=True)
    return t


class _BaseServeTest(unittest.TestCase):
    _prefix = "rec-cli-"

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix=self._prefix)
        self.state_dir, self.runtime_dir = os.path.join(self._tmp.name, "state"), os.path.join(self._tmp.name, "runtime")
        self.serve_argv = ["--state-dir", self.state_dir, "--runtime-dir", self.runtime_dir]

    def tearDown(self) -> None:
        self._tmp.cleanup()


class TestLocalServeSignalReentrancy(_BaseServeTest):
    _prefix = "rec-sig-"

    def test_signal_handler_does_not_reenter_non_reentrant_event_lock(self) -> None:
        holder: dict[str, object] = {}

        def fire_twice() -> None:
            h_fn = holder["registered"][signal.SIGINT]
            h_fn(signal.SIGINT, None)
            h_fn(signal.SIGINT, None)

        ev, out, err = _NonReentrantEvent(on_wait_locked=fire_twice, max_waits=4), io.StringIO(), io.StringIO()
        with _serve_harness(self.state_dir, self.runtime_dir, event=ev) as h:
            holder["registered"] = h.registered
            rc = cli.run_local_serve_cli(self.serve_argv, stdout=out, stderr=err, stdin=io.StringIO())
            self.assertFalse(h.timed_out[0])
            self.assertTrue(h.rt.entered and h.rt.exited)
            self.assertEqual({sig for sig, _ in h.restored}, set(h.registered))
        self.assertEqual((rc, ev.reentrant_calls, ev.wait_calls, ev.set_calls), (cli.EXIT_OK, [], 1, 1))
        self.assertEqual(json.loads(out.getvalue().strip())["code"], "ok")

    def test_signal_during_final_event_set_cannot_deadlock(self) -> None:
        holder: dict[str, object] = {}
        fire_sig = lambda: holder["registered"][signal.SIGINT](signal.SIGINT, None)  # noqa: E731
        ev = _NonReentrantEvent(on_wait_locked=fire_sig, on_set_locked=fire_sig, max_waits=4)
        with _serve_harness(self.state_dir, self.runtime_dir, event=ev) as h:
            holder["registered"] = h.registered
            rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=io.StringIO())
            self.assertFalse(h.timed_out[0])
            self.assertTrue(h.rt.exited)
        self.assertEqual((rc, ev.reentrant_calls), (cli.EXIT_OK, []))

    def test_native_none_signal_disposition_skipped_and_partial_restore_resilient(self) -> None:
        prior_int, prior_term = object(), object()
        registered, restored = {}, []

        def fake_signal(sig_val: int, handler: object) -> object:
            if handler is None:
                raise TypeError("cannot install None signal handler")
            if handler in (prior_int, prior_term):
                restored.append((sig_val, handler))
                return registered.get(sig_val, handler)
            registered[sig_val] = handler
            return prior_int

        ev = _NonReentrantEvent(on_wait_locked=lambda: registered[signal.SIGINT](signal.SIGINT, None), max_waits=4)
        with (
            _serve_harness(self.state_dir, self.runtime_dir, event=ev, intercept_signals=False) as h,
            mock.patch.object(cli.signal, "getsignal", side_effect=lambda s: None if s == signal.SIGTERM else prior_int),
            mock.patch.object(cli.signal, "signal", side_effect=fake_signal),
        ):
            rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=io.StringIO())
            self.assertFalse(h.timed_out[0])
        self.assertEqual((rc, signal.SIGINT in registered, signal.SIGTERM in registered), (cli.EXIT_OK, True, False))
        self.assertIn((signal.SIGINT, prior_int), restored)

        prior_map = {signal.SIGINT: prior_int, signal.SIGTERM: prior_term}
        for fail_second_reg in (True, False):
            with self.subTest(fail_second_reg=fail_second_reg):
                reg2, rest2 = {}, []

                def fake_sig2(sig_val: int, handler: object, _fail=fail_second_reg, _reg=reg2, _rest=rest2) -> object:
                    if handler is prior_map.get(sig_val):
                        _rest.append(sig_val)
                        if sig_val == signal.SIGTERM:
                            raise TypeError("simulated restore failure")
                        return _reg.get(sig_val, handler)
                    if _fail and sig_val == signal.SIGTERM and _reg:
                        raise OSError("second signal unavailable")
                    _reg[sig_val] = handler
                    return prior_map.get(sig_val, prior_int)

                ev2 = _NonReentrantEvent(on_wait_locked=lambda: reg2[signal.SIGINT](signal.SIGINT, None), max_waits=4)
                with (
                    _serve_harness(self.state_dir, self.runtime_dir, event=ev2, intercept_signals=False) as h2,
                    mock.patch.object(cli.signal, "getsignal", side_effect=lambda s: prior_map.get(s, prior_int)),
                    mock.patch.object(cli.signal, "signal", side_effect=fake_sig2),
                ):
                    rc2 = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=io.StringIO())
                    self.assertFalse(h2.timed_out[0])
                self.assertEqual((rc2, signal.SIGINT in rest2, fail_second_reg or signal.SIGTERM in rest2), (cli.EXIT_OK, True, True))

    def test_signal_during_runtime_startup_skips_watcher_and_exits_cleanly(self) -> None:
        holder: dict[str, object] = {}
        with (
            _open_pipe("r", encoding="utf-8") as (inp, _w, _close_w),
            _serve_harness(
                self.state_dir, self.runtime_dir,
                on_enter=lambda: holder["registered"][signal.SIGINT](signal.SIGINT, None),
            ) as h,
            mock.patch.object(cli, "_start_clean_context_thread", wraps=cli._start_clean_context_thread) as spy,
        ):
            holder["registered"] = h.registered
            rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=inp)
            self.assertFalse(h.timed_out[0])
            self.assertTrue(h.rt.exited)
            self.assertEqual((rc, spy.call_count, _live_stdin_watchers(), inp.closed), (cli.EXIT_OK, 0, [], False))

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, "requires native Win32 or POSIX OS lock backend")
    def test_live_signal_shutdown_with_idle_stdin_pipe_exits_cleanly(self) -> None:
        stub = Path(self._tmp.name) / "sqlite_stub"
        stub.mkdir()
        (stub / "sitecustomize.py").write_text('import sqlite3\nsqlite3.sqlite_version = "3.53.1"\n', encoding="ascii")
        gil_flags = ["-X", "gil=0"] if not getattr(sys, "_is_gil_enabled", lambda: True)() else []
        cmd = [sys.executable, *gil_flags, "-B", "-m", "recursion_core._entrypoints", "local-serve", *self.serve_argv]
        kwargs: dict[str, object] = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if _NATIVE_WIN32 else {}
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=_child_env(str(stub)), **kwargs,
        )
        try:
            assert proc.stdout is not None and proc.stdin is not None
            ready_box: list[str] = []
            reader = threading.Thread(target=lambda: ready_box.append(proc.stdout.readline()), daemon=True)
            reader.start()
            reader.join(timeout=15.0)
            if reader.is_alive():
                proc.kill()
                _, err_out = proc.communicate(timeout=5.0)
                self.fail(f"local-serve timed out waiting for readiness line; stderr={err_out!r}")
            ready_line = ready_box[0] if ready_box else ""
            if not ready_line:
                _, err_out = proc.communicate(timeout=5.0)
                self.fail(err_out or "empty readiness line")
            ready = json.loads(ready_line)
            self.assertEqual(ready["code"], "ok")
            ep_path = ready["endpoint_path"]
            self.assertTrue(os.path.exists(ep_path))
            sig = signal.CTRL_BREAK_EVENT if _NATIVE_WIN32 else signal.SIGTERM
            try:
                proc.send_signal(sig)
            except OSError as exc:
                if _NATIVE_WIN32:
                    self.skipTest(f"no attached Windows console for CTRL_BREAK_EVENT: {exc}")
                raise
            rc = proc.wait(timeout=10.0)
            self.assertEqual(rc, 0, proc.stderr.read() if proc.stderr is not None else "")
            self.assertFalse(os.path.exists(ep_path))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)
            _close_quiet(proc.stdin, proc.stdout, proc.stderr)


class TestLocalServeStdinWatcherLifecycle(_BaseServeTest):
    _prefix = "rec-eof-"

    def test_idle_os_pipe_signal_shutdown_joins_watcher_and_preserves_stream(self) -> None:
        watcher_seen, holder = threading.Event(), {}
        helper = _start_signal_helper(holder, lambda: watcher_seen.set() if _wait_until(lambda: bool(_live_stdin_watchers()), timeout_s=3.0) else None)
        with _open_pipe("r", encoding="utf-8") as (inp, w_fd, close_w):
            try:
                with _serve_harness(self.state_dir, self.runtime_dir, on_enter=helper.start) as h:
                    holder["registered"] = h.registered
                    rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=inp)
                    self.assertFalse(h.timed_out[0])
                    self.assertTrue(h.rt.exited)
                helper.join(timeout=3.0)
                self.assertEqual((rc, watcher_seen.is_set(), _live_stdin_watchers(), inp.closed), (cli.EXIT_OK, True, [], False))
                os.write(w_fd, b"still-open\n")
                close_w()  # Close writer before readline() so a regression cannot block indefinitely.
                self.assertEqual(inp.readline(), "still-open\n")
            finally:
                helper.join(timeout=3.0)

    def test_signal_shutdown_preserves_prebuffered_and_split_multibyte_text_wrapper(self) -> None:
        holder: dict[str, object] = {}
        with _open_pipe("r", encoding="utf-8") as (inp, w_fd, close_w):
            os.write(w_fd, b"A\xe6\x97")
            self.assertEqual(inp.read(1), "A")
            os.write(w_fd, b"\xa5Z\n")
            helper = _start_signal_helper(holder, lambda: (_wait_until(lambda: bool(_live_stdin_watchers()), timeout_s=3.0), time.sleep(0.12)))
            with _serve_harness(self.state_dir, self.runtime_dir, on_enter=helper.start) as h:
                holder["registered"] = h.registered
                rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=inp)
                self.assertFalse(h.timed_out[0])
            helper.join(timeout=3.0)
            self.assertEqual((rc, _live_stdin_watchers()), (cli.EXIT_OK, []))
            close_w()  # Close writer before readline() so missing continuation bytes cannot hang.
            self.assertEqual(inp.readline(), "\u65e5Z\n")

    @unittest.skipUnless(_NATIVE_WIN32, "native Windows synchronous pipe reader concurrency test")
    def test_win32_concurrent_blocked_pipe_reader_does_not_block_signal_shutdown(self) -> None:
        reader_entered, reader_got, holder, err = threading.Event(), [], {}, io.StringIO()
        with _open_pipe("rb", buffering=0) as (inp, w_fd, close_w):
            r_fd = inp.fileno()
            def blocked_reader() -> None:
                reader_entered.set()
                with contextlib.suppress(OSError):
                    reader_got.append(os.read(r_fd, 1))

            reader = threading.Thread(target=blocked_reader, daemon=True)
            helper = _start_signal_helper(holder, lambda: (_wait_until(lambda: bool(_live_stdin_watchers()), timeout_s=3.0), time.sleep(0.15)))
            try:
                reader.start()
                reader_entered.wait(timeout=3.0)
                time.sleep(0.08)
                with _serve_harness(self.state_dir, self.runtime_dir, on_enter=helper.start, on_timeout=close_w) as h:
                    holder["registered"] = h.registered
                    rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=err, stdin=inp)
                    self.assertFalse(h.timed_out[0], err.getvalue())
                helper.join(timeout=3.0)
                self.assertEqual((rc, err.getvalue(), _live_stdin_watchers()), (cli.EXIT_OK, "", []))
                self.assertTrue(reader.is_alive())
                os.write(w_fd, b"k")
                reader.join(timeout=3.0)
                self.assertEqual(reader_got, [b"k"])
            finally:
                close_w()
                reader.join(timeout=3.0)
                helper.join(timeout=3.0)

    def test_stuck_blocking_stream_watcher_surfaces_teardown_failure(self) -> None:
        release, entered, holder, err = threading.Event(), threading.Event(), {}, io.StringIO()

        class _BlockingStream:
            closed = False
            def read(self, _size: int = -1) -> bytes:
                entered.set()
                release.wait(timeout=5.0)
                return b""

        helper = _start_signal_helper(holder, lambda: entered.wait(3.0))
        try:
            with (
                _serve_harness(self.state_dir, self.runtime_dir, on_enter=helper.start, on_timeout=release.set) as h,
                mock.patch.object(cli, "_STDIN_JOIN_TIMEOUT_S", 0.05),
            ):
                holder["registered"] = h.registered
                rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=err, stdin=_BlockingStream())
                self.assertFalse(h.timed_out[0])
            helper.join(timeout=3.0)
            self.assertEqual(rc, cli.EXIT_REFUSED)
            self.assertIn("stdin_watcher_teardown_timeout", err.getvalue())
        finally:
            release.set()
            _wait_until(lambda: not _live_stdin_watchers(), timeout_s=3.0)

    def test_genuine_os_pipe_eof_after_non_utf8_bytes_shuts_down_cleanly(self) -> None:
        wrote_invalid, stayed_alive = threading.Event(), [False]
        with _open_pipe("r", encoding="ascii") as (inp, w_fd, close_w):
            def feed() -> None:
                _wait_until(lambda: bool(_live_stdin_watchers()), timeout_s=3.0)
                os.write(w_fd, b"\xff\xfe\x80\x81")
                wrote_invalid.set()
                time.sleep(0.15)
                stayed_alive[0] = bool(_live_stdin_watchers())
                close_w()

            feeder = threading.Thread(target=feed, daemon=True)
            try:
                with _serve_harness(
                    self.state_dir, self.runtime_dir, on_enter=feeder.start, on_timeout=close_w, intercept_signals=False,
                ) as h:
                    rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=inp)
                    self.assertFalse(h.timed_out[0])
                    self.assertTrue(h.rt.exited)
                feeder.join(timeout=3.0)
                self.assertEqual((rc, wrote_invalid.is_set(), stayed_alive[0], _live_stdin_watchers()), (cli.EXIT_OK, True, True, []))
            finally:
                feeder.join(timeout=3.0)

    def test_darwin_prefers_kqueue_over_poll_and_refuses_darwin_without_kqueue(self) -> None:
        with _open_pipe("r", encoding="utf-8") as (inp, w_fd, close_w):
            os.write(w_fd, b"keep-me\n")
            calls, kq_closed = [0], [False]

            class _FakeKqueue:
                def control(self, _cl, _n, _t):
                    calls[0] += 1
                    return [types.SimpleNamespace(flags=0 if calls[0] == 1 else 0x8000)]
                def close(self) -> None: kq_closed[0] = True

            fake_sel = types.SimpleNamespace(
                poll=mock.Mock(side_effect=AssertionError("poll must not be called on darwin")),
                kqueue=_FakeKqueue, kevent=lambda fd, filter=0, flags=0: types.SimpleNamespace(ident=fd, flags=flags),
                KQ_FILTER_READ=-1, KQ_EV_ADD=1, KQ_EV_EOF=0x8000, KQ_EV_ERROR=0x4000,
            )
            darwin_sys = types.SimpleNamespace(platform="darwin", version_info=sys.version_info)
            with (
                _serve_harness(self.state_dir, self.runtime_dir, intercept_signals=False) as h,
                mock.patch.object(cli, "is_native_win32", return_value=False),
                mock.patch.object(stdin_mod, "sys", darwin_sys),
                mock.patch.dict(sys.modules, {"select": fake_sel}),
            ):
                rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=inp)
                self.assertFalse(h.timed_out[0])
            self.assertEqual((rc, calls[0], kq_closed[0], fake_sel.poll.call_count), (cli.EXIT_OK, 2, True, 0))
            close_w()
            self.assertEqual(inp.readline(), "keep-me\n")

        with _open_pipe("rb", buffering=0) as (inp2, _w2, _cw2):
            err2 = io.StringIO()
            poll_only = types.SimpleNamespace(poll=mock.Mock(side_effect=AssertionError("XNU poll must not run")))
            with (
                _serve_harness(self.state_dir, self.runtime_dir, intercept_signals=False) as h2,
                mock.patch.object(cli, "is_native_win32", return_value=False),
                mock.patch.object(stdin_mod, "sys", darwin_sys),
                mock.patch.dict(sys.modules, {"select": poll_only}),
            ):
                rc2 = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=err2, stdin=inp2)
                self.assertFalse(h2.timed_out[0])
            self.assertEqual((rc2, poll_only.poll.call_count), (cli.EXIT_REFUSED, 0))
            self.assertIn("stdin_watch_unsupported", err2.getvalue())

    def test_posix_select_only_fallback_unsupported_and_preserves_multibyte_bytes(self) -> None:
        err = io.StringIO()
        with _open_pipe("r", encoding="utf-8") as (inp, w_fd, close_w):
            os.write(w_fd, b"A\xe6\x97")
            self.assertEqual(inp.read(1), "A")
            os.write(w_fd, b"\xa5Z\n")
            select_only = types.SimpleNamespace(select=mock.Mock(side_effect=AssertionError("select must not consume")))
            with (
                _serve_harness(self.state_dir, self.runtime_dir, intercept_signals=False) as h,
                mock.patch.object(cli, "is_native_win32", return_value=False),
                mock.patch.dict(sys.modules, {"select": select_only}),
            ):
                rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=err, stdin=inp)
                self.assertFalse(h.timed_out[0])
            self.assertEqual((rc, _live_stdin_watchers()), (cli.EXIT_REFUSED, []))
            self.assertIn("stdin_watch_unsupported", err.getvalue())
            close_w()
            self.assertEqual(inp.readline(), "\u65e5Z\n")

    def test_monitoring_failures_return_refused_not_clean_eof(self) -> None:
        def _mk_poller(revents: int):
            return types.SimpleNamespace(register=lambda _fd, _m: None, poll=lambda _t: [(1, revents)], close=lambda: None)

        kq_err = lambda: types.SimpleNamespace(control=lambda _e, _n, _t: [types.SimpleNamespace(flags=0x4000)], close=lambda: None)  # noqa: E731
        for label, fake_sel, expected_err in (
            ("poll_err", types.SimpleNamespace(poll=lambda: _mk_poller(8), POLLERR=8, POLLNVAL=32, POLLHUP=16), "stdin_watch_poll_error"),
            ("poll_nval", types.SimpleNamespace(poll=lambda: _mk_poller(32), POLLERR=8, POLLNVAL=32, POLLHUP=16), "stdin_watch_poll_error"),
            ("epoll_err", types.SimpleNamespace(epoll=lambda: _mk_poller(8), EPOLLERR=8, EPOLLHUP=16), "stdin_watch_epoll_error"),
            ("kqueue_err", types.SimpleNamespace(
                kqueue=kq_err, kevent=lambda fd, filter=0, flags=0: types.SimpleNamespace(flags=flags),
                KQ_FILTER_READ=-1, KQ_EV_ADD=1, KQ_EV_EOF=0x8000, KQ_EV_ERROR=0x4000,
            ), "stdin_watch_kqueue_error"),
        ):
            with self.subTest(case=label), _open_pipe("rb", buffering=0) as (inp, _w, _cw):
                err = io.StringIO()
                linux_sys = types.SimpleNamespace(platform="linux", version_info=sys.version_info)
                with (
                    _serve_harness(self.state_dir, self.runtime_dir, intercept_signals=False) as h,
                    mock.patch.object(cli, "is_native_win32", return_value=False),
                    mock.patch.object(stdin_mod, "sys", linux_sys),
                    mock.patch.dict(sys.modules, {"select": fake_sel}),
                ):
                    rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=err, stdin=inp)
                    self.assertFalse(h.timed_out[0])
                self.assertEqual(rc, cli.EXIT_REFUSED)
                self.assertIn(expected_err, err.getvalue())

        if _NATIVE_WIN32:
            import ctypes

            class _Fn:
                def __init__(self, fn): self._fn = fn
                def __call__(self, *a): return self._fn(*a)

            for label, ft, st, ps, p_ok, p_av, expected_err in (
                ("non_pipe_type", 1, 0, 3, True, 0, "stdin_watch_not_a_pipe"),
                ("listening_state", 3, 0, 2, True, 0, "stdin_watch_pipe_state_2"),
                ("invalid_handle_ntstatus", 3, -0x3FFFFFF8, 3, False, 0, "stdin_watch_ntstatus_0xc0000008"),
                ("unsupported_nt_buffered_peek", 3, -0x3FFFFF45, 3, True, 5, "stdin_watch_unsupported"),
            ):
                with self.subTest(case=label), _open_pipe("rb", buffering=0) as (inp, _w, _cw):
                    err = io.StringIO()

                    def fake_qif(_h, _iosb, info_ptr, _sz, _cls, _st=st, _ps=ps):
                        if _st == 0:
                            ctypes.c_ulong.from_address(ctypes.addressof(info_ptr._obj) + 32).value = _ps
                        return _st

                    def fake_peek(_h, _b, _bs, _br, avail_ptr, _bl, _ok=p_ok, _av=p_av):
                        avail_ptr._obj.value = _av
                        return 1 if _ok else 0

                    k32_dll = types.SimpleNamespace(
                        GetFileType=_Fn(lambda _h, _ft=ft: _ft), WaitForSingleObject=_Fn(lambda _h, _t: 0), PeekNamedPipe=_Fn(fake_peek),
                    )
                    nt_dll = types.SimpleNamespace(NtQueryInformationFile=_Fn(fake_qif))
                    with (
                        _serve_harness(self.state_dir, self.runtime_dir, intercept_signals=False) as h,
                        mock.patch.object(ctypes, "WinDLL", side_effect=lambda name, **_kw: k32_dll if name == "kernel32" else nt_dll),
                    ):
                        rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=err, stdin=inp)
                        self.assertFalse(h.timed_out[0])
                    self.assertEqual(rc, cli.EXIT_REFUSED)
                    self.assertIn(expected_err, err.getvalue())

    def test_stdin_classification_and_custom_stream_dispatch_without_patching(self) -> None:
        reg_path = Path(self._tmp.name) / "regular.txt"
        reg_path.write_bytes(b"data")
        fake_tty = types.SimpleNamespace(closed=False, isatty=lambda: True, read=lambda _n=-1: "")
        closed_s = types.SimpleNamespace(closed=True, read=lambda _n=-1: "")
        with reg_path.open("rb") as reg_file, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            for excluded in (None, io.StringIO(), io.BytesIO(), fake_tty, closed_s, reg_file, sock):
                self.assertIsNone(cli._classify_stdin(excluded), f"must exclude {type(excluded).__name__}")

        class _RawInvalidBytesThenEof(io.RawIOBase):
            def __init__(self) -> None: self._chunks = [b"\xff\xfe", b""]
            def readable(self) -> bool: return True
            def readinto(self, buf) -> int:
                chunk = self._chunks.pop(0) if self._chunks else b""
                buf[: len(chunk)] = chunk
                return len(chunk)

        def _raiser(exc: BaseException):
            return types.SimpleNamespace(closed=False, read=lambda _n=-1: (_ for _ in ()).throw(exc))

        for label, stream in (
            ("unicode_decode_error", _raiser(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid"))),
            ("closed_value_error", _raiser(ValueError("I/O operation on closed file"))),
            ("text_wrapper_invalid_bytes", io.TextIOWrapper(_RawInvalidBytesThenEof(), encoding="ascii")),
        ):
            with self.subTest(case=label), _serve_harness(self.state_dir, self.runtime_dir, intercept_signals=False) as h:
                rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=stream)
                self.assertFalse(h.timed_out[0], label)
                self.assertEqual((rc, h.rt.exited, _live_stdin_watchers()), (cli.EXIT_OK, True, []))

        reads, holder = [0], {}
        idle = types.SimpleNamespace(closed=False, read=lambda _n=-1: (reads.__setitem__(0, reads[0] + 1), None)[1])
        helper = _start_signal_helper(holder, lambda: _wait_until(lambda: reads[0] >= 1, timeout_s=3.0))
        with _serve_harness(self.state_dir, self.runtime_dir, on_enter=helper.start) as h:
            holder["registered"] = h.registered
            rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=idle)
            self.assertFalse(h.timed_out[0])
        helper.join(timeout=3.0)
        self.assertEqual((rc, idle.closed, _live_stdin_watchers()), (cli.EXIT_OK, False, []))
        self.assertGreaterEqual(reads[0], 1)

    def test_stdin_watcher_starts_in_clean_contextvars_context(self) -> None:
        probe: contextvars.ContextVar[str] = contextvars.ContextVar("crossos_cli_watcher_probe", default="clean")
        observed: list[tuple[str, int, str]] = []
        probing = types.SimpleNamespace(
            closed=False,
            read=lambda _n=-1: (observed.append((probe.get(), len(contextvars.copy_context()), threading.current_thread().name)), b"")[1],
        )
        token = probe.set("parent-secret")
        try:
            with _serve_harness(self.state_dir, self.runtime_dir, intercept_signals=False) as h:
                rc = cli.run_local_serve_cli(self.serve_argv, stdout=io.StringIO(), stderr=io.StringIO(), stdin=probing)
                self.assertFalse(h.timed_out[0])
        finally:
            probe.reset(token)
        self.assertEqual((rc, observed, _live_stdin_watchers()), (cli.EXIT_OK, [("clean", 0, "crossos-stdin-eof")], []))


class TestDoctorAndCliOutputSafety(unittest.TestCase):
    def _sample_report(self, *, ok: bool = True, detail_suffix: str = "") -> dict[str, object]:
        path = r"C:\Users\caf" + "\u00e9" + r"\state_" + "\u03bb_\u65e5\u672c\u8a9e_\U0001f680" + detail_suffix
        return {
            "schema": "recursion.crossos_doctor.v1",
            "ok": ok,
            "checks": [
                {"id": "platform.host", "state": "ok", "detail": "native host", "data": {}},
                {"id": "host.persistence", "state": "ok" if ok else "fail",
                 "detail": f"state root verified at {path}", "data": {"resolved_state_dir": path}},
            ],
        }

    def test_doctor_text_output_cp1252_ascii_utf8_surrogateescape_and_replace(self) -> None:
        report_ok, report_fail = self._sample_report(ok=True), self._sample_report(ok=False)
        report_surr = self._sample_report(ok=True, detail_suffix="_\udc80")
        for enc, errs, rep, exp_rc, check in (
            ("cp1252", "strict", report_ok, cli.EXIT_OK, lambda b: b.decode("cp1252").count("host.persistence:") == 1 and "caf\u00e9" in b.decode("cp1252") and r"\u03bb" in b.decode("cp1252") and r"\u65e5\u672c\u8a9e" in b.decode("cp1252")),
            ("cp1252", "strict", report_fail, cli.EXIT_REFUSED, lambda b: r"\u03bb" in b.decode("cp1252")),
            ("ascii", "strict", report_ok, cli.EXIT_OK, lambda b: b.isascii() and b"caf\\xe9" in b and b"\\u03bb" in b),
            ("utf-8", "strict", report_ok, cli.EXIT_OK, lambda b: "\u03bb_\u65e5\u672c\u8a9e_\U0001f680" in b.decode("utf-8") and b"\\u03bb" not in b),
            ("utf-8", "surrogateescape", report_surr, cli.EXIT_OK, lambda b: b"_\x80\n" in b and b"\\udc80" not in b),
            ("utf-8", "strict", report_surr, cli.EXIT_OK, lambda b: "\u03bb_\u65e5\u672c\u8a9e" in b.decode("utf-8") and b"\\udc80" in b),
            ("cp1252", "replace", report_ok, cli.EXIT_OK, lambda b: b"state_?_???_?" in b),
        ):
            with self.subTest(encoding=enc, errors=errs, ok=rep["ok"]):
                raw = io.BytesIO()
                out = io.TextIOWrapper(raw, encoding=enc, errors=errs, newline="\n")
                with mock.patch("recursion_core.daemon.crossos_runtime.run_crossos_doctor", return_value=rep):
                    self.assertEqual(cli.run_local_doctor_cli([], stdout=out, stderr=io.StringIO()), exp_rc)
                out.flush()
                self.assertTrue(check(raw.getvalue()), raw.getvalue())

        sio = io.StringIO()
        with mock.patch("recursion_core.daemon.crossos_runtime.run_crossos_doctor", return_value=report_ok):
            self.assertEqual(cli.run_local_doctor_cli([], stdout=sio, stderr=io.StringIO()), cli.EXIT_OK)
        self.assertIn("\u03bb_\u65e5\u672c\u8a9e", sio.getvalue())

        chunks: list[bytes] = []
        custom_out = types.SimpleNamespace(write=lambda s: (chunks.append(s.encode("cp1252", errors="strict")), len(s))[1], flush=lambda: None)
        with mock.patch("recursion_core.daemon.crossos_runtime.run_crossos_doctor", return_value=report_ok):
            self.assertEqual(cli.run_local_doctor_cli([], stdout=custom_out, stderr=io.StringIO()), cli.EXIT_OK)
        self.assertIn(b"\\u03bb", b"".join(chunks))

    def test_broken_stdout_write_flush_compound_teardown_and_help_never_retry(self) -> None:
        class _CountingBrokenStream:
            def __init__(self, *, fail_on: str) -> None:
                self.fail_on, self.writes, self.flushes = fail_on, 0, 0
            def write(self, s: str) -> int:
                self.writes += 1
                if self.fail_on == "write":
                    raise BrokenPipeError("stdout write broken")
                return len(s)
            def flush(self) -> None:
                self.flushes += 1
                if self.fail_on == "flush":
                    raise BrokenPipeError("stdout flush broken")

        with tempfile.TemporaryDirectory(prefix="rec-bp-") as tmp:
            sdir, rdir = os.path.join(tmp, "state"), os.path.join(tmp, "runtime")
            for fail_on in ("write", "flush"):
                exp_flushes = 0 if fail_on == "write" else 1
                for exit_exc in (None, OSError("runtime teardown failed")):
                    with self.subTest(cmd="serve", fail_on=fail_on, compound=exit_exc is not None), _serve_harness(
                        sdir, rdir, on_exit_exc=exit_exc,
                    ) as h:
                        out = _CountingBrokenStream(fail_on=fail_on)
                        rc = cli.run_local_serve_cli(["--state-dir", sdir, "--runtime-dir", rdir], stdout=out, stderr=io.StringIO(), stdin=io.StringIO())
                        self.assertEqual((rc, h.rt.exited, out.writes, out.flushes), (cli.EXIT_REFUSED, True, 1, exp_flushes))
                        self.assertEqual({sig for sig, _ in h.restored}, set(h.registered))

                for argv in ([], ["--json"], ["--help"]):
                    with self.subTest(cmd="doctor", fail_on=fail_on, argv=argv):
                        out = _CountingBrokenStream(fail_on=fail_on)
                        with mock.patch("recursion_core.daemon.crossos_runtime.run_crossos_doctor", return_value=self._sample_report(ok=True)):
                            rc = cli.run_local_doctor_cli(argv, stdout=out, stderr=io.StringIO())
                        self.assertEqual((rc, out.writes, out.flushes), (cli.EXIT_REFUSED, 1, exp_flushes))

                with self.subTest(cmd="serve_help", fail_on=fail_on):
                    out = _CountingBrokenStream(fail_on=fail_on)
                    rc = cli.run_local_serve_cli(["--help"], stdout=out, stderr=io.StringIO(), stdin=io.StringIO())
                    self.assertEqual((rc, out.writes, out.flushes), (cli.EXIT_REFUSED, 1, exp_flushes))

    def test_usage_and_cli_main_errors_safe_on_cp1252(self) -> None:
        for fn in (
            lambda e: cli.run_local_doctor_cli(["--bad-\u03bb"], stdout=io.StringIO(), stderr=e),
            lambda e: cli.run_local_serve_cli(["--bad-\u03bb"], stdout=io.StringIO(), stderr=e),
        ):
            raw = io.BytesIO()
            err = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="\n")
            self.assertEqual(fn(err), cli.EXIT_USAGE)
            err.flush()
            self.assertIn(r"\u03bb", raw.getvalue().decode("cp1252"))
        raw = io.BytesIO()
        err = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="\n")
        with mock.patch.object(cli.sys, "stderr", err):
            self.assertEqual(cli.cli_main(["cmd-\u03bb"]), cli.EXIT_USAGE)
        err.flush()
        self.assertIn(r"\u03bb", raw.getvalue().decode("cp1252"))

    def test_subprocess_local_doctor_non_ascii_path_under_utf8_disabled(self) -> None:
        script = (
            "import io, sys\n"
            "from unittest import mock\n"
            "from recursion_core.daemon import _crossos_cli as cli\n"
            "path = 'C:/Users/caf\\u00e9/\\u03bb_\\u65e5\\u672c\\u8a9e/state'\n"
            "report = {'schema': 'recursion.crossos_doctor.v1', 'ok': True, 'checks': [\n"
            "    {'id': 'host.persistence', 'state': 'ok', 'detail': 'state root verified at ' + path, 'data': {}},\n"
            "]}\n"
            "raw = io.BytesIO()\n"
            "cp_out = io.TextIOWrapper(raw, encoding='cp1252', errors='strict', newline='\\n')\n"
            "with mock.patch('recursion_core.daemon.crossos_runtime.run_crossos_doctor', return_value=report):\n"
            "    rc1 = cli.run_local_doctor_cli([], stdout=cp_out, stderr=sys.stderr)\n"
            "    rc2 = cli.run_local_doctor_cli([], stdout=sys.stdout, stderr=sys.stderr)\n"
            "cp_out.flush()\n"
            "assert rc1 == 0 and rc2 == 0, (rc1, rc2)\n"
            "assert b'\\\\u03bb' in raw.getvalue(), raw.getvalue()\n"
        )
        res = subprocess.run(
            [sys.executable, "-X", "utf8=0", "-B", "-c", script],
            capture_output=True, env=_child_env(drop_pythonutf8=True), timeout=20.0,
        )
        self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", errors="replace"))
        self.assertIn(b"host.persistence: ok", res.stdout)
        self.assertNotIn(b"UnicodeEncodeError", res.stderr)


if __name__ == "__main__":
    unittest.main()
