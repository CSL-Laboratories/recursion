"""Regression tests for full stdout writes, stdin fd rollback, and thread context isolation."""

from __future__ import annotations

import array
import contextvars
import errno
import gc
import io
import os
import tempfile
import threading
import unittest
import weakref
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _crossos_launcher as launcher


class _NoopDaemon:
    def __init__(self) -> None:
        self.closed = False
        self.stopped: list[str] = []

    def stop(self, rid, *, cgroup=None):
        del cgroup
        self.stopped.append(rid)


class _ScriptedSink:
    """Binary raw sink returning scripted byte counts per write()."""

    def __init__(self, steps: list[object], *, repeat: bool = False, fail_close: bool = False) -> None:
        self._steps = list(steps)
        self._repeat = repeat
        self._fail_close = fail_close
        self._idx = 0
        self.buf = bytearray()
        self.calls = 0
        self.closed = False

    def write(self, data) -> object:
        self.calls += 1
        step = self._steps[self._idx % len(self._steps)] if self._repeat else (
            self._steps[self._idx] if self._idx < len(self._steps) else len(data)
        )
        self._idx += 1
        if isinstance(step, BaseException):
            raise step
        if type(step) is int and step > 0:
            n = min(step, len(data))
            self.buf.extend(memoryview(data)[:n])
            return n
        return step

    def close(self) -> None:
        self.closed = True
        if self._fail_close:
            raise OSError(errno.EIO, "close failed")


class _OverCountSink:
    def __init__(self) -> None:
        self.calls = 0
        self.closed = False

    def write(self, data) -> int:
        self.calls += 1
        return len(data) + 1

    def close(self) -> None:
        self.closed = True


class _CountingStream:
    def __init__(self, fd: int = 101, *, closed: bool = False, close_error: BaseException | None = None) -> None:
        self._fd = fd
        self.closed = closed
        self._close_error = close_error
        self.close_calls = 0

    def fileno(self) -> int:
        return self._fd

    def close(self) -> None:
        self.close_calls += 1
        self.closed = True
        if self._close_error is not None:
            raise self._close_error


class _BlockingStdout:
    """Stdout stream that holds the reader thread until released."""

    def __init__(self, entered: threading.Event, release: threading.Event) -> None:
        self._entered = entered
        self._release = release
        self.closed = False

    def readline(self, _limit: int = -1) -> bytes:
        self._entered.set()
        self._release.wait(timeout=5.0)
        return b""

    def close(self) -> None:
        self.closed = True


class _Carrier:
    pass


class WriteAllAndStdoutRecorderTests(unittest.TestCase):
    def test_write_all_handles_short_and_complete_writes_and_releases_views(self) -> None:
        payload = b"abcdef\n0123456789\n"
        for label, steps, repeat in (
            ("one_byte", [1], True),
            ("two_bytes", [2], True),
            ("alternating", [1, 3, 2], True),
            ("complete", [len(payload)], False),
        ):
            with self.subTest(pattern=label):
                sink = _ScriptedSink(steps, repeat=repeat)
                launcher._write_all(sink, payload)
                self.assertEqual(bytes(sink.buf), payload)
                if label != "complete":
                    self.assertGreater(sink.calls, 1)

        empty_sink = _ScriptedSink([1], repeat=True)
        launcher._write_all(empty_sink, b"")
        self.assertEqual(empty_sink.calls, 0)

        # Bytearray remains resizable after normal exit and after failure (memoryview released).
        mutable = bytearray(b"abcdef")
        ok_sink = _ScriptedSink([2], repeat=True)
        launcher._write_all(ok_sink, mutable)
        self.assertEqual(bytes(ok_sink.buf), b"abcdef")
        mutable.clear()

        mutable_err = bytearray(b"abcdef")
        err_sink = _ScriptedSink([2, 0])
        caught = None
        try:
            launcher._write_all(err_sink, mutable_err)
        except OSError as exc:
            caught = exc
        self.assertIsNotNone(caught)
        self.assertEqual(caught.errno, errno.EIO)
        mutable_err.clear()

        # Caller-owned memoryview stays usable; non-byte buffer views cast cleanly.
        caller_mv = memoryview(b"hello")
        mv_sink = _ScriptedSink([2], repeat=True)
        launcher._write_all(mv_sink, caller_mv)
        self.assertEqual(bytes(mv_sink.buf), b"hello")
        self.assertEqual(bytes(caller_mv), b"hello")
        caller_mv.release()

        u16 = array.array("H", [0x0102, 0x0304])
        u16_sink = _ScriptedSink([1], repeat=True)
        launcher._write_all(u16_sink, memoryview(u16))
        self.assertEqual(bytes(u16_sink.buf), u16.tobytes())

    def test_write_all_rejects_non_progress_invalid_and_overcount_returns(self) -> None:
        for bad in (0, -1, None, True, False, "2"):
            with self.subTest(bad=bad):
                sink = _ScriptedSink([bad])
                with self.assertRaises(OSError) as ctx:
                    launcher._write_all(sink, b"abcdef\n")
                self.assertEqual(ctx.exception.errno, errno.EIO)
                self.assertEqual(sink.calls, 1)

        over = _OverCountSink()
        with self.assertRaises(OSError) as ctx:
            launcher._write_all(over, b"abc")
        self.assertEqual(ctx.exception.errno, errno.EIO)
        self.assertEqual(over.calls, 1)

        enospc = _ScriptedSink([OSError(errno.ENOSPC, "no space")])
        with self.assertRaises(OSError) as ctx:
            launcher._write_all(enospc, b"abc")
        self.assertEqual(ctx.exception.errno, errno.ENOSPC)

    def test_engine_process_records_full_lines_under_partial_writes(self) -> None:
        raw = b"abcdef\nsecond-line-payload\n"
        for label, steps, repeat in (
            ("two_bytes", [2], True),
            ("one_byte", [1], True),
            ("alternating", [1, 3, 2], True),
            ("complete", [len(raw)], False),
        ):
            with self.subTest(pattern=label):
                stdout_src = io.BytesIO(raw)
                stdout_sink = _ScriptedSink(steps, repeat=repeat)
                stderr_file = tempfile.TemporaryFile(buffering=0)
                self.addCleanup(stderr_file.close)
                fake_proc = SimpleNamespace(stdin=None, stdout=stdout_src)
                eng = launcher.CrossOSEngineProcess(
                    fake_proc,
                    daemon=_NoopDaemon(),
                    run_id=f"run-{label}",
                    cgroup=f"local-run:run-{label}",
                    stdout_file=stdout_sink,
                    stderr_file=stderr_file,
                )
                try:
                    lines: list[str] = []
                    while True:
                        line = eng.read_line(2.0)
                        if line is None:
                            break
                        lines.append(line)
                finally:
                    eng.close()
                self.assertEqual(lines, ["abcdef\n", "second-line-payload\n"])
                self.assertEqual(bytes(stdout_sink.buf), raw)
                self.assertTrue(stdout_sink.closed)
                self.assertTrue(stdout_src.closed)
                if label != "complete":
                    self.assertGreater(stdout_sink.calls, 2)

    def test_engine_process_propagates_non_progress_write_failure_without_delivering_line(self) -> None:
        for label, steps in (
            ("zero", [0]),
            ("partial_then_zero", [2, 0]),
            ("negative", [-1]),
            ("none", [None]),
            ("bool_true", [True]),
        ):
            with self.subTest(case=label):
                stdout_src = io.BytesIO(b"abcdef\nnext\n")
                stdout_sink = _ScriptedSink(steps, fail_close=True)
                stderr_file = tempfile.TemporaryFile(buffering=0)
                self.addCleanup(stderr_file.close)
                fake_proc = SimpleNamespace(stdin=None, stdout=stdout_src)
                eng = launcher.CrossOSEngineProcess(
                    fake_proc,
                    daemon=_NoopDaemon(),
                    run_id=f"run-err-{label}",
                    cgroup=f"local-run:run-err-{label}",
                    stdout_file=stdout_sink,
                    stderr_file=stderr_file,
                )
                try:
                    with self.assertRaises(OSError) as ctx:
                        eng.read_line(2.0)
                    self.assertEqual(ctx.exception.errno, errno.EIO)
                    self.assertIsNone(eng.read_line(2.0))
                finally:
                    eng.close()
                self.assertEqual(stdout_sink.calls, len(steps))
                self.assertTrue(stdout_sink.closed)
                self.assertTrue(stdout_src.closed)


class StdinFdRollbackAndContextTests(unittest.TestCase):
    def test_reader_start_failure_closes_raw_and_dup_fd_once_each(self) -> None:
        for dup_fd in (42, 0):
            with self.subTest(dup_fd=dup_fd):
                raw_stdin = _CountingStream(fd=17)
                stdout_sink = _ScriptedSink([16])
                stderr_file = tempfile.TemporaryFile(buffering=0)
                self.addCleanup(stderr_file.close)
                fake_proc = SimpleNamespace(stdin=raw_stdin, stdout=io.BytesIO(b""))
                closed_fds: list[int] = []
                with (
                    mock.patch.object(launcher.os, "dup", return_value=dup_fd) as dup_mock,
                    mock.patch.object(launcher.os, "set_inheritable"),
                    mock.patch.object(launcher.os, "close", side_effect=closed_fds.append),
                    mock.patch.object(launcher.threading.Thread, "start", side_effect=RuntimeError("no threads")),
                ):
                    with self.assertRaisesRegex(RuntimeError, "no threads"):
                        launcher.CrossOSEngineProcess(
                            fake_proc,
                            daemon=_NoopDaemon(),
                            run_id="run-start-fail",
                            cgroup="local-run:run-start-fail",
                            stdout_file=stdout_sink,
                            stderr_file=stderr_file,
                        )
                dup_mock.assert_called_once_with(17)
                self.assertEqual(raw_stdin.close_calls, 1)
                self.assertEqual(closed_fds, [dup_fd])

    def test_reader_start_failure_closes_real_os_pipe_without_fd_leak(self) -> None:
        r_fd, w_fd = os.pipe()
        self.addCleanup(os.close, r_fd)
        raw_stdin = os.fdopen(w_fd, "wb", buffering=0)
        stdout_sink = _ScriptedSink([16])
        stderr_file = tempfile.TemporaryFile(buffering=0)
        self.addCleanup(stderr_file.close)
        fake_proc = SimpleNamespace(stdin=raw_stdin, stdout=io.BytesIO(b""))
        with mock.patch.object(launcher.threading.Thread, "start", side_effect=RuntimeError("boom")):
            with self.assertRaisesRegex(RuntimeError, "boom"):
                launcher.CrossOSEngineProcess(
                    fake_proc,
                    daemon=_NoopDaemon(),
                    run_id="run-real-pipe",
                    cgroup="local-run:run-real-pipe",
                    stdout_file=stdout_sink,
                    stderr_file=stderr_file,
                )
        self.assertTrue(raw_stdin.closed)
        # EOF on read end proves both original and duplicated write fds are closed.
        self.assertEqual(os.read(r_fd, 1), b"")

    def test_post_dup_and_pre_dup_setup_failures_roll_back_cleanly(self) -> None:
        # 1. Failure after os.dup() before raw_stdin.close().
        raw_stdin = _CountingStream(fd=23)
        stderr_file = tempfile.TemporaryFile(buffering=0)
        self.addCleanup(stderr_file.close)
        fake_proc = SimpleNamespace(stdin=raw_stdin, stdout=io.BytesIO(b""))
        closed_fds: list[int] = []
        with (
            mock.patch.object(launcher.os, "dup", return_value=77),
            mock.patch.object(launcher.os, "set_inheritable", side_effect=RuntimeError("set_inh")),
            mock.patch.object(launcher.os, "close", side_effect=closed_fds.append),
        ):
            with self.assertRaisesRegex(RuntimeError, "set_inh"):
                launcher.CrossOSEngineProcess(
                    fake_proc,
                    daemon=_NoopDaemon(),
                    run_id="run-post-dup",
                    cgroup="local-run:run-post-dup",
                    stdout_file=_ScriptedSink([8]),
                    stderr_file=stderr_file,
                )
        self.assertEqual(raw_stdin.close_calls, 1)
        self.assertEqual(closed_fds, [77])

        # 2. Failure in raw_stdin.close() itself (non-OSError) does not double-close raw_stdin.
        raw_stdin2 = _CountingStream(fd=24, close_error=RuntimeError("raw_close_boom"))
        closed_fds2: list[int] = []
        with (
            mock.patch.object(launcher.os, "dup", return_value=88),
            mock.patch.object(launcher.os, "set_inheritable"),
            mock.patch.object(launcher.os, "close", side_effect=closed_fds2.append),
        ):
            with self.assertRaisesRegex(RuntimeError, "raw_close_boom"):
                launcher.CrossOSEngineProcess(
                    SimpleNamespace(stdin=raw_stdin2, stdout=io.BytesIO(b"")),
                    daemon=_NoopDaemon(),
                    run_id="run-raw-close-fail",
                    cgroup="local-run:run-raw-close-fail",
                    stdout_file=_ScriptedSink([8]),
                    stderr_file=stderr_file,
                )
        self.assertEqual(raw_stdin2.close_calls, 1)
        self.assertEqual(closed_fds2, [88])

        # 3. Failure in os.dup() closes raw_stdin once and never calls os.close().
        raw_stdin3 = _CountingStream(fd=25)
        closed_fds3: list[int] = []
        with (
            mock.patch.object(launcher.os, "dup", side_effect=OSError(errno.EMFILE, "too many files")),
            mock.patch.object(launcher.os, "close", side_effect=closed_fds3.append),
        ):
            with self.assertRaises(OSError):
                launcher.CrossOSEngineProcess(
                    SimpleNamespace(stdin=raw_stdin3, stdout=io.BytesIO(b"")),
                    daemon=_NoopDaemon(),
                    run_id="run-dup-fail",
                    cgroup="local-run:run-dup-fail",
                    stdout_file=_ScriptedSink([8]),
                    stderr_file=stderr_file,
                )
        self.assertEqual(raw_stdin3.close_calls, 1)
        self.assertEqual(closed_fds3, [])

        # 4. No stdin present: reader start failure closes no descriptors.
        closed_fds4: list[int] = []
        with (
            mock.patch.object(launcher.os, "close", side_effect=closed_fds4.append),
            mock.patch.object(launcher.threading.Thread, "start", side_effect=RuntimeError("no thr")),
        ):
            with self.assertRaisesRegex(RuntimeError, "no thr"):
                launcher.CrossOSEngineProcess(
                    SimpleNamespace(stdin=None, stdout=io.BytesIO(b"")),
                    daemon=_NoopDaemon(),
                    run_id="run-no-stdin",
                    cgroup="local-run:run-no-stdin",
                    stdout_file=_ScriptedSink([8]),
                    stderr_file=stderr_file,
                )
        self.assertEqual(closed_fds4, [])

    def test_custom_patched_thread_class_without_context_kwarg_works(self) -> None:
        raw_stdin = _CountingStream(fd=31)
        closed_fds: list[int] = []
        stderr_file = tempfile.TemporaryFile(buffering=0)
        self.addCleanup(stderr_file.close)

        class _MinimalFakeThread:
            def __init__(self, target=None, name=None, daemon=None) -> None:
                self.target = target
                self.name = name
                self.daemon = daemon

            def start(self) -> None:
                raise RuntimeError("fake_thread_boom")

        with (
            mock.patch.object(launcher.os, "dup", return_value=99),
            mock.patch.object(launcher.os, "set_inheritable"),
            mock.patch.object(launcher.os, "close", side_effect=closed_fds.append),
            mock.patch.object(launcher.threading, "Thread", _MinimalFakeThread),
        ):
            with self.assertRaisesRegex(RuntimeError, "fake_thread_boom"):
                launcher.CrossOSEngineProcess(
                    SimpleNamespace(stdin=raw_stdin, stdout=io.BytesIO(b"")),
                    daemon=_NoopDaemon(),
                    run_id="run-fake-thr",
                    cgroup="local-run:run-fake-thr",
                    stdout_file=_ScriptedSink([8]),
                    stderr_file=stderr_file,
                )
        self.assertEqual(raw_stdin.close_calls, 1)
        self.assertEqual(closed_fds, [99])

    def test_process_launcher_rolls_back_all_streams_on_reader_start_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            r_in, w_in = os.pipe()
            r_out, w_out = os.pipe()
            self.addCleanup(os.close, r_in)
            self.addCleanup(os.close, w_out)
            stdin_pipe = os.fdopen(w_in, "wb", buffering=0)
            stdout_pipe = os.fdopen(r_out, "rb", buffering=0)
            self.addCleanup(stdin_pipe.close)
            self.addCleanup(stdout_pipe.close)
            fake_proc = SimpleNamespace(pid=54321, stdin=stdin_pipe, stdout=stdout_pipe)

            class _FakeIso:
                create_time = "100"
                job_name = None
                process = fake_proc

                def claim(self):
                    return fake_proc, None, None

            class _FakeRegistry:
                def save_observation(self, *_a, **_kw) -> None:
                    return None

                def state(self, *_a, **_kw) -> None:
                    return None

            daemon = _NoopDaemon()
            daemon.registry = _FakeRegistry()
            kill_tree = SimpleNamespace(
                register=lambda _e: None,
                confirm=lambda _g, _t: True,
                unregister=lambda _g, run_id=None: None,
            )
            reconciler = SimpleNamespace(
                record_launch=lambda *_a, **_kw: None,
                _registry=daemon.registry,
            )
            starter = SimpleNamespace(
                track_active_pid=lambda _p: None,
                release_pid=lambda _p: None,
            )
            ctx = SimpleNamespace(
                run_id="run-launch-rollback",
                working_directory=tmp,
                cancelled=False,
                launches=0,
                launched=lambda _g, _p: True,
            )
            proc_launcher = launcher.CrossOSProcessLauncher(
                "custom", daemon, state, kill_tree=kill_tree, reconciler=reconciler, starter=starter,
            )
            opened_files: list[object] = []
            real_output_file = launcher._output_file

            def _track_output_file(path: Path):
                f = real_output_file(path)
                opened_files.append(f)
                return f

            old_ctx = getattr(launcher._current, "ctx", None)
            launcher._current.ctx = ctx
            try:
                with (
                    mock.patch.object(launcher, "_prepare_in_process_context"),
                    mock.patch.object(proc_launcher, "_environment", return_value={}),
                    mock.patch.object(proc_launcher, "_executable", return_value="fake-bin"),
                    mock.patch.object(launcher, "_output_file", side_effect=_track_output_file),
                    mock.patch.object(launcher, "spawn_isolated_process", return_value=_FakeIso()),
                    mock.patch.object(launcher, "_terminate_tree"),
                    mock.patch.object(launcher.threading.Thread, "start", side_effect=RuntimeError("start_err")),
                ):
                    with self.assertRaisesRegex(RuntimeError, "start_err"):
                        proc_launcher(["fake-bin"], env={})
            finally:
                launcher._current.ctx = old_ctx

            self.assertTrue(stdin_pipe.closed)
            self.assertTrue(stdout_pipe.closed)
            self.assertEqual(os.read(r_in, 1), b"")
            self.assertEqual(len(opened_files), 2)
            self.assertTrue(all(f.closed for f in opened_files))

    def test_reader_thread_does_not_retain_caller_contextvars(self) -> None:
        var: contextvars.ContextVar[object | None] = contextvars.ContextVar("launcher_ctx_probe", default=None)
        carrier = _Carrier()
        ref = weakref.ref(carrier)
        token = var.set(carrier)
        del carrier
        entered = threading.Event()
        release = threading.Event()
        stdout_src = _BlockingStdout(entered, release)
        stdout_sink = _ScriptedSink([16])
        stderr_file = tempfile.TemporaryFile(buffering=0)
        self.addCleanup(stderr_file.close)
        eng = launcher.CrossOSEngineProcess(
            SimpleNamespace(stdin=None, stdout=stdout_src),
            daemon=_NoopDaemon(),
            run_id="run-ctx-iso",
            cgroup="local-run:run-ctx-iso",
            stdout_file=stdout_sink,
            stderr_file=stderr_file,
        )
        try:
            self.assertTrue(entered.wait(timeout=3.0))
            var.reset(token)
            del token
            gc.collect()
            self.assertIsNone(ref(), "reader thread retained caller ContextVar value")
        finally:
            release.set()
            eng.close()

    def test_crossos_launcher_module_stays_within_loc_cap(self) -> None:
        src = Path(launcher.__file__).read_text(encoding="utf-8")
        self.assertLessEqual(len(src.splitlines()), 800)


if __name__ == "__main__":
    unittest.main()
