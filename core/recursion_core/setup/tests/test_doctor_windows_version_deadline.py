"""Regression tests for deadline-bounded engine version probes in ``setup.doctor``."""

from __future__ import annotations

import contextlib
import functools
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

CORE_ROOT = Path(__file__).resolve().parents[3]
if str(CORE_ROOT) not in sys.path:
    sys.path.insert(0, str(CORE_ROOT))

from recursion_core.setup import _doctor_version, doctor  # noqa: E402

_MOD_ORIG_RUN = _doctor_version._ORIG_SUBPROCESS_RUN


class _GlobalCallableWrapper:
    def __call__(self, *args, **kwargs): return _MOD_ORIG_RUN(*args, **kwargs)


class _TwoHopCallableWrapper:
    def _hop2(self, *args, **kwargs): return _MOD_ORIG_RUN(*args, **kwargs)
    def _hop1(self, *args, **kwargs): return self._hop2(*args, **kwargs)
    def __call__(self, *args, **kwargs): return self._hop1(*args, **kwargs)


class _PrivateSlottedBase:
    __slots__ = ("__run",)
    def __init__(self, fn) -> None: self.__run = fn
    def _invoke(self, *args, **kwargs): return self.__run(*args, **kwargs)


class _PrivateSlottedChildWrapper(_PrivateSlottedBase):
    __slots__ = ()
    def __call__(self, *args, **kwargs): return self._invoke(*args, **kwargs)


class _BlockingPipe:
    """In-memory pipe whose read blocks until released, mimicking a retained descendant handle."""

    def __init__(self, release: threading.Event, initial: bytes = b"") -> None:
        self._release, self._initial, self._sent, self.closed = release, initial, False, False

    def read(self, _size: int = -1) -> bytes:
        if not self._sent and self._initial:
            self._sent = True
            return self._initial
        self._release.wait(timeout=30.0)
        return b""

    def close(self) -> None: self.closed = True


class _FailingPipe:
    def __init__(self, exc: Exception, initial: bytes = b"") -> None:
        self._exc, self._initial, self._sent, self.closed = exc, initial, False, False

    def read(self, _size: int = -1) -> bytes:
        if not self._sent and self._initial:
            self._sent = True
            return self._initial
        raise self._exc

    def close(self) -> None: self.closed = True


class _FakeHangingPopen:
    def __init__(self, release: threading.Event, *, fail_initial_wait: bool = True, fast_rc: int = 0,
                 pid: int | None = None, handle: int | None = None) -> None:
        self._fail_initial_wait, self._fast_rc = fail_initial_wait, fast_rc
        self.stdout, self.stderr = _BlockingPipe(release, b"partial-output\n"), _BlockingPipe(release)
        self.returncode: int | None = None
        self.killed, self.wait_timeouts, self.communicate_calls = 0, [], []
        self.pid = pid
        if handle is not None:
            self._handle = handle

    def communicate(self, *args, **kwargs):
        self.communicate_calls.append((args, kwargs))
        raise AssertionError("unbounded communicate() must not be invoked by bounded probe")

    def poll(self): return self.returncode

    def wait(self, timeout=None):
        self.wait_timeouts.append(timeout)
        if timeout is None: raise AssertionError("unbounded wait(timeout=None) must not be called")
        if self._fail_initial_wait and self.killed == 0: raise subprocess.TimeoutExpired(["engine", "--version"], timeout)
        self.returncode = -9 if self.killed else self._fast_rc
        return self.returncode

    def kill(self) -> None: self.killed += 1; self.returncode = -9


class _FakeStaticPopen:
    def __init__(self, rc: int, stdout: bytes = b"", stderr: bytes = b"") -> None:
        self.stdout, self.stderr, self.returncode, self._rc, self.killed = io.BytesIO(stdout), io.BytesIO(stderr), None, rc, 0

    def poll(self): return self.returncode

    def wait(self, timeout=None):
        if timeout is None: raise AssertionError("unbounded wait(timeout=None) must not be called")
        self.returncode = self._rc
        return self._rc

    def kill(self) -> None: self.killed += 1; self.returncode = -9


@contextlib.contextmanager
def _forbid_host_signals():
    with contextlib.ExitStack() as stack:
        def boom(*args, **kwargs):
            raise AssertionError(f"fake Popen must never signal host PIDs: {args!r} {kwargs!r}")
        if hasattr(os, "killpg"):
            stack.enter_context(mock.patch.object(os, "killpg", side_effect=boom))
        if hasattr(os, "kill"):
            stack.enter_context(mock.patch.object(os, "kill", side_effect=boom))
        yield


def _posix_is_zombie(pid: int) -> bool:
    proc_stat = Path(f"/proc/{pid}/stat")
    if proc_stat.is_file():
        try:
            text = proc_stat.read_text(encoding="ascii", errors="replace")
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return text.rsplit(")", 1)[-1].lstrip().startswith("Z")
    try:
        done = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, check=False, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    if done.returncode != 0:
        return False
    stat_text = done.stdout.strip()
    return bool(stat_text) and stat_text.startswith("Z")


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt" and os.sep == "\\":
        import ctypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes, k32.OpenProcess.restype = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p
        k32.WaitForSingleObject.argtypes, k32.WaitForSingleObject.restype = [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32
        k32.CloseHandle.argtypes, k32.CloseHandle.restype = [ctypes.c_void_p], ctypes.c_int
        handle = k32.OpenProcess(0x00100000, 0, pid)
        if not handle:
            err = ctypes.get_last_error()
            if err == 87:
                return False
            if err == 5:
                return True
            raise OSError(f"OpenProcess({pid}) failed with WinError {err}")
        try:
            wait_rc = k32.WaitForSingleObject(handle, 0)
            if wait_rc == 0x00000102:
                return True
            if wait_rc == 0:
                return False
            raise OSError(f"WaitForSingleObject({pid}) failed with {wait_rc:#x}")
        finally:
            k32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return not _posix_is_zombie(pid)


def _force_kill_pid(pid: int) -> None:
    try:
        if not _pid_alive(pid):
            return
    except OSError:
        return
    if os.name == "nt" and os.sep == "\\":
        import ctypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes, k32.OpenProcess.restype = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p
        k32.TerminateProcess.argtypes, k32.TerminateProcess.restype = [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int
        k32.CloseHandle.argtypes, k32.CloseHandle.restype = [ctypes.c_void_p], ctypes.c_int
        handle = k32.OpenProcess(0x0001, 0, pid)
        if handle:
            try:
                k32.TerminateProcess(handle, 1)
            finally:
                k32.CloseHandle(handle)
    else:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)


def _write_grandchild_helper(tmp: str) -> tuple[Path, Path]:
    win_real = os.name == "nt" and os.sep == "\\"
    helper = Path(tmp) / ("slow_engine.cmd" if win_real else "slow_engine.sh")
    grandchild_py, state_file = Path(tmp) / "child_spawn.py", Path(tmp) / "spawn_state.json"
    grandchild_py.write_text(
        "import json, os, subprocess, sys, time\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15.0)'], close_fds=False)\n"
        f"tmp_p, dst_p = {str(state_file) + '.tmp'!r}, {str(state_file)!r}\n"
        "with open(tmp_p, 'w', encoding='ascii') as fh:\n"
        "    json.dump({'cwd': os.getcwd(), 'child': os.getpid(), 'grandchild': gc.pid}, fh)\n"
        "    fh.flush()\n"
        "os.replace(tmp_p, dst_p)\n"
        "print('booting', flush=True)\n"
        "time.sleep(15.0)\n",
        encoding="ascii",
    )
    if win_real:
        helper.write_text(f'@echo off\r\n"{sys.executable}" -X utf8 -B "{grandchild_py}"\r\n', encoding="ascii")
    else:
        helper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -X utf8 -B "{grandchild_py}"\n', encoding="ascii")
        os.chmod(helper, 0o700)
    return helper, state_file


class DoctorVersionDeadlineTests(unittest.TestCase):
    def test_timeout_and_stuck_descendant_pipe_return_bounded_unknown_and_never_signal_fake_pid(self) -> None:
        for fail_wait, engine in ((True, "codex"), (False, "claude_code")):
            with self.subTest(fail_wait=fail_wait), _forbid_host_signals():
                release = threading.Event()
                self.addCleanup(release.set)
                fake_proc = _FakeHangingPopen(release, fail_initial_wait=fail_wait, fast_rc=0, pid=4242)
                seen_cwd: list[str] = []
                t0 = time.monotonic()
                with (
                    mock.patch.object(doctor, "_VERSION_TIMEOUT_S", 0.15),
                    mock.patch.object(doctor, "_VERSION_REAP_S", 0.2),
                    mock.patch.object(subprocess, "Popen", side_effect=lambda cmd, **kw: (seen_cwd.append(kw["cwd"]), fake_proc)[1]),
                ):
                    row = doctor._version(engine, f"/opt/bin/{engine}")
                self.assertLess(time.monotonic() - t0, 2.0)
                self.assertEqual((row["state"], row["subject"], row["fix"]), ("unknown", engine, doctor._ENGINE_NEXT))
                self.assertIn("timed out", row["detail"])
                self.assertEqual(fake_proc.communicate_calls, [])
                self.assertTrue(fake_proc.stdout.closed and fake_proc.stderr.closed)
                self.assertEqual(len(seen_cwd), 1)
                self.assertFalse(os.path.exists(seen_cwd[0]))
                if fail_wait:
                    self.assertEqual(fake_proc.killed, 1)
                    self.assertTrue(all(t is not None for t in fake_proc.wait_timeouts))

    def test_mock_spec_popen_never_verifies_pgid_and_forwarding_factory_keeps_posix_session(self) -> None:
        spec_mock = mock.Mock(spec=subprocess.Popen)
        spec_mock._child_created = True
        spec_mock.pid = 4242
        self.assertIsNone(_doctor_version._verified_posix_pgid(spec_mock))

        seen_kwargs: list[dict[str, object]] = []
        release = threading.Event()
        self.addCleanup(release.set)
        fake_proc = _FakeHangingPopen(release, fail_initial_wait=True, pid=4242)

        def forwarding_factory(cmd, **kwargs):
            seen_kwargs.append(kwargs)
            return fake_proc

        with (
            _forbid_host_signals(),
            mock.patch.object(doctor, "_windows_paths", return_value=False),
            mock.patch.object(subprocess, "_mswindows", False, create=True),
            mock.patch.object(doctor, "_VERSION_TIMEOUT_S", 0.1),
            mock.patch.object(subprocess, "Popen", forwarding_factory),
        ):
            row = doctor._version("codex", "/opt/bin/codex")
        self.assertEqual(row["state"], "unknown")
        self.assertTrue(seen_kwargs and seen_kwargs[0].get("start_new_session") is True)

    def test_real_subprocess_with_sleeping_grandchild_and_delayed_job_assignment_leaves_no_survivors(self) -> None:
        recorded_pids: list[int] = []
        with tempfile.TemporaryDirectory() as tmp:
            helper, state_file = _write_grandchild_helper(tmp)
            win_real = os.name == "nt" and os.sep == "\\"
            saw_early_state, assigned_jobs = [], []
            orig_assign = _doctor_version._assign_win_job

            def delayed_assign(proc, *, windows_paths: bool):
                if win_real:
                    time.sleep(0.35)
                    saw_early_state.append(state_file.exists())
                res = orig_assign(proc, windows_paths=windows_paths)
                assigned_jobs.append(res)
                return res

            try:
                t0 = time.monotonic()
                with (
                    mock.patch.object(doctor, "_VERSION_TIMEOUT_S", 2.5),
                    mock.patch.object(doctor, "_VERSION_REAP_S", 0.5),
                    mock.patch.object(_doctor_version, "_assign_win_job", side_effect=delayed_assign),
                ):
                    row = doctor._version("codex", str(helper))
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 6.5, f"real grandchild probe hung for {elapsed:.3f}s")
                self.assertEqual((row["state"], row["subject"]), ("unknown", "codex"))
                self.assertIn("timed out", row["detail"])
                if win_real:
                    self.assertEqual(saw_early_state, [False], "child executed before suspended job assignment finished")
                    self.assertEqual(len(assigned_jobs), 1)
                    self.assertIsNotNone(assigned_jobs[0], "Win32 Job Object assignment unexpectedly returned None")

                self.assertTrue(state_file.is_file(), "child_spawn.py did not publish state before deadline")
                state = json.loads(state_file.read_text(encoding="ascii"))
                recorded_pids.extend((state["child"], state["grandchild"]))

                reap_deadline = time.monotonic() + 1.5
                while any(_pid_alive(pid) for pid in recorded_pids) and time.monotonic() < reap_deadline:
                    time.sleep(0.02)
                for label, pid in (("child", state["child"]), ("grandchild", state["grandchild"])):
                    self.assertFalse(_pid_alive(pid), f"{label} pid {pid} survived timeout")
                self.assertFalse(os.path.exists(state["cwd"]), f"leaked scratch dir: {state['cwd']}")
            finally:
                if state_file.is_file():
                    with contextlib.suppress(OSError, ValueError):
                        st = json.loads(state_file.read_text(encoding="ascii"))
                        for key in ("child", "grandchild"):
                            pid = st.get(key)
                            if isinstance(pid, int) and pid > 0 and pid not in recorded_pids:
                                recorded_pids.append(pid)
                for pid in recorded_pids:
                    _force_kill_pid(pid)

    def test_win_suspended_job_failure_fails_closed_without_resuming_child(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)
        fake_proc = _FakeHangingPopen(release, fail_initial_wait=True, pid=5252, handle=888)
        seen_cwd: list[str] = []
        with (
            _forbid_host_signals(),
            mock.patch.object(doctor, "_windows_paths", return_value=True),
            mock.patch.object(subprocess, "_mswindows", True, create=True),
            mock.patch.object(_doctor_version, "_is_real_popen", return_value=True),
            mock.patch.object(subprocess, "Popen", side_effect=lambda cmd, **kw: (seen_cwd.append(kw["cwd"]), fake_proc)[1]),
            mock.patch.object(_doctor_version, "_assign_win_job", return_value=None),
            mock.patch.object(_doctor_version, "_resume_win_process") as resume,
            mock.patch.object(_doctor_version, "_kill_win_tree_fallback") as tree_kill,
        ):
            row = doctor._version("codex", r"C:\bin\codex.exe")
        self.assertEqual((row["state"], row["subject"]), ("unknown", "codex"))
        self.assertIn("job object", row["detail"])
        resume.assert_not_called()
        tree_kill.assert_not_called()
        self.assertEqual(fake_proc.killed, 1)
        self.assertTrue(fake_proc.stdout.closed and fake_proc.stderr.closed)
        self.assertFalse(os.path.exists(seen_cwd[0]))

    def test_win_non_suspended_fallback_and_interrupt_teardown_invariants(self) -> None:
        for raise_ki in (False, True):
            with self.subTest(raise_ki=raise_ki), _forbid_host_signals():
                release = threading.Event()
                self.addCleanup(release.set)
                fake_proc = _FakeHangingPopen(release, fail_initial_wait=True, pid=5150, handle=777)
                events, seen_cwd = [], []

                def tree_side(pid: int) -> None:
                    events.append(f"tree:{pid}")
                    if raise_ki:
                        raise KeyboardInterrupt()

                with (
                    mock.patch.object(doctor, "_VERSION_TIMEOUT_S", 0.1),
                    mock.patch.object(doctor, "_VERSION_REAP_S", 0.1),
                    mock.patch.object(doctor, "_windows_paths", return_value=True),
                    mock.patch.object(subprocess, "Popen", side_effect=lambda cmd, **kw: (seen_cwd.append(kw["cwd"]), fake_proc)[1]),
                    mock.patch.object(_doctor_version, "_assign_win_job", return_value=("k32", 99)),
                    mock.patch.object(_doctor_version, "_kill_win_tree_fallback", side_effect=tree_side),
                    mock.patch.object(_doctor_version, "_close_win_job", side_effect=lambda ctx, *, terminate: events.append(f"job:{terminate}")),
                    mock.patch.object(_doctor_version, "_cancel_win_io", return_value=False),
                ):
                    if raise_ki:
                        with self.assertRaises(KeyboardInterrupt):
                            doctor._version("codex", r"C:\bin\codex.exe")
                    else:
                        self.assertEqual(doctor._version("codex", r"C:\bin\codex.exe")["state"], "unknown")
                self.assertEqual(events, ["tree:5150", "job:True"])
                self.assertEqual(fake_proc.killed, 1)
                self.assertTrue(fake_proc.stdout.closed and fake_proc.stderr.closed)
                self.assertFalse(os.path.exists(seen_cwd[0]))

        # (a) Drain KeyboardInterrupt/OSError while exited POSIX leader remains unreaped signals group BEFORE poll reaps it.
        for exc_cls in (KeyboardInterrupt, OSError):
            with self.subTest(unreaped_drain_exc=exc_cls.__name__), _forbid_host_signals():
                order: list[object] = []
                exited_proc = _FakeStaticPopen(0, b"", b"")
                exited_proc.poll = lambda p=exited_proc, o=order: (o.append("poll"), setattr(p, "returncode", 0), 0)[2]
                exited_proc.kill = lambda o=order: o.append("kill")
                exited_proc.wait = lambda timeout=None, o=order: (o.append("wait"), 0)[1]
                with (
                    mock.patch.object(doctor, "_windows_paths", return_value=False),
                    mock.patch.object(subprocess, "_mswindows", False, create=True),
                    mock.patch.object(subprocess, "Popen", return_value=exited_proc),
                    mock.patch.object(_doctor_version, "_verified_posix_pgid", return_value=9911),
                    mock.patch.object(_doctor_version, "_has_real_fds", return_value=True),
                    mock.patch.object(_doctor_version, "_drain_posix_pipes", side_effect=exc_cls("drain fail")),
                    mock.patch.object(_doctor_version, "_kill_posix_group", side_effect=lambda pg: order.append(("group", pg))),
                ):
                    if exc_cls is KeyboardInterrupt:
                        with self.assertRaises(KeyboardInterrupt):
                            doctor._version("codex", "/opt/bin/codex")
                    else:
                        self.assertEqual(doctor._version("codex", "/opt/bin/codex")["state"], "unknown")
                self.assertEqual(order, [("group", 9911), "poll"])
                self.assertTrue(exited_proc.stdout.closed and exited_proc.stderr.closed)

        # (a2) Reaped POSIX leader never signals PGID on post-wait decode failure or interrupted wait with populated returncode.
        for mode in ("decode_fail", "wait_interrupted_reaped"):
            with self.subTest(post_reap=mode), _forbid_host_signals():
                reaped_proc = _FakeStaticPopen(0, b"", b"")
                pg_kills: list[int] = []
                if mode == "wait_interrupted_reaped":
                    def reaped_then_ki(timeout=None, p=reaped_proc):
                        p.returncode = 0
                        raise KeyboardInterrupt()
                    reaped_proc.wait = reaped_then_ki
                def drain_bad(_proc, _dl, out_buf, _err_buf, _trunc, _mb, bad=(mode == "decode_fail")):
                    out_buf.extend(b"\xff\xfe" if bad else b"ok\n")
                    return True
                with (
                    mock.patch.object(doctor, "_windows_paths", return_value=False),
                    mock.patch.object(subprocess, "_mswindows", False, create=True),
                    mock.patch.object(_doctor_version, "version_encoding", return_value="utf-8"),
                    mock.patch.object(subprocess, "Popen", return_value=reaped_proc),
                    mock.patch.object(_doctor_version, "_verified_posix_pgid", return_value=9911),
                    mock.patch.object(_doctor_version, "_has_real_fds", return_value=True),
                    mock.patch.object(_doctor_version, "_drain_posix_pipes", side_effect=drain_bad),
                    mock.patch.object(_doctor_version, "_kill_posix_group", side_effect=pg_kills.append),
                ):
                    if mode == "wait_interrupted_reaped":
                        with self.assertRaises(KeyboardInterrupt):
                            doctor._version("codex", "/opt/bin/codex")
                    else:
                        row = doctor._version("codex", "/opt/bin/codex")
                        self.assertEqual(row["state"], "unknown")
                        self.assertIn("unreadable", row["detail"])
                self.assertEqual(pg_kills, [])
                self.assertEqual(reaped_proc.killed, 0)
                self.assertTrue(reaped_proc.stdout.closed and reaped_proc.stderr.closed)

        # (b) Cleanup-originated KeyboardInterrupt in stdout.close() still closes stderr and is never masked by stderr RuntimeError.
        for stderr_err in (False, True):
            with self.subTest(stderr_err=stderr_err), _forbid_host_signals():
                proc_sc = _FakeStaticPopen(0, b"ok\n", b"")
                done_read = False

                def read_once(_n: int = -1) -> bytes:
                    nonlocal done_read
                    if done_read:
                        return b""
                    done_read = True
                    return b"ok\n"

                proc_sc.stdout = types.SimpleNamespace(read=read_once, close=mock.Mock(side_effect=KeyboardInterrupt()))
                if stderr_err:
                    proc_sc.stderr = types.SimpleNamespace(read=lambda _n=-1: b"", close=mock.Mock(side_effect=RuntimeError("stderr fail")))
                with mock.patch.object(subprocess, "Popen", return_value=proc_sc), self.assertRaises(KeyboardInterrupt):
                    doctor._version("codex", "/opt/bin/codex")
                if stderr_err:
                    proc_sc.stderr.close.assert_called_once()
                else:
                    self.assertTrue(proc_sc.stderr.closed)

        # (c) Cleanup RuntimeError never masks an in-flight KeyboardInterrupt, and unexpected poll failure still terminates and reaps.
        with _forbid_host_signals():
            proc_mask = _FakeStaticPopen(0, b"", b"")
            proc_mask.wait = mock.Mock(side_effect=KeyboardInterrupt())
            proc_mask.poll = mock.Mock(side_effect=RuntimeError("cleanup poll crash"))
            proc_mask.kill = mock.Mock(side_effect=RuntimeError("cleanup kill crash"))
            with mock.patch.object(subprocess, "Popen", return_value=proc_mask), self.assertRaises(KeyboardInterrupt):
                doctor._version("codex", "/opt/bin/codex")
            self.assertTrue(proc_mask.stdout.closed and proc_mask.stderr.closed)

            poll_order: list[object] = []
            proc_pe = _FakeStaticPopen(0, b"", b"")
            proc_pe.poll = lambda o=poll_order: (o.append("poll"), (_ for _ in ()).throw(RuntimeError("poll boom")))[1]
            proc_pe.kill = lambda o=poll_order: o.append("kill")
            proc_pe.wait = lambda timeout=None, o=poll_order: (o.append("wait"), -9)[1]
            with (
                mock.patch.object(doctor, "_windows_paths", return_value=False),
                mock.patch.object(subprocess, "_mswindows", False, create=True),
                mock.patch.object(subprocess, "Popen", return_value=proc_pe),
                mock.patch.object(_doctor_version, "_verified_posix_pgid", return_value=9911),
                mock.patch.object(_doctor_version, "_has_real_fds", return_value=True),
                mock.patch.object(_doctor_version, "_drain_posix_pipes", side_effect=OSError("drain fail")),
                mock.patch.object(_doctor_version, "_kill_posix_group", side_effect=lambda pg: poll_order.append(("group", pg))),
            ):
                row_pe = doctor._version("codex", "/opt/bin/codex")
            self.assertEqual(row_pe["state"], "unknown")
            self.assertIn("poll boom", row_pe["detail"])
            self.assertEqual(poll_order, [("group", 9911), "poll", "kill", "wait"])
            self.assertTrue(proc_pe.stdout.closed and proc_pe.stderr.closed)

        # (d) KeyboardInterrupt in reader is_alive() during reaped Windows fallback still completes teardown and propagates interrupt.
        with _forbid_host_signals():
            reaped_win = _FakeStaticPopen(0, b"", b"")
            reaped_win.returncode, reaped_win.pid, reaped_win._handle = 0, 6160, 777
            r2_checks, win_ev = [0], []
            r1 = types.SimpleNamespace(is_alive=mock.Mock(side_effect=KeyboardInterrupt()), join=mock.Mock())
            r2 = types.SimpleNamespace(is_alive=lambda: (r2_checks.__setitem__(0, r2_checks[0] + 1), False)[1], join=mock.Mock())
            with (
                mock.patch.object(_doctor_version, "_kill_win_tree_fallback", side_effect=lambda p: win_ev.append(f"tree:{p}")),
                mock.patch.object(_doctor_version, "_close_win_job", side_effect=lambda ctx, *, terminate: win_ev.append(f"job:{terminate}")),
                mock.patch.object(_doctor_version, "_cancel_win_io", return_value=False),
                self.assertRaises(KeyboardInterrupt),
            ):
                _doctor_version._cleanup_probe(
                    reaped_win, ("k32", 99), [(r1, reaped_win.stdout), (r2, reaped_win.stderr)],
                    windows_paths=True, verified_pgid=None, completed=False, resumed=True, suspended_assigned=False, reap_timeout=0.1,
                )
            self.assertEqual(win_ev, ["tree:6160", "job:True"])
            self.assertGreaterEqual(r2_checks[0], 1)
            self.assertTrue(reaped_win.stdout.closed and reaped_win.stderr.closed)

    def test_win_job_handle_validation_and_setup_exception_cleanup(self) -> None:
        import ctypes

        unsigned_invalid = ctypes.c_void_p(-1).value
        for bad_handle in (0, -1, True, 0xFFFFFFFF, unsigned_invalid, 1 << 64):
            with self.subTest(bad_handle=bad_handle):
                with mock.patch.object(_doctor_version, "_win_kernel32", side_effect=AssertionError("must reject handle")):
                    self.assertIsNone(_doctor_version._assign_win_job(types.SimpleNamespace(_handle=bad_handle), windows_paths=True))

        for fail_at in ("set_info", "assign", "invalid_handle"):
            with self.subTest(fail_at=fail_at):
                closed: list[int] = []
                job_val = unsigned_invalid if fail_at == "invalid_handle" else 8080
                fake_k32 = types.SimpleNamespace(
                    CreateJobObjectW=lambda *_a: job_val,
                    SetInformationJobObject=(mock.Mock(side_effect=OSError("set fail")) if fail_at == "set_info" else lambda *_a: 1),
                    AssignProcessToJobObject=(mock.Mock(side_effect=OSError("assign fail")) if fail_at == "assign" else lambda *_a: 1),
                    CloseHandle=lambda h: (closed.append(h), 1)[1],
                )
                with mock.patch.object(_doctor_version, "_win_kernel32", return_value=(ctypes, fake_k32)):
                    self.assertIsNone(_doctor_version._assign_win_job(types.SimpleNamespace(_handle=123), windows_paths=True))
                self.assertEqual(closed, [] if fail_at == "invalid_handle" else [8080])

        release = threading.Event()
        self.addCleanup(release.set)
        fake_proc = _FakeHangingPopen(release, fail_initial_wait=True, pid=4242)
        seen_cwd: list[str] = []
        with (
            _forbid_host_signals(),
            mock.patch.object(subprocess, "Popen", side_effect=lambda cmd, **kw: (seen_cwd.append(kw["cwd"]), fake_proc)[1]),
            mock.patch.object(_doctor_version, "_assign_win_job", side_effect=KeyboardInterrupt()),
            self.assertRaises(KeyboardInterrupt),
        ):
            doctor._version("codex", "/opt/bin/codex")
        self.assertEqual(fake_proc.killed, 1)
        self.assertTrue(fake_proc.stdout.closed and fake_proc.stderr.closed)
        self.assertFalse(os.path.exists(seen_cwd[0]))

    def test_production_subprocess_wrappers_stay_bounded_while_runner_seam_works(self) -> None:
        orig_run = _doctor_version._ORIG_SUBPROCESS_RUN

        @functools.wraps(orig_run)
        def wrapped_run(*args, **kwargs):
            return orig_run(*args, **kwargs)

        def closure_wrapper(*args, **kwargs):
            return orig_run(*args, **kwargs)

        def default_arg_wrapper(cmd, _fn=orig_run, **kwargs):
            return _fn(cmd, **kwargs)

        def kwdefault_wrapper(*args, _fn=orig_run, **kwargs):
            return _fn(*args, **kwargs)

        class ObjWrapper:
            def __init__(self, fn):
                self._fn = fn

            def __call__(self, *args, **kwargs):
                return self._fn(*args, **kwargs)

        for label, wrapper in (
            ("functools_wraps", wrapped_run),
            ("closure", closure_wrapper),
            ("default_arg", default_arg_wrapper),
            ("kwdefault_arg", kwdefault_wrapper),
            ("callable_obj", ObjWrapper(orig_run)),
            ("global_callable_obj", _GlobalCallableWrapper()),
            ("two_hop_callable_obj", _TwoHopCallableWrapper()),
            ("private_mangled_slot", _PrivateSlottedChildWrapper(orig_run)),
            ("bound_method", _TwoHopCallableWrapper().__call__),
            ("partial", functools.partial(lambda fn, *a, **kw: fn(*a, **kw), orig_run)),
            ("mock_wraps", mock.MagicMock(wraps=orig_run)),
            ("spec_mock_wraps", mock.MagicMock(spec=orig_run, wraps=orig_run)),
            ("autospec_side_effect", mock.create_autospec(orig_run, side_effect=orig_run)),
        ):
            with self.subTest(wrapper=label):
                with (
                    mock.patch.object(subprocess, "run", wrapper),
                    mock.patch.object(_doctor_version, "run_version_bounded", return_value=(0, "bounded 1.0\n", "")) as bnd,
                ):
                    row = doctor._version("codex", "/opt/bin/codex")
                self.assertEqual((row["state"], row["detail"]), ("ok", "bounded 1.0"))
                bnd.assert_called_once()

        # Non-wrapping spec/autospec mocks and attribute-name test doubles must keep using patched subprocess.run.
        done_double = subprocess.CompletedProcess(["/opt/bin/codex", "--version"], 0, "double 3.0\n", "")
        stub = types.SimpleNamespace(run=mock.Mock(return_value=done_double))
        attr_ns: dict[str, object] = {"run": orig_run, "stub": stub}
        exec("def fake_attr_run(cmd, **kwargs):\n    return stub.run(cmd, **kwargs)\n", attr_ns)
        for label, double in (
            ("spec_mock_return", mock.Mock(spec=orig_run, return_value=done_double)),
            ("autospec_return", mock.create_autospec(orig_run, return_value=done_double)),
            ("attr_load_with_global_run", attr_ns["fake_attr_run"]),
        ):
            with self.subTest(non_delegate=label):
                with (
                    mock.patch.object(subprocess, "run", double),
                    mock.patch.object(_doctor_version, "run_version_bounded", side_effect=AssertionError("must use patched double")),
                ):
                    row = doctor._version("codex", "/opt/bin/codex")
                self.assertEqual((row["state"], row["detail"]), ("ok", "double 3.0"))
        stub.run.assert_called_once()

        called: list[list[str]] = []
        with mock.patch.object(doctor, "_VERSION_RUNNER", lambda cmd, **kw: (called.append(cmd), (0, "seam 2.0\n", ""))[1]):
            row = doctor._version("codex", "/opt/bin/codex")
        self.assertEqual((row["state"], row["detail"]), ("ok", "seam 2.0"))
        self.assertEqual(called, [["/opt/bin/codex", "--version"]])

    def test_default_locale_without_utf8_mode_avoids_lookup_error(self) -> None:
        env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONUTF8"}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(CORE_ROOT)
        code = (
            "import json, sys\n"
            "from recursion_core.setup import _doctor_version, doctor\n"
            "assert not sys.flags.utf8_mode\n"
            "buf, trunc = bytearray(), [False]\n"
            "_doctor_version.append_bounded(buf, 'hi', trunc, 0)\n"
            "assert bytes(buf) == b'hi'\n"
            "assert _doctor_version.decode_version_output(b'tool 1.2.3\\r\\n', False) == 'tool 1.2.3\\n'\n"
            "row = doctor._version('codex', sys.executable)\n"
            "print(json.dumps(row))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-X", "utf8=0", "-B", "-c", code],
            env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        row = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual((row["state"], row["subject"], row["fix"]), ("ok", "codex", None))
        self.assertIn("Python", row["detail"])

    def test_normal_truncated_malformed_and_pipe_read_error_paths(self) -> None:
        live_row = doctor._version("codex", sys.executable)
        self.assertEqual((live_row["state"], live_row["subject"], live_row["fix"]), ("ok", "codex", None))
        self.assertIn("Python", live_row["detail"])

        with _forbid_host_signals():
            with mock.patch.object(subprocess, "Popen", return_value=_FakeStaticPopen(0, b"", b"tool 2.3.4\r\nextra\r\n")):
                row_err = doctor._version("pi", "/opt/bin/pi")
            self.assertEqual((row_err["state"], row_err["detail"], row_err["fix"]), ("ok", "tool 2.3.4", None))

            with mock.patch.object(subprocess, "Popen", return_value=_FakeStaticPopen(7, b"ignored\n", b"")):
                row_nz = doctor._version("pi", "/opt/bin/pi")
            self.assertEqual(row_nz["state"], "unknown")
            self.assertIn("exited 7", row_nz["detail"])

            with (
                mock.patch.object(_doctor_version, "version_encoding", return_value="utf-8"),
                mock.patch.object(subprocess, "Popen", return_value=_FakeStaticPopen(0, b"\x81\x8d\x8f\xff\xfe", b"")),
            ):
                row_bad = doctor._version("pi", "/opt/bin/pi")
            self.assertEqual(row_bad["state"], "unknown")
            self.assertIn("unreadable", row_bad["detail"])

            # Truncated buffer ending in invalid byte 0xff must fail strict decoding, not trim silently.
            for bad_trunc in (b"a" * 65535 + b"\xff" + b"extra", b"v1.0\n" + b"a" * 65530 + b"\xff" + b"extra"):
                with (
                    self.subTest(bad_trunc=bad_trunc[:10]),
                    mock.patch.object(_doctor_version, "version_encoding", return_value="utf-8"),
                    mock.patch.object(subprocess, "Popen", return_value=_FakeStaticPopen(0, bad_trunc, b"")),
                ):
                    row_tb = doctor._version("pi", "/opt/bin/pi")
                self.assertEqual(row_tb["state"], "unknown")
                self.assertIn("unreadable", row_tb["detail"])

            # Genuine mid-character UTF-8 splits (1-of-3 and 2-of-3 bytes at 65536) still decode cleanly.
            for pad in (65521, 65522):
                payload = ("engine 9.9.9\n" + ("a" * pad) + ("\u2014" * 20)).encode("utf-8")
                with self.assertRaises(UnicodeDecodeError):
                    payload[:65536].decode("utf-8")
                with (
                    self.subTest(pad=pad),
                    mock.patch.object(_doctor_version, "version_encoding", return_value="utf-8"),
                    mock.patch.object(subprocess, "Popen", return_value=_FakeStaticPopen(0, payload, b"")),
                ):
                    row_big = doctor._version("hermes", "/opt/bin/hermes")
                self.assertEqual((row_big["state"], row_big["detail"]), ("ok", "engine 9.9.9"))

            # Pipe read OSError or unexpected RuntimeError on zero-exit child returns unknown, never false ok.
            for exc in (OSError("pipe read failed"), RuntimeError("reader crash")):
                with self.subTest(read_exc=type(exc).__name__):
                    fail_proc = _FakeStaticPopen(0, b"", b"")
                    fail_proc.stdout = _FailingPipe(exc, initial=b"partial\n")
                    with mock.patch.object(subprocess, "Popen", return_value=fail_proc):
                        row_io = doctor._version("pi", "/opt/bin/pi")
                    self.assertEqual(row_io["state"], "unknown")
                    self.assertIn(str(exc), row_io["detail"])

            with mock.patch.object(subprocess, "Popen", side_effect=FileNotFoundError("no such binary")):
                row_nf = doctor._version("pi", "/opt/bin/pi")
            self.assertEqual((row_nf["state"], row_nf["fix"]), ("unknown", None))
            self.assertIn("FileNotFoundError", row_nf["detail"])

        # Failed ps fallback must fail safe (report alive rather than falsely claiming exit).
        with (
            mock.patch.object(os, "name", "posix"),
            mock.patch.object(os, "kill", return_value=None),
            mock.patch.object(Path, "is_file", return_value=False),
            mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(["ps"], 1, stdout="", stderr="err")),
        ):
            self.assertFalse(_posix_is_zombie(999999))
            self.assertTrue(_pid_alive(999999))

        self.assertNotIn("README.md", doctor._VERIFY_STEP)
        self.assertNotIn("csl-recursion[plugins]", doctor._VERIFY_STEP)
        self.assertIn("cryptography>=50.0.2", doctor._VERIFY_STEP)

    @unittest.skipIf(os.name == "nt", "POSIX selector pipe error path")
    def test_posix_selector_pipe_oserror_propagates_as_unknown(self) -> None:
        r_fd, w_fd = os.pipe()
        os.write(w_fd, b"v1.0\n")
        os.close(w_fd)
        r_stream = os.fdopen(r_fd, "rb", buffering=0)
        self.addCleanup(lambda: not r_stream.closed and r_stream.close())
        fake_proc = _FakeStaticPopen(0, b"", b"")
        fake_proc.stdout, fake_proc.stderr = r_stream, None
        with (
            _forbid_host_signals(),
            mock.patch.object(subprocess, "Popen", return_value=fake_proc),
            mock.patch.object(os, "read", side_effect=OSError("eio read error")),
        ):
            row = doctor._version("codex", "/opt/bin/codex")
        self.assertEqual(row["state"], "unknown")
        self.assertIn("eio read error", row["detail"])

    def test_thread_start_failure_and_interrupt_reap_child_and_clean_scratch(self) -> None:
        with _forbid_host_signals():
            release = threading.Event()
            self.addCleanup(release.set)
            proc_rt = _FakeHangingPopen(release, fail_initial_wait=True, pid=4242)
            seen_rt: list[str] = []
            with (
                mock.patch.object(subprocess, "Popen", side_effect=lambda cmd, **kw: (seen_rt.append(kw["cwd"]), proc_rt)[1]),
                mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("thread limit")),
            ):
                row = doctor._version("codex", "/opt/bin/codex")
            self.assertEqual((row["state"], row["subject"]), ("unknown", "codex"))
            self.assertIn("RuntimeError", row["detail"])
            self.assertEqual(proc_rt.killed, 1)
            self.assertTrue(proc_rt.stdout.closed and proc_rt.stderr.closed)
            self.assertFalse(os.path.exists(seen_rt[0]))

            proc_ki = _FakeHangingPopen(release, fail_initial_wait=True, pid=4242)
            seen_ki: list[str] = []
            proc_ki.wait = lambda timeout=None: (_ for _ in ()).throw(KeyboardInterrupt()) if proc_ki.killed == 0 else -9
            with (
                mock.patch.object(subprocess, "Popen", side_effect=lambda cmd, **kw: (seen_ki.append(kw["cwd"]), proc_ki)[1]),
                self.assertRaises(KeyboardInterrupt),
            ):
                doctor._version("codex", "/opt/bin/codex")
            self.assertEqual(proc_ki.killed, 1)
            self.assertTrue(proc_ki.stdout.closed and proc_ki.stderr.closed)
            self.assertFalse(os.path.exists(seen_ki[0]))


if __name__ == "__main__":
    unittest.main()
