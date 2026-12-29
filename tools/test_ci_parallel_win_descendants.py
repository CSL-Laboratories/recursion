#!/usr/bin/env python3
"""Regression tests for Windows Job Object descendant containment, POSIX killpg guards, and output buffering."""
from __future__ import annotations

import contextlib
import ctypes
import gc
import importlib.util
import io
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ci_parallel = _load("_ci_parallel", HERE / "_ci_parallel.py")
ci_gate = _load("ci_gate", HERE / "ci_gate.py")


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


if sys.platform == "win32":
    from ctypes.wintypes import BOOL, DWORD, FILETIME, HANDLE, UINT

    _SYNCHRONIZE = 0x00100000
    _PROCESS_TERMINATE = 0x0001
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _STILL_ACTIVE = 259
    _WAIT_OBJECT_0 = 0
    _ERROR_INVALID_PARAMETER = 87
    _TEST_K32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _TEST_K32.OpenProcess.argtypes = (DWORD, BOOL, DWORD)
    _TEST_K32.OpenProcess.restype = HANDLE
    _TEST_K32.WaitForSingleObject.argtypes = (HANDLE, DWORD)
    _TEST_K32.WaitForSingleObject.restype = DWORD
    _TEST_K32.GetExitCodeProcess.argtypes = (HANDLE, ctypes.POINTER(DWORD))
    _TEST_K32.GetExitCodeProcess.restype = BOOL
    _TEST_K32.GetProcessTimes.argtypes = (
        HANDLE, ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),
    )
    _TEST_K32.GetProcessTimes.restype = BOOL
    _TEST_K32.GetSystemTimePreciseAsFileTime.argtypes = (ctypes.POINTER(FILETIME),)
    _TEST_K32.GetSystemTimePreciseAsFileTime.restype = None
    _TEST_K32.TerminateProcess.argtypes = (HANDLE, UINT)
    _TEST_K32.TerminateProcess.restype = BOOL
    _TEST_K32.CloseHandle.argtypes = (HANDLE,)
    _TEST_K32.CloseHandle.restype = BOOL


def _ft_int(ft: FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def _win_now_filetime() -> int:
    ft = FILETIME()
    _TEST_K32.GetSystemTimePreciseAsFileTime(ctypes.byref(ft))
    return _ft_int(ft)


def _win_proc_creation_ft(handle: int) -> int:
    ct, et, kt, ut = FILETIME(), FILETIME(), FILETIME(), FILETIME()
    if not _TEST_K32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
        raise OSError(ctypes.get_last_error(), "GetProcessTimes failed")
    return _ft_int(ct)


def _win_open_proc(pid: int) -> int:
    access = _SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION | _PROCESS_TERMINATE
    handle = _TEST_K32.OpenProcess(access, False, int(pid))
    if not handle or handle == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_last_error(), f"OpenProcess({pid}) failed")
    return int(handle)


def _win_still_active(handle: int) -> bool:
    code = DWORD(0)
    if not _TEST_K32.GetExitCodeProcess(handle, ctypes.byref(code)):
        raise OSError(ctypes.get_last_error(), "GetExitCodeProcess failed")
    return code.value == _STILL_ACTIVE


def _win_cleanup_handle(handle: int) -> None:
    try:
        if _TEST_K32.WaitForSingleObject(handle, 0) != _WAIT_OBJECT_0:
            _TEST_K32.TerminateProcess(handle, 1)
            _TEST_K32.WaitForSingleObject(handle, 2000)
    finally:
        _TEST_K32.CloseHandle(handle)


def _win_confirm_pid_terminated(
    pid: int, *, expected_creation_ft: int | None = None, max_creation_ft: int | None = None, timeout_ms: int = 3000
) -> None:
    access = _SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION | _PROCESS_TERMINATE
    handle = _TEST_K32.OpenProcess(access, False, int(pid))
    if not handle or handle == ctypes.c_void_p(-1).value:
        err = ctypes.get_last_error()
        if err == _ERROR_INVALID_PARAMETER:
            return
        raise OSError(err, f"OpenProcess({pid}) failed unexpectedly")
    h = int(handle)
    verified = False
    try:
        if expected_creation_ft is not None and _win_proc_creation_ft(h) != expected_creation_ft:
            return
        if max_creation_ft is not None and _win_proc_creation_ft(h) > max_creation_ft:
            return
        verified = True
        wait_rc = _TEST_K32.WaitForSingleObject(h, timeout_ms)
        if wait_rc != _WAIT_OBJECT_0:
            raise AssertionError(f"process pid={pid} still running (wait_rc={wait_rc})")
        if _win_still_active(h):
            raise AssertionError(f"process pid={pid} still reports STILL_ACTIVE")
    finally:
        if verified:
            _win_cleanup_handle(h)
        else:
            _TEST_K32.CloseHandle(h)


class WindowsDescendantContainmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Path(tempfile.mkdtemp(prefix="ci-win-desc-"))
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)

    def _exec_step(self, rel: str, *, timeout: int = 20) -> ci_parallel.StepOutcome:
        step = ci_parallel.StepSpec(rel, "test", rel, count=False, serial=False)
        return ci_parallel.execute_test_subprocess(
            step, root=self.repo, timeout=timeout, has_script_entry=ci_gate.has_script_entry,
            unittest_runner=ci_gate.UNITTEST_FILE_RUNNER, counted_module_name=ci_gate.counted_module_name,
            read_counts=ci_gate.read_counts, core_root=ci_gate.CORE_ROOT,
        )

    def _pin_grandchild_and_release(
        self, pid_file: Path, go_file: Path, holder: list[int], errors: list[BaseException]
    ) -> None:
        try:
            deadline = time.monotonic() + 10.0
            while not pid_file.is_file() and time.monotonic() < deadline:
                time.sleep(0.02)
            if not pid_file.is_file():
                raise AssertionError("tracked child never wrote grandchild pid file")
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
            handle = _win_open_proc(gc_pid)
            holder.append(handle)
            if not _win_still_active(handle):
                raise AssertionError("grandchild exited before parent finished")
        except BaseException as exc:
            errors.append(exc)
        finally:
            go_file.write_text("go\n", encoding="utf-8")

    @unittest.skipUnless(sys.platform == "win32", "Windows Job Object containment test")
    def test_execute_test_subprocess_kills_grandchild_on_zero_exit(self) -> None:
        pid_file = self.repo / "gc_exec.pid"
        go_file = self.repo / "gc_exec.go"
        rel = "tools/test_spawn_gc_ok.py"
        _write(
            self.repo / rel,
            "import subprocess, sys, time, unittest\n"
            "from pathlib import Path\n"
            "class SpawnOk(unittest.TestCase):\n"
            "    def test_leaves_grandchild_and_passes(self):\n"
            "        gc = subprocess.Popen(\n"
            "            [sys.executable, '-X', 'utf8', '-B', '-c', 'import time; time.sleep(60)'],\n"
            "            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,\n"
            "        )\n"
            f"        tmp = Path({str(pid_file)!r} + '.tmp')\n"
            "        tmp.write_text(str(gc.pid), encoding='utf-8')\n"
            f"        tmp.replace(Path({str(pid_file)!r}))\n"
            f"        go = Path({str(go_file)!r})\n"
            "        deadline = time.monotonic() + 10.0\n"
            "        while not go.is_file() and time.monotonic() < deadline:\n"
            "            time.sleep(0.02)\n"
            "        print('CHILD_EXIT_ZERO_OK', flush=True)\n",
        )
        holder: list[int] = []
        errors: list[BaseException] = []
        watcher = threading.Thread(
            target=self._pin_grandchild_and_release, args=(pid_file, go_file, holder, errors), daemon=True
        )
        watcher.start()
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                outcome = self._exec_step(rel, timeout=20)
                gc.collect()
            watcher.join(timeout=5.0)
            self.assertFalse(watcher.is_alive())
            self.assertEqual(errors, [])
            self.assertIsNone(outcome.error, outcome.stderr)
            self.assertIn("CHILD_EXIT_ZERO_OK", outcome.stdout)
            self.assertEqual(len(holder), 1)
            wait_rc = _TEST_K32.WaitForSingleObject(holder[0], 3000)
            self.assertEqual(wait_rc, _WAIT_OBJECT_0, "grandchild survived successful tracked test")
            self.assertFalse(_win_still_active(holder[0]))
            res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
            self.assertEqual(res_warnings, [], [str(w.message) for w in res_warnings])
        finally:
            if not go_file.is_file():
                with contextlib.suppress(OSError):
                    go_file.write_text("go\n", encoding="utf-8")
            watcher.join(timeout=5.0)
            for handle in holder:
                _win_cleanup_handle(handle)

    @unittest.skipUnless(sys.platform == "win32", "Windows Job Object containment test")
    def test_run_bounded_tree_kills_grandchild_on_zero_exit(self) -> None:
        pid_file = self.repo / "gc_serial.pid"
        go_file = self.repo / "gc_serial.go"
        script = (
            "import subprocess, sys, time\n"
            "from pathlib import Path\n"
            "gc = subprocess.Popen(\n"
            "    [sys.executable, '-X', 'utf8', '-B', '-c', 'import time; time.sleep(60)'],\n"
            "    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,\n"
            ")\n"
            f"tmp = Path({str(pid_file)!r} + '.tmp')\n"
            "tmp.write_text(str(gc.pid), encoding='utf-8')\n"
            f"tmp.replace(Path({str(pid_file)!r}))\n"
            f"go = Path({str(go_file)!r})\n"
            "deadline = time.monotonic() + 10.0\n"
            "while not go.is_file() and time.monotonic() < deadline:\n"
            "    time.sleep(0.02)\n"
        )
        holder: list[int] = []
        errors: list[BaseException] = []
        watcher = threading.Thread(
            target=self._pin_grandchild_and_release, args=(pid_file, go_file, holder, errors), daemon=True
        )
        watcher.start()
        try:
            done = ci_parallel.run_bounded_tree(
                "serial-gc", ci_parallel.python_cmd("-c", script), self.repo, 20, None
            )
            watcher.join(timeout=5.0)
            self.assertFalse(watcher.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(done.returncode, 0)
            self.assertEqual(len(holder), 1)
            wait_rc = _TEST_K32.WaitForSingleObject(holder[0], 3000)
            self.assertEqual(wait_rc, _WAIT_OBJECT_0, "grandchild survived successful run_bounded_tree")
            self.assertFalse(_win_still_active(holder[0]))
        finally:
            if not go_file.is_file():
                with contextlib.suppress(OSError):
                    go_file.write_text("go\n", encoding="utf-8")
            watcher.join(timeout=5.0)
            for handle in holder:
                _win_cleanup_handle(handle)

    @unittest.skipUnless(sys.platform == "win32", "Windows CREATE_SUSPENDED line-1 spawn test")
    def test_immediate_line_one_grandchild_cannot_escape_job_before_assignment(self) -> None:
        pid_file = self.repo / "gc_fast.pid"
        rel = "tools/test_fast_spawn.py"
        _write(
            self.repo / rel,
            "import ctypes, subprocess, sys\n"
            "from ctypes.wintypes import BOOL, FILETIME, HANDLE\n"
            "from pathlib import Path\n"
            "gc = subprocess.Popen(\n"
            "    [sys.executable, '-X', 'utf8', '-B', '-c', 'import time; time.sleep(60)'],\n"
            "    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,\n"
            ")\n"
            "k32 = ctypes.WinDLL('kernel32', use_last_error=True)\n"
            "k32.GetProcessTimes.argtypes = (HANDLE, ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),"
            " ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME))\n"
            "k32.GetProcessTimes.restype = BOOL\n"
            "ct, et, kt, ut = FILETIME(), FILETIME(), FILETIME(), FILETIME()\n"
            "assert k32.GetProcessTimes(int(gc._handle), ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut))\n"
            "cft = (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)\n"
            f"tmp = Path({str(pid_file)!r} + '.tmp')\n"
            "tmp.write_text(f'{gc.pid} {cft}', encoding='utf-8')\n"
            f"tmp.replace(Path({str(pid_file)!r}))\n"
            "if __name__ == '__main__':\n"
            "    raise SystemExit(0)\n",
        )
        gc_pid: int | None = None
        gc_cft: int | None = None
        confirmed = False
        try:
            outcome = self._exec_step(rel, timeout=20)
            self.assertIsNone(outcome.error, outcome.stderr)
            gc_pid, gc_cft = (int(tok) for tok in pid_file.read_text(encoding="utf-8").split())
            _win_confirm_pid_terminated(gc_pid, expected_creation_ft=gc_cft, timeout_ms=3000)
            confirmed = True
        finally:
            if not confirmed:
                if gc_pid is None and pid_file.is_file():
                    with contextlib.suppress(OSError, ValueError):
                        gc_pid, gc_cft = (int(tok) for tok in pid_file.read_text(encoding="utf-8").split())
                if gc_pid is not None and gc_cft is not None:
                    with contextlib.suppress(OSError, AssertionError):
                        _win_confirm_pid_terminated(gc_pid, expected_creation_ft=gc_cft, timeout_ms=0)

    @unittest.skipUnless(sys.platform == "win32", "Windows observation error guard test")
    def test_win_observation_helpers_reject_api_errors_and_skip_recycled_pids(self) -> None:
        fake_k32 = mock.Mock()
        fake_k32.OpenProcess.return_value = 0
        fake_k32.GetExitCodeProcess.return_value = 0
        with mock.patch.dict(globals(), {"_TEST_K32": fake_k32}), \
                mock.patch.object(ctypes, "get_last_error", return_value=5):
            with self.assertRaises(OSError) as open_ctx:
                _win_confirm_pid_terminated(12345, timeout_ms=10)
            self.assertEqual(open_ctx.exception.errno, 5)
            with self.assertRaises(OSError) as code_ctx:
                _win_still_active(999)
            self.assertEqual(code_ctx.exception.errno, 5)

        # Recycled PID (expected mismatch or > max bound) closes handle cleanly without TerminateProcess.
        for kw in ({"expected_creation_ft": 100}, {"max_creation_ft": 100}):
            recycled_k32 = mock.Mock()
            recycled_k32.OpenProcess.return_value = 777

            def fake_times(_h, ct_ptr, _et, _kt, _ut):
                ct_ptr._obj.dwLowDateTime = 200
                ct_ptr._obj.dwHighDateTime = 0
                return 1

            recycled_k32.GetProcessTimes.side_effect = fake_times
            with mock.patch.dict(globals(), {"_TEST_K32": recycled_k32}):
                _win_confirm_pid_terminated(12345, timeout_ms=10, **kw)
            recycled_k32.TerminateProcess.assert_not_called()
            recycled_k32.CloseHandle.assert_called_once_with(777)

    @unittest.skipUnless(sys.platform == "win32", "Windows Job Object unit failure-path tests")
    def test_windows_job_creation_assignment_and_resume_fail_closed(self) -> None:
        class FakeHandle(int):
            def __new__(cls, raw: int):
                obj = super().__new__(cls, raw)
                obj.raw = raw
                obj.closed = 0
                return obj

            def Close(self) -> None:
                self.closed += 1

        class FakeProc:
            def __init__(self, handle: object = 777) -> None:
                self.pid = 5555
                self._handle = handle
                self.returncode: int | None = None
                self.killed = 0
                self.waited = 0

            def kill(self) -> None:
                self.killed += 1
                self.returncode = 1

            def wait(self, timeout: float | None = None) -> int:
                self.waited += 1
                return 1

        inv = ci_parallel._INVALID_HANDLE_VALUE
        expected_ext_size = 144 if ctypes.sizeof(ctypes.c_void_p) == 8 else 112
        self.assertEqual(ctypes.sizeof(ci_parallel._ExtendedLimits), expected_ext_size)

        # 1. Invalid handles from CreateJobObjectW (0 and unsigned INVALID_HANDLE_VALUE) fail before spawn.
        for bad_raw in (0, inv):
            with self.subTest(bad_raw=bad_raw):
                k32 = mock.Mock()
                k32.CreateJobObjectW.return_value = bad_raw
                fake_popen = mock.Mock()
                with mock.patch.object(ci_parallel, "_kernel32", k32), \
                        mock.patch.object(ci_parallel.subprocess, "Popen", fake_popen), \
                        mock.patch.object(ci_parallel, "_DEFAULT_POPEN", fake_popen):
                    with self.assertRaises(OSError):
                        ci_parallel._spawn_tracked_proc(["python", "-V"])
                    fake_popen.assert_not_called()

        # 2. SetInformationJobObject failure closes job and never spawns.
        handles: list[FakeHandle] = []

        def make_handle(raw: int) -> FakeHandle:
            h = FakeHandle(raw)
            handles.append(h)
            return h

        k32 = mock.Mock()
        k32.CreateJobObjectW.return_value = 101
        k32.SetInformationJobObject.return_value = 0
        fake_popen = mock.Mock()
        with mock.patch.object(ci_parallel, "_kernel32", k32), \
                mock.patch.object(ci_parallel.subprocess, "Handle", side_effect=make_handle), \
                mock.patch.object(ci_parallel.subprocess, "Popen", fake_popen), \
                mock.patch.object(ci_parallel, "_DEFAULT_POPEN", fake_popen):
            with self.assertRaises(OSError):
                ci_parallel._spawn_tracked_proc(["python", "-V"])
            fake_popen.assert_not_called()
        self.assertEqual(handles[-1].closed, 1)

        # 3. AssignProcessToJobObject failure terminates & reaps suspended child, closes job, never resumes.
        proc = FakeProc(handle=888)
        k32 = mock.Mock()
        k32.CreateJobObjectW.return_value = 102
        k32.SetInformationJobObject.return_value = 1
        k32.AssignProcessToJobObject.return_value = 0
        k32.TerminateJobObject.return_value = 1
        ntdll = mock.Mock()
        fake_popen = mock.Mock(return_value=proc)
        with mock.patch.object(ci_parallel, "_kernel32", k32), \
                mock.patch.object(ci_parallel, "_ntdll", ntdll), \
                mock.patch.object(ci_parallel.subprocess, "Handle", side_effect=make_handle), \
                mock.patch.object(ci_parallel.subprocess, "Popen", fake_popen), \
                mock.patch.object(ci_parallel, "_DEFAULT_POPEN", fake_popen):
            with self.assertRaises(OSError):
                ci_parallel._spawn_tracked_proc(["python", "-V"])
            flags = fake_popen.call_args.kwargs["creationflags"]
            self.assertTrue(flags & ci_parallel._CREATE_SUSPENDED)
            self.assertTrue(flags & subprocess.CREATE_NEW_PROCESS_GROUP)
        self.assertEqual((proc.killed, proc.waited), (1, 1))
        self.assertEqual(handles[-1].closed, 1)
        ntdll.NtResumeProcess.assert_not_called()

        # 4. NtResumeProcess failure formats unsigned NTSTATUS, terminates job, kills & reaps child, closes job.
        proc2 = FakeProc(handle=889)
        k32 = mock.Mock()
        k32.CreateJobObjectW.return_value = 103
        k32.SetInformationJobObject.return_value = 1
        k32.AssignProcessToJobObject.return_value = 1
        k32.TerminateJobObject.return_value = 1
        ntdll = mock.Mock()
        ntdll.NtResumeProcess.return_value = -1073741819
        fake_popen = mock.Mock(return_value=proc2)
        with mock.patch.object(ci_parallel, "_kernel32", k32), \
                mock.patch.object(ci_parallel, "_ntdll", ntdll), \
                mock.patch.object(ci_parallel.subprocess, "Handle", side_effect=make_handle), \
                mock.patch.object(ci_parallel.subprocess, "Popen", fake_popen), \
                mock.patch.object(ci_parallel, "_DEFAULT_POPEN", fake_popen):
            with self.assertRaisesRegex(OSError, r"0xc0000005"):
                ci_parallel._spawn_tracked_proc(["python", "-V"])
        k32.TerminateJobObject.assert_called_once_with(handles[-1], 1)
        self.assertEqual((proc2.killed, proc2.waited, handles[-1].closed), (1, 1, 1))

        # 5. Missing or INVALID_HANDLE_VALUE proc._handle fails closed and kills suspended child.
        for bad_proc_h in (None, 0, inv):
            with self.subTest(bad_proc_h=bad_proc_h):
                p_bad = FakeProc(handle=bad_proc_h)
                k32 = mock.Mock()
                k32.CreateJobObjectW.return_value = 104
                k32.SetInformationJobObject.return_value = 1
                k32.TerminateJobObject.return_value = 1
                fake_popen = mock.Mock(return_value=p_bad)
                with mock.patch.object(ci_parallel, "_kernel32", k32), \
                        mock.patch.object(ci_parallel.subprocess, "Handle", side_effect=make_handle), \
                        mock.patch.object(ci_parallel.subprocess, "Popen", fake_popen), \
                        mock.patch.object(ci_parallel, "_DEFAULT_POPEN", fake_popen):
                    with self.assertRaises(OSError):
                        ci_parallel._spawn_tracked_proc(["python", "-V"])
                self.assertEqual((p_bad.killed, p_bad.waited, handles[-1].closed), (1, 1, 1))

        # 6. BaseException (KeyboardInterrupt) during AssignProcessToJobObject or NtResumeProcess still cleans up.
        for stage in ("assign", "resume"):
            with self.subTest(interrupt_stage=stage):
                p_int = FakeProc(handle=890)
                k32 = mock.Mock()
                k32.CreateJobObjectW.return_value = 105
                k32.SetInformationJobObject.return_value = 1
                k32.TerminateJobObject.return_value = 1
                ntdll = mock.Mock()
                if stage == "assign":
                    k32.AssignProcessToJobObject.side_effect = KeyboardInterrupt("assign")
                else:
                    k32.AssignProcessToJobObject.return_value = 1
                    ntdll.NtResumeProcess.side_effect = KeyboardInterrupt("resume")
                fake_popen = mock.Mock(return_value=p_int)
                with mock.patch.object(ci_parallel, "_kernel32", k32), \
                        mock.patch.object(ci_parallel, "_ntdll", ntdll), \
                        mock.patch.object(ci_parallel.subprocess, "Handle", side_effect=make_handle), \
                        mock.patch.object(ci_parallel.subprocess, "Popen", fake_popen), \
                        mock.patch.object(ci_parallel, "_DEFAULT_POPEN", fake_popen):
                    with self.assertRaises(KeyboardInterrupt):
                        ci_parallel._spawn_tracked_proc(["python", "-V"])
                k32.TerminateJobObject.assert_called_once_with(handles[-1], 1)
                self.assertEqual((p_int.killed, p_int.waited, handles[-1].closed), (1, 1, 1))
                if stage == "assign":
                    ntdll.NtResumeProcess.assert_not_called()

        # 7. Patched subprocess.Popen (not _DEFAULT_POPEN) degrades cleanly without Job assignment error.
        mock_proc = mock.MagicMock()
        mock_proc.returncode = 0
        with mock.patch.object(ci_parallel.subprocess, "Popen", return_value=mock_proc) as patched_popen:
            tracked = ci_parallel._spawn_tracked_proc(["python", "-V"])
            self.assertIs(tracked.proc, mock_proc)
            self.assertIsNone(tracked.job)
            self.assertEqual(patched_popen.call_args.kwargs["creationflags"], subprocess.CREATE_NEW_PROCESS_GROUP)
            tracked.close()

        # 8. Patched _TrackedProc alone preserves legacy 1-argument constructor contract without TypeError.
        class LegacyTracked:
            def __init__(self, inner: object) -> None:
                self.proc = inner
                self.reaped = True

            def is_reaped(self) -> bool:
                return True

            def wait_and_reap(self, _deadline: float) -> bool:
                return True

            def kill_tree(self, *, grace: float = 0.0) -> None:
                del grace

        with mock.patch.object(ci_parallel, "_TrackedProc", LegacyTracked), \
                mock.patch.object(ci_parallel.subprocess._winapi, "CreateProcess", return_value=(401, 402, 403, 404)), \
                mock.patch.object(ci_parallel.subprocess._winapi, "CloseHandle", return_value=None), \
                mock.patch.object(ci_parallel.subprocess, "Handle", side_effect=make_handle):
            legacy = ci_parallel._spawn_tracked_proc(["python", "-V"])
            self.assertIsInstance(legacy, LegacyTracked)
            self.assertEqual(legacy.proc.pid, 403)
            legacy.proc.returncode = 0

        # 9. KeyboardInterrupt inside Popen._close_pipe_fds after CreateProcess kills, reaps, and closes child.
        seen_flags: list[int] = []

        def fake_create_process(*cp_args: object):
            seen_flags.append(int(cp_args[5]))
            return (901, 902, 903, 904)

        k32 = mock.Mock()
        k32.CreateJobObjectW.return_value = 106
        k32.SetInformationJobObject.return_value = 1
        k32.TerminateJobObject.return_value = 1
        ntdll = mock.Mock()
        with mock.patch.object(ci_parallel, "_kernel32", k32), \
                mock.patch.object(ci_parallel, "_ntdll", ntdll), \
                mock.patch.object(ci_parallel.subprocess, "Handle", side_effect=make_handle), \
                mock.patch.object(ci_parallel.subprocess._winapi, "CreateProcess", side_effect=fake_create_process), \
                mock.patch.object(ci_parallel.subprocess._winapi, "TerminateProcess", return_value=None) as term_p, \
                mock.patch.object(ci_parallel.subprocess._winapi, "WaitForSingleObject", return_value=0) as wait_p, \
                mock.patch.object(ci_parallel.subprocess._winapi, "GetExitCodeProcess", return_value=1), \
                mock.patch.object(ci_parallel.subprocess._winapi, "CloseHandle", return_value=None) as close_h, \
                mock.patch.object(subprocess.Popen, "_close_pipe_fds", side_effect=KeyboardInterrupt("pipe-close")):
            with self.assertRaises(KeyboardInterrupt):
                ci_parallel._spawn_tracked_proc(["python", "-V"])
        self.assertEqual(seen_flags, [subprocess.CREATE_NEW_PROCESS_GROUP | ci_parallel._CREATE_SUSPENDED])
        term_p.assert_called_once()
        wait_p.assert_called_once()
        close_h.assert_any_call(902)
        k32.AssignProcessToJobObject.assert_not_called()
        k32.TerminateJobObject.assert_called_once()
        ntdll.NtResumeProcess.assert_not_called()
        self.assertEqual(handles[-1].closed, 1)
        self.assertEqual(handles[-2].closed, 1)

        # 10. Real Windows suspended child interrupted in _close_pipe_fds is terminated and reaped (zero orphans).
        live_pids: list[tuple[int, int]] = []
        real_cp = subprocess._winapi.CreateProcess

        def capture_real_cp(*cp_args: object):
            hp, ht, pid, tid = real_cp(*cp_args)
            live_pids.append((pid, _win_now_filetime()))
            return hp, ht, pid, tid

        confirmed_10 = False
        try:
            with warnings.catch_warnings(record=True) as caught, \
                    mock.patch.object(subprocess._winapi, "CreateProcess", side_effect=capture_real_cp), \
                    mock.patch.object(subprocess.Popen, "_close_pipe_fds", side_effect=KeyboardInterrupt("live-pipe")):
                with self.assertRaises(KeyboardInterrupt):
                    ci_parallel._spawn_tracked_proc(
                        ci_parallel.python_cmd("-c", "import time; time.sleep(60)"), cwd=self.repo
                    )
                gc.collect()
            self.assertEqual(len(live_pids), 1)
            _win_confirm_pid_terminated(live_pids[0][0], max_creation_ft=live_pids[0][1], timeout_ms=3000)
            confirmed_10 = True
            res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
            self.assertEqual(res_warnings, [], [str(w.message) for w in res_warnings])
        finally:
            if not confirmed_10:
                for pid, bound in live_pids:
                    with contextlib.suppress(OSError, AssertionError):
                        _win_confirm_pid_terminated(pid, max_creation_ft=bound, timeout_ms=0)

        # 11. P2-1 + NIT-1 + NIT-2: unbound _handle never masks error; CreateProcess + pipe-close KI preserved; legacy close guarded.
        with mock.patch.object(ci_parallel, "_kernel32", k32), \
                mock.patch.object(ci_parallel.subprocess._winapi, "CreateProcess", return_value=(911, 912, 913, 914)), \
                mock.patch.object(ci_parallel.subprocess._winapi, "CloseHandle", return_value=None), \
                mock.patch.object(ci_parallel.subprocess, "Handle", side_effect=[make_handle(107), RuntimeError("w3-handle")]):
            with self.assertRaisesRegex(RuntimeError, "w3-handle"):
                ci_parallel._spawn_tracked_proc(["python", "-V"])

        with mock.patch.object(ci_parallel, "_kernel32", k32), \
                mock.patch.object(ci_parallel.subprocess, "Handle", side_effect=make_handle), \
                mock.patch.object(ci_parallel.subprocess._winapi, "CreateProcess", side_effect=FileNotFoundError("no-exe")), \
                mock.patch.object(subprocess.Popen, "_close_pipe_fds", side_effect=KeyboardInterrupt("ki-on-fnf")):
            with self.assertRaises(KeyboardInterrupt) as ki_ctx:
                ci_parallel._spawn_tracked_proc(["python", "-V"])
            self.assertIsInstance(ki_ctx.exception.__context__, FileNotFoundError)

        with mock.patch.object(ci_parallel, "_TrackedProc", LegacyTracked):
            ci_parallel._terminate_process_tree(FakeProc(handle=888), grace=0.0)

    @unittest.skipUnless(sys.platform == "win32", "Windows SIGINT deferral across W1/W2/W3 spawn windows")
    def test_windows_sigint_deferral_closes_w1_w2_w3_orphan_windows(self) -> None:
        real_cp = subprocess._winapi.CreateProcess
        real_handle = subprocess.Handle
        cmd = ci_parallel.python_cmd("-c", "import time; time.sleep(60)")

        for window in ("W1", "W2", "W3"):
            with self.subTest(window=window):
                spawned: list[tuple[int, int]] = []
                fired = [False]
                confirmed = False

                def wrapped_cp(*cp_args: object):
                    hp, ht, pid, tid = real_cp(*cp_args)
                    spawned.append((pid, _win_now_filetime()))
                    if window == "W1" and not fired[0]:
                        fired[0] = True
                        signal.raise_signal(signal.SIGINT)
                    return hp, ht, pid, tid

                def wrapped_handle(raw: int):
                    h = real_handle(raw)
                    if window == "W3" and spawned and not fired[0]:
                        fired[0] = True
                        signal.raise_signal(signal.SIGINT)
                    return h

                def trace_w2(frame, event, _arg):
                    if event == "call" and frame.f_code.co_name == "_close_pipe_fds" and spawned and not fired[0]:
                        fired[0] = True
                        signal.raise_signal(signal.SIGINT)
                    return trace_w2

                try:
                    with warnings.catch_warnings(record=True) as caught, \
                            mock.patch.object(subprocess._winapi, "CreateProcess", side_effect=wrapped_cp), \
                            mock.patch.object(subprocess, "Handle", side_effect=wrapped_handle):
                        prev_trace = sys.gettrace()
                        if window == "W2":
                            sys.settrace(trace_w2)
                        try:
                            with self.assertRaises(KeyboardInterrupt):
                                ci_parallel._spawn_tracked_proc(cmd, cwd=self.repo)
                        finally:
                            if window == "W2":
                                sys.settrace(prev_trace)
                        gc.collect()
                    self.assertTrue(fired[0])
                    self.assertEqual(len(spawned), 1)
                    _win_confirm_pid_terminated(spawned[0][0], max_creation_ft=spawned[0][1], timeout_ms=3000)
                    confirmed = True
                    res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
                    self.assertEqual(res_warnings, [], [str(w.message) for w in res_warnings])
                finally:
                    if not confirmed:
                        for pid, bound in spawned:
                            with contextlib.suppress(OSError, AssertionError):
                                _win_confirm_pid_terminated(pid, max_creation_ft=bound, timeout_ms=0)

        # Custom non-raising SIGINT handler is restored and invoked after spawn; SIG_IGN stays ignored.
        seen_sig: list[int] = []
        old_sig = signal.getsignal(signal.SIGINT)
        try:
            signal.signal(signal.SIGINT, lambda s, _f: seen_sig.append(s))
            with ci_parallel._defer_main_sigint():
                signal.raise_signal(signal.SIGINT)
                self.assertEqual(seen_sig, [])
            self.assertEqual(seen_sig, [signal.SIGINT])
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            with ci_parallel._defer_main_sigint():
                self.assertEqual(signal.getsignal(signal.SIGINT), signal.SIG_IGN)
            with mock.patch.object(ci_parallel.signal, "getsignal", return_value=None), \
                    mock.patch.object(ci_parallel.signal, "signal") as sig_set:
                with ci_parallel._defer_main_sigint():
                    pass
            sig_set.assert_not_called()
        finally:
            signal.signal(signal.SIGINT, old_sig)


class PosixSafetyAndOutputBudgetTests(unittest.TestCase):
    def test_posix_non_session_and_non_positive_pids_never_call_killpg(self) -> None:
        class FakeProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid
                self.returncode: int | None = None
                self.terminated = 0
                self.killed = 0

            def terminate(self) -> None:
                self.terminated += 1

            def kill(self) -> None:
                self.killed += 1

        sigkill = getattr(ci_parallel.signal, "SIGKILL", 9)
        with mock.patch.object(ci_parallel.os, "name", "posix"), \
                mock.patch.object(ci_parallel.signal, "SIGKILL", sigkill, create=True), \
                mock.patch.object(ci_parallel.os, "killpg", create=True) as killpg:
            p_no_sess = FakeProc(4321)
            tracked = ci_parallel._TrackedProc(p_no_sess, own_session=False)
            tracked.kill_tree(grace=0.0)
            tracked.close()
            killpg.assert_not_called()
            self.assertEqual((p_no_sess.terminated, p_no_sess.killed), (1, 1))

            for bad_pid in (0, -1, -42):
                p_bad = FakeProc(bad_pid)
                ci_parallel._TrackedProc(p_bad, own_session=True).kill_tree(grace=0.0)
                self.assertEqual((p_bad.terminated, p_bad.killed), (1, 1))
            killpg.assert_not_called()

    def test_parallel_output_buffering_respects_aggregate_byte_budget(self) -> None:
        steps = [ci_parallel.StepSpec(f"s{i}", "test", f"s{i}", False, False) for i in range(12)]
        release_zero = threading.Event()
        gate = ci_gate.GateRun(keep_going=True, max_red=20)
        payload = "x" * 2048
        started_before_release: list[int] = []
        lock = threading.Lock()
        hit_cap = threading.Event()

        def worker(step: ci_parallel.StepSpec, _tracker, idx: int) -> ci_parallel.StepOutcome:
            if idx == 0:
                self.assertTrue(hit_cap.wait(timeout=5.0))
                time.sleep(0.1)
                self.assertTrue(release_zero.wait(timeout=5.0))
                return ci_parallel.StepOutcome(step, f"RUN {step.key}", stdout="first\n")
            with lock:
                if not release_zero.is_set():
                    started_before_release.append(idx)
                    if len(started_before_release) >= 2:
                        hit_cap.set()
            return ci_parallel.StepOutcome(step, f"RUN {step.key}", stdout=f"{idx}:{payload}\n")

        def releaser() -> None:
            if hit_cap.wait(timeout=5.0):
                time.sleep(0.15)
                release_zero.set()

        t = threading.Thread(target=releaser, daemon=True)
        t.start()
        out = io.StringIO()
        try:
            with mock.patch.object(ci_parallel, "MAX_BUFFERED_BYTES", 4096), contextlib.redirect_stdout(out):
                ci_parallel.run_steps(
                    steps, jobs=2, gate=gate, counts_out={},
                    run_serial=lambda _s: self.fail("unexpected serial"), run_parallel=worker,
                )
        finally:
            hit_cap.set()
            release_zero.set()
            t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(gate.red, [])
        # With MAX_BUFFERED_BYTES=4096 and ~2051B/step, scheduling pauses after 2 buffered steps.
        self.assertLessEqual(len(started_before_release), 3, started_before_release)
        headers = [line for line in out.getvalue().splitlines() if line.startswith("RUN ")]
        self.assertEqual(headers, [f"RUN s{i}" for i in range(12)])

    def test_ci_gate_accounting_and_module_line_budget(self) -> None:
        self.assertIn("tools/test_ci_parallel_win_descendants.py", ci_gate.assert_tests_accounted(ROOT))
        self.assertLessEqual(len((HERE / "_ci_parallel.py").read_bytes().splitlines()), 800)


if __name__ == "__main__":
    unittest.main(verbosity=2)
