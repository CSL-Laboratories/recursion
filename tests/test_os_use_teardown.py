"""Regression tests for cross-OS isolated subprocess teardown in O5 probes."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CORE_ROOT = str(_REPO_ROOT / "core")
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from tests import _isolated_subproc
from tests._isolated_subproc import IsolatedSubprocess
from tests.test_os_use import (
    NATIVE_WIN32,
    POSIX_HOST,
    _force_kill_pid,
    _pid_alive,
    _rmtree_strict,
    _short_tempdir,
)

_GRANDCHILD_HOLD_SCRIPT = (
    "import os, pathlib, sys, time\n"
    "lock_path = pathlib.Path(sys.argv[1])\n"
    "ready_path = pathlib.Path(sys.argv[2])\n"
    "fh = lock_path.open('wb')\n"
    "fh.write(b'held')\n"
    "fh.flush()\n"
    "ready_path.write_text(str(os.getpid()), encoding='ascii')\n"
    "time.sleep(60)\n"
)

_EARLY_EXIT_PARENT_SCRIPT = (
    "import json, os, pathlib, subprocess, sys, time\n"
    "lock_path, ready_path, gc_script = sys.argv[1], sys.argv[2], sys.argv[3]\n"
    "gc = subprocess.Popen(\n"
    "    [sys.executable, '-X', 'utf8', '-B', '-c', gc_script, lock_path, ready_path],\n"
    "    stdin=subprocess.DEVNULL, stdout=None, stderr=None, close_fds=False,\n"
    ")\n"
    "deadline = time.monotonic() + 10.0\n"
    "while time.monotonic() < deadline and not pathlib.Path(ready_path).is_file():\n"
    "    time.sleep(0.01)\n"
    "if not pathlib.Path(ready_path).is_file():\n"
    "    raise SystemExit(2)\n"
    "print(json.dumps({'parent_pid': os.getpid(), 'grandchild_pid': gc.pid}), flush=True)\n"
    "os._exit(0)\n"
)


def _parent_exited_without_reap(pid: int) -> bool:
    if os.name == "nt" or sys.platform.startswith("linux"):
        return not _pid_alive(pid)
    try:
        out = subprocess.check_output(
            ["ps", "-o", "stat=", "-p", str(pid)], text=True, stderr=subprocess.DEVNULL, timeout=2.0,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return True
    return (not out) or out.startswith("Z")


class IsolatedSubprocessTeardownTests(unittest.TestCase):
    @staticmethod
    def _mock_posix_subprocess() -> IsolatedSubprocess:
        sub = object.__new__(IsolatedSubprocess)
        sub.proc = mock.Mock(returncode=None, stdin=None, stdout=None, stderr=None)
        def _reap_zombie():
            sub.proc.returncode = 0
            return 0
        sub.proc.poll.side_effect = _reap_zombie
        sub._job = None
        sub._pgid = 4242
        sub._crash_lock = threading.Lock()
        sub.out_t = threading.Thread(target=lambda: None, daemon=True)
        sub.err_t = threading.Thread(target=lambda: None, daemon=True)
        return sub

    def test_posix_hard_crash_signals_before_reaping_and_is_idempotent(self) -> None:
        for live in (False, True):
            with self.subTest(leader="live" if live else "zombie"):
                sub = self._mock_posix_subprocess()
                pgid = sub._pgid
                if live:
                    sub.proc.poll.side_effect = None
                    sub.proc.poll.return_value = None
                    def _reap_live(timeout):
                        sub.proc.returncode = -9
                        return -9
                    sub.proc.wait.side_effect = _reap_live
                calls = mock.Mock()
                calls.attach_mock(sub.proc, "proc")
                with (
                    mock.patch.object(_isolated_subproc.os, "killpg", create=True,
                                      side_effect=[None, None, None, ProcessLookupError()]) as killpg,
                    mock.patch.object(_isolated_subproc.time, "monotonic", side_effect=[0.0, 0.0, 0.01]),
                    mock.patch.object(_isolated_subproc.time, "sleep") as sleep,
                ):
                    calls.attach_mock(killpg, "killpg")
                    self.assertIsNone(sub.proc.returncode)
                    self.assertTrue(sub.hard_crash())
                    expected = [mock.call.killpg(pgid, _isolated_subproc._SIGKILL), mock.call.proc.poll()]
                    if live:
                        expected += [mock.call.proc.kill(), mock.call.proc.wait(timeout=5.0)]
                    else:
                        sub.proc.kill.assert_not_called()
                        sub.proc.wait.assert_not_called()
                    self.assertEqual(calls.mock_calls, expected + [mock.call.killpg(pgid, 0)] * 3)
                    self.assertEqual(sleep.call_args_list, [mock.call(0.01)] * 2)
                    self.assertEqual(sub.proc.returncode, -9 if live else 0)
                    self.assertIsNone(sub._pgid)
                    self.assertFalse(sub._pgid_unverified)
                    calls.reset_mock()
                    self.assertTrue(sub.hard_crash())
                    killpg.assert_not_called()
                    self.assertEqual(calls.mock_calls, [])

    def test_posix_hard_crash_refuses_externally_reaped_leader(self) -> None:
        sub = self._mock_posix_subprocess()
        sub.proc.returncode = 0
        with mock.patch.object(_isolated_subproc.os, "killpg", create=True) as killpg:
            self.assertFalse(sub.hard_crash())
            self.assertIsNone(sub._pgid)
            self.assertTrue(sub._pgid_unverified)
            self.assertFalse(sub.hard_crash())
            killpg.assert_not_called()
            sub.proc.poll.assert_not_called()
            sub.proc.kill.assert_not_called()
            sub.proc.wait.assert_not_called()

    def test_posix_group_is_never_retried_after_leader_reap(self) -> None:
        cases = (
            ("timeout", [None, None, None], [0.0, 1.0, 3.0], False, 2, 1),
            ("query_denied", [None, PermissionError()], [0.0], False, 1, 0),
            ("kill_denied", [PermissionError()], [], False, 0, 0),
            ("query_absent", [None, ProcessLookupError()], [0.0], True, 1, 0),
            ("kill_absent", [ProcessLookupError()], [], True, 0, 0),
        )
        for name, signals, clock, expected, queries, sleeps in cases:
            with self.subTest(name=name):
                sub = self._mock_posix_subprocess()
                pgid = sub._pgid
                with (
                    mock.patch.object(_isolated_subproc.os, "killpg", create=True, side_effect=signals) as killpg,
                    mock.patch.object(_isolated_subproc.time, "monotonic", side_effect=clock) as monotonic,
                    mock.patch.object(_isolated_subproc.time, "sleep") as sleep,
                ):
                    self.assertIsNone(sub.proc.returncode)
                    self.assertIs(sub.hard_crash(), expected)
                    self.assertEqual(sub.proc.returncode, 0)
                    self.assertIsNone(sub._pgid)
                    self.assertIs(sub._pgid_unverified, not expected)
                    self.assertEqual(killpg.call_args_list, [mock.call(pgid, _isolated_subproc._SIGKILL)] +
                                     [mock.call(pgid, 0)] * queries)
                    self.assertEqual(monotonic.call_count, len(clock))
                    self.assertEqual(sleep.call_args_list, [mock.call(0.01)] * sleeps)
                    killpg.reset_mock()
                    self.assertIs(sub.hard_crash(), expected)
                    killpg.assert_not_called()
                    sub.proc.poll.assert_called_once_with()
                    sub.proc.kill.assert_not_called()
                    sub.proc.wait.assert_not_called()

    def test_posix_failed_kill_can_retry_while_leader_remains_unreaped(self) -> None:
        sub = self._mock_posix_subprocess()
        pgid = sub._pgid
        sub.proc.poll.side_effect = None
        sub.proc.poll.return_value = None
        sub.proc.wait.side_effect = subprocess.TimeoutExpired("leader", 5.0)
        with (
            mock.patch.object(_isolated_subproc.os, "killpg", create=True,
                              side_effect=[PermissionError(), None, ProcessLookupError()]) as killpg,
            mock.patch.object(_isolated_subproc.time, "monotonic", return_value=0.0),
            mock.patch.object(_isolated_subproc.time, "sleep") as sleep,
        ):
            self.assertFalse(sub.hard_crash())
            self.assertIsNone(sub.proc.returncode)
            self.assertEqual(sub._pgid, pgid)
            self.assertFalse(getattr(sub, "_pgid_unverified", False))
            killpg.assert_called_once_with(pgid, _isolated_subproc._SIGKILL)
            sub.proc.kill.assert_called_once_with()
            sub.proc.wait.assert_called_once_with(timeout=5.0)
            def _reap(timeout):
                sub.proc.returncode = -9
                return -9
            sub.proc.wait.side_effect = _reap
            self.assertTrue(sub.hard_crash())
            self.assertEqual(sub.proc.returncode, -9)
            self.assertIsNone(sub._pgid)
            self.assertFalse(sub._pgid_unverified)
            self.assertEqual(killpg.call_args_list, [mock.call(pgid, _isolated_subproc._SIGKILL)] * 2 +
                             [mock.call(pgid, 0)])
            sleep.assert_not_called()

    def test_hard_crash_kills_orphaned_grandchild_holding_pipes_and_file_after_early_parent_exit(self) -> None:
        if not (NATIVE_WIN32 or POSIX_HOST):
            self.skipTest("requires native Win32 or POSIX process-tree isolation")
        tmp = _short_tempdir("gv19-iso-teardown-")
        self.addCleanup(_rmtree_strict, tmp)
        lock_file = Path(tmp) / "held_by_grandchild.bin"
        ready_file = Path(tmp) / "gc_ready.txt"
        sub = IsolatedSubprocess([
            sys.executable, "-X", "utf8", "-B", "-c", _EARLY_EXIT_PARENT_SCRIPT,
            str(lock_file), str(ready_file), _GRANDCHILD_HOLD_SCRIPT,
        ])
        gc_pids: list[int] = []
        self.addCleanup(lambda: [_force_kill_pid(p) for p in gc_pids if _pid_alive(p)])
        self.addCleanup(sub.hard_crash)

        line = sub.stdout_q.get(timeout=10.0)
        self.assertIsNotNone(line, f"parent exited before emitting PIDs: {sub.stderr_snippet()}")
        info = json.loads(line)
        parent_pid, gc_pid = int(info["parent_pid"]), int(info["grandchild_pid"])
        gc_pids.append(gc_pid)
        self.assertNotEqual(parent_pid, os.getpid())
        self.assertNotIn(gc_pid, (os.getpid(), parent_pid, sub.proc.pid))

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not (
            _parent_exited_without_reap(parent_pid) and _parent_exited_without_reap(sub.proc.pid)
        ):
            time.sleep(0.02)
        self.assertTrue(_parent_exited_without_reap(parent_pid), "parent did not exit early before hard_crash")
        self.assertTrue(_parent_exited_without_reap(sub.proc.pid), "launcher did not exit early before hard_crash")
        self.assertTrue(_pid_alive(gc_pid), "orphaned grandchild was not alive before hard_crash")
        with self.assertRaises(queue.Empty):
            sub.stdout_q.get(timeout=0.05)

        t0 = time.monotonic()
        sub.hard_crash()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0, f"hard_crash hung ({elapsed:.2f}s) with grandchild holding pipes")
        self.assertFalse(sub.out_t.is_alive())
        self.assertFalse(sub.err_t.is_alive())
        self.assertTrue(sub.proc.stdout.closed)
        self.assertTrue(sub.proc.stderr.closed)

        if NATIVE_WIN32:
            self.assertFalse(_pid_alive(gc_pid), f"orphaned grandchild {gc_pid} still alive right after job wait")
        else:
            reap_deadline = time.monotonic() + 3.0
            while time.monotonic() < reap_deadline and _pid_alive(gc_pid):
                time.sleep(0.02)
            self.assertFalse(_pid_alive(gc_pid), f"orphaned grandchild {gc_pid} survived hard_crash")
        sub.hard_crash()
        _rmtree_strict(tmp)
        self.assertFalse(Path(tmp).exists())

    def test_hard_crash_skips_closing_pipe_while_reader_thread_is_alive(self) -> None:
        release = threading.Event()
        entered = threading.Event()
        close_calls: list[str] = []

        class _FakeStream:
            def __init__(self, label: str) -> None:
                self.label = label
                self.closed = False

            def close(self) -> None:
                close_calls.append(self.label)
                self.closed = True

        class _FakeProc:
            returncode = 0
            stdin = _FakeStream("stdin")
            stdout = _FakeStream("stdout")
            stderr = _FakeStream("stderr")

        def _blocked_reader() -> None:
            entered.set()
            release.wait()

        sub = object.__new__(IsolatedSubprocess)
        sub.proc = _FakeProc()
        sub._job = None
        sub._pgid = None
        sub._crash_lock = threading.Lock()
        sub.out_t = threading.Thread(target=_blocked_reader, daemon=True)
        sub.err_t = threading.Thread(target=lambda: None, daemon=True)
        sub.out_t.start()
        sub.err_t.start()
        try:
            self.assertTrue(entered.wait(5.0))
            sub.err_t.join(timeout=5.0)
            sub.hard_crash()
            self.assertEqual(close_calls, ["stdin", "stderr"])
            self.assertFalse(sub.proc.stdout.closed)
        finally:
            release.set()
            sub.out_t.join(timeout=5.0)
        sub.hard_crash()
        self.assertTrue(sub.proc.stdout.closed)

    def test_init_thread_start_failure_unwinds_and_cleans_up_claimed_process(self) -> None:
        if not (NATIVE_WIN32 or POSIX_HOST):
            self.skipTest("requires native Win32 or POSIX process-tree isolation")
        for fail_on in (1, 2):
            orig_start = threading.Thread.start
            calls = 0

            def _fail_start(th: threading.Thread) -> None:
                nonlocal calls
                calls += 1
                if calls == fail_on:
                    raise RuntimeError(f"injected_thread_start_failure_{fail_on}")
                orig_start(th)

            claimed: list[tuple[subprocess.Popen, int | None, int | None]] = []
            orig_spawn = _isolated_subproc.spawn_isolated_process
            closed_jobs: list[int] = []
            orig_close_job = _isolated_subproc.close_win32_job

            def _tracking_spawn(cmd: list[str], **kw: object):
                iso = orig_spawn(cmd, **kw)
                orig_claim = iso.claim

                def _claim():
                    res = orig_claim()
                    claimed.append(res)
                    return res

                iso.claim = _claim
                return iso

            def _tracking_close_job(h: int) -> None:
                closed_jobs.append(h)
                orig_close_job(h)

            with (
                mock.patch.object(_isolated_subproc, "spawn_isolated_process", side_effect=_tracking_spawn),
                mock.patch.object(_isolated_subproc, "close_win32_job", side_effect=_tracking_close_job),
                mock.patch.object(threading.Thread, "start", autospec=True, side_effect=_fail_start),
            ):
                with self.assertRaisesRegex(RuntimeError, f"injected_thread_start_failure_{fail_on}"):
                    IsolatedSubprocess([sys.executable, "-X", "utf8", "-B", "-c", "import time; time.sleep(60)"])
            self.assertEqual(len(claimed), 1)
            proc, job, _pgid = claimed[0]
            self.assertIsNotNone(proc.returncode)
            self.assertTrue(proc.stdin.closed and proc.stdout.closed and proc.stderr.closed)
            if job is not None:
                self.assertEqual(closed_jobs, [job])

    def test_init_unwind_preserves_original_error_and_closes_job_on_cleanup_errors(self) -> None:
        class _FakeStream:
            closed = False
            def close(self) -> None:
                self.closed = True

        class _FakeProc:
            returncode = None
            stdin, stdout, stderr = _FakeStream(), _FakeStream(), _FakeStream()
            def poll(self):
                return self.returncode
            def kill(self) -> None:
                self.returncode = 1
            def wait(self, timeout=None):
                self.returncode = 1
                return 1

        fake_proc = _FakeProc()

        class _FakeIso:
            def claim(self):
                return fake_proc, 7777, None

        closed_handles: list[int] = []
        with (
            mock.patch.object(_isolated_subproc, "spawn_isolated_process", return_value=_FakeIso()),
            mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("original_start_error")),
            mock.patch.object(_isolated_subproc, "terminate_win32_job", side_effect=PermissionError("term_denied")),
            mock.patch.object(_isolated_subproc, "close_win32_job", side_effect=closed_handles.append),
        ):
            with self.assertRaisesRegex(RuntimeError, "original_start_error"):
                IsolatedSubprocess(["dummy"])
        self.assertEqual(closed_handles, [7777])
        self.assertEqual(fake_proc.returncode, 1)
        self.assertTrue(fake_proc.stdin.closed and fake_proc.stdout.closed and fake_proc.stderr.closed)

    def test_win32_job_ownership_retained_until_confirmed_drained(self) -> None:
        class _FakeStream:
            closed = False
            def close(self) -> None:
                self.closed = True

        class _FakeProc:
            returncode = None
            stdin, stdout, stderr = _FakeStream(), _FakeStream(), _FakeStream()
            def poll(self):
                return self.returncode
            def kill(self) -> None:
                self.returncode = 1
            def wait(self, timeout=None):
                self.returncode = 1
                return 1

        sub = object.__new__(IsolatedSubprocess)
        sub.proc = _FakeProc()
        sub._job = 4242
        sub._pgid = None
        sub._crash_lock = threading.Lock()
        sub.out_t = threading.Thread(target=lambda: None, daemon=True)
        sub.err_t = threading.Thread(target=lambda: None, daemon=True)

        term_calls = 0
        closed_handles: list[int] = []
        active_seq = iter([OSError("query_err"), None, 0])

        def _flaky_term(h: int) -> None:
            nonlocal term_calls
            term_calls += 1
            if term_calls == 1:
                raise PermissionError("transient_terminate_failure")

        def _flaky_active(h: int):
            nxt = next(active_seq)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt

        t_clock = [0.0]
        def _fast_clock() -> float:
            t_clock[0] += 4.0
            return t_clock[0]

        with (
            mock.patch.object(_isolated_subproc, "terminate_win32_job", side_effect=_flaky_term),
            mock.patch.object(_isolated_subproc, "win32_job_active_processes", side_effect=_flaky_active),
            mock.patch.object(_isolated_subproc, "close_win32_job", side_effect=closed_handles.append),
            mock.patch.object(_isolated_subproc.time, "monotonic", side_effect=_fast_clock),
        ):
            self.assertFalse(sub.hard_crash())
            self.assertEqual((term_calls, sub._job, closed_handles), (1, 4242, []))
            self.assertEqual(sub.proc.returncode, 1)
            self.assertFalse(sub.hard_crash())
            self.assertEqual((term_calls, sub._job, closed_handles), (2, 4242, []))
            self.assertFalse(sub.hard_crash())
            self.assertEqual((term_calls, sub._job, closed_handles), (3, 4242, []))
            self.assertTrue(sub.hard_crash())
            self.assertEqual((term_calls, sub._job, closed_handles), (4, None, [4242]))
            self.assertTrue(sub.hard_crash())
            self.assertEqual((term_calls, sub._job, closed_handles), (4, None, [4242]))


if __name__ == "__main__":
    unittest.main()
