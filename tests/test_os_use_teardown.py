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

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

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
            release.wait(5.0)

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


if __name__ == "__main__":
    unittest.main()
