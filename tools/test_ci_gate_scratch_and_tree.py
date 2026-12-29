#!/usr/bin/env python3
"""Exercise serial and parallel gate steps with real Python descendants."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import ci_gate as gate

parallel = gate._PARALLEL
TEMP_KEYS = ("TMPDIR", "TEMP", "TMP")

PROBE = """
import json, os, tempfile
from pathlib import Path

def test_scratch():
    paths = [os.environ[key] for key in ("TMPDIR", "TEMP", "TMP")]
    tmp = Path(tempfile.gettempdir())
    report = Path(__file__).with_suffix(".json")
    report.write_text(json.dumps([*paths, str(tmp)]), encoding="ascii")
    # A stale marker also catches accidental reuse between steps.
    (tmp / "marker").touch(exist_ok=False)

if __name__ == "__main__":
    test_scratch()
"""


class ScratchTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.host = self.root / ("long inherited temp " * 5 + "base")
        self.host.mkdir()
        self.inherited = dict.fromkeys(TEMP_KEYS, str(self.host))
        self.enterContext(mock.patch.dict(os.environ, self.inherited))
        self.enterContext(mock.patch.object(tempfile, "tempdir", None))
        self.enterContext(mock.patch.object(gate, "ROOT", self.root))

    def check_scratch(self, rel):
        report = (self.root / rel).with_suffix(".json")
        paths = json.loads(report.read_text(encoding="ascii"))
        tmp = Path(paths[0])
        self.assertEqual(paths, [str(tmp)] * 4)
        self.assertNotEqual(tmp, self.host)
        self.assertFalse(tmp.exists(), tmp)
        self.assertFalse(tmp.parent.exists(), tmp.parent)
        self.assertEqual({key: os.environ[key] for key in TEMP_KEYS}, self.inherited)
        self.assertEqual(list(self.host.iterdir()), [])
        if sys.platform == "darwin":
            self.assertEqual(tmp.parent.parent, Path("/tmp"))
        return tmp

    def test_jobs_one_serial_barriers_and_parallel_workers_use_private_scratch(self):
        files = ["first.py", "second.py", "wrapper.py", "worker.py", "counted.py"]
        for rel in files:
            (self.root / rel).write_text(PROBE, encoding="ascii")
        counts = {}
        paths = []
        for jobs, batch in ((1, files[:2]), (2, files[2:])):
            parallel.run_suite_steps(
                contract=[], extra=[(rel,) for rel in batch],
                strict_files={"second.py", "counted.py"}, serial_tests={"wrapper.py"},
                jobs=jobs, gate=gate.GateRun(False, 1), counts_out=counts,
                root=self.root, timeout=15, core_root=gate.CORE_ROOT,
                unittest_runner=gate.UNITTEST_FILE_RUNNER, has_script_entry=gate.has_script_entry,
                counted_module_name=gate.counted_module_name, read_counts=gate.read_counts,
                run_test_file=gate.run_test_file, run_program=gate.run_program,
            )
            paths.extend(self.check_scratch(rel) for rel in batch)
        self.assertEqual(len(set(paths)), len(files))
        self.assertEqual(set(counts), {"second.py", "counted.py"})
        for result in counts.values():
            self.assertEqual(result, gate.FileCounts(collected=1, run=1))

    def test_failed_serial_step_cleans_up_and_keeps_strict_counts(self):
        rel = "failure.py"
        (self.root / rel).write_text(PROBE + "\ndef test_red(): raise AssertionError\n", encoding="ascii")
        counts = {}
        with self.assertRaises(SystemExit) as raised:
            gate.run_test_file(rel, count=True, counts_out=counts)
        self.assertEqual(raised.exception.code, "gate failed: unittest failure.py (exit 1)")
        self.assertEqual(counts[rel], gate.FileCounts(collected=2, run=2))
        self.check_scratch(rel)

    def test_inheriting_runner_forwards_private_scratch_and_restores_keys(self):
        rel = "forward.py"
        (self.root / rel).write_text(PROBE, encoding="ascii")
        with mock.patch.object(subprocess, "run", wraps=subprocess.run) as forward:
            gate.run_test_file(rel)
        self.assertIsNone(forward.call_args.kwargs["env"])
        self.check_scratch(rel)

        del os.environ["TMPDIR"]
        with mock.patch.object(subprocess, "run", side_effect=OSError("launch failed")):
            with self.assertRaisesRegex(OSError, "launch failed"):
                gate.run_test_file(rel)
        self.assertNotIn("TMPDIR", os.environ)
        for key in ("TEMP", "TMP"):
            self.assertEqual(os.environ[key], str(self.host))
        self.assertEqual(list(self.host.iterdir()), [])


def pid_alive(pid):
    if os.name == "nt":
        import _winapi

        try:
            handle = _winapi.OpenProcess(_winapi.SYNCHRONIZE, False, pid)
        except OSError as exc:
            if exc.winerror == 87:  # ERROR_INVALID_PARAMETER: PID no longer exists
                return False
            raise
        try:
            return _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT
        finally:
            _winapi.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    if sys.platform.startswith("linux"):
        # A container init may not have reaped a dead orphan yet.
        try:
            status = Path(f"/proc/{pid}/status").read_bytes()
        except FileNotFoundError:
            return False
        return not any(line.startswith((b"State:\tZ", b"State:\tX")) for line in status.splitlines())
    return True


SPAWNER = """
import os, subprocess, sys, time
from pathlib import Path

if sys.argv[1] == "helper":
    print("helper stdout", flush=True)
    print("helper stderr", file=sys.stderr, flush=True)
    Path(sys.argv[2]).write_text(f"{os.getppid()} {os.getpid()}", encoding="ascii")
else:
    subprocess.Popen([sys.executable, "-B", __file__, "helper", sys.argv[2]])
time.sleep(20)
"""

DRIVER = """
import subprocess, sys
from tools import ci_gate

args = sys.argv[1:]
try:
    ci_gate.run_program(args, timeout=1.5)
except subprocess.TimeoutExpired as exc:
    if exc.timeout != 1.5 or exc.cmd != ci_gate._PARALLEL.python_cmd(*args):
        raise
else:
    raise AssertionError("program did not time out")
"""


class ProgramTests(unittest.TestCase):
    def test_timeout_stops_both_processes_and_closes_inherited_pipes(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        script, report = root / "spawn child.py", root / "pids"
        script.write_text(SPAWNER, encoding="ascii")
        args = [str(script), "parent", str(report)]
        start = time.monotonic()
        result = subprocess.run(
            parallel.python_cmd("-c", DRIVER, *args), cwd=ROOT,
            capture_output=True, timeout=8, encoding="utf-8",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RUN " + " ".join(args), result.stdout)
        self.assertIn("helper stdout", result.stdout)
        self.assertIn("helper stderr", result.stderr)
        child, helper = map(int, report.read_text(encoding="ascii").split())
        self.assertGreater(min(child, helper), 0)
        self.assertNotEqual(child, helper)
        for pid in (child, helper):
            while pid_alive(pid) and time.monotonic() - start < 6:
                time.sleep(0.05)
            self.assertFalse(pid_alive(pid), f"PID {pid} survived program timeout")
        self.assertLess(time.monotonic() - start, 6)

    def test_program_inherits_environment_and_reports_exit_status(self):
        args = ["-c", "import os, sys; sys.exit(int(os.environ['GATE_TEST_STATUS']))"]
        with mock.patch.dict(os.environ, GATE_TEST_STATUS="0"):
            self.assertIsNone(gate.run_program(args))
        with mock.patch.dict(os.environ, GATE_TEST_STATUS="17"), self.assertRaises(SystemExit) as raised:
            gate.run_program(args)
        self.assertEqual(raised.exception.code, f"gate failed: {' '.join(args)} (exit 17)")


if __name__ == "__main__":
    unittest.main()
