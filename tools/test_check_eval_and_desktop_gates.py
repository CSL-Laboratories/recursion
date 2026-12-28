#!/usr/bin/env python3
"""Contracts for the standalone gates, including real discovery and child exits."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
from functools import cached_property
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("gates", ROOT / "tools/check_eval_and_desktop_gates.py")
assert SPEC and SPEC.loader
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)

ENTRIES = {
    "FROZEN.sha256": ("PROTOCOL.md", "analyze.py", "passk.py"),
    "competition/FROZEN.sha256": (
        "competition/COMPETITION-PROTOCOL.md", "competition/attribution.py",
        "competition/receipt.py", "competition/supervisor.py", "scorecard/stats.py",
    ),
}


def invoke(root, *args):
    stdout = io.StringIO()
    code = gates.main([*args, "--json"], root=root, stdout=stdout)
    return code, json.loads(stdout.getvalue())


def _enable_linux_subreaper(test):
    """Reparent orphaned descendants to this process on Linux so the test reaps them."""
    if sys.platform != "linux":
        return False
    try:
        prctl = ctypes.CDLL(None).prctl
        prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
        prctl.restype = ctypes.c_int
        previous = ctypes.c_int(0)
        if prctl(37, ctypes.addressof(previous), 0, 0, 0) != 0:
            return False
        if prctl(36, 1, 0, 0, 0) != 0:
            return False
    except (AttributeError, OSError):
        return False
    test.addCleanup(prctl, 36, previous.value, 0, 0, 0)
    return True


def _reap_child(pid, timeout=2.0):
    """Wait up to timeout seconds for a specific child PID without blocking forever."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            waited_pid, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return 0, 0
        if waited_pid:
            return waited_pid, status
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return 0, 0
        time.sleep(min(0.01, remaining))


class ScratchCase(unittest.TestCase):
    @cached_property
    def root(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return Path(folder.name)

    def write(self, path, data):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target


class IntegrationTests(ScratchCase):
    @classmethod
    def setUpClass(cls):
        # Overlap independent desktop processes with temporary checkout tests.
        # Their streams and roots are separate. No global mocks in this class.
        pool = ThreadPoolExecutor(max_workers=1)
        cls.addClassCleanup(pool.shutdown)
        cls.desktop = pool.submit(invoke, ROOT, "--desktop", "--timeout", "30")

    def checkout(self, newline):
        originals = {}
        for manifest, names in ENTRIES.items():
            lines = [b"# relative to eval/", b""]
            for name in names:
                lf = b"first\n" + name.encode() + b"\n"
                lines.append(hashlib.sha256(lf).hexdigest().encode() + b"  " + name.encode())
                data = lf.replace(b"\n", newline)
                originals[self.write("eval/" + name, data)] = data
            data = newline.join(lines) + newline
            originals[self.write("eval/" + manifest, data)] = data
        return originals

    def test_lf_and_crlf_both_manifests_and_strict_mode(self):
        paths = sorted("eval/" + name for names in ENTRIES.values() for name in names)
        for newline in (b"\n", b"\r\n"):
            originals = self.checkout(newline)
            drift = paths if newline == b"\r\n" else []
            for strict in (False, True):
                with self.subTest(newline=newline, strict=strict):
                    flags = ["--strict-raw-lf"] if strict else []
                    code, doc = invoke(self.root, "--frozen", *flags)
                    self.assertEqual(code, int(strict and bool(drift)))
                    self.assertEqual(doc["passed"], code == 0)
                    self.assertEqual(doc["crlf_drift"], drift)
                    report = doc["gates"]["frozen"]
                    self.assertEqual(report["failed"], len(drift) if strict else 0)
                    self.assertEqual(sorted(r["path"] for r in report["files"]), paths)
                    for row in report["files"]:
                        raw = originals[self.root / row["path"]]
                        self.assertEqual(row["raw_sha256"], hashlib.sha256(raw).hexdigest())
                        self.assertEqual(row["lf_sha256"], row["expected_sha256"])
                    self.assertEqual({p: p.read_bytes() for p in originals}, originals)

    def test_tampering_and_missing_file_fail_even_with_crlf(self):
        self.checkout(b"\r\n")
        for name in ("analyze.py", "competition/supervisor.py"):
            path = self.root / "eval" / name
            path.write_bytes(path.read_bytes().replace(b"first", b"other"))
        (self.root / "eval/passk.py").unlink()
        code, doc = invoke(self.root, "--frozen")
        self.assertEqual(code, 1)
        self.assertFalse(doc["passed"])
        failures = {r["path"]: r["reason"] for r in doc["gates"]["frozen"]["files"]
                    if r["status"] == "failed"}
        self.assertEqual(set(failures), {"eval/analyze.py", "eval/competition/supervisor.py", "eval/passk.py"})
        self.assertEqual(sum("mismatch" in s for s in failures.values()), 2)

    def test_missing_manifest_or_deleted_entry_fails(self):
        self.checkout(b"\n")
        (self.root / "eval/FROZEN.sha256").unlink()
        second = self.root / "eval/competition/FROZEN.sha256"
        second.write_bytes(b"\n".join(second.read_bytes().splitlines()[:-1]))
        code, doc = invoke(self.root, "--frozen")
        self.assertEqual(code, 1)
        rows = doc["gates"]["frozen"]["files"]
        self.assertEqual([r["path"] for r in rows if r["status"] == "failed"],
                         ["eval/FROZEN.sha256", "eval/scorecard/stats.py"])

    def test_bad_lines_and_duplicate_entries_fail(self):
        self.checkout(b"\n")
        first = self.root / "eval/FROZEN.sha256"
        data = first.read_bytes()
        first.write_bytes(data + data.splitlines()[-1] + b"\ninvalid\n" + b"0" * 64 + b"  ../file\n")
        code, doc = invoke(self.root, "--frozen")
        self.assertEqual(code, 1)
        self.assertEqual(doc["gates"]["frozen"]["failed"], 3)

    def test_manifest_rejects_valid_but_unexpected_member(self):
        self.checkout(b"\n")
        self.write("eval/extra.py", b"extra\n")
        digest = hashlib.sha256(b"extra\n").hexdigest().encode()
        for name in ENTRIES:
            with self.subTest(manifest=name):
                manifest = self.root / "eval" / name
                original = manifest.read_bytes()
                manifest.write_bytes(original + digest + b"  extra.py\n")
                code, doc = invoke(self.root, "--frozen")
                self.assertEqual(code, 1)
                rows = doc["gates"]["frozen"]["files"]
                self.assertEqual([r["reason"] for r in rows if r["status"] == "failed"],
                                 ["unexpected entry: extra.py"])
                manifest.write_bytes(original)

    def test_manifest_requires_ascii_and_exact_separator(self):
        self.checkout(b"\n")
        manifest = self.root / "eval/FROZEN.sha256"
        original = manifest.read_bytes()
        for sep in (b" ", b"   ", b"\t", b"\xc2\xa0"):
            with self.subTest(separator=sep):
                manifest.write_bytes(original.replace(b"  analyze.py", sep + b"analyze.py"))
                code, doc = invoke(self.root, "--frozen")
                self.assertEqual(code, 1)
                self.assertTrue(any(r["path"] == "eval/FROZEN.sha256" and r["status"] == "failed"
                                    for r in doc["gates"]["frozen"]["files"]))
        manifest.write_bytes(original + b"# non-ASCII comment \xc3\xa9\n")
        self.assertEqual(invoke(self.root, "--frozen")[0], 1)

    def test_inventory(self):
        expected_by_gate = {
            "desktop": {p for p in (ROOT / "desktop/tests").glob("check_*.py") if p.is_file()},
            "eval": {p for p in (ROOT / "eval/tests").glob("tests_*.py") if p.is_file()},
            "check-c": {p for p in (ROOT / "tools").glob("check_c_*.py") if p.is_file()},
            "compile": (
                {p for p in (ROOT / "eval").rglob("*.py") if p.is_file()}
                | {p for p in (ROOT / "desktop/tests").glob("*.py") if p.is_file()}
            ),
        }
        for gate, floor in (("desktop", 6), ("eval", 24), ("check-c", 12), ("compile", 68)):
            paths = gates.discover(ROOT, gate)
            self.assertGreaterEqual(len(paths), floor, gate)
            self.assertEqual(paths, sorted(set(paths)))
            self.assertEqual({ROOT / p for p in paths}, expected_by_gate[gate], gate)

    def test_live_frozen(self):
        code, doc = invoke(ROOT, "--frozen")
        self.assertEqual(code, 0, doc)
        self.assertTrue(doc["passed"])
        self.assertEqual(doc["gates"]["frozen"]["passed"], 8)
        self.assertEqual(doc["crlf_drift"], sorted(
            "eval/" + name for names in ENTRIES.values() for name in names
            if b"\r\n" in (ROOT / "eval" / name).read_bytes()
        ))

    def test_wrapper_reports_every_live_desktop_outcome(self):
        # These checks are unwired. In particular the codec fixture accepts
        # duplicate keys and the real socket tests require POSIX. The wrapper
        # must report these failures, including a nonzero gate exit.
        code, doc = self.desktop.result()
        gate = doc["gates"]["desktop"]
        expected_desktop = gates.discover(ROOT, "desktop")
        self.assertGreaterEqual(len(expected_desktop), 6)
        self.assertEqual([r["path"] for r in gate["files"]], expected_desktop)
        self.assertEqual(gate["total"], len(expected_desktop))
        self.assertEqual(gate["skipped"], 0)
        failed = set()
        for row in gate["files"]:
            self.assertIn("returncode", row, row)
            self.assertRegex(row["output"], r"Ran [1-9]\d* tests? in ")
            self.assertGreater(row["duration_s"], 0)
            if row["returncode"]:
                self.assertEqual(row["status"], "failed")
                self.assertIn("FAILED (", row["output"])
                failed.add(Path(row["path"]).name)
            else:
                self.assertEqual(row["status"], "passed")
                self.assertIn("OK", row["output"])
        self.assertEqual(gate["failed"], len(failed))
        self.assertEqual(gate["passed"], len(expected_desktop) - len(failed))
        self.assertEqual(doc["passed"], not failed)
        self.assertEqual(code, int(bool(failed)))
        self.assertTrue({"check_ui_static.py", "check_sync_spine.py", "check_vectors.py"}.isdisjoint(failed))

    def test_json_child_failure_utf8_and_filter(self):
        self.write("eval/tests/tests_other.py", b"raise AssertionError('filtered')\n")
        self.write("eval/tests/tests_bad.py", br"""
import os, sys
if __name__ == "__main__":
    assert os.environ["PYTHONPATH"] == "."
    assert sys.flags.utf8_mode and sys.dont_write_bytecode
    sys.stdout.buffer.write(b"out \xe2\x98\x81\n")
    sys.stdout.flush()
    sys.stderr.buffer.write(b"err \xf0\x9f\x98\x81 \xff\n")
    sys.exit(19)
""")
        code, doc = invoke(self.root, "--eval", "--eval-filter", "*bad.py", "--platform-safe")
        self.assertEqual(code, 1)
        self.assertIs(doc["passed"], False)
        self.assertEqual(doc["python"], ".".join(map(str, sys.version_info[:3])))
        self.assertEqual(doc["platform"], sys.platform)
        self.assertIs(doc["gil_enabled"], getattr(sys, "_is_gil_enabled", lambda: True)())
        gate = doc["gates"]["eval"]
        self.assertEqual((gate["total"], gate["passed"], gate["failed"], gate["skipped"]), (2, 0, 1, 1))
        bad, other = gate["files"]
        self.assertEqual(bad["returncode"], 19)
        self.assertEqual(bad["status"], "failed")
        self.assertGreater(bad["duration_s"], 0)
        self.assertIn("out \u2601", bad["output"])
        self.assertIn("err \U0001f601 \ufffd", bad["output"])
        self.assertIn("--eval-filter", other["reason"])

    def test_eval_without_main_collects_unittest_and_empty_filter_fails(self):
        self.write("eval/tests/tests_cases.py", b"""
import unittest
class Cases(unittest.TestCase):
    def test_body(self):
        self.fail("executed the test body")
""")
        code, doc = invoke(self.root, "--eval", "--eval-filter", "cases")
        self.assertEqual(code, 1)
        self.assertIn("executed the test body", doc["gates"]["eval"]["files"][0]["output"])
        code, doc = invoke(self.root, "--eval", "--eval-filter", "absent")
        self.assertEqual(code, 1)
        self.assertEqual(doc["gates"]["eval"]["error"], "no files selected")

    def test_docstring_main_guard_still_uses_discovery(self):
        path = "eval/tests/tests_docstring.py"
        self.write(path, b'''
"""
if __name__ == "__main__":
    unittest.main()
"""
# if __name__ == "__main__":
import unittest
class Cases(unittest.TestCase):
    def test_ok(self):
        pass
''')
        self.assertEqual(gates.child_args(self.root, "eval", path),
                         ["-m", "unittest", "discover", "-s", "eval/tests", "-p", "tests_docstring.py"])
        code, doc = invoke(self.root, "--eval")
        self.assertEqual(code, 0, doc)
        self.assertIn("Ran 1 test in ", doc["gates"]["eval"]["files"][0]["output"])

    def test_silent_and_zero_test_successes_fail_both_gates(self):
        cases = {
            "silent": "pass",
            "empty": "print('Ran 0 tests in 0.001s')",
            "mixed": "print('Ran 2 tests in 0.001s\\nRan 0 tests in 0.001s')",
        }
        for gate, prefix in (("eval", "eval/tests/tests_"), ("desktop", "desktop/tests/check_")):
            for suffix, body in cases.items():
                path = prefix + suffix + ".py"
                self.write(path, f'if (__name__ == "__main__"):\n    {body}\n'.encode())
                self.assertEqual(gates.child_args(self.root, gate, path), [path])
            code, doc = invoke(self.root, "--" + gate)
            self.assertEqual(code, 1)
            self.assertEqual(doc["gates"][gate]["failed"], len(cases))
            for row in doc["gates"][gate]["files"]:
                self.assertEqual(row["returncode"], 0)
                self.assertEqual(row["reason"], "no tests collected")

    def test_capture_truncates_only_beyond_the_byte_limit(self):
        for extra in (0, 1):
            with self.subTest(extra=extra):
                size = gates.MAX_OUTPUT_BYTES + extra
                self.write("tools/check_c_verbose.py",
                           f"import sys\nsys.stdout.buffer.write(b'x' * {size})\n".encode())
                code, doc = invoke(self.root, "--check-c")
                self.assertEqual(code, 0)
                row, = doc["gates"]["check-c"]["files"]
                self.assertIs(row["truncated"], bool(extra))
                self.assertEqual(len(row["output"].encode()), gates.MAX_OUTPUT_BYTES)

    def test_compile_catches_syntax_error_and_leaves_no_bytecode(self):
        self.write("eval/sub/module.py", b"def invalid(:\n")
        self.write("desktop/tests/helper.py", b"valid = 42\n")
        code, doc = invoke(self.root, "--compile")
        self.assertEqual(code, 1)
        self.assertEqual(doc["gates"]["compile"]["failed"], 1)
        self.assertEqual(doc["gates"]["compile"]["passed"], 1)
        self.assertEqual(list(self.root.rglob("*.pyc")), [])


class RunnerTests(ScratchCase):
    def test_actual_gil_probe_and_child_flags(self):
        for enabled in (False, True):
            with mock.patch.object(sys, "_is_gil_enabled", return_value=enabled, create=True):
                expected = [] if enabled else ["-X", "gil=0"]
                self.assertEqual(gates.python_command(), [sys.executable, *expected, "-X", "utf8", "-B"])
                self.assertIs(gates.gil_enabled(), enabled)

    def test_platform_exclusions_are_opt_in(self):
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertFalse(gates.eval_skip("tests_runner.py", [], False))
            self.assertIn("/proc", gates.eval_skip("tests_runner.py", [], True))
            self.assertFalse(gates.eval_skip("tests_other.py", [], True))

    def mock_posix_tree(self, *, hung=False):
        child = mock.Mock(pid=98765, returncode=None)
        posix = self.enterContext(mock.patch.object(gates, "os"))
        posix.name = "posix"
        self.enterContext(mock.patch.object(gates, "signal", SIGTERM=15, SIGKILL=9))
        clock = self.enterContext(mock.patch.object(gates, "time"))
        clock.monotonic.return_value = 0.0

        def sleep(seconds):
            self.assertTrue(0 < seconds <= 0.02)
            clock.monotonic.return_value += seconds
            self.assertLessEqual(clock.monotonic.return_value, 5.5)

        def wait(timeout):
            if hung and child.wait.call_count == 1:
                clock.monotonic.return_value += timeout
                raise subprocess.TimeoutExpired("child", timeout)
            child.returncode = -9 if hung else -15
            return child.returncode

        clock.sleep.side_effect = sleep
        child.wait.side_effect = wait
        return child, posix.killpg, clock

    def test_posix_tree_empty_after_parent_exits(self):
        child, killpg, clock = self.mock_posix_tree()
        killpg.side_effect = [None, ProcessLookupError]
        gates.stop_tree(child)
        self.assertEqual(killpg.call_args_list, [mock.call(child.pid, 15), mock.call(child.pid, 0)])
        child.wait.assert_called_once_with(timeout=0.5)
        clock.sleep.assert_not_called()
        child.kill.assert_not_called()

    def test_posix_tree_descendant_exits_within_grace(self):
        child, killpg, clock = self.mock_posix_tree()
        killpg.side_effect = [None, None, ProcessLookupError]
        gates.stop_tree(child)
        self.assertEqual(killpg.call_args_list, [mock.call(child.pid, 15), mock.call(child.pid, 0),
                                                mock.call(child.pid, 0)])
        clock.sleep.assert_called_once_with(0.02)
        child.wait.assert_called_once_with(timeout=0.5)
        child.kill.assert_not_called()

    def test_posix_tree_escalates_only_after_grace_period(self):
        child, killpg, clock = self.mock_posix_tree()

        def signal_group(pid, sig):
            self.assertEqual(pid, child.pid)
            if sig == 15:
                # Time spent delivering SIGTERM counts against the same deadline.
                clock.monotonic.return_value = 0.125
            elif sig == 9:
                self.assertEqual(clock.monotonic.return_value, 0.5)
                killpg.side_effect = [None, ProcessLookupError]

        killpg.side_effect = signal_group
        gates.stop_tree(child)
        child.wait.assert_called_once_with(timeout=0.375)
        self.assertEqual(killpg.call_args_list[-4:], [mock.call(child.pid, 0), mock.call(child.pid, 9),
                                                     mock.call(child.pid, 0), mock.call(child.pid, 0)])
        child.kill.assert_not_called()

    def test_posix_tree_reaps_hung_parent_and_waits_for_group(self):
        child, killpg, clock = self.mock_posix_tree(hung=True)
        killpg.side_effect = [None, None, None, ProcessLookupError]
        gates.stop_tree(child)
        self.assertEqual(killpg.call_args_list, [mock.call(child.pid, 15), mock.call(child.pid, 9),
                                                mock.call(child.pid, 0), mock.call(child.pid, 0)])
        self.assertEqual(child.wait.call_args_list, [mock.call(timeout=0.5), mock.call(timeout=5)])
        clock.sleep.assert_called_once_with(0.02)
        child.kill.assert_not_called()

    def test_posix_tree_gone_before_sigterm(self):
        child, killpg, clock = self.mock_posix_tree()
        killpg.side_effect = ProcessLookupError
        gates.stop_tree(child)
        killpg.assert_called_once_with(child.pid, 15)
        child.wait.assert_called_once_with(timeout=5)
        clock.sleep.assert_not_called()
        child.kill.assert_not_called()

    def test_posix_tree_gone_during_sigkill(self):
        child, killpg, _ = self.mock_posix_tree(hung=True)
        killpg.side_effect = [None, ProcessLookupError, ProcessLookupError]
        gates.stop_tree(child)
        self.assertEqual(killpg.call_args_list, [mock.call(child.pid, 15), mock.call(child.pid, 9),
                                                mock.call(child.pid, 0)])
        self.assertEqual(child.wait.call_args_list, [mock.call(timeout=0.5), mock.call(timeout=5)])
        child.kill.assert_not_called()

    def test_posix_tree_signal_failure_still_kills_and_reaps_parent(self):
        child, killpg, _ = self.mock_posix_tree()
        killpg.side_effect = PermissionError("cannot signal group")
        with self.assertRaisesRegex(PermissionError, "cannot signal group"):
            gates.stop_tree(child)
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with(timeout=5)

    def test_posix_tree_still_present_five_seconds_after_sigkill(self):
        child, killpg, clock = self.mock_posix_tree()
        with self.assertRaisesRegex(TimeoutError, str(child.pid)):
            gates.stop_tree(child)
        self.assertIn(mock.call(child.pid, 9), killpg.call_args_list)
        self.assertEqual(clock.monotonic.return_value, 5.5)
        child.wait.assert_called_once_with(timeout=0.5)
        child.kill.assert_not_called()

    def _write_proc_stat(self, proc_dir, pid, state, pgid, *, comm="python", threads=1):
        fields = [
            "1", str(pgid), str(pgid), "0", "-1",
            "0", "0", "0", "0", "0", "0", "0", "0", "0",
            "20", "0", str(threads), "0", "1",
        ]
        line = f"{pid} ({comm}) {state} {' '.join(fields)}\n".encode("ascii")
        return self.write(f"{proc_dir}/{pid}/stat", line)

    def test_group_has_live_members_treats_zombie_only_proc_group_as_exited(self):
        proc_root = self.root / "proc"
        self.write("proc/self/stat", b"1 (ignored) S 0 200 200\n")
        self._write_proc_stat("proc", 100, "S", 1, comm="init")
        self._write_proc_stat("proc", 202, "Z", 200, comm="py (worker)")
        self._write_proc_stat("proc", 203, "X", 200, comm="dead")

        with mock.patch.object(gates.os, "killpg", return_value=None, create=True) as killpg:
            self.assertFalse(gates._group_has_live_members(200, proc_root=proc_root))
            killpg.assert_called_once_with(200, 0)

            live = self._write_proc_stat("proc", 204, "S", 200, comm="grandchild")
            self.assertTrue(gates._group_has_live_members(200, proc_root=proc_root))

            self._write_proc_stat("proc", 204, "Z", 200, comm="threaded", threads=2)
            self.assertTrue(gates._group_has_live_members(200, proc_root=proc_root))

            (proc_root / "204" / "stat").unlink()
            (proc_root / "204").rmdir()
            orig_read = Path.read_bytes

            def fail_205(path):
                if path.parent.name == "205":
                    raise PermissionError("restricted")
                return orig_read(path)

            self._write_proc_stat("proc", 205, "S", 200, comm="restricted")
            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=fail_205):
                self.assertTrue(gates._group_has_live_members(200, proc_root=proc_root))
                with mock.patch.object(gates, "_PROC_ROOT", proc_root), \
                        mock.patch.object(gates.os, "getpgid", return_value=1, create=True):
                    self.assertFalse(gates._group_has_live_members(200))
                with mock.patch.object(gates, "_PROC_ROOT", proc_root), \
                        mock.patch.object(gates.os, "getpgid", return_value=200, create=True):
                    self.assertTrue(gates._group_has_live_members(200))

            # Missing stat on an active member in pgid must not be ignored either.
            (proc_root / "205" / "stat").unlink()
            with mock.patch.object(gates, "_PROC_ROOT", proc_root), \
                    mock.patch.object(gates.os, "getpgid", return_value=200, create=True):
                self.assertTrue(gates._group_has_live_members(200))
            with mock.patch.object(gates, "_PROC_ROOT", proc_root), \
                    mock.patch.object(gates.os, "getpgid", side_effect=ProcessLookupError, create=True):
                self.assertFalse(gates._group_has_live_members(200))

            (proc_root / "205").rmdir()
            for pid in (202, 203):
                (proc_root / str(pid) / "stat").unlink()
                (proc_root / str(pid)).rmdir()
            self.assertTrue(gates._group_has_live_members(200, proc_root=proc_root))
            self.assertTrue(gates._group_has_live_members(200, proc_root=self.root / "absent"))

            killpg.side_effect = ProcessLookupError
            with mock.patch.object(gates.os, "scandir", side_effect=AssertionError("must not scan /proc")):
                self.assertFalse(gates._group_has_live_members(200, proc_root=proc_root))

    def test_posix_tree_completes_when_only_zombies_remain_after_sigkill(self):
        child, killpg, clock = self.mock_posix_tree()
        gates.os.scandir.side_effect = os.scandir
        proc_root = self.root / "proc"
        self._write_proc_stat("proc", child.pid + 1, "S", child.pid, comm="grandchild")

        def signal_group(pid, sig):
            self.assertEqual(pid, child.pid)
            if sig == 9:
                self.assertEqual(clock.monotonic.return_value, 0.5)
                self._write_proc_stat("proc", child.pid + 1, "Z", child.pid, comm="grandchild")

        killpg.side_effect = signal_group
        with mock.patch.object(gates, "_PROC_ROOT", proc_root):
            gates.stop_tree(child)
        self.assertIn(mock.call(child.pid, 9), killpg.call_args_list)
        self.assertEqual(clock.monotonic.return_value, 0.5)
        child.wait.assert_called_once_with(timeout=0.5)
        child.kill.assert_not_called()

    @unittest.skipIf(os.name == "nt", "POSIX process groups")
    def test_timeout_kills_grandchild_ignoring_sigterm(self):
        subreaper = _enable_linux_subreaper(self)
        path = "tools/check_c_timeout.py"
        ready_file = self.root / "grandchild.pid"
        self.write(path, b"""
import os, signal, subprocess, sys, time
from pathlib import Path

ready = Path("grandchild.pid")
if len(sys.argv) == 1:
    subprocess.Popen([sys.executable, __file__, "grandchild"], start_new_session=False)
    while not ready.exists():
        time.sleep(0.01)
else:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    pending = ready.with_suffix(".tmp")
    pending.write_text(f"{os.getpid()} {os.getpgrp()}", encoding="ascii")
    pending.replace(ready)
time.sleep(60)
""")
        reaped = False

        def cleanup_grandchild():
            if reaped or not ready_file.exists():
                return
            pid, pgid = (int(tok) for tok in ready_file.read_text(encoding="ascii").split())
            try:
                if os.getpgid(pid) == pgid:
                    os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            if subreaper:
                _reap_child(pid, timeout=2.0)

        self.addCleanup(cleanup_grandchild)
        row = gates.run_file(self.root, "check-c", path, timeout=2.0)
        self.assertTrue(ready_file.exists(), row)
        grandchild_pid, grandchild_pgid = (int(tok) for tok in ready_file.read_text(encoding="ascii").split())
        self.assertEqual(row["status"], "failed")
        self.assertIn("timeout", row["reason"])
        self.assertEqual(row["cleanup_error"], "")
        self.assertEqual(row["returncode"], -signal.SIGTERM)
        if subreaper:
            waited_pid, status = _reap_child(grandchild_pid, timeout=2.0)
            self.assertEqual(waited_pid, grandchild_pid)
            reaped = True
            self.assertTrue(os.WIFSIGNALED(status), status)
            self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        else:
            try:
                os.kill(grandchild_pid, 0)
            except ProcessLookupError:
                pass
            else:
                parsed = gates._proc_stat(f"/proc/{grandchild_pid}/stat")
                if parsed is None:
                    with self.assertRaises(ProcessLookupError):
                        os.kill(grandchild_pid, 0)
                else:
                    state, member_pgid, threads = parsed
                    if member_pgid == grandchild_pgid:
                        self.assertIn(state, gates._DEAD_PROC_STATES)
                        self.assertLessEqual(threads, 1)
            reaped = True
        ready_file.unlink()  # Do not signal a potentially reused PID during cleanup.

    def test_normal_exit_does_not_stop_tree(self):
        self.write("tools/check_c_done.py", b"pass\n")
        with mock.patch.object(gates, "stop_tree") as stop:
            row = gates.run_file(self.root, "check-c", "tools/check_c_done.py", timeout=5)
        self.assertEqual(row["status"], "passed", row)
        stop.assert_not_called()

    @unittest.skipUnless(sys.platform == "win32", "Windows job structure")
    def test_windows_job_sets_kill_on_close_before_assignment(self):
        child = mock.Mock(_handle=42)
        with mock.patch.object(gates, "kernel32") as kernel:
            kernel.CreateJobObjectW.return_value = 7
            kernel.SetInformationJobObject.return_value = 1
            kernel.AssignProcessToJobObject.return_value = 1
            self.assertEqual(gates.windows_job(child), 7)
            job, info, data, size = kernel.SetInformationJobObject.call_args.args
            self.assertEqual((job, info, size), (7, 9, gates.ctypes.sizeof(gates.ExtendedLimits)))
            limits = gates.ctypes.cast(data, gates.ctypes.POINTER(gates.ExtendedLimits)).contents
            self.assertEqual(limits.BasicLimitInformation.LimitFlags, 0x2000)
            kernel.AssignProcessToJobObject.assert_called_once_with(7, 42)
            kernel.CloseHandle.assert_not_called()
            kernel.AssignProcessToJobObject.return_value = 0
            self.assertIsNone(gates.windows_job(child))
            kernel.CloseHandle.assert_called_once_with(7)
            kernel.SetInformationJobObject.return_value = 0
            kernel.AssignProcessToJobObject.reset_mock()
            self.assertIsNone(gates.windows_job(child))
            kernel.AssignProcessToJobObject.assert_not_called()
            self.assertEqual(kernel.CloseHandle.call_count, 2)

    def test_windows_tree_uses_taskkill_when_job_unavailable_or_termination_fails(self):
        for job, terminated in ((7, True), (7, False), (None, False)):
            child = mock.Mock(pid=98765)
            with self.subTest(job=job, terminated=terminated), mock.patch.object(gates, "os") as nt, \
                    mock.patch.object(gates, "kernel32", create=True) as kernel, \
                    mock.patch.object(subprocess, "run") as kill:
                nt.name = "nt"
                kernel.TerminateJobObject.return_value = terminated
                gates.stop_tree(child, job)
                if job:
                    kernel.TerminateJobObject.assert_called_once_with(job, 1)
                else:
                    kernel.TerminateJobObject.assert_not_called()
                if terminated:
                    kill.assert_not_called()
                else:
                    self.assertEqual(kill.call_args.args[0], ["taskkill", "/F", "/T", "/PID", "98765"])
                child.wait.assert_called_once_with(timeout=5)

    def test_failed_taskkill_still_kills_and_reaps_child(self):
        child = mock.Mock(pid=98765)
        with mock.patch.object(gates, "os") as nt, \
                mock.patch.object(subprocess, "run", side_effect=OSError("no taskkill")):
            nt.name = "nt"
            with self.assertRaisesRegex(OSError, "no taskkill"):
                gates.stop_tree(child)
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with(timeout=5)

    def test_all_requires_explicit_check_c_opt_in(self):
        for flags in ([], ["--include-check-c"]):
            with mock.patch.object(gates, "run_gate", return_value=[gates.result("test", "passed")]):
                code, doc = invoke(self.root, "--all", *flags)
            expected = {"frozen", "compile", "desktop", "eval"}
            if flags:
                expected.add("check-c")
            self.assertEqual(set(doc["gates"]), expected)
            self.assertEqual(code, 0)

    def test_timeout_stops_tree_and_does_not_pass(self):
        child = mock.Mock(returncode=None)
        child.wait.side_effect = subprocess.TimeoutExpired("child", 1)
        with mock.patch.object(subprocess, "Popen", return_value=child) as spawn, \
                mock.patch.object(gates, "windows_job", return_value=None), \
                mock.patch.object(gates, "stop_tree") as stop:
            row = gates.run_file(self.root, "check-c", "tools/check_c_example.py", 1)
        self.assertEqual(spawn.call_args.args[0], gates.python_command() + ["tools/check_c_example.py"])
        self.assertEqual(row["status"], "failed")
        self.assertIn("timeout", row["reason"])
        stop.assert_called_once_with(child, None)

    def test_cleanup_error_preserves_timeout_output_and_returncode(self):
        child = mock.Mock(returncode=None)
        child.wait.side_effect = subprocess.TimeoutExpired("child", 1)

        def spawn(*args, stdout, **kwargs):
            stdout.write(b"last message\r\n")
            return child

        def stop(proc, job):
            proc.returncode = 9
            raise OSError("cleanup failed")

        with mock.patch.object(subprocess, "Popen", side_effect=spawn), \
                mock.patch.object(gates, "windows_job", return_value=None), \
                mock.patch.object(gates, "stop_tree", side_effect=stop):
            row = gates.run_file(self.root, "check-c", "tools/check_c_example.py", 1)
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["reason"], "timeout after 1s")
        self.assertEqual(row["cleanup_error"], "cleanup failed")
        self.assertEqual(row["output"], "last message\n")
        self.assertEqual(row["returncode"], 9)
        self.assertFalse(row["truncated"])


if __name__ == "__main__":
    unittest.main()
