"""Regression tests for memoryview copies, CI gate trees, and wheel reachability."""

import ast
import io
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import check_wheel_reachability as wheel, ci_gate as gate

parallel = gate._PARALLEL


class NativeCopyTests(unittest.TestCase):
    def test_memoryview_copy_locks_exporter_until_copy_finishes(self):
        source = (ROOT / "native/crates/csl-recursion-native/src/alloc_guard.rs").read_text("ascii")
        body = source.split("pub fn copy_py_bytes_like(", 1)[1].split("ffi::PyBuffer_Release", 1)[0]
        self.assertIn("ffi::PyMemoryView_Check(obj.as_ptr())", body)
        self.assertIn('obj.getattr("obj").ok().filter(|b| !b.is_none())', body)
        self.assertRegex(
            body,
            r"with_critical_section\(base\.as_ref\(\)\.unwrap_or\(obj\), \|\| \{"
            r"[^}]*copy_nonoverlapping\(view\.buf",
        )


class GateTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(sys._xoptions, gil="0"))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.cmd_head = [sys.executable, "-X", "gil=0", "-X", "utf8", "-B"]

    def test_program_preserves_gil_option(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            gate.run_program(["example.py"])
        self.assertEqual(run.call_args.args[0], self.cmd_head + ["example.py"])

    def test_serial_tests_preserve_gil_option(self):
        with (
            patch.object(gate, "_run_bounded", return_value=subprocess.CompletedProcess([], 0)) as run,
            patch.object(gate, "read_counts"),
        ):
            for count in (False, True):
                gate.run_test_file("tools/test_ci_gate_and_wheel_hardening.py", count=count)
                self.assertEqual(run.call_args.args[1][: len(self.cmd_head)], self.cmd_head)

    def test_parallel_tests_preserve_gil_option(self):
        step = parallel.StepSpec("sample", "test", "sample.py")
        with patch.object(subprocess, "Popen") as spawn:
            spawn.return_value.returncode = 0
            outcome = parallel.execute_test_subprocess(
                step,
                root=ROOT,
                timeout=5,
                has_script_entry=lambda path: True,
                unittest_runner="",
                counted_module_name=gate.counted_module_name,
                read_counts=gate.read_counts,
            )
        self.assertIsNone(outcome.error)
        self.assertEqual(spawn.call_args.args[0], self.cmd_head + ["sample.py"])

    def test_default_command_does_not_disable_gil(self):
        sys._xoptions.pop("gil")
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            gate.run_program(["example.py"])
        self.assertEqual(run.call_args.args[0], [sys.executable, "-X", "utf8", "-B", "example.py"])

    def test_serial_timeout_kills_tree_then_reaps(self):
        args = [sys.executable, "-c", "pass"]
        with patch.object(parallel, "_TrackedProc") as tracked, patch.object(subprocess, "Popen") as spawn:
            tracked.return_value.wait_and_reap.side_effect = [False, True]
            process = spawn.return_value
            process.__enter__.return_value = process
            process.communicate.side_effect = [subprocess.TimeoutExpired(args, 1), (None, None)]
            with self.assertRaisesRegex(SystemExit, "sample did not end within 1 seconds"):
                gate._run_bounded("sample", args, ROOT, 1, None)
            tracked.assert_called_once_with(spawn.return_value)
            for name, value in parallel._spawn_kwargs().items():
                self.assertEqual(spawn.call_args.kwargs[name], value)
            self.assertEqual(
                [call[0] for call in tracked.return_value.method_calls],
                ["wait_and_reap", "kill_tree", "wait_and_reap"],
            )


class WheelEdgeTests(unittest.TestCase):
    def edges(self, source, *, is_pkg=False):
        modules = {f"pkg.{name}": name for name in ("dead", "a", "b", "c", "d")}
        return wheel._extract_edges(ast.parse(source), "pkg" if is_pkg else "pkg.main", is_pkg, modules, {}, {})

    def test_only_runtime_branches_contribute(self):
        for guard in ("TYPE_CHECKING", "typing.TYPE_CHECKING", "False"):
            source = (
                f"if {guard}:\n    from . import dead\n    import_module('pkg.dead')\n"
                "else:\n    from . import a\nif flag:\n    import pkg.b\nelse:\n    import pkg.c\n"
            )
            self.assertEqual(self.edges(source), {"a", "b", "c"}, guard)

    def test_literal_import_module_calls(self):
        source = (
            "def load():\n    use(importlib.import_module('pkg.a'))\n    import_module('pkg.b')\n"
            "    import_module('.c', __package__)\n    importlib.import_module('.d', 'pkg')\n"
            "    other.import_module('pkg.dead')\n    import_module('.dead', variable)\n"
        )
        for is_pkg in (False, True):
            self.assertEqual(self.edges(source, is_pkg=is_pkg), {"a", "b", "c", "d"})


if __name__ == "__main__":
    unittest.main()
