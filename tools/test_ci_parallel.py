#!/usr/bin/env python3
"""Standalone unit and integration tests for bounded parallel execution in tools/ci_gate.py."""
from __future__ import annotations

import contextlib
import ctypes
import gc
import importlib.util
import io
import os
import shutil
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


class JobResolutionTests(unittest.TestCase):
    def test_default_jobs_caps_at_four_and_handles_missing_cpu_count(self) -> None:
        for cpus, expected in ((1, 1), (2, 2), (3, 3), (4, 4), (16, 4), (None, 2)):
            with self.subTest(cpus=cpus), mock.patch.object(os, "cpu_count", return_value=cpus):
                self.assertEqual(ci_parallel.default_jobs(), expected)
                self.assertEqual(ci_parallel.resolve_jobs(None, {}), expected)

    def test_env_and_cli_precedence(self) -> None:
        self.assertEqual(ci_parallel.resolve_jobs(None, {ci_parallel.JOBS_ENV: "3"}), 3)
        self.assertEqual(ci_parallel.resolve_jobs(None, {ci_parallel.JOBS_ENV: " 6 "}), 6)
        self.assertEqual(ci_parallel.resolve_jobs(2, {ci_parallel.JOBS_ENV: "8"}), 2)
        self.assertEqual(ci_parallel.resolve_jobs("1", {ci_parallel.JOBS_ENV: "8"}), 1)

    def test_invalid_jobs_values_fail_closed(self) -> None:
        for bad in (0, -1, "0", "-4", "many", "1.5", True, False):
            with self.subTest(cli=bad), self.assertRaises(SystemExit) as raised:
                ci_parallel.resolve_jobs(bad, {})
            self.assertIn("--jobs", str(raised.exception))
        for bad_env in ("0", "-2", "auto", "2.5"):
            with self.subTest(env=bad_env), self.assertRaises(SystemExit) as raised:
                ci_parallel.resolve_jobs(None, {ci_parallel.JOBS_ENV: bad_env})
            self.assertIn(ci_parallel.JOBS_ENV, str(raised.exception))

    def test_cli_help_and_main_jobs_plumbing(self) -> None:
        done = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", str(HERE / "ci_gate.py"), "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("--jobs", done.stdout)
        self.assertIn(ci_parallel.JOBS_ENV, done.stdout)
        with mock.patch.object(ci_gate, "decide_run_full", return_value=True), mock.patch.object(
            ci_gate, "emit_output"
        ), mock.patch.object(ci_gate, "run_suite") as suite:
            with mock.patch.object(sys, "argv", ["ci_gate.py", "--jobs", "3"]):
                self.assertEqual(ci_gate.main(), 0)
            suite.assert_called_once_with(jobs=3)
            suite.reset_mock()
            with mock.patch.object(sys, "argv", ["ci_gate.py"]):
                self.assertEqual(ci_gate.main(), 0)
            suite.assert_called_once_with()
            suite.reset_mock()
            with mock.patch.object(sys, "argv", ["ci_gate.py", "--jobs", "0"]), self.assertRaises(SystemExit) as raised:
                ci_gate.main()
            self.assertIn("--jobs", str(raised.exception))
            suite.assert_not_called()


class DeterministicParallelEngineTests(unittest.TestCase):
    def _steps(self, *specs: tuple[str, bool]) -> list[ci_parallel.StepSpec]:
        return [ci_parallel.StepSpec(key=n, kind="test", target=n, count=False, serial=s) for n, s in specs]

    def test_parallel_batch_runs_steps_concurrently(self) -> None:
        steps = self._steps(("t0", False), ("t1", False), ("t2", False), ("t3", False))
        barrier = threading.Barrier(4, timeout=5.0)
        gate = ci_gate.GateRun(keep_going=True, max_red=20)
        out = io.StringIO()

        def worker(step: ci_parallel.StepSpec, _tracker, _idx: int) -> ci_parallel.StepOutcome:
            barrier.wait()
            return ci_parallel.StepOutcome(step, f"RUN {step.key}", stdout=f"ok:{step.key}\n")

        with contextlib.redirect_stdout(out):
            ci_parallel.run_steps(
                steps, jobs=4, gate=gate, counts_out={},
                run_serial=lambda _s: self.fail("unexpected serial call"), run_parallel=worker,
            )
        self.assertEqual(gate.red, [])
        self.assertEqual(
            out.getvalue().splitlines(),
            ["RUN t0", "ok:t0", "RUN t1", "ok:t1", "RUN t2", "ok:t2", "RUN t3", "ok:t3"],
        )

    def test_deterministic_report_order_despite_reverse_completion(self) -> None:
        steps = self._steps(*[(f"step_{i}", False) for i in range(4)])
        gates = [threading.Event() for _ in range(4)]
        finished_order: list[int] = []
        finish_lock = threading.Lock()
        gate = ci_gate.GateRun(keep_going=True, max_red=20)
        out = io.StringIO()

        def worker(step: ci_parallel.StepSpec, _tracker, idx: int) -> ci_parallel.StepOutcome:
            # Force reverse completion: idx 3 finishes first, then 2, 1, 0.
            if idx < 3:
                self.assertTrue(gates[idx + 1].wait(timeout=5.0))
            with finish_lock:
                finished_order.append(idx)
            gates[idx].set()
            return ci_parallel.StepOutcome(step, f"RUN {step.key}", stdout=f"out-{idx}\n")

        with contextlib.redirect_stdout(out):
            ci_parallel.run_steps(
                steps, jobs=4, gate=gate, counts_out={},
                run_serial=lambda _s: self.fail("unexpected serial call"), run_parallel=worker,
            )
        self.assertEqual(finished_order, [3, 2, 1, 0])
        self.assertEqual(
            out.getvalue().splitlines(),
            ["RUN step_0", "out-0", "RUN step_1", "out-1", "RUN step_2", "out-2", "RUN step_3", "out-3"],
        )

    def test_failure_propagation_keep_going_preserves_planned_red_order(self) -> None:
        steps = self._steps(("a", False), ("b", False), ("c", False), ("d", False))
        c_done = threading.Event()
        gate = ci_gate.GateRun(keep_going=True, max_red=20)
        out, err = io.StringIO(), io.StringIO()

        def worker(step: ci_parallel.StepSpec, _tracker, idx: int) -> ci_parallel.StepOutcome:
            if idx == 2:
                c_done.set()
                return ci_parallel.StepOutcome(step, f"RUN {step.key}", error=SystemExit("gate failed: c (exit 1)"))
            if idx == 0:
                self.assertTrue(c_done.wait(timeout=5.0))
                return ci_parallel.StepOutcome(step, f"RUN {step.key}", error=RuntimeError("boom-a"))
            return ci_parallel.StepOutcome(step, f"RUN {step.key}")

        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            ci_parallel.run_steps(steps, jobs=4, gate=gate, counts_out={}, run_serial=lambda _s: None, run_parallel=worker)
            with self.assertRaises(SystemExit) as raised:
                gate.finish()
        self.assertIn("CI_GATE_FAIL: 2 red step(s)", str(raised.exception))
        red_lines = [line for line in out.getvalue().splitlines() if line.startswith("CI_GATE_RED")]
        self.assertEqual(red_lines[0], "CI_GATE_RED count=2 (red steps in run order)")
        self.assertIn("CI_GATE_RED 1/2 RuntimeError: boom-a", red_lines[1])
        self.assertEqual(red_lines[2], "CI_GATE_RED 2/2 gate failed: c (exit 1)")

    def test_fail_fast_waits_for_earlier_steps_and_aborts_later_steps(self) -> None:
        steps = self._steps(("slow_ok", False), ("fast_red", False), ("later", False), ("queued", False))
        fast_failed = threading.Event()
        queued_ran: list[str] = []
        gate = ci_gate.GateRun(keep_going=False, max_red=20)
        out = io.StringIO()

        def worker(step: ci_parallel.StepSpec, tracker: ci_parallel.ProcTracker, idx: int) -> ci_parallel.StepOutcome:
            if idx == 1:
                fast_failed.set()
                return ci_parallel.StepOutcome(step, f"RUN {step.key}", error=SystemExit("gate failed: fast_red (exit 2)"))
            if idx == 0:
                self.assertTrue(fast_failed.wait(timeout=5.0))
                time.sleep(0.05)
                return ci_parallel.StepOutcome(step, f"RUN {step.key}", stdout="slow-finished\n")
            if idx == 2:
                deadline = time.monotonic() + 5.0
                while not tracker.should_skip(idx) and time.monotonic() < deadline:
                    time.sleep(0.01)
                return ci_parallel.StepOutcome(step, f"RUN {step.key}")
            queued_ran.append(step.key)
            return ci_parallel.StepOutcome(step, f"RUN {step.key}")

        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as raised:
            ci_parallel.run_steps(steps, jobs=3, gate=gate, counts_out={}, run_serial=lambda _s: None, run_parallel=worker)
        self.assertEqual(str(raised.exception), "gate failed: fast_red (exit 2)")
        self.assertEqual(out.getvalue().splitlines(), ["RUN slow_ok", "slow-finished", "RUN fast_red"])
        self.assertEqual(queued_ran, [])

    def test_max_red_stops_batch_at_exact_limit(self) -> None:
        steps = self._steps(*[(f"bad_{i}", False) for i in range(6)])
        gate = ci_gate.GateRun(keep_going=True, max_red=2)
        out, err = io.StringIO(), io.StringIO()

        def worker(step: ci_parallel.StepSpec, _tracker, _idx: int) -> ci_parallel.StepOutcome:
            return ci_parallel.StepOutcome(step, f"RUN {step.key}", error=SystemExit(f"gate failed: {step.key} (exit 1)"))

        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as raised:
            ci_parallel.run_steps(steps, jobs=3, gate=gate, counts_out={}, run_serial=lambda _s: None, run_parallel=worker)
        self.assertIn("CI_GATE_FAIL: 2 red step(s)", str(raised.exception))
        red_lines = [line for line in out.getvalue().splitlines() if line.startswith("CI_GATE_RED")]
        self.assertIn("CI_GATE_MAX_RED=2", red_lines[0])
        self.assertEqual(red_lines[1:], [
            "CI_GATE_RED count=2 (red steps in run order)",
            "CI_GATE_RED 1/2 gate failed: bad_0 (exit 1)",
            "CI_GATE_RED 2/2 gate failed: bad_1 (exit 1)",
        ])

    def test_jobs_one_uses_exact_sequential_fallback(self) -> None:
        steps = self._steps(("a", False), ("b", True), ("c", False))
        seen: list[str] = []
        gate = ci_gate.GateRun(keep_going=True, max_red=20)
        ci_parallel.run_steps(
            steps, jobs=1, gate=gate, counts_out={},
            run_serial=lambda step: seen.append(step.key),
            run_parallel=lambda *_a: self.fail("parallel worker must not run when jobs=1"),
        )
        self.assertEqual(seen, ["a", "b", "c"])

    def test_serial_tagged_steps_act_as_strict_barriers(self) -> None:
        steps = self._steps(("p0", False), ("p1", False), ("s_mid", True), ("p2", False), ("p3", False), ("s_end", True))
        b1, b2 = threading.Barrier(2, timeout=5.0), threading.Barrier(2, timeout=5.0)
        events: list[str] = []
        active, lock = 0, threading.Lock()
        gate = ci_gate.GateRun(keep_going=True, max_red=20)

        def run_parallel(step: ci_parallel.StepSpec, _tracker, _idx: int) -> ci_parallel.StepOutcome:
            nonlocal active
            with lock:
                active += 1
            try:
                (b1 if step.key in ("p0", "p1") else b2).wait()
                with lock:
                    events.append(f"done:{step.key}")
                return ci_parallel.StepOutcome(step, f"RUN {step.key}")
            finally:
                with lock:
                    active -= 1

        def run_serial(step: ci_parallel.StepSpec) -> None:
            with lock:
                self.assertEqual(active, 0, f"parallel worker still active during serial step {step.key}")
                events.append(f"serial:{step.key}")

        with contextlib.redirect_stdout(io.StringIO()):
            ci_parallel.run_steps(steps, jobs=4, gate=gate, counts_out={}, run_serial=run_serial, run_parallel=run_parallel)
        mid, end = events.index("serial:s_mid"), events.index("serial:s_end")
        self.assertEqual(set(events[:mid]), {"done:p0", "done:p1"})
        self.assertEqual(set(events[mid + 1 : end]), {"done:p2", "done:p3"})
        self.assertEqual(end, len(events) - 1)

    def test_build_steps_tags_programs_and_serial_tests(self) -> None:
        self.assertTrue(ci_parallel.SERIAL_TESTS <= set(ci_gate.assert_tests_accounted()))
        contract = [
            ("schemas/control-plane/v3/planning/materialize.py", "--check"),
            ("scripts/tests/v3/planning/schema.test.py",),
        ]
        extra = [
            ("core/recursion_core/tui/tests/test_stop_load.py",),
            ("core/recursion_core/daemon/tests/test_gui_early_answer_whole.py",),
            ("core/recursion_core/approvals/tests/test_soundgate_barrier.py",),
            ("core/recursion_core/child_env/tests/test_simulated_windows_share_0.py",),
            ("core/recursion_core/control/mcp/client/tests/test_590c7_flood_guard_and_late_progress.py",),
            ("tools/test_example.py",),
        ]
        built = ci_parallel.build_steps(contract, extra, strict_files={"core/recursion_core/tui/tests/test_stop_load.py"})
        self.assertEqual(
            [(s.key, s.kind, s.count, s.serial) for s in built],
            [
                ("schemas/control-plane/v3/planning/materialize.py --check", "program", False, True),
                ("scripts/tests/v3/planning/schema.test.py", "test", False, False),
                ("core/recursion_core/tui/tests/test_stop_load.py", "test", True, True),
                ("core/recursion_core/daemon/tests/test_gui_early_answer_whole.py", "test", False, True),
                ("core/recursion_core/approvals/tests/test_soundgate_barrier.py", "test", False, True),
                ("core/recursion_core/child_env/tests/test_simulated_windows_share_0.py", "test", False, True),
                ("core/recursion_core/control/mcp/client/tests/test_590c7_flood_guard_and_late_progress.py", "test", False, True),
                ("tools/test_example.py", "test", False, False),
            ],
        )


class SubprocessIsolationAndGateIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Path(tempfile.mkdtemp(prefix="ci-par-"))
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)

    def _exec_step(
        self,
        step: ci_parallel.StepSpec,
        *,
        timeout: int = 30,
        tracker: ci_parallel.ProcTracker | None = None,
        step_index: int = 0,
    ) -> ci_parallel.StepOutcome:
        return ci_parallel.execute_test_subprocess(
            step, root=self.repo, timeout=timeout, has_script_entry=ci_gate.has_script_entry,
            unittest_runner=ci_gate.UNITTEST_FILE_RUNNER, counted_module_name=ci_gate.counted_module_name,
            read_counts=ci_gate.read_counts, core_root=ci_gate.CORE_ROOT, tracker=tracker, step_index=step_index,
        )

    def test_parallel_subprocesses_get_distinct_clean_tempdirs(self) -> None:
        template = (
            "import os, tempfile, time, unittest\n"
            "from pathlib import Path\n"
            "class Iso(unittest.TestCase):\n"
            "    def test_isolated_tmp(self):\n"
            "        tmp = Path(tempfile.gettempdir())\n"
            "        self.assertEqual(os.environ['TMPDIR'], str(tmp))\n"
            "        self.assertEqual(os.environ['TEMP'], str(tmp))\n"
            "        self.assertEqual(os.environ['TMP'], str(tmp))\n"
            "        self.assertEqual(list(tmp.iterdir()), [])\n"
            "        marker = tmp / 'shared_name.txt'\n"
            "        marker.write_text('{tag}', encoding='utf-8')\n"
            "        time.sleep(0.05)\n"
            "        self.assertEqual(marker.read_text(encoding='utf-8'), '{tag}')\n"
            "        print('TMP_USED={tag}:' + str(tmp), flush=True)\n"
        )
        rels = [f"tools/test_iso_{i}.py" for i in range(4)]
        for idx, rel in enumerate(rels):
            _write(self.repo / rel, template.format(tag=f"w{idx}"))
        # Mark one as STRICT-counted to verify counts file stays outside child TMPDIR.
        steps = [
            ci_parallel.StepSpec(rel, "test", rel, count=(idx == 1), serial=False)
            for idx, rel in enumerate(rels)
        ]
        counts: dict[str, object] = {}
        gate = ci_gate.GateRun(keep_going=True, max_red=20)
        out, err = io.StringIO(), io.StringIO()

        def run_parallel(step: ci_parallel.StepSpec, tracker: ci_parallel.ProcTracker, idx: int):
            return self._exec_step(step, timeout=30, tracker=tracker, step_index=idx)

        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            ci_parallel.run_steps(
                steps, jobs=4, gate=gate, counts_out=counts, run_serial=lambda _s: None, run_parallel=run_parallel
            )
        self.assertEqual(gate.red, [], err.getvalue())
        used_lines = [line for line in out.getvalue().splitlines() if line.startswith("TMP_USED=")]
        self.assertEqual(len(used_lines), 4, out.getvalue())
        tags = [line.split("=", 1)[1].split(":", 1)[0] for line in used_lines]
        dirs = [line.split(":", 1)[1] for line in used_lines]
        self.assertEqual(tags, ["w0", "w1", "w2", "w3"])
        self.assertEqual(len(set(dirs)), 4)
        host_tmp = os.path.normcase(os.path.realpath(tempfile.gettempdir()))
        for used in dirs:
            self.assertNotEqual(os.path.normcase(os.path.realpath(used)), host_tmp)
        self.assertIn(rels[1], counts)
        self.assertEqual(counts[rels[1]].executed, 1)

    def test_parallel_and_sequential_run_suite_parity(self) -> None:
        _write(self.repo / "core" / "sample_pkg" / "__init__.py", "VAL = 42\n")
        _write(self.repo / "core" / "sample_pkg" / "tests" / "__init__.py", "")
        _write(self.repo / "tools" / "test_ci_gate.py", "import unittest\nclass G(unittest.TestCase):\n    def test_ok(self): pass\n")
        _write(self.repo / "core" / "sample_pkg" / "tests" / "test_strict.py",
               "import unittest, sample_pkg\nclass S(unittest.TestCase):\n    def test_val(self): self.assertEqual(sample_pkg.VAL, 42)\n")
        _write(self.repo / "tools" / "test_plain_a.py", "import unittest\nclass A(unittest.TestCase):\n    def test_ok(self): pass\n")
        _write(self.repo / "tools" / "test_plain_b.py", 'if __name__ == "__main__":\n    raise SystemExit(0)\n')
        tests = ["core/sample_pkg/tests/test_strict.py", "tools/test_ci_gate.py", "tools/test_plain_a.py", "tools/test_plain_b.py"]
        areas = (ci_gate.StrictArea("sample strict", ("core/sample_pkg/tests/",)),)

        def invoke(jobs: int) -> list[str]:
            out = io.StringIO()
            environ = {k: v for k, v in os.environ.items() if not k.startswith("CI_GATE_")}
            with mock.patch.dict(os.environ, environ, clear=True), mock.patch.object(ci_gate, "ROOT", self.repo), \
                    mock.patch.object(ci_gate, "STRICT_AREAS", areas), mock.patch.object(ci_gate, "run_lightweight"), \
                    mock.patch.object(ci_gate, "byte_compile"), mock.patch.object(ci_gate, "suite_test_files", return_value=tests), \
                    mock.patch.object(ci_gate, "contract_programs", return_value=[]), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                ci_gate.run_suite(jobs=jobs)
            return [line for line in out.getvalue().splitlines() if line.startswith(("RUN ", "STRICT area ", "CI_GATE_PASS"))]

        seq_lines, par_lines = invoke(1), invoke(4)
        self.assertEqual(par_lines, seq_lines)
        self.assertEqual(par_lines[:4], [
            "RUN unittest tools/test_ci_gate.py",
            "RUN unittest core/sample_pkg/tests/test_strict.py (counted: STRICT area)",
            "RUN unittest tools/test_plain_a.py",
            "RUN tools/test_plain_b.py",
        ])
        self.assertTrue(par_lines[-1].startswith("CI_GATE_PASS"))

    def test_execute_test_subprocess_enforces_timeout(self) -> None:
        rel = "tools/test_hang.py"
        _write(
            self.repo / rel,
            "import time, unittest\nclass H(unittest.TestCase):\n"
            "    def test_hang(self):\n        time.sleep(30)\n",
        )
        step = ci_parallel.StepSpec(rel, "test", rel, count=False, serial=False)
        outcome = self._exec_step(step, timeout=1)
        self.assertIsInstance(outcome.error, SystemExit)
        self.assertIn("did not end within 1 seconds", str(outcome.error))
        self.assertIn("RUN_TIMEOUT", str(outcome.error))

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        if os.name == "nt":
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            try:
                code = ctypes.c_ulong(0)
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        try:
            status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return True
        for line in status.splitlines():
            if line.startswith("State:"):
                return line.split(":", 1)[1].strip()[:1] not in ("Z", "X")
        return True

    def _assert_pids_dead(self, pids: list[int], timeout: float = 3.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not any(self._pid_alive(pid) for pid in pids):
                return
            time.sleep(0.05)
        alive = [pid for pid in pids if self._pid_alive(pid)]
        self.fail(f"process(es) survived cleanup: {alive}")

    def _write_grandchild_sleeper(self, rel: str, pid_file: Path) -> None:
        _write(
            self.repo / rel,
            "import os, subprocess, sys, time, unittest\n"
            "from pathlib import Path\n"
            "class Spawner(unittest.TestCase):\n"
            "    def test_spawns_grandchild(self):\n"
            "        # Grandchild inherits stdout and stderr pipes directly.\n"
            "        gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"        tmp = Path({str(pid_file)!r} + '.tmp')\n"
            f"        tmp.write_text(f'{{os.getpid()}},{{gc.pid}}\\n', encoding='utf-8')\n"
            f"        tmp.replace(Path({str(pid_file)!r}))\n"
            "        time.sleep(60)\n",
        )

    def test_timeout_kills_grandchild_holding_inherited_pipes_and_closes_handles(self) -> None:
        pid_file = self.repo / "timeout_pids.txt"
        rel = "tools/test_grandchild_timeout.py"
        self._write_grandchild_sleeper(rel, pid_file)
        step = ci_parallel.StepSpec(rel, "test", rel, count=False, serial=False)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            started = time.monotonic()
            outcome = self._exec_step(step, timeout=2)
            elapsed = time.monotonic() - started
            gc.collect()
        self.assertLess(elapsed, 12.0, "timeout stalled waiting on grandchild open pipes")
        self.assertIsInstance(outcome.error, SystemExit)
        self.assertIn("RUN_TIMEOUT", str(outcome.error))
        self.assertTrue(pid_file.is_file(), "test child never spawned grandchild before timeout")
        pids = [int(part) for part in pid_file.read_text(encoding="utf-8").strip().split(",")]
        self.assertEqual(len(pids), 2)
        self._assert_pids_dead(pids)
        res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(res_warnings, [], [str(w.message) for w in res_warnings])

    def test_fail_fast_abort_kills_in_flight_grandchild_and_closes_handles(self) -> None:
        pid_file = self.repo / "abort_pids.txt"
        rel_fail = "tools/test_a_wait_then_fail.py"
        rel_hang = "tools/test_b_grandchild_hang.py"
        _write(
            self.repo / rel_fail,
            "import time, unittest\n"
            "from pathlib import Path\n"
            "class WaitFail(unittest.TestCase):\n"
            "    def test_wait_then_fail(self):\n"
            f"        marker = Path({str(pid_file)!r})\n"
            "        deadline = time.monotonic() + 10.0\n"
            "        while not marker.is_file() and time.monotonic() < deadline:\n"
            "            time.sleep(0.05)\n"
            "        self.assertTrue(marker.is_file(), 'sibling never wrote pid file')\n"
            "        self.fail('planned fail-fast trigger')\n",
        )
        self._write_grandchild_sleeper(rel_hang, pid_file)
        steps = [
            ci_parallel.StepSpec(rel_fail, "test", rel_fail, count=False, serial=False),
            ci_parallel.StepSpec(rel_hang, "test", rel_hang, count=False, serial=False),
        ]
        gate = ci_gate.GateRun(keep_going=False, max_red=20)

        def run_parallel(step: ci_parallel.StepSpec, tracker: ci_parallel.ProcTracker, idx: int):
            return self._exec_step(step, timeout=30, tracker=tracker, step_index=idx)

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            started = time.monotonic()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    ci_parallel.run_steps(
                        steps, jobs=2, gate=gate, counts_out={}, run_serial=lambda _s: None, run_parallel=run_parallel
                    )
            elapsed = time.monotonic() - started
            gc.collect()
        self.assertLess(elapsed, 12.0, "fail-fast abort stalled waiting on grandchild open pipes")
        self.assertIn(rel_fail, str(raised.exception))
        pids = [int(part) for part in pid_file.read_text(encoding="utf-8").strip().split(",")]
        self.assertEqual(len(pids), 2)
        self._assert_pids_dead(pids)
        res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(res_warnings, [], [str(w.message) for w in res_warnings])

    def test_posix_group_kill_and_fallback_under_tracked_proc(self) -> None:
        class FakeProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid
                self.returncode: int | None = None
                self.terminated = 0
                self.killed = 0
                self.polled = 0

            def terminate(self) -> None:
                self.terminated += 1

            def kill(self) -> None:
                self.killed += 1

            def poll(self) -> int | None:
                self.polled += 1
                self.returncode = -9
                return -9

        with mock.patch.object(ci_parallel.os, "name", "posix"):
            self.assertEqual(ci_parallel._spawn_kwargs(), {"start_new_session": True})
            signals: list[tuple[int, int]] = []
            proc = FakeProc(4321)
            sigterm = getattr(ci_parallel.signal, "SIGTERM", 15)
            sigkill = getattr(ci_parallel.signal, "SIGKILL", 9)
            with mock.patch.object(ci_parallel.os, "killpg", side_effect=lambda p, s: signals.append((p, s)), create=True), \
                    mock.patch.object(ci_parallel.signal, "SIGKILL", sigkill, create=True):
                tracked = ci_parallel._TrackedProc(proc)
                tracked.kill_tree(grace=0.0)
                self.assertTrue(tracked.wait_and_reap(time.monotonic() + 1.0))
            self.assertEqual(signals, [(4321, sigterm), (4321, sigkill)])
            self.assertGreaterEqual(proc.polled, 1)

            # PermissionError on killpg falls back to direct proc.terminate / proc.kill.
            proc2 = FakeProc(4322)
            with mock.patch.object(ci_parallel.os, "killpg", side_effect=PermissionError("denied"), create=True), \
                    mock.patch.object(ci_parallel.signal, "SIGKILL", sigkill, create=True):
                ci_parallel._terminate_process_tree(proc2, grace=0.0)
            self.assertEqual((proc2.terminated, proc2.killed), (1, 1))

    def test_escaped_grandchild_holding_stdout_never_blocks_return(self) -> None:
        pid_file = self.repo / "escaped_gc.pid"
        rel = "tools/test_escaped_grandchild.py"
        _write(
            self.repo / rel,
            "import os, subprocess, sys, unittest\n"
            "from pathlib import Path\n"
            "class Escaped(unittest.TestCase):\n"
            "    def test_leaves_escaped_grandchild_holding_stdout(self):\n"
            "        kw = {'creationflags': subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == 'nt' "
            "else {'start_new_session': True}\n"
            "        gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(4)'], **kw)\n"
            f"        Path({str(pid_file)!r}).write_text(str(gc.pid), encoding='utf-8')\n"
            "        print('BEFORE_EXIT_MARKER', flush=True)\n",
        )

        def _cleanup_gc() -> None:
            if not pid_file.is_file():
                return
            try:
                pid = int(pid_file.read_text(encoding="utf-8").strip())
            except ValueError:
                return
            if os.name == "nt":
                ci_parallel._taskkill_tree(pid)
            else:
                try:
                    os.kill(pid, 9)
                except OSError:
                    pass

        self.addCleanup(_cleanup_gc)
        step = ci_parallel.StepSpec(rel, "test", rel, count=False, serial=False)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            started = time.monotonic()
            outcome = self._exec_step(step, timeout=10)
            elapsed = time.monotonic() - started
            gc.collect()
        self.assertIsNone(outcome.error)
        self.assertIn("BEFORE_EXIT_MARKER", outcome.stdout)
        self.assertLess(elapsed, 2.5, "parent blocked waiting on escaped grandchild stdout handle")
        res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(res_warnings, [], [str(w.message) for w in res_warnings])

    def test_abort_after_never_signals_reaped_process_or_races_reap(self) -> None:
        class RaceProc:
            def __init__(self, pid: int, rc: int | None = None) -> None:
                self.pid = pid
                self.returncode: int | None = rc

            def poll(self) -> int | None:
                self.returncode = 0
                return 0

            def terminate(self) -> None:
                pass

            def kill(self) -> None:
                pass

        sigkill = getattr(ci_parallel.signal, "SIGKILL", 9)
        for platform_name in ("posix", "nt"):
            with self.subTest(platform=platform_name), mock.patch.object(ci_parallel.os, "name", platform_name):
                tracker = ci_parallel.ProcTracker()
                p_done = RaceProc(9001)
                tracked = ci_parallel._TrackedProc(p_done)
                self.assertTrue(tracker.register(1, tracked))
                self.assertTrue(tracked.wait_and_reap(time.monotonic() + 1.0))
                self.assertTrue(tracked.reaped)
                calls: list[object] = []
                with mock.patch.object(ci_parallel.os, "killpg", side_effect=lambda *a: calls.append(a), create=True), \
                        mock.patch.object(ci_parallel, "_taskkill_tree", side_effect=lambda pid: calls.append(pid) or True), \
                        mock.patch.object(ci_parallel.signal, "SIGKILL", sigkill, create=True):
                    tracker.abort_after(-1)
                self.assertEqual(calls, [])

                violations: list[str] = []
                for idx in range(30):
                    t_race = ci_parallel.ProcTracker()
                    rp = RaceProc(9100 + idx)
                    tr = ci_parallel._TrackedProc(rp)
                    t_race.register(1, tr)
                    barrier = threading.Barrier(2, timeout=5.0)

                    def check_unreaped(*_args, cur_tr=tr, cur_rp=rp):
                        if cur_tr.reaped or cur_rp.returncode is not None:
                            violations.append(f"signaled after reap pid={cur_rp.pid}")
                        return True

                    def do_reap() -> None:
                        barrier.wait()
                        tr.wait_and_reap(time.monotonic() + 1.0)

                    def do_abort() -> None:
                        barrier.wait()
                        t_race.abort_after(-1)

                    with mock.patch.object(ci_parallel, "TERM_GRACE_SECONDS", 0.005), \
                            mock.patch.object(ci_parallel.os, "killpg", side_effect=check_unreaped, create=True), \
                            mock.patch.object(ci_parallel, "_taskkill_tree", side_effect=check_unreaped), \
                            mock.patch.object(ci_parallel.signal, "SIGKILL", sigkill, create=True):
                        th1 = threading.Thread(target=do_reap)
                        th2 = threading.Thread(target=do_abort)
                        th1.start()
                        th2.start()
                        th1.join(timeout=5.0)
                        th2.join(timeout=5.0)
                    self.assertTrue(tr.is_reaped())
                self.assertEqual(violations, [])

    def test_posix_abort_defers_reap_until_sigkill_completes(self) -> None:
        events: list[str] = []
        term_sent = threading.Event()
        sigterm = getattr(ci_parallel.signal, "SIGTERM", 15)
        sigkill = getattr(ci_parallel.signal, "SIGKILL", 9)

        class FastExitLeader:
            pid = 7777
            returncode: int | None = None

            def poll(self) -> int | None:
                events.append("reap")
                self.returncode = -15
                return -15

        def fake_killpg(pid: int, sig: int) -> None:
            events.append(f"killpg:{pid}:{sig}")
            if sig == sigterm:
                term_sent.set()

        tracker = ci_parallel.ProcTracker()
        tracked = ci_parallel._TrackedProc(FastExitLeader())
        tracker.register(1, tracked)
        with mock.patch.object(ci_parallel.os, "name", "posix"), \
                mock.patch.object(ci_parallel, "TERM_GRACE_SECONDS", 0.08), \
                mock.patch.object(ci_parallel.os, "killpg", side_effect=fake_killpg, create=True), \
                mock.patch.object(ci_parallel.signal, "SIGKILL", sigkill, create=True):
            reaper = threading.Thread(target=lambda: (term_sent.wait(5.0), tracked.wait_and_reap(time.monotonic() + 2.0)))
            reaper.start()
            tracker.abort_after(-1)
            reaper.join(timeout=5.0)
        self.assertEqual(events, [f"killpg:7777:{sigterm}", f"killpg:7777:{sigkill}", "reap"])
        self.assertFalse(tracked.abort_in_progress)
        self.assertTrue(tracked.is_reaped())

    @unittest.skipIf(os.name == "nt", "POSIX SIGTERM/SIGKILL process-group semantics")
    def test_posix_abort_kills_sigterm_ignoring_grandchild_after_leader_exits(self) -> None:
        pid_file = self.repo / "sigign_pids.txt"
        script = (
            "import os, signal, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "gc = subprocess.Popen([sys.executable, '-c', "
            "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
            f"tmp = Path({str(pid_file)!r} + '.tmp')\n"
            f"tmp.write_text(f'{{os.getpid()}},{{gc.pid}}\\n', encoding='utf-8')\n"
            f"tmp.replace(Path({str(pid_file)!r}))\n"
            "time.sleep(60)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-X", "utf8", "-B", "-c", script],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **ci_parallel._spawn_kwargs(),
        )
        tracked = ci_parallel._TrackedProc(proc)
        tracker = ci_parallel.ProcTracker()
        tracker.register(1, tracked)
        reaper = threading.Thread(target=tracked.wait_and_reap, args=(time.monotonic() + 10.0,))
        reaper.start()
        try:
            deadline = time.monotonic() + 5.0
            while not pid_file.is_file() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(pid_file.is_file(), "leader never wrote pid file")
            pids = [int(x) for x in pid_file.read_text(encoding="utf-8").strip().split(",")]
            tracker.abort_after(-1)
            reaper.join(timeout=5.0)
            self.assertTrue(tracked.is_reaped())
            self._assert_pids_dead(pids)
        finally:
            if not tracked.is_reaped():
                tracked.kill_tree(grace=0.05)
                tracked.wait_and_reap(time.monotonic() + 2.0)

    def test_pid_alive_treats_linux_zombie_proc_status_as_dead(self) -> None:
        with mock.patch.object(os, "name", "posix"), mock.patch.object(os, "kill", return_value=None):
            with mock.patch.object(Path, "read_text", return_value="Name:\tpython\nState:\tZ (zombie)\nPid:\t55\n"):
                self.assertFalse(self._pid_alive(55))
            with mock.patch.object(Path, "read_text", return_value="Name:\tpython\nState:\tS (sleeping)\nPid:\t55\n"):
                self.assertTrue(self._pid_alive(55))

    def test_darwin_scratch_base_uses_short_tmp_path(self) -> None:
        with mock.patch.object(ci_parallel.sys, "platform", "darwin"), mock.patch.object(Path, "is_dir", return_value=True):
            self.assertEqual(ci_parallel._step_scratch_base(), "/tmp")
        with mock.patch.object(ci_parallel.sys, "platform", "linux"):
            self.assertIsNone(ci_parallel._step_scratch_base())

    def test_keyboard_interrupt_mid_sigterm_releases_abort_barrier(self) -> None:
        sigterm = getattr(ci_parallel.signal, "SIGTERM", 15)
        sigkill = getattr(ci_parallel.signal, "SIGKILL", 9)
        seen: list[int] = []

        class InterruptProc:
            pid = 8888
            returncode: int | None = None

        def interrupted_signal(_proc, sig: int) -> None:
            seen.append(sig)
            if sig == sigterm:
                raise KeyboardInterrupt("mid-sigterm")

        tracker = ci_parallel.ProcTracker()
        tracked = ci_parallel._TrackedProc(InterruptProc())
        tracker.register(1, tracked)
        with mock.patch.object(ci_parallel.os, "name", "posix"), \
                mock.patch.object(ci_parallel.signal, "SIGKILL", sigkill, create=True), \
                mock.patch.object(ci_parallel, "_signal_posix_group", side_effect=interrupted_signal):
            with self.assertRaises(KeyboardInterrupt):
                tracker.abort_after(-1)
        self.assertEqual(seen, [sigterm, sigkill])
        self.assertFalse(tracked.abort_in_progress)
        self.assertTrue(tracked.abort_done_event.is_set())


if __name__ == "__main__":
    unittest.main(verbosity=2)
