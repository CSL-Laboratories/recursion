"""Regression tests for CLI dispatch, eval plans, and benchmark inputs."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import sysconfig
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).absolute().parents[1]
CORE_ROOT = REPO_ROOT / "core"

CHILD = [sys.executable, "-S", "-B"]
if sysconfig.get_config_var("Py_GIL_DISABLED"):
    CHILD.extend(["-X", "gil=0"])


def _child_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONPATH"] = os.pathsep.join((str(CORE_ROOT), str(REPO_ROOT)))
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    return env


class BetaCliEvalSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.addClassCleanup(setattr, sys, "path", sys.path)
        roots = [str(CORE_ROOT), str(REPO_ROOT)]
        sys.path = roots + [path for path in sys.path if path not in roots]

    def test_control_version_stays_cold_without_socket(self) -> None:
        # On CPython 3.12 importlib.metadata itself imports socket through email.utils.
        # Compare two cold interpreters, and forbid socket operations on every build.
        def probe(body):
            code = (
                "import sys, json\n"
                "events = []\n"
                "sys.addaudithook(lambda event, args: events.append(event) if event.startswith('socket.') else None)\n"
                "import recursion_core\n"
                + body +
                "cold = ['socket', 'recursion_core.control._lean', 'recursion_core.control.cli', "
                "'recursion_core.control.client']\n"
                "print(json.dumps([rc, events, [name for name in cold if name in sys.modules]]))\n"
            )
            p = subprocess.run([*CHILD, "-c", code], env=_child_env(), capture_output=True, text=True, timeout=120)
            self.assertEqual((p.returncode, p.stderr), (0, ""))
            version, summary = p.stdout.splitlines()
            rc, events, imports = json.loads(summary)
            self.assertEqual((rc, events), (0, []))
            return version, imports

        version, baseline = probe("print(recursion_core.__version__)\nrc = 0\n")
        self.assertIn(baseline, ([], ["socket"]))
        entry = "from recursion_core.control import __main__ as m\n"
        self.assertEqual(probe(entry + "rc = m.main(['--version'])\n"), (version, baseline))
        # Isolate the dispatch itself from metadata, even on 3.12.
        self.assertEqual(probe(entry + "recursion_core.__version__ = '1.2.3'\n"
                               "rc = m.main(['--version', '--extra'])\n"), ("1.2.3", []))

    def test_control_version_without_stdout(self) -> None:
        from recursion_core.control import __main__ as control_main

        with mock.patch.object(sys, "stdout", None):
            self.assertEqual(control_main.main(["--version"]), 0)

    def test_control_broken_pipe_exits_quietly_without_traceback(self) -> None:
        from recursion_core.control import __main__ as control_main

        class _BrokenOut(io.StringIO):
            def write(self, _data: str) -> int:
                raise BrokenPipeError()

            def flush(self) -> None:
                raise BrokenPipeError()

        with mock.patch.object(sys, "stdout", _BrokenOut()):
            rc = control_main.main(["--version"])
        self.assertEqual(rc, 1)

        out = io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", _BrokenOut()):
            self.assertEqual(control_main.main(["bad-command"]), 1)
        self.assertTrue(out.writable())
        with mock.patch.object(sys, "stdout", _BrokenOut()), mock.patch.object(sys, "stderr", io.StringIO()) as err:
            self.assertEqual(control_main.main(["bad-command"]), 2)
            self.assertIn("usage error", err.getvalue())

        # Only a pipe should turn a failed write into a quiet exit.
        with mock.patch.object(sys, "stdout", io.StringIO()) as stream, \
             mock.patch.object(stream, "write", side_effect=OSError(22, "invalid argument")):
            with self.assertRaises(OSError):
                control_main.main(["--version"])
            self.assertTrue(stream.writable())

    def test_control_real_broken_pipes(self) -> None:
        for stream, argv, flags in (("stdout", ["--version"], []), ("stdout", ["ping"], []),
                                    ("stdout", ["--help"], []), ("stdout", ["--help"], ["-u"]),
                                    ("stderr", ["bad-command"], [])):
            with self.subTest(stream=stream, argv=argv, flags=flags):
                reader, writer = os.pipe()
                with os.fdopen(reader, "rb"):
                    pass  # Drop the reader before the child starts, even for a one-line write.
                env = _child_env()
                env["XDG_RUNTIME_DIR"] = str(REPO_ROOT / "missing-runtime")
                with os.fdopen(writer, "wb") as pipe:
                    pipes = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
                    pipes[stream] = pipe
                    p = subprocess.run([*CHILD, *flags, "-m", "recursion_core.control", *argv],
                                       **pipes, env=env, timeout=120)
                self.assertEqual((p.returncode, p.stdout or b"", p.stderr or b""), (1, b"", b""))

    def test_control_version_after_command_and_bad_arguments(self) -> None:
        from recursion_core.control import __main__ as control_main

        strings = "usage error: arguments must be strings"
        container = "usage error: arguments must be a list or tuple"
        for argv, expected in (
            (["list", "--version"], "usage error"),
            (["status", None], strings), ([3], strings),
            (["--version", None], strings), (["--version", 3], strings),
            (iter(["ping"]), container), (3, container),
        ):
            with self.subTest(argv=argv), mock.patch("sys.stderr", io.StringIO()) as err, \
                 mock.patch("sys.stdout", io.StringIO()) as out, \
                 mock.patch.object(control_main, "SocketAPI") as factory:
                self.assertEqual(control_main.main(argv), 2)
                self.assertIn(expected, err.getvalue())
                self.assertEqual(out.getvalue(), "")
                factory.return_value.call.assert_not_called()

    def test_daemon_cli_accepts_boundary_gui_ports(self) -> None:
        from recursion_core.daemon import __main__ as daemon_main

        for port in (0, 65535):
            with self.subTest(port=port), mock.patch("sys.argv", ["daemon", "--gui-port", str(port)]), \
                 mock.patch.object(daemon_main, "require_free_threaded"), \
                 mock.patch.object(daemon_main, "main") as start:
                daemon_main.cli()
                start.assert_called_once_with(plugin_dirs=(), port=port)

    def test_daemon_cli_rejects_out_of_range_gui_port(self) -> None:
        from recursion_core.daemon import __main__ as daemon_main

        for bad_port in ("-1", "65536"):
            with self.subTest(bad_port=bad_port):
                err = io.StringIO()
                with mock.patch("sys.argv", ["daemon", "--gui-port", bad_port]), \
                     mock.patch("sys.stderr", err), \
                     mock.patch.object(daemon_main, "main") as main_fn, \
                     self.assertRaises(SystemExit) as stopped:
                    daemon_main.cli()
                self.assertEqual(stopped.exception.code, 2)
                self.assertIn("0 and 65535", err.getvalue())
                main_fn.assert_not_called()

    def test_daemon_cli_emits_structured_json_for_startup_refusals(self) -> None:
        from recursion_core.control import recovery
        from recursion_core.daemon import __main__ as daemon_main

        for build_error, start_error, expected in (
            (RuntimeError("needs 3.14t"), None, {"code": "build_not_free_threaded"}),
            (None, daemon_main.PlatformUnsupported("linux only"), {"code": "platform_unsupported"}),
            (None, daemon_main.AlreadyRunning("already held"), {"code": "conflict", "reason": "already_running"}),
        ):
            detail = str(build_error or start_error)
            for err in (io.StringIO(), None):
                with self.subTest(code=expected["code"], has_stderr=err is not None), \
                     mock.patch("sys.argv", ["daemon"]), \
                     mock.patch("sys.stdout", io.StringIO()) as out, \
                     mock.patch("sys.stderr", err), \
                     mock.patch.object(daemon_main, "require_free_threaded", side_effect=build_error), \
                     mock.patch.object(daemon_main, "main", side_effect=start_error):
                    with self.assertRaises(SystemExit) as stopped:
                        daemon_main.cli()
                    self.assertEqual(stopped.exception.code, 1)
                    payload = json.loads(out.getvalue())
                    self.assertEqual(payload, {**expected, "detail": detail})
                    self.assertIn(payload["code"], recovery.CATALOGUE)
                    if err is not None:
                        self.assertEqual(err.getvalue(), detail + "\n")

    def test_daemon_checks_build_before_rejecting_relative_plugin(self) -> None:
        from recursion_core.daemon import __main__ as daemon_main

        detail = "Requires free-threaded CPython 3.14t with -X gil=0"
        with mock.patch("sys.argv", ["daemon", "--plugin", "relative"]), \
             mock.patch("sys.stdout", io.StringIO()) as out, \
             mock.patch("sys.stderr", io.StringIO()) as err, \
             mock.patch.object(daemon_main, "require_free_threaded", side_effect=RuntimeError(detail)), \
             mock.patch.object(daemon_main, "main") as start, self.assertRaises(SystemExit) as stopped:
            daemon_main.cli()
        self.assertEqual(stopped.exception.code, 1)
        self.assertEqual(json.loads(out.getvalue()), {"code": "build_not_free_threaded", "detail": detail})
        self.assertEqual(err.getvalue(), detail + "\n")
        start.assert_not_called()

        with mock.patch("sys.argv", ["daemon", "--plugin", "relative"]), \
             mock.patch("sys.stderr", io.StringIO()) as err, \
             mock.patch.object(daemon_main, "require_free_threaded") as check, \
             mock.patch.object(daemon_main, "main") as start, self.assertRaises(SystemExit) as stopped:
            daemon_main.cli()
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("--plugin must be an absolute directory path", err.getvalue())
        check.assert_called_once_with()
        start.assert_not_called()

    def test_perf_bench_rejects_invalid_durations(self) -> None:
        from tools import perf_bench

        for flag in ("--warmup-ms", "--round-ms"):
            for val in ("inf", "-inf", "nan", "1e309", "1e300", "86400001", "-1"):
                with self.subTest(flag=flag, val=val), mock.patch.object(perf_bench, "run_suite") as run:
                    with self.assertRaises(SystemExit) as stopped:
                        perf_bench.main(["--rounds", "1", f"{flag}={val}"])
                    self.assertIn("round-ms must be positive", str(stopped.exception))
                    run.assert_not_called()
        p = subprocess.run(
            [*CHILD, str(REPO_ROOT / "tools" / "perf_bench.py"), "--rounds", "1", "--warmup-ms", "inf"],
            env=_child_env(), capture_output=True, text=True, timeout=120,
        )
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("Traceback", p.stderr)
        self.assertIn("round-ms must be positive", p.stderr)

    def test_perf_bench_duration_boundaries(self) -> None:
        from tools import perf_bench

        with mock.patch.object(perf_bench, "run_suite", return_value={"benchmarks": []}) as run, \
             mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaisesRegex(SystemExit, "round-ms must be positive"):
                perf_bench.main(["--round-ms=0"])
            run.assert_not_called()
            for warmup in (0, 86_400_000):
                with self.subTest(warmup=warmup):
                    self.assertEqual(perf_bench.main(["--round-ms=86400000", f"--warmup-ms={warmup}"]), 0)
                    self.assertEqual(run.call_args.kwargs["round_s"], 86_400)
                    self.assertEqual(run.call_args.kwargs["warmup_s"], warmup / 1000)

    def test_perf_bench_positive_median(self) -> None:
        from tools import perf_bench

        self.assertEqual(perf_bench._positive_median([10, 2, 1, 5]), 3.5)
        self.assertEqual(perf_bench._positive_median([8, 3, 1]), 3)
        for samples in ([], [0], [-2, 1], [float("inf")], [float("nan")], [float("nan"), 1.0, 2.0]):
            with self.subTest(samples=samples), self.assertRaises(perf_bench.BenchError):
                perf_bench._positive_median(samples)

    def test_eval_dev_windows_preflight_refuses_cleanly(self) -> None:
        import eval.dev as eval_dev

        err = io.StringIO()
        with mock.patch.object(eval_dev.sys, "platform", "win32"), \
             mock.patch("sys.stderr", err), \
             mock.patch.object(eval_dev, "check") as chk, \
             mock.patch.object(eval_dev, "pin") as pin_fn:
            rc_check = eval_dev.main(["check"])
            rc_pin = eval_dev.main(["pin"])
        self.assertEqual((rc_check, rc_pin), (2, 2))
        self.assertIn("POSIX", err.getvalue())
        chk.assert_not_called()
        pin_fn.assert_not_called()
        with mock.patch.object(eval_dev.sys, "platform", "win32"), \
             mock.patch("sys.stdout", io.StringIO()) as out, self.assertRaises(SystemExit) as stopped:
            eval_dev.main(["--help"])
        self.assertEqual(stopped.exception.code, 0)
        self.assertIn("check", out.getvalue())

    def test_eval_runner_rejects_duplicate_arms(self) -> None:
        import eval.arms as eval_arms
        import eval.runner as eval_runner

        suite = SimpleNamespace(split="dev", frozen=False)
        arm = eval_arms.DirectArm(engine="standin", model="m")
        plan = dict(k=1, attempts=1, replacements=0, label="dev", artifacts=None, seed=1)
        with self.assertRaisesRegex(eval_runner.RunRefused, "duplicate arm"):
            eval_runner.check_plan(suite, [arm, eval_arms.DirectArm("standin")], **plan)
        for bad in ([], [object()], [SimpleNamespace(name=[])], [SimpleNamespace(name=" ")],
                    [SimpleNamespace(name=" direct ")]):
            with self.subTest(bad=bad), self.assertRaises(eval_runner.RunRefused):
                eval_runner.check_plan(suite, bad, **plan)
        eval_runner.check_plan(suite, [arm, eval_arms.RecursionArm("standin")], **plan)

    def test_eval_runner_rejects_invalid_arm_collections(self) -> None:
        import eval.runner as eval_runner

        suite = SimpleNamespace(split="dev", frozen=False)
        for entry in (eval_runner.check_plan, eval_runner.run):
            for arms in ("direct", b"direct", None, 3, (a for a in ())):
                with self.subTest(entry=entry.__name__, arms=arms), self.assertRaises(eval_runner.RunRefused):
                    entry(suite, arms, k=1, attempts=1, replacements=0, label="dev", artifacts=None)

    def test_eval_plan_checks_generated_arms_for_oracles(self) -> None:
        import eval.arms as eval_arms
        import eval.runner as eval_runner

        suite = SimpleNamespace(split="held_out", frozen=True)
        k = eval_runner.record_mod.MIN_MEASURED_K
        plan = dict(k=k, attempts=k, replacements=0, label="pilot", artifacts=Path("artifacts"))
        real = eval_arms.DirectArm("claude_code", model="m")
        oracle = eval_arms.RecursionArm("standin")
        eval_runner.check_plan(suite, (arm for arm in [real]), **plan)
        with self.assertRaisesRegex(eval_runner.RunRefused, "oracle"):
            eval_runner.check_plan(suite, (arm for arm in [real, oracle]), **plan)

    def test_eval_run_schedules_generated_arms(self) -> None:
        import eval.arms as eval_arms
        import eval.runner as eval_runner

        suite = eval_runner.suite_mod.load_dev(eval_runner.DEV_SUITE)
        arms = (eval_arms.DirectArm(engine) for engine in ["standin"])

        def trial(ctx, arm, task, index):
            return eval_runner.blank_trial(f"{ctx.record_id}.{task.id}.{index}", task.id, index, True, None)

        with tempfile.TemporaryDirectory() as out, mock.patch.object(eval_runner.scratch_mod, "check_bases"), \
             mock.patch.object(eval_runner, "run_attempt", side_effect=trial) as attempt:
            outcome = eval_runner.run(suite, arms, k=1, out_dir=Path(out), log=lambda line: None)
            self.assertEqual(outcome.refused, {})
            self.assertEqual(set(outcome.records), {"direct"})
            self.assertEqual(attempt.call_count, len(suite.tasks))
            record = json.loads(outcome.records["direct"].read_text(encoding="utf-8"))
            self.assertEqual([row["task_id"] for row in record["trials"]], [task.id for task in suite.tasks])

    def test_eval_tasks_enforce_timeout_bounds(self) -> None:
        import eval.tasks as eval_tasks

        for field in ("timeout_s", "grading_timeout_s"):
            meta = {"id": "dev-01", "test_command": ["pytest"]}
            for bad in (float("inf"), float("-inf"), float("nan"), 1e300, threading.TIMEOUT_MAX + 1,
                        10**400, -1, 0, True, False, "1"):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaisesRegex(eval_tasks.TaskError, field):
                        eval_tasks._meta("t", {**meta, field: bad})
            for good in (1, 0.125, threading.TIMEOUT_MAX):
                self.assertEqual(eval_tasks._meta("t", {**meta, field: good})[field], good)


if __name__ == "__main__":
    unittest.main()
