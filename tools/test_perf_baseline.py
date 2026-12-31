"""Contract checks for the offline baseline. No test depends on benchmark speed."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

if __package__:
    from . import perf_baseline as perf
else:
    import perf_baseline as perf


def _report():
    return {
        "schema": "recursion-perf-baseline/1",
        "metrics": {
            "cold_cli_startup_ms": {"median": 1.0, "p95": 2.0},
            "import_module_count": 10,
            "peak_rss_mb": 20.0,
            "turnlog_append_tps": 1000,
            "wire_canonical_ops_per_sec": 5000,
            "tui_frame_render_p95_ms": 0.1,
            "tui_frame_render_p99_ms": 0.2,
            "native_dispatch_ratio": 0.5,
            "wheel_source_bytes": 10000,
        },
    }


class MeasurementTests(unittest.TestCase):
    def test_quick_cli_report_and_teardown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            env = dict(os.environ, TMPDIR=tmp, TEMP=tmp, TMP=tmp, RECURSION_NATIVE="0")
            stdout = subprocess.check_output(
                [*perf._python(), perf.__file__, "--quick", "--output", str(path)],
                cwd=tmp, env=env,
            )
            self.assertEqual(list(Path(tmp).iterdir()), [path])
            self.assertEqual(json.loads(stdout), json.loads(path.read_bytes()))
            report = json.loads(stdout)
        self.assertEqual(set(report), {"schema", "metrics", "runtime", "workload"})
        self.assertEqual(report["schema"], "recursion-perf-baseline/1")
        self.assertEqual(report["workload"], {
            "startup_samples": 5, "rounds": 1, "turns": 200, "frames": 100,
        })
        runtime = report["runtime"]
        self.assertEqual(runtime["python"], sys.version.split()[0])
        self.assertEqual(runtime["platform"], sys.platform)
        self.assertEqual(runtime["utf8_mode"], bool(sys.flags.utf8_mode))
        self.assertEqual(runtime["gil_enabled"], getattr(sys, "_is_gil_enabled", lambda: True)())
        self.assertIn(runtime["memory_source"], ("getrusage", "tracemalloc"))

        metrics = report["metrics"]
        self.assertEqual(set(metrics), set(_report()["metrics"]))
        self.assertIs(type(metrics["import_module_count"]), int)
        self.assertIs(type(metrics["wheel_source_bytes"]), int)
        self.assertEqual(metrics.pop("native_dispatch_ratio"), "fallback_only")
        startup = metrics.pop("cold_cli_startup_ms")
        self.assertEqual(set(startup), {"median", "p95"})
        self.assertLessEqual(startup["median"], startup["p95"])
        self.assertLessEqual(metrics["tui_frame_render_p95_ms"], metrics["tui_frame_render_p99_ms"])
        for key, value in {**metrics, **startup}.items():
            with self.subTest(key=key):
                self.assertNotIsInstance(value, bool)
                self.assertIsInstance(value, (int, float))
                self.assertTrue(math.isfinite(value))
                self.assertGreater(value, 0)

    def test_worker_failure_removes_partial_database(self):
        directories = []

        def fail(cmd, **kwargs):
            directory = Path(cmd[-2])
            directories.append(directory)
            (directory / "0.db").write_bytes(b"partial")
            raise subprocess.CalledProcessError(1, cmd)

        with mock.patch.object(subprocess, "check_output", side_effect=fail):
            with self.assertRaises(subprocess.CalledProcessError):
                perf.measure(quick=True)
        self.assertEqual(len(directories), 1)
        self.assertFalse(directories[0].exists())

    def test_nearest_ranks_and_fixed_workload(self):
        self.assertEqual(perf._percentile(range(100, 0, -1), 95), 95)
        self.assertEqual(perf._percentile(range(100, 0, -1), 99), 99)
        turns = perf._turns()
        self.assertEqual(turns, perf._turns())
        self.assertEqual(len(turns), 200)
        self.assertEqual(len({turn["turn_id"] for turn in turns}), 200)

    def test_tracemalloc_pass_separate_from_timed_batch(self):
        trace = mock.Mock()
        trace.get_traced_memory.return_value = (0, 3 * 1024 ** 2)
        with mock.patch.dict(sys.modules, {"resource": None, "tracemalloc": trace}):
            with mock.patch.object(perf, "_append", side_effect=[1, 100]) as append:
                result = perf._memory_and_append(Path("unused"), 1)
        self.assertEqual(result, (3.0, "tracemalloc", 100))
        self.assertEqual(append.call_count, 2)
        trace.stop.assert_called_once_with()

    def test_native_paths_ratio_and_parity(self):
        dispatch = mock.Mock()
        dispatch.native_available.return_value = False
        self.assertEqual(perf._native_ratio(dispatch, [{}], 1), "fallback_only")
        dispatch.impl.assert_not_called()
        dispatch.native_available.return_value = True
        dispatch.impl.return_value = dispatch._canonicalize
        self.assertEqual(perf._native_ratio(dispatch, [{}], 1), "fallback_only")

        dispatch._canonicalize.return_value = b"{}"
        dispatch.impl.return_value = mock.Mock(return_value=b"{}")
        with mock.patch.object(perf, "_elapsed", side_effect=[2, 8, 8, 2]):
            self.assertEqual(perf._native_ratio(dispatch, [{}], 2), 0.25)
        dispatch.impl.return_value.return_value = b"bad"
        with self.assertRaisesRegex(ValueError, "JCS disagree"):
            perf._native_ratio(dispatch, [{}], 1)


class ComparisonTests(unittest.TestCase):
    def _run(self, current, limit="10", baseline=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.json"
            path.write_text(json.dumps(_report() if baseline is None else baseline), encoding="ascii")
            args = ["--compare", str(path), "--max-regression-pct", limit, "--quick"]
            with mock.patch.object(perf, "measure", return_value=current), redirect_stdout(io.StringIO()) as out:
                code = perf.main(args)
        return code, json.loads(out.getvalue())["comparison"]

    def test_equal(self):
        code, comparison = self._run(_report(), "0")
        self.assertEqual(code, 0)
        self.assertEqual(comparison["status"], "PASS")
        self.assertEqual(comparison["regressions"], [])
        self.assertEqual(len(comparison["delta_pct"]), 10)
        self.assertEqual(set(comparison["delta_pct"].values()), {0.0})

    def test_improved(self):
        report = _report()
        metrics = report["metrics"]
        metrics["cold_cli_startup_ms"] = {"median": 0.5, "p95": 1.0}
        metrics["turnlog_append_tps"] = 1500
        metrics["wire_canonical_ops_per_sec"] = 7500
        metrics["peak_rss_mb"] = 10.0
        metrics["wheel_source_bytes"] = 5000
        metrics["native_dispatch_ratio"] = 0.25
        code, comparison = self._run(report, "0")
        self.assertEqual(code, 0)
        self.assertEqual(comparison["status"], "PASS")
        deltas = comparison["delta_pct"]
        self.assertEqual(deltas["cold_cli_startup_ms.median"], -50)
        self.assertEqual(deltas["turnlog_append_tps"], 50)
        self.assertEqual(deltas["wheel_source_bytes"], -50)

    def test_exact_threshold_is_allowed(self):
        report = _report()
        report["metrics"]["cold_cli_startup_ms"]["median"] = 1.1
        report["metrics"]["turnlog_append_tps"] = 900
        code, comparison = self._run(report)
        self.assertEqual(code, 0)
        self.assertEqual(comparison["status"], "PASS")

    def test_each_synthetic_regression_fails_by_itself(self):
        for name, value in {
            "cold_cli_startup_ms.median": 1.06, "cold_cli_startup_ms.p95": 2.12,
            "peak_rss_mb": 21.2, "import_module_count": 11, "wheel_source_bytes": 10600,
            "tui_frame_render_p95_ms": 0.106, "tui_frame_render_p99_ms": 0.212,
            "turnlog_append_tps": 940, "wire_canonical_ops_per_sec": 4700,
            "native_dispatch_ratio": 0.53,
        }.items():
            with self.subTest(name=name):
                report = _report()
                metrics = report["metrics"]
                if "." in name:
                    group, key = name.split(".")
                    metrics[group][key] = value
                else:
                    metrics[name] = value
                code, comparison = self._run(report, "5")
                self.assertEqual(code, 1)
                self.assertEqual(comparison["status"], "FAIL")
                self.assertEqual(comparison["regressions"], [name])
                self.assertGreater(abs(comparison["delta_pct"][name]), 5)

    def test_fallback_has_no_numeric_delta(self):
        fallback = _report()
        fallback["metrics"]["native_dispatch_ratio"] = "fallback_only"
        for old, new in ((fallback, fallback), (fallback, _report()), (_report(), fallback)):
            code, comparison = self._run(new, baseline=old)
            self.assertEqual(code, 0)
            self.assertIsNone(comparison["delta_pct"]["native_dispatch_ratio"])

    def test_invalid_baseline_and_threshold_rejected_before_measurement(self):
        with mock.patch.object(perf, "measure") as measure, redirect_stderr(io.StringIO()):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "base.json"
                for bad in (0, -1, True, None, "1", math.inf, math.nan):
                    report = _report()
                    report["metrics"]["peak_rss_mb"] = bad
                    path.write_text(json.dumps(report), encoding="ascii")
                    with self.subTest(bad=bad), self.assertRaises(SystemExit) as error:
                        perf.main(["--compare", str(path)])
                    self.assertEqual(error.exception.code, 2)
                for bad in ("nan", "inf", "-0.1"):
                    with self.subTest(bad=bad), self.assertRaises(SystemExit) as error:
                        perf.main(["--max-regression-pct", bad])
                    self.assertEqual(error.exception.code, 2)
            measure.assert_not_called()


if __name__ == "__main__":
    unittest.main()
