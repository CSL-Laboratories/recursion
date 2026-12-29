#!/usr/bin/env python3
"""Correctness checks for the runtime matrix. No performance thresholds."""
from __future__ import annotations

import copy
import gc
import hashlib
import importlib.util
import json
import os
import platform
import subprocess
import sys
import sysconfig
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SCRIPT = Path(__file__).resolve().with_name("perf_runtime_matrix.py")
spec = importlib.util.spec_from_file_location("perf_runtime_matrix", SCRIPT)
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)

EXPECTED = {
    "jcs_canonical": (4, 256),
    "crc32c_and_blake3": (64, 4096, 65536),
    "lz4_roundtrip": (256, 4096, 65536),
    "tui_keymap_build": (64, 256),
    "tui_damage_merge": (64, 256),
    "gui_damage_coalesce": (16, 64),
}


def cli(*args, narrow=False, success=True):
    env = os.environ.copy()
    env.pop("PYTHONUTF8", None)
    env.pop("PYTHONIOENCODING", None)
    cmd = [sys.executable, "-B", "-X", f"utf8={0 if narrow else sys.flags.utf8_mode}"]
    if "gil" in sys._xoptions:
        cmd.extend(["-X", f"gil={sys._xoptions['gil']}"])
    if narrow:
        env["PYTHONIOENCODING"] = "ascii:strict"
    proc = subprocess.run([*cmd, str(SCRIPT), *args], env=env, capture_output=True)
    if (proc.returncode == 0) != success:
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
    return (proc.stdout if success else proc.stderr).decode("ascii")


def run_cli(*args, **kwargs):
    return json.loads(cli("--json", "--rounds", "1", "--iterations", "1", *args, **kwargs))


def digests(report):
    return {(r["case"], r["size"]): r["result_digest"] for r in report["benchmarks"]}


class CliTests(unittest.TestCase):
    def test_list(self):
        self.assertEqual(cli("--list").splitlines(), list(EXPECTED))
        self.assertEqual(json.loads(cli("--list", "--json"))["cases"], list(EXPECTED))

    def test_all_python_workloads(self):
        report = run_cli("--mode", "python", "--in-process")
        self.assertEqual(report["schema"], matrix.SCHEMA)
        self.assertEqual(report["skipped"], [])
        expected = [(name, size) for name, sizes in EXPECTED.items() for size in sizes]
        self.assertEqual([(r["case"], r["size"]) for r in report["benchmarks"]], expected)
        for row in report["benchmarks"]:
            with self.subTest(case=row["case"], size=row["size"]):
                self.assertEqual(row["native_mode"], "python")
                self.assertEqual(row["implementation"], "python")
                self.assertEqual(row["platform"], sys.platform)
                self.assertEqual(row["python_version"], platform.python_version())
                self.assertIs(row["free_threaded"], bool(sysconfig.get_config_var("Py_GIL_DISABLED")))
                self.assertIs(row["gil_enabled"], getattr(sys, "_is_gil_enabled", lambda: True)())
                self.assertEqual((row["rounds"], row["iterations"]), (1, 1))
                self.assertEqual(row["median_ns"], row["p95_ns"])
                self.assertEqual(row["median_ns"], row["p99_ns"])
                self.assertEqual(row["throughput_ops_s"], 1e9 / row["median_ns"])
                self.assertIsInstance(row["peak_allocated_bytes"], int)
                self.assertRegex(row["result_digest"], r"^[0-9a-f]{64}$")
                if row["case"] in ("crc32c_and_blake3", "lz4_roundtrip"):
                    self.assertEqual(row["payload_bytes"], row["size"])
                else:
                    self.assertGreater(row["payload_bytes"], 0)

    def test_isolated_and_in_process_digests(self):
        args = ("--mode", "python", "--cases", "jcs_canonical")
        one = run_cli(*args, "--rounds", "2", "--iterations", "2")
        self.assertEqual(len(one["benchmarks"]), 2)
        for row in one["benchmarks"]:
            self.assertEqual((row["rounds"], row["iterations"]), (2, 2))
            self.assertEqual(row["python_version"], platform.python_version())
            self.assertIs(row["gil_enabled"], getattr(sys, "_is_gil_enabled", lambda: True)())
        self.assertEqual(digests(one), digests(run_cli(*args, "--in-process")))
        many = run_cli("--mode", "python", "--cases", "tui_damage_merge", "jcs_canonical", narrow=True)
        self.assertEqual(len(many["benchmarks"]), 4)
        self.assertEqual(digests(many), digests(run_cli("--mode", "python", "--in-process",
                                                       "--cases", "jcs_canonical,tui_damage_merge")))
        self.assertLessEqual(digests(one).items(), digests(many).items())

    def test_both_modes_and_narrow_stdout(self):
        report = run_cli("--cases", "jcs_canonical", "--mode", "both", narrow=True)
        rows = report["benchmarks"]
        self.assertEqual([r["native_mode"] for r in rows[:2]], ["python"] * 2)
        if report["skipped"]:
            self.assertIsNone(importlib.util.find_spec("csl_recursion_native"))
            self.assertEqual(report["skipped"], [
                {"status": "skipped_native_unavailable", "native_mode": "native", "cases": ["jcs_canonical"]}
            ])
            self.assertEqual(len(rows), 2)
        else:
            self.assertEqual([r["native_mode"] for r in rows[2:]], ["native"] * 2)
            self.assertEqual([r["result_digest"] for r in rows[:2]], [r["result_digest"] for r in rows[2:]])

    def test_out_and_compare(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "reports", "base.json")
            report = run_cli("--in-process", "--mode", "python", "--cases", "tui_damage_merge",
                             "--out", str(path))
            self.assertEqual(json.loads(path.read_bytes()), report)
            result = json.loads(cli("--compare", str(path), str(path), "--json", "--out", str(path)))
            self.assertEqual(json.loads(path.read_bytes()), result)
            self.assertEqual([r["speedup"] for r in result["comparisons"]], [1, 1])
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_atomic_failure_keeps_previous_report(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "result.json")
            path.write_bytes(b"prior")
            with mock.patch.object(os, "replace", side_effect=OSError), self.assertRaises(OSError):
                matrix._write(path, "new")
            self.assertEqual(path.read_bytes(), b"prior")
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_invalid_selection_and_counts(self):
        for args in (("--cases", "unknown"), ("--cases", "jcs_canonical,jcs_canonical"),
                     ("--rounds", "0"), ("--iterations", "-1")):
            with self.subTest(args=args):
                self.assertIn("error:", cli(*args, success=False))


class MeasurementTests(unittest.TestCase):
    def test_child_environment(self):
        with mock.patch.dict(os.environ, PYTHONTRACEMALLOC="5", RECURSION_NATIVE_SHADOW="1"), \
                mock.patch.object(subprocess, "run", return_value=SimpleNamespace(stdout=b"[]")) as run:
            for mode, switch in (("python", "0"), ("native", "1")):
                matrix._child(["jcs_canonical"], mode, 1, True)
                cmd = run.call_args.args[0]
                env = run.call_args.kwargs["env"]
                self.assertIn("-B", cmd)
                self.assertIn(f"utf8={sys.flags.utf8_mode}", cmd)
                self.assertEqual(env["RECURSION_NATIVE"], switch)
                self.assertEqual(env["RECURSION_NATIVE_SHADOW"], "0")
                self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
                self.assertNotIn("PYTHONTRACEMALLOC", env)
                self.assertEqual(os.environ["PYTHONTRACEMALLOC"], "5")

    def test_missing_native_and_environment_restored(self):
        with matrix._runtime("python"):
            from recursion_core import _native
        with mock.patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="1"):
            with mock.patch.object(_native, "probe", return_value=None):
                report = matrix.run_matrix(["jcs_canonical"], mode="native", in_process=True)
            self.assertEqual(report["benchmarks"], [])
            self.assertEqual(report["skipped"][0]["status"], "skipped_native_unavailable")
            self.assertEqual(os.environ["RECURSION_NATIVE"], "auto")
            self.assertEqual(os.environ["RECURSION_NATIVE_SHADOW"], "1")

    def test_dispatch_and_order(self):
        with matrix._runtime("python"):
            from recursion_core import _native
            from recursion_core.plugin_security import _native_dispatch as nd
        fake = SimpleNamespace(jcs_canonicalize=mock.Mock(wraps=nd._canonicalize))
        with mock.patch.object(_native, "probe", return_value=fake), \
                mock.patch.object(matrix, "_round", wraps=matrix._round) as measure:
            report = matrix.run_matrix(["jcs_canonical"], rounds=3, in_process=True)
        self.assertEqual([call.args[1] for call in measure.call_args_list],
                         ["python", "native", "native", "python", "python", "native"])
        self.assertTrue(fake.jcs_canonicalize.called)
        self.assertEqual(len(report["benchmarks"]), 4)
        self.assertFalse(report["skipped"])

    def test_native_divergence_fails_even_with_same_length(self):
        with matrix._runtime("python"):
            from recursion_core import _native
            from recursion_core.plugin_security import _native_dispatch as nd

        def divergent(data, **kw):
            return nd._canonicalize(data, **kw).replace(b"rows", b"cols")

        with mock.patch.object(_native, "probe", return_value=SimpleNamespace(jcs_canonicalize=divergent)):
            with self.assertRaisesRegex(ValueError, "result mismatch"):
                matrix.run_matrix(["jcs_canonical"], rounds=1, in_process=True)

    def test_reference_hash_and_roundtrip(self):
        with matrix._runtime("python"):
            from recursion_core.plugin_security import _native_dispatch as nd

            crc, digest = matrix._hashes(nd, b"abc")
            self.assertEqual(crc, nd.impl("crc32c_masked")(b"abc"))
            self.assertEqual(digest.hex(), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
            fn, _ = matrix._workload("lz4_roundtrip", 256)
            expected = hashlib.sha256(json.dumps(fn().hex()).encode("ascii")).hexdigest()
            report = matrix.run_matrix(["lz4_roundtrip"], rounds=1, mode="python", in_process=True)
            self.assertEqual(report["benchmarks"][0]["result_digest"], expected)

    def test_tracing_lifetime(self):
        active = tracemalloc.is_tracing()
        try:
            matrix._peak(lambda: bytearray(100))
            self.assertEqual(tracemalloc.is_tracing(), active)
            if not active:
                tracemalloc.start(3)
            depth = tracemalloc.get_traceback_limit()
            prior = tracemalloc.get_traced_memory()[1]
            matrix.run_matrix(["tui_damage_merge"], rounds=1, mode="python", in_process=True)
            self.assertTrue(tracemalloc.is_tracing())
            self.assertEqual(tracemalloc.get_traceback_limit(), depth)
            self.assertGreaterEqual(tracemalloc.get_traced_memory()[1], prior)
        finally:
            if not active:
                tracemalloc.stop()

    def test_instrumentation_restored_on_exception(self):
        tracing, enabled = tracemalloc.is_tracing(), gc.isenabled()
        with self.assertRaises(RuntimeError):
            matrix._peak(mock.Mock(side_effect=RuntimeError))
        self.assertEqual(tracemalloc.is_tracing(), tracing)
        with self.assertRaises(RuntimeError):
            matrix._sample("jcs_canonical", mock.Mock(side_effect=[b"ok", RuntimeError]), 1)
        self.assertEqual(gc.isenabled(), enabled)

    def test_nearest_rank_percentiles(self):
        row = matrix._summary({}, list(range(100, 0, -1)))
        self.assertEqual((row["median_ns"], row["p95_ns"], row["p99_ns"]), (50.5, 95, 99))


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.base = {"schema": matrix.SCHEMA, "benchmarks": [
            dict(case="lz4_roundtrip", size=size, payload_bytes=size, median_ns=10,
                 native_mode="python", result_digest="a" * 64) for size in (256, 4096)
        ]}
        self.head = copy.deepcopy(self.base)

    def test_exact_ratios_even_for_slowdown(self):
        for row, ns in zip(self.head["benchmarks"], (3, 20)):
            row.update(native_mode="native", median_ns=ns)
        self.head["benchmarks"].reverse()
        result = matrix.compare_reports(self.base, self.head)
        self.assertEqual([r["speedup"] for r in result["comparisons"]], [10 / 3, 0.5])

    def test_matrices_match_modes_and_sizes(self):
        for report in (self.base, self.head):
            rows = report["benchmarks"]
            rows.extend([dict(r, native_mode="native") for r in rows])
        self.head["benchmarks"].reverse()
        self.head["benchmarks"][0]["median_ns"] = 5
        result = matrix.compare_reports(self.base, self.head)
        self.assertEqual([r["speedup"] for r in result["comparisons"]], [1, 1, 1, 2])

    def test_digest_mismatch(self):
        self.head["benchmarks"][0]["result_digest"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "result_digest mismatch"):
            matrix.compare_reports(self.base, self.head)

    def test_missing_digests_cannot_match(self):
        for report in (self.base, self.head):
            report["benchmarks"][0].pop("result_digest")
        with self.assertRaisesRegex(ValueError, "invalid result_digest"):
            matrix.compare_reports(self.base, self.head)

    def test_invalid_samples(self):
        for value in (0, -1, True, float("inf"), float("nan")):
            self.head["benchmarks"][0]["median_ns"] = value
            with self.assertRaisesRegex(ValueError, "invalid median"):
                matrix.compare_reports(self.base, self.head)


if __name__ == "__main__":
    unittest.main()
