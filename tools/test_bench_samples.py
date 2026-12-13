import gc
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from tools import perf_bench as bench
from tools import perf_compare as compare


class BenchSamples(unittest.TestCase):
    def test_even_rounds_average_the_middle_pair(self):
        with (
            patch.object(bench, "_calibrate_iterations", return_value=1),
            patch.object(bench, "_one_pass", return_value=([7, 1, 3, 9], [6, 4, 2, 8])),
        ):
            a, b = bench.measure_pair(
                int, int, rounds=4, repeats=1, round_s=1, warmup_s=0
            )
        self.assertEqual((a["median_s"], b["median_s"]), (5, 5))

    def test_overlapping_timers_keep_gc_off_until_last_exit(self):
        self.addCleanup(gc.enable if gc.isenabled() else gc.disable)
        gc.enable()
        entered = threading.Event()
        resume = threading.Event()

        def later():
            entered.set()
            self.assertTrue(resume.wait(5))
            self.assertFalse(gc.isenabled())

        def first():
            nonlocal future
            future = pool.submit(bench._timed_call, later, 1)
            self.assertTrue(entered.wait(5))

        future = None
        with ThreadPoolExecutor(max_workers=1) as pool:
            try:
                bench._timed_call(first, 1)
            finally:
                resume.set()
            future.result(timeout=5)
        self.assertTrue(gc.isenabled())

    def test_final_pair_exceeding_deadline_is_rejected(self):
        with (
            patch.object(bench, "install_network_guard"),
            patch.object(bench, "load_product"),
            patch.object(bench, "load_workload"),
            patch.object(bench, "build_cases", return_value=[("only", int)]),
            patch.object(bench, "measure_pair", return_value=({}, {})),
            patch.object(bench.time, "perf_counter", side_effect=[0, 0, 2]),
        ):
            with self.assertRaisesRegex(bench.BenchError, "exceeded"):
                bench.run_paired(bench.HARNESS_ROOT, bench.HARNESS_ROOT, deadline_s=1)

    def test_nonfinite_intervals_never_start_timing(self):
        with patch.object(bench, "run_suite", side_effect=AssertionError("timing started")):
            for option in ("--warmup-ms", "--round-ms"):
                for value in ("inf", "nan"):
                    with self.subTest(option=option, value=value), self.assertRaises(SystemExit):
                        bench.main([option, value])

    def test_decimal_thresholds_are_strict(self):
        def report(seconds):
            return {
                "schema": compare.SCHEMA,
                "benchmarks": [{"name": "a", "median_s": seconds}],
            }

        for base, head in ((75e-6, 100e-6), (0.00431, 0.004741)):
            with self.subTest(base=base):
                self.assertFalse(compare.compare_reports(report(base), report(head))["flagged"])
                above = report(head + 1e-12)
                self.assertTrue(compare.compare_reports(report(base), above)["flagged"])
