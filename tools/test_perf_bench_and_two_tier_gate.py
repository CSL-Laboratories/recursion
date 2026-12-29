"""Deterministic offline contracts for the planning bench, runtime matrix and gates."""

import contextlib
import importlib.util
import io
import itertools
import json
import math
import socket
import sys
import tempfile
import unittest
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from eval.scorecard import sequential_savi as savi
from tools import perf_bench as bench, perf_compare, perf_runtime_matrix as matrix


def load_gate():
    # Keep the repository-wide AST audit out of this unit suite. Scan the
    # actual estimator and gate once, without caching a partial import in tools.
    path = ROOT / "tools" / "perf_two_tier_gate.py"
    spec = importlib.util.spec_from_file_location("contract_gate", path)
    module = importlib.util.module_from_spec(spec)
    check = partial(savi.assert_no_banned_estimators, roots=(Path(savi.__file__), path))
    with patch.object(savi, "assert_no_banned_estimators", check):
        spec.loader.exec_module(module)
    return module


gate = load_gate()
COUNTERS = (gate.evaluate_t1_gungraun, gate.evaluate_t1_codspeed)
NONFINITE_OR_NONNUMERIC = (math.nan, math.inf, -math.inf, True, None, "1")
BAD = (*NONFINITE_OR_NONNUMERIC, -1)
RUNNER = dict(cgroup_v2_cpuset="2-3", taskset_mask="4", governor="performance",
              smt_sibling_idle=True, interleaved_ab_ba=True, order_seed=17)
NOISE = "NOISE: observed shift below MDE"
UNDERPOWERED = "UNDERPOWERED -- NO CLAIM"
PLANNING = ["canonical_digest", "decode_command", "validate_policy", "validate_dag", "replay_reduce"]
CATALOG = {
    "jcs_canonical": (4, 256), "crc32c_and_blake3": (64, 4096, 65536),
    "lz4_roundtrip": (256, 4096, 65536), "tui_keymap_build": (64, 256),
    "tui_damage_merge": (64, 256), "gui_damage_coalesce": (16, 64),
}


def metrics():
    return {
        "H1-a": 1500000, "H1-a.gbps": 6, "H1-b": 1000000, "H1-b.gbps": 4,
        "H2": 1.19, "H3-a": 15, "H3-a.speedup": 10, "H3-b": 5, "H4": 45,
        "H5": 7.5, "H5.crc32c": 20, "H6": 0.02, "O2": 10,
        "O1-a.linux.p50": 1, "O1-a.linux.p95": 3, "O1-a.linux.p99": 5,
        "O1-b.linux.p50": 0.5, "O1-b.linux.p95": 1.5, "O1-b.linux.p99": 2.5,
        "O1-a.windows.p50": 1.5, "O1-a.windows.p95": 4, "O1-a.windows.p99": 6,
        "O1-b.windows.p50": 0.8, "O1-b.windows.p95": 2, "O1-b.windows.p99": 3,
    }


def paired(**changes):
    return dict(dict(base_samples=[100] * 10, head_samples=[84, 86] * 5,
                     attestation=RUNNER, aa_mde_rel=0.04), **changes)


class Contracts(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # Recheck the live estimator registry on every paired evaluation.
        self.enterContext(patch.object(savi, "assert_no_banned_estimators",
                                       partial(savi.assert_no_banned_estimators, roots=())))

    def file(self, name, data):
        path = self.directory / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return str(path)

    def cli(self, main, *args, status=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(list(args))
        self.assertEqual(rc, status, (out.getvalue(), err.getvalue()))
        if status == 2 or (main is matrix.main and status == 1):
            self.assertEqual(out.getvalue(), "")
            prefix = "invalid gate input: " if status == 2 else "PERF_RUNTIME_FAIL: "
            self.assertTrue(err.getvalue().startswith(prefix), err.getvalue())
            return
        self.assertEqual(err.getvalue(), "")
        report = json.loads(out.getvalue())
        json.dumps(report, allow_nan=False)
        return report


class FirstTier(Contracts):
    def test_exact_limit_and_monotonicity(self):
        for evaluate in COUNTERS:
            for scale in (1, 1000, 10**16):
                base = 100 * scale
                for count in (base // 2, base, 102 * scale - 1, 102 * scale, 102 * scale + 1, 2 * base):
                    with self.subTest(gate=evaluate.__name__, count=count):
                        fail = count > 102 * scale
                        result = evaluate({"x": base}, {"x": count})
                        self.assertEqual(result, dict(
                            ok=not fail, code="E_PERF_T1_INSTR_REGRESSION" if fail else None,
                            deltas={"x": (count - base) / base}, regressions=["x"] if fail else [],
                            missing=[], exempt_new=[]))
            self.assertTrue(evaluate({"x": 1}, {"x": 1.02})["ok"])
            self.assertFalse(evaluate({"x": 1}, {"x": math.nextafter(1.02, math.inf)})["ok"])
            self.assertFalse(evaluate({"x": 100}, {"x": 101}, max_regression=0)["ok"])

    def test_missing_is_fatal_even_with_new_and_improved_cases(self):
        for evaluate in COUNTERS:
            for head in ({"b": 10}, {"a": 1, "b": 10}):
                result = evaluate({"a": 10, "c": 10}, head)
                self.assertIs(result["ok"], False)
                self.assertEqual(result["code"], "E_PERF_T1_INSTR_REGRESSION")
                self.assertEqual(result["missing"], ["c"] if "a" in head else ["a", "c"])
                self.assertEqual(result["exempt_new"], ["b"])
                self.assertEqual(result["regressions"], [])

    def test_invalid_costs_on_either_side_including_unmatched_keys(self):
        good = {"x": 10}
        for evaluate in COUNTERS:
            for bad in (*BAD, 0, -0.0):
                for invalid in ({"x": bad}, {"x": 10, "extra": bad}):
                    for sides in ((invalid, good), (good, invalid)):
                        with self.subTest(sides=sides), self.assertRaises(ValueError):
                            evaluate(*sides)
            for head in ({}, {" ": 10}, {1: 10}, []):
                with self.assertRaises(ValueError):
                    evaluate(good, head)
            for limit in BAD:
                with self.assertRaises(ValueError):
                    evaluate(good, good, max_regression=limit)

    def test_cli_cost_maps_and_malformed_files(self):
        base = self.file("base.json", {"z": 100, "a": 50})
        for mode in ("gungraun", "codspeed"):
            head = self.file("candidate.json", {"z": 102, "a": 49, "new": 7})
            self.assertEqual(self.cli(gate.main, mode, base, head), dict(
                ok=True, code=None, deltas={"a": -0.02, "z": 0.02},
                regressions=[], missing=[], exempt_new=["new"]))
            head = self.file("candidate.json", {"z": 200, "new": 7})
            self.assertEqual(self.cli(gate.main, mode, base, head, status=1), dict(
                ok=False, code="E_PERF_T1_INSTR_REGRESSION", deltas={"z": 1.0},
                regressions=["z"], missing=["a"], exempt_new=["new"]))
            for raw in ('{"z":1,"z":2}', '{"z":1e999}', "{", "{}", *({"z": x} for x in (*BAD, 0))):
                with self.subTest(mode=mode, raw=raw):
                    self.cli(gate.main, mode, base, self.file("bad.json", raw), status=2)

    def test_syscall_confirmation_window(self):
        for counts, seen, changed, ok in [([5, 6, 6], 1, 0, True), ([6, 5], 2, 1, False),
                                          ([6, 5, 5, 6], 3, 1, True), ([6, 5, 4], 3, 2, False)]:
            result = gate.evaluate_t1_strace([{"read": 5}] * len(counts),
                                             [{"read": n, "futex": 1} for n in counts])
            self.assertEqual(result, dict(ok=ok, code=None if ok else "E_PERF_T1_SYSCALL_DELTA",
                                          k=seen, changed=changed,
                                          deltas=[{"read": n - 5} if n != 5 else {} for n in counts[:seen]]))


class SecondTier(Contracts):
    def test_adjacent_integer_shifts_straddle_regression_threshold(self):
        # Ten pairs with a fixed +/-100 spread. One more unit of slowdown
        # takes the one-sided evidence from about 19.55 to 20.37 at alpha=.05.
        for shift, fails in ((111, False), (112, True)):
            data = paired(base_samples=[1000] * 10, head_samples=[900 + shift, 1100 + shift] * 5)
            result = gate.evaluate_t2_samples(**data)
            self.assertEqual(result["hl"], -shift)
            self.assertIs(result["e_minus"] >= 20, fails)
            self.assertIs(result["ok"], not fails)
            self.assertEqual(result["code"], "E_PERF_T2_REGRESSION" if fails else None)
            self.assertIs(result["claim_recorded"], False)

    def test_scale_invariance_and_slowdown_with_fixed_spread(self):
        for divisor in (0.001, 1, 1000):
            previous = 0
            for center in (100, 105, 120, 150, 200):
                with self.subTest(center=center, divisor=divisor):
                    head = [(center + offset) / divisor for offset in (-1, 1)] * 5
                    result = gate.evaluate_t2_samples(**paired(base_samples=[100 / divisor] * 10,
                                                               head_samples=head))
                    self.assertIs(result["ok"], center == 100)
                    self.assertIs(result["claim_recorded"], False)
                    self.assertEqual(result["code"], None if center == 100 else "E_PERF_T2_REGRESSION")
                    self.assertAlmostEqual(result["hl"] * divisor, 100 - center)
                    self.assertAlmostEqual(result["hl_rel"], (100 - center) / 100)
                    self.assertGreater(result["e_minus"], previous)
                    previous = result["e_minus"]
                    if center == 100:
                        self.assertEqual(result["banner"], NOISE)
                        self.assertLess(result["cs_low"], 0)
                        self.assertGreater(result["cs_high"], 0)
                    else:
                        self.assertGreaterEqual(result["e_minus"], 20)
                        self.assertLess(result["cs_high"], 0)
                        self.assertIs(result["ertc_crossed"], True)

    def test_effect_and_calibration_cutoffs(self):
        for shift, mde, code, banner in (
            (3, 0.04, "E_PERF_T2_EFFECT_TOO_SMALL", NOISE),
            (4, 0.04, "E_PERF_T2_EFFECT_TOO_SMALL", None),
            (14, 0.04, "E_PERF_T2_EFFECT_TOO_SMALL", None),
            (15, 0.15, None, None),
            (16, math.nextafter(0.15, 1), "E_PERF_UNDERPOWERED_NO_CLAIM", UNDERPOWERED),
            (-20, 0.2, "E_PERF_T2_REGRESSION", None),
        ):
            with self.subTest(shift=shift):
                data = paired(head_samples=[99 - shift, 101 - shift] * 5, aa_mde_rel=mde)
                result = gate.evaluate_t2_samples(**data, require_claim=True)
                self.assertEqual(result["hl_rel"], shift / 100)
                self.assertIs(result["cs_excludes_zero"], True)
                self.assertEqual((result["code"], result["banner"]), (code, banner))
                self.assertIs(result["ok"], code is None)
                self.assertIs(result["claim_recorded"], code is None)

    def test_maximum_look_escalates_only_when_claim_required(self):
        for n in (19, 20):
            for required in (False, True):
                data = paired(base_samples=[100] * n, head_samples=([99, 101] * 9 + [100, 100])[:n])
                result = gate.evaluate_t2_samples(**data, require_claim=required)
                self.assertEqual(result["k"], n)
                self.assertIs(result["ok"], not required)
                self.assertIs(result["claim_recorded"], False)
                self.assertEqual(result["banner"], NOISE if n == 19 else UNDERPOWERED)
                code = "E_PERF_T2_EFFECT_TOO_SMALL" if n == 19 else "E_PERF_UNDERPOWERED_NO_CLAIM"
                self.assertEqual(result["code"], code if required else None)

    def test_invalid_pairs_and_undefined_relative_shift(self):
        for n, m in ((0, 0), (9, 9), (10, 11), (11, 10), (21, 21)):
            with self.subTest(n=n, m=m), self.assertRaises(ValueError):
                gate.evaluate_t2_samples(**paired(base_samples=[1] * n, head_samples=[1] * m))
        for bad in BAD:
            for side in ("base_samples", "head_samples"):
                with self.subTest(side=side, bad=bad), self.assertRaises(ValueError):
                    gate.evaluate_t2_samples(**paired(**{side: [100] * 9 + [bad]}))
        with self.assertRaisesRegex(ValueError, "relative shift undefined"):
            gate.evaluate_t2_samples(**paired(base_samples=[0] * 10, head_samples=[1, 0] * 5))

    def test_zero_candidate_timings_cannot_earn_a_speedup(self):
        report = paired(head_samples=[0] * 10, metrics=metrics())
        path = self.file("zero.json", report)
        self.cli(gate.main, "t2", path, "--require-claim", status=2)

    def test_cli_decision_schema_direction_and_runner(self):
        fields = set("ok code k results_discarded claim_recorded banner e_plus e_minus e_two_sided "
                     "cs_low cs_high cs_excludes_zero hl hl_rel ertc_crossed ertc_e aa_mde_rel".split())
        for lower in (True, False):
            report = paired(metrics=metrics(), lower_is_better=lower)
            path = self.file("samples.json", report)
            result = self.cli(gate.main, "t2", path, "--require-claim", status=0 if lower else 1)
            self.assertEqual(set(result), fields)
            for name in ("e_plus", "e_minus", "e_two_sided", "ertc_e", "hl", "hl_rel",
                         "cs_low", "cs_high", "aa_mde_rel"):
                self.assertIn(type(result[name]), (float, int))
                self.assertTrue(math.isfinite(result[name]))
            self.assertIs(result["ok"], lower)
            self.assertIs(result["claim_recorded"], lower)
            self.assertIs(result["results_discarded"], False)
            self.assertEqual(result["code"], None if lower else "E_PERF_T2_REGRESSION")
            self.assertEqual(result["hl_rel"], 0.15 if lower else -0.15)
            self.assertEqual((result["k"], result["aa_mde_rel"], result["banner"]), (10, 0.04, None))
            self.assertIs(result["cs_excludes_zero"], True)
            self.assertIs(result["ertc_crossed"], not lower)
            self.assertGreater(result["e_two_sided"], 20)
            self.assertGreater(result["e_plus" if lower else "e_minus"], 20)
        bad = paired(attestation=dict(RUNNER, taskset_mask="5"), metrics=metrics())
        self.assertEqual(self.cli(gate.main, "t2", self.file("bad.json", bad), status=1),
                         dict(ok=False, code="E_PERF_T2_UNPINNED_RUNNER", claim_recorded=False,
                              results_discarded=True))
        self.cli(gate.main, "t2", self.file("empty.json", paired(head_samples=[])), status=2)

    def test_slo_veto_revokes_claim(self):
        for key in metrics():
            with self.subTest(missing=key):
                values = metrics()
                del values[key]
                result = gate.evaluate_slos(values)
                self.assertIs(result["ok"], False)
                self.assertEqual(result["failures"], [dict(slo=key, code=result["code"], reason="missing")])
        values = metrics()
        del values["O1-b.windows.p99"]
        path = self.file("missing.json", paired(metrics=values))
        result = self.cli(gate.main, "t2", path, status=1)
        self.assertIs(result["claim_recorded"], False)
        self.assertEqual(result["failures"], [dict(slo="O1-b.windows.p99", code="E_PERF_O1_DISPATCH",
                                                   reason="missing")])

    def test_percentile_ceilings_and_strict_native_advantage(self):
        self.assertEqual(gate.evaluate_slos(metrics()), dict(ok=True, code=None, failures=[]))
        for key, bound in metrics().items():
            if key.startswith("O1-"):
                with self.subTest(key=key):
                    over = math.nextafter(bound, math.inf)
                    result = gate.evaluate_slos({**metrics(), key: over})
                    self.assertEqual(result["failures"], [dict(slo=key, code="E_PERF_O1_DISPATCH",
                                                               op="<=", value=over, bound=bound)])
                    if key.startswith("O1-b"):
                        tied = gate.evaluate_slos({**metrics(), key.replace("-b", "-a"): bound})
                        self.assertEqual(tied["failures"][0]["reason"], "native_not_faster_than_pure")


class PlanningBench(Contracts):
    def test_frozen_workload_references(self):
        workload = bench.load_workload()
        source = json.loads((ROOT / workload["source_fixture"]).read_text(encoding="utf-8"))
        case, = (row for row in source["cases"] if row["case_id"] == workload["source_case"])
        self.assertIn(json.loads(workload["command_json"]), case["commands"])
        self.assertEqual(workload["policies"], case["policy_fixtures"])
        ids = [policy["policy_id"] for policy in workload["policies"]]
        self.assertEqual(len(set(ids)), len(ids))

    def test_single_iteration_cli_registry_and_report(self):
        # Isolate load_product's module replacement and the installed socket guard.
        path = self.directory / "out" / "report.json"
        clock = SimpleNamespace(perf_counter=itertools.count().__next__)
        out = io.StringIO()
        with (
            patch.dict(sys.modules), patch.object(sys, "path", sys.path.copy()),
            patch.object(sys, "dont_write_bytecode", True),
            patch.object(socket, "socket", socket.socket),
            patch.object(socket, "create_connection", socket.create_connection),
            patch.object(bench, "_GUARD_INSTALLED", bench._GUARD_INSTALLED),
            patch.object(bench, "time", clock), contextlib.redirect_stdout(out),
        ):
            rc = bench.main(["--rounds", "1", "--round-ms", "1", "--warmup-ms", "0", "--out", str(path)])
        self.assertEqual(rc, 0)
        report = json.loads(path.read_text(encoding="utf-8"))
        rows = report["benchmarks"]
        names = [row["name"] for row in rows]
        self.assertEqual(names, PLANNING)
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(report, dict(
            schema="recursion-perf-bench/1", provider_calls=0, python=sys.version.split()[0],
            root=str(ROOT), workload="perf_workload.json",
            benchmarks=[dict(name=name, unit="s/op", median_s=1.0, samples_s=[1.0],
                             iterations_per_round=1, rounds=1) for name in PLANNING]))
        self.assertEqual(len(out.getvalue().splitlines()), len(PLANNING))
        costs = perf_compare.report_medians(report, "baseline")
        self.assertEqual(costs, dict.fromkeys(PLANNING, 1.0))
        # Gate inputs are flat maps. A nested bench envelope is not a count map.
        with self.assertRaises(ValueError):
            gate.evaluate_t1_codspeed(report, report)
        for name in names:
            head = {**costs, name: 2.0}
            result = gate.evaluate_t1_codspeed(costs, head)
            self.assertEqual(result["regressions"], [name])
            del head[name]
            self.assertEqual(gate.evaluate_t1_gungraun(costs, head)["missing"], [name])

    def test_median_requires_finite_inputs_and_positive_result(self):
        for samples in ([], [0], [-1], [-1, 1], *([1, bad, 1] for bad in NONFINITE_OR_NONNUMERIC)):
            with self.subTest(samples=samples), self.assertRaises(bench.BenchError):
                bench._positive_median(samples)
        self.assertEqual(bench._positive_median([100, 1, 2]), 2)
        self.assertEqual(bench._positive_median([100, 1, 4, 2]), 3)

    def test_paired_order_and_median_of_repeat_medians(self):
        base, head = lambda: None, lambda: None
        times = {base: iter([1, 1, 1, 99, 2, 2, 2, 99, 9, 9, 9, 9]), head: iter([4, 6] * 6)}
        calls = []

        def timed(fn, count):
            calls.append((fn, count))
            return next(times[fn])

        with (patch.object(bench, "_calibrate_iterations", side_effect=[2, 3]),
              patch.object(bench, "_timed_call", timed),
              patch.object(bench, "time", SimpleNamespace(perf_counter=lambda: 0))):
            a, b = bench.measure_pair(base, head, rounds=4, repeats=3, round_s=1, warmup_s=0)
        self.assertEqual(calls, [(base, 2), (head, 3), (head, 3), (base, 2)] * 6)
        self.assertEqual(a, dict(median_s=2, pass_medians_s=[1, 2, 9], rounds=4, repeats=3,
                                 iterations_per_round=2, samples_s=[1, 1, 1, 99, 2, 2, 2, 99, 9, 9, 9, 9]))
        self.assertEqual(b, dict(median_s=5, pass_medians_s=[5] * 3, rounds=4, repeats=3,
                                 iterations_per_round=3, samples_s=[4, 6] * 6))
        self.assertEqual(bench._positive_median(a["samples_s"]), 5.5)

    def test_paired_samples_feed_tier_two_without_reordering(self):
        now = 0

        def tick(cost):
            nonlocal now
            now += cost

        clock = SimpleNamespace(perf_counter=lambda: now)
        with patch.object(bench, "time", clock):
            a, b = bench.measure_pair(partial(tick, 1), partial(tick, 2), rounds=10,
                                      repeats=1, warmup_s=0, round_s=0.01)
        self.assertEqual(a["samples_s"], [1.0] * 10)
        self.assertEqual(b["samples_s"], [2.0] * 10)
        report = paired(base_samples=a["samples_s"], head_samples=b["samples_s"], metrics=metrics())
        decision = self.cli(gate.main, "t2", self.file("pair.json", report), status=1)
        self.assertEqual(decision["code"], "E_PERF_T2_REGRESSION")
        self.assertEqual(decision["hl_rel"], -1.0)


class RuntimeCatalog(Contracts):
    def test_every_listed_size_resolves_and_runs_in_python(self):
        self.assertEqual(matrix.CASES, CATALOG)
        self.assertEqual(self.cli(matrix.main, "--list", "--json"), {"cases": list(CATALOG)})
        with matrix._runtime("python"):
            for case, sizes in CATALOG.items():
                for size in sizes:
                    with self.subTest(case=case, size=size):
                        fn, payload = matrix._workload(case, size)
                        self.assertGreater(payload, 0)
                        result = json.loads(matrix._output(case, fn()))
                        self.assertTrue(result)
                        if case == "lz4_roundtrip":
                            self.assertEqual(len(bytes.fromhex(result)), size)
                        if case == "tui_keymap_build":
                            self.assertEqual(len(result), size)
        for cases in ([], ["unknown"], ["jcs_canonical"] * 2):
            with self.assertRaises(ValueError):
                matrix.run_matrix(cases, mode="python", in_process=True)

    def test_nearest_rank_percentiles_and_even_median(self):
        row = matrix._summary({"case": "jcs_canonical"}, list(range(100, 0, -1)))
        self.assertEqual(row, dict(case="jcs_canonical", rounds=100, median_ns=50.5,
                                   p95_ns=95, p99_ns=99, throughput_ops_s=1e9 / 50.5))

    def test_matrix_json_compare_and_mismatch_refusals(self):
        clock = SimpleNamespace(perf_counter_ns=itertools.count(step=100).__next__)
        with patch.object(matrix, "time", clock):
            report = self.cli(matrix.main, "--cases", "tui_damage_merge", "--mode", "python",
                              "--rounds", "1", "--iterations", "1", "--in-process", "--json")
        self.assertEqual(set(report), {"schema", "benchmarks", "skipped"})
        self.assertEqual(report["schema"], "recursion-perf-runtime-matrix/1")
        self.assertEqual(report["skipped"], [])
        rows = report["benchmarks"]
        self.assertEqual([row["size"] for row in rows], [64, 256])
        for row in rows:
            self.assertRegex(row["result_digest"], r"^[0-9a-f]{64}$")
            self.assertEqual([row[key] for key in ("median_ns", "p95_ns", "p99_ns")], [100] * 3)
        base = self.file("baseline.json", report)
        candidate = self.file("candidate.json", dict(report, benchmarks=[
            dict(rows[1], median_ns=50), dict(rows[0], median_ns=200)]))
        comparison = self.cli(matrix.main, "--json", "--compare", base, candidate)
        self.assertEqual(comparison, {"comparisons": [
            dict(case="tui_damage_merge", size=size, baseline_mode="python", candidate_mode="python",
                 baseline_ns=100, candidate_ns=ns, speedup=speedup)
            for size, ns, speedup in ((64, 200, 0.5), (256, 50, 2.0))]})
        for bad in ([], rows[:1], rows * 2, [rows[0], dict(rows[1], size=257)],
                    [rows[0], dict(rows[1], result_digest="0" * 64)],
                    [rows[0], dict(rows[1], payload_bytes=0)],
                    *([rows[0], dict(rows[1], median_ns=x)] for x in (*BAD, 0))):
            with self.subTest(rows=bad):
                path = self.file("invalid.json", dict(report, benchmarks=bad))
                self.cli(matrix.main, "--compare", base, path, "--json", status=1)


if __name__ == "__main__":
    unittest.main()
