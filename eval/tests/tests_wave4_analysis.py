"""Unit-bucketed cost totals and linear exact leave-one-cluster-out analysis tests."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import random
import shutil
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

from eval import PACKAGE_ROOT, analyze, passk, runner
from eval import record as record_mod
from eval.tests import build_record, trial


def _usage(cost, cost_unit, cost_basis="billed", *, output=10):
    return {
        "uncached_input": 100,
        "cache_write": 0,
        "cache_read": 0,
        "output": output,
        "cost": cost,
        "cost_unit": cost_unit,
        "cost_basis": cost_basis,
        "source": "engine_output",
    }


def _naive_exact_loo(values: dict, cluster_of: dict) -> dict:
    names = sorted({cluster_of[t] for t in values})
    out = {}
    for name in names:
        kept = [Fraction(float(v)) for t, v in values.items() if cluster_of[t] != name]
        out[name] = float(sum(kept, Fraction(0)) / len(kept)) if kept else None
    return out


class _CountingDict(dict):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.lookups = 0

    def __getitem__(self, key):
        self.lookups += 1
        return super().__getitem__(key)


class CostUnitBucketingTests(unittest.TestCase):
    def test_mixed_incompatible_units_are_bucketed_and_never_summed_together(self):
        rows = [
            trial("a", 1, "pass", usage=_usage(1, "USD")),
            trial("b", 1, "pass", usage=_usage(100, "US_cent")),
        ]
        record = build_record(rows, k=1, attempts=1)
        direct = analyze.usage_totals(record)
        summary = analyze.summarize(record, resamples=1000)["usage"]
        for usage in (direct, summary):
            self.assertIsNone(usage["cost"]["sum_of_known"])
            self.assertEqual(usage["cost"]["known"], 2)
            self.assertEqual(usage["cost"]["unknown"], 0)
            self.assertEqual(
                usage["cost"]["by_unit"],
                {
                    "USD": {"sum_of_known": 1, "known": 1},
                    "US_cent": {"sum_of_known": 100, "known": 1},
                },
            )
            self.assertEqual(list(usage["cost"]["by_unit"]), ["USD", "US_cent"])
            self.assertEqual(usage["cost_units"], ["USD", "US_cent"])
            self.assertIsNone(usage["cost_per_resolved"])

    def test_mixed_units_with_unknown_and_not_run_trials(self):
        rows = [
            trial("a", 1, "pass", usage=_usage(0.1, "USD")),
            trial("a", 2, "fail", usage=_usage(0.2, "USD")),
            trial("b", 1, "pass", usage=_usage(1.5, "EUR")),
            trial("b", 2, "pass", usage=_usage(2.5, "EUR")),
            trial("c", 1, "pass"),
            trial("c", 2, "not_run", usage=_usage(999, "JPY")),
        ]
        record = build_record(rows, k=1, attempts=2)
        usage = analyze.usage_totals(record)
        self.assertIsNone(usage["cost"]["sum_of_known"])
        self.assertEqual(usage["cost"]["known"], 4)
        self.assertEqual(usage["cost"]["unknown"], 1)
        self.assertEqual(list(usage["cost"]["by_unit"]), ["EUR", "USD"])
        self.assertEqual(usage["cost"]["by_unit"]["EUR"], {"sum_of_known": 4.0, "known": 2})
        self.assertEqual(usage["cost"]["by_unit"]["USD"]["known"], 2)
        self.assertAlmostEqual(usage["cost"]["by_unit"]["USD"]["sum_of_known"], 0.3, places=15)
        self.assertEqual(usage["cost_units"], ["EUR", "USD"])
        self.assertIsNone(usage["cost_per_resolved"])

    def test_single_unit_backward_compatibility_and_zero_cost(self):
        rows = [
            trial("a", 1, "pass", usage=_usage(0.5, "USD")),
            trial("a", 2, "fail", usage=_usage(0.5, "USD")),
            trial("b", 1, "pass", usage=_usage(0.5, "USD")),
            trial("b", 2, "pass", usage=_usage(0.5, "USD")),
        ]
        usage = analyze.summarize(build_record(rows, k=1, attempts=2), resamples=1000)["usage"]
        self.assertEqual(usage["cost"]["sum_of_known"], 2.0)
        self.assertEqual(usage["cost"]["known"], 4)
        self.assertEqual(usage["cost"]["unknown"], 0)
        self.assertEqual(usage["cost"]["by_unit"], {"USD": {"sum_of_known": 2.0, "known": 4}})
        self.assertEqual(usage["cost_units"], ["USD"])
        self.assertAlmostEqual(usage["cost_per_resolved"], 2.0 / 3)

        zero_rows = [trial("a", 1, "pass", usage=_usage(0, "USD"))]
        zero_usage = analyze.summarize(build_record(zero_rows, k=1, attempts=1), resamples=1000)["usage"]
        self.assertEqual(zero_usage["cost"]["sum_of_known"], 0)
        self.assertEqual(zero_usage["cost"]["by_unit"], {"USD": {"sum_of_known": 0, "known": 1}})
        self.assertEqual(zero_usage["cost_per_resolved"], 0.0)

    def test_all_unknown_and_partial_unknown_costs(self):
        unknown_rows = [trial("a", 1, "pass"), trial("b", 1, "pass")]
        unknown_usage = analyze.summarize(build_record(unknown_rows, k=1, attempts=1), resamples=1000)["usage"]
        self.assertIsNone(unknown_usage["cost"]["sum_of_known"])
        self.assertEqual(unknown_usage["cost"]["known"], 0)
        self.assertEqual(unknown_usage["cost"]["unknown"], 2)
        self.assertEqual(unknown_usage["cost"]["by_unit"], {})
        self.assertEqual(unknown_usage["cost_units"], [])
        self.assertIsNone(unknown_usage["cost_per_resolved"])

        partial_rows = [
            trial("a", 1, "pass", usage=_usage(1.5, "USD")),
            trial("b", 1, "pass", usage=_usage(None, "US_cent", cost_basis="unknown")),
        ]
        partial_usage = analyze.summarize(build_record(partial_rows, k=1, attempts=1), resamples=1000)["usage"]
        self.assertEqual(partial_usage["cost"]["sum_of_known"], 1.5)
        self.assertEqual(partial_usage["cost"]["known"], 1)
        self.assertEqual(partial_usage["cost"]["unknown"], 1)
        self.assertEqual(partial_usage["cost"]["by_unit"], {"USD": {"sum_of_known": 1.5, "known": 1}})
        self.assertEqual(partial_usage["cost_units"], ["USD", "US_cent"])
        self.assertIsNone(partial_usage["cost_per_resolved"])

    def test_unitless_known_cost_never_merges_into_named_unit_and_exact_sum_preserves_small_terms(self):
        unvalidated = {
            "trials": [
                trial("a", 1, "pass", usage=_usage(2.0, "USD")),
                trial("b", 1, "pass", usage=_usage(1.0, None)),
            ]
        }
        usage = analyze.usage_totals(unvalidated)
        self.assertIsNone(usage["cost"]["sum_of_known"])
        self.assertEqual(usage["cost"]["known"], 2)
        self.assertEqual(usage["cost"]["unknown"], 0)
        self.assertEqual(usage["cost"]["by_unit"], {"USD": {"sum_of_known": 2.0, "known": 1}})
        self.assertIsNone(usage["cost_per_resolved"])

        precision_rows = [
            trial("t0", 1, "pass", usage=_usage(1e16, "USD")),
            trial("t1", 1, "pass", usage=_usage(1.0, "USD")),
            trial("t2", 1, "pass", usage=_usage(1.0, "USD")),
            trial("t3", 1, "pass", usage=_usage(1.0, "USD")),
            trial("t4", 1, "pass", usage=_usage(1.0, "USD")),
        ]
        prec_usage = analyze.summarize(build_record(precision_rows, k=1, attempts=1), resamples=1000)["usage"]
        self.assertEqual(prec_usage["cost"]["sum_of_known"], 1e16 + 4.0)
        self.assertEqual(prec_usage["cost"]["by_unit"]["USD"]["sum_of_known"], 1e16 + 4.0)


def _cost_summary(costs):
    rows = [trial(f"t{i}", 1, "pass", usage=_usage(cost, "USD")) for i, cost in enumerate(costs)]
    return analyze.summarize(build_record(rows, k=1, attempts=1), resamples=1000)


def _exact_cost(costs):
    return sum((Fraction(c) for c in costs), Fraction(0))


class ExactCostSumTests(unittest.TestCase):
    def test_mixed_integer_and_float_costs_keep_integer_precision(self):
        costs = [2**53 + 1, 1, 0.0]
        summary = _cost_summary(costs)
        usage = summary["usage"]
        self.assertEqual(_exact_cost(costs), 9007199254740994)
        self.assertEqual(usage["cost"]["sum_of_known"], 9007199254740994)
        self.assertEqual(usage["cost"]["by_unit"]["USD"]["sum_of_known"], 9007199254740994)
        self.assertEqual(usage["cost_per_resolved"], 3002399751580331.5)
        self.assertEqual(usage["cost_per_resolved"], float(_exact_cost(costs) / 3))
        json.dumps(summary, allow_nan=False)

        odd = [2**53 + 1, 0.0]
        odd_usage = _cost_summary(odd)["usage"]
        self.assertIs(type(odd_usage["cost"]["sum_of_known"]), int)
        self.assertEqual(odd_usage["cost"]["sum_of_known"], 2**53 + 1)
        self.assertEqual(odd_usage["cost_per_resolved"], float(_exact_cost(odd) / 2))

    def test_float_only_costs_stay_float_and_are_rounded_once(self):
        costs = [0.1, 0.2, 0.3]
        usage = _cost_summary(costs)["usage"]
        self.assertIs(type(usage["cost"]["sum_of_known"]), float)
        self.assertEqual(usage["cost"]["sum_of_known"], float(_exact_cost(costs)))
        self.assertEqual(usage["cost_per_resolved"], float(_exact_cost(costs) / 3))

    def test_costs_past_the_binary64_range_never_abort_or_emit_infinity(self):
        costs = [1e308, 1e308]
        summary = _cost_summary(costs)
        usage = summary["usage"]
        self.assertEqual(usage["cost"]["sum_of_known"], 2 * int(1e308))
        self.assertIs(type(usage["cost"]["sum_of_known"]), int)
        self.assertEqual(usage["cost_per_resolved"], 1e308)
        text = json.dumps(summary, allow_nan=False)
        self.assertNotIn("Infinity", text)
        self.assertEqual(json.loads(text)["usage"]["cost"]["sum_of_known"], 2 * int(1e308))

        fractional = [1e308, 1e308, 0.5]
        frac_summary = _cost_summary(fractional)
        frac_usage = frac_summary["usage"]
        self.assertIsNone(frac_usage["cost"]["sum_of_known"])
        self.assertIsNone(frac_usage["cost"]["by_unit"]["USD"]["sum_of_known"])
        self.assertEqual(frac_usage["cost"]["by_unit"]["USD"]["known"], 3)
        self.assertEqual(frac_usage["cost_per_resolved"], float(_exact_cost(fractional) / 3))
        json.dumps(frac_summary, allow_nan=False)

    def test_integer_costs_past_the_binary64_range_give_a_null_ratio(self):
        usage = analyze.usage_totals(build_record([trial("a", 1, "pass", usage=_usage(10**400, "USD"))],
                                                  k=1, attempts=1))
        self.assertEqual(usage["cost"]["sum_of_known"], 10**400)
        self.assertIsNone(usage["cost_per_resolved"])


class LinearLeaveOneClusterOutTests(unittest.TestCase):
    def test_exact_parity_with_naive_reference_on_mixed_types_and_clusters(self):
        values = {
            "t5": Fraction(2, 3),
            "t1": Fraction(1, 3),
            "t4": 0,
            "t2": 1.0,
            "t3": Fraction(5, 7),
            "t6": -0.25,
        }
        cluster_of = {
            "t1": "repo_b",
            "t2": "repo_a",
            "t3": "repo_b",
            "t4": "repo_c",
            "t5": "repo_a",
            "t6": "repo_d",
            "unused_task": "repo_unused",
        }
        got = passk.leave_one_cluster_out(values, cluster_of)
        expected = _naive_exact_loo(values, cluster_of)
        self.assertEqual(list(got), ["repo_a", "repo_b", "repo_c", "repo_d"])
        self.assertEqual(got, expected)

    def test_catastrophic_cancellation_overflow_and_subnormals(self):
        cases = [
            (
                "cancellation_1e16",
                {"a": 1e16, "b": 1.0, "c": -1e16, "d": 2.0},
                {"a": "A", "b": "B", "c": "C", "d": "D"},
            ),
            (
                "extreme_1e300_and_1e_300",
                {"a": 1e300, "b": 1e-300, "c": -1e300, "d": 2e-300},
                {"a": "A", "b": "B", "c": "C", "d": "D"},
            ),
            (
                "sum_overflow_1e308",
                {"a": 1e308, "b": 1e308, "c": 1e308},
                {"a": "A", "b": "B", "c": "C"},
            ),
            (
                "subnormal_5e_324",
                {"a": 5e-324, "b": 5e-324, "c": 5e-324},
                {"a": "A", "b": "B", "c": "C"},
            ),
            (
                "signed_zero",
                {"a": -0.0, "b": 0.0},
                {"a": "A", "b": "B"},
            ),
        ]
        for label, values, cluster_of in cases:
            with self.subTest(label):
                got = passk.leave_one_cluster_out(values, cluster_of)
                expected = _naive_exact_loo(values, cluster_of)
                self.assertEqual(got, expected)

        cancel = passk.leave_one_cluster_out(
            {"a": 1e16, "b": 1.0, "c": -1e16, "d": 2.0},
            {"a": "A", "b": "B", "c": "C", "d": "D"},
        )
        self.assertEqual(cancel["B"], 2.0 / 3.0)
        self.assertEqual(cancel["D"], 1.0 / 3.0)

    def test_empty_single_cluster_missing_key_and_non_finite_values(self):
        self.assertEqual(passk.leave_one_cluster_out({}, {}), {})
        self.assertEqual(passk.leave_one_cluster_out({"a": 1.0}, {"a": "only"}), {"only": None})
        self.assertEqual(
            passk.leave_one_cluster_out({"a": 1.0, "b": 0.0}, {"a": "only", "b": "only"}),
            {"only": None},
        )
        with self.assertRaises(KeyError):
            passk.leave_one_cluster_out({"a": 1.0}, {})
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    passk.leave_one_cluster_out({"a": bad}, {"a": "only"})
                with self.assertRaises(ValueError):
                    passk.leave_one_cluster_out({"a": bad, "b": 1.0}, {"a": "A", "b": "B"})

    def test_summarize_populates_clustered_leave_one_cluster_out(self):
        rows = [
            trial("a1", 1, "pass"),
            trial("a2", 1, "fail"),
            trial("b1", 1, "pass"),
            trial("b2", 1, "pass"),
            trial("c1", 1, "fail"),
        ]
        clusters = {"a1": "repo_a", "a2": "repo_a", "b1": "repo_b", "b2": "repo_b", "c1": "repo_c"}
        record = build_record(rows, k=1, attempts=1, clusters=clusters)
        summary = analyze.summarize(record, resamples=1000)
        loo = summary["headline"]["intervals_pass_hat_k"]["leave_one_cluster_out"]
        self.assertEqual(loo, {"repo_a": 2.0 / 3.0, "repo_b": 1.0 / 3.0, "repo_c": 0.75})

    def test_ten_thousand_shuffled_singleton_clusters_take_one_lookup_per_task(self):
        n = 10_000
        names = [f"c{i:05d}" for i in range(n)]
        random.Random(20261229).shuffle(names)
        self.assertNotEqual(names, sorted(names))
        values = {f"t{i:05d}": Fraction(i % 7, 6) for i in range(n)}
        cluster_of = _CountingDict((f"t{i:05d}", names[i]) for i in range(n))
        got = passk.leave_one_cluster_out(values, cluster_of)
        self.assertEqual(cluster_of.lookups, n)
        self.assertEqual(list(got), sorted(names))
        as_binary64 = {t: Fraction(float(v)) for t, v in values.items()}
        total = sum(as_binary64.values(), Fraction(0))
        for idx in (0, 1, 7, 4999, 9999):
            task = f"t{idx:05d}"
            expected = float((total - as_binary64[task]) / (n - 1))
            self.assertEqual(got[names[idx]], expected)

    def test_shuffled_multi_task_clusters_match_the_reference(self):
        rng = random.Random(7)
        names = [f"repo_{i:03d}" for i in range(40)]
        rng.shuffle(names)
        values = {f"t{i:04d}": rng.choice((0.0, 0.25, 1.0, 1e16, -1e16, 1e-300, 5e-324)) for i in range(400)}
        cluster_of = _CountingDict((t, rng.choice(names)) for t in values)
        got = passk.leave_one_cluster_out(values, cluster_of)
        self.assertEqual(cluster_of.lookups, len(values))
        self.assertEqual(got, _naive_exact_loo(values, cluster_of))
        self.assertEqual(list(got), sorted({cluster_of[t] for t in values}))


class ProtocolFreezeTests(unittest.TestCase):
    def test_protocol_version_6_and_frozen_manifest_integrity(self):
        protocol_text = (PACKAGE_ROOT / "PROTOCOL.md").read_bytes().decode("ascii")
        self.assertTrue(protocol_text.startswith("# Evaluation protocol (lane EVAL), version 6\n"))
        self.assertIn("\n- 6 (", protocol_text)
        hashes = runner.frozen_hashes()
        for name in ("PROTOCOL.md", "analyze.py", "passk.py"):
            raw = (PACKAGE_ROOT / name).read_bytes()
            self.assertNotIn(b"\r", raw, f"{name} must use LF line endings")
            self.assertEqual(hashes[name], hashlib.sha256(raw).hexdigest())
        self.assertEqual(analyze.implemented_protocol(), runner.protocol_block())


def _max_plus_half_record():
    rows = [trial("a", 1, "pass", usage=_usage(sys.float_info.max, "USD")),
            trial("b", 1, "fail", usage=_usage(0.5, "USD"))]
    return build_record(rows, k=1, attempts=1)


class BinaryRangeBoundTests(unittest.TestCase):
    def test_scaled_bound_is_the_largest_finite_binary64(self):
        self.assertEqual(analyze._MAX_BINARY64_SCALED, (2**53 - 1) << (1023 - 52 + 1074))
        self.assertEqual(analyze._scaled_ratio(analyze._MAX_BINARY64_SCALED), sys.float_info.max)
        self.assertIsNone(analyze._scaled_ratio(analyze._MAX_BINARY64_SCALED + 1))
        self.assertEqual(analyze._scaled_ratio(2 * analyze._MAX_BINARY64_SCALED, 2), sys.float_info.max)
        self.assertIsNone(analyze._scaled_ratio(2 * analyze._MAX_BINARY64_SCALED + 1, 2))

    def test_fractional_total_just_past_the_maximum_is_null(self):
        exact = Fraction(sys.float_info.max) + Fraction(1, 2)
        self.assertGreater(exact, Fraction(sys.float_info.max))
        self.assertEqual(float(exact), sys.float_info.max)  # nearest rounding alone would hide it
        record = _max_plus_half_record()
        for usage in (analyze.usage_totals(record), analyze.summarize(record, resamples=1000)["usage"]):
            self.assertIsNone(usage["cost"]["sum_of_known"])
            self.assertIsNone(usage["cost"]["by_unit"]["USD"]["sum_of_known"])
            self.assertEqual(usage["cost"]["by_unit"]["USD"]["known"], 2)
            self.assertEqual(usage["cost"]["known"], 2)
            self.assertIsNone(usage["cost_per_resolved"])

    def test_the_maximum_itself_and_whole_totals_past_it_are_kept(self):
        at_max = analyze.usage_totals(build_record(
            [trial("a", 1, "pass", usage=_usage(sys.float_info.max, "USD")),
             trial("b", 1, "fail", usage=_usage(0.0, "USD"))], k=1, attempts=1))
        self.assertEqual(at_max["cost"]["sum_of_known"], sys.float_info.max)
        self.assertIs(type(at_max["cost"]["sum_of_known"]), float)
        self.assertEqual(at_max["cost_per_resolved"], sys.float_info.max)
        whole = analyze.usage_totals(build_record(
            [trial("a", 1, "pass", usage=_usage(sys.float_info.max, "USD")),
             trial("b", 1, "fail", usage=_usage(1.0, "USD"))], k=1, attempts=1))
        self.assertEqual(whole["cost"]["sum_of_known"], int(sys.float_info.max) + 1)
        self.assertIs(type(whole["cost"]["sum_of_known"]), int)
        self.assertIsNone(whole["cost_per_resolved"])
        halved = analyze.usage_totals(build_record(
            [trial("a", 1, "pass", usage=_usage(sys.float_info.max, "USD")),
             trial("b", 1, "pass", usage=_usage(0.5, "USD"))], k=1, attempts=1))
        self.assertIsNone(halved["cost"]["sum_of_known"])
        expected = (Fraction(sys.float_info.max) + Fraction(1, 2)) / 2
        self.assertEqual(halved["cost_per_resolved"], float(expected))


class CommandLineOutputTests(unittest.TestCase):
    def run_main(self, record, *extra):
        folder = Path(tempfile.mkdtemp(prefix="eval-w4-cli-"))
        try:
            paths = []
            for n, rec in enumerate([record, *extra]):
                path = folder / f"record{n}.json"
                path.write_bytes(record_mod.dumps(rec).encode("utf-8"))
                paths.append(str(path))
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = analyze.main([*paths, "--resamples", "1000"])
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        self.assertEqual(code, 0)
        text = buffer.getvalue()
        self.assertNotIn("Infinity", text)
        self.assertNotIn("NaN", text)
        return text, json.loads(text)

    def assert_matches_api(self, record, cli):
        api = analyze.summarize(record, resamples=1000)
        self.assertEqual(cli["summaries"][0], json.loads(json.dumps(api, allow_nan=False)))

    def test_tiny_costs_keep_full_precision(self):
        for cost in (1e-5, 5e-324):
            record = build_record([trial("a", 1, "pass", usage=_usage(cost, "USD")),
                                   trial("b", 1, "fail", usage=_usage(cost, "USD"))], k=1, attempts=1)
            _, out = self.run_main(record)
            usage = out["summaries"][0]["usage"]
            self.assertEqual(usage["cost"]["sum_of_known"], 2 * cost)
            self.assertEqual(usage["cost"]["by_unit"], {"USD": {"sum_of_known": 2 * cost, "known": 2}})
            self.assertEqual(usage["cost_per_resolved"], 2 * cost)
            self.assertNotEqual(usage["cost_per_resolved"], 0.0)
            self.assertEqual(usage, analyze.usage_totals(record))
            self.assert_matches_api(record, out)

    def test_fractional_total_just_past_the_maximum_is_null_in_json(self):
        record = _max_plus_half_record()
        text, out = self.run_main(record)
        usage = out["summaries"][0]["usage"]
        self.assertIsNone(usage["cost"]["sum_of_known"])
        self.assertEqual(usage["cost"]["by_unit"], {"USD": {"sum_of_known": None, "known": 2}})
        self.assertIsNone(usage["cost_per_resolved"])
        self.assertNotIn("1.7976931348623157e+308", text)
        self.assert_matches_api(record, out)

    def test_mixed_units_are_bucketed_exactly_in_json(self):
        record = build_record([trial("a", 1, "pass", usage=_usage(1e-5, "USD")),
                               trial("b", 1, "pass", usage=_usage(0.5, "USD")),
                               trial("c", 1, "fail", usage=_usage(5e-324, "US_cent"))], k=1, attempts=1)
        _, out = self.run_main(record)
        usage = out["summaries"][0]["usage"]
        self.assertIsNone(usage["cost"]["sum_of_known"])
        self.assertIsNone(usage["cost_per_resolved"])
        self.assertEqual(usage["cost"]["by_unit"], {
            "US_cent": {"sum_of_known": 5e-324, "known": 1},
            "USD": {"sum_of_known": float(Fraction(1e-5) + Fraction(0.5)), "known": 2},
        })
        self.assertEqual(usage["cost_units"], ["USD", "US_cent"])
        self.assert_matches_api(record, out)

    def test_rates_intervals_and_cluster_means_are_not_rounded(self):
        rows = [trial(t, i, "pass" if i <= n % 4 else "fail", usage=_usage(1e-5, "USD"))
                for n, t in enumerate(("a", "b", "c", "d", "e", "f", "g")) for i in (1, 2, 3)]
        clusters = {"a": "x", "b": "x", "c": "y", "d": "y", "e": "y", "f": "z", "g": "z"}
        record = build_record(rows, k=1, attempts=3, clusters=clusters)
        text, out = self.run_main(record)
        self.assert_matches_api(record, out)
        loo = out["summaries"][0]["headline"]["intervals_pass_at_1"]["leave_one_cluster_out"]
        self.assertEqual(sorted(loo), ["x", "y", "z"])
        self.assertTrue(any(round(v, 4) != v for v in loo.values()))
        self.assertEqual(loo["x"], float(Fraction(8, 15)))
        self.assertAlmostEqual(out["summaries"][0]["headline"]["pass_at_1"], 3 / 7, places=15)

    def test_paired_output_is_not_rounded(self):
        rows_a = [trial(t, 1, "pass" if n % 3 else "fail", record_id="A") for n, t in enumerate("abcdefg")]
        rows_b = [trial(t, 1, "pass" if n % 2 else "fail", record_id="B") for n, t in enumerate("abcdefg")]
        a = build_record(rows_a, k=1, attempts=1, record_id="A")
        b = build_record(rows_b, k=1, attempts=1, record_id="B", arm="recursion")
        _, out = self.run_main(a, b)
        api = analyze.compare(a, b, resamples=1000)
        self.assertEqual(out["paired"], json.loads(json.dumps(api, allow_nan=False)))
        difference = out["paired"]["pass_at_1"]["mean_difference"]
        self.assertAlmostEqual(difference, -1 / 7, places=15)
        self.assertNotEqual(round(difference, 4), difference)


if __name__ == "__main__":
    unittest.main()
