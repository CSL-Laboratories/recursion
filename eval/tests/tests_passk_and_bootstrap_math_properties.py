"""Exact probability laws and paired inference checks for the eval calculators."""
from __future__ import annotations

import math
import random
import unittest
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from itertools import combinations, combinations_with_replacement, product
from statistics import NormalDist
from threading import Barrier

if __name__ == "__main__" and not __package__:
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))

from eval import analyze, passk
from eval.competition import receipt
from eval.scorecard import stats


class PassAtKProperties(unittest.TestCase):
    def test_exact_grid_and_monotonicity_in_both_coordinates(self):
        for n in (*range(1, 33), 200):
            previous_row = None
            totals = [math.comb(n, k) for k in range(1, n + 1)]
            for c in range(n + 1):
                counts = passk.Counts(n, c)
                row = []
                for k, total in enumerate(totals, 1):
                    point = (n, c, k)
                    value = passk.pass_at_k(counts, k)
                    hits = total - math.comb(n - c, k)
                    self.assertIsInstance(value, Fraction, point)
                    self.assertEqual(value, Fraction(hits, total), point)
                    self.assertTrue(0 <= value <= 1, point)
                    # The increase is strict until the earlier sample guarantees a hit.
                    if previous_row is not None:
                        prior = previous_row[k - 1]
                        self.assertGreaterEqual(value, prior, point)
                        self.assertEqual(value > prior, prior < 1, point)
                    if row:
                        self.assertGreaterEqual(value, row[-1], point)
                        self.assertEqual(value > row[-1], c > 0 and row[-1] < 1, point)
                    row.append(value)
                self.assertEqual(row[0], Fraction(c, n))
                self.assertEqual(row[-1], int(c > 0))
                previous_row = row

    def test_tiny_miss_probability_survives_subtraction(self):
        value = passk.pass_at_k(passk.Counts(200, 100), 100)
        self.assertLess(value, 1)
        self.assertEqual(1 - value, Fraction(1, math.comb(200, 100)))
        self.assertEqual(passk.pass_at_k(passk.Counts(200, 100), 101), 1)

    def test_expectation_under_binomial_sampling_is_unbiased(self):
        # Integrate over the observed success count for independent trials.
        for n in (2, 5, 11):
            for p in (Fraction(1, 7), Fraction(1, 2), Fraction(4, 5)):
                masses = [math.comb(n, c) * p ** c * (1 - p) ** (n - c) for c in range(n + 1)]
                for k in range(1, n + 1):
                    mean = sum(mass * passk.pass_at_k(passk.Counts(n, c), k)
                               for c, mass in enumerate(masses))
                    self.assertEqual(mean, 1 - (1 - p) ** k, (n, p, k))

    def test_invalid_counts_and_draw_sizes(self):
        for n in (0, 1, 7, 200):
            for c in (-1, n + 1, True, 0.5):
                with self.subTest(n=n, c=c), self.assertRaises(ValueError):
                    passk.Counts(n, c)
            counts = passk.Counts(n, n // 2)
            for k in (-3, 0, True, 1.5):
                with self.subTest(n=n, k=k), self.assertRaises(ValueError):
                    passk.pass_at_k(counts, k)
            for k in (n + 1, n + 10):
                with self.subTest(n=n, k=k), self.assertRaises(passk.NotEstimable):
                    passk.pass_at_k(counts, k)


class PairedProperties(unittest.TestCase):
    def test_task_alignment_moments_and_reflected_intervals(self):
        a = {"d": 0, "c": 0.25, "b": 0.5, "a": 1}
        b = {"b": 0.5, "a": 0.25, "d": 0.75, "c": 0.75}
        diffs = {"a": -0.75, "b": 0.0, "c": 0.5, "d": 0.75}
        for seed, count, level in ((3, 1024, 0.75), (41, 1001, 0.95), (7, 1001, 0.5)):
            with self.subTest(seed=seed, count=count, level=level):
                options = dict(seed=seed, resamples=count, level=level)
                forward = passk.paired(a, b, **options)
                reverse = passk.paired(b, a, **options)
                self.assertEqual(forward, passk.paired(dict(sorted(a.items())), b, **options))
                self.assertEqual(forward["tasks"], 4)
                self.assertEqual(forward["per_task_difference"], diffs)
                self.assertEqual(forward["mean_difference"], 1 / 8)
                self.assertEqual(reverse["mean_difference"], -1 / 8)
                self.assertAlmostEqual(forward["variance_difference"], 7 / 16)
                self.assertAlmostEqual(forward["sd_difference"], math.sqrt(7) / 4)
                width = NormalDist().inv_cdf((1 + level) / 2) * math.sqrt(7) / 8
                low, high = forward["clt"]
                self.assertAlmostEqual(low, 1 / 8 - width)
                self.assertAlmostEqual(high, 1 / 8 + width)
                for key in ("bootstrap", "clt"):
                    low, high = forward[key]
                    self.assertLess(low, high)
                    self.assertEqual(reverse[key], (-high, -low))
                self.assertEqual(forward["bootstrap"], passk.bootstrap_interval(diffs.values(), **options))

    def test_bootstrap_trims_equal_numbers_of_order_statistics(self):
        # Dyadic scores and eight tasks make every resampled mean exact.
        values = tuple(i / 32 for i in (-30, -15, -4, -1, 2, 9, 17, 31))
        for count in (1001, 1024):
            rng = random.Random(19)
            means = sorted(sum(rng.choices(values, k=8)) / 8 for _ in range(count))
            for level in (Fraction(1, 2), Fraction(3, 4), Fraction(7, 8)):
                trim = count * (1 - level) // 2
                expected = means[trim], means[-1 - trim]
                actual = passk.bootstrap_interval(values, seed=19, resamples=count, level=float(level))
                self.assertEqual(actual, expected, (count, level))

    def test_cluster_draws_weight_each_retained_task_equally(self):
        # Drawing AA, AB, BA or BB yields 0, 3/4, 3/4 or 1 respectively.
        values = dict(enumerate((0, 1, 1, 1)))
        groups = dict(enumerate("abbb"))
        for seed in (3, 12):
            for level, expected in ((0.25, (0.75, 0.75)), (0.75, (0, 1))):
                interval = passk.clustered_bootstrap_interval(
                    values, groups, resamples=1024, seed=seed, level=level)
                self.assertEqual(interval, expected, (seed, level))

    def test_deleted_cluster_totals_recover_the_original_sum(self):
        # Across all deletions every task survives in exactly C - 1 totals.
        values = dict(enumerate((0, 1, 0.5, 0.75, 0.25, 1, 0.125)))
        for labels in ("abbbbbb", "bbacaab", "abcdefg"):
            means = passk.leave_one_cluster_out(values, dict(enumerate(labels)))
            self.assertEqual(set(means), set(labels))
            total = sum((len(labels) - labels.count(g)) * mean for g, mean in means.items())
            self.assertEqual(total, (len(means) - 1) * sum(values.values()), labels)

    def test_skewed_exact_distribution_has_distinct_bca_and_percentile_ranks(self):
        # Differences are -1/6, -1/6, 5/6. The number of draws of task 3 is
        # binomial(3, 1/3). This seed realizes all four masses exactly in 27 draws.
        a = (Fraction(1, 6), Fraction(1, 3), 1)
        b = (Fraction(1, 3), Fraction(1, 2), Fraction(1, 6))
        seed = b"skew-82"
        stream = stats.CounterStream(seed)
        hits = [sum(stream.below(3) == 2 for _ in range(3)) for _ in range(27)]
        self.assertEqual([hits.count(i) for i in range(4)], [8, 12, 6, 1])
        options = dict(seed=seed, resamples=27, level=Fraction(9, 10))
        out = stats.paired_bootstrap(a, b, **options)
        self.assertEqual(out["estimate"], Fraction(1, 6))
        # Percentile ranks 2 and 26. Bias share 14/27 and acceleration
        # 1/(6 sqrt(6)) move the upper BCa rank to 27.
        self.assertEqual(out["percentile"], (Fraction(-1, 6), Fraction(1, 2)))
        self.assertEqual(out["bca"], (Fraction(-1, 6), Fraction(5, 6)))
        for value in (out["estimate"], *out["percentile"], *out["bca"]):
            self.assertIsInstance(value, Fraction)

    def test_scorecard_reflection_and_per_pair_translation(self):
        a = (Fraction(1, 3), Fraction(1, 5), Fraction(6, 7), Fraction(1, 2))
        b = (Fraction(1, 4), Fraction(3, 4), Fraction(2, 9), Fraction(1, 7))
        differences = tuple(x - y for x, y in zip(a, b))
        support = {sum(draw) / 4 for draw in product(differences, repeat=4)}
        # With a nonintegral tail rank, complementary nearest ranks sum to B+1.
        for count in (41, 79, 257):
            with self.subTest(resamples=count):
                options = dict(seed=b"grid", resamples=count)
                out = stats.paired_bootstrap(a, b, **options)
                reverse = stats.paired_bootstrap(b, a, **options)
                self.assertEqual(out, stats.paired_bootstrap(differences, (0,) * 4, **options))
                self.assertEqual(out["estimate"], Fraction(331, 2520))
                self.assertEqual(reverse["estimate"], -out["estimate"])
                for key in ("percentile", "bca"):
                    low, high = out[key]
                    self.assertLess(low, high)
                    self.assertIn(low, support)
                    self.assertIn(high, support)
                    self.assertEqual(reverse[key], (-high, -low))

    def test_degenerate_inputs_have_defined_results_or_domain_errors(self):
        for arm in ({}, {"a": 1}):
            with self.assertRaises(passk.NotEstimable):
                passk.paired(arm, arm)
            with self.assertRaises(passk.NotEstimable):
                passk.clt_interval(arm.values())
        with self.assertRaises(ValueError):
            stats.paired_bootstrap([], [], resamples=1, seed=b"empty")
        with self.assertRaises(ValueError):
            stats.paired_bootstrap([1], [0], resamples=0, seed=b"none")
        for arm in ([Fraction(2, 9)], [0, Fraction(1, 3), 1]):
            out = stats.paired_bootstrap(arm, arm, resamples=13, seed=b"zero")
            self.assertEqual(out["estimate"], 0)
            self.assertEqual(out["percentile"], (0, 0))
            self.assertEqual(out["bca"], (0, 0))
        one = stats.paired_bootstrap([0, 1], [1, 0], resamples=1, seed=b"one")
        self.assertEqual(one["estimate"], 0)
        self.assertEqual(one["bca"], one["percentile"])
        self.assertEqual(one["bca"][0], one["bca"][1])
        self.assertIn(one["bca"][0], (-1, 0, 1))

    def test_concurrent_seeded_runs_match_serial_results(self):
        a = tuple(Fraction(i, 16) for i in (0, 4, 3, 5, 0, 1, 3, 7, 1, 9, 0, 2))
        b = tuple(Fraction(i, 16) for i in (1, 3, 4, 9, 1, 0, 0, 1, 8, 4, 1, 6))
        left, right = dict(enumerate(a)), dict(enumerate(b))

        def run(seed):
            task = passk.paired(left, right, seed=seed, resamples=1001, level=0.75)
            card = stats.paired_bootstrap(a, b, seed=bytes([seed]), resamples=61, level=Fraction(3, 4))
            return task, card

        serial = [run(seed) for seed in (0, 1)]
        self.assertNotEqual(serial[0][0]["bootstrap"], serial[1][0]["bootstrap"])
        self.assertNotEqual(serial[0][1]["percentile"], serial[1][1]["percentile"])
        seeds = (0, 1, 1, 0)
        ready = Barrier(len(seeds), timeout=5)

        def worker(seed):
            ready.wait()
            return run(seed)

        with ThreadPoolExecutor(max_workers=len(seeds)) as pool:
            self.assertEqual(list(pool.map(worker, seeds)), [serial[s] for s in seeds])


class ExactInferenceProperties(unittest.TestCase):
    def test_mcnemar_counts_all_equally_or_more_extreme_sign_patterns(self):
        for n in range(11):
            extremes = [abs(sum(signs)) for signs in product((-1, 1), repeat=n)]
            for wins in range(n + 1):
                losses = n - wins
                tail = sum(distance >= abs(wins - losses) for distance in extremes)
                expected = Fraction(tail, len(extremes))
                pairs = [(True, False)] * wins + [(False, True)] * losses
                out = stats.mcnemar_exact(pairs)
                self.assertEqual(out, {"n10": wins, "n01": losses, "p": expected})
                self.assertIsInstance(out["p"], Fraction)
                padded = [(False, False)] + pairs[::-1] + [(True, True)] * 3
                self.assertEqual(stats.mcnemar_exact(padded), out)
                swapped = stats.mcnemar_exact([(b, a) for a, b in padded])
                self.assertEqual(swapped, {"n10": losses, "n01": wins, "p": expected})

    def test_holm_matches_bonferroni_on_every_intersection(self):
        # An individual hypothesis must pass every intersection containing it.
        alpha = Fraction(1, 20)
        self.assertEqual(stats.holm([], alpha), [])
        grid = (0, alpha / 4, alpha / 3, alpha / 2, alpha, Fraction(2, 5), 1)
        for ps in combinations_with_replacement(grid, 4):
            rows = list(zip("abcd", ps))
            expected = {}
            for name, _ in rows:
                tests = [size * min(p for _, p in group)
                         for size in range(1, 5) for group in combinations(rows, size)
                         if any(label == name for label, _ in group)]
                expected[name] = min(1, max(tests))
            out = stats.holm(rows[::-1], alpha)
            self.assertEqual([(r["name"], r["p"]) for r in out], rows)
            adjusted = [r["adjusted"] for r in out]
            self.assertEqual(adjusted, sorted(adjusted), ps)
            for r in out:
                p = expected[r["name"]]
                self.assertTrue(0 <= r["adjusted"] <= 1)
                self.assertEqual(r["adjusted"], p, ps)
                self.assertIs(r["reject"], p <= alpha, ps)

    def test_nearest_rank_on_both_sides_of_each_jump(self):
        delta = Fraction(1, 10 ** 30)
        for count in range(1, 33):
            self.assertEqual(stats._rank(Fraction(-1), count), 1)
            self.assertEqual(stats._rank(Fraction(2), count), count)
            for i in range(count + 1):
                q = Fraction(i, count)
                self.assertEqual(stats._rank(q - delta, count), max(1, i))
                self.assertEqual(stats._rank(q, count), max(1, i))
                self.assertEqual(stats._rank(q + delta, count), min(i + 1, count))

    def test_reported_quantiles_satisfy_empirical_cdf_with_ties(self):
        for n in (1, 2, 7, 20, 99, 100, 101, 200):
            values = [(i * 7) % 13 for i in range(n)]
            for pct in (50, 95, 99, 100):
                value = analyze.percentile(values, pct)
                self.assertEqual(receipt.nearest_rank(values, pct), value)
                self.assertLess(100 * sum(x < value for x in values), pct * n)
                self.assertGreaterEqual(100 * sum(x <= value for x in values), pct * n)


if __name__ == "__main__":
    unittest.main()
