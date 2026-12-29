"""Oracle verification, scaling checks, and bounds hardening for split_plane LCB and JHM-3."""
from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from decimal import Context, Decimal, localcontext
from fractions import Fraction
import itertools
import math
import unittest
from unittest import mock

from recursion_core.events import split_plane as sp

_DEC_PI = Decimal("3.14159265358979323846264338327950288419716939937510582097494")


def _ref_log_mixture_sum(m: float, k: int, n: int) -> float:
    log_t = log_total = -math.log(n - k + 1)
    log_odds = math.log1p(-m) - math.log(m)
    for j in range(k):
        step = math.log(k - j) + log_odds - math.log(n - k + j + 2)
        log_t += step
        if log_t > log_total:
            log_total = log_t + math.log1p(math.exp(log_total - log_t))
        else:
            delta = log_t - log_total
            if step < 0.0 and delta < -55.0:
                break
            log_total += math.log1p(math.exp(delta))
    return log_total


def _ref_lcb_sum(k: int, n: int, alpha: float) -> float:
    if not k:
        return 0.0
    lt = -math.log(alpha)
    lo, hi = 0.0, 1.0
    for _ in range(53):
        m = (lo + hi) / 2
        if _ref_log_mixture_sum(m, k, n) >= lt + 1e-12:
            lo = m
        else:
            hi = m
    return math.nextafter(lo, 0.0)


def _ref_decimal_log_mixture(m: float, k: int, n: int) -> Decimal:
    with localcontext() as ctx:
        ctx.prec = 55
        num, den = m.as_integer_ratio()
        dm = Decimal(num) / Decimal(den)
        d1m = Decimal(1) - dm
        if k == n:
            return (
                (Decimal(1) - (Decimal(n + 1) * dm.ln()).exp()).ln()
                - Decimal(n + 1).ln() - d1m.ln() - Decimal(n) * dm.ln()
            )

        def dlg(z: int) -> Decimal:
            if z < 30:
                prod = 1
                for i in range(2, z):
                    prod *= i
                return Decimal(prod).ln()
            dz = Decimal(z)
            inv = Decimal(1) / dz
            w = inv * inv
            err = inv * (
                Decimal(1) / 12 - w * (
                    Decimal(1) / 360 - w * (
                        Decimal(1) / 1260 - w * (Decimal(1) / 1680 - w / 1188)
                    )
                )
            )
            return (dz - Decimal("0.5")) * dz.ln() - dz + Decimal("0.5") * (2 * _DEC_PI).ln() + err

        def dbetacf(x: Decimal, a: int, b: int) -> Decimal:
            da, db = Decimal(a), Decimal(b)
            qab, qap, qam = da + db, da + 1, da - 1
            c = Decimal(1)
            d = Decimal(1) / (Decimal(1) - qab * x / qap)
            h = d
            for j in range(1, 300):
                j2 = 2 * j
                aa = j * (db - j) * x / ((qam + j2) * (da + j2))
                d = Decimal(1) / (Decimal(1) + aa * d)
                c = Decimal(1) + aa / c
                h *= d * c
                aa = -(da + j) * (qab + j) * x / ((da + j2) * (qap + j2))
                d = Decimal(1) / (Decimal(1) + aa * d)
                c = Decimal(1) + aa / c
                delta = d * c
                h *= delta
                if abs(delta - 1) < Decimal("1e-45"):
                    break
            return h

        a, b = n - k + 1, k + 1
        dlog_scale = dlg(a) + dlg(b) - dlg(a + b) - Decimal(k) * dm.ln() - Decimal(a) * d1m.ln()
        if d1m < Decimal(a + 1) / Decimal(a + b + 2):
            return dm.ln() - Decimal(a).ln() + dbetacf(d1m, a, b).ln()
        dcf = dbetacf(dm, b, a)
        dlog_tail = -dlog_scale + dm.ln() - Decimal(b).ln() + dcf.ln()
        return dlog_scale + (Decimal(1) - dlog_tail.exp()).ln()


def _valid_limits() -> sp.Jhm3Thresholds:
    return sp.Jhm3Thresholds(s_min=0.9, r_max=0.1, aor_min=0.8, survival_horizon_s=3600.0, alpha_aor=0.05)


def _valid_metrics() -> sp.Jhm3Metrics:
    return sp.Jhm3Metrics(
        merged_changes=10, surviving_changes=9, changed_lines=100, rework_lines=10,
        reviewed=1000, injected=30, detected=30, operator_alarms_per_hr=6.0,
        agent_escalations_per_hr=(0.12,) * 50, agents_active=50,
    )


class SplitPlaneLcbOracleTests(unittest.TestCase):
    def test_matches_reference_sum_and_remains_conservative_across_corners(self) -> None:
        pairs = (
            (0, 1), (1, 1), (0, 2), (1, 2), (2, 2), (1, 5), (4, 5), (5, 5),
            (1, 20), (13, 20), (19, 20), (20, 20),
            (1, 100), (50, 100), (99, 100), (100, 100),
            (256, 256), (257, 257),
            (1, 1000), (500, 1000), (999, 1000), (1000, 1000),
            (5000, 10000), (9500, 10000), (9999, 10000), (10000, 10000),
        )
        for k, n in pairs:
            for alpha in (0.5, 0.05, 0.01, 1e-4, 1e-12):
                with self.subTest(k=k, n=n, alpha=alpha):
                    got = sp.anytime_bernoulli_lcb(k, n, alpha=alpha)
                    self.assertTrue(math.isfinite(got))
                    if k == 0:
                        self.assertEqual(got, 0.0)
                        continue
                    self.assertGreaterEqual(got, 0.0)
                    self.assertLess(got, k / n)
                    if n <= 1000:
                        ref = _ref_lcb_sum(k, n, alpha)
                        self.assertAlmostEqual(got, ref, delta=1e-11)
                        self.assertLessEqual(got, ref + 1e-12)
                    if got > 0.0:
                        self.assertGreaterEqual(_ref_log_mixture_sum(got, k, n), -math.log(alpha))

    def test_large_counts_and_subnormal_alpha_stay_conservative(self) -> None:
        cases = (
            (1, 1_000_000, 0.05),
            (500_000, 1_000_000, 0.05),
            (500_000, 1_000_000, 1e-12),
            (500_000, 1_000_000, 1e-100),
            (5155, 12_000, 5e-324),
            (1696, 1_000_000, 1e-50),
            (3175, 20_480, 1e-60),
            (3175, 20_480, 1e-100),
            (999_999, 1_000_000, 0.5566051837966945),
            (500_000, 1_000_000, 5e-324),
            (950_000, 1_000_000, 0.05),
            (999_999, 1_000_000, 0.05),
            (999_999, 1_000_000, 5e-324),
            (1_000_000, 1_000_000, 0.05),
            (1_000_000, 1_000_000, 5e-324),
        )
        for k, n, alpha in cases:
            with self.subTest(k=k, n=n, alpha=alpha):
                with localcontext(Context(prec=1, Emax=1, Emin=-1)):
                    bound = sp.anytime_bernoulli_lcb(k, n, alpha=alpha)
                self.assertTrue(math.isfinite(bound) and 0.0 < bound < k / n)
                if n <= 25_000:
                    u, v = bound.as_integer_ratio()
                    a_num, a_den = alpha.as_integer_ratio()
                    self.assertGreaterEqual(
                        a_num * v ** (n + 1),
                        a_den * (n + 1) * math.comb(n, k) * u ** k * (v - u) ** (n - k + 1),
                    )
                exact_log_e = _ref_decimal_log_mixture(bound, k, n)
                with localcontext(Context(prec=55, Emax=999999, Emin=-999999)):
                    exact_thresh = -Decimal(alpha).ln()
                self.assertGreater(exact_log_e, exact_thresh)

    def test_direct_mixture_crosses_handles_extreme_n_and_edges(self) -> None:
        lt = -math.log(0.05)
        for bad_m in (-0.5, 0.0, 1.0, 1.5, float("nan"), float("inf"), float("-inf")):
            self.assertFalse(sp._mixture_crosses(bad_m, 5, 10, lt))
        self.assertFalse(sp._mixture_crosses(0.5, 0, 10, lt))
        self.assertTrue(sp._mixture_crosses(0.5, 0, 10, -10.0))

        # Near-pivot knife-edge where alpha * M(m) - 1 < 0 must never cross.
        with localcontext(Context(prec=1, Emax=1, Emin=-1)):
            self.assertFalse(
                sp._mixture_crosses(0.99999699, 999_999, 1_000_000, -math.log(0.5566051837966945))
            )

        # Deterministic bounded-work verification at n=10**9 (independent of host scheduling).
        lentz_calls = 0
        orig_lentz = sp._lentz

        def counted_lentz(*args):
            nonlocal lentz_calls
            lentz_calls += 1
            return orig_lentz(*args)

        with mock.patch.object(sp, "_lentz", side_effect=counted_lentz):
            self.assertTrue(sp._mixture_crosses(0.4998, 500_000_000, 1_000_000_000, lt))
            self.assertFalse(sp._mixture_crosses(0.49999, 500_000_000, 1_000_000_000, lt))
            self.assertFalse(sp._mixture_crosses(0.5, 500_000_000, 1_000_000_000, lt))
            self.assertFalse(sp._mixture_crosses(0.5999999998, 600_000_000, 1_000_000_000, lt))
            self.assertTrue(sp._mixture_crosses(0.999999998, 999_999_999, 1_000_000_000, 0.01))
            self.assertTrue(sp._mixture_crosses(0.99999999, 1_000_000_000, 1_000_000_000, lt))
            self.assertFalse(sp._mixture_crosses(1.0 - 2.0 ** -53, 1_000_000_000, 1_000_000_000, lt))
            self.assertTrue(sp._mixture_crosses(5e-324, 1, 1_000_000_000, lt))
        self.assertLessEqual(lentz_calls, 4)

    def test_ordered_lcb_locates_first_non_crossing_point_on_non_monotone_streams(self) -> None:
        def exact_max_cap(pf: Fraction, seq: tuple[int, ...]) -> Fraction:
            cap = best = Fraction(1)
            hits = 0
            for idx, x in enumerate(seq):
                mean = Fraction(hits, idx) if idx else Fraction(1, 2)
                var = mean * (1 - mean) if idx >= 2 else Fraction(1, 4)
                diff = mean - pf
                if diff > 0:
                    bet = min(diff / (var + diff * diff), Fraction(1, 2) / pf)
                    cap *= 1 + bet * (x - pf)
                    if cap > best:
                        best = cap
                hits += x
            return best

        for seq, alpha, non_cross in (
            ((0, 1) * 40 + (1,) * 26, 0.05, Fraction(79, 160)),
            ((0, 1, 0, 1, 1, 1), 0.8335, Fraction(49, 100)),
        ):
            with self.subTest(length=len(seq), alpha=alpha):
                thresh = Fraction(1) / Fraction(alpha)
                self.assertLess(exact_max_cap(non_cross, seq), thresh)
                bound = sp.anytime_bernoulli_lcb(sum(seq), len(seq), alpha=alpha, outcomes=seq)
                self.assertGreater(bound, 0.0)
                self.assertLess(bound, float(non_cross))
                for step in range(1, 41):
                    probe = Fraction(bound) * Fraction(step, 40)
                    self.assertGreaterEqual(exact_max_cap(probe, seq), thresh)

        # Empirical-mean boundary at 0.5 must not stall inversion prematurely.
        boundary_seq = (0, 1, 0) + (1,) * 11
        boundary_lcb = sp.anytime_bernoulli_lcb(12, 14, alpha=0.05, outcomes=boundary_seq)
        self.assertGreater(boundary_lcb, 0.52)
        self.assertAlmostEqual(boundary_lcb, 0.5203374871535569, delta=1e-12)
        thresh_05 = Fraction(1) / Fraction(0.05)
        for step in range(1, 61):
            self.assertGreaterEqual(exact_max_cap(Fraction(boundary_lcb) * Fraction(step, 60), boundary_seq), thresh_05)

    def test_monotonicity_in_k_n_and_alpha(self) -> None:
        by_k = [sp.anytime_bernoulli_lcb(k, 1000, alpha=0.05) for k in (10, 100, 500, 900, 999, 1000)]
        self.assertEqual(by_k, sorted(by_k))
        self.assertEqual(len(set(by_k)), len(by_k))

        by_n = [sp.anytime_bernoulli_lcb(500, n, alpha=0.05) for n in (500, 600, 1000, 5000, 100_000)]
        self.assertEqual(by_n, sorted(by_n, reverse=True))
        self.assertEqual(len(set(by_n)), len(by_n))

        alphas = (5e-324, 1e-100, 1e-12, 1e-4, 0.01, 0.05, 0.5, 0.99)
        by_a = [sp.anytime_bernoulli_lcb(500_000, 1_000_000, alpha=a) for a in alphas]
        self.assertEqual(by_a, sorted(by_a))
        self.assertEqual(len(set(by_a)), len(by_a))

    def test_ordered_outcomes_not_clipped_at_final_rate(self) -> None:
        early = sp.anytime_bernoulli_lcb(20, 40, alpha=0.05, outcomes=(1,) * 20 + (0,) * 20)
        late = sp.anytime_bernoulli_lcb(20, 40, alpha=0.05, outcomes=(0,) * 20 + (1,) * 20)
        self.assertGreater(early, 0.5)
        self.assertGreater(early, late)

    def test_free_threaded_concurrent_lcb_and_jhm3_determinism(self) -> None:
        limits = _valid_limits()
        metrics = _valid_metrics()
        expected_lcb = sp.anytime_bernoulli_lcb(500_000, 1_000_000, alpha=0.05)
        expected_jhm3 = sp.evaluate_jhm3_with_lcb(metrics, limits)

        def worker(idx: int):
            if idx % 2 == 0:
                return sp.anytime_bernoulli_lcb(500_000, 1_000_000, alpha=0.05)
            return sp.evaluate_jhm3_with_lcb(metrics, limits)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(32)))
        for idx, value in enumerate(results):
            self.assertEqual(value, expected_lcb if idx % 2 == 0 else expected_jhm3)


class SplitPlaneBoundsHardeningTests(unittest.TestCase):
    def test_anytime_bernoulli_lcb_rejects_malformed_counts_alpha_and_outcomes(self) -> None:
        bad_counts = (
            (True, 1), (1, True), (False, 1), (1.0, 1), (1, 1.0), ("1", 1), (None, 1),
            (-1, 1), (2, 1), (1, sp.MAX_CANARY_COUNT + 1),
        )
        for detected, injected in bad_counts:
            with self.subTest(detected=detected, injected=injected):
                with self.assertRaises(ValueError):
                    sp.anytime_bernoulli_lcb(detected, injected)

        bad_alphas = (
            True, False, None, "0.05", 0, 1, 0.0, 1.0, -0.05, 1.05,
            float("nan"), float("inf"), float("-inf"), Decimal("0.05"),
        )
        for alpha in bad_alphas:
            with self.subTest(alpha=alpha):
                with self.assertRaises(ValueError):
                    sp.anytime_bernoulli_lcb(1, 2, alpha=alpha)

        class BadLen:
            def __len__(self):
                raise TypeError("bad length")

            def __iter__(self):
                return iter((1, 1))

        bad_outcomes = (
            (True, 1), (False, 1), (1.0, 1), (0.0, 1), ("1", 1), (None, 1), (2, 0), (-1, 1),
            "11", b"\x01\x01", bytearray(b"\x01\x01"), {1: "a", 0: "b"}, {0, 1}, 123, BadLen(),
        )
        for outcomes in bad_outcomes:
            with self.subTest(outcomes=outcomes):
                with self.assertRaises(ValueError):
                    sp.anytime_bernoulli_lcb(2, 2, outcomes=outcomes)

    def test_evaluate_jhm3_rejects_invalid_thresholds_without_crashing(self) -> None:
        good = _valid_metrics()
        limits = _valid_limits()
        bad_configs = [
            None,
            "not-thresholds",
            sp.Jhm3Thresholds(False, True, False, True),
            sp.Jhm3Thresholds(-5.0, 0.5, -1.0, -3600.0),
        ]
        for field in ("s_min", "r_max", "aor_min"):
            for val in (None, True, False, "0.5", -0.01, 1.01, 10 ** 400, float("nan"), float("inf"), float("-inf")):
                bad_configs.append(replace(limits, **{field: val}))
        for val in (None, True, False, "3600", 0, 0.0, -1.0, float("nan"), float("inf"), float("-inf")):
            bad_configs.append(replace(limits, survival_horizon_s=val))
        for val in (None, True, False, "0.05", 0, 1, 0.0, 1.0, -0.05, 1.5, float("nan"), float("inf"), float("-inf")):
            bad_configs.append(replace(limits, alpha_aor=val))

        for config in bad_configs:
            with self.subTest(config=config):
                res, lcb = sp.evaluate_jhm3_with_lcb(good, config)
                self.assertEqual(res, sp.Jhm3Result(False, False, False, False, (sp.E_JHM3_UNCONFIGURED,)))
                self.assertIsNone(lcb)

    def test_evaluate_jhm3_fails_closed_on_oversized_or_malformed_canaries(self) -> None:
        limits = _valid_limits()
        good = _valid_metrics()

        oversized = replace(good, reviewed=50_000_000, injected=1_500_000, detected=1_450_000)
        res, lcb = sp.evaluate_jhm3_with_lcb(oversized, limits)
        self.assertEqual((res.f1, res.f2, res.f3, res.passed), (True, False, True, False))
        self.assertEqual(res.reasons, ("F2",))
        self.assertIsNone(lcb)

        # Sentinel-count (MAX_CANARY_OUTCOMES + 1) oversized/infinite iterators and sized sequences fail closed.
        sentinel = sp.MAX_CANARY_OUTCOMES + 1
        reads = [0]

        def counted_infinite():
            while True:
                reads[0] += 1
                yield 1

        for bad_stream in (
            itertools.repeat(1),
            (1 for _ in range(sentinel + 1)),
            (1,) * sentinel,
            counted_infinite(),
        ):
            with self.assertRaises(ValueError):
                sp.anytime_bernoulli_lcb(sentinel, sentinel, outcomes=bad_stream)
        with self.assertRaises(ValueError):
            sp.anytime_bernoulli_lcb(
                sp.MAX_CANARY_OUTCOMES, sp.MAX_CANARY_OUTCOMES, outcomes=(1 for _ in range(sentinel))
            )

        reads[0] = 0
        for bad_stream in (itertools.repeat(1), (1 for _ in range(sentinel + 1)), (1,) * sentinel, counted_infinite()):
            sentinel_metrics = replace(
                good, reviewed=sentinel * 25, injected=sentinel, detected=sentinel, canary_outcomes=bad_stream
            )
            res, lcb = sp.evaluate_jhm3_with_lcb(sentinel_metrics, limits)
            self.assertEqual((res.f1, res.f2, res.f3, res.passed), (True, False, True, False))
            self.assertEqual(res.reasons, ("F2",))
            self.assertIsNone(lcb)
        self.assertEqual(reads[0], 0)

        def infinite_ones():
            while True:
                yield 1

        def broken_stream():
            yield 1
            raise RuntimeError("bad stream")

        for bad_outcomes in ((1, 0), (True,) * 30, (1.0,) * 30, "1" * 30, b"\x01" * 30, 123, infinite_ones(), broken_stream()):
            with self.subTest(bad_outcomes=type(bad_outcomes).__name__):
                res, lcb = sp.evaluate_jhm3_with_lcb(replace(good, canary_outcomes=bad_outcomes), limits)
                self.assertEqual((res.f1, res.f2, res.f3, res.passed), (True, False, True, False))
                self.assertEqual(res.reasons, ("F2",))
                self.assertIsNone(lcb)

    def test_evaluate_jhm3_handles_malformed_metrics_and_huge_counts(self) -> None:
        limits = _valid_limits()
        good = _valid_metrics()

        for bad_metrics in (None, "not-metrics"):
            res, lcb = sp.evaluate_jhm3_with_lcb(bad_metrics, limits)
            self.assertFalse(res.passed)
            self.assertIsNone(lcb)

        class LyingSeq(Sequence):
            def __len__(self) -> int:
                return 1

            def __getitem__(self, idx: int) -> float:
                return 0.0

        for bad_rates in (None, 123, "0", b"0", {0.0: 0.0}, range(10 ** 5000), LyingSeq()):
            for active in (None, 50):
                with self.subTest(bad_rates=type(bad_rates).__name__, active=active):
                    res, lcb = sp.evaluate_jhm3_with_lcb(
                        replace(good, agent_escalations_per_hr=bad_rates, agents_active=active), limits
                    )
                    self.assertEqual((res.f1, res.f2, res.f3, res.passed), (True, True, False, False))
                    self.assertEqual(res.reasons, ("F3",))
                    self.assertIsNotNone(lcb)

        # Exact rational F1 boundaries refuse float rounding/underflow bypasses while keeping decimal pins.
        strict = sp.Jhm3Thresholds(1.0, 0.0, 0.0, 1.0)
        base_f1 = sp.Jhm3Metrics(1, 1, 1, 0, 1000, 30, 30, 0.0, (0.0,))
        self.assertFalse(sp.evaluate_jhm3(replace(base_f1, merged_changes=2 ** 54, surviving_changes=2 ** 54 - 1), strict).f1)
        self.assertFalse(sp.evaluate_jhm3(replace(base_f1, changed_lines=10 ** 5000, rework_lines=1), strict).f1)
        self.assertTrue(sp.evaluate_jhm3(replace(good, changed_lines=1000, rework_lines=150), replace(limits, r_max=0.15)).f1)
        self.assertFalse(sp.evaluate_jhm3(replace(good, changed_lines=1000, rework_lines=151), replace(limits, r_max=0.15)).f1)

        huge_rework = sp.evaluate_jhm3(replace(good, rework_lines=10 ** 400), limits)
        self.assertFalse(huge_rework.f1)
        huge_injected = sp.evaluate_jhm3(replace(good, injected=10 ** 400), limits)
        self.assertIn(sp.E_JHM3_CANARY_RATE, huge_injected.reasons)
        self.assertFalse(huge_injected.f2)
        self.assertFalse(sp.evaluate_jhm3(replace(good, operator_alarms_per_hr=10 ** 400), limits).f3)
        self.assertFalse(sp.evaluate_jhm3(replace(good, agent_escalations_per_hr=(10 ** 400,), agents_active=1), limits).f3)
        self.assertTrue(sp.evaluate_jhm3(replace(good, agent_escalations_per_hr=(0.0,), agents_active=10 ** 400), limits).f3)
        self.assertFalse(sp.evaluate_jhm3(replace(good, agent_escalations_per_hr=(1e-300,), agents_active=10 ** 400), limits).f3)


if __name__ == "__main__":
    unittest.main()
