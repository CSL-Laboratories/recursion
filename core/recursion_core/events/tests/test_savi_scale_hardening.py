"""Scale invariance of paired evidence and finite large-prior limits."""

import math
from pathlib import Path
import sys
import unittest
from unittest import mock

with mock.patch.object(sys, "path", [str(Path(__file__).resolve().parents[4]), *sys.path]):
    from eval.scorecard import sequential_savi as savi


SCALES = (1e-250, 1e-200, 1e-100, 1.0, 1e100, 1e200, 1e250)


class PairedScaleTests(unittest.TestCase):
    def test_one_decrease_is_scale_invariant(self):
        unit = savi.safe_t_test([1.0] * 6, [1.0] * 5 + [0.0])
        for k in SCALES:
            with self.subTest(k=k):
                result = savi.safe_t_test([k] * 6, [k] * 5 + [0.0])
                self.assertAlmostEqual(result.t, -1.0, delta=1e-12)
                self.assertEqual(result.verdict, "NO_DECISION")
                self.assertEqual(result.hl_rel, 0.0)
                for field in ("t", "e_two_sided", "e_minus", "e_plus", "hl_rel"):
                    self.assertEqual(getattr(result, field), getattr(unit, field), field)
                self.assertAlmostEqual(result.dbar / k, -1 / 6, delta=1e-15)
                self.assertAlmostEqual(result.s / k, 1 / math.sqrt(6), delta=1e-15)

    def test_promotion_survives_one_decrease_at_any_scale(self):
        def evaluate(k):
            unchanged = savi.PromotionPair("approved", k, k, 0, 0)
            decrease = savi.PromotionPair("approved", k, 0.0, 0, 0)
            return savi.evaluate_promotion_gates(
                [savi.VerifierRecord("approved", 0.05)], [unchanged] * 999 + [decrease],
                p_base=0.0, margin_safety=0.05, ledger_sigstore_verdict="VERIFIED",
            )

        expected = evaluate(1.0)
        self.assertTrue(expected.passed)
        self.assertTrue(expected.p1.passed)
        self.assertTrue(expected.p2.passed)
        for k in (1e-200, 1e200):
            with self.subTest(k=k):
                self.assertEqual(evaluate(k), expected)

    def test_zero_and_nonzero_constant_shifts(self):
        for k in SCALES:
            with self.subTest(k=k):
                base = [k] * 6
                unchanged = savi.safe_t_test(base, base)
                self.assertEqual((unchanged.dbar, unchanged.s, unchanged.t), (0.0, 0.0, 0.0))
                self.assertEqual(unchanged.verdict, "NO_DECISION")
                self.assertEqual(unchanged.e_minus, unchanged.e_plus)
                up = savi.safe_t_test(base, [2 * k] * 6)
                down = savi.safe_t_test(base, [0.0] * 6)
                self.assertEqual((up.dbar, up.s, up.t), (k, 0.0, math.inf))
                self.assertEqual((down.dbar, down.s, down.t), (-k, 0.0, -math.inf))
                self.assertEqual((up.e_minus, up.e_plus), (down.e_plus, down.e_minus))
                self.assertEqual((up.verdict, down.verdict), ("IMPROVEMENT", "REGRESSION"))


class LargePriorTests(unittest.TestCase):
    def assertRelative(self, actual, expected):
        self.assertTrue(math.isclose(actual, expected, rel_tol=1e-12), (actual, expected))

    def test_zero_statistic_when_n_times_g_overflows(self):
        e = savi.safe_t_two_sided_closed(0.0, 2, 1e308)
        self.assertRelative(e, 7.071067811865476e-155)
        self.assertEqual(savi.safe_t_one_sided_pair(0.0, 2, 1e308), (e, e))
        self.assertRelative(savi.safe_t_two_sided_quadrature(0.0, 2, 1e308), e)

    def test_nonzero_statistic_with_overflowing_scale_or_prior_product(self):
        # In both cases t^2 / ((n - 1) * (1 + n*g)) is negligible.
        for n, g in ((3, 4e307), (2, 1e308)):
            with self.subTest(n=n, g=g):
                t = 2.0
                root = math.sqrt(n) * math.sqrt(g)
                expected = (1 + t * t / (n - 1)) ** (n / 2) / root
                self.assertRelative(savi._t_scale(t, n, g), t / (math.sqrt(n - 1) * root))
                self.assertRelative(savi.safe_t_two_sided_closed(t, n, g), expected)
                minus, plus = savi.safe_t_one_sided_pair(t, n, g)
                self.assertTrue(0.0 < minus < plus < math.inf)
                self.assertRelative((minus + plus) / 2, expected)
                self.assertEqual(savi.safe_t_one_sided_pair(-t, n, g), (plus, minus))

    def test_large_sample_preserves_small_log_gain(self):
        n = 1_000_000
        expected = math.exp(n / 2 * math.log1p(1 / (n - 1))) / (math.sqrt(n) * 1e154)
        self.assertRelative(savi.safe_t_two_sided_closed(1.0, n, 1e308), expected)

    def test_infinite_statistic_with_overflowing_prior_product(self):
        root = math.sqrt(2) * 1e154
        self.assertRelative(savi.safe_t_two_sided_closed(math.inf, 2, 1e308), root)
        minus, plus = savi.safe_t_one_sided_pair(math.inf, 2, 1e308)
        self.assertRelative(plus, 2 * root)
        self.assertRelative(minus, 0.5 / root)

    def test_quadrature_with_overflowing_prior_product(self):
        root = math.sqrt(2) * 1e154
        for t, expected in ((math.inf, root), (2.0, 5 / root), (0.0, 1 / root)):
            with self.subTest(t=t):
                q = savi.safe_t_two_sided_quadrature(t, 2, 1e308)
                self.assertTrue(math.isfinite(q))
                self.assertRelative(q, expected)

    def test_nan_is_invalid_evidence(self):
        with self.assertRaises(savi.SaviError) as caught:
            savi._exp(float("nan"))
        self.assertEqual(caught.exception.code, savi.E_SAVI_INVALID_INPUT)


if __name__ == "__main__":
    unittest.main()
