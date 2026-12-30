"""Safe merge at the ends of the float range: a norm that overflows or vanishes must never pass as aligned."""

from __future__ import annotations

import math
import random
import sys
import unittest

from eval.flywheel import zdr_safety_merge as safety

HUGE = 1.3e308
TINY = 5e-324
AXES = [[1, 0, 0], [0, 1, 0]]  # the span of the first two axes: (1, 1, 1) has cosine sqrt(2/3) to it
COSINE = math.sqrt(2 / 3)


def merge(delta, basis=AXES, tau=0.9):
    return safety.safe_merge_lora_delta(delta, basis, tau=tau, epoch_wall_s=1e9)


def reference_merge(vector, rows, tau):
    """The merge as it was before rescaling. Correct wherever no norm leaves the normal float range."""
    dot = safety._dot
    basis = []
    for row in rows:
        scale = math.hypot(*row)
        if not scale:
            continue
        unit = tuple(x / scale for x in row)
        for _ in range(2):
            for direction in basis:
                component = dot(unit, direction)
                unit = tuple(x - component * y for x, y in zip(unit, direction))
        length = math.hypot(*unit)
        if length > 1e-12:
            basis.append(tuple(x / length for x in unit))

    def project(values):
        coefficients = tuple(dot(values, direction) for direction in basis)
        return tuple(dot(column, coefficients) for column in zip(*basis, strict=True))

    def alignment(values, projection):
        length = math.hypot(*values)
        return min(1.0, math.hypot(*projection) / length) if length else 1.0

    projection = project(vector)
    before = alignment(vector, projection)
    projected = before < tau
    merged = projection if projected else vector
    return merged, before, alignment(merged, project(merged)) if projected else before, projected


class OverflowTests(unittest.TestCase):
    def test_huge_delta_projects_like_a_unit_delta(self):
        unit, huge = merge([1.0] * 3), merge([HUGE] * 3)
        self.assertEqual(math.hypot(HUGE, HUGE), math.inf)  # the norm this contract is about
        for result, peak in ((unit, 1.0), (huge, HUGE)):
            self.assertTrue(result.projected)
            self.assertAlmostEqual(result.cosine_before, COSINE, places=15)
            self.assertEqual(result.cosine_after, 1.0)
            self.assertEqual(result.delta, (peak, peak, 0.0))
        self.assertAlmostEqual(unit.cosine_before, huge.cosine_before, places=15)

    def test_orthogonal_huge_delta_is_removed(self):
        result = merge([0.0, 0.0, HUGE], tau=0.1)
        self.assertEqual((result.delta, result.cosine_before, result.projected), ((0.0, 0.0, 0.0), 0.0, True))

    def test_aligned_huge_delta_is_returned_unchanged(self):
        for delta in ([HUGE, -HUGE, 0.0], [sys.float_info.max] * 2 + [0.0]):
            result = merge(delta)
            self.assertFalse(result.projected)
            self.assertEqual(result.delta, tuple(delta))
            self.assertAlmostEqual(result.cosine_before, 1.0)

    def test_every_power_of_two_scale_gives_the_same_verdict(self):
        expected = merge([1.0, 1.0, 1.0])
        for exponent in range(-1074, 1024):
            scale = math.ldexp(1.0, exponent)
            result = merge([scale] * 3)
            self.assertEqual((result.cosine_before, result.cosine_after, result.projected),
                             (expected.cosine_before, expected.cosine_after, True), exponent)
            self.assertEqual(result.delta, (scale, scale, 0.0), exponent)

    def test_subnormal_delta_is_not_rounded_into_alignment(self):
        result = merge([TINY] * 3)
        self.assertAlmostEqual(result.cosine_before, COSINE, places=15)
        self.assertEqual((result.projected, result.delta), (True, (TINY, TINY, 0.0)))

    def test_huge_matrix_keeps_its_shape(self):
        result = merge([[HUGE, HUGE], [HUGE, HUGE]], [[[1, 0], [0, 0]], [[0, 1], [0, 0]]])
        self.assertTrue(result.projected)
        self.assertEqual(result.delta, ((HUGE, HUGE), (0.0, 0.0)))

    def test_huge_and_tiny_safety_directions_are_not_dropped(self):
        for scale in (HUGE, 1.0, TINY):
            with self.subTest(scale=scale):
                result = merge([1.0, 2.0, 6.0], [[scale] * 3])
                self.assertTrue(result.projected)
                for value in result.delta:
                    self.assertAlmostEqual(value, 3.0)
        # Beside a normal direction, losing the huge one would shrink the subspace without any error.
        both = merge([1.0, 1.0, 1.0], [[1.0, 0.0, 0.0], [0.0, HUGE, HUGE]])
        self.assertFalse(both.projected)
        self.assertAlmostEqual(both.cosine_before, 1.0)

    def test_merged_adapters_with_an_overflowing_norm_are_not_zeroed(self):
        value = 1e308
        self.assertEqual(math.hypot(value, value, value, value), math.inf)
        try:
            merged = safety.core_space_svd_merge([[value] * 4])
        except ArithmeticError:
            return  # a coefficient past the largest float is refused, never returned as a zero delta
        self.assertEqual(merged, (value,) * 4)


class FailClosedTests(unittest.TestCase):
    def test_projection_past_the_largest_float_is_refused(self):
        # The projection onto (3, 1) of a delta at the float maximum has a coordinate 1.2 times larger.
        delta = [sys.float_info.max] * 2
        self.assertAlmostEqual(merge([1.0, 1.0], [[3, 1]], tau=1).delta[0], 1.2)
        with self.assertRaises(ValueError):
            merge(delta, [[3, 1]], tau=1)

    def test_non_finite_coordinates_are_refused(self):
        for bad in (math.inf, -math.inf, math.nan):
            with self.assertRaises(ValueError):
                merge([1.0, bad, 1.0])
            with self.assertRaises(ValueError):
                merge([1.0, 1.0, 1.0], [[bad, 0.0, 0.0]])

    def test_a_non_finite_alignment_never_reads_as_aligned(self):
        self.assertEqual(min(1.0, math.nan), 1.0)  # why the ratio is checked before it is clamped
        for vector, projection in (((HUGE, HUGE), (HUGE, HUGE)), ((math.nan,), (1.0,)), ((1.0,), (math.nan,)),
                                   ((1.0, 1.0), (HUGE, HUGE))):
            with self.assertRaises(ValueError):
                safety._alignment(vector, projection)


class PreservedBehaviorTests(unittest.TestCase):
    def test_zero_vectors(self):
        result = merge([0.0, -0.0, 0])
        self.assertEqual((result.cosine_before, result.cosine_after, result.projected), (1.0, 1.0, False))
        self.assertEqual([math.copysign(1, x) for x in result.delta], [1, -1, 1])
        for basis in ([], [[0, 0, 0]]):
            with self.assertRaisesRegex(ValueError, "empty safety subspace"):
                merge([1, 1, 1], basis)
        self.assertEqual(merge([3, 4, 0], [[0, 0, 0], [2, 0, 0]]).delta, (3.0, 0.0, 0.0))

    def test_rescale_is_exact(self):
        self.assertEqual(safety._rescale((0.0, 0.0)), ((0.0, 0.0), 1.0))
        rng = random.Random(431)
        for peak in (sys.float_info.max, sys.float_info.min, TINY, HUGE, 1.0, 0.1, 3.0):
            vector = (peak, -peak, peak * rng.random())
            unit, scale = safety._rescale(vector)
            self.assertTrue(1.0 <= max(map(abs, unit)) < 2.0)
            self.assertEqual(math.frexp(scale)[0], 0.5)
            self.assertEqual(tuple(x * scale for x in unit), vector)

    def test_normal_range_is_bit_identical_to_the_unscaled_merge(self):
        rng = random.Random(238)
        verdicts = {True: 0, False: 0}
        for _ in range(4000):
            size = rng.randint(1, 8)
            delta_scale, basis_scale = 10.0 ** rng.randint(-60, 60), 10.0 ** rng.randint(-60, 60)
            vector = tuple(rng.gauss(0, 1) * delta_scale for _ in range(size))
            rows = [tuple(rng.gauss(0, 1) * basis_scale for _ in range(size)) for _ in range(rng.randint(1, size))]
            tau = rng.random()
            result = merge(vector, rows, tau)
            self.assertEqual((result.delta, result.cosine_before, result.cosine_after, result.projected),
                             reference_merge(vector, rows, tau))
            verdicts[result.projected] += 1
        self.assertGreater(min(verdicts.values()), 500)


if __name__ == "__main__":
    unittest.main()
