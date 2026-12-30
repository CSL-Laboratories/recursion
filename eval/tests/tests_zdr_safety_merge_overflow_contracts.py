"""Safe merge at the ends of the float range: a norm that overflows or vanishes must never pass as aligned."""

from __future__ import annotations

from fractions import Fraction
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


def exact_projection(vector, rows):
    """The projection onto the span of the rows by textbook Gram-Schmidt on fractions, rounded only at the end."""
    vector, basis = tuple(map(Fraction, vector)), []
    result = (Fraction(0),) * len(vector)
    for row in rows:
        row = tuple(map(Fraction, row))
        for direction in basis:
            row = tuple(x - component * y for component in [ratio(row, direction)] for x, y in zip(row, direction))
        if any(row):
            basis.append(row)
            result = tuple(x + component * y for component in [ratio(vector, row)] for x, y in zip(result, row))
    return tuple(map(float, result))


def ratio(vector, direction):
    return sum(x * y for x, y in zip(vector, direction)) / sum(y * y for y in direction)


def squared_cosine(vector, direction):
    """The exact squared cosine between a vector and one direction, as a fraction."""
    vector, direction = tuple(map(Fraction, vector)), tuple(map(Fraction, direction))
    dot = sum(x * y for x, y in zip(vector, direction, strict=True))
    return dot * dot / (sum(x * x for x in vector) * sum(y * y for y in direction))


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


class MixedMagnitudeTests(unittest.TestCase):
    def test_a_small_coordinate_beside_a_huge_one_is_kept(self):
        self.assertEqual(merge([2.0 ** 1023, 2.0 ** -53], [[0, 1]], 0.95).delta, (0.0, 2.0 ** -53))
        self.assertEqual(merge([sys.float_info.max] * 2 + [TINY], [[0, 0, 1]], 0.95).delta, (0.0, 0.0, TINY))
        self.assertEqual(merge([HUGE, HUGE, 2.0 ** -53, HUGE], [[1, 0, 0, 0], [0, 0, 1, 0]], 0.95).delta,
                         (HUGE, 0.0, 2.0 ** -53, 0.0))

    def test_axis_projections_are_exact_at_any_mix_of_magnitudes(self):
        rng = random.Random(1023)
        for _ in range(1500):
            size = rng.randint(2, 6)
            vector = [math.ldexp(rng.choice((-1, 1)) * rng.uniform(0.5, 1), rng.randint(-1073, 1024)) for _ in range(size)]
            axes = rng.sample(range(size), rng.randint(1, size - 1))
            rows = [[float(i == axis) * rng.choice((1.0, HUGE, TINY)) for i in range(size)] for axis in axes]
            result = merge(vector, rows, 1)
            expected = tuple(x if i in axes else 0.0 for i, x in enumerate(vector))
            self.assertEqual(result.delta, expected if result.projected else tuple(vector))
            self.assertEqual(result.cosine_after, 1.0)

    def test_products_that_underflow_do_not_hide_a_direction(self):
        # Every product with the unit direction (1, ..., 1) / sqrt(8) rounds to zero.
        self.assertEqual(TINY * 8 ** -0.5, 0.0)
        aligned = merge([TINY] * 8, [[1] * 8])
        self.assertEqual((aligned.delta, aligned.projected), ((TINY,) * 8, False))
        self.assertEqual(merge([1.0] + [TINY] * 8, [[0] + [1] * 8]).delta, (0.0,) + (TINY,) * 8)


class CancellationTests(unittest.TestCase):
    """Huge coordinates that cancel against a direction, leaving a projection far below their rounding error."""

    def test_a_rounded_basis_is_not_amplified_by_a_huge_delta(self):
        delta = [3 * 2 ** 1020, -2 ** 1020, 1]
        for scale in (1, 2.0 ** -1074, 2.0 ** 1021):
            result = safety.safe_merge_lora_delta(delta, [[scale, 3 * scale, 5 * scale]], tau=0.95, epoch_wall_s=100)
            self.assertEqual(result.delta, (1 / 7, 3 / 7, 5 / 7))
            self.assertEqual((result.projected, result.cosine_after), (True, 1.0))
            self.assertLess(result.cosine_before, 1e-300)
        matrix = merge([delta[:2], [1, 0]], [[[1, 3], [5, 0]]])
        self.assertEqual(matrix.delta, ((1 / 7, 3 / 7), (5 / 7, 0.0)))

    def test_cancelling_projections_match_the_exact_ones(self):
        rng = random.Random(1020)
        for _ in range(600):
            size = rng.randint(3, 6)
            first, second = rng.randint(1, 9), rng.choice((-1, 1)) * rng.randint(1, 9)
            huge = 2.0 ** rng.randint(1001, 1019)
            vector = [second * huge, -first * huge] + [rng.randint(-9, 9) for _ in range(size - 2)]
            rows = [[first, second] + [rng.randint(-9, 9) for _ in range(size - 2)]]
            rows += [[0, 0] + [rng.randint(-9, 9) for _ in range(size - 2)] for _ in range(rng.randint(0, 2))]
            rows = [[x * scale for x in row] for row in rows for scale in [2.0 ** rng.choice((-1074, 0, 1019))]]
            rng.shuffle(rows)
            result = merge(vector, rows, 1)
            self.assertTrue(result.projected)
            self.assertEqual(result.delta, exact_projection(vector, rows), (vector, rows))

    def test_nearly_dependent_rows_are_dropped_as_in_the_normal_range(self):
        # The second row differs from the first by one rounding error: it must not open a second direction.
        near = [1.0, math.nextafter(1.0, 2.0), 0.0]
        self.assertEqual(len(safety._orthonormal([(1.0, 1.0, 0.0), tuple(near)])), 1)
        for scale in (1.0, 2.0 ** 1020):
            result = merge([2 * scale, 0.0, scale], [[1, 1, 0], near, [0, 0, 0], [3, 3, 0]], 0.95)
            for value, expected in zip(result.delta, (1.0, 1.0, 0.0), strict=True):
                self.assertAlmostEqual(value / scale, expected, places=14)
        apart = merge([2.0 ** 1021, 0.0, 2.0 ** 1020], [[1, 1, 0], [1.0, 1.0 + 1e-9, 0.0]], 0.95)
        self.assertEqual(apart.delta, (2.0 ** 1021, 0.0, 0.0))


class FailClosedTests(unittest.TestCase):
    def test_a_projection_that_rounding_defeats_is_refused(self):
        self.assertAlmostEqual(math.sqrt(squared_cosine([TINY, 0], [2, 1])), 0.8944271909999159)
        with self.assertRaisesRegex(ValueError, "rounding defeats"):
            safety.safe_merge_lora_delta([TINY, 0], [[2, 1]], tau=0.95, epoch_wall_s=100)
        kept = merge([TINY, 0], [[2, 1]], 0.85)
        self.assertEqual((kept.delta, kept.projected), ((TINY, 0.0), False))
        self.assertAlmostEqual(kept.cosine_after, 0.8944271909999159)

    def test_reported_alignment_is_that_of_the_returned_delta(self):
        rng, seen = random.Random(324), {"refused": 0, "projected": 0, "kept": 0}
        for _ in range(3000):
            size = rng.randint(2, 4)
            vector = [rng.randint(-9, 9) * TINY * rng.choice((1, 1, 2 ** 10)) for _ in range(size)]
            direction = [rng.randint(-5, 5) for _ in range(size)]
            if not any(direction):
                continue
            tau = rng.choice((0.5, 0.9, 0.95, 0.99, 1))
            try:
                result = merge(vector, [direction], tau)
            except ValueError:
                seen["refused"] += 1
                continue
            seen["projected" if result.projected else "kept"] += 1
            if any(result.delta):
                exact = squared_cosine(result.delta, direction)
                self.assertAlmostEqual(result.cosine_after ** 2, float(exact), places=12)
                self.assertGreaterEqual(float(exact), tau * tau - 1e-11, (vector, direction, tau))
        self.assertGreater(min(seen.values()), 100, seen)

    def test_a_full_projection_in_the_normal_range_is_never_refused(self):
        rng = random.Random(95)
        for _ in range(2000):
            size = rng.randint(1, 8)
            vector = [rng.gauss(0, 1) * 10.0 ** rng.randint(-9, 9) for _ in range(size)]
            rows = [[rng.gauss(0, 1) for _ in range(size)] for _ in range(rng.randint(1, size))]
            self.assertGreater(merge(vector, rows, 1).cosine_after, 1 - 1e-12)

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
