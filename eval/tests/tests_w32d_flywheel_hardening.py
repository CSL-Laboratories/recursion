"""Numerical stability, strict typing and quarantine cancellation contracts for W3.2d flywheel."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import math
import sys
import threading
import unittest
from unittest.mock import Mock, patch

from eval.flywheel import stage_controller as stage
from eval.flywheel import verifier_quarantine as quarantine
from eval.flywheel import zdr_safety_merge as safety


class _EvilEq:
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False


class _EvilStr(str):
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False


class _EvilInt(int):
    pass


class ZdrSafetyMergeHardeningTests(unittest.TestCase):
    def test_untruncated_core_space_merge_preserves_small_residual_mean(self):
        result = safety.core_space_svd_merge([[1e14, 1.0], [-1e14, 1.0]])
        self.assertEqual(result, (0.0, 1.0))
        full_rank = safety.core_space_svd_merge([[1e14, 1.0], [-1e14, 1.0]], rank=2)
        self.assertEqual(full_rank, (0.0, 1.0))
        extreme = safety.core_space_svd_merge([[1e308, 1e-20], [-1e308, 1e-20]])
        self.assertEqual(extreme[0], 0.0)
        self.assertAlmostEqual(extreme[1], 1e-20, places=30)
        cancelled = safety.core_space_svd_merge([[3e16], [-1e16], [1.0]], [1.0, 3.0, 1.0])
        self.assertEqual(cancelled, (0.2,))
        fmax = sys.float_info.max
        self.assertEqual(safety.core_space_svd_merge([[fmax], [fmax]], [1.0, 11.0]), (fmax,))
        wide_w = safety.core_space_svd_merge([[0.0], [1e308]], [1e308, 1e-20])
        self.assertLessEqual(abs(wide_w[0] - 1e-20), 1e-32)

    def test_safe_merge_large_finite_delta_never_bypasses_projection(self):
        delta = [1e308] * 100
        basis = [[1.0] * 4 + [0.0] * 96]
        out = safety.safe_merge_lora_delta(
            delta,
            basis,
            tau=0.99,
            epoch_wall_s=100.0,
            clock=lambda: 0.0,
        )
        self.assertTrue(out.projected)
        self.assertTrue(math.isfinite(out.cosine_before))
        self.assertAlmostEqual(out.cosine_before, 0.2, places=12)
        self.assertAlmostEqual(out.cosine_after, 1.0, places=12)
        self.assertEqual(out.delta[:4], (1e308,) * 4)
        self.assertEqual(out.delta[4:], (0.0,) * 96)

        mixed = safety.safe_merge_lora_delta(
            [1e308, 1e-20],
            [[0.0, 1.0]],
            tau=0.99,
            epoch_wall_s=100.0,
            clock=lambda: 0.0,
        )
        self.assertTrue(mixed.projected)
        self.assertEqual(mixed.delta, (0.0, 1e-20))
        self.assertAlmostEqual(mixed.cosine_after, 1.0, places=12)

        orth = safety.safe_merge_lora_delta(
            [3e16, -1e16],
            [[1.0, 3.0]],
            tau=0.5,
            epoch_wall_s=100.0,
            clock=lambda: 0.0,
        )
        self.assertTrue(orth.projected)
        self.assertEqual(orth.delta, (0.0, 0.0))
        self.assertEqual(orth.cosine_before, 0.0)
        self.assertEqual(orth.cosine_after, 1.0)

    def test_safe_merge_and_svd_are_scale_invariant_near_float_max(self):
        unit_out = safety.safe_merge_lora_delta(
            [1.0, 1.0],
            [[1.0, 0.0]],
            tau=0.5,
            epoch_wall_s=1.0,
            clock=lambda: 0.0,
        )
        huge_out = safety.safe_merge_lora_delta(
            [1.5e308, 1.5e308],
            [[1.0, 0.0]],
            tau=0.5,
            epoch_wall_s=1.0,
            clock=lambda: 0.0,
        )
        self.assertFalse(huge_out.projected)
        self.assertAlmostEqual(huge_out.cosine_before, unit_out.cosine_before, places=12)
        self.assertAlmostEqual(huge_out.cosine_after, unit_out.cosine_after, places=12)
        self.assertEqual(huge_out.delta, (1.5e308, 1.5e308))
        merged = safety.core_space_svd_merge([[1.5e308, 1.5e308]])
        self.assertEqual(merged, (1.5e308, 1.5e308))
        huge_basis = safety.safe_merge_lora_delta(
            [3.0, 4.0],
            [[1.5e308, 0.0]],
            tau=0.8,
            epoch_wall_s=1.0,
            clock=lambda: 0.0,
        )
        self.assertTrue(huge_basis.projected)
        self.assertEqual(huge_basis.delta, (3.0, 0.0))

    def test_core_space_rank_truncation_is_scale_invariant_across_exponents(self):
        for scale in (1.0, 1e-200, 1e200, 1e307, 1e-307):
            with self.subTest(scale=scale):
                merged = safety.core_space_svd_merge([[scale, 0.0], [0.0, 4.0 * scale]], rank=1)
                self.assertEqual(merged[0], 0.0)
                expected = 2.0 * scale
                self.assertLessEqual(abs(merged[1] - expected), 1e-12 * abs(expected))

        weighted_extreme = safety.core_space_svd_merge([[1.0, 0.0], [0.0, 2.0**540]], [1.0, 5e-324], rank=1)
        self.assertEqual(weighted_extreme[0], 0.0)
        self.assertGreater(weighted_extreme[1], 0.0)

        separated = safety.core_space_svd_merge(
            [[1e200, 0.0, 0.0], [-1e200, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 2.0]],
            rank=2,
        )
        self.assertEqual(separated, (0.0, 0.0, 0.5))

        tie_a = safety.core_space_svd_merge([[1.0, 0.0], [0.0, 6.0]], [36.0, 1.0], rank=1)
        tie_b = safety.core_space_svd_merge([[1.0, 0.0], [0.0, 6.0]], [72.0, 2.0], rank=1)
        self.assertEqual(tie_a, tie_b)
        self.assertEqual(tie_a[1], 0.0)
        self.assertGreater(tie_a[0], 0.9)

        fmax = sys.float_info.max
        self.assertEqual(
            safety.core_space_svd_merge([[fmax, fmax], [fmax, fmax]], [1.0, 11.0], rank=1),
            (fmax, fmax),
        )

    def test_core_space_weight_normalization_handles_huge_and_tiny_weights(self):
        for weights in ([1e308, 1e308], [1e-320, 1e-320], [0.5e308, 1.5e308]):
            with self.subTest(weights=weights):
                merged = safety.core_space_svd_merge([[1.0, 0.0], [0.0, 3.0]], weights)
                if weights[0] == weights[1]:
                    self.assertEqual(merged, (0.5, 1.5))
                else:
                    self.assertAlmostEqual(merged[0], 0.25, places=12)
                    self.assertAlmostEqual(merged[1], 2.25, places=12)

    def test_huge_integers_and_invalid_adapter_items_raise_domain_errors(self):
        with self.assertRaises(safety.ZdrSafetyError) as caught:
            safety.safe_merge_lora_delta([1.0], [[1.0]], tau=0.5, epoch_wall_s=10**400, clock=lambda: 0.0)
        self.assertEqual(caught.exception.code, safety.E_SAFEMERGE_OVERHEAD)

        with self.assertRaises(ValueError):
            safety.safe_merge_lora_delta([10**400], [[1.0]], tau=0.5, epoch_wall_s=1.0, clock=lambda: 0.0)
        with self.assertRaises(ValueError):
            safety.safe_merge_lora_delta([1.0], [[10**400]], tau=0.5, epoch_wall_s=1.0, clock=lambda: 0.0)
        with self.assertRaises(ValueError):
            safety.core_space_svd_merge([[10**400]])
        with self.assertRaises(ValueError):
            safety.core_space_svd_merge([[1.0, 2.0], 3.0])

        with self.assertRaises(safety.ZdrSafetyError) as anchor_err:
            safety.validate_anchor_replay(10**400, ("code", "writing"))
        self.assertEqual(anchor_err.exception.code, safety.E_FLYWHEEL_ANCHOR_FLOOR)

        with self.assertRaises(safety.ZdrSafetyError) as domain_err:
            safety.validate_anchor_replay(0.15, (_EvilStr("code"), _EvilStr("writing")))
        self.assertEqual(domain_err.exception.code, safety.E_FLYWHEEL_ANCHOR_FLOOR)

        with self.assertRaises(ValueError):
            safety.safe_merge_lora_delta([1.0], None, tau=0.5, epoch_wall_s=1.0, clock=lambda: 0.0)
        with self.assertRaises(ValueError):
            safety.safe_merge_lora_delta([1.0], "ab", tau=0.5, epoch_wall_s=1.0, clock=lambda: 0.0)
        with self.assertRaises(ValueError):
            safety.core_space_svd_merge(None)
        with self.assertRaises(ValueError):
            safety.core_space_svd_merge([[1.0]], 5)
        with self.assertRaises(safety.ZdrSafetyError) as none_domains:
            safety.validate_anchor_replay(0.15, None)
        self.assertEqual(none_domains.exception.code, safety.E_FLYWHEEL_ANCHOR_FLOOR)

        for bad_clock in ((0.0, 10**400), (10**400, 10**400), (False, False), (10**16, 10**16 + 1)):
            with self.subTest(bad_clock=bad_clock), self.assertRaises(safety.ZdrSafetyError) as clk_err:
                safety.safe_merge_lora_delta([1.0], [[1.0]], tau=0.5, epoch_wall_s=10.0,
                                             clock=iter(bad_clock).__next__)
            self.assertEqual(clk_err.exception.code, safety.E_SAFEMERGE_OVERHEAD)

        scheduler = safety.ZdrLoraSlotScheduler()
        for bad in ([None], [object()], [123], None, "abc", [safety.LoraAdapter("a", 123, False)],
                    [Mock(spec=safety.LoraAdapter)]):
            with self.subTest(bad=bad), self.assertRaises(safety.ZdrSafetyError) as sched_err:
                scheduler.schedule_batch(bad)
            self.assertEqual(sched_err.exception.code, safety.E_ZDR_LORA_COLOCATION)

    def test_concurrent_numeric_merges_and_projections_under_threads(self):
        barrier = threading.Barrier(8, timeout=30)

        def worker(i):
            barrier.wait()
            scale = 1e200 if i % 2 else 1e-200
            m1 = safety.core_space_svd_merge([[1e14, 1.0], [-1e14, 1.0]])
            m2 = safety.core_space_svd_merge([[scale, 0.0], [0.0, 4.0 * scale]], rank=1)
            m3 = safety.core_space_svd_merge([[1.0, 0.0], [0.0, 3.0]], [1e308, 1e308])
            res = safety.safe_merge_lora_delta([1e308] * 100, [[1.0] * 4 + [0.0] * 96],
                                               tau=0.99, epoch_wall_s=100.0, clock=lambda: 0.0)
            return m1, m2[0], round(m2[1] / scale, 6), m3, res.projected, round(res.cosine_before, 6)

        with ThreadPoolExecutor(8) as pool:
            outputs = list(pool.map(worker, range(16)))
        for row in outputs:
            self.assertEqual(row, ((0.0, 1.0), 0.0, 2.0, (0.5, 1.5), True, 0.2))

    def test_mixed_extreme_matrices_stay_bounded_and_finite(self):
        pool = (5e-324, 2.225e-308, 1e308, 1e150, 1e-150, -1e308, -1e-150, 1.0, -2.5, 0.0, 3.14)
        rows = [[pool[(r * 37 + c * 13) % len(pool)] for c in range(256)] for r in range(8)]
        delta = [pool[(c * 17 + 3) % len(pool)] for c in range(256)]
        merged = safety.safe_merge_lora_delta(delta, rows, tau=0.8, epoch_wall_s=100.0)
        self.assertTrue(all(map(math.isfinite, merged.delta)))
        self.assertLess(merged.elapsed_s, 1.0)
        svd_out = safety.core_space_svd_merge(rows, rank=4)
        self.assertEqual(len(svd_out), 256)
        self.assertTrue(all(map(math.isfinite, svd_out)))


class StageControllerHardeningTests(unittest.TestCase):
    def setUp(self):
        self.spec = stage.HarnessSpec([{"name": "read"}], "t1", "local", "v2", "tok")
        self.locks = {"train_harness": self.spec, "production_harness": self.spec}

    def test_select_stage_rejects_non_bool_selector_flags(self):
        for volume in (0, 50, 100, 1_000, 10_000):
            for bad in ("false", "true", 0, 1, None, []):
                with self.subTest(volume=volume, flag="is_moe_student", bad=bad):
                    with self.assertRaises(TypeError):
                        stage.select_stage(volume, is_moe_student=bad)
                with self.subTest(volume=volume, flag="prefer_cispo", bad=bad):
                    with self.assertRaises(TypeError):
                        stage.select_stage(volume, prefer_cispo=bad)

        controller = stage.StageController()
        trace = {"training_opt_in": True, "zdr_enabled": False}
        with self.assertRaises(TypeError):
            controller.prepare_stage_job([trace], **self.locks, is_moe_student="false")
        with self.assertRaises(TypeError):
            controller.prepare_stage_job([trace], **self.locks, prefer_cispo="false")

    def test_opd_distillation_enforces_exact_builtin_types(self):
        valid = dict(teacher_vocab_digest="v1", student_vocab_digest="v1", token_alignment="1:1", top_k=16)
        stage.validate_opd_distillation(**valid)

        spoofed = (
            dict(teacher_vocab_digest=_EvilStr("v1")),
            dict(student_vocab_digest=_EvilStr("v2")),
            dict(student_vocab_digest=_EvilEq()),
            dict(token_alignment=_EvilStr("1:2")),
            dict(token_alignment=_EvilEq()),
            dict(cross_tokenizer_span_mse=_EvilEq()),
            dict(cross_tokenizer_span_mse=0),
            dict(top_k=_EvilInt(16)),
        )
        for override in spoofed:
            with self.subTest(override=override), self.assertRaises(stage.FlywheelError) as caught:
                stage.validate_opd_distillation(**(valid | override))
            self.assertEqual(caught.exception.code, stage.E_FLYWHEEL_TOKENIZER_MISMATCH)


class VerifierQuarantineHardeningTests(unittest.TestCase):
    def _ready_for_q3(self, verifier_id="v"):
        pipeline = quarantine.VerifierQuarantinePipeline()
        pipeline.q1_weak_tests(verifier_id, lambda _: False, ["bad"])
        pipeline.q2_awe_margin(verifier_id, 0.1)
        return pipeline

    def test_q3_cancellation_releases_in_progress_reservation(self):
        pipeline = self._ready_for_q3("v")

        def cancel_stream():
            yield 1.0
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            pipeline.q3_debias("v", cancel_stream())
        record = pipeline.record("v")
        self.assertTrue(record.quarantined)
        self.assertEqual(record.reason, "invalid_rewards")
        self.assertNotEqual(record.reason, "stage_in_progress")
        self.assertEqual(record.completed, ("Q1", "Q2"))
        with self.assertRaises(quarantine.QuarantineError) as caught:
            pipeline.q3_debias("v", [1.0, 2.0])
        self.assertEqual(caught.exception.detail, "stage_order_violation")

        for scalar in ("123", b"123", bytearray(b"123")):
            p2 = self._ready_for_q3("s")
            with self.subTest(scalar=type(scalar).__name__), self.assertRaises(quarantine.QuarantineError) as err:
                p2.q3_debias("s", scalar)
            self.assertEqual(err.exception.detail, "invalid_rewards")

        p3 = self._ready_for_q3("mid")
        with patch.object(quarantine, "Fraction", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                p3.q3_debias("mid", [1.0, 2.0])
        self.assertEqual(p3.record("mid").reason, "invalid_baseline")
        self.assertNotEqual(p3.record("mid").reason, "stage_in_progress")

        p4 = self._ready_for_q3("adv")
        with patch.object(p4, "_advance", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                p4.q3_debias("adv", [1.0, 2.0])
        self.assertEqual(p4.record("adv").reason, "invalid_advantages")
        self.assertNotEqual(p4.record("adv").reason, "stage_in_progress")

    def test_q3_baseline_is_overflow_safe_and_order_independent(self):
        x = 1e308
        order_a = self._ready_for_q3("a").q3_debias("a", [x, x, -x, -x])
        order_b = self._ready_for_q3("b").q3_debias("b", [x, -x, x, -x])
        self.assertEqual(order_a.advantages, (x, x, -x, -x))
        self.assertEqual(order_b.advantages, (x, -x, x, -x))
        same = self._ready_for_q3("c").q3_debias("c", [x, x])
        self.assertEqual(same.advantages, (0.0, 0.0))
        nine = self._ready_for_q3("n").q3_debias("n", [1e307] * 9)
        self.assertEqual(nine.advantages, (0.0,) * 9)
        tiny = self._ready_for_q3("d").q3_debias("d", [1e-320, 1e-320])
        self.assertEqual(tiny.advantages, (0.0, 0.0))

    def test_q3_concurrent_cancellation_and_large_rewards(self):
        barrier = threading.Barrier(8, timeout=30)

        def worker(i):
            key = f"v{i}"
            pipeline = self._ready_for_q3(key)
            barrier.wait()
            if i % 2 == 0:
                def abort():
                    raise KeyboardInterrupt
                    yield 0.0

                try:
                    pipeline.q3_debias(key, abort())
                except KeyboardInterrupt:
                    return pipeline.record(key).reason
                raise AssertionError("expected cancellation")
            row = pipeline.q3_debias(key, [1e308, 1e308, -1e308, -1e308])
            return row.advantages

        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(worker, range(8)))
        for idx, res in enumerate(results):
            if idx % 2 == 0:
                self.assertEqual(res, "invalid_rewards")
            else:
                self.assertEqual(res, (1e308, 1e308, -1e308, -1e308))


if __name__ == "__main__":
    unittest.main()
