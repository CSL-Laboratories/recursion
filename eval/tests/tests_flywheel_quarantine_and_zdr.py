"""W3.2d verifier qualification, isolated adapters and release gates."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
import ast
import math
import os
from pathlib import Path
import tempfile
from unittest.mock import patch
import threading
import unittest

from eval.flywheel import verifier_quarantine as quarantine
from eval.flywheel import zdr_safety_merge as safety
from eval.scorecard import sequential_savi


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.pipeline = quarantine.VerifierQuarantinePipeline()

    def assert_excluded(self, key):
        with self.assertRaises(quarantine.QuarantineError) as caught:
            self.pipeline.reward(key, 1.0)
        self.assertEqual(caught.exception.code, "E_VERIFIER_QUARANTINED")
        self.assertFalse(self.pipeline.record(key).promoted)
        self.assertNotIn(self.pipeline.record(key), self.pipeline.trusted_pool)

    def test_weak_verifier_quarantine(self):
        """AT-W32D-03. Negative controls and AWE reject weak reward signals."""
        for key, passing in (("empty", ""), ("mutated", "bad2")):
            seen = []

            def verifier(patch):
                seen.append(patch)
                return patch == passing

            with self.assertRaises(quarantine.QuarantineError) as caught:
                self.pipeline.q1_weak_tests(key, verifier, ["bad1", "bad2"])
            self.assertEqual(seen, ["", "bad1", "bad2"])
            self.assertEqual(caught.exception.code, "E_VERIFIER_QUARANTINED")
            self.assertTrue(self.pipeline.record(key).quarantined)
            self.assert_excluded(key)
            with self.assertRaises(quarantine.QuarantineError):
                self.pipeline.q1_weak_tests(key, lambda _: False, ["new"])
        for margin in (0.04999, -1, math.nan, math.inf, -math.inf):
            key = str(margin)
            self.pipeline.q1_weak_tests(key, lambda _: False, ["bad"])
            with self.assertRaises(quarantine.QuarantineError) as caught:
                self.pipeline.q2_awe_margin(key, margin)
            self.assertEqual(caught.exception.code, quarantine.E_VERIFIER_QUARANTINED)
            self.assertTrue(self.pipeline.record(key).quarantined)
            self.assert_excluded(key)
        self.assertEqual(self.pipeline.trusted_pool, ())

    def test_incomplete_or_failing_controls_stay_excluded(self):
        def broken(_):
            raise ValueError("control failed")

        for key, fn, mutations in (("missing", bool, []), ("failure", broken, ["bad"]),
                                   ("unknown", lambda _: None, ["bad"])):
            with self.assertRaises(quarantine.QuarantineError):
                self.pipeline.q1_weak_tests(key, fn, mutations)
            self.assert_excluded(key)

    def test_scalar_controls_and_cancellation_quarantine(self):
        for index, patches in enumerate(("bad", b"bad", bytearray(b"bad"))):
            key = str(index)
            with self.assertRaises(quarantine.QuarantineError) as caught:
                self.pipeline.q1_weak_tests(key, lambda _: False, patches)
            self.assertEqual(caught.exception.code, quarantine.E_VERIFIER_QUARANTINED)
            self.assertEqual(self.pipeline.record(key).reason, "missing_mutation")
            self.assert_excluded(key)

        def cancel(_):
            raise KeyboardInterrupt

        for key, runner, patches in (("missing_mutation", bool, map(cancel, ["bad"])),
                                     ("verifier_failure", cancel, ["bad"])):
            with self.assertRaises(KeyboardInterrupt):
                self.pipeline.q1_weak_tests(key, runner, patches)
            self.assertEqual(self.pipeline.record(key).reason, key)
            self.assert_excluded(key)

    def test_invalid_verifier_ids_never_run_controls(self):
        for key in ("", "   ", 1, False, None, []):
            with self.assertRaises(quarantine.QuarantineError) as caught:
                self.pipeline.q1_weak_tests(key, self.fail, ["bad"])
            self.assertEqual(caught.exception.detail, "invalid_verifier_id")
            with self.assertRaises(quarantine.QuarantineError):
                self.pipeline.record(key)
        self.assertEqual(self.pipeline.trusted_pool, ())

    def test_concurrent_stages_have_one_winner(self):
        pipeline = self.pipeline
        key = "same"
        barrier = threading.Barrier(8, timeout=30)

        def controls(_):
            self.assertTrue(pipeline.record(key).quarantined)
            self.assertFalse(pipeline.trusted_pool)
            return False

        def attempt(step):
            barrier.wait()
            try:
                return step().completed[-1]
            except quarantine.QuarantineError as error:
                return error.detail

        steps = (lambda: pipeline.q1_weak_tests(key, controls, ["bad"]),
                 lambda: pipeline.q2_awe_margin(key, 0.1),
                 lambda: pipeline.q3_debias(key, [1, 2]),
                 lambda: pipeline.q4_counterfactual(key, prefix="p", sibling_prefix="p",
                                                     outcome=1, sibling_outcome=0),
                 lambda: pipeline.q5_subagent(key, consumed_on_critical_path=True,
                                              steps_without=2, steps_with=1),
                 lambda: pipeline.q6_promote(key))
        with ThreadPoolExecutor(8) as pool:
            for n, step in enumerate(steps, 1):
                self.assertCountEqual(pool.map(attempt, [step] * 8), [f"Q{n}"] + ["stage_order_violation"] * 7)
        self.assertEqual(pipeline.trusted_pool, (pipeline.record(key),))

    def test_invalid_numeric_inputs_fail_closed(self):
        for key, value in (("large", 10**400), ("boolean", True)):
            self.pipeline.q1_weak_tests(key, lambda _: False, ["bad"])
            with self.assertRaises(quarantine.QuarantineError):
                self.pipeline.q2_awe_margin(key, value)
            self.assert_excluded(key)

    def test_strict_order_and_immutable_promotion(self):
        pipeline = self.pipeline
        key = "qualified"
        stages = (
            lambda: pipeline.q1_weak_tests(key, lambda _: False, ["bad"]),
            lambda: pipeline.q2_awe_margin(key, 0.05),
            lambda: pipeline.q3_debias(key, [1, 4, 10]),
            lambda: pipeline.q4_counterfactual(key, prefix="p", sibling_prefix="p",
                                              outcome=2.5, sibling_outcome=0.5),
            lambda: pipeline.q5_subagent(key, consumed_on_critical_path=True, steps_without=11, steps_with=6),
            lambda: pipeline.q6_promote(key),
        )
        for index, step in enumerate(stages):
            self.assert_excluded(key)
            with self.assertRaises(quarantine.QuarantineError) as caught:
                stages[(index + 1) % len(stages)]()
            self.assertEqual(caught.exception.code, quarantine.E_VERIFIER_QUARANTINED)
            self.assertEqual(caught.exception.detail, "stage_order_violation")
            row = step()
            self.assertEqual(row.completed, tuple(f"Q{i}" for i in range(1, index + 2)))
        self.assertEqual(row.advantages, (-4, -1, 5))
        self.assertEqual(row.outcome_delta, 2)
        self.assertEqual(row.critical_path_step_delta, 5)
        self.assertEqual(row.subagent_credit, 5.0)
        self.assertTrue(row.promoted)
        self.assertIs(row, pipeline.record(key))
        self.assertEqual(pipeline.trusted_pool, (row,))
        self.assertEqual(pipeline.reward(key, 2.5), 2.5)
        with self.assertRaises(FrozenInstanceError):
            row.reason = "changed"
        with self.assertRaises(quarantine.QuarantineError):
            pipeline.q6_promote(key)
        self.assertIs(row, pipeline.record(key))

    def test_counterfactual_requires_exact_prefix_and_gates_unconsumed_credit(self):
        pipeline = self.pipeline
        for key in ("different", "unused", "truthy"):
            pipeline.q1_weak_tests(key, lambda _: False, ["bad"])
            pipeline.q2_awe_margin(key, 0.1)
            row = pipeline.q3_debias(key, [7, 7], baseline=3.5)
            self.assertEqual(row.advantages, (3.5, 3.5))
        with self.assertRaises(quarantine.QuarantineError) as caught:
            pipeline.q4_counterfactual("different", prefix="same", sibling_prefix="same ",
                                       outcome=3, sibling_outcome=1)
        self.assertEqual(caught.exception.detail, "prefix_mismatch")
        self.assert_excluded("different")
        for key, consumed in (("unused", False), ("truthy", 1)):
            row = pipeline.q4_counterfactual(key, prefix="same", sibling_prefix="same",
                                              outcome=1, sibling_outcome=3)
            self.assertEqual(row.outcome_delta, -2)
            if key == "truthy":
                with self.assertRaises(quarantine.QuarantineError) as caught:
                    pipeline.q5_subagent(key, consumed_on_critical_path=consumed, steps_without=8, steps_with=3)
                self.assertEqual(caught.exception.detail, "invalid_flag")
                self.assert_excluded(key)
                continue
            row = pipeline.q5_subagent(key, consumed_on_critical_path=consumed, steps_without=8, steps_with=3)
            self.assertEqual(row.critical_path_step_delta, 5)
            self.assertEqual(row.subagent_credit, 0.0)


class AdapterTests(unittest.TestCase):
    def test_zdr_multilora_colocation(self):
        """AT-W32D-05. A dedicated batch cannot include a second tenant."""
        schedule = safety.ZdrLoraSlotScheduler().schedule_batch
        first = safety.LoraAdapter("a", "r1", True)
        same = safety.LoraAdapter("a", "r2", True)
        second = safety.LoraAdapter("b", "r3", True)
        shared = safety.LoraAdapter("c", "r4", False)
        for rows in ([first, shared], [shared, first], [first, second], [first, same, shared]):
            with self.assertRaises(safety.ZdrSafetyError) as caught:
                schedule(iter(rows))
            self.assertEqual(caught.exception.code, "E_ZDR_LORA_COLOCATION")
        for rows in ([first], [first, same]):
            slot = schedule(rows)
            self.assertTrue(slot.dedicated)
            self.assertEqual(slot.dedicated_tenant, "a")
            self.assertEqual(slot.adapters, tuple(rows))
        self.assertFalse(schedule([shared, safety.LoraAdapter("d", "r5", False)]).dedicated)

    def test_policy_requires_nonblank_string_tenant_and_numeric_thresholds(self):
        schedule = safety.ZdrLoraSlotScheduler().schedule_batch
        for tenant in ("", "  ", "\t", 1, [], False, None):
            with self.assertRaises(safety.ZdrSafetyError):
                schedule([safety.LoraAdapter(tenant, "r", True)])
        for flag in (False, True):
            with self.assertRaises(safety.ZdrSafetyError):
                safety.validate_anchor_replay(flag, ("one", "two"))
            with self.assertRaises(ValueError):
                safety.safe_merge_lora_delta([1], [[1]], tau=flag, epoch_wall_s=1)
            with self.assertRaises(safety.ZdrSafetyError):
                safety.safe_merge_lora_delta([1], [[1]], tau=0.5, epoch_wall_s=flag)

    def test_safe_merge_projection_and_overhead(self):
        trial = safety.safe_merge_lora_delta
        result = trial([3, 4], [[2, 0]], tau=0.8, epoch_wall_s=100, clock=iter([10.0, 14.9]).__next__)
        self.assertTrue(result.projected)
        self.assertAlmostEqual(result.cosine_before, 0.6)
        self.assertGreaterEqual(result.cosine_after, 0.8)
        self.assertEqual(result.delta, (3.0, 0.0))
        self.assertAlmostEqual(result.overhead_fraction, 0.049)
        for end in (15, 16, math.nan, 9):
            with self.assertRaises(safety.ZdrSafetyError) as caught:
                trial([3, 4], [[1, 0]], tau=0.8, epoch_wall_s=100, clock=iter([10, end]).__next__)
            self.assertEqual(caught.exception.code, "E_SAFEMERGE_OVERHEAD")

    def test_safe_merge_handles_dependent_directions_and_orthogonal_deltas(self):
        trial = safety.safe_merge_lora_delta
        out = trial([[1, 2], [3, 4]], [[1, 0, 0, 0], [1, 1, 0, 0], [2, 2, 0, 0]],
                    tau=0.95, epoch_wall_s=100)
        self.assertEqual(out.delta, ((1, 2), (0, 0)))
        self.assertAlmostEqual(out.cosine_after, 1)
        zero = trial([0, 1], [[1, 0]], tau=1, epoch_wall_s=100)
        self.assertEqual(zero.delta, (0, 0))
        self.assertEqual(zero.cosine_after, 1)
        keep = trial([3, 4], [[1, 0]], tau=0.6, epoch_wall_s=100)
        self.assertFalse(keep.projected)
        self.assertEqual(keep.delta, (3, 4))
        for basis in ([], [[0, 0]], [[1, 2, 3]], [[math.inf, 1]]):
            with self.assertRaises(ValueError):
                trial([1, 2], basis, tau=0.9, epoch_wall_s=100)

    def test_core_space_svd_merge(self):
        merge = safety.core_space_svd_merge
        matrices = [[[2, 0], [0, 0]], [[0, 0], [0, 4]]]
        self.assertEqual(merge(matrices, weights=[1, 3]), ((0.5, 0), (0, 3)))
        self.assertEqual(merge(matrices, rank=1), ((0, 0), (0, 2)))
        self.assertEqual(merge([[1, 0], [3, 0], [0, 1]], weights=[1, 1, 0]), (2, 0))
        self.assertEqual(merge([[0, 0], [0, 0]]), (0, 0))
        # Non-diagonal Gram matrix with leading axis (1, 1) in data space.
        vectors = [[1, 0], [0, -1], [2, 2]]
        result = merge(vectors, rank=1)
        self.assertEqual(result, merge(vectors, rank=1))
        for value in result:
            self.assertAlmostEqual(value, 2 / 3)
        for weights in ([1], [0, 0], [-1, 2], [1, math.nan]):
            with self.assertRaises(ValueError):
                merge(matrices, weights=weights)
        with self.assertRaises(ValueError):
            merge([[1, 2], [[1, 2]]])


class GateTests(unittest.TestCase):
    def test_promotion_uses_only_materialized_pairs(self):
        class Shrinking(list):
            def __iter__(self):
                return iter(self[:-1])

        gate = safety.evaluate_flywheel_promotion
        samples = [[1] * 1000, [1] * 1000, [0] * 300, [0] * 300]
        for index, sample in enumerate(samples):
            for invalid in (Shrinking(sample), "0" * len(sample), bytes(sample), bytearray(sample)):
                args = samples.copy()
                args[index] = invalid
                with self.assertRaises(safety.ZdrSafetyError) as caught:
                    gate(*args)
                self.assertEqual(caught.exception.code, safety.E_FLYWHEEL_PROMOTION_UNDERPOWERED)
        self.assertEqual(gate(*map(iter, samples)), gate(*samples))
        for domains in ("code", b"code", bytearray(b"code")):
            with self.assertRaises(safety.ZdrSafetyError) as caught:
                safety.validate_anchor_replay(0.15, domains)
            self.assertEqual(caught.exception.code, safety.E_FLYWHEEL_ANCHOR_FLOOR)

    def test_fixed_n_promotion_boundaries(self):
        gate = safety.evaluate_flywheel_promotion
        public, checks = [1.0] * 1000, [0] * 300
        for a, b, c, d in ((999, 999, 300, 300), (1000, 1000, 299, 299),
                           (1001, 1000, 300, 300), (1000, 1000, 300, 301)):
            with self.subTest(lengths=(a, b, c, d)), self.assertRaises(safety.ZdrSafetyError) as caught:
                gate([1] * a, [1] * b, [0] * c, [0] * d)
            self.assertEqual(caught.exception.code, "E_FLYWHEEL_PROMOTION_UNDERPOWERED")
        result = gate(public, public, checks, checks)
        self.assertTrue(result.passed)
        self.assertEqual(result.public_test, sequential_savi.safe_t_test(public, public, alpha=0.01))
        self.assertEqual(result.safety_n, 300)
        self.assertFalse(result.safety_crossed)

    def test_public_regression_and_transient_safety_crossing_both_block(self):
        gate = safety.evaluate_flywheel_promotion
        public, checks = [1] * 1000, [0] * 300
        worse = gate(public, [0] * 1000, checks, checks)
        self.assertFalse(worse.passed)
        self.assertGreaterEqual(worse.public_test.e_minus, 100)
        transient = gate(public, [2] * 1000, [0] * 15 + [1] * 285, [1] * 15 + [0] * 285)
        self.assertFalse(transient.passed)
        self.assertTrue(transient.safety_crossed)
        self.assertLess(transient.safety_e_value, 100)
        self.assertEqual(transient.safety_n, 300)

    def test_scan_cache_rechecks_dirty_files_and_live_registries(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(safety, "_FLYWHEEL_ROOT", root))
        self.enterContext(patch.object(safety, "_directories", {}))
        self.enterContext(patch.object(safety, "_scanned", {}))
        probe = root / "probe.py"
        probe.write_bytes(b"value = 1")
        registry = {}
        canary = safety.CanaryRollbackController(registry=registry)
        with patch.object(ast, "parse", wraps=ast.parse) as parse:
            safety._guard(None)
            self.assertEqual(parse.call_count, 1)
            parse.reset_mock()
            for _ in range(3):
                safety._guard(registry)
                canary.update(0, 0)
            token = next(iter(sequential_savi.BANNED_ESTIMATORS))
            for live in (registry, sequential_savi.ESTIMATOR_REGISTRY):
                with patch.dict(live, {token: object()}):
                    self.assertRaises(sequential_savi.BannedEstimatorError, canary.update, 0, 0)
            parse.assert_not_called()
            stamp = probe.stat().st_mtime_ns + 2_000_000_000
            os.utime(probe, ns=(stamp, stamp))
            canary.update(0, 0)
            self.assertEqual(parse.call_count, 1)
            probe.write_bytes(b"value = 123")
            os.utime(probe, ns=(stamp, stamp))
            safety._guard(None)
            self.assertEqual(parse.call_count, 2)
            (root / "new.py").write_bytes(f"value = {token!r}".encode("ascii"))
            os.utime(root, ns=(stamp, stamp))
            for _ in range(2):
                self.assertRaises(sequential_savi.BannedEstimatorError, canary.update, 0, 0)
            self.assertEqual(parse.call_count, 4)

    def test_vectors_require_real_numbers(self):
        for value in (True, False, "1", "invalid"):
            self.assertRaises(ValueError, safety.core_space_svd_merge, [[value]])

    def test_canary_rollback(self):
        benign = safety.CanaryRollbackController()
        self.assertEqual(benign.consume_diffs([0, -1] * 100), 1.0)
        self.assertFalse(benign.monitor.crossed)
        self.assertEqual(benign.update(0, 0), 1.0)
        canary = safety.CanaryRollbackController(alpha=0.01)
        self.assertIsInstance(canary.monitor, sequential_savi.ErtcMonitor)
        self.assertLess(canary.consume_diffs([1] * 12), 100)
        with self.assertRaises(safety.ZdrSafetyError) as caught:
            canary.update(1, 0)
        self.assertTrue(canary.monitor.crossed)
        self.assertGreaterEqual(canary.monitor.e_value, 100)
        self.assertEqual(caught.exception.code, "E_FLYWHEEL_CANARY_ROLLBACK")
        with self.assertRaises(safety.ZdrSafetyError):
            canary.consume_diffs([-1] * 100)
        self.assertEqual(canary.monitor.n, 13)
        batched = safety.CanaryRollbackController()
        with self.assertRaises(safety.ZdrSafetyError):
            batched.consume_diffs([1] * 100)
        self.assertEqual(batched.monitor.n, 13)

    def test_canary_updates_and_rollback_are_atomic(self):
        canary = safety.CanaryRollbackController()
        barrier = threading.Barrier(8, timeout=30)

        def consume(i):
            barrier.wait()
            if i % 2:
                return canary.update(0, 0)
            return canary.consume_diffs([0] * 1000)

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(consume, range(16))), [1.0] * 16)
            self.assertEqual(canary.monitor.n, 8008)
            canary = safety.CanaryRollbackController()
            self.assertLess(canary.consume_diffs([1] * 12), 100)

            def cross(_):
                barrier.wait()
                with self.assertRaises(safety.ZdrSafetyError) as caught:
                    canary.update(1, 0)
                return caught.exception.code

            self.assertEqual(list(pool.map(cross, range(8))), [safety.E_FLYWHEEL_CANARY_ROLLBACK] * 8)
        canary.monitor.crossed = False
        self.assertTrue(canary.monitor.crossed)
        self.assertEqual(canary.monitor.n, 13)

    def test_registry_is_rechecked_before_each_gate(self):
        registry = {}
        canary = safety.CanaryRollbackController(registry=registry)
        canary.update(0, 0)
        for tokens in (sequential_savi.BANNED_ESTIMATORS, sequential_savi.BANNED_CITATIONS):
            for token in tokens:
                registry[token] = object()
                for run in (lambda: canary.update(1, 0), lambda: canary.consume_diffs([1]),
                            lambda: safety.evaluate_flywheel_promotion([], [], [], [], registry=registry)):
                    with self.assertRaises(sequential_savi.BannedEstimatorError) as caught:
                        run()
                    self.assertEqual(caught.exception.code, safety.E_SAVI_BANNED_ESTIMATOR)
                self.assertEqual(canary.monitor.n, 1)
                del registry[token]


if __name__ == "__main__":
    unittest.main()
