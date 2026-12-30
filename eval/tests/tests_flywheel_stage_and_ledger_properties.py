"""Offline properties of flywheel jobs, verifier histories and promotion evidence."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, asdict, replace
import hashlib
from itertools import chain, product
import json
import math
from pathlib import Path
import sys
import unittest

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from eval import flywheel as fw, record
from eval.scorecard import sequential_savi as savi
from recursion_core.events import plane_b_ledger
from recursion_core.plugin_security.canonical import canonical, parse
from recursion_core.plugin_security.errors import Refused


def _trace(**data):
    return dict(training_opt_in=True, zdr_enabled=False, **data)


def _digest(value):
    raw = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


class StageProperties(unittest.TestCase):
    def setUp(self):
        self.spec = fw.HarnessSpec([{"args": ["a", "b"], "name": "read"}], "t", "box", "v1", "tok")
        self.locks = dict(train_harness=self.spec, production_harness=self.spec)
        self.events = []
        self.controller = fw.StageController(refusal_sink=self.events)

    def test_volume_sweep_has_exactly_three_transitions_for_every_preference(self):
        for cispo, moe in product((False, True), repeat=2):
            with self.subTest(cispo=cispo, moe=moe):
                previous = None
                changes = []
                for n in chain(range(10_002), (10**30,)):
                    decision = fw.select_stage(n, prefer_cispo=cispo, is_moe_student=moe)
                    if decision != previous:
                        changes.append((n, decision))
                        previous = decision
                final = fw.StageDecision("S3", "OAPL", ("async",), 512, 3.0)
                if moe:
                    final = fw.StageDecision("S3", "GSPO")
                elif cispo:
                    final = fw.StageDecision("S3", "CISPO", ("CIS", "Proximal KL"))
                self.assertEqual(changes, [
                    (100, fw.StageDecision("S1", "RFT", ("error-turn masking",))),
                    (1000, fw.StageDecision("S2", "counterfactual forks", ("FPA", "LUFFY"))),
                    (10000, final),
                ])

    def test_jobs_use_current_epoch_and_only_rft_masks_turns(self):
        turns = [{"errored": True}, {"loss_mask": 0}, {}]
        for n, volume, stage, algorithm in (
            (100, 99, None, None), (100, None, "S1", "RFT"),
            (1000, None, "S2", "counterfactual forks"), (10000, None, "S3", "CISPO"),
            (1000, 999, "S1", "RFT"), (100, 0, None, None),
        ):
            with self.subTest(n=n, volume=volume):
                count = n // 5
                rows = [_trace(turns=turns)] * (n - count)
                anchors = [dict(domain=str(i % 2), turns=turns) for i in range(count)]
                job = self.controller.prepare_stage_job(iter(rows), anchors=iter(anchors), **self.locks,
                                                        trace_volume=volume, prefer_cispo=True)
                if stage is None:
                    self.assertIsNone(job)
                    continue
                self.assertEqual((job.decision.stage, job.decision.algorithm), (stage, algorithm))
                self.assertEqual(job.harness_digest, fw.compute_harness_digest(self.spec))
                self.assertEqual(len(job.traces), n)
                expected = ({"errored": True, "loss_mask": 0}, {"loss_mask": 0}, {"loss_mask": 1})
                for row in (job.traces[0], job.traces[-1]):
                    self.assertEqual(row["turns"], expected if stage == "S1" else turns)
                job.traces[-1]["turns"][0].clear()
                self.assertEqual(turns, [{"errored": True}, {"loss_mask": 0}, {}])
        self.assertEqual(self.controller.quarantine, ())

    def test_volume_overrides_cannot_invent_rows_or_bypass_replay(self):
        prepare = self.controller.prepare_stage_job
        for value in (True, False, "100", 100.0, math.nan):
            with self.subTest(value=value):
                self.assertRaises(TypeError, fw.select_stage, value)
                self.assertRaises(TypeError, prepare, [_trace()], trace_volume=value, **self.locks)
        for value in (-1, 101):
            self.assertRaises(ValueError, prepare, [_trace()] * 100, trace_volume=value, **self.locks)
        with self.assertRaisesRegex(fw.FlywheelError, "E_FLYWHEEL_ANCHOR_FLOOR"):
            prepare([_trace()] * 100, trace_volume=100, **self.locks)
        self.assertEqual(self.controller.quarantine, ())

    def test_replay_bounds_and_declared_fraction_are_exact(self):
        for count in (14, 15, 20, 21):
            rows = [_trace()] * (100 - count)
            anchors = [{"domain": str(i % 2)} for i in range(count)]
            fraction = count / 100
            for declared in (None, fraction, math.nextafter(fraction, 0), math.nextafter(fraction, 1)):
                with self.subTest(count=count, declared=declared):
                    if count in (15, 20) and declared in (None, fraction):
                        batch = fw.build_epoch_batch(rows, anchors, anchor_fraction=declared)
                        self.assertEqual(batch, tuple(rows + anchors))
                    else:
                        with self.assertRaisesRegex(fw.FlywheelError, "E_FLYWHEEL_ANCHOR_FLOOR"):
                            fw.build_epoch_batch(rows, anchors, anchor_fraction=declared)
        for domains in (("x", " x "), ("x", " "), ("x", None)):
            with self.assertRaisesRegex(fw.ZdrSafetyError, "E_FLYWHEEL_ANCHOR_FLOOR"):
                fw.validate_anchor_replay(0.15, domains)
        for fraction in (math.nextafter(0.15, 0), math.nextafter(0.20, 1), math.nan):
            with self.assertRaisesRegex(fw.ZdrSafetyError, "E_FLYWHEEL_ANCHOR_FLOOR"):
                fw.validate_anchor_replay(fraction, ("x", "y"))

    def test_distillation_lock_applies_even_before_the_first_stage(self):
        valid = dict(teacher_vocab_digest="v", student_vocab_digest="v", top_k=16)
        prepare = self.controller.prepare_stage_job
        for change in (dict(top_k=15), dict(top_k=17), dict(top_k=16.0), dict(student_vocab_digest="w"),
                       dict(cross_tokenizer_span_mse=0), dict(token_alignment="1:2")):
            with self.subTest(change=change):
                with self.assertRaisesRegex(fw.FlywheelError, "E_FLYWHEEL_TOKENIZER_MISMATCH"):
                    prepare([_trace()], opd=valid | change, **self.locks)
        self.assertIsNone(prepare([_trace()], opd=valid, **self.locks))
        self.assertEqual((self.controller.quarantine, self.events), ((), []))

    def test_mask_is_idempotent_and_never_reenables_excluded_tokens(self):
        for error, revert, mask in product((False, True), (False, True), (None, 0, 1)):
            row = dict(errored=error, reverted=revert, args=[1])
            if mask is not None:
                row["loss_mask"] = mask
            once = fw.mask_error_turns([row])
            twice = fw.mask_error_turns(iter(once))
            expected = int(not error and not revert and mask != 0)
            self.assertEqual(once, (row | {"loss_mask": expected},))
            self.assertEqual(twice, once)
            twice[0]["args"].clear()
            self.assertEqual(once[0]["args"], [1])
        for bad in ({"errored": 1}, {"reverted": 0}, {"loss_mask": False}, {"loss_mask": 2}):
            self.assertRaises(ValueError, fw.mask_error_turns, [{}, bad])

    def test_harness_round_trip_preserves_job_and_locked_digest(self):
        raw = (b'{"route_adapter_version":"v1","sandbox_profile":"box","system_template_id":"t",'
               b'"tokenizer_id":"tok","tool_schemas":[{"args":["a","b"],"name":"read"}]}')
        spec = parse(raw)
        self.assertEqual(canonical(asdict(self.spec)), raw)
        self.assertEqual(fw.HarnessSpec(**spec), self.spec)
        digest = "5e40df2004622bb8da80f11561c11fd3999127f96170202d7ae55f23ab83c659"
        reordered = dict(reversed(spec.items()))
        reordered["tool_schemas"] = [{"name": "read", "args": ["a", "b"]}]
        self.assertEqual(fw.validate_harness_lock(self.spec, reordered | {"note": 0}), digest)
        for key in spec:
            self.assertRaises(KeyError, fw.compute_harness_digest, {k: v for k, v in spec.items() if k != key})
            change = [{"args": ["b", "a"], "name": "read"}] if key == "tool_schemas" else "changed"
            self.assertNotEqual(fw.compute_harness_digest(spec | {key: change}), digest)
        for bad in (raw[:-1], raw + b"\n", raw.replace(b'"v1"', b'"v1","route_adapter_version":"v1"')):
            self.assertRaises(Refused, parse, bad)
        for bad in (1.5, math.inf, 2**53, "\u2603", {1: "a"}):
            self.assertRaises(Refused, fw.compute_harness_digest, spec | {"tool_schemas": [bad]})

        prepare = self.controller.prepare_stage_job
        rows = [_trace(turns=[{"text": "\u03bb", "reverted": True}])] * 85
        anchors = [{"domain": str(i % 2)} for i in range(15)]
        job = prepare(rows, anchors=anchors, **self.locks)
        wire = record.canonical_json(asdict(job))
        decoded = record.loads(wire)
        self.assertEqual(decoded["harness_digest"], digest)
        traces = decoded["traces"]
        replay = prepare(traces[:85], anchors=traces[85:], train_harness=spec, production_harness=reordered)
        self.assertEqual(replay, job)
        self.assertEqual(record.canonical_json(asdict(replay)), wire)

    def test_mismatch_ledger_preserves_order_multiplicity_and_frozen_snapshots(self):
        rows = [_trace(index=i, payload={"b": "\u03bb", "a": 2}) for i in range(3)]
        reordered = [dict(reversed(row.items())) for row in rows]
        expected = ()
        for batch in (rows, reordered, rows[::-1], rows + rows[:1], []):
            before = self.controller.quarantine
            with self.assertRaisesRegex(fw.FlywheelError, "E_FLYWHEEL_HARNESS_MISMATCH"):
                self.controller.prepare_stage_job(iter(batch), train_harness=self.spec,
                                                  production_harness=replace(self.spec, tokenizer_id="other"))
            self.assertEqual(before, expected)
            expected += (fw.BatchQuarantine(_digest(batch), len(batch), "E_FLYWHEEL_HARNESS_MISMATCH"),)
            self.assertEqual(self.controller.quarantine, expected)
        rows[0]["payload"].clear()
        self.assertIsNone(self.controller.prepare_stage_job(rows, **self.locks))
        self.assertEqual(self.controller.quarantine, expected)
        self.assertEqual(self.events, [])
        with self.assertRaises(FrozenInstanceError):
            expected[0].count = 0
        for entry in expected:
            fields = record.loads(record.canonical_json(asdict(entry)))
            self.assertEqual(set(fields), {"code", "batch_digest", "count"})
            self.assertEqual(fw.BatchQuarantine(**fields), entry)

    def test_nested_refusals_are_opaque_and_preempt_other_failures(self):
        denied = [_trace(data=[{"training_opt_in": 1}]), _trace(data={"zdr_enabled": True})]
        batch = [denied[0], _trace(), denied[1], denied[0]]
        with self.assertRaises(fw.FlywheelError) as caught:
            self.controller.prepare_stage_job(iter(batch), train_harness={}, production_harness={},
                                              opd={}, trace_volume=-1)
        self.assertEqual(caught.exception.code, "E_ZDR_TRACE_REFUSED")
        self.assertEqual(self.events, [{"code": "E_ZDR_TRACE_REFUSED", "trace_digest": _digest(row)}
                                       for row in (denied[0], denied[1], denied[0])])
        for key in ("tenant", "tenant_id", "training_opt_in", "zdr_enabled"):
            anchor = {"domain": "x", "payload": [{key: "private"}]}
            with self.assertRaisesRegex(fw.FlywheelError, "E_ZDR_TRACE_REFUSED"):
                self.controller.prepare_stage_job([_trace()] * 8, anchors=[anchor, {"domain": "y"}],
                                                  **self.locks)
            self.assertEqual(self.events[-1], {"code": "E_ZDR_TRACE_REFUSED", "trace_digest": _digest(anchor)})
        self.assertEqual(self.controller.quarantine, ())

    def test_malformed_trace_fingerprints_are_repeatable_and_order_independent(self):
        fingerprints = set()
        for bad in (math.nan, math.inf, -math.inf, {1: "private", "two": 2}, object()):
            rows = [_trace(payload={"tag": "private", "value": bad}),
                    _trace(payload={"value": bad, "tag": "private"})]
            events = []
            with self.assertRaisesRegex(fw.FlywheelError, "E_ZDR_TRACE_REFUSED") as caught:
                fw.filter_zdr_intake(iter(rows), refusal_sink=events.append)
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0], events[1])
            self.assertEqual(set(events[0]), {"code", "trace_digest"})
            self.assertEqual(events[0]["code"], "E_ZDR_TRACE_REFUSED")
            self.assertRegex(events[0]["trace_digest"], r"^[0-9a-f]{64}$")
            fingerprints.add(events[0]["trace_digest"])
            self.assertNotIn("private", str(caught.exception))
        self.assertEqual(len(fingerprints), 5)

    def test_reporting_failure_does_not_silently_admit_or_quarantine(self):
        def unavailable(event):
            self.events.append(event)
            raise OSError("private sink error")

        controller = fw.StageController(refusal_sink=unavailable)
        denied = [{"tenant": "private", "index": i} for i in range(2)]
        with self.assertRaisesRegex(fw.FlywheelError, "E_ZDR_TRACE_REFUSED") as caught:
            controller.prepare_stage_job(denied, train_harness={}, production_harness={})
        self.assertNotIn("private", str(caught.exception))
        self.assertEqual(self.events, [{"code": "E_ZDR_TRACE_REFUSED", "trace_digest": _digest(row)}
                                       for row in denied])
        self.assertEqual(controller.quarantine, ())


_STAGES = ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6")


def _steps(pipeline, key):
    return (
        lambda: pipeline.q1_weak_tests(key, lambda _: False, ["a", "b"]),
        lambda: pipeline.q2_awe_margin(key, 0.05),
        lambda: pipeline.q3_debias(key, iter([1, 3, 8])),
        lambda: pipeline.q4_counterfactual(key, prefix="p", sibling_prefix="p", outcome=1, sibling_outcome=4),
        lambda: pipeline.q5_subagent(key, consumed_on_critical_path=True, steps_without=2, steps_with=5),
        lambda: pipeline.q6_promote(key),
    )


class VerifierLedgerProperties(unittest.TestCase):
    def test_every_prefix_allows_only_its_immediate_successor(self):
        pipeline = fw.VerifierQuarantinePipeline()
        steps = _steps(pipeline, "v")
        expected = fw.QuarantineRecord("v")
        updates = (dict(mutation_count=2), dict(awe_margin=0.05), dict(advantages=(-3, -1, 4)),
                   dict(outcome_delta=-3), dict(critical_path_step_delta=-3, subagent_credit=-3), {})
        for length in range(7):
            before = pipeline.record("v")
            self.assertEqual(before, expected)
            self.assertEqual(pipeline.trusted_pool, (expected,) if length == 6 else ())
            for i, attempt in enumerate(steps):
                if i == length:
                    continue
                with self.subTest(completed=length, attempted=i + 1):
                    with self.assertRaises(fw.QuarantineError) as caught:
                        attempt()
                    self.assertEqual((caught.exception.code, caught.exception.detail),
                                     ("E_VERIFIER_QUARANTINED", "stage_order_violation"))
                    self.assertEqual(pipeline.record("v"), expected)
            if length < 6:
                with self.assertRaisesRegex(fw.QuarantineError, "not_promoted"):
                    pipeline.reward("v", 1)
                advanced = steps[length]()
                self.assertEqual(before, expected)
                expected = replace(expected, completed=_STAGES[:length + 1], **updates[length])
                self.assertEqual(advanced, expected)
        self.assertEqual(pipeline.reward("v", -2), -2.0)
        for bad in (math.inf, math.nan, True, "1", 10**500):
            with self.assertRaisesRegex(fw.QuarantineError, "invalid_reward"):
                pipeline.reward("v", bad)
        self.assertEqual(pipeline.trusted_pool, (expected,))

    def test_rejection_is_terminal_and_preserves_the_completed_prefix(self):
        p = fw.VerifierQuarantinePipeline()
        failures = (
            (0, "missing_mutation", lambda k: p.q1_weak_tests(k, bool, ["ok", " "])),
            (0, "empty_patch", lambda k: p.q1_weak_tests(k, lambda _: 0, ["bad"])),
            (1, "awe_margin", lambda k: p.q2_awe_margin(k, math.nextafter(0.05, 0))),
            (2, "invalid_rewards", lambda k: p.q3_debias(k, [1, True])),
            (2, "invalid_baseline", lambda k: p.q3_debias(k, [1e308, 1e308])),
            (2, "invalid_advantages", lambda k: p.q3_debias(k, [1e308], baseline=-1e308)),
            (3, "prefix_mismatch", lambda k: p.q4_counterfactual(
                k, prefix="x", sibling_prefix="x ", outcome=1, sibling_outcome=0)),
            (3, "invalid_outcomes", lambda k: p.q4_counterfactual(
                k, prefix="x", sibling_prefix="x", outcome=-1e308, sibling_outcome=1e308)),
            (4, "invalid_steps", lambda k: p.q5_subagent(
                k, consumed_on_critical_path=False, steps_without=True, steps_with=0)),
        )
        for length, reason, fail in failures:
            with self.subTest(reason=reason):
                steps = _steps(p, reason)
                for advance in steps[:length]:
                    advance()
                with self.assertRaises(fw.QuarantineError) as caught:
                    fail(reason)
                self.assertEqual(caught.exception.detail, reason)
                rejected = p.record(reason)
                self.assertEqual((rejected.completed, rejected.reason), (_STAGES[:length], reason))
                self.assertTrue(rejected.quarantined)
                for retry in steps:
                    with self.assertRaisesRegex(fw.QuarantineError, "stage_order_violation"):
                        retry()
                with self.assertRaisesRegex(fw.QuarantineError, reason):
                    p.reward(reason, 0)
                self.assertEqual(p.record(reason), rejected)
        self.assertEqual(p.trusted_pool, ())

    def test_concurrent_promotion_commits_once_per_verifier(self):
        pipeline = fw.VerifierQuarantinePipeline()
        keys = ("a", "b", "c")
        for key in keys:
            for advance in _steps(pipeline, key)[:5]:
                advance()

        def promote(key):
            try:
                return pipeline.q6_promote(key).verifier_id
            except fw.QuarantineError as exc:
                return exc.detail

        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(promote, keys * 4))
        self.assertCountEqual(outcomes, [*keys] + ["stage_order_violation"] * 9)
        self.assertCountEqual(pipeline.trusted_pool, [pipeline.record(key) for key in keys])
        self.assertTrue(all(row.promoted for row in pipeline.trusted_pool))


class PromotionProperties(unittest.TestCase):
    def test_public_regression_and_safety_crossing_are_independent_vetoes(self):
        # Alternating unit deviations around two shifts straddle e_minus = 100.
        for shift, hits in product((0.1218, 0.1219), (12, 13)):
            with self.subTest(shift=shift, hits=hits):
                candidate = [1 - shift, -1 - shift] * 500
                baseline_bits = [0] * hits + [1] * (300 - hits)
                result = fw.evaluate_flywheel_promotion([0] * 1000, candidate, baseline_bits,
                                                         [1 - x for x in baseline_bits])
                self.assertEqual((result.public_test.n, result.safety_n), (1000, 300))
                self.assertEqual(result.public_test.e_minus >= 100, shift == 0.1219)
                self.assertEqual(result.safety_crossed, hits == 13)
                self.assertLess(result.safety_e_value, 100)
                self.assertEqual(result.passed, shift == 0.1218 and hits == 12)

    def test_promotion_sample_size_grid(self):
        for public, safety in product((999, 1000, 1001), (299, 300, 301)):
            samples = ([0] * public, [0] * public, [0] * safety, [0] * safety)
            with self.subTest(public=public, safety=safety):
                if public < 1000 or safety < 300:
                    with self.assertRaisesRegex(fw.ZdrSafetyError, "E_FLYWHEEL_PROMOTION_UNDERPOWERED"):
                        fw.evaluate_flywheel_promotion(*samples)
                else:
                    self.assertTrue(fw.evaluate_flywheel_promotion(*samples).passed)

    def test_promotion_requires_full_valid_pairs(self):
        # Each side still meets the minimum after dropping a single observation.
        samples = ([0] * 1001, [0] * 1001, [0] * 301, [0] * 301)
        for i in range(4):
            broken = list(samples)
            broken[i] = broken[i][1:]
            with self.assertRaisesRegex(fw.ZdrSafetyError, "E_FLYWHEEL_PROMOTION_UNDERPOWERED"):
                fw.evaluate_flywheel_promotion(*broken)
        for bits in samples[2:]:
            bits[-1] = 2
            with self.assertRaisesRegex(savi.SaviError, "E_SAVI_INVALID_INPUT"):
                fw.evaluate_flywheel_promotion(*samples)
            bits[-1] = 0

    def test_ledger_verdict_and_statistical_failures_accumulate(self):
        for verdict in (None, "VERIFIED", "UNVERIFIED", "verified", "VERIFIED ", ""):
            ledger = () if verdict in (None, "VERIFIED") else ("E_SAVI_LEDGER_UNVERIFIED",)
            for n, e, crossed in product((999, 1000), (math.nextafter(20, 0), 20, math.nan), (False, True)):
                with self.subTest(verdict=verdict, n=n, e=e, crossed=crossed):
                    reasons = ledger + (() if n == 1000 and e < 20 and not crossed else ("P1",))
                    self.assertEqual(savi.evaluate_p1(n, e, crossed, verdict),
                                     savi.GateResult(not reasons, reasons))

    def test_promotion_counts_only_admitted_pairs_and_propagates_ledger_status(self):
        verifiers = [savi.VerifierRecord("low", math.nextafter(0.05, 0)), savi.VerifierRecord("ok", 0.05)]
        pair = savi.PromotionPair("ok", 1, 1, 0, 0)
        excluded = [replace(pair, verifier_id=key, cand_viol=1, score_b=-1) for key in ("low", "unknown")]
        for n, verdict in product((999, 1000), ("VERIFIED", "UNVERIFIED")):
            result = savi.evaluate_promotion_gates(verifiers, excluded * 500 + [pair] * n, p_base=0,
                                                   margin_safety=0.05, ledger_sigstore_verdict=verdict)
            self.assertEqual((result.admitted_ids, result.quarantined_ids), (("ok",), ("low",)))
            self.assertTrue(result.p2.passed)
            self.assertEqual(result.p1.passed, n == 1000 and verdict == "VERIFIED")
            self.assertEqual(result.passed, result.p1.passed)
        self.assertRaises(savi.SaviError, savi.filter_verifiers_p3, verifiers + verifiers[::-1])

    def test_safety_margin_includes_the_upper_bound(self):
        zeros = [0] * 300
        bound = savi.evaluate_p2(zeros, zeros, p_base=0, margin_safety=1).u_t
        self.assertAlmostEqual((1 + 0.5 * bound / (1 - bound)) ** 300, 100, places=10)
        cases = ((math.nextafter(bound, 0), False), (bound, True), (math.nextafter(bound, 1), True))
        for margin, allowed in cases:
            gate = savi.evaluate_p2(zeros, zeros, p_base=0, margin_safety=margin)
            self.assertEqual(gate.passed, allowed)
            self.assertEqual(gate.u_t, bound)

    def test_canary_batching_matches_updates_and_stops_at_equality(self):
        # The first positive difference starts betting. The second reaches 1.5.
        for alpha, crosses in ((2 / 3, True), (math.nextafter(2 / 3, 0), False)):
            for batch in (False, True):
                canary = fw.CanaryRollbackController(alpha=alpha)
                self.assertEqual(canary.update(1, 0), 1)
                before = canary.monitor
                submit = canary.consume_diffs if batch else canary.update
                args = ([1, -1],) if batch else (1, 0)
                if crosses:
                    with self.assertRaisesRegex(fw.ZdrSafetyError, "E_FLYWHEEL_CANARY_ROLLBACK"):
                        submit(*args)
                    canary.monitor.crossed = False
                    with self.assertRaisesRegex(fw.ZdrSafetyError, "E_FLYWHEEL_CANARY_ROLLBACK"):
                        canary.update(0, 1)
                    self.assertEqual((canary.monitor.n, canary.monitor.e_value), (2, 1.5))
                else:
                    submit(*args)
                    if not batch:
                        canary.update(0, 1)
                    self.assertEqual((canary.monitor.n, canary.monitor.e_value), (3, 0.75))
                self.assertEqual(canary.monitor.crossed, crosses)
                self.assertEqual((before.n, before.e_value, before.crossed), (1, 1, False))

    def test_invalid_difference_does_not_partially_commit(self):
        canary = fw.CanaryRollbackController()
        canary.consume_diffs([1, 0, 1])
        before = canary.monitor
        for value in (2, -2, None, math.nan, "1"):
            with self.assertRaisesRegex(savi.SaviError, "E_SAVI_INVALID_INPUT"):
                canary.consume_diffs([1, -1, value])
            self.assertEqual(vars(canary.monitor), vars(before))

    def test_ledger_prefix_continuity_for_serialized_canary_decisions(self):
        def line(snapshot):
            wire = savi.serialize_decision_record("ERTC", snapshot.decision, snapshot.e_value)
            return wire.encode("ascii") + b"\n"

        canary = fw.CanaryRollbackController()
        lines = []
        for _ in range(12):
            canary.update(1, 0)
            lines.append(line(canary.monitor))
        prior = b"".join(lines)
        with self.assertRaisesRegex(fw.ZdrSafetyError, "E_FLYWHEEL_CANARY_ROLLBACK"):
            canary.update(1, 0)
        rollback = line(canary.monitor)
        self.assertEqual(record.loads(rollback)["verdict"], "ROLLBACK")
        plane_b_ledger.verify_prefix_continuity(prior, prior + rollback)
        damaged = (prior[:-1], prior[len(lines[0]):] + rollback, rollback + prior, prior.replace(b"\n", b"\r\n"))
        for changed in damaged:
            with self.assertRaisesRegex(plane_b_ledger.PlaneBError, "E_PLANE_B_TRUNCATED"):
                plane_b_ledger.verify_prefix_continuity(prior, changed)

    def test_decision_artifacts_have_stable_canonical_bytes(self):
        decisions = (("P1", "PASS"), ("P2", "FAIL"), ("P3", "QUARANTINE"),
                     ("ERTC", "ROLLBACK"), ("SAFE_T", "NO_DECISION"))
        values = ((-0.0, "0.0"), (1, "1.0"), (5e-324, "5e-324"), (1.5, "1.5"), (1e30, "1e+30"))
        for (gate, verdict), (value, text) in product(decisions, values):
            wire = savi.serialize_decision_record(gate, verdict, value)
            parsed = record.loads(wire)
            self.assertEqual(parsed, dict(schema="csl.savi-decision/v1", gate=gate, verdict=verdict,
                                          e_value_str=text))
            self.assertEqual(wire.encode("ascii"), record.canonical_json(parsed))
            self.assertEqual(savi.serialize_decision_record(parsed["gate"], parsed["verdict"],
                                                           float(parsed["e_value_str"])), wire)
        for args in (("P4", "PASS", 1), ("ERTC", "rollback", 0), ("P1", "PASS", True),
                     ("P2", "FAIL", -5e-324), ("P1", "PASS", math.inf), ("P1", "PASS", math.nan)):
            with self.assertRaisesRegex(savi.SaviError, "E_SAVI_INVALID_INPUT"):
                savi.serialize_decision_record(*args)
        for raw in (b'{"gate":"P1","gate":"P2"}', b'{"e_value_str":NaN}', b'{"e_value_str":1e999}', b'{'):
            self.assertRaises(ValueError, record.loads, raw)


if __name__ == "__main__":
    unittest.main()
