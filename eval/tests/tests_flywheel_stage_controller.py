"""W3.2d admission, stage selection and estimator guard contracts."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import Mock, patch

from recursion_core.plugin_security import _native_dispatch
from recursion_core.plugin_security.canonical import canonical
from eval.flywheel import stage_controller as stage
from eval.flywheel import zdr_safety_merge as safety
from eval.scorecard import sequential_savi


def _trace(**changes):
    return {"training_opt_in": True, "zdr_enabled": False, "turns": [{"errored": True}], **changes}


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


class StageControllerTests(unittest.TestCase):
    def setUp(self):
        self.spec = stage.HarnessSpec([{"name": "read", "args": ["file"]}], "t1", "local", "v2", "tok")
        self.locks = {"train_harness": self.spec, "production_harness": self.spec}

    def test_cross_harness_mismatch(self):
        """AT-W32D-01. No partial scoring, masking or training across harnesses."""
        controller = stage.StageController()
        batch = [_trace(index=i) for i in range(100)]
        other = replace(self.spec, route_adapter_version="v3")
        with patch.object(stage, "mask_error_turns") as mask, patch.object(stage, "select_stage") as select:
            with self.assertRaises(stage.FlywheelError) as caught:
                controller.prepare_stage_job(iter(batch), train_harness=other, production_harness=self.spec)
            select.assert_not_called()
            mask.assert_not_called()
        self.assertEqual(caught.exception.code, "E_FLYWHEEL_HARNESS_MISMATCH")
        self.assertEqual(controller.quarantine, (stage.BatchQuarantine(_digest(batch), 100),))
        self.assertNotIn("turns", repr(controller.quarantine))
        records = []
        with self.assertRaises(stage.FlywheelError) as standalone:
            stage.validate_harness_lock(self.spec, other, traces=batch, quarantine=records)
        self.assertEqual(standalone.exception.code, stage.E_FLYWHEEL_HARNESS_MISMATCH)
        self.assertEqual(tuple(records), controller.quarantine)
        self.assertEqual(stage.validate_harness_lock(**self.locks), stage.compute_harness_digest(self.spec))

    def test_cross_tokenizer_span_mse_banned(self):
        """AT-W32D-02. Distillation is limited to aligned top-16 logits."""
        valid = dict(teacher_vocab_digest="v", student_vocab_digest="v", token_alignment="1:1", top_k=16)
        stage.validate_opd_distillation(**valid)
        for change in (dict(cross_tokenizer_span_mse=True), dict(student_vocab_digest="other"),
                       dict(top_k=15), dict(top_k=17), dict(top_k=16.0), dict(token_alignment="1:2")):
            with self.subTest(change=change), self.assertRaises(stage.FlywheelError) as caught:
                stage.validate_opd_distillation(**(valid | change))
            self.assertEqual(caught.exception.code, "E_FLYWHEEL_TOKENIZER_MISMATCH")
        controller = stage.StageController()
        with self.assertRaises(stage.FlywheelError) as caught:
            controller.prepare_stage_job([_trace()], trace_volume=100, **self.locks,
                                         opd=valid | {"cross_tokenizer_span_mse": True})
        self.assertEqual(caught.exception.code, stage.E_FLYWHEEL_TOKENIZER_MISMATCH)
        self.assertFalse(controller.quarantine)
        with self.assertRaises(stage.FlywheelError) as missing:
            controller.prepare_stage_job([_trace()], **self.locks, opd={})
        self.assertEqual(missing.exception.code, stage.E_FLYWHEEL_TOKENIZER_MISMATCH)

    def test_anchor_replay_floor(self):
        """AT-W32D-04. Validate both declared and realized replay proportions."""
        domains = ("code", "writing")
        for count in (15, 16, 17, 18, 19, 20):
            anchors = [{"domain": domains[i % 2]} for i in range(count)]
            batch = stage.build_epoch_batch([_trace()] * (100 - count), iter(anchors),
                                            anchor_fraction=count / 100)
            self.assertEqual(len(batch), 100)
            self.assertEqual(batch[-count:], tuple(anchors))
            safety.validate_anchor_replay(count / 100, domains)
        for count, declared in ((0, None), (14, None), (14, 0.15), (15, 0.149), (21, None)):
            with self.subTest(count=count, declared=declared), self.assertRaises(stage.FlywheelError) as caught:
                stage.build_epoch_batch([_trace()] * (100 - count),
                                        [{"domain": domains[i % 2]} for i in range(count)],
                                        anchor_fraction=declared)
            self.assertEqual(caught.exception.code, "E_FLYWHEEL_ANCHOR_FLOOR")
        for fraction, names in ((0.14999, domains), (0.201, domains), (float("nan"), domains),
                                (0.15, ("a", "a")), (0.2, ("a", ""))):
            with self.assertRaises(safety.ZdrSafetyError) as caught:
                safety.validate_anchor_replay(fraction, names)
            self.assertEqual(caught.exception.code, stage.E_FLYWHEEL_ANCHOR_FLOOR)
        with self.assertRaises(stage.FlywheelError) as caught:
            stage.build_epoch_batch([_trace()] * 8, [{"domain": "one"}] * 2)
        self.assertEqual(caught.exception.code, stage.E_FLYWHEEL_ANCHOR_FLOOR)

    def test_banned_estimator_ast_and_runtime_trap(self):
        """AT-W32D-06. Supply a temporary directory in memory to the real AST scanner."""
        guard = sequential_savi.assert_no_banned_estimators
        root = Path(stage.__file__).resolve().parent
        guard(roots=(root,))
        scratch = root.parent / "synthetic_flywheel"
        probe = scratch / "probe.py"
        for tokens in (sequential_savi.BANNED_ESTIMATORS, sequential_savi.BANNED_CITATIONS):
            self.assertTrue(tokens)
            for token in tokens:
                identifier = "probe_" + token.replace(".", "_")
                for source in (f"import {identifier}", f"import math as {identifier}", f"value = {token!r}"):
                    with self.subTest(source=source), patch.object(Path, "rglob", return_value=(probe,)), \
                            patch.object(Path, "read_bytes", return_value=source.encode("ascii")):
                        with self.assertRaises(sequential_savi.BannedEstimatorError) as caught:
                            guard(roots=(scratch,))
                        self.assertEqual(caught.exception.code, "E_SAVI_BANNED_ESTIMATOR")
                registry = {token: object()}
                with self.assertRaises(sequential_savi.BannedEstimatorError) as caught:
                    guard(registry=registry, roots=(root,))
                self.assertEqual(caught.exception.code, stage.E_SAVI_BANNED_ESTIMATOR)
                with self.assertRaises(sequential_savi.BannedEstimatorError) as caught:
                    stage.StageController().prepare_stage_job(None, **self.locks, registry=registry)
                self.assertEqual(caught.exception.code, stage.E_SAVI_BANNED_ESTIMATOR)

    def test_preflight_guard_precedes_standalone_validators(self):
        registry = {next(iter(sequential_savi.BANNED_ESTIMATORS)): object()}
        for check in (lambda: stage.validate_harness_lock({}, {}, registry=registry),
                      lambda: stage.validate_opd_distillation("v", "w", registry=registry),
                      lambda: safety.validate_anchor_replay(0, [], registry=registry),
                      lambda: stage.build_epoch_batch([], [], registry=registry)):
            with self.assertRaises(sequential_savi.BannedEstimatorError):
                check()

    def test_zdr_refusal_is_opaque_and_precedes_quarantine(self):
        refused = _trace(tenant="private-tenant", payload="private-turn", zdr_enabled=True)
        events = []
        controller = stage.StageController(refusal_sink=events)
        with self.assertRaises(stage.FlywheelError) as caught:
            controller.prepare_stage_job([_trace(), refused, _trace()], train_harness=self.spec,
                                         production_harness=replace(self.spec, tokenizer_id="other"))
        self.assertEqual(caught.exception.code, "E_ZDR_TRACE_REFUSED")
        self.assertEqual(events, [{"code": "E_ZDR_TRACE_REFUSED", "trace_digest": _digest(refused)}])
        self.assertEqual(controller.quarantine, ())
        for text in ("private-tenant", "private-turn"):
            self.assertNotIn(text, repr(vars(controller)))
            self.assertNotIn(text, str(caught.exception))
        with self.assertRaises(stage.FlywheelError) as caught:
            stage.ingest_trace(refused)
        self.assertEqual(caught.exception.code, stage.E_ZDR_TRACE_REFUSED)

    def test_intake_requires_explicit_booleans_and_reports_each_refusal(self):
        events = []
        bad = [{}, {"zdr_enabled": False}, {"training_opt_in": True}, _trace(training_opt_in=False),
               _trace(training_opt_in=1), _trace(zdr_enabled=0)]
        with self.assertRaises(stage.FlywheelError) as caught:
            stage.filter_zdr_intake([_trace(), *bad], refusal_sink=events.append)
        self.assertEqual(caught.exception.code, stage.E_ZDR_TRACE_REFUSED)
        self.assertEqual(events, [{"code": stage.E_ZDR_TRACE_REFUSED, "trace_digest": _digest(t)} for t in bad])
        self.assertEqual(stage.filter_zdr_intake([_trace()]), (_trace(),))

    def test_replay_cannot_bypass_tenant_intake(self):
        for row in (_trace(domain="a", zdr_enabled=True), {"domain": "a", "tenant_id": "private"}):
            events = []
            with self.assertRaises(stage.FlywheelError) as caught:
                stage.build_epoch_batch([_trace()] * 8, [row, {"domain": "b"}], refusal_sink=events)
            self.assertEqual(caught.exception.code, stage.E_ZDR_TRACE_REFUSED)
            self.assertEqual(events, [{"code": stage.E_ZDR_TRACE_REFUSED, "trace_digest": _digest(row)}])

    def test_malformed_private_rows_are_opaque_and_never_quarantined(self):
        marker = "private-person@example.invalid"
        token = "secret-test-value"
        loop = []
        loop.append(loop)
        records = []
        controller = stage.StageController(refusal_sink=records)
        wrong = replace(self.spec, tokenizer_id="different")
        for value in (float("nan"), float("inf"), -float("inf"), object(), loop, {None: token, 1: 2}):
            for policy in (dict(training_opt_in=1), dict(zdr_enabled=0), dict(zdr_enabled=True), {}):
                row = _trace(payload={marker: [token, value]}, **policy)
                with self.assertRaises(stage.FlywheelError) as caught:
                    controller.prepare_stage_job([row], train_harness=wrong, production_harness=self.spec)
                self.assertEqual(caught.exception.code, stage.E_ZDR_TRACE_REFUSED)
                self.assertEqual(controller.quarantine, ())
                self.assertEqual(set(records[-1]), {"code", "trace_digest"})
                self.assertEqual(records[-1]["code"], stage.E_ZDR_TRACE_REFUSED)
                self.assertRegex(records[-1]["trace_digest"], r"^[a-f0-9]{64}$")
                self.assertEqual(records[-1]["trace_digest"], stage._sha256(row))
                for private in (marker, token):
                    self.assertNotIn(private, repr(vars(controller)) + str(caught.exception))
        self.assertEqual(len(records), 24)

    def test_nested_refusal_and_replay_policy(self):
        private = _trace(zdr_enabled=True, note="private-nested")
        events = []
        for row in (_trace(payload=[private]), {"domain": "x", "payload": [private]}):
            with self.assertRaises(stage.FlywheelError) as caught:
                stage.build_epoch_batch([_trace()] * 8, [row, {"domain": "y"}], refusal_sink=events)
            self.assertEqual(caught.exception.code, stage.E_ZDR_TRACE_REFUSED)
            self.assertEqual(events[-1]["trace_digest"], _digest(row))
        self.assertNotIn("private-nested", repr(events))

    def test_accepted_rows_and_replay_have_no_mutable_aliases(self):
        source = _trace(turns=[{"args": [1]}])
        anchor = {"domain": "one", "data": [2]}
        rows = stage.build_epoch_batch([source] * 8, [anchor, {"domain": "two"}])
        rows[0]["turns"][0]["args"].append(3)
        rows[-2]["data"].clear()
        stage.mask_error_turns(source["turns"])[0]["args"].clear()
        self.assertEqual(rows[1]["turns"][0]["args"], [1])
        self.assertEqual(source["turns"][0]["args"], [1])
        self.assertEqual(anchor["data"], [2])
        for flag in (True, False):
            with self.assertRaises(stage.FlywheelError):
                stage.build_epoch_batch([source] * 8, [anchor, {"domain": "two"}], anchor_fraction=flag)

    def test_concurrent_intake_isolates_quarantine_and_refusals(self):
        events = []
        controller = stage.StageController(refusal_sink=events)
        other = replace(self.spec, tokenizer_id="different")
        start = threading.Barrier(8, timeout=30)

        def submit(i):
            start.wait()
            with self.assertRaises(stage.FlywheelError) as caught:
                controller.prepare_stage_job([_trace(index=i, zdr_enabled=bool(i % 2))],
                                             train_harness=other, production_harness=self.spec)
            return caught.exception.code

        with ThreadPoolExecutor(8) as pool:
            codes = list(pool.map(submit, range(16)))
        self.assertEqual(codes, [stage.E_FLYWHEEL_HARNESS_MISMATCH, stage.E_ZDR_TRACE_REFUSED] * 8)
        self.assertCountEqual([r.batch_digest for r in controller.quarantine],
                              [_digest([_trace(index=i)]) for i in range(0, 16, 2)])
        self.assertCountEqual([r["trace_digest"] for r in events],
                              [_digest(_trace(index=i, zdr_enabled=True)) for i in range(1, 16, 2)])

    def test_stage_boundaries_and_guidance(self):
        self.assertIsNone(stage.select_stage(99))
        for volume in (100, 999):
            decision = stage.select_stage(volume)
            self.assertEqual((decision.stage, decision.algorithm), ("S1", "RFT"))
        for volume in (1_000, 9_999):
            decision = stage.select_stage(volume, prefer_cispo=True, is_moe_student=True)
            self.assertEqual((decision.stage, decision.algorithm), ("S2", "counterfactual forks"))
            self.assertEqual(decision.guidance, ("FPA", "LUFFY"))
        decision = stage.select_stage(10_000)
        self.assertEqual((decision.stage, decision.algorithm), ("S3", "OAPL"))
        self.assertIn("async", decision.guidance)
        self.assertGreater(decision.max_policy_lag_steps, 400)
        self.assertEqual(decision.rollout_efficiency_factor, 3.0)
        cispo = stage.select_stage(10_000, prefer_cispo=True)
        self.assertEqual((cispo.algorithm, cispo.guidance), ("CISPO", ("CIS", "Proximal KL")))
        for prefer in (False, True):
            self.assertEqual(stage.select_stage(12_000, prefer_cispo=prefer, is_moe_student=True).algorithm, "GSPO")

    def test_loss_mask_requires_binary_snapshot(self):
        class SnapshotOnly(dict):
            def get(self, *args):
                raise AssertionError("read before copying")

        for turns in (None, 1, "", b"", bytearray(), [None], [("flag", True)]):
            self.assertRaises(ValueError, stage.mask_error_turns, turns)
        for key, invalid in (("loss_mask", (True, False, 1.0, 2, -1, "1", None)),
                             ("errored", (1, 0, "false", None)), ("reverted", (1, 0, "true", None))):
            for value in invalid:
                row = {"errored": True, key: value}
                with self.subTest(row=row):
                    self.assertRaises(ValueError, stage.mask_error_turns, [row])
        source = SnapshotOnly(reverted=True, loss_mask=1, nested=[1])
        row, = stage.mask_error_turns(iter([source]))
        source["nested"].clear()
        self.assertEqual(row, {"reverted": True, "loss_mask": 0, "nested": [1]})

    def test_rft_loss_mask_and_job_preparation(self):
        turns = [{}, {"errored": True}, {"reverted": True, "loss_mask": 1}, {"loss_mask": 0}]
        controller = stage.StageController()
        batch = [_trace(turns=turns)]
        self.assertIsNone(controller.prepare_stage_job(batch, **self.locks))
        anchors = [{"domain": str(i % 2), "turns": turns} for i in range(15)]
        job = controller.prepare_stage_job(batch * 85, **self.locks, anchors=iter(anchors), anchor_fraction=0.15)
        self.assertEqual(len(job.traces), 100)
        self.assertEqual(job.traces[-1]["turns"][1]["loss_mask"], 0)
        self.assertEqual(job.decision, stage.select_stage(100))
        self.assertEqual(job.harness_digest, stage.compute_harness_digest(self.spec))
        self.assertEqual([t["loss_mask"] for t in job.traces[0]["turns"]], [1, 0, 0, 0])
        self.assertNotIn("loss_mask", turns[1])
        self.assertEqual(turns[2]["loss_mask"], 1)
        other = controller.prepare_stage_job(batch * 850, **self.locks, anchors=anchors * 10, trace_volume=1000)
        self.assertEqual(other.decision.stage, "S2")
        self.assertEqual(other.traces, tuple(batch * 850 + anchors * 10))

    def test_stage_volume_cannot_exceed_admitted_rows(self):
        prepare = stage.StageController().prepare_stage_job
        for volume in (2, 10000, -1):
            with self.assertRaisesRegex(ValueError, "trace_volume cannot exceed batch size"):
                prepare([_trace()], **self.locks, trace_volume=volume)
        for volume in (True, 1.0, "1"):
            self.assertRaises(TypeError, prepare, [_trace()], **self.locks, trace_volume=volume)

    def test_active_job_requires_validated_replay(self):
        prepare = stage.StageController().prepare_stage_job
        anchors = [{"domain": str(i % 2)} for i in range(15)]
        for count, kwargs in ((100, {}), (85, dict(anchors=anchors, anchor_fraction=0.20)),
                              (86, dict(anchors=anchors[:14])), (85, dict(anchors=anchors[:1] * 15))):
            with self.assertRaisesRegex(stage.FlywheelError, stage.E_FLYWHEEL_ANCHOR_FLOOR):
                prepare([_trace()] * count, **self.locks, **kwargs)
        anchors[0].update(_trace(zdr_enabled=True))
        with self.assertRaisesRegex(stage.FlywheelError, stage.E_ZDR_TRACE_REFUSED):
            prepare([_trace()] * 85, **self.locks, anchors=anchors)

    def test_blake3_known_answers(self):
        vectors = (
            (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
            (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"),
            (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
            (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
            (3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3"),
        )
        for length, expected in vectors:
            with self.subTest(length=length):
                data = bytes(i % 251 for i in range(length))
                self.assertEqual(stage._blake3_python(data).hex(), expected)

    def test_harness_canonical_identity_and_dispatch(self):
        with self.assertRaises(FrozenInstanceError):
            self.spec.tokenizer_id = "other"
        mapping = dict(reversed(list(vars(self.spec).items())))
        raw = canonical(mapping)
        digest = stage.compute_harness_digest(self.spec)
        self.assertEqual(digest, stage._blake3_python(raw).hex())
        self.assertEqual(digest, stage.compute_harness_digest(mapping | {"ignored": 1}))
        for key in mapping:
            changed = mapping | {key: [] if key == "tool_schemas" else "other"}
            self.assertNotEqual(digest, stage.compute_harness_digest(changed))
        dispatch = Mock()

        def resolve(name):
            return dispatch(name) if name == "blake3_hash" else _native_dispatch.impl(name)

        # Forced dispatch mode belongs to this stage only. Canonicalization may
        # independently resolve its own native implementation.
        with patch.object(stage, "_native_dispatch", impl=resolve,
                          NativeDispatchError=_native_dispatch.NativeDispatchError) as backend:
            dispatch.return_value.return_value = b"x" * 32
            self.assertEqual(stage.compute_harness_digest(self.spec), "78" * 32)
            dispatch.assert_called_once_with("blake3_hash")
            dispatch.return_value.assert_called_once_with(raw)
            dispatch.return_value.side_effect = _native_dispatch.NativeDispatchError("E_NATIVE_REQUIRED")
            backend.dispatch_mode.return_value = "auto"
            self.assertEqual(stage.compute_harness_digest(self.spec), digest)
            backend.dispatch_mode.return_value = "1"
            with self.assertRaises(_native_dispatch.NativeDispatchError) as caught:
                stage.compute_harness_digest(self.spec)
            self.assertIs(caught.exception, dispatch.return_value.side_effect)
            dispatch.return_value.side_effect = _native_dispatch.NativeDispatchError("E_ALLOC_BOUND")
            with self.assertRaises(_native_dispatch.NativeDispatchError):
                stage.compute_harness_digest(self.spec)


if __name__ == "__main__":
    unittest.main()
