"""Hardening and performance regression tests for W3.2b supervisory controls."""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import threading
import time
import unittest
from unittest import mock

from recursion_core.approvals import principal_registry
from recursion_core.events import split_plane
from recursion_core.gui.agent_stories import (
    AgentStoryError, AgentStoryFeed, QuietWindowScheduler, validate_story,
)
from recursion_core.gui.jhm3_monitor import (
    Jhm3Monitor, Jhm3MonitorError, build_plane_b_envelope,
)
from recursion_core.gui.supervisory_rungs import (
    SupervisoryRungController, SupervisoryRungError,
)
from recursion_core.gui.workspace_bridge import BadInput, WorkspaceBridge
from recursion_core.plugin_security import signing


def _digest_story(idx: int = 0, **changes) -> dict:
    base = {
        "id": f"st_{idx:016x}", "project_id": "alpha", "author_principal": "agent:builder",
        "created_at_ms": idx, "ring_state": "unseen", "archetype": "digest_list",
        "body": {"items": [{"event_id": f"e{j}", "label": f"Step {j}"} for j in range(3)]},
    }
    return {**base, **changes}


def _decision_story(idx: int = 1, *, author: str = "agent:builder", gate_kind: str | None = None) -> dict:
    options = [
        {
            "option_id": name, "params_digest": "sha256:" + digit * 64,
            "gain": [{"kind": "tests_delta", "value": tests, "source_event_id": "a1"}],
            "cost": [{"kind": "files_touched", "value": files, "source_event_id": "a2"}],
        }
        for name, digit, tests, files in (("apply", "1", 3, 2), ("keep", "2", 0, 0))
    ]
    body: dict = {"effect_card_ref": f"card-{idx}", "options": options}
    if gate_kind is not None:
        body["gate"] = {"kind": gate_kind}
        if gate_kind in ("security", "merge"):
            body["narration"] = {"policy": "redacted"}
    return {
        "id": f"st_{idx:016x}", "project_id": "alpha", "author_principal": author,
        "created_at_ms": idx, "ring_state": "needs_you", "blocking_decision_ref": f"decision-{idx}",
        "archetype": "conflict_overlap_decision", "body": body,
    }


def _verdict_metrics(**changes) -> dict:
    base = dict(
        merged_changes=100, surviving_changes=98, changed_lines=1000, rework_lines=20,
        reviewed=1000, injected=30, detected=30, operator_alarms_per_hr=6.0,
        agent_escalations_per_hr=(0.1, 0.1), agents_active=2,
    )
    return {**base, **changes}


class Jhm3DosAndSingleLcbTests(unittest.TestCase):
    def test_huge_canary_counts_refused_fast_and_cap_enforced(self):
        events = []
        bridge = WorkspaceBridge(None, on_plane_b=events.append)
        for bad in (
            {"reviewed": 30_000_000, "injected": 1_000_001, "detected": 900_000},
            {"reviewed": 1_000_001, "injected": 30_000, "detected": 30_000},
            {"reviewed": 3_000_000_000, "injected": 100_000_000, "detected": 90_000_000},
            {"reviewed": 500_000, "injected": 10_001, "detected": 10_001, "canary_outcomes": [1] * 10_001},
            {"agent_escalations_per_hr": [0.0] * 1025},
        ):
            with self.subTest(bad=bad):
                t0 = time.perf_counter()
                with self.assertRaises(BadInput) as caught:
                    bridge.dispatch("supervisory.jhm3.verdict", _verdict_metrics(**bad))
                self.assertEqual(caught.exception.code, "E_PERF_EFFECT_CARD")
                self.assertLess((time.perf_counter() - t0) * 1000, 500.0)
                self.assertEqual(events[-1]["code"], "E_PERF_EFFECT_CARD")
        with self.assertRaises(ValueError):
            split_plane.anytime_bernoulli_lcb(1_000_001, 1_000_001)
        with self.assertRaises(ValueError):
            split_plane.anytime_bernoulli_lcb(10_001, 10_001, outcomes=(1,) * 10_001)

        # Oversized sized sequence rejects with zero element reads; unbounded generator stops at cap + 1.
        reads = [0]

        class CountingSeq:
            def __len__(self):
                return 20_000

            def __iter__(self):
                for _ in range(20_000):
                    reads[0] += 1
                    yield 1

        with self.assertRaises(ValueError):
            split_plane.anytime_bernoulli_lcb(20_000, 20_000, outcomes=CountingSeq())
        self.assertEqual(reads[0], 0)

        gen_reads = [0]

        def infinite_ones():
            while True:
                gen_reads[0] += 1
                yield 1

        with self.assertRaises(ValueError):
            split_plane.anytime_bernoulli_lcb(20_000, 20_000, outcomes=infinite_ones())
        self.assertEqual(gen_reads[0], split_plane.MAX_CANARY_OUTCOMES + 1)

    def test_evaluate_verdict_computes_lcb_only_once(self):
        monitor = Jhm3Monitor()
        expected = split_plane.anytime_bernoulli_lcb(30, 30, alpha=0.05)
        with mock.patch.object(
            split_plane, "anytime_bernoulli_lcb", wraps=split_plane.anytime_bernoulli_lcb
        ) as spy:
            verdict = monitor.evaluate_verdict(**_verdict_metrics())
            self.assertIs(verdict["passed"], True)
            self.assertEqual(verdict["aor_lcb"], expected)
            self.assertEqual(spy.call_count, 1)

            spy.reset_mock()
            bad_rate = monitor.evaluate_verdict(**_verdict_metrics(reviewed=2000))
            self.assertIs(bad_rate["f2"], False)
            self.assertEqual(bad_rate["aor_lcb"], expected)
            self.assertEqual(spy.call_count, 1)


class StorySnapshotPerformanceAndIsolationTests(unittest.TestCase):
    def test_fast_snapshot_preserves_deep_immutability_across_archetypes(self):
        line = b"source line"
        quote_digest = "sha256:" + hashlib.sha256(line).hexdigest()
        feed = AgentStoryFeed()
        stories = [
            _digest_story(1, synthesis_links=[{"to_project_id": "beta", "basis_event_id": "a1",
                                               "target_basis_event_id": "b1"}],
                          helpers=[{"helper_id": "h1", "fate": "used"}]),
            {"id": "st_0000000000000002", "project_id": "alpha", "author_principal": "agent:builder",
             "created_at_ms": 2, "ring_state": "unseen", "archetype": "live_progress",
             "body": {"done": 2, "total": 5, "unit": "tests"}},
            {"id": "st_0000000000000003", "project_id": "alpha", "author_principal": "agent:builder",
             "created_at_ms": 3, "ring_state": "eureka", "archetype": "evidence_converge_eureka",
             "body": {"finding_ref": "f1", "sources": [{"span_ref": "s1"}]}},
            {"id": "st_0000000000000004", "project_id": "alpha", "author_principal": "agent:builder",
             "created_at_ms": 4, "ring_state": "unseen", "archetype": "source_quote_in_place",
             "body": {"source_ref": "a.py", "line_start": 1, "line_end": 1, "quote_digest": quote_digest}},
            _decision_story(5, gate_kind="merge"),
            {"id": "st_0000000000000006", "project_id": "alpha", "author_principal": "agent:builder",
             "created_at_ms": 6, "ring_state": "unseen", "archetype": "verify_check",
             "body": {"check_id": "c1", "predicate_ref": "p1", "result": "pass"}},
        ]
        for s in stories:
            feed.publish(s, convergence_records={"f1"}, project_events={"alpha": {"a1"}, "beta": {"b1"}},
                         source_reader=lambda *_: line)
        baseline = deepcopy(feed.stories)
        snap = feed.stories
        snap[0]["body"]["items"][0]["label"] = "mutated"
        snap[0]["body"]["items"].clear()
        snap[0]["synthesis_links"][0]["to_project_id"] = "mutated"
        snap[0]["helpers"][0]["fate"] = "skipped"
        snap[1]["body"]["done"] = 999
        snap[2]["body"]["sources"][0]["span_ref"] = "mutated"
        snap[3]["body"]["line_end"] = 99
        snap[4]["body"]["options"][0]["gain"][0]["value"] = 999
        snap[4]["body"]["gate"]["kind"] = "other"
        snap[5]["body"]["result"] = "fail"
        self.assertEqual(feed.stories, baseline)

        # Direct AgentStoryFeed.pin rejects mutable non-bool values.
        with self.assertRaises(AgentStoryError) as caught:
            feed.pin(stories[0]["id"], {"flags": []})
        self.assertEqual(caught.exception.code, "E_STORY_STATE_UNBOUND")

        # Malformed nested gate.kind is rejected at story publication time.
        bad_gate = _decision_story(7)
        bad_gate["body"]["gate"] = {"kind": []}
        with self.assertRaises(AgentStoryError) as caught:
            validate_story(bad_gate)
        self.assertEqual(caught.exception.code, "E_CARD_UNSOURCED_FIELD")

    def test_512_mixed_story_snapshot_completes_quickly(self):
        feed = AgentStoryFeed()
        for i in range(448):
            feed.publish(_digest_story(i))
        for i in range(448, 512):
            feed.publish(_decision_story(i))
        _ = feed.stories
        samples = []
        for _ in range(5):
            t0 = time.perf_counter()
            out = feed.stories
            samples.append((time.perf_counter() - t0) * 1000)
            self.assertEqual(len(out), 512)
        median_ms = sorted(samples)[len(samples) // 2]
        self.assertLess(median_ms, 50.0)


class ConcurrencyAndDeadlockTests(unittest.TestCase):
    def test_concurrent_card_visible_and_signed_approvals_have_zero_timestamp_races(self):
        bridge = WorkspaceBridge(None, signoff_verifier=lambda *a: True)
        workers, rounds = 8, 60
        for tid in range(workers):
            bridge._principals.register_human(f"human:u{tid}", f"{chr(65 + tid)}" * 42 + "A")
        digest_b = "sha256:" + "b" * 64
        barrier = threading.Barrier(workers, timeout=10)
        errors, approved = [], []
        lock = threading.Lock()

        def worker(tid: int):
            pid = "human:u0" if tid < 4 else f"human:u{tid}"
            barrier.wait()
            for i in range(rounds):
                cd = f"sha256:{tid:02x}{i:062x}"
                card = dict(principal_id=pid, card_digest=cd, params_digest=digest_b)
                try:
                    bridge.dispatch("supervisory.card.visible", card)
                    if (tid in (0, 1) and i == 10) or (tid >= 4 and i in (10, 20)):
                        res = bridge.dispatch("supervisory.card.decide", dict(
                            card, decision="approve", dwell_ms=1, sig_b64u="A" * 86,
                            nonce=f"n-{tid}-{i}", user_presence_attested=True,
                        ))
                        with lock:
                            approved.append(res["state"])
                except BadInput as exc:
                    with lock:
                        errors.append(exc.code)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(worker, range(workers)))
        self.assertEqual(errors, [])
        self.assertEqual(len(approved), 10)
        self.assertTrue(all(s == "ARMED" for s in approved))

    def test_reentrant_signed_deny_never_deadlocks_for_bridge_or_direct_composition(self):
        events, nested_results = [], []
        now = 100.0
        registry = principal_registry.PrincipalRegistry()
        registry.register_human("human:reader", "A" * 43)
        digest = "sha256:" + "a" * 64

        def reentrant_listener(event):
            events.append(event)
            self.assertFalse(registry._lock.locked())
            self.assertFalse(registry._consume_lock.locked())
            self.assertIsNotNone(registry.get_human("human:reader"))
            if event["code"] == "E_HEM05_REREAD_REQUIRED":
                res = bridge.dispatch("supervisory.card.decide", dict(
                    principal_id="human:reader", card_digest=digest, params_digest=digest,
                    decision="deny", sig_b64u="A" * 86, nonce=f"nested-deny-{len(nested_results)}",
                    user_presence_attested=True,
                ))
                nested_results.append(res)

        bridge = WorkspaceBridge(
            None, clock=lambda: now, principals=registry,
            on_plane_b=reentrant_listener, signoff_verifier=lambda *a: True,
        )
        req = dict(
            principal_id="human:reader", card_digest=digest, params_digest=digest,
            decision="approve", dwell_ms=1, sig_b64u="A" * 86, nonce="outer-approve-1",
            user_presence_attested=True,
        )
        done = threading.Event()
        caught_codes = []

        def run_bridge():
            try:
                bridge.dispatch("supervisory.card.decide", req)
            except BadInput as exc:
                caught_codes.append(exc.code)
            finally:
                done.set()

        t = threading.Thread(target=run_bridge)
        t.start()
        self.assertTrue(done.wait(timeout=3.0), "bridge reentrant signed deny deadlocked")
        t.join(timeout=1.0)
        self.assertEqual(caught_codes, ["E_HEM05_REREAD_REQUIRED"])
        self.assertEqual(len(nested_results), 1)

        # Direct verify_human_signoff composition with before_commit calling bridge.dispatch also avoids deadlock.
        bridge.dispatch("supervisory.card.visible", dict(
            principal_id="human:reader", card_digest=digest, params_digest=digest,
        ))
        now = 99.0
        done2 = threading.Event()
        direct_codes = []

        def run_direct():
            try:
                registry.verify_human_signoff(
                    principal_id="human:reader", card_digest=digest, params_digest=digest,
                    decision="deny", sig_b64u="A" * 86, nonce="direct-1", user_presence_attested=True,
                    now_ms=99_000, verifier=lambda *a: True,
                    before_commit=lambda: bridge.dispatch("supervisory.card.visible", dict(
                        principal_id="human:reader", card_digest=digest, params_digest=digest,
                    )),
                )
            except BadInput as exc:
                direct_codes.append(exc.code)
            finally:
                done2.set()

        t2 = threading.Thread(target=run_direct)
        t2.start()
        self.assertTrue(done2.wait(timeout=3.0), "direct before_commit reentrant signed deny deadlocked")
        t2.join(timeout=1.0)
        self.assertEqual(direct_codes, ["E_HEM05_REREAD_REQUIRED"])
        self.assertEqual(len(nested_results), 2)

        # Listener exception during refusal callback must never mask the original HEM05 refusal.
        def exploding_listener(event):
            raise TypeError("listener broke")

        b_err = WorkspaceBridge(None, on_plane_b=exploding_listener, signoff_verifier=lambda *a: True)
        b_err._principals.register_human("human:reader", "A" * 43)
        with self.assertRaises(BadInput) as caught:
            b_err.dispatch("supervisory.card.decide", req)
        self.assertEqual(caught.exception.code, "E_HEM05_REREAD_REQUIRED")

        # Deferred decision audit inside before_commit resists cross-thread premature drain until lock exit.
        audit_nested, audit_seqs = [], []
        a_ready, b_done = threading.Event(), threading.Event()
        reg_aud = principal_registry.PrincipalRegistry()
        reg_aud.register_human("human:reader", "A" * 43)

        def audit_reenter(event):
            if event["code"] != "E_CARD_DECIDED":
                return
            audit_seqs.append(event["seq"])
            self.assertFalse(reg_aud._consume_lock.locked())
            if event["seq"] == 1:
                audit_nested.append(b_aud.dispatch("supervisory.card.decide", dict(
                    principal_id="human:reader", card_digest=digest, params_digest=digest,
                    decision="deny", sig_b64u="A" * 86, nonce="audit-nested-2", user_presence_attested=True,
                )))

        b_aud = WorkspaceBridge(
            None, clock=lambda: 100.0, principals=reg_aud, on_plane_b=audit_reenter,
            signoff_verifier=lambda *a: True, audit_decisions=True,
        )

        def outer_before_commit():
            r_in = b_aud.dispatch("supervisory.card.decide", dict(
                principal_id="human:reader", card_digest=digest, params_digest=digest, decision="deny",
            ))
            self.assertIs(r_in.get("audit_delivery_pending"), True)
            a_ready.set()
            self.assertTrue(b_done.wait(timeout=3.0))

        done3 = threading.Event()
        t3 = threading.Thread(target=lambda: (
            reg_aud.verify_human_signoff(
                principal_id="human:reader", card_digest=digest, params_digest=digest,
                decision="deny", sig_b64u="A" * 86, nonce="audit-outer-1", user_presence_attested=True,
                now_ms=100_000, verifier=lambda *a: True, before_commit=outer_before_commit,
            ),
            done3.set(),
        ))
        t3.start()
        self.assertTrue(a_ready.wait(timeout=3.0))
        r_peer = b_aud.dispatch("supervisory.card.decide", dict(
            principal_id="human:reader", card_digest=digest, params_digest=digest, decision="deny",
        ))
        self.assertIs(r_peer.get("audit_delivery_pending"), True)
        self.assertEqual(audit_seqs, [])
        b_done.set()
        self.assertTrue(done3.wait(timeout=3.0), "deferred decision audit callback deadlocked")
        t3.join(timeout=1.0)
        self.assertEqual(len(audit_nested), 1)
        self.assertEqual(audit_nested[0]["decision"], "deny")
        self.assertEqual(audit_seqs, [1, 2, 3])
        self.assertFalse(b_aud._audit_draining)
        self.assertEqual((len(b_aud._audit_queue), b_aud._audit_pending), (0, {}))

    def test_principal_registry_prunes_expired_nonces_and_scales_linearly(self):
        registry = principal_registry.PrincipalRegistry()
        registry.register_human("human:reader", "A" * 43)
        common = dict(
            principal_id="human:reader", card_digest="sha256:" + "a" * 64,
            decision="approve", sig_b64u="A" * 86, user_presence_attested=True,
            verifier=lambda *a: True,
        )
        for i in range(40):
            registry.verify_human_signoff(nonce=f"old-{i}", issued_at_ms=100, ttl_ms=10, now_ms=105, **common)
        self.assertEqual(len(registry._consumed_signoffs), 40)
        registry.verify_human_signoff(nonce="fresh", issued_at_ms=200, ttl_ms=100, now_ms=200, **common)
        self.assertEqual(len(registry._consumed_signoffs), 1)
        with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
            registry.verify_human_signoff(nonce="old-0", issued_at_ms=100, ttl_ms=10, now_ms=105, **common)
        self.assertEqual(caught.exception.code, "E_CARD_AGENT_APPROVER")

        with self.assertRaisesRegex(OSError, "disk full"):
            registry.verify_human_signoff(
                nonce="io-fail", issued_at_ms=200, ttl_ms=100, now_ms=200,
                before_commit=lambda: (_ for _ in ()).throw(OSError("disk full")), **common,
            )
        self.assertEqual(len(registry._consumed_signoffs), 1)

        fast_reg = principal_registry.PrincipalRegistry()
        t0 = time.perf_counter()
        for i in range(2048):
            ok, _ = fast_reg._consume(str(i), 1000, 301000)
            self.assertTrue(ok)
        self.assertLess((time.perf_counter() - t0) * 1000, 250.0)

    def test_audit_delivery_ordering_abort_release_and_error_attribution(self):
        # Failing audit callback reports delivery failure on the committed reply rather than BadInput.
        def failing_sink(event):
            if event["code"] == "E_CARD_DECIDED":
                raise TypeError("sink failed")

        bridge = WorkspaceBridge(
            None, on_plane_b=failing_sink, signoff_verifier=lambda *a: True, audit_decisions=True,
        )
        bridge._principals.register_human("human:reader", "A" * 43)
        story = _decision_story(1)
        bridge.dispatch("supervisory.story.publish", {"story": story})
        digest = "sha256:" + "a" * 64
        card = dict(principal_id="human:reader", card_digest=digest, params_digest=digest)
        bridge.dispatch("supervisory.card.visible", card)
        res = bridge.dispatch("supervisory.card.decide", dict(
            card, decision="approve", story_id=story["id"], card_id="card-1", decision_id="decision-1",
            dwell_ms=1, sig_b64u="A" * 86, nonce="sink-1", user_presence_attested=True,
        ))
        self.assertEqual((res["code"], res["story_resolved"], res["audit_delivery_failed"], res["audit_error"]),
                         ("ok", True, True, "TypeError"))

        # Concurrent delivery stays strictly ordered, attributes errors per sequence, and releases behind failures.
        delivered = []
        seq1_paused = threading.Event()
        seq1_resume = threading.Event()

        def sink_per_seq(event):
            if event["code"] != "E_CARD_DECIDED":
                return
            delivered.append(event["seq"])
            if event["seq"] == 2:
                raise TypeError("seq 2 sink error")

        b2 = WorkspaceBridge(
            None, clock=lambda: 100.0, on_plane_b=sink_per_seq,
            signoff_verifier=lambda *a: True, audit_decisions=True,
        )
        b2._principals.register_human("human:reader", "A" * 43)
        orig_resolve = b2._stories.resolve_decision_ids
        call_num = [0]

        def gate_first(*a, **kw):
            call_num[0] += 1
            if call_num[0] == 1:
                seq1_paused.set()
                seq1_resume.wait(timeout=3.0)
            return orig_resolve(*a, **kw)

        b2._stories.resolve_decision_ids = gate_first
        r1_box = []
        t1 = threading.Thread(target=lambda: r1_box.append(
            b2.dispatch("supervisory.card.decide", dict(card, decision="deny"))
        ))
        t1.start()
        self.assertTrue(seq1_paused.wait(timeout=3.0))
        r2 = b2.dispatch("supervisory.card.decide", dict(card, decision="deny"))
        self.assertIs(r2.get("audit_delivery_pending"), True)
        seq1_resume.set()
        t1.join(timeout=3.0)
        self.assertNotIn("audit_delivery_failed", r1_box[0])
        self.assertEqual([e["seq"] for e in b2._decision_audit], [1, 2])
        self.assertEqual(delivered, [1, 2])

        # A failing signed transaction releasing a subsequent committed audit must deliver that audit externally.
        delivered_after_fail = []
        b3 = WorkspaceBridge(
            None, clock=lambda: 100.0, on_plane_b=delivered_after_fail.append,
            signoff_verifier=lambda *a: True, audit_decisions=True,
        )
        b3._principals.register_human("human:reader", "A" * 43)
        orig_consume = b3._principals._consume
        tx_paused = threading.Event()
        tx_resume = threading.Event()

        def failing_consume(key, now, expiry, before_commit=None):
            if before_commit is not None:
                before_commit()
            tx_paused.set()
            tx_resume.wait(timeout=3.0)
            return False, None

        b3._principals._consume = failing_consume
        t_fail = threading.Thread(target=lambda: self._swallow_bad_input(
            lambda: b3.dispatch("supervisory.card.decide", dict(
                card, decision="deny", sig_b64u="A" * 86, nonce="abort-1", user_presence_attested=True,
            ))
        ))
        t_fail.start()
        self.assertTrue(tx_paused.wait(timeout=3.0))
        b3._principals._consume = orig_consume
        b3.dispatch("supervisory.card.decide", dict(card, decision="deny"))
        tx_resume.set()
        t_fail.join(timeout=3.0)
        decided = [e for e in delivered_after_fail if e["code"] == "E_CARD_DECIDED"]
        self.assertEqual([e["seq"] for e in decided], [2])
        self.assertFalse(b3._audit_draining)
        self.assertEqual(len(b3._audit_queue), 0)

        # Heavy concurrent audit delivery never strands queued items on drain shutdown.
        stress_delivered = []
        b4 = WorkspaceBridge(
            None, clock=lambda: 100.0, on_plane_b=stress_delivered.append,
            signoff_verifier=lambda *a: True, audit_decisions=True,
        )
        b4._principals.register_human("human:reader", "A" * 43)
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda _: b4.dispatch("supervisory.card.decide", dict(card, decision="deny")), range(120)))
        seqs = [e["seq"] for e in stress_delivered if e["code"] == "E_CARD_DECIDED"]
        self.assertEqual(seqs, list(range(1, 121)))
        self.assertFalse(b4._audit_draining)
        self.assertEqual(len(b4._audit_queue), 0)

        # CancelledError in a listener drains remaining ready audits before propagating cancellation.
        import asyncio
        cancel_seen, cancelled = [], []
        seq1_entered, seq2_queued = threading.Event(), threading.Event()

        def cancel_sink(event):
            if event["code"] != "E_CARD_DECIDED":
                return
            cancel_seen.append(event["seq"])
            if event["seq"] == 1:
                seq1_entered.set()
                seq2_queued.wait(timeout=3.0)
                raise asyncio.CancelledError("listener cancelled")

        b5 = WorkspaceBridge(
            None, clock=lambda: 100.0, on_plane_b=cancel_sink,
            signoff_verifier=lambda *a: True, audit_decisions=True,
        )
        b5._principals.register_human("human:reader", "A" * 43)

        def run_cancel_first():
            try:
                b5.dispatch("supervisory.card.decide", dict(card, decision="deny"))
            except asyncio.CancelledError as exc:
                cancelled.append(exc)

        t_cancel = threading.Thread(target=run_cancel_first)
        t_cancel.start()
        self.assertTrue(seq1_entered.wait(timeout=3.0))
        r_seq2 = b5.dispatch("supervisory.card.decide", dict(
            card, decision="deny", sig_b64u="A" * 86, nonce="cancel-seq-2", user_presence_attested=True,
        ))
        self.assertIs(r_seq2.get("audit_delivery_pending"), True)
        seq2_queued.set()
        t_cancel.join(timeout=3.0)
        self.assertEqual((len(cancelled), cancel_seen, b5._audit_draining, len(b5._audit_queue), b5._audit_pending),
                         (1, [1, 2], False, 0, {}))

        # Deferred callbacks all drain on BaseException without masking an active transaction failure.
        for idx, (cb_exc, tx_fail, want_exc) in enumerate((
            (asyncio.CancelledError, False, asyncio.CancelledError),
            (asyncio.CancelledError, True, OSError),
            (KeyboardInterrupt, False, KeyboardInterrupt),
        )):
            multi_seen, reg_m = [], principal_registry.PrincipalRegistry()
            reg_m.register_human("human:reader", "A" * 43)

            def multi_sink(event, seen=multi_seen, exc_cls=cb_exc):
                if event["code"] != "E_CARD_DECIDED": return
                seen.append(event["seq"])
                if event["seq"] == 1: raise exc_cls("deferred-stop")

            b6 = WorkspaceBridge(None, clock=lambda: 100.0, principals=reg_m, on_plane_b=multi_sink,
                                 signoff_verifier=lambda *a: True, audit_decisions=True)

            def multi_bc(ws=b6, fail=tx_fail):
                ws.dispatch("supervisory.card.decide", dict(card, decision="deny"))
                ws.dispatch("supervisory.card.decide", dict(card, decision="deny"))
                if fail: raise OSError("tx failed")

            with self.assertRaises(want_exc):
                reg_m.verify_human_signoff(
                    principal_id="human:reader", card_digest=digest, params_digest=digest,
                    decision="deny", sig_b64u="A" * 86, nonce=f"multi-defer-{idx}",
                    user_presence_attested=True, now_ms=100_000, verifier=lambda *a: True, before_commit=multi_bc,
                )
            b6.dispatch("supervisory.card.decide", dict(card, decision="deny"))
            self.assertEqual((multi_seen, b6._audit_draining, len(b6._audit_queue), b6._audit_pending),
                             ([1, 2, 3], False, 0, {}))

    @staticmethod
    def _swallow_bad_input(fn):
        try:
            fn()
        except BadInput:
            pass


class SupervisoryControlsHardeningTests(unittest.TestCase):
    def test_story_resolve_blocked_when_humans_configured_and_decision_audit_recorded(self):
        events = []
        bridge = WorkspaceBridge(
            None, on_plane_b=events.append, signoff_verifier=lambda *a: True, audit_decisions=True,
        )
        bridge._principals.register_human("human:reader", "A" * 43)
        story = _decision_story(1)
        bridge.dispatch("supervisory.story.publish", {"story": story})

        with self.assertRaises(BadInput) as caught:
            bridge.dispatch("supervisory.story.resolve", {"story_id": story["id"]})
        self.assertEqual(caught.exception.code, "E_CARD_AGENT_APPROVER")
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["header"], "One thing needs you")

        digest = "sha256:" + "a" * 64
        card = dict(principal_id="human:reader", card_digest=digest, params_digest=digest)
        with self.assertRaises(BadInput) as caught:
            bridge.dispatch("supervisory.card.decide", dict(
                card, decision="deny", signoff={"sig_b64u": "bad", "nonce": "n1", "user_presence_attested": True},
            ))
        self.assertEqual(caught.exception.code, "E_CARD_AGENT_APPROVER")

        bridge.dispatch("supervisory.card.visible", card)
        res = bridge.dispatch("supervisory.card.decide", dict(
            card, decision="approve", story_id=story["id"], card_id="card-1", decision_id="decision-1",
            dwell_ms=1, sig_b64u="A" * 86, nonce="ok-1", user_presence_attested=True,
        ))
        self.assertIs(res["story_resolved"], True)
        self.assertEqual((events[-1]["code"], events[-1]["decision"], events[-1]["signed"]),
                         ("E_CARD_DECIDED", "approve", True))
        deny_res = bridge.dispatch("supervisory.card.decide", dict(card, decision="deny"))
        self.assertEqual(deny_res["decision"], "deny")
        self.assertIs(events[-1]["signed"], False)

    def test_nonfinite_and_future_now_s_rejected_while_weekend_idle_gap_works(self):
        rungs = SupervisoryRungController()
        self.assertEqual(rungs.observe(1, 100.0)["rung"], "R1_chat")
        for bad_now in (float("nan"), float("inf"), -1.0, 1e300):
            with self.subTest(bad_now=bad_now), self.assertRaises(SupervisoryRungError) as caught:
                rungs.observe(5, bad_now)
            self.assertEqual(caught.exception.code, "E_UX_NODE_CAP")
        weekend = 100.0 + 3 * 86_400.0
        self.assertEqual(rungs.observe(5, weekend)["rung"], "R1_chat")
        self.assertEqual(rungs.observe(5, weekend + 120.0)["rung"], "R2_exception_feed")

        sched = QuietWindowScheduler()
        self.assertEqual(sched.enqueue({"id": "b1"}, ui_state={}, now_s=100.0)["state"], "SHOWN")
        self.assertEqual(sched.enqueue({"id": "b2"}, ui_state={}, now_s=101.0)["state"], "SHOWN")
        before_tokens, before_last = sched.tokens, sched._last_s
        for bad_now in (float("nan"), float("inf"), -5.0, 1e300):
            with self.subTest(bad_now=bad_now), self.assertRaises(AgentStoryError) as caught:
                sched.enqueue({"id": "b3"}, ui_state={}, now_s=bad_now)
            self.assertEqual(caught.exception.code, "E_BANNER_QUIET_WINDOW")
        self.assertEqual((sched.tokens, sched._last_s), (before_tokens, before_last))
        self.assertEqual(sched.enqueue({"id": "b-mon"}, ui_state={}, now_s=weekend)["state"], "SHOWN")

        ws = WorkspaceBridge(None, clock=lambda: 100.0)
        for bad_future in (100.1, 3700.0, 4_000_000_000.0):
            with self.assertRaises(BadInput) as caught:
                ws.dispatch("supervisory.observe", {"n_agents": 1, "now_s": bad_future})
            self.assertEqual(caught.exception.code, "E_UX_NODE_CAP")
            with self.assertRaises(BadInput) as caught:
                ws.dispatch("supervisory.quiet.schedule", {"banner": {"id": "f"}, "ui_state": {}, "now_s": bad_future})
            self.assertEqual(caught.exception.code, "E_BANNER_QUIET_WINDOW")
        self.assertEqual(ws.dispatch("supervisory.observe", {"n_agents": 1})["n_agents"], 1)
        self.assertEqual(ws.dispatch("supervisory.quiet.schedule", {"banner": {"id": "ok"}, "ui_state": {}})["state"],
                         "SHOWN")
        live_ws, auto_errs = WorkspaceBridge(None), []

        def auto_obs(i: int):
            try:
                live_ws.dispatch("supervisory.observe", {"n_agents": (i % 5) + 1})
            except BadInput as exc:
                auto_errs.append(exc.code)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(auto_obs, range(80)))
        self.assertEqual(auto_errs, [])

        monitor = Jhm3Monitor()
        monitor.record_alarm(100.0, "alpha", "ok")
        with self.assertRaises(Jhm3MonitorError) as caught:
            monitor.record_alarm(1e300, "alpha", "freeze")
        self.assertEqual(caught.exception.code, "E_UX_ALARM_BUDGET")
        self.assertEqual(monitor.record_alarm(101.0, "alpha", "still-works")["active_count"], 2)

    def test_story_size_cap_registered_author_and_per_author_open_decision_quota(self):
        big = _digest_story(1, body={"items": [{"event_id": "e1", "label": "x" * 20_000}]})
        with self.assertRaises(AgentStoryError) as caught:
            validate_story(big)
        self.assertEqual(caught.exception.code, "E_STORY_STATE_UNBOUND")
        self.assertIn("size limit", caught.exception.detail)

        bridge = WorkspaceBridge(None, max_open_decisions_per_author=3)
        bridge._principals.register_agent("agent:alpha", "A" * 43)
        bridge._principals.register_agent("agent:beta", "B" * 42 + "A")
        with self.assertRaises(BadInput) as caught:
            bridge.dispatch("supervisory.story.publish", {"story": _decision_story(1, author="agent:rogue")})
        self.assertEqual(caught.exception.code, "E_CARD_AGENT_APPROVER")
        for i in range(1, 4):
            bridge.dispatch("supervisory.story.publish", {"story": _decision_story(i, author="agent:alpha")})
        with self.assertRaises(BadInput) as caught:
            bridge.dispatch("supervisory.story.publish", {"story": _decision_story(4, author="agent:alpha")})
        self.assertEqual(caught.exception.code, "E_STORY_STATE_UNBOUND")
        res = bridge.dispatch("supervisory.story.publish", {"story": _decision_story(10, author="agent:beta")})
        self.assertEqual(res["story"]["author_principal"], "agent:beta")

    def test_header_needs_you_validation_retirement_and_delayed_suppression(self):
        bridge = WorkspaceBridge(None, clock=lambda: 10.0)
        # Unhashable story_id and cyclic banner payloads are refused before mutating scheduler state.
        cyclic = []
        cyclic.append(cyclic)
        for bad_banner in (
            {"id": "bad", "blocking": True, "story_id": []},
            {"id": "cyclic", "blocking": True, "extra": cyclic},
        ):
            with self.assertRaises(BadInput) as caught:
                bridge.dispatch("supervisory.quiet.schedule", {"banner": bad_banner, "ui_state": {"typing": True}})
            self.assertEqual(caught.exception.code, "E_BANNER_QUIET_WINDOW")
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["header"], "Nothing needs you")

        # Retiring story A does not remove a banner whose explicit story_id belongs to pending story B.
        story_a, story_b = _decision_story(10), _decision_story(11)
        bridge.dispatch("supervisory.story.publish", {"story": story_a})
        bridge.dispatch("supervisory.story.publish", {"story": story_b})
        bridge.dispatch("supervisory.quiet.schedule", {
            "banner": {"id": story_a["id"], "story_id": story_b["id"], "blocking": True},
            "ui_state": {"typing": True}, "now_s": 1,
        })
        bridge.dispatch("supervisory.story.resolve", {"story_id": story_a["id"]})
        self.assertEqual(len(bridge._quiet_window.header_needs_you), 1)
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["header"], "One thing needs you")
        bridge.dispatch("supervisory.story.resolve", {"story_id": story_b["id"]})

        # Digest-only deny retires matching banners and suppresses delayed banners even after 1,024 evictions.
        digest = "sha256:" + "d" * 64
        story = _decision_story(99)
        story["blocking_decision_ref"] = digest
        bridge._principals.register_human("human:reader", "A" * 43)
        bridge.dispatch("supervisory.story.publish", {"story": story})
        bridge.dispatch("supervisory.quiet.schedule", {
            "banner": {"id": "b3", "story_id": story["id"], "blocking": True},
            "ui_state": {"typing": True}, "now_s": 2,
        })
        bridge.dispatch("supervisory.card.decide", dict(
            principal_id="human:reader", card_digest=digest, params_digest=digest, decision="deny",
        ))
        self.assertEqual(bridge._quiet_window.header_needs_you, [])
        bridge.dispatch("supervisory.quiet.schedule", {
            "banner": {"id": "b3-late", "story_id": story["id"], "blocking": True},
            "ui_state": {"typing": True}, "now_s": 3,
        })
        self.assertEqual(bridge._quiet_window.header_needs_you, [])
        for i in range(100, 1130):
            s = _decision_story(i)
            bridge._stories.publish(s)
            bridge._stories.resolve_decision(s["id"])
        final_snap = bridge.dispatch("supervisory.snapshot", {})
        self.assertEqual((final_snap["header"], final_snap["header_needs_you"]), ("Nothing needs you", []))

    def test_semantic_zoom_refusal_screens_affect_oversize_and_normalized_depth(self):
        class StubSigner:
            def sign(self, message):
                return hashlib.sha512(message).digest()

        envelopes = []
        with mock.patch.object(signing, "signing_backend", return_value=(StubSigner, None)):
            signers = (("agent:supervisor", StubSigner()),)
            controller = SupervisoryRungController(
                initial_rung="R3_semantic_zoom",
                on_plane_b=lambda ev: envelopes.append(build_plane_b_envelope(ev, signers)),
            )
            nested = "s"
            for _ in range(98):
                nested = [nested]
            samples = (
                [{"id": f"n{i}", "mood": "calm"} for i in range(16)],
                [{"id": f"n{i}", "blob": "x" * 20_000} for i in range(16)],
                [{"extra": nested}] + [{} for _ in range(15)],
                [{"extra": OrderedDict(x=nested)}] + [{} for _ in range(15)],
            )
            for idx, nodes in enumerate(samples, start=1):
                with self.assertRaises(SupervisoryRungError) as caught:
                    controller.render_semantic_zoom(nodes)
                self.assertEqual(caught.exception.code, "E_UX_NODE_CAP")
                self.assertEqual(len(envelopes), idx)
                self.assertIs(controller.plane_b_events[-1]["clustered_withheld"], True)
                self.assertNotIn("clustered", controller.plane_b_events[-1])


if __name__ == "__main__":
    unittest.main()
