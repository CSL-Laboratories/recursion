"""The effect barrier: its taxonomy, its default modes, its audit contract, its stop and its threads.

Held here: the default modes and an operator's validated override; the decision for each principal and effect;
that an effect which may run is never returned before the sink took its record (a raising, hung or backed-up sink
denies it); that a stop never waits on a hung sink, sets the latch, wakes every waiting caller and leaves a pending
marker until the sink takes it; that a sink may call ``snapshot`` and ``request_emergency_stop`` without deadlock;
and, with sixteen threads (free-threaded where the runtime is), that the sequence only grows, that nothing is
allowed after the stop and that every allowed effect has its record. Also held: a hold release that does not take
effect is named by an override; one release is in flight at a time; a sink that reads through the barrier is
denied and never fed its own call; and a policy refuses an unhashable setting as a setting. Also held: a
retirement wakes and denies every effect and release still waiting on the sink, never lets one of them run,
names each in an override the sink still takes, and leaves nothing queued behind the audit thread's end marker:
a decision or a stop asked for afterwards is answered at once with no pending record or marker, and a second
retirement adds nothing, held over twenty rounds of racing effects, stops, releases and retirements. Also held:
an override that names a decision the sink was already handed is recorded past a full backlog, and a stop marker
the sink refused is offered again, once ahead of each later record and once more at retirement, so a sink that
recovers takes it, its counts stay true, and a sink that never does is not called in a loop.
"""

from __future__ import annotations

import dataclasses
import statistics
import threading
import time
import unittest

from recursion_core.approvals.soundgate import (
    DEFAULT_AUDIT_TIMEOUT_S, DEFAULT_MAX_PENDING_AUDIT, AuditRecord, BarrierDecision, BarrierMode, EffectClass,
    PrincipalKind, Reason, SoundgateBarrier, SoundgateConfigError, SoundgatePolicy, Verdict,
)

P, E, M, V, R = PrincipalKind, EffectClass, BarrierMode, Verdict, Reason
MUTATING = tuple(effect for effect in E if effect not in (E.READ_ONLY, E.EMERGENCY_STOP))
FAST = SoundgatePolicy(audit_timeout_s=5.0)


class Recorder:
    def __init__(self) -> None:
        self.records: list = []
        self.lock = threading.Lock()

    def __call__(self, record: AuditRecord) -> None:
        with self.lock:
            self.records.append(record)


class Hung:
    """A sink that blocks until released: the stalled storage of the audit."""

    def __init__(self) -> None:
        self.release = threading.Event()
        self.entered = threading.Event()
        self.records: list = []

    def __call__(self, record: AuditRecord) -> None:
        self.entered.set()
        self.release.wait(60)
        self.records.append(record)


def raising(record: AuditRecord) -> None:
    raise OSError("audit storage is gone")


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.barriers: list = []
        self.hung: list = []

    def tearDown(self) -> None:
        for sink in self.hung:
            sink.release.set()
        for barrier in self.barriers:
            barrier.retire(timeout=10)
            self.assertFalse(barrier._worker.is_alive(), "the audit thread did not finish")

    def make(self, principal, sink=None, policy=FAST) -> SoundgateBarrier:
        if sink is None:
            sink = Recorder()
        if isinstance(sink, Hung):
            self.hung.append(sink)
        barrier = SoundgateBarrier(principal, sink, policy)
        self.barriers.append(barrier)
        return barrier

    def expect(self, decision, verdict, reason) -> None:
        self.assertIsInstance(decision, BarrierDecision)
        self.assertEqual((decision.verdict, decision.reason), (verdict, reason))


class TaxonomyAndPolicyTests(_Base):
    def test_the_taxonomy_is_exactly_the_published_one(self) -> None:
        self.assertEqual([p.name for p in P], ["LOCAL_READONLY", "LOCAL_INTERACTIVE", "REMOTE", "VOICE", "CONNECTOR",
                                               "PLUGIN"])
        self.assertEqual([e.name for e in E], ["READ_ONLY", "WORKSPACE_WRITE", "PROCESS_EXEC", "NETWORK_EGRESS",
                                               "CREDENTIAL_ACCESS", "EXTERNAL_SIDE_EFFECT", "EMERGENCY_STOP"])
        self.assertEqual([m.name for m in M], ["PER_CALL", "SESSION_HOLD"])
        self.assertEqual([v.name for v in V], ["ALLOW", "HOLD_FOR_APPROVAL", "DENY", "STOP_BYPASS"])

    def test_default_modes_hold_remote_voice_and_connector(self) -> None:
        policy = SoundgatePolicy()
        held = {p for p in P if policy.mode_for(p) is M.SESSION_HOLD}
        self.assertEqual(held, {P.REMOTE, P.VOICE, P.CONNECTOR})
        self.assertIs(policy.mode_for(P.LOCAL_READONLY), M.PER_CALL)
        self.assertEqual((policy.audit_timeout_s, policy.max_pending_audit),
                         (DEFAULT_AUDIT_TIMEOUT_S, DEFAULT_MAX_PENDING_AUDIT))
        for unknown in ("remote", None, 3, M.PER_CALL):
            self.assertIsNone(policy.mode_for(unknown))

    def test_an_operator_override_is_validated_and_the_policy_is_frozen(self) -> None:
        policy = SoundgatePolicy().with_mode(P.REMOTE, M.PER_CALL).with_mode(P.LOCAL_READONLY, M.SESSION_HOLD)
        self.assertIs(policy.mode_for(P.REMOTE), M.PER_CALL)
        self.assertIs(policy.mode_for(P.LOCAL_READONLY), M.SESSION_HOLD)
        self.assertEqual(SoundgatePolicy(modes=dict(SoundgatePolicy().modes)), SoundgatePolicy())
        with self.assertRaises(dataclasses.FrozenInstanceError):
            policy.audit_timeout_s = 1.0
        with self.assertRaises(SoundgateConfigError):
            SoundgatePolicy().with_mode(P.REMOTE, "per_call")

    def test_a_policy_that_is_not_complete_and_well_typed_is_refused(self) -> None:
        full = dict(SoundgatePolicy().modes)
        missing = {k: v for k, v in full.items() if k is not P.VOICE}
        bad = (
            {"modes": missing}, {"modes": dict(full, remote=M.PER_CALL)}, {"modes": dict(full, **{}) | {P.VOICE: 1}},
            {"modes": tuple(full.items()) + ((P.VOICE, M.PER_CALL),)}, {"modes": "all"}, {"modes": ((P.VOICE,),)},
            {"auto_allow": {(P.PLUGIN, E.EMERGENCY_STOP)}}, {"auto_allow": {(P.LOCAL_READONLY, E.WORKSPACE_WRITE)}},
            {"auto_allow": {(P.PLUGIN, "write")}}, {"auto_allow": {P.PLUGIN}}, {"auto_allow": "x"},
            {"audit_timeout_s": 0}, {"audit_timeout_s": -1.0}, {"audit_timeout_s": float("nan")},
            {"audit_timeout_s": float("inf")}, {"audit_timeout_s": True}, {"audit_timeout_s": 61},
            {"audit_timeout_s": "1"}, {"max_pending_audit": 0}, {"max_pending_audit": True},
            {"max_pending_audit": 1.0}, {"max_pending_audit": 1_000_001},
        )
        for kwargs in bad:
            with self.subTest(kwargs=repr(kwargs)), self.assertRaises(SoundgateConfigError):
                SoundgatePolicy(**kwargs)
        with self.assertRaises(SoundgateConfigError):
            SoundgateBarrier(P.PLUGIN, Recorder(), policy={"modes": full})
        with self.assertRaises(SoundgateConfigError):
            SoundgateBarrier(P.PLUGIN, "not callable")


class DecisionTests(_Base):
    def test_a_read_only_principal_reads_directly_and_never_mutates(self) -> None:
        barrier = self.make(P.LOCAL_READONLY)
        self.expect(barrier.evaluate(E.READ_ONLY), V.ALLOW, R.READ_DIRECT)
        for effect in MUTATING:
            for approved in (False, True):
                with self.subTest(effect=effect, approved=approved):
                    self.expect(barrier.evaluate(effect, approved=approved), V.DENY, R.READ_ONLY_PRINCIPAL)

    def test_remote_voice_and_connector_sessions_hold_everything_until_released(self) -> None:
        for principal in (P.REMOTE, P.VOICE, P.CONNECTOR):
            with self.subTest(principal=principal):
                barrier = self.make(principal)
                self.assertTrue(barrier.snapshot().session_held)
                for effect in (E.READ_ONLY,) + MUTATING:
                    self.expect(barrier.evaluate(effect), V.HOLD_FOR_APPROVAL, R.SESSION_HOLD)
                self.expect(barrier.evaluate(E.WORKSPACE_WRITE, approved=True), V.ALLOW, R.APPROVED)
                self.assertTrue(barrier.release_session_hold())
                self.assertFalse(barrier.snapshot().session_held)
                self.assertFalse(barrier.release_session_hold())
                self.expect(barrier.evaluate(E.READ_ONLY), V.ALLOW, R.READ_DIRECT)
                self.expect(barrier.evaluate(E.NETWORK_EGRESS), V.HOLD_FOR_APPROVAL, R.PER_CALL_APPROVAL)

    def test_per_call_principals_read_directly_and_hold_each_mutation(self) -> None:
        for principal in (P.LOCAL_INTERACTIVE, P.PLUGIN):
            barrier = self.make(principal)
            self.expect(barrier.evaluate(E.READ_ONLY), V.ALLOW, R.READ_DIRECT)
            for effect in MUTATING:
                with self.subTest(principal=principal, effect=effect):
                    self.expect(barrier.evaluate(effect), V.HOLD_FOR_APPROVAL, R.PER_CALL_APPROVAL)
                    self.expect(barrier.evaluate(effect, approved=True), V.ALLOW, R.APPROVED)
                    self.expect(barrier.evaluate(effect, approved=1), V.HOLD_FOR_APPROVAL, R.PER_CALL_APPROVAL)

    def test_an_override_lifts_the_hold_and_auto_allow_never_applies_under_a_hold(self) -> None:
        barrier = self.make(P.REMOTE, policy=SoundgatePolicy(audit_timeout_s=5.0).with_mode(P.REMOTE, M.PER_CALL))
        self.expect(barrier.evaluate(E.READ_ONLY), V.ALLOW, R.READ_DIRECT)
        pairs = {(P.LOCAL_INTERACTIVE, E.WORKSPACE_WRITE), (P.REMOTE, E.WORKSPACE_WRITE)}
        policy = SoundgatePolicy(auto_allow=pairs, audit_timeout_s=5.0)
        self.expect(self.make(P.LOCAL_INTERACTIVE, policy=policy).evaluate(E.WORKSPACE_WRITE), V.ALLOW, R.AUTO_ALLOW)
        self.expect(self.make(P.LOCAL_INTERACTIVE, policy=policy).evaluate(E.PROCESS_EXEC), V.HOLD_FOR_APPROVAL,
                    R.PER_CALL_APPROVAL)
        self.expect(self.make(P.REMOTE, policy=policy).evaluate(E.WORKSPACE_WRITE), V.HOLD_FOR_APPROVAL,
                    R.SESSION_HOLD)

    def test_unknown_principals_and_effects_fail_shut_and_a_stop_still_works(self) -> None:
        for principal in ("remote", None, 0, E.READ_ONLY):
            with self.subTest(principal=principal):
                barrier = self.make(principal)
                self.assertIsNone(barrier.snapshot().mode)
                for effect in (E.READ_ONLY,) + MUTATING:
                    self.expect(barrier.evaluate(effect, approved=True), V.DENY, R.UNKNOWN_PRINCIPAL)
                self.assertFalse(barrier.release_session_hold())
                self.expect(barrier.evaluate(E.EMERGENCY_STOP), V.STOP_BYPASS, R.EMERGENCY_STOP)
        barrier = self.make(P.LOCAL_INTERACTIVE)
        for effect in ("workspace_write", None, M.PER_CALL, 1):
            with self.subTest(effect=effect):
                self.expect(barrier.evaluate(effect, approved=True), V.DENY, R.UNKNOWN_EFFECT)

    def test_decisions_are_immutable_and_numbered_in_the_order_the_sink_sees(self) -> None:
        sink = Recorder()
        barrier = self.make(P.PLUGIN, sink)
        decisions = [barrier.evaluate(effect, approved=n % 2 == 0) for n, effect in enumerate(list(E)[:-1] * 3)]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            decisions[0].verdict = V.ALLOW
        seqs = [d.seq for d in decisions]
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(len(set(seqs)), len(seqs))
        barrier.retire(timeout=10)
        self.assertEqual([r.seq for r in sink.records], list(range(1, len(sink.records) + 1)))
        self.assertEqual({r.seq: (r.verdict, r.reason) for r in sink.records if r.kind == "decision"},
                         {d.seq: (d.verdict, d.reason) for d in decisions})
        self.expect(barrier.evaluate(E.READ_ONLY), V.DENY, R.RETIRED)


class AuditContractTests(_Base):
    def test_a_raising_sink_denies_every_effect_that_would_run_or_hold(self) -> None:
        barrier = self.make(P.LOCAL_INTERACTIVE, raising)
        first = barrier.evaluate(E.CREDENTIAL_ACCESS, approved=True)
        self.expect(first, V.DENY, R.AUDIT_FAILED)
        self.expect(barrier.evaluate(E.EXTERNAL_SIDE_EFFECT), V.DENY, R.AUDIT_FAILED)
        self.assertGreaterEqual(barrier.snapshot().audit_failures, 2)
        self.assertFalse(self.make(P.VOICE, raising).release_session_hold())

    def test_an_override_record_names_the_decision_it_replaced(self) -> None:
        seen = Recorder()

        def first_fails(record):
            seen(record)
            if record.seq == 1:
                raise OSError("disk full")

        barrier = self.make(P.LOCAL_INTERACTIVE, first_fails)
        decision = barrier.evaluate(E.PROCESS_EXEC, approved=True)
        self.expect(decision, V.DENY, R.AUDIT_FAILED)
        barrier.retire(timeout=10)
        self.assertEqual([(r.seq, r.kind, r.verdict, r.refers_to) for r in seen.records],
                         [(1, "decision", V.ALLOW, None), (2, "override", V.DENY, 1)])
        self.assertEqual(decision.seq, 2)

    def test_a_hung_sink_times_out_into_a_denial(self) -> None:
        sink = Hung()
        barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=0.05))
        began = time.perf_counter()
        self.expect(barrier.evaluate(E.WORKSPACE_WRITE, approved=True), V.DENY, R.AUDIT_TIMEOUT)
        self.assertLess(time.perf_counter() - began, 5.0)
        self.assertFalse(barrier.release_session_hold())

    def test_a_backed_up_sink_denies_at_once(self) -> None:
        sink = Hung()
        policy = SoundgatePolicy(audit_timeout_s=1.0, max_pending_audit=1)
        barrier = self.make(P.LOCAL_INTERACTIVE, sink, policy)
        self.expect(barrier.evaluate(E.NETWORK_EGRESS), V.DENY, R.AUDIT_TIMEOUT)
        began = time.perf_counter()
        self.expect(barrier.evaluate(E.NETWORK_EGRESS), V.DENY, R.AUDIT_BACKLOG)
        self.assertLess(time.perf_counter() - began, 0.5)
        self.assertGreaterEqual(barrier.snapshot().dropped, 1)
        held_policy = SoundgatePolicy(audit_timeout_s=0.05, max_pending_audit=1)
        held = self.make(P.REMOTE, Hung(), held_policy)
        held.evaluate(E.READ_ONLY)
        self.assertFalse(held.release_session_hold())

    def test_a_direct_read_does_not_wait_on_a_hung_sink(self) -> None:
        barrier = self.make(P.LOCAL_INTERACTIVE, Hung(), SoundgatePolicy(audit_timeout_s=30.0))
        began = time.perf_counter()
        for _ in range(20):
            self.expect(barrier.evaluate(E.READ_ONLY), V.ALLOW, R.READ_DIRECT)
        self.assertLess(time.perf_counter() - began, 5.0)


class EmergencyStopTests(_Base):
    def test_a_stop_never_waits_on_a_hung_sink_and_latches_the_session(self) -> None:
        took = []
        for _ in range(9):
            sink = Hung()
            barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=30.0))
            barrier.evaluate(E.READ_ONLY)
            self.assertTrue(sink.entered.wait(10), "the sink was never entered")
            began = time.perf_counter()
            stop = barrier.request_emergency_stop()
            took.append(time.perf_counter() - began)
            self.expect(stop, V.STOP_BYPASS, R.EMERGENCY_STOP)
            state = barrier.snapshot()
            self.assertTrue(state.stopped)
            self.assertEqual(state.pending_stop_markers, (stop.seq,))
            for effect in (E.READ_ONLY,) + MUTATING:
                self.expect(barrier.evaluate(effect, approved=True), V.DENY, R.STOPPED)
            self.expect(barrier.evaluate(E.EMERGENCY_STOP), V.STOP_BYPASS, R.EMERGENCY_STOP)
            sink.release.set()
            barrier.retire(timeout=10)
            self.assertEqual(barrier.snapshot().pending_stop_markers, ())
            self.assertIn(("stop", stop.seq), [(r.kind, r.seq) for r in sink.records])
        self.assertLess(max(took), 5.0, took)
        self.assertLess(statistics.median(took), 0.25, took)

    def test_a_stop_wakes_every_caller_waiting_on_the_sink(self) -> None:
        sink = Hung()
        barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=30.0))
        out: list = []
        callers = [threading.Thread(target=lambda: out.append(barrier.evaluate(E.PROCESS_EXEC, approved=True)))
                   for _ in range(4)]
        for caller in callers:
            caller.start()
        deadline = time.monotonic() + 10
        while barrier.snapshot().pending_audit < 4 and time.monotonic() < deadline:
            time.sleep(0.001)
        began = time.perf_counter()
        barrier.evaluate(E.EMERGENCY_STOP)
        for caller in callers:
            caller.join(10)
            self.assertFalse(caller.is_alive())
        self.assertLess(time.perf_counter() - began, 5.0)
        self.assertEqual([(d.verdict, d.reason) for d in out], [(V.DENY, R.STOPPED)] * 4)

    def test_a_stop_refuses_a_hold_release_and_a_release_waiting_on_the_sink(self) -> None:
        barrier = self.make(P.CONNECTOR, Hung(), SoundgatePolicy(audit_timeout_s=30.0))
        out: list = []
        releaser = threading.Thread(target=lambda: out.append(barrier.release_session_hold()))
        releaser.start()
        deadline = time.monotonic() + 10
        while barrier.snapshot().pending_audit < 1 and time.monotonic() < deadline:
            time.sleep(0.001)
        barrier.request_emergency_stop()
        releaser.join(10)
        self.assertEqual(out, [False])
        self.assertTrue(barrier.snapshot().session_held)
        self.assertFalse(barrier.release_session_hold())


class SinkReentryTests(_Base):
    def test_a_sink_may_read_the_snapshot_and_stop_without_deadlock(self) -> None:
        seen: list = []
        holder: list = []

        def sink(record):
            barrier = holder[0]
            seen.append(barrier.snapshot().last_seq)
            if record.seq == 2:
                seen.append(barrier.request_emergency_stop().verdict)
                seen.append(barrier.evaluate(E.WORKSPACE_WRITE, approved=True).reason)
                seen.append(barrier.release_session_hold())

        barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=10.0))
        holder.append(barrier)
        self.expect(barrier.evaluate(E.WORKSPACE_WRITE, approved=True), V.ALLOW, R.APPROVED)
        began = time.perf_counter()
        self.expect(barrier.evaluate(E.WORKSPACE_WRITE, approved=True), V.DENY, R.STOPPED)
        self.assertLess(time.perf_counter() - began, 5.0)
        barrier.retire(timeout=10)
        self.assertIn(V.STOP_BYPASS, seen)
        self.assertIn(R.STOPPED, seen)
        self.assertIn(False, seen)

    def test_a_sink_that_evaluates_is_answered_at_once(self) -> None:
        seen: list = []
        holder: list = []

        def sink(record):
            if record.seq == 1:
                seen.append(holder[0].evaluate(E.NETWORK_EGRESS, approved=True).reason)
                seen.append(holder[0].release_session_hold())

        barrier = self.make(P.REMOTE, sink, SoundgatePolicy(audit_timeout_s=10.0))
        holder.append(barrier)
        began = time.perf_counter()
        self.expect(barrier.evaluate(E.READ_ONLY, approved=True), V.ALLOW, R.APPROVED)
        self.assertLess(time.perf_counter() - began, 5.0)
        self.assertEqual(seen, [R.AUDIT_REENTRY, False])


class ConcurrencyTests(_Base):
    THREADS = 16
    AFTER_STOP = 50       # calls each thread makes that begin after the stop has returned
    WALL_SECONDS = 30.0   # a bound on the whole run, so a broken latch fails instead of hanging

    def test_sixteen_threads_with_a_stalled_sink_and_a_stop(self) -> None:
        stalled = False
        flowing = threading.Condition()
        stop_returned = threading.Event()
        saw_allow = threading.Event()
        sink_stalled = threading.Event()
        saw_stalled_timeout = threading.Event()
        delivered: list = []
        lock = threading.Lock()
        holder: list = []

        def release_sink() -> None:
            nonlocal stalled
            with flowing:
                stalled = False
                flowing.notify_all()

        def sink(record):
            with flowing:
                if stalled:
                    sink_stalled.set()
                    flowing.wait_for(lambda: not stalled, timeout=60.0)
            holder[0].snapshot()
            with lock:
                delivered.append(record)

        policy = SoundgatePolicy(auto_allow={(P.LOCAL_INTERACTIVE, E.WORKSPACE_WRITE)}, audit_timeout_s=0.2)
        barrier = self.make(P.LOCAL_INTERACTIVE, sink, policy)
        holder.append(barrier)
        effects = [effect for effect in E if effect is not E.EMERGENCY_STOP] + ["junk"]
        results: list = [[] for _ in range(self.THREADS)]
        start = threading.Barrier(self.THREADS + 1)
        deadline = time.monotonic() + self.WALL_SECONDS

        def work(index):
            start.wait()
            n = after = 0
            while after < self.AFTER_STOP and time.monotonic() < deadline:
                late = stop_returned.is_set()
                decision = barrier.evaluate(effects[(index + n) % len(effects)], approved=n % 3 == 0)
                if decision.verdict is V.ALLOW:
                    saw_allow.set()
                elif decision.reason is R.AUDIT_TIMEOUT and sink_stalled.is_set():
                    saw_stalled_timeout.set()
                results[index].append((late, decision))
                after += late
                n += 1

        threads = [threading.Thread(target=work, args=(i,)) for i in range(self.THREADS)]
        try:
            for thread in threads:
                thread.start()
            start.wait()
            self.assertTrue(saw_allow.wait(max(0.0, deadline - time.monotonic())), "no caller allowed before stall")
            with flowing:
                stalled = True
            self.assertTrue(sink_stalled.wait(max(0.0, deadline - time.monotonic())), "sink never entered stalled wait")
            self.assertTrue(
                saw_stalled_timeout.wait(max(0.0, deadline - time.monotonic())),
                "no caller timed out while sink was stalled",
            )
            began = time.perf_counter()
            stop = barrier.request_emergency_stop()
            took = time.perf_counter() - began
            stop_returned.set()
            for thread in threads:
                thread.join(60)
                self.assertFalse(thread.is_alive(), "a thread is stuck")
        finally:
            stop_returned.set()
            release_sink()
            for thread in threads:
                if thread.is_alive():
                    thread.join(60)
        barrier.retire(timeout=30)
        self.assertFalse(barrier._worker.is_alive())

        self.assertLess(took, 5.0)
        decisions = [d for rows in results for _, d in rows]
        reasons = {d.reason for d in decisions}
        self.assertIn(R.AUDIT_TIMEOUT, reasons, "the stall never made a caller wait out the sink")
        seqs = [d.seq for d in decisions] + [stop.seq]
        self.assertEqual(len(set(seqs)), len(seqs), "a sequence number was handed out twice")
        sink_seqs = [r.seq for r in delivered]
        self.assertEqual(sink_seqs, sorted(sink_seqs))
        self.assertEqual(len(set(sink_seqs)), len(sink_seqs))
        taken = {r.seq for r in delivered}
        allowed = [d for d in decisions if d.verdict is V.ALLOW]
        self.assertTrue(allowed, "nothing was allowed before the stop")
        for decision in allowed:
            self.assertLess(decision.seq, stop.seq)
            self.assertIn(decision.seq, taken)
        late = [d for rows in results for was_late, d in rows if was_late]
        self.assertEqual(len(late), self.THREADS * self.AFTER_STOP, "a thread ran out of time before the stop")
        self.assertEqual({(d.verdict, d.reason) for d in late}, {(V.DENY, R.STOPPED)})
        self.assertEqual(barrier.snapshot().pending_stop_markers, ())
        self.assertIn(stop.seq, taken)


class HoldReleaseRecordTests(_Base):
    """A release that does not take effect is never left standing in the record, and only one is in flight."""

    @staticmethod
    def trail(records) -> list:
        return [(r.seq, r.kind, r.verdict, r.reason, r.refers_to) for r in records]

    RELEASE = (1, "release", V.ALLOW, R.HOLD_RELEASED, None)

    def release_in_thread(self, barrier) -> tuple:
        out: list = []
        releaser = threading.Thread(target=lambda: out.append(barrier.release_session_hold()))
        releaser.start()
        return releaser, out

    def test_a_release_that_times_out_is_named_by_an_override_once_the_sink_recovers(self) -> None:
        sink = Hung()
        barrier = self.make(P.REMOTE, sink, SoundgatePolicy(audit_timeout_s=0.05))
        self.assertFalse(barrier.release_session_hold())
        self.assertTrue(barrier.snapshot().session_held)
        sink.release.set()
        barrier.retire(timeout=10)
        self.assertEqual(self.trail(sink.records), [self.RELEASE, (2, "override", V.DENY, R.AUDIT_TIMEOUT, 1)])

    def test_a_release_the_sink_refuses_is_named_by_an_override(self) -> None:
        seen = Recorder()

        def refuses_the_release(record):
            seen(record)
            if record.kind == "release":
                raise OSError("disk full")

        barrier = self.make(P.VOICE, refuses_the_release)
        self.assertFalse(barrier.release_session_hold())
        self.assertTrue(barrier.snapshot().session_held)
        barrier.retire(timeout=10)
        self.assertEqual(self.trail(seen.records), [self.RELEASE, (2, "override", V.DENY, R.AUDIT_FAILED, 1)])

    def test_a_stop_during_a_release_is_named_by_an_override(self) -> None:
        sink = Hung()
        barrier = self.make(P.CONNECTOR, sink, SoundgatePolicy(audit_timeout_s=30.0))
        releaser, out = self.release_in_thread(barrier)
        self.assertTrue(sink.entered.wait(10), "the sink was never entered")
        stop = barrier.request_emergency_stop()
        releaser.join(10)
        self.assertEqual(out, [False])
        self.assertTrue(barrier.snapshot().session_held)
        sink.release.set()
        barrier.retire(timeout=10)
        self.assertEqual(self.trail(sink.records), [self.RELEASE, (2, "stop", V.STOP_BYPASS, R.EMERGENCY_STOP, None),
                                                    (3, "override", V.DENY, R.STOPPED, 1)])
        self.assertEqual(stop.seq, 2)

    def test_a_retire_during_a_release_keeps_the_hold_and_names_the_release(self) -> None:
        sink = Hung()
        barrier = self.make(P.REMOTE, sink, SoundgatePolicy(audit_timeout_s=30.0))
        releaser, out = self.release_in_thread(barrier)
        self.assertTrue(sink.entered.wait(10), "the sink was never entered")
        barrier.retire()
        sink.release.set()
        releaser.join(10)
        self.assertFalse(releaser.is_alive())
        self.assertEqual(out, [False])
        self.assertTrue(barrier.snapshot().session_held)
        barrier._worker.join(10)
        self.assertEqual(self.trail(sink.records), [self.RELEASE, (2, "override", V.DENY, R.RETIRED, 1)])

    def test_a_second_release_while_one_is_in_flight_is_refused_at_once(self) -> None:
        sink = Hung()
        barrier = self.make(P.REMOTE, sink, SoundgatePolicy(audit_timeout_s=30.0))
        first, first_out = self.release_in_thread(barrier)
        self.assertTrue(sink.entered.wait(10), "the sink was never entered")
        second, second_out = self.release_in_thread(barrier)
        second.join(5)
        self.assertEqual(second_out, [False])
        self.assertEqual(barrier.snapshot().last_seq, 1)
        sink.release.set()
        first.join(10)
        self.assertEqual(first_out, [True])
        self.assertFalse(barrier.snapshot().session_held)
        barrier.retire(timeout=10)
        self.assertEqual(self.trail(sink.records), [self.RELEASE])

    def test_racing_releases_lift_the_hold_once_with_one_record(self) -> None:
        for _ in range(20):
            sink = Recorder()
            barrier = self.make(P.REMOTE, sink)
            gate = threading.Barrier(8)
            out: list = []

            def race():
                gate.wait(10)
                out.append(barrier.release_session_hold())

            threads = [threading.Thread(target=race) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
                self.assertFalse(thread.is_alive())
            barrier.retire(timeout=10)
            self.assertEqual(sorted(out), [False] * 7 + [True])
            self.assertEqual([r.kind for r in sink.records], ["release"])


class SinkReadReentryTests(_Base):
    def test_a_sink_that_reads_through_the_barrier_is_denied_for_every_principal(self) -> None:
        for principal in P:
            with self.subTest(principal=principal):
                seen: list = []
                holder: list = []

                def sink(record):
                    if record.seq == 1:
                        seen.append(holder[0].evaluate(E.READ_ONLY))
                        seen.append(holder[0].evaluate(E.READ_ONLY, approved=True))

                barrier = self.make(principal, sink, SoundgatePolicy(audit_timeout_s=10.0))
                holder.append(barrier)
                self.expect(barrier.evaluate(E.READ_ONLY, approved=True), V.ALLOW, R.APPROVED)
                self.assertEqual([(d.verdict, d.reason) for d in seen], [(V.DENY, R.AUDIT_REENTRY)] * 2)

    def test_a_sink_is_not_fed_the_answer_to_its_own_call(self) -> None:
        calls: list = []
        seen: list = []
        holder: list = []

        def sink(record):
            calls.append(record.seq)
            if len(calls) < 50:  # a bound, so a barrier that feeds the sink fails here instead of spinning
                seen.append(holder[0].evaluate(E.READ_ONLY))

        barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=10.0))
        holder.append(barrier)
        self.expect(barrier.evaluate(E.WORKSPACE_WRITE, approved=True), V.ALLOW, R.APPROVED)
        barrier.retire(timeout=10)
        self.assertEqual(calls, [1])
        self.assertEqual([(d.verdict, d.reason, d.seq) for d in seen], [(V.DENY, R.AUDIT_REENTRY, 2)])
        self.assertEqual(barrier.snapshot().dropped, 1)


class PolicyShapeTests(_Base):
    def test_unhashable_or_malformed_auto_allow_elements_are_refused_as_a_setting(self) -> None:
        bad = (
            [(["unhashable"], E.WORKSPACE_WRITE)], [(P.PLUGIN, {"x": 1})], [[P.PLUGIN, E.WORKSPACE_WRITE]],
            [({}, [])], [(P.PLUGIN, E.WORKSPACE_WRITE, ["x"])], ((P.PLUGIN, E.WORKSPACE_WRITE), ([], E.READ_ONLY)),
        )
        for auto_allow in bad:
            with self.subTest(auto_allow=repr(auto_allow)), self.assertRaises(SoundgateConfigError):
                SoundgatePolicy(auto_allow=auto_allow)
        policy = SoundgatePolicy(auto_allow=[(P.PLUGIN, E.WORKSPACE_WRITE)])
        self.assertEqual(policy.auto_allow, frozenset({(P.PLUGIN, E.WORKSPACE_WRITE)}))

    def test_the_mode_table_of_a_built_policy_cannot_be_changed(self) -> None:
        policy = SoundgatePolicy()
        with self.assertRaises(TypeError):
            policy._by_principal[P.REMOTE] = M.PER_CALL
        self.assertIs(policy.mode_for(P.REMOTE), M.SESSION_HOLD)
        self.assertIs(policy.with_mode(P.REMOTE, M.PER_CALL).mode_for(P.REMOTE), M.PER_CALL)


class RetirementTests(_Base):
    """A retirement denies what still waits on the sink, names it, and leaves nothing behind the end marker."""

    @staticmethod
    def trail(records) -> list:
        return [(r.seq, r.kind, r.verdict, r.reason, r.refers_to) for r in records]

    def call_in_thread(self, call) -> tuple:
        out: list = []
        caller = threading.Thread(target=lambda: out.append(call()))
        caller.start()
        return caller, out

    def assert_nothing_stranded(self, barrier) -> None:
        state = barrier.snapshot()
        self.assertTrue(state.retired)
        self.assertEqual((state.pending_audit, state.pending_stop_markers), (0, ()))
        self.assertTrue(barrier._queue.empty(), "a record was queued behind the end marker")
        self.assertFalse(barrier._worker.is_alive())

    def test_an_effect_waiting_on_the_sink_when_the_barrier_retires_is_denied(self) -> None:
        sink = Hung()
        barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=30.0))
        caller, out = self.call_in_thread(lambda: barrier.evaluate(E.PROCESS_EXEC, approved=True))
        self.assertTrue(sink.entered.wait(10), "the sink was never entered")
        barrier.retire()
        sink.release.set()
        caller.join(10)
        self.assertFalse(caller.is_alive())
        barrier._worker.join(10)
        self.assertEqual(len(out), 1)
        self.expect(out[0], V.DENY, R.RETIRED)
        self.assertEqual(self.trail(sink.records), [(1, "decision", V.ALLOW, R.APPROVED, None),
                                                    (2, "override", V.DENY, R.RETIRED, 1)])
        self.assertEqual(out[0].seq, 2)
        self.assert_nothing_stranded(barrier)

    def test_a_sink_that_retires_the_barrier_never_lets_its_effect_run(self) -> None:
        seen = Recorder()
        holder: list = []

        def retires_on_the_first_record(record):
            if record.seq == 1:
                holder[0].retire()
            seen(record)

        barrier = self.make(P.PLUGIN, retires_on_the_first_record, SoundgatePolicy(audit_timeout_s=10.0))
        holder.append(barrier)
        decision = barrier.evaluate(E.EXTERNAL_SIDE_EFFECT, approved=True)
        self.expect(decision, V.DENY, R.RETIRED)
        barrier._worker.join(10)
        self.assertEqual(self.trail(seen.records), [(1, "decision", V.ALLOW, R.APPROVED, None),
                                                    (2, "override", V.DENY, R.RETIRED, 1)])
        self.assertEqual(decision.seq, 2)
        self.assert_nothing_stranded(barrier)

    def test_retire_wakes_every_caller_and_release_waiting_on_a_hung_sink(self) -> None:
        sink = Hung()
        barrier = self.make(P.REMOTE, sink, SoundgatePolicy(audit_timeout_s=30.0))
        callers = [self.call_in_thread(lambda: barrier.evaluate(E.NETWORK_EGRESS, approved=True)) for _ in range(3)]
        releaser, released = self.call_in_thread(barrier.release_session_hold)
        deadline = time.monotonic() + 10
        while barrier.snapshot().pending_audit < 4 and time.monotonic() < deadline:
            time.sleep(0.001)
        began = time.perf_counter()
        barrier.retire()
        for thread, _ in callers + [(releaser, released)]:
            thread.join(10)
            self.assertFalse(thread.is_alive())
        self.assertLess(time.perf_counter() - began, 5.0)
        self.assertEqual(released, [False])
        decisions = [out[0] for _, out in callers]
        self.assertEqual({(d.verdict, d.reason) for d in decisions}, {(V.DENY, R.RETIRED)})
        sink.release.set()
        barrier._worker.join(10)
        firsts = [r for r in sink.records if r.kind != "override"]
        overrides = [r for r in sink.records if r.kind == "override"]
        self.assertEqual([r.seq for r in firsts], [1, 2, 3, 4])
        self.assertEqual([(r.seq, r.verdict, r.reason, r.refers_to) for r in overrides],
                         [(n + 4, V.DENY, R.RETIRED, n) for n in (1, 2, 3, 4)])
        named = {r.refers_to: r.seq for r in overrides}
        release_seq = next(r.seq for r in firsts if r.kind == "release")
        self.assertEqual(sorted(d.seq for d in decisions),
                         sorted(seq for refers_to, seq in named.items() if refers_to != release_seq))
        self.assertTrue(barrier.snapshot().session_held)
        self.assert_nothing_stranded(barrier)

    def test_a_stop_then_a_retirement_before_the_caller_wakes_still_names_its_effect(self) -> None:
        sink = Hung()
        barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=30.0))
        caller, out = self.call_in_thread(lambda: barrier.evaluate(E.CREDENTIAL_ACCESS, approved=True))
        self.assertTrue(sink.entered.wait(10), "the sink was never entered")
        with barrier._lock:  # the woken caller takes the lock only after both have run
            stop = barrier.request_emergency_stop()
            barrier.retire()
        caller.join(10)
        self.assertFalse(caller.is_alive())
        self.expect(out[0], V.DENY, R.RETIRED)
        sink.release.set()
        barrier._worker.join(10)
        self.assertEqual(self.trail(sink.records), [(1, "decision", V.ALLOW, R.APPROVED, None),
                                                    (2, "stop", V.STOP_BYPASS, R.EMERGENCY_STOP, None),
                                                    (3, "override", V.DENY, R.RETIRED, 1)])
        self.assertEqual((stop.seq, out[0].seq), (2, 3))
        self.assert_nothing_stranded(barrier)

    def test_after_retirement_a_decision_and_a_stop_are_answered_and_nothing_is_queued(self) -> None:
        sink = Recorder()
        barrier = self.make(P.LOCAL_INTERACTIVE, sink)
        self.expect(barrier.evaluate(E.WORKSPACE_WRITE, approved=True), V.ALLOW, R.APPROVED)
        barrier.retire(timeout=10)
        self.assertFalse(barrier._worker.is_alive())
        before = barrier.snapshot()
        began = time.perf_counter()
        self.expect(barrier.evaluate(E.PROCESS_EXEC, approved=True), V.DENY, R.RETIRED)
        self.expect(barrier.evaluate(E.READ_ONLY), V.DENY, R.RETIRED)
        stop = barrier.request_emergency_stop()
        self.expect(stop, V.STOP_BYPASS, R.EMERGENCY_STOP)
        self.expect(barrier.evaluate(E.EMERGENCY_STOP), V.STOP_BYPASS, R.EMERGENCY_STOP)
        self.expect(barrier.evaluate(E.WORKSPACE_WRITE, approved=True), V.DENY, R.STOPPED)
        self.assertFalse(barrier.release_session_hold())
        self.assertLess(time.perf_counter() - began, 3.0)
        after = barrier.snapshot()
        self.assertTrue(after.stopped)
        self.assertEqual(after.delivered, before.delivered)
        self.assertEqual(after.dropped, before.dropped + 5)
        self.assertEqual(after.last_seq, before.last_seq + 5)
        self.assertGreater(stop.seq, before.last_seq)
        self.assertEqual([r.seq for r in sink.records], [1])
        self.assert_nothing_stranded(barrier)

    def test_a_stop_after_retirement_with_a_hung_sink_returns_at_once_and_leaves_no_marker(self) -> None:
        sink = Hung()
        barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=30.0))
        barrier.evaluate(E.READ_ONLY)
        self.assertTrue(sink.entered.wait(10), "the sink was never entered")
        barrier.retire()
        began = time.perf_counter()
        stop = barrier.request_emergency_stop()
        self.assertLess(time.perf_counter() - began, 5.0)
        self.expect(stop, V.STOP_BYPASS, R.EMERGENCY_STOP)
        state = barrier.snapshot()
        self.assertEqual((state.stopped, state.pending_audit, state.pending_stop_markers), (True, 1, ()))
        sink.release.set()
        barrier._worker.join(10)
        self.assertEqual([r.seq for r in sink.records], [1])
        self.assert_nothing_stranded(barrier)

    def test_a_second_retire_adds_nothing(self) -> None:
        sink = Hung()
        barrier = self.make(P.REMOTE, sink, SoundgatePolicy(audit_timeout_s=30.0))
        releaser, out = self.call_in_thread(barrier.release_session_hold)
        self.assertTrue(sink.entered.wait(10), "the sink was never entered")
        barrier.retire()
        barrier.retire()
        releaser.join(10)
        self.assertEqual(out, [False])
        sink.release.set()
        barrier.retire(timeout=10)
        self.assertEqual(self.trail(sink.records), [(1, "release", V.ALLOW, R.HOLD_RELEASED, None),
                                                    (2, "override", V.DENY, R.RETIRED, 1)])
        self.assertEqual(barrier.snapshot().dropped, 0)
        self.assert_nothing_stranded(barrier)

    def test_racing_effects_stops_releases_and_retires_allow_nothing_after_retirement(self) -> None:
        for round_ in range(20):
            with self.subTest(round_=round_):
                self.race_once(round_)

    def race_once(self, round_) -> None:
        sink = Recorder()
        barrier = self.make(P.REMOTE, sink, SoundgatePolicy(audit_timeout_s=5.0))
        retired = threading.Event()
        stops = round_ % 2 == 1
        workers = 4 + 1 + 2 + int(stops)
        gate = threading.Barrier(workers)
        effects = (E.READ_ONLY,) + MUTATING
        decisions: list = [[] for _ in range(4)]
        released: list = []
        deadline = time.monotonic() + 30.0

        def evaluate(index):
            gate.wait(10)
            n = late = 0
            while late < 10 and time.monotonic() < deadline:
                after = retired.is_set()
                decisions[index].append((after, barrier.evaluate(effects[(index + n) % len(effects)],
                                                                 approved=n % 2 == 0)))
                late += after
                n += 1

        def release():
            gate.wait(10)
            for _ in range(5):
                released.append(barrier.release_session_hold())

        def stop():
            gate.wait(10)
            time.sleep(0.0005 * (round_ % 5))
            barrier.request_emergency_stop()

        def retire():
            gate.wait(10)
            time.sleep(0.001 * (round_ % 4))
            barrier.retire(timeout=10.0)
            retired.set()

        targets = [lambda i=i: evaluate(i) for i in range(4)] + [release, retire, retire] + ([stop] if stops else [])
        threads = [threading.Thread(target=target) for target in targets]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
            self.assertFalse(thread.is_alive(), "a thread is stuck")
        barrier._worker.join(10.0)
        rows = [row for per_thread in decisions for row in per_thread]
        self.assertEqual(sum(after for after, _ in rows), 40, "a caller ran out of time before the retirement")
        self.assertEqual({d.verdict for after, d in rows if after}, {V.DENY})
        taken = {r.seq: r for r in sink.records}
        overridden = {r.refers_to for r in sink.records if r.kind == "override"}
        seqs = [r.seq for r in sink.records]
        self.assertEqual(seqs, sorted(set(seqs)))
        for record in sink.records:
            if record.kind == "override":
                self.assertIn(record.refers_to, taken)
                self.assertLess(record.refers_to, record.seq)
        for _, decision in rows:
            if decision.verdict in (V.ALLOW, V.HOLD_FOR_APPROVAL) and decision.reason is not R.READ_DIRECT:
                self.assertIn(decision.seq, taken, "an effect was returned before the sink took its record")
                self.assertNotIn(decision.seq, overridden, "an effect was returned after it was overridden")
            if decision.reason is R.RETIRED and decision.seq in taken:
                self.assertEqual(taken[decision.seq].kind, "override")
        standing = [r for r in sink.records if r.kind == "release" and r.seq not in overridden]
        self.assertEqual(len(standing), released.count(True))
        self.assertLessEqual(len(standing), 1)
        self.assertEqual(barrier.snapshot().session_held, not standing)
        self.assert_nothing_stranded(barrier)


class RefusedRecordTests(_Base):
    """An override past a full backlog is still recorded; a refused stop marker is offered again, never in a loop."""

    @staticmethod
    def trail(records) -> list:
        return [(r.seq, r.kind, r.verdict, r.reason, r.refers_to) for r in records]

    def wait_for(self, barrier, ready) -> None:
        deadline = time.monotonic() + 10
        while not ready(barrier.snapshot()) and time.monotonic() < deadline:
            time.sleep(0.001)
        self.assertTrue(ready(barrier.snapshot()), barrier.snapshot())

    def test_a_timeout_override_past_a_full_backlog_is_recorded_once_the_sink_recovers(self) -> None:
        sink = Hung()
        barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=0.05, max_pending_audit=1))
        decision = barrier.evaluate(E.PROCESS_EXEC, approved=True)
        self.expect(decision, V.DENY, R.AUDIT_TIMEOUT)
        state = barrier.snapshot()
        self.assertEqual((decision.seq, state.pending_audit, state.dropped), (2, 2, 0))
        sink.release.set()
        barrier.retire(timeout=10)
        self.assertEqual(self.trail(sink.records), [(1, "decision", V.ALLOW, R.APPROVED, None),
                                                    (2, "override", V.DENY, R.AUDIT_TIMEOUT, 1)])
        state = barrier.snapshot()
        self.assertEqual((state.pending_audit, state.delivered, state.audit_failures, state.dropped), (0, 2, 0, 0))

    def test_a_stop_override_past_a_full_backlog_is_recorded_once_the_sink_recovers(self) -> None:
        sink = Hung()
        barrier = self.make(P.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=30.0, max_pending_audit=1))
        out: list = []
        caller = threading.Thread(target=lambda: out.append(barrier.evaluate(E.PROCESS_EXEC, approved=True)))
        caller.start()
        self.assertTrue(sink.entered.wait(10), "the sink was never entered")
        stop = barrier.request_emergency_stop()
        caller.join(10)
        self.assertFalse(caller.is_alive())
        self.expect(out[0], V.DENY, R.STOPPED)
        sink.release.set()
        barrier.retire(timeout=10)
        self.assertEqual(self.trail(sink.records), [(1, "decision", V.ALLOW, R.APPROVED, None),
                                                    (2, "stop", V.STOP_BYPASS, R.EMERGENCY_STOP, None),
                                                    (3, "override", V.DENY, R.STOPPED, 1)])
        self.assertEqual((stop.seq, out[0].seq, barrier.snapshot().dropped), (2, 3, 0))

    def test_a_refused_stop_marker_is_taken_ahead_of_the_next_record(self) -> None:
        calls: list = []
        seen = Recorder()

        def refuses_each_stop_once(record):
            calls.append((record.seq, record.kind))
            if record.kind == "stop" and calls.count((record.seq, "stop")) == 1:
                raise OSError("disk full")
            seen(record)

        barrier = self.make(P.LOCAL_INTERACTIVE, refuses_each_stop_once)
        began = time.perf_counter()
        stop = barrier.request_emergency_stop()
        self.assertLess(time.perf_counter() - began, 3.0)
        self.wait_for(barrier, lambda state: state.audit_failures == 1)
        state = barrier.snapshot()
        self.assertEqual((state.pending_audit, state.pending_stop_markers, state.delivered), (0, (stop.seq,), 0))
        denied = barrier.evaluate(E.READ_ONLY)
        self.expect(denied, V.DENY, R.STOPPED)
        self.wait_for(barrier, lambda state: state.delivered == 2)
        self.assertEqual(calls, [(1, "stop"), (1, "stop"), (2, "decision")])
        self.assertEqual(self.trail(seen.records), [(1, "stop", V.STOP_BYPASS, R.EMERGENCY_STOP, None),
                                                    (2, "decision", V.DENY, R.STOPPED, None)])
        barrier.retire(timeout=10)
        self.assertFalse(barrier._worker.is_alive())
        self.assertEqual(len(calls), 3)
        state = barrier.snapshot()
        self.assertEqual((state.pending_audit, state.pending_stop_markers, state.delivered, state.audit_failures,
                          state.dropped, state.last_seq), (0, (), 2, 1, 0, 2))

    def test_a_refused_stop_marker_is_offered_once_more_when_the_barrier_retires(self) -> None:
        calls: list = []

        def refuses_each_stop_once(record):
            calls.append((record.seq, record.kind))
            if record.kind == "stop" and calls.count((record.seq, "stop")) == 1:
                raise OSError("disk full")

        barrier = self.make(P.REMOTE, refuses_each_stop_once)
        stop = barrier.evaluate(E.EMERGENCY_STOP)
        self.expect(stop, V.STOP_BYPASS, R.EMERGENCY_STOP)
        self.wait_for(barrier, lambda state: state.audit_failures == 1)
        self.assertEqual(barrier.snapshot().pending_stop_markers, (stop.seq,))
        barrier.retire(timeout=10)
        self.assertFalse(barrier._worker.is_alive())
        self.assertEqual(calls, [(1, "stop"), (1, "stop")])
        state = barrier.snapshot()
        self.assertEqual((state.pending_audit, state.pending_stop_markers, state.delivered, state.audit_failures,
                          state.dropped), (0, (), 1, 1, 0))
        self.assertTrue(barrier._queue.empty())

    def test_a_sink_that_never_takes_the_stop_marker_is_not_called_in_a_loop(self) -> None:
        calls: list = []

        def refuses_every_stop(record):
            calls.append((record.seq, record.kind))
            if record.kind == "stop":
                raise OSError("audit storage is gone")

        barrier = self.make(P.LOCAL_INTERACTIVE, refuses_every_stop)
        self.expect(barrier.evaluate(E.WORKSPACE_WRITE, approved=True), V.ALLOW, R.APPROVED)
        began = time.perf_counter()
        stop = barrier.request_emergency_stop()
        self.assertLess(time.perf_counter() - began, 3.0)
        self.expect(barrier.evaluate(E.READ_ONLY), V.DENY, R.STOPPED)
        self.expect(barrier.evaluate(E.NETWORK_EGRESS, approved=True), V.DENY, R.STOPPED)
        began = time.perf_counter()
        barrier.retire(timeout=10)
        self.assertLess(time.perf_counter() - began, 5.0)
        self.assertFalse(barrier._worker.is_alive())
        self.assertEqual(calls, [(1, "decision"), (2, "stop"), (2, "stop"), (3, "decision"), (2, "stop"),
                                 (4, "decision"), (2, "stop")])
        state = barrier.snapshot()
        self.assertEqual((state.pending_audit, state.pending_stop_markers, state.delivered, state.audit_failures,
                          state.dropped), (0, (stop.seq,), 3, 4, 0))
        self.assertTrue(barrier._queue.empty())
        time.sleep(0.05)
        self.assertEqual(len(calls), 7)


if __name__ == "__main__":
    unittest.main()
