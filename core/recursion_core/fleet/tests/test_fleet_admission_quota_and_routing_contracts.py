"""Contracts across the fleet and routing seams: evidence, capacity, credentials, privacy lanes and money.

Every expected value is a literal or comes from an independent oracle, never from the code under test. Clocks are
injected, nothing is written to disk and no signing backend is needed. ``Intruder`` makes a race deterministic: it
runs a second thread at the exact point where a missing lock would let that thread in.
"""

from __future__ import annotations

import itertools
import math
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from decimal import Decimal
from fractions import Fraction
from unittest import mock

from recursion_core.fleet import quota_broker as quota, wire_admission as wire
from recursion_core.fleet.taint_airlock import E_AIRLOCK_FENCED, TaintAirlock
from recursion_core.routing import privacy_cost_router as pcr

ADMISSION, CROSSOVER = wire.E_WIRE_ADMISSION, wire.E_WIRE_CROSSOVER
FULL, FOREIGN = wire.E_WIRE_BACKPRESSURE, wire.E_WIRE_NOT_ADMITTED
BUSY, FANOUT, NO_CRED = quota.E_QUOTA_BACKPRESSURE, quota.E_QUOTA_PREFIX_FANOUT, quota.E_QUOTA_NO_CREDENTIAL
LOCKED, ROTATION = quota.E_QUOTA_POLICY_LOCKED, quota.E_QUOTA_ACCOUNT_ROTATION
CONSUMER, API, VERTEX, BEDROCK = quota.CredKind
PUBLIC, PRIVATE, RESTRICTED, AIR = pcr.Sensitivity
LOCAL, ZDR, SUB, TELEM = pcr.LanePrivacy
READY, OPEN, HALF_OPEN = pcr.Breaker
STAMP = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)


def verdict(fn, *args, **kwargs) -> str:
    """``ok``, the typed refusal code, or the class name of any other exception."""
    try:
        fn(*args, **kwargs)
    except Exception as exc:
        return getattr(exc, "code", type(exc).__name__)
    return "ok"


def swarm(jobs) -> list:
    """Run every job on its own thread, released together by one barrier."""
    gate = threading.Barrier(len(jobs))
    with ThreadPoolExecutor(len(jobs)) as pool:
        return list(pool.map(lambda job: (gate.wait(30), job())[1], jobs, timeout=60))


class Clock:
    def __init__(self, now=0):
        self.now = now

    def __call__(self):
        return self.now


class Intruder:
    """On its first call, start ``fn`` on another thread and see whether it completes inside the critical section."""

    def __init__(self, fn):
        self.result, self.inside = [], None
        self._thread = threading.Thread(target=lambda: self.result.append(verdict(fn)), daemon=True)

    def __call__(self):
        if self.inside is None:
            self.inside = False
            self._thread.start()
            self._thread.join(0.15)
            self.inside = not self._thread.is_alive()

    def finish(self) -> tuple:
        if self.inside is not None:
            self._thread.join(30)
        return self.inside, *self.result


class Evidence(dict):
    """A valid PASS record that runs ``hook`` while the controller reads it."""

    def __init__(self, hook):
        super().__init__(savi())
        self._hook = hook

    def get(self, key, default=None):
        if key == "verdict":
            self._hook()
        return super().get(key, default)


def api_broker(clock=None, successes=0) -> quota.QuotaBroker:
    broker = quota.QuotaBroker(clock=clock or Clock())
    broker.register_credential("api", API)
    for _ in range(successes):
        broker.record_success("api")
    return broker


def savi(strength="20.0", /, **changes) -> dict:
    return {"schema": "csl.savi-decision/v1", "gate": "fleet", "verdict": "PASS", "e_value_str": strength} | changes


class ContractCase(unittest.TestCase):
    def ok(self, fn, *args, **kwargs):
        """The result of a call that must be accepted; a refusal is a failure, not an error."""
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            raise self.failureException(f"unexpected refusal {type(exc).__name__}: {exc}") from exc


class CrossoverEvidenceTests(ContractCase):
    def check(self, record, alpha=0.05, count=2):
        return verdict(wire.check_crossover, count, savi_record=record, alpha=alpha)

    def test_threshold_is_the_reciprocal_of_alpha_to_the_last_ulp(self):
        for alpha, bound in ((0.05, 20.0), (0.5, 2.0), (0.25, 4.0), (0.1, 10.0), (0.01, 100.0), (0.001, 1000.0)):
            with self.subTest(alpha=alpha):
                self.assertEqual(self.check(savi(repr(bound)), alpha), "ok")
                self.assertEqual(self.check(savi(repr(math.nextafter(bound, math.inf))), alpha), "ok")
                self.assertEqual(self.check(savi(repr(math.nextafter(bound, 0.0))), alpha), CROSSOVER)
        # The reciprocal overflows here, so no finite evidence is ever enough.
        self.assertEqual(self.check(savi("1.7976931348623157e+308"), 5e-324), CROSSOVER)

    def test_admission_is_monotone_in_evidence_and_alpha(self):
        alphas, values = (0.01, 0.05, 0.1, 0.5), (1.0, 2.0, 9.5, 10.0, 20.0, 99.0, 100.0)
        table = [[self.check(savi(repr(e)), a) == "ok" for e in values] for a in alphas]
        self.assertEqual([row.count(True) for row in table], [1, 3, 4, 6])
        for line in (*table, *zip(*table)):
            self.assertEqual(list(line), sorted(line))

    def test_one_defect_in_a_strong_record_voids_it(self):
        class Text(str):
            pass

        self.assertEqual(self.check(savi(candidate_id="c", e_value=20, e_plus=20.0)), "ok")
        defects = [dict(schema="csl.savi-decision/v2"), dict(verdict="FAIL"), dict(verdict="pass"), dict(gate=" "),
                   dict(gate=7), dict(candidate_id=""), dict(candidate_id=" "), dict(candidate_id=None), dict(note="x"),
                   dict(e_value=21.0), dict(e_plus=19.0), dict(e_value="20.0"), dict(e_plus=None)]
        spellings = "20", "2e1", " 20.0", "20.00", "+20.0", "inf", "nan", "1e999", "-20.0", "", "x", 20.0, None, b"20.0"
        defects += [dict(e_value_str=spelling) for spelling in (*spellings, Text("20.0"))]
        for defect in defects:
            with self.subTest(defect=defect):
                self.assertEqual(self.check(savi() | defect), CROSSOVER)
        for record in (None, [], list(savi().items()), "PASS"):
            self.assertEqual(self.check(record), CROSSOVER)

    def test_counts_and_alpha_are_checked_even_for_a_single_agent(self):
        for count in (0, -1, True, 1.0, "2", None):
            self.assertEqual(self.check(savi(), count=count), ADMISSION, count)
        for count, alpha in itertools.product((1, 2), (0, 1, 1.0, -0.1, 1.5, math.nan, math.inf, True, "0.05", None)):
            self.assertEqual(self.check(savi("1e+300"), alpha, count), CROSSOVER, (count, alpha))
        self.assertEqual(self.check(None, count=1), "ok")

    def test_an_override_is_asked_for_exactly_this_fan_out_and_only_without_evidence(self):
        pins = dict(trusted_proposers={"p": 1}, trusted_approvers={"a": 1}, replay_ledger="ledger")
        with mock.patch.object(wire, "verify_override_approval") as verify:
            self.assertEqual(verdict(wire.check_crossover, 5, savi_record=savi(), **pins), "ok")
            verify.assert_not_called()
            self.assertEqual(verdict(wire.check_crossover, 5, savi_record=savi("19.0"), override_card="card",
                                     override_approval="approval", **pins), "ok")
            verify.assert_called_once_with("card", "approval", expected_action="wire.crossover_override",
                                           expected_params={"agent_count": 5}, **pins)
            for error in (ValueError, KeyError, TypeError, OSError, RuntimeError, AttributeError):
                verify.side_effect = error
                self.assertEqual(verdict(wire.check_crossover, 2, **pins), CROSSOVER, error)


class WireControllerTests(ContractCase):
    def test_capacity_bounds_and_the_per_call_cap_only_tightens(self):
        for name, bad in (*itertools.product(("t_max", "q_max"), (0, True, 2.0, None)), ("t_max", 9), ("q_max", 65)):
            self.assertEqual(verdict(wire.FleetAdmissionController, **{name: bad}), FULL, (name, bad))
        ctl = self.ok(wire.FleetAdmissionController, t_max=3, q_max=64)
        for cap in (0, 4, True, 1.0, "1"):
            self.assertEqual(verdict(ctl.admit_turn, "cli", cwnd_sum=8, t_max=cap), FULL, cap)
        held = [self.ok(ctl.admit_turn, "cli", cwnd_sum=8) for _ in range(2)]
        self.assertEqual(verdict(ctl.admit_turn, "cli", cwnd_sum=8, t_max=2), FULL)
        held.append(self.ok(ctl.admit_turn, "cli", cwnd_sum=8, t_max=3))
        self.assertEqual((verdict(ctl.admit_turn, "cli", cwnd_sum=8), ctl.inflight), (FULL, 3))
        ctl.release_turn(held.pop())
        self.assertEqual((verdict(ctl.release_turn, None), ctl.inflight), (FOREIGN, 2))

    def test_the_window_is_floored_finite_and_owned_by_the_broker(self):
        ctl = wire.FleetAdmissionController()
        for bad in (0, 0.99, -1, math.nan, math.inf, True, "2", None, 10**400):
            self.assertEqual(verdict(ctl.admit_turn, "cli", cwnd_sum=bad), FULL, bad)
        first = self.ok(ctl.admit_turn, "cli", cwnd_sum=1.99)
        self.assertEqual((verdict(ctl.admit_turn, "cli", cwnd_sum=1.99), first.admitted), (FULL, True))
        broker = quota.QuotaBroker(clock=Clock())
        ctl = wire.FleetAdmissionController(quota_broker=broker)
        self.assertEqual(verdict(ctl.admit_turn, "cli", cwnd_sum=8), FULL)
        broker.register_credential("api", API)
        only, reads = self.ok(ctl.admit_turn, "cli", cwnd_sum=0), []
        # A full window refuses before evidence (or a single-use approval) is consumed.
        spare = dict(agent_count=2, savi_record=Evidence(lambda: reads.append(1)), cwnd_sum=8)
        self.assertEqual((verdict(ctl.admit_turn, "cli", **spare), reads, only.admitted), (FULL, [], True))

    def test_the_queue_is_bounded_fifo_and_blocks_admission_when_full(self):
        ctl = wire.FleetAdmissionController(q_max=2)
        self.assertEqual([verdict(ctl.enqueue_turn, x) for x in "abc"], ["ok", "ok", FULL])
        self.assertEqual((ctl.queued, verdict(ctl.admit_turn, "cli")), (2, FULL))
        self.assertEqual((ctl.dequeue_turn(), verdict(ctl.admit_turn, "cli")), ("a", "ok"))
        self.assertEqual((ctl.dequeue_turn(), ctl.dequeue_turn(), ctl.queued), ("b", None, 0))

    def test_a_decision_is_bound_to_its_issuer_adapter_and_exact_fields(self):
        ctl, other = wire.FleetAdmissionController(), wire.FleetAdmissionController()
        decision = self.ok(ctl.admit_turn, "cli")
        self.assertIs(self.ok(wire.verify_admission, decision, "cli"), decision)
        self.assertIs(self.ok(ctl.verify_admission, decision, "cli"), decision)
        # True and 1.0 equal 1, so these copies find the registry row; only the authentication tag tells them apart.
        forged = [replace(decision, agent_count=True), replace(decision, agent_count=1.0),
                  replace(decision, issued_at_ms=float(decision.issued_at_ms)), replace(decision, admitted=1)]
        self.assertEqual({hash(x) for x in forged} | {hash(decision)}, {hash(decision)})
        forged += [replace(decision, agent_count=2), replace(decision, schema_epoch="x"), None, "token"]
        for fake in forged:
            self.assertEqual(verdict(wire.verify_admission, fake, "cli"), FOREIGN, fake)
            self.assertEqual(verdict(ctl.release_turn, fake), FOREIGN, fake)
        wrong = (wire.verify_admission, "other"), (other.verify_admission, "cli")
        self.assertEqual([verdict(check, decision, name) for check, name in wrong], [FOREIGN, FOREIGN])
        self.assertEqual((verdict(other.release_turn, decision), ctl.inflight), (FOREIGN, 1))
        self.assertEqual([verdict(ctl.release_turn, decision) for _ in range(2)], ["ok", FOREIGN])
        self.assertEqual((verdict(wire.verify_admission, decision, "cli"), ctl.inflight), (FOREIGN, 0))

    def test_state_that_changes_while_evidence_is_read_is_seen_before_the_slot_is_issued(self):
        air, broker = TaintAirlock(clock_ms=Clock()), api_broker()
        air._quarantined[7] = 4
        ctl = wire.FleetAdmissionController(airlock=air, quota_broker=broker)
        self.assertEqual(verdict(ctl.admit_turn, "cli"), ADMISSION)
        ctl.release_turn(self.ok(ctl.admit_turn, "cli", agent_id="a", agent_count=2, savi_record=savi()))
        pair = dict(agent_count=2, savi_record=Evidence(lambda: air.record_context_read("a", 7)))
        self.assertEqual(verdict(ctl.admit_turn, "cli", agent_id="a", **pair), E_AIRLOCK_FENCED)
        kept = self.ok(ctl.admit_turn, "cli", agent_id="b")
        air.record_context_read("b", 7)
        self.assertEqual(verdict(ctl.verify_admission, kept, "cli"), E_AIRLOCK_FENCED)
        ctl.release_turn(kept)
        shrink = Evidence(lambda: broker.record_throttle("api", 429, 60))
        self.assertEqual(verdict(ctl.admit_turn, "cli", agent_id="c", agent_count=2, savi_record=shrink), FULL)
        self.assertEqual(ctl.inflight, 0)


class QuotaContractTests(ContractCase):
    def setUp(self):
        self.clock = Clock(100.0)
        self.broker = api_broker(self.clock)

    def grow(self, cred="api", times=40):
        for _ in range(times):
            self.broker.record_success(cred)
        return self.broker.state(cred).cwnd

    def test_additive_increase_and_overload_only_halving(self):
        self.assertEqual([self.grow(times=1) for _ in range(3)], [2.0, 2.5, 2.9])
        self.assertEqual(self.grow(), 8.0)
        for status, cwnd in ((500, 8.0), ("busy", 8.0), (429, 4.0), (529, 2.0), ("overload", 1.0), ("overloaded", 1.0)):
            self.broker.record_throttle("api", status, 5)
            state = self.broker.state("api")
            self.assertEqual((state.cwnd, state.retry_after_until), (cwnd, 0.0 if cwnd == 8.0 else 105.0), status)

    def test_backoff_ends_exactly_on_time_and_never_shortens(self):
        self.broker.record_throttle("api", 429, 30)
        self.broker.record_throttle("api", 429, 1)
        for now, code, window in ((129.5, BUSY, 0), (130.0, "ok", 1)):
            self.clock.now = now
            self.assertEqual((self.broker.cwnd_sum(), verdict(self.broker.acquire_slot, "api")), (window, code))
        for bad in (-1, math.nan, math.inf, True, None, 10**400):
            self.assertEqual(verdict(self.broker.record_throttle, "api", 429, bad), BUSY, bad)
        self.assertEqual(self.broker.state("api").retry_after_until, 130.0)

    def test_slots_are_conserved_when_the_window_shrinks_or_releases_repeat(self):
        self.grow()
        self.assertEqual([verdict(self.broker.acquire_slot, "api") for _ in range(9)], ["ok"] * 8 + [BUSY])
        self.broker.record_throttle("api", 429)
        self.assertEqual((self.broker.state("api").inflight, self.broker.cwnd_sum()), (7, 4))
        for left in (6, 5, 4):
            self.broker.release_slot("api")
            self.assertEqual((self.broker.can_admit("api"), self.broker.state("api").inflight), (False, left))
        for _ in range(9):
            self.broker.release_slot("api")
        self.assertEqual([verdict(self.broker.acquire_slot, "api") for _ in range(5)], ["ok"] * 4 + [BUSY])

    def test_the_fleet_window_adds_whole_slots_of_available_credentials(self):
        self.broker.register_credential("bed", BEDROCK)
        self.assertEqual((self.grow(times=2), self.grow("bed", 2), self.broker.cwnd_sum()), (2.5, 2.5, 4))
        self.assertEqual([verdict(self.broker.acquire_slot, "api") for _ in range(3)], ["ok", "ok", BUSY])
        self.broker.record_throttle("bed", 429, 10)
        self.assertEqual(self.broker.cwnd_sum(), 2)

    def test_credential_admission_and_rotation_table(self):
        broker, me = self.broker, ("me", CONSUMER)
        rows = ("", API), me, me, ("me", API), ("api", CONSUMER), ("two", CONSUMER), ("v", VERTEX)
        self.assertEqual([verdict(broker.register_credential, *row) for row in rows],
                         [NO_CRED, "ok", "ok", ROTATION, ROTATION, quota.E_QUOTA_MULTI_CONSUMER, "ok"])
        table = {("me", "api"): "ok", ("api", "v"): "ok", ("api", "me"): ROTATION, ("me", "me"): ROTATION,
                 ("me", "ghost"): ROTATION, ("api", "ghost"): NO_CRED, ("ghost", "api"): NO_CRED}
        self.assertEqual({pair: verdict(broker.rotate_account, *pair) for pair in table}, table)
        for fn in (broker.state, broker.can_admit, broker.acquire_slot, broker.release_slot, broker.record_success):
            self.assertEqual(verdict(fn, "ghost"), NO_CRED)
        firm = quota.QuotaBroker(quota.PolicyLock.ENTERPRISE_COMMERCIAL, clock=self.clock)
        self.assertEqual([verdict(firm.register_credential, k, k) for k in quota.CredKind], [LOCKED, "ok", "ok", "ok"])
        self.assertEqual((verdict(firm.set_policy, "PERSONAL_BYO"), firm.policy), (LOCKED, "ENTERPRISE_COMMERCIAL"))

    def test_prefix_leadership_expires_on_time_and_fences_the_old_writer(self):
        gate = self.broker
        self.assertEqual(verdict(gate.begin_prefix_write, "k", requested_k=2), FANOUT)
        old = self.ok(gate.begin_prefix_write, "k")
        self.clock.now = 219.5
        self.assertEqual(verdict(gate.begin_prefix_write, "k"), FANOUT)
        self.assertEqual(verdict(gate.begin_prefix_write, "k", allow_wait=True, timeout_s=0), BUSY)
        self.clock.now = 220.0
        new = self.ok(gate.begin_prefix_write, "k")
        self.assertEqual((old.generation, new.generation, gate.finish_prefix_write(old)), (1, 2, False))
        self.assertEqual(verdict(gate.begin_prefix_write, "k"), FANOUT)
        self.assertIs(gate.mark_cache_written(new), True)
        self.assertIs(self.ok(gate.begin_prefix_write, "k", allow_wait=True, timeout_s=0), False)
        self.assertEqual((gate.finish_prefix_write(new), gate.finish_prefix_write(new)), (True, False))
        for now, sticky in ((339.5, True), (340.0, False)):
            self.clock.now = now
            self.assertIs(gate.is_sticky("k"), sticky)

    def test_sticky_eviction_drops_the_oldest_idle_prefix_and_never_a_live_leader(self):
        gate = self.broker
        with mock.patch.object(quota, "_MAX_STICKY", 3):
            self.ok(gate.begin_prefix_write, "live")
            for key in ("a", "b", "a", "c"):
                gate.finish_prefix_write(self.ok(gate.begin_prefix_write, key))
            self.assertEqual({k: gate.is_sticky(k) for k in ("live", "a", "b", "c")},
                             {"live": True, "a": True, "b": False, "c": True})
            self.assertEqual(len(gate.sticky_until), 3)


class ContentionTests(ContractCase):
    def test_a_second_claim_cannot_enter_between_the_check_and_the_reservation(self):
        broker = api_broker()
        check, intruder = broker.can_admit, Intruder(lambda: broker.acquire_slot("api"))
        with mock.patch.object(broker, "can_admit", side_effect=lambda cred: (check(cred), intruder())[0]):
            self.assertEqual(verdict(broker.acquire_slot, "api"), "ok")
            self.assertEqual(intruder.finish(), (False, BUSY))
        self.assertEqual(broker.state("api").inflight, 1)

    def test_admission_holds_the_controller_and_broker_until_the_slot_is_issued(self):
        ctl = wire.FleetAdmissionController()
        rival = Intruder(lambda: ctl.admit_turn("cli"))
        first = self.ok(ctl.admit_turn, "cli", agent_count=2, savi_record=Evidence(rival))
        self.assertEqual((rival.finish(), ctl.inflight, first.agent_count), ((False, FULL), 1, 2))
        broker = api_broker()
        ctl = wire.FleetAdmissionController(quota_broker=broker)
        throttle = Intruder(lambda: broker.record_throttle("api", 429, 60))
        held = self.ok(ctl.admit_turn, "cli", agent_count=2, savi_record=Evidence(throttle))
        self.assertEqual((throttle.finish(), ctl.inflight, held.admitted), ((False, "ok"), 1, True))
        self.assertEqual((broker.cwnd_sum(), verdict(ctl.admit_turn, "cli")), (0, FULL))

    def test_a_fence_waits_for_the_decision_it_would_overtake(self):
        air = TaintAirlock(clock_ms=Clock())
        air._quarantined[7] = 4
        ctl = wire.FleetAdmissionController(airlock=air)
        fence, check, calls = Intruder(lambda: air.record_context_read("a", 7)), air.check_turn, []

        def checked(agent):
            check(agent)
            calls.append(agent)
            if len(calls) == 2:
                fence()

        with mock.patch.object(air, "check_turn", side_effect=checked):
            decision = self.ok(ctl.admit_turn, "cli", agent_id="a")
        self.assertEqual((fence.finish(), calls), ((False, "ok"), ["a", "a"]))
        self.assertEqual(verdict(ctl.verify_admission, decision, "cli"), E_AIRLOCK_FENCED)

    def test_sixteen_threads_never_exceed_the_quota_window(self):
        broker = api_broker(successes=40)
        for _ in range(8):
            claims = swarm([lambda: verdict(broker.acquire_slot, "api")] * 16)
            self.assertEqual((claims.count("ok"), claims.count(BUSY), broker.state("api").inflight), (8, 8, 8))
            swarm([lambda: broker.release_slot("api")] * 8)
            self.assertEqual(broker.state("api").inflight, 0)
        keys = swarm([lambda: verdict(broker.begin_prefix_write, "k")] * 16)
        self.assertEqual((keys.count("ok"), keys.count(FANOUT)), (1, 15))

    def test_sixteen_threads_share_five_wire_slots_and_release_each_once(self):
        ctl = wire.FleetAdmissionController(t_max=5)
        for _ in range(8):
            issued = []
            codes = swarm([lambda: verdict(lambda: issued.append(ctl.admit_turn("cli", cwnd_sum=8)))] * 16)
            self.assertEqual((codes.count("ok"), codes.count(FULL), ctl.inflight), (5, 11, 5))
            self.assertEqual(len({d.token_hex for d in issued}), 5)
            codes = swarm([lambda d=d: verdict(ctl.release_turn, d) for d in issued * 3])
            self.assertEqual((codes.count("ok"), codes.count(FOREIGN), ctl.inflight), (5, 10, 0))


class RouterContractTests(ContractCase):
    @staticmethod
    def lane(name, privacy=LOCAL, price="1", **changes):
        return pcr.Lane(name, privacy, "m", pcr.Rates(price, "0", price), **changes)

    @staticmethod
    def request(kind=PUBLIC, **changes):
        return pcr.Request(**(dict(request_id="r", sensitivity=kind, input_tokens=90, output_tokens=20) | changes))

    @staticmethod
    def router(lanes, clock=None, **options):
        return pcr.PrivacyCostRouter(lanes, clock_ns=clock or Clock(), wall_clock=lambda: STAMP, **options)

    def test_price_never_buys_a_privacy_tier(self):
        lanes = [self.lane("local", price="9"), self.lane("zdr", ZDR, "3"), self.lane("sub", SUB, "1"),
                 self.lane("tele", TELEM, "0")]
        # The cheapest admitted lane wins, so each answer also proves that every cheaper lane was denied.
        plain, both = pcr.Policy(), pcr.Policy(allow_zdr_for_restricted=True, allow_telemetry=True)
        table = {(PUBLIC, plain): "sub", (PUBLIC, both): "tele", (PRIVATE, plain): "zdr", (PRIVATE, both): "zdr",
                 (RESTRICTED, plain): "local", (RESTRICTED, both): "zdr", (AIR, plain): "local", (AIR, both): "local"}
        for (kind, policy), winner in table.items():
            for gap in (False, True):
                with self.subTest(kind=kind, policy=policy, gap=gap):
                    receipt = self.ok(self.router(lanes, policy=policy, air_gapped=gap).route, self.request(kind))
                    self.assertEqual(receipt.selected_lane, "local" if gap else winner)
        self.assertEqual(verdict(self.router(lanes[1:]).route, self.request(AIR)), "NoCompliantLaneError")

    def test_the_second_boundary_refuses_a_poisoned_table_before_any_charge(self):
        open_to = {PUBLIC: {LOCAL, ZDR, SUB, TELEM}, PRIVATE: {LOCAL, ZDR}, RESTRICTED: {LOCAL, ZDR}, AIR: {LOCAL}}
        for kind, privacy, gap in itertools.product(pcr.Sensitivity, pcr.LanePrivacy, (False, True)):
            expected = privacy is LOCAL if gap else privacy in open_to[kind]
            self.assertIs(pcr.boundary_holds(kind, privacy, gap), expected, (kind, privacy, gap))
        self.assertIs(pcr.boundary_holds("PUBLIC_OPEN_SOURCE", LOCAL, False), False)
        router = self.router([self.lane("local"), self.lane("sub", SUB)])
        with mock.patch.object(pcr, "_BASE", {PRIVATE: frozenset(pcr.LanePrivacy)}):
            self.assertEqual(verdict(router.route, self.request(PRIVATE)), "PrivacyBoundaryError")
        self.assertEqual((router.spent_usd, router.pending_count), (0, 0))

    def test_exclusions_follow_one_ladder_and_every_limit_is_inclusive(self):
        x = dict(enabled=False, context_window=109, capabilities=())
        ask = dict(kind=PRIVATE, required_capabilities={"tools"}, max_p95_ms=199, per_request_max_usd="0.000109999999")
        rule, faults = dict(allowed_lane_ids=["free"]), {"open", "limit"}
        options = dict(air_gapped=True, max_in_flight=1, session_budget_usd="0.000109999999")
        # Each row names the reason that must be reported now and the one repair that exposes the next reason.
        ladder = [("DISABLED", x, dict(enabled=True)), ("POLICY_DENIED", rule, dict(allowed_lane_ids=["free", "x"])),
                  ("AIR_GAPPED", options, dict(air_gapped=False)), ("SENSITIVITY_DENIED", ask, dict(kind=PUBLIC)),
                  ("TELEMETRY_DISABLED", rule, dict(allow_telemetry=True)), ("CIRCUIT_OPEN", "open", None),
                  ("RATE_LIMITED", "limit", None), ("IN_FLIGHT_LIMIT", options, dict(max_in_flight=2)),
                  ("CONTEXT_WINDOW", x, dict(context_window=110)),
                  ("CAPABILITY_MISMATCH", x, dict(capabilities={"tools"})), ("LATENCY_SLA", ask, dict(max_p95_ms=200)),
                  ("PER_REQUEST_BUDGET", ask, dict(per_request_max_usd="0.00011")),
                  ("SESSION_BUDGET", options, dict(session_budget_usd="0.00011")), ("LOWER_UTILITY", {}, {})]
        for reason, target, fix in ladder:
            router = self.router([self.lane("free", price="0", capabilities=["tools"]), self.lane("x", TELEM, **x)],
                                 policy=pcr.Policy(**rule), **options)
            self.assertEqual(verdict(router.route, self.request(AIR)), "ok")
            for fault in faults:
                (router.open_circuit if fault == "open" else router.rate_limit)("x", 5)
            try:
                rows = router.route(self.request(**ask)).rejected_lanes
            except pcr.NoCompliantLaneError as exc:
                rows = exc.rejected_lanes
            self.assertEqual({r.lane_id: r.reason for r in rows}.get("x"), reason)
            faults.discard(target) if fix is None else target.update(fix)

    def test_cold_price_is_held_and_only_a_confirmed_hit_refunds_the_discount(self):
        lane = pcr.Lane("a", ZDR, "m", pcr.Rates("10", "1", "20"))
        ask = self.request(PRIVATE, input_tokens=1000, output_tokens=100, kv_tokens=900, kv_sha256="ab" * 32)
        router = self.router([lane])
        cold = self.ok(router.route, ask)
        self.assertEqual((cold.estimated_cost_usd, cold.predicted_p95_ms), (Decimal("0.012"), 200))
        self.assertEqual(verdict(router.complete, cold, success=True, kv_hit_confirmed=True), "ValueError")
        self.assertEqual([verdict(router.complete, cold, success=True) for _ in range(2)], ["ok", "ValueError"])
        warm = self.ok(router.route, ask)
        self.assertEqual((warm.estimated_cost_usd, warm.predicted_p95_ms), (Decimal("0.0039"), 50))
        self.assertEqual((router.spent_usd, warm.kv_affinity_hit), (Decimal("0.024"), True))
        self.assertEqual(verdict(router.complete, replace(warm), success=True), "ValueError")
        self.assertEqual(verdict(router.complete, warm, success=False, kv_hit_confirmed=True), "ValueError")
        self.assertEqual(verdict(router.complete, warm, success=True, kv_hit_confirmed=True), "ok")
        self.assertEqual(router.spent_usd, Decimal("0.0159"))
        self.assertEqual(verdict(router.complete, self.ok(router.route, ask), success=True), "ok")
        self.assertEqual((router.spent_usd, router.pending_count), (Decimal("0.0279"), 0))

    def test_ledger_edges_quotes_and_amounts_are_exact(self):
        book = pcr.BudgetLedger("1")
        self.assertEqual([book.try_charge(c, "0.6") for c in ("0.600000000001", "0.6", "0.400000000001", "0.4", "0")],
                         [False, True, False, True, True])
        reasons = [book.rejection(cost, "1") for cost in ("0.000000000001", "2", "0")]
        self.assertEqual(reasons, ["SESSION_BUDGET", "PER_REQUEST_BUDGET", None])
        self.assertEqual([verdict(book.refund, cost) for cost in ("1.000000000001", "1", "0.1")],
                         ["ValueError", "ok", "ValueError"])
        rates, cold, warm, out = pcr.Rates("3.000001", "0.3", "15.5"), *map(Fraction, ("3.000001", "0.3", "15.5"))
        for size, kv, made, hit in ((10**6, 999_999, 10**6, True), (7, 3, 1, False), (7, 3, 1, True), (0, 0, 0, True)):
            cached = kv if hit else 0
            exact = ((size - cached) * cold + cached * warm + made * out) / 10**6
            self.assertEqual(Fraction(self.ok(pcr.quote, rates, size, kv, made, hit)), exact)
        for bad in (1, 0.5, "-1", "1e3", "01", "1000000", "0.0000000000001", "", "NaN", Decimal("-0"), Decimal("inf")):
            self.assertEqual(verdict(pcr.money, bad), "ValueError", bad)
        self.assertEqual(verdict(pcr.Rates, "1", "1.000001", "1"), "ValueError")

    def test_selection_weighs_latency_breaks_ties_by_name_and_rotates_in_order(self):
        self.assertEqual(self.ok(pcr.utility, "0.000001", 3, "0.000002"), 7_000_000)
        lanes = [self.lane("slow", price="1", cold_p95_ms=200), self.lane("fast", price="2", cold_p95_ms=50)]
        for weight, winner in (("0", "slow"), ("0.000001", "fast")):
            self.assertEqual(self.ok(self.router(lanes, usd_per_ms=weight).route, self.request()).selected_lane, winner)
        twins = [self.lane(name) for name in "cab"]
        self.assertEqual(self.ok(self.router(twins).route, self.request()).selected_lane, "a")
        ring = self.router(twins, strategy="round_robin")
        order = [self.ok(ring.route, self.request()).selected_lane for _ in range(4)]
        ring.rate_limit("b", 1)
        self.assertEqual(order + [self.ok(ring.route, self.request()).selected_lane], ["a", "b", "c", "a", "c"])

    def test_a_tripped_breaker_admits_one_probe_at_its_deadline(self):
        clock = Clock()
        router = self.router([self.lane("a")], clock, failure_cooldown_ns=100, reservation_ttl_ns=1000)
        stale, bad = (self.ok(router.route, self.request()) for _ in range(2))
        router.complete(bad, success=False)
        router.open_circuit("a", 50)
        for now, state in ((99, OPEN), (100, HALF_OPEN)):
            clock.now = now
            self.assertIs(router.breaker_state("a"), state)
        probe = self.ok(router.route, self.request())
        router.complete(stale, success=True)
        self.assertIs(router.breaker_state("a"), HALF_OPEN)
        with self.assertRaisesRegex(pcr.NoCompliantLaneError, "a=HALF_OPEN_IN_FLIGHT"):
            router.route(self.request())
        router.complete(probe, success=False)
        clock.now = 199
        self.assertIs(router.breaker_state("a"), OPEN)
        clock.now = 200
        router.complete(self.ok(router.route, self.request()), success=True)
        self.assertIs(router.breaker_state("a"), READY)
        clock.now = 199
        self.assertEqual(verdict(router.route, self.request()), "ValueError")

    def test_an_abandoned_reservation_expires_at_its_deadline_and_settles_once(self):
        for refund, spent in ((False, Decimal("0.00011")), (True, Decimal(0))):
            clock = Clock()
            router = self.router([self.lane("a")], clock, reservation_ttl_ns=50, refund_expired=refund)
            lost = self.ok(router.route, self.request())
            for clock.now, reaped in ((49, 0), (50, 1), (51, 0)):
                self.assertEqual(router.reap(), reaped)
            self.assertEqual((router.spent_usd, router.pending_count, router.expired_count), (spent, 0, 1))
            self.assertIs(router.breaker_state("a"), OPEN)
            self.assertEqual(verdict(router.complete, lost, success=True), "ValueError")


if __name__ == "__main__":
    unittest.main()
