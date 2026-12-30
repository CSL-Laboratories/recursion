"""Contracts of the routing package: ZDR lane algebra, tiered budgets and deterministic decisions.

* Admission is an idempotent, pointwise projection; its filters commute and never widen each other.
* The router steps down a tier when money, health or shape rules one out, and never across a privacy lane.
* Held plus settled money equals the reported spend after every event, checked against a Fraction model.
* One input gives one answer, whatever the lane order, mapping order or thread interleaving.

Expected values come from literal tables and models here, never from the code under test. Clocks are injected.
"""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
import random
import sys
import sysconfig
import threading
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from fractions import Fraction
from functools import partial
from unittest import mock

from recursion_core.routing import privacy_cost_router as pcr
from recursion_core.routing.privacy_cost_router import (Breaker, Lane, LanePrivacy, Policy, PrivacyCostRouter, Rates,
                                                        Rejection, Request, Sensitivity, admitted_lanes)
from recursion_core.routing.router import decide, route_decision
from recursion_core.routing.tests import fixtures as fx

PUBLIC, PRIVATE, RESTRICTED, AIR = KINDS = tuple(Sensitivity)
LOCAL, ZDR, SUB, TELEM = CLASSES = tuple(LanePrivacy)
FLAGS = (False, True)
# One row per sensitivity, one column per lane class; "zdr" and "tele" need that opt-in.
GRID = {PUBLIC: ("yes", "yes", "yes", "tele"), PRIVATE: ("yes", "yes", "no", "no"),
        RESTRICTED: ("yes", "zdr", "no", "no"), AIR: ("yes", "no", "no", "no")}
KV = hashlib.sha256(b"synthetic span").hexdigest()
UNIT = Decimal("0.0011")   # the cold price of ask() on a lane at 1 USD per million
WARM = Decimal("0.0002")   # the same with its 900-token span warm
WALL = datetime(2026, 12, 29, 14, 30, tzinfo=timezone(timedelta(hours=2)))


def lane(name: str, privacy: LanePrivacy = LOCAL, price: object = "1", cold: int = 200, **kwargs) -> Lane:
    rates = Rates(str(price), "0", str(price))
    return Lane(name, privacy, "model", rates, cold_p95_ms=cold, warm_p95_ms=cold, **kwargs)


def ask(kind: Sensitivity = PRIVATE, **kwargs) -> Request:
    return replace(Request("r", kind, 1000, 100), **kwargs)


def warm(kind: Sensitivity = PRIVATE, **kwargs) -> Request:
    return ask(kind, kv_tokens=900, kv_sha256=KV, **kwargs)


class ContractCase(unittest.TestCase):
    maxDiff = None
    TIERS = (lane("premium", ZDR, 4, 100), lane("standard", ZDR, 2, 200), lane("economy", LOCAL, 1, 900),
             lane("bait", SUB, 0, 1))

    def setUp(self) -> None:
        self.tick = 0

    def router(self, lanes, **kwargs) -> PrivacyCostRouter:
        return PrivacyCostRouter(lanes, **{"clock_ns": lambda: self.tick, "wall_clock": lambda: WALL, **kwargs})

    def tiered(self, **kwargs) -> PrivacyCostRouter:
        return self.router(self.TIERS, usd_per_ms="0.001", **kwargs)  # latency dominates: bait, premium, ...

    def attempt(self, router: PrivacyCostRouter, request: Request) -> tuple:
        """``(receipt, lane id, {other lane: reason})``; a refusal has no receipt and no lane."""
        try:
            receipt = router.route(request)
        except pcr.NoCompliantLaneError as refused:
            return None, None, refused.reasons
        except Exception as broken:
            raise AssertionError("a well-formed request is routed or refused with reasons") from broken
        self.assertEqual(receipt.rejected_lanes, tuple(sorted(receipt.rejected_lanes)))
        return receipt, receipt.selected_lane, {row.lane_id: row.reason for row in receipt.rejected_lanes}

    @staticmethod
    def settle(router: PrivacyCostRouter, receipt, success: bool = True, confirmed: bool = False) -> bool:
        try:
            router.complete(receipt, success=success, kv_hit_confirmed=confirmed)
        except ValueError:
            return False
        except Exception as broken:
            raise AssertionError("a receipt settles or is refused with ValueError") from broken
        return True

    def refuses(self, *builds) -> None:
        for index, build in enumerate(builds):
            with self.assertRaises(ValueError, msg=f"refusal {index}"):
                build()


class ZdrProjectionTests(ContractCase):
    FLEET = tuple(lane(f"{privacy.name[:3]}-{'on' if on else 'off'}-{'in' if listed else 'out'}", privacy, enabled=on)
                  for privacy in CLASSES for on in (True, False) for listed in (True, False))
    LISTED = frozenset(item.lane_id for item in FLEET if item.lane_id.endswith("-in"))
    WORLDS = tuple(itertools.product(KINDS, FLAGS, FLAGS, FLAGS, FLAGS))

    def admit(self, kind, zdr=False, tele=False, listed=False, gap=False, lanes=None):
        policy = Policy(zdr, tele, self.LISTED if listed else None)
        return admitted_lanes(ask(kind), self.FLEET if lanes is None else lanes, policy, air_gapped=gap)

    def expected(self, item, kind, zdr, tele, listed, gap) -> str | None:
        cell = GRID[kind][CLASSES.index(item.privacy)]
        if not item.enabled:
            return "DISABLED"
        if listed and item.lane_id not in self.LISTED:
            return "POLICY_DENIED"
        if gap and item.privacy is not LOCAL:
            return "AIR_GAPPED"
        if cell == "no" or (cell == "zdr" and not zdr):
            return "SENSITIVITY_DENIED"
        return "TELEMETRY_DISABLED" if cell == "tele" and not tele else None

    def test_every_world_matches_the_literal_grid_with_its_first_decisive_reason(self) -> None:
        for world in self.WORLDS:
            wanted = [(item, self.expected(item, *world)) for item in self.FLEET]
            self.assertEqual(self.admit(*world), (tuple(item for item, why in wanted if why is None), tuple(
                Rejection(item.lane_id, why) for item, why in wanted if why)), world)

    def test_admission_is_an_idempotent_pointwise_projection_whose_filters_commute(self) -> None:
        shuffled = random.Random(4).sample(self.FLEET, len(self.FLEET))
        for world in self.WORLDS:
            admitted, rejected = self.admit(*world, lanes=shuffled)
            self.assertEqual(self.admit(*world, lanes=admitted), (admitted, ()), world)
            self.assertEqual(list(admitted), [x for x in shuffled if self.admit(*world, lanes=[x])[0]], world)
            denied = [x for x in shuffled if x not in admitted]
            self.assertEqual(self.admit(*world, lanes=denied), ((), rejected), world)
        for flags in itertools.product(KINDS, FLAGS, FLAGS):
            base = self.admit(*flags)[0]
            local = tuple(item for item in base if item.privacy is LOCAL)
            listed = tuple(item for item in base if item.lane_id in self.LISTED)
            both = self.admit(*flags, listed=True, gap=True)[0]
            self.assertEqual((self.admit(*flags, gap=True)[0], self.admit(*flags, listed=True)[0]), (local, listed))
            self.assertEqual(both, self.admit(*flags, listed=True, lanes=local)[0])
            self.assertEqual(both, self.admit(*flags, gap=True, lanes=listed)[0])
            self.assertTrue(both)

    def test_each_opt_in_moves_exactly_one_cell_and_sensitivity_only_narrows(self) -> None:
        closed, zdr, tele, both = ({(kind, item.privacy) for kind in KINDS for item in self.admit(kind, *flags)[0]}
                                   for flags in ((False, False), (True, False), (False, True), (True, True)))
        self.assertEqual((len(closed), zdr - closed, tele - closed), (7, {(RESTRICTED, ZDR)}, {(PUBLIC, TELEM)}))
        self.assertEqual(both, zdr | tele)
        for flags in itertools.product(FLAGS, repeat=4):
            chain = [{item.lane_id for item in self.admit(kind, *flags)[0]} for kind in KINDS]
            for wider, narrower in itertools.pairwise(chain):
                self.assertLessEqual(narrower, wider, flags)

    def test_admission_is_blind_to_price_speed_shape_and_request_economics(self) -> None:
        free = dict(rates=Rates("0", "0", "0"), cold_p95_ms=0, warm_p95_ms=0, capabilities={"tools", "vision"})
        dear = dict(rates=Rates("99999", "0", "99999"), context_window=1)
        lure = [replace(x, **(free if x.privacy in (SUB, TELEM) else dear)) for x in self.FLEET]
        for world in self.WORLDS:
            plain, tempted = self.admit(*world), self.admit(*world, lanes=lure)
            self.assertEqual(([x.lane_id for x in plain[0]], plain[1]), ([x.lane_id for x in tempted[0]], tempted[1]))
        starved = warm(PRIVATE, max_p95_ms=0, per_request_max_usd="0", required_capabilities={"vision"})
        self.assertEqual(admitted_lanes(starved, self.FLEET), admitted_lanes(ask(PRIVATE), self.FLEET))

    def test_the_hard_boundary_bounds_every_policy_and_rejects_lookalikes(self) -> None:
        for kind, gap in itertools.product(KINDS, FLAGS):
            wanted = [LOCAL] if gap or kind is AIR else list(CLASSES) if kind is PUBLIC else [LOCAL, ZDR]
            self.assertEqual([p for p in CLASSES if pcr.boundary_holds(kind, p, gap)], wanted, (kind, gap))
            self.assertLessEqual({item.privacy for item in self.admit(kind, True, True, gap=gap)[0]}, set(wanted))
        for pair in ((PUBLIC.value, LOCAL), (PUBLIC, LOCAL.value), (None, LOCAL), (LOCAL, PUBLIC)):
            self.assertIs(pcr.boundary_holds(*pair, False), False, pair)

    def test_a_corrupt_lane_table_is_caught_before_the_clock_or_the_budget(self) -> None:
        reads = []
        router = self.router([lane("z", SUB), lane("m"), lane("b", TELEM)], clock_ns=lambda: reads.append(1) or 0)
        with mock.patch.object(pcr, "admitted_lanes", lambda request, lanes, *a, **k: (tuple(lanes)[::-1], ())):
            for kind in (PRIVATE, RESTRICTED, AIR):
                with self.assertRaisesRegex(pcr.PrivacyBoundaryError, f"admitted b, z for {kind.value}$"):
                    router.route(ask(kind))
        self.assertEqual((reads, router.pending_count, router.spent_usd), ([], 0, 0))

    def test_fleet_size_identity_and_flags_are_exact(self) -> None:
        full, twins = [lane(f"n{index:03d}") for index in range(256)], [lane("same"), lane("same", ZDR)]
        self.assertEqual(len(self.attempt(self.router(full), ask())[2]), 255)
        self.assertEqual(admitted_lanes(ask(), full), (tuple(full), ()))
        self.refuses(lambda: admitted_lanes(ask(), [*full, lane("extra")]), lambda: self.router([*full, lane("extra")]),
                     lambda: admitted_lanes(ask(), twins), lambda: self.router(twins),
                     lambda: admitted_lanes(ask(), full, air_gapped=1), lambda: Policy(allow_telemetry=1),
                     lambda: Policy(allow_zdr_for_restricted=1), lambda: pcr.parse_sensitivity("private_repo"))


class TieredBudgetTests(ContractCase):
    def test_the_session_budget_steps_down_one_tier_at_a_time_and_never_across_privacy(self) -> None:
        router, spent = self.tiered(session_budget_usd=UNIT * 11), Decimal(0)
        for price, tier in ((4, "premium"), (4, "premium"), (2, "standard"), (1, "economy")):
            receipt, name, reasons = self.attempt(router, ask())
            spent += UNIT * price
            self.assertEqual((name, reasons.get("bait")), (tier, "SENSITIVITY_DENIED"))
            self.assertEqual((receipt.estimated_cost_usd, router.spent_usd), (UNIT * price, spent))
        drained = {"premium": "SESSION_BUDGET", "standard": "SESSION_BUDGET", "bait": "SENSITIVITY_DENIED"}
        self.assertEqual(self.attempt(router, ask())[1:], (None, {**drained, "economy": "SESSION_BUDGET"}))
        self.assertEqual(self.attempt(router, ask(PUBLIC))[1], "bait")
        self.assertEqual((router.spent_usd, router.pending_count), (UNIT * 11, 5))

    def test_both_caps_are_inclusive_to_the_last_trillionth(self) -> None:
        for price, name, below in ((4, "premium", "standard"), (2, "standard", "economy"), (1, "economy", None)):
            exact, short = UNIT * price, UNIT * price - Decimal("1e-12")
            for cap, winner in ((exact, name), (short, below)):
                by_request = self.attempt(self.tiered(), ask(per_request_max_usd=cap))
                by_session = self.attempt(self.tiered(session_budget_usd=cap), ask())
                self.assertEqual((by_request[1], by_session[1]), (winner, winner))
            self.assertEqual(by_request[2].get(name), "PER_REQUEST_BUDGET")
            self.assertEqual(by_session[2].get(name), "SESSION_BUDGET")

    def test_one_lane_reports_its_faults_in_a_fixed_order_as_each_is_lifted(self) -> None:
        router = self.router([lane("x", context_window=1100, capabilities={"tools"})], max_in_flight=1,
                             session_budget_usd=UNIT * 3)
        fixed = dict(output_tokens=101, required_capabilities={"vision"}, max_p95_ms=199, per_request_max_usd="0")

        def fault(**fix) -> str | None:
            fixed.update(fix)
            return self.attempt(router, ask(**fixed))[2].get("x")

        router.open_circuit("x", 10)
        router.rate_limit("x", 5)
        seen = [fault()]
        for self.tick in (10, 30):
            free = self.attempt(router, ask(input_tokens=0, output_tokens=0))[0]
            if self.tick == 10:
                router.rate_limit("x", 20)
            seen += [fault(), self.settle(router, free), fault()]
        seen += [fault(output_tokens=100), fault(required_capabilities={"tools"}), fault(max_p95_ms=200)]
        fixed["per_request_max_usd"] = UNIT
        for _ in range(3):
            self.assertTrue(self.settle(router, self.attempt(router, ask(**fixed))[0]))
        seen += [fault(per_request_max_usd="0"), fault(per_request_max_usd=UNIT)]
        self.assertEqual(seen, ["CIRCUIT_OPEN", "HALF_OPEN_IN_FLIGHT", True, "RATE_LIMITED", "IN_FLIGHT_LIMIT", True,
                                "CONTEXT_WINDOW", "CAPABILITY_MISMATCH", "LATENCY_SLA", "PER_REQUEST_BUDGET",
                                "PER_REQUEST_BUDGET", "SESSION_BUDGET"])

    def test_a_warm_price_ranks_a_lane_but_only_the_cold_price_buys_it(self) -> None:
        router = self.router([lane("a", price=1), lane("b", price=2)], session_budget_usd=UNIT * 5, usd_per_ms="0")
        router.rate_limit("a", 1)
        self.assertTrue(self.settle(router, self.attempt(router, warm())[0]))
        self.tick = 1
        hot, name, reasons = self.attempt(router, warm())
        self.assertEqual((name, reasons), ("b", {"a": "LOWER_UTILITY"}))
        self.assertEqual((hot.estimated_cost_usd, router.spent_usd), (WARM * 2, UNIT * 4))
        self.assertEqual(self.attempt(router, warm())[1:], ("a", {"b": "SESSION_BUDGET"}))
        self.assertEqual([self.settle(router, hot, success, True) for success in FLAGS], [False, True])
        self.assertEqual(router.spent_usd, UNIT * 3 + WARM * 2)

    def test_money_is_conserved_through_every_lifecycle_path(self) -> None:
        prices = {"a": 1, "b": 3, "c": 2}
        for refund in FLAGS:
            self.tick, draw, seen = 0, random.Random(20261229), Counter()
            router = self.router([lane(n, price=p) for n, p in prices.items()], session_budget_usd="0.3",
                                 reservation_ttl_ns=60, failure_cooldown_ns=7, refund_expired=refund)
            held, settled = [], Fraction(0)
            for _ in range(500):
                self.tick += draw.randint(0, 9)
                lost = [row for row in held if row[2] <= self.tick]
                held = [row for row in held if row[2] > self.tick]
                settled += 0 if refund else sum(row[1] for row in lost)
                seen["expired"] += len(lost)
                self.assertEqual((router.reap(), router.expired_count), (len(lost), seen["expired"]))
                if held and draw.random() < 0.45:
                    receipt, cold, _ = held.pop(draw.randrange(len(held)))
                    success = draw.random() < 0.8
                    confirmed = success and receipt.kv_affinity_hit and draw.random() < 0.6
                    self.assertTrue(self.settle(router, receipt, success, confirmed))
                    settled += Fraction(WARM) * prices[receipt.selected_lane] if confirmed else cold
                    seen["confirmed" if confirmed else "success" if success else "failed"] += 1
                else:
                    receipt, name, _ = self.attempt(router, warm() if draw.random() < 0.7 else ask())
                    seen["routed" if receipt else "refused"] += 1
                    if receipt:
                        unit = WARM if receipt.kv_affinity_hit else UNIT
                        self.assertEqual(receipt.estimated_cost_usd, unit * prices[name])
                        held.append((receipt, Fraction(UNIT) * prices[name], self.tick + 60))
                self.assertEqual(Fraction(router.spent_usd), settled + sum(row[1] for row in held))
                self.assertEqual(router.pending_count, len(held))
            self.assertEqual((len(seen), min(seen.values()) > 0), (6, True), seen)


class HealthTests(ContractCase):
    def test_overlapping_outages_keep_the_later_end_and_stay_on_their_lane(self) -> None:
        router = self.router([lane("x"), lane("y")])
        for duration in (100, 10):
            router.open_circuit("x", duration)
            router.rate_limit("y", duration)
        for self.tick, state, wanted in (
                (99, Breaker.OPEN, (None, {"x": "CIRCUIT_OPEN", "y": "RATE_LIMITED"})),
                (100, Breaker.HALF_OPEN, ("x", {"y": "LOWER_UTILITY"}))):
            self.assertEqual((router.breaker_state("x"), router.breaker_state("y")), (state, Breaker.READY))
            self.assertEqual(self.attempt(router, ask())[1:], wanted)

    def test_only_the_first_result_of_a_generation_moves_the_breaker(self) -> None:
        router = self.router([lane("x")], failure_cooldown_ns=10)
        first, second, third = (self.attempt(router, warm())[0] for _ in range(3))
        self.assertTrue(self.settle(router, first, success=False))
        self.tick = 5
        self.assertTrue(self.settle(router, second, success=False) and self.settle(router, third))
        self.assertEqual((router.breaker_state("x"), router.cache_entries), (Breaker.OPEN, 0))
        for self.tick, success, after in ((10, False, (Breaker.OPEN, 0)), (20, True, (Breaker.READY, 1))):
            self.assertTrue(self.settle(router, self.attempt(router, warm())[0], success))
            self.assertEqual((router.breaker_state("x"), router.cache_entries), after)

    def test_an_expired_receipt_is_dead_and_respects_a_newer_generation(self) -> None:
        for reopened, state in ((False, Breaker.OPEN), (True, Breaker.HALF_OPEN)):
            self.tick = 0
            router = self.router([lane("x")], reservation_ttl_ns=20, failure_cooldown_ns=10)
            lost = self.attempt(router, ask())[0]
            if reopened:
                router.open_circuit("x", 5)
            self.tick = 20
            self.assertFalse(self.settle(router, lost))
            self.assertEqual((router.breaker_state("x"), router.expired_count), (state, 1))


class DeterminismTests(ContractCase):
    def test_the_winner_is_the_least_exact_cost_plus_weighted_latency_then_name(self) -> None:
        self.assertEqual(pcr.utility("0.0011", 200, "0.000001"), 1_300_000_000)
        draw, ties = random.Random(7), 0
        for _ in range(150):
            table = {f"n{i}": (draw.randint(0, 3), draw.choice((0, 1100, 2200))) for i in range(6)}
            lanes = [lane(name, price=price, cold=cold) for name, (price, cold) in table.items()]
            score = {name: Fraction(UNIT) * price + Fraction(cold, 1_000_000) for name, (price, cold) in table.items()}
            best = [name for name in sorted(score) if score[name] == min(score.values())]
            ties += len(best) > 1
            receipt, name, reasons = self.attempt(self.router(draw.sample(lanes, 6)), ask())
            self.assertEqual((name, receipt.predicted_p95_ms), (best[0], table[best[0]][1]))
            self.assertEqual(reasons, {other: "LOWER_UTILITY" for other in table if other != name})
        self.assertGreater(ties, 20)

    def test_any_registration_order_replays_the_same_receipts(self) -> None:
        def replay(lanes, strategy) -> list:
            self.tick, draw, out = 0, random.Random(11), []
            router = self.router(lanes, strategy=strategy, session_budget_usd="0.2", failure_cooldown_ns=40,
                                 policy=Policy(allow_telemetry=True))
            for n in range(120):
                self.tick += draw.randint(1, 20)
                receipt, _, reasons = self.attempt(router, warm(draw.choice(KINDS), request_id=f"q{n}"))
                out.append(receipt.canonical_json() if receipt else reasons)
                if receipt:
                    self.settle(router, receipt, draw.random() < 0.8)
            return [*out, router.spent_usd]

        lanes = [*self.TIERS, lane("tele", TELEM, 0, 5), lane("spare", LOCAL, 1, 900)]
        for strategy in ("utility", "round_robin"):
            wanted = replay(lanes, strategy)
            self.assertGreater(sum(type(row) is str for row in wanted), 60)
            for order in (lanes[::-1], lanes[3:] + lanes[:3], sorted(lanes, key=lambda x: x.cold_p95_ms)):
                self.assertEqual(replay(order, strategy), wanted)

    def test_round_robin_ignores_price_and_a_refusal_does_not_turn_the_ring(self) -> None:
        router = self.router([lane("c", price=0), lane("a", price=9), lane("b", SUB, 0)], strategy="round_robin")
        requests = (ask(), ask(max_p95_ms=0), ask(PUBLIC), ask(PUBLIC), ask(), ask(), ask(PUBLIC))
        self.assertEqual([self.attempt(router, x)[1] for x in requests], ["a", None, "b", "c", "a", "c", "a"])
        self.assertEqual(self.attempt(router, ask(PUBLIC))[2], dict.fromkeys("ac", "ROUND_ROBIN"))

    def test_a_receipt_round_trips_in_utc_without_the_digest_and_refuses_forgery(self) -> None:
        receipt = self.attempt(self.tiered(), warm())[0]
        rows = [{"lane_id": "bait", "reason": "SENSITIVITY_DENIED"}, {"lane_id": "economy", "reason": "LOWER_UTILITY"},
                {"lane_id": "standard", "reason": "LOWER_UTILITY"}]
        wanted = {"request_id": "r", "sensitivity": "PRIVATE_REPO", "selected_lane": "premium", "rejected_lanes": rows,
                  "estimated_cost_usd": "0.0044", "kv_affinity_hit": False, "predicted_p95_ms": 100,
                  "privacy_boundary_passed": True, "decided_at": "2026-12-29T12:30:00.000000Z"}
        text = receipt.canonical_json()
        self.assertEqual(text, json.dumps(wanted, sort_keys=True, separators=(",", ":")))
        self.assertEqual(pcr.loads_receipt(text), wanted)
        self.assertNotIn(KV, text + repr(receipt) + repr(warm()))
        for edit in ({"privacy_boundary_passed": False}, {"rejected_lanes": rows[::-1]}, {"selected_lane": "bait"},
                     {"rejected_lanes": [{"lane_id": "bait", "reason": "TOO_SLOW"}]}, {"note": "x"}):
            self.refuses(lambda: pcr.validate_receipt({**wanted, **edit}))


class DecisionTests(ContractCase):
    MODELS = {"claude_code": "claude-model-a", "codex": "codex-model-a", "opencode": "anthropic/model-b",
              "pi": "xai/model-c", "hermes": "xai/model-d"}
    TASKS = [{"task_kind": kind, "tags": tags, "hand_pick": hand}
             for kind in (None, "review", "search", "other") for tags in (None, ["slow"], ["slow", "cheap", "cheap"])
             for hand in (None, {"engine": "codex", "model": None}, {"engine": "hermes", "model": "picked"})]

    def expected(self, routable, policy, task) -> dict:
        hand, chain = task["hand_pick"], [("default", None, "claude_code", None)]
        if hand:
            chain = [("hand_pick", None, hand["engine"], hand["model"])]
        else:
            chain[:0] = [("config", "cheap-to-opencode", "opencode", None)] * ("cheap" in (task["tags"] or ()))
            chain[:0] = [("config", "search-to-pi", "pi", None)] * (task["task_kind"] == "search")
            chain[:0] = [("config", "review-to-codex", "codex", "codex-model-b")] * (task["task_kind"] == "review")
        tried = []
        for reason, rule, engine, model in chain:
            model, why = model or self.MODELS[engine], None if engine in routable else f"down_{engine}"
            source = f"rule:{rule}" if rule else reason
            tried.append({"source": source, "engine": engine, "model": model, "skipped": why})
            common = {"engine": engine, "rule": rule, "candidates": tried, "hand_pick": hand}
            if why is None:
                login = next(row for row in fx.CONFIG["logins"] if engine in row["engines"])
                return {**common, "ok": True, "reason": reason, "model": model, "login": login["id"],
                        "vendor": login["vendor"], "connection": {"kind": login["kind"], "id": login["connection_id"]}}
            if policy == "refuse":
                break
        code = {"config": "rule"}.get(reason, reason) + "_engine_unavailable"
        return {**common, "ok": False, "code": code, "reason": why}

    def test_every_routable_subset_policy_and_task_matches_the_model_and_leaves_inputs_alone(self) -> None:
        downs = {engine: f"down_{engine}" for engine in self.MODELS}
        subsets = [set(names) for size in range(6) for names in itertools.combinations(self.MODELS, size)]
        for policy in ("skip", "refuse"):
            config = fx.config({**fx.CONFIG, "undetected_rule": policy})
            for routable, task in itertools.product(subsets, self.TASKS):
                seen, wanted = fx.detection(routable, downs), self.expected(routable, policy, task)
                before = copy.deepcopy((seen, task))
                got = decide(config, seen, task)
                self.assertEqual(got, wanted, (policy, routable, task))
                got["candidates"].clear()
                flipped = {"engines": dict(reversed(seen["engines"].items()))}
                turned = {**task, "tags": task["tags"] and task["tags"][::-1]}
                self.assertEqual(decide(config, flipped, turned), wanted)
                self.assertEqual((seen, task), before)

    def test_a_bad_snapshot_or_task_is_refused_whole_and_names_its_reason(self) -> None:
        config, good = fx.config(), fx.detection(set(self.MODELS))
        for row in ({"routable": True, "reason": "x"}, {"routable": 1, "reason": None}, {"routable": False}, None,
                    {"routable": False, "reason": "Not A Code"}):
            got = decide(config, {"engines": {**good["engines"], "hermes": row}}, {})
            self.assertEqual((got["ok"], got["reason"]), (False, "detection_malformed"), row)
        for snap, why in ((None, "detection_unavailable"), ({}, "detection_unavailable"),
                          ({"engines": []}, "detection_malformed"), ({"engines": {}}, "not_detected"),
                          ({"engines": {**good["engines"], "ghost": {"routable": True}}}, "detection_malformed")):
            self.assertEqual(decide(config, snap, {})["reason"], why)
        bare = fx.config(routes={name: row for name, row in fx.ROUTES.items() if name != "pi"})
        self.assertEqual(decide(bare, good, {"hand_pick": {"engine": "pi"}})["reason"], "route_not_configured")
        for task in ([], {"task_kind": ""}, {"tags": "cheap"}, {"tags": [""]}):
            self.assertEqual(decide(config, good, task).get("code"), "bad_task", task)
        for hand in ("codex", {"engine": "ghost"}, {"engine": "pi", "why": 1}, {"engine": "pi", "model": "a b"}):
            self.assertEqual(decide(config, good, {"hand_pick": hand}).get("code"), "bad_hand_pick", hand)

    def test_the_control_event_is_a_detached_projection_of_a_routed_decision(self) -> None:
        routed = decide(fx.config(), fx.SENTRY, {"task_kind": "search", "tags": ["cheap"]})
        event, connection = route_decision(routed), {"kind": "api_key", "id": "anthropic-api"}
        chosen = {"engine": "opencode", "model": "anthropic/model-b"}
        skipped = {"engine": "pi", "model": "xai/model-c", "skipped": "not_on_path"}
        self.assertEqual(event, {"chosen": {**chosen, "connection": connection}, "reason": "config", "hand_pick": None,
                                 "candidates": [skipped, {**chosen, "skipped": None}]})
        event["chosen"]["connection"].clear()
        self.assertEqual(routed["connection"], connection)
        self.assertIsNone(route_decision(decide(fx.config(), None, {})))


class ContentionTests(ContractCase):
    def race(self, *calls) -> list:
        """Start every call at once; no thread outlives the race, and a free-threaded build keeps its GIL off."""
        start, before = threading.Barrier(len(calls), timeout=60), threading.active_count()
        with ThreadPoolExecutor(len(calls)) as pool:
            out = list(pool.map(lambda call: (start.wait(), call())[1], calls))
        self.assertEqual(threading.active_count(), before)
        if sysconfig.get_config_var("Py_GIL_DISABLED") and sys.flags.gil != 1:
            self.assertIs(sys._is_gil_enabled(), False)
        return out

    def test_a_contended_downgrade_grants_exactly_the_sequential_multiset(self) -> None:
        def drain(router, count) -> Counter:
            return Counter(self.attempt(router, ask((PRIVATE, PUBLIC)[n % 4 == 3]))[1] for n in range(count))

        router, alone = (self.tiered(session_budget_usd=UNIT * 47) for _ in range(2))
        total = sum(self.race(*[lambda: drain(router, 16)] * 8), Counter())
        self.assertEqual(total, {"premium": 11, "standard": 1, "economy": 1, "bait": 32, None: 83})
        self.assertEqual(total, drain(alone, 128))
        self.assertEqual((router.spent_usd, router.pending_count), (UNIT * 47, 45))

    def test_a_contended_ring_is_perfectly_fair_and_each_receipt_settles_once(self) -> None:
        router = self.router([lane("a"), lane("b", ZDR), lane("c"), lane("s", SUB)], strategy="round_robin")
        held = sum(self.race(*[lambda: [router.route(ask()) for _ in range(12)]] * 8), [])
        self.assertEqual(Counter(item.selected_lane for item in held), {"a": 32, "b": 32, "c": 32})
        self.assertFalse(self.settle(router, replace(held[0])))
        wins = self.race(*[lambda: sum(self.settle(router, item) for item in held)] * 8)
        self.assertEqual((sum(wins), router.pending_count, router.spent_usd), (96, 0, UNIT * 96))

    def test_contended_charges_refunds_and_reaps_are_counted_once(self) -> None:
        ledger = pcr.BudgetLedger("0.1")
        self.assertEqual(sum(self.race(*[lambda: sum(ledger.try_charge("0.001", "1") for _ in range(40))] * 8)), 100)
        self.race(*[lambda: [ledger.refund("0.001") for _ in range(12)]] * 8)
        self.assertEqual(ledger.spent, Decimal("0.004"))
        self.refuses(lambda: ledger.refund("0.004000000001"))
        router = self.router([lane("x")], reservation_ttl_ns=5, refund_expired=True)
        self.race(*[lambda: [router.route(ask()) for _ in range(10)]] * 8)
        self.assertEqual((router.pending_count, router.spent_usd), (80, UNIT * 80))
        self.tick = 5
        self.assertEqual(sum(self.race(*[router.reap] * 8)), 80)
        self.assertEqual((router.pending_count, router.expired_count, router.spent_usd), (0, 80, 0))

    def test_every_state_change_holds_its_lock(self) -> None:
        """``gate`` runs inside each critical section. Two threads can meet at its barrier only if a lock is gone
        (either one of the pair), so correct code always times the first one out."""
        meeting, entered, met = threading.Barrier(2), [], []

        class Ledger(pcr.BudgetLedger):
            _spent = property(lambda self: (gate(), self.total)[1], lambda self, new: setattr(self, "total", new))

        class Cache(pcr.KvAffinity):
            def _advance(self, now_ns):
                gate()
                return super()._advance(now_ns)

        def gate() -> None:
            entered.append(1)
            with suppress(threading.BrokenBarrierError):
                meeting.wait(0.5)
                met.append(1)

        for name, rival in (("route", "reap"), ("complete", "open"), ("limit", "state"), ("charge", "refund"),
                            ("reject", "refund"), ("remember", "hit")):
            meeting.abort()  # the gate stands open while the subjects are built
            router = self.router([lane("x"), lane("y")], clock_ns=lambda: (gate(), 0)[1])
            ledger, cache, receipt = Ledger("1"), Cache(4, 10), router.route(ask())
            ledger.try_charge("0.5", "1")
            span = "a", "m", KV, 1, 0
            calls = {"route": partial(router.route, ask()), "hit": partial(cache.hit, *span),
                     "reap": router.reap, "complete": partial(router.complete, receipt, success=True),
                     "open": partial(router.open_circuit, "y", 1), "limit": partial(router.rate_limit, "y", 1),
                     "charge": partial(ledger.try_charge, "0.1", "1"), "refund": partial(ledger.refund, "0.1"),
                     "reject": partial(ledger.rejection, "0.1", "1"), "state": partial(router.breaker_state, "y"),
                     "remember": partial(cache.remember, *span)}
            entered.clear()
            meeting.reset()  # from here only a second thread in a critical section could open it
            self.race(calls[name], calls[rival])
            self.assertGreaterEqual(len(entered), 2, (name, rival))
            self.assertEqual(met, [], (name, rival))


if __name__ == "__main__":
    unittest.main()
