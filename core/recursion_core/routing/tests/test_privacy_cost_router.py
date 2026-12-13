"""The privacy-lane and cost router: hard privacy lanes, exact money, KV affinity, the reaper and 16 threads.

Every test builds its own router with an injected monotonic clock (and, where the stamp matters, an injected
wall clock), so no test depends on the host's time or speed. Helpers live on ``RouterTestCase``.
"""

from __future__ import annotations

import ast
import hashlib
import itertools
import json
import random
import sys
import sysconfig
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import ROUND_FLOOR, Decimal, localcontext
from fractions import Fraction
from pathlib import Path
from threading import Barrier, Lock
from unittest import mock

from recursion_core.routing import privacy_cost_router as pcr
from recursion_core.routing.privacy_cost_router import (Breaker, BudgetLedger, KvAffinity, Lane, LanePrivacy,
                                                        NoCompliantLaneError, Policy, PrivacyBoundaryError,
                                                        PrivacyCostRouter, Rates, Request, Sensitivity,
                                                        admitted_lanes, boundary_holds, canonical_usd, kv_digest,
                                                        loads_receipt, money, parse_sensitivity, quote, utility,
                                                        validate_rfc3339)

PUBLIC = Sensitivity.PUBLIC_OPEN_SOURCE
PRIVATE = Sensitivity.PRIVATE_REPO
RESTRICTED = Sensitivity.RESTRICTED_SECRET_ADJACENT
AIR = Sensitivity.AIR_GAPPED_ONLY
NON_PUBLIC = (PRIVATE, RESTRICTED, AIR)
LOCAL = LanePrivacy.LOCAL_ZERO_EGRESS
ZDR = LanePrivacy.BYOK_ZDR_CONTRACT
SUB = LanePrivacy.SUBSCRIPTION_PUBLIC_ONLY
TELEM = LanePrivacy.TELEMETRY_MANDATORY_UNTRUSTED
KV = hashlib.sha256(b"synthetic tokenizer v1 / leading span").hexdigest()
STAMP = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
EXPECTED_TABLE = {PUBLIC: {LOCAL, ZDR, SUB, TELEM}, PRIVATE: {LOCAL, ZDR}, RESTRICTED: {LOCAL}, AIR: {LOCAL}}


class RouterTestCase(unittest.TestCase):
    """Shared helpers; holds no test of its own."""

    class Clock:
        def __init__(self, tick: int = 0) -> None:
            self.tick = tick

        def __call__(self) -> int:
            return self.tick

    class EvilStr(str):
        def __eq__(self, other: object) -> bool:
            return True

        def __hash__(self) -> int:
            return hash("PUBLIC_OPEN_SOURCE")

    class EvilDecimal(Decimal):
        def is_finite(self) -> bool:
            return True

        def adjusted(self) -> int:
            return 0

    @staticmethod
    def lane(name: str, privacy: LanePrivacy = LOCAL, price: str = "1", **kwargs) -> Lane:
        return Lane(name, privacy, "model", Rates(price, "0", price), **kwargs)

    @staticmethod
    def request(sensitivity: Sensitivity = PRIVATE, **kwargs) -> Request:
        return replace(Request("r", sensitivity, 1000, 100), **kwargs)

    @classmethod
    def warm(cls, sensitivity: Sensitivity = PRIVATE, **kwargs) -> Request:
        return cls.request(sensitivity, kv_tokens=900, kv_sha256=KV, **kwargs)

    @staticmethod
    def router(lanes, **kwargs) -> PrivacyCostRouter:
        kwargs.setdefault("wall_clock", lambda: STAMP)
        return PrivacyCostRouter(lanes, **kwargs)

    def assert_refused(self, router: PrivacyCostRouter, request: Request) -> dict:
        with self.assertRaises(NoCompliantLaneError) as caught:
            router.route(request)
        return caught.exception.reasons


class PrivacyLaneTests(RouterTestCase):
    def test_lane_table_cross_product_and_both_selectors(self) -> None:
        lanes = [self.lane("local"), self.lane("zdr", ZDR), self.lane("sub", SUB), self.lane("tele", TELEM)]
        for zdr, tele, gap in itertools.product((False, True), repeat=3):
            policy = Policy(allow_zdr_for_restricted=zdr, allow_telemetry=tele)
            matrix = {
                PUBLIC: {"local", "zdr", "sub"} | ({"tele"} if tele else set()),
                PRIVATE: {"local", "zdr"},
                RESTRICTED: {"local", "zdr"} if zdr else {"local"},
                AIR: {"local"},
            }
            for kind, expected in matrix.items():
                expected = {"local"} if gap else expected
                yes, no = admitted_lanes(self.request(kind), lanes, policy, air_gapped=gap)
                self.assertEqual({x.lane_id for x in yes}, expected)
                self.assertEqual({x.lane_id for x in no}, {"local", "zdr", "sub", "tele"} - expected)
                for candidate, strategy in itertools.product(lanes, ("utility", "round_robin")):
                    single = self.router([candidate], policy=policy, air_gapped=gap, strategy=strategy)
                    if candidate.lane_id in expected:
                        self.assertEqual(single.route(self.request(kind)).selected_lane, candidate.lane_id)
                    else:
                        self.assertIn(candidate.lane_id, self.assert_refused(single, self.request(kind)))

    def test_non_public_work_never_reaches_a_public_only_lane_under_any_incentive(self) -> None:
        bait = dict(context_window=2_000_000, capabilities={"tools", "vision", "structured_json"},
                    cold_p95_ms=1, warm_p95_ms=0)
        policy = Policy(allow_telemetry=True, allow_zdr_for_restricted=True)
        for strategy in ("utility", "round_robin"):
            lanes = [self.lane("000_telem", TELEM, "0", **bait), self.lane("001_sub", SUB, "0", **bait),
                     self.lane("zzz_local", LOCAL, "99999", cold_p95_ms=900_000, warm_p95_ms=900_000)]
            clock = self.Clock()
            router = self.router(lanes, policy=policy, strategy=strategy, clock_ns=clock,
                                 session_budget_usd="999999")
            for n in range(3):
                router.complete(router.route(self.warm(PUBLIC, request_id=f"p{n}")), success=True)
            self.assertGreaterEqual(router.cache_entries, 1)
            for kind, n in itertools.product(NON_PUBLIC, range(8)):
                receipt = router.route(self.warm(kind, request_id=f"{kind.name}{n}", per_request_max_usd="999999"))
                self.assertEqual(receipt.selected_lane, "zzz_local")
                router.complete(receipt, success=True)
            spent = router.spent_usd
            cases = [
                ("budget", dict(session_budget_usd="0"), {}),
                ("per_request", {}, dict(per_request_max_usd="0")),
                ("latency", {}, dict(max_p95_ms=0)),
                ("context", {}, dict(input_tokens=1_000_000, output_tokens=1_000_000)),
                ("capability", {}, dict(required_capabilities={"vision"})),
                ("air_gapped", dict(air_gapped=True), {}),
                ("allowlist", dict(policy=Policy(allow_telemetry=True, allowed_lane_ids={"000_telem"})), {}),
            ]
            for name, build, ask in cases:
                with self.subTest(strategy=strategy, case=name):
                    for kind in NON_PUBLIC:
                        target = self.router(lanes, **{"policy": policy, "strategy": strategy, **build})
                        reasons = self.assert_refused(target, self.request(kind, **ask))
                        self.assertIn(reasons["000_telem"], {"SENSITIVITY_DENIED", "AIR_GAPPED", "POLICY_DENIED"})
                        self.assertIn(reasons["001_sub"], {"SENSITIVITY_DENIED", "AIR_GAPPED", "POLICY_DENIED"})
                        self.assertEqual((target.pending_count, target.spent_usd), (0, Decimal(0)))
            router.open_circuit("zzz_local", 10)
            for kind in NON_PUBLIC:
                self.assertEqual(self.assert_refused(router, self.request(kind)),
                                 {"000_telem": "SENSITIVITY_DENIED", "001_sub": "SENSITIVITY_DENIED",
                                  "zzz_local": "CIRCUIT_OPEN"})
            clock.tick = 10
            router.rate_limit("zzz_local", 10)
            for kind in NON_PUBLIC:
                self.assertEqual(self.assert_refused(router, self.request(kind))["zzz_local"], "RATE_LIMITED")
            self.assertEqual(router.spent_usd, spent)

    def test_unknown_or_forged_classification_is_refused(self) -> None:
        for text in ("private_repo", "PRIVATE", "PUBLIC", "", " PUBLIC_OPEN_SOURCE", "PUBLIC_OPEN_SOURCE\n",
                     self.EvilStr("PUBLIC_OPEN_SOURCE"), None, 1, PUBLIC, b"PUBLIC_OPEN_SOURCE"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_sensitivity(text)
        self.assertIs(parse_sensitivity("AIR_GAPPED_ONLY"), AIR)
        for forged in ("PUBLIC_OPEN_SOURCE", self.EvilStr("PUBLIC_OPEN_SOURCE"), None, 0):
            with self.subTest(forged=forged), self.assertRaises(ValueError):
                Request("r", forged, 1, 1)
        with self.assertRaises(ValueError):
            self.router([self.lane("x")]).route({"sensitivity": "PUBLIC_OPEN_SOURCE"})
        with self.assertRaises(ValueError):
            Lane("x", "LOCAL_ZERO_EGRESS", "m", Rates("1", "0", "1"))
        for sensitivity, privacy in itertools.product((PUBLIC, "PUBLIC_OPEN_SOURCE", None), (SUB, "SUB", None)):
            if sensitivity is not PUBLIC or privacy is not SUB:
                self.assertFalse(boundary_holds(sensitivity, privacy, False))

    def test_a_table_that_admits_a_forbidden_lane_refuses_the_whole_request(self) -> None:
        def everything(request, lanes, policy=None, *, air_gapped=False):
            return tuple(lanes), ()

        def no_clock():
            raise AssertionError("the clock was read for a refused request")

        lanes = [self.lane("a_sub", SUB, "0"), self.lane("b_tel", TELEM, "0"), self.lane("c_local")]
        router = self.router(lanes, policy=Policy(allow_telemetry=True), clock_ns=no_clock)
        with mock.patch.object(pcr, "admitted_lanes", everything):
            for kind in NON_PUBLIC:
                with self.assertRaises(PrivacyBoundaryError):
                    router.route(self.request(kind))
            gapped = self.router(lanes, air_gapped=True, clock_ns=no_clock)
            with self.assertRaises(PrivacyBoundaryError):
                gapped.route(self.request(PUBLIC))
            open_router = self.router(lanes)
            self.assertEqual(open_router.route(self.request(PUBLIC)).selected_lane, "a_sub")
        self.assertEqual((router.pending_count, router.spent_usd), (0, Decimal(0)))

    def test_boundary_matrix(self) -> None:
        for kind, privacy, gap in itertools.product(Sensitivity, LanePrivacy, (False, True)):
            if gap or kind is AIR:
                expected = privacy is LOCAL
            elif privacy in (SUB, TELEM):
                expected = kind is PUBLIC
            else:
                expected = True
            self.assertIs(boundary_holds(kind, privacy, gap), expected, (kind, privacy, gap))
            if not gap:
                self.assertLessEqual({p for p in LanePrivacy if p in EXPECTED_TABLE[kind]},
                                     {p for p in LanePrivacy if boundary_holds(kind, p, False)})

    def test_all_denied_never_reads_clock_cache_cost_health_or_score(self) -> None:
        def forbidden(*args, **kwargs):
            raise AssertionError("an ineligible lane was inspected")

        router = self.router([self.lane("sub", SUB), self.lane("tele", TELEM)], clock_ns=forbidden,
                             wall_clock=forbidden, policy=Policy(allow_telemetry=True))
        with (mock.patch.object(router, "_unavailable", side_effect=forbidden),
              mock.patch.object(router._cache, "hit", side_effect=forbidden),
              mock.patch.object(pcr, "quote", side_effect=forbidden),
              mock.patch.object(pcr, "utility", side_effect=forbidden)):
            reasons = self.assert_refused(router, self.warm())
        self.assertEqual(reasons, {"sub": "SENSITIVITY_DENIED", "tele": "SENSITIVITY_DENIED"})
        self.assertEqual(router.pending_count, 0)

    def test_a_kv_digest_is_shown_only_to_eligible_lanes(self) -> None:
        lanes = [self.lane("local", LOCAL, "1"), self.lane("sub", SUB, "0"), self.lane("zdr", ZDR),
                 self.lane("tele", TELEM, "0")]
        router = self.router(lanes, policy=Policy(allow_telemetry=True), clock_ns=lambda: 100)
        public = router.route(self.warm(PUBLIC))
        self.assertEqual(public.selected_lane, "sub")
        router.complete(public, success=True)
        router.rate_limit("zdr", 10)
        with (mock.patch.object(router._cache, "hit", wraps=router._cache.hit) as reads,
              mock.patch.object(router._cache, "remember", wraps=router._cache.remember) as writes,
              mock.patch.object(router, "_unavailable", wraps=router._unavailable) as health):
            decision = router.route(self.warm(PRIVATE))
            router.complete(decision, success=True)
            reads.assert_called_once_with("local", "model", KV, 900, 100)
            writes.assert_called_once_with("local", "model", KV, 900, 100)
            self.assertEqual([c.args[1].lane_id for c in health.call_args_list], ["local", "zdr"])
        self.assertEqual(decision.selected_lane, "local")
        self.assertFalse(decision.kv_affinity_hit)
        self.assertNotIn(KV, decision.canonical_json())
        self.assertNotIn(KV, repr(self.warm()))

    def test_defaults_allowlist_and_global_air_gap(self) -> None:
        lanes = [self.lane("ext", ZDR), self.lane("local", enabled=False), self.lane("sub", SUB),
                 self.lane("cheap", TELEM)]
        accepted, blocked = admitted_lanes(self.request(PUBLIC), lanes)
        self.assertEqual([x.lane_id for x in accepted], ["ext", "sub"])
        self.assertEqual([r.reason for r in blocked], ["DISABLED", "TELEMETRY_DISABLED"])
        ids = {"ext", "local"}
        policy = Policy(allowed_lane_ids=ids, allow_telemetry=True)
        ids.add("sub")
        router = self.router(lanes, policy=policy, air_gapped=True)
        self.assertEqual(self.assert_refused(router, self.request(PUBLIC)),
                         {"ext": "AIR_GAPPED", "local": "DISABLED", "sub": "POLICY_DENIED", "cheap": "POLICY_DENIED"})
        self.assertEqual(self.assert_refused(self.router(lanes, policy=Policy(allowed_lane_ids=set())),
                                             self.request(PUBLIC))["ext"], "POLICY_DENIED")
        self.assertEqual(self.assert_refused(self.router([]), self.request(PUBLIC)), {})

    def test_malformed_inputs_are_refused(self) -> None:
        for build in (
            lambda: Policy(allow_telemetry=1), lambda: Policy(allow_zdr_for_restricted="true"),
            lambda: Policy(allowed_lane_ids="local"),
            lambda: self.router([self.lane("x")], air_gapped=0),
            lambda: self.router([self.lane("x"), self.lane("x", SUB)]),
            lambda: self.router([self.lane(f"x{i}") for i in range(257)]),
            lambda: self.router(None), lambda: self.router([], usd_per_ms="0.2"),
            lambda: self.router([], strategy="any"), lambda: self.router([], reservation_ttl_ns=0),
            lambda: self.router([], refund_expired=1), lambda: self.router([], wall_clock=1),
            lambda: self.lane("x", enabled=1), lambda: self.lane("x", capabilities={"unknown"}),
            lambda: self.lane("x", cold_p95_ms=1, warm_p95_ms=2), lambda: self.lane("-x"),
            lambda: self.lane(self.EvilStr("x")), lambda: self.lane("x" * 65),
            lambda: self.request(input_tokens=True), lambda: self.request(output_tokens=-1),
            lambda: self.request(kv_tokens=1), lambda: self.request(kv_sha256=KV),
            lambda: self.request(kv_tokens=1, kv_sha256=KV + "\n"), lambda: self.request(kv_tokens=1001, kv_sha256=KV),
            lambda: self.request(kv_tokens=1, kv_sha256=KV.upper()),
            lambda: self.request(required_capabilities="tools"), lambda: self.request(per_request_max_usd=0.2),
        ):
            with self.assertRaises(ValueError):
                build()


class MoneyTests(RouterTestCase):
    def test_amount_domain_and_exponent_attacks(self) -> None:
        for good, spelled in (("0", "0"), ("0.000000000001", "0.000000000001"), ("999999.999999999999",
                              "999999.999999999999"), ("1.50", "1.5"), (Decimal("2.000"), "2"),
                              (Decimal("1E-12"), "0.000000000001"), (Decimal("12E+4"), "120000")):
            self.assertEqual(canonical_usd(money(good)), spelled)
        hostile = ["1e10000000", "1e99999999", "1E5", "-1", "+1", "01", " 1", "1\n", "1.", ".5", "NaN", "Infinity",
                   "0.0000000000001", "1000000", "1" * 20, "\u0661", "1_0", self.EvilStr("1"), 0.2, 1, True, None,
                   Decimal("1e99999999"), Decimal("1e10000000"), Decimal("0e1000000"), Decimal("0e-1000000"),
                   Decimal("1" + "0" * 200_000 + "e-200000"), Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity"),
                   Decimal("-0"), Decimal("-1"), Decimal("1e-13"), Decimal("1000000"), Decimal("1.0000000000001"),
                   self.EvilDecimal("1e99999999"), self.EvilDecimal("1")]
        started = time.perf_counter()
        for value in hostile:
            with self.subTest(value=repr(value)[:40]), self.assertRaises(ValueError):
                money(value)
        self.assertLess(time.perf_counter() - started, 5.0)

    def test_a_hostile_caller_context_neither_counts_nor_changes(self) -> None:
        rates = Rates("3.000001", "0.3", "15")
        baseline = (quote(rates, 123_457, 99_999, 8_765, True), utility("0.123456789012", 987, "0.000001"),
                    canonical_usd(Decimal("0.100000000000")))
        receipt = self.router([self.lane("only", price="3.000001")]).route(self.request())
        with localcontext(prec=1, Emax=1, Emin=-1, rounding=ROUND_FLOOR) as ctx:
            before = repr(ctx)
            inside = (quote(rates, 123_457, 99_999, 8_765, True), utility("0.123456789012", 987, "0.000001"),
                      canonical_usd(Decimal("0.100000000000")))
            again = self.router([self.lane("only", price="3.000001")]).route(self.request())
            self.assertEqual(repr(ctx), before)
        self.assertEqual(inside, baseline)
        self.assertEqual(again.canonical_json(), receipt.canonical_json())

    def test_quote_matches_an_exact_fraction_oracle(self) -> None:
        draw = random.Random(742)
        for _ in range(300):
            spelled = [f"{draw.randint(0, 99999)}.{draw.randint(0, 999999):06d}" for _ in range(3)]
            low, high = sorted(spelled[:2], key=Decimal)
            rates = Rates(high, low, spelled[2])
            tokens = draw.randint(0, 1_000_000)
            kv, out, hit = draw.randint(0, tokens), draw.randint(0, 1_000_000), draw.random() < 0.5
            cached = kv if hit else 0
            expected = (Fraction(tokens - cached) * Fraction(rates.input_per_million)
                        + Fraction(cached) * Fraction(rates.cached_per_million)
                        + Fraction(out) * Fraction(rates.output_per_million)) / 1_000_000
            self.assertEqual(Fraction(quote(rates, tokens, kv, out, hit)), expected)
        for bad in (("1", "2", "1"), ("100000", "0", "0"), ("0.0000001", "0", "0")):
            with self.assertRaises(ValueError):
                Rates(*bad)

    def test_ledger_boundaries_and_refunds(self) -> None:
        ledger = BudgetLedger("0.003")
        self.assertEqual(ledger.rejection("0.002", "0.001"), "PER_REQUEST_BUDGET")
        self.assertTrue(ledger.try_charge("0.002", "1"))
        self.assertEqual(ledger.rejection("0.0011", "1"), "SESSION_BUDGET")
        self.assertFalse(ledger.try_charge("0.0011", "1"))
        self.assertTrue(ledger.try_charge("0.001", "1"))
        self.assertEqual(ledger.spent, Decimal("0.003"))
        self.assertTrue(ledger.try_charge("0", "0"))
        with self.assertRaises(ValueError):
            ledger.refund("0.0031")
        ledger.refund("0.003")
        self.assertEqual(ledger.spent, Decimal(0))
        full = BudgetLedger("999999.999999999999")
        self.assertTrue(full.try_charge("999999.999999999999", "999999.999999999999"))
        self.assertEqual(full.rejection("0.000000000001", "1"), "SESSION_BUDGET")


class KvAffinityTests(RouterTestCase):
    def test_key_domain(self) -> None:
        cache = KvAffinity(4, 10)
        for args in (("-a", "m", KV, 1, 0), ("a", "m", KV.upper(), 1, 0), ("a", "m", KV, 0, 0),
                     ("a", "m", KV, 1, -1), ("a", "m", KV, True, 0), ("a", self.EvilStr("m"), KV, 1, 0)):
            with self.assertRaises(ValueError):
                cache.hit(*args)
        for bad in ((0, 1), (1, 0), (True, 1)):
            with self.assertRaises(ValueError):
                KvAffinity(*bad)

    def test_a_read_promotes_recency_without_renewing_the_ttl(self) -> None:
        cache = KvAffinity(2, 100)
        cache.remember("a", "m", KV, 5, 0)
        self.assertTrue(cache.hit("a", "m", KV, 5, 99))
        self.assertFalse(cache.hit("a", "m", KV, 4, 99))
        self.assertFalse(cache.hit("b", "m", KV, 5, 99))
        self.assertFalse(cache.hit("a", "m", KV, 5, 100))
        self.assertEqual(len(cache), 0)

    def test_lru_eviction_and_a_regressed_clock_reads_cold(self) -> None:
        cache = KvAffinity(2, 1000)
        digests = [hashlib.sha256(bytes([n])).hexdigest() for n in range(3)]
        cache.remember("a", "m", digests[0], 1, 0)
        cache.remember("a", "m", digests[1], 1, 1)
        self.assertTrue(cache.hit("a", "m", digests[0], 1, 2))
        cache.remember("a", "m", digests[2], 1, 3)
        self.assertTrue(cache.hit("a", "m", digests[0], 1, 4))
        self.assertFalse(cache.hit("a", "m", digests[1], 1, 4))
        self.assertFalse(cache.hit("a", "m", digests[0], 1, 3))
        cache.remember("a", "m", digests[1], 1, 2)
        self.assertFalse(cache.hit("a", "m", digests[1], 1, 5))

    def test_expired_spans_leave_before_an_unexpired_one_is_evicted(self) -> None:
        cache = KvAffinity(2, 10)
        old, new, extra = (hashlib.sha256(bytes([n])).hexdigest() for n in range(3))
        cache.remember("a", "m", old, 1, 0)
        cache.remember("a", "m", new, 1, 5)
        self.assertTrue(cache.hit("a", "m", old, 1, 6))
        cache.remember("a", "m", extra, 1, 10)
        self.assertTrue(cache.hit("a", "m", new, 1, 10))
        self.assertTrue(cache.hit("a", "m", extra, 1, 10))
        cache.remember("a", "m", old, 1, 11)
        self.assertTrue(cache.hit("a", "m", old, 1, 20))

    def test_kv_digest_separates_trust_domains(self) -> None:
        one, two = kv_digest("workspace-a", b"system prompt"), kv_digest("workspace-b", b"system prompt")
        self.assertNotEqual(one, two)
        self.assertEqual(one, kv_digest("workspace-a", b"system prompt"))
        self.assertNotEqual(kv_digest("a", b"b\x00c"), kv_digest("ab", b"c"))
        for bad in (("ws", "text"), ("ws", bytearray(b"x")), ("", b"x"), ("w s", b"x"), (self.EvilStr("ws"), b"x")):
            with self.assertRaises(ValueError):
                kv_digest(*bad)


class HealthAndBudgetTests(RouterTestCase):
    def test_every_exclusion_and_its_precedence(self) -> None:
        clock = self.Clock()
        tools = {"tools"}
        lanes = [self.lane("a_open"), self.lane("b_rate", capabilities=tools),
                 self.lane("c_small", context_window=1000), self.lane("d_caps"),
                 self.lane("e_slow", cold_p95_ms=5000, warm_p95_ms=5000, capabilities=tools),
                 self.lane("f_dear", price="2000", capabilities=tools),
                 self.lane("g_ok", price="900", capabilities=tools),
                 self.lane("h_more", price="901", capabilities=tools)]
        router = self.router(lanes, clock_ns=clock, session_budget_usd="1.9")
        router.open_circuit("a_open", 5)
        router.rate_limit("a_open", 5)
        router.rate_limit("b_rate", 5)
        receipt = router.route(self.request(required_capabilities=tools, max_p95_ms=1000))
        self.assertEqual(receipt.selected_lane, "g_ok")
        self.assertEqual({r.lane_id: r.reason for r in receipt.rejected_lanes}, {
            "a_open": "CIRCUIT_OPEN", "b_rate": "RATE_LIMITED", "c_small": "CONTEXT_WINDOW",
            "d_caps": "CAPABILITY_MISMATCH", "e_slow": "LATENCY_SLA", "f_dear": "PER_REQUEST_BUDGET",
            "h_more": "LOWER_UTILITY"})
        reasons = self.assert_refused(router, self.request(request_id="again", required_capabilities=tools,
                                                              max_p95_ms=1000))
        self.assertEqual((reasons["g_ok"], reasons["h_more"]), ("SESSION_BUDGET", "SESSION_BUDGET"))
        one = self.router([self.lane("x")], max_in_flight=1)
        one.route(self.request())
        self.assertEqual(self.assert_refused(one, self.request()), {"x": "IN_FLIGHT_LIMIT"})

    def test_a_clock_that_moves_backwards_is_refused(self) -> None:
        clock = self.Clock(10)
        router = self.router([self.lane("x")], clock_ns=clock)
        router.complete(router.route(self.request()), success=True)
        spent = router.spent_usd
        clock.tick = 9
        with self.assertRaises(ValueError):
            router.route(self.request(request_id="late"))
        self.assertEqual((router.pending_count, router.spent_usd), (0, spent))
        for bad in (-1, 2**63, True, 1.0):
            with self.assertRaises(ValueError):
                self.router([self.lane("x")], clock_ns=lambda: bad).route(self.request())

    def test_an_open_breaker_admits_one_probe_after_its_cooldown(self) -> None:
        clock = self.Clock()
        router = self.router([self.lane("x")], clock_ns=clock, failure_cooldown_ns=50)
        router.complete(router.route(self.request()), success=False)
        self.assertIs(router.breaker_state("x"), Breaker.OPEN)
        self.assertEqual(self.assert_refused(router, self.request()), {"x": "CIRCUIT_OPEN"})
        clock.tick = 50
        self.assertIs(router.breaker_state("x"), Breaker.HALF_OPEN)
        probe = router.route(self.request(request_id="probe"))
        self.assertEqual(self.assert_refused(router, self.request()), {"x": "HALF_OPEN_IN_FLIGHT"})
        router.complete(probe, success=True)
        self.assertIs(router.breaker_state("x"), Breaker.READY)

    def test_a_stale_probe_cannot_reset_a_newer_breaker_or_warm_the_cache(self) -> None:
        clock = self.Clock()
        router = self.router([self.lane("x")], clock_ns=clock, failure_cooldown_ns=10)
        router.open_circuit("x", 10)
        clock.tick = 10
        probe = router.route(self.warm())
        router.open_circuit("x", 100)
        router.complete(probe, success=True)
        self.assertIs(router.breaker_state("x"), Breaker.OPEN)
        self.assertEqual(router.cache_entries, 0)

    def test_the_cold_price_is_held_until_a_trusted_confirmation(self) -> None:
        router = self.router([self.lane("x")])
        router.complete(router.route(self.warm()), success=True)
        self.assertEqual(router.spent_usd, Decimal("0.0011"))
        hot = router.route(self.warm(request_id="hot"))
        self.assertTrue(hot.kv_affinity_hit)
        self.assertEqual(hot.estimated_cost_usd, Decimal("0.0002"))
        self.assertEqual(router.spent_usd, Decimal("0.0022"))
        with self.assertRaises(ValueError):
            router.complete(hot, success=False, kv_hit_confirmed=True)
        router.complete(hot, success=True, kv_hit_confirmed=True)
        self.assertEqual(router.spent_usd, Decimal("0.0013"))
        with self.assertRaises(ValueError):
            router.complete(hot, success=True)
        cold = router.route(self.request(request_id="cold"))
        with self.assertRaises(ValueError):
            router.complete(cold, success=True, kv_hit_confirmed=True)
        with self.assertRaises(ValueError):
            router.complete(replace(cold), success=True)
        self.assertEqual(router.pending_count, 1)

    def test_a_zero_cost_lane_at_exact_exhaustion_still_obeys_privacy(self) -> None:
        router = self.router([self.lane("paid"), self.lane("free_sub", SUB, "0")], session_budget_usd="0.0011")
        router.complete(router.route(self.request()), success=True)
        self.assertEqual(self.assert_refused(router, self.request()),
                         {"paid": "SESSION_BUDGET", "free_sub": "SENSITIVITY_DENIED"})
        self.assertEqual(router.route(self.request(PUBLIC)).selected_lane, "free_sub")


class ReaperTests(RouterTestCase):
    def test_an_abandoned_reservation_expires_frees_its_slot_and_keeps_its_charge(self) -> None:
        clock = self.Clock()
        router = self.router([self.lane("x")], clock_ns=clock, max_in_flight=1, reservation_ttl_ns=100)
        lost = router.route(self.request(request_id="lost"))
        clock.tick = 99
        self.assertEqual(self.assert_refused(router, self.request()), {"x": "IN_FLIGHT_LIMIT"})
        self.assertEqual(router.reap(), 0)
        clock.tick = 100
        self.assertEqual(router.reap(), 1)
        self.assertEqual((router.pending_count, router.expired_count), (0, 1))
        self.assertEqual(router.spent_usd, Decimal("0.0011"))
        with self.assertRaises(ValueError):
            router.complete(lost, success=True)
        self.assertIs(router.breaker_state("x"), Breaker.OPEN)

    def test_route_reaps_on_its_own_and_refund_expired_returns_the_hold(self) -> None:
        clock = self.Clock()
        router = self.router([self.lane("x")], clock_ns=clock, max_in_flight=1, reservation_ttl_ns=100,
                             failure_cooldown_ns=1, refund_expired=True)
        router.route(self.warm(request_id="lost"))
        self.assertEqual(router.spent_usd, Decimal("0.0011"))
        clock.tick = 101
        self.assertEqual(self.assert_refused(router, self.request()), {"x": "CIRCUIT_OPEN"})
        self.assertEqual((router.expired_count, router.pending_count, router.spent_usd), (1, 0, Decimal(0)))
        clock.tick = 102
        fresh = router.route(self.request(request_id="fresh"))
        router.complete(fresh, success=True)
        self.assertIs(router.breaker_state("x"), Breaker.READY)
        self.assertEqual((router.spent_usd, router.cache_entries), (Decimal("0.0011"), 0))

    def test_an_expired_probe_reopens_the_breaker_instead_of_holding_the_slot(self) -> None:
        clock = self.Clock()
        router = self.router([self.lane("x")], clock_ns=clock, failure_cooldown_ns=10, reservation_ttl_ns=30)
        router.open_circuit("x", 10)
        clock.tick = 10
        router.route(self.request(request_id="probe"))
        clock.tick = 39
        self.assertEqual(self.assert_refused(router, self.request()), {"x": "HALF_OPEN_IN_FLIGHT"})
        clock.tick = 40
        self.assertEqual(self.assert_refused(router, self.request()), {"x": "CIRCUIT_OPEN"})
        clock.tick = 50
        router.complete(router.route(self.request(request_id="next")), success=True)
        self.assertIs(router.breaker_state("x"), Breaker.READY)

    def test_reaping_follows_deadline_order(self) -> None:
        clock = self.Clock()
        router = self.router([self.lane("x")], clock_ns=clock, reservation_ttl_ns=10, failure_cooldown_ns=1)
        kept = []
        for tick in (0, 3, 6, 9):
            clock.tick = tick
            kept.append(router.route(self.request(request_id=f"t{tick}")))
        router.complete(kept[1], success=True)
        clock.tick = 13
        self.assertEqual(router.reap(), 1)
        clock.tick = 16
        self.assertEqual(router.reap(), 1)
        clock.tick = 100
        self.assertEqual(router.reap(), 1)
        self.assertEqual((router.pending_count, router.expired_count), (0, 3))


class SelectionTests(RouterTestCase):
    def test_price_against_latency_and_an_exact_tie_goes_to_the_first_lane_id(self) -> None:
        fast = self.lane("fast", price="2", cold_p95_ms=100)
        cheap = self.lane("cheap", price="1", cold_p95_ms=1000)
        self.assertEqual(self.router([fast, cheap], usd_per_ms="0.00001").route(self.request()).selected_lane,
                         "fast")
        self.assertEqual(self.router([fast, cheap], usd_per_ms="0").route(self.request()).selected_lane, "cheap")
        twins = [self.lane(name) for name in ("m", "b", "z", "a", "q")]
        for order in itertools.permutations(twins):
            receipt = self.router(order).route(self.request())
            self.assertEqual(receipt.selected_lane, "a")
            self.assertEqual([r.lane_id for r in receipt.rejected_lanes], ["b", "m", "q", "z"])

    def test_a_warm_span_changes_the_winner_until_it_expires(self) -> None:
        clock = self.Clock()
        lanes = [self.lane("a", price="1"), self.lane("b", price="1.1")]
        router = self.router(lanes, clock_ns=clock, cache_ttl_ns=100)
        with mock.patch.object(router, "_choose", side_effect=lambda c: [p for p in c if p.lane.lane_id == "b"][0]):
            router.complete(router.route(self.warm()), success=True)
        warm = router.route(self.warm(request_id="w"))
        self.assertEqual((warm.selected_lane, warm.kv_affinity_hit, warm.predicted_p95_ms), ("b", True, 50))
        router.complete(warm, success=True, kv_hit_confirmed=True)
        clock.tick = 200
        cold = router.route(self.warm(request_id="c"))
        self.assertEqual((cold.selected_lane, cold.kv_affinity_hit), ("a", False))

    def test_round_robin_walks_the_lexical_ring_and_skips_ineligible_lanes(self) -> None:
        lanes = [self.lane("c"), self.lane("a"), self.lane("s", SUB), self.lane("b", enabled=False), self.lane("d")]
        router = self.router(lanes, strategy="round_robin")
        picks = []
        for n in range(7):
            receipt = router.route(self.request(request_id=f"r{n}"))
            picks.append(receipt.selected_lane)
            router.complete(receipt, success=True)
        self.assertEqual(picks, ["a", "c", "d", "a", "c", "d", "a"])
        router.open_circuit("c", 10**12)
        self.assertEqual(router.route(self.request()).selected_lane, "d")


class ReceiptTests(RouterTestCase):
    def test_canonical_wire_form(self) -> None:
        router = self.router([self.lane("b"), self.lane("a", price="2"), self.lane("s", SUB)])
        receipt = router.route(self.warm())
        text = receipt.canonical_json()
        self.assertTrue(text.isascii())
        self.assertEqual(json.loads(text), {
            "decided_at": "2026-12-12T12:00:00.000000Z", "estimated_cost_usd": "0.0011",
            "kv_affinity_hit": False, "predicted_p95_ms": 200, "privacy_boundary_passed": True,
            "rejected_lanes": [{"lane_id": "a", "reason": "LOWER_UTILITY"}, {"lane_id": "s",
                                                                             "reason": "SENSITIVITY_DENIED"}],
            "request_id": "r", "selected_lane": "b", "sensitivity": "PRIVATE_REPO"})
        self.assertEqual(loads_receipt(text), json.loads(text))
        self.assertNotIn(KV, text)

    def test_rfc3339_calendar_and_utc_range(self) -> None:
        good = ("0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999Z", "9999-12-31T23:59:59.9999990Z",
                "9999-12-31T23:59:59+23:59", "0001-01-01T00:00:00-23:59", "2024-02-29T12:00:00.5+05:30",
                "2000-02-29T00:00:00Z", "2026-12-12T23:59:59-00:00")
        for text in good:
            self.assertEqual(validate_rfc3339(text), text)
        bad = ("9999-12-31T23:59:59-23:59", "9999-12-31T23:59:59-00:01", "0001-01-01T00:00:00+00:01",
               "9999-12-31T23:59:59.9999991Z", "0000-01-01T00:00:00Z", "2026-12-12T24:00:00Z",
               "2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-12-32T00:00:00Z",
               "2026-12-12T23:60:00Z", "2026-12-12T23:59:60Z", "2026-12-12t00:00:00Z", "2026-12-12T00:00:00z",
               "2026-12-12 00:00:00Z", "2026-12-12T00:00:00+24:00", "2026-12-12T00:00:00+0100",
               "2026-12-12T00:00:00", "2026-12-12T00:00:00Z\n", "2026-12-12T00:00:00.Z",
               "2026-12-12T00:00:00.1234567890Z", "\uff12026-12-12T00:00:00Z", "+2026-12-12T00:00:00Z",
               self.EvilStr("2026-12-12T00:00:00Z"), None, 20261212)
        for text in bad:
            with self.subTest(text=text), self.assertRaises(ValueError):
                validate_rfc3339(text)
        for text in good:
            if "." not in text:
                aware = datetime.fromisoformat(text.replace("Z", "+00:00"))
                self.assertLessEqual(aware.astimezone(timezone.utc).replace(tzinfo=None), datetime.max)

    def test_the_wall_clock_is_checked_before_any_state_changes(self) -> None:
        late = timezone(timedelta(hours=-1))
        for wall in (lambda: datetime(2026, 1, 1), lambda: "2026-01-01T00:00:00Z",
                     lambda: datetime.max.replace(tzinfo=late)):
            router = self.router([self.lane("x")], wall_clock=wall)
            with self.assertRaises(ValueError):
                router.route(self.request())
            self.assertEqual((router.pending_count, router.spent_usd), (0, Decimal(0)))
        early = self.router([self.lane("x")], wall_clock=lambda: datetime.min.replace(tzinfo=timezone.utc))
        self.assertEqual(early.route(self.request()).decided_at, "0001-01-01T00:00:00.000000Z")
        live = self.router([self.lane("x")], wall_clock=None).route(self.request())
        validate_rfc3339(live.decided_at)

    def test_strict_json_and_exact_receipt_shape(self) -> None:
        text = self.router([self.lane("b"), self.lane("a", price="2")]).route(self.request()).canonical_json()
        base = json.loads(text)
        variants = [
            text.replace('"request_id":"r"', '"request_id":"r","request_id":"r"'),
            text.replace('"predicted_p95_ms":200', '"predicted_p95_ms":200.0'),
            text.replace('"predicted_p95_ms":200', '"predicted_p95_ms":NaN'),
            text.replace('"predicted_p95_ms":200', '"predicted_p95_ms":12345678'),
            "[" * 30_000 + "]" * 30_000, "x" * 70_000, b"{}",
        ]
        for edit in ({"extra": 1}, {"estimated_cost_usd": "0.00110"}, {"estimated_cost_usd": "1e-3"},
                     {"privacy_boundary_passed": False}, {"kv_affinity_hit": 1}, {"sensitivity": "PUBLIC"},
                     {"rejected_lanes": [{"lane_id": "b", "reason": "LOWER_UTILITY"}]},
                     {"rejected_lanes": [{"lane_id": "c", "reason": "LOWER_UTILITY"},
                                         {"lane_id": "a", "reason": "LOWER_UTILITY"}]},
                     {"rejected_lanes": [{"lane_id": "a", "reason": "CHEAPER"}]},
                     {"decided_at": "9999-12-31T23:59:59-23:59"}, {"predicted_p95_ms": True}):
            variants.append(json.dumps({**base, **edit}))
        variants.append(json.dumps({k: v for k, v in base.items() if k != "decided_at"}))
        for variant in variants:
            with self.subTest(variant=str(variant)[:60]), self.assertRaises(ValueError):
                loads_receipt(variant)


class ConcurrencyTests(RouterTestCase):
    def assert_free_threaded_gil_off(self) -> None:
        if sysconfig.get_config_var("Py_GIL_DISABLED") and getattr(sys.flags, "gil", None) != 1:
            self.assertIs(sys._is_gil_enabled(), False)

    def test_sixteen_threads_route_warm_trip_probe_and_drain_the_budget(self) -> None:
        self.assert_free_threaded_gil_off()
        clock = self.Clock()
        ceiling = Decimal("0.2412")
        router = self.router([self.lane("a", LOCAL), self.lane("b", ZDR),
                              self.lane("c", SUB, cold_p95_ms=100, warm_p95_ms=20),
                              self.lane("d", TELEM, cold_p95_ms=120, warm_p95_ms=30)],
                             policy=Policy(allow_telemetry=True), clock_ns=clock, cache_capacity=16,
                             session_budget_usd=ceiling)
        barrier = Barrier(16, timeout=60)
        kinds = (PUBLIC, PRIVATE, RESTRICTED, AIR)

        def checked(request, expected):
            receipt = router.route(request)
            if receipt.selected_lane != expected or router.spent_usd > ceiling:
                raise AssertionError((request.request_id, receipt.selected_lane, expected))
            return receipt

        def traffic(i):
            request = replace(self.warm(kinds[i % 4]), kv_sha256=hashlib.sha256(b"w%d" % i).hexdigest())
            barrier.wait()
            hits = 0
            with localcontext(prec=i % 7 + 1, Emax=5, Emin=-5) as outer:
                initial = repr(outer)
                for n in range(64):
                    receipt = checked(replace(request, request_id=f"w{i}r{n}"), "c" if i % 4 == 0 else "a")
                    self.assertIs(receipt.kv_affinity_hit, n > 0)
                    hits += receipt.kv_affinity_hit
                    router.complete(receipt, success=True, kv_hit_confirmed=n > 0)
                self.assertEqual(repr(outer), initial)
            return hits

        def trip(i):
            barrier.wait()
            router.open_circuit("a", 100)
            barrier.wait()
            request = self.request(kinds[i % 4], request_id=f"out{i}")
            if i % 4 >= 2:
                self.assertEqual(self.assert_refused(router, request), {
                    "a": "CIRCUIT_OPEN", "b": "SENSITIVITY_DENIED", "c": "SENSITIVITY_DENIED",
                    "d": "SENSITIVITY_DENIED"})
                return 0
            router.complete(checked(request, "c" if i % 4 == 0 else "b"), success=True)
            return 1

        def probe(i):
            barrier.wait()
            try:
                return checked(self.request(AIR, request_id=f"probe{i}"), "a")
            except NoCompliantLaneError as denied:
                self.assertEqual(denied.reasons["a"], "HALF_OPEN_IN_FLIGHT")
                return None

        def drain(i):
            barrier.wait()
            accepted = 0
            for n in range(32):
                try:
                    receipt = checked(self.request(AIR, request_id=f"end{i}r{n}"), "a")
                except NoCompliantLaneError as denied:
                    self.assertEqual(denied.reasons, {"a": "SESSION_BUDGET", "b": "SENSITIVITY_DENIED",
                                                      "c": "SENSITIVITY_DENIED", "d": "SENSITIVITY_DENIED"})
                    continue
                router.complete(receipt, success=True)
                accepted += 1
            return accepted

        with ThreadPoolExecutor(max_workers=16) as pool:
            self.assertEqual(sum(pool.map(traffic, range(16))), 1008)
            self.assertEqual(router.cache_entries, 16)
            self.assertEqual(router.spent_usd, Decimal("0.2192"))
            self.assertEqual(sum(pool.map(trip, range(16))), 8)
            self.assertIs(router.breaker_state("a"), Breaker.OPEN)
            clock.tick = 100
            probes = [p for p in pool.map(probe, range(16)) if p is not None]
            self.assertEqual((len(probes), router.pending_count), (1, 1))
            router.complete(probes[0], success=True)
            self.assertIs(router.breaker_state("a"), Breaker.READY)
            self.assertEqual(sum(pool.map(drain, range(16))), 11)
        self.assertEqual((router.pending_count, router.spent_usd), (0, ceiling))
        self.assert_free_threaded_gil_off()

    def test_duplicate_completions_cannot_double_credit(self) -> None:
        router = self.router([self.lane("only")])
        router.complete(router.route(self.warm()), success=True)
        receipt = router.route(self.warm())
        start = Barrier(16, timeout=60)

        def race(_):
            start.wait()
            try:
                router.complete(receipt, success=True, kv_hit_confirmed=True)
            except ValueError:
                return 0
            return 1

        with ThreadPoolExecutor(max_workers=16) as pool:
            self.assertEqual(sum(pool.map(race, range(16))), 1)
        self.assertEqual((router.spent_usd, router.pending_count), (Decimal("0.0013"), 0))

    def test_sixteen_threads_never_overrun_and_the_reaper_never_double_settles(self) -> None:
        self.assert_free_threaded_gil_off()
        clock = self.Clock()
        router = self.router([self.lane("x"), self.lane("s", SUB, "0")], clock_ns=clock, session_budget_usd="0.0880",
                             reservation_ttl_ns=1000, failure_cooldown_ns=1, refund_expired=True)
        barrier = Barrier(16, timeout=60)
        held, held_lock = [], Lock()

        def load(i):
            barrier.wait()
            admitted = 0
            with localcontext(prec=1, Emax=1, Emin=-1, rounding=ROUND_FLOOR):
                for n in range(20):
                    try:
                        receipt = router.route(self.request(NON_PUBLIC[n % 3], request_id=f"l{i}n{n}"))
                    except NoCompliantLaneError as denied:
                        self.assertEqual(denied.reasons, {"x": "SESSION_BUDGET", "s": "SENSITIVITY_DENIED"})
                        continue
                    self.assertEqual(receipt.selected_lane, "x")
                    self.assertLessEqual(router.spent_usd, Decimal("0.0880"))
                    admitted += 1
                    if n % 2:
                        router.complete(receipt, success=True)
                    else:
                        with held_lock:
                            held.append(receipt)
            return admitted

        with ThreadPoolExecutor(max_workers=16) as pool:
            self.assertEqual(sum(pool.map(load, range(16))), 80)
            self.assertEqual(router.spent_usd, Decimal("0.0880"))
            abandoned = len(held)
            clock.tick = 500
            late = router.route(self.request(PUBLIC, request_id="late"))
            self.assertEqual(late.selected_lane, "s")
            clock.tick = 1000
            wins = [0] * 16

            def settle(i):
                barrier.wait()
                if i % 4 == 0:
                    router.reap()
                for receipt in random.Random(i).sample(held + [late], abandoned + 1):
                    try:
                        router.complete(receipt, success=True)
                    except ValueError:
                        continue
                    wins[i] += 1
                return 0

            list(pool.map(settle, range(16)))
        self.assertEqual(sum(wins), 1)
        self.assertEqual((router.pending_count, router.expired_count), (0, abandoned))
        self.assertEqual(router.spent_usd, Decimal("0.0011") * (80 - abandoned))
        self.assert_free_threaded_gil_off()


class SimulationTests(RouterTestCase):
    def replay(self, strategy: str) -> tuple:
        draw = random.Random(742)
        clock = self.Clock()
        lanes = [self.lane("local-a", LOCAL, "3", cold_p95_ms=400, warm_p95_ms=100),
                 self.lane("local-b", LOCAL, "2.5", cold_p95_ms=600, warm_p95_ms=150, context_window=32_000),
                 self.lane("zdr-a", ZDR, "1.2", cold_p95_ms=250, warm_p95_ms=60),
                 self.lane("sub-a", SUB, "0", cold_p95_ms=150, warm_p95_ms=40),
                 self.lane("tel-a", TELEM, "0", cold_p95_ms=90, warm_p95_ms=20),
                 self.lane("tel-b", TELEM, "0.1", cold_p95_ms=80, warm_p95_ms=20, capabilities={"tools", "vision"})]
        by_id = {lane.lane_id: lane for lane in lanes}
        router = self.router(lanes, policy=Policy(allow_telemetry=True), clock_ns=clock, strategy=strategy,
                             session_budget_usd="50", cache_capacity=32, reservation_ttl_ns=5_000,
                             failure_cooldown_ns=2_000)
        spans = [(hashlib.sha256(b"span%d" % n).hexdigest(), 64 * (n + 1)) for n in range(8)]
        kinds = (PUBLIC, PUBLIC, PRIVATE, PRIVATE, RESTRICTED, AIR)
        trail, refused, violations = [], 0, 0
        for n in range(1200):
            clock.tick += draw.randint(1, 400)
            if draw.random() < 0.03:
                router.open_circuit(draw.choice(lanes).lane_id, draw.randint(1, 3000))
            if draw.random() < 0.03:
                router.rate_limit(draw.choice(lanes).lane_id, draw.randint(1, 3000))
            tokens = draw.randint(600, 40_000)
            span, kv = draw.choice(spans) if draw.random() < 0.6 else (None, 0)
            request = Request(f"q{n}", draw.choice(kinds), tokens, draw.randint(0, 4000), kv, span,
                              frozenset(draw.sample(["tools", "vision"], draw.randint(0, 1))),
                              draw.choice((100, 300, 1_000_000)), draw.choice(("0.05", "0.5", "1")))
            try:
                receipt = router.route(request)
            except NoCompliantLaneError:
                refused += 1
                continue
            privacy = by_id[receipt.selected_lane].privacy
            if privacy not in EXPECTED_TABLE[request.sensitivity] or not boundary_holds(
                    request.sensitivity, privacy, False):
                violations += 1
            trail.append((receipt.request_id, receipt.selected_lane, receipt.canonical_json()))
            roll = draw.random()
            if roll < 0.85:
                router.complete(receipt, success=True, kv_hit_confirmed=receipt.kv_affinity_hit)
            elif roll < 0.95:
                router.complete(receipt, success=False)
        clock.tick += 10_000
        router.reap()
        hits = sum(1 for t in trail if '"kv_affinity_hit":true' in t[2])
        return tuple(trail), refused, violations, router.spent_usd, router.pending_count, hits

    def test_seeded_mixed_traffic_never_crosses_a_privacy_lane_and_replays_exactly(self) -> None:
        for strategy in ("utility", "round_robin"):
            trail, refused, violations, spent, pending, hits = self.replay(strategy)
            self.assertEqual(violations, 0)
            self.assertEqual(len(trail) + refused, 1200)
            self.assertGreater(refused, 0)
            self.assertGreater(sum(1 for t in trail if '"PUBLIC_OPEN_SOURCE"' not in t[2]), 100)
            self.assertLessEqual(spent, Decimal(50))
            self.assertEqual(pending, 0)
            self.assertGreater(hits, 50)
            self.assertEqual(self.replay(strategy), (trail, refused, violations, spent, pending, hits))


class PortabilityTests(RouterTestCase):
    def test_standard_library_only_and_no_network_or_process_module(self) -> None:
        tree = ast.parse(Path(pcr.__file__).read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                names.add(node.module.split(".")[0])
        self.assertLessEqual(names - {"__future__"}, set(sys.stdlib_module_names))
        self.assertFalse(names & {"socket", "ssl", "http", "urllib", "asyncio", "subprocess", "ctypes", "os",
                                  "multiprocessing", "sqlite3", "logging"})
        raw = Path(pcr.__file__).read_bytes()
        self.assertTrue(raw.isascii())
        self.assertNotIn(b"\r", raw.replace(b"\r\n", b"\n"))
        self.assertNotIn(b"\t", raw)


if __name__ == "__main__":
    unittest.main()
