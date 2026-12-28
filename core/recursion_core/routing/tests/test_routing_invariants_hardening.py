"""Hardening regression tests for routing config, router snapshots, and privacy_cost_router."""

from __future__ import annotations

import copy
import dataclasses
import decimal
import importlib.util
import sys
import threading
import unittest
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from decimal import Decimal
from types import MappingProxyType
from unittest import mock

from recursion_core.routing import config as rc
from recursion_core.routing import privacy_cost_router as pcr
from recursion_core.routing import router
from recursion_core.routing.tests.fixtures import CONFIG, KEYS, ROUTES, SENTRY, config

STAMP = datetime(2026, 11, 8, 12, 0, 0, tzinfo=timezone.utc)


def _lane(lane_id="a", price="1"):
    return pcr.Lane(lane_id, pcr.LanePrivacy.LOCAL_ZERO_EGRESS, "m", pcr.Rates(price, "0", price))


def _req(req_id="r", **kw):
    return pcr.Request(req_id, pcr.Sensitivity.PRIVATE_REPO, 1000, 100, **kw)


class PrivacyCostRouterHardeningTests(unittest.TestCase):
    def test_privacy_cost_router_imports_under_restricted_decimal_context(self):
        name = "_pcr_restricted_ctx_check"
        spec = importlib.util.spec_from_file_location(name, pcr.__file__)
        fresh = importlib.util.module_from_spec(spec)
        sys.modules[name] = fresh
        try:
            with decimal.localcontext(prec=1, Emax=1, Emin=-1):
                spec.loader.exec_module(fresh)
                self.assertEqual(fresh.money(Decimal("1E-12")), Decimal("1E-12"))
                self.assertEqual(fresh.money(Decimal("999999.123456789012")), Decimal("999999.123456789012"))
                self.assertEqual(fresh.canonical_usd(Decimal("1E-12")), "0.000000000001")
        finally:
            sys.modules.pop(name, None)
    def test_reentrant_rate_limit_preserves_longer_deadline(self):
        reenter = False

        def clock():
            nonlocal reenter
            if reenter:
                reenter = False
                r.rate_limit("a", 100)
            return 10

        r = pcr.PrivacyCostRouter([_lane()], clock_ns=clock, wall_clock=lambda: STAMP)
        reenter = True
        r.rate_limit("a", 5)
        self.assertEqual(r._get_health("a").limited_until, 110)

    def test_unknown_lane_does_not_read_or_advance_clock(self):
        clock = mock.Mock(return_value=10)
        r = pcr.PrivacyCostRouter([_lane()], clock_ns=clock, wall_clock=lambda: STAMP)
        before = r._last_ns
        for operation in (r.rate_limit, r.open_circuit):
            with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, "unknown lane"):
                operation("missing", 5)
            self.assertEqual(r._last_ns, before)
        clock.assert_not_called()

    def test_reentrant_clock_and_wall_clock_do_not_deadlock(self):
        holder = []

        def clock():
            if holder:
                _ = holder[0].pending_count
            return 0

        def wall():
            if holder:
                _ = holder[0].pending_count
            return STAMP

        r = pcr.PrivacyCostRouter([_lane()], clock_ns=clock, wall_clock=wall)
        holder.append(r)
        done = threading.Event()
        err = []

        def run():
            try:
                rec = r.route(_req())
                r.complete(rec, success=True)
            except BaseException as exc:
                err.append(exc)
            finally:
                done.set()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.assertTrue(done.wait(3.0), "reentrant clock deadlocked router")
        self.assertEqual(err, [])

    def test_invalid_wall_clock_does_not_reap_or_mutate_state(self):
        now = [0]
        wall = [STAMP]
        r = pcr.PrivacyCostRouter(
            [_lane("x")],
            clock_ns=lambda: now[0],
            wall_clock=lambda: wall[0],
            reservation_ttl_ns=10,
            refund_expired=True,
        )
        r.route(_req("first"))
        spent_before = r.spent_usd
        now[0] = 10
        wall[0] = datetime(2026, 1, 1)  # naive -> invalid
        with self.assertRaises(ValueError):
            r.route(_req("second"))
        self.assertEqual(r.pending_count, 1)
        self.assertEqual(r.expired_count, 0)
        self.assertEqual(r.spent_usd, spent_before)
        wall[0] = STAMP
        self.assertIs(r.breaker_state("x"), pcr.Breaker.READY)

    def test_near_max_ns_deadlines_refuse_overflow_and_expire_cleanly(self):
        now = [pcr.MAX_NS - 1]
        r = pcr.PrivacyCostRouter(
            [_lane("x")],
            clock_ns=lambda: now[0],
            wall_clock=lambda: STAMP,
            reservation_ttl_ns=2,
            failure_cooldown_ns=10,
        )
        with self.assertRaises(ValueError):
            r.route(_req("over"))
        self.assertEqual(r.pending_count, 0)
        self.assertEqual(r.spent_usd, Decimal(0))
        with self.assertRaises(ValueError):
            r.open_circuit("x", 2)
        with self.assertRaises(ValueError):
            r.rate_limit("x", 2)

        kv = pcr.KvAffinity(4, ttl_ns=2)
        digest = pcr.kv_digest("ws", b"hello")
        kv.remember("x", "m", digest, 10, pcr.MAX_NS - 1)
        self.assertTrue(kv.hit("x", "m", digest, 10, pcr.MAX_NS - 1))
        self.assertFalse(kv.hit("x", "m", digest, 10, pcr.MAX_NS))

        # Reap at MAX_NS succeeds without raising on cooldown saturation.
        now2 = [pcr.MAX_NS - 5]
        r2 = pcr.PrivacyCostRouter(
            [_lane("x")],
            clock_ns=lambda: now2[0],
            wall_clock=lambda: STAMP,
            reservation_ttl_ns=5,
            failure_cooldown_ns=100,
        )
        r2.route(_req("r1"))
        now2[0] = pcr.MAX_NS
        self.assertEqual(r2.reap(), 1)
        self.assertIs(r2.breaker_state("x"), pcr.Breaker.HALF_OPEN)

    def test_money_rejects_oversized_coefficient_in_constant_time(self):
        huge = Decimal("1" + "0" * 500_000 + "e-500000")
        with mock.patch.object(pcr, "localcontext", wraps=pcr.localcontext) as context:
            with self.assertRaises(ValueError):
                pcr.money(huge)
            context.assert_not_called()
        self.assertEqual(pcr.money(Decimal("0E+5")), Decimal("0E+5"))
        self.assertEqual(pcr.money(Decimal("0E-12")), Decimal("0E-12"))
        self.assertEqual(pcr.money(Decimal("123456.123456789012")), Decimal("123456.123456789012"))

    def test_kv_digest_matches_concatenation_and_single_budget_snapshot(self):
        span = b"abcd" * 1024
        self.assertEqual(len(pcr.kv_digest("ns1", span)), 64)
        self.assertNotEqual(pcr.kv_digest("ns1", span), pcr.kv_digest("ns2", span))

        lanes = [_lane(f"l{i:03d}") for i in range(64)]
        r = pcr.PrivacyCostRouter(lanes, clock_ns=lambda: 0, wall_clock=lambda: STAMP)
        acquires = 0
        real_lock = r._ledger._lock

        class CountingLock:
            def __enter__(self):
                nonlocal acquires
                acquires += 1
                return real_lock.__enter__()

            def __exit__(self, *args):
                return real_lock.__exit__(*args)

        r._ledger._lock = CountingLock()
        r.route(_req())
        self.assertEqual(acquires, 2)


class RoutingSnapshotAndOwnershipHardeningTests(unittest.TestCase):
    def test_public_constructors_detach_mutable_caller_inputs(self):
        cfg = config()
        routes = copy.deepcopy(ROUTES)
        replaced = dataclasses.replace(cfg, routes=routes)
        before = router.decide(replaced, SENTRY, {})["model"]
        routes["claude_code"]["route"]["model"] = "mutated"
        self.assertEqual(router.decide(replaced, SENTRY, {})["model"], before)

        limits = {"on_limit": "fallback", "fallback": [copy.deepcopy(ROUTES["codex"]["route"])]}
        route_obj = rc.Route(engine="claude_code", limits=limits)
        limits["fallback"].clear()
        self.assertEqual(len(route_obj.limits["fallback"]), 1)

        logins_dict = dict(cfg.logins)
        eng_dict = dict(cfg.engine_login)
        manual = rc.Config(logins_dict, eng_dict, cfg.default, cfg.rules, cfg.undetected_rule, cfg.routes)
        logins_dict.clear()
        eng_dict.clear()
        self.assertEqual(len(manual.logins), len(cfg.logins))
        self.assertEqual(copy.deepcopy(manual), manual)

    def test_in_place_tag_aba_never_routes_by_transient_value(self):
        raw = copy.deepcopy(CONFIG)
        raw["rules"][0]["when"]["tags_all"] = ["fast"]
        raw["rules"][0]["route"]["model"] = "fast"
        cfg = config(raw)

        class ReplayTags(list):
            copies = 0

            def copy(self):
                self.copies += 1
                if self.copies > 1 and not repeat:
                    return super().copy()
                task["task_kind"] = "build"
                self[:] = ["fast"]
                try:
                    return super().copy()
                finally:
                    self[:] = ["slow"]
                    task["task_kind"] = "review"

        for repeat in (False, True):
            with self.subTest(repeat=repeat):
                tags = ReplayTags(["slow"])
                task = {"task_kind": "review", "tags": tags}
                res = router.decide(cfg, SENTRY, task)
                self.assertNotEqual(res.get("model"), "fast")
                self.assertGreaterEqual(tags.copies, 2)
                if repeat:
                    self.assertEqual(res["code"], "bad_task")
                else:
                    self.assertEqual(res["reason"], "default")

    def test_tag_element_eq_hook_cannot_force_aba_snapshot(self):
        raw = copy.deepcopy(CONFIG)
        raw["rules"][0]["when"]["tags_all"] = ["fast"]
        raw["rules"][0]["route"]["model"] = "fast"
        cfg = config(raw)

        for repeat in (False, True):
            with self.subTest(repeat=repeat):
                eq_calls = []

                class HookTag(str):
                    def __eq__(self, other):
                        eq_calls.append(other)
                        if len(eq_calls) == 2:
                            tags[:] = ["slow"]
                            task["task_kind"] = "review"
                        return super().__eq__(other)

                    def __hash__(self):
                        return super().__hash__()

                class TwiceTags(list):
                    copies = 0

                    def copy(self):
                        self.copies += 1
                        if self.copies > 2 and not repeat:
                            return super().copy()
                        task["task_kind"] = "build"
                        self[:] = [HookTag("fast")]
                        copied = super().copy()
                        if self.copies % 2 == 1:
                            self[:] = ["slow"]
                            task["task_kind"] = "review"
                        return copied

                tags = TwiceTags(["slow"])
                task = {"task_kind": "review", "tags": tags}
                res = router.decide(cfg, SENTRY, task)
                self.assertNotEqual(res.get("model"), "fast")
                self.assertEqual(eq_calls, [])
                if repeat:
                    self.assertEqual(res["code"], "bad_task")
                else:
                    self.assertEqual(res["reason"], "default")

        # Control: an exact list containing a str-subclass tag still routes consistently without invoking __eq__.
        ctrl_eq = []

        class QuietTag(str):
            def __eq__(self, other):
                ctrl_eq.append(other)
                raise AssertionError("element __eq__ must not run")

            def __hash__(self):
                raise AssertionError("element __hash__ must not run")

        ctrl = router.decide(cfg, SENTRY, {"task_kind": "review", "tags": [QuietTag("slow")]})
        self.assertTrue(ctrl["ok"])
        self.assertEqual(ctrl["reason"], "default")
        self.assertEqual(ctrl_eq, [])

    def test_non_str_task_kind_and_hostile_eq_refuse_cleanly(self):
        cfg = config()

        class Boom:
            def __eq__(self, other):
                raise ValueError("eq boom")

        class Unboolable:
            def __bool__(self):
                raise ValueError("bool boom")

        class ArrayLike:
            def __eq__(self, other):
                return Unboolable()

        for label, bad_kind in (("boom", Boom()), ("array_like", ArrayLike()), ("nan", float("nan"))):
            with self.subTest(kind=label):
                res = router.decide(cfg, SENTRY, {"task_kind": bad_kind, "tags": ["slow"]})
                self.assertFalse(res["ok"])
                self.assertEqual(res["code"], "bad_task")
                self.assertEqual(res["reason"], "task_kind")

        for label, bad_tag in (("boom", Boom()), ("array_like", ArrayLike()), ("nan", float("nan"))):
            with self.subTest(tag=label):
                res = router.decide(cfg, SENTRY, {"task_kind": "review", "tags": [bad_tag]})
                self.assertFalse(res["ok"])
                self.assertEqual(res["code"], "bad_task")
                self.assertEqual(res["reason"], "tags")

        class EvilKind(str):
            def __eq__(self, other):
                raise ValueError("kind eq boom")

            def __hash__(self):
                raise ValueError("kind hash boom")

        res = router.decide(cfg, SENTRY, {"task_kind": EvilKind("review"), "tags": ["slow"]})
        self.assertTrue(res["ok"])
        self.assertEqual(res["reason"], "config")

        # Spoofed __class__ properties must never reach unbound str/list/dict descriptors.
        class SpoofStr:
            @property
            def __class__(self):
                return str

        class SpoofList:
            @property
            def __class__(self):
                return list

        class MaskingTags(list):
            def copy(self):
                return ["slow"]

        class SpoofDict(Mapping):
            def __init__(self, data):
                self._data = data

            @property
            def __class__(self):
                return dict

            def __getitem__(self, key):
                return self._data[key]

            def __iter__(self):
                return iter(self._data)

            def __len__(self):
                return len(self._data)

        for label, bad_task, reason in (
            ("spoof_str_kind_dict", {"task_kind": SpoofStr(), "tags": ["slow"]}, "task_kind"),
            ("spoof_str_kind_mapping", MappingProxyType({"task_kind": SpoofStr()}), "task_kind"),
            ("spoof_str_tag", {"task_kind": "review", "tags": [SpoofStr()]}, "tags"),
            ("spoof_str_masked_list", {"task_kind": "review", "tags": MaskingTags([SpoofStr()])}, "task changed"),
            ("spoof_list_tags", {"task_kind": "review", "tags": SpoofList()}, "tags"),
        ):
            with self.subTest(spoof=label):
                spoof_res = router.decide(cfg, SENTRY, bad_task)
                self.assertFalse(spoof_res["ok"])
                self.assertEqual(spoof_res["code"], "bad_task")
                self.assertEqual(spoof_res["reason"], reason)

        spoof_dict_res = router.decide(cfg, SENTRY, SpoofDict({"task_kind": "review", "tags": ["slow"]}))
        self.assertTrue(spoof_dict_res["ok"])
        self.assertEqual(spoof_dict_res["reason"], "config")

    def test_concurrent_task_refresh_never_mixes_generations(self):
        raw = copy.deepcopy(CONFIG)
        raw["rules"] = [{
            "id": "classify",
            "when": {"task_kind": ["review"], "tags_all": ["fast"]},
            "route": {"engine": "claude_code", "model": "fast"},
        }]
        cfg = config(raw)

        # Deterministic mid-copy refresh: task moves ("review", ["slow"]) -> ("build", ["fast"]).
        # Neither generation nor the intermediate ("build", ["slow"]) matches "fast".
        class HookedTags(list):
            def copy(self):
                det_task["task_kind"] = "build"
                det_task["tags"][:] = ["fast"]
                return super().copy()

        det_task = {"task_kind": "review", "tags": HookedTags(["slow"])}
        det_res = router.decide(cfg, SENTRY, det_task)
        self.assertTrue(det_res["ok"])
        self.assertNotEqual(det_res["model"], "fast")

        # The kind leads the in-place tag update by at most one generation, with no repeats.
        task = {"task_kind": "0", "tags": ["0"]}
        stop = threading.Event()

        def flipper():
            gen = 0
            while not stop.is_set():
                gen += 1
                label = str(gen)
                task["task_kind"] = label
                task["tags"][:] = [label]

        t = threading.Thread(target=flipper, daemon=True)
        t.start()
        try:
            for _ in range(1500):
                try:
                    kind, tags, _ = router._task(task)
                except router._Refuse as exc:
                    self.assertEqual(exc.code, "bad_task")
                    continue
                tag, = tags
                self.assertIn(int(kind) - int(tag), (0, 1))
        finally:
            stop.set()
            t.join(timeout=2.0)

    def test_concurrent_rule_when_update_never_builds_mixed_rule(self):
        when = {"task_kind": ["review"], "tags_all": ["slow"]}
        raw = copy.deepcopy(CONFIG)
        raw["rules"] = [{"id": "classify", "when": when, "route": {"engine": "claude_code", "model": "fast"}}]

        class HookedWhen(dict):
            reads = 0

            def __getitem__(self, key):
                value = super().__getitem__(key)
                if key == "task_kind":
                    self.reads += 1
                    # The old loader read once for validation, then again to build the rule.
                    if self.reads == 2:
                        self.update(task_kind=["build"], tags_all=["fast"])
                return value

        rule = rc._rule(dict(raw["rules"][0], when=HookedWhen(when)), 0)
        self.assertIn((rule.task_kind, rule.tags_all), (({"review"}, {"slow"}), ({"build"}, {"fast"})))

        stop = threading.Event()

        def flipper():
            toggle = False
            while not stop.is_set():
                toggle = not toggle
                if toggle:
                    when["task_kind"] = ["build"]
                    when["tags_all"] = ["fast"]
                else:
                    when["tags_all"] = ["slow"]
                    when["task_kind"] = ["review"]

        t = threading.Thread(target=flipper, daemon=True)
        t.start()
        try:
            for _ in range(200):
                try:
                    cfg = rc.load_config(raw, ROUTES, KEYS)
                except rc.ConfigError:
                    continue
                res = router.decide(cfg, SENTRY, {"task_kind": "review", "tags": ["fast"]})
                self.assertNotEqual(res.get("model"), "fast")
        finally:
            stop.set()
            t.join(timeout=2.0)

    def test_concurrent_detection_refresh_never_mixes_reasons(self):
        raw = copy.deepcopy(CONFIG)
        raw["rules"] = [
            {"id": "r1", "when": {"task_kind": ["review"]}, "route": {"engine": "codex"}},
            {"id": "r2", "when": {"task_kind": ["review"]}, "route": {"engine": "opencode"}},
        ]
        cfg = config(raw)

        # Updating codex before opencode monotonically (g0 -> g1 -> g2 ...) means
        # gen(codex) >= gen(opencode) at every instant; only a torn snapshot sees gen(codex) < gen(opencode).
        engines = {
            "claude_code": {"routable": True, "reason": None},
            "codex": {"routable": False, "reason": "g0"},
            "opencode": {"routable": False, "reason": "g0"},
        }
        detection = {"engines": engines}
        stop = threading.Event()

        def flipper():
            gen = 0
            while not stop.is_set():
                gen += 1
                label = f"g{gen}"
                engines["codex"]["reason"] = label
                engines["opencode"]["reason"] = label

        t = threading.Thread(target=flipper, daemon=True)
        t.start()
        try:
            for _ in range(1500):
                res = router.decide(cfg, detection, {"task_kind": "review"})
                if res["ok"]:
                    skipped = [c["skipped"] for c in res["candidates"][:2]]
                    self.assertGreaterEqual(int(skipped[0][1:]), int(skipped[1][1:]))
        finally:
            stop.set()
            t.join(timeout=2.0)

    def test_hand_pick_validates_tags_without_building_unused_frozenset(self):
        cfg = config()
        task = {"tags": ["a", "b"], "hand_pick": {"engine": "codex", "model": None}}
        kind, tags, hp = router._task(task)
        self.assertEqual(tags, frozenset())
        self.assertEqual(hp, {"engine": "codex", "model": None})
        bad = {"tags": [""], "hand_pick": {"engine": "codex", "model": None}}
        res = router.decide(cfg, SENTRY, bad)
        self.assertFalse(res["ok"])
        self.assertEqual(res["code"], "bad_task")


if __name__ == "__main__":
    unittest.main()
