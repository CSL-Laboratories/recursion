"""Boundary and replay contracts for route limits, routing policy and lane selection."""

import io
import math
import stat
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from itertools import permutations, product
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.routes import ConnectionBreaker, RouteService, contract, limits
from recursion_core.routes.tests.fakes import FakeClock, request
from recursion_core.routing import config, privacy_cost_router as cost, router
from recursion_core.routing.tests.fixtures import CONFIG, KEYS, ROUTES, detection


INVALID_POSITIVE = (math.nan, math.inf, -math.inf, -1, -0.5, 0, -0.0, True, False, None, "1")


def fallback(name):
    return request(engine="codex", model=name, conn_id=name)["route"]


class LimitContracts(unittest.TestCase):
    def test_deadline_is_finite_and_strictly_positive(self):
        for value in INVALID_POSITIVE:
            with self.subTest(value=value):
                with self.assertRaises(contract.RouteError) as caught:
                    contract.validate_request(request(deadline_s=value))
                self.assertEqual((caught.exception.code, caught.exception.detail), ("request_invalid", "deadline_s"))
        for value in (math.ulp(0.0), 1, 1.5, math.nextafter(math.inf, 0)):
            self.assertEqual(contract.validate_request(request(deadline_s=value))["deadline_s"], value)

    def test_fallback_cardinality_order_and_copy_on_normalization(self):
        routes = [fallback(name) for name in "zbacbdyxe"]
        self.assertEqual(limits.validate_limits({}), {"on_limit": "ask", "fallback": []})
        for policy, size in product(("ask", "wait", "fallback"), range(10)):
            raw = {"on_limit": policy, "fallback": deepcopy(routes[:size])}
            with self.subTest(policy=policy, size=size):
                if size == 9 or (size == 0 and policy == "fallback"):
                    with self.assertRaises(contract.RouteError) as caught:
                        limits.validate_limits(raw)
                    self.assertEqual(caught.exception.code, "request_invalid")
                    continue
                expected = deepcopy(raw)
                normalized = limits.validate_limits(raw)
                self.assertEqual(normalized, expected)
                second = limits.validate_limits(normalized)
                self.assertEqual(second, expected)
                if size:
                    normalized["fallback"][0]["connection"]["id"] = "changed"
                    normalized["fallback"][0]["model"] = "other"
                normalized["fallback"].clear()
                self.assertEqual(raw, expected)
                self.assertEqual(second, expected)

    def test_limit_policy_requires_exact_keys_modes_and_list_shape(self):
        for raw in (None, [], {"on_limit": "ASK"}, {"on_limit": None}, {"on_limit": "wait "},
                    {"fallback": None}, {"fallback": ()}, {"fallback": {}}, {"fallback": "codex"},
                    {"on_limit": "ask", "fallback": [], "retry": True}):
            with self.subTest(raw=raw):
                with self.assertRaises(contract.RouteError) as caught:
                    limits.validate_limits(raw)
                self.assertEqual(caught.exception.code, "request_invalid")

    def test_invalid_last_entry_cannot_hide_behind_a_valid_prefix(self):
        good = fallback("first")
        bad = fallback("last")
        valid = request(engine="codex", limits={"fallback": [good] * 7 + [bad]})
        self.assertEqual(contract.validate_request(valid, allowed_engines={"codex"}), valid)
        for entry, code in (
            (None, "request_invalid"),
            (dict(bad, limits={}), "request_invalid"),
            (dict(bad, priority=1), "request_invalid"),
            (dict(bad, model=False), "request_invalid"),
            (dict(bad, connection={"kind": "api_key", "id": "last"}), "request_invalid"),
            (dict(bad, engine="claude_code"), "engine_unknown"),
        ):
            with self.subTest(entry=entry):
                req = request(engine="codex", limits={"fallback": [good] * 7 + [entry]})
                with self.assertRaises(contract.RouteError) as caught:
                    contract.validate_request(req, allowed_engines={"codex"})
                self.assertEqual(caught.exception.code, code)

    def test_invalid_resets_use_capped_backoff_until_success(self):
        key = ("subscription:team", "model", "tenant")
        for reset in (*INVALID_POSITIVE, 10**400):
            with self.subTest(reset=reset):
                clock = FakeClock(0)
                breaker = ConnectionBreaker(clock, cooldown_s=2, max_cooldown_s=5)
                probe = None
                for delay in (2, 4, 5, 5):
                    # Feed raw adapter data so limit_signal cannot mask a breaker defect.
                    signal = {"scope": "connection", "source": "window", "reset_at": reset}
                    outcome = contract.result("r", "plan_limit", limit=signal)
                    self.assertEqual(breaker.record(*key, outcome, probe), "opened")
                    self.assertEqual(outcome["retry_at"], clock() + delay)
                    clock.advance(delay - 1)
                    denied = breaker.admit(*key)
                    self.assertEqual((denied["code"], denied["retry_at"]), ("breaker_open", clock() + 1))
                    clock.advance(1)
                    probe = breaker.admit(*key)["probe"]
                    self.assertIsNotNone(probe)
                self.assertEqual(breaker.record(*key, contract.result("r", None), probe), "closed")
                breaker.record(*key, contract.result("r", "plan_limit", limit=signal))
                self.assertEqual(breaker.admit(*key)["retry_at"], clock() + 2)

    def test_only_limit_codes_offer_switches_and_retry_time_wins_even_at_zero(self):
        route = fallback("team")
        route["connection"]["metadata"] = "private"
        route["home"] = "private"
        policy = limits.validate_limits({"fallback": [fallback("z"), fallback("a")]})
        for code in [None, *sorted(contract.CODES)]:
            with self.subTest(code=code):
                signal = contract.limit_signal("model", "window", model="team", reset_at=10)
                result = contract.result("r", code, limit=signal, retry_at=0)
                notice = limits.notice(result, route, policy)
                if code not in ("plan_limit", "breaker_open", "probe_in_flight"):
                    self.assertIsNone(notice)
                    continue
                self.assertEqual(notice["route"], {
                    "engine": "codex", "model": "team", "connection": "subscription:team"})
                self.assertEqual((notice["reset_at"], notice["scope"], notice["source"]), (0, "model", "window"))
                self.assertEqual(notice["choices"], [
                    {"action": "wait", "until": 0},
                    {"action": "switch", "route": {"engine": "codex", "model": "z", "connection": "subscription:z"}},
                    {"action": "switch", "route": {"engine": "codex", "model": "a", "connection": "subscription:a"}},
                    {"action": "cancel"},
                ])

    def test_terminal_failure_stops_fallback_and_replay_uses_open_breakers(self):
        clock = FakeClock(0)
        attempts = []

        def run(req, deadline):
            model = req["route"]["model"]
            attempts.append((model, deadline))
            clock.advance(1)
            if model == "stop":
                return contract.result("r1", "auth_failed")
            signal = contract.limit_signal("connection", "window", reset_at=50)
            return contract.result("r1", "plan_limit", limit=signal)

        policy = {"on_limit": "fallback", "fallback": [fallback(m) for m in ("b", "stop", "unused")]}
        service = RouteService({"codex": SimpleNamespace(run=run)}, ConnectionBreaker(clock), clock, limits=policy)
        req = request(engine="codex", model="a", deadline_s=10)
        for code, calls in (("plan_limit", [("a", 10), ("b", 10), ("stop", 10)]),
                            ("breaker_open", [("stop", 13)])):
            attempts.clear()
            result = service.handle(req)
            self.assertEqual(attempts, calls)
            self.assertEqual(result["code"], "auth_failed")
            notice = result["limit_notice"]
            self.assertEqual((notice["code"], notice["reset_at"]), (code, 50))
            self.assertEqual([row["model"] for row in notice["attempts"]], ["a", "b", "stop"])
            self.assertEqual(notice["switched_to"]["model"], "stop")
            self.assertEqual([(e["kind"], e["data"]["code"]) for e in result["events"]],
                             [("fallback", code), ("fallback", "auth_failed")])

    def test_expired_probe_cannot_settle_its_replacement(self):
        clock = FakeClock(0)
        breaker = ConnectionBreaker(clock, max_open_s=8, probe_grace_s=1)
        key = ("subscription:team", "model", "tenant")
        signal = contract.limit_signal("connection", "window", reset_at=100)
        outcome = contract.result("r", "plan_limit", limit=signal)
        self.assertEqual(breaker.record(*key, outcome), "opened")
        self.assertEqual(outcome["retry_at"], 8)
        clock.advance(8)
        first = breaker.admit(*key, deadline_s=3)["probe"]
        self.assertIsNotNone(first)
        clock.advance(4)
        second = breaker.admit(*key, deadline_s=2)["probe"]
        self.assertIsNotNone(second)
        self.assertNotEqual(first, second)
        for code in (None, "deadline_exceeded"):
            self.assertEqual(breaker.record(*key, contract.result("late", code), first), "none")
            denied = breaker.admit(*key)
            self.assertEqual((denied["admitted"], denied["code"], denied["retry_at"]), (False, "probe_in_flight", 15))
        success = contract.result("done", None)
        self.assertEqual(breaker.record(*key, success, second), "closed")
        self.assertEqual(breaker.record(*key, success, second), "none")
        self.assertEqual(breaker.state(key[0]), "closed")


class ConfigContracts(unittest.TestCase):
    def read(self, data):
        # Supply a trusted regular file on every OS. Keep decoding and JSON parsing real.
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=42)
        filesystem = SimpleNamespace(O_RDONLY=0, geteuid=lambda: 42, fspath=str, open=Mock(return_value=7),
                                     fstat=Mock(return_value=info), fdopen=Mock(return_value=io.BytesIO(data)),
                                     close=Mock())
        with patch.object(config, "os", filesystem):
            try:
                return config.read_routing_file("routing.json")
            finally:
                filesystem.close.assert_called_once_with(7)

    def test_file_cap_counts_bytes_and_includes_exactly_one_mib(self):
        text = '{"label":"\u96ea"}'.encode("utf-8")
        data = text.ljust(1 << 20)
        self.assertEqual(self.read(data), {"label": "\u96ea"})
        with self.assertRaises(config.RoutingUnreadable):
            self.read(data + b" ")

    def test_nested_duplicate_after_unescaping_and_invalid_encoding(self):
        for data in (br'{"when":{"tags_all":[],"\u0074ags_all":["x"]}}', b'{"x":"\xff"}', b'\xef\xbb\xbf{}'):
            with self.subTest(data=data), self.assertRaises(config.RoutingUnreadable):
                self.read(data)

    def test_json_depth_and_nonfinite_literals(self):
        expected = 0
        for _ in range(64):
            expected = [expected]
        self.assertEqual(self.read(b"[" * 64 + b"0" + b"]" * 64), expected)
        for data in (b"[" * 65 + b"0" + b"]" * 65, b"null", b"[1e999]", b"[NaN]", b"[-Infinity]"):
            with self.subTest(data=data):
                with self.assertRaises(config.ConfigError) as caught:
                    self.read(data)
                self.assertEqual(caught.exception.code, "bad_config")

    def test_unknown_fields_refused_at_each_policy_level(self):
        base = deepcopy(CONFIG)
        base["rules"][0]["route"]["limits"] = {"fallback": [deepcopy(ROUTES["pi"]["route"])]}
        loaded = config.load_config(base, ROUTES, KEYS)
        self.assertEqual(loaded.rules[0].route.limits, {"on_limit": "ask", "fallback": [ROUTES["pi"]["route"]]})
        for path, code in (
            ((), "unknown_field"), (("logins", 0), "bad_login"), (("default",), "bad_route"),
            (("rules", 0), "bad_rule"), (("rules", 0, "when"), "bad_rule"),
            (("rules", 0, "route"), "bad_route"), (("rules", 0, "route", "limits"), "bad_limits"),
            (("rules", 0, "route", "limits", "fallback", 0), "bad_limits"),
        ):
            with self.subTest(path=path):
                raw = deepcopy(base)
                node = raw
                for part in path:
                    node = node[part]
                # A valid list of texts isolates the key check even inside "when".
                node["priority"] = ["high"]
                with self.assertRaises(config.ConfigError) as caught:
                    config.load_config(raw, ROUTES, KEYS)
                self.assertEqual(caught.exception.code, code)

    def test_every_offered_fallback_must_match_its_engines_login(self):
        for source, mode in product(("default", "rule", "inherited"), ("ask", "wait", "fallback")):
            with self.subTest(source=source, mode=mode):
                raw, routes = deepcopy(CONFIG), deepcopy(ROUTES)
                target = {"default": raw["default"], "rule": raw["rules"][0]["route"],
                          "inherited": routes["codex"]["route"]}[source]
                entries = [deepcopy(ROUTES[e]["route"]) for e in ("opencode", "pi")]
                target["limits"] = {"on_limit": mode, "fallback": entries}
                config.load_config(raw, routes, KEYS)
                # Both logins exist, but only the first engine is bound to this connection.
                entries[1]["connection"] = deepcopy(entries[0]["connection"])
                with self.assertRaises(config.ConfigError) as caught:
                    config.load_config(raw, routes, KEYS)
                self.assertEqual(caught.exception.code, "fallback_not_a_login")

    def test_identifier_model_and_unicode_connection_boundaries(self):
        raw, routes = deepcopy(CONFIG), deepcopy(ROUTES)
        login, rule = raw["logins"][0], raw["rules"][0]
        login["id"] = "a" * 64
        rule["id"] = "0" + "-" * 63
        rule["route"]["model"] = "!~" * 64
        connection = routes["claude_code"]["route"]["connection"]
        login["connection_id"] = connection["id"] = "\u96ea" * 200
        cfg = config.load_config(raw, routes, KEYS)
        self.assertEqual(cfg.logins[login["id"]].connection_id, connection["id"])
        self.assertEqual((cfg.rules[0].id, cfg.rules[0].route.model), (rule["id"], "!~" * 64))
        for node, field, code in ((login, "id", "bad_login"), (rule, "id", "bad_rule"),
                                  (rule["route"], "model", "bad_model"), (login, "connection_id", "bad_login")):
            with self.subTest(field=field, code=code), patch.dict(node, {field: node[field] + "a"}):
                with self.assertRaises(config.ConfigError) as caught:
                    config.load_config(raw, routes, KEYS)
                self.assertEqual(caught.exception.code, code)


class DecisionContracts(unittest.TestCase):
    def test_matching_rule_permutations_have_exact_candidate_prefix(self):
        task = {"task_kind": "review", "tags": ["cheap", "cheap"]}
        rules = deepcopy(CONFIG["rules"])
        rules[1]["when"] = {"task_kind": ["review"], "tags_all": ["cheap"]}
        models = {"codex": "codex-model-b", "pi": "xai/model-c",
                  "opencode": "anthropic/model-b", "claude_code": "claude-model-a"}
        for order, policy in product(permutations(rules), ("skip", "refuse")):
            cfg = config.load_config(dict(CONFIG, rules=list(order), undetected_rule=policy), ROUTES, KEYS)
            engines = [r["route"]["engine"] for r in order] + ["claude_code"]
            sources = ["rule:" + r["id"] for r in order] + ["default"]
            for flags in product((False, True), repeat=4):
                with self.subTest(order=engines, policy=policy, available=flags):
                    ready = [e for e, yes in zip(engines, flags) if yes]
                    stop = flags.index(True) if ready else 3
                    if policy == "refuse":
                        stop = 0
                    expected = [{"engine": e, "model": models[e], "source": sources[i],
                                 "skipped": None if flags[i] else "not_on_path"}
                                for i, e in enumerate(engines[:stop + 1])]
                    decision = router.decide(cfg, detection(ready), task)
                    self.assertEqual(decision["candidates"], expected)
                    self.assertIs(decision["ok"], flags[stop])
                    self.assertEqual(decision["engine"], engines[stop])
                    self.assertEqual(decision["rule"], order[stop]["id"] if stop < 3 else None)
                    if flags[stop]:
                        self.assertEqual(decision["reason"], "config" if stop < 3 else "default")
                        self.assertEqual(decision["model"], models[engines[stop]])
                    else:
                        code = "rule_engine_unavailable" if stop == 0 else "default_engine_unavailable"
                        self.assertEqual((decision["code"], decision["reason"]), (code, "not_on_path"))
                        self.assertIsNone(router.route_decision(decision))

    def test_hand_pick_projection_is_detached_and_refusal_does_not_stick(self):
        cfg = config.load_config(CONFIG, ROUTES, KEYS)
        task = {"task_kind": "review", "hand_pick": {"engine": "pi", "model": "override"}}
        snapshot = detection(["pi", "codex"])
        decision = router.decide(cfg, snapshot, task)
        expected = deepcopy(decision)
        projected = router.route_decision(decision)
        self.assertEqual(projected, {
            "chosen": {"engine": "pi", "model": "override", "connection": {"kind": "api_key", "id": "xai-api"}},
            "reason": "hand_pick", "hand_pick": {"engine": "pi", "model": "override"},
            "candidates": [{"engine": "pi", "model": "override", "skipped": None}],
        })
        projected["chosen"]["connection"].clear()
        projected["hand_pick"].clear()
        projected["candidates"][0].clear()
        self.assertEqual(decision, expected)
        refused = router.decide(cfg, detection(["codex"]), task)
        self.assertEqual(refused["code"], "hand_pick_engine_unavailable")
        self.assertEqual(refused["candidates"], [
            {"engine": "pi", "source": "hand_pick", "model": "override", "skipped": "not_on_path"}])
        self.assertEqual(router.decide(cfg, snapshot, task), expected)


class LaneLimits(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.lanes = [cost.Lane(name, cost.LanePrivacy.LOCAL_ZERO_EGRESS, "m", cost.Rates("1", "0", "1"))
                      for name in ("a", "b", "c")]
        self.task = cost.Request("r", cost.Sensitivity.PRIVATE_REPO, 1, 1)

    def make_router(self, lanes, **options):
        return cost.PrivacyCostRouter(lanes, clock_ns=lambda: self.now,
                                      wall_clock=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc), **options)

    def test_integral_limit_domains(self):
        for field, maximum in (("max_in_flight", 1_000_000), ("cache_capacity", 1_000_000),
                               ("cache_ttl_ns", 2**63 - 1), ("failure_cooldown_ns", 2**63 - 1),
                               ("reservation_ttl_ns", 2**63 - 1)):
            for value in (*INVALID_POSITIVE, 1.0, maximum + 1):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.make_router(self.lanes, **{field: value})
            for value in (1, maximum):
                with self.subTest(field=field, value=value):
                    lanes = self.make_router(self.lanes, **{field: value})
                    self.assertEqual(lanes.route(self.task).selected_lane, "a")

    def test_rate_limit_extension_and_exact_expiry_across_lane_permutations(self):
        for order, strategy in product(permutations(self.lanes), ("utility", "round_robin")):
            with self.subTest(order=[lane.lane_id for lane in order], strategy=strategy):
                self.now = 0
                lanes = self.make_router(order, strategy=strategy, max_in_flight=1)
                lanes.rate_limit("a", 5)
                lanes.rate_limit("a", 9)
                lanes.rate_limit("a", 1)
                self.now = 8
                first = lanes.route(self.task)
                self.assertEqual(first.selected_lane, "b")
                with self.assertRaises(cost.NoCompliantLaneError) as caught:
                    lanes.route(self.task)
                self.assertEqual(caught.exception.reasons, {
                    "a": "RATE_LIMITED", "b": "IN_FLIGHT_LIMIT", "c": "IN_FLIGHT_LIMIT"})
                lanes.complete(first, success=True)
                self.now = 9
                second = lanes.route(self.task)
                self.assertEqual(second.selected_lane, "a" if strategy == "utility" else "c")
                lanes.complete(second, success=True)
                third = lanes.route(self.task)
                self.assertEqual(third.selected_lane, "a")
                lanes.complete(third, success=True)
                self.assertEqual(lanes.pending_count, 0)


if __name__ == "__main__":
    unittest.main()
