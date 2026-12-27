"""Regression tests for routing snapshots, fallback validation and input bounds."""

from __future__ import annotations

import copy
import dataclasses
import os
import tempfile
import unittest
from collections import UserDict
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from unittest import mock

from recursion_core.routing import config as rc
from recursion_core.routing import router
from recursion_core.routing.tests.fixtures import CONFIG, KEYS, ROUTES, SENTRY, config


def _limits(engine="codex"):
    return {"on_limit": "fallback", "fallback": [copy.deepcopy(ROUTES[engine]["route"])]}


class DecisionSnapshotTests(unittest.TestCase):
    def test_detection_uses_only_the_values_it_validated(self):
        class Entry(dict):
            def get(self, key, default=None):
                value = super().get(key, default)
                if key == "reason":
                    self.update(routable=True, reason=None)
                return value

        row = Entry(routable=False, reason="signed_out")
        result = router.decide(config(), {"engines": {"claude_code": row}}, {})
        self.assertTrue(row["routable"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "signed_out")

    def test_unroutable_never_means_success_even_without_a_reason(self):
        cfg = config()
        for row in ({"routable": False}, {"routable": False, "reason": None}):
            with self.subTest(row=row):
                self.assertEqual(router._state(cfg, {"codex": row}, None, "codex"), "detection_malformed")

    def test_hand_pick_refresh_during_model_validation(self):
        hand = {"engine": "codex", "model": "codex-one"}
        validate = router._model_ok

        def refresh(model):
            hand.update(engine="opencode", model="opencode-two")
            return validate(model)

        cfg = config()
        with mock.patch.object(router, "_model_ok", refresh):
            result = router.decide(cfg, SENTRY, {"hand_pick": hand})
        self.assertEqual(hand["engine"], "opencode")
        self.assertEqual((result["engine"], result["model"]), ("codex", "codex-one"))
        self.assertEqual(result["hand_pick"], {"engine": "codex", "model": "codex-one"})

    def test_task_kind_and_tags_are_from_the_same_generation(self):
        class Task(dict):
            def get(self, key, default=None):
                value = super().get(key, default)
                if key == "task_kind":
                    self.update(task_kind="build", tags=["fast"])
                return value

        raw = copy.deepcopy(CONFIG)
        raw["rules"][0]["when"]["tags_all"] = ["fast"]
        task = Task(task_kind="review", tags=["slow"])
        result = router.decide(config(raw), SENTRY, task)
        self.assertEqual(result["reason"], "default")  # neither generation matches

    def test_in_place_tag_refresh_during_kind_validation(self):
        class Kind(str):
            def __bool__(self):
                task["task_kind"] = "build"
                task["tags"][:] = ["fast"]
                return True

        raw = copy.deepcopy(CONFIG)
        raw["rules"][0]["when"]["tags_all"] = ["fast"]
        task = {"task_kind": Kind("review"), "tags": ["slow"]}
        result = router.decide(config(raw), SENTRY, task)
        self.assertEqual(task, {"task_kind": "build", "tags": ["fast"]})
        self.assertEqual(result["reason"], "default")

    def test_new_hand_pick_during_tag_copy_does_not_route_by_rule(self):
        class Tags(list):
            def copy(self):
                task["hand_pick"] = {"engine": "opencode"}
                return super().copy()

        task = {"task_kind": "review", "tags": Tags()}
        result = router.decide(config(), SENTRY, task)
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "bad_hand_pick")


class ConfigSnapshotTests(unittest.TestCase):
    def test_public_constructor_keywords_and_detached_views(self):
        cfg = config()
        default = rc.Route(engine="claude_code", limits=_limits())
        other = rc.Config(logins=cfg.logins, engine_login=cfg.engine_login, default=default,
                          rules=cfg.rules, undetected_rule=cfg.undetected_rule, routes=cfg.routes)
        self.assertEqual(other.routes, ROUTES)
        self.assertIsInstance(other.default.limits, dict)
        self.assertIsInstance(other.default.limits["fallback"], list)
        self.assertEqual(copy.deepcopy(other), other)

    def test_routes_are_owned_before_catalog_and_through_publication(self):
        routes = copy.deepcopy(ROUTES)
        live = routes["claude_code"]["route"]
        catalog = rc.catalog

        def refresh(snapshot, keys):
            live["model"] = "changed"
            live["connection"]["id"] = "other"
            live["limits"] = {"on_limit": "fallback"}
            return catalog(snapshot, keys)

        with mock.patch.object(rc, "catalog", refresh):
            cfg = rc.load_config(CONFIG, routes, KEYS)
        self.assertEqual(live["model"], "changed")
        self.assertEqual(cfg.routes, ROUTES)
        self.assertEqual(router.decide(cfg, SENTRY, {})["model"], "claude-model-a")

    def test_nested_route_and_limit_edits_cannot_change_loaded_state(self):
        raw = copy.deepcopy(CONFIG)
        raw["default"]["limits"] = _limits()
        raw["rules"][0]["route"]["limits"] = _limits("opencode")
        routes = copy.deepcopy(ROUTES)
        routes["claude_code"]["route"]["limits"] = _limits("opencode")
        cfg = rc.load_config(raw, routes, KEYS)
        before = router.decide(cfg, SENTRY, {})
        self.assertIsInstance(cfg.routes, MappingProxyType)
        with self.assertRaises(TypeError):
            cfg.routes["claude_code"] = {}
        cfg.routes["claude_code"]["route"]["model"] = "changed"
        cfg.routes["claude_code"]["route"]["limits"]["fallback"].clear()
        cfg.default.limits["fallback"][0]["connection"]["id"] = "other"
        cfg.rules[0].route.limits["fallback"][0]["profile"]["provider"] = "other"
        for current in (cfg, copy.deepcopy(cfg)):
            self.assertEqual(current.routes, routes)
            self.assertEqual(current.default.limits, raw["default"]["limits"])
            self.assertEqual(current.rules[0].route.limits, raw["rules"][0]["route"]["limits"])
            self.assertEqual(router.decide(current, SENTRY, {}), before)


class ConfigValidationTests(unittest.TestCase):
    def test_subscription_fallback_must_match_the_login_vendor(self):
        raw = copy.deepcopy(CONFIG)
        raw["logins"][1]["engines"].append("opencode")
        del raw["logins"][2]
        routes = copy.deepcopy(ROUTES)
        route = routes["opencode"]["route"]
        route["connection"] = {"kind": "subscription", "id": "chatgpt-main"}
        route["profile"] = {"provider": "chatgpt", "auth": "subscription"}
        limits = raw["default"]["limits"] = {"on_limit": "ask", "fallback": [copy.deepcopy(route)]}
        self.assertEqual(rc.load_config(raw, routes, KEYS).default.limits, limits)
        for provider in ("grok", "unknown"):
            limits["fallback"][0]["profile"]["provider"] = provider
            with self.subTest(provider=provider), self.assertRaises(rc.ConfigError) as caught:
                rc.load_config(raw, routes, KEYS)
            self.assertEqual(caught.exception.code, "fallback_not_a_login")

    def test_inherited_limits_use_the_route_contract(self):
        routes = copy.deepcopy(ROUTES)
        for limits in (None, [], {"on_limit": "retry"}, {"fallback": "codex"},
                       {"on_limit": "fallback", "fallback": []}, {"fallback": [{"engine": "codex"}]}):
            routes["claude_code"]["route"]["limits"] = limits
            with self.subTest(limits=limits), self.assertRaises(rc.ConfigError) as caught:
                rc.load_config(CONFIG, routes, KEYS)
            self.assertEqual(caught.exception.code, "bad_limits")

    def test_invalid_metadata_in_config_and_routes_raises_config_error(self):
        deep = "leaf"
        for _ in range(650):
            deep = {"nested": deep}
        cycle = []
        cycle.append(cycle)
        for value in (deep, cycle, float("nan"), float("inf"), float("-inf"), object(), {1: "non-string"}):
            for source in ("default", "rule", "inherited", "route"):
                raw, routes = copy.deepcopy(CONFIG), copy.deepcopy(ROUTES)
                route = routes["claude_code"]["route"]
                if source == "route":
                    route["connection"]["metadata"] = value
                else:
                    parent = {"default": raw["default"], "rule": raw["rules"][0]["route"], "inherited": route}
                    limits = parent[source]["limits"] = _limits("opencode")
                    limits["fallback"][0]["profile"]["metadata"] = value
                with self.subTest(source=source, kind=type(value)), self.assertRaises(rc.ConfigError):
                    rc.load_config(raw, routes, KEYS)

    def test_limits_recursion_error_is_translated(self):
        for inherited in (False, True):
            raw, routes = copy.deepcopy(CONFIG), copy.deepcopy(ROUTES)
            parent = routes["claude_code"]["route"] if inherited else raw["default"]
            parent["limits"] = _limits()
            with self.subTest(inherited=inherited), mock.patch.object(
                    rc.route_limits, "validate_limits", side_effect=RecursionError):
                with self.assertRaises(rc.ConfigError) as caught:
                    rc.load_config(raw, routes, KEYS)
                self.assertEqual(caught.exception.code, "bad_limits")

    def test_rule_ids_are_checked_without_rescanning_previous_rules(self):
        class RuleId(str):
            comparisons = 0
            __hash__ = str.__hash__

            def __eq__(self, other):
                RuleId.comparisons += 1
                return super().__eq__(other)

        raw = copy.deepcopy(CONFIG)
        rules = raw["rules"] = [dict(CONFIG["rules"][0], id=RuleId(f"r{i}")) for i in range(256)]
        self.assertEqual(len(rc.load_config(raw, ROUTES, KEYS).rules), len(rules))
        self.assertLess(RuleId.comparisons, 2 * len(rules))
        rules.append(dict(rules[-1], id=RuleId("r0")))
        with self.assertRaises(rc.ConfigError) as caught:
            rc.load_config(raw, ROUTES, KEYS)
        self.assertEqual((caught.exception.code, caught.exception.detail), ("duplicate_rule_id", "r0"))


class MappingRefreshTests(unittest.TestCase):
    def test_engines_are_read_once_and_missing_is_distinct_from_null(self):
        class Detection(Mapping):
            def __init__(self):
                self.data = dict(SENTRY)

            def __getitem__(self, key):
                return self.data.pop(key)

            def __iter__(self):
                return iter(self.data)

            def __len__(self):
                return len(self.data)

        detection = Detection()
        self.assertEqual(router.snapshot(detection), (SENTRY["engines"], None))
        self.assertEqual(router.snapshot(detection), (None, "detection_unavailable"))
        self.assertEqual(router.snapshot({"engines": None}), (None, "detection_malformed"))

    def test_refresh_while_copying_engines_or_hand_pick_refuses(self):
        class Refreshing(UserDict):
            def __getitem__(self, key):
                raise error(key)

        for error in (KeyError, RuntimeError):
            with self.subTest(error=error):
                detection = {"engines": Refreshing(SENTRY["engines"])}
                self.assertEqual(router.snapshot(detection), (None, "detection_malformed"))
                task = {"task_kind": "review", "hand_pick": Refreshing(engine="codex")}
                result = router.decide(config(), SENTRY, task)
                self.assertFalse(result["ok"])
                self.assertEqual(result["code"], "bad_hand_pick")
                self.assertEqual(result["candidates"], [])

    def test_task_does_not_enumerate_unrelated_mapping_keys(self):
        class Task(UserDict):
            def __iter__(self):
                raise AssertionError("unrelated task data")

        task = Task(task_kind="review", unrelated=object())
        result = router.decide(config(), SENTRY, task)
        self.assertEqual((result["reason"], result["engine"]), ("config", "codex"))


class PublicConfigTests(unittest.TestCase):
    def test_replace_deepcopy_and_frozen_fields(self):
        raw = copy.deepcopy(CONFIG)
        raw["default"]["limits"] = _limits()
        cfg = config(raw)
        route = dataclasses.replace(cfg.default, model="other")
        self.assertEqual(route, rc.Route("claude_code", "other", _limits()))
        changed = dataclasses.replace(cfg, undetected_rule="refuse")
        self.assertEqual(changed.undetected_rule, "refuse")
        self.assertEqual(changed.routes, ROUTES)
        self.assertEqual((cfg.default.model, cfg.undetected_rule), (None, "skip"))
        self.assertEqual(cfg, cfg)
        self.assertEqual(copy.deepcopy(cfg), cfg)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            cfg.routes = {}

    def test_positional_match_returns_detached_public_fields(self):
        raw = copy.deepcopy(CONFIG)
        raw["default"]["limits"] = _limits()
        cfg = config(raw)
        match cfg:
            case rc.Config(_, _, rc.Route(_, _, limits), _, _, routes):
                limits["fallback"].clear()
                routes["codex"]["route"]["connection"]["id"] = "changed"
            case _:
                self.fail("public config pattern did not match")
        self.assertEqual(cfg.default.limits, _limits())
        self.assertEqual(cfg.routes, ROUTES)

    def test_outer_and_nested_limit_proxies_are_materialized(self):
        self.assertEqual(rc.Route("codex", limits=MappingProxyType({})).limits, {})
        limits = _limits()
        entry = limits["fallback"][0]
        entry["connection"] = MappingProxyType(entry["connection"])
        route = rc.Route("codex", limits=MappingProxyType(limits))
        route.limits["fallback"][0]["connection"]["id"] = "changed"
        self.assertEqual(route.limits, _limits())
        self.assertEqual(copy.deepcopy(route), route)


class ConfigInputTests(unittest.TestCase):
    def test_sign_in_spelling_in_catalog_and_fallback(self):
        for engine in ("pi", "opencode"):
            with self.subTest(engine=engine):
                login = dict(CONFIG["logins"][1], engines=[engine])
                route = {"engine": engine, "model": "chatgpt/test-model",
                         "connection": {"kind": "subscription", "id": login["connection_id"]},
                         "profile": {"auth": "subscription", "provider": "ChatGPT",
                                     "method": "Sign in with ChatGPT", "model": "chatgpt/test-model"}}
                routes = {engine: {"route": route}}
                fallback = copy.deepcopy(route)
                fallback["profile"]["provider"] = " ChatGPT "
                limits = {"on_limit": "ask", "fallback": [fallback]}
                raw = {"version": 1, "logins": [login], "rules": [], "default": {"engine": engine, "limits": limits}}
                self.assertEqual(rc.load_config(raw, routes, {}).default.limits, limits)
                fallback["profile"]["provider"] = " Grok "
                self.assertEqual(rc.catalog({engine: {"route": fallback}}, {})[login["connection_id"]]["vendor"], "xai")
                with self.assertRaises(rc.ConfigError) as caught:
                    rc.load_config(raw, routes, {})
                self.assertEqual(caught.exception.code, "fallback_not_a_login")

    def test_limits_changed_during_catalog_are_checked_after_copy(self):
        catalog = rc.catalog
        for source in ("default", "rule"):
            for number in (float("nan"), float("inf"), float("-inf")):
                raw = copy.deepcopy(CONFIG)
                parent = raw["default"] if source == "default" else raw["rules"][0]["route"]
                limits = parent["limits"] = _limits("opencode")

                def refresh(routes, keys):
                    limits["fallback"][0]["profile"]["metadata"] = number
                    return catalog(routes, keys)

                with self.subTest(source=source, number=number), mock.patch.object(rc, "catalog", refresh):
                    with self.assertRaises(rc.ConfigError) as caught:
                        rc.load_config(raw, ROUTES, KEYS)
                    self.assertEqual(caught.exception.code, "bad_config")

    def test_unhashable_string_rule_ids_keep_duplicate_detection(self):
        class RuleId(str):
            __hash__ = None

        raw = copy.deepcopy(CONFIG)
        raw["rules"][0]["id"] = RuleId("review")
        self.assertEqual(rc.load_config(raw, ROUTES, KEYS).rules[0].id, "review")
        raw["rules"][1]["id"] = "review"
        with self.assertRaises(rc.ConfigError) as caught:
            rc.load_config(raw, ROUTES, KEYS)
        self.assertEqual((caught.exception.code, caught.exception.detail), ("duplicate_rule_id", "review"))


class RoutingFileTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX owner check required")
    def test_nonfinite_numbers_in_routing_file_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / rc.CONFIG_FILE
            for token in ("NaN", "Infinity", "-Infinity", "1e999"):
                path.write_text('{"metadata": [' + token + ']}', encoding="utf-8")
                path.chmod(0o600)
                with self.subTest(token=token), self.assertRaises(rc.ConfigError):
                    rc.read_routing_file(path)

    def test_embedded_nul_path_is_unreadable(self):
        with mock.patch.object(os, "geteuid", create=True, return_value=0):
            with self.assertRaises(rc.RoutingUnreadable):
                rc.read_routing_file("routing\x00.json")


if __name__ == "__main__":
    unittest.main()
