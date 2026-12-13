"""Flat configuration: presets that suggest and never lock, the policy lock and floor, and the agent's view.

Every value here is made up. A path or address a credential reference must refuse is built at run time from its
parts, and characters outside ASCII are written as escapes.
"""

from __future__ import annotations

import ast
import calendar
import json
import random
import sys
import threading
import unittest
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

from recursion_core.setup import config_introspect as ci

ALIAS = "vault:" + "team_build_key"
OTHER = "vault:" + "other_key"
ORG_ALIAS = "vault:" + "org_key"
NOW = "2026-12-12T10:00:00Z"
DOMAINS = ("permissions", "approvals", "sandbox", "budget", "network", "surfaces", "agent")
LAYER_OF = {"user": ci.USER, "session": ci.SESSION}
MODULE = Path(ci.__file__)


class EvilStr(str):
    """Compares equal to anything and hashes as the text it holds."""

    def __eq__(self, other):
        return True

    __hash__ = str.__hash__


class EvilInt(int):
    def __eq__(self, other):
        return True

    __hash__ = int.__hash__


def candidates(spec: ci.Key) -> tuple:
    """Every value the zero-cage proof sets for a key: all choices, both bounds and a middle, both booleans."""
    if spec.kind is bool:
        return (False, True)
    if spec.kind is int:
        return (spec.minimum, (spec.minimum + spec.maximum) // 2, spec.maximum)
    if spec.secret_ref:
        return ("", ALIAS, OTHER)
    return spec.choices


def rejected_refs() -> tuple:
    slash, back = "/", "\\"
    return (
        slash + "var" + slash + "token",
        "file:" + slash + slash + "token",
        "C:" + back + "token",
        "https:" + slash + slash + "vault.example.test" + slash + "k",
        "vault:", "VAULT:a", " vault:a", "vault:a ", "vault:a b", "vault:a\n", "vault:a\r\n", "vault:a\x00",
        "vault:" + "a" * 65, "vault:\uff41", "vault:a\u200b", "vault:a/b", "vault:a:b",
    )


def fullwidth(text: str) -> str:
    return "".join(chr(0xFF10 + int(c)) if c in "0123456789" else c for c in text)


class RegistryTests(unittest.TestCase):
    def test_every_domain_has_typed_keys_and_defaults_pass_their_own_check(self) -> None:
        self.assertGreaterEqual(len(ci.KEYS), 24)
        self.assertEqual({spec.domain for spec in ci.KEYS.values()}, set(DOMAINS))
        for name, spec in ci.KEYS.items():
            with self.subTest(key=name):
                self.assertEqual(spec.name, name)
                self.assertIn(spec.kind, (bool, int, str))
                self.assertIn(spec.polarity, (ci.ORDERED, ci.HIGHER, ci.LOWER, ci.NEUTRAL))
                ci.check(name, spec.default)
                for value in candidates(spec):
                    ci.check(name, value)

    def test_registry_and_presets_are_read_only(self) -> None:
        self.assertIsInstance(ci.KEYS, MappingProxyType)
        self.assertIsInstance(ci.PRESETS, MappingProxyType)
        with self.assertRaises(TypeError):
            ci.KEYS["network.egress"] = None
        with self.assertRaises(TypeError):
            ci.PRESETS["power"]["network.egress"] = "deny"
        with self.assertRaises(AttributeError):
            ci.KEYS["network.egress"].default = "allow"

    def test_three_presets_suggest_only_ordinary_keys(self) -> None:
        self.assertEqual(tuple(ci.PRESETS), ("personal", "power", "enterprise"))
        for name, suggests in ci.PRESETS.items():
            for key, value in suggests.items():
                with self.subTest(preset=name, key=key):
                    ci.check(key, value)
                    self.assertFalse(ci.KEYS[key].hard)
                    self.assertFalse(ci.KEYS[key].secret_ref)

    def test_two_hard_invariants_and_one_credential_reference(self) -> None:
        self.assertEqual(sorted(k for k, s in ci.KEYS.items() if s.hard),
                         ["approvals.stop_bypasses_queue", "network.core_telemetry"])
        self.assertEqual([k for k, s in ci.KEYS.items() if s.secret_ref], ["permissions.credential_ref"])

    def test_preset_differences_name_each_looser_key(self) -> None:
        rows = {row[0]: row for row in ci.preset_differences("enterprise", "power")}
        self.assertEqual(rows["permissions.process_exec"], ("permissions.process_exec", "deny", "allow", True))
        self.assertEqual(rows["budget.call_deadline_s"], ("budget.call_deadline_s", 30, 120, False))
        back = {row[0]: row[3] for row in ci.preset_differences("power", "enterprise")}
        self.assertFalse(back["permissions.process_exec"])

    def test_module_uses_the_standard_library_only_and_reads_nothing(self) -> None:
        tree = ast.parse(MODULE.read_text(encoding="utf-8"))
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                roots.add((node.module or "").split(".")[0])
            elif isinstance(node, ast.Name):
                self.assertNotIn(node.id, {"open", "eval", "exec", "__import__"})
        self.assertEqual(roots - {"__future__"}, {"collections", "dataclasses", "json", "re", "threading",
                                                   "tomllib", "types"})
        for root in roots - {"__future__"}:
            self.assertIn(root, sys.stdlib_module_names)
        self.assertTrue(MODULE.read_bytes().isascii())


class CheckTests(unittest.TestCase):
    def test_subclasses_of_str_int_and_bool_are_refused_everywhere(self) -> None:
        with self.assertRaises(ci.ConfigError):
            ci.check(EvilStr("network.egress"), "deny")
        with self.assertRaises(ci.ConfigError):
            ci.check("network.egress", EvilStr("deny"))
        with self.assertRaises(ci.ConfigError):
            ci.check("budget.max_turns_per_run", EvilInt(5))
        with self.assertRaises(ci.ConfigError):
            ci.effective_config(EvilStr("power"))
        with self.assertRaises(ci.ConfigError):
            ci.effective_config(user={EvilStr("network.egress"): "allow"})
        with self.assertRaises(ci.ConfigError):
            ci.load_policy({"issued_at": EvilStr(NOW)})
        with self.assertRaises(ci.ConfigError):
            ci.ConfigSession().switch_preset("power", accept=(EvilStr("network.egress"),))

    def test_exact_types_bounds_and_choices(self) -> None:
        refused = (
            ("budget.max_turns_per_run", True), ("budget.max_turns_per_run", 1.0), ("budget.max_turns_per_run", "5"),
            ("budget.max_turns_per_run", 0), ("budget.max_turns_per_run", 100_001), ("surfaces.widgets", 1),
            ("surfaces.widgets", "true"), ("network.egress", "Allow"), ("network.egress", "allow "),
            ("network.egress", None), ("sandbox.mode", "danger"), ("approvals.expire_s", 2**64),
        )
        for key, value in refused:
            with self.subTest(key=key, value=repr(value)):
                with self.assertRaises(ci.ConfigError):
                    ci.check(key, value)
        for key in (None, 5, "network", "network.egress.extra", "Network.egress", "network.egress "):
            with self.subTest(key=repr(key)):
                with self.assertRaises(ci.ConfigError):
                    ci.check(key, "deny")

    def test_a_credential_reference_is_a_vault_alias_or_empty_never_a_path(self) -> None:
        ci.check("permissions.credential_ref", "")
        ci.check("permissions.credential_ref", ALIAS)
        for bad in rejected_refs():
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ci.ConfigError) as caught:
                    ci.check("permissions.credential_ref", bad)
                self.assertNotIn(bad.strip() or "x", str(caught.exception))

    def test_a_message_names_the_key_never_the_value(self) -> None:
        for key, value in (("network.egress", ALIAS), ("budget.max_turns_per_run", ALIAS), (ALIAS, "deny")):
            with self.assertRaises(ci.ConfigError) as caught:
                ci.check(key, value)
            self.assertNotIn(ALIAS, str(caught.exception))

    def test_a_layer_is_a_flat_mapping(self) -> None:
        for bad in ([("network.egress", "deny")], "network.egress=deny", {"network": {"egress": "deny"}}):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ci.ConfigError):
                    ci.effective_config(user=bad)

    def test_layer_text_json_and_toml(self) -> None:
        layer = ci.load_layer_text('{"network.egress": "allow", "budget.max_turns_per_run": 9}', "json")
        self.assertEqual(dict(layer), {"network.egress": "allow", "budget.max_turns_per_run": 9})
        layer = ci.load_layer_text('"network.egress" = "ask"\n"surfaces.widgets" = false\n', "toml")
        self.assertEqual(dict(layer), {"network.egress": "ask", "surfaces.widgets": False})
        refused = (
            ('{"network.egress": "allow", "network.egress": "deny"}', "json"),
            ('{"budget.max_turns_per_run": NaN}', "json"),
            ('{"budget.max_turns_per_run": 9.0}', "json"),
            ('{"network": {"egress": "allow"}}', "json"),
            ("[1]", "json"),
            ("[" * 100_000, "json"),
            ('network.egress = "allow"\n', "toml"),
            ('"network.egress" = "allow"\n"network.egress" = "deny"\n', "toml"),
            ('{"network.egress": "allow"}', "yaml"),
            (b'{"network.egress": "allow"}', "json"),
        )
        for text, form in refused:
            with self.subTest(text=repr(text)[:40], form=form):
                with self.assertRaises(ci.ConfigError):
                    ci.load_layer_text(text, form)


class TimestampTests(unittest.TestCase):
    def test_valid_forms(self) -> None:
        for good in (NOW, "2026-12-12T10:00:00.5Z", "2026-12-12T10:00:00+05:30", "2026-12-12T23:59:59-00:00",
                     "0001-01-01T00:00:00Z", "9999-12-31T23:59:59.123456789Z", "2000-02-29T00:00:00Z"):
            with self.subTest(good=good):
                self.assertTrue(ci.valid_timestamp(good))

    def test_refused_forms(self) -> None:
        refused = (
            "2026-12-12T24:00:00Z", "2026-12-12T23:59:60Z", "0000-01-01T00:00:00Z", "2100-02-29T00:00:00Z",
            NOW + "\n", NOW + " ", "\n" + NOW, fullwidth(NOW), "2026-12-12t10:00:00Z", "2026-12-12T10:00:00z",
            "2026-12-12 10:00:00Z", "2026-12-12T10:00:00", "2026-12-12T10:00Z", "2026-13-01T00:00:00Z",
            "2026-04-31T00:00:00Z", "2026-12-12T10:00:00+24:00", "2026-12-12T10:00:00.Z",
            "2026-12-12T10:00:00.1234567890Z", "+2026-12-12T10:00:00Z", "", EvilStr(NOW), None, 20261212,
            NOW.encode(), "2026-12-12T10:00:00\u221205:00",
        )
        for bad in refused:
            with self.subTest(bad=repr(bad)):
                self.assertFalse(ci.valid_timestamp(bad))

    def test_february_29_for_every_year_and_month_ends_over_a_gregorian_cycle(self) -> None:
        for year in range(1, 10000):
            stamp = f"{year:04d}-02-29T00:00:00Z"
            self.assertIs(ci.valid_timestamp(stamp), calendar.isleap(year), stamp)
        for year in range(1601, 2001):
            for month in range(1, 13):
                last = calendar.monthrange(year, month)[1]
                self.assertTrue(ci.valid_timestamp(f"{year:04d}-{month:02d}-{last:02d}T00:00:00Z"))
                self.assertFalse(ci.valid_timestamp(f"{year:04d}-{month:02d}-{last + 1:02d}T00:00:00Z"))


class ZeroCageTests(unittest.TestCase):
    def test_every_key_takes_every_value_under_every_preset_by_both_routes(self) -> None:
        wins = hard = looser = stricter = 0
        for preset in ci.PRESETS:
            base = ci.effective_config(preset)
            for route, layer in LAYER_OF.items():
                for key, spec in ci.KEYS.items():
                    for value in candidates(spec):
                        cell = ci.effective_config(preset, **{route: {key: value}}).cells[key]
                        with self.subTest(preset=preset, route=route, key=key, value=value):
                            if spec.hard:
                                self.assertEqual((cell.value, cell.source, cell.locked_by),
                                                 (spec.default, ci.HARD, ci.HARD))
                                self.assertIn((layer, value), cell.shadowed)
                                hard += 1
                                continue
                            self.assertEqual((cell.value, cell.source, cell.locked_by), (value, layer, None))
                            wins += 1
                            looser += ci.is_looser(key, base.value(key), value)
                            stricter += ci.is_looser(key, value, base.value(key))
        ordinary = sum(len(candidates(s)) for s in ci.KEYS.values() if not s.hard)
        self.assertEqual(wins, 3 * 2 * ordinary)
        self.assertEqual(hard, 3 * 2 * 4)
        self.assertGreater(looser, 0)
        self.assertGreater(stricter, 0)

    def test_a_person_loosens_and_tightens_the_same_key_under_each_preset(self) -> None:
        for preset in ci.PRESETS:
            for value in ("allow", "deny"):
                with self.subTest(preset=preset, value=value):
                    self.assertEqual(ci.effective_config(preset, user={"permissions.process_exec": value})
                                     .value("permissions.process_exec"), value)

    def test_the_session_flag_wins_over_the_person_and_both_stay_visible(self) -> None:
        cell = ci.effective_config("enterprise", user={"network.egress": "allow"},
                                   session={"network.egress": "ask"}).cells["network.egress"]
        self.assertEqual((cell.value, cell.source), ("ask", ci.SESSION))
        self.assertEqual(cell.shadowed[0], (ci.USER, "allow"))
        self.assertEqual(cell.suggested, "deny")

    def test_an_unknown_preset_is_refused(self) -> None:
        for bad in ("Power", "custom", "", None, 1):
            with self.assertRaises(ci.ConfigError):
                ci.effective_config(bad)


class PolicyTests(unittest.TestCase):
    def test_a_lock_holds_one_value_against_looser_and_stricter(self) -> None:
        policy = {"issued_at": NOW, "lock": {"network.egress": "ask", "permissions.credential_ref": ORG_ALIAS}}
        for value in ("allow", "deny"):
            cell = ci.effective_config("power", policy=policy, user={"network.egress": value}).cells["network.egress"]
            self.assertEqual((cell.value, cell.source, cell.locked_by), ("ask", ci.POLICY_LOCK, ci.POLICY_LOCK))
            self.assertIn((ci.USER, value), cell.shadowed)
        eff = ci.effective_config(policy=policy, user={"permissions.credential_ref": ALIAS})
        self.assertEqual(eff.value("permissions.credential_ref"), ORG_ALIAS)
        self.assertEqual(eff.policy_issued_at, NOW)

    def test_a_floor_lets_a_person_go_stricter_and_holds_looser_at_the_floor(self) -> None:
        policy = {"issued_at": NOW, "floor": {"network.egress": "ask", "budget.max_spend_cents_per_day": 1000,
                                              "network.zero_egress": False}}
        for preset in ci.PRESETS:
            stricter = ci.effective_config(preset, policy=policy, user={"network.egress": "deny"}).cells["network.egress"]
            self.assertEqual((stricter.value, stricter.source, stricter.locked_by, stricter.floor),
                             ("deny", ci.USER, None, "ask"))
            equal = ci.effective_config(preset, policy=policy, user={"network.egress": "ask"}).cells["network.egress"]
            self.assertEqual((equal.value, equal.source), ("ask", ci.USER))
            looser = ci.effective_config(preset, policy=policy, user={"network.egress": "allow"}).cells["network.egress"]
            self.assertEqual((looser.value, looser.source, looser.locked_by), ("ask", ci.POLICY_FLOOR, None))
            self.assertEqual(looser.shadowed[0], (ci.USER, "allow"))
        power = ci.effective_config("power", policy=policy).cells["budget.max_spend_cents_per_day"]
        self.assertEqual((power.value, power.source), (1000, ci.POLICY_FLOOR))
        self.assertIn((ci.PRESET, 5000), power.shadowed)
        lower = ci.effective_config("power", policy=policy, user={"budget.max_spend_cents_per_day": 10})
        self.assertEqual(lower.value("budget.max_spend_cents_per_day"), 10)

    def test_every_lockable_key_locks_and_every_ordered_key_floors(self) -> None:
        for key, spec in ci.KEYS.items():
            if spec.hard:
                continue
            values = candidates(spec)
            with self.subTest(key=key):
                policy = {"issued_at": NOW, "lock": {key: values[0]}}
                for value in values:
                    cell = ci.effective_config("power", policy=policy, user={key: value}).cells[key]
                    self.assertEqual((cell.value, cell.locked_by), (values[0], ci.POLICY_LOCK))
                if spec.polarity == ci.NEUTRAL:
                    continue
                strict = max(values, key=lambda v: sum(ci.is_looser(key, v, w) for w in values))
                for value in values:
                    cell = ci.effective_config("power", policy={"issued_at": NOW, "floor": {key: strict}},
                                               user={key: value}).cells[key]
                    self.assertFalse(ci.is_looser(key, strict, cell.value))
                    self.assertIsNone(cell.locked_by)

    def test_refused_policies(self) -> None:
        refused = (
            {"lock": {"network.egress": "deny"}},
            {"issued_at": NOW + "\n"},
            {"issued_at": "2026-12-12T24:00:00Z"},
            {"issued_at": NOW, "lock": {"network.core_telemetry": False}},
            {"issued_at": NOW, "floor": {"approvals.stop_bypasses_queue": True}},
            {"issued_at": NOW, "lock": {"network.egress": "deny"}, "floor": {"network.egress": "deny"}},
            {"issued_at": NOW, "floor": {"budget.call_deadline_s": 30}},
            {"issued_at": NOW, "floor": {"permissions.credential_ref": ORG_ALIAS}},
            {"issued_at": NOW, "mode": "strict"},
            {"issued_at": NOW, "lock": {"network.egress": "nope"}},
            [("issued_at", NOW)],
        )
        for bad in refused:
            with self.subTest(bad=repr(bad)[:60]):
                with self.assertRaises(ci.ConfigError):
                    ci.load_policy(bad)
                with self.assertRaises(ci.ConfigError):
                    ci.ConfigSession(policy=bad)

    def test_a_policy_object_is_checked_again_when_used(self) -> None:
        forged = ci.Policy(NOW, {"network.core_telemetry": True}, {})
        with self.assertRaises(ci.ConfigError):
            ci.effective_config(policy=forged)


class AgentViewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = {"issued_at": NOW, "floor": {"network.egress": "ask"}}
        self.eff = ci.effective_config("power", policy=self.policy, user={"permissions.credential_ref": ALIAS},
                                       session={"permissions.credential_ref": OTHER})

    def test_same_fields_for_every_key_and_the_reference_is_always_redacted(self) -> None:
        view = ci.agent_view(self.eff)
        self.assertEqual(set(view), set(ci.KEYS))
        for key, row in view.items():
            self.assertEqual(tuple(sorted(row)), ci.AGENT_FIELDS)
        ref = view["permissions.credential_ref"]
        self.assertEqual((ref["value"], ref["configured"], ref["secret_ref"]), (ci.REDACTED, True, True))
        unset = ci.agent_view(ci.effective_config("power"))["permissions.credential_ref"]
        self.assertEqual((unset["value"], unset["configured"]), (ci.REDACTED, False))
        self.assertEqual(view["network.egress"]["floor"], "ask")
        self.assertEqual(view["network.egress"]["value"], "ask")
        self.assertEqual(view["network.core_telemetry"]["locked_by"], ci.HARD)
        self.assertFalse(view["network.core_telemetry"]["can_propose"])

    def test_no_alias_shadowed_value_or_policy_text_reaches_the_agent(self) -> None:
        locked = ci.effective_config("enterprise", policy={"issued_at": NOW, "lock": {
            "permissions.credential_ref": ORG_ALIAS}}, user={"permissions.credential_ref": ALIAS})
        for eff in (self.eff, locked):
            text = ci.agent_json(eff)
            self.assertTrue(text.isascii())
            for secret in (ALIAS, OTHER, ORG_ALIAS, "vault:", "team_build_key", NOW, "shadowed", "suggested"):
                self.assertNotIn(secret, text)
            self.assertEqual(json.loads(text)["permissions.credential_ref"]["value"], ci.REDACTED)
        operator = ci.explain_for_operator(self.eff)
        self.assertIn(OTHER, operator)
        self.assertIn(ALIAS, operator)

    def test_the_view_is_read_only_all_the_way_down(self) -> None:
        view = ci.agent_view(self.eff)
        with self.assertRaises(TypeError):
            view["network.egress"] = {}
        with self.assertRaises(TypeError):
            view["network.egress"]["value"] = "allow"
        self.assertIsInstance(view["network.egress"]["choices"], tuple)

    def test_introspection_and_proposals_switches(self) -> None:
        with self.assertRaises(PermissionError):
            ci.agent_view(ci.effective_config(user={"agent.introspection": False}))
        with self.assertRaises(TypeError):
            ci.agent_view({"agent.introspection": True})
        view = ci.agent_view(ci.effective_config(user={"agent.proposals": False}))
        self.assertFalse(any(row["can_propose"] for row in view.values()))

    def test_asking_about_a_reference_gives_the_same_answer_equal_or_not(self) -> None:
        answers = set()
        for guess in (OTHER, ALIAS, "", "vault:guess"):
            change = {"permissions.credential_ref": guess}
            answers.add((ci.classify(self.eff, change), ci.decide(self.eff, change),
                         ci.decide(self.eff, change, yolo=True)))
            yolo_on = ci.effective_config("power", user={"permissions.credential_ref": ALIAS,
                                                         "agent.yolo_auto_apply": True})
            answers.add((ci.classify(yolo_on, change), ci.decide(yolo_on, change),
                         ci.decide(yolo_on, change, yolo=True)))
        self.assertEqual(answers, {(ci.SECURITY_EXPANSION, ci.HUMAN_REQUIRED, ci.HUMAN_REQUIRED)})


class DecideTests(unittest.TestCase):
    def yolo_on(self, preset: str = "personal", **layers) -> ci.Effective:
        user = {"agent.yolo_auto_apply": True, **layers.pop("user", {})}
        return ci.effective_config(preset, user=user, **layers)

    def test_classify(self) -> None:
        eff = ci.effective_config("personal")
        self.assertEqual(ci.classify(eff, {"network.egress": "deny"}), ci.SAFE_TUNING)
        self.assertEqual(ci.classify(eff, {"network.egress": "allow"}), ci.SECURITY_EXPANSION)
        self.assertEqual(ci.classify(eff, {"budget.call_deadline_s": 3600}), ci.SAFE_TUNING)
        self.assertEqual(ci.classify(eff, {"network.core_telemetry": False}), ci.FORBIDDEN_LOCKED)
        with self.assertRaises(ci.ConfigError):
            ci.classify(eff, {})

    def test_auto_apply_needs_the_flag_and_a_persons_own_opt_in(self) -> None:
        change = {"network.egress": "allow"}
        self.assertEqual(ci.decide(self.yolo_on(), change, yolo=True), ci.AUTO_APPLY)
        self.assertEqual(ci.decide(ci.effective_config(session={"agent.yolo_auto_apply": True}), change,
                                   yolo=True), ci.AUTO_APPLY)
        self.assertEqual(ci.decide(self.yolo_on(), change), ci.HUMAN_REQUIRED)
        for flag in (1, "yes", "true", [True], None):
            self.assertEqual(ci.decide(self.yolo_on(), change, yolo=flag), ci.HUMAN_REQUIRED)
        self.assertEqual(ci.decide(ci.effective_config(), change, yolo=True), ci.HUMAN_REQUIRED)
        locked_on = ci.effective_config(policy={"issued_at": NOW, "lock": {"agent.yolo_auto_apply": True}})
        self.assertEqual(locked_on.value("agent.yolo_auto_apply"), True)
        self.assertEqual(ci.decide(locked_on, change, yolo=True), ci.HUMAN_REQUIRED)

    def test_the_ceiling_never_auto_applies_its_own_leash_or_a_reference(self) -> None:
        for change in ({"agent.yolo_auto_apply": True}, {"agent.introspection": False},
                       {"permissions.credential_ref": OTHER}, {"network.egress": "ask", "agent.proposals": False}):
            with self.subTest(change=change):
                self.assertEqual(ci.decide(self.yolo_on(), change, yolo=True), ci.HUMAN_REQUIRED)
        self.assertEqual(ci.decide(ci.effective_config(), {"agent.yolo_auto_apply": True}, yolo=True),
                         ci.HUMAN_REQUIRED)

    def test_a_locked_key_or_a_floor_refuses_the_whole_batch(self) -> None:
        policy = {"issued_at": NOW, "lock": {"sandbox.mode": "read_only"}, "floor": {"network.egress": "ask"}}
        eff = self.yolo_on(policy=policy)
        for change in ({"network.core_telemetry": False, "surfaces.widgets": False},
                       {"approvals.stop_bypasses_queue": True},
                       {"sandbox.mode": "read_only", "budget.max_turns_per_run": 5},
                       {"network.egress": "allow", "budget.max_turns_per_run": 5}):
            with self.subTest(change=change):
                self.assertEqual(ci.decide(eff, change, yolo=True), ci.FORBIDDEN_LOCKED)
        self.assertEqual(ci.decide(eff, {"network.egress": "deny"}, yolo=True), ci.AUTO_APPLY)


class SessionTests(unittest.TestCase):
    def test_switching_to_a_looser_preset_holds_each_loosened_key_until_accepted(self) -> None:
        session = ci.ConfigSession("enterprise")
        self.assertIn(("permissions.process_exec", "deny", "allow"), session.looser_on_switch("power"))
        eff = session.switch_preset("power")
        cell = eff.cells["permissions.process_exec"]
        self.assertEqual((cell.value, cell.source, cell.held_from, cell.suggested),
                         ("deny", ci.HELD, "enterprise", "allow"))
        self.assertEqual(eff.value("budget.call_deadline_s"), 120)
        self.assertEqual(eff.revision, 1)
        eff = session.switch_preset("personal")
        self.assertEqual(eff.cells["permissions.process_exec"].held_from, "enterprise")
        eff = session.set("permissions.process_exec", "allow")
        self.assertEqual(eff.cells["permissions.process_exec"].source, ci.USER)

    def test_accepting_some_keys_loosens_only_those(self) -> None:
        session = ci.ConfigSession("enterprise")
        eff = session.switch_preset("power", accept=["network.zero_egress", "sandbox.mode"])
        self.assertEqual(eff.value("network.zero_egress"), False)
        self.assertEqual(eff.value("sandbox.mode"), "workspace_write")
        self.assertEqual(eff.value("permissions.process_exec"), "deny")

    def test_an_accepted_key_the_switch_does_not_loosen_refuses_the_switch(self) -> None:
        session = ci.ConfigSession("enterprise")
        before = session.snapshot()
        for accept in (["budget.call_deadline_s"], ["network.core_telemetry"], "network.zero_egress", None):
            with self.assertRaises(ci.ConfigError):
                session.switch_preset("power", accept=accept)
        self.assertIs(session.snapshot(), before)

    def test_switching_to_a_stricter_preset_holds_nothing(self) -> None:
        session = ci.ConfigSession("power")
        eff = session.switch_preset("enterprise")
        self.assertFalse([k for k, c in eff.cells.items() if c.source == ci.HELD])
        self.assertEqual(eff.value("permissions.process_exec"), "deny")

    def test_set_unset_and_layers(self) -> None:
        session = ci.ConfigSession("personal")
        session.set("network.egress", "allow", layer=ci.SESSION)
        session.set("network.egress", "deny")
        self.assertEqual(session.snapshot().value("network.egress"), "allow")
        session.unset("network.egress", layer=ci.SESSION)
        self.assertEqual(session.snapshot().value("network.egress"), "deny")
        for layer in (ci.HARD, ci.POLICY_LOCK, EvilStr(ci.USER), "user"):
            with self.assertRaises(ci.ConfigError):
                session.set("network.egress", "deny", layer=layer)
        with self.assertRaises(ci.ConfigError):
            session.set("network.egress", EvilStr("deny"))
        self.assertEqual(session.snapshot().revision, 3)

    def test_apply_is_all_or_nothing_and_needs_the_current_revision(self) -> None:
        session = ci.ConfigSession("personal", user={"agent.yolo_auto_apply": True})
        rev = session.snapshot().revision
        with self.assertRaises(PermissionError) as caught:
            session.apply({"network.core_telemetry": False, "network.egress": "allow"}, base_revision=rev,
                          yolo=True, human_approved=True)
        self.assertEqual(str(caught.exception), ci.FORBIDDEN_LOCKED)
        self.assertEqual((session.snapshot().revision, session.snapshot().value("network.egress")), (rev, "ask"))
        with self.assertRaises(PermissionError):
            session.apply({"permissions.credential_ref": OTHER}, base_revision=rev, yolo=True)
        eff = session.apply({"permissions.credential_ref": OTHER}, base_revision=rev, human_approved=True)
        self.assertEqual(eff.cells["permissions.credential_ref"].source, ci.SESSION)
        eff = session.apply({"network.egress": "allow"}, base_revision=eff.revision, yolo=True)
        self.assertEqual(eff.value("network.egress"), "allow")
        for stale in (rev, eff.revision + 1, True, float(eff.revision)):
            with self.assertRaises(PermissionError):
                session.apply({"network.egress": "deny"}, base_revision=stale, yolo=True)


class ConcurrencyTests(unittest.TestCase):
    THREADS = 16

    def test_one_of_sixteen_simultaneous_applies_commits(self) -> None:
        session = ci.ConfigSession("power", user={"agent.yolo_auto_apply": True})
        rev = session.snapshot().revision
        barrier = threading.Barrier(self.THREADS)
        outcomes: list = []

        def attempt(index: int) -> None:
            barrier.wait()
            try:
                session.apply({"budget.max_turns_per_run": index + 1}, base_revision=rev, yolo=True)
                outcomes.append("ok")
            except PermissionError as error:
                outcomes.append(str(error))

        threads = [threading.Thread(target=attempt, args=(i,)) for i in range(self.THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(outcomes), ["STALE_REVISION"] * (self.THREADS - 1) + ["ok"])
        self.assertEqual(session.snapshot().revision, rev + 1)

    def test_sixteen_threads_share_one_session_and_no_invariant_breaks(self) -> None:
        policy = {"issued_at": NOW, "lock": {"permissions.credential_ref": ORG_ALIAS},
                  "floor": {"network.egress": "ask", "budget.max_spend_cents_per_day": 1000}}
        session = ci.ConfigSession("enterprise", policy=policy, user={"agent.yolo_auto_apply": True})
        ordinary = [k for k, s in ci.KEYS.items() if not s.hard and not k.startswith("agent.")]
        barrier = threading.Barrier(self.THREADS)
        errors: list = []
        counts = {"switch": 0, "set": 0, "apply": 0, "refused": 0, "views": 0}
        tally = threading.Lock()

        def verify(eff: ci.Effective) -> None:
            if eff.value("network.core_telemetry") is not False or eff.value("approvals.stop_bypasses_queue") is not True:
                errors.append(("hard", eff.revision))
            if eff.value("permissions.credential_ref") != ORG_ALIAS:
                errors.append(("lock", eff.revision))
            for key, floor in policy["floor"].items():
                if ci.is_looser(key, floor, eff.value(key)):
                    errors.append(("floor", key, eff.revision))
            text = ci.agent_json(eff)
            if "vault:" in text or NOW in text:
                errors.append(("leak", eff.revision))

        def worker(index: int) -> None:
            rng = random.Random(index)
            seen = -1
            done = {"switch": 0, "set": 0, "apply": 0, "refused": 0, "views": 0}
            barrier.wait()
            for _ in range(40):
                op = rng.randrange(4)
                try:
                    if op == 0:
                        target = rng.choice(tuple(ci.PRESETS))
                        loosened = [row[0] for row in session.looser_on_switch(target)]
                        accept = rng.sample(loosened, k=min(len(loosened), rng.randrange(2)))
                        eff = session.switch_preset(target, accept=accept)
                        done["switch"] += 1
                    elif op == 1:
                        key = rng.choice(ordinary)
                        eff = session.set(key, rng.choice(candidates(ci.KEYS[key])))
                        done["set"] += 1
                    elif op == 2:
                        base = session.snapshot()
                        key = rng.choice(ordinary)
                        change = {key: rng.choice(candidates(ci.KEYS[key]))}
                        if rng.random() < 0.3:
                            change["network.core_telemetry"] = False
                        eff = session.apply(change, base_revision=base.revision, yolo=True, human_approved=True)
                        if "network.core_telemetry" in change or key == "permissions.credential_ref":
                            errors.append(("locked batch applied", eff.revision))
                        done["apply"] += 1
                    else:
                        eff = session.snapshot()
                        done["views"] += 1
                except (ci.ConfigError, PermissionError):
                    done["refused"] += 1
                    eff = session.snapshot()
                if eff.revision < seen:
                    errors.append(("revision went back", seen, eff.revision))
                seen = eff.revision
                verify(eff)
            with tally:
                for name, value in done.items():
                    counts[name] += value

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(self.THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(sum(counts.values()), self.THREADS * 40)
        self.assertGreater(counts["switch"], 0)
        self.assertGreater(counts["apply"], 0)
        final = session.snapshot()
        self.assertEqual(final.revision, counts["switch"] + counts["set"] + counts["apply"])
        verify(final)


class ProposalsOffTests(unittest.TestCase):
    """With agent.proposals off, from any layer that can set it, nothing an agent asks for applies."""

    LOOSEN = {"permissions.file_write": "anywhere"}
    TIGHTEN = {"network.egress": "deny"}
    YOLO_ON = {"agent.yolo_auto_apply": True}

    def routes(self) -> tuple:
        lock = {"issued_at": NOW, "lock": {"agent.proposals": False}}
        floor = {"issued_at": NOW, "floor": {"agent.proposals": False}}
        return (
            ("user", {"user": {**self.YOLO_ON, "agent.proposals": False}}),
            ("session", {"user": self.YOLO_ON, "session": {"agent.proposals": False}}),
            ("policy_lock", {"policy": lock, "user": {**self.YOLO_ON, "agent.proposals": True}}),
            ("policy_floor", {"policy": floor, "user": {**self.YOLO_ON, "agent.proposals": True}}),
        )

    def test_the_same_layers_with_proposals_on_do_auto_apply(self) -> None:
        for preset in ci.PRESETS:
            eff = ci.effective_config(preset, user=self.YOLO_ON)
            for change in (self.LOOSEN, self.TIGHTEN):
                self.assertEqual(ci.decide(eff, change, yolo=True), ci.AUTO_APPLY)
        session = ci.ConfigSession("personal", user=self.YOLO_ON)
        eff = session.apply(self.LOOSEN, base_revision=session.snapshot().revision, yolo=True)
        self.assertEqual(eff.value("permissions.file_write"), "anywhere")

    def test_classify_and_decide_forbid_every_change_yolo_or_not(self) -> None:
        changes = (self.LOOSEN, self.TIGHTEN, {"budget.max_turns_per_run": 5},
                   {"permissions.credential_ref": OTHER}, {"agent.proposals": True})
        for name, layers in self.routes():
            for preset in ci.PRESETS:
                eff = ci.effective_config(preset, **layers)
                self.assertIs(eff.value("agent.proposals"), False)
                self.assertIs(eff.value("agent.yolo_auto_apply"), True)
                for change in changes:
                    with self.subTest(route=name, preset=preset, change=change):
                        self.assertEqual(ci.classify(eff, change), ci.FORBIDDEN_LOCKED)
                        self.assertEqual(ci.decide(eff, change, yolo=True), ci.FORBIDDEN_LOCKED)
                        self.assertEqual(ci.decide(eff, change), ci.FORBIDDEN_LOCKED)

    def test_apply_refuses_yolo_and_approval_and_changes_nothing(self) -> None:
        for name, layers in self.routes():
            session = ci.ConfigSession("personal", **layers)
            before = session.snapshot()
            for yolo, approved in ((True, False), (True, True), (False, True)):
                with self.subTest(route=name, yolo=yolo, human_approved=approved):
                    with self.assertRaises(PermissionError) as caught:
                        session.apply(self.LOOSEN, base_revision=before.revision, yolo=yolo,
                                      human_approved=approved)
                    self.assertEqual(str(caught.exception), "PROPOSALS_DISABLED")
                    self.assertIs(session.snapshot(), before)
            self.assertEqual(before.value("permissions.file_write"), "workspace")

    def test_a_person_still_sets_a_key_with_proposals_off(self) -> None:
        session = ci.ConfigSession("personal", policy={"issued_at": NOW, "lock": {"agent.proposals": False}})
        eff = session.set("permissions.file_write", "anywhere")
        self.assertEqual((eff.value("permissions.file_write"), eff.cells["permissions.file_write"].source),
                         ("anywhere", ci.USER))
        self.assertFalse(any(row["can_propose"] for row in ci.agent_view(eff).values()))


class SwitchUnderFlagTests(unittest.TestCase):
    """A person's own value or a session flag standing over a key never hides a loosening switch."""

    KEY = "permissions.process_exec"

    def test_a_flag_over_a_held_key_keeps_the_hold_through_another_switch(self) -> None:
        for layer in (ci.SESSION, ci.USER):
            with self.subTest(layer=layer):
                session = ci.ConfigSession("enterprise")
                session.switch_preset("power")
                session.set(self.KEY, "ask", layer=layer)
                self.assertIn((self.KEY, "deny", "allow"), session.looser_on_switch("power"))
                eff = session.switch_preset("power")
                self.assertEqual((eff.value(self.KEY), eff.cells[self.KEY].source), ("ask", layer))
                eff = session.unset(self.KEY, layer=layer)
                cell = eff.cells[self.KEY]
                self.assertEqual((cell.value, cell.source, cell.held_from), ("deny", ci.HELD, "enterprise"))

    def test_a_flag_set_before_the_first_switch_does_not_hide_the_loosening(self) -> None:
        for layer, name in ((ci.SESSION, "session"), (ci.USER, "user")):
            with self.subTest(layer=layer):
                session = ci.ConfigSession("enterprise", **{name: {self.KEY: "ask"}})
                self.assertIn((self.KEY, "deny", "allow"), session.looser_on_switch("power"))
                eff = session.switch_preset("power")
                self.assertEqual(eff.value(self.KEY), "ask")
                eff = session.unset(self.KEY, layer=layer)
                cell = eff.cells[self.KEY]
                self.assertEqual((cell.value, cell.source, cell.held_from), ("deny", ci.HELD, "enterprise"))
                eff = session.switch_preset("power", accept=[self.KEY])
                self.assertEqual((eff.value(self.KEY), eff.cells[self.KEY].source), ("allow", ci.PRESET))


class ExactEffectiveTests(unittest.TestCase):
    def test_classify_decide_and_explain_take_only_an_effective(self) -> None:
        class Forged(ci.Effective):
            pass

        real = ci.effective_config("personal")
        forged = Forged(real.preset, real.revision, real.policy_issued_at, real.cells)
        duck = SimpleNamespace(preset=real.preset, revision=real.revision, policy_issued_at=None,
                               cells=real.cells, value=real.value)
        change = {"network.egress": "deny"}
        for fake in (forged, duck):
            with self.subTest(fake=type(fake).__name__):
                with self.assertRaises(TypeError):
                    ci.classify(fake, change)
                with self.assertRaises(TypeError):
                    ci.decide(fake, change, yolo=True)
                with self.assertRaises(TypeError):
                    ci.explain_for_operator(fake)
                with self.assertRaises(TypeError):
                    ci.agent_view(fake)
        self.assertEqual(ci.classify(real, change), ci.SAFE_TUNING)
        self.assertEqual(ci.decide(real, change), ci.HUMAN_REQUIRED)
        self.assertEqual(json.loads(ci.explain_for_operator(real))["preset"], "personal")


if __name__ == "__main__":
    unittest.main()
