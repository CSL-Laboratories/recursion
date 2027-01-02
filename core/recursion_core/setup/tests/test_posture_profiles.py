"""Posture profiles: suggestions a person may always override, an organization's lock or floor, and the views."""

from __future__ import annotations

import ast
import contextlib
import io
import itertools
import json
import os
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

import recursion_core._entrypoints as entry
from recursion_core import settings
from recursion_core.control import accept_risk, scopes
from recursion_core.control.credentials import CEILING
from recursion_core.setup import config_introspect as ci
from recursion_core.setup import posture_profiles as pp

MODULE = Path(pp.__file__)
POSTURES = ("casual", "power", "enterprise")
WHEN = 'issued_at = "2026-12-01T00:00:00Z"\n'
ALGORITHMS, HARDWARE = "effect_cards.algorithms", "effect_cards.hardware_backed_required"
VAULT = "vault:team_key"


def other_values(key: str) -> list:
    """Values of ``key`` on both sides of any suggestion."""
    spec = ci.KEYS[key]
    if spec.secret_ref:
        return ["", VAULT]
    if spec.kind is bool:
        return [True, False]
    return list(spec.choices) or [spec.minimum, spec.maximum]


def policy_of(text: str | bytes) -> pp.OrgPolicy:
    """The organization's policy as read from a verified file holding ``text``, on every system."""
    data = text if isinstance(text, bytes) else text.encode("utf-8")
    with mock.patch.object(accept_risk, "_read_owned", return_value=(data, None)):
        return pp.read_org_policy("/etc/recursion/policy.toml", platform="linux")


def _main(argv):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(entry, "_linux", return_value=True), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = entry.main(argv)
    return code, out.getvalue(), err.getvalue()


class NamesAndSettingTests(unittest.TestCase):
    def test_each_edition_name_resolves_and_anything_else_is_refused(self) -> None:
        expect = {"casual": "casual", "personal": "casual", "power": "power", "power-builder": "power",
                  "enterprise": "enterprise", "enterprise-airgap": "enterprise"}
        self.assertEqual(expect, {name: pp.resolve_posture_name(name) for name in expect})
        self.assertEqual(expect, dict(pp.POSTURE_ALIASES))

        class Text(str):
            pass
        for bad in ("", "Casual", "enterprise ", "root", None, 1, [], Text("power")):
            with self.subTest(name=bad), self.assertRaises(ci.ConfigError):
                pp.resolve_posture_name(bad)

    def test_the_setting_is_the_persons_own_suggestion_and_not_meta(self) -> None:
        row = settings.DECLARED["posture.profile"]
        self.assertEqual((str, "casual", POSTURES, "person_only", "person_only", False, None),
                         (row.type, row.default, row.choices, row.tier, row.tier_ceiling, row.meta, row.risk))
        self.assertIs(settings.SETTINGS[-1], row)
        self.assertEqual(POSTURES, pp.POSTURES)

    def test_the_module_is_ascii_and_standard_library_only(self) -> None:
        raw = MODULE.read_bytes()
        self.assertTrue(raw.isascii())
        roots = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                roots.add((node.module or "").split(".")[0])
        self.assertEqual(set(), roots - {"__future__", "collections", "dataclasses", "json", "tomllib", "types",
                                         "typing", "recursion_core"})


class ZeroCageTests(unittest.TestCase):
    def test_every_setting_is_overridable_one_by_one_under_every_posture(self) -> None:
        for posture, key in itertools.product(POSTURES, ci.KEYS):
            if ci.KEYS[key].hard:
                continue
            plain = pp.evaluate_posture(posture).config
            for value in other_values(key):
                for layer, source in (("user_overrides", ci.USER), ("session_flags", ci.SESSION)):
                    with self.subTest(posture=posture, key=key, value=value, layer=layer):
                        found = pp.evaluate_posture(posture, **{layer: {key: value}})
                        cell = found.config.cells[key]
                        self.assertEqual((value, source, None), (cell.value, cell.source, cell.locked_by))
                        self.assertEqual([key] if plain.value(key) != value else [],
                                         [k for k in ci.KEYS if plain.value(k) != found.config.value(k)])

    def test_effect_cards_have_a_policy_per_posture_and_each_part_is_overridable(self) -> None:
        for posture in ("casual", "power"):
            cards = pp.evaluate_posture(posture).effect_card_policy
            self.assertEqual((("ed25519", "p256", "ml-dsa-65"), False),
                             (cards.algorithms, cards.hardware_backed_required))
        cards = pp.evaluate_posture("enterprise-airgap").effect_card_policy
        self.assertEqual((("p256", "ml-dsa-65"), True), (cards.algorithms, cards.hardware_backed_required))
        for posture in POSTURES:
            found = pp.evaluate_posture(posture, user_overrides={ALGORITHMS: ["ml-dsa-65", "ed25519"], HARDWARE: True},
                                        session_flags={HARDWARE: False}).effect_card_policy
            self.assertEqual((("ed25519", "ml-dsa-65"), False), (found.algorithms, found.hardware_backed_required))
            self.assertEqual((ci.USER, ci.SESSION), (found.algorithms_source, found.hardware_source))

    def test_a_bad_override_is_refused_and_never_dropped(self) -> None:
        for bad in ({ALGORITHMS: []}, {ALGORITHMS: ["rsa"]}, {ALGORITHMS: ["p256", "p256"]}, {ALGORITHMS: "p256"},
                    {ALGORITHMS: [["p256"]]}, {HARDWARE: 1}, {"effect_cards.other": True}, {"no.key": 1},
                    {"network.egress": "sometimes"}, ["network.egress"]):
            with self.subTest(bad=bad), self.assertRaises(ci.ConfigError):
                pp.evaluate_posture("power", user_overrides=bad)

    def test_hard_invariants_never_move(self) -> None:
        asked = {"approvals.stop_bypasses_queue": False, "network.core_telemetry": True}
        for posture in POSTURES:
            found = pp.evaluate_posture(posture, user_overrides=asked, session_flags=asked).config
            self.assertEqual((True, False), tuple(found.value(key) for key in asked))
            self.assertEqual({ci.HARD}, {found.cells[key].locked_by for key in asked})
        for key, value in asked.items():  # a policy that tries is refused, and a refused policy only narrows
            org = policy_of(f'[posture]\n{WHEN}[posture.lock]\n"{key}" = {str(value).lower()}\n')
            self.assertEqual(pp.UNREADABLE, org.state)
            self.assertEqual(not value, pp.evaluate_posture("power", org_policy=org).config.value(key))


class OrgPolicyTests(unittest.TestCase):
    def assert_lockdown(self, org: pp.OrgPolicy) -> None:
        self.assertEqual((pp.UNREADABLE, True), (org.state, org.enterprise_lockdown))
        self.assertTrue(org.notes)
        loose = {**ci.PRESETS["power"], "sandbox.mode": "off", "approvals.mode": "never",
                 "network.zero_egress": False, "agent.yolo_auto_apply": True, ALGORITHMS: ["ed25519"], HARDWARE: False}
        strict = pp.evaluate_posture("enterprise").config
        found = pp.evaluate_posture("power", user_overrides=loose, session_flags=loose, org_policy=org)
        self.assertTrue(found.enterprise_lockdown)
        self.assertIsNone(found.config.policy_issued_at)
        self.assertEqual([], [k for k in ci.KEYS if ci.is_looser(k, strict.value(k), found.config.value(k))])
        self.assertEqual((("p256", "ml-dsa-65"), True),
                         (found.effect_card_policy.algorithms, found.effect_card_policy.hardware_backed_required))
        kept = pp.evaluate_posture("power", org_policy=org, user_overrides={
            "budget.max_turns_per_run": 7, "budget.call_deadline_s": 99, ALGORITHMS: ["p256"]})
        self.assertEqual((7, 99), (kept.config.value("budget.max_turns_per_run"),
                                   kept.config.value("budget.call_deadline_s")))  # stricter, or has no strict side
        self.assertEqual(("p256",), kept.effect_card_policy.algorithms)

    def test_a_lock_holds_exactly_and_a_floor_lets_only_stricter_through(self) -> None:
        org = policy_of(f'[posture]\n{WHEN}[posture.lock]\n"network.egress" = "ask"\n"{HARDWARE}" = true\n'
                        f'[posture.floor]\n"approvals.mode" = "on_request"\n"{ALGORITHMS}" = ["p256", "ml-dsa-65"]\n')
        self.assertEqual((pp.VERIFIED, False, ()), (org.state, org.enterprise_lockdown, org.notes))
        for posture in POSTURES:
            loose = pp.evaluate_posture(posture, org_policy=org, session_flags={
                "network.egress": "allow", "approvals.mode": "never", ALGORITHMS: ["ed25519"], HARDWARE: False,
                "sandbox.mode": "off"})
            cells, cards = loose.config.cells, loose.effect_card_policy
            self.assertEqual(("ask", ci.POLICY_LOCK), (cells["network.egress"].value, cells["network.egress"].source))
            self.assertEqual(("on_request", ci.POLICY_FLOOR),
                             (cells["approvals.mode"].value, cells["approvals.mode"].source))
            self.assertEqual("off", cells["sandbox.mode"].value)  # not named, so still the person's own
            self.assertEqual((("p256", "ml-dsa-65"), ci.POLICY_FLOOR, True, ci.POLICY_LOCK),
                             (cards.algorithms, cards.algorithms_source, cards.hardware_backed_required,
                              cards.hardware_source))
            self.assertEqual("2026-12-01T00:00:00Z", loose.config.policy_issued_at)
            strict = pp.evaluate_posture(posture, org_policy=org, user_overrides={"approvals.mode": "always"})
            self.assertEqual("always", strict.config.value("approvals.mode"))

    def test_a_policy_that_cannot_be_used_fails_closed_to_the_enterprise_floor(self) -> None:
        for text in (b"this is not [ toml", b"\xff\xfe", "posture = 1\n", "[posture]\n",
                     f'[posture]\n{WHEN}enterprise_lockdown = "yes"\n', f"[posture]\n{WHEN}lokc = 1\n",
                     f"[posture]\n{WHEN}lock = 1\n", f'[posture]\n{WHEN}[posture.lock]\n"no.key" = 1\n',
                     f'[posture]\n{WHEN}[posture.floor]\n"budget.call_deadline_s" = 9\n',
                     f'[posture]\n{WHEN}[posture.lock]\n"{HARDWARE}" = true\n[posture.floor]\n"{HARDWARE}" = true\n'):
            with self.subTest(text=text):
                self.assert_lockdown(policy_of(text))
        for why in ("it cannot be looked at (PermissionError)", "it cannot be opened (PermissionError)",
                    "it cannot be read (OSError)", "it is too large"):
            with self.subTest(why=why), mock.patch.object(accept_risk, "_read_owned", return_value=(None, why)):
                self.assert_lockdown(pp.read_org_policy("/etc/recursion/policy.toml", platform="linux"))
        for then in ((None, None), (b"not [ toml", None)):  # gone, or broken, between the two reads
            with self.subTest(then=then), mock.patch.object(accept_risk, "_read_owned", side_effect=[(b"", None), then]):
                self.assert_lockdown(pp.read_org_policy("/etc/recursion/policy.toml", platform="linux"))

    def test_the_shared_readers_own_policy_is_taken_as_it_is(self) -> None:
        with mock.patch.object(accept_risk, "_read_owned", return_value=(b"not [ toml", None)):
            self.assert_lockdown(pp.org_policy(accept_risk.read_policy("/p/policy.toml", platform="linux")))
        named = accept_risk.Policy("/p/policy.toml", True, frozenset({"network.egress"}), None)
        found = pp.evaluate_posture("power", org_policy=named, session_flags={"network.egress": "allow"}).config
        self.assertEqual(("deny", ci.POLICY_LOCK, None), (found.value("network.egress"),
                                                          found.cells["network.egress"].source, found.policy_issued_at))
        with self.assertRaises(TypeError):
            pp.evaluate_posture("power", org_policy={"lock": {}})

    def test_lockdown_asked_for_by_a_sound_policy_floors_every_ordered_setting(self) -> None:
        org = policy_of(f'[posture]\n{WHEN}enterprise_lockdown = true\n[posture.lock]\n"network.egress" = "ask"\n')
        found = pp.evaluate_posture("power", org_policy=org)
        self.assertEqual((pp.VERIFIED, True), (org.state, found.enterprise_lockdown))
        self.assertEqual(("read_only", "ask", True), tuple(found.config.value(key) for key in (
            "sandbox.mode", "network.egress", "network.zero_egress")))
        self.assertTrue(found.effect_card_policy.hardware_backed_required)

    def test_no_file_locks_nothing_and_an_unverified_file_is_ignored_with_its_note(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "policy.toml")
            none = pp.read_org_policy(str(path))
            self.assertEqual((pp.NO_POLICY, False, ()), (none.state, none.enterprise_lockdown, none.notes))
            path.write_text(f"[posture]\n{WHEN}enterprise_lockdown = true\n", encoding="utf-8")
            stranger = getattr(os, "getuid", lambda: 0)() + 1
            org = pp.read_org_policy(str(path), system_uid=stranger)
            self.assertEqual((pp.IGNORED, False, 1), (org.state, org.enterprise_lockdown, len(org.notes)))
            self.assertEqual(ci.effective_config("power"), pp.evaluate_posture("power", org_policy=org).config)
            if hasattr(os, "geteuid"):  # the real reader, on a system with an owner check
                os.chmod(path, 0o600)
                self.assertEqual(pp.VERIFIED, pp.read_org_policy(str(path), system_uid=os.geteuid()).state)


class DiffAndAdapterTests(unittest.TestCase):
    def test_enterprise_to_power_flags_every_loosened_permission(self) -> None:
        rows = {row.key: row for row in pp.diff_postures("enterprise-airgap", "power-builder")}
        strict, loose = ci.effective_config("enterprise"), ci.effective_config("power")
        expect = {key for key in ci.KEYS if ci.is_looser(key, strict.value(key), loose.value(key))}
        self.assertIn("permissions.process_exec", expect)
        self.assertEqual(expect | {ALGORITHMS, HARDWARE}, {key for key, row in rows.items() if row.loosened})
        self.assertEqual((HARDWARE, True, False, True), tuple(rows[HARDWARE]))
        self.assertFalse(rows["budget.call_deadline_s"].loosened)
        self.assertEqual([], [row for row in pp.diff_postures("power", "enterprise") if row.loosened])
        self.assertEqual((), pp.diff_postures("casual", "personal"))

    def test_only_enterprise_needs_every_detected_adapter_hardened(self) -> None:
        def seen(**status):
            return [{"adapter": name, "status": status.get(name, "hardened"), "signals": ["X=set"], "note": None}
                    for name in ("claude", "codex", "gemini", "opencode")]
        self.assertTrue(pp.check_adapter_posture_compliance("enterprise", seen(codex="not_detected"))["compliant"])
        for status in ("partial", "default_enabled", "unparseable", "surprise"):
            with self.subTest(status=status):
                found = pp.check_adapter_posture_compliance("enterprise-airgap", seen(gemini=status))
                self.assertFalse(found["compliant"])
                self.assertEqual(["gemini"], [row["adapter"] for row in found["adapters"] if not row["ok"]])
                for posture in ("casual", "power"):
                    advice = pp.check_adapter_posture_compliance(posture, seen(gemini=status))
                    self.assertTrue(advice["compliant"])
                    self.assertEqual(["gemini"], [r["adapter"] for r in advice["adapters"] if r["advice"]])
        missing = pp.check_adapter_posture_compliance("enterprise", seen()[1:])
        self.assertEqual((False, "not_reported"), (missing["compliant"], missing["adapters"][0]["status"]))
        for bad in (None, seen() + seen()[:1], [{"adapter": "other", "status": "hardened"}], ["claude"]):
            with self.subTest(bad=bad), self.assertRaises(ci.ConfigError):
                pp.check_adapter_posture_compliance("enterprise", bad)


@dataclass(frozen=True)
class Who:
    kind: str
    id: str
    in_run_unit: bool = False


class Grants:
    def held(self, _kind, _pid):
        return frozenset({"read", "run", "approve", "manage"})


class AuthorizerCeilingTests(unittest.TestCase):
    METHODS = {"run.list": "read", "run.start": "run", "run.stop": "run", "approval.answer": "approve",
               "install.change": "manage"}
    SETS = [frozenset(part) for size in range(5) for part in itertools.combinations(
        ("read", "run", "approve", "manage"), size)]

    def made(self, **ceilings) -> scopes.Authorizer:
        return scopes.Authorizer.with_posture_ceilings(scope_of=self.METHODS.get, credentials=Grants(), **ceilings)

    def test_ceilings_only_ever_narrow_and_the_owner_always_stops(self) -> None:
        plain = scopes.Authorizer(scope_of=self.METHODS.get, credentials=Grants())
        people = (Who("device", "page"), Who("plugin", "csl.one"), Who("owner", "local"), Who("internal", "core"),
                  Who("session", "s"), Who("agent", "a"))
        for lockdown, allowed in itertools.product((False, True), (None, *self.SETS)):
            auth = self.made(enterprise_lockdown=lockdown, allowed_device_scopes=allowed)
            for who in people:
                with self.subTest(lockdown=lockdown, allowed=allowed, kind=who.kind):
                    self.assertLessEqual(auth.held(who), plain.held(who))
                    cut = scopes.posture_scope_ceiling(who.kind, enterprise_lockdown=lockdown,
                                                       allowed_device_scopes=allowed)
                    self.assertLessEqual(cut, CEILING[who.kind])
                    if who.kind in ("owner", "internal", "session", "agent"):
                        self.assertEqual(plain.held(who), auth.held(who))
            self.assertIsNone(auth(Who("owner", "local"), "run.stop", {"run_id": "r"}))
        self.assertEqual([plain.held(who) for who in people], [self.made().held(who) for who in people])

    def test_lockdown_takes_approve_from_the_page_keeps_its_stop_and_leaves_plugins_read(self) -> None:
        auth, page, plugin = self.made(enterprise_lockdown=True), Who("device", "page"), Who("plugin", "csl.one")
        self.assertEqual(("scope_refused", "needs_approve"), auth(page, "approval.answer", {}))
        self.assertIsNone(auth(page, "run.stop", {"run_id": "r"}))
        self.assertEqual(({"read"}, ("scope_refused", "needs_run")), (auth.held(plugin), auth(plugin, "run.start", {})))
        self.assertEqual({"read"}, self.made(allowed_device_scopes=["read", "manage"]).held(page))
        self.assertEqual(frozenset(), scopes.posture_scope_ceiling("nobody", enterprise_lockdown=True))

    def test_a_ceiling_that_is_not_plain_is_refused(self) -> None:
        for bad in ({"enterprise_lockdown": "false"}, {"enterprise_lockdown": None}, {"allowed_device_scopes": "read"},
                    {"allowed_device_scopes": {"read": False}}, {"allowed_device_scopes": ["raed"]},
                    {"allowed_device_scopes": [1]}):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                self.made(**bad)


class ViewTests(unittest.TestCase):
    def test_the_agent_view_is_redacted_and_the_operators_is_whole(self) -> None:
        org = policy_of(f'[posture]\n{WHEN}[posture.floor]\n"approvals.mode" = "always"\n[accept_risk]\nhidden_row = 1\n')
        found = pp.evaluate_posture("power", org_policy=org, user_overrides={"permissions.credential_ref": VAULT},
                                    session_flags={"permissions.credential_ref": "vault:other"})
        agent, operator = pp.agent_posture_json(found), pp.operator_posture_json(found)
        for text in (agent, operator):
            self.assertTrue(text.isascii() and text.endswith("\n") and text.count("\n") == 1)
        for hidden in ("vault:", "policy.toml", "hidden_row", "2026-12-01"):
            self.assertNotIn(hidden, agent)
            self.assertIn(hidden, operator)
        ref = json.loads(agent)["settings"]["permissions.credential_ref"]
        self.assertEqual(("[REDACTED_SECRET_REF]", True), (ref["value"], ref["configured"]))
        whole = json.loads(operator)
        self.assertEqual([[ci.USER, VAULT], [ci.DEFAULT, ""]], whole["keys"]["permissions.credential_ref"]["shadowed"])
        self.assertEqual("always", whole["keys"]["approvals.mode"]["floor"])
        with self.assertRaises(PermissionError):
            pp.agent_posture_json(pp.evaluate_posture("power", user_overrides={"agent.introspection": False}))

    def test_config_view_takes_every_name_and_keeps_its_first_outputs(self) -> None:
        for name, posture in pp.POSTURE_ALIASES.items():
            eff = ci.effective_config(pp.CONFIG_PRESETS[posture])
            self.assertEqual((0, ci.agent_json(eff), ""), _main(["config-view", "--preset", name]))
            self.assertEqual((0, ci.explain_for_operator(eff), ""),
                             _main(["config-view", "--preset", name, "--operator"]))
        self.assertEqual(2, _main(["config-view", "--preset", "root"])[0])
        self.assertEqual(2, _main(["config-view", "--diff-from", "root"])[0])

    def test_config_view_without_a_preset_starts_from_the_persons_setting(self) -> None:
        values = {"posture.profile": settings.Value("posture.profile", "enterprise", "casual", settings.SOURCE_FILE)}
        notes = (settings.Note(settings.UNREADABLE, "a stand-in", True),
                 settings.Note(settings.OUT_OF_RANGE, "posture.profile: found 'root'"),  # the loader does not mark it
                 settings.Note(settings.OUT_OF_RANGE, "daemon.control_idle_ms: found 1"))
        with mock.patch.object(settings, "load", return_value=settings.Loaded("/s", values, notes)):
            code, out, err = _main(["config-view"])
        self.assertEqual((0, ci.agent_json(ci.effective_config("enterprise"))), (code, out))
        self.assertEqual("warning: settings_unreadable: a stand-in\n"
                         "warning: settings_value_out_of_range: posture.profile: found 'root'\n", err)

    def test_posture_summary_and_diff_read_the_organizations_policy(self) -> None:
        with mock.patch.object(pp, "read_org_policy", return_value=policy_of(b"not [ toml")):
            code, out, err = _main(["config-view", "--preset", "power-builder", "--posture-summary"])
            whole = _main(["config-view", "--preset", "power", "--posture-summary", "--operator",
                           "--diff-from", "enterprise"])
            diff = _main(["config-view", "--preset", "power", "--diff-from", "enterprise"])
        agent, operator = json.loads(out), json.loads(whole[1])
        self.assertEqual((0, "", "power", True), (code, err, agent["posture"], agent["enterprise_lockdown"]))
        self.assertEqual("read_only", agent["settings"]["sandbox.mode"]["value"])
        self.assertNotIn("policy.toml", out)
        self.assertIn("policy.toml", operator["policy"]["path"])
        self.assertEqual(json.loads(diff[1]), operator["diff"])
        self.assertEqual(("enterprise", "power"), (operator["diff"]["from"], operator["diff"]["to"]))
        self.assertIn("permissions.process_exec", operator["diff"]["loosened"])
        closed = policy_of(f'[posture]\n{WHEN}[posture.lock]\n"agent.introspection" = false\n')
        with mock.patch.object(pp, "read_org_policy", return_value=closed):
            code, out, err = _main(["config-view", "--preset", "casual", "--posture-summary"])
        self.assertEqual((1, ""), (code, out))
        self.assertIn("agent.introspection is off", err)


if __name__ == "__main__":
    unittest.main()
