"""Seeded properties for workspace scope, computer use, flight exports and approvals.

Run directly or with PYTHONPATH=core and unittest. The redaction boundaries
are accessibility subtrees, environment exports and flight recorder metadata.
"""

import hashlib
import json
import os
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

from recursion_core.approvals import effect_card as card
from recursion_core.hostos import computer_use as desktop
from recursion_core.plugin_security import capability_diff as caps
from recursion_core.plugin_security.canonical import canonical
from recursion_core.plugin_security.errors import Refused
from recursion_core.workspace._flight_schema import (
    _redact_ambient,
    validate_contained_workspace_dir as validate,
)
from recursion_core.workspace._types import AmbientBoundary


class WorkspacePolicyTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.base / "work"
        self.other = self.base / "work-extra"
        self.leaf = self.root / "project" / "data"
        self.leaf.mkdir(parents=True)
        (self.other / "data").mkdir(parents=True)

    def test_narrowing_roots_strictly_reduces_allowed_set(self):
        rng = Random(23801)
        for trial in range(8):
            # Each region has a real witness. Removing a root and replacing a
            # root by a descendant must both remove exactly the expected paths.
            regions = (self.leaf, self.root / "public", self.other, self.base / "outside")
            paths = [region / rng.randbytes(5).hex() for region in regions]
            for path in paths:
                path.mkdir(parents=True)
            paths.append(self.root / "missing")
            previous = set(paths)
            for roots, count in (((self.root, self.other), 3), ((self.root,), 2),
                                 ((self.leaf,), 1), ((), 0)):
                with self.subTest(trial=trial, roots=roots):
                    allowed = set()
                    for path in paths:
                        found, error = validate(str(path), roots)
                        if error is None:
                            self.assertEqual(found, path)
                            allowed.add(path)
                        else:
                            self.assertIsNone(found)
                            self.assertEqual(error["code"], "scope_refused")
                    self.assertEqual(allowed, set(paths[:count]))
                    self.assertLess(allowed, previous)
                    previous = allowed

    def test_separator_and_dot_variants_preserve_scope(self):
        rng = Random(23802)
        for _ in range(24):
            sep = rng.choice(("/", "\\", os.sep)) * rng.randint(2, 5)
            relative = sep.join(("project", ".", "data", ""))
            for raw in (relative, str(self.root) + os.sep + relative.replace("\\", "/")):
                with self.subTest(raw=raw):
                    self.assertEqual(validate(raw, (self.root,)), (self.leaf, None))
            outside = str(self.other) + "/" * rng.randint(1, 5) + "data/"
            self.assertEqual(validate(outside, (self.root,)), (
                None, {"code": "scope_refused", "detail": "workspace_path_outside_root"}))

    def test_traversal_nul_and_non_directory_refused(self):
        self.assertEqual(validate("project/data", (self.root,)), (self.leaf, None))
        for sep in ("/", "\\", "//", "/\\"):
            for parts in (("..", self.other.name, "data"), ("project", "..", "project", "data")):
                raw = sep.join(parts)
                with self.subTest(raw=raw):
                    self.assertEqual(validate(raw, (self.root,)), (
                        None, {"code": "scope_refused", "detail": "workspace_path_traversal"}))
        for valid in ("project/data", str(self.leaf)):
            for i in range(len(valid) + 1):
                raw = valid[:i] + "\x00" + valid[i:]
                self.assertEqual(validate(raw, (self.root,)), (
                    None, {"code": "request_invalid", "detail": "workspace_dir"}))
        (self.root / "file").touch()
        self.assertEqual(validate("file", (self.root,)), (
            None, {"code": "request_invalid", "detail": "workspace_dir_not_directory"}))

    def test_symlink_escape_at_leaf_and_intermediate_component(self):
        link = self.root / "project" / "link"
        try:
            link.symlink_to(self.other, target_is_directory=True)
        except OSError as exc:
            if os.name == "nt" and exc.winerror == 1314:
                self.skipTest("Windows symlink privilege unavailable")
            raise
        self.assertTrue((link / "data").samefile(self.other / "data"))
        for path in (link, link / "data"):
            for raw in (str(path), path.relative_to(self.root).as_posix() + "/"):
                self.assertEqual(validate(raw, (self.root,)), (
                    None, {"code": "scope_refused", "detail": "workspace_symlink_refused"}))
        self.assertEqual(validate(str(self.leaf), (self.root,)), (self.leaf, None))

    def test_concurrent_requests_keep_scopes_and_secret_nodes_separate(self):
        # The same input is in scope for only half the callers.
        barrier = threading.Barrier(4, timeout=5)
        raw = str(self.leaf)

        def evaluate(worker):
            rng = Random(23840 + worker)
            results = []
            barrier.wait()
            for index in range(16):
                allowed = (worker + index) % 2 == 0
                roots = (self.root,) if allowed else (self.other,)
                label = rng.randbytes(6).hex()
                tree = {"children": [{"role": "text", "text": label},
                                     {"secure": True, "text": "Bearer " + rng.randbytes(18).hex()}]}
                results.append((allowed, validate(raw, roots), label, desktop.redact_accessibility_tree(tree)))
            return results

        with ThreadPoolExecutor(max_workers=4) as pool:
            batches = list(pool.map(evaluate, range(4)))
        denied = (None, {"code": "scope_refused", "detail": "workspace_path_outside_root"})
        for batch in batches:
            self.assertEqual(len(batch), 16)
            for allowed, result, label, cleaned in batch:
                self.assertEqual(result, (self.leaf, None) if allowed else denied)
                self.assertEqual(cleaned, {"children": [
                    {"role": "text", "text": label},
                    {"secure": True, "text": "[REDACTED]", "redacted": True},
                ]})


class DesktopPolicyTests(unittest.TestCase):
    def test_unknown_actions_and_disabled_observation_cost_no_steps(self):
        rng = Random(23803)
        backend = desktop.HeadlessDesktopBackend()
        driver = desktop.ComputerUseDriver(backend)
        enabled = desktop.ComputerUseDriver(backend, allow_observe=True)
        actions = ["", "CLICK", "move\x00", "screenshot ", None, 1]
        actions.extend("unknown." + rng.randbytes(6).hex() for _ in range(32))
        for action in actions:
            with self.subTest(action=action):
                for check in (enabled.normalize, enabled.observe):
                    with self.assertRaises(desktop.ComputerUseError) as caught:
                        check(action, {})
                    error = caught.exception
                    self.assertEqual((error.code, error.reason), ("request_invalid", "unknown_action"))
        action = "accessibility_tree"
        args = driver.normalize(action, {})
        with self.assertRaises(desktop.ComputerUseError) as caught:
            driver.observe(action, args)
        self.assertEqual(caught.exception.reason, "observe_disabled")
        self.assertEqual(driver.budget.snapshot()["steps_used"], 0)
        self.assertEqual(enabled.observe(action, args)[1]["steps_used"], 1)

    def test_concurrent_observations_are_redacted_and_budget_is_atomic(self):
        workers, attempts, limit = 6, 24, 83
        barrier = threading.Barrier(workers, timeout=5)
        secret = "sk-test-" + Random(23804).randbytes(20).hex()
        backend = desktop.HeadlessDesktopBackend(secret_value=secret)
        budget = desktop.ActionBudget(max_steps=limit, max_actions_per_minute=200, clock=lambda: 1.0)
        driver = desktop.ComputerUseDriver(backend, allow_observe=True, budget=budget)
        action = "accessibility_tree"
        args = driver.normalize(action, {})
        raw = backend.observe(action, args)
        self.assertIn(secret, json.dumps(raw))
        expected = desktop.redact_accessibility_tree(raw)
        self.assertNotIn(secret, json.dumps(expected))

        def observe(worker):
            rng = Random(23805 + worker)
            results = []
            barrier.wait()
            for _ in range(attempts):
                unknown = "unknown." + rng.randbytes(5).hex()
                for request in (unknown, action):
                    try:
                        tree, state = driver.observe(request, args)
                    except desktop.ComputerUseError as exc:
                        results.append((request == action, exc.reason, None))
                    else:
                        results.append((request == action, state["steps_used"], tree))
            return results

        with ThreadPoolExecutor(max_workers=workers) as pool:
            batches = list(pool.map(observe, range(workers)))
        steps = []
        for batch in batches:
            self.assertEqual(len(batch), 2 * attempts)
            for known, outcome, tree in batch:
                if not known:
                    self.assertEqual((outcome, tree), ("unknown_action", None))
                elif tree is None:
                    self.assertEqual(outcome, "step_budget_exceeded")
                else:
                    self.assertEqual(tree, expected)
                    steps.append(outcome)
        self.assertEqual(sorted(steps), list(range(1, limit + 1)))
        self.assertEqual(budget.snapshot()["steps_remaining"], 0)
        self.assertEqual(backend.observe(action, args), raw)


class RedactionTests(unittest.TestCase):
    @staticmethod
    def credentials(rng):
        api, bearer, pem, query = [rng.randbytes(24).hex() for _ in range(4)]
        values = {
            "api_Key": "sk-test-" + api,
            "AUTHORIZATION": "Authorization: Bearer " + bearer,
            "PRIVATE_KEY": "-----BEGIN PRIVATE KEY-----\n" + pem + "\n-----END PRIVATE KEY-----",
            "credential_url": "https://example.invalid/?x=1&access_token=" + query + "&y=2",
        }
        return values, (api, bearer, pem, query, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----")

    def assert_hidden(self, original, cleaned, fragments):
        before, after = json.dumps(original), json.dumps(cleaned)
        for fragment in fragments:
            self.assertIn(fragment, before)
            self.assertNotIn(fragment, after)

    def test_environment_export_redacts_by_name_and_preserves_public_values(self):
        rng = Random(23811)
        for trial in range(32):
            with self.subTest(trial=trial):
                values, fragments = self.credentials(rng)
                public = {"LANG": "en_US.UTF-8", "DISPLAY_LABEL": "desk-" + rng.randbytes(8).hex()}
                boundary = AmbientBoundary.create(env_boundary=values | public, permissions=["read"])
                original = boundary.to_dict()
                cleaned = boundary.to_dict(redact_env_secrets=True)
                self.assert_hidden(original, cleaned, fragments)
                self.assertEqual(cleaned["env_boundary"], dict.fromkeys(values, "<redacted>") | public)
                self.assertEqual(AmbientBoundary.create(**cleaned).to_dict(redact_env_secrets=True), cleaned)
                self.assertEqual(boundary.to_dict(), original)

    def test_flight_redacts_recognized_values_under_neutral_names(self):
        rng = Random(23813)
        for scheme in ("Bearer", "bEaReR", "  BEARER", "Basic"):
            with self.subTest(scheme=scheme):
                token, password = (rng.randbytes(24).hex() for _ in range(2))
                values = {"header": scheme + " " + token,
                          "upstream": "https://demo:" + password + "@example.invalid/",
                          "region": "north", "docs": "https://example.invalid/help"}
                expected = values | {"header": "<redacted>", "upstream": "<redacted>"}
                original = AmbientBoundary.create(env_boundary=values, target_constraints=values)
                cleaned = _redact_ambient(original)
                self.assert_hidden(original.to_dict(), cleaned.to_dict(), (token, password))
                self.assertEqual(cleaned.env_dict(), expected)
                self.assertEqual(cleaned.constraints_dict(), expected)
                self.assertEqual(_redact_ambient(cleaned), cleaned)

    def test_nested_accessibility_redaction_is_local_and_idempotent(self):
        rng = Random(23812)
        markers = ({"role": "password"}, {"AXSecure": "YES"}, {"aria-label": "Access token"},
                   {"attributes": [{"name": "type", "value": "password"}]}, {"states": ["protected"]})
        for trial in range(40):
            values, fragments = self.credentials(rng)
            marker = markers[trial % len(markers)]
            depth = rng.randint(5, 11)
            with self.subTest(trial=trial, depth=depth, marker=marker):
                private = {"text": json.dumps(values), "details": list(values.values()), **values}
                benign = {"role": "text", "text": "caf\u00e9 " + rng.randbytes(6).hex(),
                          "items": [None, False, 5, ["visible", {"value": "line\n2"}]]}
                for _ in range(depth):
                    key = rng.choice(("children", "items", "AXChildren"))
                    private = {key: [private]}
                    benign = {key: [benign]}
                self.assertEqual(desktop.redact_accessibility_tree(benign), benign)
                node = dict(marker, value=values["api_Key"], children=[private], bounds=[1, 2, 3, 4])
                tree = {"role": "window", "children": [benign, node]}
                original = deepcopy(tree)
                cleaned = desktop.redact_accessibility_tree(tree)
                self.assertEqual(tree, original)
                self.assert_hidden(original, cleaned, fragments)
                self.assertNotIn("truncated", cleaned)
                plain, masked = cleaned["children"]
                self.assertEqual(plain, benign)
                self.assertEqual(masked["bounds"], node["bounds"])
                self.assertEqual(masked["value"], "[REDACTED]")
                self.assertIs(masked["redacted"], True)
                leaf = masked["children"][0]
                for _ in range(depth):
                    key = next(k for k in ("children", "items", "AXChildren") if k in leaf)
                    leaf = leaf[key][0]
                self.assertEqual(leaf["details"], ["[REDACTED]"] * len(values))
                self.assertEqual(leaf["text"], "[REDACTED]")
                for key in values:
                    self.assertEqual(leaf[key], "[REDACTED]")
                self.assertEqual(desktop.redact_accessibility_tree(cleaned), cleaned)


class DigestTestCase(unittest.TestCase):
    @staticmethod
    def wire(obj):
        # Independent oracle for the generated domain: ASCII keys, no floats.
        return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sha(self, obj):
        return hashlib.sha256(self.wire(obj)).hexdigest()

    def permute(self, obj, rng):
        if isinstance(obj, dict):
            keys = list(obj)
            rng.shuffle(keys)
            return {key: self.permute(obj[key], rng) for key in keys}
        if isinstance(obj, list):
            return [self.permute(item, rng) for item in obj]
        return obj


class EffectCardTests(DigestTestCase):
    @staticmethod
    def signer(message):
        # Deterministic stand-in for the external signer. Only digest binding is under test.
        return hashlib.sha512(message).digest()

    def unsigned(self, rng):
        params = {"count": rng.randrange(1000), "lines": [rng.randbytes(5).hex(), "\u03bb\n\t\""],
                  "options": {"keep": True, "extra": None}}
        call = dict(kind="engine_tool", engine="local", session_id=None, run_id="r1",
                    tool="file.write", cwd=None, input=params)
        digest = card.bound_call_digest("engine_tool", call)
        self.assertEqual(digest, "sha256:" + self.sha(call))
        return dict(
            schema=card.CARD_SCHEMA, canon=card.CANON_PROFILE, card_id=str(rng.getrandbits(63)),
            issued_at_ms=123, plan_assumptions=[],
            proposer=dict(principal_id="agent:writer", principal_kind="agent",
                          key_alg="ed25519", pubkey_b64u="A" * 43),
            effect=dict(action="file.write", target=dict(kind="file", ref="data.txt"),
                        params=params, call_digest=digest, reversible=True),
            gate=dict(kind="filesystem", risk="medium"),
            prose=dict(policy="collapsed", line_count=0, lines=[], digest="sha256:" + self.sha([])),
            binding=dict(session_id="12", branch_id="5", epoch_id="1", fork_nonce=rng.randbytes(16).hex(),
                         verdict_binding_digest="sha256:" + rng.randbytes(32).hex()),
        )

    def test_permuted_cards_and_params_match_independent_digests(self):
        rng = Random(23821)
        for trial in range(16):
            with self.subTest(trial=trial):
                unsigned = self.unsigned(rng)
                expected = deepcopy(unsigned)
                params = expected["effect"]["params"]
                expected["effect"]["params_digest"] = "sha256:" + self.sha(params)
                raw = card.sign_card(unsigned, self.signer)
                self.assertEqual(card.sign_card(self.permute(unsigned, rng), self.signer), raw)
                parsed = card.verify(raw, verify_signatures=False)
                self.assertEqual(parsed.card_digest, "sha256:" + self.sha(expected))
                self.assertEqual(parsed.effect, expected["effect"])
                self.assertEqual(parsed.canonical, self.wire(json.loads(raw)))

    def test_single_field_change_rebinds_card_and_invalidates_old_digest(self):
        rng = Random(23822)
        for path, key, value in (("gate", "risk", "high"), ("binding", "branch_id", "6"),
                                 ("effect", "reversible", False), ("effect", "params", None)):
            with self.subTest(path=path, key=key):
                original = self.unsigned(rng)
                raw = card.sign_card(original, self.signer)
                before = card.verify(raw, verify_signatures=False)
                changed = deepcopy(original)
                if key == "params":
                    changed[path][key]["count"] += 1
                else:
                    changed[path][key] = value
                stale = json.loads(raw)
                stale[path][key] = changed[path][key]
                with self.assertRaises(card.EffectCardError) as caught:
                    card.verify(self.wire(stale), verify_signatures=False)
                code = "E_CARD_CALL_MISMATCH" if key == "params" else "E_CARD_HASH_MISMATCH"
                self.assertEqual(caught.exception.code, code)
                after = card.verify(card.sign_card(changed, self.signer), verify_signatures=False)
                self.assertNotEqual(before.card_digest, after.card_digest)
                params_changed = before.effect["params_digest"] != after.effect["params_digest"]
                self.assertEqual(params_changed, key == "params")

    def test_jcs_orders_keys_by_utf16_code_units(self):
        obj = {"\ue000": 1, "\U00010000": 2, "a": 3}
        expected = '{"a":3,"\U00010000":2,"\ue000":1}'.encode("utf-8")
        self.assertEqual(card.jcs_bytes(obj), expected)
        self.assertEqual(card.parse_strict_jcs(expected), obj)


class CapabilityTests(DigestTestCase):
    @staticmethod
    def record(rng, seq=1):
        suffix = rng.randbytes(4).hex()
        rules = {
            "filesystem": [{"root": "/data/" + suffix, "mode": "read"},
                           {"root": "C:/logs/" + suffix, "mode": "read_write"}],
            "network": ["a.example:443", "b.example:80"],
            "exec": ["echo", "git"],
            "env": ["LANG", "TEST_*"],
            "surface_rings": ["S2", "S3"],
            "secret_scopes": ["demo/*", "local/read"],
            "budgets": {key: rng.randint(1, 1000) for key in caps.BUDGET_KEYS},
        }
        return dict(schema=caps.SCHEMA, plugin_id="example.plugin", release_seq=seq,
                    issued_at="2026-01-01T00:00:00Z", capabilities=rules)

    def test_order_aliases_and_redundant_rules_preserve_record_and_diff_hashes(self):
        rng = Random(23831)
        for trial in range(24):
            with self.subTest(trial=trial):
                old = self.record(rng)
                normal = dict(old, release_seq=2)
                varied = self.permute(normal, rng)
                rules = varied["capabilities"]
                posix, drive = rules["filesystem"]
                posix["root"] = posix["root"].replace("/data/", "/data//./") + "///"
                drive["root"] = drive["root"].replace("C:/logs/", "c:\\logs\\\\") + "\\"
                rules["filesystem"].append({"root": drive["root"] + "archive", "mode": "read"})
                rules["env"].append("TEST_NAME")
                rules["secret_scopes"].append("demo/read")
                for items in rules.values():
                    if isinstance(items, list):
                        rng.shuffle(items)
                snapshot = deepcopy(varied)
                normalized = caps.normalize_record(varied)
                self.assertEqual(normalized, normal)
                self.assertEqual(caps.normalize_record(normalized), normalized)
                self.assertEqual(canonical(normalized), self.wire(normal))
                diff = caps.diff_upgrade(old, varied)
                self.assertEqual(varied, snapshot)
                self.assertIs(diff.decision, caps.Decision.UNCHANGED)
                self.assertEqual(diff.installed_sha256, self.sha(old))
                self.assertEqual(diff.candidate_sha256, self.sha(normal))
                self.assertEqual(diff.digest, self.sha(diff.to_dict()))
                self.assertEqual(diff.digest, caps.diff_upgrade(old, normal).digest)

    def test_single_budget_change_binds_consent_to_the_new_limit(self):
        rng = Random(23832)
        for key in caps.BUDGET_KEYS:
            for delta in (-1, 1):
                with self.subTest(key=key, delta=delta):
                    old = self.record(rng)
                    base = dict(old, release_seq=2)
                    unchanged = caps.diff_upgrade(old, base)
                    changed = deepcopy(base)
                    changed["capabilities"]["budgets"][key] += delta
                    diff = caps.diff_upgrade(old, changed)
                    decision = caps.Decision.EXPANDED if delta > 0 else caps.Decision.NARROWED
                    self.assertIs(diff.decision, decision)
                    self.assertEqual(diff.auto_upgrade, delta < 0)
                    self.assertEqual(diff.requires_consent, delta > 0)
                    self.assertEqual(diff.candidate_sha256, self.sha(changed))
                    self.assertNotEqual(diff.candidate_sha256, unchanged.candidate_sha256)
                    self.assertNotEqual(diff.digest, unchanged.digest)

    def test_descendant_grants_narrow_but_prefix_siblings_require_consent(self):
        rng = Random(23833)
        for trial in range(16):
            old = self.record(rng)
            for suffix, expands in (("/child", False), ("-sibling", True)):
                with self.subTest(trial=trial, suffix=suffix):
                    new = deepcopy(old)
                    new["release_seq"] += 1
                    new["capabilities"]["filesystem"][trial % 2]["root"] += suffix
                    diff = caps.diff_upgrade(old, new)
                    expected = caps.Decision.EXPANDED if expands else caps.Decision.NARROWED
                    self.assertIs(diff.decision, expected)
                    self.assertEqual(diff.auto_upgrade, not expands)
                    self.assertEqual(diff.requires_consent, expands)
                    self.assertEqual([item.axis for item in diff.gains], ["filesystem"] if expands else [])
                    self.assertEqual([item.axis for item in diff.losses], ["filesystem"])

    def test_invalid_shapes_fail_closed_on_either_side(self):
        rng = Random(23834)
        old = self.record(rng)
        new = dict(old, release_seq=2)
        self.assertTrue(caps.diff_upgrade(old, new).auto_upgrade)
        rules = old["capabilities"]
        bad = [
            (None, caps.MALFORMED_RECORD),
            (dict(new, release_seq=True), caps.MALFORMED_RECORD),
            (dict(new, capabilities=[]), caps.MALFORMED_RECORD),
            (dict(new, capabilities=dict(rules, unknown=[])), caps.UNKNOWN_CAPABILITY),
        ]
        for axis in caps.AXES:
            missing = rules.copy()
            del missing[axis]
            bad.append((dict(new, capabilities=missing), caps.MALFORMED_RECORD))
            bad.append((dict(new, capabilities=rules | {axis: None}), caps.MALFORMED_RECORD))
        for root in ("relative", "/a/../b", "/a\x00b", "C:\\a\\..\\b", "/a/file:stream"):
            fs = [{"root": root, "mode": "read"}]
            bad.append((dict(new, capabilities=dict(rules, filesystem=fs)), caps.INVALID_RULE))
        for axis, value, reason in (
            ("filesystem", [{"root": "/data"}], caps.MALFORMED_RECORD),
            ("filesystem", [{"root": "/data", "mode": "admin"}], caps.INVALID_RULE),
            ("filesystem", [{"root": "/data", "mode": "read", "extra": True}], caps.UNKNOWN_CAPABILITY),
            ("network", ["a.example:65536"], caps.INVALID_RULE),
            ("exec", ["git", "git"], caps.AMBIGUOUS_RULE),
            ("env", ["A", 1], caps.MALFORMED_RECORD),
            ("surface_rings", ["S0"], caps.INVALID_HOST_RING),
            ("secret_scopes", ["a/../b"], caps.INVALID_RULE),
        ):
            bad.append((dict(new, capabilities=rules | {axis: value}), reason))
        for key in caps.BUDGET_KEYS:
            for value in (True, -1, 1.0, "1", 2**53):
                budgets = rules["budgets"] | {key: value}
                bad.append((dict(new, capabilities=dict(rules, budgets=budgets)), caps.MALFORMED_RECORD))
        for index, (invalid, reason) in enumerate(bad):
            with self.subTest(index=index, reason=reason):
                with self.assertRaises(Refused) as caught:
                    caps.normalize_record(invalid)
                self.assertEqual(caught.exception.code, reason)
                for diff in (caps.diff_upgrade(old, invalid), caps.diff_upgrade(invalid, new)):
                    self.assertIs(diff.decision, caps.Decision.REJECTED)
                    self.assertEqual(diff.reason, reason)
                    self.assertFalse(diff.auto_upgrade)
                    self.assertFalse(diff.requires_consent)
                    self.assertEqual(diff.consent_items, ())
                    self.assertIsNone(diff.candidate_sha256)


if __name__ == "__main__":
    unittest.main()
