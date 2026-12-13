"""The plugin upgrade capability diff: rings, paths, destinations, the other axes, records, portability, threads.

Every check runs on Linux, macOS and Windows alike: the module under test reads no file and starts nothing,
so no case here needs a POSIX or a Windows call.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import os
import subprocess
import sys
import sysconfig
import threading
import unittest

from recursion_core.plugin_security import capability_diff as cd
from recursion_core.plugin_security import manifest
from recursion_core.plugin_security.errors import Refused

CORE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
MODULE = os.path.join(CORE, "recursion_core", "plugin_security", "capability_diff.py")

EXPANDED, NARROWED, UNCHANGED, REJECTED = (
    cd.Decision.EXPANDED, cd.Decision.NARROWED, cd.Decision.UNCHANGED, cd.Decision.REJECTED)
NO_BUDGET = {"egress_bytes_per_day": 0, "requests_per_minute": 0, "spend_minor_units_per_day": 0}


def caps(**over) -> dict:
    base = {"filesystem": [], "network": [], "exec": [], "env": [], "surface_rings": [], "secret_scopes": [],
            "budgets": dict(NO_BUDGET)}
    base.update(over)
    return base


def record(release: int = 1, issued: str = "2026-12-01T00:00:00Z", plugin: str = "demo.plugin", **over) -> dict:
    return {"schema": cd.SCHEMA, "plugin_id": plugin, "release_seq": release, "issued_at": issued,
            "capabilities": caps(**over)}


def up(before: dict, after: dict) -> cd.CapabilityDiff:
    return cd.diff_upgrade(record(1, **before), record(2, "2026-12-02T00:00:00Z", **after))


def fs(root: str, mode: str = "read") -> dict:
    return {"root": root, "mode": mode}


class EvilStr(str):
    """Text that claims to equal anything: a check that trusted isinstance would take it for any rule."""

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    __hash__ = str.__hash__


class EvilInt(int):
    def __gt__(self, other):
        return False

    def __le__(self, other):
        return True


class EvilDict(dict):
    pass


class EvilList(list):
    pass


class Case(unittest.TestCase):
    def assertDecision(self, result: cd.CapabilityDiff, decision: cd.Decision, reason: str | None = None):
        self.assertIs(result.decision, decision, result.summary())
        if reason is not None:
            self.assertEqual(result.reason, reason, result.summary())

    def assertRejected(self, before: dict, after: dict, reason: str):
        self.assertDecision(up(before, after), REJECTED, reason)


class RingTests(Case):
    def test_s1_to_s0_is_rejected_as_host_ring_never_narrowed(self):
        result = up({"surface_rings": ["S1"]}, {"surface_rings": ["S0"]})
        self.assertDecision(result, REJECTED, cd.INVALID_HOST_RING)
        self.assertFalse(result.auto_upgrade)
        self.assertFalse(result.requires_consent)
        self.assertIn("candidate.capabilities.surface_rings[0]", result.detail)

    def test_s2_to_s2_and_s0_is_rejected_never_unchanged(self):
        result = up({"surface_rings": ["S2"]}, {"surface_rings": ["S2", "S0"]})
        self.assertDecision(result, REJECTED, cd.INVALID_HOST_RING)
        self.assertIn("surface_rings[1]", result.detail)

    def test_s0_is_refused_on_either_side_and_beside_every_ring(self):
        for rings in (["S0"], ["S0", "S1"], ["S3", "S0"], ["S1", "S2", "S3", "S0"]):
            with self.subTest(rings=rings):
                self.assertRejected({"surface_rings": rings}, {"surface_rings": ["S1"]}, cd.INVALID_HOST_RING)
                self.assertRejected({"surface_rings": ["S1"]}, {"surface_rings": rings}, cd.INVALID_HOST_RING)
                with self.assertRaises(Refused) as raised:
                    cd.normalize_record(record(surface_rings=rings))
                self.assertEqual(raised.exception.code, cd.INVALID_HOST_RING)

    def test_every_ring_step_toward_s1_is_expanded_and_needs_consent(self):
        for before, after in ((["S3"], ["S2"]), (["S2"], ["S1"]), (["S3"], ["S1"]), (["S3"], ["S3", "S2"]),
                              (["S3", "S2"], ["S2", "S1"])):
            with self.subTest(before=before, after=after):
                result = up({"surface_rings": before}, {"surface_rings": after})
                self.assertDecision(result, EXPANDED)
                self.assertTrue(result.requires_consent)
                self.assertFalse(result.auto_upgrade)
                added = [c.new[0] for c in result.consent_items]
                self.assertEqual(added, [ring for ring in after if ring not in before])
                self.assertTrue(all(c.kind == "added" and c.axis == "surface_rings" for c in result.consent_items))

    def test_a_ring_not_held_before_is_expanded_in_either_rank_direction(self):
        for before, after in ((["S1"], ["S2"]), (["S1"], ["S3"]), (["S2"], ["S3"]), ([], ["S1"])):
            with self.subTest(before=before, after=after):
                self.assertDecision(up({"surface_rings": before}, {"surface_rings": after}), EXPANDED)

    def test_dropping_a_ring_narrows(self):
        result = up({"surface_rings": ["S1", "S2"]}, {"surface_rings": ["S2"]})
        self.assertDecision(result, NARROWED)
        self.assertTrue(result.auto_upgrade)
        self.assertEqual([c.to_dict() for c in result.losses],
                         [{"axis": "surface_rings", "kind": "removed", "old": ["S1"], "new": []}])

    def test_rank_table_is_explicit_integers_without_the_host_ring(self):
        self.assertEqual(cd._RING_RANK, {"S1": 1, "S2": 2, "S3": 3})
        self.assertTrue(all(type(rank) is int for rank in cd._RING_RANK.values()))
        self.assertNotIn("S0", cd._RING_RANK)
        self.assertEqual(cd._HOST_RINGS, frozenset({"S0"}))
        # Ring identity is the rank: two rings cover each other only when their ranks are equal.
        for g in cd._RING_RANK:
            for r in cd._RING_RANK:
                self.assertEqual(cd._ring_covers(g, r), g == r)

    def test_ring_lookalikes_are_refused(self):
        for ring in ("s1", "S01", "S4", " S1", "S1 ", "S", "", "S0\n", "s0", "S1\x00"):
            with self.subTest(ring=ring):
                result = up({"surface_rings": ["S1"]}, {"surface_rings": [ring]})
                self.assertDecision(result, REJECTED)
                self.assertIn(result.reason, (cd.INVALID_RULE, cd.INVALID_HOST_RING))

    def test_rings_are_listed_by_rank(self):
        self.assertEqual(cd.normalize_record(record(surface_rings=["S3", "S1", "S2"]))["capabilities"]
                         ["surface_rings"], ["S1", "S2", "S3"])


class FilesystemTests(Case):
    def test_parent_root_widens(self):
        result = up({"filesystem": [fs("/ws/src", "read_write")]}, {"filesystem": [fs("/ws", "read_write")]})
        self.assertDecision(result, EXPANDED)
        self.assertEqual([c.to_dict() for c in result.consent_items],
                         [{"axis": "filesystem", "kind": "broadened", "old": ["read_write /ws/src"],
                           "new": ["read_write /ws"]}])

    def test_child_root_narrows(self):
        result = up({"filesystem": [fs("C:/ws", "read_write")]},
                    {"filesystem": [fs("C:/ws/src", "read_write"), fs("C:/ws/docs")]})
        self.assertDecision(result, NARROWED)
        self.assertEqual(result.losses[0].kind, "narrowed")

    def test_sibling_with_shared_leading_text_is_not_covered(self):
        for old, new in (("/ws", "/ws2"), ("/ws", "/ws-other"), ("C:/ws", "C:/ws2")):
            with self.subTest(old=old, new=new):
                self.assertDecision(up({"filesystem": [fs(old)]}, {"filesystem": [fs(new)]}), EXPANDED)
                self.assertDecision(up({"filesystem": [fs(old)]}, {"filesystem": [fs(old + "/x")]}), NARROWED)

    def test_read_to_read_write_widens_and_back_narrows(self):
        self.assertDecision(up({"filesystem": [fs("/ws")]}, {"filesystem": [fs("/ws", "read_write")]}), EXPANDED)
        self.assertDecision(up({"filesystem": [fs("/ws", "read_write")]}, {"filesystem": [fs("/ws")]}), NARROWED)
        # A narrower root with a wider mode is a gain, whatever the root lost.
        self.assertDecision(up({"filesystem": [fs("/ws")]}, {"filesystem": [fs("/ws/a", "read_write")]}), EXPANDED)

    def test_windows_spellings_normalize_to_one_root(self):
        spellings = ("C:\\work\\dev\\proj", "c:/work/dev/proj/", "C:/work//dev/./proj", "C:\\work/dev\\proj\\")
        for text in spellings:
            with self.subTest(text=text):
                normal = cd.normalize_record(record(filesystem=[fs(text)]))
                self.assertEqual(normal["capabilities"]["filesystem"], [{"mode": "read", "root": "C:/work/dev/proj"}])
                self.assertDecision(up({"filesystem": [fs(spellings[0])]}, {"filesystem": [fs(text)]}), UNCHANGED)
        self.assertEqual(cd.normalize_record(record(filesystem=[fs("C:\\")]))["capabilities"]["filesystem"][0]
                         ["root"], "C:/")

    def test_case_change_is_never_unchanged_or_narrowed(self):
        for old, new in (("C:/work/Dev", "C:/work/dev"), ("/srv/Data", "/srv/data"), ("/ws", "/WS/src")):
            with self.subTest(old=old, new=new):
                self.assertDecision(up({"filesystem": [fs(old)]}, {"filesystem": [fs(new)]}), EXPANDED)

    def test_roots_differing_only_by_case_in_one_record_are_ambiguous(self):
        for pair in (["C:/Data", "C:/data"], ["/srv/a", "/srv/A"]):
            with self.subTest(pair=pair):
                self.assertRejected({}, {"filesystem": [fs(pair[0]), fs(pair[1], "read_write")]}, cd.AMBIGUOUS_RULE)

    def test_the_same_root_twice_is_ambiguous(self):
        self.assertRejected({}, {"filesystem": [fs("/ws"), fs("/ws/", "read_write")]}, cd.AMBIGUOUS_RULE)
        self.assertRejected({}, {"filesystem": [fs("C:\\ws"), fs("c:/ws")]}, cd.AMBIGUOUS_RULE)

    def test_traversal_is_refused(self):
        for root in ("/ws/../etc", "/..", "C:\\ws\\..\\Windows", "C:/ws/sub/../../x", "/ws/.."):
            with self.subTest(root=root):
                self.assertRejected({}, {"filesystem": [fs(root)]}, cd.INVALID_RULE)

    def test_unc_and_device_paths_are_refused(self):
        for root in ("\\\\server\\share", "//server/share", "\\\\?\\C:\\x", "\\\\.\\pipe\\x", "\\/server/x",
                     "/\\server\\x", "\\\\?\\UNC\\server\\share"):
            with self.subTest(root=root):
                result = up({}, {"filesystem": [fs(root)]})
                self.assertDecision(result, REJECTED, cd.INVALID_RULE)
                self.assertIn("UNC", result.detail)

    def test_alternate_data_streams_are_refused(self):
        for root in ("C:\\ws\\file.txt:secret", "C:\\ws\\x::$DATA", "C:/ws/x:stream:$DATA", "/ws/a:b"):
            with self.subTest(root=root):
                result = up({}, {"filesystem": [fs(root)]})
                self.assertDecision(result, REJECTED, cd.INVALID_RULE)
                self.assertIn("alternate data stream", result.detail)

    def test_relative_and_drive_relative_paths_are_refused(self):
        for root in ("ws", "C:ws", "C:", "\\ws", "~/ws", "./ws", "", "1:/x"):
            with self.subTest(root=root):
                self.assertRejected({}, {"filesystem": [fs(root)]}, cd.INVALID_RULE)

    def test_windows_device_names_trailing_dots_and_short_names_are_refused(self):
        for root in ("C:\\ws\\CON", "/ws/nul.txt", "C:/ws/com0", "C:/ws/Lpt9.log", "C:/ws/conin$", "C:/ws/lib.",
                     "C:/ws/lib ", "/ws/ lead", "C:/PROGRA~1", "/ws/LONGNA~2.TXT", "C:/ws/AUX"):
            with self.subTest(root=root):
                self.assertRejected({}, {"filesystem": [fs(root)]}, cd.INVALID_RULE)

    def test_control_del_escape_and_non_ascii_are_refused(self):
        for root in ("/ws/\x7f", "/ws/\x1b[31m", "/ws/caf\u00e9", "/ws\n", "/ws/\u202ex", "/ws/\x00", "C:/ws/a*",
                     "/ws/a?b", "/ws/<x>", "/ws/a|b", "/ws\\x", "/ws/$HOME", "/ws/%TEMP%", "/" + "a" * 4096):
            with self.subTest(root=root):
                self.assertRejected({}, {"filesystem": [fs(root)]}, cd.INVALID_RULE)

    def test_posix_and_windows_roots_never_cover_each_other(self):
        self.assertDecision(up({"filesystem": [fs("/")]}, {"filesystem": [fs("C:/")]}), EXPANDED)
        self.assertDecision(up({"filesystem": [fs("C:/")]}, {"filesystem": [fs("D:/x")]}), EXPANDED)
        self.assertDecision(up({"filesystem": [fs("C:/")]}, {"filesystem": [fs("/x")]}), EXPANDED)
        self.assertDecision(up({"filesystem": [fs("C:/")]}, {"filesystem": [fs("C:/x")]}), NARROWED)

    def test_redundant_rule_is_absorbed(self):
        self.assertDecision(up({"filesystem": [fs("/ws", "read_write")]},
                               {"filesystem": [fs("/ws", "read_write"), fs("/ws/src")]}), UNCHANGED)

    def test_bad_filesystem_rule_shapes(self):
        self.assertRejected({}, {"filesystem": [fs("/ws", "write")]}, cd.INVALID_RULE)
        self.assertRejected({}, {"filesystem": [fs("/ws", "READ")]}, cd.INVALID_RULE)
        self.assertRejected({}, {"filesystem": ["/ws"]}, cd.MALFORMED_RECORD)
        self.assertRejected({}, {"filesystem": [{"root": "/ws"}]}, cd.MALFORMED_RECORD)
        self.assertRejected({}, {"filesystem": [{"root": "/ws", "mode": "read", "follow": True}]},
                            cd.UNKNOWN_CAPABILITY)
        self.assertRejected({}, {"filesystem": [{"root": 1, "mode": "read"}]}, cd.MALFORMED_RECORD)


class NetworkTests(Case):
    def test_wildcard_widens_a_named_host(self):
        result = up({"network": ["api.example.com:443"]}, {"network": ["*.example.com:443"]})
        self.assertDecision(result, EXPANDED)
        self.assertEqual(result.consent_items[0].to_dict(), {
            "axis": "network", "kind": "broadened", "old": ["api.example.com:443"], "new": ["*.example.com:443"]})
        self.assertDecision(up({"network": ["*.example.com:443"]}, {"network": ["api.example.com:443"]}), NARROWED)

    def test_wildcard_leaves_out_the_apex_and_lookalikes(self):
        for host in ("example.com", "badexample.com", "example.com.evil.org", "*.org.example"):
            with self.subTest(host=host):
                self.assertDecision(up({"network": ["*.example.com:443"]}, {"network": [host + ":443"]}), EXPANDED)
        self.assertDecision(up({"network": ["*.example.com:443"]}, {"network": ["*.a.example.com:443"]}), NARROWED)
        self.assertDecision(up({"network": ["*.example.com:443"]}, {"network": ["a.b.example.com:443"]}), NARROWED)

    def test_ports_must_match_and_star_port_widens(self):
        self.assertDecision(up({"network": ["api.example.com:443"]}, {"network": ["api.example.com:8443"]}), EXPANDED)
        self.assertDecision(up({"network": ["api.example.com:443"]}, {"network": ["api.example.com:*"]}), EXPANDED)
        self.assertDecision(up({"network": ["api.example.com:*"]}, {"network": ["api.example.com:80"]}), NARROWED)

    def test_star_host(self):
        self.assertDecision(up({"network": ["*.example.com:443"]}, {"network": ["*:443"]}), EXPANDED)
        self.assertDecision(up({"network": ["*:443"]}, {"network": ["*:*"]}), EXPANDED)
        self.assertDecision(up({"network": ["*:*"]}, {"network": ["a.example.com:1"]}), NARROWED)

    def test_bad_destinations_are_refused(self):
        for rule in ("10.0.0.1:443", "127.1:80", "API.example.com:443", "example.com.:443", "example.com",
                     "example.com:0", "example.com:65536", "example.com:0443", "*.*.example.com:443",
                     "example.com:443\n", "localhost:80", "[::1]:443", "*.:443", "exa mple.com:443",
                     "xn--caf-dma.example:443 ", "a_b.example.com:443", "example.com:+443",
                     "*.com:443", "*:"):
            with self.subTest(rule=rule):
                self.assertRejected({}, {"network": [rule]}, cd.INVALID_RULE)
        self.assertDecision(up({}, {"network": ["xn--caf-dma.example.com:443"]}), EXPANDED)


class OtherAxesTests(Case):
    def test_exec_added_program_and_star(self):
        self.assertDecision(up({"exec": ["git"]}, {"exec": ["git", "python3"]}), EXPANDED)
        self.assertDecision(up({"exec": ["git"]}, {"exec": ["*"]}), EXPANDED)
        self.assertDecision(up({"exec": ["*"]}, {"exec": ["git"]}), NARROWED)
        self.assertDecision(up({"exec": ["git", "npm"]}, {"exec": ["npm"]}), NARROWED)

    def test_exec_names_are_refused_outside_the_grammar(self):
        for name in ("Git", "/usr/bin/git", "..", "git.", "C:\\git.exe", "git exe", "-rf", "", "a/b", "git*"):
            with self.subTest(name=name):
                self.assertRejected({}, {"exec": [name]}, cd.INVALID_RULE)

    def test_env_stems_and_case(self):
        self.assertDecision(up({"env": ["AWS_REGION"]}, {"env": ["AWS_*"]}), EXPANDED)
        self.assertDecision(up({"env": ["AWS_*"]}, {"env": ["AWS_REGION", "AWS_X_*"]}), NARROWED)
        self.assertDecision(up({"env": ["AWS_*"]}, {"env": ["AW*"]}), EXPANDED)
        self.assertDecision(up({"env": ["HOME", "PATH"]}, {"env": ["HOME"]}), NARROWED)
        self.assertDecision(up({"env": ["AWS_*"]}, {"env": ["*"]}), EXPANDED)
        for name in ("home", "Path", "A-B", "A*B", "1A", "**", "A B"):
            with self.subTest(name=name):
                self.assertRejected({}, {"env": [name]}, cd.INVALID_RULE)

    def test_secret_scope_subtree_leaves_out_its_apex(self):
        self.assertDecision(up({"secret_scopes": ["github/token"]}, {"secret_scopes": ["github/*"]}), EXPANDED)
        self.assertDecision(up({"secret_scopes": ["github/*"]}, {"secret_scopes": ["github/token"]}), NARROWED)
        self.assertDecision(up({"secret_scopes": ["github/*"]}, {"secret_scopes": ["github"]}), EXPANDED)
        self.assertDecision(up({"secret_scopes": ["github/*"]}, {"secret_scopes": ["githubx/a"]}), EXPANDED)
        for scope in ("GitHub/token", "github/", "/github", "github//t", "github/*/x", "github*", "a/../b"):
            with self.subTest(scope=scope):
                self.assertRejected({}, {"secret_scopes": [scope]}, cd.INVALID_RULE)

    def test_budget_raise_expands_and_cut_narrows(self):
        low = dict(NO_BUDGET, requests_per_minute=60)
        high = dict(NO_BUDGET, requests_per_minute=120)
        result = up({"budgets": low}, {"budgets": high})
        self.assertDecision(result, EXPANDED)
        self.assertEqual(result.consent_items[0].to_dict(), {
            "axis": "budgets", "kind": "broadened", "old": ["requests_per_minute 60"],
            "new": ["requests_per_minute 120"]})
        self.assertDecision(up({"budgets": high}, {"budgets": low}), NARROWED)
        self.assertDecision(up({"budgets": high}, {"budgets": dict(high)}), UNCHANGED)

    def test_budget_values_bool_negative_too_large_and_subclassed(self):
        for value in (True, -1, cd.MAX_INT + 1, 1.0, "1", None, EvilInt(5)):
            with self.subTest(value=value):
                self.assertRejected({}, {"budgets": dict(NO_BUDGET, requests_per_minute=value)}, cd.MALFORMED_RECORD)
        self.assertRejected({}, {"budgets": {"requests_per_minute": 1}}, cd.MALFORMED_RECORD)
        self.assertRejected({}, {"budgets": dict(NO_BUDGET, gpu_hours=1)}, cd.UNKNOWN_CAPABILITY)


class DecisionTests(Case):
    def test_a_gain_outweighs_any_loss(self):
        before = {"filesystem": [fs("/ws", "read_write")], "env": ["HOME", "PATH"], "surface_rings": ["S1", "S2"],
                  "budgets": dict(NO_BUDGET, requests_per_minute=100)}
        after = {"filesystem": [fs("/ws/src")], "env": ["HOME"], "surface_rings": ["S1"],
                 "network": ["api.example.com:443"], "budgets": dict(NO_BUDGET, requests_per_minute=10)}
        result = up(before, after)
        self.assertDecision(result, EXPANDED)
        self.assertEqual([c.to_dict() for c in result.consent_items],
                         [{"axis": "network", "kind": "added", "old": [], "new": ["api.example.com:443"]}])
        self.assertEqual([(c.axis, c.kind) for c in result.losses],
                         [("filesystem", "narrowed"), ("env", "removed"), ("surface_rings", "removed"),
                          ("budgets", "narrowed")])

    def test_identical_records_are_unchanged(self):
        same = {"filesystem": [fs("/ws")], "network": ["api.example.com:443"], "exec": ["git"], "env": ["HOME"],
                "surface_rings": ["S2"], "secret_scopes": ["github/token"]}
        result = up(same, same)
        self.assertDecision(result, UNCHANGED)
        self.assertTrue(result.auto_upgrade)
        self.assertEqual((result.gains, result.losses, result.consent_items), ((), (), ()))
        self.assertIsNotNone(result.installed_sha256)
        self.assertNotEqual(result.installed_sha256, result.candidate_sha256)

    def test_summary_itemizes_each_consent_item(self):
        result = up({"network": ["api.example.com:443"], "surface_rings": ["S3"]},
                    {"network": ["*.example.com:443"], "surface_rings": ["S2"], "exec": ["git"]})
        self.assertEqual(result.summary().splitlines(), [
            "plugin demo.plugin release 1 -> 2: CAPABILITY_EXPANDED; owner consent required for 3 added or widened"
            " capabilities",
            "  + network: api.example.com:443 widened to *.example.com:443",
            "  + exec: added git",
            "  + surface_rings: added S2",
            "  - surface_rings: removed S3",
        ])
        self.assertTrue(result.summary().isascii())
        rejected = up({"surface_rings": ["S1"]}, {"surface_rings": ["S0"]}).summary()
        self.assertTrue(rejected.startswith("plugin upgrade refused: CAPABILITY_REJECTED INVALID_HOST_RING"))

    def test_a_refusal_never_echoes_the_refused_value(self):
        result = up({}, {"filesystem": [fs("/ws/\x1b]52;c;AAAA\x07")]})
        self.assertDecision(result, REJECTED, cd.INVALID_RULE)
        self.assertTrue(result.summary().isascii() and result.summary().isprintable())
        self.assertNotIn("52;c", result.summary())

    def test_digest_is_stable_and_binds_the_candidate(self):
        a = up({"exec": ["git"]}, {"exec": ["git", "npm"]})
        b = up({"exec": ["git"]}, {"exec": ["npm", "git"]})
        self.assertEqual(a.digest, b.digest)
        self.assertEqual(len(a.digest), 64)
        later = cd.diff_upgrade(record(1, exec=["git"]), record(3, "2026-12-03T00:00:00Z", exec=["git", "npm"]))
        self.assertNotEqual(a.digest, later.digest)
        self.assertEqual(json.loads(json.dumps(a.to_dict())), a.to_dict())

    def test_result_is_frozen_and_inputs_are_not_mutated(self):
        old = record(1, filesystem=[fs("C:\\ws\\a"), fs("C:/ws", "read_write")], network=["*.example.com:443"])
        new = record(2, "2026-12-02T00:00:00Z", filesystem=[fs("C:/ws/a")], network=["a.example.com:443"])
        snapshot = json.dumps([old, new], sort_keys=True)
        result = cd.diff_upgrade(old, new)
        self.assertEqual(json.dumps([old, new], sort_keys=True), snapshot)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.decision = UNCHANGED
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.losses[0].axis = "x"
        self.assertIs(result.decision, NARROWED)


class RecordTests(Case):
    def test_unknown_keys_at_every_level_are_unknown_capability(self):
        top = dict(record(2, "2026-12-02T00:00:00Z"), signature="00")
        self.assertDecision(cd.diff_upgrade(record(1), top), REJECTED, cd.UNKNOWN_CAPABILITY)
        self.assertRejected({}, {"clipboard": ["read"]}, cd.UNKNOWN_CAPABILITY)
        self.assertRejected({}, {"filesystem": [dict(fs("/ws"), recursive=False)]}, cd.UNKNOWN_CAPABILITY)

    def test_missing_keys_and_wrong_schema_are_malformed(self):
        for key in ("schema", "plugin_id", "release_seq", "issued_at", "capabilities"):
            with self.subTest(key=key):
                bad = record(2, "2026-12-02T00:00:00Z")
                del bad[key]
                self.assertDecision(cd.diff_upgrade(record(1), bad), REJECTED, cd.MALFORMED_RECORD)
        for axis in cd.AXES:
            with self.subTest(axis=axis):
                bad = record(2, "2026-12-02T00:00:00Z")
                del bad["capabilities"][axis]
                self.assertDecision(cd.diff_upgrade(record(1), bad), REJECTED, cd.MALFORMED_RECORD)
        for schema in ("csl-plugin-capabilities/v2", "", None):
            with self.subTest(schema=schema):
                bad = dict(record(2, "2026-12-02T00:00:00Z"), schema=schema)
                self.assertDecision(cd.diff_upgrade(record(1), bad), REJECTED, cd.MALFORMED_RECORD)

    def test_subclassed_values_are_refused(self):
        for axis, value in (("surface_rings", "S1"), ("exec", "git"), ("env", "HOME"),
                            ("network", "a.example.com:443")):
            with self.subTest(axis=axis):
                result = up({}, {axis: [EvilStr(value)]})
                self.assertDecision(result, REJECTED, cd.MALFORMED_RECORD)
                self.assertEqual(result.detail, f"candidate.capabilities.{axis}[0]: a rule is text")
        self.assertRejected({}, {"filesystem": [fs(EvilStr("/ws"))]}, cd.MALFORMED_RECORD)
        self.assertRejected({}, {"filesystem": [EvilDict(fs("/ws"))]}, cd.MALFORMED_RECORD)
        self.assertRejected({}, {"network": EvilList(["a.example.com:443"])}, cd.MALFORMED_RECORD)
        self.assertRejected({}, {"budgets": EvilDict(NO_BUDGET)}, cd.MALFORMED_RECORD)
        evil_key = record(2, "2026-12-02T00:00:00Z")
        evil_key["capabilities"] = {EvilStr(k) if k == "env" else k: v for k, v in evil_key["capabilities"].items()}
        self.assertDecision(cd.diff_upgrade(record(1), evil_key), REJECTED, cd.MALFORMED_RECORD)
        for field, value in (("release_seq", EvilInt(9)), ("release_seq", True), ("plugin_id", EvilStr("demo.plugin")),
                             ("issued_at", EvilStr("2026-12-02T00:00:00Z")), ("schema", EvilStr(cd.SCHEMA))):
            with self.subTest(field=field, value=type(value).__name__):
                bad = dict(record(2, "2026-12-02T00:00:00Z"), **{field: value})
                self.assertDecision(cd.diff_upgrade(record(1), bad), REJECTED, cd.MALFORMED_RECORD)
        self.assertDecision(cd.diff_upgrade(EvilDict(record(1)), record(2, "2026-12-02T00:00:00Z")), REJECTED,
                            cd.MALFORMED_RECORD)

    def test_other_plugin_and_bad_plugin_ids(self):
        self.assertDecision(cd.diff_upgrade(record(1), record(2, plugin="other.plugin")), REJECTED, cd.PLUGIN_MISMATCH)
        for plugin in ("host", "Demo", "d", "demo plugin", "demo/plugin", "x" * 65):
            with self.subTest(plugin=plugin):
                self.assertDecision(cd.diff_upgrade(record(1, plugin=plugin), record(2, plugin=plugin)), REJECTED,
                                    cd.MALFORMED_RECORD)
        self.assertIs(cd._ID, manifest._ID)

    def test_downgrade_and_replay_are_refused(self):
        self.assertDecision(cd.diff_upgrade(record(2), record(2)), REJECTED, cd.DOWNGRADE)
        self.assertDecision(cd.diff_upgrade(record(5), record(4, "2026-12-09T00:00:00Z")), REJECTED, cd.DOWNGRADE)
        for release in (0, -1, cd.MAX_INT + 1):
            with self.subTest(release=release):
                self.assertDecision(cd.diff_upgrade(record(1), record(release)), REJECTED, cd.MALFORMED_RECORD)
        # 01:00 at +02:00 is 23:00 UTC the day before: earlier than the installed release.
        result = cd.diff_upgrade(record(1, "2026-12-12T00:00:00Z"), record(2, "2026-12-12T01:00:00+02:00"))
        self.assertDecision(result, REJECTED, cd.DOWNGRADE)
        self.assertIn("issued_at", result.detail)
        self.assertDecision(cd.diff_upgrade(record(1, "2026-12-12T00:00:00.5Z"),
                                            record(2, "2026-12-12T00:00:00.499999999Z")), REJECTED, cd.DOWNGRADE)
        self.assertDecision(cd.diff_upgrade(record(1, "2026-12-12T00:00:00Z"),
                                            record(2, "2026-12-11T19:00:00-05:00")), UNCHANGED)

    def test_strict_rfc3339_accepts(self):
        for stamp in ("2026-12-12T00:00:00Z", "2024-02-29T23:59:59Z", "2000-02-29T12:00:00+05:30",
                      "2026-01-01T00:00:00.123456789Z", "2026-06-30T10:20:30-00:00", "0001-01-01T00:00:00Z",
                      "9999-12-31T23:59:59.9+23:59"):
            with self.subTest(stamp=stamp):
                self.assertEqual(cd.normalize_record(record(1, stamp))["issued_at"], stamp)

    def test_strict_rfc3339_refuses(self):
        for stamp in ("2026-12-12T00:00:00Z\n", "2100-02-29T00:00:00Z", "1900-02-29T00:00:00Z",
                      "2026-12-12T24:00:00Z", "2026-12-31T23:59:60Z", "2026-12-12t00:00:00Z", "2026-12-12T00:00:00z",
                      "2026-12-12T00:00:00", "2026-12-12 00:00:00Z", "2026-12-12T00:00:00.1234567890Z",
                      "\u0662026-12-12T00:00:00Z", "2026-12-12T00:00:00+24:00", "2026-12-12T00:00:00+01:60",
                      "0000-01-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-12-12T00:00:00.Z", "+2026-12-12T00:00:00Z",
                      " 2026-12-12T00:00:00Z", "2026-12-12T00:00Z", "2026-12-12T00:00:00+0100"):
            with self.subTest(stamp=stamp):
                with self.assertRaises(Refused) as raised:
                    cd.normalize_record(record(1, stamp))
                self.assertEqual(raised.exception.code, cd.INVALID_TIMESTAMP)

    def test_garbage_inputs_never_raise(self):
        for junk in (None, [], 1, "record", b"{}", {"schema": cd.SCHEMA}, {1: 2}, record(1, capabilities=None)):
            with self.subTest(junk=repr(junk)[:40]):
                self.assertDecision(cd.diff_upgrade(junk, record(2)), REJECTED)
                self.assertDecision(cd.diff_upgrade(record(1), junk), REJECTED)
        self.assertRejected({}, {"network": ["a.example.com:443"] * 300}, cd.MALFORMED_RECORD)

    def test_normalize_record_raises_refused_with_reason_code(self):
        with self.assertRaises(Refused) as raised:
            cd.normalize_record(record(1, filesystem=[fs("/ws/..")]))
        self.assertEqual(raised.exception.code, cd.INVALID_RULE)
        self.assertTrue(raised.exception.detail.startswith("record.capabilities.filesystem[0].root"))


class PortabilityTests(unittest.TestCase):
    ALLOWED = {"__future__", "dataclasses", "datetime", "enum", "hashlib", "re", ".canonical", ".errors", ".manifest"}

    def test_module_imports_only_the_standard_library_and_its_siblings(self):
        with open(MODULE, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), filename="capability_diff.py")
        seen = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                seen.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                seen.add("." * node.level + (node.module or ""))
        self.assertLessEqual(seen, self.ALLOWED)
        self.assertNotIn("os", seen)

    def test_a_fresh_import_loads_no_cryptography(self):
        cmd = [sys.executable, "-B", "-X", "utf8"]
        if sysconfig.get_config_var("Py_GIL_DISABLED"):
            cmd += ["-X", "gil=0"]
        code = (
            "import json, sys\n"
            "from recursion_core.plugin_security import capability_diff as cd\n"
            "rec = lambda n: {'schema': cd.SCHEMA, 'plugin_id': 'demo.plugin', 'release_seq': n,\n"
            "    'issued_at': '2026-12-0%dT00:00:00Z' % n, 'capabilities': {'filesystem': [], 'network': [],\n"
            "    'exec': [], 'env': [], 'surface_rings': ['S1'], 'secret_scopes': [], 'budgets': {\n"
            "    'egress_bytes_per_day': 0, 'requests_per_minute': 0, 'spend_minor_units_per_day': 0}}}\n"
            "d = cd.diff_upgrade(rec(1), rec(2)).decision.value\n"
            "crypto = sorted(m for m in sys.modules if m.split('.')[0] == 'cryptography')\n"
            "print(json.dumps({'d': d, 'crypto': crypto}))\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = CORE + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        done = subprocess.run([*cmd, "-c", code], env=env, capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout.strip().splitlines()[-1]), {"d": "CAPABILITY_UNCHANGED", "crypto": []})


class ConcurrencyTests(unittest.TestCase):
    def test_sixteen_threads_agree_byte_for_byte(self):
        before = record(1, filesystem=[fs("C:\\work\\dev\\proj", "read_write"), fs("/srv/data")],
                        network=["api.example.com:443", "*.cdn.example.org:*"], exec=["git"], env=["HOME", "AWS_*"],
                        surface_rings=["S3", "S2"], secret_scopes=["github/token"],
                        budgets=dict(NO_BUDGET, requests_per_minute=60))
        after = record(2, "2026-12-02T00:00:00Z", filesystem=[fs("C:/work/dev/proj/src"), fs("/srv", "read_write")],
                       network=["*.example.com:443"], exec=["git", "npm"], env=["HOME"], surface_rings=["S2", "S1"],
                       secret_scopes=["github/*"], budgets=dict(NO_BUDGET, requests_per_minute=30))
        reference = cd.diff_upgrade(before, after)
        expected = (reference.digest, reference.summary(), json.dumps(cd.normalize_record(after), sort_keys=True))
        self.assertIs(reference.decision, EXPANDED)
        barrier = threading.Barrier(16)
        seen: list = []
        errors: list = []
        lock = threading.Lock()

        def worker() -> None:
            try:
                barrier.wait()
                for _ in range(150):
                    got = cd.diff_upgrade(before, after)
                    item = (got.digest, got.summary(), json.dumps(cd.normalize_record(after), sort_keys=True))
                    bad = up({"surface_rings": ["S1"]}, {"surface_rings": ["S0"]})
                    with lock:
                        seen.append(item == expected and bad.reason == cd.INVALID_HOST_RING)
            except BaseException as exc:  # pragma: no cover - reported below
                with lock:
                    errors.append(repr(exc))

        threads = [threading.Thread(target=worker) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual(errors, [])
        self.assertEqual(len(seen), 16 * 150)
        self.assertTrue(all(seen))


if __name__ == "__main__":
    unittest.main()
