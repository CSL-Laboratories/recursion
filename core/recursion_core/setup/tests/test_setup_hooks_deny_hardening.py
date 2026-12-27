"""Hardening tests for setup deny path normalization and ConfigSession state guarantees."""

from __future__ import annotations

import json
import ntpath
import os
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.setup import config_introspect as ci
from recursion_core.setup import deny


class DenyWindowsAdsAndTrailingTests(unittest.TestCase):
    def test_within_normalizes_ntfs_ads_and_trailing_dots_or_spaces(self) -> None:
        nt_home = ntpath.join("C:\\", "Users", "demo")
        cred = ntpath.join(nt_home, ".claude", ".credentials.json")
        pi_dir = ntpath.join(nt_home, ".pi")
        fake_os = types.SimpleNamespace(name="nt", sep=ntpath.sep)
        with mock.patch.object(deny, "os", fake_os), mock.patch.object(deny.sys, "platform", "win32"):
            for candidate in (
                cred + "::$DATA",
                cred + ":stream",
                cred + ".",
                cred + " ",
                cred + ".::$DATA",
                ntpath.join(nt_home, ".CLAUDE ", ".CREDENTIALS.JSON:hidden"),
                ntpath.join(nt_home, ".claude.", ".credentials.json"),
                ntpath.join(nt_home, ".pi ", "agent", "auth.json"),
                ntpath.join(nt_home, ".pi.", "agent", "auth.json"),
                ntpath.join(nt_home, ".pi:stream", "agent", "auth.json"),
            ):
                with self.subTest(candidate=candidate):
                    target = pi_dir if ".pi" in candidate.casefold() else cred
                    self.assertTrue(deny._within(candidate, target))
            for allowed in (
                cred + ".bak",
                ntpath.join(nt_home, ".claude", "notes.txt::$DATA"),
                ntpath.join(nt_home, ".pi-other", "auth.json"),
            ):
                with self.subTest(allowed=allowed):
                    target = pi_dir if ".pi" in allowed.casefold() else cred
                    self.assertFalse(deny._within(allowed, target))

    @unittest.skipUnless(os.name == "nt", "Windows NTFS live path check")
    def test_live_nt_denies_ads_and_trailing_space_spellings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(os.path.realpath(tmp), "home")
            os.makedirs(home)
            sec = os.path.join(home, ".claude", ".credentials.json")
            for variant in (
                sec + "::$DATA",
                sec + ":stream",
                os.path.join(home, ".claude ", ".credentials.json"),
                os.path.join(home, ".pi ", "auth.json"),
                os.path.join(home, ".pi:stream", "auth.json"),
            ):
                with self.subTest(absent=variant):
                    self.assertTrue(deny.is_denied(variant, home))
            os.makedirs(os.path.dirname(sec))
            with open(sec, "w", encoding="ascii") as handle:
                handle.write("placeholder")
            for variant in (sec + "::$DATA", sec + ":stream", sec + ".::$DATA", sec + " ::$DATA"):
                with self.subTest(existing=variant):
                    self.assertTrue(deny.is_denied(variant, home))
            self.assertFalse(deny.is_denied(sec + ".bak", home))


class ConfigSessionAtomicityAndProvenanceTests(unittest.TestCase):
    def test_failed_compute_never_leaks_mutated_state_to_later_commits(self) -> None:
        session = ci.ConfigSession("enterprise")
        before = session.snapshot()
        with mock.patch.object(ci, "_compute", side_effect=MemoryError):
            with self.assertRaises(MemoryError):
                session.set("budget.call_deadline_s", 90)
            with self.assertRaises(MemoryError):
                session.apply({"budget.call_deadline_s": 120}, base_revision=before.revision, human_approved=True)
            with self.assertRaises(MemoryError):
                session.switch_preset("power")
        self.assertIs(session.snapshot(), before)
        after = session.set("surfaces.widgets", True)
        self.assertEqual(after.preset, "enterprise")
        self.assertEqual(after.value("budget.call_deadline_s"), before.value("budget.call_deadline_s"))
        self.assertEqual(after.value("surfaces.widgets"), True)
        self.assertEqual(after.revision, before.revision + 1)

    def test_shadowed_held_value_preserves_operator_provenance(self) -> None:
        key = "surfaces.max_active_widgets"
        for layer in (ci.USER, ci.SESSION):
            with self.subTest(layer=layer):
                session = ci.ConfigSession("enterprise")
                session.switch_preset("power")
                eff = session.set(key, 8, layer=layer)
                cell = eff.cells[key]
                self.assertEqual(cell.source, layer)
                self.assertIn((ci.HELD, 2), cell.shadowed)
                self.assertEqual(cell.held_from, "enterprise")
                report = json.loads(ci.explain_for_operator(eff))
                self.assertEqual(report["keys"][key]["held_from"], "enterprise")
                agent = json.loads(ci.agent_json(eff))
                self.assertNotIn("held_from", agent[key])


if __name__ == "__main__":
    unittest.main()
