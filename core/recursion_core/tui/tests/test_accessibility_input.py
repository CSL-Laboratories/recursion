"""Accessible shortcuts and the boundary between a transcript and a command."""

import json
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from pathlib import Path
from threading import Barrier

from recursion_core.tui import keymap, term
from recursion_core.tui.accessibility_input import (
    AccessibilityCue,
    ComposerDraft,
    DictationInputSeam,
    InputSourceDescriptor,
    PushToTalkSession,
    ShortcutBindingRegistry,
)


class ShortcutTests(unittest.TestCase):
    def test_term_import_is_lazy_and_helper_uses_the_supplied_keymap(self):
        script = """
import sys
sys.path.insert(0, sys.argv[1])
from recursion_core.tui import term
assert 'recursion_core.tui.accessibility_input' not in sys.modules
term.export_accessibility_registry()
assert 'recursion_core.tui.accessibility_input' in sys.modules
"""
        subprocess.run([sys.executable, "-B", "-S", "-c", script, str(Path(__file__).resolve().parents[3])],
                       check=True, timeout=30)
        km = keymap.load('version = 1\nleader = "ctrl+a"\n[bindings.runs]\n"r" = "none"')
        registry = term.export_accessibility_registry(km)
        doc = json.loads(registry.export_bindings_json())
        self.assertEqual(doc["leader"], "ctrl+a")
        self.assertFalse(any(b["keys"] == ["r"] for b in doc["bindings"]))

    def test_canonical_exports_cover_every_action_and_match_effective_keys(self):
        km = keymap.Keymap.default()
        registry = ShortcutBindingRegistry(km)
        self.assertEqual(registry.detect_conflicts(), ())
        for surface in ("tui", "cli", "gui", "mobile"):
            with self.subTest(surface=surface):
                encoded = registry.export_bindings_json(surface)
                doc = json.loads(encoded)
                self.assertEqual(encoded, json.dumps(doc, sort_keys=True, separators=(",", ":")))
                self.assertEqual(doc["surface"], surface)
                for rule in keymap.SAFETY_RULES:
                    self.assertIs(doc["safety"][rule], True)
                rows = doc["bindings"]
                self.assertEqual({b["action_id"] for b in rows}, set(keymap.BY_ID))
                for focus in keymap.VIEWS:
                    actual = {tuple(b["keys"]): b["action_id"] for b in rows if focus in b["active_in"]}
                    self.assertEqual(actual, km.view(focus))
                for row in rows:
                    cue = registry.cue_for(row["action_id"])
                    self.assertIsInstance(cue, AccessibilityCue)
                    self.assertEqual(row["cue"]["aria_label"], cue.aria_label)
                    self.assertTrue(cue.aria_label and cue.group)
                    self.assertIn(cue.politeness, ("polite", "assertive"))
                    self.assertEqual(cue.plain_equivalent, keymap.BY_ID[cue.action_id].plain)
        self.assertIn("asks", registry.cue_for("run.stop").aria_label)
        with self.assertRaises(ValueError):
            registry.export_bindings_json("unknown")

    def test_keymap_rules_are_enforced_by_bind_and_on_export(self):
        for context, keys, action in (
            ("runs", "g ctrl+c", "runs.next"),
            ("output", "ctrl+y", "pager.top"),
            ("global", "ctrl+p", "help.show"),
            ("command", "esc", "line.submit"),
            ("runs", "esc a", "run.attach"),
            ("runs", "x", "approval.approve"),
            ("runs", "x", "plugin.example.read"),
            ("global", "<leader> p a", "run.stop"),
            ("global", "<leader> p a", "plugin.host.read"),
        ):
            with self.subTest(keys=keys, action=action):
                km = keymap.Keymap.default()
                registry = ShortcutBindingRegistry(km)
                self.assertIsNotNone(registry.bind(context, keys, action))
                self.assertEqual(registry.detect_conflicts(), ())
                km.bindings[context][keymap.parse_sequence(keys)] = action
                self.assertTrue(registry.detect_conflicts())
                with self.assertRaises(ValueError):
                    registry.export_bindings_json("mobile")

    def test_weakened_keymap_and_bad_leader_do_not_bypass_fixed_rules(self):
        km = keymap.Keymap(never_bind=frozenset())
        registry = ShortcutBindingRegistry(km)
        self.assertIsNotNone(registry.bind("runs", "ctrl+y", "runs.next"))
        self.assertFalse(km.bindings.get("runs"))
        km.leader = "ctrl+c"
        with self.assertRaises(ValueError):
            registry.export_bindings_json()

    def test_context_shadowing_plugin_cue_and_rebinding(self):
        km = keymap.load('version = 1\nleader = "ctrl+a"\n[safety]\nnever_bind = ["z"]')
        registry = ShortcutBindingRegistry(km)
        self.assertIsNotNone(registry.bind("runs", "z", "runs.prev"))
        self.assertIsNone(registry.bind("runs", "ctrl+p", "runs.prev"))
        self.assertIsNone(registry.bind("global", "<leader> p d", "plugin.example.deploy"))
        self.assertIsNone(registry.bind("runs", "ctrl+i", "runs.next"))
        self.assertEqual(km.feed("tab", "runs"), "runs.next")
        self.assertEqual(registry.detect_conflicts(), ())
        rows = json.loads(registry.export_bindings_json())["bindings"]
        plugin, = [b for b in rows if b["action_id"].startswith("plugin.")]
        self.assertEqual(plugin["keys"], ["ctrl+a", "p", "d"])
        self.assertIn("deploy", plugin["cue"]["aria_label"])
        self.assertTrue(plugin["cue"]["plain_equivalent"])
        self.assertEqual(plugin["active_in"], ["output", "runs"])

    def test_conflicts_and_json_are_independent_of_insertion_order(self):
        first = keymap.Keymap.default()
        second = keymap.Keymap.default()
        second.bindings = {c: dict(reversed(t.items())) for c, t in reversed(second.bindings.items())}
        a, b = ShortcutBindingRegistry(first), ShortcutBindingRegistry(second)
        self.assertEqual(a.export_bindings_json(), b.export_bindings_json())
        for km in (first, second):
            km.bindings["output"][("g",)] = "pager.top"
            km.bindings["command"][("ctrl+m",)] = "line.submit"
        issues = a.detect_conflicts()
        self.assertEqual(issues, b.detect_conflicts())
        self.assertTrue(any("output" in issue for issue in issues))
        self.assertTrue(any("command" in issue for issue in issues))
        with self.assertRaises(ValueError):
            a.export_bindings_json()

    def test_each_overlapping_binding_is_reported(self):
        km = keymap.Keymap.default()
        km.bindings["runs"][("x",)] = "runs.next"
        km.bindings["runs"][("x", "1")] = "runs.prev"
        km.bindings["runs"][("x", "2")] = "run.stop"
        issues = ShortcutBindingRegistry(km).detect_conflicts()
        self.assertEqual(len(issues), 2)
        self.assertIn("x 1", issues[0])
        self.assertIn("x 2", issues[1])


class DictationTests(unittest.TestCase):
    def test_source_descriptor_and_input_types_are_checked(self):
        for invalid in ("", "source\nname", "\u202etest"):
            with self.assertRaises(ValueError):
                InputSourceDescriptor(invalid)
        with self.assertRaises(ValueError):
            InputSourceDescriptor(local_only=1)
        session = DictationInputSeam().start()
        with self.assertRaises(ValueError):
            session.finish(b"audio bytes")
        self.assertEqual(session.state, "LISTENING")

    def test_one_utterance_only_in_the_expected_order(self):
        source = InputSourceDescriptor("test-source")
        self.assertIs(source.local_only, True)
        session = PushToTalkSession(source)
        self.assertEqual(session.state, "IDLE")
        with self.assertRaises(ValueError):
            session.finish("before start")
        session.start()
        self.assertEqual(session.state, "LISTENING")
        with self.assertRaises(ValueError):
            session.commit_utterance()
        self.assertTrue(session.finish("hello"))
        self.assertEqual(session.state, "DRAFT_READY")
        with self.assertRaises(ValueError):
            session.finish("replace the draft")
        draft = session.commit_utterance()
        self.assertEqual(session.state, "COMMITTED")
        self.assertEqual(draft.text, "hello")
        self.assertEqual(draft.source_id, source.source_id)
        with self.assertRaises(FrozenInstanceError):
            draft.requires_explicit_confirm = False
        for invalid in (session.commit_utterance, session.start, session.cancel):
            with self.assertRaises(ValueError):
                invalid()

    def test_utterances_are_inert_even_when_they_look_like_commands(self):
        seam = DictationInputSeam()
        for text in ("run.stop", "approval.approve", "y", "ctrl+x k", "1", "stop RUN", "enter"):
            session = seam.start()
            session.finish(text)
            draft = seam.commit_utterance(session)
            self.assertIs(type(draft), ComposerDraft)
            self.assertEqual(draft.text, text)
            self.assertIs(draft.requires_explicit_confirm, True)
            self.assertFalse(hasattr(draft, "action_id"))

    def test_escape_sequences_invisible_characters_and_line_breaks(self):
        seam = DictationInputSeam()
        session = seam.start()
        session.finish("\x1b[31mred\x1b[0m\r\n\x9b2Kblue\t\x1b]52;c;hidden\x07"
                       "\u202e\u2066\x00\x03\ud800\u200b\u2028\x7fok \u03bb")
        draft = seam.commit_utterance(session)
        self.assertEqual(draft.text, "red blue ok \u03bb")
        self.assertIs(draft.requires_explicit_confirm, True)
        session = seam.start()
        session.finish("\x1bOPF1\x1b[3\u202e1m\x9b0m\x90ignored\x9c")
        self.assertEqual(seam.commit_utterance(session).text, "F1")
        for empty in ("\r\n", "\x1b[1;2H\u200b", "\x1b]0;hidden", "\x1b[31"):
            session = seam.start()
            self.assertFalse(session.finish(empty))
            with self.assertRaises(ValueError):
                seam.commit_utterance(session)
            session.cancel()

    def test_barge_in_rejects_late_results_and_drops_playback_echo(self):
        seam = DictationInputSeam()
        first = seam.start()
        with self.assertRaises(ValueError):
            seam.start()
        second = seam.barge_in(playback_text="Read Status")
        self.assertEqual(first.state, "CANCELLED")
        with self.assertRaises(ValueError):
            first.finish("late")
        self.assertFalse(second.finish("other audio", is_echo=True))
        self.assertFalse(second.finish("\x1b[31mREAD  status\x1b[0m"))
        self.assertEqual(second.state, "LISTENING")
        self.assertTrue(second.finish("my words"))
        third = seam.barge_in()
        self.assertEqual(second.state, "CANCELLED")
        with self.assertRaises(ValueError):
            seam.commit_utterance(second)
        third.finish("new")
        seam.interrupt()
        self.assertEqual(third.state, "CANCELLED")
        with self.assertRaises(ValueError):
            seam.commit_utterance(third)

    def test_only_one_consumer_can_commit_the_current_draft(self):
        seam = DictationInputSeam()
        session = seam.start()
        session.finish("one")
        with self.assertRaises(ValueError):
            DictationInputSeam().commit_utterance(session)
        barrier = Barrier(8)

        def commit(_):
            barrier.wait(timeout=10)
            try:
                return seam.commit_utterance(session)
            except ValueError:
                return None

        with ThreadPoolExecutor(8) as pool:
            drafts = list(filter(None, pool.map(commit, range(8))))
        self.assertEqual([draft.text for draft in drafts], ["one"])


if __name__ == "__main__":
    unittest.main()
