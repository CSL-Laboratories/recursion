"""Hardening tests for TUI run-list reconciliation, keymap plugin scope, and GUI clipboard sanitization."""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import tempfile
import unittest

from recursion_core.gui import workspace_render
from recursion_core.tui import keymap, protocol


class _ScriptedPages:
    def __init__(self, pages: list[dict]) -> None:
        self._pages = list(pages)
        self.calls: list[tuple[str, dict]] = []

    def call(self, method: str, params: dict) -> dict:
        self.calls.append((method, dict(params)))
        if not self._pages:
            raise AssertionError("unexpected extra page call")
        return dict(self._pages.pop(0))


def _run(run_id: str) -> dict:
    return {"run_id": run_id, "state": "running"}


class ListAllRunsReconciliationTests(unittest.TestCase):
    def test_page_two_unreconciled_surfaces_on_combined_result(self) -> None:
        cases = (
            [
                {"code": "ok", "runs": [_run("a")], "next_after": "a", "reconciliation": "reconciled"},
                {"code": "ok", "runs": [_run("b")], "reconciliation": "unreconciled"},
            ],
            [
                {"code": "ok", "runs": [_run("a")], "next_after": "a"},
                {"code": "ok", "runs": [_run("b")], "reconciliation": "unreconciled"},
            ],
            [
                {"code": "ok", "runs": [_run("a")], "next_after": "a", "reconciliation": "reconciled"},
                {"code": "ok", "runs": [_run("b")], "next_after": "b", "reconciliation": "reconciled"},
                {"code": "ok", "runs": [_run("c")], "reconciliation": "unreconciled"},
            ],
        )
        for pages in cases:
            with self.subTest(page_count=len(pages), first_rec=pages[0].get("reconciliation")):
                scripted = _ScriptedPages(pages)
                joined = protocol.list_all_runs(scripted.call)
                self.assertEqual(joined["code"], "ok")
                self.assertEqual(joined.get("reconciliation"), "unreconciled")
                labels = [label for label, _, _ in protocol.keyed_conditions(joined)]
                self.assertIn(protocol.UNRECONCILED, labels)

    def test_page_one_unreconciled_is_not_cleared_by_later_pages(self) -> None:
        for second_extra in ({"reconciliation": "reconciled"}, {}):
            with self.subTest(second_extra=second_extra):
                scripted = _ScriptedPages([
                    {"code": "ok", "runs": [_run("a")], "next_after": "a", "reconciliation": "unreconciled"},
                    {"code": "ok", "runs": [_run("b")], **second_extra},
                ])
                joined = protocol.list_all_runs(scripted.call)
                self.assertEqual(joined.get("reconciliation"), "unreconciled")

    def test_unknown_or_partial_reconciliation_fails_as_unreconciled(self) -> None:
        bad_second_pages = (
            {"reconciliation": "unknown"},
            {"reconciliation": ""},
            {"reconciliation": None},
            {"reconciliation": 42},
            {},
        )
        for extra in bad_second_pages:
            with self.subTest(second=extra):
                scripted = _ScriptedPages([
                    {"code": "ok", "runs": [_run("a")], "next_after": "a", "reconciliation": "reconciled"},
                    {"code": "ok", "runs": [_run("b")], **extra},
                ])
                joined = protocol.list_all_runs(scripted.call)
                self.assertEqual(joined.get("reconciliation"), "unreconciled")

        missing_first = _ScriptedPages([
            {"code": "ok", "runs": [_run("a")], "next_after": "a"},
            {"code": "ok", "runs": [_run("b")], "reconciliation": "reconciled"},
        ])
        self.assertEqual(protocol.list_all_runs(missing_first.call).get("reconciliation"), "unreconciled")

    def test_all_reconciled_and_absent_reconciliation_preserve_existing_shape(self) -> None:
        all_rec = _ScriptedPages([
            {"code": "ok", "runs": [_run("a")], "next_after": "a", "reconciliation": "reconciled"},
            {"code": "ok", "runs": [_run("b")], "reconciliation": "reconciled"},
        ])
        joined_rec = protocol.list_all_runs(all_rec.call)
        self.assertEqual(
            joined_rec,
            {"code": "ok", "runs": [_run("a"), _run("b")], "reconciliation": "reconciled"},
        )
        self.assertEqual(protocol.keyed_conditions(joined_rec), [])

        no_rec = _ScriptedPages([
            {"code": "ok", "runs": [_run("a")], "next_after": "a"},
            {"code": "ok", "runs": [_run("b")]},
        ])
        joined_none = protocol.list_all_runs(no_rec.call)
        self.assertEqual(joined_none, {"code": "ok", "runs": [_run("a"), _run("b")]})
        self.assertNotIn("reconciliation", joined_none)

        single = _ScriptedPages([{"code": "ok", "runs": [_run("a")], "reconciliation": "unreconciled"}])
        self.assertEqual(
            protocol.list_all_runs(single.call),
            {"code": "ok", "runs": [_run("a")], "reconciliation": "unreconciled"},
        )

    def test_single_page_unknown_reconciliation_fails_as_unreconciled_consistently(self) -> None:
        for bad in ("weird", "", None, 42, "unreconciled"):
            with self.subTest(bad=bad):
                raw = {"code": "ok", "runs": [_run("a")], "reconciliation": bad}
                scripted = _ScriptedPages([raw])
                single = protocol.list_all_runs(scripted.call)
                self.assertEqual(single, {"code": "ok", "runs": [_run("a")], "reconciliation": "unreconciled"})
                self.assertEqual(raw["reconciliation"], bad)
                labels_from_raw = [label for label, _, _ in protocol.keyed_conditions(raw)]
                labels_from_list = [label for label, _, _ in protocol.keyed_conditions(single)]
                self.assertIn(protocol.UNRECONCILED, labels_from_raw)
                self.assertIn(protocol.UNRECONCILED, labels_from_list)

        ok_rec = _ScriptedPages([{"code": "ok", "runs": [_run("a")], "reconciliation": "reconciled"}])
        res_ok = protocol.list_all_runs(ok_rec.call)
        self.assertEqual(res_ok, {"code": "ok", "runs": [_run("a")], "reconciliation": "reconciled"})
        self.assertEqual(protocol.keyed_conditions(res_ok), [])

        ok_absent = _ScriptedPages([{"code": "ok", "runs": [_run("a")]}])
        res_absent = protocol.list_all_runs(ok_absent.call)
        self.assertEqual(res_absent, {"code": "ok", "runs": [_run("a")]})
        self.assertEqual(protocol.keyed_conditions(res_absent), [])


class KeymapPluginNamespaceAndContextTests(unittest.TestCase):
    def test_dotted_host_plugin_namespaces_are_refused(self) -> None:
        blocked = (
            "plugin.host.run",
            "plugin.host.sub.cmd",
            "plugin.host..cmd",
            "plugin.host.a.b.cmd",
            "plugin.host.admin.stop",
        )
        for action in blocked:
            with self.subTest(action=action):
                km = keymap.Keymap.default()
                problem = km.bind("global", "<leader> p x", action)
                self.assertIsNotNone(problem)
                self.assertIn("in SPINE's names", problem)
                self.assertIn("host and host.* are reserved in keymaps", problem)
                loaded = keymap.load(f'version = 1\n[bindings.global]\n"<leader> p x" = "{action}"\n')
                self.assertTrue(any("in SPINE's names" in note for note in loaded.notes), loaded.notes)
                self.assertNotIn(("ctrl+x", "p", "x"), loaded.view("runs"))

        allowed = (
            "plugin.example.deploy",
            "plugin.example.sub.cmd",
            "plugin.ex-ample_1.x.run",
            "plugin.host-tools.run",
            "plugin.host_tools.run",
            "plugin.hostess.run",
        )
        for action in allowed:
            with self.subTest(allowed=action):
                loaded = keymap.load(f'version = 1\n[bindings.global]\n"<leader> p d" = "{action}"\n')
                self.assertEqual(loaded.notes, [])
                self.assertEqual(loaded.view("runs")[("ctrl+x", "p", "d")], action)

    def test_plugin_bindings_are_refused_in_command_and_help_modal_contexts(self) -> None:
        for ctx in ("command", "help"):
            with self.subTest(context=ctx):
                km = keymap.Keymap.default()
                problem = km.bind(ctx, "<leader> p d", "plugin.example.deploy")
                self.assertIsNotNone(problem)
                self.assertIn("not available in", problem)

                loaded = keymap.load(f'version = 1\n[bindings.{ctx}]\n"<leader> p d" = "plugin.example.deploy"\n')
                self.assertTrue(any("not available in" in note for note in loaded.notes), loaded.notes)
                self.assertNotIn(("ctrl+x", "p", "d"), loaded.view(ctx))

                custom = keymap.load(
                    f'version = 1\nleader = "ctrl+a"\n[bindings.{ctx}]\n"ctrl+a p d" = "plugin.example.deploy"\n'
                )
                self.assertTrue(any("not available in" in note for note in custom.notes), custom.notes)
                self.assertNotIn(("ctrl+a", "p", "d"), custom.view(ctx))

        for ctx in ("global", "runs", "output"):
            with self.subTest(allowed_context=ctx):
                loaded = keymap.load(f'version = 1\n[bindings.{ctx}]\n"<leader> p d" = "plugin.example.deploy"\n')
                self.assertEqual(loaded.notes, [])
                target_view = "runs" if ctx == "global" else ctx
                self.assertEqual(loaded.view(target_view)[("ctrl+x", "p", "d")], "plugin.example.deploy")


class WorkspaceClipboardSanitizerTests(unittest.TestCase):
    def test_clipboard_strips_invisible_line_separators_zero_width_bom_and_unicode_tags(self) -> None:
        js = workspace_render.RENDER_JS
        self.assertTrue(js.isascii())
        node = shutil.which("node")
        if not node:
            self.skipTest("node is required to execute workspace_render.RENDER_JS")

        script = r"""
import assert from "node:assert/strict";
import { safeClipboardText as copy, sanitize } from "./render.mjs";

// Strip U+2028 (Line Separator), U+2029 (Paragraph Separator), U+200B (ZWSP),
// U+200C (ZWNJ), U+FEFF (BOM/ZWNBSP), and the entire Plane-14 default-ignorable block U+E0000..U+E0FFF.
assert.equal(copy("cmd\u2028rm -rf /"), "cmdrm -rf /");
assert.equal(copy("cmd\u2029rm -rf /"), "cmdrm -rf /");
assert.equal(copy("sa\u200bfe\u200cword"), "safeword");
assert.equal(copy("\ufeffecho ok\ufeff"), "echo ok");

// Full Plane-14 default-ignorable block U+E0000..U+E0FFF (tags, unassigned gaps U+E0080/U+E01F0, VS supplement).
const allPlane14 = Array.from({ length: 0x1000 }, (_, i) => String.fromCodePoint(0xe0000 + i)).join("");
assert.equal(copy("pre" + allPlane14 + "post"), "prepost");
const smuggled = "hello" + "\u{e0001}\u{e0069}\u{e0067}\u{e006e}\u{e006f}\u{e0072}\u{e0065}\u{e0080}\u{e01f0}" + "world";
assert.equal(copy(smuggled), "helloworld");

// Variation Selectors U+FE00..U+FE0D and Mongolian free variation selectors U+180B..U+180F.
const allVsBmp = Array.from({ length: 14 }, (_, i) => String.fromCodePoint(0xfe00 + i)).join("");
assert.equal(copy("a" + allVsBmp + "b"), "ab");
assert.equal(copy("a\u180b\u180c\u180d\u180e\u180fb"), "ab");
assert.equal(copy("x\ufe00y\u{e0100}z"), "xyz");

// Assigned invisible format controls (musical, shorthand, Egyptian), unassigned default-ignorables, and fillers.
assert.equal(copy("a\u{1d173}\u{1d17a}\u{1bca0}\u{1bca3}\u{13430}\u{1343f}b"), "ab");
assert.equal(copy("a\u2065\ufff0\ufff8\ufff9\ufffa\ufffbb"), "ab");
assert.equal(copy("a\u2060\u2061\u2062\u2063\u2064\u206a\u206b\u206c\u206d\u206e\u206fb"), "ab");
assert.equal(copy("a\u00ad\u034f\u115f\u1160\u3164\uffa0b"), "ab");

// Parity guard: every code point marked by display sanitize() is stripped by copy() unless explicitly allowlisted.
const allowedMarked = new Set([0x09, 0x0a, 0x200d, 0xfe0e, 0xfe0f]);
for (const cp of [0x00, 0x0d, 0x7f, 0x85, 0x00ad, 0x034f, 0x180b, 0x180e, 0x200b, 0x2028, 0x2065,
                  0xfe00, 0xfeff, 0xfff0, 0x13430, 0x1bca0, 0x1d173, 0xe0000, 0xe0080, 0xe0100, 0xe01f0, 0xe0fff]) {
  const ch = String.fromCodePoint(cp);
  assert.equal(copy("a" + ch + "b"), "ab", "expected strip for U+" + cp.toString(16));
}
assert.equal(copy("a\x1b[31mb"), "ab");
assert.equal(copy("a\x9b31mb"), "ab");
assert.equal(copy("\x1b"), "");
assert.equal(copy("\x9b"), "");
assert.equal(copy("a\ud800b"), "ab");
for (let cp = 0; cp <= 0x10ffff; cp++) {
  if (cp >= 0xd800 && cp <= 0xdfff) continue;
  const ch = String.fromCodePoint(cp);
  if (sanitize(ch) !== ch && !allowedMarked.has(cp)) {
    assert.equal(copy(ch), "", "display-marked U+" + cp.toString(16) + " leaked through copy()");
  }
}

// Visible UTF-8, Makefile tabs, newlines, U+FE0E/U+FE0F presentation selectors, and emoji ZWJ stay intact.
const makefile = "all:\n\tcc x.c";
assert.equal(copy(makefile), makefile);
const visibleUtf8 = "caf\u00e9 \u4e2d\u6587";
assert.equal(copy(visibleUtf8), visibleUtf8);
const textSel = "\u2764\ufe0e";
assert.equal(copy(textSel), textSel);
const family = "\u{1f468}\u200d\u{1f469}\u200d\u{1f467}\u200d\u{1f466}";
const flag = "\u{1f3f3}\ufe0f\u200d\u{1f308}";
assert.equal(copy(family + flag), family + flag);
"""
        with tempfile.TemporaryDirectory() as tmp:
            cwd = pathlib.Path(tmp)
            (cwd / "render.mjs").write_bytes(js.encode("ascii"))
            (cwd / "check.mjs").write_bytes(script.encode("ascii"))
            done = subprocess.run([node, "check.mjs"], cwd=str(cwd), capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
