"""Regression checks for transcript reuse, workspace rendering and Stop accessibility."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from recursion_core.daemon.evidence_ui_harness import UI_STAGE_CAPS
from recursion_core.gui.workspace_assets import APP_JS
from recursion_core.gui.workspace_render import RENDER_JS
from recursion_core.gui.workspace_views import VIEWS_JS

DESKTOP = Path(__file__).resolve().parents[4] / "desktop"

WORKSPACE_DOM = r"""
class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.parentElement = {}; this.listeners = new Map(); }
  append(...kids) { this.children.push(...kids); }
  replaceChildren(...kids) { this.children = kids; }
  get firstChild() { return this.children[0] ?? null; }
  set textContent(value) { this.replaceChildren(String(value)); }
  get textContent() { return this.children.map(k => k.textContent ?? k).join(""); }
  setAttribute(name, value) { this[name] = value; }
  addEventListener(type, fn) { this.listeners.set(type, fn); }
  click() { return this.listeners.get("click")(); }
}
const elements = Object.create(null);
globalThis.Node = Element;
globalThis.document = {
  createElement: tag => new Element(tag),
  createTextNode: text => String(text),
  getElementById: id => elements[id] ??= new Element("div"),
};
"""

TRANSCRIPT_DOM = r"""
import { fakeDocument, FakeElement } from "./tests/js/support.mjs";
import { renderTranscript } from "./ui/js/views.js";

class LiveList extends FakeElement {
  get children() { return this.childNodes; }
  removeChild(node) {
    const i = this.children.indexOf(node);
    assert.ok(i >= 0);
    return this.children.splice(i, 1)[0];
  }
  insertBefore(node, ref) {
    const old = this.children.indexOf(node);
    if (old >= 0) this.children.splice(old, 1);
    const i = ref === null ? this.children.length : this.children.indexOf(ref);
    assert.ok(i >= 0);
    this.children.splice(i, 0, node);
    return node;
  }
  appendChild(node) {
    if (node.nodeType === 11) this.children.push(...node.childNodes.splice(0));
    else this.insertBefore(node, null);
    return node;
  }
  replaceChildren() { assert.fail("live transcript replaced wholesale"); }
}
const doc = { ...fakeDocument,
  createDocumentFragment: () => Object.assign(new FakeElement("fragment"), {nodeType: 11}) };
"""


class UiRegressionTests(unittest.TestCase):
    def _node(self, script, *, workspace=False):
        with self.subTest(runtime="node"):
            node = shutil.which("node")
            if node is None:
                self.skipTest("Node.js unavailable")
            cwd = DESKTOP
            if workspace:
                cwd = Path(self.enterContext(tempfile.TemporaryDirectory()))
                # Leave out browser startup and the server-only views re-export.
                body, marker, _ = APP_JS.partition("\nif (document.readyState")
                self.assertTrue(marker)
                body += "\nexport { S, renderLineage, lineageChildren, assistantMsg, paint };\n"
                (cwd / "app.mjs").write_bytes(body.encode("ascii"))
                (cwd / "render.mjs").write_bytes(RENDER_JS.encode("ascii"))
                script = WORKSPACE_DOM + script
            result = subprocess.run(
                [node, "--input-type=module", "-", str(DESKTOP)], cwd=cwd,
                input='import assert from "node:assert/strict";\n' + script,
                capture_output=True, encoding="utf-8", timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_b01_b02_transcript_sliding_window_reuse_and_memoization(self):
        raw = (DESKTOP / "ui/js/views.js").read_bytes()
        self.assertEqual(raw, VIEWS_JS.encode("ascii"))
        self.assertNotIn(b"\r", raw)
        self.assertTrue(raw.endswith(b"\n"))
        self._node(TRANSCRIPT_DOM + r"""
import { renderRuns, renderSessions } from "./ui/js/views.js";
import { OutputSanitizer } from "./ui/js/sanitize.js";
const calls = [], feed = OutputSanitizer.prototype.feed;
OutputSanitizer.prototype.feed = function(text) {
  calls.push(text);
  return feed.call(this, text);
};
for (const size of [200, 201, 1000]) {
  for (const clone of [false, true]) {
    // Only LiveList implements DocumentFragment insertion.
    const owner = size === 1000 ? doc : fakeDocument;
    const list = size === 1000 ? new LiveList("ol") : owner.createElement("ol");
    const source = size + "-" + clone;
    const lines = Array.from({length: size + 1}, (_, seq) => ({seq, source, text: source + ":" + seq}));
    const draw = rows => {
      calls.length = 0;
      renderTranscript(owner, list, {lines: clone ? rows.map(line => ({...line})) : rows});
      assert.equal(list.children.length, size);
    };
    const first = lines.slice(0, size);
    draw(first);
    draw(first);
    assert.deepEqual(calls, [], source);
    const before = [...list.children];
    draw(lines.slice(1));
    // Only the new row's sequence, source and text may reach the sanitizer.
    assert.deepEqual(calls.sort(), [String(size), source, lines[size].text].sort(), source);
    const after = list.children;
    assert.equal(after.filter((row, i) => row === before[i + 1]).length, size - 1, source);
    assert.ok(!before.includes(after.at(-1)));
    assert.equal(after.at(-1).children.at(-1).textContent, lines[size].text);
  }
}
const single = {lines: [{seq: 1, source: "private", text: "one window"}]};
const firstList = doc.createElement("ol");
renderTranscript(doc, firstList, single);
for (const list of [doc.createElement("ol"), firstList]) {
  if (list === firstList) renderTranscript(doc, list, {lines: []});
  calls.length = 0;
  renderTranscript(doc, list, single);
  assert.deepEqual(calls, ["1", "private", "one window"], "no reuse across lists or after emptying");
}
const box = doc.createElement("div"), line = {seq: 1, text: {toString: 1}};
for (const value of [1, 2]) {
  line.text.toString = value;
  renderTranscript(doc, box, {lines: [line]});
  assert.equal(box.children[0].children.at(-1).textContent, "{'toString': " + value + "}");
}
for (const [render, data] of [[renderRuns, {runs: [{}]}], [renderSessions, {sessions: [{}]}]]) {
  const table = doc.createElement("div");
  render(doc, table, data);
  const last = table.children[0].children[0].children.at(-1);
  assert.deepEqual([last.tagName, last.getAttribute("scope"), last.textContent], ["TH", "col", "Actions"]);
}
""")

    def test_transcript_duplicate_rotation_bounds_dom_edits_and_reuses_nodes(self):
        self._node(TRANSCRIPT_DOM + r"""
// Rotating ABAB... to BABA... requires one placement per pair in FIFO order.
// Add unused rows to check the combined removal and placement cutoff exactly.
for (const [pairs, unused, bulk] of [[32, 32, false], [32, 33, true], [2048, 0, true]]) {
  const list = new LiveList("ol");
  const rows = Array.from({length: pairs * 2}, (_, i) => ({text: i % 2 ? "B" : "A"}));
  renderTranscript(doc, list, {lines: [...Array(unused).fill({text: "unused"}), ...rows]});
  const before = list.children.slice(unused);
  let removals = 0, placements = 0, replacements = 0;
  list.removeChild = node => {
    assert.ok(!bulk, "removed a row before bulk replacement");
    removals++;
    return LiveList.prototype.removeChild.call(list, node);
  };
  list.insertBefore = (node, ref) => {
    assert.ok(!bulk, "placed a row before bulk replacement");
    placements++;
    return LiveList.prototype.insertBefore.call(list, node, ref);
  };
  list.replaceChildren = (...nodes) => {
    replacements++;
    list.childNodes = nodes;
  };
  const lines = [...rows.slice(1), rows[0]];
  assert.equal(renderTranscript(doc, list, {lines}), lines.length);
  assert.deepEqual([removals, placements, replacements], bulk ? [0, 0, 1] : [unused, pairs, 0]);
  assert.equal(list.children.length, lines.length);
  for (const [i, row] of list.children.entries()) {
    assert.equal(row, before[i ^ 1], "duplicate FIFO order at " + i);
    assert.equal(row.children.at(-1).textContent, lines[i].text);
  }
}
""")

    def test_bs01_workspace_sanitizer_all_sinks_and_fixture_parity(self):
        for source in (RENDER_JS, APP_JS):
            self.assertNotRegex(source, r"(?:inner|outer|insertAdjacent)HTML|document\s*\.\s*write"
                                        r"|\beval\s*\(|\bnew\s+Function\b")
        self._node(r"""
import { readFileSync } from "node:fs";
import * as render from "./render.mjs";
import * as app from "./app.mjs";

const {vectors} = JSON.parse(readFileSync(process.argv[2] + "/tests/fixtures/sanitize.json", "utf8"));
assert.ok(vectors.length >= 26);
for (const v of vectors) {
  assert.equal(render.sanitize(v.text), v.sanitize, v.name);
  assert.equal(render.field(v.text), v.field, v.name);
  const stream = new render.OutputSanitizer();
  const chunks = v.text.split("").map(unit => stream.feed(unit));
  assert.equal(chunks.join("") + stream.flush(), v.sanitize, v.name);
}

const text = "\x1b[31m\x1b]52;c;QQ==\x07\u202e";
for (const ui of [render, app]) {
  const prose = ui.h("div"), code = ui.h("div");
  ui.renderText(text, prose);
  ui.renderText("```js\n" + text + "\n```", code);
  assert.equal(prose.children[0].tag, "p");
  assert.equal(code.children[0].className, "code");
  const section = {tag: "section", children: [{tag: "p", text}]};
  const rect = [0, 0, 200, 20], painted = [];
  const ctx = {save(){}, restore(){}, beginPath(){}, rect(){}, clip(){}, fillText(s){ painted.push(s); }};
  ui.paintPlan({commands: [{kind: "text_run", rect, scissor: rect, text}]}, {getContext: () => ctx});
  const sinks = {
    prose, code, diff: ui.diffView("+" + text), tool: ui.toolCard({output: text}),
    trace: ui.traceCard({result: {detail: text}}),
    widgets: ui.widgetSet([{code: "ok", nodes: [section]}]), canvas: painted.join(""),
  };
  for (const [name, sink] of Object.entries(sinks)) {
    const shown = sink.textContent ?? sink;
    assert.doesNotMatch(shown, /[\x1b\x07\u202e]/, name);
    for (const label of ["CSI", "OSC 52", "U+202E"])
      assert.ok(shown.includes("\u27e6" + label + "\u27e7"), name + " missing " + label);
  }
}
""", workspace=True)

    def test_workspace_copy_buttons_preserve_code_and_emoji_and_strip_controls(self):
        self._node(r"""
import { assistantMsg, h, marker, paint, renderText } from "./app.mjs";

const writes = [];
Object.defineProperty(globalThis, "navigator", {value: {clipboard: {writeText: s => writes.push(s)}}});
globalThis.setTimeout = () => {}; // Keep the button's success label for assertions.

function buttons(root) {
  if (root.tag === "button") return [root];
  return root.children.filter(k => k instanceof Element).flatMap(buttons);
}
const patch = s => "--- a/Makefile\n+++ b/Makefile\n@@ -0,0 +1,2 @@\n+" + s.replaceAll("\n", "\n+");
async function check(raw, expected, visible) {
  const blocks = h("div");
  renderText(["```makefile", raw, "```", "```diff", patch(raw), "```"].join("\r\n"), blocks);
  const [code, diff] = blocks.children;
  assert.equal(code.className, "code");
  assert.equal(diff.className, "diff-set");
  const view = assistantMsg("engine");
  view.extra.querySelectorAll = () => [];
  view.extra.querySelector = () => null;
  paint(view, {run_id: "rA", state: "done", text: raw});
  for (const [shown, controls, label, copied] of [
    [code, code, "Copy", expected],
    [diff, diff, "Copy", patch(expected)],
    [view.content, view.foot, "Copy answer", expected],
  ]) {
    assert.doesNotMatch(shown.textContent, /[\x00-\x09\x0b-\x1f\x7f-\x9f\u200d\u202e\u2066\ufe0f]/);
    for (const token of visible) assert.ok(shown.textContent.includes(token), label + " missing " + token);
    const found = buttons(controls);
    assert.equal(found.length, 1);
    const [button] = found;
    assert.equal(button.textContent, label);
    await button.click();
    assert.equal(button.textContent, "Copied");
    assert.deepEqual(writes.splice(0), [copied], label);
  }
}

const makefile = "all:\n\tcc x.c";
await check(makefile, makefile, ["all:", "    cc x.c"]);
await check("all:\r\n\tcc x.c", makefile, ["all:", "    cc x.c"]);
const family = "\u{1f468}\u200d\u{1f469}\u200d\u{1f467}\u200d\u{1f466}";
const flag = "\u{1f3f3}\ufe0f\u200d\u{1f308}";
await check(family + flag, family + flag, [marker("U+200D"), marker("U+FE0F")]);
const unsafe = "\x1b[31mred\x1b[0m\x1b]52;c;QQ==\x07\x1b]8;;target\x1b\\link\x1b]8;;\x1b\\"
  + "\x9b1m\x9d52;hidden\x9c\x00\x07\x08\x7f\x80\u202e\u2066!";
await check(unsafe, "redlink!", ["CSI", "OSC 52", "OSC 8", "^@", "BEL", "BS", "DEL", "C1 80",
  "U+202E", "U+2066"].map(marker));
""", workspace=True)

    def test_clipboard_escape_states_unicode_and_length_cap(self):
        self._node(r"""
import { safeClipboardText as copy } from "./render.mjs";
for (const intro of ["\x1b]", "\x1bP", "\x1bX", "\x1b^", "\x1b_", "\x9d", "\x90", "\x98", "\x9e", "\x9f"]) {
  for (const end of ["\x1b\\", "\x9c", "\x18", "\x1a"]) {
    assert.equal(copy("a" + intro + "hidden" + end + "b"), "ab");
  }
  assert.equal(copy("a" + intro + "unfinished"), "a");
}
assert.equal(copy("a\x1b7\x1b(B\x1b[1\x1b[2mb\x1bPdata\x1b[mc"), "abc");
assert.equal(copy("a\x1bP" + "x".repeat(4096) + "zb"), "ab");
assert.equal(copy("a\tb\r\nc\rd\udc00\u00e9\u4e2d\ud800"), "a\tb\ncd\u00e9\u4e2d");
assert.equal(copy("a\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069b"), "ab");
""", workspace=True)

    def test_bs14_lineage_cycle_safety_root_dedup_and_depth_cap(self):
        self._node(r"""
import { S, renderLineage, lineageChildren } from "./app.mjs";
function check(path, count, notice = "") {
  S.lineage.clear();
  for (const [i, run_id] of path.entries()) {
    if (!i && run_id === path.at(-1)) continue; // The closing edge supplies this parent.
    // Preserve both incoming edges to "a" in the rooted cycle.
    S.lineage.set(S.lineage.has(run_id) ? "back-edge" : run_id, {run_id, parent_run_id: path[i - 1]});
  }
  renderLineage();
  let branch = document.getElementById("lineage-tree");
  for (const id of path.slice(0, count)) {
    assert.equal(branch.children.length, 1);
    const [label, children] = branch.children[0].children;
    assert.equal(label.children.at(-1).textContent, id);
    branch = children;
  }
  assert.equal(branch?.textContent ?? "", notice);
  assert.deepEqual(lineageChildren(path[0]).map(r => r.run_id), [...new Set(path)].slice(1));
}
check(["rA", "rA"], 1, "Cycle detected: rA (truncated)");
check(["rA", "rB", "rA"], 2, "Cycle detected: rA (truncated)");
check(["root", "a", "b", "c", "a"], 4, "Cycle detected: a (truncated)");
check(["root", "c1", "c2"], 3);
// Depth zero is the root, so 65 rows cover depths 0 through 64.
check(Array.from({length: 120}, (_, i) => "r" + i), 65, "Lineage depth limit reached (truncated)");
""", workspace=True)

    def test_b14_wcag22_stage_cap_css_and_stop_dialog_focus(self):
        self.assertIs(UI_STAGE_CAPS["UI_A11Y_WCAG22"], True)
        self.assertIs(UI_STAGE_CAPS["CHECK4_darwin_daemon"], False)
        self.assertIs(UI_STAGE_CAPS["TUI_win32_conpty_driver"], False)
        css = (DESKTOP / "ui/style.css").read_text(encoding="utf-8")
        for rule in ("scroll-padding-bottom: 15rem", "min-width: 32px", "min-height: 32px",
                     "scroll-margin-bottom: 15rem", ":focus-visible"):
            self.assertIn(rule, css)
        self._node(r"""
import { FakeElement, windowDocument } from "./tests/js/support.mjs";
import { makeActions } from "./ui/js/actions.js";
import { replayTransport } from "./ui/js/transport.js";
globalThis.document = windowDocument();
const {startWindow} = await import("./ui/js/app.js");
const doc = windowDocument(), get = doc.getElementById;
FakeElement.prototype.focus = function() { doc.activeElement = this; };
doc.addEventListener = doc.root.addEventListener.bind(doc.root);
const transport = replayTransport([
  {method: "run.list", params: {}, answer: {code: "ok", runs: [{run_id: "rA"}]}},
  {method: "session.list", params: {state: "live"}, answer: {code: "ok", sessions: [{session_id: "ses-a"}]}},
  {method: "run.stop", params: {run_id: "rA"}, answer: {code: "ok"}},
  {method: "session.stop", params: {command_id: "desktop-test.1", session_id: "ses-a", scope: "self"},
    answer: {code: "ok"}},
]);
await startWindow(doc, transport, makeActions(() => "desktop-test.1"));
const runs = doc.querySelectorAll("nav button").find(b => b.dataset.view === "runs");
const sessions = doc.querySelectorAll("nav button").find(b => b.dataset.view === "sessions");
async function openStop(id) {
  const [opener] = get(id).find(n => n.tagName === "BUTTON" && n.textContent === "Stop");
  assert.ok(doc.isShown(opener));
  opener.focus();
  await opener.click();
  assert.equal(get("stop-confirm").hidden, false);
  assert.equal(doc.activeElement, get("stop-confirm-no"));
  return opener;
}
for (const id of ["runs-table", "sessions-list"]) {
  if (id === "sessions-list") await sessions.click();
  const opener = await openStop(id);
  for (const handler of doc.root.listeners.get("keydown")) await handler({key: "Escape"});
  assert.equal(get("stop-confirm").hidden, true);
  assert.equal(doc.activeElement, opener);
}
const hidden = await openStop("sessions-list");
await runs.click();
assert.ok(!doc.isShown(hidden));
await get("stop-confirm-no").click();
assert.equal(doc.activeElement, get("runs-refresh"));
assert.deepEqual(transport.calls.filter(c => ["run.stop", "session.stop"].includes(c.method)), []);

for (const [id, target] of [["runs-table", get("runs-refresh")], ["sessions-list", sessions]]) {
  if (id === "sessions-list") await sessions.click();
  const detached = await openStop(id);
  await target.click(); // Refresh replaces the table while confirmation is open.
  assert.ok(!doc.root.walk().includes(detached));
  detached.isConnected = false;
  await get("stop-confirm-no").click();
  assert.equal(doc.activeElement, target);

  const connected = await openStop(id);
  await get("stop-confirm-yes").click();
  assert.equal(get("stop-confirm").hidden, true);
  assert.equal(doc.activeElement, target);
  assert.ok(doc.isShown(target));
  assert.ok(!get(id).walk().includes(target));
  await target.click();
  assert.ok(!doc.root.walk().includes(connected));
  assert.equal(doc.activeElement, target);
}
assert.deepEqual(transport.calls.filter(c => c.method.endsWith(".stop")).map(c => c.method),
  ["run.stop", "session.stop"]);
""")
