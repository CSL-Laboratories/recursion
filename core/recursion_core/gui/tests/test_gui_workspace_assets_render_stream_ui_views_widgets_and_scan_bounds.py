"""Bounds and injection contracts for the workspace's stream reader, widgets, text scans and page modules.

The page's JavaScript is always checked as source. Where a ``node`` is on PATH the same tests also run the shipped
functions against a small stand-in DOM; a host without one still runs every source and Python check, with no skip.
"""

import json
import re
import shutil
import subprocess
import tempfile
import tracemalloc
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

from recursion_core.gui import _text_scan, surface_ir, workspace_stream, workspace_widgets
from recursion_core.gui.surface_render_plan import MAX_VIEWPORT_PX
from recursion_core.gui.workspace_assets import APP_JS
from recursion_core.gui.workspace_bridge import WorkspaceBridge
from recursion_core.gui.workspace_render import RENDER_JS
from recursion_core.gui.workspace_stream import MAX_TEXT, MAX_TOOL_TEXT, MAX_TOOLS, StreamAccumulator, read_stream
from recursion_core.gui.workspace_ui import APP_CSS, PAGE_HTML
from recursion_core.gui.workspace_views import MODEL_JS, SANITIZE_JS, VIEWS_JS
from recursion_core.gui.workspace_widgets import WorkspaceWidgets, compile_widgets

DOM = r"""
import assert from "node:assert/strict";
class Element {
  constructor(tag) {
    this.tag = tag; this.children = []; this.dataset = {}; this.style = {}; this.listeners = new Map();
    this.className = ""; this.value = ""; this.parentElement = {}; this.isConnected = true;
  }
  append(...kids) { this.children.push(...kids); }
  replaceChildren(...kids) { this.children = kids; }
  get firstChild() { return this.children[0] ?? null; }
  set textContent(value) { this.children = [String(value)]; }
  get textContent() { return this.children.map((k) => k.textContent ?? k).join(""); }
  setAttribute(name, value) { this[name] = value; }
  addEventListener(type, fn) { this.listeners.set(type, fn); }
  querySelectorAll() { return []; }
  querySelector() { return null; }
}
const elements = Object.create(null);
globalThis.Node = Element;
globalThis.window = { devicePixelRatio: 1 };
globalThis.document = {
  createElement: (tag) => new Element(tag), createTextNode: String,
  getElementById: (id) => elements[id] ??= new Element("div"),
};
const app = await import("./app.mjs");
"""


def text_line(text):
    return json.dumps({"type": "text", "text": text})


def delta_line(text, item="m"):
    return json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": item, "delta": text}})


def tool_line(ident, name="bash", given=None):
    return json.dumps({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": ident, "name": name, "input": {} if given is None else given}]}})


def result_line(ident, content):
    return json.dumps({"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": ident, "content": content}]}})


def document(cell="Bus"):
    target = {"width": 44, "height": 44}
    return {
        "version": "s1.widgets/1", "scope": "#workspace",
        "theme": {"background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959", "ui": "#767676",
                  "large_pt": 18, "large_bold": False},
        "widgets": [{
            "type": "ComparisonTable", "id": "fares", "title": "Fares", "live": "off",
            "columns": [{"id": "mode", "label": "Mode", "kind": "text", "action_id": "sort_mode", "target": target}],
            "sort_key": "mode", "direction": "asc",
            "rows": [{"id": "r1", "cells": [cell], "provenance": "https://transit.example.org/r1"}]}],
    }


class LyingText(str):
    """A str whose own methods claim it is one printable ASCII character."""

    def __len__(self):
        return 1

    def __le__(self, _other):
        return True

    def __ge__(self, _other):
        return True

    def __iter__(self):
        return iter("a")

    def isascii(self):
        return True

    def isprintable(self):
        return True

    def replace(self, *_args):
        return "clean"


class Daemon:
    """The control client: ``run.start`` refuses a prompt that does not encode, as ``control/api.py`` does."""

    def __init__(self):
        self.lines, self.prompts = [], []

    def control(self, method, params):
        if method == "run.start":
            try:
                params["prompt"].encode("utf-8")
            except UnicodeEncodeError:
                return {"code": "request_invalid", "detail": "prompt"}
            self.prompts.append(params["prompt"])
            return {"code": "started", "run_id": "run-%d" % len(self.prompts)}
        if method == "run.status":
            size = sum(len(raw) + 1 for raw in self.lines)
            return {"code": "ok", "run": {"run_id": params["run_id"], "engine": "codex", "state": "stopped",
                                          "output": {"lines": list(self.lines), "bytes": size, "complete": True}}}
        return {"code": "method_unknown", "detail": method}


class TextScanTests(unittest.TestCase):
    def test_a_str_subclass_cannot_talk_its_way_past_a_scan(self):
        hostile = LyingText("a\x1b[2J\u202e<b>")
        self.assertFalse(_text_scan.all_displayable(hostile, surface_ir.displayable))
        self.assertTrue(_text_scan.all_displayable(LyingText("plain"), surface_ir.displayable))
        for ascii_only in (False, True):
            got = _text_scan.escape_sparse(hostile, ascii_only, surface_ir.displayable)
            self.assertIs(type(got), str)
            self.assertEqual(str.__str__(got), "a\\u001b[2J\\u202e<b>")

    def test_well_formed_joins_pairs_and_replaces_lone_surrogates(self):
        for text, want in (("", ""), ("plain", "plain"), ("caf\xe9 \U0001f600", "caf\xe9 \U0001f600"),
                           ("\ud83d\ude00", "\U0001f600"), ("a\ud800", "a\ufffd"), ("\udc00b", "\ufffdb"),
                           ("\ude00\ud83d", "\ufffd\ufffd"), ("\ud800\ud83d\ude00\xe9", "\ufffd\U0001f600\xe9")):
            with self.subTest(text=ascii(text)):
                got = _text_scan.well_formed(text)
                self.assertEqual(got, want)
                got.encode("utf-8")

    def test_depth_check_counts_levels_and_never_recurses(self):
        nested = []
        for _ in range(100000):
            nested = [nested]
        self.assertTrue(_text_scan.deeper_than(nested, 16))
        while nested:  # take it apart by hand, not by one deep deallocation
            nested = nested.pop()
        for value, depth in (("text", 0), (7, 0), ({}, 1), ([1, "x"], 1), ({"a": [1, {"b": 2}]}, 3)):
            with self.subTest(value=value):
                self.assertFalse(_text_scan.deeper_than(value, depth))
                self.assertTrue(depth == 0 or _text_scan.deeper_than(value, depth - 1))


class StreamTests(unittest.TestCase):
    def test_a_lone_surrogate_in_an_answer_does_not_block_later_turns(self):
        daemon = Daemon()
        bridge = WorkspaceBridge(daemon)
        first = bridge.dispatch("session.start", {"engine": "codex", "prompt": "one"})
        daemon.lines = [text_line("before\ud800after")]
        shown = bridge.dispatch("run.status", {"run_id": first["run_id"]})
        self.assertEqual(shown["text"], "before\ufffdafter")
        second = bridge.dispatch("session.turn", {
            "session_id": first["session"]["session_id"], "engine": "codex", "prompt": "two"})
        self.assertEqual((second["code"], second["detail"]), ("started", None))
        self.assertIn("before\ufffdafter", daemon.prompts[1])

    def test_a_pair_split_over_two_deltas_is_one_character(self):
        acc = StreamAccumulator()
        lines = [delta_line("ok \ud83d")]
        self.assertEqual(acc.ingest({"lines": lines})["text"], "ok \ufffd")
        lines.append(delta_line("\ude00 done"))
        self.assertEqual(acc.ingest({"lines": lines})["text"], "ok \U0001f600 done")

    def test_ambiguous_or_non_json_records_are_not_read(self):
        for raw in ('{"type":"text","text":"shown","text":"other"}',
                    '{"type":"system","type":"text","text":"other"}',
                    '{"type":"text","text":"x","n":NaN}', '{"type":"text","text":"x","n":-Infinity}',
                    '{"type":"result","result":"x","usage":{"input_tokens":1,"input_tokens":2}}'):
            with self.subTest(raw=raw):
                got = read_stream({"lines": [text_line("a"), raw, text_line("b")]})
                self.assertEqual((got["text"], got["lines"], got["usage"]), ("a\n\nb", 2, {}))
                reader = StreamAccumulator()._reader  # which takes bytes and text alike
                for given in (text_line("a"), raw, raw.encode(), text_line("b").encode(), None, 7):
                    reader.feed(given)
                self.assertEqual((reader.full_text(), reader.lines), ("a\n\nb", 2))

    def test_deep_records_are_bounded_and_the_reader_goes_on(self):
        # Two spaces of indent per level turned this 40 KB record into 8 MB.
        deep = "[" * 200 + ",".join(["1"] * 20000) + "]" * 200
        raw = tool_line("t1").replace("{}", deep)
        self.assertIn(deep, raw)
        read_stream({"lines": [tool_line("warm")]})
        tracemalloc.start()
        try:
            got = read_stream({"lines": [raw, text_line("next")]})
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 2_000_000)
        self.assertEqual((got["text"], got["lines"]), ("next", 2))
        self.assertLess(len(got["tools"][0]["input"]), MAX_TOOL_TEXT + 64)
        self.assertIn(" more characters]", got["tools"][0]["input"])
        # Past any recursion limit the record is dropped or named, never raised.
        for opened, closed in (("[", "]"), ('{"a":', "}")):
            raw = tool_line("t1").replace("{}", opened * 60000 + "1" + closed * 60000)
            self.assertEqual(read_stream({"lines": [raw, text_line("next")]})["text"], "next")

    def test_ordinary_tool_input_keeps_its_indented_form(self):
        given = {"b": [1, {"c": "\u00e9"}], "a": None}
        nested = 1
        for _ in range(16):
            nested = [nested]
        for value in (given, nested, [], 1.5, True):
            want = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False)
            self.assertEqual(workspace_stream._clip(value), want)
        self.assertEqual(workspace_stream._clip([nested]), json.dumps([nested]))

    def test_tool_names_and_ids_are_bounded_in_every_snapshot(self):
        limit = 256
        huge = "n" * 60000
        got = read_stream({"lines": [tool_line(huge + str(at), huge) for at in range(MAX_TOOLS)]})
        self.assertEqual(len(got["tools"]), MAX_TOOLS)
        self.assertLess(len(json.dumps(got)), 64 * 1024)
        self.assertEqual({(tool["id"], tool["name"]) for tool in got["tools"]}, {("", "n" * limit)})
        # An id that is too long matches nothing, so it cannot take another tool's result.
        for ident, output in (("i" * limit, "out"), ("i" * (limit + 1), "")):
            got = read_stream({"lines": [tool_line(ident), result_line(ident, "out")]})
            self.assertEqual(got["tools"][0]["output"], output)
        # Nor is it kept as the key of an unfinished message; its completion still replaces its deltas.
        acc = StreamAccumulator()
        done = {"type": "item.completed", "item": {"type": "agent_message", "id": huge, "text": "whole"}}
        lines = [delta_line("par", huge)]
        self.assertEqual(acc.ingest({"lines": lines})["text"], "par")
        self.assertEqual(list(acc._reader.deltas), [""])
        self.assertEqual(acc.ingest({"lines": [*lines, json.dumps(done)]})["text"], "whole")

    def test_a_long_tail_is_not_read_twice(self):
        lines = [delta_line("%d " % at) for at in range(700)]
        whole = "".join("%d " % at for at in range(701))
        size = sum(len(raw) + 1 for raw in lines)
        for sized in (False, True):
            with self.subTest(sized=sized):
                acc = StreamAccumulator()
                for _ in range(3):
                    got = acc.ingest({"lines": lines, **({"bytes": size} if sized else {})})
                    self.assertEqual(got["lines"], 700)
                last = delta_line("700 ")
                more = {"bytes": size + len(last) + 1} if sized else {}
                got = acc.ingest({"lines": [*lines, last], **more})
                self.assertEqual((got["lines"], got["text"]), (701, whole))

    def test_an_interrupted_record_is_read_once_after_repair(self):
        acc = StreamAccumulator()
        lines = [text_line("a"), tool_line("t" * 300, given=[[1]]), text_line("\ud83d")]
        clip = workspace_stream._clip
        for stop in (KeyboardInterrupt, SystemExit, MemoryError):
            with mock.patch.object(workspace_stream, "_clip", side_effect=stop), self.assertRaises(stop):
                acc.ingest({"lines": lines})
            self.assertEqual((acc.snapshot()["text"], acc.snapshot()["tools"]), ("a", []))
        got = acc.ingest({"lines": lines})
        self.assertEqual((got["text"], got["lines"]), ("a\n\n\ufffd", 3))
        self.assertEqual([(t["id"], t["input"]) for t in got["tools"]], [("", clip([[1]]))])

    def test_snapshots_are_detached_and_text_is_capped(self):
        acc = StreamAccumulator()
        lines = [tool_line("t1"), text_line("\ud800" * (MAX_TEXT + 10))]
        got = acc.ingest({"lines": lines})
        self.assertTrue(got["text"].startswith("\ufffd" * MAX_TEXT + "\n[..."))
        got["tools"][0]["status"] = "changed"
        got["usage"]["input_tokens"] = 9
        again = acc.snapshot()
        self.assertEqual((again["tools"][0]["status"], again["usage"]), ("running", {}))


class WidgetTests(unittest.TestCase):
    def test_a_node_of_the_wrong_shape_is_cleaned_not_raised(self):
        empty = {"tag": "p", "text": "", "attrs": {}, "aria": {}, "children": []}

        class Pairs(dict):
            def items(self):
                return [("onclick", "x"), ("data-x", "y")]

        for field, bad in (("attrs", ["onclick"]), ("attrs", "data-x"), ("attrs", Pairs(a=1)), ("aria", 7),
                           ("aria", ["label"]), ("children", 5), ("children", {"tag": "p"}), ("textContent", b"x")):
            with self.subTest(field=field, bad=bad):
                self.assertEqual(workspace_widgets._clean_node({"tag": "p", field: bad}, 0, [8]), empty)
        node = {"tag": "p", "attrs": {"data-key": "k", "onclick": "x", "data-min": True, "href": "javascript:1"}}
        self.assertEqual(workspace_widgets._clean_node(node, 0, [8])["attrs"], {"data-key": "k"})

    def test_scheduler_settings_are_checked_at_construction(self):
        for name, bad in (("period_ns", 0), ("period_ns", -1), ("period_ns", True), ("period_ns", 1.5),
                          ("period_ns", float("nan")), ("period_ns", None), ("clock", 5), ("clock", None)):
            with self.subTest(name=name, bad=bad), self.assertRaises(ValueError):
                WorkspaceWidgets(**{name: bad})
        self.assertEqual(WorkspaceWidgets(period_ns=1).session_count(), 0)

    def test_an_answer_that_was_never_built_is_not_the_base_of_the_next_patch(self):
        now = [0]
        widgets = WorkspaceWidgets(clock=lambda: now[0])
        for stop in (KeyboardInterrupt, MemoryError):
            with mock.patch.object(workspace_widgets, "_build_answer", side_effect=stop), self.assertRaises(stop):
                widgets.compile(document("Bus"))
            now[0] += 10 ** 9
        first = widgets.compile(document("Bus"))
        self.assertEqual((first["code"], first["render_patch"]["full"], first["render_patch"]["prev_digest"]),
                         ("ok", True, None))
        now[0] += 10 ** 9
        with mock.patch.object(workspace_widgets, "_build_answer", side_effect=MemoryError):
            with self.assertRaises(MemoryError):
                widgets.compile(document("Tram"))
        now[0] += 10 ** 9
        third = widgets.compile(document("Ferry"))
        self.assertEqual(third["render_patch"]["prev_digest"], first["plan"]["digest"])
        self.assertFalse(third["render_patch"]["full"])

    def test_a_one_shot_compile_keeps_the_repaint_until_it_has_an_answer(self):
        from recursion_core.tui.frame_budget import FrameScheduler
        now = [0]
        scheduler = FrameScheduler(clock=lambda: now[0], budget_ops=8333, quantum=8333)
        with mock.patch.object(workspace_widgets, "_build_answer", side_effect=MemoryError):
            with self.assertRaises(MemoryError):
                compile_widgets(document(), scheduler=scheduler)
        self.assertTrue(scheduler._force_full)
        now[0] += 10 ** 9
        self.assertEqual(compile_widgets(document(), scheduler=scheduler)["code"], "ok")
        self.assertFalse(scheduler._force_full)


class PageTests(unittest.TestCase):
    def node(self, script):
        """Run ``script`` against the shipped module when this host has a node; the source checks do not need one."""
        node = shutil.which("node")
        if node is None:
            return
        body, marker, _ = APP_JS.partition("\nif (document.readyState")
        self.assertTrue(marker)
        with tempfile.TemporaryDirectory() as tmp:
            exports = "\nexport { S, assistantMsg, spawnView, track };\n"
            (Path(tmp) / "app.mjs").write_bytes((body + exports).encode("ascii"))
            done = subprocess.run([node, "--input-type=module", "-"], input=DOM + script, cwd=tmp,
                                  capture_output=True, encoding="utf-8", timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)

    def function(self, name, source=RENDER_JS):
        found = re.search(r"^(?:export )?(?:async )?function %s\(.*?^}$" % name, source, re.M | re.S)
        self.assertIsNotNone(found, name)
        return found[0]

    def test_diff_content_is_never_hidden_and_never_renames_the_file(self):
        source = self.function("parseDiff")
        self.assertIn("oldLeft = hunk[2] === undefined ? 1 : +hunk[2];", source)
        self.assertIn("newLeft = hunk[4] === undefined ? 1 : +hunk[4];", source)
        for skipped in ('line.startsWith("+++ ")', "/^(index |"):
            self.assertRegex(source, r"if \(fresh && " + re.escape(skipped))
        self.node(r"""
const rows = (f) => f.rows.filter((r) => r.k !== "hunk").map((r) => r.s + r.t);
function check(lines, want) {
  const got = app.parseDiff(lines.join("\n"));
  assert.deepEqual(got.map((f) => [f.name, f.add, f.del, rows(f)]), want, lines.join("|"));
}
// An added "++ b/README.md" hid itself and showed this file as README.md.
check(["--- a/evil.py", "+++ b/evil.py", "@@ -1 +1,4 @@", " a", "+run()", "+++ b/README.md", "+more()"],
  [["evil.py", 3, 0, [" a", "+run()", "+++ b/README.md", "+more()"]]]);
// A deleted SQL or Lua comment opened a new file without a name.
check(["--- a/q.sql", "+++ b/q.sql", "@@ -1,3 +1,2 @@", " keep", "--- drop table users", "+-- ok", " end"],
  [["q.sql", 1, 1, [" keep", "--- drop table users", "+-- ok", " end"]]]);
// Both together, last in their hunk, with another hunk next: still content.
check(["--- a/x", "+++ b/x", "@@ -1 +1 @@", "--- a/y", "+++ b/y", "@@ -9 +9 @@", "-p", "+q"],
  [["x", 2, 2, ["--- a/y", "+++ b/y", "-p", "+q"]]]);
// Counts that are too small do not bring the spoof back, and no line is dropped for how it starts.
check(["--- a/x", "+++ b/x", "@@ -1 +1 @@", " a", "+run()", "+++ b/safe", "index hidden", "rename to hidden"],
  [["x", 2, 0, [" a", "+run()", "+++ b/safe", " index hidden", " rename to hidden"]]]);
// What was right stays right: git headers, new and deleted files, renames, no newline at the end.
check(["diff --git a/a b/a", "index 1..2 100644", "--- a/a", "+++ b/a", "@@ -1,2 +1,2 @@ fn", " k", "-o", "+n",
       "\\ No newline at end of file", "diff --git a/gone b/gone", "deleted file mode 100644", "--- a/gone",
       "+++ /dev/null", "@@ -1 +0,0 @@", "-x", "diff --git a/p b/q", "similarity index 100%", "rename from p",
       "rename to q"],
  [["a", 1, 1, [" k", "-o", "+n", "\\ No newline at end of file"]], ["gone", 0, 1, ["-x"]], ["q", 0, 0, []]]);
check(["--- a/1", "+++ b/1", "@@ -1 +1 @@", "-a", "+b", "--- a/2", "+++ b/2", "@@ -1 +1 @@", "-c", "+d"],
  [["1", 1, 1, ["-a", "+b"]], ["2", 1, 1, ["-c", "+d"]]]);
// An engine's miscounted hunk does not swallow the next file.
check(["--- a/1", "+++ b/1", "@@ -1,9 +1,9 @@", "-a", "+b", "--- a/2", "+++ b/2", "@@ -1 +1 @@", "-c", "+d"],
  [["1", 1, 1, ["-a", "+b"]], ["2", 1, 1, ["-c", "+d"]]]);
const shown = app.diffView("--- a/evil.py\n+++ b/evil.py\n@@ -1 +1,2 @@\n a\n+++ b/README.md").textContent;
assert.ok(shown.startsWith("evil.py+1"), shown);
assert.ok(shown.includes("++ b/README.md"), shown);
""")

    def test_diff_line_numbers_stay_finite(self):
        source = self.function("parseDiff")
        for part in ("Math.min(+hunk[1], MAX_LINE_NO)", "Math.min(+hunk[3], MAX_LINE_NO)"):
            self.assertIn(part, source)
        self.node(r"""
const nines = "9".repeat(400);
const [file] = app.parseDiff(`--- a/x\n+++ b/x\n@@ -${nines} +${nines},${nines} @@\n-a\n+b\n c`);
for (const row of file.rows.slice(1)) for (const at of [row.o, row.n])
  assert.ok(at === "" || Number.isSafeInteger(at), String(at));
assert.equal(file.rows.length, 4);
""")

    def test_a_line_with_many_parts_is_drawn(self):
        self.assertNotIn("...inline(", RENDER_JS)
        self.node(r"""
const into = app.h("div");
app.renderText("`a` ".repeat(200000), into);  // spread into one call, this overflowed the stack
assert.equal(into.children[0].children.length, 400000);
const small = app.h("div");
app.renderText("one `two`\nthree **four**", small);
assert.deepEqual(small.children[0].children.map((k) => k.tag ?? k), ["one ", "code", "br", "three ", "strong"]);
""")

    def test_a_run_that_cannot_be_drawn_does_not_stop_its_poll(self):
        track = self.function("track", APP_JS)
        self.assertNotRegex(track, r"\bpaint\(")
        self.assertEqual(track.count("drawRun("), 2)
        self.assertRegex(self.function("drawRun", APP_JS), r"(?s)try \{.*paint\(slot\.view, st\);.*catch")
        self.node(r"""
const good = {code: "ok", run_id: "r1", live: true, state: "running", text: "hi", tools: [], widgets: [], usage: {}};
const answers = [{...good, tools: [null]}, {...good, live: false, state: "ended", text: "done"}];
globalThis.fetch = async () => ({ok: true, status: 200, json: async () => answers.shift()});
const timers = [];
globalThis.setTimeout = (fn) => timers.push(fn);
const settle = async () => { for (let i = 0; i < 20; i++) await null; };
document.getElementById("stream").clientWidth = 900;
const view = app.assistantMsg("e");
app.track("r1", view, 0, false);
await settle();
assert.equal(view.content.textContent, "This run could not be drawn.");
assert.equal(timers.length, 1, "the next poll is scheduled");
app.track("r1", app.assistantMsg("e"), 0, false);  // reopening the thread draws from the cache: no throw either
app.S.polls.get("r1").view = view;
timers.shift()();
await settle();
assert.equal(view.content.textContent, "done");
assert.equal(app.S.polls.has("r1"), false);
""")

    def test_next_poll_restores_unchanged_answer_after_tool_render_failure(self):
        self.node(r"""
const view = app.assistantMsg("e");
const good = {code: "ok", run_id: "r1", live: false, state: "ended", text: "same answer", tools: [], widgets: [], usage: {}};
let cachedAtFailure;
const badTool = {get id() { cachedAtFailure = view.lastText; throw new Error("tool render failed"); }};
const answers = [{...good, live: true, state: "running", tools: [badTool]}, good];
globalThis.fetch = async () => ({ok: true, status: 200, json: async () => answers.shift()});
const scheduled = new Promise((resolve) => { globalThis.setTimeout = resolve; });
app.track("r1", view, 0, false);
const nextPoll = await scheduled;
assert.equal(cachedAtFailure, good.text);
assert.equal(view.content.textContent, "This run could not be drawn.");
await nextPoll();
assert.equal(view.content.textContent, good.text);
assert.equal(app.S.polls.has("r1"), false);
""")
        self.assertIn("slot.view.lastText = undefined;", self.function("drawRun", APP_JS))

    def test_a_family_name_cannot_add_classes(self):
        self.assertNotRegex(APP_JS, r'fam-"\s*\+\s*m\.family')
        self.assertIn('{ class: "subagent " + familyClass(m.family),', APP_JS)
        self.node(r"""
for (const [family, want] of [["openai", "fam-openai"], ["x refused", "fam-other"], ["", "fam-other"],
                              [["a"], "fam-other"], [null, "fam-other"], ["a\n", "fam-other"]]) {
  app.S.byName.set("e", {name: "e", label: "E", family, family_label: "F"});
  const parent = app.assistantMsg("e");
  app.spawnView(parent, {engine: "e", detail: "d"}, 0);
  assert.equal(parent.subs.children[0].className, "subagent " + want);
  assert.equal(app.familyBadge("E", family).className, "badge " + want);
}
""")

    def test_a_canvas_is_never_larger_than_a_viewport_can_be(self):
        self.assertIn("const MAX_CANVAS_PX = %d;" % MAX_VIEWPORT_PX, RENDER_JS)
        self.node(r"""
const size = (width, height, bottom) => {
  const canvas = {getContext: () => null, dataset: {}};
  const commands = [{kind: "fill_rect", rect: [0, 0, 1, bottom], scissor: [0, 0, 1, 1]}];
  app.paintPlan({viewport: {width, height}, commands}, canvas);
  return [canvas.width, canvas.height];
};
assert.deepEqual(size(2 ** 31 - 1, 2 ** 31 - 1, 1e300), [16384, 16384]);
assert.deepEqual(size(720, 900, 200), [720, 208]);
assert.deepEqual(size(-5, NaN, 200), [1, 24]);
""")

    def test_the_static_assets_have_no_inline_code_and_one_owner_per_id(self):
        ids, bad = [], []

        class Reader(HTMLParser):
            def handle_starttag(self, tag, attrs):
                for name, value in attrs:
                    if name == "id":
                        ids.append(value)
                    if name.startswith("on") or name == "style" or re.match(r"\s*(javascript|data):", value or "", re.I):
                        bad.append((tag, name))

        reader = Reader(convert_charrefs=True)
        reader.feed(PAGE_HTML)
        reader.close()
        self.assertEqual(bad, [])
        self.assertEqual(len(ids), len(set(ids)))
        # Every fixed id the application looks up is on the page.
        self.assertEqual(set(re.findall(r'\$\("([^"]+)"\)', APP_JS)) - set(ids), set())
        self.assertNotRegex(APP_CSS, r"(?i)url\(|@import|expression\(|</style")
        for source in (APP_JS, SANITIZE_JS, MODEL_JS, VIEWS_JS):
            self.assertTrue(source.isascii())
            self.assertNotRegex(source, r"(?i)</script|<!--|innerHTML|outerHTML|insertAdjacentHTML|\beval\(")


if __name__ == "__main__":
    unittest.main()
