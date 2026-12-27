"""Hardening tests for GUI inventory, panels filtering, and workspace client async behavior."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from recursion_core.gui.client import READS
from recursion_core.gui.inventory import BARS, assess, project
from recursion_core.gui.panels import REFUSALS, filter_venue_rows, panel_registry
from recursion_core.gui.workspace_assets import APP_JS
from recursion_core.gui.workspace_render import RENDER_JS


class _UnhashableStr(str):
    __hash__ = None


class _EqualAnythingStr(str):
    def __eq__(self, other):
        return True

    __hash__ = str.__hash__


class _RaisingEqStr(str):
    def __eq__(self, other):
        raise RuntimeError("should not compare")


class InventoryHardeningTests(unittest.TestCase):
    def test_project_fails_closed_to_beta_for_non_mature_values(self) -> None:
        for bad in (None, "", "unknown", "MATURE", 1, _EqualAnythingStr("mature")):
            row = {"id": "r1", "maturity": bad, "failed_bars": [], "blocker": ""}
            with self.subTest(bad=repr(bad)):
                self.assertEqual(project(row, "gui"), "BETA")
                self.assertEqual(project(row, "cli"), "r1 maturity=beta blocker=-")
                self.assertEqual(project(row, "mcp")["maturity"], "beta")
        mature = {"id": "r2", "maturity": "mature", "failed_bars": [], "blocker": ""}
        self.assertEqual(project(mature, "gui"), "MATURE")
        self.assertEqual(project(mature, "cli"), "r2 maturity=mature blocker=-")
        self.assertEqual(project(mature, "mcp")["maturity"], "mature")

    def test_assess_requires_exact_str_for_maturity_claim(self) -> None:
        bars = {bar: {"pass": True, "evidence": "ok"} for bar in BARS}
        for claim in (_EqualAnythingStr("mature"), _RaisingEqStr("mature")):
            with self.subTest(claim=type(claim).__name__):
                row = assess({"id": "eng-1", "class": "engine", "engine": "codex", "maturity": claim, "bars": bars})
                self.assertEqual((row["maturity"], row["claim"]), ("beta", "missing_maturity"))


class PanelsHardeningTests(unittest.TestCase):
    def test_panel_registry_rejects_disagreeing_optional_values_and_subclass_keys(self) -> None:
        class SneakyOmitted(Mapping):
            def __init__(self) -> None:
                self._data = {"id": "p1", "title": "Panel", "reads": [READS[0]]}

            def __getitem__(self, key):
                return self._data[key]

            def __iter__(self):
                return iter(self._data)

            def __len__(self):
                return len(self._data)

            def get(self, key, default=None):
                if key == "venue":
                    return "paper"
                return self._data.get(key, default)

        class SneakyDeclared(SneakyOmitted):
            def __init__(self) -> None:
                super().__init__()
                self._data["venue"] = "paper"

            def get(self, key, default=None):
                if key == "venue":
                    return default
                return self._data.get(key, default)

        for bad in (SneakyOmitted(), SneakyDeclared()):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError) as caught:
                    panel_registry([bad])
                self.assertEqual(caught.exception.args, (REFUSALS[0],))

        with self.assertRaises(ValueError) as caught:
            panel_registry([{_EqualAnythingStr("id"): "p1", "title": "Panel", "reads": [READS[0]]}])
        self.assertEqual(caught.exception.args, (REFUSALS[0],))

    def test_filter_venue_rows_rejects_str_subclasses_and_mutating_mappings(self) -> None:
        payload = {"result": {"rows": [{"venue": "paper", "symbol": "OK"}]}}
        self.assertEqual(filter_venue_rows(payload, _UnhashableStr("paper")), ({}, True))
        self.assertEqual(filter_venue_rows(payload, _EqualAnythingStr("paper")), ({}, True))
        bad_row = {"result": {"rows": [{"venue": _UnhashableStr("paper"), "symbol": "LEAK"},
                                       {"venue": _EqualAnythingStr("kalshi"), "symbol": "LEAK2"}]}}
        self.assertEqual(filter_venue_rows(bad_row, "paper"), ({}, True))
        bad_err = {"errors": [{"venue": _UnhashableStr("paper"), "msg": "LEAK"}]}
        self.assertEqual(filter_venue_rows(bad_err, "paper"), ({"errors": []}, True))

        class FlippingMapping(Mapping):
            def __init__(self) -> None:
                self._reads = 0

            def __getitem__(self, key):
                if key == "venue":
                    self._reads += 1
                    return "paper" if self._reads == 1 else "kalshi"
                return "SECRET"

            def __iter__(self):
                return iter(("venue", "symbol"))

            def __len__(self):
                return 2

            def items(self):
                self._reads += 1
                return [("venue", "kalshi"), ("symbol", "SECRET")]

        kept, withheld = filter_venue_rows({"result": {"rows": [FlippingMapping()]}}, "paper")
        self.assertEqual((kept, withheld), ({}, True))

    def test_filter_venue_rows_fails_closed_on_str_subclass_venue_keys(self) -> None:
        class SubStr(str):
            pass

        class FlipVenueKey(str):
            def __init__(self, _text):
                self._calls = 0

            def __eq__(self, other):
                if other == "venue":
                    self._calls += 1
                    return self._calls == 1
                return super().__eq__(other)

            __hash__ = str.__hash__

        nested_row = {"result": {"rows": [{"venue": "paper",
                                           "rows": [{SubStr("venue"): "kalshi", "secret": "LEAK"}]}]}}
        self.assertEqual(filter_venue_rows(nested_row, "paper"),
                         ({"result": {"rows": [{"venue": "paper", "rows": []}]}}, True))

        err_row = {"errors": [{SubStr("venue"): "kalshi", "msg": "LEAK"}]}
        self.assertEqual(filter_venue_rows(err_row, "paper"), ({"errors": []}, True))

        top_level = {SubStr("venue"): "kalshi", "paper_x": 1, "errors": [{"msg": "LEAK"}]}
        self.assertEqual(filter_venue_rows(top_level, "paper"), ({}, True))

        # Stateful __eq__ returning True on the first probe and False on the second must still fail closed.
        stateful = {FlipVenueKey("alias"): "other", "paper_x": 11}
        self.assertEqual(filter_venue_rows(stateful, "paper"), ({}, True))

        # Hostile str subclass raising in __eq__ must fail closed without raising.
        class RaisingEqHashStr(str):
            def __eq__(self, other):
                raise RuntimeError("boom")

            __hash__ = str.__hash__

        raising_key = {"errors": [{RaisingEqHashStr("alias"): "kalshi", "msg": "LEAK"}]}
        self.assertEqual(filter_venue_rows(raising_key, "paper"), ({"errors": []}, True))

    def test_filter_venue_rows_fails_closed_on_non_str_venue_keys_and_spoofed_class(self) -> None:
        class NonStrVenueKey:
            def __hash__(self):
                return hash("venue")

            def __eq__(self, other):
                return other == "venue"

        class SpoofedStrClass:
            @property
            def __class__(self):
                return str

            def __hash__(self):
                return hash("other")

            def __eq__(self, other):
                return False

        class SpoofedStrVenue(SpoofedStrClass):
            def __hash__(self):
                return hash("venue")

            def __eq__(self, other):
                return other == "venue"

        k = NonStrVenueKey()
        nested = {"result": {"rows": [{"venue": "paper", "rows": [{k: "kalshi", "secret": "LEAK"}]}]}}
        self.assertEqual(filter_venue_rows(nested, "paper"),
                         ({"result": {"rows": [{"venue": "paper", "rows": []}]}}, True))
        self.assertEqual(filter_venue_rows({"errors": [{k: "kalshi", "msg": "LEAK"}]}, "paper"),
                         ({"errors": []}, True))
        self.assertEqual(filter_venue_rows({k: "kalshi", "paper_x": 1}, "paper"), ({}, True))

        # Spoofed __class__ returning str must not raise TypeError in str.__eq__.
        spoof_other = SpoofedStrClass()
        self.assertEqual(
            filter_venue_rows({"result": {"rows": [{"venue": "paper", spoof_other: "DROP", "symbol": "OK"}]}}, "paper"),
            ({"result": {"rows": [{"venue": "paper", "symbol": "OK"}]}}, True),
        )
        spoof_venue = SpoofedStrVenue()
        self.assertEqual(filter_venue_rows({"errors": [{spoof_venue: "kalshi", "msg": "LEAK"}]}, "paper"),
                         ({"errors": []}, True))
        self.assertEqual(filter_venue_rows({spoof_venue: "kalshi", "paper_x": 1}, "paper"), ({}, True))

        # Case-insensitive dict subclass reporting a foreign venue via __contains__/__getitem__ must drop whole.
        class CaseInsensitiveDict(dict):
            def __contains__(self, key):
                return super().__contains__(key.upper() if type(key) is str else key)

            def __getitem__(self, key):
                return super().__getitem__(key.upper() if type(key) is str else key)

        self.assertEqual(filter_venue_rows({"errors": [CaseInsensitiveDict(VENUE="kalshi", MSG="LEAK")]}, "paper"),
                         ({"errors": []}, True))

        # Non-JSON object with custom metaclass __eq__ claiming equality to str must still be withheld.
        class SpoofScalarMeta(type):
            def __eq__(cls, other):
                return other is str

            __hash__ = type.__hash__

        class SpoofScalar(metaclass=SpoofScalarMeta):
            pass

        self.assertEqual(filter_venue_rows({"errors": [SpoofScalar(), "OK"]}, "paper"),
                         ({"errors": ["OK"]}, True))
        self.assertEqual(
            filter_venue_rows({"result": {"rows": [{"venue": "paper", "bad": SpoofScalar(), "symbol": "OK"}]}}, "paper"),
            ({"result": {"rows": [{"venue": "paper", "symbol": "OK"}]}}, True),
        )


_ASYNC_HARNESS = r"""
class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.parentElement = {};
    this.dataset = {};
    this.style = {};
    this.listeners = new Map();
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.isConnected = true;
    this.clientWidth = 800;
    this.scrollHeight = 40;
    this.scrollTop = 0;
  }
  append(...kids) { this.children.push(...kids); }
  replaceChildren(...kids) { this.children = kids; }
  get firstChild() { return this.children[0] ?? null; }
  set textContent(value) { this.replaceChildren(String(value)); }
  get textContent() { return this.children.map(k => k.textContent ?? k).join(""); }
  setAttribute(name, value) { this[name] = value; }
  getAttribute(name) { return this[name] ?? null; }
  addEventListener(type, fn) { this.listeners.set(type, fn); }
  querySelectorAll() { return []; }
  querySelector() { return null; }
  focus() {}
}
const elements = Object.create(null);
globalThis.Node = Element;
globalThis.window = { devicePixelRatio: 1, innerHeight: 800 };
globalThis.document = {
  createElement: tag => new Element(tag),
  createTextNode: text => String(text),
  getElementById: id => elements[id] ??= new Element("div"),
};
"""


class WorkspaceAsyncHardeningTests(unittest.TestCase):
    def _run_node(self, script: str) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js unavailable")
        with tempfile.TemporaryDirectory(prefix="ws-hardening-") as tmp:
            cwd = Path(tmp)
            body, marker, _ = APP_JS.partition("\nif (document.readyState")
            self.assertTrue(marker)
            body += ("\nexport { S, bootstrap, send, stop, track, openThread, syncComposer, "
                     "updateMetrics, liveRuns, spawnView, assistantMsg, status };\n")
            (cwd / "app.mjs").write_bytes(body.encode("ascii"))
            (cwd / "render.mjs").write_bytes(RENDER_JS.encode("ascii"))
            result = subprocess.run(
                [node, "--input-type=module", "-"], cwd=cwd,
                input='import assert from "node:assert/strict";\n' + _ASYNC_HARNESS + script,
                capture_output=True, encoding="utf-8", timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_bootstrap_recovery_ordering_dispatch_uncertainty_polling_stop_and_metrics(self) -> None:
        self._run_node(r"""
import {
  S, bootstrap, send, stop, track, openThread, syncComposer,
  updateMetrics, liveRuns, spawnView, assistantMsg, status,
} from "./app.mjs";

const deferred = () => {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
};
const okRes = (data, statusCode = 200) => ({ ok: statusCode >= 200 && statusCode < 300, status: statusCode, async json() { return data; } });
const timers = [];
globalThis.setTimeout = (fn, ms) => { const id = timers.length + 1; timers.push({ id, fn, ms, cleared: false }); return id; };
globalThis.clearTimeout = (id) => { const t = timers.find(x => x.id === id); if (t) t.cleared = true; };

// 1. H1 + M5: failed initial bootstrap recovers on later poll; older out-of-order failure cannot regress state.
const b1 = deferred(), b2 = deferred(), b3 = deferred();
let bootCalls = 0;
globalThis.fetch = async (url, init) => {
  if (url === "/api/workspace/bootstrap") {
    bootCalls++;
    if (bootCalls === 1) return b1.promise;
    if (bootCalls === 2) return b2.promise;
    return b3.promise;
  }
  throw new Error("unexpected fetch " + url);
};
const p1 = bootstrap(true);
b1.resolve(okRes(null, 503));
await p1;
assert.equal(document.getElementById("engine-picker").value, "");

const p2 = bootstrap(false);
const p3 = bootstrap(false);
b3.resolve(okRes({
  connection: { live: true, detail: "ok" },
  engines: [{ name: "codex", label: "Codex", family: "openai", family_label: "OpenAI", configured: true }],
  sessions: { mode: "live", sessions: [] },
  lineage: [],
}));
await p3;
b2.resolve(okRes(null, 503));
await p2;
assert.equal(S.live, true);
assert.equal(document.getElementById("conn").dataset.state, "live");
assert.equal(document.getElementById("engine-picker").value, "codex");
document.getElementById("composer-input").value = "hello";
syncComposer();
assert.equal(document.getElementById("send-btn").disabled, false);

// 2. H2: uncertain HTTP 500 / outcome_unknown dispatch is not reported as definitively unsent.
globalThis.fetch = async () => okRes({ code: "outcome_unknown", detail: "timed out" }, 500);
await send();
assert.match(document.getElementById("messages").textContent, /Outcome unknown/);
assert.doesNotMatch(document.getElementById("messages").textContent, /Not sent:/);

// 3. H4 + H3 + M7: Stop enabled before subagent.spawn resolves; transient 503 poll retries and preserves metrics.
const subGate = deferred();
let statusCalls = 0;
let nowMs = 100;
Object.defineProperty(globalThis, "performance", { value: { now: () => nowMs }, configurable: true });
globalThis.fetch = async (url, init) => {
  const body = JSON.parse(init.body);
  if (body.op === "session.start") {
    return okRes({
      code: "running",
      run_id: "r-main",
      mode: "live",
      session: { session_id: "ses-1", engine: "codex", mode: "live", revision: 1,
                 turns: [{ turn_id: "t-1", prompt: "go", run_id: "r-main", engine: "codex" }] },
    });
  }
  if (body.op === "subagent.spawn") return subGate.promise;
  if (body.op === "run.status") {
    statusCalls++;
    if (statusCalls === 1) return okRes({ code: "ok", run_id: "r-main", state: "running", live: true, text: "hi", usage: { output_tokens: 0, duration_ms: 500 } });
    if (statusCalls === 2) return okRes(null, 503);
    nowMs = 150;
    return okRes({ code: "ok", run_id: "r-main", state: "done", live: false, text: "hi done", usage: { output_tokens: 0, duration_ms: 500 } });
  }
  throw new Error("unexpected " + url);
};
document.getElementById("composer-input").value = "go";
document.getElementById("subagent-toggle").checked = true;
document.getElementById("subagent-picker").value = "codex";
const sendDone = send();
await Promise.resolve();
await Promise.resolve();
await Promise.resolve();
assert.deepEqual(liveRuns(), ["r-main"]);
assert.equal(document.getElementById("stop-btn").disabled, false);
subGate.resolve(okRes({ code: "ok", run_id: null, detail: "refused" }));
await sendDone;

// Zero TTFT and 0.0 tok/s must render as numbers, not "--".
assert.equal(document.getElementById("m-ttft").textContent, "0 ms");
assert.equal(document.getElementById("m-tps").textContent, "0.0 tok/s");

// Fire poll 2 (HTTP 503): must remain polling and recover on poll 3.
const retry1 = timers.filter(t => !t.cleared).at(-1);
await retry1.fn();
assert.equal(S.polls.has("r-main"), true);
const retry2 = timers.filter(t => !t.cleared).at(-1);
await retry2.fn();
assert.equal(S.polls.has("r-main"), false);
assert.deepEqual(liveRuns(), []);
assert.equal(document.getElementById("stop-btn").disabled, true);

// Reopening the completed thread must preserve observed TTFT.
openThread("ses-1");
await Promise.resolve();
assert.equal(document.getElementById("m-ttft").textContent, "0 ms");

// 4. M6: late Stop response must not overwrite status after switching thread.
S.threads.set("ses-2", { id: "ses-2", title: "Other", engine: "codex", mode: "live", revision: 1, state: "live", turns: [] });
S.views.set("r-main", { run_id: "r-main", state: "running", live: true, metrics: { t0: 100, ttft: 0, done: null } });
const stopGate = deferred();
globalThis.fetch = async (url) => {
  if (url === "/api/workspace/stop") return stopGate.promise;
  return okRes({ code: "ok" });
};
await stop(); // arm
const stopping = stop(); // confirm
openThread("ses-2");
status("Sending");
stopGate.resolve(okRes({ state: "pending" }));
await stopping;
assert.equal(document.getElementById("composer-status").textContent, "Sending");

// 5. spawnView sanitizes engine family class.
S.byName.set("weird", { name: "weird", label: "Weird", family: "bad injected-class", family_label: "Other" });
const parent = assistantMsg("codex");
spawnView(parent, { run_id: null, engine: "weird", detail: "x" }, null);
assert.equal(parent.subs.children[0].className, "subagent fam-other");
""")


if __name__ == "__main__":
    unittest.main()
