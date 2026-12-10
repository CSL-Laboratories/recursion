// RT4-C tests for Stop confirmation sanitization and pyRepr nesting depth bound.

import assert from "node:assert/strict";
import { test } from "node:test";

import { field } from "../../ui/js/sanitize.js";
import { replayTransport } from "../../ui/js/transport.js";
import { fixture, windowDocument } from "./support.mjs";

const loaded = windowDocument();
globalThis.document = loaded;
const { startWindow } = await import("../../ui/js/app.js");

const ANSWERS = fixture("answers.json");
const recorded = (file) => structuredClone(ANSWERS.answers.find((a) => a.file === file).answer);
const byId = (doc, id) => doc.getElementById(id);
const text = (doc, id) => byId(doc, id).textContent;
const nav = (doc, view) => doc.querySelectorAll("nav button").find((b) => b.dataset.view === view);

function button(doc, boxId, label) {
  const hit = byId(doc, boxId).find((n) => n.tagName === "BUTTON" && n.textContent === label);
  assert.ok(hit.length, `${boxId} has a ${label} button`);
  return hit[0];
}

async function press(doc, node) {
  assert.ok(doc.isShown(node), `${node.getAttribute("id") ?? node.textContent} is not shown`);
  await node.click();
}

function nest(levels) {
  let value = "leaf";
  for (let i = 0; i < levels; i += 1) value = [value];
  return value;
}

test("a run id with a Bidi override and a newline reaches the Stop dialog sanitized", async () => {
  const list = recorded("c09-run-list-one-page.json");
  delete list.next_after;
  list.runs = [{ ...list.runs[0], run_id: "run-\u202efake\noverride" }];
  const transport = replayTransport([
    { method: "run.list", params: {}, answer: list },
  ]);
  const doc = windowDocument();
  await startWindow(doc, transport);
  await press(doc, button(doc, "runs-table", "Stop"));
  const prompt = text(doc, "stop-confirm-text");
  assert.equal(prompt.includes("\u202e"), false, `raw Bidi leaked: ${JSON.stringify(prompt)}`);
  assert.equal(prompt.includes("\n"), false, `raw newline leaked: ${JSON.stringify(prompt)}`);
});

test("a session id with a Bidi override and a newline reaches the Stop dialog sanitized", async () => {
  const sessions = recorded("h27-session-list-ok.json");
  sessions.sessions = [{ ...sessions.sessions[0], session_id: "sess-\u202efake\noverride" }];
  const transport = replayTransport([
    { method: "run.list", params: {}, answer: { code: "ok", runs: [] } },
    { method: "session.list", params: { state: "live" }, answer: sessions },
  ]);
  const doc = windowDocument();
  await startWindow(doc, transport);
  await press(doc, nav(doc, "sessions"));
  await press(doc, button(doc, "sessions-list", "Stop"));
  const prompt = text(doc, "stop-confirm-text");
  assert.equal(prompt.includes("\u202e"), false, `raw Bidi leaked: ${JSON.stringify(prompt)}`);
  assert.equal(prompt.includes("\n"), false, `raw newline leaked: ${JSON.stringify(prompt)}`);
});

test("a 6000-deep value is drawn with the marker, not a RangeError", () => {
  const deep = nest(6000);
  const out = field(deep);
  assert.equal(typeof out, "string");
  assert.ok(out.includes("[withheld: nested too deeply to show]"), out);
});

test("the bound is 64 containers below the top, as gui/surface.py's", () => {
  const marker = "[withheld: nested too deeply to show]";
  const ok = field(nest(65));
  assert.equal(ok.includes(marker), false, "65 nested containers should not withhold");
  const cut = field(nest(66));
  const count = cut.split(marker).length - 1;
  assert.equal(count, 1, `expected exactly one marker for 66 nested containers, got ${count}`);
});
