// RT4-C: a Start refresh that begins while run.start is in flight never drops the STARTED acknowledgement.
//
// The operator starts a run, then clicks the Start navigation button again before run.start answers. The
// refresh takes the start conditions region (its route list is newer), but the start's answer is the only
// place the window says that the run started and which run it is, so that line is kept whichever answer
// lands first.

import assert from "node:assert/strict";
import { test } from "node:test";

import { fixture, windowDocument } from "./support.mjs";

const loaded = windowDocument();
globalThis.document = loaded;
const { startWindow } = await import("../../ui/js/app.js");

const ANSWERS = fixture("answers.json");
const recorded = (file) => structuredClone(ANSWERS.answers.find((a) => a.file === file).answer);
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
const byId = (doc, id) => doc.getElementById(id);
const text = (doc, id) => byId(doc, id).textContent;
const nav = (doc, view) => doc.querySelectorAll("nav button").find((b) => b.dataset.view === view);

function deferredTransport() {
  const pending = [];
  return {
    call(method, params) {
      return new Promise((resolve, reject) => {
        pending.push({ method, params, resolve, reject });
      });
    },
    take(method) {
      const idx = pending.findIndex((p) => p.method === method);
      assert.ok(idx >= 0, `expected pending ${method}`);
      return pending.splice(idx, 1)[0];
    },
  };
}

// The window on the Start view with its first route list drawn, a run.start in flight, and a second Start
// refresh (the navigation button clicked again) in flight after it.
async function startThenRefresh() {
  const doc = windowDocument();
  const transport = deferredTransport();
  const boot = startWindow(doc, transport);
  await settle();
  transport.take("run.list").resolve({ code: "ok", runs: [] });
  await boot;

  nav(doc, "start").click();
  await settle();
  transport.take("route.list").resolve(recorded("c15-route-list.json"));
  await settle();

  byId(doc, "start-tenant").value = "t1";
  byId(doc, "start-engine").value = "claude_code";
  byId(doc, "start-prompt").value = "hi";
  byId(doc, "start-run").click();
  await settle();
  const start = transport.take("run.start");

  nav(doc, "start").click();
  await settle();
  const refresh = transport.take("route.list");
  return { doc, transport, start, refresh };
}

const STARTED = recorded("c01-run-start-started.json");
const RUN_ID = STARTED.run.run_id;

test("the start answers first, then the newer route list: STARTED and the run id stay", async () => {
  const { doc, start, refresh } = await startThenRefresh();
  start.resolve(recorded("c01-run-start-started.json"));
  await settle();
  assert.ok(text(doc, "start-conditions").includes("STARTED"), "the start's answer was dropped");
  assert.ok(text(doc, "start-conditions").includes(`run=${RUN_ID} started`));

  refresh.resolve(recorded("c15-route-list.json"));
  await settle();
  assert.ok(text(doc, "start-conditions").includes("STARTED"), "the route list drawn after the start hid STARTED");
  assert.ok(text(doc, "start-conditions").includes(`run=${RUN_ID} started`), "the run id was lost");
  assert.ok(text(doc, "routes-list").length > 0, "the newer route list is drawn");
});

test("the newer route list answers first, then the start: STARTED and the run id are shown", async () => {
  const { doc, start, refresh } = await startThenRefresh();
  refresh.resolve(recorded("c15-route-list.json"));
  await settle();
  assert.equal(text(doc, "start-conditions").includes("STARTED"), false);

  start.resolve(recorded("c01-run-start-started.json"));
  await settle();
  const shown = byId(doc, "start-conditions").find((n) => n.getAttribute && n.getAttribute("data-label") === "STARTED");
  assert.equal(shown.length, 1, "exactly one STARTED line");
  assert.ok(text(doc, "start-conditions").includes(`run=${RUN_ID} started`), "the run id was lost");
});

test("an older start that answers after a newer start never shows its run id", async () => {
  const { doc, transport, start, refresh } = await startThenRefresh();
  refresh.resolve(recorded("c15-route-list.json"));
  await settle();

  byId(doc, "start-run").click();
  await settle();
  const newer = transport.take("run.start");

  const older = recorded("c01-run-start-started.json");
  older.run.run_id = "run-older-start";
  const newest = recorded("c01-run-start-started.json");
  newest.run.run_id = "run-newer-start";

  newer.resolve(newest);
  await settle();
  start.resolve(older);
  await settle();
  assert.ok(text(doc, "start-conditions").includes("run=run-newer-start started"));
  assert.equal(text(doc, "start-conditions").includes("run-older-start"), false, "a superseded start was shown");
});
