// RT4-C tests for region drawing monotonicity under out-of-order transport answers.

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

function button(doc, boxId, label) {
  const hit = byId(doc, boxId).find((n) => n.tagName === "BUTTON" && n.textContent === label);
  assert.ok(hit.length, `${boxId} has a ${label} button`);
  return hit[0];
}

function deferredTransport() {
  const pending = [];
  return {
    pending,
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

test("a route list that lands after a start does not wipe STARTED", async () => {
  const doc = windowDocument();
  const transport = deferredTransport();
  const boot = startWindow(doc, transport);
  await settle();
  transport.take("run.list").resolve({ code: "ok", runs: [] });
  await boot;

  // Open Start view, leaving route.list pending.
  nav(doc, "start").click();
  await settle();
  const routeReq = transport.take("route.list");

  byId(doc, "start-tenant").value = "t1";
  byId(doc, "start-engine").value = "codex";
  byId(doc, "start-prompt").value = "hi";
  byId(doc, "start-run").click();
  await settle();
  const startReq = transport.take("run.start");

  // Resolve run.start first, then the stale route.list.
  startReq.resolve(recorded("c01-run-start-started.json"));
  await settle();
  assert.ok(text(doc, "start-conditions").includes("STARTED"));

  routeReq.resolve(recorded("c15-route-list.json"));
  await settle();
  assert.ok(text(doc, "start-conditions").includes("STARTED"), "stale route.list wiped STARTED");
});

test("an older run list never replaces a newer one", async () => {
  const doc = windowDocument();
  const transport = deferredTransport();
  const boot = startWindow(doc, transport);
  await settle();
  transport.take("run.list").resolve({ code: "ok", runs: [] });
  await boot;

  byId(doc, "runs-refresh").click();
  await settle();
  const first = transport.take("run.list");

  byId(doc, "runs-refresh").click();
  await settle();
  const second = transport.take("run.list");

  const base = recorded("c09-run-list-one-page.json");
  delete base.next_after;
  const older = structuredClone(base);
  older.runs = [{ ...base.runs[0], run_id: "run-older-list" }];
  const newer = structuredClone(base);
  newer.runs = [{ ...base.runs[0], run_id: "run-newer-list" }];

  second.resolve(newer);
  await settle();
  assert.ok(text(doc, "runs-table").includes("run-newer-list"));

  first.resolve(older);
  await settle();
  assert.ok(text(doc, "runs-table").includes("run-newer-list"), "older run list replaced newer");
  assert.equal(text(doc, "runs-table").includes("run-older-list"), false);
});

test("an opened session survives a session list that was already in flight", async () => {
  const doc = windowDocument();
  const transport = deferredTransport();
  const boot = startWindow(doc, transport);
  await settle();
  transport.take("run.list").resolve({ code: "ok", runs: [] });
  await boot;

  nav(doc, "sessions").click();
  await settle();
  transport.take("session.list").resolve(recorded("h27-session-list-ok.json"));
  await settle();

  // Trigger a second session.list that remains in flight while opening a session.
  nav(doc, "sessions").click();
  await settle();
  const staleList = transport.take("session.list");

  button(doc, "sessions-list", "Open").click();
  await settle();
  const statusReq = transport.take("session.status");

  statusReq.resolve(recorded("h28-session-status-ok.json"));
  await settle();
  assert.ok(text(doc, "session-detail").includes("turn-000a"));

  staleList.resolve(recorded("h27-session-list-ok.json"));
  await settle();
  assert.ok(text(doc, "session-detail").includes("turn-000a"), "stale session list cleared opened session");
  assert.equal(text(doc, "session-detail").includes("No session is open"), false);
});
