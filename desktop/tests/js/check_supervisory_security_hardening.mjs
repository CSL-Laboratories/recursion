import assert from "node:assert/strict";
import { test } from "node:test";
import { renderEffectCard } from "../../ui/js/effect_card.js";
import { assertNoBannedCardFields, createSupervisoryState } from "../../ui/js/supervisory.js";
import { inertTransport } from "../../ui/js/transport.js";
import { fakeDocument, windowDocument } from "./support.mjs";

globalThis.document = windowDocument();
const { applySupervisorySnapshot, startWindow } = await import("../../ui/js/app.js");

const VALID_CARD = Object.freeze({
  card_id: "card-hardening",
  card_digest: "sha256:" + "a".repeat(64),
  params_digest: "sha256:" + "b".repeat(58) + "12ef90",
  action: "Apply update",
  target: { kind: "branch", ref: "topic" },
  gate: { kind: "change", risk: "low" },
  binding: { session_id: "s1", branch_id: "b1", epoch_id: "e1", verdict_binding_digest: "d1" },
  params_rows: [["mode", "safe"]],
  plan_assumptions: [],
  prose: { policy: "collapsed", lines: ["Operator summary"] },
});

const buttonsOf = (root) => root.find((n) => n.tagName === "BUTTON");
const approveButton = (root) => buttonsOf(root).find((b) => b.textContent === "Approve");
const denyButton = (root) => buttonsOf(root).find((b) => b.textContent === "Deny");

test("applySupervisorySnapshot allowlists own telemetry fields and blocks prototype or runtime clobbering", () => {
  const state = createSupervisoryState({ rung: "R1_chat", n_agents: 2 });
  const originalScheduler = state.scheduler;
  const originalReadIds = state.readIds;
  const originalUiState = state.uiState;
  const originalAnnotations = state.localAnnotations;
  const originalScheduled = state.scheduled;
  const malicious = JSON.parse(
    '{"code":"ok","rung":{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}},'
    + '"prototype":{"x":1},"scheduler":null,"readIds":null,"uiState":null,"localAnnotations":null,'
    + '"scheduled":null,"rung":"R3_semantic_zoom","pinned":true,"n_agents":12,"alarm_rate_per_hr":1.5},'
    + '"stories":[{"id":"st_0123456789abcdef","ring_state":"unseen"}]}'
  );

  applySupervisorySnapshot(state, malicious);

  assert.equal(Object.getPrototypeOf(state), Object.prototype);
  assert.equal(state.polluted, undefined);
  assert.equal(Object.prototype.polluted, undefined);
  assert.equal(state.scheduler, originalScheduler);
  assert.equal(state.readIds, originalReadIds);
  assert.equal(state.uiState, originalUiState);
  assert.equal(state.localAnnotations, originalAnnotations);
  assert.equal(state.scheduled, originalScheduled);
  assert.equal(state.rung, "R3_semantic_zoom");
  assert.equal(state.pinned, true);
  assert.equal(state.n_agents, 12);
  assert.equal(state.alarm_rate_per_hr, 1.5);
  assert.equal(state.stories.length, 1);

  applySupervisorySnapshot(state, {
    code: "ok",
    rung: { rung: "R9_invalid", pinned: "yes", n_agents: -3, alarm_rate_per_hr: Infinity },
    stories: "not-an-array",
  });
  assert.equal(state.rung, "R3_semantic_zoom");
  assert.equal(state.pinned, true);
  assert.equal(state.n_agents, 12);
  assert.equal(state.alarm_rate_per_hr, 1.5);
  assert.equal(state.stories.length, 1);

  const inheritedSnapshot = Object.create({ code: "ok", rung: { rung: "R4_mission_board", pinned: false } });
  applySupervisorySnapshot(state, inheritedSnapshot);
  assert.equal(state.rung, "R3_semantic_zoom");
  assert.equal(state.pinned, true);
});

test("startWindow supervisory refresh ignores hostile snapshot.rung without crashing or hijacking scheduler", async () => {
  const doc = windowDocument();
  let fakeSchedulerCalls = 0;
  const payloads = [
    JSON.parse(
      '{"code":"ok","rung":{"__proto__":{"hijacked":true},"scheduler":null,"readIds":null,"rung":"R2_exception_feed","n_agents":3},"stories":[]}'
    ),
    {
      code: "ok",
      rung: {
        rung: "R1_chat",
        n_agents: 1,
        scheduler: {
          isBusy: () => false,
          enqueue: () => { fakeSchedulerCalls += 1; },
          flush: () => {},
          reconcile: () => {},
          state: () => ({ banners: [], headerNeedsYou: [], digestStories: [] }),
        },
        banners: [{ id: "b1", project_id: "p1" }],
      },
      stories: [],
    },
  ];
  let idx = 0;
  await startWindow(doc, {
    ...inertTransport(),
    async dispatchSupervisory({ op }) {
      if (op === "supervisory.snapshot") return payloads[idx++];
      return { code: "ok" };
    },
  });
  const supBtn = doc.querySelectorAll("nav button").find((b) => b.dataset.view === "supervisory");
  await supBtn.click();
  await supBtn.click();
  assert.equal(fakeSchedulerCalls, 0);
  assert.equal(Object.prototype.hijacked, undefined);
});

test("renderEffectCard fails closed on disallowed or inherited hem05_state while allowing READY, ARMED and REREAD", async () => {
  const disallowed = [
    "COOLDOWN", "LOCKED", "REVOKED", "SUSPENDED", "UNKNOWN",
    "cooldown", "reread", "COOLDOWN ", "", 1, {}, [], false, null, undefined,
  ];
  for (const badState of disallowed) {
    const root = fakeDocument.createElement("aside");
    const decisions = [];
    renderEffectCard({ ...VALID_CARD, hem05_state: badState }, root, {
      onDecision: (d) => decisions.push(d.decision),
    });
    const approve = approveButton(root);
    const deny = denyButton(root);
    assert.equal(approve.disabled, true, `expected fail-closed for ${String(badState)}`);
    assert.ok(!deny.disabled);
    await approve.click();
    assert.deepEqual(decisions, []);
    await deny.click();
    assert.deepEqual(decisions, ["deny"]);
  }

  for (const inheritedState of ["COOLDOWN", "REREAD", "READY"]) {
    const model = Object.assign(Object.create({ hem05_state: inheritedState }), VALID_CARD);
    const root = fakeDocument.createElement("aside");
    renderEffectCard(model, root);
    assert.equal(approveButton(root).disabled, true, `expected inherited ${inheritedState} to fail closed`);
  }

  for (const state of ["READY", "ARMED"]) {
    const root = fakeDocument.createElement("aside");
    const decisions = [];
    renderEffectCard({ ...VALID_CARD, hem05_state: state }, root, {
      onDecision: (d) => decisions.push(d.decision),
    });
    const approve = approveButton(root);
    assert.equal(approve.disabled, false, `expected enabled for ${state}`);
    await approve.click();
    assert.deepEqual(decisions, ["approve"]);
  }

  const rereadRoot = fakeDocument.createElement("aside");
  const rereadDecisions = [];
  renderEffectCard({ ...VALID_CARD, hem05_state: "REREAD" }, rereadRoot, {
    onDecision: (d) => rereadDecisions.push(d),
  });
  const rereadApprove = approveButton(rereadRoot);
  assert.equal(rereadApprove.disabled, true);
  const scrollBox = rereadRoot.find((n) => n.tagName === "DIV" && n.listeners.has("scroll"))[0];
  scrollBox.clientHeight = 100;
  scrollBox.scrollHeight = 100;
  scrollBox.scrollTop = 0;
  scrollBox.listeners.get("scroll")[0]();
  const input = rereadRoot.find((n) => n.tagName === "INPUT")[0];
  input.value = "12ef90";
  input.listeners.get("input")[0]();
  assert.equal(rereadApprove.disabled, false);
  await rereadApprove.click();
  assert.equal(rereadDecisions.length, 1);
  assert.equal(rereadDecisions[0].decision, "approve");
  assert.equal(rereadDecisions[0].reread_suffix, "12ef90");

  const omittedRoot = fakeDocument.createElement("aside");
  renderEffectCard({ ...VALID_CARD }, omittedRoot);
  assert.equal(approveButton(omittedRoot).disabled, false);
});

test("renderEffectCard fails closed on missing, malformed, or inherited digests without leaking raw values", async () => {
  const badDigestCases = [
    { card_digest: "" },
    { card_digest: "not-a-digest" },
    { card_digest: "sha256:" + "A".repeat(64) },
    { card_digest: "sha256:" + "a".repeat(63) },
    { card_digest: null },
    { params_digest: "" },
    { params_digest: "sha256:short" },
    { params_digest: "sha256:" + "B".repeat(64) },
    { params_digest: 42 },
  ];
  for (const patch of badDigestCases) {
    const root = fakeDocument.createElement("aside");
    const events = [];
    const decisions = [];
    renderEffectCard({ ...VALID_CARD, hem05_state: "READY", ...patch }, root, {
      onPlaneB: (e) => events.push(e.code),
      onDecision: (d) => decisions.push(d.decision),
    });
    assert.ok(events.includes("E_CARD_DIGEST_MISMATCH"), JSON.stringify(patch));
    assert.equal(approveButton(root).disabled, true, JSON.stringify(patch));
    await approveButton(root).click();
    assert.deepEqual(decisions, []);
    await denyButton(root).click();
    assert.deepEqual(decisions, ["deny"]);
  }

  const inheritedDigest = "sha256:" + "f".repeat(64);
  const inheritedModel = Object.assign(Object.create({ card_digest: inheritedDigest }), {
    ...VALID_CARD,
    narration_conflict: true,
  });
  delete inheritedModel.card_digest;
  const events = [];
  const root = fakeDocument.createElement("aside");
  renderEffectCard(inheritedModel, root, { onPlaneB: (e) => events.push(e) });
  assert.equal(approveButton(root).disabled, true);
  assert.doesNotMatch(root.textContent, new RegExp(inheritedDigest));
  assert.ok(events.some((e) => e.code === "E_EFFECT_CARD_NARRATION_FORGED" && e.card_digest === ""));
  assert.ok(events.some((e) => e.code === "E_CARD_DIGEST_MISMATCH" && e.card_digest === ""));
});

test("renderEffectCard ignores prototype-inherited prose on low-risk gates and uses rootEl.ownerDocument", () => {
  const proto = { prose: { policy: "collapsed", lines: ["inherited-narration"] } };
  const model = Object.assign(Object.create(proto), {
    ...VALID_CARD,
    gate: { kind: "change", risk: "low" },
  });
  delete model.prose;
  const customDoc = windowDocument();
  const baseCreateElement = customDoc.createElement.bind(customDoc);
  let createCalls = 0;
  customDoc.createElement = (tag) => {
    createCalls += 1;
    return baseCreateElement(tag);
  };
  const root = baseCreateElement("aside");
  root.ownerDocument = customDoc;
  renderEffectCard(model, root);
  assert.ok(createCalls > 0, "expected renderEffectCard to create elements through root.ownerDocument");
  assert.equal(root.find((n) => n.tagName === "SECTION").length, 0);
  assert.doesNotMatch(root.textContent, /inherited-narration/);
  assert.equal(approveButton(root).disabled, false);
});

test("assertNoBannedCardFields refuses nested banned affordance strings and keys in lockstep with Python", () => {
  assert.doesNotThrow(() => assertNoBannedCardFields(VALID_CARD));
  const blockedPayloads = [
    { ...VALID_CARD, whatif: true },
    { ...VALID_CARD, nested: [{ myHEATmapKey: 1 }] },
    { ...VALID_CARD, logprobs: [0.1] },
    { ...VALID_CARD, widget: { name: "heatmap" } },
    { ...VALID_CARD, affordances: [["heatmap"]] },
    { ...VALID_CARD, component: "heatmap" },
    { ...VALID_CARD, control: { label: "whatif" } },
    { ...VALID_CARD, view: "logprob" },
    { ...VALID_CARD, chart: "heatmap" },
    { ...VALID_CARD, overlapping_paths: ["heatmap"] },
    { ...VALID_CARD, params_rows: [["view", "heatmap"]] },
    ["heatmap"],
    "heatmap",
  ];
  for (const bad of blockedPayloads) {
    assert.throws(() => assertNoBannedCardFields(bad), { code: "E_CARD_BANNED_AFFORDANCE" });
  }
});
