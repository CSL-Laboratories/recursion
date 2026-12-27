import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

import { ActionError, makeSupervisoryActions, toWorkspaceSupervisoryDispatch } from "../../ui/js/actions.js";
import { renderEffectCard } from "../../ui/js/effect_card.js";
import {
  assertNoBannedCardFields, createQuietWindowScheduler, createSupervisoryState,
  effectCardToApprovalLines, firstJumpStory, renderSupervisoryView,
} from "../../ui/js/supervisory.js";
import { inertTransport } from "../../ui/js/transport.js";
import { contrast } from "../../ui/js/views.js";
import { fakeDocument, windowDocument } from "./support.mjs";

// app.js starts a window on import. Effect cards also use the page document.
globalThis.document = windowDocument();

function named(id, run) {
  return async (t) => {
    const label = id + " " + t.name;
    try {
      await run();
      console.log(label + ": PASS");
    } catch (error) {
      console.error(label + ": FAIL");
      throw error;
    }
  };
}

function planeB() {
  const codes = [];
  return { codes, onPlaneB: ({ code }) => codes.push(code) };
}

function refused(code, log, operation, snapshot) {
  const before = structuredClone(snapshot());
  const offset = log.codes.length;
  assert.throws(operation, { code });
  assert.deepEqual(snapshot(), before, code + " left partial state");
  assert.deepEqual(log.codes.slice(offset), [code], "Plane B");
}

function reject(onPlaneB, code) {
  onPlaneB({ code });
  throw Object.assign(new Error(code), { code });
}

function liveUi() {
  // Latin-1 preserves every byte, including CR and bytes above 0x7e.
  const read = (name) => readFileSync(new URL("../../ui/" + name, import.meta.url), "latin1");
  const files = readdirSync(new URL("../../ui/js/", import.meta.url)).filter((f) => f.endsWith(".js")).sort();
  const scripts = Object.fromEntries(files.map((f) => [f, read("js/" + f)]));
  for (const f of ["supervisory.js", "effect_card.js", "actions.js", "app.js"]) assert.ok(scripts[f], f);
  return { scripts, html: read("index.html"), css: read("style.css") };
}

function checkSources(check, input, code) {
  const log = planeB();
  const run = () => check({ ...input, onPlaneB: log.onPlaneB });
  // Include the fake DOM's attribute maps, child ordering and listener lists.
  const snapshot = () => JSON.stringify(input, (_, value) => value instanceof Map ? [...value] : value);
  if (code) return refused(code, log, run, snapshot);
  assert.equal(run(), true);
  assert.deepEqual(log.codes, []);
}

const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
  "connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";
const SINK = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|DOMParser|srcdoc)\b|document\s*\.\s*write|\beval\s*\(|new\s+Function\b/i;

function scanUiStatic({ scripts, html, css, onPlaneB }) {
  const fail = () => reject(onPlaneB, "E_UI_STATIC_VIOLATION");
  for (const source of [...Object.values(scripts), html, css]) {
    if (/[^\x20-\x7e\n]/.test(source) || SINK.test(source)) fail();
  }
  const page = html.replace(/<!--.*?-->/gs, "");
  const policies = page.match(/<meta\b[^>]*\bcontent-security-policy\b[^>]*>/gi) ?? [];
  if (policies.length !== 1 || policies[0] !== '<meta http-equiv="Content-Security-Policy" content="' + CSP + '">') fail();
  if (/[\s/](?:style|on[\w-]+)\s*=/i.test(page)) fail();
  const sheet = css.replace(/\/\*.*?\*\//gs, "");
  const approval = /(?:^|})\s*#core-approval\s*\{([^{}]*)\}/.exec(sheet);
  if (!approval || /\bz-index\s*:|\bposition\s*:\s*fixed\b/i.test(sheet.replace(approval[0], ""))) fail();
  const declarations = approval[1].split(";").map((s) => s.trim()).filter((s) => /^(position|z-index)\s*:/i.test(s));
  if (declarations.length !== 2 || !declarations.includes("position: fixed") ||
      !declarations.includes("z-index: 2147483647")) fail();
  if (!/@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{/.test(sheet)) fail();
  return true;
}

const card = {
  card_id: "test", card_digest: "sha256:" + "a".repeat(64), action: "Publish",
  target: { kind: "branch", ref: "topic" }, gate: { kind: "change", risk: "low" }, binding: {},
  params_rows: [["mode", "fast"]], params_digest: "sha256:" + "b".repeat(64), plan_assumptions: [],
  prose: { policy: "collapsed", lines: ["UNTRUSTED-NARRATION"] },
};

test("static_sinks_csp_zindex", named("AT-W32B-03", () => {
  const ui = liveUi(), { scripts, html, css } = ui;
  checkSources(scanUiStatic, ui);
  const attack = (patch) => checkSources(scanUiStatic, { ...ui, ...patch }, "E_UI_STATIC_VIOLATION");
  for (const sink of ["el.innerHTML = x", "el.outerHTML = x", "el.insertAdjacentHTML()", "document.write(x)",
    "eval(x)", "new Function(x)", "range.createContextualFragment(x)", "new DOMParser()", "el.srcdoc = x"]) {
    attack({ scripts: { ...scripts, "supervisory.js": scripts["supervisory.js"] + "\n" + sink } });
  }
  attack({ html: html.replace("connect-src 'none'", "connect-src 'self'") });
  attack({ html: html.replace("<body>", '<body onclick="run()">') });
  attack({ html: html.replace("<body>", '<body style="color:red">') });
  attack({ css: css + ".toast { z-index: 1; }" });
  attack({ css: css + ".toast { position:fixed; }" });
  attack({ css: css.replace("2147483647", "1") });
  attack({ css: css.replace("prefers-reduced-motion", "prefers-motion") });
  for (const byte of ["\r", "\t", "\x80"]) attack({ html: html + byte });

  for (const key of ["whatif", "heatmap", "logprob"]) {
    const model = { ...card, options: [{ gain: [], cost: [], [key]: true }] };
    const root = fakeDocument.createElement("aside"), log = planeB();
    const visible = [], callbacks = { onPlaneB: log.onPlaneB, onVisible: (v) => visible.push(v) };
    const snapshot = () => ({ model, children: root.childNodes, visible });
    const code = "E_CARD_BANNED_AFFORDANCE";
    refused(code, log, () => assertNoBannedCardFields(model, log.onPlaneB), snapshot);
    refused(code, log, () => renderEffectCard(model, root, callbacks), snapshot);
  }
}));

const byClass = (root, cls) => root.find((n) => n.getAttribute("class")?.split(/\s+/).includes(cls));
const byTag = (root, tag) => root.find((n) => n.tagName === tag);
function one(root, cls) {
  const hits = byClass(root, cls);
  assert.equal(hits.length, 1, cls);
  return hits[0];
}

function view(initial) {
  const doc = windowDocument(), timers = [];
  doc.defaultView = { setTimeout: (fn, ms) => { timers.push({ fn, ms }); } };
  for (const node of doc.querySelectorAll("main > section")) node.hidden = node.dataset.view !== "supervisory";
  const root = doc.getElementById("supervisory-root"), state = createSupervisoryState(initial);
  const draw = () => renderSupervisoryView(doc, root, state);
  draw();
  return { doc, root, state, draw, timers };
}

test("quiet_window_queue", named("AT-W32B-12", () => {
  const first = { id: "a", project_id: "p", title: "Building", detail: "Step one", blocking: false };
  const second = { ...first, id: "b", title: "Testing" };
  const other = { id: "c", project_id: "q", title: "Syncing" };
  const urgent = { id: "urgent", project_id: "p", ring_state: "needs_you", blocking: true, blocking_decision_ref: "d" };
  for (const flag of ["sheet_open", "typing", "story_held", "inspecting_card", "scrolled_in_diff"]) {
    const log = planeB(), scheduler = createQuietWindowScheduler(log);
    const { root, state, draw } = view({ scheduler, uiState: { [flag]: true } });
    const busy = state.uiState;
    assert.equal(scheduler.isBusy(busy), true, flag);
    const snapshot = () => {
      const { queue, ...rest } = scheduler.state();
      return { ...rest, busy };
    };
    for (const banner of [first, second, other]) {
      refused("E_BANNER_QUIET_WINDOW", log, () => scheduler.enqueue(banner, busy, 0), snapshot);
      draw(); // Rendering also tries to flush. The busy tray must stay empty.
      assert.deepEqual(scheduler.state().banners, [], flag);
      assert.deepEqual(one(root, "supervisory-banner").childNodes, [], flag);
      const queued = [{ ...first, count: banner === first ? 1 : 2 }];
      if (banner === other) queued.push({ ...other, count: 1 });
      assert.deepEqual(scheduler.state().queue, queued, flag);
    }
    busy[flag] = false;
    assert.equal(scheduler.isBusy(busy), false);
    const promoted = scheduler.state().queue.map((banner) => ({ state: "SHOWN", banner }));
    scheduler.flush(busy, 0);
    assert.deepEqual(scheduler.state().queue, []);
    assert.deepEqual(scheduler.state().banners, promoted);
    draw();
    assert.match(one(root, "supervisory-banner").textContent, /Building2 updates/);
    assert.equal(scheduler.expand(first.id).state, "EXPANDED");
    assert.equal(scheduler.dismiss(other.id).state, "DISMISSED");
    draw();
    assert.deepEqual(scheduler.state().banners, [{ ...promoted[0], state: "EXPANDED" }]);
    assert.match(one(root, "banner-row").textContent, /Step one/);

    // Also deliver through the view, which catches scheduler refusals and redraws.
    const live = planeB();
    const feed = view({ uiState: { [flag]: true }, banners: [first, second, urgent], onPlaneB: live.onPlaneB });
    feed.draw();
    assert.deepEqual(live.codes, ["E_BANNER_QUIET_WINDOW", "E_BANNER_QUIET_WINDOW"]);
    assert.deepEqual(feed.state.scheduler.state().queue, [{ ...first, count: 2 }]);
    assert.deepEqual(feed.state.scheduler.state().headerNeedsYou, [urgent]);
    assert.deepEqual(one(feed.root, "supervisory-banner").childNodes, []);
    assert.equal(one(feed.root, "supervisory-header").childNodes[0].data, "One thing needs you");
  }

  const log = planeB(), scheduler = createQuietWindowScheduler(log);
  for (const id of ["one", "two"]) assert.equal(scheduler.enqueue({ ...other, id }, {}, 0).state, "SHOWN");
  const displayed = () => {
    const { banners, queue, headerNeedsYou } = scheduler.state();
    return { banners, queue, headerNeedsYou };
  };
  // Burst two, then exactly one token every ten minutes (six per hour).
  for (const [banner, now] of [[first, 0], [second, 599999]]) {
    refused("E_UX_ALARM_BUDGET", log, () => scheduler.enqueue(banner, {}, now), displayed);
  }
  const { digestStories } = scheduler.state();
  assert.equal(digestStories.length, 1);
  const [digest] = digestStories;
  assert.deepEqual([digest.project_id, digest.kind, digest.archetype, digest.count], ["p", "digest", "digest_list", 2]);
  assert.deepEqual(digest.body.items.map((item) => item.event_id), ["a", "b"]);
  assert.equal(scheduler.enqueue(urgent, {}, 599999).state, "HEADER_COUNT");
  assert.deepEqual(scheduler.state().headerNeedsYou, [urgent]);
  const { root } = view({ scheduler });
  assert.equal(one(root, "supervisory-header").childNodes[0].data, "One thing needs you");
  assert.equal(byClass(root, "banner-row").length, 2);
  assert.doesNotMatch(one(root, "supervisory-banner").textContent, /Building|Testing/);
  assert.equal(scheduler.enqueue(other, {}, 600000).state, "SHOWN");
  assert.equal(scheduler.state().tokens, 0);
}));

const NETWORK = /fonts\.(?:gstatic|googleapis)\.com|https?:\/\/|\b(?:fetch|import)\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon/i;
function checkNetworkAndNavContract({ scripts, html, css, doc, onPlaneB }) {
  if ([...Object.values(scripts), html, css].some((s) => NETWORK.test(s))) reject(onPlaneB, "E_UI_NETWORK_BANNED");
  const expected = ["runs", "sessions", "start", "approvals", "plugins", "supervisory"];
  const matches = (nodes) => nodes.length === expected.length && nodes.every((n, i) => n.dataset.view === expected[i]);
  const buttons = doc.querySelectorAll("nav button"), sections = doc.querySelectorAll("main > section");
  const visible = sections.filter(doc.isShown);
  if (!matches(buttons) || !matches(sections) || visible.length !== 1 || visible[0].dataset.view !== "runs") {
    reject(onPlaneB, "E_UI_NAV_CONTRACT");
  }
  return true;
}

test("network_and_nav_contract", named("AT-W32B-14", async () => {
  const ui = liveUi(), doc = windowDocument();
  const check = (patch = {}, code) => checkSources(checkNetworkAndNavContract, { ...ui, doc, ...patch }, code);
  check();
  const { startWindow } = await import("../../ui/js/app.js");
  await startWindow(doc, inertTransport());
  check();
  const network = "E_UI_NETWORK_BANNED", nav = "E_UI_NAV_CONTRACT";
  check({ html: ui.html + '<link rel="stylesheet" href="//fonts.gstatic.com/font">' }, network);
  check({ css: ui.css + "@import '//fonts.googleapis.com/font';" }, network);
  for (const probe of ["fetch('/data')", "new XMLHttpRequest()", "new WebSocket()", "new EventSource()",
    "navigator.sendBeacon()", "import('./module.js')", "'http://example.test'", "'https://example.test'"]) {
    check({ scripts: { ...ui.scripts, "app.js": ui.scripts["app.js"] + "\n" + probe } }, network);
  }
  const wrongDefault = windowDocument();
  for (const s of wrongDefault.querySelectorAll("main > section")) s.hidden = s.dataset.view !== "sessions";
  check({ doc: wrongDefault }, nav);
  for (const i of [1, 4]) {
    const swapped = windowDocument();
    for (const selector of ["nav button", "main > section"]) {
      const [a, b] = swapped.querySelectorAll(selector).slice(i);
      const original = a.dataset.view;
      a.setAttribute("data-view", b.dataset.view);
      b.setAttribute("data-view", original);
      check({ doc: swapped }, nav); // Mismatched lists, then matching lists in the wrong order.
    }
  }
}));

const seen = { id: "old", ring_state: "seen" };
const unseen = { id: "new", ring_state: "unseen" };
const eureka = { id: "idea", ring_state: "eureka", unread: true };
const needs = { id: "ask", ring_state: "needs_you", blocking_decision_ref: "decision" };
const stories = [seen, unseen, eureka, needs];

test("rings carry visible labels, a decision glyph and accessible names (WCAG 1.4.1)", () => {
  const { root, doc } = view({ stories });
  const rings = byClass(root, "ring");
  assert.equal(rings.length, 4);
  for (const color of ["#e0a100", "#dedae2"]) assert.ok(contrast(color, "#ffffff") < 3);
  for (const [i, label] of ["Seen", "New", "Breakthrough", "Needs you"].entries()) {
    const ring = rings[i], text = one(ring, "ring-label");
    assert.ok(doc.isShown(text));
    assert.equal(text.textContent, label);
    assert.equal(ring.getAttribute("aria-label"), label + " - " + stories[i].id);
    assert.equal(one(root, "ring--" + stories[i].ring_state.replace("_", "-")), ring);
  }
  const badge = one(rings[3], "ring-badge");
  assert.ok(doc.isShown(badge));
  assert.equal(badge.childNodes[0].nodeType, 3);
  assert.equal(badge.childNodes[0].data, "!");
});

test("the calm header jumps to open decisions, unread breakthroughs, then unseen stories", async () => {
  const read = { ...eureka, unread: false };
  const earlier = { ...needs, id: "a" };
  for (const [items, target, text] of [
    [[seen], null, "Nothing needs you"],
    [[seen, read, unseen], unseen, "Nothing needs you"],
    [[seen, unseen, eureka], eureka, "Nothing needs you"],
    [stories, needs, "One thing needs you"],
    [[...stories, earlier], earlier, "2 things need you"],
  ]) {
    assert.equal(firstJumpStory(items), target);
    assert.equal(firstJumpStory([...items].reverse()), target);
    const { root, state } = view({ stories: items });
    const header = one(root, "supervisory-header");
    assert.equal(header.childNodes[0].data, text);
    assert.equal(header.disabled, target === null);
    if (target) {
      await header.click();
      assert.equal(state.activeStoryId, target.id);
    }
  }
});

test("helpers topology caps both rows and nodes and shows each fate", () => {
  const fates = ["skipped", "used", "shown_to_you"];
  const helpers = Array.from({ length: 10 }, (_, i) => ({ name: "H" + i, fate: fates[i % 3] }));
  const strip = one(view({ stories, helpers }).root, "helpers-strip");
  assert.equal(byTag(strip, "FIGCAPTION")[0].textContent, "Helpers post here. I read between steps, so nobody interrupts me.");
  for (const tag of ["LI", "CIRCLE", "PATH"]) assert.equal(byTag(strip, tag).length, 8, tag);
  const pills = byClass(strip, "fate-pill");
  assert.deepEqual(pills.map((p) => p.textContent), helpers.slice(0, 8).map((h) => h.fate));
  assert.deepEqual(pills.map((p) => p.dataset.fate), pills.map((p) => p.textContent));
});

test("player shortcuts and reduced motion", () => {
  const normal = view({ stories });
  assert.equal(byClass(normal.root, "eureka-rays").length, 1);
  assert.equal(normal.timers.length, 1);
  normal.timers[0].fn();
  assert.equal(normal.state.activeStoryId, unseen.id);
  const { root, state, timers } = view({ stories, reducedMotion: true });
  assert.equal(byClass(root, "eureka-rays").length, 0);
  const player = one(root, "story-player");
  function press(key) {
    for (const handler of player.listeners.get("keydown")) handler({ key, target: player });
  }
  press("Space");
  assert.equal(state.paused, true);
  press("Space");
  assert.equal(state.paused, false);
  press("ArrowRight");
  assert.equal(state.activeStoryId, unseen.id);
  press("ArrowLeft");
  assert.equal(state.activeStoryId, seen.id);
  press("Enter");
  assert.equal(one(root, "story-sheet").hidden, false);
  press("Escape");
  assert.equal(one(root, "story-sheet").hidden, true);
  assert.equal(state.activeStoryId, seen.id);
  press("Escape");
  assert.equal(state.activeStoryId, null);
  assert.deepEqual(timers, []);
});

test("supervisory actions keep replies separate from human approvals", () => {
  let minted = 0;
  const actions = makeSupervisoryActions(() => "cmd-" + ++minted);
  const story = { story_id: "st_0123456789abcdef" };
  const decision = { card_digest: card.card_digest, params_digest: card.params_digest, decision: "approve", principal_id: "human:alice", dwell_ms: 800 };
  for (const [method, params] of [
    ["story.open", story], ["story.pin", { ...story, pinned: true }],
    ["story.reply", { ...story, text: "agree", is_approval: false }],
    ["feed.post", { project_id: "p", body: { text: "update" } }], ["feed.save", story], ["card.decide", decision],
  ]) {
    const input = method === "story.reply" ? { ...params, is_approval: true } : params;
    const command_id = "cmd-" + (minted + 1);
    assert.deepEqual(actions[method](input), { method, params: { command_id, ...params } });
  }
  assert.throws(() => actions["card.decide"]({ ...decision, principal_id: "agent:helper" }),
    (err) => err instanceof ActionError && err.message === "E_CARD_AGENT_APPROVER");
  assert.equal(minted, 6);
});

test("all seven supervisory requests translate without changing their control builders", () => {
  const actions = makeSupervisoryActions(() => "cmd"), story = { story_id: "st_0123456789abcdef" };
  const author_principal = "human:a.b-1", decision = {
    card_digest: card.card_digest, params_digest: card.params_digest, principal_id: author_principal, decision: "approve",
    signoff: { sig_b64u: "A".repeat(86), nonce: "a", user_presence_attested: true, issued_at_ms: 5, ttl_ms: 50 },
    dwell_ms: 12000, reread_scrolled: true, reread_suffix: "abc123",
  };
  for (const [method, input, extra = {}] of [
    ["story.open", story], ["story.pin", { ...story, pinned: false }],
    ["story.reply", { ...story, text: "note" }, { author_principal, is_approval: false }],
    ["feed.post", { project_id: "alpha", body: { note: "post" } }], ["feed.save", story],
    ["card.visible", { card_digest: card.card_digest, params_digest: card.params_digest, principal_id: author_principal }],
    ["card.decide", decision, { typed_digest_suffix: "abc123" }],
  ]) {
    const built = actions[method](input), before = structuredClone(built);
    assert.deepEqual(toWorkspaceSupervisoryDispatch(built, { author_principal }), {
      op: "supervisory." + method, params: { command_id: "cmd", ...input, ...extra },
    });
    assert.deepEqual(built, before);
  }
  for (const method of ["card.visible", "card.decide"]) {
    for (const params_digest of [null, undefined, 1, " ", "sha256:" + "F".repeat(64)]) {
      assert.throws(() => actions[method]({ ...decision, params_digest }), ActionError);
    }
  }
  for (const change of [{ nonce: "" }, { nonce: "a".repeat(129) }, { sig_b64u: "x!" },
    { user_presence_attested: 1 }, { issued_at_ms: -1 }, { ttl_ms: 3600001 }]) {
    assert.throws(() => actions["card.decide"]({ ...decision, signoff: { ...decision.signoff, ...change } }), ActionError);
  }
  const reply = actions["story.reply"]({ ...story, text: "note" });
  assert.deepEqual(toWorkspaceSupervisoryDispatch(reply).params, reply.params);
  for (const name of ["human:-", "agent:x", "human:_", 42]) {
    assert.throws(() => toWorkspaceSupervisoryDispatch(reply, { author_principal: name }), ActionError);
  }
  for (const method of ["run.list", "__proto__", "story.unknown"]) {
    assert.throws(() => toWorkspaceSupervisoryDispatch({ method, params: {} }), ActionError);
  }
});

test("bridge snapshots and flat rungs give the same supervisory state", () => {
  const rung = { rung: "R3_semantic_zoom", n_agents: 20, pinned: true, alarm_rate_per_hr: 1 };
  for (const input of [{ ...rung, stories }, { code: "ok", rung, stories, header: "Review" }]) {
    const state = createSupervisoryState(input);
    for (const [key, value] of Object.entries(rung)) assert.equal(state[key], value);
    assert.deepEqual(state.stories, stories);
  }
});

test("the window delegates only supervisory actions and keeps the inert fallback", async () => {
  const { startWindow } = await import("../../ui/js/app.js");
  const story = { ...unseen, id: "st_0123456789abcdef" }, calls = [];
  const transport = { ...inertTransport(), authorPrincipal: "human:reader",
    async dispatchSupervisory(request) {
      calls.push(request);
      if (request.op === "supervisory.snapshot") return { code: "ok", stories: [story], rung: { rung: "R1_chat", n_agents: 4 } };
      return { code: "ok" };
    } };
  for (const current of [transport, inertTransport()]) {
    const doc = windowDocument(), root = doc.getElementById("supervisory-root");
    await startWindow(doc, current, undefined, { stories: current === transport ? [] : [story] });
    await doc.querySelectorAll("nav button").find((b) => b.dataset.view === "supervisory").click();
    const button = (name) => byTag(root, "BUTTON").find((b) => b.textContent === name);
    if (current === transport) {
      assert.match(one(root, "rung-bar").textContent, /4 agents/);
      await button("R3 Semantic zoom").click();
      await button("R3 Semantic zoom (pinned)").click();
    }
    await button("Actions").click();
    byTag(root, "TEXTAREA")[0].value = "message";
    await button("Send reply").click();
    if (current !== transport) assert.match(doc.getElementById("status-line").textContent, /Not sent: story.reply/);
  }
  assert.deepEqual(calls.slice(0, 3), [{ op: "supervisory.snapshot", params: {} },
    { op: "supervisory.pin", params: { rung: "R3_semantic_zoom" } }, { op: "supervisory.pin", params: { rung: null } }]);
  assert.equal(calls.length, 4);
  const { command_id, ...params } = calls[3].params;
  assert.ok(command_id);
  assert.equal(calls[3].op, "supervisory.story.reply");
  assert.deepEqual(params, { story_id: story.id, text: "message", is_approval: false, author_principal: "human:reader" });
});

test("restricted cards suppress empty collapsed narration and refuse inconsistent wrappers", () => {
  for (const kind of ["security", "merge"]) {
    const empty = { policy: "collapsed", line_count: 0, lines: [] };
    for (const [prose, forged] of [
      [empty, false], [{ policy: "collapsed", line_count: null }, false],
      [{ ...empty, lines: ["unexpected"] }, true], [{ ...empty, text: "" }, true],
      [{ ...empty, line_count: 1 }, true], [{ ...empty, policy: "shown" }, true],
      [{ ...empty, redacted: false }, true], [{ ...empty, substituted: true }, true],
    ]) {
      const root = fakeDocument.createElement("aside"), log = planeB();
      renderEffectCard({ ...card, gate: { kind }, prose }, root, log);
      assert.deepEqual(log.codes, forged ? ["E_EFFECT_CARD_NARRATION_FORGED"] : []);
      assert.deepEqual(byTag(root, "SECTION"), []);
      assert.equal(byTag(root, "BUTTON").find((b) => b.textContent === "Approve").disabled, forged);
    }
  }
});

test("approval lines exclude narration, cooldown and forged narration prevent approval", async () => {
  const lines = effectCardToApprovalLines(card);
  assert.ok(lines.every((line) => line.trust === "trusted"));
  assert.ok(lines.some((line) => line.text === "Parameter mode fast"));
  assert.doesNotMatch(JSON.stringify(lines), /UNTRUSTED-NARRATION/);
  const ready = fakeDocument.createElement("aside"), approved = [];
  renderEffectCard(card, ready, { onDecision: (d) => approved.push(d.decision) });
  await byTag(ready, "BUTTON").find((b) => b.textContent === "Approve").click();
  assert.deepEqual(approved, ["approve"]);
  for (const kind of ["change", "security", "merge"]) {
    const cooldown = kind === "change", log = planeB(), decisions = [];
    const model = { ...card, gate: { ...card.gate, kind }, hem05_state: cooldown ? "COOLDOWN" : "READY" };
    const root = fakeDocument.createElement("aside");
    renderEffectCard(model, root, { onPlaneB: log.onPlaneB, onDecision: (d) => decisions.push(d.decision) });
    assert.deepEqual(log.codes, cooldown ? [] : ["E_EFFECT_CARD_NARRATION_FORGED"]);
    if (cooldown) {
      const section = byTag(root, "SECTION")[0];
      assert.equal(section.getAttribute("data-trust"), "untrusted");
      assert.equal(byTag(section, "DIV")[0].hidden, true);
    } else {
      assert.doesNotMatch(root.textContent, /UNTRUSTED-NARRATION/);
      assert.deepEqual(byTag(root, "SECTION"), []);
    }
    const button = (name) => byTag(root, "BUTTON").find((b) => b.textContent === name);
    assert.equal(button("Approve").disabled, true);
    await button("Approve").click();
    assert.deepEqual(decisions, []);
    assert.ok(!button("Deny").disabled);
    await button("Deny").click();
    assert.deepEqual(decisions, ["deny"]);
  }
});

test("all narration aliases enforce both gate declarations and wrapper integrity", async () => {
  const redacted = { policy: "redacted" };
  for (const key of ["narration", "prose", "prose_state"]) {
    for (const declaration of [{ gate: { kind: "  SeCuRiTy " } }, { gate_kind: " MeRge " }]) {
      for (const entry of [null, [], "text", {}, card.prose, { ...redacted, redacted: false },
        { ...redacted, text: "hidden" }, { ...redacted, lines: ["hidden"] }, { ...redacted, lines: {} }]) {
        const model = { ...card, prose: redacted, ...declaration, [key]: entry };
        const root = fakeDocument.createElement("aside"), log = planeB(), decisions = [];
        renderEffectCard(model, root, { ...log, onDecision: (d) => decisions.push(d.decision) });
        assert.deepEqual(log.codes, ["E_EFFECT_CARD_NARRATION_FORGED"]);
        assert.equal(byTag(root, "SECTION").length, 0);
        const [deny, approve] = byTag(root, "BUTTON");
        assert.equal(approve.disabled, true);
        await approve.click();
        await deny.click();
        assert.deepEqual(decisions, ["deny"]);
      }
    }
    for (const flags of [{ substituted: true }, { replaces_card: true }, { replaces_options: true }, { wrapped: false }]) {
      const root = fakeDocument.createElement("aside"), log = planeB();
      renderEffectCard({ ...card, [key]: { ...card.prose, ...flags } }, root, log);
      assert.deepEqual(log.codes, ["E_EFFECT_CARD_NARRATION_FORGED"]);
      assert.equal(byTag(root, "SECTION").length, 0);
      assert.equal(byTag(root, "BUTTON").at(-1).disabled, true);
    }
  }
});

test("redaction allows an empty wrapper, absent assumptions and anomalous clocks", async (t) => {
  const root = fakeDocument.createElement("aside"), log = planeB(), decisions = [];
  let now = 10;
  t.mock.method(Date, "now", () => now);
  const { plan_assumptions, gate, prose, ...model } = card;
  renderEffectCard({ ...model, gate_kind: " MERGE ", narration: { policy: "redacted", lines: [] } }, root,
    { ...log, onDecision: (d) => decisions.push(d.dwell_ms) });
  const approve = byTag(root, "BUTTON").at(-1);
  assert.equal(approve.disabled, false);
  for (now of [5, NaN, Infinity, 15.9, 1e30]) await approve.click();
  assert.deepEqual(decisions, [0, 0, 0, 5, Number.MAX_SAFE_INTEGER]);
  assert.deepEqual(log.codes, []);
});

test("invalid supervisory inputs and principal names never mint a command", () => {
  let minted = 0;
  const actions = makeSupervisoryActions(() => ++minted);
  for (const build of Object.values(actions)) {
    for (const input of [undefined, null, false, 2, "test", [], new Date(), Object.create({ story_id: "x" })]) {
      assert.throws(() => build(input), ActionError);
    }
  }
  assert.throws(() => actions["feed.post"]({ project_id: "p", body: new Date() }), ActionError);
  const decide = (principal_id) => actions["card.decide"]({
    principal_id, card_digest: card.card_digest, params_digest: card.params_digest, decision: "approve", dwell_ms: 0,
  });
  for (const id of [null, "human:", "human:.a", "human:Alice", "human:a\n", "human:a b", "human:" + "x".repeat(65)]) {
    assert.throws(() => decide(id), (e) => e instanceof ActionError && e.message === "E_CARD_AGENT_APPROVER");
  }
  assert.equal(minted, 0);
  assert.equal(decide("human:0._-" + "x".repeat(60)).params.command_id, 1);
});

test("decisions bind to the displayed digest and malformed options cannot silently disappear", async () => {
  const root = fakeDocument.createElement("aside"), model = { ...card }, decisions = [];
  renderEffectCard(model, root, { onVisible: (v) => decisions.push(v), onDecision: (d) => decisions.push(d) });
  model.card_digest = model.params_digest = "sha256:" + "c".repeat(64);
  await byTag(root, "BUTTON").find((button) => button.textContent === "Approve").click();
  assert.deepEqual(decisions.map((d) => [d.card_digest, d.params_digest]), Array(2).fill([card.card_digest, card.params_digest]));
  const option = { option_id: "one", gain: [], cost: [], params_digest: card.params_digest };
  renderEffectCard({ ...card, options: [option, { ...option, option_id: "two" }] }, root);
  for (const [key, code] of [["myHEATmapKey", "E_CARD_BANNED_AFFORDANCE"], ["prose", "E_EFFECT_CARD_NARRATION_FORGED"]]) {
    const gain = [{ kind: "tests_delta", value: [{ [key]: 1 }], source_event_id: "evt" }];
    assert.throws(() => renderEffectCard({ ...card, options: [option, { ...option, gain }] }, root), { code });
  }
  for (const options of ["replace", null, [option], [option, { gain: [], cost: [] }], Array(5).fill(option)]) {
    const log = planeB();
    assert.throws(() => renderEffectCard({ ...card, options }, root, log), { code: "E_CARD_UNSOURCED_FIELD" });
    assert.deepEqual(log.codes, ["E_CARD_UNSOURCED_FIELD"]);
    assert.equal(root.childNodes.length, 0);
  }
});

test("dispatch and navigation ignore inherited names", async () => {
  const { startWindow, buildAction } = await import("../../ui/js/app.js");
  const doc = windowDocument(), nav = doc.querySelectorAll("nav button")[1];
  await startWindow(doc, inertTransport());
  const inherited = Object.create({ inherited: () => assert.fail("inherited dispatch") });
  for (const name of ["constructor", "toString", "__proto__", "inherited", "unknown"]) {
    assert.throws(() => buildAction(inherited, inherited, name, {}),
      (e) => e instanceof ActionError && e.message === "unknown action");
    nav.setAttribute("data-view", name);
    await nav.click();
    assert.equal(doc.querySelectorAll("main > section").find((node) => !node.hidden).dataset.view, "runs");
  }
  assert.equal(buildAction({}, { own: (value) => value }, "own", "ok"), "ok");
});

test("10,000 banners retain FIFO windows and coalesce by project", () => {
  const scheduler = createQuietWindowScheduler(), busy = { typing: true };
  const banner = (i) => ({ id: "b" + i, project_id: "p" + i });
  for (let i = 0; i < 10000; i++) {
    const item = banner(i);
    assert.throws(() => scheduler.enqueue(item, busy, 0), { code: "E_BANNER_QUIET_WINDOW" });
    scheduler.enqueue({ ...item, blocking: true }, busy, 0);
    if (i < 2) scheduler.enqueue(item, {}, 0);
    else assert.throws(() => scheduler.enqueue(item, {}, 0), { code: "E_UX_ALARM_BUDGET" });
  }
  for (const state of [busy, {}]) assert.throws(() => scheduler.enqueue(banner(9744), state, 0));
  const { queue, digestStories, headerNeedsYou } = scheduler.state();
  for (const rows of [queue, digestStories, headerNeedsYou]) {
    assert.equal(rows.length, 256);
    assert.equal(rows[0].project_id, "p9744");
    assert.equal(rows.at(-1).project_id, "p9999");
  }
  assert.equal(queue[0].count, 2);
  assert.equal(digestStories[0].count, 2);
  for (let i = 1; i <= 100; i++) scheduler.enqueue(banner(i), {}, i * 600000);
  const { banners } = scheduler.state();
  assert.equal(banners.length, 64);
  assert.equal(banners[0].banner.id, "b37");
  assert.equal(scheduler.expand("b36"), null);
});

test("10,000 stories keep urgent rings, accurate counts and a reachable oldest target", async () => {
  const items = Array.from({ length: 10000 }, (_, i) => ({ ...seen, id: "s" + i, created_at_ms: 10000 - i }));
  Object.assign(items[9997], unseen);
  Object.assign(items[9998], eureka);
  Object.assign(items[9999], needs);
  const localAnnotations = new Map(items.map(({ id }) => [id, id]));
  const { root, state, draw } = view({ stories: items, localAnnotations, reducedMotion: true });
  assert.equal(byClass(root, "ring").length, 200);
  assert.deepEqual(byClass(root, "ring-project").slice(0, 4).map((n) => n.textContent), ["ask", "idea", "new", "s0"]);
  assert.equal(state.localAnnotations.size, 1024);
  assert.equal(state.localAnnotations.has("s0"), false);
  await byClass(root, "ring")[3].click();
  await byTag(root, "BUTTON").find((b) => b.textContent === "Actions").click();
  const [note] = byTag(root, "INPUT");
  note.value = "new note";
  note.listeners.get("input")[0]();
  assert.equal(state.localAnnotations.size, 1024);
  assert.equal(state.localAnnotations.get("s0"), "new note");

  state.stories = items.map((story) => ({ ...story, ring_state: "needs_you", blocking_decision_ref: "d" }));
  state.banners = [{ ...needs, story_id: "s0" }, { ...needs, id: "extra", created_at_ms: 500 }];
  state.uiState.typing = true;
  draw();
  const header = one(root, "supervisory-header");
  assert.equal(header.childNodes[0].data, "10001 things need you");
  assert.equal(byClass(root, "ring--needs-you").length, 200);
  await header.click();
  assert.equal(state.activeStoryId, "ask");
  assert.equal(byClass(root, "ring").filter((r) => r.getAttribute("aria-current") === "true").length, 1);
});

test("helper coordinates are finite strings and malformed helper lists are harmless", () => {
  for (const helpers of [null, {}, "bad", [null, 0, "x", [], { name: "ok" }]]) {
    const { root } = view({ stories, helpers });
    const circles = byTag(root, "CIRCLE");
    assert.equal(circles.length, Array.isArray(helpers) ? 1 : 0);
    for (const circle of circles) {
      for (const key of ["cx", "cy", "r"]) assert.match(circle.getAttribute(key), /^\d+$/);
    }
    for (const path of byTag(root, "PATH")) assert.match(path.getAttribute("d"), /^M120 2 V12 H\d+ V34$/);
  }
});

test("player cancels custom timers on pause, redraw and teardown", async () => {
  const { root, doc, draw, state } = view({ stories });
  const pending = new Map();
  let serial = 0;
  doc.defaultView = {
    setTimeout(fn) { pending.set(serial, fn); return serial++; },
    clearTimeout: (id) => assert.ok(pending.delete(id)),
  };
  const stale = draw(), tick = pending.get(0);
  await byTag(root, "BUTTON").find((b) => b.textContent === "Pause").click();
  assert.equal(pending.size, 0);
  await byTag(root, "BUTTON").find((b) => b.textContent === "Resume").click();
  const stop = draw();
  stale();
  tick();
  assert.equal(state.activeStoryId, seen.id);
  assert.deepEqual([...pending.keys()], [2]);
  stop();
  stop();
  assert.equal(pending.size, 0);
});

test("Escape restores focus from the sheet and ignores unrelated editing and approval controls", () => {
  const { root, state } = view({ stories, reducedMotion: true });
  const player = one(root, "story-player"), sheet = one(root, "story-sheet");
  const calls = [];
  player.focus = () => calls.push("focus");
  sheet.contains = (target) => sheet.walk().includes(target);
  const press = (key, target) => player.listeners.get("keydown")[0]({
    key, target, preventDefault: () => calls.push("prevent"), stopPropagation: () => calls.push("stop"),
  });
  press("Enter", player);
  calls.length = 0;
  for (const selector of ["input", "textarea", "select", "[contenteditable]", "#core-approval"]) {
    const child = { closest: (query) => query.split(", ").includes(selector) ? {} : null };
    for (const key of ["Escape", "ArrowRight", " ", "Enter"]) press(key, child);
  }
  assert.deepEqual(calls, []);
  assert.equal(sheet.hidden, false);
  assert.equal(state.activeStoryId, seen.id);
  const [reply] = byTag(sheet, "TEXTAREA");
  press("Enter", reply);
  press("Escape", reply);
  assert.deepEqual(calls, ["prevent", "stop", "focus"]);
  assert.equal(sheet.hidden, true);
  assert.equal(sheet.childNodes.length, 0);
  assert.equal(state.activeStoryId, seen.id);
});
test("reread approval requires a laid out table, its end and the exact digest suffix", async () => {
  const model = { ...card, hem05_state: "REREAD", params_digest: "sha256:" + "0".repeat(58) + "abc123" };
  for (const narration_conflict of [false, true]) {
    const root = fakeDocument.createElement("aside"), decisions = [];
    const log = planeB();
    renderEffectCard({ ...model, narration_conflict }, root, { ...log, onDecision: (d) => decisions.push(d) });
    assert.deepEqual(log.codes, narration_conflict ? ["E_EFFECT_CARD_NARRATION_FORGED"] : []);
    const params = byTag(root, "DIV").find((el) => el.listeners.has("scroll"));
    const [input] = byTag(root, "INPUT");
    const approve = byTag(root, "BUTTON").find((b) => b.textContent === "Approve");
    const deny = byTag(root, "BUTTON").find((b) => b.textContent === "Deny");
    const type = (value) => {
      input.value = value;
      input.listeners.get("input")[0]();
    };
    assert.equal(approve.disabled, true);
    assert.ok(!deny.disabled);
    Object.assign(params, { scrollTop: 0, scrollHeight: 0, clientHeight: 0 });
    params.listeners.get("focus")[0]();
    type("abc123");
    assert.equal(approve.disabled, true);
    await approve.click();
    await deny.click();
    assert.deepEqual(decisions.map((d) => d.decision), ["deny"]);
    assert.equal(decisions[0].reread_scrolled, false);
    Object.assign(params, { scrollTop: 48, scrollHeight: 100, clientHeight: 50 });
    params.listeners.get("scroll")[0]();
    assert.equal(approve.disabled, true);
    type("123abc");
    params.scrollTop = 49;
    params.listeners.get("scroll")[0]();
    assert.equal(approve.disabled, true);
    type("abc123");
    assert.equal(approve.disabled, narration_conflict);
    type("abc12");
    assert.equal(approve.disabled, true);
    type("abc123");
    await approve.click();
    assert.deepEqual(decisions.map((d) => d.decision), narration_conflict ? ["deny"] : ["deny", "approve"]);
    if (!narration_conflict) assert.equal(decisions[1].reread_suffix, "abc123");
  }
});

test("changing pins preserves the telemetry rung for unpin", async () => {
  const { root, state } = view({ rung: "R2_exception_feed" });
  const controls = byClass(root, "rung");
  await controls[2].click();
  await controls[3].click();
  assert.equal(state.rung, "R4_mission_board");
  assert.equal(state.telemetryRung, "R2_exception_feed");
  await controls[3].click();
  assert.equal(state.pinned, false);
  assert.equal(state.rung, "R2_exception_feed");
  assert.equal(controls[1].getAttribute("aria-current"), "true");
});

test("story-only banner IDs are independent and overflow retains the latest seven", () => {
  const log = planeB(), scheduler = createQuietWindowScheduler(log);
  for (const banner of [{}, { id: " " }, { story_id: 1 }]) {
    refused("E_BANNER_QUIET_WINDOW", log, () => scheduler.enqueue(banner, {}, 0), scheduler.state);
  }
  for (const story_id of ["first", "second"]) scheduler.enqueue({ story_id }, {}, 0);
  assert.equal(scheduler.state().banners.length, 2);
  assert.equal(scheduler.dismiss("first").banner.story_id, "first");
  assert.equal(scheduler.expand("second").banner.story_id, "second");
  for (let i = 0; i < 10; i++) {
    assert.throws(() => scheduler.enqueue({ project_id: "p", story_id: String(i) }, {}, 0), { code: "E_UX_ALARM_BUDGET" });
  }
  const [digest] = scheduler.state().digestStories;
  assert.equal(digest.count, 10);
  assert.deepEqual(digest.body.items.map((row) => row.event_id), ["3", "4", "5", "6", "7", "8", "9"]);
});
