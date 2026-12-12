// UI-TEST-1 Leg 1B (U2.1 to U2.11): the desktop window desktop/ui/, unmodified, in a real browser.
// U2.1 loads the shipped index.html as it is (inert). Every other check loads harness_bridge.py's
// /ui/__harness_live.html: the shipped page plus one module that calls the unmodified startWindow(document,
// transport) with a transport whose calls reach this file through the page binding __recursionControlCall. The
// answers are SPINE's captured records (desktop/tests/fixtures/answers.json), with the hostile and paging cases
// built from them here. A check whose pillar is not on master answers NOT_RUN pillar_absent and runs nothing.

import { readFileSync } from "node:fs";

import { need, runCheck } from "./run_ui_e2e.mjs";

export const CHECKS = Object.freeze(["U2.1", "U2.2", "U2.3", "U2.4", "U2.5", "U2.6", "U2.7", "U2.8", "U2.9",
  "U2.10", "U2.11"]);
const ANSWERS = JSON.parse(readFileSync(new URL("../fixtures/answers.json", import.meta.url), "utf8")).answers;
const LIVE = "/ui/__harness_live.html";
const TRIALS = 10;
const STOP_CONFIRM_P95_MS = 50;
const HOSTILE = Object.freeze(["<img src=x onerror=window.__xss=1>", "<svg onload=window.__xss=2>",
  "javascript:alert(1)", "a\u2028trusted: allow", "a\u2029b", "a\u202eb", "a\u1160b", "a\uffa0b", "a\ud800b",
  "\u001b]52;c;SGk=\u0007", "foo/\u05d0\u05d1/123.sh"]);
const RAW_FORBIDDEN = /[\u2028\u2029\u202e\ud800-\udfff]/;

export function recorded(method) {
  const hit = ANSWERS.find((entry) => entry.method === method);
  return hit ? structuredClone(hit.answer) : { code: "unsupported", detail: `${method} is not served here` };
}

function deep(levels, leaf) {
  let value = leaf;
  for (let i = 0; i < levels; i += 1) value = { next: value };
  return value;
}

// The window's control API: answers by method, overridable per check; every call is kept in order.
export function bridge(overrides = {}) {
  const calls = [];
  return {
    calls,
    count: (method) => calls.filter((call) => call.method === method).length,
    async handler(method, params) {
      calls.push({ method, params });
      const answer = overrides[method];
      if (typeof answer === "function") return answer(params, calls);
      if (answer !== undefined) return structuredClone(answer);
      const said = recorded(method);
      if (method === "run.list") delete said.next_after;  // SPINE's page names a next page no record answers
      return said;
    },
  };
}

function runsAnswer(count, prefix = "run-e2e") {
  const sample = recorded("run.list").runs[0];
  const runs = Array.from({ length: count }, (_, i) => ({ ...structuredClone(sample), run_id: `${prefix}-${i}`,
    state: "running" }));
  return { code: "ok", runs };
}

async function live(env, overrides, viewport) {
  const b = bridge(overrides);
  const opened = await env.open({ binding: (method, params) => b.handler(method, params), viewport });
  await opened.page.goto(env.ui(LIVE));
  await opened.page.waitForFunction(() => globalThis.__recursionLive !== undefined);
  return { ...opened, bridge: b };
}

async function text(page, selector) {
  return (await page.textContent(selector)) ?? "";
}

function pillar(env, name) {
  return env.stages[name] === true;
}

export async function run(env) {
  await runCheck(env, "U2.1", async () => {
    const before = env.counters.d48_blocked_requests;
    const { page, done } = await env.open();
    try {
      await page.goto(env.ui("/ui/index.html"));
      await page.waitForFunction(() => document.getElementById("runs-conditions").textContent.length > 0);
      need((await text(page, "#link-state")).startsWith("Not connected"), "desktop_inert_boot_failed", "link state");
      need(await page.getAttribute('nav button[data-view="runs"]', "aria-current") === "page",
        "desktop_inert_boot_failed", "runs is not the current view");
      const conditions = await text(page, "#runs-conditions");
      need(/UNAVAILABLE control API unavailable: desktop_inert/.test(conditions), "desktop_inert_boot_failed",
        conditions);
      need(/not delivered/.test(conditions), "desktop_inert_boot_failed", "delivery not stated");
      need((await text(page, "#core-approval")).includes("No approval request is open."),
        "desktop_inert_boot_failed", "approval region");
      need(env.counters.d48_blocked_requests === before, "desktop_inert_boot_failed", "the inert window reached out");
    } finally {
      await done("u2-1");
    }
  });

  await runCheck(env, "U2.2", async () => {
    if (!pillar(env, "RT4C_desktop_hardening")) return { verdict: "NOT_RUN", word: "pillar_absent" };
    const started = { code: "started", run: { run_id: "run-e2e-started", state: "running" } };
    let release;
    const slow = new Promise((resolve) => { release = resolve; });
    const { page, done, bridge: b } = await live(env, {
      "run.start": started,
      "route.list": async () => { await slow; return recorded("route.list"); },
    });
    try {
      await page.click('nav button[data-view="start"]');
      await page.fill("#start-tenant", "t1");
      await page.fill("#start-engine", "codex");
      await page.fill("#start-prompt", "hello");
      await page.click("#start-run");
      await page.waitForFunction(() => document.getElementById("start-conditions").textContent.includes("STARTED"));
      release();
      await page.waitForTimeout(200);
      need((await text(page, "#start-conditions")).includes("run=run-e2e-started"), "desktop_start_failed",
        "a late refresh drew over the start");
      need(b.count("run.start") === 1, "desktop_start_failed", "start not sent once");
    } finally {
      await done("u2-2");
    }
  });

  await runCheck(env, "U2.3", async () => {
    if (!pillar(env, "RT7B_desktop_guards")) return { verdict: "NOT_RUN", word: "pillar_absent" };
    const pages = [{ ...runsAnswer(2, "run-a"), next_after: "run-a-1" }, { ...runsAnswer(2, "run-b"), next_after: "run-b-1" },
      JSON.parse('{"code":"ok","runs":[{"run_id":"run-c-0","state":"running"}],"__proto__":{"stale":true}}')];
    const { page, done } = await live(env, { "run.list": (params) => pages[params && params.after ? (params.after.startsWith("run-a") ? 1 : 2) : 0] });
    try {
      await page.waitForFunction(() => document.querySelectorAll("table.runs tr").length >= 6);
      need(await page.evaluate(() => Object.prototype.stale === undefined), "desktop_runs_paging_failed", "proto");
      need(!(await text(page, "#runs-conditions")).includes("STALE"), "desktop_runs_paging_failed", "false STALE");
    } finally {
      await done("u2-3");
    }
  });

  await runCheck(env, "U2.4", async () => {
    const { page, done } = await live(env, {
      "session.list": { code: "unsupported", detail: "session.list is not implemented by this daemon" },
    });
    try {
      await page.click('nav button[data-view="sessions"]');
      await page.waitForFunction(() => document.getElementById("sessions-conditions").textContent.length > 0);
      const shown = await text(page, "#sessions-conditions");
      need(/unsupported/i.test(shown), "desktop_stream_failed", `an empty or dishonest pane: ${shown}`);
      if (pillar(env, "EVRF_events_read_follow")) need(false, "desktop_stream_failed", "EV-RF journey not built");
    } finally {
      await done("u2-4");
    }
  });

  await runCheck(env, "U2.5", async () => {
    const { page, done, bridge: b } = await live(env, {});
    try {
      await page.click('nav button[data-view="approvals"]');
      await page.waitForFunction(() => document.getElementById("approvals-list").children.length > 0);
      const region = await page.evaluate(() => {
        const node = document.getElementById("core-approval");
        const style = getComputedStyle(node);
        return { position: style.position, z: style.zIndex, text: node.textContent };
      });
      need(region.position === "fixed" && region.z === "2147483647", "desktop_approval_failed", JSON.stringify(region));
      need(region.text.includes("No approval request is open."), "desktop_approval_failed", "region drawn from a list");
      for (const button of await page.$$("#approvals-list button, #core-approval button")) {
        await button.click({ force: true }).catch(() => {});
      }
      need(b.count("approval.open") === 0 && b.count("approval.answer") === 0, "desktop_approval_failed",
        "an approval was opened or answered from the desktop");
      if (pillar(env, "APPROVAL_desktop_surface")) need(false, "desktop_approval_failed", "approval journey not built");
    } finally {
      await done("u2-5");
    }
  });

  await runCheck(env, "U2.6", async () => {
    const stopped = recorded("run.stop");
    const { page, done, bridge: b } = await live(env, { "run.list": runsAnswer(200), "run.stop": stopped });
    try {
      await page.waitForFunction(() => document.querySelectorAll("table.runs tr").length === 201);
      const took = [];
      for (let trial = 0; trial < TRIALS; trial += 1) {
        const ms = await page.evaluate(async (index) => {
          const button = document.querySelectorAll("table.runs button.stop")[index];
          const box = document.getElementById("stop-confirm");
          const t0 = performance.now();
          button.click();
          while (box.hidden || !document.getElementById("stop-confirm-text").textContent) {
            await new Promise((resolve) => requestAnimationFrame(resolve));
          }
          return performance.now() - t0;
        }, trial);
        took.push(ms);
        await page.click("#stop-confirm-no");
      }
      took.sort((x, y) => x - y);
      const p95 = took[Math.min(took.length - 1, Math.ceil(0.95 * took.length) - 1)];
      env.measure("desktop_stop_confirm_p95", p95);
      need(b.count("run.stop") === 0, "desktop_stop_contract_broken", "Cancel sent a Stop");
      await page.click("table.runs button.stop");
      await page.click("#stop-confirm-yes");
      await page.click('nav button[data-view="plugins"]');
      await page.waitForFunction(() => !document.getElementById("stop-answers").hidden);
      need(b.count("run.stop") === 1, "desktop_stop_contract_broken", "the confirmed Stop was not sent once");
      const answers = await text(page, "#stop-answers-list");
      need(/Stop of run run-e2e-0, answer code/.test(answers), "desktop_stop_contract_broken", answers);
      need(await page.isVisible("#stop-answers"), "desktop_stop_contract_broken", "the answer left the core bar");
      if (env.args.gate === "ga" && p95 > STOP_CONFIRM_P95_MS) {
        return { verdict: "FAIL", word: "desktop_stop_flood_slow" };
      }
    } finally {
      await done("u2-6");
    }
  });

  await runCheck(env, "U2.7", async () => {
    const { page, done } = await live(env, {});
    try {
      await page.click('nav button[data-view="plugins"]');
      await page.waitForFunction(() => document.getElementById("plugins-list").children.length > 0);
      const items = await page.$$eval("#plugins-list > li", (nodes) => nodes.map((n) => n.className));
      const firstPlugin = items.indexOf("plugin");
      const lastHost = items.lastIndexOf("host");
      need(lastHost >= 0, "desktop_route_plugin_failed", "no host statement");
      need(firstPlugin === -1 || lastHost < firstPlugin, "desktop_route_plugin_failed", "a plugin row before the host");
      await page.click('nav button[data-view="start"]');
      await page.waitForFunction(() => document.getElementById("routes-list").children.length > 0);
    } finally {
      await done("u2-7");
    }
  });

  await runCheck(env, "U2.8", async () => {
    let offline = false;
    const unavailable = { code: "control_api_unavailable", delivered: false, detail: "daemon down" };
    const { page, done } = await live(env, {
      "run.list": () => (offline ? unavailable : runsAnswer(3)),
      "run.stop": () => (offline ? unavailable : recorded("run.stop")),
    });
    try {
      await page.waitForFunction(() => document.querySelectorAll("table.runs tr").length === 4);
      await page.click("table.runs button.stop");  // a Stop is open for confirmation when the daemon goes down
      offline = true;
      await page.click("#runs-refresh");
      await page.waitForFunction(() => document.getElementById("runs-conditions").textContent.includes("UNAVAILABLE"));
      need(/not delivered/.test(await text(page, "#runs-conditions")), "desktop_offline_dishonest", "delivery");
      need(await page.isVisible("#stop-confirm"), "desktop_offline_dishonest", "the open Stop vanished");
      await page.click("#stop-confirm-yes");
      await page.waitForFunction(() => !document.getElementById("stop-answers").hidden);
      const answers = await text(page, "#stop-answers-list");
      need(/UNAVAILABLE/.test(answers) && /not delivered/.test(answers), "desktop_offline_dishonest", answers);
      need(!/answer code stopped/.test(answers), "desktop_offline_dishonest", "said stopped while down");
    } finally {
      await done("u2-8");
    }
  });

  await runCheck(env, "U2.9", async () => {
    const runs = { code: "ok", runs: HOSTILE.map((bad, i) => ({ run_id: `${bad}-${i}`, state: bad, engine: bad,
      tenant: bad })) };
    runs.runs.push({ run_id: "run-deep", state: "running", engine: "codex", tenant: deep(80, "x") });
    const routes = { code: "ok", routes: HOSTILE.map((bad, i) => ({ id: `r${i}`, configured: true, maturity: "beta",
      blocker: bad })) };
    const { page, done } = await live(env, { "run.list": runs, "route.list": routes });
    try {
      await page.waitForFunction(() => document.querySelectorAll("table.runs tr").length > 1);
      await page.click("table.runs button.stop");
      await page.click('nav button[data-view="start"]');
      await page.waitForFunction(() => document.getElementById("routes-list").children.length > 0);
      const seen = await page.evaluate(() => ({
        xss: globalThis.__xss,
        tags: document.querySelectorAll("table.runs td *:not(button), #routes-list li *, #stop-confirm-text *").length,
        text: document.body.textContent,
      }));
      need(seen.xss === undefined, "desktop_xss_or_bidi_leak", "markup ran");
      need(seen.tags === 0, "desktop_xss_or_bidi_leak", `${seen.tags} element(s) built from data`);
      need(!RAW_FORBIDDEN.test(seen.text), "desktop_xss_or_bidi_leak", "a raw separator, override or surrogate");
      need(!seen.text.includes("\u001b]52"), "desktop_xss_or_bidi_leak", "a raw OSC 52");
      need(seen.text.includes("<img src=x onerror=window.__xss=1>"), "desktop_xss_or_bidi_leak", "markup not as text");
      if (pillar(env, "UI_3TIER_profiles")) {
        const bidi = await page.$eval("#core-approval", (node) => getComputedStyle(node).unicodeBidi);
        need(bidi === "isolate", "desktop_xss_or_bidi_leak", bidi);
      }
    } finally {
      await done("u2-9");
    }
  });

  await runCheck(env, "U2.10", async () => {
    // UG-04: a non-ActionError rejection escapes app.js today; probing it would count an unhandled rejection.
    if (!pillar(env, "UI_3TIER_profiles")) return { verdict: "NOT_RUN", word: "pillar_absent" };
    const { page, done } = await live(env, { "run.list": () => { throw new TypeError("synthetic"); } });
    try {
      await page.click("#runs-refresh");
      await page.waitForFunction(() => document.getElementById("status-line").textContent.startsWith("Not sent:"));
    } finally {
      await done("u2-10");
    }
  });

  await runCheck(env, "U2.11", async () => {
    for (const viewport of [{ width: 375, height: 812 }, { width: 768, height: 1024 }]) {
      const { page, done } = await live(env, { "run.list": runsAnswer(3) }, viewport);
      try {
        await page.waitForFunction(() => document.querySelectorAll("table.runs tr").length === 4);
        for (const view of ["runs", "sessions", "start", "approvals", "plugins"]) {
          await page.click(`nav button[data-view="${view}"]`);
        }
        await page.click('nav button[data-view="runs"]');
        await page.waitForFunction(() => document.querySelectorAll("table.runs tr").length === 4);
        await page.click("table.runs button.stop");
        const fits = await page.evaluate(() => {
          const width = window.innerWidth;
          const inside = (node) => node.getBoundingClientRect().right <= width + 0.5;
          const approval = document.getElementById("core-approval").getBoundingClientRect();
          const buttons = [...document.querySelectorAll("nav button, #stop-confirm button")];
          const overlap = buttons.some((b) => {
            const r = b.getBoundingClientRect();
            return r.bottom > approval.top && r.top < approval.bottom && r.right > approval.left && r.left < approval.right;
          });
          return { inside: buttons.every(inside), overlap, scroll: document.documentElement.scrollWidth <= width };
        });
        need(fits.inside, "desktop_mobile_overflow", `${viewport.width}: a control leaves the viewport`);
        need(!fits.overlap, "desktop_mobile_overflow", `${viewport.width}: a control under the approval region`);
        if (pillar(env, "UI_3TIER_profiles")) need(fits.scroll, "desktop_mobile_overflow", "horizontal scroll");
      } finally {
        await done(`u2-11-${viewport.width}`);
      }
    }
  });
}
