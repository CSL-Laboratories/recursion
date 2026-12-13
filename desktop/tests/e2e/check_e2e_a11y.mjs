// UI-TEST-1 Leg 3 (U4.1 to U4.7): D48 zero egress, zero runtime errors, the DOM and ARIA contract, the approval
// region that nothing covers or themes, offline axe-core, target size, contrast and focus, and a structural layout
// snapshot. Runs after the GUI and desktop legs of the same engine, so U4.1 and U4.2 judge every page of the run.
// axe-core is read from node_modules beside this file and evaluated in the page (no network, no edit of
// desktop/ui/); U4.5 and U4.6 wait for UI-3T-1 (UI_A11Y_WCAG22), whose fixes they hold the window to.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { bridge as desktopBridge } from "./check_e2e_desktop.mjs";
import { d48Allowed, need, runCheck } from "./run_ui_e2e.mjs";

export const CHECKS = Object.freeze(["U4.1", "U4.2", "U4.3", "U4.4", "U4.5", "U4.6", "U4.7"]);
const LIVE = "/ui/__harness_live.html";
const LAYOUT_BUCKET = 4;

async function live(env, overrides = {}) {
  const b = desktopBridge(overrides);
  const opened = await env.open({ binding: (method, params) => b.handler(method, params) });
  await opened.page.goto(env.ui(LIVE));
  await opened.page.waitForFunction(() => globalThis.__recursionLive !== undefined);
  await opened.page.waitForFunction(() => document.querySelectorAll("table.runs tr").length > 1);
  return opened;
}

function layoutTree() {
  const bucket = (n) => Math.round(n / 4) * 4;
  const out = [];
  for (const node of document.querySelectorAll("header, nav, main, section, aside, footer, h1, h2, h3, table, tr, "
    + "th, td, button, input, textarea, label, ul, ol, li, p, [role]")) {
    const r = node.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) continue;
    out.push([node.tagName, node.getAttribute("role") || "", node.id || "", bucket(r.x), bucket(r.y),
      bucket(r.width), bucket(r.height)].join(":"));
  }
  return out.join("|");
}

export async function run(env) {
  await runCheck(env, "U4.1", async () => {
    // The filter is live: a page of a context of its own that asks for an outside address is refused and counted
    // there (not in the run's counters); then the run itself must show no egress and no CSP violation.
    const browser = env.browserForProbe;
    let refused = 0;
    if (browser) {
      const context = await browser.newContext();
      await context.route("**/*", (route) => {
        if (d48Allowed(route.request().url(), env.ports)) return route.continue();
        refused += 1;
        return route.abort("blockedbyclient");
      });
      const page = await context.newPage();
      await page.setContent('<img src="https://example.invalid/ping.png" alt="">');
      await page.waitForTimeout(300);
      await context.close();
      need(refused >= 1, "d48_browser_egress_attempt", "the egress filter let an outside request through");
    }
    need(env.counters.d48_blocked_requests === 0, "d48_browser_egress_attempt", env.egress.join(" "));
    need(env.counters.csp_violations === 0, "d48_browser_egress_attempt", "a CSP violation");
  });

  await runCheck(env, "U4.2", async () => {
    const { console_errors: c, page_errors: p, unhandled_rejections: u } = env.counters;
    need(c === 0 && p === 0 && u === 0, "browser_runtime_error", `console=${c} page=${p} rejections=${u}`);
  });

  await runCheck(env, "U4.3", async () => {
    const { page, done } = await live(env);
    try {
      const found = await page.evaluate(() => {
        const one = (selector) => document.querySelectorAll(selector).length === 1;
        return {
          landmarks: ["header.core-bar", "nav[aria-label]", "main#workspace[data-theme-scope]",
            'aside#core-approval[aria-live="assertive"]', "footer"].every(one),
          status: ["link-state", "status-line", "stop-answers"].every(
            (id) => document.getElementById(id)?.getAttribute("role") === "status"),
          headers: [...document.querySelectorAll("table.runs th")].every((th) => th.getAttribute("scope") === "col"),
        };
      });
      need(found.landmarks, "dom_aria_contract_broken", "a landmark is missing or doubled");
      need(found.status, "dom_aria_contract_broken", "a live status region lost role=status");
      need(found.headers, "dom_aria_contract_broken", "a column header without scope=col");
    } finally {
      await done("u4-3");
    }
  });

  await runCheck(env, "U4.4", async () => {
    const { page, done } = await live(env);
    try {
      await page.click('nav button[data-view="plugins"]');
      await page.click('nav button[data-view="runs"]');
      const seen = await page.evaluate(async () => {
        const region = document.getElementById("core-approval");
        const before = getComputedStyle(region);
        const colours = [before.backgroundColor, before.color];
        const { applyTheme } = await import(new URL("js/views.js", document.baseURI).href);
        applyTheme(document.getElementById("workspace"),
          { bg: "#000000", fg: "#ffffff", muted: "#cccccc", accent: "#ffcc00", border: "#888888" });
        window.scrollTo(0, document.body.scrollHeight);
        const r = region.getBoundingClientRect();
        const inset = 4;
        const points = [[r.left + r.width / 2, r.top + r.height / 2], [r.left + inset, r.top + inset],
          [r.right - inset, r.top + inset], [r.left + inset, r.bottom - inset], [r.right - inset, r.bottom - inset]];
        const top = points.map(([x, y]) => {
          const first = document.elementsFromPoint(x, y)[0];
          return first === region || region.contains(first);
        });
        const after = getComputedStyle(region);
        return { top, position: after.position, z: after.zIndex,
          kept: after.backgroundColor === colours[0] && after.color === colours[1] };
      });
      need(seen.top.every(Boolean), "approval_occluded_or_themed", `covered at ${JSON.stringify(seen.top)}`);
      need(seen.position === "fixed" && seen.z === "2147483647", "approval_occluded_or_themed", "not fixed on top");
      need(seen.kept, "approval_occluded_or_themed", "a workspace theme changed the core's region");
    } finally {
      await done("u4-4");
    }
  });

  await runCheck(env, "U4.5", async () => {
    if (env.stages.UI_A11Y_WCAG22 !== true) return { verdict: "NOT_RUN", word: "pillar_absent" };
    const source = readFileSync(new URL("./node_modules/axe-core/axe.min.js", import.meta.url), "utf8");
    const { page, done } = await live(env);
    try {
      await page.evaluate(source);
      const serious = await page.evaluate(async () => {
        const result = await globalThis.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"] });
        return result.violations.filter((v) => v.impact === "critical" || v.impact === "serious").length;
      });
      env.counters.axe_critical_serious += serious;
      need(serious === 0, "wcag_axe_violation", `${serious} critical or serious`);
    } finally {
      await done("u4-5");
    }
  });

  await runCheck(env, "U4.6", async () => {
    if (env.stages.UI_A11Y_WCAG22 !== true) return { verdict: "NOT_RUN", word: "pillar_absent" };
    const { page, done } = await live(env);
    try {
      const small = await page.$$eval("button, a, input, textarea", (nodes) => nodes.filter((n) => {
        const r = n.getBoundingClientRect();
        return r.width > 0 && (r.width < 24 || r.height < 24);
      }).length);
      need(small === 0, "a11y_geometry_or_focus_failed", `${small} target(s) under 24x24`);
      const hidden = [];
      for (let i = 0; i < 40; i += 1) {
        await page.keyboard.press("Tab");
        hidden.push(await page.evaluate(() => {
          const focus = document.activeElement?.getBoundingClientRect();
          const approval = document.getElementById("core-approval").getBoundingClientRect();
          return focus ? focus.bottom > approval.top && focus.top < approval.bottom : false;
        }));
      }
      need(!hidden.some(Boolean), "a11y_geometry_or_focus_failed", "focus went under the approval region");
    } finally {
      await done("u4-6");
    }
  });

  await runCheck(env, "U4.7", async () => {
    const digests = [];
    for (let i = 0; i < 2; i += 1) {
      const { page, done } = await live(env);
      try {
        const tree = await page.evaluate(layoutTree);
        digests.push(createHash("sha256").update(tree).digest("hex"));
      } finally {
        await done(i === 0 ? "u4-7" : null);
      }
    }
    process.stderr.write(`${env.engine} U4.7 layout sha256 ${digests[0]} (bucket ${LAYOUT_BUCKET} px)\n`);
    need(digests[0] === digests[1], "layout_regression", "two loads of the same window laid out differently");
  });
}
