// UI-TEST-1 Leg 1A (U1.1 to U1.8): the loopback GUI of daemon/gui.py with gui/surface.py, in a real browser.
// harness_bridge.py runs the real LoopbackGUI and DeviceDoor on Linux over a scripted control transport; off Linux
// it starts no GUI, and guiAbsent() names what each check here is then, by the platform the bridge reports.

import net from "node:net";

import { need, runCheck } from "./run_ui_e2e.mjs";

export const CHECKS = Object.freeze(["U1.1", "U1.2", "U1.3", "U1.4", "U1.5", "U1.6", "U1.7", "U1.8"]);
const CSP = /^default-src 'none'; style-src 'sha256-[A-Za-z0-9+/=]+'; form-action 'self'; frame-ancestors 'none'; /;
const HOLD_SOCKETS = 16; // MAX_REQUEST_THREADS of daemon/gui.py
const STOP_UNDER_LOAD_MS = 2000; // GUI_PAGE_MS

async function page(env, cookie = true) {
  return env.open({ cookie });
}

// Sixteen readers that send a request line and never finish their headers, holding every ordinary thread.
async function saturate(env) {
  const sockets = [];
  for (let i = 0; i < HOLD_SOCKETS; i += 1) {
    const socket = net.connect(env.info.gui_port, "127.0.0.1");
    await new Promise((resolve, reject) => { socket.once("connect", resolve); socket.once("error", reject); });
    socket.write("GET /read?command=operator.health.inspect HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    sockets.push(socket);
  }
  return () => sockets.forEach((socket) => socket.destroy());
}

// With no GUI port: win32 has no device door (NOT_APPLICABLE, pinned in UI_PLATFORM_CAPS); darwin waits for its
// daemon pillar (NOT_RUN pillar_absent while CHECK4_darwin_daemon is False in UI_STAGE_CAPS); on Linux the bridge
// starts the GUI, so its absence is a failure of every check.
export function guiAbsent(platform) {
  if (platform === "win32") return { verdict: "NOT_APPLICABLE", word: "no_device_door_on_win32" };
  if (platform === "darwin") return { verdict: "NOT_RUN", word: "pillar_absent" };
  return { verdict: "FAIL", word: "gui_not_started" };
}

export async function run(env) {
  if (typeof env.info.gui_port !== "number") {
    const absent = guiAbsent(env.info.platform);
    for (const id of CHECKS) env.record(id, absent.verdict, absent.word, 0);
    return;
  }
  await env.mode("normal");

  await runCheck(env, "U1.1", async () => {
    const { page: p, done } = await page(env, false);
    try {
      const answer = await p.goto(env.gui("/"));
      need(answer.status() === 401, "gui_auth_bypass", `status ${answer.status()}`);
      const body = await p.textContent("body");
      need(body.includes("Refused: device_not_authenticated"), "gui_auth_bypass", "no refusal text");
      need(!body.includes(env.info.token) && !body.includes("engine:codex"), "gui_auth_bypass", "leaked");
    } finally {
      await done("u1-1");
    }
  });

  await runCheck(env, "U1.2", async () => {
    const { page: p, done } = await page(env);
    try {
      const answer = await p.goto(env.gui("/"));
      need(answer.status() === 200, "gui_overview_failed", `status ${answer.status()}`);
      need((await p.title()).startsWith("Overview"), "gui_overview_failed", "title");
      const headers = answer.headers();
      need(CSP.test(headers["content-security-policy"] ?? ""), "gui_overview_failed", "CSP header");
      need(headers["referrer-policy"] === "same-origin", "gui_overview_failed", "Referrer-Policy");
      need((await p.locator("table tbody tr").count()) >= 1, "gui_overview_failed", "no route row");
    } finally {
      await done("u1-2");
    }
  });

  await runCheck(env, "U1.3", async () => {
    const { page: p, done } = await page(env);
    try {
      const answer = await p.goto(env.gui("/read?command=operator.health.inspect"));
      need(answer.status() === 200, "gui_o7_read_failed", `status ${answer.status()}`);
      const shown = await p.textContent('section[aria-label="Visibility"]');
      for (const key of ["uncertainty", "refusal", "stale_data", "reconciliation"]) {
        need(shown.includes(key), "gui_o7_read_failed", `visibility ${key}`);
      }
    } finally {
      await done("u1-3");
    }
  });

  await runCheck(env, "U1.4", async () => {
    const { page: p, done } = await page(env);
    try {
      await p.goto(env.gui("/"));
      let posts = 0;
      p.on("request", (request) => { if (request.method() === "POST") posts += 1; });
      const form = p.locator('form[action="/action"]').first();
      await form.locator('button[type="submit"]').click();
      await p.waitForTimeout(200);
      need(posts === 0, "gui_action_failed", "a form without its confirmation was sent");
      await form.locator('input[type="checkbox"]').check();
      const [answer] = await Promise.all([p.waitForNavigation(), form.locator('button[type="submit"]').click()]);
      need(answer.status() === 200, "gui_action_failed", `status ${answer.status()}`);
      const body = await p.textContent("body");
      need(!body.includes("Contract problem"), "gui_action_failed", "contract alert");
    } finally {
      await done("u1-4");
    }
  });

  await runCheck(env, "U1.5", async () => {
    const { page: p, done } = await page(env);
    const before = (await env.state()).stops.length;
    let release = () => {};
    try {
      await p.goto(env.gui("/"));
      release = await saturate(env);
      await p.fill("#run-id", "run-under-load");
      await p.check("#confirm-stop");
      const began = performance.now();
      const [answer] = await Promise.all([p.waitForNavigation({ timeout: STOP_UNDER_LOAD_MS * 3 }),
        p.click('#stop-h ~ form button[type="submit"]')]);
      const took = performance.now() - began;
      env.measure("gui_stop_under_load_max", took);
      need(answer.status() === 200, "gui_stop_starved", `status ${answer.status()}`);
      // UH-6: measured at every gate, held to its budget at GA only (as enforce_latency holds it in the harness);
      // the status, the Stop shown and the Stop counted once stay asserted at every gate.
      if (env.args.gate === "ga") need(took <= STOP_UNDER_LOAD_MS, "gui_stop_starved", `${Math.round(took)} ms`);
      const shown = await p.textContent('[role="status"]');
      need(/stopped|pending/.test(shown) && !/terminated/.test(shown), "gui_stop_starved", shown);
      need((await env.state()).stops.length === before + 1, "gui_stop_starved", "Stop not counted once");
    } finally {
      release();
      await done("u1-5");
    }
  });

  await runCheck(env, "U1.6", async () => {
    const { page: p, done } = await page(env);
    const before = (await env.state()).stops.length;
    try {
      await p.goto(env.ui("/harness/csrf.html"));
      const [answer] = await Promise.all([p.waitForNavigation(), p.click("#go")]);
      need(answer.status() === 403, "gui_csrf_accepted", `status ${answer.status()}`);
      const body = await p.textContent("body");
      need(/origin_not_allowed|cross_site_request/.test(body), "gui_csrf_accepted", body.slice(0, 200));
      need((await env.state()).stops.length === before, "gui_csrf_accepted", "a cross-origin Stop reached the API");
    } finally {
      await done("u1-6");
    }
  });

  await runCheck(env, "U1.7", async () => {
    const { page: p, done } = await page(env);
    try {
      await env.mode("offline");
      await p.goto(env.gui("/"));
      const home = await p.textContent("main");
      need(home.includes("Route inventory unavailable"), "gui_offline_dishonest", "routes said present");
      await p.fill("#run-id", "run-offline");
      await p.check("#confirm-stop");
      await Promise.all([p.waitForNavigation(), p.click('#stop-h ~ form button[type="submit"]')]);
      const shown = await p.textContent('[role="status"]');
      need(shown.includes("Stop state: unknown") && !/reported by the control API: \S*stopped/.test(shown),
        "gui_offline_dishonest", shown);
    } finally {
      await env.mode("normal");
      await done("u1-7");
    }
  });

  await runCheck(env, "U1.8", async () => {
    const { page: p, done } = await page(env);
    try {
      await env.mode("hostile");
      const home = await p.goto(env.gui("/"));
      need(home.status() === 200, "gui_xss_or_crash", `status ${home.status()}`);
      need(await p.evaluate(() => globalThis.__xss === undefined), "gui_xss_or_crash", "markup ran");
      const text = await p.textContent("main");
      need(text.includes("<script>window.__xss=1</script>"), "gui_xss_or_crash", "the blocker is not shown as text");
      need(text.includes("rejected: not a string"), "gui_xss_or_crash", "a non-string sign-in was not refused");
      const read = await p.goto(env.gui("/read?command=operator.health.inspect"));
      need(read.status() === 200, "gui_xss_or_crash", `status ${read.status()}`);
      need((await p.textContent("main")).includes("[withheld: nested too deeply to show]"), "gui_xss_or_crash",
        "no depth marker");
      need(await p.evaluate(() => globalThis.__xss === undefined), "gui_xss_or_crash", "markup ran");
    } finally {
      await env.mode("normal");
      await done("u1-8");
    }
  });
}
