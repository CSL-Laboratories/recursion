// UI-TEST-1 browser leg: Playwright over chromium and webkit against the loopback GUI (U1.x), the unmodified
// desktop window (U2.x) and the checks around both (U4.x). Run by core/recursion_core/daemon/evidence_ui_harness.py:
//
//   node run_ui_e2e.mjs --python PY --out DIR --results FILE --browsers chromium,webkit --gate progress
//                       --stages JSON [--capture-screenshots]
//
// It starts harness_bridge.py with PY, opens one browser per engine and writes one JSON line per check and engine
// to FILE ({id, engine, verdict, ms, word}), then one counters line and one latency line per engine. Every browser
// context routes every request through a D48 filter: only http://127.0.0.1:<port>/ of the bridge's own ports is
// let through; anything else is aborted and counted (UH-5). console errors, page errors, unhandled rejections and
// CSP violations are counted too (UH-1). Exit 3 when playwright-core is not installed beside this file (the harness
// then reports every browser check NOT_RUN playwright_absent); exit 0 otherwise, whatever the checks found.
//
// A chromium the engine has not downloaded can be named with RECURSION_UI_CHROMIUM_CHANNEL (chrome or msedge, an
// installed browser) or RECURSION_UI_CHROMIUM_PATH. Nothing is downloaded by this file.

import { spawn, spawnSync } from "node:child_process";
import { appendFileSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

import * as a11y from "./check_e2e_a11y.mjs";
import * as desktop from "./check_e2e_desktop.mjs";
import * as gui from "./check_e2e_gui.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const ENGINES = Object.freeze(["chromium", "webkit"]);
export const GATES = Object.freeze(["progress", "ga"]);
export const COUNTERS = Object.freeze(["console_errors", "page_errors", "unhandled_rejections", "csp_violations",
  "d48_blocked_requests", "axe_critical_serious"]);

export function parseArgs(argv) {
  const out = { browsers: ["chromium", "webkit"], gate: "progress", stages: {}, screenshots: false };
  const valueFlags = new Set(["--python", "--out", "--results", "--browsers", "--gate", "--stages"]);
  for (let i = 0; i < argv.length; i += 1) {
    const name = argv[i];
    if (name === "--capture-screenshots") { out.screenshots = true; continue; }
    if (!valueFlags.has(name)) throw new Error(`unknown argument ${name}`);
    if (i + 1 >= argv.length || argv[i + 1].startsWith("--")) throw new Error(`missing value for ${name}`);
    const value = argv[i + 1];
    i += 1;
    if (name === "--python") out.python = value;
    else if (name === "--out") out.out = value;
    else if (name === "--results") out.results = value;
    else if (name === "--browsers") {
      const parts = value.split(",").map((b) => b.trim());
      if (parts.length === 0 || parts.some((b) => b.length === 0) || new Set(parts).size !== parts.length) {
        throw new Error("--browsers takes chromium and webkit");
      }
      out.browsers = parts;
    } else if (name === "--gate") out.gate = value;
    else if (name === "--stages") out.stages = JSON.parse(value);
  }
  if (!out.python || !out.out || !out.results) throw new Error("--python, --out and --results are required");
  if (!GATES.includes(out.gate)) throw new Error("--gate takes progress or ga");
  if (out.browsers.length === 0 || new Set(out.browsers).size !== out.browsers.length
      || !out.browsers.every((b) => ENGINES.includes(b))) {
    throw new Error("--browsers takes chromium and webkit");
  }
  return out;
}

// UH-5: the only addresses a page may reach (the same rule as evidence_ui_harness.d48_allowed).
export function d48Allowed(url, ports) {
  let parts;
  try {
    parts = new URL(url);
  } catch {
    return false;
  }
  const port = Number(parts.port);
  return parts.protocol === "http:" && parts.hostname === "127.0.0.1" && parts.username === ""
    && parts.password === "" && parts.port !== "" && ports.includes(port) && parts.host === `127.0.0.1:${port}`;
}

export class CheckFailed extends Error {
  constructor(word, message) {
    super(message);
    this.word = word;
  }
}

export function need(condition, word, message) {
  if (!condition) throw new CheckFailed(word, message);
}

function waitBridgeExit(child, timeoutMs) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((res) => {
    let done = false;
    const finish = (exited) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      child.off("close", onClose);
      child.off("exit", onClose);
      res(exited);
    };
    const onClose = () => finish(true);
    const timer = setTimeout(() => finish(false), timeoutMs);
    timer.unref?.();
    child.once("close", onClose);
    child.once("exit", onClose);
  });
}

function signalBridgeTree(child, sig) {
  const pid = child?.pid;
  if (!Number.isInteger(pid) || pid <= 0) return null;
  if (process.platform === "win32") {
    try {
      const res = spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        timeout: 3000,
        windowsHide: true,
      });
      if (!res.error) return null;
    } catch { /* Fall back to direct kill below. */ }
    try { child.kill("SIGKILL"); } catch { /* Already exited. */ }
    return null;
  }
  let groupErr = null;
  try { process.kill(-pid, sig); return null; } catch (err) {
    if (err?.code === "ESRCH") return null;
    groupErr = err?.code ?? "ERR";
  }
  try { process.kill(pid, sig); } catch { /* Already exited. */ }
  return groupErr;
}

export async function stopBridge(child, graceMs = 4000) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  try {
    if (child.stdin && !child.stdin.destroyed) child.stdin.end();
  } catch { /* Ignore broken pipe. */ }
  if (await waitBridgeExit(child, graceMs)) return;
  if (process.platform === "win32") {
    signalBridgeTree(child, "SIGKILL");
    await waitBridgeExit(child, 1500);
    return;
  }
  if (signalBridgeTree(child, "SIGTERM") === "EPERM" && process.platform === "darwin") {
    await new Promise((res) => setTimeout(res, 50));
    signalBridgeTree(child, "SIGTERM");
  }
  if (await waitBridgeExit(child, 1200)) return;
  signalBridgeTree(child, "SIGKILL");
  await waitBridgeExit(child, 1500);
}

export function startBridge(python, timeoutMs = 15_000) {
  const child = spawn(python, ["-B", join(HERE, "harness_bridge.py")], {
    cwd: HERE,
    stdio: ["pipe", "pipe", "inherit"],
    detached: process.platform !== "win32",
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1", PYTHONUTF8: "1" },
  });
  child.stdin?.on("error", () => {});
  const lines = createInterface({ input: child.stdout });
  return new Promise((res, rej) => {
    let settled = false;
    const cleanup = () => {
      clearTimeout(timer);
      lines.close();
      child.off("error", onError);
      child.off("exit", onExit);
      lines.off("line", onLine);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      stopBridge(child, 1000).finally(() => rej(err));
    };
    const onError = (err) => fail(new Error(`harness_bridge.py spawn error: ${err.message}`));
    const onExit = (code, sig) => fail(new Error(`harness_bridge.py ended (code=${code}, sig=${sig}) before it said its ports`));
    const onLine = (line) => {
      if (settled) return;
      let info;
      try {
        info = JSON.parse(line);
      } catch (err) {
        fail(new Error(`harness_bridge.py returned invalid JSON: ${err instanceof Error ? err.message : String(err)}`));
        return;
      }
      if (!info || typeof info.ui_port !== "number") {
        fail(new Error("harness_bridge.py startup payload missing ui_port"));
        return;
      }
      settled = true;
      cleanup();
      child.stdout.resume();
      res({ child, info });
    };
    const timer = setTimeout(() => fail(new Error(`harness_bridge.py startup timed out after ${timeoutMs}ms`)), timeoutMs);
    timer.unref?.();
    child.once("error", onError);
    child.once("exit", onExit);
    lines.once("line", onLine);
  });
}

function launchOptions(engine) {
  const options = { headless: true };
  if (engine === "chromium" && process.env.RECURSION_UI_CHROMIUM_CHANNEL) {
    options.channel = process.env.RECURSION_UI_CHROMIUM_CHANNEL;
  }
  if (engine === "chromium" && process.env.RECURSION_UI_CHROMIUM_PATH) {
    options.executablePath = process.env.RECURSION_UI_CHROMIUM_PATH;
  }
  return options;
}

// Chromium logs a refused response ("Failed to load resource: the server responded with a status of 401") as a
// console error; the checks assert those statuses themselves, so such a line is not a runtime error of the page.
export const RESPONSE_STATUS_LINE = /^Failed to load resource: the server responded with a status of [45][0-9][0-9]\b/;

// UH-1 across documents: each CSP violation and unhandled rejection is reported to the context the moment it fires,
// under its document's own random name and its number there, so the count outlives the navigation or reload that
// replaces that document. done() also reads every live document, for an event whose report did not arrive.
const TRAPS = () => {
  const seen = { doc: `${Date.now().toString(36)}.${Math.random().toString(36).slice(2)}`, csp: 0, rejections: 0 };
  globalThis.__uiE2e = seen;
  const count = (kind) => {
    seen[kind] += 1;
    try {
      const sent = globalThis.__uiE2eReport(kind, seen.doc, seen[kind]);
      if (sent && typeof sent.catch === "function") sent.catch(() => {});
    } catch {
      // no binding in this document: done() reads its count instead
    }
  };
  globalThis.addEventListener("securitypolicyviolation", () => count("csp"));
  globalThis.addEventListener("unhandledrejection", () => count("rejections"));
};

// Counts each trapped event once, keyed by its document and its number there, whether the binding reported it,
// done() read it, or both.
function trapCounter(counters) {
  const fields = { csp: "csp_violations", rejections: "unhandled_rejections" };
  const keys = new Set();
  const add = (kind, doc, n) => {
    if (!Object.hasOwn(fields, kind) || typeof doc !== "string" || !Number.isInteger(n) || n < 1) return;
    const key = `${kind}/${doc}/${n}`;
    if (keys.has(key)) return;
    keys.add(key);
    counters[fields[kind]] += 1;
  };
  return {
    report: add,
    read(seen) {
      if (!seen || typeof seen.doc !== "string") return;
      for (const kind of Object.keys(fields)) {
        const total = Number.isInteger(seen[kind]) ? seen[kind] : 0;
        for (let n = 1; n <= total; n += 1) add(kind, seen.doc, n);
      }
    },
  };
}

export function environment(browser, engine, args, info) {
  const counters = Object.fromEntries(COUNTERS.map((name) => [name, 0]));
  const latency = {};
  const ports = [info.ui_port, info.gui_port].filter((port) => typeof port === "number");
  const base = `http://127.0.0.1:${info.ui_port}`;
  const env = {
    engine, args, info, counters, latency, ports, stages: args.stages, egress: [], browserForProbe: browser,
    ui: (path) => `${base}${path}`,
    gui: (path) => `http://127.0.0.1:${info.gui_port}${path}`,
    records: [],
    record(id, verdict, word, ms) {
      env.records.push({ id, engine, verdict, word, ms: Math.max(0, Math.round(ms)) });
    },
    measure(name, value) {
      latency[name] = Math.max(latency[name] ?? 0, Math.round(value));
    },
    async mode(mode) {
      const answer = await fetch(`${base}/harness/mode`, { method: "POST", body: mode });
      need(answer.ok, "bridge_mode_refused", `the bridge refused mode ${mode}`);
    },
    async state() {
      return (await fetch(`${base}/harness/state`)).json();
    },
    // A page in a context of its own, with the D48 filter and the runtime traps; done() reads its counts.
    async open({ viewport = { width: 1280, height: 800 }, binding = null, cookie = false } = {}) {
      const context = await browser.newContext({ viewport, javaScriptEnabled: true });
      await context.route("**/*", (route) => {
        const url = route.request().url();
        if (d48Allowed(url, ports)) return route.continue();
        counters.d48_blocked_requests += 1;
        env.egress.push(url);
        return route.abort("blockedbyclient");
      });
      if (cookie && info.token) {
        await context.addCookies([{ name: "recursion_device", value: info.token, domain: "127.0.0.1", path: "/" }]);
      }
      const traps = trapCounter(counters);
      await context.exposeBinding("__uiE2eReport", (source, kind, doc, n) => { traps.report(kind, doc, n); });
      await context.addInitScript(TRAPS);
      const page = await context.newPage();
      page.on("console", (message) => {
        if (message.type() === "error" && !RESPONSE_STATUS_LINE.test(message.text())) counters.console_errors += 1;
      });
      page.on("pageerror", () => { counters.page_errors += 1; });
      if (binding) await page.exposeFunction("__recursionControlCall", binding);
      return {
        page,
        async done(name) {
          for (const open of context.pages()) {
            try {
              traps.read(await open.evaluate(() => globalThis.__uiE2e ?? null));
            } catch {
              // a page between documents has none to read; its earlier documents reported as their events fired
            }
          }
          if (args.screenshots && name) {
            mkdirSync(join(args.out, "screenshots"), { recursive: true });
            await page.screenshot({ path: join(args.out, "screenshots", `${engine}-${name}.png`) }).catch(() => {});
          }
          await context.close();
        },
      };
    },
  };
  return env;
}

// One check: PASS, or FAIL with the word its CheckFailed names; a thrown non-check error is a FAIL with the
// check's own word (the harness maps any other word to its UI_FAIL_CODES word). NOT_RUN / NOT_APPLICABLE are
// returned by the check itself.
export async function runCheck(env, id, body) {
  const began = performance.now();
  try {
    const said = await body();
    const verdict = said?.verdict ?? "PASS";
    env.record(id, verdict, said?.word ?? "ok", performance.now() - began);
  } catch (err) {
    env.record(id, "FAIL", err instanceof CheckFailed ? err.word : "check_error", performance.now() - began);
    process.stderr.write(`${env.engine} ${id}: ${err && err.stack ? err.stack : err}\n`);
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  let playwright;
  try {
    playwright = await import("playwright-core");
  } catch {
    process.stderr.write("playwright-core is not installed in desktop/tests/e2e (npm install there); nothing ran\n");
    process.exit(3);
  }
  mkdirSync(args.out, { recursive: true });
  const write = (line) => appendFileSync(args.results, `${JSON.stringify(line)}\n`);
  const { child, info } = await startBridge(args.python);
  try {
    for (const engine of args.browsers) {
      let browser;
      try {
        browser = await playwright[engine].launch(launchOptions(engine));
      } catch (err) {
        process.stderr.write(`${engine}: not launched: ${err.message.split("\n")[0]}\n`);
        for (const module of [gui, desktop, a11y]) {
          for (const id of module.CHECKS) write({ id, engine, verdict: "NOT_RUN", word: "browser_absent", ms: 0 });
        }
        continue;
      }
      const env = environment(browser, engine, args, info);
      try {
        for (const module of [gui, desktop, a11y]) await module.run(env);
      } finally {
        await browser.close();
      }
      for (const record of env.records) write(record);
      write({ engine, counters: env.counters });
      write({ engine, latency: env.latency });
      if (env.egress.length) process.stderr.write(`${engine}: D48 blocked ${env.egress.join(" ")}\n`);
    }
  } finally {
    await stopBridge(child);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  await main();
}
