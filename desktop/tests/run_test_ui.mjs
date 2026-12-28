// Entrypoint for desktop/tests/e2e/package.json "test:ui".
// Offline/CI mode (no --python): syntax-checks the 4 E2E scripts, runs all desktop/tests/js suites,
// and executes the live LoopbackGUI + headless browser CDP surface FPS measurement
// (>= 120 Hz, p50 <= 8.333 ms, CDP tail p95 <= 16.667 ms / HTTP tail p95 <= 8.333 ms).
// Browser mode (--python present): normalizes CLI flags, runs desktop/tests/e2e/run_ui_e2e.mjs, reads only
// records appended by this run, and exits nonzero unless the runner exited 0, every expected check for every
// requested browser reported PASS (or a UI_PLATFORM_CAPS-pinned NOT_APPLICABLE with matching reason for this
// platform), all 6 runtime counters are 0, and (for --gate ga) latency budgets hold.

import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { findBrowserBinary } from "./_cdp_driver.mjs";
import { CHECKS as A11Y_CHECKS } from "./e2e/check_e2e_a11y.mjs";
import { CHECKS as DESKTOP_CHECKS } from "./e2e/check_e2e_desktop.mjs";
import { CHECKS as GUI_CHECKS } from "./e2e/check_e2e_gui.mjs";
import { COUNTERS, ENGINES, GATES } from "./e2e/run_ui_e2e.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const E2E_DIR = join(HERE, "e2e");
export const JS_DIR = join(HERE, "js");
export const MEASURE_FPS_SCRIPT = join(HERE, "measure_surface_fps.mjs");
export const MIN_SURFACE_FPS = 120;
export const MAX_SURFACE_FRAME_P50_MS = 8.333;
export const MAX_SURFACE_FRAME_P95_MS = 8.333;
export const MAX_CDP_TAIL_P95_MS = 16.667;
export const MIN_BROWSER_HTTP_FPS = MIN_SURFACE_FPS;
export const MAX_BROWSER_HTTP_P50_MS = MAX_SURFACE_FRAME_P50_MS;
export const MAX_BROWSER_HTTP_P95_MS = MAX_CDP_TAIL_P95_MS;
const VALID_SURFACE_MODES = new Set(["real_browser_cdp", "live_loopback_http"]);
export const E2E_SCRIPTS = Object.freeze([
  "run_ui_e2e.mjs",
  "check_e2e_gui.mjs",
  "check_e2e_desktop.mjs",
  "check_e2e_a11y.mjs",
]);
export const EXPECTED_CHECKS = Object.freeze([...GUI_CHECKS, ...DESKTOP_CHECKS, ...A11Y_CHECKS]);
const EXPECTED_CHECK_SET = new Set(EXPECTED_CHECKS);
const COUNTER_SET = new Set(COUNTERS);
const VALID_GATES = new Set(GATES);
const VALUE_FLAGS = new Set(["--python", "--out", "--results", "--browsers", "--gate", "--stages"]);
const GA_LATENCY_BUDGETS = Object.freeze({
  desktop_stop_confirm_p95: 50,
  gui_stop_under_load_max: 2000,
});
// Parity with core/recursion_core/daemon/evidence_ui_harness.py UI_PLATFORM_CAPS (UH-2).
export const UI_PLATFORM_CAPS = Object.freeze({
  "U1.1:win32": "no_device_door_on_win32",
  "U1.2:win32": "no_device_door_on_win32",
  "U1.3:win32": "no_device_door_on_win32",
  "U1.4:win32": "no_device_door_on_win32",
  "U1.5:win32": "no_device_door_on_win32",
  "U1.6:win32": "no_device_door_on_win32",
  "U1.7:win32": "no_device_door_on_win32",
  "U1.8:win32": "no_device_door_on_win32",
  "U3.1:win32": "no_posix_pty_on_win32",
  "U3.2:win32": "no_posix_pty_on_win32",
  "U3.3:win32": "no_posix_pty_on_win32",
  "U3.4:win32": "no_posix_pty_on_win32",
  "U3.5:win32": "no_posix_pty_on_win32",
  "U3.4:darwin": "no_daemon_on_darwin",
  "U3.5:darwin": "no_daemon_on_darwin",
  "U3.7:linux": "conpty_is_win32_only",
  "U3.7:darwin": "conpty_is_win32_only",
});

export function platformWord(rawPlatform = process.platform) {
  if (rawPlatform === "win32") return "win32";
  if (rawPlatform === "darwin") return "darwin";
  return "linux";
}

export function isPinnedNotApplicable(id, platform, word) {
  const key = `${id}:${platformWord(platform)}`;
  return Object.hasOwn(UI_PLATFORM_CAPS, key) && typeof word === "string" && UI_PLATFORM_CAPS[key] === word;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function stripLeadingSeparator(argv) {
  return argv[0] === "--" ? argv.slice(1) : argv.slice();
}

export function hasPythonArg(argv) {
  return argv.some((arg) => arg === "--python" || arg.startsWith("--python="));
}

export function normalizeBrowserArgs(argv, cwd = process.cwd()) {
  const forwarded = [];
  const invalidArgs = [];
  let outPath = null;
  let resultsPath = null;
  let sawResultsFlag = false;
  let browsers = [...ENGINES];
  let gate = "progress";

  const applyFlag = (flag, value) => {
    let effective = value;
    if (value.startsWith("--")) {
      invalidArgs.push({ reason: "missing_flag_value", flag });
    } else if (flag === "--python") {
      if (value !== "" && (value.includes("/") || value.includes("\\"))) {
        effective = resolve(cwd, value);
      }
    } else if (flag === "--out") {
      if (value !== "") {
        effective = resolve(cwd, value);
        outPath = effective;
      } else {
        outPath = "";
      }
    } else if (flag === "--results") {
      sawResultsFlag = true;
      if (value !== "") {
        effective = resolve(cwd, value);
        resultsPath = effective;
      } else {
        resultsPath = "";
      }
    } else if (flag === "--browsers") {
      browsers = value.split(",").map((b) => b.trim());
    } else if (flag === "--gate") {
      gate = value;
      if (!VALID_GATES.has(value)) invalidArgs.push({ reason: "invalid_gate", gate: value });
    }
    forwarded.push(flag, effective);
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith("--") && token.includes("=")) {
      const eq = token.indexOf("=");
      const flag = token.slice(0, eq);
      const value = token.slice(eq + 1);
      if (VALUE_FLAGS.has(flag)) {
        applyFlag(flag, value);
        continue;
      }
    } else if (VALUE_FLAGS.has(token)) {
      if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        applyFlag(token, argv[i + 1]);
        i += 1;
        continue;
      }
      invalidArgs.push({ reason: "missing_flag_value", flag: token });
      if (token === "--results") {
        sawResultsFlag = true;
        resultsPath = null;
      }
    }
    forwarded.push(token);
  }

  let injectedResults = false;
  if (!sawResultsFlag && outPath) {
    resultsPath = join(outPath, "browser-results.jsonl");
    forwarded.push("--results", resultsPath);
    injectedResults = true;
  }

  return { forwarded, outPath, resultsPath, browsers, gate, injectedResults, invalidArgs };
}

export function evaluateResultsContent(text, options = {}) {
  const browsers = Array.isArray(options.browsers) ? options.browsers : [...ENGINES];
  const gate = options.gate ?? "progress";
  const platform = platformWord(options.platform ?? process.platform);
  if (typeof gate !== "string" || !VALID_GATES.has(gate)) {
    return { ok: false, reason: "invalid_gate", gate, browsers, platform };
  }
  const browserSet = new Set(browsers);
  if (browsers.length === 0 || browserSet.size !== browsers.length || !browsers.every((b) => ENGINES.includes(b))) {
    return { ok: false, reason: "invalid_browsers", browsers, platform };
  }

  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length === 0) {
    return {
      ok: false,
      reason: "empty_results",
      browsers,
      platform,
      checks_passed: 0,
      checks_not_applicable: 0,
      expected_checks: browsers.length * EXPECTED_CHECKS.length,
    };
  }

  const seenChecks = new Map();
  const failedChecks = [];
  const duplicateChecks = [];
  const unexpectedRecords = [];
  const countersSeen = new Set();
  const latencySeen = new Set();
  const counterViolations = [];
  const latencyViolations = [];
  const missingLatencyMetrics = [];
  const requiredGaMetrics = Object.hasOwn(UI_PLATFORM_CAPS, `U1.1:${platform}`)
    ? ["desktop_stop_confirm_p95"]
    : Object.keys(GA_LATENCY_BUDGETS);
  let checksPassed = 0;
  let checksNotApplicable = 0;

  for (let idx = 0; idx < lines.length; idx += 1) {
    let item;
    try {
      item = JSON.parse(lines[idx]);
    } catch {
      return { ok: false, reason: "malformed_json", line: idx + 1, browsers };
    }
    if (!isPlainObject(item)) {
      return { ok: false, reason: "non_object_record", line: idx + 1, browsers };
    }

    const hasCheck = Object.hasOwn(item, "id") || Object.hasOwn(item, "verdict");
    const hasCounters = Object.hasOwn(item, "counters");
    const hasLatency = Object.hasOwn(item, "latency");
    if (Number(hasCheck) + Number(hasCounters) + Number(hasLatency) !== 1) {
      unexpectedRecords.push({ line: idx + 1, record: item });
      continue;
    }

    if (hasCheck) {
      const validShape = typeof item.id === "string" && item.id.length > 0
        && typeof item.engine === "string" && browserSet.has(item.engine)
        && typeof item.verdict === "string" && EXPECTED_CHECK_SET.has(item.id);
      if (!validShape) {
        unexpectedRecords.push({ line: idx + 1, record: item });
        continue;
      }
      const key = `${item.engine}:${item.id}`;
      if (seenChecks.has(key)) {
        duplicateChecks.push({ engine: item.engine, id: item.id, line: idx + 1 });
        continue;
      }
      seenChecks.set(key, item.verdict);
      if (item.verdict === "PASS") {
        checksPassed += 1;
      } else if (item.verdict === "NOT_APPLICABLE" && isPinnedNotApplicable(item.id, platform, item.word)) {
        checksNotApplicable += 1;
      } else {
        failedChecks.push({ engine: item.engine, id: item.id, verdict: item.verdict, word: item.word ?? "" });
      }
      continue;
    }

    if (hasCounters) {
      if (typeof item.engine !== "string" || !browserSet.has(item.engine) || !isPlainObject(item.counters)) {
        unexpectedRecords.push({ line: idx + 1, record: item });
        continue;
      }
      countersSeen.add(item.engine);
      for (const name of COUNTERS) {
        const value = item.counters[name];
        if (!Number.isInteger(value) || value !== 0) {
          counterViolations.push({ engine: item.engine, counter: name, value });
        }
      }
      for (const [key, value] of Object.entries(item.counters)) {
        if (!COUNTER_SET.has(key) && (!Number.isInteger(value) || value !== 0)) {
          counterViolations.push({ engine: item.engine, counter: key, value });
        }
      }
      continue;
    }

    if (hasLatency) {
      if (typeof item.engine !== "string" || !browserSet.has(item.engine) || !isPlainObject(item.latency)) {
        unexpectedRecords.push({ line: idx + 1, record: item });
        continue;
      }
      latencySeen.add(item.engine);
      if (gate === "ga") {
        for (const [metric, budget] of Object.entries(GA_LATENCY_BUDGETS)) {
          if (Object.hasOwn(item.latency, metric)) {
            const measured = item.latency[metric];
            if (!Number.isInteger(measured) || measured < 0 || measured > budget) {
              latencyViolations.push({ engine: item.engine, metric, measured, budget });
            }
          } else if (requiredGaMetrics.includes(metric)) {
            missingLatencyMetrics.push({ engine: item.engine, metric, budget });
          }
        }
      }
      continue;
    }

    unexpectedRecords.push({ line: idx + 1, record: item });
  }

  const missingChecks = [];
  for (const engine of browsers) {
    for (const id of EXPECTED_CHECKS) {
      if (!seenChecks.has(`${engine}:${id}`)) {
        missingChecks.push({ engine, id });
      }
    }
  }
  const missingCounters = browsers.filter((engine) => !countersSeen.has(engine));
  const missingLatency = gate === "ga" ? browsers.filter((engine) => !latencySeen.has(engine)) : [];
  const expectedTotal = browsers.length * EXPECTED_CHECKS.length;
  const acceptedChecks = checksPassed + checksNotApplicable;

  let reason = "ok";
  if (unexpectedRecords.length) reason = "unexpected_record";
  else if (duplicateChecks.length) reason = "duplicate_check_record";
  else if (failedChecks.length) reason = "check_not_passed";
  else if (missingChecks.length) reason = "missing_expected_checks";
  else if (missingCounters.length) reason = "missing_engine_counters";
  else if (counterViolations.length) reason = "nonzero_runtime_counter";
  else if (latencyViolations.length) reason = "ga_latency_budget_exceeded";
  else if (missingLatency.length) reason = "missing_engine_latency";
  else if (missingLatencyMetrics.length) reason = "missing_ga_latency_metric";
  else if (checksPassed === 0 || acceptedChecks !== expectedTotal) reason = "check_count_mismatch";

  return {
    ok: reason === "ok",
    reason,
    browsers,
    platform,
    checks_passed: checksPassed,
    checks_not_applicable: checksNotApplicable,
    expected_checks: expectedTotal,
    failed_checks: failedChecks,
    missing_checks: missingChecks,
    duplicate_checks: duplicateChecks,
    missing_counters: missingCounters,
    counter_violations: counterViolations,
    latency_violations: latencyViolations,
    missing_latency: missingLatency,
    missing_latency_metrics: missingLatencyMetrics,
    unexpected_records: unexpectedRecords,
  };
}

export function evaluateResultsFile(resultsPath, startOffset = 0, options = {}) {
  if (!resultsPath || !existsSync(resultsPath)) {
    return {
      ok: false,
      reason: "missing_results_file",
      results_path: resultsPath ?? null,
      browsers: options.browsers ?? [...ENGINES],
    };
  }
  let raw;
  try {
    raw = readFileSync(resultsPath);
  } catch (err) {
    return {
      ok: false,
      reason: "unreadable_results_file",
      results_path: resultsPath,
      error: err instanceof Error ? err.message : String(err),
    };
  }
  const offset = Number.isInteger(startOffset) && startOffset >= 0 && raw.length >= startOffset ? startOffset : 0;
  const appended = raw.subarray(offset).toString("utf8");
  return { results_path: resultsPath, ...evaluateResultsContent(appended, options) };
}

export function runBrowserMode(argv, options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const runner = options.runner ?? join(E2E_DIR, "run_ui_e2e.mjs");
  const normalized = normalizeBrowserArgs(stripLeadingSeparator(argv), cwd);
  const bSet = new Set(normalized.browsers);
  const badBrowsers = normalized.browsers.length === 0
    || bSet.size !== normalized.browsers.length
    || !normalized.browsers.every((b) => ENGINES.includes(b));
  if (normalized.invalidArgs.length > 0 || !VALID_GATES.has(normalized.gate) || badBrowsers) {
    const firstErr = normalized.invalidArgs[0]
      ?? (!VALID_GATES.has(normalized.gate) ? { reason: "invalid_gate", gate: normalized.gate } : { reason: "invalid_browsers" });
    const report = {
      probe: "interactive_agent_human_surface",
      mode: "browser",
      ok: false,
      passed: false,
      browsers: normalized.browsers,
      gate: normalized.gate,
      ...firstErr,
    };
    if (!options.quiet) process.stderr.write(`${JSON.stringify(report)}\n`);
    return { exitCode: 1, report, normalized };
  }
  let startOffset = 0;
  if (normalized.resultsPath) {
    try {
      const st = statSync(normalized.resultsPath);
      if (st.isFile()) startOffset = st.size;
    } catch {
      startOffset = 0;
    }
  }

  const run = spawnSync(process.execPath, [runner, ...normalized.forwarded], {
    cwd: E2E_DIR,
    stdio: options.stdio ?? "inherit",
  });
  if (run.error) {
    const report = { ok: false, reason: "runner_spawn_error", error: run.error.message, exit_code: 1 };
    if (!options.quiet) process.stderr.write(`${JSON.stringify(report)}\n`);
    return { exitCode: 1, report, normalized };
  }
  const runnerStatus = run.status ?? 1;
  if (runnerStatus !== 0) {
    const report = { ok: false, reason: "runner_nonzero_exit", runner_exit_code: runnerStatus, exit_code: runnerStatus };
    if (!options.quiet) process.stderr.write(`${JSON.stringify(report)}\n`);
    return { exitCode: runnerStatus, report, normalized };
  }

  const evaluation = evaluateResultsFile(normalized.resultsPath, startOffset, {
    browsers: normalized.browsers,
    gate: normalized.gate,
    platform: options.platform,
  });
  if (!evaluation.ok) {
    const report = { probe: "interactive_agent_human_surface", mode: "browser", passed: false, ...evaluation };
    if (!options.quiet) process.stderr.write(`${JSON.stringify(report)}\n`);
    return { exitCode: 1, report, normalized };
  }

  const report = {
    probe: "interactive_agent_human_surface",
    mode: "browser",
    platform: evaluation.platform,
    browsers: evaluation.browsers,
    checks_passed: evaluation.checks_passed,
    checks_not_applicable: evaluation.checks_not_applicable,
    expected_checks: evaluation.expected_checks,
    passed: true,
  };
  if (!options.quiet) process.stdout.write(`${JSON.stringify(report)}\n`);
  return { exitCode: 0, report, normalized };
}

function failedFpsMetrics(reason) {
  return {
    probe: "interactive_agent_human_surface",
    metric: "fps",
    metric_scope: "error",
    value: 0,
    fps: 0,
    frame_mean_ms: 0,
    frame_p50_ms: 0,
    frame_p95_ms: 0,
    frame_p99_ms: 0,
    server_fetch_fps: 0,
    end_to_end_fps: 0,
    limit: MIN_SURFACE_FPS,
    fps_limit: MIN_SURFACE_FPS,
    unit: "hz",
    fps_unit: "hz",
    samples: 0,
    frames: 0,
    rounds: 1,
    surface_mode: "error",
    browser_available: false,
    browser_presented: false,
    browser_presented_verified: false,
    production_transcript_verified: false,
    live_server: false,
    live_http_verified: false,
    live_dom_verified: false,
    pixels_verified: false,
    passed: false,
    reason,
  };
}

function withUserLocalBinPath(env, platform = process.platform) {
  if (platform === "win32" || !env || typeof env.HOME !== "string" || !env.HOME.trim()) {
    return env;
  }
  const localBin = join(env.HOME.trim(), ".local", "bin");
  const curPath = typeof env.PATH === "string" ? env.PATH : "";
  const parts = curPath.split(delimiter).filter(Boolean);
  if (parts.includes(localBin)) return env;
  return { ...env, PATH: curPath ? `${curPath}${delimiter}${localBin}` : localBin };
}

function detectHostBrowser(env = process.env) {
  try {
    return Boolean(findBrowserBinary(withUserLocalBinPath(env)));
  } catch {
    return true;
  }
}

function parseLastJsonLine(text) {
  const lines = String(text || "").split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      try {
        return JSON.parse(trimmed);
      } catch {
        return null;
      }
    }
  }
  return null;
}

function sqliteStubState(obj) {
  if (!obj || !Object.hasOwn(obj, "sqlite_stubbed")) return "absent";
  if (obj.sqlite_stubbed === false) return "false";
  if (obj.sqlite_stubbed === true) return "true";
  return "invalid";
}

export function validateFpsMetrics(raw, options = {}) {
  const requireLiveContract = options.requireLiveContract === true;
  const requireBrowser = options.requireBrowser === true;
  const browserDetected = options.browserDetected === true;
  const allowSqliteStub = options.allowSqliteStub === true;
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "fps_metrics_invalid", metrics: failedFpsMetrics("fps_metrics_invalid") };
  }
  const baseShapeOk = raw.probe === "interactive_agent_human_surface"
    && raw.metric === "fps"
    && typeof raw.fps === "number" && Number.isFinite(raw.fps) && raw.fps >= 0
    && typeof raw.value === "number" && Number.isFinite(raw.value) && raw.value === raw.fps
    && typeof raw.frame_p99_ms === "number" && Number.isFinite(raw.frame_p99_ms) && raw.frame_p99_ms >= 0
    && Number.isInteger(raw.frames) && raw.frames >= MIN_SURFACE_FPS
    && raw.limit === MIN_SURFACE_FPS && raw.fps_limit === MIN_SURFACE_FPS
    && raw.unit === "hz" && raw.fps_unit === "hz"
    && typeof raw.passed === "boolean";
  if (!baseShapeOk) {
    const reason = typeof raw.reason === "string" && raw.reason ? raw.reason : "fps_metrics_invalid";
    return { ok: false, reason, metrics: failedFpsMetrics(reason) };
  }
  const hasLiveFields = requireLiveContract || Object.hasOwn(raw, "surface_mode") || Object.hasOwn(raw, "live_server");
  if (hasLiveFields) {
    const liveShapeOk = raw.rounds === 1
      && raw.live_server === true
      && raw.live_http_verified === true
      && typeof raw.surface_mode === "string" && VALID_SURFACE_MODES.has(raw.surface_mode)
      && typeof raw.browser_available === "boolean"
      && ((raw.surface_mode === "real_browser_cdp") === raw.browser_available)
      && Number.isInteger(raw.samples) && raw.samples === raw.frames
      && typeof raw.frame_p50_ms === "number" && Number.isFinite(raw.frame_p50_ms) && raw.frame_p50_ms >= 0
      && typeof raw.frame_p95_ms === "number" && Number.isFinite(raw.frame_p95_ms)
      && raw.frame_p95_ms >= raw.frame_p50_ms && raw.frame_p99_ms >= raw.frame_p95_ms
      && typeof raw.server_fetch_fps === "number" && Number.isFinite(raw.server_fetch_fps) && raw.server_fetch_fps >= 0
      && typeof raw.server_fetch_p50_ms === "number" && Number.isFinite(raw.server_fetch_p50_ms) && raw.server_fetch_p50_ms >= 0
      && typeof raw.server_fetch_p95_ms === "number" && Number.isFinite(raw.server_fetch_p95_ms)
      && raw.server_fetch_p95_ms >= raw.server_fetch_p50_ms
      && typeof raw.end_to_end_fps === "number" && Number.isFinite(raw.end_to_end_fps) && raw.end_to_end_fps >= 0;
    if (!liveShapeOk) {
      const reason = typeof raw.reason === "string" && raw.reason ? raw.reason : "fps_metrics_invalid";
      return { ok: false, reason, metrics: { ...raw, passed: false, reason } };
    }
  }
  const minFetchFps = MIN_SURFACE_FPS;
  const maxTailP95 = raw.surface_mode === "real_browser_cdp" ? MAX_CDP_TAIL_P95_MS : MAX_SURFACE_FRAME_P95_MS;
  const minE2eFps = MIN_SURFACE_FPS;
  const meetsFps = raw.fps >= MIN_SURFACE_FPS;
  const meetsServerFetchFps = !hasLiveFields || raw.server_fetch_fps >= minFetchFps;
  const meetsServerFetchP50 = !hasLiveFields || raw.server_fetch_p50_ms <= MAX_SURFACE_FRAME_P50_MS;
  const meetsServerFetchP95 = !hasLiveFields || raw.server_fetch_p95_ms <= maxTailP95;
  const meetsEndToEndFps = !hasLiveFields || raw.end_to_end_fps >= minE2eFps;
  const meetsHeadlineHonest = !hasLiveFields || Math.abs(raw.fps - raw.end_to_end_fps) <= 0.05;
  const meetsP50 = !hasLiveFields || raw.frame_p50_ms <= MAX_SURFACE_FRAME_P50_MS;
  const meetsP95 = !Object.hasOwn(raw, "frame_p95_ms")
    || (typeof raw.frame_p95_ms === "number" && raw.frame_p95_ms <= maxTailP95);
  const meetsRequireBrowser = !requireBrowser || raw.surface_mode === "real_browser_cdp";
  const meetsDetectedBrowser = !browserDetected || !hasLiveFields || raw.surface_mode === "real_browser_cdp";
  const browserCountsOk = !hasLiveFields || raw.surface_mode !== "real_browser_cdp" || (
    (!Object.hasOwn(raw, "reused_dom_nodes") || (Number.isInteger(raw.reused_dom_nodes) && raw.reused_dom_nodes >= raw.frames))
    && (!Object.hasOwn(raw, "canvas_patch_frames") || (Number.isInteger(raw.canvas_patch_frames) && raw.canvas_patch_frames >= raw.frames - 1))
    && (!Object.hasOwn(raw, "browser_presented") || raw.browser_presented === true)
    && (!Object.hasOwn(raw, "browser_presented_verified") || raw.browser_presented_verified === true)
    && (!Object.hasOwn(raw, "production_transcript_verified") || raw.production_transcript_verified === true)
    && (!Object.hasOwn(raw, "metric_scope") || raw.metric_scope === "browser_end_to_end")
  );
  const httpCountsHonest = !hasLiveFields || raw.surface_mode !== "live_loopback_http" || (
    (!Object.hasOwn(raw, "reused_dom_nodes") || raw.reused_dom_nodes === 0)
    && (!Object.hasOwn(raw, "tail_append_frames") || raw.tail_append_frames === 0)
    && (!Object.hasOwn(raw, "canvas_patch_frames") || raw.canvas_patch_frames === 0)
    && (!Object.hasOwn(raw, "browser_presented") || raw.browser_presented === false)
    && (!Object.hasOwn(raw, "browser_presented_verified") || raw.browser_presented_verified === false)
    && (!Object.hasOwn(raw, "production_transcript_verified") || raw.production_transcript_verified === false)
    && (!Object.hasOwn(raw, "metric_scope") || raw.metric_scope === "http_server_only")
  );
  const meetsModeGates = !hasLiveFields || (raw.surface_mode === "real_browser_cdp"
    ? (raw.pixels_verified === true && raw.live_dom_verified === true && raw.cdp_errors === 0 && browserCountsOk)
    : (raw.pixels_verified === false && raw.live_dom_verified === false && raw.browser_available === false && httpCountsHonest));
  const stubState = sqliteStubState(raw);
  const sqliteStubRefused = stubState === "invalid" || (stubState === "true" && (requireBrowser || !allowSqliteStub));
  const passed = meetsFps && meetsServerFetchFps && meetsServerFetchP50 && meetsServerFetchP95
    && meetsEndToEndFps && meetsHeadlineHonest && meetsP50 && meetsP95
    && meetsRequireBrowser && meetsDetectedBrowser && meetsModeGates && !sqliteStubRefused && raw.passed === true;
  const normalized = passed ? raw : { ...raw, passed: false };
  let reason = "ok";
  if (!passed) {
    if (!meetsRequireBrowser) reason = "browser_required_but_unavailable";
    else if (!meetsDetectedBrowser) reason = "browser_present_but_fallback_used";
    else if (sqliteStubRefused) reason = "fps_probe_sqlite_stubbed";
    else if (!meetsFps) reason = "fps_below_budget";
    else if (!meetsServerFetchFps) reason = "server_fetch_fps_below_budget";
    else if (!meetsServerFetchP50) reason = "server_fetch_p50_above_budget";
    else if (!meetsServerFetchP95) reason = "server_fetch_p95_above_budget";
    else if (!meetsEndToEndFps) reason = "end_to_end_fps_below_budget";
    else if (!meetsHeadlineHonest) reason = "headline_fps_exceeds_end_to_end";
    else if (!meetsP50) reason = "frame_p50_above_budget";
    else if (!meetsP95) reason = "frame_p95_above_budget";
    else if (!meetsModeGates) reason = typeof raw.reason === "string" && raw.reason ? raw.reason : "surface_mode_invariant_failed";
    else reason = typeof raw.reason === "string" && raw.reason ? raw.reason : "fps_probe_failed";
  }
  return {
    ok: passed,
    reason,
    metrics: normalized,
  };
}

function isEnvTrue(env, key) {
  const v = String(env?.[key] ?? "").trim().toLowerCase();
  return v === "1" || v === "true" || v === "yes";
}

export function runSurfaceFpsCheck(options = {}) {
  const env = options.env ?? process.env;
  const requireBrowser = options.requireBrowser === true || isEnvTrue(env, "RECURSION_UI_REQUIRE_BROWSER");
  const allowSqliteStub = typeof options.allowSqliteStub === "boolean"
    ? (options.allowSqliteStub && !requireBrowser)
    : (!requireBrowser && String(env?.RECURSION_ALLOW_SQLITE_WAL_STUB ?? "") === "1");
  if (typeof options.measureFps === "function") {
    return validateFpsMetrics(options.measureFps(), {
      requireBrowser,
      browserDetected: options.browserDetected === true,
      allowSqliteStub,
    });
  }
  const fpsScript = options.fpsScript ?? MEASURE_FPS_SCRIPT;
  if (!fpsScript || !existsSync(fpsScript)) {
    return { ok: false, reason: "fps_probe_missing", metrics: failedFpsMetrics("fps_probe_missing") };
  }
  const browserDetected = typeof options.browserDetected === "boolean"
    ? options.browserDetected
    : detectHostBrowser(env);
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : 100_000;
  const scriptArgs = requireBrowser ? [fpsScript, "--require-browser"] : [fpsScript];
  const run = spawnSync(process.execPath, scriptArgs, {
    encoding: "utf8",
    timeout: timeoutMs,
    env,
  });
  if (run.error) {
    const reason = run.error.code === "ETIMEDOUT" ? "fps_probe_timeout" : "fps_probe_spawn_error";
    return { ok: false, reason, metrics: failedFpsMetrics(reason) };
  }
  const parsed = parseLastJsonLine(run.stdout);
  if (parsed === null) {
    if (run.stderr && !options.quiet) process.stderr.write(run.stderr);
    return { ok: false, reason: "fps_probe_malformed_json", metrics: failedFpsMetrics("fps_probe_malformed_json") };
  }
  const checked = validateFpsMetrics(parsed, {
    requireLiveContract: true,
    requireBrowser,
    browserDetected,
    allowSqliteStub,
  });
  if (run.status !== 0 && checked.ok) {
    return {
      ok: false,
      reason: "fps_probe_nonzero_exit",
      metrics: { ...checked.metrics, passed: false, reason: "fps_probe_nonzero_exit" },
    };
  }
  if (!checked.ok && run.stderr && !options.quiet) {
    process.stderr.write(run.stderr);
  }
  return checked;
}

export function runOfflineMode(argv, options = {}) {
  const args = stripLeadingSeparator(argv);
  const requireBrowser = options.requireBrowser === true || args.includes("--require-browser");
  const stdio = options.stdio ?? "inherit";
  for (const script of E2E_SCRIPTS) {
    const checked = spawnSync(process.execPath, ["--check", join(E2E_DIR, script)], { stdio });
    if (checked.error || checked.status !== 0) {
      return { exitCode: checked.status ?? 1, report: { ok: false, reason: "e2e_syntax_check_failed", script } };
    }
  }
  const suites = readdirSync(JS_DIR)
    .filter((name) => name.endsWith(".mjs") && name.startsWith("check_"))
    .sort()
    .map((name) => join(JS_DIR, name));
  if (suites.length === 0) {
    return { exitCode: 1, report: { ok: false, reason: "no_js_suites" } };
  }
  const tested = spawnSync(process.execPath, ["--test", ...suites], { stdio });
  if (tested.error || tested.status !== 0) {
    return { exitCode: tested.status ?? 1, report: { ok: false, reason: "js_suites_failed" } };
  }
  const fpsCheck = runSurfaceFpsCheck({ ...options, requireBrowser });
  if (!options.quiet) process.stdout.write(`${JSON.stringify(fpsCheck.metrics)}\n`);
  const mode = args.includes("--ci") ? "ci" : "local";
  if (!fpsCheck.ok) {
    const report = {
      probe: "interactive_agent_human_surface",
      mode,
      e2e_checked: E2E_SCRIPTS.length,
      js_suites: suites.length,
      passed: false,
      reason: fpsCheck.reason,
    };
    if (!options.quiet) process.stdout.write(`${JSON.stringify(report)}\n`);
    return { exitCode: 1, report, fps: fpsCheck.metrics };
  }
  const report = {
    probe: "interactive_agent_human_surface",
    mode,
    e2e_checked: E2E_SCRIPTS.length,
    js_suites: suites.length,
    passed: true,
  };
  if (!options.quiet) process.stdout.write(`${JSON.stringify(report)}\n`);
  return { exitCode: 0, report, fps: fpsCheck.metrics };
}

export function main(argv = process.argv.slice(2), options = {}) {
  const args = stripLeadingSeparator(argv);
  return hasPythonArg(args) ? runBrowserMode(args, options) : runOfflineMode(args, options);
}

function isEntrypoint() {
  if (!process.argv[1]) return false;
  const selfPath = fileURLToPath(import.meta.url);
  const invokedPath = resolve(process.argv[1]);
  if (process.platform === "win32") {
    return selfPath.toLowerCase() === invokedPath.toLowerCase();
  }
  return selfPath === invokedPath;
}

if (isEntrypoint()) {
  const { exitCode } = main(process.argv.slice(2));
  process.exit(exitCode);
}
