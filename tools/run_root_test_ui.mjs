// Repo-root UI test entry point invoked by `npm run test:ui`.
//
// If desktop/tests/run_test_ui.mjs is present, delegates verbatim with caller cwd
// and exit status preserved. Otherwise runs the offline CI surface probe (syntax
// checks on the 4 E2E scripts plus all 12 desktop/tests/js/check_*.mjs suites) and
// denies browser mode (--python / --python=) with exit 1 when the browser result
// evaluator is absent. Zero external dependencies; Node built-ins only.

import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

function absPath(target, base = process.cwd()) {
  return normalize(isAbsolute(target) ? target : join(base, target));
}

function canonicalPath(target) {
  const abs = absPath(target);
  try {
    return typeof realpathSync.native === "function" ? realpathSync.native(abs) : realpathSync(abs);
  } catch {
    try {
      return realpathSync(abs);
    } catch {
      return abs;
    }
  }
}

const HERE = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = absPath("..", HERE);
export const DELEGATE_RELPATH = join("desktop", "tests", "run_test_ui.mjs");
export const MEASURE_FPS_RELPATH = join("desktop", "tests", "measure_surface_fps.mjs");
// Match the desktop runner, between the probe's 82s deadline and the Python wrapper's 120s.
export const DEFAULT_FPS_TIMEOUT_MS = 100_000;
export const MIN_SURFACE_FPS = 120;
export const PROBE_NAME = "interactive_agent_human_surface";
export const E2E_SCRIPTS = Object.freeze([
  join("desktop", "tests", "e2e", "run_ui_e2e.mjs"),
  join("desktop", "tests", "e2e", "check_e2e_gui.mjs"),
  join("desktop", "tests", "e2e", "check_e2e_desktop.mjs"),
  join("desktop", "tests", "e2e", "check_e2e_a11y.mjs"),
]);

const BROWSER_VALUE_FLAGS = new Set(["--out", "--results", "--browsers", "--gate", "--stages"]);
const BROWSER_BOOL_FLAGS = new Set(["--capture-screenshots"]);

export function resolveCallerCwd(explicitCwd = null, env = process.env) {
  if (typeof explicitCwd === "string" && explicitCwd.length > 0) return absPath(explicitCwd);
  const fromTestUi = env && env.npm_lifecycle_event === "test:ui";
  const initCwd = fromTestUi && typeof env.INIT_CWD === "string" ? env.INIT_CWD : "";
  if (initCwd && existsSync(initCwd)) {
    try {
      if (statSync(initCwd).isDirectory()) return absPath(initCwd);
    } catch {
      // Fall back to process.cwd() if INIT_CWD cannot be inspected.
    }
  }
  return process.cwd();
}

export function resolveDelegatedRunner(repoRoot = REPO_ROOT, delegatePath = null) {
  const candidate = delegatePath ? absPath(delegatePath) : join(absPath(repoRoot), DELEGATE_RELPATH);
  if (!existsSync(candidate)) return null;
  try {
    return statSync(candidate).isFile() ? candidate : null;
  } catch {
    return null;
  }
}

export function parseArgs(argv) {
  const args = argv[0] === "--" ? argv.slice(1) : argv;
  let python = null;
  let browserOnlyFlag = null;
  let requireBrowser = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--ci") continue;
    if (arg === "--require-browser") {
      requireBrowser = true;
      continue;
    }
    if (arg === "--python" || arg.startsWith("--python=")) {
      if (python !== null) return { mode: "error", reason: "duplicate_argument", argument: "--python" };
      const val = arg === "--python" ? args[(i += 1)] : arg.slice("--python=".length);
      if (typeof val !== "string" || val.length === 0 || (arg === "--python" && val.startsWith("-"))) {
        return { mode: "error", reason: "missing_argument", argument: "--python" };
      }
      python = val;
      continue;
    }
    if (BROWSER_BOOL_FLAGS.has(arg)) {
      browserOnlyFlag = browserOnlyFlag ?? arg;
      continue;
    }
    const eq = arg.indexOf("=");
    const flag = eq > 0 ? arg.slice(0, eq) : arg;
    if (BROWSER_VALUE_FLAGS.has(flag)) {
      const val = eq > 0 ? arg.slice(eq + 1) : args[(i += 1)];
      if (typeof val !== "string" || val.length === 0 || (eq < 0 && val.startsWith("-"))) {
        return { mode: "error", reason: "missing_argument", argument: flag };
      }
      browserOnlyFlag = browserOnlyFlag ?? flag;
      continue;
    }
    return { mode: "error", reason: "unknown_argument", argument: arg };
  }
  if (python !== null) return { mode: "browser", python };
  if (browserOnlyFlag !== null) return { mode: "error", reason: "unknown_argument", argument: browserOnlyFlag };
  return { mode: "ci", requireBrowser };
}

export function listJsSuites(repoRoot = REPO_ROOT) {
  const jsDir = join(absPath(repoRoot), "desktop", "tests", "js");
  if (!existsSync(jsDir)) return [];
  return readdirSync(jsDir)
    .filter((name) => name.startsWith("check_") && name.endsWith(".mjs"))
    .sort()
    .map((name) => join("desktop", "tests", "js", name));
}

function writeJson(stream, payload) {
  stream.write(`${JSON.stringify(payload)}\n`);
}

function findDelegatedSummaryLines(rawOut) {
  const endsWithNl = rawOut.endsWith("\n");
  const lines = (endsWithNl ? rawOut.slice(0, -1) : rawOut).split(/\r?\n/);
  let summaryIdx = -1;
  let summaryObj = null;
  let fpsIdx = -1;
  let fpsObj = null;
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const trimmed = lines[i].trim();
    if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) continue;
    let parsed = null;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
    if (summaryIdx < 0 && parsed.probe === PROBE_NAME && typeof parsed.mode === "string") {
      summaryIdx = i;
      summaryObj = parsed;
      continue;
    }
    if (summaryIdx >= 0 && parsed.probe === PROBE_NAME && parsed.metric === "fps") {
      fpsIdx = i;
      fpsObj = parsed;
      break;
    }
  }
  return { lines, endsWithNl, fpsIdx, fpsObj, summaryIdx, summaryObj };
}

function isEnvTrue(env, key) {
  const v = String(env?.[key] ?? "").trim().toLowerCase();
  return v === "1" || v === "true" || v === "yes";
}

function sqliteStubState(obj) {
  if (!obj || !Object.hasOwn(obj, "sqlite_stubbed")) return "absent";
  if (obj.sqlite_stubbed === false) return "false";
  if (obj.sqlite_stubbed === true) return "true";
  return "invalid";
}

export function delegateToRunner(runnerPath, argv, cwd, stdout = process.stdout, stderr = process.stderr) {
  const parsed = parseArgs(argv);
  if (parsed.mode !== "ci") {
    const res = spawnSync(process.execPath, [runnerPath, ...argv], { cwd, stdio: "inherit", env: process.env });
    if (res.error) {
      stderr.write(`failed to launch delegated runner ${runnerPath}: ${res.error.message}\n`);
      return 1;
    }
    return typeof res.status === "number" ? res.status : 1;
  }
  const res = spawnSync(process.execPath, [runnerPath, ...argv], { cwd, encoding: "utf8", env: process.env });
  if (res.error) {
    stderr.write(`failed to launch delegated runner ${runnerPath}: ${res.error.message}\n`);
    return 1;
  }
  if (res.stderr) stderr.write(res.stderr);
  const childStatus = typeof res.status === "number" ? res.status : 1;
  const rawOut = String(res.stdout || "");
  const found = findDelegatedSummaryLines(rawOut);
  const stubState = sqliteStubState(found.fpsObj);
  if ((stubState === "true" || stubState === "invalid") && found.summaryObj !== null) {
    const requireBrowser = parsed.requireBrowser === true || isEnvTrue(process.env, "RECURSION_UI_REQUIRE_BROWSER");
    const allowSqliteStub = stubState === "true" && !requireBrowser
      && String(process.env.RECURSION_ALLOW_SQLITE_WAL_STUB ?? "") === "1";
    const rewritten = allowSqliteStub
      ? { ...found.summaryObj, sqlite_stubbed: true }
      : { ...found.summaryObj, sqlite_stubbed: true, passed: false, reason: "fps_probe_sqlite_stubbed" };
    found.lines[found.summaryIdx] = JSON.stringify(rewritten);
    stdout.write(`${found.lines.join("\n")}${found.endsWithNl ? "\n" : ""}`);
    return allowSqliteStub ? childStatus : 1;
  }
  if (rawOut) stdout.write(rawOut);
  return childStatus;
}

function failedFpsMetrics(reason) {
  return {
    probe: PROBE_NAME,
    metric: "fps",
    value: 0,
    fps: 0,
    frame_p99_ms: 0,
    limit: MIN_SURFACE_FPS,
    fps_limit: MIN_SURFACE_FPS,
    unit: "hz",
    fps_unit: "hz",
    frames: 0,
    passed: false,
    reason,
  };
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

function validateFpsMetrics(raw, options = {}) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, reason: "fps_metrics_invalid", metrics: failedFpsMetrics("fps_metrics_invalid") };
  }
  const shapeOk = raw.probe === PROBE_NAME
    && raw.metric === "fps"
    && typeof raw.fps === "number" && Number.isFinite(raw.fps) && raw.fps >= 0
    && typeof raw.value === "number" && Number.isFinite(raw.value) && raw.value === raw.fps
    && typeof raw.frame_p99_ms === "number" && Number.isFinite(raw.frame_p99_ms) && raw.frame_p99_ms >= 0
    && Number.isInteger(raw.frames) && raw.frames >= MIN_SURFACE_FPS
    && raw.limit === MIN_SURFACE_FPS && raw.fps_limit === MIN_SURFACE_FPS
    && raw.unit === "hz" && raw.fps_unit === "hz"
    && typeof raw.passed === "boolean";
  if (!shapeOk) {
    const reason = typeof raw.reason === "string" && raw.reason ? raw.reason : "fps_metrics_invalid";
    const metrics = typeof raw.reason === "string" && raw.reason
      ? { ...failedFpsMetrics(reason), ...raw, passed: false, reason }
      : failedFpsMetrics(reason);
    return { ok: false, reason, metrics };
  }
  const stubState = sqliteStubState(raw);
  if (stubState === "invalid" || (stubState === "true" && options.allowSqliteStub !== true)) {
    return {
      ok: false,
      reason: "fps_probe_sqlite_stubbed",
      metrics: { ...raw, passed: false, reason: "fps_probe_sqlite_stubbed" },
    };
  }
  const meetsFps = raw.fps >= MIN_SURFACE_FPS;
  const passed = meetsFps && raw.passed === true;
  const normalized = passed ? raw : { ...raw, passed: false };
  const reason = passed ? "ok" : (meetsFps ? "fps_probe_failed" : "fps_below_budget");
  return { ok: passed, reason, metrics: normalized };
}

function runOfflineSurfaceFps(
  root,
  stderr,
  measureFps = null,
  timeoutMs = DEFAULT_FPS_TIMEOUT_MS,
  requireBrowser = false,
) {
  const mustHaveBrowser = requireBrowser === true || isEnvTrue(process.env, "RECURSION_UI_REQUIRE_BROWSER");
  const allowSqliteStub = !mustHaveBrowser && String(process.env.RECURSION_ALLOW_SQLITE_WAL_STUB ?? "") === "1";
  if (typeof measureFps === "function") {
    return validateFpsMetrics(measureFps(), { allowSqliteStub });
  }
  const full = join(root, MEASURE_FPS_RELPATH);
  if (!existsSync(full)) {
    return { ok: false, reason: "fps_probe_missing", metrics: failedFpsMetrics("fps_probe_missing") };
  }
  const scriptArgs = mustHaveBrowser ? [full, "--require-browser"] : [full];
  const res = spawnSync(process.execPath, scriptArgs, { cwd: root, encoding: "utf8", env: process.env, timeout: timeoutMs });
  if (res.error) {
    const reason = res.error.code === "ETIMEDOUT" ? "fps_probe_timeout" : "fps_probe_spawn_error";
    stderr.write(`failed to run surface FPS probe ${full}: ${res.error.message}\n`);
    return { ok: false, reason, metrics: failedFpsMetrics(reason) };
  }
  const parsed = parseLastJsonLine(res.stdout);
  if (parsed === null) {
    if (res.stderr) stderr.write(res.stderr);
    return { ok: false, reason: "fps_probe_malformed_json", metrics: failedFpsMetrics("fps_probe_malformed_json") };
  }
  const checked = validateFpsMetrics(parsed, { allowSqliteStub });
  if (res.status !== 0 && checked.ok) {
    return {
      ok: false,
      reason: "fps_probe_nonzero_exit",
      metrics: { ...checked.metrics, passed: false, reason: "fps_probe_nonzero_exit" },
    };
  }
  return checked;
}

export function runOfflineCi(repoRoot = REPO_ROOT, stdout = process.stdout, stderr = process.stderr, options = {}) {
  const root = absPath(repoRoot);
  const failures = [];
  let e2eChecked = 0;
  for (const rel of E2E_SCRIPTS) {
    const full = join(root, rel);
    if (!existsSync(full)) {
      failures.push({ kind: "e2e_missing", file: rel.replaceAll("\\", "/") });
      continue;
    }
    const res = spawnSync(process.execPath, ["--check", full], { cwd: root, encoding: "utf8", env: process.env });
    if (res.error || res.status !== 0) {
      if (res.stderr) stderr.write(res.stderr);
      failures.push({ kind: "e2e_syntax", file: rel.replaceAll("\\", "/"), status: typeof res.status === "number" ? res.status : 1 });
    } else e2eChecked += 1;
  }
  const suites = listJsSuites(root);
  if (suites.length === 0) failures.push({ kind: "js_suites_missing", detail: "no desktop/tests/js/check_*.mjs suites found" });
  let jsPassed = 0;
  for (const rel of suites) {
    const full = join(root, rel);
    const res = spawnSync(process.execPath, [full], { cwd: root, encoding: "utf8", env: process.env });
    if (res.error || res.status !== 0) {
      if (res.stdout) stderr.write(res.stdout);
      if (res.stderr) stderr.write(res.stderr);
      failures.push({ kind: "js_suite", file: rel.replaceAll("\\", "/"), status: typeof res.status === "number" ? res.status : 1 });
    } else jsPassed += 1;
  }
  const requested = options?.fpsTimeoutMs;
  const fpsTimeoutMs = Number.isSafeInteger(requested) && requested > 0 ? requested : DEFAULT_FPS_TIMEOUT_MS;
  const fpsCheck = runOfflineSurfaceFps(
    root,
    stderr,
    options?.measureFps ?? null,
    fpsTimeoutMs,
    options?.requireBrowser === true,
  );
  writeJson(stdout, fpsCheck.metrics);
  if (!fpsCheck.ok) {
    failures.push({ kind: "surface_fps", reason: fpsCheck.reason, fps: fpsCheck.metrics.fps, limit: MIN_SURFACE_FPS });
  }
  const passed = failures.length === 0
    && e2eChecked === E2E_SCRIPTS.length
    && jsPassed === suites.length
    && suites.length > 0
    && fpsCheck.ok;
  const summary = { probe: PROBE_NAME, mode: "ci", e2e_checked: e2eChecked, js_suites: jsPassed, passed };
  if (fpsCheck.metrics.sqlite_stubbed === true) summary.sqlite_stubbed = true;
  if (!passed) summary.failures = failures;
  writeJson(stdout, summary);
  return passed ? 0 : 1;
}

export function runRootTestUi(
  argv = process.argv.slice(2),
  { repoRoot = REPO_ROOT, delegatePath = null, cwd = null, stdout = process.stdout, stderr = process.stderr } = {},
) {
  const callerCwd = resolveCallerCwd(cwd);
  const delegated = resolveDelegatedRunner(repoRoot, delegatePath);
  if (delegated !== null) return delegateToRunner(delegated, argv, callerCwd, stdout, stderr);
  const parsed = parseArgs(argv);
  if (parsed.mode === "error") {
    writeJson(stderr, { probe: PROBE_NAME, mode: "error", passed: false, reason: parsed.reason, argument: parsed.argument });
    return 2;
  }
  if (parsed.mode === "browser") {
    writeJson(stdout, {
      probe: PROBE_NAME, mode: "browser", passed: false, reason: "browser_runner_evaluator_absent",
      detail: "desktop/tests/run_test_ui.mjs is absent; cannot run or evaluate browser E2E results",
    });
    return 1;
  }
  return runOfflineCi(repoRoot, stdout, stderr, { requireBrowser: parsed.requireBrowser === true });
}

if (process.argv[1] && canonicalPath(fileURLToPath(import.meta.url)) === canonicalPath(process.argv[1])) {
  process.exit(runRootTestUi(process.argv.slice(2)));
}
