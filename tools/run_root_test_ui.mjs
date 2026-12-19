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
  let python = null;
  let browserOnlyFlag = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--ci") continue;
    if (arg === "--python" || arg.startsWith("--python=")) {
      if (python !== null) return { mode: "error", reason: "duplicate_argument", argument: "--python" };
      const val = arg === "--python" ? argv[(i += 1)] : arg.slice("--python=".length);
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
      const val = eq > 0 ? arg.slice(eq + 1) : argv[(i += 1)];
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
  return { mode: "ci" };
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

export function delegateToRunner(runnerPath, argv, cwd) {
  const res = spawnSync(process.execPath, [runnerPath, ...argv], { cwd, stdio: "inherit", env: process.env });
  if (res.error) {
    process.stderr.write(`failed to launch delegated runner ${runnerPath}: ${res.error.message}\n`);
    return 1;
  }
  return typeof res.status === "number" ? res.status : 1;
}

export function runOfflineCi(repoRoot = REPO_ROOT, stdout = process.stdout, stderr = process.stderr) {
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
  const passed = failures.length === 0 && e2eChecked === E2E_SCRIPTS.length && jsPassed === suites.length && suites.length > 0;
  const summary = { probe: PROBE_NAME, mode: "ci", e2e_checked: e2eChecked, js_suites: jsPassed, passed };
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
  if (delegated !== null) return delegateToRunner(delegated, argv, callerCwd);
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
  return runOfflineCi(repoRoot, stdout, stderr);
}

if (process.argv[1] && canonicalPath(fileURLToPath(import.meta.url)) === canonicalPath(process.argv[1])) {
  process.exit(runRootTestUi(process.argv.slice(2)));
}
