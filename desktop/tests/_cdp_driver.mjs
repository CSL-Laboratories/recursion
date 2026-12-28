// Zero-dependency Node 22 driver for booting the live production LoopbackGUI
// Python HTTP server and controlling a real headless Chromium-family browser
// over Chrome DevTools Protocol (CDP) via Node 22 native WebSocket and fetch.

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const LIVE_GUI_SERVER = join(HERE, "_live_gui_server.py");

const ACTIVE_CHILDREN = new Set();
const ACTIVE_TEMP_DIRS = new Set();
let cleanupHooksInstalled = false;

function isExistingFile(target) {
  if (!target || typeof target !== "string") return false;
  try {
    return existsSync(target) && statSync(target).isFile();
  } catch {
    return false;
  }
}

const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

function signalPosixTree(child, sig) {
  const pid = child?.pid;
  if (!Number.isInteger(pid) || pid <= 0) return null;
  let groupErr = null;
  try { process.kill(-pid, sig); return null; } catch (err) {
    if (err?.code === "ESRCH") return null;
    groupErr = err?.code ?? "ERR";
  }
  try { process.kill(pid, sig); } catch { /* Already exited. */ }
  return groupErr;
}

function killChildSync(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  if (process.platform === "win32" && Number.isInteger(child.pid) && child.pid > 0) {
    try {
      const res = spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], {
        stdio: "ignore",
        timeout: 3000,
        windowsHide: true,
      });
      if (!res.error) return;
    } catch { /* Fall back to direct kill below. */ }
    try { child.kill("SIGKILL"); } catch { /* Already exited. */ }
    return;
  }
  signalPosixTree(child, "SIGKILL");
}

function removeDirSyncBestEffort(dirPath) {
  if (!dirPath) return;
  try { rmSync(dirPath, { recursive: true, force: true, maxRetries: 10, retryDelay: 80 }); } catch { /* Best effort. */ }
}

function cleanupAllSync() {
  for (const child of [...ACTIVE_CHILDREN]) {
    killChildSync(child);
    ACTIVE_CHILDREN.delete(child);
  }
  for (const dirPath of [...ACTIVE_TEMP_DIRS]) {
    removeDirSyncBestEffort(dirPath);
    ACTIVE_TEMP_DIRS.delete(dirPath);
  }
}

function ensureCleanupHooks() {
  if (cleanupHooksInstalled) return;
  cleanupHooksInstalled = true;
  process.on("exit", cleanupAllSync);
  for (const [sig, code] of [["SIGINT", 130], ["SIGTERM", 143]]) {
    try {
      process.on(sig, () => {
        cleanupAllSync();
        process.exit(code);
      });
    } catch {
      // Ignore signals unsupported on the current platform.
    }
  }
}

function waitChildExit(child, timeoutMs) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve(true);
  }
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

export async function terminateProcessTree(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  if (process.platform === "win32") {
    killChildSync(child);
    await waitChildExit(child, 1500);
    return;
  }
  if (signalPosixTree(child, "SIGTERM") === "EPERM" && process.platform === "darwin") {
    await sleep(50);
    signalPosixTree(child, "SIGTERM");
  }
  if (await waitChildExit(child, 1200)) return;
  killChildSync(child);
  await waitChildExit(child, 1500);
}

const PYTHON_CACHE_MAX = 128;
// `${realpath(sys.executable)}\0${command}` -> Py_GIL_DISABLED.
const PYTHON_FT_CACHE = new Map();
// (command, args, PATH, PATHEXT, cwd, venv/launcher selectors) -> realpath(sys.executable).
const PYTHON_LOOKUP_CACHE = new Map();
const PYTHON_PROBE_SRC = "import json, os, sys, sysconfig; sys.exit(1) if sys.version_info < (3, 11) else print(json.dumps({'exe': os.path.realpath(sys.executable), 'ft': sysconfig.get_config_var('Py_GIL_DISABLED') == 1}))";

function pythonCacheKey(command, args) {
  return `${command}\0${(Array.isArray(args) ? args : []).join("\0")}`;
}

// Windows env names are case-insensitive; { ...process.env, PATH } can hold both Path and PATH.
// Match Node child_process on win32: Object.keys(env).sort(), first case-insensitive key wins.
function envValue(env, name, platform = process.platform) {
  if (!env) return undefined;
  if (platform !== "win32") return env[name];
  const want = name.toLowerCase();
  for (const k of Object.keys(env).sort()) {
    if (k.toLowerCase() === want) return env[k];
  }
  return undefined;
}

// Collapse duplicates like Node (sorted, first wins; an undefined winner omits the name).
function canonicalizeWin32Env(env) {
  if (!env || process.platform !== "win32") return env;
  const out = {};
  const seen = new Set();
  for (const k of Object.keys(env).sort()) {
    const low = k.toLowerCase();
    if (seen.has(low)) continue;
    if (seen.add(low) && env[k] !== undefined) out[k] = env[k];
  }
  return out;
}

const ABSENT_ENV = "\0ABSENT";
function envKeyVal(env, name) {
  const v = envValue(env, name);
  if (v !== undefined) return String(v);
  // Absent PATH/PATHEXT on win32 inherits the parent's value, so key on that too.
  if (process.platform === "win32" && (name === "PATH" || name === "PATHEXT")) {
    return `\0INHERIT:${envValue(process.env, name) ?? "\0NONE"}`;
  }
  return ABSENT_ENV;
}

function normalizeCwd(cwdOrOpts) {
  if (typeof cwdOrOpts === "string" && cwdOrOpts.length > 0) return cwdOrOpts;
  if (cwdOrOpts && typeof cwdOrOpts.cwd === "string" && cwdOrOpts.cwd.length > 0) return cwdOrOpts.cwd;
  return process.cwd();
}

function setBounded(map, key, value) {
  if (map.has(key)) map.delete(key);
  else if (map.size >= PYTHON_CACHE_MAX) map.delete(map.keys().next().value);
  map.set(key, value);
}

function pythonLookupKey(command, baseArgs, env, cwd) {
  // Absolute launchers/shims (py.exe, /usr/bin/env) still resolve via PATH/PATHEXT/cwd.
  const sel = ["PATH", "PATHEXT", "VIRTUAL_ENV", "PY_PYTHON", "PY_PYTHON3", "PYENV_VERSION"];
  return JSON.stringify([command, baseArgs.map(String), resolve(cwd), ...sel.map((n) => envKeyVal(env, n))]);
}

// Returns { exe, ft } for a usable Python >= 3.11, else null. Does not touch the caches.
function probePythonCandidate(command, args, env = process.env, cwd = process.cwd()) {
  const baseArgs = Array.isArray(args) ? args : [];
  env = canonicalizeWin32Env(env);
  try {
    const res = spawnSync(
      command,
      [...baseArgs, "-X", "utf8", "-B", "-c", PYTHON_PROBE_SRC],
      { env, cwd, stdio: ["ignore", "pipe", "ignore"], timeout: 8000, encoding: "utf8" },
    );
    if (res.error || res.status !== 0) return null;
    const lines = String(res.stdout ?? "").split(/\r?\n/).filter((l) => l.trim().length > 0);
    const parsed = JSON.parse(lines.pop() ?? "");
    if (!parsed || typeof parsed.exe !== "string" || parsed.exe.length === 0) return null;
    return { exe: parsed.exe, ft: parsed.ft === true };
  } catch {
    return null;
  }
}

// Cached probe keyed on everything that can change which interpreter `command` resolves to.
// Failed probes are never cached, so neither cache is poisoned.
function lookupPython(command, args, env = process.env, cwd = process.cwd()) {
  const baseArgs = Array.isArray(args) ? args : [];
  env = canonicalizeWin32Env(env ?? process.env);
  const lookupKey = pythonLookupKey(command, baseArgs, env, cwd);
  if (PYTHON_LOOKUP_CACHE.has(lookupKey)) {
    const exe = PYTHON_LOOKUP_CACHE.get(lookupKey);
    const ftKey = `${exe}\0${command}`;
    if (PYTHON_FT_CACHE.has(ftKey)) return { exe, ft: PYTHON_FT_CACHE.get(ftKey) === true };
  }
  const probed = probePythonCandidate(command, baseArgs, env, cwd);
  if (!probed) return null;
  setBounded(PYTHON_FT_CACHE, `${probed.exe}\0${command}`, probed.ft);
  setBounded(PYTHON_LOOKUP_CACHE, lookupKey, probed.exe);
  return probed;
}

function isFreeThreadedPython(python, env = process.env, cwd = process.cwd()) {
  if (!python || typeof python.command !== "string") return false;
  // options.python may bypass findPythonExecutable; probe with the child's env/cwd and cache.
  const hit = lookupPython(python.command, python.args, env ?? process.env, normalizeCwd(cwd));
  return Boolean(hit?.ft);
}

function hasExplicitGilArg(args) {
  if (!Array.isArray(args)) return false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i]);
    if (arg.startsWith("-Xgil=")) return true;
    if (arg === "-X" && i + 1 < args.length && String(args[i + 1]).startsWith("gil=")) return true;
  }
  return false;
}

// Never pass -X gil=0 to a GIL-only build: CPython exits fatally in config_read_gil.
export function resolvePythonGilArgs(python, env = process.env, cwdOrOpts = process.cwd()) {
  env = env ?? process.env;
  if (hasExplicitGilArg(python?.args)) return [];
  if (!isFreeThreadedPython(python, env, normalizeCwd(cwdOrOpts))) return [];
  const recGil = String(envValue(env, "RECURSION_PYTHON_GIL") ?? "").trim();
  const pyGil = String(envValue(env, "PYTHON_GIL") ?? "").trim();
  const forceFt = String(envValue(env, "RECURSION_FREE_THREADED") ?? "").trim() === "1";
  if (recGil === "1" && !forceFt) return ["-X", "gil=1"];
  if (recGil === "0" || forceFt) return ["-X", "gil=0"];
  if (pyGil === "1") return [];
  // Keep the child free-threaded even if an extension lacks Py_MOD_GIL_NOT_USED.
  return ["-X", "gil=0"];
}

export function findPythonExecutable(env = process.env, platform = process.platform, cwd = process.cwd()) {
  env = env ?? process.env;
  const probeCwd = normalizeCwd(cwd);
  const candidates = [];
  for (const name of ["PYTHON", "RECURSION_PYTHON"]) {
    const v = envValue(env, name);
    if (typeof v === "string" && v.trim().length > 0) candidates.push({ command: v.trim(), args: [] });
  }
  candidates.push({ command: "python3", args: [] });
  candidates.push({ command: "python", args: [] });
  if (platform === "win32") {
    candidates.push({ command: "py", args: ["-3"] });
  }
  const seen = new Set();
  for (const cand of candidates) {
    const key = pythonCacheKey(cand.command, cand.args);
    if (seen.has(key)) continue;
    seen.add(key);
    // lookupPython -> probePythonCandidate(cmd, args, env, cwd); success warms both caches.
    if (lookupPython(cand.command, cand.args, env, probeCwd)) {
      return cand;
    }
  }
  return null;
}

export async function startLiveGuiServer(repoRoot, options = {}) {
  ensureCleanupHooks();
  const rawEnv = canonicalizeWin32Env(options.env ?? process.env);
  const coreDir = resolve(repoRoot, "core");
  const prior = envValue(rawEnv, "PYTHONPATH");
  const pythonPath = typeof prior === "string" && prior.length > 0 ? `${coreDir}${delimiter}${prior}` : coreDir;
  const over = { PYTHONPATH: pythonPath, PYTHONUTF8: "1", PYTHONDONTWRITEBYTECODE: "1" };
  const norm = (k) => (process.platform === "win32" ? k.toUpperCase() : k);
  // Caller copies of override names are dropped, so overrides win under any key order.
  const rest = Object.entries(rawEnv).filter(([k]) => !Object.hasOwn(over, norm(k)));
  const childEnv = canonicalizeWin32Env({ ...over, ...Object.fromEntries(rest) });
  // Probe with the exact env/cwd spawn() uses so PATH/venv resolution matches the real child.
  const python = options.python ?? findPythonExecutable(childEnv, process.platform, repoRoot);
  if (!python) {
    throw new Error("Python >= 3.11 executable not found (checked PYTHON, python3, python, py -3)");
  }
  const baseArgs = Array.isArray(python.args) ? python.args : [];
  const gilArgs = resolvePythonGilArgs(python, childEnv, repoRoot);
  const child = spawn(python.command, [...baseArgs, ...gilArgs, "-X", "utf8", "-B", LIVE_GUI_SERVER], {
    cwd: repoRoot,
    env: childEnv,
    stdio: ["pipe", "pipe", "pipe"],
    detached: process.platform !== "win32",
  });
  ACTIVE_CHILDREN.add(child);
  child.once("close", () => ACTIVE_CHILDREN.delete(child));
  child.stdin?.on("error", () => { /* Ignore EPIPE if server exits early. */ });

  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    try {
      if (child.stdin && !child.stdin.destroyed) child.stdin.end();
    } catch {
      // Ignore broken pipe.
    }
    if (!(await waitChildExit(child, 4000))) {
      await terminateProcessTree(child);
    }
    ACTIVE_CHILDREN.delete(child);
  };

  let stderrBuf = "";
  child.stderr.on("data", (chunk) => {
    stderrBuf += chunk.toString("utf8");
    if (stderrBuf.length > 8192) stderrBuf = stderrBuf.slice(-8192);
  });

  const startupTimeoutMs = options.startupTimeoutMs ?? 30_000;
  let ready;
  try {
    ready = await new Promise((res, rej) => {
      let stdoutBuf = "";
      const timer = setTimeout(() => {
        rej(new Error(`LoopbackGUI startup timed out after ${startupTimeoutMs}ms: ${stderrBuf.trim()}`));
      }, startupTimeoutMs);
      const cleanup = () => {
        clearTimeout(timer);
        child.stdout.off("data", onData);
        child.off("error", onErr);
        child.off("exit", onExit);
      };
      const onData = (chunk) => {
        stdoutBuf += chunk.toString("utf8");
        const nl = stdoutBuf.indexOf("\n");
        if (nl < 0) return;
        const line = stdoutBuf.slice(0, nl).trim();
        cleanup();
        child.stdout.resume();
        try {
          res(JSON.parse(line));
        } catch (err) {
          rej(new Error(`LoopbackGUI returned invalid startup JSON: ${err instanceof Error ? err.message : String(err)}`));
        }
      };
      const onErr = (err) => {
        cleanup();
        rej(new Error(`LoopbackGUI spawn error: ${err.message}`));
      };
      const onExit = (code, sig) => {
        cleanup();
        rej(new Error(`LoopbackGUI exited before ready (code=${code}, sig=${sig}): ${stderrBuf.trim()}`));
      };
      child.stdout.on("data", onData);
      child.once("error", onErr);
      child.once("exit", onExit);
    });
  } catch (err) {
    await close();
    throw err;
  }

  if (!ready || typeof ready.port !== "number" || typeof ready.origin !== "string"
      || typeof ready.workspace_url !== "string" || typeof ready.token !== "string") {
    await close();
    throw new Error("LoopbackGUI startup payload missing required fields");
  }

  return {
    host: ready.host,
    origin: ready.origin,
    port: ready.port,
    workspaceUrl: ready.workspace_url,
    token: ready.token,
    cookieName: typeof ready.cookie_name === "string" && ready.cookie_name ? ready.cookie_name : "recursion_device",
    platform: ready.platform,
    python: python.command,
    gilEnabled: typeof ready.gil_enabled === "boolean" ? ready.gil_enabled : true,
    pythonVersion: typeof ready.python_version === "string" ? ready.python_version : null,
    ready,
    close,
  };
}

function findInPath(names, env, platform) {
  const rawPath = envValue(env, "PATH", platform) || "";
  if (!rawPath) return null;
  const dirs = rawPath.split(delimiter).filter(Boolean);
  const exts = platform === "win32" ? [".exe", ""] : [""];
  for (const dir of dirs) {
    for (const name of names) {
      for (const ext of exts) {
        const candidate = join(dir, name.endsWith(ext) ? name : `${name}${ext}`);
        if (isExistingFile(candidate)) return candidate;
      }
    }
  }
  return null;
}

export function findBrowserBinary(env = process.env, platform = process.platform) {
  const noBrowser = String(envValue(env, "RECURSION_UI_NO_BROWSER", platform) ?? "").trim().toLowerCase();
  if (noBrowser === "1" || noBrowser === "true" || noBrowser === "yes") return null;
  for (const key of ["RECURSION_UI_BROWSER", "CHROME_BIN"]) {
    const raw = envValue(env, key, platform);
    const val = typeof raw === "string" ? raw.trim() : "";
    if (!val) continue;
    if (isExistingFile(val)) return { path: val, name: basename(val) };
    const resolved = findInPath([val], env, platform);
    if (resolved) return { path: resolved, name: basename(resolved) };
    throw new Error(`Configured ${key} browser binary not found: ${val}`);
  }

  const pathNames = platform === "win32"
    ? ["chrome", "google-chrome", "msedge", "chromium"]
    : ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable"];
  const fromPath = findInPath(pathNames, env, platform);
  if (fromPath) {
    return { path: fromPath, name: basename(fromPath) };
  }

  const fixed = [];
  if (platform === "win32") {
    const localAppData = envValue(env, "LOCALAPPDATA", platform);
    fixed.push(
      "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    );
    if (typeof localAppData === "string" && localAppData) {
      fixed.push(join(localAppData, "Google", "Chrome", "Application", "chrome.exe"));
    }
    fixed.push(
      "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
      "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    );
    if (typeof localAppData === "string" && localAppData) {
      fixed.push(join(localAppData, "Microsoft", "Edge", "Application", "msedge.exe"));
    }
  } else if (platform === "darwin") {
    fixed.push(
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "/Applications/Chromium.app/Contents/MacOS/Chromium",
      "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    );
  } else {
    fixed.push(
      "/usr/bin/google-chrome",
      "/usr/bin/google-chrome-stable",
      "/usr/bin/chromium",
      "/usr/bin/chromium-browser",
      "/snap/bin/chromium",
      "/usr/bin/microsoft-edge",
      "/usr/bin/microsoft-edge-stable",
    );
  }

  for (const candidate of fixed) {
    if (isExistingFile(candidate)) {
      return { path: candidate, name: basename(candidate) };
    }
  }
  return null;
}

function requireTimeoutMs(ms, name) {
  if (typeof ms === "number" && Number.isSafeInteger(ms) && ms > 0) return ms;
  throw new RangeError(name + " must be a positive safe integer");
}

export class CdpClient {
  constructor(ws) {
    this._ws = ws;
    this._seq = 0;
    this._pending = new Map();
    this._waiters = new Set();
    this._listeners = new Map();
    this._closed = false;

    ws.addEventListener("message", (ev) => {
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (typeof msg.id === "number" && this._pending.has(msg.id)) {
        const entry = this._pending.get(msg.id);
        this._pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error) {
          entry.rej(new Error(`CDP ${entry.method} failed: ${JSON.stringify(msg.error)}`));
        } else {
          entry.res(msg.result ?? {});
        }
        return;
      }
      if (typeof msg.method === "string" && this._listeners.has(msg.method)) {
        for (const fn of [...this._listeners.get(msg.method)]) {
          try {
            fn(msg.params ?? {});
          } catch {
            // Listener errors do not crash the socket pump.
          }
        }
      }
    });

    ws.addEventListener("close", () => this._failAll("CDP WebSocket closed"));
    ws.addEventListener("error", () => this._failAll("CDP WebSocket error"));
  }

  _failAll(reason) {
    this._closed = true;
    for (const [id, entry] of this._pending.entries()) {
      clearTimeout(entry.timer);
      entry.rej(new Error(reason));
      this._pending.delete(id);
    }
    for (const waiter of [...this._waiters]) waiter.cancel(new Error(reason));
  }

  static async connect(wsUrl, timeoutMs = 5000) {
    const deadline = Date.now() + requireTimeoutMs(timeoutMs, "timeoutMs");
    if (typeof globalThis.WebSocket !== "function") throw new Error("Node 22 native WebSocket is unavailable");
    const ws = new WebSocket(wsUrl);
    const timedOut = () => new Error(`CDP WebSocket connect timed out after ${timeoutMs}ms`);
    let timer;
    try {
      await new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(timedOut()), timeoutMs);
        ws.addEventListener("open", resolve, { once: true });
        ws.addEventListener("error", () => {
          reject(new Error(`CDP WebSocket failed to connect to ${wsUrl}`));
        }, { once: true });
      });
      if (Date.now() > deadline) throw timedOut();
      return new CdpClient(ws);
    } catch (err) {
      try { ws.close(); } catch { /* Already closed. */ }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  on(method, fn) {
    if (!this._listeners.has(method)) this._listeners.set(method, new Set());
    this._listeners.get(method).add(fn);
  }

  off(method, fn) {
    const set = this._listeners.get(method);
    if (set) set.delete(fn);
  }

  waitForEvent(method, predicate = () => true, timeoutMs = 10_000) {
    if (this._closed || this._ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error(`CDP socket closed waiting for ${method}`));
    }
    return new Promise((res, rej) => {
      const cleanup = () => { clearTimeout(timer); this.off(method, onEvent); this._waiters.delete(waiter); };
      const onEvent = (params) => {
        let matched = false;
        try { matched = Boolean(predicate(params)); } catch (err) { cleanup(); rej(err); return; }
        if (!matched) return;
        cleanup();
        res(params);
      };
      const waiter = { cancel: (err) => { cleanup(); rej(err); } };
      const timer = setTimeout(
        () => waiter.cancel(new Error(`Timed out waiting for CDP event ${method} after ${timeoutMs}ms`)),
        timeoutMs,
      );
      timer.unref?.();
      this._waiters.add(waiter);
      this.on(method, onEvent);
    });
  }

  send(method, params = {}, timeoutMs = 30_000) {
    if (this._closed || this._ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error(`CDP socket not open for ${method}`));
    }
    return new Promise((res, rej) => {
      const id = ++this._seq;
      const timer = setTimeout(() => {
        this._pending.delete(id);
        rej(new Error(`CDP ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this._pending.set(id, { method, res, rej, timer });
      try {
        this._ws.send(JSON.stringify({ id, method, params }));
      } catch (err) {
        clearTimeout(timer);
        this._pending.delete(id);
        rej(err);
      }
    });
  }

  close() {
    this._failAll("CDP client closed");
    try { this._ws.close(); } catch { /* Ignore already closed socket. */ }
  }
}

function buildBrowserArgs(userDataDir, { noSandbox = false } = {}) {
  const args = [
    "--headless=new",
    "--disable-gpu-vsync",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--disable-backgrounding-occluded-windows",
    "--disable-extensions",
    "--disable-sync",
    "--metrics-recording-only",
    "--mute-audio",
    "--window-size=1280,800",
    "--remote-debugging-port=0",
    `--user-data-dir=${userDataDir}`,
  ];
  if (noSandbox) args.push("--no-sandbox");
  if (process.platform === "win32") {
    args.push("--disable-features=UseEcoQoSForBackgroundProcess");
  }
  args.push("about:blank");
  return args;
}

async function waitForDevToolsPort(child, userDataDir, deadline) {
  let spawnError, detectedPort, stderrBuf = "";
  child.once("error", (err) => { spawnError = err; });
  const activePortFile = join(userDataDir, "DevToolsActivePort");
  child.stderr?.on("data", (chunk) => {
    stderrBuf = (stderrBuf + chunk.toString("utf8")).slice(-16384);
    const m = /DevTools listening on ws:\/\/(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)\//.exec(stderrBuf);
    if (m) detectedPort = Number(m[1]);
  });

  while (!spawnError && Date.now() < deadline) {
    if (Number.isInteger(detectedPort) && detectedPort > 0) return detectedPort;
    if (isExistingFile(activePortFile)) {
      try {
        const port = Number(readFileSync(activePortFile, "utf8").split(/\r?\n/)[0]);
        if (Number.isInteger(port) && port > 0) return port;
      } catch { /* Retry on partial write. */ }
    }
    if (child.exitCode !== null || child.signalCode !== null) break;
    await sleep(Math.min(40, deadline - Date.now()));
  }
  if (spawnError) throw spawnError;
  const reason = child.exitCode !== null || child.signalCode !== null
    ? `Browser exited before DevTools ready (code=${child.exitCode}, sig=${child.signalCode})`
    : "Timed out waiting for browser DevTools port";
  throw Object.assign(new Error(`${reason}: ${stderrBuf.trim()}`), { stderr: stderrBuf });
}

async function fetchDevToolsJson(url, deadline, method = "GET") {
  const remainingMs = deadline - Date.now();
  if (remainingMs <= 0) return null;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(new Error("timeout")), Math.max(1, Math.min(2000, Math.ceil(remainingMs))));
  timer.unref?.();
  try {
    const res = await fetch(url, { method, signal: ac.signal });
    if (method === "PUT" || !res.ok) {
      await res.body?.cancel();
      return null;
    }
    const data = await res.json();
    if (Date.now() > deadline) return null;
    return data;
  } catch {
    return null; // DevTools may still be binding or stall mid-body.
  } finally {
    clearTimeout(timer);
  }
}

export async function discoverPageTarget(debugPort, timeoutMs = 5000) {
  const base = `http://127.0.0.1:${debugPort}`;
  const start = Date.now();
  const deadline = start + requireTimeoutMs(timeoutMs, "timeoutMs");
  let triedCreate = false;
  while (Date.now() < deadline) {
    const targets = await fetchDevToolsJson(`${base}/json`, deadline);
    if (Array.isArray(targets)) {
      const page = targets.find((t) => t?.type === "page" && typeof t.webSocketDebuggerUrl === "string");
      if (page) return page;
    }
    if (!triedCreate && Date.now() - start >= 1500) {
      triedCreate = true;
      await fetchDevToolsJson(`${base}/json/new?about:blank`, deadline, "PUT");
    }
    const pause = Math.min(50, deadline - Date.now());
    if (pause > 0) await sleep(pause);
  }
  throw new Error(`No CDP page target found on ${base}/json`);
}

export async function readBrowserVersion(debugPort, timeoutMs = 2000) {
  const deadline = Date.now() + requireTimeoutMs(timeoutMs, "timeoutMs");
  const data = await fetchDevToolsJson(`http://127.0.0.1:${debugPort}/json/version`, deadline);
  return typeof data?.Browser === "string" ? data.Browser : "unknown";
}

function shouldUseLinuxNoSandbox(env) {
  if (process.platform !== "linux") return false;
  if (typeof process.getuid === "function" && process.getuid() === 0) return true;
  if (Boolean(env.CI) || existsSync("/.dockerenv")) return true;
  return false;
}

async function launchOnce(binaryPath, { noSandbox, deadline }) {
  const remaining = (cap = Infinity) => {
    const left = deadline - Date.now();
    if (left <= 0) throw new Error("Browser launch timed out");
    return Math.min(cap, left);
  };
  ensureCleanupHooks();
  let userDataDir = null, child = null, cdp = null;
  let cleaned = false;
  const close = async () => {
    if (cleaned) return;
    cleaned = true;
    if (cdp) {
      try { await cdp.send("Browser.close", {}, 1500); } catch { /* Best effort. */ }
      cdp.close();
      await waitChildExit(child, 1500);
    }
    if (child?.pid) await terminateProcessTree(child);
    ACTIVE_CHILDREN.delete(child);
    removeDirSyncBestEffort(userDataDir);
    ACTIVE_TEMP_DIRS.delete(userDataDir);
  };

  try {
    userDataDir = mkdtempSync(join(tmpdir(), "recursion-cdp-"));
    ACTIVE_TEMP_DIRS.add(userDataDir);
    const args = buildBrowserArgs(userDataDir, { noSandbox });
    child = spawn(binaryPath, args, { stdio: ["ignore", "ignore", "pipe"], detached: process.platform !== "win32" });
    ACTIVE_CHILDREN.add(child);
    child.once("close", () => ACTIVE_CHILDREN.delete(child));
    const port = await waitForDevToolsPort(child, userDataDir, deadline);
    const pageTarget = await discoverPageTarget(port, remaining(5000));
    const browserVersion = await readBrowserVersion(port, remaining(2000));
    cdp = await CdpClient.connect(pageTarget.webSocketDebuggerUrl, remaining(5000));
    if (Date.now() > deadline) throw new Error("Browser launch timed out");
    return { cdp, debugPort: port, browserVersion, userDataDir, close };
  } catch (err) {
    await close();
    throw err;
  }
}

export async function launchHeadlessBrowser(binaryPath, options = {}) {
  const env = options.env ?? process.env;
  const { timeoutMs = 25_000 } = options;
  const deadline = Date.now() + requireTimeoutMs(timeoutMs, "timeoutMs");
  const initialNoSandbox = options.noSandbox ?? shouldUseLinuxNoSandbox(env);
  try {
    return await launchOnce(binaryPath, { noSandbox: initialNoSandbox, deadline });
  } catch (err) {
    const stderrText = String(err?.stderr || err?.message || "");
    const sandboxFailure = process.platform === "linux" && !initialNoSandbox
      && /(?:No usable sandbox|namespace|setuid|SUID sandbox|Running as root without --no-sandbox)/i.test(stderrText);
    if (sandboxFailure && Date.now() < deadline) {
      return await launchOnce(binaryPath, { noSandbox: true, deadline: Math.min(deadline, Date.now() + 15_000) });
    }
    throw err;
  }
}
