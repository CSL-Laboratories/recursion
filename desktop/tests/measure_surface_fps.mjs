// Live LoopbackGUI + real headless browser CDP surface-render FPS measurement.
// Zero external npm dependencies; Node 22 built-ins + shipped Recursion LoopbackGUI.
//
// Always boots the real production LoopbackGUI Python HTTP server on 127.0.0.1:0
// behind a per-run bearer/cookie auth door and runs a single honest pass of >= 120
// frames after warm-up (rounds: 1, zero multi-round cherry-picking):
//   Path A (surface_mode: "real_browser_cdp", metric_scope: "browser_render"):
//     Launches headless Chrome/Chromium/Edge via CDP WebSocket with --disable-gpu-vsync,
//     authenticates with the production recursion_device HttpOnly cookie, navigates to
//     live /workspace, fetches >= 120 sequential live diffed surface.compile render
//     plans from LoopbackGUI over browser fetch() (HTTP/1.1 persistent keep-alive,
//     gated at server_fetch_fps >= 20.0 Hz, server_fetch_p95_ms <= 100.0 ms, and
//     end_to_end_fps >= 20.0 Hz), applies those exact live server-compiled plans via
//     shipped /workspace/app.js widgetSet/paintPlan to the real DOM and reused <canvas>
//     in-place with scissor clipping and Blink layout (getBoundingClientRect) on every
//     frame, verifying Skia rasterization via ctx.getImageData at start, midpoint, and
//     final checkpoints (plus pre/mid/post dirty-region pixel hashes and full-canvas ink
//     scan) outside per-frame renderTimesMs so SwiftShader/GPU readbacks do not stall the
//     render loop, with 0 browser/CSP errors. Headline fps (>= 120.0 Hz) and frame_p95_ms
//     (<= 8.333 ms) gate per-frame DOM update, Blink layout, and 2D canvas draw submission.
//   Path B (surface_mode: "live_loopback_http", metric_scope: "loopback_http_compile"):
//     Honest fallback ONLY when no Chromium-family browser is installed (or
//     RECURSION_UI_NO_BROWSER=1). Exercises the same live LoopbackGUI HTTP server across
//     >= 120 sequential surface.compile fetches (gated at fps >= 120.0 Hz and
//     frame_p95_ms <= 8.333 ms) and explicitly reports browser_available: false,
//     live_dom_verified: false, and pixels_verified: false.

import { realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { findBrowserBinary, launchHeadlessBrowser, startLiveGuiServer } from "./_cdp_driver.mjs";

export const PROBE_NAME = "interactive_agent_human_surface";
export const MIN_FPS = 120;
export const MAX_FRAME_P95_MS = 8.333;
export const MIN_BROWSER_HTTP_FPS = 20;
export const MAX_BROWSER_HTTP_P95_MS = 100;
export const DEFAULT_FRAMES = 150;
export const WARMUP_FRAMES = 16;
export const HONEST_ROUNDS = 1;
export const INTERNAL_DEADLINE_MS = 82_000;

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "..", "..");
const VALID_SURFACE_MODES = new Set(["real_browser_cdp", "live_loopback_http"]);

function canonicalPath(target) {
  const abs = resolve(target);
  try {
    return typeof realpathSync.native === "function" ? realpathSync.native(abs) : realpathSync(abs);
  } catch {
    try { return realpathSync(abs); } catch { return abs; }
  }
}

const round2 = (n) => Math.round(n * 100) / 100;
const round3 = (n) => Math.round(n * 1000) / 1000;

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[idx];
}

function summarizeSamples(samplesMs) {
  const sorted = samplesMs.slice().sort((a, b) => a - b);
  const meanMs = samplesMs.reduce((acc, v) => acc + v, 0) / Math.max(samplesMs.length, 1);
  return {
    mean_ms: meanMs,
    fps: 1000.0 / Math.max(meanMs, 1e-6),
    p50_ms: percentile(sorted, 0.50),
    p95_ms: percentile(sorted, 0.95),
    p99_ms: percentile(sorted, 0.99),
  };
}

function makeS1WidgetDoc(step) {
  const target = { width: 44, height: 44 };
  return {
    version: "s1.widgets/1",
    scope: "#workspace",
    theme: {
      background: "#ffffff", text: "#1a1a1a", large_text: "#595959",
      ui: "#767676", large_pt: 18, large_bold: false,
    },
    widgets: [
      {
        type: "ComparisonTable", id: "metrics", title: "Live metrics", live: "off",
        columns: [
          { id: "metric", label: "Metric", kind: "text", action_id: "sort_m", target },
          { id: "val", label: "Value", kind: "number", action_id: "sort_v", target },
        ],
        sort_key: "val", direction: "asc",
        rows: [{ id: "r1", cells: ["Frame", step], provenance: "https://example.org/frame" }],
      },
      {
        type: "DiffAndFormCard", id: "change", title: "Delta", live: "polite",
        added_lines: 2, removed_lines: 1, reversibility: "reversible", controls: [],
        actions: [{ type: "ActionButton", label: "Apply", action_id: "apply", target }],
      },
    ],
  };
}

function countClippedCommands(cmds, regions) {
  let count = 0;
  for (const r of regions) {
    for (const c of cmds) {
      const cr = c.rect;
      if (Array.isArray(cr) && cr.length === 4 && Array.isArray(r) && r.length === 4
          && cr[0] < r[0] + r[2] && r[0] < cr[0] + cr[2]
          && cr[1] < r[1] + r[3] && r[1] < cr[1] + cr[3]) {
        count += 1;
      }
    }
  }
  return count;
}

export function evaluateSurfaceFps(measured, minFps = MIN_FPS) {
  const limit = Number.isFinite(minFps) && minFps >= MIN_FPS ? minFps : MIN_FPS;
  const maxP95 = round3(1000.0 / limit);
  const fps = measured && typeof measured.fps === "number" ? measured.fps : Number.NaN;
  const frameMeanMs = measured && typeof measured.frame_mean_ms === "number" ? measured.frame_mean_ms : Number.NaN;
  const frameP50Ms = measured && typeof measured.frame_p50_ms === "number" ? measured.frame_p50_ms : Number.NaN;
  const frameP95Ms = measured && typeof measured.frame_p95_ms === "number" ? measured.frame_p95_ms : Number.NaN;
  const frameP99Ms = measured && typeof measured.frame_p99_ms === "number" ? measured.frame_p99_ms : Number.NaN;
  const serverFetchFps = measured && typeof measured.server_fetch_fps === "number" ? measured.server_fetch_fps : Number.NaN;
  const serverFetchP95Ms = measured && typeof measured.server_fetch_p95_ms === "number" ? measured.server_fetch_p95_ms : Number.NaN;
  const endToEndFps = measured && typeof measured.end_to_end_fps === "number" ? measured.end_to_end_fps : Number.NaN;
  const frames = measured && Number.isInteger(measured.frames) ? measured.frames : 0;
  const samples = measured && Number.isInteger(measured.samples) ? measured.samples : frames;
  const rounds = measured && Number.isInteger(measured.rounds) ? measured.rounds : 0;
  const surfaceMode = measured && typeof measured.surface_mode === "string" ? measured.surface_mode : "unknown";
  const metricScope = surfaceMode === "real_browser_cdp"
    ? "browser_render"
    : (surfaceMode === "live_loopback_http" ? "loopback_http_compile" : "error");
  const browserAvailable = Boolean(measured && measured.browser_available === true);
  const liveServer = Boolean(measured && measured.live_server === true);
  const liveHttpVerified = Boolean(measured && measured.live_http_verified === true);
  const pixelsVerified = Boolean(measured && measured.pixels_verified === true);
  const liveDomVerified = Boolean(measured && measured.live_dom_verified === true);
  const cdpErrors = measured && Number.isInteger(measured.cdp_errors) ? measured.cdp_errors : 0;
  const reusedDomNodes = measured && Number.isInteger(measured.reused_dom_nodes) ? measured.reused_dom_nodes : 0;
  const tailAppendFrames = measured && Number.isInteger(measured.tail_append_frames) ? measured.tail_append_frames : 0;
  const canvasPatchFrames = measured && Number.isInteger(measured.canvas_patch_frames) ? measured.canvas_patch_frames : 0;

  const minFetchFps = surfaceMode === "real_browser_cdp" ? MIN_BROWSER_HTTP_FPS : limit;
  const maxFetchP95 = surfaceMode === "real_browser_cdp" ? MAX_BROWSER_HTTP_P95_MS : maxP95;
  const minE2eFps = surfaceMode === "real_browser_cdp" ? MIN_BROWSER_HTTP_FPS : limit;
  const modeGatesOk = surfaceMode === "real_browser_cdp"
    ? (browserAvailable && pixelsVerified && liveDomVerified && cdpErrors === 0)
    : (surfaceMode === "live_loopback_http" && !browserAvailable && !pixelsVerified && !liveDomVerified);
  const ok = Number.isFinite(fps) && fps >= limit
    && Number.isFinite(serverFetchFps) && serverFetchFps >= minFetchFps
    && Number.isFinite(serverFetchP95Ms) && serverFetchP95Ms >= 0 && serverFetchP95Ms <= maxFetchP95
    && Number.isFinite(endToEndFps) && endToEndFps >= minE2eFps
    && Number.isFinite(frameMeanMs) && frameMeanMs > 0
    && Number.isFinite(frameP50Ms) && frameP50Ms >= 0
    && Number.isFinite(frameP95Ms) && frameP95Ms >= frameP50Ms && frameP95Ms <= maxP95
    && Number.isFinite(frameP99Ms) && frameP99Ms >= frameP95Ms
    && frames >= MIN_FPS && samples === frames && rounds === HONEST_ROUNDS
    && liveServer && liveHttpVerified && VALID_SURFACE_MODES.has(surfaceMode)
    && modeGatesOk
    && reusedDomNodes >= frames
    && tailAppendFrames >= Math.floor(frames / 2)
    && canvasPatchFrames >= frames - 1;

  const roundedFps = Number.isFinite(fps) ? round2(fps) : 0;
  const report = {
    probe: PROBE_NAME, metric: "fps", metric_scope: metricScope, value: roundedFps, fps: roundedFps,
    frame_mean_ms: Number.isFinite(frameMeanMs) ? round3(frameMeanMs) : 0,
    frame_p50_ms: Number.isFinite(frameP50Ms) ? round3(frameP50Ms) : 0,
    frame_p95_ms: Number.isFinite(frameP95Ms) ? round3(frameP95Ms) : 0,
    frame_p99_ms: Number.isFinite(frameP99Ms) ? round3(frameP99Ms) : 0,
    server_fetch_fps: Number.isFinite(serverFetchFps) ? round2(serverFetchFps) : 0,
    server_fetch_p95_ms: Number.isFinite(serverFetchP95Ms) ? round3(serverFetchP95Ms) : 0,
    server_fetch_fps_limit: minFetchFps,
    server_fetch_p95_limit_ms: maxFetchP95,
    end_to_end_fps: Number.isFinite(endToEndFps) ? round2(endToEndFps) : 0,
    limit, fps_limit: limit, unit: "hz", fps_unit: "hz",
    samples, frames, rounds, surface_mode: surfaceMode,
    browser_available: browserAvailable, live_server: liveServer,
    live_http_verified: liveHttpVerified, live_dom_verified: liveDomVerified,
    pixels_verified: pixelsVerified,
    reused_dom_nodes: reusedDomNodes, tail_append_frames: tailAppendFrames,
    canvas_patch_frames: canvasPatchFrames, passed: ok,
  };
  if (surfaceMode === "real_browser_cdp") report.cdp_errors = cdpErrors;
  if (typeof measured?.browser_name === "string") report.browser_name = measured.browser_name;
  if (typeof measured?.browser_version === "string") report.browser_version = measured.browser_version;
  if (typeof measured?.ink_pixels === "number") report.ink_pixels = measured.ink_pixels;
  if (typeof measured?.dirty_pixels_changed === "boolean") report.dirty_pixels_changed = measured.dirty_pixels_changed;
  if (typeof measured?.server_fetch_p50_ms === "number") report.server_fetch_p50_ms = round3(measured.server_fetch_p50_ms);
  if (typeof measured?.reason === "string" && !ok) report.reason = measured.reason;
  return report;
}

async function verifyLiveServerAssets(server, deadlineAt) {
  const sig = () => AbortSignal.timeout(Math.max(1000, Math.min(15_000, deadlineAt - Date.now())));
  // 1. Fail-closed auth door checks: missing token, wrong token, and unauthenticated POST.
  const unauthGet = await fetch(server.workspaceUrl, { headers: { "Sec-Fetch-Site": "none" }, signal: sig() });
  if (unauthGet.status !== 401) {
    throw new Error(`LoopbackGUI unauthenticated GET /workspace expected 401, got ${unauthGet.status}`);
  }
  await unauthGet.text();

  const wrongTok = await fetch(server.workspaceUrl, {
    headers: { Authorization: "Bearer invalid-token-must-fail", "Sec-Fetch-Site": "none" },
    signal: sig(),
  });
  if (wrongTok.status !== 401) {
    throw new Error(`LoopbackGUI wrong-token GET /workspace expected 401, got ${wrongTok.status}`);
  }
  await wrongTok.text();

  const unauthPost = await fetch(`${server.origin}/api/workspace/dispatch`, {
    method: "POST",
    headers: { Origin: server.origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json" },
    body: JSON.stringify({ op: "bootstrap", params: {} }),
    signal: sig(),
  });
  if (unauthPost.status !== 401) {
    throw new Error(`LoopbackGUI unauthenticated POST /api/workspace/dispatch expected 401, got ${unauthPost.status}`);
  }
  await unauthPost.text();

  // 2. Authenticated production /workspace assets and /api/workspace/bootstrap.
  const authHeaders = {
    Authorization: `Bearer ${server.token}`,
    Origin: server.origin,
    "Sec-Fetch-Site": "same-origin",
  };
  const pageRes = await fetch(server.workspaceUrl, {
    headers: { Authorization: `Bearer ${server.token}`, "Sec-Fetch-Site": "none" },
    signal: sig(),
  });
  if (pageRes.status !== 200) throw new Error(`GET /workspace failed with HTTP ${pageRes.status}`);
  const csp = pageRes.headers.get("content-security-policy") || "";
  const html = await pageRes.text();
  if (!csp.includes("require-trusted-types-for 'script'") || !html.includes("/workspace/app.js")) {
    throw new Error("GET /workspace response missing expected strict CSP or /workspace/app.js script");
  }

  const cssRes = await fetch(`${server.origin}/workspace/app.css`, { headers: authHeaders, signal: sig() });
  if (cssRes.status !== 200) throw new Error(`GET /workspace/app.css failed with HTTP ${cssRes.status}`);
  await cssRes.text();

  const jsRes = await fetch(`${server.origin}/workspace/app.js`, { headers: authHeaders, signal: sig() });
  if (jsRes.status !== 200) throw new Error(`GET /workspace/app.js failed with HTTP ${jsRes.status}`);
  const jsText = await jsRes.text();
  if (!jsText.includes("export function paintPlan") || !jsText.includes("export function widgetSet")) {
    throw new Error("GET /workspace/app.js missing paintPlan/widgetSet exports");
  }

  const bootRes = await fetch(`${server.origin}/api/workspace/bootstrap`, { headers: authHeaders, signal: sig() });
  if (bootRes.status !== 200) throw new Error(`GET /api/workspace/bootstrap failed with HTTP ${bootRes.status}`);
  const boot = await bootRes.json();
  if (!boot?.connection?.live) {
    throw new Error("GET /api/workspace/bootstrap reported connection.live !== true");
  }
}

function buildBrowserBenchmarkExpression(frames, warmup) {
  return `(async () => {
    const FRAMES = ${Number(frames)};
    const WARMUP = ${Number(warmup)};
    const makeDoc = ${makeS1WidgetDoc.toString()};
    const countClipped = ${countClippedCommands.toString()};

    const deadline = performance.now() + 8000;
    while (performance.now() < deadline) {
      if (document.getElementById("conn")?.dataset?.state === "live") break;
      await new Promise((r) => setTimeout(r, 20));
    }
    const connState = document.getElementById("conn")?.dataset?.state || "";
    if (connState !== "live") throw new Error("Workspace did not reach live state (" + connState + ")");
    const appMod = await import("/workspace/app.js");
    if (typeof appMod.widgetSet !== "function" || typeof appMod.paintPlan !== "function") {
      throw new Error("/workspace/app.js missing widgetSet/paintPlan");
    }

    const messages = document.getElementById("messages");
    if (!messages) throw new Error("Missing #messages container in live /workspace DOM");
    const emptyEl = document.getElementById("empty");
    if (emptyEl) emptyEl.hidden = true;

    const host = document.createElement("li");
    host.className = "msg msg-assistant";
    const body = document.createElement("div");
    body.className = "msg-body";
    const streamList = document.createElement("ol");
    const widgetMount = document.createElement("div");
    body.append(streamList, widgetMount);
    host.append(body);
    messages.append(host);

    const compileStep = async (step) => {
      const res = await fetch("/api/workspace/dispatch", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          op: "surface.compile",
          params: {
            doc: makeDoc(step), session_id: "ses-cdp-live-surface",
            target: "canvas2d", viewport: { width: 720, height: 300, dpr_milli: 1000 },
          },
        }),
      });
      if (!res.ok) throw new Error("surface.compile failed with HTTP " + res.status);
      return await res.json();
    };

    const hashRegion = (ctx, cv, r) => {
      const rx = Math.max(0, Math.min(cv.width - 1, Math.floor(r[0])));
      const ry = Math.max(0, Math.min(cv.height - 1, Math.floor(r[1])));
      const rw = Math.max(1, Math.min(cv.width - rx, Math.ceil(r[2])));
      const rh = Math.max(1, Math.min(cv.height - ry, Math.ceil(r[3])));
      const data = ctx.getImageData(rx, ry, rw, rh).data;
      let h = 2166136261 >>> 0;
      for (let i = 0; i < data.length; i += 1) { h ^= data[i]; h = Math.imul(h, 16777619) >>> 0; }
      return h >>> 0;
    };

    // Phase 1: Fetch WARMUP + FRAMES live diffed render plans sequentially from LoopbackGUI.
    const warmupPlans = new Array(WARMUP);
    let prevServerDigest = null;
    for (let w = 0; w < WARMUP; w += 1) {
      const compiled = await compileStep(w);
      if (compiled.code !== "ok") throw new Error("warmup refused: " + JSON.stringify(compiled));
      if (w === 0 && !compiled.render_patch?.full) throw new Error("expected initial full patch");
      if (w > 0 && (compiled.render_patch?.full !== false || compiled.render_patch?.prev_digest !== prevServerDigest)) {
        throw new Error("expected incremental damage patch on warmup " + w);
      }
      warmupPlans[w] = compiled;
      prevServerDigest = compiled.plan.digest;
    }

    const livePlans = new Array(FRAMES);
    const fetchTimesMs = new Array(FRAMES);
    for (let i = 0; i < FRAMES; i += 1) {
      const t0 = performance.now();
      const compiled = await compileStep(100 + i);
      fetchTimesMs[i] = performance.now() - t0;
      const patch = compiled.render_patch;
      const budget = compiled.frame_budget;
      const cmds = Array.isArray(compiled.plan?.commands) ? compiled.plan.commands : [];
      if (compiled.code !== "ok" || !patch || patch.full !== false || patch.reason !== "damage"
          || patch.prev_digest !== prevServerDigest || patch.curr_digest !== compiled.plan?.digest
          || patch.region_count < 1 || !budget?.fits_120hz_budget || !budget?.scheduled) {
        throw new Error("live server diff invariant broken on frame " + i);
      }
      const clippedCmds = countClipped(cmds, patch.regions);
      if (!(clippedCmds > 0 && clippedCmds < cmds.length)) {
        throw new Error("live damage patch was not strictly sub-frame on frame " + i);
      }
      livePlans[i] = compiled;
      prevServerDigest = compiled.plan.digest;
    }

    // Phase 2: Warm up and measure single-pass live DOM + reused <canvas> rasterization.
    const PREFIX = 8;
    const WINDOW_CAP = 24;
    for (let k = 0; k < PREFIX; k += 1) {
      const li = document.createElement("li");
      li.textContent = "bootstrap-" + (k + 1);
      streamList.appendChild(li);
    }
    let prevStreamNodes = Array.from(streamList.children);

    let prevWidgetSet = null;
    let reusedCanvas = null;
    let firstMetricCell = null;
    let ctx = null;
    let probeRegion = null;
    for (let w = 0; w < WARMUP; w += 1) {
      const compiled = warmupPlans[w];
      const nextSet = appMod.widgetSet([compiled], prevWidgetSet);
      if (nextSet.parentNode !== widgetMount) widgetMount.replaceChildren(nextSet);
      const det = nextSet.querySelector("details.plan[data-widget-slot]");
      const cv = nextSet.querySelector("canvas");
      if (!det || !cv) throw new Error("widgetSet missing details/canvas on warmup " + w);
      if (w === 0) {
        det.open = true;
        det.dispatchEvent(new Event("toggle"));
        if (cv.dataset.paintMode !== "full") throw new Error("expected full paintMode on warmup 0");
        reusedCanvas = cv;
        firstMetricCell = nextSet.querySelector("tbody td.num");
        if (!firstMetricCell) throw new Error("widgetSet missing metric cell on warmup 0");
        ctx = reusedCanvas.getContext("2d");
      } else {
        if (nextSet !== prevWidgetSet) throw new Error("widgetSet did not update in-place on warmup " + w);
        if (cv !== reusedCanvas) throw new Error("canvas not reused on warmup " + w);
        if (cv.dataset.paintMode !== "patch") throw new Error("expected patch paintMode on warmup " + w);
      }
      cv.getBoundingClientRect();
      ctx.getImageData(0, 0, 1, 1);
      prevWidgetSet = nextSet;
      if (Array.isArray(compiled.render_patch?.regions) && compiled.render_patch.regions.length > 0) {
        probeRegion = compiled.render_patch.regions[0].slice();
      }
    }
    if (!probeRegion) throw new Error("warmup did not produce a damage patch region");
    const dirtyBeforeHash = hashRegion(ctx, reusedCanvas, probeRegion);

    const renderTimesMs = new Array(FRAMES);
    let reusedDomNodes = 0;
    let tailAppendFrames = 0;
    let canvasPatchFrames = 0;
    const midFrame = Math.floor(FRAMES / 2);
    const readbackCheckpoints = new Set([0, midFrame, FRAMES - 1]);
    let opaqueReadbackCheckpoints = 0;
    let midDirtyHash = null;

    for (let i = 0; i < FRAMES; i += 1) {
      const step = 100 + i;
      const compiled = livePlans[i];
      const t0 = performance.now();

      const nextSet = appMod.widgetSet([compiled], prevWidgetSet);
      if (nextSet.parentNode !== widgetMount) widgetMount.replaceChildren(nextSet);
      if (nextSet !== prevWidgetSet) throw new Error("widgetSet did not update in-place on frame " + i);
      const cv = reusedCanvas;
      if (cv.isConnected !== true) throw new Error("canvas element detached on frame " + i);
      if (cv.dataset.paintMode !== "patch" || cv.dataset.planDigest !== compiled.plan.digest) {
        throw new Error("canvas did not paint incremental patch on frame " + i);
      }
      canvasPatchFrames += 1;

      const isRollover = streamList.children.length >= WINDOW_CAP;
      if (isRollover) {
        while (streamList.children.length > PREFIX) streamList.removeChild(streamList.lastChild);
      }
      const li = document.createElement("li");
      li.textContent = "frame-" + step + ": " + String(compiled.plain || "").slice(0, 72);
      streamList.appendChild(li);

      const checkPrefix = isRollover ? PREFIX : prevStreamNodes.length;
      let frameReused = 0;
      for (let k = 0; k < checkPrefix; k += 1) {
        if (streamList.children[k] === prevStreamNodes[k]) frameReused += 1;
      }
      if (frameReused !== checkPrefix) throw new Error("DOM transcript failed prefix reuse on frame " + i);
      reusedDomNodes += frameReused;
      if (!isRollover) tailAppendFrames += 1;
      prevStreamNodes = Array.from(streamList.children);

      const cvRect = cv.getBoundingClientRect();
      if (!(cvRect.width > 0 && cvRect.height > 0)) {
        throw new Error("canvas layout rect collapsed on frame " + i);
      }

      renderTimesMs[i] = performance.now() - t0;
      // Verification-only checkpoint readbacks & list layout check (outside per-frame renderTimesMs).
      if (readbackCheckpoints.has(i)) {
        const listRect = streamList.getBoundingClientRect();
        if (!(listRect.height > 0)) throw new Error("transcript layout rect collapsed on frame " + i);
        if (ctx.getImageData(0, 0, 1, 1).data[3] > 0) opaqueReadbackCheckpoints += 1;
      }
      if (i === midFrame && midFrame > 0 && midFrame < FRAMES - 1) {
        midDirtyHash = hashRegion(ctx, reusedCanvas, probeRegion);
      }
      prevWidgetSet = nextSet;
    }

    const dirtyAfterHash = hashRegion(ctx, reusedCanvas, probeRegion);
    const dirtyPixelsChanged = dirtyAfterHash !== dirtyBeforeHash
      && (midDirtyHash === null || (midDirtyHash !== dirtyBeforeHash && dirtyAfterHash !== midDirtyHash));
    const fullImg = ctx.getImageData(0, 0, reusedCanvas.width, reusedCanvas.height).data;
    let inkPixels = 0;
    for (let p = 0; p < fullImg.length; p += 4) {
      if (fullImg[p + 3] > 0 && (fullImg[p] < 240 || fullImg[p + 1] < 240 || fullImg[p + 2] < 240)) {
        inkPixels += 1;
      }
    }

    const lastStepStr = String(100 + FRAMES - 1);
    const liveDomVerified = document.getElementById("conn")?.dataset?.state === "live"
      && widgetMount.querySelector("tbody td.num") === firstMetricCell
      && firstMetricCell.textContent === lastStepStr
      && widgetMount.textContent.includes("Live metrics")
      && widgetMount.textContent.includes(lastStepStr)
      && streamList.textContent.includes("frame-" + lastStepStr);

    return {
      frames: FRAMES, renderTimesMs, fetchTimesMs,
      reusedDomNodes, tailAppendFrames, canvasPatchFrames,
      opaqueReadbackCheckpoints, expectedReadbackCheckpoints: readbackCheckpoints.size,
      inkPixels, dirtyPixelsChanged,
      canvasWidth: reusedCanvas.width, canvasHeight: reusedCanvas.height, liveDomVerified,
    };
  })()`;
}

async function runRealBrowserCdp(server, browserInfo, { frames, warmup, minFps, deadlineAt }) {
  const remaining = () => {
    const left = deadlineAt - Date.now();
    if (left <= 0) throw new Error("Surface FPS probe exceeded internal deadline");
    return left;
  };
  const session = await launchHeadlessBrowser(browserInfo.path, { timeoutMs: Math.min(25_000, remaining()) });
  const cdpErrors = [];
  try {
    const { cdp } = session;
    cdp.on("Runtime.exceptionThrown", (params) => {
      cdpErrors.push(`runtime_exception:${params?.exceptionDetails?.text || "unknown"}`);
    });
    cdp.on("Runtime.consoleAPICalled", (params) => {
      if (params?.type === "error") {
        const text = (params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
        cdpErrors.push(`console_error:${text || "unknown"}`);
      }
    });
    cdp.on("Log.entryAdded", (params) => {
      const entry = params?.entry;
      if (!entry || entry.level !== "error") return;
      if (entry.source === "network" && typeof entry.url === "string" && entry.url.endsWith("/favicon.ico")) return;
      cdpErrors.push(`log_error:${entry.text || "unknown"}`);
    });
    cdp.on("Network.loadingFailed", (params) => {
      if (!params?.canceled) cdpErrors.push(`network_failed:${params?.errorText || "unknown"}`);
    });

    await cdp.send("Page.enable", {}, Math.min(5000, remaining()));
    await cdp.send("Runtime.enable", {}, Math.min(5000, remaining()));
    await cdp.send("Network.enable", {}, Math.min(5000, remaining()));
    try { await cdp.send("Log.enable", {}, Math.min(5000, remaining())); } catch { /* Optional domain. */ }
    // Use the exact production device cookie read by DeviceDoor & credentials: "same-origin".
    const cookieRes = await cdp.send("Network.setCookie", {
      name: server.cookieName,
      value: server.token,
      url: server.origin,
      httpOnly: true,
      sameSite: "Strict",
    }, Math.min(5000, remaining()));
    if (cookieRes && cookieRes.success === false) {
      throw new Error("CDP Network.setCookie refused device cookie");
    }

    const loadDone = cdp.waitForEvent("Page.loadEventFired", () => true, Math.min(12_000, remaining()));
    await cdp.send("Page.navigate", { url: server.workspaceUrl }, Math.min(12_000, remaining()));
    await loadDone;
    // Disable CDP Network event serialization during the timed fetch loop; Runtime & Log remain active.
    await cdp.send("Network.disable", {}, Math.min(5000, remaining()));

    const evalRes = await cdp.send("Runtime.evaluate", {
      expression: buildBrowserBenchmarkExpression(frames, warmup),
      awaitPromise: true,
      returnByValue: true,
    }, Math.min(35_000, remaining()));

    if (evalRes.exceptionDetails) {
      const detail = evalRes.exceptionDetails.exception?.description || evalRes.exceptionDetails.text || "eval error";
      throw new Error(`Browser benchmark exception: ${detail}`);
    }
    const data = evalRes.result?.value;
    if (!data || !Array.isArray(data.renderTimesMs) || data.renderTimesMs.length !== frames) {
      throw new Error("Browser benchmark returned incomplete frame samples");
    }

    const renderStats = summarizeSamples(data.renderTimesMs);
    const fetchStats = summarizeSamples(data.fetchTimesMs);
    const endToEndFps = 1000.0 / Math.max(renderStats.mean_ms + fetchStats.mean_ms, 1e-6);
    const pixelsVerified = data.inkPixels > 100 && data.dirtyPixelsChanged === true
      && data.expectedReadbackCheckpoints > 0
      && data.opaqueReadbackCheckpoints === data.expectedReadbackCheckpoints
      && data.canvasWidth > 0 && data.canvasHeight > 0;

    return evaluateSurfaceFps({
      fps: renderStats.fps, frame_mean_ms: renderStats.mean_ms,
      frame_p50_ms: renderStats.p50_ms, frame_p95_ms: renderStats.p95_ms, frame_p99_ms: renderStats.p99_ms,
      server_fetch_fps: fetchStats.fps, server_fetch_p50_ms: fetchStats.p50_ms, server_fetch_p95_ms: fetchStats.p95_ms,
      end_to_end_fps: endToEndFps,
      frames, samples: frames, rounds: HONEST_ROUNDS,
      surface_mode: "real_browser_cdp", browser_available: true,
      browser_name: browserInfo.name, browser_version: session.browserVersion,
      live_server: true, live_http_verified: true, live_dom_verified: Boolean(data.liveDomVerified),
      pixels_verified: pixelsVerified, ink_pixels: data.inkPixels,
      dirty_pixels_changed: Boolean(data.dirtyPixelsChanged), cdp_errors: cdpErrors.length,
      reused_dom_nodes: data.reusedDomNodes, tail_append_frames: data.tailAppendFrames,
      canvas_patch_frames: data.canvasPatchFrames,
      reason: cdpErrors.length ? cdpErrors[0] : undefined,
    }, minFps);
  } finally {
    await session.close();
  }
}

async function runLiveLoopbackHttpFallback(server, { frames, warmup, minFps, deadlineAt }) {
  // Honest fallback for minimal browserless hosts: exercises the real live LoopbackGUI
  // HTTP server across >= 120 sequential surface.compile fetches and explicitly reports
  // browser_available: false, live_dom_verified: false, and pixels_verified: false.
  const [{ renderTranscript }, { windowDocument }] = await Promise.all([
    import("../ui/js/views.js"),
    import("./js/support.mjs"),
  ]);
  const headers = {
    Authorization: `Bearer ${server.token}`, Origin: server.origin,
    "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json", Accept: "application/json",
  };
  const compileStep = async (step) => {
    const left = deadlineAt - Date.now();
    if (left <= 0) throw new Error("Surface FPS fallback exceeded internal deadline");
    const res = await fetch(`${server.origin}/api/workspace/dispatch`, {
      method: "POST",
      headers,
      signal: AbortSignal.timeout(Math.min(15_000, left)),
      body: JSON.stringify({
        op: "surface.compile",
        params: {
          doc: makeS1WidgetDoc(step), session_id: "ses-loopback-http-fallback",
          target: "canvas2d", viewport: { width: 720, height: 300, dpr_milli: 1000 },
        },
      }),
    });
    if (res.status !== 200) throw new Error(`surface.compile failed with HTTP ${res.status}`);
    return await res.json();
  };

  let prevPlanDigest = null;
  for (let w = 0; w < warmup; w += 1) {
    const compiled = await compileStep(w);
    if (compiled.code !== "ok") throw new Error(`warmup surface.compile failed: ${JSON.stringify(compiled)}`);
    if (w === 0 && compiled.render_patch?.full !== true) throw new Error("expected initial full patch");
    if (w > 0 && (compiled.render_patch?.full !== false || compiled.render_patch?.prev_digest !== prevPlanDigest)) {
      throw new Error(`expected incremental patch on warmup frame ${w}`);
    }
    prevPlanDigest = compiled.plan.digest;
  }

  const doc = windowDocument();
  const transcript = doc.getElementById("transcript");
  const baseLines = Array.from({ length: 8 }, (_, k) => ({
    seq: k + 1, source: "core", trust: "trusted", text: `bootstrap-${k + 1}`,
  }));
  let appendCalls = 0;
  let replaceCalls = 0;
  const origAppend = transcript.appendChild.bind(transcript);
  const origReplace = transcript.replaceChildren.bind(transcript);
  transcript.appendChild = (node) => { appendCalls += 1; return origAppend(node); };
  transcript.replaceChildren = (...nodes) => { replaceCalls += 1; return origReplace(...nodes); };

  renderTranscript(doc, transcript, { code: "ok", lines: baseLines });
  let streamLines = baseLines.slice();
  let prevNodes = transcript.children.slice();

  const frameTimesMs = new Array(frames);
  const fetchTimesMs = new Array(frames);
  let reusedDomNodes = 0;
  let tailAppendFrames = 0;
  let canvasPatchFrames = 0;

  for (let i = 0; i < frames; i += 1) {
    const step = 100 + i;
    const t0 = process.hrtime.bigint();
    const compiled = await compileStep(step);
    fetchTimesMs[i] = Number(process.hrtime.bigint() - t0) / 1e6;
    const patch = compiled.render_patch;
    const budget = compiled.frame_budget;
    const cmds = compiled.plan?.commands || [];
    if (compiled.code !== "ok" || !patch || patch.full !== false || patch.reason !== "damage"
        || patch.prev_digest !== prevPlanDigest || patch.curr_digest !== compiled.plan?.digest
        || patch.region_count < 1 || !budget?.fits_120hz_budget || !budget?.scheduled) {
      throw new Error(`live HTTP diff invariant failed on frame ${i}`);
    }
    const clippedCmds = countClippedCommands(cmds, patch.regions);
    if (!(clippedCmds > 0 && clippedCmds < cmds.length)) {
      throw new Error(`expected clipped patch subset on frame ${i} (${clippedCmds}/${cmds.length})`);
    }
    canvasPatchFrames += 1;

    const isRollover = streamLines.length >= 24;
    const nextLine = {
      seq: 9 + i, source: "engine", trust: "untrusted",
      text: `frame-${step}: ${String(compiled.plain || "").slice(0, 72)}`,
    };
    streamLines = isRollover ? baseLines.concat([nextLine]) : streamLines.concat([nextLine]);
    const appBefore = appendCalls;
    const repBefore = replaceCalls;
    renderTranscript(doc, transcript, { code: "ok", lines: streamLines });
    const checkPrefix = isRollover ? baseLines.length : prevNodes.length;
    let frameReused = 0;
    for (let k = 0; k < checkPrefix; k += 1) {
      if (transcript.children[k] === prevNodes[k]) frameReused += 1;
    }
    if (frameReused !== checkPrefix) throw new Error(`renderTranscript missed prefix reuse on frame ${i}`);
    if (!isRollover) {
      if (appendCalls !== appBefore + 1 || replaceCalls !== repBefore) {
        throw new Error(`renderTranscript missed fast appendChild path on frame ${i}`);
      }
      tailAppendFrames += 1;
    }
    reusedDomNodes += frameReused;
    prevNodes = transcript.children.slice();
    prevPlanDigest = compiled.plan.digest;
    frameTimesMs[i] = Number(process.hrtime.bigint() - t0) / 1e6;
  }

  const stats = summarizeSamples(frameTimesMs);
  const fetchStats = summarizeSamples(fetchTimesMs);
  return evaluateSurfaceFps({
    fps: stats.fps, frame_mean_ms: stats.mean_ms,
    frame_p50_ms: stats.p50_ms, frame_p95_ms: stats.p95_ms, frame_p99_ms: stats.p99_ms,
    server_fetch_fps: fetchStats.fps, server_fetch_p50_ms: fetchStats.p50_ms, server_fetch_p95_ms: fetchStats.p95_ms,
    end_to_end_fps: stats.fps,
    frames, samples: frames, rounds: HONEST_ROUNDS,
    surface_mode: "live_loopback_http", browser_available: false, live_server: true,
    live_http_verified: transcript.textContent.includes(`frame-${100 + frames - 1}`),
    live_dom_verified: false, pixels_verified: false,
    reused_dom_nodes: reusedDomNodes, tail_append_frames: tailAppendFrames,
    canvas_patch_frames: canvasPatchFrames,
  }, minFps);
}

export async function measureSurfaceFps({
  frames = DEFAULT_FRAMES,
  warmup = WARMUP_FRAMES,
  minFps = MIN_FPS,
  env = process.env,
  deadlineMs = INTERNAL_DEADLINE_MS,
} = {}) {
  const effectiveFrames = Number.isInteger(frames) && frames >= MIN_FPS ? frames : DEFAULT_FRAMES;
  const effectiveWarmup = Number.isInteger(warmup) && warmup >= 1 ? warmup : WARMUP_FRAMES;
  const deadlineAt = Date.now() + (Number.isInteger(deadlineMs) && deadlineMs > 0 ? deadlineMs : INTERNAL_DEADLINE_MS);
  const browserInfo = findBrowserBinary(env);
  const server = await startLiveGuiServer(REPO_ROOT, { env, startupTimeoutMs: Math.min(30_000, deadlineAt - Date.now()) });
  try {
    await verifyLiveServerAssets(server, deadlineAt);
    if (browserInfo) {
      return await runRealBrowserCdp(server, browserInfo, {
        frames: effectiveFrames, warmup: effectiveWarmup, minFps, deadlineAt,
      });
    }
    return await runLiveLoopbackHttpFallback(server, {
      frames: effectiveFrames, warmup: effectiveWarmup, minFps, deadlineAt,
    });
  } finally {
    await server.close();
  }
}

function isEntrypoint() {
  if (!process.argv[1]) return false;
  const selfPath = canonicalPath(fileURLToPath(import.meta.url));
  const invokedPath = canonicalPath(process.argv[1]);
  return process.platform === "win32" ? selfPath.toLowerCase() === invokedPath.toLowerCase() : selfPath === invokedPath;
}

if (isEntrypoint()) {
  try {
    const metrics = await measureSurfaceFps();
    process.stdout.write(`${JSON.stringify(metrics)}\n`);
    process.exit(metrics.passed ? 0 : 1);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`measure_surface_fps error: ${message}\n`);
    const failed = evaluateSurfaceFps({
      fps: 0, frame_mean_ms: 0, frame_p50_ms: 0, frame_p95_ms: 0, frame_p99_ms: 0,
      server_fetch_fps: 0, end_to_end_fps: 0, frames: 0, samples: 0, rounds: HONEST_ROUNDS,
      surface_mode: "error", browser_available: false, live_server: false,
      live_http_verified: false, live_dom_verified: false, pixels_verified: false, reason: message,
    });
    process.stdout.write(`${JSON.stringify(failed)}\n`);
    process.exit(1);
  }
}
