// Production desktop/ui/js views bundler, S1 widget doc builder, and in-browser CDP benchmark script.
// Split out from desktop/tests/measure_surface_fps.mjs to stay well below the 800-LOC module cap.

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { renderTranscript as productionRenderTranscript } from "../ui/js/views.js";

export const PRIMER_FRAMES = 24;

const HERE = dirname(fileURLToPath(import.meta.url));
const DESKTOP_UI_JS_DIR = resolve(HERE, "..", "ui", "js");
if (typeof productionRenderTranscript !== "function") {
  throw new Error("desktop/ui/js/views.js missing production renderTranscript export");
}

function stripEsmSyntax(source) {
  return source
    .replace(/^\s*import\s+[\s\S]*?from\s+["'][^"']+["'];\s*$/gm, "")
    .replace(/^\s*export\s+(?=(?:async\s+)?(?:function|class|const|let|var)\b)/gm, "");
}

function buildProductionViewsBundleSource() {
  const sanitizeSrc = stripEsmSyntax(readFileSync(join(DESKTOP_UI_JS_DIR, "sanitize.js"), "utf8"));
  const modelSrc = stripEsmSyntax(readFileSync(join(DESKTOP_UI_JS_DIR, "model.js"), "utf8"));
  const viewsSrc = stripEsmSyntax(readFileSync(join(DESKTOP_UI_JS_DIR, "views.js"), "utf8"));
  return [
    "const _prodSanitize = (() => {",
    sanitizeSrc,
    "  return { field, pyStr, sanitize, OutputSanitizer, marker };",
    "})();",
    "const _prodModel = ((field, pyStr) => {",
    modelSrc,
    "  return { conditionsFor, deliveryNote, stopUnconfirmed };",
    "})(_prodSanitize.field, _prodSanitize.pyStr);",
    "const _prodViews = ((field, pyStr, sanitize, conditionsFor, deliveryNote, stopUnconfirmed) => {",
    viewsSrc,
    "  return { renderTranscript };",
    "})(_prodSanitize.field, _prodSanitize.pyStr, _prodSanitize.sanitize,",
    "   _prodModel.conditionsFor, _prodModel.deliveryNote, _prodModel.stopUnconfirmed);",
  ].join("\n");
}

export function makeS1WidgetDoc(step) {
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

export function countClippedCommands(cmds, regions) {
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

export function buildBrowserBenchmarkExpression(frames, warmup) {
  const prodViewsBundle = buildProductionViewsBundleSource();
  const body = `(async () => {
    const FRAMES = ${Number(frames)};
    const WARMUP = ${Number(warmup)};
    const makeDoc = ${makeS1WidgetDoc.toString()};
    const countClipped = ${countClippedCommands.toString()};
    __PROD_VIEWS_BUNDLE__
    const prodRenderTranscript = _prodViews.renderTranscript;
    if (typeof prodRenderTranscript !== "function") {
      throw new Error("Bundled production desktop/ui/js/views.js missing renderTranscript");
    }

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
    const avatar = document.createElement("div");
    avatar.className = "avatar";
    avatar.textContent = "R";
    const body = document.createElement("div");
    body.className = "msg-body";
    const streamList = document.createElement("ol");
    const widgetMount = document.createElement("div");
    body.append(widgetMount, streamList);
    host.append(avatar, body);
    messages.append(host);

    const FETCH_URL = "/api/workspace/dispatch";
    const FETCH_HEADERS = { "Content-Type": "application/json", Accept: "application/json" };
    const VIEWPORT = { width: 720, height: 300, dpr_milli: 1000 };
    const compileStep = async (step) => {
      const res = await fetch(FETCH_URL, {
        method: "POST", credentials: "same-origin",
        headers: FETCH_HEADERS,
        body: JSON.stringify({
          op: "surface.compile",
          params: {
            doc: makeDoc(step), session_id: "ses-cdp-live-surface",
            target: "canvas2d", viewport: VIEWPORT,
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

    const PREFIX = 8;
    const WINDOW_CAP = 16;
    const bootstrapLines = [];
    for (let k = 0; k < PREFIX; k += 1) {
      bootstrapLines.push({
        seq: k + 1, source: "stdout", trust: "trusted", text: "bootstrap-" + (k + 1),
      });
    }
    let transcriptLines = bootstrapLines.slice();
    const initRendered = prodRenderTranscript(document, streamList, { lines: transcriptLines });
    if (initRendered !== PREFIX || streamList.children.length !== PREFIX) {
      throw new Error("production renderTranscript bootstrap render count mismatch");
    }
    let prevStreamNodes = Array.from(streamList.children);

    // Warmup: real live fetch + real DOM patch + real <canvas> draw on every warmup frame.
    let prevServerDigest = null;
    let prevWidgetSet = null;
    let reusedCanvas = null;
    let firstMetricCell = null;
    let ctx = null;
    let probeRegion = null;
    for (let w = 0; w < WARMUP; w += 1) {
      const compiled = await compileStep(w);
      if (compiled.code !== "ok") throw new Error("warmup refused: " + JSON.stringify(compiled));
      if (w === 0 && !compiled.render_patch?.full) throw new Error("expected initial full patch");
      if (w > 0 && (compiled.render_patch?.full !== false || compiled.render_patch?.prev_digest !== prevServerDigest)) {
        throw new Error("expected incremental damage patch on warmup " + w);
      }
      prevServerDigest = compiled.plan.digest;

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
      prevWidgetSet = nextSet;
      if (Array.isArray(compiled.render_patch?.regions) && compiled.render_patch.regions.length > 0) {
        probeRegion = compiled.render_patch.regions[0].slice();
      }
    }
    if (!probeRegion) throw new Error("warmup did not produce a damage patch region");
    // Let Chromium finish post-launch fresh-profile DB and Skia/GPU shader init after canvas creation,
    // then run a 24-frame hot-path primer directly into timed frame 0 so V8 TurboFan and Chromium
    // Network Service Mojo IPC are warmed before measurement starts.
    await new Promise((r) => setTimeout(r, 450));
    await new Promise((r) => requestAnimationFrame(() => r()));
    for (let p = 0; p < ${Number(PRIMER_FRAMES)}; p += 1) {
      const compiled = await compileStep(WARMUP + p);
      if (compiled.code !== "ok" || compiled.render_patch?.full !== false
          || compiled.render_patch?.prev_digest !== prevServerDigest) {
        throw new Error("expected incremental damage patch on primer " + p);
      }
      prevServerDigest = compiled.plan.digest;
      prevWidgetSet = appMod.widgetSet([compiled], prevWidgetSet);
      if (transcriptLines.length >= WINDOW_CAP) transcriptLines = bootstrapLines.slice();
      transcriptLines.push({
        seq: WARMUP + p, source: "engine", trust: (p % 5 === 0) ? "untrusted" : "trusted",
        text: "primer-" + (WARMUP + p) + ": " + String(compiled.plain || "").slice(0, 48),
      });
      prodRenderTranscript(document, streamList, { lines: transcriptLines });
    }
    transcriptLines = bootstrapLines.slice();
    prodRenderTranscript(document, streamList, { lines: transcriptLines });
    prevStreamNodes = Array.from(streamList.children);

    // Timed single pass: honest end-to-end live fetch + shipped widgetSet/paintPlan +
    // shipped desktop/ui/js/views.js renderTranscript DOM patch, with Blink layout checkpoints
    // at start, midpoint, and end. All ctx.getImageData readbacks run strictly AFTER the
    // timed pass so Chromium keeps hardware Canvas2D acceleration active.
    const layoutCheckpoints = new Set([0, Math.floor(FRAMES / 2), FRAMES - 1]);
    const frameTimesMs = new Array(FRAMES);
    const fetchTimesMs = new Array(FRAMES);
    const renderTimesMs = new Array(FRAMES);
    let reusedDomNodes = 0;
    let tailAppendFrames = 0;
    let canvasPatchFrames = 0;

    for (let i = 0; i < FRAMES; i += 1) {
      const step = 100 + i;
      const tFrame0 = performance.now();

      const tFetch0 = performance.now();
      const compiled = await compileStep(step);
      fetchTimesMs[i] = performance.now() - tFetch0;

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
      prevServerDigest = compiled.plan.digest;

      const tRender0 = performance.now();
      const nextSet = appMod.widgetSet([compiled], prevWidgetSet);
      if (nextSet.parentNode !== widgetMount) widgetMount.replaceChildren(nextSet);
      if (nextSet !== prevWidgetSet) throw new Error("widgetSet did not update in-place on frame " + i);
      const cv = reusedCanvas;
      if (cv.isConnected !== true) throw new Error("canvas element detached on frame " + i);
      if (cv.dataset.paintMode !== "patch" || cv.dataset.planDigest !== compiled.plan.digest) {
        throw new Error("canvas did not paint incremental patch on frame " + i);
      }
      canvasPatchFrames += 1;

      const isRollover = transcriptLines.length >= WINDOW_CAP;
      if (isRollover) {
        transcriptLines = bootstrapLines.slice();
      }
      transcriptLines.push({
        seq: step,
        source: "engine",
        trust: (i % 5 === 0) ? "untrusted" : "trusted",
        text: "frame-" + step + ": " + String(compiled.plain || "").slice(0, 72),
      });
      const renderedCount = prodRenderTranscript(document, streamList, { lines: transcriptLines });
      if (renderedCount !== transcriptLines.length || streamList.children.length !== transcriptLines.length) {
        throw new Error("production renderTranscript count mismatch on frame " + i);
      }

      const checkPrefix = isRollover ? PREFIX : prevStreamNodes.length;
      let frameReused = 0;
      for (let k = 0; k < checkPrefix; k += 1) {
        if (streamList.children[k] === prevStreamNodes[k]) frameReused += 1;
      }
      if (frameReused !== checkPrefix) {
        throw new Error("production renderTranscript failed DOM prefix reuse on frame " + i);
      }
      reusedDomNodes += frameReused;
      if (!isRollover) tailAppendFrames += 1;
      prevStreamNodes = Array.from(streamList.children);

      if (layoutCheckpoints.has(i)) {
        const cvRect = cv.getBoundingClientRect();
        if (!(cvRect.width > 0 && cvRect.height > 0)) {
          throw new Error("canvas layout rect collapsed on frame " + i);
        }
        const listRect = streamList.getBoundingClientRect();
        if (!(listRect.height > 0)) {
          throw new Error("transcript layout rect collapsed on frame " + i);
        }
      }

      const tEnd = performance.now();
      renderTimesMs[i] = tEnd - tRender0;
      frameTimesMs[i] = tEnd - tFrame0;
      prevWidgetSet = nextSet;
    }

    // Post-loop production renderTranscript ANSI sanitization & untrusted-tag check plus
    // Skia rasterization verification strictly outside the timed loop.
    transcriptLines.push({
      seq: 100 + FRAMES,
      source: "engine",
      trust: "untrusted",
      text: "\\u001b[31mframe-sanitize-check\\u001b[0m",
    });
    prodRenderTranscript(document, streamList, { lines: transcriptLines });
    const sanitizedNode = streamList.lastElementChild;
    const sanitizedText = sanitizedNode?.querySelector(".text")?.textContent || "";
    const productionTranscriptVerified = Boolean(
      sanitizedNode
      && sanitizedNode.dataset.trust === "untrusted"
      && sanitizedNode.querySelector(".tag")?.textContent === "untrusted"
      && sanitizedText.includes("frame-sanitize-check")
      && !sanitizedText.includes("\\u001b")
    );

    const listRect = streamList.getBoundingClientRect();
    if (!(listRect.height > 0)) throw new Error("transcript layout rect collapsed after loop");
    const verifyStep = 100 + FRAMES;
    const verifyCompiled = await compileStep(verifyStep);
    if (verifyCompiled.code !== "ok" || verifyCompiled.render_patch?.full !== false
        || verifyCompiled.render_patch?.prev_digest !== prevServerDigest) {
      throw new Error("post-loop pixel verification patch invariant failed");
    }
    if (!Array.isArray(verifyCompiled.render_patch?.regions) || verifyCompiled.render_patch.regions.length === 0) {
      throw new Error("post-loop pixel verification missing damage patch region");
    }
    const verifyRegion = verifyCompiled.render_patch.regions[0];
    const dirtyBeforeHash = hashRegion(ctx, reusedCanvas, verifyRegion);
    const verifySet = appMod.widgetSet([verifyCompiled], prevWidgetSet);
    if (verifySet !== prevWidgetSet || reusedCanvas.dataset.paintMode !== "patch") {
      throw new Error("post-loop pixel verification did not patch canvas in place");
    }
    const dirtyAfterHash = hashRegion(ctx, reusedCanvas, verifyRegion);
    const dirtyPixelsChanged = dirtyAfterHash !== dirtyBeforeHash;
    const fullImg = ctx.getImageData(0, 0, reusedCanvas.width, reusedCanvas.height).data;
    const opaqueReadbackCheckpoints = fullImg[3] > 0 ? 1 : 0;
    let inkPixels = 0;
    for (let p = 0; p < fullImg.length; p += 4) {
      if (fullImg[p + 3] > 0 && (fullImg[p] < 240 || fullImg[p + 1] < 240 || fullImg[p + 2] < 240)) {
        inkPixels += 1;
      }
    }

    const lastStepStr = String(100 + FRAMES - 1);
    const verifyStepStr = String(verifyStep);
    const liveDomVerified = document.getElementById("conn")?.dataset?.state === "live"
      && widgetMount.querySelector("tbody td.num") === firstMetricCell
      && firstMetricCell.textContent === verifyStepStr
      && widgetMount.textContent.includes("Live metrics")
      && widgetMount.textContent.includes(verifyStepStr)
      && streamList.textContent.includes("frame-" + lastStepStr);

    return {
      frames: FRAMES, frameTimesMs, renderTimesMs, fetchTimesMs,
      reusedDomNodes, tailAppendFrames, canvasPatchFrames,
      opaqueReadbackCheckpoints, expectedReadbackCheckpoints: 1,
      inkPixels, dirtyPixelsChanged,
      canvasWidth: reusedCanvas.width, canvasHeight: reusedCanvas.height,
      liveDomVerified, productionTranscriptVerified,
    };
  })()`;
  return body.replace("__PROD_VIEWS_BUNDLE__", () => prodViewsBundle);
}

