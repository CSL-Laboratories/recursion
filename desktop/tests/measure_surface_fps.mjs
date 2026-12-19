// Live Node.js surface-render & incremental-patch throughput measurement.
// Drives BOTH shipped JS UI surfaces over >= 120 realistic incremental frame updates:
//   1. desktop/ui/js/ (views.js incremental renderTranscript DOM-node reuse + renderRuns +
//      renderConditions + renderSession + renderDiff + renderApproval + applyTheme +
//      OutputSanitizer + makeActions) against the windowDocument stand-in of desktop/ui/index.html;
//   2. core/recursion_core/gui/workspace_render.py (RENDER_JS widgetSet + paintPlan) with
//      surface_render_plan.v1 draw command lists and incremental dirty-region render_patch objects,
//      verifying real <canvas> reuse across updates and clipped patch-mode painting (< full commands).
// Measures actual fps and frame_p99_ms using process.hrtime.bigint() across 3 rounds (median),
// and fails closed if fps < 120.0 or any incremental-patch invariant breaks.
// Zero external dependencies; Node built-ins only.

import { readFileSync, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { makeActions } from "../ui/js/actions.js";
import { OutputSanitizer } from "../ui/js/sanitize.js";
import {
  applyTheme,
  renderApproval,
  renderConditions,
  renderDiff,
  renderRuns,
  renderSession,
  renderTranscript,
} from "../ui/js/views.js";
import { windowDocument } from "./js/support.mjs";

export const PROBE_NAME = "interactive_agent_human_surface";
export const MIN_FPS = 120;
export const DEFAULT_FRAMES = 180;
export const WARMUP_FRAMES = 24;
export const DEFAULT_ROUNDS = 3;

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "..", "..");
const WORKSPACE_RENDER_PY = join(REPO_ROOT, "core", "recursion_core", "gui", "workspace_render.py");
const ESC = String.fromCharCode(0x1b);
const BEL = String.fromCharCode(0x07);
const THEME = Object.freeze({
  bg: "#ffffff",
  fg: "#111111",
  muted: "#555555",
  accent: "#0055aa",
  border: "#cccccc",
});

function canonicalPath(target) {
  const abs = resolve(target);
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

function round2(n) {
  return Math.round(n * 100) / 100;
}

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

// Extract and import the real shipped RENDER_JS ES module from core/recursion_core/gui/workspace_render.py.
let cachedRenderMod = null;
async function loadWorkspaceRenderModule() {
  if (cachedRenderMod !== null) return cachedRenderMod;
  const pySrc = readFileSync(WORKSPACE_RENDER_PY, "utf8");
  const startMarker = 'RENDER_JS = r"""';
  const start = pySrc.indexOf(startMarker);
  if (start < 0) throw new Error("RENDER_JS start marker not found in workspace_render.py");
  const bodyStart = start + startMarker.length;
  const end = pySrc.indexOf('"""', bodyStart);
  if (end < 0) throw new Error("RENDER_JS end marker not found in workspace_render.py");
  const jsSource = pySrc.slice(bodyStart, end);
  const dataUrl = `data:text/javascript;base64,${Buffer.from(jsSource, "utf8").toString("base64")}`;
  cachedRenderMod = await import(dataUrl);
  if (typeof cachedRenderMod.paintPlan !== "function" || typeof cachedRenderMod.widgetSet !== "function") {
    throw new Error("RENDER_JS missing paintPlan or widgetSet export");
  }
  return cachedRenderMod;
}

// Minimal strict-CSP DOM + 2D canvas stand-in for driving RENDER_JS widgetSet & paintPlan in Node.
class RenderNode {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.attributes = new Map();
    this.dataset = {};
    this.childNodes = [];
    this.listeners = new Map();
    this.style = {};
    this.className = "";
    this.textContent = "";
    this.width = 300;
    this.height = 150;
    this._drawOps = 0;
    this._ctx = tag === "canvas" ? {
      save: () => {},
      restore: () => {},
      beginPath: () => {},
      rect: () => {},
      clip: () => {},
      fillRect: () => { this._drawOps += 1; },
      strokeRect: () => { this._drawOps += 1; },
      fillText: () => { this._drawOps += 1; },
    } : null;
  }

  get open() {
    return this.attributes.has("open");
  }

  set open(val) {
    if (val) this.attributes.set("open", "");
    else this.attributes.delete("open");
  }

  setAttribute(name, value) {
    const str = String(value);
    this.attributes.set(name, str);
    if (name.startsWith("data-")) {
      const camel = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[camel] = str;
    }
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  append(...nodes) {
    for (const n of nodes) this.childNodes.push(n);
  }

  addEventListener(ev, fn) {
    if (!this.listeners.has(ev)) this.listeners.set(ev, []);
    this.listeners.get(ev).push(fn);
  }

  dispatchToggle() {
    for (const fn of this.listeners.get("toggle") || []) fn();
  }

  getContext(kind) {
    return kind === "2d" ? this._ctx : null;
  }

  _walk(out = []) {
    out.push(this);
    for (const c of this.childNodes) {
      if (c instanceof RenderNode) c._walk(out);
    }
    return out;
  }

  querySelectorAll(sel) {
    const all = this._walk();
    if (sel === "details.plan[data-widget-slot]") {
      return all.filter((n) => n.tagName === "DETAILS" && n.className.split(" ").includes("plan")
        && n.attributes.has("data-widget-slot"));
    }
    if (sel === "canvas") return all.filter((n) => n.tagName === "CANVAS");
    return [];
  }

  querySelector(sel) {
    return this.querySelectorAll(sel)[0] ?? null;
  }

  set innerHTML(_v) {
    throw new Error("forbidden HTML sink innerHTML touched");
  }
}

function makeRenderPlanDoc(frame, prevDigest) {
  const digest = `plan${String(frame).padStart(60, "0")}`;
  const full = prevDigest === null;
  const dirtyRect = [16, 86, 200, 18];
  const commands = [
    { kind: "fill_rect", layer: "chrome", z: 0, widget: "", rect: [0, 0, 720, 300], scissor: [0, 0, 720, 300], color: "#ffffff" },
    { kind: "stroke_rect", layer: "transcript", z: 1, widget: "metrics", rect: [8, 8, 704, 118], scissor: [8, 8, 704, 118], color: "#767676", line: 1 },
    { kind: "text_run", layer: "transcript", z: 1, widget: "metrics", rect: [16, 16, 160, 22], scissor: [8, 8, 704, 118], color: "#1a1a1a", text: "Live metrics", size: 16 },
    { kind: "text_run", layer: "transcript", z: 1, widget: "metrics", rect: [16, 44, 120, 18], scissor: [8, 8, 704, 118], color: "#1a1a1a", text: "Metric", size: 14 },
    { kind: "text_run", layer: "transcript", z: 1, widget: "metrics", rect: [360, 44, 80, 18], scissor: [8, 8, 704, 118], color: "#1a1a1a", text: "Value", size: 14 },
    { kind: "text_run", layer: "transcript", z: 1, widget: "metrics", rect: [16, 86, 180, 18], scissor: [8, 8, 704, 118], color: "#1a1a1a", text: `Frame ${frame}`, size: 14 },
    { kind: "stroke_rect", layer: "transcript", z: 1, widget: "change", rect: [8, 134, 704, 92], scissor: [8, 134, 704, 92], color: "#767676", line: 1 },
    { kind: "text_run", layer: "transcript", z: 1, widget: "change", rect: [16, 142, 96, 22], scissor: [8, 134, 704, 92], color: "#1a1a1a", text: "Delta", size: 16 },
    { kind: "diff_row", layer: "transcript", z: 1, widget: "change", rect: [16, 170, 688, 15], scissor: [8, 134, 704, 92], color: "#1a1a1a", added: 2, removed: 1, added_w: 458, alt_color: "#767676" },
    { kind: "text_run", layer: "transcript", z: 1, widget: "change", rect: [16, 190, 220, 18], scissor: [8, 134, 704, 92], color: "#1a1a1a", text: "diff +2 -1 (reversible)", size: 14 },
  ];
  return {
    code: "ok",
    version: "s1.widgets/1",
    digest: `doc${String(frame).padStart(61, "0")}`,
    widgets: [{ id: "metrics", type: "ComparisonTable" }, { id: "change", type: "DiffAndFormCard" }],
    nodes: [
      { tag: "section", text: "", attrs: { "data-type": "ComparisonTable" }, aria: {}, children: [
        { tag: "h2", text: "Live metrics", attrs: {}, aria: {}, children: [] },
        { tag: "p", text: `Frame ${frame}`, attrs: {}, aria: {}, children: [] },
      ] },
    ],
    plan: {
      schema: "surface_render_plan.v1",
      target: "canvas2d",
      viewport: { width: 720, height: 300, dpr_milli: 1000 },
      digest,
      commands,
      counts: { commands: commands.length, text_runs: 6 },
      estimated_ops: 26,
      fits_120hz_budget: true,
    },
    render_patch: {
      full,
      reason: full ? "initial" : "damage",
      regions: full ? [[0, 0, 720, 300]] : [dirtyRect],
      region_count: 1,
      width: 720,
      height: 300,
      prev_digest: prevDigest,
      curr_digest: digest,
    },
  };
}

export function evaluateSurfaceFps(measured, minFps = MIN_FPS) {
  const limit = Number.isFinite(minFps) && minFps >= MIN_FPS ? minFps : MIN_FPS;
  const fps = measured && typeof measured.fps === "number" ? measured.fps : Number.NaN;
  const frameP99Ms = measured && typeof measured.frame_p99_ms === "number" ? measured.frame_p99_ms : Number.NaN;
  const frames = measured && Number.isInteger(measured.frames) ? measured.frames : 0;
  const rounds = measured && Number.isInteger(measured.rounds) ? measured.rounds : 0;
  const reusedDomNodes = measured && Number.isInteger(measured.reused_dom_nodes) ? measured.reused_dom_nodes : 0;
  const tailAppendFrames = measured && Number.isInteger(measured.tail_append_frames) ? measured.tail_append_frames : 0;
  const canvasPatchFrames = measured && Number.isInteger(measured.canvas_patch_frames) ? measured.canvas_patch_frames : 0;
  const ok = Number.isFinite(fps) && fps >= limit
    && Number.isFinite(frameP99Ms) && frameP99Ms >= 0
    && frames >= MIN_FPS
    && reusedDomNodes >= frames
    && tailAppendFrames >= Math.floor(frames / 2)
    && canvasPatchFrames >= frames - 1;
  const roundedFps = Number.isFinite(fps) ? round2(fps) : 0;
  const roundedP99 = Number.isFinite(frameP99Ms) ? round3(frameP99Ms) : 0;
  return {
    probe: PROBE_NAME,
    metric: "fps",
    value: roundedFps,
    fps: roundedFps,
    frame_p99_ms: roundedP99,
    limit,
    fps_limit: limit,
    unit: "hz",
    fps_unit: "hz",
    frames,
    rounds,
    reused_dom_nodes: reusedDomNodes,
    tail_append_frames: tailAppendFrames,
    canvas_patch_frames: canvasPatchFrames,
    passed: ok,
  };
}

function withRenderDom(fn) {
  const prevDoc = globalThis.document;
  const prevNode = globalThis.Node;
  globalThis.Node = RenderNode;
  globalThis.document = {
    createElement: (tag) => new RenderNode(tag),
    createTextNode: (text) => String(text),
    getElementById: () => null,
  };
  try {
    return fn();
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
    if (prevNode === undefined) delete globalThis.Node;
    else globalThis.Node = prevNode;
  }
}

function runOneRound(frameCount, renderMod) {
  const doc = windowDocument();
  const workspace = doc.getElementById("workspace");
  const transcript = doc.getElementById("transcript");
  const runsTable = doc.getElementById("runs-table");
  const runsConditions = doc.getElementById("runs-conditions");
  const sessionDetail = doc.getElementById("session-detail");
  const approvalRegion = doc.getElementById("core-approval");
  const diffBox = doc.createElement("div");

  const themed = applyTheme(workspace, THEME);
  if (!themed.applied) {
    throw new Error(`theme application failed: ${themed.reason}`);
  }

  const actions = makeActions();
  const sanitizer = new OutputSanitizer();
  const baseLines = [];
  for (let k = 0; k < 8; k += 1) {
    baseLines.push({
      seq: k + 1,
      source: k % 2 === 0 ? "engine" : "core",
      trust: k % 2 === 0 ? "untrusted" : "trusted",
      text: `bootstrap line ${k + 1}: steady state`,
    });
  }
  const approvalBase = {
    approval_id: "apr-live01",
    digest: "39f84aee4acb31972adc920f7acfa0fcc4f4df94e3c178c7f60f425ae12eda77",
    revision: 1,
    rendered: [
      { text: "Tool call waiting for operator decision", trust: "trusted" },
      { text: `"command": "echo frame" ${ESC}]52;c;eA==${BEL}`, trust: "untrusted" },
    ],
  };

  // Instrument transcript appendChild vs replaceChildren to prove renderTranscript hits its true tail-append path.
  let appendCalls = 0;
  let replaceCalls = 0;
  const origAppend = transcript.appendChild.bind(transcript);
  const origReplace = transcript.replaceChildren.bind(transcript);
  transcript.appendChild = (node) => { appendCalls += 1; return origAppend(node); };
  transcript.replaceChildren = (...nodes) => { replaceCalls += 1; return origReplace(...nodes); };

  // Prime transcript with steady prefix lines; each turn window appends up to 16 streaming lines via appendChild.
  renderTranscript(doc, transcript, { code: "ok", lines: baseLines });
  let streamLines = baseLines.slice();
  let prevNodes = transcript.children.slice();

  let prevWidgetSet = null;
  let prevPlanDigest = null;
  let reusedCanvas = null;
  let reusedDomNodes = 0;
  let tailAppendFrames = 0;
  let canvasPatchFrames = 0;
  const frameDurationsMs = new Array(frameCount);
  const roundStart = process.hrtime.bigint();

  return withRenderDom(() => {
    for (let frame = 0; frame < frameCount; frame += 1) {
      const fStart = process.hrtime.bigint();
      const seq = 9 + frame;
      const marker = `frame-${seq}`;
      const chunk = sanitizer.feed(`delta ${marker} ${ESC}[32mtoken-${frame}${ESC}[0m`);
      if (!chunk.includes(marker) || chunk.includes(ESC)) {
        throw new Error(`sanitizer verification failed on frame ${frame}`);
      }

      // 1. Real desktop/ui/js incremental DOM patching: exercise BOTH pure tail appendChild AND window rollover!
      const isRollover = streamLines.length >= 24;
      const nextLine = {
        seq,
        source: "engine",
        trust: "untrusted",
        text: `delta ${marker} ${ESC}[32mtoken-${frame}${ESC}[0m`,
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
      if (frameReused !== checkPrefix) {
        throw new Error(`renderTranscript failed to reuse prefix DOM nodes on frame ${frame}`);
      }
      if (!isRollover) {
        if (appendCalls !== appBefore + 1 || replaceCalls !== repBefore) {
          throw new Error(`renderTranscript missed fast appendChild path on frame ${frame}`);
        }
        tailAppendFrames += 1;
      }
      reusedDomNodes += frameReused;
      prevNodes = transcript.children.slice();

      const runsAnswer = {
        code: "ok",
        runs: [
          { run_id: "run-0001", state: "running", engine: "claude_code", tenant: "workspace" },
          {
            run_id: `run-${String(seq).padStart(4, "0")}`,
            state: frame % 16 === 0 ? "stop_pending" : "running",
            engine: "codex",
            tenant: "workspace",
          },
        ],
      };
      const built = actions["runs.refresh"]({});
      if (built.method !== "run.list") {
        throw new Error("unexpected action builder method");
      }
      renderConditions(doc, runsConditions, runsAnswer, "run.list");
      renderRuns(doc, runsTable, runsAnswer, () => {});
      renderSession(doc, sessionDetail, {
        code: "ok",
        session: {
          session_id: "ses-live01",
          state: "live",
          revision: frame + 1,
          turns: [{ turn_id: `turn-${seq}`, state: "running", outcome: "pending" }],
        },
      });
      renderDiff(doc, diffBox, {
        code: "ok",
        diff: {
          base_ref: "HEAD",
          files: [
            { status: "M", path: "core/recursion_core/gui/workspace_widgets.py", insertions: 10 + frame, deletions: 2 },
          ],
        },
      });
      if (frame % 15 === 0) {
        renderApproval(doc, approvalRegion, approvalBase, { held: "approval_surface_undecided" });
      }

      // 2. Real RENDER_JS widgetSet(compiled, prevSet) + paintPlan(plan, canvas, patch) canvas patching!
      const compiledDoc = makeRenderPlanDoc(frame, prevPlanDigest);
      const opsBefore = reusedCanvas ? reusedCanvas._drawOps : 0;
      const nextWidgetSet = renderMod.widgetSet([compiledDoc], prevWidgetSet);
      const planDetails = nextWidgetSet.querySelector("details.plan[data-widget-slot]");
      const canvas = nextWidgetSet.querySelector("canvas");
      if (!planDetails || !canvas) {
        throw new Error(`widgetSet did not render plan details/canvas on frame ${frame}`);
      }
      if (frame === 0) {
        reusedCanvas = canvas;
        const initBefore = canvas._drawOps;
        planDetails.open = true;
        planDetails.dispatchToggle();
        const fullOps = canvas._drawOps - initBefore;
        if (canvas.dataset.paintMode !== "full" || fullOps < compiledDoc.plan.commands.length) {
          throw new Error(`initial widgetSet full paint failed on frame 0 (ops=${fullOps})`);
        }
        reusedCanvas._fullOps = fullOps;
      } else {
        if (canvas !== reusedCanvas) {
          throw new Error(`widgetSet failed to reuse existing <canvas> on frame ${frame}`);
        }
        const patchOps = canvas._drawOps - opsBefore;
        if (canvas.dataset.paintMode !== "patch" || patchOps <= 0 || patchOps >= reusedCanvas._fullOps) {
          throw new Error(
            `expected clipped patch paint on frame ${frame} (mode=${canvas.dataset.paintMode}, ops=${patchOps}/${reusedCanvas._fullOps})`,
          );
        }
        canvasPatchFrames += 1;
      }
      if (canvas.dataset.planDigest !== compiledDoc.plan.digest) {
        throw new Error(`canvas planDigest mismatch on frame ${frame}`);
      }
      prevWidgetSet = nextWidgetSet;
      prevPlanDigest = compiledDoc.plan.digest;

      const renderedText = transcript.textContent;
      if (!renderedText.includes(marker) || renderedText.includes(ESC)) {
        throw new Error(`frame ${frame} transcript verification failed`);
      }
      frameDurationsMs[frame] = Number(process.hrtime.bigint() - fStart) / 1e6;
    }
    sanitizer.flush();

    const totalNs = Number(process.hrtime.bigint() - roundStart);
    const totalSec = Math.max(totalNs / 1e9, 1e-9);
    const sortedMs = frameDurationsMs.slice().sort((a, b) => a - b);
    const p99Index = Math.floor(0.99 * (sortedMs.length - 1));
    return {
      fps: frameCount / totalSec,
      frame_p99_ms: sortedMs[p99Index],
      frames: frameCount,
      reused_dom_nodes: reusedDomNodes,
      tail_append_frames: tailAppendFrames,
      canvas_patch_frames: canvasPatchFrames,
    };
  });
}

export async function measureSurfaceFps({
  frames = DEFAULT_FRAMES,
  warmup = WARMUP_FRAMES,
  rounds = DEFAULT_ROUNDS,
  minFps = MIN_FPS,
} = {}) {
  const effectiveFrames = Number.isInteger(frames) && frames >= MIN_FPS ? frames : DEFAULT_FRAMES;
  const effectiveRounds = Number.isInteger(rounds) && rounds >= 1 ? rounds : DEFAULT_ROUNDS;
  const effectiveWarmup = Number.isInteger(warmup) && warmup >= 0 ? warmup : WARMUP_FRAMES;
  const renderMod = await loadWorkspaceRenderModule();

  if (effectiveWarmup > 0) {
    runOneRound(effectiveWarmup, renderMod);
  }
  const results = [];
  for (let r = 0; r < effectiveRounds; r += 1) {
    results.push(runOneRound(effectiveFrames, renderMod));
  }
  results.sort((a, b) => a.fps - b.fps);
  const median = results[Math.floor(results.length / 2)];
  return evaluateSurfaceFps({
    fps: median.fps,
    frame_p99_ms: median.frame_p99_ms,
    frames: median.frames,
    rounds: effectiveRounds,
    reused_dom_nodes: median.reused_dom_nodes,
    tail_append_frames: median.tail_append_frames,
    canvas_patch_frames: median.canvas_patch_frames,
  }, minFps);
}

function isEntrypoint() {
  if (!process.argv[1]) return false;
  const selfPath = canonicalPath(fileURLToPath(import.meta.url));
  const invokedPath = canonicalPath(process.argv[1]);
  if (process.platform === "win32") {
    return selfPath.toLowerCase() === invokedPath.toLowerCase();
  }
  return selfPath === invokedPath;
}

if (isEntrypoint()) {
  const metrics = await measureSurfaceFps();
  process.stdout.write(`${JSON.stringify(metrics)}\n`);
  process.exit(metrics.passed ? 0 : 1);
}
