"""The workspace's ES module: ``APP_JS`` is ``workspace_render.RENDER_JS`` followed by the application.

The application talks only to this origin: ``GET /api/workspace/bootstrap``, ``POST
/api/workspace/dispatch`` and ``POST /api/workspace/stop``, with ``credentials: "same-origin"``
(the device cookie the core's door reads) and a JSON body, so a cross-site form cannot forge one.

* Rail: threads (bridged or live sessions) with engine family badges and search; the
  cross-family subagent lineage tree with live status pills; the dark/light theme toggle.
* Stream: user bubbles, assistant answers (text, code, diffs), tool-call and trace cards, S1
  widgets; each run is polled through ``run.status`` while it is live.
* Composer: auto-growing textarea (Enter sends, Shift+Enter is a new line), the engine picker,
  the subagent switch and picker, Send, and Stop: two presses (the second confirms), then the
  state the control API reported, ``pending`` included, never an invented "stopped".
* Telemetry: connection pill and six figures. TTFT is OBSERVED by this page (first answer text
  seen, at poll granularity); token counts, cache reads and cost are the ones the run REPORTED;
  a figure nobody reported shows ``--``.
"""

from __future__ import annotations

from .workspace_render import RENDER_JS

__all__ = ["APP_JS"]

_APP = r"""
// -- application -----------------------------------------------------------------------------
const S = { engines: [], byName: new Map(), live: false, mode: "", threads: new Map(), current: null,
            lineage: new Map(), views: new Map(), polls: new Map(), stopArmed: null, focusRun: null, pendingSeq: 0,
            bootstrapSeq: 0, statusSeq: 0, pickerSig: "" };
const SUGGESTIONS = [
  ["Review my last diff", "Find bugs and risky changes before I merge."],
  ["Explain this repository", "Map the main modules and how they connect."],
  ["Write tests for a module", "Cover the edge cases with plain unittest."],
  ["Plan a refactor", "Split a large file into focused modules."]];

async function api(path, body) {
  const init = body === undefined
    ? { method: "GET", credentials: "same-origin", headers: { Accept: "application/json" } }
    : { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(body) };
  try {
    const res = await fetch(path, init);
    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    return { ok: res.ok, status: res.status, data };
  } catch (_) {
    return { ok: false, status: 0, data: null };
  }
}
const dispatch = (op, params) => api("/api/workspace/dispatch", { op, params });
function key() {
  const b = new Uint8Array(12);
  crypto.getRandomValues(b);
  return "wsk-" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}
const meta = (name) => S.byName.get(name) || { name, label: name || "engine", family: "other", family_label: "" };

// -- connection and telemetry ------------------------------------------------------------------
function setConn(state, label, detail) {
  const el = $("conn");
  el.dataset.state = state;
  $("conn-label").textContent = safeField(label);
  el.title = safeField(detail || "");
}
const fmtTok = (n) => n === null || n === undefined ? null : n >= 1000 ? (n / 1000).toFixed(n >= 10000 ? 0 : 1) + "k" : String(n);
function setMetric(id, text, title) {
  const el = $(id);
  el.textContent = safeField(text);
  el.parentElement.title = safeField(title || "");
}
function updateMetrics() {
  const t = S.current ? S.threads.get(S.current) : null;
  const eng = meta(t ? t.engine : $("engine-picker").value);
  setMetric("m-engine", safeField(eng.label) + (eng.family_label ? " - " + safeField(eng.family_label) : ""), "Active engine and model family");
  const last = t && t.turns.length ? t.turns[t.turns.length - 1] : null;
  const st = last ? S.views.get(last.run_id) : null;
  const m = st ? st.metrics : {};
  setMetric("m-ttft", Number.isFinite(m.ttft) ? Math.round(m.ttft) + " ms" : "--", "Time to first answer text, observed by this page at poll granularity");
  const u = (st && st.usage) || {};
  const secs = Number.isFinite(u.duration_ms) && u.duration_ms > 0
    ? u.duration_ms / 1000
    : (Number.isFinite(m.done) && Number.isFinite(m.t0) && m.done > m.t0 ? (m.done - m.t0) / 1000 : null);
  setMetric("m-tps", Number.isFinite(u.output_tokens) && secs ? (u.output_tokens / secs).toFixed(1) + " tok/s" : "--",
    "Reported output tokens over " + (Number.isFinite(u.duration_ms) && u.duration_ms > 0 ? "the reported duration" : "the observed duration"));
  setMetric("m-cache", u.cache_hit_pct === null || u.cache_hit_pct === undefined ? "--" : u.cache_hit_pct + "%",
    "Prompt tokens read from cache, as reported: cache reads / (input + cache reads)");
  const subs = [...S.lineage.values()].filter((r) => r.role === "subagent");
  setMetric("m-sub", subs.filter((r) => tone(r.state) === "live").length + " live / " + subs.length, "Cross-family subagent runs");
  const ctx = [u.input_tokens, u.cache_read_tokens, u.cache_write_tokens].some((v) => v !== null && v !== undefined)
    ? (u.input_tokens || 0) + (u.cache_read_tokens || 0) + (u.cache_write_tokens || 0) : null;
  const parts = [ctx !== null ? fmtTok(ctx) + " ctx" : null, u.cost_usd !== null && u.cost_usd !== undefined ? "$" + Number(u.cost_usd).toFixed(4) : null].filter(Boolean);
  setMetric("m-cost", parts.join(" / ") || "--", "Context tokens and cost of the last turn, as reported" + (u.source ? " (" + u.source + ")" : ""));
}

// -- engines -------------------------------------------------------------------------------------
function fillPickers() {
  const main = $("engine-picker"), sub = $("subagent-picker");
  const keep = main.value, keepSub = sub.value;
  const groups = (sel) => {
    sel.replaceChildren();
    const conf = S.engines.filter((e) => e.configured), cat = S.engines.filter((e) => !e.configured);
    const opt = (e) => h("option", { value: e.name }, safeField(e.label) + " - " + safeField(e.family_label) +
      (e.configured ? "" : " (not configured)"));
    if (conf.length) sel.append(h("optgroup", { label: "Configured routes" }, conf.map(opt)));
    if (cat.length) sel.append(h("optgroup", { label: "Catalogue (no route configured)" }, cat.map(opt)));
  };
  groups(main); groups(sub);
  const first = (S.engines.find((e) => e.configured) || S.engines[0] || {}).name;
  main.value = keep && S.byName.has(keep) ? keep : first || "";
  const other = S.engines.find((e) => e.configured && e.family !== meta(main.value).family) ||
    S.engines.find((e) => e.family !== meta(main.value).family);
  sub.value = keepSub && S.byName.has(keepSub) ? keepSub : (other ? other.name : main.value);
  syncComposer();
}

// -- rail --------------------------------------------------------------------------------------
const MAX_LINEAGE_DEPTH = 64;
function lineageKids(rows) {
  const kids = new Map();
  for (const r of rows) {
    if (!r.parent_run_id) continue;
    if (!kids.has(r.parent_run_id)) kids.set(r.parent_run_id, []);
    kids.get(r.parent_run_id).push(r);
  }
  return kids;
}

function lineageChildren(parentRunId) {
  if (!parentRunId) return [];
  const out = [];
  const seen = new Set([parentRunId]);
  const kids = lineageKids(S.lineage.values());
  const queue = [parentRunId];
  for (const pid of queue) {
    for (const row of kids.get(pid) || []) {
      if (row.run_id && !seen.has(row.run_id)) {
        seen.add(row.run_id);
        out.push({ run_id: row.run_id, engine: row.engine || "", state: row.state || "" });
        queue.push(row.run_id);
      }
    }
  }
  return out;
}
function mergeSubagents(existing, fromLineage) {
  const out = [];
  const seen = new Set();
  for (const s of [...(existing || []), ...(fromLineage || [])]) {
    if (!s) continue;
    if (s.run_id) {
      if (seen.has(s.run_id)) continue;
      seen.add(s.run_id);
    }
    out.push(s);
  }
  return out;
}
function mergeTurns(prevTurns, nextTurns) {
  const byId = new Map(), byRun = new Map(), used = new Set();
  for (const p of prevTurns || []) {
    if (p.turn_id) byId.set(p.turn_id, p);
    if (p.run_id) byRun.set(p.run_id, p);
  }
  const out = (nextTurns || []).map((x, i) => {
    const prev = (x.turn_id && byId.get(x.turn_id)) || (x.run_id && byRun.get(x.run_id)) ||
      (!x.turn_id && !x.run_id ? (prevTurns || [])[i] : null);
    if (prev) used.add(prev);
    if (!prev) return { ...x, subagents: mergeSubagents([], x.subagents) };
    return { ...prev, ...x, turn_id: x.turn_id || prev.turn_id || null, run_id: x.run_id || prev.run_id || null,
      prompt: x.prompt || prev.prompt || "", engine: x.engine || prev.engine || "",
      context: Math.max(x.context || 0, prev.context || 0), subagents: mergeSubagents(prev.subagents, x.subagents) };
  });
  for (const p of prevTurns || []) if (!used.has(p) && (p.turn_id || p.run_id || p.localId)) out.push({ ...p, subagents: mergeSubagents(p.subagents, lineageChildren(p.run_id)) });
  return out;
}
function findTurn(turns, turnId, runId) {
  if (!turns || !turns.length) return null;
  const byId = turnId && turns.find((x) => x.turn_id === turnId);
  if (byId) return byId;
  const byRun = runId && turns.find((x) => x.run_id === runId);
  if (byRun) return byRun;
  return (turnId || runId) ? null : turns[turns.length - 1];
}
function threadFromSession(s) {
  const turns = (s.turns || []).map((t) => ({ turn_id: t.turn_id || null, prompt: t.prompt || t.text || "", run_id: t.run_id || null,
    engine: t.engine || s.engine, subagents: lineageChildren(t.run_id), context: t.context_turns || 0 }));
  const eng = s.engine || (s.route && s.route.engine) || (turns[0] && turns[0].engine) || "";
  return { id: s.session_id, title: s.title || (turns[0] && turns[0].prompt) || s.session_id, engine: eng,
           mode: s.mode || "live", revision: s.revision || null, state: s.state || "", turns };
}
function renderRail() {
  const q = $("thread-search").value.trim().toLowerCase();
  const list = $("thread-list");
  const rows = [...S.threads.values()].reverse().filter((t) =>
    !q || safeField(t.title).toLowerCase().includes(q) || safeField(meta(t.engine).label).toLowerCase().includes(q));
  list.replaceChildren(...rows.map((t) => {
    const m = meta(t.engine);
    const b = h("button", { type: "button", class: "thread", "aria-current": S.current === t.id ? "true" : "false",
      on: { click: () => openThread(t.id) } },
      h("span", { class: "thread-title" }, safeField(t.title)),
      h("span", { class: "thread-meta" }, familyBadge(m.label, m.family), t.mode === "bridged" ? "bridged" : "live session",
        " - " + t.turns.length + (t.turns.length === 1 ? " turn" : " turns")));
    return h("li", null, b);
  }));
  $("threads-empty").hidden = rows.length > 0;
  $("threads-empty").textContent = safeField(q ? "No thread matches." : "No threads yet. Start one below.");
  renderLineage();
}
function renderLineage() {
  const rows = [...S.lineage.values()];
  const kids = lineageKids(rows);
  const renderedIds = new Set();
  const treeNodes = [];
  function renderNode(r, activePath, depth) {
    const id = safeField(r.run_id);
    if (activePath.has(r.run_id)) {
      return h("li", { class: "lineage-cycle", "data-cycle": "true" }, "Cycle detected: " + id + " (truncated)");
    }
    renderedIds.add(r.run_id);
    activePath.add(r.run_id);
    try {
      const m = meta(r.engine);
      const node = h("li", null, h("div", { class: "node" }, familyBadge(m.label, m.family), pill(r.state),
        h("span", { class: "rid", title: id }, id)));
      const children = kids.get(r.run_id) || [];
      if (children.length) {
        const branch = depth >= MAX_LINEAGE_DEPTH
          ? h("li", { class: "lineage-truncated", "data-truncated": "true" }, "Lineage depth limit reached (truncated)")
          : children.map((c) => renderNode(c, activePath, depth + 1));
        node.append(h("ul", null, branch));
      }
      return node;
    } finally {
      activePath.delete(r.run_id);
    }
  }

  for (const id of kids.keys()) {
    const r = S.lineage.get(id) || { run_id: id, engine: "", state: "unknown" };
    if (!r.parent_run_id || !kids.has(r.parent_run_id)) treeNodes.push(renderNode(r, new Set(), 0));
  }
  // Walk remaining parent links once. Only a repeat within the same walk starts a
  // cycle. A branch below the depth limit must not reappear as a separate root.
  const walkedFrom = new Map();
  for (const id of kids.keys()) {
    if (renderedIds.has(id) || walkedFrom.has(id)) continue;
    let cursor = id;
    while (!renderedIds.has(cursor) && !walkedFrom.has(cursor)) {
      walkedFrom.set(cursor, id);
      cursor = S.lineage.get(cursor).parent_run_id;
    }
    if (walkedFrom.get(cursor) === id) treeNodes.push(renderNode(S.lineage.get(cursor), new Set(), 0));
  }
  $("lineage-tree").replaceChildren(...treeNodes);
  const subs = rows.filter((r) => r.role === "subagent").length;
  $("lineage-count").textContent = String(subs);
  $("lineage-empty").hidden = treeNodes.length > 0;
  updateMetrics();
}

// -- stream ------------------------------------------------------------------------------------
function scrollDown() { const s = $("stream"); s.scrollTop = s.scrollHeight; }
function showEmpty(on) { $("empty").hidden = !on; }
function userMsg(text) { return h("li", { class: "msg msg-user" }, h("div", { class: "bubble" }, text)); }
function assistantMsg(engine) {
  const m = meta(engine);
  const head = h("div", { class: "msg-head" }, familyBadge(m.label, m.family));
  const content = h("div", { class: "content" }, h("span", { class: "typing", "aria-label": "waiting for the engine" }, h("i"), h("i"), h("i")));
  const extra = h("div"), subs = h("div"), foot = h("div", { class: "msg-foot" });
  const li = h("li", { class: "msg msg-assistant" }, h("div", { class: "avatar", "aria-hidden": "true" }, "R"),
    h("div", { class: "msg-body" }, head, content, extra, subs, foot));
  return { li, head, content, extra, subs, foot, state: null };
}
function note(into, text, t) { into.append(h("p", { class: "note", "data-tone": t || "" }, text)); }

function paint(view, st) {
  const prev = view.lastText;
  const runId = safeField(st.run_id);
  view.head.replaceChildren(view.head.firstChild, pill(st.state), h("span", { class: "run-id", title: runId }, runId));
  if (st.text && st.text !== prev) {
    view.content.replaceChildren();
    renderText(st.text, view.content);
    view.lastText = st.text;
    const copy = st.text;
    view.foot.replaceChildren(copyButton(() => copy, "Copy answer"));
  } else if (!st.text && !st.live) {
    view.content.replaceChildren();
    note(view.content, st.result && st.result.detail ? "No answer text. " + safeText(st.result.detail) : "No answer text was reported for this run.", "warn");
  }
  const openTools = new Set([...view.extra.querySelectorAll("details.tool[open]")].map((el) => el.dataset.toolKey));
  const openTrace = view.extra.querySelector("details.trace[open]") !== null;
  const prevWidgets = view.extra.querySelector(".widget-set");
  view.extra.replaceChildren(...(st.tools || []).map((t, i) => {
    const k = t.id ? "id:" + rawStr(t.id) : "idx:" + i;
    return toolCard(t, k, openTools.has(k));
  }), st.widgets && st.widgets.length ? widgetSet(st.widgets, prevWidgets) : "", traceCard(st, openTrace));
}

function track(runId, view, t0, isMain) {
  if (!runId) return;
  const cached = S.views.get(runId);
  if (cached && view) paint(view, cached);
  const existing = S.polls.get(runId);
  if (existing) {
    if (view) {
      existing.view = view;
      existing.isMain = isMain;
    }
    return;
  }
  const slot = { view, isMain };
  S.polls.set(runId, slot);
  const metrics = (cached && cached.metrics) || { t0, ttft: null, done: null };
  let n = 0;
  const tick = async () => {
    const width = Math.max(320, Math.min(1600, Math.round($("stream").clientWidth - 120)));
    const r = await dispatch("run.status", { run_id: runId, viewport: { width, height: 1400, dpr_milli: Math.round((window.devicePixelRatio || 1) * 1000) } });
    if (!r.ok || !r.data || r.data.code !== "ok") {
      if (!r.ok && (!r.status || r.status >= 500)) {
        if (slot.view && slot.view.content.isConnected && !S.views.has(runId)) {
          slot.view.content.replaceChildren();
          note(slot.view.content, "Run status temporarily unavailable (" + safeText(r.status ? "HTTP " + r.status : "network error") + "); retrying.", "warn");
        }
        setTimeout(tick, 2500);
        return;
      }
      const prev = S.views.get(runId);
      if (prev) prev.live = false;
      if (slot.view && slot.view.content.isConnected) {
        slot.view.content.replaceChildren();
        note(slot.view.content, "Run status unavailable: " + safeText((r.data && (r.data.detail || r.data.code)) || "HTTP " + r.status), "err");
      }
      S.polls.delete(runId);
      syncComposer();
      return;
    }
    const st = r.data;
    if (st.text && metrics.ttft === null && Number.isFinite(metrics.t0)) metrics.ttft = Math.max(0, performance.now() - metrics.t0);
    if (!st.live && metrics.done === null) metrics.done = performance.now();
    st.metrics = metrics;
    S.views.set(runId, st);
    const row = S.lineage.get(runId);
    if (row) row.state = st.state;
    if (slot.view && slot.view.content.isConnected) {
      paint(slot.view, st);
      if (slot.isMain && S.focusRun === runId) scrollDown();
    }
    updateMetrics();
    renderLineage();
    syncComposer();
    if (st.live) setTimeout(tick, n++ < 20 ? 900 : 2500);
    else S.polls.delete(runId);
  };
  tick();
}

function renderTurn(thread, turn, t0) {
  $("messages").append(userMsg(turn.prompt));
  const view = assistantMsg(turn.engine || thread.engine);
  $("messages").append(view.li);
  if (turn.context) note(view.foot, "Bridged turn: " + turn.context + " earlier turn(s) sent to the engine as context.");
  if (turn.error) { view.content.replaceChildren(); note(view.content, turn.error, "err"); }
  else if (turn.run_id) track(turn.run_id, view, t0, true);
  for (const sub of turn.subagents || []) spawnView(view, sub, t0);
  return view;
}
function spawnView(parentView, sub, t0) {
  const m = meta(sub.engine);
  const fam = typeof m.family === "string" && /^[a-z]+$/.test(m.family) ? m.family : "other";
  const v = assistantMsg(sub.engine);
  const box = h("section", { class: "subagent fam-" + fam, "aria-label": "Subagent " + safeField(m.label) },
    h("div", { class: "subagent-head" }, "Cross-family subagent (" + safeField(m.family_label || "other family") + ")"),
    v.head, v.content, v.extra, v.foot);
  parentView.subs.append(box);
  if (sub.run_id) track(sub.run_id, v, t0, false);
  else note(v.content, "Subagent not started: " + safeText(sub.detail || sub.code || "refused"), "err");
}

function openThread(id) {
  disarmStop();
  S.current = id;
  const t = S.threads.get(id);
  $("messages").replaceChildren();
  showEmpty(!t || !t.turns.length);
  if (t) {
    $("engine-picker").value = S.byName.has(t.engine) ? t.engine : $("engine-picker").value;
    for (const turn of t.turns) renderTurn(t, turn, null);
  }
  $("app").dataset.rail = "";
  renderRail();
  syncComposer();
  scrollDown();
}

// -- composer ------------------------------------------------------------------------------------
function liveRuns() {
  const t = S.current ? S.threads.get(S.current) : null;
  if (!t) return [];
  const ids = new Set();
  for (const x of t.turns) {
    if (x.run_id) {
      ids.add(x.run_id);
      for (const sub of lineageChildren(x.run_id)) if (sub.run_id) ids.add(sub.run_id);
    }
    for (const s of x.subagents || []) if (s && s.run_id) ids.add(s.run_id);
  }
  for (const row of S.lineage.values()) {
    if (row.session_id === t.id && row.run_id) ids.add(row.run_id);
  }
  const liveStates = new Set(["queued", "starting", "running", "admitted", "stopping", "stop_pending", "pending", "accepted"]);
  return [...ids].filter((id) => {
    const st = S.views.get(id);
    if (st) return !!st.live;
    if (S.polls.has(id)) return true;
    const row = S.lineage.get(id);
    return !!(row && liveStates.has(row.state));
  });
}
function sameArmed(ids) {
  if (!S.stopArmed || S.stopArmed.threadId !== S.current) return false;
  if (S.stopArmed.runs.length !== ids.length) return false;
  return S.stopArmed.runs.every((id, i) => id === ids[i]);
}
function syncComposer() {
  const text = $("composer-input").value.trim();
  $("send-btn").disabled = !text || !$("engine-picker").value;
  const ids = liveRuns();
  const running = ids.length > 0;
  $("stop-btn").disabled = !running;
  if (!running || (S.stopArmed && !sameArmed(ids))) disarmStop();
  $("subagent-wrap").hidden = !$("subagent-toggle").checked;
  updateMetrics();
}
function grow() {
  const ta = $("composer-input");
  ta.style.height = "auto";
  ta.style.height = Math.min(ta.scrollHeight, Math.round(window.innerHeight * 0.4)) + "px";
}
function status(text) {
  S.statusSeq++;
  const el = $("composer-status");
  const label = safeField(text || "");
  el.textContent = label;
  el.title = label;
}

async function send(ev) {
  if (ev) ev.preventDefault();
  const prompt = $("composer-input").value.trim();
  const engine = $("engine-picker").value;
  if (!prompt || !engine) return;
  $("composer-input").value = "";
  grow();
  let thread = S.current ? S.threads.get(S.current) : null;
  let startThreadId = thread ? thread.id : null;
  let pending = null, localTurn = null, releaseQueue = null, queuedResolvedId = null, myDone = null;
  const finishQueue = (id) => {
    if (releaseQueue) { const fn = releaseQueue; releaseQueue = null; fn(id); }
    const owner = id ? S.threads.get(id) : null;
    if (owner && myDone && owner.queue === myDone) owner.queue = null;
  };
  const showStartErr = (text) => {
    status(""); $("messages").replaceChildren(); showEmpty(false);
    $("messages").append(userMsg(prompt));
    const evView = assistantMsg(engine); evView.content.replaceChildren(); note(evView.content, text, "err");
    $("messages").append(evView.li);
  };
  const wantSub = $("subagent-toggle").checked, subEngine = $("subagent-picker").value, t0 = performance.now();
  showEmpty(false);
  $("messages").append(userMsg(prompt));
  const view = assistantMsg(engine);
  $("messages").append(view.li);
  scrollDown();
  status("Sending");
  const params = { prompt, engine, client_key: key() };
  let r, d, stillViewing, wasOnPending, session, runId, t, turnId, turn, reopened;
  try {
    if (!thread) {
      const pid = "pending-" + (++S.pendingSeq);
      let finishStart;
      const starting = new Promise((res) => { finishStart = res; });
      pending = { id: pid, title: prompt.slice(0, 80), engine, mode: S.mode || "bridged", revision: null,
                  state: "live", turns: [{ turn_id: null, prompt, run_id: null, engine, subagents: [], context: 0 }],
                  pending: true, starting, queue: starting, finishStart };
      S.threads.set(pid, pending); S.current = pid; startThreadId = pid; renderRail();
      r = await dispatch("session.start", params);
    } else if (thread.pending || thread.mode === "live" || thread.queue) {
      const prevWait = thread.queue || Promise.resolve(thread.id);
      myDone = new Promise((res) => { releaseQueue = res; });
      thread.queue = myDone;
      localTurn = { localId: "q-" + (++S.pendingSeq), turn_id: null, prompt, run_id: null, engine, subagents: [], context: 0 };
      thread.turns.push(localTurn); renderRail();
      const resolvedId = await prevWait;
      if (!resolvedId) {
        finishQueue(null);
        if (view.content.isConnected) { status(""); view.content.replaceChildren(); note(view.content, "Not sent: the initial message did not start a session.", "err"); }
        renderRail(); syncComposer(); return;
      }
      queuedResolvedId = resolvedId;
      thread = S.threads.get(resolvedId) || thread; startThreadId = resolvedId;
      r = await dispatch("session.turn", { ...params, session_id: thread.id, expected_revision: thread.revision || 1 });
    } else {
      r = await dispatch("session.turn", { ...params, session_id: thread.id, expected_revision: thread.revision || 1 });
    }
    d = r.data || {};
    wasOnPending = !!(pending && S.current === pending.id);
    stillViewing = S.current === startThreadId && view.content.isConnected;
    if (stillViewing) status("");
    if (!r.ok) {
      const uncertain = !r.status || r.status >= 500 || d.code === "outcome_unknown";
      const prefix = uncertain ? "Outcome unknown; check the session before retrying: " : "Not sent: ";
      const msg = prefix + safeText(d.detail || d.code || (r.status ? "HTTP " + r.status : "the daemon did not answer"));
      if (pending) { S.threads.delete(pending.id); if (wasOnPending) S.current = null; pending.finishStart(null); }
      const kept = localTurn && thread && thread.turns.find((x) => x.localId === localTurn.localId);
      if (kept) kept.error = msg;
      finishQueue(queuedResolvedId);
      if (stillViewing) { view.content.replaceChildren(); note(view.content, msg, "err"); }
      else if (wasOnPending) showStartErr(msg);
      else if (thread && S.current === thread.id && kept) { status(""); openThread(thread.id); }
      renderRail(); syncComposer(); return;
    }
    session = d.session || (d.answer && d.answer.session);
    runId = d.run_id || null;
    turnId = (d.turn && d.turn.turn_id) || null;
    t = thread;
    if (session && session.session_id) {
      if (pending) S.threads.delete(pending.id);
      const fresh = threadFromSession({ ...session, mode: d.mode || session.mode });
      t = S.threads.get(fresh.id) || fresh;
      if (fresh.revision && (!t.revision || fresh.revision > t.revision)) t.revision = fresh.revision;
      t.mode = fresh.mode || t.mode;
      if (!S.threads.has(t.id)) S.threads.set(t.id, t);
      let prevRealQ = null;
      if (pending && pending.queue) {
        const pq = pending.queue;
        prevRealQ = t.queue && t.queue !== pq ? t.queue : null;
        t.queue = prevRealQ ? Promise.all([prevRealQ, pq]).then(() => t.id) : pq;
      }
      const serverHasTurn = !!(turnId && fresh.turns.some((x) => x.turn_id === turnId));
      if (localTurn && (runId || d.code === "ok" || serverHasTurn)) {
        t.turns = t.turns.filter((x) => x.localId !== localTurn.localId);
      }
      const baseTurns = pending ? [...t.turns, ...pending.turns.filter((x) => x.localId)] : t.turns;
      if (d.mode === "bridged" || fresh.turns.length || pending) t.turns = mergeTurns(baseTurns, fresh.turns);
      if (stillViewing || wasOnPending) S.current = t.id;
      if (pending) {
        if (prevRealQ) prevRealQ.then(() => pending.finishStart(t.id));
        else pending.finishStart(t.id);
      }
    } else if (pending) {
      S.threads.delete(pending.id); if (wasOnPending) S.current = null; pending.finishStart(null);
    }
    if (t && pending && t.queue === pending.starting) t.queue = null;
    finishQueue(t ? t.id : queuedResolvedId);
  } finally {
    finishQueue(queuedResolvedId);
  }
  turn = t ? findTurn(t.turns, turnId, runId) : null;
  reopened = !stillViewing && !!t && S.current === t.id;
  if (!runId) {
    const why = d.detail || (d.answer && (d.answer.detail || d.answer.code)) || d.code;
    const uncertain = d.code === "outcome_unknown" || (d.answer && d.answer.code === "outcome_unknown");
    const msg = d.mode === "live" && d.code === "ok"
      ? "Turn accepted by the live session."
      : (uncertain ? "Outcome unknown; check the session before retrying: " : "Not started: ") + safeText(why || "refused");
    const kept = (localTurn && t && t.turns.find((x) => x.localId === localTurn.localId)) || (turnId ? turn : null);
    if (kept && d.code !== "ok") kept.error = msg;
    if (stillViewing) { view.content.replaceChildren(); note(view.content, msg, d.code === "ok" ? "" : "err"); }
    else if (wasOnPending && (!session || !session.session_id)) showStartErr(msg);
    else if (reopened) { status(""); openThread(t.id); }
    renderRail(); syncComposer(); return;
  }
  S.lineage.set(runId, { run_id: runId, engine, role: "turn", state: d.code, parent_run_id: null, session_id: t ? t.id : null });
  if (stillViewing) {
    S.focusRun = runId;
    if (turn && turn.context) note(view.foot, "Bridged turn: " + turn.context + " earlier turn(s) sent to the engine as context.");
    track(runId, view, t0, true);
  } else {
    track(runId, null, t0, false);
    if (reopened) openThread(t.id);
  }
  renderRail();
  syncComposer();
  if (wantSub) {
    const s = await dispatch("subagent.spawn", { prompt, engine: subEngine, parent_run_id: runId,
      session_id: t ? t.id : null, client_key: key() });
    const sd = s.data || {};
    const sub = { run_id: sd.run_id || null, engine: subEngine, code: sd.code, detail: sd.detail || (sd.answer && sd.answer.detail) };
    const cur = (t && S.threads.get(t.id)) || t;
    const targetTurn = cur ? findTurn(cur.turns, turnId, runId) : null;
    if (targetTurn) targetTurn.subagents = mergeSubagents(targetTurn.subagents, [sub]);
    if (sub.run_id) S.lineage.set(sub.run_id, { run_id: sub.run_id, engine: subEngine, role: "subagent", state: sd.code, parent_run_id: runId, session_id: cur ? cur.id : null });
    if (view.content.isConnected && S.current === (cur ? cur.id : startThreadId)) spawnView(view, sub, t0);
    else if (cur && S.current === cur.id) { if (sub.run_id) track(sub.run_id, null, t0, false); openThread(cur.id); }
    else if (sub.run_id) track(sub.run_id, null, t0, false);
  }
  renderRail();
  syncComposer();
}

function disarmStop() {
  if (S.stopArmed && S.stopArmed.timer) clearTimeout(S.stopArmed.timer);
  S.stopArmed = null;
  $("stop-btn").dataset.confirm = "false";
  $("stop-label").textContent = safeField("Stop");
}
async function stop() {
  const ids = liveRuns();
  if (!ids.length) return;
  if (!sameArmed(ids)) {
    disarmStop();
    $("stop-btn").dataset.confirm = "true";
    $("stop-label").textContent = safeField("Confirm stop (" + ids.length + ")");
    status("Press again to stop " + ids.length + " run(s)");
    const runs = [...ids];
    const threadId = S.current;
    const timer = setTimeout(() => { disarmStop(); status(""); }, 4000);
    S.stopArmed = { timer, threadId, runs };
    return;
  }
  const origin = S.current;
  const targets = [...S.stopArmed.runs];
  disarmStop();
  status("Stop sent");
  const mark = S.statusSeq;
  const said = [];
  for (const id of targets) {
    const r = await api("/api/workspace/stop", { run_id: id, confirm: "explicit" });
    const d = r.data || {};
    const report = d.state && d.state !== "not reported" ? d.state : d.code === "unknown" ? "unknown (no answer)" : d.detail || d.code || "HTTP " + r.status;
    said.push(safeField(report));
  }
  if (S.current === origin && S.statusSeq === mark) {
    status("Stop: " + [...new Set(said)].join(", ") + " (as reported)");
  }
}

// -- startup -------------------------------------------------------------------------------------
async function bootstrap(first) {
  const seq = ++S.bootstrapSeq;
  const r = await api("/api/workspace/bootstrap");
  if (seq !== S.bootstrapSeq) return;
  if (!r.ok || !r.data) {
    S.live = false;
    setConn("offline", "Offline", r.status === 401 ? "This device is not authenticated" : r.status ? "HTTP " + r.status : "The daemon did not answer");
    return;
  }
  const d = r.data;
  S.live = !!(d.connection && d.connection.live);
  setConn(S.live ? "live" : "offline", S.live ? "Live Connected" : "Offline", (d.connection && d.connection.detail) || "");
  S.engines = d.engines || [];
  S.byName = new Map(S.engines.map((e) => [e.name, e]));
  const sig = S.engines.map((e) => `${e.name}:${e.configured ? 1 : 0}:${e.label || ""}:${e.family_label || ""}`).join("|");
  if (first || sig !== S.pickerSig) {
    S.pickerSig = sig;
    fillPickers();
  }
  const sessions = (d.sessions && d.sessions.sessions) || [];
  S.mode = (d.sessions && d.sessions.mode) || "";
  $("session-mode").textContent = safeField(S.mode === "live" ? "live sessions" : S.mode === "bridged" ? "bridged over runs" : "");
  $("session-mode").title = safeField((d.sessions && d.sessions.detail) || "");
  for (const row of d.lineage || []) S.lineage.set(row.run_id, { ...(S.lineage.get(row.run_id) || {}), ...row });
  for (const s of sessions) {
    const t = threadFromSession(s);
    const had = S.threads.get(t.id);
    if (had) {
      had.turns = mergeTurns(had.turns, t.turns);
      had.turns.forEach((x) => { x.subagents = mergeSubagents(x.subagents, lineageChildren(x.run_id)); });
      if (t.revision && (!had.revision || t.revision > had.revision)) had.revision = t.revision;
      had.state = t.state || had.state;
      had.mode = t.mode || had.mode;
    } else {
      S.threads.set(t.id, t);
    }
  }
  renderRail();
}

function applyTheme(theme) {
  if (theme) document.documentElement.dataset.theme = theme;
  const light = (document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")) === "light";
  $("theme-label").textContent = safeField(light ? "Dark mode" : "Light mode");
  $("theme-toggle").setAttribute("aria-pressed", String(light));
}

function init() {
  let saved = null;
  try { saved = localStorage.getItem("recursion.theme"); } catch (_) { saved = null; }
  applyTheme(saved === "light" || saved === "dark" ? saved : null);
  $("theme-toggle").addEventListener("click", () => {
    const light = $("theme-toggle").getAttribute("aria-pressed") === "true";
    applyTheme(light ? "dark" : "light");
    try { localStorage.setItem("recursion.theme", light ? "dark" : "light"); } catch (_) { /* private mode */ }
  });
  $("suggestions").replaceChildren(...SUGGESTIONS.map(([title, sub]) => h("li", null,
    h("button", { type: "button", class: "suggestion", on: { click: () => {
      $("composer-input").value = title + ": " + sub; grow(); syncComposer(); $("composer-input").focus(); } } },
      h("strong", null, title), h("span", null, sub)))));
  $("composer").addEventListener("submit", send);
  $("composer-input").addEventListener("input", () => { grow(); syncComposer(); });
  $("composer-input").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) { ev.preventDefault(); if (!$("send-btn").disabled) send(); }
  });
  $("engine-picker").addEventListener("change", syncComposer);
  $("subagent-toggle").addEventListener("change", syncComposer);
  $("stop-btn").addEventListener("click", stop);
  $("new-thread").addEventListener("click", () => {
    S.current = null; $("messages").replaceChildren(); showEmpty(true); renderRail(); syncComposer(); $("composer-input").focus();
  });
  $("thread-search").addEventListener("input", renderRail);
  $("rail-toggle").addEventListener("click", () => {
    const open = $("app").dataset.rail !== "open";
    $("app").dataset.rail = open ? "open" : "";
    $("rail-toggle").setAttribute("aria-expanded", String(open));
  });
  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") { ev.preventDefault(); $("thread-search").focus(); }
    if (ev.key === "Escape" && S.stopArmed) { disarmStop(); status(""); }
  });
  bootstrap(true).then(() => { syncComposer(); $("composer-input").focus(); });
  setInterval(() => bootstrap(false), 15000);
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
else init();
export { renderTranscript } from "/workspace/views.js";
"""

APP_JS = RENDER_JS + _APP
