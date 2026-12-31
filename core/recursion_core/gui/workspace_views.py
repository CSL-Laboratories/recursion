"""Workspace view ES modules: ``SANITIZE_JS``, ``MODEL_JS`` and ``VIEWS_JS``.

Served natively under ``/workspace/views.js`` (with ``./sanitize.js`` and
``./model.js``) by ``gui.workspace``. ``VIEWS_JS`` is kept byte-for-byte
identical to ``desktop/ui/js/views.js``.
"""

from __future__ import annotations

from .workspace_views_core import MODEL_JS, SANITIZE_JS

__all__ = ("SANITIZE_JS", "MODEL_JS", "VIEWS_JS")

VIEWS_JS = r"""// Drawing. Every value from the daemon, an engine or a plugin is set as text (textContent or a text node)
// after the sanitizer's rules; nothing here parses markup. Each function takes the document to draw with,
// so the checks can hand it a stand-in.
//
// The approval region is the core's: only renderApproval draws in it, only from the opened request's
// rendered lines, and no theme or panel reaches it (applyTheme writes to the workspace element alone).

import { field, pyStr, sanitize } from "./sanitize.js";
import { conditionsFor, deliveryNote, stopUnconfirmed } from "./model.js";

function el(doc, tag, attrs = {}, text = undefined) {
  const node = doc.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function isMapping(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// method: the method the answer is to (model.js conditionsFor); a run method's answer reads as on the CLI.
export function renderConditions(doc, box, answer, method = "run.list") {
  const items = conditionsFor(method, answer).map(([label, , text]) => [label, text]);
  const list = el(doc, "ul", { class: "conditions" });
  for (const [label, text] of items) {
    const item = el(doc, "li", { "data-label": label });
    item.appendChild(el(doc, "strong", {}, label));
    item.appendChild(doc.createTextNode(" " + text));
    list.appendChild(item);
  }
  // A refusal on the launch path names its reason in start_error (the CLI prints it within the whole answer).
  if (isMapping(answer) && isMapping(answer.start_error)) {
    list.appendChild(el(doc, "li", { "data-label": "START_ERROR" },
      `start error: ${field(answer.start_error.code)} ${field(answer.start_error.detail ?? "")}`.trim()));
  }
  const note = deliveryNote(answer);
  if (note) list.appendChild(el(doc, "li", { "data-label": "DELIVERY" }, note));
  box.replaceChildren(list);
  return items;
}

// onAction(name, input): the view asks; the app confirms a Stop before anything is sent.
export function renderRuns(doc, box, answer, onAction) {
  const runs = isMapping(answer) && Array.isArray(answer.runs) ? answer.runs.filter(isMapping) : [];
  const table = el(doc, "table", { class: "runs" });
  const head = el(doc, "tr");
  for (const name of ["Run", "State", "Engine", "Tenant", "Actions"]) head.appendChild(el(doc, "th", { scope: "col" }, name));
  table.appendChild(head);
  for (const run of runs) {
    const row = el(doc, "tr");
    row.appendChild(el(doc, "td", {}, field(run.run_id)));
    const state = stopUnconfirmed(run) ? `${field(run.state)} (stop not confirmed)` : field(run.state);
    row.appendChild(el(doc, "td", {}, state));
    row.appendChild(el(doc, "td", {}, field(run.engine)));
    row.appendChild(el(doc, "td", {}, field(run.tenant)));
    const cell = el(doc, "td");
    const open = el(doc, "button", { type: "button" }, "Open");
    open.addEventListener("click", () => onAction("run.open", { run_id: run.run_id }));
    const stop = el(doc, "button", { type: "button", class: "stop" }, "Stop");
    stop.addEventListener("click", () => onAction("run.stop", { run_id: run.run_id }));
    cell.appendChild(open);
    cell.appendChild(stop);
    row.appendChild(cell);
    table.appendChild(row);
  }
  box.replaceChildren(runs.length ? table : el(doc, "p", { class: "empty" }, "No runs to show."));
  return runs.length;
}

export const FOLLOW_TIMED_OUT = "No new lines: the wait ended before anything was written.";
export const EPOCH_ADVANCED = "The daemon restarted since this place in the log was read; what was kept from before may be stale.";

// A line's text as String() writes it. A value String() cannot write (from JSON, an object whose "toString"
// is not a function) is written as pyStr writes it, so one odd line never stops the transcript being drawn.
function lineText(value) {
  try {
    return String(value ?? "");
  } catch (_) {
    return pyStr(value);
  }
}

const TRANSCRIPT_KEY = new WeakMap();
const LIST_PREV_LINES = new WeakMap();
const MAX_RECONCILE_MOVES = 64;

function isPrimitive(v) {
  return v === null || (typeof v !== "object" && typeof v !== "function");
}

function samePrim(a, b) {
  return a === b ? (a !== 0 || 1 / a === 1 / b) : (a !== a && b !== b);
}

function matchesRaw(entry, epoch, line) {
  return Boolean(entry && entry.primitive && samePrim(entry.rawEpoch, epoch)
    && samePrim(entry.rawSeq, line.seq) && samePrim(entry.rawSource, line.source)
    && samePrim(entry.rawTrust, line.trust) && samePrim(entry.rawText, line.text));
}

function buildLineNode(doc, { trusted, meta, text }) {
  const item = el(doc, "li", { class: "line", "data-trust": trusted ? "trusted" : "untrusted" });
  item.appendChild(el(doc, "span", { class: "meta" }, meta));
  if (!trusted) item.appendChild(el(doc, "span", { class: "tag" }, "untrusted"));
  item.appendChild(el(doc, "span", { class: "text" }, text));
  return item;
}

function lineEntry(epoch, seq, source, trust, text, primitive) {
  const trusted = trust === "trusted";
  const meta = `${field(seq)} ${field(source)}`;
  const cleanText = sanitize(lineText(text));
  let key = `line:${trusted ? "1" : "0"}:${meta.length}:${meta}:${cleanText}`;
  if (epoch !== undefined) {
    const label = field(epoch);
    key = `epoch:${label.length}:${label}:${key}`;
  }
  const prepared = { trusted, meta, text: cleanText };
  if (!primitive) return { key, prepared, build: buildLineNode, primitive: false };
  return {
    key, prepared, build: buildLineNode, primitive: true,
    rawEpoch: epoch, rawSeq: seq, rawSource: source, rawTrust: trust, rawText: text,
  };
}

function prepareLine(line, epoch) {
  const { seq, source, trust, text } = line;
  // A nested value can change without changing its identity.
  const primitive = isPrimitive(epoch) && isPrimitive(seq) && isPrimitive(source)
    && isPrimitive(trust) && isPrimitive(text);
  return lineEntry(epoch, seq, source, trust, text, primitive);
}

function buildNoteNode(doc, text) {
  return el(doc, "li", { class: "note" }, text);
}

const EPOCH_NOTE = { key: "note:epoch", prepared: EPOCH_ADVANCED, build: buildNoteNode };
const TIMEOUT_NOTE = { key: "note:timeout", prepared: FOLLOW_TIMED_OUT, build: buildNoteNode };

function rowPool(existing, start) {
  const pool = new Map();
  // Stack duplicates in reverse order so popping reuses them in document order.
  for (let i = existing.length - 1; i >= start; i -= 1) {
    const node = existing[i];
    const key = TRANSCRIPT_KEY.get(node);
    const prior = pool.get(key);
    if (!prior) pool.set(key, node);
    else if (Array.isArray(prior)) prior.push(node);
    else pool.set(key, [prior, node]);
  }
  return pool;
}

function takeOrBuild(doc, entry, pool) {
  const prior = pool?.get(entry.key);
  if (prior) {
    if (!Array.isArray(prior)) {
      pool.delete(entry.key);
      return prior;
    }
    const node = prior.pop();
    if (!prior.length) pool.delete(entry.key);
    return node;
  }
  const node = entry.build(doc, entry.prepared);
  TRANSCRIPT_KEY.set(node, entry.key);
  return node;
}

function appendTail(doc, list, want, start, pool) {
  const target = want.length - start > 1 && typeof doc.createDocumentFragment === "function"
    ? doc.createDocumentFragment() : list;
  for (let i = start; i < want.length; i += 1) {
    target.appendChild(takeOrBuild(doc, want[i], pool));
  }
  if (target !== list) list.appendChild(target);
}

// A partial match can itself end in a shorter matching prefix. Compute these lengths only on
// a mismatch, so repeated identical lines never require a quadratic scan for a sliding window.
function prefixLengths(want, start) {
  const lengths = new Uint32Array(want.length - start);
  let matched = 0;
  for (let i = 1; i < lengths.length; i += 1) {
    const key = want[start + i].key;
    while (matched && key !== want[start + matched].key) matched = lengths[matched - 1];
    if (key === want[start + matched].key) matched += 1;
    lengths[i] = matched;
  }
  return lengths;
}

// Longest suffix of the old window matching the new one after the unchanged prefix.
function slidingOverlap(existing, want, shared) {
  let lengths;
  let kept = 0;
  for (let i = shared + 1; i < existing.length; i += 1) {
    const key = TRANSCRIPT_KEY.get(existing[i]);
    while (kept && (shared + kept === want.length || key !== want[shared + kept].key)) {
      lengths ??= prefixLengths(want, shared);
      kept = lengths[kept - 1];
    }
    if (key === want[shared + kept].key) kept += 1;
  }
  return kept;
}

function slideRows(doc, list, existing, want, shared) {
  const kept = slidingOverlap(existing, want, shared);
  if (!kept) return false;
  // Snapshot only the dropped rows before mutating a live collection. A rotation can
  // need some of them again at the tail.
  const dropped = Array.prototype.slice.call(existing, shared, existing.length - kept);
  const pool = rowPool(dropped, 0);
  for (let i = shared; i < shared + kept; i += 1) {
    // A duplicate in the dropped group must be consumed first by the full FIFO pool.
    if (pool.has(want[i].key)) return false;
  }
  for (const node of dropped) list.removeChild(node);
  appendTail(doc, list, want, shared + kept, pool);
  return true;
}

// Simulate the edits in one forward scan, before touching the live collection. The next
// reference node is the first old row that hasn't been removed or moved ahead of it.
function planRowEdits(existing, items, shared, pool, limit) {
  const removals = new Set();
  const placements = new Map();
  for (const unused of pool.values()) {
    for (const node of Array.isArray(unused) ? unused : [unused]) {
      removals.add(node);
      if (removals.size > limit) return null;
    }
  }
  let next = shared;
  for (let i = shared; i < items.length; i += 1) {
    while (next < existing.length && (removals.has(existing[next]) || placements.has(existing[next]))) next += 1;
    if (existing[next] === items[i]) next += 1;
    else {
      placements.set(items[i], existing[next] ?? null);
      if (removals.size + placements.size > limit) return null;
    }
  }
  return { removals, placements };
}

function reconcileRows(doc, list, existing, want, shared, canEdit) {
  const pool = rowPool(existing, shared);
  const items = new Array(want.length);
  for (let i = 0; i < shared; i += 1) items[i] = existing[i];
  for (let i = shared; i < want.length; i += 1) items[i] = takeOrBuild(doc, want[i], pool);
  const limit = typeof list.replaceChildren === "function" ? MAX_RECONCILE_MOVES : Infinity;
  const edits = canEdit && typeof list.insertBefore === "function"
    && planRowEdits(existing, items, shared, pool, limit);
  if (!edits) {
    // A large shuffle can make repeated insertBefore calls quadratic. Reuse the same nodes in bulk.
    list.replaceChildren(...items);
    return;
  }
  for (const node of edits.removals) list.removeChild(node);
  for (const [node, ref] of edits.placements) list.insertBefore(node, ref);
}

// Each poll scans the window. Appends and ordinary slides do O(changed rows) DOM work.
export function renderTranscript(doc, list, answer) {
  const lines = isMapping(answer) && Array.isArray(answer.lines) ? answer.lines.filter(isMapping) : [];
  const defaultEpoch = isMapping(answer) ? answer.epoch : undefined;
  const prevLines = LIST_PREV_LINES.get(list);
  let shift = 0;
  if (prevLines && prevLines.length && lines.length) {
    const { epoch: firstEpoch = defaultEpoch } = lines[0];
    const limit = Math.min(prevLines.length, 32);
    for (let s = 0; s < limit; s += 1) {
      if (matchesRaw(prevLines[s], firstEpoch, lines[0])) {
        shift = s;
        break;
      }
    }
  }

  // Polls can recreate every line object. Compare the aligned values before building any keys.
  const nextLines = new Array(lines.length);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const { epoch = defaultEpoch } = line;
    const prevCandidate = prevLines ? prevLines[i + shift] : undefined;
    nextLines[i] = matchesRaw(prevCandidate, epoch, line) ? prevCandidate : prepareLine(line, epoch);
  }
  if (lines.length) LIST_PREV_LINES.set(list, nextLines);
  else LIST_PREV_LINES.delete(list);

  // Notes are display rows only and must not shift the cached line positions.
  let want = nextLines;
  if (isMapping(answer) && answer.epoch_advanced === true) want = [EPOCH_NOTE, ...want];
  if (isMapping(answer) && answer.timed_out === true && !lines.length) want = [...want, TIMEOUT_NOTE];

  const existing = list.children || [];
  const childCount = list.childNodes ? list.childNodes.length : existing.length;
  let shared = 0;
  while (shared < existing.length && shared < want.length && TRANSCRIPT_KEY.get(existing[shared]) === want[shared].key) {
    shared += 1;
  }
  if (childCount === existing.length && shared === existing.length) {
    if (shared === want.length) return lines.length;
    if (typeof list.appendChild === "function") {
      appendTail(doc, list, want, shared);
      return lines.length;
    }
  }
  const canEdit = childCount === existing.length && typeof list.removeChild === "function";
  if (canEdit && shared < existing.length && shared < want.length
      && slideRows(doc, list, existing, want, shared)) return lines.length;
  reconcileRows(doc, list, existing, want, shared, canEdit);
  return lines.length;
}

// session.list: one row per session, with Open and Stop going back to the app (which confirms a Stop).
export function renderSessions(doc, box, answer, onAction) {
  const sessions = isMapping(answer) && Array.isArray(answer.sessions) ? answer.sessions.filter(isMapping) : [];
  const table = el(doc, "table", { class: "sessions" });
  const head = el(doc, "tr");
  for (const name of ["Session", "State", "Engine", "Model", "Folder", "Turn", "Actions"]) head.appendChild(el(doc, "th", { scope: "col" }, name));
  table.appendChild(head);
  for (const s of sessions) {
    const route = isMapping(s.route) ? s.route : {};
    const workspace = isMapping(s.workspace) ? s.workspace : {};
    const row = el(doc, "tr");
    for (const value of [s.session_id, s.state, route.engine, route.model, workspace.path, s.active_turn_id]) {
      row.appendChild(el(doc, "td", {}, field(value)));
    }
    const cell = el(doc, "td");
    const open = el(doc, "button", { type: "button" }, "Open");
    open.addEventListener("click", () => onAction("session.open", { session_id: s.session_id }));
    const stop = el(doc, "button", { type: "button", class: "stop" }, "Stop");
    stop.addEventListener("click", () => onAction("session.stop", { session_id: s.session_id, scope: "self" }));
    cell.appendChild(open);
    cell.appendChild(stop);
    row.appendChild(cell);
    table.appendChild(row);
  }
  box.replaceChildren(sessions.length ? table : el(doc, "p", { class: "empty" }, "No sessions to show."));
  return sessions.length;
}

// session.status: the session's turns, each with its own state and outcome.
export function renderSession(doc, box, answer) {
  const session = isMapping(answer) && isMapping(answer.session) ? answer.session : null;
  if (!session) {
    box.replaceChildren(el(doc, "p", { class: "empty" }, "No session is open."));
    return 0;
  }
  const turns = Array.isArray(session.turns) ? session.turns.filter(isMapping) : [];
  const list = el(doc, "ol", { class: "turns" });
  for (const t of turns) {
    list.appendChild(el(doc, "li", {}, `${field(t.turn_id)} ${field(t.state)} outcome=${field(t.outcome)}`));
  }
  box.replaceChildren(el(doc, "p", {}, `${field(session.session_id)} ${field(session.state)} revision ${field(session.revision)}`), list);
  return turns.length;
}

// workspace.diff: the files a turn changed, as counts. The patch itself is not drawn here.
export function renderDiff(doc, box, answer) {
  const diff = isMapping(answer) && isMapping(answer.diff) ? answer.diff : null;
  if (!diff) {
    box.replaceChildren(el(doc, "p", { class: "empty" }, "No diff to show."));
    return 0;
  }
  const files = Array.isArray(diff.files) ? diff.files.filter(isMapping) : [];
  const list = el(doc, "ul", { class: "diff" });
  for (const f of files) {
    list.appendChild(el(doc, "li", {}, `${field(f.status)} ${field(f.path)} +${field(f.insertions)} -${field(f.deletions)}`));
  }
  const parts = [el(doc, "p", {}, `against ${field(diff.base_ref)}`), list];
  if (diff.truncated === true) parts.push(el(doc, "p", { class: "note" }, "The list was cut short by the daemon."));
  box.replaceChildren(...parts);
  return files.length;
}

// route.list: what each engine can do now, with the daemon's own blocker text.
export function renderRoutes(doc, list, answer) {
  const routes = isMapping(answer) && Array.isArray(answer.routes) ? answer.routes.filter(isMapping) : [];
  list.replaceChildren(...routes.map((r) => el(doc, "li", {},
    `${field(r.id)} ${r.configured === true ? "configured" : "not configured"} ${field(r.maturity)}` +
    (r.blocker ? `: ${field(r.blocker)}` : ""))));
  return routes.length;
}

export const APPROVAL_EMPTY = "No approval request is open.";
// A character that leaves a mark on the screen: white space and the blank braille pattern do not.
const LEGIBLE = /[^\s\u2800]/u;

// approval: the record approval.open answered, or null. Only its rendered lines are drawn: never its effect
// or its display entries, which no surface reads.
export function renderApproval(doc, region, approval, { held = null, onAnswer = () => {} } = {}) {
  const parts = [el(doc, "h2", {}, "Approval request (drawn by the core)")];
  if (!isMapping(approval) || !Array.isArray(approval.rendered)) {
    parts.push(el(doc, "p", { class: "empty" }, APPROVAL_EMPTY));
    region.replaceChildren(...parts);
    return 0;
  }
  const list = el(doc, "ol", { class: "rendered" });
  let legible = false;
  for (const line of approval.rendered.filter(isMapping)) {
    const shown = field(line.text);
    if (typeof line.text === "string" && LEGIBLE.test(shown)) legible = true;
    const trusted = line.trust === "trusted";
    const item = el(doc, "li", { "data-trust": trusted ? "trusted" : "untrusted" });
    if (!trusted) item.appendChild(el(doc, "span", { class: "tag" }, "untrusted"));
    item.appendChild(el(doc, "span", { class: "text" }, shown));
    list.appendChild(item);
  }
  if (!legible) {  // no line, or only blank ones: nothing a person could approve or deny was shown
    parts.push(el(doc, "p", { class: "empty" }, APPROVAL_EMPTY));
    region.replaceChildren(...parts);
    return 0;
  }
  parts.push(list);
  const buttons = el(doc, "div", { class: "answers" });
  for (const answer of ["approve", "deny"]) {
    const button = el(doc, "button", { type: "button", "data-answer": answer }, answer === "approve" ? "Approve" : "Deny");
    if (held) button.setAttribute("disabled", "");
    else button.addEventListener("click", () => onAnswer(answer));
    buttons.appendChild(button);
  }
  parts.push(buttons);
  if (held) parts.push(el(doc, "p", { class: "held" }, `Answering from the desktop is not enabled yet (${held}).`));
  region.replaceChildren(...parts);
  return list.children.length;
}

export function renderApprovalList(doc, list, answer) {
  const rows = isMapping(answer) && Array.isArray(answer.approvals) ? answer.approvals.filter(isMapping) : [];
  // A summary is not the request: it names the request and its deadline, nothing that could be read as the prompt.
  list.replaceChildren(...rows.map((row) => el(doc, "li", {},
    `${field(row.approval_id)} ${field(row.state)} until ${field(row.expires_at)}`)));
  return rows.length;
}

// The host's own statements, drawn first: they say what plugins can and cannot do on this daemon.
export const HOST_FIELDS = Object.freeze([
  ["approval_surface", "approvals"], ["containment", "containment"], ["authority_profile", "authority profile"],
  ["verification", "verification"], ["approvals_drawn", "approvals drawn"], ["core_poisoned", "core poisoned"],
]);

export function renderPlugins(doc, list, answer) {
  const rows = isMapping(answer) && Array.isArray(answer.plugins) ? answer.plugins.filter(isMapping) : [];
  const items = [];
  for (const [key, label] of HOST_FIELDS) {
    if (isMapping(answer) && key in answer) items.push(el(doc, "li", { class: "host" }, `${label}: ${field(answer[key])}`));
  }
  for (const row of rows) {
    const name = row.plugin_id ?? row.source;
    let text = `${field(name)} ${field(row.state)}`;
    if (row.code) text += `: ${field(row.code)} ${field(row.detail ?? "")}`.trimEnd();
    if (row.trust) text += ` (${field(row.trust)})`;
    const item = el(doc, "li", { class: "plugin", "data-state": field(row.state) }, text);
    const findings = Array.isArray(row.findings) ? row.findings.filter(isMapping) : [];
    if (findings.length) {
      const sub = el(doc, "ul");
      for (const f of findings) sub.appendChild(el(doc, "li", {}, `${field(f.severity)} ${field(f.stage)} ${field(f.code)} ${field(f.detail)}`));
      item.appendChild(sub);
    }
    items.push(item);
  }
  if (!rows.length) items.push(el(doc, "li", { class: "empty" }, "No plugin is loaded."));
  list.replaceChildren(...items);
  return rows.length;
}

// Theme tokens: the desktop's own names until lane PAGE publishes the theme API. A theme is applied whole
// or not at all, only to the workspace element, only as colours, and only if its text keeps WCAG 2.2 AA
// contrast (4.5:1 for text, 3:1 for the accent).
export const THEME_TOKENS = Object.freeze(["bg", "fg", "muted", "accent", "border"]);
const COLOUR = /^#[0-9a-fA-F]{6}$/;

function channel(v) {
  const c = v / 255;
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

export function luminance(hex) {
  const n = Number.parseInt(hex.slice(1), 16);
  return 0.2126 * channel((n >> 16) & 255) + 0.7152 * channel((n >> 8) & 255) + 0.0722 * channel(n & 255);
}

export function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

export function applyTheme(workspace, tokens) {
  if (!isMapping(tokens)) return { applied: false, reason: "a theme is a set of named colours" };
  tokens = { ...tokens };
  for (const [name, value] of Object.entries(tokens)) {
    if (!THEME_TOKENS.includes(name)) return { applied: false, reason: `unknown token ${field(name)}` };
    if (typeof value !== "string" || !COLOUR.test(value)) return { applied: false, reason: `${name} is not a colour` };
  }
  for (const name of THEME_TOKENS) if (!(name in tokens)) return { applied: false, reason: `${name} is missing` };
  if (contrast(tokens.fg, tokens.bg) < 4.5) return { applied: false, reason: "text contrast below 4.5:1" };
  if (contrast(tokens.muted, tokens.bg) < 4.5) return { applied: false, reason: "muted text contrast below 4.5:1" };
  if (contrast(tokens.accent, tokens.bg) < 3) return { applied: false, reason: "accent contrast below 3:1" };
  for (const name of THEME_TOKENS) workspace.style.setProperty(`--theme-${name}`, tokens[name]);
  return { applied: true };
}
"""
