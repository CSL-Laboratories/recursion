"""The workspace module's renderers: safe DOM builders for answers, diffs, tool calls and S1 widgets.

The first half of ``/workspace/app.js`` (``workspace_assets`` adds the application). Every node is
made with ``document.createElement`` and every piece of text is set as ``textContent`` or appended
as a text node; nothing is ever parsed as HTML, and the page's CSP requires Trusted Types, so an
HTML sink would throw. Attribute names are written here, never taken from data.

* ``renderText``: paragraphs, lists, headings, inline code and bold; fenced code blocks with a copy
  button; unified diffs (fenced ``diff`` or bare ``diff --git`` / ``---``+``+++``) as an inline diff
  viewer with a file header, +/- counts, old/new line gutters and a copy button.
* ``widgetSet``: the compiled S1 widgets from ``surface_ir.render_desktop`` (already re-checked
  against a tag allowlist by ``workspace_widgets``) as cards, and the ``surface_render_plan`` draw
  list painted on a canvas (fillRect / strokeRect / fillText only, colors checked as #rrggbb).
* ``toolCard`` and ``traceCard``: collapsible tool-call and run-trace cards.
"""

from __future__ import annotations

__all__ = ["RENDER_JS"]

RENDER_JS = r"""// Recursion workspace. Vanilla ES module, no dependencies, no network beyond this origin.
const $ = (id) => document.getElementById(id);

export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = String(v);
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat(4)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const LIVE = new Set(["starting", "running", "stop_pending", "pending", "live", "queued"]);
const OK = new Set(["ok", "done", "ended", "completed", "started", "idle", "finished"]);
const WARN = new Set(["stopped", "start_unconfirmed", "not reported", "unknown_outcome"]);
export function tone(state) {
  if (LIVE.has(state)) return "live";
  if (OK.has(state)) return "ok";
  if (WARN.has(state)) return "warn";
  return "err";
}
export function pill(state) {
  const text = state ? String(state).replace(/_/g, " ") : "unknown";
  return h("span", { class: "pill", "data-tone": tone(state) }, text);
}
export function familyBadge(label, family) {
  return h("span", { class: "badge fam-" + (/^[a-z]+$/.test(family || "") ? family : "other") }, label || "engine");
}

export function copyButton(getText, label = "Copy") {
  const b = h("button", { type: "button", class: "btn copy" }, label);
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(getText()); b.textContent = "Copied"; }
    catch (_) { b.textContent = "Copy failed"; }
    setTimeout(() => { b.textContent = label; }, 1400);
  });
  return b;
}

// -- answer text ------------------------------------------------------------------------------
function inline(s) {
  const out = [];
  const re = /(`[^`\n]+`|\*\*[^*\n]+\*\*)/g;
  let last = 0, m;
  while ((m = re.exec(s))) {
    if (m.index > last) out.push(s.slice(last, m.index));
    const tok = m[0];
    out.push(tok[0] === "`" ? h("code", null, tok.slice(1, -1)) : h("strong", null, tok.slice(2, -2)));
    last = m.index + tok.length;
  }
  if (last < s.length) out.push(s.slice(last));
  return out;
}

const DIFF_LINE = /^(diff --git |index |--- |\+\+\+ |@@ |[ +\-\\]|new file mode|deleted file mode|old mode|new mode|similarity index|rename from|rename to)/;
function splitBlocks(text) {
  const out = [], lines = text.split("\n");
  let buf = [], i = 0;
  const flush = () => { if (buf.length) out.push({ kind: "text", body: buf.join("\n") }); buf = []; };
  while (i < lines.length) {
    const fence = /^\s*```\s*([\w.+-]*)\s*$/.exec(lines[i]);
    if (fence) {
      flush();
      const body = [];
      i++;
      while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) body.push(lines[i++]);
      i++;
      out.push({ kind: "code", lang: fence[1], body: body.join("\n") });
      continue;
    }
    const bare = lines[i].startsWith("diff --git ") ||
      (lines[i].startsWith("--- ") && i + 1 < lines.length && lines[i + 1].startsWith("+++ "));
    if (bare) {
      flush();
      const body = [];
      while (i < lines.length && (DIFF_LINE.test(lines[i]) ||
             (lines[i] === "" && i + 1 < lines.length && /^(diff --git |--- |@@ )/.test(lines[i + 1])))) body.push(lines[i++]);
      out.push({ kind: "code", lang: "diff", body: body.join("\n") });
      continue;
    }
    buf.push(lines[i++]);
  }
  flush();
  return out;
}

function prose(text, into) {
  for (const raw of text.split(/\n{2,}/)) {
    const t = raw.replace(/^\n+|\n+$/g, "");
    if (!t.trim()) continue;
    const lines = t.split("\n");
    if (lines.every((l) => /^\s*[-*+]\s+/.test(l))) {
      into.append(h("ul", null, lines.map((l) => h("li", null, inline(l.replace(/^\s*[-*+]\s+/, ""))))));
    } else if (lines.every((l) => /^\s*\d+[.)]\s+/.test(l))) {
      into.append(h("ol", null, lines.map((l) => h("li", null, inline(l.replace(/^\s*\d+[.)]\s+/, ""))))));
    } else if (lines.length === 1 && /^#{1,4}\s+/.test(lines[0])) {
      into.append(h("h3", null, inline(lines[0].replace(/^#{1,4}\s+/, ""))));
    } else {
      const p = h("p");
      lines.forEach((l, n) => { if (n) p.append(h("br")); p.append(...inline(l)); });
      into.append(p);
    }
  }
}

function isDiff(lang, body) {
  return lang === "diff" || lang === "patch" || (/^(diff --git |--- )/m.test(body) && /^@@ /m.test(body));
}

function codeView(lang, body) {
  return h("figure", { class: "code" },
    h("div", { class: "code-head" }, h("span", null, lang || "text"), h("span", { class: "spacer" }),
      copyButton(() => body)),
    h("pre", null, h("code", null, body)));
}

export function parseDiff(body) {
  const files = [];
  let file = null, oldN = 0, newN = 0;
  const open = (name) => { file = { name: name || "", old: "", add: 0, del: 0, rows: [] }; files.push(file); };
  for (const line of body.split("\n")) {
    if (line.startsWith("diff --git ")) { open((/ b\/(.+)$/.exec(line) || [])[1]); continue; }
    if (line.startsWith("--- ")) {
      if (!file || file.rows.length) open("");
      file.old = line.slice(4).replace(/^a\//, "");
      continue;
    }
    if (line.startsWith("+++ ")) {
      if (!file) open("");
      const name = line.slice(4).replace(/^b\//, "");
      file.name = name === "/dev/null" ? file.old : name;
      continue;
    }
    if (/^(index |new file mode|deleted file mode|old mode|new mode|similarity index|rename (from|to) )/.test(line)) continue;
    const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (!file) open("");
    if (hunk) { oldN = +hunk[1]; newN = +hunk[2]; file.rows.push({ k: "hunk", t: line }); }
    else if (line.startsWith("+")) { file.add++; file.rows.push({ k: "add", o: "", n: newN++, s: "+", t: line.slice(1) }); }
    else if (line.startsWith("-")) { file.del++; file.rows.push({ k: "del", o: oldN++, n: "", s: "-", t: line.slice(1) }); }
    else if (line.startsWith("\\")) file.rows.push({ k: "meta", o: "", n: "", s: "", t: line });
    else if (line !== "" || file.rows.length) file.rows.push({ k: "ctx", o: oldN++, n: newN++, s: " ", t: line.replace(/^ /, "") });
  }
  return files.filter((f) => f.rows.length || f.name);
}

export function diffView(body) {
  const set = h("div", { class: "diff-set" });
  for (const f of parseDiff(body)) {
    const rows = f.rows.map((r) => r.k === "hunk"
      ? h("tr", { class: "hunk" }, h("td", { colspan: "4" }, r.t))
      : h("tr", { class: r.k }, h("td", { class: "ln" }, String(r.o)), h("td", { class: "ln" }, String(r.n)),
          h("td", { class: "sg" }, r.s), h("td", { class: "tx" }, r.t)));
    set.append(h("figure", { class: "diff" },
      h("div", { class: "diff-head" }, h("span", { class: "diff-file" }, f.name || "diff"),
        h("span", { class: "diff-stat" }, h("span", { class: "a" }, "+" + f.add), " ", h("span", { class: "d" }, "-" + f.del)),
        h("span", { class: "spacer" }), copyButton(() => body)),
      h("div", { class: "diff-body" }, h("table", { class: "diff-table" }, h("tbody", null, rows)))));
  }
  return set;
}

export function renderText(text, into) {
  for (const b of splitBlocks(String(text || ""))) {
    if (b.kind === "code") into.append(isDiff(b.lang, b.body) ? diffView(b.body) : codeView(b.lang, b.body));
    else prose(b.body, into);
  }
}

// -- tool calls and traces ---------------------------------------------------------------------
export function toolCard(t, key, open) {
  return h("details", { class: "card tool", "data-tool-key": key || "", open: !!open },
    h("summary", null, h("span", { class: "card-title mono" }, t.name || "tool"), pill(t.status)),
    h("div", { class: "card-body" }, h("h4", null, "Input"), h("pre", null, t.input || "(none)"),
      t.output ? [h("h4", null, "Output"), h("pre", null, t.output)] : null));
}

export function traceCard(st, open) {
  const rows = [["Run", st.run_id], ["State", st.state], ["Observed unit", st.observed || "not recorded"],
    ["Result", st.result ? [st.result.status, st.result.code, st.result.detail].filter(Boolean).join(" / ") : "none yet"],
    ["Stream lines read", String(st.stream_lines || 0)],
    ["Parent run", (st.lineage && st.lineage.parent_run_id) || "none"],
    ["Subagent runs", ((st.lineage && st.lineage.children) || []).join(", ") || "none"]];
  return h("details", { class: "card trace", open: !!open },
    h("summary", null, h("span", { class: "card-title" }, "Run trace"), pill(st.state),
      h("span", { class: "run-id" }, st.run_id)),
    h("div", { class: "card-body" },
      h("dl", null, rows.map(([k, v]) => [h("dt", null, k), h("dd", null, v || "-")])),
      h("pre", null, JSON.stringify(st.trace, null, 2))));
}

// -- S1 widgets (surface_ir.render_desktop nodes + surface_render_plan draw list) ---------------
const HEX = /^#[0-9a-f]{6}$/;
function unquote(s) {
  return typeof s === "string" && s.length >= 2 && s[0] === '"' && s.endsWith('"') ? s.slice(1, -1).replace(/\\"/g, '"') : s;
}
const kidsOf = (node, tag) => (node.children || []).filter((k) => k.tag === tag);

const CARD_STATE = new WeakMap();
const SLOT_STATE = new WeakMap();
function setTextIfChanged(el, txt) {
  const s = String(txt);
  if (el.textContent !== s) el.textContent = s;
}

function parseTableData(node) {
  const [head, ...rows] = kidsOf(node, "tr");
  const heads = head ? kidsOf(head, "th").map((k) => String(k.text || "")) : null;
  const body = rows.map((r) => kidsOf(r, "td").map((k) => {
    const raw = k.text || "";
    const num = /^-?\d/.test(raw);
    return { num, text: num ? raw : unquote(raw) };
  }));
  return { heads, body };
}

function tableView(node) {
  const { heads, body } = parseTableData(node);
  const headCells = heads ? heads.map((t) => h("th", { scope: "col" }, t)) : null;
  const bodyRows = body.map((row) => row.map((c) => h("td", { class: c.num ? "num" : null }, c.text)));
  const el = h("table", null,
    headCells ? h("thead", null, h("tr", null, headCells)) : null,
    h("tbody", null, bodyRows.map((cells) => h("tr", null, cells))));
  CARD_STATE.set(el, { headCells, bodyRows });
  return el;
}

function canPatchTable(tableEl, data) {
  const st = CARD_STATE.get(tableEl);
  if (!st || Boolean(data.heads) !== Boolean(st.headCells)) return false;
  if (data.heads && data.heads.length !== st.headCells.length) return false;
  if (data.body.length !== st.bodyRows.length) return false;
  for (let r = 0; r < data.body.length; r++) {
    if (data.body[r].length !== st.bodyRows[r].length) return false;
  }
  return true;
}

function patchTable(tableEl, data) {
  const st = CARD_STATE.get(tableEl);
  if (data.heads) for (let i = 0; i < data.heads.length; i++) setTextIfChanged(st.headCells[i], data.heads[i]);
  for (let r = 0; r < data.body.length; r++) {
    for (let c = 0; c < data.body[r].length; c++) {
      const td = st.bodyRows[r][c], cell = data.body[r][c];
      const cls = cell.num ? "num" : "";
      if (td.className !== cls) td.className = cls;
      setTextIfChanged(td, cell.text);
    }
  }
}

function parsePoints(points) {
  return points.map((p) => {
    const m = /^(.*): (\S+) (.*)$/.exec(p.text || "") || [];
    return { label: m[1] || p.text, value: m[2] || "", unit: m[3] || "", bar: Number(p.attrs["data-bar"]) };
  });
}

function chartView(points) {
  const parsed = parsePoints(points);
  if (parsed.length <= 4) {
    const items = parsed.map((p) => {
      const valEl = h("b", null, p.value === "null" ? "Unknown" : p.value);
      const lblEl = h("span", null, p.label + " - " + p.unit);
      return { el: h("div", { class: "metric-card" }, valEl, lblEl), valEl, lblEl };
    });
    return { el: h("div", { class: "metric-cards" }, items.map((x) => x.el)), mode: "cards", count: parsed.length, items };
  }
  const items = parsed.map((p) => {
    const fillEl = h("i");
    if (Number.isFinite(p.bar)) fillEl.style.width = Math.max(0, Math.min(100, p.bar * 5)) + "%";
    const textEl = h("span", null, p.label + ": " + p.value + " " + p.unit);
    return { el: h("li", null, textEl, h("span", { class: "bar" }, fillEl)), textEl, fillEl };
  });
  return { el: h("ul", { class: "chart" }, items.map((x) => x.el)), mode: "bars", count: parsed.length, items };
}

function inertAction(label, note) {
  const btn = h("button", { type: "button", class: "btn", "aria-describedby": null }, label);
  btn.addEventListener("click", () => {
    note.textContent = "\"" + btn.textContent + "\" is an effectful S1 action: only the host's approval sheet (S0) can run it. Nothing was dispatched.";
  });
  return btn;
}

function splitWidgetNode(node) {
  const type = (node.attrs && node.attrs["data-type"]) || "";
  const seq = [], points = [], controls = [], actions = [];
  for (const k of node.children || []) {
    if (k.tag === "h2") seq.push({ kind: "h2", text: k.text || "" });
    else if (k.tag === "table") seq.push({ kind: "table", node: k, data: parseTableData(k) });
    else if (k.tag === "li") points.push(k);
    else if (k.tag === "p") seq.push({ kind: "p", text: unquote(k.text) });
    else if (k.tag === "blockquote") seq.push({ kind: "blockquote", text: unquote(k.text) });
    else if (k.tag === "figure") seq.push({ kind: "figure", node: k });
    else if (k.tag === "output") controls.push({ label: (k.aria && k.aria.label) || "", text: unquote(k.text) });
    else if (k.tag === "button" && type === "CitationCard") seq.push({ kind: "cite", text: "Source: " + k.text });
    else if (k.tag === "button") actions.push(k.text);
  }
  return { type, seq, points, controls, actions };
}

function widgetView(node) {
  const { type, seq, points, controls, actions } = splitWidgetNode(node);
  const card = h("article", { class: "widget", "data-type": type, "aria-label": "S1 widget " + type });
  const note = h("p", { class: "note", role: "status" });
  const parts = [];
  for (const item of seq) {
    let el = null;
    if (item.kind === "h2") el = h("h4", { class: "widget-title" }, item.text);
    else if (item.kind === "table") el = tableView(item.node);
    else if (item.kind === "p") el = h("p", null, item.text);
    else if (item.kind === "blockquote") el = h("blockquote", null, item.text);
    else if (item.kind === "cite") el = h("p", { class: "mono" }, item.text);
    else if (item.kind === "figure") {
      const k = item.node;
      el = h("figure", { "aria-label": k.aria.label || "media preview" },
        h("span", null, "Media preview: " + (k.aria.label || "")),
        kidsOf(k, "figcaption").map((c) => h("figcaption", null, unquote(c.text))));
    }
    if (el) { card.append(el); parts.push({ kind: item.kind, el }); }
  }
  let pointState = { mode: "none", count: 0, items: [] };
  if (points.length) {
    pointState = chartView(points);
    card.append(pointState.el);
  }
  const controlEls = controls.map((c) => {
    const lblEl = h("span", null, c.label);
    const outEl = h("output", null, c.text);
    return { el: h("div", { class: "control" }, lblEl, outEl), lblEl, outEl };
  });
  if (controlEls.length) card.append(h("div", { class: "controls" }, controlEls.map((c) => c.el)));
  const actionBtns = actions.map((a) => inertAction(a, note));
  if (actionBtns.length) card.append(h("div", { class: "widget-actions" }, actionBtns));
  card.append(note);
  CARD_STATE.set(card, { type, parts, pointState, controlEls, actionBtns });
  return card;
}

function canPatchWidgetCard(card, node) {
  const st = CARD_STATE.get(card);
  if (!st) return false;
  const sp = splitWidgetNode(node);
  if (sp.type !== st.type || sp.seq.length !== st.parts.length) return false;
  if (sp.controls.length !== st.controlEls.length || sp.actions.length !== st.actionBtns.length) return false;
  const ptMode = sp.points.length === 0 ? "none" : (sp.points.length <= 4 ? "cards" : "bars");
  if (sp.points.length !== st.pointState.count || ptMode !== st.pointState.mode) return false;
  for (let i = 0; i < sp.seq.length; i++) {
    const kind = sp.seq[i].kind;
    if (kind !== st.parts[i].kind || kind === "figure") return false;
    if (kind === "table" && !canPatchTable(st.parts[i].el, sp.seq[i].data)) return false;
  }
  return sp;
}

function patchWidgetCard(card, sp) {
  const st = CARD_STATE.get(card);
  for (let i = 0; i < sp.seq.length; i++) {
    const item = sp.seq[i], part = st.parts[i];
    if (item.kind === "table") patchTable(part.el, item.data);
    else setTextIfChanged(part.el, item.text);
  }
  if (sp.points.length) {
    const parsed = parsePoints(sp.points);
    if (st.pointState.mode === "cards") {
      for (let i = 0; i < parsed.length; i++) {
        const p = parsed[i], it = st.pointState.items[i];
        setTextIfChanged(it.valEl, p.value === "null" ? "Unknown" : p.value);
        setTextIfChanged(it.lblEl, p.label + " - " + p.unit);
      }
    } else {
      for (let i = 0; i < parsed.length; i++) {
        const p = parsed[i], it = st.pointState.items[i];
        setTextIfChanged(it.textEl, p.label + ": " + p.value + " " + p.unit);
        const w = Number.isFinite(p.bar) ? Math.max(0, Math.min(100, p.bar * 5)) + "%" : "";
        if (it.fillEl.style && it.fillEl.style.width !== w) it.fillEl.style.width = w;
      }
    }
  }
  for (let i = 0; i < sp.controls.length; i++) {
    setTextIfChanged(st.controlEls[i].lblEl, sp.controls[i].label);
    setTextIfChanged(st.controlEls[i].outEl, sp.controls[i].text);
  }
  for (let i = 0; i < sp.actions.length; i++) setTextIfChanged(st.actionBtns[i], sp.actions[i]);
}

function validRegion(r) {
  return Array.isArray(r) && r.length === 4 && r.every(Number.isFinite) && r[2] > 0 && r[3] > 0;
}

function rectOverlaps(a, b) {
  return Array.isArray(a) && Array.isArray(b) && a.length === 4 && b.length === 4 &&
    a[0] < b[0] + b[2] && b[0] < a[0] + a[2] && a[1] < b[1] + b[3] && b[1] < a[1] + a[3];
}

function drawCommand(ctx, c) {
  const col = HEX.test(c.color) ? c.color : "#808080";
  const [x, y, w, hh] = c.rect;
  ctx.save();
  ctx.beginPath();
  ctx.rect(c.scissor[0], c.scissor[1], c.scissor[2], c.scissor[3]);
  ctx.clip();
  ctx.fillStyle = col;
  ctx.strokeStyle = col;
  if (c.kind === "fill_rect") ctx.fillRect(x, y, w, hh);
  else if (c.kind === "stroke_rect") { ctx.lineWidth = c.line || 1; ctx.strokeRect(x + 0.5, y + 0.5, w - 1, hh - 1); }
  else if (c.kind === "text_run") {
    ctx.font = (c.size | 0) + "px ui-monospace, Menlo, Consolas, monospace";
    ctx.textBaseline = "middle";
    ctx.fillText(String(c.text), x, y + hh / 2, w);
  } else if (c.kind === "bar_series") for (const b of c.bars || []) ctx.fillRect(b[0], b[1], b[2], b[3]);
  else if (c.kind === "diff_row") {
    ctx.fillRect(x, y, c.added_w, hh);
    ctx.fillStyle = HEX.test(c.alt_color) ? c.alt_color : col;
    ctx.fillRect(x + c.added_w, y, w - c.added_w, hh);
  }
  ctx.restore();
}

export function paintPlan(plan, canvas, patch) {
  const vp = plan.viewport || {};
  const scale = (vp.dpr_milli || 1000) / 1000;
  const cmds = Array.isArray(plan.commands) ? plan.commands : [];
  let maxY = 0;
  for (const c of cmds) if (c.layer !== "chrome" && Array.isArray(c.rect)) maxY = Math.max(maxY, c.rect[1] + c.rect[3]);
  const targetW = Math.max(1, vp.width | 0);
  const targetH = Math.max(24, Math.min(vp.height | 0, Math.ceil(maxY + 8 * scale)));
  const canPatch = Boolean(
    patch && patch.full === false && Array.isArray(patch.regions) && patch.regions.every(validRegion) &&
    typeof plan.digest === "string" && patch.curr_digest === plan.digest &&
    typeof patch.prev_digest === "string" && patch.prev_digest.length > 0 &&
    canvas.dataset && canvas.dataset.planDigest === patch.prev_digest &&
    canvas.width === targetW && canvas.height === targetH
  );
  if (!canPatch) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  const ctx = canvas.getContext("2d");
  if (!ctx) return { mode: "none", drawn: 0 };
  let drawn = 0;
  if (canPatch) {
    for (const r of patch.regions) {
      ctx.save();
      ctx.beginPath();
      ctx.rect(r[0], r[1], r[2], r[3]);
      ctx.clip();
      for (const c of cmds) {
        if (!rectOverlaps(c.rect, r)) continue;
        drawCommand(ctx, c);
        drawn++;
      }
      ctx.restore();
    }
    const mode = patch.regions.length ? "patch" : "noop";
    if (canvas.dataset) {
      if (typeof plan.digest === "string") canvas.dataset.planDigest = plan.digest;
      canvas.dataset.paintMode = mode;
    }
    return { mode, drawn, regions: patch.regions.length };
  }
  for (const c of cmds) {
    drawCommand(ctx, c);
    drawn++;
  }
  if (canvas.dataset) {
    if (typeof plan.digest === "string") canvas.dataset.planDigest = plan.digest;
    canvas.dataset.paintMode = "full";
  }
  return { mode: "full", drawn, regions: 1 };
}

function planSummaryText(plan) {
  return (plan.counts ? plan.counts.commands : 0) + " cmds - " + plan.estimated_ops + " ops - " +
    (plan.fits_120hz_budget ? "fits 120 Hz" : "over 120 Hz budget");
}

function buildFoot(doc, plan, patch) {
  const sVer = h("span", null, "S1 " + doc.version);
  const sDoc = h("span", null, "doc " + String(doc.digest || "").slice(0, 12));
  const sPlan = h("span", null, "plan " + String(plan.digest || "").slice(0, 12));
  const sTarget = h("span", null, plan.target || "");
  const patchLabel = patch ? (patch.full ? "patch full" : "patch " + (patch.region_count | 0) + " dirty") : "";
  const sPatch = h("span", { hidden: !patchLabel }, patchLabel);
  sPatch.hidden = !patchLabel;
  const el = h("div", { class: "widget-foot" }, sVer, sDoc, sPlan, sTarget, sPatch);
  return { el, sVer, sDoc, sPlan, sTarget, sPatch };
}

function patchFoot(foot, doc, plan, patch) {
  setTextIfChanged(foot.sVer, "S1 " + doc.version);
  setTextIfChanged(foot.sDoc, "doc " + String(doc.digest || "").slice(0, 12));
  setTextIfChanged(foot.sPlan, "plan " + String(plan.digest || "").slice(0, 12));
  setTextIfChanged(foot.sTarget, plan.target || "");
  const patchLabel = patch ? (patch.full ? "patch full" : "patch " + (patch.region_count | 0) + " dirty") : "";
  setTextIfChanged(foot.sPatch, patchLabel);
  const hide = !patchLabel;
  if (foot.sPatch.hidden !== hide) {
    if (hide) foot.sPatch.setAttribute("hidden", "");
    else if (typeof foot.sPatch.removeAttribute === "function") foot.sPatch.removeAttribute("hidden");
    foot.sPatch.hidden = hide;
  }
}

function tryUpdateWidgetSetInPlace(prevSet, docs) {
  const prevSlots = prevSet ? SLOT_STATE.get(prevSet) : null;
  if (!prevSet || !prevSlots || prevSet.isConnected === false || docs.length === 0 || docs.length !== prevSlots.length) {
    return false;
  }
  for (let i = 0; i < docs.length; i++) if (!docs[i] || docs[i].code !== "ok") return false;
  const canDomMutate = typeof prevSet.insertBefore === "function" && typeof prevSet.removeChild === "function";
  const slotPlans = new Array(docs.length);
  for (let idx = 0; idx < docs.length; idx++) {
    const slot = prevSlots[idx];
    if (canDomMutate && (slot.details.parentNode !== prevSet || !slot.canvas.parentNode)) return false;
    const sections = (docs[idx].nodes || []).filter((n) => n && n.tag === "section");
    let matched = sections.length === slot.cards.length ? new Array(sections.length) : null;
    if (matched) {
      for (let i = 0; i < sections.length; i++) {
        const sp = canPatchWidgetCard(slot.cards[i], sections[i]);
        if (!sp) { matched = null; break; }
        matched[i] = sp;
      }
    }
    if (!matched && !canDomMutate) return false;
    slotPlans[idx] = { sections, matched };
  }
  for (let idx = 0; idx < docs.length; idx++) {
    const doc = docs[idx], slot = prevSlots[idx], spPlan = slotPlans[idx];
    if (spPlan.matched) {
      for (let i = 0; i < spPlan.matched.length; i++) patchWidgetCard(slot.cards[i], spPlan.matched[i]);
    } else {
      for (const oldCard of slot.cards) if (oldCard.parentNode === prevSet) prevSet.removeChild(oldCard);
      const nextCards = spPlan.sections.map((n) => widgetView(n));
      for (const card of nextCards) prevSet.insertBefore(card, slot.details);
      slot.cards = nextCards;
    }
    const plan = doc.plan || {}, patch = doc.render_patch || null;
    const label = "Render plan preview of " + (doc.widgets || []).length + " S1 widgets";
    if (slot.canvas.getAttribute("aria-label") !== label) slot.canvas.setAttribute("aria-label", label);
    setTextIfChanged(slot.summaryStats, planSummaryText(plan));
    slot.state.plan = plan;
    slot.state.patch = patch;
    if (slot.details.open) {
      slot.state.painted = true;
      paintPlan(plan, slot.canvas, patch);
    } else {
      slot.state.painted = false;
    }
    patchFoot(slot.foot, doc, plan, patch);
  }
  return true;
}

export function widgetSet(compiled, prevSet) {
  const docs = compiled || [];
  if (tryUpdateWidgetSetInPlace(prevSet, docs)) return prevSet;
  const set = h("div", { class: "widget-set" });
  const prevPlans = new Map();
  if (prevSet && typeof prevSet.querySelectorAll === "function") {
    for (const det of prevSet.querySelectorAll("details.plan[data-widget-slot]")) {
      const slot = det.getAttribute("data-widget-slot");
      const cv = typeof det.querySelector === "function" ? det.querySelector("canvas") : null;
      if (slot !== null && cv) prevPlans.set(slot, { canvas: cv, open: Boolean(det.open) });
    }
  }
  const slots = [];
  let allOk = docs.length > 0;
  for (let idx = 0; idx < docs.length; idx++) {
    const doc = docs[idx];
    if (!doc || doc.code !== "ok") {
      allOk = false;
      set.append(h("div", { class: "widget refused", role: "note" },
        h("h4", { class: "widget-title" }, "S1 widget refused"),
        h("p", { class: "mono" }, ((doc && doc.stage) || "admission") + ": " + ((doc && doc.detail) || "refused")),
        h("p", { class: "note" }, "Nothing from this document was drawn.")));
      continue;
    }
    const cards = [];
    for (const node of doc.nodes || []) if (node && node.tag === "section") {
      const card = widgetView(node);
      cards.push(card);
      set.append(card);
    }
    const plan = doc.plan || {};
    const patch = doc.render_patch || null;
    const slotKey = String(idx);
    const prev = prevPlans.get(slotKey) || null;
    const label = "Render plan preview of " + (doc.widgets || []).length + " S1 widgets";
    const canvas = prev ? prev.canvas : h("canvas", { role: "img", "aria-label": label });
    canvas.setAttribute("aria-label", label);
    const isOpen = Boolean(prev && prev.open);
    const summaryStats = h("span", { class: "mono" }, planSummaryText(plan));
    const details = h("details", { class: "card plan", "data-widget-slot": slotKey, open: isOpen },
      h("summary", null, h("span", { class: "card-title" }, "Render plan"), summaryStats),
      h("div", { class: "card-body" }, canvas));
    const state = { plan, patch, painted: false };
    if (isOpen) {
      state.painted = true;
      paintPlan(plan, canvas, patch);
    }
    details.addEventListener("toggle", () => {
      if (details.open && !state.painted) {
        state.painted = true;
        paintPlan(state.plan, canvas, state.patch);
      }
    });
    const foot = buildFoot(doc, plan, patch);
    set.append(details, foot.el);
    slots.push({ cards, details, summaryStats, canvas, foot, state });
  }
  if (allOk) SLOT_STATE.set(set, slots);
  return set;
}

export { $ };
"""
