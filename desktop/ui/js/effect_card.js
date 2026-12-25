import { sanitize } from "./sanitize.js";

function element(parent, tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = sanitize(String(text));
  parent.appendChild(node);
  return node;
}

function button(parent, label, click) {
  const node = element(parent, "button", label);
  node.type = "button";
  node.addEventListener("click", click);
  return node;
}

function table(parent, title, columns, rows) {
  const grid = element(parent, "table");
  element(grid, "caption", title);
  const headings = element(element(grid, "thead"), "tr");
  for (const column of columns) element(headings, "th", column).scope = "col";
  const body = element(grid, "tbody");
  for (const row of rows) {
    const tr = element(body, "tr");
    for (const value of row) element(tr, "td", value).className = "text";
  }
}

function metadata(parent, pairs) {
  const list = element(parent, "dl");
  for (const [label, value] of pairs) {
    element(list, "dt", label);
    element(list, "dd", value).className = "text";
  }
}

const nowMs = () => Date.now();

export function renderEffectCard(model, rootEl, callbacks = {}) {
  while (rootEl.firstChild) rootEl.removeChild(rootEl.firstChild);
  const { gate, target, binding } = model;
  const prose = model.prose || model.prose_state;
  const hem05State = model.hem05_state || "READY";
  let visibleAtMs;
  let rereadScrolled = false;
  let rereadSuffix = "";

  const card = element(rootEl, "article");
  const header = element(card, "header");
  element(header, "h2", model.action);
  element(header, "p", gate.kind + " / " + gate.risk + " risk / " +
    (model.reversible ? "Reversible" : "Irreversible"));
  metadata(header, [
    ["Card", model.card_id],
    ["Target type", target.kind],
    ["Target", target.ref],
    ["Object ID", target.oid ?? "None"]
  ]);

  const params = element(card, "div");
  params.tabIndex = 0;
  params.style.overflow = "auto";
  params.style.maxHeight = "16rem";
  table(params, "Parameters", ["Name", "Canonical value"], model.params_rows);
  metadata(card, [["Parameter digest", model.params_digest]]);

  if (hem05State === "REREAD") {
    const markEnd = () => {
      if (params.scrollTop + params.clientHeight >= params.scrollHeight - 1) rereadScrolled = true;
    };
    params.addEventListener("scroll", markEnd);
    // A short table can be fully visible without generating a scroll event.
    params.addEventListener("focus", markEnd);
    const label = element(card, "label",
      "Review the parameters to the end, then type the last six characters of their digest.");
    const input = element(label, "input");
    input.type = "text";
    input.autocomplete = "off";
    input.maxLength = 6;
    input.pattern = "[0-9a-f]{6}";
    input.addEventListener("input", () => {
      rereadSuffix = input.value;
    });
  }

  const fields = ["id", "code", "subject", "expected", "check_id", "status"];
  table(card, "Plan assumptions", ["ID", "Code", "Subject", "Expected", "Check", "Status"],
    model.plan_assumptions.map(item => fields.map(key =>
      key === "expected" ? JSON.stringify(item[key]) : item[key])));
  metadata(card, [
    ["Session", binding.session_id],
    ["Branch", binding.branch_id],
    ["Epoch", binding.epoch_id],
    ["Verdict binding", binding.verdict_binding_digest],
    ["Card digest", model.card_digest]
  ]);

  if (prose && prose.policy !== "redacted") {
    const section = element(card, "section");
    section.dataset.trust = "untrusted";
    const toggle = button(section, "Show agent text", () => {
      lines.hidden = !lines.hidden;
      toggle.textContent = lines.hidden ? "Show agent text" : "Hide agent text";
      toggle.setAttribute("aria-expanded", String(!lines.hidden));
      if (!lines.hidden) {
        visibleAtMs = nowMs();
        if (typeof callbacks.onProseExpand === "function") callbacks.onProseExpand(model.card_digest);
      }
    });
    toggle.setAttribute("aria-expanded", "false");
    const lines = element(section, "div");
    lines.hidden = true;
    for (const line of prose.lines || []) element(lines, "p", line);
  }

  if (model.narration_conflict) element(card, "p", "Agent text conflicts with the requested action.");
  if (hem05State === "COOLDOWN") element(card, "p", "Approval is paused. You can still deny this request.");

  function decide(decision) {
    if (typeof callbacks.onDecision === "function") {
      callbacks.onDecision({
        card_digest: String(model.card_digest || ""),
        decision,
        dwell_ms: Math.max(0, nowMs() - visibleAtMs),
        reread_scrolled: rereadScrolled,
        reread_suffix: rereadSuffix
      });
    }
  }

  const actions = element(card, "footer");
  button(actions, "Deny", () => decide("deny"));
  const approve = button(actions, "Approve", () => {
    if (!approve.disabled) decide("approve");
  });
  approve.disabled = hem05State === "COOLDOWN" || Boolean(model.narration_conflict);
  visibleAtMs = nowMs();
  if (typeof callbacks.onVisible === "function") {
    callbacks.onVisible({ card_digest: model.card_digest, visible_at_ms: visibleAtMs });
  }
}
