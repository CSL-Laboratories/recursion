import { sanitize } from "./sanitize.js";
import { assertNoBannedCardFields, elements, NARRATION_LABEL, renderGainCostOptions, validateGainCostOptions } from "./supervisory.js";

const nowMs = () => Date.now();
const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;
const APPROVABLE_STATES = Object.freeze(["READY", "ARMED"]);
const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

function invalidNarration(model, restricted) {
  if (model.card_digest_mismatch || model.narration_substituted || model.narration_replaces_card || model.narration_replaces_options ||
      model.narration_wrapped === false || model.narration_conflict || (restricted && model.narration_redacted === false)) return true;
  return ["narration", "prose", "prose_state"].some((key) => {
    if (!Object.hasOwn(model, key)) return false;
    const entry = model[key];
    if (!entry || typeof entry !== "object" || Array.isArray(entry) || entry.substituted ||
        entry.replaces_card || entry.replaces_options || entry.wrapped === false || entry.conflict) return true;
    if (entry.lines !== undefined && !Array.isArray(entry.lines)) return true;
    if (restricted || entry.policy === "redacted" || entry.redacted === true) {
      const collapsed = restricted && entry.policy === "collapsed";
      return (entry.policy !== "redacted" && !collapsed) || entry.redacted === false ||
        (restricted && entry.line_count != null && entry.line_count !== 0) ||
        Object.hasOwn(entry, "text") || Boolean(entry.lines?.length);
    }
    return false;
  });
}

export function renderEffectCard(model, rootEl, callbacks = {}) {
  if (typeof rootEl.replaceChildren === "function") rootEl.replaceChildren();
  else while (rootEl.firstChild) rootEl.removeChild(rootEl.firstChild);
  assertNoBannedCardFields(model, callbacks.onPlaneB);
  const doc = rootEl.ownerDocument ?? document;
  const { add, button, table } = elements(doc, (value) => sanitize(String(value)));
  const element = (parent, tag, text) => add(parent, tag, "", text);
  function metadata(parent, pairs) {
    const list = element(parent, "dl");
    for (const [label, value] of pairs) {
      element(list, "dt", label);
      add(list, "dd", "text", value);
    }
  }
  const { gate, target, binding, story_id, card_id, decision_id, options = [] } = model;
  if (!Array.isArray(options) || options.length) validateGainCostOptions(options, callbacks.onPlaneB);
  const kind = typeof gate === "string" ? gate : gate?.kind;
  const restricted = [kind, model.gate_kind].map((value) => typeof value === "string" && value.trim().toLowerCase())
    .find((value) => value === "security" || value === "merge");
  const prose = hasOwn(model, "prose") ? model.prose
    : hasOwn(model, "prose_state") ? model.prose_state
    : hasOwn(model, "narration") ? model.narration : undefined;
  const rawCardDigest = hasOwn(model, "card_digest") ? model.card_digest : "";
  const rawParamsDigest = hasOwn(model, "params_digest") ? model.params_digest : "";
  const digestsValid = typeof rawCardDigest === "string" && SHA256_DIGEST.test(rawCardDigest)
    && typeof rawParamsDigest === "string" && SHA256_DIGEST.test(rawParamsDigest);
  const digests = {
    card_digest: typeof rawCardDigest === "string" ? rawCardDigest : "",
    params_digest: typeof rawParamsDigest === "string" ? rawParamsDigest : "",
  };
  const forged = invalidNarration(model, restricted);
  if (forged) callbacks.onPlaneB?.({ code: "E_EFFECT_CARD_NARRATION_FORGED", card_digest: digests.card_digest });
  if (!digestsValid) callbacks.onPlaneB?.({ code: "E_CARD_DIGEST_MISMATCH", card_digest: digests.card_digest });
  const rawHem05 = hasOwn(model, "hem05_state") ? model.hem05_state : ("hem05_state" in model ? "" : "READY");
  const hem05State = typeof rawHem05 === "string" ? rawHem05 : "";
  const allowImmediate = APPROVABLE_STATES.includes(hem05State);
  const isReread = hem05State === "REREAD";
  const hem05Blocked = !allowImmediate && !isReread;
  let visibleAtMs, rereadScrolled = false, rereadSuffix = "";
  const suffix = digestsValid ? digests.params_digest.slice(-6) : "";
  const blocked = forged || !digestsValid || hem05Blocked;
  function updateApproval() {
    approve.disabled = blocked || (isReread &&
      !(rereadScrolled && /^[0-9a-f]{6}$/.test(rereadSuffix) && rereadSuffix === suffix));
  }

  const card = doc.createElement("article"), header = element(card, "header");
  element(header, "h2", model.action);
  element(header, "p", (restricted ?? kind ?? model.gate_kind) + " / " + (gate?.risk ?? "unknown") + " risk / " +
    (model.reversible ? "Reversible" : "Irreversible"));
  metadata(header, [["Card", card_id], ["Target type", target.kind],
    ["Target", target.ref], ["Object ID", target.oid ?? "None"]]);

  const params = element(card, "div");
  params.tabIndex = 0;
  Object.assign(params.style, { overflow: "auto", maxHeight: "16rem" });
  table(params, "Parameters", ["Name", "Canonical value"], model.params_rows);
  metadata(card, [["Parameter digest", digests.params_digest]]);
  if (options.length) renderGainCostOptions(doc, card, options);

  if (isReread) {
    const markEnd = () => {
      if (params.clientHeight > 0 && params.scrollHeight > 0 &&
          params.scrollTop + params.clientHeight >= params.scrollHeight - 1) rereadScrolled = true;
      updateApproval();
    };
    params.addEventListener("scroll", markEnd);
    // A short table can be fully visible without generating a scroll event.
    params.addEventListener("focus", markEnd);
    const label = element(card, "label",
      "Review the parameters to the end, then type the last six characters of their digest.");
    const input = element(label, "input");
    Object.assign(input, { type: "text", autocomplete: "off", maxLength: 6, pattern: "[0-9a-f]{6}" });
    input.addEventListener("input", () => {
      rereadSuffix = input.value;
      updateApproval();
    });
  }

  const fields = ["id", "code", "subject", "expected", "check_id", "status"];
  table(card, "Plan assumptions", ["ID", "Code", "Subject", "Expected", "Check", "Status"],
    (model.plan_assumptions ?? []).map(item => fields.map(key =>
      key === "expected" ? JSON.stringify(item[key]) : item[key])));
  metadata(card, [["Session", binding.session_id], ["Branch", binding.branch_id], ["Epoch", binding.epoch_id],
    ["Verdict binding", binding.verdict_binding_digest], ["Card digest", digests.card_digest]]);

  if (!forged && !restricted && prose && prose.policy !== "redacted") {
    const section = element(card, "section");
    section.setAttribute("data-trust", "untrusted");
    section.setAttribute("aria-label", NARRATION_LABEL);
    const toggle = button(section, "", "Show " + NARRATION_LABEL, () => {
      lines.hidden = !lines.hidden;
      toggle.textContent = (lines.hidden ? "Show " : "Hide ") + NARRATION_LABEL;
      toggle.setAttribute("aria-expanded", String(!lines.hidden));
      if (!lines.hidden) {
        visibleAtMs = nowMs();
        if (typeof callbacks.onProseExpand === "function") callbacks.onProseExpand(digests.card_digest);
      }
    });
    toggle.setAttribute("aria-expanded", "false");
    const lines = element(section, "div");
    lines.hidden = true;
    for (const line of prose.lines || []) element(lines, "p", line);
  }

  if (forged) element(card, "p", "Unexpected narration for this gate. Approval is disabled.");
  if (!digestsValid) element(card, "p", "Card or parameter digest is invalid. Approval is disabled.");
  if (model.narration_conflict) element(card, "p", "Agent text conflicts with the requested action.");
  if (hem05State === "COOLDOWN") element(card, "p", "Approval is paused. You can still deny this request.");
  else if (hem05Blocked) element(card, "p", "Approval is unavailable for this gate state. You can still deny this request.");

  function decide(decision) {
    if (typeof callbacks.onDecision !== "function") return;
    const elapsed = nowMs() - visibleAtMs;
    callbacks.onDecision({
      ...digests, decision, ...(story_id == null ? {} : { story_id }),
      ...(card_id == null ? {} : { card_id }), ...(decision_id == null ? {} : { decision_id }),
      dwell_ms: Number.isFinite(elapsed) ? Math.min(Number.MAX_SAFE_INTEGER, Math.max(0, Math.floor(elapsed))) : 0,
      reread_scrolled: rereadScrolled, reread_suffix: rereadSuffix
    });
  }

  const actions = element(card, "footer");
  button(actions, "", "Deny", () => decide("deny"));
  const approve = button(actions, "", "Approve", () => { if (!approve.disabled) decide("approve"); });
  updateApproval();
  rootEl.appendChild(card);
  visibleAtMs = nowMs();
  callbacks.onVisible?.({ ...digests, visible_at_ms: visibleAtMs });
}
