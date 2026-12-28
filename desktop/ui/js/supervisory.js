import { field } from "./sanitize.js";

export const RUNG_NAMES = Object.freeze(["R1_chat", "R2_exception_feed", "R3_semantic_zoom", "R4_mission_board"]);
export const RING_SPECS = Object.freeze({
  needs_you: Object.freeze({ color: "#d94800", glyph: "!", label: "Needs you", cls: "ring--needs-you" }),
  eureka: Object.freeze({ color: "#e0a100", glyph: "", label: "Breakthrough", cls: "ring--eureka" }),
  unseen: Object.freeze({ color: "#3f74ab", glyph: "", label: "New", cls: "ring--unseen" }),
  seen: Object.freeze({ color: "#dedae2", glyph: "", label: "Seen", cls: "ring--seen" }),
});
export const HELPERS_CAPTION = "Helpers post here. I read between steps, so nobody interrupts me.";
export const GAIN_COST_KINDS = Object.freeze(["files_touched", "tests_delta", "contract_clauses_satisfied",
  "contract_clauses_violated", "blast_radius_paths", "reverts_option_ids"]);
export const NARRATION_LABEL = "agent narration (unverified)";
export const BANNED_AFFORDANCE_KEYS = Object.freeze(["whatif", "heatmap", "logprob", "logprobs"]);

export const calmHeaderText = (n) => n === 0 ? "Nothing needs you" : n === 1 ? "One thing needs you" : `${n} things need you`;

const storyId = (story) => story.id ?? story.story_id;
const project = (story) => story.project_id ?? storyId(story);
const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const MAX_RENDERED_STORIES = 200;
const MAX_NOTE_CHARS = 4096;

function clampNote(value) {
  const text = typeof value === "string" ? value : "";
  if (text.length <= MAX_NOTE_CHARS) return text;
  const code = text.charCodeAt(MAX_NOTE_CHARS - 1);
  return text.slice(0, code >= 0xd800 && code <= 0xdbff ? MAX_NOTE_CHARS - 1 : MAX_NOTE_CHARS);
}

function remember(map, key, value, limit) {
  map.set(key, value);
  while (map.size > limit) map.delete(map.keys().next().value);
}

function openDecision(story) {
  const ref = story.blocking_decision_ref, closed = ["closed", "resolved", "answered"];
  if (story.decision_open === false || closed.includes(story.decision_state)) return false;
  if (typeof ref === "string") return Boolean(ref.trim());
  return ref && typeof ref === "object" && Object.keys(ref).length && ref.open !== false &&
    !ref.resolved && !closed.includes(ref.state ?? ref.status);
}

function ringOf(story) {
  const ring = story.ring_state ?? story.ring ?? story.kind ?? story.state;
  if (typeof ring === "string" && Object.hasOwn(RING_SPECS, ring)) return ring;
  if (openDecision(story)) return "needs_you";
  if (story.eureka) return "eureka";
  return story.unread || story.seen === false ? "unseen" : "seen";
}

const unreadBreakthrough = (s, ring) => ring === "eureka" && !s.read && !s.seen && s.unread !== false;

function jumpRank(story) {
  const ring = ringOf(story);
  if (ring === "needs_you" && openDecision(story)) return 0;
  if (unreadBreakthrough(story, ring)) return 1;
  return ring === "unseen" ? 2 : Infinity;
}

function openedStory(story) {
  const ring = ringOf(story);
  if (story.kind === "digest" || (ring !== "unseen" && !unreadBreakthrough(story, ring))) return story;
  return { ...story, read: true, ring_state: ring === "unseen" ? "seen" : ring };
}

export function firstJumpStory(stories) {
  let first = null, best = Infinity;
  for (const story of stories) {
    const rank = jumpRank(story);
    if (rank === Infinity || rank > best) continue;
    const time = (story.created_at_ms ?? 0) - (first?.created_at_ms ?? 0);
    if (rank < best || time < 0 || (!time && storyId(story) < storyId(first))) [first, best] = [story, rank];
  }
  return first;
}

function refuse(code, onPlaneB) { onPlaneB?.({ code }); throw Object.assign(new Error(code), { code }); }

export function assertNoBannedCardFields(payload, onPlaneB, options = false) {
  const pending = [payload], checked = new WeakSet();
  while (pending.length) {
    const item = pending.pop();
    if (typeof item === "string" && BANNED_AFFORDANCE_KEYS.some((key) => item.toLowerCase().includes(key)))
      refuse("E_CARD_BANNED_AFFORDANCE", onPlaneB);
    if (!item || typeof item !== "object" || checked.has(item)) continue;
    checked.add(item);
    for (const key of Object.keys(item)) {
      if (options && /narration|prose/i.test(key)) refuse("E_EFFECT_CARD_NARRATION_FORGED", onPlaneB);
      pending.push(key, item[key]);
    }
  }
}

const nonempty = (s) => typeof s === "string" && s.trim();
const shape = (obj, ...keys) => isRecord(obj) && Object.keys(obj).length === keys.length && keys.every((k) => Object.hasOwn(obj, k));
const validGainCostValue = (v) => (typeof v === "number" && Number.isFinite(v)) || typeof v === "boolean" ||
  Boolean(nonempty(v)) || (Array.isArray(v) && v.length > 0 && v.length <= 64 && Array.from(v).every(nonempty));

export function validateGainCostOptions(options, onPlaneB) {
  assertNoBannedCardFields(options, onPlaneB, true);
  const row = (r) => shape(r, "kind", "value", "source_event_id") && GAIN_COST_KINDS.includes(r.kind) &&
    validGainCostValue(r.value) && nonempty(r.source_event_id);
  const side = (rows) => Array.isArray(rows) && Array.from(rows).every(row);
  const valid = (o) => shape(o, "option_id", "params_digest", "gain", "cost") && nonempty(o.option_id) &&
    nonempty(o.params_digest) && side(o.gain) && side(o.cost);
  if (!Array.isArray(options) || options.length < 2 || options.length > 4 || !Array.from(options).every(valid))
    refuse("E_CARD_UNSOURCED_FIELD", onPlaneB);
  return options;
}

// Share the projection and keep arbitrary option metadata out of trusted lines.
function* optionRows(options) {
  for (const { option_id: id, params_digest, gain, cost } of options) {
    yield [id, "Parameters", "params_digest", params_digest, ""];
    for (const [side, rows] of [["Gain", gain], ["Cost", cost]])
      for (const row of rows)
        yield [id, side, row.kind, Array.isArray(row.value) ? JSON.stringify(row.value) : row.value, row.source_event_id];
  }
}

export function effectCardToApprovalLines(model, options = []) {
  assertNoBannedCardFields(model);
  if (Array.isArray(options) && !options.length && model.options !== undefined) options = model.options;
  if (!Array.isArray(options) || options.length) validateGainCostOptions(options);
  const lines = [], line = (...parts) => lines.push({ text: parts.map(field).join(" "), trust: "trusted" });
  line("Action", model.action);
  line("Target", model.target.kind, model.target.ref, model.target.oid ?? "");
  for (const [key, value] of model.params_rows) line("Parameter", key, value);
  for (const row of optionRows(options)) line("Option", ...row);
  for (const item of model.plan_assumptions ?? [])
    line("Assumption", item.id, item.code, item.subject, JSON.stringify(item.expected), item.check_id, item.status);
  line("Parameter digest", model.params_digest);
  return lines;
}

export function elements(doc, format = field) {
  function add(parent, tag, cls, text) {
    const node = doc.createElement(tag);
    if (cls) node.setAttribute("class", cls);
    if (text !== undefined) node.textContent = format(text);
    return parent.appendChild(node);
  }
  function button(parent, cls, label, click, focusKey) {
    const node = attrs(add(parent, "button", cls, label), { type: "button" });
    if (focusKey) node.setAttribute("data-focus-key", focusKey);
    node.addEventListener("click", click);
    return node;
  }
  function table(parent, title, columns, rows, cls) {
    const grid = add(parent, "table", cls);
    add(grid, "caption", "", title);
    const head = add(add(grid, "thead"), "tr");
    for (const label of columns) add(head, "th", "", label).setAttribute("scope", "col");
    const body = add(grid, "tbody");
    for (const row of rows) {
      const tr = add(body, "tr");
      for (const cell of row) add(tr, "td", "text", cell);
    }
    return grid;
  }
  return { add, button, table };
}

export function renderGainCostOptions(doc, parent, options) {
  const columns = ["Option", "Gain / Cost", "Kind", "Value", "Source event"];
  return elements(doc).table(parent, "Gain / Cost", columns, optionRows(validateGainCostOptions(options)), "gain-cost");
}

const bannerId = (banner) => banner.id ?? banner.banner_id ?? banner.story_id;
const bannerStoryId = (entry) => entry.story_id ?? bannerId(entry);

export function createQuietWindowScheduler({ burst = 2, ratePerHr = 6, onPlaneB = null } = {}) {
  if (typeof burst !== "number" || !Number.isFinite(burst) || burst < 0 ||
      typeof ratePerHr !== "number" || !Number.isFinite(ratePerHr) || ratePerHr < 0)
    refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
  const queue = new Map(), digests = new Map(), displayed = new Map();
  let tokens = burst, last = null, headerNeedsYou = [];
  const isBusy = (uiState = {}) => Boolean(uiState.sheet_open || uiState.typing || uiState.story_held ||
    uiState.inspecting_card || uiState.scrolled_in_diff);

  function refill(nowMs) {
    if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
    const prev = last ?? nowMs;
    const elapsed = nowMs > prev ? nowMs - prev : 0;
    const gained = ratePerHr === 0 ? 0 : (elapsed / 3600000) * ratePerHr;
    const next = Math.min(burst, tokens + gained);
    if (!Number.isFinite(elapsed) || !Number.isFinite(gained) || !Number.isFinite(next))
      refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
    tokens = next;
    last = nowMs > prev ? nowMs : prev;
  }

  function show(banner) {
    tokens -= 1;
    remember(displayed, bannerId(banner), { state: "SHOWN", banner }, 64);
    return { state: "SHOWN", banner };
  }

  function enqueue(banner, uiState = {}, nowMs = Date.now()) {
    if (!isRecord(banner) || !isRecord(uiState) || typeof nowMs !== "number" || !Number.isFinite(nowMs))
      refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
    const id = bannerId(banner);
    if (!nonempty(id)) refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
    const hasProject = Boolean(nonempty(banner.project_id));
    const projectLabel = hasProject ? banner.project_id : id;
    const key = hasProject ? `p:${banner.project_id}` : `i:${id}`;
    refill(nowMs);
    const busy = isBusy(uiState);
    if (!busy && tokens >= 1) return show(banner);
    if (ringOf(banner) === "needs_you" || banner.needs_you || banner.blocking) {
      if (headerNeedsYou.push(banner) > 256) headerNeedsYou.shift();
      return { state: "HEADER_COUNT", banner };
    }
    if (busy) {
      const prior = queue.get(key);
      remember(queue, key, prior ? { ...prior, count: prior.count + 1 } : { ...banner, count: 1 }, 256);
      refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
    }
    const digestId = hasProject ? `digest-p:${banner.project_id}` : `digest-i:${id}`;
    const digest = digests.get(key) ?? { id: digestId, kind: "digest", project_id: projectLabel, ring_state: "unseen",
      created_at_ms: nowMs, archetype: "digest_list", count: 0, body: { items: [] } };
    digest.count += 1;
    const { items } = digest.body;
    items.push({ event_id: banner.event_id ?? id, label: banner.title ?? banner.text ?? banner.message ?? projectLabel });
    if (items.length > 7) items.splice(0, items.length - 7);
    remember(digests, key, digest, 256);
    refuse("E_UX_ALARM_BUDGET", onPlaneB);
  }

  function flush(uiState = {}, nowMs = Date.now()) {
    if (!isRecord(uiState) || typeof nowMs !== "number" || !Number.isFinite(nowMs))
      refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
    if (isBusy(uiState) || !queue.size) return;
    refill(nowMs);
    for (const [key, banner] of queue) {
      if (tokens < 1) break;
      queue.delete(key); show(banner);
    }
  }

  function reconcile(stories) {
    if (!headerNeedsYou.length || !Array.isArray(stories)) return;
    const settled = new Set();
    for (const s of stories) if (isRecord(s) && jumpRank(s) !== 0) settled.add(storyId(s));
    headerNeedsYou = headerNeedsYou.filter((entry) => !settled.has(bannerStoryId(entry)));
  }

  function transition(id, state) {
    const item = displayed.get(id);
    if (!item || (item.state !== "SHOWN" && state !== "DISMISSED")) return null;
    item.state = state;
    if (state === "DISMISSED") displayed.delete(id);
    return { ...item };
  }

  return Object.freeze({ isBusy, enqueue, flush, reconcile,
    expand: (id) => transition(id, "EXPANDED"), dismiss: (id) => transition(id, "DISMISSED"),
    state: () => structuredClone({ tokens, queue: [...queue.values()], headerNeedsYou,
      digestStories: [...digests.values()], banners: [...displayed.values()] }) });
}

export function createSupervisoryState(initial = {}) {
  const telemetry = isRecord(initial.rung) ? initial.rung : initial, source = initial.localAnnotations;
  const localAnnotations = new Map((source instanceof Map ? [...source] : Object.entries(source ?? {}))
    .slice(-1024).map(([k, v]) => [k, clampNote(v)]));
  const rung = RUNG_NAMES.includes(telemetry.rung) ? telemetry.rung : RUNG_NAMES[0];
  return { rung, telemetryRung: telemetry.telemetryRung ?? rung, pinned: telemetry.pinned ?? false,
    n_agents: telemetry.n_agents ?? 0, alarm_rate_per_hr: telemetry.alarm_rate_per_hr ?? 0,
    stories: initial.stories ?? [], helpers: initial.helpers ?? [], banners: initial.banners ?? [],
    activeStoryId: initial.activeStoryId ?? null, paused: initial.paused ?? false, reducedMotion: initial.reducedMotion ?? false,
    uiState: { ...initial.uiState }, localAnnotations, readIds: new Set(), scheduled: new WeakSet(),
    scheduler: initial.scheduler ?? createQuietWindowScheduler({ onPlaneB: initial.onPlaneB }) };
}

function scheduleBanners(state) {
  const { scheduler, uiState } = state;
  for (const banner of Array.isArray(state.banners) ? state.banners : []) {
    if (!isRecord(banner) || state.scheduled.has(banner)) continue;
    try { scheduler.enqueue(banner, uiState); } catch (err) {
      if (err.code !== "E_BANNER_QUIET_WINDOW" && err.code !== "E_UX_ALARM_BUDGET") throw err;
    }
    state.scheduled.add(banner);
  }
  scheduler.flush(uiState);
  scheduler.reconcile?.(state.stories);
  return scheduler.state();
}

const SVG_NS = ["ht", "tp", "://www.w3.org/2000/svg"].join("");
function attrs(node, values) {
  for (const [key, value] of Object.entries(values)) node.setAttribute(key, String(value));
  return node;
}

function renderHelpers(doc, strip, helpers) {
  strip.replaceChildren();
  const { add } = elements(doc), visible = Array.isArray(helpers) ? helpers.slice(0, 8).filter(isRecord) : [];
  add(strip, "h3", "", "Helpers");
  if (visible.length) {
    const append = (parent, tag, props = {}) =>
      attrs(parent.appendChild(doc.createElementNS?.(SVG_NS, tag) ?? doc.createElement(tag)), props);
    const svg = append(strip, "svg", { viewBox: "0 0 240 44", "aria-hidden": true }), list = add(strip, "ul");
    visible.forEach((helper, index) => {
      const x = String(120 + (index - (visible.length - 1) / 2) * 30), group = append(svg, "g");
      append(group, "path", { d: `M120 2 V12 H${x} V34` });
      append(group, "circle", { cx: x, cy: 34, r: 6 });
      const row = add(list, "li");
      add(row, "span", "", helper.name ?? helper.helper_id ?? helper.agent_id ?? helper.id ?? `Helper ${index + 1}`);
      if (["skipped", "used", "shown_to_you"].includes(helper.fate))
        add(row, "span", "fate-pill", helper.fate).setAttribute("data-fate", helper.fate);
    });
  }
  add(strip, "figcaption", "note", HELPERS_CAPTION);
}

function renderRungs(doc, root, state, callbacks) {
  const { add, button } = elements(doc);
  const bar = attrs(add(root, "div", "rung-bar"), { role: "group", "aria-label": "Pin a supervisory view" });
  add(bar, "strong", "", `${state.n_agents} ${state.n_agents === 1 ? "agent" : "agents"}`);
  const labels = ["R1 Chat", "R2 Exception feed", "R3 Semantic zoom", "R4 Mission board"];
  const update = () => controls.forEach((control, i) => {
    const active = state.rung === RUNG_NAMES[i], pinned = active && state.pinned;
    attrs(control, { "data-rung": RUNG_NAMES[i], "data-focus-key": `rung:${RUNG_NAMES[i]}`, "aria-current": active,
      "aria-pressed": pinned, "aria-label": `${pinned ? "Unpin" : "Pin"} ${labels[i]}` });
    control.textContent = labels[i] + (pinned ? " (pinned)" : "");
  });
  const controls = RUNG_NAMES.map((rung) => button(bar, "rung", "", () => {
    state.pinned = state.rung !== rung || !state.pinned;
    state.rung = state.pinned ? rung : state.telemetryRung;
    update();
    return callbacks.onPin?.(rung, state.pinned);
  }));
  update();
}

const within = (box, node) => Boolean(node && (box.contains ? box.contains(node) : box.walk?.().includes(node)));

function renderTray(doc, root, scheduler, callbacks, fallback) {
  const { add, button } = elements(doc), tray = attrs(add(root, "div", "supervisory-banner"), { "aria-label": "Updates" });
  function draw() {
    const key = within(tray, doc.activeElement) ? doc.activeElement.getAttribute?.("data-focus-key") : null;
    const buttons = [];
    tray.replaceChildren();
    for (const { banner, state } of scheduler.state().banners) {
      const row = add(tray, "div", "banner-row"), id = bannerId(banner);
      add(row, "strong", "", banner.title ?? banner.text ?? banner.project_id);
      if (banner.count > 1) add(row, "span", "", `${banner.count} updates`);
      const action = (label, transition, notify) => button(row, "", label, () => {
        transition(id);
        draw();
        notify?.(banner);
      }, `banner:${id}:${label.toLowerCase()}`);
      if (state === "EXPANDED") add(row, "span", "", banner.detail ?? banner.body ?? banner.message ?? banner.project_id);
      else buttons.push(action("Expand", scheduler.expand, callbacks.onExpand));
      buttons.push(action("Dismiss", scheduler.dismiss, callbacks.onDismissBanner));
    }
    if (key) {
      const prefix = (key) => key.slice(0, key.lastIndexOf(":") + 1);
      const sameRow = (button) => prefix(button.dataset.focusKey) === prefix(key);
      (findFocus(tray, key) ?? buttons.find(sameRow) ?? buttons[0] ?? fallback).focus?.();
    }
  }
  draw();
  return draw;
}

const titleOf = (story) => story.title ?? story.project_name ?? project(story);

function renderRing(doc, ring, story, state) {
  const { add } = elements(doc), kind = ringOf(story), spec = RING_SPECS[kind];
  ring.replaceChildren();
  attrs(ring, { class: `ring ${spec.cls}`, "data-story-id": storyId(story), "data-focus-key": `ring:${storyId(story)}`,
    "aria-label": `${spec.label} - ${field(titleOf(story))}` });
  const rays = kind === "eureka" && !state.reducedMotion;
  add(ring, "span", rays ? "ring-badge eureka-rays" : "ring-badge", spec.glyph).setAttribute("aria-hidden", "true");
  add(ring, "span", "ring-label", spec.label);
  add(ring, "span", "ring-project", titleOf(story));
  return ring;
}

function renderSheet(doc, sheet, story, state, callbacks, close) {
  const { add, button } = elements(doc), story_id = storyId(story);
  const send = (action, data = {}) => callbacks.onAction?.(action, { story_id, ...data });
  button(sheet, "", story.pinned ? "Unpin story" : "Pin story", () => send("story.pin", { pinned: !story.pinned }), "sheet:pin");
  button(sheet, "", "Save", () => send("feed.save"), "sheet:save");
  const note = attrs(add(add(sheet, "label", "", "Local note"), "input"),
    { "data-focus-key": "sheet:note", maxlength: MAX_NOTE_CHARS });
  note.value = state.localAnnotations.get(story_id) ?? "";
  note.addEventListener("input", () => {
    const clamped = clampNote(String(note.value ?? ""));
    if (note.value !== clamped) note.value = clamped;
    remember(state.localAnnotations, story_id, clamped, 1024);
  });
  const reply = attrs(add(add(sheet, "label", "", "Reply with a new message"), "textarea"),
    { "data-focus-key": "sheet:reply", maxlength: MAX_NOTE_CHARS });
  button(sheet, "", "Send reply", () => {
    const clamped = clampNote(String(reply.value ?? "").trim()).trim();
    if (String(reply.value ?? "").length > MAX_NOTE_CHARS && reply.value !== clamped) reply.value = clamped;
    if (clamped) return send("story.reply", { text: clamped });
  }, "sheet:send");
  button(sheet, "", "Close", close, "sheet:close");
}

function renderStoryBody(doc, card, story, onPlaneB) {
  const { add } = elements(doc), body = story.body ?? {}, detail = (text) => add(card, "p", "", text);
  switch (story.archetype) {
    case "digest_list": {
      const list = add(card, "ul");
      for (const item of Array.isArray(body.items) ? body.items.slice(0, 7).filter(isRecord) : [])
        add(add(list, "li", "", item.label), "small", "note", ` (${item.event_id})`);
      break;
    }
    case "live_progress": return detail(`${body.done} of ${body.total} ${body.unit}`);
    case "evidence_converge_eureka":
      detail(body.finding_ref);
      for (const source of Array.isArray(body.sources) ? body.sources : [])
        if (isRecord(source)) add(card, "div", "note", source.span_ref);
      break;
    case "source_quote_in_place":
      detail(`${body.source_ref}, lines ${body.line_start}-${body.line_end}`);
      return add(card, "code", "", body.quote_digest);
    case "conflict_overlap_decision":
      try {
        assertNoBannedCardFields(body, onPlaneB);
        validateGainCostOptions(body.options, onPlaneB);
        detail(body.effect_card_ref);
        renderGainCostOptions(doc, card, body.options);
      } catch (err) {
        if (!["E_CARD_UNSOURCED_FIELD", "E_CARD_BANNED_AFFORDANCE", "E_EFFECT_CARD_NARRATION_FORGED"].includes(err.code)) throw err;
        detail("Decision options withheld. The card did not pass validation.");
      }
      break;
    case "verify_check":
      detail(`${body.check_id} / ${body.predicate_ref}`);
      return detail(body.result ?? "Awaiting result");
    default: detail(story.summary ?? story.body ?? story.text ?? story.message ?? RING_SPECS[ringOf(story)].label);
  }
}

const cleanups = new WeakMap();

function storyWindow(input, pending, readIds) {
  const index = new Map(), needs = new Set();
  for (const story of Array.isArray(input) ? input.filter(isRecord) : []) {
    const id = storyId(story);
    index.set(id, readIds.has(id) ? openedStory(story) : story);
  }
  for (const banner of pending.headerNeedsYou) {
    const id = bannerStoryId(banner), existing = index.get(id);
    if (existing && jumpRank(existing) !== 0) continue;
    needs.add(id);
    index.set(id, { ...banner, ...existing, id, ring_state: "needs_you" });
  }
  for (const digest of pending.digestStories)
    index.set(digest.id, { ...digest, title: `${digest.project_id} (${digest.count} updates)` });
  const buckets = [[], [], [], []];
  for (const [id, story] of index) {
    const rank = jumpRank(story);
    if (rank === 0) needs.add(id);
    const bucket = buckets[needs.has(id) ? 0 : Math.min(rank, 3)];
    if (bucket.length < MAX_RENDERED_STORIES) bucket.push(story);
  }
  const stories = index.size <= MAX_RENDERED_STORIES ? [...index.values()] : buckets.flat().slice(0, MAX_RENDERED_STORIES);
  // The oldest jump target can be beyond the cut within its priority group.
  const first = firstJumpStory(index.values());
  if (first && !stories.includes(first)) stories[stories.length - 1] = first;
  return { stories, first, count: needs.size };
}

function findFocus(node, key) {
  if (node.hidden) return;
  if (node.getAttribute?.("data-focus-key") === key) return node;
  for (const child of node.children) {
    const match = findFocus(child, key);
    if (match) return match;
  }
}

export function renderSupervisoryView(doc, root, state, callbacks = {}) {
  cleanups.get(root)?.();
  const focused = doc.activeElement, focusKey = within(root, focused) ? focused.getAttribute?.("data-focus-key") ??
    focused.closest?.("[data-focus-key]")?.getAttribute?.("data-focus-key") ?? null : null;
  root.replaceChildren();
  const { add, button } = elements(doc), { scheduler, uiState } = state, readIds = state.readIds ??= new Set();
  let { stories, first, count } = storyWindow(state.stories, scheduleBanners(state), readIds);
  const header = button(root, "supervisory-header", calmHeaderText(count), () => first && select(first), "header");
  add(header, "span", "alarm-count", ` ${state.alarm_rate_per_hr} alarms/hr`);
  renderRungs(doc, root, state, callbacks);
  const list = attrs(add(root, "ul", "story-rings"), { "aria-label": "Project stories" });
  const rings = stories.map((story, i) =>
    renderRing(doc, button(add(list, "li"), "", "", () => select(stories[i])), story, state));
  const detail = add(root, "div", "supervisory-detail");
  const player = attrs(add(detail, "article", "story-player"), { tabindex: 0, "data-focus-key": "player",
    "aria-label": "Story player", "aria-keyshortcuts": "Space ArrowLeft ArrowRight Escape Enter" });
  const guard = (el, prop, on) => { if (on && within(el, doc.activeElement)) player.focus?.(); el[prop] = on; };
  guard(header, "disabled", first === null);
  const card = add(player, "div", "archetype-card"), controls = add(player, "div", "story-controls");
  const control = (key, label, click) => button(controls, "", label, click, key);
  const previous = control("ctrl:prev", "Previous", () => move(-1)), pause = control("ctrl:pause", "Pause", togglePause);
  const next = control("ctrl:next", "Next", () => move(1)), actions = control("ctrl:actions", "Actions", openSheet);
  control("ctrl:dismiss", "Dismiss", dismiss);
  const sheet = attrs(add(player, "div", "story-sheet"), { hidden: "" });
  const strip = add(detail, "figure", "helpers-strip"), drawTray = renderTray(doc, root, scheduler, callbacks, player);

  let active = stories.find((story) => storyId(story) === state.activeStoryId) ?? stories[0];
  let timer, pointer;
  function neighbor(direction) {
    if (!active) return null;
    const index = stories.indexOf(active);
    for (let n = 1; n < stories.length; n++) {
      const other = stories[(index + n * direction + stories.length) % stories.length];
      if (project(other) !== project(active)) return other;
    }
    return null;
  }

  function cancelTimer() {
    if (timer !== undefined) (doc.defaultView?.clearTimeout ?? clearTimeout)(timer);
    timer = undefined;
  }

  function schedule() {
    cancelTimer();
    if (cleanups.get(root) !== cleanup) return;
    pause.textContent = state.paused ? "Resume" : "Pause";
    pause.setAttribute("aria-pressed", String(state.paused));
    if (state.reducedMotion || state.paused || scheduler.isBusy(uiState) || !neighbor(1)) return;
    timer = doc.defaultView?.setTimeout(() => {
      if (cleanups.get(root) !== cleanup) return;
      timer = undefined;
      if (!state.reducedMotion && !state.paused && !scheduler.isBusy(uiState)) move(1, false);
    }, 8000);
  }

  function draw() {
    state.activeStoryId = active ? storyId(active) : null;
    rings.forEach((ring, index) => ring.setAttribute("aria-current", String(stories[index] === active)));
    card.replaceChildren();
    renderHelpers(doc, strip, active?.helpers ?? state.helpers);
    guard(controls, "hidden", !active);
    if (active) {
      add(card, "h3", "", titleOf(active));
      renderStoryBody(doc, card, active, callbacks.onPlaneB);
      const locked = !neighbor(1); guard(next, "disabled", locked); guard(previous, "disabled", locked);
      guard(pause, "hidden", state.reducedMotion);
      guard(actions, "hidden", active.kind === "digest");
    } else {
      add(card, "h3", "", stories.length ? "Choose a project" : "No project stories yet");
      add(card, "p", "note", stories.length ? "Select a ring to reopen its story." :
        "Decisions and updates will appear here as agents report progress.");
    }
    schedule();
  }

  function setSheet(open) {
    if (open === !sheet.hidden) return;
    guard(sheet, "hidden", !open);
    uiState.sheet_open = open;
    actions.setAttribute("aria-expanded", String(open));
    if (open) renderSheet(doc, sheet, active, state, callbacks, closeAndFocus);
    else {
      sheet.replaceChildren();
      scheduler.flush(uiState);
      drawTray();
    }
    schedule();
    if (open) callbacks.onActionSheet?.(active);
  }

  function openSheet() { if (active && active.kind !== "digest") setSheet(sheet.hidden); }

  function select(story, notify = true) {
    setSheet(false);
    const next = notify && story ? openedStory(story) : story, changed = next !== story;
    const id = story ? storyId(story) : null, added = changed && !readIds.has(id);
    const index = changed ? stories.indexOf(story) : -1;
    function replaceStory(expected, value) {
      if (index >= 0 && stories[index] === expected) {
        stories[index] = value;
        if (next.ring_state === "seen") renderRing(doc, rings[index], value, state);
      }
      first = firstJumpStory(stories);
      guard(header, "disabled", first === null);
    }
    if (changed) {
      readIds.add(id);
      if (readIds.size > 1024) readIds.delete(readIds.values().next().value);
      replaceStory(story, next);
    }
    active = next;
    draw();
    if (!notify || !callbacks.onJump) return;
    function rollback() {
      if (!added) return;
      readIds.delete(id);
      if (cleanups.get(root) !== cleanup) return;
      replaceStory(next, story);
      if (active === next) active = story;
      draw();
    }
    let result;
    try { result = callbacks.onJump(active, changed); } catch { rollback(); return; }
    return Promise.resolve(result).then((ok) => { if (!ok || ok.ok === false) rollback(); }, rollback);
  }

  function move(direction, notify = true) { const other = neighbor(direction); if (other) select(other, notify); }

  function dismiss() { const story = active; select(null, false); if (story) callbacks.onDismiss?.(story); }
  function togglePause() { state.paused = !state.paused; schedule(); callbacks.onPause?.(state.paused); }
  function closeAndFocus() { setSheet(false); if (doc.activeElement !== player) player.focus?.(); }

  player.addEventListener("keydown", (event) => {
    const { target } = event, key = event.key ?? event.code;
    if (target?.closest?.("#core-approval") || target?.id === "core-approval") return;
    const inSheet = sheet.contains?.(target) || target?.closest?.(".story-sheet") === sheet;
    if (!inSheet && (target?.isContentEditable || target?.closest?.("input, textarea, select, [contenteditable]") ||
        ["INPUT", "TEXTAREA", "SELECT"].includes(target?.tagName) || target?.hasAttribute?.("contenteditable"))) return;
    if (key === "Escape" && !sheet.hidden) {
      event.preventDefault?.();
      event.stopPropagation?.();
      return closeAndFocus();
    }
    if (target && target !== player) return;
    const keys = { " ": togglePause, Space: togglePause, Escape: dismiss, Enter: openSheet,
      ArrowLeft: () => move(-1), ArrowRight: () => move(1) };
    if (Object.hasOwn(keys, key)) { event.preventDefault?.(); keys[key](); }
  });
  player.addEventListener("pointerdown", (event) => {
    if (!active || pointer || event.isPrimary === false || event.target?.closest?.("button, input, textarea")) return;
    pointer = { x: event.clientX, id: event.pointerId };
    player.setPointerCapture?.(event.pointerId);
    uiState.story_held = true;
    schedule();
  });
  function release(event) {
    if (!pointer || pointer.id !== event.pointerId) return;
    const delta = event.clientX - pointer.x;
    pointer = null;
    uiState.story_held = false;
    if (event.type !== "pointercancel" && Math.abs(delta) >= 36) move(delta < 0 ? 1 : -1);
    scheduler.flush(uiState);
    drawTray();
    schedule();
  }
  for (const type of ["pointerup", "pointercancel"]) player.addEventListener(type, release);
  function cleanup() {
    if (cleanups.get(root) !== cleanup) return;
    cancelTimer();
    if (pointer) uiState.story_held = false;
    if (!sheet.hidden) uiState.sheet_open = false;
    cleanups.delete(root);
  }
  cleanups.set(root, cleanup);
  draw();
  const match = focusKey && findFocus(root, focusKey);
  if (match && !match.disabled) match.focus?.();
  else if (focusKey && /^(?:player$|header$|ctrl:|sheet:|ring:|banner:)/.test(focusKey)) player.focus?.();
  return cleanup;
}
