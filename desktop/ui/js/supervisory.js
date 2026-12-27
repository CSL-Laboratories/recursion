import { field } from "./sanitize.js";

export const RUNG_NAMES = Object.freeze(["R1_chat", "R2_exception_feed", "R3_semantic_zoom", "R4_mission_board"]);
export const RING_SPECS = Object.freeze({
  needs_you: Object.freeze({ color: "#d94800", glyph: "!", label: "Needs you", cls: "ring--needs-you" }),
  eureka: Object.freeze({ color: "#e0a100", glyph: "", label: "Breakthrough", cls: "ring--eureka" }),
  unseen: Object.freeze({ color: "#3f74ab", glyph: "", label: "New", cls: "ring--unseen" }),
  seen: Object.freeze({ color: "#dedae2", glyph: "", label: "Seen", cls: "ring--seen" }),
});
export const HELPERS_CAPTION = "Helpers post here. I read between steps, so nobody interrupts me.";
export const GAIN_COST_KINDS = Object.freeze([
  "files_touched", "tests_delta", "contract_clauses_satisfied", "contract_clauses_violated",
  "blast_radius_paths", "reverts_option_ids",
]);
export const NARRATION_LABEL = "agent narration (unverified)";
export const BANNED_AFFORDANCE_KEYS = Object.freeze(["whatif", "heatmap", "logprob", "logprobs"]);

export const calmHeaderText = (n) => n === 0 ? "Nothing needs you" : n === 1 ? "One thing needs you" : `${n} things need you`;

const storyId = (story) => story.id ?? story.story_id;
const project = (story) => story.project_id ?? storyId(story);
const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const MAX_RENDERED_STORIES = 200;

function remember(map, key, value, limit) {
  map.set(key, value);
  while (map.size > limit) map.delete(map.keys().next().value);
}

function openDecision(story) {
  const ref = story.blocking_decision_ref;
  const closed = ["closed", "resolved", "answered"];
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

function jumpRank(story) {
  const ring = ringOf(story);
  if (ring === "needs_you" && openDecision(story)) return 0;
  if (ring === "eureka" && !story.read && !story.seen && story.unread !== false) return 1;
  return ring === "unseen" ? 2 : Infinity;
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

function refuse(code, onPlaneB) {
  onPlaneB?.({ code });
  throw Object.assign(new Error(code), { code });
}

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

export function validateGainCostOptions(options, onPlaneB) {
  assertNoBannedCardFields(options, onPlaneB, true);
  const row = (r) => shape(r, "kind", "value", "source_event_id") && GAIN_COST_KINDS.includes(r.kind) &&
    r.value !== undefined && nonempty(r.source_event_id);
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
    for (const [side, rows] of [["Gain", gain], ["Cost", cost]]) {
      for (const row of rows) yield [id, side, row.kind, row.value, row.source_event_id];
    }
  }
}

export function effectCardToApprovalLines(model, options = []) {
  assertNoBannedCardFields(model);
  if (Array.isArray(options) && !options.length && model.options !== undefined) options = model.options;
  if (!Array.isArray(options) || options.length) validateGainCostOptions(options);
  const lines = [];
  const line = (...parts) => lines.push({ text: parts.map(field).join(" "), trust: "trusted" });
  line("Action", model.action);
  line("Target", model.target.kind, model.target.ref, model.target.oid ?? "");
  for (const [key, value] of model.params_rows) line("Parameter", key, value);
  for (const row of optionRows(options)) line("Option", ...row);
  for (const item of model.plan_assumptions ?? []) {
    line("Assumption", item.id, item.code, item.subject, JSON.stringify(item.expected), item.check_id, item.status);
  }
  line("Parameter digest", model.params_digest);
  return lines;
}

function elements(doc) {
  function add(parent, tag, cls, text) {
    const node = doc.createElement(tag);
    if (cls) node.setAttribute("class", cls);
    if (text !== undefined) node.textContent = field(text);
    return parent.appendChild(node);
  }
  function button(parent, cls, label, click) {
    const node = add(parent, "button", cls, label);
    node.setAttribute("type", "button");
    node.addEventListener("click", click);
    return node;
  }
  return { add, button };
}

export function renderGainCostOptions(doc, parent, options) {
  const rows = optionRows(validateGainCostOptions(options));
  const { add } = elements(doc);
  const table = add(parent, "table", "gain-cost");
  add(table, "caption", "", "Gain / Cost");
  const head = add(add(table, "thead"), "tr");
  for (const label of ["Option", "Gain / Cost", "Kind", "Value", "Source event"]) {
    add(head, "th", "", label).setAttribute("scope", "col");
  }
  const body = add(table, "tbody");
  for (const row of rows) {
    const tr = add(body, "tr");
    for (const cell of row) add(tr, "td", "text", cell);
  }
  return table;
}

const bannerId = (banner) => banner.id ?? banner.banner_id ?? banner.story_id;

export function createQuietWindowScheduler({ burst = 2, ratePerHr = 6, onPlaneB = null } = {}) {
  const queue = new Map(), headerNeedsYou = [], digests = new Map(), displayed = new Map();
  let tokens = burst, last = null;
  const isBusy = (uiState = {}) => Boolean(uiState.sheet_open || uiState.typing || uiState.story_held ||
    uiState.inspecting_card || uiState.scrolled_in_diff);

  function refill(nowMs) {
    last ??= nowMs;
    tokens = Math.min(burst, tokens + Math.max(0, nowMs - last) * ratePerHr / 3600000);
    last = Math.max(nowMs, last);
  }

  function show(banner) {
    tokens -= 1;
    remember(displayed, bannerId(banner), { state: "SHOWN", banner }, 64);
    return { state: "SHOWN", banner };
  }

  function enqueue(banner, uiState = {}, nowMs = Date.now()) {
    if (!isRecord(banner) || !isRecord(uiState) || !Number.isFinite(nowMs)) refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
    const id = bannerId(banner), key = banner.project_id;
    if (!nonempty(id)) refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
    refill(nowMs);
    const busy = isBusy(uiState);
    if (!busy && tokens >= 1) return show(banner);
    if (ringOf(banner) === "needs_you" || banner.needs_you || banner.blocking) {
      headerNeedsYou.push(banner);
      if (headerNeedsYou.length > 256) headerNeedsYou.shift();
      return { state: "HEADER_COUNT", banner };
    }
    if (busy) {
      const prior = queue.get(key);
      remember(queue, key, prior ? { ...prior, count: prior.count + 1 } : { ...banner, count: 1 }, 256);
      refuse("E_BANNER_QUIET_WINDOW", onPlaneB);
    }
    const digest = digests.get(key) ?? {
      id: `digest-${key}`, kind: "digest", project_id: key, ring_state: "unseen", created_at_ms: nowMs,
      archetype: "digest_list", count: 0, body: { items: [] },
    };
    digest.count += 1;
    const { items } = digest.body;
    items.push({ event_id: banner.event_id ?? id, label: banner.title ?? banner.text ?? banner.message ?? key });
    if (items.length > 7) items.splice(0, items.length - 7);
    remember(digests, key, digest, 256);
    refuse("E_UX_ALARM_BUDGET", onPlaneB);
  }

  function flush(uiState, nowMs = Date.now()) {
    if (isBusy(uiState) || !queue.size) return;
    refill(nowMs);
    for (const [key, banner] of queue) {
      if (tokens < 1) break;
      queue.delete(key);
      show(banner);
    }
  }

  function transition(id, state) {
    const item = displayed.get(id);
    if (!item || (item.state !== "SHOWN" && state !== "DISMISSED")) return null;
    item.state = state;
    if (state === "DISMISSED") displayed.delete(id);
    return { ...item };
  }

  return Object.freeze({ isBusy, enqueue, flush,
    expand: (id) => transition(id, "EXPANDED"), dismiss: (id) => transition(id, "DISMISSED"),
    state: () => structuredClone({ tokens, queue: [...queue.values()], headerNeedsYou,
      digestStories: [...digests.values()], banners: [...displayed.values()] }),
  });
}

export function createSupervisoryState(initial = {}) {
  const telemetry = isRecord(initial.rung) ? initial.rung : initial;
  const source = initial.localAnnotations;
  const localAnnotations = new Map((source instanceof Map ? [...source] : Object.entries(source ?? {})).slice(-1024));
  const rung = RUNG_NAMES.includes(telemetry.rung) ? telemetry.rung : RUNG_NAMES[0];
  return {
    rung, telemetryRung: telemetry.telemetryRung ?? rung, pinned: telemetry.pinned ?? false,
    n_agents: telemetry.n_agents ?? 0, alarm_rate_per_hr: telemetry.alarm_rate_per_hr ?? 0,
    stories: initial.stories ?? [], helpers: initial.helpers ?? [], banners: initial.banners ?? [],
    activeStoryId: initial.activeStoryId ?? null, paused: initial.paused ?? false,
    reducedMotion: initial.reducedMotion ?? false, uiState: { ...initial.uiState },
    localAnnotations, scheduled: new WeakSet(),
    scheduler: initial.scheduler ?? createQuietWindowScheduler({ onPlaneB: initial.onPlaneB }),
  };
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
  return scheduler.state();
}

const SVG_NS = ["ht", "tp", "://www.w3.org/2000/svg"].join("");
function attrs(node, values) {
  for (const [key, value] of Object.entries(values)) node.setAttribute(key, String(value));
  return node;
}

function renderHelpers(doc, strip, helpers) {
  strip.replaceChildren();
  const { add } = elements(doc);
  add(strip, "h3", "", "Helpers");
  const visible = Array.isArray(helpers) ? helpers.slice(0, 8).filter(isRecord) : [];
  if (visible.length) {
    const append = (parent, tag, props = {}) =>
      attrs(parent.appendChild(doc.createElementNS?.(SVG_NS, tag) ?? doc.createElement(tag)), props);
    const svg = append(strip, "svg", { viewBox: "0 0 240 44", "aria-hidden": true });
    const list = add(strip, "ul");
    visible.forEach((helper, index) => {
      const x = String(120 + (index - (visible.length - 1) / 2) * 30);
      const group = append(svg, "g");
      append(group, "path", { d: `M120 2 V12 H${x} V34` });
      append(group, "circle", { cx: x, cy: 34, r: 6 });
      const row = add(list, "li");
      add(row, "span", "", helper.name ?? helper.helper_id ?? helper.agent_id ?? helper.id ?? `Helper ${index + 1}`);
      if (["skipped", "used", "shown_to_you"].includes(helper.fate)) {
        add(row, "span", "fate-pill", helper.fate).setAttribute("data-fate", helper.fate);
      }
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
    attrs(control, { "data-rung": RUNG_NAMES[i], "aria-current": active, "aria-pressed": pinned,
      "aria-label": `${pinned ? "Unpin" : "Pin"} ${labels[i]}` });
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

function renderTray(doc, root, scheduler, callbacks) {
  const { add, button } = elements(doc);
  const tray = add(root, "div", "supervisory-banner");
  tray.setAttribute("aria-label", "Updates");
  function draw() {
    tray.replaceChildren();
    for (const { banner, state } of scheduler.state().banners) {
      const row = add(tray, "div", "banner-row");
      add(row, "strong", "", banner.title ?? banner.text ?? banner.project_id);
      if (banner.count > 1) add(row, "span", "", `${banner.count} updates`);
      const action = (label, transition, notify) => button(row, "", label, () => {
        transition(bannerId(banner));
        draw();
        notify?.(banner);
      });
      if (state === "EXPANDED") add(row, "span", "", banner.detail ?? banner.body ?? banner.message ?? banner.project_id);
      else action("Expand", scheduler.expand, callbacks.onExpand);
      action("Dismiss", scheduler.dismiss, callbacks.onDismissBanner);
    }
  }
  draw();
  return draw;
}

const titleOf = (story) => story.title ?? story.project_name ?? project(story);

function renderRing(doc, list, story, state, select) {
  const { add, button } = elements(doc);
  const kind = ringOf(story), spec = RING_SPECS[kind];
  const ring = button(add(list, "li"), `ring ${spec.cls}`, "", () => select(story));
  ring.setAttribute("aria-label", `${spec.label} - ${field(titleOf(story))}`);
  const rays = kind === "eureka" && !state.reducedMotion;
  const badge = add(ring, "span", rays ? "ring-badge eureka-rays" : "ring-badge", spec.glyph);
  badge.setAttribute("aria-hidden", "true");
  add(ring, "span", "ring-label", spec.label);
  add(ring, "span", "ring-project", titleOf(story));
  return ring;
}

function renderSheet(doc, sheet, story, state, callbacks, close) {
  const { add, button } = elements(doc);
  const story_id = storyId(story);
  const send = (action, data = {}) => callbacks.onAction?.(action, { story_id, ...data });
  button(sheet, "", story.pinned ? "Unpin story" : "Pin story", () => send("story.pin", { pinned: !story.pinned }));
  button(sheet, "", "Save", () => send("feed.save"));
  const note = add(add(sheet, "label", "", "Local note"), "input");
  note.value = state.localAnnotations.get(story_id) ?? "";
  note.addEventListener("input", () => remember(state.localAnnotations, story_id, note.value, 1024));
  const reply = add(add(sheet, "label", "", "Reply with a new message"), "textarea");
  button(sheet, "", "Send reply", () => send("story.reply", { text: reply.value }));
  button(sheet, "", "Close", close);
}

function renderStoryBody(doc, card, story, onPlaneB) {
  const { add } = elements(doc), body = story.body ?? {};
  const detail = (text) => add(card, "p", "", text);
  switch (story.archetype) {
    case "digest_list": {
      const list = add(card, "ul");
      for (const item of Array.isArray(body.items) ? body.items.slice(0, 7).filter(isRecord) : []) {
        const row = add(list, "li", "", item.label);
        add(row, "small", "note", ` (${item.event_id})`);
      }
      break;
    }
    case "live_progress": return detail(`${body.done} of ${body.total} ${body.unit}`);
    case "evidence_converge_eureka":
      detail(body.finding_ref);
      if (Array.isArray(body.sources)) {
        for (const source of body.sources) if (isRecord(source)) add(card, "div", "note", source.span_ref);
      }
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
    default:
      detail(story.summary ?? story.body ?? story.text ?? story.message ?? RING_SPECS[ringOf(story)].label);
  }
}

const cleanups = new WeakMap();

function storyWindow(input, pending) {
  const index = new Map((Array.isArray(input) ? input : []).filter(isRecord).map((s) => [storyId(s), s]));
  const needs = new Set();
  for (const banner of pending.headerNeedsYou) {
    const id = banner.story_id ?? bannerId(banner);
    needs.add(id);
    index.set(id, { ...banner, ...index.get(id), id, ring_state: "needs_you" });
  }
  for (const digest of pending.digestStories) {
    index.set(digest.id, { ...digest, title: `${digest.project_id} (${digest.count} updates)` });
  }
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

export function renderSupervisoryView(doc, root, state, callbacks = {}) {
  cleanups.get(root)?.();
  root.replaceChildren();
  const { add, button } = elements(doc);
  const { scheduler, uiState } = state;
  const { stories, first, count } = storyWindow(state.stories, scheduleBanners(state));
  const header = button(root, "supervisory-header", calmHeaderText(count), () => first && select(first));
  add(header, "span", "alarm-count", ` ${state.alarm_rate_per_hr} alarms/hr`);
  header.disabled = first === null;
  renderRungs(doc, root, state, callbacks);
  const list = add(root, "ul", "story-rings");
  list.setAttribute("aria-label", "Project stories");
  const rings = stories.map((story) => renderRing(doc, list, story, state, select));
  const detail = add(root, "div", "supervisory-detail");
  const player = attrs(add(detail, "article", "story-player"), { tabindex: 0, "aria-label": "Story player",
    "aria-keyshortcuts": "Space ArrowLeft ArrowRight Escape Enter" });
  const card = add(player, "div", "archetype-card");
  const controls = add(player, "div", "story-controls");
  const control = (label, click) => button(controls, "", label, click);
  const previous = control("Previous", () => move(-1)), pause = control("Pause", togglePause);
  const next = control("Next", () => move(1)), actions = control("Actions", openSheet);
  control("Dismiss", dismiss);
  const sheet = add(player, "div", "story-sheet");
  sheet.hidden = true;
  const strip = add(detail, "figure", "helpers-strip");
  const drawTray = renderTray(doc, root, scheduler, callbacks);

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
    controls.hidden = !active;
    if (active) {
      add(card, "h3", "", titleOf(active));
      renderStoryBody(doc, card, active, callbacks.onPlaneB);
      next.disabled = previous.disabled = !neighbor(1);
      pause.hidden = state.reducedMotion;
      actions.hidden = active.kind === "digest";
    } else {
      add(card, "h3", "", stories.length ? "Choose a project" : "No project stories yet");
      add(card, "p", "note", stories.length ? "Select a ring to reopen its story." :
        "Decisions and updates will appear here as agents report progress.");
    }
    schedule();
  }

  function setSheet(open) {
    if (open === !sheet.hidden) return;
    sheet.hidden = !open;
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

  function openSheet() {
    if (active && active.kind !== "digest") setSheet(sheet.hidden);
  }

  function select(story, notify = true) {
    setSheet(false);
    active = story;
    draw();
    if (notify) callbacks.onJump?.(story);
  }

  function move(direction, notify = true) {
    const other = neighbor(direction);
    if (other) select(other, notify);
  }

  function dismiss() {
    const story = active;
    select(null, false);
    if (story) callbacks.onDismiss?.(story);
  }

  function togglePause() {
    state.paused = !state.paused;
    schedule();
    callbacks.onPause?.(state.paused);
  }

  function closeAndFocus() {
    setSheet(false);
    player.focus?.();
  }

  player.addEventListener("keydown", (event) => {
    const target = event.target;
    if (target?.closest?.("#core-approval") || target?.id === "core-approval") return;
    const inSheet = sheet.contains?.(target) || target?.closest?.(".story-sheet") === sheet;
    if (!inSheet && (target?.isContentEditable || target?.closest?.("input, textarea, select, [contenteditable]") ||
        ["INPUT", "TEXTAREA", "SELECT"].includes(target?.tagName) || target?.hasAttribute?.("contenteditable"))) return;
    const key = event.key ?? event.code;
    if (key === "Escape" && !sheet.hidden) {
      event.preventDefault?.();
      event.stopPropagation?.();
      return closeAndFocus();
    }
    if (event.target && event.target !== player) return;
    const keys = {
      " ": togglePause, Space: togglePause, ArrowLeft: () => move(-1), ArrowRight: () => move(1),
      Escape: dismiss, Enter: openSheet,
    };
    if (Object.hasOwn(keys, key)) {
      event.preventDefault?.();
      keys[key]();
    }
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
  player.addEventListener("pointerup", release);
  player.addEventListener("pointercancel", release);
  function cleanup() {
    if (cleanups.get(root) !== cleanup) return;
    cancelTimer();
    if (pointer) uiState.story_held = false;
    if (!sheet.hidden) uiState.sheet_open = false;
    cleanups.delete(root);
  }
  cleanups.set(root, cleanup);
  draw();
  return cleanup;
}
