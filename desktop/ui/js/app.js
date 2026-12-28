// The desktop window: wires the views to the actions through the transport. In this build the transport is
// inert, so the window shows what it would do and that nothing was sent. It registers no handler for closing:
// closing the window ends observation and sends nothing, and every run keeps going.
//
// startWindow takes the document and the transport, so desktop/tests/js/check_app.mjs runs this very module
// against a stand-in of index.html and a recording transport. The page calls it once, on the last line.

import { ActionError, HELD, makeActions, makeSupervisoryActions, toWorkspaceSupervisoryDispatch } from "./actions.js";
import { listAllRuns } from "./model.js";
import { field } from "./sanitize.js";
import { createSupervisoryState, renderSupervisoryView, RUNG_NAMES } from "./supervisory.js";
import { inertTransport, RefusedHere, send } from "./transport.js";
import {
  renderApproval, renderApprovalList, renderConditions, renderPlugins, renderRoutes, renderRuns, renderSession,
  renderSessions, renderTranscript,
} from "./views.js";

export function buildAction(actions, supervisoryActions, action, input) {
  if (typeof action === "string") {
    if (Object.hasOwn(actions, action)) return actions[action](input);
    if (Object.hasOwn(supervisoryActions, action)) return supervisoryActions[action](input);
  }
  throw new ActionError("unknown action");
}

export function applySupervisorySnapshot(target, snapshot) {
  const own = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
  if (!snapshot || typeof snapshot !== "object" || !own(snapshot, "code") || snapshot.code !== "ok") return;
  if (!own(snapshot, "rung")) return;
  const rung = snapshot.rung;
  if (!rung || typeof rung !== "object" || Array.isArray(rung)) return;
  if (own(rung, "rung") && typeof rung.rung === "string" && RUNG_NAMES.includes(rung.rung)) {
    target.rung = rung.rung;
  }
  if (own(rung, "pinned") && typeof rung.pinned === "boolean") {
    target.pinned = rung.pinned;
  }
  if (own(rung, "n_agents") && typeof rung.n_agents === "number" && Number.isInteger(rung.n_agents) && rung.n_agents >= 0) {
    target.n_agents = rung.n_agents;
  }
  if (own(rung, "visible_nodes") && typeof rung.visible_nodes === "number" && Number.isInteger(rung.visible_nodes) && rung.visible_nodes >= 0) {
    target.visible_nodes = rung.visible_nodes;
  }
  if (own(rung, "alarm_rate_per_hr") && typeof rung.alarm_rate_per_hr === "number"
      && Number.isFinite(rung.alarm_rate_per_hr) && rung.alarm_rate_per_hr >= 0) {
    target.alarm_rate_per_hr = rung.alarm_rate_per_hr;
  }
  if (own(rung, "escalations_per_agent_hr") && typeof rung.escalations_per_agent_hr === "number"
      && Number.isFinite(rung.escalations_per_agent_hr) && rung.escalations_per_agent_hr >= 0) {
    target.escalations_per_agent_hr = rung.escalations_per_agent_hr;
  }
  if (own(rung, "telemetryRung") && typeof rung.telemetryRung === "string" && RUNG_NAMES.includes(rung.telemetryRung)) {
    target.telemetryRung = rung.telemetryRung;
  }
  if (own(snapshot, "stories") && Array.isArray(snapshot.stories)) {
    target.stories = snapshot.stories;
  }
  if (!target.pinned) target.telemetryRung = target.rung;
}

export function startWindow(doc, transport, actions = makeActions(), initialSupervisory = {}) {
  const $ = (id) => doc.getElementById(id);
  const supervisoryActions = makeSupervisoryActions();
  const dispatch = typeof transport?.dispatchSupervisory === "function" && transport.dispatchSupervisory.bind(transport);
  const motion = doc.defaultView?.matchMedia?.("(prefers-reduced-motion: reduce)");
  const supervisory = createSupervisoryState({ ...initialSupervisory, reducedMotion: motion?.matches });
  let stopPlayer = null;

  // Each region is drawn only by the newest call that draws it: an answer that arrives after a newer call
  // for the same region began is dropped, so a slow list never wipes a newer start, status or opened session.
  const drawn = new Map();
  const claim = (region) => {
    const ticket = (drawn.get(region) ?? 0) + 1;
    drawn.set(region, ticket);
    return ticket;
  };
  const current = (region, ticket) => drawn.get(region) === ticket;

  // The status line shows the local refusal ("Not sent: ...") of one call of one action. Each call is
  // numbered. A newer call of the same action makes that refusal obsolete and takes it off the line when it
  // begins, and an older call's refusal that arrives after a newer call of its action began is not shown. A
  // call never clears or shows another action's refusal.
  let callCount = 0;
  const latestCall = new Map();
  let shownAction = null;

  function say(text, action) {
    $("status-line").textContent = text;
    shownAction = action;
  }

  // A call that is not sent answers null and says why in the status line. `refused`, when given, receives
  // that reason for this call alone ({ text }): the status line is shared, so a caller with several calls in
  // flight must not read it back.
  async function ask(action, input = {}, refused = null) {
    const call = ++callCount;
    latestCall.set(action, call);
    if (shownAction === action) say("", null);
    const notSent = (err) => {
      const text = `Not sent: ${err.message}.`;
      if (latestCall.get(action) === call) say(text, action);
      if (refused !== null) refused.text = text;
      return null;
    };
    try {
      const built = buildAction(actions, supervisoryActions, action, input);
      if (dispatch && Object.hasOwn(supervisoryActions, action) && !Object.hasOwn(actions, action)) {
        return await dispatch(toWorkspaceSupervisoryDispatch(built, { author_principal: transport.authorPrincipal }));
      }
      return await send(transport, action, built);
    } catch (err) {
      if (err instanceof ActionError || err instanceof RefusedHere) return notSent(err);
      throw err;
    }
  }

  async function refreshRuns() {
    const tt = claim("runs-table"), tc = claim("runs-conditions");
    const answer = await listAllRuns((method, params) =>
      ask(params.after === undefined ? "runs.refresh" : "runs.refresh.next", params));
    if (current("runs-conditions", tc)) renderConditions(doc, $("runs-conditions"), answer);
    if (current("runs-table", tt)) renderRuns(doc, $("runs-table"), answer, onRunAction);
  }

  // A Stop is asked for only after the operator confirms it here; nothing is sent before. The confirmation
  // sits in the core bar every view shares (index.html), so it shows whichever view asked.
  let pendingStop = null;
  let stopOpener = null;

  function askToStop(action, input, text, label) {
    stopOpener = doc.activeElement ?? null;
    pendingStop = { action, input };
    $("stop-confirm-text").textContent = text;
    $("stop-confirm-yes").textContent = label;
    $("stop-confirm").hidden = false;
    const cancelBtn = $("stop-confirm-no");
    if (cancelBtn && typeof cancelBtn.focus === "function") cancelBtn.focus();
  }

  function stableStopFocusTarget() {
    const active = Array.from(doc.querySelectorAll("nav button"))
      .find((b) => b.getAttribute("aria-current") === "page") ?? null;
    if (active?.dataset.view === "runs") {
      const refresh = $("runs-refresh");
      if (typeof refresh?.focus === "function") return refresh;
    }
    return active;
  }

  function restoreStopFocus({ preferStable = false } = {}) {
    const opener = stopOpener;
    stopOpener = null;
    if (!preferStable && opener && opener.isConnected !== false && (!opener.closest || !opener.closest("[hidden]"))
        && (typeof doc.isShown !== "function" || doc.isShown(opener)) && typeof opener.focus === "function") {
      opener.focus();
      return;
    }
    const target = stableStopFocusTarget();
    if (typeof target?.focus === "function") target.focus();
  }

  function onRunAction(action, input) {
    if (action === "run.stop") {
      askToStop(action, input, `Stop run ${field(input.run_id)}? The run is asked to stop through the control API.`, "Stop the run");
      return;
    }
    const tc = claim("runs-conditions");
    return ask(action, input).then((answer) => {
      if (answer && current("runs-conditions", tc)) renderConditions(doc, $("runs-conditions"), answer, "run.status");
    });
  }

  function onSessionAction(action, input) {
    if (action === "session.stop") {
      askToStop(action, input, `Stop session ${field(input.session_id)}? It is asked to stop through the control API.`,
        "Stop the session");
      return;
    }
    const tc = claim("sessions-conditions"), td = claim("session-detail");
    return ask(action, input).then((answer) => {
      if (!answer) return;
      if (current("sessions-conditions", tc)) renderConditions(doc, $("sessions-conditions"), answer, "session.status");
      if (current("session-detail", td)) renderSession(doc, $("session-detail"), answer);
    });
  }

  // A Stop's answer is drawn in the bar its confirmation is in (#stop-answers), never in a view's own box. The confirmation
  // is shared by every view, so a Stop can be confirmed, or its answer can arrive, while another view is
  // shown; a view's box would then be hidden, and the view's next refresh would replace it. Each answer stays,
  // newest first, until the operator clears them, and a Stop that was not sent says why there as well, so no
  // Stop's outcome is dropped without a word.
  function showStopAnswer(asked, answer, refusal) {
    const what = asked.action === "run.stop" ? `run ${field(asked.input.run_id)}` : `session ${field(asked.input.session_id)}`;
    const entry = doc.createElement("div");
    entry.setAttribute("class", "stop-answer");
    const head = doc.createElement("p");
    const box = doc.createElement("div");
    if (refusal !== undefined) head.textContent = `Stop of ${what}: ${refusal}`;
    else {
      const code = answer !== null && typeof answer === "object" && !Array.isArray(answer) ? answer.code : null;
      head.textContent = `Stop of ${what}, answer code ${field(code)}`;
      renderConditions(doc, box, answer, asked.action);
    }
    entry.appendChild(head);
    entry.appendChild(box);
    const list = $("stop-answers-list");
    list.replaceChildren(entry, ...list.childNodes);
    $("stop-answers").hidden = false;
  }

  function clearStopAnswers() {
    $("stop-answers-list").replaceChildren();
    $("stop-answers").hidden = true;
  }

  async function confirmStop() {
    const asked = pendingStop;
    pendingStop = null;
    $("stop-confirm").hidden = true;
    restoreStopFocus({ preferStable: true });
    if (asked === null) return;
    const refused = {};
    const answer = await ask(asked.action, asked.input, refused);
    showStopAnswer(asked, answer, refused.text);
  }

  function cancelStop() {
    pendingStop = null;
    $("stop-confirm").hidden = true;
    restoreStopFocus();
  }

  // A start's outcome is its own region, "start-outcome": a Start refresh that begins while run.start is in
  // flight takes the conditions region from it, but the start's answer is the one place that says the run
  // started and which run it is. So the newest start's acknowledgement is shown whichever answer lands first.
  let startInFlight = null;   // the "start-outcome" ticket of the start not yet answered, or null
  let startAnswered = null;   // { ticket, answer } of the newest start that answered

  async function startRun() {
    const input = {
      tenant: $("start-tenant").value,
      engine: $("start-engine").value,
      prompt: $("start-prompt").value,
      client_key: $("start-client-key").value || undefined,
    };
    const ts = claim("start-outcome"), tc = claim("start-conditions");
    startInFlight = ts;
    const answer = await ask("run.start", input);
    if (startInFlight === ts) startInFlight = null;
    if (!answer || !current("start-outcome", ts)) return;
    startAnswered = { ticket: ts, answer };
    if (current("start-conditions", tc)) renderConditions(doc, $("start-conditions"), answer, "run.start");
    acknowledgeStart(answer);
  }

  // A started run says so where the start was asked: its answer has no condition to show, and an operator who
  // sees nothing may start it again.
  function acknowledgeStart(answer) {
    if (answer.code !== "started") return;
    const run = answer.run !== null && typeof answer.run === "object" ? answer.run : {};
    const item = doc.createElement("li");
    item.setAttribute("data-label", "STARTED");
    const label = doc.createElement("strong");
    label.textContent = "STARTED";
    item.appendChild(label);
    let words = ` run=${field(run.run_id)} started`;
    if (Object.prototype.hasOwnProperty.call(answer, "duplicate")) words += ` duplicate=${field(answer.duplicate)}`;
    item.appendChild(doc.createTextNode(words));
    const box = $("start-conditions");
    if (!box.children[0]) box.replaceChildren(doc.createElement("ul"));
    box.children[0].appendChild(item);
  }

  async function refreshStart() {
    const tc = claim("start-conditions"), tr = claim("routes-list");
    const racing = startInFlight;   // a start this refresh overtook: its acknowledgement outlives this drawing
    const answer = await ask("routes.refresh");
    if (answer) {
      if (current("start-conditions", tc)) {
        renderConditions(doc, $("start-conditions"), answer, "route.list");
        if (racing !== null && startAnswered !== null && startAnswered.ticket === racing
            && current("start-outcome", racing)) acknowledgeStart(startAnswered.answer);
      }
      if (current("routes-list", tr)) renderRoutes(doc, $("routes-list"), answer);
    }
  }

  async function refreshSessions() {
    const tc = claim("sessions-conditions"), tl = claim("sessions-list"), td = claim("session-detail");
    const answer = await ask("sessions.refresh", { state: "live" });
    if (answer) {
      if (current("sessions-conditions", tc)) renderConditions(doc, $("sessions-conditions"), answer, "session.list");
      if (current("sessions-list", tl)) renderSessions(doc, $("sessions-list"), answer, onSessionAction);
    }
    if (current("session-detail", td)) {
      renderSession(doc, $("session-detail"), null);
      renderTranscript(doc, $("transcript"), null);
    }
  }

  async function refreshApprovals() {
    const ta = claim("approvals");
    const answer = await ask("approvals.refresh", {});
    if (answer && current("approvals", ta)) {
      renderConditions(doc, $("approvals-conditions"), answer, "approval.list");
      renderApprovalList(doc, $("approvals-list"), answer);
    }
  }

  async function refreshPlugins() {
    const tp = claim("plugins");
    const answer = await ask("plugins.refresh");
    if (answer && current("plugins", tp)) {
      renderConditions(doc, $("plugins-conditions"), answer, "plugin.list");
      renderPlugins(doc, $("plugins-list"), answer);
    }
  }

  async function refreshSupervisory() {
    const ticket = claim("supervisory");
    if (dispatch) {
      const snapshot = await dispatch({ op: "supervisory.snapshot", params: {} });
      if (!current("supervisory", ticket)) return;
      applySupervisorySnapshot(supervisory, snapshot);
    }
    stopPlayer = renderSupervisoryView(doc, $("supervisory-root"), supervisory, {
      async onJump(story, changed) {
        if (story.kind === "digest") return true;
        const result = await ask("story.open", { story_id: story.story_id ?? story.id });
        if (result?.code !== "ok" || !result.story) return false;
        if (changed && current("supervisory", ticket)) await refreshSupervisory();
        return true;
      },
      async onPin(rung, pinned) {
        if (!dispatch) return;
        const result = await dispatch({ op: "supervisory.pin", params: { rung: pinned ? rung : null } });
        if (current("supervisory", ticket) && result?.rung) await refreshSupervisory();
      },
      async onAction(action, input) {
        const result = await ask(action, input);
        if (result?.updated && current("supervisory", ticket)) await refreshSupervisory();
      },
    });
  }

  motion?.addEventListener?.("change", (event) => {
    supervisory.reducedMotion = event.matches;
    if (stopPlayer) refreshSupervisory();
  });

  const REFRESH = {
    runs: refreshRuns, start: refreshStart, sessions: refreshSessions, approvals: refreshApprovals, plugins: refreshPlugins,
    supervisory: refreshSupervisory,
  };

  function show(view) {
    if (!Object.hasOwn(REFRESH, view)) return;
    if (view !== "supervisory") {
      claim("supervisory");
      stopPlayer?.();
      stopPlayer = null;
    }
    for (const section of doc.querySelectorAll("main > section")) section.hidden = section.dataset.view !== view;
    for (const button of doc.querySelectorAll("nav button")) {
      if (button.dataset.view === view) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }
    return REFRESH[view]();
  }

  for (const button of doc.querySelectorAll("nav button")) button.addEventListener("click", () => show(button.dataset.view));
  $("runs-refresh").addEventListener("click", refreshRuns);
  $("stop-confirm-yes").addEventListener("click", confirmStop);
  $("stop-confirm-no").addEventListener("click", cancelStop);
  if (typeof doc.addEventListener === "function") {
    doc.addEventListener("keydown", (event) => {
      if (event && event.key === "Escape" && pendingStop !== null) cancelStop();
    });
  }
  $("stop-answers-clear").addEventListener("click", clearStopAnswers);
  $("start-run").addEventListener("click", startRun);
  renderApproval(doc, $("core-approval"), null, { held: HELD["approval.answer"] });
  return show("runs");
}

startWindow(document, inertTransport());
