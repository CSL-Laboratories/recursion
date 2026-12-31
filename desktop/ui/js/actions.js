// The desktop's control requests: one builder per action of desktop/tests/fixtures/actions.json.
//
// Each builder returns {method, params} and nothing else: the request the CLI sends for the same action
// (proven for the run verbs by desktop/tests/check_actions.py), or the request SPINE's draft fixture shows,
// with the differences actions.json names. The proxy, not this file, frames it as
// {"op": "control", "method", "params"}. A builder refuses input the method's schema refuses, so nothing is
// sent that the daemon must refuse for its shape; it adds no field of its own.

import { legibleLine } from "./model.js";

export const SURFACE = "desktop";

// The methods the desktop's actions use: the only ones its proxy is to pass. Each has a row in SPINE's draft
// table that the page may call and that is not of the manage scope (desktop/tests/fixtures/spine-rows.json).
export const METHODS = Object.freeze([
  "run.list", "run.status", "run.stop", "run.start", "route.list", "plugin.list",
  "session.list", "session.status", "session.start", "session.turn", "session.interrupt", "session.stop",
  "events.read", "events.follow", "approval.list", "approval.open", "approval.answer",
  "surface.prefs.get", "workspace.diff",
]);

// Built but not sent: approval.v1 has no "desktop" surface yet (lane DESKTOP questions.md, Q3).
export const HELD = Object.freeze({
  "approval.open": "approval_surface_undecided",
  "approval.answer": "approval_surface_undecided",
});

const RUN_ID = /^[A-Za-z0-9_-]{1,64}$/;
const SESSION_ID = /^ses-[A-Za-z0-9_-]{1,60}$/;
const TURN_ID = /^turn-[A-Za-z0-9_-]{1,59}$/;
const APPROVAL_ID = /^apr-[A-Za-z0-9_-]{1,60}$/;
const LOG_ID = /^(ses-[A-Za-z0-9_-]{1,60}|run:[A-Za-z0-9_-]{1,64})$/;
const ENGINE = /^[a-z][a-z0-9_]{0,31}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const SESSION_STATES = new Set(["idle", "live", "stop_pending", "ended"]);
const APPROVAL_STATES = new Set(["pending", "approved", "denied", "expired", "consumed", "vetoed"]);

export class ActionError extends Error {}

function isMapping(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function need(ok, what) {
  if (!ok) throw new ActionError(what);
}

function text(value, what) {
  need(typeof value === "string" && value.length > 0, `${what} must be non-empty text`);
  return value;
}

function id(value, pattern, what) {
  need(typeof value === "string" && pattern.test(value), `${what} is not a valid ${what}`);
  return value;
}

function count(value, min, max, what) {
  need(Number.isInteger(value) && value >= min && value <= max, `${what} must be a whole number from ${min} to ${max}`);
  return value;
}

function cursor(value) {
  need(value !== null && typeof value === "object" && !Array.isArray(value), "cursor must be the cursor last given");
  const keys = Object.keys(value).sort().join(",");
  need(keys === "epoch,seq,session_id", "cursor must be the cursor last given, unchanged");
  // common.v1 epoch: 1 or more (a fresh log is read from epoch 1, seq 0).
  count(value.epoch, 1, Number.MAX_SAFE_INTEGER, "cursor.epoch");
  count(value.seq, 0, Number.MAX_SAFE_INTEGER, "cursor.seq");
  id(value.session_id, LOG_ID, "log id");
  return { epoch: value.epoch, session_id: value.session_id, seq: value.seq };
}

function request(method, params) {
  return { method, params };
}

function hexBytes(n, random) {
  const bytes = new Uint8Array(n);
  random(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// command_id: a random part made once per process (96 bits), then a counter (common.v1 command_id).
export function commandIdMinter(random = (b) => globalThis.crypto.getRandomValues(b)) {
  const prefix = `desktop-${hexBytes(12, random)}`;
  let n = 0;
  return () => {
    n += 1;
    return `${prefix}.${n}`;
  };
}

// The CLI's order, and client_key only when one is given (control/cli.py).
function startRun({ tenant, engine, prompt, client_key }) {
  const params = { tenant: text(tenant, "tenant"), engine: text(engine, "engine"), prompt: text(prompt, "prompt") };
  if (client_key) params.client_key = text(client_key, "client key");
  return request("run.start", params);
}

export function makeActions(mint = commandIdMinter()) {
  return Object.freeze({
    "runs.refresh": () => request("run.list", {}),
    "runs.refresh.next": ({ after }) => request("run.list", { after: id(after, RUN_ID, "run id") }),
    "run.open": ({ run_id }) => request("run.status", { run_id: id(run_id, RUN_ID, "run id") }),
    "run.stop": ({ run_id }) => request("run.stop", { run_id: id(run_id, RUN_ID, "run id") }),
    "run.start": startRun,
    "run.start.keyed": (input) => {
      need(Boolean(input.client_key), "a keyed start needs a client key");
      return startRun(input);
    },
    "routes.refresh": () => request("route.list", {}),
    "plugins.refresh": () => request("plugin.list", {}),
    "sessions.refresh": ({ state, limit }) => {
      const params = {};
      if (state !== undefined) {
        need(SESSION_STATES.has(state), "state is not a session state");
        params.state = state;
      }
      if (limit !== undefined) params.limit = count(limit, 1, 1000, "limit");
      return request("session.list", params);
    },
    "session.open": ({ session_id }) => request("session.status", { session_id: id(session_id, SESSION_ID, "session id") }),
    "session.start": ({ tenant, workspace, engine, model = null, prompt }) => {
      const params = { command_id: mint(), tenant: text(tenant, "tenant") };
      if (workspace !== undefined) {
        need(workspace !== null && typeof workspace === "object", "workspace must name a folder");
        const ws = { path: text(workspace.path, "workspace path") };
        if (workspace.mode !== undefined) {
          need(workspace.mode === "direct" || workspace.mode === "worktree", "workspace mode is direct or worktree");
          ws.mode = workspace.mode;
        }
        if (workspace.base_ref !== undefined) ws.base_ref = text(workspace.base_ref, "base ref");
        params.workspace = ws;
      }
      if (engine !== undefined) {
        need(model === null || (typeof model === "string" && model.length > 0), "model must be a name or null");
        params.hand_pick = { engine: id(engine, ENGINE, "engine name"), model };
      }
      if (prompt !== undefined) params.prompt = text(prompt, "prompt");
      return request("session.start", params);
    },
    "session.turn": ({ session_id, text: words, expected_revision }) => request("session.turn", {
      command_id: mint(),
      session_id: id(session_id, SESSION_ID, "session id"),
      text: text(words, "text"),
      expected_revision: count(expected_revision, 1, Number.MAX_SAFE_INTEGER, "expected revision"),
    }),
    "session.interrupt": ({ session_id, expected_turn_id }) => request("session.interrupt", {
      command_id: mint(),
      session_id: id(session_id, SESSION_ID, "session id"),
      expected_turn_id: id(expected_turn_id, TURN_ID, "turn id"),
    }),
    "session.stop": ({ session_id, scope }) => {
      need(scope === "self" || scope === "subtree", "scope is self or subtree");
      return request("session.stop", { command_id: mint(), session_id: id(session_id, SESSION_ID, "session id"), scope });
    },
    "transcript.read": ({ cursor: at, limit }) => {
      const params = { cursor: cursor(at) };
      if (limit !== undefined) params.limit = count(limit, 1, 1000, "limit");
      params.projection = "transcript";
      return request("events.read", params);
    },
    "transcript.follow": ({ cursor: at, wait_ms }) => request("events.follow", {
      cursor: cursor(at),
      projection: "transcript",
      wait_ms: count(wait_ms, 0, 30000, "wait"),
    }),
    "approvals.refresh": ({ state = "pending" } = {}) => {
      need(APPROVAL_STATES.has(state), "state is not an approval state");
      return request("approval.list", { state });
    },
    "approval.open": ({ approval_id }) => request("approval.open", {
      command_id: mint(),
      approval_id: id(approval_id, APPROVAL_ID, "approval id"),
      surface: SURFACE,
    }),
    // Answers only the record approval.open gave: its digest and revision. A summary from approval.list has
    // neither the lines that were shown nor the digest, and is refused. So is a record with no line a person
    // could read: the approval region draws no answer buttons for it (legibleLine, for both).
    "approval.answer": ({ approval, answer }) => {
      need(approval !== null && typeof approval === "object", "an answer needs the opened request");
      need(Array.isArray(approval.rendered) && approval.rendered.some(legibleLine),
        "an answer needs the request as it was shown");
      need(answer === "approve" || answer === "deny", "the answer is approve or deny");
      return request("approval.answer", {
        command_id: mint(),
        approval_id: id(approval.approval_id, APPROVAL_ID, "approval id"),
        digest: id(approval.digest, SHA256, "digest"),
        answer,
        expected_revision: count(approval.revision, 1, Number.MAX_SAFE_INTEGER, "revision"),
        surface: SURFACE,
      });
    },
    "prefs.read": () => request("surface.prefs.get", { surface: SURFACE }),
    "diff.read": ({ session_id, turn_id }) => {
      const params = { session_id: id(session_id, SESSION_ID, "session id") };
      if (turn_id !== undefined) params.turn_id = id(turn_id, TURN_ID, "turn id");
      return request("workspace.diff", params);
    },
  });
}

export const SUPERVISORY_ACTION_NAMES = Object.freeze(["story.open", "story.pin", "story.reply", "feed.post", "feed.save", "card.visible", "card.decide"]);
const HUMAN_PRINCIPAL = /^human:[a-z0-9][a-z0-9._-]{0,63}$/;

function plainObject(value) {
  if (!isMapping(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function makeSupervisoryActions(mint = commandIdMinter()) {
  const build = (method, params) => request(method, { command_id: mint(), ...params });
  const story = (value) => ({ story_id: id(value, /^st_[0-9a-f]{16}$/, "story_id") });
  const flag = (value, name) => {
    need(typeof value === "boolean", name + " must be boolean");
    return value;
  };
  const card = ({ principal_id, card_digest, params_digest }) => {
    need(typeof principal_id === "string" && HUMAN_PRINCIPAL.test(principal_id), "E_CARD_AGENT_APPROVER");
    const digest = /^sha256:[0-9a-f]{64}$/;
    return { principal_id, card_digest: id(card_digest, digest, "card_digest"),
      params_digest: id(params_digest, digest, "params_digest") };
  };
  const builders = {
    "story.open": ({ story_id }) => build("story.open", story(story_id)),
    "story.pin": ({ story_id, pinned }) => build("story.pin", { ...story(story_id), pinned: flag(pinned, "pinned") }),
    "story.reply": ({ story_id, text: words }) => {
      need(text(words, "text").trim(), "reply cannot be blank");
      return build("story.reply", { ...story(story_id), text: words, is_approval: false });
    },
    "feed.post": ({ project_id, body }) => {
      need(plainObject(body), "body must be a plain object");
      return build("feed.post", { project_id: id(project_id, /^[a-z0-9_.-]{1,64}$/, "project_id"), body });
    },
    "feed.save": ({ story_id }) => build("feed.save", story(story_id)),
    "card.visible": (input) => build("card.visible", card(input)),
    "card.decide": (input) => {
      const { decision, dwell_ms, story_id, card_id, decision_id, reread_scrolled, reread_suffix, signoff } = input;
      const params = { ...card(input), decision, dwell_ms };
      if (story_id !== undefined) Object.assign(params, story(story_id));
      if (card_id !== undefined) params.card_id = id(card_id, /^[!-~]{1,128}$/, "card_id");
      if (decision_id !== undefined) params.decision_id = id(decision_id, /^[!-~]{1,128}$/, "decision_id");
      need(decision === "approve" || decision === "deny", "decision must be approve or deny");
      count(dwell_ms, 0, Number.MAX_SAFE_INTEGER, "dwell_ms");
      if (signoff !== undefined) {
        need(plainObject(signoff), "signoff must be a plain object");
        const { sig_b64u, nonce, user_presence_attested, issued_at_ms, ttl_ms, message } = signoff;
        id(sig_b64u, /^[A-Za-z0-9_-]{86}$/, "sig_b64u");
        id(nonce, /^[!-~]{1,128}$/, "nonce");
        need(user_presence_attested === true, "user presence required");
        params.signoff = { sig_b64u, nonce, user_presence_attested };
        if (issued_at_ms !== undefined) params.signoff.issued_at_ms = count(issued_at_ms, 0, Number.MAX_SAFE_INTEGER, "issued_at_ms");
        if (ttl_ms !== undefined) params.signoff.ttl_ms = count(ttl_ms, 1, 3600000, "ttl_ms");
        if (message !== undefined) params.signoff.message = text(message, "message");
      }
      if (reread_scrolled !== undefined) params.reread_scrolled = flag(reread_scrolled, "reread_scrolled");
      if (reread_suffix !== undefined) params.reread_suffix = id(reread_suffix, /^(?:[0-9a-f]{6})?$/, "reread_suffix");
      return build("card.decide", params);
    },
  };
  return Object.freeze(Object.fromEntries(SUPERVISORY_ACTION_NAMES.map((name) => [name, (input) => {
    need(plainObject(input), "action input must be a plain object");
    return builders[name](input);
  }])));
}

export function toWorkspaceSupervisoryDispatch(built, context = {}) {
  need(SUPERVISORY_ACTION_NAMES.includes(built?.method), "unknown supervisory action");
  const params = { ...built.params };
  if (built.method === "story.reply") {
    params.is_approval = false;
    if (context.author_principal !== undefined) {
      params.author_principal = id(context.author_principal, HUMAN_PRINCIPAL, "author_principal");
    }
  } else if (built.method === "card.decide" && Object.hasOwn(params, "reread_suffix")) {
    params.typed_digest_suffix = params.reread_suffix;
  }
  return { op: "supervisory." + built.method, params };
}
