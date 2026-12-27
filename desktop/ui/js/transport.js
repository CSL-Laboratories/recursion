// How the desktop's window reaches the control API.
//
// This build is inert: it has no proxy, so every call answers control_api_unavailable, not delivered, and
// nothing leaves the window. The next slice adds the Rust proxy (one command, control_call(method, params),
// and one follow channel); it is the window's only way to the daemon. The window never opens a connection,
// never speaks HTTP to the daemon, and sends nothing when it closes: closing ends observation only.

import { HELD, METHODS } from "./actions.js";

export const INERT_DETAIL = "desktop_inert: this build has no proxy, so nothing is sent";

export class RefusedHere extends Error {}

export function inertTransport() {
  return Object.freeze({
    kind: "inert",
    async call() {
      return { code: "control_api_unavailable", delivered: false, detail: INERT_DETAIL };
    },
  });
}

function plainObject(value) {
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sameJson(a, b, depth = 0, left = new Set(), right = new Set()) {
  if (depth > 64 || left.has(a) || right.has(b)) return false;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return a === b;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a) ? a.length !== b.length : !plainObject(a) || !plainObject(b)) return false;
  const keys = Object.keys(a);
  if (keys.length !== Object.keys(b).length) return false;
  left.add(a);
  right.add(b);
  const match = keys.every((key) => Object.hasOwn(b, key) && sameJson(a[key], b[key], depth + 1, left, right));
  left.delete(a);
  right.delete(b);
  return match;
}

function detached(value) {
  try {
    return structuredClone(value);
  } catch {
    try {
      return JSON.parse(JSON.stringify(value));
    } catch {
      throw new RefusedHere("cannot copy replay data");
    }
  }
}

// Answers from recorded exchanges ({method, params, answer}), for checks and demonstrations. A call no
// exchange matches is a fault of the caller, not an answer.
export function replayTransport(exchanges) {
  const calls = [];
  return {
    kind: "replay",
    calls,
    async call(method, params) {
      calls.push({ method, params: detached(params) });
      const hit = exchanges.find((e) => e.method === method && sameJson(e.params, params));
      if (!hit) throw new RefusedHere(`no recorded exchange for ${method}`);
      return detached(hit.answer);
    },
  };
}

// The one way a view sends: only a method the desktop may call, never a held action or a held method under
// another action's name, and only through the transport. action is the actions.json name, built is the
// builder's {method, params}.
export async function send(transport, action, built) {
  if (built === null || typeof built !== "object") throw new RefusedHere("invalid request");
  const { method, params } = built;
  if (typeof method !== "string") throw new RefusedHere("invalid request");
  if (typeof transport?.call !== "function") throw new RefusedHere("invalid transport");
  for (const name of [action, method]) {
    if (Object.prototype.hasOwnProperty.call(HELD, name)) throw new RefusedHere(`${name} is held: ${HELD[name]}`);
  }
  if (!METHODS.includes(method)) throw new RefusedHere(`${method} is not a method the desktop may call`);
  return transport.call(method, params);
}
