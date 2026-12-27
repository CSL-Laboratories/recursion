"""Core workspace view ES modules: ``SANITIZE_JS`` and ``MODEL_JS``.

Served natively under ``/workspace/sanitize.js`` and ``/workspace/model.js`` by
``gui.workspace``. Kept byte-for-byte identical to ``desktop/ui/js/sanitize.js``
and ``desktop/ui/js/model.js``.
"""

from __future__ import annotations

__all__ = ("SANITIZE_JS", "MODEL_JS")

SANITIZE_JS = r"""// Engine text to inert display text: the TUI's rules (core/recursion_core/tui/sanitize.py), for a window.
//
// Drawing text with textContent already keeps markup out. These rules also keep out what text alone can
// do: escape and control sequences, bidi controls and invisible characters never reach the screen; each
// becomes a visible marker such as [OSC 52] in white square brackets, so nothing is hidden either. Held
// to desktop/tests/fixtures/sanitize.json, which is checked against the TUI's own function.
// Code points are written as numbers on purpose: no invisible character appears in this file.

const MAX_SEQ = 4096;
const EXTRA = new Set([0x034f, 0x115f, 0x1160, 0x3164, 0xffa0]);
const STRING_INTRO = new Map([["]", "OSC"], ["P", "DCS"], ["X", "SOS"], ["^", "PM"], ["_", "APC"]]);
const C1_STRING = new Map([[0x9d, "OSC"], [0x90, "DCS"], [0x98, "SOS"], [0x9e, "PM"], [0x9f, "APC"]]);
const NAMED = new Map([[0x07, "BEL"], [0x08, "BS"], [0x7f, "DEL"], [0x0b, "VT"], [0x0c, "FF"], [0x18, "CAN"], [0x1a, "SUB"]]);
const INVISIBLE = /^[\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zl}\p{Zp}]$/u;
const OPEN = String.fromCodePoint(0x27e6);
const CLOSE = String.fromCodePoint(0x27e7);
const ESC = 0x1b;
const BEL = 0x07;
const ST = 0x9c;
const CAN = 0x18;
const SUB = 0x1a;

const GROUND = 0;
const AFTER_ESC = 1;
const ESC_INT = 2;
const CSI = 3;
const STR = 4;
const STR_ESC = 5;

export function marker(name) {
  return OPEN + name + CLOSE;
}

// Unicode 15.1 and 16 additions, in the same order as tui/sanitize.py's _POST_15_0_RANGES.
const POST_15_0 = [
  [0x0897, 0x0897], [0x1b4e, 0x1b4f], [0x1b7f, 0x1b7f], [0x1c89, 0x1c8a], [0x2427, 0x2429],
  [0x2ffc, 0x2fff], [0x31e4, 0x31e5], [0x31ef, 0x31ef], [0xa7cb, 0xa7cd], [0xa7da, 0xa7dc],
  [0x105c0, 0x105f3], [0x10d40, 0x10d65], [0x10d69, 0x10d85], [0x10d8e, 0x10d8f], [0x10ec2, 0x10ec4],
  [0x10efc, 0x10efc], [0x11380, 0x11389], [0x1138b, 0x1138b], [0x1138e, 0x1138e], [0x11390, 0x113b5],
  [0x113b7, 0x113c0], [0x113c2, 0x113c2], [0x113c5, 0x113c5], [0x113c7, 0x113ca], [0x113cc, 0x113d5],
  [0x113d7, 0x113d8], [0x113e1, 0x113e2], [0x116d0, 0x116e3], [0x11bc0, 0x11be1], [0x11bf0, 0x11bf9],
  [0x11f5a, 0x11f5a], [0x13460, 0x143fa], [0x16100, 0x16139], [0x16d40, 0x16d79], [0x18cff, 0x18cff],
  [0x1cc00, 0x1ccf9], [0x1cd00, 0x1ceb3], [0x1e5d0, 0x1e5fa], [0x1e5ff, 0x1e5ff], [0x1f8b2, 0x1f8bb],
  [0x1f8c0, 0x1f8c1], [0x1fa89, 0x1fa89], [0x1fa8f, 0x1fa8f], [0x1fabe, 0x1fabe], [0x1fac6, 0x1fac6],
  [0x1fadc, 0x1fadc], [0x1fadf, 0x1fadf], [0x1fae9, 0x1fae9], [0x1fbcb, 0x1fbef], [0x2ebf0, 0x2ee5d],
];

function assignedAfter15(o) {
  if (o < POST_15_0[0][0] || o > POST_15_0.at(-1)[1]) return false;
  let lo = 0, hi = POST_15_0.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const [first, last] = POST_15_0[mid];
    if (o < first) hi = mid;
    else if (o > last) lo = mid + 1;
    else return true;
  }
  return false;
}

function isMarked(o, ch) {
  if (o < 0x20 || o === 0x7f || (o >= 0x80 && o <= 0x9f)) return true;
  if ((o >= 0xfe00 && o <= 0xfe0f) || (o >= 0xe0100 && o <= 0xe01ef)) return true;
  if (o < 0x80) return false;
  if (EXTRA.has(o) || assignedAfter15(o)) return true;
  return INVISIBLE.test(ch);
}

function hex(o, width) {
  return o.toString(16).toUpperCase().padStart(width, "0");
}

function charMarker(o) {
  if (NAMED.has(o)) return marker(NAMED.get(o));
  if (o < 0x20) return marker("^" + String.fromCharCode(o + 0x40));
  if (o >= 0x80 && o <= 0x9f) return marker("C1 " + hex(o, 2));
  return marker("U+" + hex(o, 4));
}

function asText(value) {
  try {
    return String(value);
  } catch {
    return "[unprintable value]";
  }
}

export class OutputSanitizer {
  constructor() {
    this.state = GROUND;
    this.kind = "";
    this.buf = [];
    this.len = 0;
    this.cr = false;
    this.high = "";
  }

  feed(text) {
    const out = [];
    text = this.high + asText(text);
    const last = text.charCodeAt(text.length - 1);
    this.high = last >= 0xd800 && last <= 0xdbff ? text.slice(-1) : "";
    if (this.high) text = text.slice(0, -1);
    // Only plain text in ground state can bypass the parser. A pending CR needs its next character.
    const plain = /[\x20-\x7e]+/y;
    for (let i = 0; i < text.length;) {
      plain.lastIndex = i;
      if (this.state === GROUND && !this.cr && plain.test(text)) {
        out.push(text.slice(i, plain.lastIndex));
        i = plain.lastIndex;
        continue;
      }
      const ch = String.fromCodePoint(text.codePointAt(i));
      this.step(ch, out);
      i += ch.length;
    }
    return out.join("");
  }

  flush() {
    const out = [];
    if (this.high) {
      this.step(this.high, out);
      this.high = "";
    }
    if (this.cr) {
      out.push(marker("CR"));
      this.cr = false;
    }
    if (this.state !== GROUND) this.end(out, "unterminated");
    return out.join("");
  }

  step(ch, out) {
    const o = ch.codePointAt(0);
    if (this.cr) {
      this.cr = false;
      if (o === 0x0a) {
        out.push("\n");
        return;
      }
      out.push(marker("CR"));
    }
    switch (this.state) {
      case GROUND:
        this.ground(o, ch, out);
        break;
      case AFTER_ESC:
        this.afterEsc(o, ch, out);
        break;
      case ESC_INT:
        if (o === CAN || o === SUB) this.end(out, "aborted");
        else if (o >= 0x20 && o <= 0x2f) this.grow(ch, out);
        else this.end(out);
        break;
      case CSI:
        if (o === CAN || o === SUB) this.end(out, "aborted");
        else if (o === ESC) {
          this.end(out, "aborted");
          this.begin(AFTER_ESC, "ESC");
        } else if (o >= 0x40 && o <= 0x7e) this.end(out);
        else this.grow(ch, out);
        break;
      case STR:
        if ((o === BEL && this.kind === "OSC") || o === ST) this.end(out);
        else if (o === ESC) this.state = STR_ESC;
        else if (o === CAN || o === SUB) this.end(out, "aborted");
        else this.grow(ch, out);
        break;
      default: // STR_ESC: ESC \ is ST; any other ESC ends the string and starts a new escape
        if (ch === "\\") this.end(out);
        else {
          this.end(out, "aborted");
          this.begin(AFTER_ESC, "ESC");
          this.afterEsc(o, ch, out);
        }
    }
  }

  ground(o, ch, out) {
    if (!isMarked(o, ch)) out.push(ch);
    else if (o === 0x0a) out.push("\n");
    else if (o === 0x09) out.push("    ");
    else if (o === 0x0d) this.cr = true;
    else if (o === ESC) this.begin(AFTER_ESC, "ESC");
    else if (o === 0x9b) this.begin(CSI, "CSI");
    else if (C1_STRING.has(o)) this.begin(STR, C1_STRING.get(o));
    else out.push(charMarker(o));
  }

  afterEsc(o, ch, out) {
    if (ch === "[") this.begin(CSI, "CSI");
    else if (STRING_INTRO.has(ch)) this.begin(STR, STRING_INTRO.get(ch));
    else if (o === ESC) {
      this.end(out);
      this.begin(AFTER_ESC, "ESC");
    } else if (o === CAN || o === SUB) this.end(out, "aborted");
    else if (o >= 0x20 && o <= 0x2f) {
      this.state = ESC_INT;
      this.grow(ch, out);
    } else this.end(out);
  }

  begin(state, kind) {
    this.state = state;
    this.kind = kind;
    this.buf = [];
    this.len = 0;
  }

  grow(ch, out) {
    this.len += 1;
    if (this.buf.length < 8) this.buf.push(ch);
    if (this.len > MAX_SEQ) this.end(out, "overlong");
  }

  end(out, note = "") {
    let name = this.kind;
    if (name === "OSC") {
      const num = this.buf.join("").split(";", 1)[0];
      if (/^[0-9]+$/.test(num)) name = "OSC " + num;
    }
    out.push(marker(note ? name + " " + note : name));
    this.begin(GROUND, "");
  }
}

export function sanitize(text) {
  const s = new OutputSanitizer();
  return s.feed(text) + s.flush();
}

function cutUtf16(text, limit) {
  if (text.length <= limit) return text;
  if (limit > 0) {
    const high = text.charCodeAt(limit - 1);
    const low = text.charCodeAt(limit);
    if (high >= 0xd800 && high <= 0xdbff && low >= 0xdc00 && low <= 0xdfff) limit -= 1;
  }
  return text.slice(0, limit);
}

// What Python's str() gives for a JSON value, so a row reads exactly as the CLI's and the TUI's do. Held to
// desktop/tests/fixtures/pystr.json, which is written by Python and checked against str() and the TUI's field().
//
// What JSON.parse has already dropped cannot be given back, and is not guessed at. A whole-valued number is
// shown as its integer digits, whatever its size (through BigInt, so never with ".0" or an exponent), as
// Python shows an integer: the control answers' revisions, positions and counts are integers. So a float
// written 2.0 reads "2", -0.0 reads "0", and one written 1e21 reads as its integer digits, where Python
// prints 2.0, -0.0 and 1e+21; and an integer past 2**53 may differ in its last digits from the wire's,
// because JSON.parse has already rounded it. An object lists integer-like keys first, where Python keeps the
// text's order. The fixture's "lost" list names each of these. Only a number with a fraction is a float here.
export function pyStr(value) {
  const pieces = typeof value === "string" ? [value] : pyRepr(value, 0, new Set());
  let out = "";
  for (const piece of pieces) {
    if (out.length + piece.length > MAX_REPR_CHARS) {
      return cutUtf16(out + piece, MAX_REPR_CHARS - 3) + "...";
    }
    out += piece;
  }
  return out;
}

// Containers below the value's top level that are drawn; a deeper one is drawn as the marker
// gui/surface.py's _withhold draws (_MAX_DEPTH = 64), so a deep answer is drawn, never a crash.
const MAX_REPR_DEPTH = 64;
const MAX_REPR_CHARS = 65536;
const NESTED_TOO_DEEPLY = "[withheld: nested too deeply to show]";

// Yield pieces so the caller can stop traversing a shared graph as soon as the budget is spent.
// Only ancestors are recursive: a sibling may legitimately show the same object again.
function* pyRepr(value, depth, active) {
  if (value === null || value === undefined) yield "None";
  else if (value === true) yield "True";
  else if (value === false) yield "False";
  else if (typeof value === "number") yield Number.isInteger(value) ? BigInt(value).toString() : pyFloat(value);
  else if (typeof value === "string") yield pyText(value);
  else if (depth > MAX_REPR_DEPTH) yield pyText(NESTED_TOO_DEEPLY);
  else if (active.has(value)) yield Array.isArray(value) ? "[...]" : "{...}";
  else {
    active.add(value);
    const list = Array.isArray(value);
    yield list ? "[" : "{";
    let first = true;
    for (const item of list ? value : Object.keys(value)) {
      if (!first) yield ", ";
      first = false;
      if (!list) {
        yield pyText(item);
        yield ": ";
      }
      yield* pyRepr(list ? item : value[item], depth + 1, active);
    }
    yield list ? "]" : "}";
    active.delete(value);
  }
}

// Python's repr() of a float with a fraction (every whole value is shown as an integer above, so x here is
// below 2**53 in size): the shortest digits that read back as the same value (as JavaScript's own), plain
// from 1e-4 up, and below that as d.ddde-XX with at least two exponent digits.
function pyFloat(x) {
  if (Number.isNaN(x)) return "nan";
  if (x === Infinity) return "inf";
  if (x === -Infinity) return "-inf";
  const [mantissa, power] = x.toExponential().split("e");
  const exp = Number(power);
  if (exp < -4) return mantissa + "e-" + String(-exp).padStart(2, "0");
  const sign = mantissa.startsWith("-") ? "-" : "";
  const digits = mantissa.replace("-", "").replace(".", "");
  if (exp < 0) return sign + "0." + "0".repeat(-exp - 1) + digits;
  return sign + digits.slice(0, exp + 1) + "." + digits.slice(exp + 1);
}

// Python's repr() of a str: double quotes only when the text holds a single quote and no double quote; a
// backslash and the chosen quote escaped; tab, newline and carriage return by name; any other character
// Python does not print (controls, format and private-use characters, surrogates, unassigned code points,
// separators other than the space) as \xhh, \uhhhh or \Uhhhhhhhh.
const PY_UNPRINTABLE = /^[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}]$/u;
const PY_NAMED = new Map([["\t", "\\t"], ["\n", "\\n"], ["\r", "\\r"]]);

function pyText(text) {
  text = cutUtf16(text, MAX_REPR_CHARS);
  const quote = text.includes("'") && !text.includes('"') ? '"' : "'";
  let out = quote;
  for (const ch of text) {
    if (out.length >= MAX_REPR_CHARS) break;
    const o = ch.codePointAt(0);
    if (ch === quote || ch === "\\") out += "\\" + ch;
    else if (PY_NAMED.has(ch)) out += PY_NAMED.get(ch);
    else if (ch === " " || !PY_UNPRINTABLE.test(ch)) out += ch;
    else if (o <= 0xff) out += "\\x" + o.toString(16).padStart(2, "0");
    else if (o <= 0xffff) out += "\\u" + o.toString(16).padStart(4, "0");
    else out += "\\U" + o.toString(16).padStart(8, "0");
  }
  return out + quote;
}

// A value shown on one row: sanitized, and a newline shown as a marker.
export function field(value) {
  return sanitize(pyStr(value)).replaceAll("\n", marker("LF"));
}
"""

MODEL_JS = r"""// How the desktop reads control API answers: the CLI's and the TUI's rules (core/recursion_core/tui/protocol.py).
//
// The same labels and words (REFUSED, UNCERTAIN, STALE, UNRECONCILED, UNAVAILABLE), so a condition reads the
// same on every surface and without colour; and the same walk over run.list's pages (with a desktop-only
// LIST_FOLLOW_MAX_ROWS memory cap on multi-page joins), so every run is read.
// Held to desktop/tests/fixtures/conditions.json and walks.json, both checked against the TUI's functions.

import { field, pyStr } from "./sanitize.js";

export const UNAVAILABLE = "control_api_unavailable";
export const SUCCESS = new Set(["ok", "started", "stopped"]);
export const UNCERTAIN_CODES = new Set(["pending"]);
export const LABELS = Object.freeze(["UNAVAILABLE", "UNRECONCILED", "STALE", "REFUSED", "UNCERTAIN"]);
export const LIST_FOLLOW_MAX_PAGES = 100000;
export const LIST_FOLLOW_MAX_ROWS = 250000;
export const LIST_INCOMPLETE = "list_incomplete";

function isMapping(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function has(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function get(obj, key, fallback) {
  return has(obj, key) ? obj[key] : fallback;
}

function runsOf(answer) {
  const runs = answer.runs;
  if (Array.isArray(runs)) return runs.filter(isMapping);
  return isMapping(answer.run) ? [answer.run] : [];
}

// A Stop was asked for this run and not confirmed.
export function stopUnconfirmed(run) {
  if (run.state === "stopped") return false;
  return run.state === "stop_pending" || isMapping(run.stop);
}

function noteRecording(found, stop) {
  if (stop.recorded !== false) return;
  const id = get(stop, "run_id", null);
  found.push(["UNCERTAIN", `run=${pyStr(id)}:record`, `run=${field(id)}: stop registry record not saved`]);
}

// [label, subject, text] for each condition one answer exposes. Nothing the answer says is dropped. This is
// the TUI's rule for an answer to a run method, held to its vectors; a view reads every answer through
// conditionsFor below, which hands only run answers to it.
export function keyedConditions(answer) {
  const code = get(answer, "code", null);
  const found = [];
  if (code === UNAVAILABLE) {
    found.push(["UNAVAILABLE", "api", `control API unavailable: ${field(get(answer, "detail", "no answer"))}`]);
  } else if (UNCERTAIN_CODES.has(code)) {
    found.push(["UNCERTAIN", `run=${pyStr(get(answer, "run_id", null))}`,
      `stop not confirmed for run=${field(get(answer, "run_id", null))}: ` +
      `reason=${field(get(answer, "reason", "unknown"))}; run may still be running`]);
  } else if (!SUCCESS.has(code)) {
    const what = get(answer, "detail", get(answer, "run_id", ""));
    found.push(["REFUSED", "answer", `${field(code)} ${field(what)}`.trim()]);
  }
  if (answer.stale === true) found.push(["STALE", "answer", "API marked this answer stale"]);
  for (const run of runsOf(answer)) {
    if (stopUnconfirmed(run)) {
      const reason = isMapping(run.stop) ? get(run.stop, "reason", null) : null;
      found.push(["UNRECONCILED", `run=${pyStr(get(run, "run_id", null))}`,
        `run=${field(get(run, "run_id", null))} state=${field(get(run, "state", null))} ` +
        `reason=${field(reason)}: stop requested, cleanup not confirmed`]);
    }
  }
  if (answer.reconciliation === "unreconciled") found.push(["UNRECONCILED", "api", "API reports unreconciled state"]);
  return found;
}

// The session an answer is about: session.stop names it, the other session methods return the record.
function sessionOf(answer) {
  if (typeof answer.session_id === "string") return answer.session_id;
  return isMapping(answer.session) && typeof answer.session.session_id === "string" ? answer.session.session_id : null;
}

// The Stop results (stop.result.v1) an answer carries: session.stop's one per run, and the Stop
// session.interrupt fell back to.
function stopResults(answer) {
  const found = Array.isArray(answer.runs) ? answer.runs.filter(isMapping) : [];
  if (isMapping(answer.stop)) found.push(answer.stop);
  return found;
}

// stop.result.v1: "stopped" was attested, "ended" had ended before the Stop; any other code, known or not,
// is a run that is not stopped.
const STOP_SETTLED = new Set(["stopped", "ended"]);

// The conditions of an answer to `method`. A run method's answer is read exactly as the CLI and the TUI read
// it. The CLI has no command for the other methods, so their answers are read by the desktop's own rule,
// with the same labels and no run-only words: a pending answer is not confirmed and names its session and
// why, ok and settled session Stops are accepted, every unsettled Stop is a Stop not confirmed (with
// its run, state and reason), and so is every run it lists as pending.
export function conditionsFor(method, answer) {
  if (typeof method === "string" && method.startsWith("run.")) return keyedConditions(isMapping(answer) ? answer : {});
  if (!isMapping(answer)) return [["REFUSED", "answer", "the answer is not an object"]];
  const code = get(answer, "code", null);
  const session = sessionOf(answer);
  const found = [];
  if (code === UNAVAILABLE) {
    found.push(["UNAVAILABLE", "api", `control API unavailable: ${field(get(answer, "detail", "no answer"))}`]);
  } else if (UNCERTAIN_CODES.has(code)) {
    // Why: the answer's detail or reason, else what became of an interrupt (fell_back_to_stop), else pending.
    const outcome = isMapping(answer.interrupt) && has(answer.interrupt, "outcome") ? answer.interrupt.outcome : undefined;
    let why = "pending";
    if (has(answer, "detail")) why = field(answer.detail);
    else if (has(answer, "reason")) why = field(answer.reason);
    else if (outcome !== undefined) why = `interrupt ${field(outcome)}`;
    found.push(session === null
      ? ["UNCERTAIN", "answer", `${field(method)} not confirmed: ${why}`]
      : ["UNCERTAIN", `session=${pyStr(session)}`, `${field(method)} for session=${field(session)} not confirmed: ${why}`]);
  } else if (code !== "ok" && !(method === "session.stop" && STOP_SETTLED.has(code))) {
    found.push(["REFUSED", "answer", `${field(code)} ${field(get(answer, "detail", ""))}`.trim()]);
  }
  if (answer.stale === true) found.push(["STALE", "answer", "API marked this answer stale"]);
  const named = new Set();
  for (const stop of stopResults(answer)) {
    const runId = get(stop, "run_id", null);
    noteRecording(found, stop);
    if (STOP_SETTLED.has(stop.code)) continue;
    found.push(["UNCERTAIN", `run=${pyStr(runId)}`,
      `run=${field(runId)} state=${field(get(stop, "state", null))} reason=${field(get(stop, "reason", null))}: ` +
      "stop requested, not confirmed"]);
    named.add(runId);
  }
  if (Array.isArray(answer.pending)) {
    for (const runId of answer.pending) {
      if (!named.has(runId)) found.push(["UNCERTAIN", `run=${pyStr(runId)}`, `run=${field(runId)}: stop requested, not confirmed`]);
    }
  }
  return found;
}

// Read every run: run.list, then run.list {after: next_after} until a page has none. call(method, params)
// returns the answer or a promise of it.
export async function listAllRuns(call, params = {}, options = {}) {
  const base = { ...params };
  const maxRows = Number.isSafeInteger(options.maxRows) && options.maxRows >= 0
    ? options.maxRows : LIST_FOLLOW_MAX_ROWS;
  let answer = await call("run.list", { ...base });
  if (!isMapping(answer) || answer.code !== "ok" || !has(answer, "next_after")) return answer;
  // Own keys, each defined as data: a key named "__proto__" (JSON.parse keeps it as an own key) is copied as a
  // key, never taken as the prototype of the joined answer.
  const joined = Object.fromEntries(Object.entries(answer).filter(([k]) => k !== "next_after"));
  const runs = [];
  const seen = new Set();
  let cursor = null;
  let pages = 1;
  for (;;) {
    const page = answer.runs;
    if (!Array.isArray(page)) return { code: LIST_INCOMPLETE, detail: "runs_not_a_list", pages };
    if (page.length > maxRows - runs.length) return { code: LIST_INCOMPLETE, detail: "too_many_runs", pages };
    for (const run of page) {
      const runId = isMapping(run) ? run.run_id : undefined;
      if (typeof runId !== "string") return { code: LIST_INCOMPLETE, detail: "run_without_id", pages };
      if (seen.has(runId)) return { code: LIST_INCOMPLETE, detail: `run_listed_twice:${runId}`, pages };
      seen.add(runId);
      runs.push(run);
    }
    if (answer.stale === true) joined.stale = true;
    if (answer.reconciliation === "unreconciled") joined.reconciliation = "unreconciled";
    if (!has(answer, "next_after")) {
      joined.runs = runs;
      return joined;
    }
    const nxt = answer.next_after;
    const last = page.length ? page[page.length - 1].run_id : undefined;
    if (!page.length || typeof nxt !== "string" || nxt !== last ||
        (cursor !== null && !(nxt > cursor))) {
      return { code: LIST_INCOMPLETE, detail: `cursor_not_advancing:${pyStr(nxt)}`, pages };
    }
    if (pages >= LIST_FOLLOW_MAX_PAGES) return { code: LIST_INCOMPLETE, detail: "too_many_pages", pages };
    cursor = nxt;
    answer = await call("run.list", { ...base, after: cursor });
    pages += 1;
    if (!isMapping(answer)) return { code: LIST_INCOMPLETE, detail: "answer_not_object", pages };
    if (answer.code !== "ok") return answer;
  }
}

// What a surface may say about one request's delivery (desktop/tests/fixtures/delivery.json). A Stop that was
// not confirmed is never "stopped".
export function deliveryNote(answer) {
  if (!isMapping(answer) || answer.code !== UNAVAILABLE) return null;
  if (answer.delivered === false) return "not delivered: the control API did not get this request";
  if (answer.delivered === "unknown") return "delivery unknown: it may have been carried out; read the status before trying again";
  if (answer.delivered === true) return "refused by the daemon before the control API";
  return "control API unavailable";
}
"""
