// Desktop answer, pagination, and display sanitizer contracts.
import assert from "node:assert/strict";
import { test } from "node:test";

import * as model from "../../ui/js/model.js";
import { OutputSanitizer, field, marker, pyStr, sanitize } from "../../ui/js/sanitize.js";

const { conditionsFor, listAllRuns, LIST_INCOMPLETE } = model;
const stopped = { run_id: "r1", code: "stopped", state: "stopped" };
const session = { session_id: "ses-1", code: "stopped" };

test("run.stop follows the TUI even when the Stop was not saved", () => {
  const answer = { code: "stopped", run_id: "r1", recorded: false };
  assert.deepEqual(conditionsFor("run.stop", answer), []);
  assert.deepEqual(model.keyedConditions(answer), []);
  assert.deepEqual(conditionsFor("run.status", { code: "ok", stop: answer }), []);
});

test("run.start reports only the TUI refusal for an unconfirmed start", () => {
  const answer = { code: "start_unconfirmed", run_id: "r1", detail: "registry_unavailable" };
  const expected = [["REFUSED", "answer", "start_unconfirmed registry_unavailable"]];
  assert.deepEqual(conditionsFor("run.start", answer), expected);
  assert.deepEqual(model.keyedConditions(answer), expected);
});

for (const code of ["stopped", "ended"]) {
  test("session.stop accepts " + code + " only in the Stop context", () => {
    const answer = { ...session, code };
    assert.deepEqual(conditionsFor("session.stop", answer), []);
    assert.equal(conditionsFor("session.turn", answer)[0][0], "REFUSED");
  });
}

test("a settled result cannot hide a pending run in the same answer", () => {
  const answer = { ...session, code: "pending", runs: [stopped], pending: ["r1"] };
  const got = conditionsFor("session.stop", answer);
  assert.ok(got.some(([label, key, text]) =>
    label === "UNCERTAIN" && key === "run=r1" && text.includes("not confirmed")));
});

const unsaved = { ...stopped, recorded: false };
for (const [method, answer] of [
  ["session.stop", { ...session, runs: [unsaved] }],
  ["session.interrupt", { code: "ok", stop: unsaved }],
]) {
  test(method + " reports a Stop that was not saved", () => {
    assert.deepEqual(conditionsFor(method, answer), [
      ["UNCERTAIN", "run=r1:record", "run=r1: stop registry record not saved"],
    ]);
  });
}

test("pending stop with recorded:false emits distinct (label, subject) keys", () => {
  const got = conditionsFor("session.stop", {
    ...session,
    runs: [{ run_id: "r1", code: "pending", state: "stop_pending", reason: "timeout", recorded: false }],
  });
  const keys = got.map(([label, subject]) => `${label}:${subject}`);
  assert.equal(new Set(keys).size, keys.length);
  assert.deepEqual(keys, ["UNCERTAIN:run=r1:record", "UNCERTAIN:run=r1"]);
});

test("missing or affirmative recording flags do not imply a write failure", () => {
  assert.deepEqual(conditionsFor("run.stop", stopped), []);
  assert.deepEqual(conditionsFor("session.stop", { ...session, runs: [{ ...stopped, recorded: true }] }), []);
});

const page = (...ids) => ({ code: "ok", runs: ids.map((run_id) => ({ run_id })) });
const incomplete = (detail, pages = 1) => ({ code: LIST_INCOMPLETE, detail, pages });

test("run.list returns a single page unchanged without validating or limiting its rows", async () => {
  for (const answer of [page("b", "a"), page("a", "a"), page(4), { code: "ok" }, { code: "ok", runs: [null] }]) {
    assert.strictEqual(await listAllRuns(() => answer), answer);
    assert.strictEqual(await listAllRuns(() => answer, {}, { maxRows: 0 }), answer);
  }
});

for (const [name, answer, detail] of [
  ["absent rows", { code: "ok" }, "runs_not_a_list"],
  ["non-object row", { code: "ok", runs: [null] }, "run_without_id"],
  ["duplicate ID", page("a", "a"), "run_listed_twice:a"],
  ["numeric ID", page(4), "run_without_id"],
]) {
  test("a paginated run.list rejects " + name, async () => {
    assert.deepEqual(await listAllRuns(() => ({ ...answer, next_after: "a" })), incomplete(detail));
    const pages = [{ ...page("a"), next_after: "a" }, answer];
    assert.deepEqual(await listAllRuns(() => pages.shift()), incomplete(detail, 2));
  });
}

test("multi-page cursor matches TUI null seed without mutating params", async () => {
  for (const after of ["c", 1]) {
    const params = { after };
    const pages = [{ ...page("a", "b"), next_after: "b" }, page("d")];
    const got = await listAllRuns(() => pages.shift(), params);
    assert.deepEqual(got, page("a", "b", "d"));
    assert.deepEqual(params, { after });
  }
  const stalled = [{ ...page("b", "c"), next_after: "c" }, { ...page("a"), next_after: "a" }];
  assert.deepEqual(await listAllRuns(() => stalled.shift()), incomplete("cursor_not_advancing:a", 2));
});

test("only page cursors must advance, preserving the order within each page", async () => {
  const pages = [{ ...page("d", "b"), next_after: "b" }, page("a", "c")];
  assert.deepEqual(await listAllRuns(() => pages.shift()), page("d", "b", "a", "c"));
});

test("the run cap is cumulative and separate from the page cap", async () => {
  const walk = (maxRows) => {
    const pages = [{ ...page("a"), next_after: "a" }, page("b", "c")];
    return listAllRuns(() => pages.shift(), {}, { maxRows });
  };
  assert.equal(model.LIST_FOLLOW_MAX_ROWS, 250000);
  assert.equal(model.LIST_FOLLOW_MAX_PAGES, 100000);
  assert.deepEqual(await walk(0), incomplete("too_many_runs"));
  assert.deepEqual(await walk(2), incomplete("too_many_runs", 2));
  assert.deepEqual(await walk(3), page("a", "b", "c"));
});

test("a MiB of printable ASCII passes intact without a parser step per character", () => {
  const plain = " ~09AZaz".repeat(1 << 17);
  assert.equal(sanitize(plain), plain);
  const s = new OutputSanitizer();
  let steps = 0;
  const step = s.step.bind(s);
  s.step = (...args) => { steps++; step(...args); };
  assert.equal(s.feed(plain + "\x7f" + plain) + s.flush(), plain + marker("DEL") + plain);
  assert.ok(steps < 10, "parser steps: " + steps);
});

test("plain spans respect split CR, CSI, OSC and surrogate pairs", () => {
  const chunks = ["ab\r", "cd\x1b[", "31mred\x1b]52;", "abc\x07ok\ud83d", "\ude00\r", "\nfin"];
  const s = new OutputSanitizer();
  assert.equal(chunks.map((chunk) => s.feed(chunk)).join("") + s.flush(),
    "ab" + marker("CR") + "cd" + marker("CSI") + "red" + marker("OSC 52") + "ok\u{1f600}\nfin");
});

for (const [name, value] of [["symbol", Symbol("x")], ["bare object", Object.create(null)]]) {
  test("safe text conversion for a " + name, () => {
    const text = sanitize(value);
    assert.ok(typeof text === "string" && text.length > 0);
    const s = new OutputSanitizer();
    assert.equal(s.feed(value) + s.flush(), text);
  });
}

test("field truncation keeps whole surrogate pairs in strings and containers", () => {
  const text = "\u{1f600}".repeat(40000);
  for (const value of [text, [text]]) {
    const shown = field(value);
    assert.ok(shown.length <= 65536);
    assert.ok(shown.endsWith("\u{1f600}..."));
    assert.doesNotMatch(shown, /U\+D83D|\\ud83d/i);
  }
});

test("only active ancestors count as cycles", () => {
  const leaf = { a: 1 };
  assert.equal(pyStr([leaf, leaf]), "[{'a': 1}, {'a': 1}]");
  const cycle = [];
  cycle.push(cycle);
  assert.equal(pyStr(cycle), "[[...]]");
});

test("branching shared values with a cycle have a bounded representation", () => {
  const leaf = { text: "shared" };
  leaf.self = leaf;
  let value = leaf;
  for (let i = 0; i < 12; i++) value = [value, value];
  const text = pyStr(value);
  assert.match(text.slice(0, 80), /shared/);
  assert.ok(text.length <= 65536, "representation length: " + text.length);
  assert.ok(pyStr(["\x00".repeat(65536)]).length <= 65536);
});

test("Unicode 15.1 and 16 assignments retain Unicode 15.0 markers", () => {
  for (const cp of [0x1fae9, 0x897, 0x2ffc, 0x13460, 0x143fa, 0x2ebf0, 0x2ee5d]) {
    assert.equal(sanitize(String.fromCodePoint(cp)), marker("U+" + cp.toString(16).toUpperCase().padStart(4, "0")));
  }
  assert.equal(sanitize("\u{1fae8}"), "\u{1fae8}");
});
