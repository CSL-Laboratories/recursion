// RT7-B: a transcript line whose text String() cannot write is drawn, never thrown; a request with no drawable
// rendered line gets no answer buttons and cannot be answered; a run.list key named "__proto__" stays a key.

import assert from "node:assert/strict";
import { test } from "node:test";

import { ActionError, commandIdMinter, makeActions } from "../../ui/js/actions.js";
import { listAllRuns } from "../../ui/js/model.js";
import { APPROVAL_EMPTY, renderApproval, renderTranscript } from "../../ui/js/views.js";
import { fakeDocument as doc } from "./support.mjs";

const OPENED = {
  approval_id: "apr-00c4",
  digest: "39f84aee4acb31972adc920f7acfa0fcc4f4df94e3c178c7f60f425ae12eda77",
  revision: 1,
};

test("a line whose text String() cannot write is drawn with the others", () => {
  const list = doc.createElement("ol");
  const lines = JSON.parse('[{"seq": 1, "source": "engine", "text": {"toString": 1}}, {"seq": 2, "source": "engine", "text": "next"}]');
  assert.equal(renderTranscript(doc, list, { lines }), 2);
  assert.match(list.textContent, /toString/);
  assert.match(list.textContent, /next/);
});

test("every text String() could write is drawn as before", () => {
  const list = doc.createElement("ol");
  renderTranscript(doc, list, { lines: [{ seq: 1, text: 5 }, { seq: 2, text: true }, { seq: 3 }, { seq: 4, text: [1, 2] }] });
  const texts = list.find((n) => n.getAttribute("class") === "text").map((n) => n.textContent);
  assert.deepEqual(texts, ["5", "true", "", "1,2"]);
});

test("a request with no drawable rendered line draws no answer buttons", () => {
  for (const rendered of [[], [null], [1, "x", []]]) {
    const box = doc.createElement("aside");
    assert.equal(renderApproval(doc, box, { ...OPENED, rendered }, { onAnswer: () => {} }), 0);
    assert.deepEqual(box.find((n) => n.tagName === "BUTTON"), []);
    assert.match(box.textContent, new RegExp(APPROVAL_EMPTY));
  }
});

test("a request with no drawable rendered line cannot be answered", () => {
  const actions = makeActions(commandIdMinter((b) => b.fill(0xab)));
  for (const rendered of [[null], [1, "x"]]) {
    assert.throws(() => actions["approval.answer"]({ approval: { ...OPENED, rendered }, answer: "approve" }), ActionError);
  }
  const shown = { ...OPENED, rendered: [null, { text: "Tool call waiting for an answer", trust: "trusted" }] };
  assert.doesNotThrow(() => actions["approval.answer"]({ approval: shown, answer: "approve" }));
});

test("a run.list key named __proto__ stays a key of the joined answer", async () => {
  const pages = [
    JSON.parse('{"code": "ok", "runs": [{"run_id": "a"}], "next_after": "a", "__proto__": {"stale": true}}'),
    { code: "ok", runs: [] },
  ];
  let calls = 0;
  const got = await listAllRuns(async () => structuredClone(pages[calls++]));
  assert.equal(Object.getPrototypeOf(got), Object.prototype);
  assert.equal(got.stale, undefined);
});
