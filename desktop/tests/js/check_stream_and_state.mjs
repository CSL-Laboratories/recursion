import assert from "node:assert/strict";
import { test } from "node:test";

import { keyedConditions, listAllRuns } from "../../ui/js/model.js";
import { OutputSanitizer, sanitize } from "../../ui/js/sanitize.js";
import { applyTheme } from "../../ui/js/views.js";
import { fakeDocument } from "./support.mjs";

test("later page carries the API reconciliation warning", async () => {
  const pages = [
    { code: "ok", runs: [{ run_id: "a" }], next_after: "a" },
    { code: "ok", runs: [{ run_id: "b" }], reconciliation: "unreconciled" },
  ];
  const list = await listAllRuns(() => pages.shift());
  assert.deepEqual(list.runs.map((run) => run.run_id), ["a", "b"]);
  assert.deepEqual(keyedConditions(list), [["UNRECONCILED", "api", "API reports unreconciled state"]]);
});

test("stream output is independent of UTF-16 chunk boundaries", () => {
  const text = "a\u{1f680}b";
  const stream = new OutputSanitizer();
  const out = stream.feed(text.slice(0, 2)) + stream.feed("") + stream.feed(text.slice(2));
  assert.equal(out + stream.flush(), text);
  assert.equal(stream.feed("\ud800") + stream.flush(), sanitize("\ud800"));
  assert.equal(stream.flush(), "");
});

test("the workspace gets the same colours that passed contrast checks", () => {
  const workspace = fakeDocument.createElement("main");
  let reads = 0;
  const theme = {
    bg: "#ffffff", muted: "#444444", accent: "#000099", border: "#cccccc",
    get fg() { return ++reads <= 2 ? "#111111" : "#ffffff"; },
  };
  assert.equal(applyTheme(workspace, theme).applied, true);
  assert.equal(workspace.style.props.get("--theme-fg"), "#111111");
});
