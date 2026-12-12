import assert from "node:assert/strict";
import { test } from "node:test";

import { OutputSanitizer, sanitize } from "../../ui/js/sanitize.js";

function compare(text) {
  const stream = new OutputSanitizer();
  const expected = stream.feed(text) + stream.flush();
  assert.equal(sanitize(text), expected);
}

test("plain ASCII fast path matches OutputSanitizer across byte values and edge strings", () => {
  for (let i = 0; i < 256; i++) compare("a" + String.fromCharCode(i) + "z");
  for (const s of ["", " ~\n", "\r\n", "\x1b[31m", "\x1b]52;x\x07", "\ud800", "\u{1f600}"]) compare(s);
});
