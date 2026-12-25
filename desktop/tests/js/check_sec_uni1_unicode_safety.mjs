// SEC-UNI-1: Node parity tests for sanitize.js and unicode_safety.js against shared fixture.

import assert from "node:assert/strict";
import { test } from "node:test";

import { OutputSanitizer, sanitize } from "../../ui/js/sanitize.js";
import {
  canonicalAuthorityLine,
  decodeCanonicalAuthorityLine,
  formatAuthorityHost,
  inspectUnicodeSafety,
} from "../../ui/js/unicode_safety.js";
import { fixture } from "./support.mjs";

test("JS sanitizer matches shared parity fixture including Default_Ignorable and Tag ranges", () => {
  const doc = fixture("unicode_safety_parity.json");
  for (const vec of doc.sanitizer_vectors) {
    assert.equal(sanitize(vec.text), vec.sanitize, vec.name);
    const units = [...vec.text];
    for (let cut = 1; cut < units.length; cut++) {
      const s = new OutputSanitizer();
      const got = s.feed(units.slice(0, cut).join("")) + s.feed(units.slice(cut).join("")) + s.flush();
      assert.equal(got, vec.sanitize, `${vec.name} cut ${cut}`);
    }
  }
});

test("JS unicode_safety matches Python canonical lines, confusables and Punycode hosts", () => {
  const doc = fixture("unicode_safety_parity.json");
  for (const vec of doc.authority_vectors) {
    const got = inspectUnicodeSafety(vec.text);
    assert.equal(got.canonical_line, vec.canonical_line, vec.name);
    assert.deepEqual(got.flags, vec.flags, vec.name);
    assert.deepEqual(got.scripts, vec.scripts, vec.name);
    assert.equal(got.skeleton, vec.skeleton, vec.name);
    assert.equal(decodeCanonicalAuthorityLine(got.canonical_line), vec.text, vec.name);
  }
  for (const vec of doc.host_vectors) {
    const got = formatAuthorityHost(vec.host);
    assert.equal(got.ascii_host, vec.ascii_host, vec.name);
    assert.equal(got.canonical_host, vec.canonical_host, vec.name);
    assert.deepEqual(got.flags, vec.flags, vec.name);
  }
});

test("JS canonical projection is injective and formatAuthorityHost refuses paths", () => {
  assert.notEqual(canonicalAuthorityLine("\u202e"), canonicalAuthorityLine("<U+202E>"));
  assert.equal(decodeCanonicalAuthorityLine(canonicalAuthorityLine("<U+202E>")), "<U+202E>");
  for (const bad of ["", "docs/report.txt", "user@host", "host:443", "a..b", "-bad.test", "ex\u202emple.test"]) {
    assert.throws(() => formatAuthorityHost(bad), /invalid_authority_host/);
  }
});
