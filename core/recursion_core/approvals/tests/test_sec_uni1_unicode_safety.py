"""SEC-UNI-1: S0 canonical authority line injectivity, UTS #39 confusables and UTS #46 Punycode."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from recursion_core.approvals import unicode_safety as us

FIXTURE = Path(__file__).resolve().parents[4] / "desktop" / "tests" / "fixtures" / "unicode_safety_parity.json"


class SecUni1UnicodeSafetyTests(unittest.TestCase):
    def test_shared_parity_fixture_authority_and_host_vectors(self) -> None:
        doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
        for vec in doc["authority_vectors"]:
            with self.subTest(vec["name"]):
                got = us.inspect_unicode_safety(vec["text"])
                self.assertEqual(got["canonical_line"], vec["canonical_line"])
                self.assertEqual(got["flags"], vec["flags"])
                self.assertEqual(got["scripts"], vec["scripts"])
                self.assertEqual(got["skeleton"], vec["skeleton"])
                self.assertEqual(us.decode_canonical_authority_line(got["canonical_line"]), vec["text"])
        for vec in doc["host_vectors"]:
            with self.subTest(vec["name"]):
                got = us.format_authority_host(vec["host"])
                self.assertEqual(got["ascii_host"], vec["ascii_host"])
                self.assertEqual(got["canonical_host"], vec["canonical_host"])
                self.assertEqual(got["flags"], vec["flags"])

    def test_injectivity_defeats_literal_badge_collision(self) -> None:
        real_rlo = "\u202e"
        literal_badge = "<U+202E>"
        c_real = us.canonical_authority_line(real_rlo)
        c_lit = us.canonical_authority_line(literal_badge)
        self.assertEqual(c_real, "<U+202E>")
        self.assertEqual(c_lit, "<U+003C>U+202E<U+003E>")
        self.assertNotEqual(c_real, c_lit)
        self.assertEqual(us.decode_canonical_authority_line(c_real), real_rlo)
        self.assertEqual(us.decode_canonical_authority_line(c_lit), literal_badge)
        for sample in ("plain", "a b\\c<>", "p\u0430yment.txt", "\U000e0000\U000e007f", "x\ud800y"):
            enc = us.canonical_authority_line(sample)
            self.assertTrue(enc.isascii())
            self.assertEqual(us.decode_canonical_authority_line(enc), sample)

    def test_punycode_host_refuses_paths_controls_and_overlong_labels(self) -> None:
        for bad in ("", "docs/report.txt", "a\\b", "user@host", "host:443", "a..b", ".a", "-bad.test",
                    "a" * 64 + ".test", "ex\u202emple.test", "ex\U000e0000mple.test"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                us.format_authority_host(bad)

    def test_s0_authority_lines_preserve_host_punycode_and_flags(self) -> None:
        rows = us.s0_authority_lines({"host": "ex\u0430mple.test", "path": "p\u0430yment.txt"})
        by_field = {row["field"]: row for row in rows}
        self.assertEqual(by_field["host"]["ascii_host"], "xn--exmple-4nf.test")
        self.assertEqual(by_field["host"]["canonical_line"], "ex<U+0430>mple.test")
        self.assertIn("confusable_latin", by_field["path"]["flags"])
        self.assertNotIn("ascii_host", by_field["path"])


if __name__ == "__main__":
    unittest.main()
