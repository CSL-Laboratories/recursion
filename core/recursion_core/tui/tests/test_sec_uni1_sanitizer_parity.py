"""SEC-UNI-1: Python/Node sanitizer parity, Default_Ignorable selectors and explicit Tag/surrogate guards."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.tui import sanitize as san

FIXTURE = Path(__file__).resolve().parents[4] / "desktop" / "tests" / "fixtures" / "unicode_safety_parity.json"


class SecUni1SanitizerParityTests(unittest.TestCase):
    def test_shared_parity_fixture_matches_tui_sanitizer(self) -> None:
        doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
        for vec in doc["sanitizer_vectors"]:
            with self.subTest(vec["name"]):
                self.assertEqual(san.sanitize(vec["text"]), vec["sanitize"])
                # Streaming chunk split at every boundary gives identical output.
                text = vec["text"]
                for cut in range(1, len(text)):
                    stream = san.OutputSanitizer()
                    got = stream.feed(text[:cut]) + stream.feed(text[cut:]) + stream.flush()
                    self.assertEqual(got, vec["sanitize"])

    def test_default_ignorable_selectors_are_marked(self) -> None:
        for cp in (0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180E, 0x180F):
            with self.subTest(cp=f"U+{cp:04X}"):
                self.assertEqual(san.sanitize("a" + chr(cp) + "b"), f"a\u27e6U+{cp:04X}\u27e7b")

    def test_unicode_tags_and_lone_surrogates_guarded_explicitly_without_ucd_category(self) -> None:
        with mock.patch.object(san.unicodedata, "category", return_value="Lo"):
            for cp in (0xD800, 0xDFFF, 0xE0000, 0xE0001, 0xE007F):
                with self.subTest(cp=f"U+{cp:04X}"):
                    self.assertTrue(san._marked(chr(cp)))
                    self.assertEqual(san.sanitize("x" + chr(cp) + "y"), f"x\u27e6U+{cp:04X}\u27e7y")


if __name__ == "__main__":
    unittest.main()
