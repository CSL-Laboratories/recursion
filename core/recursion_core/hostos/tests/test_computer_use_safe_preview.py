"""Regression tests for hostos/computer_use.py defensive fallback formatting."""
from __future__ import annotations

import unittest

from recursion_core.hostos.computer_use import redact_accessibility_tree


class _BrokenStr:
    def __str__(self) -> str:
        raise ValueError("str failed")


class TestComputerUseSafePreview(unittest.TestCase):
    def test_redact_accessibility_tree_handles_failing_str(self) -> None:
        """Broken __str__() on non-primitive values must not crash accessibility tree redaction."""
        tree = {
            "role": "label",
            "value": _BrokenStr(),
            "items": [_BrokenStr(), "safe"],
        }
        out = redact_accessibility_tree(tree)
        self.assertIsInstance(out["value"], str)
        self.assertEqual(out["value"], "<unprintable>")
        self.assertEqual(out["items"], ["<unprintable>", "safe"])

    def test_preview_bypasses_overridden_slice(self) -> None:
        class HostileText(str):
            def __str__(self):
                return self

            def __getitem__(self, index):
                return object()

        text = HostileText("x" * 80)
        out = redact_accessibility_tree({"role": "label", "value": text, "items": [text]})
        self.assertIs(type(out["value"]), str)
        self.assertEqual(out["value"], "x" * 64)
        self.assertEqual(out["items"], ["x" * 64])


if __name__ == "__main__":
    unittest.main()
