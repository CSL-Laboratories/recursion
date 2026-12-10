"""RT4-B tests for case-insensitive _within() on darwin and Windows."""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from recursion_core.setup import deny


class DenyCaseFoldTests(unittest.TestCase):
    def test_darwin_and_nt_fold_case(self) -> None:
        with mock.patch.object(deny.sys, "platform", "darwin"):
            self.assertTrue(deny._within("/Users/u/.CODEX/AUTH.JSON", "/Users/u/.codex/auth.json"))
            self.assertTrue(deny._within("/Users/u/.CODEX/sub/file", "/Users/u/.codex"))

    def test_linux_keeps_case(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX case-sensitive test")
        with mock.patch.object(deny.sys, "platform", "linux"):
            self.assertFalse(deny._within("/home/u/.CODEX/AUTH.JSON", "/home/u/.codex/auth.json"))
            self.assertTrue(deny._within("/home/u/.codex/auth.json", "/home/u/.codex/auth.json"))

    @unittest.skipUnless(os.name == "nt", "Windows live test")
    def test_nt_live(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            upper = os.path.join(tmp, ".CODEX", "AUTH.JSON")
            self.assertTrue(deny.is_denied(upper, tmp))


if __name__ == "__main__":
    unittest.main()
