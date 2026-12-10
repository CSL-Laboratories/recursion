"""RT4-B tests for case-insensitive _within() on darwin and Windows."""

from __future__ import annotations

import ntpath
import os
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.setup import deny


class DenyCaseFoldTests(unittest.TestCase):
    def test_darwin_and_nt_fold_case(self) -> None:
        # Names built with os.path, so their separator is the one _within joins with on this OS.
        home = os.path.join(os.path.abspath(os.sep), "Users", "u")
        with mock.patch.object(deny.sys, "platform", "darwin"):
            self.assertTrue(deny._within(os.path.join(home, ".CODEX", "AUTH.JSON"),
                                         os.path.join(home, ".codex", "auth.json")))
            self.assertTrue(deny._within(os.path.join(home, ".CODEX", "sub", "file"), os.path.join(home, ".codex")))
        # The Windows rule on every OS: os.name "nt" and the ntpath separator, with ntpath names.
        nt_home = ntpath.join("C:\\", "h")
        with mock.patch.object(deny, "os", types.SimpleNamespace(name="nt", sep=ntpath.sep)), \
                mock.patch.object(deny.sys, "platform", "win32"):
            self.assertTrue(deny._within(ntpath.join(nt_home, ".CODEX", "AUTH.JSON"),
                                         ntpath.join(nt_home, ".codex", "auth.json")))
            self.assertTrue(deny._within(ntpath.join(nt_home, ".CODEX", "sub", "file"), ntpath.join(nt_home, ".codex")))
            self.assertFalse(deny._within(ntpath.join(nt_home, ".codexother"), ntpath.join(nt_home, ".codex")))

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
