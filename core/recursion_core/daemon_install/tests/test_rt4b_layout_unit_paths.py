"""RT4-B tests for layout walk consistency and unit state_home NUL/surrogate refusal."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon_install import layout, unit
from recursion_core.daemon_install.errors import InstallRefused


@unittest.skipUnless(hasattr(os, "geteuid"), "POSIX layout tests")
class LayoutAndUnitPathsTests(unittest.TestCase):
    def test_real_folder_refuses_a_climbing_missing_tail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            h = Path(tmp) / "h"
            h.mkdir(mode=0o700)
            target = str(h) + "/missing/../../tmp/evil"
            with self.assertRaises(InstallRefused) as ctx:
                layout._real_folder(target)
            self.assertEqual(ctx.exception.kind, "folder_untrusted")

    def test_directory_root_returns_the_walked_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            h = Path(tmp) / "h"
            h.mkdir(mode=0o700)
            with mock.patch.object(layout.os.path, "realpath", side_effect=AssertionError("realpath called")):
                out = layout._directory_root(str(h))
            self.assertEqual(os.path.normpath(out), os.path.realpath(str(h)))

    def test_render_unit_refuses_nul(self) -> None:
        with self.assertRaises(InstallRefused) as ctx:
            unit.render_unit(("/usr/bin/python3",), state_home="/tmp/bad\0state")
        self.assertEqual(ctx.exception.kind, "state_home_invalid")

    def test_render_unit_refuses_a_lone_surrogate(self) -> None:
        with self.assertRaises(InstallRefused) as ctx:
            unit.render_unit(("/usr/bin/python3",), state_home="/tmp/bad\udc80state")
        self.assertEqual(ctx.exception.kind, "state_home_invalid")


if __name__ == "__main__":
    unittest.main()
