"""RT7-A: ``upgrade`` checks the unit it read again before it writes over it, and a wait for the profile lock that
is interrupted gives its folder descriptor back. Linux only: the unit and the profile lock are Linux's."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from unittest import mock

from recursion_core.daemon_install import InstallRefused, Roots, UNIT_NAME, daemon_exec_args, render_unit
from recursion_core.daemon_install import install as install_profile, upgrade as upgrade_profile
from recursion_core.daemon_install.tests import mount_stub
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401

# This module runs install and upgrade with mount_stub's stand-in mount table (imported above), the rule
# test_store_filesystem pins for every module that runs the installer. Its PINNED list names modules by an edit of
# that test only, so this module keeps the rule itself: test_the_installer_reads_the_stand_in_table below.

INSTALL = sys.modules["recursion_core.daemon_install.install"]
PY = "/opt/recursion/venv/bin/python3.14t"
PY_NEXT = "/opt/recursion/venv-2/bin/python3.14t"
LINUX = sys.platform.startswith("linux")


@unittest.skipUnless(LINUX, "the unit and the profile lock are Linux's")
class UpgradeRecheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rt7a-install-")
        self.addCleanup(self._tmp.cleanup)
        self.home = os.path.join(self._tmp.name, "home")
        os.mkdir(self.home, 0o700)
        self.roots = Roots(home=self.home)
        self.unit = os.path.join(self.home, ".config", "systemd", "user", UNIT_NAME)
        os.makedirs(os.path.join(self.home, ".local", "state", "recursion"), 0o700)
        install_profile(self.roots, daemon_exec_args(PY))

    def test_the_installer_reads_the_stand_in_table(self) -> None:
        self.assertNotEqual(INSTALL._MOUNTINFO, INSTALL.MOUNTINFO)  # not the machine's own table
        with open(INSTALL._MOUNTINFO, encoding="utf-8") as table:
            self.assertEqual(table.read(), mount_stub.LOCAL_ROOT)

    def test_a_unit_rewritten_after_it_was_read_is_refused_and_never_written_over(self) -> None:
        edited = render_unit(daemon_exec_args(PY)).replace("[Service]\n", "[Service]\nEnvironment=EDITED=1\n", 1)
        self.assertNotEqual(edited, render_unit(daemon_exec_args(PY)))
        real = INSTALL.ensure_stores

        def rewritten_meanwhile(paths):
            with open(self.unit, "r+b") as handle:  # the same file, rewritten in place after it was judged
                handle.write(edited.encode())
                handle.truncate()
            return real(paths)

        with mock.patch.object(INSTALL, "ensure_stores", rewritten_meanwhile):
            with self.assertRaises(InstallRefused) as caught:
                upgrade_profile(self.roots, daemon_exec_args(PY_NEXT))
        self.assertEqual(caught.exception.kind, "unit_changed")
        with open(self.unit, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), edited)

    def test_an_upgrade_nobody_edits_still_writes_the_new_unit(self) -> None:
        self.assertTrue(upgrade_profile(self.roots, daemon_exec_args(PY_NEXT)).changed)
        with open(self.unit, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), render_unit(daemon_exec_args(PY_NEXT)))

    def test_an_interrupted_wait_for_the_profile_lock_leaves_no_descriptor_open(self) -> None:
        import fcntl

        holder = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)  # another install or upgrade holds this profile
        before = len(os.listdir("/proc/self/fd"))
        with mock.patch.object(INSTALL, "INSTALL_LOCK_WAIT", 30.0), \
                mock.patch.object(INSTALL.time, "sleep", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                upgrade_profile(self.roots, daemon_exec_args(PY_NEXT))
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


if __name__ == "__main__":
    unittest.main()
