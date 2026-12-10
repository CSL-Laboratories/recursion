"""The daemon's private folders: ``launcher.private_dir`` never chmods through a link, ``UserLock`` makes its
parents 0700 whatever the umask, and refuses a FIFO at the lock path or a runtime folder that is a link."""
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.daemon import UserLock
from recursion_core.daemon import launcher

LINUX = sys.platform.startswith("linux")


@unittest.skipUnless(LINUX and os.geteuid() != 0, "Linux file modes and a non-root uid")
class PrivateDirAndUserLockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rt4a-private-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o700)

    @staticmethod
    def mode(path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def test_private_dir_never_chmods_through_a_link_planted_at_a_missing_item(self):
        victim = self.tmp / "victim"
        victim.mkdir()
        os.chmod(victim, 0o755)
        target = self.tmp / "homes"
        real_mkdir = os.mkdir

        def planting_mkdir(path, mode=0o777, *args, **kwargs):
            if Path(path) == target:
                os.symlink(victim, target)  # a link put in place of the missing folder
                raise FileExistsError(path)
            return real_mkdir(path, mode, *args, **kwargs)

        with mock.patch.object(launcher.os, "mkdir", planting_mkdir):
            with self.assertRaises(PermissionError):
                launcher.private_dir(target)
        self.assertEqual(self.mode(victim), 0o755, "private_dir tightened the folder a link points to")

    def test_private_dir_tightens_an_own_0755_dir_through_its_descriptor(self):  # behaviour kept
        own = self.tmp / "own"
        own.mkdir()
        os.chmod(own, 0o755)
        self.assertEqual(launcher.private_dir(own), own)
        self.assertEqual(self.mode(own), 0o700)
        made = launcher.private_dir(self.tmp / "x" / "y")
        self.assertEqual((self.mode(self.tmp / "x"), self.mode(made)), (0o700, 0o700))

    def test_user_lock_makes_missing_parents_0700_under_umask_0(self):
        old = os.umask(0)
        try:
            with UserLock(self.tmp / "a" / "b"):
                pass
        finally:
            os.umask(old)
        self.assertEqual((self.mode(self.tmp / "a"), self.mode(self.tmp / "a" / "b")), (0o700, 0o700))

    def test_user_lock_refuses_a_fifo_at_the_lock_path(self):
        runtime = self.tmp / "rt"
        runtime.mkdir(mode=0o700)
        os.mkfifo(runtime / "recursion-daemon.lock", 0o600)
        outcome = []

        def enter():
            try:
                with UserLock(runtime):
                    outcome.append("taken")
            except BaseException as exc:  # noqa: BLE001 - reported to the test thread
                outcome.append(exc)

        worker = threading.Thread(target=enter, daemon=True)
        worker.start()
        worker.join(2.0)
        self.assertFalse(worker.is_alive(), "opening the lock blocked on a FIFO")
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], PermissionError, outcome)

    def test_user_lock_refuses_a_runtime_dir_that_is_a_link(self):
        real = self.tmp / "real"
        real.mkdir(mode=0o700)
        link = self.tmp / "link"
        os.symlink(real, link)
        with self.assertRaises(PermissionError):
            with UserLock(link):
                pass
        self.assertFalse(os.path.lexists(real / "recursion-daemon.lock"))

    def test_private_dir_restores_0700_under_umask_clearing_user_write(self):
        old = os.umask(0o200)
        try:
            made = launcher.private_dir(self.tmp / "u200" / "sub")
        finally:
            os.umask(old)
        self.assertEqual(self.mode(self.tmp / "u200"), 0o700)
        self.assertEqual(self.mode(made), 0o700)
        (made / "probe").write_bytes(b"ok")

    def test_private_dir_restores_0700_under_umask_clearing_user_read_or_all_user_bits(self):
        for mask, name in ((0o400, "u400"), (0o700, "u700")):
            with self.subTest(umask=oct(mask)):
                old = os.umask(mask)
                try:
                    made = launcher.private_dir(self.tmp / name / "sub")
                finally:
                    os.umask(old)
                self.assertEqual(self.mode(self.tmp / name), 0o700)
                self.assertEqual(self.mode(made), 0o700)
                (made / "probe").write_bytes(b"ok")

    def test_private_dir_still_refuses_symlink_under_restrictive_umask(self):
        victim = self.tmp / "victim_u400"
        victim.mkdir()
        os.chmod(victim, 0o755)
        target = self.tmp / "link_u400"
        os.symlink(victim, target)
        old = os.umask(0o400)
        try:
            with self.assertRaises(PermissionError):
                launcher.private_dir(target)
        finally:
            os.umask(old)
        self.assertEqual(self.mode(victim), 0o755)


if __name__ == "__main__":
    unittest.main()
