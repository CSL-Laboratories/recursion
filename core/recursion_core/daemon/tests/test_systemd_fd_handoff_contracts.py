"""A failed close during a directory walk must release the newly opened directory."""

import errno
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch

from recursion_core.daemon import SystemdUserManager


@unittest.skipUnless(sys.platform == "linux", "Linux directory descriptor semantics")
class SystemdFdHandoffTests(unittest.TestCase):
    def test_interrupted_close_on_second_handoff(self):
        manager = SystemdUserManager()
        failure = InterruptedError(errno.EINTR, "interrupted close")
        with patch.object(os, "open", side_effect=[10, 11, 12]), \
                patch.object(os, "close", side_effect=[None, failure, None]) as close:
            with self.assertRaises(InterruptedError) as caught:
                manager._open_nofollow("root", ("parent", "child"))
        self.assertIs(caught.exception, failure)
        self.assertEqual(close.call_args_list, [call(10), call(11), call(12)])

    def test_real_descriptors_are_closed_once_even_if_close_reports_io_error(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "child").mkdir()
        manager = SystemdUserManager(root)
        real_open, real_close = os.open, os.close
        opened, closed = [], []
        failure = OSError(errno.EIO, "late close error")

        def open_directory(*args, **kwargs):
            fd = real_open(*args, **kwargs)
            opened.append(fd)
            return fd

        def close_directory(fd):
            closed.append(fd)
            real_close(fd)
            if len(closed) == 1:
                raise failure  # Linux can release the number before reporting an error.

        try:
            with patch.object(os, "open", open_directory), patch.object(os, "close", close_directory):
                with self.assertRaises(OSError) as caught:
                    manager._open_nofollow(root, ("child",))
            self.assertEqual(len(opened), 2)
            self.assertEqual(closed, opened)
            self.assertIs(caught.exception, failure)
            for fd in opened:
                with self.assertRaises(OSError) as invalid:
                    os.fstat(fd)
                self.assertEqual(invalid.exception.errno, errno.EBADF)
        finally:
            for fd in set(opened) - set(closed):
                real_close(fd)


if __name__ == "__main__":
    unittest.main()
