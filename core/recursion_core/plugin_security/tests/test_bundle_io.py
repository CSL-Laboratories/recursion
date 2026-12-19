import errno
import os
import stat
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from recursion_core.plugin_security import loader


class BundleIO(unittest.TestCase):
    def test_exhaustion_during_path_lookup(self):
        folder = MagicMock(spec=Path)
        item = folder.__truediv__.return_value
        with patch.object(loader, "_WALK_BY_FD", False):
            for target in (folder, item):
                for code in (errno.EMFILE, errno.ENFILE):
                    with self.subTest(code=code, root=target is folder):
                        folder.lstat.side_effect = None
                        folder.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR)
                        target.lstat.side_effect = OSError(code, "io")
                        with self.assertRaises(loader.Refused) as caught:
                            loader._package_file_present(folder, "item")
                        self.assertEqual(caught.exception.code, "package_open_files_exhausted")

    def test_release_after_metadata_error(self):
        tree = loader._PathTree(Path("bundle"))
        with patch.object(loader, "os", wraps=os) as io:
            io.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG)
            io.fstat.side_effect = OSError("metadata unavailable")
            fd, writer = os.pipe()
            with os.fdopen(writer, "wb"):
                io.open.return_value = fd
                with self.assertRaisesRegex(OSError, "metadata unavailable"):
                    tree.open_file("item")
                try:
                    os.fstat(fd)
                except OSError as exc:
                    self.assertEqual(exc.errno, errno.EBADF)
                else:
                    with os.fdopen(fd, "rb"):
                        self.fail("the descriptor is still open")
