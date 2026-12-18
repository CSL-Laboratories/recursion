import unittest
from unittest.mock import Mock, patch

from recursion_core.daemon_install import layout


class CleanupTest(unittest.TestCase):
    def test_failed_close_removes_unpublished_file(self):
        io = Mock(path=layout.os.path, O_NOFOLLOW=0, O_WRONLY=1, O_CREAT=2, O_EXCL=4)
        io.open.return_value = 17
        io.write.return_value = 1
        io.close.side_effect = OSError("close failed")
        with patch.object(layout, "os", io), self.assertRaisesRegex(OSError, "close failed"):
            layout._write_temp("unit", b"x", 0o600)
        io.close.assert_called_once_with(17)
        io.unlink.assert_called_once_with(io.open.call_args.args[0])
