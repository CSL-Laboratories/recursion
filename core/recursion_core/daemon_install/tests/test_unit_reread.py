import unittest
from unittest.mock import patch

from recursion_core.daemon_install import layout


class RereadTest(unittest.TestCase):
    def check_file(self, data, limit):
        read = layout._Held((b"unit", None))
        read.fd = 17

        def pread(fd, size, offset):
            return data[offset:offset + min(size, limit)]

        with patch.object(layout.os, "pread", create=True, side_effect=pread):
            layout.still_holds("unit", read)

    def test_unchanged_short_reads(self):
        self.check_file(b"unit", 2)

    def test_append_after_full_prefix(self):
        with self.assertRaises(layout.InstallRefused):
            self.check_file(b"unit!", 4)
