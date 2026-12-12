import unittest
from unittest.mock import patch

from recursion_core.win32.fake import RecordingFake
from recursion_core.win32.lock import UserLock


class DirectoryTest(unittest.TestCase):
    def test_second_lookup_error(self):
        api = RecordingFake("S-1-5-21-1-2-3-1001", r"C:\Local")
        with patch.object(api, "current_user_sid", side_effect=[api.user_sid, OSError]):
            with self.assertRaises(OSError):
                UserLock(api).acquire()
        self.assertEqual(api.open_handles(), [])
