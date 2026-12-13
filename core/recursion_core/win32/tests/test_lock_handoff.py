import unittest
from unittest.mock import patch

from recursion_core.win32 import lock
from recursion_core.win32.fake import RecordingFake


class LockHandoff(unittest.TestCase):
    def test_interrupted_entry_returns_both_handles(self):
        api = RecordingFake("S-1-5-21-1-2-3-1001", r"C:\Local")
        with patch.object(lock, "_join", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                with lock.UserLock(api):
                    self.fail("entered")
        self.assertEqual(api.open_handles(), [])
        with lock.UserLock(api):
            pass

    def test_interrupted_temporary_release_returns_lock(self):
        api = RecordingFake("S-1-5-21-1-2-3-1001", r"C:\Local")
        release = api.release_handle

        def interrupted(handle):
            release(handle)
            if any(call[0] == "lock" for call in api.calls) and api.open_handles():
                raise KeyboardInterrupt

        with patch.object(api, "release_handle", interrupted):
            with self.assertRaises(KeyboardInterrupt):
                lock.UserLock(api).acquire()
        self.assertEqual(api.open_handles(), [])
