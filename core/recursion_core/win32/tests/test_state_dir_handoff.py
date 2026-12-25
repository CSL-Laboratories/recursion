import unittest

from recursion_core.win32.fake import RecordingFake
from recursion_core.win32.paths import open_state_dir


class InterruptedRelease(RecordingFake):
    def release_handle(self, handle):
        super().release_handle(handle)
        if self.open_handles():
            raise InterruptedError("parent release")


class DirectoryTests(unittest.TestCase):
    def test_parent_release_error_returns_child_handle(self):
        api = InterruptedRelease("S-1-5-21-42", "Z:\\data")
        with self.assertRaisesRegex(InterruptedError, "parent release"):
            open_state_dir(api)
        self.assertEqual(api.open_handles(), [])
