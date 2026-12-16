import errno
import unittest
from unittest.mock import patch

from recursion_core import settings


class SettingsIO(unittest.TestCase):
    def test_read_teardown(self):
        failure = OSError(errno.EIO, "descriptor release failed")
        with patch.object(settings.os, "geteuid", return_value=1, create=True), \
                patch.object(settings, "settings_path", return_value="settings.toml"), \
                patch.object(settings, "_read", side_effect=failure):
            loaded = settings.load({})
        self.assertEqual(loaded.notes[0].code, settings.UNREADABLE)
        self.assertTrue(loaded.notes[0].warns)
        self.assertEqual(loaded.values, settings._defaults())


if __name__ == "__main__":
    unittest.main()
