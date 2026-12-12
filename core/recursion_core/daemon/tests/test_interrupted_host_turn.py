import unittest
from unittest.mock import MagicMock, patch

from recursion_core.daemon import host_units


class StartTest(unittest.TestCase):
    def test_interrupted_wait(self):
        with patch.object(host_units, "require_launcher_platform"):
            units = host_units.PluginHostUnits(None, ".", None)
        turn = MagicMock()
        turn.__enter__.side_effect = KeyboardInterrupt
        units._turns["p"] = turn
        with self.assertRaises(KeyboardInterrupt):
            units.start("p", b"", {})
        self.assertNotIn("p", units._waiting_starts)
