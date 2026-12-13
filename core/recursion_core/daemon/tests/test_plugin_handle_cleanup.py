import unittest
from unittest.mock import Mock, patch

from recursion_core.daemon import plugins


class PluginCleanup(unittest.TestCase):
    def test_every_resource_is_tried_on_error(self):
        for failure in ("store", "directory"):
            with self.subTest(failure=failure):
                host = object.__new__(plugins.PluginHost)
                host.authority, host._trust = Mock(), Mock()
                host._opened = {n: plugins.PluginDirectory(".", n, None) for n in (11, 12)}
                if failure == "store":
                    host.authority.close.side_effect = OSError("store")
                with patch.object(plugins.os, "close") as release:
                    if failure == "directory":
                        release.side_effect = [OSError("directory"), None]
                    with self.assertRaisesRegex(OSError, failure):
                        host.close()
                    host._trust.close.assert_called_once()
                    self.assertEqual([c.args[0] for c in release.call_args_list], [11, 12])
