import unittest
from unittest.mock import Mock, patch

from recursion_core.daemon import host_units as h


class InterruptedExchange(unittest.TestCase):
    def test_interrupted_receive_retires_host(self):
        manager = Mock()
        manager.unit_states.return_value = {"unit": {"LoadState": "not-found"}}
        with patch.object(h, "require_launcher_platform"):
            units = h.PluginHostUnits(manager, ".", None)
        host = h.HostUnit("p", "unit", Mock(), Mock(), None)
        host.group = "/test/unit"
        host.send_frame = Mock()
        host.receive = Mock(side_effect=KeyboardInterrupt)
        units._units["p"] = host
        units._packages["p"] = ({}, {})
        with patch.object(h.os, "rmdir"), self.assertRaises(KeyboardInterrupt):
            units.call("p", "operator", {"command": "read"})
        host.send_frame.assert_called_once()
        self.assertNotIn("p", units._units)
        manager.kill_cgroup.assert_called_once_with(host.group, "unit")
        host._sock.close.assert_called_once()
        self.assertFalse(units._ending)
