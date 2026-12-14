import unittest
from unittest.mock import Mock, patch

from recursion_core.setup import up


class SocketBudget(unittest.TestCase):
    def test_late_connect_is_unconfirmed(self):
        clock, sockets = Mock(), Mock()
        clock.monotonic.return_value = 0.0
        sock = sockets.socket.return_value
        sock.connect.side_effect = lambda path: setattr(clock.monotonic, "return_value", 0.06)
        with patch.object(up, "time", clock), patch.dict("sys.modules", socket=sockets):
            self.assertFalse(up.wait_for_socket("service.sock", 0.05))
        sock.settimeout.assert_called_once_with(0.05)
        sock.close.assert_called_once()
