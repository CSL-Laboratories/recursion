import unittest
from unittest.mock import Mock, patch

from recursion_core.control_transport import unix


class StagedDeadline(unittest.TestCase):
    def test_complete_frame_read_after_deadline(self):
        server = object.__new__(unix.UnixControlServer)
        server._reading_frame_bytes = server._max_frame_bytes = 1024
        server._reserved = None
        server._dispatch = Mock()
        conn, clock = Mock(), Mock()
        clock.monotonic.return_value = 9.0

        def receive(size):
            if size == 4:
                return unix.HEADER.pack(2)
            clock.monotonic.return_value = 11.0
            return b"{}"

        conn.recv.side_effect = receive
        item = unix._Staged(1, conn, Mock(pid=7), 10.0)
        server._stage = {1: item}
        server._holders = {7: {1: item}}
        with patch.object(unix, "time", clock):
            server._read_staged(item, Mock())
        server._dispatch.assert_not_called()
        conn.close.assert_called_once()
        self.assertFalse(server._stage)
        self.assertFalse(server._holders)
