import unittest
from unittest.mock import Mock

from recursion_core.control.operator_reads_socket import OperatorReads, OperatorReadsServer


class WorkerTest(unittest.TestCase):
    def test_slot_after_socket_error(self):
        server = OperatorReadsServer(OperatorReads(), max_connections=1)
        conn = Mock()
        conn.close.side_effect = OSError
        server._answer = lambda sock: None
        self.assertTrue(server._slots.acquire(False))
        server._conns.add(conn)
        with self.assertRaises(OSError):
            server._serve(conn)
        self.assertTrue(server._slots.acquire(False))
        self.assertNotIn(conn, server._conns)
