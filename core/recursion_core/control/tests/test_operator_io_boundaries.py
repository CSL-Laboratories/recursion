import threading
import unittest
from unittest.mock import Mock, patch

from recursion_core.control import operator_reads_socket as wire

METHOD = "operator.positions.inspect"


class OperatorTests(unittest.TestCase):
    def test_shutdown_from_worker_releases_lock(self):
        server = wire.OperatorReadsServer(wire.OperatorReads(), path="reads.sock")
        server._listener = Mock()
        other = Mock()
        server._workers = [threading.current_thread(), other]
        held = server._start_lock = (7, (1, 2))
        with patch.object(wire.os, "lstat", side_effect=FileNotFoundError), \
                patch.object(wire, "_release_start_lock") as release:
            server.__exit__(None, None, None)
        other.join.assert_called_once()
        release.assert_called_once_with("reads.sock.lock", held)

    def test_deadline_on_last_chunk(self):
        reads = wire.OperatorReads()
        server = wire.OperatorReadsServer(reads, read_deadline_s=1)
        conn = Mock()
        chunks = iter([b'{"method":', b'"operator.positions.inspect"}\n'])

        def receive(size):
            data = next(chunks)
            if data.endswith(b"\n"):
                clock.monotonic.return_value = 1
            return data

        conn.recv.side_effect = receive
        with patch.object(wire, "time") as clock, patch.object(reads, "call") as call:
            clock.monotonic.return_value = 0
            reply = server._answer(conn)
        call.assert_not_called()
        self.assertEqual(reply["code"], wire.REQUEST_TIMEOUT)

    def test_socket_allocation_failure_is_unsent(self):
        client = wire.OperatorReadsClient(path="reads.sock")
        with patch.multiple(wire, _AF_UNIX=1, _SO_PEERCRED=2, _getuid=lambda: 1), \
                patch.object(wire.socket, "socket", side_effect=OSError):
            reply = client.call(METHOD)
        self.assertEqual(reply["code"], wire.CONTROL_API_UNAVAILABLE)
        self.assertIs(reply["delivered"], False)
        self.assertEqual(reply["detail"], "connect_failed: OSError")
