"""Frame boundaries, helper lifetime and status during dispatch."""

import io
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from recursion_core import plugin_host as host


class ShortStream(io.BytesIO):
    def read(self, size):
        return super().read(min(size, 2))

    def write(self, data):
        return super().write(data[:2])


class HostBoundaries(unittest.TestCase):
    def test_helper(self):
        reap = Mock(return_value=[])
        with (
            patch.object(host, "sys", platform="linux"),
            patch.object(host, "_canary", return_value=("", "", reap, 7, 8)),
            patch.object(host, "_signal_descriptors", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            host._wall()
        reap.assert_called_once_with()

    def test_read(self):
        body = b"frame"
        frame = host.HEADER.pack(len(body)) + body
        channel = host._Channel(ShortStream(frame), None)
        with (
            patch.object(host.hc, "frame_limit", return_value=len(body)),
            patch.object(host.hc, "decode", return_value={"type": "bye"}) as decode,
        ):
            try:
                message = channel.receive()
            except host.hc.ChannelRefusal:
                self.fail("a complete frame was rejected after a short read")
            self.assertEqual(message, {"type": "bye"})
            decode.assert_called_once_with(body, sender="daemon")
            self.assertIsNone(channel.receive())
            for cut in (1, len(frame) - 1):
                with self.assertRaises(host.hc.ChannelRefusal):
                    host._Channel(ShortStream(frame[:cut]), None).receive()

    def test_write(self):
        stream = ShortStream()
        with patch.object(host, "hc") as codec:
            codec.encode.return_value = b"frame"
            host._Channel(None, stream).send({})
            self.assertEqual(stream.getvalue(), b"frame")
            for count in (0, None):
                writer = Mock()
                writer.write.return_value = count
                with self.assertRaises(OSError):
                    host._Channel(None, writer).send({})
                writer.flush.assert_not_called()

    def test_snapshot(self):
        probe = Mock()
        probe.gil_enabled.return_value = True
        program = host._Program(Mock(), probe)
        program._worked = True
        latch = program._latch
        with ThreadPoolExecutor(max_workers=1) as pool:
            def observe():
                snapshot = pool.submit(program.status).result(timeout=5)
                latch()
                self.assertEqual(snapshot, program.status())

            with patch.object(program, "_latch", observe), patch.object(program, "_gil_refusal"):
                program._work({"type": "call", "id": 1})
        self.assertEqual(program.status()["gil"], "enabled_between_calls")
        self.assertFalse(program.status()["accepting_work"])

        other = host._Program(Mock(), probe)
        other._gil_check = "off"
        other._end = Mock()
        other._end.receive.return_value = None
        other._work({"type": "call", "id": 2})
        self.assertEqual(other.status()["gil"], "enabled")
        self.assertTrue(other.status()["accepting_work"])
