"""Hardening tests for plugin_host._channel non-blocking stream contracts."""

from __future__ import annotations

import io
import unittest
from unittest.mock import patch

from recursion_core.plugin_host import _channel
from recursion_core.plugin_security import host_channel as hc


class ChannelNonBlockingTests(unittest.TestCase):
    def test_oversized_frame_drain_raises_blocking_io_on_none_chunk(self) -> None:
        class _Reader:
            def __init__(self, chunks):
                self._it = iter(chunks)

            def read(self, n=-1):
                return next(self._it, b"")

        hdr = _channel.HEADER.pack(hc.frame_limit("daemon") + 16)
        ch = _channel._Channel(_Reader([hdr, None, b"NEXT_BYTES"]), io.BytesIO())
        with self.assertRaises(BlockingIOError):
            ch.receive()

    def test_send_raises_blocking_io_on_none_write(self) -> None:
        class _Writer:
            def write(self, data):
                return None

            def flush(self):
                pass

        ch = _channel._Channel(io.BytesIO(), _Writer())
        with patch.object(_channel, "hc") as codec:
            codec.encode.return_value = b"frame"
            with self.assertRaises(BlockingIOError):
                ch.send({})


if __name__ == "__main__":
    unittest.main()
