"""Channel framing over the plugin host's stdio streams."""

from __future__ import annotations

import io
import os
import sys
from contextlib import contextmanager

from recursion_core.control_transport.framing import HEADER
from recursion_core.plugin_security import host_channel as hc

_DEFAULT_HEADER = HEADER
_DEFAULT_HC = hc


def _header():
    if HEADER is not _DEFAULT_HEADER:
        return HEADER
    pkg = sys.modules.get(__package__)
    return getattr(pkg, "HEADER", HEADER)


def _codec():
    if hc is not _DEFAULT_HC:
        return hc
    pkg = sys.modules.get(__package__)
    return getattr(pkg, "hc", hc)


class _Channel:
    """Own the two streams and carry the channel codec over them."""

    def __init__(self, reader, writer):
        self._reader, self._writer = reader, writer

    def descriptors(self) -> tuple[int, int]:
        return (self._reader.fileno(), self._writer.fileno())

    @classmethod
    @contextmanager
    def from_stdio(cls):
        with os.fdopen(os.dup(0), "rb") as reader, os.fdopen(os.dup(1), "wb") as writer:
            for stream in (reader, writer):
                os.set_inheritable(stream.fileno(), False)
            # Plugin code gets the null device on all three standard descriptors, so a stray read
            # or print does not touch the channel or the starter. This is not a boundary: the channel's
            # two descriptors stay open in this process and plugin code can name them by number.
            with open(os.devnull, "rb") as null_in, open(os.devnull, "wb") as null_out:
                os.dup2(null_in.fileno(), 0)
                os.dup2(null_out.fileno(), 1)
                os.dup2(null_out.fileno(), 2)
            sys.stdin = sys.__stdin__ = open(0, "r", encoding="utf-8", closefd=False)
            sys.stdout = sys.__stdout__ = open(1, "w", encoding="utf-8", buffering=1, closefd=False)
            sys.stderr = sys.__stderr__ = open(
                2, "w", encoding="utf-8", errors="backslashreplace", buffering=1, closefd=False)
            yield cls(reader, writer)

    def _read(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self._reader.read(size - len(data))
            if chunk is None:
                raise BlockingIOError("frame input would block")
            if not chunk:
                break
            if len(chunk) == size:
                return chunk
            data.extend(chunk)
        return bytes(data)

    def receive(self):
        header_struct = _header()
        codec = _codec()
        header = self._read(header_struct.size)
        if not header:
            return None
        if len(header) != header_struct.size:
            raise codec.ChannelRefusal("message_invalid", "frame_truncated")
        (length,) = header_struct.unpack(header)
        if length > codec.frame_limit("daemon"):
            # Consume this frame so the next header is still at a frame boundary.
            while length:
                chunk = self._reader.read(min(length, io.DEFAULT_BUFFER_SIZE))
                if chunk is None:
                    raise BlockingIOError("frame input would block")
                if not chunk:
                    break
                length -= len(chunk)
            raise codec.ChannelRefusal("message_invalid", "frame_too_large")
        body = self._read(length)
        if len(body) != length:
            raise codec.ChannelRefusal("message_invalid", "frame_truncated")
        return codec.decode(body, sender="daemon")

    def send(self, message):
        codec = _codec()
        frame = codec.encode(codec.check_message(message, receiver="daemon"))
        pending = memoryview(frame)
        while pending:
            written = self._writer.write(pending)
            if written is None:
                raise BlockingIOError("frame output would block")
            if not written:
                raise OSError("frame output made no progress")
            pending = pending[written:]
        self._writer.flush()
