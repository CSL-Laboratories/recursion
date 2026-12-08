"""The frame limit holds for a connection's first request as for every later one.

The reading stage reads a first request of at most ``reading_frame_bytes`` itself. When ``max_frame_bytes`` is the
smaller of the two, a first request announced larger than ``max_frame_bytes`` must get what a later request that
large gets from ``read_frame``: ``bad_frame`` with ``frame_too_large``, no handler sees it, its slot is freed and the
connection ends. Each case runs a ``UnixControlServer`` in a temporary folder of its own with a recording handler.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

from recursion_core.control_transport import framing
from recursion_core.control_transport.unix import READING_FRAME_BYTES, UnixControlServer

LINUX_ONLY = "the control socket and its peer check run on Linux"
REFUSAL = {"ok": False, "error": {"code": "bad_frame", "detail": "frame_too_large"}}
FAIL_SAFE_S = 10.0   # a fail-safe only: the most one socket read in these cases waits


def _body(size: int) -> bytes:
    """A valid request whose JSON body is exactly ``size`` bytes."""
    empty = json.dumps({"op": "ping", "pad": ""}, separators=(",", ":")).encode()
    body = json.dumps({"op": "ping", "pad": "x" * (size - len(empty))}, separators=(",", ":")).encode()
    assert len(body) == size, (len(body), size)
    return body


class _Recorder:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.seen: list[dict] = []

    def __call__(self, message: dict, conn) -> dict:
        with self.lock:
            self.seen.append(message)
        return {"ok": True, "op": "pong"}


def _ends(raw: socket.socket) -> bool:
    """True once the server has hung up (a reset when bytes it never read were left behind)."""
    try:
        return raw.recv(1) == b""
    except ConnectionResetError:
        return True
    except TimeoutError:
        return False


@unittest.skipUnless(sys.platform.startswith("linux"), LINUX_ONLY)
class AFirstRequestOverTheFrameLimitIsRefusedAsALaterOneIs(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp(prefix="ffl-", dir="/tmp" if os.path.isdir("/tmp") else None)
        self.addCleanup(self._rm)
        self.recorder = _Recorder()

    def _rm(self) -> None:
        for root, dirs, files in os.walk(self.base, topdown=False):
            for name in files:
                os.unlink(os.path.join(root, name))
            for name in dirs:
                os.rmdir(os.path.join(root, name))
        os.rmdir(self.base)

    def server(self, **kwargs) -> UnixControlServer:
        srv = UnixControlServer(os.path.join(self.base, "run"), self.recorder, **kwargs)
        srv.start()
        self.addCleanup(srv.close)
        return srv

    def connect(self, srv: UnixControlServer) -> socket.socket:
        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(raw.close)
        raw.settimeout(FAIL_SAFE_S)
        raw.connect(srv.path)
        return raw

    def first(self, srv: UnixControlServer, body: bytes) -> tuple[dict | None, bool]:
        raw = self.connect(srv)
        raw.sendall(framing.HEADER.pack(len(body)) + body)
        return framing.read_frame(raw), _ends(raw)

    def test_the_remarks_case_a_110_byte_first_request_under_a_64_byte_limit_is_refused(self) -> None:
        srv = self.server(max_frame_bytes=64)
        self.assertGreater(READING_FRAME_BYTES, 110)   # the stage reads it itself: the case of the remark
        reply, ended = self.first(srv, _body(110))
        self.assertEqual(reply, REFUSAL)
        self.assertTrue(ended)
        self.assertEqual(self.recorder.seen, [])

    def test_a_first_request_exactly_at_the_limit_is_served(self) -> None:
        srv = self.server(max_frame_bytes=110)
        raw = self.connect(srv)
        raw.sendall(framing.HEADER.pack(110) + _body(110))
        self.assertEqual(framing.read_frame(raw), {"ok": True, "op": "pong"})
        self.assertEqual(len(self.recorder.seen), 1)

    def test_a_first_request_one_byte_over_the_limit_is_refused(self) -> None:
        srv = self.server(max_frame_bytes=109)
        reply, ended = self.first(srv, _body(110))
        self.assertEqual(reply, REFUSAL)
        self.assertTrue(ended)
        self.assertEqual(self.recorder.seen, [])

    def test_the_refusal_frees_the_slot_and_ends_the_connection_as_for_a_later_request(self) -> None:
        srv = self.server(max_frame_bytes=64, max_connections=1)
        # A later request over the limit, on a connection whose first request was served: read_frame's refusal.
        later = self.connect(srv)
        later.sendall(framing.encode_frame({"op": "ping"}))
        self.assertEqual(framing.read_frame(later), {"ok": True, "op": "pong"})
        later.sendall(framing.HEADER.pack(110) + _body(110))
        later_reply, later_ended = framing.read_frame(later), _ends(later)
        # The same request as a connection's first, on the same one slot.
        first_reply, first_ended = self.first(srv, _body(110))
        self.assertEqual((first_reply, first_ended), (later_reply, later_ended))
        self.assertEqual(first_reply, REFUSAL)
        # The one slot is free again once the connection has ended: the next connection is served, not busy.
        after = self.connect(srv)
        after.sendall(framing.encode_frame({"op": "ping"}))
        self.assertEqual(framing.read_frame(after), {"ok": True, "op": "pong"})
        self.assertEqual(srv.refused, [])
        self.assertEqual([m["op"] for m in self.recorder.seen], ["ping", "ping"])
        deadline = time.monotonic() + FAIL_SAFE_S
        while srv.reading and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(srv.reading, 0)


if __name__ == "__main__":
    unittest.main()
