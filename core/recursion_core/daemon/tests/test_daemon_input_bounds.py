"""Three daemon inputs held to the bounds of what consumes them.

* ``HostUnit.start_refusal`` reads what the host has already written without waiting, but a host that keeps
  writing could keep that read going without end: one look reads at most one largest frame past the cursor,
  and a refusal within it is still found.
* ``--sweep-seconds`` reaches ``Event.wait``: a value it cannot wait (infinite, or past
  ``threading.TIMEOUT_MAX``) is a usage error, never a daemon that starts and then fails.
* Stop owns reserved request capacity. The application routes on the WSGI ``PATH_INFO``, which wsgiref
  percent-decodes, so the reservation decides on the same decoded path: every spelling the application
  answers as Stop gets Stop's capacity, and no other request does.

The host unit's own socket flag is POSIX; it is supplied here so the read bound runs on every system.
"""

from __future__ import annotations

import contextlib
import io
import json
import socket
import threading
import unittest
from unittest import mock

from recursion_core.daemon import __main__ as entry
from recursion_core.daemon import host_units
from recursion_core.daemon.gui import MAX_REQUEST_THREADS, STOP_RESERVED_THREADS, _Server
from recursion_core.daemon.host_units import HEADER, HostUnit, hc
from recursion_core.plugin_host import START_REFUSED


def flag():
    return mock.patch.object(host_units.socket, "MSG_DONTWAIT", getattr(socket, "MSG_DONTWAIT", 0x40), create=True)


def frame(message):
    body = json.dumps(message, separators=(",", ":")).encode()
    return HEADER.pack(len(body)) + body


class StartRefusalReadBoundTest(unittest.TestCase):
    LIMIT = hc.frame_limit("host") + HEADER.size

    def test_a_host_that_keeps_writing_is_read_to_one_frame_at_most(self):
        class Endless:
            received = 0

            def recv(self, size, flags):
                self.received += size
                if self.received > 2 * StartRefusalReadBoundTest.LIMIT:
                    raise AssertionError("start_refusal keeps reading")
                return b"\0" * size

        peer = Endless()
        host = HostUnit("stand.in", "unit", peer, None, None)
        with flag():
            self.assertIsNone(host.start_refusal())
            self.assertLessEqual(peer.received, self.LIMIT)
            self.assertLessEqual(len(host._buffer), self.LIMIT)
            host._buffer[:] = b"\0" * (self.LIMIT + 7)  # already a frame's worth unread: nothing more is read
            before = peer.received
            self.assertIsNone(host.start_refusal())
            self.assertEqual(peer.received, before)

    def test_a_refusal_already_written_is_still_found_and_kept(self):
        refusal = {"type": "refusal", "code": START_REFUSED, "detail": "no"}
        data = frame({"type": "hello"}) + frame(refusal)

        class Written:
            def __init__(self):
                self.parts = [data[:5], data[5:]]

            def recv(self, size, flags):
                if not self.parts:
                    raise BlockingIOError
                part = self.parts.pop(0)
                return part[:size]

        host = HostUnit("stand.in", "unit", Written(), None, None)
        with flag():
            self.assertEqual(host.start_refusal(), refusal)
            self.assertEqual(host.start_refusal(), refusal)  # kept for receive: nothing was taken
        self.assertEqual(bytes(host._buffer[host._cursor:]), data)


class SweepSecondsBoundTest(unittest.TestCase):
    def run_cli(self, value):
        with mock.patch("sys.argv", ["recursiond", "--sweep-seconds", value]), \
             mock.patch.object(entry, "require_free_threaded"), \
             mock.patch.object(entry, "main") as main, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                entry.cli()
            except SystemExit as exc:
                return exc.code, main, err.getvalue()
        return None, main, err.getvalue()

    def test_a_wait_the_daemon_cannot_make_is_a_usage_error(self):
        for value in ("inf", "1e300", repr(threading.TIMEOUT_MAX * 2), "nan", "0", "-1"):
            with self.subTest(value=value):
                code, main, err = self.run_cli(value)
                self.assertEqual(code, 2)
                self.assertIn("--sweep-seconds", err)
                main.assert_not_called()

    def test_a_wait_it_can_make_reaches_the_daemon(self):
        for value in ("0.05", repr(threading.TIMEOUT_MAX)):
            with self.subTest(value=value):
                code, main, _ = self.run_cli(value)
                self.assertIsNone(code)
                main.assert_called_once()
                self.assertEqual(main.call_args.kwargs["sweep_seconds"], float(value))


class StopReservationPathTest(unittest.TestCase):
    def full_server(self):
        server = _Server.__new__(_Server)
        server._gate = threading.Lock()
        request = object()
        server._reading = {request: None}
        server._working = {object(): False for _ in range(MAX_REQUEST_THREADS)}
        return server, request

    def test_every_spelling_wsgi_routes_to_stop_gets_the_reserved_capacity(self):
        self.assertGreater(STOP_RESERVED_THREADS, 0)
        for path in ("/stop", "/stop?x=1", "/%73top", "/%73%74%6F%70", "/%73top?x=1", "/st%6Fp?run=%2F"):
            with self.subTest(path=path):
                server, request = self.full_server()
                self.assertTrue(server.headers_read(request, "POST", path))
                self.assertIs(server._working[request], True)
                self.assertNotIn(request, server._reading)

    def test_no_other_request_gets_it(self):
        for method, path in (("GET", "/%73top"), ("POST", "/%2Fstop"), ("POST", "/stop%3F"), ("POST", "/stopx"),
                             ("POST", "/%53top"), ("POST", "/stop/"), ("GET", "/stop")):
            with self.subTest(method=method, path=path):
                server, request = self.full_server()
                self.assertFalse(server.headers_read(request, method, path))
                self.assertIn(request, server._reading)
                self.assertNotIn(request, server._working)


if __name__ == "__main__":
    unittest.main()
