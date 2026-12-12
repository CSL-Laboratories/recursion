"""RT7-A: a flood of connects never starts more than ``MAX_LIVE_THREADS`` connection threads on the loopback page
server, and a request line with no HTTP version is answered 400 with no error raised in the server."""

from __future__ import annotations

import socket
import threading
import time
import unittest
from unittest import mock

from recursion_core.daemon import gui as daemon_gui
from recursion_core.daemon.gui import LoopbackGUI

CAP = getattr(daemon_gui, "MAX_LIVE_THREADS", 64)


def _read_all(sock: socket.socket) -> bytes:
    data = b""
    while True:
        try:
            chunk = sock.recv(65536)
        except OSError:
            return data
        if not chunk:
            return data
        data += chunk


class LiveThreadCapTests(unittest.TestCase):
    def test_a_connect_flood_never_has_more_connection_threads_alive_than_the_cap(self) -> None:
        real_setup = daemon_gui._Handler.setup
        release, guard = threading.Event(), threading.Lock()
        seen = {"now": 0, "peak": 0}

        def held_setup(handler) -> None:
            # Every connection thread waits here, so the thread of a connection closed to make room stays alive.
            with guard:
                seen["now"] += 1
                seen["peak"] = max(seen["peak"], seen["now"])
            try:
                release.wait(30)
                real_setup(handler)
            finally:
                with guard:
                    seen["now"] -= 1

        clients = []
        with mock.patch.object(daemon_gui._Handler, "setup", held_setup), LoopbackGUI(port=0) as gui:
            host, port = gui.address
            try:
                for _ in range(3 * CAP):
                    clients.append(socket.create_connection((host, port), timeout=5))
                last, since, deadline = -1, time.monotonic(), time.monotonic() + 10
                while time.monotonic() < deadline:  # until no new thread has started for half a second
                    with guard:
                        peak = seen["peak"]
                    if peak != last:
                        last, since = peak, time.monotonic()
                    elif time.monotonic() - since >= 0.5:
                        break
                    time.sleep(0.02)
                self.assertLessEqual(last, CAP, f"{last} connection threads were alive at once")
            finally:
                release.set()
                for client in clients:
                    client.close()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and seen["now"]:
                time.sleep(0.02)
            self.assertEqual(seen["now"], 0)
            with socket.create_connection((host, port), timeout=5) as client:  # the page answers after the flood
                client.sendall(f"GET / HTTP/1.0\r\nHost: {host}:{port}\r\n\r\n".encode("ascii"))
                self.assertTrue(_read_all(client).startswith(b"HTTP/1.0 "))


class VersionlessRequestLineTests(unittest.TestCase):
    def test_a_request_line_with_no_version_is_answered_400_and_raises_nothing(self) -> None:
        errors = []
        with mock.patch.object(daemon_gui._Server, "handle_error",
                               lambda server, request, address: errors.append(address)), \
                LoopbackGUI(port=0) as gui:
            host, port = gui.address
            with socket.create_connection((host, port), timeout=5) as client:
                client.sendall(b"GET /\r\n\r\n")
                answer = _read_all(client)
        self.assertIn(b"400", answer)
        self.assertNotIn(b"HTTP/1.", answer)  # an answer to HTTP/0.9 carries no status line
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
