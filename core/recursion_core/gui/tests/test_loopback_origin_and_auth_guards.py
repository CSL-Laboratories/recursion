"""Negative tests for loopback HTTP DNS rebinding, origin, Sec-Fetch-Site, and auth guards."""

from __future__ import annotations

import io
import socket
import unittest

from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.gui.client import ControlClient
from recursion_core.gui.surface import Application


def _raw_http(port: int, payload: bytes) -> tuple[str, dict[str, str], str]:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(payload)
        chunks = []
        while True:
            part = sock.recv(4096)
            if not part:
                break
            chunks.append(part)
    text = b"".join(chunks).decode("utf-8", "replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    status = lines[0] if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return status, headers, body


class LoopbackOriginAndAuthTests(unittest.TestCase):
    def test_dns_rebinding_hosts_are_refused_before_door_or_dispatch(self) -> None:
        door_calls = 0
        transport_calls = 0

        def door(_env):
            nonlocal door_calls
            door_calls += 1
            return True

        def transport(*_args):
            nonlocal transport_calls
            transport_calls += 1
            return 200, b'{"routes":[]}'

        client = ControlClient(transport)
        with LoopbackGUI(client=client, door=door, port=0) as gui:
            port = gui.address[1]
            rebound_hosts = (
                f"evil.example:{port}",
                f"127.0.0.1.evil.example:{port}",
                f"localhost:{port}",
                f"0.0.0.0:{port}",
            )
            for bad_host in rebound_hosts:
                with self.subTest(host=bad_host):
                    req = f"GET / HTTP/1.1\r\nHost: {bad_host}\r\n\r\n".encode("ascii")
                    status, headers, body = _raw_http(port, req)
                    self.assertIn("403", status)
                    self.assertIn("host_not_allowed", body)
                    self.assertNotIn("access-control-allow-origin", headers)
            dup_req = (
                f"GET / HTTP/1.1\r\nHost: evil.example:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ).encode("ascii")
            status, _headers, body = _raw_http(port, dup_req)
            self.assertIn("403", status)
            self.assertIn("host_not_allowed", body)
        self.assertEqual(door_calls, 0)
        self.assertEqual(transport_calls, 0)

    def test_foreign_missing_and_cross_site_origins_are_refused(self) -> None:
        door_calls = 0

        def door(_env):
            nonlocal door_calls
            door_calls += 1
            return True

        app = Application(ControlClient(lambda *_: (200, b"{}")), door, {"127.0.0.1:8765"}, {"http://127.0.0.1:8765"})
        cases = [
            ({"REQUEST_METHOD": "GET", "PATH_INFO": "/", "HTTP_HOST": "127.0.0.1:8765",
              "HTTP_ORIGIN": "https://evil.example"}, "origin_not_allowed"),
            ({"REQUEST_METHOD": "GET", "PATH_INFO": "/", "HTTP_HOST": "127.0.0.1:8765",
              "HTTP_ORIGIN": "null"}, "origin_not_allowed"),
            ({"REQUEST_METHOD": "GET", "PATH_INFO": "/", "HTTP_HOST": "127.0.0.1:8765",
              "HTTP_ORIGIN": "http://127.0.0.1:8765,https://evil.example"}, "origin_not_allowed"),
            ({"REQUEST_METHOD": "POST", "PATH_INFO": "/stop", "HTTP_HOST": "127.0.0.1:8765"}, "origin_required"),
            ({"REQUEST_METHOD": "POST", "PATH_INFO": "/stop", "HTTP_HOST": "127.0.0.1:8765",
              "HTTP_ORIGIN": "http://127.0.0.1:8765", "HTTP_SEC_FETCH_SITE": "cross-site"}, "cross_site_request"),
            ({"REQUEST_METHOD": "POST", "PATH_INFO": "/stop", "HTTP_HOST": "127.0.0.1:8765",
              "HTTP_ORIGIN": "http://127.0.0.1:8765", "HTTP_SEC_FETCH_SITE": "none"}, "cross_site_request"),
        ]
        for env, expected_reason in cases:
            with self.subTest(reason=expected_reason):
                captured = []
                body = b"".join(app(env, lambda st, hdrs: captured.append((st, dict(hdrs)))))
                self.assertEqual(captured[0][0], "403 Forbidden")
                self.assertIn(expected_reason.encode("ascii"), body)
                self.assertNotIn("Access-Control-Allow-Origin", captured[0][1])
                self.assertEqual(captured[0][1].get("X-Frame-Options"), "DENY")
        self.assertEqual(door_calls, 0)

    def test_unauthenticated_and_wrong_content_type_requests_are_refused(self) -> None:
        client = ControlClient(lambda *_: (200, b'{"state":"stopped"}'))
        app_denied = Application(client, lambda _env: False, {"127.0.0.1:8765"}, {"http://127.0.0.1:8765"})
        captured = []
        body = b"".join(app_denied(
            {"REQUEST_METHOD": "GET", "PATH_INFO": "/", "HTTP_HOST": "127.0.0.1:8765"},
            lambda st, hdrs: captured.append((st, dict(hdrs))),
        ))
        self.assertEqual(captured[0][0], "401 Unauthorized")
        self.assertIn(b"device_not_authenticated", body)
        self.assertNotIn("Access-Control-Allow-Origin", captured[0][1])

        app_ok = Application(client, lambda _env: True, {"127.0.0.1:8765"}, {"http://127.0.0.1:8765"})
        for bad_ct in ("text/plain", "application/json", "multipart/form-data; boundary=x"):
            with self.subTest(content_type=bad_ct):
                raw = b"run_id=r1&confirm=explicit"
                env = {
                    "REQUEST_METHOD": "POST", "PATH_INFO": "/stop", "HTTP_HOST": "127.0.0.1:8765",
                    "HTTP_ORIGIN": "http://127.0.0.1:8765", "HTTP_SEC_FETCH_SITE": "same-origin",
                    "CONTENT_TYPE": bad_ct, "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw),
                }
                res = []
                app_ok(env, lambda st, hdrs: res.append((st, dict(hdrs))))
                self.assertEqual(res[0][0], "400 Bad Request")


if __name__ == "__main__":
    unittest.main()
