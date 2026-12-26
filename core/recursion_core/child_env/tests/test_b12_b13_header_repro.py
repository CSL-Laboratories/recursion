"""Standalone reproducers for B-12/B-13: EgressBroker must forbid caller Content-Length and Host headers."""

from __future__ import annotations

import unittest

from recursion_core.child_env import egress_broker as eb


class _CaptureSock:
    def __init__(self) -> None:
        self.sent = bytearray()

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)


class B12B13EgressHeaderReproTests(unittest.TestCase):
    def test_rejects_hop_by_hop_headers_and_connection_options_before_write(self) -> None:
        broker = eb.EgressBroker()
        target = broker.validate("http://127.0.0.1:8080/v1/models")
        cases = [
            (name, "value", "header_not_allowed")
            for name in ("Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Trailer")
        ]
        cases.extend(("cOnNeCtIoN", value, "header_value_invalid") for value in (
            "close, content-length", "keep-alive, X-Evil", "host", "close, host", "close,keep-alive",
            " close", "close ", " keep-alive", "keep-alive ", "", "upgrade",
        ))
        for name, value, cause in cases:
            with self.subTest(name=name, value=value):
                sock = _CaptureSock()
                with self.assertRaises(eb.EgressRefused) as caught:
                    broker.write_http_request(sock, target, "GET", "/v1/models", {name: value}, b"")
                self.assertEqual((caught.exception.cause, caught.exception.target), (cause, name.lower()))
                self.assertEqual(bytes(sock.sent), b"")

    def test_exact_connection_values_are_allowed_case_insensitively(self) -> None:
        broker = eb.EgressBroker()
        target = broker.validate("http://127.0.0.1:8080/v1/models")
        for value in ("close", "keep-alive", "CLOSE", "Keep-Alive"):
            with self.subTest(value=value):
                sock = _CaptureSock()
                broker.write_http_request(sock, target, "GET", "/v1/models", {"Connection": value}, b"")
                self.assertIn(f"connection: {value}".encode("ascii"), sock.sent.split(b"\r\n"))

    def test_caller_content_length_forbidden_on_empty_non_post_requests(self) -> None:
        broker = eb.EgressBroker()
        target = broker.validate("http://127.0.0.1:8080/v1/models")
        for method in ("GET", "HEAD", "DELETE", "PUT"):
            for header_name in ("Content-Length", "content-length", "cOnTeNt-LeNgTh"):
                sock = _CaptureSock()
                with self.subTest(method=method, header=header_name):
                    with self.assertRaises(eb.EgressRefused) as caught:
                        broker.write_http_request(
                            sock, target, method, "/v1/models",
                            {header_name: "99", "Connection": "keep-alive"}, b"",
                        )
                    self.assertEqual(caught.exception.cause, "header_not_allowed")
                    self.assertEqual(bytes(sock.sent), b"")

    def test_caller_host_header_override_forbidden(self) -> None:
        broker = eb.EgressBroker()
        https_target = broker.validate(
            "https://api.anthropic.com/v1/messages",
            resolver=lambda _h, _p: ("93.184.216.34",),
        )
        loop_target = broker.validate("http://127.0.0.1:8080/v1/messages")
        for target in (https_target, loop_target):
            for header_name in ("Host", "host", "hOsT"):
                sock = _CaptureSock()
                with self.subTest(transport=target.transport, header=header_name):
                    with self.assertRaises(eb.EgressRefused) as caught:
                        broker.write_http_request(
                            sock, target, "POST", "/v1/messages",
                            {header_name: "override.example.invalid"}, b"{}",
                        )
                    self.assertEqual(caught.exception.cause, "header_not_allowed")
                    self.assertEqual(bytes(sock.sent), b"")


if __name__ == "__main__":
    unittest.main()
