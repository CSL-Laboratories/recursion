"""Wire and buffer contracts for the daemon GUI's HTTP/1.1 path."""
import io
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from recursion_core.daemon import gui


class HeaderTests(unittest.TestCase):
    def test_header_boundaries_and_body_position(self):
        for end in (b"\n", b"\r\n"):
            with self.subTest(end=end):
                source = io.BytesIO(end.join((
                    b"Host: a", b"HOST:\tb ", b"X-Key: \xff\t", b"x-key: next",
                    b"Content-Length: 0003", b"", b"abcGET / HTTP/1.1",
                )))
                self.assertEqual(gui._parse_http11_headers(source), (
                    "ok", {"host": "a,b", "x-key": "\xff,next", "content-length": "0003"}, True, 3))
                self.assertEqual(source.read(), b"abcGET / HTTP/1.1")

    def test_first_error_and_deferred_length_check(self):
        for raw, reason in (
            (b"bad name: \x00\n", "Invalid header name"),
            (b"Transfer-Encoding: \r\r\n", "Invalid header value"),
            (b"Content-Length: +1\nbad\n", "Malformed header"),
            (b"Content-Length: +1\nContent-Length: 2\n", "ambiguous request length"),
            (b"Content-Length: 0000000000000\n", "Invalid Content-Length"),
        ):
            with self.subTest(raw=raw):
                result = gui._parse_http11_headers(io.BytesIO(raw + b"\n"))
                self.assertEqual(result, ("error", 400, reason, None))

    def test_patched_byte_limit_precedes_header_count(self):
        with patch.object(gui, "_MAX_HEADERS", 1), patch.object(gui, "_MAX_HEADER_BYTES", 12):
            for value, reason in ((b"b", "Too many headers"), (b"bb", "Request Header Fields Too Large")):
                stream = io.BytesIO(b"X: a\r\nY: " + value + b"\r\n\r\n")
                self.assertEqual(gui._parse_http11_headers(stream), ("error", 431, reason, None))


class WireTests(unittest.TestCase):
    def serve(self, app, fields=b"", body=b""):
        writes = []
        handler = gui._Handler.__new__(gui._Handler)
        handler.connection = SimpleNamespace(sendall=lambda data: writes.append(bytes(data)))
        handler.server = SimpleNamespace(
            server_name="127.0.0.1", server_port=8765, get_app=lambda: app,
            headers_read=lambda *args: True, can_keepalive=lambda conn: True,
            park_keepalive=lambda conn: False,
        )
        handler.client_address = ("127.0.0.1", 3000)
        handler._reader = SimpleNamespace()
        handler.rfile = io.BytesIO(b"POST /%73ample?a=%2F HTTP/1.1\r\nHost: localhost\r\n" +
                                   fields + b"\r\n" + body)
        handler.handle()
        self.assertEqual(len(writes), 1)
        return writes[0]

    def test_wsgi_keys_and_single_chunk_length(self):
        seen = {}

        def app(env, start_response):
            seen.update(env)
            start_response("200 OK", [("Connection", "close"), ("X-Key", "\xff")])
            return [b"", bytearray(b"ok")]

        wire = self.serve(app, b"Sec_Fetch_Site: none\r\nSec-Fetch-Site: cross-site\r\n"
                               b"Content_Type: ignored\r\nContent-Type: text/css\r\n")
        self.assertEqual(seen["HTTP_SEC_FETCH_SITE"], "none,cross-site")
        self.assertEqual(seen["CONTENT_TYPE"], "text/css")
        self.assertNotIn("HTTP_CONTENT_TYPE", seen)
        self.assertEqual((seen["PATH_INFO"], seen["QUERY_STRING"]), ("/sample", "a=%2F"))
        self.assertEqual(wire, b"HTTP/1.1 200 OK\r\nX-Key: \xff\r\nContent-Length: 2\r\n"
                               b"Connection: keep-alive\r\n\r\nok")

    def test_iterable_writes_before_yields_and_closes_once(self):
        events = []

        def app(env, start_response):
            try:
                write = start_response("200 OK", [])
                write(b"ab")
                yield memoryview(b"cd")
                write(b"ef")
                yield b"gh"
            finally:
                events.append("closed")

        self.assertEqual(self.serve(app), b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabefcdgh")
        self.assertEqual(events, ["closed"])

    def test_bad_header_or_late_failure_discards_partial_response(self):
        for headers in ([("X-Key", "y\nZ")], [("X\rKey", "y")], []):
            def app(env, start_response):
                start_response("200 OK", headers)
                yield b"partial"
                raise ValueError("private")

            with self.subTest(headers=headers):
                wire = self.serve(app)
                self.assertTrue(wire.startswith(b"HTTP/1.1 500 Internal Server Error\r\n"))
                self.assertNotIn(b"partial", wire)
                self.assertNotIn(b"private", wire)

    def test_keepalive_requires_consumed_body_and_eligible_status(self):
        for code, read, keep in ((200, 0, False), (200, 1, True), (204, 1, False),
                                 (302, 1, True), (304, 1, False), (400, 1, False)):
            def app(env, start_response):
                env["wsgi.input"].read(read)
                start_response(f"{code} Test", [("content-LENGTH", "0")])
                return []

            with self.subTest(code=code, read=read):
                wire = self.serve(app, b"Content-Length: 1\r\n", b"a")
                self.assertEqual(wire.lower().count(b"content-length:"), 1)
                self.assertIn(b"Connection: keep-alive" if keep else b"Connection: close", wire)

    def test_buffered_flush_counts_bytes_and_never_replays_a_failed_send(self):
        writes = []

        def send(data):
            writes.append(bytes(data))
            if len(writes) == 1:
                raise OSError("closed")

        writer = gui._AnswerWriter(SimpleNamespace(sendall=send))
        writer._buffering = True
        self.assertEqual(writer.write(memoryview(b"abcd").cast("H")), 4)
        with self.assertRaises(OSError):
            writer.flush_final()
        self.assertFalse(writer.sent)
        writer.write(b"next")
        writer.flush_final()
        self.assertEqual(writes, [b"abcd", b"next"])
        self.assertTrue(writer.sent)
