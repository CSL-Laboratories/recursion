"""Fragment boundaries, read-ahead and event ordering in the local streaming client."""

import io
import threading
import unittest
from types import MappingProxyType
from unittest.mock import call, patch

from recursion_core.routes.engines import local_uds as uds


class _Socket:
    def __init__(self, wire, width):
        self.stream = io.BytesIO(wire)
        self.width = width
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)

    def recv(self, size):
        return self.stream.read(min(size, self.width))


def _reader(wire, width=16384, limits=uds.DEFAULT_LIMITS):
    return uds._BoundedSocketReader(_Socket(wire, width), limits, lambda: 0.0, None, None)


class FramingTests(unittest.TestCase):
    def test_fragmented_lines_count_cr_before_stripping_and_stop_on_overflow(self):
        pieces = [b"x" * 31] * 2048 + [b"\r", b"\r\n\nz\r"]
        cap = 31 * 2048 + 2
        self.assertEqual(list(uds._iter_lines(iter(pieces), cap)),
                         [(b"x" * (cap - 2), True), (b"", True), (b"z", False)])
        with self.assertRaisesRegex(uds.StreamLimitExceeded, "^stream line exceeded limit$"):
            next(uds._iter_lines(iter(pieces), cap - 1))
        source = iter([b"ok\nab", b"cd", b"unread"])
        lines = uds._iter_lines(source, 3)
        self.assertEqual(next(lines), (b"ok", True))
        with self.assertRaises(uds.StreamLimitExceeded):
            next(lines)
        self.assertEqual(next(source), b"unread")

    def test_split_delimiters_chunk_extensions_trailers_and_next_response(self):
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX: a\r\nx: b\r\n\r\n"
        chunks = b"3;v=9\r\nab\n\r\n1\r\nc\r\n2\r\nd\n\r\n0\r\nX-End: yes\r\n\r\n"
        following = b"HTTP/1.0 201 OK\r\nContent-Length: 2, 2\r\n\r\nok"
        for width in (*range(1, 35), 16384):
            with self.subTest(width=width):
                reader = _reader(head + chunks + following, width)
                status, headers = reader.read_headers()
                self.assertEqual((status, headers["x"]), (200, "a, b"))
                self.assertEqual(list(uds._iter_lines(reader.iter_body_chunks(headers), 2)),
                                 [(b"ab", True), (b"cd", True)])
                self.assertTrue(reader.body_complete)
                self.assertFalse(reader.eof)
                if width == 16384:
                    self.assertTrue(reader.has_leftover_bytes)
                status, headers = reader.read_headers()
                self.assertEqual((reader.http_version, status), ("HTTP/1.0", 201))
                self.assertEqual(b"".join(reader.iter_body_chunks(headers)), b"ok")
                self.assertFalse(reader.has_leftover_bytes)

    def test_partial_header_terminator_already_over_limit(self):
        head = b"HTTP/1.1 200 OK\r\nX: " + b"a" * 4096
        wire = head + b"\r\n\r\n"
        limits = uds.StreamLimits(max_header_bytes=len(head))
        self.assertEqual(_reader(wire, len(head), limits).read_headers()[0], 200)
        for extra in (1, 2, 3):
            with self.assertRaisesRegex(uds.StreamLimitExceeded, "^http response headers exceeded limit$"):
                _reader(wire, len(head) + extra, limits).read_headers()

    def test_cancel_and_deadline_between_partial_reads(self):
        for cancel in (False, True):
            cancelled = threading.Event()
            sock = _Socket(b"abcdef", 3)
            now = iter([0.98, 1.0])
            reader = uds._BoundedSocketReader(sock, uds.DEFAULT_LIMITS, now.__next__, cancelled, 1.0)
            self.assertTrue(reader._fill())
            self.assertEqual(reader.read_exact(1), b"a")
            if cancel:
                cancelled.set()
            kind = uds.StreamCancelled if cancel else uds.StreamTimeout
            with self.assertRaisesRegex(kind, "during read$"):
                reader.read_exact(3)
            self.assertEqual(reader.read_exact(2), b"bc")
            self.assertEqual(sock.stream.tell(), 3)
            self.assertEqual(len(sock.timeouts), 1)
            self.assertAlmostEqual(sock.timeouts[0], 0.02)


class EventTests(unittest.TestCase):
    def events(self, body, *, sse=True, width=16384, limit=1024, cancel=None):
        limits = uds.StreamLimits(max_line_bytes=limit)
        reader = _reader(body, width, limits)
        headers = {"content-length": str(len(body))}
        client = uds.LocalUdsClient(broker=object(), limits=limits)
        return client._parse_event_stream(reader, headers, is_sse=sse, cancel_event=cancel)

    def test_multiline_and_single_line_frames_parse_once_in_order(self):
        body = (b": hello\r\nevent: next\r\ndata:\r\ndata: {\"delta\":\r\nid: 5\r\n"
                b'data: {"text":"\xc3\xa9"}}\r\n\r\ndata: {"done_reason":"length"}\n\ndata: [DONE]\n\n')
        for width in (1, 9, 16384):
            with self.subTest(width=width), patch.object(uds, "strict_json", wraps=uds.strict_json) as parse:
                self.assertEqual(list(self.events(body, width=width)), [
                    uds.StreamChunk("text_delta", text="\xe9"), uds.StreamChunk("done", finish_reason="length")])
                self.assertEqual(parse.call_args_list, [call('\n{"delta":\n{"text":"\xe9"}}'), call('{"done_reason":"length"}')])

    def test_empty_data_and_multiline_limits(self):
        for body, message in ((b"data:\n", "truncated_stream"), (b"data:\n\n", "stream frame is not valid json"),
                              (b"data:\nwrong\n", "malformed sse stream line")):
            with self.assertRaisesRegex(uds.StreamProtocolError, "^" + message + "$"):
                list(self.events(body, sse=False))
        body = b'data: {"done":\ndata: true,\ndata: "x":"\xc3\xa9\xc3\xa9"}\n\n'
        cap = len('{"done":\ntrue,\n"x":"\xe9\xe9"}\n')
        self.assertEqual(list(self.events(body, limit=cap)), [uds.StreamChunk("done", finish_reason="stop")])
        with self.assertRaisesRegex(uds.StreamLimitExceeded, "^sse event exceeded limit$"):
            list(self.events(body, limit=cap - 1))

    def test_buffered_ndjson_cancellation_precedes_bad_utf8(self):
        cancel = threading.Event()
        frames = self.events(b'{"message":{"content":"first"}}\n\xff\n', sse=False, cancel=cancel)
        self.assertEqual(next(frames), uds.StreamChunk("text_delta", text="first"))
        cancel.set()
        with self.assertRaisesRegex(uds.StreamCancelled, "^stream cancelled$"):
            next(frames)

    def test_tool_indices_finish_precedence_and_usage_fallbacks(self):
        tool = MappingProxyType({"index": True, "id": "t", "function": {"name": "read", "arguments": "{"}})
        first = {"delta": {"content": "a", "tool_calls": [None, tool]}, "message": {"content": "b"},
                 "finish_reason": "tool_calls"}
        event = {"choices": [MappingProxyType(first)], "finish_reason": "other", "delta": {"stop_reason": "x"},
                 "usage": {"prompt_tokens": False, "input_tokens": 4, "prompt_tokens_details": {"cached_tokens": 2}}}
        self.assertEqual(uds._chunks_from_event_object(event), ([
            uds.StreamChunk("text_delta", text="a"),
            uds.StreamChunk("tool_call_delta", tool_call=uds.ToolCallDelta(1, "t", "read", "{")),
            uds.StreamChunk("text_delta", text="b"),
            uds.StreamChunk("usage", usage={"input_tokens": 4, "cache_read_tokens": 2}),
        ], "tool_calls", True))


if __name__ == "__main__":
    unittest.main()
