"""MCP stdio uses NDJSON. Content-Length lines are input errors, never framing.
The daemon hop uses an unsigned four-byte length. Exercise both without sockets.
"""

from __future__ import annotations

import io
import json
import random
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from queue import Queue
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.control.mcp import client, framing, jsonrpc, server, stdio
from recursion_core.control.mcp.framing import Frame, FrameWriter, decode_line, decode_line_with_finite, read_frames
from recursion_core.control_transport import framing as binary
from recursion_core.control_transport.errors import FrameError

GUARD = 5
PING = b'{"jsonrpc":"2.0","method":"ping","id":7}'
PONG = {"jsonrpc": "2.0", "id": 7, "result": {}}


def partitions(data):
    """All single cuts plus reproducible multi-cut plans, including bytewise delivery."""
    yield "whole", [data]
    yield "bytes", [data[i:i + 1] for i in range(len(data))]
    for cut in range(1, len(data)):
        yield cut, [data[:cut], data[cut:]]
    rng = random.Random(238)
    for n in range(32):
        cuts = [0, *sorted(rng.sample(range(1, len(data)), rng.randint(2, 24))), len(data)]
        yield f"mixed-{n}", [data[a:b] for a, b in zip(cuts, cuts[1:])]


class Chunks:
    """Honor both the sender's cuts and the receiver's byte budget."""

    def __init__(self, pieces):
        self.pieces = iter(pieces)
        self.pending = b""
        self.eof = False
        self.consumed = 0

    def recv(self, size):
        if size <= 0 or self.eof:
            raise AssertionError("empty read request or read past EOF")
        if not self.pending:
            self.pending = next(self.pieces, b"")
        data, self.pending = self.pending[:size], self.pending[size:]
        self.consumed += len(data)
        self.eof = not data
        return data

    def read(self, fd, size):
        if fd != 17:
            raise AssertionError(fd)
        return self.recv(size)


def fd_reader(source):
    # Replace only stdio's module binding. Never patch process-wide os.read.
    return patch.object(stdio, "os", SimpleNamespace(read=source.read))


class LineContracts(unittest.TestCase):
    def check_lines(self, cases):
        data = b"".join(line for line, _ in cases)
        expected = [frame for _, frame in cases if frame is not None]
        for line, frame in cases:
            self.assertEqual(decode_line(line), frame)
            self.assertEqual(decode_line_with_finite(line), (frame, True))
        self.assertEqual(list(read_frames(io.BytesIO(data))), expected)
        for plan, pieces in partitions(data):
            source = Chunks(pieces)
            with self.subTest(plan=plan), fd_reader(source):
                reader = stdio.FdReader(17)
                self.assertEqual(list(read_frames(reader)), expected)
                self.assertEqual(reader.readline(), b"")
                self.assertTrue(source.eof)
                self.assertEqual(source.consumed, len(data))

    def test_fragmented_utf8_escapes_and_recovery(self):
        bad = Frame(error=framing.NOT_JSON)
        self.check_lines([
            (b" \r\n", None),
            (b'{"s":"\xe2\x82\xac\xf0\x9f\x90\x8d\\n\\u0000"}\r\n', Frame({"s": "\u20ac\U0001f40d\n\0"})),
            (b'{"s":"raw\x00nul"}\n', bad),
            (b'{"s":"\xc0\x80"}\n', Frame(error=framing.NOT_UTF8)),
            (b'{"s":"\xed\xa0\x80"}\n', Frame(error=framing.NOT_UTF8)),
            (b"{}{}\n", bad),
            (b"null\n", Frame(None)),
            (b"\n", None),
            (b'{"n":[-0.5,true,1e-2]}\n', Frame({"n": [-0.5, True, 0.01]})),
            (PING, Frame(json.loads(PING))),
        ])

    def test_length_headers_are_individually_refused_and_never_consume_a_body(self):
        bad = Frame(error=framing.NOT_JSON)
        header = b"Content-Length: %d\r\n" % len(PING)
        self.check_lines([
            (header, bad), (b"\r\n", None), (PING + b"\n", Frame(json.loads(PING))),
            (b"Content-Length: -1\r\n", bad),
            (b"Content-Length: 12x\r\n", bad),
            (b"Content-Length 12\r\n", bad),
            (b"Content-\x00Length: 12\r\n", bad),
            (b"Content-Length: \xff\r\n", Frame(error=framing.NOT_UTF8)),
            (header, bad), (header, bad), (b"\r\n", None),
            (header.rstrip() + PING + b"\n", bad),
            (PING + PING + b"\n", bad),
            (PING + b"\n", Frame(json.loads(PING))),
        ])

    def test_every_eof_cut_in_a_multibyte_message(self):
        body = b'{"s":"\xf0\x9f\x90\x8d"}'
        start = body.index(b"\xf0")
        for cut in range(len(body) + 1):
            expected = [Frame({})]
            if cut == len(body):
                expected.append(Frame({"s": "\U0001f40d"}))
            elif cut:
                error = framing.NOT_UTF8 if start < cut < start + 4 else framing.NOT_JSON
                expected.append(Frame(error=error))
            data = b"{}\n" + body[:cut]
            with self.subTest(cut=cut), fd_reader(Chunks([bytes([b]) for b in data])):
                self.assertEqual(list(read_frames(stdio.FdReader(17))), expected)

    def test_byte_limit_includes_crlf_and_drain_stops_at_the_first_lf(self):
        body = b'{"s":"\xc3\xa9"}'
        limit = len(body) + 2
        ok = Frame({"s": "\xe9"})
        over = Frame(error=framing.TOO_LARGE)
        for tail in (0, 1, 65535, 65536, 65537, 131073):
            pieces = [body, b"\r", b"\n" + body + b" \r\n", b"x" * (limit + 1 + tail),
                      b"\n" + body + b"\n", b" " * (limit + 1)]
            with self.subTest(tail=tail), fd_reader(Chunks(pieces)):
                frames = read_frames(stdio.FdReader(17), max_bytes=limit)
                self.assertEqual(list(frames), [ok, over, over, ok, over])

    def test_numeric_decoder_parity_and_finite_flag_reset(self):
        digits = framing.MAX_INT_DIGITS
        for prefix in (b"", b" " * (digits + 1)):
            for token, expected, finite in [
                (b"1e999", Frame([float("inf")]), False),
                (b"1.25e+3", Frame([1250.0]), True),
                (b"-1e999", Frame([float("-inf")]), False),
                (b"NaN", Frame(error=framing.NOT_JSON), True),
                (b"-Infinity", Frame(error=framing.NOT_JSON), True),
                (b"-" + b"9" * digits, Frame([1 - 10**digits]), True),
                (b"9" * (digits + 1), Frame(error=framing.NUMBER_TOO_LONG), True),
            ]:
                line = prefix + b"[" + token + b"]\n"
                with self.subTest(size=len(line), token=token[:10]):
                    self.assertEqual(decode_line(line), expected)
                    self.assertEqual(decode_line_with_finite(line), (expected, finite))

    def test_classification_keeps_id_types_and_distinguishes_missing_from_null(self):
        request = {"jsonrpc": "2.0", "method": "ping"}
        self.assertEqual(jsonrpc.classify(request), jsonrpc.Notification("ping", {}))
        for ident in (0, "0", "", -1, 2**70):
            line = framing.encode(dict(request, id=ident))
            self.assertEqual(jsonrpc.classify(decode_line(line).message), jsonrpc.Request(ident, "ping", {}))
        for ident in (None, False, True, 0.0, [], {}):
            invalid = jsonrpc.classify(dict(request, id=ident))
            self.assertIsInstance(invalid, jsonrpc.Invalid)
            self.assertEqual((invalid.id, invalid.code), (None, -32600))


def binary_readers(pieces):
    exact, buffered = Chunks(pieces), Chunks(pieces)
    yield False, exact, partial(binary.read_frame, exact)
    yield True, buffered, partial(binary.read_frame_buffered, buffered, bytearray())


class DaemonFrameContracts(unittest.TestCase):
    def test_same_objects_through_stdio_and_both_daemon_readers(self):
        messages = [json.loads(PING), {"id": "7", "result": {"text": "\0\n\u65e5\U0001f40d"}}, PONG]
        lines = b"".join(map(framing.encode, messages))
        self.assertTrue(lines.isascii())
        self.assertEqual(lines.count(b"\n"), len(messages))
        self.assertEqual([f.message for f in read_frames(io.BytesIO(lines))], messages)
        bodies = [json.dumps(m, ensure_ascii=False, separators=(",", ":")).encode("utf-8") for m in messages]
        wire = b"".join(len(body).to_bytes(4, "big") + body for body in bodies)
        self.assertEqual(b"".join(map(binary.encode_frame, messages)), wire)
        for plan, pieces in partitions(wire):
            for buffered, source, read in binary_readers(pieces):
                with self.subTest(plan=plan, buffered=buffered):
                    self.assertEqual([read() for _ in messages], messages)
                    self.assertIsNone(read())
                    self.assertTrue(source.eof)

    def test_every_header_and_body_cut_after_a_complete_frame(self):
        first = b"\0\0\0\x02{}"
        second = len(PING).to_bytes(4, "big") + PING
        for cut in range(len(second) + 1):
            for buffered, _, read in binary_readers([first + second[:cut]]):
                with self.subTest(cut=cut, buffered=buffered):
                    self.assertEqual(read(), {})
                    if 0 < cut < len(second):
                        with self.assertRaisesRegex(FrameError, "^frame_truncated$"):
                            read()
                    else:
                        if cut:
                            self.assertEqual(read(), json.loads(PING))
                        self.assertIsNone(read())

    def test_oversize_header_alone_rejects_before_body_read(self):
        for header in (b"\xff" * 4, (binary.MAX_FRAME_BYTES + 1).to_bytes(4, "big")):
            for cut in range(1, 5):
                pieces = [header[:cut], header[cut:] + b"{}"]
                for buffered, source, read in binary_readers(pieces):
                    with self.subTest(header=header, cut=cut, buffered=buffered):
                        with self.assertRaisesRegex(FrameError, "^frame_too_large$"):
                            read()
                        if cut == 4 or not buffered:
                            self.assertEqual(source.consumed, 4)

    def test_invalid_bodies_after_fragmented_length(self):
        for body in (b"", b'{"a":1,"a":2}', b'{"s":"\0"}', b'{"s":"\xff"}', b"{}{}", b'{"n":1e999}'):
            header = len(body).to_bytes(4, "big")
            for buffered, _, read in binary_readers([header[:1], header[1:] + body]):
                with self.subTest(body=body, buffered=buffered):
                    with self.assertRaisesRegex(FrameError, "^frame_not_json$"):
                        read()

    def test_mcp_preflight_counts_utf8_and_grant_before_forwarding(self):
        from recursion_core.control.mcp import socket_check

        sent = []
        sink = SimpleNamespace(call=lambda method, params: sent.append((method, params)) or {"code": "ok"})
        api = socket_check.CheckedSocketAPI("fake", socket_api=sink, caller_grant="grant")
        template = b'{"op":"control","method":"x","params":{"s":""},"caller_grant":"grant"}'
        text = "\u00e9" + "a" * (binary.MAX_FRAME_BYTES - len(template) - 2)
        with patch.object(socket_check, "check_path", return_value=None):
            self.assertEqual(api.call("x", {"s": text}), {"code": "ok"})
            refused = api.call("x", {"s": text + "a"})
        self.assertEqual(sent, [("x", {"s": text})])
        self.assertIs(refused["delivered"], False)
        self.assertEqual(refused["detail"], "request:frame_too_large")


class ServerContracts(unittest.TestCase):
    def test_wire_errors_preserve_order_recover_and_echo_only_readable_ids(self):
        at_limit = PING.ljust(framing.MAX_LINE_BYTES - 1) + b"\n"
        pieces = [
            b"Content-Length: -1\r\n\r\n", at_limit, b" " + at_limit,
            b'{"id":"\xff"}\n{"id":"\0"}\n', b"9" * (framing.MAX_INT_DIGITS + 1) + b"\n",
            b'{"jsonrpc":"2.0","method":"ping"}\n{"jsonrpc":"2.0","id":7,"result":{}}\n',
            PING.replace(b"7", b"true") + b"\n" + PING.replace(b"7", b"7.0") + b"\n",
            PING[:-1] + b',"params":[]}\n', PING.replace(b"7", b'"7"') + b"\n", PING[:-1],
        ]
        output, log = io.BytesIO(), []
        with fd_reader(Chunks(pieces)):
            status = server.serve(None, stdio.FdReader(17), output, log=log.append, max_diagnostic_drain_s=None)
        self.assertEqual(status, 0)
        self.assertEqual(log[-1], {"event": "end_of_input", "stdout_broken": False})
        wire = output.getvalue()
        self.assertTrue(wire.isascii())
        self.assertTrue(wire.endswith(b"\n"))
        replies = [json.loads(line) for line in wire[:-1].split(b"\n")]
        self.assertEqual([(r["id"], r.get("error", {}).get("code")) for r in replies], [
            (None, -32700), (7, None), (None, -32600), (None, -32700), (None, -32700),
            (None, -32600), (None, -32600), (None, -32600), (7, -32602), ("7", None), (None, -32700),
        ])
        self.assertEqual(replies[1], PONG)
        self.assertEqual(replies[-2], dict(PONG, id="7"))
        self.assertIn("not UTF-8", replies[3]["error"]["message"])
        self.assertIn("not JSON", replies[4]["error"]["message"])

    def test_output_failure_discards_queued_replies_after_short_write(self):
        writes, events = [], []
        queued = threading.Event()

        class Input(io.BytesIO):
            def readline(self, limit):
                line = super().readline(limit)
                if not line:
                    queued.set()
                return line

        def write(fd, data):
            writes.append((fd, bytes(data)))
            if len(writes) == 1:
                if not queued.wait(GUARD):
                    raise TimeoutError()
                return 3
            raise BrokenPipeError()

        with patch.object(stdio, "os", SimpleNamespace(write=write)):
            status = server.serve(None, Input((PING + b"\n") * 8), stdio.FdWriter(18),
                                  log=events.append, max_diagnostic_drain_s=None)
        line = framing.encode(PONG)
        self.assertEqual(status, 0)
        self.assertEqual(writes, [(18, line), (18, line[3:])])
        self.assertEqual(events[-1], {"event": "output_failed", "stdout_broken": True})

    def test_read_exception_is_propagated_to_the_serving_thread(self):
        # serve currently re-raises before closing its queues. Retain and close
        # the real queues here so this fault leaves no background workers.
        failure = OSError("read failed")
        source = io.BytesIO()
        with (
            patch.object(source, "readline", side_effect=failure),
            patch.object(server, "DiagnosticQueue", self.capture(server.DiagnosticQueue)),
            patch.object(server, "ReplyQueue", self.capture(server.ReplyQueue)),
            self.assertRaises(OSError) as raised,
        ):
            server.serve(None, source, io.BytesIO())
        self.assertIs(raised.exception, failure)

    def capture(self, factory):
        def build(*args, **kwargs):
            queue = factory(*args, **kwargs)
            self.addCleanup(queue.close)
            return queue
        return build


class Peer:
    """Two in-memory byte streams. A reply can arrive only after the request flush."""

    def __init__(self):
        self.incoming = Queue()
        self.flushed = Queue()
        self.partial = bytearray()
        self.closed = threading.Event()
        self.fail = False
        self.closes = 0
        self.records = []

    def read(self, fd, size):
        self.reader = threading.current_thread()
        piece = self.incoming.get(timeout=GUARD)
        if len(piece) > size:
            raise AssertionError("oversized test fragment")
        return piece

    def write(self, data):
        if self.fail and self.partial:
            raise BrokenPipeError()
        self.partial.extend(data[:3])
        return min(len(data), 3)

    def flush(self):
        line = bytes(self.partial)
        self.partial.clear()
        self.flushed.put(line)
        message = json.loads(line)
        if message.get("method") == "initialize":
            answer = jsonrpc.result(message["id"], {"protocolVersion": client.LEGACY_PROTOCOL})
            for byte in framing.encode(answer):
                self.incoming.put(bytes([byte]))

    def take(self):
        return json.loads(self.flushed.get(timeout=GUARD))

    def close(self):
        self.writer = threading.current_thread()
        self.closes += 1
        self.closed.set()


class ClientContracts(unittest.TestCase):
    def setUp(self):
        peer = self.peer = Peer()
        self.enterContext(fd_reader(peer))
        self.session = client.McpClient(stdio.FdReader(17), peer, on_record=peer.records.append)
        self.addCleanup(self.shutdown)
        result = self.session.open(deadline_s=GUARD)
        self.assertEqual(result, {"protocolVersion": client.LEGACY_PROTOCOL})
        self.assertEqual(peer.take()["method"], "initialize")
        self.assertEqual(peer.take(), {"jsonrpc": "2.0", "method": "notifications/initialized"})

    def shutdown(self):
        self.session.close()
        self.peer.incoming.put(b"")
        self.assertTrue(self.peer.closed.wait(GUARD))
        for worker in (self.peer.writer, self.peer.reader):
            worker.join(GUARD)
            self.assertFalse(worker.is_alive())
        self.assertEqual(self.peer.closes, 1)

    def call(self, name):
        call = self.session.begin_call(name, deadline_s=GUARD)
        request = self.peer.take()
        self.assertEqual(request["method"], "tools/call")
        self.assertEqual(request["params"]["name"], name)
        return call, request["id"]

    def assert_ended(self, call, code):
        with self.assertRaises(client.McpSessionEnded) as raised:
            call.wait()
        self.assertEqual(raised.exception.code, code)
        self.assertEqual(self.session.ending, code)

    def test_out_of_order_replies_bad_numbers_and_fragmented_unterminated_eof(self):
        first, a = self.call("first")
        second, b = self.call("second")
        third, c = self.call("third")
        self.assertEqual(len({a, b, c}), 3)
        self.peer.incoming.put(b'Content-Length: 5\r\n\r\n\xff\n"\0"\n')
        self.peer.incoming.put(b'{"jsonrpc":"2.0","id":%d,"result":{"n":[1e999]}}\n' % b)
        self.peer.incoming.put(b'{"jsonrpc":"2.0","id":%d,"result":{"content":"\xe2' % a)
        self.peer.incoming.put(b'\x82\xac"}}')
        self.peer.incoming.put(b"")
        self.assertEqual(first.wait(), {"content": "\u20ac"})
        with self.assertRaises(client.McpClientError) as raised:
            second.wait()
        self.assertEqual(raised.exception.code, client.BAD_ANSWER)
        self.assert_ended(third, client.SERVER_GONE)

    def test_truncated_response_never_completes_a_call(self):
        call, ident = self.call("truncated")
        self.peer.incoming.put(b'{"jsonrpc":"2.0","id":%d,"result":{}' % ident)
        self.peer.incoming.put(b"")
        self.assert_ended(call, client.SERVER_GONE)

    def test_client_stops_at_limit_plus_one_without_draining(self):
        call, _ = self.call("waiting")
        limit = client.MAX_MESSAGE_BYTES
        for data in (PING.ljust(limit - 1) + b"\n", PING.ljust(limit + 1)):
            for pos in range(0, len(data), 65536):
                self.peer.incoming.put(data[pos:pos + 65536])
            if len(data) == limit:
                self.assertEqual(self.peer.take(), PONG)
        self.peer.incoming.put(b"unread tail\n")
        self.assert_ended(call, client.MESSAGE_TOO_LARGE)
        self.peer.reader.join(GUARD)
        self.assertFalse(self.peer.reader.is_alive())
        self.assertEqual(self.peer.incoming.get_nowait(), b"unread tail\n")
        self.assertEqual(self.peer.records, [{"record": client.MESSAGE_TOO_LARGE, "limit_bytes": limit}])

    def test_partial_write_failure_ends_both_calls_and_closes_output(self):
        first, _ = self.call("pending")
        self.peer.fail = True
        second = self.session.begin_call("failing", deadline_s=GUARD)
        for call in (first, second):
            self.assert_ended(call, client.OUTPUT_FAILED)
        self.assertTrue(self.peer.closed.wait(GUARD))
        self.assertEqual(self.peer.partial, b'{"i')
        self.assertTrue(self.peer.flushed.empty())
        with self.assertRaises(client.McpSessionEnded):
            self.session.begin_call("late")


class WriterContracts(unittest.TestCase):
    def test_zero_progress_at_fd_layer_retries_identical_suffix(self):
        # FdWriter currently loops on zero. Cap the injected stall with an
        # exception so the outer FrameWriter can observe the failure.
        attempts, callbacks = [], []

        def write(fd, data):
            attempts.append(bytes(data))
            if len(attempts) == 1:
                return 2
            if len(attempts) < 4:
                return 0
            raise BrokenPipeError()

        with patch.object(stdio, "os", SimpleNamespace(write=write)):
            writer = FrameWriter(stdio.FdWriter(18), lambda: callbacks.append(writer.broken))
            self.assertFalse(writer.write(PONG))
            self.assertFalse(writer.write(PONG))
        line = framing.encode(PONG)
        self.assertEqual(attempts, [line] + [line[2:]] * 3)
        self.assertEqual(callbacks, [True])

    def test_failure_after_partial_progress_is_terminal_even_under_contention(self):
        for fault in (0, -1, None, "flush"):
            with self.subTest(fault=fault):
                start = threading.Barrier(4, timeout=GUARD)
                writes, flushes, callbacks = [], [], []

                def write(data):
                    writes.append(bytes(data))
                    if len(writes) == 1:
                        return 1
                    if len(writes) > 2:
                        raise AssertionError("retried failed stream")
                    return len(data) if fault == "flush" else fault

                def flush():
                    flushes.append(True)
                    raise OSError("flush")

                stream = SimpleNamespace(write=write, flush=flush)
                writer = FrameWriter(stream, lambda: callbacks.append(writer.broken))

                def send(n):
                    start.wait()
                    return writer.write_encoded(framing.encode({"n": n}))

                with ThreadPoolExecutor(4) as pool:
                    self.assertEqual(list(pool.map(send, range(4))), [False] * 4)
                self.assertEqual(callbacks, [True])
                self.assertEqual(flushes, [True] if fault == "flush" else [])
                self.assertIn(writes[0], [framing.encode({"n": n}) for n in range(4)])
                self.assertEqual(writes[1:], [writes[0][1:]])

    def test_concurrent_decoders_and_mixed_writers_preserve_each_flush_boundary(self):
        start = threading.Barrier(6, timeout=GUARD)
        partial, lines = bytearray(), []

        def write(data):
            if not partial:
                time.sleep(0)  # yield inside the write while other producers contend
            partial.extend(data[:3])
            return min(len(data), 3)

        def flush():
            lines.append(bytes(partial))
            partial.clear()

        writer = FrameWriter(SimpleNamespace(write=write, flush=flush))

        def exchange(n):
            messages = [{"stream": n, "index": i, "text": "\u2603\n\0"} for i in range(32)]
            stream = io.BytesIO(b"".join(json.dumps(m).encode("ascii") + b"\n" for m in messages))
            start.wait()
            for i, frame in enumerate(read_frames(stream)):
                finite = (n + i) % 2 == 0
                number = b"1.5" if finite else b"1e999"
                check = b"[" + b",".join([number] * 64) + b"]"
                self.assertEqual(decode_line_with_finite(check), (decode_line(check), finite))
                self.assertEqual(frame, Frame(messages[i]))
                if i % 2:
                    self.assertTrue(writer.write(frame.message))
                else:
                    self.assertTrue(writer.write_encoded(framing.encode(frame.message)))
            return messages

        with ThreadPoolExecutor(6) as pool:
            expected = list(pool.map(exchange, range(6)))
        self.assertFalse(writer.broken)
        self.assertFalse(partial)
        self.assertEqual(len(lines), 6 * 32)
        for line in lines:
            self.assertEqual(line, framing.encode(json.loads(line)))
        decoded = list(map(json.loads, lines))
        for n, messages in enumerate(expected):
            self.assertEqual([m for m in decoded if m["stream"] == n], messages)


if __name__ == "__main__":
    unittest.main()
