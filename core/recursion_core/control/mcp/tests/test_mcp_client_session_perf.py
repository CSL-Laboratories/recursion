"""MCP client dispatch, wire bytes and frame lifetime without wall-clock thresholds."""

import gc
import io
import weakref
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.control.mcp.client import session


class _Message(dict):
    """A weak-referenceable decoded message."""


class SessionDispatch(unittest.TestCase):
    def setUp(self):
        self.records = []
        self.client = session.McpClient(io.BytesIO(), io.BytesIO(), on_record=self.records.append)
        self.client._open = True
        self.addCleanup(self.client.close)

    def take(self):
        with self.client._cond:
            self.assertTrue(self.client._outbox)
            due, entry = self.client._next_job()
            self.assertEqual(due, [])
            return entry

    def test_one_encoding_before_mutation_and_exact_id_routing(self):
        progress = []
        args = {"s": "\u00e9\n"}
        with patch.object(session, "encode", wraps=session.encode) as encode:
            call = self.client.begin_call("echo", args, on_progress=progress.append)
            args.clear()
            reply = {"jsonrpc": "2.0", "id": 1, "result": {"content": "ok"}}
            self.client._receive(reply)
            self.assertFalse(call._pending.done.is_set())
            self.assertEqual(self.take()[2], (
                b'{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"progressToken":1},'
                b'"arguments":{"s":"\\u00e9\\n"},"name":"echo"}}\n'))
            encode.assert_called_once()
        for token in (True, 1.0, "1", [], None, 1, 1):
            self.client._receive({"jsonrpc": "2.0", "method": "notifications/progress",
                                  "params": {"progressToken": token, "progress": 4}})
            if type(token) is not int:
                self.client._receive({**reply, "id": token})
                self.assertFalse(call._pending.done.is_set())
        self.client._receive(reply)
        self.assertEqual(call.wait(), {"content": "ok"})
        self.assertEqual(progress, [{"progressToken": 1, "progress": 4}])
        self.assertIs(type(progress[0]["progressToken"]), int)

    def test_request_and_invalid_envelopes_cannot_settle_a_call(self):
        call = self.client.begin_call("echo")
        self.take()
        reply = {"jsonrpc": "2.0", "id": 1, "result": {}}
        for extra, code in (({"jsonrpc": 2}, -32600), ({"method": None}, -32600),
                            ({"method": "ping", "params": []}, -32602),
                            ({"method": "notifications/progress"}, -32601)):
            self.client._receive({**reply, **extra})
            answer = self.take()[0]
            self.assertEqual((answer["id"], answer["error"]["code"]), (1, code))
        self.client._receive({**reply, "method": "ping"})
        self.assertEqual(self.take()[0], reply)
        self.assertFalse(call._pending.done.is_set())
        self.client._receive({**reply, "error": {"code": -32000, "message": "refused"}})
        with self.assertRaises(session.McpServerError) as exc:
            call.wait()
        self.assertEqual(exc.exception.detail, "refused")

    def test_classifier_override_sees_both_common_envelopes(self):
        classified = session.jsonrpc.Request("x", "ping", {})
        with patch.object(session.jsonrpc, "classify", return_value=classified) as classify:
            self.client._receive({"jsonrpc": "2.0", "id": 1, "result": {}})
            self.client._receive({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            self.assertEqual(classify.call_count, 2)
        self.assertEqual([entry[2] for entry in self.client._outbox],
                         [b'{"id":"x","jsonrpc":"2.0","result":{}}\n'] * 2)

    def test_ping_id_and_params_refusal_order(self):
        ping = {"jsonrpc": "2.0", "method": "ping"}
        self.client._receive(ping)
        self.assertFalse(self.client._outbox)
        for invalid in (True, 0.0, None, []):
            self.client._receive({**ping, "id": invalid, "params": None})
            answer = self.take()[0]
            self.assertIsNone(answer["id"])
            self.assertEqual(answer["error"]["code"], -32600)
        self.client._receive({**ping, "id": "ok", "params": {}})
        self.assertEqual(self.take()[0], {"jsonrpc": "2.0", "id": "ok", "result": {}})

    def test_nonfinite_and_finite_replies_at_deadline_cancel_only_once(self):
        clock = SimpleNamespace(monotonic=lambda: 100)
        with patch.object(session, "time", clock):
            calls = [self.client.begin_call("echo", deadline_s=2) for _ in range(3)]
            for _ in calls:
                self.take()
            self.client._in = io.BytesIO(
                b'{"jsonrpc":"2.0","id":1,"result":{"x":1e999}}\n'
                b'{"jsonrpc":"2.0","id":2,"result":{}}\n'
                b'{"jsonrpc":"2.0","id":3,"result":{"x":1e999}}\n'
                b'{"jsonrpc":"2.0","id":3,"result":{}}\n')
            calls[0]._pending.deadline += 1
            clock.monotonic = lambda: 102
            self.client._read_loop()
        self.assertEqual([c._pending.failure.code for c in calls],
                         [session.BAD_ANSWER, session.CALL_TIMEOUT, session.CALL_TIMEOUT])
        self.assertEqual([entry[0] for entry in self.client._outbox], [
            {"jsonrpc": "2.0", "method": "notifications/cancelled",
             "params": {"requestId": i, "reason": session.CALL_TIMEOUT}} for i in (2, 3)])

    def test_truncated_listing_still_validates_the_tail_and_counts_the_whole_page(self):
        page = [{"name": str(i)} for i in range(4096)]
        response = SimpleNamespace(wait=lambda: {"tools": page})
        with patch.object(session, "MAX_TOOLS", 2), patch.object(self.client, "_request", return_value=response):
            self.assertEqual(self.client.list_tools(), [{"name": "0"}, {"name": "1"}])
            self.assertEqual(self.records, [{"record": session.TOOL_LIST_CUT, "limit": 2, "listed": 4096}])
            page[-1] = None
            with self.assertRaises(session.McpClientError) as exc:
                self.client.list_tools()
            self.assertEqual(exc.exception.code, session.BAD_ANSWER)

    def test_reader_releases_input_buffer_before_waiting_for_another_line(self):
        class Line(bytearray):
            pass

        refs, observed = [], []

        def readline(limit):
            if refs:
                gc.collect()
                observed.append(refs[-1]() is None)
            if len(refs) == 2:
                return b""
            line = Line(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
            refs.append(weakref.ref(line))
            return line

        self.client._in = SimpleNamespace(readline=readline)
        self.client._read_loop()
        self.assertEqual(observed, [True, True])
        self.assertEqual(len(self.client._outbox), 2)

    def test_writer_holds_no_message_while_idle(self):
        message = _Message(jsonrpc="2.0", method="notifications/initialized")
        ref = weakref.ref(message)
        self.client._send(message)
        del message
        observed = []

        def idle(timeout):
            gc.collect()
            observed.append(ref() is None)
            self.client._end(session.CLIENT_SHUT)

        with patch.object(self.client._cond, "wait", idle):
            self.client._write_loop()
        self.assertEqual(observed, [True])

    def test_write_only_views_short_suffixes_and_flushes_complete_frames(self):
        payload = b"x" * 65536 + b"\n"
        for first, second, success in ((len(payload), None, True), (3, len(payload) - 3, True),
                                       (3, 0, False), (3, None, False), (3, -1, False)):
            writes, flushes = [], []
            counts = iter((first, second))

            def write(part):
                writes.append(part)
                return next(counts)

            with patch.object(self.client, "_out", SimpleNamespace(write=write, flush=lambda: flushes.append(1))):
                self.assertIs(self.client._write(payload), success)
            self.assertIs(writes[0], payload)
            self.assertEqual(len(flushes), int(success))
            if first < len(payload):
                self.assertIs(writes[1].obj, payload)
                self.assertEqual(writes[1], payload[first:])
