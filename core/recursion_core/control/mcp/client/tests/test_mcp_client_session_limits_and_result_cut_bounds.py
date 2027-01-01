"""What an outside server, a caller's own argument, or a thread that cannot start does to one client session.

Each test names a way the session went wrong before it was bounded:

* an answer the client could not read (nested deeper than the encoder measures, or any error while it was read)
  ended the reader's thread after the call had left the table, so its caller waited for ever, past its deadline;
* a NaN deadline was no deadline, ``True`` was one second, and a refused ``open`` left two threads behind;
* a negative byte or character limit kept all but the end of what it should have cut;
* a cut dropped every lone surrogate in the text it kept;
* a caller that changed a listed tool, or what ``open`` returned, changed what the client itself held;
* a callback that exited, or a thread that could not start, wedged the relisting or ended the session.

Every server here is the stub of ``support`` over pipes in the test's own process: no file, no folder, no process.
No test passes or fails by how fast a thread runs: ``WOKEN_S`` only bounds how long a hung caller is waited for.
"""

from __future__ import annotations

import io
import json
import math
import threading
import time
import unittest
from unittest import mock

from recursion_core.control.mcp.client import (
    BAD_ANSWER,
    CALL_DEADLINE_S,
    CALL_TIMEOUT,
    CLIENT_SHUT,
    MAX_SERVER_TEXT_CHARS,
    RESULT_CUT,
    SERVER_GONE,
    McpClient,
    McpClientError,
    McpSessionEnded,
    ToolList,
)
from recursion_core.control.mcp.client import _result_cut as cut
from recursion_core.control.mcp.client import session
from recursion_core.control.mcp.client.tests.support import (
    HANG_GUARD_S,
    InThread,
    Records,
    StubServer,
    make_client,
    open_session,
)

WOKEN_S = min(10.0, HANG_GUARD_S)
PING = {"jsonrpc": "2.0", "id": "p1", "method": "ping"}
PONG = {"jsonrpc": "2.0", "id": "p1", "result": {}}
LIST_CHANGED = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
PAD = "x" * (300 * 1024)  # past the size under which a result is known to fit without being measured
TOO_DEEP = 300_000  # deeper than any interpreter's encoder goes


class _Int(int):
    """An ``int`` that says it is within every limit."""

    def __lt__(self, other):
        return True

    def __gt__(self, other):
        return False


class _Float(float):
    pass


class _Str(str):
    pass


class _Dict(dict):
    pass


def _nested(depth: int) -> dict:
    value: dict = {}
    for _ in range(depth):
        value = {"a": value}
    return value


def _opened(test, **kwargs) -> tuple[McpClient, StubServer]:
    client, stub = make_client(test, **kwargs)
    open_session(test, client, stub)
    return client, stub


def _until_pong(test, stub) -> list:
    """Every line the server reads before the answer to one ``ping``: what the client wrote before it."""

    stub.send(PING)
    seen = []
    while True:
        message = stub.next()
        if message == PONG:
            return seen
        test.assertIsNotNone(message, "the client shut the server's input before the answer to ping")
        seen.append(message)


def _client_threads() -> set:
    return {thread for thread in threading.enumerate() if thread.name.startswith("mcp-client-")}


def _cannot_start(name: str):
    """While it is held, a thread of this name cannot be started, as on a host with no thread left."""

    start = threading.Thread.start

    def refuse(thread) -> None:
        if thread.name == name:
            raise RuntimeError("can't start new thread")
        start(thread)

    return mock.patch.object(threading.Thread, "start", refuse)


class ALimitIsAWholeNumber(unittest.TestCase):
    BAD = ((-1, ValueError), (-(10 ** 30), ValueError), (True, TypeError), (False, TypeError), (5.0, TypeError),
           (math.nan, TypeError), (math.inf, TypeError), (_Int(3), TypeError), ("3", TypeError))

    def test_a_byte_limit_that_cannot_bound_a_result_is_refused(self):
        for content in ("x" * 100, ["x" * 100], [{"type": "text", "text": "x" * 100}]):
            for limit, error in self.BAD:
                with self.subTest(content=type(content).__name__, limit=repr(limit)), self.assertRaises(error):
                    cut._cut_result({"content": content}, limit_bytes=limit)

    def test_a_character_limit_that_cannot_bound_an_excerpt_is_refused(self):
        for limit, error in self.BAD:
            with self.subTest(limit=repr(limit)), self.assertRaises(error):
                cut._server_text("x" * 1000, max_chars=limit)

    def test_control_zero_and_the_named_limits_are_taken(self):
        self.assertEqual("", cut._server_text("abc", max_chars=0))
        self.assertEqual("x" * MAX_SERVER_TEXT_CHARS, cut._server_text("x" * 1000))
        self.assertEqual({"content": "", "_meta": {RESULT_CUT: {"limit_bytes": 0, "text_bytes": 3}}},
                         cut._cut_result({"content": "abc"}, limit_bytes=0))
        self.assertIsNone(cut._cut_result({"content": "abc"}))

    def test_an_excerpt_is_the_text_itself_whatever_its_type_answers(self):
        class Grows(str):
            def __getitem__(self, _key):
                return "y" * 5000

        kept = cut._server_text(Grows("x" * 1000))
        self.assertEqual("x" * MAX_SERVER_TEXT_CHARS, kept)
        self.assertIs(str, type(kept))


class ACutKeepsWhatItKeepsAsSent(unittest.TestCase):
    TEXT = "a\ud800b\u00e9\udfff\U0001f601\ud83d-\u20acz"

    def test_a_cut_at_every_byte_keeps_the_longest_whole_start_of_the_text(self):
        sizes = [len(c.encode("utf-8", "surrogatepass")) for c in self.TEXT]
        for limit in range(1, sum(sizes)):
            whole = 0
            while sum(sizes[:whole + 1]) <= limit:
                whole += 1
            expected = self.TEXT[:whole]
            for shape, result, kept in (
                ("string", {"content": self.TEXT}, lambda r: r["content"]),
                ("bare item", {"content": [self.TEXT]}, lambda r: r["content"][0]),
                ("text", {"content": [{"text": self.TEXT}]}, lambda r: r["content"][0]["text"]),
                ("resource", {"content": [{"resource": {"text": self.TEXT}}]},
                 lambda r: r["content"][0]["resource"]["text"]),
            ):
                with self.subTest(shape=shape, limit=limit):
                    self.assertEqual(ascii(expected), ascii(kept(cut._cut_result(result, limit_bytes=limit))))


class APartTooDeepToMeasure(unittest.TestCase):
    def test_it_is_left_out_whole_and_named_and_the_text_is_kept(self):
        deep = _nested(TOO_DEEP)
        for part, result in (
            ("structuredContent", {"content": "ok", "structuredContent": deep}),
            ("annotations", {"content": [{"text": "ok", "annotations": deep}]}),
            ("annotations", {"content": [{"text": "ok", "resource": {"annotations": deep}}]}),
            ("_meta", {"content": "ok", "_meta": deep}),
            ("_meta", {"content": [{"text": "ok", "_meta": deep}, {"text": "", "_meta": 1}]}),
        ):
            with self.subTest(part=part):
                answer = cut._cut_result(result)
                self.assertEqual({RESULT_CUT: {"limit_bytes": 256 * 1024, "text_bytes": 2, "left_out": [part]}},
                                 answer["_meta"])
                self.assertNotIn("structuredContent", answer)
                self.assertLess(len(json.dumps(answer)), 200, "nothing of the deep part is left")

    def test_the_parts_after_it_still_have_the_budget_it_did_not_take(self):
        answer = cut._cut_result({"content": "ok", "structuredContent": _nested(TOO_DEEP), "_meta": {"k": 1}})
        self.assertEqual(1, answer["_meta"]["k"])
        self.assertEqual(["structuredContent"], answer["_meta"][RESULT_CUT]["left_out"])


class AnAnswerNeverLeavesItsCallerWaiting(unittest.TestCase):
    def _call(self, client, stub, result: dict | None = None):
        handle = client.begin_call("read")
        request = stub.expect(self, "tools/call")
        stub.answer(request, {"content": PAD, "_meta": {"k": 1}} if result is None else result)
        return InThread(handle.wait)

    def _still_works(self, client, stub) -> None:
        self.assertIsNone(client.ending)
        self.assertEqual({"content": "next"}, self._call(client, stub, {"content": "next"}).get(WOKEN_S))

    def test_a_line_of_any_depth_is_settled_or_dropped_and_the_session_goes_on(self):
        # Between two depths a free-threaded 3.14 decodes a line its encoder cannot measure; 6,500 and 40,000 are
        # inside that range on Windows and Linux. A line the decoder refuses is dropped: its call is in flight still.
        client, stub = _opened(self)
        for depth in (1_000, 6_500, 40_000, 150_000):
            with self.subTest(depth=depth):
                handle = client.begin_call("deep")
                request = stub.expect(self, "tools/call")
                stub.send_bytes(b'{"jsonrpc":"2.0","id":%d,"result":{"content":"%s","structuredContent":%s}}\n' % (
                    request["id"], b"x" * 40_000, b'{"a":' * depth + b"1" + b"}" * depth))
                self.assertEqual([], _until_pong(self, stub), "the reader went on past the line")
                if handle._pending.done.is_set():
                    self.assertEqual("x" * 40_000, handle.wait()["content"])
                else:
                    self.assertIn(request["id"], client._pending, "no longer in flight, and nobody told its caller")
                    handle.abandon()
                    stub.expect(self, "notifications/cancelled")
        self._still_works(client, stub)

    def test_a_part_the_encoder_refuses_is_left_out_of_the_answer(self):
        records = Records()
        client, stub = _opened(self, on_record=records)
        with mock.patch.object(cut, "_wire_size", side_effect=RecursionError):
            result = self._call(client, stub, {"content": PAD[:1024 * 200], "structuredContent": {"a": 1}}).get(WOKEN_S)
        mark = {"limit_bytes": 256 * 1024, "text_bytes": 200 * 1024, "left_out": ["structuredContent"]}
        self.assertEqual({"content": PAD[:1024 * 200], "_meta": {RESULT_CUT: mark}}, result)
        self.assertTrue(records.wait(RESULT_CUT))
        self.assertEqual([{"record": RESULT_CUT, **mark}], records.all())
        self._still_works(client, stub)

    def test_an_error_while_the_answer_is_read_is_a_bad_answer_and_the_session_goes_on(self):
        client, stub = _opened(self)
        for error in (MemoryError(), ValueError("no")):
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(cut, "_held", side_effect=error), self.assertRaises(McpClientError) as caught:
                    self._call(client, stub).get(WOKEN_S)
                self.assertEqual(BAD_ANSWER, caught.exception.code)
                self.assertNotIsInstance(caught.exception, McpSessionEnded)
                self._still_works(client, stub)

    def test_an_exit_while_the_answer_is_read_ends_the_session_and_still_wakes_the_caller(self):
        client, stub = _opened(self)
        with mock.patch.object(cut, "_held", side_effect=SystemExit), self.assertRaises(McpClientError) as caught:
            self._call(client, stub).get(WOKEN_S)
        self.assertEqual(BAD_ANSWER, caught.exception.code)
        self.assertIsNone(stub.next(), "the client shut the server's input")
        self.assertEqual(SERVER_GONE, client.ending)

    def test_an_abandonment_that_is_interrupted_still_wakes_another_thread_that_waits(self):
        client, stub = _opened(self)
        handle = client.begin_call("slow")
        stub.expect(self, "tools/call")
        waiting = InThread(handle.wait)
        with mock.patch.object(client, "_send", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            handle.abandon()
        with self.assertRaises(McpClientError) as caught:
            waiting.get(WOKEN_S)
        self.assertEqual(session.CALL_ABANDONED, caught.exception.code)


class ADeadlineIsANumber(unittest.TestCase):
    BAD = ((math.nan, ValueError), (True, TypeError), (_Int(3), TypeError), (_Float(3), TypeError), ("3", TypeError),
           (None, TypeError))

    def test_a_request_with_any_other_deadline_is_refused_and_nothing_is_sent(self):
        client, stub = _opened(self)
        for name, request in (("begin_call", lambda d: client.begin_call("x", deadline_s=d)),
                              ("call_tool", lambda d: client.call_tool("x", deadline_s=d)),
                              ("list_tools", lambda d: client.list_tools(deadline_s=d))):
            for deadline, error in self.BAD:
                with self.subTest(request=name, deadline=repr(deadline)):
                    with self.assertRaises(error):
                        InThread(lambda: request(deadline)).get(WOKEN_S)
                    self.assertEqual({}, client._pending)
                    self.assertEqual([], _until_pong(self, stub))

    def test_an_open_with_any_other_deadline_starts_no_thread_and_can_be_made_again(self):
        for deadline, error in self.BAD:
            with self.subTest(deadline=repr(deadline)):
                client, stub = make_client(self)
                before = _client_threads()
                with self.assertRaises(error):
                    InThread(lambda: client.open(deadline_s=deadline)).get(WOKEN_S)
                self.assertEqual(set(), _client_threads() - before)
                open_session(self, client, stub)
                self.assertIsNone(client.ending)

    def test_a_deadline_already_past_is_a_timeout_however_far_past(self):
        client, stub = _opened(self)
        for deadline in (0, -1, -0.5, -math.inf, -(10 ** 400)):
            for name, request in (("call_tool", lambda d: client.call_tool("x", deadline_s=d)),
                                  ("list_tools", lambda d: client.list_tools(deadline_s=d))):
                with self.subTest(request=name, deadline=repr(deadline)[:8]):
                    with self.assertRaises(McpClientError) as caught:
                        InThread(lambda: request(deadline)).get(WOKEN_S)
                    self.assertEqual(CALL_TIMEOUT, caught.exception.code)
        self.assertIsNone(client.ending, "a deadline the caller gave is not the server's breach")

    def test_control_a_deadline_past_the_limit_is_the_limit(self):
        client, stub = _opened(self)
        for deadline in (math.inf, 3600, 10 ** 400):
            with self.subTest(deadline=repr(deadline)[:8]):
                pending = client.begin_call("x", deadline_s=deadline)._pending
                self.assertLessEqual(pending.deadline, time.monotonic() + CALL_DEADLINE_S)
                self.assertTrue(pending.at_limit)
                stub.expect(self, "tools/call")


class ACallNamesAToolAndItsArguments(unittest.TestCase):
    def test_a_name_or_arguments_of_another_type_are_refused_and_nothing_is_sent(self):
        client, stub = _opened(self)
        for name, arguments in ((None, None), (5, None), (["x"], None), (b"x", None), (_Str("x"), None), ("x", []),
                                ("x", [1]), ("x", "abc"), ("x", ""), ("x", 0), ("x", False), ("x", _Dict(a=1))):
            with self.subTest(name=repr(name), arguments=repr(arguments)):
                with self.assertRaises(TypeError):
                    client.begin_call(name, arguments)
                self.assertEqual({}, client._pending)
                self.assertEqual([], _until_pong(self, stub))

    def test_control_a_name_and_arguments_go_out_as_given(self):
        client, stub = _opened(self)
        for arguments, sent in ((None, {}), ({}, {}), ({"a": "\ud800"}, {"a": "\ud800"})):
            client.begin_call("\udfff", arguments)
            params = stub.expect(self, "tools/call")["params"]
            self.assertEqual(("\udfff", sent), (params["name"], params["arguments"]))


class WhatTheClientHoldsIsItsOwn(unittest.TestCase):
    TOOL = {"name": "read", "inputSchema": {"type": "object", "required": ["path"]}}

    @staticmethod
    def _spoil(tools) -> None:
        tools[0]["name"] = "changed"
        tools[0]["inputSchema"]["required"].append("changed")

    def _listed(self, client, stub):
        listing = InThread(client.list_tools)
        stub.answer(stub.expect(self, "tools/list"), {"tools": [self.TOOL]})
        return listing.get(WOKEN_S)

    def test_a_caller_that_changes_a_listed_tool_changes_only_its_own_copy(self):
        client, stub = _opened(self)
        self._spoil(self._listed(client, stub))
        self.assertEqual([self.TOOL], client.tools)
        self._spoil(client.tools)
        self.assertEqual([self.TOOL], client.tools)

    def test_an_on_tools_that_changes_a_tool_changes_neither_the_callers_list_nor_the_clients(self):
        client, stub = _opened(self, on_tools=self._spoil)
        self.assertEqual([self.TOOL], self._listed(client, stub))
        self.assertEqual([self.TOOL], client.tools)

    def test_a_caller_that_changes_what_open_returned_changes_nothing_the_client_says_of_the_server(self):
        client, stub = make_client(self)
        result = open_session(self, client, stub, capabilities={"tools": {"listChanged": True}})
        result["capabilities"]["tools"]["listChanged"] = False
        result["serverInfo"]["name"] = "changed"
        self.assertEqual({"tools": {"listChanged": True}}, client.server_capabilities)
        self.assertEqual({"name": "stub", "version": "1"}, client.server_info)

    def test_control_a_copy_keeps_the_mark_and_is_made_at_any_depth(self):
        tools = ToolList([_nested(TOO_DEEP), {"mixed": [1, [None, {"a": []}], "\ud800", 1.5, True]}])
        tools.cut, tools.reason = "cut", "reason"
        copy = cut._marked_copy(tools)
        self.assertEqual(("cut", "reason", 2), (copy.cut, copy.reason, len(copy)))
        self.assertEqual(tools[1], copy[1])
        depth, value = 0, copy[0]
        while value:
            depth, value = depth + 1, value["a"]
        self.assertEqual(TOO_DEEP, depth)


class AListedToolIsAnObject(unittest.TestCase):
    def test_any_other_entry_is_a_bad_answer_and_the_last_list_stays(self):
        client, stub = _opened(self)
        for entry in (1, None, "read", ["read"], True):
            with self.subTest(entry=entry):
                listing = InThread(client.list_tools)
                stub.answer(stub.expect(self, "tools/list"), {"tools": [{"name": "a"}, entry]})
                with self.assertRaises(McpClientError) as caught:
                    listing.get(WOKEN_S)
                self.assertEqual(BAD_ANSWER, caught.exception.code)
                self.assertEqual([], client.tools)
        self.assertIsNone(client.ending)


class AThreadThatCannotStart(unittest.TestCase):
    def test_an_open_without_its_threads_ends_typed_and_leaves_none_behind(self):
        for name in ("mcp-client-write", "mcp-client-read"):
            with self.subTest(thread=name):
                client, stub = make_client(self)
                before = _client_threads()
                with _cannot_start(name), self.assertRaises(McpSessionEnded) as caught:
                    client.open()
                self.assertEqual((CLIENT_SHUT, CLIENT_SHUT), (caught.exception.code, client.ending))
                self.assertIsNone(stub.next(), "the client shut the server's input")
                for thread in _client_threads() - before:
                    thread.join(WOKEN_S)
                    self.assertFalse(thread.is_alive(), f"{thread.name} was left behind")

    def test_a_timeout_whose_record_has_no_thread_is_still_a_timeout_and_its_record_is_kept(self):
        for then in ("the next timeout", "close"):
            with self.subTest(delivered_by=then):
                records = Records()
                client, stub = _opened(self, on_record=records)
                with mock.patch.object(session, "CALL_DEADLINE_S", 0.05):
                    with _cannot_start("mcp-client-record"):
                        with self.assertRaises(McpClientError) as caught:
                            InThread(lambda: client.call_tool("slow")).get(WOKEN_S)
                        # The caller is woken before its record is handed over. The writer, whose timer this is,
                        # answers a ping only once it is past both: until then no thread may start.
                        _until_pong(self, stub)
                    self.assertEqual(CALL_TIMEOUT, caught.exception.code)
                    self.assertNotIsInstance(caught.exception, McpSessionEnded)
                    self.assertIsNone(client.ending, "one breach")
                    self.assertEqual([], records.all())
                    if then == "close":
                        client.close()
                    else:
                        with self.assertRaises(McpClientError):
                            InThread(lambda: client.call_tool("slow")).get(WOKEN_S)
                expected = 1 if then == "close" else 2
                self.assertTrue(records.wait(CALL_TIMEOUT, expected, WOKEN_S))
                self.assertEqual([2, 3][:expected], [record["request"] for record in records.all()])


class AnExitLeavesNothingWedged(unittest.TestCase):
    def test_an_on_tools_that_exits_leaves_the_next_change_notice_listed(self):
        handed = threading.Semaphore(0)

        def on_tools(_tools) -> None:
            handed.release()
            raise SystemExit

        client, stub = _opened(self, on_tools=on_tools)
        for number in range(3):
            with self.subTest(notice=number):
                stub.send(LIST_CHANGED)
                request = stub.next(WOKEN_S)
                self.assertEqual("tools/list", request["method"])
                stub.answer(request, {"tools": [{"name": f"t{number}"}]})
                self.assertTrue(handed.acquire(timeout=WOKEN_S))
                self.assertEqual([{"name": f"t{number}"}], client.tools)
                ends = time.monotonic() + WOKEN_S
                while client._relisting and time.monotonic() < ends:
                    time.sleep(0.005)
                self.assertFalse(client._relisting, "the exit left the relisting under way for ever")

    def test_an_interrupted_open_ends_the_session_and_shuts_the_servers_input(self):
        client, stub = make_client(self)
        with mock.patch.object(client, "_initialize", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                client.open()
        self.assertEqual(CLIENT_SHUT, client.ending)
        self.assertIsNone(stub.next(), "the client shut the server's input")

    def test_a_read_that_fails_ends_the_session_typed_and_is_not_raised_on_the_readers_thread(self):
        class Broken:
            def __init__(self, error: Exception) -> None:
                self._error = error

            def readline(self, _size: int = -1) -> bytes:
                raise self._error

        for error in (OSError("reset"), ValueError("I/O operation on closed file")):
            with self.subTest(error=type(error).__name__):
                died: list = []
                before = _client_threads()
                client = McpClient(Broken(error), io.BytesIO())
                self.addCleanup(client.close)
                with mock.patch.object(threading, "excepthook", lambda args: died.append(args.exc_type)):
                    with self.assertRaises(McpSessionEnded) as caught:
                        client.open()
                    for thread in _client_threads() - before:
                        thread.join(WOKEN_S)
                self.assertEqual((SERVER_GONE, SERVER_GONE), (caught.exception.code, client.ending))
                self.assertEqual([], died)


if __name__ == "__main__":
    unittest.main()
