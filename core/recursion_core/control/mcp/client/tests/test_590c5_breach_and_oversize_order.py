"""Enforcement comes before a caller's callback, and a change notice sent during open is not lost.

(A) The third listing cut by pages counts its breach and ends the session ``SERVER_CUT_OFF`` before ``on_tools``
runs: while that ``on_tools`` blocks, ``ending`` is set and no further ``tools/call`` reaches the server; on_tools
still runs before the listing's records.
(B) A line over ``MAX_MESSAGE_BYTES`` ends the session ``MESSAGE_TOO_LARGE`` before its record is handed to
``on_record``: while that ``on_record`` blocks, ``ending`` is set, a waiting call is answered, and no further
``tools/call`` reaches the server.
(C) A ``notifications/tools/list_changed`` the server sends once it read ``notifications/initialized``, before
``open`` has returned, is listed once ``open`` has finished (it was refused ``SESSION_NOT_OPEN`` and dropped).
(D) A listing cut by pages on a change notice keeps its reason on what ``on_tools`` got and on ``tools``.
"""

from __future__ import annotations

import queue
import threading
import time
import unittest
from unittest import mock

from recursion_core.control.mcp.client import session
from recursion_core.control.mcp.client.tests.support import (
    HANG_GUARD_S,
    SHORT,
    InThread,
    Records,
    make_client,
    open_session,
)

LIST_CHANGED = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}


def _no_call_reaches(test, stub) -> None:
    """Nothing but the end of the server's input comes after this point (a ``tools/call`` would)."""

    try:
        message = stub.next(timeout=SHORT)
    except queue.Empty:
        return
    test.assertIsNone(message, f"a message reached the server after the ending: {message}")


def _paged_listing(test, client, stub, number: int):
    """One listing cut at two pages (MAX_LIST_PAGES is 2 in these tests); its own cursors."""

    listing = InThread(client.list_tools)
    for page in (1, 2):
        request = stub.expect(test, "tools/list")
        stub.answer(request, {"tools": [{"name": f"t{number}-{page}"}], "nextCursor": f"c{number}-{page}"})
    return listing


class ListingBreachBeforeOnTools(unittest.TestCase):
    def test_the_third_page_cut_listing_ends_the_session_before_on_tools_runs(self):
        records = Records()
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        handed: list = []
        order: list = []

        def on_tools(tools):
            handed.append(tools)
            order.append("on_tools")
            if len(handed) == 3:
                entered.set()
                release.wait(HANG_GUARD_S)

        def on_record(record):
            order.append(record["record"])
            records(record)

        client, stub = make_client(self, on_tools=on_tools, on_record=on_record)
        open_session(self, client, stub)
        with mock.patch.object(session, "MAX_LIST_PAGES", 2):
            for number in (1, 2):
                tools = _paged_listing(self, client, stub, number).get()
                self.assertEqual(session.LIST_CUT_PAGES, tools.reason)
            self.assertIsNone(client.ending, "two breaches")
            third = _paged_listing(self, client, stub, 3)
            self.assertTrue(entered.wait(HANG_GUARD_S))
            self.assertEqual(session.SERVER_CUT_OFF, client.ending, "ended while on_tools still runs")
            with self.assertRaises(session.McpSessionEnded) as caught:
                client.begin_call("after")
            self.assertEqual(session.SERVER_CUT_OFF, caught.exception.code)
            _no_call_reaches(self, stub)
            release.set()
            self.assertEqual(session.LIST_CUT_PAGES, third.get().reason)
        self.assertTrue(records.wait(session.SERVER_CUT_OFF))
        self.assertEqual(session.LIST_CUT_PAGES, handed[2].reason)
        self.assertEqual(["on_tools", session.TOOL_LIST_CUT] * 3 + [session.SERVER_CUT_OFF], order,
                         "on_tools still comes before the listing's records")


class OversizeEndsBeforeOnRecord(unittest.TestCase):
    def test_a_line_over_the_bound_ends_the_session_before_its_record_is_handed_over(self):
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def on_record(record):
            if record.get("record") == session.MESSAGE_TOO_LARGE:
                entered.set()
                release.wait(HANG_GUARD_S)

        client, stub = make_client(self, on_record=on_record)
        open_session(self, client, stub)
        waiting = client.begin_call("slow")
        self.assertEqual("slow", stub.expect(self, "tools/call")["params"]["name"])
        with mock.patch.object(session, "MAX_MESSAGE_BYTES", 1024):
            stub.send_bytes(b"[" + b" " * 2048 + b"]\n")
            self.assertTrue(entered.wait(HANG_GUARD_S))
            self.assertEqual(session.MESSAGE_TOO_LARGE, client.ending, "ended while on_record still runs")
        with self.assertRaises(session.McpSessionEnded) as caught:
            waiting.wait()
        self.assertEqual(session.MESSAGE_TOO_LARGE, caught.exception.code)
        with self.assertRaises(session.McpSessionEnded):
            client.begin_call("after")
        _no_call_reaches(self, stub)
        release.set()


class ChangeNoticeDuringOpen(unittest.TestCase):
    def test_a_change_notice_sent_after_initialized_before_open_returns_is_listed(self):
        client, stub = make_client(self)
        sent = client._send
        settled = threading.Event()

        def send(message, *args, **kwargs):
            result = sent(message, *args, **kwargs)
            if message.get("method") == "notifications/initialized":
                # The server read initialized and at once says its tools changed, before open has returned.
                client._receive(dict(LIST_CHANGED))
                deadline = time.monotonic() + HANG_GUARD_S
                while client._relisting and time.monotonic() < deadline:  # a refused listing has settled
                    time.sleep(0.01)
                settled.set()
            return result

        client._send = send
        open_session(self, client, stub, capabilities={"tools": {"listChanged": True}})
        self.assertTrue(settled.is_set())
        request = stub.expect(self, "tools/list")
        stub.answer(request, {"tools": [{"name": "changed"}]})
        deadline = time.monotonic() + HANG_GUARD_S
        while list(client.tools) != [{"name": "changed"}] and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual([{"name": "changed"}], list(client.tools))

    def test_a_change_notice_before_the_initialize_answer_is_still_ignored(self):
        client, stub = make_client(self)
        opening = InThread(client.open)
        request = stub.expect(self, "initialize")
        stub.send(LIST_CHANGED)  # read before the answer (one reader, in order): no protocol yet, nothing to list
        stub.answer(request, {"protocolVersion": session.LEGACY_PROTOCOL, "capabilities": {"tools": {}},
                              "serverInfo": {"name": "stub", "version": "1"}})
        stub.expect(self, "notifications/initialized")
        opening.get()
        try:
            message = stub.next(timeout=SHORT)
        except queue.Empty:
            message = None
        self.assertIsNone(message, "no listing for a notice sent before the protocol was agreed")


class CutRefreshKeepsItsReason(unittest.TestCase):
    def test_a_page_cut_refresh_says_so_on_what_on_tools_got_and_on_tools(self):
        got: list = []
        handed = threading.Event()

        def on_tools(tools):
            got.append(tools)
            handed.set()

        client, stub = make_client(self, on_tools=on_tools)
        open_session(self, client, stub, capabilities={"tools": {"listChanged": True}})
        with mock.patch.object(session, "MAX_LIST_PAGES", 2):
            stub.send(LIST_CHANGED)
            for page in (1, 2):
                request = stub.expect(self, "tools/list")
                stub.answer(request, {"tools": [{"name": f"p{page}"}], "nextCursor": f"r{page}"})
            self.assertTrue(handed.wait(HANG_GUARD_S))
        self.assertEqual((session.TOOL_LIST_CUT, session.LIST_CUT_PAGES), (got[0].cut, got[0].reason))
        self.assertEqual((session.TOOL_LIST_CUT, session.LIST_CUT_PAGES), (client.tools.cut, client.tools.reason))



class ExactMaxToolsPaginationStop(unittest.TestCase):
    def test_exact_max_tools_with_next_cursor_stops_after_one_request_and_marks_cut(self):
        records = Records()
        client, stub = make_client(self, on_record=records)
        open_session(self, client, stub)
        listing = InThread(lambda: client.list_tools(deadline_s=2.0))
        first = stub.expect(self, "tools/list")
        stub.answer(first, {
            "tools": [{"name": f"t{i}"} for i in range(session.MAX_TOOLS)],
            "nextCursor": "page-2",
        })
        extra = None
        try:
            extra = stub.next(timeout=SHORT)
        except queue.Empty:
            pass
        if extra is not None and extra.get("method") == "tools/list":
            stub.answer(extra, {"tools": [{"name": "overflow"}]})
        tools = listing.get()
        self.assertIsNone(extra, f"sent an extra tools/list after reaching MAX_TOOLS: {extra}")
        self.assertEqual(session.MAX_TOOLS, len(tools))
        self.assertEqual(session.TOOL_LIST_CUT, tools.cut)
        self.assertEqual(session.TOOL_LIST_CUT, client.tools.cut)
        self.assertTrue(records.wait(session.TOOL_LIST_CUT))
        self.assertEqual(
            [{"record": session.TOOL_LIST_CUT, "limit": session.MAX_TOOLS, "listed": session.MAX_TOOLS}],
            records.named(session.TOOL_LIST_CUT),
        )

    def test_exact_max_tools_without_next_cursor_stays_whole_and_uncut(self):
        records = Records()
        client, stub = make_client(self, on_record=records)
        open_session(self, client, stub)
        listing = InThread(client.list_tools)
        first = stub.expect(self, "tools/list")
        stub.answer(first, {"tools": [{"name": f"t{i}"} for i in range(session.MAX_TOOLS)]})
        tools = listing.get()
        self.assertEqual(session.MAX_TOOLS, len(tools))
        self.assertIsNone(tools.cut)
        self.assertIsNone(client.tools.cut)
        self.assertEqual([], records.named(session.TOOL_LIST_CUT))


if __name__ == "__main__":
    unittest.main()
