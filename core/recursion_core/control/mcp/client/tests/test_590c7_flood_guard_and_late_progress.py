"""Two review threads of #590 held by tests of their own.

(A) A flood the test writes to the client is held to the hang guard (``support.send_all``): when the client has
stopped reading, the write that fills the pipe no longer holds the test for ever; the test fails at the guard and
the sending thread ends (PRRT_kwDOTuH3ps65W08K).

(B) A progress report read for a call whose deadline has passed, while the writer (the session's timer) is held
inside a write, ends that call ``CALL_TIMEOUT`` on its own: the call is settled before any reply is sent, so the
reader's progress path, not a late answer, is what ended it (PRRT_kwDOTuH3ps65x1we).

Every server here is the stub of ``support`` over pipes in the test's own process: no file, no folder, no process.
"""

from __future__ import annotations

import time
import unittest

from recursion_core.control.mcp.client import CALL_TIMEOUT, McpClient, McpClientError, McpSessionEnded
from recursion_core.control.mcp.client.tests.support import (
    HANG_GUARD_S,
    SHORT,
    InThread,
    JamStub,
    Records,
    StubServer,
    make_client,
    open_session,
    send_all,
)

MIB = 1024 * 1024
GUARD_S = 0.5  # the guard given to send_all below; a correct run never waits for it


def _until(test, condition, message: str, timeout: float = HANG_GUARD_S) -> None:
    ends = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > ends:
            test.fail(message)
        time.sleep(0.005)


class FloodHeldToTheHangGuard(unittest.TestCase):
    def test_a_client_that_reads_takes_every_message(self):
        client, stub = make_client(self)
        open_session(self, client, stub)
        send_all(self, stub, ({"jsonrpc": "2.0", "id": f"p{number}", "method": "ping"} for number in range(3)))
        self.assertEqual(["p0", "p1", "p2"], [stub.next()["id"] for _ in range(3)])

    def test_a_client_that_stopped_reading_fails_at_the_guard_and_the_sender_ends(self):
        stub = StubServer()  # nobody reads the client's end: the pipe fills and the next write blocks
        self.addCleanup(stub.close)
        line = {"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "x" * 1024}}
        started = time.monotonic()
        with self.assertRaises(AssertionError) as caught:
            send_all(self, stub, (line for _ in range(4 * 1024)), guard_s=GUARD_S)  # 4 MiB, far past any pipe
        took = time.monotonic() - started
        self.assertIn("hang guard", str(caught.exception))
        self.assertGreaterEqual(took, GUARD_S)
        self.assertLess(took, HANG_GUARD_S, "the guard, not the pipe, ended the wait")
        self.assertTrue(stub.client_in.closed, "the client's end was shut so the blocked write fails")
        # The sender has left its write: the stream's own lock is free, so shutting it does not wait.
        shut = InThread(lambda: _shut_quietly(stub))
        self.assertTrue(shut.finished(HANG_GUARD_S), "the sending thread still holds the stream")


def _shut_quietly(stub: StubServer) -> None:
    try:
        stub.end_output()
    except OSError:  # its buffer held the rest of the failed write: flushing it into a shut pipe fails
        pass


class LateProgressEndsTheCallOnItsOwn(unittest.TestCase):
    def test_a_late_report_settles_the_call_before_any_reply_is_sent(self):
        records, seen = Records(), []
        stub = JamStub()
        client = McpClient(stub.client_in, stub.client_out, on_record=records)
        self.addCleanup(stub.close)
        self.addCleanup(stub.end_output)
        self.addCleanup(client.close)
        open_session(self, client, stub)
        handle = client.begin_call("slow", on_progress=seen.append, deadline_s=HANG_GUARD_S)
        request = stub.expect(self, "tools/call")
        stub.jam(self, client, blob_bytes=MIB, wait_writer=True)  # the writer, the session's timer, is held
        pending = handle._pending
        with client._cond:
            self.assertIn(request["id"], client._pending, "the held timer did not end it")
            pending.deadline = time.monotonic() - SHORT
        stub.send({"jsonrpc": "2.0", "method": "notifications/progress",
                   "params": {"progressToken": request["params"]["_meta"]["progressToken"], "progress": 1}})
        # No reply has been sent: only the reader's progress path can end the call now.
        _until(self, lambda: pending.done.is_set(), "the late report did not end the call")
        with client._cond:
            self.assertNotIn(request["id"], client._pending)
        with self.assertRaises(McpClientError) as caught:
            InThread(handle.wait).get(timeout=2.0)
        self.assertEqual(CALL_TIMEOUT, caught.exception.code)
        self.assertNotIsInstance(caught.exception, McpSessionEnded)
        self.assertEqual([], seen, "a report for a call already over is not handed to its callback")
        stub.answer(request, {"content": [{"type": "text", "text": "late"}]})  # dropped: the call is over
        with self.assertRaises(McpClientError) as again:
            InThread(handle.wait).get(timeout=2.0)
        self.assertEqual(CALL_TIMEOUT, again.exception.code, "the late answer was taken")
        self.assertEqual([], records.named(CALL_TIMEOUT), "a shorter deadline the caller asked for is not counted")
        self.assertIsNone(client.ending)


if __name__ == "__main__":
    unittest.main()
