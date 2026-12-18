"""Caller deadlines must not wait for a record sink, even with a jammed writer."""

import threading
import unittest
from unittest import mock

from recursion_core.control.mcp.client import session
from recursion_core.control.mcp.client.tests.support import (
    HANG_GUARD_S, InThread, JamStub, Records, make_client, open_session,
)


class TimeoutRecordsTest(unittest.TestCase):
    def jammed(self, on_record):
        stub = JamStub()
        client = session.McpClient(stub.client_in, stub.client_out, on_record=on_record)
        self.addCleanup(stub.close)
        self.addCleanup(stub.end_output)
        self.addCleanup(client.close)
        open_session(self, client, stub)
        stub.jam(self, client, wait_writer=True)
        return client, stub

    def test_fast_records_are_delivered_and_idle_dispatchers_exit(self):
        records = Records()
        workers = []

        def on_record(record):
            workers.append(threading.current_thread())
            records(record)

        client, _stub = self.jammed(on_record)
        with mock.patch.object(session, "CALL_DEADLINE_S", 0.01):
            for count in (1, 2):
                with self.assertRaises(session.McpClientError) as caught:
                    client.call_tool("timeout")
                self.assertEqual(session.CALL_TIMEOUT, caught.exception.code)
                self.assertTrue(records.wait(session.CALL_TIMEOUT, count))
                workers[-1].join(HANG_GUARD_S)
                self.assertFalse(workers[-1].is_alive())
        client.close()
        self.assertEqual([4, 5], [record["request"] for record in records.all()])

    def test_initialize_timeout_does_not_wait_for_its_record(self):
        entered, release = threading.Event(), threading.Event()
        records = Records()
        workers = []

        def on_record(record):
            workers.append(threading.current_thread())
            entered.set()
            release.wait(HANG_GUARD_S)
            records(record)

        client, stub = make_client(self, on_record=on_record)
        self.addCleanup(release.set)
        with mock.patch.object(session, "INITIALIZE_DEADLINE_S", 0.05):
            opening = InThread(client.open)
            stub.expect(self, "initialize")
            self.assertTrue(entered.wait(HANG_GUARD_S))
            with self.assertRaises(session.McpSessionEnded) as caught:
                opening.get(timeout=1.0)
        self.assertEqual(session.SERVER_START_TIMEOUT, caught.exception.code)
        InThread(client.close).get(timeout=1.0)
        release.set()
        self.assertTrue(records.wait(session.SERVER_START_TIMEOUT))
        workers[0].join(HANG_GUARD_S)
        self.assertFalse(workers[0].is_alive())

    def test_caller_timeout_returns_before_blocked_record_and_close_does_not_wait(self):
        entered, release = threading.Event(), threading.Event()
        records = Records()
        callback_threads = []

        def on_record(record):
            callback_threads.append(threading.current_thread())
            entered.set()
            release.wait(HANG_GUARD_S)
            records(record)

        client, _stub = self.jammed(on_record)
        self.addCleanup(release.set)
        caller_threads = []

        def call():
            caller_threads.append(threading.current_thread())
            return client.call_tool("timeout")

        with mock.patch.object(session, "CALL_DEADLINE_S", 0.05):
            caller = InThread(call)
            self.assertTrue(entered.wait(HANG_GUARD_S))
            with self.assertRaises(session.McpClientError) as caught:
                caller.get(timeout=1.0)
        self.assertEqual(session.CALL_TIMEOUT, caught.exception.code)
        self.assertIsNot(caller_threads[0], callback_threads[0])
        self.assertEqual([], records.all())
        InThread(client.close).get(timeout=1.0)
        # The callback's gate is released only AFTER call_tool has returned its timeout.
        release.set()
        self.assertTrue(records.wait(session.CALL_TIMEOUT))
        callback_threads[0].join(HANG_GUARD_S)
        self.assertFalse(callback_threads[0].is_alive())
        self.assertEqual([{"record": session.CALL_TIMEOUT, "request": 4}], records.all())

    def test_queued_timeout_records_drain_in_order_after_cutoff(self):
        entered, release = threading.Event(), threading.Event()
        records = Records()
        workers = []

        def on_record(record):
            workers.append(threading.current_thread())
            entered.set()
            release.wait(HANG_GUARD_S)
            records(record)

        client, _stub = self.jammed(on_record)
        self.addCleanup(release.set)
        with mock.patch.object(session, "CALL_DEADLINE_S", 0.01):
            for _ in range(3):
                caller = InThread(lambda: client.call_tool("timeout"))
                with self.assertRaises(session.McpClientError) as caught:
                    caller.get(timeout=1.0)
                self.assertEqual(session.CALL_TIMEOUT, caught.exception.code)
        self.assertTrue(entered.wait(HANG_GUARD_S))
        self.assertEqual(session.SERVER_CUT_OFF, client.ending)
        InThread(client.close).get(timeout=1.0)
        release.set()
        self.assertTrue(records.wait(session.SERVER_CUT_OFF))
        workers[0].join(HANG_GUARD_S)
        self.assertFalse(workers[0].is_alive())
        self.assertTrue(all(worker is workers[0] for worker in workers))
        self.assertEqual([
            {"record": session.CALL_TIMEOUT, "request": 4},
            {"record": session.CALL_TIMEOUT, "request": 5},
            {"record": session.CALL_TIMEOUT, "request": 6},
            {"record": session.SERVER_CUT_OFF, "breaches": 3},
        ], records.all())


if __name__ == "__main__":
    unittest.main()
