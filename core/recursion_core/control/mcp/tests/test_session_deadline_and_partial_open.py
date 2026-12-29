"""Regression tests for decoupled MCP client deadlines, scheduling, and partial open rollback."""

from __future__ import annotations

import contextvars, gc, io, json, sys, threading, unittest, weakref
from unittest import mock

from recursion_core.control.mcp.client import (
    CALL_TIMEOUT, CLIENT_SHUT, OUTPUT_FAILED, SERVER_CUT_OFF,
    McpClient, McpClientError, McpSessionEnded, _result_cut, session,
)
from recursion_core.control.mcp.client.tests.support import HANG_GUARD_S, InThread, StubServer, open_session


class _ControlledClock:
    """Thread-safe virtual monotonic clock so deadline tests never depend on wall-clock scheduling."""

    def __init__(self, start: float = 1000.0) -> None:
        self._lock, self._now = threading.Lock(), float(start)

    def monotonic(self) -> float:
        with self._lock:
            return self._now

    def advance(self, delta: float, client: McpClient | None = None) -> float:
        with self._lock:
            self._now += float(delta)
            now = self._now
        if client is not None:
            with client._cond:
                client._cond.notify_all()
        return now


class _BlockingOutStream:
    """Output stream wrapper supporting single-write blocking, controlled write failure, and overlap tracking."""

    def __init__(self, inner) -> None:
        self._inner = inner
        self._block_next = self._fail_blocked = self._in_write = self.write_close_overlap = False
        self._lock = threading.Lock()
        self.write_entered, self.release_write = threading.Event(), threading.Event()
        self.release_write.set()
        self.written_lines: list[bytes] = []
        self.close_count = 0

    def arm_block_next(self, *, fail_on_release: bool = False) -> None:
        with self._lock:
            self._block_next, self._fail_blocked = True, fail_on_release
        self.write_entered.clear()
        self.release_write.clear()

    def release(self) -> None:
        self.release_write.set()

    def write(self, data) -> int:
        raw = bytes(data)
        should_block = fail_after = False
        with self._lock:
            if self.close_count > 0:
                self.write_close_overlap = True
            self._in_write = True
            if self._block_next:
                should_block, fail_after = True, self._fail_blocked
                self._block_next = self._fail_blocked = False
        try:
            if should_block:
                self.write_entered.set()
                self.release_write.wait(timeout=HANG_GUARD_S)
                if fail_after:
                    return 0
            with self._lock:
                if self.close_count > 0:
                    self.write_close_overlap = True
                self.written_lines.append(raw)
            return self._inner.write(raw)
        finally:
            with self._lock:
                self._in_write = False

    def flush(self) -> None:
        self._inner.flush()

    def close(self) -> None:
        with self._lock:
            if self._in_write:
                self.write_close_overlap = True
            self.close_count += 1
        self.release_write.set()
        self._inner.close()


class _BlockingInStream:
    """Input stream whose readline blocks until EOF is signaled, recording whether readline was ever entered."""

    def __init__(self, first: bytes = b"") -> None:
        self.read_entered, self._eof, self._first = threading.Event(), threading.Event(), first

    def signal_eof(self) -> None:
        self._eof.set()

    def readline(self, _limit: int = -1) -> bytes:
        if self._first:
            line, self._first = self._first, b""
            return line
        self.read_entered.set()
        self._eof.wait(timeout=HANG_GUARD_S)
        return b""


class _CountingOutStream(io.BytesIO):
    def __init__(self) -> None:
        super().__init__()
        self.close_calls, self.closed_event = 0, threading.Event()

    def close(self) -> None:
        self.close_calls += 1
        super().close()
        self.closed_event.set()


class _CustomBaseException(BaseException):
    pass


class DecoupledDeadlineTests(unittest.TestCase):
    def _open_with_clock(self, *, on_record=None):
        clock = _ControlledClock()
        self.enterContext(mock.patch.object(session, "time", clock))
        self.enterContext(mock.patch.object(_result_cut, "time", clock))
        stub = StubServer()
        out = _BlockingOutStream(stub.client_out)
        client = McpClient(stub.client_in, out, **({} if on_record is None else {"on_record": on_record}))
        for fn in (stub.close, stub.end_output, client.close, out.release):
            self.addCleanup(fn)
        open_session(self, client, stub)
        return client, stub, out, clock

    def _assert_err(self, call, code: str, *, ended: bool = False) -> None:
        self.assertTrue(call._pending.done.wait(timeout=HANG_GUARD_S))
        with self.assertRaises(McpSessionEnded if ended else McpClientError) as caught:
            call.wait()
        self.assertEqual(code, caught.exception.code)
        if not ended:
            self.assertNotIsInstance(caught.exception, McpSessionEnded)

    def _barrier_call(self, client: McpClient, stub: StubServer, name: str = "wire_barrier", text: str = "ok") -> None:
        call = client.begin_call(name, deadline_s=60.0)
        req = stub.expect(self, "tools/call")
        self.assertEqual(req["params"]["name"], name)
        stub.answer(req, {"content": [{"type": "text", "text": text}]})
        self.assertEqual(call.wait()["content"][0]["text"], text)

    def test_blocked_writer_expires_queued_unsent_request_without_transmitting(self) -> None:
        client, stub, out, clock = self._open_with_clock()
        out.arm_block_next()
        first = client.begin_call("slow_write", deadline_s=60.0)
        self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))
        second = client.begin_call("fast_timeout", {"marker": "must_never_be_written"}, deadline_s=5.0)
        self.assertFalse(second._pending.done.is_set())

        clock.advance(5.0, client)
        self._assert_err(second, CALL_TIMEOUT)
        with client._cond:
            self.assertNotIn(second._id, client._pending)
            self.assertIn(first._id, client._pending)
            self.assertFalse(any(entry[3] == second._id for entry in client._outbox))

        out.release()
        req1 = stub.expect(self, "tools/call")
        self.assertEqual(req1["params"]["name"], "slow_write")
        stub.answer(req1, {"content": [{"type": "text", "text": "ok"}]})
        self.assertEqual(first.wait()["content"][0]["text"], "ok")
        self._barrier_call(client, stub, text="barrier")

        raw_written = b"".join(out.written_lines)
        self.assertNotIn(b"fast_timeout", raw_written)
        self.assertNotIn(b"must_never_be_written", raw_written)
        for line in raw_written.splitlines():
            msg = json.loads(line)
            if msg.get("method") == "notifications/cancelled":
                self.assertNotEqual(msg["params"].get("requestId"), second._id)

        dt = client._deadline_thread
        assert dt is not None
        client.close()
        self.assertFalse(dt.is_alive())

    def test_blocked_writer_expires_inflight_async_request_deterministically(self) -> None:
        client, stub, out, clock = self._open_with_clock()
        inflight = client.begin_call("already_sent", deadline_s=5.0)
        sent_req = stub.expect(self, "tools/call")
        self.assertEqual(sent_req["params"]["name"], "already_sent")

        out.arm_block_next()
        client.begin_call("blocking_second", deadline_s=60.0)
        self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))
        self.assertFalse(inflight._pending.done.is_set())

        clock.advance(5.0, client)
        self._assert_err(inflight, CALL_TIMEOUT)

        out.release()
        self.assertEqual(stub.expect(self, "tools/call")["params"]["name"], "blocking_second")
        cancel = stub.expect(self, "notifications/cancelled")
        self.assertEqual(cancel["params"], {"requestId": sent_req["id"], "reason": CALL_TIMEOUT})
        dt = client._deadline_thread
        assert dt is not None
        client.close()
        self.assertFalse(dt.is_alive())

    def test_deferred_writing_request_stays_pending_until_unblock_then_expires_once(self) -> None:
        client, stub, out, clock = self._open_with_clock()
        out.arm_block_next()
        blocked = client.begin_call("overdue_while_writing", deadline_s=5.0)
        self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))

        clock.advance(6.0, client)
        with client._cond:
            self.assertTrue(client._cond.wait_for(lambda: client._writing_deferred, timeout=HANG_GUARD_S))
            self.assertEqual(client._writing_id, blocked._id)
            self.assertIn(blocked._id, client._pending)
            self.assertFalse(blocked._pending.done.is_set())

        out.release()
        self._assert_err(blocked, CALL_TIMEOUT)
        req = stub.expect(self, "tools/call")
        self.assertEqual(req["params"]["name"], "overdue_while_writing")
        self.assertEqual(stub.expect(self, "notifications/cancelled")["params"], {"requestId": req["id"], "reason": CALL_TIMEOUT})
        client.close()
        self.assertIsNone(stub.next(), "unexpected duplicate frame or cancellation after close")

    def test_overdue_unsent_request_never_transmits_even_when_writer_races_watchdog(self) -> None:
        client, stub, out, _clock = self._open_with_clock()
        for label, bad_deadline in (("zero_deadline", 0.0), ("neg_deadline", -1.0)):
            self._assert_err(client.begin_call(label, {"secret": label}, deadline_s=bad_deadline), CALL_TIMEOUT)

        watchdog_popped, release_watchdog = threading.Event(), threading.Event()
        self.addCleanup(release_watchdog.set)
        real_time_out, paused_once = client._time_out, False

        def paused_time_out(request_id: int) -> bool:
            nonlocal paused_once
            if threading.current_thread() is client._deadline_thread and not paused_once:
                paused_once = True
                watchdog_popped.set()
                release_watchdog.wait(timeout=HANG_GUARD_S)
            return real_time_out(request_id)

        out.arm_block_next()
        blocker = client.begin_call("hold_writer", deadline_s=60.0)
        self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))

        with mock.patch.object(client, "_time_out", side_effect=paused_time_out):
            raced = client.begin_call("raced_unsent", {"marker": "raced_never_sent"}, deadline_s=5.0)
            _clock.advance(5.0, client)
            self.assertTrue(watchdog_popped.wait(timeout=HANG_GUARD_S))
            out.release()
            req_hold = stub.expect(self, "tools/call")
            self.assertEqual(req_hold["params"]["name"], "hold_writer")
            stub.answer(req_hold, {"content": [{"type": "text", "text": "held"}]})
            self.assertEqual(blocker.wait()["content"][0]["text"], "held")
            self.assertNotIn(b"raced_unsent", b"".join(out.written_lines))
            release_watchdog.set()
            self.assertTrue(raced._pending.done.wait(timeout=HANG_GUARD_S))

        self._assert_err(raced, CALL_TIMEOUT)
        self._barrier_call(client, stub)

        raw_written = b"".join(out.written_lines)
        for forbidden in (b"zero_deadline", b"neg_deadline", b"raced_unsent", b"raced_never_sent",
                          b"notifications/cancelled"):
            self.assertNotIn(forbidden, raw_written)
        with self.assertRaises(ValueError):
            client.begin_call("nan_deadline", deadline_s=float("nan"))

    def test_failed_write_on_deferred_overdue_request_settles_as_output_failed(self) -> None:
        client, _stub, out, clock = self._open_with_clock()

        out.arm_block_next(fail_on_release=True)
        blocked = client.begin_call("failing_write", deadline_s=5.0)
        self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))

        clock.advance(6.0, client)
        with client._cond:
            self.assertTrue(client._cond.wait_for(lambda: client._writing_deferred, timeout=HANG_GUARD_S))
            self.assertFalse(blocked._pending.done.is_set())

        out.release()
        self.assertTrue(blocked._pending.done.wait(timeout=HANG_GUARD_S))
        with self.assertRaises(McpSessionEnded) as caught:
            blocked.wait()
        self.assertEqual(OUTPUT_FAILED, caught.exception.code)
        self.assertEqual(OUTPUT_FAILED, client.ending)
        with client._cond:
            self.assertFalse(any(e[0].get("method") == "notifications/cancelled" for e in client._outbox))

    def test_deadline_worker_handles_record_start_failure_and_unexpected_exceptions(self) -> None:
        # Subtest A: record-dispatch RuntimeError must not kill watchdog or strand sibling overdue calls.
        client, _stub, out, clock = self._open_with_clock()
        out.arm_block_next()
        client.begin_call("hold_writer", deadline_s=60.0)
        self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))

        real_start = threading.Thread.start

        def fail_record_start(thread: threading.Thread) -> None:
            if thread.name == "mcp-client-record":
                raise RuntimeError("record_thread_exhausted")
            real_start(thread)

        with mock.patch.object(threading.Thread, "start", fail_record_start):
            first = client.begin_call("overdue_1", deadline_s=session.CALL_DEADLINE_S)
            second = client.begin_call("overdue_2", deadline_s=session.CALL_DEADLINE_S)
            clock.advance(session.CALL_DEADLINE_S + 1.0, client)
            self.assertTrue(first._pending.done.wait(timeout=HANG_GUARD_S))
            self.assertTrue(second._pending.done.wait(timeout=HANG_GUARD_S))

        for call in (first, second):
            with self.assertRaises(McpClientError) as caught:
                call.wait()
            self.assertEqual(CALL_TIMEOUT, caught.exception.code)
        self.assertIsNone(client.ending)
        self.assertIsNotNone(client._deadline_thread)
        assert client._deadline_thread is not None
        self.assertTrue(client._deadline_thread.is_alive())
        out.release()
        client.close()

        # Subtest B: unexpected exception in _deadline_loop ends session typed and settles remaining calls.
        client2, _stub2, out2, clock2 = self._open_with_clock()
        out2.arm_block_next()
        client2.begin_call("hold_writer_2", deadline_s=60.0)
        self.assertTrue(out2.write_entered.wait(timeout=HANG_GUARD_S))

        c1 = client2.begin_call("boom_1", deadline_s=5.0)
        c2 = client2.begin_call("boom_2", deadline_s=5.0)
        with mock.patch.object(client2, "_time_out", side_effect=RuntimeError("watchdog_boom")):
            clock2.advance(6.0, client2)
            self.assertTrue(c1._pending.done.wait(timeout=HANG_GUARD_S))
            self.assertTrue(c2._pending.done.wait(timeout=HANG_GUARD_S))

        self.assertEqual(CLIENT_SHUT, client2.ending)
        for call in (c1, c2):
            with self.assertRaises(McpSessionEnded) as caught:
                call.wait()
            self.assertEqual(CLIENT_SHUT, caught.exception.code)
        with self.assertRaises(McpSessionEnded):
            client2.begin_call("after_watchdog_death", deadline_s=5.0)
        out2.release()
        client2.close()

    def test_abandon_always_signals_done_even_if_send_raises_after_pop(self) -> None:
        client, stub, out, _clock = self._open_with_clock()
        call = client.begin_call("in_flight_fail_cancel", deadline_s=60.0)
        stub.expect(self, "tools/call")
        with mock.patch.object(client, "_send", side_effect=RuntimeError("cancel_send_failed")):
            with self.assertRaisesRegex(RuntimeError, "cancel_send_failed"):
                call.abandon()
        self.assertTrue(call._pending.done.is_set())

        out.arm_block_next()
        client.begin_call("hold_discard", deadline_s=60.0)
        self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))
        unsent = client.begin_call("discard_boom", deadline_s=60.0)
        with mock.patch.object(client._outbox, "discard", side_effect=MemoryError("discard_oom")):
            with self.assertRaises(MemoryError):
                unsent.abandon()
        self.assertTrue(unsent._pending.done.is_set())
        out.release()
        client.close()

        client2, _stub2, out2, clock2 = self._open_with_clock()
        out2.arm_block_next()
        client2.begin_call("hold_oom", deadline_s=60.0)
        self.assertTrue(out2.write_entered.wait(timeout=HANG_GUARD_S))
        c1, c2 = client2.begin_call("oom_1", deadline_s=5.0), client2.begin_call("oom_2", deadline_s=5.0)
        real_err = session.McpClientError
        def fail_wd_err(*a, **kw):
            if threading.current_thread() is client2._deadline_thread:
                raise MemoryError("error_alloc_oom")
            return real_err(*a, **kw)
        with mock.patch.object(session, "McpClientError", side_effect=fail_wd_err):
            clock2.advance(6.0, client2)
            self.assertTrue(c1._pending.done.wait(timeout=HANG_GUARD_S))
            self.assertTrue(c2._pending.done.wait(timeout=HANG_GUARD_S))
        self.assertEqual(client2.ending, CLIENT_SHUT)
        out2.release()
        client2.close()

    def test_writer_enforces_global_due_cutoff_before_transmitting_fourth_request(self) -> None:
        for pause_stage in ("before_next_due", "after_next_due"):
            with self.subTest(pause_stage=pause_stage):
                client, stub, out, clock = self._open_with_clock()
                pause_hit, release_wd = threading.Event(), threading.Event()
                self.addCleanup(release_wd.set)
                real_time_out = client._time_out
                if pause_stage == "before_next_due":
                    out.arm_block_next()
                    hold = client.begin_call("hold_park", deadline_s=60.0)
                    self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))
                    client.begin_call("warmup", deadline_s=1.0)
                    real_next_due = client._next_due

                    def park_next_due():
                        if not pause_hit.is_set():
                            pause_hit.set()
                            client._cond.release()
                            try:
                                release_wd.wait(timeout=HANG_GUARD_S)
                            finally:
                                client._cond.acquire()
                        return real_next_due()

                    with mock.patch.object(client, "_next_due", side_effect=park_next_due):
                        clock.advance(1.5, client)
                        self.assertTrue(pause_hit.wait(timeout=HANG_GUARD_S))
                        out.release()
                        hold_req = stub.expect(self, "tools/call")
                        self.assertEqual(hold_req["params"]["name"], "hold_park")
                        stub.answer(hold_req, {"content": [{"type": "text", "text": "ok"}]})
                        hold.wait()
                        overdue = [client.begin_call(f"od_{i}", deadline_s=session.CALL_DEADLINE_S) for i in range(3)]
                        for i in range(3):
                            self.assertEqual(stub.expect(self, "tools/call")["params"]["name"], f"od_{i}")
                        clock.advance(session.CALL_DEADLINE_S + 1.0, client)
                        try:
                            fourth = client.begin_call("must_not_send_fourth", deadline_s=60.0)
                            self._assert_err(fourth, SERVER_CUT_OFF, ended=True)
                        except McpSessionEnded as caught_sync:
                            self.assertEqual(SERVER_CUT_OFF, caught_sync.code)
                        release_wd.set()
                else:
                    overdue = [client.begin_call(f"od_{i}", deadline_s=session.CALL_DEADLINE_S) for i in range(3)]
                    for i in range(3):
                        self.assertEqual(stub.expect(self, "tools/call")["params"]["name"], f"od_{i}")
                    out.arm_block_next()
                    client.begin_call("hold_claim", deadline_s=60.0)
                    self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))
                    def park_before_settle(request_id: int) -> bool:
                        if threading.current_thread() is client._deadline_thread and not pause_hit.is_set():
                            pause_hit.set()
                            release_wd.wait(timeout=HANG_GUARD_S)
                        return real_time_out(request_id)
                    with mock.patch.object(client, "_time_out", side_effect=park_before_settle):
                        clock.advance(session.CALL_DEADLINE_S + 1.0, client)
                        self.assertTrue(pause_hit.wait(timeout=HANG_GUARD_S))
                        fourth = client.begin_call("must_not_send_fourth", deadline_s=60.0)
                        out.release()
                        self.assertEqual(stub.expect(self, "tools/call")["params"]["name"], "hold_claim")
                        self.assertNotIn(b"must_not_send_fourth", b"".join(out.written_lines))
                        release_wd.set()
                        self._assert_err(fourth, SERVER_CUT_OFF, ended=True)
                self.assertEqual(SERVER_CUT_OFF, client.ending)
                for call in overdue:
                    self._assert_err(call, CALL_TIMEOUT)
                client.close()
                self.assertNotIn(b"must_not_send_fourth", b"".join(out.written_lines))

    def test_deadline_wait_ready_exception_ends_session_instead_of_leaving_dead_watchdog(self) -> None:
        stub = StubServer()
        client = McpClient(stub.client_in, stub.client_out)
        self.addCleanup(stub.close)
        self.addCleanup(stub.end_output)
        self.addCleanup(client.close)
        real_wait_ready = client._startup.wait_ready
        def boom_on_deadline() -> bool:
            if threading.current_thread() is client._deadline_thread:
                raise RuntimeError("gate_wait_boom")
            return real_wait_ready()
        with mock.patch.object(client._startup, "wait_ready", side_effect=boom_on_deadline):
            with self.assertRaises(McpSessionEnded) as caught:
                client.open()
        self.assertEqual((CLIENT_SHUT, CLIENT_SHUT), (caught.exception.code, client.ending))

    @unittest.skipIf(sys.version_info < (3, 14), "Thread(context=...) requires Python 3.14+")
    def test_session_threads_do_not_retain_caller_contextvars_on_314(self) -> None:
        class _TokenObj:
            pass

        stub = StubServer()
        client = McpClient(stub.client_in, stub.client_out)
        self.addCleanup(stub.close)
        self.addCleanup(stub.end_output)
        self.addCleanup(client.close)

        def _handshake() -> None:
            req = stub.expect(self, "initialize")
            stub.answer(req, {"protocolVersion": "2026-07-28", "capabilities": {}})
            stub.expect(self, "notifications/initialized")

        responder = threading.Thread(target=_handshake, daemon=True)
        responder.start()

        var: contextvars.ContextVar[_TokenObj | None] = contextvars.ContextVar("mcp_session_ctx_test", default=None)
        obj = _TokenObj()
        ref = weakref.ref(obj)
        token = var.set(obj)
        try:
            client.open()
        finally:
            var.reset(token)
        responder.join(timeout=HANG_GUARD_S)
        del obj, token
        for _ in range(3):
            gc.collect()
        self.assertIsNone(ref(), "McpClient background threads retained initiating thread ContextVar object")
        deadline_thread = client._deadline_thread
        assert deadline_thread is not None
        self.assertTrue(deadline_thread.is_alive())
        client.close()
        self.assertFalse(deadline_thread.is_alive())

    def test_bulk_retirement_signals_all_callers_with_distinct_exceptions_under_drop_oom(self) -> None:
        client, stub, _out, _clock = self._open_with_clock()
        c1 = client.begin_call("bulk_1", deadline_s=60.0)
        c2 = client.begin_call("bulk_2", deadline_s=60.0)
        stub.expect(self, "tools/call")
        stub.expect(self, "tools/call")
        unsent = client.begin_call("bulk_3", deadline_s=60.0)
        with mock.patch.object(client._outbox, "drop_requests", side_effect=MemoryError("drop_oom")):
            with self.assertRaises(MemoryError):
                client._end(CLIENT_SHUT)
        seen: list[BaseException] = []
        for call in (c1, c2, unsent):
            self.assertTrue(call._pending.done.is_set(), "caller stranded when drop_requests raised")
            with self.assertRaises(McpSessionEnded) as caught:
                call.wait()
            self.assertEqual(CLIENT_SHUT, caught.exception.code)
            seen.append(caught.exception)
        self.assertIsNot(seen[0], seen[1], "bulk shutdown shared one mutable exception across callers")
        self.assertIsNot(seen[1], seen[2])

    def test_exceptional_due_batch_ends_session_before_writer_can_send_next_request(self) -> None:
        client, stub, out, clock = self._open_with_clock()
        overdue = [client.begin_call(f"od_err_{i}", deadline_s=session.CALL_DEADLINE_S) for i in range(3)]
        for i in range(3):
            self.assertEqual(stub.expect(self, "tools/call")["params"]["name"], f"od_err_{i}")
        out.arm_block_next()
        client.begin_call("hold_exc_batch", deadline_s=60.0)
        self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))
        err_hit, release_err = threading.Event(), threading.Event()
        self.addCleanup(release_err.set)
        real_err = session.McpClientError

        def boom_on_watchdog(*args, **kwargs):
            if threading.current_thread() is client._deadline_thread:
                err_hit.set()
                release_err.wait(timeout=HANG_GUARD_S)
                raise MemoryError("watchdog_alloc_oom")
            return real_err(*args, **kwargs)

        with mock.patch.object(session, "McpClientError", side_effect=boom_on_watchdog):
            clock.advance(session.CALL_DEADLINE_S + 1.0, client)
            self.assertTrue(err_hit.wait(timeout=HANG_GUARD_S))
            fourth = client.begin_call("must_not_send_after_oom", deadline_s=60.0)
            out.release()
            self.assertEqual(stub.expect(self, "tools/call")["params"]["name"], "hold_exc_batch")
            self.assertNotIn(b"must_not_send_after_oom", b"".join(out.written_lines))
            release_err.set()
            self._assert_err(fourth, CLIENT_SHUT, ended=True)
        self.assertEqual(CLIENT_SHUT, client.ending)
        for call in overdue:
            self._assert_err(call, CLIENT_SHUT, ended=True)
        client.close()
        self.assertNotIn(b"must_not_send_after_oom", b"".join(out.written_lines))

    def test_exclusive_due_batch_preserves_fifo_cancel_and_breach_order_with_awake_writer(self) -> None:
        records: list[dict] = []
        rec_done = threading.Event()

        def on_record(rec: dict) -> None:
            records.append(rec)
            if rec.get("record") == SERVER_CUT_OFF:
                rec_done.set()

        client, stub, out, clock = self._open_with_clock(on_record=on_record)
        # Seed 2 prior counted timeout breaches so the very next counted timeout triggers SERVER_CUT_OFF.
        for i in range(2):
            prior = client.begin_call(f"prior_{i}", deadline_s=session.CALL_DEADLINE_S)
            stub.expect(self, "tools/call")
            clock.advance(session.CALL_DEADLINE_S + 1.0, client)
            self._assert_err(prior, CALL_TIMEOUT)
            stub.expect(self, "notifications/cancelled")

        call_a = client.begin_call("batch_a", deadline_s=session.CALL_DEADLINE_S)
        req_a = stub.expect(self, "tools/call")
        call_b = client.begin_call("batch_b", deadline_s=session.CALL_DEADLINE_S)
        req_b = stub.expect(self, "tools/call")

        out.arm_block_next()
        client.begin_call("hold_fifo", deadline_s=60.0)
        self.assertTrue(out.write_entered.wait(timeout=HANG_GUARD_S))
        paused_a, release_a = threading.Event(), threading.Event()
        self.addCleanup(release_a.set)
        real_send = client._send

        def pause_before_cancel_a(message: dict, request_id: int | None = None) -> bool:
            if (
                message.get("method") == "notifications/cancelled"
                and message.get("params", {}).get("requestId") == req_a["id"]
                and not paused_a.is_set()
            ):
                paused_a.set()
                release_a.wait(timeout=HANG_GUARD_S)
            return real_send(message, request_id)

        with mock.patch.object(client, "_send", side_effect=pause_before_cancel_a):
            clock.advance(session.CALL_DEADLINE_S + 1.0, client)
            self.assertTrue(paused_a.wait(timeout=HANG_GUARD_S))
            # Wake writer while watchdog paused mid-A (before cancel A & breach A).
            # Writer must NOT reclaim B or finish B ahead of A.
            out.release()
            self.assertEqual(stub.expect(self, "tools/call")["params"]["name"], "hold_fifo")
            self.assertFalse(call_b._pending.done.is_set(), "writer reclaimed B ahead of A")
            self.assertIsNone(client.ending, "B triggered cutoff ahead of A")
            release_a.set()
            self._assert_err(call_a, CALL_TIMEOUT)
            self._assert_err(call_b, SERVER_CUT_OFF, ended=True)

        self.assertTrue(rec_done.wait(timeout=HANG_GUARD_S))
        cancel = stub.expect(self, "notifications/cancelled")
        self.assertEqual(cancel["params"]["requestId"], req_a["id"])
        cutoff_idx = next(i for i, r in enumerate(records) if r.get("record") == SERVER_CUT_OFF)
        self.assertEqual(records[cutoff_idx - 1].get("request"), req_a["id"])


if __name__ == "__main__":
    unittest.main()
