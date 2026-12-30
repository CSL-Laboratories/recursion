"""Two reliability contracts of the Control MCP server's stdio pair.

* ``stdio.FdWriter`` never tries a write that takes nothing again without end: it raises.
* ``server.serve`` ends its reply and diagnostics threads whatever ends it, raises the failure that ended it
  unchanged, and is not held by a stdout or a stderr that has stopped taking anything.

As in ``support``, ``HANG_GUARD_S`` only ends a hang; no test passes by timing.
"""

from __future__ import annotations

import io
import os
import threading
import types
import unittest
from unittest import mock

from recursion_core.control.mcp import server, stdio
from recursion_core.control.mcp.diagnostics import DiagnosticQueue
from recursion_core.control.mcp.framing import FrameWriter, encode
from recursion_core.control.mcp.replies import ReplyQueue
from recursion_core.control.mcp.stdio import FdWriter

from recursion_core.control.mcp.tests.support import HANG_GUARD_S, Capture, Events, GateAPI, Stalling

FD = 123456  # never opened: every write to it is answered by the test
SPIN_LIMIT = 50
QUEUE_THREADS = ("mcp-replies", "mcp-diagnostics")
INIT = {"jsonrpc": "2.0", "id": "init", "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
STATUS = {"jsonrpc": "2.0", "id": "call", "method": "tools/call",
          "params": {"name": "recursion_run_status", "arguments": {"run_id": "run-1"}}}


def ping(request_id) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "method": "ping"}


class Spun(BaseException):
    """The writer went on after writes that took nothing (not an ``Exception``: nothing may absorb it)."""


class ScriptedWrite:
    """``os.write`` for ``FD``: each step is a count to take or an exception; the last one repeats."""

    def __init__(self, *steps) -> None:
        self._steps = list(steps)
        self._real = os.write
        self.calls = 0
        self.taken = bytearray()

    def __call__(self, fd, data):
        if fd != FD:
            return self._real(fd, data)
        self.calls += 1
        if self.calls > SPIN_LIMIT:
            raise Spun(f"{self.calls} writes")
        step = self._steps.pop(0) if len(self._steps) > 1 else self._steps[0]
        if isinstance(step, BaseException):
            raise step
        self.taken += bytes(data[:max(step, 0)])
        return step


class ZeroWriteTest(unittest.TestCase):
    def script(self, *steps) -> ScriptedWrite:
        write = ScriptedWrite(*steps)
        patch = mock.patch.object(stdio.os, "write", write)
        patch.start()
        self.addCleanup(patch.stop)
        return write

    def test_a_write_that_takes_nothing_raises_at_once(self) -> None:
        for count in (0, -1):
            with self.subTest(count=count):
                write = self.script(count)
                with self.assertRaises(BrokenPipeError) as caught:
                    FdWriter(FD).write(b"answer\n")
                self.assertIsInstance(caught.exception, OSError)
                self.assertEqual(1, write.calls)

    def test_short_writes_go_on_until_one_takes_nothing(self) -> None:
        write = self.script(2, 3, 0)
        with self.assertRaises(BrokenPipeError):
            FdWriter(FD).write(b"answer\n")
        self.assertEqual((3, b"answe"), (write.calls, bytes(write.taken)))

    def test_short_writes_that_take_something_are_finished(self) -> None:
        write = self.script(1)
        self.assertEqual(7, FdWriter(FD).write(b"answer\n"))
        self.assertEqual((7, b"answer\n"), (write.calls, bytes(write.taken)))

    def test_nothing_to_write_is_not_a_failure(self) -> None:
        write = self.script(0)
        self.assertEqual(0, FdWriter(FD).write(b""))
        self.assertEqual(0, write.calls)

    def test_an_interrupted_write_goes_on_to_the_caller_unchanged(self) -> None:
        interrupted = InterruptedError("a signal")
        write = self.script(2, interrupted)
        with self.assertRaises(InterruptedError) as caught:
            FdWriter(FD).write(b"answer\n")
        self.assertIs(interrupted, caught.exception)
        self.assertEqual((2, b"an"), (write.calls, bytes(write.taken)))

    def test_the_frame_writer_over_it_is_broken_once(self) -> None:
        write = self.script(0)
        broken: list = []
        writer = FrameWriter(FdWriter(FD), on_broken=lambda: broken.append(True))
        self.assertFalse(writer.write(ping(1)))
        self.assertFalse(writer.write(ping(2)))
        self.assertEqual((1, [True], True), (write.calls, broken, writer.broken))


class FailingInput:
    """Stdin: the messages given, then ``before()`` and ``failure`` (end of input when that is ``None``)."""

    def __init__(self, messages, failure: BaseException | None, before=lambda: None) -> None:
        self._lines = [encode(m) for m in messages]
        self._failure = failure
        self._before = before

    def readline(self, limit: int = -1) -> bytes:
        if self._lines:
            return self._lines.pop(0)
        self._before()
        if self._failure is None:
            return b""
        raise self._failure


class TeardownTest(unittest.TestCase):
    def setUp(self) -> None:
        self.before = set(threading.enumerate())

    def alive(self, *names: str) -> list[threading.Thread]:
        return [t for t in threading.enumerate() if t not in self.before and t.name in names]

    def assert_all_end(self, *names: str) -> None:
        for thread in self.alive(*names):
            thread.join(HANG_GUARD_S)
        self.assertEqual([], self.alive(*names))

    def serve(self, instream, out=None, *, api=None, log=None, **kwargs) -> tuple[object, list[str]]:
        """What ``serve`` raised or returned, and the queue threads alive at that very moment."""

        ended: list = []

        def run() -> None:
            result: object
            try:
                result = server.serve(api or GateAPI(), instream, out or Capture(), log=log, **kwargs)
            except BaseException as exc:  # noqa: BLE001 - the test looks at it
                result = exc
            ended.append((result, [t.name for t in self.alive(*QUEUE_THREADS)]))

        thread = threading.Thread(target=run, name="test-serve", daemon=True)
        thread.start()
        thread.join(HANG_GUARD_S)
        self.assertTrue(ended, "serve did not end")
        return ended[0]

    def test_a_failed_read_is_raised_unchanged_with_no_queue_thread_left(self) -> None:
        for failure in (OSError("stdin is gone"), ValueError("shut"), KeyboardInterrupt(), SystemExit("bye")):
            with self.subTest(failure=type(failure).__name__):
                out, events = Capture(), Events()
                result, left = self.serve(FailingInput([INIT, ping(1), ping(2)], failure), out, log=events)
                self.assertIs(failure, result)
                self.assertEqual([], left)
                self.assertEqual(["init", 1, 2], [m["id"] for m in out.drain()])  # answers taken are written
                self.assertEqual(["initialize"], [e["event"] for e in events.all])
                self.assert_all_end("mcp-stdin")

    def test_repeated_failed_reads_accumulate_no_thread(self) -> None:
        for _ in range(20):
            self.assertEqual([], self.serve(FailingInput([INIT], OSError("stdin is gone")))[1])

    def test_end_of_input_leaves_no_queue_thread_either(self) -> None:
        self.assertEqual((0, []), self.serve(FailingInput([INIT, ping(1)], None)))

    def test_an_interrupt_of_the_serving_thread_leaves_no_queue_thread(self) -> None:
        interrupt = KeyboardInterrupt()

        class Interrupted(threading.Event().__class__):
            def wait(self, timeout=None):
                super().wait(timeout=0)
                raise interrupt

        release = threading.Event()
        self.addCleanup(release.set)
        seam = types.SimpleNamespace(**{**vars(threading), "Event": Interrupted})
        with mock.patch.object(server, "threading", seam):
            result, left = self.serve(FailingInput([], None, before=lambda: release.wait(HANG_GUARD_S)))
        self.assertIs(interrupt, result)
        self.assertEqual([], left)
        release.set()
        self.assert_all_end("mcp-stdin")

    def test_a_reader_that_cannot_be_started_leaves_no_queue_thread(self) -> None:
        refused = RuntimeError("can't start new thread")

        class NoReader(threading.Thread):
            def start(self) -> None:
                if self.name == "mcp-stdin":
                    raise refused
                super().start()

        with mock.patch.object(server, "threading", types.SimpleNamespace(**{**vars(threading), "Thread": NoReader})):
            result, left = self.serve(io.BytesIO())
        self.assertIs(refused, result)
        self.assertEqual([], left)

    def test_a_teardown_step_that_raises_does_not_mask_the_failure(self) -> None:
        failure = OSError("stdin is gone")
        real_replies, real_diagnostics = ReplyQueue.close, DiagnosticQueue.close

        def replies_close(queue, *args, **kwargs):
            real_replies(queue, *args, **kwargs)
            raise RuntimeError("replies")

        def diagnostics_close(queue, *args, **kwargs):
            real_diagnostics(queue, *args, **kwargs)
            raise RuntimeError("diagnostics")

        with mock.patch.object(ReplyQueue, "close", replies_close), \
                mock.patch.object(DiagnosticQueue, "close", diagnostics_close):
            result, left = self.serve(FailingInput([INIT], failure))
        self.assertIs(failure, result)
        self.assertEqual([], left)

    def test_a_stalled_stdout_and_a_full_reply_queue_do_not_hold_the_failure(self) -> None:
        failure = OSError("stdin is gone")
        out = Stalling({1})
        self.addCleanup(out.release.set)
        size = len(encode({"jsonrpc": "2.0", "id": 1, "result": {}}))
        stalled = FailingInput([ping(n) for n in range(1, 6)], failure, before=lambda: out.stalled.wait(HANG_GUARD_S))
        with mock.patch.object(server, "DIAGNOSTIC_DRAIN_S", 0.05):
            result, left = self.serve(stalled, out, max_pending_reply_bytes=3 * size)
        self.assertIs(failure, result)
        self.assertEqual(["mcp-replies"], left)  # only the thread inside the write that has not returned
        out.release.set()
        self.assert_all_end(*QUEUE_THREADS)
        self.assertEqual([1], [m["id"] for m in out.drain()])  # what was behind that write is discarded

    def test_a_stalled_and_full_stderr_does_not_hold_the_failure(self) -> None:
        for drain in (None, 0.05, 0):
            with self.subTest(drain=drain):
                failure = OSError("stdin is gone")
                stalled, release = threading.Event(), threading.Event()
                self.addCleanup(release.set)

                def log(_event, stalled=stalled, release=release) -> None:
                    stalled.set()
                    release.wait(HANG_GUARD_S)

                messages = [INIT, {"jsonrpc": "2.0", "id": 9, "result": {}}]  # an event each; the second is dropped
                instream = FailingInput(messages, failure, before=lambda: stalled.wait(HANG_GUARD_S))
                with mock.patch.object(server, "DIAGNOSTIC_DRAIN_S", 0.05):
                    result, left = self.serve(instream, log=log, max_diagnostic_drain_s=drain,
                                              max_pending_diagnostic_bytes=1)
                self.assertIs(failure, result)
                self.assertEqual(["mcp-diagnostics"], left)
                release.set()
                self.assert_all_end(*QUEUE_THREADS)

    def test_a_call_in_flight_is_not_waited_for_and_its_worker_ends_after_it(self) -> None:
        failure = OSError("stdin is gone")
        api, out, gate = GateAPI(), Capture(), []
        instream = FailingInput([INIT, STATUS], failure, before=lambda: gate.append(api.next_entered()))
        result, left = self.serve(instream, out, api=api)
        self.assertIs(failure, result)
        self.assertEqual([], left)
        self.assertEqual(1, len(self.alive("mcp-tools-call")))
        self.assertEqual(["init"], [m["id"] for m in out.drain()])
        gate[0][2].set()
        self.assertEqual("call", out.next()["id"])
        self.assert_all_end("mcp-tools-call")

    def test_an_idle_worker_ends_with_the_failure(self) -> None:
        failure = OSError("stdin is gone")
        idle = threading.Event()

        class Pool(list):
            def append(self, slot) -> None:
                super().append(slot)
                idle.set()

        class Session(server.LegacySession):
            def __init__(self, *args, **kwargs) -> None:
                super().__init__(*args, **kwargs)
                self._pool_idle = Pool()

        api = types.SimpleNamespace(call=lambda method, params=None: {"code": "ok"})
        instream = FailingInput([INIT, STATUS], failure, before=lambda: idle.wait(HANG_GUARD_S))
        with mock.patch.object(server, "LegacySession", Session):
            result, _ = self.serve(instream, api=api)
        self.assertTrue(idle.is_set())
        self.assertIs(failure, result)
        self.assert_all_end("mcp-tools-call")

    def test_a_reply_queue_given_up_on_can_be_closed_again(self) -> None:
        out = Stalling({1})
        self.addCleanup(out.release.set)
        replies = ReplyQueue(FrameWriter(out))
        for n in (1, 2, 3):
            self.assertTrue(replies.offer({"jsonrpc": "2.0", "id": n, "result": {}}))
        replies.start()
        self.assertTrue(out.stalled.wait(HANG_GUARD_S))
        self.assertTrue(replies.close(write_timeout=0))
        self.assertFalse(replies.offer({"jsonrpc": "2.0", "id": 4, "result": {}}))
        out.release.set()
        closing = threading.Thread(target=replies.close, daemon=True)
        closing.start()
        closing.join(HANG_GUARD_S)
        self.assertFalse(closing.is_alive())
        self.assertEqual([1], [m["id"] for m in out.drain()])
        self.assertEqual([], self.alive(*QUEUE_THREADS))


if __name__ == "__main__":
    unittest.main()
