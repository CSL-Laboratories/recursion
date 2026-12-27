"""Regression coverage for control MCP discovery, schema bounds, and serving loop."""

import contextlib
import io
import json
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.mcp import extension_tools as extensions
from recursion_core.control.mcp import replies, server, tools
from recursion_core.control.mcp.tests.support import Capture
from recursion_core.control.mcp.tests.test_session import INIT, STATUS, call


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.cache = {}
        self.enterContext(mock.patch.object(extensions, "_DIRECT_BRIDGE_CACHE", self.cache))
        self.tool = tools.Tool("sample", "ext.plugin.call", {
            "name": "sample", "inputSchema": {"type": "object", "required": ["name"]},
        })

    def bundle(self, api=None):
        return extensions.cached_direct_loop_tool_bundle(
            api, is_socket=False, extensions_enabled=True, environ={})

    def test_one_snapshot_for_empty_and_populated_discovery(self):
        fetch = mock.Mock(side_effect=[(), (self.tool,), ()])
        runtime = SimpleNamespace(plugins=SimpleNamespace(tool_descriptors=fetch), host_tools_enabled=True)
        api = SimpleNamespace(_mcp_provider=SimpleNamespace(runtime=runtime))
        first = self.bundle(api)[2]
        self.assertNotIn("sample", first)
        self.assertIn("recursion_ext_computer_use", first)
        second = self.bundle(api)[2]
        self.assertIn("sample", second)
        self.assertIn("recursion_ext_computer_use", second)
        self.assertEqual(self.bundle(api)[2], first)
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual(len(self.cache), 1)

    def test_static_schemas_and_descriptors_are_private(self):
        raw, defs, _ = self.bundle()
        raw[0].descriptor["annotations"]["extra"] = True
        defs[0]["parameters"]["properties"]["extra"] = {}
        again, schemas, _ = self.bundle()
        self.assertNotIn("extra", again[0].descriptor["annotations"])
        self.assertNotIn("extra", schemas[0]["parameters"]["properties"])
        self.assertNotIn("extra", raw[0].input_schema["properties"])

    def test_tool_objects_follow_export_validation_and_copying(self):
        bad = tools.Tool("bad", "ext.plugin.call", {"name": "bad", "inputSchema": {"type": "array"}})
        taken = extensions._tools_from_exported_dicts([bad, self.tool])
        self.assertEqual(taken, [self.tool])
        self.tool.input_schema["required"].clear()
        self.assertEqual(taken[0].input_schema["required"], ["name"])

    def test_nonfinite_schema_bounds(self):
        for key in ("minimum", "maximum"):
            for value in (float("nan"), float("inf"), float("-inf")):
                with self.subTest(key=key, value=value), self.assertRaises(tools.SchemaUnsupported):
                    tools._require_supported({"type": "integer", key: value}, "n")

    def test_unknown_type_never_matches_integer(self):
        with self.assertRaises(tools.SchemaUnsupported):
            tools.check_arguments({"type": "unknown"}, 1)


class ServingTests(unittest.TestCase):
    def test_reader_error_drains_all_queues_and_keeps_exception(self):
        error = OSError("input fault")
        with (mock.patch.object(server, "read_frames", side_effect=error),
              mock.patch.object(server, "LegacySession") as session,
              mock.patch.object(server, "DiagnosticQueue") as diagnostics,
              mock.patch.object(server, "ReplyQueue") as queue):
            with self.assertRaises(OSError) as caught:
                server.serve(None, io.BytesIO(), io.BytesIO())
            self.assertIs(caught.exception, error)
            session.return_value.output_lost.assert_called_once()
            session.return_value.close.assert_not_called()
            queue.return_value.close.assert_called_once_with(timeout=server.DIAGNOSTIC_DRAIN_S, abort=True)
            diagnostics.return_value.close.assert_called_once()

    def test_blocked_inflight_call_exits_promptly_on_reader_fault_and_interrupt(self):
        slow = tools.Tool("slow", "slow", {"name": "slow", "inputSchema": {"type": "object"}})
        init_line = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "1"}},
        }).encode("ascii") + b"\n"
        call_line = json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "slow", "arguments": {}},
        }).encode("ascii") + b"\n"

        for mode in ("reader_error", "interrupt"):
            started, release = threading.Event(), threading.Event()
            stalled_out, release_out = threading.Event(), threading.Event()
            call_finished = threading.Event()
            written_ids = []
            error = OSError("input fault")
            events = []

            def blocked_call(_api, _name, _args):
                started.set()
                release.wait(10.0)
                call_finished.set()
                return {"ok": True}

            class StallingOutput:
                def write(self, data):
                    msg = json.loads(data.decode("ascii"))
                    if msg.get("id") == 1:
                        stalled_out.set()
                        release_out.wait(10.0)
                    written_ids.append(msg.get("id"))
                    return len(data)

                def flush(self):
                    pass

            class FaultingStream:
                def __init__(self):
                    self._lines = [init_line, call_line]

                def readline(self, _limit=-1):
                    if self._lines:
                        return self._lines.pop(0)
                    if not (started.wait(5.0) and stalled_out.wait(5.0)):
                        return b""
                    if mode == "reader_error":
                        raise error
                    release.wait(10.0)
                    return b""

            real_event = threading.Event

            class InterruptEvent(real_event):
                def wait(self, timeout=None):
                    if not (started.wait(5.0) and stalled_out.wait(5.0)):
                        raise AssertionError("in-flight call or stalled reply never started")
                    raise KeyboardInterrupt()

            def make_event():
                if sys._getframe(1).f_code is server.serve.__code__:
                    return InterruptEvent()
                return real_event()

            patch_event = (mock.patch.object(server.threading, "Event", make_event)
                           if mode == "interrupt" else contextlib.nullcontext())

            with self.subTest(mode=mode):
                start = time.monotonic()
                try:
                    with patch_event:
                        expected = OSError if mode == "reader_error" else KeyboardInterrupt
                        with self.assertRaises(expected) as caught:
                            server.serve(None, FaultingStream(), StallingOutput(),
                                         tools=[slow], call_tool=blocked_call, log=events.append)
                        if mode == "reader_error":
                            self.assertIs(caught.exception, error)
                    self.assertLess(time.monotonic() - start, 5.0)
                    self.assertTrue(started.is_set())
                    self.assertEqual(events[-1]["event"],
                                     "input_failed" if mode == "reader_error" else "interrupted")
                    release_out.set()
                    release.set()
                    self.assertTrue(call_finished.wait(5.0))
                    time.sleep(0.05)
                    self.assertNotIn(2, written_ids)
                finally:
                    release_out.set()
                    release.set()

    def test_abort_fences_worker_already_answering(self):
        for mode in ("reader_error", "interrupt"):
            with self.subTest(mode=mode):
                self._check_parked_answer(mode)

    def _check_parked_answer(self, mode):
        out, events = Capture(), []
        parked = threading.Barrier(2, timeout=5.0)
        release = threading.Event()
        worker = None
        results = []

        class PausingWriter(server.FrameWriter):
            def write_encoded(self, data):
                nonlocal worker
                if json.loads(data)["id"] != 2:
                    return super().write_encoded(data)
                # _run committed to ANSWERING under _cond, but the writer lock is still free.
                worker = threading.current_thread()
                parked.wait()
                if not release.wait(10.0):
                    raise AssertionError("serve did not abort while the answer was parked")
                written = super().write_encoded(data)
                results.append(written)
                return written

        def read(_stream):
            yield server.Frame(message=INIT)
            self.assertEqual(out.next()["id"], INIT["id"])
            yield server.Frame(message=call(2, *STATUS))
            parked.wait()
            if mode == "reader_error":
                raise OSError("input fault")

        # On EOF, interrupt the serving thread as it starts to drain the still-active worker.
        interrupt = (mock.patch.object(server.LegacySession, "close", side_effect=KeyboardInterrupt)
                     if mode == "interrupt" else contextlib.nullcontext())
        try:
            with (mock.patch.object(server, "FrameWriter", PausingWriter),
                  mock.patch.object(server, "read_frames", read), interrupt,
                  self.assertRaises(OSError if mode == "reader_error" else KeyboardInterrupt)):
                server.serve(None, io.BytesIO(), out, call_tool=lambda *_: {}, log=events.append)
            before = bytes(out.raw)
            event = "input_failed" if mode == "reader_error" else "interrupted"
            self.assertEqual(events[-1], {"event": event, "stdout_broken": False})
            self.assertIsNotNone(worker)
            self.assertTrue(worker.is_alive())
        finally:
            release.set()
            if worker is not None:
                worker.join(5.0)
        self.assertFalse(worker.is_alive())
        self.assertEqual(out.raw, before)
        self.assertEqual(results, [False])

    def test_interrupt_during_eof_drain_drops_waiting_and_beats_late_reader_error(self):
        slow = tools.Tool("slow", "slow", {"name": "slow", "inputSchema": {"type": "object"}})
        init_line = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "1"}},
        }).encode("ascii") + b"\n"
        call2 = json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "slow", "arguments": {"n": 2}},
        }).encode("ascii") + b"\n"
        call3 = json.dumps({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "slow", "arguments": {"n": 3}},
        }).encode("ascii") + b"\n"

        # Part A: interrupt while draining EOF drops waiting call 3.
        started, release, done1 = threading.Event(), threading.Event(), threading.Event()
        seen = []
        events_a = []

        def call_a(_api, _name, args):
            seen.append(args["n"])
            started.set()
            release.wait(10.0)
            done1.set()
            return {"ok": True}

        orig_close = server.LegacySession.close

        def interrupt_close(session_self):
            orig_cond = session_self._cond
            with orig_cond:
                while not started.is_set():
                    orig_cond.wait(0.01)
            with mock.patch.object(orig_cond, "wait", side_effect=KeyboardInterrupt):
                return orig_close(session_self)

        try:
            with (mock.patch.object(server.LegacySession, "close", interrupt_close),
                  self.assertRaises(KeyboardInterrupt)):
                server.serve(None, io.BytesIO(init_line + call2 + call3), io.BytesIO(),
                             tools=[slow], call_tool=call_a, log=events_a.append,
                             max_in_flight=1, reserved_stop=0, max_waiting=1)
            release.set()
            self.assertTrue(done1.wait(5.0))
            time.sleep(0.05)
            self.assertEqual(seen, [2])
            self.assertEqual(events_a[-1]["event"], "interrupted")
        finally:
            release.set()

        # Part B: late reader OSError during interrupt cleanup never masks KeyboardInterrupt.
        started_b, release_b, trigger_err = threading.Event(), threading.Event(), threading.Event()
        events_b = []

        def call_b(_api, _name, _args):
            started_b.set()
            release_b.wait(10.0)
            return {"ok": True}

        class LateFaultStream:
            def __init__(self):
                self._lines = [init_line, call2]

            def readline(self, _limit=-1):
                if self._lines:
                    return self._lines.pop(0)
                trigger_err.wait(5.0)
                raise OSError("late reader fault")

        real_event = threading.Event

        class InterruptAndFault(real_event):
            def wait(self, timeout=None):
                if not started_b.wait(5.0):
                    raise AssertionError("call_b never started")
                trigger_err.set()
                if not super().wait(5.0):
                    raise AssertionError("reader fault never recorded")
                raise KeyboardInterrupt()

        def make_event_b():
            if sys._getframe(1).f_code is server.serve.__code__:
                return InterruptAndFault()
            return real_event()

        try:
            with (mock.patch.object(server.threading, "Event", make_event_b),
                  self.assertRaises(KeyboardInterrupt)):
                server.serve(None, LateFaultStream(), io.BytesIO(),
                             tools=[slow], call_tool=call_b, log=events_b.append)
            self.assertEqual(events_b[-1]["event"], "interrupted")
        finally:
            trigger_err.set()
            release_b.set()

    def test_session_and_queue_caps_are_integers(self):
        for value in (True, 1.0, float("nan"), -1):
            for name in ("max_in_flight", "reserved_stop", "max_waiting", "max_waiting_stops",
                         "max_pending_reply_bytes", "max_pending_diagnostic_bytes"):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    server.serve(None, io.BytesIO(), io.BytesIO(), **{name: value})
            with self.subTest(value=value), self.assertRaises(ValueError):
                replies.ReplyQueue(server.FrameWriter(io.BytesIO()), max_bytes=value)

    def test_reader_false_write_ends_output(self):
        session = server.LegacySession(None, lambda message: False)
        self.assertFalse(session._write_now({}))
        self.assertTrue(session._output_lost)

    def test_worker_false_write_ends_output_including_error_reply(self):
        for writes in ([False], [TypeError(), False]):
            with self.subTest(writes=writes):
                session = server.LegacySession(None, mock.Mock(side_effect=writes))
                session._answer(server._Call(1, tools.tool_table()[0]), {})
                self.assertTrue(session._output_lost)

    def test_worker_releases_payload_after_dispatch(self):
        calls = []
        session = server.LegacySession(None, lambda message: None,
                                       call_tool=lambda api, name, args: calls.append(args["v"]) or {})
        call = server._Call(1, tools.tool_table()[0], arguments={"v": "data"})
        session._run(call)
        self.assertEqual(calls, ["data"])
        self.assertIsNone(call.arguments)


if __name__ == "__main__":
    unittest.main()
