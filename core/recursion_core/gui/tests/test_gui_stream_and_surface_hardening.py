"""Regression coverage for GUI stream accumulation, widgets, surface events, worker lifecycle and shutdown."""

import http.client
import json
import os
import threading
import unittest
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from recursion_core.daemon.gui import LoopbackGUI, _Server
from recursion_core.gui import codemode_worker, workspace_widgets
from recursion_core.gui.client import ControlClient
from recursion_core.gui.tests.test_surface_ir import HUMAN, authority, emitted
from recursion_core.gui.tests.test_workspace_live import s1_doc
from recursion_core.gui.workspace_stream import StreamAccumulator, usage_of
from recursion_core.gui.workspace_widgets import WorkspaceWidgets, widgets_for


def delta(text):
    return json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "m", "delta": text}})


class StreamTests(unittest.TestCase):
    def assert_stream(self, acc, data, count, text, *, complete=False):
        # Like DaemonControl._output, count the entire file but expose only whole records while live.
        whole = data if complete else data[:data.rfind(b"\n") + 1]
        got = acc.ingest({"lines": whole.decode().splitlines()[-50:], "bytes": len(data), "complete": complete})
        self.assertEqual((got["lines"], got["text"], got["complete"]), (count, text, complete))

    def test_identical_full_tails_use_byte_progress_and_ignore_stale_snapshots(self):
        line = delta("x")
        for ending in ("\n", "\r\n"):
            with self.subTest(ending=ending):
                size = len((line + ending).encode())
                acc = StreamAccumulator()
                acc.ingest({"lines": [line] * 49, "bytes": size * 49})
                for count in (51, 52, 52, 54):
                    got = acc.ingest({"lines": [line] * 50, "bytes": size * count})
                    self.assertEqual((got["text"], got["lines"]), ("x" * count, count))
                stale = acc.ingest({"lines": [delta("bad")], "bytes": size, "complete": True})
                self.assertEqual(stale, got)
                self.assertEqual(acc.ingest({"lines": [line] * 50, "bytes": size * 55})["lines"], 55)

    def test_long_partial_record_does_not_replay_an_identical_delta(self):
        data = (delta("x") + "\n").encode() * 50
        longer = (delta("y" * 300) + "\n").encode()
        for length in (1, len(delta("x")) - 1, len(delta("x")) + 5, 200):
            with self.subTest(length=length):
                acc = StreamAccumulator()
                self.assert_stream(acc, data, 50, "x" * 50)
                self.assert_stream(acc, data + longer[:length], 50, "x" * 50)
                self.assert_stream(acc, data + longer, 51, "x" * 50 + "y" * 300)

    def test_identical_delta_with_and_without_an_intermediate_partial_poll(self):
        for ending in (b"\n", b"\r\n"):
            line = delta("x").encode() + ending
            for partial in (0, 20, len(line) - 1):
                with self.subTest(ending=ending, partial=partial):
                    acc = StreamAccumulator()
                    self.assert_stream(acc, line * 50, 50, "x" * 50)
                    if partial:
                        self.assert_stream(acc, line * 50 + line[:partial], 50, "x" * 50)
                        before = acc.snapshot()
                        stale = {"lines": [delta("bad")], "bytes": len(line) * 50 + partial - 1, "complete": True}
                        self.assertTrue(acc.stale(stale))
                        self.assertEqual(acc.ingest(stale), before)
                    self.assert_stream(acc, line * 51, 51, "x" * 51)

    def test_identical_delta_and_partial_next_record_are_recovered_together(self):
        for ending in (b"\n", b"\r\n"):
            line = delta("x").encode() + ending
            other = delta("Y").encode() + ending
            for partial in (1, 20):
                with self.subTest(ending=ending, partial=partial):
                    acc = StreamAccumulator()
                    self.assert_stream(acc, line * 50, 50, "x" * 50)
                    self.assert_stream(acc, line * 51 + other[:partial], 50, "x" * 50)
                    self.assert_stream(acc, line * 51 + other, 52, "x" * 51 + "Y")

    def test_partial_record_when_the_window_first_fills(self):
        for ending in (b"\n", b"\r\n"):
            with self.subTest(ending=ending):
                line = delta("x").encode() + ending
                acc = StreamAccumulator()
                self.assert_stream(acc, line * 49, 49, "x" * 49)
                self.assert_stream(acc, line * 50 + line[:20], 50, "x" * 50)
                self.assert_stream(acc, line * 51, 51, "x" * 51)

    def test_partial_record_matching_last_line_size_preserves_distinct_tail(self):
        chunks = [str(i) for i in range(50)]
        lines = [(delta(chunk) + "\n").encode() for chunk in chunks]
        data = b"".join(lines)
        other = (delta("longer") + "\n").encode()
        acc = StreamAccumulator()
        self.assert_stream(acc, data, 50, "".join(chunks))
        self.assert_stream(acc, data + other[:len(lines[-1])], 50, "".join(chunks))
        self.assert_stream(acc, data + other, 51, "".join(chunks) + "longer")

    def test_unterminated_final_identical_delta(self):
        for ending in (b"\n", b"\r\n"):
            line = delta("x").encode() + ending
            for count in (51, 53):
                with self.subTest(ending=ending, count=count):
                    acc = StreamAccumulator()
                    self.assert_stream(acc, line * 50, 50, "x" * 50)
                    final = line * (count - 1) + delta("x").encode()
                    self.assert_stream(acc, final, 50, "x" * 50)
                    self.assert_stream(acc, final, count, "x" * count, complete=True)

    def test_first_byte_count_after_empty_or_unmeasured_tail(self):
        line = (delta("x") + "\n").encode()
        for first in ({"lines": [], "bytes": 20}, {"lines": [delta("x")] * 50}):
            with self.subTest(initial_count=len(first["lines"])):
                acc = StreamAccumulator()
                acc.ingest(first)
                self.assert_stream(acc, line * 50, 50, "x" * 50)
                self.assert_stream(acc, line * 51, 51, "x" * 51)

    def test_latest_measured_usage_wins(self):
        def event(turn):
            return {"kind": "usage", "data": {"method": "thread/tokenUsage/updated", "spans": {"turn": turn}}}

        events = [event({"input_tokens": 12}), event({"input_tokens": 0, "output_tokens": 8})]
        for tail in ([], [event({})], [event({"input_tokens": True})]):
            got = usage_of({"events": events + tail})
            self.assertEqual((got["span"], got["input_tokens"], got["output_tokens"]), ("turn", 0, 8))

    def test_partial_record_does_not_replay_an_unchanged_short_tail(self):
        acc = StreamAccumulator()
        lines = [delta("a"), delta("b")]
        acc.ingest({"lines": lines, "bytes": 200})
        self.assertEqual(acc.ingest({"lines": lines, "bytes": 201})["text"], "ab")

    def test_usage_picks_a_measured_span_including_zero(self):
        for turn in ({}, {"input_tokens": None}, {"cost_usd": {"value": None}}, {"input_tokens": True},
                     {"output_tokens": {"value": 0}}):
            with self.subTest(turn=turn):
                spans = {"turn": turn, "session_total": {"input_tokens": {"value": 42}}}
                result = {"events": [{"kind": "usage", "data": {"spans": spans}}]}
                got = usage_of(result)
                if "output_tokens" in turn:
                    self.assertEqual((got["span"], got["output_tokens"], got["input_tokens"]), ("turn", 0, None))
                else:
                    self.assertEqual((got["span"], got["input_tokens"]), ("session_total", 42))
        empty = {"events": [{"kind": "usage", "data": {"spans": {"turn": {}}}}]}
        got = usage_of(empty, {"usage": {"output_tokens": 7}})
        self.assertEqual((got["source"], got["output_tokens"], got["span"]), ("engine stream", 7, None))


class SurfaceTests(unittest.TestCase):
    def test_crlf_fences_match_lf(self):
        for tag in ("s1", "s1.widgets"):
            text = "Report\n```%s\n%s\n```\n" % (tag, json.dumps(s1_doc(), indent=2))
            plain, docs = widgets_for({"text": text})
            windows, other = widgets_for({"text": text.replace("\n", "\r\n")})
            self.assertEqual((plain, windows), ("Report", "Report"))
            self.assertEqual(other[0]["code"], "ok")
            self.assertEqual(other[0]["plan"], docs[0]["plan"])

    def test_patch_charge_at_120hz_boundary(self):
        compile_plan = workspace_widgets.compile_surface_plan_admitted

        def priced_plan(*args, **kwargs):
            plan, body, keyed = compile_plan(*args, **kwargs)
            return replace(plan, estimated_ops=ops), {**body, "estimated_ops": ops}, keyed

        for ops, options, code, fits in ((8332, {}, "ok", True), (8333, {}, "refused", False),
                                         (8333, {"budget_ops": 8334}, "ok", False)):
            with self.subTest(ops=ops, options=options), patch.object(
                    workspace_widgets, "compile_surface_plan_admitted", priced_plan):
                got = WorkspaceWidgets(clock=lambda: 0, **options).compile(s1_doc())
                self.assertEqual(got["code"], code)
                self.assertEqual(got["frame_budget"]["estimated_ops"], ops)
                self.assertIs(got["frame_budget"]["fits_120hz_budget"], fits)
                if code == "ok":
                    self.assertIs(got["plan"]["fits_120hz_budget"], fits)
                else:
                    self.assertEqual(got["detail"], "FRAME_BUDGET_EXHAUSTED")
                    refused = workspace_widgets.compile_widgets(s1_doc())
                    self.assertEqual(refused["detail"], "FRAME_BUDGET_EXHAUSTED")
                    self.assertEqual(refused["frame_budget"]["estimated_ops"], ops)
                    self.assertIs(refused["frame_budget"]["fits_120hz_budget"], False)

    def test_plan_must_fit_including_patch_overhead(self):
        doc = s1_doc()
        ops = WorkspaceWidgets().compile(doc)["plan"]["estimated_ops"]
        self.assertGreater(ops, 2)
        for budget in (2, ops):
            got = WorkspaceWidgets(budget_ops=budget, clock=lambda: 0).compile(doc)
            self.assertEqual((got["code"], got["detail"]), ("refused", "FRAME_BUDGET_EXHAUSTED"))
            self.assertFalse(got["frame_budget"]["scheduled"])
        self.assertEqual(WorkspaceWidgets(budget_ops=ops + 1, clock=lambda: 0).compile(doc)["code"], "ok")

    def test_returned_event_patch_list_and_entries_are_detached(self):
        auth = authority()
        sid = emitted(auth)
        auth.user_delta(sid, 1, "seat", "Window", human=HUMAN)
        edits = auth.events()[0][1]["patch"]
        edits[0]["value"] = "changed"
        edits.append({"op": "remove"})
        self.assertEqual(auth.events()[0][1]["patch"], [{"op": "replace", "path": "/leaves/seat", "value": "Window"}])


class WorkerTests(unittest.TestCase):
    def assert_reset(self, worker):
        self.assertEqual((worker._proc, worker._reader, worker._frames, worker._home), (None,) * 4)

    def test_failed_reader_start_reaps_real_child_without_join_and_can_restart(self):
        worker = codemode_worker.CodeModeWorker()
        self.addCleanup(worker.close)
        reader = Mock()
        reader.is_alive.return_value = False
        spawned = []

        def fail():
            spawned.append((worker._proc, worker._home))
            raise RuntimeError("no reader")

        reader.start.side_effect = fail
        with patch.object(codemode_worker, "threading") as threads:
            threads.Thread.return_value = reader
            with self.assertRaisesRegex(RuntimeError, "no reader"):
                worker.__enter__()
        proc, home = spawned[0]
        reader.join.assert_not_called()
        self.assertIsNotNone(proc.returncode)
        self.assertTrue(proc.stdin.closed and proc.stdout.closed)
        self.assertFalse(os.path.exists(home))
        self.assert_reset(worker)
        with worker:
            self.assertIsNotNone(worker.pid)
        self.assert_reset(worker)

    def test_popen_failure_cleans_home(self):
        worker = codemode_worker.CodeModeWorker()
        with patch.object(codemode_worker.subprocess, "Popen", side_effect=OSError("spawn failed")) as spawn:
            with self.assertRaisesRegex(OSError, "spawn failed"):
                worker.__enter__()
        self.assertFalse(os.path.exists(spawn.call_args.kwargs["cwd"]))
        self.assert_reset(worker)

    def test_cleanup_failures_do_not_skip_later_stages(self):
        worker = codemode_worker.CodeModeWorker()
        proc, reader = Mock(), Mock()
        worker._proc, worker._reader, worker._home = proc, reader, "mock-home"
        proc.poll.return_value = None
        proc.wait.side_effect = proc.kill.side_effect = proc.stdin.close.side_effect = OSError("lost child")
        reader.join.side_effect = RuntimeError("join failed")
        proc.stdout.close.side_effect = OSError("closed")
        with patch.object(codemode_worker.shutil, "rmtree") as remove:
            worker.close()
            worker.close()
        proc.stdin.close.assert_called_once()
        reader.join.assert_called_once()
        proc.stdout.close.assert_called_once()
        remove.assert_called_once_with("mock-home", ignore_errors=True)
        self.assert_reset(worker)


class ShutdownTests(unittest.TestCase):
    def test_shutdown_only_admits_buffered_stop(self):
        server = _Server.__new__(_Server)
        server._gate = threading.Lock()
        first, other, stop = object(), object(), object()
        server._reading = {first: None, other: None}
        server._working = {}
        self.assertTrue(server.headers_read(first, "GET", "/"))
        server._shutting_down = True
        self.assertFalse(server.headers_read(other, "GET", "/"))
        self.assertTrue(server.headers_read(stop, "POST", "/stop"))
        self.assertIs(server._working[stop], True)

    def test_exit_waits_for_active_control_request_with_a_deadline(self):
        entered, release, waiting = threading.Event(), threading.Event(), threading.Event()

        def transport(method, path, body):
            if path == "/v1/routes":
                entered.set()
                if not release.wait(10):
                    raise TimeoutError("test did not release request")
                return 200, b'{"routes":[]}'
            return 404, b'{"error":"not_found"}'

        gui = LoopbackGUI(ControlClient(transport), lambda env: True, port=0).__enter__()
        gate = gui.server._gate
        original = gate.wait_for

        def wait_for(predicate, timeout=None):
            waiting.set()
            return original(predicate, timeout)

        conn = http.client.HTTPConnection(*gui.address, timeout=10)
        self.addCleanup(conn.close)
        with patch.object(gate, "wait_for", side_effect=wait_for) as watched, ThreadPoolExecutor(1) as pool:
            try:
                conn.request("GET", "/api/workspace/bootstrap")
                self.assertTrue(entered.wait(5))
                closing = pool.submit(gui.__exit__, None, None, None)
                self.assertTrue(waiting.wait(5))
                self.assertFalse(closing.done())
                self.assertTrue(0 < watched.call_args.kwargs["timeout"] <= 10)
            finally:
                release.set()
                if not waiting.is_set() and gui.thread.is_alive():
                    gui.__exit__(None, None, None)
            closing.result(5)
        self.assertEqual(conn.getresponse().status, 200)
        with gate:
            self.assertFalse(gui.server._working)


if __name__ == "__main__":
    unittest.main()
