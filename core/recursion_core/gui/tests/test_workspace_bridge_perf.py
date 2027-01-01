"""Workspace API contracts for incremental polls, projections and bounded JSON."""

import json
import tracemalloc
import unittest
from unittest.mock import Mock, call, patch

from recursion_core.gui import workspace_bridge as wb
from recursion_core.gui.tests.test_gv8b_live_surface_diff import _doc
from recursion_core.gui.workspace import _json_bytes


def measure(fn):
    active = tracemalloc.is_tracing()
    if not active:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        start = tracemalloc.get_traced_memory()[0]
        result = fn()
        held, peak = tracemalloc.get_traced_memory()
        return result, peak - start, peak - held
    finally:
        if not active:
            tracemalloc.stop()


class RecordTests(unittest.TestCase):
    def test_exact_cutoff_includes_spaces_and_ascii_escapes(self):
        for record, wire in (
            ({}, b"{}"),
            ({"b": "x", "a": "y"}, b'{"a": "y", "b": "x"}'),
            ({"\U0001f680": "\ud800\n"}, br'{"\ud83d\ude80": "\ud800\n"}'),
            ({"x": (1.0, -0.0, None, True)}, b'{"x": [1.0, -0.0, null, true]}'),
            ([float("nan"), float("inf")], b'[NaN, Infinity]'),
        ):
            with self.subTest(record=record):
                self.assertIs(wb._bounded(record, len(wire)), record)
                limit = len(wire) - 1
                self.assertEqual(wb._bounded(record, limit), {"withheld": f"record larger than {limit} bytes"})

    def test_invalid_data_precedes_size(self):
        cycle = []
        cycle.append(cycle)
        for value in (cycle, {"large": "a" * 1000, "bad": b""}, {1: 0, "key": 1}):
            self.assertEqual(wb._bounded(value, 1), {"withheld": "not JSON data"})
        with patch.object(wb.json, "dumps", side_effect=ValueError) as dumps:
            self.assertEqual(wb._bounded({"a": "b"}), {"withheld": "not JSON data"})
            dumps.assert_called_once_with({"a": "b"}, sort_keys=True)

    def test_oversize_string_record_does_not_allocate_escaped_payload(self):
        row = {"run_id": "r", "detail": "\U0001f680" * 65536}
        result, peak, _ = measure(lambda: wb._bounded(row, 4096))
        self.assertEqual(result, {"withheld": "record larger than 4096 bytes"})
        self.assertLess(peak, 32768)


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.client.control.side_effect = self.control
        self.client.routes.return_value = []
        self.bridge = wb.WorkspaceBridge(self.client, clock=lambda: 1.0)
        self.run = {"state": "running", "engine": "codex"}

    def control(self, method, params):
        if method == "run.start":
            return {"code": "started", "run_id": params["client_key"], "run": self.run}
        if method == "run.status":
            return {"code": "ok", "run": self.run}
        if method == "run.list":
            return {"code": "ok", "runs": [{"run_id": "same-key", "state": "ended"}]}
        return {"code": "unsupported", "detail": method}

    def start(self, sid=None, key="same-key"):
        params = {"engine": "codex", "prompt": "first\nsecond", "client_key": key}
        if sid is not None:
            return self.bridge.session_turn(dict(params, session_id=sid))
        return self.bridge.session_start(params)["session"]["session_id"]

    def test_bootstrap_order_grace_and_detached_rows(self):
        self.client.routes.return_value = [
            None, {"engine": []}, {"engine": "codex", "id": "first", "configured": 1, "blocker": "b" * 300},
            {"engine": "codex", "id": "second", "configured": True},
        ]
        sid = self.start()
        boot = self.bridge.dispatch("bootstrap", {})
        engine = next(e for e in boot["engines"] if e["name"] == "codex")
        self.assertEqual((engine["route_id"], engine["configured"], engine["blocker"]), ("first", False, "b" * 240))
        session = boot["sessions"]["sessions"][0]
        self.assertNotIn("_turn_seq", session)
        self.assertEqual(session["turns"][0]["state"], "running")
        row = boot["lineage"][0]
        self.assertEqual((row["state"], row["family"]), ("ended", "openai"))
        self.assertNotIn("result_polls_left", row)
        row.clear()
        session["turns"][0].clear()
        current = self.bridge.session_status({"session_id": sid})["session"]
        self.assertEqual((current["state"], current["turns"][0]["state"]), ("live", "ended"))
        self.assertEqual(current["turns"][0]["prompt"], "first\nsecond")

    @patch.object(wb, "MAX_SESSIONS", 2)
    def test_duplicate_run_uses_session_order_then_admission_order(self):
        first, second = self.start(), self.start()
        keep = self.bridge._keep_answer
        keep("same-key", "a", from_result=True)
        self.start(first)
        keep("same-key", "b", from_result=False)
        self.start(second, "other-key")
        keep("same-key", "stale", from_result=False)
        keep("other-key", "c", from_result=True)
        sessions = self.bridge.sessions()["sessions"]
        self.assertEqual([[t["answer"] for t in s["turns"]] for s in sessions], [["b", "c"], ["a", None]])
        self.assertNotIn("_from_result", repr(sessions))
        self.start()
        keep("same-key", "d", from_result=True)
        self.assertEqual(self.bridge._bridged(second)["turns"][0]["answer"], "d")
        self.assertIsNone(self.bridge._bridged(first))

    def test_lineage_includes_preloaded_runs_and_roots(self):
        self.bridge._runs["child"] = {"run_id": "child", "parent_run_id": "parent"}
        self.bridge._note_run("parent", self.run)
        self.assertEqual(self.bridge._lineage_of("parent")["children"], ["child"])
        self.assertEqual(self.bridge._lineage_of(None)["children"], ["parent"])

    @patch.object(wb, "MAX_RUNS", 3)
    def test_child_order_reparent_and_eviction(self):
        note, lineage = self.bridge._note_run, self.bridge._lineage_of
        for rid in ("a", "b", "c"):
            note(rid, self.run, parent_run_id="parent")
        note("a", self.run, poll=True)
        kids = lineage("parent")["children"]
        self.assertEqual(kids, ["b", "c", "a"])
        kids.clear()
        note("c", self.run, parent_run_id="other")
        self.assertEqual(lineage("parent")["children"], ["b", "a"])
        note("d", self.run)
        self.assertEqual(lineage("parent")["children"], ["a"])
        self.assertEqual(lineage("other")["children"], ["c"])

    def test_session_list_uses_one_set_of_turn_rows(self):
        for i in range(16):
            turns = [dict(turn_id=str(j), run_id="r", state="ended", answer="done", _from_result=True)
                     for j in range(64)]
            self.bridge._sessions[i] = {"session_id": i, "turns": turns, "_turn_seq": 64}
        result, _, scratch = measure(self.bridge.sessions)
        self.assertEqual(sum(len(s["turns"]) for s in result["sessions"]), 1024)
        self.assertLess(scratch, 65536)

    def test_first_answer_does_not_index_the_whole_history(self):
        for i in range(24):
            sid = self.start(key=f"run-{i:02}-00")
            for j in range(1, 32):
                self.start(sid, key=f"run-{i:02}-{j:02}")
        _, peak, _ = measure(lambda: self.bridge._keep_answer("run-23-31", "final", from_result=True))
        self.assertEqual(self.bridge._bridged(sid)["turns"][-1]["answer"], "final")
        self.assertLess(peak, 8192)

    def test_stream_overlap_usage_and_update_counts(self):
        first, second = (json.dumps({"type": "text", "text": part}) for part in ("one", "two"))
        usage = json.dumps({"type": "result", "usage": {"output_tokens": 9}})
        self.run["output"] = {"lines": [first, "bad json", second]}
        poll = lambda: self.bridge.dispatch("run.status", {"run_id": "r"})
        with patch.object(self.bridge._widgets, "note_run_updates") as updates:
            self.assertEqual(poll()["text"], "one\n\ntwo")
            self.assertEqual(poll()["stream_lines"], 2)
            self.run["output"]["lines"] = [second, usage]
            self.run["result"] = {"text": "final", "events": [
                {"kind": "usage", "data": {"spans": {"turn": {"input_tokens": 3}}}}]}
            status = poll()
            self.assertEqual(updates.call_args_list, [call("r", count=2), call("r", count=1)])
        self.assertEqual((status["text"], status["stream_lines"]), ("final", 3))
        self.assertEqual((status["usage"]["input_tokens"], status["usage"]["output_tokens"]), (3, 9))
        self.assertNotIn("output", status["trace"])
        self.assertNotIn("text", status["trace"]["result"])
        self.assertEqual(self.run["result"]["text"], "final")

    def test_streamed_host_chrome_and_markup_are_refused(self):
        for i, title in enumerate(("approved", "<script>")):
            text = "<&>\n```s1\n" + json.dumps(_doc(1, title=title)) + "\n```"
            self.run["output"] = {"lines": [json.dumps({"type": "text", "text": text})]}
            status = self.bridge.run_status({"run_id": str(i)})
            widget, = status["widgets"]
            self.assertEqual((widget["code"], widget["stage"]), ("refused", "admission"))
            self.assertTrue(widget["detail"].startswith("$.widgets[0].title"))
            self.assertEqual(status["text"], "<&>")
            wire = _json_bytes(status)
            self.assertIn(br"\u003c\u0026\u003e", wire)
            self.assertNotIn(title.encode(), wire)

    def test_stop_refusal_precedence_and_run_surface_fence(self):
        dispatch = self.bridge.dispatch
        for op, params, code in (
            ("run.stop", None, "params"), ("run.stop", {"run_id": "/"}, "confirm"),
            ("run.stop", {"confirm": "explicit", "run_id": "/"}, "run_id"),
            ("surface.compile", {"resume": 1}, "resume"), ("_control", {}, "op"),
            ("subagent.spawn", {}, "parent_run_id"), ("run.start", {"prompt": ""}, "engine"),
        ):
            with self.assertRaises(wb.BadInput) as caught:
                dispatch(op, params)
            self.assertEqual(caught.exception.code, code)
        self.assertEqual(self.client.mock_calls, [])
        self.client.stop_run.return_value = {"state": "pending"}
        dispatch("run.stop", {"confirm": "explicit", "run_id": "r"})
        self.client.stop_run.assert_called_once_with("r")
        self.run["result"] = {"surface": _doc(1)}
        widget, = dispatch("run.status", {"run_id": "r", "resume": True})["widgets"]
        self.assertEqual((widget["code"], widget["stage"], widget["detail"]), ("refused", "stop_fence", "STOPPED"))
