#!/usr/bin/env python3
"""Regression tests for workspace_stream hardening: invalid tool IDs, atomic recovery, usage, deltas, _clip."""

from __future__ import annotations

import io
import json
import math
import unittest
from unittest import mock

from recursion_core.gui import workspace_stream as ws
from recursion_core.gui.workspace import Workspace
from recursion_core.gui.workspace_stream import StreamAccumulator, read_stream, usage_of


class _StubClient:
    """In-memory control client serving mutable run.status output tails."""

    def __init__(self) -> None:
        self.output = {"lines": [], "bytes": 0, "complete": False}

    def control(self, method: str, params: dict) -> dict:
        if method == "run.status":
            return {
                "code": "ok",
                "run": {
                    "run_id": params["run_id"],
                    "engine": "claude_code",
                    "state": "running",
                    "tenant": "default",
                    "output": dict(self.output),
                },
            }
        if method == "run.list":
            return {"code": "ok", "runs": []}
        return {"code": "method_unknown", "detail": method}


def _wsgi_dispatch(app: Workspace, op: str, params: dict) -> tuple[str, dict]:
    raw = json.dumps({"op": op, "params": params}).encode("utf-8")
    env = {
        "CONTENT_LENGTH": str(len(raw)),
        "CONTENT_TYPE": "application/json",
        "wsgi.input": io.BytesIO(raw),
    }
    captured: list[str] = []

    def start_response(status: str, _headers: list) -> None:
        captured.append(status)

    chunks = app.serve(env, "POST", "/api/workspace/dispatch", start_response)
    return captured[0], json.loads(b"".join(chunks).decode("utf-8"))


def _txt(label: str) -> str:
    return json.dumps({"type": "text", "text": label})


def _lf_size(lines: list[str]) -> int:
    return sum(len(item.encode("utf-8")) + 1 for item in lines)


class WorkspaceStreamInvalidToolIdTests(unittest.TestCase):
    def test_non_string_tool_use_ids_do_not_crash_and_valid_ids_still_match(self) -> None:
        invalid_ids = ([], ["tu_1"], {}, {"id": "tu_1"}, None, 123, True, "")
        lines = [
            json.dumps({
                "type": "assistant",
                "message": {
                    "content": [
                        {"type": "text", "text": "A"},
                        {"type": "tool_use", "id": "tu_ok", "name": "read", "input": {"path": "x"}},
                    ]
                },
            }),
        ]
        for bad_id in invalid_ids:
            lines.append(
                json.dumps({
                    "type": "user",
                    "message": {
                        "content": [
                            {"type": "tool_result", "tool_use_id": bad_id, "content": "ignored"},
                        ]
                    },
                })
            )
        lines.append(
            json.dumps({
                "type": "user",
                "message": {
                    "content": [
                        {"type": "tool_result", "tool_use_id": "tu_ok", "content": "ok-output"},
                    ]
                },
            })
        )
        snap = read_stream({"lines": lines, "bytes": _lf_size(lines), "complete": False})
        self.assertEqual(snap["text"], "A")
        self.assertEqual(snap["lines"], len(lines))
        self.assertEqual(len(snap["tools"]), 1)
        self.assertEqual(snap["tools"][0]["id"], "tu_ok")
        self.assertEqual(snap["tools"][0]["output"], "ok-output")
        self.assertEqual(snap["tools"][0]["status"], "done")

    def test_wsgi_repeated_overlapping_tails_with_invalid_tool_ids_return_200_once(self) -> None:
        client = _StubClient()
        app = Workspace(client)
        line_a = _txt("A")
        bad_list = json.dumps({
            "type": "user",
            "message": {"content": [{"type": "tool_result", "tool_use_id": []}]},
        })
        bad_dict = json.dumps({
            "type": "user",
            "message": {"content": [{"type": "tool_result", "tool_use_id": {"nested": 1}}]},
        })
        bad_null = json.dumps({
            "type": "user",
            "message": {"content": [{"type": "tool_result", "tool_use_id": None}]},
        })
        bad_int = json.dumps({
            "type": "user",
            "message": {"content": [{"type": "tool_result", "tool_use_id": 123}]},
        })
        use_ok = json.dumps({
            "type": "assistant",
            "message": {"content": [{"type": "tool_use", "id": "t1", "name": "ls", "input": {}}]},
        })
        res_ok = json.dumps({
            "type": "user",
            "message": {"content": [{"type": "tool_result", "tool_use_id": "t1", "content": "done-1"}]},
        })
        line_b = _txt("B")

        tail_1 = [line_a, bad_list]
        client.output = {"lines": tail_1, "bytes": _lf_size(tail_1), "complete": False}

        for _ in range(3):
            status, body = _wsgi_dispatch(app, "run.status", {"run_id": "run-1"})
            self.assertEqual(status, "200 OK", body)
            self.assertEqual(body["text"], "A")
            self.assertEqual(body["stream_lines"], 2)

        tail_2 = [line_a, bad_list, bad_dict, bad_null, bad_int, use_ok, res_ok, line_b]
        client.output = {"lines": tail_2, "bytes": _lf_size(tail_2), "complete": False}

        for _ in range(2):
            status, body = _wsgi_dispatch(app, "run.status", {"run_id": "run-1"})
            self.assertEqual(status, "200 OK", body)
            self.assertEqual(body["text"], "A\n\nB")
            self.assertEqual(body["stream_lines"], 8)
            self.assertEqual(len(body["tools"]), 1)
            self.assertEqual(body["tools"][0]["output"], "done-1")
            self.assertEqual(body["tools"][0]["status"], "done")

    def test_partial_batch_recovery_zero_overlap_moving_tail_and_stale_snapshot(self) -> None:
        # Case 1 (P1-1): 50 A then 50 B failing before B[2], retry exact 50 B -> exact 100 lines.
        acc1 = StreamAccumulator()
        rec_a = _txt("A")
        rec_b = _txt("B")
        size_a = len(rec_a.encode("utf-8")) + 1
        size_b = len(rec_b.encode("utf-8")) + 1
        acc1.ingest({"lines": [rec_a] * 50, "bytes": 50 * size_a, "complete": False})
        self.assertEqual(acc1.line_count, 50)

        orig_feed1 = acc1._reader.feed
        seen_b = [0]

        def fail_third_b(raw: str) -> None:
            if raw == rec_b:
                seen_b[0] += 1
                if seen_b[0] == 3:
                    raise RuntimeError("boom at B[2]")
            orig_feed1(raw)

        with mock.patch.object(acc1._reader, "feed", side_effect=fail_third_b):
            with self.assertRaisesRegex(RuntimeError, "boom at B\\[2\\]"):
                acc1.ingest({"lines": [rec_b] * 50, "bytes": 50 * size_a + 50 * size_b, "complete": False})
        self.assertEqual(acc1.line_count, 52)
        snap1 = acc1.ingest({"lines": [rec_b] * 50, "bytes": 50 * size_a + 50 * size_b, "complete": False})
        self.assertEqual(snap1["lines"], 100)
        self.assertEqual(snap1["text"].split("\n\n"), ["A"] * 50 + ["B"] * 50)

        # Case 2 (P1-1): Initial 50 identical X fails before record 3, then poll arrives after record 51 -> 51 lines.
        acc2 = StreamAccumulator()
        rec_x = _txt("X")
        size_x = len(rec_x.encode("utf-8")) + 1
        orig_feed2 = acc2._reader.feed
        seen_x = [0]

        def fail_third_x(raw: str) -> None:
            seen_x[0] += 1
            if seen_x[0] == 3:
                raise RuntimeError("boom at X[2]")
            orig_feed2(raw)

        with mock.patch.object(acc2._reader, "feed", side_effect=fail_third_x):
            with self.assertRaisesRegex(RuntimeError, "boom at X\\[2\\]"):
                acc2.ingest({"lines": [rec_x] * 50, "bytes": 50 * size_x, "complete": False})
        self.assertEqual(acc2.line_count, 2)
        snap2 = acc2.ingest({"lines": [rec_x] * 50, "bytes": 51 * size_x, "complete": False})
        self.assertEqual(snap2["lines"], 51)
        self.assertEqual(snap2["text"].split("\n\n"), ["X"] * 51)

        # Case 3 (P1-1): Initial ABCDE fails before C, receive older A snapshot, then retry ABCDE -> exact 5 lines.
        acc3 = StreamAccumulator()
        abcde = [_txt(ch) for ch in "ABCDE"]
        size_abcde = _lf_size(abcde)
        size_only_a = _lf_size(abcde[:1])
        orig_feed3 = acc3._reader.feed
        fail_c = [True]

        def flaky_c(raw: str) -> None:
            if raw == abcde[2] and fail_c[0]:
                raise RuntimeError("boom at C")
            orig_feed3(raw)

        with mock.patch.object(acc3._reader, "feed", side_effect=flaky_c):
            with self.assertRaisesRegex(RuntimeError, "boom at C"):
                acc3.ingest({"lines": abcde, "bytes": size_abcde, "complete": False})
        self.assertEqual(acc3.line_count, 2)
        stale_snap = acc3.ingest({"lines": abcde[:1], "bytes": size_only_a, "complete": False})
        self.assertEqual(stale_snap["lines"], 2)
        self.assertEqual(stale_snap["text"], "A\n\nB")
        fail_c[0] = False
        snap3 = acc3.ingest({"lines": abcde, "bytes": size_abcde, "complete": True})
        self.assertEqual(snap3["lines"], 5)
        self.assertEqual(snap3["text"].split("\n\n"), list("ABCDE"))
        self.assertTrue(snap3["complete"])

        # Case 4: Partial trailing write during retry after initial failure still recovers exact line 51.
        acc4 = StreamAccumulator()
        orig_feed4 = acc4._reader.feed
        seen_4 = [0]

        def fail_third_4(raw: str) -> None:
            seen_4[0] += 1
            if seen_4[0] == 3:
                raise RuntimeError("boom4")
            orig_feed4(raw)

        with mock.patch.object(acc4._reader, "feed", side_effect=fail_third_4):
            with self.assertRaises(RuntimeError):
                acc4.ingest({"lines": [rec_x] * 50, "bytes": 50 * size_x, "complete": False})
        snap4_partial = acc4.ingest({"lines": [rec_x] * 50, "bytes": 50 * size_x + 7, "complete": False})
        self.assertEqual(snap4_partial["lines"], 50)
        snap4_done = acc4.ingest({"lines": [rec_x] * 50, "bytes": 51 * size_x, "complete": False})
        self.assertEqual(snap4_done["lines"], 51)

    def test_failed_event_rolls_back_partial_mutations_atomically(self) -> None:
        # P2-1: assistant event with text C followed by tool_use that fails inside _clip.
        acc = StreamAccumulator()
        ev_a = _txt("A")
        ev_b = _txt("B")
        ev_c = json.dumps({
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "text", "text": "C"},
                    {"type": "tool_use", "id": "tu_c", "name": "bash", "input": {"cmd": "echo hi"}},
                ]
            },
        })
        ev_d = _txt("D")
        ev_e = _txt("E")
        batch = [ev_a, ev_b, ev_c, ev_d, ev_e]
        size_all = _lf_size(batch)

        orig_clip = ws._clip
        fail_once = [True]

        def flaky_clip(value, limit=ws.MAX_TOOL_TEXT):
            if fail_once[0]:
                fail_once[0] = False
                raise RuntimeError("transient clip error")
            return orig_clip(value, limit)

        with mock.patch.object(ws, "_clip", side_effect=flaky_clip):
            with self.assertRaisesRegex(RuntimeError, "transient clip error"):
                acc.ingest({"lines": batch, "bytes": size_all, "complete": False})

        # Immediately after the failure, C and tu_c must NOT be partially committed.
        mid = acc.snapshot()
        self.assertEqual(mid["lines"], 2)
        self.assertEqual(mid["text"].split("\n\n"), ["A", "B"])
        self.assertEqual(mid["tools"], [])

        # Retrying the batch commits C, D, E cleanly without duplicating C.
        done = acc.ingest({"lines": batch, "bytes": size_all, "complete": True})
        self.assertEqual(done["lines"], 5)
        self.assertEqual(done["text"].split("\n\n"), ["A", "B", "C", "D", "E"])
        self.assertEqual(len(done["tools"]), 1)
        self.assertEqual(done["tools"][0]["id"], "tu_c")

        # Also verify multi-tool_result rollback inside a single user event.
        acc2 = StreamAccumulator()
        init_tools = json.dumps({
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "tool_use", "id": "t1", "name": "a", "input": {}},
                    {"type": "tool_use", "id": "t2", "name": "b", "input": {}},
                ]
            },
        })
        acc2.ingest({"lines": [init_tools], "bytes": _lf_size([init_tools]), "complete": False})
        both_res = json.dumps({
            "type": "user",
            "message": {
                "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": "out-1"},
                    {"type": "tool_result", "tool_use_id": "t2", "content": "out-2"},
                ]
            },
        })
        calls = [0]

        def fail_second_clip(value, limit=ws.MAX_TOOL_TEXT):
            calls[0] += 1
            if calls[0] == 2:
                raise RuntimeError("second block failed")
            return orig_clip(value, limit)

        with mock.patch.object(ws, "_clip", side_effect=fail_second_clip):
            with self.assertRaisesRegex(RuntimeError, "second block failed"):
                acc2.ingest({"lines": [init_tools, both_res], "bytes": _lf_size([init_tools, both_res])})
        mid2 = acc2.snapshot()
        self.assertEqual(mid2["lines"], 1)
        self.assertEqual(mid2["tools"][0]["status"], "running")
        self.assertEqual(mid2["tools"][0]["output"], "")

    def test_usage_of_validates_streamed_values_and_prevents_overflow(self) -> None:
        # P2-4: malformed streamed token counts must be ignored with None cache_hit_pct.
        for bad in ({}, "1", True, False, -1, 1.5, 1e308, float("inf"), float("nan"), [1]):
            with self.subTest(bad=bad):
                got = usage_of({}, {"usage": {"input_tokens": 3, "cache_read_tokens": bad}})
                self.assertEqual(got["input_tokens"], 3)
                self.assertIsNone(got["cache_read_tokens"])
                self.assertIsNone(got["cache_hit_pct"])

        # Valid large bounded integers compute accurate finite cache_hit_pct without overflow.
        big = ws._COUNT_MAX
        got_big = usage_of({}, {"usage": {"input_tokens": big, "cache_read_tokens": big, "cost_usd": 1.25}})
        self.assertEqual(got_big["cache_hit_pct"], 50.0)
        self.assertEqual(got_big["cost_usd"], 1.25)
        self.assertTrue(math.isfinite(got_big["cache_hit_pct"]))

        # Malformed cost_usd values (inf, nan, negative, bool, huge) are ignored cleanly.
        for bad_cost in (float("inf"), float("nan"), -0.5, True, "0.5", 1e308):
            with self.subTest(bad_cost=bad_cost):
                got_c = usage_of({}, {"usage": {"cost_usd": bad_cost}})
                self.assertIsNone(got_c["cost_usd"])
                self.assertIsNone(got_c["source"])

    def test_completed_delta_ids_do_not_accumulate_or_duplicate_reused_id(self) -> None:
        # P2-5: 1,000 delta + completed pairs with same ID followed by 1 delta -> 1 active delta, 1 'd'.
        acc = StreamAccumulator()
        delta_line = json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "X", "delta": "d"}})
        done_line = json.dumps({"type": "item.completed", "item": {"type": "agent_message", "id": "X", "text": ""}})
        for _ in range(1000):
            acc._reader.feed(delta_line)
            acc._reader.feed(done_line)
        acc._reader.feed(delta_line)
        snap = acc.snapshot()
        self.assertEqual(len(acc._reader.deltas), 1)
        self.assertEqual(snap["text"], "d")
        self.assertFalse(hasattr(acc._reader, "delta_order"))

    def test_clip_edge_limits_combining_marks_and_newlines(self) -> None:
        # NIT-1: explicit non-negative int contract, combining cluster safety, no double newline.
        sample = "e\u0301\nXYZ"
        self.assertEqual(ws._clip(sample, 0), "[... 6 more characters]")
        self.assertEqual(ws._clip(sample, 1), "[... 6 more characters]")
        self.assertEqual(ws._clip(sample, 2), "e\u0301\n[... 4 more characters]")
        self.assertEqual(ws._clip(sample, 3), "e\u0301\n[... 3 more characters]")
        self.assertEqual(ws._clip(sample, 6), sample)
        for bad_limit in (-1, 1.5, None, True, "3"):
            with self.subTest(bad_limit=bad_limit):
                with self.assertRaises(ValueError):
                    ws._clip(sample, bad_limit)


if __name__ == "__main__":
    unittest.main()
