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

    def test_delta_undo_log_is_o1_without_list_copies_and_preserves_order_on_rollback(self) -> None:
        # 12,000 single-character deltas append in place with O(1) per-event undo records (no whole-list copy).
        acc = StreamAccumulator()
        reader = acc._reader
        delta_line = json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "m1", "delta": "a"}})
        reader.feed(delta_line)
        buf_ref = reader.deltas["m1"]
        for _ in range(11998):
            reader.feed(delta_line)

        recorded_undo: list[tuple] = []
        orig_rpc = reader.codex_rpc

        def capture_undo(method: str, params) -> None:
            orig_rpc(method, params)
            recorded_undo.extend(reader._undo_deltas)

        with mock.patch.object(reader, "codex_rpc", side_effect=capture_undo):
            reader.feed(delta_line)

        self.assertIs(reader.deltas["m1"], buf_ref)
        self.assertEqual(len(buf_ref), 12000)
        self.assertEqual(reader.lines, 12000)
        self.assertEqual(recorded_undo, [("append", "m1", 11999, None)])
        self.assertFalse(hasattr(reader, "_saved_deltas"))

        # Atomic rollback of new, appended, and popped delta keys restores exact contents and insertion order.
        acc2 = StreamAccumulator()
        r2 = acc2._reader
        for key, chunk in (("k1", "a"), ("k2", "b1"), ("k2", "b2"), ("k3", "c")):
            r2.feed(json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": key, "delta": chunk}}))
        k2_buf = r2.deltas["k2"]
        expected_items = [("k1", ["a"]), ("k2", ["b1", "b2"]), ("k3", ["c"])]
        pre_chars, pre_lines = r2._text_chars, r2.lines

        orig_rpc2 = r2.codex_rpc

        def rpc_then_fail(method: str, params) -> None:
            orig_rpc2(method, params)
            raise RuntimeError("mid-event failure")

        # 1) New key rollback.
        with mock.patch.object(r2, "codex_rpc", side_effect=rpc_then_fail):
            with self.assertRaisesRegex(RuntimeError, "mid-event failure"):
                r2.feed(json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "k4", "delta": "z"}}))
        self.assertEqual(list(r2.deltas.items()), expected_items)
        self.assertEqual((r2._text_chars, r2.lines), (pre_chars, pre_lines))

        # 2) Appended key rollback preserves list identity and prior length.
        with mock.patch.object(r2, "codex_rpc", side_effect=rpc_then_fail):
            with self.assertRaisesRegex(RuntimeError, "mid-event failure"):
                r2.feed(json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "k2", "delta": "b3"}}))
        self.assertIs(r2.deltas["k2"], k2_buf)
        self.assertEqual(list(r2.deltas.items()), expected_items)
        self.assertEqual((r2._text_chars, r2.lines), (pre_chars, pre_lines))

        # 3) Popped middle-key rollback on item.completed preserves exact dict insertion order [k1, k2, k3].
        done_k2 = json.dumps({"type": "item.completed", "item": {"type": "agent_message", "id": "k2", "text": "B"}})
        with mock.patch.object(r2, "_append_text", side_effect=RuntimeError("append fail")):
            with self.assertRaisesRegex(RuntimeError, "append fail"):
                r2.feed(done_k2)
        self.assertEqual(list(r2.deltas.items()), expected_items)
        self.assertEqual(r2.full_text(), "a\n\nb1b2\n\nc")
        self.assertEqual((r2._text_chars, r2.lines), (pre_chars, pre_lines))

        # Retrying item.completed succeeds cleanly and drops k2 while keeping k1 then k3.
        r2.feed(done_k2)
        self.assertEqual(list(r2.deltas.items()), [("k1", ["a"]), ("k3", ["c"])])
        self.assertEqual(r2.full_text(), "B\n\na\n\nc")

        # 4) Single-key pop rollback restores sole active key cleanly.
        acc3 = StreamAccumulator()
        r3 = acc3._reader
        r3.feed(json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "solo", "delta": "hi"}}))
        done_solo = json.dumps({"type": "item.completed", "item": {"type": "agent_message", "id": "solo", "text": "HI"}})
        with mock.patch.object(r3, "_append_text", side_effect=RuntimeError("solo fail")):
            with self.assertRaisesRegex(RuntimeError, "solo fail"):
                r3.feed(done_solo)
        self.assertEqual(list(r3.deltas.items()), [("solo", ["hi"])])
        self.assertEqual(r3.lines, 1)

    @staticmethod
    def _delta_line(key: str, chunk: str) -> str:
        return json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": key, "delta": chunk}})

    @staticmethod
    def _done_line(key: str, text: str = "") -> str:
        return json.dumps({"type": "item.completed", "item": {"type": "agent_message", "id": key, "text": text}})

    def _assert_delta_links_consistent(self, reader) -> None:
        keys = list(reader.deltas)
        self.assertEqual(len(reader._delta_links), len(keys))
        if not keys:
            self.assertIs(reader._delta_head, ws._MISSING)
            self.assertIs(reader._delta_tail, ws._MISSING)
            return
        self.assertEqual((reader._delta_head, reader._delta_tail), (keys[0], keys[-1]))
        forward, cur = [], reader._delta_head
        while cur is not ws._MISSING:
            forward.append(cur)
            cur = reader._delta_links[cur][1]
        backward, cur = [], reader._delta_tail
        while cur is not ws._MISSING:
            backward.append(cur)
            cur = reader._delta_links[cur][0]
        backward.reverse()
        self.assertEqual((forward, backward), (keys, keys))

    def test_multi_key_completion_uses_constant_size_undo_and_scales_linearly(self) -> None:
        # Completing thousands of simultaneously active keys records only constant-size (prev, next) links.
        for count in (4000, 8000):
            with self.subTest(keys=count):
                reader = StreamAccumulator()._reader
                for idx in range(count):
                    reader.feed(self._delta_line(f"k{idx}", "x"))
                self._assert_delta_links_consistent(reader)
                self.assertEqual(reader._text_chars, count)

                captured_pop_records: list[tuple] = []
                orig_codex = reader.codex

                def spy_codex(line: dict, _orig=orig_codex, _buf=captured_pop_records, _r=reader) -> None:
                    _orig(line)
                    _buf.extend(_r._undo_deltas)

                mid_key = f"k{count // 2}"
                with mock.patch.object(reader, "codex", side_effect=spy_codex):
                    for key in ("k0", mid_key, f"k{count - 1}"):
                        reader.feed(self._done_line(key))

                self.assertEqual(len(captured_pop_records), 3)
                expected_neighbors = [
                    ("k0", (ws._MISSING, "k1")),
                    (mid_key, (f"k{count // 2 - 1}", f"k{count // 2 + 1}")),
                    (f"k{count - 1}", (f"k{count - 2}", ws._MISSING)),
                ]
                for rec, (exp_key, exp_links) in zip(captured_pop_records, expected_neighbors):
                    op, key, removed, link_pair = rec
                    self.assertEqual((op, key, removed, len(link_pair), link_pair), ("pop", exp_key, ["x"], 2, exp_links))

                for key in list(reader.deltas):
                    reader.feed(self._done_line(key))
                self.assertEqual((reader.deltas, reader._text_chars), ({}, 0))
                self._assert_delta_links_consistent(reader)

    def test_multi_key_and_compound_pop_rollback_preserves_order_and_links(self) -> None:
        # Head (including empty-string key), middle, tail, and compound multi-op rollbacks preserve exact order.
        reader = StreamAccumulator()._reader
        seed = [("", "zero"), ("k2", "two"), ("k3", "three"), ("k4", "four")]
        for key, chunk in seed:
            reader.feed(self._delta_line(key, chunk))
        orig_refs = {key: reader.deltas[key] for key, _ in seed}
        expected_items = [(key, [chunk]) for key, chunk in seed]
        pre_chars, pre_lines = reader._text_chars, reader.lines

        for target in ("", "k2", "k4"):
            with mock.patch.object(reader, "_append_text", side_effect=RuntimeError("rollback")):
                with self.assertRaisesRegex(RuntimeError, "rollback"):
                    reader.feed(self._done_line(target, "T"))
            self.assertEqual(list(reader.deltas.items()), expected_items)
            for key, ref in orig_refs.items():
                self.assertIs(reader.deltas[key], ref)
            self.assertEqual((reader._text_chars, reader.lines), (pre_chars, pre_lines))
            self._assert_delta_links_consistent(reader)

        def compound_then_fail(_line: dict) -> None:
            reader._pop_delta("k2")
            reader._pop_delta("k4")
            reader._append_delta("k2", "new-k2")
            reader._append_delta("k2", "-extra")
            reader._pop_delta("")
            raise RuntimeError("compound abort")

        with mock.patch.object(reader, "codex", side_effect=compound_then_fail):
            with self.assertRaisesRegex(RuntimeError, "compound abort"):
                reader.feed(json.dumps({"type": "item.completed", "item": {}}))
        self.assertEqual(list(reader.deltas.items()), expected_items)
        for key, ref in orig_refs.items():
            self.assertIs(reader.deltas[key], ref)
        self.assertEqual((reader._text_chars, reader.lines, reader.full_text()),
                         (pre_chars, pre_lines, "zero\n\ntwo\n\nthree\n\nfour"))
        self._assert_delta_links_consistent(reader)

    def test_undo_journal_memory_error_leaves_deltas_and_char_count_intact(self) -> None:
        # Injecting MemoryError when appending to _undo_deltas must leave deltas, links, and _text_chars untouched.
        class _FailingUndoList(list):
            def append(self, item) -> None:
                raise MemoryError("undo journal allocation failed")

        reader = StreamAccumulator()._reader
        for key in ("a", "b", "c"):
            reader.feed(self._delta_line(key, "1"))
        a_buf, b_buf, c_buf = reader.deltas["a"], reader.deltas["b"], reader.deltas["c"]
        self.assertEqual(reader._text_chars, 3)

        orig_codex, orig_rpc = reader.codex, reader.codex_rpc

        def fail_pop_journal(line: dict) -> None:
            reader._undo_deltas = _FailingUndoList()
            orig_codex(line)

        def fail_rpc_journal(method: str, params) -> None:
            reader._undo_deltas = _FailingUndoList()
            orig_rpc(method, params)

        done_b = self._done_line("b", "B")
        with mock.patch.object(reader, "codex", side_effect=fail_pop_journal):
            with self.assertRaises(MemoryError):
                reader.feed(done_b)
        self.assertEqual((list(reader.deltas.items()), reader._text_chars, reader.lines),
                         ([("a", ["1"]), ("b", ["1"]), ("c", ["1"])], 3, 3))
        self.assertIs(reader.deltas["b"], b_buf)
        self._assert_delta_links_consistent(reader)

        reader.feed(done_b)
        self.assertEqual((list(reader.deltas.items()), reader._text_chars, reader.lines, reader.full_text()),
                         ([("a", ["1"]), ("c", ["1"])], 3, 4, "B\n\n1\n\n1"))
        self._assert_delta_links_consistent(reader)

        new_d, append_a = self._delta_line("d", "2"), self._delta_line("a", "2")
        for line in (new_d, append_a):
            with mock.patch.object(reader, "codex_rpc", side_effect=fail_rpc_journal):
                with self.assertRaises(MemoryError):
                    reader.feed(line)
            self.assertEqual((list(reader.deltas.items()), reader._text_chars, reader.lines),
                             ([("a", ["1"]), ("c", ["1"])], 3, 4))
            self._assert_delta_links_consistent(reader)
        self.assertIs(reader.deltas["a"], a_buf)
        self.assertIs(reader.deltas["c"], c_buf)

        with mock.patch.object(reader, "_link_delta_tail", side_effect=MemoryError("link dict resize")):
            with self.assertRaises(MemoryError):
                reader.feed(new_d)
        self.assertEqual((list(reader.deltas.items()), reader._text_chars, reader.lines),
                         ([("a", ["1"]), ("c", ["1"])], 3, 4))
        self._assert_delta_links_consistent(reader)

    def test_interrupted_rollback_recovers_on_subsequent_feed_or_read(self) -> None:
        # Fault injection during each rollback allocation step must remain recoverable without state corruption.
        class _FailSetItemDict(dict):
            def __init__(self, initial, fail_key: str, failures: int = 1) -> None:
                super().__init__(initial)
                self._fail_key, self._failures = fail_key, failures

            def __setitem__(self, key, value) -> None:
                if key == self._fail_key and self._failures > 0:
                    self._failures -= 1
                    raise MemoryError(f"dict insert failed for {key!r}")
                super().__setitem__(key, value)

        def seeded_reader():
            acc = StreamAccumulator()
            for key in ("a", "b", "c"):
                acc._reader.feed(self._delta_line(key, "1"))
            return acc, acc._reader

        done_b, delta_b2 = self._done_line("b", "B"), self._delta_line("b", "2")

        # 1) MemoryError on self.deltas['b'] = removed during rollback, including a second consecutive failure.
        _, r1 = seeded_reader()
        b_ref1 = r1.deltas["b"]
        r1.deltas = _FailSetItemDict(r1.deltas, "b", failures=2)
        with mock.patch.object(r1, "_append_text", side_effect=RuntimeError("abort after pop")):
            with self.assertRaises(MemoryError):
                r1.feed(done_b)
        self.assertTrue(r1._rollback_pending and len(r1._undo_deltas) == 1)
        with self.assertRaises(MemoryError):
            r1.feed(delta_b2)
        self.assertTrue(r1._rollback_pending and r1.lines == 3)
        r1.feed(delta_b2)
        self.assertFalse(r1._rollback_pending)
        self.assertIsNone(r1._undo_deltas)
        self.assertIs(r1.deltas["b"], b_ref1)
        self.assertEqual((list(r1.deltas.items()), r1._text_chars, r1.lines),
                         ([("a", ["1"]), ("b", ["1", "2"]), ("c", ["1"])], 4, 4))
        self._assert_delta_links_consistent(r1)

        # 2) MemoryError on self._delta_links['b'] = [prev, next] inside _restore_delta_link during rollback.
        acc2, r2 = seeded_reader()
        b_ref2 = r2.deltas["b"]
        r2._delta_links = _FailSetItemDict(r2._delta_links, "b", failures=1)
        with mock.patch.object(r2, "_append_text", side_effect=RuntimeError("abort after pop")):
            with self.assertRaises(MemoryError):
                r2.feed(done_b)
        self.assertTrue(r2._rollback_pending and len(r2._undo_deltas) == 1)
        snap2 = acc2.snapshot()
        self.assertFalse(r2._rollback_pending)
        self.assertIs(r2.deltas["b"], b_ref2)
        self.assertEqual((list(r2.deltas.items()), snap2["text"], r2._text_chars, r2.lines),
                         ([("a", ["1"]), ("b", ["1"]), ("c", ["1"])], "1\n\n1\n\n1", 3, 3))
        self._assert_delta_links_consistent(r2)
        r2.feed(delta_b2)
        self.assertEqual(list(r2.deltas.items()), [("a", ["1"]), ("b", ["1", "2"]), ("c", ["1"])])
        self._assert_delta_links_consistent(r2)

        # 3) MemoryError during dict-order rebuild leaves _delta_order_dirty set until retry succeeds.
        _, r3 = seeded_reader()
        b_ref3 = r3.deltas["b"]
        orig_rebuild, fail_rebuild = r3._rebuild_delta_order, [1]

        def flaky_rebuild() -> None:
            if fail_rebuild[0] > 0:
                fail_rebuild[0] -= 1
                raise MemoryError("rebuild alloc failed")
            orig_rebuild()

        with mock.patch.object(r3, "_rebuild_delta_order", side_effect=flaky_rebuild):
            with mock.patch.object(r3, "_append_text", side_effect=RuntimeError("abort after pop")):
                with self.assertRaises(MemoryError):
                    r3.feed(done_b)
            self.assertTrue((r3._rollback_pending, r3._delta_order_dirty) == (True, True) and r3._undo_deltas == [])
            self.assertEqual(r3.full_text(), "1\n\n1\n\n1")
        self.assertFalse(r3._rollback_pending or r3._delta_order_dirty)
        self.assertIs(r3.deltas["b"], b_ref3)
        self.assertEqual((list(r3.deltas.items()), r3._text_chars, r3.lines), ([("a", ["1"]), ("b", ["1"]), ("c", ["1"])], 3, 3))
        self._assert_delta_links_consistent(r3)
        r3.feed(delta_b2)
        self.assertEqual(list(r3.deltas.items()), [("a", ["1"]), ("b", ["1", "2"]), ("c", ["1"])])
        self._assert_delta_links_consistent(r3)

        # 4) MemoryError during slice truncation of >=9 text/tool blocks still persists pending rollback and recovers.
        class _FailDelSliceList(list):
            def __init__(self, initial) -> None:
                super().__init__(initial)
                self._failures = 1

            def __delitem__(self, key) -> None:
                if self._failures > 0:
                    self._failures -= 1
                    raise MemoryError("list_resize shrink failed")
                super().__delitem__(key)

        r4 = StreamAccumulator()._reader
        r4.feed(json.dumps({"type": "assistant", "message": {"content": [
            {"type": "text", "text": "base"}, {"type": "tool_use", "id": "t_base", "name": "ls", "input": {}},
        ]}}))
        r4.text, r4.tools = _FailDelSliceList(r4.text), _FailDelSliceList(r4.tools)
        blocks = [{"type": "text", "text": f"x{i}"} for i in range(9)] + [
            {"type": "tool_use", "id": f"t{i}", "name": "sh", "input": {}} for i in range(9)
        ] + [{"type": "tool_use", "id": "t_fail", "name": "sh", "input": {}}]
        orig_clip, clip_calls = ws._clip, [0]

        def fail_tenth_clip(val, limit=ws.MAX_TOOL_TEXT):
            clip_calls[0] += 1
            if clip_calls[0] == 10:
                raise RuntimeError("abort after 9 text + 9 tools")
            return orig_clip(val, limit)

        with mock.patch.object(ws, "_clip", side_effect=fail_tenth_clip):
            with self.assertRaises(MemoryError):
                r4.feed(json.dumps({"type": "assistant", "message": {"content": blocks}}))
        self.assertTrue(r4._rollback_pending)
        # First retry hits tools slice MemoryError (still pending); second retry completes rollback and applies 'ok'.
        with self.assertRaises(MemoryError):
            r4.feed(_txt("ok"))
        self.assertTrue(r4._rollback_pending and len(r4.text) == 1)
        r4.feed(_txt("ok"))
        self.assertFalse(r4._rollback_pending)
        self.assertEqual((r4.text, len(r4.tools), list(r4.by_id), r4._text_chars, r4.lines),
                         (["base", "ok"], 1, ["t_base"], 6, 2))

        # 5) Direct _Reader entry points (tool, claude, codex, codex_rpc) finish pending rollback before mutating.
        for mode in ("codex_rpc", "codex", "claude", "tool"):
            with self.subTest(entry=mode):
                _, r5 = seeded_reader()
                r5.deltas = _FailSetItemDict(r5.deltas, "b", failures=1)
                with mock.patch.object(r5, "_append_text", side_effect=RuntimeError("abort")):
                    with self.assertRaises(MemoryError):
                        r5.feed(done_b)
                self.assertTrue(r5._rollback_pending)
                if mode == "codex_rpc":
                    r5.codex_rpc("item/agentMessage/delta", {"itemId": "b", "delta": "2"})
                    self.assertEqual((list(r5.deltas.items()), r5._text_chars, r5.full_text()),
                                     ([("a", ["1"]), ("b", ["1", "2"]), ("c", ["1"])], 4, "1\n\n12\n\n1"))
                elif mode == "codex":
                    r5.codex({"type": "item.completed", "item": {"type": "agent_message", "id": "b", "text": "B"}})
                    self.assertEqual((list(r5.deltas.items()), r5._text_chars, r5.full_text()),
                                     ([("a", ["1"]), ("c", ["1"])], 3, "B\n\n1\n\n1"))
                elif mode == "claude":
                    r5.claude({"type": "assistant", "message": {"content": [{"type": "text", "text": "Z"}]}})
                    self.assertEqual((list(r5.deltas.items()), r5._text_chars, r5.full_text()),
                                     ([("a", ["1"]), ("b", ["1"]), ("c", ["1"])], 4, "Z\n\n1\n\n1\n\n1"))
                else:
                    r5.tool("tu1", "bash", {"cmd": "ls"})
                    self.assertEqual((list(r5.deltas.items()), r5._text_chars, list(r5.by_id)),
                                     ([("a", ["1"]), ("b", ["1"]), ("c", ["1"])], 3, ["tu1"]))
                self.assertFalse(r5._rollback_pending)
                self._assert_delta_links_consistent(r5)


if __name__ == "__main__":
    unittest.main()
