"""JSONL boundaries, cumulative text and repeated error frames in fleet CLI turns."""

import json
import unittest
from collections import UserDict
from unittest.mock import patch

from recursion_core.routes import _fleet_drivers as fd
from recursion_core.routes import contract as c
from recursion_core.routes.tests.fakes import FakeClock, FakeProcess, request


class FleetStreamTests(unittest.TestCase):
    def turn(self, *frames):
        clock = FakeClock(10.0)
        return fd.drive_jsonl_turn("pi", FakeProcess(frames, clock), request(engine="pi", model="m"), 100.0,
                                   [], clock=clock, wall_clock=clock)

    def test_one_json_object_and_only_json_whitespace(self):
        def read(line):
            return fd._read_json_object(FakeProcess([line]), 10.0, lambda: 0.0)

        obj = '{"t":"\\u007d","v":2,"v":3}'
        for line in (obj, obj + "\n", obj + "\t\r\n ", " " + obj, obj.encode(), obj.encode("utf-16")):
            with self.subTest(line=line):
                self.assertEqual(read(line), {"t": "}", "v": 3})
        for line in ("", "{", "\ufeff{}", "{}{}", "{}\n{}", "{}\0", "{}\v", "{}\u00a0", "{}\n x", " " + obj + ","):
            with self.subTest(line=line), self.assertRaisesRegex(fd._Protocol, "^stdout line is not JSON$"):
                read(line)
        for line in ("[]", "null", "true", '"{}"'):
            with self.subTest(line=line), self.assertRaisesRegex(fd._Protocol, "^stdout line is not a JSON object$"):
                read(line)
        self.assertIsNone(read(None))
        with patch.object(fd.json, "loads", side_effect=RecursionError) as loads:
            with self.assertRaisesRegex(fd._Protocol, "^stdout line is not JSON$"):
                read(obj)
            loads.assert_called_once_with(obj)

    def test_whole_messages_match_only_the_entire_stream(self):
        def whole(content, **fields):
            return {"type": "message", "role": "assistant", "content": content, **fields}

        parts = [{"type": "text", "text": "b"}, {"type": "image", "text": "ignore"},
                 {"type": "text", "text": "\U0001f340"}]
        answer = self.turn(
            {"type": "delta", "text": "a"}, whole(parts, delta=True), whole("ab\U0001f340"),
            whole("abX"), whole("ab\U0001f340abX"), {"type": "text", "text": ""},
            {"type": "item.completed", "item": {"type": "agentMessage", "text": "!"}},
            {"type": "message_end", "message": {"role": "assistant", "content": "z"}},
            whole("ab\U0001f340abX!z"), whole("z"), {"type": "result", "text": "ignored"})
        self.assertIsNone(answer["code"])
        self.assertEqual(answer["text"], "ab\U0001f340abX!zz")
        empty = self.turn({"type": "delta", "text": ""}, {"type": "result", "result": "fallback"})
        self.assertEqual(empty["text"], "")

    def test_long_stream_with_interspersed_full_replays(self):
        pieces = [f"{i:04}" for i in range(4096)]
        frames = []
        for i, piece in enumerate(pieces, 1):
            frames.append({"type": "message", "role": "assistant", "content": piece})
            if i & (i - 1) == 0:
                frames.extend([{"type": "delta", "text": ""}] * 16)
                frames.append({"type": "message", "role": "assistant", "content": "".join(pieces[:i])})
        result = self.turn(*frames, {"type": "turn.completed"})
        self.assertEqual(result["text"], "".join(pieces))

    def test_unbound_error_builds_one_key_for_all_three_counts(self):
        frame = {"type": "error", "error": {"status": 429, "retry_after_s": 6, "scope": "model", "model": "m"}}
        with patch.object(fd, "_error_key", wraps=fd._error_key) as key:
            result = self.turn(frame)
            key.assert_called_once_with(frame, 100.0)
        self.assertEqual(result["code"], c.PLAN_LIMIT)
        self.assertEqual(result["limit"], {"model": "m", "scope": "model", "source": "pi.error", "reset_at": 16.0})

    def test_result_tag_precedence_and_model_text_isolation(self):
        for fields, code, detail in (
            ({"result": "quota exhausted"}, None, ""),
            ({"code": "transport_error"}, c.ENGINE_ERROR, "transport_error"),
            ({"error": "unknown", "message": "quota exhausted"}, c.SHORT_FAULT, "untyped quota-like text on m"),
            ({"error": {"type": "unauthorized", "message": "quota exhausted"}}, c.AUTH_FAILED, "unauthorized"),
            ({"error": {"type": "unauthorized", "status": 429}}, c.PLAN_LIMIT, "typed limit"),
        ):
            with self.subTest(fields=fields):
                result = self.turn({"type": "result", **fields})
                self.assertEqual((result["code"], result["detail"]), (code, detail))

    def test_nested_error_fallback_preserves_falsy_values(self):
        inner = UserDict(type=0, code="", message="", status=0, scope=None, model=None)
        frame = UserDict(error=inner, code="rate_limit", status=429, model="m", scope="model")
        self.assertEqual(fd._error_fields(frame), ("", 0, "", inner))
        self.assertEqual(fd._limit_bucket(inner, frame), ("m", True))
        self.assertFalse(fd._is_limit_error(frame))

    def test_newest_bucket_order_is_independent_of_reset_and_input_ownership(self):
        def limit(model, reset):
            return {"scope": "model", "model": model, "reset_at": reset, "source": "pi.limit"}

        old = {**limit("b", 30), "other_limits": [limit("a", 50)]}
        new = {**limit("a", 20), "other_limits": [limit("c", 40)]}
        merged = fd._merge_limit(new, old)
        self.assertEqual(merged, {**limit("a", 50), "other_limits": [limit("b", 30), limit("c", 40)]})
        merged["reset_at"] = 99
        for signal in merged["other_limits"]:
            signal.clear()
        self.assertEqual(old, {**limit("b", 30), "other_limits": [limit("a", 50)]})
        self.assertEqual(new, {**limit("a", 20), "other_limits": [limit("c", 40)]})

    def test_model_whitespace_and_wire_payload(self):
        for char in (" ", "\t", "\n", "\x1c", "\x85", "\u00a0", "\u2007", "\u2028", "\u3000", "\ud800"):
            with self.subTest(char=char), self.assertRaises(c.RouteError) as caught:
                fd.validate_model("a" + char + "b")
            self.assertEqual((caught.exception.code, caught.exception.detail), (c.LAUNCH_REFUSED, "model"))
        process = FakeProcess(['{"type":"result"}'])
        sent = []
        process.send = sent.append
        req = request(engine="grok", rid="x", model="a\u200bb", prompt='hi\n"\u03c0"')
        fd.drive_jsonl_turn("grok", process, req, 2, [], clock=lambda: 1, wall_clock=lambda: 1)
        self.assertEqual(sent, [json.dumps({"type": "user", "request_id": "x", "model": "a\u200bb",
                                           "prompt": 'hi\n"\u03c0"'})])
        self.assertTrue(process.stdin_closed)


if __name__ == "__main__":
    unittest.main()
