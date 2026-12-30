"""Fleet JSONL driver and breaker bounds: nothing the vendor said is dropped, shortened or misattributed.

* ``agent_end`` keeps the text and usage of every assistant message, without repeating streamed text.
* A typed 429 keeps the vendor's reset when a later or malformed hint carries none, but only for its own
  bucket: an explicit connection-wide 429 is never dropped for a model's.
* A further limit on an open connection never shortens the wait already recorded.
* A model family is a whole word of the model id, not a substring.
"""

from __future__ import annotations

import json
import random
import time
import tracemalloc
import unittest
from itertools import combinations

from recursion_core.routes import _fleet_drivers as fd
from recursion_core.routes import _fleet_reconcile as fr
from recursion_core.routes import contract as c
from recursion_core.routes.base import Deadline
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.service import RouteService
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, FakeProcess, request

CONN = "subscription:A"


def assistant(text: object, **extra) -> dict:
    content = [{"type": "text", "text": text}] if isinstance(text, str) else text
    return {"role": "assistant", "content": content, "stopReason": "stop", **extra}


def delta(text: str) -> dict:
    return {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "delta": text}}


def failed(**extra) -> dict:
    return {"role": "assistant", "content": [], "stopReason": "error", **extra}


class DriverCase(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()

    def drive(self, *script: dict, wall=None) -> dict:
        req = request(engine="pi", model="m", kind="api_key", conn_id="k", credential_env="K")
        return fd.drive_jsonl_turn("pi", FakeProcess(script, self.clock), req, self.clock() + 60.0, [],
                                   clock=self.clock, wall_clock=wall or self.clock)

    def assert_text(self, expected: str, *script: dict) -> dict:
        res = self.drive(*script)
        self.assertEqual((res["status"], res["code"], res["text"]), ("ok", None, expected))
        return res

    def assert_reset(self, wait_s: float, *script: dict) -> dict:
        res = self.drive(*script)
        self.assertEqual(res["code"], c.PLAN_LIMIT)
        self.assertEqual(res["limit"]["reset_at"], self.clock() + wait_s)
        return res["limit"]


class AgentEndMessagesTest(DriverCase):
    def test_every_assistant_message_is_kept_in_order(self) -> None:
        self.assert_text("One. Two. Three.", {"type": "agent_end", "messages": [
            {"role": "user", "content": "PROMPT"},
            assistant("One. "),
            {"role": "toolResult", "content": [{"type": "text", "text": "TOOL"}]},
            assistant([{"type": "thinking", "thinking": "HIDDEN"}, {"type": "text", "text": "Two. "}]),
            assistant("Three."),
        ]})

    def test_a_message_the_stream_never_carried_is_added(self) -> None:
        both = {"type": "agent_end", "messages": [assistant("One. "), assistant("Two.")]}
        for name, streamed in (("first", "One. "), ("last", "Two."), ("cut short", "One. Tw")):
            with self.subTest(streamed=name):
                self.assert_text("One. Two.", delta(streamed), both)

    def test_streamed_text_is_never_repeated_or_lost(self) -> None:
        streamed = [{"type": "message_start"}, delta("One. "),
                    {"type": "message_end", "message": assistant("One. ")},
                    {"type": "message_start"}, delta("Two."),
                    {"type": "message_end", "message": assistant("Two.")}]
        for name, messages in (("all", [assistant("One. "), assistant("Two.")]), ("last only", [assistant("Two.")]),
                               ("none", []), ("unrelated", [assistant("Other")]), ("malformed", [None, 3, "x"])):
            with self.subTest(messages=name):
                self.assert_text("One. Two.", *streamed, {"type": "agent_end", "messages": messages})

    def test_every_message_usage_is_kept_but_reported_usage_is_not_repeated(self) -> None:
        messages = [assistant("a", usage={"input": 10, "output": 2}), assistant("b", usage={"input": 30, "output": 4})]

        def inputs(res: dict) -> list:
            return [ev["data"]["spans"]["turn"]["input_tokens"]["value"]
                    for ev in res["events"] if ev["kind"] == "usage"]

        end = {"type": "agent_end", "messages": messages}
        self.assertEqual(inputs(self.assert_text("ab", end)), [10, 30])
        streamed = [{"type": "message_end", "message": message} for message in messages]
        self.assertEqual(inputs(self.assert_text("ab", *streamed, end)), [10, 30])

    def test_a_message_missing_between_streamed_ones_is_put_in_its_place(self) -> None:
        def message(*deltas: str) -> list[dict]:
            return [{"type": "message_start"}, *map(delta, deltas),
                    {"type": "message_end", "message": assistant("".join(deltas))}]

        streams = {
            "deltas only": [delta("A1 "), delta("C3")],
            "one frame": [delta("A1 C3")],
            "message ends": [{"type": "message_end", "message": assistant(text)} for text in ("A1 ", "C3")],
            "whole messages": [*message("A", "1 "), *message("C", "3")],
            "last cut short": [*message("A1 "), {"type": "message_start"}, delta("C")],
            "first cut short": [{"type": "message_start"}, delta("A"), *message("C3")],
        }
        for name, streamed in streams.items():
            with self.subTest(stream=name):
                self.assert_text("A1 B2 C3", *streamed, {"type": "agent_end", "messages": [
                    assistant("A1 "), {"role": "user", "content": "U"}, assistant("B2 "), assistant("C3")]})
        self.assert_text("ABCDE", delta("B"), delta("D"), {"type": "agent_end", "messages": [
            assistant(text) for text in "ABCDE"]})

    def test_a_payload_that_lacks_streamed_text_changes_nothing(self) -> None:
        for name, texts in (("other order", ["C3", "B2 ", "A1 "]), ("no last", ["A1 ", "B2 "]),
                            ("no first", ["B2 ", "C3"]), ("letters only", ["A", "11", " x", "C", "33"])):
            with self.subTest(payload=name):
                self.assert_text("A1 C3", delta("A1 "), delta("C3"),
                                 {"type": "agent_end", "messages": [assistant(text) for text in texts]})

    def test_usage_the_stream_lacked_is_added_message_by_message(self) -> None:
        def used(text: str, count: int) -> dict:
            return assistant(text, usage={"input": count})

        def ended(*messages: dict) -> list[dict]:
            return [{"type": "message_end", "message": message} for message in messages]

        a, b, d = used("A", 10), used("B", 30), used("D", 50)
        frame = {"type": "usage", "usage": {"input": 10}}
        cases = {
            "first streamed": (ended(a), [a, b], [10, 30]),
            "middle missing": (ended(a, d), [a, b, d], [10, 50, 30]),
            "last streamed": (ended(b), [a, b], [30, 10]),
            "streamed without usage": (ended(assistant("A"), b), [a, b], [30, 10]),
            "only the new message": (ended(a), [b], [10, 30]),
            "equal counts": (ended(a), [a, used("B", 10)], [10, 10]),
            "equal messages": (ended(a), [a, a], [10, 10]),
            "equal text": (ended(used("A", 30)), [a, used("A", 30)], [30, 10]),
            "no text": (ended(used("", 10)), [used("", 10), used("", 30)], [10, 30]),
            "corrected count": (ended(a), [used("A", 12), b], [10, 30]),
            "usage frame of one message": ([frame], [a, b], [10, 30]),
            "usage frame of the whole turn": ([{"type": "usage", "usage": {"input": 40}}], [a, b], [40]),
        }
        for name, (streamed, messages, expected) in cases.items():
            with self.subTest(case=name):
                res = self.drive(*streamed, {"type": "agent_end", "messages": messages})
                self.assertEqual([ev["data"]["spans"]["turn"]["input_tokens"]["value"]
                                  for ev in res["events"] if ev["kind"] == "usage"], expected)


    def test_a_complete_message_is_not_a_prefix_of_another(self) -> None:
        def ended(*texts: str) -> list[dict]:
            return [{"type": "message_end", "message": assistant(text)} for text in texts]

        def whole(text: str) -> list[dict]:
            return [{"type": "message_start"}, delta(text), *ended(text)]

        def end(*texts: str) -> dict:
            return {"type": "agent_end", "messages": [assistant(text) for text in texts]}

        greek = end("Alpha", "Beta", "Charlie")
        self.assert_text("AC", *ended("A", "C"), greek)
        self.assert_text("AC", *whole("A"), *whole("C"), greek)
        self.assert_text("A", *ended("A"), greek)
        self.assert_text("AC", *ended("A"), {"type": "message_start"}, delta("C"), greek)
        self.assert_text("ABC", *ended("A", "C"), end("A", "B", "C"))
        # Text that was cut short is still a prefix, also when the finished message has more of it.
        self.assert_text("AlphaBetaCharlie", *whole("Alpha"), {"type": "message_start"}, delta("Ch"), greek)
        self.assert_text("AlphaBetaCharlie", {"type": "message_start"}, delta("Al"), *ended("Alpha"), greek)

    def test_repeated_text_is_put_in_order_in_linear_time(self) -> None:
        def compared(size: int) -> int:
            """How many places of the piece are compared: a step count, so a busy machine cannot fail it."""
            calls = 0

            class Counted(str):
                __slots__ = ()

                def __getitem__(self, place) -> str:
                    nonlocal calls
                    calls += 1
                    return str.__getitem__(self, place)

            for pair in ("ab", ("ab", "cd")):  # the reached offsets have no gaps, or have gaps
                finals = [pair[i % 2] for i in range(size)]
                piece = pair[0] * (size // 2)
                self.assertTrue(fr._in_message_order([(Counted(piece), False)], finals))
                self.assertFalse(fr._in_message_order([(Counted(piece + pair[0]), False)], finals))
            return calls

        small = compared(8000)
        self.assertGreater(small, 8000)  # the count does see the work
        self.assertLessEqual(small, 200_000)  # following every offset for every message takes 32 million
        self.assertLessEqual(compared(16000), 2.2 * small)
        finals = ["ab"[i % 2] for i in range(8000)]
        started = time.perf_counter()
        self.assert_text("ab" * 4000, delta("a" * 4000), {"type": "agent_end", "messages": [*map(assistant, finals)]})
        self.assertLess(time.perf_counter() - started, 20.0)  # a generous bound: the step count is the test

    def test_a_long_repetitive_payload_is_searched_in_full(self) -> None:
        # Only 97 whole "a" messages leave room for "aaaaZ": neither the first nor the furthest place will do.
        for size, last in ((205, []), (217, ["FINAL ANSWER"])):
            texts = [*"ab" * 100, "aaaaZ", *last]
            self.assertEqual(len("".join(texts)), size)
            for name, before in (("deltas", []), ("message start", [{"type": "message_start"}])):
                with self.subTest(last=last, stream=name):
                    self.assert_text("".join(texts), *before, delta("a" * 101 + "Z"),
                                     {"type": "agent_end", "messages": [assistant(text) for text in texts]})

    def test_text_is_placed_exactly_as_trying_every_way_does(self) -> None:
        def every_way(streamed: list, finals: list[str]) -> bool:
            if not streamed:
                return True
            (piece, complete), later = streamed[0], streamed[1:]
            for j, whole in enumerate(finals):
                rest = finals[j + 1:]
                if (piece == whole if complete else whole.startswith(piece)) and every_way(later, rest):
                    return True
                if not complete and len(whole) < len(piece) and piece.startswith(whole):
                    if every_way([(piece[len(whole):], False), *later], rest):
                        return True
            return False

        rng = random.Random(1222)
        found = 0
        for _ in range(3000):
            finals = ["".join(rng.choices("ab", k=rng.randint(1, 3))) for _ in range(rng.randint(1, 7))]
            streamed = [("".join(rng.choices("ab", k=rng.randint(1, 5))), rng.random() < 0.3)
                        for _ in range(rng.randint(1, 3))]
            expected = every_way(streamed, finals)
            found += expected
            self.assertEqual(fr._in_message_order(streamed, finals), expected, (streamed, finals))
        self.assertTrue(300 < found < 2700, found)

    def test_a_short_payload_is_searched_in_full(self) -> None:
        # Taking "a" or "ab" whenever it fits runs past the place where the last message begins.
        for texts, piece in ((("a", "ab", "Z", "abcX"), "abcX"), (("a", "ab", "Z", "a", "ab", "ab!"), "aab!")):
            with self.subTest(piece=piece):
                self.assert_text("".join(texts), {"type": "message_start"}, delta(piece),
                                 {"type": "agent_end", "messages": [assistant(text) for text in texts]})


class RepeatedReportTest(DriverCase):
    """``agent_end`` repeats messages the stream already reported; each one is counted once."""

    @staticmethod
    def call(call_id: str | None = "call-1", text: str = "", *, usage: dict, path: str = "a.py", **extra) -> dict:
        block = {"type": "toolCall", "name": "read", "arguments": {"path": path, "limit": 5}}
        if call_id is not None:
            block["id"] = call_id
        return assistant([*([{"type": "text", "text": text}] if text else []), block], usage=usage, **extra)

    def inputs(self, streamed: list[dict], messages: list[dict]) -> list[int]:
        res = self.drive(*[{"type": "message_end", "message": message} for message in streamed],
                         {"type": "agent_end", "messages": messages})
        return [ev["data"]["spans"]["turn"]["input_tokens"]["value"] for ev in res["events"] if ev["kind"] == "usage"]

    def test_a_repeated_tool_call_is_one_message_whatever_its_figures(self) -> None:
        ten, more = {"input": 10}, {"input": 10, "output": 2}
        b = assistant("B", usage={"input": 30})
        reordered = self.call(usage=more)
        reordered["content"][0]["arguments"] = {"limit": 5, "path": "a.py"}
        listed = [{"id": "call-1", "type": "function", "function": {"name": "read", "arguments": "{}"}}]
        cases = {
            "supplemented": (self.call(usage=ten), self.call(usage=more)),
            "corrected": (self.call(usage=ten), self.call(usage={"input": 12})),
            "argument order": (self.call(usage=ten), reordered),
            "no call id": (self.call(None, usage=ten), self.call(None, usage=more)),
            "with text": (self.call(text="T", usage=ten), self.call(text="T", usage=more)),
            "text added": (self.call(usage=ten), self.call(text="T", usage=more)),
            "call added": (assistant("T", usage=ten), self.call(text="T", usage=more)),
            "message id": (assistant([], id="m-1", usage=ten), assistant([], id="m-1", usage=more)),
            "listed calls": (assistant([], tool_calls=listed, usage=ten), assistant([], tool_calls=listed, usage=more)),
        }
        for name, (first, final) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.inputs([first], [final, b]), [10, 30])
                self.assertEqual(self.inputs([first, b], [final, b]), [10, 30])

    def test_another_tool_call_is_another_message(self) -> None:
        ten = {"input": 10}
        first = self.call(usage=ten)
        for name, other in (("id", self.call("call-2", usage=ten)), ("arguments", self.call(path="b.py", usage=ten)),
                            ("text", self.call("call-2", "T", usage=ten)), ("kind", assistant("T", usage=ten))):
            with self.subTest(differs=name):
                self.assertEqual(self.inputs([first], [first, other]), [10, 10])
                self.assertEqual(self.inputs([first], [other]), [10, 10])

    def test_messages_with_different_ids_are_never_one_message(self) -> None:
        for text in ("ok", ""):
            def said(message_id: str | None, count: int, text: str = text) -> dict:
                return assistant(text, usage={"input": count}, **({} if message_id is None else {"id": message_id}))

            cases = {
                "other figures": ([said("msg_1", 10)], [said("msg_2", 30)], [10, 30]),
                "equal figures": ([said("msg_1", 10)], [said("msg_2", 10)], [10, 10]),
                "both repeated": ([said("msg_1", 10)], [said("msg_2", 30), said("msg_1", 12)], [10, 30]),
                "a final without an id": ([said("msg_1", 10)], [said("msg_2", 10), said(None, 10)], [10, 10]),
                "a report without an id": ([said(None, 10)], [said("msg_2", 10), said("msg_3", 30)], [10, 30]),
            }
            for name, (streamed, messages, expected) in cases.items():
                with self.subTest(text=text, case=name):
                    self.assertEqual(self.inputs(streamed, messages), expected)
        first, other = (self.call(usage={"input": 10}, id=name) for name in ("msg_1", "msg_2"))
        self.assertEqual(self.inputs([first], [other]), [10, 10])

    def test_a_supplemented_message_is_found_among_repeated_ones(self) -> None:
        ten, more = {"input": 10}, {"input": 10, "output": 2}
        b = assistant("ok", usage={"input": 30})
        for name, first, final in (
            ("call id", self.call(usage=ten), self.call(usage=more)),
            ("call id, text added", self.call(usage=ten), self.call(text="T", usage=more)),
            ("no call id", self.call(None, usage=ten), self.call(None, usage=more)),
            ("text", assistant("T", usage=ten), assistant("T", usage=more)),
            ("message id", assistant("ok", id="m-1", usage=ten), assistant("ok", id="m-1", usage=more)),
        ):
            with self.subTest(identity=name):
                self.assertEqual(self.inputs([first, b], [b, final, b]), [10, 30, 30])
                self.assertEqual(self.inputs([first, b], [b, final]), [10, 30])
                self.assertEqual(self.inputs([b, first], [b, final, b]), [30, 10, 30])

    def test_a_repeated_message_is_counted_once_whichever_copy_was_supplemented(self) -> None:
        ten, more = {"input": 10}, {"input": 10, "output": 2}
        b, b_more = (assistant("ok", usage={"input": 30, **extra}) for extra in ({}, {"output": 2}))
        for name, t, t_more in (("no call id", self.call(None, usage=ten), self.call(None, usage=more)),
                                ("call id", self.call(usage=ten), self.call(usage=more)),
                                ("text", assistant("T", usage=ten), assistant("T", usage=more))):
            cases = {
                "B B, first": ([b, b], [b_more, b], [30, 30]),
                "B B, last": ([b, b], [b, b_more], [30, 30]),
                "B B, both": ([b, b], [b_more, b_more], [30, 30]),
                "B B, only streamed": ([b_more, b], [b, b], [30, 30]),
                "B T B": ([b, t, b], [b_more, t_more, b], [30, 10, 30]),
                "T B T": ([t, b, t], [t_more, b, t], [10, 30, 10]),
                "one more B": ([b, t, b], [b_more, t_more, b, b], [30, 10, 30, 30]),
                "corrected or supplemented": ([b], [assistant("ok", usage={"input": 12}), b_more], [30, 12]),
            }
            for case, (streamed, messages, expected) in cases.items():
                with self.subTest(repeated=name, case=case):
                    self.assertEqual(self.inputs(streamed, messages), expected)

    def test_as_many_repeated_messages_are_matched_as_there_are(self) -> None:
        def said(rng: random.Random) -> dict:
            return assistant(rng.choice("AB"), usage={"input": rng.choice((10, 30)), **rng.choice(({}, {"output": 2}))})

        rng = random.Random(1222)
        for _ in range(1000):
            streamed, messages = ([said(rng) for _ in range(rng.randint(1, 5))] for _side in range(2))
            before, after = ([entry["content"][0]["text"] for entry in side] for side in (streamed, messages))
            # A count equal to that of a report with other text is still a message of its own.
            missing = sum(max(0, after.count(text) - before.count(text)) for text in "AB")
            self.assertEqual(len(self.inputs(streamed, messages)), len(streamed) + missing, (streamed, messages))

    def test_each_count_is_taken_once_when_reports_and_messages_disagree(self) -> None:
        def used(text: str, count: int) -> dict:
            return assistant(text, usage={"input": count})

        cases = {
            "corrected between exact ones": ([used("ok", 11), used("ok", 30)],
                                             [used("ok", 10), used("ok", 11), used("ok", 31)], [11, 30, 10]),
            "exact match far ahead": ([used("A", 10), used("B", 20)],
                                      [used("A", 12), used("B", 20), used("A", 10)], [10, 20, 12]),
            "other order": ([used("A", 10), used("B", 20)], [used("B", 20), used("A", 10)], [10, 20]),
        }
        for name, (streamed, messages, expected) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.inputs(streamed, messages), expected)

    def test_a_usage_frame_that_repeats_a_message_hides_no_other(self) -> None:
        a, b = assistant("A", usage={"input": 10}), assistant("B", usage={"input": 30})
        frame, ended = {"type": "usage", "usage": {"input": 10}}, {"type": "message_end", "message": a}
        for script in ((frame, ended), (ended, frame)):
            res = self.drive(*script, {"type": "agent_end", "messages": [a, b]})
            self.assertEqual([ev["data"]["spans"]["turn"]["input_tokens"]["value"]
                              for ev in res["events"] if ev["kind"] == "usage"], [10, 10, 30])

    def test_tool_arguments_nested_too_deep_to_write_do_not_end_the_turn(self) -> None:
        deep: list = []
        for _ in range(200_000):
            deep = [deep]
        message = {"content": [{"type": "toolCall", "id": "call-1", "name": "read", "arguments": deep}]}
        self.assertEqual(fr._tool_calls(message), ('["call-1", "read"]',))
        while deep:  # taken apart one level at a time: freeing it at once is the interpreter's own deep recursion
            deep = deep.pop()

    def test_two_thousand_messages_reconcile_in_linear_time_and_memory(self) -> None:
        size = 2000

        def lookups(count: int, messages: list[dict]) -> int:
            """How many keys one reconciliation hashes: a step count, so a busy machine cannot fail it."""
            calls = 0

            class Counted(str):
                __slots__ = ()
                __eq__ = str.__eq__

                def __hash__(self) -> int:
                    nonlocal calls
                    calls += 1
                    return str.__hash__(self)

            def reports(entries: list[dict]) -> list:
                out = []
                for entry in entries:
                    ev = fd.usage_event_from_dict("pi", entry["usage"], CONN, "m", span="turn")
                    out.append(fr._report(ev["data"], entry)._replace(text=Counted(entry["content"][0]["text"])))
                return out

            seen, finals = reports(messages[1:count]), reports(messages[:count])
            pairs: dict[int, int] = {}
            fr._pair_reports(seen, finals, pairs, fr._message_keys, in_order=True)
            self.assertEqual(len(pairs), count - 1)
            return calls

        for name, text in (("distinct", "message {}"), ("one text", "ok")):
            with self.subTest(messages=name):
                messages = [assistant(text.format(i), usage={"input": i + 1}) for i in range(size)]
                self.assertLessEqual(lookups(size, messages), 2.2 * lookups(size // 2, messages))
                started = time.perf_counter()
                got = self.inputs(messages[1:], messages)
                self.assertLess(time.perf_counter() - started, 20.0)  # a generous bound: the step count is the test
                self.assertEqual(got, [*range(2, size + 1), 1])


class ReconcileBoundsTest(DriverCase):
    """The pairing is as large as it can be, and neither time, memory nor the deadline is the vendor's to spend."""

    LENGTHS = [*("a" * size for size in range(1, 257)), "b", "Z", "FINAL"]
    PIECE = "a" * 32896 + "Z"
    call, inputs = staticmethod(RepeatedReportTest.call), RepeatedReportTest.inputs

    def test_a_report_never_takes_the_only_message_another_can_have(self) -> None:
        def said(count: int, message_id: str = "", **extra) -> dict:
            return assistant("ok", usage={"input": count, **extra}, **({"id": message_id} if message_id else {}))

        plain, named = said(30), said(30, "a")
        cases = {
            "equal figures": ([plain, named], [said(30, "b", output=2), plain], [30, 30]),
            "other order": ([named, plain], [plain, said(30, "b", output=2)], [30, 30]),
            "corrected": ([plain, said(10, "a")], [said(30, "b", output=2), plain], [30, 10]),
            "one left over": ([plain, named], [said(12, "c"), said(30, "b", output=2), plain], [30, 30, 12]),
        }
        for name, (streamed, messages, expected) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.inputs(streamed, messages), expected)
        # A report without its tool call fits either message; the one with a call fits only its own.
        first, other = (self.call(name, "T", usage={"input": 30, **extra}) for name, extra in
                        (("call-1", {}), ("call-2", {"output": 2})))
        cut, corrected = assistant("T", usage={"input": 30}), self.call(None, "T", usage={"input": 9})
        self.assertEqual(self.inputs([cut, first], [first, other]), [30, 30])
        self.assertEqual(self.inputs([cut, corrected], [self.call(None, "T", usage={"input": 30}), other]), [30, 9])

    def test_added_figures_come_before_corrected_ones(self) -> None:
        thirty = {"input": 30}
        for given in ({**thirty, "output": 2}, {**thirty, "output": 0}, {**thirty, "reasoning": 3}):
            for added in ({"reasoning": 0}, {"reasoning": 5}, {"output": 4}, {"cacheRead": 0}):
                if not set(given) & set(added):
                    with self.subTest(given=given, added=added):
                        seen, other, final = (assistant("ok", usage={**given, **more})
                                              for more in ({}, {"input": 12}, added))
                        self.assertEqual(self.inputs([seen], [other, final]), [30, 12])
        call = [self.call(usage=usage) for usage in ({"input": 12}, {**thirty, "output": 2}, thirty)]
        self.assertEqual(self.inputs([call[2], call[2]], call), [30, 30, 12])

    def test_a_message_goes_to_the_report_that_knows_more_of_it(self) -> None:
        less, more, *messages = (assistant("ok", usage=usage) for usage in (
            {"input": 30}, {"input": 30, "output": 2},
            {"input": 30, "output": 2, "cacheRead": 5}, {"input": 12}, {"input": 30, "output": 9}))
        self.assertEqual(self.inputs([less, more], messages), [30, 30, 12])

    def test_messages_of_many_lengths_are_placed_fast(self) -> None:
        for unit in ("a", "\u4e00", "ab"):
            finals, piece = ([text.replace("a", unit) for text in side] for side in (self.LENGTHS, [self.PIECE]))
            for text, expected in ((piece[0], True), (piece[0][:-1] + "Y", False)):
                with self.subTest(unit=ascii(unit), found=expected):
                    took = []
                    for _ in range(3):  # the best of three: another process may take the processor
                        started = time.perf_counter()
                        self.assertEqual(fr._in_message_order([(text, False)], finals), expected)
                        took.append(time.perf_counter() - started)
                    self.assertLess(min(took), 0.1)

    def test_reconciling_stops_at_the_deadline(self) -> None:
        used = [assistant("ok", usage={"input": i + 1}) for i in range(2000)]
        for name, first, messages in (("text", delta(self.PIECE), [*map(assistant, self.LENGTHS)]),
                                      ("usage", {"type": "message_end", "message": used[-1]}, used)):
            script = [first, {"type": "agent_end", "messages": messages}]
            with self.subTest(work=name):
                ticks = iter(range(10 ** 6))  # each look at the clock takes a second; reading the frames takes two
                with self.assertRaises(Deadline):
                    fd.drive_jsonl_turn("pi", FakeProcess(script), request(engine="pi", model="m"), 8.0, [],
                                        clock=lambda: float(next(ticks)), wall_clock=self.clock)

    def test_partial_reports_do_not_multiply_the_memory(self) -> None:
        names = ("input", "output", "reasoning", "cacheRead", "cacheWrite", "cost_usd")
        streamed = [{name: 1 for name in some} for size in range(1, 7) for some in combinations(names, size)]
        messages = [assistant("ok", usage={name: 10 + 7 * i + k for k, name in enumerate(names)}) for i in range(512)]

        def read(raw: object) -> dict | None:
            return fd.usage_event_from_dict("pi", raw, CONN, "m")

        seen = [fr._report(read(usage)["data"], assistant("ok")) for usage in streamed]
        tracemalloc.start()
        try:
            left = fr._unrecorded_usage(messages, seen, read)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual((len(seen), len(left)), (63, 512 - 63))
        self.assertLess(peak, 15 * 2 ** 20)


class LimitResetTest(DriverCase):
    def test_a_later_limit_without_a_reset_keeps_the_known_reset(self) -> None:
        first = {"type": "rate_limit", "status": "rejected", "retry_after_s": 5000}
        bare = {"type": "error", "error": {"type": "rate_limit", "status": 429}}
        end = {"type": "agent_end", "messages": []}
        bare_message = failed(error="rate_limit", status=429)
        scripts = {
            "error": [bare, end],
            "rate_limit": [{"type": "rate_limit", "status": "rejected"}, end],
            "message_update": [{"type": "message_update", "assistantMessageEvent": bare}, end],
            "message_end": [{"type": "message_end", "message": bare_message}, end],
            "turn_end": [{"type": "turn_end", "message": bare_message}, end],
            "agent_end": [{"type": "agent_end", "messages": [bare_message]}],
            "turn.completed": [bare, {"type": "turn.completed"}],
            "result": [bare, {"type": "result", "status": "error", "error": "rate_limit"}],
            "exit": [bare],
        }
        for name, rest in scripts.items():
            with self.subTest(frame=name):
                self.assert_reset(5000.0, first, *rest)

    def test_a_first_limit_without_a_reset_takes_the_later_one(self) -> None:
        self.assert_reset(70.0, {"type": "rate_limit", "status": "rejected"},
                          {"type": "error", "status": 429, "retry_after_s": 70}, {"type": "turn.completed"})

    def test_one_bucket_waits_for_its_last_window(self) -> None:
        def limit(wait_s: float, **extra) -> dict:
            return {"type": "rate_limit", "status": "rejected", "retry_after_s": wait_s, **extra}

        end = {"type": "turn.completed"}
        self.assert_reset(5000.0, limit(5000), limit(600), end)
        self.assert_reset(5000.0, limit(600), limit(5000), end)
        # Two buckets are not one wait: the newer signal is the one reported, as before.
        got = self.assert_reset(600.0, limit(5000, scope="model", model="x"), limit(600), end)
        self.assertEqual((got["scope"], got["model"]), ("connection", None))

    def test_an_unusable_hint_does_not_hide_a_usable_one(self) -> None:
        now = self.clock()
        cases = {
            "null in the error object": ({"retry_after_s": None}, {"retry_after_s": 90}),
            "zero in the error object": ({"retry_after_s": 0}, {"retry_after_s": 90}),
            "malformed epoch": ({"resets_at": "soon", "retry_after_s": 90}, {}),
            "boolean epoch": ({"resets_at": True, "retry_after_s": 90}, {}),
            "huge epoch": ({"resets_at": 10 ** 400, "retry_after_s": 90}, {}),
            "past epoch": ({"resets_at": now - 1, "retry_after_s": 90}, {}),
            "second spelling": ({"resets_at": "soon", "resetsAt": now + 90}, {}),
            "envelope epoch": ({"resets_at": "soon"}, {"resetsAt": now + 90}),
        }
        for name, (inner, outer) in cases.items():
            with self.subTest(case=name):
                self.assert_reset(90.0, {"type": "result", "status": "error", **outer,
                                         "error": {"type": "rate_limit", "status": 429, **inner}})

    def test_a_usable_epoch_wins_over_retry_after_and_is_translated(self) -> None:
        frame = {"type": "error", "status": 429, "resets_at": 1_800_000_300, "retry_after_s": 5}
        res = self.drive(frame, {"type": "turn.completed"}, wall=lambda: 1_800_000_000.0)
        self.assertEqual(res["limit"]["reset_at"], self.clock() + 300.0)

    def test_no_usable_hint_is_still_a_limit_without_a_reset(self) -> None:
        for hint in ({}, {"retry_after_s": -1}, {"retry_after_s": "90"}, {"resets_at": self.clock() - 1}):
            with self.subTest(hint=hint):
                res = self.drive({"type": "error", "status": 429, **hint}, {"type": "turn.completed"})
                self.assertEqual((res["code"], res["limit"]["reset_at"]), (c.PLAN_LIMIT, None))


    def test_a_wait_that_rounds_to_now_does_not_hide_a_usable_one(self) -> None:
        self.assertEqual(self.clock() + 1e-16, self.clock())
        for wait_s in (1e-16, 5e-324):
            with self.subTest(wait_s=wait_s):
                inner = {"type": "rate_limit", "status": 429, "retry_after_s": wait_s}
                self.assert_reset(90.0, {"type": "result", "status": "error", "retry_after_s": 90, "error": inner})
                res = self.drive({"type": "result", "status": "error", "error": inner})
                self.assertEqual((res["code"], res["limit"]["reset_at"]), (c.PLAN_LIMIT, None))


class MixedScopeLimitTest(unittest.TestCase):
    """Two typed 429s of one turn, driven through ``RouteService``: what is fenced afterwards, and until when."""

    MODEL = {"type": "rate_limit", "status": "rejected", "scope": "model", "model": "m", "retry_after_s": 900}
    WIDE = {"type": "error", "error": {"type": "rate_limit", "status": 429, "scope": "connection"}}
    BARE = {"type": "error", "error": {"type": "rate_limit", "status": 429}}
    ENDS = ({"type": "turn.completed"}, {"type": "agent_end", "messages": []},
            {"type": "result", "status": "error", "error": "rate_limit"})

    def fenced(self, *script: dict) -> tuple[dict, ConnectionBreaker, FakeClock]:
        clock = FakeClock()
        breaker = ConnectionBreaker(clock, cooldown_s=300)
        adapter = fd.GrokAdapter(FakeLauncher([list(script)], clock), clock, lambda *_: "FAKE-key", {},
                                 wall_clock=clock)
        res = RouteService({"grok": adapter}, breaker, clock).handle(
            request(engine="grok", model="m", kind="api_key", conn_id="k", credential_env="XAI_API_KEY"))
        self.assertEqual((res["code"], res["breaker_effect"]), (c.PLAN_LIMIT, "opened"), res)
        return res, breaker, clock

    def test_a_model_limit_outlasts_a_shorter_connection_limit(self) -> None:
        key, ok = "api_key:k", {"code": None}
        for pair in ((self.MODEL, self.WIDE), (self.WIDE, self.MODEL)):
            for end in self.ENDS:
                with self.subTest(first=pair[0]["type"], end=end["type"]):
                    res, breaker, clock = self.fenced(*pair, end)
                    until = clock() + 900.0
                    self.assertEqual((res["limit"]["scope"], res["limit_notice"]["scope"]), ("connection",) * 2)
                    self.assertEqual(res["limit_notice"]["reset_at"], clock() + 300.0)
                    clock.advance(300)
                    probe = breaker.admit(key, "other", "t2")["probe"]
                    self.assertEqual(breaker.record(key, "other", "t2", ok, probe), "closed")
                    clock.advance(1)
                    got = breaker.admit(key, "m", "t1")
                    self.assertEqual((got["code"], got["retry_at"]), (c.BREAKER_OPEN, until))
                    self.assertTrue(breaker.admit(key, "other", "t2")["admitted"])
                    clock.advance(598)
                    self.assertEqual(breaker.admit(key, "m", "t1")["code"], c.BREAKER_OPEN)
                    clock.advance(1)
                    self.assertIsNotNone(breaker.admit(key, "m", "t1")["probe"])

    def test_two_model_limits_each_keep_their_own_wait(self) -> None:
        longer, other = {**self.MODEL, "retry_after_s": 1200}, {**self.MODEL, "model": "x", "retry_after_s": 600}
        for script in ((self.MODEL, longer, other), (longer, other, self.WIDE, self.MODEL)):
            with self.subTest(frames=len(script)):
                _res, breaker, clock = self.fenced(*script, self.ENDS[0])
                now = clock()
                clock.advance(300)
                breaker.record("api_key:k", "y", "t2", {"code": None}, breaker.admit("api_key:k", "y", "t2")["probe"])
                self.assertEqual([breaker.admit("api_key:k", name, "t2")["retry_at"] for name in ("m", "x", "y")],
                                 [now + 1200.0, now + 600.0, None])

    def test_one_turn_fences_a_bounded_number_of_buckets(self) -> None:
        many = [{**self.MODEL, "model": f"m{i}"} for i in range(200)]
        res, breaker, _clock = self.fenced(self.WIDE, *many, self.ENDS[0])
        self.assertEqual(res["limit"]["scope"], "connection")
        self.assertLessEqual(len(breaker._keys), 32)
        self.assertEqual(breaker.state("api_key:k", "m199"), "open")

    def test_the_other_limits_of_a_turn_are_a_flat_list(self) -> None:
        many = [{**self.MODEL, "model": f"m{i}", "retry_after_s": 900 + i} for i in range(32)]
        for name, script in (("models", many), ("connection first", [self.WIDE, *many]),
                             ("connection last", [*many, self.WIDE]), ("repeated", [*many, *many])):
            with self.subTest(order=name):
                res, breaker, clock = self.fenced(*script, self.ENDS[0])
                others = res["limit"]["other_limits"]
                self.assertEqual(len(others), 31)
                self.assertFalse([other for other in others if "other_limits" in other])
                self.assertLess(len(json.dumps(res["limit"])), 16 * 1024)
                resets = {signal["model"]: signal["reset_at"] for signal in (res["limit"], *others)}
                self.assertEqual(resets["m31"], clock() + 931.0)
                self.assertEqual(breaker.state("api_key:k", "m31"), "open")

    def run_turn(self, *script: dict) -> tuple[dict, dict, float]:
        """The turn's limit, the next admission of another model, and the time of the turn."""
        clock = FakeClock()
        breaker = ConnectionBreaker(clock, cooldown_s=300)
        adapter = fd.GrokAdapter(FakeLauncher([list(script)], clock), clock, lambda *_: "FAKE-key", {},
                                 wall_clock=clock)
        service = RouteService({"grok": adapter}, breaker, clock)
        res = service.handle(request(engine="grok", model="m", kind="api_key", conn_id="k",
                                     credential_env="XAI_API_KEY"))
        self.assertEqual((res["code"], res["breaker_effect"]), (c.PLAN_LIMIT, "opened"), res)
        self.assertFalse(breaker.admit("api_key:k", "m", "t2")["admitted"])
        return res["limit"], breaker.admit("api_key:k", "other", "t2"), clock()

    def assert_connection_fenced(self, wait_s: float, reset_s: float | None, *script: dict) -> None:
        limit, other, now = self.run_turn(*script)
        reset_at = None if reset_s is None else now + reset_s
        self.assertEqual((limit["scope"], limit["model"], limit["reset_at"]), ("connection", None, reset_at))
        self.assertEqual((other["code"], other["retry_at"]), (c.BREAKER_OPEN, now + wait_s))

    def test_an_explicit_connection_limit_is_never_dropped_for_a_model_limit(self) -> None:
        enveloped = {**self.BARE, "scope": "connection", "error": {**self.BARE["error"], "scope": None}}
        for end in self.ENDS:
            for name, pair in (("model first", (self.MODEL, self.WIDE)), ("connection first", (self.WIDE, self.MODEL)),
                               ("scope on the envelope", (self.MODEL, enveloped))):
                with self.subTest(end=end["type"], order=name):
                    # The model's 900 s are not the connection's: that waits for the breaker's own cooldown.
                    self.assert_connection_fenced(300.0, None, *pair, end)

    def test_a_connection_limit_keeps_its_own_reset(self) -> None:
        wide = {**self.WIDE, "retry_after_s": 600}
        for script in ((wide, self.MODEL), (self.MODEL, wide), (wide, self.MODEL, self.WIDE)):
            for end in self.ENDS:
                with self.subTest(frames=len(script), end=end["type"]):
                    self.assert_connection_fenced(600.0, 600.0, *script, end)

    def test_a_repeat_that_names_no_bucket_leaves_the_model_limit_as_it_was(self) -> None:
        for script in ((self.MODEL, self.BARE), (self.BARE, self.MODEL)):
            for end in self.ENDS:
                with self.subTest(first=script[0]["type"], end=end["type"]):
                    limit, other, now = self.run_turn(*script, end)
                    self.assertEqual((limit["scope"], limit["model"], limit["reset_at"]), ("model", "m", now + 900.0))
                    self.assertTrue(other["admitted"])


class BreakerCase(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.b = ConnectionBreaker(self.clock, cooldown_s=300, max_cooldown_s=3600)

    def limit(self, wait_s: float | None = None, model: str | None = None, probe: str | None = None) -> dict:
        reset_at = None if wait_s is None else self.clock() + wait_s
        scope = "connection" if model is None else "model"
        outcome = {"code": c.PLAN_LIMIT, "limit": c.limit_signal(scope, "test.typed", model=model, reset_at=reset_at)}
        self.assertEqual(self.b.record(CONN, model or "m", "t1", outcome, probe), "opened")
        return outcome

    def retry_at(self, model: str = "m") -> float | None:
        return self.b.admit(CONN, model, "t2")["retry_at"]


class BreakerNeverShortensTest(BreakerCase):
    def test_a_shorter_second_limit_keeps_the_longer_wait(self) -> None:
        for model in (None, "m"):
            for name, second in (("computed backoff", None), ("vendor reset", 600.0)):
                with self.subTest(model=model, second=name):
                    self.b.reset(CONN)
                    self.limit(5000.0, model)
                    until = self.clock() + 5000.0
                    self.clock.advance(10)
                    outcome = self.limit(second, model)
                    self.assertEqual(self.retry_at(), until)
                    self.assertEqual(outcome["retry_at"], until)  # the notice tells the user the real wait
                    self.clock.advance(4989)
                    self.assertEqual(self.b.admit(CONN, "m", "t2")["code"], c.BREAKER_OPEN)
                    self.clock.advance(1)
                    self.assertIsNotNone(self.b.admit(CONN, "m", "t2")["probe"])

    def test_a_longer_second_limit_extends_the_wait(self) -> None:
        self.limit(600.0)
        self.limit(5000.0)
        self.assertEqual(self.retry_at(), self.clock() + 5000.0)

    def test_an_expired_wait_does_not_carry_over(self) -> None:
        self.limit(5000.0)
        self.clock.advance(5000)
        probe = self.b.admit(CONN, "m", "t1")["probe"]
        self.assertIsNotNone(probe)
        self.limit(50.0, probe=probe)
        self.assertEqual(self.retry_at(), self.clock() + 50.0)

    def test_the_wait_stays_finite_and_reset_still_closes_at_once(self) -> None:
        cap = self.clock() + 8 * 24 * 3600.0
        for wait_s in (10.0 ** 12, None, 600.0):
            self.limit(wait_s)
            self.assertEqual(self.retry_at(), cap)
        self.b.reset(CONN)
        self.assertTrue(self.b.admit(CONN, "m", "t2")["admitted"])


class ModelFamilyTest(BreakerCase):
    FAMILY = {
        "opus": ("opus", "OPUS", "claude-opus-4", "claude-opus-4-5", "claude-3-opus-20240229", "claude_opus_4",
                 "us.anthropic.claude-opus-4-v1:0", "anthropic/claude-opus-4", "opus4", "opus[1m]", "other-opus",
                 "opusplan"),
        "sonnet": ("sonnet", "claude-sonnet-4-5", "claude-3-5-sonnet@20241022", "Sonnet", "sonnet[1m]"),
    }
    OTHER = {
        "opus": ("octopus-1", "octopus", "vendor/octopus-1", "opuscule-2", "magnumopus", "\u00e9opus", "gpt-5"),
        "sonnet": ("sonnets-1", "mysonnet", "sonnetto", "gpt-5"),
    }

    def test_a_family_window_fences_that_family_only(self) -> None:
        for family in self.FAMILY:
            self.b.reset(CONN)
            self.limit(900.0, family)
            for model in self.FAMILY[family]:
                with self.subTest(family=family, fenced=model):
                    self.assertEqual(self.b.admit(CONN, model, "t2")["code"], c.BREAKER_OPEN)
            for model in self.OTHER[family]:
                with self.subTest(family=family, admitted=model):
                    got = self.b.admit(CONN, model, "t2")
                    self.assertEqual((got["admitted"], got["probe"]), (True, None))

    def test_a_lookalike_never_takes_the_family_probe(self) -> None:
        self.limit(900.0, "opus")
        self.clock.advance(900)
        self.assertIsNone(self.b.admit(CONN, "octopus-1", "t2")["probe"])
        self.assertIsNotNone(self.b.admit(CONN, "claude-opus-4", "t2")["probe"])


if __name__ == "__main__":
    unittest.main()
