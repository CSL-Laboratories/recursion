"""Pairing streamed usage with ``agent_end``: the best pairing is found, in linear time, within the deadline.

* No other pairing has more pairs, and none as large corrects or adds fewer figures.
* A figure the vendor never gave is not invented, so it can still be added later.
* An answer that is ready only after the deadline is not an answer.
"""

from __future__ import annotations

import random
import time
import unittest
from functools import cache
from unittest import mock

from recursion_core.routes import _fleet_drivers as fd
from recursion_core.routes import _fleet_reconcile as fr
from recursion_core.routes import contract as c
from recursion_core.routes.base import Deadline
from recursion_core.routes.tests.fakes import FakeClock, FakeProcess, request

CONN = "subscription:A"


def said(count: int, message_id: str = "", *, call: str | None = None, text: str = "ok", **figures) -> dict:
    """An assistant message. ``call`` is the id of its tool call; an empty one is a call without an id."""
    content: list[dict] = [{"type": "text", "text": text}] if text else []
    if call is not None:
        content.append({"type": "toolCall", "name": "read", "arguments": {}, **({"id": call} if call else {})})
    return {"role": "assistant", "content": content, "stopReason": "stop", "usage": {"input": count, **figures},
            **({"id": message_id} if message_id else {})}


def read(raw: object) -> dict | None:
    return fd.usage_event_from_dict("pi", raw, CONN, "m")


def report(message: dict) -> fr._Report:
    return fr._report(read(message["usage"])["data"], message)


class PairingTest(unittest.TestCase):
    def inputs(self, streamed: list[dict], messages: list[dict]) -> list[int]:
        script = [*({"type": "message_end", "message": message} for message in streamed),
                  {"type": "agent_end", "messages": messages}]
        clock = FakeClock()
        res = fd.drive_jsonl_turn("pi", FakeProcess(script, clock), request(engine="pi", model="m"), clock() + 60.0,
                                  [], clock=clock, wall_clock=clock)
        self.assertEqual(res["status"], "ok")
        return [ev["data"]["spans"]["turn"]["input_tokens"]["value"] for ev in res["events"] if ev["kind"] == "usage"]

    def test_a_message_only_one_report_can_have_is_left_to_it(self) -> None:
        for call in (None, "call-1", ""):
            def used(count: int, message_id: str = "", call: str | None = call, **figures) -> dict:
                return said(count, message_id, call=call, **figures)

            plain, named, added, corrected = used(30), used(30, "a"), used(30, "b", output=2), used(12)
            cases = {
                "added": ([plain, named], [added, plain, corrected], [30, 30, 12]),
                "other order": ([named, plain], [corrected, plain, added], [30, 30, 12]),
                "corrected first": ([plain, named], [corrected, added, plain], [30, 30, 12]),
                "both added": ([plain, named], [added, used(30, output=2), corrected], [30, 30, 12]),
                "no better one": ([plain, named], [plain, corrected], [30, 30]),
            }
            for name, (streamed, messages, expected) in cases.items():
                with self.subTest(call=call, case=name):
                    self.assertEqual(self.inputs(streamed, messages), expected)
        # The same choice, when it is a tool call and not a message id that rules a message out.
        plain, called, other = said(30), said(30, call="call-1"), said(30, call="call-2", output=2)
        self.assertEqual(self.inputs([plain, called], [other, plain, said(12)]), [30, 30, 12])

    def test_the_same_tool_call_is_surer_than_the_same_figures(self) -> None:
        self.assertEqual(self.inputs([said(30, call="call-1")], [said(30), said(12, call="call-1")]), [30, 30])

    def test_an_output_count_that_was_not_given_can_be_added(self) -> None:
        for reasoning in (0, 4):
            seen, corrected, added = (said(30, reasoning=reasoning), said(12, reasoning=reasoning),
                                      said(30, reasoning=reasoning, output=2))
            with self.subTest(reasoning=reasoning):
                self.assertEqual(self.inputs([seen], [corrected, added]), [30, 12])
        figures = [report(message).figures for message in (said(30, reasoning=0), said(30, reasoning=0, output=0))]
        self.assertEqual([side.count(None) for side in figures], [4, 3])  # a zero that was given is a figure

    def test_no_pairing_is_better(self) -> None:
        """Against every possible pairing: most pairs, then most same tool calls, then the surest figures."""
        def cost(seen: fr._Report, final: fr._Report) -> tuple[int, int, int] | None:
            pairs = [(seen.message_id, final.message_id), (seen.text, final.text), (seen.tools, final.tools)]
            if any(a and b and a != b for a, b in pairs) or not any(a and b for a, b in pairs[1:]):
                return None
            same_call = bool(seen.tools) and seen.tools == final.tools and '["call' in seen.tools[0]
            if seen.usage == final.usage:
                return not same_call, 0, 0
            added = all(a is None or a == b for a, b in zip(seen.figures, final.figures))
            return not same_call, not added, added

        def total(costs: list) -> tuple[int, ...]:
            return -len(costs), *(sum(int(one[k]) for one in costs) for k in range(3))

        def best(seen: list, finals: list) -> tuple[int, ...]:
            @cache
            def rest(i: int, used: int) -> tuple[int, ...]:
                if i == len(seen):
                    return 0, 0, 0, 0
                found = rest(i + 1, used)
                for j, final in enumerate(finals):
                    if not used >> j & 1 and (one := cost(seen[i], final)) is not None:
                        after = rest(i + 1, used | 1 << j)
                        found = min(found, tuple(a + int(b) for a, b in zip(after, (-1, *one))))
                return found

            return rest(0, 0)

        rng = random.Random(1222)

        def some(ids: tuple, calls: tuple, texts: tuple) -> list[fr._Report]:
            return [report(said(rng.choice((10, 30)), rng.choice(ids), call=rng.choice(calls), text=rng.choice(texts),
                                **{name: rng.choice((0, 2)) for name in ("output", "reasoning") if rng.random() < 0.4}))
                    for _ in range(rng.randint(1, 5))]

        changed = 0
        for case in range(3000):
            kinds = (("", "a", "b") if case % 3 else ("",), (None, "call-1", "call-2", "") if case % 2 else (None,),
                     ("T", "T", "U", "") if case % 5 == 0 else ("T",))
            seen, finals = some(*kinds), some(*kinds)
            pairs: dict[int, int] = {}
            fr._pair_by_figures(seen, finals, pairs, fr._message_keys, fr._no_check)
            first = dict(pairs)
            fr._pair_best(seen, finals, pairs, set(), fr._no_check)
            costs, before = ([cost(seen[i], finals[j]) for i, j in side.items()] for side in (pairs, first))
            self.assertNotIn(None, costs)
            self.assertEqual(len(set(pairs.values())), len(pairs))
            self.assertEqual(total(costs), best(seen, finals), (seen, finals, pairs))
            if total(before) == total(costs):
                self.assertEqual(pairs, first)  # what is as good as can be is left as it is
            changed += pairs != first
        self.assertGreater(changed, 100)


class BoundsTest(unittest.TestCase):
    def test_messages_that_rule_each_other_out_are_paired_in_linear_time(self) -> None:
        size = 2000
        for name in ("call", "message_id"):
            streamed, messages = ([*(said(30) for _ in range(size)),
                                   *(said(30, **{name: f"{side}{i}"}) for i in range(size))] for side in "ab")
            seen = [report(message) for message in streamed]
            took = []
            for _ in range(5):  # the best of five: another process may take the processor
                started = time.perf_counter()
                left = fr._unrecorded_usage(messages, seen, read)
                took.append(time.perf_counter() - started)
                self.assertEqual(left, set())
            self.assertLess(min(took), 0.25, name)  # reading every message is most of it
            finals = [report(message) for message in messages]
            seen, finals = fr._compact(seen, finals, -1, {}), fr._compact(finals, seen, -2, {})
            alone = []
            for _ in range(5):
                pairs = {i: i for i in range(size)}  # every plain report has a message that a named one needs
                started = time.perf_counter()
                fr._pair_best(seen, finals, pairs, set(), fr._no_check)
                alone.append(time.perf_counter() - started)
                self.assertEqual((len(pairs), len(set(pairs.values()))), (2 * size, 2 * size))
            self.assertLess(min(alone), 0.05, name)

    def drive(self, messages: list[dict], cost_s: float, deadline_s: float = 0.25) -> tuple[dict, float]:
        """Run ``messages`` as one ``agent_end`` where converting each usage report takes ``cost_s``."""
        clock, real = FakeClock(0.0), fd.usage_event_from_dict

        def convert(*args, **kwargs) -> dict | None:
            clock.advance(cost_s)
            return real(*args, **kwargs)

        events: list[dict] = []
        with mock.patch.object(fd, "usage_event_from_dict", convert):
            try:
                res = fd.drive_jsonl_turn("pi", FakeProcess([{"type": "agent_end", "messages": messages}], clock),
                                          request(engine="pi", model="m"), deadline_s, events,
                                          clock=clock, wall_clock=clock)
            except Deadline:
                res = {"code": c.DEADLINE_EXCEEDED, "events": events}
        return res, clock()

    def test_reporting_many_messages_stops_at_the_deadline(self) -> None:
        messages = [said(i + 1) for i in range(15_000)]
        res, ended = self.drive(messages, 1e-5)  # reconciling ends at 150 ms, reporting would end at 300 ms
        self.assertEqual(res["code"], c.DEADLINE_EXCEEDED)
        self.assertLess(ended, 0.25 + 65e-5)
        self.assertGreater(len(res["events"]), 9000)  # what was read in time is kept
        res, ended = self.drive(messages, 1e-5, 0.31)
        self.assertEqual((res["code"], len(res["events"])), (None, 15_000))

    def test_an_answer_after_the_deadline_is_too_late(self) -> None:
        few = [said(10), said(20), said(30)]
        self.assertEqual(self.drive(few, 0.05)[0]["code"], c.DEADLINE_EXCEEDED)
        self.assertEqual(self.drive(few, 0.04)[0]["code"], None)
        limited = {"role": "assistant", "content": [], "stopReason": "error", "error": "rate_limit", "status": 429}
        self.assertEqual(self.drive([*few, limited], 0.05)[0]["code"], c.PLAN_LIMIT)


if __name__ == "__main__":
    unittest.main()
