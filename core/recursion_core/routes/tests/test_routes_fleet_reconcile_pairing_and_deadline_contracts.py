"""Pairing streamed usage with ``agent_end``: the best pairing is found, in linear time, within the deadline.

* No other pairing has more pairs, and none as large corrects or adds fewer figures.
* A figure the vendor never gave is not invented, so it can still be added later.
* An answer that is ready only after the deadline is not an answer; a limit or an error found by then is.
"""

from __future__ import annotations

import random
import sys
import time
import unittest
from functools import cache
from unittest import mock

from recursion_core.routes import _fleet_drivers as fd
from recursion_core.routes import _fleet_reconcile as fr
from recursion_core.routes import contract as c
from recursion_core.routes.base import Deadline
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.service import RouteService
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, FakeProcess, request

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
    CASES = 4000

    def turns(self, streamed: list[dict], messages: list[dict]) -> list[dict]:
        """The usage a turn reports. What is streamed without a role is the usage of a ``usage`` frame."""
        script = [*({"type": "message_end", "message": one} if "role" in one else {"type": "usage", "usage": one}
                    for one in streamed),
                  {"type": "agent_end", "messages": messages}]
        clock = FakeClock()
        res = fd.drive_jsonl_turn("pi", FakeProcess(script, clock), request(engine="pi", model="m"), clock() + 60.0,
                                  [], clock=clock, wall_clock=clock)
        self.assertEqual(res["status"], "ok")
        return [ev["data"]["spans"]["turn"] for ev in res["events"] if ev["kind"] == "usage"]

    def inputs(self, streamed: list[dict], messages: list[dict]) -> list[int]:
        return [turn["input_tokens"]["value"] for turn in self.turns(streamed, messages)]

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

    def test_an_output_count_that_was_not_given_is_not_a_zero(self) -> None:
        streamed = [said(30, "a", reasoning=0), said(30, reasoning=0, output=0)]
        messages = [said(30, reasoning=0, output=0), said(30, "b", reasoning=0, output=0, cacheRead=5),
                    said(30, reasoning=0, output=4)]
        for seen in (streamed, streamed[::-1]):
            *_, fresh = events = self.turns(seen, messages)
            self.assertEqual([len(events), *(fresh[name]["value"] for name in ("output_tokens", "cache_read_tokens"))],
                             [3, 0, 5])  # the second message: the first equals a report, the third adds to one

    def test_equal_figures_alone_are_figures_that_both_sides_gave(self) -> None:
        zero, absent = {"input": 30, "reasoning": 0, "output": 0}, {"input": 30, "reasoning": 0}
        for ours, theirs in ((zero, absent), (absent, zero), (zero, zero), (absent, absent)):
            same = ours is theirs
            messages = [{**said(30, text="A"), "usage": theirs}, said(12, text="B")]
            with self.subTest(streamed=ours, final=theirs):
                blank = {**said(30, text=""), "usage": ours}
                self.assertEqual(self.inputs([blank], messages), [30, 12] if same else [30, 30, 12])
                # A frame that matches no message may be a total of several: then nothing is added to it.
                self.assertEqual(self.inputs([ours], messages), [30, 12] if same else [30])

    def test_no_pairing_is_better(self) -> None:
        """Against every possible pairing: most pairs, then most same tool calls, then the surest figures."""
        def cost(seen: fr._Report, final: fr._Report) -> tuple[int, int, int] | None:
            pairs = [(seen.message_id, final.message_id), (seen.text, final.text), (seen.tools, final.tools)]
            if any(a and b and a != b for a, b in pairs) or not any(a and b for a, b in pairs[1:]):
                return None
            same_call = bool(seen.tools) and seen.tools == final.tools and '["call' in seen.tools[0]
            if seen.figures == final.figures:  # a figure that is absent equals no figure, not even a zero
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

        def some(ids: tuple, calls: tuple, texts: tuple, zeros: bool) -> list[fr._Report]:
            names, values = (("output", "cacheRead"), (0, 0, 4)) if zeros else (("output", "reasoning"), (0, 2))
            return [report(said(30 if zeros else rng.choice((10, 30)), rng.choice(ids), call=rng.choice(calls),
                                text=rng.choice(texts), **({"reasoning": 0} if zeros else {}),
                                **{name: rng.choice(values) for name in names if rng.random() < 0.4}))
                    for _ in range(rng.randint(1, 5))]

        changed = 0
        for case in range(self.CASES):
            kinds = (("", "a", "b") if case % 3 else ("",), (None, "call-1", "call-2", "") if case % 2 else (None,),
                     ("T", "T", "U", "") if case % 5 == 0 else ("T",), case % 4 > 1)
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
            seen, finals = fr._compact(seen, finals, -1), fr._compact(finals, seen, -2)
            alone = []
            for _ in range(5):
                pairs = {i: i for i in range(size)}  # every plain report has a message that a named one needs
                started = time.perf_counter()
                fr._pair_best(seen, finals, pairs, set(), fr._no_check)
                alone.append(time.perf_counter() - started)
                self.assertEqual((len(pairs), len(set(pairs.values()))), (2 * size, 2 * size))
            self.assertLess(min(alone), 0.05, name)

    def test_chains_of_partial_figures_take_linear_work(self) -> None:
        """Each report gives one figure and each message two, so one pair can move all the others of its chain."""
        def chains(size: int, length: int, own_text: bool) -> tuple[list[fr._Report], list[fr._Report]]:
            streamed, messages = [], []
            for start in range(0, size, length):
                text = f"t{start}" if own_text else "ok"
                figures = [{("input", "cacheRead")[k % 2]: 2 * start + k + 1} for k in range(length + 1)]
                turn = start // length * 7 % length
                chain = [{**said(0, text=text), "usage": one} for one in figures[:length]]
                streamed += chain[turn:] + chain[:turn]
                messages += [{**said(0, text=text), "usage": {**a, **b}} for a, b in zip(figures, figures[1:])]
            seen, finals = [report(one) for one in streamed], [report(one) for one in messages]
            return fr._compact(seen, finals, -1), fr._compact(finals, seen, -2)

        def lines(seen: list[fr._Report], finals: list[fr._Report]) -> int:
            """How many lines the pairing runs: what it costs, on any computer."""
            ran, before = [0], sys.gettrace()

            def trace(frame, event: str, _arg):
                if frame.f_code.co_filename != fr.__file__:
                    return None
                ran[0] += event == "line"
                return trace

            pairs: dict[int, int] = {}
            fr._pair_by_figures(seen, finals, pairs, fr._message_keys, fr._no_check)
            sys.settrace(trace)
            try:
                fr._pair_best(seen, finals, pairs, set(), fr._no_check)
            finally:
                sys.settrace(before)
            self.assertEqual((len(pairs), len(set(pairs.values()))), (len(seen), len(seen)))
            self.assertTrue(all(a is None or a == b for i, j in pairs.items()
                                for a, b in zip(seen[i].figures, finals[j].figures)))
            return ran[0]

        for own_text in (False, True):
            for length in (50, 100):
                with self.subTest(own_text=own_text, length=length):
                    small, large = (lines(*chains(size, length, own_text)) for size in (500, 2000))
                    self.assertLess(large, 650 * 2000)  # about 500 lines for each message
                    self.assertLess(large, 4.4 * small)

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


class LateTest(unittest.TestCase):
    """What a turn that passes its deadline inside ``agent_end`` comes to, for the caller and for the breaker."""

    LIMIT = {"role": "assistant", "content": [], "stopReason": "error", "error": "rate_limit", "status": 429,
             "retry_after_s": 900}
    LOGIN = {"role": "assistant", "content": [], "stopReason": "error", "error": "unauthorized", "status": 401}

    def handle(self, script: list[dict], deadline_s: float, *, read_s: float = 0.0,
               last_line_s: float = 0.0) -> tuple[dict, ConnectionBreaker, FakeClock]:
        """One turn where converting each usage report takes ``read_s``, and the last line ``last_line_s``."""
        clock, real_read, real_line = FakeClock(), fd.usage_event_from_dict, FakeProcess.read_line

        def convert(*args, **kwargs) -> dict | None:
            clock.advance(read_s)
            return real_read(*args, **kwargs)

        def read_line(process: FakeProcess, timeout_s: float):
            line = real_line(process, timeout_s)
            clock.advance(0.0 if process.script else last_line_s)
            return line

        breaker = ConnectionBreaker(clock, cooldown_s=300)
        adapter = fd.GrokAdapter(FakeLauncher([script], clock), clock, lambda *_: "FAKE-key", {}, wall_clock=clock)
        with mock.patch.object(fd, "usage_event_from_dict", convert), \
                mock.patch.object(FakeProcess, "read_line", read_line):
            res = RouteService({"grok": adapter}, breaker, clock).handle(
                request(engine="grok", model="m", kind="api_key", conn_id="k", credential_env="XAI_API_KEY",
                        deadline_s=deadline_s))
        return res, breaker, clock

    def test_a_limit_or_an_error_found_before_the_deadline_is_reported(self) -> None:
        for count in (63, 64, 65):  # the deadline is looked at before the 64th message, and after the last
            for first, code, state in ((self.LIMIT, c.PLAN_LIMIT, "open"), (self.LOGIN, c.AUTH_FAILED, None),
                                       (said(1), c.DEADLINE_EXCEEDED, "closed")):
                with self.subTest(messages=count, code=code):
                    messages = [first, *(said(i + 2) for i in range(count - 1))]
                    res, breaker, clock = self.handle([{"type": "agent_end", "messages": messages}],
                                                      count + 30.0, read_s=1.0)  # reconciled in time, then too late
                    self.assertEqual(res["code"], code, res)
                    if state is not None:
                        self.assertEqual(breaker.state("api_key:k"), state)
                    if first is self.LIMIT:
                        self.assertGreater(res["limit"]["reset_at"], clock())
                        self.assertEqual(breaker.admit("api_key:k", "m", "t2")["code"], c.BREAKER_OPEN)

    def test_a_limit_or_an_error_is_found_before_the_messages_are_reconciled(self) -> None:
        for count in (255, 256, 257):  # reconciling looks at the deadline before the 256th message
            for first, code, state in ((self.LIMIT, c.PLAN_LIMIT, "open"), (self.LOGIN, c.AUTH_FAILED, None),
                                       (said(1), c.DEADLINE_EXCEEDED, "closed")):
                for deadline_s in (100.0, count + 30.0):  # too late while reconciling, and while reporting
                    with self.subTest(messages=count, code=code, deadline_s=deadline_s):
                        messages = [first, *(said(i + 2) for i in range(count - 1))]
                        res, breaker, clock = self.handle([{"type": "agent_end", "messages": messages}],
                                                          deadline_s, read_s=1.0)
                        self.assertEqual(res["code"], code, res)
                        if state is not None:
                            self.assertEqual(breaker.state("api_key:k"), state)
                        if first is self.LIMIT:
                            self.assertGreater(res["limit"]["reset_at"], clock())
                            self.assertEqual(breaker.admit("api_key:k", "m", "t2")["code"], c.BREAKER_OPEN)

    def test_an_untyped_error_does_not_hide_a_refused_login(self) -> None:
        aborted = {"role": "assistant", "content": [], "stopReason": "aborted"}
        for count in (63, 64, 65):
            for deadline_s in (1000.0, count + 30.0):  # in time, and too late while reporting
                for early, late, code in (
                    (self.LOGIN, aborted, c.AUTH_FAILED), (aborted, self.LOGIN, c.AUTH_FAILED),
                    (self.LOGIN, self.LIMIT, c.PLAN_LIMIT), (self.LIMIT, self.LOGIN, c.PLAN_LIMIT),
                    (self.LIMIT, aborted, c.PLAN_LIMIT), (aborted, aborted, c.ENGINE_ERROR),
                ):
                    with self.subTest(messages=count, deadline_s=deadline_s, early=early, late=late):
                        messages = [said(i + 1) for i in range(count)]
                        messages[0], messages[50] = early, late
                        res, breaker, _clock = self.handle([{"type": "agent_end", "messages": messages}],
                                                           deadline_s, read_s=1.0)
                        self.assertEqual(res["code"], code, res)
                        if code == c.PLAN_LIMIT:
                            self.assertEqual(breaker.state("api_key:k"), "open")

    def test_no_later_frame_hides_a_refused_login(self) -> None:
        aborted = {"role": "assistant", "content": [], "stopReason": "aborted"}
        failed = {"type": "error", "error": "engine_error"}
        login, limit = ({"type": "message_end", "message": message} for message in (self.LOGIN, self.LIMIT))
        for name, last in {
            "message": [{"type": "message_end", "message": aborted}, {"type": "agent_end"}],
            "turn": [{"type": "turn_end"}, {"type": "turn_end", "message": aborted}, {"type": "agent_end"}],
            "update": [{"type": "message_update", "assistantMessageEvent": failed}, {"type": "agent_end"}],
            "error": [failed, {"type": "agent_end"}],
            "result": [{**failed, "type": "result"}],
        }.items():
            with self.subTest(last=name):
                self.assertEqual(self.handle([login, *last], 10.0)[0]["code"], c.AUTH_FAILED)
                self.assertEqual(self.handle([limit, login, *last], 10.0)[0]["code"], c.PLAN_LIMIT)
        refused = {"type": "result", "error": {"type": "rate_limit", "status": 429}}
        self.assertEqual(self.handle([login, refused], 10.0)[0]["code"], c.PLAN_LIMIT)

    def test_a_limit_streamed_before_a_slow_last_frame_is_reported(self) -> None:
        script = [{"type": "message_end", "message": self.LIMIT},
                  {"type": "agent_end", "messages": [said(i + 1) for i in range(600)]}]
        res, breaker, _clock = self.handle(script, 100.0, read_s=1.0)  # too late while it is reconciled
        self.assertEqual((res["code"], breaker.state("api_key:k")), (c.PLAN_LIMIT, "open"))

    def test_every_last_frame_is_held_to_the_deadline(self) -> None:
        said_so = {"type": "message_end", "message": said(3)}
        for name, last in {"omitted": {}, "null": {"messages": None}, "no list": {"messages": "x"},
                           "empty": {"messages": []}, "listed": {"messages": [said(3)]}}.items():
            with self.subTest(messages=name):
                end = {"type": "agent_end", **last}
                self.assertEqual(self.handle([said_so, end], 10.0, last_line_s=9.0)[0]["code"], None)
                self.assertEqual(self.handle([said_so, end], 10.0, last_line_s=10.0)[0]["code"], c.DEADLINE_EXCEEDED)
                limited = {"type": "message_end", "message": self.LIMIT}
                self.assertEqual(self.handle([limited, end], 10.0, last_line_s=10.0)[0]["code"], c.PLAN_LIMIT)


if __name__ == "__main__":
    unittest.main()
