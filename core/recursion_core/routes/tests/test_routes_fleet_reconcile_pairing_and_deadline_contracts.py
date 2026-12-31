"""Pairing streamed usage with ``agent_end``: the best pairing is found, in linear time, within the deadline.

* No other pairing has more pairs, and none as large corrects or adds fewer figures.
* A figure the vendor never gave is not invented, so it can still be added later.
* An answer that is ready only after the deadline is not an answer; a limit or an error found by then is.
* A limit outranks a refused login, and a refused login any other error, whichever frames they come in; a frame states
  its limit once, when it is read.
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
    def work(self, limit: int, operation, *args) -> tuple[object, int]:
        """Count lines executed in the reconciler, including loops that never check the deadline."""
        ran, before = 0, sys.gettrace()

        def trace(frame, event, _arg):
            nonlocal ran
            if frame.f_code.co_filename != fr.__file__:
                return None
            ran += event == "line"
            if ran >= limit:
                self.fail(f"{operation.__name__} reached {limit} lines of work")
            return trace

        sys.settrace(trace)
        try:
            result = operation(*args)
        finally:
            sys.settrace(before)
        self.assertGreater(ran, 0)
        return result, ran

    def test_messages_that_rule_each_other_out_are_paired_in_linear_time(self) -> None:
        def measure(name: str, size: int) -> tuple[int, int]:
            streamed, messages = ([*(said(30) for _ in range(size)),
                                   *(said(30, **{name: f"{side}{i}"}) for i in range(size))] for side in "ab")
            seen = [report(message) for message in streamed]
            left, total = self.work(800 * size, fr._unrecorded_usage, messages, seen, read)
            self.assertEqual(left, set())
            finals = [report(message) for message in messages]
            seen, finals = fr._compact(seen, finals, -1), fr._compact(finals, seen, -2)
            pairs = {i: i for i in range(size)}  # every plain report has a message that a named one needs
            _, pairing = self.work(100 * size, fr._pair_best, seen, finals, pairs, set(), fr._no_check)
            self.assertEqual((len(pairs), len(set(pairs.values()))), (2 * size, 2 * size))
            return total, pairing

        for name in ("call", "message_id"):
            with self.subTest(name=name):
                small, large = (measure(name, size) for size in (500, 2000))
                self.assertLess(large[0], 4.4 * small[0], "total")
                self.assertLess(large[1], 4.4 * small[1], "pairing")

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
            pairs: dict[int, int] = {}
            fr._pair_by_figures(seen, finals, pairs, fr._message_keys, fr._no_check)
            _, ran = self.work(650 * len(seen), fr._pair_best, seen, finals, pairs, set(), fr._no_check)
            self.assertEqual((len(pairs), len(set(pairs.values()))), (len(seen), len(seen)))
            self.assertTrue(all(a is None or a == b for i, j in pairs.items()
                                for a, b in zip(seen[i].figures, finals[j].figures)))
            return ran

        for own_text in (False, True):
            for length in (50, 100):
                with self.subTest(own_text=own_text, length=length):
                    small, large = (lines(*chains(size, length, own_text)) for size in (500, 2000))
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
               last_line_s: float = 0.0, times: tuple[float, ...] = ()) -> tuple[dict, ConnectionBreaker, FakeClock]:
        """One turn where converting each usage report takes ``read_s``, and the last line ``last_line_s``.

        ``times`` are when the lines come, in seconds from the start.
        """
        clock, real_read, real_line = FakeClock(), fd.usage_event_from_dict, FakeProcess.read_line
        start, coming = clock(), iter(times)

        def convert(*args, **kwargs) -> dict | None:
            clock.advance(read_s)
            return real_read(*args, **kwargs)

        def read_line(process: FakeProcess, timeout_s: float):
            line = real_line(process, timeout_s)
            clock.advance(0.0 if process.script else last_line_s)
            clock.advance(max(0.0, start + next(coming, 0.0) - clock()))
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

    def test_a_limit_that_resets_before_the_turn_ends_gets_the_cooldown(self) -> None:
        """The reset is 90 s after the limit was read, and the turn ends later: the breaker waits its own 300 s."""
        limit = {**self.LIMIT, "retry_after_s": 90}
        for count, ended in ((63, 125.0), (64, 126.0), (65, 127.0)):
            with self.subTest(messages=count):
                messages = [limit, *(said(i + 2) for i in range(count - 1))]
                start = FakeClock()()
                res, breaker, clock = self.handle([{"type": "agent_end", "messages": messages}],
                                                  count + 30.0, read_s=1.0)
                until = start + ended + 300.0
                self.assertEqual((res["code"], clock()), (c.PLAN_LIMIT, start + ended))
                self.assertEqual((res["limit"]["reset_at"], res["retry_at"]), (start + 90.0, until))
                notice = res["limit_notice"]
                self.assertEqual((notice["code"], notice["scope"], notice["reset_at"]),
                                 (c.PLAN_LIMIT, "connection", until))
                self.assertEqual(notice["choices"], [{"action": "wait", "until": until}, {"action": "cancel"}])
                clock.advance(299.0)
                refused = breaker.admit("api_key:k", "m", "t2")
                self.assertEqual((refused["code"], refused["retry_at"]), (c.BREAKER_OPEN, until))
                clock.advance(1.0)
                self.assertTrue(breaker.admit("api_key:k", "m", "t2")["admitted"])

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


class FrameTest(unittest.TestCase):
    """What the error frames of one turn come to together, and when the limit that one of them states resets."""

    LIMIT = {"error": "rate_limit", "status": 429}
    LOGIN = {"error": "unauthorized", "status": 401}
    OTHER = {"error": "engine_error"}
    RANKED = ((LIMIT, c.PLAN_LIMIT), (LOGIN, c.AUTH_FAILED), (OTHER, c.ENGINE_ERROR))  # the surest first
    handle = LateTest.handle

    @staticmethod
    def failed(kind: str, stop: str = "error", **fields) -> dict:
        return {"type": kind, "message": {"role": "assistant", "content": [], "stopReason": stop, **fields}}

    def outcome(self, *script: dict) -> tuple[str | None, str]:
        """The code a turn ends with, and the state it leaves the breaker in."""
        res, breaker, _clock = self.handle(list(script), 10.0)
        return res["code"], breaker.state("api_key:k")

    def reset_at(self, *script: dict) -> float:
        """When the limit of a turn resets, on a clock that starts at 20 and moves 1 s each time it is read."""
        now = [20.0]

        def clock() -> float:
            now[0] += 1.0
            return now[0]

        res = fd.drive_jsonl_turn("pi", FakeProcess(script), request(engine="pi", model="m"), 500.0, [],
                                  clock=clock, wall_clock=lambda: now[0])
        self.assertEqual(res["code"], c.PLAN_LIMIT)
        return res["limit"]["reset_at"]

    def test_a_turn_end_can_state_a_surer_error_than_its_message(self) -> None:
        end = {"type": "agent_end"}
        answer = {"type": "message_end", "message": said(3)}
        for name, first, last, expected in (
            ("limit after login", self.failed("message_end", **self.LOGIN), self.LIMIT, (c.PLAN_LIMIT, "open")),
            ("login after abort", self.failed("message_end", "aborted"), self.LOGIN, (c.AUTH_FAILED, "closed")),
            ("limit after answer", answer, self.LIMIT, (c.PLAN_LIMIT, "open")),
        ):
            with self.subTest(name):
                self.assertEqual(self.outcome(first, self.failed("turn_end", **last), end), expected)

    def test_a_turn_end_adds_only_the_error_to_a_message_already_read(self) -> None:
        last = {"type": "turn_end", "message": {**said(3), "stopReason": "error", **self.LIMIT}}
        res = self.handle([{"type": "message_end", "message": said(3)}, last, {"type": "agent_end"}], 10.0)[0]
        self.assertEqual((res["code"], [ev["kind"] for ev in res["events"]].count("usage")), (c.PLAN_LIMIT, 1))

    def test_a_frame_states_its_reset_once(self) -> None:
        for hints, expected in (({"retry_after_s": 90}, 112.0), ({"resets_at": 24.5, "retry_after_s": 90}, 24.5)):
            limit = {**self.LIMIT, **hints}
            message, turn = self.failed("message_end", **limit), self.failed("turn_end", **limit)
            for name, script in {
                "error": [{"type": "error", **limit}],
                "result": [{"type": "result", **limit}],
                "result without a tag": [{"type": "result", "status": 429, **hints}],
                "message": [message],
                "turn": [turn],
                "message and the turn that repeats it": [message, turn],
            }.items():
                with self.subTest(name, hints=hints):
                    self.assertEqual(self.reset_at(*script), expected)
        turn = [self.failed(kind, **self.LIMIT, retry_after_s=90) for kind in ("message_end", "turn_end")]
        self.assertGreater(self.reset_at(*turn, *turn), 112.0)  # the next turn states a limit of its own

    def test_an_agent_end_that_repeats_a_streamed_error_does_not_move_its_reset(self) -> None:
        """A limit is read at 0 s with a wait of 90 s, and the last frame comes at 95 s: the breaker waits its 300 s."""
        def limited(message_id: str = "", **fields) -> dict:
            named = {"id": message_id} if message_id else {}
            return self.failed("message_end", **{**self.LIMIT, "retry_after_s": 90, **named, **fields})

        other_words = limited("a", details={"n": 1})
        other_words["message"]["stopReason"] = "aborted"
        for name, streamed, listed, reset, retry in (
            ("no messages", [limited("a")], [], 90.0, 395.0),
            ("the same", [limited("a")], [limited("a")], 90.0, 395.0),
            ("without ids", [limited()], [limited()], 90.0, 395.0),
            ("streamed without its id", [limited()], [limited("a")], 90.0, 395.0),
            ("listed without its id", [limited("a")], [limited()], 90.0, 395.0),
            ("twice", [limited("a")], [limited("a"), limited("a")], 90.0, 395.0),
            ("of two turns", [limited("a"), {"type": "turn_end"}, limited("b")],
             [limited("a"), limited("b")], 90.0, 395.0),
            ("of a turn_end", [{**limited("a"), "type": "turn_end"}], [limited("a")], 90.0, 395.0),
            ("in other words", [limited("a")], [other_words], 90.0, 395.0),
            ("another message", [limited("a")], [limited("a"), limited("b")], 185.0, 185.0),
            ("another wait", [limited("a")], [limited("a", retry_after_s=120)], 215.0, 215.0),
            ("not streamed", [], [limited("a")], 185.0, 185.0),
        ):
            with self.subTest(name):
                start = FakeClock()()
                end = {"type": "agent_end", "messages": [one["message"] for one in listed]}
                res, breaker, clock = self.handle([*streamed, end], 200.0, last_line_s=95.0)
                self.assertEqual((res["code"], clock()), (c.PLAN_LIMIT, start + 95.0))
                self.assertEqual((res["limit"]["reset_at"], res["limit_notice"]["reset_at"]),
                                 (start + reset, start + retry))
                clock.advance(90.0)
                self.assertEqual(breaker.admit("api_key:k", "m", "t2")["admitted"], retry <= 185.0)

    def limited(self, kind: str, message_id: str = "", **fields) -> dict:
        """A frame of a message that failed with a wait of 90 s. An update holds it twice, as the vendor sends it."""
        frame = self.failed(kind, **{"code": "rate_limit", "status": 429, "retry_after_s": 90, **fields},
                            **({"id": message_id} if message_id else {}))
        if kind == "message_update":
            frame["assistantMessageEvent"] = {"type": "error", "error": frame["message"]}
        return frame

    def check_resets(self, cases: dict[str, tuple[list[tuple[float, dict]], float, str, float]]) -> None:
        """Each case has frames with their times, the time of the last one, the ids it lists, and the reset.

        An id of "-" is a message without one. The connection is refused up to that reset, or for the 300 s of the
        breaker if the turn ended after it.
        """
        for name, (steps, ended, listed, reset) in cases.items():
            with self.subTest(name):
                messages = [self.limited("", one.strip("-"))["message"] for one in listed]
                script = [*(frame for _, frame in steps), {"type": "agent_end", "messages": messages}]
                start = FakeClock()()
                res, breaker, clock = self.handle(script, 500.0, times=(*(at for at, _ in steps), ended))
                until = reset if reset > ended else ended + 300.0
                self.assertEqual((res["code"], clock() - start), (c.PLAN_LIMIT, ended))
                self.assertEqual((res["limit"]["reset_at"] - start, res["limit_notice"]["reset_at"] - start),
                                 (reset, until))
                clock.advance(until - ended - 1.0)
                self.assertFalse(breaker.admit("api_key:k", "m", "t2")["admitted"])
                clock.advance(1.0)
                self.assertTrue(breaker.admit("api_key:k", "m", "t3")["admitted"])

    def test_a_turn_end_with_another_message_id_states_a_limit_of_its_own(self) -> None:
        def ends(first: str, second: str) -> list[tuple[float, dict]]:
            return [(0.0, self.limited("message_end", first)), (10.0, self.limited("turn_end", second))]

        self.check_resets({
            "another message": (ends("a", "b"), 10.0, "ab", 100.0),
            "another message, not listed": (ends("a", "b"), 10.0, "", 100.0),
            "another message, listed late": (ends("a", "b"), 95.0, "ab", 100.0),
            "the same message": (ends("a", "a"), 95.0, "a", 90.0),
            "the turn without an id": (ends("a", ""), 95.0, "a", 90.0),
            "the message without an id": (ends("", "b"), 95.0, "b", 90.0),
            "no ids": (ends("", ""), 95.0, "-", 90.0),
        })

    def test_an_error_without_an_id_is_repeated_by_one_listed_message(self) -> None:
        one = [(0.0, self.limited("message_end"))]
        turn = [*one, (0.0, self.limited("turn_end"))]
        self.check_resets({
            "two messages": (one, 10.0, "ab", 100.0),
            "two messages after the end of the turn": (turn, 10.0, "ab", 100.0),
            "two messages without ids": (one, 10.0, "--", 100.0),
            "one message": (one, 95.0, "a", 90.0),
            "one message, listed twice": (one, 95.0, "aa", 90.0),
            "two of two": ([*turn, *turn], 95.0, "ab", 90.0),
            "three of two": ([*turn, *turn], 95.0, "aba-", 185.0),
            "named by the end of its turn": ([*one, (0.0, self.limited("turn_end", "a"))], 95.0, "ab", 185.0),
            **{f"with and without an id, {ids}": ([*one, (0.0, self.limited("message_end", "a"))], 95.0, ids, 90.0)
               for ids in ("ab", "ba", "a-", "-a", "--")},
        })

    def test_a_message_update_states_its_reset_once(self) -> None:
        def update(message_id: str = "", at: float = 0.0) -> tuple[float, dict]:
            return at, self.limited("message_update", message_id)

        bare = {"type": "error", "code": "rate_limit", "status": 429}
        flat, message = {**bare, "retry_after_s": 90}, self.limited("", "a")["message"]
        self.check_resets({
            "update": ([update("a")], 95.0, "a", 90.0),
            "update without an id": ([update()], 95.0, "a", 90.0),
            "update, listed without an id": ([update("a")], 95.0, "-", 90.0),
            "update of another message": ([update("a")], 95.0, "ab", 185.0),
            "update without an id, two messages": ([update()], 95.0, "ab", 185.0),
            "two updates": ([update("a"), update("a", 10.0)], 95.0, "a", 90.0),
            "two updates of two messages": ([update("a"), update("b", 10.0)], 10.0, "ab", 100.0),
            "every frame": ([update("a"), (10.0, self.limited("message_end", "a")),
                             (20.0, self.limited("turn_end", "a"))], 95.0, "a", 90.0),
            "every frame without an id": ([update(), (10.0, self.limited("message_end")),
                                           (20.0, self.limited("turn_end"))], 95.0, "a", 90.0),
            "the next message": ([update(), (10.0, {"type": "message_start"}), (10.0, self.limited("message_end"))],
                                 10.0, "ab", 100.0),
            "only the message has the wait": ([(0.0, {"type": "message_update", "message": message,
                                                      "assistantMessageEvent": bare})], 95.0, "a", 90.0),
            "only the frame has the wait": ([(0.0, {**flat, "error": {**message, "retry_after_s": None}})],
                                            95.0, "", 90.0),
            **{f"error frame with its {name}": ([(0.0, {"type": "error", name: message})], 95.0, "a", 90.0)
               for name in ("error", "message")},
            "error frame": ([(0.0, flat)], 95.0, "a", 90.0),
            "error frame, two messages": ([(0.0, flat)], 95.0, "ab", 185.0),
        })
        update_a = self.limited("message_update", "a")
        self.assertEqual(self.reset_at(update_a), self.reset_at(self.limited("message_end", "a")))

    def test_an_error_frame_without_a_message_is_of_the_open_one(self) -> None:
        flat = self.limited("")
        flat = (0.0, {"type": "error", **{name: flat["message"][name] for name in ("code", "status", "retry_after_s")}})
        start = 0.0, {"type": "message_start", "message": {"role": "assistant", "id": "a", "content": []}}
        for name, before in {"named": [start], "no id": [(0.0, {"type": "message_start"})], "no start": []}.items():
            for kind in ("message_end", "turn_end"):
                last = 95.0, self.limited(kind, "a", errorMessage="slow down")
                self.check_resets({f"{name}, {kind}, lists {ids}": ([*before, flat, last], 95.0, ids, reset)
                                   for ids, reset in (("", 90.0), ("a", 90.0), ("ab", 185.0))})
        self.check_resets({
            "of another message": ([start, flat, (10.0, self.limited("message_end", "b"))], 10.0, "ab", 100.0),
            "in no message": ([flat, (10.0, flat[1])], 10.0, "ab", 100.0),
        })

    def test_an_update_is_read_with_both_copies_of_its_message(self) -> None:
        def update(nested: dict, **outer) -> list[tuple[float, dict]]:
            frame = self.failed("message_update", "pending", id="a", **outer)
            frame["assistantMessageEvent"] = {"type": "error", "error": self.failed("", id="a", **nested)["message"]}
            return [(0.0, frame)]

        limit, wait = {"status": 429, "code": "rate_limit"}, {"retry_after_s": 90}
        self.check_resets({f"{name}, lists {ids!r}": (steps, 95.0, ids, 90.0) for ids in ("", "a") for name, steps in {
            "outer": update({}, **limit, **wait), "outer, a login in it": update(self.LOGIN, **limit, **wait),
            "nested": update({**limit, **wait}), "wait beside the limit": update(limit, **wait)}.items()})
        for nested, outer, code in (({}, self.LOGIN, c.AUTH_FAILED), (self.LOGIN, {}, c.AUTH_FAILED),
                                    (self.OTHER, self.LOGIN, c.AUTH_FAILED), ({}, self.OTHER, c.ENGINE_ERROR)):
            with self.subTest(nested=nested, outer=outer):
                self.assertEqual(self.outcome(update(nested, **outer)[0][1], {"type": "agent_end"}), (code, "closed"))

    def test_a_hint_on_the_envelope_is_the_same_on_the_message(self) -> None:
        def wrapped(**hint) -> dict:
            message = self.limited("", "a", retry_after_s=None)["message"]
            return {"type": "error", "code": "rate_limit", "status": 429, **hint, "error": message}

        first = 0.0, wrapped(retry_after_s=90)
        self.check_resets({
            "listed": ([first], 95.0, "a", 90.0), "listed with another": ([first], 95.0, "ab", 185.0),
            **{f"then its {kind}": ([first, (95.0, self.limited(kind, "a"))], 95.0, "a", 90.0)
               for kind in ("message_end", "turn_end")},
        })
        for name in ("retry_after_s", "resets_at"):
            keys = [fd._error_key(wrapped(**{name: one})) for one in (True, 1, 1.0)]
            self.assertEqual(len(set(keys)), 3)
            self.assertEqual(keys, [fd._error_key({**self.LIMIT, name: one}) for one in (True, 1, 1.0)])

    def test_an_error_frame_and_the_message_it_carries_are_both_read(self) -> None:
        end = {"type": "agent_end"}
        for i, (ours, _code) in enumerate(self.RANKED):
            for j, (theirs, _code) in enumerate(self.RANKED):
                code = self.RANKED[min(i, j)][1]
                message = self.failed("", **theirs, id="a")["message"]
                wrapped = {"type": "error", "code": ours["error"], "error": message}
                beside = {"type": "error", **ours, "message": message}
                for name, script in {
                    "error in it": [wrapped, end], "message in it": [beside, end],
                    "update, error in it": [{"type": "message_update", "assistantMessageEvent": wrapped}, end],
                    "update, message beside it": [{"type": "message_update", "message": message,
                                                   "assistantMessageEvent": {"type": "error", **ours}}, end],
                }.items():
                    with self.subTest(name, frame=ours["error"], message=theirs["error"]):
                        self.assertEqual(self.outcome(*script), (code, "open" if code == c.PLAN_LIMIT else "closed"))

    def test_many_repeated_errors_are_looked_up_in_linear_time(self) -> None:
        size = 4000
        streamed = [self.failed("message_end", **self.LIMIT, id=f"m{i}", retry_after_s=90 + i / size,
                                errorMessage=f"e{i}") for i in range(size)]
        end = {"type": "agent_end", "messages": [one["message"] for one in streamed]}
        took = []
        for _ in range(3):  # the best of three: another process may take the processor
            clock = FakeClock(0.0)
            process = FakeProcess([*streamed, end], clock)
            real = process.read_line

            def read_line(timeout_s: float, process=process, real=real, clock=clock):
                line = real(timeout_s)
                if not process.script:
                    clock.advance(95.0)
                    took.append(-time.perf_counter())
                return line

            process.read_line = read_line
            res = fd.drive_jsonl_turn("pi", process, request(engine="pi", model="m"), 200.0, [],
                                      clock=clock, wall_clock=clock)
            took[-1] += time.perf_counter()
            self.assertEqual(res["limit"]["reset_at"], 90 + (size - 1) / size)
        self.assertLess(min(took), 0.5)  # comparing each message with each error takes seconds

    def test_a_corrected_hint_is_read_although_it_equals_the_wrong_one(self) -> None:
        """JSON ``true`` is no wait, but it equals 1 in Python."""
        for wait in (1, 1.0):
            for name, wrong, right in (
                ("envelope", {**self.LIMIT, "retry_after_s": True}, {**self.LIMIT, "retry_after_s": wait}),
                ("error object", *({"error": {"type": "rate_limit", "status": 429, "retry_after_s": one}}
                                   for one in (True, wait))),
            ):
                message, end = self.failed("message_end", **wrong), {"type": "agent_end"}
                turn, last = self.failed("turn_end", **right), self.failed("", **right)["message"]
                for where, script in {
                    "turn": [message, turn, end],
                    "turn, then listed": [message, turn, {**end, "messages": [last]}],
                    "listed": [message, {**end, "messages": [last]}],
                }.items():
                    with self.subTest(name, where=where, wait=wait):
                        self.assertEqual(self.reset_at(*script), 24.0)  # the second frame is read at 23

    def test_the_code_of_a_message_is_read_when_its_error_gives_no_tag(self) -> None:
        answer, end = {"type": "message_end", "message": said(3)}, {"type": "agent_end"}
        for tag, expected in (*((tag, (c.PLAN_LIMIT, "open")) for tag in sorted(fd._LIMIT_ERROR_TAGS)),
                              *((tag, (c.AUTH_FAILED, "closed")) for tag in sorted(fd._AUTH_ERROR_TAGS)),
                              ("overloaded", (c.ENGINE_ERROR, "closed")), (None, (c.ENGINE_ERROR, "closed"))):
            for error in ({}, {"error": None}, {"error": {}}, {"error": {"type": None, "code": None}},
                          {"error": {"type": None, "code": None, "status": None}}):
                fields = {"code": tag, **error}
                message, turn = self.failed("message_end", **error), self.failed("turn_end", **fields)
                for name, script in {
                    "message": [self.failed("message_end", **fields), end],
                    "turn": [answer, turn, end],
                    "corrected by the turn": [message, turn, end],
                    "agent": [answer, {**end, "messages": [said(3), turn["message"]]}],
                    "result": [{"type": "result", "status": "error", **fields}],
                }.items():
                    with self.subTest(name, tag=tag, error=error):
                        self.assertEqual(self.outcome(*script), expected)
        own = {"code": "rate_limit", "error": {"type": "engine_error"}}  # a tag of its own is not replaced
        self.assertEqual(self.outcome(self.failed("message_end", **own), end), (c.ENGINE_ERROR, "closed"))

    def test_a_result_with_an_error_code_is_not_an_answer(self) -> None:
        login = {"type": "error", **self.LOGIN}
        for tag, code in (*((tag, c.PLAN_LIMIT) for tag in sorted(fd._LIMIT_ERROR_TAGS)),
                          *((tag, c.AUTH_FAILED) for tag in sorted(fd._AUTH_ERROR_TAGS)),
                          *((tag, c.ENGINE_ERROR) for tag in sorted(fd._SAFE_ERROR_TAGS))):
            for more in ({}, {"status": "ok"}, {"subtype": "success", "is_error": False, "error": None}):
                with self.subTest(tag=tag, more=more):
                    result = {"type": "result", "code": tag, "result": "ok", **more}
                    state = "open" if code == c.PLAN_LIMIT else "closed"
                    self.assertEqual(self.outcome(result), (code, state))
                    after = c.PLAN_LIMIT if code == c.PLAN_LIMIT else c.AUTH_FAILED
                    self.assertEqual(self.outcome(login, result), (after, state))
        for code in (None, "", "ok", "success", 0, 200, ["rate_limit"], {"rate_limit": 1}):  # not an error code
            with self.subTest(code=code):
                self.assertEqual(self.outcome({"type": "result", "code": code, "result": "ok"}), (None, "closed"))

    def test_what_an_error_object_lacks_is_read_from_its_envelope(self) -> None:
        login = {"type": "error", **self.LOGIN}
        for name, frame, code in (
            ("null status", {"status": 429, "error": {"type": "engine_error", "status": None}}, c.PLAN_LIMIT),
            ("no status", {"status": 429, "error": {"type": "engine_error"}}, c.PLAN_LIMIT),
            ("null tag", {"code": "rate_limit", "error": {"type": None, "code": None}}, c.PLAN_LIMIT),
            ("null login status", {"status": 401, "error": {"type": "engine_error", "status": None}}, c.AUTH_FAILED),
            ("own status", {"status": 429, "error": {"type": "engine_error", "status": 500}}, c.ENGINE_ERROR),
            ("own tag", {"code": "rate_limit", "error": {"type": "engine_error"}}, c.ENGINE_ERROR),
        ):
            for kind in ("error", "result"):
                with self.subTest(name, kind=kind):
                    script = [{"type": kind, **frame}, {"type": "agent_end"}]
                    self.assertEqual(self.outcome(*script)[0], code)
                    after = c.PLAN_LIMIT if code == c.PLAN_LIMIT else c.AUTH_FAILED
                    self.assertEqual(self.outcome(login, *script)[0], after)

    def test_the_surest_error_wins_in_any_frames_and_any_order(self) -> None:
        def forms(fields: dict) -> dict[str, list[dict]]:
            """The frames that can state an error before the last one."""
            return {
                "error": [{"type": "error", **fields}],
                "update": [{"type": "message_update", "assistantMessageEvent": {"type": "error", **fields}}],
                "message": [self.failed("message_end", **fields)],
                "turn": [{"type": "message_end", "message": said(3)}, self.failed("turn_end", **fields)],
            }

        def finals(fields: dict) -> dict[str, list[dict]]:
            """The last frames of a turn that can state an error."""
            tag, status = fields["error"], fields.get("status")
            return {
                **{name: [*frames, {"type": "agent_end"}] for name, frames in forms(fields).items()},
                "agent": [{"type": "agent_end", "messages": [self.failed("", **fields)["message"]]}],
                "result": [{"type": "result", **fields}],
                "result code": [{"type": "result", "code": tag}],
                "result envelope": [{"type": "result", "status": status,
                                     "error": {"type": "engine_error", "status": None}}],
            }

        for i, (early, _code) in enumerate(self.RANKED):
            for j, (late, _code) in enumerate(self.RANKED):
                code = self.RANKED[min(i, j)][1]
                for first, start in forms(early).items():
                    for last, end in finals(late).items():
                        with self.subTest(early=early["error"], first=first, late=late["error"], last=last):
                            self.assertEqual(self.outcome(*start, *end),
                                             (code, "open" if code == c.PLAN_LIMIT else "closed"))


if __name__ == "__main__":
    unittest.main()
