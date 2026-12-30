"""What the copies of one error come to together, and which message an error without an id is taken to be of.

* A copy that names no bucket or no wait is read with the copies beside it: it never fences more than they name.
* A wait counts only for the bucket it was given for, and a message is repeated once, whatever it stated.
* An error stated while no message was open waits for the message that repeats it, whichever frames come between.
* An update that names another message opens it.
* A wait too short for the clock does not hide that the wait after it was corrected.
"""

from __future__ import annotations

import sys
import unittest

from recursion_core.routes import _fleet_drivers as fd
from recursion_core.routes import contract as c
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.tests import test_routes_fleet_reconcile_pairing_and_deadline_contracts as base
from recursion_core.routes.tests.fakes import FakeClock, FakeProcess, request

LIMIT = {"code": "rate_limit", "status": 429}
SCOPED = {"type": "rate_limit", "scope": "model", "model": "m"}
KEY = "api_key:k"


def message(message_id: str = "", **fields) -> dict:
    """An assistant message that failed."""
    return {"role": "assistant", "content": [], "stopReason": "error", **({"id": message_id} if message_id else {}),
            **fields}


def update(outer: dict, nested: dict, **frame) -> dict:
    """An update that holds its message twice, as the vendor sends it."""
    return {"type": "message_update", "message": outer,
            "assistantMessageEvent": {"type": "error", **frame, "error": nested}}


def start(message_id: str = "") -> dict:
    return {"type": "message_start", "message": {**message(message_id), "stopReason": "stop"}}


def end(*messages: dict) -> dict:
    return {"type": "agent_end", "messages": list(messages)}


class Turns(unittest.TestCase):
    handle = base.LateTest.handle

    def turn(self, *steps: tuple[float, dict]) -> tuple[dict, dict, ConnectionBreaker, FakeClock]:
        """Run frames at their times. Also returns the resets of the turn by model, None being the connection."""
        begun = FakeClock()()
        res, breaker, clock = self.handle([frame for _, frame in steps], 500.0, times=tuple(at for at, _ in steps))
        self.assertEqual((res["code"], clock() - begun), (c.PLAN_LIMIT, steps[-1][0]))
        limits = (res["limit"], *res["limit"].get("other_limits", ()))
        resets = {one["model"]: one["reset_at"] and one["reset_at"] - begun for one in limits}
        return res, resets, breaker, clock

    def check(self, reset: float, retry: float, *steps: tuple[float, dict]) -> None:
        """The connection limit of a turn resets at ``reset``, and the breaker admits again at ``retry``."""
        res, resets, breaker, clock = self.turn(*steps)
        begun = FakeClock()()
        self.assertEqual((resets, res["limit_notice"]["reset_at"] - begun), ({None: reset}, retry))
        clock.advance(begun + retry - 1.0 - clock())
        self.assertFalse(breaker.admit(KEY, "m", "t2")["admitted"])
        clock.advance(1.0)
        self.assertTrue(breaker.admit(KEY, "m", "t3")["admitted"])


class CopiesTest(Turns):
    """An update, or an error frame, and the copies of the message it carries."""

    def check_model_only(self, *steps: tuple[float, dict], reset: float = 600.0) -> None:
        _res, resets, breaker, _clock = self.turn(*steps)
        self.assertEqual(resets, {"m": reset})
        self.assertEqual(breaker.admit(KEY, "m", "t2")["code"], c.BREAKER_OPEN)
        self.assertTrue(breaker.admit(KEY, "another", "t2")["admitted"])

    def test_a_limit_of_one_model_does_not_fence_the_connection(self) -> None:
        limited = message("a", status=429, retry_after_s=600, error=SCOPED)
        vague = message("a", status=429, retry_after_s=600, error={"type": "rate_limit"})
        for name, frame in {
            "both copies": update(limited, limited),
            "only the nested one": update(vague, limited),
            "only the outer one": update(limited, vague),
            "the event has the limit too": update(limited, limited, **LIMIT, retry_after_s=600),
            "error frame": {"type": "error", "error": limited},
            "error frame with the limit": {"type": "error", **LIMIT, "retry_after_s": 600, "error": limited},
            "error frame, message beside it": {"type": "error", **LIMIT, "retry_after_s": 600, "message": limited},
            "scope and model apart": update(message("a", **LIMIT, retry_after_s=600, scope="model"),
                                            message("a", **LIMIT, retry_after_s=600, model="m")),
        }.items():
            with self.subTest(name):
                self.check_model_only((0.0, frame), (0.0, end()))
                self.check_model_only((0.0, frame), (10.0, {"type": "message_end", "message": limited}),
                                      (20.0, end(limited)))

    def test_the_vague_copy_alone_repeats_the_error_it_was_read_with(self) -> None:
        for message_id in ("a", ""):
            limited = message(message_id, status=429, retry_after_s=600, error=SCOPED)
            vague = message(message_id, status=429, retry_after_s=600, error="rate_limit")
            for kind in ("message_end", "turn_end"):
                with self.subTest(message_id=message_id, kind=kind):
                    self.check_model_only((0.0, update(vague, limited)), (10.0, {"type": kind, "message": vague}),
                                          (20.0, end(vague)))
            with self.subTest(message_id=message_id, kind="agent_end"):
                self.check_model_only((0.0, update(vague, limited)), (20.0, end(vague)))

    def test_a_connection_limit_that_was_stated_is_kept(self) -> None:
        limited = message("a", status=429, retry_after_s=600, error=SCOPED)
        whole = message("a", **LIMIT, retry_after_s=90, scope="connection")
        vague = message("a", **LIMIT, retry_after_s=90)
        for name, steps, resets in (
            ("in the update", [(0.0, update(whole, limited))], {None: 90.0, "m": 600.0}),
            ("later", [(0.0, update(vague, limited)), (10.0, {"type": "message_end", "message": whole})],
             {None: 100.0, "m": 600.0}),
            ("of another message", [(0.0, update(vague, limited)),
                                    (10.0, {"type": "message_end", "message": {**vague, "id": "b"}})],
             {None: 100.0, "m": 600.0}),
        ):
            with self.subTest(name):
                self.assertEqual(self.turn(*steps, (10.0, end()))[1], resets)

    def test_a_nested_error_takes_the_wait_of_its_envelope(self) -> None:
        for name, error in {
            "object": {"type": "rate_limit", "status": 429}, "tag": "rate_limit",
            "null wait": {"type": "rate_limit", "status": 429, "retry_after_s": None},
            "malformed wait": {"type": "rate_limit", "status": 429, "retry_after_s": True},
        }.items():
            nested = message("a", error=error)
            with self.subTest(name):
                self.check(600.0, 600.0, (0.0, update(message("a", retry_after_s=600), nested)), (0.0, end()))
                self.check(600.0, 600.0, (0.0, {"type": "error", "retry_after_s": 600, "error": nested}), (0.0, end()))
                self.check(600.0, 600.0, (0.0, update(message("a", retry_after_s=600), nested)),
                           (10.0, {"type": "message_end", "message": nested}), (20.0, end(nested)))
        own = message("a", error={"type": "rate_limit", "status": 429, "retry_after_s": 90})
        self.check(90.0, 90.0, (0.0, update(message("a", retry_after_s=600), own)), (0.0, end()))  # its own is surer

    def test_a_wait_is_not_read_for_the_bucket_of_another_copy(self) -> None:
        wide = message("a", **LIMIT, scope="connection")
        other = message("a", **LIMIT, scope="model", model="n")
        for wait in (900.0, 90.0):
            scoped = message("a", **LIMIT, scope="model", model="m", retry_after_s=wait)
            for name, frame in {"wide outside": update(wide, scoped), "wide inside": update(scoped, wide),
                                "error frame": {"type": "error", "error": scoped, "message": wide}}.items():
                for model, admitted in (("another", True), ("m", wait < 301.0)):  # one turn each: one probe at a time
                    with self.subTest(name, wait=wait, model=model):
                        res, resets, breaker, clock = self.turn((0.0, frame), (0.0, end()))
                        self.assertEqual(resets, {None: None, "m": wait})
                        self.assertEqual(res["limit_notice"]["reset_at"] - clock(), 300.0)
                        clock.advance(100.0)
                        self.assertFalse(breaker.admit(KEY, model, "t2")["admitted"])
                        clock.advance(201.0)
                        self.assertEqual(breaker.admit(KEY, model, "t3")["admitted"], admitted)
            with self.subTest("two models", wait=wait):
                self.assertEqual(self.turn((0.0, update(other, scoped)), (0.0, end()))[1], {"n": None, "m": wait})
        # The wait of the connection is not one of the model either; a copy that names no bucket has one for both.
        wide, scoped = {**wide, "retry_after_s": 90}, message("a", **LIMIT, scope="model", model="m")
        self.assertEqual(self.turn((0.0, update(wide, scoped)), (0.0, end()))[1], {None: 90.0, "m": None})
        frame = update(message("a", **LIMIT, scope="connection"), scoped, retry_after_s=90)
        self.assertEqual(self.turn((0.0, frame), (0.0, end()))[1], {None: 90.0, "m": 90.0})


class CreditTest(Turns):
    """An error frame without a message, and the message that repeats it."""

    FLAT = {"type": "error", **LIMIT, "retry_after_s": 90}

    @staticmethod
    def limited(message_id: str = "", wait: float = 90) -> dict:
        return message(message_id, **LIMIT, retry_after_s=wait)

    def test_a_message_that_starts_later_repeats_an_error_stated_before_it(self) -> None:
        unnamed = {"type": "error", "error": self.limited()}
        answer = {**message("z"), "stopReason": "stop"}
        for name, first, begin in (
            ("named", self.FLAT, [start("a")]), ("no id", self.FLAT, [{"type": "message_start"}]),
            ("two starts", self.FLAT, [start("z"), start("a")]),
            ("an answer before it", self.FLAT, [start("z"), {"type": "message_end", "message": answer}, start("a")]),
            ("an error with a message without an id", unnamed, [start("a")]),
        ):
            for kind in ("message_end", "turn_end"):
                for message_id in ("a", ""):
                    with self.subTest(name, kind=kind, message_id=message_id):
                        failed = self.limited(message_id)
                        self.check(90.0, 395.0, (0.0, first), *((1.0, one) for one in begin),
                                   (95.0, {"type": kind, "message": failed}), (95.0, end(failed)))

    def test_an_error_stated_before_a_message_is_repeated_by_one_only(self) -> None:
        for one, other in (("a", "b"), ("", "b"), ("", "")):
            ends = [(at, {"type": "message_end", "message": self.limited(message_id)})
                    for at, message_id in ((1.0, one), (10.0, other))]
            with self.subTest(one=one, other=other):
                self.check(100.0, 100.0, (0.0, self.FLAT), (1.0, start(one)), *ends, (10.0, end()))
        last = 10.0, {"type": "message_end", "message": self.limited("a")}
        self.check(100.0, 100.0, (0.0, self.FLAT), (1.0, {"type": "turn_end"}), last, (10.0, end()))  # another turn
        # Two frames without a message are two errors, also if a message starts between them.
        self.check(100.0, 100.0, (0.0, self.FLAT), (1.0, start("a")), (10.0, self.FLAT), (10.0, end()))

    def test_an_update_that_names_another_message_opens_it(self) -> None:
        a, b = self.limited("a", 15), self.limited("b")
        bare = message("b")
        for name, second in {"both copies": update(b, b), "only the nested one": update({"role": "assistant"}, b),
                             "only the outer one": update(b, message(**LIMIT))}.items():
            for kind in ("message_end", "turn_end"):
                with self.subTest(name, kind=kind):
                    self.check(91.0, 395.0, (0.0, update(a, a)), (1.0, second), (95.0, self.FLAT),
                               (95.0, {"type": kind, "message": b}), (95.0, end()))
        # The error that follows such an update is of the message it named, and not of the one that was open.
        delta = {"type": "message_update", "message": {**bare, "stopReason": "stop"},
                 "assistantMessageEvent": {"type": "text_delta", "delta": "x"}}
        failed = [(95.0, {"type": "message_end", "message": b}), (95.0, end(b))]
        self.check(91.0, 395.0, (0.0, start("a")), (1.0, delta), (1.0, self.FLAT), *failed)
        self.check(90.0, 395.0, (0.0, self.FLAT), (1.0, start("a")), (1.0, delta), *failed)
        # What the open message stated before it had an id is of that id, and not of the next one.
        named = {**delta, "message": {**delta["message"], "id": "a"}}
        self.check(185.0, 185.0, (0.0, start()), (0.0, self.FLAT), (1.0, named), (1.0, delta), *failed)

    def test_a_message_is_repeated_once_whatever_it_stated(self) -> None:
        def ends(message: dict) -> dict:
            return {"type": "message_end", "message": message}

        a, b, unnamed = self.limited("a"), self.limited("b"), self.limited()
        scope = {"scope": "model", "model": "m"}
        both = 0.0, update(a, {**a, **scope})
        for name, steps, listed, resets in (
            ("another message", [both, (0.0, ends(a)), (1.0, ends(b))], (a, b, unnamed), {None: 170.0, "m": 90.0}),
            ("listed in another order", [both, (0.0, ends(a)), (1.0, ends(b))], (unnamed, b, a),
             {None: 170.0, "m": 90.0}),
            ("all repeated", [both, (0.0, ends(a)), (1.0, ends(b))], (unnamed, b), {None: 91.0, "m": 90.0}),
            ("the connection first", [(0.0, update(a, a)), both], (a, unnamed), {None: 170.0, "m": 90.0}),
            ("the connection later", [both, (0.0, ends({**a, "scope": "connection"}))], (a, unnamed),
             {None: 170.0, "m": 90.0}),
            ("the model again", [both, (0.0, ends(a))], (a, {**unnamed, **scope}), {"m": 170.0}),
            ("the model by its id, after another message", [both, (0.0, ends(a))], (unnamed, {**a, **scope}),
             {None: 170.0, "m": 90.0}),
            ("both copies listed", [both, (0.0, ends(a))], (a, {**a, **scope}, a), {"m": 90.0}),
            ("no id at first", [(0.0, update(unnamed, {**unnamed, **scope})), (0.0, ends(a)), (1.0, ends(b))],
             (a, b, unnamed), {None: 170.0, "m": 90.0}),
        ):
            with self.subTest(name):
                self.assertEqual(self.turn(*steps, (80.0, end(*listed)))[1], resets)
        _res, _resets, breaker, clock = self.turn(both, (0.0, ends(a)), (1.0, ends(b)), (80.0, end(a, b, unnamed)))
        clock.advance(12.0)
        self.assertFalse(breaker.admit(KEY, "another", "t2")["admitted"])
        clock.advance(78.0)
        self.assertTrue(breaker.admit(KEY, "another", "t3")["admitted"])


class HintTest(Turns):
    @staticmethod
    def tiny(wait: float, inner: float = 1e-12) -> dict:
        return message("a", status=429, retry_after_s=wait,
                       error={"type": "rate_limit", "status": 429, "retry_after_s": inner})

    def test_a_corrected_envelope_is_read_when_the_inner_wait_rounds_away(self) -> None:
        first, right = (0.0, {"type": "message_end", "message": self.tiny(90)}), self.tiny(600)
        self.check(610.0, 610.0, first, (10.0, {"type": "turn_end", "message": right}), (10.0, end()))
        self.check(610.0, 610.0, first, (10.0, end(right)))
        self.check(90.0, 395.0, first, (95.0, {"type": "turn_end", "message": self.tiny(90)}), (95.0, end()))

    def test_an_envelope_behind_a_usable_wait_does_not_count(self) -> None:
        first = 0.0, {"type": "message_end", "message": self.tiny(90, 90)}
        self.check(90.0, 395.0, first, (95.0, {"type": "turn_end", "message": self.tiny(600, 90)}), (95.0, end()))

    def test_looking_an_error_up_reads_no_clock(self) -> None:
        reads = []
        for repeated in (0, 5):
            now = [20.0, 0]

            def clock(now=now) -> float:
                now[1] += 1
                return now[0]

            script = [{"type": "message_end", "message": self.tiny(90)}] * (1 + repeated) + [end()]
            fd.drive_jsonl_turn("pi", FakeProcess(script), request(engine="pi", model="m"), 500.0, [],
                                clock=clock, wall_clock=clock)
            reads.append(now[1])
        self.assertEqual(reads[1] - reads[0], 5)  # one for the deadline of each line


class LinearTest(unittest.TestCase):
    def test_many_updates_and_credits_take_linear_work(self) -> None:
        def lines(size: int) -> int:
            """How many lines the driver runs: what it costs, on any computer."""
            script, listed = [], []
            for i in range(size):
                wait = 90 + i / size
                one = message(f"m{i}", status=429, retry_after_s=wait, error={**SCOPED, "model": f"b{i % 8}"})
                two = message(f"n{i}", **LIMIT, retry_after_s=wait)
                script += [update(one, one), {"type": "message_end", "message": one},
                           {"type": "error", **LIMIT, "retry_after_s": wait}, start(f"n{i}"),
                           {"type": "message_end", "message": two}]
                listed += [one, two]
            clock, ran, before = FakeClock(0.0), [0], sys.gettrace()

            def trace(frame, event: str, _arg):
                if frame.f_code.co_filename != fd.__file__:
                    return None
                ran[0] += event == "line"
                return trace

            process = FakeProcess([*script, end(*listed)], clock)
            sys.settrace(trace)
            try:
                res = fd.drive_jsonl_turn("pi", process, request(engine="pi", model="m"), 500.0, [],
                                          clock=clock, wall_clock=clock)
            finally:
                sys.settrace(before)
            self.assertEqual((res["limit"]["model"], len(res["limit"]["other_limits"])), (None, 8))
            return ran[0]

        small, large = lines(200), lines(800)
        self.assertLess(large, 4.2 * small)


if __name__ == "__main__":
    unittest.main()
