"""Fleet JSONL driver and breaker bounds: nothing the vendor said is dropped, shortened or misattributed.

* ``agent_end`` keeps the text and usage of every assistant message, without repeating streamed text.
* A typed 429 keeps the vendor's reset when a later or malformed hint carries none, but only for its own
  bucket: an explicit connection-wide 429 is never dropped for a model's.
* A further limit on an open connection never shortens the wait already recorded.
* A model family is a whole word of the model id, not a substring.
"""

from __future__ import annotations

import unittest

from recursion_core.routes import _fleet_drivers as fd
from recursion_core.routes import contract as c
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
