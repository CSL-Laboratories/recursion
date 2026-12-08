"""Codex's token reports reach the run's events, and its stop and steer calls are the recorded schema's.

Every field the adapter reads from ``thread/tokenUsage/updated`` is pinned against the recorded schema fixture
``routes/engines/fixtures/codex/app-server-0.160.0.json`` (the names, not their meaning: the extract keeps no
descriptions), and every payload it writes is checked against event.v1's own ``usage`` definition, read from
``schemas/control/v1/event.v1.json``. Fakes only: no real ``codex``, no credential, no network.
"""

import json
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from recursion_core.routes import CodexAdapter, ConnectionBreaker, RouteService
from recursion_core.routes import codex as codex_module
from recursion_core.routes import contract as c
from recursion_core.routes.tests.fakes import HANG, FakeClock, FakeLauncher, codex_script, request
from recursion_core.routes.tests.test_codex_protocol import check_message, check_value, protocol

on_any_host = patch("recursion_core.routes.base.platform_supported", lambda: True, create=True)

ROOT = Path(__file__).resolve().parents[4]
EVENT_V1 = ROOT / "schemas" / "control" / "v1" / "event.v1.json"
CONN, MODEL = "subscription:login-A", "gpt-5"
# The names the adapter reads, by the recorded schema's own definitions.
BREAKDOWN = ("inputTokens", "cachedInputTokens", "cacheWriteInputTokens", "outputTokens", "reasoningOutputTokens")


def event_v1() -> dict:
    return json.loads(EVENT_V1.read_text(encoding="utf-8"))["$defs"]


def update(last, total, **extra) -> dict:
    params = {"threadId": "th-1", "turnId": "tu-1", "tokenUsage": {"last": last, "total": total, **extra}}
    return {"method": "thread/tokenUsage/updated", "params": params}


def breakdown(i, c_, o, r, w=None) -> dict:
    b = {"inputTokens": i, "cachedInputTokens": c_, "outputTokens": o, "reasoningOutputTokens": r,
         "totalTokens": 0}
    if w is not None:
        b["cacheWriteInputTokens"] = w
    return b


def run(*scripts, **req) -> list:
    clock = FakeClock()
    launcher = FakeLauncher(list(scripts), clock)
    service = RouteService({"codex": CodexAdapter(launcher, clock, lambda *_: "FAKE-key", {}, wall_clock=clock)},
                           ConnectionBreaker(clock), clock)
    return [service.handle(request(rid=f"r{i}", engine="codex", model=MODEL, **req)) for i in range(len(scripts))]


def token_events(res: dict) -> list:
    return [e for e in res["events"] if e["kind"] == "usage" and "spans" in e["data"]]


def known(v):
    return {"value": v, "quality": "known", "provenance": "observed"}


def lower(v):
    return {"value": v, "quality": "lower_bound", "provenance": "observed"}


UNKNOWN = {"value": None, "quality": "unknown", "provenance": "unavailable"}


class UsageShape:
    """event.v1's ``usage`` payload, read from the schema file itself."""

    def check_payload(self, p: dict) -> None:
        defs = event_v1()
        usage = defs["usage"]
        self.assertEqual(set(p), set(usage["required"]))
        self.assertEqual(set(p), set(usage["properties"]))
        self.assertIn(p["span"], usage["properties"]["span"]["enum"])
        self.assertRegex(p["connection_id"], re.compile(r"^(subscription|api_key|passthrough):.+$"))
        self.assertTrue(p["model"] is None or (isinstance(p["model"], str) and p["model"]))
        self.assertIsNone(p["bucket"])
        for name, prop in usage["properties"].items():
            if prop.get("$ref") in ("#/$defs/token_count", "#/$defs/dollar_amount"):
                self.check_measure(defs[prop["$ref"].rsplit("/", 1)[1]], p[name], integer=prop["$ref"].endswith("count"))

    def check_measure(self, d: dict, m: dict, *, integer: bool) -> None:
        self.assertEqual(set(m), set(d["required"]))
        self.assertIn(m["quality"], d["properties"]["quality"]["enum"])
        if m["quality"] == "unknown":
            self.assertIsNone(m["value"])
            self.assertEqual(m["provenance"], d["then"]["properties"]["provenance"]["const"])
            return
        self.assertIn(m["provenance"], d["else"]["properties"]["provenance"]["enum"])
        self.assertNotIsInstance(m["value"], bool)
        self.assertIsInstance(m["value"], int if integer else (int, float))
        self.assertGreaterEqual(m["value"], 0)

    def check_event(self, e: dict) -> None:
        # The span is the key: no count stands at the top of data, so a turn figure and a session total are
        # never under one key, and a count tells them apart by the key.
        self.assertEqual(e["kind"], "usage")
        self.assertLessEqual(set(e["data"]), {"spans", "not_read"})
        self.assertTrue(e["data"]["spans"])
        for span, p in e["data"]["spans"].items():
            self.assertEqual(p["span"], span)
            self.check_payload(p)


class FixturePinTest(unittest.TestCase):
    def test_the_notification_and_every_field_read_are_in_the_recorded_schema(self):
        doc = protocol()
        self.assertEqual(doc["server_notifications"][codex_module.TOKEN_USAGE_METHOD],
                         "ref:ThreadTokenUsageUpdatedNotification")
        self.assertIn("tokenUsage", doc["definitions"]["ThreadTokenUsageUpdatedNotification"]["properties"])
        usage = doc["definitions"]["ThreadTokenUsage"]
        self.assertEqual(usage["properties"]["last"], "ref:TokenUsageBreakdown")
        self.assertEqual(usage["properties"]["total"], "ref:TokenUsageBreakdown")
        fields = doc["definitions"]["TokenUsageBreakdown"]
        for name in BREAKDOWN:
            with self.subTest(name):
                self.assertEqual(fields["properties"][name], {"type": "integer"})
        # cacheWriteInputTokens is the one optional count: absent, it is unknown (UpdateTest).
        self.assertEqual(sorted(set(BREAKDOWN) - set(fields["required"])), ["cacheWriteInputTokens"])

    def test_the_adapter_asks_for_no_name_outside_the_recorded_schema(self):
        asked = {}

        class Recording(dict):
            def __init__(self, where, data):
                super().__init__(data)
                self.where = where

            def get(self, key, default=None):
                asked.setdefault(self.where, set()).add(key)
                return super().get(key, default)

        b = Recording("TokenUsageBreakdown", breakdown(1, 2, 3, 4, 5))
        usage = Recording("ThreadTokenUsage", {"last": b, "total": b})
        params = Recording("ThreadTokenUsageUpdatedNotification", {"tokenUsage": usage})
        codex_module.token_usage_event(params, CONN, MODEL)
        doc = protocol()
        self.assertEqual(asked["ThreadTokenUsageUpdatedNotification"], {"tokenUsage"})
        self.assertEqual(asked["ThreadTokenUsage"], {"last", "total"})
        self.assertEqual(asked["TokenUsageBreakdown"], set(BREAKDOWN))
        for where, keys in asked.items():
            self.assertLessEqual(keys, set(doc["definitions"][where]["properties"]), where)

    def test_stop_and_steer_are_the_schema_s_own_calls(self):
        doc = protocol()
        self.assertEqual(codex_module.INTERRUPT_METHOD, "turn/interrupt")
        self.assertEqual(codex_module.STEER_METHOD, "turn/steer")
        self.assertEqual(doc["client_requests"][codex_module.INTERRUPT_METHOD], "ref:TurnInterruptParams")
        self.assertEqual(doc["client_requests"][codex_module.STEER_METHOD], "ref:TurnSteerParams")
        check_message(doc, {"id": 9, "method": codex_module.INTERRUPT_METHOD,
                            "params": codex_module.interrupt_params("th-1", "tu-1")})
        check_message(doc, {"id": 10, "method": codex_module.STEER_METHOD,
                            "params": codex_module.steer_params("th-1", "tu-1", "finish and stop")})


@on_any_host
class UpdateTest(UsageShape, unittest.TestCase):
    def test_each_update_is_one_event_with_the_turn_and_the_session_total(self):
        notes = [update(breakdown(120, 0, 30, 10), breakdown(120, 0, 30, 10), modelContextWindow=None),
                 update(breakdown(80, 40, 5, 9, 7), breakdown(200, 40, 35, 19, 7))]
        for note in notes:   # the stand-in speaks the recorded shape
            check_value(protocol(), "ref:ThreadTokenUsageUpdatedNotification", note["params"])
        (res,) = run(codex_script(notes=notes))
        self.assertEqual(res["code"], None)
        events = token_events(res)
        self.assertEqual(len(events), 2)
        for e in events:
            self.assertEqual(e["source"], "codex.thread/tokenUsage/updated")
            self.assertEqual(set(e["data"]), {"spans"})
            self.assertEqual(set(e["data"]["spans"]), {"turn", "session_total"})
            self.check_event(e)
        turn, total = events[1]["data"]["spans"]["turn"], events[1]["data"]["spans"]["session_total"]
        self.assertEqual((turn["connection_id"], turn["model"], turn["bucket"]), (CONN, MODEL, None))
        self.assertEqual(turn["input_tokens"], known(80))
        self.assertEqual(turn["cache_read_tokens"], known(40))
        self.assertEqual(turn["cache_write_tokens"], known(7))
        self.assertEqual(turn["reasoning_tokens"], known(9))
        self.assertEqual(turn["output_tokens"], lower(9))     # the larger of output and reasoning, a lower bound
        self.assertEqual(turn["cost_usd"], UNKNOWN)            # Codex reports no money here
        self.assertEqual(total["input_tokens"], known(200))
        self.assertEqual(total["output_tokens"], lower(35))
        first = events[0]["data"]["spans"]["turn"]
        self.assertEqual(first["cache_read_tokens"], lower(0))   # a written 0 is a lower bound, never known
        self.assertEqual(first["cache_write_tokens"], UNKNOWN)   # the optional count, absent
        self.assertEqual(len([e for e in res["events"] if e["data"].get("not_read")]), 0)

    def test_a_value_that_is_not_a_whole_count_is_unknown_never_0(self):
        bad = (True, 1.5, 3.0, -1, 2 ** 53, "12", None, [1], {"n": 1})
        for value in bad:
            with self.subTest(value=value):
                b = breakdown(value, value, value, value, value)
                e = codex_module.token_usage_event(update(b, b)["params"], CONN, MODEL)
                self.check_event(e)
                for p in e["data"]["spans"].values():
                    for name in ("input_tokens", "output_tokens", "reasoning_tokens", "cache_read_tokens",
                                 "cache_write_tokens", "cost_usd"):
                        self.assertEqual(p[name], UNKNOWN, name)

    def test_a_report_without_its_breakdowns_is_still_one_event_of_unknowns(self):
        for params in ({}, {"tokenUsage": None}, {"tokenUsage": {"last": 7}}, None, [1]):
            with self.subTest(params=params):
                e = codex_module.token_usage_event(params, CONN, MODEL)
                self.check_event(e)
                self.assertEqual(set(e["data"]["spans"]), {"turn", "session_total"})
                self.assertEqual(e["data"]["spans"]["turn"]["input_tokens"], UNKNOWN)

    def test_a_turn_with_no_update_leaves_its_figures_unknown(self):
        (res,) = run(codex_script())
        events = token_events(res)
        self.assertEqual(len(events), 1)
        self.check_event(events[0])
        self.assertEqual(events[0]["data"]["not_read"], "no_report")
        self.assertEqual(set(events[0]["data"]["spans"]), {"session_total"})
        p = events[0]["data"]["spans"]["session_total"]
        self.assertTrue(all(p[n] == UNKNOWN for n in ("input_tokens", "output_tokens", "cost_usd")))
        # A refusal before the turn started spent nothing on a turn: it reports no usage at all.
        limits = {"limitId": "codex", "primary": {"usedPercent": 100, "resetsAt": 2_000_000}}
        (refused,) = run(codex_script(limits=limits))
        self.assertEqual(refused["code"], c.PLAN_LIMIT)
        self.assertEqual(token_events(refused), [])

    def test_a_turn_cut_short_leaves_its_figures_unknown(self):
        cut = codex_script()[:4]                         # stdout ends after turn/start's answer
        hang = [*codex_script()[:4], HANG]               # Recursion's deadline passes inside the turn
        failed = codex_script(turn={"id": "tu-1", "status": "failed", "error": {"message": "x"}})
        for name, script, code in (("eof", cut, c.ENGINE_EXITED), ("deadline", hang, c.DEADLINE_EXCEEDED),
                                   ("failed", failed, c.ENGINE_ERROR)):
            with self.subTest(name):
                (res,) = run(script)
                self.assertEqual(res["code"], code)
                events = token_events(res)
                self.assertEqual([e["data"].get("not_read") for e in events], ["no_report"])
                self.check_event(events[0])

    def test_an_update_then_an_early_end_gives_no_unknown_beside_it(self):
        b = breakdown(10, 0, 5, 2)
        (res,) = run([*codex_script()[:4], update(b, b)])
        self.assertEqual(res["code"], c.ENGINE_EXITED)
        self.assertEqual([e["data"].get("not_read") for e in token_events(res)], [None])


if __name__ == "__main__":
    unittest.main()
