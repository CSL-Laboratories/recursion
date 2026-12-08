"""Claude Code's usage is read from its ``result`` envelope by the recorded fixture's own field names.

The fixture ``routes/engines/fixtures/claude_code/captured-2.1.326-not-signed-in.jsonl`` was recorded from one real
run of Claude Code 2.1.326 that the engine REFUSED (it was not signed in). Every figure and identifier in it is a
stand-in; the names, nesting, JSON types and order are exact. Each field the adapter reads is pinned here against
that file: its name and its JSON type. What the report of a successful run holds beyond these names is not
verified. Fakes only: no real ``claude``, no credential, no network.
"""

import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from recursion_core.routes import ClaudeCodeAdapter, ConnectionBreaker, RouteService
from recursion_core.routes import claude_code as cc
from recursion_core.routes.tests.fakes import HANG, FakeClock, FakeLauncher, request
from recursion_core.routes.tests.test_usage_codex import UNKNOWN, UsageShape, known, lower, token_events

on_any_host = patch("recursion_core.routes.base.platform_supported", lambda: True, create=True)

FOLDER = Path(__file__).resolve().parents[1] / "engines" / "fixtures" / "claude_code"
RECORDED = "captured-2.1.326-not-signed-in.jsonl"
CONN, MODEL = "subscription:login-A", "claude-sonnet"


def recorded_lines() -> list:
    text = (FOLDER / RECORDED).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def recorded_result() -> dict:
    (res,) = [m for m in recorded_lines() if m.get("type") == "result"]
    return res


def with_result(change) -> list:
    """The recorded lines with ``change`` applied to a copy of the result envelope."""

    lines = copy.deepcopy(recorded_lines())
    change(lines[-1])
    return lines


def run(script, **req) -> dict:
    clock = FakeClock()
    launcher = FakeLauncher([script], clock)
    service = RouteService({"claude_code": ClaudeCodeAdapter(launcher, clock, lambda *_: "FAKE-key", {},
                                                             wall_clock=clock)},
                           ConnectionBreaker(clock), clock)
    return service.handle(request(rid="r0", **req))


def modelled(v):
    return {"value": v, "quality": "known", "provenance": "modelled"}


def the_payload(test, res) -> dict:
    events = token_events(res)
    test.assertEqual(len(events), 1, res["events"])
    e = events[0]
    test.check_event(e)
    test.assertEqual(e["source"], "claude.result")
    test.assertEqual(set(e["data"]["spans"]), {"session_total"})
    test.assertIs(res["events"][-1], e)
    return e


class FixturePinTest(unittest.TestCase):
    def test_the_fixture_is_listed_as_one_real_refused_run(self):
        index = json.loads((FOLDER / "index.json").read_text(encoding="utf-8"))
        (entry,) = [f for f in index["fixtures"] if f["file"] == RECORDED]
        self.assertIs(entry["synthetic"], False)
        self.assertIs(entry["signed_in"], False)
        self.assertEqual(entry["claude_code_version"], "2.1.326")
        self.assertEqual([m["type"] for m in recorded_lines()], ["system", "assistant", "result"])
        self.assertTrue((FOLDER / RECORDED).read_bytes().isascii())

    def test_every_field_read_is_in_the_recorded_result_with_its_type(self):
        res = recorded_result()
        cost = res[cc.RESULT_COST]
        self.assertIn(type(cost), (int, float))      # a JSON number; the recording wrote an integer literal
        usage = res[cc.RESULT_USAGE]
        self.assertIsInstance(usage, dict)
        for field in (*cc.RESULT_COUNTS.values(), cc.RESULT_OUTPUT):
            with self.subTest(field):
                self.assertIs(type(usage[field]), int)
        details = usage[cc.RESULT_REASONING[0]]
        self.assertIsInstance(details, dict)
        self.assertIs(type(details[cc.RESULT_REASONING[1]]), int)
        self.assertEqual(sorted(cc.RESULT_COUNTS), ["cache_read_tokens", "cache_write_tokens", "input_tokens"])

    def test_the_adapter_asks_for_no_name_outside_the_recorded_result(self):
        asked = {}

        class Recording(dict):
            def __init__(self, where, data):
                super().__init__(data)
                self.where = where

            def get(self, key, default=None):
                asked.setdefault(self.where, set()).add(key)
                return super().get(key, default)

        res = recorded_result()
        details = Recording("details", res["usage"]["output_tokens_details"])
        usage = Recording("usage", {**res["usage"], "output_tokens_details": details})
        envelope = Recording("result", {**res, "usage": usage})
        cc.result_usage_event(envelope, CONN, MODEL)
        self.assertEqual(asked["result"], {cc.RESULT_USAGE, cc.RESULT_COST})
        self.assertEqual(asked["usage"], {*cc.RESULT_COUNTS.values(), cc.RESULT_OUTPUT, cc.RESULT_REASONING[0]})
        self.assertEqual(asked["details"], {cc.RESULT_REASONING[1]})
        self.assertLessEqual(asked["result"], set(res))
        self.assertLessEqual(asked["usage"], set(res["usage"]))
        self.assertLessEqual(asked["details"], set(res["usage"]["output_tokens_details"]))


@on_any_host
class RecordedReadTest(UsageShape, unittest.TestCase):
    def test_the_recorded_run_gives_one_event_with_the_engine_s_own_figures(self):
        r = recorded_result()
        usage = r["usage"]
        p = the_payload(self, run(recorded_lines()))["data"]["spans"]["session_total"]
        self.assertEqual((p["connection_id"], p["model"], p["bucket"]), (CONN, MODEL, None))
        self.assertEqual(p["input_tokens"], known(usage["input_tokens"]))
        self.assertEqual(p["cache_read_tokens"], known(usage["cache_read_input_tokens"]))
        self.assertEqual(p["cache_write_tokens"], known(usage["cache_creation_input_tokens"]))
        self.assertEqual(p["reasoning_tokens"], known(usage["output_tokens_details"]["thinking_tokens"]))
        self.assertEqual(p["output_tokens"],
                         lower(max(usage["output_tokens"], usage["output_tokens_details"]["thinking_tokens"])))
        self.assertEqual(p["cost_usd"], modelled(r["total_cost_usd"]))

    def test_the_assistant_envelope_s_usage_is_not_read(self):
        def scale(lines):
            for name, value in list(lines[1]["message"]["usage"].items()):
                if isinstance(value, int):
                    lines[1]["message"]["usage"][name] = value * 3 + 1
            return lines
        before = the_payload(self, run(recorded_lines()))["data"]
        after = the_payload(self, run(scale(copy.deepcopy(recorded_lines()))))["data"]
        self.assertEqual(before, after)

    def test_a_field_absent_stays_unknown_never_0(self):
        r = recorded_result()
        u_, t = r["usage"], r["usage"]["output_tokens_details"]["thinking_tokens"]
        cases = (
            ("input", lambda m: m["usage"].pop("input_tokens"), "input_tokens", UNKNOWN),
            ("cache read", lambda m: m["usage"].pop("cache_read_input_tokens"), "cache_read_tokens", UNKNOWN),
            ("cache write", lambda m: m["usage"].pop("cache_creation_input_tokens"), "cache_write_tokens", UNKNOWN),
            ("thinking", lambda m: m["usage"]["output_tokens_details"].pop("thinking_tokens"), "reasoning_tokens",
             UNKNOWN),
            ("details", lambda m: m["usage"].pop("output_tokens_details"), "reasoning_tokens", UNKNOWN),
            ("output", lambda m: m["usage"].pop("output_tokens"), "output_tokens", lower(t)),
            ("cost", lambda m: m.pop("total_cost_usd"), "cost_usd", UNKNOWN),
        )
        whole = the_payload(self, run(recorded_lines()))["data"]["spans"]["session_total"]
        for name, change, figure, expected in cases:
            with self.subTest(name):
                p = the_payload(self, run(with_result(change)))["data"]["spans"]["session_total"]
                self.assertEqual(p[figure], expected)
                for other in ("input_tokens", "cache_read_tokens", "cache_write_tokens", "cost_usd"):
                    if other != figure:
                        self.assertEqual(p[other], whole[other], other)
        # no usage object: the counts unknown, the cost still read
        e = the_payload(self, run(with_result(lambda m: m.pop("usage"))))
        p = e["data"]["spans"]["session_total"]
        self.assertNotIn("not_read", e["data"])
        self.assertEqual(p["cost_usd"], modelled(r["total_cost_usd"]))
        for name in ("input_tokens", "output_tokens", "reasoning_tokens", "cache_read_tokens", "cache_write_tokens"):
            self.assertEqual(p[name], UNKNOWN, name)
        # neither: no figure is read, and the event says so
        e = the_payload(self, run(with_result(lambda m: (m.pop("usage"), m.pop("total_cost_usd")))))
        self.assertEqual(e["data"]["not_read"], "no_report")
        self.assertIn("input_tokens", u_)

    def test_a_value_that_is_not_a_count_is_unknown_never_0(self):
        for value in (True, False, 1.5, 3.0, -1, 2 ** 53, "12", None, [1], {"n": 1}):
            with self.subTest(count=value):
                def change(m, v=value):
                    for field in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens",
                                  "output_tokens"):
                        m["usage"][field] = v
                    m["usage"]["output_tokens_details"]["thinking_tokens"] = v
                p = the_payload(self, run(with_result(change)))["data"]["spans"]["session_total"]
                for name in ("input_tokens", "output_tokens", "reasoning_tokens", "cache_read_tokens",
                             "cache_write_tokens"):
                    self.assertEqual(p[name], UNKNOWN, name)
        for value in (True, -0.5, -1, float("nan"), float("inf"), "1.0", None, 2 ** 53, [1]):
            with self.subTest(cost=value):
                p = the_payload(self, run(with_result(lambda m, v=value: m.update(total_cost_usd=v))))
                self.assertEqual(p["data"]["spans"]["session_total"]["cost_usd"], UNKNOWN)
        zero = the_payload(self, run(with_result(lambda m: (m["usage"].update(input_tokens=0),
                                                           m.update(total_cost_usd=0)))))
        p = zero["data"]["spans"]["session_total"]
        self.assertEqual(p["input_tokens"], lower(0))       # a written 0 is a lower bound, never known
        self.assertEqual(p["cost_usd"], {"value": 0, "quality": "lower_bound", "provenance": "modelled"})
        frac = the_payload(self, run(with_result(lambda m: m.update(total_cost_usd=0.25))))
        self.assertEqual(frac["data"]["spans"]["session_total"]["cost_usd"], modelled(0.25))

    def test_a_run_that_ends_before_its_result_reads_no_figure(self):
        for name, script in (("eof", recorded_lines()[:2]), ("deadline", [*recorded_lines()[:2], HANG]),
                             ("not json", ["{not json"])):
            with self.subTest(name):
                e = the_payload(self, run(script))
                self.assertEqual(e["data"]["not_read"], "no_report")
                p = e["data"]["spans"]["session_total"]
                for figure in ("input_tokens", "output_tokens", "reasoning_tokens", "cache_read_tokens",
                               "cache_write_tokens", "cost_usd"):
                    self.assertEqual(p[figure], UNKNOWN, figure)


if __name__ == "__main__":
    unittest.main()
