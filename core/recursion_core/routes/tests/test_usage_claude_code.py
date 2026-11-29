"""A Claude Code run whose result carries no usage field says its figures are unknown instead of reading as 0.

Each run whose message was sent ends with one ``usage`` event, span ``session_total``. When the run ends before
its ``result``, or the result carries none of the recorded usage fields (the stand-in scripts here carry none),
every figure is ``unknown`` and ``not_read`` is ``no_report``. The read of the recorded fields is
``test_usage_claude_code_recorded.py``. Fakes only: no real ``claude``, no credential, no network.
"""

import unittest
from pathlib import Path
from unittest.mock import patch

from recursion_core.routes import ClaudeCodeAdapter, ConnectionBreaker, RouteService
from recursion_core.routes import contract as c
from recursion_core.routes.tests.fakes import HANG, FakeClock, FakeLauncher, claude_error, claude_limit, claude_ok, request
from recursion_core.routes.tests.test_usage_codex import UNKNOWN, UsageShape, token_events

on_any_host = patch("recursion_core.routes.base.platform_supported", lambda: True, create=True)

FIXTURES = Path(__file__).resolve().parents[1] / "engines" / "fixtures"
FIGURES = ("input_tokens", "output_tokens", "reasoning_tokens", "cache_read_tokens", "cache_write_tokens", "cost_usd")


def run(*scripts, **req) -> list:
    clock = FakeClock()
    launcher = FakeLauncher(list(scripts), clock)
    service = RouteService({"claude_code": ClaudeCodeAdapter(launcher, clock, lambda *_: "FAKE-key", {},
                                                             wall_clock=clock)},
                           ConnectionBreaker(clock), clock)
    return [service.handle(request(rid=f"r{i}", **req)) for i in range(len(scripts))]


@on_any_host
class UnreadTest(UsageShape, unittest.TestCase):
    def check_unread(self, res: dict) -> None:
        events = token_events(res)
        self.assertEqual(len(events), 1, res["events"])
        e = events[0]
        self.check_event(e)
        self.assertEqual(e["source"], "claude.result")
        self.assertEqual(e["data"]["not_read"], "no_report")
        self.assertEqual(set(e["data"]["spans"]), {"session_total"})
        p = e["data"]["spans"]["session_total"]
        self.assertEqual((p["connection_id"], p["model"], p["bucket"]), ("subscription:login-A", "claude-sonnet", None))
        for name in FIGURES:
            self.assertEqual(p[name], UNKNOWN, name)
        self.assertIs(res["events"][-1], e)   # the last event of the run

    def test_every_end_of_a_run_says_its_figures_are_unknown(self):
        hang = [{"type": "system", "subtype": "init"}, HANG]
        cut = [{"type": "system", "subtype": "init"}]
        for name, script, code in (("ok", claude_ok(), None), ("error", claude_error(), c.ENGINE_ERROR),
                                   ("limit", claude_limit(), c.PLAN_LIMIT), ("eof", cut, c.ENGINE_EXITED),
                                   ("deadline", hang, c.DEADLINE_EXCEEDED),
                                   ("not json", ["{not json"], c.PROTOCOL_ERROR)):
            with self.subTest(name):
                (res,) = run(script)
                self.assertEqual(res["code"], code)
                self.check_unread(res)

    def test_names_outside_the_recorded_fields_give_no_figure(self):
        # Keys made here, not names of the engine's: the adapter reads none of them.
        extra = {f"x{n}": n * 100 + 1 for n in range(6)}
        extra["x6"] = {f"y{n}": n + 7 for n in range(6)}
        script = claude_ok()
        script[-1] = {**script[-1], **extra}
        (res,) = run(script)
        self.assertIsNone(res["code"])
        self.check_unread(res)

    def test_the_route_s_connection_and_model_are_named(self):
        (res,) = run(claude_ok(), kind="api_key", conn_id="key-1", credential_env="ANTHROPIC_API_KEY",
                     model="claude-opus")
        events = token_events(res)
        self.assertEqual(len(events), 1)
        p = events[0]["data"]["spans"]["session_total"]
        self.assertEqual((p["connection_id"], p["model"]), ("api_key:key-1", "claude-opus"))
        # A run refused before launch sent nothing: it reports no usage at all.
        (refused,) = run(claude_ok(), api_key_helper="present")
        self.assertEqual(refused["code"], c.ROUTE_CHOICE_REQUIRED)
        self.assertEqual(token_events(refused), [])


if __name__ == "__main__":
    unittest.main()
