"""RT4-B tests for route fencing, malformed engine payloads, breaker exponent, and finite reset times."""

from __future__ import annotations

import math
import unittest
from unittest import mock

from recursion_core.routes import contract as c
from recursion_core.routes.base import RouteAdapter
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.codex import CodexAdapter, _exhausted
from recursion_core.routes.profile_route import ProfileRouteAdapter
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, codex_script, request


class _BoomAdapter(RouteAdapter):
    engine = "codex"

    def argv(self, req: dict) -> list[str]:
        return ["codex"]

    def env(self, req: dict) -> dict[str, str]:
        return {}

    def drive(self, process, req: dict, deadline_at: float, events: list[dict]) -> dict:
        raise LookupError("driver boom")


class RouteFenceAndPayloadTests(unittest.TestCase):
    def test_deep_json_is_a_protocol_error_and_fenced(self) -> None:
        clock = FakeClock()
        deep = "[" * 100000 + "]" * 100000
        launcher = FakeLauncher([[deep]], clock)
        adapter = ClaudeCodeAdapter(launcher, clock, lambda cid, env: "tok", {})
        res = adapter.run(request(engine="claude_code"), clock() + 60.0)
        self.assertEqual(res["code"], c.PROTOCOL_ERROR)
        self.assertEqual(launcher.processes[0].fenced, ["protocol_error"])

    def test_codex_thread_null_is_typed_and_fenced(self) -> None:
        clock = FakeClock()
        script = [
            {"id": 1, "result": {"userAgent": "fake"}},
            {"id": 2, "result": {"rateLimits": {"limitId": "codex", "primary": {"usedPercent": 10}}}},
            {"id": 3, "result": {"thread": None}},
        ]
        launcher = FakeLauncher([script], clock)
        adapter = CodexAdapter(launcher, clock, lambda cid, env: "tok", {})
        res = adapter.run(request(engine="codex", model="o3"), clock() + 60.0)
        self.assertEqual(res["code"], c.PROTOCOL_ERROR)
        self.assertIn("thread/start returned no thread id", res["detail"])
        self.assertEqual(launcher.processes[0].fenced, ["protocol_error"])

    def test_codex_non_dict_params_and_item_are_read_as_empty(self) -> None:
        clock = FakeClock()
        script = codex_script(
            text="ok-reply",
            notes=(
                {"method": "account/rateLimits/updated", "params": [1]},
                {"method": "item/completed", "params": {"item": "x"}},
            ),
            turn={"id": "tu-1", "status": "completed"},
        )
        launcher = FakeLauncher([script], clock)
        adapter = CodexAdapter(launcher, clock, lambda cid, env: "tok", {})
        res = adapter.run(request(engine="codex", model="o3"), clock() + 60.0)
        self.assertIsNone(res["code"])
        self.assertEqual(res["text"], "ok-reply")

    def test_codex_turn_completed_non_dict_params_and_turn(self) -> None:
        clock = FakeClock()
        script = [
            {"id": 1, "result": {"userAgent": "fake"}},
            {"id": 2, "result": {"rateLimits": {"limitId": "codex", "primary": {"usedPercent": 10}}}},
            {"id": 3, "result": {"thread": {"id": "th-1"}}},
            {"id": 4, "result": {"turn": {"id": "tu-1"}}},
            {"method": "turn/completed", "params": [1]},
        ]
        launcher = FakeLauncher([script], clock)
        adapter = CodexAdapter(launcher, clock, lambda cid, env: "tok", {})
        res = adapter.run(request(engine="codex", model="o3"), clock() + 60.0)
        self.assertEqual(res["code"], c.ENGINE_ERROR)

    def test_claude_errors_not_a_list_is_typed(self) -> None:
        clock = FakeClock()
        script = [{"type": "result", "is_error": True, "errors": 42}]
        launcher = FakeLauncher([script], clock)
        adapter = ClaudeCodeAdapter(launcher, clock, lambda cid, env: "tok", {})
        res = adapter.run(request(engine="claude_code"), clock() + 60.0)
        self.assertEqual(res["code"], c.ENGINE_ERROR)

    def test_any_other_exception_is_fenced_and_raised(self) -> None:
        clock = FakeClock()
        launcher = FakeLauncher([[]], clock)
        adapter = _BoomAdapter(launcher, clock, lambda cid, env: "tok", {})
        with self.assertRaises(LookupError):
            adapter.run(request(engine="codex", model="o3"), clock() + 60.0)
        self.assertEqual(launcher.processes[0].fenced, ["unexpected_error"])

        launcher2 = FakeLauncher([[]], clock)

        def boom_driver(process, req, deadline_at, events):
            raise LookupError("profile boom")

        prof = ProfileRouteAdapter(
            "pi", launcher2, clock, lambda cid, env: "tok", {},
            argv=lambda req: ["pi"], driver=boom_driver,
        )
        req_pi = request(engine="pi", model="m1")
        req_pi["route"]["profile"] = {"provider": "openai"}
        req_pi["route"]["connection"]["kind"] = "subscription"
        with mock.patch(
            "recursion_core.routes.profile_route.guard_then_spawn",
            side_effect=lambda launcher, argv, *a, **kw: (object(), launcher(argv, env={})),
        ):
            with self.assertRaises(LookupError):
                prof.run(req_pi, clock() + 60.0)
        self.assertEqual(launcher2.processes[0].fenced, ["unexpected_error"])

    def test_breaker_survives_2000_plan_limits(self) -> None:
        clock = FakeClock()
        br = ConnectionBreaker(clock)
        sig = c.limit_signal("connection", "test")
        for _ in range(2000):
            br.record("conn-1", "m1", "t1", c.result("r", c.PLAN_LIMIT, limit=sig))
            rec = br._keys[br._slot("conn-1", None)]
            self.assertLessEqual(rec["open_until"] - clock(), br._max_cooldown_s)

    def test_nan_reset_does_not_hide_a_valid_reset(self) -> None:
        events: list[dict] = []
        snapshot = {
            "limitId": "codex",
            "primary": {"usedPercent": 100, "resetsAt": float("nan")},
            "secondary": {"usedPercent": 100, "resetsAt": 2000.0},
        }
        sig = _exhausted(snapshot, "codex.test", events, lambda t: t + 10.0)
        self.assertIsNotNone(sig)
        self.assertEqual(sig["reset_at"], 2010.0)

        events2: list[dict] = []
        snapshot_bool = {
            "limitId": "codex",
            "primary": {"usedPercent": 100, "resetsAt": True},
        }
        sig2 = _exhausted(snapshot_bool, "codex.test", events2, lambda t: t + 10.0)
        self.assertIsNotNone(sig2)
        self.assertIsNone(sig2["reset_at"])


if __name__ == "__main__":
    unittest.main()
