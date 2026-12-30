"""Request validation and typed adapter outcomes at both RouteService entrypoints."""

import json
import unittest
from unittest.mock import Mock

from recursion_core.routes import ClaudeCodeAdapter, CodexAdapter, ConnectionBreaker, RouteService
from recursion_core.routes import contract as c
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, claude_limit, codex_script, request


HUGE = 10**400
CONNECTION = "subscription:login-A"
PATHS = ("handle", "immediate", "deferred")


class DeadlineTests(unittest.TestCase):
    def setUp(self):
        self.adapter = Mock()
        self.clock = FakeClock(100.0)
        self.breaker = Mock(wraps=ConnectionBreaker(self.clock))
        self.service = RouteService({"claude_code": self.adapter}, self.breaker, self.clock)

    def assert_refused(self, req, detail):
        expected = c.result(req["request_id"], c.REQUEST_INVALID, detail=detail)
        self.assertEqual(self.service.handle(req), expected)
        self.assertEqual(self.service.prepare_in_process(req), (expected, None))
        self.breaker.admit.assert_not_called()
        self.breaker.record.assert_not_called()
        self.adapter.run.assert_not_called()
        self.adapter.prepare_run.assert_not_called()

    def test_oversized_json_deadlines(self):
        for seconds in (HUGE, -HUGE):
            with self.subTest(seconds=seconds):
                req = json.loads(json.dumps(request(deadline_s=seconds), allow_nan=False))
                self.assert_refused(req, "deadline_s")

    def test_other_invalid_deadlines(self):
        for seconds in (float("inf"), float("-inf"), float("nan"), True, False, 0, -1, None, "10", [], {}):
            with self.subTest(seconds=seconds):
                self.assert_refused(request(deadline_s=seconds), "deadline_s")

    def test_earlier_validation_error_still_wins(self):
        self.assert_refused(request(prompt="", deadline_s=HUGE), "prompt")

    def test_finite_deadlines_reach_both_adapters(self):
        for seconds in (0.5, 10, 10.0):
            with self.subTest(seconds=seconds):
                req = request(deadline_s=seconds)
                expected = c.result("r1", None, text="done")
                self.adapter.run.return_value = expected.copy()
                self.adapter.prepare_run.return_value = (None, lambda: expected.copy(), None)
                self.assertEqual(self.service.handle(req), expected)
                self.adapter.run.assert_called_once_with(req, self.clock() + seconds)
                immediate, finish = self.service.prepare_in_process(req)
                self.assertIsNone(immediate)
                self.adapter.prepare_run.assert_called_once_with(req, self.clock() + seconds)
                self.assertEqual(finish(), expected)
                self.assertEqual(self.breaker.admit.call_count, 2)
                for call in self.breaker.admit.call_args_list:
                    self.assertEqual(call.kwargs["deadline_s"], seconds)
                self.adapter.reset_mock()
                self.breaker.reset_mock()


class LimitTests(unittest.TestCase):
    def run_result(self, path, outcome):
        clock = FakeClock(100.0)
        self.breaker = ConnectionBreaker(clock, cooldown_s=15.0)
        adapter = Mock()
        self.service = RouteService({"claude_code": adapter}, self.breaker, clock)
        if path == "handle":
            adapter.run.return_value = outcome
            result = self.service.handle(request())
            adapter.run.assert_called_once()
            return result
        execute = Mock(return_value=outcome)
        adapter.prepare_run.return_value = (outcome, None, None) if path == "immediate" else (None, execute, None)
        immediate, finish = self.service.prepare_in_process(request())
        adapter.prepare_run.assert_called_once()
        if path == "immediate":
            self.assertIsNone(finish)
            return immediate
        self.assertIsNone(immediate)
        result = finish()
        self.assertEqual(finish(), result)
        execute.assert_called_once()
        return result

    def assert_open(self, result, scope, until):
        self.assertEqual(result["code"], c.PLAN_LIMIT)
        self.assertEqual(result["breaker_effect"], "opened")
        self.assertEqual(result["limit"]["scope"], scope)
        notice = result["limit_notice"]
        self.assertEqual((notice["code"], notice["scope"]), (c.PLAN_LIMIT, scope))
        self.assertEqual(notice["source"], result["limit"]["source"])
        self.assertEqual(notice["reset_at"], until)
        self.assertEqual(notice["choices"][0], {"action": "wait", "until": until})

    def test_unusable_model_bucket_fences_the_connection(self):
        for path in PATHS:
            for model in (["opus"], {"family": "sonnet"}, None, "", False, 42):
                with self.subTest(path=path, model=model):
                    signal = {"scope": "model", "model": model, "source": "vendor.window", "reset_at": 140}
                    result = self.run_result(path, c.result("r1", c.PLAN_LIMIT, limit=signal))
                    self.assert_open(result, "connection", 140)
                    self.assertIsNone(result["limit"]["model"])
                    self.assertEqual(self.breaker.state(CONNECTION), "open")
                    denied = self.service.handle(request(tenant="other", model="other"))
                    self.assertEqual((denied["code"], denied["detail"]), (c.BREAKER_OPEN, CONNECTION))

    def test_model_scope_requires_a_contract_model_even_with_vendor_fields(self):
        for path in PATHS:
            for name in ("rateLimitType", "model_family"):
                for value in ([], {}, None, "unknown"):
                    with self.subTest(path=path, field=name, value=value):
                        signal = {"scope": "model", "source": "vendor.window", name: value}
                        result = self.run_result(path, c.result("r1", c.PLAN_LIMIT, limit=signal))
                        self.assert_open(result, "connection", 115.0)
                        self.assertEqual(self.breaker.state(CONNECTION), "open")

    def test_valid_adapter_buckets_stay_model_scoped(self):
        for path in PATHS:
            for model in ("opus", "sonnet", "gpt-5-bucket"):
                with self.subTest(path=path, model=model):
                    signal = c.limit_signal("model", "vendor.window", model=model, reset_at=150.0)
                    result = self.run_result(path, c.result("r1", c.PLAN_LIMIT, limit=signal.copy()))
                    self.assert_open(result, "model", 150.0)
                    self.assertEqual(result["limit"], signal)
                    self.assertEqual(self.breaker.state(CONNECTION), "closed")
                    self.assertEqual(self.breaker.state(CONNECTION, model), "open")

    def test_raw_adapter_reset_uses_cooldown(self):
        for path in PATHS:
            for reset in (HUGE, -HUGE, float("inf"), float("nan"), True, "140"):
                with self.subTest(path=path, reset=reset):
                    # Bypass limit_signal's own guard to exercise the service boundary.
                    signal = {"scope": "model", "model": "opus", "source": "vendor.window", "reset_at": reset}
                    result = self.run_result(path, c.result("r1", c.PLAN_LIMIT, limit=signal))
                    self.assert_open(result, "model", 115.0)
                    self.assertIsNone(result["limit"]["reset_at"])
                    self.assertEqual(result["retry_at"], 115.0)
                    json.dumps(result, allow_nan=False)

    def test_invalid_retry_does_not_hide_valid_reset(self):
        for path in PATHS:
            with self.subTest(path=path):
                signal = c.limit_signal("connection", "vendor.window", reset_at=140)
                result = self.run_result(path, c.result("r1", c.PLAN_LIMIT, limit=signal, retry_at=HUGE))
                self.assertIsNone(result["retry_at"])
                self.assert_open(result, "connection", 140)

    def test_no_connection_fence_without_typed_evidence(self):
        for path in PATHS:
            for code, signal in ((c.PLAN_LIMIT, None), (c.PLAN_LIMIT, {"scope": "model", "model": []}),
                                 (c.ENGINE_ERROR, c.limit_signal("connection", "vendor.window"))):
                with self.subTest(path=path, code=code, signal=signal):
                    result = self.run_result(path, c.result("r1", code, limit=signal))
                    self.assertEqual((result["code"], result["breaker_effect"]), (code, "none"))
                    self.assertEqual(self.breaker.state(CONNECTION), "closed")

    def test_claude_vendor_windows_through_adapter(self):
        for window, family in ((None, None), ("unknown", None), ("seven_day_opus", "opus"),
                               ("seven_day_sonnet", "sonnet")):
            with self.subTest(window=window):
                clock = FakeClock(100.0)
                script = claude_limit(reset_at=150)
                script[1]["rate_limit_info"]["rateLimitType"] = window
                adapter = ClaudeCodeAdapter(FakeLauncher([script]), clock, lambda *_: "", {}, wall_clock=clock)
                service = RouteService({"claude_code": adapter}, ConnectionBreaker(clock), clock)
                result = service.handle(request())
                self.assert_open(result, "model" if family else "connection", 150)
                self.assertEqual(result["limit"]["model"], family)

    def test_codex_malformed_bucket_and_epoch_through_adapter(self):
        for bucket in ([], {}, None):
            with self.subTest(bucket=bucket):
                clock = FakeClock(100.0)
                limits = {"limitId": bucket, "primary": {"usedPercent": 100, "resetsAt": HUGE}}
                launcher = FakeLauncher([codex_script(limits=limits)])
                adapter = CodexAdapter(launcher, clock, lambda *_: "", {}, wall_clock=clock)
                service = RouteService({"codex": adapter}, ConnectionBreaker(clock, cooldown_s=15), clock)
                result = service.handle(request(engine="codex"))
                self.assert_open(result, "connection", 115.0)
                self.assertIsNone(result["limit"]["reset_at"])


if __name__ == "__main__":
    unittest.main()
