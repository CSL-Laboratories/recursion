"""Cache diagnostics, prefix admission and read-only routing across serving modes."""

from concurrent.futures import ThreadPoolExecutor
from itertools import count
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from recursion_core.control import hooks
from recursion_core.fleet.quota_broker import PrefixLeaderGate
from recursion_core.routes import contract, local_serving_guard as guard, prompt_cache_plan as planner
from recursion_core.routes import serving_profile, usage
from recursion_core.routes.engines.local_uds import StreamChunk, StreamTimeout, ToolCallDelta
from recursion_core.routes.engines.recursion_loop import DirectLoopConfig, DirectLoopSession
from recursion_core.routing.tests import fixtures


PROFILE = serving_profile.PROFILES["vllm_apc_v1"]
SYSTEM = "stable instructions " * 500
ENDPOINT = "http://127.0.0.1:8000"


def plan(system=SYSTEM, profile=PROFILE):
    return planner.plan_request(profile, [("system", system), ("turn", "hello")])


def turn(read=None, written=None):
    counts = {"input_tokens": 100, "cache_read_tokens": read, "cache_write_tokens": written}
    return usage.payload("local", "model", "turn", {
        key: usage.measure(value, "known", "observed") for key, value in counts.items() if value is not None
    })


def chunks(read=None, *, tool=False):
    counts = {"input_tokens": 100}
    if read is not None:
        counts["cache_read_tokens"] = read
    if tool:
        yield StreamChunk("tool_call_delta", tool_call=ToolCallDelta(0, "id", "find", "{}"))
    yield StreamChunk("usage", usage=counts)
    yield StreamChunk("done", finish_reason="tool_calls" if tool else "stop")


def session(client, **options):
    config = DirectLoopConfig(system_prompt=SYSTEM, **options)
    return DirectLoopSession(endpoint=ENDPOINT, model="model", config=config, client=client)


class CalibrationTests(unittest.TestCase):
    def test_integral_basis_points_survive_float_rounding(self):
        from recursion_core.routes.cache_calibration import CacheCalibrationTracker

        tracker = CacheCalibrationTracker(PROFILE)
        self.assertEqual(tracker.observe(plan(), turn(57))["billed_reuse_bps"], 5700)

    def test_billed_denominator_drift_and_missing_write_count(self):
        from recursion_core.routes.cache_calibration import CacheCalibrationTracker

        profile = serving_profile.PROFILES["anthropic_messages_v1"]
        request = plan(profile=profile)
        tracker = CacheCalibrationTracker(profile)
        first = tracker.observe(request, turn(50, 50))
        self.assertEqual(first["estimated_reuse_bps"], 0)
        self.assertEqual(first["billed_reuse_bps"], 2500)
        self.assertEqual(first["estimation_drift_bps"], -2500)
        second = tracker.observe(request, turn(50))
        expected = request.marks[-1] * 10000 // request.request_bytes
        self.assertEqual(second["estimated_reuse_bps"], expected)
        self.assertIsNone(second["billed_reuse_bps"])
        self.assertIsNone(second["estimation_drift_bps"])

    def test_unknown_and_lower_bounds_break_zero_streak(self):
        from recursion_core.routes.cache_calibration import CacheCalibrationTracker

        tracker = CacheCalibrationTracker(PROFILE)
        request = plan()
        partial = turn(0)
        partial["cache_read_tokens"]["quality"] = "lower_bound"
        for counts in (turn(), partial):
            tracker.observe(request, turn(0))
            report = tracker.observe(request, counts)
            self.assertIsNone(report["billed_reuse_bps"])
            self.assertEqual(report["consecutive_zero_turns"], 0)
        self.assertFalse(tracker.observe(request, turn(0))["cache_collapse"])
        self.assertEqual(tracker.observe(request, turn(0))["collapse_reason"], "provider_eviction")
        self.assertIsNone(tracker.observe(request, turn(90))["collapse_reason"])

    def test_collapse_remembers_head_or_ttl_change_at_start_of_streak(self):
        from recursion_core.routes.cache_calibration import CacheCalibrationTracker

        for reason, request, gap in (("head_changed", plan(SYSTEM + "new"), 0),
                                     ("ttl_expired", plan(), PROFILE.cache_ttl_s + 1)):
            with self.subTest(reason=reason):
                tracker = CacheCalibrationTracker(PROFILE)
                tracker.observe(plan(), turn(80))
                reuse = request.request_bytes // 2 + 1
                tracker.observe(request, turn(0), reused_bytes=reuse, inter_turn_gap_s=gap)
                report = tracker.observe(request, turn(0), reused_bytes=reuse)
                self.assertEqual(report["collapse_reason"], reason)

    def test_concurrent_observations_are_exactly_once(self):
        from recursion_core.routes.cache_calibration import CacheCalibrationTracker

        tracker = CacheCalibrationTracker(PROFILE)
        request = plan()
        with ThreadPoolExecutor(max_workers=8) as pool:
            reports = list(pool.map(lambda _: tracker.observe(request, turn(80)), range(80)))
        self.assertEqual(sorted(item["turns"] for item in reports), list(range(1, 81)))
        self.assertEqual(tracker.report()["billed_reuse_bps"], 8000)
        self.assertEqual(sum(r["estimated_reuse_bps"] == 0 for r in reports), 1)

    def test_default_session_only_emits_collapse_and_preserves_usage(self):
        client = Mock()
        client.stream_chat_completion.side_effect = [chunks(90), chunks(0), chunks(0)]
        with session(client) as direct:
            for index in range(3):
                result = direct.run_turn("hi")
                self.assertIsNone(result["code"])
                kinds = [e["kind"] for e in result["events"]]
                self.assertNotIn("cache_calibration", kinds)
                self.assertEqual(kinds.count("cache_collapse"), int(index == 2))
            collapse = next(e for e in result["events"] if e["kind"] == "cache_collapse")
            self.assertEqual(collapse["data"]["reason"], "provider_eviction")
            self.assertIsNone(direct.cache_ledger.report()["billed_reuse"])
            self.assertIsNone(direct.cache_calibration.report()["billed_reuse_bps"])

    def test_one_weighted_estimate_per_tool_turn_and_partial_usage(self):
        from recursion_core.routes.cache_calibration import CacheCalibrationTracker

        tracker = CacheCalibrationTracker(PROFILE, collapse_threshold_bps=0, consecutive_zero_limit=1)
        client = Mock()
        client.stream_chat_completion.side_effect = [chunks(40, tool=True), chunks(80),
                                                     chunks(0, tool=True), chunks()]
        with session(client, cache_calibrator=tracker) as direct:
            self.assertIs(direct.cache_calibration, tracker)
            result = direct.run_turn("tool")
            plans = [e["data"] for e in result["events"] if e["kind"] == "cache_plan"]
            self.assertEqual(len(plans), 2)
            expected = 10000 * sum(p["reused_bytes"] for p in plans) // sum(p["request_bytes"] for p in plans)
            reports = [e["data"] for e in result["events"] if e["kind"] == "cache_calibration"]
            self.assertEqual(len(reports), 1)
            self.assertEqual(reports[0]["estimated_reuse_bps"], expected)
            self.assertEqual(reports[0]["billed_reuse_bps"], 6000)
            direct.run_turn("more")
            self.assertEqual(tracker.report()["turns"], 2)
            self.assertIsNone(tracker.report()["billed_reuse_bps"])
            self.assertFalse(tracker.report()["cache_collapse"])


class ObservedGate(PrefixLeaderGate):
    def __init__(self):
        super().__init__()
        self.waiting = threading.Event()

    def begin_prefix_write(self, *args, **kwargs):
        with self._condition:
            if self._leaders:
                self.waiting.set()
            return super().begin_prefix_write(*args, **kwargs)


class CoherenceTests(unittest.TestCase):
    def test_direct_sessions_share_a_cold_write_and_cancel_a_waiter_before_egress(self):
        entered, release, cancel = (threading.Event() for _ in range(3))

        def stream(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(5))
            yield from chunks(0)

        gate, first, second = ObservedGate(), Mock(), Mock()
        first.stream_chat_completion.side_effect = stream
        second.stream_chat_completion.side_effect = [chunks(80), chunks(90), chunks(60)]
        with session(first, prefix_gate=gate) as a, session(second, prefix_gate=gate) as b:
            with ThreadPoolExecutor(max_workers=2) as pool:
                leader = pool.submit(a.run_turn, "a")
                try:
                    self.assertTrue(entered.wait(5))
                    follower = pool.submit(b.run_turn, "b", cancel_event=cancel)
                    self.assertTrue(gate.waiting.wait(5))
                    cancel.set()
                    self.assertEqual(follower.result(2)["code"], contract.ENGINE_EXITED)
                    second.stream_chat_completion.assert_not_called()
                    self.assertIn(plan().head_sha256, gate._leaders)
                finally:
                    release.set()
                self.assertIsNone(leader.result(5)["code"])
            self.assertIsNone(b.run_turn("retry")["code"])
            self.assertIsNone(b.run_turn("append")["code"])
            self.assertEqual(gate._next_generation, 1)
            self.assertIsNone(b.run_turn("expired", inter_turn_gap_s=PROFILE.cache_ttl_s + 1)["code"])
            self.assertEqual(gate._next_generation, 2)
            self.assertFalse(gate._leaders)

    def test_gate_followers_can_use_a_prefix_already_published_by_the_broker(self):
        from recursion_core.routes.cache_calibration import PrefixCoherenceLease

        gate, key = PrefixLeaderGate(), plan().head_sha256
        ticket = gate.begin_prefix_write(key)
        try:
            gate.mark_cache_written(ticket)
            with PrefixCoherenceLease(gate, key, clock=count().__next__) as follower:
                self.assertFalse(follower.leader)
            with self.assertRaises(StreamTimeout):
                with PrefixCoherenceLease(gate, key, clock=iter([0, 0, 121]).__next__):
                    self.fail("elapsed deadline admitted a follower")
        finally:
            self.assertTrue(gate.finish_prefix_write(ticket))

    def test_cold_writer_then_parallel_followers_and_late_hit(self):
        from recursion_core.routes.cache_calibration import PrefixCoherenceLease

        together = threading.Barrier(3, timeout=5)
        gate, request = ObservedGate(), plan()

        def follower():
            with PrefixCoherenceLease(gate, request.head_sha256) as lease:
                together.wait()
                return lease.leader

        with ThreadPoolExecutor(max_workers=3) as pool:
            with PrefixCoherenceLease(gate, request.head_sha256) as lease:
                self.assertTrue(lease.leader)
                first = pool.submit(follower)
                self.assertTrue(gate.waiting.wait(5))
                self.assertFalse(first.done())
                with PrefixCoherenceLease(gate, plan("other").head_sha256) as other:
                    self.assertTrue(other.leader)
            futures = [first, pool.submit(follower), pool.submit(follower)]
            self.assertEqual([f.result(6) for f in futures], [False] * 3)
        self.assertFalse(gate._leaders)

    def test_failed_write_releases_ticket_and_retry_is_cold(self):
        from recursion_core.routes.cache_calibration import PrefixCoherenceLease

        gate = PrefixLeaderGate()
        client = Mock()
        client.stream_chat_completion.side_effect = OSError()
        with session(client, prefix_gate=gate) as direct:
            result = direct.run_turn("hello")
        self.assertEqual(result["code"], contract.ENGINE_ERROR)
        self.assertEqual(gate._next_generation, 1)
        self.assertFalse(gate._leaders)
        with PrefixCoherenceLease(gate, plan().head_sha256) as retry:
            self.assertTrue(retry.leader)
        self.assertFalse(gate._leaders)


class ServingTests(unittest.TestCase):
    def test_current_session_tools_cannot_bypass_local_precision_guard(self):
        client = Mock()
        client.stream_chat_completion.return_value = chunks(40)
        config = guard.ServingConfig("sglang", weight_bits=3)
        with session(client, local_serving_config=config, tools=({"name": "read"},)) as direct:
            result = direct.run_turn("hi")
        self.assertEqual(result["code"], contract.LAUNCH_REFUSED)
        self.assertIn(guard.E_LSG_SUB4BIT_TOOLS, result["detail"])
        client.stream_chat_completion.assert_not_called()

    def test_guard_refuses_before_egress_or_prefix_write(self):
        client, gate = Mock(), PrefixLeaderGate()
        config = guard.ServingConfig("vllm", bind_host="0.0.0.0")
        with session(client, local_serving_config=config, prefix_gate=gate) as direct:
            result = direct.run_turn("hi")
        self.assertEqual(result["code"], contract.LAUNCH_REFUSED)
        self.assertIn(guard.E_LOCAL_BIND_PUBLIC, result["detail"])
        client.stream_chat_completion.assert_not_called()
        self.assertEqual(gate._next_generation, 0)

    def test_two_pass_reports_strategy_without_tools(self):
        client = Mock()
        client.stream_chat_completion.return_value = chunks(40)
        config = guard.ServingConfig("vllm", tools=[{"name": "find"}], response_format={"type": "json_schema"})
        with session(client, local_serving_config=config) as direct:
            result = direct.run_turn("hi")
        self.assertIsNone(result["code"])
        strategies = [e["data"] for e in result["events"] if e["kind"] == "two_pass"]
        self.assertEqual(strategies, [{"strategy": "two_pass"}])

    def test_subscription_delegates_profile_and_own_login_checks(self):
        from recursion_core.subscription_routes.orchestration import evaluate_lane_posture

        bad = {"engine": "opencode", "connection": {"kind": "subscription", "id": "one"},
               "profile": {"auth": "subscription", "provider": "anthropic", "method": "oauth"}}
        refusal = evaluate_lane_posture({"route": bad})
        self.assertFalse(refusal.ok)
        self.assertEqual(refusal.detail, "claude_subscription_auth")
        route = {"engine": "copilot", "auth": "subscription", "method": "copilot_cli_sign_in"}
        self.assertFalse(evaluate_lane_posture(route).ok)
        self.assertTrue(evaluate_lane_posture(route, has_copilot_login=lambda: True).ok)
        self.assertFalse(evaluate_lane_posture(dict(route, token="invalid"), has_copilot_login=lambda: True).ok)
        nous = {"engine": "nous", "auth": "subscription", "method": "hermes_local_proxy"}
        self.assertTrue(evaluate_lane_posture(dict(nous, base_url=ENDPOINT)).ok)
        self.assertFalse(evaluate_lane_posture(dict(nous, base_url="https://example.org")).ok)

    def test_byok_headers_checked_and_never_echoed(self):
        from recursion_core.subscription_routes.orchestration import evaluate_lane_posture

        route = {"engine": "recursion_loop", "connection": {"kind": "api_key", "id": "one"}}
        for headers in ({"Authorization": "Bearer sk-ant-oat-test"}, {"X_Client_Name": "spoof"}):
            refused = evaluate_lane_posture(dict(route, headers=headers))
            self.assertFalse(refused.ok)
            self.assertEqual(refused.code, planner.SPOOFED_CLIENT_HEADER_REFUSED)
            self.assertNotIn(next(iter(headers.values())), repr(refused))
        self.assertTrue(evaluate_lane_posture(dict(route, headers={"User-Agent": "recursion-core/1"})).ok)
        self.assertFalse(evaluate_lane_posture(dict(route, lane="subscription")).ok)
        hidden = {"Authorization": "Bearer sk-ant-oat-test"}
        self.assertFalse(evaluate_lane_posture({"route": route, "headers": hidden}).ok)
        self.assertFalse(evaluate_lane_posture(dict(route, connection=dict(route["connection"], headers=hidden))).ok)

    def test_local_runtime_and_authority_must_agree(self):
        from recursion_core.subscription_routes.orchestration import evaluate_lane_posture

        route = {"lane": "local", "engine": "recursion_loop", "local_engine": "sglang", "endpoint": ENDPOINT}
        serving = guard.ServingConfig("sglang")
        posture = evaluate_lane_posture(route, local_serving=serving)
        self.assertTrue(posture.ok)
        self.assertEqual(posture.profile_id, "sglang_radix_v1")
        self.assertFalse(evaluate_lane_posture(route, local_serving=guard.ServingConfig("vllm")).ok)
        self.assertFalse(evaluate_lane_posture(dict(route, local_engine="missing"), local_serving=serving).ok)
        self.assertFalse(evaluate_lane_posture(dict(route, endpoint="https://example.org"), local_serving=serving).ok)
        self.assertFalse(evaluate_lane_posture({}).ok)


class ExplainTests(unittest.TestCase):
    def test_explanation_applies_posture_to_the_chosen_route_only(self):
        from recursion_core.routing.hooks import RoutingExplainService

        service = RoutingExplainService()
        answer = service.explain(fixtures.config(), fixtures.SENTRY, {"tags": ["cheap"]})
        self.assertEqual(answer["posture"]["lane"], "byok")
        self.assertEqual(answer["cache"]["cache_mode"], "explicit_lookback")
        routes = fixtures.config().routes
        routes["opencode"]["route"]["headers"] = {"Authorization": "Bearer sk-ant-oat-test"}
        denied = service.explain(fixtures.config(routes=dict(routes)), fixtures.SENTRY, {"tags": ["cheap"]})
        self.assertEqual(denied["code"], "unavailable")
        self.assertEqual(denied["detail"], planner.SPOOFED_CLIENT_HEADER_REFUSED)
        self.assertNotIn("sk-ant-oat", json.dumps(denied))

    def test_subscription_diagnostics_include_profile(self):
        from recursion_core.routing.hooks import RoutingExplainService

        answer = RoutingExplainService().explain(fixtures.config(), fixtures.SENTRY, {"task_kind": "review"})
        self.assertEqual(answer["code"], "ok")
        self.assertEqual(answer["decision"]["chosen"]["model"], "codex-model-b")
        self.assertEqual(answer["posture"]["lane"], "subscription")
        self.assertEqual(answer["cache"], {"profile_id": "openai_responses_v1", "cache_mode": "implicit_chunk",
                                           "min_tokens": 1024, "cache_ttl_s": 600})

    def _check_wire_answers(self):
        composed = hooks.compose()
        self.assertIn("route.explain", composed.methods.registered())
        self.assertIs(composed.start_on, False)
        self.assertIn("routing", [service.name for service in composed._services])
        row = {"class": "engine", "engine": "codex", "configured": True, "sign_in": "subscription",
               "model": "codex-model-a", "breaker": {"connection": "subscription:chatgpt-main",
                                                     "state": "closed", "tripped_in_store": False}}

        def call(method, params):
            if method == "route.list":
                return {"code": "ok", "routes": [row]}
            self.assertEqual(method, "key.list")
            return {"code": "unsupported", "detail": "not_implemented"}

        answer = composed.methods.dispatch("route.explain", {"task_kind": "review"}, None, call)
        self.assertEqual(set(answer), {"code", "decision"})
        self.assertEqual(answer["code"], "ok")
        self.assertEqual(answer["decision"]["chosen"]["model"], "codex-model-b")
        json.dumps(answer)
        row["breaker"]["state"] = "open"
        refused = composed.methods.dispatch("route.explain", {"engine": "codex"}, None, call)
        self.assertEqual(refused, {"code": "unavailable", "detail": "hand_pick_engine_unavailable"})

    def _routing_config(self):
        return {"version": 1, "default": {"engine": "codex"}, "rules": fixtures.CONFIG["rules"][:1],
                "logins": fixtures.CONFIG["logins"][1:2]}

    def test_explain_with_patched_loaders(self):
        with patch("recursion_core.routing.config.read_routing_file", return_value=self._routing_config()), \
                patch("recursion_core.daemon.control_adapter.load_routes", return_value={"codex": fixtures.ROUTES["codex"]}):
            self._check_wire_answers()

    def test_explain_unsupported_platform(self):
        from recursion_core.daemon.launcher import PlatformUnsupported

        call = Mock(return_value={"code": "ok", "routes": []})
        with patch("recursion_core.routing.config.read_routing_file", return_value=self._routing_config()), \
                patch("recursion_core.daemon.control_adapter.load_routes", side_effect=PlatformUnsupported):
            answer = hooks.compose().methods.dispatch("route.explain", {}, None, call)
        self.assertEqual(answer, {"code": "unavailable", "detail": "platform_unsupported"})

    @unittest.skipUnless(sys.platform.startswith("linux"), "load_routes requires the Linux launcher")
    def test_explain_with_operator_files(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, XDG_CONFIG_HOME=folder):
            root = Path(folder) / "recursion"
            root.mkdir()
            routes = {"routes": {"codex": dict(fixtures.ROUTES["codex"]["route"], deadline_s=60)}}
            (root / "routing.json").write_text(json.dumps(self._routing_config()), encoding="ascii")
            os.chmod(root / "routing.json", 0o600)
            (root / "routes.json").write_text(json.dumps(routes), encoding="ascii")
            os.chmod(root / "routes.json", 0o600)
            self._check_wire_answers()

    def test_explain_does_not_trust_request_supplied_detection(self):
        composed = hooks.compose()
        call = Mock()
        result = composed.methods.dispatch("route.explain", {"detection": fixtures.SENTRY}, None, call)
        self.assertEqual(result["code"], "request_invalid")
        call.assert_not_called()
