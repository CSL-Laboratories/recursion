"""Regression coverage for provider bridges, route boundaries and serving guards."""

from __future__ import annotations

import calendar
import json
import math
import sys
import threading
import unittest
from asyncio import CancelledError
from concurrent.futures import ThreadPoolExecutor
from types import MappingProxyType, SimpleNamespace
from unittest import mock

from recursion_core.control.mcp import extension_tools
from recursion_core.daemon._fleet_launcher import exit_code_from_end_record
from recursion_core.routes import _mcp_fs, _mcp_inject as mcp
from recursion_core.routes import base, contract, profile_route, usage, wrapper_route
from recursion_core.routes import compaction_guard as compaction
from recursion_core.routes import local_serving_guard as guard
from recursion_core.routes import prefix_sim, serving_profile as serving
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.engines import opencode
from recursion_core.routes.engines.local_uds import StreamCancelled
from recursion_core.routes.tests.fakes import FakeClock, FakeProcess, claude_ok, request
from recursion_core.routes.tools.attended_codex import _method_table
from recursion_core.subscription_routes.own_loop import HOST_USERS_UNKNOWN, nous_proxy_doctor


class McpBridgeTests(unittest.TestCase):
    def test_a01_native_dispatch_checks_cancellation_after_copying_arguments(self):
        cancel = threading.Event()
        dispatch = mock.Mock(return_value={"structuredContent": {"ok": True}})
        with mock.patch.object(extension_tools, "make_dispatcher", return_value=dispatch):
            bridge = mcp.build_direct_loop_mcp_bridge(api=SimpleNamespace(call=mock.Mock()), extensions_enabled=False)

        class PendingArgs(dict):
            def __bool__(self):
                cancel.set()
                return True

        for args in (PendingArgs(x=1), {}):
            with self.assertRaises(StreamCancelled):
                bridge.tool_executor("recursion_run_list", args, cancel_event=cancel)
        dispatch.assert_not_called()
        cancel.clear()
        self.assertEqual(bridge.tool_executor("recursion_run_list", {}, cancel_event=cancel), {"ok": True})
        dispatch.assert_called_once()

    def test_a02_threaded_bridges_own_nested_schemas_and_reuse_raw_table(self):
        api = SimpleNamespace(call=mock.Mock())
        raw, definitions, names = extension_tools.cached_direct_loop_tool_bundle(
            api, is_socket=False, extensions_enabled=False,
        )
        start = threading.Barrier(8, timeout=10)

        def mutate(index):
            start.wait()
            for _ in range(8):
                bridge = mcp.build_direct_loop_mcp_bridge(api=api, extensions_enabled=False)
                self.assertEqual(bridge.tool_names, names)
                tool = bridge.tools[0]
                self.assertIsNot(tool, definitions[0])
                params = tool["parameters"]
                self.assertIsNot(params, definitions[0]["parameters"])
                properties = params["properties"]
                self.assertIsNot(properties, definitions[0]["parameters"]["properties"])
                properties["private"] = {"owner": index}
                tool["name"] = str(index)
                self.assertEqual(properties["private"]["owner"], index)
            return bridge

        with ThreadPoolExecutor(max_workers=8) as pool:
            bridges = list(pool.map(mutate, range(8)))
        for index, bridge in enumerate(bridges):
            self.assertEqual(bridge.tools[0]["parameters"]["properties"]["private"]["owner"], index)
        again, cached, _ = extension_tools.cached_direct_loop_tool_bundle(
            api, is_socket=False, extensions_enabled=False,
        )
        self.assertIs(again, raw)
        self.assertIs(cached, definitions)
        self.assertNotIn("private", cached[0]["parameters"]["properties"])

    def test_a03_cleanup_waits_and_publishes_once_even_on_failure(self):
        for fail in (False, True):
            with self.subTest(fail=fail), ThreadPoolExecutor(max_workers=9) as pool:
                entered, release, finished = threading.Event(), threading.Event(), threading.Event()
                waiting = threading.Event()

                def finalize(*_):
                    entered.set()
                    self.assertTrue(release.wait(10))
                    finished.set()
                    if fail:
                        raise OSError("finalizer failed")

                with mock.patch.object(_mcp_fs, "cleanup_ephemeral_paths", side_effect=finalize) as cleanup:
                    config = mcp.EphemeralMcpConfig(engine="codex", active=True, run_dir="test")

                def waiter():
                    config.cleanup()
                    self.assertTrue(finished.is_set())
                    self.assertTrue(config.cleaned)

                owner = pool.submit(config.cleanup)
                try:
                    self.assertTrue(entered.wait(10))
                    self.assertFalse(config.cleaned)
                    # Count actual waits under the condition lock before releasing the finalizer.
                    wait = config._lock.wait
                    blocked = set()

                    def record_wait():
                        blocked.add(threading.get_ident())
                        if len(blocked) == 8:
                            waiting.set()
                        return wait()

                    with mock.patch.object(config._lock, "wait", record_wait):
                        others = [pool.submit(waiter) for _ in range(8)]
                        self.assertTrue(waiting.wait(10))
                        self.assertFalse(any(f.done() for f in others))
                finally:
                    release.set()
                if fail:
                    with self.assertRaisesRegex(OSError, "finalizer failed"):
                        owner.result(timeout=10)
                else:
                    owner.result(timeout=10)
                for future in others:
                    future.result(timeout=10)
                config.cleanup()
                cleanup.assert_called_once_with("test", None)

    def test_a05_unicode_command_round_trip_and_serialized_limit(self):
        executable = "/opt/" + "/".join(["\u754c" * 80] * 9) + "/python"
        self.assertEqual((len(executable), len(executable.encode())), (740, 2180))
        spec = mcp.build_mcp_server_spec("/tmp/control.sock", python_executable=executable)
        command = mcp.validate_guarded_mcp_env(mcp.ENV_MCP_COMMAND, spec.command_json())
        self.assertEqual(json.loads(command)["command"], executable)
        overhead = len(command) - len(executable)
        longest = "/" + "p" * (mcp.MAX_ENV_VALUE_LEN - overhead - 1)
        spec = mcp.build_mcp_server_spec("/tmp/control.sock", python_executable=longest)
        self.assertEqual(len(spec.command_json()), mcp.MAX_ENV_VALUE_LEN)
        with self.assertRaisesRegex(mcp.McpInjectionError, "mcp_command_invalid"):
            mcp.build_mcp_server_spec("/tmp/control.sock", python_executable=longest + "p")


class ProviderTests(unittest.TestCase):
    def test_a04_user_enumeration_failure_preserves_address_verdict(self):
        def users(error):
            yield "alice"
            raise error

        for address in ("http://127.0.0.1:8645/v1", "http://example.org", None):
            expected = nous_proxy_doctor(address)
            actual = nous_proxy_doctor(address, interactive_users=users(OSError()))
            self.assertEqual(actual, expected)
            self.assertEqual(actual["warnings"], (HOST_USERS_UNKNOWN,))
        for error in (KeyboardInterrupt, SystemExit):
            with self.assertRaises(error):
                nous_proxy_doctor(None, interactive_users=users(error()))

    def test_a06_all_method_aliases_and_only_strings(self):
        doc = {"oneOf": [
            {"properties": {"method": {"enum": ["second", 3, None, "first"]},
                            "params": {"$ref": "#/definitions/Input"}}},
            {"properties": {"method": {"const": "other"}}},
            {"properties": {}},
        ]}
        self.assertEqual(_method_table(doc), {"first": "ref:Input", "second": "ref:Input", "other": None})

    def test_a08_next_century_and_exact_cutoff_with_zone(self):
        now = calendar.timegm((2099, 12, 31, 23, 59, 59))
        short = "Friday, 01-Jan-00 00:00:00 GMT"
        long = "Fri, 01 Jan 2100 00:00:00 GMT"
        self.assertEqual(opencode._http_date(short, now), opencode._http_date(long, now))
        self.assertEqual(opencode._retry_after_s({"retry-after": short}, now), 1)
        now = calendar.timegm((2050, 1, 1, 0, 0, 0))
        at = "Friday, 01-Jan-00 01:30:00 +0130"
        past = "Friday, 01-Jan-00 01:30:01 +0130"
        self.assertEqual(opencode._http_date(at, now), opencode._http_date(long, now))
        self.assertIsNone(opencode._retry_after_s({"retry-after": past}, now))
        self.assertIsNone(opencode._retry_after_s({"retry-after": "Monday, 29-Feb-00 00:00:00 GMT"}, now))

    def test_f02_infinite_numeric_wait_blocks_lower_priority_header(self):
        for value in ("Infinity", "-Infinity", "1e309"):
            self.assertIsNone(opencode._retry_after_s({"retry-after": value}, 0))
            self.assertIsNone(opencode._retry_after_s({"retry-after-ms": value, "retry-after": "7"}, 0))
        self.assertEqual(opencode._retry_after_s({"retry-after-ms": "500", "retry-after": "7"}, 0), 0.5)
        self.assertEqual(opencode._retry_after_s({"retry-after-ms": "bad", "retry-after": "7"}, 0), 7)


class RouteBoundaryTests(unittest.TestCase):
    def test_b01_terminal_line_on_time_or_late(self):
        for elapsed, code in ((10, None), (10.01, contract.DEADLINE_EXCEEDED)):
            clock = FakeClock(now=0)
            process = FakeProcess([claude_ok()[-1]])

            def read(timeout):
                clock.advance(elapsed)
                return FakeProcess.read_line(process, timeout)

            process.read_line = read
            adapter = ClaudeCodeAdapter(mock.Mock(return_value=process), clock, mock.Mock(), {})
            result = adapter.run(request(), deadline_at=10)
            self.assertEqual(result["code"], code)
            self.assertEqual(process.fenced, [] if code is None else ["deadline"])

    def test_b02_failed_fence_preserves_original_exception_in_all_adapters(self):
        for error in (KeyboardInterrupt, CancelledError):
            for engine in ("claude_code", "opencode", "cursor"):
                with self.subTest(engine=engine, error=error):
                    process = FakeProcess([])
                    process.fence = mock.Mock(side_effect=OSError("secondary"))
                    args = (mock.Mock(return_value=process), FakeClock(), mock.Mock(), {})
                    original = error()
                    driver = mock.Mock(side_effect=original)
                    options = dict(argv=lambda req: [engine], driver=driver)
                    if engine == "claude_code":
                        adapter = ClaudeCodeAdapter(*args)
                        adapter.drive = driver
                    elif engine == "opencode":
                        adapter = profile_route.ProfileRouteAdapter(engine, *args, **options)
                    else:
                        pin = mock.Mock(spec=wrapper_route.WrapperInstall)
                        adapter = wrapper_route.WrapperRouteAdapter(engine, *args, pin=pin, **options)
                    req = request(engine=engine, home="/home/test", profile={})
                    spawn = (None, process)
                    with (mock.patch.object(profile_route, "guard_then_spawn", return_value=spawn),
                          mock.patch.object(wrapper_route, "guard_cursor_then_spawn", return_value=spawn),
                          self.assertRaises(error) as raised):
                        adapter.run(req, deadline_at=10)
                    self.assertIs(raised.exception, original)
                    process.fence.assert_called_once_with("unexpected_error")

    def test_b03_unrepresentable_deadline_and_reset_are_typed_refusals(self):
        for value in (10**309, -(10**309), True, False, math.inf, -math.inf, math.nan, "2"):
            with self.subTest(value=value):
                with self.assertRaises(contract.RouteError) as raised:
                    contract.validate_request(request(deadline_s=value))
                self.assertEqual((raised.exception.code, raised.exception.detail), (contract.REQUEST_INVALID, "deadline_s"))
                self.assertIsNone(contract.vendor_reset(value, lambda: 0, lambda: 0))

    def test_b04_identical_clock_read_once_and_separate_clocks_translated(self):
        for epoch, expected in ((9, None), (10, None), (10.5, 10.5), (2**53 + 1, 2**53 + 1)):
            clock = mock.Mock(side_effect=[10])
            self.assertEqual(contract.vendor_reset(epoch, clock, clock), expected)
            clock.assert_called_once_with()
        self.assertEqual(contract.vendor_reset(1010, lambda: 25, lambda: 1000), 35)

    def test_b05_json_safe_event_scalars(self):
        values = [base.scalar(x) for x in (math.inf, -math.inf, math.nan, 0, -1.5, True, "text", None, {})]
        self.assertEqual(values, [None, None, None, 0, -1.5, True, "text", None, None])
        result = contract.result("r", None, events=[contract.event("usage", "test", {"values": values})])
        json.dumps(result, allow_nan=False)

    def test_b06_token_and_cost_validation_at_payload_boundary(self):
        for quality in ("known", "lower_bound"):
            for value in (True, -1, "1", None, math.inf, -math.inf, math.nan, 10**309):
                item = usage.measure(value, quality, "observed")
                with self.assertRaises(ValueError):
                    usage.payload("c", None, "turn", cost_usd=item)
                with self.assertRaises(ValueError):
                    usage.payload("c", None, "turn", {"input_tokens": item})
            for name in usage.COUNTS:
                for value in (1.0, 0.5, usage.MAX_EXACT + 1):
                    with self.assertRaises(ValueError):
                        usage.payload("c", None, "turn", {name: usage.measure(value, quality, "observed")})
        missing = usage.unknown()
        for value in (0, 0.25, 1):
            cost = usage.measure(value, "known", "modelled")
            exact = usage.measure(usage.MAX_EXACT, "lower_bound", "observed")
            data = usage.payload("c", "m", "turn", {"output_tokens": exact, "input_tokens": missing}, cost)
            self.assertEqual((data["output_tokens"], data["input_tokens"], data["cost_usd"]), (exact, missing, cost))
        self.assertEqual(usage.payload("c", "m", "turn", cost_usd=missing)["cost_usd"], missing)
        ro_counts = MappingProxyType({"input_tokens": usage.measure(5, "known", "observed")})
        ro_out = usage.payload("c", "m", "turn", ro_counts, usage.measure(0.1, "known", "modelled"))
        self.assertEqual(ro_out["cost_usd"]["value"], 0.1)
        self.assertNotIn("cost_usd", ro_counts)
        with self.assertRaises(ValueError):
            usage.payload("c", None, "turn", cost_usd=dict(missing, value=1))


class ServingTests(unittest.TestCase):
    profile = serving.PROFILES["anthropic_messages_v1"]
    prompt = serving.Prompt((b"a\n", b"b\n", b"c\n", b"d\n"), (0, 0, 0))

    def test_b07_threaded_advances_serialize_but_nested_writes_fail(self):
        ctrl = compaction.CompactionController(self.profile, compaction.CompactionWatermarks(1, 2, 3, 4))
        small = self.prompt._replace(tiers=(b"a\n", b"b\n", b"", b""))
        start = threading.Barrier(8, timeout=10)

        def probe():
            before = ctrl.snapshot()
            with self.assertRaisesRegex(RuntimeError, "reentrant compaction advance"):
                ctrl.advance(small, small, inter_turn_gap_s=1, token_counter=lambda _: 1)
            self.assertEqual(ctrl.snapshot(), before)

        def counter(prompt):
            probe()
            return 1 if prompt is small else 5

        def compact(_):
            probe()
            return small

        def worker():
            start.wait()
            return [ctrl.advance(small, self.prompt, inter_turn_gap_s=1, token_counter=counter,
                                 compact_fn=compact).revision for _ in range(20)]

        with ThreadPoolExecutor(max_workers=8) as pool:
            jobs = [pool.submit(worker) for _ in range(8)]
            revisions = [rev for job in jobs for rev in job.result(timeout=15)]
        self.assertEqual(sorted(revisions), list(range(1, 161)))
        self.assertEqual(ctrl.snapshot()["revision"], 160)
        self.assertEqual(ctrl.snapshot()["consecutive_attempts"], 0)

    def test_b07_callback_failure_clears_guard_without_committing_revision(self):
        ctrl = compaction.CompactionController(self.profile, compaction.CompactionWatermarks(1, 2, 3, 4))
        with self.assertRaises(CancelledError):
            ctrl.advance(self.prompt, self.prompt, inter_turn_gap_s=1, token_counter=mock.Mock(side_effect=CancelledError))
        done = ctrl.advance(self.prompt, self.prompt, inter_turn_gap_s=1, token_counter=lambda _: 1)
        self.assertEqual(done.revision, 1)

    def test_b08_block_size_is_a_strict_positive_integer(self):
        for value in (True, False, 0, -1, 2.0, math.nan, math.inf, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                prefix_sim.PrefixCacheSimulator(self.profile._replace(block_bytes=value))

    def test_b08_failed_comparison_does_not_advance_any_meter_or_previous_prompt(self):
        model = prefix_sim.CacheModel(self.profile)
        sim = prefix_sim.PrefixCacheSimulator(self.profile, cache_model=model)
        sim.observe(self.prompt, now_s=1)
        before = sim.meters(), sim.model_meters()
        changed = self.prompt._replace(tiers=(b"x\n", b"b\n", b"c\n", b"d\n"))
        with mock.patch.object(prefix_sim, "common_prefix", side_effect=ValueError("comparison failed")):
            with self.assertRaisesRegex(ValueError, "comparison failed"):
                sim.observe(changed, now_s=3)
        self.assertEqual((sim.meters(), sim.model_meters()), before)
        sim.observe(self.prompt, now_s=2)
        self.assertEqual(sim.meters()["shared_bytes"], len(self.prompt.data))
        self.assertEqual(sim.model_meters()["observations"], 2)

    def test_b13_report_uses_raw_bytes_and_block_meter_rounds_each_match(self):
        sim = prefix_sim.PrefixCacheSimulator(self.profile._replace(block_bytes=4))
        for tail in (b"d\n", b"e\n", b"f\n"):
            sim.observe(self.prompt._replace(tiers=self.prompt.tiers[:3] + (tail,)))
        meters = sim.meters()
        self.assertEqual((meters["shared_bytes"], meters["prompt_bytes"]), (12, 16))
        self.assertEqual(sim.report()["prefix_opportunity_bps"], 7500)
        self.assertEqual(meters["prefix_opportunity_bps"], 7500)
        self.assertEqual(meters["block_opportunity_bps"], 5000)

    def test_b09_both_rewrite_strategies_own_their_nested_containers(self):
        for dispatch in (False, True):
            tools = ({"name": "read", "parameters": {"required": ["path"]}},)
            schema = {"type": "json_schema", "json_schema": {"schema": {"enum": [1]}}}
            config = guard.ServingConfig("sglang", tools=tools, response_format=schema,
                                         supports_xgrammar2_tagdispatch=dispatch)
            plan = guard.check(config).rewrite_plan
            plan.pass1["tools"][0]["parameters"]["required"].clear()
            plan.pass2["response_format"]["json_schema"]["schema"]["enum"].append(2)
            self.assertEqual(config.tools[0]["parameters"]["required"], ["path"])
            self.assertEqual(config.response_format["json_schema"]["schema"]["enum"], [1])

    def test_f01_invalid_parallelism_and_precisions_have_specific_refusals(self):
        for value in (True, False, 0, -1, 8.0, math.nan, math.inf, -math.inf, None, "8"):
            for name in ("gpu_count", "tensor_parallel_size", "weight_bits", "act_bits", "kv_bits"):
                with self.subTest(value=value, name=name):
                    decision = guard.check(guard.ServingConfig("sglang", **{name: value}))
                    parallel = name in ("gpu_count", "tensor_parallel_size")
                    expected = guard.E_LSG_RUNTIME if parallel else guard.E_LSG_W4A4KV4
                    self.assertEqual((decision.ok, decision.code), (False, expected))
            decision = guard.check(guard.ServingConfig("sglang", tools=[{}], weight_bits=value))
            self.assertEqual((decision.ok, decision.code), (False, guard.E_LSG_SUB4BIT_TOOLS))


class DaemonTests(unittest.TestCase):
    def test_b12_only_ascii_digits_for_exit_codes_and_signals(self):
        invalid = ["\u00b2", "\u0662", "\uff12", "1\u00b2", "2_0", "-9", ""]
        if sys.get_int_max_str_digits():
            invalid.append("9" * (sys.get_int_max_str_digits() + 1))
        for value in invalid:
            self.assertIsNone(exit_code_from_end_record({"exit": value}))
            self.assertIsNone(exit_code_from_end_record({"exit": "signal " + value + ", core dumped"}))
        self.assertEqual(exit_code_from_end_record({"exit": "02"}), 2)
        self.assertEqual(exit_code_from_end_record({"exit": "signal 11, core dumped"}), -11)
        self.assertIsNone(exit_code_from_end_record({"exit": "signal 0"}))


if __name__ == "__main__":
    unittest.main()
