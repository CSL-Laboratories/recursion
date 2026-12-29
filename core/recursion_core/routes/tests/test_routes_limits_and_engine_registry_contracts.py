"""Offline contracts across route selection, quota accounting and the direct HTTP engine."""

import io
import json
import math
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.child_env.egress_broker import EgressBroker
from recursion_core.daemon import _fleet_compose as fleet
from recursion_core.routes import ClaudeCodeAdapter, CodexAdapter, ConnectionBreaker, RouteService
from recursion_core.routes import compaction_guard as guard
from recursion_core.routes import contract as c
from recursion_core.routes import engines, limits
from recursion_core.routes.engines._loop_helpers import TurnUsageAccumulator
from recursion_core.routes.engines.local_uds import LocalUdsClient, StreamLimits
from recursion_core.routes.engines.recursion_loop import DirectLoopConfig, RecursionLoopAdapter
from recursion_core.routes.serving_profile import PROFILES, Prompt
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, claude_limit, codex_script, request

HUGE = 10 ** 399
NONFINITE = (math.nan, math.inf, -math.inf)
INVALID_POSITIVE = (0, -1, False, True, *NONFINITE, "1", [], {})
MARKER = "private-test-value"
PROFILE = PROFILES["openai_responses_v1"]


def alternate(name, engine="codex"):
    return request(engine=engine, model=name, conn_id=name)["route"]


def race(operation, count=8):
    """Start contenders together and propagate every worker exception to unittest."""
    gate = threading.Barrier(count, timeout=3)

    def worker(i):
        gate.wait()
        return operation(i)

    with ThreadPoolExecutor(max_workers=count) as pool:
        return list(pool.map(worker, range(count)))


class LimitPolicyTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock(10)
        self.breaker = ConnectionBreaker(self.clock)
        self.primary = Mock()
        self.other = Mock()
        self.service = RouteService({"codex": self.primary, "grok": self.other}, self.breaker, self.clock,
                                    limits={"on_limit": "fallback", "fallback": [alternate("next", "grok")]})

    def test_exact_fallback_bound_copies_connections_even_for_repeated_entries(self):
        entry = alternate("shared")
        entries = [entry] * 8
        policy = limits.validate_limits({"fallback": entries})
        self.assertEqual(policy, {"on_limit": "ask", "fallback": entries})
        policy["fallback"][0]["connection"]["id"] = "changed"
        self.assertEqual(entry["connection"]["id"], "shared")
        self.assertEqual(policy["fallback"][1]["connection"]["id"], "shared")
        entries.append(entry)
        self.assertEqual(len(policy["fallback"]), 8)
        with self.assertRaises(c.RouteError) as caught:
            limits.validate_limits({"fallback": entries})
        self.assertEqual((caught.exception.code, caught.exception.detail),
                         (c.REQUEST_INVALID, "route.limits.fallback"))

    def test_invalid_last_choice_blocks_both_entrypoints_even_in_wait_mode(self):
        good = alternate("a", "grok")
        for change, code, detail in (
            ({"engine": "cursor"}, c.ENGINE_UNKNOWN, "cursor"),
            ({"engine": "pi"}, c.REQUEST_INVALID, "route.profile"),
            ({"connection": {"kind": "api_key", "id": MARKER}}, c.REQUEST_INVALID,
             "route.connection.credential_env"),
            ({"headers": {"Authorization": MARKER}}, c.REQUEST_INVALID, "route.limits.fallback entry"),
            ({"model": [MARKER]}, c.REQUEST_INVALID, "route.model"),
        ):
            with self.subTest(change=change):
                policy = {"on_limit": "wait", "fallback": [good] * 7 + [dict(good, **change)]}
                req = request(engine="codex", limits=policy)
                expected = c.result("r1", code, detail=detail)
                self.assertEqual(self.service.handle(req), expected)
                self.assertEqual(self.service.prepare_in_process(req), (expected, None))
        self.assertEqual(self.primary.mock_calls + self.other.mock_calls, [])

    def test_invalid_deadline_spends_no_probe_or_adapter_call(self):
        key = "subscription:login-A"
        hit = c.result("old", c.PLAN_LIMIT, limit=c.limit_signal("connection", "meter", reset_at=11))
        self.breaker.record(key, "m", "t", hit)
        self.clock.advance(1)
        for value in INVALID_POSITIVE:
            with self.subTest(value=value):
                req = request(engine="codex", deadline_s=value)
                error = c.result("r1", c.REQUEST_INVALID, detail="deadline_s")
                self.assertEqual(self.service.handle(req), error)
                self.assertEqual(self.service.prepare_in_process(req), (error, None))
        self.assertEqual(self.primary.mock_calls, [])
        self.assertIsNotNone(self.breaker.admit(key, "m", "t")["probe"])

    def test_malformed_policy_never_inherits_the_service_default(self):
        for bad in ([], None, True, {"on_limit": []}, {"on_limit": {}}, {"fallback": {}},
                    {"fallback": [None]}, {"on_limit": "fallback", "fallback": []},
                    {"max_tokens": HUGE}, {"budget": -1}, {"rate": math.inf}):
            with self.subTest(bad=bad):
                req = request(engine="codex")
                req["route"]["limits"] = bad
                result = self.service.handle(req)
                self.assertEqual((result["status"], result["code"]), ("error", c.REQUEST_INVALID))
                self.assertIsNone(result["limit_notice"])
        self.assertEqual(self.primary.mock_calls + self.other.mock_calls, [])

    def test_unknown_and_unwired_engines_cannot_take_a_default_route(self):
        for name, detail in (("unknown", "unknown"), ("GROK", "GROK"),
                             ("claude_code", "no adapter for claude_code")):
            with self.subTest(name=name):
                req = request(engine=name, prompt=MARKER)
                self.assertEqual(self.service.handle(req), c.result("r1", c.ENGINE_UNKNOWN, detail=detail))
        self.assertEqual(self.primary.mock_calls + self.other.mock_calls, [])

    def test_empty_request_policy_masks_default_switch_and_default_is_retained(self):
        signal = c.limit_signal("connection", "window", reset_at=22)
        self.primary.run.return_value = c.result("r1", c.PLAN_LIMIT, limit=signal)
        self.other.run.return_value = c.result("r2", None, text="next")
        first = self.service.handle(request(engine="codex", limits={}))
        notice = first["limit_notice"]
        self.assertEqual(notice["on_limit"], "ask")
        self.assertEqual(notice["choices"], [{"action": "wait", "until": 22}, {"action": "cancel"}])
        self.other.run.assert_not_called()
        second = self.service.handle(request(engine="codex", rid="r2"))
        self.assertEqual((second["code"], second["text"]), (None, "next"))
        self.assertEqual(second["limit_notice"]["code"], c.BREAKER_OPEN)
        self.assertEqual(second["limit_notice"]["switched_to"]["engine"], "grok")
        self.primary.run.assert_called_once()
        self.other.run.assert_called_once()

    def test_metered_choice_then_auth_error_stops_before_unused_choice(self):
        signal = c.limit_signal("connection", "window")
        self.primary.run.return_value = c.result("r1", c.PLAN_LIMIT, limit=signal)
        self.other.run.return_value = c.result("r1", c.AUTH_FAILED)
        routes = [alternate(name, "grok") for name in ("login-A", "another", "unused")]
        req = request(engine="codex", limits={"on_limit": "fallback", "fallback": routes})
        result = self.service.handle(req)
        self.assertEqual(result["code"], c.AUTH_FAILED)
        self.other.run.assert_called_once_with(dict(req, route=routes[1]), 70)
        notice = result["limit_notice"]
        self.assertEqual([a["model"] for a in notice["attempts"]], ["claude-sonnet", "login-A", "another"])
        self.assertEqual(notice["switched_to"], notice["attempts"][-1])
        self.assertEqual([e["data"]["code"] for e in result["events"]], [c.BREAKER_OPEN, c.AUTH_FAILED])


class WindowTests(unittest.TestCase):
    def test_only_exhausted_windows_choose_latest_reset_before_clock_translation(self):
        wall = FakeClock(1000)
        for a, b, expected in (
            ((100, 1002), (101, 1006.25), 16.25),
            ((100, 1006.25), (100, 1002), 16.25),
            ((100, 1002), (math.nextafter(100, 0), 1099), 12),
            ((0, 1099), (100, 1000), 17),
            ((100, HUGE), (100, True), 17),
            ((100, -HUGE), (100, 999), 17),
        ):
            with self.subTest(a=a, b=b):
                clock = FakeClock(10)
                windows = {key: {"usedPercent": percent, "resetsAt": epoch}
                           for key, (percent, epoch) in zip(("primary", "secondary"), (a, b))}
                launch = FakeLauncher([codex_script(limits=windows), codex_script()], clock)
                adapter = CodexAdapter(launch, clock, None, {}, wall_clock=wall)
                service = RouteService({"codex": adapter}, ConnectionBreaker(clock, cooldown_s=7), clock)
                req = request(engine="codex")
                result = service.handle(req)
                self.assertEqual(result["code"], c.PLAN_LIMIT)
                self.assertEqual(result["limit_notice"]["reset_at"], expected)
                self.assertNotIn("turn/start", [m["method"] for m in launch.processes[0].sent])
                clock.advance(expected - 10 - 0.125)
                denied = service.handle(req)
                self.assertEqual((denied["code"], denied["retry_at"]), (c.BREAKER_OPEN, expected))
                clock.advance(0.125)
                self.assertEqual(service.handle(req)["status"], "ok")
                self.assertEqual(len(launch.calls), 2)

    def test_unhashable_family_is_contained_without_a_switch_or_secret_echo(self):
        for family in ([MARKER], {"type": MARKER}):
            with self.subTest(family=family):
                clock = FakeClock(10)
                script = claude_limit(25)
                script[1]["rate_limit_info"]["rateLimitType"] = family
                launch = FakeLauncher([script], clock)
                adapter = ClaudeCodeAdapter(launch, clock, None, {}, wall_clock=clock)
                other = Mock()
                service = RouteService({"claude_code": adapter, "codex": other}, ConnectionBreaker(clock), clock)
                result = service.handle(request(limits={"on_limit": "fallback", "fallback": [alternate("alt")]}))
                self.assertEqual(result, c.result("r1", c.ENGINE_ERROR, detail="adapter_failed"))
                self.assertEqual(launch.processes[0].fenced, ["unexpected_error"])
                other.run.assert_not_called()

    def test_family_lease_rollover_ignores_stale_success_across_model_ids(self):
        clock = FakeClock(5)
        breaker = ConnectionBreaker(clock, probe_grace_s=1)
        script = claude_limit(7)
        script[1]["rate_limit_info"]["rateLimitType"] = "seven_day_sonnet"
        adapter = ClaudeCodeAdapter(FakeLauncher([script], clock), clock, None, {}, wall_clock=clock)
        result = RouteService({"claude_code": adapter}, breaker, clock).handle(request())
        self.assertEqual(result["limit"]["model"], "sonnet")
        key = "subscription:login-A"
        self.assertEqual(breaker.admit(key, "SONNET-v2", "b")["retry_at"], 7)
        self.assertTrue(breaker.admit(key, "opus", "b")["admitted"])
        clock.advance(2)
        old = breaker.admit(key, "sonnet-v1", "a", deadline_s=2)["probe"]
        self.assertIsNotNone(old)
        clock.advance(3)
        answers = race(lambda i: breaker.admit(key, f"SONNET-{i}", str(i), deadline_s=4))
        winner, = [a for a in answers if a["admitted"]]
        self.assertIsNotNone(winner["probe"])
        self.assertNotEqual(old, winner["probe"])
        self.assertEqual([(a["code"], a["retry_at"]) for a in answers if not a["admitted"]],
                         [(c.PROBE_IN_FLIGHT, 15)] * 7)
        self.assertEqual(breaker.record(key, "sonnet-v1", "a", c.result("old", None), old), "none")
        self.assertEqual(breaker.admit(key, "sonnet", "c")["retry_at"], 15)
        breaker.record(key, "sonnet", "b", c.result("new", None), winner["probe"])
        ready = breaker.admit(key, "sonnet-v1", "a")
        self.assertEqual((ready["admitted"], ready["probe"]), (True, None))

    def test_vendor_reset_must_still_be_future_at_second_read(self):
        for epoch, expected in ((100.25, None), (100.5, 3.5)):
            with self.subTest(epoch=epoch):
                ticks = iter((3, 3.25))
                self.assertEqual(c.vendor_reset(epoch, ticks.__next__, lambda: 100), expected)
        for bad in (*NONFINITE, True, False, [], {}, "101", 0, -1):
            with self.subTest(bad=bad):
                self.assertIsNone(c.vendor_reset(bad, lambda: 3, lambda: 0))

    def test_invalid_model_bucket_never_consumes_an_unrelated_probe(self):
        for family in (["sonnet"], {"family": "opus"}):
            with self.subTest(family=family):
                clock = FakeClock(10)
                breaker = ConnectionBreaker(clock, probe_lease_s=3)
                args = ("key", "m", "tenant")
                hit = c.limit_signal("connection", "meter", reset_at=11)
                breaker.record(*args, c.result("r", c.PLAN_LIMIT, limit=hit))
                clock.advance(1)
                probe = breaker.admit(*args)["probe"]
                self.assertIsNotNone(probe)
                bad = {"scope": "model", "source": "meter", "model": family}
                outcome = c.result("other", c.PLAN_LIMIT, limit=bad)
                self.assertEqual(breaker.record("key", "m", "other", outcome), "none")
                denied = breaker.admit(*args)
                self.assertEqual((denied["code"], denied["retry_at"]), (c.PROBE_IN_FLIGHT, 14))

    def test_bad_resets_back_off_to_cap_then_recovery_restarts_cooldown(self):
        clock = FakeClock(8)
        breaker = ConnectionBreaker(clock, cooldown_s=2, max_cooldown_s=5)
        args = ("key", "model", "tenant")
        probe = None
        for value, delay in ((HUGE, 2), (-HUGE, 4), (math.inf, 5), (math.nan, 5), (False, 5)):
            signal = {"scope": "connection", "source": "meter", "reset_at": value}
            result = c.result("r", c.PLAN_LIMIT, limit=signal)
            self.assertEqual(breaker.record(*args, result, probe), "opened")
            self.assertEqual(result["retry_at"], clock() + delay)
            self.assertEqual(breaker.admit(*args)["retry_at"], clock() + delay)
            clock.advance(delay)
            probe = breaker.admit(*args)["probe"]
            self.assertIsNotNone(probe)
        breaker.record(*args, c.result("r", None), probe)
        breaker.record(*args, c.result("r", c.PLAN_LIMIT, limit=c.limit_signal("connection", "meter")))
        self.assertEqual(breaker.admit(*args)["retry_at"], clock() + 2)


class BudgetTests(unittest.TestCase):
    def test_turn_budget_is_an_integer_in_the_inclusive_range(self):
        for value in (*INVALID_POSITIVE, 1.0, 33, HUGE, -HUGE):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "max_turns"):
                DirectLoopConfig(max_turns=value)
        for value in (1, 32):
            self.assertEqual(DirectLoopConfig(max_turns=value).max_turns, value)

    def test_stream_budgets_distinguish_whole_bytes_from_fractional_time(self):
        for field in ("max_line_bytes", "max_header_bytes", "max_payload_bytes", "read_poll_s", "connect_timeout_s"):
            byte_cap = field.endswith("_bytes")
            floor = 1 if byte_cap else 0.125
            self.assertEqual(getattr(StreamLimits(**{field: floor}), field), floor)
            for bad in INVALID_POSITIVE + ((1.0, 0.125) if byte_cap else ()):
                with self.subTest(field=field, bad=bad), self.assertRaisesRegex(ValueError, field):
                    StreamLimits(**{field: bad})

    def test_inexact_usage_does_not_pollute_totals_or_claim_full_coverage(self):
        ceiling = 2 ** 53 - 1
        for bad in (-1, True, False, 1.0, *NONFINITE, ceiling + 1, HUGE, -HUGE, [], {}):
            with self.subTest(bad=bad):
                totals = TurnUsageAccumulator("recursion_loop", "key", "m", PROFILE)
                totals.record_round({"input_tokens": ceiling - 1, "cache_read_tokens": 4,
                                     "output_tokens": 4, "reasoning_tokens": 1})
                totals.record_round({"input_tokens": 2, "cache_read_tokens": 1,
                                     "output_tokens": bad, "reasoning_tokens": 0})
                events = []
                totals.emit_turn(events)
                totals.emit_turn(events)
                event, = events
                data = event["data"]
                call, turn = data["spans"]["call"], data["spans"]["turn"]
                self.assertEqual(call["input_tokens"]["value"], 2)
                self.assertEqual(turn["input_tokens"]["value"], ceiling)
                self.assertEqual(turn["cache_read_tokens"]["value"], 5)
                self.assertEqual(call["output_tokens"], {"value": None, "quality": "unknown",
                                                         "provenance": "unavailable"})
                self.assertEqual(turn["output_tokens"], {"value": 4, "quality": "lower_bound",
                                                         "provenance": "observed"})
                self.assertEqual((call["reasoning_tokens"]["value"], call["reasoning_tokens"]["quality"]),
                                 (0, "lower_bound"))
                self.assertNotIn("billed_reuse", data)

    def test_invalid_token_readings_do_not_consume_attempts_or_publish_state(self):
        marks = guard.CompactionWatermarks(1, 2, 3, 4, max_attempts=1)
        ctrl = guard.CompactionController(PROFILE, marks, capacity_tokens=4)
        prompt = Prompt((b"a", b"b", b"c", b"d"), (0, 0, 0))
        compact = Mock(return_value=prompt)
        before = ctrl.snapshot()
        for bad in (-1, False, True, 1.5, *NONFINITE, [], {}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "token_counter"):
                ctrl.advance(prompt, prompt, inter_turn_gap_s=0, token_counter=lambda _: bad, compact_fn=compact)
        compact.assert_not_called()
        self.assertEqual(ctrl.snapshot(), before)
        readings = iter((HUGE, 4))
        with self.assertRaisesRegex(guard.CompactionRefused, "in-budget"):
            ctrl.advance(prompt, prompt, inter_turn_gap_s=0, token_counter=lambda _: next(readings),
                         compact_fn=compact)
        self.assertEqual(ctrl.snapshot(), dict(before, consecutive_attempts=1))
        with self.assertRaisesRegex(guard.CompactionRefused, "context full"):
            ctrl.advance(prompt, prompt, inter_turn_gap_s=0, token_counter=lambda _: 4, compact_fn=compact)
        compact.assert_called_once_with(prompt)
        ctrl.advance(prompt, prompt, inter_turn_gap_s=0, token_counter=lambda _: 0)
        self.assertEqual(ctrl.snapshot(), dict(before, revision=1))


class EngineRegistryTests(unittest.TestCase):
    def setUp(self):
        self.table = engines.EngineTable()

    def parse(self, routes):
        return fleet.parse_routes_data({"routes": routes}, wired_engines=self.table.names(),
                                       default_wired=engines.SEEDED, error_cls=ValueError)

    def test_rejected_writes_leave_lazy_snapshot_and_replacement_rights_intact(self):
        table = self.table
        initial = table.iter_raw_items()
        for name, factory, replace in (("CODEX", int, False), ("codex", None, True),
                                       ("grok", int, True), ("codex", int, False)):
            with self.subTest(name=name), self.assertRaises(engines.EngineTableError):
                table.register(name, factory, replace=replace)
        self.assertEqual(list(table.iter_raw_items()), [("claude_code", None), ("codex", None)])
        table.register("devin", str)
        table.register("codex", int, replace=True)
        before_load = table.iter_raw_items()
        table.register("grok", float)
        table.freeze()
        self.assertEqual(list(table.items()), [("claude_code", ClaudeCodeAdapter), ("codex", int),
                                               ("devin", str), ("grok", float)])
        self.assertEqual(list(initial), [("claude_code", None), ("codex", None)])
        self.assertEqual(list(before_load), [("claude_code", None), ("codex", int), ("devin", str)])
        self.assertIsNone(engines.maturity("devin"))
        self.assertIn("devin", table)

    def test_concurrent_writers_publish_one_factory_per_slot(self):
        table = self.table
        for name, replace in (("codex", True), ("cursor", False)):
            factories = [Mock() for _ in range(8)]

            def register(i):
                try:
                    table.register(name, factories[i], replace=replace)
                except engines.EngineTableError:
                    return False
                return True

            won = race(register)
            self.assertEqual(won.count(True), 1)
            self.assertIs(table.factory_for(name), factories[won.index(True)])
            self.assertEqual(table.names(), ("claude_code", "codex") + (() if replace else ("cursor",)))
        table.freeze()
        snapshot = list(table.items())
        for name, replace in (("claude_code", True), ("grok", False)):
            with self.assertRaises(engines.EngineTableError):
                table.register(name, str, replace=replace)
        self.assertEqual(list(table.items()), snapshot)

    def test_catalogue_entry_is_inactive_until_registered_and_outer_name_wins(self):
        entry = {"engine": "codex", "deadline_s": 0.125, "model": "m"}
        with self.assertRaises(KeyError):
            self.table.factory_for("cursor")
        with self.assertRaisesRegex(ValueError, "cursor"):
            self.parse({"cursor": entry})
        self.table.register("cursor", str)
        parsed = self.parse({"cursor": entry})
        self.assertEqual(parsed, {"cursor": {"route": {"engine": "cursor", "model": "m"},
                                             "deadline_s": 0.125, "binary": None}})
        self.assertEqual(entry["engine"], "codex")
        with self.assertRaisesRegex(ValueError, "not wired"):
            self.parse({"unknown": entry})

    def test_config_rejects_bad_deadlines_and_binary_without_echoing_entry(self):
        for bad in (*INVALID_POSITIVE, HUGE, -HUGE):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "^route codex: deadline_s$"):
                self.parse({"codex": {"deadline_s": bad, "model": MARKER}})
        with self.assertRaisesRegex(ValueError, "^route codex: binary must be an absolute path$"):
            self.parse({"codex": {"deadline_s": 1, "binary": MARKER}})

    def test_registered_loop_wins_over_automatic_factory_and_entry_options_win_over_route(self):
        loop = Mock()
        self.table.register("grok", Mock())
        self.table.register("recursion_loop", loop)
        self.table.freeze()
        routes = self.parse({"recursion_loop": {"deadline_s": 3, "max_turns": 2,
                                                 "endpoint": "nested", "local_engine": "vllm"}})
        routes["recursion_loop"].update(endpoint="outer", max_turns=1)
        clock = FakeClock()
        built = fleet.build_engine_adapters(SimpleNamespace(engines=self.table), routes, lambda name: name,
                                            clock, None, {})
        self.assertEqual(tuple(built), ("claude_code", "codex", "grok", "recursion_loop"))
        self.assertIs(built["recursion_loop"], loop.return_value)
        loop.assert_called_once_with("recursion_loop", clock, None, {}, endpoint="outer", max_turns=1,
                                     local_engine="vllm")


class MemoryBroker(EgressBroker):
    """Run real target validation and request serialization against a byte stream."""

    def __init__(self, response):
        super().__init__(keep_alive=False)
        self.endpoints = []
        self.sock = Mock()
        self.sock.gettimeout.return_value = None
        self.sock.recv.side_effect = io.BytesIO(response).read

    def open_socket(self, endpoint, **options):
        self.endpoints.append(endpoint)
        return self.sock, self.validate(endpoint, env=options["env"])


class DirectHttpTests(unittest.TestCase):
    origin = "http://127.0.0.1:8080"

    def setUp(self):
        self.clock = FakeClock(20)
        self.credentials = Mock(return_value=MARKER)
        self.adapter = RecursionLoopAdapter(None, self.clock, self.credentials, {},
                                            endpoint=self.origin + "/default", wall_clock=self.clock)
        self.service = RouteService({"recursion_loop": self.adapter},
                                    ConnectionBreaker(self.clock, cooldown_s=9, max_open_s=30), self.clock)

    def send(self, response=b"", *, bounds=None, **route):
        broker = MemoryBroker(response)
        client = LocalUdsClient(broker=broker, limits=bounds or StreamLimits(), clock=self.clock)
        req = request(engine="recursion_loop", kind="api_key", credential_env="OPENAI_API_KEY", **route)
        with patch.object(self.adapter, "_get_shared_client", return_value=client):
            result = self.service.handle(req)
        self.assertNotIn(MARKER, json.dumps(result, allow_nan=False))
        return result, broker

    def test_endpoint_then_base_url_then_adapter_default_and_private_auth(self):
        base = self.origin + "/v1/"
        explicit = self.origin + "/special"
        for opts, path in (({}, "/default"), ({"base_url": base}, "/v1/chat/completions"),
                           ({"endpoint": explicit, "base_url": base}, "/special")):
            with self.subTest(path=path):
                body = json.dumps({"error": {"message": MARKER, "type": MARKER}}).encode("ascii")
                response = b"HTTP/1.1 403 Forbidden\r\nContent-Length: %d\r\n\r\n" % len(body) + body
                result, broker = self.send(response, **opts)
                self.assertEqual((result["code"], result["detail"]), (c.AUTH_FAILED, "http_403"))
                broker.sock.sendall.assert_called_once()
                wire = broker.sock.sendall.call_args.args[0]
                self.assertEqual(wire.split(b"\r\n", 1)[0], f"POST {path} HTTP/1.1".encode("ascii"))
                self.assertIn(f"authorization: Bearer {MARKER}\r\n".encode("ascii"), wire)
        self.assertEqual(self.credentials.call_count, 3)

    def test_out_of_range_turn_budget_refuses_before_transport(self):
        for value in (0, -1, 33, HUGE, -HUGE):
            with self.subTest(value=value):
                result, broker = self.send(max_turns=value)
                self.assertEqual((result["code"], result["detail"]),
                                 (c.LAUNCH_REFUSED, "max_turns must be between 1 and 32"))
                self.assertEqual(broker.endpoints, [])
        self.credentials.assert_not_called()

    def test_bad_targets_cannot_fall_through_to_valid_base_or_read_credentials(self):
        for url, cause in (
            (f"http://user:{MARKER}@127.0.0.1/v1", "base_url_userinfo"),
            (self.origin + "/v1?key=" + MARKER, "base_url_malformed"),
            ("http://127.0.0.1:65536/" + MARKER, "base_url_malformed"),
            (self.origin + "/../" + MARKER, "base_url_malformed"),
            (self.origin + "/\r\n" + MARKER, "target_malformed"),
            ("http://example.invalid/" + MARKER, "plaintext_http_refused"),
        ):
            with self.subTest(url=url):
                result, broker = self.send(endpoint=url, base_url=self.origin)
                self.assertEqual((result["code"], result["detail"]), (c.LAUNCH_REFUSED, cause))
                self.assertEqual(broker.endpoints, [url])
                broker.sock.sendall.assert_not_called()
        self.credentials.assert_not_called()

    def test_header_policy_precedes_transport_and_auth_injection(self):
        for name, value, detail in (
            ("X_Client_Id", MARKER, "SPOOFED_CLIENT_HEADER_REFUSED: header 'x-client-id'"),
            ("Accept", MARKER, "HEADER_VALUE_REFUSED: header 'accept'"),
            ("x-request-id", "id\r\n" + MARKER, "HEADER_VALUE_REFUSED: header 'x-request-id'"),
            ("X-Other", MARKER, "HEADER_NOT_ALLOWED: header 'x-other'"),
            ("Authorization", MARKER, "credential_header_must_use_provider"),
        ):
            with self.subTest(name=name):
                result, broker = self.send(headers={name: value})
                self.assertEqual((result["code"], result["detail"]), (c.LAUNCH_REFUSED, detail))
                self.assertEqual(len(broker.endpoints), int(name == "Authorization"))
                broker.sock.sendall.assert_not_called()
        self.credentials.assert_not_called()

    def test_retry_after_drives_meter_and_notice_but_never_echoes_error_body(self):
        cases = (("2.5", 22.5, 22.5), ("40", 60, 50), ("0", None, 29),
                 ("-1", None, 29), ("nan", None, 29), ("inf", None, 29),
                 (str(HUGE), None, 29), (MARKER, None, 29))
        for index, (raw, reset, until) in enumerate(cases):
            with self.subTest(raw=raw):
                body = json.dumps({"error": {"message": MARKER, "type": MARKER}})
                response = (f"HTTP/1.1 429 Busy\r\nRetry-After: {raw}\r\n"
                            f"Content-Length: {len(body)}\r\n\r\n{body}").encode("ascii")
                result, broker = self.send(response, conn_id=str(index))
                self.assertEqual((result["code"], result["detail"]), (c.PLAN_LIMIT, "rate_limit"))
                self.assertEqual(result["limit"]["reset_at"], reset)
                self.assertEqual(result["limit_notice"]["choices"][0], {"action": "wait", "until": until})
                broker.sock.sendall.assert_called_once()
                denied, blocked = self.send(conn_id=str(index))
                self.assertEqual((denied["code"], denied["retry_at"]), (c.BREAKER_OPEN, until))
                self.assertEqual(blocked.endpoints, [])

    def test_malformed_response_headers_override_status_and_never_open_meter(self):
        for field, detail in (("Bad Field: ", "malformed http response header"),
                              ("Content-Length: ", "invalid content-length"),
                              ("Transfer-Encoding: ", "unsupported transfer-encoding")):
            with self.subTest(field=field):
                raw = f"HTTP/1.1 429 Busy\r\n{field}{MARKER}\r\n\r\n".encode("ascii")
                result, broker = self.send(raw)
                self.assertEqual((result["code"], result["detail"]), (c.PROTOCOL_ERROR, detail))
                self.assertIsNone(result["limit_notice"])
                broker.sock.sendall.assert_called_once()

    def test_exact_byte_caps_and_one_byte_over(self):
        body = b'{"message":{"content":"ok"}}'
        head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d" % len(body)
        for h, p in ((0, 0), (1, 0), (0, 1)):
            with self.subTest(header=h, payload=p):
                bounds = StreamLimits(max_header_bytes=len(head) - h, max_payload_bytes=len(body) - p)
                result, broker = self.send(head + b"\r\n\r\n" + body, bounds=bounds)
                broker.sock.sendall.assert_called_once()
                expected = (c.ENGINE_ERROR, "output_limit", "") if h or p else (None, "", "ok")
                self.assertEqual((result["code"], result["detail"], result["text"]), expected)

    def test_sse_budget_aggregates_short_data_lines(self):
        parts = ('{"message":', '{"content":"ok"},', '"done":true}')
        body = "".join(f"data: {piece}\n" for piece in parts) + "\n"
        raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n" + body.encode("utf-8")
        budget = sum(len(piece.encode("utf-8")) + 1 for piece in parts)
        for cap, expected in ((budget, (None, "", "ok")), (budget - 1, (c.ENGINE_ERROR, "output_limit", ""))):
            with self.subTest(cap=cap):
                result, _ = self.send(raw, bounds=StreamLimits(max_line_bytes=cap))
                self.assertEqual((result["code"], result["detail"], result["text"]), expected)

    def test_ndjson_line_budget_counts_utf8_bytes(self):
        line = '{"message":{"content":"\u2603"},"done":true}'.encode("utf-8")
        raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n\r\n" + line + b"\n"
        for cap, expected in ((len(line), (None, "\u2603")), (len(line) - 1, (c.ENGINE_ERROR, ""))):
            with self.subTest(cap=cap):
                result, _ = self.send(raw, bounds=StreamLimits(max_line_bytes=cap))
                self.assertEqual((result["code"], result["text"]), expected)


if __name__ == "__main__":
    unittest.main()
