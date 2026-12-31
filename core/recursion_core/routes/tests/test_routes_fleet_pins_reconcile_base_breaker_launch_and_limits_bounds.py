"""Boundary tests for route composition, launch, reconciliation and limit handling."""

from __future__ import annotations

import json
import math
import os
import sys
import unittest
from unittest import mock

from recursion_core.routes import _fleet_pins as pins
from recursion_core.routes import _fleet_reconcile as reconcile
from recursion_core.routes import contract as c
from recursion_core.routes import engines, launch, limits
from recursion_core.routes.base import Deadline, RouteAdapter
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.service import RouteService
from recursion_core.subscription_routes import AntigravityPin, PackagePin, WrapperInstall


class Unhashable(str):
    __hash__ = None


class Pretender:
    __class__ = property(lambda self: str)

    def __eq__(self, other):
        return True

    __hash__ = None


class TableTests(unittest.TestCase):
    def test_only_explicit_true_can_replace_a_seed(self):
        for value in ("false", 1, 0, None, Pretender()):
            table = engines.EngineTable()
            with self.assertRaises(engines.EngineTableError):
                table.register("codex" if value else "pi", list, replace=value)
            self.assertEqual(tuple(table.iter_raw_items()), (("claude_code", None), ("codex", None)))
            table.register("codex", dict, replace=True)
            self.assertIs(table.factory_for("codex"), dict)

    def test_invalid_names_never_need_hashing_or_formatting(self):
        table = engines.EngineTable()
        for value in (Pretender(), 10**5000, []):
            with self.assertRaises(engines.EngineTableError):
                table.register(value, dict)
            self.assertIsNone(engines.maturity(value))
            self.assertNotIn(value, table)
            with self.assertRaises(KeyError):
                table.factory_for(value)
        self.assertEqual(table.names(), engines.SEEDED)

    def test_real_text_is_normalized_before_table_operations(self):
        name = Unhashable("grok")
        table = engines.EngineTable()
        table.register(name, list)
        self.assertIs(type(table.names()[-1]), str)
        self.assertEqual(engines.maturity(name), engines.SUPPORTED)
        self.assertIn(name, table)
        self.assertIs(table.factory_for(name), list)

    def test_unknown_engine_refusal_is_bounded(self):
        table = engines.EngineTable()
        for frozen in (False, True):
            if frozen:
                table.freeze()
            with self.assertRaises(engines.EngineTableError) as caught:
                table.register("a" * 5000, list)
            self.assertLess(len(str(caught.exception)), 200)


ROOT = os.path.abspath("fixture")
EXE = os.path.join(ROOT, "run")
HEX = "a" * 64


class PinTests(unittest.TestCase):
    def test_prebuilt_package_fields_get_the_json_checks(self):
        good = PackagePin(HEX, (("run", HEX),))
        for raw in (WrapperInstall("relative", ROOT, good),
                    WrapperInstall(EXE, ROOT + "\0", good),
                    WrapperInstall(EXE, ROOT, PackagePin("bad", good.package_files)),
                    WrapperInstall(EXE, ROOT, PackagePin(HEX, (("../run", HEX),))),
                    WrapperInstall(EXE, ROOT, PackagePin(HEX, good.package_files * 2))):
            with self.assertRaisesRegex(ValueError, "^wrapper_pin_malformed$"):
                pins.parse_wrapper_pin(raw)

    def test_prebuilt_package_cannot_retain_mutable_rows(self):
        row = ["run", HEX]
        pin = pins.parse_wrapper_pin(WrapperInstall(EXE, ROOT, PackagePin(HEX, (row,))))
        row[0] = "changed"
        self.assertEqual(pin.pin.package_files, (("run", HEX),))

    def test_prebuilt_antigravity_version_paths_and_hashes(self):
        good = AntigravityPin("1", HEX, HEX)
        for raw in (("2", EXE, EXE, good), ("1", EXE + "\0", EXE, good),
                    ("1", EXE, os.path.join(ROOT, "..", "run"), good),
                    ("1", EXE, EXE, AntigravityPin("1", HEX, "bad"))):
            with self.assertRaisesRegex(ValueError, "^wrapper_pin_malformed$"):
                pins.parse_antigravity_pin(raw)

    def test_inner_version_controls_are_not_whitespace(self):
        raw = {"binary_path": EXE, "launcher_path": EXE, "version": "1",
               "pin": {"version": "1\n", "binary_sha256": HEX, "launcher_sha256": HEX}}
        with self.assertRaisesRegex(ValueError, "^wrapper_pin_malformed$"):
            pins.parse_antigravity_pin(raw)
        raw["pin"]["version"] = " 1 "
        self.assertEqual(pins.parse_antigravity_pin(raw)[0], "1")

    def test_drive_names_do_not_belong_in_relative_manifests(self):
        for name in ("D:/tool", "C:run", "lib/Z:/file"):
            with self.assertRaisesRegex(ValueError, "^wrapper_pin_malformed$"):
                pins.parse_wrapper_pin({"launcher_path": EXE, "install_root": ROOT,
                                        "launcher_sha256": HEX, "package_files": [[name, HEX]]})

    def test_mapping_failure_is_a_pin_refusal(self):
        class Broken(dict):
            def __getitem__(self, key):
                raise KeyError("private")

        raw = Broken(launcher_path=EXE, install_root=ROOT, pin={})
        with self.assertRaisesRegex(ValueError, "^wrapper_pin_malformed$"):
            pins.parse_wrapper_pin(raw)

    def test_profile_refuses_bad_typed_pin_before_the_guard(self):
        adapter = pins.PinnedProfileRouteAdapter("pi", mock.Mock(), lambda: 0, None, {},
                                                 argv=mock.Mock(return_value=[EXE]), driver=mock.Mock())
        req = {"request_id": "r", "route": {"profile": {}, "connection": {"kind": "subscription"},
               "wrapper": WrapperInstall(EXE, ROOT, PackagePin("bad", (("run", HEX),)))}}
        with mock.patch("recursion_core.routes.profile_route.guard_then_spawn") as guard:
            result = adapter.run(req, 1)
        guard.assert_not_called()
        self.assertEqual((result["code"], result["detail"]), (c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_malformed"))


class ReconcileTests(unittest.TestCase):
    @staticmethod
    def expired():
        raise Deadline

    def test_long_final_text_scan_interrupts_before_replacing_output(self):
        parts = ["ok"]
        messages = [{"role": "assistant", "content": "ok"}] * 1024
        with self.assertRaises(Deadline):
            reconcile._reconcile_agent_end_text(messages, parts, [], self.expired)
        self.assertEqual(parts, ["ok"])

    def test_many_empty_stream_boundaries_are_interruptible(self):
        with self.assertRaises(Deadline):
            reconcile._reconcile_agent_end_text([], [], [(0, False)] * 1024, self.expired)

    def test_complete_messages_observe_deadlines_during_matching(self):
        matching = False

        def pieces():
            nonlocal matching
            matching = True
            yield from [("x", True)] * 1024

        def check():
            if matching:
                raise Deadline

        with self.assertRaises(Deadline):
            reconcile._in_message_order(pieces(), ["x"] * 1024, check)

    def test_indexing_a_large_final_list_is_interruptible_even_on_a_miss(self):
        with self.assertRaises(Deadline):
            reconcile._in_message_order([("absent", True)], ["x"] * 1024, self.expired)

    def test_repeated_reports_observe_deadlines_even_without_final_usage(self):
        with self.assertRaises(Deadline):
            reconcile._unrecorded_usage([], [reconcile._Report()] * 1024, lambda _: None, self.expired)

    def test_large_single_message_content_is_interruptible(self):
        blocks = [{"type": "text", "text": "x"}] * 1024
        with self.assertRaises(Deadline):
            reconcile._reconcile_agent_end_text([{"role": "assistant", "content": blocks}], [], [], self.expired)


class Adapter(RouteAdapter):
    engine = "codex"

    def argv(self, request):
        return request.get("argv", ["codex"])

    def env(self, request):
        return {}

    def drive(self, process, request, deadline_at, events):
        return self.read_message(process, deadline_at)


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.process = mock.Mock(spec=["read_line", "fence"])
        self.launcher = mock.Mock(return_value=self.process)
        self.adapter = Adapter(self.launcher, lambda: 1, mock.Mock(return_value="value"), {})
        self.request = {"request_id": "id", "route": {}}

    def test_duplicate_fields_are_fenced_even_if_nested_or_escaped(self):
        for text in ('{"id":1,"id":2}', r'{"result":[{"ok":true,"\u006fk":false}]}'):
            self.process.reset_mock()
            self.process.read_line.return_value = text
            result = self.adapter.run(self.request, 5)
            self.assertEqual(result.get("code"), c.PROTOCOL_ERROR)
            self.process.fence.assert_called_once_with("protocol_error")

    def test_wrong_line_type_is_a_protocol_failure(self):
        self.process.read_line.return_value = ["{}"]
        result = self.adapter.run(self.request, 5)
        self.assertEqual(result["code"], c.PROTOCOL_ERROR)
        self.process.fence.assert_called_once_with("protocol_error")

    def test_failure_to_fence_does_not_mask_the_original_interrupt(self):
        stop = KeyboardInterrupt()
        self.process.read_line.side_effect = stop
        self.process.fence.side_effect = OSError("private")
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.adapter.run(self.request, 5)
        self.assertIs(caught.exception, stop)
        self.assertEqual(stop.__notes__, ["fence failed: OSError"])
        self.process.fence.assert_called_once_with("unexpected_error")

    def test_malformed_argv_never_reaches_launcher(self):
        self.process.read_line.return_value = "{}"
        for argv in ("codex", [], [""], ["tool", "x\0y"], ["tool", "\ud800"], [42]):
            result = self.adapter.run(dict(self.request, argv=argv), 5)
            self.assertEqual(result.get("code"), c.LAUNCH_REFUSED)
        self.launcher.assert_not_called()

    def test_final_argv_is_checked_inside_the_cleanup_context(self):
        context = mock.MagicMock()
        self.process.read_line.return_value = "{}"
        with mock.patch("recursion_core.routes._mcp_inject.prepare_engine_mcp", return_value=context):
            context.__enter__.return_value.apply_argv.return_value = ["codex", "bad\0arg"]
            result = self.adapter.run(self.request, 5)
        context.__exit__.assert_called_once()
        self.launcher.assert_not_called()
        self.assertEqual(result["code"], c.LAUNCH_REFUSED)

    def test_credential_name_is_never_a_substring_match(self):
        req = {"route": {"connection": {"kind": "api_key", "id": "k", "credential_env": "KEY"}}}
        with self.assertRaises(c.RouteError) as caught:
            self.adapter.credential(req, "API_KEY")
        self.assertEqual(caught.exception.code, c.LAUNCH_REFUSED)
        self.adapter._credentials.assert_not_called()

    def test_credential_refusals_have_bounded_details(self):
        conn = {"kind": "api_key", "id": "i" * 5000, "credential_env": "K" * 5000}
        req = {"route": {"connection": conn}}
        self.adapter._credentials.return_value = ""
        for names in ((), (conn["credential_env"],)):
            with self.assertRaises(c.RouteError) as caught:
                self.adapter.credential(req, names)
            self.assertLess(len(caught.exception.detail), 200)


class LaunchTests(unittest.TestCase):
    def test_unavailable_gil_check_is_a_typed_refusal(self):
        with self.assertRaises(launch.GilBuildRefused):
            launch.require_free_threaded(False)

    def test_read_failure_is_a_typed_refusal_without_parent_data(self):
        class Vanished(dict):
            def __getitem__(self, name):
                raise KeyError("private")

        for platform in ("linux", "win32"):
            with mock.patch.object(launch.sys, "platform", platform):
                with self.assertRaises(launch.InvalidEnvError) as caught:
                    launch.child_env(Vanished(PATH="ignored"))
                self.assertNotIn("private", str(caught.exception))
                self.assertEqual(caught.exception.code, c.LAUNCH_REFUSED)

    def test_windows_selection_keeps_only_candidates_for_allowed_names(self):
        parent = {"path": "last", **{f"X{i}": "irrelevant" for i in range(1024)}, "PATH": "first", "HOME": "h"}
        sizes = []

        def measured_sort(names):
            ordered = sorted(names)
            sizes.append(len(ordered))
            return ordered

        with mock.patch.object(launch.sys, "platform", "win32"):
            with mock.patch.object(launch, "sorted", measured_sort, create=True):
                self.assertEqual(list(launch.child_env(parent).items()), [("HOME", "h"), ("PATH", "first")])
        self.assertLessEqual(max(sizes, default=0), 2)

    def test_blocked_names_are_never_read(self):
        class Parent(dict):
            def __contains__(self, name):
                if name == "HOME":
                    raise KeyError(name)
                return super().__contains__(name)

        with mock.patch.object(launch.sys, "platform", "linux"):
            self.assertEqual(launch.child_env(Parent(HOME="ignored"), never=("HOME",)), {})


def limited(reset=None, **fields):
    signal = dict(c.limit_signal("connection", "vendor", reset_at=reset), **fields)
    return c.result("id", c.PLAN_LIMIT, limit=signal)


class BreakerTests(unittest.TestCase):
    def setUp(self):
        self.now = 10
        self.clock = lambda: self.now
        self.breaker = ConnectionBreaker(self.clock, cooldown_s=1)

    def probe(self, **fields):
        self.breaker.record("a", "m", "t", limited(**fields))
        self.now += 1
        return self.breaker.admit("a", "m", "t")["probe"]

    def test_invalid_configuration_never_enters_the_breaker(self):
        for field in ("cooldown_s", "max_cooldown_s", "max_open_s", "probe_lease_s", "short_fault_s", "probe_grace_s"):
            for value in (True, False, -1, "1", None, math.inf, -math.inf, math.nan, 10**5000, Pretender()):
                with self.assertRaises(ValueError):
                    ConnectionBreaker(self.clock, **{field: value})
        self.assertEqual(ConnectionBreaker(self.clock, probe_grace_s=0).probe_lease_s(2), 2)

    def test_zero_lease_cannot_admit_two_simultaneous_probes(self):
        with self.assertRaises(ValueError):
            ConnectionBreaker(self.clock, probe_lease_s=0)

    def test_nonpositive_deadline_uses_default_lease(self):
        for deadline in (-50, 0, -0.1):
            self.assertEqual(self.breaker.probe_lease_s(deadline), self.breaker.probe_lease_s())

    def test_no_infinite_lease_on_addition_overflow(self):
        largest = sys.float_info.max
        breaker = ConnectionBreaker(self.clock, probe_grace_s=largest)
        self.assertEqual(breaker.probe_lease_s(largest), largest)
        breaker.record("a", "m", "t", limited(11))
        self.now = largest / 2
        breaker.admit("a", "m", "t", deadline_s=largest)
        self.assertEqual(breaker.admit("a", "m", "other")["retry_at"], largest)

    def test_a_duration_smaller_than_clock_precision_still_holds(self):
        self.now = 2.0**60
        self.breaker.record("a", "m", "t", limited())
        self.assertEqual(self.breaker.admit("a", "m", "t")["retry_at"], math.nextafter(self.now, math.inf))

    def test_cooldowns_and_short_faults_cannot_store_infinity(self):
        huge = sys.float_info.max
        breaker = ConnectionBreaker(self.clock, cooldown_s=huge, max_cooldown_s=huge, short_fault_s=huge)
        self.now = huge / 2
        for code in (c.PLAN_LIMIT, c.SHORT_FAULT):
            breaker.record(code, "m", "t", limited() if code == c.PLAN_LIMIT else {"code": code})
            self.assertEqual(breaker.admit(code, "m", "t")["retry_at"], huge)

    def test_an_invalid_clock_cannot_open_or_lease_a_bucket(self):
        self.breaker.record("a", "m", "t", limited(30))
        for self.now in (math.nan, math.inf, -math.inf, 10**5000, True):
            with self.assertRaises(ValueError):
                self.breaker.admit("a", "m", "t")
            with self.assertRaises(ValueError):
                self.breaker.record("b", "m", "t", limited())
            with self.assertRaises(ValueError):
                self.breaker.state("a")
        self.now = 11
        self.assertEqual(self.breaker.state("a"), "open")
        self.assertEqual(self.breaker.state("b"), "closed")

    def test_record_cannot_settle_another_connections_probe(self):
        probe = self.probe()
        for outcome in (c.result("r", None), c.result("r", c.ENGINE_ERROR), limited()):
            self.breaker.record("b", "m", "t", outcome, probe)
            self.assertEqual(self.breaker.admit("a", "m", "t")["code"], c.PROBE_IN_FLIGHT)
        self.assertEqual(self.breaker.record("a", "m", "t", {"code": None}, probe), "closed")

    def test_probe_can_only_settle_a_matching_model_bucket(self):
        probe = self.probe(scope="model", model="m")
        self.assertEqual(self.breaker.record("a", "other", "t", {"code": None}, probe), "none")
        self.assertEqual(self.breaker.admit("a", "m", "t")["code"], c.PROBE_IN_FLIGHT)

    def test_closed_buckets_do_not_accumulate_in_the_probe_search(self):
        for i in range(50):
            conn = str(i)
            self.breaker.record(conn, "m", "t", limited())
            self.now += 1
            probe = self.breaker.admit(conn, "m", "t")["probe"]
            self.assertEqual(self.breaker.record(conn, "m", "t", {"code": None}, probe), "closed")
        self.assertEqual(len(self.breaker._keys), 0)

    def test_empty_model_and_spoofed_signal_fields_do_not_trip(self):
        for fields in ({"scope": "model", "model": ""}, {"scope": Pretender()}, {"source": Pretender()}):
            self.assertEqual(self.breaker.record("a", "m", "t", limited(**fields)), "none")
        self.assertFalse(self.breaker._keys)

    def test_real_model_text_is_copied_before_hashing(self):
        signal = limited(scope="model", model=Unhashable("opus"))
        self.assertEqual(self.breaker.record("a", "m", "t", signal), "opened")
        self.assertEqual(self.breaker.admit("a", "claude-opus-4", "t")["code"], c.BREAKER_OPEN)
        self.now += 1
        probe = self.breaker.admit("a", "claude-opus-4", "t")["probe"]
        self.assertEqual(self.breaker.record("a", "claude-opus-4", "t", {"code": None}, probe), "closed")

    def test_stale_retry_does_not_override_the_actual_reopening_time(self):
        result = limited(75)
        result["retry_at"] = 30
        self.breaker.record("a", "m", "t", result)
        self.assertEqual(result.get("retry_at") or result["limit"]["reset_at"],
                         self.breaker.admit("a", "m", "t")["retry_at"])


def fallback(**fields):
    route = {"engine": "pi", "model": "m", "connection": {"kind": "subscription", "id": "b"},
             "profile": {"provider": "chosen", "options": ["original"]}, **fields}
    return {"on_limit": "fallback", "fallback": [route]}


class LimitTests(unittest.TestCase):
    def test_configuration_does_not_follow_later_profile_mutations(self):
        config = fallback()
        primary = mock.Mock()
        primary.run.return_value = limited()
        secondary = mock.Mock()
        secondary.run.return_value = c.result("id", None)
        clock = lambda: 1.0
        service = RouteService({"codex": primary, "pi": secondary}, ConnectionBreaker(clock), clock, limits=config)
        config["fallback"][0]["profile"]["options"].clear()
        config["fallback"][0]["profile"]["provider"] = "other"
        request = {"contract": c.CONTRACT_VERSION, "request_id": "id", "tenant": "t", "prompt": "p",
                   "deadline_s": 3, "route": {"engine": "codex", "model": "m",
                                             "connection": {"kind": "subscription", "id": "a"}}}
        service.handle(request)
        self.assertEqual(secondary.run.call_args.args[0]["route"]["profile"], fallback()["fallback"][0]["profile"])

    def test_cyclic_and_deep_profiles_are_typed_refusals(self):
        cycle = []
        cycle.append(cycle)
        deep = []
        for _ in range(2000):
            deep = [deep]
        for bad in (cycle, deep):
            with self.assertRaises(c.RouteError) as caught:
                limits.validate_limits(fallback(profile={"options": bad}))
            self.assertEqual(caught.exception.code, c.REQUEST_INVALID)

    def test_policy_is_plain_text(self):
        with self.assertRaises(c.RouteError) as caught:
            limits.validate_limits({"on_limit": Pretender()})
        self.assertEqual(caught.exception.code, c.REQUEST_INVALID)
        self.assertIs(type(limits.validate_limits({"on_limit": Unhashable("wait")})["on_limit"]), str)

    def test_engine_allowlist_is_not_a_substring_search(self):
        with self.assertRaises(c.RouteError) as caught:
            limits.validate_limits(fallback(engine="code"), allowed_engines="codex")
        self.assertEqual(caught.exception.code, c.REQUEST_INVALID)

    def test_fallback_bound_survives_a_misleading_length(self):
        class Short(list):
            def __len__(self):
                return 1

        many = Short(fallback()["fallback"] * (limits.MAX_FALLBACK + 1))
        with self.assertRaises(c.RouteError) as caught:
            limits.validate_limits({"fallback": many})
        self.assertEqual(caught.exception.code, c.REQUEST_INVALID)

    def test_bad_retry_cannot_hide_valid_reset_or_escape_into_notice(self):
        route = fallback()["fallback"][0]
        for bad in (math.nan, math.inf, True, 10**5000, []):
            result = dict(limited(30), retry_at=bad)
            notice = limits.notice(result, route, limits.DEFAULT_LIMITS)
            self.assertEqual((notice["reset_at"], notice["choices"][0]["until"]), (30, 30))
            result["limit"]["reset_at"] = bad
            notice = limits.notice(result, route, limits.DEFAULT_LIMITS)
            self.assertIsNone(notice["reset_at"])
            json.dumps(notice, allow_nan=False)

    def test_repeated_other_limits_do_not_multiply_backoff(self):
        breaker = ConnectionBreaker(lambda: 1, cooldown_s=10)
        bucket = c.limit_signal("model", "typed", model="m")
        result = limited(scope="model", model="other", other_limits=[bucket, dict(bucket), dict(bucket)])
        limits.record_outcome(breaker, "a", "m", "t", result, None)
        self.assertEqual(breaker.admit("a", "m", "t")["retry_at"], 11)

    def test_repeated_primary_bucket_keeps_the_longest_reset_in_the_notice(self):
        breaker = ConnectionBreaker(lambda: 1)
        bucket = c.limit_signal("model", "typed", model="m", reset_at=50)
        result = limited(20, scope="model", model="m", other_limits=[bucket])
        limits.record_outcome(breaker, "a", "m", "t", result, None)
        self.assertEqual(breaker.admit("a", "m", "t")["retry_at"], 50)
        self.assertEqual(limits.notice(result, fallback()["fallback"][0], limits.DEFAULT_LIMITS)["reset_at"], 50)

    def test_adapter_cannot_book_unbounded_additional_buckets(self):
        breaker = ConnectionBreaker(lambda: 1)
        extras = [c.limit_signal("model", "typed", model=f"m{i}") for i in range(1000)]
        limits.record_outcome(breaker, "a", "m", "t", limited(other_limits=extras), None)
        self.assertEqual(len(breaker._keys), 32)
        self.assertEqual(breaker.state("a", "m999"), "open")

    def test_a_broken_fallback_mapping_gets_a_typed_refusal(self):
        class Vanished(dict):
            def keys(self):
                raise KeyError("private")

            def __iter__(self):
                return super().__iter__()

        with self.assertRaises(c.RouteError) as caught:
            limits.validate_limits({"fallback": [Vanished(fallback()["fallback"][0])]})
        self.assertEqual(caught.exception.code, c.REQUEST_INVALID)


if __name__ == "__main__":
    unittest.main()
