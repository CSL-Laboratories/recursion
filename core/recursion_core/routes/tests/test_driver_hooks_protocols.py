"""Tests for P1 fleet config/inventory wiring, JSON pin parsing, and real Pi/Gemini CLI protocols."""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import _fleet_launcher, control_adapter, launcher as daemon_launcher
from recursion_core.daemon.launcher import EngineUnitManager
from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks, profile_route, wrapper_route
from recursion_core.routes.tests.fakes import FakeClock
from recursion_core.routes.tests.test_driver_hooks_fleet import (
    EXPECTED_COMPOSED,
    NOT_POSIX,
    PARENT_ENV,
    _creds,
    _jsonl_ok,
    _opencode_ok,
    _passthrough_profile_guard,
    _passthrough_wrapper_guard,
    _RawLauncher,
    _RawProcess,
    _route_req,
)
from recursion_core.subscription_routes import (
    AntigravityPin,
    WrapperInstall,
    measure_antigravity_pin,
    measure_package_pin,
)


def _wrapper_to_json(pin: WrapperInstall, *, flat: bool = False) -> dict:
    files = [[rel, sha] for rel, sha in pin.pin.package_files]
    if flat:
        return {
            "launcher_path": pin.launcher_path,
            "install_root": pin.install_root,
            "launcher_sha256": pin.pin.launcher_sha256,
            "package_files": files,
        }
    return {
        "launcher_path": pin.launcher_path,
        "install_root": pin.install_root,
        "pin": {"launcher_sha256": pin.pin.launcher_sha256, "package_files": files},
    }


def _agy_to_json(pin: tuple[str, str, str, AntigravityPin], *, nested: bool = False) -> dict:
    version, binary_path, launcher_path, agy = pin
    if nested:
        return {
            "version": version,
            "binary_path": binary_path,
            "launcher_path": launcher_path,
            "pin": {"version": version, "binary_sha256": agy.binary_sha256,
                    "launcher_sha256": agy.launcher_sha256},
        }
    return {
        "version": version,
        "binary_path": binary_path,
        "launcher_path": launcher_path,
        "binary_sha256": agy.binary_sha256,
        "launcher_sha256": agy.launcher_sha256,
    }


class FleetJsonRoutesAndInventoryTests(unittest.TestCase):
    """Pure JSON ``routes.json`` loading, JSON pin wiring, and 10-engine ``route_records`` inventory."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="gv1-p1-"))
        if not NOT_POSIX:
            os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _pkg_pin(self, name: str) -> tuple[pathlib.Path, WrapperInstall]:
        root = self.tmp / f"pkg-{name}"
        root.mkdir()
        script, lib = root / f"{name}.js", root / "lib.js"
        script.write_text("#!/usr/bin/env node\n", encoding="ascii")
        lib.write_text("module.exports = 1;\n", encoding="ascii")
        if not NOT_POSIX:
            os.chmod(root, 0o700)
            os.chmod(script, 0o700)
            os.chmod(lib, 0o600)
        return root, WrapperInstall(str(script), str(root), measure_package_pin(str(script), str(root)))

    def _agy_pin(self) -> tuple[pathlib.Path, tuple[str, str, str, AntigravityPin]]:
        root = self.tmp / "agy-bin"
        root.mkdir()
        bin_file, launch_file = root / "agy", root / "agy-launch"
        bin_file.write_text("agy-bin\n", encoding="ascii")
        launch_file.write_text("agy-launch\n", encoding="ascii")
        if not NOT_POSIX:
            os.chmod(root, 0o700)
            os.chmod(bin_file, 0o700)
            os.chmod(launch_file, 0o700)
        measured = measure_antigravity_pin("1.6.0", str(bin_file), str(launch_file))
        return bin_file, ("1.6.0", str(bin_file), str(launch_file), measured)

    def _full_fleet_json(self) -> tuple[dict, dict]:
        _, pi_pin = self._pkg_pin("pi")
        _, hermes_pin = self._pkg_pin("hermes")
        _, cursor_pin = self._pkg_pin("cursor")
        _, agy_pin = self._agy_pin()
        payload = {
            "routes": {
                "opencode": {
                    "model": "anthropic/claude-sonnet-4", "deadline_s": 30.0,
                    "connection": {"kind": "api_key", "id": "k-ant", "credential_env": "ANTHROPIC_API_KEY"},
                    "home": str(self.tmp / "home-oc"),
                    "profile": {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"},
                },
                "pi": {
                    "model": "anthropic/claude-sonnet-4", "deadline_s": 30.0,
                    "connection": {"kind": "api_key", "id": "k-ant", "credential_env": "ANTHROPIC_API_KEY"},
                    "home": str(self.tmp / "home-pi"),
                    "profile": {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"},
                    "wrapper": _wrapper_to_json(pi_pin, flat=False),
                },
                "hermes": {
                    "model": "anthropic/claude-sonnet-4", "deadline_s": 30.0,
                    "connection": {"kind": "api_key", "id": "k-ant", "credential_env": "ANTHROPIC_API_KEY"},
                    "home": str(self.tmp / "home-hermes"),
                    "profile": {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY",
                                "auth.adopt_external_logins": False},
                    "wrapper": _wrapper_to_json(hermes_pin, flat=True),
                },
                "cursor": {
                    "model": "cursor-1", "deadline_s": 30.0,
                    "connection": {"kind": "subscription", "id": "login-cursor"},
                    "home": str(self.tmp / "home-cursor"),
                    "wrapper": _wrapper_to_json(cursor_pin, flat=False),
                },
                "antigravity": {
                    "model": "agy-1", "deadline_s": 30.0,
                    "connection": {"kind": "subscription", "id": "login-agy"},
                    "home": str(self.tmp / "home-agy"),
                    "antigravity_pin": _agy_to_json(agy_pin, nested=False),
                },
                "grok": {
                    "model": "grok-4", "deadline_s": 30.0,
                    "connection": {"kind": "api_key", "id": "k-xai", "credential_env": "XAI_API_KEY"},
                },
                "gemini_cli": {
                    "model": "gemini-2.5-pro", "deadline_s": 30.0,
                    "connection": {"kind": "api_key", "id": "k-gem", "credential_env": "GEMINI_API_KEY"},
                },
                "devin": {
                    "model": "devin-2", "deadline_s": 30.0,
                    "connection": {"kind": "api_key", "id": "k-dev", "credential_env": "DEVIN_API_KEY"},
                },
            }
        }
        roundtripped = json.loads(json.dumps(payload))
        expected = {"pi": pi_pin, "hermes": hermes_pin, "cursor": cursor_pin, "antigravity": agy_pin}
        return roundtripped, expected

    def test_pure_json_routes_load_build_adapters_verify_pins_and_list_all_ten_engines(self) -> None:
        raw_doc, expected_pins = self._full_fleet_json()
        routes_path = self.tmp / "routes.json"
        routes_path.write_text(json.dumps(raw_doc), encoding="utf-8")
        if not NOT_POSIX:
            os.chmod(routes_path, 0o600)

        composed_hooks = control_hooks.compose()
        bare_hooks = control_hooks.bare()
        with contextlib.ExitStack() as stack:
            if sys.platform != "linux":
                stack.enter_context(mock.patch.object(control_adapter, "require_launcher_platform", lambda: None))
            if NOT_POSIX:
                stack.enter_context(mock.patch.object(control_adapter, "owner_only_file", lambda _info: True))
            with self.assertRaises(control_adapter.RoutesUnreadable):
                control_adapter.load_routes(routes_path)
            with self.assertRaises(control_adapter.RoutesUnreadable):
                control_adapter.load_routes(routes_path, wired_engines=bare_hooks.engines.names())
            loaded = control_adapter.load_routes(routes_path, wired_engines=composed_hooks.engines.names())

        self.assertEqual(set(loaded), set(driver_hooks.FLEET_ENGINES))
        for engine, entry in loaded.items():
            # RouteStarter JSON-round-trips entry['route']; verify it stays pure JSON.
            self.assertEqual(json.loads(json.dumps(entry["route"]))["engine"], engine)

        clock = FakeClock()
        launchers: dict[str, _RawLauncher] = {}

        def make_launcher(engine: str) -> _RawLauncher:
            ln = _RawLauncher([_jsonl_ok(f"{engine}-json-ok")], clock)
            launchers[engine] = ln
            return ln

        adapters = control_adapter.build_engine_adapters(
            composed_hooks, loaded, make_launcher, clock, _creds, PARENT_ENV
        )
        self.assertEqual(tuple(adapters), EXPECTED_COMPOSED)
        self.assertEqual(adapters["pi"]._wrapper, expected_pins["pi"])
        self.assertEqual(adapters["hermes"]._wrapper, expected_pins["hermes"])
        self.assertIsInstance(adapters["cursor"], wrapper_route.WrapperRouteAdapter)
        self.assertEqual(adapters["cursor"]._pin, expected_pins["cursor"])
        self.assertIsInstance(adapters["antigravity"], wrapper_route.WrapperRouteAdapter)
        self.assertEqual(adapters["antigravity"]._pin, expected_pins["antigravity"])

        service = RouteService(adapters, ConnectionBreaker(clock), clock)
        for engine in ("pi", "hermes"):
            req = {"contract": c.CONTRACT_VERSION, "request_id": f"r-{engine}", "tenant": "t1",
                   "prompt": "hi", "deadline_s": 30.0, "route": json.loads(json.dumps(loaded[engine]["route"]))}
            with mock.patch.object(profile_route, "guard_then_spawn", side_effect=_passthrough_profile_guard):
                res = service.handle(req)
            self.assertEqual((res["status"], res["text"]), ("ok", f"{engine}-json-ok"), res)
        for engine, guard_name in (("cursor", "guard_cursor_then_spawn"),
                                   ("antigravity", "guard_antigravity_then_spawn")):
            req = {"contract": c.CONTRACT_VERSION, "request_id": f"r-{engine}", "tenant": "t1",
                   "prompt": "hi", "deadline_s": 30.0, "route": json.loads(json.dumps(loaded[engine]["route"]))}
            with mock.patch.object(wrapper_route, guard_name, side_effect=_passthrough_wrapper_guard):
                res = service.handle(req)
            self.assertEqual((res["status"], res["text"]), ("ok", f"{engine}-json-ok"), res)

        control = control_adapter.DaemonControl(
            None, None, None, None, self.tmp, routes=loaded, wired_engines=composed_hooks.engines.names()
        )
        listed_engines = [row["engine"] for row in control.route_records() if row["class"] == "engine"]
        self.assertEqual(tuple(listed_engines), EXPECTED_COMPOSED)
        route_list_ans = control.call("route.list")
        self.assertEqual(tuple(r["engine"] for r in route_list_ans["routes"] if r["class"] == "engine"),
                         EXPECTED_COMPOSED)
        status, gui_body = control.gui_transport("GET", "/v1/routes", None)
        self.assertEqual(status, 200)
        self.assertNotIn(str(self.tmp), gui_body.decode("utf-8"))

        # Compatibility: when only claude_code is configured, default route_records keeps seeded pair,
        # while explicit wired_engines=hooks.engines.names() enumerates all 10 engines.
        seeded_only = control_adapter.DaemonControl(
            None, None, None, None, self.tmp,
            routes={"claude_code": {"route": {"engine": "claude_code", "model": "m",
                                              "connection": {"kind": "subscription", "id": "s"}},
                                    "deadline_s": 30.0, "binary": None}},
            wired_engines=composed_hooks.engines.names(),
        )
        self.assertEqual([r["id"] for r in seeded_only.route_records()],
                         ["engine:claude_code", "engine:codex", "surface:cli"])
        all_ten = [r["engine"] for r in seeded_only.route_records(wired_engines=composed_hooks.engines.names())
                   if r["class"] == "engine"]
        self.assertEqual(tuple(all_ten), EXPECTED_COMPOSED)

        bare_control = control_adapter.DaemonControl(None, None, None, None, self.tmp, routes=loaded)
        self.assertEqual([r["engine"] for r in bare_control.route_records() if r["class"] == "engine"],
                         list(control_adapter.WIRED_ENGINES))

    def test_compose_control_passes_hooks_engines_to_load_routes_and_daemon_control(self) -> None:
        raw_doc, expected_pins = self._full_fleet_json()
        cfg_root = self.tmp / "xdg-cfg"
        routes_path = cfg_root / "recursion" / control_adapter.ROUTES_FILE
        routes_path.parent.mkdir(parents=True)
        routes_path.write_text(json.dumps(raw_doc), encoding="utf-8")
        if not NOT_POSIX:
            os.chmod(routes_path, 0o600)
        state_dir = self.tmp / "state"
        state_dir.mkdir()

        fake_daemon = mock.Mock()
        fake_daemon.manager = mock.Mock(spec=EngineUnitManager)
        fake_daemon.registry.control_all.return_value = []
        fake_server = mock.Mock()
        fake_door = mock.Mock()
        fake_plugins = mock.Mock(registries=[])
        fake_plugins.route_records.return_value = []
        env = {"XDG_CONFIG_HOME": str(cfg_root), "XDG_RUNTIME_DIR": str(self.tmp / "rt"), "PATH": "/usr/bin"}

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(control_adapter, "require_launcher_platform", lambda: None))
            stack.enter_context(mock.patch.object(daemon_launcher, "require_launcher_platform", lambda: None))
            stack.enter_context(mock.patch.object(control_adapter, "owner_only_file", lambda _i: True))
            stack.enter_context(mock.patch.object(control_adapter, "_installed_profile_store_refusal",
                                                  lambda _s, _e: None))
            stack.enter_context(mock.patch.object(control_adapter, "open_breaker_store",
                                                  lambda _s, **_k: (mock.Mock(), False)))
            stack.enter_context(mock.patch.object(control_adapter, "PluginHost", lambda *_a, **_k: fake_plugins))
            stack.enter_context(mock.patch.object(control_adapter, "ProductionLauncher",
                                                  lambda engine, *_a: mock.Mock(engine=engine)))
            stack.enter_context(mock.patch.object(control_adapter, "GuardedProductionLauncher",
                                                  lambda engine, *_a: mock.Mock(engine=engine)))
            stack.enter_context(mock.patch.object(control_adapter, "socket_directory", lambda _e: self.tmp / "rt"))
            stack.enter_context(mock.patch.object(control_adapter, "DeviceDoor", lambda *_a, **_k: fake_door))
            stack.enter_context(mock.patch.object(control_adapter, "control_server", lambda *_a, **_k: fake_server))
            loaded_cfg = {k: v.default for k, v in control_adapter.settings_file.DECLARED.items()}
            with contextlib.closing(control_adapter.compose_control(
                fake_daemon, state_dir, environ=env, loaded_settings=loaded_cfg,
            )) as composed:
                rows = [r["engine"] for r in composed.control.route_records() if r["class"] == "engine"]
                self.assertEqual(tuple(rows), EXPECTED_COMPOSED)
                svc_adapters = composed.control.starter._service._adapters
                self.assertEqual(svc_adapters["pi"]._wrapper, expected_pins["pi"])
                self.assertEqual(svc_adapters["hermes"]._wrapper, expected_pins["hermes"])
                self.assertEqual(svc_adapters["cursor"]._pin, expected_pins["cursor"])
                self.assertEqual(svc_adapters["antigravity"]._pin, expected_pins["antigravity"])

            # Bare hooks reject fleet routes.json and keep only seeded WIRED_ENGINES.
            with self.assertLogs(control_adapter.log, "ERROR"):
                bare_comp = control_adapter.compose_control(
                    fake_daemon, state_dir, environ=env, loaded_settings=loaded_cfg, hooks=control_hooks.bare(),
                )
            with contextlib.closing(bare_comp):
                bare_rows = [r["engine"] for r in bare_comp.control.route_records() if r["class"] == "engine"]
                self.assertEqual(tuple(bare_rows), control_adapter.WIRED_ENGINES)

    def test_pin_parsers_accept_valid_and_fail_safely_on_malformed_json_pins(self) -> None:
        _, pkg = self._pkg_pin("cursor")
        _, agy = self._agy_pin()
        self.assertEqual(driver_hooks.parse_wrapper_pin(_wrapper_to_json(pkg, flat=False)), pkg)
        self.assertEqual(driver_hooks.parse_wrapper_pin(_wrapper_to_json(pkg, flat=True)), pkg)
        self.assertEqual(driver_hooks.parse_antigravity_pin(_agy_to_json(agy, nested=False)), agy)
        self.assertEqual(driver_hooks.parse_antigravity_pin(_agy_to_json(agy, nested=True)), agy)

        bad_wrappers = [
            None, "string", [], 123, {},
            {**_wrapper_to_json(pkg), "extra": 1},
            {**_wrapper_to_json(pkg), "install_root": "relative/root"},
            {**_wrapper_to_json(pkg, flat=True), "launcher_sha256": "Z" * 64},
            {**_wrapper_to_json(pkg, flat=True), "launcher_sha256": "A" * 64},
            {**_wrapper_to_json(pkg, flat=True), "package_files": []},
            {**_wrapper_to_json(pkg, flat=True), "package_files": [["../escape.js", "a" * 64]]},
            {**_wrapper_to_json(pkg, flat=True), "package_files": [["a.js", "a" * 64], ["a.js", "b" * 64]]},
        ]
        for bad in bad_wrappers:
            with self.subTest(bad_wrapper=repr(bad)[:48]), self.assertRaises(ValueError):
                driver_hooks.parse_wrapper_pin(bad)

        bad_agys = [
            None, "string", {},
            {**_agy_to_json(agy), "extra": 1},
            {**_agy_to_json(agy), "version": " \n "},
            {**_agy_to_json(agy), "binary_path": "relative/agy"},
            {**_agy_to_json(agy), "binary_sha256": "deadbeef"},
            {**_agy_to_json(agy, nested=True), "pin": {"version": "9.9.9", "binary_sha256": "a" * 64,
                                                       "launcher_sha256": "b" * 64}},
        ]
        for bad in bad_agys:
            with self.subTest(bad_agy=repr(bad)[:48]), self.assertRaises(ValueError):
                driver_hooks.parse_antigravity_pin(bad)

        # Malformed pins in routes.json refuse their own engine without crashing other engines.
        clock = FakeClock()
        ln = _RawLauncher([_jsonl_ok("grok-still-runs")], clock)
        bad_routes = {
            "pi": {"route": {"wrapper": {"bad": True}}},
            "hermes": {"route": {"wrapper": "not-a-dict"}},
            "cursor": {"route": {"wrapper": {"bad": True}}},
            "antigravity": {"route": {"antigravity_pin": {"bad": True}}},
        }
        adapters = control_adapter.build_engine_adapters(
            control_hooks.compose(), bad_routes, lambda _e: ln, clock, _creds, PARENT_ENV
        )
        svc = RouteService(adapters, ConnectionBreaker(clock), clock)
        for engine in ("pi", "hermes"):
            profile = {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"}
            if engine == "hermes":
                profile["auth.adopt_external_logins"] = False
            ans = svc.handle(_route_req(engine, "anthropic/m", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                                        home=str(self.tmp / engine), profile=profile))
            self.assertEqual((ans["code"], ans["detail"]), (c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_malformed"))
        for engine in ("cursor", "antigravity"):
            ans = svc.handle(_route_req(engine, "m", kind="subscription", conn_id="login-1",
                                        home=str(self.tmp / engine)))
            self.assertEqual((ans["code"], ans["detail"]), (c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_malformed"))
        self.assertEqual(ln.calls, [])
        grok_ok = svc.handle(_route_req("grok", "grok-4", conn_id="k-xai", credential_env="XAI_API_KEY"))
        self.assertEqual((grok_ok["status"], grok_ok["text"]), ("ok", "grok-still-runs"))

        # Request-time JSON pins also parse and run cleanly through proxy/profile adapters.
        ln2 = _RawLauncher([_jsonl_ok("req-cursor"), _jsonl_ok("req-agy"), _jsonl_ok("req-pi")], clock)
        bare_fleet = control_adapter.build_engine_adapters(
            control_hooks.compose(), {}, lambda _e: ln2, clock, _creds, PARENT_ENV
        )
        svc2 = RouteService(bare_fleet, ConnectionBreaker(clock), clock)
        with mock.patch.object(wrapper_route, "guard_cursor_then_spawn", side_effect=_passthrough_wrapper_guard):
            rc = svc2.handle(_route_req("cursor", "m1", kind="subscription", conn_id="l1",
                                        home=str(self.tmp / "c"), wrapper=_wrapper_to_json(pkg)))
        with mock.patch.object(wrapper_route, "guard_antigravity_then_spawn", side_effect=_passthrough_wrapper_guard):
            ra = svc2.handle(_route_req("antigravity", "m1", kind="subscription", conn_id="l2",
                                        home=str(self.tmp / "a"), antigravity_pin=_agy_to_json(agy, nested=True)))
        with mock.patch.object(profile_route, "guard_then_spawn", side_effect=_passthrough_profile_guard):
            rp = svc2.handle(_route_req("pi", "anthropic/m", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                                        home=str(self.tmp / "p"), wrapper=_wrapper_to_json(pkg, flat=True),
                                        profile={"provider": "anthropic", "auth": "api_key",
                                                 "credential_env": "ANTHROPIC_API_KEY"}))
        self.assertEqual((rc["text"], ra["text"], rp["text"]), ("req-cursor", "req-agy", "req-pi"))


class ExtendedProtocolTests(unittest.TestCase):
    """Multi-turn Pi, Gemini complete/error/limit, and ``item.completed`` JSONL protocol coverage."""

    def test_pi_turn_end_multi_turn_truncated_eof_and_error_stop_reason(self) -> None:
        clock = FakeClock()
        multi_turn = [
            {"type": "message_start", "message": {"role": "assistant", "content": []}},
            {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "delta": "Step 1. "}},
            {"type": "message_end", "message": {
                "role": "assistant", "content": [{"type": "text", "text": "Step 1. "}],
                "usage": {"input": 10, "output": 4}, "stopReason": "stop",
            }},
            # Empty toolResults turn_end is non-terminal: Pi may run a follow-up turn before agent_end.
            {"type": "turn_end", "message": {"role": "assistant"}, "toolResults": []},
            {"type": "message_start", "message": {"role": "assistant", "content": []}},
            {"type": "message_end", "message": {
                "role": "assistant", "content": [{"type": "text", "text": "Step 2."}],
                "usage": {"input": 20, "output": 6}, "stopReason": "stop",
            }},
            {"type": "turn_end", "message": {"role": "assistant"}, "toolResults": []},
            {"type": "agent_end", "messages": []},
        ]
        truncated_after_turn_end = [
            {"type": "message_start", "message": {"role": "assistant", "content": []}},
            {"type": "message_end", "message": {
                "role": "assistant", "content": [{"type": "text", "text": "Partial"}],
                "usage": {"input": 8, "output": 2}, "stopReason": "stop",
            }},
            {"type": "turn_end", "message": {"role": "assistant"}, "toolResults": []},
        ]
        pi_err = [
            {"type": "message_end", "message": {
                "role": "assistant", "content": [], "stopReason": "error",
                "error": "rate_limit", "status": 429, "retry_after_s": 45,
            }},
            {"type": "agent_end", "messages": []},
        ]
        ln = _RawLauncher([multi_turn, truncated_after_turn_end, pi_err], clock)
        ad = driver_hooks.pi_factory(ln, clock, _creds, PARENT_ENV, operator_home="/home/op", wall_clock=clock)
        svc = RouteService({"pi": ad}, ConnectionBreaker(clock), clock)
        req = _route_req("pi", "anthropic/m", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                         home="/tmp/pi-h",
                         profile={"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"})
        with mock.patch.object(profile_route, "guard_then_spawn", side_effect=_passthrough_profile_guard):
            r1 = svc.handle(req)
            r_trunc = svc.handle({**req, "request_id": "r-trunc"})
            r2 = svc.handle({**req, "request_id": "r2"})
        self.assertEqual((r1["status"], r1["text"]), ("ok", "Step 1. Step 2."))
        self.assertEqual((r_trunc["status"], r_trunc["code"]), ("error", c.ENGINE_EXITED))
        self.assertEqual((r2["code"], r2["breaker_effect"], r2["limit"]["reset_at"]),
                         (c.PLAN_LIMIT, "opened", clock() + 45.0))

    def test_gemini_complete_message_thoughts_stats_limit_and_item_completed(self) -> None:
        clock = FakeClock()
        gem_complete = [
            {"type": "init", "session_id": "s1"},
            {"type": "message", "role": "user", "content": "USER-PROMPT-IGNORED"},
            {"type": "message", "role": "assistant", "content": "Complete answer"},
            {"type": "result", "status": "success",
             "stats": {"input_tokens": 50, "output_tokens": 20, "thoughts": 8, "cached": 4}},
        ]
        gem_limit = [
            {"type": "result", "status": "error",
             "error": {"type": "rate_limit", "status": 429, "retry_after_s": 90}},
        ]
        ln_g = _RawLauncher([gem_complete, gem_limit], clock)
        svc_g = RouteService({"gemini_cli": driver_hooks.gemini_cli_factory(ln_g, clock, _creds, PARENT_ENV,
                                                                            wall_clock=clock)},
                             ConnectionBreaker(clock), clock)
        req_g = _route_req("gemini_cli", "gemini-2.5-pro", conn_id="k-gem", credential_env="GEMINI_API_KEY")
        ok = svc_g.handle(req_g)
        self.assertEqual((ok["status"], ok["text"]), ("ok", "Complete answer"))
        span = next(ev for ev in ok["events"] if ev["kind"] == "usage")["data"]["spans"]["session_total"]
        self.assertEqual((span["input_tokens"]["value"], span["output_tokens"]["value"],
                          span["reasoning_tokens"]["value"], span["cache_read_tokens"]["value"]),
                         (50, 28, 8, 4))
        lim = svc_g.handle({**req_g, "request_id": "r-lim"})
        self.assertEqual((lim["code"], lim["breaker_effect"], lim["limit"]["reset_at"]),
                         (c.PLAN_LIMIT, "opened", clock() + 90.0))

        item_script = [
            {"type": "item.completed", "item": {"type": "agent_message", "text": "Devin item reply"}},
            {"type": "turn.completed", "usage": {"input_tokens": 30, "output_tokens": 11}},
        ]
        ln_d = _RawLauncher([item_script], clock)
        svc_d = RouteService({"devin": driver_hooks.devin_factory(ln_d, clock, _creds, PARENT_ENV, wall_clock=clock)},
                             ConnectionBreaker(clock), clock)
        res_d = svc_d.handle(_route_req("devin", "devin-2", conn_id="k-dev", credential_env="DEVIN_API_KEY"))
        self.assertEqual((res_d["status"], res_d["text"]), ("ok", "Devin item reply"))

    def test_opencode_never_fabricates_exit_zero_and_honors_real_exit_status(self) -> None:
        clock = FakeClock()
        profile = {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"}
        req = _route_req("opencode", "anthropic/claude-sonnet-4", conn_id="k-ant",
                         credential_env="ANTHROPIC_API_KEY", profile=profile, home="/tmp/oc-exit")

        class _NoneExitProcess(_RawProcess):
            @property
            def exit_code(self):
                return None

        def _run_with(launcher_fn):
            ad = driver_hooks.opencode_factory(launcher_fn, clock, _creds, PARENT_ENV,
                                               operator_home="/home/op", wall_clock=clock)
            svc = RouteService({"opencode": ad}, ConnectionBreaker(clock), clock)
            with mock.patch.object(profile_route, "guard_then_spawn", side_effect=_passthrough_profile_guard):
                return svc.handle(req)

        # (1) Process with exit_code=None after step_finish -> ENGINE_EXITED, never ok.
        res_none = _run_with(lambda _a, **_k: _NoneExitProcess(_opencode_ok("partial"), clock))
        self.assertEqual((res_none["status"], res_none["code"], res_none["detail"]),
                         ("error", c.ENGINE_EXITED, "no exit status"))

        # (2) Process lacking exit_code attribute after step_finish -> ENGINE_EXITED, never ok.
        res_missing = _run_with(_RawLauncher([_opencode_ok("partial")], clock))
        self.assertEqual((res_missing["status"], res_missing["code"], res_missing["detail"]),
                         ("error", c.ENGINE_EXITED, "no exit status"))

        # (3) Process reporting non-zero exit_code=1 after step_finish -> ENGINE_EXITED.
        res_err = _run_with(_RawLauncher([_opencode_ok("partial")], clock, exit_code=1))
        self.assertEqual((res_err["status"], res_err["code"]), ("error", c.ENGINE_EXITED))

        # (4) Process reporting signal exit_code=-9 after step_finish -> ENGINE_EXITED.
        res_sig = _run_with(_RawLauncher([_opencode_ok("partial")], clock, exit_code=-9))
        self.assertEqual((res_sig["status"], res_sig["code"]), ("error", c.ENGINE_EXITED))

        # (5) Process reporting genuine exit_code=0 after step_finish -> ok.
        res_ok = _run_with(_RawLauncher([_opencode_ok("clean-oc")], clock, exit_code=0))
        self.assertEqual((res_ok["status"], res_ok["code"], res_ok["text"]), ("ok", None, "clean-oc"))

    def test_unit_exit_code_parsing_and_end_record_lookup(self) -> None:
        parse = _fleet_launcher.exit_code_from_end_record
        self.assertEqual(parse({"exit": "0", "unit_result": "success", "memory_kills": 0}), 0)
        self.assertEqual(parse({"exit": "1", "unit_result": "exit-code", "memory_kills": 0}), 1)
        self.assertEqual(parse({"exit": "signal 9", "unit_result": "signal"}), -9)
        self.assertEqual(parse({"exit": "signal 11, core dumped", "unit_result": "core-dump"}), -11)
        self.assertIsNone(parse({"exit": None, "unit_result": "success"}))
        self.assertIsNone(parse({"exit": "0", "unit_result": "oom-kill", "memory_kills": 1}))
        self.assertIsNone(parse({"exit": "0", "unit_result": "success", "memory_kills": 2}))

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="gv1-exit-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "end.json").write_text(json.dumps({"exit": "0", "unit_result": "success"}), encoding="utf-8")
        self.assertEqual(_fleet_launcher.read_unit_exit_code(mock.Mock(), "run-1", tmp), 0)

        empty_dir = tmp / "no-end"
        empty_dir.mkdir()
        daemon_with_mgr = mock.Mock()
        daemon_with_mgr.manager.read_end.return_value = {"exit": "2", "unit_result": "exit-code"}
        self.assertEqual(_fleet_launcher.read_unit_exit_code(daemon_with_mgr, "run-2", empty_dir), 2)
        daemon_no_mgr = mock.Mock(manager=object())
        self.assertIsNone(_fleet_launcher.read_unit_exit_code(daemon_no_mgr, "run-3", empty_dir))

    def test_unhashable_engine_values_return_engine_unknown_never_type_error(self) -> None:
        clock = FakeClock()
        composed_hooks = control_hooks.compose()
        service = RouteService(
            {
                name: factory(
                    _RawLauncher([_jsonl_ok("ok")], clock),
                    clock,
                    _creds,
                    PARENT_ENV,
                )
                for name, factory in composed_hooks.engines.items()
                if name == "claude_code"
            },
            ConnectionBreaker(clock),
            clock,
        )
        for bad_engine in (["codex"], {"name": "codex"}, 123, None):
            req = {
                "contract": c.CONTRACT_VERSION,
                "request_id": "req-bad-primary",
                "tenant": "t1",
                "prompt": "hi",
                "deadline_s": 5.0,
                "route": {
                    "engine": bad_engine,
                    "model": "m",
                    "connection": {"kind": "subscription", "id": "sub-1"},
                },
            }
            out = service.handle(req)
            self.assertEqual((out["status"], out["code"]), ("error", c.ENGINE_UNKNOWN))

            fallback_req = {
                "contract": c.CONTRACT_VERSION,
                "request_id": "req-bad-fallback",
                "tenant": "t1",
                "prompt": "hi",
                "deadline_s": 5.0,
                "route": {
                    "engine": "claude_code",
                    "model": "m",
                    "connection": {"kind": "subscription", "id": "sub-1"},
                    "limits": {
                        "on_limit": "fallback",
                        "fallback": [
                            {
                                "engine": bad_engine,
                                "model": "m2",
                                "connection": {"kind": "subscription", "id": "sub-2"},
                            }
                        ],
                    },
                },
            }
            out_fb = service.handle(fallback_req)
            self.assertEqual((out_fb["status"], out_fb["code"]), ("error", c.ENGINE_UNKNOWN))


if __name__ == "__main__":
    unittest.main()
