"""End-to-end multi-CLI engine fleet tests for ``routes.driver_hooks`` and live ``EngineTable`` wiring."""

from __future__ import annotations

import builtins
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import control_adapter, launcher as daemon_launcher
from recursion_core.routes import ClaudeCodeAdapter, CodexAdapter, ConnectionBreaker, RouteService
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks, engines, profile_route, wrapper_route
from recursion_core.routes.launch import OutputLimit
from recursion_core.routes.tests.fakes import HANG, FakeClock, FakeProcess
from recursion_core.subscription_routes import (
    AntigravityPin,
    WrapperInstall,
    measure_antigravity_pin,
    measure_package_pin,
)

NOT_POSIX = os.name == "nt" or not hasattr(os, "geteuid")
EXPECTED_COMPOSED = (
    "claude_code", "codex", "opencode", "grok", "antigravity",
    "cursor", "gemini_cli", "pi", "hermes", "devin",
)
PARENT_ENV = {
    "PATH": "/usr/bin:/bin", "HOME": "/home/operator", "LANG": "C.UTF-8",
    "XAI_API_KEY": "parent-xai", "GROK_HOME": "/home/operator/.grok",
    "GEMINI_API_KEY": "parent-gemini", "GOOGLE_API_KEY": "parent-google",
    "GEMINI_CLI_HOME": "/home/operator/.gemini", "DEVIN_API_KEY": "parent-devin",
    "DEVIN_HOME": "/home/operator/.devin", "ANTHROPIC_API_KEY": "parent-anthropic",
    "CLAUDE_CODE_OAUTH_TOKEN": "parent-claude-oauth", "OPENAI_API_KEY": "parent-openai",
}
CUSTODY = {
    ("k-xai", "XAI_API_KEY"): "custody-xai-key",
    ("k-gem", "GEMINI_API_KEY"): "custody-gemini-key",
    ("k-dev", "DEVIN_API_KEY"): "custody-devin-key",
    ("k-ant", "ANTHROPIC_API_KEY"): "custody-anthropic-key",
    ("k-oai", "OPENAI_API_KEY"): "custody-openai-key",
}


def _creds(conn_id: str, env_name: str) -> str:
    return CUSTODY[(conn_id, env_name)]


def _passthrough_profile_guard(launcher_fn, argv, engine, profile, env, **_kw):
    return mock.Mock(engine=engine), launcher_fn(list(argv), env=dict(env), shell=False)


def _passthrough_wrapper_guard(launcher_fn, argv, env, **_kw):
    return mock.Mock(), launcher_fn(list(argv), env=dict(env), shell=False)


class _RawProcess(FakeProcess):
    """Stand-in process accepting plain-text or JSON stdin lines and optional exit_code / output_limit."""

    def __init__(self, script, clock: FakeClock | None = None, *, exit_code: int | None = None,
                 limit_after: OutputLimit | None = None) -> None:
        super().__init__(script, clock)
        self.raw_sent: list[str] = []
        self._has_exit, self._exit_code, self._limit_after = exit_code is not None, exit_code, limit_after

    def send(self, line: str) -> None:
        assert not self.stdin_closed, "send after stdin ended"
        self.raw_sent.append(line)
        try:
            self.sent.append(json.loads(line))
        except ValueError:
            pass

    def output_limit(self) -> OutputLimit | None:
        return self._limit_after

    @property
    def exit_code(self):
        if not self._has_exit:
            raise AttributeError("exit_code")
        return self._exit_code


class _RawLauncher:
    """Fake launcher recording spawns and yielding ``_RawProcess`` stand-ins."""

    def __init__(self, scripts, clock: FakeClock | None = None, *, exit_code: int | None = None,
                 limit_after: OutputLimit | None = None) -> None:
        self._scripts = list(scripts) if not callable(scripts) else scripts
        self._clock, self._exit_code, self._limit_after = clock, exit_code, limit_after
        self.calls: list[dict] = []
        self.processes: list[_RawProcess] = []

    def __call__(self, argv, **kwargs) -> _RawProcess:
        assert isinstance(argv, list) and all(isinstance(part, str) for part in argv)
        self.calls.append({"argv": list(argv), "env": dict(kwargs["env"]), "kwargs": dict(kwargs)})
        script = self._scripts(argv, kwargs["env"]) if callable(self._scripts) else self._scripts.pop(0)
        proc = _RawProcess(script, self._clock, exit_code=self._exit_code, limit_after=self._limit_after)
        self.processes.append(proc)
        return proc


def _route_req(engine: str, model: str = "provider/m1", *, kind: str = "api_key", conn_id: str = "k-xai",
               credential_env: str | None = None, rid: str = "r1", prompt: str = "hello",
               deadline_s: float = 30.0, **route_extra) -> dict:
    conn: dict[str, object] = {"kind": kind, "id": conn_id}
    if credential_env is not None:
        conn["credential_env"] = credential_env
    return {
        "contract": c.CONTRACT_VERSION, "request_id": rid, "tenant": "t1",
        "prompt": prompt, "deadline_s": deadline_s,
        "route": {"engine": engine, "model": model, "connection": conn, **route_extra},
    }


def _jsonl_ok(text: str = "done", *, inp: int = 12, out: int = 8) -> list[dict]:
    return [
        {"type": "delta", "text": text},
        {"type": "usage", "usage": {"input_tokens": inp, "output_tokens": out, "cost_usd": 0.002}},
        {"type": "result", "status": "ok"},
    ]


def _opencode_ok(text: str = "oc-answer", *, inp: int = 40, out: int = 15, cost: float = 0.005) -> list[dict]:
    return [
        {"type": "step_start", "timestamp": 1, "sessionID": "ses_1", "part": {"type": "step-start"}},
        {"type": "text", "timestamp": 2, "sessionID": "ses_1", "part": {"type": "text", "text": text}},
        {"type": "step_finish", "timestamp": 3, "sessionID": "ses_1", "part": {
            "type": "step-finish", "cost": cost,
            "tokens": {"input": inp, "output": out, "reasoning": 0, "cache": {"read": 0, "write": 0}},
        }},
    ]


class CompositionAndSeamTests(unittest.TestCase):
    def test_compose_registers_full_fleet_while_bare_stays_seeded(self) -> None:
        self.assertEqual(control_hooks.bare().engines.names(), engines.SEEDED)
        raw = control_hooks.Hooks()
        raw.freeze()
        self.assertEqual(raw.engines.names(), engines.SEEDED)
        composed = control_hooks.compose()
        self.assertEqual(composed.engines.names(), EXPECTED_COMPOSED)
        self.assertEqual(composed.engines.names()[:2], engines.SEEDED)
        self.assertEqual(len(engines.CATALOGUE), 10)
        self.assertEqual(engines.FLEET_EXTENSIONS, ("devin",))

    def test_register_opens_nothing_and_refuses_bad_hooks(self) -> None:
        opened: list[object] = []
        real_open = builtins.open

        def guard(path, *a, **k):
            opened.append(path)
            return real_open(path, *a, **k)

        hooks = control_hooks.Hooks()
        with mock.patch.object(builtins, "open", guard):
            driver_hooks.register(hooks)
        self.assertEqual(opened, [])
        self.assertEqual(hooks.engines.names(), EXPECTED_COMPOSED)
        for bad in (None, object()):
            with self.subTest(bad=type(bad).__name__), self.assertRaises(TypeError):
                driver_hooks.register(bad)

    def test_control_adapter_wires_hooks_engines_items_in_order(self) -> None:
        clock = FakeClock()
        seen_launchers: list[str] = []

        def make_launcher(engine: str):
            seen_launchers.append(engine)
            return _RawLauncher([], clock)

        routes = {"grok": {"binary": "/opt/bin/grok"}, "devin": {"binary": "/opt/bin/devin"}}
        adapters = control_adapter.build_engine_adapters(
            control_hooks.compose(), routes, make_launcher, clock, _creds, PARENT_ENV
        )
        self.assertEqual((tuple(adapters), tuple(seen_launchers)), (EXPECTED_COMPOSED, EXPECTED_COMPOSED))
        self.assertIsInstance(adapters["claude_code"], ClaudeCodeAdapter)
        self.assertIsInstance(adapters["codex"], CodexAdapter)
        for name in ("opencode", "pi", "hermes"):
            self.assertIsInstance(adapters[name], profile_route.ProfileRouteAdapter)
        self.assertEqual((adapters["grok"]._binary, adapters["devin"]._binary), ("/opt/bin/grok", "/opt/bin/devin"))
        bare_adapters = control_adapter.build_engine_adapters(
            control_hooks.bare(), {}, lambda _e: _RawLauncher([], clock), clock, _creds, PARENT_ENV
        )
        self.assertEqual(tuple(bare_adapters), engines.SEEDED)

    def test_production_launcher_widens_via_profile_for_without_changing_engine_profiles(self) -> None:
        with mock.patch.object(daemon_launcher, "require_launcher_platform", lambda: None):
            for allowed in ("claude_code", "codex", "grok", "gemini_cli"):
                obj = daemon_launcher.ProductionLauncher(allowed, mock.Mock(), mock.Mock(), "/tmp/state")
                self.assertEqual(obj.engine, allowed)
            for guarded in ("pi", "hermes", "opencode", "cursor", "antigravity", "devin", "unknown"):
                with self.subTest(refused=guarded), self.assertRaises(ValueError):
                    daemon_launcher.ProductionLauncher(guarded, mock.Mock(), mock.Mock(), "/tmp/state")
            for guarded in ("opencode", "pi", "hermes", "cursor", "antigravity", "devin"):
                obj = daemon_launcher.GuardedProductionLauncher(guarded, mock.Mock(), mock.Mock(), "/tmp/state")
                self.assertEqual(obj.engine, guarded)
            with self.assertRaises(ValueError):
                daemon_launcher.GuardedProductionLauncher("../escape", mock.Mock(), mock.Mock(), "/tmp/state")


class DirectCliFleetE2ETests(unittest.TestCase):
    """End-to-end stand-in execution for ``grok``, ``gemini_cli``, and ``devin`` via ``compose()``."""

    CASES = (
        ("grok", "grok-4", "k-xai", "XAI_API_KEY", "custody-xai-key", ("GROK_HOME", "ANTHROPIC_API_KEY")),
        ("gemini_cli", "gemini-2.5-pro", "k-gem", "GEMINI_API_KEY", "custody-gemini-key",
         ("GOOGLE_API_KEY", "GEMINI_CLI_HOME", "ANTHROPIC_API_KEY")),
        ("devin", "devin-2", "k-dev", "DEVIN_API_KEY", "custody-devin-key",
         ("DEVIN_HOME", "ANTHROPIC_API_KEY", "OPENAI_API_KEY")),
    )

    def _service(self, scripts, *, limit_after: OutputLimit | None = None, exit_code: int | None = 0):
        clock = FakeClock()
        launcher = _RawLauncher(scripts, clock, exit_code=exit_code, limit_after=limit_after)
        adapters = control_adapter.build_engine_adapters(
            control_hooks.compose(), {}, lambda _e: launcher, clock, _creds, PARENT_ENV
        )
        breaker = ConnectionBreaker(clock)
        return clock, launcher, breaker, RouteService(adapters, breaker, clock)

    def test_grok_gemini_devin_e2e_output_usage_and_env_scrubbing(self) -> None:
        for engine, model, conn_id, key_env, secret, scrubbed in self.CASES:
            with self.subTest(engine=engine):
                _, launcher, _, service = self._service([_jsonl_ok(f"{engine}-ok")])
                req = _route_req(engine, model, conn_id=conn_id, credential_env=key_env, prompt="secret-body")
                res = service.handle(req)
                self.assertEqual((res["status"], res["code"], res["text"]), ("ok", None, f"{engine}-ok"), res)
                self.assertNotIn("secret-body", " ".join(launcher.calls[0]["argv"]))
                self.assertIn(model, launcher.calls[0]["argv"])
                self.assertEqual(launcher.processes[0].sent[0]["prompt"], "secret-body")
                self.assertTrue(launcher.processes[0].stdin_closed)
                env = launcher.calls[0]["env"]
                self.assertEqual(env[key_env], secret)
                for forbidden in scrubbed:
                    self.assertNotIn(forbidden, env)
                usage = [ev for ev in res["events"] if ev["kind"] == "usage"]
                self.assertEqual(usage[0]["data"]["spans"]["turn"]["input_tokens"]["value"], 12)

    def test_typed_rate_limit_auth_short_fault_deadline_protocol_and_output_limit(self) -> None:
        for engine, model, conn_id, key_env, _, _ in self.CASES:
            with self.subTest(engine=engine):
                limit_script = [
                    {"type": "rate_limit", "status": "rejected", "scope": "connection", "retry_after_s": 120},
                    {"type": "result", "status": "error", "error": "rate_limit"},
                ]
                clock, ln1, _, svc1 = self._service([limit_script])
                req = _route_req(engine, model, conn_id=conn_id, credential_env=key_env)
                res = svc1.handle(req)
                self.assertEqual((res["code"], res["breaker_effect"]), (c.PLAN_LIMIT, "opened"))
                self.assertEqual(res["limit"]["reset_at"], clock() + 120.0)
                self.assertEqual(svc1.handle({**req, "request_id": "r2"})["code"], c.BREAKER_OPEN)
                self.assertEqual(len(ln1.calls), 1)

                fake_limit = json.dumps({"type": "rate_limit", "status": "rejected"})
                _, _, brk2, svc2 = self._service([_jsonl_ok(fake_limit)])
                self.assertEqual(svc2.handle(req)["status"], "ok")
                self.assertEqual(brk2.state(f"api_key:{conn_id}"), ConnectionBreaker(FakeClock()).state("unused"))

                scripts = [
                    [{"type": "error", "status": 401, "error": "unauthorized"}],
                    [{"type": "error", "message": "Quota exceeded upstream"}],
                    [HANG],
                    ["not-json-at-all"],
                ]
                _, ln3, _, svc3 = self._service(scripts)
                self.assertEqual(svc3.handle({**req, "request_id": "a"})["code"], c.AUTH_FAILED)
                self.assertEqual(svc3.handle({**req, "request_id": "s"})["code"], c.SHORT_FAULT)
                self.assertEqual(svc3.handle({**req, "request_id": "d", "tenant": "t2", "deadline_s": 5.0})["code"],
                                 c.DEADLINE_EXCEEDED)
                self.assertEqual(ln3.processes[2].fenced, ["deadline"])
                self.assertEqual(svc3.handle({**req, "request_id": "p", "tenant": "t2"})["code"], c.PROTOCOL_ERROR)
                self.assertEqual(ln3.processes[3].fenced, ["protocol_error"])

                _, ln4, _, svc4 = self._service([_jsonl_ok("cut")], limit_after=OutputLimit("stdout", 64, 128))
                capped = svc4.handle(req)
                self.assertEqual((capped["code"], capped["detail"], ln4.processes[0].fenced),
                                 (c.ENGINE_ERROR, "output_limit (stdout)", []))

    def test_refuses_disallowed_credential_and_bad_model_before_launch(self) -> None:
        _, launcher, _, service = self._service([])
        self.assertEqual(service.handle(_route_req("devin", "devin-2", conn_id="k-ant",
                                                   credential_env="ANTHROPIC_API_KEY"))["code"], c.LAUNCH_REFUSED)
        self.assertEqual(service.handle(_route_req("devin", "--flag", conn_id="k-dev",
                                                   credential_env="DEVIN_API_KEY"))["code"], c.LAUNCH_REFUSED)
        self.assertEqual(launcher.calls, [])


class OpenCodeFleetE2ETests(unittest.TestCase):
    """End-to-end OpenCode driver via ``ProfileRouteAdapter`` and ``routes.engines.opencode``."""

    def _service(self, scripts, *, limit_after: OutputLimit | None = None, exit_code: int | None = 0):
        clock = FakeClock()
        launcher = _RawLauncher(scripts, clock, exit_code=exit_code, limit_after=limit_after)
        adapter = driver_hooks.opencode_factory(
            launcher, clock, _creds, PARENT_ENV, operator_home="/home/operator", wall_clock=clock
        )
        return clock, launcher, RouteService({"opencode": adapter}, ConnectionBreaker(clock), clock)

    def test_q12_refuses_claude_subscription_providers_and_bad_model_before_launch(self) -> None:
        _, launcher, service = self._service([])
        for profile in (
            {"provider": "claude-agent", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"},
            {"provider": "claude-code", "auth": "subscription", "method": "sign_in_with_chatgpt",
             "model": "claude-code/sonnet"},
            {"provider": "anthropic", "auth": "subscription", "method": "oauth", "model": "anthropic/sonnet"},
        ):
            kind = "subscription" if profile["auth"] == "subscription" else "api_key"
            cred = None if kind == "subscription" else "ANTHROPIC_API_KEY"
            req = _route_req("opencode", "anthropic/claude-sonnet-4", kind=kind, conn_id="k-ant",
                             credential_env=cred, profile=profile, home="/tmp/oc-home")
            self.assertEqual(service.handle(req)["code"], c.SUBSCRIPTION_ROUTE_REFUSED)
        bad_model = _route_req("opencode", "missing-slash", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                               profile={"provider": "anthropic", "auth": "api_key",
                                        "credential_env": "ANTHROPIC_API_KEY"}, home="/tmp/oc-home")
        res = service.handle(bad_model)
        self.assertEqual((res["code"], res["detail"]), (c.LAUNCH_REFUSED, "opencode_model"))
        self.assertEqual(launcher.calls, [])

    def test_opencode_standin_execution_1x_2x_limits_auth_deadline_output_limit_and_child_env(self) -> None:
        profile = {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"}
        req = _route_req("opencode", "anthropic/claude-sonnet-4", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                         profile=profile, home="/tmp/oc-home", prompt="summarize diff")
        _, ln1, svc1 = self._service([_opencode_ok("clean-oc")])
        with mock.patch.object(profile_route, "guard_then_spawn", side_effect=_passthrough_profile_guard):
            res = svc1.handle(req)
        self.assertEqual((res["status"], res["code"], res["text"]), ("ok", None, "clean-oc"), res)
        self.assertEqual(ln1.calls[0]["argv"],
                         ["opencode", "run", "--format", "json", "--model", "anthropic/claude-sonnet-4"])
        self.assertEqual(ln1.calls[0]["env"]["OPENCODE_DISABLE_AUTOUPDATE"], "1")
        self.assertEqual(ln1.processes[0].raw_sent, ["summarize diff"])
        self.assertEqual(res["events"][0]["source"], "opencode.step_finish")

        err_429_1x = [{"type": "error", "timestamp": 1, "sessionID": "ses_1", "error": {
            "name": "APIError", "data": {"message": "429", "statusCode": 429, "isRetryable": True,
                                         "responseHeaders": {"retry-after-ms": "60000"}}}}]
        err_429_2x = [{"type": "error", "timestamp": 1, "sessionID": "ses_2", "error": {
            "type": "provider.rate-limit", "message": "429", "status": 429, "retryAfterMs": 45000}}]
        auth_err = [{"type": "error", "timestamp": 1, "error": {"type": "provider.auth", "message": "bad key"}}]
        quota_text = [{"type": "error", "timestamp": 1, "error": {"name": "APIError", "data": {
            "message": "rate limit reached", "statusCode": 500, "isRetryable": False}}}]

        c1, _, s2 = self._service([err_429_1x])
        c2, _, s3 = self._service([err_429_2x])
        _, ln4, s4 = self._service([auth_err, quota_text, [HANG], ["plain garbage"]])
        _, ln5, s5 = self._service([_opencode_ok("cut")], limit_after=OutputLimit("stdout", 64, 128))
        with mock.patch.object(profile_route, "guard_then_spawn", side_effect=_passthrough_profile_guard):
            r1, r2 = s2.handle(req), s3.handle(req)
            self.assertEqual((r1["code"], r1["breaker_effect"], r1["limit"]["reset_at"]),
                             (c.PLAN_LIMIT, "opened", c1() + 60.0))
            self.assertEqual((r2["code"], r2["limit"]["reset_at"]), (c.PLAN_LIMIT, c2() + 45.0))
            self.assertEqual(s4.handle(req)["code"], c.AUTH_FAILED)
            self.assertEqual(s4.handle(req)["code"], c.SHORT_FAULT)
            self.assertEqual(s4.handle({**req, "tenant": "t2"})["code"], c.DEADLINE_EXCEEDED)
            self.assertEqual(ln4.processes[2].fenced, ["deadline"])
            self.assertEqual(s4.handle({**req, "tenant": "t2"})["code"], c.PROTOCOL_ERROR)
            self.assertEqual(ln4.processes[3].fenced, ["protocol_error"])
            capped = s5.handle(req)
            self.assertEqual((capped["code"], capped["detail"], ln5.processes[0].fenced),
                             (c.ENGINE_ERROR, "output_limit (stdout)", []))


class PiHermesCursorAntigravityFleetE2ETests(unittest.TestCase):
    """Q12, adopt_external_logins, wrapper-pin refusals, and stand-in execution for Pi/Hermes/Cursor/Antigravity."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="gv1-fleet-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _make_pkg_pin(self, name: str) -> WrapperInstall:
        root = self.tmp / f"{name}-pkg"
        root.mkdir()
        script = root / f"{name}.js"
        script.write_text("#!/usr/bin/env node\n", encoding="ascii")
        (root / "index.js").write_text("module.exports = 1;\n", encoding="ascii")
        return WrapperInstall(str(script), str(root), measure_package_pin(str(script), str(root)))

    def _make_agy_pin(self) -> tuple[str, str, str, AntigravityPin]:
        root = self.tmp / "agy-bin"
        root.mkdir()
        bin_file, launch_file = root / "agy", root / "agy-launch"
        bin_file.write_text("agy-binary\n", encoding="ascii")
        launch_file.write_text("agy-launcher\n", encoding="ascii")
        return ("1.6.0", str(bin_file), str(launch_file),
                measure_antigravity_pin("1.6.0", str(bin_file), str(launch_file)))

    def test_pi_and_hermes_q12_and_adopt_external_logins_refused_before_launch(self) -> None:
        clock = FakeClock()
        launcher = _RawLauncher([], clock)
        adapters = {
            "pi": driver_hooks.pi_factory(launcher, clock, _creds, PARENT_ENV, operator_home="/home/operator"),
            "hermes": driver_hooks.hermes_factory(launcher, clock, _creds, PARENT_ENV, operator_home="/home/operator"),
        }
        service = RouteService(adapters, ConnectionBreaker(clock), clock)
        for engine, profile, cause in (
            ("pi", {"provider": "claude-pro", "auth": "oauth", "credential_env": "ANTHROPIC_API_KEY"},
             "claude_subscription_provider"),
            ("hermes", {"provider": "claude-code", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY",
                        "auth.adopt_external_logins": False}, "claude_subscription_provider"),
            ("hermes", {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"},
             "hermes_adopt_external_logins_not_off"),
            ("hermes", {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY",
                        "auth.adopt_external_logins": True}, "hermes_adopt_external_logins_not_off"),
        ):
            req = _route_req(engine, "anthropic/claude-sonnet-4", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                             home=str(self.tmp / engine), profile=profile)
            res = service.handle(req)
            self.assertEqual((res["code"], res["detail"]), (c.SUBSCRIPTION_ROUTE_REFUSED, cause))
        self.assertEqual(launcher.calls, [])

    def test_pi_and_hermes_standin_execution_and_fencing(self) -> None:
        clock = FakeClock()
        for engine in ("pi", "hermes"):
            with self.subTest(engine=engine):
                pin = self._make_pkg_pin(engine)
                launcher = _RawLauncher([_jsonl_ok(f"{engine}-ok"), [HANG]], clock)
                adapter = driver_hooks.FACTORIES[engine](
                    launcher, clock, _creds, PARENT_ENV, wrapper=pin, operator_home="/home/operator", wall_clock=clock
                )
                service = RouteService({engine: adapter}, ConnectionBreaker(clock), clock)
                profile = {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"}
                if engine == "hermes":
                    profile["auth.adopt_external_logins"] = False
                req = _route_req(engine, "anthropic/claude-sonnet-4", conn_id="k-ant",
                                 credential_env="ANTHROPIC_API_KEY", profile=profile, home=str(self.tmp / engine))
                with mock.patch.object(profile_route, "guard_then_spawn", side_effect=_passthrough_profile_guard):
                    ok = service.handle(req)
                    dead = service.handle({**req, "request_id": "r-dead"})
                self.assertEqual((ok["status"], ok["text"]), ("ok", f"{engine}-ok"))
                self.assertEqual(launcher.calls[0]["argv"][0], pin.launcher_path)
                self.assertIn("--model", launcher.calls[0]["argv"])
                self.assertEqual((dead["code"], launcher.processes[1].fenced), (c.DEADLINE_EXCEEDED, ["deadline"]))

    def test_cursor_and_antigravity_pin_enforcement_and_standin_execution(self) -> None:
        clock = FakeClock()
        launcher = _RawLauncher([], clock)
        adapters = control_adapter.build_engine_adapters(
            control_hooks.compose(), {}, lambda _e: launcher, clock, _creds, PARENT_ENV
        )
        service = RouteService(adapters, ConnectionBreaker(clock), clock)
        for engine, key in (("cursor", "wrapper"), ("antigravity", "pin")):
            req = _route_req(engine, "m1", kind="subscription", conn_id="login-1", home=str(self.tmp / engine))
            self.assertEqual((service.handle(req)["code"], service.handle(req)["detail"]),
                             (c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_missing"))
            bad = _route_req(engine, "m1", kind="subscription", conn_id="login-1",
                             home=str(self.tmp / engine), **{key: "not-a-pin"})
            self.assertEqual((service.handle(bad)["code"], service.handle(bad)["detail"]),
                             (c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_malformed"))
        self.assertEqual(launcher.calls, [])

        cursor_pin, agy_pin = self._make_pkg_pin("cursor"), self._make_agy_pin()
        for engine, pin, guard_name, argv0 in (
            ("cursor", cursor_pin, "guard_cursor_then_spawn", cursor_pin.launcher_path),
            ("antigravity", agy_pin, "guard_antigravity_then_spawn", agy_pin[2]),
        ):
            with self.subTest(pinned=engine):
                ln = _RawLauncher([_jsonl_ok(f"{engine}-ok"), [HANG]], clock)
                adapter = driver_hooks.FACTORIES[engine](
                    ln, clock, _creds, PARENT_ENV, pin=pin, operator_home="/home/operator", wall_clock=clock
                )
                self.assertIsInstance(adapter, wrapper_route.WrapperRouteAdapter)
                svc = RouteService({engine: adapter}, ConnectionBreaker(clock), clock)
                refused = svc.handle(_route_req(engine, "m1", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                                                home=str(self.tmp / f"{engine}-h")))
                self.assertEqual((refused["code"], refused["detail"]),
                                 (c.LAUNCH_REFUSED, "wrapper route carries no credential"))
                sub_req = _route_req(engine, "m1", kind="subscription", conn_id="login-1",
                                     home=str(self.tmp / f"{engine}-h"))
                with mock.patch.object(wrapper_route, guard_name, side_effect=_passthrough_wrapper_guard):
                    ok = svc.handle(sub_req)
                    dead = svc.handle({**sub_req, "request_id": "r-dead"})
                self.assertEqual((ok["status"], ok["text"], ln.calls[0]["argv"][0]), ("ok", f"{engine}-ok", argv0))
                self.assertEqual((dead["code"], ln.processes[1].fenced), (c.DEADLINE_EXCEEDED, ["deadline"]))

        def floor_refuse() -> None:
            raise c.RouteError(c.LAUNCH_REFUSED, "engine_version_floor_refused")

        ln_pre = _RawLauncher([], clock)
        agy_pre = driver_hooks.antigravity_factory(ln_pre, clock, _creds, PARENT_ENV, pre_launch=floor_refuse)
        ans = agy_pre.run(_route_req("antigravity", "m1", kind="subscription", conn_id="login-1",
                                     home=str(self.tmp / "h")), 30.0)
        self.assertEqual((ans["code"], ans["detail"], ln_pre.calls), (c.LAUNCH_REFUSED, "engine_version_floor_refused", []))

    def test_authentic_pi_and_gemini_cli_jsonl_protocols(self) -> None:
        clock = FakeClock()
        pi_script = [
            {"type": "session", "version": 3, "id": "s1"},
            {"type": "message_start", "message": {"role": "assistant", "content": []}},
            {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "delta": "Pi "}},
            {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "delta": "live!"}},
            {"type": "message_end", "message": {
                "role": "assistant", "content": [{"type": "text", "text": "Pi live!"}],
                "usage": {"input": 42, "output": 17, "cacheRead": 5, "cost": {"total": 0.004}},
                "stopReason": "stop",
            }},
            {"type": "agent_end", "messages": []},
        ]
        pi_pin = self._make_pkg_pin("pi")
        pi_ln = _RawLauncher([pi_script], clock)
        pi_ad = driver_hooks.pi_factory(pi_ln, clock, _creds, PARENT_ENV, wrapper=pi_pin,
                                        operator_home="/home/operator", wall_clock=clock)
        pi_req = _route_req("pi", "anthropic/claude-sonnet-4", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                            home=str(self.tmp / "pi-proto"),
                            profile={"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"})
        with mock.patch.object(profile_route, "guard_then_spawn", side_effect=_passthrough_profile_guard):
            pi_res = RouteService({"pi": pi_ad}, ConnectionBreaker(clock), clock).handle(pi_req)
        self.assertEqual((pi_res["status"], pi_res["code"], pi_res["text"]), ("ok", None, "Pi live!"), pi_res)
        pi_usage = next(ev for ev in pi_res["events"] if ev["kind"] == "usage")["data"]["spans"]["turn"]
        self.assertEqual((pi_usage["input_tokens"]["value"], pi_usage["output_tokens"]["value"],
                          pi_usage["cache_read_tokens"]["value"], pi_usage["cost_usd"]["value"]),
                         (42, 17, 5, 0.004))

        gem_ok = [
            {"type": "init", "session_id": "g1", "model": "gemini-2.5-pro"},
            {"type": "message", "role": "user", "content": "ECHO-SHOULD-BE-IGNORED"},
            {"type": "message", "role": "assistant", "content": "Gem ", "delta": True},
            {"type": "message", "role": "assistant", "content": "ok!", "delta": True},
            {"type": "result", "status": "success",
             "stats": {"input_tokens": 90, "output_tokens": 25, "cached": 10, "total_tokens": 115}},
        ]
        gem_err = [
            {"type": "init", "session_id": "g2", "model": "gemini-2.5-pro"},
            {"type": "result", "status": "error", "error": {"type": "auth_failed", "message": "bad key"}},
        ]
        gem_ln = _RawLauncher([gem_ok, gem_err], clock)
        gem_ad = driver_hooks.gemini_cli_factory(gem_ln, clock, _creds, PARENT_ENV, wall_clock=clock)
        gem_svc = RouteService({"gemini_cli": gem_ad}, ConnectionBreaker(clock), clock)
        gem_req = _route_req("gemini_cli", "gemini-2.5-pro", conn_id="k-gem", credential_env="GEMINI_API_KEY")
        g1 = gem_svc.handle(gem_req)
        self.assertEqual((g1["status"], g1["code"], g1["text"]), ("ok", None, "Gem ok!"), g1)
        g_usage = next(ev for ev in g1["events"] if ev["kind"] == "usage")["data"]["spans"]["session_total"]
        self.assertEqual((g_usage["input_tokens"]["value"], g_usage["output_tokens"]["value"],
                          g_usage["cache_read_tokens"]["value"]), (90, 25, 10))
        g2 = gem_svc.handle({**gem_req, "request_id": "g-err"})
        self.assertEqual((g2["status"], g2["code"]), ("error", c.AUTH_FAILED))


@unittest.skipIf(NOT_POSIX, "POSIX-only: real subscription_routes home owner & wrapper pin verification")
class PosixRealGuardE2ETests(unittest.TestCase):
    """Real unmocked ``guard_then_spawn`` / ``guard_cursor_then_spawn`` / ``guard_antigravity_then_spawn``."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="gv1-posix-"))
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.operator = self.tmp / "operator"
        self.operator.mkdir(mode=0o700)

    def _home(self, name: str) -> str:
        path = self.tmp / f"home-{name}"
        path.mkdir(mode=0o700)
        return str(path)

    def _pkg_pin(self, name: str) -> tuple[pathlib.Path, WrapperInstall]:
        root = self.tmp / f"pkg-{name}"
        root.mkdir(mode=0o700)
        script, lib = root / f"{name}.js", root / "lib.js"
        script.write_text("#!/usr/bin/env node\n", encoding="ascii")
        lib.write_text("v1\n", encoding="ascii")
        os.chmod(script, 0o700)
        os.chmod(lib, 0o600)
        return root, WrapperInstall(str(script), str(root), measure_package_pin(str(script), str(root)))

    def test_real_posix_guards_for_opencode_pi_hermes_cursor_antigravity(self) -> None:
        clock = FakeClock()
        parent = {"PATH": "/usr/bin:/bin", "HOME": str(self.operator), "CLAUDE_CODE_OAUTH_TOKEN": "parent-oauth"}

        oc_ln = _RawLauncher([_opencode_ok("posix-oc")], clock, exit_code=0)
        oc_ad = driver_hooks.opencode_factory(oc_ln, clock, _creds, parent,
                                              operator_home=str(self.operator), wall_clock=clock)
        oc_res = RouteService({"opencode": oc_ad}, ConnectionBreaker(clock), clock).handle(
            _route_req("opencode", "anthropic/claude-sonnet-4", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                       home=self._home("oc"),
                       profile={"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"})
        )
        self.assertEqual((oc_res["status"], oc_res["text"]), ("ok", "posix-oc"), oc_res)
        self.assertEqual(oc_ln.calls[0]["env"]["OPENCODE_DISABLE_AUTOUPDATE"], "1")
        self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN", oc_ln.calls[0]["env"])

        for engine in ("pi", "hermes"):
            root, pin = self._pkg_pin(engine)
            home = self._home(engine)
            ln = _RawLauncher([_jsonl_ok(f"posix-{engine}")], clock)
            ad = driver_hooks.FACTORIES[engine](ln, clock, _creds, parent, wrapper=pin,
                                                operator_home=str(self.operator), wall_clock=clock)
            profile = {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"}
            if engine == "hermes":
                profile["auth.adopt_external_logins"] = False
            svc = RouteService({engine: ad}, ConnectionBreaker(clock), clock)
            req = _route_req(engine, "anthropic/claude-sonnet-4", conn_id="k-ant", credential_env="ANTHROPIC_API_KEY",
                             home=home, profile=profile)
            res = svc.handle(req)
            self.assertEqual((res["status"], res["text"]), ("ok", f"posix-{engine}"), res)
            if engine == "hermes":
                self.assertIn("adopt_external_logins: false",
                              pathlib.Path(home, ".hermes", "config.yaml").read_text(encoding="ascii"))
            (root / "lib.js").write_text("v2-tampered\n", encoding="ascii")
            tampered = svc.handle({**req, "request_id": "r-tamper"})
            self.assertEqual((tampered["code"], tampered["detail"]),
                             (c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_mismatch"))

        c_root, c_pin = self._pkg_pin("cursor")
        c_ln = _RawLauncher([_jsonl_ok("posix-cursor")], clock)
        c_ad = driver_hooks.cursor_factory(c_ln, clock, _creds, parent, pin=c_pin,
                                           operator_home=str(self.operator), wall_clock=clock)
        c_svc = RouteService({"cursor": c_ad}, ConnectionBreaker(clock), clock)
        c_req = _route_req("cursor", "m1", kind="subscription", conn_id="login-c", home=self._home("cursor"))
        self.assertEqual(c_svc.handle(c_req)["text"], "posix-cursor")
        (c_root / "lib.js").write_text("v2\n", encoding="ascii")
        self.assertEqual((c_svc.handle(c_req)["code"], c_svc.handle(c_req)["detail"]),
                         (c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_mismatch"))

        agy_dir = self.tmp / "agy"
        agy_dir.mkdir(mode=0o700)
        agy_bin, agy_launch = agy_dir / "agy", agy_dir / "agy-launch"
        agy_bin.write_text("bin-v1\n", encoding="ascii")
        agy_launch.write_text("launch-v1\n", encoding="ascii")
        os.chmod(agy_bin, 0o700)
        os.chmod(agy_launch, 0o700)
        agy_pin = ("1.6.0", str(agy_bin), str(agy_launch),
                   measure_antigravity_pin("1.6.0", str(agy_bin), str(agy_launch)))
        a_ln = _RawLauncher([_jsonl_ok("posix-agy")], clock)
        a_ad = driver_hooks.antigravity_factory(a_ln, clock, _creds, parent, pin=agy_pin,
                                                operator_home=str(self.operator), wall_clock=clock)
        a_svc = RouteService({"antigravity": a_ad}, ConnectionBreaker(clock), clock)
        a_req = _route_req("antigravity", "m1", kind="subscription", conn_id="login-a", home=self._home("agy"))
        self.assertEqual(a_svc.handle(a_req)["text"], "posix-agy")
        agy_bin.write_text("bin-v2\n", encoding="ascii")
        self.assertEqual((a_svc.handle(a_req)["code"], a_svc.handle(a_req)["detail"]),
                         (c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_mismatch"))


if __name__ == "__main__":
    unittest.main()
