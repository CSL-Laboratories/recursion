"""GV-6b production opt-in, approval-gated ComputerUseBridge wiring tests.

Verifies live DaemonControl + PluginHost + DurableRouteBreaker + control_hooks.compose() +
MCPOrchestrationService.start(ctx) wiring across default-deny, owner-only mcp-extensions.json
opt-in, live MCP stdio tool discovery, separate allow_observe opt-in, full security gates
(approval/mismatch/veto/replay/breaker/health/in_run_unit), atomic validation, env precedence,
repeated start() cleanup, and pre-injected backend preservation.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control import recovery
from recursion_core.control.mcp import __main__ as entry
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp._ext_computer_use import (
    COMPUTER_USE_CONNECTION,
    COMPUTER_USE_PLUGIN_ID,
    ComputerUseBridge,
    build_computer_use_effect,
)
from recursion_core.control.mcp._ext_dispatch import (
    MCP_EXTENSIONS_FILE,
    MCP_EXTENSIONS_SCHEMA,
    ExtensionRuntime,
    ExternalMcpBridge,
)
from recursion_core.control.mcp._ext_host_config import (
    COMPUTER_USE_OBSERVE_ENV, HOST_TOOLS_ENV, ComputerUseConfig,
    computer_use_env_opt_in, load_extensions_doc, parse_computer_use_config,
)
from recursion_core.control.mcp.client import McpClient
from recursion_core.control.tests.fakes import FakeKillTree, make_api
from recursion_core.daemon import plugins as daemon_plugins
from recursion_core.daemon.breaker import DurableRouteBreaker
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.hostos.computer_use import HeadlessDesktopBackend, HostDesktopBackend
from recursion_core.plugin_security import (
    ApprovalGate,
    ConnectionBreaker,
    CoreHealth,
    create_breaker_store,
)
from recursion_core.routes import ConnectionBreaker as RouteBreaker

HANG_GUARD_S = 15.0
_SECRET = "GV6B-TOP-SECRET-CREDENTIAL-4242"


class _FakeDaemonRegistry:
    def get(self, run_id: str) -> object: raise KeyError(run_id)


class _FakeDaemon:
    def __init__(self) -> None: self.registry, self.closed = _FakeDaemonRegistry(), False


class _FakeStarter:
    def __init__(self) -> None: self.results, self.failures, self.calls = {}, {}, []
    def active(self, _run_id: str) -> bool: return False


def _make_plugin_host_shell(health: CoreHealth, gate: ApprovalGate) -> daemon_plugins.PluginHost:
    host = daemon_plugins.PluginHost.__new__(daemon_plugins.PluginHost)
    host.health, host.gate, host.core, host.loader = health, gate, None, None
    return host


def _write_cfg(directory: str, name: str, raw: bytes, mode: int = 0o600) -> str:
    path = os.path.join(directory, name)
    with open(path, "wb") as handle:
        handle.write(raw)
    if os.name != "nt":
        os.chmod(path, mode)
    return path


def _open_stdio_client(test: unittest.TestCase, control: DaemonControl) -> McpClient:
    c2s_r, c2s_w = os.pipe()
    s2c_r, s2c_w = os.pipe()
    s_in, s_out = os.fdopen(c2s_r, "rb"), os.fdopen(s2c_w, "wb")
    c_in, c_out = os.fdopen(s2c_r, "rb"), os.fdopen(c2s_w, "wb")
    done = threading.Event()
    srv_t = threading.Thread(
        target=lambda: (
            entry.main([], environ={}, stdin=s_in, stdout=s_out, stderr=io.StringIO(), check=lambda _: control),
            done.set(),
        ),
        daemon=True,
    )
    srv_t.start()
    client = McpClient(c_in, c_out)

    def _shut() -> None:
        client.close()
        done.wait(HANG_GUARD_S)
        srv_t.join(timeout=HANG_GUARD_S)
        for st in (s_out, s_in, c_out, c_in):
            try:
                st.close()
            except OSError:
                pass

    test.addCleanup(_shut)
    client.open(deadline_s=5.0)
    return client


def _clean_env_patch(**overrides: str) -> dict[str, str]:
    base = {
        k: v for k, v in os.environ.items()
        if k not in (HOST_TOOLS_ENV, COMPUTER_USE_OBSERVE_ENV, "RECURSION_MCP_EXTENSIONS_CONFIG")
    }
    base.update(overrides)
    return base


class ProductionComputerUseWiringTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="gv6b-cu-")
        self.addCleanup(shutil.rmtree, self.tmp_dir, True)
        if os.name != "nt":
            os.chmod(self.tmp_dir, 0o700)
        self.now_s = [5000]
        self.health = CoreHealth()
        self.gate = ApprovalGate(
            draw=lambda _aid, _dig, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
            clock=lambda: self.now_s[0],
            ttl_seconds=120,
        )
        breaker_path = os.path.join(self.tmp_dir, "breaker.sqlite3")
        create_breaker_store(breaker_path)
        self.stored_breaker = ConnectionBreaker(breaker_path)
        self.durable_breaker = DurableRouteBreaker(RouteBreaker(time.monotonic), self.stored_breaker)
        self.addCleanup(self.durable_breaker.close)
        self.plugin_host = _make_plugin_host_shell(self.health, self.gate)

    def _start_daemon(self, state_dir: str | None = None, *, env_overrides: dict[str, str] | None = None):
        target_dir = self.tmp_dir if state_dir is None else state_dir
        api, registry, _kill, _starter = make_api(FakeKillTree())
        daemon, starter = _FakeDaemon(), _FakeStarter()
        composed = control_hooks.compose()
        control = DaemonControl(
            api, registry, daemon, starter, Path(target_dir),
            plugins=self.plugin_host, breaker=self.durable_breaker, hooks=composed,
        )
        ctx = control_hooks.ServiceContext(
            daemon=daemon, registry=daemon.registry, control_registry=registry, control=control,
            store=None, state_dir=Path(target_dir), clock=time.monotonic, closing=composed.closing,
        )
        with mock.patch.dict(os.environ, _clean_env_patch(**(env_overrides or {})), clear=True):
            composed.start_services(ctx)
        self.addCleanup(lambda: (composed.begin_close(), composed.finish_close(ctx)))
        return control, composed, ctx, mcp_hooks.provider_of(composed)

    def _approve(self, bridge: ComputerUseBridge, action: str, args: dict, *, run_id: str, conn: str, note: str = ""):
        norm = bridge._driver.normalize(action, args)
        eff = build_computer_use_effect(
            action=action, arguments=norm, run_id=run_id, connection=conn,
            extra_payload=({"note": note} if note else None),
        )
        aid, digest = self.gate.request(eff)
        self.gate.decide(aid, digest, "op-secret", True)
        return aid, digest, eff

    def test_default_fail_closed_with_live_control_guards_bound(self) -> None:
        control, _composed, _ctx, provider = self._start_daemon()
        bridge = provider.runtime.computer_use
        self.assertFalse(bridge.is_configured)
        self.assertFalse(provider.runtime.host_tools_enabled)

        listed = control.call("ext.tools.list", {})
        self.assertEqual(("ok", []), (listed["code"], listed["host_tools"]))
        cu_stat = listed["computer_use"]
        self.assertEqual((False, False, True, True), (
            cu_stat["enabled"], cu_stat["allow_observe"],
            cu_stat["approval_gate_configured"], cu_stat["breaker_configured"],
        ))

        # Mutating call refuses computer_use_disabled even with a real approved token.
        self.stored_breaker.bind_run("run-off-1", COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, "host", "desktop-1")
        aid, _dig, eff = self._approve(bridge, "click", {"x": 20, "y": 30}, run_id="run-off-1", conn=COMPUTER_USE_CONNECTION)
        mut_denied = control.call(
            "ext.computer_use",
            {"action": "click", "arguments": {"x": 20, "y": 30}, "approval_id": aid, "effect": eff},
        )
        self.assertEqual(("scope_refused", "computer_use_disabled"), (mut_denied["code"], mut_denied["reason"]))
        rendered = recovery.render_answer(mut_denied)
        self.assertIn("What happened:", rendered)
        self.assertIn("1.", rendered)

        obs_denied = control.call("ext.computer_use", {"action": "screenshot", "arguments": {}})
        self.assertEqual(("scope_refused", "observe_disabled"), (obs_denied["code"], obs_denied["reason"]))

        # Bare bridge without gate preserves approval_gate_unconfigured + observe_disabled.
        bare = ComputerUseBridge()
        self.assertEqual("approval_gate_unconfigured", bare.call({"action": "click", "arguments": {"x": 1, "y": 1}})["reason"])
        self.assertEqual("observe_disabled", bare.call({"action": "screenshot", "arguments": {}})["reason"])

        client = _open_stdio_client(self, control)
        names = [t["name"] for t in client.list_tools(deadline_s=5.0)]
        self.assertNotIn("recursion_ext_computer_use", names)
        self.assertNotIn("recursion_ext_host_persistence", names)

    def test_production_opt_in_config_wires_host_backend_guards_and_stdio_discovery(self) -> None:
        cfg_doc = {
            "schema": MCP_EXTENSIONS_SCHEMA,
            "computer_use": {
                "enabled": True, "allow_observe": False, "max_steps": 42, "max_actions_per_minute": 12,
                "timeout_s": 3.5, "width": 1600, "height": 900, "connection": "host:prod_cu",
            },
        }
        _write_cfg(self.tmp_dir, MCP_EXTENSIONS_FILE, json.dumps(cfg_doc).encode("utf-8"))
        control, _composed, _ctx, provider = self._start_daemon()
        bridge = provider.runtime.computer_use

        self.assertTrue(bridge.is_configured)
        self.assertTrue(provider.runtime.host_tools_enabled)
        self.assertIsInstance(bridge._driver.backend, HostDesktopBackend)
        self.assertEqual((1600, 900), bridge._driver.backend.screen_bounds())
        self.assertEqual(3.5, bridge._driver.backend._timeout_s)

        listed = control.call("ext.tools.list", {})
        self.assertEqual(["recursion_ext_computer_use", "recursion_ext_host_persistence"], listed["host_tools"])
        cu_stat = listed["computer_use"]
        self.assertEqual((True, False, True, True, "host:prod_cu"), (
            cu_stat["enabled"], cu_stat["allow_observe"],
            cu_stat["approval_gate_configured"], cu_stat["breaker_configured"], cu_stat["connection"],
        ))
        self.assertEqual((42, 12), (cu_stat["budget"]["max_steps"], cu_stat["budget"]["max_actions_per_minute"]))

        client = _open_stdio_client(self, control)
        names = [t["name"] for t in client.list_tools(deadline_s=5.0)]
        self.assertIn("recursion_ext_computer_use", names)
        self.assertIn("recursion_ext_host_persistence", names)

        obs_ref = client.call_tool("recursion_ext_computer_use", {"action": "screenshot", "arguments": {}})
        self.assertTrue(obs_ref["isError"])
        self.assertEqual(("scope_refused", "observe_disabled"), (obs_ref["structuredContent"]["code"], obs_ref["structuredContent"]["reason"]))

        mut_ref = client.call_tool("recursion_ext_computer_use", {"action": "click", "arguments": {"x": 100, "y": 100}})
        self.assertTrue(mut_ref["isError"])
        self.assertEqual("approval_required", mut_ref["structuredContent"]["reason"])

    def test_observe_enabled_enforces_approval_veto_replay_breaker_health_and_run_unit(self) -> None:
        desktop = HeadlessDesktopBackend(width=1280, height=720, secret_value=_SECRET)
        cfg_doc = {
            "schema": MCP_EXTENSIONS_SCHEMA,
            "computer_use": {"enabled": True, "allow_observe": True, "connection": "host:obs_cu"},
        }
        _write_cfg(self.tmp_dir, MCP_EXTENSIONS_FILE, json.dumps(cfg_doc).encode("utf-8"))

        api, registry, _kill, _starter = make_api(FakeKillTree())
        daemon, starter = _FakeDaemon(), _FakeStarter()
        hooks = control_hooks.Hooks()
        runtime = ExtensionRuntime(computer_use=ComputerUseBridge(backend=desktop))
        self.addCleanup(runtime.close)
        provider = mcp_hooks.install(hooks, runtime=runtime)
        hooks.freeze()
        control = DaemonControl(
            api, registry, daemon, starter, Path(self.tmp_dir),
            plugins=self.plugin_host, breaker=self.durable_breaker, hooks=hooks,
        )
        ctx = control_hooks.ServiceContext(
            daemon=daemon, registry=daemon.registry, control_registry=registry, control=control,
            store=None, state_dir=Path(self.tmp_dir), clock=time.monotonic, closing=hooks.closing,
        )
        with mock.patch.dict(os.environ, _clean_env_patch(), clear=True):
            hooks.start_services(ctx)
        self.addCleanup(lambda: (hooks.begin_close(), hooks.finish_close(ctx)))

        self.assertIs(desktop, provider.runtime.computer_use._driver.backend)
        self.assertTrue(provider.runtime.computer_use.status()["allow_observe"])

        tree = control.call("ext.computer_use", {"action": "accessibility_tree", "arguments": {}})
        self.assertEqual("ok", tree["code"])
        self.assertNotIn(_SECRET, json.dumps(tree))

        in_unit = control_hooks.Principal("owner", "local", in_run_unit=True)
        for meth, body in (("ext.computer_use", {"action": "status"}), ("ext.host.persistence", {"action": "describe"})):
            self.assertEqual("scope_refused", control._answer(meth, body, 0, in_unit)["code"], meth)

        self.stored_breaker.bind_run("run-live-1", "host:obs_cu", COMPUTER_USE_PLUGIN_ID, "host", "desktop-1")
        self.assertEqual("approval_required", control.call("ext.computer_use", {"action": "click", "arguments": {"x": 150, "y": 180}})["reason"])

        aid, _dig, eff = self._approve(provider.runtime.computer_use, "click", {"x": 150, "y": 180}, run_id="run-live-1", conn="host:obs_cu")
        self.assertEqual("effect_arguments_mismatch", control.call(
            "ext.computer_use", {"action": "click", "arguments": {"x": 150, "y": 120}, "approval_id": aid, "effect": eff},
        )["reason"])

        ok = control.call("ext.computer_use", {"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff})
        self.assertEqual("ok", ok["code"], ok)
        self.assertEqual(1, desktop.state_snapshot()["submit_clicks"])
        self.assertEqual("approval_replayed", control.call(
            "ext.computer_use", {"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff},
        )["reason"])

        norm_mv = provider.runtime.computer_use._driver.normalize("move", {"x": 10, "y": 20})
        veto_eff = build_computer_use_effect(action="move", arguments=norm_mv, run_id="run-live-1", connection="host:obs_cu", extra_payload={"n": "v"})
        v1, vdig = self.gate.request(veto_eff)
        v2, _ = self.gate.request(veto_eff)
        self.gate.decide(v1, vdig, "op-secret", True)
        self.gate.decide(v2, vdig, "op-secret", False)
        self.assertEqual("approval_vetoed", control.call(
            "ext.computer_use", {"action": "move", "arguments": {"x": 10, "y": 20}, "approval_id": v1, "effect": veto_eff},
        )["reason"])

        self.stored_breaker.report("host:obs_cu", "rate_limit")
        self.assertEqual("connection_tripped", control.call("ext.computer_use", {"action": "accessibility_tree", "run_id": "run-live-1"})["reason"])

        self.health.poison("test_poison")
        self.assertEqual("core_poisoned_restart_required", control.call("ext.computer_use", {"action": "status"})["reason"])

    def test_atomic_config_validation_rejects_bad_keys_bounds_and_untrusted_files(self) -> None:
        srv = {"server_id": "srv-ok", "transport": "stdio", "command": [sys.executable, "-V"]}
        bad_docs = [
            {},
            {"schema": MCP_EXTENSIONS_SCHEMA},
            {"servers": None, "computer_use": {"enabled": True}},
            {"servers": [srv], "computer_use": None},
            {"servers": [srv], "computer_use": {"enabled": "yes"}},
            {"servers": [srv], "computer_use": {"enabled": True, "allow_observe": 1}},
            {"servers": [srv], "computer_use": {"enabled": True, "trusted_bin_dirs": ["/tmp"]}},
            {"servers": [srv], "computer_use": {"enabled": True, "command": ["/bin/sh"]}},
            {"servers": [srv], "computer_use": {"enabled": True, "PATH": "/tmp"}},
            {"servers": [srv], "computer_use": {"enabled": True, "max_steps": True}},
            {"servers": [srv], "computer_use": {"enabled": True, "max_steps": 0}},
            {"servers": [srv], "computer_use": {"enabled": True, "max_steps": 10_001}},
            {"servers": [srv], "computer_use": {"enabled": True, "max_actions_per_minute": 601}},
            {"servers": [srv], "computer_use": {"enabled": True, "timeout_s": 0.1}},
            {"servers": [srv], "computer_use": {"enabled": True, "timeout_s": 30.5}},
            {"servers": [srv], "computer_use": {"enabled": True, "width": 0}},
            {"servers": [srv], "computer_use": {"enabled": True, "height": 20_000}},
            {"servers": [srv], "computer_use": {"enabled": True, "connection": "bad space"}},
            {"servers": [srv], "computer_use": {"enabled": True, "connection": "a" * 129}},
            {"servers": [srv], "computer_use": {"enabled": True, "connection": "bad\x00nul"}},
            {"servers": [srv], "computer_use": {"enabled": True, "connection": "host:desktop#1"}},
            {"servers": [srv], "computer_use": {"enabled": True, "connection": "host:desk?1"}},
            {"servers": [srv], "computer_use": {"enabled": True, "connection": "host:desk[1]"}},
        ]
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        bridge_only = ExternalMcpBridge()
        for idx, doc in enumerate(bad_docs):
            path = _write_cfg(self.tmp_dir, f"bad-{idx}.json", json.dumps(doc).encode("utf-8"))
            with self.subTest(idx=idx):
                with self.assertRaises(ValueError):
                    runtime.load_config(path)
                with self.assertRaises(ValueError):
                    bridge_only.load_config(path)
        self.assertEqual(([], [], False), (runtime.mcp_client.list_servers(), bridge_only.list_servers(), runtime.computer_use.is_configured))

        for name, raw in (
            ("nan.json", b'{"computer_use":{"enabled":true,"timeout_s":NaN}}'),
            ("inf.json", b'{"computer_use":{"enabled":true,"timeout_s":Infinity}}'),
            ("dup.json", b'{"computer_use":{"enabled":false,"enabled":true}}'),
        ):
            p = _write_cfg(self.tmp_dir, name, raw)
            with self.assertRaises(ValueError, msg=name):
                runtime.load_config(p)
        for bad_num in (float("nan"), float("inf"), 10**400, -(10**400)):
            with self.assertRaises(ValueError):
                parse_computer_use_config({"enabled": True, "timeout_s": bad_num})

        # Atomicity across servers + computer_use: failed apply_production_config commits zero servers.
        valid_both = _write_cfg(self.tmp_dir, "both.json", json.dumps({"servers": [srv], "computer_use": {"enabled": True}}).encode("utf-8"))
        with mock.patch.object(runtime.computer_use, "apply_production_config", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                runtime.load_config(valid_both)
        self.assertEqual([], runtime.mcp_client.list_servers())

        if os.name != "nt":
            loose = _write_cfg(self.tmp_dir, "loose.json", b'{"computer_use":{"enabled":true}}', mode=0o644)
            with self.assertRaises(ValueError):
                runtime.load_config(loose)
            sym = os.path.join(self.tmp_dir, "sym.json")
            os.symlink(loose, sym)
            with self.assertRaises(ValueError):
                runtime.load_config(sym)

    def test_precedence_env_opt_in_repeated_start_and_configure_connection(self) -> None:
        # 1. Explicit enabled: false in mcp-extensions.json overrides RECURSION_MCP_HOST_TOOLS=1.
        d1 = os.path.join(self.tmp_dir, "d1")
        os.makedirs(d1, mode=0o700)
        _write_cfg(d1, MCP_EXTENSIONS_FILE, json.dumps({"computer_use": {"enabled": False}}).encode("utf-8"))
        _c1, _cp1, _x1, prov1 = self._start_daemon(d1, env_overrides={HOST_TOOLS_ENV: "1", COMPUTER_USE_OBSERVE_ENV: "1"})
        self.assertFalse(prov1.runtime.computer_use.is_configured)
        self.assertFalse(prov1.runtime.host_tools_enabled)

        # 2. Env opt-in alone enables computer_use with allow_observe=False; repeated start resets cleanly.
        d2 = os.path.join(self.tmp_dir, "d2")
        os.makedirs(d2, mode=0o700)
        _c2, _cp2, ctx2, prov2 = self._start_daemon(d2, env_overrides={HOST_TOOLS_ENV: "1"})
        self.assertTrue(prov2.runtime.computer_use.is_configured)
        self.assertTrue(prov2.runtime.host_tools_enabled)
        self.assertFalse(prov2.runtime.computer_use.status()["allow_observe"])

        with mock.patch.dict(os.environ, _clean_env_patch(), clear=True):
            prov2.start(ctx2)
        self.assertFalse(prov2.runtime.computer_use.is_configured)
        self.assertFalse(prov2.runtime.host_tools_enabled)
        self.assertFalse(prov2.runtime.computer_use.status()["allow_observe"])

        with mock.patch.dict(os.environ, _clean_env_patch(**{HOST_TOOLS_ENV: "1", COMPUTER_USE_OBSERVE_ENV: "1"}), clear=True):
            prov2.start(ctx2)
        self.assertTrue(prov2.runtime.computer_use.is_configured)
        self.assertTrue(prov2.runtime.computer_use.status()["allow_observe"])

        self.assertIsNone(computer_use_env_opt_in({}))
        self.assertEqual(ComputerUseConfig(enabled=False, allow_observe=False), computer_use_env_opt_in({HOST_TOOLS_ENV: "0"}))
        self.assertEqual(ComputerUseConfig(enabled=True, allow_observe=False), computer_use_env_opt_in({HOST_TOOLS_ENV: "yes"}))
        self.assertEqual(ComputerUseConfig(enabled=True, allow_observe=True), computer_use_env_opt_in({HOST_TOOLS_ENV: "true", COMPUTER_USE_OBSERVE_ENV: "on"}))

        # 3. Ambient -> explicit precedence: explicit extensions_config and env config override state_dir.
        amb_dir = os.path.join(self.tmp_dir, "amb")
        os.makedirs(amb_dir, mode=0o700)
        _write_cfg(amb_dir, MCP_EXTENSIONS_FILE, json.dumps({"computer_use": {"enabled": True, "allow_observe": True}}).encode("utf-8"))
        explicit_off = _write_cfg(self.tmp_dir, "explicit_off.json", json.dumps({"computer_use": {"enabled": False}}).encode("utf-8"))
        svc = mcp_hooks.MCPOrchestrationService(extensions_config=explicit_off)
        self.addCleanup(svc.stop)
        with mock.patch.dict(os.environ, _clean_env_patch(), clear=True):
            svc.start(control_hooks.ServiceContext(state_dir=Path(amb_dir)))
        self.assertFalse(svc.runtime.computer_use.is_configured)
        self.assertFalse(svc.runtime.computer_use.status()["allow_observe"])
        self.assertFalse(svc.runtime.host_tools_enabled)

        svc_env_cfg = mcp_hooks.MCPOrchestrationService()
        self.addCleanup(svc_env_cfg.stop)
        with mock.patch.dict(os.environ, _clean_env_patch(RECURSION_MCP_EXTENSIONS_CONFIG=explicit_off), clear=True):
            svc_env_cfg.start(control_hooks.ServiceContext(state_dir=Path(amb_dir)))
        self.assertFalse(svc_env_cfg.runtime.computer_use.is_configured)
        self.assertFalse(svc_env_cfg.runtime.host_tools_enabled)

        # Invalid higher-precedence candidate (typo or untrusted) fails closed over earlier valid ambient + env.
        typo_cfg = _write_cfg(self.tmp_dir, "typo.json", json.dumps({"computer_use": {"enabled": True, "allow_obsrve": True}}).encode("utf-8"))
        svc_typo = mcp_hooks.MCPOrchestrationService(extensions_config=typo_cfg)
        self.addCleanup(svc_typo.stop)
        with mock.patch.dict(os.environ, _clean_env_patch(**{HOST_TOOLS_ENV: "1", COMPUTER_USE_OBSERVE_ENV: "1"}), clear=True):
            svc_typo.start(control_hooks.ServiceContext(state_dir=Path(amb_dir)))
        self.assertFalse(svc_typo.runtime.computer_use.is_configured)
        self.assertFalse(svc_typo.runtime.computer_use.status()["allow_observe"])
        self.assertFalse(svc_typo.runtime.host_tools_enabled)

        if os.name != "nt":
            loose_hi = _write_cfg(self.tmp_dir, "loose_hi.json", b'{"computer_use":{"enabled":true}}', mode=0o644)
            svc_loose = mcp_hooks.MCPOrchestrationService(extensions_config=loose_hi)
            self.addCleanup(svc_loose.stop)
            with mock.patch.dict(os.environ, _clean_env_patch(**{HOST_TOOLS_ENV: "1"}), clear=True):
                svc_loose.start(control_hooks.ServiceContext(state_dir=Path(amb_dir)))
            self.assertFalse(svc_loose.runtime.computer_use.is_configured)
            self.assertFalse(svc_loose.runtime.host_tools_enabled)

        # 4. Connection grammar matches durable ConnectionBreaker IDs across config, init, and configure().
        valid_conn = "host:desktop/main@local_1.0-prod"
        valid_cfg = _write_cfg(self.tmp_dir, "conn_ok.json", json.dumps({"computer_use": {"enabled": True, "connection": valid_conn}}).encode("utf-8"))
        _entries, parsed_cu = load_extensions_doc(valid_cfg)
        self.assertEqual(valid_conn, parsed_cu.connection)
        self.assertEqual(valid_conn, parse_computer_use_config({"enabled": True, "connection": valid_conn}).connection)
        self.stored_breaker.bind_run("run-conn-ok-1", valid_conn, COMPUTER_USE_PLUGIN_ID, "host", "desktop-1")

        b = ComputerUseBridge(health=self.health, gate=self.gate, breaker=self.stored_breaker)
        b.configure(connection=valid_conn)
        self.assertEqual(valid_conn, b.status()["connection"])
        self.assertIs(self.health, b.health)
        self.assertTrue(b.status()["approval_gate_configured"])
        self.assertTrue(b.status()["breaker_configured"])
        for bad_conn in ("bad conn", "host:desktop#1", "host:desk?1", "host:desk[1]"):
            with self.subTest(bad_conn=bad_conn):
                bad_cfg = _write_cfg(self.tmp_dir, f"bad_conn_{abs(hash(bad_conn))}.json", json.dumps({"computer_use": {"enabled": True, "connection": bad_conn}}).encode("utf-8"))
                with self.assertRaises(ValueError):
                    load_extensions_doc(bad_cfg)
                with self.assertRaises(ValueError):
                    parse_computer_use_config({"enabled": True, "connection": bad_conn})
                with self.assertRaises(ValueError):
                    b.configure(connection=bad_conn)
                with self.assertRaises(ValueError):
                    ComputerUseBridge(connection=bad_conn)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
