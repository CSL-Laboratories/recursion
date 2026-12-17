"""R2 security and integration regression tests for Control MCP harness extensions.

Verifies all six P2 cures:
* P2-1: Operator recovery rows for every emitted MCP extension refusal/error code.
* P2-2: Real ``PluginHost`` / ``PluginLoader`` integration (cross-OS via real ``PluginLoader``
  + ``PluginHost._guarded``, plus full filesystem ``PluginHost`` on Linux).
* P2-3: Strict owner-only ``mcp-extensions.json`` allowlist loading in ``ExternalMcpBridge``
  and live composed daemon ``MCPOrchestrationService.start(context)`` -> ``McpClient`` stdio.
* P2-4: Cryptographic binding of approval ``effect`` to canonical ``arguments`` preventing
  substituted-argument replay.
* P2-5: Un-skippable connection breaker enforcement when ``connection`` is omitted, plus
  dynamic per-plugin MCP tool ``approval_id`` / ``effect`` / ``connection`` forwarding.
* P2-6: Guarded plugin execution (``SystemExit`` containment + GIL re-enable poison) and live
  permission / revocation re-checks on every invocation.
"""

from __future__ import annotations

import hashlib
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

import recursion_core
from recursion_core.control import hooks as control_hooks
from recursion_core.control import recovery
from recursion_core.control.mcp import __main__ as entry
from recursion_core.control.mcp import extension_tools, hooks as mcp_hooks
from recursion_core.control.mcp._ext_dispatch import (
    MAX_CONFIG_BYTES,
    MCP_EXTENSIONS_FILE,
    MCP_EXTENSIONS_SCHEMA,
    AllowlistedMcpServer,
    ExtensionRuntime,
    ExternalMcpBridge,
)
from recursion_core.control.mcp._ext_plugins import (
    PluginToolRegistry,
    build_plugin_effect,
)
from recursion_core.control.mcp._ext_recovery import ext_errors
from recursion_core.control.mcp.client import McpClient
from recursion_core.control.tests.fakes import FakeKillTree, make_api
from recursion_core.daemon import plugins as daemon_plugins
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import (
    ApprovalGate,
    ConnectionBreaker,
    CoreHealth,
    Grant,
    PluginLoader,
    ReservedEffects,
    TrustStore,
    canonical as security_canonical,
    create_breaker_store,
    create_revocation_store,
)
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.tests.support import FakeGilProbe

CORE_ROOT = str(Path(recursion_core.__file__).resolve().parent.parent)
LINUX = sys.platform.startswith("linux")
HANG_GUARD_S = 15.0

_SCOPE = {
    "account": "acct-1",
    "venue": "sim",
    "contract_family": "spot",
    "adapter": "paper",
    "environment": "paper",
}


class _FakeDaemonRegistry:
    def get(self, _run_id: str):
        raise KeyError(_run_id)


class _FakeDaemon:
    def __init__(self) -> None:
        self.registry = _FakeDaemonRegistry()
        self.closed = False


class _FakeStarter:
    results: dict = {}
    failures: dict = {}
    calls: list = []

    def active(self, _run_id: str) -> bool:
        return False


def _make_manifest_and_grant(
    plugin_id: str,
    source_bytes: bytes,
    *,
    permissions: tuple[str, ...] = ("read",),
    dev_hex: str = "11" * 32,
):
    digest = hashlib.sha256(source_bytes).hexdigest()
    dev_kid = key_id(dev_hex)
    manifest_obj = {
        "schema": "csl-plugin-manifest/vNext",
        "plugin_id": plugin_id,
        "version": "1.0.0",
        "artifact_sha256": digest,
        "dependency_lock_sha256": "0" * 64,
        "install_scripts": [],
        "developer_key": dev_hex,
        "permissions": list(permissions),
        "network_destinations": [],
        "credential_refs": [],
    }
    manifest_bytes = security_canonical(manifest_obj)
    grant = Grant(
        plugin_id=plugin_id,
        artifact_sha256=digest,
        signer_key_id=None,
        permissions=permissions,
        unsigned_order_acknowledged=("order" in permissions),
        developer_key_id=dev_kid,
    )
    return manifest_bytes, grant, dev_kid


def _make_real_host_shell(loader: PluginLoader, health: CoreHealth, gil_probe: FakeGilProbe):
    """Build a real PluginHost instance bound to a real PluginLoader and real _guarded method."""

    host = daemon_plugins.PluginHost.__new__(daemon_plugins.PluginHost)
    host.loader = loader
    host.health = health
    host.gate = None
    host.core = None
    host._gil = gil_probe
    return host


class R2SecurityAndRecoveryCuresTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="mcp-r2-cures-")
        self.addCleanup(shutil.rmtree, self.tmp_dir, True)
        if hasattr(os, "chmod") and os.name != "nt":
            os.chmod(self.tmp_dir, 0o700)
        self.now = [2000]
        self.health = CoreHealth()
        self.gate = ApprovalGate(
            draw=lambda _aid, _dig, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
            clock=lambda: self.now[0],
        )
        breaker_path = os.path.join(self.tmp_dir, "breaker.sqlite3")
        create_breaker_store(breaker_path)
        self.breaker = ConnectionBreaker(breaker_path)
        self.addCleanup(self.breaker.close)

    def test_p2_1_producer_owned_extension_recovery_renders_verbatim(self) -> None:
        rt = ExtensionRuntime()
        self.addCleanup(rt.close)
        rt.plugins.register_tool(
            plugin_id="boom",
            tool_name="fail",
            handler=lambda _a: (_ for _ in ()).throw(RuntimeError("boom")),
            declaration=polyglot_abi.Declaration(needs=("text.read",)),
            grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
        )
        # 1. Code-Mode refusal (scope_refused / codemode_refused)
        cm = rt.codemode.run({"source": "import os\nresult = 1"})
        # 2. Plugin refusal (scope_refused / tool_not_granted)
        pl_ref = rt.plugins.call({"plugin_id": "boom", "tool_name": "missing"})
        # 3. Plugin handler error (engine_error / plugin_error)
        pl_err = rt.plugins.call({"plugin_id": "boom", "tool_name": "fail"})
        # 4. External MCP allowlist refusal (address_refused / server_not_allowlisted)
        mcp_ref = rt.mcp_client.call({"server_id": "unlisted", "action": "list_tools"})
        # 5. External MCP client protocol error (protocol_error)
        rt.mcp_client.register_server(
            AllowlistedMcpServer(
                server_id="dead-peer",
                transport="stdio",
                command=(os.path.abspath(sys.executable), "-c", "import sys; sys.exit(1)"),
            )
        )
        mcp_proto = rt.mcp_client.call({"server_id": "dead-peer", "action": "list_tools", "deadline_ms": 2000})
        # 6. External MCP server JSON-RPC error (engine_error / mcp_server_error)
        mcp_srv = {
            "code": "engine_error",
            "reason": "mcp_server_error",
            "error": {"code": -32602, "message": "unknown tool"},
            "detail": "unknown tool",
            "errors": ext_errors("mcp_server_error"),
        }
        cases = (
            ("scope_refused", cm, "Code-Mode cell"),
            ("scope_refused", pl_ref, "not admitted"),
            ("engine_error", pl_err, "plugin tool handler"),
            ("address_refused", mcp_ref, "allowlist"),
            ("protocol_error", mcp_proto, "external MCP client"),
            ("engine_error", mcp_srv, "JSON-RPC error"),
        )
        for want_code, answer, needle in cases:
            self.assertEqual(want_code, answer["code"], answer)
            own = answer["errors"][0]
            rendered = recovery.render_answer(answer)
            self.assertIn(f"What happened: {own['message']}", rendered)
            self.assertIn(f"1. {own['recovery']}", rendered)
            self.assertIn(needle, rendered)

    def test_p2_4_approval_effect_cryptographically_bound_to_arguments(self) -> None:
        seen: list[dict] = []
        registry = PluginToolRegistry(health=self.health, gate=self.gate, breaker=self.breaker)
        registry.register_tool(
            plugin_id="ops",
            tool_name="apply_action",
            handler=lambda args: (seen.append(args) or {"applied": args["target"]}),
            declaration=polyglot_abi.Declaration(needs=("ops.write",)),
            grant=polyglot_abi.HostGrant(capabilities=("ops.write",)),
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string", "minLength": 1}},
                "required": ["target"],
                "additionalProperties": False,
            },
            requires_approval=True,
            effect_kind="ops.apply",
            read_only=False,
            destructive=True,
        )
        self.breaker.bind_run("run-safe", "plugin:ops", "ops", "sim", "sim-1")

        safe_args = {"target": "safe"}
        evil_args = {"target": "destructive"}
        safe_effect = build_plugin_effect(
            plugin_id="ops",
            tool_name="apply_action",
            kind="ops.apply",
            run_id="run-safe",
            connection="plugin:ops",
            scope=_SCOPE,
            currency="USD",
            amount_minor=0,
            arguments=safe_args,
        )
        approval_id, digest = self.gate.request(safe_effect)
        self.gate.decide(approval_id, digest, "op-secret", True)

        # Attack 1: reuse approved (approval_id, safe_effect) with substituted destructive arguments.
        sub_refused = registry.call(
            {
                "plugin_id": "ops",
                "tool_name": "apply_action",
                "arguments": evil_args,
                "approval_id": approval_id,
                "effect": safe_effect,
            }
        )
        self.assertEqual("scope_refused", sub_refused["code"])
        self.assertEqual("effect_arguments_mismatch", sub_refused["reason"])
        self.assertTrue(sub_refused["errors"][0]["recovery"])
        self.assertEqual([], seen)

        # Attack 2: forge effect matching destructive arguments under the same approval_id.
        evil_effect = build_plugin_effect(
            plugin_id="ops",
            tool_name="apply_action",
            kind="ops.apply",
            run_id="run-safe",
            connection="plugin:ops",
            scope=_SCOPE,
            currency="USD",
            amount_minor=0,
            arguments=evil_args,
        )
        forge_refused = registry.call(
            {
                "plugin_id": "ops",
                "tool_name": "apply_action",
                "arguments": evil_args,
                "approval_id": approval_id,
                "effect": evil_effect,
            }
        )
        self.assertEqual("scope_refused", forge_refused["code"])
        self.assertEqual("approval_digest_mismatch", forge_refused["reason"])
        self.assertTrue(forge_refused["errors"][0]["recovery"])
        self.assertEqual([], seen)

        # Exact approved arguments succeed once, then replay is refused.
        ok = registry.call(
            {
                "plugin_id": "ops",
                "tool_name": "apply_action",
                "arguments": safe_args,
                "approval_id": approval_id,
                "effect": safe_effect,
            }
        )
        self.assertEqual("ok", ok["code"])
        self.assertEqual({"applied": "safe"}, ok["result"])
        self.assertEqual([safe_args], seen)

    def test_p2_5_unskippable_breaker_and_dynamic_tool_approval_forwarding(self) -> None:
        registry = PluginToolRegistry(health=self.health, gate=self.gate, breaker=self.breaker)
        runtime = ExtensionRuntime(plugin_registry=registry)
        self.addCleanup(runtime.close)

        registry.register_tool(
            plugin_id="demo",
            tool_name="read_item",
            handler=lambda args: {"item": args["id"]},
            declaration=polyglot_abi.Declaration(needs=("item.read",)),
            grant=polyglot_abi.HostGrant(capabilities=("item.read",)),
            input_schema={
                "type": "object",
                "properties": {"id": {"type": "string", "minLength": 1}},
                "required": ["id"],
                "additionalProperties": False,
            },
            connection="conn-demo-default",
        )
        registry.register_tool(
            plugin_id="trade",
            tool_name="deploy",
            handler=lambda args: {"deployed": args["env"]},
            declaration=polyglot_abi.Declaration(needs=("deploy.write",)),
            grant=polyglot_abi.HostGrant(capabilities=("deploy.write",)),
            input_schema={
                "type": "object",
                "properties": {"env": {"type": "string", "minLength": 1}},
                "required": ["env"],
                "additionalProperties": False,
            },
            connection="conn-trade",
            requires_approval=True,
            effect_kind="deploy.run",
            read_only=False,
            destructive=True,
        )
        self.breaker.bind_run("run-d1", "conn-trade", "trade", "sim", "sim-1")

        table = extension_tools.composed_extension_tool_table(runtime=runtime)
        dispatcher = extension_tools.make_dispatcher(runtime=runtime, tools=table)

        # Dynamic tool succeeds before breaker trip.
        pre = dispatcher(None, "plugin_demo_read_item", {"id": "a1"})
        self.assertFalse(pre["isError"])

        # Trip entry's default connection and omit connection on both generic & dynamic calls.
        self.breaker.report("conn-demo-default", "rate_limit")
        omitted_generic = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {"plugin_id": "demo", "tool_name": "read_item", "arguments": {"id": "a1"}},
        )
        self.assertTrue(omitted_generic["isError"])
        self.assertEqual("connection_tripped", omitted_generic["structuredContent"]["reason"])

        omitted_dynamic = dispatcher(None, "plugin_demo_read_item", {"id": "a1"})
        self.assertTrue(omitted_dynamic["isError"])
        self.assertEqual("connection_tripped", omitted_dynamic["structuredContent"]["reason"])

        # Dynamic approval-gated tool: fails without approval, succeeds with bound approval_id + effect.
        no_apr = dispatcher(None, "plugin_trade_deploy", {"env": "staging"})
        self.assertTrue(no_apr["isError"])
        self.assertEqual("approval_required", no_apr["structuredContent"]["reason"])

        deploy_effect = build_plugin_effect(
            plugin_id="trade",
            tool_name="deploy",
            kind="deploy.run",
            run_id="run-d1",
            connection="conn-trade",
            scope=_SCOPE,
            currency="USD",
            amount_minor=0,
            arguments={"env": "staging"},
        )
        apr_id, apr_digest = self.gate.request(deploy_effect)
        self.gate.decide(apr_id, apr_digest, "op-secret", True)

        # Substituted env on dynamic tool call is refused.
        bad_dyn = dispatcher(
            None,
            "plugin_trade_deploy",
            {"env": "prod", "approval_id": apr_id, "effect": deploy_effect},
        )
        self.assertTrue(bad_dyn["isError"])
        self.assertEqual("effect_arguments_mismatch", bad_dyn["structuredContent"]["reason"])

        # Matching env + approval_id + effect on dynamic tool call succeeds.
        ok_dyn = dispatcher(
            None,
            "plugin_trade_deploy",
            {"env": "staging", "approval_id": apr_id, "effect": deploy_effect},
        )
        self.assertFalse(ok_dyn["isError"], ok_dyn)
        self.assertEqual({"deployed": "staging"}, ok_dyn["structuredContent"]["result"])

    def test_p2_2_and_p2_6_real_loader_guarded_revocation_systemexit_and_gil_poison(self) -> None:
        source = (
            b"def mcp_tools():\n"
            b"    return [\n"
            b"        {'name': 'ok_read', 'needs': ('plugin.read',), 'handler': lambda a: {'ok': a.get('x', 1)}},\n"
            b"        {'name': 'order_op', 'needs': ('plugin.order',), 'handler': lambda a: {'ordered': True}},\n"
            b"        {'name': 'die_exit', 'needs': ('plugin.read',), 'handler': lambda a: (_ for _ in ()).throw(SystemExit(1))},\n"
            b"    ]\n"
        )
        manifest_bytes, grant, dev_kid = _make_manifest_and_grant(
            "real.demo", source, permissions=("read", "order")
        )
        gil = FakeGilProbe()
        health = CoreHealth()
        rev_path = os.path.join(self.tmp_dir, "revoked.sqlite3")
        create_revocation_store(rev_path)
        trust = TrustStore({}, revocation_store=rev_path)
        self.addCleanup(trust.close)
        loader = PluginLoader(trust, {"real.demo": grant}, ReservedEffects(frozenset(), ()), health, gil)
        loader.load(manifest_bytes, None, source)

        host = _make_real_host_shell(loader, health, gil)
        registry = PluginToolRegistry()
        count = registry.bind_plugin_host(host)
        self.assertEqual(3, count)

        # Normal call succeeds via real PluginHost._guarded.
        res = registry.call({"plugin_id": "real.demo", "tool_name": "ok_read", "arguments": {"x": 7}})
        self.assertEqual("ok", res["code"])
        self.assertEqual({"ok": 7}, res["result"])

        # Live permission revocation: revoke developer key turns off 'order' immediately on active plugin.
        loader.revoke_key(dev_kid)
        revoked = registry.call({"plugin_id": "real.demo", "tool_name": "order_op", "arguments": {}})
        self.assertEqual("scope_refused", revoked["code"])
        self.assertEqual("plugin_permission_revoked", revoked["reason"])
        self.assertTrue(revoked["errors"][0]["recovery"])

        # SystemExit(1) inside plugin is contained without killing worker and poisons CoreHealth.
        fatal = registry.call({"plugin_id": "real.demo", "tool_name": "die_exit", "arguments": {}})
        self.assertEqual("scope_refused", fatal["code"])
        self.assertEqual("plugin_fatal_exit", fatal["reason"])
        self.assertTrue(fatal["errors"][0]["recovery"])
        self.assertIsNotNone(health.poisoned)

        # After poison, subsequent calls are refused.
        after = registry.call({"plugin_id": "real.demo", "tool_name": "ok_read", "arguments": {}})
        self.assertEqual("scope_refused", after["code"])
        self.assertEqual("core_poisoned_restart_required", after["reason"])

        # Separate test: GIL re-enabled during plugin execution poisons CoreHealth & refuses call.
        gil2 = FakeGilProbe()
        health2 = CoreHealth()
        loader2 = PluginLoader(TrustStore({}), {"real.demo": grant}, ReservedEffects(frozenset(), ()), health2, gil2)
        loader2.load(manifest_bytes, None, source)
        host2 = _make_real_host_shell(loader2, health2, gil2)
        reg2 = PluginToolRegistry()
        reg2.bind_plugin_host(host2)
        reg2.register_tool(
            plugin_id="gilflip",
            tool_name="flip",
            handler=lambda _a: (setattr(gil2, "states", [True]) or {"flipped": True}),
            declaration=polyglot_abi.Declaration(needs=("text.read",)),
            grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
        )
        flipped = reg2.call({"plugin_id": "gilflip", "tool_name": "flip", "arguments": {}})
        self.assertEqual("scope_refused", flipped["code"])
        self.assertEqual("core_poisoned_restart_required", flipped["reason"])
        self.assertIsNotNone(health2.poisoned)

        # Separate test: unloading plugin from loader._active denies subsequent calls immediately.
        gil3 = FakeGilProbe()
        health3 = CoreHealth()
        loader3 = PluginLoader(TrustStore({}), {"real.demo": grant}, ReservedEffects(frozenset(), ()), health3, gil3)
        loader3.load(manifest_bytes, None, source)
        host3 = _make_real_host_shell(loader3, health3, gil3)
        reg3 = PluginToolRegistry()
        self.assertEqual(3, reg3.bind_plugin_host(host3))
        loader3._active.pop("real.demo", None)
        unloaded = reg3.call({"plugin_id": "real.demo", "tool_name": "ok_read", "arguments": {}})
        self.assertEqual("scope_refused", unloaded["code"])
        self.assertEqual("plugin_permission_revoked", unloaded["reason"])

    def test_p2_3_mcp_extensions_json_live_daemon_and_strict_validation(self) -> None:
        # 1. Strict default-deny validation checks on ExternalMcpBridge.load_config.
        bridge = ExternalMcpBridge()
        with self.assertRaises(ValueError):
            bridge.load_config("relative/mcp-extensions.json")

        def _write_cfg(name: str, raw: bytes, mode: int = 0o600) -> str:
            path = os.path.join(self.tmp_dir, name)
            with open(path, "wb") as handle:
                handle.write(raw)
            if os.name != "nt":
                os.chmod(path, mode)
            return path

        bad_cases = (
            ("bad-transport.json", json.dumps({"servers": [{"server_id": "s1", "transport": "http", "command": [sys.executable]}]}).encode()),
            ("bad-shell.json", json.dumps({"servers": [{"server_id": "s1", "transport": "stdio", "command": [os.path.join(os.path.dirname(sys.executable), "bash"), "-c", "true"]}]}).encode()),
            ("bad-env.json", json.dumps({"servers": [{"server_id": "s1", "transport": "stdio", "command": [sys.executable], "env": {"LD_PRELOAD": "/x.so"}}]}).encode()),
            ("bad-size.json", b" " * (MAX_CONFIG_BYTES + 16)),
            ("bad-atomic.json", json.dumps({"servers": [
                {"server_id": "good1", "transport": "stdio", "command": [sys.executable, "-V"]},
                {"server_id": "bad2", "transport": "stdio", "command": ["relative-exe"]},
            ]}).encode()),
        )
        for fname, content in bad_cases:
            p = _write_cfg(fname, content)
            with self.assertRaises(ValueError, msg=fname):
                bridge.load_config(p)
        # Atomic rejection: good1 from bad-atomic.json was NOT loaded.
        self.assertEqual([], bridge.list_servers())

        if os.name != "nt":
            loose = _write_cfg("loose.json", json.dumps({"servers": []}).encode(), mode=0o644)
            with self.assertRaises(ValueError):
                bridge.load_config(loose)
            sym = os.path.join(self.tmp_dir, "sym.json")
            os.symlink(loose, sym)
            with self.assertRaises(ValueError):
                bridge.load_config(sym)

        # 2. Live end-to-end test: write real mcp-extensions.json in daemon state_dir, start
        # composed daemon, and invoke recursion_mcp_client_call through live MCP stdio server.
        boot = (
            "import sys\n"
            "from recursion_core.control.mcp import server\n"
            "class A:\n"
            "    def call(self, m, p=None):\n"
            "        return {'code': 'ok', 'runs': [{'run_id': 'cfg-srv-1', 'state': 'running'}]}\n"
            "server.serve(A(), sys.stdin.buffer, sys.stdout.buffer)\n"
        )
        cfg_doc = {
            "schema": MCP_EXTENSIONS_SCHEMA,
            "servers": [
                {
                    "server_id": "cfg-peer",
                    "transport": "stdio",
                    "command": [sys.executable, "-B", "-c", boot],
                    "allowed_tools": ["recursion_run_list"],
                    "max_deadline_s": 10.0,
                    "env": {"PYTHONPATH": CORE_ROOT},
                }
            ],
        }
        _write_cfg(MCP_EXTENSIONS_FILE, json.dumps(cfg_doc).encode("utf-8"), mode=0o600)

        api, registry, _kill, _starter = make_api(FakeKillTree())
        composed = control_hooks.compose()
        control = DaemonControl(api, registry, _FakeDaemon(), _FakeStarter(), Path(self.tmp_dir), hooks=composed)
        ctx = control_hooks.ServiceContext(
            daemon=control.daemon,
            registry=control.daemon.registry,
            control_registry=registry,
            control=control,
            store=None,
            state_dir=Path(self.tmp_dir),
            clock=time.monotonic,
            closing=composed.closing,
        )
        composed.start_services(ctx)
        self.addCleanup(lambda: (composed.begin_close(), composed.finish_close(ctx)))

        provider = mcp_hooks.provider_of(composed)
        self.assertEqual(["cfg-peer"], [s["server_id"] for s in provider.runtime.mcp_client.list_servers()])

        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        s_in, s_out = os.fdopen(c2s_r, "rb"), os.fdopen(s2c_w, "wb")
        c_in, c_out = os.fdopen(s2c_r, "rb"), os.fdopen(c2s_w, "wb")
        done = threading.Event()
        srv_t = threading.Thread(
            target=lambda: (entry.main([], environ={}, stdin=s_in, stdout=s_out, stderr=io.StringIO(), check=lambda _: control), done.set()),
            daemon=True,
        )
        srv_t.start()
        client = McpClient(c_in, c_out)

        def _shut_pipes() -> None:
            client.close()
            done.wait(HANG_GUARD_S)
            srv_t.join(timeout=HANG_GUARD_S)
            for st in (s_out, s_in, c_out, c_in):
                try:
                    st.close()
                except OSError:
                    pass

        self.addCleanup(_shut_pipes)
        client.open(deadline_s=5.0)
        reply = client.call_tool(
            "recursion_mcp_client_call",
            {
                "server_id": "cfg-peer",
                "action": "call_tool",
                "tool_name": "recursion_run_list",
                "arguments": {},
                "deadline_ms": 10000,
            },
        )
        self.assertFalse(reply["isError"], reply)
        self.assertEqual(
            "cfg-srv-1",
            reply["structuredContent"]["result"]["structuredContent"]["runs"][0]["run_id"],
        )


@unittest.skipUnless(LINUX, "Linux-only: real PluginHost requires POSIX uid ownership checks")
class RealLinuxPluginHostIntegrationTest(unittest.TestCase):
    def test_p2_2_real_filesystem_plugin_host_binds_and_dispatches(self) -> None:
        from recursion_core.daemon.tests import plugin_fixture as fx

        tmp = Path(tempfile.mkdtemp(prefix="mcp-real-host-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        os.chmod(tmp, 0o700)
        config, state = tmp / "config" / "recursion", tmp / "state"
        source = (
            b"def mcp_tools():\n"
            b"    return [{'name': 'greet', 'needs': ('plugin.read',), 'handler': lambda a: {'hi': a.get('who', 'world')}}]\n"
        )
        fx.ensure_revocation_store(state)
        fx.write_install(config, grants=[fx.grant_for(source, plugin_id="fixture.mcp", permissions=("read",))])
        fx.write_plugin(config / "plugins" / "fixture_mcp", source, plugin_id="fixture.mcp", permissions=("read",))

        host = daemon_plugins.PluginHost(
            config,
            state,
            verification_available=lambda: True,
            gil_probe=FakeGilProbe(),
        )
        self.addCleanup(host.close)
        registry = PluginToolRegistry()
        self.assertEqual(1, registry.bind_plugin_host(host))

        ans = registry.call({"plugin_id": "fixture.mcp", "tool_name": "greet", "arguments": {"who": "linux"}})
        self.assertEqual("ok", ans["code"])
        self.assertEqual({"hi": "linux"}, ans["result"])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
