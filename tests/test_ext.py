"""Stage-2 executable probe: disk plugin loader/host, live MCP extensions, approval digest, and load_ms bound."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_CORE_ROOT = str(Path(__file__).resolve().parents[1] / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.control.mcp import extension_tools, server
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp._ext_dispatch import AllowlistedMcpServer, ExtensionRuntime
from recursion_core.control.mcp._ext_plugins import PluginToolRegistry, build_plugin_effect
from recursion_core.control.mcp.client import McpClient
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.daemon.launcher import PlatformUnsupported
from recursion_core.daemon.plugins import PluginHost
from recursion_core.events import db as events_db
from recursion_core.events.db import EventStore
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import (
    ApprovalGate, ConnectionBreaker, CoreHealth, Grant, PluginLoader,
    ReservedEffects, TrustStore, create_breaker_store, signing,
)
from recursion_core.plugin_security.canonical import canonical
from recursion_core.plugin_security.errors import Refused as PluginRefused
from recursion_core.plugin_security.manifest import parse_manifest
from recursion_core.plugin_security.runtime import GilProbe
from recursion_core.plugin_security.signing import key_id
from recursion_core.routes._mcp_inject import ENV_CONTROL_SOCKET, ENV_MCP_EXTENSIONS, MCP_MODULE, prepare_engine_mcp

HANG_GUARD_S = 15.0
FREE_THREADED = hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()
_SCOPE = {
    "account": "acct-gv10b", "venue": "sim", "contract_family": "spot",
    "adapter": "paper", "environment": "paper",
}


def _sqlite_runtime_meta() -> tuple[str, bool]:
    native = ".".join(str(part) for part in sqlite3.sqlite_version_info)
    stub_mod = sys.modules.get("recursion_core.events.tests.sqlite_wal_stub")
    if stub_mod is not None and isinstance(getattr(stub_mod, "FOUND", None), str):
        native = stub_mod.FOUND
    return native, sqlite3.sqlite_version != native


def setUpModule() -> None:
    if events_db.sqlite_wal_refusal() is not None and os.environ.get("RECURSION_ALLOW_SQLITE_WAL_STUB") == "1":
        from recursion_core.events.tests import sqlite_wal_stub

        sqlite_wal_stub.setUpModule()


def _verify_ed25519_package_signature(test: unittest.TestCase, pkg: dict[str, object], parsed_manifest, disk_sig: str | None) -> bool:
    """Verify real Ed25519 signature via TrustStore (valid + tampered byte refusal); never degrade."""
    test.assertTrue(pkg["signed"], "Ed25519 signing backend is required; unsigned fallback is refused")
    test.assertIsNotNone(disk_sig)
    trust = pkg["trust"]
    test.assertEqual(trust.classify(parsed_manifest, disk_sig)[:2], ("signed", pkg["dev_kid"]))
    sig_hex = str(disk_sig)
    flipped = ("00" if sig_hex.startswith("ff") else "ff") + sig_hex[2:]
    test.assertEqual(trust.classify(parsed_manifest, flipped)[:2], ("unsigned", None))
    return True


def _rmtree_strict(path: str) -> None:
    if not os.path.exists(path):
        return
    dl = time.monotonic() + 3.0
    while True:
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if time.monotonic() >= dl:
                raise
            time.sleep(0.02)


def _percentile(sorted_samples: list[float], q: float) -> float:
    return sorted_samples[max(0, min(len(sorted_samples) - 1, math.ceil(q * len(sorted_samples)) - 1))]


def _cleanup_subproc(test: unittest.TestCase, proc: subprocess.Popen[bytes]) -> None:
    def _done() -> None:
        if proc.poll() is None:
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
        for st in (proc.stdin, proc.stdout, proc.stderr):
            if st is not None:
                with contextlib.suppress(OSError):
                    st.close()

    test.addCleanup(_done)


def _pipe_peer_factory(run_id: str = "gv10b-peer-run-1"):
    class _PeerAPI:
        def call(self, _m: str, _p: dict | None = None) -> dict:
            return {"code": "ok", "runs": [{"run_id": run_id, "state": "running"}]}

    peer_api = _PeerAPI()

    def _factory():
        a_r, a_w = os.pipe()
        b_r, b_w = os.pipe()
        s_in, s_out = os.fdopen(a_r, "rb"), os.fdopen(b_w, "wb")
        c_in, c_out = os.fdopen(b_r, "rb"), os.fdopen(a_w, "wb")
        done = threading.Event()
        t = threading.Thread(target=lambda: (server.serve(peer_api, s_in, s_out), done.set()), name="gv10b-ext-peer", daemon=True)
        t.start()

        def _tear_down() -> None:
            done.wait(HANG_GUARD_S)
            t.join(timeout=HANG_GUARD_S)
            for st in (s_out, s_in):
                with contextlib.suppress(OSError):
                    st.close()

        return c_in, c_out, _tear_down

    return _factory


def _chmod_private(path: Path, mode: int) -> None:
    if os.name != "nt":
        os.chmod(path, mode)


def _write_disk_plugin_package(
    pkg_dir: Path, *, plugin_id: str, source_text: str, permissions: tuple[str, ...] = ("read", "tool"),
) -> dict[str, object]:
    """Write a canonical ``csl-plugin-manifest/1`` plugin package signed with real Ed25519 ``manifest.sig``."""
    if not signing.backend_available():
        raise RuntimeError("Ed25519 cryptography signing backend is required for extension probe")
    pkg_dir.mkdir(parents=True, exist_ok=True)
    _chmod_private(pkg_dir, 0o700)
    artifact = source_text.encode("utf-8")
    digest = hashlib.sha256(artifact).hexdigest()
    art_path = pkg_dir / "plugin.py"
    art_path.write_bytes(artifact)
    _chmod_private(art_path, 0o600)

    priv_cls, ser = signing.signing_backend()
    priv = priv_cls.generate()
    dev_pub = priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
    manifest_bytes = canonical({
        "schema": "csl-plugin-manifest/1", "plugin_id": plugin_id, "version": "1.0.0",
        "runtime": "python-sandboxed/1", "interface": "csl-plugin-api/1",
        "artifact_sha256": digest, "dependency_lock_sha256": None, "install_scripts": [],
        "developer_key": dev_pub, "permissions": list(permissions),
        "network_destinations": [], "credential_refs": [], "files": {"plugin.py": digest},
    })
    man_path = pkg_dir / "manifest.json"
    man_path.write_bytes(manifest_bytes)
    _chmod_private(man_path, 0o600)
    sig_path = pkg_dir / "manifest.sig"
    sig_path.write_text(priv.sign(manifest_bytes).hex() + "\n", encoding="ascii")
    _chmod_private(sig_path, 0o600)

    dev_kid = key_id(dev_pub)
    trust = TrustStore({"dev": dev_pub})
    grant = Grant(plugin_id, digest, dev_kid, permissions)
    return {
        "pkg_dir": pkg_dir, "plugin_id": plugin_id, "digest": digest, "dev_pub": dev_pub, "dev_kid": dev_kid,
        "signed": True, "trust": trust, "grant": grant, "permissions": permissions,
        "manifest_path": man_path, "sig_path": sig_path, "artifact_path": art_path,
    }


def _register_exported_tools(
    registry: PluginToolRegistry, plugin_id: str, permissions: tuple[str, ...], specs: list[dict],
) -> int:
    granted_caps = frozenset(f"plugin.{p}" for p in permissions)
    for spec in specs:
        registry.register_tool(
            plugin_id=plugin_id, tool_name=spec["name"], handler=spec["handler"],
            declaration=polyglot_abi.Declaration(needs=tuple(spec.get("needs", ()))),
            grant=polyglot_abi.HostGrant(capabilities=granted_caps),
            title=spec.get("title"), description=spec.get("description", ""),
            input_schema=spec.get("inputSchema"), connection=spec.get("connection"),
            requires_approval=bool(spec.get("requires_approval", False)),
            effect_kind=spec.get("effect_kind"),
            read_only=bool(spec.get("read_only", True)), destructive=bool(spec.get("destructive", False)),
        )
    return len(specs)


def _bind_real_plugin_host_or_loader(
    pkgs: list[dict[str, object]], *, registry: PluginToolRegistry, config_root: Path, state_root: Path,
    health: CoreHealth, gate: ApprovalGate | None = None, breaker: ConnectionBreaker | None = None,
) -> tuple[PluginLoader, list, PluginHost | None, int]:
    """Load real signed on-disk plugins via production ``PluginHost`` (Linux) or ``PluginLoader`` (Windows/macOS)."""
    assert FREE_THREADED
    assert all(bool(p["signed"]) for p in pkgs), "unsigned plugin packages are refused"
    probe = GilProbe()
    if sys.platform.startswith("linux"):
        config_root.mkdir(parents=True, exist_ok=True)
        _chmod_private(config_root, 0o700)
        plugins_cfg = config_root / "plugins"
        plugins_cfg.mkdir(parents=True, exist_ok=True)
        _chmod_private(plugins_cfg, 0o700)
        install_doc = {
            "trusted_keys": {f"dev_{p['plugin_id']}": str(p["dev_pub"]) for p in pkgs},
            "grants": [
                {"plugin_id": str(p["plugin_id"]), "artifact_sha256": str(p["digest"]),
                 "signer_key_id": str(p["dev_kid"]), "permissions": list(p["permissions"])}  # type: ignore[arg-type]
                for p in pkgs
            ],
        }
        install_path = plugins_cfg / "install.json"
        install_path.write_text(json.dumps(install_doc, sort_keys=True), encoding="utf-8")
        _chmod_private(install_path, 0o600)
        host = PluginHost(
            config_root, state_root, breaker=breaker,
            plugin_dirs=tuple(Path(p["pkg_dir"]) for p in pkgs), gil_probe=probe,
        )
        added = registry.bind_plugin_host(host)
        registry.set_security(health=host.health, gate=gate, breaker=breaker, gil_probe=probe)
        assert host.loader is not None
        active = {item.plugin_id: item for item in host.loader.active_plugins()}
        return host.loader, [active[str(p["plugin_id"])] for p in pkgs], host, added

    keys = {f"dev_{p['plugin_id']}": str(p["dev_pub"]) for p in pkgs if p["signed"]}
    grants = {str(p["plugin_id"]): p["grant"] for p in pkgs}
    loader = PluginLoader(TrustStore(keys), grants, ReservedEffects(), health, gil_probe=probe)  # type: ignore[arg-type]
    loaded_list, added = [], 0
    registry.set_security(health=health, gate=gate, breaker=breaker, gil_probe=probe)
    for pkg in pkgs:
        sig_path = pkg["sig_path"]
        disk_sig = Path(sig_path).read_text(encoding="ascii").strip() if sig_path is not None else None
        loaded = loader.load(
            Path(pkg["manifest_path"]).read_bytes(), disk_sig, Path(pkg["artifact_path"]).read_bytes(),
            package_dir=Path(pkg["pkg_dir"]),
        )
        loaded_list.append(loaded)
        added += _register_exported_tools(registry, loaded.plugin_id, loaded.permissions, loaded.module.mcp_tools())
    return loader, loaded_list, None, added


_TRANSFORM_PLUGIN_SRC = (
    "def transform(args):\n"
    "    return {'upper': str(args['text']).upper()}\n\n"
    "def mcp_tools():\n"
    "    return [{'name': 'transform', 'handler': transform, 'needs': ('plugin.tool',), 'inputSchema': {\n"
    "        'type': 'object', 'properties': {'text': {'type': 'string', 'minLength': 1}},\n"
    "        'required': ['text'], 'additionalProperties': False}}]\n"
)

_ORDER_PLUGIN_SRC = (
    "SEEN = []\n\n"
    "def submit_order(args):\n"
    "    SEEN.append(dict(args))\n"
    "    return {'accepted': True, 'qty': args['qty']}\n\n"
    "def mcp_tools():\n"
    "    return [{'name': 'submit_order', 'handler': submit_order, 'needs': ('plugin.tool',), 'inputSchema': {\n"
    "        'type': 'object', 'properties': {'qty': {'type': 'integer', 'minimum': 1}},\n"
    "        'required': ['qty'], 'additionalProperties': False},\n"
    "        'connection': 'conn-gv10b', 'requires_approval': True, 'effect_kind': 'order.submit',\n"
    "        'read_only': False, 'destructive': True}]\n"
)

_BENCH_PLUGIN_SRC = (
    "def echo(args):\n"
    "    return {'echo': str(args.get('v', ''))}\n\n"
    "def mcp_tools():\n"
    "    return [{'name': 'echo', 'handler': echo, 'needs': ('plugin.tool',), 'inputSchema': {\n"
    "        'type': 'object', 'properties': {'v': {'type': 'string'}}, 'additionalProperties': False}}]\n"
)

_BASE_17_TOOLS = frozenset({
    "recursion_run_list", "recursion_run_status", "recursion_run_start", "recursion_run_stop",
    "spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message",
    "recursion_codemode_run_cell", "recursion_plugin_tool_call", "recursion_mcp_client_call",
    *(f"plugin_ext{i}_echo" for i in range(6)),
})


def _register_six_inventory_tools(registry: PluginToolRegistry) -> None:
    for idx in range(6):
        registry.register_tool(
            plugin_id=f"ext{idx}", tool_name="echo",
            handler=lambda args, idx=idx: {"idx": idx, "v": args.get("v", "")},
            declaration=polyglot_abi.Declaration(needs=(f"cap.read_{idx}",)),
            grant=polyglot_abi.HostGrant(capabilities=(f"cap.read_{idx}",)),
        )


def _start_live_mcp_stdio(test: unittest.TestCase, endpoint_path: str):
    mcp_inj = prepare_engine_mcp("claude_code", {"route": {"mcp_socket": endpoint_path}}, {})
    cfg_ctx = mcp_inj.__enter__()
    test.addCleanup(mcp_inj.__exit__, None, None, None)
    assert cfg_ctx.config_path is not None
    srv_cfg = json.loads(Path(cfg_ctx.config_path).read_text(encoding="ascii"))["mcpServers"]["recursion"]
    env = {**os.environ, **srv_cfg["env"]}
    env["PYTHONPATH"] = os.pathsep.join(p for p in (_CORE_ROOT, env.get("PYTHONPATH", "")) if p)
    proc = subprocess.Popen(
        [srv_cfg["command"], "-X", "utf8", "-B", *srv_cfg["args"]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    _cleanup_subproc(test, proc)
    client = McpClient(proc.stdout, proc.stdin)
    test.addCleanup(client.close)
    client.open(deadline_s=8.0)
    return proc, client


class HarnessExtensionsProbe(unittest.TestCase):
    def setUp(self) -> None:
        if events_db.sqlite_wal_refusal() is not None and os.environ.get("RECURSION_ALLOW_SQLITE_WAL_STUB") != "1":
            self.skipTest(f"native SQLite {sqlite3.sqlite_version} refused WAL; set RECURSION_ALLOW_SQLITE_WAL_STUB=1 to opt in")

    def test_real_disk_plugin_loader_host_gil_gate_and_mcp_inject_specs(self) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="gv10b-ext-disk-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        state_dir, runtime_dir = Path(tmp_dir) / "state", Path(tmp_dir) / "runtime"
        pkg_dir, cfg_dir = Path(tmp_dir) / "pkg_loader_demo", Path(tmp_dir) / "mcp_cfg"
        cfg_dir.mkdir(parents=True)

        pkg = _write_disk_plugin_package(pkg_dir, plugin_id="loader_demo", source_text=_TRANSFORM_PLUGIN_SRC)
        disk_manifest = Path(pkg["manifest_path"]).read_bytes()
        disk_artifact = Path(pkg["artifact_path"]).read_bytes()
        disk_sig = Path(pkg["sig_path"]).read_text(encoding="ascii").strip() if pkg["sig_path"] else None

        parsed_manifest = parse_manifest(disk_manifest)
        self.assertEqual(parsed_manifest.plugin_id, "loader_demo")
        _verify_ed25519_package_signature(self, pkg, parsed_manifest, disk_sig)

        # Verify polyglot_abi default-deny admission refusal for ungranted capabilities.
        with self.assertRaises(polyglot_abi.Refused) as denied_cap:
            polyglot_abi.admit(
                polyglot_abi.Declaration(needs=("plugin.tool", "network.egress")),
                polyglot_abi.HostGrant(capabilities=("plugin.tool",)),
            )
        self.assertEqual(denied_cap.exception.code, "not_granted")

        # Verify real PluginLoader.doctor, tamper refusal, and unbound-grant refusal using ONLY real GilProbe().
        real_probe = GilProbe()
        doc_loader = PluginLoader(pkg["trust"], {"loader_demo": pkg["grant"]}, ReservedEffects(), CoreHealth(), gil_probe=real_probe)
        findings = doc_loader.doctor(disk_manifest, disk_sig, disk_artifact, package_dir=pkg_dir)
        self.assertTrue(any(f["code"] == "manifest_ok" for f in findings), findings)

        tamper_loader = PluginLoader(pkg["trust"], {"loader_demo": pkg["grant"]}, ReservedEffects(), CoreHealth(), gil_probe=real_probe)
        with self.assertRaises(PluginRefused) as tampered:
            tamper_loader.load(disk_manifest, disk_sig, disk_artifact + b"# tampered\n", package_dir=pkg_dir)
        if FREE_THREADED:
            self.assertEqual(tampered.exception.code, "artifact_digest_mismatch")
        else:
            self.assertEqual(tampered.exception.code, "core_poisoned_gil_enabled")
            self.assertIsInstance(tampered.exception.__cause__, PluginRefused)
            self.assertEqual(tampered.exception.__cause__.code, "artifact_digest_mismatch")

        unbound_loader = PluginLoader(
            TrustStore({}), {"loader_demo": Grant("loader_demo", str(pkg["digest"]), None, ("read", "tool"))},
            ReservedEffects(), CoreHealth(), gil_probe=real_probe,
        )
        with self.assertRaises(PluginRefused) as unbound:
            unbound_loader.load(disk_manifest, None, disk_artifact, package_dir=pkg_dir)
        if FREE_THREADED:
            self.assertEqual(unbound.exception.code, "grant_unbound")
        else:
            self.assertEqual(unbound.exception.code, "core_poisoned_gil_enabled")
            self.assertIsInstance(unbound.exception.__cause__, PluginRefused)
            self.assertEqual(unbound.exception.__cause__.code, "grant_unbound")

        if os.name == "nt":
            with self.assertRaises(PlatformUnsupported):
                PluginHost(Path(tmp_dir) / "win_cfg", state_dir, gil_probe=real_probe)

        with compose_local_runtime(state_dir, runtime_dir) as rt:
            self.assertIsInstance(rt.store, EventStore)
            self.assertGreaterEqual(rt.store.epoch, 1)
            provider = mcp_hooks.provider_of(rt.hooks)

            if FREE_THREADED:
                loader, (loaded,), host, added = _bind_real_plugin_host_or_loader(
                    [pkg], registry=provider.runtime.plugins, config_root=Path(tmp_dir) / "host_cfg",
                    state_root=rt.state_dir, health=CoreHealth(),
                )
                try:
                    if sys.platform.startswith("linux"):
                        self.assertIsNotNone(host)
                    else:
                        self.assertIsNone(host)
                    self.assertEqual((added, loaded.plugin_id, loaded.permissions), (1, "loader_demo", ("read", "tool")))
                    self.assertEqual((loaded.trust, loaded.package_verified), ("signed", True))
                    self.assertEqual(len(loader.active_plugins()), 1)
                    with rt.checked_api() as api:
                        listed = api.call("ext.tools.list", {})
                        self.assertEqual(listed["code"], "ok", listed)
                        self.assertIn("plugin_loader_demo_transform", [t["mcp_name"] for t in listed["plugin_tools"]])
                        invoked = api.call(
                            "ext.plugin.call", {"mcp_name": "plugin_loader_demo_transform", "arguments": {"text": "gv10b"}},
                        )
                        self.assertEqual((invoked["code"], invoked["result"]), ("ok", {"upper": "GV10B"}))
                        ungranted = api.call(
                            "ext.plugin.call",
                            {"mcp_name": "plugin_loader_demo_transform", "arguments": {"text": "gv10b"},
                             "requested_capabilities": "network.egress"},
                        )
                        self.assertEqual((ungranted["code"], ungranted["reason"]), ("scope_refused", "undeclared_capability"))
                        self.assertEqual(rt.server.accepted, 1)
                finally:
                    if host is not None:
                        host.close()
            else:
                # On GIL-enabled builds, real PluginLoader + real GilProbe MUST refuse and poison CoreHealth.
                # Option A (no manual lambda tool shortcut): ext.tools.list omits it and ext.plugin.call refuses.
                gil_health = CoreHealth()
                gil_loader = PluginLoader(
                    pkg["trust"], {"loader_demo": pkg["grant"]}, ReservedEffects(), gil_health, gil_probe=real_probe,
                )
                with self.assertRaises(PluginRefused) as gil_refused:
                    gil_loader.load(disk_manifest, disk_sig, disk_artifact, package_dir=pkg_dir)
                self.assertEqual(gil_refused.exception.code, "core_poisoned_gil_enabled")
                self.assertTrue(str(gil_health.poisoned or "").startswith("gil_enabled_after_load:"))
                self.assertEqual(len(gil_loader.active_plugins()), 0)
                with rt.checked_api() as api:
                    listed = api.call("ext.tools.list", {})
                    self.assertEqual(listed["code"], "ok", listed)
                    self.assertNotIn("plugin_loader_demo_transform", [t["mcp_name"] for t in listed["plugin_tools"]])
                    refused = api.call("ext.plugin.call", {"mcp_name": "plugin_loader_demo_transform", "arguments": {"text": "gv10b"}})
                    self.assertEqual((refused["code"], refused["reason"], rt.server.accepted), ("scope_refused", "tool_not_granted", 1))

            live_ep = rt.endpoint_path
            for engine in ("claude_code", "codex", "opencode"):
                with prepare_engine_mcp(engine, {"route": {"mcp_socket": live_ep, "mcp_config_dir": str(cfg_dir)}}, {}) as inj:
                    self.assertTrue(inj.active)
                    assert inj.config_path is not None and inj.spec is not None
                    parsed = json.loads(Path(inj.config_path).read_text(encoding="ascii"))
                    if engine == "opencode":
                        self.assertEqual(set(parsed), {"mcp"})
                        rec = parsed["mcp"]["recursion"]
                        self.assertEqual((rec["type"], rec["enabled"]), ("local", True))
                        self.assertEqual(rec["command"], [sys.executable, "-m", MCP_MODULE, "--socket", live_ep])
                        self.assertEqual((rec["environment"][ENV_MCP_EXTENSIONS], rec["environment"][ENV_CONTROL_SOCKET]), ("1", live_ep))
                    else:
                        rec = parsed["mcpServers"]["recursion"]
                        self.assertEqual((rec["command"], rec["args"]), (sys.executable, ["-m", MCP_MODULE, "--socket", live_ep]))
                        self.assertEqual((rec["env"][ENV_MCP_EXTENSIONS], rec["env"][ENV_CONTROL_SOCKET]), ("1", live_ep))
            self.assertEqual(os.listdir(cfg_dir), [])

    def test_crossos_cli_module_mcp_stdio_17_tool_inventory_and_approval_digest_over_real_transport(self) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="gv10b-ext-mcp-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        state_dir, runtime_dir = Path(tmp_dir) / "state", Path(tmp_dir) / "runtime"
        pkg_t = _write_disk_plugin_package(Path(tmp_dir) / "pkg_transform", plugin_id="loader_demo", source_text=_TRANSFORM_PLUGIN_SRC)
        pkg_o = _write_disk_plugin_package(Path(tmp_dir) / "pkg_ops", plugin_id="ops", source_text=_ORDER_PLUGIN_SRC)

        health = CoreHealth()
        gate = ApprovalGate(
            draw=lambda _aid, _digest, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
            clock=lambda: 1000,
        )
        breaker_path = os.path.join(tmp_dir, "breaker.sqlite3")
        create_breaker_store(breaker_path)
        breaker = ConnectionBreaker(breaker_path)
        self.addCleanup(breaker.close)
        breaker.bind_run("run-gv10b", "conn-gv10b", "ops", "sim", "sim-1")

        seen_orders: list[dict] = []
        with compose_local_runtime(state_dir, runtime_dir) as rt:
            provider = mcp_hooks.provider_of(rt.hooks)
            host: PluginHost | None = None
            try:
                if FREE_THREADED:
                    _loader, (_loaded_t, loaded_ops), host, added = _bind_real_plugin_host_or_loader(
                        [pkg_t, pkg_o], registry=provider.runtime.plugins, config_root=Path(tmp_dir) / "host_cfg",
                        state_root=rt.state_dir, health=health, gate=gate, breaker=breaker,
                    )
                    if sys.platform.startswith("linux"):
                        self.assertIsNotNone(host)
                    self.assertEqual(added, 2)
                    seen_orders = loaded_ops.module.SEEN
                else:
                    # Option A: never register hand-wired lambda plugin shortcuts on GIL builds.
                    provider.runtime.plugins.set_security(health=health, gate=gate, breaker=breaker, gil_probe=GilProbe())

                _register_six_inventory_tools(provider.runtime.plugins)
                provider.runtime.mcp_client.register_server(
                    AllowlistedMcpServer(server_id="peer-1", transport="pipe", stream_factory=_pipe_peer_factory("live-peer-1"))
                )

                proc, client = _start_live_mcp_stdio(self, rt.endpoint_path)
                tool_names = [t["name"] for t in client.list_tools(deadline_s=8.0)]
                self.assertGreaterEqual(len(tool_names), 17, tool_names)
                expected_names = (
                    _BASE_17_TOOLS | {"plugin_loader_demo_transform", "plugin_ops_submit_order"}
                    if FREE_THREADED else _BASE_17_TOOLS
                )
                self.assertTrue(expected_names <= set(tool_names))

                cm = client.call_tool(
                    "recursion_codemode_run_cell",
                    {"source": "result = {'sum': sum(inputs['v'])}", "inputs": {"v": [5, 7]}, "grants": "kv.v"},
                )
                self.assertFalse(cm["isError"], cm)
                self.assertEqual(cm["structuredContent"]["result"], {"sum": 12})

                ext = client.call_tool(
                    "recursion_mcp_client_call",
                    {"server_id": "peer-1", "action": "call_tool", "tool_name": "recursion_run_list", "arguments": {}},
                )
                self.assertFalse(ext["isError"], ext)
                self.assertEqual(ext["structuredContent"]["result"]["structuredContent"]["runs"][0]["run_id"], "live-peer-1")

                safe_effect = build_plugin_effect(
                    plugin_id="ops", tool_name="submit_order", kind="order.submit", run_id="run-gv10b",
                    connection="conn-gv10b", scope=_SCOPE, currency="USD", amount_minor=200, arguments={"qty": 2},
                )
                forged_effect = build_plugin_effect(
                    plugin_id="ops", tool_name="submit_order", kind="order.submit", run_id="run-gv10b",
                    connection="conn-gv10b", scope=_SCOPE, currency="USD", amount_minor=200, arguments={"qty": 99},
                )
                self.assertIn("arguments_sha256", safe_effect["payload"])
                self.assertNotEqual(safe_effect["payload"]["arguments_sha256"], forged_effect["payload"]["arguments_sha256"])

                if FREE_THREADED:
                    dyn = client.call_tool("plugin_loader_demo_transform", {"text": "gv10b-live"})
                    self.assertFalse(dyn["isError"], dyn)
                    self.assertEqual(dyn["structuredContent"]["result"], {"upper": "GV10B-LIVE"})

                    no_apr = client.call_tool("plugin_ops_submit_order", {"qty": 2})
                    self.assertEqual((no_apr["isError"], no_apr["structuredContent"]["reason"]), (True, "approval_required"))

                    approval_id, digest = gate.request(safe_effect)
                    gate.decide(approval_id, digest, "op-secret", True)

                    tampered = client.call_tool("plugin_ops_submit_order", {"qty": 99, "approval_id": approval_id, "effect": safe_effect})
                    self.assertEqual((tampered["isError"], tampered["structuredContent"]["reason"]), (True, "effect_arguments_mismatch"))

                    forged = client.call_tool(
                        "recursion_plugin_tool_call",
                        {"plugin_id": "ops", "tool_name": "submit_order", "arguments": {"qty": 99},
                         "approval_id": approval_id, "effect": forged_effect},
                    )
                    self.assertEqual((forged["isError"], forged["structuredContent"]["reason"], seen_orders), (True, "approval_digest_mismatch", []))

                    ok = client.call_tool("plugin_ops_submit_order", {"qty": 2, "approval_id": approval_id, "effect": safe_effect})
                    self.assertFalse(ok["isError"], ok)
                    self.assertEqual((ok["structuredContent"]["result"], ok["structuredContent"]["approval_digest"]), ({"accepted": True, "qty": 2}, digest))

                    replay = client.call_tool("plugin_ops_submit_order", {"qty": 2, "approval_id": approval_id, "effect": safe_effect})
                    self.assertEqual((replay["isError"], replay["structuredContent"]["reason"]), (True, "approval_replayed"))
                else:
                    self.assertNotIn("plugin_loader_demo_transform", tool_names)
                    self.assertNotIn("plugin_ops_submit_order", tool_names)
                    no_shortcut = client.call_tool(
                        "recursion_plugin_tool_call",
                        {"plugin_id": "loader_demo", "tool_name": "transform", "arguments": {"text": "gv10b-live"}},
                    )
                    self.assertEqual((no_shortcut["isError"], no_shortcut["structuredContent"]["reason"]), (True, "tool_not_granted"))

                    with self.assertRaises(PluginRefused) as missing_err:
                        gate.take("apr-missing", safe_effect)
                    self.assertEqual(missing_err.exception.code, "approval_required")
                    approval_id, digest = gate.request(safe_effect)
                    with self.assertRaises(PluginRefused) as pending_err:
                        gate.take(approval_id, safe_effect)
                    self.assertEqual(pending_err.exception.code, "approval_not_granted")
                    gate.decide(approval_id, digest, "op-secret", True)
                    with self.assertRaises(PluginRefused) as forged_err:
                        gate.take(approval_id, forged_effect)
                    self.assertEqual(forged_err.exception.code, "approval_digest_mismatch")
                    self.assertEqual(gate.take(approval_id, safe_effect), digest)
                    with self.assertRaises(PluginRefused) as replay_err:
                        gate.take(approval_id, safe_effect)
                    self.assertEqual(replay_err.exception.code, "approval_replayed")
                    no_ops = client.call_tool(
                        "recursion_plugin_tool_call",
                        {"plugin_id": "ops", "tool_name": "submit_order", "arguments": {"qty": 2},
                         "approval_id": approval_id, "effect": safe_effect},
                    )
                    self.assertEqual((no_ops["isError"], no_ops["structuredContent"]["reason"]), (True, "tool_not_granted"))

                client.close()
                self.assertEqual(proc.wait(timeout=8), 0)
            finally:
                if host is not None:
                    host.close()

    def test_codemode_cell_widget_bridge_and_s0_host_only_refusal(self) -> None:
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        runtime.codemode.register_host_tool("double", lambda args: {"v": args["n"] * 2})
        dispatcher = extension_tools.make_dispatcher(runtime=runtime)

        cell = dispatcher(
            None, "recursion_codemode_run_cell",
            {"source": "val = call('double', {'n': inputs['n']})\nresult = {'v': val['v'], 'hidden': 'secret' not in inputs}\n",
             "inputs": {"n": 21, "secret": "never-granted"}, "grants": "kv.n, tool.double", "mode": "inprocess"},
        )
        self.assertFalse(cell["isError"], cell)
        self.assertEqual(cell["structuredContent"]["result"], {"v": 42, "hidden": True})

        widget = dispatcher(
            None, "recursion_codemode_run_cell",
            {"source": (
                "emit_widget({'kind': 'table', 'id': 'cmp', 'title': 'Probe metrics', "
                "'columns': [{'id': 'k', 'label': 'Key', 'kind': 'text'}], "
                "'rows': [{'id': 'r1', 'cells': ['ok'], 'provenance': 'https://example.org/p'}], "
                "'sort_key': 'k'})\nresult = 'published'"
            ), "grants": "widget.comparisontable", "publish_widget": "yes", "run_id": "gv10b-w", "human": "op-1"},
        )
        self.assertFalse(widget["isError"], widget)
        self.assertEqual(widget["structuredContent"]["widget_bridge"]["status"], "OK")
        self.assertEqual(widget["structuredContent"]["widget_bridge"]["archetype"], "ComparisonTable")

        approval_widget = dispatcher(
            None, "recursion_codemode_run_cell",
            {"source": (
                "emit_widget({'kind': 'approval', 'title': 'Confirm', 'summary': 'S0 check', "
                "'actions': [{'action_id': 'go', 'label': 'Go'}]})\nresult = 'asked'"
            ), "publish_widget": "yes"},
        )
        self.assertEqual(approval_widget["structuredContent"]["widget_bridge"]["status"], "S0_APPROVAL_REQUESTED")
        self.assertEqual(approval_widget["structuredContent"]["widget_bridge"]["owner"], "host")

        for bad_grant in ("host.exec", "approved", "kv.a,host"):
            refused = dispatcher(None, "recursion_codemode_run_cell", {"source": "result = 1", "grants": bad_grant})
            self.assertTrue(refused["isError"], bad_grant)
            self.assertEqual(
                (refused["structuredContent"]["code"], refused["structuredContent"]["refused"]),
                ("scope_refused", "reserved_in_grant"),
            )

        bad_src = dispatcher(None, "recursion_codemode_run_cell", {"source": "import os\nresult = 1"})
        self.assertTrue(bad_src["isError"])
        self.assertTrue(bad_src["structuredContent"]["refused"].startswith("LINT_"))

    def test_allowlisted_external_mcp_client_bridge(self) -> None:
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        runtime.mcp_client.register_server(
            AllowlistedMcpServer(
                server_id="gv10b-peer", transport="pipe",
                stream_factory=_pipe_peer_factory("gv10b-peer-run-1"),
                allowed_tools=frozenset({"recursion_run_list"}),
            )
        )
        dispatcher = extension_tools.make_dispatcher(runtime=runtime)
        listed = dispatcher(None, "recursion_mcp_client_call", {"server_id": "gv10b-peer", "action": "list_tools"})
        self.assertFalse(listed["isError"], listed)
        self.assertIn("recursion_run_list", [t["name"] for t in listed["structuredContent"]["tools"]])

        called = dispatcher(None, "recursion_mcp_client_call", {"server_id": "gv10b-peer", "action": "call_tool", "tool_name": "recursion_run_list", "arguments": {}})
        self.assertFalse(called["isError"], called)
        self.assertEqual(called["structuredContent"]["result"]["structuredContent"]["runs"][0]["run_id"], "gv10b-peer-run-1")

        blocked = dispatcher(None, "recursion_mcp_client_call", {"server_id": "gv10b-peer", "action": "call_tool", "tool_name": "recursion_run_stop", "arguments": {"run_id": "x"}})
        self.assertTrue(blocked["isError"] and blocked["structuredContent"]["reason"] == "tool_not_allowlisted")

        unlisted = dispatcher(None, "recursion_mcp_client_call", {"server_id": "unknown-srv", "action": "list_tools"})
        self.assertTrue(unlisted["isError"] and unlisted["structuredContent"]["code"] == "address_refused")

    def test_hyperopt_extension_load_ms_bound(self) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="gv10b-ext-bench-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        state_dir, runtime_dir = Path(tmp_dir) / "state", Path(tmp_dir) / "runtime"
        pkg = _write_disk_plugin_package(Path(tmp_dir) / "pkg_bench_ext", plugin_id="bench_ext", source_text=_BENCH_PLUGIN_SRC)
        bench_manifest = parse_manifest(Path(pkg["manifest_path"]).read_bytes())
        bench_sig = Path(pkg["sig_path"]).read_text(encoding="ascii").strip() if pkg["sig_path"] else None
        sig_verified = _verify_ed25519_package_signature(self, pkg, bench_manifest, bench_sig)
        platform_unsupported_verified = False
        if os.name == "nt":
            with self.assertRaises(PlatformUnsupported):
                PluginHost(Path(tmp_dir) / "bench_win_cfg", state_dir, gil_probe=GilProbe())
            platform_unsupported_verified = True
        required_tools = set(_BASE_17_TOOLS) | ({"plugin_bench_ext_echo"} if FREE_THREADED else set())

        with compose_local_runtime(state_dir, runtime_dir) as rt:
            provider = mcp_hooks.provider_of(rt.hooks)
            transport_kind = rt.transport_kind
            _register_six_inventory_tools(provider.runtime.plugins)
            if FREE_THREADED:
                _init_ldr, _init_loaded, init_host, init_added = _bind_real_plugin_host_or_loader(
                    [pkg], registry=provider.runtime.plugins, config_root=Path(tmp_dir) / "bench_host_cfg",
                    state_root=rt.state_dir, health=CoreHealth(),
                )
                if init_host is not None:
                    init_host.close()
                self.assertEqual(init_added, 1)
            else:
                gil_loader = PluginLoader(pkg["trust"], {"bench_ext": pkg["grant"]}, ReservedEffects(), CoreHealth(), gil_probe=GilProbe())
                with self.assertRaises(PluginRefused) as gil_err:
                    gil_loader.load(
                        Path(pkg["manifest_path"]).read_bytes(), Path(pkg["sig_path"]).read_text(encoding="ascii").strip(),
                        Path(pkg["artifact_path"]).read_bytes(), package_dir=Path(pkg["pkg_dir"]),
                    )
                self.assertEqual(gil_err.exception.code, "core_poisoned_gil_enabled")

            proc, client = _start_live_mcp_stdio(self, rt.endpoint_path)
            host_used, tool_inventory_count = False, 0

            def _one_load(idx: int) -> float:
                nonlocal host_used, tool_inventory_count
                t0 = time.perf_counter()
                if FREE_THREADED:
                    _ldr, _loaded, host, added = _bind_real_plugin_host_or_loader(
                        [pkg], registry=provider.runtime.plugins, config_root=Path(tmp_dir) / "bench_host_cfg",
                        state_root=rt.state_dir, health=CoreHealth(),
                    )
                    try:
                        if sys.platform.startswith("linux"):
                            self.assertIsNotNone(host)
                        if host is not None:
                            host_used = True
                    finally:
                        if host is not None:
                            host.close()
                    self.assertEqual(added, 1)
                table = extension_tools.composed_extension_tool_table(rt.control)
                polyglot_abi.admit(
                    polyglot_abi.Declaration(needs=("cap.read_0",)),
                    polyglot_abi.HostGrant(capabilities=("cap.read_0",)),
                ).check_use("cap.read_0")
                listed = client.list_tools(deadline_s=5.0)
                cm = client.call_tool(
                    "recursion_codemode_run_cell",
                    {"source": "result = inputs['x'] + 1", "inputs": {"x": idx}, "grants": "kv.x"},
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                tool_inventory_count = len(listed)
                self.assertGreaterEqual(len(table), 17)
                self.assertEqual(len(listed), len(table))
                self.assertTrue(required_tools <= {t["name"] for t in listed})
                self.assertFalse(cm["isError"], cm)
                self.assertEqual(cm["structuredContent"]["result"], idx + 1)
                return elapsed_ms

            for w_i in range(6):
                _one_load(w_i)
            sample_count, rounds = 50, 1
            samples_ms = sorted(_one_load(i) for i in range(sample_count))
            client.close()
            self.assertEqual(proc.wait(timeout=8), 0)
            server_accepted = rt.server.accepted

        p95_ms = _percentile(samples_ms, 0.95)
        median_ms = samples_ms[len(samples_ms) // 2]
        limit_ms = 15.0
        expected_host = FREE_THREADED and sys.platform.startswith("linux")
        host_ok = host_used is expected_host
        passed = (p95_ms <= limit_ms) and sig_verified and host_ok
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        metrics = {
            "probe": "model_consumes_harness_extensions", "metric": "load_ms",
            "value": round(p95_ms, 3), "p95_ms": round(p95_ms, 3), "median_ms": round(median_ms, 3),
            "limit": limit_ms, "unit": "ms", "samples": sample_count, "warmups": 6, "rounds": rounds,
            "real_gil_probe": True, "gil_refusal_verified": not FREE_THREADED,
            "platform_unsupported_verified": platform_unsupported_verified,
            "plugin_loaded_from_disk": FREE_THREADED, "plugin_host_used": host_used,
            "manual_tool_shortcut_used": False,
            "signature_verified": sig_verified, "tool_inventory_count": tool_inventory_count,
            "real_local_transport": True, "transport_kind": transport_kind,
            "server_accepted": server_accepted,
            "sqlite_version": sqlite_ver, "sqlite_stubbed": sqlite_stubbed,
            "passed": passed,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertTrue(sig_verified)
        self.assertTrue(host_ok, f"plugin_host_used={host_used} expected={expected_host}")
        self.assertLessEqual(p95_ms, limit_ms, f"load_ms p95={p95_ms:.3f}ms exceeded {limit_ms}ms")


if __name__ == "__main__":
    unittest.main()
