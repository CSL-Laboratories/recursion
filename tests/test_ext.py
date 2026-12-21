"""Stage-2 executable probe: live PluginHost/PluginLoader, GIL gate, MCP extensions, and load_ms bound."""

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
from recursion_core.daemon._crossos_plugins import build_crossos_plugin_host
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
from recursion_core.plugin_security.errors import Refused as SecurityRefused
from recursion_core.plugin_security.manifest import parse_manifest
from recursion_core.plugin_security.runtime import GilProbe
from recursion_core.plugin_security.signing import key_id
from recursion_core.routes._mcp_inject import ENV_CONTROL_SOCKET, ENV_MCP_EXTENSIONS, MCP_MODULE, prepare_engine_mcp

HANG_GUARD_S = 15.0
FREE_THREADED = hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()
_SCOPE = {"account": "acct-gv10b", "venue": "sim", "contract_family": "spot", "adapter": "paper", "environment": "paper"}

_INVENTORY_PLUGIN_SRC = (
    "def _make_echo(idx):\n"
    "    def _echo(args):\n"
    "        return {'idx': idx, 'v': str(args.get('v', ''))}\n"
    "    return _echo\n\n"
    "def mcp_tools():\n"
    "    s = {'type': 'object', 'properties': {'v': {'type': 'string'}}, 'additionalProperties': False}\n"
    "    return [{'name': f'echo_{i}', 'handler': _make_echo(i), 'needs': ('plugin.tool',), 'inputSchema': s} for i in range(6)]\n"
)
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

_CORE_11_TOOLS = frozenset({
    "recursion_run_list", "recursion_run_status", "recursion_run_start", "recursion_run_stop",
    "spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message",
    "recursion_codemode_run_cell", "recursion_plugin_tool_call", "recursion_mcp_client_call",
})
_INVENTORY_PLUGIN_TOOLS = frozenset(f"plugin_inv_echo_{i}" for i in range(6))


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


def _chmod_private(path: Path, mode: int) -> None:
    if os.name != "nt":
        os.chmod(path, mode)


def _short_tempdir(prefix: str) -> str:
    path = tempfile.mkdtemp(prefix=prefix, dir="/tmp" if sys.platform == "darwin" else None)
    _chmod_private(Path(path), 0o700)
    return path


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


def _blocked_tool_probe(args: dict[str, object]) -> dict[str, object]:
    return dict(args)


def _double_host_tool(args: dict[str, int]) -> dict[str, int]:
    return {"v": args["n"] * 2}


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
        t = threading.Thread(target=lambda: (server.serve(peer_api, s_in, s_out), done.set()), name="gv12b-ext-peer", daemon=True)
        t.start()

        def _tear_down() -> None:
            done.wait(HANG_GUARD_S)
            t.join(timeout=HANG_GUARD_S)
            for st in (s_out, s_in):
                with contextlib.suppress(OSError):
                    st.close()
        return c_in, c_out, _tear_down

    return _factory


def _verify_ed25519_package_signature(test: unittest.TestCase, pkg: dict[str, object]) -> bool:
    """Verify real Ed25519 signature via TrustStore (valid + tampered byte refusal); never degrade."""
    test.assertTrue(pkg["signed"], "Ed25519 signing backend is required; unsigned fallback is refused")
    parsed_manifest = parse_manifest(Path(pkg["manifest_path"]).read_bytes())
    disk_sig = Path(pkg["sig_path"]).read_text(encoding="ascii").strip()
    trust = pkg["trust"]
    test.assertEqual(trust.classify(parsed_manifest, disk_sig)[:2], ("signed", pkg["dev_kid"]))
    flipped = ("00" if disk_sig.startswith("ff") else "ff") + disk_sig[2:]
    test.assertEqual(trust.classify(parsed_manifest, flipped)[:2], ("unsigned", None))
    return True


def _write_plugin_config_dir(
    config_dir: Path, specs: list[tuple[str, str, tuple[str, ...]]],
) -> dict[str, object]:
    """Create a private 0700 ``PluginHost`` config_dir with real Ed25519-signed plugins and ``install.json``."""
    if not signing.backend_available():
        raise RuntimeError("Ed25519 cryptography signing backend is required for extension probe")
    plugins_root = config_dir / "plugins"
    for d in (config_dir, plugins_root):
        d.mkdir(parents=True, exist_ok=True)
        _chmod_private(d, 0o700)
    priv_cls, ser = signing.signing_backend()
    packages: dict[str, dict[str, object]] = {}
    trusted_keys: dict[str, str] = {}
    grants: list[dict[str, object]] = []
    for plugin_id, source_text, perms in specs:
        pkg_dir = plugins_root / plugin_id
        pkg_dir.mkdir(parents=True, exist_ok=True)
        _chmod_private(pkg_dir, 0o700)
        artifact = source_text.encode("utf-8")
        digest = hashlib.sha256(artifact).hexdigest()
        priv = priv_cls.generate()
        dev_pub = priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
        dev_kid = key_id(dev_pub)
        manifest_bytes = canonical({
            "schema": "csl-plugin-manifest/1", "plugin_id": plugin_id, "version": "1.0.0",
            "runtime": "python-sandboxed/1", "interface": "csl-plugin-api/1",
            "artifact_sha256": digest, "dependency_lock_sha256": None, "install_scripts": [],
            "developer_key": dev_pub, "permissions": list(perms),
            "network_destinations": [], "credential_refs": [], "files": {"plugin.py": digest},
        })
        art_path, man_path, sig_path = pkg_dir / "plugin.py", pkg_dir / "manifest.json", pkg_dir / "manifest.sig"
        art_path.write_bytes(artifact)
        man_path.write_bytes(manifest_bytes)
        sig_path.write_text(priv.sign(manifest_bytes).hex() + "\n", encoding="ascii")
        for fp in (art_path, man_path, sig_path):
            _chmod_private(fp, 0o600)
        packages[plugin_id] = {
            "pkg_dir": pkg_dir, "plugin_id": plugin_id, "digest": digest, "dev_pub": dev_pub, "dev_kid": dev_kid,
            "signed": True, "trust": TrustStore({"dev": dev_pub}), "grant": Grant(plugin_id, digest, dev_kid, perms),
            "permissions": perms, "manifest_path": man_path, "sig_path": sig_path, "artifact_path": art_path,
        }
        trusted_keys[f"dev_{plugin_id}"] = dev_pub
        grants.append({"plugin_id": plugin_id, "artifact_sha256": digest, "signer_key_id": dev_kid, "permissions": list(perms)})
    install_path = plugins_root / "install.json"
    install_path.write_text(json.dumps({"trusted_keys": trusted_keys, "grants": grants}, sort_keys=True), encoding="utf-8")
    _chmod_private(install_path, 0o600)
    return {"config_dir": config_dir, "plugins_root": plugins_root, "install_path": install_path, "packages": packages}


class _LoaderHostAdapter:
    """Host adapter binding a real ``PluginLoader`` into ``PluginToolRegistry.bind_plugin_host`` off-Linux."""

    def __init__(self, loader: PluginLoader, health: CoreHealth, gil_probe: GilProbe, gate: ApprovalGate | None = None) -> None:
        self.loader, self.health, self._gil, self.gate, self.core = loader, health, gil_probe, gate, None

    def _guarded(self, fn, *args):
        try:
            return fn(*args)
        finally:
            if self._gil.gil_enabled():
                self.health.poison("gil_enabled_after_plugin_call")


def _bind_nonlinux_loader_adapter(
    cfg: dict[str, object], *, registry: PluginToolRegistry,
    gate: ApprovalGate | None = None, breaker: ConnectionBreaker | None = None,
) -> tuple[PluginLoader, dict[str, object], int]:
    """Load real signed on-disk plugins via ``PluginLoader`` + ``_LoaderHostAdapter`` -> ``bind_plugin_host``."""
    assert FREE_THREADED and not sys.platform.startswith("linux")
    install_doc = json.loads(Path(cfg["install_path"]).read_text(encoding="utf-8"))
    trust = TrustStore(install_doc["trusted_keys"])
    grants = {g["plugin_id"]: Grant(g["plugin_id"], g["artifact_sha256"], g["signer_key_id"], tuple(g["permissions"])) for g in install_doc["grants"]}
    health, probe = CoreHealth(), GilProbe()
    loader = PluginLoader(trust, grants, ReservedEffects(), health, gil_probe=probe)
    loaded_by_id: dict[str, object] = {}
    packages: dict[str, dict[str, object]] = cfg["packages"]  # type: ignore[assignment]
    for plugin_id, pkg in sorted(packages.items()):
        sig = Path(pkg["sig_path"]).read_text(encoding="ascii").strip()
        loaded_by_id[plugin_id] = loader.load(
            Path(pkg["manifest_path"]).read_bytes(), sig, Path(pkg["artifact_path"]).read_bytes(), package_dir=Path(pkg["pkg_dir"]),
        )
    added = registry.bind_plugin_host(_LoaderHostAdapter(loader, health, probe, gate=gate))
    registry.set_security(gate=gate, breaker=breaker, gil_probe=probe, require_free_threaded=True)
    return loader, loaded_by_id, added


def _assert_compose_plugin_binding(test: unittest.TestCase, rt, plugins_reg: PluginToolRegistry) -> None:
    test.assertTrue(plugins_reg.require_free_threaded)
    test.assertFalse(plugins_reg.has_unmanaged_tools())
    if sys.platform.startswith("linux"):
        test.assertIsInstance(rt.plugins, PluginHost)
        test.assertIs(plugins_reg.plugin_host, rt.plugins)
    else:
        test.assertIsNone(rt.plugins)


def _assert_loader_refusal_code(test: unittest.TestCase, exc: SecurityRefused, expected: str) -> None:
    if FREE_THREADED:
        test.assertEqual(exc.code, expected)
    else:
        test.assertEqual(exc.code, "core_poisoned_gil_enabled")
        test.assertIsInstance(exc.__cause__, SecurityRefused)
        test.assertEqual(exc.__cause__.code, expected)


def _assert_live_gil_refusal(
    test: unittest.TestCase, rt, plugins_reg: PluginToolRegistry, reply: dict[str, object], *, first_call: bool,
) -> bool:
    """Assert live daemon GIL refusal via CoreHealth + GilProbe on both Linux PluginHost and Windows/macOS."""
    test.assertEqual(reply.get("code"), "scope_refused", reply)
    reason, detail = str(reply.get("reason") or ""), str(reply.get("detail") or "")
    poisoned = str(plugins_reg.health.poisoned or "")
    if rt.plugins is not None:
        refused_gil = any(r.get("state") == "refused" and r.get("code") == "core_poisoned_gil_enabled" for r in rt.plugins.records)
        test.assertTrue(refused_gil, rt.plugins.records)
        test.assertTrue(poisoned.startswith("gil_enabled_after_load:"), poisoned)
        test.assertIn(reason, ("core_poisoned_gil_enabled", "core_poisoned_restart_required"), reply)
        if reason == "core_poisoned_restart_required":
            test.assertTrue(detail.startswith("gil_enabled_after_load:"), reply)
        return refused_gil and poisoned.startswith("gil_enabled_") and reply.get("code") == "scope_refused"
    if first_call:
        test.assertEqual(reason, "core_poisoned_gil_enabled", reply)
    else:
        test.assertEqual(reason, "core_poisoned_restart_required", reply)
        test.assertTrue(detail.startswith("gil_enabled_"), reply)
    test.assertTrue(poisoned.startswith("gil_enabled_"), poisoned)
    return reply.get("code") == "scope_refused" and poisoned.startswith("gil_enabled_") and (
        reason == "core_poisoned_gil_enabled" or detail.startswith("gil_enabled_")
    )


def _assert_gate_refused(test: unittest.TestCase, gate: ApprovalGate, aid: str, eff: dict, code: str) -> None:
    with test.assertRaises(SecurityRefused) as err:
        gate.take(aid, eff)
    test.assertEqual(err.exception.code, code)


def _assert_register_tool_gil_refused(test: unittest.TestCase, plugins_reg: PluginToolRegistry) -> None:
    with test.assertRaises(SecurityRefused) as err:
        plugins_reg.register_tool(
            plugin_id="unsigned_probe", tool_name="blocked", handler=_blocked_tool_probe,
            declaration=polyglot_abi.Declaration(needs=("plugin.tool",)),
            grant=polyglot_abi.HostGrant(capabilities=("plugin.tool",)),
        )
    test.assertEqual(err.exception.code, "core_poisoned_gil_enabled")
    test.assertTrue(str(plugins_reg.health.poisoned or "").startswith("gil_enabled_"))


def _start_live_mcp_stdio(test: unittest.TestCase, endpoint_path: str):
    mcp_inj = prepare_engine_mcp("claude_code", {"route": {"mcp_socket": endpoint_path}}, {})
    cfg_ctx = mcp_inj.__enter__()
    test.addCleanup(mcp_inj.__exit__, None, None, None)
    assert cfg_ctx.config_path is not None
    srv_cfg = json.loads(Path(cfg_ctx.config_path).read_text(encoding="ascii"))["mcpServers"]["recursion"]
    env = {**os.environ, **srv_cfg["env"]}
    env.pop("RECURSION_MCP_HOST_TOOLS", None)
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
        tmp_dir = _short_tempdir("gv12b-ext-disk-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        root = Path(tmp_dir)
        state_dir, runtime_dir, cfg_dir = root / "state", root / "runtime", root / "mcp_cfg"
        cfg_dir.mkdir(parents=True)
        _chmod_private(cfg_dir, 0o700)

        plugin_cfg = _write_plugin_config_dir(
            root / "host_cfg",
            [("inv", _INVENTORY_PLUGIN_SRC, ("read", "tool")), ("loader_demo", _TRANSFORM_PLUGIN_SRC, ("read", "tool"))],
        )
        pkgs: dict[str, dict[str, object]] = plugin_cfg["packages"]  # type: ignore[assignment]
        pkg = pkgs["loader_demo"]
        disk_manifest, disk_artifact = Path(pkg["manifest_path"]).read_bytes(), Path(pkg["artifact_path"]).read_bytes()
        disk_sig, pkg_dir = Path(pkg["sig_path"]).read_text(encoding="ascii").strip(), Path(pkg["pkg_dir"])

        self.assertEqual(parse_manifest(disk_manifest).plugin_id, "loader_demo")
        _verify_ed25519_package_signature(self, pkg)
        _verify_ed25519_package_signature(self, pkgs["inv"])

        with self.assertRaises(polyglot_abi.Refused) as denied_cap:
            polyglot_abi.admit(polyglot_abi.Declaration(needs=("plugin.tool", "network.egress")), polyglot_abi.HostGrant(capabilities=("plugin.tool",)))
        self.assertEqual(denied_cap.exception.code, "not_granted")

        real_probe = GilProbe()
        doc_loader = PluginLoader(pkg["trust"], {"loader_demo": pkg["grant"]}, ReservedEffects(), CoreHealth(), gil_probe=real_probe)
        self.assertTrue(any(f["code"] == "manifest_ok" for f in doc_loader.doctor(disk_manifest, disk_sig, disk_artifact, package_dir=pkg_dir)))

        tamper_loader = PluginLoader(pkg["trust"], {"loader_demo": pkg["grant"]}, ReservedEffects(), CoreHealth(), gil_probe=real_probe)
        with self.assertRaises(SecurityRefused) as tampered:
            tamper_loader.load(disk_manifest, disk_sig, disk_artifact + b"# tampered\n", package_dir=pkg_dir)
        _assert_loader_refusal_code(self, tampered.exception, "artifact_digest_mismatch")

        unbound_loader = PluginLoader(
            TrustStore({}), {"loader_demo": Grant("loader_demo", str(pkg["digest"]), None, ("read", "tool"))},
            ReservedEffects(), CoreHealth(), gil_probe=real_probe,
        )
        with self.assertRaises(SecurityRefused) as unbound:
            unbound_loader.load(disk_manifest, None, disk_artifact, package_dir=pkg_dir)
        _assert_loader_refusal_code(self, unbound.exception, "grant_unbound")

        if os.name == "nt":
            with self.assertRaises(PlatformUnsupported):
                PluginHost(root / "win_cfg", state_dir, gil_probe=real_probe)

        with compose_local_runtime(state_dir, runtime_dir, config_dir=plugin_cfg["config_dir"]) as rt:
            self.assertIsInstance(rt.store, EventStore)
            self.assertGreaterEqual(rt.store.epoch, 1)
            plugins_reg = mcp_hooks.provider_of(rt.hooks).runtime.plugins
            _assert_compose_plugin_binding(self, rt, plugins_reg)

            if FREE_THREADED:
                if sys.platform.startswith("linux"):
                    assert rt.plugins is not None and rt.plugins.loader is not None
                    loaded_map = {p.plugin_id: p for p in rt.plugins.loader.active_plugins()}
                    self.assertEqual(set(loaded_map), {"inv", "loader_demo"})
                else:
                    loader, loaded_map, added = _bind_nonlinux_loader_adapter(plugin_cfg, registry=plugins_reg)
                    self.assertEqual((added, len(loader.active_plugins())), (7, 2))
                for loaded in loaded_map.values():
                    self.assertEqual((loaded.trust, loaded.package_verified), ("signed", True))
                self.assertFalse(plugins_reg.has_unmanaged_tools())
                with rt.checked_api() as api:
                    listed = api.call("ext.tools.list", {})
                    self.assertEqual(listed["code"], "ok", listed)
                    self.assertEqual({t["mcp_name"] for t in listed["plugin_tools"]}, _INVENTORY_PLUGIN_TOOLS | {"plugin_loader_demo_transform"})
                    invoked = api.call("ext.plugin.call", {"mcp_name": "plugin_loader_demo_transform", "arguments": {"text": "gv12b"}})
                    self.assertEqual((invoked["code"], invoked["result"]), ("ok", {"upper": "GV12B"}))
                    inv_echo = api.call("ext.plugin.call", {"mcp_name": "plugin_inv_echo_3", "arguments": {"v": "disk"}})
                    self.assertEqual((inv_echo["code"], inv_echo["result"]), ("ok", {"idx": 3, "v": "disk"}))
                    ungranted = api.call("ext.plugin.call", {
                        "mcp_name": "plugin_loader_demo_transform", "arguments": {"text": "gv12b"}, "requested_capabilities": "network.egress",
                    })
                    self.assertEqual((ungranted["code"], ungranted["reason"], rt.server.accepted), ("scope_refused", "undeclared_capability", 1))
            else:
                with rt.checked_api() as api:
                    listed = api.call("ext.tools.list", {})
                    self.assertEqual((listed["code"], listed["plugin_tools"]), ("ok", []), listed)
                    refused = api.call("ext.plugin.call", {"mcp_name": "plugin_loader_demo_transform", "arguments": {"text": "gv12b"}})
                    self.assertTrue(_assert_live_gil_refusal(self, rt, plugins_reg, refused, first_call=True))
                    _assert_register_tool_gil_refused(self, plugins_reg)
                    self.assertFalse(plugins_reg.has_unmanaged_tools())
                    self.assertEqual(rt.server.accepted, 1)

            live_ep = rt.endpoint_path
            for engine in ("claude_code", "codex", "opencode"):
                with prepare_engine_mcp(engine, {"route": {"mcp_socket": live_ep, "mcp_config_dir": str(cfg_dir)}}, {}) as inj:
                    self.assertTrue(inj.active and inj.config_path is not None and inj.spec is not None)
                    parsed = json.loads(Path(inj.config_path).read_text(encoding="ascii"))
                    if engine == "opencode":
                        rec = parsed["mcp"]["recursion"]
                        self.assertEqual((set(parsed), rec["type"], rec["enabled"]), ({"mcp"}, "local", True))
                        self.assertEqual(rec["command"], [sys.executable, "-m", MCP_MODULE, "--socket", live_ep])
                        self.assertEqual((rec["environment"][ENV_MCP_EXTENSIONS], rec["environment"][ENV_CONTROL_SOCKET]), ("1", live_ep))
                    else:
                        rec = parsed["mcpServers"]["recursion"]
                        self.assertEqual((rec["command"], rec["args"]), (sys.executable, ["-m", MCP_MODULE, "--socket", live_ep]))
                        self.assertEqual((rec["env"][ENV_MCP_EXTENSIONS], rec["env"][ENV_CONTROL_SOCKET]), ("1", live_ep))
            self.assertEqual(os.listdir(cfg_dir), [])

    def test_crossos_cli_module_mcp_stdio_17_tool_inventory_and_approval_digest_over_real_transport(self) -> None:
        tmp_dir = _short_tempdir("gv12b-ext-mcp-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        root = Path(tmp_dir)
        state_dir, runtime_dir = root / "state", root / "runtime"
        plugin_cfg = _write_plugin_config_dir(
            root / "host_cfg",
            [("inv", _INVENTORY_PLUGIN_SRC, ("read", "tool")),
             ("loader_demo", _TRANSFORM_PLUGIN_SRC, ("read", "tool")),
             ("ops", _ORDER_PLUGIN_SRC, ("read", "tool"))],
        )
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
        with compose_local_runtime(
            state_dir, runtime_dir, config_dir=plugin_cfg["config_dir"], plugin_options={"breaker": breaker},
        ) as rt:
            provider = mcp_hooks.provider_of(rt.hooks)
            plugins_reg = provider.runtime.plugins
            _assert_compose_plugin_binding(self, rt, plugins_reg)

            if FREE_THREADED:
                if sys.platform.startswith("linux"):
                    assert rt.plugins is not None and rt.plugins.loader is not None
                    plugins_reg.set_security(gate=gate, breaker=breaker)
                    active = {p.plugin_id: p for p in rt.plugins.loader.active_plugins()}
                    self.assertEqual(set(active), {"inv", "loader_demo", "ops"})
                    seen_orders = active["ops"].module.SEEN
                else:
                    _ldr, loaded_map, added = _bind_nonlinux_loader_adapter(plugin_cfg, registry=plugins_reg, gate=gate, breaker=breaker)
                    self.assertEqual(added, 8)
                    seen_orders = loaded_map["ops"].module.SEEN
            else:
                plugins_reg.set_security(gate=gate, breaker=breaker)
            self.assertFalse(plugins_reg.has_unmanaged_tools())

            provider.runtime.mcp_client.register_server(
                AllowlistedMcpServer(server_id="peer-1", transport="pipe", stream_factory=_pipe_peer_factory("live-peer-1"))
            )
            proc, client = _start_live_mcp_stdio(self, rt.endpoint_path)
            tool_names = [t["name"] for t in client.list_tools(deadline_s=8.0)]
            if FREE_THREADED:
                self.assertGreaterEqual(len(tool_names), 17, tool_names)
                self.assertEqual(set(tool_names), _CORE_11_TOOLS | _INVENTORY_PLUGIN_TOOLS | {"plugin_loader_demo_transform", "plugin_ops_submit_order"})
            else:
                self.assertEqual((len(tool_names), set(tool_names)), (11, _CORE_11_TOOLS))

            cm = client.call_tool("recursion_codemode_run_cell", {
                "source": "result = {'sum': sum(inputs['v'])}", "inputs": {"v": [5, 7]}, "grants": "kv.v",
            })
            self.assertEqual((cm["isError"], cm["structuredContent"]["result"]), (False, {"sum": 12}))
            ext = client.call_tool("recursion_mcp_client_call", {
                "server_id": "peer-1", "action": "call_tool", "tool_name": "recursion_run_list", "arguments": {},
            })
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
                inv0 = client.call_tool("plugin_inv_echo_0", {"v": "signed-disk"})
                self.assertEqual((inv0["isError"], inv0["structuredContent"]["result"]), (False, {"idx": 0, "v": "signed-disk"}))
                dyn = client.call_tool("plugin_loader_demo_transform", {"text": "gv12b-live"})
                self.assertEqual((dyn["isError"], dyn["structuredContent"]["result"]), (False, {"upper": "GV12B-LIVE"}))
                no_apr = client.call_tool("plugin_ops_submit_order", {"qty": 2})
                self.assertEqual((no_apr["isError"], no_apr["structuredContent"]["reason"]), (True, "approval_required"))

                approval_id, digest = gate.request(safe_effect)
                gate.decide(approval_id, digest, "op-secret", True)
                tampered = client.call_tool("plugin_ops_submit_order", {"qty": 99, "approval_id": approval_id, "effect": safe_effect})
                self.assertEqual((tampered["isError"], tampered["structuredContent"]["reason"]), (True, "effect_arguments_mismatch"))
                forged = client.call_tool("recursion_plugin_tool_call", {
                    "plugin_id": "ops", "tool_name": "submit_order", "arguments": {"qty": 99},
                    "approval_id": approval_id, "effect": forged_effect,
                })
                self.assertEqual((forged["isError"], forged["structuredContent"]["reason"], seen_orders), (True, "approval_digest_mismatch", []))
                ok = client.call_tool("plugin_ops_submit_order", {"qty": 2, "approval_id": approval_id, "effect": safe_effect})
                self.assertEqual((ok["isError"], ok["structuredContent"]["result"], ok["structuredContent"]["approval_digest"]),
                                 (False, {"accepted": True, "qty": 2}, digest))
                replay = client.call_tool("plugin_ops_submit_order", {"qty": 2, "approval_id": approval_id, "effect": safe_effect})
                self.assertEqual((replay["isError"], replay["structuredContent"]["reason"]), (True, "approval_replayed"))
            else:
                no_shortcut = client.call_tool("recursion_plugin_tool_call", {
                    "plugin_id": "loader_demo", "tool_name": "transform", "arguments": {"text": "gv12b-live"},
                })
                self.assertTrue(no_shortcut["isError"], no_shortcut)
                self.assertTrue(_assert_live_gil_refusal(self, rt, plugins_reg, no_shortcut["structuredContent"], first_call=True))
                _assert_register_tool_gil_refused(self, plugins_reg)

                _assert_gate_refused(self, gate, "apr-missing", safe_effect, "approval_required")
                approval_id, digest = gate.request(safe_effect)
                _assert_gate_refused(self, gate, approval_id, safe_effect, "approval_not_granted")
                gate.decide(approval_id, digest, "op-secret", True)
                _assert_gate_refused(self, gate, approval_id, forged_effect, "approval_digest_mismatch")
                self.assertEqual(gate.take(approval_id, safe_effect), digest)
                _assert_gate_refused(self, gate, approval_id, safe_effect, "approval_replayed")

                no_ops = client.call_tool("recursion_plugin_tool_call", {
                    "plugin_id": "ops", "tool_name": "submit_order", "arguments": {"qty": 2},
                    "approval_id": approval_id, "effect": safe_effect,
                })
                self.assertTrue(no_ops["isError"], no_ops)
                self.assertTrue(_assert_live_gil_refusal(self, rt, plugins_reg, no_ops["structuredContent"], first_call=False))

            client.close()
            self.assertEqual(proc.wait(timeout=8), 0)

    def test_codemode_cell_widget_bridge_and_s0_host_only_refusal(self) -> None:
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        runtime.codemode.register_host_tool("double", _double_host_tool)
        dispatcher = extension_tools.make_dispatcher(runtime=runtime)
        cell = dispatcher(None, "recursion_codemode_run_cell", {
            "source": "val = call('double', {'n': inputs['n']})\nresult = {'v': val['v'], 'hidden': 'secret' not in inputs}\n",
            "inputs": {"n": 21, "secret": "never-granted"}, "grants": "kv.n, tool.double", "mode": "inprocess",
        })
        self.assertEqual((cell["isError"], cell["structuredContent"]["result"]), (False, {"v": 42, "hidden": True}))
        tbl_src = ("emit_widget({'kind': 'table', 'id': 'cmp', 'title': 'Probe metrics', "
                   "'columns': [{'id': 'k', 'label': 'Key', 'kind': 'text'}], "
                   "'rows': [{'id': 'r1', 'cells': ['ok'], 'provenance': 'https://example.org/p'}], "
                   "'sort_key': 'k'})\nresult = 'published'")
        widget = dispatcher(None, "recursion_codemode_run_cell", {
            "source": tbl_src, "grants": "widget.comparisontable", "publish_widget": "yes", "run_id": "gv10b-w", "human": "op-1",
        })
        self.assertEqual((widget["isError"], widget["structuredContent"]["widget_bridge"]["status"],
                          widget["structuredContent"]["widget_bridge"]["archetype"]), (False, "OK", "ComparisonTable"))
        apr_src = ("emit_widget({'kind': 'approval', 'title': 'Confirm', 'summary': 'S0 check', "
                   "'actions': [{'action_id': 'go', 'label': 'Go'}]})\nresult = 'asked'")
        approval_widget = dispatcher(None, "recursion_codemode_run_cell", {"source": apr_src, "publish_widget": "yes"})
        self.assertEqual((approval_widget["structuredContent"]["widget_bridge"]["status"],
                          approval_widget["structuredContent"]["widget_bridge"]["owner"]), ("S0_APPROVAL_REQUESTED", "host"))
        for bad_grant in ("host.exec", "approved", "kv.a,host"):
            refused = dispatcher(None, "recursion_codemode_run_cell", {"source": "result = 1", "grants": bad_grant})
            self.assertEqual((refused["isError"], refused["structuredContent"]["code"], refused["structuredContent"]["refused"]),
                             (True, "scope_refused", "reserved_in_grant"))
        bad_src = dispatcher(None, "recursion_codemode_run_cell", {"source": "import os\nresult = 1"})
        self.assertTrue(bad_src["isError"] and bad_src["structuredContent"]["refused"].startswith("LINT_"))

    def test_allowlisted_external_mcp_client_bridge(self) -> None:
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        runtime.mcp_client.register_server(AllowlistedMcpServer(
            server_id="gv10b-peer", transport="pipe",
            stream_factory=_pipe_peer_factory("gv10b-peer-run-1"), allowed_tools=frozenset({"recursion_run_list"}),
        ))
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
        tmp_dir = _short_tempdir("gv12b-ext-bench-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        root = Path(tmp_dir)
        state_dir, runtime_dir = root / "state", root / "runtime"
        plugin_cfg = _write_plugin_config_dir(
            root / "host_cfg",
            [("inv", _INVENTORY_PLUGIN_SRC, ("read", "tool")), ("bench_ext", _BENCH_PLUGIN_SRC, ("read", "tool"))],
        )
        pkgs: dict[str, dict[str, object]] = plugin_cfg["packages"]  # type: ignore[assignment]
        sig_verified = _verify_ed25519_package_signature(self, pkgs["inv"]) and _verify_ed25519_package_signature(self, pkgs["bench_ext"])
        platform_unsupported_verified = False
        if os.name == "nt":
            with self.assertRaises(PlatformUnsupported):
                PluginHost(root / "bench_win_cfg", state_dir, gil_probe=GilProbe())
            platform_unsupported_verified = True

        required_tools = (_CORE_11_TOOLS | _INVENTORY_PLUGIN_TOOLS | {"plugin_bench_ext_echo"}) if FREE_THREADED else _CORE_11_TOOLS
        compose_built_plugin_host = plugin_host_used = gil_refusal_verified = real_local_transport = real_gil_probe = False
        manual_tool_shortcut_used = True
        loaded_count = server_accepted = tool_inventory_count = 0
        transport_kind = ""

        with compose_local_runtime(state_dir, runtime_dir, config_dir=plugin_cfg["config_dir"]) as rt:
            plugins_reg = mcp_hooks.provider_of(rt.hooks).runtime.plugins
            transport_kind = rt.transport_kind
            compose_built_plugin_host = rt.plugins is not None
            real_gil_probe = isinstance(plugins_reg._gil_probe, GilProbe)
            _assert_compose_plugin_binding(self, rt, plugins_reg)

            if FREE_THREADED:
                if sys.platform.startswith("linux"):
                    assert rt.plugins is not None and rt.plugins.loader is not None
                    loaded_count = len(rt.plugins.loader.active_plugins())
                    self.assertEqual(loaded_count, 2)
                else:
                    init_ldr, _init_loaded, init_added = _bind_nonlinux_loader_adapter(plugin_cfg, registry=plugins_reg)
                    loaded_count = len(init_ldr.active_plugins())
                    self.assertEqual((loaded_count, init_added), (2, 7))
                plugin_host_used = rt.plugins is not None and loaded_count > 0
                self.assertFalse(plugins_reg.has_unmanaged_tools())
            else:
                with rt.checked_api() as api:
                    listed_ext = api.call("ext.tools.list", {})
                    self.assertEqual((listed_ext["code"], listed_ext["plugin_tools"]), ("ok", []), listed_ext)
                    refused_live = api.call("ext.plugin.call", {"mcp_name": "plugin_bench_ext_echo", "arguments": {"v": "x"}})
                    gil_refusal_verified = _assert_live_gil_refusal(self, rt, plugins_reg, refused_live, first_call=True)
                _assert_register_tool_gil_refused(self, plugins_reg)
                if rt.plugins is not None and rt.plugins.loader is not None:
                    loaded_count = len(rt.plugins.loader.active_plugins())
                self.assertEqual(loaded_count, 0)
                plugin_host_used = rt.plugins is not None and loaded_count > 0

            proc, client = _start_live_mcp_stdio(self, rt.endpoint_path)
            if FREE_THREADED:
                init_echo = client.call_tool("plugin_bench_ext_echo", {"v": "compose"})
                self.assertEqual((init_echo["isError"], init_echo["structuredContent"]["result"]), (False, {"echo": "compose"}))
            else:
                stdio_refused = client.call_tool("recursion_plugin_tool_call", {
                    "plugin_id": "bench_ext", "tool_name": "echo", "arguments": {"v": "x"},
                })
                self.assertTrue(stdio_refused["isError"], stdio_refused)
                gil_refusal_verified = gil_refusal_verified and _assert_live_gil_refusal(
                    self, rt, plugins_reg, stdio_refused["structuredContent"], first_call=False,
                )

            def _one_load(idx: int) -> float:
                nonlocal tool_inventory_count, loaded_count
                fresh_host = None
                try:
                    t0 = time.perf_counter()
                    if FREE_THREADED:
                        if sys.platform.startswith("linux"):
                            fresh_host = build_crossos_plugin_host(state_dir, config_dir=plugin_cfg["config_dir"])
                            assert fresh_host is not None and fresh_host.loader is not None
                            added = plugins_reg.bind_plugin_host(fresh_host)
                            active_n = len(fresh_host.loader.active_plugins())
                        else:
                            ldr, _loaded, added = _bind_nonlinux_loader_adapter(plugin_cfg, registry=plugins_reg)
                            active_n = len(ldr.active_plugins())
                        self.assertFalse(plugins_reg.has_unmanaged_tools())
                        self.assertEqual((active_n, added), (2, 7))
                        loaded_count = active_n
                    table = extension_tools.composed_extension_tool_table(rt.control)
                    polyglot_abi.admit(polyglot_abi.Declaration(needs=("plugin.tool",)),
                                       polyglot_abi.HostGrant(capabilities=("plugin.read", "plugin.tool"))).check_use("plugin.tool")
                    listed = client.list_tools(deadline_s=5.0)
                    if FREE_THREADED:
                        echo_ans = client.call_tool("plugin_bench_ext_echo", {"v": str(idx)})
                        self.assertEqual((echo_ans["isError"], echo_ans["structuredContent"]["result"]), (False, {"echo": str(idx)}))
                    cm = client.call_tool("recursion_codemode_run_cell", {"source": "result = inputs['x'] + 1", "inputs": {"x": idx}, "grants": "kv.x"})
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                finally:
                    if fresh_host is not None:
                        try:
                            plugins_reg.bind_plugin_host(rt.plugins)
                        finally:
                            fresh_host.close()
                tool_inventory_count = len(listed)
                self.assertEqual(len(listed), len(table))
                if FREE_THREADED:
                    self.assertGreaterEqual(len(table), 17)
                    self.assertTrue(required_tools <= {t["name"] for t in listed})
                else:
                    self.assertEqual((len(table), {t["name"] for t in listed}), (11, _CORE_11_TOOLS))
                self.assertEqual((cm["isError"], cm["structuredContent"]["result"]), (False, idx + 1))
                return elapsed_ms

            for w_i in range(6):
                _one_load(w_i)
            sample_count, rounds = 50, 1
            samples_ms = sorted(_one_load(i) for i in range(sample_count))
            plugin_host_used = bool(
                rt.plugins is not None and plugins_reg.plugin_host is rt.plugins
                and rt.plugins.loader is not None and len(rt.plugins.loader.active_plugins()) > 0
            )
            manual_tool_shortcut_used = plugins_reg.has_unmanaged_tools()
            self.assertFalse(manual_tool_shortcut_used)
            client.close()
            self.assertEqual(proc.wait(timeout=8), 0)
            server_accepted = rt.server.accepted
            real_local_transport = isinstance(rt.store, EventStore) and server_accepted >= 1 and transport_kind in ("unix", "loopback_auth")

        p95_ms, median_ms, limit_ms = _percentile(samples_ms, 0.95), samples_ms[len(samples_ms) // 2], 15.0
        plugin_loaded_from_disk = loaded_count > 0
        expected_host = FREE_THREADED and sys.platform.startswith("linux")
        host_ok = plugin_host_used is expected_host
        passed = (p95_ms <= limit_ms) and sig_verified and host_ok and (not manual_tool_shortcut_used) and real_local_transport and real_gil_probe
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        metrics = {
            "probe": "model_consumes_harness_extensions", "metric": "load_ms",
            "value": round(p95_ms, 3), "p95_ms": round(p95_ms, 3), "median_ms": round(median_ms, 3),
            "limit": limit_ms, "unit": "ms", "samples": sample_count, "warmups": 6, "rounds": rounds,
            "real_gil_probe": real_gil_probe, "gil_refusal_verified": gil_refusal_verified,
            "platform_unsupported_verified": platform_unsupported_verified,
            "plugin_loaded_from_disk": plugin_loaded_from_disk, "plugin_host_used": plugin_host_used,
            "compose_built_plugin_host": compose_built_plugin_host, "manual_tool_shortcut_used": manual_tool_shortcut_used,
            "signature_verified": sig_verified, "tool_inventory_count": tool_inventory_count,
            "real_local_transport": real_local_transport, "transport_kind": transport_kind,
            "server_accepted": server_accepted, "sqlite_version": sqlite_ver, "sqlite_stubbed": sqlite_stubbed,
            "passed": passed,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertTrue(sig_verified and real_local_transport and (not manual_tool_shortcut_used))
        self.assertTrue(host_ok, f"plugin_host_used={plugin_host_used} expected={expected_host}")
        self.assertLessEqual(p95_ms, limit_ms, f"load_ms p95={p95_ms:.3f}ms exceeded {limit_ms}ms")


if __name__ == "__main__":
    unittest.main()
