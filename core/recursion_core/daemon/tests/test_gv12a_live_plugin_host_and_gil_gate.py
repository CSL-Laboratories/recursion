"""GV-12a live tests: production PluginHost wiring, daemon GIL gate, flight byte sync, and grok->loop handoff."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.control.mcp import extension_tools
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp._ext_plugins import PluginToolRegistry
from recursion_core.control.methods import canonical_text
from recursion_core.daemon import _crossos_plugins as plugins_mod
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.daemon.launcher import PlatformUnsupported
from recursion_core.daemon.plugins import PluginHost
from recursion_core.events import db as events_db
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import CoreHealth, Refused as SecurityRefused, signing
from recursion_core.plugin_security.canonical import canonical as sec_canonical
from recursion_core.plugin_security.runtime import GilProbe
from recursion_core.plugin_security.signing import key_id
from recursion_core.routes import prompt_cache_plan as pcp
from recursion_core.routes import serving_profile as sp
from recursion_core.workspace._flight_store import FlightBundleStore

FREE_THREADED = hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()
_DROP_ENV_PREFIXES = ("RECURSION_LOOP_", "RECURSION_MCP_")
_DROP_ENV_EXACT = frozenset({"RECURSION_CONTROL_SOCKET", "RECURSION_LOCAL_ENDPOINT", "GROK_HOME"})

_PLUGIN_SOURCE = (
    "def upper_text(args):\n"
    "    return {'upper': str(args['text']).upper()}\n\n"
    "def mcp_tools():\n"
    "    return [{\n"
    "        'name': 'upper_text',\n"
    "        'handler': upper_text,\n"
    "        'needs': ('plugin.tool',),\n"
    "        'inputSchema': {\n"
    "            'type': 'object',\n"
    "            'properties': {'text': {'type': 'string', 'minLength': 1}},\n"
    "            'required': ['text'],\n"
    "            'additionalProperties': False,\n"
    "        },\n"
    "    }]\n"
)

_GROK_PARENT_WORKER = (
    "import sys, time\n"
    "sys.stdin.readline()\n"
    "time.sleep(60)\n"
)


class _FakeGilProbe:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def gil_enabled(self) -> bool:
        return self.enabled


def _short_tempdir(prefix: str) -> str:
    base = "/tmp" if sys.platform == "darwin" else None
    return tempfile.mkdtemp(prefix=prefix, dir=base)


def _rmtree_strict(path: str) -> None:
    if not os.path.exists(path):
        return
    deadline = time.monotonic() + 3.0
    while True:
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _chmod_private(path: Path, mode: int) -> None:
    if os.name != "nt":
        os.chmod(path, mode)


def _owner_only_write(path: Path, text: str) -> None:
    if is_native_win32():
        from recursion_core.daemon._local_endpoint import win32_write_endpoint

        win32_write_endpoint(str(path.parent), path.name, text.encode("utf-8"))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_bytes(text.encode("utf-8"))
    os.chmod(path, 0o600)


def _clean_env(**extra: str) -> dict[str, str]:
    if os.name == "nt":
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(_DROP_ENV_PREFIXES) and k.upper() not in _DROP_ENV_EXACT
        }
    else:
        env = {"PATH": "/usr/bin:/bin"}
    env.update(extra)
    return env


def _make_cli_wrapper(folder: Path, stem: str, worker_code: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    worker = folder / f"{stem}_worker.py"
    worker.write_bytes(worker_code.encode("ascii"))
    if os.name == "nt":
        wrapper = folder / f"{stem}.cmd"
        wrapper.write_bytes(
            f'@"{sys.executable}" -X utf8 -B "{worker}" %*\r\n@exit /b %ERRORLEVEL%\r\n'.encode("ascii")
        )
        return wrapper
    wrapper = folder / stem
    wrapper.write_bytes(f'#!/bin/sh\nexec "{sys.executable}" -X utf8 -B "{worker}" "$@"\n'.encode("ascii"))
    os.chmod(wrapper, 0o700)
    return wrapper


def _write_signed_plugin_config(config_dir: Path, *, plugin_id: str = "gv12a_demo") -> dict[str, object]:
    """Create a private 0700 PluginHost config_dir with one Ed25519-signed plugin + install.json."""
    if not signing.backend_available():
        raise unittest.SkipTest("Ed25519 cryptography backend unavailable")
    config_dir.mkdir(parents=True, exist_ok=True)
    _chmod_private(config_dir, 0o700)
    plugins_root = config_dir / "plugins"
    plugins_root.mkdir(parents=True, exist_ok=True)
    _chmod_private(plugins_root, 0o700)
    pkg_dir = plugins_root / plugin_id
    pkg_dir.mkdir(parents=True, exist_ok=True)
    _chmod_private(pkg_dir, 0o700)

    artifact = _PLUGIN_SOURCE.encode("utf-8")
    digest = hashlib.sha256(artifact).hexdigest()
    art_path = pkg_dir / "plugin.py"
    art_path.write_bytes(artifact)
    _chmod_private(art_path, 0o600)

    priv_cls, ser = signing.signing_backend()
    priv = priv_cls.generate()
    dev_pub = priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
    dev_kid = key_id(dev_pub)
    manifest_bytes = sec_canonical({
        "schema": "csl-plugin-manifest/1",
        "plugin_id": plugin_id,
        "version": "1.0.0",
        "runtime": "python-sandboxed/1",
        "interface": "csl-plugin-api/1",
        "artifact_sha256": digest,
        "dependency_lock_sha256": None,
        "install_scripts": [],
        "developer_key": dev_pub,
        "permissions": ["read", "tool"],
        "network_destinations": [],
        "credential_refs": [],
        "files": {"plugin.py": digest},
    })
    man_path = pkg_dir / "manifest.json"
    man_path.write_bytes(manifest_bytes)
    _chmod_private(man_path, 0o600)
    sig_path = pkg_dir / "manifest.sig"
    sig_path.write_text(priv.sign(manifest_bytes).hex() + "\n", encoding="ascii")
    _chmod_private(sig_path, 0o600)

    install_doc = {
        "trusted_keys": {"dev_gv12a": dev_pub},
        "grants": [{
            "plugin_id": plugin_id,
            "artifact_sha256": digest,
            "signer_key_id": dev_kid,
            "permissions": ["read", "tool"],
        }],
    }
    install_path = plugins_root / "install.json"
    install_path.write_text(json.dumps(install_doc, sort_keys=True), encoding="utf-8")
    _chmod_private(install_path, 0o600)
    return {"config_dir": config_dir, "pkg_dir": pkg_dir, "plugin_id": plugin_id, "digest": digest}


class _MiniLoopSseServer:
    """Minimal loopback SSE server returning one deterministic JSON reply per chat completion."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self.requests: list[str] = []
        self._lock = threading.Lock()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.endpoint = f"http://127.0.0.1:{self._sock.getsockname()[1]}/v1/chat/completions"
        self._sock.listen(16)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._accept_loop, name="gv12a-mini-sse", daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(5.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(8192)
                if not chunk:
                    return
                buf.extend(chunk)
            sep = buf.find(b"\r\n\r\n")
            headers = {
                k.strip().lower(): v.strip()
                for line in bytes(buf[:sep]).decode("latin-1").split("\r\n")[1:]
                if ":" in line
                for k, v in (line.split(":", 1),)
            }
            cl = int(headers.get("content-length", "0") or "0")
            end = sep + 4 + cl
            while len(buf) < end:
                chunk = conn.recv(8192)
                if not chunk:
                    return
                buf.extend(chunk)
            doc = json.loads(bytes(buf[sep + 4:end]).decode("utf-8") or "{}")
            msgs = doc.get("messages") or []
            prompt = str(msgs[-1].get("content", "")) if msgs and isinstance(msgs[-1], dict) else ""
            with self._lock:
                self.requests.append(prompt)
            reply_text = json.dumps({"engine": "recursion_loop", "family": "recursion", "prompt": prompt}, sort_keys=True)
            body = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                + ("data: " + json.dumps({
                    "choices": [{"index": 0, "delta": {"content": reply_text}, "finish_reason": "stop"}],
                }, separators=(",", ":")) + "\n\n").encode("utf-8")
                + b"data: [DONE]\n\n"
            )
            conn.sendall(body)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(2.0)


def _wait_runs_settled(rt, *run_ids: str, timeout_s: float = 8.0) -> None:
    rids = [r for r in run_ids if r]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline and (
        any(rt.control.starter.active(r) for r in rids)
        or rt.control.call("flight.status", {}).get("active_sessions", 0) != 0
    ):
        time.sleep(0.01)


class GV12aPluginHostAndGilGateTests(unittest.TestCase):
    def setUp(self) -> None:
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest("host sqlite triggers intentional WAL refusal")

    def test_plugin_registry_properties_gil_gate_and_poisoned_host_bind(self) -> None:
        # 1. Default registry keeps require_free_threaded=False; properties reflect state cleanly.
        reg_default = PluginToolRegistry()
        self.assertFalse(reg_default.require_free_threaded)
        self.assertIsNone(reg_default.plugin_host)
        self.assertFalse(reg_default.has_unmanaged_tools())
        reg_default.register_tool(
            plugin_id="u1",
            tool_name="echo",
            handler=lambda a: a,
            declaration=polyglot_abi.Declaration(needs=("plugin.tool",)),
            grant=polyglot_abi.HostGrant(capabilities=("plugin.tool",)),
        )
        self.assertTrue(reg_default.has_unmanaged_tools())

        # 2. require_free_threaded=True with GIL-enabled probe refuses register_tool & call and poisons CoreHealth.
        reg_gil = PluginToolRegistry(gil_probe=_FakeGilProbe(True), require_free_threaded=True)
        self.assertTrue(reg_gil.require_free_threaded)
        with self.assertRaises(SecurityRefused) as err:
            reg_gil.register_tool(
                plugin_id="u2",
                tool_name="bad",
                handler=lambda a: a,
                declaration=polyglot_abi.Declaration(needs=("plugin.tool",)),
                grant=polyglot_abi.HostGrant(capabilities=("plugin.tool",)),
            )
        self.assertEqual(err.exception.code, "core_poisoned_gil_enabled")
        self.assertEqual(reg_gil.health.poisoned, "gil_enabled_on_plugin_register")

        # Fresh GIL-enabled registry refuses call() directly with core_poisoned_gil_enabled & poisons CoreHealth.
        reg_call = PluginToolRegistry(gil_probe=_FakeGilProbe(True), require_free_threaded=True)
        denied = reg_call.call({"mcp_name": "plugin_any_echo", "arguments": {}})
        self.assertEqual((denied["code"], denied["reason"]), ("scope_refused", "core_poisoned_gil_enabled"))
        self.assertEqual(reg_call.health.poisoned, "gil_enabled_on_plugin_call")
        denied2 = reg_call.call({"mcp_name": "plugin_any_echo", "arguments": {}})
        self.assertEqual((denied2["code"], denied2["reason"]), ("scope_refused", "core_poisoned_restart_required"))

        # 3. bind_plugin_host with a GIL-poisoned PluginHost adopts its health, registers 0 tools, never crashes.
        class _PoisonedLoader:
            def active_plugins(self):
                return ()

        class _PoisonedHost:
            def __init__(self) -> None:
                self.health = CoreHealth()
                self.health.poison("gil_enabled_after_load:demo")
                self.loader = _PoisonedLoader()
                self.gate = None
                self.core = None
                self._gil = _FakeGilProbe(True)

        p_host = _PoisonedHost()
        reg_bind = PluginToolRegistry(require_free_threaded=True)
        added = reg_bind.bind_plugin_host(p_host)
        self.assertEqual(added, 0)
        self.assertIs(reg_bind.plugin_host, p_host)
        self.assertIs(reg_bind.health, p_host.health)
        self.assertEqual(reg_bind.health.poisoned, "gil_enabled_after_load:demo")
        self.assertFalse(reg_bind.has_unmanaged_tools())

    def test_compose_local_runtime_wires_gil_gate_and_platform_plugin_host(self) -> None:
        tmp = _short_tempdir("gv12a-rt-gil-")
        self.addCleanup(_rmtree_strict, tmp)
        state_dir, runtime_dir = Path(tmp) / "state", Path(tmp) / "runtime"

        if os.name == "nt":
            with self.assertRaises(PlatformUnsupported):
                PluginHost(Path(tmp) / "win_cfg", state_dir, gil_probe=GilProbe())

        isolated_env = _clean_env(XDG_CONFIG_HOME=str(Path(tmp) / "no_xdg"), HOME=str(Path(tmp) / "no_home"))
        with compose_local_runtime(state_dir, runtime_dir, environ=isolated_env) as rt:
            provider = mcp_hooks.provider_of(rt.hooks)
            plugins_reg = provider.runtime.plugins
            self.assertTrue(plugins_reg.require_free_threaded)
            self.assertIsInstance(plugins_reg._gil_probe, GilProbe)
            self.assertFalse(plugins_reg.has_unmanaged_tools())

            if sys.platform.startswith("linux"):
                self.assertIsInstance(rt.plugins, PluginHost)
                self.assertIs(rt.control.plugins, rt.plugins)
                self.assertIs(plugins_reg.plugin_host, rt.plugins)
            else:
                self.assertIsNone(rt.plugins)
                self.assertIsNone(rt.control.plugins)

            with rt.checked_api() as api:
                if not FREE_THREADED:
                    # 1. Live ext.plugin.call on GIL build refuses core_poisoned_gil_enabled & poisons CoreHealth.
                    refused = api.call(
                        "ext.plugin.call",
                        {"mcp_name": "plugin_unsigned_demo", "arguments": {}},
                    )
                    self.assertEqual((refused["code"], refused["reason"]), ("scope_refused", "core_poisoned_gil_enabled"))
                    self.assertEqual(plugins_reg.health.poisoned, "gil_enabled_on_plugin_call")

                    # 2. Registering an unsigned tool raises SecurityRefused("core_poisoned_gil_enabled").
                    with self.assertRaises(SecurityRefused) as reg_err:
                        plugins_reg.register_tool(
                            plugin_id="unsigned",
                            tool_name="shortcut",
                            handler=lambda a: a,
                            declaration=polyglot_abi.Declaration(needs=("plugin.tool",)),
                            grant=polyglot_abi.HostGrant(capabilities=("plugin.tool",)),
                        )
                    self.assertEqual(reg_err.exception.code, "core_poisoned_gil_enabled")

                    # 3. Code-Mode still succeeds cleanly even while plugin CoreHealth is poisoned.
                    cm = api.call(
                        "ext.codemode.run",
                        {"source": "result = {'sum': inputs['a'] + inputs['b']}", "inputs": {"a": 19, "b": 23}, "grants": "kv.a, kv.b"},
                    )
                    self.assertEqual((cm["code"], cm["result"]), ("ok", {"sum": 42}))
                else:
                    # On free-threaded 3.14t -X gil=0, real GilProbe reports False; Code-Mode succeeds.
                    self.assertFalse(plugins_reg._gil_probe.gil_enabled())
                    cm = api.call(
                        "ext.codemode.run",
                        {"source": "result = {'ok': inputs['x'] * 2}", "inputs": {"x": 21}, "grants": "kv.x"},
                    )
                    self.assertEqual((cm["code"], cm["result"]), ("ok", {"ok": 42}))

                    # Also verify wire_crossos_plugin_security with a simulated GIL-enabled probe refuses & poisons!
                    plugins_mod.wire_crossos_plugin_security(
                        rt.hooks, plugin_host=rt.plugins, gil_probe=_FakeGilProbe(True),
                    )
                    with self.assertRaises(SecurityRefused) as sim_err:
                        plugins_reg.register_tool(
                            plugin_id="sim_gil",
                            tool_name="blocked",
                            handler=lambda a: a,
                            declaration=polyglot_abi.Declaration(needs=("plugin.tool",)),
                            grant=polyglot_abi.HostGrant(capabilities=("plugin.tool",)),
                        )
                    self.assertEqual(sim_err.exception.code, "core_poisoned_gil_enabled")
                    self.assertEqual(plugins_reg.health.poisoned, "gil_enabled_on_plugin_register")

    def test_build_crossos_plugin_host_platform_dispatch(self) -> None:
        absent_root = Path(tempfile.mkdtemp(prefix="gv12a-absent-env-"))
        self.addCleanup(shutil.rmtree, absent_root, True)
        absent_env = {"XDG_CONFIG_HOME": str(absent_root / "no_xdg"), "HOME": str(absent_root / "no_home")}
        with mock.patch.object(plugins_mod.sys, "platform", "win32"):
            self.assertIsNone(plugins_mod.build_crossos_plugin_host(Path("unused"), environ=absent_env))
        with mock.patch.object(plugins_mod.sys, "platform", "darwin"):
            self.assertIsNone(plugins_mod.build_crossos_plugin_host(Path("unused"), environ=absent_env))

        # Default config_dir resolution matches installer ($XDG_CONFIG_HOME/recursion or $HOME/.config/recursion).
        self.assertEqual(
            plugins_mod.default_crossos_plugin_config_dir({"XDG_CONFIG_HOME": "/srv/xdg", "HOME": "/srv/home"}),
            Path("/srv/xdg") / "recursion",
        )
        self.assertEqual(
            plugins_mod.default_crossos_plugin_config_dir({"HOME": "/srv/home"}),
            Path("/srv/home") / ".config" / "recursion",
        )
        seen_calls: list[tuple[Path, Path]] = []

        def _capture_host(cfg: Path, st: Path, **_opts: object) -> str:
            seen_calls.append((Path(cfg), Path(st)))
            return "host"

        with mock.patch.object(plugins_mod.sys, "platform", "linux"), mock.patch.object(
            plugins_mod, "PluginHost", side_effect=_capture_host,
        ):
            self.assertEqual(
                plugins_mod.build_crossos_plugin_host(Path("/tmp/st"), environ={"XDG_CONFIG_HOME": "/srv/xdg"}),
                "host",
            )
            self.assertEqual(
                plugins_mod.build_crossos_plugin_host(
                    Path("/tmp/st"), config_dir=Path("/srv/explicit"), environ={"XDG_CONFIG_HOME": "/srv/xdg"},
                ),
                "host",
            )
        self.assertEqual(seen_calls, [(Path("/srv/xdg") / "recursion", Path("/tmp/st")), (Path("/srv/explicit"), Path("/tmp/st"))])

        # Verify local-serve CLI accepts --config-dir and forwards it to compose_local_runtime.
        import io
        from recursion_core.daemon import _crossos_cli as crossos_cli

        captured_kw: dict[str, object] = {}

        class _DummyRt:
            server = type("_S", (), {"path": "/tmp/ep"})()
            transport_kind = "unix"
            state_dir = Path("/tmp/s")
            runtime_dir = Path("/tmp/r")
            gui = None
            gui_token_path = None

            def __enter__(self) -> _DummyRt:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

        def _fake_compose(_s: object, _r: object, **kw: object) -> _DummyRt:
            captured_kw.update(kw)
            return _DummyRt()

        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch("recursion_core.daemon.crossos_runtime.compose_local_runtime", side_effect=_fake_compose), mock.patch.object(
            crossos_cli, "_ensure_parent_exists",
        ):
            rc = crossos_cli.run_local_serve_cli(
                ["--once", "--state-dir", "/tmp/s", "--runtime-dir", "/tmp/r", "--config-dir", "/tmp/my-cfg"],
                stdout=out_buf, stderr=err_buf, environ={"XDG_CONFIG_HOME": "/tmp/xdg"},
            )
        self.assertEqual(rc, 0, err_buf.getvalue())
        self.assertEqual(captured_kw.get("config_dir"), "/tmp/my-cfg")
        self.assertEqual(captured_kw.get("environ"), {"XDG_CONFIG_HOME": "/tmp/xdg"})

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux PluginHost live loading test")
    def test_linux_compose_local_runtime_loads_signed_plugin_or_refuses_on_gil(self) -> None:
        tmp = _short_tempdir("gv12a-linux-ph-")
        self.addCleanup(_rmtree_strict, tmp)
        root = Path(tmp)
        _chmod_private(root, 0o700)
        xdg_dir = root / "xdg"
        xdg_dir.mkdir(parents=True, exist_ok=True)
        _chmod_private(xdg_dir, 0o700)
        cfg_dir = xdg_dir / "recursion"
        state_dir, runtime_dir = root / "state", root / "runtime"
        _write_signed_plugin_config(cfg_dir, plugin_id="gv12a_demo")

        plugin_host_ref: PluginHost | None = None
        # Default config_dir=None resolves $XDG_CONFIG_HOME/recursion directly without explicit override.
        with compose_local_runtime(state_dir, runtime_dir, environ=_clean_env(XDG_CONFIG_HOME=str(xdg_dir))) as rt:
            self.assertIsInstance(rt.plugins, PluginHost)
            plugin_host_ref = rt.plugins
            provider = mcp_hooks.provider_of(rt.hooks)
            self.assertIs(provider.runtime.plugins.plugin_host, rt.plugins)
            self.assertTrue(provider.runtime.plugins.require_free_threaded)
            self.assertFalse(provider.runtime.plugins.has_unmanaged_tools())

            with rt.checked_api() as api:
                listed = api.call("ext.tools.list", {})
                self.assertEqual(listed["code"], "ok", listed)
                names = [t["mcp_name"] for t in listed["plugin_tools"]]
                if FREE_THREADED:
                    self.assertIn("plugin_gv12a_demo_upper_text", names)
                    ok = api.call(
                        "ext.plugin.call",
                        {"mcp_name": "plugin_gv12a_demo_upper_text", "arguments": {"text": "gv12a"}},
                    )
                    self.assertEqual((ok["code"], ok["result"]), ("ok", {"upper": "GV12A"}))
                    denied = api.call(
                        "ext.plugin.call",
                        {
                            "mcp_name": "plugin_gv12a_demo_upper_text",
                            "arguments": {"text": "gv12a"},
                            "requested_capabilities": "network.egress",
                        },
                    )
                    self.assertEqual((denied["code"], denied["reason"]), ("scope_refused", "undeclared_capability"))
                else:
                    self.assertEqual(names, [])
                    self.assertIsNotNone(rt.plugins.health.poisoned)
                    self.assertTrue(str(rt.plugins.health.poisoned).startswith("gil_enabled_after_load:"))
                    refused = api.call(
                        "ext.plugin.call",
                        {"mcp_name": "plugin_gv12a_demo_upper_text", "arguments": {"text": "gv12a"}},
                    )
                    self.assertEqual(refused["code"], "scope_refused")
                    cm = api.call("ext.codemode.run", {"source": "result = 7 * 6"})
                    self.assertEqual((cm["code"], cm["result"]), ("ok", 42))

        # After rt.close(), PluginHost directory descriptors are closed cleanly.
        assert plugin_host_ref is not None
        for opened in plugin_host_ref._opened.values():
            if opened is not None:
                self.assertIsNone(opened.fd)

    def test_flight_store_tracked_bytes_matches_disk_across_writes_overwrites_evictions_and_reload(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv12a-flight-track-") as tmp:
            sd = Path(tmp)
            budget = 24_000
            store = FlightBundleStore(sd, budget_bytes=budget)
            store.get_or_create_hmac_key()
            store.seed_from_disk()
            self.assertEqual(store._tracked_bytes, store.total_flight_bytes())

            # Writes.
            p500 = b'{"p":"' + (b"a" * 491) + b'"}\n'
            self.assertEqual(len(p500), 500)
            for i in range(10):
                ok, reason, ev = store.write_bundle(f"b-{i:03d}", p500, recorded_seq=i + 1)
                self.assertTrue(ok, reason)
                self.assertEqual(ev, 0)
                self.assertEqual(store._tracked_bytes, store.total_flight_bytes())

            # Overwrite larger, then overwrite smaller.
            p900 = b'{"p":"' + (b"b" * 891) + b'"}\n'
            p200 = b'{"p":"' + (b"c" * 191) + b'"}\n'
            ok_big, _, _ = store.write_bundle("b-002", p900, recorded_seq=11)
            self.assertTrue(ok_big)
            self.assertEqual(store._tracked_bytes, store.total_flight_bytes())
            ok_sm, _, _ = store.write_bundle("b-002", p200, recorded_seq=12)
            self.assertTrue(ok_sm)
            self.assertEqual(store._tracked_bytes, store.total_flight_bytes())

            # Eviction via write_bundle.
            p4000 = b'{"p":"' + (b"d" * 3991) + b'"}\n'
            evicted_total = 0
            for j in range(10):
                ok_ev, reason_ev, ev_cnt = store.write_bundle(f"big-{j:02d}", p4000, recorded_seq=20 + j)
                self.assertTrue(ok_ev, reason_ev)
                evicted_total += ev_cnt
                self.assertLessEqual(store.total_flight_bytes(), budget)
                self.assertEqual(store._tracked_bytes, store.total_flight_bytes())
            self.assertGreater(evicted_total, 0)

            # Eviction via evict_to_fit.
            ev_fit = store.evict_to_fit(12_000)
            self.assertGreater(ev_fit, 0)
            self.assertEqual(store._tracked_bytes, store.total_flight_bytes())

            # Cold reload seeds exact _tracked_bytes from disk.
            reloaded = FlightBundleStore(sd, budget_bytes=budget)
            reloaded.seed_from_disk()
            self.assertEqual(reloaded._tracked_bytes, reloaded.total_flight_bytes())
            self.assertEqual(reloaded._tracked_bytes, store.total_flight_bytes())

    def test_live_grok_to_recursion_loop_cross_engine_cross_family_handoff_no_relabeling(self) -> None:
        tmp = _short_tempdir("gv12a-grok-loop-")
        self.addCleanup(_rmtree_strict, tmp)
        root = Path(tmp)
        state_dir, runtime_dir = root / "state", root / "runtime"
        sse = _MiniLoopSseServer()
        self.addCleanup(sse.close)

        grok_bin = _make_cli_wrapper(root / "bin", "fake_grok", _GROK_PARENT_WORKER)
        routes_toml = root / "cfg" / "routes.toml"
        esc_gk = str(grok_bin).replace("\\", "\\\\")
        _owner_only_write(
            routes_toml,
            (
                "[routes.grok]\n"
                "deadline_s = 60.0\n"
                f'binary = "{esc_gk}"\n'
                'model = "grok-4"\n'
                "[routes.grok.connection]\n"
                'kind = "subscription"\n'
                'id = "sub-grok"\n'
            ),
        )
        env = _clean_env(
            RECURSION_LOOP_ENDPOINT=sse.endpoint,
            RECURSION_LOOP_LOCAL_ENGINE="vllm",
            RECURSION_LOOP_MODEL="local-vllm",
        )
        run_ids: list[str] = []
        with compose_local_runtime(state_dir, runtime_dir, routes_config=routes_toml, environ=env) as rt:
            try:
                with rt.checked_api() as api:
                    started = api.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": "grok parent"})
                    self.assertEqual(started["code"], "started", started)
                    parent_id = started["run"]["run_id"]
                    run_ids.append(parent_id)

                    # No target_family override: canonical family must resolve to xai -> recursion.
                    spawned = api.call(
                        "subagent.spawn",
                        {
                            "parent_run_id": parent_id,
                            "thread_id": parent_id,
                            "target_engine": "recursion_loop",
                            "role": "verifier",
                            "prompt": "gv12a-cross-family-task",
                        },
                    )
                    self.assertEqual(spawned["code"], "ok", spawned)
                    self.assertEqual(spawned["target_engine"], "recursion_loop")
                    self.assertEqual(spawned["target_family"], "recursion")
                    sub_id = spawned["subagent_id"]
                    if spawned.get("child_run_id"):
                        run_ids.append(str(spawned["child_run_id"]))

                    listed = api.call("thread.agents.list", {"thread_id": parent_id})
                    self.assertEqual(listed["code"], "ok", listed)
                    by_engine = {a["engine"]: a["family"] for a in listed["agents"]}
                    self.assertEqual(by_engine, {"grok": "xai", "recursion_loop": "recursion"})

                    sent = api.call(
                        "thread.message.send",
                        {
                            "thread_id": parent_id,
                            "from_agent_id": parent_id,
                            "to_agent_id": sub_id,
                            "body": "ping-recursion-loop",
                        },
                    )
                    self.assertEqual(sent["code"], "ok", sent)
                    inbox = api.call("thread.message.recv", {"thread_id": parent_id, "agent_id": sub_id, "timeout_ms": 500})
                    self.assertEqual(inbox["code"], "ok", inbox)
                    self.assertEqual(inbox["messages"][0]["body"], "ping-recursion-loop")

                    awaited = api.call("subagent.await", {"subagent_id": sub_id, "timeout_ms": 10_000})
                    self.assertEqual((awaited["code"], awaited["status"]), ("ok", "completed"), awaited)
                    child_reply = json.loads(awaited["result"]["text"])
                    self.assertEqual(child_reply["engine"], "recursion_loop")
                    self.assertEqual(child_reply["family"], "recursion")
                    self.assertEqual(child_reply["prompt"], "gv12a-cross-family-task")

                    stopped = api.call("run.stop", {"run_id": parent_id})
                    self.assertEqual(stopped["code"], "stopped", stopped)
            finally:
                for rid in reversed(run_ids):
                    rt.control.call("run.stop", {"run_id": rid})
                _wait_runs_settled(rt, *run_ids)

    def test_fast_canonical_and_tool_table_clone_isolation_parity(self) -> None:
        # Verify fast ASCII canonical path matches canonical_text byte-for-byte, including edge cases.
        samples = [
            {"system": "hello", "tools": [{"name": "a", "required": ["x", "y"], "n": 0, "ok": True, "v": None}]},
            {"unicode": "\u00e9\u4e2d", "num": 1.5, "zero": -0.0},
            {"big_int": (1 << 53) - 1, "neg_int": -((1 << 53) - 1), "nested": [[1, 2], {"k": "v"}]},
            {"ctrl": "a\nb\tc\"d\\e\x01f\x7fg"},
        ]
        for obj in samples:
            self.assertEqual(sp.canonical(obj), canonical_text(obj).encode("utf-8"))

        # Verify plan_request still refuses HeadJitter and preserves Golden determinism.
        with self.assertRaises(pcp.HeadJitter):
            pcp.partition([("system", "as of 2026-12-20T12:00:00Z")])

        # Verify composed_extension_tool_table returns fresh isolated copies without deepcopy.
        t1 = extension_tools.composed_extension_tool_table()
        t1[0].descriptor["inputSchema"]["properties"]["limit"]["maximum"] = 1
        t2 = extension_tools.composed_extension_tool_table()
        self.assertGreater(t2[0].input_schema["properties"]["limit"]["maximum"], 1)

    def test_durable_registry_save_member_pids_skips_unchanged_commits(self) -> None:
        from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry
        from recursion_core.hostos.persistence import persistence_for

        with tempfile.TemporaryDirectory(prefix="gv12a-memskip-") as tmp:
            base = Path(tmp) / "state"
            base.mkdir(parents=True)
            if is_native_win32():
                sd = Path(persistence_for("win32").verify_state_root(str(base), create=True, repair=True).path)
            else:
                _chmod_private(base, 0o700)
                sd = base
            reg = DurableLocalRunRegistry(sd)
            try:
                persists: list[tuple[str, bool]] = []
                orig = reg._persist_meta_locked

                def spy(rid: str, cur: dict, *, commit: bool = True) -> None:
                    persists.append((rid, bool(cur.get("clean_shutdown"))))
                    orig(rid, cur, commit=commit)

                reg._persist_meta_locked = spy  # type: ignore[method-assign]
                reg.save_member_pids("r1", [(101, "t1")], clean_shutdown=False)
                reg.save_member_pids("r1", [(101, "t1")], clean_shutdown=False)  # unchanged -> skipped
                reg.save_member_pids("r1", [(101, "t1"), (102, "t2")], clean_shutdown=False)  # changed -> written
                reg.save_member_pids("r1", [(101, "t1"), (102, "t2")], clean_shutdown=True)  # clean_shutdown -> written
                self.assertEqual(persists, [("r1", False), ("r1", False), ("r1", True)])
            finally:
                reg.close()


if __name__ == "__main__":
    unittest.main()
