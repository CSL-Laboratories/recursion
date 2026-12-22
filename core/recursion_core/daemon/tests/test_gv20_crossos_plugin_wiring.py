"""Stage-2 GV-20 Track 1: production compose wiring of the cross-OS signed plugin host, fail-closed."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.daemon import _crossos_plugins as xplug
from recursion_core.daemon import _win32_qos
from recursion_core.daemon._local_endpoint import is_native_win32
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.daemon.plugins import PluginHost
from recursion_core.daemon.tests.test_gv13a_win32_and_plugins_rex import (
    _SIGNED_PLUGIN_SRC, _write_protected_file, _write_signed_config,
)
from recursion_core.events import db as events_db
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.tests.support import FakeGilProbe

FREE_THREADED = hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()
_LINUX = sys.platform.startswith("linux")
_TOOL = "plugin_demo_signed_double"
_POISON_REASONS = ("core_poisoned_gil_enabled", "core_poisoned_restart_required")


def _active(host) -> list:
    loader = getattr(host, "loader", None)
    return list(loader.active_plugins()) if loader is not None else []


def _plugin_rows(listed: dict) -> list[dict]:
    return [r for r in listed["routes"] if str(r.get("id", "")).startswith("plugin:")]


class CrossOSPluginComposeWiring(unittest.TestCase):
    def setUp(self) -> None:
        if os.name == "nt" and not is_native_win32():
            self.skipTest("simulated windows lacks native Win32 kernel ACL backend")
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest("host SQLite triggers intentional WAL bug refusal")
        tmp = tempfile.mkdtemp(prefix="gv20-xplug-", dir="/tmp" if sys.platform == "darwin" else None)
        self.addCleanup(shutil.rmtree, tmp, True)
        self.root = Path(tmp)
        if os.name != "nt":
            os.chmod(self.root, 0o700)

    def _compose(self, cfg_dir: Path, plugin_options: dict | None = None, tag: str = ""):
        return compose_local_runtime(
            self.root / f"state{tag}", self.root / f"runtime{tag}", config_dir=cfg_dir, plugin_options=plugin_options,
        )

    def _assert_binding(self, rt) -> object:
        plugins_reg = mcp_hooks.provider_of(rt.hooks).runtime.plugins
        self.assertIsInstance(rt.plugins, PluginHost if _LINUX else xplug.CrossOSPluginLoaderHost)
        self.assertIs(plugins_reg.plugin_host, rt.plugins)
        self.assertIs(rt.control.plugins, rt.plugins)
        self.assertTrue(plugins_reg.require_free_threaded)
        self.assertFalse(plugins_reg.has_unmanaged_tools())
        return plugins_reg

    def _assert_codemode_ok(self, api) -> None:
        cm = api.call("ext.codemode.run", {"source": "result = inputs['a'] * 2", "inputs": {"a": 21}, "grants": "kv.a"})
        self.assertEqual((cm["code"], cm["result"]), ("ok", 42), cm)

    def _assert_refused_live(self, api) -> None:
        refused = api.call("ext.plugin.call", {"mcp_name": _TOOL, "arguments": {"n": 1}})
        self.assertEqual(refused["code"], "scope_refused", refused)
        listed = api.call("ext.tools.list", {})
        self.assertEqual((listed["code"], listed["plugin_tools"]), ("ok", []), listed)

    def _assert_gil_poisoned(self, rt, plugins_reg) -> None:
        self.assertEqual(_active(rt.plugins), [])
        self.assertTrue(str(rt.plugins.health.poisoned or "").startswith("gil_enabled_after_load:"), rt.plugins.health.poisoned)
        self.assertIs(plugins_reg.health, rt.plugins.health)
        self.assertTrue(any(r.get("state") == "refused" and r.get("code") == "core_poisoned_gil_enabled"
                            for r in rt.plugins.records), rt.plugins.records)

    def test_compose_wires_signed_plugin_host_reads_and_live_tools(self) -> None:
        cfg = _write_signed_config(self.root / "cfg")
        with self._compose(cfg["config_dir"]) as rt:
            plugins_reg = self._assert_binding(rt)
            with rt.checked_api() as api:
                inv = api.call("plugin.list", {})
                self.assertEqual(inv["code"], "ok", inv)
                self.assertIn("verification", inv)
                self.assertEqual(api.call("plugin.status", {"plugin_id": "no_such"})["code"], "plugin_unknown")
                self.assertEqual(api.call("plugin.status", {"plugin_id": 7})["code"], "request_invalid")
                status = api.call("plugin.status", {"plugin_id": "demo_signed"})
                routes = api.call("route.list", {})
                self.assertEqual(routes["code"], "ok", routes)
                rows = _plugin_rows(routes)
                self.assertTrue(rows, routes)
                self.assertTrue(all(r["beta"] and "a label, not a gate" in r["blocker"] for r in rows), rows)
                if FREE_THREADED:
                    self.assertEqual((status["code"], status["plugin"]["state"]), ("ok", "loaded"), status)
                    self.assertEqual(status["plugin"]["permissions"], ["read", "tool"])
                    self.assertEqual([p["plugin_id"] for p in inv["plugins"] if p["state"] == "loaded"], ["demo_signed"])
                    self.assertTrue(any(r["configured"] and r["id"] == "plugin:demo_signed" for r in rows), rows)
                    loaded = {p.plugin_id: p for p in _active(rt.plugins)}
                    self.assertEqual(set(loaded), {"demo_signed"})
                    self.assertEqual((loaded["demo_signed"].trust, loaded["demo_signed"].package_verified), ("signed", True))
                    listed = api.call("ext.tools.list", {})
                    self.assertEqual({t["mcp_name"] for t in listed["plugin_tools"]}, {_TOOL}, listed)
                    called = api.call("ext.plugin.call", {"mcp_name": _TOOL, "arguments": {"n": 21}})
                    self.assertEqual((called["code"], called["result"]), ("ok", {"v": 42}), called)
                    self.assertIsNone(rt.plugins.health.poisoned)
                else:
                    self.assertIn(status["code"], ("ok", "plugin_unknown"), status)
                    if status["code"] == "ok":
                        self.assertEqual(status["plugin"]["state"], "refused")
                    self.assertFalse(any(p["state"] == "loaded" for p in inv["plugins"]), inv)
                    self.assertTrue(any("refused: core_poisoned_gil_enabled" in r["blocker"] for r in rows), rows)
                    self._assert_gil_poisoned(rt, plugins_reg)
                    self._assert_refused_live(api)
                    self._assert_codemode_ok(api)
                self.assertFalse(plugins_reg.has_unmanaged_tools())
        self.assertEqual(_win32_qos._GC_ACTIVE, 0)

    def test_compose_fail_closed_on_simulated_gil_probe(self) -> None:
        cfg = _write_signed_config(self.root / "cfg_gil")
        with self._compose(cfg["config_dir"], {"gil_probe": FakeGilProbe([True])}) as rt:
            plugins_reg = self._assert_binding(rt)
            self._assert_gil_poisoned(rt, plugins_reg)
            with rt.checked_api() as api:
                refused = api.call("ext.plugin.call", {"mcp_name": _TOOL, "arguments": {"n": 2}})
                self.assertEqual(refused["code"], "scope_refused", refused)
                self.assertIn(refused["reason"], _POISON_REASONS, refused)
                inv = api.call("plugin.list", {})
                self.assertEqual((inv["code"], inv["core_poisoned"]), ("ok", rt.plugins.health.poisoned), inv)
            if isinstance(rt.plugins, xplug.CrossOSPluginLoaderHost):
                self.assertEqual(rt.plugins.operator({"command": "status"}),
                                 (503, {"error": "unavailable: core_poisoned_restart_required"}))
                self.assertEqual(rt.plugins.inventory()["verification"], "available")
            self.assertFalse(plugins_reg.has_unmanaged_tools())
        self.assertEqual(_win32_qos._GC_ACTIVE, 0)

    def test_compose_refuses_tampered_signature_and_artifact_before_exec(self) -> None:
        marker = self.root / "ran.marker"
        src = f"open({str(marker)!r}, 'w').write('ran')\n" + _SIGNED_PLUGIN_SRC
        cases = ("signature_invalid", "artifact_digest_mismatch")
        for idx, expected in enumerate(cases):
            with self.subTest(expected=expected):
                cfg = _write_signed_config(self.root / f"cfg_tamper_{idx}", src=src)
                if expected == "signature_invalid":
                    sig = cfg["sig_path"].read_text(encoding="ascii").strip()
                    flipped = ("00" if sig.startswith("ff") else "ff") + sig[2:]
                    _write_protected_file(cfg["pkg_dir"], "manifest.sig", (flipped + "\n").encode("ascii"))
                else:
                    tampered = cfg["artifact_path"].read_bytes() + b"# tampered\n"
                    _write_protected_file(cfg["pkg_dir"], "plugin.py", tampered)
                with self._compose(cfg["config_dir"], {"gil_probe": FakeGilProbe([False])}, tag=f"_{idx}") as rt:
                    plugins_reg = self._assert_binding(rt)
                    self.assertFalse(marker.exists(), "tampered plugin code executed")
                    self.assertEqual(_active(rt.plugins), [])
                    self.assertIsNone(rt.plugins.health.poisoned)
                    with rt.checked_api() as api:
                        inv = api.call("plugin.list", {})
                        refused = [p for p in inv["plugins"] if p["state"] == "refused"]
                        self.assertTrue(refused, inv)
                        self.assertFalse(any(p["state"] == "loaded" for p in inv["plugins"]), inv)
                        rows = _plugin_rows(api.call("route.list", {}))
                        self.assertTrue(rows and not any(r["configured"] for r in rows), rows)
                        if not _LINUX:
                            self.assertEqual([p["code"] for p in refused], [expected], refused)
                            self.assertTrue(any(f"refused: {expected}" in r["blocker"] for r in rows), rows)
                        self._assert_refused_live(api)
                        self._assert_codemode_ok(api)
                    self.assertFalse(plugins_reg.has_unmanaged_tools())
                self.assertFalse(marker.exists())
                self.assertEqual(_win32_qos._GC_ACTIVE, 0)


class CrossOSPluginHostGuards(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv20-xguard-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.root = Path(tmp)

    def test_simulated_windows_returns_none_even_with_plugins_dir(self) -> None:
        cfg = self.root / "cfg"
        (cfg / "plugins").mkdir(parents=True)
        loader_calls: list[object] = []
        with mock.patch.object(xplug.sys, "platform", "win32"), mock.patch.object(xplug.os, "name", "nt"), \
                mock.patch.object(xplug, "is_native_win32", return_value=False), \
                mock.patch.object(xplug, "load_crossos_signed_plugins", side_effect=loader_calls.append):
            host = xplug.build_crossos_plugin_host(self.root / "state", config_dir=cfg)
        self.assertIsNone(host)
        self.assertEqual(loader_calls, [])

    def test_absent_plugins_dir_returns_none_on_non_linux(self) -> None:
        cfg = self.root / "cfg"
        cfg.mkdir()
        loader_calls: list[object] = []
        platform = sys.platform if not _LINUX else "darwin"
        with mock.patch.object(xplug.sys, "platform", platform), \
                mock.patch.object(xplug, "load_crossos_signed_plugins", side_effect=loader_calls.append):
            self.assertIsNone(xplug.build_crossos_plugin_host(self.root / "state", config_dir=cfg))
            self.assertIsNone(xplug.build_crossos_plugin_host(
                self.root / "state", environ={"XDG_CONFIG_HOME": str(self.root / "xdg_absent")},
            ))
        self.assertEqual(loader_calls, [])


if __name__ == "__main__":
    unittest.main()
