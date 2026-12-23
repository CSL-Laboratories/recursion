"""Stage-2 GV-20 Track 1: production compose wiring of the cross-OS signed plugin host, fail-closed."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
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
from recursion_core.gui.client import o7_command
from recursion_core.hostos.persistence import persistence_for
from recursion_core.plugin_security import Refused as SecurityRefused, TrustStore, signing
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.tests.support import FakeGilProbe
from recursion_core.win32.paths import Win32Refused

FREE_THREADED = hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()
_LINUX = sys.platform.startswith("linux")
_TOOL = "plugin_demo_signed_double"
_POISON_REASONS = ("core_poisoned_gil_enabled", "core_poisoned_restart_required")


def _active(host) -> list:
    loader = getattr(host, "loader", None)
    return list(loader.active_plugins()) if loader is not None else []


def _plugin_rows(listed: dict) -> list[dict]:
    return [r for r in listed["routes"] if str(r.get("id", "")).startswith("plugin:")]


def _marker_src(marker: Path) -> str:
    return f"with open({str(marker)!r}, 'w', encoding='ascii') as _f:\n    _f.write('ran')\n" + _SIGNED_PLUGIN_SRC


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
                health_read = o7_command("operator.health.inspect", "gui", False)
                self.assertEqual(rt.plugins.operator(health_read),
                                 (503, {"error": "unavailable: core_poisoned_restart_required"}))
                for bad in ("bad", {"command": "status"}, {**health_read, "extra": 1}):
                    self.assertEqual(rt.plugins.operator(bad)[0], 400, bad)
                self.assertEqual(rt.plugins.inventory()["verification"], "available")
            self.assertFalse(plugins_reg.has_unmanaged_tools())
        self.assertEqual(_win32_qos._GC_ACTIVE, 0)

    def test_compose_refuses_tampered_signature_and_artifact_before_exec(self) -> None:
        cases = ("signature_invalid", "artifact_digest_mismatch")
        for idx, expected in enumerate(cases):
            with self.subTest(expected=expected):
                marker = self.root / f"ran_{idx}.marker"
                cfg = _write_signed_config(self.root / f"cfg_tamper_{idx}", src=_marker_src(marker))
                if expected == "signature_invalid":
                    sig = cfg["sig_path"].read_text(encoding="ascii").strip()
                    flipped = ("00" if sig.startswith("ff") else "ff") + sig[2:]
                    _write_protected_file(cfg["pkg_dir"], "manifest.sig", (flipped + "\n").encode("ascii"))
                else:
                    tampered = cfg["artifact_path"].read_bytes() + b"# tampered\n"
                    _write_protected_file(cfg["pkg_dir"], "plugin.py", tampered)
                # Linux PluginHost contract: a bad signature loads the plugin unsigned with zero permissions.
                linux_unsigned = _LINUX and expected == "signature_invalid"
                with self._compose(cfg["config_dir"], {"gil_probe": FakeGilProbe([False])}, tag=f"_{idx}") as rt:
                    plugins_reg = self._assert_binding(rt)
                    self.assertIsNone(rt.plugins.health.poisoned)
                    if linux_unsigned:
                        loaded = _active(rt.plugins)
                        self.assertEqual(len(loaded), 1, loaded)
                        self.assertEqual((loaded[0].trust, tuple(loaded[0].permissions)), ("unsigned", ()))
                    else:
                        self.assertFalse(marker.exists(), "tampered plugin code executed")
                        self.assertEqual(_active(rt.plugins), [])
                    with rt.checked_api() as api:
                        if not linux_unsigned:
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
                if not linux_unsigned:
                    self.assertFalse(marker.exists())
                self.assertEqual(_win32_qos._GC_ACTIVE, 0)

    def test_revoked_developer_key_refuses_before_exec(self) -> None:
        marker = self.root / "revoked_ran.marker"
        cfg = _write_signed_config(self.root / "cfg_rev", src=_marker_src(marker))
        state_dir = self.root / "state_rev"
        eff_state = state_dir
        if is_native_win32():
            state_dir.mkdir(parents=True, exist_ok=True)
            eff_state = Path(persistence_for("win32").verify_state_root(str(state_dir), create=True, repair=True).path)
        dev_kid = key_id(json.loads(cfg["manifest_path"].read_bytes().decode("utf-8"))["developer_key"])
        ts = TrustStore({}, revocation_store=xplug.open_crossos_revocation_store(eff_state, cfg["config_dir"]))
        ts.revoke(dev_kid)
        ts.close()
        self.assertTrue((eff_state / "plugin-security" / "revoked.sqlite3").is_file())
        with self.assertRaises(SecurityRefused) as err:
            xplug.load_crossos_signed_plugins(cfg["config_dir"], state_dir=eff_state, gil_probe=FakeGilProbe([False]))
        self.assertIn("signer_key_revoked", err.exception.detail)
        self.assertFalse(marker.exists(), "revoked plugin code executed")
        with compose_local_runtime(state_dir, self.root / "runtime_rev", config_dir=cfg["config_dir"],
                                   plugin_options={"gil_probe": FakeGilProbe([False])}) as rt:
            self.assertEqual(os.path.normcase(os.path.abspath(rt.state_dir)), os.path.normcase(os.path.abspath(eff_state)))
            self._assert_binding(rt)
            if _LINUX:
                loaded = _active(rt.plugins)
                self.assertEqual(len(loaded), 1, loaded)
                self.assertEqual((loaded[0].trust, tuple(loaded[0].permissions)), ("unsigned", ()))
            else:
                self.assertEqual(tuple(rt.plugins.loader.active_plugins()), ())
                self.assertIn("signer_key_revoked", rt.plugins.records[0]["detail"])
                self.assertFalse(marker.exists(), "revoked plugin code executed")
            with rt.checked_api() as api:
                self._assert_refused_live(api)
        self.assertEqual(_win32_qos._GC_ACTIVE, 0)

    def test_missing_revocation_store_after_published_generation_refuses(self) -> None:
        cfg = _write_signed_config(self.root / "cfg_miss")
        (cfg["config_dir"] / "plugin-generations").mkdir()
        miss_state = self.root / "state_miss"
        with self.assertRaises(SecurityRefused) as err:
            xplug.load_crossos_signed_plugins(cfg["config_dir"], state_dir=miss_state, gil_probe=FakeGilProbe([False]))
        self.assertEqual(err.exception.code, "revocation_store_missing")
        self.assertFalse(os.path.lexists(miss_state / "plugin-security" / "revoked.sqlite3"))


class CrossOSPluginHostGuards(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv20-xguard-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.root = Path(tmp)

    def test_simulated_windows_returns_none_even_with_plugins_dir(self) -> None:
        cfg = self.root / "cfg"
        (cfg / "plugins").mkdir(parents=True)
        loader_calls: list[object] = []
        with mock.patch.object(xplug.sys, "platform", "win32"), \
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

    def test_getsecurityinfo_failure_fails_closed_without_escaping(self) -> None:
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        cfg = self.root / "cfg"
        (cfg / "plugins").mkdir(parents=True)
        for failure in (OSError(1338, "GetSecurityInfo failed"), Win32Refused("security_descriptor_unreadable")):
            with self.subTest(failure=type(failure).__name__):
                with mock.patch.object(xplug.sys, "platform", "win32"), \
                        mock.patch.object(xplug, "is_native_win32", return_value=True), \
                        mock.patch.object(xplug, "open_crossos_revocation_store", return_value=None), \
                        mock.patch("recursion_core.daemon._local_endpoint_win32.win32_open_verified_directory",
                                   side_effect=failure):
                    host = xplug.build_crossos_plugin_host(
                        self.root / "state", config_dir=cfg, plugin_options={"gil_probe": FakeGilProbe([False])},
                    )
                try:
                    self.assertIsInstance(host, xplug.CrossOSPluginLoaderHost)
                    self.assertEqual(_active(host), [])
                    self.assertEqual(host.records[0]["state"], "refused")
                    self.assertEqual(host.records[0]["code"], "plugin_directory_untrusted")
                    self.assertIn("not read (", host.route_records()[0]["blocker"])
                    self.assertIsNone(host.health.poisoned)
                finally:
                    host.close()


_EVERYONE = "*S-1-1-0"


def _icacls(path: Path, *args: str) -> None:
    subprocess.run(["icacls", str(path), *args], check=True, capture_output=True, timeout=60)


@unittest.skipUnless(xplug.is_native_win32(), "native Win32 only")
class Win32RevocationStoreHardeningTests(unittest.TestCase):
    """Native Win32: the revocation store and its side files are owner-only, unlinked, local, or refused."""

    def setUp(self) -> None:
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest("host SQLite triggers intentional WAL bug refusal")
        tmp = tempfile.mkdtemp(prefix="gv20-xrev-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.root = Path(tmp)
        self.cfg = _write_signed_config(self.root / "cfg")
        (self.root / "state").mkdir()
        self.state = Path(persistence_for("win32").verify_state_root(
            str(self.root / "state"), create=True, repair=True).path)
        self.store_dir = self.state / "plugin-security"
        self.rev_path = self.store_dir / "revoked.sqlite3"
        host = self._build()
        try:
            codes = [str(r.get("code") or "") for r in host.records]
            self.assertFalse(any(c.startswith("revocation_store") for c in codes), host.records)
        finally:
            host.close()
        self.assertTrue(self.rev_path.is_file())

    def _build(self):
        return xplug.build_crossos_plugin_host(
            self.state, config_dir=self.cfg["config_dir"], plugin_options={"gil_probe": FakeGilProbe([False])},
        )

    def _assert_refused(self) -> None:
        host = self._build()
        try:
            self.assertIsInstance(host, xplug.CrossOSPluginLoaderHost)
            self.assertEqual(host.records[0]["code"], "revocation_store_untrusted", host.records)
            self.assertEqual(_active(host), [])
            self.assertIn("not read (", host.route_records()[0]["blocker"])
        finally:
            host.close()

    def _describe_file(self, path: Path):
        from recursion_core.win32 import _api as wapi

        real = wapi.Api()
        fh = wapi._kernel32.CreateFileW(
            str(path), wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL, wapi.FILE_SHARE_ALL, None,
            wapi.OPEN_EXISTING, wapi.FILE_FLAG_OPEN_REPARSE_POINT, None,
        )
        self.assertNotIn(fh, (None, 0, wapi._INVALID), str(path))
        try:
            return real.describe(fh), real.links(fh), real.current_user_sid()
        finally:
            real.release_handle(fh)

    def _assert_sidecar_tamper_refused(self, name: str) -> None:
        side = self.store_dir / name
        link = self.state / (name.replace(".", "_") + "-link")
        with self.subTest(side=name, tamper="widened_dacl"):
            try:
                _write_protected_file(self.store_dir, name, b"")
                _icacls(side, "/grant", _EVERYONE + ":(R,W)")
                self._assert_refused()
            finally:
                if side.exists():
                    try:
                        _icacls(side, "/remove:g", _EVERYONE)
                    except (OSError, subprocess.SubprocessError):
                        pass
                side.unlink(missing_ok=True)
        with self.subTest(side=name, tamper="hard_linked"):
            try:
                _write_protected_file(self.store_dir, name, b"")
                os.link(side, link)
                self._assert_refused()
            finally:
                link.unlink(missing_ok=True)
                side.unlink(missing_ok=True)

    def test_new_store_has_strict_user_only_dacl(self) -> None:
        from recursion_core.win32 import _api as wapi
        from recursion_core.win32 import paths as wpaths

        real = wapi.Api()
        sid = real.current_user_sid()
        fh = wapi._kernel32.CreateFileW(
            str(self.rev_path), wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL, wapi.FILE_SHARE_ALL, None,
            wapi.OPEN_EXISTING, wapi.FILE_FLAG_OPEN_REPARSE_POINT, None,
        )
        self.assertNotIn(fh, (None, 0, wapi._INVALID))
        try:
            seen = real.describe(fh)
            self.assertFalse(seen.is_reparse or seen.is_dir)
            self.assertEqual(real.links(fh), 1)
            self.assertTrue(wpaths.user_only_dacl(seen.dacl, sid), seen.dacl)
        finally:
            real.release_handle(fh)

    def test_widened_store_dacl_fails_closed(self) -> None:
        _icacls(self.rev_path, "/grant", _EVERYONE + ":(R,W)")
        try:
            self._assert_refused()
        finally:
            _icacls(self.rev_path, "/remove:g", _EVERYONE)

    def test_hard_linked_store_fails_closed(self) -> None:
        link = self.state / "revoked-link.sqlite3"
        os.link(self.rev_path, link)
        try:
            self._assert_refused()
        finally:
            link.unlink(missing_ok=True)

    def test_tampered_side_file_fails_closed(self) -> None:
        name = "revoked.sqlite3-journal"
        side = self.store_dir / name
        link = self.state / "journal-link"
        try:
            _write_protected_file(self.store_dir, name, b"")
            _icacls(side, "/grant", _EVERYONE + ":(R,W)")
            with self.subTest(tamper="widened_dacl"):
                self._assert_refused()
            _icacls(side, "/remove:g", _EVERYONE)
            side.unlink()
            _write_protected_file(self.store_dir, name, b"")
            os.link(side, link)
            with self.subTest(tamper="hard_linked"):
                self._assert_refused()
        finally:
            link.unlink(missing_ok=True)
            side.unlink(missing_ok=True)

    def test_tampered_wal_and_shm_sidecars_fail_closed(self) -> None:
        for name in ("revoked.sqlite3-wal", "revoked.sqlite3-shm"):
            self._assert_sidecar_tamper_refused(name)

    def test_harden_crossos_revocation_sidecars_enforces_user_only_dacl(self) -> None:
        from recursion_core.win32 import paths as wpaths

        sidecars = (self.store_dir / "revoked.sqlite3-wal", self.store_dir / "revoked.sqlite3-shm")
        host = self._build()  # keep open: SQLite holds -wal/-shm on disk only while connected
        try:
            for side in sidecars:
                self.assertTrue(side.is_file(), side)
                seen, links, sid = self._describe_file(side)
                self.assertFalse(seen.is_reparse, side)
                self.assertFalse(seen.is_dir, side)
                self.assertEqual(links, 1, side)
                self.assertTrue(wpaths.user_only_dacl(seen.dacl, sid), seen.dacl)
        finally:
            host.close()
        # Regression catch: with hardening a no-op, raw SQLite-made side files fail user_only_dacl.
        try:
            with mock.patch.object(xplug, "harden_crossos_revocation_sidecars", return_value=None):
                host = self._build()
                try:
                    for side in sidecars:
                        self.assertTrue(side.is_file(), side)
                        seen, _links, sid = self._describe_file(side)
                        self.assertFalse(wpaths.user_only_dacl(seen.dacl, sid), seen.dacl)
                finally:
                    host.close()
        finally:
            for side in sidecars:
                try:
                    side.unlink(missing_ok=True)
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
