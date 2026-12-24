"""GV-26a regression coverage for plugin activation and the cold local daemon."""

from __future__ import annotations

import logging
import os
import stat
import subprocess
import sys
import sysconfig
import tempfile
import textwrap
import unittest
import zlib
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import daemon
from recursion_core._lazy_log import LazyLogger, lazy_logger
from recursion_core.daemon import _crossos_plugins as plugins
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.plugin_security import CoreHealth, PluginLoader, Refused, ReservedEffects, TrustStore
from recursion_core.plugin_security._signature_policy import REQUIRE_SIGNED
from recursion_core.plugin_security.runtime import GilProbe
from recursion_core.plugin_security.tests.support import FakeGilProbe, Key, manifest_bytes, needs_crypto

CORE = Path(__file__).resolve().parents[3]
LINUX = sys.platform.startswith("linux")
UNSUPPORTED = "plugin_dirs_unsupported_on_platform"


def _gil_on():
    # Exercise the unmodified interpreter probe on GIL builds.
    if GilProbe().gil_enabled():
        return nullcontext()
    return mock.patch.object(sys, "_is_gil_enabled", return_value=True)


@needs_crypto
class PluginActivationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv26-")))
        self.marker = self.root / "ran"
        self.source = f"with open({ascii(str(self.marker))}, 'a') as f:\n    f.write('ran')\n".encode()
        self.key = Key()
        self.health = CoreHealth()

    def _loader(self, probe):
        return PluginLoader(TrustStore({"dev": self.key.public}), {}, ReservedEffects(), self.health,
                            gil_probe=probe, signature_policy=REQUIRE_SIGNED)

    def _signed(self, plugin_id):
        raw = manifest_bytes(self.key.public, plugin_id=plugin_id, source=self.source, permissions=())
        return raw, self.key.sign(raw), self.source

    def test_real_probe_refuses_before_top_level_and_stays_poisoned(self):
        loader = self._loader(GilProbe())
        args = self._signed("demo.first")
        with _gil_on(), self.assertRaises(Refused) as caught:
            loader.load(*args)
        self.assertEqual((caught.exception.code, caught.exception.detail),
                         ("core_poisoned_gil_enabled", "demo.first"))
        self.assertEqual(self.health.poisoned, "gil_enabled_after_load:demo.first")
        self.assertIn("compiled", [f["code"] for f in loader.last_findings])
        self.assertFalse(self.marker.exists())
        self.assertEqual(loader.active_plugins(), ())
        with self.assertRaises(Refused) as second:
            loader.load(*args)
        self.assertEqual(second.exception.code, "core_poisoned_restart_required")
        self.assertFalse(self.marker.exists())

    def test_real_probe_still_catches_an_import_that_enables_the_gil(self):
        loader = self._loader(GilProbe())
        args = self._signed("demo.changed")
        with mock.patch.object(sys, "_is_gil_enabled", side_effect=[False, True], create=True) as probe:
            with self.assertRaises(Refused) as caught:
                loader.load(*args)
        self.assertEqual(caught.exception.code, "core_poisoned_gil_enabled")
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(self.marker.read_bytes(), b"ran")
        self.assertEqual(self.health.poisoned, "gil_enabled_after_load:demo.changed")
        self.assertEqual(loader.active_plugins(), ())

    def test_fake_probe_checks_once_per_attempt_after_execution(self):
        probe = FakeGilProbe([False, True])
        loader = self._loader(probe)
        first = loader.load(*self._signed("demo.first"))
        self.assertEqual((first.trust, probe.calls, self.health.poisoned), ("signed", 1, None))
        self.assertEqual(self.marker.read_bytes(), b"ran")
        with self.assertRaises(Refused) as caught:
            loader.load(*self._signed("demo.second"))
        self.assertEqual(caught.exception.code, "core_poisoned_gil_enabled")
        self.assertEqual(probe.calls, 2)
        self.assertEqual(self.marker.read_bytes(), b"ranran")
        self.assertEqual(self.health.poisoned, "gil_enabled_after_load:demo.second")
        self.assertEqual(loader.active_plugins(), ())

    def _install(self):
        from recursion_core.daemon.tests.test_gv13a_win32_and_plugins_rex import _write_signed_config

        config, state = self.root / "recursion", self.root / "state"
        _write_signed_config(config, plugin_id="demo_signed", src=self.source.decode())
        if LINUX:
            fx.ensure_revocation_store(state)
        return config, state

    def _assert_refused(self, host):
        self.assertFalse(self.marker.exists())
        self.assertIsInstance(host._gil, GilProbe)
        self.assertEqual(host.loader._signature_policy, REQUIRE_SIGNED)
        self.assertEqual(host.loader.active_plugins(), ())
        record, = host.records
        self.assertEqual((record["state"], record["code"]), ("refused", "core_poisoned_gil_enabled"))
        suffix = "demo_signed" if LINUX else "crossos"
        self.assertEqual(host.health.poisoned, "gil_enabled_after_load:" + suffix)

    @unittest.skipUnless(LINUX, "Linux plugin host")
    def test_linux_plugin_host(self):
        from recursion_core.daemon.plugins import PluginHost

        config, state = self._install()
        with _gil_on():
            host = PluginHost(config, state, gil_probe=GilProbe(), require_signed=True)
        self.addCleanup(host.close)
        self._assert_refused(host)

    def test_native_crossos_builder(self):
        config, state = self._install()
        with _gil_on():
            host = plugins.build_crossos_plugin_host(state, config_dir=config)
        self.addCleanup(host.close)
        self._assert_refused(host)

    @unittest.skipUnless(LINUX, "Linux control composition")
    def test_composed_control(self):
        from recursion_core.daemon import control_adapter, launcher

        class IdleManager(launcher.EngineUnitManager):
            def owned_units(self):
                return set()

        config, state = self._install()
        runtime = self.root / "rt"
        runtime.mkdir(mode=0o700)
        env = {"HOME": str(self.root), "XDG_CONFIG_HOME": str(config.parent),
               "XDG_RUNTIME_DIR": str(runtime), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        service = daemon.Daemon(daemon.Registry(state), IdleManager(), boot_id=lambda: "gv26")
        self.addCleanup(service.close)
        with _gil_on():
            composed = control_adapter.compose_control(service, state, environ=env, routes={})
        self.addCleanup(composed.close)
        self._assert_refused(composed.plugins)


class ExplicitDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.extra = (self.root / "extra", "another")
        self.gate = object()
        self.probe = GilProbe()

    def _build(self, platform, dirs):
        fake_os = mock.Mock(wraps=os, name="host_os")
        fake_os.name = "nt" if platform == "win32" else "posix"
        fake_os.path = os.path
        with (mock.patch.object(plugins, "sys", SimpleNamespace(platform=platform)),
              mock.patch.object(plugins, "os", fake_os),
              mock.patch.object(plugins, "is_native_win32", return_value=platform == "win32")):
            host = plugins.build_crossos_plugin_host(
                self.root / "state", config_dir=self.root, plugin_dirs=dirs,
                plugin_options={"gate": self.gate, "gil_probe": self.probe},
            )
        if host is not None:
            self.addCleanup(host.close)
        return host

    def _check_records(self, platform, records):
        detail = f"explicit plugin_dirs are not supported on {platform}; install signed plugins under {self.root / 'plugins'}"
        self.assertEqual(records, tuple({
            "source": os.fspath(path), "plugin_id": None, "state": "refused", "code": UNSUPPORTED,
            "detail": detail, "findings": [{"stage": "daemon", "code": UNSUPPORTED,
                                             "severity": "refuse", "detail": detail}],
        } for path in self.extra))

    def test_missing_root_only_builds_a_host_for_explicit_directories(self):
        for platform in ("darwin", "win32"):
            with self.subTest(platform=platform), mock.patch.object(plugins, "load_crossos_signed_plugins") as load:
                self.assertIsNone(self._build(platform, ()))
                host = self._build(platform, self.extra)
                self.assertIsInstance(host, plugins.CrossOSPluginLoaderHost)
                self.assertIs(host.gate, self.gate)
                self.assertIs(host._gil, self.probe)
                self.assertEqual(host.verification, "available")
                self.assertEqual(host.loader._signature_policy, REQUIRE_SIGNED)
                self.assertEqual(host.loader.active_plugins(), ())
                self._check_records(platform, host.records)
                load.assert_not_called()

    def test_existing_install_keeps_prior_refusal(self):
        (self.root / "plugins").mkdir()
        for platform in ("darwin", "win32"):
            with self.subTest(platform=platform):
                with _gil_on():
                    installed = self._build(platform, self.extra)
                self.assertEqual(installed.records[0]["code"], "core_poisoned_gil_enabled")
                self._check_records(platform, installed.records[1:])

    def test_successful_install_retains_loaded_record_and_extra_diagnostics(self):
        (self.root / "plugins").mkdir()
        for platform in ("darwin", "win32"):
            with self.subTest(platform=platform):
                prior = {"plugin_id": "demo", "state": "loaded"}
                health = CoreHealth()
                loader = PluginLoader(TrustStore({}), {}, ReservedEffects(), health,
                                      gil_probe=self.probe, signature_policy=REQUIRE_SIGNED)
                installed = plugins.CrossOSPluginLoaderHost(loader, health, self.probe, records=(prior,))
                with mock.patch.object(plugins, "load_crossos_signed_plugins", return_value=(installed, {}, 0)):
                    host = self._build(platform, self.extra)
                self.assertIs(host, installed)
                self.assertEqual(host.records[0], prior)
                self._check_records(platform, host.records[1:])


class LazyDaemonTests(unittest.TestCase):
    def test_shard(self):
        relative = Path(__file__).resolve().relative_to(CORE).as_posix()
        self.assertEqual(zlib.crc32(relative.encode("ascii")) % 6, 2)

    def test_exports_keep_identity(self):
        from recursion_core.daemon import _cgroup, _daemon, _registry, _state, _systemd

        self.assertTrue(set(daemon.__all__).issubset(dir(daemon)))
        for module, names in (
            (_state, ("Run", "UserLock", "require_free_threaded", "_fsync_dir", "read_boot_id")),
            (_registry, ("Registry", "_RUNS_TABLE", "_CONTROL_TABLE", "_TEMP_NAME")),
            (_daemon, ("Daemon", "ServiceManager", "UnitNotLoaded")),
            (_cgroup, ("held_cgroup2_mount", "read_held_cgroup", "held_leaf_gone")),
            (_systemd, ("SystemdUserManager", "check_operator_linger", "refuse_engine_user")),
        ):
            for name in names:
                with self.subTest(name=name):
                    self.assertIn(name, daemon.__all__)
                    self.assertIs(getattr(daemon, name), getattr(module, name))
        self.assertIs(daemon.sysconfig, sysconfig)
        self.assertIs(daemon.Path, Path)
        self.assertIs(daemon.logging, logging)
        self.assertEqual(daemon.log.name, "recursion_core.daemon")
        with self.assertRaises(AttributeError):
            getattr(daemon, "no_such_export")

    def test_daemon_uses_package_overrides(self):
        with (mock.patch.object(daemon, "require_posix") as posix,
              mock.patch.object(daemon, "read_boot_id", return_value="boot")):
            manager = daemon.SystemdUserManager()
            service = daemon.Daemon(object(), manager)
            self.assertEqual(service.boot_id(), "boot")
            self.assertEqual(posix.call_count, 2)
        registry = object.__new__(daemon.Registry)
        registry._dir_durable, registry.directory = False, Path("state")
        with mock.patch.object(daemon, "_sync_directory") as sync:
            registry._require_dir_durable()
            sync.assert_called_once_with(registry.directory)
        with (mock.patch.object(daemon.sys, "version_info", (3, 14)),
              mock.patch.object(daemon.sysconfig, "get_config_var", return_value=0) as config):
            with self.assertRaises(RuntimeError):
                daemon.require_free_threaded()
            config.assert_called_once_with("Py_GIL_DISABLED")

    def test_cgroup_bounds_and_mount_table_override(self):
        from recursion_core.daemon_install import mountinfo

        manager = object.__new__(daemon.SystemdUserManager)
        with (mock.patch.object(daemon, "CGROUP_WALK_MAX_DEPTH", 0),
              mock.patch.object(manager, "_cgroup_identity", return_value=(1, 2)),
              mock.patch.object(manager, "_read_level", return_value=([], False)),
              mock.patch.object(manager, "_cgroup_children", return_value=[Path("child")]) as children):
            self.assertIsNone(manager._subtree(Path("parent")))
            children.assert_called_once()
        info = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=1)
        with (mock.patch.object(daemon.os, "fstat", return_value=info),
              mock.patch.object(daemon.os, "major", return_value=8, create=True),
              mock.patch.object(daemon.os, "minor", return_value=1, create=True),
              mock.patch.object(daemon, "CGROUP2_MOUNTINFO", "custom-table"),
              mock.patch.object(mountinfo, "read_mountinfo", return_value=b"1 2 8:1 / / rw - cgroup2 x rw\n") as read):
            self.assertTrue(daemon.held_cgroup2_mount(99))
            read.assert_called_once_with("custom-table")

    def test_lazy_logger_supports_both_assertlogs_forms(self):
        logger = lazy_logger("gv26a.test")
        self.assertIsInstance(logger, LazyLogger)
        self.assertIsNone(logger._logger)
        with self.assertLogs("gv26a.test", "WARNING") as captured:
            logger.warning("warning %d", 1)
        self.assertIsInstance(captured.records[0], logging.LogRecord)
        self.assertEqual(captured.records[0].getMessage(), "warning 1")
        self.assertIs(logger._logger, logging.getLogger("gv26a.test"))
        with self.assertLogs(logger, "ERROR") as captured:
            logger.error("error")
        self.assertEqual(captured.records[0].levelno, logging.ERROR)


class ColdImportTests(unittest.TestCase):
    def _cold(self, code, forbidden, *args):
        cmd = [sys.executable, "-I", "-S", "-B"]
        if sysconfig.get_config_var("Py_GIL_DISABLED"):
            cmd.extend(["-X", "gil=0"])
        body = "import sys\nsys.path.insert(0, sys.argv[1])\n" + textwrap.dedent(code)
        body += f"\nloaded = sorted(set({forbidden!r}).intersection(sys.modules))\n"
        body += "if loaded: raise AssertionError(loaded)\n"
        proc = subprocess.run([*cmd, "-c", body, str(CORE), *args], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_facade_import(self):
        self._cold("import recursion_core.daemon", (
            "logging", "traceback", "_colorize", "dataclasses", "inspect", "sqlite3", "subprocess",
            "recursion_core.daemon._local_endpoint_win32", "recursion_core.win32",
            "recursion_core.daemon._state", "recursion_core.daemon._registry", "recursion_core.daemon._daemon",
            "recursion_core.daemon._cgroup", "recursion_core.daemon._systemd",
        ))

    def test_runtime_import(self):
        self._cold("import recursion_core.daemon.crossos_runtime", (
            "logging", "traceback", "_colorize", "recursion_core.daemon._local_endpoint_win32",
            "recursion_core.win32", "recursion_core.daemon._inproc_fastpath",
            "recursion_core.daemon._win32_run_slots", "recursion_core.daemon._win32_result_publish",
            "recursion_core.daemon._crossos_darwin", "recursion_core.control_transport.windows",
            "recursion_core.daemon._crossos_proc", "recursion_core.daemon._mcp_endpoint",
            "recursion_core.control.credentials", "recursion_core.gui.client",
        ))

    @unittest.skipUnless(LINUX, "POSIX local-serve boot")
    def test_clean_linux_local_serve_once(self):
        from recursion_core.events import db

        if db.sqlite_wal_affected(db.sqlite3.sqlite_version):
            self.skipTest("SQLite WAL refusal")
        with tempfile.TemporaryDirectory(prefix="gv26-") as tmp:
            self._cold("""
                from recursion_core import _entrypoints
                root = sys.argv[2]
                result = _entrypoints.main(["local-serve", "--once", "--state-dir", root + "/state",
                                           "--runtime-dir", root + "/rt", "--config-dir", root + "/config"])
                if result:
                    raise AssertionError(result)
            """, (
                "logging", "traceback", "_colorize", "recursion_core.daemon._local_endpoint_win32",
                "recursion_core.win32", "recursion_core.daemon._inproc_fastpath",
                "recursion_core.daemon._win32_run_slots", "recursion_core.daemon._win32_result_publish",
                "recursion_core.daemon._crossos_darwin", "recursion_core.control_transport.windows",
                "recursion_core.daemon._crossos_proc", "recursion_core.daemon._mcp_endpoint",
                "recursion_core.control.credentials", "recursion_core.gui.client",
            ), tmp)


if __name__ == "__main__":
    unittest.main()
