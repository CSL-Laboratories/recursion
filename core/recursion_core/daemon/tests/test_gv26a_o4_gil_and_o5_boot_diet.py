"""GV-26a regression coverage for plugin activation and the cold local daemon."""

from __future__ import annotations

import copy
import importlib.util
import inspect
import logging
import os
import pickle
import stat
import subprocess
import sys
import sysconfig
import tempfile
import textwrap
import threading
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import daemon
from recursion_core.control._lazy_log import LazyLogger, lazy_logger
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


def _concurrent_reads(read):
    barrier = threading.Barrier(8, timeout=15)

    def worker(index):
        barrier.wait()
        return read(index)

    with ThreadPoolExecutor(max_workers=barrier.parties) as pool:
        return list(pool.map(worker, range(barrier.parties)))


def _fresh_module(module):
    # Load a second copy without replacing classes held by other tests.
    spec = importlib.util.spec_from_file_location(module.__name__, module.__file__)
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    return fresh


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

    def test_pre_exec_check_defaults_to_every_probe_except_the_legacy_double(self):
        from recursion_core.plugin_security import loader as loader_module, runtime

        class Derived(GilProbe):
            pre_exec_check = False

        class Wrapper:
            def gil_enabled(self):
                return GilProbe().gil_enabled()

        class Duck:
            pre_exec_check = False

            def gil_enabled(self):
                return True

        class DerivedFake(FakeGilProbe):
            pass

        fresh = _fresh_module(runtime)
        self.assertIsNot(fresh.GilProbe, GilProbe)
        args = self._signed("demo.refused")
        for probe in (GilProbe(), Derived(), fresh.GilProbe(), Wrapper(), Duck(), DerivedFake([True])):
            with self.subTest(probe=type(probe)), _gil_on():
                self.health = CoreHealth()
                loader = self._loader(probe)
                with (mock.patch.object(loader_module, "exec", wraps=exec, create=True) as execute,
                      self.assertRaises(Refused) as caught):
                    loader.load(*args)
                execute.assert_not_called()
                self.assertEqual(caught.exception.code, "core_poisoned_gil_enabled")
                self.assertEqual(self.health.poisoned, "gil_enabled_after_load:demo.refused")
                self.assertIn("compiled", [f["code"] for f in loader.last_findings])
                self.assertFalse(self.marker.exists())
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
        if (sys.platform == "win32" or os.name == "nt") and not plugins.is_native_win32():
            # Simulated Windows cannot verify the installed plugin's ACLs.
            self.assertIsNone(host)
            return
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

    def test_mount_wrapper_pickle_and_signature(self):
        check = daemon.held_cgroup2_mount
        self.assertEqual(check.__name__, "held_cgroup2_mount")
        self.assertEqual(check.__qualname__, "held_cgroup2_mount")
        signature = inspect.signature(check)
        self.assertEqual(list(signature.parameters), ["dir_fd", "mountinfo"])
        self.assertIsNone(signature.parameters["mountinfo"].default)
        self.assertIs(pickle.loads(pickle.dumps(check)), check)

    def test_resend_uses_package_clock_and_live_bounds(self):
        clock = mock.Mock()
        clock.monotonic.return_value = 10
        with mock.patch.object(daemon, "require_posix"), mock.patch.object(daemon, "time", clock):
            service = daemon.Daemon(object(), object())
            custom = daemon.Daemon(object(), object(), clock=lambda: 19)
        self.assertIs(service.clock, clock.monotonic)
        self.assertEqual(custom.clock(), 19)
        with (mock.patch.object(daemon, "STOP_RESEND_BASE_S", 3),
              mock.patch.object(daemon, "STOP_RESEND_MAX_S", 5)):
            service._stop_send_failed("trial")
            self.assertEqual(service._stop_resend["trial"], (13, 3))
            service._stop_send_failed("trial")
            self.assertEqual(service._stop_resend["trial"], (15, 5))

    def test_recorded_kill_timeout_uses_package_default_and_instance_override(self):
        with mock.patch.object(daemon, "require_posix"):
            manager = daemon.SystemdUserManager()
        unit = "recursion-run-demo.service"
        clock = mock.Mock()
        clock.monotonic.side_effect = [10, 10, 10, 10, 11]
        with (mock.patch.object(daemon, "RECORDED_KILL_WAIT_S", 0),
              mock.patch.object(daemon, "time", clock),
              mock.patch.object(manager, "_recorded_cgroup_live", return_value=True),
              mock.patch.object(manager, "_kill_recorded_cgroup", return_value=True)):
            self.assertIs(manager.recorded_cgroup_clear(unit, "/" + unit), False)
            clock.sleep.assert_not_called()
            manager.recorded_kill_wait_s = 1
            self.assertIs(manager.recorded_cgroup_clear(unit, "/" + unit), False)
            clock.sleep.assert_called_once_with(0.05)

    def test_package_subprocess_drives_calls_and_exception_handling(self):
        class ProcessError(Exception):
            returncode = 5
            stderr = "Unit demo not loaded"

        with mock.patch.object(daemon, "require_posix"):
            manager = daemon.SystemdUserManager()
            service = daemon.Daemon(SimpleNamespace(all=lambda: []), manager)
        runner = mock.Mock(side_effect=ProcessError)
        replacement = SimpleNamespace(run=runner, CalledProcessError=ProcessError, SubprocessError=ProcessError)
        with mock.patch.object(daemon, "subprocess", replacement):
            with self.assertRaises(daemon.UnitNotLoaded):
                manager.stop("demo")
            runner.assert_called_once_with(["systemctl", "--user", "stop", "--", "demo"],
                                           check=True, text=True, capture_output=True, timeout=15)
            self.assertEqual(manager.observe("demo"), "unknown")
            with mock.patch.object(daemon, "log") as log:
                self.assertEqual(service.sweep(), [])
                log.exception.assert_called_once()

    def test_registry_uses_package_sqlite_json_and_run_id(self):
        registry = object.__new__(daemon.Registry)
        registry.path, registry.db, registry.lock = Path("unused"), None, threading.RLock()
        registry.closed, registry._dir_durable = False, True
        sql = mock.Mock()
        with mock.patch.object(daemon, "sqlite3", sql):
            registry._reopen()
        sql.connect.assert_called_once_with(registry.path, check_same_thread=False, isolation_level=None)
        registry.db.execute.return_value.fetchone.return_value = ("encoded",)
        with mock.patch.object(daemon, "json") as codec:
            codec.loads.return_value = {"cgroup": "/example"}
            self.assertEqual(registry.control_identity("demo"), (True, "/example"))
            self.assertEqual(registry.control_document("demo"), {"cgroup": "/example"})
            self.assertEqual(codec.loads.call_args_list, [mock.call("encoded")] * 2)
        with mock.patch.object(daemon, "RUN_ID") as pattern:
            pattern.fullmatch.return_value = None
            with self.assertRaises(ValueError):
                registry.add("demo", "boot")
            with self.assertRaises(ValueError):
                registry.control_put("demo", "{}")
            self.assertEqual(pattern.fullmatch.call_count, 2)

    def test_package_terminal_state_and_cgroup_diagnostics(self):
        registry = mock.Mock()
        boot = mock.Mock()
        run = daemon.Run("trial", "demo.service", True, "done", "boot", "")
        with mock.patch.object(daemon, "require_posix"):
            service = daemon.Daemon(registry, object(), boot_id=boot)
        with (mock.patch.object(daemon, "TERMINAL", {"done"}),
              mock.patch.object(daemon, "CGROUP_UNREAD", "unread"),
              mock.patch.object(daemon, "CGROUP_UNRECORDED", "missing"),
              mock.patch.object(daemon, "log")):
            service._reconcile(run)
            boot.assert_not_called()
            registry.control_identity.return_value = (True, None)
            self.assertEqual(service._recorded_cgroup_clear(run), (None, "missing"))
            registry.control_identity.side_effect = ValueError
            self.assertEqual(service._recorded_cgroup_clear(run), (None, "unread"))

    def test_package_unit_slice_and_signal(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "custom.slice").mkdir()
        group = "/custom.slice/demo.service"
        with mock.patch.object(daemon, "require_posix"):
            manager = daemon.SystemdUserManager(root)
        with (mock.patch.object(daemon, "_SUPERVISED_SLICE", "custom.slice"),
              mock.patch.object(daemon, "UNIT", daemon.re.compile(r"demo\.service"))):
            self.assertEqual(manager._removal_directory("demo.service", group), root / group.lstrip("/"))
        with (mock.patch.object(daemon, "signal") as signals,
              mock.patch.object(daemon.os, "pidfd_open", return_value=42, create=True),
              mock.patch.object(Path, "read_text", return_value="0::" + group),
              mock.patch.object(daemon.os, "close") as close):
            self.assertTrue(manager._kill_member(123, group))
            signals.pidfd_send_signal.assert_called_once_with(42, signals.SIGKILL)
            close.assert_called_once_with(42)

    @unittest.skipUnless(LINUX, "POSIX registry and end record")
    def test_package_schema_version_and_end_record(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        directory = root / "runs" / "trial"
        directory.mkdir(parents=True)
        with (mock.patch.object(daemon, "SCHEMA_VERSION", 7),
              mock.patch.object(daemon, "END_RECORD", "custom.json"),
              mock.patch.object(daemon, "json", wraps=daemon.json) as codec):
            registry = daemon.Registry(root)
            self.addCleanup(registry.close)
            registry.add("trial", "boot")
            self.assertEqual(registry.db.execute("PRAGMA user_version").fetchone(), (7,))
            daemon.Daemon(registry, object())._write_end_record("trial", {"exit": "done"})
            codec.dump.assert_called_once()
            self.assertEqual(codec.loads((directory / "custom.json").read_text()), {"exit": "done"})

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

    def test_logger_mutations_and_patch_restoration(self):
        lazy = lazy_logger("gv26a.mutations")
        real = logging.getLogger(str(lazy))
        self.addCleanup(real.setLevel, real.level)
        self.addCleanup(setattr, real, "propagate", real.propagate)
        self.addCleanup(setattr, real, "handlers", real.handlers)
        handlers = [logging.NullHandler()]
        lazy.handlers, lazy.propagate, lazy.level = handlers, False, logging.WARNING
        self.assertIs(real.handlers, handlers)
        self.assertIs(real.propagate, False)
        self.assertEqual(real.level, logging.WARNING)
        lazy.extra_flag = True
        self.assertIs(real.extra_flag, True)
        del lazy.extra_flag
        self.assertFalse(hasattr(real, "extra_flag"))
        original = real.error
        with mock.patch.object(lazy, "error") as error:
            self.assertIs(real.error, error)
            real.error("patched")
            error.assert_called_once_with("patched")
        self.assertEqual(lazy.error, original)
        self.assertEqual(real.error, original)
        self.assertNotIn("error", vars(real))

    def test_logger_round_trips_and_plain_name(self):
        lazy = lazy_logger(lazy_logger("gv26a.roundtrip"))
        self.assertIs(type(lazy._name), str)
        for resolved in (False, True):
            if resolved:
                real = lazy._resolve()
                self.assertIs(type(real.name), str)
            for clone in (copy.copy(lazy), copy.deepcopy(lazy), pickle.loads(pickle.dumps(lazy))):
                self.assertIsInstance(clone, LazyLogger)
                self.assertEqual(clone, lazy)
                self.assertIsNone(clone._logger)
                self.assertIs(clone._resolve(), logging.getLogger(str(lazy)))
            self.assertEqual(lazy._logger is not None, resolved)

    def test_logger_with_uninitialized_slots(self):
        lazy = str.__new__(LazyLogger, "gv26a.slots")
        for name in ("_name", "_logger", "__deepcopy__"):
            with self.assertRaises(AttributeError):
                getattr(lazy, name)
        self.assertIs(lazy._resolve(), logging.getLogger(str(lazy)))
        del lazy._logger
        self.assertIs(lazy._resolve(), logging.getLogger(str(lazy)))

    def test_pickle_record_when_lazy_name_enters_logging_first(self):
        lazy = lazy_logger("gv26a.record")
        with self.assertLogs(lazy, "WARNING") as captured:
            logging.getLogger(lazy).warning("warning %d", 42)
        record, = captured.records
        self.assertIsInstance(record.name, LazyLogger)
        restored = pickle.loads(pickle.dumps(record))
        self.assertEqual(restored.name, lazy)
        self.assertEqual(restored.getMessage(), "warning 42")

    def test_concurrent_logger_resolution(self):
        lazy = lazy_logger("gv26a.concurrent")
        results = _concurrent_reads(lambda _: lazy._resolve())
        real = logging.getLogger(str(lazy))
        self.assertIs(type(real.name), str)
        self.assertIs(lazy._logger, real)
        for result in results:
            self.assertIs(result, real)


class LazyExportTests(unittest.TestCase):
    def test_publish_proxy_type_checks_and_patch_restoration(self):
        from recursion_core.daemon import _crossos_store, _win32_result_publish

        store = _crossos_store
        if os.name == "nt":
            # Exercise the POSIX branch without replacing the installed module.
            with mock.patch.object(os, "name", "posix"):
                store = _fresh_module(store)
        proxy = store.RenameCapableTempFile
        real = _win32_result_publish.RenameCapableTempFile
        self.assertIsInstance(proxy, store._LazyPublishImport)

        class Child(real):
            pass

        self.assertIsInstance(proxy(0), real)
        self.assertIsInstance(Child(0), proxy)
        self.assertNotIsInstance(object(), proxy)
        self.assertTrue(issubclass(Child, proxy))
        self.assertFalse(issubclass(int, proxy))
        original = real.discard_renamed
        with mock.patch.object(proxy, "discard_renamed") as patched:
            self.assertIs(real.discard_renamed, patched)
        self.assertIs(proxy.discard_renamed, original)
        self.assertIs(real.discard_renamed, original)

    def test_copied_constants_match_their_owners(self):
        from recursion_core.control import credentials, scopes
        from recursion_core.gui import client as gui_client, hooks as gui_hooks
        from recursion_core.hostos import persistence
        from recursion_core.win32 import lock, paths

        self.assertEqual(scopes.PAGE_PRINCIPAL_ID, credentials.PAGE_DEVICE_ID)
        self.assertEqual(persistence.WIN32_LOCK_NAME, lock.LOCK_NAME)
        self.assertEqual(persistence.WIN32_STATE_NAME, paths.STATE_NAME)
        self.assertEqual(gui_hooks.PAGE_CONTROL, gui_client.PAGE_CONTROL)

    def test_route_starter_and_engine_share_lazy_lineage(self):
        from recursion_core.daemon import _crossos_routes as routes, _mcp_endpoint as endpoint

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        factory = mock.Mock()
        control = mock.Mock()
        starter, server = routes.build_crossos_route_starter(
            state_dir=root, runtime_dir=root, routes=None, routes_config=None,
            environ={"RECURSION_LOOP_LOCAL_ENGINE": "test"}, credentials=None,
            hooks=SimpleNamespace(engines={"recursion_loop": factory}), daemon=SimpleNamespace(manager=None),
            kill_tree=None, reconciler=None, starter=mock.Mock(), control=control,
            clock=lambda: 0, control_socket=None,
        )
        self.addCleanup(server.close)
        scoped_api = factory.call_args.kwargs["mcp_api"]
        self.assertIsNone(scoped_api._handler)
        lineage = starter._lineage_provider()
        self.assertIsInstance(lineage, endpoint.RunLineageStore)
        self.assertIs(lineage, scoped_api._engine_handler.lineage)
        self.assertIs(lineage, scoped_api._lineage)
        self.assertIs(lineage.grants, starter._grants)
        self.assertIs(starter._lineage_provider(), lineage)

    def test_concurrent_first_lineage_and_handler_reads_construct_once(self):
        from recursion_core.daemon import _crossos_routes as routes, _mcp_endpoint as endpoint

        control = object()
        grants = routes.RunCallerGrantStore()
        scoped_api = routes._ScopedMcpAPI(control, grants=grants)

        def read(index):
            if index % 2:
                return scoped_api._lineage, scoped_api._engine_handler
            handler = scoped_api._engine_handler
            return scoped_api._lineage, handler

        with (mock.patch.object(endpoint, "RunLineageStore", wraps=endpoint.RunLineageStore) as make_store,
              mock.patch.object(endpoint, "EngineMcpHandler", wraps=endpoint.EngineMcpHandler) as make_handler):
            pairs = _concurrent_reads(read)
            make_store.assert_called_once_with(grants=grants)
            make_handler.assert_called_once_with(control, lineage=pairs[0][0])
        for lineage, handler in pairs:
            self.assertIs(handler, scoped_api._engine_handler)
            self.assertIs(lineage, handler.lineage)
            self.assertIs(lineage, scoped_api._lineage)


class ColdImportTests(unittest.TestCase):
    @staticmethod
    def _signing_imports():
        modules = ("recursion_core.plugin_security.signing",)
        spec = importlib.util.find_spec("cryptography")
        if spec and spec.origin:
            crypto_site = str(Path(spec.origin).resolve().parents[1])
            return (*modules, "cryptography"), (crypto_site,)
        return modules, ()

    def _cold(self, code, forbidden, *args, extra_paths=(), discoverable=()):
        cmd = [sys.executable, "-I", "-S", "-B"]
        if sysconfig.get_config_var("Py_GIL_DISABLED"):
            cmd.extend(["-X", "gil=0"])
        body = "import sys\nsys.path.insert(0, sys.argv[1])\n"
        for path in extra_paths:
            body += f"sys.path.append({path!r})\n"
        body += textwrap.dedent(code)
        body += f"\nloaded = sorted(set({forbidden!r}).intersection(sys.modules))\n"
        body += "if loaded: raise AssertionError(loaded)\n"
        if discoverable:
            # Looking up a dotted name can import its parent, so check only after the snapshot.
            body += "import importlib.util\n"
            body += f"for mod in {discoverable!r}:\n"
            body += "    assert importlib.util.find_spec(mod) is not None, mod\n"
        proc = subprocess.run([*cmd, "-c", body, str(CORE), *args], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_facade_import(self):
        self._cold("""
            from recursion_core import daemon
            assert not {"subprocess", "time", "json", "signal", "sqlite3"}.intersection(vars(daemon))
        """, (
            "logging", "traceback", "_colorize", "dataclasses", "inspect", "sqlite3", "subprocess", "json", "signal",
            "recursion_core.daemon._local_endpoint_win32", "recursion_core.win32",
            "recursion_core.daemon._state", "recursion_core.daemon._registry", "recursion_core.daemon._daemon",
            "recursion_core.daemon._cgroup", "recursion_core.daemon._systemd",
        ))

    def test_plugin_approval_import_stays_cold(self):
        discoverable, extra_paths = self._signing_imports()
        self._cold(
            "from recursion_core.plugin_security import ApprovalGate",
            ("logging", "traceback", "_colorize", *discoverable),
            extra_paths=extra_paths, discoverable=discoverable,
        )

    def test_unresolved_logger_copies_stay_cold(self):
        self._cold("""
            import copy, pickle
            from recursion_core.control._lazy_log import LazyLogger, lazy_logger
            lazy = lazy_logger("gv26a.cold")
            for clone in (copy.copy(lazy), copy.deepcopy(lazy), pickle.loads(pickle.dumps(lazy))):
                assert isinstance(clone, LazyLogger) and clone == lazy
                assert clone._logger is None
            assert lazy._logger is None
        """, ("logging",))

    def test_lazy_dir_does_not_resolve_exports(self):
        self._cold("""
            from recursion_core.daemon import _crossos_killtree, _crossos_registry, _local_endpoint
            from recursion_core.events import db
            for module, name in ((_crossos_killtree, "IsolatedProcess"), (_crossos_registry, "linux_boot_id"),
                                 (_local_endpoint, "fast_win32_read_verified_endpoint"), (db, "LOG")):
                assert name in dir(module), name
                assert name not in vars(module), name
        """, ("recursion_core.daemon._crossos_proc", "recursion_core.daemon._local_endpoint_win32", "logging"))

    def test_runtime_annotations_stay_cold(self):
        self._cold("""
            import inspect, typing
            from recursion_core.control.scopes import Authorizer
            from recursion_core.daemon._crossos_proc import IsolatedProcess
            from recursion_core.daemon._crossos_routes import _ScopedMcpAPI
            from recursion_core.hostos.persistence import _map_win32_refusal
            for func, name in ((IsolatedProcess.__init__, "process"), (_map_win32_refusal, "exc"),
                               (Authorizer.__init__, "credentials"), (_ScopedMcpAPI.__init__, "lineage")):
                hints = typing.get_type_hints(func)
                signature = inspect.signature(func, eval_str=True)
                assert hints[name] is signature.parameters[name].annotation is typing.Any, func
            claim = IsolatedProcess.claim
            result = inspect.signature(claim, eval_str=True).return_annotation
            assert result == typing.get_type_hints(claim)["return"] == tuple[typing.Any, int | None, int | None]
        """, ("subprocess", "recursion_core.win32", "recursion_core.control.credentials",
              "recursion_core.daemon._mcp_endpoint"))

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
        from recursion_core.events.tests import sqlite_wal_stub

        # The fresh interpreter does not inherit setUpModule's SQLite stub.
        if db.sqlite_wal_affected(sqlite_wal_stub.FOUND):
            self.skipTest("SQLite WAL refusal")
        discoverable, extra_paths = self._signing_imports()
        with tempfile.TemporaryDirectory(prefix="gv26-") as tmp:
            self._cold("""
                from recursion_core import _entrypoints
                root = sys.argv[2]
                result = _entrypoints.main(["local-serve", "--once", "--state-dir", root + "/state",
                                           "--runtime-dir", root + "/rt", "--config-dir", root + "/config"])
                if result:
                    raise AssertionError(result)
            """, (
                "logging", "traceback", "_colorize", *discoverable, "recursion_core.daemon._local_endpoint_win32",
                "recursion_core.win32", "recursion_core.daemon._inproc_fastpath",
                "recursion_core.daemon._win32_run_slots", "recursion_core.daemon._win32_result_publish",
                "recursion_core.daemon._crossos_darwin", "recursion_core.control_transport.windows",
                "recursion_core.daemon._crossos_proc", "recursion_core.daemon._mcp_endpoint",
                "recursion_core.control.credentials", "recursion_core.gui.client",
            ), tmp, extra_paths=extra_paths, discoverable=discoverable)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
