"""GV-25 regression tests for daemon startup, signed plugins and shutdown."""

from __future__ import annotations

import io
import logging
import subprocess
import sys
import tempfile
import traceback
import unittest
from contextlib import closing
from pathlib import Path
from textwrap import dedent
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import Daemon, Registry, control_adapter, launcher
from recursion_core.daemon import _crossos_cli as cli
from recursion_core.daemon import _crossos_darwin as darwin_mod
from recursion_core.daemon import _crossos_plugins as xplug
from recursion_core.daemon import _win32_qos as qos
from recursion_core.daemon import crossos_runtime as runtime
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.plugin_security import TrustStore
from recursion_core.plugin_security._signature_policy import REQUIRE_SIGNED
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.tests.support import FakeGilProbe, Key, needs_crypto

_LINUX = sys.platform.startswith("linux")
_CORE = Path(__file__).resolve().parents[3]


def _run_cold(code, *args):
    """Start with only the standard library and the checkout on the import path."""
    script = "import sys\nsys.path.insert(0, sys.argv[1])\n" + dedent(code)
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, str(_CORE), *args],
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode:
        raise AssertionError(f"cold interpreter exited with {result.returncode}\n{result.stderr}")


class _IdleUnitManager(launcher.EngineUnitManager):
    def owned_units(self):
        return set()

    def observe(self, unit):
        return "gone"

    def processes_gone(self, unit):
        return True


@unittest.skipUnless(_LINUX, "compose_control requires the Linux launcher and Unix control socket")
@needs_crypto
class ComposeControlSignatureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv25-")))
        self.root.chmod(0o700)
        self.config = self.root / "config" / "recursion"
        self.state = self.root / "state"
        self.marker = self.root / "ran"
        self.source = (f"with open({str(self.marker)!r}, 'w') as f:\n    f.write('ran')\n".encode()
                       + fx.OPERATOR_SOURCE)
        self.key = Key()
        self.trusted = {"dev": self.key.public}
        self.plugin = self.config / "plugins" / "fixture"
        self.manifest = fx.write_plugin(self.plugin, self.source, key=self.key)
        self.assertTrue((self.plugin / "manifest.sig").is_file())
        self.revocations = fx.ensure_revocation_store(self.state)
        self.assertIsNotNone(self.revocations)

    def _assert_refused(self, code, detail):
        fx.write_install(self.config, trusted=self.trusted, grants=[fx.grant_for(self.source, key=self.key)])
        runtime_dir = self.root / "rt"
        runtime_dir.mkdir(mode=0o700)
        env = {"HOME": str(self.root), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
               "XDG_RUNTIME_DIR": str(runtime_dir), "XDG_CONFIG_HOME": str(self.config.parent)}
        daemon = Daemon(Registry(self.state), _IdleUnitManager(), boot_id=lambda: "gv25")
        self.addCleanup(daemon.close)
        with self.assertLogs("recursion_core.daemon.plugins", "ERROR"):
            composed = control_adapter.compose_control(
                daemon, self.state, environ=env, routes={}, plugin_options={"gil_probe": FakeGilProbe()},
            )
            self.addCleanup(composed.close)
        self.assertEqual(composed.plugins.loader._signature_policy, REQUIRE_SIGNED)
        record, = composed.plugins.records
        self.assertEqual((record["state"], record["code"], record["detail"]), ("refused", code, detail))
        self.assertFalse(self.marker.exists())

    def test_changed_manifest_after_signing(self):
        # Keep the manifest valid and canonical so verification reaches the signature check.
        changed = self.manifest.replace(b'"1.0.0"', b'"1.0.1"')
        self.assertNotEqual(changed, self.manifest)
        (self.plugin / "manifest.json").write_bytes(changed)
        self._assert_refused("signature_invalid", "signature_invalid")

    def test_changed_artifact_after_signing(self):
        (self.plugin / "plugin.py").write_bytes(self.source + b"\n# changed after signing\n")
        self._assert_refused("artifact_digest_mismatch", "")

    def test_valid_signature_by_untrusted_key(self):
        self.trusted = {"other": Key().public}
        self._assert_refused("signature_invalid", "signer_not_on_trusted_list")

    def test_trusted_key_revoked_before_composition(self):
        with closing(TrustStore(self.trusted, revocation_store=self.revocations)) as trust:
            trust.revoke(key_id(self.key.public))
        self._assert_refused("signature_invalid", "signer_key_revoked")


class ColdImportTests(unittest.TestCase):
    @unittest.skipUnless(_LINUX, "Linux empty plugin host")
    def test_empty_runtime_stays_cold_through_tool_discovery_and_teardown(self):
        _run_cold("""
            import tempfile
            from pathlib import Path
            from recursion_core.control.mcp import extension_tools as ext, hooks
            from recursion_core.daemon.crossos_runtime import compose_local_runtime
            from recursion_core.events.tests.sqlite_wal_stub import setUpModule

            setUpModule()
            excluded = {"recursion_core.daemon.plugins", "recursion_core.control.mcp._ext_dispatch",
                        "recursion_core.control.mcp._ext_plugins", "cryptography"}
            with tempfile.TemporaryDirectory(prefix="gv25-cold-") as root:
                base = Path(root)
                env = {"HOME": root, "XDG_CONFIG_HOME": root, "PATH": "/usr/bin:/bin"}
                with compose_local_runtime(base / "state", base / "rt", environ=env) as rt:
                    provider = hooks.provider_of(rt.hooks)
                    assert provider._runtime is None and rt._plugins._host is None
                    for _ in range(2):
                        ext.cached_direct_loop_tool_bundle(
                            rt.control, is_socket=False, extensions_enabled=True, environ=env)
                    assert provider._runtime is None and rt._plugins._host is None
                assert rt._plugins._closed and rt._plugins._host is None
                assert excluded.isdisjoint(sys.modules), sorted(excluded.intersection(sys.modules))
        """)

    def test_empty_extension_discovery_keeps_runtime_cold(self):
        _run_cold("""
            from pathlib import Path
            from types import SimpleNamespace
            from recursion_core.control.mcp import extension_tools as ext, hooks
            from recursion_core.daemon._crossos_plugins import _LazyEmptyLinuxPluginHost
            from recursion_core.daemon.control_adapter import DaemonControl

            excluded = {"cryptography", "ctypes", "recursion_core.plugin_security",
                        "recursion_core.control.mcp._ext_computer_use", "recursion_core.control.mcp._ext_dispatch",
                        "recursion_core.control.mcp._ext_plugins", "recursion_core.gui.codemode",
                        "recursion_core.daemon.plugins"}
            assert excluded.isdisjoint(sys.modules), sorted(excluded.intersection(sys.modules))
            host = _LazyEmptyLinuxPluginHost(Path("config"), Path("state"), {})
            for api in (SimpleNamespace(plugins=None, _answer=lambda *args: None),
                        SimpleNamespace(plugins=host, _answer=lambda *args: None),
                        DaemonControl(None, None, None, None, "state", plugins=host)):
                provider = hooks.MCPOrchestrationService()
                provider._attach_control(api)
                assert provider._pending_control is api
                _, _, names = ext.cached_direct_loop_tool_bundle(
                    api, is_socket=False, extensions_enabled=True, environ={})
                assert "recursion_codemode_run_cell" in names
                assert names == {t.name for t in ext.composed_extension_tool_table(api, environ={})}
                assert provider._runtime is None and host._host is None
                assert excluded.isdisjoint(sys.modules), sorted(excluded.intersection(sys.modules))
        """)

    def test_extension_exports_and_schema_match_runtime(self):
        _run_cold("""
            from recursion_core.control.mcp import extension_tools as ext
            from recursion_core.control.mcp import _ext_computer_use, _ext_dispatch, _ext_plugins
            from recursion_core.gui import codemode

            for source, names in (
                (_ext_computer_use, ("ComputerUseBridge", "build_computer_use_effect", "computer_use_arguments_digest")),
                (_ext_plugins, ("PluginToolRegistry", "RegisteredPluginTool",
                                "build_plugin_effect", "plugin_arguments_digest")),
                (_ext_dispatch, ("AllowlistedMcpServer", "CodeModeExecutor", "ExtensionRuntime", "ExternalMcpBridge")),
            ):
                for name in names:
                    assert name in dir(ext) and name not in vars(ext), name
                    assert getattr(ext, name) is getattr(source, name) is vars(ext)[name], name
            assert not hasattr(ext, "_unknown_extension")
            props = ext._CODEMODE_SCHEMA["properties"]
            assert props["source"]["maxLength"] == codemode.MAX_SOURCE_CHARS
            assert props["max_payload_bytes"]["minimum"] == codemode.PAYLOAD_MIN
            assert props["max_payload_bytes"]["maximum"] == codemode.PAYLOAD_CAP
            assert ext.CONTROL_ENVELOPE_KEYS == _ext_plugins.CONTROL_ENVELOPE_KEYS
        """)

    def test_direct_loop_discovers_plugins_after_caching_static_tools(self):
        from recursion_core.control.mcp import extension_tools as ext, hooks

        def names(api):
            return ext.cached_direct_loop_tool_bundle(api, is_socket=False, extensions_enabled=True, environ={})[2]

        module = SimpleNamespace(mcp_tools=lambda: [{"name": "ping", "needs": ("plugin.read",), "handler": dict}])
        loader = SimpleNamespace(permissions=lambda pid: ("read",))
        host = SimpleNamespace(loader=loader, _modules={"demo": module})
        lazy = xplug._LazyEmptyLinuxPluginHost(Path("config"), Path("state"), {})
        self.assertNotIn("plugin_demo_ping", names(None))
        lazy._host = host
        for plugins in (host, lazy):
            with self.subTest(host=type(plugins).__name__):
                provider = hooks.MCPOrchestrationService()
                api = SimpleNamespace(plugins=plugins, _answer=lambda *args: None)
                provider._attach_control(api)
                self.addCleanup(provider._detach_control)
                discovered = names(api)
                self.assertIsNotNone(provider._runtime)
                self.addCleanup(provider._runtime.close)
                self.assertIs(provider.runtime.plugins.plugin_host, host)
                self.assertIn("plugin_demo_ping", discovered)
                for existing in (hooks.MCPOrchestrationService(runtime=provider.runtime),
                                 SimpleNamespace(runtime=provider.runtime)):
                    self.assertEqual(names(SimpleNamespace(_mcp_provider=existing)), discovered)

    def test_run_context_is_shared_without_loading_launcher(self):
        _run_cold("""
            from recursion_core.daemon import control_adapter as adapter, _in_process_launcher as inproc, _run_context
            ctx = adapter.RunContext("demo")
            with adapter.bound_run(ctx):
                assert inproc._current_run_context() is ctx
            assert inproc._current_run_context() is None
            assert "recursion_core.daemon.launcher" not in sys.modules
            from recursion_core.daemon import launcher
            assert adapter.RunContext is launcher.RunContext
            assert adapter.bound_run is launcher.bound_run
            assert launcher._current is _run_context._current
            with launcher.bound_run(ctx):
                assert inproc._current_run_context() is ctx
        """)

    def test_route_adapters_defer_mcp_injection(self):
        _run_cold("""
            from types import SimpleNamespace
            from recursion_core.routes.claude_code import ClaudeCodeAdapter
            from recursion_core.routes.codex import CodexAdapter
            claude = ClaudeCodeAdapter(None, None, None, {})
            codex = CodexAdapter(None, None, None, {})
            for adapter in (claude, codex):
                assert adapter.apply_mcp_argv(["engine"], SimpleNamespace(active=False)) == ["engine"]
            assert "recursion_core.routes._mcp_inject" not in sys.modules
            cfg = SimpleNamespace(active=True, config_path="/tmp/demo/mcp.json")
            assert claude.apply_mcp_argv(["claude"], cfg) == ["claude", "--mcp-config", cfg.config_path]
            cfg.spec = SimpleNamespace(name="demo", command="python", args=(), env={})
            args = codex.apply_mcp_argv(["codex", "app-server"], cfg)
            assert args[-1] == "app-server" and 'mcp_servers.demo.command="python"' in args
        """)

    def test_unix_socket_path_defers_ipaddress_but_refuses_ip_literals(self):
        _run_cold("""
            import os
            from recursion_core.control_transport import unix
            path = os.path.abspath("/tmp/demo/control.sock")  # Include the drive on Windows.
            assert unix.refuse_remote_bind(path) == path
            assert "ipaddress" not in sys.modules
            for address in ("127.0.0.1", "::1"):
                try:
                    unix.refuse_remote_bind(address)
                except unix.RemoteBindRefused:
                    continue
                raise AssertionError(address)
        """)

    def test_crossos_modules_skip_optional_dependencies(self):
        for module in ("recursion_core.daemon.crossos_runtime", "recursion_core.daemon._crossos_daemon"):
            with self.subTest(module=module):
                _run_cold("""
                    import importlib
                    importlib.import_module(sys.argv[2])
                    excluded = {"ctypes", "tomllib", "shutil", "recursion_core.daemon.plugins",
                                "recursion_core.settings", "recursion_core.child_env.policy", "cryptography"}
                    loaded = excluded.intersection(sys.modules)
                    assert not loaded, sorted(loaded)
                """, module)

    def test_in_process_launcher_skips_external_engine_dependencies(self):
        _run_cold("""
            import time
            from recursion_core.control import hooks
            from recursion_core.daemon import _fleet_compose as fleet
            factory = fleet.make_fleet_launcher(None, None, None, None, None)
            launcher = factory("recursion_loop")
            assert launcher.is_in_process
            launcher.close()
            assert "recursion_core.child_env.policy" not in sys.modules
            assert "recursion_core.daemon._fleet_launcher" not in sys.modules
            adapters = fleet.build_engine_adapters(hooks.bare(), {}, lambda engine: None, time.monotonic, None, {})
            assert tuple(adapters) == ("claude_code", "codex")
            assert "recursion_core.routes.driver_hooks" not in sys.modules
        """)

    def test_darwin_layouts_bind_ctypes_only_on_first_access(self):
        _run_cold("""
            from recursion_core.daemon import _crossos_darwin as darwin
            assert {"_DarwinSigInfo", "_DarwinProcBsdInfo"}.issubset(dir(darwin))
            assert "ctypes" not in sys.modules
            sig_info, proc_info = darwin._DarwinSigInfo, darwin._DarwinProcBsdInfo
            import ctypes
            assert ctypes.sizeof(sig_info) == 128
            assert ctypes.sizeof(proc_info) == 136
            assert darwin._DarwinSigInfo is sig_info
            assert darwin._DarwinProcBsdInfo is proc_info
        """)
        with self.assertRaises(AttributeError):
            getattr(darwin_mod, "_unknown_darwin_type")

    def test_darwin_ps_fallback_uses_patched_subprocess(self):
        sub = mock.Mock(SubprocessError=RuntimeError)
        sub.run.return_value = SimpleNamespace(returncode=0, stdout="S Mon Jan  1 00:00:00 2024\n")
        with mock.patch.object(darwin_mod, "subprocess", sub):
            self.assertEqual(darwin_mod._darwin_ps_fallback(123, zombie=False), "darwin:Mon Jan  1 00:00:00 2024")
            self.assertEqual(sub.run.call_args.args[0], ["/bin/ps", "-p", "123", "-o", "state=", "-o", "lstart="])
            sub.run.side_effect = RuntimeError("ps failed")
            self.assertIsNone(darwin_mod._darwin_ps_fallback(123, zombie=False))

    def test_control_adapter_exports_resolve_on_demand(self):
        _run_cold("""
            from recursion_core.daemon import control_adapter as adapter
            names = {"PluginHost", "settings_file", "RunContext", "Refused", "ClaudeCodeAdapter", "CodexAdapter",
                     "LEDGER_FILE", "REVOCATION_FILE"}
            assert names.issubset(dir(adapter))
            assert names.isdisjoint(vars(adapter))
            assert "recursion_core.daemon.plugins" not in sys.modules
            assert "recursion_core.settings" not in sys.modules
            resolved = {name: getattr(adapter, name) for name in names}
            from recursion_core import settings
            from recursion_core.daemon import launcher, plugins
            from recursion_core.plugin_security import Refused
            from recursion_core.routes import ClaudeCodeAdapter, CodexAdapter
            expected = dict(PluginHost=plugins.PluginHost, settings_file=settings, RunContext=launcher.RunContext,
                            Refused=Refused, ClaudeCodeAdapter=ClaudeCodeAdapter, CodexAdapter=CodexAdapter,
                            LEDGER_FILE=plugins.LEDGER_FILE, REVOCATION_FILE=plugins.REVOCATION_FILE)
            for name, value in expected.items():
                assert resolved[name] is value and vars(adapter)[name] is value, name
        """)
        with self.assertRaises(AttributeError):
            getattr(control_adapter, "_unknown_control_export")

    def test_in_force_honors_patched_settings(self):
        row = control_adapter.READING_MAX_ROW
        settings = SimpleNamespace(DECLARED={row: SimpleNamespace(default=mock.sentinel.default)})
        with mock.patch.object(control_adapter, "settings_file", settings):
            self.assertIs(control_adapter._in_force({}, row), mock.sentinel.default)
            self.assertEqual(control_adapter._in_force({row: 3}, row), 3)

    def test_lazy_import_honors_explicit_none(self):
        with mock.patch.object(control_adapter, "settings_file", None):
            self.assertIsNone(control_adapter._lazy("settings_file"))


class EphemeralRunTimingTests(unittest.TestCase):
    def test_only_deferred_native_windows_runs_use_longer_flush_window(self):
        from recursion_core.daemon import _crossos_registry as registry

        for native, deferred in ((False, False), (False, True), (True, False), (True, True)):
            with (self.subTest(native=native, deferred=deferred),
                  mock.patch.object(registry, "is_native_win32", return_value=native),
                  mock.patch.object(registry, "_open_runs_sqlite", return_value=(mock.MagicMock(), "runs")),
                  closing(registry.DurableLocalRunRegistry("state", defer_ephemeral_runs=deferred)) as reg):
                flusher = reg._ephem_flusher
                timing = (flusher._idle_window_s, flusher._max_defer_s, flusher._batch_size)
                self.assertEqual(timing, (0.04, 0.45, 128) if native and deferred else (0.025, 0.25, 64))


class RuntimeTuningTokenTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.multiple(
            qos, _GC_ACTIVE=0, _GIL_ACTIVE=1, _GIL_SAVED_INTERVAL=0.005, _GIL_MODIFIED=True,
        ))
        self.enterContext(mock.patch.object(qos, "_gil_tuning_eligible", return_value=True))
        self.write_interval = self.enterContext(mock.patch.object(sys, "setswitchinterval"))

    def test_integer_zero_releases_neither_reference(self):
        qos._GC_ACTIVE = 1
        qos.leave_daemon_runtime_tuning(0)
        self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 1))
        self.write_interval.assert_not_called()

    def test_missing_token_without_gc_owner_leaves_gil_alone(self):
        for args in ((), (None,)):
            with self.subTest(args=args):
                qos.leave_daemon_runtime_tuning(*args)
                self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (0, 1))
                self.write_interval.assert_not_called()

    def test_missing_token_with_mixed_entries_releases_only_gc(self):
        # One entry preceded GIL enablement (True, False), the other acquired both (True, True).
        qos._GC_ACTIVE = 2
        qos.leave_daemon_runtime_tuning(None)
        self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 1))
        self.write_interval.assert_not_called()


class TimerTuningTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.multiple(qos, _TIMER_ACTIVE=0, _TIMER_WINMM=None))
        self.winmm = mock.Mock()
        self.winmm.timeBeginPeriod.return_value = 0
        self.ctypes = mock.Mock()
        self.ctypes.WinDLL.return_value = self.winmm

    def test_first_enter_and_last_leave_share_one_timer_request(self):
        with mock.patch.object(qos, "_win32_ctypes", return_value=self.ctypes):
            self.assertIs(qos.enter_daemon_timer_tuning(), True)
            self.assertEqual(qos._TIMER_ACTIVE, 1)
            self.assertIs(qos._TIMER_WINMM, self.winmm)
            self.winmm.timeBeginPeriod.assert_called_once_with(1)
            self.assertIs(qos.enter_daemon_timer_tuning(), True)
            self.assertEqual(qos._TIMER_ACTIVE, 2)
            self.ctypes.WinDLL.assert_called_once_with("winmm")
            self.winmm.timeBeginPeriod.assert_called_once_with(1)

            qos.leave_daemon_timer_tuning()
            self.assertEqual(qos._TIMER_ACTIVE, 1)
            self.winmm.timeEndPeriod.assert_not_called()
            qos.leave_daemon_timer_tuning()
            self.assertEqual(qos._TIMER_ACTIVE, 0)
            self.assertIsNone(qos._TIMER_WINMM)
            self.winmm.timeEndPeriod.assert_called_once_with(1)
            qos.leave_daemon_timer_tuning()
            self.assertEqual(qos._TIMER_ACTIVE, 0)
            self.winmm.timeEndPeriod.assert_called_once_with(1)
            for fn in (self.winmm.timeBeginPeriod, self.winmm.timeEndPeriod):
                self.assertEqual(fn.argtypes, (self.ctypes.c_uint,))
                self.assertIs(fn.restype, self.ctypes.c_uint)

    def test_failed_begin_does_not_acquire_a_reference(self):
        self.winmm.timeBeginPeriod.return_value = 1
        with mock.patch.object(qos, "_win32_ctypes", return_value=self.ctypes):
            self.assertIs(qos.enter_daemon_timer_tuning(), False)
            self.winmm.timeBeginPeriod.assert_called_once_with(1)
            self.assertEqual(qos._TIMER_ACTIVE, 0)
            self.assertIsNone(qos._TIMER_WINMM)
            qos.leave_daemon_timer_tuning()
            self.winmm.timeEndPeriod.assert_not_called()

    def test_non_windows_skips_winmm(self):
        with mock.patch.object(sys, "platform", "linux"), mock.patch.dict(sys.modules, ctypes=self.ctypes):
            self.assertIs(qos.enter_daemon_timer_tuning(), False)
        self.ctypes.WinDLL.assert_not_called()
        self.assertEqual(qos._TIMER_ACTIVE, 0)

    def test_close_releases_once_even_when_teardown_raises(self):
        for error in (None, RuntimeError("teardown failed")):
            with (self.subTest(error=error),
                  mock.patch.object(runtime, "teardown_composition", side_effect=error) as teardown,
                  mock.patch.object(runtime, "leave_daemon_timer_tuning") as leave_timer):
                live = runtime.CrossOSDaemonRuntime(
                    state_dir=Path("state"), runtime_dir=Path("runtime"), hooks=mock.Mock(), context=mock.Mock(),
                    control=SimpleNamespace(starter=None), daemon=mock.Mock(), hostos_svc=mock.Mock(),
                    server=mock.Mock(transport_kind=runtime.TRANSPORT_UNIX), store=None, timer_tuned=True,
                )
                if error is None:
                    live.close()
                else:
                    with self.assertRaisesRegex(RuntimeError, "teardown failed"):
                        live.close()
                self.assertFalse(live._timer_tuned)
                live.close()
                teardown.assert_called_once()
                leave_timer.assert_called_once_with()

    def test_startup_failure_preserved_when_both_releases_raise(self):
        token = (True, False)
        with (mock.patch.object(runtime, "opt_out_win32_ecoqos"),
              mock.patch.object(runtime, "apply_win32_worker_qos"),
              mock.patch.object(runtime, "_compose_crossos_hooks"),
              mock.patch.object(runtime, "enter_daemon_runtime_tuning", return_value=token),
              mock.patch.object(runtime, "enter_daemon_timer_tuning", return_value=True),
              mock.patch.object(runtime, "start_composition_locks", side_effect=RuntimeError("startup failed")),
              mock.patch.object(runtime, "teardown_composition"),
              mock.patch.object(runtime, "leave_daemon_timer_tuning", side_effect=ValueError) as leave_timer,
              mock.patch.object(runtime, "leave_daemon_runtime_tuning", side_effect=ValueError) as leave_runtime):
            with self.assertRaisesRegex(RuntimeError, "startup failed"):
                runtime.compose_local_runtime("state", "runtime")
            leave_timer.assert_called_once_with()
            leave_runtime.assert_called_once_with(token)


class RuntimeShutdownWarningTests(unittest.TestCase):
    def setUp(self):
        self.daemon, self.reconciler = mock.Mock(), mock.Mock()
        self.registry, self.kill_tree = mock.Mock(), mock.Mock()
        self.server = mock.Mock(transport_kind=runtime.TRANSPORT_UNIX, SUPPORTS_DEFERRED_LOCK_RELEASE=False)
        self.runtime = runtime.CrossOSDaemonRuntime(
            state_dir=Path("state"), runtime_dir=Path("runtime"), hooks=mock.Mock(), context=mock.Mock(),
            control=SimpleNamespace(starter=None), daemon=self.daemon, server=self.server, hostos_svc=mock.Mock(),
            store=mock.Mock(), reconciler=self.reconciler, run_registry=self.registry, kill_tree=self.kill_tree,
        )
        self.addCleanup(self.runtime.close)

    def _assert_shutdown_warning(self, method):
        with self.assertLogs("recursion_core.daemon.crossos_runtime", level="WARNING") as logs:
            self.runtime.close()
        warning, = logs.records
        self.assertEqual(warning.levelno, logging.WARNING)
        self.assertIn(method, warning.getMessage())
        self.assertTrue(self.runtime.closed)
        self.assertIsNone(self.runtime.store)
        self.daemon.close.assert_called_once_with()
        self.reconciler.snapshot_before_shutdown.assert_called_once_with()
        self.daemon.flush_pending.assert_called_once_with()
        self.server.close.assert_called_once_with()
        self.registry.close.assert_called_once_with()
        self.kill_tree.close.assert_called_once_with()

    def test_snapshot_failure_warns_and_teardown_continues(self):
        self.reconciler.snapshot_before_shutdown.side_effect = RuntimeError("snapshot failed")
        self._assert_shutdown_warning("snapshot_before_shutdown")

    def test_flush_failure_warns_and_teardown_continues(self):
        self.daemon.flush_pending.side_effect = RuntimeError("flush failed")
        self._assert_shutdown_warning("flush_pending")


class LocalServeParserTests(unittest.TestCase):
    def test_iterator_fallback_reports_original_unknown_argument(self):
        err = io.StringIO()
        with (mock.patch.object(cli, "opt_out_win32_ecoqos"),
              mock.patch.object(cli, "default_local_dirs", side_effect=AssertionError("started serving"))):
            rc = cli.run_local_serve_cli(iter(["--unknown"]), stderr=err)
        self.assertEqual(rc, cli.EXIT_USAGE)
        self.assertIn("usage error:", err.getvalue())
        self.assertIn("--unknown", err.getvalue())

    def test_supported_arguments_match_argparse(self):
        parser = cli._make_cli_parser("recursiond local-serve", "Serve locally")
        cli.configure_local_serve_parser(parser)
        for argv in (
            [],
            ["--routes", "routes.json", "--config-dir", "my config", "--state-dir", "state",
             "--runtime-dir", "runtime", "--transport", "unix", "--with-gui", "--gui-port", "8080", "--once"],
            ["--routes=routes.toml", "--config-dir=config", "--state-dir=state", "--runtime-dir=run",
             "--transport=loopback_auth", "--gui-port=0"],
            ["--routes", "one", "--routes=two", "--config-dir=a", "--config-dir", "b",
             "--state-dir=first", "--state-dir=second", "--runtime-dir=x", "--runtime-dir=y",
             "--transport=unix", "--transport", "auto", "--gui-port=42", "--gui-port", "43",
             "--with-gui", "--with-gui", "--once", "--once"],
            ["--routes=-name=value", "--state-dir=", "--gui-port", "-1"],
        ):
            with self.subTest(argv=argv):
                actual = cli._fast_parse_local_serve(argv)
                self.assertIsNotNone(actual)
                self.assertEqual(vars(actual), vars(parser.parse_args(argv)))

    def test_help_and_unsupported_arguments_fall_back_to_argparse(self):
        for argv in (
            ["-h"], ["--help"], ["--unknown"], ["--routes"], ["--state-dir", "--once"],
            ["--transport", "tcp"], ["--transport=invalid"], ["--gui-port", "abc"], ["--gui-port=1.2"],
            ["positional"], ["--"], ["--with-gui=true"], ["--once", "--help"],
        ):
            with self.subTest(argv=argv):
                self.assertIsNone(cli._fast_parse_local_serve(argv))


class LazyEmptyLinuxPluginHostTests(unittest.TestCase):
    def test_empty_reads_and_close_do_not_import_plugins(self):
        _run_cold("""
            import copy
            import tempfile
            from pathlib import Path
            from unittest import TestCase, mock
            from recursion_core.daemon import _crossos_plugins as xplug
            assert xplug.PluginHost is None
            with tempfile.TemporaryDirectory() as root, mock.patch.object(xplug.sys, "platform", "linux"):
                config = Path(root) / "config"
                config.mkdir()
                host = xplug.build_crossos_plugin_host(Path(root) / "state", config_dir=config)
                assert isinstance(host, xplug._LazyEmptyLinuxPluginHost)
                assert host.registries == ()
                assert host.route_records() == []
                for invalid in ("", None, 1):
                    assert host.status(invalid) == {"code": "request_invalid", "detail": "plugin_id"}
                assert host.status("late") == {"code": "plugin_unknown", "detail": "late"}
                assert not hasattr(host, "__len__")
                assert copy.copy(host)._host is None
                TestCase().assertRaises(AttributeError, getattr, host, "__custom__")
                assert host._host is None
                assert "recursion_core.daemon.plugins" not in sys.modules
                host.close()
                host.close()
                assert host._closed
                assert host._host is None
                assert "recursion_core.daemon.plugins" not in sys.modules
        """)

    def test_inventory_reports_failed_self_test_despite_available_spec(self):
        from recursion_core.daemon import plugins

        config, state = Path("config"), Path("state")
        reason = "ed25519 self-test failed"
        verification = f"unavailable: {reason}; see crypto.verifier_backend"
        lazy = xplug._LazyEmptyLinuxPluginHost(config, state, {"require_signed": True})
        with (closing(lazy), mock.patch("importlib.util.find_spec", return_value=object()) as find,
              mock.patch.object(plugins, "backend_available", return_value=False),
              mock.patch.object(plugins, "unavailable_reason", return_value=reason)):
            if _LINUX:
                with closing(plugins.PluginHost(config, state, require_signed=True, _empty_boot_verdict=True)) as real:
                    actual = lazy.inventory()
                    self.assertEqual(actual, real.inventory())
                    self.assertEqual(actual["verification"], verification)
            else:
                with mock.patch.object(plugins, "PluginHost") as factory:
                    inventory = factory.return_value.inventory
                    inventory.return_value = {
                        "plugins": [], "verification": verification, "core_poisoned": None,
                        "authority_profile": "not configured", "approvals_drawn": 0,
                        "approval_surface": "none: no surface can approve or veto yet, so no effect is authorized",
                        "containment": "none: plugins run in the daemon process and uid",
                    }
                    self.assertIs(lazy.inventory(), inventory.return_value)
                    self.assertIs(lazy._host, factory.return_value)
                    factory.assert_called_once_with(config, state, require_signed=True, _empty_boot_verdict=True)
                    inventory.assert_called_once_with()
            find.assert_not_called()

    def test_construction_failure_is_cached_across_attribute_reads(self):
        from recursion_core.daemon import plugins

        host = xplug._LazyEmptyLinuxPluginHost(Path("config"), Path("state"), {"require_signed": True})
        with mock.patch.object(plugins, "PluginHost", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, getattr, host, "health")
            self.assertIsNone(host._init_error)
        error = RuntimeError("construction failed")
        with mock.patch.object(plugins, "PluginHost", side_effect=error) as factory:
            with self.assertRaises(RuntimeError) as caught:
                host.health
            self.assertIs(caught.exception, error)
            for attr in ("records", "health"):
                try:
                    getattr(host, attr)
                except RuntimeError as exc:
                    self.assertIs(exc, error)
                    frames = traceback.extract_tb(exc.__traceback__)
                    self.assertEqual([f.name for f in frames[1:]], ["__getattr__", "_ensure_host"])
                else:
                    self.fail("expected cached construction failure")
            host.close()
            factory.assert_called_once()
        self.assertIsNone(host._host)

    def test_magic_mock_is_not_a_lazy_host(self):
        from recursion_core.control.mcp import extension_tools as ext, hooks

        host = mock.MagicMock(_host=None, loader=None)
        ctrl = control_adapter.DaemonControl(None, None, None, None, "state", plugins=host)
        rt = runtime.CrossOSDaemonRuntime(
            state_dir=Path("state"), runtime_dir=Path("rt"), hooks=None, context=None, control=ctrl,
            daemon=None, server=mock.Mock(transport_kind=runtime.TRANSPORT_UNIX), hostos_svc=None,
            store=None, plugins=host,
        )
        self.assertIs(ctrl.plugins, host)
        self.assertIs(rt.plugins, host)
        provider = hooks.MCPOrchestrationService()
        provider._attach_control(ctrl)
        self.addCleanup(provider._detach_control)
        mcp = ext._peek_provider_runtime(provider)  # Binds ctrl.plugins via PluginToolRegistry.bind_plugin_host.
        self.assertIsNotNone(mcp)
        self.addCleanup(mcp.close)
        self.assertIs(mcp.plugins.plugin_host, host)
        host._ensure_host.assert_not_called()

    def test_first_attribute_after_close_uses_a_closed_host(self):
        from recursion_core.daemon import plugins

        host = xplug._LazyEmptyLinuxPluginHost(Path("config"), Path("state"), {"require_signed": True})
        real = SimpleNamespace(records=[], close=mock.Mock())
        with mock.patch.object(plugins, "PluginHost", return_value=real) as factory:
            host.close()
            factory.assert_not_called()
            with self.assertRaises(AttributeError):
                getattr(host, "unknown_attribute")
            real.close.assert_called_once_with()
            self.assertIs(host.records, real.records)
            host.close()
            real.close.assert_called_once_with()
            factory.assert_called_once()

    def test_materializes_signed_host_once_and_retains_it_after_close(self):
        from recursion_core.daemon import plugins

        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv25-host-")))
        config, state = root / "config", root / "state"
        config.mkdir(mode=0o700)
        with mock.patch.object(xplug.sys, "platform", "linux"), mock.patch.object(xplug, "PluginHost", None):
            host = xplug.build_crossos_plugin_host(state, config_dir=config, plugin_options={"require_signed": False})
        self.addCleanup(host.close)
        self.assertIsInstance(host, xplug._LazyEmptyLinuxPluginHost)
        self.assertIsNone(host._host)
        real_host = plugins.PluginHost
        with mock.patch.object(plugins, "PluginHost", side_effect=real_host if _LINUX else None) as factory:
            if not _LINUX:
                factory.return_value = SimpleNamespace(records=[], close=mock.Mock(), inventory=lambda: {"plugins": []})
            materialized = host._ensure_host()
            self.assertIs(host._ensure_host(), materialized)
            if _LINUX:
                self.assertIsInstance(materialized, real_host)
            self.assertEqual(host.inventory()["plugins"], [])
            factory.assert_called_once_with(config, state, require_signed=True, _empty_boot_verdict=True)

        original_close = materialized.close

        def check_close():
            self.assertFalse(host._lock.locked())
            self.assertIs(host._host, materialized)
            original_close()

        with mock.patch.object(materialized, "close", side_effect=check_close) as close:
            host.close()
            host.close()
            close.assert_called_once_with()
        self.assertIs(host._host, materialized)
        self.assertIs(host.records, materialized.records)
        self.assertEqual(host.inventory(), materialized.inventory())
        with self.assertRaises(AttributeError):
            getattr(host, "unknown_attribute")

    @unittest.skipUnless(_LINUX, "Linux empty plugin host")
    @needs_crypto
    def test_late_signed_plugin_cannot_change_empty_boot_verdict_or_host_identity(self):
        from recursion_core.control.mcp import hooks as mcp_hooks
        from recursion_core.daemon.breaker import STORE_DIR
        from recursion_core.daemon.plugins import PluginHost, REVOCATION_FILE

        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv25-late-")))
        config, state, marker = root / "recursion", root / "state", root / "ran"
        config.mkdir(mode=0o700)
        env = {"HOME": str(root), "XDG_CONFIG_HOME": str(root), "PATH": "/usr/bin:/bin"}
        with runtime.compose_local_runtime(state, root / "rt", environ=env) as rt:
            lazy = rt._plugins
            self.assertIsInstance(lazy, xplug._LazyEmptyLinuxPluginHost)
            self.assertIs(rt.control._plugins, lazy)
            self.assertIsNone(lazy._host)
            key = Key()
            source = (f"with open({str(marker)!r}, 'w') as f:\n    f.write('ran')\n".encode()
                      + fx.OPERATOR_SOURCE)
            fx.write_plugin(config / "plugins" / "late", source, key=key, plugin_id="late")
            fx.write_install(config, trusted={"dev": key.public}, grants=[fx.grant_for(source, key=key, plugin_id="late")])

            self.assertEqual(rt.control.call("plugin.status", {"plugin_id": "late"}),
                             {"code": "plugin_unknown", "detail": "late"})
            routes = rt.control.call("route.list")
            self.assertEqual(routes["code"], "ok")
            self.assertEqual([row for row in routes["routes"] if row["class"] == "plugin"], [])
            self.assertIsNone(lazy._host)

            listed = rt.control.call("plugin.list")
            host = lazy._host
            self.assertIsInstance(host, PluginHost)
            self.assertIs(rt.plugins, host)
            self.assertIs(rt.control.plugins, host)
            self.assertIs(mcp_hooks.provider_of(rt.hooks).runtime.plugins.plugin_host, host)
            self.assertEqual(host.inventory()["plugins"], [])
            self.assertEqual(listed, {"code": "ok", **host.inventory()})
            self.assertEqual((host.records, host.registries), ([], ()))
            self.assertEqual(host.verification, "available")
            self.assertIsNone(host.loader)
            self.assertFalse((rt.state_dir / STORE_DIR / REVOCATION_FILE).exists())
        self.assertFalse(marker.exists())
        self.assertFalse((state / STORE_DIR / REVOCATION_FILE).exists())


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
