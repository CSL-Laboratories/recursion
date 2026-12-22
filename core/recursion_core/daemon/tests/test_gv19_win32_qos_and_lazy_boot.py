"""GV-19 regression tests for Win32 EcoQoS and lazy boot contracts."""

from __future__ import annotations

import contextlib
import ctypes
import gc
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _win32_qos
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.hostos.persistence import is_native_win32


class TestWin32EcoQosOptOut(unittest.TestCase):
    def test_returns_bool_on_current_host(self) -> None:
        res = _win32_qos.opt_out_win32_ecoqos()
        self.assertIsInstance(res, bool)
        if is_native_win32():
            self.assertIs(res, True)
        else:
            self.assertIs(res, False)

    def test_safe_on_simulated_windows_and_missing_windll(self) -> None:
        applied = _win32_qos._APPLIED
        try:
            _win32_qos._APPLIED = None
            with mock.patch.object(os, "name", "nt"), mock.patch.object(sys, "platform", "linux"):
                self.assertIs(_win32_qos.opt_out_win32_ecoqos(), False)
                self.assertIsNone(_win32_qos._APPLIED)
            with (
                mock.patch.object(os, "name", "nt"),
                mock.patch.object(sys, "platform", "win32"),
                mock.patch.object(ctypes, "windll", None, create=True),
            ):
                self.assertIs(_win32_qos.opt_out_win32_ecoqos(), False)
                self.assertIsNone(_win32_qos._APPLIED)
            with (
                mock.patch.object(os, "name", "nt"),
                mock.patch.object(sys, "platform", "win32"),
                mock.patch.object(ctypes, "windll", object(), create=True),
                mock.patch.object(ctypes, "WinDLL", None, create=True),
            ):
                self.assertIs(_win32_qos.opt_out_win32_ecoqos(), False)
                self.assertIsNone(_win32_qos._APPLIED)
        finally:
            _win32_qos._APPLIED = applied

    def test_idempotent_caching_and_force_reapply(self) -> None:
        applied = _win32_qos._APPLIED
        calls = 0

        def set_info(handle, info_class, state_ptr, size):
            nonlocal calls
            calls += 1
            self.assertEqual(handle, 1)
            self.assertEqual(info_class, 4)
            state = state_ptr._obj
            self.assertEqual((state.Version, state.ControlMask, state.StateMask), (1, 1, 0))
            self.assertEqual(size, ctypes.sizeof(state))
            return 1

        kernel32 = SimpleNamespace(GetCurrentProcess=mock.Mock(return_value=1), SetProcessInformation=set_info)
        try:
            _win32_qos._APPLIED = None
            with (
                mock.patch.object(os, "name", "nt"),
                mock.patch.object(sys, "platform", "win32"),
                mock.patch.object(ctypes, "windll", object(), create=True),
                mock.patch.object(ctypes, "WinDLL", return_value=kernel32, create=True),
            ):
                self.assertIs(_win32_qos.opt_out_win32_ecoqos(), True)
                self.assertEqual(calls, 1)
                self.assertIs(_win32_qos.opt_out_win32_ecoqos(force=False), True)
                self.assertEqual(calls, 1)
                self.assertIs(_win32_qos.opt_out_win32_ecoqos(force=True), True)
                self.assertEqual(calls, 2)
        finally:
            _win32_qos._APPLIED = applied


class TestDaemonGcTuning(unittest.TestCase):
    @contextlib.contextmanager
    def _isolated(self):
        q = _win32_qos
        saved = (gc.get_threshold(), q._GC_ACTIVE, q._GC_SAVED_THRESHOLD, q._GC_MODIFIED)
        q._GC_ACTIVE, q._GC_SAVED_THRESHOLD, q._GC_MODIFIED = 0, None, False
        try:
            gc.set_threshold(700, 10, 10)
            yield gc.get_threshold()
        finally:
            gc.set_threshold(*saved[0])
            q._GC_ACTIVE, q._GC_SAVED_THRESHOLD, q._GC_MODIFIED = saved[1:]

    def _assert_tuned(self, base: tuple[int, int, int]) -> None:
        self.assertIs(gc.isenabled(), True)
        t0, t1, t2 = gc.get_threshold()
        ft = hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()
        if ft:
            self.assertGreaterEqual(t0, 50000, (t0, t1, t2))
            return
        self.assertGreaterEqual(t0, 10000, (t0, t1, t2))
        self.assertGreaterEqual(t1, 20, (t0, t1, t2))
        if base[2] > 0:
            self.assertGreaterEqual(t2, 20, (t0, t1, t2))
        else:
            self.assertEqual(t2, 0, (t0, t1, t2))

    def test_refcounted_enter_leave_restores_and_respects_zero(self) -> None:
        with self._isolated() as base:
            self.assertIs(_win32_qos.enter_daemon_gc_tuning(), True)
            self._assert_tuned(base)
            tuned = gc.get_threshold()
            self.assertIs(_win32_qos.enter_daemon_gc_tuning(), True)
            _win32_qos.leave_daemon_gc_tuning()
            self.assertEqual(gc.get_threshold(), tuned)
            _win32_qos.leave_daemon_gc_tuning()
            self.assertEqual(gc.get_threshold(), base)
            _win32_qos.leave_daemon_gc_tuning()
            self.assertEqual((_win32_qos._GC_ACTIVE, gc.get_threshold()), (0, base))
            gc.set_threshold(0, 10, 10)
            zero = gc.get_threshold()
            _win32_qos.enter_daemon_gc_tuning()
            self.assertEqual((gc.get_threshold(), _win32_qos._GC_MODIFIED), (zero, False))
            _win32_qos.leave_daemon_gc_tuning()
            self.assertEqual(gc.get_threshold(), zero)

    def test_gil_314_ignored_gen2_threshold_tuning_and_restore(self) -> None:
        state = [700, 10, 0]

        def fake_get() -> tuple[int, int, int]:
            return (state[0], state[1], 0)

        def fake_set(t0: int, t1: int = 10, t2: int = 0) -> None:
            state[:] = [int(t0), int(t1), 0]

        with (
            self._isolated(),
            mock.patch.object(sys, "_is_gil_enabled", return_value=True, create=True),
            mock.patch.object(gc, "get_threshold", side_effect=fake_get),
            mock.patch.object(gc, "set_threshold", side_effect=fake_set),
        ):
            base = gc.get_threshold()
            self.assertEqual(base, (700, 10, 0))
            self.assertIs(_win32_qos.enter_daemon_gc_tuning(), True)
            self._assert_tuned(base)
            self.assertEqual(gc.get_threshold(), (10000, 20, 0))
            _win32_qos.leave_daemon_gc_tuning()
            self.assertEqual(gc.get_threshold(), (700, 10, 0))

    def test_compose_local_runtime_tunes_and_restores_on_close(self) -> None:
        if os.name == "nt" and not is_native_win32():
            self.skipTest("compose_local_runtime requires native Win32 or POSIX OS locks")
        from recursion_core.daemon.crossos_runtime import compose_local_runtime
        with self._isolated() as base, tempfile.TemporaryDirectory(
            prefix="gv19-gc-", dir="/tmp" if sys.platform == "darwin" else None,
        ) as td:
            s, r = Path(td, "s"), Path(td, "r")
            with compose_local_runtime(s, r) as rt:
                self._assert_tuned(base)
                self.assertEqual(_win32_qos._GC_ACTIVE, 1)
            self.assertEqual((_win32_qos._GC_ACTIVE, gc.get_threshold()), (0, base))
            rt.close()
            self.assertEqual((_win32_qos._GC_ACTIVE, gc.get_threshold()), (0, base))
            self.assertIs(gc.isenabled(), True)


class TestLazyBootInvariants(unittest.TestCase):
    def _assert_fresh(self, code: str) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            p for p in (str(Path(__file__).resolve().parents[3]), env.get("PYTHONPATH", "")) if p
        )
        env.pop("PYTHONOPTIMIZE", None)
        proc = subprocess.run(
            [sys.executable, "-B", "-c", textwrap.dedent(code)],
            env=env, capture_output=True, text=True, timeout=20.0,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")

    def test_gui_hooks_lazy_import_and_pep562_exports(self) -> None:
        self._assert_fresh("""
            import sys
            import recursion_core.gui.hooks as gui_hooks
            for name in ("recursion_core.gui.surface", "recursion_core.gui.workspace",
                         "recursion_core.gui.workspace_widgets"):
                assert name not in sys.modules, name
            tracker, compiler = gui_hooks.WIDGET_TRACKER, gui_hooks.WIDGET_COMPILER
            assert tracker.__name__ == "WorkspaceWidgets"
            assert callable(compiler)
            assert "recursion_core.gui.workspace_widgets" in sys.modules
            try:
                gui_hooks.unknown_gv19_attribute
            except AttributeError:
                pass
            else:
                raise AssertionError("unknown GUI export did not raise AttributeError")
        """)

    def test_mcp_hooks_lazy_import_and_pending_security_on_runtime_access(self) -> None:
        self._assert_fresh("""
            import sys
            import recursion_core.control.mcp.hooks as mcp_hooks
            assert "recursion_core.hostos.computer_use" not in sys.modules
            assert "recursion_core.control.mcp._ext_dispatch" not in sys.modules
            import recursion_core.control.hooks as control_hooks
            hooks = control_hooks.Hooks()
            mcp_hooks.register(hooks)
            provider = mcp_hooks.provider_of(hooks)
            assert "recursion_core.hostos.computer_use" not in sys.modules
            assert "recursion_core.control.mcp._ext_dispatch" not in sys.modules
            from recursion_core.daemon._crossos_plugins import wire_crossos_plugin_security
            wire_crossos_plugin_security(hooks)
            assert "recursion_core.control.mcp._ext_dispatch" not in sys.modules
            assert "recursion_core.hostos.computer_use" not in sys.modules
            rt = provider.runtime
            assert type(rt).__name__ == "ExtensionRuntime"
            assert "recursion_core.control.mcp._ext_dispatch" in sys.modules
            assert rt.plugins._require_free_threaded is True
            assert rt.plugins._gil_probe is not None
        """)

    def test_workspace_hooks_lazy_import_and_service_start_and_mount(self) -> None:
        self._assert_fresh("""
            import sys
            import tempfile
            from pathlib import Path
            from types import SimpleNamespace
            import recursion_core.workspace.hooks as ws_hooks
            assert "recursion_core.workspace.replay" not in sys.modules
            assert "recursion_core.vfs.ops" not in sys.modules
            svc = ws_hooks.WorkspaceFlightService()
            with tempfile.TemporaryDirectory() as td:
                ctx = SimpleNamespace(state_dir=Path(td), control=None)
                try:
                    svc.start(ctx)
                    assert svc.dispatch("flight.status", {}).get("code") == "ok"
                    m = svc.mount_files("m1", {"/hello.txt": b"gv19"})
                    assert svc.read_file("m1", "/hello.txt") == b"gv19"
                    assert svc.get_mount("m1") is m
                finally:
                    svc.stop(ctx)
        """)

    def test_driver_hooks_lazy_import_and_pep562_exports(self) -> None:
        self._assert_fresh("""
            import sys
            import recursion_core.routes.driver_hooks as driver_hooks
            assert "recursion_core.routes.engines.recursion_loop" not in sys.modules
            assert "recursion_core.subscription_routes" not in sys.modules
            child_env, prepare = driver_hooks.OPENCODE_CHILD_ENV, driver_hooks.prepare_engine_mcp
            assert isinstance(child_env, tuple) and len(child_env) >= 1
            assert callable(prepare)
            try:
                driver_hooks.unknown_gv19_attribute
            except AttributeError:
                pass
            else:
                raise AssertionError("unknown driver export did not raise AttributeError")
        """)

    def test_compose_crossos_hooks_does_not_eagerly_import_routing(self) -> None:
        self._assert_fresh("""
            import sys
            from recursion_core.daemon._crossos_plugins import compose_crossos_hooks
            hooks = compose_crossos_hooks()
            for name in ("recursion_core.routing.config", "recursion_core.routing.router",
                         "recursion_core.routing.privacy_cost_router"):
                assert name not in sys.modules, name
            assert "recursion_loop" in hooks.engines.names()
            assert len(hooks.engines.names()) == 11
        """)

    def test_pep562_sibling_override_preservation_and_dir_exports(self) -> None:
        self._assert_fresh("""
            import recursion_core.child_env as ce
            s1 = object(); ce.BASE_NAMES = s1
            _ = ce.ChildRoute
            assert ce.BASE_NAMES is s1
            import recursion_core.daemon_install as di
            s2 = object(); di.MARKER = s2
            _ = di.UNIT_NAME
            assert di.MARKER is s2
            import recursion_core.plugin_security as ps
            s3 = object(); ps.HOST = s3
            _ = ps.PROTOCOL
            assert ps.HOST is s3
            import recursion_core.gui as gui
            assert {"Application", "compose"} <= set(dir(gui))
            import recursion_core.routes.driver_hooks as dh
            assert {"OPENCODE_CHILD_ENV", "prepare_engine_mcp", "parse_wrapper_pin"} <= set(dh.__all__)
            assert set(dh.__all__) <= set(dir(dh))
        """)

    def test_lazy_route_adapter_close_and_concurrency(self) -> None:
        from recursion_core.daemon._crossos_routes import _LazyRouteAdapter
        adapter = SimpleNamespace(run=mock.Mock(return_value={"code": "ok"}), close=mock.Mock())
        build = mock.Mock(return_value=adapter)
        proxy = _LazyRouteAdapter(build, supports_prepare=False)
        proxy.close()
        self.assertEqual(build.call_count, 0)
        for operation in (proxy._ensure, lambda: proxy.run({}, 0.0)):
            with self.assertRaises(RuntimeError): operation()
            self.assertEqual(build.call_count, 0)
        self.assertEqual(adapter.close.call_count, 0)

        proxy = _LazyRouteAdapter(build, supports_prepare=False)
        self.assertEqual(proxy.run({}, 0.0), {"code": "ok"})
        self.assertEqual(build.call_count, 1)
        adapter.run.assert_called_once_with({}, 0.0)
        proxy.close()
        proxy.close()
        self.assertEqual(adapter.close.call_count, 1)
        with self.assertRaises(RuntimeError): proxy._ensure()
        self.assertEqual(build.call_count, 1)

        build.reset_mock()
        adapter.close.reset_mock()
        entered, close_done, release = threading.Event(), threading.Event(), threading.Event()
        builder_errs, closer_errs = [], []

        def build_blocked():
            entered.set()
            if not release.wait(5.0): raise TimeoutError("adapter build was not released")
            return adapter

        def run_builder():
            try: proxy._ensure()
            except BaseException as exc: builder_errs.append(exc)

        def run_closer():
            try: proxy.close()
            except BaseException as exc: closer_errs.append(exc)
            finally: close_done.set()

        build.side_effect = build_blocked
        proxy = _LazyRouteAdapter(build, supports_prepare=False)
        builder = threading.Thread(target=run_builder, daemon=True)
        closer = threading.Thread(target=run_closer, daemon=True)
        builder.start()
        try:
            self.assertTrue(entered.wait(5.0), "adapter build did not start")
            closer.start()
            self.assertTrue(close_done.wait(5.0), "proxy.close() did not finish during build")
        finally:
            release.set()
            builder.join(timeout=5.0)
            if closer.ident is not None: closer.join(timeout=5.0)
        self.assertFalse(builder.is_alive())
        self.assertFalse(closer.is_alive())
        self.assertEqual(closer_errs, [])
        self.assertEqual([type(e) for e in builder_errs], [RuntimeError])
        self.assertEqual(str(builder_errs[0]), "route_adapter_closed")
        self.assertEqual((build.call_count, adapter.close.call_count), (1, 1))
        proxy.close()
        self.assertEqual(adapter.close.call_count, 1)
        with self.assertRaises(RuntimeError): proxy._ensure()
        self.assertEqual(build.call_count, 1)

    def test_collision_guards_preserve_module_type_overrides(self) -> None:
        self._assert_fresh("""
            import types
            import recursion_core.daemon_install as di
            import recursion_core.plugin_security as ps
            mod_di = types.ModuleType("override_di")
            mod_ps = types.ModuleType("override_ps")
            di.install = mod_di
            ps.canonical = mod_ps
            import recursion_core.daemon_install.install
            import recursion_core.plugin_security.canonical
            assert di.install is mod_di
            assert ps.canonical is mod_ps
        """)

    def test_lazy_mirror_constants_match_canonical_sources(self) -> None:
        import recursion_core.workspace.hooks as ws_hooks
        import recursion_core.workspace._flight_schema as flight_schema
        import recursion_core.control.mcp.hooks as mcp_hooks
        import recursion_core.control.mcp._ext_host_config as ext_host_config
        import recursion_core.daemon.gui as daemon_gui
        import recursion_core.gui.workspace as gui_workspace
        self.assertEqual(ws_hooks.DEFAULT_FLIGHT_BUDGET_BYTES, flight_schema.DEFAULT_FLIGHT_BUDGET_BYTES)
        self.assertEqual(ws_hooks.MAX_FLIGHT_BUDGET_BYTES, flight_schema.MAX_FLIGHT_BUDGET_BYTES)
        self.assertEqual(ws_hooks.FLIGHT_METHODS, flight_schema.FLIGHT_METHODS)
        self.assertEqual(ws_hooks.MUTATING_FLIGHT_METHODS, flight_schema.MUTATING_FLIGHT_METHODS)
        self.assertEqual(mcp_hooks.MCP_EXTENSIONS_FILE, ext_host_config.MCP_EXTENSIONS_FILE)
        self.assertEqual(daemon_gui.WORKSPACE_STOP_PATH, gui_workspace.STOP_PATH)


if __name__ == "__main__":
    unittest.main()
