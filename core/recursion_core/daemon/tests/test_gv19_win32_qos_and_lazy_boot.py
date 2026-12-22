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
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _win32_qos


class TestWin32EcoQosOptOut(unittest.TestCase):
    def test_returns_bool_on_current_host(self) -> None:
        res = _win32_qos.opt_out_win32_ecoqos()
        self.assertIsInstance(res, bool)
        if sys.platform == "win32" and os.name == "nt":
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

    def _assert_tuned(self) -> None:
        self.assertIs(gc.isenabled(), True)
        t0, t1, t2 = gc.get_threshold()
        ft = hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()
        self.assertTrue(t0 >= 50000 if ft else (t0 >= 10000 and t1 >= 20 and t2 >= 20), (t0, t1, t2))

    def test_refcounted_enter_leave_restores_and_respects_zero(self) -> None:
        with self._isolated() as base:
            self.assertIs(_win32_qos.enter_daemon_gc_tuning(), True)
            self._assert_tuned()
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

    def test_compose_local_runtime_tunes_and_restores_on_close(self) -> None:
        from recursion_core.daemon.crossos_runtime import compose_local_runtime
        with self._isolated() as base, tempfile.TemporaryDirectory() as td:
            s, r = Path(td, "s"), Path(td, "r")
            for d in (s, r):
                d.mkdir()
            with compose_local_runtime(s, r) as rt:
                self._assert_tuned()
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
            assert "recursion_core.routing" not in sys.modules
            assert "recursion_loop" in hooks.engines.names()
            assert len(hooks.engines.names()) == 11
        """)


if __name__ == "__main__":
    unittest.main()
