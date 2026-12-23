"""Stage-2 GV-21: spawned-child GIL reporting, GC tuning, and O(1) fast-path public contracts."""

from __future__ import annotations

import ctypes
import gc
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from unittest import mock

from recursion_core.daemon import _win32_qos
from recursion_core.daemon._crossos_daemon import CrossOSDaemonRegistry
from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry
from recursion_core.daemon._local_endpoint import is_native_win32
from recursion_core.events import db as events_db
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge
from recursion_core.sessions.store import SessionStore
from recursion_core.sessions.subagents import CrossFamilyOrchestrator
from recursion_core.workspace._flight_handlers import PrelimBundleQueue

_REPO_ROOT = Path(__file__).resolve().parents[4]
_LIVE_GUI_SERVER = _REPO_ROOT / "desktop" / "tests" / "_live_gui_server.py"
_CDP_DRIVER = _REPO_ROOT / "desktop" / "tests" / "_cdp_driver.mjs"
FT_BUILD = sysconfig.get_config_var("Py_GIL_DISABLED") == 1
_PY_VERSION = sys.version.split()[0]
_BOOT_TIMEOUT_S = 90.0


def _skip_unless_live_gui(case: unittest.TestCase) -> None:
    if events_db.sqlite_wal_refusal() is not None:
        case.skipTest("host SQLite triggers intentional WAL bug refusal")
    if os.name == "nt" and not is_native_win32():
        case.skipTest("simulated windows lacks native Win32 kernel ACL backend")


def _child_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHON_GIL", "RECURSION_PYTHON_GIL",
                                                           "RECURSION_FREE_THREADED")}
    core = str(_REPO_ROOT / "core")
    prior = env.get("PYTHONPATH", "")
    env.update(PYTHONPATH=core + (os.pathsep + prior if prior else ""), PYTHONUTF8="1",
               PYTHONDONTWRITEBYTECODE="1", **extra)
    return env


class LiveGuiServerGilReporting(unittest.TestCase):
    def test_ready_payload_reports_gil_and_python_version(self) -> None:
        _skip_unless_live_gui(self)
        tmp = tempfile.mkdtemp(prefix="gv21-ready-")
        self.addCleanup(shutil.rmtree, tmp, True)
        ready_file = Path(tmp) / "ready.json"
        gil_args = ["-X", "gil=0"] if FT_BUILD else []
        proc = subprocess.Popen(
            [sys.executable, *gil_args, "-X", "utf8", "-B", str(_LIVE_GUI_SERVER)],
            cwd=str(_REPO_ROOT), env=_child_env(RECURSION_GUI_READY_FILE=str(ready_file)),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        watchdog = threading.Timer(_BOOT_TIMEOUT_S, proc.kill)
        watchdog.start()
        try:
            line = proc.stdout.readline()
            self.assertTrue(line, "live GUI server exited before ready")
            ready = json.loads(line.decode("ascii"))
            self.assertEqual(json.loads(ready_file.read_text(encoding="ascii")), ready)
            proc.stdin.close()
            _out, err = proc.communicate(timeout=_BOOT_TIMEOUT_S)
            self.assertEqual(proc.returncode, 0, err.decode("utf-8", "replace"))
        finally:
            watchdog.cancel()
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertIsInstance(ready["gil_enabled"], bool)
        self.assertEqual(ready["python_version"], _PY_VERSION)
        self.assertIs(ready["gil_enabled"], False if FT_BUILD else True)
        self.assertEqual(ready["runtime_mode"], "compose_local_runtime")


_NODE_SCRIPT = (
    "const { startLiveGuiServer } = await import(process.env.GV21_DRIVER_URL);\n"
    "const srv = await startLiveGuiServer(process.env.GV21_REPO_ROOT,"
    " { env: { ...process.env, PYTHON: process.env.GV21_PYTHON } });\n"
    "try {\n"
    "  process.stdout.write(JSON.stringify({ gilEnabled: srv.gilEnabled, readyGil: srv.ready.gil_enabled,"
    " pythonVersion: srv.pythonVersion }) + '\\n');\n"
    "} finally {\n"
    "  await srv.close();\n"
    "}\n"
)


class CdpDriverGilPropagation(unittest.TestCase):
    def test_start_live_gui_server_surfaces_child_gil_state(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node unavailable")
        _skip_unless_live_gui(self)
        env = _child_env(GV21_DRIVER_URL=_CDP_DRIVER.as_uri(), GV21_REPO_ROOT=str(_REPO_ROOT),
                         GV21_PYTHON=sys.executable)
        res = subprocess.run(
            [node, "--input-type=module", "-e", _NODE_SCRIPT], cwd=str(_REPO_ROOT), env=env,
            capture_output=True, timeout=_BOOT_TIMEOUT_S + 30,
        )
        stderr = res.stderr.decode("utf-8", "replace")
        self.assertEqual(res.returncode, 0, stderr)
        lines = [ln for ln in res.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
        self.assertTrue(lines, stderr)
        info = json.loads(lines[-1])
        self.assertIsInstance(info["gilEnabled"], bool)
        self.assertIs(info["gilEnabled"], info["readyGil"])
        self.assertEqual(info["pythonVersion"], _PY_VERSION)
        self.assertIs(info["gilEnabled"], False if FT_BUILD else True)


class DaemonGcTuning(unittest.TestCase):
    _BASE = (700, 10, 10)

    def setUp(self) -> None:
        saved = (_win32_qos._GC_ACTIVE, _win32_qos._GC_SAVED_THRESHOLD, _win32_qos._GC_MODIFIED, gc.get_threshold())

        def _restore() -> None:
            _win32_qos._GC_ACTIVE, _win32_qos._GC_SAVED_THRESHOLD, _win32_qos._GC_MODIFIED = saved[:3]
            gc.set_threshold(*saved[3])

        self.addCleanup(_restore)
        _win32_qos._GC_ACTIVE, _win32_qos._GC_SAVED_THRESHOLD, _win32_qos._GC_MODIFIED = 0, None, False
        gc.set_threshold(*self._BASE)
        self._base = gc.get_threshold()

    def _exercise(self) -> None:
        self.assertIs(_win32_qos.enter_daemon_gc_tuning(), True)
        try:
            self.assertIs(gc.isenabled(), True)
            tuned = gc.get_threshold()
            self.assertGreaterEqual(tuned[0], 250000)
            self.assertIs(_win32_qos.enter_daemon_gc_tuning(), True)
            _win32_qos.leave_daemon_gc_tuning()
            self.assertEqual(gc.get_threshold(), tuned)
            self.assertEqual(_win32_qos._GC_ACTIVE, 1)
        finally:
            _win32_qos.leave_daemon_gc_tuning()
        self.assertEqual(gc.get_threshold(), self._base)
        self.assertEqual(_win32_qos._GC_ACTIVE, 0)

    def test_free_threaded_threshold_mocked_and_restored(self) -> None:
        with mock.patch.object(_win32_qos.sys, "_is_gil_enabled", lambda: False, create=True):
            self._exercise()

    @unittest.skipUnless(hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled(), "live free-threaded only")
    def test_free_threaded_threshold_live(self) -> None:
        self._exercise()


class _FlightService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.in_flight = self.entered = self.left = 0

    def enter_flight_op(self) -> bool:
        with self._lock:
            self.in_flight += 1
            self.entered += 1
            return True

    def leave_flight_op(self) -> None:
        with self._lock:
            self.in_flight -= 1
            self.left += 1


class _FlightCtrl:
    def __init__(self) -> None:
        self._service = _FlightService()
        self._lock = threading.Lock()
        self._finalized_runs: dict[str, None] = {}
        self._finalizing_runs: set[str] = set()
        self.calls: list[tuple[str, bool]] = []

    def _build_run_bundle(self, valid_id: str, snapshot: dict, *, failed: bool, skip_if_finalized: bool) -> None:
        del snapshot, failed
        with self._lock:
            self.calls.append((valid_id, skip_if_finalized))
            if not skip_if_finalized:
                self._finalized_runs[valid_id] = None


class O1FastPathContracts(unittest.TestCase):
    def test_prelim_queue_never_builds_superseded_preliminaries(self) -> None:
        ctrl = _FlightCtrl()
        q = PrelimBundleQueue(ctrl, max_pending=256, coalesce_s=5.0, max_defer_s=10.0)
        ids = [f"run-p{i:03d}" for i in range(64)]
        dropped_ids = [f"run-x{i:03d}" for i in range(8)]
        try:
            for rid in ids:
                self.assertTrue(q.submit(rid, {"id": rid}, False))
            for rid in ids[:32]:
                ctrl._finalizing_runs.add(rid)
                self.assertTrue(q.submit(rid, {"id": rid, "done": True}, False, finalized=True))
            if hasattr(q, "supersede_finalized"):
                for rid in dropped_ids:
                    self.assertTrue(q.submit(rid, {"id": rid}, False))
                    self.assertEqual(q.supersede_finalized(rid), 1)
            q.drain(timeout_s=5.0)
            self.assertFalse(q.has_pending())
        finally:
            q.close()
        built = sorted(ctrl.calls)
        self.assertEqual(built, sorted([(rid, False) for rid in ids[:32]] + [(rid, True) for rid in ids[32:]]))
        self.assertFalse(any(rid in dropped_ids for rid, _ in ctrl.calls))
        self.assertEqual(ctrl._finalizing_runs, set())
        self.assertEqual(ctrl._service.in_flight, 0)
        self.assertEqual(ctrl._service.entered, ctrl._service.left)

    def test_recompute_session_status_ignores_unrelated_history(self) -> None:
        store = SessionStore()
        bridge = DaemonSessionsBridge(CrossFamilyOrchestrator(store))
        history = {f"run-hist-{i:04d}": ("ended" if i % 2 else "running") for i in range(500)}
        bridge._run_states.update(history)
        for sid, live_rid in (("ses-gv21-a", "run-live-a"), ("ses-gv21-b", "run-live-b")):
            store.create_session(engine="claude_code", session_id=sid, thread_id=f"thr-{sid}")
            bridge._session_runs[sid] = [live_rid]
            bridge._run_states[live_rid] = "running"
            bridge._recompute_session_status(sid)
            self.assertEqual(store.get_session(sid).status, "active")
        bridge._run_states["run-live-a"] = "ended"
        bridge._recompute_session_status("ses-gv21-a")
        self.assertEqual(store.get_session("ses-gv21-a").status, "ended")
        store.mark_session_status("ses-gv21-b", "stopping")
        bridge._recompute_session_status("ses-gv21-b")
        self.assertEqual(store.get_session("ses-gv21-b").status, "stopping")
        bridge._run_states["run-live-b"] = "stopped"
        bridge._recompute_session_status("ses-gv21-b")
        self.assertEqual(store.get_session("ses-gv21-b").status, "stopped")
        self.assertEqual({k: bridge._run_states[k] for k in history}, history)

    @unittest.skipUnless(is_native_win32(), "native Win32 only")
    def test_utf16_name_cache_retains_hot_keys(self) -> None:
        from recursion_core.win32 import _api as wapi

        hot = ("control.endpoint.json", "manifest.json", "result.json", "crossos_runs.sqlite3")
        for name in hot:
            wapi._utf16_name(name)
        before = {name: wapi._UTF16_NAME_CACHE[name] for name in hot}
        ephemeral = [f"run-{uuid.uuid4()}" for _ in range(100)]
        for name in ephemeral:
            nbytes, _maxbytes, buf = wapi._utf16_name(name)
            self.assertEqual(ctypes.string_at(ctypes.addressof(buf), nbytes).decode("utf-16-le"), name)
        for name in hot:
            self.assertIn(name, wapi._UTF16_NAME_CACHE)
            self.assertIs(wapi._UTF16_NAME_CACHE[name], before[name])
        self.assertLessEqual(len(wapi._UTF16_NAME_CACHE), wapi._UTF16_NAME_CACHE_MAX)
        self.assertFalse(any(name in wapi._UTF16_NAME_CACHE for name in ephemeral))

    @unittest.skipIf(events_db.sqlite_wal_refusal() is not None, "SQLite WAL safety required")
    def test_deferred_ephemeral_runs_survive_close_and_reopen(self) -> None:
        if os.name == "nt" and not is_native_win32():
            self.skipTest("simulated windows lacks native Win32 kernel ACL backend")
        from recursion_core.hostos.persistence import persistence_for

        tmp = tempfile.mkdtemp(prefix="gv21-reg-")
        self.addCleanup(shutil.rmtree, tmp, True)
        reg_dir = persistence_for(sys.platform).verify_state_root(tmp, create=True, repair=True).path

        active, done, direct = "run-gv21-active", "run-gv21-done", "run-gv21-direct"
        reg = DurableLocalRunRegistry(reg_dir, defer_ephemeral_runs=True)
        obs_reg = CrossOSDaemonRegistry(reg)
        try:
            for rid in (active, done, direct):
                started = reg.put({"run_id": rid, "tenant": "p", "engine": "recursion_loop", "state": "starting",
                                   "cgroup": None, "started_at": 1.0, "stop": None, "start_key": None})
                running = dict(started, state="running", cgroup=f"/in-process/recursion-run-{rid}.service")
                self.assertEqual(reg.put(running)["state"], "running")
            obs_reg.add(done, "boot")
            obs_reg.state(done, "running", "in_process")
            obs_reg.state(done, "terminated", "in_process_ended")
            self.assertTrue(obs_reg.persist_in_process_result(done, {"code": None, "text": "gv21-ok"}))
            if hasattr(reg, "enqueue_ephemeral_observation"):
                observed = {"state": "terminated", "detail": "in_process_ended",
                            "unit": f"/in-process/recursion-run-{direct}.service", "stop_requested": False}
                self.assertTrue(reg.enqueue_ephemeral_observation(
                    direct, observed=observed, result={"code": None, "text": "gv21-direct"}))
        finally:
            if hasattr(obs_reg, "flush_pending"):
                obs_reg.flush_pending()
            reg.close()

        reopened = DurableLocalRunRegistry(reg_dir)
        try:
            self.assertEqual(reopened.get(active)["state"], "running")
            self.assertIsNotNone(reopened.get(done))
            meta = reopened.get_meta(done)
            self.assertIsNotNone(meta)
            self.assertEqual((meta["observed"]["state"], meta["result"]["text"]), ("terminated", "gv21-ok"))
            if hasattr(reopened, "enqueue_ephemeral_observation"):
                dmeta = reopened.get_meta(direct)
                self.assertIsNotNone(dmeta)
                self.assertEqual((dmeta["observed"]["state"], dmeta["result"]["text"]), ("terminated", "gv21-direct"))
        finally:
            reopened.close()


if __name__ == "__main__":
    unittest.main()
