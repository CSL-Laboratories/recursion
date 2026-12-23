"""Stage-2 GV-21: spawned-child GIL reporting, GC tuning, O(1) fast-path contracts, and ephemeral flusher."""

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
from recursion_core.daemon._crossos_daemon import CrossOSDaemonRegistry, CrossOSProcessManager
from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry, _observed_row
from recursion_core.daemon._ephem_sqlite_flusher import EphemeralSqliteFlusher
from recursion_core.daemon._local_endpoint import is_native_win32
from recursion_core.daemon.crossos_runtime import CrossOSDaemonRuntime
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


def _skip_unless_sqlite_backend(case: unittest.TestCase) -> None:
    if events_db.sqlite_wal_refusal() is not None:
        case.skipTest("host SQLite triggers intentional WAL bug refusal")
    if os.name == "nt" and not is_native_win32():
        case.skipTest("simulated windows lacks native Win32 kernel ACL backend")


def _probe_ft(exe: Path) -> bool | None:
    try:
        res = subprocess.run([str(exe), "-I", "-c", "import sysconfig; print(sysconfig.get_config_var("
                              "'Py_GIL_DISABLED') == 1)"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    out = res.stdout.strip()
    return out == "True" if res.returncode == 0 and out in ("True", "False") else None


def _opposite_gil_interpreter_dir(exe_name: str) -> Path | None:
    """Tiny discovery: sibling venvs next to this interpreter's venv, then PATH python3/python."""
    here = Path(sys.executable).parent
    dirs: list[Path] = []
    try:
        for venv in sorted(here.parent.parent.glob("*venv*"))[:8]:
            dirs.extend((venv / "Scripts", venv / "bin"))
    except OSError:
        pass
    for name in ("python3", "python"):
        found = shutil.which(name)
        if found:
            dirs.append(Path(found).parent)
    seen: set[str] = set()
    for d in dirs:
        cand = d / exe_name
        key = os.path.normcase(str(d))
        if key in seen or os.path.normcase(str(here)) == key or not cand.is_file():
            continue
        seen.add(key)
        if len(seen) > 6:
            break
        if _probe_ft(cand) is (not FT_BUILD):
            return d
    return None


def _child_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHON_GIL", "RECURSION_PYTHON_GIL",
                                                           "RECURSION_FREE_THREADED")}
    core = str(_REPO_ROOT / "core")
    prior = env.get("PYTHONPATH", "")
    env.update(PYTHONPATH=core + (os.pathsep + prior if prior else ""), PYTHONUTF8="1",
               PYTHONDONTWRITEBYTECODE="1", **extra)
    return env


class LiveGuiServerGilReporting(unittest.TestCase):
    def _boot_ready(self, gil_args: list[str]) -> dict:
        tmp = tempfile.mkdtemp(prefix="gv21-ready-")
        self.addCleanup(shutil.rmtree, tmp, True)
        ready_file = Path(tmp) / "ready.json"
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
        self.assertLessEqual({"gil_enabled", "python_version", "runtime_mode"}, set(ready))
        self.assertIsInstance(ready["gil_enabled"], bool)
        self.assertEqual(ready["python_version"], _PY_VERSION)
        self.assertEqual(ready["runtime_mode"], "compose_local_runtime")
        return ready

    def test_ready_payload_reports_gil_and_python_version(self) -> None:
        """P2-11: the child's GIL state follows its own -X gil flag, not the parent's runtime mode."""
        _skip_unless_sqlite_backend(self)
        ready = self._boot_ready(["-X", "gil=0"] if FT_BUILD else [])
        self.assertIs(ready["gil_enabled"], not FT_BUILD)
        if FT_BUILD:
            ready_gil1 = self._boot_ready(["-X", "gil=1"])
            self.assertIs(ready_gil1["gil_enabled"], True)
            self.assertEqual(ready_gil1["python_version"], _PY_VERSION)


# One Node process: every step shares the driver's module-level probe caches.
_NODE_CACHE_SCRIPT = (
    "const { resolvePythonGilArgs, findPythonExecutable } = await import(process.env.GV21_DRIVER_URL);\n"
    "const drop = new Set(['PYTHON', 'RECURSION_PYTHON', 'PYTHON_GIL', 'RECURSION_PYTHON_GIL',"
    " 'RECURSION_FREE_THREADED']);\n"
    "const base = Object.fromEntries(Object.entries(process.env)"
    ".filter(([k]) => !drop.has(k) && k.toUpperCase() !== 'PATH'));\n"
    "const out = [];\n"
    "for (const s of JSON.parse(process.env.GV21_STEPS)) {\n"
    "  if (s.kind === 'set_parent_path') {\n"
    "    for (const k of Object.keys(process.env)) if (k.toUpperCase() === 'PATH') delete process.env[k];\n"
    "    process.env.PATH = s.value; out.push(null); continue;\n"
    "  }\n"
    "  const env = { ...base, ...s.env };\n"
    "  for (const k of s.undefKeys ?? []) env[k] = undefined;\n"
    "  out.push(s.kind === 'gil' ? resolvePythonGilArgs({ command: s.command, args: [] }, env, s.cwd)"
    " : findPythonExecutable(env, process.platform, s.cwd));\n"
    "}\n"
    "process.stdout.write(JSON.stringify({ cwd: process.cwd(), out }) + '\\n');\n"
)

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
        _skip_unless_sqlite_backend(self)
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
        self.assertEqual(set(info), {"gilEnabled", "readyGil", "pythonVersion"})
        self.assertIsInstance(info["gilEnabled"], bool)
        self.assertIsInstance(info["readyGil"], bool)
        self.assertIs(info["gilEnabled"], info["readyGil"])
        self.assertEqual(info["pythonVersion"], _PY_VERSION)
        self.assertIs(info["gilEnabled"], False if FT_BUILD else True)

    def test_path_override_and_cwd_do_not_serve_stale_ft_cache(self) -> None:
        """P2-15 / P3-3: probe cache keys must include PATH and the probe cwd."""
        node = shutil.which("node")
        if not node:
            self.skipTest("node unavailable")
        empty = tempfile.mkdtemp(prefix="gv21-empty-path-")
        self.addCleanup(shutil.rmtree, empty, True)
        exe = Path(sys.executable)
        exe_dir, exe_name, rel = str(exe.parent), exe.name, "./" + exe.name
        ft_args = ["-X", "gil=0"] if FT_BUILD else []
        steps: list[dict] = [
            # (a) relative command resolves against the passed cwd, not process.cwd() (_REPO_ROOT).
            {"kind": "gil", "command": rel, "env": {"PATH": empty}, "cwd": exe_dir},
            {"kind": "find", "env": {"PYTHON": rel, "PATH": empty}, "cwd": exe_dir},
            # (b) the same bare command under a different PATH must be re-probed.
            {"kind": "gil", "command": exe_name, "env": {"PATH": exe_dir}, "cwd": empty},
            {"kind": "gil", "command": exe_name, "env": {"PATH": empty}, "cwd": empty},
        ]
        expected: list = [ft_args, {"command": rel, "args": []}, ft_args, []]
        alt_dir = _opposite_gil_interpreter_dir(exe_name)
        if alt_dir is not None:
            ft_dir, gil_dir = (exe_dir, str(alt_dir)) if FT_BUILD else (str(alt_dir), exe_dir)
            for path_dir, want in ((ft_dir, ["-X", "gil=0"]), (gil_dir, []), (ft_dir, ["-X", "gil=0"])):
                steps.append({"kind": "gil", "command": exe_name, "env": {"PATH": path_dir}, "cwd": empty})
                expected.append(want)
        env = _child_env(GV21_DRIVER_URL=_CDP_DRIVER.as_uri(), GV21_STEPS=json.dumps(steps))
        res = subprocess.run([node, "--input-type=module", "-e", _NODE_CACHE_SCRIPT], cwd=str(_REPO_ROOT),
                             env=env, capture_output=True, timeout=120)
        stderr = res.stderr.decode("utf-8", "replace")
        self.assertEqual(res.returncode, 0, stderr)
        lines = [ln for ln in res.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
        self.assertTrue(lines, stderr)
        got = json.loads(lines[-1])
        self.assertEqual(os.path.normcase(got["cwd"]), os.path.normcase(str(_REPO_ROOT)))
        self.assertIsNotNone(got["out"][1], "findPythonExecutable ignored the cwd argument")
        self.assertEqual(got["out"], expected, f"alt interpreter dir: {alt_dir}")

    def _run_steps(self, steps: list[dict]) -> list:
        node = shutil.which("node")
        env = _child_env(GV21_DRIVER_URL=_CDP_DRIVER.as_uri(), GV21_STEPS=json.dumps(steps))
        res = subprocess.run([node, "--input-type=module", "-e", _NODE_CACHE_SCRIPT], cwd=str(_REPO_ROOT),
                             env=env, capture_output=True, timeout=180)
        stderr = res.stderr.decode("utf-8", "replace")
        self.assertEqual(res.returncode, 0, stderr)
        lines = [ln for ln in res.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
        self.assertTrue(lines, stderr)
        out = json.loads(lines[-1])["out"]
        self.assertEqual(len(out), len(steps))
        return out

    def test_mixed_case_win32_path_and_absent_vs_empty_env(self) -> None:
        """P2-8: Win32 sorted-key PATH/Path; P2-9: controlled parent PATH; P2-10: absolute command paths."""
        if not shutil.which("node"):
            self.skipTest("node unavailable")
        empty = tempfile.mkdtemp(prefix="gv21-empty-path-")
        self.addCleanup(shutil.rmtree, empty, True)
        exe = Path(sys.executable)
        exe_dir, exe_name = str(exe.parent), exe.name
        ft_args = ["-X", "gil=0"] if FT_BUILD else []

        def gil(env: dict, cwd: str = empty, command: str = exe_name, undef: tuple = ()) -> dict:
            return {"kind": "gil", "command": command, "env": env, "cwd": cwd, "undefKeys": list(undef)}

        def find(env: dict) -> dict:
            return {"kind": "find", "env": env, "cwd": empty}

        def parent(value: str) -> dict:  # Mutates the Node process's inherited PATH for later steps.
            return {"kind": "set_parent_path", "value": value}

        # (label, step, expected); expected None means host-dependent or checked separately below.
        native_win = is_native_win32()
        alt_dir = _opposite_gil_interpreter_dir(exe_name) if native_win else None
        ft_dir, gil_dir = (exe_dir, str(alt_dir)) if FT_BUILD else (str(alt_dir), exe_dir)
        cases: list[tuple[str, dict, object]] = []
        if native_win:
            # P2-9: never trust the ambient shell PATH; drive the inherited parent PATH in-process.
            cases += [
                ("set-parent-exe", parent(exe_dir), None),
                ("absent@exe", gil({}), ft_args),
                ("empty@exe", gil({"PATH": ""}), []),
                ("set-parent-empty", parent(empty), None),
                ("absent@empty", gil({}), []),
                ("find-absent@empty", find({}), None),
            ]
            if alt_dir is not None:
                for i, (pdir, want) in enumerate(((gil_dir, []), (ft_dir, ["-X", "gil=0"]), (gil_dir, []))):
                    cases += [(f"set-parent-{i}", parent(pdir), None), (f"absent@alt{i}", gil({}), want)]
        cases += [
            ("populated", gil({"PATH": exe_dir}), ft_args),
            ("empty-after-populated", gil({"PATH": ""}), []),
            ("find-empty", find({"PATH": ""}), None),
        ]
        if not native_win:  # POSIX: absent PATH is host-dependent; only require each spelling to be stable.
            cases += [("absent", gil({}), None), ("empty-after-absent", gil({"PATH": ""}), []),
                      ("absent-again", gil({}), None)]
        cases.append(("populated-again", gil({"PATH": exe_dir}), ft_args))
        # P2-10: an absolute command must not depend on PATH or cwd, and must not be cached per-PATH wrongly.
        for label, env in (("abs-absent", {}), ("abs-empty", {"PATH": ""}), ("abs-populated", {"PATH": empty}),
                           ("abs-exe-dir", {"PATH": exe_dir})):
            for cwd in (empty, exe_dir, str(_REPO_ROOT)):
                cases.append((f"{label}@{cwd}", gil(env, cwd, str(exe)), ft_args))
        if native_win:
            # P2-8: Node spawnSync sorts keys by UTF-16 code unit, so "PATH" beats "Path" in both orders.
            cases += [
                ("PATH-empty-first", gil({"PATH": empty, "Path": exe_dir}), []),
                ("find-PATH-empty-first", find({"PATH": empty, "Path": exe_dir}), None),
                ("Path-exe-first", gil({"Path": exe_dir, "PATH": empty}), []),
                ("find-Path-exe-first", find({"Path": exe_dir, "PATH": empty}), None),
                ("PATH-exe-first", gil({"PATH": exe_dir, "Path": empty}), ft_args),
                ("find-PATH-exe-first", find({"PATH": exe_dir, "Path": empty}), None),
                ("Path-empty-first", gil({"Path": empty, "PATH": exe_dir}), ft_args),
                ("find-Path-empty-first", find({"Path": empty, "PATH": exe_dir}), None),
            ]
            if alt_dir is not None:
                ft0 = ["-X", "gil=0"]
                cases += [
                    ("gil-first", gil({"PATH": gil_dir, "Path": ft_dir}), []),
                    ("Path-ft-first", gil({"Path": ft_dir, "PATH": gil_dir}), []),
                    ("ft-first", gil({"PATH": ft_dir, "Path": gil_dir}), ft0),
                    ("Path-gil-first", gil({"Path": gil_dir, "PATH": ft_dir}), ft0),
                    ("gil-first-again", gil({"PATH": gil_dir, "Path": ft_dir}), []),
                    # An undefined "PATH" winner is omitted: inherit the parent, never fall through to "Path".
                    ("set-parent-gil", parent(gil_dir), None),
                    ("undef-PATH@gil", gil({"Path": ft_dir}, undef=("PATH",)), []),
                    ("set-parent-empty-2", parent(empty), None),
                    ("undef-PATH@empty", gil({"Path": ft_dir}, undef=("PATH",)), []),
                ]
        out = dict(zip([c[0] for c in cases], self._run_steps([c[1] for c in cases])))
        for label, _step, want in cases:
            if want is not None:
                self.assertEqual(out[label], want, f"{label} (alt interpreter dir: {alt_dir})")
        if native_win:
            for label in ("find-absent@empty", "find-empty", "find-PATH-empty-first", "find-Path-exe-first"):
                self.assertIsNone(out[label], label)
            for label in ("find-PATH-exe-first", "find-Path-empty-first"):
                found = out[label]
                self.assertIsNotNone(found, f"{label}: winning PATH=exe_dir must locate the interpreter")
                self.assertIn(found["command"], ("python3", "python"))
        else:
            # Absent and empty PATH get distinct cache keys: each spelling is stable across interleaving.
            self.assertEqual(out["absent"], out["absent-again"])
            self.assertIsInstance(out["absent"], list)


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
            for rid in dropped_ids:
                self.assertTrue(q.submit(rid, {"id": rid}, False))
                self.assertEqual(q.supersede_finalized(rid), 1)
                self.assertEqual(q.supersede_finalized(rid), 0)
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


_OBS_DONE = {"state": "terminated", "detail": "in_process_ended", "stop_requested": False}
_STORE_LOCKED = ("store_unavailable", "runs_ephem_flush:OperationalError")
_BAD_IDS = {"run-bad-obj", "run-bad-surrogate", "run-bad-int"}


def _run_rec(rid: str) -> dict:
    return {"run_id": rid, "tenant": "p", "engine": "recursion_loop", "state": "starting", "cgroup": None,
            "started_at": 1.0, "stop": None, "start_key": None}


class EphemeralSqliteFlusherAndRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        _skip_unless_sqlite_backend(self)
        from recursion_core.hostos.persistence import persistence_for

        tmp = tempfile.mkdtemp(prefix="gv21-reg-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.reg_dir = persistence_for(sys.platform).verify_state_root(tmp, create=True, repair=True).path

    def _open(self, *, defer: bool = True) -> DurableLocalRunRegistry:
        reg = DurableLocalRunRegistry(self.reg_dir, defer_ephemeral_runs=defer)
        self.addCleanup(reg.close)
        return reg

    def _start_running(self, reg: DurableLocalRunRegistry, rid: str) -> None:
        started = reg.put(_run_rec(rid))
        running = dict(started, state="running", cgroup=f"/in-process/recursion-run-{rid}.service")
        self.assertEqual(reg.put(running)["state"], "running")

    @staticmethod
    def _obs(rid: str) -> dict:
        return dict(_OBS_DONE, unit=f"/in-process/recursion-run-{rid}.service")

    @staticmethod
    def _wrap_commit(reg: DurableLocalRunRegistry, fail_first: int | None) -> list[int]:
        """Count commit attempts, delegating to the real method; fail the first N (None: every call)."""
        real, calls = reg._commit_with_sync_locked, [0]

        def wrapped(**kw):
            calls[0] += 1
            if fail_first is None or calls[0] <= fail_first:
                raise events_db.StoreError(*_STORE_LOCKED)
            return real(**kw)

        reg._commit_with_sync_locked = wrapped
        return calls

    def test_deferred_ephemeral_runs_survive_close_and_reopen(self) -> None:
        active, done, direct = "run-gv21-active", "run-gv21-done", "run-gv21-direct"
        reg = self._open()
        obs_reg = CrossOSDaemonRegistry(reg)
        try:
            for rid in (active, done, direct):
                self._start_running(reg, rid)
            obs_reg.add(done, "boot")
            obs_reg.state(done, "running", "in_process")
            obs_reg.state(done, "terminated", "in_process_ended")
            self.assertTrue(obs_reg.persist_in_process_result(done, {"code": None, "text": "gv21-ok"}))
            self.assertTrue(reg.enqueue_ephemeral_observation(
                direct, observed=self._obs(direct), result={"code": None, "text": "gv21-direct"}))
        finally:
            obs_reg.flush_pending()
            reg.close()
        reopened = self._open(defer=False)
        self.assertEqual(reopened.get(active)["state"], "running")
        self.assertIsNotNone(reopened.get(done))
        meta = reopened.get_meta(done)
        self.assertEqual((meta["observed"]["state"], meta["result"]["text"]), ("terminated", "gv21-ok"))
        dmeta = reopened.get_meta(direct)
        self.assertEqual((dmeta["observed"]["state"], dmeta["result"]["text"]), ("terminated", "gv21-direct"))
        self.assertEqual(reopened.get(direct)["state"], "running")

    def test_coalesced_batching_flushes_50_ephemeral_runs_in_under_10_txns(self) -> None:
        reg = self._open()
        calls = self._wrap_commit(reg, fail_first=0)
        rids = [f"run-gv21-batch-{i:03d}" for i in range(60)]
        for rid in rids:
            self._start_running(reg, rid)
        self.assertEqual(calls[0], 0, "deferred starting/running writes must not commit")
        for i, rid in enumerate(rids):
            self.assertTrue(reg.enqueue_ephemeral_observation(
                rid, observed=self._obs(rid), result={"code": None, "text": f"b{i}"}, exit_code=i))
        reg.flush_ephemeral()
        reg.close()
        self.assertGreaterEqual(calls[0], 1)
        self.assertLess(calls[0], 10, f"{calls[0]} SQLite transactions for 60 ephemeral runs")
        reopened = self._open(defer=False)
        for i, rid in enumerate(rids):
            self.assertEqual(reopened.get(rid)["state"], "running")
            meta = reopened.get_meta(rid)
            self.assertIsNotNone(meta, rid)
            self.assertEqual((meta["observed"], meta["result"]["text"], meta["exit_code"]),
                             (self._obs(rid), f"b{i}", i))

    def test_close_retries_transient_sqlite_lock_and_persists_all_rows(self) -> None:
        reg = self._open()
        obs_rid, pending_rid = "run-gv21-retry-obs", "run-gv21-retry-pending"
        self._start_running(reg, obs_rid)
        self._start_running(reg, pending_rid)
        calls = self._wrap_commit(reg, fail_first=2)
        self.assertTrue(reg.enqueue_ephemeral_observation(
            obs_rid, observed=self._obs(obs_rid), result={"code": 0, "text": "retry-ok"}))
        reg.close()
        self.assertGreaterEqual(calls[0], 3)
        self.assertIsNone(reg._conn)
        reopened = self._open(defer=False)
        self.assertEqual(reopened.get(obs_rid)["state"], "running")
        self.assertEqual(reopened.get_meta(obs_rid)["result"]["text"], "retry-ok")
        self.assertEqual(reopened.get(pending_rid)["state"], "running")
        self.assertIsNone(reopened.get_meta(pending_rid))

    def test_close_raises_non_silent_error_on_persistent_sqlite_lock(self) -> None:
        reg = self._open()
        rid = "run-gv21-locked"
        self._start_running(reg, rid)
        calls = self._wrap_commit(reg, fail_first=None)
        self.assertTrue(reg.enqueue_ephemeral_observation(rid, observed=self._obs(rid)))
        # Exercises the real, unmodified 2.0s shutdown deadline in _retry_close.
        with self.assertRaises(events_db.StoreError) as ctx:
            reg.close()
        self.assertEqual(ctx.exception.code, "store_unavailable")
        self.assertGreater(calls[0], 1, "close must retry before surfacing the error")
        self.assertIsNone(reg._conn)
        before = calls[0]
        reg.close()
        self.assertIsNone(reg._conn)
        self.assertEqual(calls[0], before, "second close must be a clean no-op")
        reopened = self._open(defer=False)
        self.assertIsNone(reopened.get_meta(rid))

    def test_unserializable_snapshot_rejected_and_batch_isolation_preserves_durable_writes(self) -> None:
        reg = self._open()
        with self.assertRaises(TypeError):
            reg.enqueue_ephemeral_observation("run-bad-obj", observed={"state": "terminated"},
                                              result={"bad": object()})
        with self.assertRaises(UnicodeEncodeError):
            reg.enqueue_ephemeral_observation("run-bad-surrogate", observed={"state": "terminated"},
                                              cgroup="\ud800")
        with self.assertRaises(OverflowError):
            reg.enqueue_ephemeral_observation("run-bad-int", observed={"state": "terminated"}, exit_code=1 << 70)
        self.assertFalse(_BAD_IDS & set(reg.all_meta()))
        self.assertTrue(reg.enqueue_ephemeral_observation(
            "run-good-after-bad", observed=self._obs("run-good-after-bad"), result={"text": "good"}))
        durable_obs = {"state": "terminated", "detail": "ok", "unit": "u", "stop_requested": False}
        reg.save_observation("run-durable-after-bad", observed=durable_obs, result={"text": "ok"})
        reg.close()
        reopened = self._open(defer=False)
        self.assertEqual(reopened.get_meta("run-good-after-bad")["result"], {"text": "good"})
        dmeta = reopened.get_meta("run-durable-after-bad")
        self.assertEqual((dmeta["observed"], dmeta["result"]), (durable_obs, {"text": "ok"}))
        self.assertFalse(_BAD_IDS & set(reopened.all_meta()))

        # Part B: one poisoned snapshot must neither roll back nor block its batch neighbours.
        db_lock, committed, attempts = threading.RLock(), [], []

        def write_batch(batch: list, relax: bool) -> None:
            del relax
            attempts.append([rid for rid, _, _ in batch])
            if any(rid == "run-poison" for rid, _, _ in batch):
                raise TypeError("bad")
            committed.extend(rid for rid, _, _ in batch)

        flusher = EphemeralSqliteFlusher(db_lock, write_batch)
        self.addCleanup(flusher.begin_close)
        for rid in ("run-ok-1", "run-poison", "run-ok-2"):
            self.assertIs(flusher.enqueue_locked_state(rid, {"run_id": rid}, None)[0], True)
        with self.assertLogs("recursion_core.daemon._ephem_sqlite_flusher", "WARNING") as logs, db_lock:
            flusher.flush_locked(relax=False)
        self.assertIn("run-poison", "\n".join(logs.output))
        self.assertEqual(attempts[0], ["run-ok-1", "run-poison", "run-ok-2"])
        self.assertEqual(committed, ["run-ok-1", "run-ok-2"])
        self.assertEqual(list(flusher._quarantined), ["run-poison"])
        self.assertEqual(flusher._pending, {})
        self.assertIsNone(flusher._last_error)
        for rid in ("run-ok-3", "run-ok-4"):
            flusher.enqueue_locked_state(rid, {"run_id": rid}, None)
        with db_lock:
            flusher.flush_locked(relax=False)
        self.assertEqual(attempts[-1], ["run-ok-3", "run-ok-4"], "clean batch must commit as one txn")
        self.assertEqual(committed, ["run-ok-1", "run-ok-2", "run-ok-3", "run-ok-4"])
        self.assertEqual(list(flusher._quarantined), ["run-poison"])

    def test_atomic_get_meta_fields_and_idempotent_close(self) -> None:
        reg = self._open(defer=False)
        rid = "run-gv21-fields"
        observed = {"state": "running", "detail": "spawned", "unit": "cg-gv21", "stop_requested": False}
        reg.save_process_meta(rid, pid=4242, process_create_time="ct-4242", pgid=None, cgroup="cg-gv21",
                              observed=observed)
        want_obs = dict(observed, state="terminated")
        reg.save_observation(rid, observed=want_obs, result={"text": "fields"})
        got = reg.get_meta_fields(rid, ("cgroup", "pid", "observed", "missing"), default="NONE")
        self.assertEqual(got, ("cg-gv21", 4242, want_obs, "NONE"))
        got[2]["state"] = "mutated"
        got[2]["extra"] = [1]
        self.assertEqual(reg.get_meta_fields(rid, ("observed",))[0], want_obs)
        self.assertEqual(reg.get_meta(rid)["observed"], want_obs)
        self.assertEqual(reg.get_meta_fields("run-absent", ("pid", "cgroup"), default=7), (7, 7))
        reg.close()
        reg.close()
        self.assertIsNone(reg._conn)
        reopened = self._open(defer=False)
        self.assertEqual(reopened.get_meta_fields(rid, ("cgroup", "pid", "process_create_time", "observed")),
                         ("cg-gv21", 4242, "ct-4242", want_obs))
        self.assertEqual(reopened.get_meta(rid)["result"], {"text": "fields"})


    def test_runtime_close_still_closes_kill_tree_when_registry_close_raises(self) -> None:
        """P1-1: a StoreError from run_registry.close() must not leak the kill tree or the store handle."""
        registry, kill_tree = mock.Mock(), mock.Mock()
        registry.close.side_effect = events_db.StoreError("store_unavailable", "runs_db_close:locked")
        server = mock.Mock(SUPPORTS_DEFERRED_LOCK_RELEASE=False, transport_kind="unix")
        rt = CrossOSDaemonRuntime(
            state_dir=Path(self.reg_dir), runtime_dir=Path(self.reg_dir), hooks=None, context=None,
            control=mock.Mock(spec=[]), daemon=mock.Mock(), server=server, hostos_svc=mock.Mock(),
            store=mock.Mock(), kill_tree=kill_tree, run_registry=registry)
        with self.assertRaises(events_db.StoreError) as ctx:
            rt.close()
        self.assertEqual(ctx.exception.code, "store_unavailable")
        registry.close.assert_called_once()
        kill_tree.close.assert_called_once()
        server.close.assert_called_once()
        self.assertIsNone(rt.store)
        self.assertIs(rt.closed, True)
        rt.close()
        kill_tree.close.assert_called_once()
        kill_tree.close.side_effect = RuntimeError("kill_tree boom")  # P2-1: secondary never masks primary
        rt2 = CrossOSDaemonRuntime(
            state_dir=Path(self.reg_dir), runtime_dir=Path(self.reg_dir), hooks=None, context=None,
            control=mock.Mock(spec=[]), daemon=mock.Mock(), server=server, hostos_svc=mock.Mock(),
            store=mock.Mock(), kill_tree=kill_tree, run_registry=registry)
        with self.assertRaises(events_db.StoreError) as ctx:
            rt2.close()
        self.assertEqual((ctx.exception.code, kill_tree.close.call_count), ("store_unavailable", 2))

    def test_durable_terminal_obs_persists_when_lock_releases_during_close(self) -> None:
        """P1-1: a keyed run's deferred terminal observation retries through a transient lock at close."""
        reg = self._open(defer=True)
        obs_reg, rid = CrossOSDaemonRegistry(reg), "run-gv21-p11"
        rec = dict(_run_rec(rid), start_key={"client_key": "ck-p11", "engine": "recursion_loop",
                                             "prompt_sha256": "0" * 64})
        reg.put(dict(reg.put(rec), state="running", cgroup=f"/in-process/recursion-run-{rid}.service"))
        self.assertIs(reg.is_durable_inproc(rid), True)
        obs_reg.add(rid, "boot")
        obs_reg.state(rid, "running", "in_process")
        obs_reg.state(rid, "terminated", "in_process_ended")
        calls = self._wrap_commit(reg, fail_first=2)
        obs_reg.flush_pending()
        reg.close()
        self.assertGreaterEqual(calls[0], 3)
        self.assertEqual(self._open(defer=False).get_meta(rid)["observed"]["state"], "terminated")

    def test_dead_conn_rejects_ephemeral_enqueue_and_close_raises_when_pending(self) -> None:
        """P1-2: a dead SQLite handle must refuse new ephemeral rows and surface unpersisted deferred writes."""
        reg = self._open()
        self._start_running(reg, "run-gv21-dead-pending")
        self.assertIn("run-gv21-dead-pending", reg._deferred_runs)
        conn, reg._conn = reg._conn, None
        reg._store_dead = True
        conn.close()
        with self.assertRaises(events_db.StoreError) as ctx:
            reg.enqueue_ephemeral_observation("run-gv21-dead-new", observed=self._obs("run-gv21-dead-new"))
        self.assertEqual(ctx.exception.code, "store_closed")
        self.assertIsNone(reg.get_meta("run-gv21-dead-new"))
        with self.assertRaises(events_db.StoreError) as ctx:
            reg.close()
        self.assertEqual(ctx.exception.code, "store_unavailable")
        reg.close()
        self.assertIsNone(reg._conn)

    def test_scalar_exit_code_preserved_by_read_end_across_reopen(self) -> None:
        """P2-3: a scalar exit_code (absent from observed) must reach read_end before and after reopen."""
        reg = self._open()
        rid = "run-gv21-ec42"
        unit = f"/in-process/recursion-run-{rid}.service"
        self._start_running(reg, rid)
        observed = {"state": "terminated", "detail": "in_process_ended", "unit": unit, "stop_requested": False}
        self.assertTrue(reg.enqueue_ephemeral_observation(rid, observed=observed, exit_code=42))
        self.assertNotIn("exit_code", observed, "caller's observed dict must not be mutated")
        for bad in ("bad", True):  # P2-2: invalid nested exit_code rejected; never masks scalar 42
            with self.assertRaises(TypeError):
                reg.enqueue_ephemeral_observation(rid, observed=dict(observed, exit_code=bad))
        self.assertEqual(_observed_row({"observed": dict(observed, exit_code="bad"), "exit_code": 42}).exit_code, 42)
        want = {"exit_code": 42, "state": "terminated"}
        self.assertEqual(CrossOSProcessManager(reg, None, None, CrossOSDaemonRegistry(reg)).read_end(unit), want)
        reg.close()
        reopened = self._open(defer=False)
        self.assertEqual(reopened.get_meta(rid)["exit_code"], 42)
        mgr = CrossOSProcessManager(reopened, None, None, CrossOSDaemonRegistry(reopened))
        self.assertEqual(mgr.read_end(unit), want)


if __name__ == "__main__":
    unittest.main()
