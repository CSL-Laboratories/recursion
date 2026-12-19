"""End-to-end tests for Cross-OS CLI entrypoints, durable restart adoption, natural exit & flight capture, and callback refusal cleanup."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import _entrypoints as entry
from recursion_core.daemon import _crossos_darwin as darwin_mod, _crossos_killtree as kt_mod
from recursion_core.daemon import _crossos_linux as linux_mod, _crossos_proc as proc_mod
from recursion_core.daemon import _crossos_registry as reg_mod, _local_endpoint as ep_mod, crossos_runtime as rt_mod
from recursion_core.daemon._local_transport import CheckedLocalControlAPI
from recursion_core.daemon.crossos_runtime import DOCTOR_SCHEMA, compose_local_runtime, spawn_isolated_process
from recursion_core.events import db as events_db
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.workspace import hooks as workspace_hooks

_CORE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(entry.__file__)))
_NATIVE_WIN32 = ep_mod.is_native_win32()
_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and events_db.fcntl is not None
_HAS_REAL_OS_LOCK = _NATIVE_WIN32 or _POSIX_HOST
_LOCK_SKIP_REASON = "requires native Win32 or POSIX OS lock backend"


def _cleanup_procs(procs: list[subprocess.Popen]) -> None:
    for proc in procs:
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.kill()
            with contextlib.suppress(OSError):
                proc.wait(timeout=3.0)


def _child_env(stub_dir: str | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONPATH"] = f"{stub_dir}{os.pathsep}{_CORE_DIR}" if stub_dir else _CORE_DIR
    return env


def _pid_is_dead(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        k32.CloseHandle.restype = wintypes.BOOL
        h = k32.OpenProcess(0x00001000, False, pid)
        if not h:
            return ctypes.get_last_error() == 87
        try:
            code = wintypes.DWORD(0)
            return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value != 259
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    if sys.platform.startswith("linux"):
        st = linux_mod._linux_proc_stat(pid)
        return st is not None and st[0] in ("Z", "X", "x")
    if sys.platform == "darwin":
        bsd = darwin_mod.darwin_proc_bsdinfo(pid)
        return bsd is not None and int(bsd.pbi_status) == darwin_mod._SZOMB
    return False


def _wait_until(predicate, timeout_s: float = 5.0, interval_s: float = 0.03):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval_s)
    return last


class TestCrossOSCliEntrypoints(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rec-xcli-")
        self.state_dir = os.path.join(self._tmp.name, "state")
        self.runtime_dir = os.path.join(self._tmp.name, "runtime")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_help_lists_local_commands_and_human_local_serve_rejected(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = entry.main(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("local-doctor", out.getvalue())
        self.assertIn("local-serve", out.getvalue())

        out2, err2 = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
            rc2 = entry.main(["--human", "local-serve"])
        self.assertEqual((rc2, out2.getvalue()), (2, ""))
        self.assertIn("--human does not apply to local-serve", err2.getvalue())

    def test_linux_doctor_show_local_wires_crossos_doctor(self) -> None:
        fake_report = {"checks": [{"id": "platform.linux", "state": "ok", "detail": "linux"}]}
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(entry, "_linux", return_value=True),
            mock.patch("recursion_core.setup.doctor.run", return_value=fake_report),
            mock.patch("recursion_core.setup.doctor.text", return_value="platform.linux: ok  linux\n"),
            mock.patch("recursion_core.setup.doctor.exit_code", return_value=0),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = entry.main(["doctor", "--json", "--show-local"])
        self.assertEqual((rc, err.getvalue()), (0, ""))
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["local"]["schema"], DOCTOR_SCHEMA)

        out_txt, err_txt = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(entry, "_linux", return_value=True),
            mock.patch("recursion_core.setup.doctor.run", return_value=fake_report),
            mock.patch("recursion_core.setup.doctor.text", return_value="platform.linux: ok  linux\n"),
            mock.patch("recursion_core.setup.doctor.exit_code", return_value=0),
            contextlib.redirect_stdout(out_txt),
            contextlib.redirect_stderr(err_txt),
        ):
            rc_txt = entry.main(["doctor", "--show-local"])
        self.assertEqual((rc_txt, err_txt.getvalue()), (0, ""))
        self.assertIn("local.platform.host:", out_txt.getvalue())

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_subprocess_local_doctor_and_live_local_serve_cli(self) -> None:
        stub = Path(self._tmp.name) / "sqlite_stub"
        stub.mkdir()
        (stub / "sitecustomize.py").write_text('import sqlite3\nsqlite3.sqlite_version = "3.53.1"\n', encoding="ascii")
        cenv = _child_env(str(stub))

        # 1. Subprocess: python -m recursion_core._entrypoints local-doctor --json
        doc_done = subprocess.run(
            [sys.executable, "-B", "-m", "recursion_core._entrypoints", "local-doctor", "--json"],
            capture_output=True, text=True, env=cenv, timeout=15.0,
        )
        self.assertEqual(doc_done.returncode, 0, doc_done.stderr)
        doc = json.loads(doc_done.stdout)
        self.assertEqual(doc["schema"], DOCTOR_SCHEMA)
        self.assertTrue(doc["ok"])

        # 2. Subprocess: python -m recursion_core.daemon.crossos_runtime local-doctor --json
        mod_done = subprocess.run(
            [sys.executable, "-B", "-m", "recursion_core.daemon.crossos_runtime", "local-doctor", "--json"],
            capture_output=True, text=True, env=cenv, timeout=15.0,
        )
        self.assertEqual(mod_done.returncode, 0, mod_done.stderr)
        self.assertEqual(json.loads(mod_done.stdout)["schema"], DOCTOR_SCHEMA)

        # 3. Subprocess: python -m recursion_core._entrypoints local-serve --once
        once_done = subprocess.run(
            [
                sys.executable, "-B", "-m", "recursion_core._entrypoints", "local-serve",
                "--state-dir", self.state_dir, "--runtime-dir", self.runtime_dir, "--once",
            ],
            capture_output=True, text=True, env=cenv, timeout=20.0,
        )
        self.assertEqual(once_done.returncode, 0, once_done.stderr)
        once_doc = json.loads(once_done.stdout.strip())
        self.assertEqual(once_doc["code"], "ok")
        self.assertIn(once_doc["transport"], ("unix", "loopback_auth"))
        self.assertFalse(os.path.exists(once_doc["endpoint_path"]))

        # 4. Live long-running subprocess local-serve: connect real client, call run.list, close stdin for clean exit.
        proc = subprocess.Popen(
            [
                sys.executable, "-B", "-m", "recursion_core._entrypoints", "local-serve",
                "--state-dir", self.state_dir, "--runtime-dir", self.runtime_dir,
            ],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=cenv,
        )
        try:
            assert proc.stdout is not None and proc.stdin is not None
            ready_line = proc.stdout.readline()
            if not ready_line:
                self.fail(proc.stderr.read() if proc.stderr else "empty ready line")
            ready = json.loads(ready_line)
            self.assertEqual(ready["code"], "ok")
            ep_path = ready["endpoint_path"]
            self.assertTrue(os.path.exists(ep_path))

            api = CheckedLocalControlAPI(ep_path)
            self.assertEqual(api.call("run.list", {"limit": 5}), {"code": "ok", "runs": []})

            # Closing stdin pipe triggers graceful shutdown & endpoint removal.
            proc.stdin.close()
            rc = proc.wait(timeout=10.0)
            self.assertEqual(rc, 0, proc.stderr.read() if proc.stderr else "")
            self.assertFalse(os.path.exists(ep_path))
        finally:
            _cleanup_procs([proc])


class TestCrossOSRestartNaturalExitAndCallbackCleanup(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rec-xlife-")
        self.state_dir = os.path.join(self._tmp.name, "state")
        self.runtime_dir = os.path.join(self._tmp.name, "runtime")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_restart_preserves_runs_client_key_dedupe_and_stops_surviving_process(self) -> None:
        # Covers pre-restart grandchild, mid-downtime grandchild spawned while daemon is down
        # (via authoritative named Win32 Job / POSIX pgid), client_key dedupe, and run.stop vs natural-exit guard.
        spawned: list[subprocess.Popen] = []
        gc_pids: list[int] = []
        flag_file = os.path.join(self._tmp.name, "spawn_gc2.flag")
        gc2_file = os.path.join(self._tmp.name, "gc2.pid")
        tree_script = "\n".join([
            "import os, subprocess, sys, time",
            "c1 = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])",
            "print(c1.pid, flush=True)",
            "flag, out = sys.argv[1], sys.argv[2]",
            "dl = time.monotonic() + 15.0",
            "while not os.path.exists(flag) and time.monotonic() < dl:",
            "    time.sleep(0.02)",
            "if os.path.exists(flag):",
            "    c2 = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])",
            "    open(out, 'w').write(str(c2.pid))",
            "time.sleep(60)",
        ])

        def launch_sleeper(_params: dict) -> dict:
            iso = spawn_isolated_process(
                [sys.executable, "-c", tree_script, flag_file, gc2_file],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            spawned.append(iso.process)
            return {"isolated": iso}

        routes = {"sleeper": {"starter": launch_sleeper}}
        child_pid: int | None = None
        gc_pid: int | None = None
        gc2_pid: int | None = None
        try:
            # Boot 1: start leader + pre-restart grandchild with client_key, then close daemon (tree stays alive!).
            with compose_local_runtime(self.state_dir, self.runtime_dir, routes=routes) as rt1:
                api1 = rt1.checked_api()
                started = api1.call("run.start", {
                    "tenant": "t1", "engine": "sleeper", "prompt": "keep-alive", "client_key": "k-restart-1",
                })
                self.assertEqual(started["code"], "started", started)
                run_id = started["run"]["run_id"]
                self.assertEqual(len(spawned), 1)
                proc = spawned[0]
                assert proc.stdout is not None
                gc_pid = int(proc.stdout.readline().strip())
                gc_pids.append(gc_pid)
                child_pid = proc.pid
                self.assertIsNone(proc.poll())
                self.assertFalse(_pid_is_dead(child_pid))
                self.assertFalse(_pid_is_dead(gc_pid))

            # Daemon closed; trigger a mid-downtime grandchild spawn while daemon is DOWN!
            assert child_pid is not None and gc_pid is not None
            self.assertFalse(_pid_is_dead(child_pid))
            self.assertFalse(_pid_is_dead(gc_pid))
            Path(flag_file).write_text("go", encoding="ascii")
            self.assertTrue(_wait_until(lambda: os.path.exists(gc2_file) and Path(gc2_file).read_text(encoding="ascii").strip(), timeout_s=5.0))
            gc2_pid = int(Path(gc2_file).read_text(encoding="ascii").strip())
            gc_pids.append(gc2_pid)
            self.assertFalse(_pid_is_dead(gc2_pid))

            # Boot 2 against SAME state_dir: reload run, dedupe client_key, re-adopt & stop leader + gc1 + mid-downtime gc2!
            observer_calls: list[tuple[str, dict]] = []
            with compose_local_runtime(
                self.state_dir, self.runtime_dir, routes=routes, confirm_timeout_s=2.0,
            ) as rt2:
                rt2.control.starter.add_result_observer(lambda rid, res: observer_calls.append((rid, dict(res))))
                api2 = rt2.checked_api()
                listed = api2.call("run.list", {"limit": 10})
                self.assertEqual(listed["code"], "ok")
                self.assertEqual([r["run_id"] for r in listed["runs"]], [run_id])

                status = api2.call("run.status", {"run_id": run_id})
                self.assertEqual(status["code"], "ok")
                self.assertEqual(status["run"]["state"], "running")

                # Retrying same client_key MUST return the same run_id and NOT spawn a second process!
                retry = api2.call("run.start", {
                    "tenant": "t1", "engine": "sleeper", "prompt": "keep-alive", "client_key": "k-restart-1",
                })
                self.assertEqual(retry["code"], "started", retry)
                self.assertTrue(retry.get("duplicate"))
                self.assertEqual(retry["run"]["run_id"], run_id)
                self.assertEqual(len(spawned), 1)

                # Reusing same client_key with a different prompt MUST refuse client_key_reused!
                conflict = api2.call("run.start", {
                    "tenant": "t1", "engine": "sleeper", "prompt": "different", "client_key": "k-restart-1",
                })
                self.assertEqual(conflict["code"], "request_invalid")
                self.assertEqual(conflict.get("detail"), "client_key_reused")
                self.assertEqual(len(spawned), 1)

                # run.stop MUST terminate leader, pre-restart gc1, AND mid-downtime gc2, without firing natural-exit!
                stopped = api2.call("run.stop", {"run_id": run_id})
                self.assertEqual(stopped["code"], "stopped", stopped)
                self.assertTrue(_wait_until(lambda: _pid_is_dead(child_pid), timeout_s=3.0))
                self.assertTrue(_wait_until(lambda: _pid_is_dead(gc_pid), timeout_s=3.0))
                self.assertTrue(_wait_until(lambda: _pid_is_dead(gc2_pid), timeout_s=3.0))
                post_st = api2.call("run.status", {"run_id": run_id})
                self.assertTrue(post_st["run"]["observed"]["stop_requested"])
                self.assertEqual(observer_calls, [])
        finally:
            _cleanup_procs(spawned)
            for pid in gc_pids:
                if not _pid_is_dead(pid):
                    with contextlib.suppress(OSError):
                        if os.name == "nt":
                            import ctypes
                            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                            h = k32.OpenProcess(0x00000001, False, pid)
                            if h:
                                k32.TerminateProcess(h, 1)
                                k32.CloseHandle(h)
                        else:
                            os.kill(pid, 9)

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_restart_reconciles_vanished_process_to_lost_reboot_and_allows_stop(self) -> None:
        # Covers Opus P2-2 (lost_reboot can be cleanly stopped; callback runs show unknown) and P2-3 (starting crash recovery).
        spawned: list[subprocess.Popen] = []

        def launch_sleeper(_params: dict) -> dict:
            iso = spawn_isolated_process(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            spawned.append(iso.process)
            return {"isolated": iso}

        routes = {
            "sleeper": {"starter": launch_sleeper},
            "cb_only": {"starter": lambda _p: {"cgroup": "local-run:cb-lost", "terminate": lambda: None, "is_alive": lambda: True}},
        }
        try:
            with compose_local_runtime(self.state_dir, self.runtime_dir, routes=routes) as rt1:
                api1 = rt1.checked_api()
                started = api1.call("run.start", {"tenant": "t1", "engine": "sleeper", "prompt": "x"})
                self.assertEqual(started["code"], "started")
                run_id = started["run"]["run_id"]
                cb_start = api1.call("run.start", {"tenant": "t1", "engine": "cb_only", "prompt": "cb"})
                self.assertEqual(cb_start["code"], "started")
                cb_id = cb_start["run"]["run_id"]

                # Simulate crash-during-launch ("starting" record + live child process meta, P2-3).
                crash_iso = spawn_isolated_process(
                    [sys.executable, "-c", "import time; time.sleep(60)"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                spawned.append(crash_iso.process)
                crash_id = "run-crash-starting-1"
                rt1.context.control_registry.put({
                    "run_id": crash_id, "tenant": "t1", "engine": "sleeper", "state": "starting",
                    "cgroup": None, "started_at": 1.0, "stop": None, "start_key": None,
                })
                assert rt1._reconciler is not None
                rt1._reconciler.record_launch(
                    crash_id, pid=crash_iso.process.pid, create_time=crash_iso.create_time,
                    pgid=crash_iso.pgid, cgroup=f"local-run:{crash_id}", job_name=crash_iso.job_name,
                )
                _cp, crash_job, _cpg = crash_iso.claim()
                kt_mod.close_win32_job(crash_job)

            # Kill first child while daemon is down so it vanished before Boot 2.
            spawned[0].kill()
            spawned[0].wait(timeout=3.0)

            with compose_local_runtime(self.state_dir, self.runtime_dir, routes=routes, confirm_timeout_s=2.0) as rt2:
                api2 = rt2.checked_api()
                st = api2.call("run.status", {"run_id": run_id})
                self.assertEqual(st["code"], "ok")
                self.assertEqual(st["run"]["state"], "lost_reboot")
                self.assertEqual(st["run"]["observed"]["state"], "lost_reboot")
                self.assertEqual(st["run"]["result"]["status"], "unknown")
                # POSIX killpg(0) ESRCH proves empty -> stopped; Windows job vanished while unsupervised -> pending!
                st_stop = api2.call("run.stop", {"run_id": run_id})
                self.assertEqual(st_stop["code"], "pending" if _NATIVE_WIN32 else "stopped", st_stop)

                # Callback-only run reports unknown (not falsely running) across restart.
                cb_st = api2.call("run.status", {"run_id": cb_id})
                self.assertEqual(cb_st["run"]["state"], "unknown")

                # Crash-during-starting surviving child reopens authoritative named Job / pgid -> cleanly stopped!
                cr_st = api2.call("run.status", {"run_id": crash_id})
                self.assertEqual(cr_st["run"]["state"], "running")
                cr_stop = api2.call("run.stop", {"run_id": crash_id})
                self.assertEqual(cr_stop["code"], "stopped", cr_stop)
                self.assertTrue(_wait_until(lambda: _pid_is_dead(spawned[1].pid), timeout_s=3.0))

            # On Windows, Boot 3 must NOT launder an unverified lost_reboot into confirmed_empty!
            if _NATIVE_WIN32:
                with compose_local_runtime(self.state_dir, self.runtime_dir, routes=routes, confirm_timeout_s=0.2) as rt3:
                    st_stop3 = rt3.checked_api().call("run.stop", {"run_id": run_id})
                    self.assertEqual(st_stop3["code"], "pending", st_stop3)
        finally:
            _cleanup_procs(spawned)

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_natural_exit_updates_observation_result_and_flight_workspace_diff(self) -> None:
        ws_root = Path(self._tmp.name) / "ws_root"
        ws_dir = ws_root / "proj1"
        ws_dir.mkdir(parents=True)
        (ws_dir / "a.txt").write_text("before\n", encoding="utf-8")

        def launch_writer(params: dict) -> dict:
            target_ws = params.get("workspace_dir")
            assert isinstance(target_ws, str) and target_ws
            code_str = (
                "import pathlib, sys; "
                "p = pathlib.Path(sys.argv[1]) / 'b.txt'; "
                "p.write_text('after\\n', encoding='utf-8'); "
                "sys.exit(int(sys.argv[2]))"
            )
            exit_rc = "7" if params.get("prompt") == "fail_exit" else "0"
            iso = spawn_isolated_process(
                [sys.executable, "-c", code_str, target_ws, exit_rc],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            return {"isolated": iso}

        routes = {"writer": {"starter": launch_writer}}
        with compose_local_runtime(
            self.state_dir, self.runtime_dir, routes=routes, workspace_roots=(ws_root,),
        ) as rt:
            api = rt.checked_api()
            started = api.call("run.start", {
                "tenant": "t1", "engine": "writer", "prompt": "write_file", "workspace_dir": str(ws_dir),
            })
            self.assertEqual(started["code"], "started", started)
            run_id = started["run"]["run_id"]

            def _poll_ended(rid: str) -> dict | None:
                st = api.call("run.status", {"run_id": rid})
                if st.get("code") == "ok" and st["run"].get("state") == "ended":
                    return st["run"]
                return None

            ended_run = _wait_until(lambda: _poll_ended(run_id), timeout_s=5.0)
            self.assertIsNotNone(ended_run, "run.status must transition to state=ended after natural exit")
            self.assertEqual(ended_run["observed"]["state"], "terminated")
            self.assertEqual(ended_run["result"]["status"], "ok")
            self.assertIsNone(ended_run["result"].get("code"))
            self.assertTrue((ws_dir / "b.txt").is_file())

            # Flight recorder MUST have auto-finalized the bundle with the t1 workspace diff adding b.txt!
            flight_svc = workspace_hooks.service_of(rt.hooks)
            bundle = _wait_until(
                lambda: next(
                    (b for bid, (b, _r, _m, _sz) in flight_svc._flight._bundles.items()
                     if bid == run_id and any(s.tool == "workspace.diff" for s in b.steps)),
                    None,
                ),
                timeout_s=5.0,
            )
            self.assertIsNotNone(bundle, "flight recorder must automatically capture terminal t1 workspace diff")
            diff_step = next(s for s in bundle.steps if s.tool == "workspace.diff")
            diff_summary = json.loads(diff_step.output)
            self.assertGreaterEqual(diff_summary.get("added", 0), 1)
            self.assertIn("/workspace/b.txt", diff_summary.get("changed_paths", ()))

            # Non-zero natural exit records status=failed, code=engine_exited, and persists across restart!
            failed_start = api.call("run.start", {
                "tenant": "t1", "engine": "writer", "prompt": "fail_exit", "workspace_dir": str(ws_dir),
            })
            self.assertEqual(failed_start["code"], "started")
            fail_id = failed_start["run"]["run_id"]
            fail_run = _wait_until(lambda: _poll_ended(fail_id), timeout_s=5.0)
            self.assertIsNotNone(fail_run)
            self.assertEqual(fail_run["result"]["status"], "failed")
            self.assertEqual(fail_run["result"]["code"], "engine_exited")

        # Verify persisted ended observation + result survive daemon restart.
        with compose_local_runtime(self.state_dir, self.runtime_dir, routes=routes) as rt2:
            st_after = rt2.checked_api().call("run.status", {"run_id": fail_id})
            self.assertEqual(st_after["code"], "ok")
            self.assertEqual(st_after["run"]["state"], "ended")
            self.assertEqual(st_after["run"]["result"]["status"], "failed")

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_callback_managed_work_terminated_on_duplicate_cgroup_and_limit_rejection(self) -> None:
        spawned: list[subprocess.Popen] = []

        def _spawn_cb_run(cgroup: str) -> dict:
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            spawned.append(proc)
            return {
                "cgroup": cgroup,
                "pid": proc.pid,
                "request_stop": lambda p=proc: p.kill(),
                "is_alive": lambda p=proc: p.poll() is None,
            }

        routes = {
            "cb_dup": {"starter": lambda _p: _spawn_cb_run("local-run:cb-shared")},
            "cb_unique": {"starter": lambda p: _spawn_cb_run(f"local-run:cb-{p['run_id']}")},
        }
        try:
            with compose_local_runtime(self.state_dir, self.runtime_dir, routes=routes) as rt:
                api = rt.checked_api()
                # 1. First callback run succeeds.
                first = api.call("run.start", {"tenant": "t1", "engine": "cb_dup", "prompt": "one"})
                self.assertEqual(first["code"], "started", first)
                first_proc = spawned[0]
                self.assertIsNone(first_proc.poll())

                # 2. Duplicate cgroup rejects AND MUST invoke request_stop() to kill the leaked subprocess!
                dup = api.call("run.start", {"tenant": "t1", "engine": "cb_dup", "prompt": "two"})
                self.assertEqual(dup["code"], "start_failed", dup)
                self.assertEqual(dup.get("detail"), "StartRefused")
                dup_proc = spawned[1]
                dup_proc.wait(timeout=3.0)
                self.assertIsNotNone(dup_proc.poll(), "duplicate-cgroup rejected callback subprocess must be killed")
                self.assertIsNone(first_proc.poll(), "first run must stay alive")

                # 3. Tracking-limit rejection (_MAX_TRACKED_RUNS=1) MUST also kill the rejected subprocess!
                with mock.patch.object(kt_mod, "_MAX_TRACKED_RUNS", 1):
                    capped = api.call("run.start", {"tenant": "t1", "engine": "cb_unique", "prompt": "three"})
                self.assertEqual(capped["code"], "start_failed", capped)
                self.assertEqual(capped.get("detail"), "StartRefused")
                capped_proc = spawned[2]
                capped_proc.wait(timeout=3.0)
                self.assertIsNotNone(capped_proc.poll(), "tracking-limit rejected callback subprocess must be killed")

                # Cleanly stop the first run.
                stopped = api.call("run.stop", {"run_id": first["run"]["run_id"]})
                self.assertEqual(stopped["code"], "stopped", stopped)
                first_proc.wait(timeout=3.0)
        finally:
            _cleanup_procs(spawned)

    def test_linux_boot_id_adopted_posix_descendants_and_unknown_exit_code(self) -> None:
        from recursion_core.control.registry import EMPTY

        # P2-4: Linux boot_id mismatch refuses adoption and proves gone (verified_gone=True).
        with (
            mock.patch.object(reg_mod, "is_native_win32", return_value=False),
            mock.patch.object(reg_mod.os, "name", "posix"),
            mock.patch.object(reg_mod.os, "getpgid", return_value=700, create=True),
            mock.patch.object(reg_mod.os, "killpg", return_value=None, create=True),
            mock.patch.object(reg_mod, "linux_boot_id", return_value="boot-new"),
        ):
            adopted, gone = reg_mod.adopt_persisted_process(
                run_id="r-boot", cgroup="cg-boot", pid=700, create_time="linux:boot-old:12345", pgid=700,
            )
        self.assertIsNone(adopted)
        self.assertTrue(gone)

        # P2-5: Adopted POSIX group whose leader exits on SIGTERM while descendant survives escalates SIGKILL -> EMPTY!
        sigkill = getattr(kt_mod.signal, "SIGKILL", 9)
        state = {"leader_alive": True, "descendant_alive": True}
        sent: list[tuple[int, int]] = []

        def fake_killpg(pgid: int, sig: int) -> None:
            sent.append((pgid, sig))
            if sig == 0:
                if not state["descendant_alive"]:
                    raise ProcessLookupError()
                return
            if sig == kt_mod.signal.SIGTERM:
                state["leader_alive"] = False
            elif sig == sigkill:
                state["descendant_alive"] = False

        kt = kt_mod.CrossOSKillTree()
        kt.register(kt_mod.TrackedRun(
            run_id="r-ad", cgroup="cg-ad", pgid=701, create_time="linux:boot-a:99", adopted_posix=True,
        ))
        with (
            mock.patch.object(kt_mod, "read_process_create_time", side_effect=lambda _p: "linux:boot-a:99" if state["leader_alive"] else None),
            mock.patch.object(kt_mod.os, "getpgid", return_value=701, create=True),
            mock.patch.object(kt_mod.os, "killpg", side_effect=fake_killpg, create=True),
            mock.patch.object(kt_mod.signal, "SIGKILL", sigkill, create=True),
        ):
            kt.request_stop("cg-ad")
            self.assertEqual(kt.confirm("cg-ad", 0.5), EMPTY)
        self.assertIn((701, kt_mod.signal.SIGTERM), sent)
        self.assertIn((701, sigkill), sent)

        # Adopted own-child POSIX zombie: SIGKILL delivered BEFORE os.waitpid reap -> EMPTY, and recycled zombie refused!
        z_events: list[str] = []
        z_state = {"leader_alive": True, "zombie": False}

        def fake_z_killpg(pgid: int, sig: int) -> None:
            if sig == 0:
                if not z_state["leader_alive"] and not z_state["zombie"]:
                    raise ProcessLookupError()
                return
            z_events.append(f"killpg:{sig}")
            if sig == kt_mod.signal.SIGTERM:
                z_state["leader_alive"], z_state["zombie"] = False, True

        def fake_waitpid(pid: int, flags: int) -> tuple[int, int]:
            z_events.append(f"waitpid:{pid}")
            if z_state["zombie"]:
                z_state["zombie"] = False
                return pid, 0
            raise ChildProcessError()

        z_kt = kt_mod.CrossOSKillTree()
        z_entry = kt_mod.TrackedRun(
            run_id="r-zom", cgroup="cg-zom", pgid=702, create_time="linux:boot-a:88", adopted_posix=True,
        )
        z_kt.register(z_entry)
        with (
            mock.patch.object(kt_mod.os, "name", "posix"),
            mock.patch.object(kt_mod.os, "WNOHANG", 1, create=True),
            mock.patch.object(kt_mod.os, "waitpid", side_effect=fake_waitpid, create=True),
            mock.patch.object(kt_mod.os, "getpgid", return_value=702, create=True),
            mock.patch.object(kt_mod.os, "killpg", side_effect=fake_z_killpg, create=True),
            mock.patch.object(kt_mod.signal, "SIGKILL", sigkill, create=True),
            mock.patch.object(kt_mod, "read_process_create_time", side_effect=lambda _p: "linux:boot-a:88" if z_state["leader_alive"] else None),
            mock.patch.object(kt_mod, "read_process_zombie_create_time", side_effect=lambda _p: "linux:boot-a:88" if z_state["zombie"] else None),
        ):
            z_kt.request_stop("cg-zom")
            self.assertEqual(z_kt.confirm("cg-zom", 0.5), EMPTY)
            self.assertTrue(z_entry.leader_reaped)
            self.assertEqual(z_events, [f"killpg:{kt_mod.signal.SIGTERM}", f"killpg:{sigkill}", "waitpid:702"])
            # Recycled PID zombie (mismatched create_time) MUST NOT be reaped!
            bad_z = kt_mod.TrackedRun(run_id="r-badz", cgroup="cg-badz", pgid=703, create_time="linux:boot-a:1", adopted_posix=True, stop_verified_group=True)
            with mock.patch.object(kt_mod, "read_process_zombie_create_time", return_value="linux:boot-a:999"):
                self.assertFalse(kt_mod._reap_own_posix_zombie(bad_z))

        # P2-6: Natural exit with exit_code=None (adopted POSIX) records status=unknown (never failed/engine_exited).
        fake_reg = mock.Mock()
        fake_reg.get.return_value = {"run_id": "r-unk", "state": "running", "stop": None}
        fake_reg.get_meta.return_value = {"observed": {"state": "running"}}
        fake_starter = mock.Mock()
        rec = reg_mod.CrossOSExitReconciler(fake_reg, kt_mod.CrossOSKillTree(), fake_starter)
        rec._record_natural_exit("r-unk", "cg-unk", None)
        saved_res = fake_starter.record_result_and_notify.call_args[0][1]
        self.assertEqual(saved_res["status"], "unknown")
        self.assertNotIn("code", saved_res)

        # P2-2: Windows named Job absent -> verified_gone ONLY if clean_shutdown ALREADY proved empty (members=[]).
        with (
            mock.patch.object(reg_mod, "is_native_win32", return_value=True),
            mock.patch.object(reg_mod, "open_win32_job", return_value=None),
            mock.patch.object(reg_mod, "win32_open_verified_tree_handles", return_value=([], True)),
        ):
            self.assertEqual(
                reg_mod.adopt_persisted_process(
                    run_id="r-cr", cgroup="cg-cr", pid=1234, create_time="win32:999",
                    member_pids=[(1234, "win32:999")], clean_shutdown=False,
                ),
                (None, False),
            )
            self.assertEqual(
                reg_mod.adopt_persisted_process(
                    run_id="r-al", cgroup="cg-al", pid=1234, create_time="win32:999",
                    member_pids=[(1234, "win32:999")], clean_shutdown=True,
                ),
                (None, False),  # Active at shutdown, Job gone during downtime -> orphan possible -> fail closed!
            )
            self.assertEqual(
                reg_mod.adopt_persisted_process(
                    run_id="r-em", cgroup="cg-em", pid=1234, create_time="win32:999",
                    member_pids=[], clean_shutdown=True,
                ),
                (None, True),  # ActiveProcesses == 0 already proved before close!
            )

        # P2-1 + P3-1 + P3-2 + P3-3 + P3-4 targeted regression checks:
        from recursion_core.control.registry import UNKNOWN

        # P2-1: Incomplete Job enumeration (QueryInformationJobObject fails) -> None -> clean_shutdown=False!
        fake_k32 = mock.Mock()
        fake_k32.QueryInformationJobObject.return_value = 0
        fake_ct = mock.Mock()
        fake_ct.sizeof.return_value = 8
        fake_ct.create_string_buffer.return_value = bytearray(1024)
        fake_ct.get_last_error.return_value = 5
        fake_hdr = mock.Mock()
        fake_hdr.from_buffer_copy.return_value = mock.Mock(NumberOfAssignedProcesses=1, NumberOfProcessIdsInList=0)
        with (
            mock.patch.object(proc_mod, "is_native_win32", return_value=True),
            mock.patch.object(proc_mod, "_win32_apis", return_value=(fake_k32, None, fake_ct, mock.Mock(), None, None, fake_hdr, None, None)),
        ):
            self.assertIsNone(proc_mod.win32_job_member_identities(123))
        snap_reg = mock.Mock()
        snap_kt = mock.Mock()
        snap_kt.snapshot_win32_members.return_value = {"r-inc": None}
        reg_mod.CrossOSExitReconciler(snap_reg, snap_kt, mock.Mock()).snapshot_before_shutdown()
        snap_reg.save_clean_shutdown.assert_called_once_with("r-inc", clean_shutdown=False)
        snap_reg.save_member_pids.assert_not_called()

        # P3-3: GetExitCodeProcess failure -> win32_handle_exit_code returns (None, None) -> _win32_or_cb_alive returns None!
        fake_k32.GetExitCodeProcess.return_value = 0
        with mock.patch.object(proc_mod, "_win32_apis", return_value=(fake_k32, None, fake_ct, mock.Mock())):
            self.assertEqual(proc_mod.win32_handle_exit_code(77), (None, None))
        unk_entry = kt_mod.TrackedRun(run_id="r-api", cgroup="cg-api", adopted_win32_handles=[77])
        with mock.patch.object(kt_mod, "win32_handle_exit_code", return_value=(None, None)):
            self.assertIsNone(kt_mod._win32_or_cb_alive(unk_entry))

        # P3-2: crash_unverified_tree whose known handles exit -> observed transitions to unknown, confirmed_empty stays False!
        unv_reg = mock.Mock()
        unv_reg.get.return_value = {"run_id": "r-unv", "state": "running", "stop": None}
        unv_reg.get_meta.return_value = {"observed": {"state": "running"}}
        unv_kt = kt_mod.CrossOSKillTree()
        unv_entry = kt_mod.TrackedRun(
            run_id="r-unv", cgroup="cg-unv", adopted_win32_handles=[88], crash_unverified_tree=True,
        )
        unv_kt.register(unv_entry)
        reg_mod.CrossOSExitReconciler(unv_reg, unv_kt, mock.Mock())
        with mock.patch.object(kt_mod, "win32_handle_exit_code", return_value=(False, 0)):
            unv_kt.poll_entry_exit(unv_entry)
            self.assertEqual(unv_kt.confirm("cg-unv", 0.0), UNKNOWN)
        self.assertFalse(unv_entry.confirmed_empty)
        self.assertEqual(unv_reg.save_observation.call_args.kwargs["observed"]["state"], "unknown")

        # P3-4: POSIX getpgid OSError right after matching create_time falls through to descendant check!
        with (
            mock.patch.object(reg_mod, "is_native_win32", return_value=False),
            mock.patch.object(reg_mod.os, "name", "posix"),
            mock.patch.object(reg_mod, "linux_boot_id", return_value="boot-a"),
            mock.patch.object(reg_mod, "read_process_create_time", return_value="linux:boot-a:55"),
            mock.patch.object(reg_mod.os, "getpgid", side_effect=ProcessLookupError(), create=True),
            mock.patch.object(reg_mod.os, "killpg", return_value=None, create=True),
            mock.patch.object(reg_mod, "linux_pgroup_has_verified_descendant", return_value=True),
        ):
            ad_race, gone_race = reg_mod.adopt_persisted_process(
                run_id="r-race", cgroup="cg-race", pid=900, create_time="linux:boot-a:55", pgid=900,
            )
        self.assertIsNotNone(ad_race)
        self.assertFalse(gone_race)

        # P2-A + P3-1: save_process_meta preserves terminated obs; adopt_on_startup clears stale clean_shutdown=True!
        if _HAS_REAL_OS_LOCK:
            d = os.path.join(self._tmp.name, "p2a_state")
            if _NATIVE_WIN32:
                os.mkdir(d)
                d = rt_mod.persistence_for("win32").verify_state_root(d, create=True, repair=True).path
            else:
                os.mkdir(d, 0o700)
            dreg = reg_mod.DurableLocalRunRegistry(d)
            try:
                term_obs = {"state": "terminated", "detail": "exited:0", "unit": "cg", "stop_requested": False}
                dreg.save_observation("r-fast", observed=term_obs, result={"status": "ok", "exit_code": 0}, exit_code=0)
                dreg.save_process_meta(
                    "r-fast", pid=555, process_create_time="win32:1", pgid=None, cgroup="cg",
                    observed={"state": "running", "detail": "running", "unit": "cg", "stop_requested": False},
                )
                meta = dreg.get_meta("r-fast")
                assert meta is not None
                self.assertEqual(meta["observed"]["state"], "terminated")
                self.assertEqual(meta["result"]["status"], "ok")

                # P3-1: stale clean_shutdown=True is cleared immediately on adopt_on_startup!
                dreg.put({
                    "run_id": "r-p31", "tenant": "t1", "engine": "e", "state": "running",
                    "cgroup": "cg-p31", "started_at": 1.0, "stop": None, "start_key": None,
                })
                dreg.save_process_meta("r-p31", pid=556, process_create_time="win32:2", pgid=None, cgroup="cg-p31")
                dreg.save_member_pids("r-p31", [(556, "win32:2")], clean_shutdown=True)
                fake_adopted = kt_mod.TrackedRun(run_id="r-p31", cgroup="cg-p31", adopted_win32_handles=[99])
                with mock.patch.object(reg_mod, "adopt_persisted_process", return_value=(fake_adopted, False)):
                    reg_mod.CrossOSExitReconciler(dreg, kt_mod.CrossOSKillTree(), mock.Mock()).adopt_on_startup()
                meta31 = dreg.get_meta("r-p31")
                assert meta31 is not None
                self.assertFalse(meta31["clean_shutdown"])
            finally:
                dreg.close()


if __name__ == "__main__":
    unittest.main()
