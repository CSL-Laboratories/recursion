"""Live Cross-OS daemon runtime, durable EventStore, Control MCP, and doctor tests."""

from __future__ import annotations

import http.client
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import _entrypoints
from recursion_core.control.mcp import __main__ as mcp_main
from recursion_core.control.mcp import _local_client
from recursion_core.control.mcp.socket_check import CheckedSocketAPI, SocketCheckFailed
from recursion_core.daemon import _crossos_darwin as darwin_mod, _crossos_linux as linux_mod
from recursion_core.daemon import _crossos_store as store_mod, _local_endpoint as ep_mod
from recursion_core.daemon import crossos_runtime as rt_mod
from recursion_core.daemon._local_transport import CheckedLocalControlAPI
from recursion_core.daemon.crossos_runtime import (
    DOCTOR_SCHEMA, compose_local_runtime, open_crossos_event_store, run_crossos_doctor,
)
from recursion_core.events import db as events_db
from recursion_core.events.db import StoreError
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.hostos.persistence import PersistenceRefused, persistence_for

_NATIVE_WIN32 = ep_mod.is_native_win32()
_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and events_db.fcntl is not None
_HAS_REAL_OS_LOCK = _NATIVE_WIN32 or _POSIX_HOST
_LOCK_SKIP_REASON = "requires native Win32 or POSIX OS lock backend"


def _mcp_roundtrip(endpoint_path: str, requests: list[dict], *, host_tools: bool = True) -> tuple[int, list[dict], str]:
    stdin = io.BytesIO("".join(json.dumps(r) + "\n" for r in requests).encode("utf-8"))
    stdout = io.BytesIO()
    stderr = io.StringIO()
    env = {"RECURSION_LOCAL_ENDPOINT": endpoint_path}
    if host_tools:
        env["RECURSION_MCP_HOST_TOOLS"] = "1"
    rc = mcp_main.main([], environ=env, stdin=stdin, stdout=stdout, stderr=stderr)
    replies = [json.loads(line) for line in stdout.getvalue().decode("utf-8").splitlines() if line.strip()]
    return rc, replies, stderr.getvalue()


class TestCrossOSEventStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rec-xstore-")
        base = os.path.join(self._tmp.name, "state")
        if ep_mod.is_native_win32():
            os.mkdir(base)
            self.state_dir = persistence_for("win32").verify_state_root(base, create=True, repair=True).path
        else:
            os.mkdir(base, 0o700)
            self.state_dir = base

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_durable_wal_store_locking_and_restart_recovery(self) -> None:
        ev1 = {"session_id": "ses-win-1", "run_id": None, "turn_id": None, "type": "checkpoint", "source": "core", "trust": "trusted", "payload": {"step": "boot"}}
        ev2 = {"session_id": "ses-win-1", "run_id": None, "turn_id": None, "type": "checkpoint", "source": "core", "trust": "trusted", "payload": {"step": "ready"}}
        store = open_crossos_event_store(self.state_dir)
        try:
            self.assertEqual(store.epoch, 1)
            with store.transaction() as tx:
                seq1 = tx.append(ev1)
                seq2 = tx.append(ev2)
            self.assertEqual((seq1, seq2), (1, 2))
            rows = store.read("SELECT seq, event FROM event_log WHERE log_id = ? ORDER BY seq", ("ses-win-1",))
            self.assertEqual(len(rows), 2)
            self.assertEqual(json.loads(rows[0][1])["payload"], {"step": "boot"})
            self.assertEqual(json.loads(rows[1][1])["payload"], {"step": "ready"})

            # Concurrent second opener on the same directory must refuse store_in_use.
            with self.assertRaises(StoreError) as ctx:
                open_crossos_event_store(self.state_dir)
            self.assertIn("store_in_use", str(ctx.exception))
        finally:
            store.close()

        # Reopening increments epoch and preserves committed events across restart.
        store2 = open_crossos_event_store(self.state_dir)
        try:
            self.assertEqual(store2.epoch, 2)
            rows2 = store2.read("SELECT seq, event FROM event_log WHERE log_id = ? ORDER BY seq", ("ses-win-1",))
            self.assertEqual(len(rows2), 2)
            self.assertEqual(json.loads(rows2[0][1])["payload"], {"step": "boot"})
        finally:
            store2.close()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_d49_sqlite_wal_bug_refused(self) -> None:
        with mock.patch.object(events_db, "sqlite3", mock.Mock(sqlite_version="3.50.0", sqlite_version_info=(3, 50, 0))):
            with self.assertRaises(StoreError) as ctx:
                open_crossos_event_store(self.state_dir)
            self.assertEqual(str(ctx.exception), "store_sqlite_wal_bug")

    @unittest.skipUnless(ep_mod.is_native_win32(), "native Win32 store ACL checks")
    def test_win32_store_refuses_junction_and_wide_dacl(self) -> None:
        import _winapi
        import ctypes
        from recursion_core.win32 import _api as wapi

        real_base = os.path.join(self._tmp.name, "real_st")
        os.mkdir(real_base)
        real_dir = persistence_for("win32").verify_state_root(real_base, create=True, repair=True).path
        junc_dir = os.path.join(self._tmp.name, "junc_st")
        _winapi.CreateJunction(real_dir, junc_dir)
        try:
            with self.assertRaises(StoreError) as ctx:
                open_crossos_event_store(junc_dir)
            self.assertEqual(ctx.exception.code, "store_unavailable")
            self.assertIn("reparse_point", ctx.exception.detail)
        finally:
            os.rmdir(junc_dir)

        store = open_crossos_event_store(real_dir)
        db_file = str(store.path)
        store.close()

        # Widen events.sqlite3 DACL to include Everyone (WD): reopen must refuse.
        real = wapi.Api()
        sid = real.current_user_sid()
        sd = wapi._sddl_to_sd(f"D:P(A;;FA;;;{sid})(A;;FR;;;WD)")
        try:
            present, dacl, defaulted = ctypes.c_int(0), ctypes.c_void_p(), ctypes.c_int(0)
            self.assertTrue(wapi._advapi32.GetSecurityDescriptorDacl(
                sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted),
            ))
            err = wapi._advapi32.SetNamedSecurityInfoW(
                db_file, 1, 0x00000004 | 0x80000000, None, None, dacl, None,
            )
            self.assertEqual(err, 0)
        finally:
            wapi._kernel32.LocalFree(sd)

        with self.assertRaises(StoreError) as ctx2:
            open_crossos_event_store(real_dir)
        self.assertEqual(ctx2.exception.code, "store_unavailable")
        self.assertIn("dacl_refused", ctx2.exception.detail)


class TestCrossOSDaemonRuntimeLive(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rec-xrt-")
        self.state_dir = os.path.join(self._tmp.name, "state")
        self.runtime_dir = os.path.join(self._tmp.name, "runtime")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_live_daemon_control_flight_persistence_and_reboot(self) -> None:
        with compose_local_runtime(self.state_dir, self.runtime_dir) as rt:
            st = rt.status()
            self.assertFalse(st["closed"])
            self.assertTrue(st["event_store_open"])
            self.assertIn("recursion_loop", st["engines"])
            hp = st["host_persistence"]
            self.assertTrue(hp["native_host"])
            self.assertTrue(hp["lock_held"])
            self.assertFalse(hp["lock_lost"])
            self.assertTrue(hp["state_root_verified"])
            self.assertIsNone(hp["unavailable_reason"])
            if ep_mod.is_native_win32():
                self.assertEqual(rt.transport_kind, "loopback_auth")
                self.assertEqual(hp["platform"], "win32")

            # Duplicate boot on same state_dir MUST be refused by OS single-instance lock.
            other_rt = os.path.join(self._tmp.name, "runtime2")
            with self.assertRaises(PersistenceRefused) as dup_ctx:
                compose_local_runtime(self.state_dir, other_rt)
            self.assertEqual(dup_ctx.exception.reason, "already_running")

            # Raw protocol ping / health / invalid relayed_for checks via LocalControlClient.
            with rt.client() as cli:
                self.assertEqual(cli.request({"id": 1, "op": "ping"})["op"], "pong")
                health = cli.request({"id": 2, "op": "health"})
                self.assertEqual(health["ok"], True)
                self.assertEqual(health["transport"], rt.transport_kind)
                bad_relay = cli.request({"id": 3, "op": "control", "method": "run.list", "params": {}, "relayed_for": "bad key!"})
                self.assertEqual(bad_relay["ok"], False)
                self.assertEqual(bad_relay["error"]["code"], "request_invalid")

            # Full control RPC surface over CheckedLocalControlAPI.
            api = rt.checked_api()
            self.assertEqual(api.call("run.list", {"limit": 5}), {"code": "ok", "runs": []})
            self.assertEqual(api.call("session.list", {})["code"], "ok")
            self.assertEqual(api.call("approval.list", {})["code"], "ok")

            hp_rpc = api.call("host.persistence", {})
            self.assertEqual(hp_rpc["code"], "ok")
            self.assertTrue(hp_rpc["host"]["lock_held"])
            ext_hp_rpc = api.call("ext.host.persistence", {})
            self.assertEqual(ext_hp_rpc["code"], "ok")

            # Live FlightRecorder: status -> record -> list -> replay -> grade!
            f_status = api.call("flight.status", {})
            self.assertEqual(f_status["code"], "ok")
            self.assertTrue(f_status["enabled"])

            rec = api.call("flight.record", {
                "bundle_id": "crossos-live-1",
                "base_files": {"/app/main.py": "print('hello')\n"},
                "steps": [
                    {"tool": "vfs.cat", "path": "/app/main.py", "output": "print('hello')\n", "exit_code": 0},
                    {"tool": "vfs.write", "path": "/app/out.txt", "args": {"content": "verified\n"}, "output": "ok", "exit_code": 0},
                ],
                "assistant_claim": "wrote /app/out.txt",
            })
            self.assertEqual(rec["code"], "ok", rec)
            self.assertEqual(rec["bundle_id"], "crossos-live-1")

            f_list = api.call("flight.list", {"limit": 10})
            self.assertEqual(f_list["code"], "ok")
            self.assertGreaterEqual(f_list["total_count"], 1)
            self.assertIn("crossos-live-1", [b["bundle_id"] for b in f_list["bundles"]])

            f_replay = api.call("flight.replay", {"bundle_id": "crossos-live-1"})
            self.assertEqual(f_replay["code"], "ok", f_replay)

            f_grade = api.call("flight.grade", {"bundle_id": "crossos-live-1"})
            self.assertEqual(f_grade["code"], "ok", f_grade)

            ep_path = rt.endpoint_path

        # After close(), endpoint is gone and locks are released: immediate reboot works cleanly.
        self.assertFalse(os.path.exists(ep_path))
        with compose_local_runtime(self.state_dir, self.runtime_dir) as rt2:
            self.assertEqual(rt2.checked_api().call("run.list", {"limit": 1})["code"], "ok")

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_live_run_start_and_stop_terminates_real_process_and_refuses_untracked(self) -> None:
        # Codex P1 + Opus P1-1/P2-1 regressions:
        # - run.stop MUST terminate the ENTIRE process tree (Win32 Job Object / POSIX pgid) and confirm empty.
        # - Bare unmanaged PIDs and untracked cgroups MUST stay pending (zero PID-reuse hazard, never fake stopped).
        # - Stubborn runs MUST stay pending (cgroup_populated).
        spawned: list[subprocess.Popen] = []
        child_pids: list[int] = []
        # Spawns grandchild IMMEDIATELY on line 1 (zero stdin wait) to prove CREATE_SUSPENDED
        # Win32 Job pre-assignment / POSIX start_new_session catches startup descendants!
        tree_script = (
            "import subprocess, sys, time; "
            "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
            "print(c.pid, flush=True); "
            "time.sleep(60)"
        )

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

        def launch_real_tree(params: dict) -> dict:
            iso = rt_mod.spawn_isolated_process(
                [sys.executable, "-c", tree_script],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            spawned.append(iso.process)
            out: dict = {"isolated": iso}
            if params.get("prompt") == "dup_tree":
                out["cgroup"] = "local-run:stubborn"
            return out

        def launch_raw_win_popen(_params: dict) -> dict:
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            spawned.append(proc)
            return {"process": proc}

        def launch_untracked(_params: dict) -> dict:
            return {"cgroup": "/untracked/manual/cgroup"}

        def launch_bare_pid(_params: dict) -> dict:
            return {"cgroup": "/bare-pid/cgroup", "pid": 999999}

        def launch_stubborn(_params: dict) -> dict:
            return {"cgroup": "local-run:stubborn", "terminate": lambda: None, "is_alive": lambda: True}

        routes = {
            "real_tree": {"starter": launch_real_tree},
            "raw_popen": {"starter": launch_raw_win_popen},
            "untracked": {"starter": launch_untracked},
            "bare_pid": {"starter": launch_bare_pid},
            "stubborn": {"starter": launch_stubborn},
        }
        try:
            with compose_local_runtime(
                self.state_dir, self.runtime_dir, routes=routes, confirm_timeout_s=0.35,
            ) as rt:
                api = rt.checked_api()

                # 1. Real immediate-grandchild tree: run.stop kills BOTH parent & grandchild!
                started = api.call("run.start", {"tenant": "t1", "engine": "real_tree", "prompt": "tree"})
                self.assertEqual(started["code"], "started", started)
                self.assertEqual(len(spawned), 1)
                proc = spawned[0]
                assert proc.stdout is not None
                grandchild_pid = int(proc.stdout.readline().strip())
                child_pids.append(grandchild_pid)
                self.assertIsNone(proc.poll())
                self.assertFalse(_pid_is_dead(grandchild_pid))

                stopped = api.call("run.stop", {"run_id": started["run"]["run_id"]})
                self.assertEqual(stopped["code"], "stopped", stopped)
                self.assertIsNotNone(proc.poll(), "parent process must be dead before stopped")
                self.assertTrue(_pid_is_dead(grandchild_pid), "grandchild process must be dead before stopped")

                # 2. Untracked cgroup, bare unmanaged PID, and (on Windows) raw non-isolated Popen MUST refuse.
                refused_engines = ("untracked", "bare_pid", "raw_popen") if os.name == "nt" else ("untracked", "bare_pid")
                for eng in refused_engines:
                    u_start = api.call("run.start", {"tenant": "t1", "engine": eng, "prompt": "x"})
                    self.assertEqual(u_start["code"], "start_failed", u_start)
                    self.assertEqual(u_start.get("detail"), "StartRefused")
                if os.name == "nt":
                    spawned[-1].wait(timeout=3.0)
                    self.assertIsNotNone(spawned[-1].poll())

                # 3. Stubborn run that ignores stop: run.stop MUST stay pending (cgroup_populated).
                s_start = api.call("run.start", {"tenant": "t1", "engine": "stubborn", "prompt": "x"})
                self.assertEqual(s_start["code"], "started", s_start)
                stubborn_run_id = s_start["run"]["run_id"]
                s_stop = api.call("run.stop", {"run_id": stubborn_run_id})
                self.assertEqual(s_stop["code"], "pending", s_stop)
                self.assertEqual(s_stop.get("reason"), "cgroup_populated")

                # Duplicate active cgroup registration MUST refuse launch AND kill the isolated tree!
                dup_start = api.call("run.start", {"tenant": "t1", "engine": "real_tree", "prompt": "dup_tree"})
                self.assertEqual(dup_start["code"], "start_failed", dup_start)
                self.assertEqual(dup_start.get("detail"), "StartRefused")
                dup_proc = spawned[-1]
                dup_proc.wait(timeout=3.0)
                self.assertIsNotNone(dup_proc.poll())

                # 4. Pre-existing / untracked cgroup in registry: run.stop MUST fail closed as
                # pending (cleanup_error), NEVER fake stopped!
                rt.context.control_registry.put({
                    "run_id": "run-untracked-orphan", "tenant": "t1", "engine": "stubborn",
                    "state": "running", "cgroup": "/untracked/orphan", "started_at": 1.0, "stop": None,
                })
                r_stop = api.call("run.stop", {"run_id": "run-untracked-orphan"})
                self.assertEqual(r_stop["code"], "pending", r_stop)
                self.assertIn("cleanup_error", r_stop.get("reason", ""))
        finally:
            for proc in spawned:
                for pipe in (proc.stdin, proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3.0)
            for pid in child_pids:
                if not _pid_is_dead(pid):
                    try:
                        if os.name == "nt":
                            import ctypes
                            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                            h = k32.OpenProcess(0x00000001, False, pid)
                            if h:
                                k32.TerminateProcess(h, 1)
                                k32.CloseHandle(h)
                        else:
                            os.kill(pid, 9)
                    except OSError:
                        pass

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_same_state_and_runtime_dir_refused(self) -> None:
        same = os.path.join(self._tmp.name, "shared")
        with self.assertRaises(PersistenceRefused) as ctx:
            compose_local_runtime(same, same)
        self.assertEqual(ctx.exception.reason, "state_dir_equals_runtime_dir")

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_optional_loopback_gui_auth_and_teardown(self) -> None:
        with compose_local_runtime(self.state_dir, self.runtime_dir, with_gui=True) as rt:
            self.assertIsNotNone(rt.gui_address)
            self.assertIsNotNone(rt.gui_token)
            assert rt.gui_address is not None and rt.gui_token is not None
            host, port = rt.gui_address
            self.assertEqual(host, "127.0.0.1")

            conn = http.client.HTTPConnection(host, port, timeout=3.0)
            try:
                conn.request("GET", "/")
                unauth = conn.getresponse()
                unauth.read()
                self.assertEqual(unauth.status, 401)

                conn.request("GET", "/", headers={"Authorization": f"Bearer {rt.gui_token}"})
                authed = conn.getresponse()
                body = authed.read().decode("utf-8")
                self.assertEqual(authed.status, 200)
                self.assertIn("<!doctype html>", body.lower())
            finally:
                conn.close()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_live_control_mcp_over_local_endpoint(self) -> None:
        with compose_local_runtime(self.state_dir, self.runtime_dir) as rt:
            # 1. Full MCP stdio session via control.mcp.__main__.main with RECURSION_LOCAL_ENDPOINT.
            reqs = [
                {
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "xrt-test", "version": "1"}},
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "recursion_run_list", "arguments": {"limit": 5}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "recursion_ext_host_persistence", "arguments": {}}},
            ]
            rc, replies, stderr_text = _mcp_roundtrip(rt.endpoint_path, reqs, host_tools=True)
            self.assertEqual(rc, 0, stderr_text)
            by_id = {m["id"]: m for m in replies if "id" in m}
            self.assertEqual(set(by_id), {1, 2, 3, 4})

            tool_names = [t["name"] for t in by_id[2]["result"]["tools"]]
            self.assertIn("recursion_run_list", tool_names)
            self.assertIn("recursion_ext_host_persistence", tool_names)

            run_list_res = by_id[3]["result"]
            self.assertFalse(run_list_res["isError"])
            self.assertEqual(run_list_res["structuredContent"], {"code": "ok", "runs": []})

            host_res = by_id[4]["result"]
            self.assertFalse(host_res["isError"])
            self.assertEqual(host_res["structuredContent"]["code"], "ok")

            # 2. Direct _local_client.check_local returns CheckedSocketAPI (POSIX AF_UNIX) or CheckedLocalControlAPI.
            env = {"RECURSION_LOCAL_ENDPOINT": rt.endpoint_path}
            api = _local_client.check_local(env)
            expected_cls = CheckedSocketAPI if rt.transport_kind == "unix" else CheckedLocalControlAPI
            self.assertIsInstance(api, expected_cls)
            fs = api.call("flight.status", {})
            self.assertEqual(fs["code"], "ok")
            self.assertTrue(fs["enabled"])

            stopped_ep = rt.endpoint_path
            token_marker = os.path.join(self.runtime_dir, rt_mod.DEVICE_TOKEN_FILE)
            if rt.transport_kind == "unix":
                self.assertTrue(os.path.isfile(token_marker))

        # 3. After daemon closes, endpoint + POSIX token marker are gone and check_local refuses cleanly.
        if rt.transport_kind == "unix":
            self.assertFalse(os.path.exists(token_marker))
        with self.assertRaises(SocketCheckFailed):
            _local_client.check_local({"RECURSION_LOCAL_ENDPOINT": stopped_ep})
        with self.assertRaises(SocketCheckFailed):
            _local_client.check_local({})

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_crossos_doctor_readonly_live_and_entrypoint_helper(self) -> None:
        # Before boot: strictly read-only (must NOT create state_dir or runtime_dir).
        pre = run_crossos_doctor(self.state_dir, self.runtime_dir)
        self.assertEqual(pre["schema"], DOCTOR_SCHEMA)
        self.assertTrue(pre["ok"])
        self.assertFalse(os.path.exists(self.state_dir))
        self.assertFalse(os.path.exists(self.runtime_dir))
        by_id = {c["id"]: c for c in pre["checks"]}
        expected_ids = {
            "platform.host", "runtime.python", "storage.sqlite",
            "host.persistence", "transport.local_control", "host.desktop", "storage.event_store",
        }
        self.assertEqual(set(by_id), expected_ids)
        self.assertEqual(by_id["host.persistence"]["state"], "warn")
        self.assertEqual(by_id["transport.local_control"]["state"], "warn")
        self.assertEqual(by_id["storage.sqlite"]["state"], "ok")
        self.assertEqual(by_id["storage.event_store"]["state"], "ok")

        # While daemon is live: verified state root, verified live endpoint, zero secret token leak!
        with compose_local_runtime(self.state_dir, self.runtime_dir) as rt:
            live = run_crossos_doctor(self.state_dir, self.runtime_dir)
            self.assertTrue(live["ok"])
            live_by_id = {c["id"]: c for c in live["checks"]}
            self.assertEqual(live_by_id["host.persistence"]["state"], "ok")
            self.assertEqual(live_by_id["transport.local_control"]["state"], "ok")
            self.assertTrue(live_by_id["transport.local_control"]["data"]["endpoint_verified"])
            self.assertEqual(live_by_id["storage.event_store"]["state"], "ok")
            self.assertTrue(live_by_id["storage.event_store"]["data"]["exists"])

            # Serialized JSON must never leak the loopback auth token.
            serialized = json.dumps(live)
            if rt.transport_kind == "loopback_auth":
                ep_info = rt_mod.check_local_endpoint(rt.endpoint_path)
                self.assertNotIn(ep_info["token"], serialized)

            # Doctor with environ RECURSION_LOCAL_ENDPOINT (runtime_dir=None) verifies the live endpoint too.
            via_env = run_crossos_doctor(self.state_dir, None, environ={"RECURSION_LOCAL_ENDPOINT": rt.endpoint_path})
            via_env_by_id = {c["id"]: c for c in via_env["checks"]}
            self.assertEqual(via_env_by_id["transport.local_control"]["state"], "ok")
            self.assertTrue(via_env_by_id["transport.local_control"]["data"]["endpoint_verified"])

        # Real _entrypoints CLI local-doctor --json matches schema.
        buf = io.StringIO()
        with mock.patch.object(sys, "stdout", buf):
            rc = _entrypoints.main(["local-doctor", "--json"])
        self.assertEqual(rc, 0)
        ep_doc = json.loads(buf.getvalue())
        self.assertEqual(ep_doc["schema"], DOCTOR_SCHEMA)
        self.assertEqual({c["id"] for c in ep_doc["checks"]}, expected_ids)

    def test_doctor_sqlite_wal_bug_reports_fail_without_crashing(self) -> None:
        fake_sqlite = mock.Mock(sqlite_version="3.50.0", sqlite_version_info=(3, 50, 0))
        with mock.patch.object(events_db, "sqlite3", fake_sqlite):
            report = run_crossos_doctor(self.state_dir, self.runtime_dir)
        self.assertFalse(report["ok"])
        by_id = {c["id"]: c for c in report["checks"]}
        self.assertEqual(by_id["storage.sqlite"]["state"], "fail")
        self.assertTrue(by_id["storage.sqlite"]["data"]["wal_affected"])
        self.assertIn("3.50.0", by_id["storage.sqlite"]["detail"])
        self.assertEqual(by_id["storage.event_store"]["state"], "fail")

        # Desktop probe exceptions must report a failed check row instead of crashing doctor.
        with mock.patch.object(rt_mod, "HostDesktopBackend", side_effect=RuntimeError("probe boom")):
            d_report = run_crossos_doctor(self.state_dir, self.runtime_dir)
        self.assertFalse(d_report["ok"])
        d_by_id = {c["id"]: c for c in d_report["checks"]}
        self.assertEqual(d_by_id["host.desktop"]["state"], "fail")
        self.assertIn("RuntimeError", d_by_id["host.desktop"]["detail"])

    def test_linux_engine_scope_preserved_and_crossos_starter_env_stripped(self) -> None:
        from recursion_core.control_transport.handlers import Connection
        from recursion_core.control_transport.peercred import PeerCred

        seen_env: dict[str, str] = {}

        def fake_launcher(params: dict) -> dict:
            seen_env.update(params.get("env") or {})
            return {"cgroup": "", "pid": 424242}

        starter = rt_mod._CrossOSStarter(routes={"demo": {"starter": fake_launcher}})
        starter({
            "run_id": "r1",
            "engine": "demo",
            "env": {
                "SAFE_KEY": "ok",
                "RECURSION_LOCAL_ENDPOINT": "/secret/endpoint",
                "RECURSION_CONTROL_SOCKET": "/secret/sock",
                "RECURSION_MCP_HOST_TOOLS": "1",
            },
        })
        self.assertEqual(seen_env, {"SAFE_KEY": "ok"})
        self.assertIn(424242, starter.active_pids())

        # On macOS (AF_UNIX LOCAL_PEERPID), cross-OS admit predicate refuses tracked direct engine child PIDs.
        with mock.patch.object(rt_mod.sys, "platform", "darwin"):
            admit_non_linux = rt_mod._make_admit_predicate(starter)
            uid = os.geteuid() if hasattr(os, "geteuid") else 0
            self.assertFalse(admit_non_linux(PeerCred(pid=424242, uid=uid, gid=None)))
            self.assertTrue(admit_non_linux(PeerCred(pid=999999, uid=uid, gid=None)))
            self.assertFalse(admit_non_linux(PeerCred(pid=999999, uid=uid + 1, gid=None)))
            starter.release_pid(424242)
            self.assertTrue(admit_non_linux(PeerCred(pid=424242, uid=uid, gid=None)))

        # On Linux, admit_peer and DaemonControl.handle MUST always run (never bypassed for loopback_auth).
        fake_control = mock.Mock()
        fake_control.handle.return_value = {"ok": False, "error": {"code": "scope_refused"}}
        with mock.patch.object(rt_mod.sys, "platform", "linux"):
            self.assertIs(rt_mod._make_admit_predicate(starter), rt_mod.admit_peer)
            self.assertFalse(rt_mod.admit_peer(PeerCred(pid=None, uid=1000, gid=1000)))
            handler = rt_mod._make_control_handler(fake_control, "loopback_auth")
            conn = Connection(conn_id=1, peer=PeerCred(pid=None, uid=1000, gid=1000))
            ans = handler({"op": "control", "method": "run.list", "params": {}}, conn)
            self.assertEqual(ans["error"]["code"], "scope_refused")
            fake_control.handle.assert_called_once()
            fake_control._answer.assert_not_called()

    def test_local_device_door_posix_publish_and_stale_inode_safety(self) -> None:
        door = rt_mod._LocalDeviceDoor(Path(self.runtime_dir))
        written: list[tuple[str, str, bytes]] = []

        def fake_write(directory: str, leaf: str, payload: bytes) -> tuple[int, int]:
            written.append((directory, leaf, payload))
            return (11, 222)

        unlinked: list[tuple[str, int]] = []
        closed_fds: list[int] = []
        with (
            mock.patch.object(rt_mod.os, "geteuid", return_value=1000, create=True),
            mock.patch.object(rt_mod, "posix_write_endpoint", side_effect=fake_write),
            mock.patch.object(rt_mod, "posix_open_verified_dir", return_value=77),
            mock.patch.object(rt_mod.os, "lstat", return_value=mock.Mock(st_dev=11, st_ino=999)),
            mock.patch.object(rt_mod.os, "unlink", side_effect=lambda p, dir_fd=None: unlinked.append((p, dir_fd))),
            mock.patch.object(rt_mod.os, "close", side_effect=lambda fd: closed_fds.append(fd)),
        ):
            door.publish()
            self.assertEqual(len(written), 1)
            self.assertEqual(written[0][1], rt_mod.DEVICE_TOKEN_FILE)
            self.assertEqual(written[0][2], door.token.encode("ascii") + b"\n")
            # Different inode (newer daemon's marker): close() MUST NOT unlink it.
            door.close()
            self.assertEqual(unlinked, [])
            self.assertEqual(closed_fds, [77])

        # Matching inode: close() unlinks its own marker cleanly via dir_fd.
        door._published = (11, 222)
        with (
            mock.patch.object(rt_mod, "posix_open_verified_dir", return_value=88),
            mock.patch.object(rt_mod.os, "lstat", return_value=mock.Mock(st_dev=11, st_ino=222)),
            mock.patch.object(rt_mod.os, "unlink", side_effect=lambda p, dir_fd=None: unlinked.append((p, dir_fd))),
            mock.patch.object(rt_mod.os, "close", side_effect=lambda fd: closed_fds.append(fd)),
        ):
            door.close()
            self.assertEqual(unlinked, [(rt_mod.DEVICE_TOKEN_FILE, 88)])
            self.assertEqual(closed_fds, [77, 88])

    def test_posix_process_group_verification_and_killpg_escalation(self) -> None:
        from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
        from recursion_core.daemon import _crossos_killtree as kt_mod

        with (
            mock.patch.object(kt_mod.os, "getpgid", side_effect=lambda p: 900 if p == 900 else 100, create=True),
            mock.patch.object(kt_mod.os, "getpgrp", return_value=100, create=True),
            mock.patch.object(kt_mod.os, "killpg", return_value=None, create=True),
        ):
            self.assertEqual(kt_mod.verify_posix_process_group(mock.Mock(pid=900, returncode=None)), 900)
            for bad in (mock.Mock(pid=900, returncode=0), mock.Mock(pid=901, returncode=None), mock.Mock(pid=100, returncode=None)):
                with self.assertRaises(RuntimeError):
                    kt_mod.verify_posix_process_group(bad)

        events: list[tuple] = []
        state = {"leader_zombie": True, "descendant_alive": True}
        sigkill, sigterm = getattr(kt_mod.signal, "SIGKILL", 9), kt_mod.signal.SIGTERM

        def fake_killpg(pgid: int, sig: int) -> None:
            events.append(("killpg", pgid, sig))
            if sig == 0:
                if not state["descendant_alive"]:
                    raise ProcessLookupError()
                return
            if sig == sigkill:
                state["descendant_alive"] = False

        class _FakeProc:
            def __init__(self, *, pid: int = 900, rc: int | None = None) -> None:
                self.pid, self.returncode = pid, rc

            def poll(self) -> int:
                events.append(("poll_reap", self.pid))
                self.returncode = 0
                return 0

        # 1. With waitid(WNOWAIT): SIGKILL fires on pinned zombie BEFORE reap, then killpg(0) -> EMPTY.
        kt = kt_mod.CrossOSKillTree()
        kt.register(kt_mod.TrackedRun(run_id="r1", cgroup="cg1", process=_FakeProc(pid=900), pgid=900))
        with (
            mock.patch.object(kt_mod.os, "killpg", side_effect=fake_killpg, create=True),
            mock.patch.object(kt_mod, "_posix_leader_exited_nowait", side_effect=lambda _p: state["leader_zombie"]),
            mock.patch.object(kt_mod.signal, "SIGKILL", sigkill, create=True),
        ):
            kt.request_stop("cg1")
            self.assertEqual(kt.confirm("cg1", 0.5), EMPTY)
        self.assertEqual(events, [
            ("killpg", 900, sigterm), ("killpg", 900, sigkill), ("poll_reap", 900), ("killpg", 900, 0),
        ])

        # 2. macOS Python 3.12 (no os.waitid): confirm escalates SIGKILL BEFORE reaping, then EMPTY!
        events.clear()
        state["descendant_alive"] = True
        kt_m12 = kt_mod.CrossOSKillTree()
        kt_m12.register(kt_mod.TrackedRun(run_id="rm12", cgroup="cgm12", process=_FakeProc(pid=904), pgid=904))
        with (
            mock.patch.object(kt_mod.os, "killpg", side_effect=fake_killpg, create=True),
            mock.patch.object(kt_mod, "_posix_leader_exited_nowait", return_value=kt_mod._WAITID_UNAVAILABLE),
            mock.patch.object(kt_mod.signal, "SIGKILL", sigkill, create=True),
        ):
            kt_m12.request_stop("cgm12")
            self.assertEqual(kt_m12.confirm("cgm12", 0.2), EMPTY)
        self.assertEqual(events, [
            ("killpg", 904, sigterm), ("killpg", 904, sigkill), ("poll_reap", 904), ("killpg", 904, 0),
        ])

        # 3. prune_exited: WNOWAIT POSIX + Win32 Job finalized; macOS 3.12 without waitid stays pinned for stop!
        released: list[int] = []
        kt_p = kt_mod.CrossOSKillTree()
        p_m12 = _FakeProc(pid=906)
        kt_p.register(kt_mod.TrackedRun(run_id="p1", cgroup="cp1", process=_FakeProc(pid=905), pgid=905, on_exit=lambda: released.append(905)))
        kt_p.register(kt_mod.TrackedRun(run_id="p2", cgroup="cp2", process=p_m12, pgid=906, on_exit=lambda: released.append(906)))
        kt_p.register(kt_mod.TrackedRun(run_id="w1", cgroup="cw1", process=_FakeProc(pid=907), job_handle=777, on_exit=lambda: released.append(907)))
        state["descendant_alive"] = True
        with (
            mock.patch.object(kt_mod.os, "killpg", side_effect=fake_killpg, create=True),
            mock.patch.object(kt_mod, "_posix_leader_exited_nowait", side_effect=lambda p: True if p.pid == 905 else kt_mod._WAITID_UNAVAILABLE),
            mock.patch.object(kt_mod, "_win32_job_active_processes", return_value=0),
            mock.patch.object(kt_mod, "close_win32_job") as close_mock,
            mock.patch.object(kt_mod.signal, "SIGKILL", sigkill, create=True),
        ):
            self.assertEqual(kt_p.prune_exited(), 2)  # p1 + w1 pruned; p2 stays pinned!
            self.assertIsNone(p_m12.returncode)
            state["descendant_alive"] = True
            kt_p.request_stop("cp2")
            self.assertEqual(kt_p.confirm("cp2", 0.2), EMPTY)
        self.assertEqual(released, [905, 907, 906])
        close_mock.assert_called_once_with(777)

        # 4. EPERM on SIGKILL leaves escalated=False, leader unreaped, and confirm POPULATED.
        kt_ep = kt_mod.CrossOSKillTree()
        p_ep = _FakeProc(pid=909)
        ep_entry = kt_mod.TrackedRun(run_id="ep", cgroup="cgep", process=p_ep, pgid=909)
        kt_ep.register(ep_entry)
        with (
            mock.patch.object(kt_mod.os, "killpg", side_effect=PermissionError("eperm"), create=True),
            mock.patch.object(kt_mod, "darwin_pgroup_has_no_live_members", return_value=False),
            mock.patch.object(kt_mod, "linux_pgroup_has_live_members", return_value=None),
            mock.patch.object(kt_mod, "_posix_leader_exited_nowait", return_value=True),
            mock.patch.object(kt_mod.signal, "SIGKILL", sigkill, create=True),
        ):
            self.assertEqual(kt_ep.confirm("cgep", 0.05), POPULATED)
        self.assertFalse(ep_entry.escalated)
        self.assertFalse(ep_entry.leader_reaped)
        self.assertIsNone(p_ep.returncode)

        # 5. timeout_s=0 keeps leader unreaped; external reap refuses with 0 signals; post-reap read-only recovery.
        kt_live = kt_mod.CrossOSKillTree()
        p_live = _FakeProc(pid=901)
        kt_live.register(kt_mod.TrackedRun(run_id="r1b", cgroup="cg1b", process=p_live, pgid=901))
        with mock.patch.object(kt_mod, "_posix_leader_exited_nowait", return_value=False):
            self.assertEqual(kt_live.confirm("cg1b", 0.0), POPULATED)
        self.assertIsNone(p_live.returncode)

        ext_signals: list[tuple[int, int]] = []
        kt2 = kt_mod.CrossOSKillTree()
        kt2.register(kt_mod.TrackedRun(run_id="r2", cgroup="cg2", process=_FakeProc(pid=902, rc=0), pgid=902))
        with mock.patch.object(kt_mod.os, "killpg", side_effect=lambda p, s: ext_signals.append((p, s)), create=True):
            with self.assertRaises(LookupError):
                kt2.request_stop("cg2")
            self.assertEqual(kt2.confirm("cg2", 0.2), UNKNOWN)
        self.assertEqual(ext_signals, [])

        ro_signals: list[tuple[int, int]] = []
        kt_ro = kt_mod.CrossOSKillTree()
        kt_ro.register(kt_mod.TrackedRun(run_id="ro", cgroup="cgro", process=_FakeProc(pid=908, rc=0), pgid=908, leader_reaped=True))
        def ro_killpg(pgid: int, sig: int) -> None:
            ro_signals.append((pgid, sig))
            raise ProcessLookupError()
        with mock.patch.object(kt_mod.os, "killpg", side_effect=ro_killpg, create=True):
            kt_ro.request_stop("cgro")
            self.assertEqual(kt_ro.confirm("cgro", 0.2), EMPTY)
        self.assertTrue(all(sig == 0 for _p, sig in ro_signals))

    def test_simulated_windows_doctor_and_runtime_fail_closed(self) -> None:
        with (
            mock.patch.object(rt_mod, "is_native_win32", return_value=False),
            mock.patch.object(store_mod, "is_native_win32", return_value=False),
            mock.patch.object(ep_mod, "is_native_win32", return_value=False),
            mock.patch.object(ep_mod, "has_unix_transport", return_value=False),
            mock.patch.object(events_db, "fcntl", None),
            mock.patch.object(rt_mod.sys, "platform", "win32"),
            mock.patch.object(rt_mod.os, "name", "nt"),
        ):
            doc = run_crossos_doctor(self.state_dir, self.runtime_dir)
            by_id = {c["id"]: c for c in doc["checks"]}
            self.assertEqual(by_id["platform.host"]["state"], "warn")
            self.assertEqual(by_id["host.persistence"]["state"], "warn")
            self.assertEqual(by_id["transport.local_control"]["state"], "warn")
            self.assertEqual(by_id["storage.event_store"]["state"], "warn")

            with self.assertRaises(StoreError) as store_ctx:
                open_crossos_event_store(self.state_dir)
            self.assertIn("unsupported_platform", str(store_ctx.exception))


if __name__ == "__main__":
    unittest.main()
