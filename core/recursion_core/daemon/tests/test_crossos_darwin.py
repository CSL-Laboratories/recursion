"""Tests for Darwin XNU libSystem process inspection and asynchronous pending-stop settlement."""

from __future__ import annotations

import contextlib
import ctypes
import errno
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from recursion_core.daemon import _crossos_darwin as darwin_mod
from recursion_core.daemon import _crossos_killtree as kt_mod
from recursion_core.daemon import _crossos_linux as linux_mod
from recursion_core.daemon import _crossos_proc as proc_mod
from recursion_core.daemon import _crossos_registry as reg_mod
from recursion_core.daemon import _local_endpoint as ep_mod
from recursion_core.daemon.crossos_runtime import compose_local_runtime, spawn_isolated_process
from recursion_core.events import db as events_db
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.workspace import hooks as workspace_hooks

_NATIVE_WIN32 = ep_mod.is_native_win32()
_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and events_db.fcntl is not None
_HAS_REAL_OS_LOCK = _NATIVE_WIN32 or _POSIX_HOST
_LOCK_SKIP_REASON = "requires native Win32 or POSIX OS lock backend"


def _wait_until(pred, *, timeout_s: float = 5.0, step_s: float = 0.02):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        val = pred()
        if val:
            return val
        time.sleep(step_s)
    return pred()


class TestDarwinXNUProcessInspection(unittest.TestCase):
    def test_xnu_struct_sizes_and_field_offsets(self) -> None:
        self.assertEqual(ctypes.sizeof(darwin_mod._DarwinProcBsdInfo), 136)
        self.assertEqual(darwin_mod._DarwinProcBsdInfo.pbi_status.offset, 4)
        self.assertEqual(darwin_mod._DarwinProcBsdInfo.pbi_pid.offset, 12)
        self.assertEqual(darwin_mod._DarwinProcBsdInfo.pbi_pgid.offset, 100)
        self.assertEqual(darwin_mod._DarwinProcBsdInfo.pbi_start_tvsec.offset, 120)
        self.assertEqual(darwin_mod._DarwinProcBsdInfo.pbi_start_tvusec.offset, 128)
        self.assertEqual(ctypes.sizeof(darwin_mod._DarwinSigInfo), 128)
        self.assertEqual(darwin_mod._DarwinSigInfo.si_pid.offset, 12)

    def test_darwin_waitid_live_zombie_echild_eintr_and_fallback(self) -> None:
        class _FakeLib:
            def __init__(self, script: list[tuple[int, int, int, int]]) -> None:
                self.script = list(script)
                self.calls = 0

            def waitid(self, _idtype: int, _pid: int, infop: ctypes.c_void_p, _opts: int) -> int:
                rc, si_pid, si_code, err = self.script[self.calls]
                self.calls += 1
                if rc == 0:
                    si = ctypes.cast(infop, ctypes.POINTER(darwin_mod._DarwinSigInfo)).contents
                    si.si_pid = si_pid
                    si.si_code = si_code
                else:
                    ctypes.set_errno(err)
                return rc

        # 1. Exited/killed zombies (si_code 1/2/3) -> True
        for cld_code in (1, 2, 3):
            with mock.patch.object(darwin_mod, "_darwin_lib", return_value=_FakeLib([(0, 4242, cld_code, 0)])):
                self.assertIs(darwin_mod.darwin_waitid_exited_nowait(4242), True)
        # 2. Stopped/trapped child (golang/go#19314: si_pid == pid with CLD_STOPPED=5 / CLD_TRAPPED=4) -> False!
        for stop_code in (4, 5, 6):
            with mock.patch.object(darwin_mod, "_darwin_lib", return_value=_FakeLib([(0, 4242, stop_code, 0)])):
                self.assertIs(darwin_mod.darwin_waitid_exited_nowait(4242), False)
        # 3. Ambiguous si_code == 0 confirms against proc_pidinfo SZOMB
        bsd_live = darwin_mod._DarwinProcBsdInfo(pbi_status=2, pbi_pid=4242)
        bsd_z = darwin_mod._DarwinProcBsdInfo(pbi_status=darwin_mod._SZOMB, pbi_pid=4242)
        with (
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=_FakeLib([(0, 4242, 0, 0)])),
            mock.patch.object(darwin_mod, "darwin_proc_bsdinfo", return_value=bsd_live),
        ):
            self.assertIs(darwin_mod.darwin_waitid_exited_nowait(4242), False)
        with (
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=_FakeLib([(0, 4242, 0, 0)])),
            mock.patch.object(darwin_mod, "darwin_proc_bsdinfo", return_value=bsd_z),
        ):
            self.assertIs(darwin_mod.darwin_waitid_exited_nowait(4242), True)
        # 4. Live child (si_pid == 0) -> False
        with mock.patch.object(darwin_mod, "_darwin_lib", return_value=_FakeLib([(0, 0, 0, 0)])):
            self.assertIs(darwin_mod.darwin_waitid_exited_nowait(4242), False)
        # 5. ECHILD -> "echild"
        with mock.patch.object(darwin_mod, "_darwin_lib", return_value=_FakeLib([(-1, 0, 0, errno.ECHILD)])):
            self.assertEqual(darwin_mod.darwin_waitid_exited_nowait(4242), darwin_mod._WAITID_ECHILD)
        # 6. EINTR retries then succeeds
        lib_eintr = _FakeLib([(-1, 0, 0, errno.EINTR), (0, 4242, 1, 0)])
        with mock.patch.object(darwin_mod, "_darwin_lib", return_value=lib_eintr):
            self.assertIs(darwin_mod.darwin_waitid_exited_nowait(4242), True)
        self.assertEqual(lib_eintr.calls, 2)
        # 7. Unexpected waitid errno falls back to proc_pidinfo SZOMB check
        with (
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=_FakeLib([(-1, 0, 0, errno.EINVAL)])),
            mock.patch.object(darwin_mod, "darwin_proc_bsdinfo", return_value=bsd_z),
        ):
            self.assertIs(darwin_mod.darwin_waitid_exited_nowait(4242), True)

    def test_darwin_proc_pidinfo_live_zombie_and_descendant_verification(self) -> None:
        table = {
            500: darwin_mod._DarwinProcBsdInfo(
                pbi_status=2, pbi_pid=500, pbi_pgid=500, pbi_start_tvsec=1700000010, pbi_start_tvusec=42,
            ),
            501: darwin_mod._DarwinProcBsdInfo(
                pbi_status=darwin_mod._SZOMB, pbi_pid=501, pbi_pgid=501, pbi_start_tvsec=1700000020, pbi_start_tvusec=7,
            ),
            502: darwin_mod._DarwinProcBsdInfo(
                pbi_status=2, pbi_pid=502, pbi_pgid=500, pbi_start_tvsec=1700000011, pbi_start_tvusec=0,
            ),
        }

        class _FakeLib:
            def proc_pidinfo(self, pid: int, flavor: int, arg: int, bufp: ctypes.c_void_p, size: int) -> int:
                assert flavor == darwin_mod._PROC_PIDTBSDINFO and size == 136
                assert arg == darwin_mod._PROC_PIDTBSDINFO_FINDZOMB  # XNU requires arg != 0 to find zombies!
                row = table.get(pid)
                if row is None:
                    return 0
                ctypes.memmove(bufp, ctypes.byref(row), 136)
                return 136

            def proc_listpids(self, kind: int, pgid: int, bufp: ctypes.c_void_p, size: int) -> int:
                assert kind == darwin_mod._PROC_PGRP_ONLY
                pids = [p for p, r in table.items() if int(r.pbi_pgid) == pgid]
                arr = (ctypes.c_int32 * len(pids))(*pids)
                nbytes = min(size, ctypes.sizeof(arr))
                ctypes.memmove(bufp, ctypes.byref(arr), nbytes)
                return nbytes

        with (
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=_FakeLib()),
            mock.patch.object(darwin_mod.sys, "platform", "darwin"),
            mock.patch.object(darwin_mod.subprocess, "run") as run_mock,
        ):
            self.assertEqual(darwin_mod.darwin_read_create_time(500, zombie=False), "darwin:1700000010.000042")
            self.assertIsNone(darwin_mod.darwin_read_create_time(500, zombie=True))
            self.assertIsNone(darwin_mod.darwin_read_create_time(501, zombie=False))
            self.assertEqual(darwin_mod.darwin_read_create_time(501, zombie=True), "darwin:1700000020.000007")
            self.assertIsNone(darwin_mod.darwin_read_create_time(9999, zombie=False))
            # Descendant 502 (live, started after 500) verifies pgid 500; zombie-only pgid 501 returns False.
            self.assertTrue(darwin_mod.darwin_pgroup_has_verified_descendant(500, "darwin:1700000010.000042"))
            self.assertFalse(darwin_mod.darwin_pgroup_has_verified_descendant(500, "darwin:1700000099.000000"))
            self.assertFalse(darwin_mod.darwin_pgroup_has_verified_descendant(501, "darwin:1700000020.000007"))
            run_mock.assert_not_called()

    def test_darwin_ps_fallback_uses_two_separate_o_flags(self) -> None:
        live_out = mock.Mock(returncode=0, stdout="S+  Sat Dec 19 10:00:00 2026\n")
        zomb_out = mock.Mock(returncode=0, stdout="Z   Sat Dec 19 10:00:00 2026\n")
        with (
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=None),
            mock.patch.object(darwin_mod.subprocess, "run", side_effect=[live_out, zomb_out]) as run_mock,
        ):
            self.assertEqual(darwin_mod.darwin_read_create_time(42, zombie=False), "darwin:Sat Dec 19 10:00:00 2026")
            self.assertEqual(darwin_mod.darwin_read_create_time(42, zombie=True), "darwin:Sat Dec 19 10:00:00 2026")
        argv = run_mock.call_args_list[0][0][0]
        self.assertEqual(argv, ["/bin/ps", "-p", "42", "-o", "state=", "-o", "lstart="])

    def test_crossos_proc_dispatches_darwin_helpers(self) -> None:
        with (
            mock.patch.object(proc_mod, "is_native_win32", return_value=False),
            mock.patch.object(proc_mod.sys, "platform", "darwin"),
            mock.patch.object(proc_mod, "darwin_read_create_time", return_value="darwin:1.000002") as rct,
            mock.patch.object(proc_mod, "darwin_waitid_exited_nowait", return_value=True) as wid,
            mock.patch.object(proc_mod.os, "waitid", None, create=True),
        ):
            self.assertEqual(proc_mod.read_process_create_time(77), "darwin:1.000002")
            self.assertEqual(proc_mod.read_process_zombie_create_time(77), "darwin:1.000002")
            self.assertIs(proc_mod.posix_leader_exited_nowait(mock.Mock(pid=77)), True)
        self.assertEqual(rct.call_count, 2)
        wid.assert_called_once_with(77)

    def test_darwin_killpg_eperm_zombie_only_vs_live_and_foreign_uid(self) -> None:
        from recursion_core.control.registry import EMPTY

        table: dict[int, darwin_mod._DarwinProcBsdInfo] = {}

        class _FakeLib:
            def proc_pidinfo(self, pid: int, flavor: int, arg: int, bufp: ctypes.c_void_p, size: int) -> int:
                assert flavor == darwin_mod._PROC_PIDTBSDINFO and arg == 1 and size == 136
                row = table.get(pid)
                if row is None:
                    return 0
                ctypes.memmove(bufp, ctypes.byref(row), 136)
                return 136

            def proc_listpids(self, kind: int, pgid: int, bufp: ctypes.c_void_p, size: int) -> int:
                assert kind == darwin_mod._PROC_PGRP_ONLY
                pids = [p for p, r in table.items() if int(r.pbi_pgid) == pgid]
                arr = (ctypes.c_int32 * len(pids))(*pids)
                nbytes = min(size, ctypes.sizeof(arr))
                ctypes.memmove(bufp, ctypes.byref(arr), nbytes)
                return nbytes

        with (
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=_FakeLib()),
            mock.patch.object(darwin_mod.sys, "platform", "darwin"),
            mock.patch.object(kt_mod.sys, "platform", "darwin"),
            mock.patch.object(kt_mod.os, "geteuid", return_value=501, create=True),
            mock.patch.object(kt_mod.os, "killpg", side_effect=PermissionError(errno.EPERM, "eperm"), create=True),
        ):
            # 1. Zombie-only same-UID pgroup -> EPERM treated as delivered (True)!
            table.clear()
            table[600] = darwin_mod._DarwinProcBsdInfo(pbi_status=darwin_mod._SZOMB, pbi_pid=600, pbi_uid=501, pbi_pgid=600)
            self.assertTrue(darwin_mod.darwin_pgroup_has_no_live_members(600, expected_uid=501))
            self.assertTrue(kt_mod._posix_killpg(600, 9))

            # 2. Live non-zombie member remains -> fail closed (False)!
            table[601] = darwin_mod._DarwinProcBsdInfo(pbi_status=2, pbi_pid=601, pbi_uid=501, pbi_pgid=600)
            self.assertFalse(darwin_mod.darwin_pgroup_has_no_live_members(600, expected_uid=501))
            self.assertFalse(kt_mod._posix_killpg(600, 9))

            # 3. Foreign-UID member -> fail closed (False)!
            table.clear()
            table[602] = darwin_mod._DarwinProcBsdInfo(pbi_status=darwin_mod._SZOMB, pbi_pid=602, pbi_uid=0, pbi_pgid=602)
            self.assertFalse(darwin_mod.darwin_pgroup_has_no_live_members(602, expected_uid=501))
            self.assertFalse(kt_mod._posix_killpg(602, 9))

            # 4. Empty proc_listpids (ret == 0) on EPERM -> fail closed (False, protects SIP/sandbox & fake PIDs)!
            table.clear()
            self.assertFalse(darwin_mod.darwin_pgroup_has_no_live_members(603, expected_uid=501))
            self.assertFalse(kt_mod._posix_killpg(603, 9))

            # 5. _posix_pgroup_alive on Darwin returns False for zombie-only group (both killpg==0 and EPERM)!
            table[604] = darwin_mod._DarwinProcBsdInfo(pbi_status=darwin_mod._SZOMB, pbi_pid=604, pbi_uid=501, pbi_pgid=604)
            self.assertIs(kt_mod._posix_pgroup_alive(604), False)
            with mock.patch.object(kt_mod.os, "killpg", return_value=None, create=True):
                self.assertIs(kt_mod._posix_pgroup_alive(604), False)

        # 6. End-to-end mocked macOS _confirm_posix + _try_prune_posix when killpg(SIGKILL) raises EPERM on zombie-only!
        for mode in ("confirm", "prune"):
            state = {"reaped": False}

            class _FakeProc:
                pid = 700
                returncode: int | None = None

                def poll(self):
                    state["reaped"] = True
                    self.returncode = 0
                    return 0

            def fake_killpg(pgid: int, sig: int) -> None:
                if state["reaped"]:
                    raise ProcessLookupError()
                raise PermissionError(errno.EPERM, "darwin zombie-only eperm")

            kt = kt_mod.CrossOSKillTree()
            entry = kt_mod.TrackedRun(run_id=f"r-{mode}", cgroup=f"cg-{mode}", process=_FakeProc(), pgid=700)
            kt.register(entry)
            with (
                mock.patch.object(kt_mod.sys, "platform", "darwin"),
                mock.patch.object(kt_mod.os, "geteuid", return_value=501, create=True),
                mock.patch.object(kt_mod.os, "killpg", side_effect=fake_killpg, create=True),
                mock.patch.object(kt_mod, "darwin_pgroup_has_no_live_members", return_value=True),
                mock.patch.object(kt_mod, "_posix_leader_exited_nowait", return_value=True),
            ):
                if mode == "confirm":
                    entry.stop_requested = True
                    self.assertEqual(kt.confirm(f"cg-{mode}", 0.5), EMPTY)
                else:
                    self.assertTrue(kt._try_prune_posix(entry))
                self.assertTrue(entry.confirmed_empty)
                self.assertTrue(state["reaped"])

    def test_posix_pgroup_alive_distinguishes_zombie_only_from_live_and_unreadable_proc(self) -> None:
        mounts_ok = b"proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
        mounts_hide = b"proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=2 0 0\n"
        mounts_subset = b"proc /proc proc rw,relatime,subset=pid 0 0\n"
        mounts_non_proc = b"tmpfs /proc tmpfs rw 0 0\n"
        self_stat = b"100 (python) S 1 100 100 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 50 0 0\n"
        # Include spaces + nested parens in comm to verify rfind(b")") parsing!
        z_stat = b"400 (a (b) c) Z 1 400 400 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 60 0 0\n"
        live_stat = b"401 (worker) S 1 400 400 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 61 0 0\n"

        def _make_proc(files: dict[str, bytes | Exception], *, mounts: bytes = mounts_ok):
            class _Entry:
                def __init__(self, name: str) -> None:
                    self.name = name

            class _ScanCtx:
                def __enter__(self):
                    return [_Entry(k) for k in files if k != "self"]

                def __exit__(self, *_a):
                    return False

            def _fake_open(path: str, mode: str = "r", *args, **kwargs):
                import io
                if path == "/proc/self/mounts":
                    return io.BytesIO(mounts)
                key = path.removeprefix("/proc/").removesuffix("/stat")
                if key not in files:
                    raise FileNotFoundError(path)
                val = files[key]
                if isinstance(val, Exception):
                    raise val
                return io.BytesIO(val)

            return _ScanCtx, _fake_open

        with (
            mock.patch.object(linux_mod.sys, "platform", "linux"),
            mock.patch.object(kt_mod.sys, "platform", "linux"),
            mock.patch.object(kt_mod.os, "killpg", return_value=None, create=True),
        ):
            # 1. Linux zombie-only pgroup -> False even when os.killpg(400, 0) succeeds!
            sc, fo = _make_proc({"self": self_stat, "400": z_stat})
            with mock.patch.object(linux_mod.os, "scandir", return_value=sc()), mock.patch("builtins.open", side_effect=fo):
                self.assertIs(linux_mod.linux_pgroup_has_live_members(400), False)
                self.assertIs(kt_mod._posix_pgroup_alive(400), False)

            # 2. Linux live non-zombie member in pgroup -> True!
            sc2, fo2 = _make_proc({"self": self_stat, "400": z_stat, "401": live_stat})
            with mock.patch.object(linux_mod.os, "scandir", return_value=sc2()), mock.patch("builtins.open", side_effect=fo2):
                self.assertIs(linux_mod.linux_pgroup_has_live_members(400), True)
                self.assertIs(kt_mod._posix_pgroup_alive(400), True)

            # 3. Linux /proc unavailable -> None -> _posix_pgroup_alive fails closed as True!
            with mock.patch("builtins.open", side_effect=OSError("no proc")):
                self.assertIsNone(linux_mod.linux_pgroup_has_live_members(400))
                self.assertIs(kt_mod._posix_pgroup_alive(400), True)

            # 4. Linux /proc mounted with hidepid=2, subset=pid, or non-proc fstype -> None -> fail closed True!
            for hidden in (mounts_hide, mounts_subset, mounts_non_proc):
                sc4, fo4 = _make_proc({"self": self_stat, "400": z_stat}, mounts=hidden)
                with mock.patch.object(linux_mod.os, "scandir", return_value=sc4()), mock.patch("builtins.open", side_effect=fo4):
                    self.assertIsNone(linux_mod.linux_pgroup_has_live_members(400))
                    self.assertIs(kt_mod._posix_pgroup_alive(400), True)

            # 5. PermissionError or unparseable /proc/<pid>/stat -> None -> fail closed True!
            sc5, fo5 = _make_proc({"self": self_stat, "400": z_stat, "402": PermissionError("eacces")})
            with mock.patch.object(linux_mod.os, "scandir", return_value=sc5()), mock.patch("builtins.open", side_effect=fo5):
                self.assertIsNone(linux_mod.linux_pgroup_has_live_members(400))
                self.assertIs(kt_mod._posix_pgroup_alive(400), True)
            sc6, fo6 = _make_proc({"self": self_stat, "400": z_stat, "403": b"corrupt"})
            with mock.patch.object(linux_mod.os, "scandir", return_value=sc6()), mock.patch("builtins.open", side_effect=fo6):
                self.assertIsNone(linux_mod.linux_pgroup_has_live_members(400))
                self.assertIs(kt_mod._posix_pgroup_alive(400), True)

            # 6. Zero entries in /proc while killpg(0) still succeeds -> None -> fail closed True!
            sc7, fo7 = _make_proc({"self": self_stat})
            with mock.patch.object(linux_mod.os, "scandir", return_value=sc7()), mock.patch("builtins.open", side_effect=fo7):
                self.assertIsNone(linux_mod.linux_pgroup_has_live_members(400))
                self.assertIs(kt_mod._posix_pgroup_alive(400), True)


class TestAsyncPendingStopConfirmation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rec-pstop-")
        self.state_dir = os.path.join(self._tmp.name, "state")
        self.runtime_dir = os.path.join(self._tmp.name, "runtime")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_pending_stop_confirm_timeout_zero_settles_async_and_captures_flight_diff(self) -> None:
        ws_root = Path(self._tmp.name) / "ws_root"
        ws_dir = ws_root / "proj_stop"
        ws_dir.mkdir(parents=True)
        (ws_dir / "base.txt").write_text("before\n", encoding="utf-8")
        ready_flag = os.path.join(self._tmp.name, "child_ready.flag")
        spawned: list[subprocess.Popen] = []

        # On POSIX: traps SIGTERM (zero mocks!), writes file, sleeps 0.12s, exits 0.
        # On Windows: writes file, waits 0.15s, exits 0 (initial terminate_win32_job deferred once so confirm(0) returns pending).
        child_script = "\n".join([
            "import pathlib, signal, sys, time",
            "ws, ready = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])",
            "got = {'sig': False}",
            "if hasattr(signal, 'SIGTERM'):",
            "    signal.signal(signal.SIGTERM, lambda *_: got.__setitem__('sig', True))",
            "ready.write_text('ok', encoding='ascii')",
            "if sys.platform == 'win32':",
            "    (ws / 'stopped_out.txt').write_text('win_stopped\\n', encoding='utf-8')",
            "    time.sleep(0.18)",
            "else:",
            "    dl = time.monotonic() + 10.0",
            "    while not got['sig'] and time.monotonic() < dl:",
            "        time.sleep(0.01)",
            "    (ws / 'stopped_out.txt').write_text('posix_stopped\\n', encoding='utf-8')",
            "    time.sleep(0.12)",
        ])

        def launch_graceful(params: dict) -> dict:
            ws = params["workspace_dir"]
            iso = spawn_isolated_process(
                [sys.executable, "-c", child_script, ws, ready_flag],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            spawned.append(iso.process)
            return {"isolated": iso}

        routes = {"graceful": {"starter": launch_graceful}}
        observer_calls: list[tuple[str, dict]] = []
        try:
            with compose_local_runtime(
                self.state_dir, self.runtime_dir, routes=routes,
                workspace_roots=(ws_root,), confirm_timeout_s=0.0,
            ) as rt:
                rt.control.starter.add_result_observer(lambda rid, res: observer_calls.append((rid, dict(res))))
                api = rt.checked_api()
                started = api.call("run.start", {
                    "tenant": "t1", "engine": "graceful", "prompt": "stop-async", "workspace_dir": str(ws_dir),
                })
                self.assertEqual(started["code"], "started", started)
                run_id = started["run"]["run_id"]
                self.assertTrue(_wait_until(lambda: os.path.exists(ready_flag), timeout_s=5.0))

                # Initial run.stop with confirm_timeout_s=0.0 MUST return pending while process is still alive!
                if _NATIVE_WIN32:
                    with mock.patch.object(kt_mod, "terminate_win32_job", return_value=None):
                        stop_res = api.call("run.stop", {"run_id": run_id})
                else:
                    stop_res = api.call("run.stop", {"run_id": run_id})
                self.assertEqual(stop_res["code"], "pending", stop_res)

                # Once the subprocess exits, async reconciliation MUST transition stop_pending -> stopped!
                def _poll_stopped() -> dict | None:
                    st = api.call("run.status", {"run_id": run_id})
                    if st.get("code") == "ok" and st["run"].get("state") == "stopped":
                        return st["run"]
                    return None

                settled_run = _wait_until(_poll_stopped, timeout_s=5.0)
                self.assertIsNotNone(settled_run, "pending stop must asynchronously settle to stopped after process exits")
                self.assertEqual(settled_run["observed"]["state"], "terminated")
                self.assertTrue(settled_run["observed"]["stop_requested"])
                self.assertEqual(observer_calls, [], "settled stop must NOT fire natural-exit result observers")

                # Attached WorkspaceFlightService MUST have finalized the bundle with t1 diff adding stopped_out.txt!
                flight_svc = workspace_hooks.service_of(rt.hooks)
                bundle = _wait_until(
                    lambda: next(
                        (b for bid, (b, _r, _m, _sz) in flight_svc._flight._bundles.items()
                         if bid == run_id and any(s.tool == "workspace.diff" for s in b.steps)),
                        None,
                    ),
                    timeout_s=5.0,
                )
                self.assertIsNotNone(bundle, "flight recorder must capture terminal t1 diff on async pending-stop settle")
                diff_step = next(s for s in bundle.steps if s.tool == "workspace.diff")
                self.assertIn("/workspace/stopped_out.txt", json.loads(diff_step.output).get("changed_paths", ()))
                stop_steps = [s for s in bundle.steps if s.tool == "daemon.run.stop"]
                self.assertTrue(stop_steps, "bundle must record daemon.run.stop event")

                # Repeat run.stop MUST report stopped (repeat=True).
                rep = api.call("run.stop", {"run_id": run_id})
                self.assertEqual(rep["code"], "stopped", rep)
                self.assertTrue(rep.get("repeat"))

            # Verify durable stopped state survives daemon restart!
            with compose_local_runtime(self.state_dir, self.runtime_dir, routes=routes) as rt2:
                st2 = rt2.checked_api().call("run.status", {"run_id": run_id})
                self.assertEqual(st2["code"], "ok")
                self.assertEqual(st2["run"]["state"], "stopped")
                self.assertTrue(st2["run"]["observed"]["stop_requested"])
        finally:
            for proc in spawned:
                if proc.poll() is None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        proc.kill()
                    with contextlib.suppress(OSError):
                        proc.wait(timeout=3.0)

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_callback_pending_stop_settles_async_and_confirm_in_flight_guard(self) -> None:
        alive = {"flag": True}
        routes = {
            "cb": {"starter": lambda _p: {
                "cgroup": "local-run:cb-async-stop",
                "terminate": lambda: None,
                "is_alive": lambda: alive["flag"],
            }},
        }
        with compose_local_runtime(
            self.state_dir, self.runtime_dir, routes=routes, confirm_timeout_s=0.0,
        ) as rt:
            api = rt.checked_api()
            started = api.call("run.start", {"tenant": "t1", "engine": "cb", "prompt": "cb"})
            self.assertEqual(started["code"], "started")
            run_id = started["run"]["run_id"]
            st_stop = api.call("run.stop", {"run_id": run_id})
            self.assertEqual(st_stop["code"], "pending", st_stop)

            # While confirm_in_flight > 0, poll_pending_stop MUST back off without colliding!
            assert rt._kill_tree is not None
            entry = rt._kill_tree._runs["local-run:cb-async-stop"]
            alive["flag"] = False
            entry.confirm_in_flight = 1
            self.assertEqual(rt._kill_tree.poll_pending_stop("local-run:cb-async-stop"), (False, None))
            entry.confirm_in_flight = 0

            # Now background / status reconciliation MUST settle stop_pending -> stopped!
            def _cb_stopped() -> dict | None:
                st = api.call("run.status", {"run_id": run_id})
                return st["run"] if st.get("code") == "ok" and st["run"].get("state") == "stopped" else None

            settled = _wait_until(_cb_stopped, timeout_s=3.0)
            self.assertIsNotNone(settled)
            self.assertTrue(settled["observed"]["stop_requested"])

    def test_adopt_on_startup_marks_stop_pending_runs(self) -> None:
        fake_reg = mock.Mock()
        fake_reg.all_meta.return_value = {}
        fake_reg.list.return_value = [{
            "run_id": "r-sp", "state": "stop_pending", "cgroup": "cg-sp",
            "stop": {"requested": True, "cgroup": "cg-sp", "cgroup_marker": "cg-1"},
        }]
        fake_reg.get_meta.return_value = {
            "pid": 1234, "process_create_time": "linux:b:1", "pgid": 1234, "cgroup": "cg-sp",
            "observed": {"state": "running"}, "member_pids": [], "clean_shutdown": False, "job_name": None,
        }
        kt = kt_mod.CrossOSKillTree()
        adopted = kt_mod.TrackedRun(run_id="r-sp", cgroup="cg-sp", pgid=1234, create_time="linux:b:1", adopted_posix=True)
        with mock.patch.object(reg_mod, "adopt_persisted_process", return_value=(adopted, False)):
            count = reg_mod.CrossOSExitReconciler(fake_reg, kt, mock.Mock()).adopt_on_startup()
        self.assertEqual(count, 1)
        self.assertTrue(adopted.stop_requested)
        self.assertIsNotNone(adopted.stop_escalate_at)

    def test_pending_stop_async_escalates_live_owned_and_adopted_posix_leaders(self) -> None:
        sigkill = getattr(kt_mod.signal, "SIGKILL", 9)
        # 1. Owned live POSIX leader past stop_escalate_at receives SIGKILL!
        sent_owned: list[tuple[int, int]] = []
        kt = kt_mod.CrossOSKillTree()
        proc = mock.Mock(pid=810, returncode=None)
        proc.poll.return_value = None
        e_own = kt_mod.TrackedRun(
            run_id="r-own", cgroup="cg-own", process=proc, pgid=810,
            stop_requested=True, stop_escalate_at=time.monotonic() - 1.0,
        )
        kt.register(e_own)
        with (
            mock.patch.object(kt_mod, "_posix_leader_exited_nowait", return_value=False),
            mock.patch.object(kt_mod.os, "killpg", side_effect=lambda p, s: sent_owned.append((p, s)), create=True),
            mock.patch.object(kt_mod.signal, "SIGKILL", sigkill, create=True),
        ):
            kt.poll_pending_stop("cg-own")
        self.assertTrue(e_own.escalated)
        self.assertIn((810, sigkill), sent_owned)

        # 2. Adopted live POSIX leader past stop_escalate_at receives SIGKILL!
        sent_ad: list[tuple[int, int]] = []
        e_ad = kt_mod.TrackedRun(
            run_id="r-ad", cgroup="cg-ad", pgid=811, create_time="linux:b:1",
            adopted_posix=True, stop_requested=True, stop_escalate_at=time.monotonic() - 1.0,
        )
        kt.register(e_ad)
        with (
            mock.patch.object(kt_mod, "read_process_create_time", return_value="linux:b:1"),
            mock.patch.object(kt_mod.os, "getpgid", return_value=811, create=True),
            mock.patch.object(kt_mod.os, "killpg", side_effect=lambda p, s: sent_ad.append((p, s)), create=True),
            mock.patch.object(kt_mod.signal, "SIGKILL", sigkill, create=True),
        ):
            kt.poll_pending_stop("cg-ad")
        self.assertTrue(e_ad.escalated)
        self.assertIn((811, sigkill), sent_ad)

    @unittest.skipUnless(_POSIX_HOST, "live POSIX SIGTERM-ignoring subprocess escalation test")
    def test_live_posix_sigterm_ignoring_pending_stop_escalates_sigkill_automatically(self) -> None:
        ready_flag = os.path.join(self._tmp.name, "sigign_ready.flag")
        script = (
            "import pathlib, signal, sys, time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "pathlib.Path(sys.argv[1]).write_text('ok', encoding='ascii'); "
            "time.sleep(60)"
        )
        spawned: list[subprocess.Popen] = []
        routes = {"sigign": {"starter": lambda _p: {"isolated": (
            iso := spawn_isolated_process([sys.executable, "-c", script, ready_flag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
            spawned.append(iso.process),
        )[0]}}}
        try:
            with compose_local_runtime(
                self.state_dir, self.runtime_dir, routes=routes, confirm_timeout_s=0.0,
            ) as rt:
                api = rt.checked_api()
                started = api.call("run.start", {"tenant": "t1", "engine": "sigign", "prompt": "ign"})
                self.assertEqual(started["code"], "started", started)
                run_id = started["run"]["run_id"]
                self.assertTrue(_wait_until(lambda: os.path.exists(ready_flag), timeout_s=5.0))
                stop_res = api.call("run.stop", {"run_id": run_id})
                self.assertEqual(stop_res["code"], "pending", stop_res)

                # Without any second run.stop, background reconciliation MUST escalate SIGKILL and settle to stopped!
                def _is_stopped() -> dict | None:
                    st = api.call("run.status", {"run_id": run_id})
                    return st["run"] if st.get("code") == "ok" and st["run"].get("state") == "stopped" else None

                settled = _wait_until(_is_stopped, timeout_s=5.0)
                self.assertIsNotNone(settled, "SIGTERM-ignoring pending stop must escalate SIGKILL and settle to stopped")
                self.assertIsNotNone(spawned[0].poll())
        finally:
            for proc in spawned:
                if proc.poll() is None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        proc.kill()
                    with contextlib.suppress(OSError):
                        proc.wait(timeout=3.0)

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_loopback_auth_gui_publishes_owner_only_token_authenticates_and_unlinks(self) -> None:
        token_path: str | None = None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        plat_ctx = mock.patch.object(sys, "platform", "darwin") if sys.platform.startswith("linux") else contextlib.nullcontext()
        with plat_ctx:
            with compose_local_runtime(
                self.state_dir, self.runtime_dir, transport="loopback_auth", with_gui=True, gui_port=0,
            ) as rt:
                self.assertIsNotNone(rt.gui_address)
                token_path = rt.gui_token_path
                self.assertIsNotNone(token_path)
                assert token_path is not None and rt.gui_address is not None
                self.assertTrue(os.path.isfile(token_path))
                token = Path(token_path).read_text(encoding="ascii").strip()
                self.assertEqual(token, rt.gui_token)
                if not _NATIVE_WIN32:
                    self.assertEqual(os.lstat(token_path).st_mode & 0o077, 0)
                url = f"http://{rt.gui_address[0]}:{rt.gui_address[1]}/"
                # Unauthenticated request MUST be refused (401/403).
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(url, timeout=3.0)
                self.assertIn(ctx.exception.code, (401, 403))
                ctx.exception.close()
                # Request authenticated with token read from owner-only file MUST succeed (200)!
                req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
                with opener.open(req, timeout=3.0) as resp:
                    self.assertEqual(resp.status, 200)
        assert token_path is not None
        self.assertFalse(os.path.exists(token_path), "gui-device-token must be unlinked on close")

    def test_linux_refuses_loopback_auth_runtime_at_startup(self) -> None:
        import io
        from recursion_core.control_transport.errors import TransportRefused
        from recursion_core.daemon import crossos_runtime as rt_mod

        with mock.patch.object(sys, "platform", "linux"):
            with self.assertRaises(TransportRefused) as ctx:
                compose_local_runtime(self.state_dir, self.runtime_dir, transport="loopback_auth")
            self.assertIn("linux_requires_unix_peercred_transport", str(ctx.exception))
            self.assertFalse(os.path.exists(self.runtime_dir))

            buf = io.StringIO()
            rc = rt_mod.run_local_serve_cli(
                ["--state-dir", self.state_dir, "--runtime-dir", self.runtime_dir, "--transport", "loopback_auth", "--once"],
                stdout=buf,
            )
            self.assertEqual(rc, 1)
            doc = json.loads(buf.getvalue().strip())
            self.assertEqual(doc["code"], "control_api_unavailable")
            self.assertEqual(doc["detail"], "linux_requires_unix_peercred_transport")
            self.assertFalse(os.path.exists(self.runtime_dir))

            with self.assertRaises(TransportRefused):
                rt_mod.CrossOSDaemonRuntime(
                    state_dir=Path(self.state_dir), runtime_dir=Path(self.runtime_dir),
                    hooks=mock.Mock(), context=mock.Mock(), control=mock.Mock(), daemon=mock.Mock(),
                    server=mock.Mock(transport_kind="loopback_auth"), hostos_svc=mock.Mock(), store=None,
                )

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_sequential_shared_cgroup_reuse_cannot_redirect_stop_to_new_run(self) -> None:
        # Codex P1 (PRRT_kwDOTuH3ps7Ge34D): Run 1 & Run 2 both return cgroup='shared';
        # Run 1 exits naturally, Run 2 is live -> stopping Run 1 MUST NOT kill Run 2!
        spawned: list[subprocess.Popen] = []

        def launch_shared(params: dict) -> dict:
            script = "import sys; sys.exit(0)" if params.get("prompt") == "fast" else "import time; time.sleep(60)"
            iso = spawn_isolated_process(
                [sys.executable, "-c", script],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            spawned.append(iso.process)
            return {"cgroup": "shared", "isolated": iso}

        routes = {"shared_eng": {"starter": launch_shared}}
        try:
            with compose_local_runtime(
                self.state_dir, self.runtime_dir, routes=routes, confirm_timeout_s=2.0,
            ) as rt:
                api = rt.checked_api()
                r1_res = api.call("run.start", {"tenant": "t1", "engine": "shared_eng", "prompt": "fast"})
                self.assertEqual(r1_res["code"], "started", r1_res)
                r1_id = r1_res["run"]["run_id"]

                def _r1_ended() -> bool:
                    st = api.call("run.status", {"run_id": r1_id})
                    return st.get("code") == "ok" and st["run"].get("state") == "ended"

                self.assertTrue(_wait_until(_r1_ended, timeout_s=5.0))

                # Start Run 2 returning the same cgroup='shared' after Run 1 exited!
                r2_res = api.call("run.start", {"tenant": "t1", "engine": "shared_eng", "prompt": "slow"})
                self.assertEqual(r2_res["code"], "started", r2_res)
                r2_id = r2_res["run"]["run_id"]
                self.assertNotEqual(r2_res["run"]["cgroup"], "shared")
                self.assertIn(r2_id, r2_res["run"]["cgroup"])
                proc2 = spawned[1]
                self.assertIsNone(proc2.poll())

                # Stopping already-ended Run 1 MUST NOT terminate live Run 2!
                st1 = api.call("run.stop", {"run_id": r1_id})
                self.assertEqual(st1["code"], "stopped", st1)
                time.sleep(0.1)
                self.assertIsNone(proc2.poll(), "run.stop on ended Run 1 MUST NOT kill live Run 2")
                r2_st = api.call("run.status", {"run_id": r2_id})
                self.assertEqual(r2_st["run"]["state"], "running")

                # Stopping Run 2 terminates Run 2 cleanly.
                st2 = api.call("run.stop", {"run_id": r2_id})
                self.assertEqual(st2["code"], "stopped", st2)
                self.assertTrue(_wait_until(lambda: proc2.poll() is not None, timeout_s=3.0))

            # Across daemon restart, Run 1's historical cgroup='shared' stays reserved -> Run 3 still gets unique cgroup!
            with compose_local_runtime(
                self.state_dir, self.runtime_dir, routes=routes, confirm_timeout_s=2.0,
            ) as rt2:
                api2 = rt2.checked_api()
                r3_res = api2.call("run.start", {"tenant": "t1", "engine": "shared_eng", "prompt": "slow"})
                self.assertEqual(r3_res["code"], "started", r3_res)
                self.assertNotEqual(r3_res["run"]["cgroup"], "shared")
                self.assertEqual(api2.call("run.stop", {"run_id": r3_res["run"]["run_id"]})["code"], "stopped")
        finally:
            for proc in spawned:
                if proc.poll() is None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        proc.kill()
                    with contextlib.suppress(OSError):
                        proc.wait(timeout=3.0)

        # Direct CrossOSKillTree.register refuses cgroup reuse by a different run_id even when confirmed_empty!
        kt = kt_mod.CrossOSKillTree()
        kt.register(kt_mod.TrackedRun(run_id="r1", cgroup="shared", confirmed_empty=True))
        with self.assertRaises(ValueError):
            kt.register(kt_mod.TrackedRun(run_id="r2", cgroup="shared"))
        # Unregistering failed launch releases ownership cleanly.
        kt.unregister("shared", run_id="r1")
        kt.register(kt_mod.TrackedRun(run_id="r2", cgroup="shared"))


if __name__ == "__main__":
    unittest.main()
