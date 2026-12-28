"""Regression tests for cross-OS process, killtree, store, and daemon I/O hardening."""

from __future__ import annotations

import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.registry import EMPTY, POPULATED
from recursion_core.daemon import (
    _crossos_daemon as daemon_mod,
    _crossos_killtree as kt_mod,
    _crossos_proc as proc_mod,
    _crossos_store as store_mod,
)
from recursion_core.events import db as events_db
from recursion_core.hostos.persistence import is_native_win32


class CrossOSProcHardeningTests(unittest.TestCase):
    def test_invalid_handle_value_rejects_unsigned_64bit_snapshot_failure(self) -> None:
        from ctypes import wintypes

        unsigned_invalid = wintypes.HANDLE(-1).value
        self.assertIn(unsigned_invalid, proc_mod._INVALID_HANDLE_SENTINELS)
        self.assertEqual(proc_mod._INVALID_HANDLE_VALUE, unsigned_invalid)

        for snap_ret in (-1, unsigned_invalid, 0):
            with self.subTest(snap_ret=snap_ret):
                fake_k32 = mock.Mock()
                fake_k32.OpenProcess.return_value = 500
                fake_k32.CreateToolhelp32Snapshot.return_value = snap_ret
                fake_ct = mock.Mock()
                fake_ct.get_last_error.return_value = 5
                fake_pe = mock.Mock()
                with (
                    mock.patch.object(proc_mod, "is_native_win32", return_value=True),
                    mock.patch.object(
                        proc_mod, "_win32_apis",
                        return_value=(fake_k32, None, fake_ct, wintypes, None, None, None, fake_pe, None),
                    ),
                    mock.patch.object(proc_mod, "win32_handle_exit_code", return_value=(True, None)),
                    mock.patch.object(proc_mod, "win32_handle_creation_ticks", return_value=12345),
                ):
                    handles, all_gone = proc_mod.win32_open_verified_tree_handles([(101, "win32:12345")])
                self.assertFalse(all_gone)
                self.assertEqual(handles, [(101, 500, "win32:12345")])
                fake_k32.Process32FirstW.assert_not_called()
                for call in fake_k32.CloseHandle.call_args_list:
                    self.assertNotEqual(call.args[0], snap_ret)

    def test_open_win32_job_normalizes_owner_sid_case_and_verifies_dacl(self) -> None:
        import ctypes
        from recursion_core import win32

        job_name = "Local\\recursion-job-" + ("a" * 32)
        user_sid = "S-1-5-21-100-200-300-1001"
        cases = [
            ("lowercase_owner_clean_dacl", user_sid.lower(), f"D:P(A;;GA;;;{user_sid.lower()})", 1, 777),
            ("null_dacl_refused", user_sid, f"D:P(A;;GA;;;{user_sid})", 0, None),
            ("everyone_dacl_refused", user_sid, f"D:P(A;;GA;;;{user_sid})(A;;GR;;;S-1-1-0)", 1, None),
            ("foreign_owner_refused", "S-1-5-21-9-9-9-1002", f"D:P(A;;GA;;;{user_sid})", 1, None),
            ("callback_allow_ace_refused", user_sid, f"D:P(A;;GA;;;{user_sid})(XA;;GR;;;S-1-1-0)", 1, None),
            ("empty_dacl_refused", user_sid, "D:P", 1, None),
        ]
        for label, owner_str, dacl_sddl, dacl_ptr, expected in cases:
            with self.subTest(case=label):
                fake_k32 = mock.Mock()
                fake_k32.OpenJobObjectW.return_value = 777

                def fake_get_sec(_h, _obj, _info, owner_out, _grp, dacl_out, _sacl, sd_out):
                    owner_out._obj.value = 11
                    dacl_out._obj.value = dacl_ptr
                    sd_out._obj.value = 22
                    return 0

                fake_real = mock.Mock()
                fake_real.current_user_sid.return_value = user_sid
                fake_wapi = SimpleNamespace(
                    Api=mock.Mock(return_value=fake_real),
                    OWNER_SECURITY_INFORMATION=1,
                    DACL_SECURITY_INFORMATION=4,
                    _advapi32=SimpleNamespace(GetSecurityInfo=fake_get_sec),
                    _kernel32=SimpleNamespace(LocalFree=mock.Mock()),
                    _sid_string=mock.Mock(return_value=owner_str),
                    _sd_to_sddl=mock.Mock(return_value=dacl_sddl),
                    _expand_dacl_trustees=lambda s: s,
                )
                with (
                    mock.patch.object(proc_mod, "is_native_win32", return_value=True),
                    mock.patch.object(proc_mod, "_win32_apis", return_value=(fake_k32, None, ctypes)),
                    mock.patch.object(proc_mod, "win32_allowed_owners", return_value=frozenset({user_sid})),
                    mock.patch.object(win32, "_api", fake_wapi, create=True),
                ):
                    got = proc_mod.open_win32_job(job_name)
                self.assertEqual(got, expected)
                fake_wapi._kernel32.LocalFree.assert_called_once()
                if expected is None:
                    fake_k32.CloseHandle.assert_called_once_with(777)
                else:
                    fake_k32.CloseHandle.assert_not_called()

    def test_posix_spawn_zombie_fallback_and_killpg_cleanup(self) -> None:
        fake_proc = mock.Mock(pid=4321, returncode=None, stdin=None, stdout=None, stderr=None)
        with (
            mock.patch.object(proc_mod, "is_native_win32", return_value=False),
            mock.patch.object(proc_mod.os, "name", "posix"),
            mock.patch.object(proc_mod.subprocess, "Popen", return_value=fake_proc),
            mock.patch.object(proc_mod, "verify_posix_process_group", return_value=4321),
            mock.patch.object(proc_mod, "read_process_create_time", return_value=None),
            mock.patch.object(proc_mod, "read_process_zombie_create_time", return_value="linux:boot:99"),
        ):
            iso = proc_mod.spawn_isolated_process(["true"])
        self.assertEqual(iso.create_time, "linux:boot:99")

        killed_groups: list[tuple[int, int]] = []
        fake_proc2 = mock.Mock(pid=5432, returncode=None, stdin=None, stdout=None, stderr=None)
        with (
            mock.patch.object(proc_mod, "is_native_win32", return_value=False),
            mock.patch.object(proc_mod.os, "name", "posix"),
            mock.patch.object(proc_mod.os, "killpg", side_effect=lambda p, s: killed_groups.append((p, s)), create=True),
            mock.patch.object(proc_mod.subprocess, "Popen", return_value=fake_proc2),
            mock.patch.object(proc_mod, "verify_posix_process_group", side_effect=RuntimeError("pgid_mismatch")),
        ):
            with self.assertRaisesRegex(RuntimeError, "pgid_mismatch"):
                proc_mod.spawn_isolated_process(["true"])
        self.assertEqual(killed_groups, [(5432, getattr(signal, "SIGKILL", 9))])

    @unittest.skipUnless(is_native_win32(), "requires native Win32 Job Object ACL roundtrip")
    def test_open_win32_job_live_roundtrip(self) -> None:
        job_h, job_name = proc_mod._win32_create_named_job()
        reopened = None
        try:
            reopened = proc_mod.open_win32_job(job_name)
            self.assertIsNotNone(reopened)
        finally:
            if reopened is not None:
                proc_mod.close_win32_job(reopened)
            proc_mod.close_win32_job(job_h)


class KillTreeHardeningTests(unittest.TestCase):
    def test_confirm_retries_escalation_after_transient_oserror(self) -> None:
        calls = 0
        alive = True

        def flaky_terminate() -> None:
            nonlocal calls, alive
            calls += 1
            if calls == 2:
                raise OSError("transient_escalation_failure")
            if calls >= 3:
                alive = False

        tree = kt_mod.CrossOSKillTree()
        entry = kt_mod.TrackedRun(
            run_id="r-retry", cgroup="cg-retry",
            terminate_fn=flaky_terminate, is_alive_fn=lambda: alive,
        )
        tree.register(entry)
        tree.request_stop("cg-retry")  # call #1
        res = tree.confirm("cg-retry", 0.35)
        self.assertEqual(res, EMPTY)
        self.assertGreaterEqual(calls, 3)
        self.assertTrue(entry.escalated)
        self.assertTrue(entry.confirmed_empty)

    def test_poll_pending_stop_does_not_stick_escalated_on_oserror(self) -> None:
        calls = 0

        def flaky_win32_term(_handle: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError("transient")

        tree = kt_mod.CrossOSKillTree()
        entry = kt_mod.TrackedRun(
            run_id="r-poll", cgroup="cg-poll", job_handle=999,
            stop_requested=True, stop_escalate_at=0.0,
        )
        tree.register(entry)
        with (
            mock.patch.object(kt_mod, "terminate_win32_job", side_effect=flaky_win32_term),
            mock.patch.object(kt_mod, "_win32_job_active_processes", return_value=1),
        ):
            done1, _ = tree.poll_pending_stop_entry(entry)
            self.assertFalse(done1)
            self.assertFalse(entry.escalated)
            done2, _ = tree.poll_pending_stop_entry(entry)
            self.assertFalse(done2)
            self.assertTrue(entry.escalated)
        self.assertEqual(calls, 2)

    def test_cgroup_owners_and_by_run_id_stay_bounded_under_churn(self) -> None:
        tree = kt_mod.CrossOSKillTree()
        active = kt_mod.TrackedRun(
            run_id="r-active", cgroup="cg-active",
            terminate_fn=lambda: None, is_alive_fn=lambda: True,
        )
        tree.register(active)
        total = kt_mod._MAX_TRACKED_RUNS + 40
        for i in range(total):
            e = kt_mod.TrackedRun(
                run_id=f"r-{i}", cgroup=f"cg-{i}",
                terminate_fn=lambda: None, is_alive_fn=lambda: False,
            )
            e.confirmed_empty = True
            tree.register(e)
        self.assertLessEqual(len(tree._runs), kt_mod._MAX_TRACKED_RUNS)
        self.assertLessEqual(len(tree._cgroup_owners), kt_mod._MAX_TRACKED_RUNS)
        self.assertLessEqual(len(tree._by_run_id), kt_mod._MAX_TRACKED_RUNS)
        self.assertEqual(tree.run_id_for_cgroup("cg-active"), "r-active")
        self.assertIs(tree.entry_for("cg-active", "r-active"), active)
        tree.unregister("cg-active", run_id="r-active")
        self.assertIsNone(tree.run_id_for_cgroup("cg-active"))
        self.assertIsNone(tree.entry_for("cg-active", "r-active"))

    def test_startup_live_reservation_survives_4096_legacy_reservations(self) -> None:
        tree = kt_mod.CrossOSKillTree()
        tree.reserve_cgroup_owner("cg-live", "r-live")
        for i in range(kt_mod._MAX_TRACKED_RUNS):
            tree.reserve_cgroup_owner(f"cg-old-{i}", f"r-old-{i}")
        tree.reserve_cgroup_owner("cg-live", "r-legacy")
        self.assertEqual(tree.run_id_for_cgroup("cg-live"), "r-live")
        live = kt_mod.TrackedRun(
            run_id="r-live", cgroup="cg-live",
            terminate_fn=lambda: None, is_alive_fn=lambda: True,
        )
        tree.register(live)
        self.assertIs(tree.entry_for("cg-live", "r-live"), live)
        self.assertTrue(tree.is_retired_cgroup("cg-old-0", "r-new"))

    def test_register_replaces_confirmed_empty_without_leaking_by_run_id(self) -> None:
        tree = kt_mod.CrossOSKillTree()
        old = kt_mod.TrackedRun(run_id="r-old", cgroup="cg-x", confirmed_empty=True)
        tree.register(old)
        tree._cgroup_owners.pop("cg-x", None)
        new = kt_mod.TrackedRun(run_id="r-new", cgroup="cg-x")
        tree.register(new)
        self.assertNotIn("r-old", tree._by_run_id)
        self.assertIs(tree.entry_for("cg-x", "r-new"), new)

    def test_concurrent_confirm_job_handle_lock_discipline(self) -> None:
        tree = kt_mod.CrossOSKillTree()
        errors: list[BaseException] = []
        active_flag = threading.Event()
        active_flag.set()

        entry = kt_mod.TrackedRun(run_id="r-job", cgroup="cg-job", job_handle=4242)
        tree.register(entry)
        with (
            mock.patch.object(kt_mod, "terminate_win32_job", side_effect=lambda _h: active_flag.clear()),
            mock.patch.object(kt_mod, "_win32_job_active_processes", side_effect=lambda _h: 1 if active_flag.is_set() else 0),
            mock.patch.object(kt_mod, "close_win32_job"),
        ):
            tree.request_stop("cg-job")

            def worker() -> None:
                try:
                    res = tree.confirm("cg-job", 0.25)
                    self.assertIn(res, (EMPTY, POPULATED))
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)
        self.assertEqual(errors, [])
        self.assertTrue(entry.confirmed_empty)

    def test_concurrent_confirm_and_poll_lock_discipline(self) -> None:
        tree = kt_mod.CrossOSKillTree()
        errors: list[BaseException] = []
        release = threading.Event()

        for i in range(8):
            e = kt_mod.TrackedRun(
                run_id=f"r-conc-{i}", cgroup=f"cg-conc-{i}",
                terminate_fn=lambda: None, is_alive_fn=lambda ev=release: not ev.is_set(),
            )
            tree.register(e)
            tree.request_stop(e.cgroup)

        def worker(idx: int) -> None:
            try:
                cg = f"cg-conc-{idx % 8}"
                res = tree.confirm(cg, 0.25)
                self.assertIn(res, (EMPTY, POPULATED))
                tree.poll_pending_stop(cg)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        release.set()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(errors, [])


class StoreHardeningTests(unittest.TestCase):
    def test_init_runs_conn_refuses_silent_wal_fallback_for_file_db(self) -> None:
        real_conn = sqlite3.connect(":memory:")
        closed = False

        class _NoWalConn:
            def execute(self, sql: str, *args, **kwargs):
                if "journal_mode=wal" in sql.lower():
                    return mock.Mock(fetchone=lambda: ("delete",))
                return real_conn.execute(sql, *args, **kwargs)

            def commit(self):
                return real_conn.commit()

            def rollback(self):
                return real_conn.rollback()

            def close(self):
                nonlocal closed
                closed = True
                real_conn.close()

        with mock.patch.object(store_mod.sqlite3, "connect", return_value=_NoWalConn()):
            with self.assertRaises(events_db.StoreError) as ctx:
                store_mod._init_runs_conn("/tmp/fake-runs.sqlite3")
        self.assertEqual(ctx.exception.code, "store_unavailable")
        self.assertIn("runs_db_wal_refused:delete", ctx.exception.detail)
        self.assertTrue(closed)

        # In-memory paths remain permitted for test harnesses.
        with closing(store_mod._init_runs_conn(":memory:")) as mem_conn:
            self.assertEqual(mem_conn.execute("PRAGMA user_version").fetchone(), (store_mod._RUNS_SCHEMA_VERSION,))

    def test_init_runs_conn_concurrent_schema_initialization(self) -> None:
        with tempfile.TemporaryDirectory(prefix="runs-wal-conc-") as td:
            db_path = str(Path(td) / "crossos_runs.sqlite3")
            barrier = threading.Barrier(6)
            errors: list[BaseException] = []

            def opener() -> None:
                try:
                    barrier.wait(timeout=5.0)
                    with closing(store_mod._init_runs_conn(db_path)) as conn:
                        mode = conn.execute("PRAGMA journal_mode").fetchone()[0].lower()
                        ver = conn.execute("PRAGMA user_version").fetchone()[0]
                        self.assertEqual(mode, "wal")
                        self.assertEqual(ver, store_mod._RUNS_SCHEMA_VERSION)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=opener) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
            self.assertEqual(errors, [])

    def test_win32_atomic_write_result_applies_reparse_flag_owner_sd_and_share_zero(self) -> None:
        import ctypes

        with tempfile.TemporaryDirectory(prefix="win32-atomic-acl-") as td:
            dst = Path(td) / "result.json"
            fake_create = mock.Mock(return_value=42)
            fake_local_free = mock.Mock()
            fake_wapi = SimpleNamespace(_kernel32=SimpleNamespace(LocalFree=fake_local_free))
            fake_sa = ctypes.c_int(1)
            fake_fs = {
                "k32": SimpleNamespace(CreateFileW=fake_create),
                "ctypes": ctypes,
                "invalid": -1,
                "wapi": fake_wapi,
            }
            with (
                mock.patch.object(store_mod, "_get_win32_fs", return_value=fake_fs),
                mock.patch.object(store_mod, "_win32_owner_security_attrs", return_value=(fake_sa, 9999)),
                mock.patch.object(store_mod, "_win32_write_then_publish", return_value=True) as pub,
            ):
                ok = store_mod._win32_atomic_write_result(dst, b"{}", publish_hardlink=True)
            self.assertTrue(ok)
            pub.assert_called_once()
            args = fake_create.call_args.args
            self.assertEqual(args[1], 0x40000000)
            self.assertEqual(args[2], 0)  # Exclusive share mode during temp write
            self.assertIsNotNone(args[3])  # Owner-only SECURITY_ATTRIBUTES
            self.assertEqual(args[5], 0x80 | 0x00200000)  # FILE_FLAG_OPEN_REPARSE_POINT
            fake_local_free.assert_called_once_with(9999)

            # Missing or reparse parent refuses before touching CreateFileW.
            fake_create.reset_mock()
            with (
                mock.patch.object(store_mod, "_get_win32_fs", return_value=fake_fs),
                mock.patch.object(store_mod, "_win32_verify_parent_dir", return_value=False),
            ):
                self.assertFalse(store_mod._win32_atomic_write_result(dst, b"{}"))
            fake_create.assert_not_called()


class DaemonIoAndIndexHardeningTests(unittest.TestCase):
    def test_capture_unread_stdout_preserves_buffered_reader_without_blocking(self) -> None:
        # Exited child: readline() pre-buffers line 2 in Python BufferedReader; capture must preserve it.
        p1 = subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdout.write('{\"a\":1}\\n{\"text\":\"second\"}\\n'); sys.stdout.flush()"],
            stdout=subprocess.PIPE,
        )
        try:
            first = p1.stdout.readline()
            p1.wait(timeout=5)
            unread = daemon_mod.capture_unread_stdout(p1)
        finally:
            if p1.poll() is None:
                p1.kill()
                p1.wait(timeout=5)
        self.assertIn(b'{"a":1}', first)
        self.assertIsNotNone(unread)
        self.assertIn(b'{"text":"second"}', unread)

        # Live child with buffered line 2 while pipe write end stays open: non-blocking capture.
        p2 = subprocess.Popen(
            [sys.executable, "-c", "import sys, time; sys.stdout.write('l1\\nl2\\n'); sys.stdout.flush(); time.sleep(2)"],
            stdout=subprocess.PIPE,
        )
        try:
            _ = p2.stdout.readline()
            unread2 = daemon_mod.capture_unread_stdout(p2)
        finally:
            p2.kill()
            p2.wait(timeout=5)
        self.assertIsNotNone(unread2)
        self.assertIn(b"l2", unread2)

        # Live silent child: must return None immediately without hanging.
        p3 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(2)"], stdout=subprocess.PIPE)
        try:
            unread3 = daemon_mod.capture_unread_stdout(p3)
        finally:
            p3.kill()
            p3.wait(timeout=5)
        self.assertIsNone(unread3)

    @unittest.skipUnless(is_native_win32(), "requires native Win32 pipe API cache")
    def test_win32_pipe_apis_cached_across_calls(self) -> None:
        first = daemon_mod._get_win32_pipe_apis()
        second = daemon_mod._get_win32_pipe_apis()
        self.assertIs(first, second)

    def test_enriched_result_extracts_evidence_with_single_lstat_per_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="enrich-lstat-") as td:
            run_dir = Path(td) / "runs" / "run-abc123"
            run_dir.mkdir(parents=True)
            (run_dir / "result.json").write_text('{"text": "captured-ok"}', encoding="utf-8")
            seen_dirs: list[Path] = []
            orig_lstat = Path.lstat

            def spy_lstat(path_self: Path):
                if path_self in (Path(td), run_dir.parent, run_dir):
                    seen_dirs.append(path_self)
                return orig_lstat(path_self)

            with mock.patch.object(Path, "lstat", spy_lstat):
                enriched = daemon_mod.enrich_natural_exit_result(Path(td), "run-abc123", {"status": "ok"})
            self.assertEqual(enriched["text"], "captured-ok")
            self.assertEqual(len(seen_dirs), 3)

    def test_posix_drain_preserves_already_read_chunks_on_oserror(self) -> None:
        class _FlakyPipe:
            def __init__(self) -> None:
                self._n = 0

            def read1(self, _limit: int) -> bytes:
                self._n += 1
                if self._n == 1:
                    return b"chunk-1\n"
                raise OSError(9, "EBADF")

        with (
            mock.patch.object(daemon_mod.os, "get_blocking", return_value=True, create=True),
            mock.patch.object(daemon_mod.os, "set_blocking", create=True) as set_blk,
        ):
            got = daemon_mod._drain_buffered_pipe_posix(_FlakyPipe(), 10)
        self.assertEqual(got, b"chunk-1\n")
        self.assertEqual(set_blk.call_args_list, [mock.call(10, False), mock.call(10, True)])

    def test_process_manager_duplicate_cgroup_cache_matches_first_scan_order(self) -> None:
        class _DupRegistry:
            def __init__(self) -> None:
                self._meta = {
                    "run-first": {"cgroup": "cg-dup", "observed": {"unit": "cg-dup"}},
                    "run-second": {"cgroup": "cg-dup", "observed": {"unit": "cg-dup"}},
                    "run-tail": {"cgroup": "cg-tail", "observed": {"unit": "cg-tail"}},
                }

            def meta_run_ids(self):
                return tuple(self._meta)

            def get_meta_fields(self, rid: str, fields):
                m = self._meta[rid]
                return tuple(dict(m[f]) if isinstance(m[f], dict) else m[f] for f in fields)

        pm = daemon_mod.CrossOSProcessManager(_DupRegistry(), None, None, None)
        self.assertEqual(pm._run_id("cg-tail"), "run-tail")
        self.assertEqual(pm._run_id("cg-dup"), "run-first")

    def test_process_manager_run_id_uses_o1_killtree_and_validated_registry_cache(self) -> None:
        class _CountingRegistry:
            def __init__(self, n: int) -> None:
                self._meta = {
                    f"run-{i:04d}": {"cgroup": f"cg-{i:04d}", "observed": {"unit": f"cg-{i:04d}"}}
                    for i in range(n)
                }
                self.scan_calls = 0

            def meta_run_ids(self):
                self.scan_calls += 1
                return tuple(self._meta)

            def get_meta_fields(self, rid: str, fields):
                m = self._meta[rid]
                return tuple(dict(m[f]) if isinstance(m[f], dict) else m[f] for f in fields)

        # Path 1: KillTree wired -> zero registry scans for registered cgroups.
        reg1 = _CountingRegistry(200)
        kt = kt_mod.CrossOSKillTree()
        for i in range(200):
            kt.register(kt_mod.TrackedRun(run_id=f"run-{i:04d}", cgroup=f"cg-{i:04d}"))
        pm1 = daemon_mod.CrossOSProcessManager(reg1, kt, None, None)
        for i in range(150, 200):
            self.assertEqual(pm1._run_id(f"cg-{i:04d}"), f"run-{i:04d}")
        self.assertEqual(reg1.scan_calls, 0)

        # Path 2: Registry-only -> single scan populates bounded cache; later lookups avoid full scans
        # and still invalidate cleanly if a cgroup is reassigned in the registry.
        reg2 = _CountingRegistry(200)
        pm2 = daemon_mod.CrossOSProcessManager(reg2, None, None, None)
        self.assertEqual(pm2._run_id("cg-0199"), "run-0199")
        self.assertEqual(reg2.scan_calls, 1)
        for i in range(198, 100, -1):
            self.assertEqual(pm2._run_id(f"cg-{i:04d}"), f"run-{i:04d}")
        self.assertEqual(reg2.scan_calls, 1)

        # Reassign cg-0150 in registry -> stale cache entry is invalidated and new owner is returned.
        reg2._meta["run-0150"]["cgroup"] = "cg-old-0150"
        reg2._meta["run-0150"]["observed"] = {"unit": "cg-old-0150"}
        reg2._meta["run-new"] = {"cgroup": "cg-0150", "observed": {"unit": "cg-0150"}}
        self.assertEqual(pm2._run_id("cg-0150"), "run-new")


if __name__ == "__main__":
    unittest.main()
