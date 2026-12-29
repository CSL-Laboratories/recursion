"""Regression tests for POSIX PGID recycling guards and cross-OS daemon hardening."""

from __future__ import annotations

import contextlib
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.daemon import (
    _crossos_daemon as dmod,
    _crossos_darwin as mac,
    _crossos_killtree as kt,
    _crossos_linux as lin,
    _crossos_proc as proc,
    _crossos_registry as reg,
    _crossos_routes as routes,
    _crossos_store as store,
    crossos_runtime as rt,
)
from recursion_core.events import db as events_db

_NATIVE_WIN32 = proc.is_native_win32()
_HAS_ROUTES_FS_GUARD = _NATIVE_WIN32 or hasattr(os, "geteuid")


class PosixPgidRecyclingGuardTests(unittest.TestCase):
    """Verify adopted process groups again at stop, including after leader exit."""

    def test_linux_reused_zombie_leader_refused_for_adoption_and_stop(self) -> None:
        rows = {42: ("Z", 42, 300, 42), 43: ("S", 42, 301, 42)}
        signals: list[tuple[int, int]] = []
        fake_os = SimpleNamespace(
            name="posix",
            getpgid=lambda _: 42,
            getpgrp=lambda: 99,
            killpg=lambda pgid, sig: signals.append((pgid, int(sig))),
        )
        fake_lin_os = SimpleNamespace(
            listdir=lambda _: ["42", "43"],
            scandir=lambda _: contextlib.nullcontext([SimpleNamespace(name="42"), SimpleNamespace(name="43")]),
        )
        with (
            patch.object(reg, "is_native_win32", return_value=False),
            patch.object(reg, "os", fake_os),
            patch.object(kt, "os", fake_os),
            patch.object(proc, "is_native_win32", return_value=False),
            patch.object(lin, "_LINUX_BOOT_ID", "boot"),
            patch.object(lin, "os", fake_lin_os),
            patch.object(lin, "_linux_proc_stat", rows.get),
            patch.object(proc, "_linux_proc_stat", rows.get),
            patch.object(sys, "platform", "linux"),
        ):
            self.assertFalse(lin.linux_pgroup_has_verified_descendant(42, "linux:boot:100"))
            adopted, _ = rt.adopt_persisted_process(
                run_id="run-1", cgroup="cg-1", pid=42, pgid=42, create_time="linux:boot:100"
            )
            self.assertIsNone(adopted)

            # Even a previously registered entry must refuse stop/escalation on leader mismatch.
            entry = kt.TrackedRun(
                run_id="run-1",
                cgroup="cg-1",
                pgid=42,
                create_time="linux:boot:100",
                adopted_posix=True,
                stop_verified_group=True,
            )
            matched, allow_desc = kt._adopted_posix_matches(entry)
            self.assertEqual((matched, allow_desc), (False, False))
            tree = kt.CrossOSKillTree()
            tree.register(entry)
            with self.assertRaises(LookupError):
                tree.request_stop("cg-1")
            self.assertEqual([pair for pair in signals if pair[1]], [])

    def test_darwin_reused_zombie_leader_refused_for_adoption_and_stop(self) -> None:
        rows = {42: ("Z", 42, 300), 43: ("S", 42, 301)}

        def fake_bsd(pid: int):
            row = rows.get(pid)
            if row is None:
                return None
            return SimpleNamespace(
                pbi_pgid=row[1],
                pbi_status=5 if row[0] == "Z" else 2,
                pbi_start_tvsec=row[2],
                pbi_start_tvusec=0,
            )

        def fake_listpids(_kind, _pgid, ptr, _size):
            ptr._obj[0] = 42
            ptr._obj[1] = 43
            return 8

        signals: list[tuple[int, int]] = []
        fake_os = SimpleNamespace(
            name="posix",
            getpgid=lambda _: 42,
            getpgrp=lambda: 99,
            killpg=lambda pgid, sig: signals.append((pgid, int(sig))),
        )
        with (
            patch.object(reg, "is_native_win32", return_value=False),
            patch.object(reg, "os", fake_os),
            patch.object(kt, "os", fake_os),
            patch.object(proc, "is_native_win32", return_value=False),
            patch.object(mac, "_darwin_lib", return_value=SimpleNamespace(proc_listpids=fake_listpids)),
            patch.object(mac, "darwin_proc_bsdinfo", fake_bsd),
            patch.object(sys, "platform", "darwin"),
        ):
            self.assertFalse(mac.darwin_pgroup_has_verified_descendant(42, "darwin:100.000000"))
            adopted, _ = rt.adopt_persisted_process(
                run_id="run-2", cgroup="cg-2", pid=42, pgid=42, create_time="darwin:100.000000"
            )
            self.assertIsNone(adopted)
            self.assertEqual([pair for pair in signals if pair[1]], [])

    def test_linux_matching_zombie_leader_still_permits_verified_descendant(self) -> None:
        rows = {42: ("Z", 42, 100, 42), 43: ("S", 42, 105, 42)}
        fake_lin_os = SimpleNamespace(listdir=lambda _: ["42", "43"])
        with (
            patch.object(proc, "is_native_win32", return_value=False),
            patch.object(lin, "_LINUX_BOOT_ID", "boot"),
            patch.object(lin, "os", fake_lin_os),
            patch.object(lin, "_linux_proc_stat", rows.get),
            patch.object(proc, "_linux_proc_stat", rows.get),
            patch.object(sys, "platform", "linux"),
        ):
            self.assertTrue(lin.linux_pgroup_has_verified_descendant(42, "linux:boot:100"))
            entry = kt.TrackedRun(
                run_id="run-3",
                cgroup="cg-3",
                pgid=42,
                create_time="linux:boot:100",
                adopted_posix=True,
            )
            self.assertEqual(kt._adopted_posix_matches(entry), (False, True))

    def _check_leaderless(self, platform, *, pid=43, start=105, sid=42, persisted=False, allowed=False):
        linux = platform == "linux"
        leader_ct = "linux:boot:100" if linux else "darwin:100.000000"
        member_ct = "linux:boot:105" if linux else "darwin:105.000000"
        members = [(42, leader_ct), (43, member_ct)] if persisted else None
        expected = ((43, member_ct),) if persisted else ()
        rows = {pid: ("S", 42, start, sid)}
        bsd = {pid: SimpleNamespace(pbi_pgid=42, pbi_status=2, pbi_start_tvsec=start, pbi_start_tvusec=0)}

        def listpids(kind, pgid, ptr, _size):
            self.assertEqual((kind, pgid), (mac._PROC_PGRP_ONLY, 42))
            ptr._obj[0] = pid
            return 4

        def getsid(member):
            self.assertEqual(member, pid)
            if isinstance(sid, OSError):
                raise sid
            return sid

        verify = lin.linux_pgroup_has_verified_descendant if linux else mac.darwin_pgroup_has_verified_descendant
        session = lin.linux_pgroup_session_matches if linux else mac.darwin_pgroup_session_matches
        fake_os = SimpleNamespace(name="posix", getpgid=lambda _: 42, getpgrp=lambda: 1,
                                  listdir=lambda _: [str(pid)], getsid=getsid, killpg=Mock())
        with (
            patch.object(reg, "is_native_win32", return_value=False),
            patch.object(proc, "is_native_win32", return_value=False),
            patch.object(reg, "os", fake_os),
            patch.object(kt, "os", fake_os),
            patch.object(lin, "os", fake_os),
            patch.object(lin, "_LINUX_BOOT_ID", "boot"),
            patch.object(lin, "_linux_proc_stat", rows.get),
            patch.object(proc, "_linux_proc_stat", rows.get),
            patch.object(mac, "os", fake_os),
            patch.object(mac, "_darwin_lib", return_value=SimpleNamespace(proc_listpids=listpids)),
            patch.object(mac, "darwin_proc_bsdinfo", bsd.get),
            patch.object(sys, "platform", platform),
            patch.object(kt, "_posix_pgroup_alive", return_value=True),
        ):
            self.assertIs(session(42), sid == 42)
            self.assertIs(verify(42, leader_ct, member_pids=members), allowed)
            adopted, gone = rt.adopt_persisted_process(
                run_id="r", cgroup="cg", pid=42, pgid=42, create_time=leader_ct, member_pids=members,
            )
            self.assertFalse(gone)
            if allowed:
                self.assertIsNotNone(adopted)
                self.assertEqual(adopted.adopted_posix_members, expected)
                fake_os.killpg.assert_not_called()
            else:
                self.assertIsNone(adopted)
                fake_os.killpg.assert_called_once_with(42, 0)  # Registry existence probe only.

            for verified in (False, True):
                with self.subTest(stop_verified_group=verified):
                    fake_os.killpg.reset_mock()
                    entry = adopted or kt.TrackedRun(
                        "r", "cg", pgid=42, create_time=leader_ct, adopted_posix=True,
                        adopted_posix_members=expected,
                    )
                    entry.stop_verified_group = verified
                    tree = kt.CrossOSKillTree()
                    tree.register(entry)
                    if allowed:
                        tree.request_stop("cg")
                        fake_os.killpg.assert_called_once_with(42, signal.SIGTERM)
                    else:
                        with self.assertRaises(LookupError):
                            tree.request_stop("cg")
                        fake_os.killpg.assert_not_called()

    def test_leaderless_pipeline_reuse_and_failed_session_lookup(self) -> None:
        for platform in ("linux", "darwin"):
            with self.subTest(platform=platform):
                self._check_leaderless(platform, start=301, sid=15)
        self._check_leaderless("darwin", start=301, sid=OSError("session unavailable"))

    def test_leaderless_original_session_survives(self) -> None:
        for platform in ("linux", "darwin"):
            with self.subTest(platform=platform):
                self._check_leaderless(platform, allowed=True)

    def test_leaderless_same_session_id_requires_persisted_pid_and_start(self) -> None:
        for platform in ("linux", "darwin"):
            with self.subTest(platform=platform):
                self._check_leaderless(platform, persisted=True, pid=99, start=500)
                self._check_leaderless(platform, persisted=True, pid=43, start=500)
                self._check_leaderless(platform, persisted=True, allowed=True)

    def test_linux_stat_session_and_scan_failures(self) -> None:
        raw = b"43 (a) b) S 1 42 15 " + b"0 " * 15 + b"301"
        self.assertEqual(lin._parse_linux_stat_bytes(raw), (b"S", 42, 301, 15))
        listing = Mock(return_value=[])
        with (
            patch.object(sys, "platform", "linux"),
            patch.object(lin, "os", SimpleNamespace(listdir=listing)),
            patch.object(lin, "_LINUX_BOOT_ID", "boot"),
            patch.object(lin, "_linux_proc_stat", {43: ("S", 42, 105, 42)}.get),
        ):
            self.assertIsNone(lin.linux_pgroup_session_matches(42))
            listing.return_value = ["43"]
            self.assertFalse(lin.linux_pgroup_has_verified_descendant(
                42, "linux:boot:100", member_pids=[(43, "linux:old-boot:105")],
            ))
            listing.side_effect = OSError("unreadable")
            self.assertIs(lin.linux_pgroup_session_matches(42), False)


class CrossOSDaemonHardeningTests(unittest.TestCase):
    """Hardening checks for surrogate enrichment, Win32 exit 259, routes, and runs schema."""

    def test_enrich_natural_exit_result_handles_unpaired_surrogates(self) -> None:
        base = {"code": "ended", "exit_code": 0}
        out = dmod.enrich_natural_exit_result(
            None, "run-1", base, stdout_bytes=b'{"text":"ok\\ud800tail"}'
        )
        self.assertEqual(out["code"], "ended")
        self.assertEqual(out["exit_code"], 0)
        self.assertIn("ok", out["text"])
        self.assertIn("tail", out["text"])
        out["text"].encode("utf-8")

        preserved = dmod.enrich_natural_exit_result(
            None, "run-1", {"code": "ended", "text": "keep"}, stdout_bytes=b'{"text":"replace"}'
        )
        self.assertEqual(preserved["text"], "keep")

    def test_win32_handle_exit_code_disambiguates_still_active_259(self) -> None:
        import ctypes
        from ctypes import wintypes

        class FakeK32:
            def __init__(self, wait_rc: int, exit_code: int, ok: bool = True) -> None:
                self.wait_rc = wait_rc
                self.exit_code = exit_code
                self.ok = ok

            def WaitForSingleObject(self, _handle, _ms):
                return self.wait_rc

            def GetExitCodeProcess(self, _handle, out_ptr):
                if not self.ok:
                    return 0
                out_ptr._obj.value = self.exit_code
                return 1

        # WAIT_OBJECT_0 with exit code 259 means exited with 259, not still running.
        with patch.object(proc, "_win32_apis", return_value=(FakeK32(0, 259), None, ctypes, wintypes)):
            self.assertEqual(proc.win32_handle_exit_code(123), (False, 259))

        # WAIT_TIMEOUT means genuinely active.
        with patch.object(proc, "_win32_apis", return_value=(FakeK32(0x102, 259), None, ctypes, wintypes)):
            self.assertEqual(proc.win32_handle_exit_code(123), (True, None))

        # Failed wait falls back to GetExitCodeProcess semantics.
        with patch.object(proc, "_win32_apis", return_value=(FakeK32(0xFFFFFFFF, 259), None, ctypes, wintypes)):
            self.assertEqual(proc.win32_handle_exit_code(123), (True, None))
        with patch.object(proc, "_win32_apis", return_value=(FakeK32(0xFFFFFFFF, 7), None, ctypes, wintypes)):
            self.assertEqual(proc.win32_handle_exit_code(123), (False, 7))

    @unittest.skipUnless(_NATIVE_WIN32, "native Windows-only live exit-259 handle probe")
    def test_win32_live_child_exit_259_reports_exited(self) -> None:
        iso = proc.spawn_isolated_process(
            [sys.executable, "-X", "utf8", "-B", "-c", "import time; time.sleep(0.2); raise SystemExit(259)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        handle = None
        try:
            handle = proc._open_query_process(iso.process.pid)
            self.assertTrue(handle)
            self.assertEqual(iso.process.wait(timeout=15), 259)
            self.assertEqual(proc.win32_handle_exit_code(handle), (False, 259))
        finally:
            if handle:
                proc._win32_apis()[0].CloseHandle(handle)
            iso.terminate_and_close()

    def test_fallback_engines_rejects_malformed_entries(self) -> None:
        for bad in (1, [{"engine": []}], [{"engine": "   "}]):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(routes.RoutesUnreadable, "invalid_fallback"):
                    routes._fallback_engines({"limits": {"fallback": bad}})
        self.assertEqual(
            routes._fallback_engines({"limits": {"fallback": [{"engine": "codex"}]}}),
            ["codex"],
        )

    @unittest.skipUnless(_HAS_ROUTES_FS_GUARD, "requires native Win32 or POSIX uid verification")
    def test_load_crossos_routes_rejects_malformed_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "cfg"
            if _NATIVE_WIN32:
                from recursion_core.daemon._local_endpoint import win32_open_verified_dir, win32_write_endpoint

                real, dir_h, *_rest = win32_open_verified_dir(str(root), create=True, repair=True)
                real.release_handle(dir_h)
            else:
                root.mkdir(mode=0o700)
                os.chmod(root, 0o700)
            cfg = root / "routes.toml"
            for bad_body in (
                "[routes.codex]\ndeadline_s = 10\n[routes.codex.limits]\nfallback = 1\n",
                "[routes.codex]\ndeadline_s = 10\n[routes.codex.limits]\nfallback = [{engine = []}]\n",
                "[routes.codex]\ndeadline_s = 10\n[routes.codex.limits]\nfallback = [{engine = \"   \"}]\n",
            ):
                if _NATIVE_WIN32:
                    win32_write_endpoint(str(root), "routes.toml", bad_body.encode("ascii"))
                else:
                    cfg.write_bytes(bad_body.encode("ascii"))
                    os.chmod(cfg, 0o600)
                with self.assertRaises(routes.RoutesUnreadable) as ctx:
                    routes.load_crossos_routes(cfg)
                self.assertIn("invalid_fallback", str(ctx.exception))

    def test_init_runs_conn_rejects_missing_tables_and_future_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing_tbl = Path(td) / "missing_table.sqlite3"
            conn = sqlite3.connect(missing_tbl)
            conn.execute("PRAGMA user_version = 1")
            conn.commit()
            conn.close()
            with self.assertRaises(events_db.StoreError) as ctx:
                store._init_runs_conn(str(missing_tbl))
            self.assertEqual(ctx.exception.code, "store_corrupt")
            self.assertEqual(ctx.exception.detail, "runs_db_schema")

            future_ver = Path(td) / "future.sqlite3"
            conn2 = sqlite3.connect(future_ver)
            conn2.execute("PRAGMA user_version = 99")
            conn2.commit()
            conn2.close()
            with self.assertRaises(events_db.StoreError) as ctx2:
                store._init_runs_conn(str(future_ver))
            self.assertEqual(ctx2.exception.code, "store_corrupt")
            self.assertEqual(ctx2.exception.detail, "runs_db_version_unsupported")

            fresh = Path(td) / "fresh.sqlite3"
            good = store._init_runs_conn(str(fresh))
            try:
                tables = {row[0] for row in good.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertTrue({"crossos_runs", "crossos_run_meta"} <= tables)
            finally:
                good.close()


if __name__ == "__main__":
    unittest.main()
