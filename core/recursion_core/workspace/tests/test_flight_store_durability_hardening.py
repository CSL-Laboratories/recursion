"""Durability, bounded listing, refusal parity, and snapshot RAM tests for flight storage."""

from __future__ import annotations

import errno
import gc
import os
import pathlib
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from recursion_core.events import turnlog
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.workspace import _durable_io as dio
from recursion_core.workspace import _dwpd_retry as dwpd_retry
from recursion_core.workspace import _flight_store as flight_store
from recursion_core.workspace import flight_recorder
from recursion_core.workspace import hooks as workspace_hooks
from recursion_core.workspace.tests.test_flight_live_control_wiring import (
    _make_composed_daemon,
    _shutdown_harness,
)

_HAS_TURNLOG_LOCK = turnlog.fcntl is not None or turnlog.msvcrt is not None


def tearDownModule() -> None:
    gc.collect()


class _FaultyList(list):
    def append(self, value):
        raise RuntimeError("injected_append_fault")


class FlightStoreDurabilityHardeningTests(unittest.TestCase):
    def test_posix_dir_fsync_on_flight_dirs_and_hmac_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = pathlib.Path(tmp)
            store = flight_store.FlightBundleStore(state_dir)
            synced_dirs: list[str] = []
            fd_to_dir: dict[int, str] = {}
            real_open = os.open
            real_close = os.close
            real_sync = flight_store.fsync_or_taint
            dir_flag = getattr(os, "O_DIRECTORY", 0)
            next_fd = [90000]

            def fake_open(path, flags, mode=0o777):
                if (dir_flag and (flags & dir_flag)) or (flags == (os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)) and os.path.isdir(path)):
                    fd = next_fd[0]
                    next_fd[0] += 1
                    fd_to_dir[fd] = os.path.abspath(os.fspath(path))
                    return fd
                return real_open(path, flags, mode)

            def fake_close(fd):
                if fd in fd_to_dir:
                    fd_to_dir.pop(fd, None)
                    return None
                return real_close(fd)

            def fake_sync(fd, *, latch):
                if fd in fd_to_dir:
                    latch.check_writable()
                    synced_dirs.append(fd_to_dir[fd])
                    return None
                return real_sync(fd, latch=latch)

            with mock.patch.object(os, "name", "posix"), \
                 mock.patch.object(os, "open", side_effect=fake_open), \
                 mock.patch.object(os, "close", side_effect=fake_close), \
                 mock.patch.object(flight_store, "fsync_or_taint", side_effect=fake_sync):
                key = store.get_or_create_hmac_key()
            self.assertEqual(len(key), 32)
            state_abs = os.path.abspath(os.fspath(state_dir))
            flight_abs = os.path.abspath(os.fspath(state_dir / "flight"))
            self.assertIn(state_abs, synced_dirs)
            self.assertGreaterEqual(synced_dirs.count(flight_abs), 2)
            self.assertEqual(fd_to_dir, {})

    def test_hmac_key_dir_fsync_taint_unlinks_and_skips_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = pathlib.Path(tmp)
            store = flight_store.FlightBundleStore(state_dir)
            store.ensure_dirs()
            err = dio.DurableIOError.from_error("dir sync lost", "E_DIO_TAINTED_EIO", OSError(errno.EIO, "lost"))

            def fail_dir_sync(folder, *, latch):
                latch.taint(OSError(errno.EIO, "lost"))
                raise err

            with mock.patch.object(flight_store, "_fsync_dir_or_taint", side_effect=fail_dir_sync):
                with self.assertRaises(dio.DurableIOError) as ctx:
                    store.get_or_create_hmac_key()
            self.assertEqual(ctx.exception.code, "E_DIO_TAINTED_EIO")
            self.assertEqual(store.taint_latch.state, dio.DioState.TAINTED_EIO)
            self.assertIsNone(store.read_hmac_key())
            self.assertFalse((state_dir / "flight" / ".flight_hmac.key").exists())

            # A non-FileExistsError from _write_exclusive_synced must NOT unlink an existing key file.
            key_path = state_dir / "flight" / ".flight_hmac.key"
            existing_hex = (b"\xab" * 32).hex() + "\n"
            key_path.write_text(existing_hex, encoding="ascii")
            store2 = flight_store.FlightBundleStore(state_dir)
            with mock.patch.object(store2, "read_hmac_key", return_value=None), \
                 mock.patch.object(flight_store, "_write_exclusive_synced", side_effect=PermissionError("busy")):
                with self.assertRaises(PermissionError):
                    store2.get_or_create_hmac_key()
            self.assertTrue(key_path.exists())
            self.assertEqual(key_path.read_text(encoding="ascii"), existing_hex)

    def test_bounded_flight_list_avoids_full_ring_scan(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        for idx in range(1, 16):
            ans = control.call(
                "flight.record",
                {
                    "bundle_id": f"bundle-{idx:03d}",
                    "failed": (idx % 3 == 0),
                    "base_files": {"/a.txt": f"payload-{idx}\n"},
                    "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)

        real_read = flight_store._read_regular_file_bounded
        reads: list[str] = []

        def counting_read(path, max_bytes):
            reads.append(path.name)
            return real_read(path, max_bytes)

        with mock.patch.object(flight_store, "_read_regular_file_bounded", side_effect=counting_read):
            page1 = control.call("flight.list", {"limit": 1})
        self.assertEqual(page1["code"], "ok")
        self.assertEqual(page1["total_count"], 15)
        self.assertEqual([b["bundle_id"] for b in page1["bundles"]], ["bundle-001"])
        self.assertEqual(page1["next_after"], "bundle-001")
        self.assertEqual(reads, [], f"expected zero disk re-reads on warm list, saw {reads}")

        reads.clear()
        with mock.patch.object(flight_store, "_read_regular_file_bounded", side_effect=counting_read):
            page_mid = control.call("flight.list", {"limit": 2, "after": "bundle-010"})
        self.assertEqual(page_mid["code"], "ok")
        self.assertEqual(page_mid["total_count"], 15)
        self.assertEqual([b["bundle_id"] for b in page_mid["bundles"]], ["bundle-011", "bundle-012"])
        self.assertEqual(page_mid["next_after"], "bundle-012")
        self.assertEqual(reads, [], f"expected zero disk re-reads on warm cursor, saw {reads}")

        reads.clear()
        with mock.patch.object(flight_store, "_read_regular_file_bounded", side_effect=counting_read):
            fail_one = control.call("flight.list", {"limit": 1, "outcome": "fail"})
        self.assertEqual(fail_one["code"], "ok")
        self.assertEqual(fail_one["total_count"], 5)
        self.assertEqual([b["bundle_id"] for b in fail_one["bundles"]], ["bundle-003"])
        self.assertEqual(fail_one["next_after"], "bundle-003")
        self.assertEqual(reads, [], f"expected zero disk re-reads on warm outcome filter, saw {reads}")

        pass_after = control.call("flight.list", {"limit": 2, "after": "bundle-007", "outcome": "pass"})
        self.assertEqual(pass_after["code"], "ok")
        self.assertEqual(pass_after["total_count"], 10)
        self.assertEqual([b["bundle_id"] for b in pass_after["bundles"]], ["bundle-008", "bundle-010"])
        self.assertEqual(pass_after["next_after"], "bundle-010")

        fail_end = control.call("flight.list", {"after": "bundle-015", "outcome": "fail"})
        self.assertEqual(fail_end["code"], "ok")
        self.assertEqual(fail_end["total_count"], 5)
        self.assertEqual(fail_end["bundles"], [])
        self.assertNotIn("next_after", fail_end)

        reads.clear()
        with mock.patch.object(flight_store, "_read_regular_file_bounded", side_effect=counting_read):
            missing = control.call("flight.list", {"after": "bundle-999"})
        self.assertEqual(missing["code"], "request_invalid")
        self.assertEqual(missing["detail"], "after_unknown")
        self.assertEqual(reads, [])

        # Cold store indexes disk once, then serves subsequent pages with zero disk re-reads.
        cold_store = flight_store.FlightBundleStore(state_dir)
        self.addCleanup(cold_store.close)
        reads.clear()
        with mock.patch.object(flight_store, "_read_regular_file_bounded", side_effect=counting_read):
            c_page, c_total, c_next, c_err = cold_store.list_summaries_page(limit=1, outcome="pass")
        self.assertIsNone(c_err)
        self.assertEqual(c_total, 10)
        self.assertEqual([b["bundle_id"] for b in c_page], ["bundle-001"])
        self.assertEqual(c_next, "bundle-001")
        self.assertEqual(len(reads), 15)
        reads.clear()
        with mock.patch.object(flight_store, "_read_regular_file_bounded", side_effect=counting_read):
            c_page2, c_total2, c_next2, c_err2 = cold_store.list_summaries_page(limit=1, after="bundle-001", outcome="pass")
        self.assertIsNone(c_err2)
        self.assertEqual(c_total2, 10)
        self.assertEqual([b["bundle_id"] for b in c_page2], ["bundle-002"])
        self.assertEqual(c_next2, "bundle-002")
        self.assertEqual(reads, [])

        # Corrupt 3 bundles outside the page window and verify exact total_count + incremental re-read only.
        bdir = state_dir / "flight" / "bundles"
        for idx in (2, 10, 11):
            (bdir / f"bundle-{idx:03d}.json").write_text("{corrupt", encoding="ascii")
        reads.clear()
        with mock.patch.object(flight_store, "_read_regular_file_bounded", side_effect=counting_read):
            corrupt_page = control.call("flight.list", {"limit": 1})
        self.assertEqual(corrupt_page["code"], "ok")
        self.assertEqual(corrupt_page["total_count"], 12)
        self.assertEqual([b["bundle_id"] for b in corrupt_page["bundles"]], ["bundle-001"])
        self.assertEqual(corrupt_page["next_after"], "bundle-001")
        self.assertEqual(sorted(reads), ["bundle-002.json", "bundle-010.json", "bundle-011.json"])

        corrupt_tail = control.call("flight.list", {"after": "bundle-015"})
        self.assertEqual(corrupt_tail["code"], "ok")
        self.assertEqual(corrupt_tail["total_count"], 12)
        self.assertEqual(corrupt_tail["bundles"], [])

        # Corrupt every bundle after bundle-001 and verify limit=1 omits bogus next_after.
        for idx in range(2, 16):
            (bdir / f"bundle-{idx:03d}.json").write_text("{corrupt", encoding="ascii")
        only_good = control.call("flight.list", {"limit": 1})
        self.assertEqual(only_good["code"], "ok")
        self.assertEqual([b["bundle_id"] for b in only_good["bundles"]], ["bundle-001"])
        self.assertNotIn("next_after", only_good)
        self.assertEqual(only_good["total_count"], 1)

    def test_grade_and_replay_refuse_name_refused_and_recursion_error_cleanly(self) -> None:
        tmpdir, _state, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        deep_json = ("[" * 2000) + ("]" * 2000)
        rec = control.call(
            "flight.record",
            {
                "bundle_id": "deep-json-001",
                "base_files": {"/deep.json": deep_json},
                "steps": [{"tool": "vfs.cat", "path": "/deep.json"}],
            },
        )
        self.assertEqual(rec["code"], "ok", rec)

        bad_path_rubric = {"rubric_id": "bad.v1", "checks": [{"check_id": "c1", "kind": "file_exists"}]}
        res_name = control.call("flight.grade", {"bundle_id": "deep-json-001", "rubric": bad_path_rubric})
        self.assertEqual(res_name["code"], "request_invalid")
        self.assertIn("NameRefused", res_name["detail"])

        traversal_rubric = {
            "rubric_id": "trav.v1",
            "checks": [{"check_id": "c1", "kind": "file_exists", "path": "../escape"}],
        }
        res_trav = control.call("flight.grade", {"bundle_id": "deep-json-001", "rubric": traversal_rubric})
        self.assertEqual(res_trav["code"], "request_invalid")

        svc = workspace_hooks.service_of(hooks)
        deep_rubric = {
            "rubric_id": "deep.v1",
            "checks": [{"check_id": "c1", "kind": "file_json_equals", "path": "/deep.json", "expected": []}],
        }
        with mock.patch.object(svc, "grade_bundle", side_effect=RecursionError("deep_json")):
            res_grade = control.call("flight.grade", {"bundle_id": "deep-json-001", "rubric": deep_rubric})
        self.assertEqual(res_grade["code"], "request_invalid")
        self.assertIn("RecursionError", res_grade["detail"])

        with mock.patch.object(svc, "replay_bundle", side_effect=RecursionError("deep_json")):
            res_replay = control.call("flight.replay", {"bundle_id": "deep-json-001", "rubric": deep_rubric})
        self.assertEqual(res_replay["code"], "request_invalid")
        self.assertIn("RecursionError", res_replay["detail"])

    def test_overwrite_promoted_bundle_returns_typed_conflict(self) -> None:
        tmpdir, _state, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        first = control.call(
            "flight.record",
            {
                "bundle_id": "prom-dup-001",
                "failed": True,
                "assistant_claim": "attempt one",
                "base_files": {"/a.txt": "v1\n"},
                "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
            },
        )
        self.assertEqual(first["code"], "ok", first)
        self.assertTrue(first["promoted"])

        # Identical promoted retry stays idempotent.
        same = control.call(
            "flight.record",
            {
                "bundle_id": "prom-dup-001",
                "failed": True,
                "assistant_claim": "attempt one",
                "base_files": {"/a.txt": "v1\n"},
                "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
            },
        )
        self.assertEqual(same["code"], "ok", same)

        # Conflicting overwrite of already-promoted bundle returns typed conflict.
        conflict_params = {
            "bundle_id": "prom-dup-001",
            "failed": True,
            "assistant_claim": "attempt two modified",
            "base_files": {"/a.txt": "v2\n"},
            "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
        }
        if _HAS_TURNLOG_LOCK:
            conflict = control.call("flight.record", conflict_params)
        else:
            # Simulated-Windows on POSIX hides fcntl and lacks msvcrt, so the
            # controller falls back to memory_only without an on-disk TurnLog.
            self.assertEqual(control.call("flight.status", {})["tbw1_backend"], "memory_only")
            with mock.patch.object(
                flight_recorder.RecordedSession,
                "finish",
                side_effect=turnlog.TurnConflict("turn_id_conflict"),
            ):
                conflict = control.call("flight.record", conflict_params)
        self.assertEqual(conflict["code"], "conflict", conflict)
        self.assertEqual(conflict["detail"], "bundle_already_promoted")
        self.assertEqual(conflict["bundle_id"], "prom-dup-001")
        query = control.call("flight.record", {"mode": "query", "run_id": "prom-dup-001"})
        self.assertEqual(query["code"], "ok", query)
        self.assertEqual(query["summary"]["post_state_hash"], first["post_hash"])
        svc = workspace_hooks.service_of(hooks)
        rec = svc._flight_ctrl._recorder
        self.assertIsNotNone(rec)
        self.assertEqual(rec._active_ram_bytes, {})
        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_live_snapshot_ram_bytes_no_leak_on_duplicate_or_error(self) -> None:
        with tempfile.TemporaryDirectory() as ws_tmp:
            ws_dir = pathlib.Path(ws_tmp)
            (ws_dir / "note.txt").write_text("hello world\n", encoding="utf-8")
            tmpdir, _state, hooks, control, _reg, _starter, context, store = _make_composed_daemon(
                workspace_roots=(ws_dir,),
            )
            self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
            self.assertEqual(control.call("flight.status", {})["code"], "ok")
            svc = workspace_hooks.service_of(hooks)
            ctrl = svc._flight_ctrl

            params = {"tenant": "t1", "engine": "claude_code", "prompt": "hi", "workspace_dir": str(ws_dir)}
            # 1) Duplicate token overwrite in on_run_pre_start must not double-count RAM.
            ctrl.on_run_pre_start("before", "tok-dup", params)
            ram_once = ctrl._live_snapshot_ram_bytes
            self.assertGreater(ram_once, 0)
            ctrl.on_run_pre_start("before", "tok-dup", params)
            self.assertEqual(ctrl._live_snapshot_ram_bytes, ram_once)
            ctrl.on_run_pre_start("after", "tok-dup", params)
            self.assertEqual(ctrl._live_snapshot_ram_bytes, 0)

            # 2) Error during tokens.append rolls back _live_snapshot_ram_bytes cleanly.
            ctrl._pre_start_local.tokens = _FaultyList()
            with self.assertRaises(RuntimeError):
                ctrl.on_run_pre_start("before", "tok-err", params)
            self.assertEqual(ctrl._live_snapshot_ram_bytes, 0)
            self.assertNotIn("tok-err", ctrl._pre_start_snapshots)
            ctrl._pre_start_local.tokens = []

            # 3) Duplicate run.start for same run_id subtracts prior live snapshot RAM.
            ctrl.on_run_pre_start("before", "tok-r1", params)
            start_ans = {"code": "started", "run": {"run_id": "run-dup-1", "tenant": "t1", "engine": "claude_code", "state": "running"}}
            ctrl.on_run_event("run.start", params, start_ans)
            live_ram_once = ctrl._live_snapshot_ram_bytes
            self.assertGreater(live_ram_once, 0)

            ctrl.on_run_pre_start("before", "tok-r2", params)
            ctrl.on_run_event("run.start", params, start_ans)
            self.assertEqual(ctrl._live_snapshot_ram_bytes, live_ram_once)

            # 4) Terminal start_failed on same run_id also releases prior live snapshot RAM.
            fail_ans = {"code": "start_failed", "run": {"run_id": "run-dup-1", "tenant": "t1", "engine": "claude_code", "state": "start_failed"}}
            ctrl.on_run_event("run.start", params, fail_ans)
            self.assertEqual(ctrl._live_snapshot_ram_bytes, 0)

    def test_sidecar_lock_normalizes_case_on_windows_and_concurrent_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            upper = os.path.join(tmp, "Daemon-TurnLog.sqlite3")
            lower = os.path.join(tmp, "daemon-turnlog.sqlite3")
            with mock.patch.object(os.path, "normcase", side_effect=lambda s: s.lower()) as mock_normcase:
                lock_a = dwpd_retry.sidecar_lock(upper)
                lock_b = dwpd_retry.sidecar_lock(lower)
            self.assertEqual(mock_normcase.call_count, 2)
            self.assertIs(lock_a, lock_b)
            # Real Windows binds os.path to ntpath (case-folding); simulated-Windows keeps posixpath.
            if os.name == "nt" and os.path.normcase("A") == "a":
                self.assertIs(dwpd_retry.sidecar_lock(upper), dwpd_retry.sidecar_lock(lower))
                self.assertIs(
                    dwpd_retry.sidecar_lock(upper.replace("\\", "/")),
                    dwpd_retry.sidecar_lock(lower),
                )

        # Free-threaded concurrent flight.list(limit=1) + flight.record sanity check.
        tmpdir, _state, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
        for idx in range(6):
            ans = control.call(
                "flight.record",
                {"bundle_id": f"conc-{idx:03d}", "base_files": {"/k.txt": f"{idx}\n"}, "steps": [{"tool": "vfs.cat", "path": "/k.txt"}]},
            )
            self.assertEqual(ans["code"], "ok")

        def worker(i: int) -> str:
            res = control.call("flight.list", {"limit": 1})
            return res["code"]

        with ThreadPoolExecutor(max_workers=6) as pool:
            codes = list(pool.map(worker, range(24)))
        self.assertEqual(codes, ["ok"] * 24)

    def test_oversized_bundle_file_is_skipped_across_all_list_queries(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        for idx in range(1, 7):
            ans = control.call(
                "flight.record",
                {
                    "bundle_id": f"ov-{idx:03d}",
                    "failed": (idx % 3 == 0),
                    "base_files": {"/a.txt": f"v-{idx}\n"},
                    "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)

        # Replace ov-003.json with a real oversized file (> MAX_BUNDLE_FILE_BYTES).
        oversized = state_dir / "flight" / "bundles" / "ov-003.json"
        with oversized.open("wb") as fh:
            fh.truncate(flight_store.MAX_BUNDLE_FILE_BYTES + 1)

        all_res = control.call("flight.list", {})
        self.assertEqual(all_res["code"], "ok", all_res)
        self.assertEqual(all_res["total_count"], 5)
        self.assertEqual([b["bundle_id"] for b in all_res["bundles"]], ["ov-001", "ov-002", "ov-004", "ov-005", "ov-006"])

        lim_res = control.call("flight.list", {"limit": 1})
        self.assertEqual(lim_res["code"], "ok", lim_res)
        self.assertEqual(lim_res["total_count"], 5)
        self.assertEqual([b["bundle_id"] for b in lim_res["bundles"]], ["ov-001"])
        self.assertEqual(lim_res["next_after"], "ov-001")

        fail_res = control.call("flight.list", {"outcome": "fail"})
        self.assertEqual(fail_res["code"], "ok", fail_res)
        self.assertEqual(fail_res["total_count"], 1)
        self.assertEqual([b["bundle_id"] for b in fail_res["bundles"]], ["ov-006"])

        after_res = control.call("flight.list", {"after": "ov-002"})
        self.assertEqual(after_res["code"], "ok", after_res)
        self.assertEqual(after_res["total_count"], 5)
        self.assertEqual([b["bundle_id"] for b in after_res["bundles"]], ["ov-004", "ov-005", "ov-006"])

        after_bad = control.call("flight.list", {"after": "ov-003"})
        self.assertEqual(after_bad["code"], "request_invalid")
        self.assertEqual(after_bad["detail"], "after_unknown")

    def test_transient_read_oserror_does_not_poison_summary_cache(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        for idx in range(1, 7):
            ans = control.call(
                "flight.record",
                {
                    "bundle_id": f"tr-{idx:03d}",
                    "base_files": {"/a.txt": f"v-{idx}\n"},
                    "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)

        # Clear summary cache so the next list reads from disk; inject one transient EMFILE on tr-004.
        svc = workspace_hooks.service_of(hooks)
        fstore = svc._flight_ctrl._store
        fstore._summary_cache.clear()
        real_read = flight_store._read_regular_file_bounded
        injected = [False]

        def flaky_read(path, max_bytes):
            if not injected[0] and path.name == "tr-004.json":
                injected[0] = True
                raise OSError(errno.EMFILE, "too many open files")
            return real_read(path, max_bytes)

        with mock.patch.object(flight_store, "_read_regular_file_bounded", side_effect=flaky_read):
            during = control.call("flight.list", {})
        self.assertTrue(injected[0])
        self.assertEqual(during["code"], "ok", during)
        self.assertEqual(during["total_count"], 5)
        self.assertNotIn("tr-004", [b["bundle_id"] for b in during["bundles"]])
        self.assertNotIn("tr-004", fstore._summary_cache)

        # Immediately after the transient fault clears, tr-004 and cursor pagination recover cleanly.
        after_clear = control.call("flight.list", {})
        self.assertEqual(after_clear["code"], "ok", after_clear)
        self.assertEqual(after_clear["total_count"], 6)
        self.assertIn("tr-004", [b["bundle_id"] for b in after_clear["bundles"]])

        cursor_ok = control.call("flight.list", {"after": "tr-004"})
        self.assertEqual(cursor_ok["code"], "ok", cursor_ok)
        self.assertEqual(cursor_ok["total_count"], 6)
        self.assertEqual([b["bundle_id"] for b in cursor_ok["bundles"]], ["tr-005", "tr-006"])

    def test_summary_cache_bounded_and_accounted_on_write_and_cold_list(self) -> None:
        def deep_size(obj) -> int:
            seen: set[int] = set()
            stack = [obj]
            total = 0
            while stack:
                cur = stack.pop()
                oid = id(cur)
                if oid in seen:
                    continue
                seen.add(oid)
                total += sys.getsizeof(cur)
                if isinstance(cur, dict):
                    for k, v in cur.items():
                        stack.append(k)
                        stack.append(v)
                elif isinstance(cur, (list, tuple, set, frozenset)):
                    stack.extend(cur)
            return total

        # 1) Tight 1024-byte cap across 30 bundles: summary cache retains 0 oversized summaries.
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon(
            flight_budget_bytes=500_000,
            max_cache_ram_bytes=1024,
        )
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
        self.assertEqual(control.call("flight.status", {})["code"], "ok")
        ctrl = workspace_hooks.service_of(hooks)._flight_ctrl
        fstore = ctrl._store
        for idx in range(30):
            ans = control.call(
                "flight.record",
                {
                    "bundle_id": f"tight-{idx:03d}",
                    "base_files": {"/a.txt": f"payload-{idx}\n"},
                    "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)
            self.assertLessEqual(fstore.summary_cache_bytes, 1024)
            self.assertLessEqual(ctrl._cache_ram_bytes + fstore.summary_cache_bytes, 1024)

        self.assertEqual(len(fstore._summary_cache), 0)
        self.assertEqual(fstore.summary_cache_bytes, 0)
        st = control.call("flight.status", {})
        self.assertEqual(st["code"], "ok")
        self.assertLessEqual(st["cache_ram_bytes"], 1024)
        self.assertEqual(st["cache_ram_bytes"], ctrl._cache_ram_bytes + fstore.summary_cache_bytes)

        listed = control.call("flight.list", {"limit": 2})
        self.assertEqual(listed["code"], "ok")
        self.assertEqual(listed["total_count"], 30)
        self.assertEqual(len(listed["bundles"]), 2)
        self.assertEqual(fstore.summary_cache_bytes, 0)
        self.assertLessEqual(control.call("flight.status", {})["cache_ram_bytes"], 1024)

        # 2) Cold listing with explicit summary budget enforces byte bound mid-scan and post-scan.
        cold_cap = 6000
        cold = flight_store.FlightBundleStore(state_dir, budget_bytes=500_000, max_summary_cache_bytes=cold_cap)
        self.addCleanup(cold.close)
        peak_bytes = [0]
        orig_put = cold._summary_cache.put_entry

        def observing_put(*args, **kwargs):
            res = orig_put(*args, **kwargs)
            peak_bytes[0] = max(peak_bytes[0], cold._summary_cache.bytes_used)
            return res

        with mock.patch.object(cold._summary_cache, "put_entry", side_effect=observing_put):
            c_page, c_total, c_next, c_err = cold.list_summaries_page(limit=2)
        self.assertIsNone(c_err)
        self.assertEqual(c_total, 30)
        self.assertEqual(len(c_page), 2)
        self.assertIsNotNone(c_next)
        self.assertGreater(cold.summary_cache_bytes, 0)
        self.assertLessEqual(peak_bytes[0], cold_cap)
        self.assertLessEqual(cold.summary_cache_bytes, cold_cap)
        self.assertLessEqual(deep_size(cold._summary_cache), cold_cap)

        # Corrupt files (negative cache entries) are also byte-accounted and bounded.
        bdir = state_dir / "flight" / "bundles"
        for idx in range(40):
            (bdir / f"bad-{idx:03d}.json").write_text("{corrupt", encoding="ascii")
        _p2, c_total2, _n2, c_err2 = cold.list_summaries_page(limit=1)
        self.assertIsNone(c_err2)
        self.assertEqual(c_total2, 30)
        self.assertLessEqual(cold.summary_cache_bytes, cold_cap)
        cold.close()
        self.assertEqual(cold.summary_cache_bytes, 0)
        self.assertEqual(len(cold._summary_cache), 0)

        # 3) Mid-sized shared cap accounts bundle + summary RAM together and handles wide touched_paths.
        mid_cap = 8192
        tmpdir2, _state2, hooks2, control2, _r2, _s2, ctx2, store2 = _make_composed_daemon(
            flight_budget_bytes=500_000,
            max_cache_ram_bytes=mid_cap,
        )
        self.addCleanup(_shutdown_harness, tmpdir2, hooks2, ctx2, store2)
        self.assertEqual(control2.call("flight.status", {})["code"], "ok")
        ctrl2 = workspace_hooks.service_of(hooks2)._flight_ctrl
        fstore2 = ctrl2._store
        for idx in range(20):
            ans = control2.call(
                "flight.record",
                {
                    "bundle_id": f"mid-{idx:03d}",
                    "base_files": {"/a.txt": f"m-{idx}\n"},
                    "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)
            st_mid = control2.call("flight.status", {})
            self.assertEqual(st_mid["cache_ram_bytes"], ctrl2._cache_ram_bytes + fstore2.summary_cache_bytes)
            self.assertLessEqual(st_mid["cache_ram_bytes"], mid_cap)

        self.assertGreater(fstore2.summary_cache_bytes, 0)
        self.assertLessEqual(deep_size(fstore2._summary_cache), mid_cap)
        # Wide touched_paths summary (> mid_cap) is not cached and never breaches mid_cap.
        wide_files = {f"/dir_{i:02d}/nested_path_entry_{i:03d}.txt": "x\n" for i in range(120)}
        wide_steps = [{"tool": "vfs.cat", "path": p} for p in sorted(wide_files)]
        wide_ans = control2.call(
            "flight.record",
            {"bundle_id": "mid-wide", "base_files": wide_files, "steps": wide_steps},
        )
        self.assertEqual(wide_ans["code"], "ok", wide_ans)
        self.assertNotIn("mid-wide", fstore2._summary_cache)
        st_wide = control2.call("flight.status", {})
        self.assertEqual(st_wide["cache_ram_bytes"], ctrl2._cache_ram_bytes + fstore2.summary_cache_bytes)
        self.assertLessEqual(st_wide["cache_ram_bytes"], mid_cap)
        mid_list = control2.call("flight.list", {"limit": 5})
        self.assertEqual(mid_list["code"], "ok")
        self.assertEqual(mid_list["total_count"], 21)
        self.assertLessEqual(control2.call("flight.status", {})["cache_ram_bytes"], mid_cap)


if __name__ == "__main__":
    unittest.main()
