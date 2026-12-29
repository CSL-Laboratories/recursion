"""Write-before-evict durability, strict accounting, short-write, and 3.14t tests for FlightBundleStore."""

from __future__ import annotations

import contextlib
import errno
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core.workspace import _durable_io as dio
from recursion_core.workspace import _flight_control as flight_control
from recursion_core.workspace import _flight_store as flight_store
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace import _types as ws_types


def _sample_bundle(run_id: str, claim: str) -> ws_types.FlightBundle:
    amb = ws_types.AmbientBoundary.create()
    h = persist.compute_touched_tree_digest({}, {}, ())
    bnd = ws_types.BoundarySnapshot(
        pre_state_hash=h, post_state_hash=h, boundary_pre_hash=h, boundary_post_hash=h,
        pre_generation=0, post_generation=0, total_workspace_files=0,
        read_set=(), write_set=(), read_pre_values={}, write_pre_values={},
        write_post_values={}, content_blobs={}, dir_listings=(),
    )
    return ws_types.FlightBundle(
        schema=ws_types.BUNDLE_SCHEMA, run_id=run_id, outcome="pass", hard_task=False,
        ambient_boundary=amb, boundary=bnd, steps=(), assistant_claim=claim, cot_trace="",
        t0_mount=None, t0_head=None, post_head=None, persisted_turn_seqs=(), partial_workspace=True,
    )


def _payload(seq: int, size: int) -> bytes:
    head = f'{{"recorded_seq":{seq},"pad":"'.encode("ascii")
    tail = b'"}\n'
    pad_len = max(0, size - len(head) - len(tail))
    return head + (b"x" * pad_len) + tail


class FlightStoreWriteOrderDurabilityTests(unittest.TestCase):
    def _make_store(self, path: Path, budget: int = 4096, *, key: bool = True) -> flight_store.FlightBundleStore:
        path.mkdir(parents=True, exist_ok=True)
        store = flight_store.FlightBundleStore(path, budget_bytes=budget)
        self.addCleanup(store.close)
        if key:
            store.get_or_create_hmac_key()
        return store

    def _assert_tracked_exact(self, store: flight_store.FlightBundleStore, budget: int | None = None) -> int:
        tracked = store._tracked_bytes
        disk = store.total_flight_bytes()
        self.assertEqual(tracked, disk)
        if budget is not None:
            self.assertLessEqual(disk, budget)
        return disk

    def test_enospc_after_partial_write_preserves_prior_and_same_path_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            budget = 4096
            store = self._make_store(Path(tmp), budget)

            blob1, blob2, blob3 = _payload(1, 1800), _payload(2, 1800), _payload(3, 1800)
            self.assertEqual(store.write_bundle("b-001", blob1, recorded_seq=1), (True, "ok", 0))
            self.assertEqual(store.write_bundle("b-002", blob2, recorded_seq=2), (True, "ok", 0))
            assert store.bundles_dir is not None

            before_bytes = store.total_flight_bytes()
            before_index = dict(store._index)
            evicted_cb: list[str] = []
            real_write = os.write

            # 1. New-bundle write fails with ENOSPC AFTER writing 100 real bytes.
            write_calls = 0

            def partial_then_enospc(fd: int, buf) -> int:
                nonlocal write_calls
                write_calls += 1
                if write_calls == 1:
                    return real_write(fd, bytes(buf[:100]))
                raise OSError(errno.ENOSPC, "no space left on device")

            with mock.patch.object(os, "write", side_effect=partial_then_enospc), self.assertRaises(OSError) as ctx:
                store.write_bundle("b-003", blob3, recorded_seq=3, on_evict=evicted_cb.append)
            self.assertEqual((ctx.exception.errno, write_calls), (errno.ENOSPC, 2))
            self.assertFalse((store.bundles_dir / "b-003.json").exists())
            self.assertEqual((store.bundles_dir / "b-001.json").read_bytes(), blob1)
            self.assertEqual((store.bundles_dir / "b-002.json").read_bytes(), blob2)
            self.assertEqual((evicted_cb, store.evicted_count), ([], 0))
            self.assertEqual(set(store._index), set(before_index))
            self.assertEqual(self._assert_tracked_exact(store), before_bytes)
            self.assertEqual([p for p in store.bundles_dir.iterdir() if p.name.endswith(".tmp")], [])

            # 2. Same-path overwrite failing with ENOSPC after partial write keeps prior contents intact.
            write_calls = 0
            with mock.patch.object(os, "write", side_effect=partial_then_enospc), self.assertRaises(OSError) as sctx:
                store.write_bundle("b-001", _payload(9, 2500), recorded_seq=9, on_evict=evicted_cb.append)
            self.assertEqual(sctx.exception.errno, errno.ENOSPC)
            self.assertEqual((store.bundles_dir / "b-001.json").read_bytes(), blob1)
            self.assertEqual(evicted_cb, [])
            self.assertEqual(self._assert_tracked_exact(store), before_bytes)

            # 3. Healthy write succeeds, evicts b-001, and tracked bytes match before reconciliation.
            ok, reason, evicted_n = store.write_bundle("b-003", blob3, recorded_seq=3, on_evict=evicted_cb.append)
            self.assertTrue(ok, reason)
            self.assertEqual((evicted_n, evicted_cb), (1, ["b-001"]))
            self.assertFalse((store.bundles_dir / "b-001.json").exists())
            self._assert_tracked_exact(store, budget)

    def test_fsync_pre_replace_post_rename_dir_fsync_and_failed_cleanup(self) -> None:
        for stage in ("fsync", "replace_pre", "failed_cleanup", "post_rename_dir_fsync", "same_path_post_rename"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp:
                store = self._make_store(Path(tmp), 4096)
                blob1, blob2, blob3 = _payload(1, 2000), _payload(2, 1700), _payload(3, 1900)
                self.assertEqual(store.write_bundle("old-1", blob1, recorded_seq=1), (True, "ok", 0))
                self.assertEqual(store.write_bundle("old-2", blob2, recorded_seq=2), (True, "ok", 0))
                assert store.bundles_dir is not None
                before_bytes = store.total_flight_bytes()
                evicted_cb: list[str] = []

                if stage == "fsync":
                    err = dio.DurableIOError.from_error("sync io", "E_DIO_TAINTED_EIO", OSError(errno.EIO, "sync"))

                    def fail_sync(_fd: int, *, latch):
                        latch.taint(OSError(errno.EIO, "sync"))
                        raise err

                    with mock.patch.object(flight_store, "fsync_or_taint", side_effect=fail_sync), self.assertRaises(dio.DurableIOError):
                        store.write_bundle("new-3", blob3, recorded_seq=3, on_evict=evicted_cb.append)
                    self.assertEqual(self._assert_tracked_exact(store), before_bytes)
                    self.assertFalse((store.bundles_dir / "new-3.json").exists())
                    self.assertEqual([p for p in store.bundles_dir.iterdir() if p.name.endswith(".tmp")], [])

                elif stage == "replace_pre":
                    with mock.patch.object(flight_store, "_replace_atomic_retry", side_effect=OSError(errno.EIO, "pre-rename")), self.assertRaises(OSError):
                        store.write_bundle("new-3", blob3, recorded_seq=3, on_evict=evicted_cb.append)
                    self.assertEqual(self._assert_tracked_exact(store), before_bytes)
                    self.assertFalse((store.bundles_dir / "new-3.json").exists())
                    self.assertEqual([p for p in store.bundles_dir.iterdir() if p.name.endswith(".tmp")], [])

                elif stage == "failed_cleanup":
                    real_write, real_unlink, calls = os.write, os.unlink, 0

                    def partial_fail(fd: int, buf) -> int:
                        nonlocal calls
                        calls += 1
                        if calls == 1: return real_write(fd, bytes(buf[:120]))
                        raise OSError(errno.ENOSPC, "disk full")

                    def fail_tmp_unlink(path, *args, **kwargs):
                        if str(path).endswith(".tmp"): raise PermissionError("locked temp")
                        return real_unlink(path, *args, **kwargs)

                    with mock.patch.object(os, "write", side_effect=partial_fail), mock.patch.object(os, "unlink", side_effect=fail_tmp_unlink), self.assertRaises(OSError):
                        store.write_bundle("new-3", blob3, recorded_seq=3, on_evict=evicted_cb.append)
                    self.assertIsNone(store._tracked_bytes)
                    self.assertGreater(store.total_flight_bytes(), before_bytes)
                    self.assertTrue((store.bundles_dir / "old-1.json").is_file() and (store.bundles_dir / "old-2.json").is_file())

                elif stage == "post_rename_dir_fsync":
                    def replace_then_fail_dir_sync(src: Path, dst: Path, *, latch=None) -> None:
                        os.replace(src, dst)
                        raise OSError(errno.EIO, "dir fsync failed")

                    with mock.patch.object(flight_store, "_replace_atomic_retry", side_effect=replace_then_fail_dir_sync), self.assertRaises(OSError):
                        store.write_bundle("new-3", blob3, recorded_seq=3, on_evict=evicted_cb.append)
                    self.assertTrue((store.bundles_dir / "new-3.json").is_file())
                    self.assertIsNone(store._tracked_bytes)
                    self.assertFalse(store._indexed)
                    self.assertEqual(store.total_flight_bytes(), before_bytes + len(blob3))
                    ok, reason, ev = store.write_bundle("new-4", _payload(4, 500), recorded_seq=4)
                    self.assertTrue(ok, reason)
                    self.assertGreaterEqual(ev, 1)
                    self._assert_tracked_exact(store, 4096)

                else:
                    def replace_then_fail_dir_sync_same(src: Path, dst: Path, *, latch=None) -> None:
                        os.replace(src, dst)
                        raise OSError(errno.EIO, "dir fsync failed")

                    replacement = _payload(9, 2200)
                    with mock.patch.object(flight_store, "_replace_atomic_retry", side_effect=replace_then_fail_dir_sync_same), self.assertRaises(OSError):
                        store.write_bundle("old-1", replacement, recorded_seq=9, on_evict=evicted_cb.append)
                    self.assertIsNone(store._tracked_bytes)
                    self.assertFalse(store._indexed)
                    self.assertEqual((store.bundles_dir / "old-1.json").read_bytes(), replacement)
                    self.assertEqual(store.total_flight_bytes(), before_bytes - len(blob1) + len(replacement))

                self.assertEqual(evicted_cb, [])

    def test_failed_eviction_unlink_enforces_budget_and_rolls_back_new_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            budget = 4096
            store = self._make_store(Path(tmp), budget)
            self.assertEqual(store.write_bundle("b-001", _payload(1, 1800), recorded_seq=1), (True, "ok", 0))
            self.assertEqual(store.write_bundle("b-002", _payload(2, 1800), recorded_seq=2), (True, "ok", 0))
            assert store.bundles_dir is not None
            before_bytes, real_unlink = store.total_flight_bytes(), os.unlink

            def deny_old_unlinks(path, *args, **kwargs):
                if os.path.basename(os.fspath(path)) in ("b-001.json", "b-002.json"):
                    raise PermissionError("locked bundle")
                return real_unlink(path, *args, **kwargs)

            # 1. New bundle rolled back when eviction cannot restore budget.
            evicted_cb: list[str] = []
            with mock.patch.object(os, "unlink", side_effect=deny_old_unlinks):
                res = store.write_bundle("b-003", _payload(3, 1800), recorded_seq=3, on_evict=evicted_cb.append)
            self.assertEqual((res, evicted_cb), ((False, "flight_ring_budget_exhausted", 0), []))
            self.assertFalse((store.bundles_dir / "b-003.json").exists())
            self.assertNotIn("b-003", store._index)
            self.assertEqual(self._assert_tracked_exact(store, budget), before_bytes)

            # 2. Same-path overwrite cannot silently report ok when post-replace eviction fails over budget.
            with mock.patch.object(os, "unlink", side_effect=deny_old_unlinks):
                res_same = store.write_bundle("b-001", _payload(4, 2600), recorded_seq=4)
            self.assertEqual(res_same, (False, "flight_ring_budget_exhausted", 0))
            self.assertIsNone(store._tracked_bytes)
            self.assertGreater(store.total_flight_bytes(), budget)

            # 3. Standalone evict_to_fit raises after delivering callbacks when failed unlinks leave store over budget.
            big_sd = Path(tmp) / "over_budget"
            seed_store = self._make_store(big_sd, 8192, key=False)
            for idx in range(1, 5):
                self.assertTrue(seed_store.write_bundle(f"u-{idx:03d}", _payload(idx, 1500), recorded_seq=idx)[0])
            tight = self._make_store(big_sd, 4096, key=False)
            tight_cb: list[str] = []

            def lock_three(path, *args, **kwargs):
                if os.path.basename(os.fspath(path)) in ("u-002.json", "u-003.json", "u-004.json"):
                    raise PermissionError("locked bundle")
                return real_unlink(path, *args, **kwargs)

            with mock.patch.object(os, "unlink", side_effect=lock_three), self.assertRaises(PermissionError):
                tight.evict_to_fit(0, on_evict=tight_cb.append)
            self.assertEqual(tight_cb, ["u-001"])
            self.assertIsNone(tight._tracked_bytes)
            self.assertGreater(tight.total_flight_bytes(), 4096)
            for locked_id in ("u-002", "u-003", "u-004"):
                self.assertIn(locked_id, tight._index)

            # 4. Controller regression: pre-rename replacement failure on same-path overwrite preserves peers & cache.
            ctrl_sd = Path(tmp) / "ctrl_state"
            ctrl_sd.mkdir()
            svc = type("_Svc", (), {"_state_dir": ctrl_sd, "ready": True})()
            ctrl = flight_control.DaemonFlightController(svc, budget_bytes=4096)
            ctrl.prepare(None)
            self.addCleanup(ctrl.stop, None)
            rcpt = ws_types.PromotionReceipt("same-1", "pass", False, "test", 0, (), 0)
            ok1, rsn1, m1 = ctrl._commit_bundle("same-1", _sample_bundle("same-1", "a" * 500), rcpt, source="test")
            ok2, rsn2, _m2 = ctrl._commit_bundle("other-2", _sample_bundle("other-2", "b" * 500), rcpt, source="test")
            self.assertTrue(ok1 and ok2, (rsn1, rsn2))
            self.assertIn("same-1", ctrl._bundles)
            self.assertIn("other-2", ctrl._bundles)
            assert ctrl._store.bundles_dir is not None

            with mock.patch.object(flight_store, "_replace_atomic_retry", side_effect=OSError(errno.EIO, "pre-rename")):
                with self.assertRaises(OSError):
                    ctrl._commit_bundle("same-1", _sample_bundle("same-1", "c" * 1600), rcpt, source="test")
            self.assertTrue((ctrl._store.bundles_dir / "same-1.json").is_file())
            self.assertTrue((ctrl._store.bundles_dir / "other-2.json").is_file())
            for bid, expected_claim in (("same-1", "a" * 500), ("other-2", "b" * 500)):
                cb, _cr, _cm, cerr = ctrl._load_bundle(bid, cold_reload=False)
                db, _dr, _dm, derr = ctrl._load_bundle(bid, cold_reload=True)
                self.assertIsNone(cerr)
                self.assertIsNone(derr)
                assert cb is not None and db is not None
                self.assertEqual((cb.assistant_claim, db.assistant_claim), (expected_claim, expected_claim))
            self.assertLessEqual(ctrl._store.total_flight_bytes(), 4096)

            # 5. Controller regression: post-replace eviction failure drops stale target cache so cached == cold reads.
            ok_re, rsn_re, _ = ctrl._commit_bundle("same-1", _sample_bundle("same-1", "a" * 500), rcpt, source="test")
            self.assertTrue(ok_re, rsn_re)
            self.assertIn("same-1", ctrl._bundles)

            def lock_other(path, *args, **kwargs):
                if os.path.basename(os.fspath(path)) == "other-2.json":
                    raise PermissionError("locked other")
                return real_unlink(path, *args, **kwargs)

            with mock.patch.object(os, "unlink", side_effect=lock_other):
                ok3, rsn3, m3 = ctrl._commit_bundle("same-1", _sample_bundle("same-1", "c" * 1600), rcpt, source="test")
            self.assertEqual((ok3, rsn3), (False, "flight_ring_budget_exhausted"))
            self.assertNotIn("same-1", ctrl._bundles)
            cached_b, _cr, cached_m, cerr = ctrl._load_bundle("same-1", cold_reload=False)
            disk_b, _dr, disk_m, derr = ctrl._load_bundle("same-1", cold_reload=True)
            self.assertIsNone(cerr)
            self.assertIsNone(derr)
            assert cached_b is not None and disk_b is not None and cached_m is not None and disk_m is not None
            self.assertEqual((cached_b.assistant_claim, disk_b.assistant_claim), ("c" * 1600, "c" * 1600))
            self.assertEqual((cached_m["size_bytes"], disk_m["size_bytes"]), (m3["size_bytes"], m3["size_bytes"]))
            self.assertGreater(m3["size_bytes"], m1["size_bytes"])

            # 6. Controller regression: case-only replacement (same-1 -> SAME-1) on case-insensitive POSIX/NTFS
            # evicts stale case-folded cache entry on failed peer eviction so cached and cold reads agree.
            ci_sd = Path(tmp) / "ctrl_ci_state"
            ci_sd.mkdir()
            ci_ctrl = flight_control.DaemonFlightController(type("_S", (), {"_state_dir": ci_sd, "ready": True})(), budget_bytes=4096)
            ci_ctrl.prepare(None)
            self.addCleanup(ci_ctrl.stop, None)
            self.assertTrue(ci_ctrl._commit_bundle("same-1", _sample_bundle("same-1", "a" * 500), rcpt, source="test")[0])
            self.assertTrue(ci_ctrl._commit_bundle("other-2", _sample_bundle("other-2", "b" * 500), rcpt, source="test")[0])
            assert ci_ctrl._store.bundles_dir is not None
            lo_p, hi_p = ci_ctrl._store.bundles_dir / "same-1.json", ci_ctrl._store.bundles_dir / "SAME-1.json"
            orig_lstat, orig_replace, orig_open = os.lstat, os.replace, os.open
            alias_map = (lambda p: lo_p if Path(p) == hi_p else p) if not hi_p.exists() else (lambda p: p)
            with (
                mock.patch.object(os, "unlink", side_effect=lock_other),
                mock.patch.object(os, "lstat", side_effect=lambda p, *a, **kw: orig_lstat(alias_map(p), *a, **kw)),
                mock.patch.object(os, "replace", side_effect=lambda s, d: orig_replace(s, alias_map(d))),
                mock.patch.object(os, "open", side_effect=lambda p, *a, **kw: orig_open(os.fspath(alias_map(p)), *a, **kw)),
            ):
                ok_ci, rsn_ci, _ = ci_ctrl._commit_bundle("SAME-1", _sample_bundle("SAME-1", "c" * 1600), rcpt, source="test")
                self.assertEqual((ok_ci, rsn_ci), (False, "flight_ring_budget_exhausted"))
                self.assertNotIn("same-1", ci_ctrl._bundles)
                self.assertEqual(ci_ctrl._load_bundle("same-1", cold_reload=False)[3], ci_ctrl._load_bundle("same-1", cold_reload=True)[3])
                self.assertEqual(ci_ctrl._load_bundle("same-1", cold_reload=False)[3]["detail"], "bundle_id_mismatch")
                hi_cached, _, _, hi_cerr = ci_ctrl._load_bundle("SAME-1", cold_reload=False)
                hi_cold, _, _, hi_derr = ci_ctrl._load_bundle("SAME-1", cold_reload=True)
                self.assertIsNone(hi_cerr)
                self.assertIsNone(hi_derr)
                assert hi_cached is not None and hi_cold is not None
                self.assertEqual((hi_cached.assistant_claim, hi_cold.assistant_claim), ("c" * 1600, "c" * 1600))

    def test_case_insensitive_and_samefile_overwrite_protects_published_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            budget = 4096
            store = flight_store.FlightBundleStore(state_dir, budget_bytes=budget)
            self.addCleanup(store.close)
            store.get_or_create_hmac_key()

            self.assertEqual(store.write_bundle("a", _payload(1, 1800), recorded_seq=1), (True, "ok", 0))
            self.assertEqual(store.write_bundle("b", _payload(2, 1800), recorded_seq=2), (True, "ok", 0))
            assert store.bundles_dir is not None

            a_path = store.bundles_dir / "a.json"
            upper_path = store.bundles_dir / "A.json"
            is_case_insensitive_fs = upper_path.exists() and os.path.samefile(a_path, upper_path)
            new_blob = _payload(3, 2600)
            evicted_cb: list[str] = []
            # Under simulated Windows (os.name == "nt" on posixpath), mirror ntpath.normcase folding
            # across both real case-insensitive disks (e.g. macOS APFS) and the POSIX shim path.
            need_nt_norm = os.name == "nt" and os.path.normcase("A") != os.path.normcase("a")
            norm_cm = (
                mock.patch.object(os.path, "normcase", side_effect=lambda p: os.fspath(p).lower())
                if need_nt_norm else contextlib.nullcontext()
            )
            with norm_cm:
                if is_case_insensitive_fs:
                    ok, reason, ev = store.write_bundle("A", new_blob, recorded_seq=3, on_evict=evicted_cb.append)
                    self.assertTrue(ok, reason)
                    self.assertEqual(ev, 1)
                    self.assertEqual(evicted_cb, ["b"])
                    self.assertTrue(upper_path.is_file())
                    self.assertEqual(upper_path.read_bytes(), new_blob)
                    self.assertFalse((store.bundles_dir / "b.json").exists())
                    self.assertIn("A", store._index)
                    self.assertNotIn("a", store._index)
                    tracked_before = store._tracked_bytes
                    disk_after = store.total_flight_bytes()
                    self.assertEqual(tracked_before, disk_after)
                    self.assertLessEqual(disk_after, budget)
                else:
                    orig_replace = os.replace
                    orig_lstat = os.lstat

                    def ci_lstat(path, *args, **kwargs):
                        if Path(path) == upper_path:
                            return orig_lstat(a_path, *args, **kwargs)
                        return orig_lstat(path, *args, **kwargs)

                    def ci_replace(src, dst):
                        if Path(dst) == upper_path:
                            return orig_replace(src, a_path)
                        return orig_replace(src, dst)

                    with (
                        mock.patch.object(os, "lstat", side_effect=ci_lstat),
                        mock.patch.object(os, "replace", side_effect=ci_replace),
                    ):
                        ok, reason, ev = store.write_bundle("A", new_blob, recorded_seq=3, on_evict=evicted_cb.append)
                    self.assertTrue(ok, reason)
                    self.assertEqual(ev, 1)
                    self.assertEqual(evicted_cb, ["b"])
                    self.assertTrue(a_path.is_file())
                    self.assertEqual(a_path.read_bytes(), new_blob)
                    self.assertFalse((store.bundles_dir / "b.json").exists())
                    self.assertIn("A", store._index)
                    self.assertNotIn("a", store._index)
                    tracked_before = store._tracked_bytes
                    disk_after = store.total_flight_bytes()
                    self.assertEqual(tracked_before, disk_after)
                    self.assertLessEqual(disk_after, budget)
                    # Also verify normcase alias guard directly on POSIX.
                    with mock.patch.object(os.path, "normcase", side_effect=str.lower):
                        self.assertTrue(
                            flight_store._same_bundle_path(a_path, None, upper_path, orig_lstat(a_path)),
                        )

    def test_candidate_stat_failure_fails_closed_without_mutating_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            store = flight_store.FlightBundleStore(state_dir, budget_bytes=4096)
            self.addCleanup(store.close)
            store.get_or_create_hmac_key()

            self.assertEqual(store.write_bundle("b-001", _payload(1, 1800), recorded_seq=1), (True, "ok", 0))
            self.assertEqual(store.write_bundle("b-002", _payload(2, 1800), recorded_seq=2), (True, "ok", 0))
            assert store.bundles_dir is not None
            before_index = dict(store._index)
            real_lstat = os.lstat

            def deny_b1_lstat(path, *args, **kwargs):
                if os.path.basename(os.fspath(path)) == "b-001.json":
                    raise OSError(errno.EACCES, "permission denied")
                return real_lstat(path, *args, **kwargs)

            # 1. Fast-path verification fails closed on EACCES without dropping candidate from _index.
            store.total_flight_bytes()
            with mock.patch.object(os, "lstat", side_effect=deny_b1_lstat):
                with self.assertRaises(OSError) as ctx:
                    store.write_bundle("b-003", _payload(3, 1800), recorded_seq=3)
            self.assertEqual(ctx.exception.errno, errno.EACCES)
            self.assertEqual(store._index, before_index)
            self.assertIsNone(store._tracked_bytes)
            self.assertFalse((store.bundles_dir / "b-003.json").exists())

            # 2. Reconciled write_bundle reaches _collect_evictable and fails closed on candidate EACCES.
            # (total_flight_bytes uses scandir/entry.stat, then _collect_evictable calls os.lstat.)
            store.invalidate_tracked_bytes()
            with mock.patch.object(os, "lstat", side_effect=deny_b1_lstat):
                with self.assertRaises(OSError) as cctx:
                    store.write_bundle("b-003", _payload(3, 1800), recorded_seq=3)
            self.assertEqual(cctx.exception.errno, errno.EACCES)
            self.assertEqual(store._index, before_index)
            self.assertIsNone(store._tracked_bytes)
            self.assertFalse((store.bundles_dir / "b-003.json").exists())

            # 3. evict_to_fit also fails closed on candidate EACCES without mutating _index.
            with mock.patch.object(os, "lstat", side_effect=deny_b1_lstat):
                with self.assertRaises(OSError) as ectx:
                    store.evict_to_fit(1800)
            self.assertEqual(ectx.exception.errno, errno.EACCES)
            self.assertEqual(store._index, before_index)
            self.assertIsNone(store._tracked_bytes)

            # Once readable again, accounting reconciles accurately and write succeeds.
            ok, reason, ev = store.write_bundle("b-003", _payload(3, 1800), recorded_seq=3)
            self.assertTrue(ok, reason)
            self.assertEqual(ev, 1)
            tracked_before = store._tracked_bytes
            self.assertEqual(tracked_before, store.total_flight_bytes())

    def test_reconciled_external_shrinkage_never_double_counts_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            budget = 4096
            store = flight_store.FlightBundleStore(state_dir, budget_bytes=budget)
            self.addCleanup(store.close)
            store.get_or_create_hmac_key()

            self.assertEqual(store.write_bundle("b-001", _payload(1, 1800), recorded_seq=1), (True, "ok", 0))
            self.assertEqual(store.write_bundle("b-002", _payload(2, 1800), recorded_seq=2), (True, "ok", 0))
            assert store.bundles_dir is not None

            # Shrink b-001 externally from 1800 -> 800, then run full reconciliation.
            (store.bundles_dir / "b-001.json").write_bytes(_payload(1, 800))
            reconciled = store.total_flight_bytes()
            self.assertEqual(store._index["b-001"][3], 800)
            self.assertEqual(store._tracked_bytes, reconciled)

            # Subsequent write requiring eviction must not subtract the -1000 delta a second time.
            ok, reason, ev = store.write_bundle("b-003", _payload(3, 1800), recorded_seq=3)
            self.assertTrue(ok, reason)
            self.assertEqual(ev, 1)
            tracked_before = store._tracked_bytes
            disk_after = store.total_flight_bytes()
            self.assertEqual(tracked_before, disk_after)
            self.assertLessEqual(disk_after, budget)

    def test_external_in_place_growth_detected_even_when_dir_sig_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            budget = 4096
            store = flight_store.FlightBundleStore(state_dir, budget_bytes=budget)
            self.addCleanup(store.close)
            store.get_or_create_hmac_key()

            for idx in range(1, 4):
                ok, reason, ev = store.write_bundle(f"g-{idx:03d}", _payload(idx, 1000), recorded_seq=idx)
                self.assertTrue(ok, reason)
                self.assertEqual(ev, 0)
            assert store.bundles_dir is not None

            # Append +800 bytes in-place to g-001 while holding parent directory signature constant.
            frozen_sig = store._bundles_dir_sig
            with open(store.bundles_dir / "g-001.json", "ab") as fh:
                fh.write(b"Z" * 800)

            with mock.patch.object(flight_store, "_dir_stat_sig", return_value=frozen_sig):
                ok, reason, ev = store.write_bundle("g-004", _payload(4, 500), recorded_seq=4)
            self.assertTrue(ok, reason)
            self.assertGreaterEqual(ev, 1)
            tracked_before = store._tracked_bytes
            disk_after = store.total_flight_bytes()
            self.assertEqual(tracked_before, disk_after)
            self.assertLessEqual(disk_after, budget)

            # Also verify growth on the 65th indexed file (beyond 64 entries) is caught before admission.
            s65 = self._make_store(Path(tmp) / "ring65", 4096, key=False)
            for idx in range(65):
                ok65, r65, ev65 = s65.write_bundle(f"m-{idx:03d}", _payload(idx + 1, 60), recorded_seq=idx + 1)
                self.assertTrue(ok65 and ev65 == 0, (idx, r65, ev65))
            assert s65.bundles_dir is not None
            frozen65 = s65._bundles_dir_sig
            with open(s65.bundles_dir / "m-064.json", "ab") as fh:
                fh.write(b"Z" * 150)
            with mock.patch.object(flight_store, "_dir_stat_sig", return_value=frozen65):
                ok_add, r_add, ev_add = s65.write_bundle("m-065", _payload(66, 100), recorded_seq=66)
            self.assertTrue(ok_add, r_add)
            self.assertGreaterEqual(ev_add, 1)
            self._assert_tracked_exact(s65, 4096)

    def test_throwing_on_evict_callback_still_delivers_all_notifications(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._make_store(Path(tmp), 4096)
            for idx in range(1, 4):
                self.assertEqual(store.write_bundle(f"c-{idx:03d}", _payload(idx, 1000), recorded_seq=idx), (True, "ok", 0))

            seen_write: list[str] = []

            def fail_first_write(bid: str) -> None:
                seen_write.append(bid)
                if len(seen_write) == 1: raise RuntimeError("write callback failure")

            with self.assertRaisesRegex(RuntimeError, "write callback failure"):
                store.write_bundle("c-004", _payload(4, 2600), recorded_seq=4, on_evict=fail_first_write)
            self.assertEqual(seen_write, ["c-001", "c-002"])
            self._assert_tracked_exact(store, 4096)

            seen_evict: list[str] = []

            def fail_first_evict(bid: str) -> None:
                seen_evict.append(bid)
                if len(seen_evict) == 1: raise RuntimeError("evict callback failure")

            with self.assertRaisesRegex(RuntimeError, "evict callback failure"):
                store.evict_to_fit(3800, on_evict=fail_first_evict)
            self.assertEqual(seen_evict, ["c-003", "c-004"])
            self._assert_tracked_exact(store)

    def test_scan_and_stat_errors_fail_closed_and_never_return_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            store = flight_store.FlightBundleStore(state_dir, budget_bytes=8192)
            self.addCleanup(store.close)
            store.get_or_create_hmac_key()
            self.assertTrue(store.write_bundle("k-001", _payload(1, 2000), recorded_seq=1)[0])
            self.assertTrue(store.write_bundle("k-002", _payload(2, 2000), recorded_seq=2)[0])
            assert store.bundles_dir is not None and store.flight_dir is not None

            real_scandir = os.scandir
            bdir_norm = os.path.normcase(os.path.abspath(os.fspath(store.bundles_dir)))

            def fail_bundles_scandir(path):
                if os.path.normcase(os.path.abspath(os.fspath(path))) == bdir_norm:
                    raise OSError(errno.EIO, "bundles scandir io error")
                return real_scandir(path)

            with mock.patch.object(os, "scandir", side_effect=fail_bundles_scandir):
                with self.assertRaises(OSError) as ctx:
                    store.total_flight_bytes()
            self.assertEqual(ctx.exception.errno, errno.EIO)
            self.assertIsNone(store._tracked_bytes)

            with mock.patch.object(os, "scandir", side_effect=fail_bundles_scandir):
                with self.assertRaises(OSError) as wctx:
                    store.write_bundle("k-003", _payload(3, 500), recorded_seq=3)
            self.assertEqual(wctx.exception.errno, errno.EIO)
            self.assertFalse((store.bundles_dir / "k-003.json").exists())
            self.assertIsNone(store._tracked_bytes)

            with mock.patch.object(os, "scandir", side_effect=fail_bundles_scandir):
                with self.assertRaises(OSError) as ectx:
                    store.evict_to_fit(500)
            self.assertEqual(ectx.exception.errno, errno.EIO)
            self.assertIsNone(store._tracked_bytes)

            cold = flight_store.FlightBundleStore(state_dir, budget_bytes=8192)
            self.addCleanup(cold.close)
            with mock.patch.object(os, "scandir", side_effect=fail_bundles_scandir):
                with self.assertRaises(OSError):
                    cold.seed_from_disk()
            self.assertFalse(cold._indexed)
            self.assertIsNone(cold._tracked_bytes)

            class _FailingEntry:
                def __init__(self, inner, fail: bool) -> None:
                    self._inner = inner
                    self.name = inner.name
                    self.path = inner.path
                    self._fail = fail

                def stat(self, *, follow_symlinks: bool = True):
                    if self._fail:
                        raise OSError(errno.EACCES, "entry stat denied")
                    return self._inner.stat(follow_symlinks=follow_symlinks)

            class _WrappedScanDir:
                def __init__(self, path) -> None:
                    self._cm = real_scandir(path)

                def __enter__(self):
                    entries = list(self._cm.__enter__())
                    wrapped, seen_json = [], 0
                    for ent in entries:
                        fail = ent.name.endswith(".json") and seen_json == 1
                        if ent.name.endswith(".json"):
                            seen_json += 1
                        wrapped.append(_FailingEntry(ent, fail))
                    return iter(wrapped)

                def __exit__(self, exc_type, exc, tb):
                    return self._cm.__exit__(exc_type, exc, tb)

            def fail_second_entry_stat(path):
                if os.path.normcase(os.path.abspath(os.fspath(path))) == bdir_norm:
                    return _WrappedScanDir(path)
                return real_scandir(path)

            with mock.patch.object(os, "scandir", side_effect=fail_second_entry_stat):
                with self.assertRaises(OSError) as sctx:
                    store.total_flight_bytes()
            self.assertEqual(sctx.exception.errno, errno.EACCES)
            self.assertIsNone(store._tracked_bytes)

            missing_store = flight_store.FlightBundleStore(Path(tmp) / "empty_state", budget_bytes=8192)
            self.addCleanup(missing_store.close)
            self.assertEqual(missing_store.total_flight_bytes(), 0)

    def test_indexed_writes_use_bounded_doubling_reconciliation_not_quadratic_rescans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            store = flight_store.FlightBundleStore(state_dir, budget_bytes=512_000)
            self.addCleanup(store.close)
            store.get_or_create_hmac_key()
            store.seed_from_disk()
            assert store.bundles_dir is not None

            bdir_norm = os.path.normcase(os.path.abspath(os.fspath(store.bundles_dir)))
            real_scandir = os.scandir
            bundle_scans = 0
            bundle_entries_visited = 0

            class _CountingScan:
                def __init__(self, path) -> None:
                    self._cm = real_scandir(path)

                def __enter__(self):
                    entries = list(self._cm.__enter__())
                    nonlocal bundle_entries_visited
                    bundle_entries_visited += len(entries)
                    return iter(entries)

                def __exit__(self, exc_type, exc, tb):
                    return self._cm.__exit__(exc_type, exc, tb)

            def track_scandir(path):
                nonlocal bundle_scans
                if os.path.normcase(os.path.abspath(os.fspath(path))) == bdir_norm:
                    bundle_scans += 1
                    return _CountingScan(path)
                return real_scandir(path)

            n_writes = 80
            with mock.patch.object(os, "scandir", side_effect=track_scandir):
                for idx in range(1, n_writes + 1):
                    ok, reason, ev = store.write_bundle(f"lin-{idx:03d}", _payload(idx, 500), recorded_seq=idx)
                    self.assertTrue(ok, (idx, reason))
                    self.assertEqual(ev, 0)

            # Doubling schedule reconciles periodically (>= 2 scans) while staying strictly O(N).
            self.assertGreaterEqual(bundle_scans, 2, "periodic reconciliation must not be indefinitely postponed")
            self.assertLessEqual(bundle_scans, 10, f"too many bundles/ rescans across {n_writes} writes: {bundle_scans}")
            self.assertLessEqual(bundle_entries_visited, 2 * n_writes, f"quadratic visits: {bundle_entries_visited}")
            tracked_before = store._tracked_bytes
            self.assertEqual(tracked_before, store.total_flight_bytes())

    def test_zero_progress_and_partial_writes_in_exclusive_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            latch = dio.TaintLatch()

            target_ok = root / "partial_ok.tmp"
            real_write = os.write
            chunk_sizes: list[int] = []

            def partial_write(fd: int, buf) -> int:
                piece = bytes(buf[:3])
                chunk_sizes.append(len(piece))
                return real_write(fd, piece)

            with mock.patch.object(os, "write", side_effect=partial_write):
                info = flight_store._write_exclusive_synced(target_ok, b"0123456789", latch)
            self.assertEqual(info.st_size, 10)
            self.assertEqual(target_ok.read_bytes(), b"0123456789")
            self.assertEqual(chunk_sizes, [3, 3, 3, 1])

            target_z0 = root / "zero_first.tmp"
            calls_z0: list[int] = []

            def zero_immediately(_fd: int, buf) -> int:
                calls_z0.append(len(buf))
                return 0

            with mock.patch.object(os, "write", side_effect=zero_immediately):
                with self.assertRaises(OSError) as ctx0:
                    flight_store._write_exclusive_synced(target_z0, b"abcdef", latch)
            self.assertEqual(ctx0.exception.errno, errno.EIO)
            self.assertEqual(calls_z0, [6])
            self.assertFalse(target_z0.exists())

            target_z1 = root / "zero_after_partial.tmp"
            calls_z1: list[int] = []

            def zero_second(fd: int, buf) -> int:
                calls_z1.append(len(buf))
                if len(calls_z1) == 1:
                    return real_write(fd, bytes(buf[:2]))
                return 0

            with mock.patch.object(os, "write", side_effect=zero_second):
                with self.assertRaises(OSError) as ctx1:
                    flight_store._write_exclusive_synced(target_z1, b"abcdef", latch)
            self.assertEqual(ctx1.exception.errno, errno.EIO)
            self.assertEqual(calls_z1, [6, 4])
            self.assertFalse(target_z1.exists())

    def test_concurrent_ring_writes_and_evictions_preserve_budget_and_accounting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            budget = 12_000
            store = flight_store.FlightBundleStore(state_dir, budget_bytes=budget)
            self.addCleanup(store.close)
            store.get_or_create_hmac_key()
            store.seed_from_disk()

            workers = 8
            per_worker = 12
            barrier = threading.Barrier(workers)
            evicted_lock = threading.Lock()
            evicted_log: list[str] = []

            def on_evict(bid: str) -> None:
                with evicted_lock:
                    evicted_log.append(bid)

            def run_worker(wid: int) -> None:
                barrier.wait(timeout=10.0)
                for step in range(per_worker):
                    seq = store.next_seq()
                    ok, reason, _ev = store.write_bundle(
                        f"w{wid}-{step:02d}",
                        _payload(seq, 1200),
                        recorded_seq=seq,
                        on_evict=on_evict,
                    )
                    if not ok:
                        raise AssertionError(f"worker {wid} step {step} failed: {reason}")

            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(run_worker, w) for w in range(workers)]
                for fut in futs:
                    fut.result(timeout=60.0)

            assert store.bundles_dir is not None
            total_written = workers * per_worker
            # Capture cached _tracked_bytes BEFORE total_flight_bytes() refreshes it.
            tracked_before = store._tracked_bytes
            disk_bytes = store.total_flight_bytes()
            self.assertLessEqual(disk_bytes, budget)
            self.assertEqual(tracked_before, disk_bytes)
            self.assertGreater(len(evicted_log), 0)
            self.assertEqual(store.evicted_count, len(evicted_log))
            live_files = sorted(p.name[:-5] for p in store.bundles_dir.iterdir() if p.name.endswith(".json"))
            self.assertEqual(set(live_files), set(store._index.keys()))
            self.assertEqual(len(live_files) + len(evicted_log), total_written)
            self.assertEqual([p for p in store.bundles_dir.iterdir() if p.name.endswith(".tmp")], [])


if __name__ == "__main__":
    unittest.main()
