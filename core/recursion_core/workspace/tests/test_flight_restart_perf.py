"""Regression tests for zero-open flight restart indexing, monotonic seq, and HMAC key prefetch.

Verifies:
* ``FlightBundleStore.seed_from_disk()`` executes 0 ``open()`` calls across 20 pre-existing
  ``bundles/*.json`` files, skips symlinks/reparse points/non-regular entries fail-closed,
  and avoids duplicate ``os.scandir`` walks on cold ``write_bundle()``.
* Eviction order across service restarts preserves true stored ``recorded_seq`` ordering
  under equal mtimes and backward clock steps (-1h), lazily parsing disk-seeded entries
  only on budget pressure while keeping cold restarts zero-open.
* ``next_seq()`` stays strictly monotonic across restarts with a clock-independent
  0-byte ``.seq.<N>.<fp16>`` directory-state fingerprint marker (0 bundle opens on hit),
  falls back to envelope scanning on legacy/pre-marker or post-crash stale-marker
  directories even under backward clock steps (-1h) or equal timestamps, and refreshes
  the marker after ``evict_to_fit()`` so post-eviction restarts stay zero-open.
* Fail-closed ``.flight_hmac.key`` background prefetch performs zero eager creation on fresh
  state dirs, consumes verified prefetches with 0 foreground ``open()`` calls, does not hold
  ``_io_lock`` across prefetch wait, and discards stale prefetches on rotation, overwrite,
  deletion, corruption, or symlink substitution.
* Concurrent restart/prefetch/read/stop cycles under GIL and free-threaded Python 3.14t
  leave zero alive prefetch threads and zero leaked turnlog handles.
"""

from __future__ import annotations

import builtins
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.events import turnlog
from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.workspace import _flight_control as flight_control
from recursion_core.workspace import _flight_schema as flight_schema
from recursion_core.workspace import _flight_store as flight_store
from recursion_core.workspace import hooks as workspace_hooks
from recursion_core.workspace.tests.test_flight_live_control_wiring import (
    _make_composed_daemon,
    _shutdown_harness,
)


def _live_prefetch_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "workspace-flight-key-prefetch" and t.is_alive()]


def _seq_markers(flight_dir: pathlib.Path) -> list[str]:
    return sorted(p.name for p in flight_dir.iterdir() if p.name.startswith(".seq."))


def _assert_single_fp_marker(tc: unittest.TestCase, flight_dir: pathlib.Path, expected_seq: int) -> str:
    markers = _seq_markers(flight_dir)
    tc.assertEqual(len(markers), 1, f"expected single seq marker, got {markers}")
    prefix = f".seq.{expected_seq}."
    tc.assertTrue(markers[0].startswith(prefix), markers)
    fp = markers[0][len(prefix):]
    tc.assertEqual(len(fp), 16, markers)
    tc.assertTrue(all(c in "0123456789abcdef" for c in fp), markers)
    tc.assertEqual(os.lstat(flight_dir / markers[0]).st_size, 0)
    return markers[0]


def _tree_bounds(root: pathlib.Path) -> tuple[str, str]:
    root_norm = os.path.normcase(os.path.abspath(os.fspath(root)))
    root_sep = root_norm if root_norm.endswith(os.sep) else root_norm + os.sep
    return root_norm, root_sep


def _in_tree(path: object, root_norm: str, root_sep: str) -> bool:
    if not isinstance(path, (str, bytes, os.PathLike)):
        return False
    norm = os.path.normcase(os.path.abspath(os.fsdecode(path)))
    return norm == root_norm or norm.startswith(root_sep)


def _targets_tree(path: object, kwargs: dict, root_norm: str, root_sep: str) -> bool:
    if not isinstance(path, (str, bytes, os.PathLike)):
        return False
    if kwargs.get("dir_fd") is not None and not os.path.isabs(os.fsdecode(path)):
        return False
    return _in_tree(path, root_norm, root_sep)


def _forbid_tree_os_open(root: pathlib.Path, message: str):
    orig_os_open = os.open
    root_norm, root_sep = _tree_bounds(root)

    def _guarded_open(path, *args, **kwargs):
        if _targets_tree(path, kwargs, root_norm, root_sep):
            raise AssertionError(f"{message}: {os.fsdecode(path)}")
        return orig_os_open(path, *args, **kwargs)

    return mock.patch.object(os, "open", side_effect=_guarded_open)


def _release_fake_store(store: object) -> None:
    finalizer = getattr(store, "_finalizer", None)
    if callable(finalizer):
        finalizer()


class FlightRestartPerfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        sqlite_wal_stub.setUpModule()

    def test_seed_from_disk_executes_zero_opens_and_single_scandir_on_cold_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="flight-zero-open-") as tmp:
            state_dir = pathlib.Path(tmp)
            warm = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(warm.close)
            warm.get_or_create_hmac_key()
            for idx in range(20):
                payload = f'{{"recorded_seq":{idx + 10},"pad":"{"x" * 120}"}}\n'.encode("ascii")
                ok, reason, _ev = warm.write_bundle(f"pre-{idx:03d}", payload, recorded_seq=idx + 10)
                self.assertTrue(ok, reason)

            assert warm.bundles_dir is not None and warm.flight_dir is not None
            m29 = _assert_single_fp_marker(self, warm.flight_dir, 29)
            # Plant non-bundle regular files, invalid IDs, subdir, orphan .tmp, and a symlink/junction.
            (warm.bundles_dir / "external.bin").write_bytes(b"E" * 333)
            (warm.bundles_dir / ".hidden.json").write_bytes(b"{}\n")
            (warm.bundles_dir / "bad..id.json").write_bytes(b"{}\n")
            (warm.bundles_dir / "subdir.json").mkdir()
            orphan_tmp = warm.bundles_dir / ".orphan.deadbeef.tmp"
            orphan_tmp.write_bytes(b"orphan-temp")

            outside_dir = state_dir / "outside_target"
            outside_dir.mkdir()
            outside_file = outside_dir / "escape.json"
            outside_file.write_bytes(b'{"recorded_seq":999}\n')
            link_path = warm.bundles_dir / "sym-bundle.json"
            link_created = False
            try:
                os.symlink(outside_file, link_path)
                link_created = True
            except (OSError, NotImplementedError):
                if os.name == "nt":
                    res = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(link_path), str(outside_dir)],
                        capture_output=True, check=False,
                    )
                    link_created = res.returncode == 0

            # 1. Cold seed_from_disk(): ZERO os.open / builtins.open calls across 20 bundles!
            cold = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(cold.close)
            os_opens: list[str] = []
            py_opens: list[str] = []
            scandir_paths: list[str] = []
            orig_os_open, orig_py_open, orig_scandir = os.open, builtins.open, os.scandir
            state_norm, state_sep = _tree_bounds(state_dir)

            def _track_os_open(path, *args, **kwargs):
                if _targets_tree(path, kwargs, state_norm, state_sep):
                    os_opens.append(os.fsdecode(path))
                return orig_os_open(path, *args, **kwargs)

            def _track_py_open(file, *args, **kwargs):
                if _in_tree(file, state_norm, state_sep):
                    py_opens.append(os.fsdecode(file))
                return orig_py_open(file, *args, **kwargs)

            def _track_scandir(path="."):
                scandir_paths.append(os.path.normcase(os.fspath(path)))
                return orig_scandir(path)

            with (
                mock.patch.object(os, "open", side_effect=_track_os_open),
                mock.patch.object(builtins, "open", side_effect=_track_py_open),
                mock.patch.object(os, "scandir", side_effect=_track_scandir),
            ):
                cold.seed_from_disk()

            self.assertEqual(os_opens, [], f"seed_from_disk must not call os.open: {os_opens}")
            self.assertEqual(py_opens, [], f"seed_from_disk must not call builtins.open: {py_opens}")
            bdir_norm = os.path.normcase(os.fspath(warm.bundles_dir))
            fdir_norm = os.path.normcase(os.fspath(warm.flight_dir))
            self.assertEqual(scandir_paths.count(bdir_norm), 1, scandir_paths)
            self.assertEqual(scandir_paths.count(fdir_norm), 1, scandir_paths)

            # All 20 pre-existing bundles indexed as (gen=0, seq=None, mtime_ns, size, ino); invalid entries excluded.
            self.assertEqual(set(cold._index.keys()), {f"pre-{idx:03d}" for idx in range(20)})
            is_nt = os.name == "nt"
            for idx in range(20):
                bid = f"pre-{idx:03d}"
                st = os.lstat(warm.bundles_dir / f"{bid}.json")
                self.assertEqual(cold._index[bid], (0, None, int(st.st_mtime_ns), int(st.st_size), 0 if is_nt else int(st.st_ino)))
            for skipped in ("external", ".hidden", "bad..id", "subdir"):
                self.assertNotIn(skipped, cold._index)
            if link_created:
                self.assertNotIn("sym-bundle", cold._index)
            self.assertTrue(orphan_tmp.is_file())
            self.assertEqual(cold._tracked_bytes, cold.total_flight_bytes())

            # 2a. Direct cold write_bundle() on brand-new store: single bundles scandir,
            #     0 pre-existing bundle opens, orphan .tmp swept in the same walk, marker updated!
            cold_direct = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(cold_direct.close)
            os_opens.clear()
            scandir_paths.clear()
            with (
                mock.patch.object(os, "open", side_effect=_track_os_open),
                mock.patch.object(os, "scandir", side_effect=_track_scandir),
            ):
                ok_d, reason_d, _ev_d = cold_direct.write_bundle("post-001", b'{"recorded_seq":30}\n', recorded_seq=30)
            self.assertTrue(ok_d, reason_d)
            self.assertFalse(orphan_tmp.exists(), "cold write_bundle must sweep stale .tmp files")
            m30 = _assert_single_fp_marker(self, warm.flight_dir, 30)
            self.assertNotEqual(m30, m29)
            self.assertFalse((warm.flight_dir / m29).exists())
            self.assertEqual(scandir_paths.count(bdir_norm), 1, f"duplicate bundles scandir: {scandir_paths}")
            bundle_opens = [p for p in os_opens if os.path.normcase(os.path.dirname(p)) == bdir_norm and p.endswith(".json")]
            self.assertEqual(bundle_opens, [], f"unexpected pre-existing bundle opens: {bundle_opens}")
            self.assertEqual(cold_direct._tracked_bytes, cold_direct.total_flight_bytes())

            # 2b. Cold next_seq() + write_bundle() on brand-new store: 0 pre-existing bundle opens and monotonic seq=31!
            cold_writer = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(cold_writer.close)
            os_opens.clear()
            with mock.patch.object(os, "open", side_effect=_track_os_open):
                seq = cold_writer.next_seq()
                self.assertEqual(seq, 31)
                ok_w, reason_w, _ev_w = cold_writer.write_bundle("post-002", b'{"recorded_seq":31}\n', recorded_seq=seq)
            self.assertTrue(ok_w, reason_w)
            _assert_single_fp_marker(self, warm.flight_dir, 31)
            self.assertFalse((warm.flight_dir / m30).exists())
            bundle_opens = [p for p in os_opens if os.path.normcase(os.path.dirname(p)) == bdir_norm and p.endswith(".json")]
            self.assertEqual(bundle_opens, [], f"unexpected pre-existing bundle opens: {bundle_opens}")
            self.assertEqual(cold_writer._tracked_bytes, cold_writer.total_flight_bytes())

    def _run_eviction_restart_case(self, mode: str) -> None:
        with tempfile.TemporaryDirectory(prefix=f"flight-evict-{mode}-") as tmp:
            state_dir = pathlib.Path(tmp)
            _t1, _s1, hooks1, control1, _r1, _st1, ctx1, store1 = _make_composed_daemon(
                flight_budget_bytes=50_000, existing_state_dir=state_dir,
            )
            try:
                # Reverse lexicographic IDs written in seq order 1, 2, 3.
                for bid in ("zz-1", "mm-2", "aa-3"):
                    ans = control1.call(
                        "flight.record",
                        {
                            "bundle_id": bid,
                            "base_files": {"/d.txt": f"{bid}-" + ("x" * 200) + "\n"},
                            "steps": [{"tool": "vfs.cat", "path": "/d.txt"}],
                        },
                    )
                    self.assertEqual(ans["code"], "ok", ans)
            finally:
                try:
                    _shutdown_harness(None, hooks1, ctx1, store1)
                finally:
                    _release_fake_store(store1)

            bdir = state_dir / "flight" / "bundles"
            for bid in ("zz-1", "mm-2", "aa-3"):
                self.assertTrue((bdir / f"{bid}.json").is_file())
            single_sz = os.lstat(bdir / "zz-1.json").st_size
            key_sz = os.lstat(state_dir / "flight" / flight_schema.HMAC_KEY_FILENAME).st_size
            tight_budget = key_sz + (single_sz * 3) + 256

            now_ns = time.time_ns()
            if mode == "equal_mtime":
                for bid in ("zz-1", "mm-2", "aa-3"):
                    os.utime(bdir / f"{bid}.json", ns=(now_ns, now_ns))
            elif mode == "backward_clock":
                os.utime(bdir / "zz-1.json", ns=(now_ns, now_ns))
                os.utime(bdir / "mm-2.json", ns=(now_ns - 3_600_000_000_000, now_ns - 3_600_000_000_000))
                os.utime(bdir / "aa-3.json", ns=(now_ns - 3_599_000_000_000, now_ns - 3_599_000_000_000))
            else:
                raise AssertionError(mode)

            # Restart a brand-new service over the same state_dir and write 3 new bundles.
            _t2, _s2, hooks2, control2, _r2, _st2, ctx2, store2 = _make_composed_daemon(
                flight_budget_bytes=tight_budget, existing_state_dir=state_dir,
            )
            try:
                for idx, (new_bid, evicted_bid) in enumerate(
                    (("new-004", "zz-1"), ("new-005", "mm-2"), ("new-006", "aa-3")), start=4,
                ):
                    ans = control2.call(
                        "flight.record",
                        {
                            "bundle_id": new_bid,
                            "base_files": {"/d.txt": f"{new_bid}-" + ("y" * 200) + "\n"},
                            "steps": [{"tool": "vfs.cat", "path": "/d.txt"}],
                        },
                    )
                    self.assertEqual(ans["code"], "ok", ans)
                    self.assertLessEqual(control2.call("flight.status", {})["used_bytes"], tight_budget)
                    self.assertFalse((bdir / f"{evicted_bid}.json").exists(), f"{mode}: expected {evicted_bid} evicted on {new_bid}")
                    env = json.loads((bdir / f"{new_bid}.json").read_text(encoding="ascii"))
                    self.assertEqual(env["recorded_seq"], idx)

                kept = [row["bundle_id"] for row in control2.call("flight.list", {})["bundles"]]
                self.assertEqual(kept, ["new-004", "new-005", "new-006"])
                rep = control2.call("flight.replay", {"bundle_id": "new-006", "cold_reload": True})
                self.assertEqual(rep["code"], "ok", rep)
                self.assertEqual(rep["drift"], 0.0)
            finally:
                try:
                    _shutdown_harness(None, hooks2, ctx2, store2)
                finally:
                    _release_fake_store(store2)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_eviction_order_preserved_with_equal_mtimes_and_backward_clock_step(self) -> None:
        self._run_eviction_restart_case("equal_mtime")
        self._run_eviction_restart_case("backward_clock")

    def test_next_seq_monotonic_across_restart_modern_legacy_and_stale_marker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="flight-seq-restart-") as tmp:
            state_dir = pathlib.Path(tmp)
            warm = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(warm.close)
            warm.get_or_create_hmac_key()
            for idx, bid in enumerate(("zz-1", "mm-2", "aa-3"), start=1):
                ok, reason, _ = warm.write_bundle(bid, f'{{"recorded_seq":{idx}}}\n'.encode("ascii"), recorded_seq=idx)
                self.assertTrue(ok, reason)
            assert warm.flight_dir is not None and warm.bundles_dir is not None
            marker3 = _assert_single_fp_marker(self, warm.flight_dir, 3)

            # 1. Matching .seq.<N>.<fp16> marker: next_seq() returns 4 with ZERO file opens!
            modern = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(modern.close)
            with _forbid_tree_os_open(state_dir, "modern next_seq must not open files"):
                self.assertEqual(modern.next_seq(), 4)

            # 2. Legacy pre-marker directory (no .seq.*): seed_from_disk() still does 0 opens,
            #    and next_seq() falls back to scanning bundles/*.json and returns 4!
            os.unlink(warm.flight_dir / marker3)
            legacy = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(legacy.close)
            with _forbid_tree_os_open(state_dir, "seed_from_disk must stay zero-open on legacy dir"):
                legacy.seed_from_disk()
            self.assertEqual(legacy.next_seq(), 4)
            ok4, reason4, _ = legacy.write_bundle("post-4", b'{"recorded_seq":4}\n', recorded_seq=4)
            self.assertTrue(ok4, reason4)
            marker4 = _assert_single_fp_marker(self, warm.flight_dir, 4)

            # After migration, subsequent restart next_seq() is zero-open again and returns 5!
            migrated = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(migrated.close)
            with _forbid_tree_os_open(state_dir, "migrated dir must not open files"):
                self.assertEqual(migrated.next_seq(), 5)

            # 3. evict_to_fit() refreshes .seq.<high>.<new_fp> so post-eviction restart stays zero-open!
            key_sz = os.lstat(warm.flight_dir / flight_schema.HMAC_KEY_FILENAME).st_size
            evictor = flight_store.FlightBundleStore(state_dir, budget_bytes=max(flight_schema.MIN_FLIGHT_BUDGET_BYTES, key_sz + 64))
            self.addCleanup(evictor.close)
            evicted = evictor.evict_to_fit(evictor.budget_bytes - key_sz - 30)
            self.assertGreater(evicted, 0)
            marker4_post_evict = _assert_single_fp_marker(self, warm.flight_dir, 4)
            self.assertNotEqual(marker4_post_evict, marker4)
            post_evict = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(post_evict.close)
            with _forbid_tree_os_open(state_dir, "post-evict next_seq must not open files"):
                self.assertEqual(post_evict.next_seq(), 5)

    def test_seq_marker_recovers_after_crash_under_backward_clock_and_equal_mtime(self) -> None:
        """Crash after os.replace before marker update recovers exact next_seq regardless of mtime."""
        for clock_mode in ("backward_1h", "equal_mtime"):
            for marker_style in ("legacy_no_fp", "modern_fp", "simulated_crash_hook"):
                with self.subTest(clock_mode=clock_mode, marker_style=marker_style):
                    with tempfile.TemporaryDirectory(prefix="flight-seq-crash-") as tmp:
                        state_dir = pathlib.Path(tmp)
                        warm = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
                        self.addCleanup(warm.close)
                        warm.get_or_create_hmac_key()
                        ok1, reason1, _ = warm.write_bundle("b-1", b'{"recorded_seq":1}\n', recorded_seq=1)
                        self.assertTrue(ok1, reason1)
                        assert warm.flight_dir is not None and warm.bundles_dir is not None
                        m1 = _assert_single_fp_marker(self, warm.flight_dir, 1)

                        if marker_style == "legacy_no_fp":
                            os.unlink(warm.flight_dir / m1)
                            marker_path = warm.flight_dir / ".seq.1"
                            marker_path.write_bytes(b"")
                            (warm.bundles_dir / "b-2.json").write_bytes(b'{"recorded_seq":2}\n')
                        elif marker_style == "modern_fp":
                            marker_path = warm.flight_dir / m1
                            (warm.bundles_dir / "b-2.json").write_bytes(b'{"recorded_seq":2}\n')
                        else:
                            marker_path = warm.flight_dir / m1
                            with mock.patch.object(warm, "_persist_seq_marker", side_effect=InterruptedError("crash")):
                                with self.assertRaises(InterruptedError):
                                    warm.write_bundle("b-2", b'{"recorded_seq":2}\n', recorded_seq=2)
                            self.assertTrue((warm.bundles_dir / "b-2.json").is_file())

                        # Step bundles/ mtime -1h backward (or equal) relative to marker mtime.
                        marker_ns = os.lstat(marker_path).st_mtime_ns
                        dir_ns = (marker_ns - 3_600_000_000_000) if clock_mode == "backward_1h" else marker_ns
                        os.utime(warm.bundles_dir, ns=(dir_ns, dir_ns))

                        # Restarted store MUST detect fingerprint mismatch and return 3 (NOT 2)!
                        restarted = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
                        self.addCleanup(restarted.close)
                        self.assertEqual(restarted.next_seq(), 3)

                        # Direct write_bundle() without prior next_seq() on stale-marker dir must also
                        # scan before certifying a new marker so sequence never regresses to 1!
                        direct = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
                        self.addCleanup(direct.close)
                        ok_d, reason_d, _ = direct.write_bundle("b-direct", b'{"recorded_seq":1}\n', recorded_seq=1)
                        self.assertTrue(ok_d, reason_d)
                        _assert_single_fp_marker(self, warm.flight_dir, 2)
                        after_direct = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
                        self.addCleanup(after_direct.close)
                        with _forbid_tree_os_open(state_dir, "migrated marker must be zero-open"):
                            self.assertEqual(after_direct.next_seq(), 3)

        # In-place overwrite crash on the SAME bundle_id with -1h dir mtime also triggers fallback!
        with tempfile.TemporaryDirectory(prefix="flight-seq-overwrite-") as tmp:
            state_dir = pathlib.Path(tmp)
            warm = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(warm.close)
            warm.get_or_create_hmac_key()
            self.assertTrue(warm.write_bundle("same-id", b'{"recorded_seq":1}\n', recorded_seq=1)[0])
            assert warm.flight_dir is not None and warm.bundles_dir is not None
            m1 = _assert_single_fp_marker(self, warm.flight_dir, 1)
            with mock.patch.object(warm, "_persist_seq_marker", side_effect=InterruptedError("crash")):
                with self.assertRaises(InterruptedError):
                    warm.write_bundle("same-id", b'{"recorded_seq":5,"pad":"abcd"}\n', recorded_seq=5)
            marker_ns = os.lstat(warm.flight_dir / m1).st_mtime_ns
            os.utime(warm.bundles_dir, ns=(marker_ns - 3_600_000_000_000, marker_ns - 3_600_000_000_000))
            recovered = flight_store.FlightBundleStore(state_dir, budget_bytes=200_000)
            self.addCleanup(recovered.close)
            self.assertEqual(recovered.next_seq(), 6)

    def test_hmac_prefetch_zero_eager_creation_and_fail_closed_stat_reverification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="flight-hmac-prefetch-") as tmp:
            root = pathlib.Path(tmp)

            # 1. Fresh state dir: zero thread spawned, zero files/dirs created.
            fresh_dir = root / "fresh"
            fresh_dir.mkdir()
            fresh_store = flight_store.FlightBundleStore(fresh_dir)
            self.addCleanup(fresh_store.close)
            with mock.patch.object(threading, "Thread", side_effect=AssertionError("must not spawn on fresh dir")):
                self.assertFalse(fresh_store.start_hmac_prefetch())
            self.assertFalse((fresh_dir / "flight").exists())

            # Seed a real persisted key.
            state_dir = root / "seeded"
            state_dir.mkdir()
            seeder = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(seeder.close)
            key_v1 = seeder.get_or_create_hmac_key()
            key_path = state_dir / "flight" / flight_schema.HMAC_KEY_FILENAME
            self.assertTrue(key_path.is_file())

            # 2. Verified prefetch hit: 0 foreground os.open() calls in read_hmac_key()!
            hit_store = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(hit_store.close)
            self.assertTrue(hit_store.start_hmac_prefetch())
            assert hit_store._prefetch_done is not None
            self.assertTrue(hit_store._prefetch_done.wait(timeout=5.0))
            with _forbid_tree_os_open(state_dir, "verified prefetch must not reopen key"):
                self.assertEqual(hit_store.read_hmac_key(), key_v1)

            # 3. Fail-closed key rotation via atomic os.replace (st_ino/st_mtime_ns change).
            rot_store = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(rot_store.close)
            self.assertTrue(rot_store.start_hmac_prefetch())
            assert rot_store._prefetch_done is not None
            self.assertTrue(rot_store._prefetch_done.wait(timeout=5.0))
            key_v2 = bytes.fromhex("22" * 32)
            tmp_key = key_path.with_name(".hmac.rotate.tmp")
            tmp_key.write_bytes((key_v2.hex() + "\n").encode("ascii"))
            os.replace(tmp_key, key_path)
            self.assertEqual(rot_store.read_hmac_key(), key_v2)

            # 4. Fail-closed in-place overwrite with updated mtime_ns.
            mtime_store = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(mtime_store.close)
            self.assertTrue(mtime_store.start_hmac_prefetch())
            assert mtime_store._prefetch_done is not None
            self.assertTrue(mtime_store._prefetch_done.wait(timeout=5.0))
            key_v3 = bytes.fromhex("33" * 32)
            prev_ns = os.lstat(key_path).st_mtime_ns
            key_path.write_bytes((key_v3.hex() + "\n").encode("ascii"))
            os.utime(key_path, ns=(prev_ns + 5_000_000_000, prev_ns + 5_000_000_000))
            self.assertEqual(mtime_store.read_hmac_key(), key_v3)

            # 5. Fail-closed symlink/reparse substitution after prefetch & refusal before start.
            sym_store = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(sym_store.close)
            self.assertTrue(sym_store.start_hmac_prefetch())
            assert sym_store._prefetch_done is not None
            self.assertTrue(sym_store._prefetch_done.wait(timeout=5.0))
            fake_link_stat = SimpleNamespace(
                st_mode=stat.S_IFLNK | 0o777, st_dev=1, st_ino=2, st_size=65,
                st_mtime_ns=prev_ns + 5_000_000_000, st_ctime_ns=prev_ns, st_file_attributes=0, st_reparse_tag=0,
            )
            with (
                mock.patch.object(os, "lstat", return_value=fake_link_stat),
                _forbid_tree_os_open(state_dir, "must not open symlink"),
            ):
                self.assertIsNone(sym_store.read_hmac_key())
            sym_init_store = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(sym_init_store.close)
            with (
                mock.patch.object(os, "lstat", return_value=fake_link_stat),
                mock.patch.object(threading, "Thread", side_effect=AssertionError("must not spawn on symlink")),
            ):
                self.assertFalse(sym_init_store.start_hmac_prefetch())

            # 6. Fail-closed corrupt replacement and deletion after prefetch.
            corrupt_store = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(corrupt_store.close)
            self.assertTrue(corrupt_store.start_hmac_prefetch())
            assert corrupt_store._prefetch_done is not None
            self.assertTrue(corrupt_store._prefetch_done.wait(timeout=5.0))
            tmp_bad = key_path.with_name(".hmac.bad.tmp")
            tmp_bad.write_bytes(b"not-valid-hex\n")
            os.replace(tmp_bad, key_path)
            self.assertIsNone(corrupt_store.read_hmac_key())

            key_path.write_bytes((key_v3.hex() + "\n").encode("ascii"))
            del_store = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(del_store.close)
            self.assertTrue(del_store.start_hmac_prefetch())
            assert del_store._prefetch_done is not None
            self.assertTrue(del_store._prefetch_done.wait(timeout=5.0))
            os.unlink(key_path)
            self.assertIsNone(del_store.read_hmac_key())

    def test_concurrent_restart_prefetch_and_clean_shutdown_under_freethreaded(self) -> None:
        with tempfile.TemporaryDirectory(prefix="flight-conc-prefetch-") as tmp:
            state_dir = pathlib.Path(tmp)
            seeder = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(seeder.close)
            expected_key = seeder.get_or_create_hmac_key()
            seeder.close()

            # 1. Concurrent read_hmac_key() + get_or_create_hmac_key() while prefetch is in-flight:
            #    <= 1 os.open on .flight_hmac.key, identical key bytes, and _io_lock NOT held across wait!
            key_path_norm = os.path.normcase(os.fspath(state_dir / "flight" / flight_schema.HMAC_KEY_FILENAME))
            open_count = 0
            open_lock = threading.Lock()
            entered, release = threading.Event(), threading.Event()
            orig_open = os.open

            def _gated_key_open(path, *args, **kwargs):
                nonlocal open_count
                if os.path.normcase(os.fspath(path)) == key_path_norm:
                    with open_lock:
                        open_count += 1
                    entered.set()
                    release.wait(timeout=5.0)
                return orig_open(path, *args, **kwargs)

            shared_store = flight_store.FlightBundleStore(state_dir)
            self.addCleanup(shared_store.close)
            results: list[bytes | None] = []
            errors: list[BaseException] = []
            res_lock = threading.Lock()
            barrier = threading.Barrier(8)

            def _reader(idx: int) -> None:
                try:
                    barrier.wait(timeout=10.0)
                    got = shared_store.get_or_create_hmac_key() if idx == 0 else shared_store.read_hmac_key()
                    with res_lock:
                        results.append(got)
                except BaseException as exc:  # noqa: BLE001
                    with res_lock:
                        errors.append(exc)

            with mock.patch.object(os, "open", side_effect=_gated_key_open):
                self.assertTrue(shared_store.start_hmac_prefetch())
                self.assertTrue(entered.wait(timeout=5.0))
                readers = [threading.Thread(target=_reader, args=(i,)) for i in range(8)]
                for th in readers:
                    th.start()
                time.sleep(0.03)
                # While get_or_create_hmac_key() waits on prefetch, _io_lock must remain unblocked!
                self.assertEqual(shared_store.bundle_count(), 0)
                release.set()
                for th in readers:
                    th.join(timeout=10.0)
                    self.assertFalse(th.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(results, [expected_key] * 8)
            self.assertEqual(open_count, 1)
            shared_store.close()

            # 2. Concurrent close() while prefetch is blocked in os.open joins cleanly with 0 stale result!
            entered.clear()
            release.clear()
            cancel_store = flight_store.FlightBundleStore(state_dir)
            close_done: list[bool] = []
            close_barrier = threading.Barrier(4)

            def _closer() -> None:
                close_barrier.wait(timeout=10.0)
                cancel_store.close(timeout_s=5.0)
                with res_lock:
                    close_done.append(not bool(_live_prefetch_threads()))

            with mock.patch.object(os, "open", side_effect=_gated_key_open):
                self.assertTrue(cancel_store.start_hmac_prefetch())
                self.assertTrue(entered.wait(timeout=5.0))
                closers = [threading.Thread(target=_closer) for _ in range(4)]
                for th in closers:
                    th.start()
                time.sleep(0.02)
                release.set()
                for th in closers:
                    th.join(timeout=10.0)
                    self.assertFalse(th.is_alive())
            self.assertEqual(close_done, [True] * 4)
            self.assertIsNone(cancel_store._prefetch_result)
            self.assertEqual(_live_prefetch_threads(), [])

            # 3. Repeated concurrent DaemonFlightController prepare/read/stop cycles over populated state_dir!
            svc = workspace_hooks.WorkspaceFlightService()
            svc._state_dir = state_dir
            ctrl = flight_control.DaemonFlightController(svc)
            cycle_errors: list[BaseException] = []
            cycle_barrier = threading.Barrier(4)

            def _cycle(worker_id: int) -> None:
                try:
                    cycle_barrier.wait(timeout=10.0)
                    for step in range(6):
                        if worker_id % 2 == 0:
                            ctrl.prepare(None)
                        else:
                            with ctrl._lock:
                                cur = ctrl._store
                            cur.read_hmac_key()
                        if step % 3 == 2:
                            ctrl.stop(None)
                except BaseException as exc:  # noqa: BLE001
                    with res_lock:
                        cycle_errors.append(exc)

            workers = [threading.Thread(target=_cycle, args=(i,)) for i in range(4)]
            for th in workers:
                th.start()
            for th in workers:
                th.join(timeout=15.0)
                self.assertFalse(th.is_alive())
            ctrl.stop(None)
            self.assertEqual(cycle_errors, [])
            self.assertEqual(_live_prefetch_threads(), [])
            self.assertEqual(turnlog.open_handles(), 0)


if __name__ == "__main__":
    unittest.main()
