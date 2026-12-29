"""``flight.list`` keeps summary headroom when the shared RAM cache is full of bundles."""

from __future__ import annotations

import contextlib
import gc
import os
import pathlib
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.workspace import _flight_cache_evict as flight_cache_evict
from recursion_core.workspace import _flight_handlers as flight_handlers
from recursion_core.workspace import _flight_store as flight_store
from recursion_core.workspace import hooks as workspace_hooks
from recursion_core.workspace.tests.test_flight_live_control_wiring import (
    _make_composed_daemon,
    _shutdown_harness,
)

_CACHE_CAP = 1024 * 1024
_RESERVE = _CACHE_CAP // 4
_SEED_COUNT = 60
_FREE_BYTES = 4096
# A bundle holds this body twice (file and step output), so one alone exceeds the 768 KiB bundle share.
_BIG_BODY = "b" * (440 * 1024) + "\n"


def tearDownModule() -> None:
    gc.collect()


def _record(control, bundle_id: str, body: str = "x\n") -> dict:
    return control.call(
        "flight.record",
        {
            "bundle_id": bundle_id,
            "base_files": {"/a.txt": body},
            "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
        },
    )


@contextlib.contextmanager
def _outage(state_dir):
    """Move the state directory away, then put the same directory back."""
    parked = state_dir.with_name(state_dir.name + "-parked")
    state_dir.rename(parked)
    try:
        yield
    finally:
        parked.rename(state_dir)


@contextlib.contextmanager
def _count_bundle_reads():
    """Yield the names of the bundle files the store reads from disk."""
    reads: list[str] = []
    real_read = flight_store._read_regular_file_bounded

    def counting_read(path, max_bytes):
        if path.parent.name == "bundles":
            reads.append(path.name)
        return real_read(path, max_bytes)

    with mock.patch.object(flight_store, "_read_regular_file_bounded", side_effect=counting_read):
        yield reads


class FlightListSummaryReserveTests(unittest.TestCase):
    def _daemon(self, **kwargs):
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon(**kwargs)
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
        # The first flight call creates the controller.
        self.assertEqual(control.call("flight.status", {})["code"], "ok")
        return state_dir, control, workspace_hooks.service_of(hooks)._flight_ctrl

    def _seeded(self, count: int = _SEED_COUNT):
        state_dir, control, ctrl = self._daemon(max_cache_ram_bytes=_CACHE_CAP)
        for idx in range(count):
            ans = _record(control, f"seed-{idx:04d}", f"seed {idx}\n")
            self.assertEqual(ans["code"], "ok", ans)
        return state_dir, control, ctrl

    def _fill_bundle_cache(self, ctrl, *, free_bytes: int = _FREE_BYTES) -> None:
        """Reach the post-restart state: no summaries cached, bundle cache ``free_bytes`` below its cap.

        The real cached bundles are kept; only their accounted sizes are scaled up to fill the cap.
        """
        with ctrl._store_lock, ctrl._lock:
            ctrl._store._summary_cache.clear()
            ids = list(ctrl._bundles)
            self.assertGreater(len(ids), 8)
            share, extra = divmod(ctrl._max_cache_ram_bytes - free_bytes, len(ids))
            for pos, bid in enumerate(ids):
                bundle, rubric, meta, _ram = ctrl._bundles[bid]
                ctrl._bundles[bid] = (bundle, rubric, meta, share + (extra if pos == 0 else 0))
            ctrl._cache_ram_bytes = ctrl._max_cache_ram_bytes - free_bytes
        self._assert_accounting(ctrl)

    def _assert_accounting(self, ctrl) -> None:
        with ctrl._store_lock, ctrl._lock:
            self.assertEqual(ctrl._cache_ram_bytes, sum(entry[3] for entry in ctrl._bundles.values()))
            self.assertLessEqual(
                ctrl._cache_ram_bytes + ctrl._store.summary_cache_bytes, ctrl._max_cache_ram_bytes,
            )

    def _reads_per_list(self, ctrl, total: int, calls: int = 3) -> list[int]:
        counts = []
        for _ in range(calls):
            with _count_bundle_reads() as reads:
                res = flight_handlers.handle_list(ctrl, {"limit": 1})
            self.assertEqual(res["code"], "ok", res)
            self.assertEqual(res["total_count"], total)
            self.assertEqual(len(res["bundles"]), 1)
            self._assert_accounting(ctrl)
            counts.append(len(reads))
        return counts

    def test_full_bundle_cache_reads_each_bundle_once_across_lists(self) -> None:
        _state, _control, ctrl = self._seeded()
        self._fill_bundle_cache(ctrl)
        self.assertEqual(self._reads_per_list(ctrl, _SEED_COUNT), [_SEED_COUNT, 0, 0])
        self.assertEqual(len(ctrl._store._summary_cache), _SEED_COUNT)

    def test_without_the_reserve_every_list_rereads_every_bundle(self) -> None:
        # Control: the scenario really thrashes when the budget is only what the bundles left over.
        _state, _control, ctrl = self._seeded()
        self._fill_bundle_cache(ctrl)

        def leftover_only(target):
            return max(0, target._max_cache_ram_bytes - target._cache_ram_bytes)

        with mock.patch.object(flight_handlers, "_reserve_summary_budget_locked", side_effect=leftover_only):
            self.assertEqual(self._reads_per_list(ctrl, _SEED_COUNT), [_SEED_COUNT] * 3)

    def test_default_cap_reserve_holds_five_hundred_summaries(self) -> None:
        _state, control, ctrl = self._daemon()
        self.assertEqual(ctrl.max_cache_ram_bytes, 16 * 1024 * 1024)
        self.assertEqual(_record(control, "tmpl-0000")["code"], "ok")
        # Store the other 499 envelopes without the per-file fsync that makes 500 records slow.
        bundle, rubric, meta, _ram = ctrl._bundles["tmpl-0000"]
        key = ctrl._store.read_hmac_key()
        self.assertIsNotNone(key)
        first_seq = meta["recorded_seq"]
        with mock.patch.object(flight_store, "fsync_or_taint"), ctrl._store_lock:
            for idx in range(1, 500):
                bid, seq = f"tmpl-{idx:04d}", first_seq + idx
                payload = flight_store._serialize_bundle_envelope(
                    bid, bundle, hmac_key=key, source="control_record", recorded_seq=seq, recorded_at=1000.0,
                    promoted=False, promotion_reason="", rubric_dict=rubric,
                )
                self.assertTrue(ctrl._store.write_bundle(bid, payload, recorded_seq=seq)[0])
        with ctrl._store_lock, ctrl._lock:
            for idx in range(256):
                bid = f"tmpl-{idx:04d}"
                row = {"bundle_id": bid, "recorded_seq": first_seq + idx}
                ctrl._cache_bundle_locked(bid, bundle, rubric, row, disk_backed=True)
        self._fill_bundle_cache(ctrl)
        self.assertEqual(self._reads_per_list(ctrl, 500), [500, 0, 0])

    def test_eviction_is_oldest_first_and_stops_at_the_reserve(self) -> None:
        _state, control, ctrl = self._seeded()
        self._fill_bundle_cache(ctrl)
        before = list(ctrl._bundles)
        entry_bytes = ctrl._bundles[before[-1]][3]
        res = flight_handlers.handle_list(ctrl, {"limit": 1})
        self.assertEqual(res["code"], "ok", res)
        after = list(ctrl._bundles)
        self.assertLess(len(after), len(before))
        self.assertEqual(after, before[len(before) - len(after):])
        self.assertLessEqual(ctrl._cache_ram_bytes, _CACHE_CAP - _RESERVE)
        # One bundle fewer evicted would have missed the reserve, so the cache is not starved.
        self.assertGreater(ctrl._cache_ram_bytes + entry_bytes, _CACHE_CAP - _RESERVE)

        # A second list evicts nothing more, and an evicted bundle still loads from disk.
        flight_handlers.handle_list(ctrl, {"limit": 1})
        self.assertEqual(list(ctrl._bundles), after)
        self.assertNotIn(before[0], ctrl._bundles)
        replayed = control.call("flight.replay", {"bundle_id": before[0]})
        self.assertEqual(replayed["code"], "ok", replayed)
        self.assertEqual(replayed["exit_code"], 0)

    def test_no_eviction_when_the_reserve_is_already_free(self) -> None:
        _state, _control, ctrl = self._seeded()
        self._fill_bundle_cache(ctrl, free_bytes=_RESERVE)
        before = list(ctrl._bundles)
        self.assertEqual(self._reads_per_list(ctrl, _SEED_COUNT), [_SEED_COUNT, 0, 0])
        self.assertEqual(list(ctrl._bundles), before)

    def test_memory_only_list_never_evicts_bundles(self) -> None:
        _state, _control, ctrl = self._seeded(12)
        self._fill_bundle_cache(ctrl)
        before = list(ctrl._bundles)
        with mock.patch.object(ctrl._service, "_state_dir", None):
            res = flight_handlers.handle_list(ctrl, {"limit": 1})
        self.assertEqual(res["code"], "ok", res)
        self.assertEqual(res["total_count"], 12)
        self.assertEqual(list(ctrl._bundles), before)

    def _record_in_memory(self, state_dir, control, ctrl, bundle_id: str, body: str = _BIG_BODY) -> dict:
        """Record while the state directory is moved away, then put the same directory back."""
        with _outage(state_dir):
            ans = _record(control, bundle_id, body)
        self.assertEqual(ans["code"], "ok", ans)
        self.assertIn(bundle_id, ctrl._bundles)
        return ans

    def _assert_replays(self, control, recorded: dict) -> None:
        ans = control.call("flight.replay", {"bundle_id": recorded["bundle_id"]})
        self.assertEqual(ans["code"], "ok", ans)
        self.assertEqual(ans["exit_code"], 0)
        self.assertEqual(ans["report"]["t0_boundary_pre_hash"], recorded["boundary_pre_hash"])

    def test_list_keeps_a_new_memory_only_bundle_after_the_state_dir_returns(self) -> None:
        state_dir, control, ctrl = self._seeded(2)
        recorded = self._record_in_memory(state_dir, control, ctrl, "mem-only")
        self.assertFalse((state_dir / "flight" / "bundles" / "mem-only.json").exists())
        self.assertGreater(ctrl._cache_ram_bytes, _CACHE_CAP - _RESERVE)

        for _ in range(2):
            res = control.call("flight.list", {})
            self.assertEqual(res["code"], "ok", res)
            self.assertEqual([row["bundle_id"] for row in res["bundles"]], ["seed-0000", "seed-0001"])
            self._assert_accounting(ctrl)
        self._assert_replays(control, recorded)
        # Bundles that disk can restore made way; the only copy of the other one stayed.
        self.assertEqual(list(ctrl._bundles), ["mem-only"])

    def test_list_never_resurrects_the_older_disk_copy_of_a_reused_id(self) -> None:
        state_dir, control, ctrl = self._seeded(2)
        older = _record(control, "reused", "older\n")
        self.assertEqual(older["code"], "ok", older)
        self.assertTrue((state_dir / "flight" / "bundles" / "reused.json").is_file())
        newer = self._record_in_memory(state_dir, control, ctrl, "reused")
        self.assertNotEqual(older["boundary_pre_hash"], newer["boundary_pre_hash"])
        self.assertGreater(ctrl._cache_ram_bytes, _CACHE_CAP - _RESERVE)

        for _ in range(2):
            self.assertEqual(control.call("flight.list", {})["code"], "ok")
            self._assert_accounting(ctrl)
        self._assert_replays(control, newer)

        # Once the latest revision of that id is on disk, it may be evicted and still replays.
        latest = _record(control, "reused", _BIG_BODY + "latest\n")
        self.assertEqual(latest["code"], "ok", latest)
        self.assertGreater(ctrl._cache_ram_bytes, _CACHE_CAP - _RESERVE)
        self.assertEqual(control.call("flight.list", {})["code"], "ok")
        self.assertNotIn("reused", ctrl._bundles)
        self._assert_replays(control, latest)

    def test_eviction_skips_a_protected_entry_and_still_frees_the_reserve(self) -> None:
        state_dir, control, ctrl = self._seeded(2)
        kept = self._record_in_memory(state_dir, control, ctrl, "mem-small", "small\n")
        for idx in range(2, 20):
            self.assertEqual(_record(control, f"seed-{idx:04d}", f"seed {idx}\n")["code"], "ok")
        self._fill_bundle_cache(ctrl)
        before = list(ctrl._bundles)
        self.assertEqual(before[2], "mem-small")
        self.assertEqual(self._reads_per_list(ctrl, 20), [20, 0, 0])
        after = list(ctrl._bundles)
        self.assertEqual(after, ["mem-small", *before[len(before) - len(after) + 1:]])
        self.assertLessEqual(ctrl._cache_ram_bytes, _CACHE_CAP - _RESERVE)
        self._assert_replays(control, kept)

    def test_entry_whose_file_is_missing_or_changed_is_not_evicted(self) -> None:
        state_dir, _control, ctrl = self._seeded(12)
        bundles_dir = state_dir / "flight" / "bundles"
        (bundles_dir / "seed-0000.json").unlink()
        (bundles_dir / "seed-0001.json").write_text("{tampered", encoding="ascii")
        self._fill_bundle_cache(ctrl)
        self.assertEqual(flight_handlers.handle_list(ctrl, {})["code"], "ok")
        self.assertEqual(list(ctrl._bundles)[:2], ["seed-0000", "seed-0001"])
        self.assertNotIn("seed-0002", ctrl._bundles)
        self.assertLessEqual(ctrl._cache_ram_bytes, _CACHE_CAP - _RESERVE)
        self._assert_accounting(ctrl)

    def _restarted(self):
        """Persist the seed bundles, then restart the service, which empties the RAM cache."""
        tmp = tempfile.TemporaryDirectory(prefix="flight-reserve-")
        self.addCleanup(tmp.cleanup)
        kwargs = {"max_cache_ram_bytes": _CACHE_CAP, "existing_state_dir": pathlib.Path(tmp.name)}
        _tmp, _dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon(**kwargs)
        try:
            for idx in range(_SEED_COUNT):
                ans = _record(control, f"seed-{idx:04d}", f"seed {idx}\n")
                self.assertEqual(ans["code"], "ok", ans)
        finally:
            _shutdown_harness(None, hooks, context, store)
        return self._daemon(**kwargs)

    def _assert_status_within_ceiling(self, control) -> None:
        status = control.call("flight.status", {})
        self.assertEqual(status["code"], "ok", status)
        self.assertLessEqual(status["cache_ram_bytes"], status["max_cache_ram_bytes"])

    def _body_that_fits_only_without_summaries(self, ctrl) -> str:
        """Return a file body whose bundle fits beside the cached bundles, but not beside the summaries too."""
        with ctrl._store_lock, ctrl._lock:
            small = ctrl._bundles["disk-first"][3]
            summaries = ctrl._store.summary_cache_bytes
            free = ctrl._max_cache_ram_bytes - ctrl._cache_ram_bytes
        self.assertGreater(summaries, 16 * 1024)
        # A bundle holds its body twice.
        return "u" * ((free - small - summaries // 2) // 2) + "\n"

    def _memory_only_then_list(self, bundle_id: str):
        """Restart, commit to disk, commit ``bundle_id`` to RAM only, and list with the directory back."""
        state_dir, control, ctrl = self._restarted()
        self.assertEqual(_record(control, "disk-first")["code"], "ok")
        if bundle_id == "reused":
            self.assertEqual(_record(control, bundle_id, "older\n")["code"], "ok")
        recorded = self._record_in_memory(state_dir, control, ctrl, bundle_id, "m" * (320 * 1024) + "\n")
        res = control.call("flight.list", {})
        self.assertEqual(res["code"], "ok", res)
        self.assertIn("disk-first", ctrl._bundles)
        return state_dir, control, ctrl, recorded

    def test_disk_commit_after_list_keeps_the_memory_only_revision(self) -> None:
        for bundle_id in ("mem-only", "reused"):
            for fits in (True, False):
                with self.subTest(bundle_id=bundle_id, fits=fits):
                    _state, control, ctrl, recorded = self._memory_only_then_list(bundle_id)
                    body = self._body_that_fits_only_without_summaries(ctrl) if fits else _BIG_BODY
                    unrelated = _record(control, "unrelated", body)
                    self.assertEqual(unrelated["code"], "ok", unrelated)
                    self._assert_status_within_ceiling(control)
                    self._assert_accounting(ctrl)
                    self._assert_replays(control, recorded)
                    # The new bundle is cached only if it fits beside the protected one; disk has it anyway.
                    self.assertEqual("unrelated" in ctrl._bundles, fits)
                    self.assertGreater(ctrl._store.summary_cache_bytes, 0)
                    self._assert_replays(control, unrelated)

    def test_repeated_outages_never_exceed_the_ram_ceiling(self) -> None:
        state_dir, control, ctrl, recorded = self._memory_only_then_list("mem-only")
        unrelated = self._record_in_memory(
            state_dir, control, ctrl, "unrelated", self._body_that_fits_only_without_summaries(ctrl),
        )
        self._assert_status_within_ceiling(control)
        # Summaries made way, so neither memory-only revision was lost.
        self._assert_replays(control, recorded)
        self._assert_replays(control, unrelated)
        for idx in range(3):
            self.assertEqual(control.call("flight.list", {})["code"], "ok")
            self._assert_status_within_ceiling(control)
            with _outage(state_dir):
                self.assertEqual(_record(control, f"again-{idx}", _BIG_BODY)["code"], "ok")
                self._assert_status_within_ceiling(control)
            self._assert_status_within_ceiling(control)
            self._assert_accounting(ctrl)

    def test_memory_only_commit_drops_persisted_bundles_before_unpersisted_ones(self) -> None:
        state_dir, control, ctrl = self._seeded(2)
        body = "m" * (150 * 1024) + "\n"
        first = self._record_in_memory(state_dir, control, ctrl, "mem-1", body)
        self.assertEqual(_record(control, "disk-late", body)["code"], "ok")
        second = self._record_in_memory(state_dir, control, ctrl, "mem-2", body)
        self.assertEqual(list(ctrl._bundles), ["seed-0000", "seed-0001", "mem-1", "disk-late", "mem-2"])
        third = self._record_in_memory(state_dir, control, ctrl, "mem-3", body)
        # The persisted bundles go first although "mem-1" is older than "disk-late".
        self.assertEqual(list(ctrl._bundles), ["mem-1", "mem-2", "mem-3"])
        # Replaying in recording order also keeps the least recently used order.
        for recorded in (first, second, third):
            self._assert_replays(control, recorded)
        # With only unpersisted revisions left, the oldest one is dropped.
        self._record_in_memory(state_dir, control, ctrl, "mem-4", body)
        self.assertEqual(list(ctrl._bundles), ["mem-2", "mem-3", "mem-4"])
        self._assert_status_within_ceiling(control)

    def test_bundle_count_limit_also_keeps_memory_only_revisions(self) -> None:
        with mock.patch.object(flight_cache_evict, "MAX_IN_MEMORY_BUNDLES", 3):
            state_dir, control, ctrl = self._seeded(1)
            kept = [self._record_in_memory(state_dir, control, ctrl, f"mem-{n}", f"{n}\n") for n in range(2)]
            self.assertEqual(_record(control, "disk-1")["code"], "ok")
            self.assertEqual(list(ctrl._bundles), ["mem-0", "mem-1", "disk-1"])
            kept.append(self._record_in_memory(state_dir, control, ctrl, "mem-2", "2\n"))
            late = _record(control, "disk-2")
            self.assertEqual(late["code"], "ok", late)
            self.assertEqual(list(ctrl._bundles), ["mem-0", "mem-1", "mem-2"])
            for recorded in (*kept, late):
                self._assert_replays(control, recorded)

    def test_rejected_memory_only_commit_keeps_the_previous_revision(self) -> None:
        state_dir, control, ctrl = self._seeded(1)
        self.assertEqual(_record(control, "reused", "older\n")["code"], "ok")
        newer = self._record_in_memory(state_dir, control, ctrl, "reused", "newer\n")
        with _outage(state_dir):
            refused = _record(control, "reused", "z" * (600 * 1024) + "\n")
        self.assertNotEqual(refused["code"], "ok", refused)
        self._assert_replays(control, newer)
        self._assert_accounting(ctrl)

    def test_disk_ring_eviction_keeps_a_newer_memory_only_revision(self) -> None:
        state_dir, control, ctrl = self._seeded(1)
        self.assertEqual(_record(control, "reused", "older\n")["code"], "ok")
        newer = self._record_in_memory(state_dir, control, ctrl, "reused", "newer\n")
        with ctrl._store_lock, ctrl._lock:
            ctrl._store.evict_to_fit(ctrl._budget_bytes, on_evict=ctrl._evict_from_cache_locked)
        self.assertFalse((state_dir / "flight" / "bundles" / "reused.json").exists())
        # A bundle that aged out of the disk ring leaves the cache; the unpersisted revision stays.
        self.assertEqual(list(ctrl._bundles), ["reused"])
        self._assert_replays(control, newer)

    def _replace_with_older_recording(self, state_dir, control) -> dict:
        """Swap the file of ``reused`` for its older recording with equal size and mtime; return the newer."""
        target = state_dir / "flight" / "bundles" / "reused.json"
        for _ in range(50):
            older = _record(control, "reused", "older\n")
            self.assertEqual(older["code"], "ok", older)
            old_bytes = target.read_bytes()
            newer = _record(control, "reused", "newer\n")
            self.assertEqual(newer["code"], "ok", newer)
            info = target.stat()
            # Sizes differ only when sequence numbers or timestamps print with different lengths.
            if len(old_bytes) == info.st_size:
                break
        else:
            self.fail("no two recordings of equal size")
        swap = state_dir / "swap.json"
        swap.write_bytes(old_bytes)
        os.utime(swap, ns=(info.st_atime_ns, info.st_mtime_ns))
        os.replace(swap, target)
        after = target.stat()
        self.assertEqual((after.st_size, after.st_mtime_ns), (info.st_size, info.st_mtime_ns))
        self.assertNotEqual(after.st_ino, info.st_ino)
        self.assertNotEqual(older["boundary_pre_hash"], newer["boundary_pre_hash"])
        cold = control.call("flight.replay", {"bundle_id": "reused", "cold_reload": True})
        self.assertEqual(cold["report"]["t0_boundary_pre_hash"], older["boundary_pre_hash"], cold)
        return newer

    def test_replacement_file_of_equal_size_and_mtime_is_not_recoverable(self) -> None:
        state_dir, control, ctrl = self._seeded(1)
        newer = self._replace_with_older_recording(state_dir, control)
        for idx in range(1, 13):
            self.assertEqual(_record(control, f"seed-{idx:04d}", f"seed {idx}\n")["code"], "ok")
        with ctrl._store_lock, ctrl._lock:
            ctrl._bundles.move_to_end("reused", last=False)
        self._fill_bundle_cache(ctrl)
        self.assertEqual(control.call("flight.list", {})["code"], "ok")
        self.assertNotIn("seed-0000", ctrl._bundles)
        self._assert_replays(control, newer)
        # A commit that needs room skips it as well.
        with ctrl._store_lock, ctrl._lock:
            ctrl._bundles.move_to_end("reused", last=False)
        self.assertEqual(_record(control, "big", _BIG_BODY)["code"], "ok")
        self.assertNotIn("seed-0012", ctrl._bundles)
        self._assert_replays(control, newer)
        self._assert_accounting(ctrl)

    def test_warm_summaries_survive_commits_and_changed_files_are_reread(self) -> None:
        state_dir, control, ctrl = self._seeded()
        self._fill_bundle_cache(ctrl)
        self.assertEqual(self._reads_per_list(ctrl, _SEED_COUNT, calls=1), [_SEED_COUNT])

        # A commit adds its own summary; the next list needs no disk reads.
        self.assertEqual(_record(control, "seed-new")["code"], "ok")
        self._assert_accounting(ctrl)
        self.assertEqual(self._reads_per_list(ctrl, _SEED_COUNT + 1, calls=1), [0])

        # A file changed behind the cache is read again, alone, and its row is dropped as invalid.
        bundles_dir = state_dir / "flight" / "bundles"
        (bundles_dir / "seed-0003.json").write_text("{tampered", encoding="ascii")
        with _count_bundle_reads() as reads:
            res = flight_handlers.handle_list(ctrl, {"limit": 200})
        self.assertEqual(reads, ["seed-0003.json"])
        self.assertEqual(res["total_count"], _SEED_COUNT)
        self.assertNotIn("seed-0003", [row["bundle_id"] for row in res["bundles"]])

        # A removed file drops its summary too.
        (bundles_dir / "seed-0004.json").unlink()
        self.assertEqual(self._reads_per_list(ctrl, _SEED_COUNT - 1, calls=1), [0])
        self.assertNotIn("seed-0004", ctrl._store._summary_cache)

    def test_concurrent_lists_and_commits_keep_bounds_and_stay_warm(self) -> None:
        listers, writers, per_writer = 4, 4, 8
        _state, control, ctrl = self._seeded()
        self._fill_bundle_cache(ctrl)
        barrier = threading.Barrier(listers + writers)
        errors: list[BaseException] = []
        totals: list[list[int]] = [[] for _ in range(listers)]

        def guarded(work, slot: int) -> None:
            try:
                barrier.wait(30)
                work(slot)
            except BaseException as exc:  # noqa: BLE001 - reported by the main thread
                errors.append(exc)

        def list_loop(slot: int) -> None:
            for _ in range(12):
                res = flight_handlers.handle_list(ctrl, {"limit": 5})
                self.assertEqual(res["code"], "ok", res)
                self.assertEqual(len(res["bundles"]), 5)
                totals[slot].append(res["total_count"])
                self._assert_accounting(ctrl)

        def commit_loop(slot: int) -> None:
            for idx in range(per_writer):
                ans = _record(control, f"w{slot}-{idx:03d}", f"writer {slot} {idx}\n")
                self.assertEqual(ans["code"], "ok", ans)
                self._assert_accounting(ctrl)

        threads = [threading.Thread(target=guarded, args=(list_loop, n), daemon=True) for n in range(listers)]
        threads += [threading.Thread(target=guarded, args=(commit_loop, n), daemon=True) for n in range(writers)]
        with _count_bundle_reads() as reads:
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(120)
        self.assertFalse([t.name for t in threads if t.is_alive()], "deadlock")
        self.assertEqual(errors, [])

        final = _SEED_COUNT + writers * per_writer
        for seen in totals:
            self.assertEqual(seen, sorted(seen))
            self.assertGreaterEqual(seen[0], _SEED_COUNT)
            self.assertLessEqual(seen[-1], final)
        # Each seeded bundle was read once in total; committed ones arrive already summarized.
        self.assertEqual(sorted(reads), [f"seed-{idx:04d}.json" for idx in range(_SEED_COUNT)])
        self.assertEqual(self._reads_per_list(ctrl, final), [0, 0, 0])


if __name__ == "__main__":
    unittest.main()
