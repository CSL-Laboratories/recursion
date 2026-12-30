"""Regression tests for cross-shard sync reentry refusal and O(delta) incremental slicing."""
from __future__ import annotations

import hashlib
import json
import sys
import threading
import tracemalloc
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest.mock import Mock, patch

from recursion_core.mesh import E_MESH_STORE2_UNAVAILABLE, MeshError, two_store_sync as sync


class _FakeDocument:
    """Minimal in-memory Automerge Document substitute recording written keys and records."""

    def __init__(self, *, on_tx=None, on_put=None, on_save=None) -> None:
        self.entries: list[tuple[str, str]] = []
        self.tx_calls = 0
        self.last_tx_puts = 0
        self._on_tx = on_tx
        self._on_put = on_put
        self._on_save = on_save

    @contextmanager
    def transaction(self):
        self.tx_calls += 1
        self.last_tx_puts = 0
        if self._on_tx is not None:
            self._on_tx(self)
        yield self

    def put(self, _root, key: str, _kind, record: str) -> None:
        if self._on_put is not None:
            self._on_put(self, key, record)
        self.entries.append((key, record))
        self.last_tx_puts += 1

    def save(self) -> bytes:
        if self._on_save is not None:
            self._on_save(self)
        return json.dumps([rec for _, rec in self.entries], separators=(",", ":")).encode("utf-8")


class _MeteredHistory(list):
    """Instrumented shard history tracking copy() and slice read widths."""

    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.copy_calls = 0
        self.iter_calls = 0
        self.slice_reads: list[tuple[int | None, int | None, int | None, int]] = []

    def reset_metrics(self) -> None:
        self.copy_calls = 0
        self.iter_calls = 0
        self.slice_reads.clear()

    def copy(self):
        self.copy_calls += 1
        return super().copy()

    def __iter__(self):
        self.iter_calls += 1
        return super().__iter__()

    def __getitem__(self, item):
        out = super().__getitem__(item)
        if isinstance(item, slice):
            self.slice_reads.append((item.start, item.stop, item.step, len(out)))
        return out


def _automerge_module(doc_factory):
    return Mock(Document=doc_factory, ROOT=object(), ScalarType=Mock(Str="str"))


class CrossShardSyncDeadlockAndIncrementalTests(unittest.TestCase):
    def test_cross_shard_adapter_reentry_abba_fails_closed_without_deadlock(self) -> None:
        events: list[dict[str, object]] = []
        enter_barrier = threading.Barrier(2, timeout=2.0)
        exit_barrier = threading.Barrier(2, timeout=2.0)
        nested_errors: dict[str, MeshError] = {}
        peer_locked: dict[str, bool] = {}
        outer_results: dict[str, int] = {}
        worker_errors: list[BaseException] = []
        reentry_armed = threading.Event()
        reentry_armed.set()

        class AbbaAdapter:
            def sync(self, shard: str, rows: list[dict[str, object]]) -> int:
                if reentry_armed.is_set():
                    enter_barrier.wait(timeout=2.0)
                    other = "b" if shard == "p/a" else "a"
                    peer_locked[shard] = mgr._shard_lock(("p", other)).locked()
                    try:
                        mgr.sync_shard("p", other)
                    except MeshError as exc:
                        nested_errors[shard] = exc
                    exit_barrier.wait(timeout=2.0)
                return len(rows)

        mgr = sync.Store2ShardManager(AbbaAdapter(), plane_b_sink=events)
        mgr.apply_mutation("p", "a", "docs/a.md", op_kind="set", valid_time_ms=1, record_time_ms=1, payload={"s": "a"})
        mgr.apply_mutation("p", "b", "docs/b.md", op_kind="set", valid_time_ms=2, record_time_ms=2, payload={"s": "b"})

        def run_sync(kind: str) -> None:
            try:
                outer_results[kind] = mgr.sync_shard("p", kind)
            except BaseException as exc:
                worker_errors.append(exc)

        t_a = threading.Thread(target=run_sync, args=("a",), daemon=True)
        t_b = threading.Thread(target=run_sync, args=("b",), daemon=True)
        t_a.start()
        t_b.start()
        t_a.join(timeout=2.0)
        t_b.join(timeout=2.0)

        self.assertFalse(t_a.is_alive(), "deadlock detected: shard a worker still blocked")
        self.assertFalse(t_b.is_alive(), "deadlock detected: shard b worker still blocked")
        self.assertEqual(worker_errors, [])
        self.assertEqual(outer_results, {"a": 1, "b": 1})
        self.assertEqual(peer_locked, {"p/a": True, "p/b": True})
        self.assertEqual(set(nested_errors), {"p/a", "p/b"})
        for shard, exc in nested_errors.items():
            self.assertEqual(exc.code, E_MESH_STORE2_UNAVAILABLE, shard)
            self.assertIn("recursive shard sync", exc.detail)
        self.assertEqual([e["code"] for e in events], [E_MESH_STORE2_UNAVAILABLE, E_MESH_STORE2_UNAVAILABLE])
        self.assertFalse(mgr._shard_lock(("p", "a")).locked())
        self.assertFalse(mgr._shard_lock(("p", "b")).locked())
        self.assertFalse(getattr(sync._SYNC_LOCAL, "active", False))

        # Locks and thread-local flags are cleanly released: subsequent normal syncs succeed.
        reentry_armed.clear()
        mgr.apply_mutation("p", "a", "docs/a2.md", op_kind="set", valid_time_ms=3, record_time_ms=3, payload={"s": "a2"})
        mgr.apply_mutation("p", "b", "docs/b2.md", op_kind="set", valid_time_ms=4, record_time_ms=4, payload={"s": "b2"})
        self.assertEqual(mgr.sync_shard("p", "a"), 2)
        self.assertEqual(mgr.sync_shard("p", "b"), 2)

    def test_cross_manager_abba_deepcopy_and_builtin_document_reentry_rejected(self) -> None:
        # 1. Cross-manager AB-BA reentry targeting the exact peer-held shard locks fails with zero deadlock.
        enter_barrier = threading.Barrier(2, timeout=2.0)
        exit_barrier = threading.Barrier(2, timeout=2.0)
        nested: dict[str, str] = {}
        peer_locked: dict[str, bool] = {}
        worker_errors: list[BaseException] = []

        class CrossMgrAdapter:
            def __init__(self, label: str, peer_getter, target_kind: str) -> None:
                self._label = label
                self._peer_getter = peer_getter
                self._target_kind = target_kind

            def sync(self, _shard: str, rows: list[dict[str, object]]) -> int:
                enter_barrier.wait(timeout=2.0)
                peer = self._peer_getter()
                peer_locked[self._label] = peer._shard_lock(("p", self._target_kind)).locked()
                try:
                    peer.sync_shard("p", self._target_kind)
                except MeshError as exc:
                    nested[self._label] = exc.code
                exit_barrier.wait(timeout=2.0)
                return len(rows)

        mgr1 = sync.Store2ShardManager(CrossMgrAdapter("m1", lambda: mgr2, "b"))
        mgr2 = sync.Store2ShardManager(CrossMgrAdapter("m2", lambda: mgr1, "a"))
        mgr1.apply_mutation("p", "a", "docs/1.md", op_kind="set", valid_time_ms=1, record_time_ms=1, payload=1)
        mgr2.apply_mutation("p", "b", "docs/2.md", op_kind="set", valid_time_ms=2, record_time_ms=2, payload=2)

        def call_mgr(m: sync.Store2ShardManager, kind: str) -> None:
            try:
                m.sync_shard("p", kind)
            except BaseException as exc:
                worker_errors.append(exc)

        t1 = threading.Thread(target=call_mgr, args=(mgr1, "a"), daemon=True)
        t2 = threading.Thread(target=call_mgr, args=(mgr2, "b"), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        self.assertFalse(t1.is_alive() or t2.is_alive(), "cross-manager AB-BA deadlock detected")
        self.assertEqual(worker_errors, [])
        self.assertEqual(peer_locked, {"m1": True, "m2": True})
        self.assertEqual(nested, {"m1": E_MESH_STORE2_UNAVAILABLE, "m2": E_MESH_STORE2_UNAVAILABLE})
        self.assertFalse(mgr1._shard_lock(("p", "a")).locked())
        self.assertFalse(mgr2._shard_lock(("p", "b")).locked())

        # 2. Payload __deepcopy__ attempting cross-shard sync_shard is rejected and releases locks.
        deepcopy_codes: list[str] = []
        armed = {"on": False}

        class CrossShardDeepcopyPayload:
            def __deepcopy__(self, _memo: dict[int, object]):
                if armed["on"]:
                    try:
                        mgr_dc.sync_shard("p", "b")
                    except MeshError as exc:
                        deepcopy_codes.append(exc.code)
                return self

        class PlainAdapter:
            def sync(self, _shard: str, rows: list[dict[str, object]]) -> int:
                return len(rows)

        mgr_dc = sync.Store2ShardManager(PlainAdapter())
        mgr_dc.apply_mutation(
            "p", "a", "docs/dc.md", op_kind="set",
            valid_time_ms=1, record_time_ms=1, payload=CrossShardDeepcopyPayload(),
        )
        armed["on"] = True
        self.assertEqual(mgr_dc.sync_shard("p", "a"), 1)
        self.assertEqual(deepcopy_codes, [E_MESH_STORE2_UNAVAILABLE])
        self.assertFalse(mgr_dc._shard_lock(("p", "a")).locked())
        self.assertFalse(mgr_dc._shard_lock(("p", "b")).locked())

        # 3. Built-in Document callbacks attempting cross-shard sync_shard are rejected, and
        #    exceptions inside callbacks still clear thread-local active state and shard locks.
        doc_codes: list[str] = []
        mgr_doc = sync.Store2ShardManager()
        mgr_doc.apply_mutation("p", "a", "docs/d1.md", op_kind="set", valid_time_ms=1, record_time_ms=1, payload=1)
        mgr_doc.apply_mutation("p", "b", "docs/d2.md", op_kind="set", valid_time_ms=2, record_time_ms=2, payload=2)
        fail_once = {"boom": True}

        def make_doc():
            def on_tx(_doc) -> None:
                try:
                    mgr_doc.sync_shard("p", "b")
                except MeshError as exc:
                    doc_codes.append(exc.code)
                if fail_once["boom"]:
                    fail_once["boom"] = False
                    raise RuntimeError("injected transaction failure")

            return _FakeDocument(on_tx=on_tx)

        with (
            patch("importlib.util.find_spec", return_value=object()),
            patch.dict(sys.modules, {"automerge.core": _automerge_module(make_doc)}),
        ):
            with self.assertRaisesRegex(RuntimeError, "injected transaction failure"):
                mgr_doc.sync_shard("p", "a")
            self.assertFalse(mgr_doc._shard_lock(("p", "a")).locked())
            self.assertFalse(getattr(sync._SYNC_LOCAL, "active", False))
            # Retry after exception succeeds cleanly for both shards.
            snap_a = json.loads(mgr_doc.sync_shard("p", "a").decode("utf-8"))
            snap_b = json.loads(mgr_doc.sync_shard("p", "b").decode("utf-8"))
            self.assertEqual(len(snap_a), 1)
            self.assertEqual(len(snap_b), 1)
            self.assertEqual(doc_codes, [E_MESH_STORE2_UNAVAILABLE, E_MESH_STORE2_UNAVAILABLE, E_MESH_STORE2_UNAVAILABLE])

        # 4. Adapter with a non-reentrant lock in its sync_shard property (and direct property reentry)
        #    rejects nested sync_shard before invoking the property again, with zero deadlock.
        prop_lock = threading.Lock()
        prop_calls = [0]
        nested_prop_codes: list[str] = []

        class LockingPropertyAdapter:
            @property
            def sync_shard(self):
                prop_calls[0] += 1
                if not prop_lock.acquire(timeout=1.0):
                    raise TimeoutError("sync_shard property deadlocked on adapter lock")
                prop_lock.release()

                def _callback(_shard: str, rows: list[dict[str, object]]) -> int:
                    with prop_lock:
                        for target in ("b", "a"):
                            try:
                                mgr_prop.sync_shard("p", target)
                            except MeshError as exc:
                                nested_prop_codes.append(exc.code)
                    return len(rows)

                return _callback

        mgr_prop = sync.Store2ShardManager(LockingPropertyAdapter())
        mgr_prop.apply_mutation("p", "a", "docs/p1.md", op_kind="set", valid_time_ms=1, record_time_ms=1, payload=1)
        self.assertEqual(mgr_prop.sync_shard("p", "a"), 1)
        self.assertEqual(prop_calls[0], 1, "nested sync_shard must reject before re-reading adapter property")
        self.assertEqual(nested_prop_codes, [E_MESH_STORE2_UNAVAILABLE, E_MESH_STORE2_UNAVAILABLE])
        self.assertFalse(getattr(sync._SYNC_LOCAL, "active", False))

        # Direct reentry from inside the sync_shard property getter itself also rejects immediately.
        direct_prop_codes: list[str] = []
        direct_calls = [0]

        class DirectReentrantPropertyAdapter:
            @property
            def sync_shard(self):
                direct_calls[0] += 1
                try:
                    mgr_direct.sync_shard("p", "b")
                except MeshError as exc:
                    direct_prop_codes.append(exc.code)
                return lambda _shard, rows: len(rows)

        mgr_direct = sync.Store2ShardManager(DirectReentrantPropertyAdapter())
        mgr_direct.apply_mutation("p", "a", "docs/p2.md", op_kind="set", valid_time_ms=2, record_time_ms=2, payload=2)
        self.assertEqual(mgr_direct.sync_shard("p", "a"), 1)
        self.assertEqual(direct_calls[0], 1)
        self.assertEqual(direct_prop_codes, [E_MESH_STORE2_UNAVAILABLE])
        self.assertFalse(getattr(sync._SYNC_LOCAL, "active", False))

    def test_mutation_callbacks_without_sync_reentry_continue_working(self) -> None:
        barrier = threading.Barrier(2, timeout=2.0)
        worker_errors: list[BaseException] = []
        observed_shards: dict[str, int] = {}
        mutate_enabled = threading.Event()
        mutate_enabled.set()

        class MutatingAdapter:
            def sync(self, shard: str, rows: list[dict[str, object]]) -> int:
                if mutate_enabled.is_set():
                    barrier.wait(timeout=2.0)
                    other = "b" if shard == "p/a" else "a"
                    own = "a" if shard == "p/a" else "b"
                    mgr.apply_mutation(
                        "p", other, f"docs/from_{own}.md", op_kind="set",
                        valid_time_ms=10, record_time_ms=10, payload={"from": own},
                    )
                    mgr.apply_mutation(
                        "p", own, f"docs/self_{own}.md", op_kind="set",
                        valid_time_ms=11, record_time_ms=11, payload={"self": own},
                    )
                    observed_shards[shard] = len(mgr.shards[shard])
                return len(rows)

        mgr = sync.Store2ShardManager(MutatingAdapter())
        mgr.apply_mutation("p", "a", "docs/init_a.md", op_kind="set", valid_time_ms=1, record_time_ms=1, payload=0)
        mgr.apply_mutation("p", "b", "docs/init_b.md", op_kind="set", valid_time_ms=2, record_time_ms=2, payload=0)

        out: dict[str, int] = {}

        def worker(kind: str) -> None:
            try:
                out[kind] = mgr.sync_shard("p", kind)
            except BaseException as exc:
                worker_errors.append(exc)

        t1 = threading.Thread(target=worker, args=("a",), daemon=True)
        t2 = threading.Thread(target=worker, args=("b",), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        self.assertFalse(t1.is_alive() or t2.is_alive())
        self.assertEqual(worker_errors, [])
        self.assertEqual(out, {"a": 1, "b": 1})
        self.assertEqual(len(mgr.shards["p/a"]), 3)
        self.assertEqual(len(mgr.shards["p/b"]), 3)
        self.assertGreaterEqual(observed_shards["p/a"], 2)
        self.assertGreaterEqual(observed_shards["p/b"], 2)

        mutate_enabled.clear()
        self.assertEqual(mgr.sync_shard("p", "a"), 3)
        self.assertEqual(mgr.sync_shard("p", "b"), 3)

        # Built-in document transaction callback appending mutations also succeeds and advances cleanly.
        mgr_doc = sync.Store2ShardManager()
        mgr_doc.apply_mutation("p", "a", "docs/0.md", op_kind="set", valid_time_ms=1, record_time_ms=1, payload=0)
        fired = {"done": False}

        def make_doc():
            def on_tx(_doc) -> None:
                if not fired["done"]:
                    fired["done"] = True
                    mgr_doc.apply_mutation("p", "a", "docs/1.md", op_kind="set", valid_time_ms=2, record_time_ms=2, payload=1)
                    mgr_doc.apply_mutation("p", "b", "docs/b.md", op_kind="set", valid_time_ms=3, record_time_ms=3, payload=2)

            return _FakeDocument(on_tx=on_tx)

        with (
            patch("importlib.util.find_spec", return_value=object()),
            patch.dict(sys.modules, {"automerge.core": _automerge_module(make_doc)}),
        ):
            first = json.loads(mgr_doc.sync_shard("p", "a").decode("utf-8"))
            second = json.loads(mgr_doc.sync_shard("p", "a").decode("utf-8"))
            other = json.loads(mgr_doc.sync_shard("p", "b").decode("utf-8"))
            self.assertEqual(len(first), 1)
            self.assertEqual(len(second), 2)
            self.assertEqual(len(other), 1)

    def test_incremental_sync_copies_only_delta_tail_across_growing_history(self) -> None:
        delta = 5
        sizes = (500, 2000, 4000)

        for total in sizes:
            with self.subTest(history_size=total):
                mgr = sync.Store2ShardManager()
                key = ("p", "inc")
                history = _MeteredHistory()
                mgr._shards[key] = history
                docs: list[_FakeDocument] = []

                def make_doc() -> _FakeDocument:
                    doc = _FakeDocument()
                    docs.append(doc)
                    return doc

                for i in range(total):
                    mgr.apply_mutation(
                        "p", "inc", f"docs/n{i}.md", op_kind="set",
                        valid_time_ms=i, record_time_ms=i, payload={"idx": i},
                    )

                with (
                    patch("importlib.util.find_spec", return_value=object()),
                    patch.dict(sys.modules, {"automerge.core": _automerge_module(make_doc)}),
                ):
                    mgr.sync_shard("p", "inc")
                    self.assertEqual(len(docs), 1)
                    self.assertEqual(len(docs[0].entries), total)
                    self.assertEqual(history.copy_calls, 0)
                    self.assertEqual(history.iter_calls, 0)

                    # Append only delta entries and assert exact O(delta) slicing.
                    history.reset_metrics()
                    for i in range(total, total + delta):
                        mgr.apply_mutation(
                            "p", "inc", f"docs/n{i}.md", op_kind="set",
                            valid_time_ms=i, record_time_ms=i, payload={"idx": i},
                        )
                    raw = mgr.sync_shard("p", "inc")
                    self.assertEqual(history.copy_calls, 0, "incremental sync must not call list.copy()")
                    self.assertEqual(history.iter_calls, 0, "incremental sync must not iterate full history")
                    self.assertEqual(history.slice_reads, [(total, None, None, delta)])
                    self.assertEqual(docs[0].last_tx_puts, delta)
                    self.assertEqual(len(docs[0].entries), total + delta)

                    # Verify exact key format and payload continuity across the incremental boundary.
                    boundary_key, boundary_rec = docs[0].entries[total]
                    expected_hash = hashlib.sha256(boundary_rec.encode("utf-8")).hexdigest()
                    self.assertEqual(boundary_key, f"{total}/{expected_hash}")
                    self.assertEqual(json.loads(boundary_rec)["payload"], {"idx": total})
                    self.assertEqual(len(json.loads(raw.decode("utf-8"))), total + delta)

                    # Idempotent zero-delta resync copies 0 entries and performs no transaction.
                    history.reset_metrics()
                    tx_before = docs[0].tx_calls
                    mgr.sync_shard("p", "inc")
                    self.assertEqual(history.copy_calls, 0)
                    self.assertEqual(history.slice_reads, [(total + delta, None, None, 0)])
                    self.assertEqual(docs[0].tx_calls, tx_before)

        # Also measure real plain-list allocations via tracemalloc across N=500, 2000, 4000.
        alloc_peaks = {total: self._measure_incremental_peak(total, delta) for total in sizes}
        # Full-list copy at N=4000 vs N=500 would add >= 28 KiB just for the 3500-pointer list copy.
        self.assertLess(
            alloc_peaks[4000] - alloc_peaks[500],
            16_384,
            f"incremental sync peak memory scaled with total history: {alloc_peaks}",
        )

        # Verify pre-existing tracemalloc tracing stays enabled after measurement.
        started_here = not tracemalloc.is_tracing()
        if started_here:
            tracemalloc.start()
        try:
            self.assertGreaterEqual(self._measure_incremental_peak(500, delta), 0)
            self.assertTrue(tracemalloc.is_tracing())
        finally:
            if started_here:
                tracemalloc.stop()

    def _measure_incremental_peak(self, total: int, delta: int) -> int:
        mgr = sync.Store2ShardManager()
        for i in range(total):
            mgr.apply_mutation(
                "p", "alloc", "docs/a.md", op_kind="set",
                valid_time_ms=i, record_time_ms=i, payload=i,
            )

        class _LeanDoc:
            def __init__(self) -> None:
                self.puts = 0

            @contextmanager
            def transaction(self):
                yield self

            def put(self, _root, _key: str, _kind, _record: str) -> None:
                self.puts += 1

            def save(self) -> bytes:
                return b"ok"

        with (
            patch("importlib.util.find_spec", return_value=object()),
            patch.dict(sys.modules, {"automerge.core": _automerge_module(_LeanDoc)}),
        ):
            mgr.sync_shard("p", "alloc")
            for i in range(total, total + delta):
                mgr.apply_mutation(
                    "p", "alloc", "docs/a.md", op_kind="set",
                    valid_time_ms=i, record_time_ms=i, payload=i,
                )
            was_tracing = tracemalloc.is_tracing()
            if not was_tracing:
                tracemalloc.start()
            try:
                tracemalloc.reset_peak()
                cur_before, _ = tracemalloc.get_traced_memory()
                mgr.sync_shard("p", "alloc")
                _cur, peak = tracemalloc.get_traced_memory()
            finally:
                if not was_tracing:
                    tracemalloc.stop()
            self.assertEqual(mgr._documents[("p", "alloc")][1], total + delta)
            return peak - cur_before

    def test_concurrent_independent_shards_and_writers_preserve_exact_incremental_history(self) -> None:
        mgr = sync.Store2ShardManager()
        shard_names = ("s0", "s1", "s2", "s3")
        per_shard = 60
        docs_by_shard: dict[str, _FakeDocument] = {}
        doc_lock = threading.Lock()

        def make_doc() -> _FakeDocument:
            return _FakeDocument()

        with (
            patch("importlib.util.find_spec", return_value=object()),
            patch.dict(sys.modules, {"automerge.core": _automerge_module(make_doc)}),
        ):
            barrier = threading.Barrier(len(shard_names) * 2, timeout=5.0)

            def writer(name: str) -> None:
                barrier.wait(timeout=5.0)
                for i in range(per_shard):
                    mgr.apply_mutation(
                        "p", name, f"docs/{name}_{i}.md", op_kind="set",
                        valid_time_ms=i, record_time_ms=i, payload={"shard": name, "seq": i},
                    )

            def syncer(name: str) -> None:
                barrier.wait(timeout=5.0)
                for _ in range(per_shard // 2):
                    mgr.sync_shard("p", name)
                with doc_lock:
                    docs_by_shard[name] = mgr._documents[("p", name)][0]

            with ThreadPoolExecutor(max_workers=len(shard_names) * 2) as pool:
                futs = [pool.submit(writer, s) for s in shard_names] + [pool.submit(syncer, s) for s in shard_names]
                for fut in futs:
                    fut.result(timeout=10.0)

            # Final drain per shard commits every remaining mutation exactly once in order.
            for name in shard_names:
                final_records = json.loads(mgr.sync_shard("p", name).decode("utf-8"))
                self.assertEqual(len(final_records), per_shard)
                seqs = [json.loads(r)["payload"]["seq"] for r in final_records]
                self.assertEqual(seqs, list(range(per_shard)))
                self.assertEqual(mgr._documents[("p", name)][1], per_shard)
                self.assertEqual(len(docs_by_shard[name].entries), per_shard)


if __name__ == "__main__":
    unittest.main()
