"""Standalone reproducers for C-02: Cross-OS completed result RAM LRU and cold-boot lazy load."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.api import ControlAPI
from recursion_core.daemon import _crossos_registry, _ephem_sqlite_flusher as flusher
from recursion_core.daemon._crossos_daemon import CrossOSDaemonRegistry
from recursion_core.daemon._crossos_killtree import CrossOSKillTree
from recursion_core.daemon._crossos_registry import CrossOSExitReconciler, DurableLocalRunRegistry
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.daemon.crossos_runtime import _CrossOSStarter
from recursion_core.events.db import StoreError
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.hostos.persistence import is_native_win32


def _private_dir(root: Path, name: str) -> Path:
    path = root / name
    if is_native_win32():
        from recursion_core.daemon._local_endpoint import win32_open_verified_dir

        real, handle, _sid, _sddl, _nat = win32_open_verified_dir(str(path), create=True, repair=True)
        real.release_handle(handle)
        return path
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(path, 0o700)
    return path


class _StubRegistry:
    """In-memory stand-in for DurableLocalRunRegistry to test starter LRU bounds on any SQLite version."""

    def __init__(self) -> None:
        self.persisted: dict[str, dict[str, object]] = {}
        self.load_calls: list[str] = []

    def save_observation(self, run_id: str, *, observed=None, result=None, **_kwargs) -> None:
        if isinstance(result, dict):
            self.persisted[run_id] = dict(result)

    def has_persisted_result(self, run_id: str) -> bool:
        return run_id in self.persisted

    def load_persisted_result(self, run_id: str) -> dict[str, object] | None:
        self.load_calls.append(run_id)
        item = self.persisted.get(run_id)
        return dict(item) if item is not None else None


class _StubReconciler:
    def __init__(self, registry: _StubRegistry) -> None:
        self._registry = registry


class C02StarterBoundsReproTests(unittest.TestCase):
    def test_without_registry_fallback_survives_until_deleted_or_restored(self) -> None:
        starter = _CrossOSStarter()
        results = starter.results
        results.max_entries = 1
        for rid in ("remove", "restore"):
            starter.record_result_and_notify(rid, {"status": "error", "detail": rid})
        self.assertIn("remove", results)
        self.assertEqual(results["remove"]["detail"], "remove")
        self.assertEqual((len(results), results._bytes), (0, 0))
        self.assertFalse(results._pinned)
        del results["remove"]
        self.assertNotIn("remove", results)
        self.assertIsNone(results.get("remove"))
        with self.assertRaises(KeyError):
            del results["remove"]

        starter.restore_persisted_result("restore", {"status": "ok"})
        self.assertFalse(results._retained)
        self.assertEqual(results["restore"], {"status": "ok"})
        starter.restore_persisted_result("new", {"status": "ok"})
        self.assertIsNone(results.get("restore"))

    def test_result_sizing_is_outside_publication_lock_and_reused_on_unpin(self) -> None:
        starter = _CrossOSStarter()
        results = starter.results
        results.max_entries = 1
        payload = {"status": "ok", "body": "x" * 4000}
        dumps = json.dumps
        probes = []

        def lock_available():
            if not starter._result_lock.acquire(blocking=False):
                return False
            starter._result_lock.release()
            return True

        def probe(*args, **kwargs):
            probes.append(pool.submit(lock_available).result(timeout=5))
            return dumps(*args, **kwargs)

        with ThreadPoolExecutor(max_workers=1) as pool, mock.patch.object(json, "dumps", probe):
            starter.record_result_and_notify("published", payload)
            starter.restore_persisted_result("restored", payload)
            self.assertTrue(starter.claim_result("first", payload))
            self.assertTrue(starter.claim_result("second", payload))
            self.assertEqual(probes, [True] * 4)
            # Both publications are pinned. The second does not fit until the first unpins.
            self.assertNotIn("second", results._items)
            self.assertEqual(results["second"], payload)
            probes.clear()
            with starter._result_lock:
                self.assertEqual(results.pin("first", {}), payload)
                results.unpin("first")
                results.unpin("second")
                self.assertEqual(results.pin("second", {}), payload)
                results.unpin("second")
            self.assertEqual(probes, [])
        self.assertEqual(list(results), ["second"])
        self.assertEqual(results._bytes, len(dumps(payload)))

    def test_nested_list_context_does_not_affect_other_readers_or_cache_stub_loads(self) -> None:
        registry = _StubRegistry()
        result = {"status": "ok", "text": "full"}
        registry.persisted.update({"a": result, "b": result})
        starter = _CrossOSStarter(reconciler=_StubReconciler(registry))
        with starter.results.list_scan_mode():
            with starter.results.list_scan_mode():
                self.assertEqual(starter.results.get("a"), result)
            self.assertEqual(starter.results.get("a"), result)
            self.assertNotIn("a", starter.results)
            with ThreadPoolExecutor(max_workers=1) as pool:
                self.assertEqual(pool.submit(starter.results.get, "b").result(timeout=5), result)
            self.assertIn("b", starter.results)
        self.assertEqual(starter.results["a"], result)
        self.assertIn("a", starter.results)

    def test_starter_results_bounded_in_ram_with_on_demand_fallback(self) -> None:
        reg = _StubRegistry()
        starter = _CrossOSStarter()
        starter.set_reconciler(_StubReconciler(reg))

        body = "X" * 65536  # 64 KiB each (~19.2 MiB across 300 runs)
        for i in range(300):
            rid = f"run-mem-{i:04d}"
            starter.record_result_and_notify(rid, {"status": "ok", "index": i, "payload": body})

        self.assertLessEqual(
            len(starter.results), 256,
            f"starter.results grew unbounded to {len(starter.results)} entries",
        )
        # Oldest evicted run still resolves on demand via persisted fallback and remains recorded.
        self.assertTrue(starter.has_recorded_result("run-mem-0000"))
        loaded = starter.results.get("run-mem-0000")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["index"], 0)
        self.assertEqual(len(loaded["payload"]), 65536)
        self.assertIn("run-mem-0000", reg.load_calls)


@unittest.skipIf(os.name == "nt" and not is_native_win32(), "requires POSIX or native Win32 file locks")
class C02ResultLruSqliteReproTests(unittest.TestCase):
    def _registry(self, state_dir=None):
        if state_dir is None:
            root = self.enterContext(tempfile.TemporaryDirectory(prefix="c02-runs-"))
            state_dir = _private_dir(Path(root), "state")
        registry = DurableLocalRunRegistry(state_dir, defer_ephemeral_runs=True)
        self.addCleanup(registry.close)
        return registry, state_dir

    def _starter(self, reg):
        starter = _CrossOSStarter(reconciler=SimpleNamespace(_registry=reg))
        starter._daemon_registry = CrossOSDaemonRegistry(reg)
        return starter

    def _publish(self, starter, count):
        for i in range(count):
            rid = f"r{i:04d}"
            group = f"/in-process/recursion-run-{rid}.service"
            starter.results.registry.put({
                "run_id": rid, "engine": "recursion_loop", "tenant": "t1", "state": "running",
                "started_at": float(i + 1), "cgroup": group, "stop": None, "start_key": None,
            })
            starter._daemon_registry.add(rid, "boot", unit=group)
            starter._daemon_registry.state(rid, "terminated", "in_process_ended")
            starter.record_result_and_notify(rid, self._payload(i))

    @staticmethod
    def _payload(i):
        return {"status": "ok", "code": i, "detail": f"completed {i}", "text": "full payload", "events": [i]}

    def _assert_unflushed_visible(self, reg, starter):
        self.assertNotIn("r0000", starter.results)
        self.assertNotIn("r0000", reg._persisted_result_ids)
        self.assertTrue(reg.has_persisted_result("r0000"))
        self.assertTrue(starter.has_recorded_result("r0000"))
        # A fresh facade has no notification history to mask a missing registry entry.
        self.assertTrue(self._starter(reg).has_recorded_result("r0000"))
        result = starter.results.get("r0000")
        self.assertEqual(result, self._payload(0))
        result["events"].append("mutated")
        self.assertEqual(reg.load_persisted_result("r0000"), self._payload(0))
        self.assertEqual(reg.get_result_summary("r0000"), {"status": "ok", "code": 0, "detail": "completed 0"})

    def test_evicted_result_visible_while_writer_holds_database_lock(self) -> None:
        reg, _ = self._registry()
        starter = self._starter(reg)
        entered, release = threading.Event(), threading.Event()
        write_batch = reg._ephem_flusher._write_batch

        def blocked_write(batch, relax):
            entered.set()
            if not release.wait(10):
                raise TimeoutError("reader waited on SQLite")
            write_batch(batch, relax)

        with ThreadPoolExecutor(max_workers=1) as pool, mock.patch.object(reg._ephem_flusher, "_write_batch", blocked_write):
            try:
                self._publish(starter, 300)
                self.assertTrue(entered.wait(5))
                pool.submit(self._assert_unflushed_visible, reg, starter).result(timeout=5)
            finally:
                release.set()
        reg.flush_ephemeral()
        self.assertNotIn("r0000", reg._unflushed_results)

    def test_evicted_result_visible_while_sqlite_writes_fail(self) -> None:
        reg, _ = self._registry()
        starter = self._starter(reg)
        with mock.patch.object(_crossos_registry, "_write_rows", side_effect=sqlite3.OperationalError("busy")):
            self._publish(starter, 300)
            with self.assertRaises(StoreError) as caught:
                reg.flush_ephemeral()
            self.assertEqual(caught.exception.code, "store_unavailable")
            self.assertEqual(len(reg._unflushed_results), 300)
            self._assert_unflushed_visible(reg, starter)
        reg.flush_ephemeral()
        self.assertEqual(reg.load_persisted_result("r0000"), self._payload(0))

    def _control(self, reg, state_dir, starter, *, wrapped):
        api = ControlAPI(reg, None, starter, time.time)
        daemon = SimpleNamespace(registry=starter._daemon_registry)
        cls = DaemonControl
        if wrapped:
            if is_native_win32():
                from recursion_core.daemon._inproc_fastpath import CrossOSDaemonControl as platform_control
            else:
                from recursion_core.daemon._crossos_daemon import _PosixDaemonControl as platform_control
            cls = flusher._summary_list_control(platform_control)
        return cls(api, reg, daemon, starter, state_dir, list_reply_bytes=8 * 1024 * 1024)

    def test_failed_in_process_writes_keep_all_270_results_visible_to_control(self) -> None:
        reg, state_dir = self._registry()
        starter = self._starter(reg)
        failure = StoreError("store_unavailable", "busy")
        with (mock.patch.object(starter._daemon_registry, "persist_in_process_result", side_effect=failure) as write,
              mock.patch("recursion_core.daemon.crossos_runtime.log")):
            self._publish(starter, 270)
        self.assertEqual(write.call_count, 270)
        ids = {f"r{i:04d}" for i in range(270)}
        self.assertEqual(starter._notified_results, ids)
        self.assertFalse(any(reg.has_persisted_result(rid) for rid in ids))
        self.assertFalse(list(state_dir.glob("runs/*/result.json")))
        starter.record_result_and_notify("r0000", {"status": "duplicate"})
        control = self._control(reg, state_dir, starter, wrapped=False)
        for i in range(270):
            rid = f"r{i:04d}"
            self.assertEqual(starter.results.get(rid), self._payload(i))
            self.assertEqual(control._result(rid), self._payload(i))
        for i in (0, 1, 13, 269):
            status = control.call("run.status", {"run_id": f"r{i:04d}"})
            self.assertEqual(status["run"]["result"], self._payload(i))
        rows = self._control(reg, state_dir, starter, wrapped=True).call("run.list", {})["runs"]
        self.assertEqual({row["run_id"] for row in rows}, ids)
        for row in rows:
            i = int(row["run_id"][1:])
            self.assertEqual(row["result"], {"status": "ok", "code": i, "detail": f"completed {i}"})
        self.assertEqual(set(starter.results._retained), ids)
        self.assertFalse(starter.results._pinned)
        self.assertEqual((len(starter.results), starter.results._bytes), (0, 0))

    def _oversized_payload(self, starter):
        self.assertEqual(starter.results.max_bytes, 16 * 1024 * 1024)
        return dict(self._payload(0), text="X" * (starter.results.max_bytes + 1))

    def test_failed_external_write_keeps_oversized_payload_without_file(self) -> None:
        reg, state_dir = self._registry()
        starter = self._starter(reg)
        control = self._control(reg, state_dir, starter, wrapped=False)
        reg.save_observation("large", observed={"state": "terminated"})
        payload = self._oversized_payload(starter)
        with (mock.patch.object(reg, "save_observation", side_effect=sqlite3.OperationalError("busy")) as write,
              self.assertLogs("recursion_core.daemon.crossos_runtime", "WARNING")):
            starter.record_result_and_notify("large", payload)
        write.assert_called_once_with("large", observed=None, result=payload)
        self.assertFalse((state_dir / "runs" / "large" / "result.json").exists())
        self.assertFalse(reg.has_persisted_result("large"))
        self.assertIn("large", starter._notified_results)
        self.assertIsNotNone(starter.results.get("large"))
        self.assertEqual(starter.results.get("large"), payload)
        self.assertEqual(control._result("large"), payload)
        self.assertIn("large", starter.results._retained)
        self.assertFalse(starter.results._pinned)
        self.assertEqual((len(starter.results), starter.results._bytes), (0, 0))

    def test_save_without_observed_row_retains_result_after_eviction_pressure(self) -> None:
        reg, state_dir = self._registry()
        starter = self._starter(reg)
        starter.results.max_entries = 1
        with mock.patch.object(reg, "save_observation", wraps=reg.save_observation) as save:
            starter.record_result_and_notify("missing", self._payload(1))
        save.assert_called_once_with("missing", observed=None, result=self._payload(1))
        self.assertFalse(reg.has_persisted_result("missing"))
        self.assertFalse((state_dir / "runs" / "missing" / "result.json").exists())
        reg.save_observation("external", observed={"state": "terminated"})
        starter.record_result_and_notify("external", self._payload(2))
        self.assertTrue(reg.has_persisted_result("external"))
        self.assertEqual(starter.results.get("missing"), self._payload(1))
        self.assertEqual(set(starter.results._retained), {"missing"})
        self.assertFalse(starter.results._pinned)
        self.assertEqual(list(starter.results), ["external"])
        self.assertEqual(starter.results._bytes, len(json.dumps(self._payload(2))))

    def test_interleaved_failures_leave_full_lru_for_persisted_results(self) -> None:
        reg, _ = self._registry()
        starter = self._starter(reg)
        persist = starter._daemon_registry.persist_in_process_result
        failed = {"r0001", "r0100", "r0269"}

        def selective_write(rid, result):
            if rid in failed:
                raise OSError("write failed")
            return persist(rid, result)

        with (mock.patch.object(starter._daemon_registry, "persist_in_process_result", selective_write),
              self.assertLogs("recursion_core.daemon.crossos_runtime", "WARNING")):
            self._publish(starter, 273)
        reg.flush_ephemeral()
        results = starter.results
        persisted = [f"r{i:04d}" for i in range(273) if f"r{i:04d}" not in failed]
        self.assertEqual(reg._persisted_result_ids, set(persisted))
        self.assertFalse(results._pinned)
        self.assertEqual(list(results), persisted[-256:])
        self.assertEqual(results._bytes, sum(len(json.dumps(self._payload(int(r[1:])))) for r in results))
        self.assertEqual(set(results._retained), failed)
        for rid in failed:
            self.assertEqual(results.get(rid), self._payload(int(rid[1:])))
        self.assertNotIn("r0000", results)
        self.assertNotIn("r0000", reg._result_cache)
        statements = []
        reg._conn.set_trace_callback(statements.append)
        self.assertEqual(results.get("r0000"), self._payload(0))
        self.assertEqual(len(self._result_reads(statements)), 1)
        self.assertEqual(list(results), persisted[-255:] + ["r0000"])
        self.assertEqual(set(results._retained), failed)

    def test_persisted_oversized_external_result_reloads_without_caching(self) -> None:
        reg, _ = self._registry()
        starter = self._starter(reg)
        payload = self._oversized_payload(starter)
        reg.save_observation("large", observed={"state": "terminated"})
        starter.record_result_and_notify("large", payload)
        self.assertTrue(reg.has_persisted_result("large"))
        self.assertNotIn("large", starter.results)
        self.assertNotIn("large", reg._result_cache)
        statements = []
        reg._conn.set_trace_callback(statements.append)
        self.assertEqual(starter.results.get("large"), payload)
        self.assertEqual(len(self._result_reads(statements)), 1)
        for cache in (starter.results, reg._result_cache):
            self.assertNotIn("large", cache)
            self.assertFalse(cache._pinned)
            self.assertEqual((len(cache), cache._bytes), (0, 0))

    def test_interrupted_notify_retries_original_oversized_result_then_releases_it(self) -> None:
        reg, _ = self._registry()
        starter = self._starter(reg)
        reg.save_observation("retry", observed={"state": "terminated"})
        original = self._oversized_payload(starter)
        observer = mock.Mock()
        starter.add_result_observer(observer)
        with (mock.patch.object(starter._result_observers, "notify", side_effect=KeyboardInterrupt),
              self.assertRaises(KeyboardInterrupt)):
            starter.record_result_and_notify("retry", original)
        self.assertTrue(reg.has_persisted_result("retry"))
        self.assertNotIn("retry", starter._notified_results)
        self.assertNotIn("retry", starter._notifying_results)
        self.assertIn("retry", starter.results)
        self.assertIn("retry", starter.results._retained)
        self.assertFalse(starter.results._pinned)
        starter.record_result_and_notify("retry", {"status": "replacement"})
        observer.assert_called_once_with("retry", original)
        self.assertIn("retry", starter._notified_results)
        self.assertFalse(starter.results._retained)
        self.assertFalse(starter.results._pinned)
        self.assertNotIn("retry", starter.results)
        self.assertEqual(starter.results._bytes, 0)
        self.assertEqual(reg.load_persisted_result("retry"), original)

    def test_raw_list_and_direct_summaries_preserve_recency_without_frames_and_reuse_file_cache(self) -> None:
        reg, state_dir = self._registry()
        starter = self._starter(reg)
        starter.results.max_entries = 3
        self._publish(starter, 4)
        reg.flush_ephemeral()
        control = self._control(reg, state_dir, starter, wrapped=False)

        # Leave r0000 evicted and put both LRUs out of run.list order.
        self.assertEqual(starter.results["r0002"], self._payload(2))
        self.assertEqual(reg.load_persisted_result("r0001"), self._payload(1))
        hot = ("r0001", "r0003", "r0002")
        self.assertEqual(tuple(starter.results), hot)
        cached = tuple(reg._result_cache)

        reg.put({"run_id": "r0004", "engine": "codex", "tenant": "t1", "state": "ended", "started_at": 5.0})
        self.assertFalse(reg.has_persisted_result("r0004"))
        path = state_dir / "runs" / "r0004" / "result.json"
        path.parent.mkdir(parents=True)
        path.write_bytes(json.dumps(self._payload(4)).encode())
        expected = {f"r{i:04d}": {"status": "ok", "code": i, "detail": f"completed {i}"} for i in range(5)}
        no_frames = SimpleNamespace(_getframe=mock.Mock(side_effect=AssertionError("frame walk")))
        with mock.patch.object(flusher, "sys", no_frames):
            rows = control.call("run.list", {})["runs"]
            self.assertEqual({row["run_id"]: row["result"] for row in rows}, expected)
            self.assertEqual(tuple(starter.results), hot)
            self.assertEqual(tuple(reg._result_cache), cached)
            with mock.patch("recursion_core.daemon.control_adapter._read_summaries",
                            side_effect=AssertionError("reread unchanged result.json")):
                for rid, summary in expected.items():
                    self.assertEqual(control._observed_result(rid, full=False), summary)
            self.assertEqual(tuple(starter.results), hot)
            self.assertEqual(tuple(reg._result_cache), cached)

            # A new file with the same size and mtime must invalidate the cached summary.
            stamp = path.stat().st_mtime_ns
            replacement = path.with_suffix(".new")
            replacement.write_bytes(json.dumps(self._payload(5)).encode())
            os.utime(replacement, ns=(stamp, stamp))
            os.replace(replacement, path)
            self.assertEqual(control._observed_result("r0004", full=False)["code"], 5)
        no_frames._getframe.assert_not_called()

    def test_list_2000_results_without_sqlite_reads_or_eviction_before_and_after_reopen(self) -> None:
        reg, state_dir = self._registry()
        starter = self._starter(reg)
        self._publish(starter, 2000)
        reg.flush_ephemeral()
        for cold in (False, True):
            if cold:
                reg.close()
                reg, _ = self._registry(state_dir)
                starter = self._starter(reg)
                self.assertEqual(len(starter.results), 0)
                self.assertEqual(len(reg._result_cache), 0)
                for i in range(1744, 2000):
                    self.assertEqual(starter.results[f"r{i:04d}"], self._payload(i))
            statements = []
            reg._conn.set_trace_callback(statements.append)
            for wrapped in (False, True):
                with self.subTest(cold=cold, wrapped=wrapped):
                    control = self._control(reg, state_dir, starter, wrapped=wrapped)
                    if wrapped:
                        # Give the TLS wrapper a different recency order from the list.
                        starter.results.get("r1744")
                    hot = tuple(starter.results)
                    self.assertEqual(len(hot), 256)
                    cached = tuple(reg._result_cache)
                    statements.clear()
                    no_frames = SimpleNamespace(_getframe=mock.Mock(side_effect=AssertionError("frame walk")))
                    with mock.patch.object(flusher, "sys", no_frames) if wrapped else nullcontext():
                        answer = control.call("run.list", {})
                    self.assertEqual(answer["code"], "ok")
                    self.assertEqual(len(answer["runs"]), 2000)
                    for i, row in enumerate(answer["runs"]):
                        self.assertEqual(row["run_id"], f"r{i:04d}")
                        self.assertEqual(row["result"], {"status": "ok", "code": i, "detail": f"completed {i}"})
                    self.assertEqual(self._result_reads(statements), [])
                    self.assertEqual(tuple(starter.results), hot)
                    self.assertEqual(tuple(reg._result_cache), cached)
                    self.assertNotIn("r0000", starter.results)
            for wrapped, rid in ((False, "r0000"), (True, "r0001")):
                control = self._control(reg, state_dir, starter, wrapped=wrapped)
                full = control.call("run.status", {"run_id": rid})["run"]["result"]
                self.assertEqual(full, self._payload(int(rid[1:])))
                self.assertIn(rid, starter.results)
            self.assertEqual(len(self._result_reads(statements)), 2)
            reg._conn.set_trace_callback(None)

    @staticmethod
    def _result_reads(statements):
        return [sql for sql in statements if "select" in sql.lower() and "result_json" in sql.lower()]

    def test_large_or_complex_detail_falls_back_without_caching(self) -> None:
        reg, state_dir = self._registry()
        self._publish(self._starter(reg), 3)
        reg.flush_ephemeral()
        details = ["x" * 4097, {"nested": ["detail"]}]
        for i, detail in enumerate(details):
            rid = f"r{i:04d}"
            self.assertIsNotNone(reg.get_result_summary(rid))
            reg.save_observation(rid, result=dict(self._payload(i), detail=detail))
            self.assertIsNone(reg.get_result_summary(rid))
        reg.close()
        reg, _ = self._registry(state_dir)
        starter = self._starter(reg)
        self.assertEqual(starter.results["r0002"], self._payload(2))
        for wrapped in (False, True):
            control = self._control(reg, state_dir, starter, wrapped=wrapped)
            with mock.patch.object(reg, "load_persisted_result", wraps=reg.load_persisted_result) as load:
                rows = control.call("run.list", {})["runs"]
            self.assertEqual(load.call_args_list, [mock.call("r0000", cache=False), mock.call("r0001", cache=False)])
            for i, detail in enumerate(details):
                self.assertEqual(rows[i]["result"], {"status": "ok", "code": i, "detail": detail})
            self.assertEqual(list(starter.results), ["r0002"])
            self.assertEqual(list(reg._result_cache), ["r0002"])

    def test_full_sqlite_load_and_cached_load_reuse_serialized_size(self) -> None:
        reg, state_dir = self._registry()
        payload = self._payload(1)
        reg.save_observation("r", observed={"state": "terminated"}, result=payload)
        reg.close()
        reg, _ = self._registry(state_dir)
        size = len(json.dumps(payload, sort_keys=True))
        with mock.patch.object(json, "dumps", side_effect=AssertionError("unexpected serialization")) as dumps:
            first, second = self._starter(reg), self._starter(reg)
            self.assertEqual(first.results.get("r"), payload)
            self.assertEqual(second.results["r"], payload)
            self.assertEqual((first.results._bytes, second.results._bytes), (size, size))
            dumps.assert_not_called()

    def test_bad_json_or_non_object_defers_corruption_error_until_full_read(self) -> None:
        reg, state_dir = self._registry()
        for rid, raw in (("invalid", "{"), ("array", "[]"), ("null", "null")):
            reg.save_observation(rid, observed={"state": "terminated"}, result={"status": "ok"})
            reg._conn.execute("UPDATE crossos_run_meta SET result_json = ? WHERE run_id = ?", (raw, rid))
            reg._conn.commit()
        reg.close()
        reg, _ = self._registry(state_dir)
        for rid in ("invalid", "array", "null"):
            with self.subTest(rid=rid):
                self.assertTrue(reg.has_persisted_result(rid))
                self.assertIsNone(reg.get_result_summary(rid))
                with self.assertRaises(StoreError) as caught:
                    reg.load_persisted_result(rid)
                self.assertEqual(caught.exception.code, "store_corrupt")

    def test_summary_scalar_limits_and_stale_enqueue_during_commit(self) -> None:
        reg, state_dir = self._registry()
        observed = {"state": "terminated"}
        summary = {"status": None, "code": 2.5, "detail": "a" * 4096}
        reg.save_observation("boundary", observed=observed, result=dict(summary, text="private"))
        reg.save_observation("empty", observed=observed, result={"text": "private"})
        reg.save_observation("bool", observed=observed, result={"code": True})
        self.assertIs(reg.get_result_summary("bool")["code"], True)
        reg.close()
        reg, _ = self._registry(state_dir)
        self.assertEqual(reg.get_result_summary("boundary"), summary)
        self.assertEqual(reg.get_result_summary("empty"), {})
        self.assertIsNone(reg.get_result_summary("bool"))  # SQLite reports JSON true, not integer.
        reg.get_result_summary("boundary").clear()
        self.assertEqual(reg.get_result_summary("boundary"), summary)
        with reg._db_lock:
            self.assertTrue(reg.enqueue_ephemeral_observation("boundary", observed=observed, result={"code": 0}))
            previous = reg._unflushed_results["boundary"]
            self.assertEqual(reg.get_result_summary("boundary"), {"code": 0})
            newer = {"detail": ["complex"]}
            self.assertTrue(reg.enqueue_ephemeral_observation("boundary", observed=observed, result=newer))
            with reg._state_lock:
                reg._cache_committed_result("boundary", previous, len(json.dumps(previous)))
            self.assertIsNone(reg.get_result_summary("boundary"))
            self.assertEqual(reg.load_persisted_result("boundary"), newer)
        reg.flush_ephemeral()
        self.assertIsNone(reg.get_result_summary("boundary"))

    def test_cold_boot_skips_historical_result_json_decode_and_loads_on_demand(self) -> None:
        with tempfile.TemporaryDirectory(prefix="c02-boot-") as td:
            state_dir = _private_dir(Path(td), "state")
            reg = DurableLocalRunRegistry(state_dir)
            try:
                for i in range(16):
                    rid = f"run-boot-{i:04d}"
                    reg.put({
                        "run_id": rid, "tenant": "t1", "engine": "codex",
                        "state": "running", "cgroup": f"cg-boot-{i:04d}",
                        "started_at": float(i + 1), "stop": None, "start_key": None,
                    })
                    reg.save_observation(
                        rid,
                        observed={"state": "terminated", "detail": "exited:0",
                                  "unit": f"cg-boot-{i:04d}", "stop_requested": False, "exit_code": 0},
                        result={"status": "ok", "index": i, "payload": "A" * 16384},
                        exit_code=0,
                    )
            finally:
                reg.close()

            large_decodes: list[int] = []
            real_loads = json.loads

            def spy_loads(s, *args, **kwargs):
                if isinstance(s, (str, bytes, bytearray)) and len(s) >= 8192:
                    large_decodes.append(len(s))
                return real_loads(s, *args, **kwargs)

            with mock.patch("json.loads", side_effect=spy_loads):
                reopened = DurableLocalRunRegistry(state_dir)
                try:
                    kill_tree = CrossOSKillTree()
                    starter = _CrossOSStarter(kill_tree=kill_tree)
                    reconciler = CrossOSExitReconciler(reopened, kill_tree, starter)
                    starter.set_reconciler(reconciler)
                    reconciler.adopt_on_startup()

                    self.assertEqual(
                        large_decodes, [],
                        f"cold boot decoded {len(large_decodes)} historical result_json blobs eagerly",
                    )
                    self.assertEqual(len(starter.results), 0)
                    for i in range(16):
                        rid = f"run-boot-{i:04d}"
                        self.assertIsNone(reopened._meta[rid].get("result"))
                        self.assertTrue(starter.has_recorded_result(rid))
                finally:
                    reopened.close()

            # Verify on-demand SQLite hydration works after reopen for any historical run.
            reopened2 = DurableLocalRunRegistry(state_dir)
            try:
                kill_tree = CrossOSKillTree()
                starter = _CrossOSStarter(kill_tree=kill_tree)
                reconciler = CrossOSExitReconciler(reopened2, kill_tree, starter)
                starter.set_reconciler(reconciler)
                reconciler.adopt_on_startup()

                meta0 = reopened2.get_meta("run-boot-0000")
                self.assertIsNotNone(meta0)
                self.assertEqual(meta0["result"]["index"], 0)
                self.assertEqual(len(meta0["result"]["payload"]), 16384)

                fetched = starter.results.get("run-boot-0015")
                self.assertIsNotNone(fetched)
                self.assertEqual(fetched["index"], 15)
                self.assertEqual(len(fetched["payload"]), 16384)
            finally:
                reopened2.close()

    def test_completed_results_bounded_in_ram_and_preserved_across_meta_updates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="c02-lru-") as td:
            state_dir = _private_dir(Path(td), "state")
            reg = DurableLocalRunRegistry(state_dir)
            try:
                kill_tree = CrossOSKillTree()
                starter = _CrossOSStarter(kill_tree=kill_tree)
                reconciler = CrossOSExitReconciler(reg, kill_tree, starter)
                starter.set_reconciler(reconciler)

                total_runs = 300
                body = "B" * 65536  # 64 KiB each (~19.2 MiB across 300 runs)
                for i in range(total_runs):
                    rid = f"run-lru-{i:04d}"
                    reg.put({
                        "run_id": rid, "tenant": "t1", "engine": "codex",
                        "state": "running", "cgroup": f"cg-lru-{i:04d}",
                        "started_at": float(i + 1), "stop": None, "start_key": None,
                    })
                    reg.save_observation(
                        rid,
                        observed={"state": "terminated", "detail": "exited:0",
                                  "unit": f"cg-lru-{i:04d}", "stop_requested": False, "exit_code": 0},
                        result={"status": "ok", "index": i, "payload": body},
                        exit_code=0,
                    )
                    starter.record_result_and_notify(rid, {"status": "ok", "index": i, "payload": body})

                self.assertLessEqual(
                    len(starter.results), 256,
                    f"starter.results grew unbounded to {len(starter.results)} entries",
                )
                self.assertTrue(
                    all(meta.get("result") is None for meta in reg._meta.values()),
                    "registry _meta retained historical result payloads in RAM",
                )

                # Later metadata-only write must NOT clobber persisted result_json in SQLite.
                reg.save_clean_shutdown("run-lru-0000", clean_shutdown=True)

                # Evicted oldest entry still resolves on demand from SQLite.
                oldest = starter.results.get("run-lru-0000")
                self.assertIsNotNone(oldest)
                self.assertEqual(oldest["index"], 0)
                self.assertEqual(len(oldest["payload"]), 65536)

                meta_oldest = reg.get_meta("run-lru-0000")
                self.assertIsNotNone(meta_oldest)
                self.assertEqual(meta_oldest["result"]["index"], 0)
                self.assertTrue(starter.has_recorded_result("run-lru-0000"))
            finally:
                reg.close()


if __name__ == "__main__":
    unittest.main()
