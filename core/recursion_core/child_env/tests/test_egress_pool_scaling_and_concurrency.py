#!/usr/bin/env python3
"""Deterministic scaling, dead-ref safety, expiry parity, and concurrent stress tests for EgressConnectionPool."""

from __future__ import annotations

from collections import OrderedDict
import gc
import heapq
import threading
import time
import unittest
import weakref
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from recursion_core.child_env import _egress_pool as pool_mod


class _FakeSock:
    def __init__(self, ident: int = 0, *, close_err: BaseException | None = None, forbid_eq: bool = False) -> None:
        self.ident = ident
        self.closed = 0
        self._close_err = close_err
        self._forbid_eq = forbid_eq
        self.eq_calls = 0

    def __eq__(self, other: object) -> bool:
        self.eq_calls += 1
        if self._forbid_eq:
            raise RuntimeError("socket equality must never be invoked under pool lock")
        return self is other

    def fileno(self) -> int:
        return -1 if self.closed else 10

    def close(self) -> None:
        self.closed += 1
        if self._close_err is not None:
            raise self._close_err


class _CountingDict(dict):
    def __init__(self) -> None:
        super().__init__()
        self.scans = 0

    def items(self):
        for k, v in super().items():
            self.scans += 1
            yield k, v

    def keys(self):
        for k in super().keys():
            self.scans += 1
            yield k

    def values(self):
        for v in super().values():
            self.scans += 1
            yield v

    def __iter__(self):
        for k in super().__iter__():
            self.scans += 1
            yield k


def _key(idx: int) -> pool_mod.PoolKey:
    return ("https", f"https://host-{idx}.example", ("93.184.216.34",), 443, None, None, "default")


class EgressPoolScalingAndConcurrencyTests(unittest.TestCase):
    def test_amortized_linear_bookkeeping_counts_and_ordered_churn(self) -> None:
        for cap in (128, 256, 512):
            with pool_mod.EgressConnectionPool(max_total=cap, max_per_key=cap, idle_ttl_s=30.0) as pool:
                self.assertIsInstance(pool._idle_order, OrderedDict)
                co_dict, bk_dict = _CountingDict(), _CountingDict()
                pool._checked_out, pool._buckets = co_dict, bk_dict
                socks = [_FakeSock(i, forbid_eq=True) for i in range(2 * cap)]
                keys = [_key(i) for i in range(2 * cap)]
                with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                    for i in range(2 * cap):
                        pool.track_open(socks[i], keys[i])
                    for i in range(2 * cap):
                        self.assertTrue(pool.checkin(keys[i], socks[i], now=100.0))  # type: ignore[arg-type]
                self.assertEqual((co_dict.scans, bk_dict.scans), (0, 0))
                self.assertEqual((pool.idle_count(), pool.stats()["evictions"]), (cap, cap))
                self.assertTrue(all(s.closed == 1 for s in socks[:cap]))
                self.assertTrue(all(s.closed == 0 for s in socks[cap:]))
                self.assertLessEqual(len(pool._expiry_min), max(64, 4 * cap))
                self.assertLessEqual(len(pool._expiry_max), max(64, 4 * cap))

        # Sustained 65,536 front-delete / back-insert capacity churn must stay flat O(1) without dict tombstone drag.
        with pool_mod.EgressConnectionPool(max_total=64, max_per_key=64, idle_ttl_s=30.0) as churn_pool:
            with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                for i in range(64):
                    self.assertTrue(churn_pool.checkin(_key(i), _FakeSock(i), now=100.0))  # type: ignore[arg-type]
                t0 = time.perf_counter()
                for i in range(64, 65600):
                    self.assertTrue(churn_pool.checkin(_key(i), _FakeSock(i), now=100.0))  # type: ignore[arg-type]
                t_after = time.perf_counter()
                probe_t0 = time.perf_counter()
                for i in range(65600, 66624):
                    self.assertTrue(churn_pool.checkin(_key(i), _FakeSock(i), now=100.0))  # type: ignore[arg-type]
                probe_dt = time.perf_counter() - probe_t0
            self.assertEqual(churn_pool.idle_count(), 64)
            self.assertLess(t_after - t0, 10.0)
            self.assertLess(probe_dt, 0.5, f"post-65k churn slowdown: {probe_dt:.4f}s for 1024 ops")

        # Same-key max_per_key pressure across many other idle keys must also avoid scanning _buckets.
        with pool_mod.EgressConnectionPool(max_total=300, max_per_key=16, idle_ttl_s=30.0) as pool:
            bk_dict = _CountingDict()
            pool._buckets = bk_dict
            hot_key = _key(999)
            with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                for i in range(200):
                    self.assertTrue(pool.checkin(_key(i), _FakeSock(i), now=100.0))  # type: ignore[arg-type]
                hot_socks = [_FakeSock(1000 + i, forbid_eq=True) for i in range(64)]
                for s in hot_socks:
                    self.assertTrue(pool.checkin(hot_key, s, now=100.0))  # type: ignore[arg-type]
            self.assertEqual(bk_dict.scans, 0)
            self.assertEqual(pool.idle_count(), 216)

    def test_lifo_checkout_oldest_eviction_ttl_and_rollback_without_socket_eq(self) -> None:
        k1, k2, k3 = _key(1), _key(2), _key(3)
        with pool_mod.EgressConnectionPool(max_total=4, max_per_key=3, idle_ttl_s=10.0) as pool:
            s1, s2, s3, s4, s5 = (_FakeSock(i, forbid_eq=True) for i in range(5))
            with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                self.assertTrue(pool.checkin(k1, s1, now=100.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(k1, s2, now=101.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(k2, s3, now=102.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(k1, s4, now=103.0))  # type: ignore[arg-type]
                self.assertIs(pool.checkout(k1, now=104.0), s4)
                self.assertTrue(pool.checkin(k3, s5, now=104.0))  # type: ignore[arg-type]
                s6 = _FakeSock(6, forbid_eq=True)
                self.assertTrue(pool.checkin(k2, s6, now=105.0))  # type: ignore[arg-type]
                self.assertEqual((s1.closed, s2.closed), (1, 0))
                s7 = _FakeSock(7, forbid_eq=True)
                self.assertTrue(pool.checkin(k3, s7, now=113.0))  # type: ignore[arg-type]
                self.assertEqual((s2.closed, s3.closed, s5.closed, s6.closed, pool.idle_count()), (1, 1, 0, 0, 3))
                # Rollback (now=104.5) expires future-stored s7 (113.0) and s6 (105.0) without invoking __eq__.
                self.assertTrue(pool.checkin(k1, _FakeSock(8, forbid_eq=True), now=104.5))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(k2, _FakeSock(9, forbid_eq=True), now=104.5))  # type: ignore[arg-type]
                self.assertEqual((s7.closed, s6.closed, s5.closed), (1, 1, 0))

        # Middle-entry expiry with raising __eq__ + linear same-key rollback pruning at 128, 256, 512.
        with pool_mod.EgressConnectionPool(max_total=8, max_per_key=3, idle_ttl_s=10.0) as pool:
            m1, m2, m3, m4 = (_FakeSock(i, forbid_eq=True) for i in range(4))
            with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                self.assertTrue(pool.checkin(k1, m1, now=100.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(k1, m2, now=50.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(k1, m3, now=102.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(k1, m4, now=105.0))  # type: ignore[arg-type]
            self.assertEqual((m2.closed, m1.closed, m3.closed, m4.closed, pool.idle_count()), (1, 0, 0, 0, 3))
            self.assertEqual(sum(s.eq_calls for s in (m1, m2, m3, m4)), 0)
            with pool._lock:
                self.assertEqual((len(pool._buckets[k1]), len(pool._idle_order)), (3, 3))

        for cap in (128, 256, 512):
            with pool_mod.EgressConnectionPool(max_total=cap, max_per_key=cap, idle_ttl_s=1000.0) as rb_pool:
                bk_dict = _CountingDict()
                rb_pool._buckets = bk_dict
                rb_socks = [_FakeSock(i, forbid_eq=True) for i in range(cap)]
                with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                    for i, s in enumerate(rb_socks):
                        self.assertTrue(rb_pool.checkin(k1, s, now=100.0 + i))  # type: ignore[arg-type]
                    # Trigger rollback pruning of all cap entries in one same-key bucket at O(1) per entry.
                    fresh = _FakeSock(9999, forbid_eq=True)
                    self.assertTrue(rb_pool.checkin(k1, fresh, now=50.0))  # type: ignore[arg-type]
                self.assertEqual((bk_dict.scans, rb_pool.idle_count(), sum(s.eq_calls for s in rb_socks)), (0, 1, 0))
                self.assertTrue(all(s.closed == 1 for s in rb_socks))

    def test_failed_second_heappush_never_reuses_sequence_to_expire_healthy_entry(self) -> None:
        k1 = _key(1)
        with pool_mod.EgressConnectionPool(max_total=4, max_per_key=4, idle_ttl_s=10.0) as pool:
            s_keep, s_fail, s_healthy, s_trig = (_FakeSock(i, forbid_eq=True) for i in range(4))
            real_push = heapq.heappush
            push_calls = [0]

            def fail_on_second_push(heap, item):
                push_calls[0] += 1
                if push_calls[0] == 2:
                    raise MemoryError("simulated second heappush failure")
                return real_push(heap, item)

            with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                self.assertTrue(pool.checkin(k1, s_keep, now=100.0))  # type: ignore[arg-type]
                with mock.patch.object(pool_mod.heapq, "heappush", side_effect=fail_on_second_push):
                    with self.assertRaises(MemoryError):
                        pool.checkin(k1, s_fail, now=10.0)  # type: ignore[arg-type]
                self.assertEqual((s_fail.closed, pool.idle_count()), (1, 1))
                # Next healthy socket must get a strictly newer seq and survive expiry pruning of the stale seq.
                self.assertTrue(pool.checkin(k1, s_healthy, now=100.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(_key(2), _FakeSock(10), now=101.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(_key(3), _FakeSock(11), now=102.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(_key(4), s_trig, now=105.0))  # type: ignore[arg-type]
                self.assertEqual(s_healthy.closed, 0)
                self.assertIs(pool.checkout(k1, now=105.0), s_healthy)

    def test_dead_checked_out_callback_never_removes_newer_entry_on_id_reuse(self) -> None:
        k_old, k_new = _key(10), _key(20)
        with pool_mod.EgressConnectionPool() as pool:
            s_old, s_new = _FakeSock(1), _FakeSock(2)
            pool.track_open(s_old, k_old, from_pool=True)
            old_id = id(s_old)
            old_ref, new_ref = pool._checked_out[old_id][0], weakref.ref(s_new)
            with pool._lock:
                pool._checked_out[old_id] = (new_ref, True, k_new)
                pool._dead_checked_out.append((old_id, old_ref))
                pool_mod._drain_dead_checked_out_locked(pool._checked_out, pool._dead_checked_out)
                self.assertIn(old_id, pool._checked_out)
                self.assertIs(pool._checked_out[old_id][0], new_ref)
                self.assertEqual(pool._checked_out[old_id][2], k_new)

            dead_socks = [_FakeSock(i) for i in range(120)]
            for i, s in enumerate(dead_socks):
                pool.track_open(s, _key(i))
            dead_ids = {id(s) for s in dead_socks}
            del dead_socks, s_old
            gc.collect()
            pool.track_open(s_new, k_new)
            with pool._lock:
                self.assertTrue(all(pool._checked_out[sid][0]() is not None for sid in dead_ids if sid in pool._checked_out))
            self.assertEqual(pool.take_open_key(s_new), k_new)

    def test_close_error_fault_injection_preserves_accounting_and_closes_all_evicted(self) -> None:
        k1, k2 = _key(1), _key(2)
        with pool_mod.EgressConnectionPool(max_total=2, max_per_key=2, idle_ttl_s=10.0) as pool:
            s1, s2, s3 = _FakeSock(1, close_err=RuntimeError("boom-close")), _FakeSock(2), _FakeSock(3)
            with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                self.assertTrue(pool.checkin(k1, s1, now=10.0))  # type: ignore[arg-type]
                self.assertTrue(pool.checkin(k2, s2, now=11.0))  # type: ignore[arg-type]
                with self.assertRaisesRegex(RuntimeError, "boom-close"):
                    pool.checkin(k1, s3, now=30.0)  # type: ignore[arg-type]
            self.assertEqual((s1.closed, s2.closed, s3.closed, pool.idle_count()), (1, 1, 0, 1))
            with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                self.assertIs(pool.checkout(k1, now=31.0), s3)
            self.assertEqual(pool.idle_count(), 0)

    def test_concurrent_freethreaded_stress_exercises_evictions_and_capacity_prunes(self) -> None:
        cap, per_key, workers, ops = 16, 4, 8, 120
        clock_lock, clock_val = threading.Lock(), [1000.0]

        def clock() -> float:
            with clock_lock:
                clock_val[0] += 0.02
                return clock_val[0]

        with pool_mod.EgressConnectionPool(max_total=cap, max_per_key=per_key, idle_ttl_s=1.0, clock=clock) as pool:
            keys = [_key(i) for i in range(12)]
            errors: list[BaseException] = []
            capacity_prunes = [0]
            real_prune = pool._prune_expired_locked

            def counted_prune(now: float, stale: list) -> None:
                capacity_prunes[0] += 1
                real_prune(now, stale)

            pool._prune_expired_locked = counted_prune  # type: ignore[method-assign]
            barrier = threading.Barrier(workers)

            def worker(tid: int) -> None:
                try:
                    barrier.wait(timeout=10.0)
                    for step in range(ops):
                        k = keys[(tid * 5 + step) % len(keys)]
                        if step % 3 == 0:
                            sock = pool.checkout(k)
                            if sock is not None:
                                self.assertTrue(pool.take_pooled_flag(sock))
                                self.assertEqual(pool.take_open_key(sock), k)
                                sock.close()
                        else:
                            fresh = _FakeSock(tid * 1000 + step, forbid_eq=True)
                            pool.track_open(fresh, k, from_pool=False)
                            pool.checkin(k, fresh)  # type: ignore[arg-type]
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
                with ThreadPoolExecutor(max_workers=workers) as ex:
                    for f in [ex.submit(worker, tid) for tid in range(workers)]:
                        f.result(timeout=30.0)

            self.assertEqual(errors, [])
            st = pool.stats()
            self.assertGreater(st["evictions"], 0, st)
            self.assertGreater(capacity_prunes[0], 0, st)
            with pool._lock:
                bucket_sum = sum(len(b) for b in pool._buckets.values())
                self.assertEqual((pool._total, len(pool._idle_order)), (bucket_sum, bucket_sum))
                self.assertLessEqual(pool._total, cap)
                for b in pool._buckets.values():
                    self.assertLessEqual(len(b), per_key)
                self.assertLessEqual(len(pool._expiry_min), max(64, 4 * max(1, pool._total)))
                self.assertLessEqual(len(pool._expiry_max), max(64, 4 * max(1, pool._total)))
        self.assertEqual(pool.idle_count(), 0)


if __name__ == "__main__":
    unittest.main()
