"""Seeded inventory differentials and concurrent Store2 snapshot contracts."""
from __future__ import annotations

import random
import threading
import unittest
from queue import SimpleQueue
from time import monotonic
from unittest.mock import patch

from recursion_core.mesh import E_IBLT_DECODE_POISON, MeshError, two_store_sync as sync


SHARD = ("project", "notes")


def _key(number):
    return number.to_bytes(32, "big")


def _record(key):
    stamp = int.from_bytes(key[-4:], "big")
    return dict(doc_path=f"notes/{key.hex()}", op_kind="set", valid_time_ms=stamp,
                record_time_ms=stamp + 1, payload={"id": key.hex()})


class _Snapshot:
    """Expose the adapter's actual snapshot without requiring an Automerge binding."""

    def sync_shard(self, name, rows):
        return name, rows


def _inventory(rows):
    return [bytes.fromhex(row["payload"]["id"]) for row in rows]


def _exchange(local, peer, symbols):
    # Reconciliation reports directions. Transport each missing row once, using
    # only the reported keys, even when the source log has repeated entries.
    left, right = (store.sync_shard(*SHARD)[1] for store in (local, peer))
    a, b = _inventory(left), _inventory(right)
    result = sync.reconcile_inventories(a, b, symbol_count=symbols)
    for by_key, target, keys in ((dict(zip(b, right)), local, result.diff.peer_only),
                                 (dict(zip(a, left)), peer, result.diff.local_only)):
        for key in keys:
            target.apply_mutation(*SHARD, **by_key[key])
    return result


def _case(seed):
    rng = random.Random(seed)
    keys = [rng.randbytes(32) for _ in range(32)]
    n, m = rng.randint(2, 7), rng.randint(2, 7)
    common, a, b = keys[:m], keys[8:8 + n], keys[16:16 + n]
    pairs = [
        ("empty", [], []),
        ("local empty", [], a),
        ("peer empty", b, []),
        ("equal", common, common),
        ("disjoint", a, b),
        ("symmetric", common + a, common + b),
        ("asymmetric", common + a, common + b[:1]),
        ("subset", common, common + b),
        ("repeated", common + a + a[:2], common + b + common),
    ]
    shape, left, right = pairs[seed % len(pairs)]
    return shape, rng.sample(left, len(left)), rng.sample(right, len(right))


class InventoryProperties(unittest.TestCase):
    def _converge(self, left, right, symbols=24):
        stores = (sync.Store2ShardManager(_Snapshot()), sync.Store2ShardManager(_Snapshot()))
        for store, keys in zip(stores, (left, right)):
            for key in keys:
                store.apply_mutation(*SHARD, **_record(key))
            self.assertEqual(_inventory(store.sync_shard(*SHARD)[1]), keys)

        a, b = set(left), set(right)
        only_a, only_b = tuple(sorted(a - b)), tuple(sorted(b - a))
        first = _exchange(*stores, symbols)
        self.assertEqual(first.diff, sync.IbltDiff(only_a, only_b))
        self.assertEqual((first.local_root, first.peer_root),
                         (sync.merkle_root_keys(sorted(a)), sync.merkle_root_keys(sorted(b))))
        self.assertIn(first.method, ("iblt", "merkle"))
        self.assertIs(first.poison_detected, first.method == "merkle")

        # Store2 is append-only. Preserve original multiplicities and count
        # actual log growth independently of the lengths reported by the diff.
        before_second = [store.shards for store in stores]
        for snapshot, original, additions in zip(before_second, (left, right), (only_b, only_a)):
            rows = snapshot.get("/".join(SHARD), [])
            self.assertEqual(len(rows) - len(original), len(additions))
            self.assertEqual(rows, [_record(k) for k in (*original, *additions)])
            self.assertEqual(set(_inventory(rows)), a | b)

        second = _exchange(*stores, symbols)
        self.assertEqual(second.diff, sync.IbltDiff((), ()))
        self.assertEqual(second.local_root, second.peer_root)
        self.assertEqual([store.shards for store in stores], before_second)
        return first

    def test_seeded_set_differential(self):
        for seed in range(144):
            shape, left, right = _case(seed)
            with self.subTest(seed=seed, shape=shape):
                result = self._converge(left, right)
                walked, local_root, peer_root = sync.merkle_walk_diff(left, right)
                self.assertEqual((result.diff, result.local_root, result.peer_root),
                                 (walked, local_root, peer_root))
                if shape == "repeated":
                    self.assertEqual(result.method, "merkle")

    def test_peel_boundary_and_overloaded_walk(self):
        # Peelability depends on placement. These transitions are specific
        # to the numbered keys below.
        for symbols, last_peel in ((3, 1), (5, 3), (24, 18)):
            deltas = {1, last_peel - 1, last_peel, last_peel + 1,
                      symbols - 1, symbols, symbols + 1, 257}
            for delta in sorted(deltas):
                with self.subTest(symbols=symbols, delta=delta):
                    # Common leaves cancel in the sketch but move in the walk.
                    common = [_key(i) for i in (300, 301, 302)]
                    keys = [_key(i) for i in range(1, delta + 1)]
                    left, right = common + keys[::2], keys[1::2] + common
                    sketches = [sync.iblt_encode(side, symbols) for side in (left, right)]
                    for sketch in sketches:
                        self.assertEqual(len(sketch.cells), symbols)
                    walked, *roots = sync.merkle_walk_diff(left, right)
                    if delta <= last_peel:
                        self.assertEqual(sync.iblt_decode(*sketches), walked)
                        method = "iblt"
                    else:
                        with self.assertRaises(MeshError) as raised:
                            sync.iblt_decode(*sketches)
                        self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)
                        with self.assertRaises(MeshError) as strict:
                            sync.reconcile_inventories(left, right, symbol_count=symbols,
                                                       allow_fallback=False)
                        self.assertEqual(strict.exception.code, E_IBLT_DECODE_POISON)
                        method = "merkle"

                    # Observe actual allocations across both exchanges, including
                    # the retry on equal inventories. Overflow must never grow a sketch.
                    widths = []
                    encode = sync.iblt_encode

                    def measure(*args, **kwargs):
                        sketch = encode(*args, **kwargs)
                        widths.append(len(sketch.cells))
                        return sketch

                    with (patch.object(sync, "iblt_encode", measure),
                          patch.object(sync, "merkle_walk_diff", wraps=sync.merkle_walk_diff) as walk):
                        result = self._converge(left, right, symbols)
                    self.assertEqual(widths, [symbols] * 4)
                    self.assertEqual(walk.call_count, int(method == "merkle"))
                    self.assertEqual(result.method, method)
                    self.assertEqual(result.diff, walked)
                    self.assertEqual([result.local_root, result.peer_root], roots)

    def test_overflow_walk_skips_equal_half(self):
        common = [_key(i) for i in range(1, 33)]
        left = common + [_key(i) for i in range(33, 97, 2)]
        right = common + [_key(i) for i in range(34, 97, 2)]
        visited = set()
        node = sync._MerkleTree.node

        def observe(tree, height, index):
            visited.add((height, index))
            return node(tree, height, index)

        with patch.object(sync._MerkleTree, "node", observe):
            result = self._converge(left, right, symbols=8)
        self.assertEqual(result.method, "merkle")
        # Both halves are compared at height five. Only the differing half
        # should be split all the way down to individual records.
        self.assertTrue({(6, 0), (5, 0), (5, 1)} <= visited)
        self.assertEqual({i for height, i in visited if height == 0}, set(range(32, 64)))
        self.assertFalse(any(height < 5 and (i << height) < 32 for height, i in visited))

    def test_symbol_limits(self):
        low, high = sync.IBLT_HASH_COUNT, sync.MAX_IBLT_SYMBOLS
        self.assertEqual((low, high), (3, 65_536))
        key = _key(1)
        for width in (low, low + 1, high - 1, high):
            with self.subTest(width=width):
                sketch = sync.iblt_encode([key], width)
                self.assertEqual(sketch.symbol_count, width)
                self.assertEqual(sync.iblt_decode(sketch, sync.iblt_encode([], width)),
                                 sync.IbltDiff((key,), ()))
        for width in (low - 1, high + 1):
            with self.subTest(width=width):
                with self.assertRaises(MeshError) as raised:
                    sync.iblt_encode([key], width)
                self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)
                invalid = sync.IbltSketch((sync.IbltCell(),) * width)
                with self.assertRaises(MeshError) as raised:
                    sync.iblt_decode(invalid, invalid)
                self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)
                self.assertEqual(self._converge([key], [], width).method, "merkle")


def _run_workers(jobs, barrier):
    """Bound a stalled sync and propagate worker failures to unittest."""
    errors = SimpleQueue()

    def run(job, arg):
        try:
            job(arg)
        except BaseException as error:
            errors.put(error)
            barrier.abort()

    threads = [threading.Thread(target=run, args=job, daemon=True) for job in jobs]
    deadline = monotonic() + 8
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(max(0, deadline - monotonic()))
    if not errors.empty():
        raise errors.get()
    if any(thread.is_alive() for thread in threads):
        barrier.abort()
        raise AssertionError("shard sync timed out")


class ShardProperties(unittest.TestCase):
    def test_parallel_shards_and_shared_log(self):
        # Reuse both project and kind names to catch partial shard indexing.
        shards = [(f"p{i}", kind) for i in range(4) for kind in ("notes", "tasks")]
        shared = ("p0", "shared")
        name = "/".join(shared)
        rounds, writers, readers, batch = 12, 4, 2, 6
        barrier = threading.Barrier(len(shards) + 1 + writers + readers, timeout=4)

        class Adapter:
            concurrent = True

            def sync_shard(self, shard, rows):
                # All nine syncs must be inside the adapter concurrently.
                if self.concurrent:
                    barrier.wait()
                    barrier.wait()  # Each writer has appended half its batch.
                    barrier.wait()  # All reads and appends for this round are in.
                return shard, rows

        adapter = Adapter()
        store = sync.Store2ShardManager(adapter)
        store.apply_mutation(*shared, **_record(_key(0)))
        private = [[_record(_key(10000 + i * rounds + step)) for step in range(rounds)]
                   for i in range(len(shards))]
        streams = [[_record(_key(1 + i * rounds * batch + j)) for j in range(rounds * batch)]
                   for i in range(writers)]
        captured = []
        samples = [[] for _ in range(readers)]

        def sync_private(i):
            shard = shards[i]
            for step, row in enumerate(private[i], 1):
                store.apply_mutation(*shard, **row)
                key, rows = store.sync_shard(*shard)
                self.assertEqual(key, "/".join(shard))
                self.assertEqual(rows, private[i][:step])
                rows[-1]["payload"].clear()  # Adapter data must be detached.

        def sync_shared(_):
            for step in range(rounds):
                key, rows = store.sync_shard(*shared)
                self.assertEqual(key, name)
                self.assertEqual(len(rows), 1 + step * writers * batch)
                captured.append(rows)

        def write(i):
            for start in range(0, rounds * batch, batch):
                barrier.wait()
                for offset in range(batch):
                    if offset == batch // 2:
                        barrier.wait()
                    store.apply_mutation(*shared, **streams[i][start + offset])
                barrier.wait()

        def read(i):
            for step in range(rounds):
                barrier.wait()
                barrier.wait()
                snapshot = store.shards
                rows = snapshot[name]
                base = 1 + step * writers * batch
                self.assertLessEqual(base + writers * (batch // 2), len(rows))
                self.assertLessEqual(len(rows), base + writers * batch)
                samples[i].append(rows)
                for index, shard in enumerate(shards):
                    self.assertEqual(snapshot["/".join(shard)], private[index][:step + 1])
                barrier.wait()

        jobs = [(sync_private, i) for i in range(len(shards))]
        jobs += [(sync_shared, None)]
        jobs += [(write, i) for i in range(writers)]
        jobs += [(read, i) for i in range(readers)]
        _run_workers(jobs, barrier)

        adapter.concurrent = False
        final = store.shards
        shared_rows = final.pop(name)
        self.assertEqual(store.sync_shard(*shared), (name, shared_rows))
        self.assertEqual(final, {"/".join(shard): rows for shard, rows in zip(shards, private)})
        expected = [_record(_key(0))] + [row for stream in streams for row in stream]
        self.assertEqual(sorted(shared_rows, key=lambda row: row["doc_path"]), expected)
        # Cross-writer order is unspecified. Every snapshot must be an initial
        # segment of the one final history, with each writer's order preserved.
        history_ids = _inventory(shared_rows)
        for stream in streams:
            stream_ids = _inventory(stream)
            ids = set(stream_ids)
            self.assertEqual([key for key in history_ids if key in ids], stream_ids)
        for history in [captured, *samples]:
            self.assertEqual(len(history), rounds)
            for rows in history:
                self.assertEqual(rows, shared_rows[:len(rows)])


if __name__ == "__main__":
    unittest.main()
