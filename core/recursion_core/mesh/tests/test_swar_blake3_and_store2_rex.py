"""Independent scalar wire oracles, dispatch contracts and opt-in timings."""
from __future__ import annotations

import os
import random
import struct
import sys
import threading
import time
import unittest
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from statistics import median
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.mesh import E_IBLT_DECODE_POISON, MeshError, _blake3_swar as swar, two_store_sync as sync


IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
MASK = 0xFFFFFFFF
LENGTHS = (0, 1, 63, 64, 65, 127, 128, 1023, 1024, 1025, 2048, 16383, 16384, 16385,
           32768, 49152, 65536, 100000, 131072, 131073, 180001, 262144)


def compress(cv, block, counter, flags):
    v = [*cv, *IV[:4], counter & MASK, counter >> 32, len(block), flags]
    m = struct.unpack("<16I", block.ljust(64, b"\0"))

    def mix(a, b, c, d, word, first, second):
        v[a] = (v[a] + v[b] + word) & MASK
        t = v[d] ^ v[a]
        v[d] = (t >> first) | ((t << (32 - first)) & MASK)
        v[c] = (v[c] + v[d]) & MASK
        t = v[b] ^ v[c]
        v[b] = (t >> second) | ((t << (32 - second)) & MASK)

    for _ in range(7):
        for i in range(8):
            col, diagonal = i % 4, i // 4
            slots = (col, 4 + (col + diagonal) % 4, 8 + (col + 2 * diagonal) % 4,
                     12 + (col + 3 * diagonal) % 4)
            mix(*slots, m[2 * i], 16, 12)
            mix(*slots, m[2 * i + 1], 8, 7)
        m = [m[i] for i in PERM]
    return tuple(a ^ b for a, b in zip(v[:8], v[8:]))


def subtree(data, counter=0, root=True, nodes=None, pos=0):
    if len(data) <= 1024:
        cv = IV
        for i in range(0, max(len(data), 1), 64):
            flags = int(i == 0)
            if i + 64 >= len(data):
                flags |= 10 if root else 2
            cv = compress(cv, data[i:i + 64], counter, flags)
        result = struct.pack("<8I", *cv)
    else:
        cut = 1 << ((len(data) - 1).bit_length() - 1)
        left = subtree(data[:cut], counter, False, nodes, pos)
        right = subtree(data[cut:], counter + cut // 1024, False, nodes, pos + cut)
        if nodes is not None:
            nodes[pos, len(data)] = left + right
        result = struct.pack("<8I", *compress(IV, left + right, 0, 12 if root else 4))
    return result


def bao(data):
    nodes = {}
    root = subtree(data, nodes=nodes)
    # At a shared offset the longer span precedes its left descendants.
    order = sorted(nodes, key=lambda k: (k[0], -k[1]))
    pairs = b"".join(nodes[k] for k in order if k[1] > 16384)
    return root, pairs, nodes


def wire(data, nodes, start, end):
    lo, hi = start // 1024 * 1024, (end + 1023) // 1024 * 1024

    def visit(pos, size):
        if pos >= hi or pos + size <= lo:
            return b""
        if size <= 16384 and lo <= pos and pos + size <= hi:
            return data[pos:pos + size]
        cut = 1 << ((size - 1).bit_length() - 1)
        return nodes[pos, size] + visit(pos, cut) + visit(pos + cut, size - cut)

    return visit(0, len(data)) if start < end else b""


def merkle(keys):
    level = [subtree(b"csl.merkle.leaf.v1\0" + k) for k in sorted(set(keys))]
    levels = [level]
    while len(level) > 1:
        pairs = [subtree(b"csl.merkle.node.v1\0" + a + b) for a, b in zip(level[::2], level[1::2])]
        level = pairs + (level[-1:] if len(level) % 2 else [])
        levels.append(level)
    return levels, level[0] if level else subtree(b"csl.merkle.empty.v1\0")


def checksum(key):
    return int.from_bytes(subtree(b"csl.iblt.chk.v1\0" + key)[:8], "little")


def indices(key, count):
    mapping = subtree(b"csl.iblt.map.v1\0" + key)
    slots = []
    retry = 0
    for word in struct.unpack_from("<3Q", mapping):
        candidate = word % count
        while candidate in slots:
            retry += 1
            digest = subtree(mapping + struct.pack("<I", retry))
            candidate = int.from_bytes(digest[:8], "little") % count
        slots.append(candidate)
    return slots


def encode(keys, count):
    cells = [[0, 0, 0] for _ in range(count)]
    for key in keys:
        check = checksum(key)
        for slot in indices(key, count):
            cells[slot][0] += 1
            cells[slot][1] ^= int.from_bytes(key, "big")
            cells[slot][2] ^= check
    return sync.IbltSketch(tuple(sync.IbltCell(n, k.to_bytes(32, "big"), h) for n, k, h in cells))


def decode(local, peer):
    cells = [[a.count - b.count, int.from_bytes(a.key_xor) ^ int.from_bytes(b.key_xor), a.hash_xor ^ b.hash_xor]
             for a, b in zip(local.cells, peer.cells)]
    queue = deque(i for i, (n, _, _) in enumerate(cells) if abs(n) == 1)
    result = {1: set(), -1: set()}
    while queue:
        i = queue.popleft()
        n, k, h = cells[i]
        if abs(n) != 1 or k == 0:
            continue
        key = k.to_bytes(32)
        if checksum(key) != h:
            continue
        slots = indices(key, len(cells))
        if i not in slots or any(key in side for side in result.values()):
            raise ValueError("misplaced or duplicate key")
        result[n].add(key)
        for j in slots:
            x, y, z = cells[j]
            cells[j] = [x - n, y ^ k, z ^ h]
            if abs(x - n) == 1:
                queue.append(j)
    if any(any(row) for row in cells):
        raise ValueError("nonzero residual")
    return sync.IbltDiff(*(tuple(sorted(result[sign])) for sign in (1, -1)))


@contextmanager
def pure():
    with patch.dict(os.environ, RECURSION_NATIVE="0"), patch.dict(sys.modules, {"blake3": None}):
        yield


class PackedParity(unittest.TestCase):
    def test_bao_ranges_and_groups(self):
        payload = random.Random(117).randbytes(max(LENGTHS))
        for size in LENGTHS:
            with self.subTest(size=size):
                data = payload[:size]
                root, pairs, nodes = bao(data)
                self.assertEqual(sync.bao_create_outboard(data), (root, pairs))
                if size <= 16384:
                    self.assertEqual(sync.bao_chunk_group_cv(data, is_root=True), root)
                else:
                    with self.assertRaises(ValueError):
                        sync.bao_chunk_group_cv(data)
                for i in range(0, max(1, size), 16384):
                    group = data[i:i + 16384]
                    self.assertEqual(sync.bao_chunk_group_cv(group, i // 16384), subtree(group, i // 1024, False))
                for lo, hi in ((0, size), (size // 3, size - size // 5), (size, size)):
                    encoded = sync.bao_encode_range(data, root, pairs, lo, hi)
                    self.assertEqual(encoded, wire(data, nodes, lo, hi))
                    self.assertEqual(sync.bao_verify_range(root, size, encoded, lo, hi), data[lo:hi])

    def test_counters_offsets_and_lanes(self):
        data = random.Random(19).randbytes(33279)
        for counter in ((1 << 32) - 1, (1 << 32) - 16, (1 << 32) + 1):
            out = bytearray(b"prefix")
            nodes = {}
            cv = subtree(data, counter, False, nodes)
            got = sync._subtree_span(memoryview(b"abc" + data + b"!"), 3, len(data), counter, False, out)
            self.assertEqual(got, cv)
            self.assertEqual(out, b"prefix" + nodes[0, len(data)] + nodes[0, 32768])
        for index in ((1 << 28) - 1, 1 << 28, (1 << 50) - 2, (1 << 50) - 1):
            for size in (1, 1025, 16384):
                self.assertEqual(sync.bao_chunk_group_cv(data[:size], index), subtree(data[:size], index * 16, False))
        self.assertEqual(sync._IV, IV)
        block = b"\xff" * 64
        expected = compress(IV, block, (1 << 64) - 1, 11)
        self.assertEqual(sync._compress(IV, block, (1 << 64) - 1, 11), expected)
        self.assertEqual(sync._compress_words(IV, [MASK] * 16, MASK, MASK, 64, 11), expected)
        self.assertEqual(sync._parent_cv(block, True), struct.pack("<8I", *compress(IV, block, 0, 12)))
        for n in (2, 3, 16, 63, 64, 127, 128):
            messages = [bytes([255 * (i % 2)]) * 83 for i in range(n)]
            self.assertEqual(swar._short_hashes(messages), [subtree(m) for m in messages])

    def test_merkle_levels_walk_and_promotion(self):
        rng = random.Random(7)
        with pure():
            for n in (0, 1, 2, 3, 4, 5, 7, 8, 9, 63, 64, 65, 127, 128, 129, 257):
                with self.subTest(n=n):
                    keys = [rng.randbytes(32) for _ in range(n)]
                    keys.extend(keys[:3])
                    levels, root = merkle(keys)
                    tree = sync._MerkleTree(keys)
                    self.assertEqual((tree.keys, tree.levels, tree.root), (sorted(set(keys)), levels, root))
                    for height, level in enumerate(levels):
                        for i, digest in enumerate(level):
                            self.assertEqual(tree.node(height, i), digest)
                        self.assertIsNone(tree.node(height, len(level)))
                    self.assertEqual(tree.node(100, 0), root if n else None)
                    peer = keys[n // 2:] + [rng.randbytes(32)]
                    diff = sync.IbltDiff(tuple(sorted(set(keys) - set(peer))), tuple(sorted(set(peer) - set(keys))))
                    self.assertEqual(sync.merkle_walk_diff(keys, peer), (diff, root, merkle(peer)[1]))

    def assert_poison(self, detail, fn, *args):
        events = []
        with self.assertRaises(MeshError) as raised:
            fn(*args, plane_b_sink=events)
        self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)
        self.assertEqual(events, [dict(event="iblt_decode_poison", code=E_IBLT_DECODE_POISON, ok=False, detail=detail)])

    def test_random_inventories_and_collision_retries(self):
        rng = random.Random(82)
        with pure():
            for count in (3, 5, 8, 16, 24, 256):
                for n in (1, count // 2, count + 1):
                    with self.subTest(count=count, n=n):
                        items = [rng.randbytes(32) for _ in range(n + 4)]
                        local, peer = items[:4] + items[4::2], items[:4] + items[5::2]
                        left, right = encode(local, count), encode(peer, count)
                        events = []
                        self.assertEqual(sync.iblt_encode(local, count, plane_b_sink=events), left)
                        self.assertEqual(sync.iblt_encode(peer, count, plane_b_sink=events), right)
                        try:
                            expected = decode(left, right)
                        except ValueError as exc:
                            self.assert_poison(str(exc), sync.iblt_decode, left, right)
                        else:
                            self.assertEqual(sync.iblt_decode(left, right, plane_b_sink=events), expected)
                        self.assertEqual(events, [])
            # Slot zero initially contains three keys. It changes while queued.
            a, b, c = (bytes([i]) * 32 for i in (1, 4, 7))
            left, right = encode([a, b], 8), encode([c], 8)
            self.assertEqual(sync.iblt_decode(left, right), decode(left, right))

    def test_error_order_residual_overflow_and_memory_events(self):
        keys = [i.to_bytes(32) for i in range(1, 130)]
        with pure():
            for n in (1, 127, 128, 129):
                self.assert_poison("invalid or repeated inventory key", sync.iblt_encode, keys[:n] + [keys[0], b""])
                self.assert_poison("invalid inventory key", sync.iblt_encode, keys[:n] + [b"", keys[0]])
            empty = sync.iblt_encode([], 8)
            single = encode(keys[:1], 8)
            broken = sync.IbltSketch(tuple(replace(c, hash_xor=c.hash_xor ^ 1) if c.count else c for c in single.cells))
            for sketch in (broken, encode([bytes(32)], 8), sync.IbltSketch((sync.IbltCell(2),) * 8)):
                self.assert_poison("nonzero residual", sync.iblt_decode, sketch, empty)
            for a, b in ((1 << 63, 0), (-(1 << 63), 1), ((1 << 63) - 1, -1)):
                self.assert_poison("malformed cell" if a == 1 << 63 else "cell count overflow", sync.iblt_decode,
                                   sync.IbltSketch((sync.IbltCell(a),) * 8), sync.IbltSketch((sync.IbltCell(b),) * 8))
            for sign, bound in ((1, -(1 << 63)), (-1, (1 << 63) - 1)):
                cells = [replace(c, count=sign) if c.count else c for c in single.cells]
                cells[max(indices(keys[0], 8))] = sync.IbltCell(bound)
                self.assert_poison("cell count overflow", sync.iblt_decode, sync.IbltSketch(tuple(cells)), empty)
            with patch.object(swar, "_compress_packed", side_effect=MemoryError):
                self.assert_poison("sketch allocation failed", sync.iblt_encode, keys)
                self.assert_poison("sketch allocation failed", sync.iblt_decode, single, empty)

    def test_dispatch_and_individual_monkeypatches(self):
        keys = [i.to_bytes(32) for i in range(1, 10)]
        root = merkle(keys)[1]
        sketch, empty = encode(keys, 64), encode([], 64)
        expected = decode(sketch, empty)

        def exercise():
            self.assertEqual(sync.merkle_root_keys(keys), root)
            self.assertEqual(sync.iblt_encode(keys, 64), sketch)
            self.assertEqual(sync.iblt_decode(sketch, empty), expected)

        with (pure(), patch.object(swar, "_short_hashes", side_effect=AssertionError("bypassed Merkle dispatch")),
              patch.object(sync, "_iblt_hashes", side_effect=AssertionError("bypassed encode dispatch")),
              patch.object(swar, "_iblt_hashes", side_effect=AssertionError("bypassed decode dispatch"))):
            for name in ("_blake3_hash", "iblt_key_checksum", "iblt_cell_indices"):
                with self.subTest(name=name), patch.object(sync, name, wraps=getattr(sync, name)) as spy:
                    exercise()
                    self.assertGreaterEqual(spy.call_count, 2 * len(keys))
            calls = []

            def engine(data):
                calls.append(data)
                return subtree(data)

            with patch.object(sync, "_hash_engine", return_value=engine):
                exercise()
                self.assertEqual(sync._blake3_hash(b"x"), subtree(b"x"))
                self.assertGreater(len(calls), 4 * len(keys))
            calls.clear()
            module = SimpleNamespace(blake3=lambda data: SimpleNamespace(digest=lambda: engine(data)))
            with patch.dict(sys.modules, {"blake3": module}):
                exercise()
                self.assertGreater(len(calls), 4 * len(keys))

    def test_batch_bounds_and_dispatch_independent_bao(self):
        keys = [i.to_bytes(32) for i in range(1, 280)]
        with pure(), patch.object(swar, "_lanes", wraps=swar._lanes) as lanes:
            local = sync.iblt_encode(keys, 1024)
            sync.iblt_decode(local, sync.iblt_encode([], 1024))
            sync.merkle_root_keys(keys)
            sizes = [call.args[0] for call in lanes.call_args_list]
            self.assertEqual(max(sizes), 128)
            self.assertGreater(sizes.count(128), 4)
        with (patch.object(sync, "_hash_engine", side_effect=AssertionError("Bao used hash dispatch")),
              patch.object(swar, "_chunks", wraps=swar._chunks) as chunks):
            sync.bao_create_outboard(bytes(262144))
            sync.bao_chunk_group_cv(bytes(16384))
            self.assertEqual([call.args[2] for call in chunks.call_args_list], [128, 128, 16])


def mutate(manager, payload, valid=1, record=2):
    return manager.apply_mutation("p", "d", "note", op_kind="set", payload=payload,
                                  valid_time_ms=valid, record_time_ms=record)


class StoreAndConcurrency(unittest.TestCase):
    def test_eager_json_validation_keeps_shard_syncable(self):
        adapter = SimpleNamespace(sync=lambda shard, rows: rows)
        for engine in (None, adapter):
            manager = sync.Store2ShardManager(engine)
            for payload in (float("nan"), float("inf"), float("-inf"), {"a": [float("nan")]},
                            object(), [object()], {1: 2, "a": 3}):
                with self.subTest(payload=payload), self.assertRaises((TypeError, ValueError)):
                    mutate(manager, payload)
                self.assertEqual(manager.shards, {})
            for bad in (True, "1", 1.0, None):
                with self.assertRaises(ValueError):
                    mutate(manager, {}, valid=bad)
                with self.assertRaises(ValueError):
                    mutate(manager, {}, record=bad)
            entry = mutate(manager, {"numbers": [1, 2.5]})
            with self.assertRaises(ValueError):
                mutate(manager, {"bad": float("inf")})
            self.assertEqual(manager.shards, {"p/d": [entry]})
            if engine is not None:
                self.assertEqual(manager.sync_shard("p", "d"), [entry])

    def test_validate_copied_snapshot_and_recheck_builtin_sync(self):
        class ChangesOnCopy:
            def __deepcopy__(self, memo):
                return {"value": float("nan")}

        manager = sync.Store2ShardManager()
        with self.assertRaises(ValueError):
            mutate(manager, ChangesOnCopy())
        self.assertEqual(manager.shards, {})
        mutate(manager, 42)
        # Simulate an old, non-finite record already in memory.
        manager._shards["p", "d"][0]["payload"] = float("inf")
        core = SimpleNamespace(Document=object, ROOT=None, ScalarType=None)
        with patch.object(sync.importlib.util, "find_spec"), patch.dict(sys.modules, {"automerge.core": core}):
            with self.assertRaises(ValueError):
                manager.sync_shard("p", "d")
            self.assertEqual(manager._documents, {})

    def test_eight_threads_shared_shard_and_parallel_hashing(self):
        data = random.Random(17).randbytes(32769)
        keys = [i.to_bytes(32) for i in range(1, 134)]
        expected_bao = bao(data)[:2]
        expected_merkle = merkle(keys)[1]
        expected_diff = sync.IbltDiff(tuple(keys[:15]), ())
        manager = sync.Store2ShardManager(SimpleNamespace(sync=lambda shard, rows: len(rows)))
        gate = threading.Barrier(8, timeout=20)

        def worker(index):
            gate.wait()
            for turn in range(3):
                self.assertEqual(sync.bao_create_outboard(data), expected_bao)
                self.assertEqual(sync.merkle_root_keys(keys), expected_merkle)
                actual = sync.iblt_decode(sync.iblt_encode(keys, 256), sync.iblt_encode(keys[15:], 256))
                self.assertEqual(actual, expected_diff)
                mutate(manager, [index, turn])
                self.assertGreaterEqual(manager.sync_shard("p", "d"), turn + 1)

        with pure(), ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(worker, range(8)))
        self.assertEqual(sorted(row["payload"] for row in manager.shards["p/d"]),
                         [[i, j] for i in range(8) for j in range(3)])


def workloads(module):
    rng = random.Random(101)
    data = rng.randbytes(262144)
    groups = [data[i:i + 16384] for i in range(0, len(data), 16384)]
    keys = [rng.randbytes(32) for _ in range(1024)]
    # All 1024 keys must peel. Sketch creation is outside the decode timing.
    if module is None:
        local, peer = encode(keys, 2048), encode([], 2048)
        return (
            lambda: bao(data)[:2],
            lambda: [subtree(group, i * 16, False) for i, group in enumerate(groups)],
            lambda: merkle(keys)[1],
            lambda: encode(keys, 2048),
            lambda: decode(local, peer),
        )
    local, peer = module.iblt_encode(keys, 2048), module.iblt_encode([], 2048)
    return (
        lambda: module.bao_create_outboard(data),
        lambda: [module.bao_chunk_group_cv(group, i) for i, group in enumerate(groups)],
        lambda: module.merkle_root_keys(keys),
        lambda: module.iblt_encode(keys, 2048),
        lambda: module.iblt_decode(local, peer),
    )


def measure(fn):
    times = []
    for _ in range(3):
        start = time.perf_counter_ns()
        result = fn()
        times.append(time.perf_counter_ns() - start)
    return result, median(times)


@unittest.skipUnless(os.getenv("RECURSION_RUN_BENCH") == "1", "opt-in performance check")
class Benchmark(unittest.TestCase):
    def test_scalar_oracle_vs_swar(self):
        with pure():
            self.assertTrue(sync._can_batch())
            for name, reference, fast in zip(("outboard", "groups", "merkle", "encode", "decode"),
                                              workloads(None), workloads(sync)):
                with self.subTest(name=name):
                    expected, scalar_ns = measure(reference)
                    actual, swar_ns = measure(fast)
                    self.assertEqual(actual, expected)
                    print(f"{name} scalar={scalar_ns}ns SWAR={swar_ns}ns speedup={scalar_ns / swar_ns:.4f}x")
                    self.assertLess(swar_ns, scalar_ns)


if __name__ == "__main__":
    unittest.main()
