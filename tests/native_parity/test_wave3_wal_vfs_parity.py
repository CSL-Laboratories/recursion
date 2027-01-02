"""Wave 3 value, refusal, snapshot and lifetime contracts. Set RECURSION_NATIVE_BENCH=1 for timings."""

import gc
import os
import struct
import subprocess
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from statistics import median
from unittest.mock import patch

CORE = Path(__file__).resolve().parents[2] / "core"
sys.path.insert(0, str(CORE))

from recursion_core import _native
from recursion_core.plugin_security import _merkle_batch as merkle, _native_dispatch as nd
from recursion_core.vfs import capture
from recursion_core.workspace import _dwpd, _flight_workspace_capture as flight

WAL, SHA, VFS = "wal_scan_frames", "sha256_batch", "vfs_tree_digest"
SALTS = 0xFFFFFFFF, 0x12345678
SEED = 0xFFFFFFFE, 31
FRAME = 1 << 20


def switches(mode, shadow="0"):
    return patch.dict(os.environ, RECURSION_NATIVE=mode, RECURSION_NATIVE_SHADOW=shadow)


def make_wal(big=False, page=512, count=5):
    data = bytearray(32)
    sums = []
    state = SEED
    for i in range(1, count + 1):
        prefix = struct.pack(">II", i, i + 5 if i % 2 == 0 else 0)
        body = struct.pack("<I", i) * (page // 4)
        state = _dwpd.wal_checksum(prefix + body, *state, big_endian=big)
        sums.append(state)
        data.extend(prefix + struct.pack(">4I", *SALTS, *state) + body)
    return bytes(data), sums


def slot_hashes(raw, slots, stride=536):
    return [(i, sha256(raw[32 + (i - 1) * stride:32 + i * stride]).hexdigest()[:16]) for i in slots]


class Wave3(unittest.TestCase):
    def test_selection(self):
        with switches("auto"):
            wheel = _native.probe()
            if os.environ.get("RECURSION_REQUIRE_NATIVE") == "1":
                self.assertIsNotNone(wheel)
            for name in (WAL, SHA, VFS):
                op = nd.impl(name)
                if wheel is None:
                    self.assertIs(op, nd._PURE[name])
                elif name == SHA:
                    self.assertIsNot(op, nd._PURE[name])
                else:
                    self.assertIs(op, getattr(wheel, name))
        if _native.free_threaded_build():
            self.assertFalse(sys._is_gil_enabled())

    def test_commits_resume_and_partial_frame(self):
        scan = nd.impl(WAL)
        for big in (False, True):
            for page in (512, 4096, 65536):
                stride = page + 24
                raw, sums = make_wal(big, page)
                hashes = slot_hashes(raw, range(1, 6), stride)
                self.assertEqual(scan(raw + b"fragment", page, big, *SALTS, 32, *SEED),
                                 ([1, 2, 3, 4], sums, 9, hashes))
                self.assertEqual(scan(memoryview(raw), page, big, *SALTS, 32 + 2 * stride, *sums[1]),
                                 ([3, 4], sums[2:], 9, hashes[2:]))
                self.assertEqual(scan(raw, page, big, *SALTS, 32 + 4 * stride, *sums[3]),
                                 ([], sums[4:], 0, hashes[4:]))
                self.assertEqual(scan(raw, page, big, *SALTS, len(raw), *sums[-1]), ([], [], 0, []))

    def test_slot_scan_after_invalid_frame(self):
        raw, sums = make_wal()
        for field in (0, 8, 12, 16, 20, 24):
            damaged = bytearray(raw)
            struct.pack_into(">I", damaged, 32 + 2 * 536 + field, 0)
            slots = [1, 2, 4, 5] if field in (8, 12) else range(1, 6)
            self.assertEqual(nd.impl(WAL)(damaged, 512, False, *SALTS, 32, *SEED),
                             ([1, 2], sums[:2], 7, slot_hashes(damaged, slots)))

    def test_large_guarded_buffer(self):
        raw, sums = make_wal()
        buf = bytearray(2 * FRAME)
        buf[:len(raw)] = raw
        self.assertEqual(nd.impl(WAL)(buf, 512, False, *SALTS, 32, *SEED),
                         ([1, 2, 3, 4], sums, 9, slot_hashes(raw, range(1, 6))))
        buf.clear()

    def test_batch(self):
        batch = nd.impl(SHA)
        for n in (0, 1, 512, 1024):
            items = [i.to_bytes(4, "little") for i in range(n)]
            self.assertEqual(batch(items), [sha256(b).digest() for b in items])
            self.assertEqual(batch(tuple(items), hex=True), [sha256(b).hexdigest() for b in items])
        items = [bytearray(b"ab"), memoryview(b"xyz"), b"", bytes(70001), bytes(FRAME),
                 bytearray(FRAME + 1), bytes(FRAME + 64)]
        for as_hex in (False, True):
            actual = batch(items=items, hex=as_hex)
            self.assertIs(type(actual), list)
            for value, item in zip(actual, items, strict=True):
                self.assertIs(type(value), str if as_hex else bytes)
                self.assertEqual(value, sha256(item).hexdigest() if as_hex else sha256(item).digest())

    def test_capture_and_workspace_encodings(self):
        digest = nd.impl(VFS)
        paths = [f"/w/{i:04}" for i in reversed(range(1025))]
        blobs = [capture.make_blob(p.encode("ascii")) for p in paths]
        hashes = [b.sha256 for b in blobs]
        sizes = [b.size for b in blobs]
        modes = [0o644 + i % 2 for i in range(len(paths))]
        for ordered in (False, True):
            expected = capture.tree_digest(zip(paths, blobs), already_sorted=ordered)
            self.assertEqual(digest(bytearray(capture._TREE_TAG), paths, hashes, sizes, already_sorted=ordered), expected)
        entries = {p: flight.WorkspaceFileEntry(p, p[3:], h, s, m, b.data)
                   for p, h, s, m, b in zip(paths, hashes, sizes, modes, blobs)}
        expected = flight._compute_ws_tree_sha256(entries)
        columns = paths, hashes, sizes, modes
        self.assertEqual(digest(flight._TREE_TAG, *columns), expected)
        self.assertEqual(digest(flight._TREE_TAG, *(c[::-1] for c in columns), already_sorted=True), expected)
        self.assertEqual(digest(b"tag", [], [], [], []), sha256(b"tag").hexdigest())

    def test_stable_ties_and_u64(self):
        args = ["z", "a", "a"], ["A", "B", "C"], [0, 2**64 - 1, 4], [9, 0, 2**64 - 1]
        records = [("%s\0%s\0%d\0%d\n" % row).encode("ascii") for row in zip(*args)]
        for ordered, order in ((False, (1, 2, 0)), (True, (0, 1, 2))):
            expected = sha256(b"".join(records[i] for i in order)).hexdigest()
            self.assertEqual(nd.impl(VFS)(b"", *args, already_sorted=ordered), expected)

    def refuse(self, code, name, *args, **kwargs):
        with self.subTest(name=name, code=code):
            with self.assertRaises((ValueError, RuntimeError, TypeError, BufferError)) as caught:
                nd.impl(name)(*args, **kwargs)
            error = caught.exception
            self.assertEqual(getattr(error, "code", type(error).__name__), code)
            if name == SHA and code.startswith("E_"):
                self.assertIs(type(error), nd.NativeDispatchError)

    def test_bounds_and_strict_types(self):
        wal = [bytes(32), 512, False, *SALTS, 32, *SEED]
        for index in (1, 3, 4, 5, 6, 7):
            for value in (True, -1, 2**64, type("Int", (int,), {})(32)):
                self.refuse("E_WAL_ARGS", WAL, *wal[:index], value, *wal[index + 1:])
        for index, value in ((0, bytes(31)), (1, 513), (1, 128), (1, 131072), (3, 2**32),
                             (5, 31), (5, 568), (5, 33), (7, 2**32)):
            self.refuse("E_WAL_ARGS", WAL, *wal[:index], value, *wal[index + 1:])
        self.refuse("E_ALLOC_BOUND", WAL, bytes(64 * FRAME + 1), *wal[1:])
        self.refuse("E_ALLOC_BOUND", VFS, bytes(4097), [], [], [])
        self.refuse("E_ALLOC_BOUND", SHA, [bytes(FRAME + 65)])
        self.refuse("E_WAL_ARGS", VFS, b"", ["a"], [], [])
        self.refuse("E_WAL_ARGS", VFS, b"", [], [], [], [0])
        for bad in (["a"] * 65537, object(), type("List", (list,), {})()):
            self.refuse("E_BATCH_BOUND", VFS, b"", bad, [], [])
            self.refuse("E_BATCH_BOUND", SHA, bad)
        for bad in ("\xe9", "\ud800", b"abc", type("Text", (str,), {})("x")):
            self.refuse("E_VFS_ASCII", VFS, b"", [bad], ["a"], [1])
            self.refuse("E_VFS_ASCII", VFS, b"", ["a"], [bad], [1])
        for bad in (False, -1, 2**64, 1.0, type("Int", (int,), {})(1)):
            self.refuse("E_VFS_INT", VFS, b"", ["a"], ["b"], [bad])
            self.refuse("E_VFS_INT", VFS, b"", ["a"], ["b"], [0], [bad])
        for bad in (0, 1, None, "yes"):
            self.refuse("TypeError", WAL, *wal[:2], bad, *wal[3:])
            self.refuse("TypeError", SHA, [], hex=bad)
            self.refuse("TypeError", VFS, b"", [], [], [], already_sorted=bad)
        self.refuse("BufferError", SHA, [memoryview(b"xyz")[::2]])

    def test_merkle_modes_and_hash_hook(self):
        proofs = merkle.inclusion_proofs_batch
        with switches("auto"):
            modes = [("auto", "0")]
            if _native.probe() is not None:
                modes += [("1", "0"), ("auto", "1"), ("1", "1")]
        for n in (0, 1, 7, 8, 17, 512):
            leaves = tuple(i.to_bytes(2, "big") for i in range(n))
            indices = tuple(range(n)) + ((n - 1, 0) if n else ())
            with switches("0"):
                expected = proofs(leaves, indices)
            for mode, shadow in modes:
                with switches(mode, shadow):
                    self.assertEqual(proofs(leaves, indices), expected)
            with (switches("1"), patch.object(merkle, "sha256", wraps=sha256) as hook,
                  patch.object(nd, "impl", side_effect=AssertionError("unexpected dispatch"))):
                self.assertEqual(proofs(leaves, indices), expected)
                self.assertEqual(hook.call_count, max(1, 2 * n - 1))

    def test_merkle_dispatch_and_faults(self):
        leaves = (b"x",) * 33
        with switches("auto"), patch.object(nd, "impl", return_value=nd._PURE[SHA]) as resolve:
            merkle.inclusion_proofs_batch(leaves[:7], ())
            resolve.assert_not_called()
        with switches("1"), patch.object(nd, "impl") as resolve:
            resolve.return_value.side_effect = nd._PURE[SHA]
            merkle.inclusion_proofs_batch(leaves, ())
            resolve.assert_called_once_with(SHA)
            calls = resolve.return_value.call_args_list
            self.assertEqual([len(call.args[0]) for call in calls], [33, 16, 8])
            self.assertTrue(all(call.kwargs == {"hex": False} for call in calls))
            for code in ("E_NATIVE_SHADOW_DIVERGENCE", "E_FT_GIL_REENABLED", "E_NATIVE_REQUIRED"):
                resolve.return_value.side_effect = nd.NativeDispatchError(code)
                with self.assertRaisesRegex(nd.NativeDispatchError, code):
                    merkle.inclusion_proofs_batch(leaves, ())

    def test_shadow_freezes_mutable_inputs(self):
        raw = bytearray(2 * FRAME)
        items = [bytearray(b"item")]
        tag, paths, hashes, sizes, modes = bytearray(b"tag"), ["x"], ["a"], [1], [2]
        wal, _ = nd._snap_call(nd._PURE[WAL], (raw,), {})
        sha, _ = nd._snap_call(nd._PURE[SHA], (items,), {})
        args, kw = nd._snap_call(nd._PURE[VFS], (tag, paths, hashes), dict(sizes=sizes, modes=modes))
        raw.clear()
        items[0].clear()
        items.clear()
        for value in (tag, paths, hashes, sizes, modes):
            value.clear()
        self.assertEqual(wal, (bytes(2 * FRAME),))
        self.assertEqual(sha, ((b"item",),))
        self.assertEqual(args, (b"tag", ("x",), ("a",)))
        self.assertEqual(kw, dict(sizes=(1,), modes=(2,)))

    def test_shadow_during_writes(self):
        raw = bytearray(make_wal(page=4096)[0])
        paths, tag = ["a"] * 80, bytearray(b"tag")
        hashes, sizes = ["d"] * 80, [1] * 80
        stop = threading.Event()
        started = threading.Event()

        class Exporter:
            def __buffer__(self, flags):
                return memoryview(raw).toreadonly()

        def writer():
            while not stop.is_set():
                raw[56] ^= 1
                tag[0] ^= 1
                paths[0] = "b" if paths[0] == "a" else "a"
                started.set()
                time.sleep(0)

        self.assertEqual(nd.impl(SHA)([Exporter()]), [sha256(raw).digest()])
        with switches("auto", "1"), ThreadPoolExecutor(1) as pool:
            scan, batch, digest = map(nd.impl, (WAL, SHA, VFS))
            buf = Exporter()
            future = pool.submit(writer)
            try:
                self.assertTrue(started.wait(10))
                for _ in range(32):
                    self.assertEqual(len(scan(raw, 4096, False, *SALTS, 32, *SEED)[3]), 5)
                    self.assertEqual(len(batch([buf])[0]), 32)
                    self.assertEqual(len(digest(tag, paths, hashes, sizes)), 64)
            finally:
                stop.set()
                future.result(timeout=10)
        self.assertFalse(nd.dispatch_report()["shadow_disabled"])

    def test_threads_and_five_step_convergence(self):
        raw = bytearray(make_wal(page=4096)[0])
        item = bytearray(b"x" * 70001)
        paths = [f"f{i}" for i in reversed(range(80))]
        cases = [(WAL, (raw, 4096, False, *SALTS, 32, *SEED)), (SHA, ([item, memoryview(item)],)),
                 (VFS, (bytearray(b"tag"), paths, ["a"] * 80, list(range(80)), [420] * 80))]
        sentinels = (raw, item, paths, *cases[1][1], *cases[2][1])
        checks = [(nd.impl(name), args, nd._PURE[name](*args)) for name, args in cases]

        def worker(gate):
            gate.wait()
            for _ in range(8):
                for op, args, expected in checks:
                    self.assertEqual(op(*args), expected)

        def step(pool):
            gate = threading.Barrier(4, timeout=30)
            futures = [pool.submit(worker, gate) for _ in range(4)]
            for future in futures:
                future.result(timeout=60)
            gc.collect()
            return tuple(map(sys.getrefcount, sentinels))

        with ThreadPoolExecutor(4) as pool:
            baseline = step(pool)
            for _ in range(5):
                self.assertEqual(step(pool), baseline)
        if _native.free_threaded_build():
            self.assertFalse(sys._is_gil_enabled())

    def test_cold_import(self):
        code = """
import sys
sys.path.insert(0, sys.argv[1])
from recursion_core.plugin_security import _merkle_batch
_merkle_batch.inclusion_proofs_batch((b'x',) * 7, ())
assert 'csl_recursion_native' not in sys.modules
assert 'recursion_core.plugin_security._native_dispatch' not in sys.modules
"""
        flags = ["-X", "gil=0", "-W", "error::RuntimeWarning"] if _native.free_threaded_build() else []
        subprocess.run([sys.executable, "-I", "-S", "-B", *flags, "-c", code, str(CORE)], check=True, timeout=30)


def measure(call, threads, repeat):
    def worker(gate):
        gate.wait()
        for _ in range(repeat):
            call()

    samples = []
    with ThreadPoolExecutor(threads) as pool:
        for _ in range(8):
            gate = threading.Barrier(threads + 1, timeout=60)
            futures = [pool.submit(worker, gate) for _ in range(threads)]
            start = time.perf_counter_ns()
            gate.wait()
            for f in futures:
                f.result()
            samples.append((time.perf_counter_ns() - start) / (1e6 * threads * repeat))
    return median(samples[1:])


def benchmark():
    raw = make_wal(page=4096, count=1000)[0]
    leaves = tuple(i.to_bytes(4, "little") * 1024 for i in range(512))
    items = tuple(b * 4 for b in leaves)
    paths = [f"/tree/{i * 97 % 512:03}" for i in range(512)]
    cases = [(WAL, (raw, 4096, False, *SALTS, 32, *SEED), 1),
             ("merkle", (leaves, tuple(range(512))), 24),
             (VFS, (capture._TREE_TAG, paths, [sha256(b).hexdigest() for b in leaves], [4096] * 512), 128),
             (SHA, (items,), 8)]
    for name, args, repeat in cases:
        timings = {}
        for mode in ("0", "1"):
            with switches(mode):
                op = merkle.inclusion_proofs_batch if name == "merkle" else nd.impl(name)
                if mode == "0":
                    reference = op(*args)
                else:
                    assert op(*args) == reference
                for threads in ((1,) if name == WAL else (1, 4)):
                    timings[mode, threads] = measure(lambda: op(*args), threads, repeat)
        for threads in ((1,) if name == WAL else (1, 4)):
            pure, native = timings["0", threads], timings["1", threads]
            print(f"{_native.build_tag()} {name} {threads}T ms/op py={pure:.6f} native={native:.6f} "
                  f"speedup={pure/native:.4f}x native_scaling={timings['1', 1]/native:.4f}x", flush=True)


if __name__ == "__main__":
    if os.environ.get("RECURSION_NATIVE_BENCH") == "1":
        benchmark()
    unittest.main()
