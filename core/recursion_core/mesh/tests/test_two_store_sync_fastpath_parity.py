"""Differential reference parity, fault, concurrency, and hygiene tests for two_store_sync."""
from __future__ import annotations

import array
import ast
import os
import pathlib
import struct
import subprocess
import sys
import threading
import types
import unittest
from copy import deepcopy
from unittest.mock import patch

from recursion_core import _native
from recursion_core.mesh import (
    E_BAO_CHUNK_VERIFY,
    E_BAO_OUTBOARD_RATIO,
    E_IBLT_DECODE_POISON,
    MeshError,
    two_store_sync as sync,
)
from recursion_core.plugin_security import _native_dispatch as nd

REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
PROD_REL = "core/recursion_core/mesh/two_store_sync.py"
TEST_REL = "core/recursion_core/mesh/tests/test_two_store_sync_fastpath_parity.py"

_REF_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_REF_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_REF_MASK = 0xFFFFFFFF
_REF_BAO_GROUP_BYTES = 16384


def _ref_rot(x: int, n: int) -> int:
    return (x >> n) | ((x << (32 - n)) & _REF_MASK)


def _ref_g(st: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    st[a] = (st[a] + st[b] + mx) & _REF_MASK
    st[d] = _ref_rot(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & _REF_MASK
    st[b] = _ref_rot(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b] + my) & _REF_MASK
    st[d] = _ref_rot(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & _REF_MASK
    st[b] = _ref_rot(st[b] ^ st[c], 7)


def _ref_compress(cv: tuple[int, ...], block: bytes, counter: int, flags: int) -> tuple[int, ...]:
    st = [*cv, *_REF_IV[:4], counter & _REF_MASK, counter >> 32, len(block), flags]
    m = list(struct.unpack("<16I", block.ljust(64, b"\x00")))
    for _ in range(7):
        _ref_g(st, 0, 4, 8, 12, m[0], m[1])
        _ref_g(st, 1, 5, 9, 13, m[2], m[3])
        _ref_g(st, 2, 6, 10, 14, m[4], m[5])
        _ref_g(st, 3, 7, 11, 15, m[6], m[7])
        _ref_g(st, 0, 5, 10, 15, m[8], m[9])
        _ref_g(st, 1, 6, 11, 12, m[10], m[11])
        _ref_g(st, 2, 7, 8, 13, m[12], m[13])
        _ref_g(st, 3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in _REF_PERM]
    return tuple(st[i] ^ st[i + 8] for i in range(8))


def _ref_subtree(data: bytes, counter: int, root: bool, out: bytearray | None = None) -> bytes:
    if len(data) > 1024:
        cut = 1 << ((len(data) - 1).bit_length() - 1)
        record = out is not None and len(data) > _REF_BAO_GROUP_BYTES
        slot = len(out) if record else 0
        if record:
            out.extend(bytes(64))
        pair = _ref_subtree(data[:cut], counter, False, out) + _ref_subtree(data[cut:], counter + cut // 1024, False, out)
        if record:
            out[slot:slot + 64] = pair
        return struct.pack("<8I", *_ref_compress(_REF_IV, pair, 0, 4 | (8 if root else 0)))
    cv = _REF_IV
    for pos in range(0, max(1, len(data)), 64):
        flags = (1 if pos == 0 else 0) | ((2 | (8 if root else 0)) if pos + 64 >= len(data) else 0)
        cv = _ref_compress(cv, data[pos:pos + 64], counter, flags)
    return struct.pack("<8I", *cv)


def _ref_hash(data: bytes) -> bytes:
    return _ref_subtree(data, 0, True)


def _ref_iblt_encode(keys: list[bytes], symbol_count: int) -> sync.IbltSketch:
    cells = [sync.IbltCell()] * symbol_count
    for key in keys:
        chk = int.from_bytes(_ref_hash(b"csl.iblt.chk.v1\x00" + key)[:8], "little")
        dig = _ref_hash(b"csl.iblt.map.v1\x00" + key)
        idxs: list[int] = []
        ctr = 0
        for w in struct.unpack_from("<3Q", dig)[:symbol_count]:
            idx = w % symbol_count
            while idx in idxs:
                ctr += 1
                idx = int.from_bytes(_ref_hash(dig + ctr.to_bytes(4, "little"))[:8], "little") % symbol_count
            idxs.append(idx)
        for idx in idxs:
            c = cells[idx]
            cells[idx] = sync.IbltCell(c.count + 1, bytes(a ^ b for a, b in zip(c.key_xor, key)), c.hash_xor ^ chk)
    return sync.IbltSketch(tuple(cells))


def _ref_merkle_root(keys: list[bytes]) -> bytes:
    uniq = sorted(set(keys))
    if not uniq:
        return _ref_hash(b"csl.merkle.empty.v1\x00")
    level = [_ref_hash(b"csl.merkle.leaf.v1\x00" + k) for k in uniq]
    while len(level) > 1:
        level = [_ref_hash(b"csl.merkle.node.v1\x00" + level[i] + level[i + 1])
                 if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
    return level[0]


def _payload(size: int) -> bytes:
    return bytes((i * 131 + 17) & 255 for i in range(size))


def _key(n: int) -> bytes:
    return n.to_bytes(4, "big") + bytes((n * 37 + j) & 255 for j in range(28))


class TwoStoreSyncFastpathParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = (
            nd._CACHE, nd._GIL_REENABLED, nd._GIL_LATCH_FN, nd._SHADOW_DISABLED,
            nd._LAST_SHADOW_DIVERGENCE, dict(nd._DIAGNOSTICS), sync._HASH_CACHE,
        )
        self._reset_dispatch()
        self.addCleanup(self._restore_dispatch)

    def _reset_dispatch(self) -> None:
        nd._CACHE, nd._GIL_REENABLED, nd._GIL_LATCH_FN = (None,) * 4, False, None
        nd._SHADOW_DISABLED, nd._LAST_SHADOW_DIVERGENCE = False, None
        nd._DIAGNOSTICS.clear()
        sync._HASH_CACHE = ()

    def _restore_dispatch(self) -> None:
        (nd._CACHE, nd._GIL_REENABLED, nd._GIL_LATCH_FN, nd._SHADOW_DISABLED,
         nd._LAST_SHADOW_DIVERGENCE, diag, sync._HASH_CACHE) = self._saved
        nd._DIAGNOSTICS.clear()
        nd._DIAGNOSTICS.update(diag)

    def test_blake3_and_bao_differential_parity_across_boundaries(self) -> None:
        sizes = (0, 1, 63, 64, 65, 127, 128, 1023, 1024, 1025, 2048, 16384, 16385, 32768, 65536)
        counters = (0, 17, (1 << 35) + 7)
        with (patch.dict(os.environ, {_native.SWITCH: "0"}, clear=False),
              patch.dict(sys.modules, {"blake3": None})):
            self._reset_dispatch()
            for blen in (0, 7, 63, 64):
                blk = _payload(blen)
                for ctr in counters:
                    for flags in (1, 3, 11):
                        self.assertEqual(sync._compress(_REF_IV, blk, ctr, flags), _ref_compress(_REF_IV, blk, ctr, flags))

            for size in sizes:
                data = _payload(size)
                with self.subTest(size=size):
                    for ctr in counters:
                        for root in (False, True):
                            self.assertEqual(sync._subtree(memoryview(data), ctr, root), _ref_subtree(data, ctr, root))
                    self.assertEqual(sync._blake3_hash(data), _ref_hash(data))
                    if size <= _REF_BAO_GROUP_BYTES:
                        self.assertEqual(sync.bao_chunk_group_cv(data, 0, is_root=True), _ref_subtree(data, 0, True))
                        self.assertEqual(sync.bao_chunk_group_cv(data, 9, is_root=False), _ref_subtree(data, 9 * 16, False))
                        big_grp = (1 << 32) + 5
                        self.assertEqual(sync.bao_chunk_group_cv(data, big_grp, is_root=False),
                                         _ref_subtree(data, big_grp * 16, False))
                    ref_out = bytearray()
                    ref_root = _ref_subtree(data, 0, True, ref_out)
                    got = sync.bao_create_outboard(data)
                    self.assertEqual((got.root, got.outboard), (ref_root, bytes(ref_out)))

            # Multidimensional and multi-byte buffers cannot bypass BAO_GROUP_BYTES via len(data).
            mv_ok = memoryview(_payload(16384)).cast("B", (2, 8192))
            self.assertEqual(sync.bao_chunk_group_cv(mv_ok, 0, is_root=True), _ref_subtree(_payload(16384), 0, True))
            self.assertEqual(mv_ok.nbytes, 16384)
            ba_ok = bytearray(_payload(300))
            self.assertEqual(sync.bao_chunk_group_cv(ba_ok, 0, is_root=True), _ref_subtree(bytes(ba_ok), 0, True))
            ba_ok.append(0)
            for oversized in (
                memoryview(bytes(16386)).cast("B", (2, 8193)),
                array.array("I", [0] * 4097),
                bytes(16385),
            ):
                with self.subTest(oversized=type(oversized).__name__), self.assertRaises(ValueError):
                    sync.bao_chunk_group_cv(oversized, 0, is_root=True)

            # Changing __buffer__ exporters acquire exactly once; bytes subclasses match memoryview(sub).
            class _MutatingExporter:
                def __init__(self, seq): self._seq, self.calls = seq, 0
                def __buffer__(self, flags):
                    out = self._seq[min(self.calls, len(self._seq) - 1)]
                    self.calls += 1
                    return memoryview(out)

            for label, first, want in (
                ("1d", b"x", b"x"),
                ("2d", memoryview(b"abcd").cast("B", (2, 2)), b"abcd"),
            ):
                exp = _MutatingExporter((first, bytes(16385)))
                with self.subTest(exporter=label):
                    self.assertEqual(sync.bao_chunk_group_cv(exp, 0, is_root=True), _ref_subtree(want, 0, True))
                    self.assertEqual(exp.calls, 1)
            exp_over = _MutatingExporter((bytes(16385), b"x"))
            with self.assertRaises(ValueError):
                sync.bao_chunk_group_cv(exp_over, 0, is_root=True)
            self.assertEqual(exp_over.calls, 1)

            class _TrickBytes(bytes):
                def __len__(self): return 1
                def __getitem__(self, key): return b"\xff" * 64 if isinstance(key, slice) else 255

            raw_sub = _payload(2048)
            sub_ok = _TrickBytes(raw_sub)
            self.assertEqual(sync.bao_chunk_group_cv(sub_ok, 0, is_root=True), _ref_subtree(raw_sub, 0, True))
            self.assertEqual(sync._subtree(sub_ok, 0, True), _ref_subtree(raw_sub, 0, True))
            with self.assertRaises(ValueError):
                sync.bao_chunk_group_cv(_TrickBytes(bytes(16385)), 0, is_root=True)

    def test_bao_ranges_buffer_types_and_negative_refusals(self) -> None:
        with (patch.dict(os.environ, {_native.SWITCH: "0"}, clear=False),
              patch.dict(sys.modules, {"blake3": None})):
            self._reset_dispatch()
            self._check_bao_ranges_and_negatives()

    def _check_bao_ranges_and_negatives(self) -> None:
        data = _payload(65536)
        root, outboard = sync.bao_create_outboard(data)
        ranges = (
            (0, 0), (0, 1), (17, 18), (1023, 1025), (16380, 16390),
            (16384, 32768), (1000, 50000), (65535, 65536), (0, 65536),
        )
        for start, end in ranges:
            with self.subTest(start=start, end=end):
                wire = sync.bao_encode_range(data, root, outboard, start, end)
                self.assertEqual(sync.bao_verify_range(root, len(data), wire, start, end), data[start:end])
                self.assertEqual(b"".join(sync.bao_stream_verified(root, len(data), bytearray(wire), start, end)), data[start:end])

        # Non-bytes buffers (bytearray, strided memoryview, 2D memoryview, array.array) match bytes bit-for-bit.
        base = _payload(2100)
        strided_bytes = base[::2]
        self.assertEqual(sync._subtree(bytearray(base), 0, True), _ref_subtree(base, 0, True))
        self.assertEqual(sync._subtree(memoryview(base)[::2], 3, False), _ref_subtree(strided_bytes, 3, False))
        self.assertEqual(sync._subtree(memoryview(base[:1024]).cast("B", (32, 32)), 0, True), _ref_subtree(base[:1024], 0, True))
        self.assertEqual(sync._subtree(array.array("B", base[:300]), 0, True), _ref_subtree(base[:300], 0, True))

        # Mutable bytearray passed to bao_stream_verified is snapshotted per block; tampering breaks verification.
        wire = sync.bao_encode_range(data, root, outboard, 0, 65536)
        mut_wire = bytearray(wire)
        stream = sync.bao_stream_verified(root, len(data), mut_wire, 0, 65536)
        first = next(stream)
        self.assertEqual(first, data[:16384])
        mut_wire[128 + 16384] ^= 0xFF
        with self.assertRaises(MeshError) as raised:
            next(stream)
        self.assertEqual(raised.exception.code, E_BAO_CHUNK_VERIFY)

        # Anti-vacuity negative proofs for corrupted pairs, truncated/trailing wire, wrong outboard, and invalid bounds.
        bad_pair = bytearray(wire)
        bad_pair[0] ^= 1
        for label, args in (
            ("corrupt_parent", (root, len(data), bytes(bad_pair), 0, 65536)),
            ("truncated_wire", (root, len(data), wire[:-1], 0, 65536)),
            ("trailing_byte", (root, len(data), wire + b"\x00", 0, 65536)),
            ("empty_range_nonempty_wire", (root, len(data), b"\x00", 10, 10)),
            ("start_gt_end", (root, len(data), wire, 20, 10)),
            ("end_gt_total", (root, len(data), wire, 0, len(data) + 1)),
            ("empty_wrong_root", (b"\x00" * 32, 0, b"", 0, 0)),
        ):
            with self.subTest(neg=label), self.assertRaises(MeshError) as raised:
                sync.bao_verify_range(*args)
            self.assertEqual(raised.exception.code, E_BAO_CHUNK_VERIFY)

        with self.assertRaises(MeshError) as raised:
            sync.bao_encode_range(data, root, outboard[:-1], 0, 65536)
        self.assertEqual(raised.exception.code, E_BAO_CHUNK_VERIFY)
        with self.assertRaises(MeshError) as raised:
            sync.check_outboard_ratio(16384, 65)
        self.assertEqual(raised.exception.code, E_BAO_OUTBOARD_RATIO)

    def test_iblt_merkle_differential_parity_immutability_and_faults(self) -> None:
        with (patch.dict(os.environ, {_native.SWITCH: "0"}, clear=False),
              patch.dict(sys.modules, {"blake3": None})):
            self._reset_dispatch()
            # Direct IbltCell.add parity across zero and all-ones keys, plus malformed width/type refusal.
            c0 = sync.IbltCell()
            k_zero, k_ff, k_a = bytes(32), b"\xff" * 32, _key(7)
            c1 = c0.add(1, k_a, 0x1234).add(1, k_ff, 0x00FF).add(-1, k_zero, 0x0001)
            want_xor = bytes(a ^ b ^ c for a, b, c in zip(k_a, k_ff, k_zero))
            self.assertEqual((c1.count, c1.key_xor, c1.hash_xor), (1, want_xor, 0x1234 ^ 0x00FF ^ 0x0001))
            for bad_key in (b"", b"a", bytes(31), bytes(33), b"\x01" * 33, bytearray(32), "x" * 32):
                with self.subTest(bad_rhs=type(bad_key).__name__, n=len(bad_key)), self.assertRaises(MeshError) as raised:
                    c0.add(1, bad_key, 0)
                self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)
                with self.subTest(bad_lhs=type(bad_key).__name__, n=len(bad_key)), self.assertRaises(MeshError) as raised:
                    sync.IbltCell(0, bad_key, 0).add(1, k_a, 0)
                self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)

            # Differential parity of iblt_encode, iblt_decode, merkle_root_keys, and merkle_walk_diff.
            for n_common, n_left, n_right, cells in ((0, 0, 0, 8), (0, 1, 0, 6), (14, 2, 2, 48), (54, 5, 5, 64)):
                common = [_key(i + 1) for i in range(n_common)]
                left_only = [_key(1000 + i) for i in range(n_left)]
                right_only = [_key(2000 + i) for i in range(n_right)]
                local, peer = common + left_only, common + right_only
                with self.subTest(n_common=n_common, n_left=n_left, n_right=n_right, cells=cells):
                    lsk, psk = sync.iblt_encode(local, cells), sync.iblt_encode(peer, cells)
                    self.assertEqual(lsk, _ref_iblt_encode(local, cells))
                    self.assertEqual(psk, _ref_iblt_encode(peer, cells))
                    before = deepcopy((lsk, psk))
                    diff = sync.iblt_decode(lsk, psk)
                    self.assertEqual((lsk, psk), before)
                    self.assertEqual(diff, sync.IbltDiff(tuple(sorted(left_only)), tuple(sorted(right_only))))
                    self.assertEqual(sync.merkle_root_keys(local), _ref_merkle_root(local))
                    self.assertEqual(sync.merkle_root_keys(peer), _ref_merkle_root(peer))
                    mdiff, lr, pr = sync.merkle_walk_diff(local + local[:1], peer)
                    self.assertEqual((mdiff, lr, pr), (diff, _ref_merkle_root(local), _ref_merkle_root(peer)))

            # Sparse max-size sketch parity (0 and 1 key across 65,536 cells).
            empty_max = sync.iblt_encode([], sync.MAX_IBLT_SYMBOLS)
            one_max = sync.iblt_encode([k_a], sync.MAX_IBLT_SYMBOLS)
            self.assertEqual(empty_max.symbol_count, sync.MAX_IBLT_SYMBOLS)
            self.assertEqual(sync.iblt_decode(one_max, empty_max), sync.IbltDiff((k_a,), ()))

            # Subtraction and peeling i64 overflow guards (both directions) assert exact overflow detail.
            k1 = _key(42)
            min_i64, max_i64 = -(1 << 63), (1 << 63) - 1
            for label, a_cnt, b_cnt in (("sub_neg", min_i64, 1), ("sub_pos", max_i64, -1)):
                lo_sk = sync.IbltSketch((sync.IbltCell(a_cnt, k1, 0), sync.IbltCell(), sync.IbltCell()))
                hi_sk = sync.IbltSketch((sync.IbltCell(b_cnt, k1, 0), sync.IbltCell(), sync.IbltCell()))
                with self.subTest(overflow=label):
                    with self.assertRaises(MeshError) as raised:
                        sync.iblt_decode(lo_sk, hi_sk)
                    self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)
                    self.assertIn("cell count overflow", str(raised.exception))

            chk1 = sync.iblt_key_checksum(k1)
            i_first, i_ovf, i_other = sorted(sync.iblt_cell_indices(k1, 4))
            empty4 = sync.IbltSketch((sync.IbltCell(),) * 4)
            for label, first_cnt, ovf_cnt, other_cnt in (
                ("peel_neg", 1, min_i64, 2),
                ("peel_pos", -1, max_i64, -2),
            ):
                peel_cells = [sync.IbltCell()] * 4
                peel_cells[i_first] = sync.IbltCell(first_cnt, k1, chk1)
                peel_cells[i_ovf] = sync.IbltCell(ovf_cnt, k1, chk1)
                peel_cells[i_other] = sync.IbltCell(other_cnt, k1, chk1)
                with self.subTest(overflow=label):
                    with self.assertRaises(MeshError) as raised:
                        sync.iblt_decode(sync.IbltSketch(tuple(peel_cells)), empty4)
                    self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)
                    self.assertIn("cell count overflow", str(raised.exception))

            # Repeated key and invalid key length refused.
            with self.assertRaises(MeshError) as raised:
                sync.iblt_encode([k1, k1], 12)
            self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)
            with self.assertRaises(MeshError) as raised:
                sync.iblt_encode([b"short"], 12)
            self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)

        # Mid-tree _SHADOW_DISABLED invalidation is enforced between Merkle hashes in strict and auto modes.
        k_m1, k_m2 = _key(101), _key(102)
        for mode in ("1", "auto"):
            native_calls = [0]
            fake = types.ModuleType(_native.MODULE)
            fake.BUILD_TAG = _native.build_tag()
            fake.NATIVE_VERSION = f"csl-native/{nd._effective_root_version()}/{_native.build_tag()}"
            fake.is_fork_poisoned = lambda: False

            def _latching_b3(data: bytes, _nc=native_calls) -> bytes:
                _nc[0] += 1
                nd._SHADOW_DISABLED = True
                return b"\xaa" * 32

            fake.blake3_hash = _latching_b3
            with (self.subTest(mid_tree_mode=mode), patch.object(_native, "probe", return_value=fake),
                  patch.dict(sys.modules, {"blake3": None}),
                  patch.dict(os.environ, {_native.SWITCH: mode}, clear=False)):
                self._reset_dispatch()
                if mode == "1":
                    with self.assertRaises(nd.NativeDispatchError) as err:
                        sync.merkle_root_keys([k_m1, k_m2])
                    self.assertEqual((err.exception.code, native_calls[0]), (nd.E_NATIVE_SHADOW_DIVERGENCE, 1))
                else:
                    got_root = sync.merkle_root_keys([k_m1, k_m2])
                    want_root = _ref_hash(b"csl.merkle.node.v1\x00" + (b"\xaa" * 32) + _ref_hash(b"csl.merkle.leaf.v1\x00" + k_m2))
                    self.assertEqual((got_root, native_calls[0]), (want_root, 1))

        # Strict native dispatch contract still enforced for Merkle and IBLT when native wheel is absent.
        with (patch.object(_native, "probe", return_value=None), patch.dict(sys.modules, {"blake3": None}),
              patch.dict(os.environ, {_native.SWITCH: "1"}, clear=False)):
            self._reset_dispatch()
            for fn in (lambda: sync.merkle_root_keys([]), lambda: sync.iblt_encode([_key(1)], 12)):
                with self.assertRaises(nd.NativeDispatchError) as err:
                    fn()
                self.assertEqual(err.exception.code, "E_NATIVE_REQUIRED")

    def test_concurrent_freethreaded_bao_iblt_and_merkle_stress(self) -> None:
        if _native.free_threaded_build():
            self.assertFalse(sys._is_gil_enabled())
        payload = _payload(16385)
        keys_l = [_key(i) for i in range(1, 21)]
        keys_r = [_key(i) for i in range(3, 23)]
        with (patch.dict(os.environ, {_native.SWITCH: "0"}, clear=False),
              patch.dict(sys.modules, {"blake3": None})):
            self._reset_dispatch()
            want_ob = sync.bao_create_outboard(payload)
            want_wire = sync.bao_encode_range(payload, want_ob.root, want_ob.outboard, 1000, 16385)
            want_diff = sync.IbltDiff((_key(1), _key(2)), (_key(21), _key(22)))
            want_lroot = sync.merkle_root_keys(keys_l)

            n_workers = 8
            barrier, errors = threading.Barrier(n_workers), []

            def worker() -> None:
                try:
                    barrier.wait(timeout=10.0)
                    for _ in range(3):
                        ob = sync.bao_create_outboard(payload)
                        if ob != want_ob:
                            raise AssertionError("Bao outboard mismatch")
                        if sync.bao_verify_range(ob.root, len(payload), want_wire, 1000, 16385) != payload[1000:16385]:
                            raise AssertionError("Bao verify mismatch")
                        diff = sync.iblt_decode(sync.iblt_encode(keys_l, 32), sync.iblt_encode(keys_r, 32))
                        if diff != want_diff:
                            raise AssertionError("IBLT diff mismatch")
                        mdiff, lr, _ = sync.merkle_walk_diff(keys_l, keys_r)
                        if mdiff != want_diff or lr != want_lroot:
                            raise AssertionError("Merkle walk mismatch")
                except BaseException as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(n_workers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=60.0)
                self.assertFalse(t.is_alive())
            self.assertEqual(errors, [])

    def test_hygiene_and_w32c_loc_budget(self) -> None:
        for rel, code_cap, raw_cap in ((PROD_REL, 500, 800), (TEST_REL, 500, 500)):
            raw = (REPO_ROOT / rel).read_bytes()
            norm = raw.replace(b"\r\n", b"\n") if os.name == "nt" else raw
            self.assertNotIn(b"\r", norm, rel)
            self.assertTrue(norm.endswith(b"\n"), rel)
            self.assertTrue(all(b == 10 or 32 <= b <= 126 for b in norm), rel)
            lines = norm.splitlines()
            self.assertTrue(all(not line.endswith((b" ", b"\t")) for line in lines), rel)
            code = sum(bool(s.strip()) and not s.lstrip().startswith(b"#") for s in lines)
            self.assertLessEqual(code, code_cap, f"{rel}: code={code} > {code_cap}")
            self.assertLessEqual(len(lines), raw_cap, f"{rel}: raw={len(lines)} > {raw_cap}")
            if (REPO_ROOT / ".git").exists():
                probe = subprocess.run(["git", "show", f"HEAD:{rel}"], cwd=str(REPO_ROOT), capture_output=True, timeout=15)
                self.assertEqual(probe.returncode, 0, f"git show HEAD:{rel} failed: {probe.stderr.decode('utf-8', 'replace')}")
                blob = probe.stdout
                self.assertNotIn(b"\r", blob, rel)
                self.assertTrue(blob.endswith(b"\n"), rel)
                self.assertTrue(all(b == 10 or 32 <= b <= 126 for b in blob), rel)
                self.assertTrue(all(not line.endswith((b" ", b"\t")) for line in blob.splitlines()), rel)

        tree = ast.parse((REPO_ROOT / PROD_REL).read_text(encoding="utf-8"))
        select_refs = [
            node.lineno for node in ast.walk(tree)
            if (isinstance(node, ast.Name) and node.id == "_select")
            or (isinstance(node, ast.Attribute) and node.attr == "_select")
        ]
        self.assertEqual(select_refs, [])


if __name__ == "__main__":
    unittest.main()
