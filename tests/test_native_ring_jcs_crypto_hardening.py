"""Hardening tests for atomic ring attach, JCS/CBOR depth budget, and crypto arg parity."""
from __future__ import annotations

import importlib.util
import os
import struct
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
CORE = REPO / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

from recursion_core.plugin_host import shm_ring as wire
from recursion_core.plugin_security import _native_dispatch as dispatch

HAS_NATIVE = importlib.util.find_spec("csl_recursion_native") is not None
REQUIRE_NATIVE = os.environ.get("RECURSION_REQUIRE_NATIVE") == "1"
SHELL_SRC = REPO / "native/crates/csl-recursion-native/src"
SIZE = wire.DATA_OFF + wire.MIN_DATA_LEN
MAX_FRAME = 1_048_576


def _initialized_buf() -> bytearray:
    buf = bytearray(SIZE)
    with patch.dict(os.environ, RECURSION_NATIVE="0", RECURSION_NATIVE_SHADOW="0"):
        wire.ShmRing.create(buf, ring_id=0x0102030405060708).close()
    return buf


class NativeSourceContractTests(unittest.TestCase):
    def test_ring_attach_uses_atomic_control_reads(self) -> None:
        src = (SHELL_SRC / "py_ring.rs").read_text("ascii")
        prod = src.split("#[cfg(test)]", 1)[0]
        self.assertNotIn("v.copy_out(0, 256)", prod)
        self.assertIn("v.copy_out(0, 64)", prod)
        self.assertIn("read_control(&v)", prod)
        self.assertIn("v.load_u32_acquire(p)", prod)
        self.assertIn("v.load_u64_acquire(off)", prod)
        self.assertIn("RingControl::decode(&buf)", prod)

    def test_jcs_and_cbor_bound_active_cycles_and_snapshot_storage(self) -> None:
        src = (SHELL_SRC / "py_jcs.rs").read_text("ascii")
        self.assertIn("fn seq_chunk<'py>", src)
        self.assertIn("active: Vec<usize>", src)
        self.assertIn("self.active.contains(&ptr)", src)
        self.assertIn("self.active.truncate(base_active)", src)
        self.assertEqual(src.count("self.active.contains(&ptr)"), 2)
        self.assertNotIn("reserved: usize", src)

    def test_crypto_validates_lz4_bounds_and_blake3_exclusivity_before_extraction(self) -> None:
        src = (SHELL_SRC / "py_crypto.rs").read_text("ascii")
        b3_body = src.split("pub fn blake3_hash(", 1)[1].split("pub fn crc32c_masked(", 1)[0]
        self.assertIn("derive_context: Option<&Bound<'_, PyAny>>", b3_body)
        self.assertNotIn("derive_context: Option<String>", b3_body)
        self.assertLess(
            b3_body.index("key.is_some() && derive_context.is_some()"),
            b3_body.index("v.extract::<String>()"),
        )
        lz4_body = src.split("pub fn lz4_compress_bounded(", 1)[1].split("pub fn lz4_decompress_bounded(", 1)[0]
        self.assertLess(lz4_body.index("require_lz4_int(max_out)"), lz4_body.index("InputRef::new(data"))
        self.assertLess(lz4_body.index("E_LZ4_BOUND"), lz4_body.index("InputRef::new(data"))
        dec_body = src.split("pub fn lz4_decompress_bounded(", 1)[1].split("pub fn seal(", 1)[0]
        self.assertLess(dec_body.index("InputRef::new(data"), dec_body.index("require_lz4_int(expected_len)"))

    def test_pure_python_reference_precedence_and_cycle_depth(self) -> None:
        with patch.dict(os.environ, RECURSION_NATIVE="0", RECURSION_NATIVE_SHADOW="0"):
            compress = dispatch.impl("lz4_compress_bounded")
            for bad_bound in (0, -1, MAX_FRAME + 1):
                with self.assertRaises(dispatch.NativeDispatchError) as caught:
                    compress(None, max_out=bad_bound)
                self.assertEqual(caught.exception.code, "E_LZ4_BOUND")
            with self.assertRaises(TypeError):
                compress(None, max_out="bad")
            with self.assertRaises(TypeError):
                compress(None, max_out=64)

            b3 = dispatch.impl("blake3_hash")
            for bad_key in (b"x" * 32, 123):
                with self.assertRaises(dispatch.NativeDispatchError) as caught:
                    b3(b"", key=bad_key, derive_context=1)
                self.assertEqual(caught.exception.code, "E_HASH_ARGS")
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                b3(b"", derive_context=1, out_len=0)
            self.assertEqual(caught.exception.code, "E_HASH_OUT_LEN")

            jcs = dispatch.impl("jcs_canonicalize")
            cyclic_list: list[object] = []
            cyclic_list.append(cyclic_list)
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                jcs(cyclic_list)
            self.assertEqual(caught.exception.code, "E_JCS_DEPTH")

            cyclic_dict: dict[str, object] = {}
            cyclic_dict["self"] = cyclic_dict
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                jcs(cyclic_dict)
            self.assertEqual(caught.exception.code, "E_JCS_DEPTH")

            # Error-precedence reference: first fault inside node budget must beat size cutoff.
            wide_list_fault: list[object] = [[0] * 262000 + [float("inf")]] + [0] * 1000
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                jcs(wide_list_fault)
            self.assertEqual(caught.exception.code, "E_JCS_NONFINITE")

            wide_dict_fault: dict[str, object] = {"b": [0] * 257000, "a": float("inf")}
            for i in range(1000):
                wide_dict_fault[f"c{i:04d}"] = 0
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                jcs(wide_dict_fault)
            self.assertEqual(caught.exception.code, "E_JCS_NONFINITE")


@unittest.skipUnless(HAS_NATIVE or REQUIRE_NATIVE, "compiled csl_recursion_native extension absent")
class LiveNativeRingJcsCryptoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(HAS_NATIVE, "E_NATIVE_REQUIRED")
        import csl_recursion_native as native
        self.native = native

    def _assert_code(self, expected: str, fn, *args, **kwargs) -> None:
        with self.assertRaises((self.native.NativeContractError, dispatch.NativeDispatchError)) as caught:
            fn(*args, **kwargs)
        self.assertEqual(getattr(caught.exception, "code", None), expected, repr(caught.exception))

    def test_concurrent_producer_and_consumer_attach_snapshots(self) -> None:
        buf = _initialized_buf()
        prod = self.native.NativeSpscRing.attach(buf, "producer")
        self.addCleanup(prod.close)
        stop = threading.Event()
        errors: list[BaseException] = []

        def writer() -> None:
            try:
                for i in range(400):
                    if stop.is_set():
                        break
                    prod.try_push(2, f"msg-{i}".encode("ascii"))
            except BaseException as exc:
                errors.append(exc)

        t = threading.Thread(target=writer)
        t.start()
        try:
            for _ in range(40):
                cons = self.native.NativeSpscRing.attach(buf, "consumer")
                cons.close()
        finally:
            stop.set()
            t.join(timeout=10)
        self.assertEqual(errors, [])

        # Corrupt immutable CRC must still fail closed with E_RING_CRC.
        bad = _initialized_buf()
        bad[56] ^= 0xFF
        with self.assertRaises(wire.ShmRingError) as caught:
            self.native.NativeSpscRing.attach(bad, "consumer")
        self.assertEqual(caught.exception.code, "E_RING_CRC")

        # Nonzero reserved padding must still fail closed with E_SHM_BAD_HEADER.
        bad_pad = _initialized_buf()
        struct.pack_into("<Q", bad_pad, 96, 1)
        with self.assertRaises(wire.ShmRingError) as caught:
            self.native.NativeSpscRing.attach(bad_pad, "consumer")
        self.assertEqual(caught.exception.code, "E_SHM_BAD_HEADER")

    def test_cyclic_and_deep_containers_fail_fast_with_bounded_memory(self) -> None:
        cyclic_list: list[object] = []
        cyclic_list.extend([cyclic_list] * 262144)
        self._assert_code("E_JCS_DEPTH", self.native.jcs_canonicalize, cyclic_list)
        self._assert_code("E_CBOR_DEPTH", self.native.cbor_canonicalize, cyclic_list)

        cyclic_dict: dict[str, object] = {}
        cyclic_dict["self"] = cyclic_dict
        self._assert_code("E_JCS_DEPTH", self.native.jcs_canonicalize, cyclic_dict)
        self._assert_code("E_CBOR_DEPTH", self.native.cbor_canonicalize, cyclic_dict)

        # Acyclic deep tower exceeds depth without amplifying retained snapshots.
        tower: list[object] = [0]
        for _ in range(65):
            tower = [tower] + [0] * 4096
        self._assert_code("E_JCS_DEPTH", self.native.jcs_canonicalize, tower)
        self._assert_code("E_CBOR_DEPTH", self.native.cbor_canonicalize, tower)

        # Shared non-cyclic DAG references remain valid; faulty dict sibling restores active set
        # ("a" sorts before "b" with higher insertion index, so "b" must still traverse cleanly).
        leaf = [1, 2, 3]
        self.assertEqual(self.native.jcs_canonicalize([leaf, leaf]), b"[[1,2,3],[1,2,3]]")
        self.assertTrue(len(self.native.cbor_canonicalize([leaf, leaf])) > 0)
        bad_shared = [float("nan"), 1, 2]
        self._assert_code("E_JCS_NONFINITE", self.native.jcs_canonicalize, {"b": bad_shared, "a": bad_shared})

        # Error-precedence parity with Python _checked: faults inside MAX_NODES beat E_*_SIZE.
        wide_list_inf: list[object] = [[0] * 262000 + [float("inf")]] + [0] * 1000
        self._assert_code("E_JCS_NONFINITE", self.native.jcs_canonicalize, wide_list_inf)
        wide_list_flt: list[object] = [[0] * 262000 + [1.5]] + [0] * 1000
        self._assert_code("E_CBOR_FLOAT", self.native.cbor_canonicalize, wide_list_flt)
        wide_dict_inf: dict[str, object] = {"b": [0] * 257000, "a": float("inf")}
        for i in range(1000):
            wide_dict_inf[f"c{i:04d}"] = 0
        self._assert_code("E_JCS_NONFINITE", self.native.jcs_canonicalize, wide_dict_inf)

    def test_lz4_and_blake3_argument_precedence_parity(self) -> None:
        for bad_bound in (0, -1, MAX_FRAME + 1):
            self._assert_code("E_LZ4_BOUND", self.native.lz4_compress_bounded, None, max_out=bad_bound)
        with self.assertRaises(TypeError):
            self.native.lz4_compress_bounded(None, max_out="bad")
        with self.assertRaises(TypeError):
            self.native.lz4_compress_bounded(None, max_out=64)
        with self.assertRaises(TypeError):
            self.native.lz4_decompress_bounded(None, expected_len=-1)

        for bad_key in (b"x" * 32, 123):
            self._assert_code("E_HASH_ARGS", self.native.blake3_hash, b"", key=bad_key, derive_context=1)
        self._assert_code("E_HASH_OUT_LEN", self.native.blake3_hash, b"", derive_context=1, out_len=0)
        with self.assertRaises(TypeError):
            self.native.blake3_hash(b"", derive_context=1)
        self.assertEqual(len(self.native.blake3_hash(b"abc", derive_context="ctx", out_len=32)), 32)


if __name__ == "__main__":
    unittest.main()
