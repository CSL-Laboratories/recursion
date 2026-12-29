"""Adversarial soundness guards for the compiled native extension."""

import importlib.util
import os
import re
import struct
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

from recursion_core import _native
from recursion_core.plugin_host import shm_ring as wire
from recursion_core.plugin_security import _native_dispatch as dispatch

HAS_NATIVE = importlib.util.find_spec("csl_recursion_native") is not None
REQUIRE_NATIVE = os.environ.get("RECURSION_REQUIRE_NATIVE") == "1"
SHELL_SRC = REPO / "native/crates/csl-recursion-native/src"
SIZE = wire.DATA_OFF + wire.MIN_DATA_LEN


def initialized():
    buf = bytearray(SIZE)
    with patch.dict(os.environ, RECURSION_NATIVE="0", RECURSION_NATIVE_SHADOW="0"):
        wire.ShmRing.create(buf, ring_id=0x0102030405060708).close()
    return buf


class _Pep688Buffer:
    def __init__(self, target, *, readonly=False):
        self._target = target
        self._readonly = readonly

    def __buffer__(self, flags):
        mv = memoryview(self._target)
        return mv.toreadonly() if self._readonly else mv


class SourceSoundnessGuards(unittest.TestCase):
    def test_abi_gil_flag_const_assert(self):
        src = (SHELL_SRC / "lib.rs").read_text("ascii")
        self.assertIn("std::mem::size_of::<pyo3::ffi::PyObject>() > 2 * std::mem::size_of::<usize>()", src)
        self.assertRegex(
            src,
            r"const _: \(\) = assert!\(\s*FREE_THREADED_ABI\s*==\s*matches!\(BUILD_TAG\.as_bytes\(\),",
        )

    def test_buffer_owner_unwrapping_present(self):
        guard = (SHELL_SRC / "alloc_guard.rs").read_text("ascii")
        lib = (SHELL_SRC / "lib.rs").read_text("ascii")
        self.assertIn("crate::FREE_THREADED_ABI", guard)
        self.assertIn("with_critical_section2", guard)
        self.assertIn("PyBytes_CheckExact", guard)
        self.assertIn("PyByteArray_CheckExact", guard)
        self.assertIn("Py_TYPE", guard)
        self.assertIn("from_borrowed_ptr_or_opt", guard)
        self.assertIn("WRAPPER_TYPE", guard)
        self.assertNotIn("py.eval", guard)
        self.assertIn('globals.set_item("__builtins__"', lib)
        self.assertIn("alloc_guard::set_wrapper_type", lib)

    def test_jcs_node_budget_and_signal_checks(self):
        src = (SHELL_SRC / "py_jcs.rs").read_text("ascii")
        self.assertIn("const MAX_NODES: usize = DEFAULT_MAX_BYTES;", src)
        self.assertIn("check_signals()", src)

    def test_ring_pin_and_epoch_guards(self):
        src = (SHELL_SRC / "py_ring.rs").read_text("ascii")
        self.assertIn("self.pending.is_empty() && self.active_leases != 0", src)
        self.assertIn("epoch <= v.load_u64_acquire(192).status()?", src)


@unittest.skipUnless(HAS_NATIVE or REQUIRE_NATIVE, "compiled extension absent")
class NativeSoundnessHardening(unittest.TestCase):
    def setUp(self):
        self.assertTrue(HAS_NATIVE, "E_NATIVE_REQUIRED")
        import csl_recursion_native as native

        self.native = native

    def check_contract(self, code, fn, *args, **kwargs):
        with self.assertRaises(self.native.NativeContractError) as caught:
            fn(*args, **kwargs)
        self.assertIsInstance(caught.exception, ValueError)
        self.assertEqual(getattr(caught.exception, "code", None), code, repr(caught.exception))
        return caught.exception

    def check_ring_contract(self, code, fn, *args, **kwargs):
        with self.assertRaises(wire.ShmRingError) as caught:
            fn(*args, **kwargs)
        exc = caught.exception
        self.assertIsInstance(exc, self.native.NativeContractError)
        self.assertIsInstance(exc, ValueError)
        self.assertEqual(exc.code, code, repr(exc))
        return exc

    def test_attach_nonzero_pins_refuses_advancing_tail(self):
        for offset in (200, 204):
            with self.subTest(pin_offset=offset):
                buf = initialized()
                prod = self.native.NativeSpscRing.attach(buf, "producer")
                self.addCleanup(prod.close)
                self.assertEqual(prod.try_push(2, b"pinned_slot"), 0)
                self.assertEqual(prod.try_push(2, b"following_slot"), 1)
                struct.pack_into("<I", buf, offset, 1)
                cons = self.native.NativeSpscRing.attach(buf, "consumer")
                self.check_ring_contract("E_RING_PIN_LEAK", cons.try_pop)
                self.check_ring_contract("E_RING_PIN_LEAK", cons.pop_lease)
                self.assertEqual(struct.unpack_from("<QQ", buf, 128), (0, 0))
                self.assertEqual(struct.unpack_from("<I", buf, offset)[0], 1)
                self.assertEqual(struct.unpack_from("<Q", buf, 208)[0], wire.STATE_RUN)
                self.check_ring_contract("E_RING_PIN_LEAK", cons.close)
                del cons

        # Empty-ring snapshot admission and normal in-process lease ordering stay intact.
        buf = initialized()
        struct.pack_into("<I", buf, 200, 1)
        snap = self.native.NativeSpscRing.attach(buf, "consumer")
        self.assertIsNone(snap.try_pop())
        self.check_ring_contract("E_RING_PIN_LEAK", snap.close)
        del snap

        buf = initialized()
        ring = self.native.NativeSpscRing.attach(buf, "both")
        self.addCleanup(ring.close)
        self.assertEqual(ring.try_push(2, b"first"), 0)
        self.assertEqual(ring.try_push(2, b"second"), 1)
        lease = ring.pop_lease()
        self.assertEqual(ring.try_pop(), (1, 1, 2, b"second"))
        self.assertEqual(struct.unpack_from("<Q", buf, 128)[0], 0)
        lease.release()
        self.assertEqual(struct.unpack_from("<Q", buf, 128)[0], struct.unpack_from("<Q", buf, 64)[0])

    def test_jcs_and_cbor_dag_and_container_bounds(self):
        dag = [0, 0]
        for _ in range(36):
            dag = [dag, dag]
        ddag = {"a": 0, "b": 0}
        for _ in range(36):
            ddag = {"a": ddag, "b": ddag}
        big = "a" * 262145
        sdag = [big, big]
        for _ in range(20):
            sdag = [sdag, sdag]
        wide = [0] * 300_000
        heavy_dict = {"\u00e9" * 250 + f"{i:05d}": 0 for i in range(4096)}
        repeated_dict = [heavy_dict] * 64

        for label, payload in (
            ("list_dag", dag),
            ("dict_dag", ddag),
            ("str_dag", sdag),
            ("wide_list", wide),
            ("repeated_dict_sort", repeated_dict),
        ):
            with self.subTest(kind=label):
                t0 = time.perf_counter()
                self.check_contract("E_JCS_SIZE", self.native.jcs_canonicalize, payload)
                jcs_s = time.perf_counter() - t0
                self.assertLess(jcs_s, 5.0, f"jcs {label} took {jcs_s:.3f}s")

                t0 = time.perf_counter()
                self.check_contract("E_CBOR_SIZE", self.native.cbor_canonicalize, payload)
                cbor_s = time.perf_counter() - t0
                self.assertLess(cbor_s, 5.0, f"cbor {label} took {cbor_s:.3f}s")

        # Valid large documents and sibling fault precedence remain preserved.
        self.assertEqual(len(self.native.jcs_canonicalize("a" * 262142)), 262144)
        self.assertEqual(len(self.native.jcs_canonicalize([0] * 50_000)), 100_001)
        self.assertEqual(len(self.native.jcs_canonicalize({f"{i:04d}": 0 for i in range(25_000)})), 240_001)
        self.assertGreater(len(self.native.cbor_canonicalize([0] * 50_000)), 50_000)
        self.check_contract("E_JCS_INT_RANGE", self.native.jcs_canonicalize, ["a" * 262144, 2**60])
        self.check_contract("E_JCS_SYNTAX", self.native.jcs_canonicalize, ["a" * (262144 * 8), object()])
        # Intentional DoS cutoffs: >67 MiB string and trailing faults beyond node budget.
        self.check_contract("E_JCS_SIZE", self.native.jcs_canonicalize, ["a" * (262144 * 260), object()])
        self.check_contract("E_JCS_SIZE", self.native.jcs_canonicalize, [0] * 262_144 + [object()])
        self.check_contract("E_JCS_SIZE", self.native.jcs_canonicalize, {"b": object(), "a": [0] * 300_000})

    def test_try_push_refuses_retired_producer_epoch(self):
        buf = initialized()
        prod = self.native.NativeSpscRing.attach(buf, "producer")
        cons = self.native.NativeSpscRing.attach(buf, "consumer")
        self.addCleanup(cons.close)
        self.addCleanup(prod.close)
        self.assertEqual(cons.advance_cons_epoch(), 2)
        self.assertTrue(prod.retire(1))
        self.check_ring_contract("E_RING_STALE_EPOCH", prod.try_push, 2, b"retired")
        self.assertEqual(struct.unpack_from("<QQ", buf, 64), (0, 0))
        self.assertIsNone(cons.try_pop())
        self.assertEqual(prod.advance_prod_epoch(), 2)
        self.assertEqual(prod.try_push(2, b"fresh"), 0)
        self.assertEqual(cons.try_pop(), (0, 2, 2, b"fresh"))

    def test_pep688_wrapper_concurrent_bytearray_consistent(self):
        n = 32768
        pat0 = b"\x00" * n
        pat1 = b"\xff" * n
        h0 = self.native.blake3_hash(pat0)
        h1 = self.native.blake3_hash(pat1)
        c0 = self.native.crc32c_masked(pat0)
        c1 = self.native.crc32c_masked(pat1)

        ba = bytearray(pat0)
        w1 = _Pep688Buffer(ba)
        w2 = _Pep688Buffer(_Pep688Buffer(ba))
        ro = _Pep688Buffer(ba, readonly=True)
        mv = memoryview(w1)
        self.addCleanup(mv.release)

        class _buffer_wrapper(bytearray):
            pass

        events = []
        recording = [True]
        sys.addaudithook(lambda ev, _args: events.append(ev) if recording and ev == "gc.get_referents" else None)
        self.addCleanup(recording.clear)
        spoof = _buffer_wrapper(b"spoof")
        direct_mv = memoryview(ba)
        self.addCleanup(direct_mv.release)
        self.assertEqual(self.native.blake3_hash(b"direct"), self.native.blake3_hash(b"direct"))
        self.assertEqual(self.native.blake3_hash(direct_mv), h0)
        self.assertEqual(self.native.blake3_hash(spoof), self.native.blake3_hash(b"spoof"))
        self.assertEqual(events, [], f"unexpected gc.get_referents on direct/spoofed inputs: {events}")
        self.assertEqual(self.native.blake3_hash(_Pep688Buffer(bytearray())), self.native.blake3_hash(b""))
        if _native.free_threaded_build():
            self.assertEqual(self.native.blake3_hash(w1), h0)
            self.assertGreaterEqual(len(events), 1)
        else:
            self.assertEqual(self.native.blake3_hash(w1), h0)
            self.assertEqual(events, [])
        recording.clear()

        stop = threading.Event()
        errors = []

        def writer():
            flip = False
            while not stop.is_set():
                ba[:] = pat1 if flip else pat0
                flip = not flip

        def reader(target, use_crc):
            for _ in range(300):
                if use_crc:
                    got = self.native.crc32c_masked(target)
                    if got not in (c0, c1):
                        errors.append(f"torn crc: {got:#x}")
                        stop.set()
                        return
                else:
                    got = self.native.blake3_hash(target)
                    if got not in (h0, h1):
                        errors.append(f"torn blake3: {got.hex()[:16]}")
                        stop.set()
                        return

        t_w = threading.Thread(target=writer)
        readers = [
            threading.Thread(target=reader, args=(w1, False)),
            threading.Thread(target=reader, args=(w2, True)),
            threading.Thread(target=reader, args=(ro, False)),
            threading.Thread(target=reader, args=(mv, False)),
        ]
        t_w.start()
        for t in readers:
            t.start()
        for t in readers:
            t.join(timeout=30)
        stop.set()
        t_w.join(timeout=30)
        self.assertEqual(errors, [])

    def test_huge_ints_and_bool_rejection_preserve_shadow_mode(self):
        class _IntSub(int):
            pass

        class _IndexOnly:
            def __index__(self):
                return 1

        with (
            patch.dict(os.environ, RECURSION_NATIVE="1", RECURSION_NATIVE_SHADOW="1"),
            patch.multiple(
                dispatch,
                _SHADOW_DISABLED=False,
                _LAST_SHADOW_DIVERGENCE=None,
                _CACHE=(None,) * 4,
            ),
        ):
            canon = dispatch.impl("jcs_canonicalize")
            parse = dispatch.impl("jcs_parse_strict")
            comp = dispatch.impl("lz4_compress_bounded")
            decomp = dispatch.impl("lz4_decompress_bounded")

            self.assertEqual(parse(b"0", max_bytes=2**100), 0)
            self.assertEqual(parse(b"0", max_depth=2**100), 0)
            self.check_contract("E_JCS_SIZE", parse, b"0", max_bytes=-(2**100))
            self.check_contract("E_JCS_DEPTH", parse, b"0", max_depth=-(2**100))
            with self.assertRaises(TypeError):
                parse(b"0", max_bytes="bad")

            # Wide containers with early faults preserve shadow parity with Python oracle.
            self.check_contract("E_JCS_SYNTAX", canon, [object()] + [0] * 262_144)
            self.check_contract("E_JCS_ID_NOT_STRING", canon, {1: 0, **{f"k{i}": 0 for i in range(4096)}})
            wide_dict = {"k00000": object(), **{f"k{i:05d}": 0 for i in range(1, 60_000)}}
            self.check_contract("E_JCS_SYNTAX", canon, wide_dict)
            heavy_fault = {"\u00e9" * 250 + "00000": object(), **{"\u00e9" * 250 + f"{i:05d}": 0 for i in range(1, 4096)}}
            self.check_contract("E_JCS_SYNTAX", canon, heavy_fault)

            # LZ4 int subclasses, bool coercion, non-ints, and oversized ints preserve shadow parity.
            self.assertEqual(decomp(b"\x10x", expected_len=True), b"x")
            self.assertEqual(decomp(b"\x10x", expected_len=1, max_out=True), b"x")
            self.assertEqual(decomp(b"\x10x", expected_len=_IntSub(1)), b"x")
            self.check_contract("E_LZ4_CORRUPT", decomp, b"", expected_len=False)
            self.assertEqual(comp(b"", max_out=True), b"\x00")
            self.assertEqual(comp(b"x", max_out=_IntSub(8)), b"\x10x")
            self.check_contract("E_LZ4_BOUND", comp, b"", max_out=False)

            for bad_type in (None, "1", _IndexOnly()):
                with self.assertRaises(TypeError):
                    comp(b"", max_out=bad_type)
                with self.assertRaises(TypeError):
                    decomp(b"", expected_len=bad_type)
                with self.assertRaises(TypeError):
                    decomp(b"", expected_len=0, max_out=bad_type)

            for bad in (2**100, -(2**100), -1, 0):
                self.check_contract("E_LZ4_BOUND", comp, b"x", max_out=bad)
            for bad in (2**100, -(2**100), -1):
                self.check_contract("E_LZ4_BOUND", decomp, b"", expected_len=bad)
                self.check_contract("E_LZ4_BOUND", decomp, b"", expected_len=0, max_out=bad)
            self.assertFalse(dispatch._SHADOW_DISABLED)
            self.assertIsNone(dispatch._LAST_SHADOW_DIVERGENCE)

        # Direct native: TypeError on non-ints, E_LZ4_BOUND on oversized ints, strict int on ring.
        for bad_type in (None, "1", 1.5, _IndexOnly()):
            with self.assertRaises(TypeError):
                self.native.lz4_compress_bounded(b"", max_out=bad_type)
            with self.assertRaises(TypeError):
                self.native.lz4_decompress_bounded(b"", expected_len=bad_type)
            with self.assertRaises(TypeError):
                self.native.lz4_decompress_bounded(b"", expected_len=0, max_out=bad_type)
        for bad in (2**100, -(2**100)):
            self.check_contract("E_LZ4_BOUND", self.native.lz4_compress_bounded, b"", max_out=bad)
            self.check_contract("E_LZ4_BOUND", self.native.lz4_decompress_bounded, b"", expected_len=bad)
            self.check_contract("E_LZ4_BOUND", self.native.lz4_decompress_bounded, b"", expected_len=0, max_out=bad)

        buf = initialized()
        ring = self.native.NativeSpscRing.attach(buf, "both")
        self.addCleanup(ring.close)
        for bad_kind in (True, False, -1, 0, 3, 2**100, _IntSub(2), "2", None):
            self.check_ring_contract("E_RING_BAD_KIND", ring.try_push, bad_kind, b"abc")
        for bad_epoch in (True, False, -1, 2**100, _IntSub(1), "1", None):
            self.check_ring_contract("E_RING_STALE_EPOCH", ring.retire, bad_epoch)
        self.assertEqual(struct.unpack_from("<QQ", buf, 64), (0, 0))


if __name__ == "__main__":
    unittest.main()
