"""Native differential suite and standalone checks for the reference paths."""

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

import gc
import importlib.util
import os
import struct
import subprocess
import threading
import tracemalloc
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core import _native
from recursion_core.plugin_host import shm_ring as wire
from recursion_core.plugin_security import _native_dispatch as dispatch, signing
from recursion_core.plugin_security.errors import Refused

HAS_NATIVE = importlib.util.find_spec("csl_recursion_native") is not None
REQUIRE_NATIVE = os.environ.get("RECURSION_REQUIRE_NATIVE") == "1"
RFC, V0 = "rfc8785/v1", "csl-cj/v0"
MODES = (("0", "0"), ("1", "0"), ("1", "1")) if HAS_NATIVE else (("0", "0"),)
FRAME = 1048576
SIZE = wire.DATA_OFF + wire.MIN_DATA_LEN
KEY, SIG = signing._KAT_KEY, signing._KAT_SIG
SECOND_KEY = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
SECOND_SIG = bytes.fromhex(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
)


def switches(mode, shadow="0"):
    return patch.dict(os.environ, RECURSION_NATIVE=mode, RECURSION_NATIVE_SHADOW=shadow)


def initialized(key=None):
    buf = bytearray(SIZE)
    # Initialize the mapping independently of the extension. The optional
    # keyed hash may use the extension if the Python BLAKE3 package is absent.
    with switches("0" if key is None else "1"):
        wire.ShmRing.create(buf, ring_id=0x0102030405060708, mac_key=key).close()
    return buf


class ContractCase(unittest.TestCase):
    def check_error(self, expected, fn, *args, **kwargs):
        with self.assertRaises((dispatch.NativeDispatchError, ValueError)) as caught:
            fn(*args, **kwargs)
        self.assertEqual(getattr(caught.exception, "code", None), expected, repr(caught.exception))
        self.assertTrue(str(caught.exception).startswith(expected))


class Differential(ContractCase):
    def test_required_wheel_present(self):
        if REQUIRE_NATIVE:
            self.assertTrue(HAS_NATIVE, "E_NATIVE_REQUIRED")
            self.assertIsNotNone(_native.probe(), "E_NATIVE_REQUIRED")

    def test_dispatch_modes(self):
        fake = SimpleNamespace(BUILD_TAG=_native.build_tag(), crc32c_masked=lambda data: -1)
        with patch.dict(sys.modules, {_native.MODULE: fake}):
            for value, wanted in (("1", "1"), (" 0 ", "0"), ("", "auto"), ("AUTO", "auto"), (" 1 ", "1")):
                with self.subTest(value=value), switches(value):
                    self.assertEqual(dispatch.dispatch_mode(), wanted)
                    self.assertEqual(dispatch.native_available(), wanted != "0")
                    self.assertEqual(dispatch.impl("crc32c_masked")(b""), 0xA282EAD8 if wanted == "0" else -1)
            with switches("0"), patch.object(_native, "probe", side_effect=AssertionError("disabled")):
                for name in ("jcs_canonicalize", "jcs_parse_strict", "crc32c_masked", "ed25519_verify_strict",
                             "mldsa65_verify", "blake3_hash", "lz4_compress_bounded", "lz4_decompress_bounded",
                             "spsc_ring"):
                    self.assertTrue(callable(dispatch.impl(name)))
        with switches("1"), patch.object(_native, "probe", return_value=None):
            self.check_error("E_NATIVE_REQUIRED", dispatch.impl, "jcs_parse_strict")
            self.check_error("E_NATIVE_UNKNOWN_OP", dispatch.impl, "other")

    def test_shadow_divergence(self):
        def reject(data):
            raise dispatch.NativeDispatchError("E_JCS_DUP_KEY")

        fake = SimpleNamespace(BUILD_TAG=_native.build_tag(), crc32c_masked=lambda data: 0,
                               jcs_parse_strict=reject, jcs_canonicalize=lambda obj: b"true")
        with switches("1", "1"), patch.dict(sys.modules, {_native.MODULE: fake}):
            self.check_error("E_NATIVE_DIVERGENCE", dispatch.impl("crc32c_masked"), b"")
            self.check_error("E_NATIVE_DIVERGENCE", dispatch.impl("jcs_canonicalize"), 0)
            parse = dispatch.impl("jcs_parse_strict")
            self.check_error("E_NATIVE_DIVERGENCE", parse, b"true")
            self.check_error("E_NATIVE_DIVERGENCE", parse, b"-")
            self.check_error("E_JCS_DUP_KEY", parse, b'{"a":1,"a":2}')
            fake.jcs_parse_strict = lambda data: [1]
            self.check_error("E_NATIVE_DIVERGENCE", dispatch.impl("jcs_parse_strict"), b"[true]")

    def test_crc32c_oracle(self):
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                crc = dispatch.impl("crc32c_masked")
                with patch.object(wire, "crc32c_masked", side_effect=AssertionError("recursive shortcut")):
                    self.assertEqual(crc(b"123456789"), wire.mask_crc32c(0xE3069283))
                    self.assertEqual(crc(b""), 0xA282EAD8)
                    data = bytearray(range(256)) * 20
                    self.assertEqual(crc(memoryview(data)), wire.mask_crc32c(wire.crc32c(data)))
                    data.clear()
                    with self.assertRaises(TypeError):
                        crc(42)

    def test_jcs_parity_adversarial(self):
        """AT-W31A-06."""
        deep = None
        for _ in range(10000):
            deep = [deep]
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                encode = dispatch.impl("jcs_canonicalize")
                parse = dispatch.impl("jcs_parse_strict")
                for number, raw in ((-0.0, b"0"), (1e21, b"1e+21"), (5e-324, b"5e-324"),
                                    (1e-6, b"0.000001"), (1e-7, b"1e-7"), (1e20, b"100000000000000000000")):
                    self.assertEqual(encode(number), raw)
                    self.check_error("E_JCS_FLOAT", encode, number, profile=V0)
                self.assertEqual(parse(b"[1e21,5e-324,-0.0]"), [1e21, 5e-324, 0])
                self.assertIs(type(parse(b"1.0")), int)
                self.assertEqual(encode({"\ue000": 1, "\U00010000": 2}),
                                 '{"\U00010000":2,"\ue000":1}'.encode())
                self.assertEqual(parse(b'"\\u007f"'), "\x7f")
                self.check_error("E_JCS_NONCANONICAL", parse, b'"\\u007f"', profile=V0)
                self.check_error("E_JCS_NONCANONICAL", parse, b'{ "k":0}', profile=V0)
                self.check_error("E_JCS_FLOAT", parse, b"1e3", profile=V0)
                self.check_error("E_JCS_NON_ASCII", encode, {"\u00e9": 1}, profile=V0)
                self.check_error("E_JCS_NONFINITE", encode, float("nan"))
                self.check_error("E_JCS_NONFINITE", parse, b"1e309")
                self.check_error("E_JCS_PROFILE", encode, False, profile="unknown")
                self.check_error("E_JCS_ID_NOT_STRING", encode, {1: "str"})
                self.check_error("E_JCS_SYNTAX", encode, type("Subclass", (int,), {})(1))
                for profile, limit in ((RFC, 64), (V0, 32)):
                    with self.subTest(profile=profile):
                        sample = {"z": (True, None, False), "a": "\x7f"}
                        raw = b'{"a":"\x7f","z":[true,null,false]}'
                        self.assertEqual(encode(sample, profile=profile), raw)
                        self.assertEqual(encode(parse(raw, profile=profile), profile=profile), raw)
                        self.assertEqual(parse(b'"\x7f"', profile=profile), "\x7f")
                        self.assertEqual(parse(b"[" * limit + b"0" + b"]" * limit, profile=profile),
                                         self.nested(limit))
                        for item in (2**53, -(2**53), 10**50):
                            self.check_error("E_JCS_INT_RANGE", encode, item, profile=profile)
                            self.check_error("E_JCS_INT_RANGE", parse, str(item).encode(), profile=profile)
                        for item in ("\ud800", {"\udfff": 1}):
                            self.check_error("E_JCS_LONE_SURROGATE", encode, item, profile=profile)
                        self.check_error("E_JCS_DEPTH", encode, deep, profile=profile)
                        self.check_error("E_JCS_DEPTH", parse, b"[[0]]", max_depth=1, profile=profile)
                        self.check_error("E_JCS_SIZE", parse, b"true", max_bytes=3, profile=profile)
                        for data, reason in (
                            (b'{"a":1,"\\u0061":2}', "DUP_KEY"), (b'"\\ud800"', "LONE_SURROGATE"),
                            (b"\xef\xbb\xbf0", "BOM"), (b"[" * 10000 + b"0" + b"]" * 10000, "DEPTH"),
                            (b"Infinity", "NONFINITE"), (b"NaN", "NONFINITE"), (b"\xff", "SYNTAX"),
                        ):
                            self.check_error("E_JCS_" + reason, parse, data, profile=profile)
                data = b'["' + b"x" * 8192 + b'"]'
                self.assertEqual(encode(parse(data)), data)

    @staticmethod
    def nested(count):
        value = 0
        for _ in range(count):
            value = [value]
        return value

    def test_ed25519_strict_parity(self):
        """AT-W31A-07. Known answers and wire-policy refusals for both point fields."""
        order, prime, y8 = signing._L, signing._P, signing._Y8
        scalar = int.from_bytes(SIG[32:], "little")
        available = signing.backend_available()
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                verify = dispatch.impl("ed25519_verify_strict")
                if available or (mode == "1" and shadow == "0"):
                    for key, msg, sig in ((KEY, b"", SIG), (SECOND_KEY, b"\x72", SECOND_SIG)):
                        self.assertIs(verify(key, msg, sig), True)
                        self.assertIs(verify(key, msg + b"x", sig), False)
                        if available:
                            self.assertIs(verify(key, msg, sig), signing.verify(key.hex(), sig.hex(), msg))
                    off_curve = (2).to_bytes(32, "little")
                    for key, sig in ((off_curve, SIG), (KEY, off_curve + SIG[32:])):
                        self.assertIs(verify(key, b"", sig), False)
                        if available:
                            self.assertFalse(signing.verify(key.hex(), sig.hex(), b""))
                elif mode == "0":
                    with self.assertRaises(Refused):
                        verify(KEY, b"", SIG)
                for n in (order, scalar + order, 2**256 - 1):
                    bad = SIG[:32] + n.to_bytes(32, "little")
                    self.check_error("E_SIG_S_NONCANONICAL", verify, KEY, b"", bad)
                    if available:
                        self.assertFalse(signing.verify(KEY.hex(), bad.hex(), b""))
                for y in (1, prime - 1, 0, y8, prime - y8, prime, prime + 1):
                    for sign in (0, 1):
                        point = (y | (sign << 255)).to_bytes(32, "little")
                        for key, sig in ((point, SIG), (KEY, point + SIG[32:])):
                            self.check_error("E_SIG_SMALL_ORDER", verify, key, b"", sig)
                            self.assertFalse(signing._strict_ok(key, sig))
                            if available:
                                self.assertFalse(signing.verify(key.hex(), sig.hex(), b""))
                for key, sig in ((KEY[:-1], SIG), (KEY + b"z", SIG), (KEY, SIG[:-1]), (KEY, SIG + b"z")):
                    self.check_error("E_SIG_LEN", verify, key, b"", sig)
                with self.assertRaises(TypeError):
                    verify(KEY, "text", SIG)
                ml = dispatch.impl("mldsa65_verify")
                args = bytes(1952), b"", bytes(3309)
                self.check_error("E_SIG_CTX_LEN", ml, *args, ctx=bytes(256))
                self.check_error("E_SIG_LEN", ml, KEY, b"", SIG)
                try:
                    oracle = signing.mldsa65_verifier()
                except Refused:
                    if mode == "0":
                        with self.assertRaises(Refused):
                            ml(*args)
                    else:
                        self.assertIs(ml(*args), False)
                else:
                    self.assertIs(oracle(args[0], args[2], args[1]), False)
                    self.assertIs(ml(*args), False)
                if mode == "1":
                    self.assertIs(ml(*args, ctx=b"domain"), False)

    def test_lz4_bomb_bounded(self):
        """AT-W31A-08."""
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                compress = dispatch.impl("lz4_compress_bounded")
                decompress = dispatch.impl("lz4_decompress_bounded")
                for raw in (b"", b"1234", bytes(range(256)) * 40, b"a" * FRAME):
                    block = compress(raw, max_out=FRAME)
                    self.assertEqual(decompress(block, expected_len=len(raw)), raw)
                self.check_error("E_LZ4_BOUND", decompress, b"\0", expected_len=10, max_out=9)
                self.check_error("E_LZ4_BOUND", decompress, b"\0", expected_len=1, max_out=FRAME + 1)
                self.check_error("E_LZ4_RATIO", decompress, b"\0", expected_len=272)
                self.check_error("E_LZ4_LEN", decompress, b"\0", expected_len=271)
                self.check_error("E_LZ4_LEN", decompress, b"\x10x", expected_len=2)
                self.check_error("E_LZ4_BOUND", compress, b"abcd", max_out=4)
                self.check_error("E_LZ4_BOUND", compress, b"abc", max_out=FRAME + 1)


@unittest.skipUnless(HAS_NATIVE or REQUIRE_NATIVE, "compiled extension absent")
class LiveNative(ContractCase):
    def setUp(self):
        self.assertTrue(HAS_NATIVE, "E_NATIVE_REQUIRED")
        mode = patch.dict(os.environ, RECURSION_NATIVE="1")
        mode.start()
        self.addCleanup(mode.stop)
        self.native = _native.probe()
        self.assertIsNotNone(self.native)
        self.assertTrue(dispatch.native_available())
        self.attach = dispatch.impl("spsc_ring")

    def test_resize_during_native_read(self):
        """AT-W31A-03. Both the open handle and a surviving lease pin the mapping."""
        buf = initialized()
        ring = self.attach(buf, "both")
        with self.assertRaises(BufferError):
            buf.append(0)
        ring.try_push(2, bytearray(b"abc"))
        lease = ring.pop_lease()
        with self.assertRaises(BufferError):
            buf.clear()
        self.check_error("E_RING_PIN_LEAK", ring.close)
        with memoryview(lease) as exported:
            self.assertTrue(exported.readonly)
            self.assertEqual((exported.format, exported.ndim, exported.itemsize), ("B", 1, 1))
            self.assertEqual(exported.tobytes(), b"abc")
            with self.assertRaises(TypeError):
                exported[0] = 42
            with self.assertRaises(BufferError):
                lease.release()
        lease.release()
        lease.release()
        with self.assertRaises(BufferError):
            memoryview(lease)
        with self.assertRaises(BufferError):
            buf.clear()
        ring.close()
        ring.close()
        with self.assertRaises(BufferError):
            memoryview(lease)
        buf.append(0)
        buf.clear()

        buf = initialized()
        ring = self.attach(buf, "both")
        ring.try_push(1, b"live")
        lease = ring.pop_lease()
        del ring
        gc.collect()
        with self.assertRaises(BufferError):
            buf.append(0)
        with lease, memoryview(lease) as view:
            self.assertEqual(bytes(view), b"live")
        del lease
        gc.collect()
        buf.clear()

    def test_spsc_ring_cross_interleave(self):
        with switches("0"):
            golden = wire.golden_v2_vector()
            buf = bytearray(SIZE)
            source = wire.ShmRing.create(buf, ring_id=7, role="producer")
        self.assertIsNone(source._native)
        sink = self.attach(buf, "consumer")
        self.assertIsNone(sink.try_pop())
        for i in range(4):
            self.assertEqual(source.push(1, bytes([i])), i)
        self.assertEqual(sink.try_pop(), (0, 1, b"\0"))
        first = sink.pop_lease()
        self.assertEqual((first.seq, first.epoch, first.kind), (1, 1, 1))
        self.assertEqual(sink.try_pop(), (2, 1, b"\2"))
        last = sink.pop_lease()
        with memoryview(last) as data:
            self.assertEqual(data.tobytes(), b"\3")
        self.assertEqual(sink.pins(), (2, 0))
        self.assertEqual(sink.advance_epoch(), 2)
        self.assertEqual(sink.pins(), (0, 2))
        self.check_error("E_RING_STALE_EPOCH", sink.advance_epoch)
        self.assertEqual(source.advance_prod_epoch(), 2)
        self.assertEqual(sink.epoch(), 2)
        with self.assertRaises(wire.ShmRingError):
            source.retire(1)
        last.release()
        self.assertEqual((source.cons_seq, source.tail), (1, 64))
        first.release()
        self.assertEqual((source.cons_seq, source.tail, sink.pins()), (4, 256, (0, 0)))
        self.assertEqual(source.retire(1), 1)
        sink.close()
        source.close()

        # Exercise the existing Python adapter's own native lease and release
        # path as well as the independent producer and consumer handles.
        wrapped = wire.ShmRing.create(bytearray(SIZE), ring_id=9)
        self.assertIs(wrapped.mode, wire.ExecutionMode.NATIVE)
        wrapped.push(2, b"adapter")
        with wrapped.pop_lease() as held:
            self.assertEqual(bytes(held.data), b"adapter")
            wrapped.check_pin_conservation()
        wrapped.check_pin_conservation()
        self.assertEqual((wrapped.head, wrapped.pins_live), (wrapped.tail, 0))
        wrapped.close()

        buf = initialized()
        writer = self.attach(buf, "producer")
        self.assertEqual(writer.try_push(2, b"csl"), 0)
        self.assertEqual(buf[:len(golden)], golden)
        writer.close()

        for key in (None, self.native.blake3_hash(b"session", derive_context=wire.MAC_CONTEXT)):
            buf = initialized(key)
            for off in (64, 128):
                struct.pack_into("<Q", buf, off, wire.MIN_DATA_LEN - 64)
            with switches("0"):
                # Keep all Python cursor, padding and integrity logic in use.
                # For keyed hashes only, supply the installed primitive.
                with patch.object(wire, "_blake", side_effect=self.native.blake3_hash):
                    reader = wire.ShmRing.attach(buf, role="consumer", mac_key=key)
                    self.assertIsNone(reader._native)
                    writer = self.attach(buf, "producer", key)
                    self.assertEqual(writer.try_push(2, b"m" * 100), 1)
                    self.assertEqual(struct.unpack_from("<H", buf, SIZE - 60)[0], wire.KIND_PAD)
                    self.assertEqual(reader.pop(), wire.RingRecord(b"m" * 100, 1, 1, 2))
                    self.assertEqual(reader.cons_seq, 2)
                    self.assertEqual(reader.tail, reader.head)
                    self.assertFalse(writer.retire(1))
                    self.assertEqual(writer.advance_epoch(), 2)
                    reader.advance_cons_epoch()
                    self.assertTrue(writer.retire(1))
                    self.assertFalse(writer.retire(0))
                    reader.close()
                    writer.close()

    def test_ring_admission_and_integrity(self):
        for pos in (0, 8, 12, 16, 20, 24, 32, 56, 60, 96, 160, 216, 255):
            buf = initialized()
            buf[pos] ^= 1
            with self.subTest(offset=pos), self.assertRaises(self.native.NativeContractError):
                self.attach(buf, "both")
            buf.append(0)
        buf = initialized()
        self.check_error("E_RING_MAC_UNAVAILABLE", self.attach, buf, "both", bytes(32))
        ring = self.attach(buf, "both")
        self.check_error("E_RING_BAD_KIND", ring.try_push, 0, b"")
        self.check_error("E_ALLOC_BOUND", ring.try_push, 1, bytes(FRAME + 1))
        for i in range(3):
            self.assertEqual(ring.try_push(1, bytes(FRAME)), i)
        self.assertIsNone(ring.try_push(2, bytes(FRAME)))
        buf[wire.DATA_OFF + 32] ^= 1
        self.check_error("E_RING_CRC", ring.try_pop)
        self.assertEqual(struct.unpack_from("<Q", buf, 128)[0], 0)
        ring.close()

        key = bytes(32)
        buf = initialized(key)
        writer = self.attach(buf, "producer", key)
        reader = self.attach(buf, "consumer", key)
        writer.advance_epoch()
        writer.try_push(1, b"tagged")
        self.check_error("E_LEASE_STALE_EPOCH", reader.pop_lease)
        reader.advance_epoch()
        with reader.pop_lease() as item:
            self.assertEqual(bytes(item), b"tagged")
            self.assertEqual(reader.pins(), (1, 0))
        self.assertEqual(reader.pins(), (0, 0))
        writer.try_push(1, b"x")
        start = wire.DATA_OFF + 128
        buf[start + 33] ^= 1
        # Recompute CRC so only the keyed authenticator can refuse the change.
        seal = buf[start:start + 24] + buf[start + 32:start + 65]
        struct.pack_into("<I", buf, start + 24, wire.mask_crc32c(wire.crc32c(seal)))
        self.check_error("E_RING_FRAME_CORRUPT", reader.try_pop)
        reader.close()
        writer.close()

    def test_tsan_16_thread_storm(self):
        """AT-W31A-04. All workers share the same two handles and immutable inputs."""
        buf = initialized()
        producer = self.attach(buf, "producer")
        consumer = self.attach(buf, "consumer")
        start = threading.Barrier(16, timeout=30)
        obj = {"s": "x" * 5000, "a": (True, 1.5)}
        raw = self.native.jcs_canonicalize(obj)
        digest = self.native.blake3_hash(raw)
        masked = wire.mask_crc32c(wire.crc32c(raw))

        def hammer(worker):
            seen = []
            start.wait()
            for step in range(24):
                self.assertEqual(self.native.jcs_canonicalize(obj), raw)
                self.assertEqual(self.native.jcs_parse_strict(raw)["a"], [True, 1.5])
                self.assertTrue(self.native.ed25519_verify_strict(KEY, b"", SIG))
                self.assertEqual(self.native.blake3_hash(raw), digest)
                self.assertEqual(self.native.crc32c_masked(raw), masked)
                block = self.native.lz4_compress_bounded(raw, max_out=8192)
                self.assertEqual(self.native.lz4_decompress_bounded(block, expected_len=len(raw)), raw)
                self.assertIsNotNone(producer.try_push(2, raw))
                if (worker + step) % 2:
                    item = consumer.try_pop()
                    self.assertIsNotNone(item)
                    seq, kind, payload = item
                else:
                    with consumer.pop_lease() as item, memoryview(item) as view:
                        seq, kind, payload = item.seq, item.kind, view.tobytes()
                self.assertEqual((kind, payload), (2, raw))
                seen.append(seq)
            return seen

        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(hammer, range(16)))
        self.assertEqual(sorted(seq for group in results for seq in group), list(range(16 * 24)))
        self.assertIsNone(consumer.try_pop())
        self.assertEqual(consumer.pins(), (0, 0))
        self.assertEqual(struct.unpack_from("<Q", buf, 64), struct.unpack_from("<Q", buf, 128))
        consumer.close()
        producer.close()

    def test_5_step_refcount_convergence(self):
        encode = self.native.cbor_canonicalize
        self.assertEqual(encode({"aa": 24, "b": 23}), bytes.fromhex("a26162176261611818"))
        self.assertEqual(encode([-1, -25, 256, None, False]), bytes.fromhex("85203818190100f6f4"))
        self.check_error("E_CBOR_FLOAT", encode, [0.0])
        sentinels = tuple(bytearray([i]) * 32 for i in range(16))
        ring = self.attach(initialized(), "both")

        def worker(index, barrier):
            barrier.wait()
            for i in (index, index + 8):
                sentinel = sentinels[i]
                for _ in range(32):
                    self.native.blake3_hash(sentinel)
                    self.native.crc32c_masked(sentinel)
                    ring.try_push(1, sentinel)
                    with ring.pop_lease() as lease, memoryview(lease) as view:
                        self.assertEqual(len(view), 32)
                        self.native.crc32c_masked(view)

        def step(pool):
            barrier = threading.Barrier(8, timeout=30)
            futures = [pool.submit(worker, i, barrier) for i in range(8)]
            for future in futures:
                future.result()
            for _ in range(3):
                gc.collect()
            return tuple(map(sys.getrefcount, sentinels)), tracemalloc.get_traced_memory()[0]

        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
            self.addCleanup(tracemalloc.stop)
        with ThreadPoolExecutor(max_workers=8) as pool:
            initial, baseline = step(pool)
            for _ in range(5):
                final, used = step(pool)
        self.assertEqual(final, initial, "E_NATIVE_REFLEAK sentinel refcounts")
        self.assertLessEqual(used - baseline, 64 * 1024, "E_NATIVE_REFLEAK traced bytes")
        self.assertEqual(ring.pins(), (0, 0))
        ring.close()

    def test_blake3_known_answer(self):
        hash_bytes = self.native.blake3_hash
        self.assertEqual(hash_bytes(b"").hex(), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        self.assertEqual(len(hash_bytes(b"abc", key=bytes(32), out_len=97)), 97)
        self.check_error("E_HASH_KEY_LEN", hash_bytes, b"", key=b"x")
        self.check_error("E_HASH_ARGS", hash_bytes, b"", key=bytes(32), derive_context="ctx")
        self.check_error("E_HASH_OUT_LEN", hash_bytes, b"", out_len=0)

    @unittest.skipUnless(hasattr(os, "fork"), "Unix fork guard")
    def test_child_poison(self):
        script = """
import os, sys
import csl_recursion_native as ext
child = os.fork()
if child == 0:
    try:
        ext.crc32c_masked(b"child")
    except RuntimeError as exc:
        os._exit(0 if "E_NATIVE_FORK_POISONED" in str(exc) else 2)
    os._exit(1)
assert os.waitpid(child, 0)[1] == 0
assert ext.crc32c_masked(b"") == 0xA282EAD8
"""
        subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", script], timeout=30, check=True)


if __name__ == "__main__":
    unittest.main()
