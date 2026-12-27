"""Hardening parity tests for native ring and crypto/JCS invariants.

Runs cleanly both with and without the compiled csl_recursion_native wheel on
Python 3.13 and free-threaded Python 3.14t (-X gil=0).
"""

import importlib.util
import os
import struct
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

from recursion_core import _native
from recursion_core.plugin_host import shm_ring as wire
from recursion_core.plugin_security import _native_dispatch as dispatch, signing

HAS_NATIVE = importlib.util.find_spec("csl_recursion_native") is not None
REQUIRE_NATIVE = os.environ.get("RECURSION_REQUIRE_NATIVE") == "1"
RFC, V0 = "rfc8785/v1", "csl-cj/v0"
MODES = (("0", "0"), ("1", "0"), ("1", "1")) if HAS_NATIVE else (("0", "0"),)
SIZE = wire.DATA_OFF + wire.MIN_DATA_LEN
KEY, SIG = signing._KAT_KEY, signing._KAT_SIG


def switches(mode, shadow="0"):
    return patch.dict(os.environ, RECURSION_NATIVE=mode, RECURSION_NATIVE_SHADOW=shadow)


def fresh_ring_buf(key=None):
    buf = bytearray(SIZE)
    with switches("0" if key is None else "1"):
        wire.ShmRing.create(buf, ring_id=0x0102030405060708, mac_key=key).close()
    return buf


class CryptoAndJcsHardening(unittest.TestCase):
    def check_code(self, expected, fn, *args, **kwargs):
        errors = (dispatch.NativeDispatchError,)
        if HAS_NATIVE:
            import csl_recursion_native as native
            errors += (native.NativeContractError,)
        with self.assertRaises(errors) as caught:
            fn(*args, **kwargs)
        self.assertEqual(getattr(caught.exception, "code", None), expected)

    def test_jcs_swar_escaping_utf16_and_int_edges(self):
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                encode = dispatch.impl("jcs_canonicalize")
                parse = dispatch.impl("jcs_parse_strict")
                for n in (0, -1, 1, 10, -100, (1 << 53) - 1, -((1 << 53) - 1)):
                    raw = str(n).encode("ascii")
                    self.assertEqual(encode(n, profile=RFC), raw)
                    self.assertEqual(encode(n, profile=V0), raw)
                    self.assertEqual(parse(raw, profile=RFC), n)
                    self.assertEqual(parse(raw, profile=V0), n)
                for prefix in (0, 7, 8, 9, 15, 16):
                    text = ("a" * prefix) + "\x00\x08\x09\x0a\x0c\x0d\"\\\x1f\x7fend"
                    encoded = encode(text, profile=V0)
                    self.assertEqual(parse(encoded, profile=V0), text)
                    self.assertEqual(parse(encoded, profile=RFC), text)
                obj = {"\ue000": 1, "\U0001f600": 2, "\u007f": 3, "a": 4, "": 5}
                canon = encode(obj, profile=RFC)
                self.assertEqual(
                    canon,
                    b'{"":5,"a":4,"\x7f":3,"\xf0\x9f\x98\x80":2,"\xee\x80\x80":1}',
                )
                self.assertEqual(parse(canon, profile=RFC), obj)
                self.check_code("E_JCS_DUP_KEY", parse, br'{"\ud800":0,"":1,"":2}')
                self.check_code("E_JCS_LONE_SURROGATE", parse, br'{"\ud800":1,"":0,"\ufffd":0}')

    def test_ed25519_policy_and_crc32c_boundaries(self):
        order, prime, y8 = signing._L, signing._P, signing._Y8
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                verify = dispatch.impl("ed25519_verify_strict")
                for y in (0, 1, prime - 1, y8, prime - y8, prime, prime + 1):
                    enc = y.to_bytes(32, "little")
                    self.check_code("E_SIG_SMALL_ORDER", verify, enc, b"", SIG)
                    self.check_code("E_SIG_SMALL_ORDER", verify, KEY, b"", enc + SIG[32:])
                bad_s = SIG[:32] + order.to_bytes(32, "little")
                self.check_code("E_SIG_S_NONCANONICAL", verify, KEY, b"", bad_s)
                crc = dispatch.impl("crc32c_masked")
                for n in (0, 1, 63, 64, 984, 985, 1024, 1025, 4097):
                    data = bytes(i % 251 for i in range(n))
                    self.assertEqual(crc(data), wire.mask_crc32c(wire.crc32c(data)))

    def test_ed25519_verify_accepts_kat_and_rejects_tampered(self):
        py_ok = signing.backend_available()
        if not (HAS_NATIVE or py_ok):
            self.skipTest("no Ed25519 verifier backend available")
        modes = (("0", "0"),) if py_ok else ()
        if HAS_NATIVE:
            modes += (("1", "0"), ("1", "1"))
        self.assertTrue(modes)
        for mode, shadow in modes:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                verify = dispatch.impl("ed25519_verify_strict")
                self.assertTrue(verify(KEY, b"", SIG))
                self.assertFalse(verify(KEY, b"tampered", SIG))

    def test_pure_ring_retired_epoch_refusal(self):
        with switches("0"):
            ring = wire.ShmRing.create(bytearray(SIZE))
            self.addCleanup(ring.close)
            ring.advance_cons_epoch()
            ring.retire(1)
            with self.assertRaises(wire.ShmRingError) as caught:
                ring.push(wire.KIND_CONTROL, b"retired")
            self.assertEqual(caught.exception.code, "E_RING_STALE_EPOCH")
            self.assertEqual(ring.head, 0)


@unittest.skipUnless(HAS_NATIVE or REQUIRE_NATIVE, "compiled csl_recursion_native extension absent")
class LiveNativeHardening(unittest.TestCase):
    def setUp(self):
        self.assertTrue(HAS_NATIVE, "E_NATIVE_REQUIRED")
        self.enterContext(switches("1"))
        self.native = _native.probe()
        self.assertIsNotNone(self.native)
        self.attach = self.native.NativeSpscRing.attach

    def test_blake3_chunk_and_xof_boundaries(self):
        b3 = self.native.blake3_hash
        for n in (0, 1, 63, 64, 984, 985, 1024, 1025, 4097):
            data = bytes(i % 251 for i in range(n))
            self.assertEqual(b3(data), dispatch._blake3_256(data))
            self.assertEqual(len(b3(data, out_len=64)), 64)

    def check_ring_code(self, expected, fn, *args):
        with self.assertRaises(wire.ShmRingError) as caught:
            fn(*args)
        self.assertEqual(caught.exception.code, expected)

    def test_direct_native_retired_epoch_and_run_states(self):
        buf = fresh_ring_buf()
        ring = self.attach(buf, "both")
        self.addCleanup(ring.close)
        self.assertEqual(ring.advance_cons_epoch(), 2)
        self.assertTrue(ring.retire(1))
        self.check_ring_code("E_RING_STALE_EPOCH", ring.try_push, 1, b"stale")
        self.assertEqual(struct.unpack_from("<QQ", buf, 64), (0, 0))
        self.assertEqual(ring.advance_prod_epoch(), 2)
        self.assertEqual(ring.try_push(1, b"ok"), 0)
        struct.pack_into("<Q", buf, 208, wire.STATE_DRAIN)
        self.check_ring_code("E_RING_FRAME_CORRUPT", ring.try_push, 1, b"drain")
        self.check_ring_code("E_RING_FRAME_CORRUPT", ring.advance_prod_epoch)
        self.check_ring_code("E_RING_FRAME_CORRUPT", ring.retire, 1)
        self.assertEqual(ring.try_pop(), (0, 2, 1, b"ok"))
        self.assertEqual(ring.advance_cons_epoch(), 3)
        struct.pack_into("<Q", buf, 208, wire.STATE_DEAD)
        self.check_ring_code("E_RING_DEAD", ring.advance_cons_epoch)
        self.check_ring_code("E_RING_FRAME_CORRUPT", ring.retire, 2)

    def test_invalid_head_precedes_header_decode(self):
        for bad_head in (0, wire.MIN_DATA_LEN + 128, wire.MAX_CURSOR + 64, 65):
            with self.subTest(bad_head=bad_head):
                buf = fresh_ring_buf()
                ring = self.attach(buf, "consumer")
                self.addCleanup(ring.close)
                struct.pack_into("<Q", buf, 128, 64)
                struct.pack_into("<Q", buf, 64, bad_head)
                struct.pack_into("<I", buf, wire.DATA_OFF + 64, 0xFFFFFFFF)
                self.check_ring_code("E_RING_FRAME_CORRUPT", ring.try_pop)
                self.assertEqual(struct.unpack_from("<Q", buf, 208)[0], wire.STATE_DEAD)

    def test_commit_revalidates_head_and_epoch_across_seal_callback(self):
        for pop_name in ("try_pop", "pop_lease"):
            for bad_head in (0, 64, wire.MIN_DATA_LEN + 64, wire.MAX_CURSOR + 64):
                with self.subTest(pop=pop_name, bad_head=bad_head):
                    buf = fresh_ring_buf()
                    ring = self.attach(buf, "both")
                    self.addCleanup(ring.close)
                    self.assertEqual(ring.try_push(1, bytes(33)), 0)
                    self.assertEqual(struct.unpack_from("<Q", buf, 64)[0], 128)

                    def tamper_head():
                        struct.pack_into("<Q", buf, 64, bad_head)
                        return True

                    self.check_ring_code("E_RING_FRAME_CORRUPT", getattr(ring, pop_name), tamper_head)
                    self.assertEqual(struct.unpack_from("<Q", buf, 64)[0], bad_head)
                    self.assertEqual(struct.unpack_from("<Q", buf, 208)[0], wire.STATE_DEAD)
                    self.assertEqual(ring.pins(), (0, 0))
                    self.assertEqual(struct.unpack_from("<QQ", buf, 128), (0, 0))

            with self.subTest(pop=pop_name, retired_epoch=1):
                buf = fresh_ring_buf()
                ring = self.attach(buf, "both")
                self.addCleanup(ring.close)
                self.assertEqual(ring.try_push(1, b"epoch"), 0)

                def retire_epoch():
                    self.assertEqual(ring.advance_cons_epoch(), 2)
                    self.assertTrue(ring.retire(1))
                    return True

                self.check_ring_code("E_RING_STALE_EPOCH", getattr(ring, pop_name), retire_epoch)
                self.assertEqual(struct.unpack_from("<Q", buf, 192)[0], 1)
                self.assertEqual(struct.unpack_from("<Q", buf, 208)[0], wire.STATE_RUN)
                self.assertEqual(ring.pins(), (0, 0))
                self.assertEqual(struct.unpack_from("<QQ", buf, 128), (0, 0))

    def test_detached_zero_copy_and_concurrent_lease_release(self):
        for tagged in (False, True):
            key = bytes([9]) * 32 if tagged else None
            buf = fresh_ring_buf(key)
            ring = self.attach(buf, "both", key)
            self.addCleanup(ring.close)
            body = bytes(i % 251 for i in range(8193))
            mutable = bytearray(body)
            self.assertEqual(ring.try_push(1, body), 0)
            self.assertEqual(ring.try_push(2, mutable), 1)
            mutable[0] ^= 0xFF
            self.assertEqual(ring.try_pop(), (0, 1, 1, body))
            self.assertEqual(ring.try_pop(), (1, 1, 2, body))

        buf = fresh_ring_buf()
        ring = self.attach(buf, "both")
        self.addCleanup(ring.close)
        for round_idx in range(32):
            payload = f"lease-{round_idx}".encode("ascii")
            self.assertEqual(ring.try_push(1, payload), round_idx)
            lease = ring.pop_lease()
            gate = threading.Barrier(8, timeout=15)

            def racer(tid):
                gate.wait()
                if tid % 2 == 0:
                    try:
                        with memoryview(lease) as view:
                            self.assertEqual(view.tobytes(), payload)
                    except BufferError:
                        pass
                else:
                    try:
                        lease.release()
                    except BufferError:
                        pass

            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(racer, range(8)))
            lease.release()
            lease.release()
            with self.assertRaises(BufferError):
                memoryview(lease)
        self.assertEqual(ring.pins(), (0, 0))
        self.assertEqual(struct.unpack_from("<Q", buf, 64), struct.unpack_from("<Q", buf, 128))

    def test_cbor_length_first_width_boundaries(self):
        encode = self.native.cbor_canonicalize
        self.assertEqual(encode({}), b"\xa0")
        self.assertEqual(encode({"": None}), b"\xa1\x60\xf6")
        keys = ["x" * n for n in (256, 255, 24, 23, 0)] + ["aa", "z", "\u00e9", "\U00010000"]
        encoded = encode({k: idx for idx, k in enumerate(keys)})
        self.assertEqual(encoded[0], 0xA0 | len(keys))
        ordered = sorted(keys, key=lambda s: (len(s.encode("utf-8")), s.encode("utf-8")))
        cursor = 1
        for k in ordered:
            raw = k.encode("utf-8")
            n = len(raw)
            if n <= 23:
                hdr = bytes([0x60 | n])
            elif n <= 255:
                hdr = bytes([0x78, n])
            else:
                hdr = bytes([0x79, n >> 8, n & 0xFF])
            self.assertEqual(encoded[cursor:cursor + len(hdr) + n], hdr + raw)
            cursor += len(hdr) + n + 1
        self.assertEqual(cursor, len(encoded))


if __name__ == "__main__":
    unittest.main()
