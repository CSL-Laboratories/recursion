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
from unittest.mock import Mock, patch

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
    def setUp(self):
        if HAS_NATIVE:
            import csl_recursion_native as native
            self.native = native

    def check_error(self, expected, fn, *args, **kwargs):
        errors = (dispatch.NativeDispatchError,)
        if HAS_NATIVE:
            errors += (self.native.NativeContractError,)
        with self.assertRaises(errors) as caught:
            fn(*args, **kwargs)
        self.assertEqual(getattr(caught.exception, "code", None), expected, repr(caught.exception))
        self.assertTrue(str(caught.exception).startswith(expected))

    def check_ring_error(self, expected, fn, *args, **kwargs):
        with self.assertRaises(wire.ShmRingError) as caught:
            fn(*args, **kwargs)
        exc = caught.exception
        self.assertEqual(exc.code, expected)
        self.assertTrue(exc.detail)
        self.assertTrue(str(exc).startswith(expected))
        return exc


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
            self.check_error("E_NATIVE_REQUIRED", dispatch.impl, "spsc_ring")
            self.check_error("E_NATIVE_UNKNOWN_OP", dispatch.impl, "other")

    def test_fork_dispatch(self):
        def poisoned(*args, **kwargs):
            raise AssertionError("ring reselected a disabled backend")

        buf = initialized()
        fake = SimpleNamespace(is_fork_poisoned=lambda: True, crc32c_masked=poisoned,
                               blake3_hash=poisoned, NativeSpscRing=SimpleNamespace(attach=poisoned))
        with patch.object(_native, "probe", return_value=fake):
            with switches("auto", "1"):
                self.assertIs(dispatch.native_available(), False)
                self.assertEqual(dispatch.impl("crc32c_masked")(b""), 0xA282EAD8)
                for latched in (False, True):
                    with patch.object(dispatch, "_GIL_REENABLED", latched):
                        ring = dispatch.impl("spsc_ring")(buf, "both")
                        self.assertIsInstance(ring, wire.ShmRing)
                        self.assertIsNone(ring._native)
                        self.assertIsNone(ring._native_crc)
                        ring.push(2, b"pure")
                        self.assertEqual(ring.pop().data, b"pure")
                        ring.close()
                self.assertIs(wire._native.probe(), fake)
                buf[16] |= 1
                struct.pack_into("<I", buf, 56, wire.mask_crc32c(wire.crc32c(buf[:56])))
                with patch.dict(sys.modules, {"blake3": None}):
                    self.check_ring_error("E_RING_MAC_UNAVAILABLE", dispatch.impl("spsc_ring"), buf, "both", bytes(32))
            with switches("1", "1"):
                self.assertIs(dispatch.native_available(), False)
                for name in ("crc32c_masked", "spsc_ring"):
                    self.check_error("E_NATIVE_FORK_POISONED", dispatch.impl, name)

    def test_shadow_oracles(self):
        def refuse(data, **kwargs):
            raise dispatch.NativeDispatchError("E_LZ4_BOUND")

        fake = SimpleNamespace(ed25519_verify_strict=lambda *args: True,
                               lz4_compress_bounded=lambda data, **kwargs: b"\x10y",
                               lz4_decompress_bounded=lambda data, **kwargs: b"y")
        with switches("1", "1"), patch.object(_native, "probe", return_value=fake):
            with patch.object(signing, "backend_available", return_value=False):
                self.assertIs(dispatch.impl("ed25519_verify_strict")(KEY, b"", SIG), True)
            self.check_error("E_NATIVE_DIVERGENCE", dispatch.impl("lz4_decompress_bounded"),
                             b"\x10x", expected_len=1)
            self.check_error("E_NATIVE_DIVERGENCE", dispatch.impl("lz4_compress_bounded"), b"x", max_out=8)
            fake.lz4_compress_bounded = refuse
            compress = dispatch.impl("lz4_compress_bounded")
            self.assertEqual(dispatch._compress(b"x", max_out=2), b"\x10x")
            self.check_error("E_LZ4_BOUND", compress, b"x", max_out=2)
            self.check_error("E_LZ4_BOUND", compress, data=b"x", max_out=1)
            for data, cap in ((b"x", 0), (b"x", -1), (b"x", FRAME + 1), (bytes(FRAME + 1), FRAME)):
                with patch.object(dispatch, "_outcome", wraps=dispatch._outcome) as outcomes:
                    self.check_error("E_LZ4_BOUND", compress, data, max_out=cap)
                    self.assertIs(outcomes.call_args.args[0], dispatch._compress)
            fake.lz4_compress_bounded = lambda data, **kwargs: b"\x10x"
            self.assertEqual(dispatch.impl("lz4_compress_bounded")(data=b"x", max_out=8), b"\x10x")
            self.check_error("E_NATIVE_DIVERGENCE", dispatch.impl("lz4_compress_bounded"), b"x", max_out=0)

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
            self.check_error("E_NATIVE_DIVERGENCE", parse, b"[" * 65 + b"0" + b"]" * 65)
            with patch.object(dispatch.json, "loads", side_effect=RecursionError):
                with self.assertRaises(dispatch._OracleDepthError) as caught:
                    dispatch._parse(b"[" * 20000)
                self.assertEqual(caught.exception.code, "E_JCS_DEPTH")
                self.check_error("E_JCS_DUP_KEY", parse, b"[" * 20000)
                fake.jcs_parse_strict = lambda data: 7
                self.assertEqual(dispatch.impl("jcs_parse_strict")(b"7"), 7)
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

    def test_jcs_fault_order(self):
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                parse = dispatch.impl("jcs_parse_strict")
                encode = dispatch.impl("jcs_canonicalize")
                for raw, error in (
                    (b"[99999999999999999999.]", "INT_RANGE"),
                    (b"[99999999999999999999e]", "INT_RANGE"),
                    (b"9007199254740992e", "INT_RANGE"),
                    (b"-99999999999999999999.", "INT_RANGE"),
                    (b"9007199254740992E-", "INT_RANGE"),
                    (b"[1.]", "SYNTAX"), (b"[1e]", "SYNTAX"),
                    (b'[99999999999999999999,"\xff"]', "SYNTAX"),
                    (br'{"a":0,"\u0061":1e999}', "NONFINITE"),
                    (br'{"a":0,"\u0061":}', "SYNTAX"),
                    (br'{"a":0,"a":1,"b":1e999}', "NONFINITE"),
                    (br'["\ud800",1e999]', "NONFINITE"),
                    (br'["\ud800",{"x":1,"x":2}]', "DUP_KEY"),
                    (br'{"\ud800":0,"\ud800":1}', "DUP_KEY"),
                    (br'{"\ud800":0,"\ud801":1}', "LONE_SURROGATE"),
                    (br'["\ud800\q"]', "SYNTAX"),
                    (b"[" * 65, "SYNTAX"),
                    (b"[" * 65 + b"0" + b"]" * 65 + b"!", "SYNTAX"),
                    (b"[" * 65 + b"1e999" + b"]" * 65, "NONFINITE"),
                    (b"[" * 65 + b'{"k":0,"k":1}' + b"]" * 65, "DUP_KEY"),
                    (b"[" * 10000 + b"0" + b"]" * 10000, "DEPTH"),
                ):
                    with self.subTest(error=error, size=len(raw)):
                        self.check_error("E_JCS_" + error, parse, raw)
                for raw in (b"[1.5e]", b"[1.5e+]"):
                    self.check_error("E_JCS_FLOAT", parse, raw, profile=V0)
                for raw, error in ((b"[" * 20000, "E_JCS_SYNTAX"), (b"[" * 20000 + b"1e999", "E_JCS_NONFINITE")):
                    if mode == "0":
                        # CPython may finish the scan on a sufficiently large stack.
                        with self.assertRaises(dispatch.NativeDispatchError) as caught:
                            parse(raw)
                        if isinstance(caught.exception, dispatch._OracleDepthError):
                            error = "E_JCS_DEPTH"
                        self.assertEqual(caught.exception.code, error)
                    else:
                        self.check_error(error, parse, raw)
                self.assertEqual(parse(b"1.5E+1"), 15)
                self.check_error("E_JCS_FLOAT", parse, br'["\u0080",1e999]', profile=V0)
                self.check_error("E_JCS_NON_ASCII", parse, br'["\u0080","\ud800"]', profile=V0)
                self.check_error("E_JCS_LONE_SURROGATE", parse, br'"\u0080\ud800"', profile=V0)
                self.check_error("E_JCS_DEPTH", parse, b"0", max_depth=-1)
                self.check_error("E_JCS_SYNTAX", parse, b"[", max_depth=-1)
                self.check_error("E_JCS_DEPTH", parse, b" 0", max_depth=-1, profile=V0)
                self.check_error("E_JCS_NONFINITE", parse, b"1e999", max_depth=-1)
                self.check_error("E_JCS_BOM", parse, b"\xef\xbb\xbf0", max_depth=-1)
                self.check_error("E_JCS_SIZE", parse, b"[", max_depth=-1, max_bytes=0)
                self.check_error("E_JCS_SIZE", parse, b"0", max_bytes=-1)
                self.check_error("E_JCS_PROFILE", parse, b"0", profile=None)
                self.check_error("E_JCS_PROFILE", encode, 0, profile=42)
                huge = "a" * 262144
                self.check_error("E_JCS_SIZE", encode, huge)
                self.assertEqual(len(encode(huge[:-2])), 262144)
                self.check_error("E_JCS_INT_RANGE", encode, [huge, 2**60])
                self.check_error("E_JCS_SYNTAX", encode, [huge * 8, object()])
                self.check_error("E_JCS_LONE_SURROGATE", encode, huge + "\ud800")
                self.check_error("E_JCS_ID_NOT_STRING", encode, [huge, {1: False}])
                self.check_error("E_JCS_DEPTH", encode, [huge, self.nested(64)])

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
                if available or mode == "1":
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
                self.check_error("E_SIG_LEN", ml, KEY, b"", SIG, ctx=b"context")
                self.check_error("E_SIG_CTX_LEN", ml, KEY, b"", SIG, ctx=bytes(256))
                if mode == "0":
                    self.check_error("E_NATIVE_REQUIRED", ml, *args, ctx=b"context")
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

    def test_ring_dispatch_legacy_contract_error(self):
        class ContractError(ValueError):
            code, detail = "E_RING_CRC", "checksum"

        api = Mock()
        api.attach.return_value.try_pop.side_effect = ContractError()
        fake = SimpleNamespace(NativeContractError=ContractError, NativeSpscRing=api)
        buf = initialized()
        with switches("1"), patch.object(_native, "probe", return_value=fake):
            attach = dispatch.impl("spsc_ring")
            ring = attach(buf, role="consumer")
            self.assertEqual(self.check_ring_error("E_RING_CRC", ring.pop).detail, "checksum")
            ring.close()
            api.attach.side_effect = ContractError()
            self.check_ring_error("E_RING_CRC", attach, buf, "consumer")

    def test_ring_release_preserves_error_after_unpin(self):
        buf = initialized()
        fake = SimpleNamespace(NativeSpscRing=Mock())
        with switches("1"), patch.object(_native, "probe", return_value=fake):
            ring = dispatch.impl("spsc_ring")(buf)
        self.addCleanup(ring.close)
        failure = wire.ShmRingError("E_RING_PIN_LEAK", "post-release accounting")
        native = Mock()
        native.release.side_effect = failure
        lease = wire.RingLease(ring, memoryview(b"x"), 0, 1, 2, native)
        with patch.object(dispatch, "memoryview", side_effect=BufferError, create=True) as restore:
            with self.assertRaises(wire.ShmRingError) as caught:
                lease.release()
        self.assertIs(caught.exception, failure)
        restore.assert_called_once_with(native)
        self.assertIsNone(lease.data)

    def test_ring_dispatch_descriptor_and_seals(self):
        desc = wire.build_descriptor(0x0102030405060708)
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                buf = initialized()
                attach = dispatch.impl("spsc_ring")
                self.check_ring_error("E_RING_DESCRIPTOR", attach, buf, descriptor=dict(desc, ring_id="1"))
                check = Mock(return_value=True)
                ring = attach(buf, role="both", mac_key=None, descriptor=desc, seal_checker=check)
                self.assertIs(ring.descriptor, desc)
                self.assertIs(ring.seal_checker, check)
                self.assertEqual(ring.mode == wire.ExecutionMode.NATIVE, mode == "1")
                check.assert_called_once_with()
                ring.push(2, b"hold")
                check.return_value = False
                self.check_ring_error("E_RING_SEAL_DRIFT", ring.pop)
                self.assertEqual((ring.run_state, ring.tail), (wire.STATE_RUN, 0))
                check.side_effect = [True, False, False]
                self.check_ring_error("E_RING_SEAL_DRIFT", ring.pop)
                self.check_ring_error("E_RING_SEAL_DRIFT", ring.pop)
                self.assertEqual((ring.run_state, ring.tail), (wire.STATE_DEAD, 0))
                ring.close()

    def test_ring_post_read_checker_crash(self):
        for mode, shadow in MODES:
            for lease in (False, True):
                with self.subTest(mode=mode, shadow=shadow, lease=lease), switches(mode, shadow):
                    failure = RuntimeError("probe crash")
                    check = Mock(side_effect=[True, True, failure, True])
                    # Exercise the lease-capable pure path even on copy-only platforms.
                    with patch.object(wire.platform, "machine", return_value="AMD64"):
                        ring = dispatch.impl("spsc_ring")(initialized(), "both", seal_checker=check)
                    self.addCleanup(ring.close)
                    self.assertEqual(ring.push(2, b"sealed"), 0)
                    with self.assertRaises(RuntimeError) as caught:
                        (ring.pop_lease if lease else ring.pop)()
                    self.assertIs(caught.exception, failure)
                    self.assertEqual(check.call_count, 3)
                    self.assertEqual((ring.run_state, ring.tail, ring.cons_seq), (wire.STATE_DEAD, 0, 0))
                    self.assertEqual((ring.pins_live, ring.pins_issued, ring.pins_released), (0, 0, 0))
                    self.check_ring_error("E_RING_DEAD", ring.pop)

    def test_ring_dispatch_api_and_epoch(self):
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                buf = initialized()
                ring = dispatch.impl("spsc_ring")(buf, "both", None)
                self.assertIsInstance(ring, wire.ShmRing)
                self.assertEqual(ring.mode == wire.ExecutionMode.NATIVE, mode == "1")
                self.check_ring_error("E_RING_OVERSIZE", ring.push, 2, bytes(FRAME + 1))
                self.assertEqual(ring.advance_prod_epoch(), 2)
                self.assertEqual(ring.push(2, b"x"), 0)
                self.assertEqual(ring.pop(), wire.RingRecord(b"x", 0, 2, 2))
                self.assertEqual(ring.advance_cons_epoch(), 2)
                self.assertEqual(ring.retire(1), 1)
                if ring.mode != wire.ExecutionMode.PY_VALIDATED:
                    self.assertEqual(ring.push(1, b"lease"), 1)
                    with ring.pop_lease() as record:
                        self.assertEqual((record.epoch, record.kind, bytes(record.data)), (2, 1, b"lease"))
                    del record  # A native lease owns the mapping until its last reference goes away.
                self.assertIsNone(ring.pop())
                ring.close()
                buf.clear()

    def test_ring_snapshot_admission(self):
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                buf = initialized()
                struct.pack_into("<QII", buf, 192, 1, 4, 2)
                reader = dispatch.impl("spsc_ring")(buf, "consumer")
                self.assertEqual((reader.retire_epoch, reader.cons_epoch), (1, 1))
                self.assertEqual((reader.pins_live, reader.pins_prev), (4, 2))
                self.assertIsNone(reader.pop())
                self.check_ring_error("E_RING_PIN_LEAK", reader.close)
                del reader

    def test_ring_exhaustion_order(self):
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                buf = initialized()
                edge = wire.MAX_CURSOR - 64
                struct.pack_into("<Q", buf, 64, edge)
                struct.pack_into("<Q", buf, 128, edge - wire.MIN_DATA_LEN)
                ring = dispatch.impl("spsc_ring")(buf, "producer")
                self.assertIsNone(ring.push(1, bytes(33)))
                struct.pack_into("<Q", buf, 128, edge)
                self.check_ring_error("E_RING_EXHAUSTED", ring.push, 1, bytes(33))
                self.assertEqual(ring.push(1, b"x"), 0)
                self.assertEqual(ring.head, wire.MAX_CURSOR)
                self.check_ring_error("E_RING_EXHAUSTED", ring.push, 1, b"x")
                ring.close()
                reader = dispatch.impl("spsc_ring")(buf, "consumer")
                self.assertEqual(reader.pop(), wire.RingRecord(b"x", 0, 1, 1))
                reader.close()

    def test_ring_crc_and_dead_latch(self):
        pos = wire.DATA_OFF
        for mode, shadow in MODES:
            for lease in (False, True):
                for offset, value, reseal, code, dead in (
                    (0, FRAME + 1, False, "OVERSIZE", True),
                    (0, 40, False, "FRAME_CORRUPT", True),
                    (4, 3, False, "CRC", True),
                    (6, 2, False, "CRC", True),
                    (8, 1, False, "CRC", True),
                    (16, 0, False, "CRC", True),
                    (28, 1, False, "FRAME_CORRUPT", True),
                    (8, 1, True, "FRAME_CORRUPT", True),
                    (4, 3, True, "BAD_KIND", False),
                    (6, 2, True, "BAD_FLAGS", False),
                    (16, 0, True, "STALE_EPOCH", False),
                    (4, wire.KIND_PAD, True, "FRAME_CORRUPT", True),
                ):
                    with self.subTest(mode=mode, lease=lease, offset=offset, code=code), switches(mode, shadow):
                        buf = initialized()
                        ring = dispatch.impl("spsc_ring")(buf, "both")
                        if ring.mode == wire.ExecutionMode.PY_VALIDATED:
                            ring.close()
                            continue
                        self.assertEqual(ring.push(2, b"x"), 0)
                        fmt = "<I" if offset in (0, 28) else "<Q" if offset in (8, 16) else "<H"
                        struct.pack_into(fmt, buf, pos + offset, value)
                        if reseal:
                            covered = buf[pos:pos + 24] + buf[pos + 32:pos + 33]
                            struct.pack_into("<I", buf, pos + 24, wire.mask_crc32c(wire.crc32c(covered)))
                        self.check_ring_error("E_RING_" + code, ring.pop_lease if lease else ring.pop)
                        self.assertEqual(ring.run_state, wire.STATE_DEAD if dead else wire.STATE_RUN)
                        self.assertEqual((ring.tail, ring.cons_seq, ring.pins_live), (0, 0, 0))
                        if dead:
                            self.check_ring_error("E_RING_DEAD", ring.pop)
                            self.check_ring_error("E_RING_FRAME_CORRUPT", ring.push, 2, b"x")
                        ring.close()

    def test_blake3_argument_order(self):
        for mode, shadow in MODES:
            with self.subTest(mode=mode, shadow=shadow), switches(mode, shadow):
                hash_bytes = dispatch.impl("blake3_hash")
                self.check_error("E_HASH_ARGS", hash_bytes, None, key=bytes(33), derive_context="ctx", out_len=-1)
                for size in (-1, 0, FRAME + 1, 2**63, 2**100, True, False, None, 1.0, type("N", (int,), {})(1)):
                    self.check_error("E_HASH_OUT_LEN", hash_bytes, None, key=bytes(33), out_len=size)
                self.check_error("E_HASH_KEY_LEN", hash_bytes, None, key=bytes(31))
                self.check_error("E_HASH_KEY_LEN", hash_bytes, None, key=bytes(33))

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
                self.check_error("E_LZ4_BOUND", compress, b"abcd", max_out=-1)
                self.check_error("E_LZ4_BOUND", decompress, b"", expected_len=-1)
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
        self.attach = self.native.NativeSpscRing.attach

    def check_native_ring_error(self, expected, fn, *args):
        exc = self.check_ring_error(expected, fn, *args)
        self.assertIsInstance(exc, self.native.NativeContractError)
        self.assertIs(type(exc), wire.ShmRingError._csl_native_ring_error)

    def test_wrong_role_and_closed_pop_keep_peer_live(self):
        buf = initialized()
        writer = self.attach(buf, "producer")
        reader = self.attach(buf, "consumer")
        self.addCleanup(reader.close)
        self.addCleanup(writer.close)
        for seq, pop in enumerate((writer.try_pop, writer.pop_lease)):
            self.assertEqual(writer.try_push(2, b"live"), seq)
            self.check_native_ring_error("E_RING_FRAME_CORRUPT", pop)
            self.assertEqual(struct.unpack_from("<Q", buf, 208)[0], wire.STATE_RUN)
            self.assertEqual(reader.try_pop(), (seq, 1, 2, b"live"))
        reader.close()
        for pop in (reader.try_pop, reader.pop_lease):
            self.check_native_ring_error("E_RING_FRAME_CORRUPT", pop)
            self.assertEqual(struct.unpack_from("<Q", buf, 208)[0], wire.STATE_RUN)

    def test_standalone_ring_refusal(self):
        name = wire.__name__
        with patch.dict(sys.modules):
            del sys.modules[name]
            with self.assertRaises(self.native.NativeContractError) as caught:
                self.attach(bytearray(4096), "both")
            self.assertEqual(caught.exception.code, "E_SHM_BAD_HEADER")
            self.assertEqual(caught.exception.detail, "attach")
            self.assertNotIn(name, sys.modules)

    def test_idle_cursor_and_lease_error(self):
        buf = initialized()
        ring = self.attach(buf, "both")
        self.addCleanup(ring.close)
        for offset in (64, 128):
            struct.pack_into("<QQ", buf, offset, wire.MIN_DATA_LEN - 64, 9)
        self.assertEqual(ring.try_push(2, bytes(33)), 10)
        lease = ring.pop_lease()
        self.assertEqual(lease.seq, 10)
        struct.pack_into("<I", buf, 200, 0)
        try:
            self.check_native_ring_error("E_RING_PIN_LEAK", lease.release)
        finally:
            struct.pack_into("<I", buf, 200, 1)
            lease.release()
        self.assertEqual(struct.unpack_from("<QQ", buf, 128), (wire.MIN_DATA_LEN + 128, 11))

    def test_ring_post_read_seal_drift(self):
        for lease in (True, False):
            with self.subTest(lease=lease):
                check = Mock(side_effect=[True, True, False])
                ring = dispatch.impl("spsc_ring")(initialized(), "both", seal_checker=check)
                self.assertIs(ring.mode, wire.ExecutionMode.NATIVE)
                self.assertEqual(ring.push(2, b"sealed"), 0)
                pop = ring.pop_lease if lease else ring.pop
                self.check_ring_error("E_RING_SEAL_DRIFT", pop, commit_tuple=(1, 1))
                self.assertEqual(check.call_count, 3)
                self.assertEqual(ring.run_state, wire.STATE_DEAD)
                self.assertEqual(ring.tail, 0)
                self.assertIsNone(ring._read_commit)
                self.assertEqual((ring.pins_live, ring.pins_issued, ring.pins_released), (0, 0, 0))
                ring.close()

    def test_ring_post_read_checker_interrupted(self):
        interrupted = KeyboardInterrupt()
        check = Mock(side_effect=[True, True, interrupted])
        ring = dispatch.impl("spsc_ring")(initialized(), "both", seal_checker=check)
        self.assertEqual(ring.push(2, b"interrupted"), 0)
        with self.assertRaises(KeyboardInterrupt) as caught:
            ring.pop_lease()
        self.assertIs(caught.exception, interrupted)
        self.assertEqual(ring.run_state, wire.STATE_DEAD)
        self.assertEqual(ring.tail, 0)
        self.assertEqual((ring.pins_live, ring.pins_issued, ring.pins_released), (0, 0, 0))
        ring.close()

    def test_ring_lease_slice_retry_release(self):
        buf = initialized()
        ring = dispatch.impl("spsc_ring")(buf, "both")
        ring.push(2, b"retryable")
        lease = ring.pop_lease()
        s = lease.data[:4]
        self.assertEqual(bytes(s), b"retr")
        with self.assertRaises(BufferError):
            lease.release()
        self.assertIsNotNone(lease.data)
        self.assertTrue(lease.data.readonly)
        self.assertEqual(bytes(lease.data), b"retryable")
        self.assertEqual(ring.pins_released, 0)
        self.assertEqual(ring.pins_live, 1)
        self.assertEqual(ring.tail, 0)
        s.release()
        lease.release()
        lease.release()
        self.assertEqual((ring.pins_released, ring.pins_live, ring.tail), (1, 0, ring.head))
        ring.close()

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
        self.check_native_ring_error("E_RING_PIN_LEAK", ring.close)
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
        self.assertEqual(sink.try_pop(), (0, 1, 1, b"\0"))
        first = sink.pop_lease()
        self.assertEqual((first.seq, first.epoch, first.kind), (1, 1, 1))
        self.assertEqual(sink.try_pop(), (2, 1, 1, b"\2"))
        last = sink.pop_lease()
        with memoryview(last) as data:
            self.assertEqual(data.tobytes(), b"\3")
        self.assertEqual(sink.pins(), (2, 0))
        self.assertEqual(sink.advance_epoch(), 2)
        self.assertEqual(sink.pins(), (0, 2))
        self.check_native_ring_error("E_RING_STALE_EPOCH", sink.advance_epoch)
        self.assertEqual(source.advance_prod_epoch(), 2)
        self.assertEqual(sink.epoch(), 2)
        self.check_ring_error("E_RING_STALE_EPOCH", source.retire, 1)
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
        self.assertGreater(struct.unpack_from("<Q", buf, 88)[0], 0)
        buf[88:96] = bytes(8)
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

    def test_native_epoch_and_heartbeat(self):
        buf = initialized()
        ring = self.attach(buf, "both")
        self.assertEqual(ring.advance_prod_epoch(), 2)
        self.assertEqual(ring.try_push(2, b"x"), 0)
        self.assertEqual(ring.try_pop(), (0, 2, 2, b"x"))
        first = struct.unpack_from("<Q", buf, 152)[0]
        self.assertGreater(first, 0)
        self.assertEqual(ring.advance_epoch(), 3)
        self.assertEqual(ring.advance_cons_epoch(), 2)
        self.assertEqual(ring.advance_cons_epoch(), 3)
        self.assertEqual(ring.try_push(1, b"y"), 1)
        with ring.pop_lease() as lease:
            self.assertEqual(lease.epoch, 3)
            self.assertEqual(struct.unpack_from("<Q", buf, 152)[0], first)
        self.assertGreaterEqual(struct.unpack_from("<Q", buf, 152)[0], first)
        self.assertTrue(ring.retire(2))
        ring.close()

    def test_native_snapshot_admission(self):
        buf = initialized()
        struct.pack_into("<QII", buf, 192, 2, 0xffffffff, 3)
        reader = self.attach(buf, "consumer")
        self.assertEqual(reader.pins(), (0xffffffff, 3))
        self.assertIsNone(reader.try_pop())
        self.check_native_ring_error("E_RING_PIN_LEAK", reader.close)
        del reader
        buf = initialized()
        edge = wire.MAX_CURSOR - 64
        struct.pack_into("<QQ", buf, 64, edge, 2**64 - 1)
        struct.pack_into("<Q", buf, 128, edge - wire.MIN_DATA_LEN)
        writer = self.attach(buf, "producer")
        self.assertIsNone(writer.try_push(1, bytes(33)))
        struct.pack_into("<Q", buf, 128, edge)
        self.check_native_ring_error("E_RING_EXHAUSTED", writer.try_push, 1, bytes(33))
        self.check_native_ring_error("E_RING_EXHAUSTED", writer.try_push, 1, b"")
        struct.pack_into("<Q", buf, 64, wire.MAX_CURSOR)
        self.check_native_ring_error("E_RING_EXHAUSTED", writer.try_push, 1, b"")
        writer.close()

    def test_ring_admission_and_integrity(self):
        for pos in (0, 8, 12, 16, 20, 24, 32, 56, 60, 96, 160, 216, 255):
            buf = initialized()
            buf[pos] ^= 1
            with self.subTest(offset=pos):
                code = "E_RING_CRC" if pos in (16, 56) else "E_SHM_BAD_HEADER"
                self.check_native_ring_error(code, self.attach, buf, "both")
            buf.append(0)
        buf = initialized()
        self.check_native_ring_error("E_RING_MAC_UNAVAILABLE", self.attach, buf, "both", bytes(32))
        self.check_native_ring_error("E_RING_MAC_UNAVAILABLE", self.attach, buf, "both", bytes(33))
        ring = self.attach(buf, "both")
        self.check_native_ring_error("E_RING_BAD_KIND", ring.try_push, 0, b"")
        self.check_native_ring_error("E_ALLOC_BOUND", ring.try_push, 1, bytes(FRAME + 1))
        for i in range(3):
            self.assertEqual(ring.try_push(1, bytes(FRAME)), i)
        self.assertIsNone(ring.try_push(2, bytes(FRAME)))
        buf[wire.DATA_OFF + 32] ^= 1
        self.check_native_ring_error("E_RING_CRC", ring.try_pop)
        self.assertEqual(struct.unpack_from("<Q", buf, 208)[0], wire.STATE_DEAD)
        self.check_native_ring_error("E_RING_DEAD", ring.pop_lease)
        self.assertEqual(struct.unpack_from("<Q", buf, 128)[0], 0)
        ring.close()

        key = bytes(32)
        buf = initialized(key)
        writer = self.attach(buf, "producer", key)
        reader = self.attach(buf, "consumer", key)
        writer.advance_epoch()
        writer.try_push(1, b"tagged")
        self.check_native_ring_error("E_LEASE_STALE_EPOCH", reader.pop_lease)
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
        self.check_native_ring_error("E_RING_FRAME_CORRUPT", reader.try_pop)
        self.assertEqual(struct.unpack_from("<Q", buf, 208)[0], wire.STATE_DEAD)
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
                    seq, epoch, kind, payload = item
                    self.assertEqual(epoch, 1)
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

    def test_cbor_refusals(self):
        for obj, error in (
            ({1: 1}, "KEY"), ({"\ud800": False}, "KEY"), ("\ud800", "SYNTAX"),
            (object(), "SYNTAX"), (Differential.nested(65), "DEPTH"), (2**60, "INT_RANGE"),
            (0.5, "FLOAT"), ("x" * 262144, "SIZE"),
        ):
            self.check_error("E_CBOR_" + error, self.native.cbor_canonicalize, obj)

    def test_guarded_inputs(self):
        for n in (FRAME, FRAME + 1, FRAME + 64):
            data = bytearray(n)
            self.assertEqual(self.native.crc32c_masked(data), wire.mask_crc32c(wire.crc32c(data)))
            self.assertEqual(len(self.native.blake3_hash(data)), 32)
            data.clear()
        self.check_error("E_ALLOC_BOUND", self.native.crc32c_masked, bytes(FRAME + 65))
        key = bytes(32)
        ring = self.attach(initialized(key), "both", key)
        payload = b"z" * FRAME
        self.assertEqual(ring.try_push(1, payload), 0)
        self.assertEqual(ring.try_pop(), (0, 1, 1, payload))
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
sys.path.insert(0, sys.argv[1])
from recursion_core.plugin_security import _native_dispatch as dispatch
from recursion_core.plugin_host import shm_ring as wire
buf = bytearray(wire.DATA_OFF + wire.MIN_DATA_LEN)
wire.ShmRing.create(buf).close()
assert ext.is_fork_poisoned() is False
child = os.fork()
if child == 0:
    assert ext.is_fork_poisoned() is True
    os.environ.update(RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="1")
    assert dispatch.native_available() is False
    assert dispatch.impl("crc32c_masked")(b"") == 0xA282EAD8
    ring = dispatch.impl("spsc_ring")(buf, "both")
    assert ring._native is None
    ring.push(2, b"child")
    assert ring.pop().data == b"child"
    ring.close()
    os.environ["RECURSION_NATIVE"] = "1"
    try:
        dispatch.impl("crc32c_masked")
    except dispatch.NativeDispatchError as exc:
        assert exc.code == "E_NATIVE_FORK_POISONED"
    else:
        os._exit(3)
    try:
        ext.crc32c_masked(b"child")
    except RuntimeError as exc:
        os._exit(0 if exc.code == "E_NATIVE_FORK_POISONED" and exc.code in str(exc) else 2)
    os._exit(1)
assert os.waitpid(child, 0)[1] == 0
assert ext.crc32c_masked(b"") == 0xA282EAD8
"""
        subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", script, str(CORE)], timeout=30, check=True)


if __name__ == "__main__":
    unittest.main()
