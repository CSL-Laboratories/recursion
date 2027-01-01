"""Value, refusal, admission and timing contracts for the companion wheel."""

from __future__ import annotations

import os
import random
import sys
import time
import types
import unittest
from unittest.mock import patch

from recursion_core import _native
from recursion_core.plugin_security import _native_dispatch as dispatch

FRAME = 1 << 20
LIMIT = 262144
A, B, C = (bytes([b]) * 32 for b in (0x11, 0x22, 0x33))
GENESIS = (1, 7, A, b"!" * 32, bytes(32))
FIRST = bytes.fromhex("2143cfe6f34d6df3e6ec71249fbabe04434634a20c0e094b59ea0c4ac85b66c3")
STEP = (2, 8, A, B, FIRST)
SECOND = bytes.fromhex("49f45d0897e44be5c0dd3c5eb09369a04c83fb5315b7e59ac0b9d3b9d757c1e8")
EMPTY = bytes.fromhex("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
EXPORTS = (
    "jcs_canonicalize", "jcs_parse_strict", "jcs_verify_and_hash", "cbor_canonicalize",
    "blake3_hash", "bao_create_outboard", "bao_encode_range", "bao_verify_range",
    "expected_outboard_bytes", "check_outboard_ratio", "iblt_key_checksum", "iblt_encode",
    "iblt_decode", "check_iblt_speedup", "merkle_root_keys", "merkle_walk_diff",
    "rsl_entry_digest", "rsl_fence_check", "rsl_verify_chain",
)


def switches(mode, shadow="0"):
    return patch.dict(os.environ, RECURSION_NATIVE=mode, RECURSION_NATIVE_SHADOW=shadow)


def companion(**exports):
    module = types.ModuleType(_native.MODULE)
    module.BUILD_TAG = _native.build_tag()
    module.NATIVE_VERSION = f"csl-native/{dispatch._effective_root_version()}/{module.BUILD_TAG}"
    vars(module).update(exports)
    return module


class ExportParity(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.multiple(
            dispatch, _CACHE=(None,) * 4, _DIAGNOSTICS={}, _SHADOW_DISABLED=False,
            _LAST_SHADOW_DIVERGENCE=None,
        ))
        with switches("auto"):
            self.wheel = _native.probe()
        if os.environ.get("RECURSION_REQUIRE_NATIVE") == "1":
            self.assertIsNotNone(self.wheel)
        self.modes = [("0", "0"), ("auto", "0")]
        if self.wheel is not None:
            self.modes += [("1", "1")]

    def same(self, actual, expected):
        # Equality alone admits bool as int, and bytearray as bytes.
        self.assertIs(type(actual), type(expected))
        if type(expected) is dict:
            self.assertEqual(list(actual), list(expected))
            for key in expected:
                self.same(actual[key], expected[key])
        elif type(expected) is tuple or type(expected) is list:
            self.assertEqual(len(actual), len(expected))
            for a, b in zip(actual, expected):
                self.same(a, b)
        else:
            self.assertEqual(actual, expected)

    def parity(self, name, *args, **kwargs):
        with switches("0"):
            expected = dispatch.impl(name)(*args, **kwargs)
        for mode, shadow in self.modes[1:]:
            with switches(mode, shadow):
                self.same(dispatch.impl(name)(*args, **kwargs), expected)
        return expected

    def refusal(self, code, name, *args, **kwargs):
        for mode, shadow in self.modes:
            with self.subTest(op=name, code=code, mode=mode), switches(mode, shadow):
                with self.assertRaises((ValueError, RuntimeError, TypeError, BufferError)) as caught:
                    dispatch.impl(name)(*args, **kwargs)
                exc = caught.exception
                self.assertEqual(getattr(exc, "code", type(exc).__name__), code)

    def test_exports_are_reachable_and_selected(self):
        with switches("auto"):
            for name in EXPORTS:
                with self.subTest(name=name):
                    expected = dispatch._PURE[name] if self.wheel is None else getattr(self.wheel, name)
                    self.assertIs(dispatch.impl(name), expected)
                    self.assertTrue(callable(expected))
        with switches("0"), patch.object(_native, "probe", side_effect=AssertionError("probed")):
            for name in EXPORTS:
                self.assertIs(dispatch.impl(name), dispatch._PURE[name])

    def test_absent_and_partial_companions(self):
        with patch.dict(sys.modules, {_native.MODULE: None, "blake3": None}):
            with switches("auto"):
                self.assertEqual(dispatch.impl("blake3_hash")(b""), EMPTY)
                self.assertEqual(dispatch.impl("bao_create_outboard")(b""), (EMPTY, b""))
                self.assertEqual(dispatch.impl("rsl_fence_check")(GENESIS, STEP), SECOND)
                self.assertEqual(dispatch.impl("cbor_canonicalize")({}), b"\xa0")
            with switches("1"), self.assertRaises(dispatch.NativeDispatchError) as caught:
                dispatch.impl("cbor_canonicalize")
            self.assertEqual(caught.exception.code, "E_NATIVE_REQUIRED")
        with patch.object(_native, "probe", return_value=companion()):
            for name in EXPORTS:
                with switches("auto"):
                    self.assertIs(dispatch.impl(name), dispatch._PURE[name])
                with switches("1"), self.assertRaises(dispatch.NativeDispatchError) as caught:
                    dispatch.impl(name)
                self.assertEqual(caught.exception.code, dispatch.E_NATIVE_UNAVAILABLE)

    def test_shadow_is_independent_and_latches_type_or_byte_mismatch(self):
        for name, arg, wrong in (
            ("blake3_hash", b"", bytes(32)),
            ("cbor_canonicalize", [], bytearray(b"\x80")),
            ("bao_create_outboard", b"", [EMPTY, b""]),
            ("merkle_root_keys", [], bytes(32)),
            ("rsl_entry_digest", GENESIS, bytes(32)),
        ):
            module = companion(blake3_hash=lambda data: bytes(32))
            setattr(module, name, lambda data: wrong)
            with (self.subTest(name=name), switches("auto", "1"),
                  patch.object(_native, "probe", return_value=module),
                  patch.object(dispatch, "_SHADOW_DISABLED", False)):
                with self.assertRaises(dispatch.NativeDispatchError) as caught:
                    dispatch.impl(name)(arg)
                self.assertEqual(caught.exception.code, dispatch.E_NATIVE_SHADOW_DIVERGENCE)
                self.assertEqual(caught.exception.payload["name"], name)
                if name == "blake3_hash":
                    self.assertEqual(caught.exception.payload["input_digest_blake3_hex16"], EMPTY[:8].hex())
                self.assertIs(dispatch.impl(name), dispatch._PURE[name])

    def test_cbor_golden_order_and_widths(self):
        for obj, encoded in (
            (None, "f6"), (False, "f4"), (True, "f5"), ("", "60"), ([], "80"), ({}, "a0"),
            ((23, 24, 255, 256, 65535, 65536), "8617181818ff19010019ffff1a00010000"),
            ([-1, -24, -25, 2**32], "84203738181b0000000100000000"),
            ({"aa": [], "z": (True, None), "\u00e9": -1}, "a3617a82f5f66261618062c3a920"),
            ({"\U00010000": [], "\ue000": {}}, "a263ee8080a064f090808080"),
        ):
            self.assertEqual(self.parity("cbor_canonicalize", obj=obj), bytes.fromhex(encoded))
        self.assertEqual(self.parity("cbor_canonicalize", "x" * (LIMIT - 5)),
                         b"\x7a\x00\x03\xff\xfb" + b"x" * (LIMIT - 5))
        self.refusal("E_CBOR_SIZE", "cbor_canonicalize", "x" * (LIMIT - 4))

    def test_jcs_unicode_numbers_and_fused_digest(self):
        raw = br' {"\ue000": -0.0, "\ud800\udc00":[1.0, true, "\u0000", "\u007f"]} '
        canon = '{"\U00010000":[1,true,"\\u0000","\x7f"],"\ue000":0}'.encode()
        obj = self.parity("jcs_parse_strict", memoryview(raw))
        self.assertIs(type(obj["\ue000"]), int)
        self.assertEqual(self.parity("jcs_canonicalize", obj), canon)
        self.assertEqual(self.parity("jcs_verify_and_hash", raw), (canon, self.parity("blake3_hash", canon)))
        self.assertEqual(self.parity("jcs_canonicalize", [5e-324, 1e-7, 1e-6, 1e21]),
                         b"[5e-324,1e-7,0.000001,1e+21]")
        self.assertEqual(self.parity("jcs_verify_and_hash", b"{}", dispatch.V0)[0], b"{}")
        self.refusal("E_JCS_NONCANONICAL", "jcs_parse_strict", b"{ }", profile=dispatch.V0)
        self.refusal("E_JCS_NON_ASCII", "jcs_canonicalize", "\u2603", profile=dispatch.V0)

    def test_deterministic_nested_corpus(self):
        rng = random.Random(408)
        values = [None, False, True, 0, -2**53 + 1, 2**53 - 1, "\n", "\u00e9", "e\u0301", "\U0001f600"]
        for _ in range(24):
            obj = {"\u03a9": rng.choices(values, k=4), "a": [{"": rng.choice(values)}, (), []]}
            self.assertEqual(self.parity("cbor_canonicalize", obj),
                             self.parity("cbor_canonicalize", dict(reversed(obj.items()))))
            raw = self.parity("jcs_canonicalize", obj)
            self.assertEqual(self.parity("jcs_canonicalize", self.parity("jcs_parse_strict", raw)), raw)

    def test_canonicalization_refusals(self):
        for value in (float("inf"), float("-inf"), float("nan")):
            self.refusal("E_CBOR_FLOAT", "cbor_canonicalize", [value])
            self.refusal("E_JCS_NONFINITE", "jcs_canonicalize", {"x": value})
            self.refusal("E_JCS_FLOAT", "jcs_canonicalize", value, profile=dispatch.V0)
        for value, cbor, jcs in (
            ("\ud800", "SYNTAX", "LONE_SURROGATE"), ({"\udfff": 1}, "KEY", "LONE_SURROGATE"),
            ({1: True}, "KEY", "ID_NOT_STRING"), (b"", "SYNTAX", "SYNTAX"),
            (type("Integer", (int,), {})(1), "SYNTAX", "SYNTAX"),
            (2**53, "INT_RANGE", "INT_RANGE"), (-2**100, "INT_RANGE", "INT_RANGE"),
        ):
            self.refusal("E_CBOR_" + cbor, "cbor_canonicalize", value)
            self.refusal("E_JCS_" + jcs, "jcs_canonicalize", value)
        for raw, code in ((b"", "SYNTAX"), (b"\xff", "SYNTAX"), (br'"\udfff"', "LONE_SURROGATE"),
                          (b"NaN", "NONFINITE"), (b"-Infinity", "NONFINITE"), (b"1e999", "NONFINITE"),
                          (br'{"a":0,"\u0061":1}', "DUP_KEY"), (b" " * (LIMIT + 1), "SIZE")):
            for name in ("jcs_parse_strict", "jcs_verify_and_hash"):
                self.refusal("E_JCS_" + code, name, raw)

    def test_depth_shared_graph_and_cycles(self):
        cycle = []
        cycle.append(cycle)
        deep, dag = 1, [0]
        for _ in range(64):
            deep = [deep]
        for _ in range(30):
            dag = [dag, dag]
        for name, prefix in (("cbor_canonicalize", "E_CBOR_"), ("jcs_canonicalize", "E_JCS_")):
            self.assertIs(type(self.parity(name, deep)), bytes)
            self.refusal(prefix + "DEPTH", name, [deep])
            self.refusal(prefix + "DEPTH", name, cycle)
            self.refusal(prefix + "SIZE", name, dag)
            self.refusal(prefix + "SIZE", name, ["a" * 2048] * 130)

    def test_exact_string_and_integer_extraction(self):
        class Profile(str):
            def __eq__(self, other):
                return True

        class IndexOnly:
            def __index__(self):
                return 1

        self.refusal("E_JCS_PROFILE", "jcs_canonicalize", 1, profile=Profile("unknown"))
        self.refusal("E_JCS_PROFILE", "jcs_parse_strict", b"0", profile=Profile("unknown"))
        self.refusal("TypeError", "jcs_parse_strict", b"0", max_depth=IndexOnly())
        self.refusal("E_IBLT_DECODE_POISON", "iblt_encode", [], IndexOnly())
        self.refusal("E_RSL_FENCE_STALE", "rsl_entry_digest", (IndexOnly(), *GENESIS[1:]))

    def test_parse_limit_normalization(self):
        huge = 1 << 120
        self.assertEqual(self.parity("jcs_parse_strict", b"[0]", max_bytes=huge, max_depth=huge), [0])
        self.assertEqual(self.parity("jcs_parse_strict", b"0", max_bytes=True), 0)
        self.refusal("E_JCS_SIZE", "jcs_parse_strict", b"0", max_bytes=-huge)
        self.refusal("E_JCS_DEPTH", "jcs_parse_strict", b"0", max_depth=-huge)
        self.refusal("TypeError", "jcs_parse_strict", b"0", max_depth=1.0)

    def test_blake3_modes_chunks_and_xof(self):
        key = bytes(range(32))
        with patch.dict(sys.modules, {"blake3": None}):
            self.assertEqual(self.parity("blake3_hash", b""), EMPTY)
            self.assertEqual(self.parity("blake3_hash", b"", key=key).hex(),
                             "73492b19995d71cdb1e9d74decc09809eb732f1b00bc95c27cb15f9dd4d6478f")
            data = bytes(i % 251 for i in range(1025))
            self.assertEqual(self.parity("blake3_hash", data, derive_context="demo\u2603", out_len=65).hex(),
                             "6f88f80f4d3bdf944125f43bd09e06ab2bb68e694f4fbb3abe5a99eafc2dfce0"
                             "e2134c7b33408651483dcf4cdefd712a47632fd165882e8e2327aadc495524bc4a")
            for size in (0, 1, 63, 64, 65, 1023, 1024, 1025, 4097):
                buf = bytearray((data * 5)[:size])
                digest = self.parity("blake3_hash", data=memoryview(buf), out_len=79, key=bytearray(key))
                self.assertEqual(digest[:32], self.parity("blake3_hash", buf, key=key))
                self.assertEqual(len(digest), 79)
                buf.clear()

    def test_blake3_argument_faults(self):
        self.refusal("E_HASH_ARGS", "blake3_hash", b"", key=b"", derive_context="", out_len=0)
        for n in (0, -1, True, 1.0, 2**100, FRAME + 1):
            self.refusal("E_HASH_OUT_LEN", "blake3_hash", b"", out_len=n)
        self.refusal("E_HASH_KEY_LEN", "blake3_hash", b"x", key=b"")
        self.refusal("E_ALLOC_BOUND", "blake3_hash", bytearray(FRAME + 65))
        self.refusal("BufferError", "blake3_hash", memoryview(b"abcd")[::2])
        self.refusal("UnicodeEncodeError", "blake3_hash", b"", derive_context="\ud800")
        self.refusal("TypeError", "blake3_hash", b"", derive_context=b"")

    def test_bao_range_and_outboard(self):
        self.assertEqual(self.parity("bao_create_outboard", b""), (EMPTY, b""))
        self.assertEqual(self.parity("bao_verify_range", EMPTY, 0, b"", 0, 0), b"")
        payload = bytes(i % 251 for i in range(16385))
        root, board = self.parity("bao_create_outboard", bytearray(payload))
        self.assertEqual(root, self.parity("blake3_hash", payload))
        self.assertEqual(len(board), self.parity("expected_outboard_bytes", len(payload)))
        self.assertIsNone(self.parity("check_outboard_ratio", len(payload), len(board)))
        wire = self.parity("bao_encode_range", payload, root, board, 999, 16385)
        self.assertEqual(self.parity("bao_verify_range", root, len(payload), memoryview(wire), 999, 16385),
                         payload[999:])
        self.refusal("E_BAO_CHUNK_VERIFY", "bao_verify_range", root, len(payload), wire[:-1], 999, 16385)
        self.refusal("E_BAO_CHUNK_VERIFY", "bao_encode_range", payload, root, board, 3, 1)
        self.refusal("E_BAO_OUTBOARD_RATIO", "check_outboard_ratio", 0, 1)
        self.refusal("E_BAO_OUTBOARD_RATIO", "expected_outboard_bytes", 2**64)
        self.refusal("E_ALLOC_BOUND", "bao_create_outboard", bytes(FRAME + 1))
        self.refusal("E_BAO_CHUNK_VERIFY", "bao_verify_range", root, FRAME + 1, b"", 0, 0)
        self.refusal("E_BAO_CHUNK_VERIFY", "bao_encode_range", b"", b"", None, 0, 0)

    def test_iblt_cells_and_merkle(self):
        self.assertEqual(self.parity("iblt_key_checksum", A), 12398648319638326188)
        local = self.parity("iblt_encode", [B, A], symbol_count=24)
        peer = self.parity("iblt_encode", [B, C])
        self.assertEqual(self.parity("iblt_decode", local, peer), ((A,), (C,)))
        self.assertEqual(self.parity("iblt_encode", [], 3), ((0, bytes(32), 0),) * 3)
        self.assertEqual(self.parity("check_iblt_speedup", 11, 2), 5.5)
        self.assertEqual(self.parity("merkle_root_keys", []).hex(),
                         "c0b1c96ebc8fdc6a837e9dc30986a7fe35e2ee68db233be697cded8ed001af45")
        diff, left, right = self.parity("merkle_walk_diff", [B, A, A], [C, B])
        self.assertEqual((diff, left, right), (((A,), (C,)), self.parity("merkle_root_keys", [A, B]),
                                               self.parity("merkle_root_keys", [B, C])))
        for bad in (True, 2, 65537, 1 << 100):
            self.refusal("E_IBLT_DECODE_POISON", "iblt_encode", [], bad)
        self.refusal("E_IBLT_DECODE_POISON", "iblt_key_checksum", bytearray(A))
        self.refusal("E_IBLT_DECODE_POISON", "iblt_encode", [A, A])
        self.refusal("E_IBLT_DECODE_POISON", "merkle_root_keys", [A] * 65537)
        self.refusal("E_IBLT_DECODE_POISON", "iblt_decode", [(2**63, A, 0)] * 3, peer)
        self.refusal("E_IBLT_SPEEDUP", "check_iblt_speedup", 4, 1)

    def test_rsl_digest_chain_and_stale_link(self):
        self.assertEqual(self.parity("rsl_entry_digest", list(GENESIS)), FIRST)
        self.assertEqual(self.parity("rsl_fence_check", GENESIS, STEP), SECOND)
        self.assertEqual(self.parity("rsl_verify_chain", [GENESIS, STEP]), SECOND)
        for bad in ((True, *GENESIS[1:]), (2**64, *GENESIS[1:]), (*GENESIS[:-1], b"x"), ()):
            self.refusal("E_RSL_FENCE_STALE", "rsl_entry_digest", bad)
        for chain in ([], [STEP], [GENESIS, GENESIS], [GENESIS, (*STEP[:-1], bytes(32))]):
            self.refusal("E_RSL_FENCE_STALE", "rsl_verify_chain", chain)
        self.refusal("E_RSL_FENCE_STALE", "rsl_fence_check", GENESIS, (2, 6, A, B, FIRST))

    def test_benchmark_dispatch(self):
        # Measure resolved operations. No timing ratio is portable across CI hosts.
        results = {}
        for name, args in (
            ("jcs_canonicalize", ({"items": list(range(64))},)),
            ("cbor_canonicalize", ({"items": list(range(64))},)),
            ("blake3_hash", (bytes(1024),)),
            ("bao_create_outboard", (bytes(1024),)),
            ("iblt_encode", ([A, B, C],)),
            ("rsl_fence_check", (GENESIS, STEP)),
        ):
            expected = self.parity(name, *args)
            for mode in ("0", "auto"):
                with switches(mode):
                    op = dispatch.impl(name)
                    start = time.perf_counter_ns()
                    for _ in range(12):
                        result = op(*args)
                    results[name, mode] = (time.perf_counter_ns() - start) // 12
                    self.same(result, expected)
        if os.environ.get("RECURSION_NATIVE_BENCH") == "1":
            for (name, mode), ns in results.items():
                print(f"{name} mode={mode} {ns} ns/call")


if __name__ == "__main__":
    unittest.main()
