"""Wire vectors, dispatch boundaries and bounded copies for Hand frames."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tracemalloc
import unittest
import zlib
from pathlib import Path
from unittest.mock import Mock, patch

from recursion_core.plugin_host.polyglot_abi import HEADER, MAGIC, SLOT
from recursion_core.remote import hand_frames as frames


def refusal(detail):
    return {"v": 1, "kind": "refusal", "job": "j", "code": "bad_crc", "detail": detail}


def wire(escaped):
    return b'{"code":"bad_crc","detail":"' + escaped + b'","job":"j","kind":"refusal","v":1}'


class HandWireTests(unittest.TestCase):
    def refused(self, code, call, *args):
        with self.assertRaises(frames.FrameRefused) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, code)
        return caught.exception.detail

    def test_disabled_in_fresh_interpreter_never_loads_dispatch_or_wheel(self):
        script = """
import sys
sys.path.insert(0, sys.argv[1])
from recursion_core.remote import hand_frames as frames
for name in ('recursion_core._native', 'recursion_core.plugin_security._native_dispatch',
             'csl_recursion_native', 'cryptography'):
    assert name not in sys.modules, name
assert frames.canonical_json(['x'] * 128) == b'[' + b','.join([b'"x"'] * 128) + b']'
assert 'recursion_core.plugin_security._native_dispatch' not in sys.modules
assert 'csl_recursion_native' not in sys.modules
"""
        argv = [sys.executable, "-I", "-S", "-B"]
        if sys._xoptions.get("gil") == "0":
            argv += ["-X", "gil=0"]
        done = subprocess.run(argv + ["-c", script, str(Path(__file__).resolve().parents[3])],
                              env={**os.environ, "RECURSION_NATIVE": "0"}, capture_output=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_dispatch_tracks_live_switch_and_backend_replacement(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        message, raw = refusal("x" * 1900), wire(b"x" * 1900)
        first = Mock(return_value=raw)
        second = Mock(side_effect=nd.NativeDispatchError("E_JCS_SIZE"))
        with (patch.dict(os.environ, RECURSION_NATIVE="auto"),
              patch.object(nd, "impl", side_effect=[first, second]) as impl):
            self.assertIs(frames.encode_control(message), raw)
            first.assert_called_once_with(message, profile=nd.V0)
            self.assertIsNot(first.call_args.args[0], message)
            os.environ["RECURSION_NATIVE"] = " 0 "
            self.assertEqual(frames.decode_control(raw), message)
            impl.assert_called_once_with("jcs_canonicalize")
            os.environ["RECURSION_NATIVE"] = "1"
            self.assertEqual(frames.decode_control(raw), message)
            second.assert_called_once_with(message, profile=nd.V0)

    def test_auto_without_a_wheel_keeps_the_wire_profile(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        with (patch.dict(os.environ, RECURSION_NATIVE="auto"),
              patch.object(nd, "_canonicalize", side_effect=AssertionError("used the Python JCS profile")),
              patch.object(nd, "impl", return_value=nd._canonicalize) as impl):
            self.assertEqual(frames.canonical_json([1.0] * 128), b"[" + b",".join([b"1.0"] * 128) + b"]")
            impl.assert_called_once_with("jcs_canonicalize")

    def test_dispatch_failures_are_distinct_from_out_of_profile_values(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        failure = nd.NativeDispatchError(nd.E_NATIVE_SHADOW_DIVERGENCE)
        with patch.dict(os.environ, RECURSION_NATIVE="1"), patch.object(nd, "impl", side_effect=failure):
            with self.assertRaises(nd.NativeDispatchError) as caught:
                frames.encode_control(refusal("x" * 1900))
            self.assertIs(caught.exception, failure)

    def test_exact_bytes_even_where_rfc8785_and_json_disagree(self):
        vectors = (
            ({"z": "\x00\x7f", "a": True}, b'{"a":true,"z":"\\u0000\x7f"}'),
            ({"\U00010000": 0, "\ue000": 1}, '{"\ue000":1,"\U00010000":0}'.encode()),
            ((-0.0, 1.0, 1e-7), b"[-0.0,1.0,1e-07]"),
            (2**64 - 1, b"18446744073709551615"),
            ({2: None, 10: False}, b'{"2":null,"10":false}'),
        )
        for value, token in vectors:
            with self.subTest(value=value):
                self.assertEqual(frames.canonical_json([value] * 128), b"[" + b",".join([token] * 128) + b"]")
        for value, reason in ((float("inf"), "ValueError"), (b"abc", "TypeError"), ("\ud800", "UnicodeEncodeError")):
            detail = self.refused("bad_control", frames.canonical_json, [value] * 128)
            self.assertEqual(detail, f"not canonical JSON ({reason})")

    def test_byte_limit_after_escaping_and_noncanonical_detail(self):
        detail = "x" * (2048 - len(wire(b"")) - 8)
        raw = wire(detail.encode() + b'\\n\\u0001')
        self.assertEqual(frames.encode_control(refusal(detail + "\n\x01")), raw)
        self.assertEqual(frames.decode_control(raw), refusal(detail + "\n\x01"))
        self.refused("control_too_large", frames.encode_control, refusal(detail + "\n\x01x"))
        utf8 = wire(b"x" * 1600 + b"\xc3\xa9")
        self.assertEqual(frames.decode_control(utf8), refusal("x" * 1600 + "\u00e9"))
        self.refused("not_canonical", frames.decode_control, wire(b"x" * 1600 + b"\\u00e9"))

    def test_validation_precedes_canonicalization(self):
        with patch.object(frames, "canonical_json", side_effect=AssertionError("encoded before validation")):
            for raw, code in (
                (b"\xff" * 2049, "control_too_large"),
                (b'{"v":0,"v":1,"a":"\xff"}', "bad_utf8"),
                (b'{"v":0,"v":NaN}', "bad_control"),
                (b'{"a":{"x":1,"\\u0078":2},"kind":"unknown"}', "duplicate_key"),
                (b'{"v":2,"kind":"no"}', "unknown_kind"),
                (b'{"kind":"stop","v":2}', "bad_fields"),
                (b'{"epoch":false,"kind":"stop","v":2}', "bad_version"),
            ):
                self.refused(code, frames.decode_control, raw)
            self.refused("bad_control", frames.encode_control, {**refusal("x" * 1900), "job": "../"})

    def test_json_and_parser_hooks_still_intercept_calls(self):
        raw = wire(b"x" * 1900)
        with (patch.object(json, "dumps", wraps=json.dumps) as dumps,
              patch.object(json, "loads", wraps=json.loads) as loads):
            self.assertEqual(frames.decode_control(raw), refusal("x" * 1900))
            loads.assert_called_once_with(raw.decode(), object_pairs_hook=frames._pairs,
                                          parse_constant=frames._no_constant)
            dumps.assert_called_once_with(refusal("x" * 1900), sort_keys=True, separators=(",", ":"),
                                          ensure_ascii=False, allow_nan=False)
        with patch.object(frames, "_pairs", wraps=frames._pairs) as pairs:
            self.refused("duplicate_key", frames.decode_control, b'{"k":0,"k":1}')
            pairs.assert_called_once_with([("k", 0), ("k", 1)])
        with patch.object(frames, "_no_constant", wraps=frames._no_constant) as constant:
            self.refused("bad_control", frames.decode_control, b'{"k":-Infinity}')
            constant.assert_called_once_with("-Infinity")

    def test_large_snapshot_has_one_owned_copy_and_no_body_allocation_on_bad_crc(self):
        body = b"\x03" * (1 << 20)
        crc = zlib.crc32(body)
        prefix = HEADER.pack(MAGIC, 3, 5, 4, 1, len(body))
        good = prefix + SLOT.pack(3, 4, len(body), crc) + body
        bad = prefix + SLOT.pack(3, 4, len(body), crc ^ 1) + body
        with patch.object(zlib, "crc32", wraps=zlib.crc32) as checksum:
            self.assertEqual(frames.encode_snapshot(3, 4, body), good)
            self.refused("bad_crc", frames.decode_snapshot, bad)
            self.assertEqual(checksum.call_count, 2)
            self.assertIs(type(checksum.call_args.args[0]), bytes)
        owned = not tracemalloc.is_tracing()
        if owned:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            start = tracemalloc.get_traced_memory()[0]
            self.refused("bad_crc", frames.decode_snapshot, bad)
            self.assertLess(tracemalloc.get_traced_memory()[1] - start, 65536)
            tracemalloc.reset_peak()
            start = tracemalloc.get_traced_memory()[0]
            decoded = frames.decode_snapshot(good)
            self.assertLess(tracemalloc.get_traced_memory()[1] - start, len(body) + 65536)
        finally:
            if owned:
                tracemalloc.stop()
        self.assertIs(type(decoded.body), bytes)
        self.assertEqual(decoded.body, body)
