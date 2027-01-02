"""Check the wheel's compact-frame recognizer against the full Python parser."""

import hashlib
import importlib.util
import os
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from recursion_core import _native
from recursion_core.events import compliance_export as export
from recursion_core.plugin_security import _native_dispatch as dispatch

SEAL, VERIFY = "compliance_seal_jsonl", "dsse_p256_verify"
# Same WebAuthn assertion as dsse_multisig.rs, including the exact client JSON.
KEY = bytes.fromhex("025b36890dacbd7c9a96bb74a1ee28b3d2d75b72e09a20ef25cf8e6fd8a9f0350d")
AUTH = bytes.fromhex("4277ca2f977b73756ae557d455a1a3f1b0b8eeca813a322f63fc51a0474b359b0500000001")
CLIENT = (b'{"type":"webauthn.get","challenge":"HK9_D8X4qAh0vp-Otx8uxB4Gv3Y1-5CYyVBZpEQ1kE4",'
          b'"origin":"https://mesh.example","crossOrigin":false}')
MESSAGE = AUTH + hashlib.sha256(CLIENT).digest()
DER = bytes.fromhex("3045022100b1bf0ac5634c73d230bb4f60bc1504c48a0cd09ed75bc034792dcc74c9f9a1d6"
                    "022067f867ed8a98fd064280f73e4e5341f71c9c9b2efa59839a4f2661d535f8598c")
HIGH = b"\x30\x46" + DER[2:37] + bytes.fromhex(
    "02210098079811756702fabd7f08c1b1acbe08a04a5f7eacbe1aeaa49368edc66acbc5")
PADDED = b"\x30\x46\x02\x22\0" + DER[4:]


def frame(payload=b"{}", keys=(), sig=bytes(64)):
    signatures = [dict(keyid=k, sig=export._b64(sig)) for k in keys]
    return export._line(dict(payloadType=export._PT, payload=export._b64(payload), signatures=signatures), "run")


def outcome(data):
    try:
        return export._compute_seal(data)
    except Exception as exc:
        return type(exc), getattr(exc, "code", None), str(exc), exc.__suppress_context__


def reference(data):
    with patch.dict(os.environ, RECURSION_NATIVE="0"):
        return outcome(data)


class SealParity(unittest.TestCase):
    def test_exports_and_selection(self):
        with patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="0"):
            wheel = _native.probe()
            if os.environ.get("RECURSION_REQUIRE_NATIVE") == "1":
                self.assertIsNotNone(wheel)
            for name in (SEAL, VERIFY):
                expected = getattr(wheel, name) if wheel else dispatch._PURE[name]
                self.assertIs(dispatch.impl(name), expected)
        with patch.dict(os.environ, RECURSION_NATIVE="0"), patch.object(_native, "probe", side_effect=AssertionError):
            for name in (SEAL, VERIFY):
                self.assertIs(dispatch.impl(name), dispatch._PURE[name])

    def check_seal(self, data):
        expected = reference(data)
        self.assertIsInstance(expected, dict)
        self.assertEqual(export._compute_seal(data), expected)
        self.assertEqual(dispatch.impl(SEAL)(data), tuple(expected[k] for k in
                         ("line_count", "first_digest", "last_digest", "seal")))

    def test_compact_frames(self):
        first, last = frame(), frame(b"x", ("agent:A._-09", "host:B"))
        for data in (b"", first, first + last, last + first, frame(bytes(range(1, 256)))):
            self.check_seal(data)
        for count in (9, 10, 99, 100, 999, 1000):
            self.check_seal(first * (count - 1) + last)
        for tail in (0, 1, 2, 3):
            self.check_seal(frame(b"x" * (tail + 1), ("k",), b"\xff" * 63 + bytes([tail])))
        self.check_seal(frame(keys=tuple(map(str, range(64)))))

    def test_ten_thousand_lines(self):
        data = b"".join(frame(b'{"seq":%d,"value":"abcdefghijklmnopqrstuvwxyz"}' % i) for i in range(10000))
        self.assertGreater(len(data), 1 << 20)
        self.check_seal(data)
        if os.environ.get("RECURSION_NATIVE_BENCH") == "1":
            for mode in ("0", "auto"):
                with patch.dict(os.environ, RECURSION_NATIVE=mode, RECURSION_NATIVE_SHADOW="0"):
                    export._compute_seal(data)
                    samples = []
                    for _ in range(7):
                        start = time.perf_counter_ns()
                        result = export._compute_seal(data)
                        samples.append((time.perf_counter_ns() - start) / 1e6)
                    self.assertEqual(result["line_count"], 10000)
                    print(f"{_native.build_tag()} mode={mode} {len(data)} bytes median={sorted(samples)[3]:.3f} ms")

    def test_rejections_preserve_error_and_precedence(self):
        row = frame()
        bad = [row[:-1], row[:-1] + b"\r\n", row + b"\0\n", b"\n", b"bad\n\r", b"bad\nno-lf",
               b"{}\n", b"null\n", b"\xff\n", row.replace(b"in-toto", b"IN-toto"), row.replace(b'":', b'": '),
               frame(keys=("a", "b", "a")), frame(keys=("a",)).replace(b"AA==", b"AB=="),
               frame(keys=("a",), sig=b""), frame(keys=("a\0",)), frame(keys=("a b", "a b"), sig=b"x")]
        bad += [row.replace(b"e30=", p) for p in (b"", b"a", b"YB==", b"e31=", b"e30==", b"YQ=A", b"e3!=", b"e3-=")]
        bad += [frame(b"x" * i + nul + b"q") for i in range(6) for nul in (b"\0", b"\\u0000")]
        for i, line in enumerate(bad):
            with self.subTest(case=i):
                data = row * 60 + line
                expected = reference(data)
                self.assertIsInstance(expected, tuple)
                self.assertIsNone(dispatch.impl(SEAL)(data))
                self.assertEqual(outcome(data), expected)

    def test_valid_slow_forms(self):
        for line in (frame(keys=("one",), sig=b"x"), frame(keys=("a b",)), frame(keys=("\u2603",), sig=DER),
                     frame(keys=tuple(map(str, range(65))))):
            data = frame() * 60 + line + frame(b"xyz")
            self.assertIsNone(dispatch.impl(SEAL)(data))
            expected = reference(data)
            self.assertIsInstance(expected, dict)
            self.assertEqual(export._compute_seal(data), expected)

    def test_only_exact_large_bytes_use_seam(self):
        class Derived(bytes):
            pass

        data = frame(b"x" * 3015)
        self.assertEqual(len(data), 4096)
        expected = reference(data)
        with patch.dict(os.environ, RECURSION_NATIVE="auto"), patch.object(export, "_try_native_seal", return_value=None) as get:
            for buf in (Derived(data), bytearray(data), data[:-1], frame()):
                self.assertEqual(outcome(buf), reference(buf))
            self.assertEqual(reference(data), expected)
            get.assert_not_called()
            self.assertEqual(export._compute_seal(data), expected)
            get.assert_called_once_with(data)

    def test_native_summary_bypasses_python_and_shadow_compares(self):
        data = frame() * 60
        expected = reference(data)
        with patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="0"):
            wheel = _native.probe()
            if wheel is None:
                self.assertEqual(export._compute_seal(data), expected)
                return
            with patch.object(export, "_validate_line", side_effect=AssertionError("unexpected Python scan")):
                self.assertEqual(export._compute_seal(data), expected)
            with (patch.dict(os.environ, RECURSION_NATIVE_SHADOW="1"),
                  patch.multiple(dispatch, _SHADOW_DISABLED=False, _DIAGNOSTICS={}, _LAST_SHADOW_DIVERGENCE=None),
                  patch.object(wheel, SEAL, return_value=(0, None, None, "0" * 64)),
                  self.assertRaises(dispatch.NativeDispatchError) as caught):
                export._compute_seal(data)
            self.assertEqual(caught.exception.code, dispatch.E_NATIVE_SHADOW_DIVERGENCE)

    def test_missing_wheel(self):
        data = frame() * 60
        expected = reference(data)
        with patch.dict(sys.modules, {_native.MODULE: None}), patch.dict(os.environ, RECURSION_NATIVE="auto"):
            self.assertEqual(export._compute_seal(data), expected)
            self.assertIs(dispatch.impl(SEAL), dispatch._PURE[SEAL])

    def test_cold_import(self):
        script = """
import sys
from unittest.mock import patch
from recursion_core.events import compliance_export as export
with patch.object(export, '_try_native_seal', side_effect=AssertionError):
    export._compute_seal(b"")
assert 'cryptography' not in sys.modules
assert 'csl_recursion_native' not in sys.modules
"""
        flags = ["-X", "gil=0"] if _native.free_threaded_build() else []
        subprocess.run([sys.executable, "-B", *flags, "-c", script], check=True, timeout=30)

    def test_cold_seal_peak_memory(self):
        case = ("recursion_core.events.tests.test_compliance_export_streaming_rex_contracts."
                "StreamingComplianceTests.test_seal_peak_memory")
        flags = ["-X", "gil=0"] if _native.free_threaded_build() else []
        env = dict(os.environ, RECURSION_NATIVE="auto")
        subprocess.run([sys.executable, "-B", *flags, "-m", "unittest", case],
                       env=env, check=True, timeout=60)


class P256Parity(unittest.TestCase):
    def test_assertion_and_prehashed(self):
        verify = dispatch.impl(VERIFY)
        if verify is dispatch._PURE[VERIFY] and importlib.util.find_spec("cryptography") is None:
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                verify(KEY, MESSAGE, DER)
            self.assertEqual(caught.exception.code, "E_MULTISIG_BACKEND_UNAVAILABLE")
            return
        self.assertIs(verify(KEY, MESSAGE, DER), True)
        for message, prehashed in ((MESSAGE, False), (hashlib.sha256(MESSAGE).digest(), True)):
            for signature in (DER, HIGH, PADDED, DER[5:37] + DER[-32:], DER[:-1], b""):
                with self.subTest(prehashed=prehashed, signature=signature):
                    self.assertIs(verify(pubkey=KEY, message=message, sig=signature, prehashed=prehashed), signature == DER)
            self.assertIs(verify(b"", message, DER, prehashed), False)
        self.assertIs(verify(KEY, MESSAGE, DER, True), False)
        self.assertIs(verify(KEY, bytes(4096), DER), False)
        self.assertIs(verify(bytearray(KEY), memoryview(MESSAGE), bytearray(DER)), True)

    def test_unavailable(self):
        with patch.dict(os.environ, RECURSION_NATIVE="0"), patch.dict(sys.modules, {"cryptography": None}):
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                dispatch.impl(VERIFY)(KEY, MESSAGE, DER)
            self.assertEqual(caught.exception.code, "E_MULTISIG_BACKEND_UNAVAILABLE")
        with (patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="1"),
              patch.dict(sys.modules, {"cryptography": None})):
            if _native.probe() is not None:
                self.assertIs(dispatch.impl(VERIFY)(KEY, MESSAGE, DER), True)

    def test_bounds(self):
        verify = dispatch.impl(VERIFY)
        for args, code in (((bytes(66), MESSAGE, DER), "E_SIG_LEN"), ((KEY, MESSAGE, bytes(73)), "E_SIG_LEN"),
                           ((KEY, bytes((1 << 20) + 65), DER), "E_ALLOC_BOUND")):
            with self.assertRaises((RuntimeError, ValueError)) as caught:
                verify(*args)
            self.assertEqual(caught.exception.code, code)
        with self.assertRaises(TypeError):
            verify(KEY, MESSAGE, DER, 1)


if __name__ == "__main__":
    unittest.main()
