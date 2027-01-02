"""Strict P-256 verification behind the lazy signing seam.

Backend-state tests run in a fresh interpreter, so a backend resolved by another test never leaks in.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from unittest import mock

from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.tests.test_lazy_backend import ENTRY, _run_py

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
# The known answer of native/crates/csl-crypto-jcs/src/dsse_multisig.rs (RFC 6979, low S).
KEY = bytes.fromhex("025b36890dacbd7c9a96bb74a1ee28b3d2d75b72e09a20ef25cf8e6fd8a9f0350d")
SIG = bytes.fromhex("3045022100b1bf0ac5634c73d230bb4f60bc1504c48a0cd09ed75bc034792dcc74c9f9a1d6"
                    "022067f867ed8a98fd064280f73e4e5341f71c9c9b2efa59839a4f2661d535f8598c")
CLIENT = (b'{"type":"webauthn.get","challenge":"HK9_D8X4qAh0vp-Otx8uxB4Gv3Y1-5CYyVBZpEQ1kE4",'
          b'"origin":"https://mesh.example","crossOrigin":false}')
MESSAGE = (hashlib.sha256(b"mesh.example").digest() + b"\x05\x00\x00\x00\x01" + hashlib.sha256(CLIENT).digest())
DIGEST = hashlib.sha256(MESSAGE).digest()
R, S = int.from_bytes(SIG[5:37], "big"), int.from_bytes(SIG[39:], "big")
REPORT_KEYS = {"ed25519_verify", "p256_verify", "mldsa65_verify", "signing"}
PROBE = (
    "out = {'avail': signing.backend_available(), 'sota': signing.sota_auth_report(), "
    "'report': sorted(signing.backend_report())}\n"
    "try:\n    signing.p256_verifier(); out['p256'] = 'ok'\n"
    "except Refused as exc:\n    out['p256'] = exc.code\n"
    "print(json.dumps(out))\n"
)
IMPORTS = ("import json, sys\nfrom recursion_core.plugin_security import signing\n"
           "from recursion_core.plugin_security.errors import Refused\n")


def der(r: int, s: int) -> bytes:
    """Minimal DER of two non-negative integers, built without any backend."""
    body = b""
    for value in (r, s):
        raw = value.to_bytes(value.bit_length() // 8 + 1, "big")
        body += bytes([2, len(raw)]) + raw
    return bytes([0x30, len(body)]) + body


def uncompressed() -> bytes:
    p = 2**256 - 2**224 + 2**192 + 2**96 - 1
    b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    x = int.from_bytes(KEY[1:], "big")
    y = pow((x * x * x - 3 * x + b) % p, (p + 1) // 4, p)
    return b"\x04" + KEY[1:] + (y if y & 1 == KEY[0] & 1 else p - y).to_bytes(32, "big")


class LazyStateTests(unittest.TestCase):
    def state(self, before: str = "", after: str = "") -> dict:
        done = _run_py(before + IMPORTS + after + PROBE)
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout)
        self.assertEqual(data["report"], ["ed25519_verify", "mldsa65_verify", "setting", "signing"])
        self.assertEqual(set(data["sota"]), REPORT_KEYS)
        self.assertTrue(all(type(value) is str for value in data["sota"].values()))
        return data

    def test_importing_every_entry_module_loads_no_cryptography(self) -> None:
        names = (*ENTRY, "recursion_core.approvals.principal_registry", "recursion_core.mesh.hw_dsse_multisig")
        done = _run_py("import json, sys\nfor name in sys.argv[1:]: __import__(name)\n"
                       "print(json.dumps([m for m in sys.modules if m.split('.')[0] == 'cryptography']))", *names)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "[]"), done.stderr)

    def test_missing_cryptography_is_a_typed_refusal(self) -> None:
        data = self.state("import sys\nsys.modules['cryptography'] = None\n")
        self.assertEqual((data["avail"], data["p256"]), (False, "p256_backend_unavailable"))
        self.assertEqual(data["sota"]["p256_verify"], "unavailable: p256_backend_unavailable")

    def test_verify_only_backend_refuses_p256(self) -> None:
        data = self.state(after="signing.configure(signing.STDLIB)\n")
        self.assertEqual(data["p256"], "p256_refused_verify_only_backend")

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography installed")
    def test_live_backend(self) -> None:
        live = self.state()
        self.assertEqual((live["avail"], live["p256"], live["sota"]["p256_verify"]), (True, "ok", "cryptography"))

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography installed")
    def test_first_verification_loads_nothing_after_resolution(self) -> None:
        code = (IMPORTS + "check = signing.p256_verifier()\nbefore = set(sys.modules)\n"
                f"ok = check(bytes.fromhex('{KEY.hex()}'), bytes.fromhex('{SIG.hex()}'), bytes.fromhex('{MESSAGE.hex()}'))\n"
                "print(json.dumps([ok, sorted(set(sys.modules) - before)]))\n")
        done = _run_py(code)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), [True, []])


class SelfTestTests(unittest.TestCase):
    """A curve verifier that is wrong in any one way is refused and never handed out."""

    def resolved(self, *p256) -> signing._Resolved:
        loaded = (lambda key, sig, message: message == b"", (object, object), None, "99.0", *p256)
        with (mock.patch.object(signing, "_load_cryptography", return_value=loaded),
              mock.patch.dict("os.environ", RECURSION_NATIVE="0")):
            return signing._build(signing.AUTO)

    def test_a_loader_without_a_curve_keeps_ed25519(self) -> None:
        found = self.resolved()
        self.assertEqual((found.refusal, found.p256, found.p256_refusal), (None, None, "p256_backend_unavailable"))

    def test_a_wrong_verifier_fails_alone(self) -> None:
        def strict(key, sig, message, prehashed=False):
            return key == KEY and sig == SIG and message == (DIGEST if prehashed else MESSAGE)

        def boom(*args, **kwargs):
            raise RuntimeError("boom")

        self.assertIs(self.resolved(strict).p256, strict)
        high, padded = der(R, N - S), b"\x30\x46\x02\x22\x00" + SIG[4:]
        faults = {"yes": lambda *a, **k: True, "no": lambda *a, **k: False, "raises": boom,
                  "high S": lambda k, s, m, prehashed=False: s == high or strict(k, s, m, prehashed),
                  "padded": lambda k, s, m, prehashed=False: s == padded or strict(k, s, m, prehashed),
                  "no prehash": lambda k, s, m, prehashed=False: not prehashed and strict(k, s, m)}
        for name, fault in faults.items():
            with self.subTest(name):
                found = self.resolved(fault)
                self.assertIsNone(found.p256)
                self.assertIsNotNone(found.verify)
                with mock.patch.object(signing, "_resolve", return_value=found), self.assertRaises(Refused) as caught:
                    signing.p256_verifier()
                self.assertEqual(caught.exception.code, "verifier_self_test_failed")


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography installed")
class StrictVerdictTests(unittest.TestCase):
    def setUp(self) -> None:
        self.check = signing.p256_verifier()

    def test_golden_vector_passes_both_encodings_and_both_message_forms(self) -> None:
        for key in (KEY, uncompressed()):
            self.assertIs(self.check(key, SIG, MESSAGE), True)
            self.assertIs(self.check(key, SIG, DIGEST, prehashed=True), True)
        self.assertIs(self.check(KEY, SIG, DIGEST), False)
        for message in (MESSAGE, DIGEST[:31], DIGEST + b"\0", b""):
            self.assertIs(self.check(KEY, SIG, message, prehashed=True), False)

    def test_high_s_is_refused_although_the_curve_equation_holds(self) -> None:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        high = der(R, N - S)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), KEY).verify(high, MESSAGE, ec.ECDSA(hashes.SHA256()))
        self.assertEqual(der(R, S), SIG)
        self.assertIs(self.check(KEY, high, MESSAGE), False)
        self.assertIs(self.check(KEY, high, DIGEST, prehashed=True), False)

    def test_noncanonical_der_and_scalar_bounds(self) -> None:
        cases = {"padded r": b"\x30\x46\x02\x22\x00" + SIG[4:], "long length": b"\x30\x81" + SIG[1:],
                 "trailing": SIG + b"\0", "short": SIG[:-1], "empty": b"", "tag": b"\x31" + SIG[1:],
                 "raw": SIG[5:37] + SIG[39:], "r zero": der(0, S), "s zero": der(R, 0), "r order": der(N, S),
                 "r above order": der(R + N, S), "s half plus one": der(R, N // 2 + 1)}
        for name, sig in cases.items():
            with self.subTest(name):
                self.assertIs(self.check(KEY, sig, MESSAGE), False)

    def test_malformed_keys_are_a_plain_no(self) -> None:
        full = uncompressed()
        for key in (b"", KEY[:-1], KEY + b"\0", b"\x04" + KEY[1:], b"\x02" + full[1:], b"\x06" + full[1:],
                    b"\0" * 33, b"\x02" + b"\xff" * 32, full[:-1] + bytes([full[-1] ^ 1]), b"\x03" + KEY[1:]):
            with self.subTest(key=key.hex()[:8], size=len(key)):
                self.assertIs(self.check(key, SIG, MESSAGE), False)


if __name__ == "__main__":
    unittest.main()
