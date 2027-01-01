"""Hardware and post-quantum principals: key pins, signature routing and WebAuthn sign-offs."""

from __future__ import annotations

import json
import unittest
from hashlib import sha256
from unittest import mock

from recursion_core.approvals import principal_registry
from recursion_core.approvals.effect_card import _encode
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused

HUMAN, CARD, SITE, RP = "human:reviewer", "sha256:" + "a" * 64, "https://mesh.example", "mesh.example"
OVERLAP, REFUSED = principal_registry.E_PRINCIPAL_KEYSTORE_OVERLAP, principal_registry.E_CARD_AGENT_APPROVER
P256_KEY = bytes.fromhex("025b36890dacbd7c9a96bb74a1ee28b3d2d75b72e09a20ef25cf8e6fd8a9f0350d")
DER = b"\x30\x06\x02\x01\x01\x02\x01\x01"
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


class Word(str):
    """Text in every way but its type."""


def _live(name: str) -> bool:
    try:
        return callable(getattr(signing, name)())
    except Refused:
        return False


def p256_signer():
    """A fresh P-256 key: its compressed bytes, its uncompressed bytes and a low-S signer."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    private = ec.generate_private_key(ec.SECP256R1())

    def sign(message: bytes) -> bytes:
        r, s = utils.decode_dss_signature(private.sign(message, ec.ECDSA(hashes.SHA256())))
        return utils.encode_dss_signature(r, min(s, N - s))

    point = private.public_key().public_bytes
    return (point(Encoding.X962, PublicFormat.CompressedPoint), point(Encoding.X962, PublicFormat.UncompressedPoint), sign)


class RegistryCase(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = principal_registry.PrincipalRegistry()

    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def message(self, nonce: str = "n1") -> bytes:
        return self.registry.signoff_message(HUMAN, CARD, "approve", nonce, issued_at_ms=100)

    def sign_off(self, sig: bytes, nonce: str = "n1", **extra) -> dict:
        return self.registry.verify_human_signoff(
            principal_id=HUMAN, card_digest=CARD, decision="approve", nonce=nonce, sig_b64u=_encode(sig),
            user_presence_attested=True, issued_at_ms=100, now_ms=100, **extra)


class RegistrationTests(RegistryCase):
    def test_each_algorithm_pins_exact_key_bytes(self) -> None:
        good = {"ed25519": [b"e" * 32], "ml-dsa-65": [b"m" * 1952],
                "p256": [P256_KEY, b"\x03" + b"p" * 32, b"\x04" + b"q" * 64]}
        for alg, keys in good.items():
            for index, raw in enumerate(keys):
                name = f"human:{alg}-{index}"
                record = self.registry.register_human(name, _encode(raw), key_alg=alg)
                self.assertEqual((record.key_alg, record.rp_id, record.expected_site), (alg, None, None))
                self.assertTrue(record.key_id.startswith(alg + ":"))
                self.assertEqual(self.registry.trusted_approvers()[name], (alg, _encode(raw)))
        bad = {"ed25519": [b"e" * 31, b"e" * 33], "ml-dsa-65": [b"m" * 1951, b"m" * 1953, b"m" * 32],
               "p256": [b"\x04" + b"p" * 32, b"\x02" + b"p" * 64, b"\x06" + b"p" * 64, b"\0" * 33, b"p" * 32, b""]}
        for alg, keys in bad.items():
            for raw in keys:
                with self.subTest(alg=alg, size=len(raw)):
                    self.refused(OVERLAP, self.registry.register_human, "human:bad", _encode(raw), key_alg=alg)
        self.assertIsNone(self.registry.get_human("human:bad"))

    def test_algorithm_is_an_exact_known_word(self) -> None:
        for alg in (Word("p256"), Word("ed25519"), "P256", "ml-dsa-44", "", None, ["p256"]):
            with self.subTest(alg=alg):
                self.refused(OVERLAP, self.registry.register_human, HUMAN, _encode(P256_KEY), key_alg=alg)
        for key in (None, _encode(P256_KEY) + "=", Word(_encode(P256_KEY)), "\u00e9" * 44):
            self.refused(OVERLAP, self.registry.register_human, HUMAN, key, key_alg="p256")

    def test_one_p256_point_is_one_key_in_either_encoding(self) -> None:
        x, even, odd = b"p" * 32, b"y" * 31 + b"\x02", b"y" * 31 + b"\x03"
        for first, second in ((b"\x02" + x, b"\x04" + x + even), (b"\x04" + x + odd, b"\x03" + x)):
            registry = principal_registry.PrincipalRegistry()
            registry.register_agent("agent:a", _encode(first), key_alg="p256")
            self.refused(OVERLAP, registry.register_human, HUMAN, _encode(second), key_alg="p256")
            self.refused(OVERLAP, registry.register_human, HUMAN, _encode(second), key_alg="p256", key_id_override="x")

    def test_site_binding_is_whole_and_part_of_the_pin(self) -> None:
        key = _encode(P256_KEY)
        for binding in (dict(rp_id=RP), dict(expected_site=SITE), dict(rp_id="", expected_site=SITE),
                        dict(rp_id=RP, expected_site=Word(SITE)), dict(rp_id=b"x", expected_site=SITE)):
            with self.subTest(binding=binding):
                self.refused(OVERLAP, self.registry.register_human, HUMAN, key, key_alg="p256", **binding)
        bound = dict(key_alg="p256", hardware_backed=True, rp_id=RP, expected_site=SITE)
        record = self.registry.register_human(HUMAN, key, **bound)
        self.assertEqual((record.rp_id, record.expected_site), (RP, SITE))
        self.assertEqual(self.registry.register_human(HUMAN, key, **bound), record)
        self.refused(OVERLAP, self.registry.register_human, HUMAN, key, key_alg="p256", hardware_backed=True)


class RoutingTests(RegistryCase):
    def test_each_algorithm_reaches_only_its_own_verifier(self) -> None:
        cases = {"ed25519": (b"e" * 32, b"s" * 64), "ml-dsa-65": (b"m" * 1952, b"s" * 3309), "p256": (P256_KEY, DER)}
        for alg, (key, sig) in cases.items():
            self.registry = principal_registry.PrincipalRegistry()
            self.registry.register_human(HUMAN, _encode(key), key_alg=alg)
            checks = {"ml-dsa-65": mock.Mock(return_value=True), "p256": mock.Mock(return_value=True)}
            with (self.subTest(alg=alg), mock.patch.object(signing, "verify", return_value=True) as ed25519,
                  mock.patch.object(signing, "mldsa65_verifier", return_value=checks["ml-dsa-65"]),
                  mock.patch.object(signing, "p256_verifier", return_value=checks["p256"])):
                self.assertTrue(self.registry.verify_bytes(HUMAN, _encode(sig), b"m"))
                self.assertEqual(self.sign_off(sig)["principal_id"], HUMAN)
                called = {"ed25519": ed25519, **checks}
                self.assertEqual({name for name, check in called.items() if check.called}, {alg})
                raw = (key.hex(), sig.hex()) if alg == "ed25519" else (key, sig)
                self.assertEqual(called[alg].call_args_list[0].args, (*raw, b"m"))
                for wrong in {b"s" * 64, b"s" * 3309, DER, b"\x30" * 7, b"\x30" * 73, b"\x31" + DER[1:]} - {sig}:
                    self.assertFalse(self.registry.verify_bytes(HUMAN, _encode(wrong), b"m"))
                self.assertEqual(called[alg].call_count, 2)

    def test_missing_backend_or_truthy_answer_is_a_refusal(self) -> None:
        self.registry.register_human(HUMAN, _encode(P256_KEY), key_alg="p256")
        with mock.patch.object(signing, "p256_verifier", side_effect=Refused("p256_backend_unavailable")):
            self.assertFalse(self.registry.verify_bytes(HUMAN, _encode(DER), b"m"))
            self.refused(REFUSED, self.sign_off, DER)
        with mock.patch.object(signing, "p256_verifier", return_value=lambda *args: 1):
            self.refused(REFUSED, self.sign_off, DER)
        self.assertFalse(self.registry._consumed_signoffs)

    @unittest.skipUnless(_live("mldsa65_verifier"), "requires the ML-DSA-65 backend")
    def test_live_mldsa65_sign_off(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        private = MLDSA65PrivateKey.generate()
        self.registry.register_human(HUMAN, _encode(private.public_key().public_bytes_raw()), key_alg="ml-dsa-65")
        sig = private.sign(self.message())
        self.refused(REFUSED, self.sign_off, sig, nonce="n2")
        self.assertEqual(self.sign_off(sig)["card_digest"], CARD)
        self.refused(REFUSED, self.sign_off, sig)

    @unittest.skipUnless(_live("p256_verifier"), "requires the P-256 backend")
    def test_live_p256_sign_off_in_both_key_encodings(self) -> None:
        compressed, full, sign = p256_signer()
        for key in (compressed, full):
            self.registry = principal_registry.PrincipalRegistry()
            self.registry.register_human(HUMAN, _encode(key), key_alg="p256")
            self.refused(REFUSED, self.sign_off, sign(self.message("n2")))
            self.assertEqual(self.sign_off(sign(self.message()))["card_digest"], CARD)


class WebAuthnTests(RegistryCase):
    def setUp(self) -> None:
        super().setUp()
        self.verifier = mock.Mock(return_value=True)
        self.pin()

    def pin(self, key: bytes = P256_KEY, **changed) -> None:
        self.registry = principal_registry.PrincipalRegistry()
        self.registry.register_human(HUMAN, _encode(key), **{
            "key_alg": "p256", "hardware_backed": True, "rp_id": RP, "expected_site": SITE, **changed})

    def assertion(self, *, rp=RP, flags=5, count=7, tail=b"", drop=(), nonce="n1", **client) -> dict:
        auth = sha256(rp.encode()).digest() + bytes([flags]) + count.to_bytes(4, "big") + tail
        data = {"type": "webauthn.get", "challenge": _encode(sha256(self.message(nonce)).digest()), "origin": SITE,
                "crossOrigin": False, **client}
        raw = json.dumps({name: value for name, value in data.items() if name not in drop}).encode()
        return {"authenticatorData": _encode(auth), "clientDataJSON": _encode(raw)}

    def submit(self, assertion, **extra) -> dict:
        return self.sign_off(DER, webauthn_assertion=assertion, **{"verifier": self.verifier, **extra})

    def test_verified_bytes_are_the_assertion(self) -> None:
        assertion = self.assertion()
        self.assertEqual(self.submit(assertion)["sign_count"], 7)
        auth, client = (principal_registry._decode(assertion[name]) for name in ("authenticatorData", "clientDataJSON"))
        self.verifier.assert_called_once_with(P256_KEY.hex(), DER.hex(), auth + sha256(client).digest())
        self.refused(REFUSED, self.submit, assertion)
        self.assertEqual(self.submit(self.assertion(nonce="n2", flags=0x85, tail=b"ext"), nonce="n2")["sign_count"], 7)
        self.assertEqual(self.submit(self.assertion(nonce="n3", drop=("crossOrigin",)), nonce="n3")["sign_count"], 7)

    def test_every_binding_is_enforced_before_the_signature(self) -> None:
        good = self.assertion()
        short = _encode(principal_registry._decode(good["authenticatorData"])[:36])
        cases = {"relying party": self.assertion(rp="other.example"), "no presence": self.assertion(flags=4),
                 "no verification": self.assertion(flags=1), "type": self.assertion(type="webauthn.create"),
                 "site": self.assertion(origin="https://other.example"), "cross-site": self.assertion(crossOrigin=True),
                 "cross-site 0": self.assertion(crossOrigin=0), "cross-site null": self.assertion(crossOrigin=None),
                 "challenge": self.assertion(challenge=_encode(bytes(32))), "other nonce": self.assertion(nonce="n2"),
                 "no challenge": self.assertion(drop=("challenge",)), "short": {**good, "authenticatorData": short},
                 "not JSON": {**good, "clientDataJSON": _encode(b"{")}, "list": {**good, "clientDataJSON": _encode(b"[]")},
                 "padding": {**good, "clientDataJSON": good["clientDataJSON"] + "="}, "extra": {**good, "x": 1},
                 "bytes": {**good, "authenticatorData": b"x" * 50}, "missing": {"clientDataJSON": good["clientDataJSON"]},
                 "empty": {}, "not a mapping": [], "omitted": None}
        for name, assertion in cases.items():
            with self.subTest(name):
                self.refused(REFUSED, self.submit, assertion)
        self.verifier.assert_not_called()
        self.assertFalse(self.registry._consumed_signoffs)
        self.assertEqual(self.submit(good)["principal_id"], HUMAN)

    def test_counter_must_advance(self) -> None:
        for minimum in (7, 8, 2**32 - 1, -1, True, "6", 6.0):
            with self.subTest(minimum=minimum):
                self.refused(REFUSED, self.submit, self.assertion(), min_sign_count=minimum)
        self.assertEqual(self.submit(self.assertion(), min_sign_count=6)["sign_count"], 7)
        zero = self.assertion(nonce="n2", count=0)
        self.assertEqual(self.submit(zero, nonce="n2", min_sign_count=0)["sign_count"], 0)

    def test_an_assertion_needs_a_pinned_site(self) -> None:
        self.pin(rp_id=None, expected_site=None)
        self.refused(REFUSED, self.submit, self.assertion())
        self.refused(REFUSED, self.submit, None, min_sign_count=1)
        self.assertNotIn("sign_count", self.submit(None))
        self.pin(hardware_backed=False)
        self.assertNotIn("sign_count", self.submit(None))

    @unittest.skipUnless(_live("p256_verifier"), "requires the P-256 backend")
    def test_live_p256_assertion(self) -> None:
        key, _, sign = p256_signer()
        self.pin(key)
        assertion = self.assertion()
        auth, client = (principal_registry._decode(assertion[name]) for name in ("authenticatorData", "clientDataJSON"))
        sig = sign(auth + sha256(client).digest())
        for bad, sent in ((sign(self.message()), assertion), (sig, self.assertion(count=8))):
            self.refused(REFUSED, self.sign_off, bad, webauthn_assertion=sent)
        self.assertEqual(self.sign_off(sig, webauthn_assertion=assertion, min_sign_count=6)["sign_count"], 7)


if __name__ == "__main__":
    unittest.main()
