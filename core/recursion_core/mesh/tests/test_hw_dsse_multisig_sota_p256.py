"""Opt-in P-256 quorum verification and authenticator counter checks."""
from __future__ import annotations

import unittest
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.mesh import (
    E_DSSE_KEY_NOT_HW_ATTESTED,
    E_MULTISIG_BACKEND_UNAVAILABLE,
    E_MULTISIG_THRESHOLD_UNMET,
    MeshError,
    hw_dsse_multisig as dsse,
)
from recursion_core.mesh.tests import test_hw_dsse_multisig as vec
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused

b64 = dsse.b64url_encode_nopad
KEY, DER = bytes.fromhex(vec.GOLDEN_P256_SEC1_HEX), bytes.fromhex(vec.GOLDEN_P256_DER_HEX)
PAE_DER = bytes.fromhex(vec.GOLDEN_P256_PAE_SIG_HEX)
PAE = dsse.dsse_policy_pae(vec.PAYLOAD_TYPE, vec.PAYLOAD, vec._quorum()[1])
TRIPLES = {(KEY, DER, vec.ASSERTION), (KEY, PAE_DER, PAE)}
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _ed25519(pub, sig, message):
    return (pub, sig, message) in vec.GOLDEN_VALID_TRIPLES


def _has_p256() -> bool:
    try:
        return callable(signing.p256_verifier())
    except Refused:
        return False


class _QuorumCase(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(dsse, "_engine", return_value=None))
        self.envelope, record = vec._quorum()
        pins = record.pinned_keys
        self.pin = replace(pins[2], alg="p256", ed25519_pubkey_b64=b64(KEY))
        self.record = replace(record, pinned_keys=(*pins[:2], self.pin))
        self.third = self.envelope["signatures"][2]
        self.third.update(alg="p256", sig_b64=b64(DER))

    def verify(self, envelope=None, record=None, **options):
        record, self.events = record or self.record, []
        options = {"ed25519_verify": _ed25519, "p256_verify_enabled": True, **options}
        return dsse.verify_dsse_multisig(envelope or self.envelope, {record.policy_rsl_entry: record},
                                         plane_b_sink=self.events.append, **options)

    def refused(self, code, *args, **options):
        with self.assertRaises(MeshError) as caught:
            self.verify(*args, **options)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual([(event["code"], event["ok"]) for event in self.events], [(code, False)])

    def fake_p256(self, check=lambda key, sig, message: (key, sig, message) in TRIPLES):
        return patch.object(signing, "p256_verifier", return_value=check)

    def piv(self):
        envelope = deepcopy(self.envelope)
        third = envelope["signatures"][2]
        third.update(authenticator="piv", sig_b64=b64(PAE_DER))
        del third["authenticator_data_b64"], third["client_data_json_b64"]
        pin = replace(self.pin, authenticator="piv")
        return envelope, replace(self.record, pinned_keys=(*self.record.pinned_keys[:2], pin))


class P256QuorumTests(_QuorumCase):
    def test_default_and_inexact_switches_keep_the_refusal(self):
        with self.fake_p256() as probe:
            for value in (False, None, 1, "true"):
                with self.subTest(value=value):
                    self.refused(E_MULTISIG_BACKEND_UNAVAILABLE, p256_verify_enabled=value)
            with self.assertRaises(MeshError) as caught:
                dsse.verify_dsse_multisig(self.envelope, {self.record.policy_rsl_entry: self.record},
                                          ed25519_verify=_ed25519)
            self.assertEqual(caught.exception.code, E_MULTISIG_BACKEND_UNAVAILABLE)
            probe.assert_not_called()

    @unittest.skipUnless(_has_p256(), "requires the P-256 backend")
    def test_live_quorum_passes_and_rejects_malleable_signatures(self):
        receipt = self.verify()
        self.assertEqual(receipt.verified_principals, self.record.principals[:3])
        self.assertEqual(receipt.verified_keyids, tuple(pin.keyid for pin in self.record.pinned_keys))
        self.assertEqual(receipt.verified_sign_counts, tuple((keyid, 1) for keyid in receipt.verified_keyids))
        envelope, record = self.piv()
        receipt = self.verify(envelope, record)
        self.assertEqual(receipt.verified_principals, self.record.principals[:3])
        self.assertEqual([keyid for keyid, _ in receipt.verified_sign_counts], list(receipt.verified_keyids[:2]))

        high = b"\x30\x46" + DER[2:37] + b"\x02\x21\x00" + (N - int.from_bytes(DER[39:], "big")).to_bytes(32, "big")
        flipped = DER[:-1] + bytes([DER[-1] ^ 1])
        for name, sig in (("high S", high), ("padded", b"\x30\x46\x02\x22\x00" + DER[4:]), ("flipped", flipped)):
            with self.subTest(name):
                self.third["sig_b64"] = b64(sig)
                self.refused(E_MULTISIG_THRESHOLD_UNMET)

    def test_missing_backend_is_refused(self):
        with patch.object(signing, "p256_verifier", side_effect=Refused("p256_backend_unavailable")):
            self.refused(E_MULTISIG_BACKEND_UNAVAILABLE)

    def test_an_ed25519_quorum_never_resolves_the_p256_backend(self):
        envelope, record = vec._quorum()
        with self.fake_p256() as probe:
            self.assertEqual(len(self.verify(envelope, record).verified_keyids), 3)
            probe.assert_not_called()

    def test_native_verifier_is_preferred_and_optional(self):
        calls = []

        def native(key, message, sig, prehashed):
            calls.append(prehashed)
            return (key, sig, message) in TRIPLES

        with self.fake_p256() as python:
            with patch.object(dsse, "_engine", return_value=SimpleNamespace(dsse_p256_verify=native)):
                self.assertEqual(len(self.verify().verified_keyids), 3)
            self.assertEqual(calls, [False])
            python.assert_not_called()
            with patch.object(dsse, "_engine", return_value=SimpleNamespace()):
                self.assertEqual(len(self.verify().verified_keyids), 3)
            python.assert_called_once()
        for answer in (1, "yes", None):
            engine = SimpleNamespace(dsse_p256_verify=lambda *args, answer=answer: answer)
            with self.subTest(answer=answer), patch.object(dsse, "_engine", return_value=engine):
                self.refused(E_MULTISIG_THRESHOLD_UNMET)

    def test_signature_shape_is_checked_per_algorithm(self):
        with self.fake_p256(lambda *args: self.fail("unexpected P-256 verification")):
            for sig in (b"\x30" + bytes(72), b"\x31" + DER[1:], bytes(64)):
                with self.subTest(size=len(sig), tag=sig[0]):
                    self.third["sig_b64"] = b64(sig)
                    self.refused(E_MULTISIG_THRESHOLD_UNMET)
            self.third["sig_b64"] = b64(DER)
            self.envelope["signatures"][0]["sig_b64"] = b64(DER)
            self.refused(E_MULTISIG_THRESHOLD_UNMET)


class SignCountTests(_QuorumCase):
    """The counter is read only from assertions whose signature verified."""

    def setUp(self):
        super().setUp()
        self.enterContext(self.fake_p256(lambda *args: True))
        self.keyids = [pin.keyid for pin in self.record.pinned_keys]

    def counted(self, *counts):
        for sig, count in zip(self.envelope["signatures"], counts, strict=True):
            sig["authenticator_data_b64"] = b64(vec.AUTH_DATA[:33] + count.to_bytes(4, "big"))

    def check(self, minimum, verify=lambda *args: True):
        return self.verify(ed25519_verify=verify, min_sign_counts=minimum)

    def test_counter_is_big_endian_and_must_advance(self):
        self.counted(0x01020304, 2**32 - 1, 7)
        expected = tuple(zip(self.keyids, (0x01020304, 2**32 - 1, 7)))
        for minimum in (None, {}, {self.keyids[2]: 6}, {self.keyids[0]: 0x01020303, "hardware:other": 2**32 - 1}):
            self.assertEqual(self.check(minimum).verified_sign_counts, expected)

    def test_rollback_or_repeat_is_refused_for_either_algorithm(self):
        self.counted(5, 5, 5)
        for keyid in (self.keyids[0], self.keyids[2]):
            for previous in (5, 6, 2**32 - 1):
                with self.subTest(keyid=keyid, previous=previous), self.assertRaises(MeshError) as caught:
                    self.check({keyid: previous})
                self.assertEqual(caught.exception.code, E_DSSE_KEY_NOT_HW_ATTESTED)

    def test_zero_counters(self):
        self.counted(0, 0, 0)
        self.assertEqual(self.check(dict.fromkeys(self.keyids, 0)).verified_sign_counts,
                         tuple((keyid, 0) for keyid in self.keyids))
        self.refused(E_DSSE_KEY_NOT_HW_ATTESTED, ed25519_verify=lambda *a: True, min_sign_counts={self.keyids[1]: 1})

    def test_malformed_minimums_fail_closed(self):
        for minimum in ([], 5, {self.keyids[0]: True}, {self.keyids[0]: "0"}, {self.keyids[0]: -1},
                        {self.keyids[0]: 1.0}, {self.keyids[0]: None}):
            with self.subTest(minimum=minimum):
                self.refused(E_DSSE_KEY_NOT_HW_ATTESTED, min_sign_counts=minimum)

    def test_an_unverified_assertion_cannot_report_a_rollback(self):
        self.counted(9, 9, 9)
        forged = deepcopy(self.envelope["signatures"][0])
        forged["authenticator_data_b64"] = b64(vec.AUTH_DATA[:33] + bytes(4))
        self.envelope["signatures"].insert(0, forged)
        receipt = self.check({self.keyids[0]: 8}, lambda key, sig, message: message[33:37] != bytes(4))
        self.assertEqual(receipt.verified_sign_counts, tuple((keyid, 9) for keyid in self.keyids))

    def test_receipt_field_is_backward_compatible(self):
        self.assertEqual(dsse.QuorumVerifyReceipt("e", 2, 2, (), (), "00", 1.0).verified_sign_counts, ())


if __name__ == "__main__":
    unittest.main()
