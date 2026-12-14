"""D43 PR-1: strict Ed25519 pre-check vectors (N1 to N12, F1 small-order forgery, S6 TypeError, M17).

Runs _strict_ok on every interpreter (with or without cryptography), and runs signing.verify live
against pyca cryptography where cryptography is installed.
"""

from __future__ import annotations

import importlib.util
import unittest

from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None

KAT_KEY_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
KAT_SIG_HEX = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)
KAT_KEY = bytes.fromhex(KAT_KEY_HEX)
KAT_SIG = bytes.fromhex(KAT_SIG_HEX)
L = 2 ** 252 + 27742317777372353535851937790883648493

IDENTITY = "01" + "00" * 31
IDENTITY_NEG_ZERO = "01" + "00" * 30 + "80"
ORDER_2 = "ec" + "ff" * 30 + "7f"
ORDER_4_A = "00" * 32
ORDER_4_B = "00" * 31 + "80"
ORDER_8_A = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
ORDER_8_B = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
Y_EQ_P = "ed" + "ff" * 30 + "7f"
Y_EQ_P_PLUS_1 = "ee" + "ff" * 30 + "7f"
OFF_CURVE_Y2 = "02" + "00" * 31
S_EQ_L = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"


def _with_sign_bit(hex32: str) -> str:
    raw = bytearray(bytes.fromhex(hex32))
    raw[31] |= 0x80
    return raw.hex()


class StrictPrecheckUnitTests(unittest.TestCase):
    def test_valid_kat_passes_strict_ok(self) -> None:
        self.assertTrue(signing._strict_ok(KAT_KEY, KAT_SIG))

    def test_n1_n2_noncanonical_s_refused(self) -> None:
        s_valid = int.from_bytes(KAT_SIG[32:], "little")
        sig_s_plus_l = KAT_SIG[:32] + (s_valid + L).to_bytes(32, "little")
        sig_s_eq_l = KAT_SIG[:32] + bytes.fromhex(S_EQ_L)
        sig_s_max = KAT_SIG[:32] + b"\xff" * 32
        for name, sig in (("N1 S+L", sig_s_plus_l), ("N2 S=L", sig_s_eq_l), ("S=2^256-1", sig_s_max)):
            with self.subTest(name=name):
                self.assertFalse(signing._strict_ok(KAT_KEY, sig))

    def test_n3_to_n10_small_order_and_noncanonical_y_refused(self) -> None:
        bad_points = (
            ("N3 identity", IDENTITY),
            ("N5 y=p+1", Y_EQ_P_PLUS_1),
            ("N6 y=p", Y_EQ_P),
            ("N7 order-2", ORDER_2),
            ("N8 x=0 neg", IDENTITY_NEG_ZERO),
            ("N9 order-4a", ORDER_4_A),
            ("N9 order-4b", ORDER_4_B),
            ("N10 order-8a", ORDER_8_A),
            ("N10 order-8a neg", _with_sign_bit(ORDER_8_A)),
            ("N10 order-8b", ORDER_8_B),
            ("N10 order-8b neg", _with_sign_bit(ORDER_8_B)),
        )
        for label, pt_hex in bad_points:
            pt = bytes.fromhex(pt_hex)
            with self.subTest(label=label, pos="A"):
                self.assertFalse(signing._strict_ok(pt, KAT_SIG))
            with self.subTest(label=label, pos="R"):
                self.assertFalse(signing._strict_ok(KAT_KEY, pt + KAT_SIG[32:]))

    def test_n12_malformed_hex_lengths_and_case(self) -> None:
        with self.assertRaises(Refused) as caught:
            signing.verify(KAT_KEY_HEX.upper(), KAT_SIG_HEX, b"")
        self.assertEqual(caught.exception.code, "malformed_public_key")
        self.assertFalse(signing.verify(KAT_KEY_HEX, "00" * 63, b""))
        self.assertFalse(signing.verify(KAT_KEY_HEX, "0" * 129, b""))


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography installed")
class LiveCryptographyStrictTests(unittest.TestCase):
    def test_f1_n3_identity_forgery_refused_by_seam_even_when_pyca_accepts(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        id_key = bytes.fromhex(IDENTITY)
        id_sig = id_key + bytes(32)
        try:
            Ed25519PublicKey.from_public_bytes(id_key).verify(id_sig, b"any message")
            pyca_accepted = True
        except Exception:
            pyca_accepted = False
        self.assertIsInstance(pyca_accepted, bool)
        self.assertFalse(signing.verify(IDENTITY, id_sig.hex(), b"any message"))
        self.assertFalse(signing.verify(IDENTITY, id_sig.hex(), b""))

    def test_all_negative_vectors_and_n11_off_curve_and_m17_no_negative_cache(self) -> None:
        self.assertTrue(signing.verify(KAT_KEY_HEX, KAT_SIG_HEX, b""))
        self.assertFalse(signing.verify(OFF_CURVE_Y2, KAT_SIG_HEX, b""))
        self.assertFalse(signing.verify(KAT_KEY_HEX, KAT_SIG_HEX, b"wrong"))
        self.assertTrue(signing.verify(KAT_KEY_HEX, KAT_SIG_HEX, b""))
        s_valid = int.from_bytes(KAT_SIG[32:], "little")
        self.assertFalse(signing.verify(KAT_KEY_HEX, (KAT_SIG[:32] + (s_valid + L).to_bytes(32, "little")).hex(), b""))
        self.assertFalse(signing.verify(KAT_KEY_HEX, KAT_SIG[:32].hex() + S_EQ_L, b""))
        for pt_hex in (IDENTITY, IDENTITY_NEG_ZERO, ORDER_2, ORDER_4_A, ORDER_4_B,
                       ORDER_8_A, ORDER_8_B, Y_EQ_P, Y_EQ_P_PLUS_1):
            self.assertFalse(signing.verify(pt_hex, KAT_SIG_HEX, b""), pt_hex)
            self.assertFalse(signing.verify(KAT_KEY_HEX, pt_hex + KAT_SIG[32:].hex(), b""), pt_hex)

    def test_s6_non_bytes_message_raises_type_error_and_bytes_like_accepted(self) -> None:
        for bad in (5, "abc", None, [1, 2]):
            with self.subTest(bad=type(bad).__name__), self.assertRaises(TypeError):
                signing.verify(KAT_KEY_HEX, KAT_SIG_HEX, bad)
        self.assertTrue(signing.verify(KAT_KEY_HEX, KAT_SIG_HEX, b""))
        self.assertTrue(signing.verify(KAT_KEY_HEX, KAT_SIG_HEX, bytearray(b"")))
        self.assertTrue(signing.verify(KAT_KEY_HEX, KAT_SIG_HEX, memoryview(b"")))


if __name__ == "__main__":
    unittest.main()
