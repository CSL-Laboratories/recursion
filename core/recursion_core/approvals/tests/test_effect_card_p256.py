"""P-256 hardware keys on effect cards and approvals, and the WebAuthn assertion helper.

The curve arithmetic below is a test oracle: real signatures are made and checked on hosts that have no
cryptography package, and the signing seam is patched whether or not it already offers P-256.
"""

import base64
import copy
import hashlib
import json
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest import mock

from recursion_core.approvals import _p256_card as p
from recursion_core.approvals import effect_card as c
from recursion_core.approvals.tests import test_effect_card as base
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
AGENT_D, HUMAN_D = 0xA11CE, 0xB0B5
BAD, SCHEMA, AGENT = "E_CARD_BAD_SIGNATURE", "E_CARD_SCHEMA_VIOLATION", "E_CARD_AGENT_APPROVER"
RP, SITE = "approvals.example", "https://approvals.example"
# The known answer of native/crates/csl-crypto-jcs/src/dsse_multisig.rs.
KAT_KEY = bytes.fromhex("025b36890dacbd7c9a96bb74a1ee28b3d2d75b72e09a20ef25cf8e6fd8a9f0350d")
KAT_DER = bytes.fromhex("3045022100b1bf0ac5634c73d230bb4f60bc1504c48a0cd09ed75bc034792dcc74c9f9a1d6"
                        "022067f867ed8a98fd064280f73e4e5341f71c9c9b2efa59839a4f2661d535f8598c")
KAT_MSG = bytes.fromhex("4277ca2f977b73756ae557d455a1a3f1b0b8eeca813a322f63fc51a0474b359b0500000001"
                        "334e8ab00d9657955b18e6cc0c2dd82a550c4f2f8eee3a79712bc8037486f75c")
KAT_RAW = KAT_DER[5:37] + KAT_DER[39:]
enc = base.enc


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    slope = ((3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def mul(k, point=G):
    total = None
    while k:
        if k & 1:
            total = add(total, point)
        point, k = add(point, point), k >> 1
    return total


def raw64(r, s):
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def full(point):
    return b"\x04" + raw64(*point)


def short(point):
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def signer(d, high=False):
    def sign(message):
        e = int.from_bytes(hashlib.sha256(message).digest(), "big")
        k = int.from_bytes(hashlib.sha256(d.to_bytes(32, "big") + message).digest(), "big") % N
        r = mul(k)[0] % N
        s = pow(k, -1, N) * (e + r * d) % N
        return raw64(r, max(s, N - s) if high else min(s, N - s))
    return sign


def equation_holds(key, r, s, message):
    """ECDSA over SHA-256 without any canonical-form rule."""
    x = int.from_bytes(key[1:33], "big")
    y = int.from_bytes(key[33:], "big") if len(key) == 65 else pow(x**3 - 3 * x + B, (P + 1) // 4, P)
    if len(key) == 33 and y & 1 != key[0] & 1:
        y = P - y
    e, w = int.from_bytes(hashlib.sha256(message).digest(), "big"), pow(s, -1, N)
    point = add(mul(e * w % N), mul(r * w % N, (x, y)))
    return point is not None and point[0] % N == r


def der_verifier(key, sig, message, prehashed=False):
    """The seam's contract: SEC1 key, minimal DER signature, message."""
    assert prehashed is False and sig[0] == 0x30 and sig[1] == len(sig) - 2 and sig[2] == 2
    cut = 4 + sig[3]
    assert sig[cut] == 2 and sig[cut + 1] == len(sig) - cut - 2
    parts = sig[4:cut], sig[cut + 2:]
    assert all(v and v[0] < 0x80 and (v[0] or len(v) > 1 and v[1] >= 0x80) for v in parts)
    return equation_holds(key, *(int.from_bytes(v, "big") for v in parts), message)


def seam(**options):
    return mock.patch.object(signing, "p256_verifier", create=True, **options)


def principal(kind, key):
    return dict(base.principal(kind), key_alg="p256", pubkey_b64u=enc(key))


class Refusals(unittest.TestCase):
    def refuses(self, code, fn, *args, **kwargs):
        with self.assertRaises(c.EffectCardError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class CurveTests(Refusals):
    def test_both_encodings_are_one_identity(self):
        for d in (1, 2, AGENT_D, HUMAN_D, N - 1):
            point = mul(d)
            self.assertEqual(p.compressed_point(full(point)), short(point))
            self.assertEqual(p.compressed_point(short(point)), short(point))
            self.assertEqual(p.key_identity(enc(full(point))), enc(short(point)))
        self.assertNotEqual(p.compressed_point(full(mul(1))), p.compressed_point(full(mul(N - 1))))
        self.assertEqual(p.compressed_point(KAT_KEY), KAT_KEY)

    def test_malformed_points_are_refused(self):
        point = mul(AGENT_D)
        compressed, uncompressed = short(point), full(point)
        square = lambda x: pow(x**3 - 3 * x + B, (P - 1) // 2, P) == 1
        on, off = next(x for x in range(1, 99) if square(x)), next(x for x in range(1, 99) if not square(x))
        y = pow(on**3 - 3 * on + B, (P + 1) // 4, P)
        self.assertEqual(p.compressed_point(full((on, y))), short((on, y)))
        cases = {"infinity": b"\0", "zero compressed": bytes(33), "zero uncompressed": bytes(65), "empty": b"",
                 "origin": b"\x04" + bytes(64), "short": compressed[:-1], "long": compressed + b"\0",
                 "short full": uncompressed[:-1], "long full": uncompressed + b"\0", "bare": uncompressed[1:],
                 "hybrid": bytes([6 + (point[1] & 1)]) + uncompressed[1:], "prefix 5": b"\x05" + compressed[1:],
                 "full tag on short": b"\x04" + compressed[1:], "short tag on full": b"\x02" + uncompressed[1:],
                 "off curve": uncompressed[:-1] + bytes([uncompressed[-1] ^ 1]), "no root": b"\x02" + off.to_bytes(32, "big"),
                 "x is p": b"\x02" + P.to_bytes(32, "big"), "x above p": b"\x02" + (on + P).to_bytes(32, "big"),
                 "full x above p": full((on + P, y)), "text": "04", "mutable": bytearray(compressed), "none": None}
        for name, key in cases.items():
            with self.subTest(name):
                self.refuses(SCHEMA, p.compressed_point, key)
                with seam(return_value=mock.Mock(return_value=True)) as backend:
                    self.refuses(BAD, p.verify_p256, key, KAT_RAW, b"m")
                    backend.assert_not_called()

    def test_key_text_has_one_spelling(self):
        text = enc(full(mul(AGENT_D)))
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        twin = text[:-1] + alphabet[alphabet.index(text[-1]) + 1]
        self.assertEqual(base64.urlsafe_b64decode(twin + "="), base64.urlsafe_b64decode(text + "="))
        for bad in (twin, text + "=", text + "\n", "", "A", "\u2603" * 44, None, 7):
            self.refuses(SCHEMA, p.key_identity, bad)

    def test_der_is_minimal(self):
        self.assertEqual(p.p1363_to_canonical_der(KAT_RAW), KAT_DER)
        self.assertEqual(p.p1363_to_canonical_der(raw64(1, 1)).hex(), "3006020101020101")
        self.assertEqual(p.p1363_to_canonical_der(raw64(0x7F, 0x80)).hex(), "300702017f02020080")
        self.assertEqual(p.p1363_to_canonical_der(raw64(N - 1, N // 2)),
                         b"\x30\x45\x02\x21\x00" + (N - 1).to_bytes(32, "big") + b"\x02\x20" + (N // 2).to_bytes(32, "big"))

    def test_noncanonical_signatures_never_reach_the_verifier(self):
        r, s = int.from_bytes(KAT_RAW[:32], "big"), int.from_bytes(KAT_RAW[32:], "big")
        self.assertTrue(equation_holds(KAT_KEY, r, N - s, KAT_MSG))
        cases = {"high S": raw64(r, N - s), "half plus one": raw64(r, N // 2 + 1), "r zero": raw64(0, s),
                 "s zero": raw64(r, 0), "both zero": bytes(64), "r is n": raw64(N, s), "s is n": raw64(r, N),
                 "maximum": b"\xff" * 64, "DER": KAT_DER, "short": KAT_RAW[:-1], "long": KAT_RAW + b"\0",
                 "empty": b"", "mutable": bytearray(KAT_RAW), "text": KAT_RAW.hex()}
        with seam(return_value=mock.Mock(return_value=True)) as backend:
            for name, sig in cases.items():
                with self.subTest(name):
                    self.refuses(BAD, p.p1363_to_canonical_der, sig)
                    self.refuses(BAD, p.verify_p256, KAT_KEY, sig, KAT_MSG)
            self.refuses(BAD, p.verify_p256, KAT_KEY, KAT_RAW, "text")
            backend.assert_not_called()

    def test_known_answer_and_seam_arguments(self):
        with seam(return_value=mock.Mock(side_effect=der_verifier)) as backend:
            self.assertIs(p.verify_p256(KAT_KEY, KAT_RAW, KAT_MSG), True)
            backend.return_value.assert_called_once_with(KAT_KEY, KAT_DER, KAT_MSG)
            self.assertIs(p.verify_p256(KAT_KEY, KAT_RAW, KAT_MSG + b"\0"), False)
            self.assertIs(p.verify_p256(full(G), KAT_RAW, KAT_MSG), False)

    def test_unavailable_or_faulty_verifier_fails_closed(self):
        states = {"missing": dict(new=None), "refused": dict(side_effect=Refused("p256_backend_unavailable")),
                  "not callable": dict(return_value=None), "raises": dict(return_value=mock.Mock(side_effect=RuntimeError))}
        with mock.patch.object(signing, "verify", return_value=True) as ed, \
                mock.patch.object(signing, "mldsa65_verifier") as pq:
            for name, state in states.items():
                with self.subTest(name), seam(**state):
                    self.refuses(BAD, p.verify_p256, KAT_KEY, KAT_RAW, KAT_MSG)
            for answer in (1, "yes", None, False):
                with seam(return_value=lambda *args: answer):
                    self.assertIs(p.verify_p256(KAT_KEY, KAT_RAW, KAT_MSG), False)
            ed.assert_not_called()
            pq.assert_not_called()


class CardTests(Refusals):
    @classmethod
    def setUpClass(cls):
        cls.agent, cls.human = mul(AGENT_D), mul(HUMAN_D)
        cls.schema = json.loads((base.SCHEMAS / "effect-card.v1.json").read_bytes())

    def setUp(self):
        self.backend = self.enterContext(seam(return_value=der_verifier))
        self.ed25519 = self.enterContext(mock.patch.object(signing, "verify", return_value=True))
        self.ledger = Path(self.enterContext(tempfile.TemporaryDirectory())) / "approvals.json"

    def card(self, key=None, sign=None):
        doc = base.unsigned()
        doc["proposer"] = principal("agent", key or short(self.agent))
        raw = c.sign_card(doc, sign or signer(AGENT_D))
        return raw, partial(c.verify, raw, trusted_proposers=base.registry(doc["proposer"]))

    def approve(self, card, key, sign=None, pins=None, **options):
        who = principal("human", key)
        raw = c.sign_approval(card, sign or signer(HUMAN_D), approver=who, **options)
        return raw, partial(c.verify_approval, raw, card, trusted_approvers=pins or base.registry(who),
                            replay_ledger=self.ledger)

    def test_cards_and_approvals_verify_in_both_encodings(self):
        for form in (short, full):
            for stdlib in (False, True):
                with self.subTest(form=form.__name__, stdlib=stdlib), \
                        mock.patch.object(c, "_validator", side_effect=None if stdlib else c._validator, return_value=None):
                    raw, verify = self.card(form(self.agent))
                    card = verify()
                    self.assertEqual(len(json.loads(raw)["signatures"][0]["sig_b64u"]), 86)
                    for decision in ("approve", "deny"):
                        _, check = self.approve(card, form(self.human), decision=decision)
                        self.assertEqual(check().decision, decision)
                        self.refuses("E_CARD_APPROVAL_REPLAY", check)
        self.ed25519.assert_not_called()

    def test_wrong_keys_and_changed_bytes_are_refused(self):
        self.refuses(BAD, self.card(sign=signer(HUMAN_D))[1])
        card = self.card()[1]()
        self.refuses(BAD, self.approve(card, short(self.human), signer(AGENT_D))[1])
        raw, _ = self.approve(card, short(self.human))
        changed = c.jcs_bytes(dict(json.loads(raw), decision="deny"))
        pins = base.registry(principal("human", short(self.human)))
        self.refuses(BAD, c.verify_approval, changed, card, trusted_approvers=pins, replay_ledger=self.ledger)
        self.assertFalse(self.ledger.exists())

    def test_wire_signatures_are_low_s_p1363_only(self):
        good = self.card()[1]()
        der = lambda sign: lambda message: p.p1363_to_canonical_der(sign(message))
        for forge in (lambda d: signer(d, high=True), lambda d: der(signer(d)), lambda d: lambda message: bytes(64)):
            self.backend.reset_mock()
            self.refuses(BAD, self.card(sign=forge(AGENT_D))[1])
            self.refuses(BAD, self.approve(good, short(self.human), forge(HUMAN_D))[1])
            self.backend.assert_not_called()
        self.assertFalse(self.ledger.exists())

    def test_relabelled_agent_key_cannot_approve(self):
        for agent_form in (short, full):
            card = self.card(agent_form(self.agent))[1]()
            for human_form in (short, full):
                with self.subTest(agent=agent_form.__name__, human=human_form.__name__):
                    self.backend.reset_mock()
                    self.refuses(AGENT, self.approve(card, human_form(self.agent), signer(AGENT_D))[1])
                    self.backend.assert_not_called()
        self.assertFalse(self.ledger.exists())

    def test_pins_match_the_exact_key_text_and_algorithm(self):
        card = self.card()[1]()
        for pin in (("p256", enc(full(self.human))), ("ed25519", enc(short(self.human))), ("p256", enc(short(self.agent)))):
            self.refuses("E_CARD_UNKNOWN_APPROVER", self.approve(card, short(self.human), pins={base.PERSON: pin})[1])

    def test_invalid_keys_are_schema_violations_without_the_schema_checker(self):
        bad = {"off curve": full((self.agent[0], self.agent[1] ^ 1)), "infinity": b"\0", "ed25519 width": bytes(32),
               "zero": bytes(33), "zero full": bytes(65), "ml-dsa width": bytes(1952)}
        card = self.card()[1]()
        for name, key in bad.items():
            with self.subTest(name), mock.patch.object(c, "_validator", return_value=None):
                raw, verify = self.card(key)
                self.refuses(SCHEMA, verify)
                self.refuses(SCHEMA, c.verify, raw, verify_signatures=False)
                self.refuses(SCHEMA, self.approve(card, key)[1])
        self.assertFalse(self.ledger.exists())

    def test_missing_verifier_refuses_cards_and_approvals(self):
        card = self.card()[1]()
        for state in (dict(new=None), dict(side_effect=Refused("p256_refused_verify_only_backend"))):
            with seam(**state), mock.patch.object(signing, "mldsa65_verifier") as pq:
                self.refuses(BAD, self.card()[1])
                self.refuses(BAD, self.approve(card, short(self.human))[1])
                pq.assert_not_called()
        self.ed25519.assert_not_called()
        self.assertFalse(self.ledger.exists())

    def test_algorithms_dispatch_explicitly(self):
        sig = enc(bytes(64))
        c._verify(("ed25519", enc(bytes(32))), sig, b"m")
        self.ed25519.assert_called_once_with(bytes(32).hex(), bytes(64).hex(), b"m")
        with mock.patch.object(signing, "mldsa65_verifier") as pq:
            c._verify(("ml-dsa-65", enc(bytes(1952))), sig, b"m")
            pq.return_value.assert_called_once_with(bytes(1952), bytes(64), b"m")
            self.refuses(BAD, c._verify, ("unknown", enc(bytes(1952))), sig, b"m")
            pq.return_value.assert_called_once()
        self.backend.assert_not_called()

    def test_schema_key_widths_per_algorithm(self):
        for kind in ("human", "agent"):
            spec, widths = self.schema["$defs"][kind + "_principal"], {}
            self.assertEqual(spec["properties"]["key_alg"]["enum"], ["ed25519", "p256", "ml-dsa-65"])
            self.assertFalse({"if", "then", "else"} & spec.keys())
            for branch in spec["allOf"]:
                key = branch["then"]["properties"]["pubkey_b64u"]
                bounds = [(b["minLength"], b["maxLength"]) for b in key.get("anyOf", [key])]
                self.assertTrue(all(low == high for low, high in bounds))
                widths[branch["if"]["properties"]["key_alg"]["const"]] = [low for low, _ in bounds]
            self.assertEqual(widths, {"ed25519": [43], "p256": [44, 87], "ml-dsa-65": [2603]})
        self.assertEqual(self.schema["$defs"]["signature"]["properties"]["key_alg"]["enum"], ["ed25519", "p256", "ml-dsa-65"])

    def test_schema_checker_agrees_with_the_runtime(self):
        checker = c._validator()
        raw, verify = self.card()
        approval = json.loads(self.approve(verify(), short(self.human))[0])
        document = json.loads(raw)
        for alg, good in (("ed25519", {43}), ("p256", {44, 87}), ("ml-dsa-65", {2603})):
            for width in (42, 43, 44, 45, 86, 87, 88, 2602, 2603, 2604):
                for kind, doc in (("agent", copy.deepcopy(document)), ("human", copy.deepcopy(approval))):
                    who = doc["proposer" if kind == "agent" else "approver"]
                    who.update(key_alg=alg, pubkey_b64u="A" * width)
                    with self.subTest(kind=kind, alg=alg, width=width), \
                            mock.patch.object(p, "compressed_point", side_effect=bytes):
                        if width in good:
                            c._principal(who, kind)
                        else:
                            self.refuses(SCHEMA, c._principal, who, kind)
                        if checker is not None:
                            ref = checker.evolve(schema=dict(self.schema["$defs"]["effect_approval"],
                                                             **{"$defs": self.schema["$defs"]}))
                            self.assertEqual((checker if kind == "agent" else ref).is_valid(doc), width in good)


class WebAuthnTests(Refusals):
    def setUp(self):
        self.body = c.jcs_bytes(dict(schema=c.APPROVAL_SCHEMA, decision="approve", nonce="ab" * 16))
        self.challenge = enc(hashlib.sha256(c.APPROVAL_SIGN_PREFIX + self.body).digest())

    def client(self, **changes):
        fields = dict(type="webauthn.get", challenge=self.challenge, origin=SITE, crossOrigin=False)
        return json.dumps({k: v for k, v in dict(fields, **changes).items() if v is not ...}).encode()

    @staticmethod
    def auth(flags=0x05, rp=RP, tail=b""):
        return hashlib.sha256(rp.encode()).digest() + bytes([flags]) + b"\0\0\0\x07" + tail

    def message(self, auth=None, client=None, body=None, rp=RP, site=SITE):
        return p.webauthn_approval_message(self.body if body is None else body, self.auth() if auth is None else auth,
                                           self.client() if client is None else client,
                                           expected_rp_id=rp, expected_origin=site)

    def test_assertion_signs_exact_received_bytes(self):
        spaced = b" " + self.client() + b"\n"
        for auth, client in ((self.auth(), self.client()), (self.auth(0x1D), self.client(crossOrigin=...)),
                             (self.auth(0x85, tail=b"\xa0"), spaced)):
            message = self.message(auth, client)
            self.assertEqual(message, auth + hashlib.sha256(client).digest())
            with seam(return_value=der_verifier):
                self.assertIs(p.verify_p256(full(mul(HUMAN_D)), signer(HUMAN_D)(message), message), True)

    def test_authenticator_data_refusals(self):
        cases = {"no flags": self.auth(0), "presence only": self.auth(0x01), "verification only": self.auth(0x04),
                 "other site": self.auth(rp="evil.example"), "truncated": self.auth()[:-1], "empty": b"",
                 "unflagged tail": self.auth(tail=b"\xa0"), "missing extension": self.auth(0x85),
                 "attested key": self.auth(0x45, tail=bytes(20)), "attested with extension": self.auth(0xC5, tail=bytes(20)),
                 "backup without eligibility": self.auth(0x15),
                 "mutable": bytearray(self.auth()), "text": "auth"}
        for name, auth in cases.items():
            with self.subTest(name):
                self.refuses(BAD, self.message, auth)

    def test_client_data_refusals(self):
        raw = hashlib.sha256(c.APPROVAL_SIGN_PREFIX + self.body).digest()
        cases = [dict(type="webauthn.create"), dict(type=...), dict(origin="https://evil.example"), dict(origin=SITE + "/"),
                 dict(origin=...), dict(origin=[SITE]), dict(crossOrigin=True), dict(crossOrigin=None), dict(crossOrigin=0),
                 dict(topOrigin=SITE), dict(challenge=...), dict(challenge=self.challenge + "="), dict(challenge=raw.hex()),
                 dict(challenge=enc(hashlib.sha256(self.body).digest())), dict(challenge=enc(raw[:-1] + b"\0"))]
        for changes in cases:
            with self.subTest(changes=changes):
                self.refuses(BAD, self.message, None, self.client(**changes))

    def test_client_json_is_strict(self):
        text = self.client()
        for code, raw in (("E_CARD_DUP_KEY", text[:-1] + b',"type":"webauthn.get"}'), (SCHEMA, text[:-1] + b',"n":1.0}'),
                          (SCHEMA, text[:-1] + b',"n":NaN}'), (SCHEMA, text + b"{}"), (SCHEMA, b"\xef\xbb\xbf" + text),
                          (SCHEMA, b"[]"), (SCHEMA, b""), (SCHEMA, b"\xff"), (SCHEMA, text.decode())):
            self.refuses(code, self.message, None, raw)

    def test_body_and_expectations_are_checked(self):
        other = c.jcs_bytes(dict(json.loads(self.body), decision="deny"))
        self.refuses(BAD, self.message, body=other)
        for body in (b" " + self.body, json.dumps(json.loads(self.body)).encode(), b"[]", self.body.decode()):
            self.refuses(SCHEMA, self.message, body=body)
        for options in (dict(rp=""), dict(rp=None), dict(rp="\u2603"), dict(site=""), dict(site=None), dict(site="null")):
            self.refuses(BAD, self.message, **options)


if __name__ == "__main__":
    unittest.main()
