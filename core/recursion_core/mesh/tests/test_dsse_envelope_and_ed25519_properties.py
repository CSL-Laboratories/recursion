"""Offline DSSE, hardware pin and Ed25519 properties for an exact two-key quorum."""

import base64
import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256

from recursion_core.mesh import (
    E_DSSE_DUPLICATE_PRINCIPAL,
    E_DSSE_JCS_CANONICAL_MISMATCH,
    E_DSSE_KEY_NOT_HW_ATTESTED,
    E_MESH_PQ_DEGRADED,
    E_MULTISIG_BACKEND_UNAVAILABLE,
    E_MULTISIG_THRESHOLD_UNMET,
    MeshError,
)
from recursion_core.mesh import hw_dsse_multisig as dsse
from recursion_core.mesh import pq_transport as pq
from recursion_core.plugin_security import _native_dispatch, signing
from recursion_core.plugin_security.errors import Refused


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# Independent wire bytes. The first frame contains the sorted, compact policy.
ENTRY = "ab" * 32
NAMES = ("human:ivy", "human:jay")
PAE = (
    b'DSSEv1 24 csl.dsse.policy-bound.v1 138 {"m":2,"n":2,"policy_rsl_entry":"'
    + ENTRY.encode("ascii")
    + b'","principals":["human:ivy","human:jay"]}DSSEv1 2 ab 4 1234'
)
AUTH_DATA = sha256(b"mesh.test").digest() + bytes.fromhex("0501020304")
CLIENT = (
    b'{"type": "webauthn.get", "challenge": "' + _b64(sha256(PAE).digest()).encode("ascii")
    + b'", "origin": "https://mesh.test"}'
)
ASSERTION = AUTH_DATA + sha256(CLIENT).digest()

# Ed25519 known answers for test seeds bytes(range(i, i + 32)), i in (0, 1).
PUBLIC = (
    bytes.fromhex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"),
    bytes.fromhex("79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"),
)
DIRECT = (
    bytes.fromhex(
        "1699d716790ff602460870bd2bcd4b535962bae5a1607084256f2267af63e34c"
        "aa6a788a9031b45998becfebb9e1963d6b8103328aa7f9ccb8c105bccb9ecb02"
    ),
    bytes.fromhex(
        "0587d011d6684162af0193da4ff826b36d9631baebd9d91a33134f5e36a85e4a"
        "30fc1914ae92ad23fcd680d7fa3e53d0b4ff4ac201aef858a673da22e4216f03"
    ),
)
WEB_SIG = bytes.fromhex(
    "776509b8315f625fe0a5aa7efd96e333c6a257a83455c94f1c9c41e2a7ef7a29"
    "be2c450e15adde8bff55327dca9d703207e87c9c2fca3d2007a8f71ed4c2fc0a"
)
VECTORS = ((PUBLIC[0], DIRECT[0], PAE), (PUBLIC[1], DIRECT[1], PAE), (PUBLIC[1], WEB_SIG, ASSERTION))


def _known_answer(public, signature, message):
    """Only used on installations without either Ed25519 verifier."""
    return (public, signature, message) in VECTORS


def _quorum(*, web=False):
    pins, signatures = [], []
    for i, public in enumerate(PUBLIC):
        keyid = signing.key_id(public.hex())
        assertion = web and i == 1
        kind = "fido2" if assertion else "piv"
        pins.append(dsse.PinnedHardwareKey(
            principal=NAMES[i], keyid=keyid, ed25519_pubkey_b64=_b64(public),
            attestation_sha256=sha256(public).hexdigest(), rp_id="mesh.test",
            expected_site="https://mesh.test", authenticator=kind,
        ))
        sig = {
            "principal": NAMES[i], "keyid": keyid, "authenticator": kind, "alg": "ed25519",
            "sig_b64": _b64(WEB_SIG if assertion else DIRECT[i]),
        }
        if assertion:
            sig.update(authenticator_data_b64=_b64(AUTH_DATA), client_data_json_b64=_b64(CLIENT))
        signatures.append(sig)
    policy = {"principals": list(NAMES), "policy_rsl_entry": ENTRY, "n": 2, "m": 2}
    envelope = {
        "payloadType": "ab", "payload_jcs_b64": _b64(b"1234"), "policy": policy, "signatures": signatures,
    }
    return envelope, dsse.PolicyRslRecord(ENTRY, 2, 2, NAMES, tuple(pins))


def _flip(raw, bit):
    pos, shift = divmod(bit, 8)
    return raw[:pos] + bytes([raw[pos] ^ (1 << shift)]) + raw[pos + 1:]


def _change(envelope, index, **fields):
    signatures = envelope["signatures"].copy()
    signatures[index] = dict(signatures[index], **fields)
    return dict(envelope, signatures=signatures)


class PaeProperties(unittest.TestCase):
    def test_exact_frames_at_ambiguous_splits(self):
        self.assertEqual(dsse.dsse_pae("ab", b"c"), b"DSSEv1 2 ab 1 c")
        self.assertEqual(dsse.dsse_pae("a", b"bc"), b"DSSEv1 1 a 2 bc")
        for raw in (b"abc", b" 0  12 3\x00 ", b"a" * 101):
            frames = {dsse.dsse_pae(raw[:i].decode("ascii"), raw[i:]) for i in range(len(raw) + 1)}
            self.assertEqual(len(frames), len(raw) + 1)

    def test_utf8_octets_and_binary_length_boundaries(self):
        for size in (0, 1, 9, 10, 99, 100, 255, 256, 999, 1000):
            raw = (bytes(range(256)) * 4)[:size]
            expected = b"DSSEv1 7 \xc3\xa9 \xf0\x9f\x8c\x90 %d " % size + raw
            self.assertEqual(dsse.dsse_pae("\u00e9 \U0001f310", raw), expected)

    def test_policy_frame_independent_of_mapping_order(self):
        env, record = _quorum()
        policy = env["policy"]
        for source in (policy, dict(reversed(policy.items())), record):
            self.assertEqual(dsse.dsse_policy_pae("ab", b"1234", source), PAE)
        self.assertEqual(dsse._bound_pae(env, record), PAE)


class EnvelopeProperties(unittest.TestCase):
    def setUp(self):
        self.verify_key = None
        if not signing.backend_available() and not _native_dispatch.native_available():
            self.assertIsNone(signing.unavailable_reason())
            self.verify_key = _known_answer
        self.env, self.record = _quorum()

    def _verify(self, env, record):
        return dsse.verify_dsse_multisig(
            env, {record.policy_rsl_entry: record}, ed25519_verify=self.verify_key,
        )

    def _accepted(self, env, record):
        receipt = self._verify(env, record)
        self.assertEqual(receipt.pae_sha256_hex, sha256(PAE).hexdigest())
        self.assertEqual(receipt.verified_principals, tuple(s["principal"] for s in env["signatures"]))
        self.assertEqual(receipt.verified_keyids, tuple(s["keyid"] for s in env["signatures"]))

    def _rejected(self, code, env, record):
        with self.assertRaises(MeshError) as caught:
            self._verify(env, record)
        self.assertEqual(caught.exception.code, code)

    def test_every_type_and_payload_bit(self):
        self._accepted(self.env, self.record)
        for bit in range(16):
            with self.subTest(field="payloadType", bit=bit):
                changed = _flip(b"ab", bit).decode("latin-1")
                self._rejected(E_MULTISIG_THRESHOLD_UNMET, dict(self.env, payloadType=changed), self.record)
        for bit in range(32):
            with self.subTest(field="payload", bit=bit):
                raw = _flip(b"1234", bit)
                canonical = raw.isdigit() and not raw.startswith(b"0")
                code = E_MULTISIG_THRESHOLD_UNMET if canonical else E_DSSE_JCS_CANONICAL_MISMATCH
                self._rejected(code, dict(self.env, payload_jcs_b64=_b64(raw)), self.record)

    def test_every_key_id_and_signature_bit_for_each_required_signer(self):
        self._accepted(self.env, self.record)
        for i, sig in enumerate(self.env["signatures"]):
            key = sig["keyid"].encode("ascii")
            for bit in range(len(key) * 8):
                with self.subTest(signer=i, field="keyid", bit=bit):
                    env = _change(self.env, i, keyid=_flip(key, bit).decode("latin-1"))
                    self._rejected(E_DSSE_KEY_NOT_HW_ATTESTED, env, self.record)
            for bit in range(512):
                with self.subTest(signer=i, field="sig", bit=bit):
                    env = _change(self.env, i, sig_b64=_b64(_flip(DIRECT[i], bit)))
                    self._rejected(E_MULTISIG_THRESHOLD_UNMET, env, self.record)

    def test_duplicate_id_across_distinct_valid_keys_and_people(self):
        self._accepted(self.env, self.record)
        a, b = self.record.pinned_keys
        record = replace(self.record, pinned_keys=(a, replace(b, keyid=a.keyid)))
        env = _change(self.env, 1, keyid=a.keyid)
        for order in (env["signatures"], env["signatures"][::-1]):
            self._rejected(E_DSSE_DUPLICATE_PRINCIPAL, dict(env, signatures=order), record)

    def test_bad_base64_and_empty_signatures(self):
        self._accepted(self.env, self.record)
        self._rejected(E_MULTISIG_THRESHOLD_UNMET, dict(self.env, signatures=[]), self.record)
        for raw, field, code in (
            (b"1234", "payload_jcs_b64", E_DSSE_JCS_CANONICAL_MISMATCH),
            (DIRECT[0], "sig_b64", E_MULTISIG_THRESHOLD_UNMET),
            (PUBLIC[0], "ed25519_pubkey_b64", E_DSSE_KEY_NOT_HW_ATTESTED),
        ):
            text = _b64(raw)
            # Alter an unused bit. A permissive decoder returns the original bytes.
            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            alias = text[:-1] + alphabet[alphabet.index(text[-1]) ^ 1]
            self.assertEqual(base64.urlsafe_b64decode(alias + "=" * (-len(alias) % 4)), raw)
            for value in ("", text + "=", text[:-1] + "!", text[:1] + "\n" + text[1:],
                          text[:len(text) // 4 * 4 + 1], alias):
                with self.subTest(field=field, value=value):
                    if value:
                        with self.assertRaises(ValueError):
                            dsse.b64url_decode(value)
                    else:
                        self.assertEqual(dsse.b64url_decode(value), b"")
                    env, record = self.env, self.record
                    if field == "sig_b64":
                        env = _change(env, 0, sig_b64=value)
                    elif field == "payload_jcs_b64":
                        env = dict(env, payload_jcs_b64=value)
                    else:
                        a, b = record.pinned_keys
                        record = replace(record, pinned_keys=(replace(a, ed25519_pubkey_b64=value), b))
                    self._rejected(code, env, record)

    def test_hex_fields_at_policy_and_pin_boundaries(self):
        a, b = self.record.pinned_keys
        for bad in (ENTRY[:-1], ENTRY + "0", ENTRY.upper(), ENTRY[:-1] + "g", ENTRY + "\n"):
            with self.subTest(value=bad):
                env = dict(self.env, policy=dict(self.env["policy"], policy_rsl_entry=bad))
                with self.assertRaises(MeshError) as caught:
                    dsse._validate_envelope(env)
                self.assertEqual(caught.exception.code, E_MULTISIG_THRESHOLD_UNMET)
                self._rejected(E_MULTISIG_THRESHOLD_UNMET, env, replace(self.record, policy_rsl_entry=bad))
                pins = (replace(a, attestation_sha256=bad), b)
                self._rejected(E_DSSE_KEY_NOT_HW_ATTESTED, self.env, replace(self.record, pinned_keys=pins))

    def test_webauthn_covers_exact_json_bytes_and_counter(self):
        env, record = _quorum(web=True)
        self._accepted(env, record)
        sig = env["signatures"][1]
        challenge = _b64(sha256(PAE).digest())
        self.assertEqual(dsse._assertion_message(sig, record.pinned_keys[1], challenge), ASSERTION)
        compact = CLIENT.replace(b": ", b":")
        self.assertEqual(json.loads(compact), json.loads(CLIENT))
        for fields in (
            {"client_data_json_b64": _b64(compact)},
            {"authenticator_data_b64": _b64(_flip(AUTH_DATA, 36 * 8))},
            {"sig_b64": _b64(DIRECT[1])},
        ):
            self._rejected(E_MULTISIG_THRESHOLD_UNMET, _change(env, 1, **fields), record)
        self._rejected(E_DSSE_JCS_CANONICAL_MISMATCH, dict(env, payload_jcs_b64=_b64(b"1235")), record)

    def test_backend_round_trips_and_known_answers(self):
        if self.verify_key is _known_answer:
            with self.assertRaises(MeshError) as caught:
                dsse.verify_dsse_multisig(self.env, {ENTRY: self.record})
            self.assertEqual(caught.exception.code, E_MULTISIG_BACKEND_UNAVAILABLE)
            with self.assertRaises(Refused) as missing:
                signing.signing_backend()
            self.assertEqual(missing.exception.code, signing.SIGNING_UNAVAILABLE)
            return

        for public, sig, msg in VECTORS:
            self.assertIs(dsse._verify_ed25519_default(public, sig, msg), True)
            self.assertIs(dsse._verify_ed25519_default(public, sig, msg + b"\x00"), False)
            self.assertIs(dsse._verify_ed25519_default(public, sig, _flip(msg, 0)), False)

        if signing.backend_available() and signing.backend_report()["setting"] != signing.STDLIB:
            private_key, serialization = signing.signing_backend()
            for i, public in enumerate(PUBLIC):
                key = private_key.from_private_bytes(bytes(range(i, i + 32)))
                raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                self.assertEqual(raw, public)
                self.assertEqual(key.sign(PAE), DIRECT[i])
                if i == 1:
                    self.assertEqual(key.sign(ASSERTION), WEB_SIG)
                for msg in (b"", b"\x00", bytes(range(256)), PAE, ASSERTION):
                    signed = key.sign(msg)
                    self.assertEqual(key.sign(msg), signed)
                    self.assertIs(dsse._verify_ed25519_default(public, signed, msg), True)
                    self.assertIs(dsse._verify_ed25519_default(PUBLIC[1 - i], signed, msg), False)

    def test_pq_frames_preserve_signed_bytes_across_path_change(self):
        peer = PUBLIC[0].hex()
        status = pq.RosenpassStatus(True, "strict", 10, 120, True)
        handshake = pq.QuicHandshake("1.7.0", "X25519MLKEM768", peer)
        session = pq.PqTransportSession("ivy", peer)
        session.complete_pq_handshake(status, handshake)
        wire = json.dumps(self.env).encode("ascii")
        path = pq.RelayPathOutcome(1, False, True, peer)
        self.assertIs(session.send_relay_first(wire, path, watchdog=status), pq.PeerState.DIRECT_UP)
        session.send_data(PAE, watchdog=status)
        session.send_data(DIRECT[0], watchdog=status)
        self.assertEqual(session.sent_frames, [wire, PAE, DIRECT[0]])
        self._accepted(json.loads(session.sent_frames[0]), self.record)
        # Even syntactically valid peer keys must match all 256 bits.
        for bit in range(256):
            key = _flip(PUBLIC[0], bit).hex()
            other = pq.PqTransportSession("ivy", peer)
            with self.assertRaises(MeshError) as caught:
                other.complete_pq_handshake(status, replace(handshake, peer_key_hex=key))
            self.assertEqual(caught.exception.code, E_MESH_PQ_DEGRADED)
            self.assertFalse(other.tunnel_open)
            self.assertEqual(other.sent_frames, [])

    def test_concurrent_mixed_quorums_and_pin_checks(self):
        cases = [(self.env, self.record), _quorum(web=True)]
        cases += [(dict(env, signatures=env["signatures"][::-1]), rec) for env, rec in cases]
        before = deepcopy(cases)
        workers = 8
        start = threading.Barrier(workers, timeout=30)

        def exercise(worker):
            start.wait()
            for turn in range(16):
                env, record = cases[(worker + turn) % len(cases)]
                i = (worker + turn) % 2
                pin = record.pinned_keys[i]
                raw = dsse._canonical_key(pin)
                self.assertEqual(raw, PUBLIC[i])
                self.assertEqual(signing.key_id(raw.hex()), pin.keyid)
                self.assertIs(dsse._ed25519_valid_point(bytes(32)), False)
                self._accepted(env, record)
                sig = dsse.b64url_decode(env["signatures"][i]["sig_b64"])
                bad = _change(env, i, sig_b64=_b64(_flip(sig, worker * 64 + turn)))
                self._rejected(E_MULTISIG_THRESHOLD_UNMET, bad, record)
            return threading.get_ident()

        with ThreadPoolExecutor(max_workers=workers) as pool:
            ids = list(pool.map(exercise, range(workers)))
        self.assertEqual(len(set(ids)), workers)
        self.assertEqual(cases, before)


class Ed25519Properties(unittest.TestCase):
    def test_key_id_uses_raw_key_and_survives_pin_round_trip(self):
        _, record = _quorum()
        for raw, pin in zip(PUBLIC, record.pinned_keys, strict=True):
            expected = "ed25519:" + sha256(raw).hexdigest()[:32]
            self.assertEqual(pin.keyid, expected)
            copied = dsse.PinnedHardwareKey.from_policy_dict(vars(pin))
            self.assertEqual(dsse._canonical_key(copied), raw)
            self.assertEqual(signing.key_id(dsse._canonical_key(copied).hex()), expected)
            for bad in (raw.hex().upper(), raw.hex()[:-1], raw.hex() + "0", raw.hex()[:-1] + "x"):
                with self.assertRaises(Refused) as caught:
                    signing.key_id(bad)
                self.assertEqual(caught.exception.code, "malformed_public_key")

    def test_canonical_keys_keep_the_sign_bit(self):
        _, record = _quorum()
        pin = record.pinned_keys[0]
        base = b"\x58" + b"\x66" * 31
        for raw in (*PUBLIC, base):
            opposite = _flip(raw, 255)
            for encoded in (raw, opposite):
                self.assertIs(dsse._ed25519_valid_point(encoded), True)
                self.assertEqual(dsse._canonical_key(replace(pin, ed25519_pubkey_b64=_b64(encoded))), encoded)
            self.assertNotEqual(signing.key_id(raw.hex()), signing.key_id(opposite.hex()))

    def _invalid_pin(self, raw):
        self.assertIs(dsse._ed25519_valid_point(raw), False)
        env, record = _quorum()
        a, b = record.pinned_keys
        pin = replace(a, ed25519_pubkey_b64=_b64(raw))
        with self.assertRaises(MeshError) as caught:
            dsse._canonical_key(pin)
        self.assertEqual(caught.exception.code, E_DSSE_KEY_NOT_HW_ATTESTED)
        with self.assertRaises(MeshError) as caught:
            dsse.verify_dsse_multisig(
                env, {ENTRY: replace(record, pinned_keys=(pin, b))},
                ed25519_verify=lambda *_: self.fail("invalid key reached verifier"),
            )
        self.assertEqual(caught.exception.code, E_DSSE_KEY_NOT_HW_ATTESTED)

    def test_key_and_signature_length_checks(self):
        for size in (0, 1, 16, 31, 33, 48, 64, 65):
            with self.subTest(key_size=size):
                raw = PUBLIC[0].ljust(size, b"\x00")[:size]
                self._invalid_pin(raw)
                self.assertIs(dsse._verify_ed25519_default(raw, DIRECT[0], PAE), False)
        for size in (0, 1, 32, 63, 65, 96, 128):
            with self.subTest(signature_size=size):
                sig = DIRECT[0].ljust(size, b"\x00")[:size]
                self.assertIs(dsse._verify_ed25519_default(PUBLIC[0], sig, PAE), False)

    def test_small_order_off_curve_and_all_out_of_range_y(self):
        p = 2**255 - 19
        y8 = int.from_bytes(bytes.fromhex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
        ), "little")
        # y=2 has no x on the curve. Include both sign bits even for x=0.
        for y in (0, 1, p - 1, y8, p - y8, 2, *range(p, 2**255)):
            for sign in (0, 1):
                with self.subTest(y=y, sign=sign):
                    self._invalid_pin((y | (sign << 255)).to_bytes(32, "little"))

    def test_signature_scalar_and_encoded_point_prechecks(self):
        order = 2**252 + 27742317777372353535851937790883648493
        sig = DIRECT[0]
        for scalar in (order, order + 1, 2**256 - 1):
            bad = sig[:32] + scalar.to_bytes(32, "little")
            self.assertIs(dsse._verify_ed25519_default(PUBLIC[0], bad, PAE), False)
        for y in (0, 1, 2**255 - 20, 2**255 - 19, 2**255 - 1):
            point = y.to_bytes(32, "little")
            self.assertIs(dsse._verify_ed25519_default(point, sig, PAE), False)
            self.assertIs(dsse._verify_ed25519_default(PUBLIC[0], point + sig[32:], PAE), False)


if __name__ == "__main__":
    unittest.main()
