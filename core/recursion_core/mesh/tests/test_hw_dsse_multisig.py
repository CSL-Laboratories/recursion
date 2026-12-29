"""Offline hardware quorum contracts and the Rust DSSE known answers."""
from __future__ import annotations

import importlib.util
import json
import re
import unittest
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from recursion_core.mesh import (
    E_DSSE_DUPLICATE_PRINCIPAL,
    E_DSSE_JCS_CANONICAL_MISMATCH,
    E_DSSE_KEY_NOT_HW_ATTESTED,
    E_MESH_OFFLINE_EGRESS,
    E_MULTISIG_BACKEND_UNAVAILABLE,
    E_MULTISIG_BANNED_THRESHOLD,
    E_MULTISIG_THRESHOLD_UNMET,
    E_PERF_DSSE_MULTISIG,
    MeshError,
    hw_dsse_multisig as dsse,
)
from recursion_core.mesh.hw_dsse_multisig import b64url_encode_nopad as b64
from recursion_core.plugin_security import signing

SCHEMA = Path(__file__).resolve().parents[4] / "schemas/control/v2/dsse-multisig.v1.json"
PAYLOAD_TYPE = "application/vnd.csl.mesh-policy+json"
PAYLOAD = b'{"action":"mesh.rotate","epoch":7}'
GOLDEN_PAE_HEX = (
    "445353457631203336206170706c69636174696f6e2f766e642e63736c2e6d65"
    "73682d706f6c6963792b6a736f6e203334207b22616374696f6e223a226d6573"
    "682e726f74617465222c2265706f6368223a377d"
)
GOLDEN_PAE_SHA256_HEX = "1caf7f0fc5f8a80874be9f8eb71f2ec41e06bf7635fb9098c95059a44435904e"
GOLDEN_CHALLENGE = "HK9_D8X4qAh0vp-Otx8uxB4Gv3Y1-5CYyVBZpEQ1kE4"
GOLDEN_AUTH_DATA_HEX = "4277ca2f977b73756ae557d455a1a3f1b0b8eeca813a322f63fc51a0474b359b0500000001"
CLIENT = (
    b'{"type":"webauthn.get","challenge":"HK9_D8X4qAh0vp-Otx8uxB4Gv3Y1-5CYyVBZpEQ1kE4",'
    b'"origin":"https://mesh.example","crossOrigin":false}'
)

# Public keys in seed order (0x11, 0x22, 0x33, each repeated 32 times).
GOLDEN_ED25519_PUB_HEX = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
ED25519_PUB_B_HEX = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"
ED25519_PUB_C_HEX = "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"
GOLDEN_ED25519_SIG_HEX = "bcb3c9f87f2287b3e842088a9c584632736bffe67d5944bfb28c4ba56f32c019a3664c09a947a81c0e4c52d06f7984851a93bf7485e86464312fd0612337eb04"
GOLDEN_ED25519_SIG_B_HEX = "b22d57f5965638e9efc40a5f4747a4db604c4883b1290b25f379c481c51a8a0ec47b5c8ceaca2e787fe3b6809d67cd4e0a21ef836d258b3a177d13aac2aee504"
GOLDEN_ED25519_SIG_C_HEX = "609fd9afc50408ef466dbf56b0cd3a2e8a878d112c25c0fbb044627b263f23c8e31803c77bce562958ea15839b5f7bd879533dd31c198d4b58fdfb8f9d90c60a"
GOLDEN_P256_SEC1_HEX = "025b36890dacbd7c9a96bb74a1ee28b3d2d75b72e09a20ef25cf8e6fd8a9f0350d"
GOLDEN_P256_DER_HEX = "3045022100b1bf0ac5634c73d230bb4f60bc1504c48a0cd09ed75bc034792dcc74c9f9a1d6022067f867ed8a98fd064280f73e4e5341f71c9c9b2efa59839a4f2661d535f8598c"
GOLDEN_P256_SIG_HEX = "3045022100b1bf0ac5634c73d230bb4f60bc1504c48a0cd09ed75bc034792dcc74c9f9a1d6022067f867ed8a98fd064280f73e4e5341f71c9c9b2efa59839a4f2661d535f8598c"
GOLDEN_P256_PAE_SIG_HEX = "30440220178da6726019ace690e8afd4734bc7dd01a481017f4df57d4ff1ec38fafa136402201774f56a6c9208be61aa8a71e95c9f768f4b2ccc170a728e2f763a8787edba59"

AUTH_DATA = bytes.fromhex(GOLDEN_AUTH_DATA_HEX)
ASSERTION = AUTH_DATA + sha256(CLIENT).digest()
ED25519_VECTORS = (
    (GOLDEN_ED25519_PUB_HEX, GOLDEN_ED25519_SIG_HEX),
    (ED25519_PUB_B_HEX, GOLDEN_ED25519_SIG_B_HEX),
    (ED25519_PUB_C_HEX, GOLDEN_ED25519_SIG_C_HEX),
)
GOLDEN_VALID_TRIPLES = frozenset(
    (bytes.fromhex(pub), bytes.fromhex(sig), ASSERTION) for pub, sig in ED25519_VECTORS
)


def _quorum():
    principals = tuple("human:" + name for name in "abcde")
    pins, signatures = [], []
    for principal, (pub, sig) in zip(principals, ED25519_VECTORS):
        keyid = "hardware:" + principal
        attestation = ("attestation:" + keyid).encode("ascii")
        pins.append(dsse.PinnedHardwareKey(
            principal=principal, keyid=keyid, ed25519_pubkey_b64=b64(bytes.fromhex(pub)),
            attestation_sha256=sha256(attestation).hexdigest(), rp_id="mesh.example",
            expected_site="https://mesh.example",
        ))
        signatures.append({
            "principal": principal, "keyid": keyid, "authenticator": "fido2", "alg": "ed25519",
            "sig_b64": b64(bytes.fromhex(sig)), "attestation_b64": b64(attestation),
            "authenticator_data_b64": b64(AUTH_DATA), "client_data_json_b64": b64(CLIENT),
        })
    record = dsse.PolicyRslRecord("7" * 64, 3, 5, principals, tuple(pins))
    envelope = {
        "payloadType": PAYLOAD_TYPE, "payload_jcs_b64": b64(PAYLOAD),
        "policy": {"m": 3, "n": 5, "principals": list(principals),
                   "policy_rsl_entry": record.policy_rsl_entry},
        "signatures": signatures,
    }
    return envelope, record


class HardwareMultisigTests(unittest.TestCase):
    def setUp(self):
        # Exercise the Python signing seam even on hosts with a native extension.
        self.enterContext(patch.object(dsse, "_engine", return_value=None))
        self.envelope, self.record = _quorum()
        self.verifier = None
        if not signing.backend_available():
            self._refused(E_MULTISIG_BACKEND_UNAVAILABLE, self.envelope)
            self.verifier = lambda pub, sig, msg: (pub, sig, msg) in GOLDEN_VALID_TRIPLES

    def _verify(self, envelope, record=None, **options):
        record = self.record if record is None else record
        self.events = []
        return dsse.verify_dsse_multisig(
            envelope, {record.policy_rsl_entry: record}, ed25519_verify=self.verifier,
            plane_b_sink=self.events.append, **options,
        )

    def _refused(self, code, envelope, record=None, **options):
        before = deepcopy((envelope, record or self.record))
        with self.assertRaises(MeshError) as raised:
            self._verify(envelope, record, **options)
        self.assertEqual(raised.exception.code, code)
        self.assertEqual((envelope, record or self.record), before)
        self.assertEqual(len(self.events), 1)
        self.assertEqual(self.events[0]["event"], "dsse_multisig")
        self.assertEqual(self.events[0]["code"], code)
        self.assertIs(self.events[0]["ok"], False)

    def test_frost_bls_banned(self):
        """AT-W32C-09. Inspect even malformed input before schema validation."""
        for scheme in ("FROST", "BLS"):
            cases = {
                "payload type": dict(self.envelope, payloadType=PAYLOAD_TYPE + "+" + scheme),
                "extra field": dict(self.envelope, threshold_scheme=scheme),
                "nested": {"threshold": [{"scheme": scheme.lower()}]},
                "non-object": [{scheme: "threshold"}],
            }
            for case, envelope in cases.items():
                with self.subTest(scheme=scheme, case=case):
                    with patch.object(dsse, "_validate_envelope") as validate:
                        self._refused(E_MULTISIG_BANNED_THRESHOLD, envelope)
                        validate.assert_not_called()

    def test_cross_policy_replay(self):
        policy = self.envelope["policy"]
        self.assertEqual(dsse.dsse_pae(PAYLOAD_TYPE, PAYLOAD).hex(), GOLDEN_PAE_HEX)
        pae = dsse.dsse_policy_pae(PAYLOAD_TYPE, PAYLOAD, self.record)
        self.assertEqual(pae, dsse.dsse_policy_pae(PAYLOAD_TYPE, PAYLOAD, policy))
        self.assertEqual(sha256(pae).hexdigest(), GOLDEN_PAE_SHA256_HEX)
        self.assertEqual(b64(sha256(pae).digest()), GOLDEN_CHALLENGE)
        for change in ({"policy_rsl_entry": "8" * 64}, {"m": 2},
                       {"n": 4, "principals": self.record.principals[:4]},
                       {"principals": (*self.record.principals[:3], "human:e", "human:d")}):
            active = replace(self.record, **change)
            self._refused(E_MULTISIG_THRESHOLD_UNMET, self.envelope, active)
            replay = dict(self.envelope, policy=dict(policy, **change))
            replay["policy"]["principals"] = list(active.principals)
            self._refused(E_DSSE_JCS_CANONICAL_MISMATCH, replay, active)

    def test_pin_table_is_checked_before_verification(self):
        pins = self.record.pinned_keys
        spare = replace(pins[0], principal="human:d", keyid="hardware:human:d")
        self.verifier = lambda *_: self.fail("unexpected signature verification")
        for extra in (pins[0], replace(spare, principal="human:Bad"), replace(spare, keyid=""),
                      replace(spare, keyid="a/b"), replace(spare, keyid="a" * 129),
                      replace(spare, ed25519_pubkey_b64=b64(b"x" * 31)), replace(spare, alg="other"),
                      replace(spare, alg="p256"), replace(spare, rp_id=""), replace(spare, attestation_sha256=""),
                      replace(spare, authenticator="other"), replace(spare, ed25519_pubkey_b64="==")):
            self._refused(E_DSSE_KEY_NOT_HW_ATTESTED, self.envelope, replace(self.record, pinned_keys=(*pins, extra)))
        for alias in (spare, replace(spare, principal=pins[0].principal)):
            self._refused(E_DSSE_DUPLICATE_PRINCIPAL, self.envelope, replace(self.record, pinned_keys=(*pins, alias)))

    def test_canonical_sec1_alias(self):
        raw = bytes.fromhex(GOLDEN_P256_SEC1_HEX)
        p, x = dsse._P256_P, int.from_bytes(raw[1:], "big")
        y = pow((x * x * x - 3 * x + dsse._P256_B) % p, (p + 1) // 4, p)
        if (y & 1) != (raw[0] & 1):
            y = p - y
        other = b"\x04" + raw[1:] + y.to_bytes(32, "big")
        pins = self.record.pinned_keys
        d = replace(pins[0], principal="human:d", alg="p256", ed25519_pubkey_b64=b64(raw))
        e = replace(d, principal="human:e", ed25519_pubkey_b64=b64(other))
        self._refused(E_DSSE_DUPLICATE_PRINCIPAL, self.envelope, replace(self.record, pinned_keys=(*pins, d, e)))
        for bad_bytes in (b"invalid", b"\x04" + raw[1:] + ((y + 1) % p).to_bytes(32, "big")):
            bad = replace(d, ed25519_pubkey_b64=b64(bad_bytes))
            self._refused(E_DSSE_KEY_NOT_HW_ATTESTED, self.envelope, replace(self.record, pinned_keys=(*pins, bad)))

    def test_direct_pae_and_authenticator_downgrade(self):
        from recursion_core.mesh.tests.test_two_store_sync import _ed25519_goldens

        pae = dsse.dsse_policy_pae(PAYLOAD_TYPE, PAYLOAD, self.record)
        signatures = _ed25519_goldens(pae)
        env = deepcopy(self.envelope)
        triples = set()
        for sig, pin, suffix in zip(env["signatures"], self.record.pinned_keys, ("", "_B", "_C"), strict=True):
            raw = bytes.fromhex(signatures[f"GOLDEN_ED25519_SIG{suffix}_HEX"])
            sig["sig_b64"] = b64(raw)
            del sig["authenticator_data_b64"], sig["client_data_json_b64"]
            triples.add((dsse.b64url_decode(pin.ed25519_pubkey_b64), raw, pae))
        if not signing.backend_available():
            self.verifier = lambda pub, sig, msg: (pub, sig, msg) in triples
        for kind in ("piv", "apple_se", "android_strongbox"):
            for sig in env["signatures"]:
                sig["authenticator"] = kind
            self._refused(E_DSSE_KEY_NOT_HW_ATTESTED, env)
            pins = tuple(replace(pin, authenticator=kind) for pin in self.record.pinned_keys)
            active = replace(self.record, pinned_keys=pins)
            self.assertEqual(self._verify(env, active).pae_sha256_hex, GOLDEN_PAE_SHA256_HEX)
            replay = dict(env, policy=dict(env["policy"], m=2))
            self._refused(E_MULTISIG_THRESHOLD_UNMET, replay, replace(active, m=2))

    def test_banned_tokens_only_in_scheme_metadata(self):
        from recursion_core.mesh.tests.test_two_store_sync import _ed25519_goldens

        for name in ("payloadType", "payload_type", "threshold", "threshold_scheme", "alg", "scheme", "BLS"):
            self._refused(E_MULTISIG_BANNED_THRESHOLD, dict(self.envelope, **{name: "csl_FROST"}))
        env = deepcopy(self.envelope)
        env["policy"]["principals"][0] = "human:frost"
        first = env["signatures"][0]
        opaque = "-bls_frostAA" * 2
        first.update(principal="human:frost", keyid="hardware:bls", attestation_b64=opaque)
        pin = replace(self.record.pinned_keys[0], principal="human:frost", keyid="hardware:bls",
                      attestation_sha256=sha256(dsse.b64url_decode(opaque)).hexdigest())
        record = replace(self.record, principals=tuple(env["policy"]["principals"]),
                         pinned_keys=(pin, *self.record.pinned_keys[1:]))
        digest = sha256(dsse.dsse_policy_pae(PAYLOAD_TYPE, PAYLOAD, record)).digest()
        client = CLIENT.replace(GOLDEN_CHALLENGE.encode(), b64(digest).encode())
        msg = AUTH_DATA + sha256(client).digest()
        values = _ed25519_goldens(msg)
        triples = set()
        for sig, key, suffix in zip(env["signatures"], record.pinned_keys, ("", "_B", "_C"), strict=True):
            raw = bytes.fromhex(values[f"GOLDEN_ED25519_SIG{suffix}_HEX"])
            sig.update(sig_b64=b64(raw), client_data_json_b64=b64(client))
            triples.add((dsse.b64url_decode(key.ed25519_pubkey_b64), raw, msg))
        if not signing.backend_available():
            self.verifier = lambda pub, sig, msg: (pub, sig, msg) in triples
        self.assertEqual(self._verify(env, record).verified_principals, record.principals[:3])

    def test_structural_signature_and_wire_limits(self):
        for n in (24, 63, 65):
            malformed = dict(self.envelope["signatures"][0], sig_b64=b64(bytes(n)))
            self._refused(E_MULTISIG_THRESHOLD_UNMET, dict(self.envelope, signatures=[
                *self.envelope["signatures"], malformed]))
        for n in (0, 17):
            self._refused(E_MULTISIG_THRESHOLD_UNMET, dict(self.envelope, signatures=self.envelope["signatures"][:1] * n))
        for entry in ("A" * 64, "1" * 63, "0" * 65):
            self._refused(E_MULTISIG_THRESHOLD_UNMET, dict(self.envelope, policy=dict(
                self.envelope["policy"], policy_rsl_entry=entry)), replace(self.record, policy_rsl_entry=entry))

    def test_duplicate_signer_refused(self):
        """AT-W32C-10. Only distinct verified human signers count."""
        signatures = self.envelope["signatures"]
        a, b, c = signatures
        duplicate = dict(self.envelope, signatures=[a, b, a.copy()])
        self._refused(E_DSSE_DUPLICATE_PRINCIPAL, duplicate)
        # Verification must continue after reaching m.
        late = dict(self.envelope, signatures=[a, b, c, a.copy()])
        self._refused(E_DSSE_DUPLICATE_PRINCIPAL, late)

        # Give A the third physical key, preserving its valid assertion and pin.
        pins = self.record.pinned_keys
        other_pin = replace(pins[2], principal=a["principal"])
        other_record = replace(self.record, pinned_keys=(*pins[:2], other_pin))
        other_key = dict(c, principal=a["principal"])
        self.assertNotEqual(other_key["keyid"], a["keyid"])
        self._refused(E_DSSE_DUPLICATE_PRINCIPAL,
                      dict(self.envelope, signatures=[a, b, other_key]), other_record)

        receipt = self._verify(self.envelope)
        self.assertIsInstance(receipt, dsse.QuorumVerifyReceipt)
        self.assertEqual((receipt.m, receipt.n), (3, 5))
        self.assertEqual(receipt.policy_rsl_entry, self.record.policy_rsl_entry)
        self.assertEqual(receipt.verified_principals, self.record.principals[:3])
        self.assertEqual(receipt.verified_keyids, tuple(pin.keyid for pin in pins))
        self.assertEqual(receipt.pae_sha256_hex, GOLDEN_PAE_SHA256_HEX)
        self.assertEqual(self.events, [{
            "event": "dsse_multisig", "code": "", "ok": True,
            "policy_rsl_entry": self.record.policy_rsl_entry,
            "verified_principals": self.record.principals[:3],
            "pae_sha256_hex": GOLDEN_PAE_SHA256_HEX,
        }])

        self._refused(E_MULTISIG_THRESHOLD_UNMET, dict(self.envelope, signatures=[a, b]))
        bad = bytearray(bytes.fromhex(GOLDEN_ED25519_SIG_C_HEX))
        bad[8] ^= 1
        invalid = dict(c, sig_b64=b64(bad))
        self._refused(E_MULTISIG_THRESHOLD_UNMET, dict(self.envelope, signatures=[a, b, invalid]))
        # A failed signature cannot reserve an identity either.
        retried = dict(self.envelope, signatures=[invalid, a, b, c])
        self.assertEqual(self._verify(retried).verified_principals, receipt.verified_principals)

    def test_non_hw_key_and_pae_mismatch(self):
        """AT-W32C-11. Keep each failure independent of the other bindings."""
        def with_first(**changes):
            first, *rest = self.envelope["signatures"]
            return dict(self.envelope, signatures=[dict(first, **changes), *rest])

        def client(old, new):
            return {"client_data_json_b64": b64(CLIENT.replace(old, new))}

        wrong_rp = bytes([AUTH_DATA[0] ^ 1]) + AUTH_DATA[1:]
        cases = {
            "untrusted key": {"keyid": "hardware:unknown"},
            "wrong human": {"principal": self.record.principals[1]},
            "attestation": {"attestation_b64": b64(b"other attestation")},
            "rpIdHash": {"authenticator_data_b64": b64(wrong_rp)},
            "short assertion": {"authenticator_data_b64": b64(AUTH_DATA[:36])},
            "type": client(b"webauthn.get", b"webauthn.create"),
            "site": client(b"mesh.example", b"other.example"),
            "cross-site": client(b"false", b"true"),
        }
        for flag in (0x01, 0x04):
            auth = AUTH_DATA[:32] + bytes([flag]) + AUTH_DATA[33:]
            cases[f"flags {flag}"] = {"authenticator_data_b64": b64(auth)}
        for case, changes in cases.items():
            with self.subTest(case=case):
                self._refused(E_DSSE_KEY_NOT_HW_ATTESTED, with_first(**changes))

        mismatch = E_DSSE_JCS_CANONICAL_MISMATCH
        for raw in (b'{"b":1,"a":2}', PAYLOAD + b" "):
            with self.subTest(payload=raw):
                # Bind the challenge to these exact bytes to isolate the JCS check.
                challenge = b64(sha256(dsse.dsse_policy_pae(PAYLOAD_TYPE, raw, self.envelope["policy"])).digest())
                envelope = with_first(**client(GOLDEN_CHALLENGE.encode(), challenge.encode()))
                envelope["payload_jcs_b64"] = b64(raw)
                self._refused(mismatch, envelope)
        self._refused(mismatch, dict(self.envelope, payloadType=PAYLOAD_TYPE + ".other"))
        self._refused(mismatch, with_first(**client(GOLDEN_CHALLENGE.encode(), b64(bytes(32)).encode())))

    def test_cross_origin_must_be_absent_or_false(self):
        first, *rest = self.envelope["signatures"]
        pin = self.record.pinned_keys[0]
        for raw in (CLIENT, CLIENT.replace(b',"crossOrigin":false', b'')):
            sig = dict(first, client_data_json_b64=b64(raw))
            message = dsse._assertion_message(sig, pin, GOLDEN_CHALLENGE)
            self.assertEqual(message, AUTH_DATA + sha256(raw).digest())

        for value in ("true", 1, None, 0, [], {}):
            with self.subTest(value=value):
                raw = CLIENT.replace(b"false", json.dumps(value).encode("ascii"))
                sig = dict(first, client_data_json_b64=b64(raw))
                envelope = dict(self.envelope, signatures=[sig, *rest])
                self._refused(E_DSSE_KEY_NOT_HW_ATTESTED, envelope)

    def test_rfc8785_exponent_parity(self):
        from recursion_core.mesh.tests.test_two_store_sync import _ed25519_goldens
        from recursion_core.plugin_security import _native_dispatch as dispatch

        parse = dispatch.impl("jcs_parse_strict")
        canonicalize = dispatch.impl("jcs_canonicalize")
        engines = [None]
        if dispatch.native_available():
            engines.append(dsse._native.probe())

        for raw in (b"1e+21", b'{"v":1e+21}'):
            parsed = parse(raw, profile=dispatch.RFC)
            self.assertEqual(canonicalize(parsed, profile=dispatch.RFC), raw)
            digest = sha256(dsse.dsse_policy_pae(PAYLOAD_TYPE, raw, self.envelope["policy"])).digest()
            client = CLIENT.replace(GOLDEN_CHALLENGE.encode(), b64(digest).encode())
            assertion = AUTH_DATA + sha256(client).digest()
            signatures = _ed25519_goldens(assertion)
            envelope = deepcopy(self.envelope)
            envelope["payload_jcs_b64"] = b64(raw)
            triples = set()
            for sig, pin, suffix in zip(envelope["signatures"], self.record.pinned_keys,
                                        ("", "_B", "_C"), strict=True):
                signature = bytes.fromhex(signatures[f"GOLDEN_ED25519_SIG{suffix}_HEX"])
                sig.update(client_data_json_b64=b64(client), sig_b64=b64(signature))
                triples.add((dsse.b64url_decode(pin.ed25519_pubkey_b64), signature, assertion))

            for engine in engines:
                with self.subTest(raw=raw, engine=engine), patch.object(dsse, "_engine", return_value=engine):
                    self.verifier = None
                    if engine is None and not signing.backend_available():
                        self.verifier = lambda pub, sig, msg: (pub, sig, msg) in triples
                    self.assertEqual(dsse._pae_digest(envelope), digest)
                    receipt = self._verify(envelope)
                    self.assertEqual(receipt.pae_sha256_hex, digest.hex())
                    self.assertEqual(receipt.verified_principals, self.record.principals[:3])

        for raw in (b"1e21", b"1E+21", b"1e+021", b'{"v":1,"v":2}', b'"\\ud800"',
                    b"9007199254740992", b"1e999", b"[" * 65 + b"0" + b"]" * 65):
            envelope = dict(self.envelope, payload_jcs_b64=b64(raw))
            for engine in engines:
                with self.subTest(raw=raw, engine=engine), patch.object(dsse, "_engine", return_value=engine):
                    with self.assertRaises(MeshError) as raised:
                        dsse._pae_digest(envelope)
                    self.assertEqual(raised.exception.code, E_DSSE_JCS_CANONICAL_MISMATCH)
                    self._refused(E_DSSE_JCS_CANONICAL_MISMATCH, envelope)

    def test_p256_golden_vector_fails_closed_in_wave3b_python(self):
        pins = self.record.pinned_keys
        # The Python pin has just one public key field. Supply the SEC1 bytes there.
        pin = replace(pins[2], alg="p256", ed25519_pubkey_b64=b64(bytes.fromhex(GOLDEN_P256_SEC1_HEX)))
        record = replace(self.record, pinned_keys=(*pins[:2], pin))
        for kind, signature in (
            ("fido2", GOLDEN_P256_DER_HEX),
            ("fido2", GOLDEN_P256_SIG_HEX),
            ("piv", GOLDEN_P256_PAE_SIG_HEX),
        ):
            with self.subTest(authenticator=kind, size=len(signature) // 2):
                envelope = deepcopy(self.envelope)
                third = envelope["signatures"][2]
                third.update(alg="p256", authenticator=kind, sig_b64=b64(bytes.fromhex(signature)))
                if kind == "piv":
                    del third["authenticator_data_b64"], third["client_data_json_b64"]
                active = replace(record, pinned_keys=(*pins[:2], replace(pin, authenticator=kind)))
                self._refused(E_MULTISIG_BACKEND_UNAVAILABLE, envelope, active)

    def test_schema_and_policy_invariants_and_offline_egress(self):
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        policy = schema["properties"]["policy"]
        signature = schema["properties"]["signatures"]["items"]
        for obj, sample in ((schema, self.envelope), (policy, self.envelope["policy"]),
                            (signature, self.envelope["signatures"][0])):
            self.assertEqual(obj["type"], "object")
            self.assertIs(obj["additionalProperties"], False)
            self.assertLessEqual(set(obj["required"]), set(sample))
            self.assertLessEqual(set(sample), set(obj["properties"]))
        self.assertEqual(set(schema["required"]), set(self.envelope))
        self.assertEqual(set(policy["required"]), set(self.envelope["policy"]))
        self.assertEqual(policy["properties"]["m"]["minimum"], 2)
        self.assertIs(policy["properties"]["principals"]["uniqueItems"], True)
        entry_pattern = policy["properties"]["policy_rsl_entry"]["pattern"]
        self.assertEqual(entry_pattern, "^[0-9a-f]{64}$")
        entry_re = re.compile(entry_pattern)
        valid_entry = self.envelope["policy"]["policy_rsl_entry"]
        self.assertIsNotNone(entry_re.fullmatch(valid_entry))
        self.assertEqual(self._verify(self.envelope).policy_rsl_entry, valid_entry)
        self.assertEqual(signature["if"]["properties"]["authenticator"]["const"], "fido2")
        self.assertEqual(set(signature["then"]["required"]),
                         {"authenticator_data_b64", "client_data_json_b64"})
        src = SCHEMA.parents[3] / "native/crates/csl-crypto-jcs/src/dsse_multisig.rs"
        wire = re.search(r'const WIRE: &str = r#"(.*?)"#;', src.read_text(encoding="ascii"), re.S)
        self.assertIsNotNone(wire)
        rust_fixture = json.loads(wire[1])
        self.assertEqual(rust_fixture, self.envelope)
        validator = None
        if importlib.util.find_spec("jsonschema") is not None:
            import jsonschema

            jsonschema.Draft202012Validator.check_schema(schema)
            validator = jsonschema.Draft202012Validator(schema)
            validator.validate(self.envelope)
            validator.validate(rust_fixture)
            missing = deepcopy(self.envelope)
            del missing["signatures"][0]["client_data_json_b64"]
            self.assertFalse(validator.is_valid(missing))

        for bad_entry in ("a" * 40, "a" * 63, "a" * 65, "A" * 64):
            with self.subTest(policy_rsl_entry=bad_entry):
                self.assertIsNone(entry_re.fullmatch(bad_entry))
                bad_env = deepcopy(self.envelope)
                bad_env["policy"]["policy_rsl_entry"] = bad_entry
                if validator is not None:
                    self.assertFalse(validator.is_valid(bad_env))
                bad_rec = replace(self.record, policy_rsl_entry=bad_entry)
                self._refused(E_MULTISIG_THRESHOLD_UNMET, bad_env, bad_rec)

        for change in ({"m": 1}, {"m": 6}, {"n": 4}, {"signature_verified": False}):
            with self.subTest(policy=change):
                record = replace(self.record, **change)
                envelope = deepcopy(self.envelope)
                envelope["policy"].update(m=record.m, n=record.n)
                self._refused(E_MULTISIG_THRESHOLD_UNMET, envelope, record)

        self._refused(E_MESH_OFFLINE_EGRESS, self.envelope, egress_guard=lambda: True)
        with patch.object(dsse, "time") as clock:
            clock.perf_counter_ns.side_effect = [0, 250_000, 0, 250_001]
            receipt = self._verify(self.envelope, enforce_perf_budget=True)
            self.assertEqual(receipt.elapsed_us, 250.0)
            self._refused(E_PERF_DSSE_MULTISIG, self.envelope, enforce_perf_budget=True)


if __name__ == "__main__":
    unittest.main()
