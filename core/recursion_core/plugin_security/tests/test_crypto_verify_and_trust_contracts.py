"""Offline byte, signature and admission contracts for the plugin trust paths."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from importlib.util import find_spec
from itertools import permutations
from threading import Barrier
import unittest

from recursion_core.plugin_security import hybrid_trust as hybrid
from recursion_core.plugin_security import signing
from recursion_core.plugin_security._signature_policy import (
    ALLOW_MISSING, REQUIRE_SIGNED, enforce_signature_policy,
)
from recursion_core.plugin_security.canonical import (
    CANONICAL_PROFILE_JCS as JCS, CANONICAL_PROFILE_V0 as V0, canonical, parse,
)
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.manifest import TrustStore, parse_manifest
from recursion_core.plugin_security.tests.test_hybrid_trust import Signer


def toggle(data, index, bit):
    changed = bytearray(data)
    changed[index] ^= 1 << bit
    return bytes(changed)


class Contract(unittest.TestCase):
    def refused(self, code, call, *args, detail=None, **kwargs):
        with self.assertRaises(Refused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        if detail is not None:
            self.assertEqual(caught.exception.detail, detail)


class CanonicalContracts(Contract):
    def round_trip(self, profile, value, expected):
        raw = canonical(value, profile=profile)
        self.assertIs(type(raw), bytes)
        self.assertEqual(raw, expected)
        decoded = parse(expected, profile=profile)
        self.assertEqual(decoded, value)
        self.assertEqual(canonical(decoded, profile=profile), raw)

    def test_independent_outer_and_inner_orders(self):
        limit = 2**53 - 1
        expected = (b'{"10":{"A":[false,null,true],"a":9007199254740991,"z":-9007199254740991},'
                    b'"2":"\\u001f","Z":0,"a":"\\n"}')
        for inner in permutations([("z", -limit), ("A", [False, None, True]), ("a", limit)]):
            for outer in permutations([("2", "\x1f"), ("10", dict(inner)), ("a", "\n"), ("Z", 0)]):
                for profile in (JCS, V0):
                    self.round_trip(profile, dict(outer), expected)

    def test_utf16_order_and_distinct_unicode_spellings(self):
        # U+10000 sorts before U+E000 in UTF-16. Neither spelling of e acute is folded.
        fields = [("\ue000", "\u00e9"), ("\U00010000", "e\u0301"), ("a", "\u03bb")]
        expected = '{"x":[{"a":"\u03bb","\U00010000":"e\u0301","\ue000":"\u00e9"}]}'.encode("utf-8")
        for order in permutations(fields):
            value = {"x": [dict(order)]}
            self.round_trip(JCS, value, expected)
            self.refused("noncanonical_value", canonical, value, profile=V0)
        self.refused("noncanonical_value", parse, expected, profile=V0)
        self.refused("noncanonical_value", canonical, [{"\ue000": 0}], profile=V0, detail="key")
        self.refused("noncanonical_value", canonical, {"x": ["\u03bb"]}, profile=V0, detail="non-ASCII text")
        paired = br'{"x":["\ud800\udc00"]}'
        self.assertEqual(parse(paired, profile=JCS), {"x": ["\U00010000"]})
        self.refused("noncanonical_value", parse, paired, profile=V0)

    def test_nested_keys_and_scalars(self):
        for bad in (None, True, 17, b"k", ("k",)):
            for profile, reason in ((JCS, "E_JCS_ID_NOT_STRING"), (V0, "key")):
                self.refused("noncanonical_value", canonical, [{"x": [{bad: 1}]}],
                             profile=profile, detail=reason)
        for bad in ("\ud800", "\udfff", "ok\udbff!", "a\udc00"):
            for value in ({"a": [bad]}, [{"b": {bad: 1}}]):
                self.refused("noncanonical_value", canonical, value, profile=V0)
                self.refused("noncanonical_value", canonical, value, profile=JCS, detail="E_JCS_LONE_SURROGATE")
        for value, error in ((float("nan"), "E_JCS_NONFINITE"), (float("inf"), "E_JCS_NONFINITE"),
                             (-float("inf"), "E_JCS_NONFINITE"), (2**53, "E_JCS_INT_RANGE"),
                             (-(2**53), "E_JCS_INT_RANGE")):
            obj = {"x": [0, {"y": value}]}
            self.refused("noncanonical_value", canonical, obj, profile=JCS, detail=error)
            self.refused("noncanonical_value", canonical, obj, profile=V0)

    def test_nested_wire_refusals(self):
        for token, reason in ((b"NaN", "NONFINITE"), (b"Infinity", "NONFINITE"), (b"-Infinity", "NONFINITE"),
                              (br'"\ud800"', "LONE_SURROGATE"), (br'{"\udfff":0}', "LONE_SURROGATE"),
                              (br'{"A":0,"\u0041":1}', "DUP_KEY"), (b"9007199254740992", "INT_RANGE")):
            with self.subTest(token=token):
                raw = b'{"x":[{"y":' + token + b'}]}'
                self.refused("noncanonical_value", parse, raw, profile=V0)
                self.refused("noncanonical_value", parse, raw, profile=JCS, detail="E_JCS_" + reason)

    def test_last_legal_leaf_and_first_illegal_leaf(self):
        for profile, limit, error in ((V0, 32, "too deep"), (JCS, 64, "E_JCS_DEPTH")):
            value, raw = 0, b"0"
            for _ in range(limit // 2):
                value, raw = {"x": [value]}, b'{"x":[' + raw + b']}'
            self.round_trip(profile, value, raw)
            self.refused("noncanonical_value", canonical, [value], profile=profile, detail=error)
            self.refused("noncanonical_value", parse, b"[" + raw + b"]", profile=profile, detail=error)

    def test_jcs_size_counts_utf8_bytes_and_escapes(self):
        value = "\u00e9" * 131068 + "\x00"
        raw = b'"' + b"\xc3\xa9" * 131068 + br'\u0000"'
        self.assertEqual(len(raw), 1 << 18)
        self.round_trip(JCS, value, raw)
        self.refused("noncanonical_value", canonical, value + "x", profile=JCS, detail="E_JCS_SIZE")
        self.refused("noncanonical_value", parse, raw[:-1] + b'x"', profile=JCS, detail="E_JCS_SIZE")

    def test_v0_size_is_enforced_at_the_hybrid_wire(self):
        value = "x" * ((1 << 20) - 2)
        raw = b'"' + value.encode("ascii") + b'"'
        self.assertEqual(hybrid.encode(value), raw)
        self.assertEqual(hybrid.decode(raw), value)
        over = raw[:-1] + b'y"'
        self.round_trip(V0, value + "y", over)
        self.refused("noncanonical_value", hybrid.encode, value + "y", detail="too large")
        self.refused("noncanonical_value", hybrid.decode, over, detail="not bounded bytes")


# Public test vector signed once with pyca Ed25519 over exactly these manifest bytes.
PUBLIC = "6b567027ef59e5d3751e73e344d1a7a5b2e480de032493188b34bb4acbad1859"
KID = "ed25519:bb4c1dbd77687769b6590b7778331e9f"
SIGNATURE = ("86191ef7b2d8a01f059c79fabb4f523a0e5c685b56e53eabeea7a29328dbcba3"
             "4b935d873fd975e7ff3ab93924b613b7421384870085731ed1edf56bc4eb2b01")
MANIFEST = (
    b'{"artifact_sha256":"8ebf2552c17f74ad7616620a896e2ec274d80e16500f3cca330d8f1c3638a807",'
    b'"credential_refs":[],"dependency_lock_sha256":null,"developer_key":"' + PUBLIC.encode("ascii") +
    b'","install_scripts":[],"network_destinations":[],"permissions":["read"],'
    b'"plugin_id":"contract.alpha","schema":"csl-plugin-manifest/vNext","version":"1.0.0"}'
)
SIGNED = ("signed", KID, "signature_valid_trusted_key")
needs_crypto = unittest.skipUnless(find_spec("cryptography") is not None, "cryptography is absent")


class ManifestContracts(Contract):
    def setUp(self):
        self.manifest = parse_manifest(MANIFEST)
        self.trust = TrustStore({"alpha": PUBLIC})

    def denied(self, store, manifest, signature, reason):
        state, kid, why = store.classify(manifest, signature)
        self.assertEqual((state, kid, why), ("unsigned", None, reason))
        for policy in (ALLOW_MISSING, REQUIRE_SIGNED):
            self.refused("signature_invalid", enforce_signature_policy, policy=policy, signature_present=True,
                         trust_state=state, reason=why, detail=reason)

    def test_manifest_limit_on_otherwise_valid_v0_bytes(self):
        # Each script adds its quotes and one comma except for the first.
        width = 190
        count, remaining = divmod(65536 - len(MANIFEST) + 1, width + 3)
        scripts = [str(i).rjust(width, "x") for i in range(count)]
        scripts.append("y" * (remaining - 3))
        value = dict(parse(MANIFEST), install_scripts=scripts)
        raw = canonical(value)
        self.assertEqual(len(raw), 65536)
        self.assertEqual(parse_manifest(raw).raw, raw)
        scripts[-1] += "z"
        over = canonical(value)
        self.assertEqual(len(over), 65537)
        self.assertEqual(parse(over), value)
        self.refused("plugin_file_too_large", parse_manifest, over, detail="manifest.json")

    def test_reference_binds_every_manifest_and_signature_byte(self):
        key, sig = bytes.fromhex(PUBLIC), bytes.fromhex(SIGNATURE)
        self.assertEqual(self.manifest.raw, MANIFEST)
        self.assertEqual(signing.key_id(PUBLIC), KID)
        self.assertIs(hybrid.ed25519_verify(key, MANIFEST, sig), True)
        # Rotate the bit position over the whole input, including structural bytes.
        for field, raw in enumerate((key, MANIFEST, sig)):
            for i in range(len(raw)):
                args = [key, MANIFEST, sig]
                args[field] = toggle(raw, i, i % 8)
                self.assertIs(hybrid.ed25519_verify(*args), False, (field, i))

    def test_unlisted_and_revoked_before_backend_lookup(self):
        empty = TrustStore({})
        self.denied(empty, self.manifest, SIGNATURE, "signer_not_on_trusted_list")
        for store in (empty, self.trust):
            self.refused("revocation_not_durable", store.revoke, KID)
            self.assertEqual(store.generation(KID), 1)
            self.denied(store, self.manifest, SIGNATURE, "signer_key_revoked")
            self.denied(store, self.manifest, "bad", "signer_key_revoked")

    def test_trusted_verdict_or_typed_backend_refusal(self):
        if find_spec("cryptography") is None:
            self.refused("signature_backend_unavailable", signing.verify, PUBLIC, SIGNATURE, MANIFEST)
            self.refused("signature_backend_unavailable", self.trust.classify, self.manifest, SIGNATURE)
        else:
            self.assertEqual(self.trust.classify(self.manifest, SIGNATURE), SIGNED)
            enforce_signature_policy(policy=REQUIRE_SIGNED, signature_present=True,
                                     trust_state=SIGNED[0], reason=SIGNED[2])

    @needs_crypto
    def test_each_bit_under_the_live_verifier_after_success(self):
        self.assertIs(signing.verify(PUBLIC, SIGNATURE, MANIFEST), True)
        for field, raw in enumerate((bytes.fromhex(PUBLIC), bytes.fromhex(SIGNATURE), MANIFEST)):
            for i in range(len(raw)):
                for bit in range(8):
                    changed = toggle(raw, i, bit)
                    args = [PUBLIC, SIGNATURE, MANIFEST]
                    args[field] = changed if field == 2 else changed.hex()
                    self.assertIs(signing.verify(*args), False, (field, i, bit))
        self.assertIs(signing.verify(PUBLIC, SIGNATURE, MANIFEST), True)

    @needs_crypto
    def test_parseable_changes_and_revocation_override_a_warm_cache(self):
        self.assertEqual(self.trust.classify(self.manifest, SIGNATURE), SIGNED)
        for marker in (b"contract.alpha", b"1.0.0", b"8ebf2552"):
            other = parse_manifest(toggle(MANIFEST, MANIFEST.index(marker), 0))
            self.denied(self.trust, other, SIGNATURE, "signature_invalid")
        other = parse_manifest(toggle(MANIFEST, MANIFEST.index(PUBLIC.encode("ascii")), 0))
        self.denied(self.trust, other, SIGNATURE, "signer_not_on_trusted_list")
        self.denied(self.trust, self.manifest, toggle(bytes.fromhex(SIGNATURE), 63, 0).hex(), "signature_invalid")
        self.assertEqual(self.trust.classify(self.manifest, SIGNATURE), SIGNED)
        self.refused("revocation_not_durable", self.trust.revoke, KID)
        self.assertIs(signing.verify(PUBLIC, SIGNATURE, MANIFEST), True)
        self.denied(self.trust, self.manifest, SIGNATURE, "signer_key_revoked")

    @needs_crypto
    def test_shared_verifier_with_more_signed_manifests_than_cache_slots(self):
        private, _ = signing.signing_backend()
        start = Barrier(4, timeout=5)

        def verify_batch(worker):
            start.wait()
            for n in range(20):
                seed = sha256(f"contract-key-{worker}-{n}".encode("ascii")).digest()
                key = private.from_private_bytes(seed)
                public = key.public_key().public_bytes_raw()
                kid = "ed25519:" + sha256(public).hexdigest()[:32]
                data = dict(parse(MANIFEST), developer_key=public.hex(), version=f"1.{worker}.{n}")
                msg = bytearray(canonical(data))
                sig = key.sign(bytes(msg)).hex()
                self.assertEqual(signing.key_id(public.hex()), kid)
                self.assertIs(signing.verify(public.hex(), sig, memoryview(msg)), True)
                index = msg.index(b"contract.alpha")
                msg[index] ^= 1
                self.assertIs(signing.verify(public.hex(), sig, msg), False)
                msg[index] ^= 1
                self.assertIs(signing.verify(public.hex(), sig, msg), True)
                self.assertEqual(self.trust.classify(self.manifest, SIGNATURE), SIGNED)

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(verify_batch, range(4)))


class HybridContracts(Contract):
    # The repository's deterministic test signer supplies bytes only. All decisions
    # below use the real wire readers, verifiers and trust domain.
    @classmethod
    def setUpClass(cls):
        publisher = Signer("contracts-publisher")
        revoker = Signer("contracts-revoker")
        witnesses = (Signer("contracts-a"), Signer("contracts-b"))
        cls.key = publisher.key
        cls.policy = hybrid.TrustPolicy("test.log", (cls.key,), revoker.key,
                                        tuple(w.key for w in witnesses), 2, 60)
        cls.artifact = b"contract plugin\n"
        cls.digest = sha256(cls.artifact).hexdigest()
        cls.manifest = hybrid.encode(dict(artifact_sha256=cls.digest, plugin_id="alpha.one",
                                          profile="csl-cj/v0", publisher=cls.key.key_id, version="1.0.0"))
        cls.envelope = publisher.sign("manifest", cls.manifest)
        leaf = hybrid.log_leaf(cls.manifest, cls.envelope)
        common = dict(profile="csl-cj/v0", log_id="test.log", issued_at="2026-01-01T00:00:00Z")
        cls.checkpoint = hybrid.encode(dict(common, root=hybrid.merkle_root((leaf,)).hex(), size=1))
        cls.votes = tuple(w.sign("checkpoint", cls.checkpoint) for w in witnesses)
        body = hybrid.encode(dict(common, epoch=1, revoked=[]))
        cls.initial = body, revoker.sign("revocations", body)
        body = hybrid.encode(dict(common, epoch=2, revoked=[cls.key.mldsa65_id],
                                  issued_at="2026-01-01T00:01:00Z"))
        cls.update = body, revoker.sign("revocations", body)

    def setUp(self):
        self.now = datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc)

    def domain(self, backend=hybrid.REFERENCE):
        domain = hybrid.TrustDomain(self.policy, clock=lambda: self.now, backend=backend)
        self.assertEqual(domain.observe_revocations(*self.initial), 1)
        self.assertEqual(domain.observe_checkpoint(self.checkpoint, self.votes), 1)
        self.assertEqual(domain.state, (1, 1))
        return domain

    def admit(self, domain):
        return domain.admit(self.manifest, self.artifact, self.envelope, 0, ())

    def test_both_signatures_bind_the_complete_header(self):
        digest = sha256(b"recursion.plugin.hybrid.key/v1\0" + self.key.ed25519 + self.key.mldsa65).hexdigest()
        self.assertEqual(self.key.key_id, "hybrid:" + digest)
        header = b"recursion.plugin.hybrid.manifest/v1\0csl-cj/v0\0hybrid:" + digest.encode("ascii") + b"\0"
        message = header + self.manifest
        self.assertEqual(hybrid.signing_input("manifest", self.key, self.manifest), message)
        obj = hybrid.decode(self.envelope)
        for name, verify in (("ed25519", hybrid.ed25519_verify), ("mldsa65", hybrid.mldsa65_verify)):
            public, sig = getattr(self.key, name), bytes.fromhex(obj[name])
            self.assertIs(verify(public, message, sig), True)
            for index in (0, header.index(b"manifest"), header.index(b"\0"), header.index(b"csl"),
                          header.index(b"hybrid:"), len(header) - 2, len(header) - 1, len(header)):
                with self.subTest(algorithm=name, byte=index):
                    self.assertIs(verify(public, toggle(message, index, 0), sig), False)

    def check_changes(self, backend):
        def verify(payload, wire):
            return hybrid.verify_hybrid(self.key, "manifest", payload, wire, backend=backend)

        self.assertIs(verify(self.manifest, self.envelope), True)
        obj = hybrid.decode(self.envelope)
        for bit in range(8):
            self.assertIs(verify(toggle(self.manifest, self.manifest.index(b"alpha"), bit), self.envelope), False)
            for field, offsets in (("ed25519", (0, 31, 32, 63)), ("mldsa65", (0, 47, 48, 3247, 3248, 3308))):
                raw = bytes.fromhex(obj[field])
                for index in offsets:
                    with self.subTest(field=field, byte=index, bit=bit):
                        changed = toggle(raw, index, bit).hex()
                        wire = hybrid.encode({**obj, field: changed})
                        self.assertIs(verify(self.manifest, wire), False)
        # Keep the envelope canonical and the id well formed for all 256 changes.
        digest = bytes.fromhex(obj["key_id"].split(":")[1])
        for index in range(32):
            for bit in range(8):
                kid = "hybrid:" + toggle(digest, index, bit).hex()
                wire = hybrid.encode(dict(obj, key_id=kid))
                self.assertIs(verify(self.manifest, wire), False, (index, bit))
        for label in (b"Ed25519", b"ML-DSA-65", b"csl-cj/v0"):
            index = self.envelope.index(label) + len(label) - 1
            self.assertIs(verify(self.manifest, toggle(self.envelope, index, 0)), False)
        self.assertIs(verify(self.manifest, self.envelope), True)

    def test_reference_rejects_one_bit_changes(self):
        self.check_changes(hybrid.REFERENCE)

    @needs_crypto
    def test_cryptography_rejects_one_bit_changes(self):
        try:
            signing.mldsa65_verifier()
        except Refused as exc:
            self.assertEqual(exc.code, "pqc_backend_unavailable")
            self.skipTest("cryptography has no ML-DSA-65")
        self.check_changes(hybrid.CRYPTOGRAPHY)
        self.check_expiry(hybrid.CRYPTOGRAPHY)

    def test_tamper_verdicts_precede_inclusion_and_leave_state_intact(self):
        domain = self.domain()
        expected = hybrid.Admission("alpha.one", "1.0.0", self.key.key_id, self.digest, 1, 1)
        self.assertEqual(self.admit(domain), expected)
        obj = hybrid.decode(self.envelope)
        for field in ("ed25519", "mldsa65", "key_id", "profile", "algorithm"):
            text = obj[field].encode("ascii")
            index = self.envelope.index(text)
            if field in ("ed25519", "mldsa65", "key_id"):
                index += next(i for i, c in enumerate(text) if 48 <= c <= 57)
            wire = toggle(self.envelope, index, 0)
            self.refused("manifest_signature_invalid", domain.admit, self.manifest, self.artifact, wire, 0, ())
        for marker, code in ((b"alpha", "manifest_signature_invalid"), (b"csl-cj/v0", "manifest_invalid")):
            changed = toggle(self.manifest, self.manifest.index(marker), 1)
            self.refused(code, domain.admit, changed, self.artifact, self.envelope, 0, ())
        # A one-bit change to a decimal digit keeps the publisher digest valid hex.
        kid = self.key.key_id.encode("ascii")
        position = self.manifest.index(kid) + next(i for i, c in enumerate(kid) if 48 <= c <= 57)
        unknown = toggle(self.manifest, position, 0)
        self.refused("manifest_publisher_unknown", domain.admit, unknown, self.artifact, self.envelope, 0, ())
        self.refused("artifact_mismatch", domain.admit, self.manifest, toggle(self.artifact, 0, 0),
                     self.envelope, 0, ())
        self.assertEqual(domain.state, (1, 1))
        self.assertEqual(self.admit(domain), expected)

    def test_expired_view_cannot_be_renewed_by_a_changed_epoch(self):
        self.check_expiry(hybrid.REFERENCE)

    def check_expiry(self, backend):
        domain = self.domain(backend)
        self.assertEqual(self.admit(domain).revocation_epoch, 1)
        self.now += timedelta(microseconds=1)
        self.refused("revocations_not_fresh", self.admit, domain)
        body, sig = self.update
        changed = toggle(body, body.index(b'"epoch":2') + len(b'"epoch":'), 0)
        self.assertEqual(hybrid.decode(changed)["epoch"], 3)
        self.refused("revocations_signature_invalid", domain.observe_revocations, changed, sig)
        self.assertEqual(domain.state, (1, 1))
        self.refused("revocations_not_fresh", self.admit, domain)
        self.assertEqual(domain.observe_revocations(body, sig), 2)
        self.refused("revoked_publisher", self.admit, domain)
        self.assertEqual(domain.state, (1, 2))

    def test_parallel_readers_and_identical_revocation_updates(self):
        domain = self.domain()
        barrier = Barrier(4, timeout=5)

        def run(worker):
            barrier.wait()
            for profile in (JCS, V0):
                decoded = parse(self.manifest, profile=profile)
                items = list(decoded.items())
                ordered = dict(items[worker:] + items[:worker])
                self.assertEqual(canonical(ordered, profile=profile), self.manifest)
            self.assertEqual(self.admit(domain).revocation_epoch, 1)
            barrier.wait()
            self.assertEqual(domain.observe_revocations(*self.update), 2)
            self.refused("revoked_publisher", self.admit, domain)
            self.refused("revocations_rollback", domain.observe_revocations, *self.initial)
            self.assertEqual(domain.state, (1, 2))

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(run, range(4)))


if __name__ == "__main__":
    unittest.main()
