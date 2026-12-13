"""TrustStore.classify trusts the full developer key, not only its 128-bit key id.

The key id (``signing.key_id``) is ``ed25519:`` plus the first 32 hex of the key's SHA-256. It finds the
trusted entry; the trusted full key stored there must then equal the manifest's ``developer_key`` byte for
byte, or the verdict is ``unsigned`` with ``signer_key_id_collision``. A real collision cannot be made here, so
each case puts it in by hand: the trusted entry is stored under the other key's id, or the module's key id
function maps the other key onto the trusted key's id for this test only. Revocation stays by key id.
"""

from __future__ import annotations

import unittest
from types import MappingProxyType
from unittest import mock

from recursion_core.plugin_security import TrustStore, parse_manifest
from recursion_core.plugin_security import manifest as manifest_module
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.tests.support import Key, manifest_bytes, needs_crypto
from recursion_core.setup import doctor


def signed(key: Key):
    raw = manifest_bytes(key.public)
    return parse_manifest(raw), key.sign(raw)


@needs_crypto
class FullKeyTrustTests(unittest.TestCase):

    def setUp(self) -> None:
        self.trusted = Key()       # A: the key the install trusts
        self.other = Key()         # B: another key, given A's key id below
        self.kid = key_id(self.trusted.public)

    def colliding_key_id(self):
        """``key_id`` as classify sees it, with B mapped onto A's id: a collision made for this test."""
        real = key_id
        other = self.other.public
        kid = self.kid
        return lambda hex_key: kid if hex_key == other else real(hex_key)

    def test_an_honest_signed_manifest_still_classifies_signed(self) -> None:
        store = TrustStore({"dev": self.trusted.public})
        manifest, signature = signed(self.trusted)
        self.assertEqual(store.classify(manifest, signature), ("signed", self.kid, "signature_valid_trusted_key"))

    def test_an_untrusted_key_is_still_not_on_the_list(self) -> None:
        store = TrustStore({"dev": self.trusted.public})
        manifest, signature = signed(self.other)
        self.assertEqual(store.classify(manifest, signature), ("unsigned", None, "signer_not_on_trusted_list"))

    def test_an_honest_bad_signature_is_still_invalid(self) -> None:
        store = TrustStore({"dev": self.trusted.public})
        manifest, _ = signed(self.trusted)
        _, signature = signed(self.other)
        self.assertEqual(store.classify(manifest, signature), ("unsigned", None, "signature_invalid"))

    def test_a_colliding_key_id_with_a_valid_signature_is_refused(self) -> None:
        store = TrustStore({"dev": self.trusted.public})
        manifest, signature = signed(self.other)
        with mock.patch.object(manifest_module, "key_id", self.colliding_key_id()):
            self.assertEqual(manifest_module.key_id(self.other.public), self.kid)
            verdict = store.classify(manifest, signature)
            # A's own manifest is unaffected by the same patch.
            honest = store.classify(*signed(self.trusted))
        self.assertEqual(verdict, ("unsigned", None, "signer_key_id_collision"))
        self.assertEqual(honest, ("signed", self.kid, "signature_valid_trusted_key"))

    def test_a_trusted_entry_stored_under_another_keys_id_does_not_trust_that_key(self) -> None:
        """The store's state made directly: B's real key id names an entry that holds A's full key."""
        store = TrustStore({"dev": self.trusted.public})
        store._keys = MappingProxyType({key_id(self.other.public): ("dev", self.trusted.public)})
        manifest, signature = signed(self.other)
        self.assertEqual(store.classify(manifest, signature), ("unsigned", None, "signer_key_id_collision"))

    def test_revocation_by_key_id_still_comes_first_for_a_colliding_key(self) -> None:
        store = TrustStore({"dev": self.trusted.public}, revoked_key_ids=frozenset({self.kid}))
        manifest, signature = signed(self.other)
        with mock.patch.object(manifest_module, "key_id", self.colliding_key_id()):
            verdict = store.classify(manifest, signature)
        self.assertEqual(verdict, ("unsigned", None, "signer_key_revoked"))
        self.assertEqual(store.classify(*signed(self.trusted)), ("unsigned", None, "signer_key_revoked"))


class TrustCodeVocabularyTests(unittest.TestCase):

    def test_the_doctor_reads_the_collision_verdict_as_a_trust_code(self) -> None:
        self.assertIn("signer_key_id_collision", doctor._TRUST_CODES)


if __name__ == "__main__":
    unittest.main()
