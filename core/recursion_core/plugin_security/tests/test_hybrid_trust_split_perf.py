"""Hybrid trust contracts for public-key reuse, proof walks and bounded allocations."""

from __future__ import annotations

import json
import os
import random
import sys
import sysconfig
import tracemalloc
import unittest
from datetime import datetime, timezone
from hashlib import sha256
from unittest.mock import patch

from recursion_core.plugin_security import _hybrid_trust_primitives as primitives
from recursion_core.plugin_security import hybrid_trust as ht
from recursion_core.plugin_security.errors import Refused


def _peak(call, *args):
    active = tracemalloc.is_tracing()
    if not active:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        start = tracemalloc.get_traced_memory()[0]
        result = call(*args)
        return result, tracemalloc.get_traced_memory()[1] - start
    finally:
        if not active:
            tracemalloc.stop()


def _key(index):
    public = ht._ed_encode(ht._ed_multiply(index))
    return ht.HybridKey(public, bytes([index]) * ht.MLDSA65_PUBLIC_BYTES)


class KeyTests(unittest.TestCase):
    def test_identifiers_and_wire_bytes_under_simulated_windows(self):
        key = _key(1)
        ed, ml = bytes(range(64)), b"\xab" * 3309
        payload = b"line 1\r\nline 2\n"
        pair = b"recursion.plugin.hybrid.key/v1\x00" + key.ed25519 + key.mldsa65
        kid = "hybrid:" + sha256(pair).hexdigest()
        wire = json.dumps({"algorithm": "Ed25519+ML-DSA-65", "key_id": kid, "profile": "csl-cj/v0",
                           "ed25519": ed.hex(), "mldsa65": ml.hex()}, sort_keys=True, separators=(",", ":"))
        sysconfig.get_config_vars()  # Resolve the host build before changing platform names, as in the CI harness.
        with patch.object(sys, "platform", "win32"), patch.object(os, "name", "nt"):
            self.assertEqual(key.key_id, kid)
            self.assertEqual(key.ed25519_id, "ed25519:" + sha256(key.ed25519).hexdigest())
            self.assertEqual(key.mldsa65_id, "mldsa65:" + sha256(key.mldsa65).hexdigest())
            self.assertEqual(ht.hybrid_envelope(key, ed, ml), wire.encode("ascii"))
            for purpose in ("manifest", "checkpoint", "revocations"):
                domain = b"recursion.plugin.hybrid." + purpose.encode("ascii") + b"/v1"
                expected = b"\x00".join((domain, b"csl-cj/v0", kid.encode("ascii"), payload))
                self.assertEqual(ht.signing_input(purpose, key, payload), expected)

    def test_warm_cache_still_requires_exact_keys_and_validates_both_parts(self):
        class SubBytes(bytes):
            def __hash__(self):
                raise AssertionError("an unchecked key reached a cache")

        key = _key(2)
        for ed, ml, detail in (
            (SubBytes(key.ed25519), key.mldsa65, "Ed25519 part"),
            (ht._ENCODED_IDENTITY, b"", "Ed25519 part"),
            (bytes(32), key.mldsa65, "Ed25519 part"),
            (key.ed25519, SubBytes(key.mldsa65), "ML-DSA-65 part"),
            (key.ed25519, key.mldsa65[:-1], "ML-DSA-65 part"),
        ):
            with self.subTest(detail=detail), self.assertRaises(Refused) as caught:
                ht.HybridKey(ed, ml)
            self.assertEqual((caught.exception.code, caught.exception.detail), ("hybrid_key_invalid", detail))

    def test_replaced_operations_bypass_warm_entries(self):
        key = _key(3)
        expected = key.key_id, key.ed25519_id, key.mldsa65_id
        with patch.object(ht, "sha256", wraps=sha256) as digest:
            self.assertEqual((key.key_id, key.ed25519_id, key.mldsa65_id), expected)
            self.assertEqual(digest.call_count, 3)
        with patch.object(ht, "_ed_decode", side_effect=ValueError):
            with self.assertRaisesRegex(Refused, "hybrid_key_invalid"):
                ht.HybridKey(key.ed25519, key.mldsa65)
        self.assertEqual(ht.HybridKey(key.ed25519, key.mldsa65), key)

    def test_shared_component_never_merges_pair_or_revocation_identity(self):
        publisher, revoker, a, b = map(_key, range(1, 5))
        other = ht.HybridKey(publisher.ed25519, revoker.mldsa65)
        self.assertNotEqual(publisher.key_id, other.key_id)
        self.assertNotEqual(revoker.key_id, other.key_id)
        for anchor in (publisher, revoker):
            with self.assertRaisesRegex(Refused, "a key part is reused across roles"):
                ht.TrustPolicy("log", (other,), anchor, (a, b), 2, 60)
        for revoked, expected in ((publisher.ed25519_id, (True, False)), (revoker.mldsa65_id, (False, True))):
            view = ht._Revocations(1, datetime.now(timezone.utc), bytes(32), frozenset([revoked]))
            self.assertTrue(view.key_revoked(other))
            self.assertEqual((view.key_revoked(publisher), view.key_revoked(revoker)), expected)


class VerificationTests(unittest.TestCase):
    def test_valid_signature_does_not_cache_a_verdict(self):
        from recursion_core.plugin_security.tests.test_hybrid_trust import Signer, flip

        signer = Signer("split")
        args = signer.key, "manifest", b"test"
        envelope = signer.sign(*args[1:])
        self.assertTrue(ht.verify_hybrid(*args, envelope))
        for part in ("ed25519", "mldsa65"):
            self.assertFalse(ht.verify_hybrid(*args, flip(envelope, part)))
        with patch.object(ht, "ed25519_verify", return_value=1) as ed, \
                patch.object(ht, "mldsa65_verify", return_value=True) as ml:
            self.assertIs(ht.verify_hybrid(*args, envelope), False)
            ed.assert_called_once()
            ml.assert_called_once()
            self.assertIs(ed.call_args.args[1], ml.call_args.args[1])
            ml.side_effect = Refused("pqc_backend_unavailable")
            with self.assertRaisesRegex(Refused, "pqc_backend_unavailable"):
                ht.verify_hybrid(*args, envelope)

    def test_proof_walks_agree_with_batch_and_reject_extra_or_missing_nodes(self):
        rng = random.Random(9162)
        for size in (1, 2, 3, 7, 8, 9, 31, 32, 33):
            leaves = tuple(rng.randbytes(16) for _ in range(size))
            indices = tuple(range(size))
            root, paths = ht.inclusion_proofs_batch(leaves, indices)
            for i, path in enumerate(paths):
                self.assertEqual(ht.inclusion_proof(leaves, i), path)
                self.assertTrue(ht.verify_inclusion(leaves[i], i, size, path, root))
                self.assertFalse(ht.verify_inclusion(leaves[i], i, size, path + (root,), root))
                proof = ht.consistency_proof(leaves, i + 1)
                args = i + 1, size, ht.merkle_root(leaves[:i + 1]), root
                self.assertTrue(ht.verify_consistency(*args, proof))
                self.assertFalse(ht.verify_consistency(*args, proof + (root,)))
                if proof:
                    self.assertFalse(ht.verify_consistency(*args, proof[:-1]))


class AllocationTests(unittest.TestCase):
    def test_repeat_key_construction_does_not_rebuild_a_doubling_table(self):
        key = _key(5)
        got, peak = _peak(ht.HybridKey, key.ed25519, key.mldsa65)
        self.assertEqual(got, key)
        self.assertLess(peak, 8192)

    def test_repeated_policy_indexing_reuses_public_identifiers(self):
        keys = tuple(map(_key, range(1, 68)))
        policy = ht.TrustPolicy("log", keys[:64], keys[64], keys[65:], 2, 60)
        first = ht.TrustDomain(policy)
        second, peak = _peak(ht.TrustDomain, policy)
        self.assertEqual(first._publishers, second._publishers)
        self.assertIsNot(first._publishers, second._publishers)
        self.assertLess(peak, 8192)

    def test_public_caches_are_bounded_across_key_rotation(self):
        for index in range(1, 100):
            key = _key(index)
            self.assertEqual(len({key.key_id, key.ed25519_id, key.mldsa65_id}), 3)
        for cache, limit in ((ht._cached_ed_table, 32), (primitives._cached_id, 256)):
            info = cache.cache_info()
            self.assertLessEqual(info.currsize, limit)
            self.assertGreater(info.misses, info.currsize)


if __name__ == "__main__":
    unittest.main()
