"""Contract, parity and hash-work checks for shared RFC 9162 inclusion proofs."""

from __future__ import annotations

import random
import unittest
from collections import Counter
from hashlib import sha256
from unittest.mock import patch

from recursion_core.plugin_security import _merkle_batch
from recursion_core.plugin_security import hybrid_trust as ht
from recursion_core.plugin_security.errors import Refused


class BatchInclusionTests(unittest.TestCase):
    def assert_parity(self, leaves, indices):
        root, paths = ht.inclusion_proofs_batch(leaves, indices)
        self.assertEqual(root, ht.merkle_root(leaves))
        self.assertIs(type(paths), tuple)
        for index, path in zip(indices, paths, strict=True):
            self.assertEqual(path, ht.inclusion_proof(leaves, index))
            self.assertIs(ht.verify_inclusion(leaves[index], index, len(leaves), path, root), True)

    def test_empty_queries_and_singleton(self):
        self.assertIn("inclusion_proofs_batch", ht.__all__)
        self.assertEqual(ht.inclusion_proofs_batch((), ()), (sha256(b"").digest(), ()))
        self.assert_parity((b"a", b"b", b"c"), ())
        self.assertEqual(ht.inclusion_proofs_batch((b"",), (0, 0)), (sha256(b"\x00").digest(), ((), ())))

    def test_unpaired_leaf_rises_twice(self):
        leaves = (b"a", b"b", b"c", b"d", b"e")
        a, b, c, d, e = (sha256(b"\x00" + leaf).digest() for leaf in leaves)
        ab = sha256(b"\x01" + a + b).digest()
        cd = sha256(b"\x01" + c + d).digest()
        left = sha256(b"\x01" + ab + cd).digest()
        root = sha256(b"\x01" + left + e).digest()
        self.assertEqual(ht.inclusion_proofs_batch(leaves, (4, 1, 4)), (root, ((left,), (a, cd, e), (left,))))

    def test_all_small_tree_paths(self):
        for size in range(1, 34):
            with self.subTest(size=size):
                leaves = tuple(bytes([i % 7]) for i in range(size))
                self.assert_parity(leaves, tuple(reversed(range(size))))

    def test_randomized_paths_and_power_of_two_boundaries(self):
        rng = random.Random(238)
        sizes = {rng.randint(1, 2048) for _ in range(24)}
        for exponent in range(12):
            sizes.update((2**exponent - 1, 2**exponent, 2**exponent + 1))
        for size in sorted(sizes & set(range(1, 2049))):
            with self.subTest(size=size):
                leaves = tuple(rng.randbytes(rng.randrange(80)) for _ in range(size))
                sample = tuple(rng.randrange(size) for _ in range(5))
                self.assert_parity(leaves, (size - 1, *sample, 0, sample[0]))

    def test_bad_leaves_take_precedence_over_bad_indices(self):
        class BytesSubclass(bytes):
            pass

        for leaves in (None, [b"a"], b"a", (bytearray(b"a"),), (b"a", BytesSubclass(b"b"))):
            with self.subTest(leaves=leaves):
                for function, arg in ((ht.inclusion_proof, -1), (ht.inclusion_proofs_batch, (-1,)),
                                      (ht.inclusion_proofs_batch, ())):
                    with self.assertRaises(Refused) as caught:
                        function(leaves, arg)
                    self.assertEqual((caught.exception.code, caught.exception.detail), ("merkle_input_invalid", ""))

    def test_indices_require_an_exact_tuple(self):
        class TupleSubclass(tuple):
            pass

        for indices in (None, 0, [0], b"\x00", TupleSubclass((0,))):
            with self.subTest(indices=indices), self.assertRaises(Refused) as caught:
                ht.inclusion_proofs_batch((b"a",), indices)
            self.assertEqual((caught.exception.code, caught.exception.detail), ("merkle_input_invalid", "indices"))

    def test_invalid_index_matches_single_and_refuses_before_hashing(self):
        class IntSubclass(int):
            pass

        with patch.object(_merkle_batch, "sha256") as digest:
            for leaves in ((), (b"a", b"b")):
                for index in (-1, len(leaves), True, False, 0.0, IntSubclass(0), None, "1"):
                    indices = (1, 0, index) if leaves else (index,)
                    with self.subTest(size=len(leaves), index=index):
                        with self.assertRaises(Refused) as single:
                            ht.inclusion_proof(leaves, index)
                        with self.assertRaises(Refused) as batch:
                            ht.inclusion_proofs_batch(leaves, indices)
                        self.assertEqual(batch.exception.args, single.exception.args)
                        self.assertEqual(batch.exception.code, "merkle_input_invalid")
                        self.assertEqual(batch.exception.detail, "index")
            digest.assert_not_called()

    def test_hash_work_is_one_tree_independent_of_query_count(self):
        # Count actual domain-tagged hashes. Timing thresholds are sensitive to CI load.
        counts = Counter()

        def counted_hash(data):
            counts[data[:1]] += 1
            return sha256(data)

        with patch.object(_merkle_batch, "sha256", counted_hash):
            for size in (256, 257, 2048):
                leaves = tuple(i.to_bytes(2, "big") for i in range(size))
                for queries in (1, 8, 32):
                    with self.subTest(size=size, queries=queries):
                        indices = tuple((size - 1 - 37 * i) % size for i in range(queries))
                        counts.clear()
                        root, paths = ht.inclusion_proofs_batch(leaves, indices)
                        self.assertEqual(counts, {b"\x00": size, b"\x01": size - 1})
                        self.assertLessEqual(sum(map(len, paths)), queries * (size - 1).bit_length())

                        counts.clear()
                        self.assertEqual(root, ht.merkle_root(leaves))
                        self.assertEqual(paths, tuple(ht.inclusion_proof(leaves, i) for i in indices))
                        # Each single path hashes every leaf except its target. Its sibling
                        # subtrees have one fewer internal node per subtree than leaves.
                        siblings = queries * (size - 1)
                        self.assertEqual(counts[b"\x00"], size + siblings)
                        self.assertEqual(counts[b"\x01"], size - 1 + siblings - sum(map(len, paths)))


if __name__ == "__main__":
    unittest.main()
