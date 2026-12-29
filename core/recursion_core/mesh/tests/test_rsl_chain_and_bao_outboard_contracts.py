"""Seeded Bao range proofs and RSL histories, including independently anchored heads."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from random import Random
from struct import pack
from threading import Barrier
import unittest

from recursion_core.mesh import (
    E_BAO_CHUNK_VERIFY,
    E_DSSE_KEY_NOT_HW_ATTESTED,
    E_MULTISIG_THRESHOLD_UNMET,
    E_RSL_FENCE_STALE,
    MeshError,
    hw_dsse_multisig as dsse,
    storm_rsl as rsl,
    two_store_sync as sync,
)
from recursion_core.plugin_security import signing


GROUP = 16384
SIZES = (0, 1, 1023, 1024, 1025, 2048, GROUP - 1, GROUP, GROUP + 1, 2 * GROUP + 1025, 65536)
REF = "refs/heads/mesh"


def _flip(data, bit):
    index, shift = divmod(bit, 8)
    return data[:index] + bytes([data[index] ^ (1 << shift)]) + data[index + 1:]


def _payload(size):
    return Random(0xBA0 + size).randbytes(size)


def _groups(data, start, end):
    """Only release the part of each absolute 16 KiB group in the request."""
    return [
        data[max(start, pos):min(end, pos + GROUP)]
        for pos in range(start // GROUP * GROUP, end, GROUP)
        if start < end
    ]


class MeshContracts(unittest.TestCase):
    def refused(self, code, operation, *args, **kwargs):
        events = []
        with self.assertRaises(MeshError) as caught:
            operation(*args, plane_b_sink=events, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["code"], code)
        self.assertIs(events[0]["ok"], False)
        return caught.exception.detail


class BaoContracts(MeshContracts):
    @classmethod
    def setUpClass(cls):
        cls.cases = {}
        for size in SIZES:
            data = _payload(size)
            cls.cases[size] = (data, *sync.bao_create_outboard(data))

    def test_seeded_slices_and_absolute_group_boundaries(self):
        for size, (data, root, board) in self.cases.items():
            rng = Random(0xC11F + size)
            self.assertEqual(len(root), 32)
            self.assertEqual(len(board), 64 * max(0, (size - 1) // GROUP))
            ranges = {(0, 0), (size, size), (0, size), (size // 2, size // 2)}
            if size:
                ranges.add((size - 1, size))
                for _ in range(8 if size <= 2048 else 3):
                    start = rng.randrange(size)
                    ranges.add((start, rng.randint(start + 1, size)))
            for edge in (1024, GROUP, 2 * GROUP, 3 * GROUP):
                if edge < size:
                    ranges.add((edge - 1, edge + 1))
            for start, end in sorted(ranges):
                with self.subTest(size=size, start=start, end=end):
                    wire = sync.bao_encode_range(data, root, board, start, end)
                    args = root, size, wire, start, end
                    self.assertEqual(sync.bao_verify_range(*args), data[start:end])
                    if start == end or start // GROUP != (end - 1) // GROUP:
                        self.assertEqual(list(sync.bao_stream_verified(*args)), _groups(data, start, end))
                    if start == end:
                        self.assertEqual(wire, b"")
                        continue
                    bad_root = _flip(root, rng.randrange(256))
                    self.refused(E_BAO_CHUNK_VERIFY, sync.bao_verify_range, bad_root, size, wire, start, end)
                    bad_wire = _flip(wire, rng.randrange(8 * len(wire)))
                    self.refused(E_BAO_CHUNK_VERIFY, sync.bao_verify_range, root, size, bad_wire, start, end)

    def test_one_bit_in_source_and_transmitted_data(self):
        rng = Random(0xDA7A)
        for size, (data, root, board) in self.cases.items():
            bad_root = _flip(root, rng.randrange(256))
            self.refused(E_BAO_CHUNK_VERIFY, sync.bao_encode_range, data, bad_root, board, 0, size)
            # An aligned single-group proof always ends in that group's raw bytes.
            for pos in range(0, max(1, size), GROUP):
                end = min(pos + GROUP, size)
                group = data[pos:end]
                wire = sync.bao_encode_range(data, root, board, pos, end)
                self.assertEqual(sync.bao_verify_range(root, size, wire, pos, end), group)
                self.refused(E_BAO_CHUNK_VERIFY, sync.bao_verify_range, bad_root, size, wire, pos, end)
                if not size:
                    continue
                offset = len(wire) - len(group)
                self.assertEqual(wire[offset:], group)
                bits = range(8) if size == 1 else (rng.randrange(8 * len(group)),)
                for bit in bits:
                    with self.subTest(size=size, pos=pos, bit=bit):
                        damaged = _flip(data, pos * 8 + bit)
                        self.refused(E_BAO_CHUNK_VERIFY, sync.bao_encode_range, damaged, root, board, pos, end)
                        bad_wire = _flip(wire, offset * 8 + bit)
                        self.refused(E_BAO_CHUNK_VERIFY, sync.bao_verify_range, root, size, bad_wire, pos, end)

    def test_every_outboard_bit_on_a_path_that_uses_it(self):
        data, root, board = self.cases[4 * GROUP]
        self.assertEqual(len(board), 192)
        # The two paths share the root pair and visit opposite child pairs.
        for start, slot in ((0, 64), (2 * GROUP, 128)):
            end = start + GROUP
            wire = sync.bao_encode_range(data, root, board, start, end)
            self.assertEqual(wire, board[:64] + board[slot:slot + 64] + data[start:end])
            self.assertEqual(sync.bao_verify_range(root, len(data), wire, start, end), data[start:end])
            first = 0 if start == 0 else slot
            for bit in range(first * 8, (slot + 64) * 8):
                with self.subTest(bit=bit):
                    damaged = _flip(board, bit)
                    self.refused(E_BAO_CHUNK_VERIFY, sync.bao_encode_range, data, root, damaged, start, end)
                    bad_wire = _flip(wire, bit - (slot - 64) * 8)
                    self.refused(E_BAO_CHUNK_VERIFY, sync.bao_verify_range, root, len(data), bad_wire, start, end)

    def test_single_chunk_proof_binds_location_padding_and_all_root_bits(self):
        data, root, board = self.cases[65536]
        start, end = 37 * 1024 + 129, 37 * 1024 + 257
        wire = sync.bao_encode_range(data, root, board, start, end)
        # Six parent pairs and the entire chunk, even for one byte.
        self.assertEqual(len(wire), 6 * 64 + 1024)
        self.assertEqual(wire[-1024:], data[37 * 1024:38 * 1024])
        self.assertEqual(sync.bao_encode_range(data, root, board, start, start + 1), wire)
        verify = sync.bao_verify_range
        self.assertEqual(verify(root, len(data), wire, start, end), data[start:end])
        self.refused(E_BAO_CHUNK_VERIFY, verify, root, len(data), wire, start + 1024, end + 1024)
        for offset in (384, 384 + 129, len(wire) - 1):
            bad_wire = _flip(wire, offset * 8)
            self.refused(E_BAO_CHUNK_VERIFY, verify, root, len(data), bad_wire, start, end)
        for bit in range(256):
            with self.subTest(bit=bit):
                self.refused(E_BAO_CHUNK_VERIFY, verify, _flip(root, bit), len(data), wire, start, end)

    def test_invalid_range_fails_before_reading_proof(self):
        for size in (0, 1, 1025, GROUP + 1):
            data, root, board = self.cases[size]
            for start, end in ((-1, 0), (1, 0), (0, size + 1), (size + 1, size + 1),
                               (False, 0), (0, 0.0), (0, 1 << 64)):
                with self.subTest(size=size, start=start, end=end):
                    for fn, args in ((sync.bao_encode_range, (data, root, board)),
                                     (sync.bao_verify_range, (root, size, b""))):
                        detail = self.refused(E_BAO_CHUNK_VERIFY, fn, *args, start, end)
                        self.assertEqual(detail, "invalid root or byte range")

    def test_inventory_of_bao_roots_tracks_one_changed_object(self):
        roots = [self.cases[n][1] for n in SIZES]
        rng = Random(705)
        inventory = roots + roots[::2]
        rng.shuffle(inventory)
        original = sync.merkle_root_keys(roots)
        self.assertEqual(sync.merkle_root_keys(inventory), original)
        for i in (1, 4, 8):
            changed = _flip(_payload(SIZES[i]), rng.randrange(SIZES[i] * 8))
            new = sync.bao_create_outboard(changed).root
            peer = roots.copy()
            peer[i] = new
            diff, left, right = sync.merkle_walk_diff(inventory, peer)
            self.assertEqual(left, original)
            self.assertNotEqual(left, right)
            self.assertEqual(right, sync.merkle_root_keys(peer))
            self.assertEqual(diff, sync.IbltDiff((roots[i],), (new,)))


def _digest(entry):
    fields = pack(">QQ32s32s32s", entry.seq, entry.epoch, entry.ref_name_hash,
                  entry.target_oid, entry.prev_digest)
    return sha256(b"csl.rsl.v1\0" + fields).digest()


def _chain(count, seed=7):
    ref_hash = sha256(REF.encode("ascii")).digest()
    entries = []
    previous = bytes(32)
    for seq in range(1, count + 1):
        target = sha256(pack(">QQ", seed, seq)).digest()
        entry = rsl.RslEntry(seq, (1 << 63) + seq // 3, ref_hash, target, previous)
        entries.append(entry)
        previous = _digest(entry)
    return tuple(entries)


class RslContracts(MeshContracts):
    def test_independent_big_endian_history_and_every_head(self):
        for size, seed in ((9, 7), (33, 123), (257, 0)):
            entries = _chain(size, seed)
            fence = rsl.RslRefFence(rsl.InMemoryEtcdCas(), ref_key=REF)
            for i, entry in enumerate(entries, 1):
                with self.subTest(size=size, seq=i):
                    head = _digest(entry)
                    self.assertEqual(rsl.rsl_entry_digest(replace(entry)), head)
                    self.assertEqual(fence.append_ref_update(REF, i - 1, entry), (i, head))
                    self.assertEqual(rsl.verify_rsl_chain_offline(entries[:i]), head)
            self.assertEqual(fence.rsl_entries, entries)
            self.assertEqual(rsl.verify_rsl_chain_offline(list(entries)), _digest(entries[-1]))

    def test_broken_links_omissions_and_adjacent_swaps(self):
        entries = _chain(19)
        verify = rsl.verify_rsl_chain_offline
        self.assertEqual(verify(entries), _digest(entries[-1]))
        self.refused(E_RSL_FENCE_STALE, verify, ())
        for i, entry in enumerate(entries):
            with self.subTest(index=i):
                for field in ("prev_digest", "ref_name_hash", "target_oid"):
                    if field == "target_oid" and i == len(entries) - 1:
                        # The last target needs an external head. See the CAS test.
                        continue
                    altered = _flip(getattr(entry, field), i * 13)
                    changed = replace(entry, **{field: altered})
                    self.refused(E_RSL_FENCE_STALE, verify, entries[:i] + (changed,) + entries[i + 1:])
                if i + 1 < len(entries):
                    self.refused(E_RSL_FENCE_STALE, verify, entries[:i] + entries[i + 1:])
                    swapped = entries[:i] + (entries[i + 1], entry) + entries[i + 2:]
                    self.refused(E_RSL_FENCE_STALE, verify, swapped)
                    self.refused(E_RSL_FENCE_STALE, verify, entries[i + 1:])

    def test_well_linked_tail_edits_and_truncations_fail_against_stored_head(self):
        entries = _chain(12)
        store = rsl.InMemoryEtcdCas()
        writer = rsl.RslRefFence(store, ref_key=REF)
        for i, entry in enumerate(entries):
            writer.append_ref_update(REF, i, entry)
        current = store.read(REF)
        self.assertEqual(current, (len(entries), _digest(entries[-1])))
        edited = replace(entries[-1], target_oid=_flip(entries[-1].target_oid, 42))
        histories = [entries[:i] for i in range(1, len(entries))]
        histories.append(entries[:-1] + (edited,))
        for history in histories:
            with self.subTest(length=len(history)):
                head = rsl.verify_rsl_chain_offline(history)
                self.assertEqual(head, _digest(history[-1]))
                self.assertNotEqual(head, current[1])
                mirror = rsl.RslRefFence(store, history, ref_key=REF)
                nxt = replace(history[-1], seq=len(history) + 1, prev_digest=head)
                self.assertEqual(rsl.rsl_fence_check(history[-1], nxt), _digest(nxt))
                with self.assertRaises(MeshError) as caught:
                    mirror.append_ref_update(REF, current[0], nxt)
                self.assertEqual(caught.exception.code, E_RSL_FENCE_STALE)
                self.assertEqual(caught.exception.detail, "stored predecessor mismatch")
                self.assertEqual(mirror.rsl_entries, history)
                self.assertEqual(store.read(REF), current)
        nxt = _chain(13)[-1]
        self.assertEqual(writer.append_ref_update(REF, current[0], nxt), (13, _digest(nxt)))

    def test_signed_policy_rejects_wrong_signer_and_shorter_history(self):
        # RslEntry carries no signature. DSSE signs the policy bound to its digest.
        entries = _chain(9)
        head = rsl.verify_rsl_chain_offline(entries).hex()
        self.assertEqual(head, "44e5bd85480eb2961e24c12c383f5afbf18ae8111c05b3c38fb676716d8a5110")
        # Ed25519 known answers for this policy and payload. The test seeds
        # are SHA-256 of "mesh example " followed by alice, bob or carol.
        vectors = (
            ("HsijlIOIsae5wfqLCNx6RlL5Z90M_z1v_aG3SKLF3Yw",
             "Bb3WaEeuvum5ajBwQioORWPtz5d-_nU-5CRNJjP7Ut59IWiWKlL-g_BoDmr2GomkGaFgC0zhXBmPeZLLvt6-Ag"),
            ("zlRdHTHR5c2d7S9fc_06JTOJnWV4XPORuDrEcNXL4IM",
             "Qj7rrh7INNGcVAmGK23vNLP1sJilhUMXYSF-XPXfkicz0uQU-qzh5LgZGWz9mkmqdolfHmiZZC_lBQvfyB13Dg"),
            ("ZZ9_LwlS3q-7gOGxAJJHD-EGvZplijvKBSq2DAO6IF4",
             "P5KUvGOjGUyV0z8_KsbFL5LRjsHbUykiDmK-0uOVBNk9XOIjq55_Uly0S-aSbcZapyKzWSnSZw3Yk3j6JXCSBg"),
        )
        pae_hash = "54faf0aee679b41e89caa25fc48a56f1ddbe94577c05d94ab0b412265619948d"
        principals = ("human:alice", "human:bob")
        pins, signatures = [], []
        for name, (pub, sig) in zip((*principals, "human:carol"), vectors, strict=True):
            keyid = "test-key:" + name
            pins.append(dsse.PinnedHardwareKey(
                name, keyid, pub, sha256(keyid.encode("ascii")).hexdigest(), "", "", authenticator="piv",
            ))
            signatures.append(dict(principal=name, keyid=keyid, sig_b64=sig, alg="ed25519", authenticator="piv"))
        record = dsse.PolicyRslRecord(head, 2, 2, principals, tuple(pins[:2]))
        policy = dict(m=2, n=2, principals=list(principals), policy_rsl_entry=head)
        envelope = dict(payloadType="application/json", payload_jcs_b64=dsse.b64url_encode_nopad(b'{"action":"publish"}'),
                        policy=policy, signatures=signatures[:2])

        # The optional backend is absent on minimal builds. Match only the
        # known key, signature and message triples at the verifier seam.
        def known_answer(pub, sig, message):
            pair = dsse.b64url_encode_nopad(pub), dsse.b64url_encode_nopad(sig)
            return pair in vectors and sha256(message).hexdigest() == pae_hash

        options = {} if signing.backend_available() else {"ed25519_verify": known_answer}
        verify = dsse.verify_dsse_multisig
        receipt = verify(envelope, {head: record}, **options)
        self.assertEqual(receipt.verified_principals, principals)
        self.assertEqual(receipt.pae_sha256_hex, pae_hash)
        self.assertEqual(receipt.policy_rsl_entry, head)

        alice, bob, carol = signatures
        unknown = dict(envelope, signatures=[alice, carol])
        self.refused(E_DSSE_KEY_NOT_HW_ATTESTED, verify, unknown, {head: record}, **options)
        impostor = dict(envelope, signatures=[alice, dict(bob, sig_b64=carol["sig_b64"])])
        self.refused(E_MULTISIG_THRESHOLD_UNMET, verify, impostor, {head: record}, **options)
        # Even when the policy store knows both heads, signatures cannot move between them.
        older = rsl.verify_rsl_chain_offline(entries[:-1]).hex()
        store = {head: record, older: replace(record, policy_rsl_entry=older)}
        replay = dict(envelope, policy=dict(policy, policy_rsl_entry=older))
        self.refused(E_MULTISIG_THRESHOLD_UNMET, verify, replay, store, **options)


class ConcurrentContracts(unittest.TestCase):
    def test_competing_mirrors_commit_exactly_one_successor_per_round(self):
        store = rsl.InMemoryEtcdCas()
        history = _chain(5)
        writer = rsl.RslRefFence(store, ref_key=REF)
        for i, entry in enumerate(history):
            writer.append_ref_update(REF, i, entry)
        gate = Barrier(6, timeout=30)

        def compete(snapshot, candidate):
            mirror = rsl.RslRefFence(store, snapshot, ref_key=REF)
            gate.wait()
            try:
                result = mirror.append_ref_update(REF, len(snapshot), candidate)
            except MeshError as exc:
                return exc.code, mirror.rsl_entries
            return result, mirror.rsl_entries

        with ThreadPoolExecutor(max_workers=gate.parties) as pool:
            for _ in range(8):
                seq = len(history) + 1
                candidates = [
                    replace(history[-1], seq=seq, target_oid=sha256(pack(">QQ", seq, i)).digest(),
                            prev_digest=_digest(history[-1]))
                    for i in range(gate.parties)
                ]
                futures = [pool.submit(compete, history, entry) for entry in candidates]
                winners = []
                for entry, future in zip(candidates, futures, strict=True):
                    result, snapshot = future.result(timeout=40)
                    if result == E_RSL_FENCE_STALE:
                        self.assertEqual(snapshot, history)
                    else:
                        self.assertEqual(result, (seq, _digest(entry)))
                        self.assertEqual(snapshot, history + (entry,))
                        winners.append(entry)
                self.assertEqual(len(winners), 1)
                history += tuple(winners)
                self.assertEqual(store.read(REF), (seq, _digest(winners[0])))
                self.assertEqual(rsl.verify_rsl_chain_offline(history), _digest(winners[0]))

    def test_parallel_partial_groups_never_release_damaged_group(self):
        data = _payload(2 * GROUP + 1025)
        root, board = sync.bao_create_outboard(data)
        start, end = GROUP - 37, GROUP + 2400
        wire = sync.bao_encode_range(data, root, board, start, end)
        gate = Barrier(8, timeout=30)

        def read(i):
            # Damage the last leaf of the second group after reading the first.
            local = bytearray(wire)
            stream = sync.bao_stream_verified(root, len(data), local, start, end)
            first = next(stream)
            gate.wait()
            if i % 2:
                local[-1] ^= 1 << i
            released = [first]
            try:
                released.extend(stream)
            except MeshError as exc:
                return exc.code, released
            return None, released

        with ThreadPoolExecutor(max_workers=gate.parties) as pool:
            futures = [pool.submit(read, i) for i in range(gate.parties)]
            for i, future in enumerate(futures):
                code, parts = future.result(timeout=40)
                self.assertEqual(code, E_BAO_CHUNK_VERIFY if i % 2 else None)
                self.assertEqual(parts, _groups(data, start, GROUP if i % 2 else end))
        self.assertEqual(sync.bao_verify_range(root, len(data), wire, start, end), data[start:end])


if __name__ == "__main__":
    unittest.main()
