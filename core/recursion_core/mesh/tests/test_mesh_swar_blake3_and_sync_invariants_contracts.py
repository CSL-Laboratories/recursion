"""Contracts for the packed BLAKE3 kernels, Store 2 sync and mesh wire framing.

The expected digests come from the official BLAKE3 test_vectors.json. The mesh ships hash mode only.
Keyed, derive-key and extended output are checked through its compression function, which takes any
chaining value, counter and flags and returns the first 32 of the 64 bytes in each output block.
"""
from __future__ import annotations

import hashlib, json, math, struct, sys, threading, unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.mesh import (
    E_BAO_CHUNK_VERIFY, E_IBLT_DECODE_POISON, E_MESH_STORE2_UNAVAILABLE, E_RSL_FENCE_STALE, MeshError,
    _blake3_swar as swar, hw_dsse_multisig as dsse, storm_rsl as rsl, two_store_sync as sync,
)

KEY = b"whats the Elvish word for friend"
CONTEXT = b"BLAKE3 2019-12-27 16:29:52 test vectors context"
# Input length: (hash, keyed_hash, derive_key), each cut to the default 32 bytes.
VECTORS = {
    0: ("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
        "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"),
    1: ("2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b",
        "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c"),
    63: ("e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
        "bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37ae",
        "b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3"),
    64: ("4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6",
        "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e"),
    65: ("de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
        "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72",
        "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8"),
    128: ("f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef",
        "b04fe15577457267ff3b6f3c947d93be581e7e3a4b018679125eaf86f6a628ec",
        "81720f34452f58a0120a58b6b4608384b5c51d11f39ce97161a0c0e442ca0225"),
    1023: ("10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
        "c951ecdf03288d0fcc96ee3413563d8a6d3589547f2c2fb36d9786470f1b9d6e",
        "74a16c1c3d44368a86e1ca6df64be6a2f64cce8f09220787450722d85725dea5"),
    1024: ("42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4",
        "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706"),
    1025: ("d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69",
        "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"),
    2048: ("e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1",
        "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23"),
    4096: ("015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
        "befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0",
        "1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9"),
    8192: ("aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
        "dc9637c8845a770b4cbf76b8daec0eebf7dc2eac11498517f08d44c8fc00d58a",
        "ad01d7ae4ad059b0d33baa3c01319dcf8088094d0359e5fd45d6aeaa8b2d0c3d"),
    8193: ("bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b",
        "954a2a75420c8d6547e3ba5b98d963e6fa6491addc8c023189cc519821b4a1f5",
        "af1e0346e389b17c23200270a64aa4e1ead98c61695d917de7d5b00491c9b0f1"),
    16384: ("f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4",
        "9e9fc4eb7cf081ea7c47d1807790ed211bfec56aa25bb7037784c13c4b707b0d",
        "160e18b5878cd0df1c3af85eb25a0db5344d43a6fbd7a8ef4ed98d0714c3f7e1"),
    102400: ("bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
        "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7",
        "4652cff7a3f385a6103b5c260fc1593e13c778dbe608efb092fe7ee69df6e9c6"),
}
# Full 131-byte outputs by mode. The root of 64 bytes is a chunk and the root of 1025 bytes is a parent.
XOF = {
    "keyed": (64, "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e68244c26010afc3f762615bba"
        "c552a1ca909e67c83e2fd5478cf46b9e811efccc93f77a21b17a152ebaca1695733fdb086e23cd0eb48c41c0"
        "34d52523fc21236e5d8c9255306e48d52ba40b4dac24256460d56573d1312319afcf3ed39d72d0bfc69acb"),
    "hash": (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155358a994e"
        "52bf255de60035742ec71bd08ac275a1b51cc6bfe332b0ef84b409108cda080e6269ed4b3e2c3f7d722aa4cd"
        "c98d16deb554e5627be8f955c98e1d5f9565a9194cad0c4285f93700062d9595adb992ae68ff12800ab67a"),
    "derive": (1025, "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb5d31013a167509e9066273ab"
        "6e2123bc835b408b067d88f96addb550d96b6852dad38e320b9d940f86db74d398c770f462118b35d2724efa"
        "13da97194491d96dd37c3c09cbef665953f2ee85ec83d88b88d11547a6f911c8217cca46defa2751e7f3ad"),
}
IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
START, END, PARENT, ROOT, KEYED, DERIVE_CONTEXT, DERIVE_MATERIAL = (1 << i for i in range(7))
ONES = 0xFFFFFFFF
QUADS = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
         (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))


def message(size: int) -> bytes:
    return (bytes(range(251)) * (size // 251 + 1))[:size]


def reference(cv, block: bytes, counter: int, flags: int) -> bytes:
    """One scalar compression, written from the BLAKE3 paper."""
    v = [*cv, *IV[:4], counter & ONES, counter >> 32, len(block), flags]
    m = struct.unpack("<16I", block.ljust(64, b"\0"))
    for _ in range(7):
        for i, (a, b, c, d) in enumerate(QUADS):
            for word, first, second in ((m[2 * i], 16, 12), (m[2 * i + 1], 8, 7)):
                v[a] = (v[a] + v[b] + word) & ONES
                v[d] = ((v[d] ^ v[a]) >> first | (v[d] ^ v[a]) << (32 - first)) & ONES
                v[c] = (v[c] + v[d]) & ONES
                v[b] = ((v[b] ^ v[c]) >> second | (v[b] ^ v[c]) << (32 - second)) & ONES
        m = [m[i] for i in (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)]
    return struct.pack("<8I", *(v[i] ^ v[i + 8] for i in range(8)))


def output_node(data: bytes, key, mode: int, counter: int = 0):
    """Return the unfinished last node of a tree in any mode, using the shipped compression."""
    if len(data) <= 1024:
        cv, last = key, max(len(data) - 1, 0) // 64 * 64
        for pos in range(0, last, 64):
            cv = sync._compress(cv, data[pos:pos + 64], counter, mode | (START if pos == 0 else 0))
        return cv, data[last:], counter, mode | END | (START if last == 0 else 0)
    cut = 1024
    while cut * 2 < len(data):
        cut *= 2
    halves = output_node(data[:cut], key, mode, counter), output_node(data[cut:], key, mode, counter + cut // 1024)
    return key, b"".join(struct.pack("<8I", *sync._compress(*half)) for half in halves), 0, mode | PARENT


def root_block(node, index: int = 0) -> bytes:
    cv, block, _, flags = node
    return struct.pack("<8I", *sync._compress(cv, block, index, flags | ROOT))


def modes():
    context = root_block(output_node(CONTEXT, IV, DERIVE_CONTEXT))
    return (("hash", IV, 0), ("keyed", struct.unpack("<8I", KEY), KEYED),
            ("derive", struct.unpack("<8I", context), DERIVE_MATERIAL))


def refusal(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except MeshError as exc:
        return exc.code, exc.detail
    return None


@contextmanager
def pure():
    with patch.dict("os.environ", RECURSION_NATIVE="0"), patch.dict(sys.modules, {"blake3": None}):
        yield


class FakeDocument:
    """The part of an Automerge document that Store 2 uses, with all-or-nothing transactions."""

    def __init__(self) -> None:
        self.entries, self.batches, self.broken = [], [], False

    @contextmanager
    def transaction(self):
        staged = []
        yield SimpleNamespace(put=lambda _root, key, _kind, record: staged.append((key, record)))
        if self.broken:
            raise OSError("commit failed")
        self.entries.extend(staged)
        self.batches.append(len(staged))

    def save(self) -> bytes:
        return "\n".join(key for key, _ in self.entries).encode("ascii")


@contextmanager
def automerge():
    documents = []

    def create():
        documents.append(FakeDocument())
        return documents[-1]

    core = SimpleNamespace(Document=create, ROOT=None, ScalarType=SimpleNamespace(Str="str"))
    with (patch.object(sync.importlib.util, "find_spec", return_value=object()),
          patch.dict(sys.modules, {"automerge.core": core})):
        yield documents


def put(manager, payload, *, kind: str = "d", at: int = 1):
    return manager.apply_mutation("p", kind, "note", op_kind="set", valid_time_ms=at, record_time_ms=at, payload=payload)


class OfficialVectorContracts(unittest.TestCase):
    def test_hash_mode_matches_official_vectors(self) -> None:
        with pure():
            for size, (expected, _, _) in VECTORS.items():
                with self.subTest(size=size):
                    data = message(size)
                    self.assertEqual(sync._blake3_hash(data).hex(), expected)
                    self.assertEqual(sync.bao_create_outboard(data).root.hex(), expected)

    def test_unaligned_windows_and_buffer_types_match_official_vectors(self) -> None:
        for size in (1, 63, 65, 1023, 1025, 2048, 8193):
            data, expected = message(size), VECTORS[size][0]
            for offset in (1, 3, 63, 1021):
                with self.subTest(size=size, offset=offset):
                    window = memoryview(b"\xa5" * offset + data + b"\x5a" * 67)
                    self.assertEqual(swar._subtree_span(window, offset, size, 0, True, None).hex(), expected)
            strided = memoryview(b"".join(bytes([byte, 0xA5]) for byte in data))[::2]
            for view in (bytearray(data), strided, memoryview(data).cast("b")):
                self.assertEqual(swar._subtree(view, 0, True).hex(), expected)

    def test_keyed_and_derive_key_flags_match_official_vectors(self) -> None:
        for column, (name, key, mode) in enumerate(modes()):
            for size, expected in VECTORS.items():
                if size <= 16384:
                    with self.subTest(mode=name, size=size):
                        self.assertEqual(root_block(output_node(message(size), key, mode)).hex(), expected[column])

    def test_extended_output_block_counters_match_official_vectors(self) -> None:
        for name, key, mode in modes():
            size, expected = XOF[name]
            node = output_node(message(size), key, mode)
            blocks = [root_block(node, index) for index in range(3)]
            for length in (1, 31, 32, 64, 65, 95, 96, 128, 129, 131):
                want = [bytes.fromhex(expected)[:length][at:at + 32] for at in (0, 64, 128)]
                self.assertEqual(sum(map(len, want)), min(length, 32) + min(max(length - 64, 0), 32) + max(length - 128, 0))
                with self.subTest(mode=name, size=size, length=length):
                    self.assertEqual([block[:len(part)] for block, part in zip(blocks, want)], want)

    def test_sixteen_packed_lanes_match_official_keyed_trees(self) -> None:
        data = message(16384)
        for column, (name, key, mode) in enumerate(modes()):
            lanes = swar._lanes(16)
            cv = [word * lanes[0] for word in key]
            low, high = swar._columns([(i, 0) for i in range(16)], lanes[3])
            for pos in range(0, 1024, 64):
                rows = [struct.unpack_from("<16I", data, i * 1024 + pos) for i in range(16)]
                flags = mode | {0: START, 960: END}.get(pos, 0)
                cv = swar._compress_packed(cv, swar._columns(rows, lanes[3]), low, high, 64, flags, lanes)
            level = swar._digests(cv, lanes[3])
            while len(level) > 1:
                rows = [struct.unpack("<16I", a + b) for a, b in zip(level[::2], level[1::2])]
                lanes = swar._lanes(len(rows))
                flags = mode | PARENT | (ROOT if len(rows) == 1 else 0)
                cv = swar._compress_packed([word * lanes[0] for word in key], swar._columns(rows, lanes[3]),
                                           0, 0, 64, flags, lanes)
                level = swar._digests(cv, lanes[3])
            with self.subTest(mode=name):
                self.assertEqual([digest.hex() for digest in level], [VECTORS[16384][column]])

    def test_equal_length_message_batches_match_official_vectors(self) -> None:
        for size in (1, 63, 64, 65, 128, 1023, 1024):
            for lanes in (1, 2, 127, 128):
                with self.subTest(size=size, lanes=lanes):
                    digests = swar._short_hashes([message(size)] * lanes)
                    self.assertEqual([digest.hex() for digest in digests], [VECTORS[size][0]] * lanes)


class SwarLaneContracts(unittest.TestCase):
    def test_lane_layout_places_words_forty_bits_apart(self) -> None:
        for n in (1, 2, 3, 127, 128):
            with self.subTest(lanes=n):
                unit, iv, masks, layout = swar._lanes(n)
                self.assertEqual(layout.size, 5 * n)
                self.assertEqual(unit, sum(1 << 40 * i for i in range(n)))
                self.assertEqual(iv, tuple(unit * word for word in IV))
                self.assertEqual(masks, tuple(unit * ((1 << w) - 1) for w in (32, 16, 12, 8, 7, 20, 24, 25)))
                rows = [[(ONES, 0, 1 << 31, 1)[(i + j) % 4] for j in range(8)] for i in range(n)]
                packed = swar._columns(rows, layout)
                self.assertEqual(packed, tuple(sum(row[j] << 40 * i for i, row in enumerate(rows)) for j in range(8)))
                self.assertEqual(swar._digests(packed, layout), [struct.pack("<8I", *row) for row in rows])

    def test_saturated_lanes_never_carry_into_neighbours(self) -> None:
        full, empty = b"\xff" * 64, bytes(64)
        want = {(ONES, full): reference([ONES] * 8, full, (1 << 64) - 1, 127),
                (0, empty): reference([0] * 8, empty, 0, 127)}
        for n in (2, 3, 128):
            for phase in (0, 1):
                with self.subTest(lanes=n, phase=phase):
                    lanes = swar._lanes(n)
                    picks = [(ONES, full) if (i + phase) % 2 else (0, empty) for i in range(n)]
                    cv = swar._columns([(word,) * 8 for word, _ in picks], lanes[3])
                    rows = swar._columns([struct.unpack("<16I", block) for _, block in picks], lanes[3])
                    out = swar._compress_packed(cv, rows, cv[0], cv[0], 64, 127, lanes)
                    self.assertEqual([word & ~lanes[2][0] for word in out], [0] * 8, "guard bits are not clear")
                    self.assertEqual(swar._digests(out, lanes[3]), [want[pick] for pick in picks])

    def test_every_single_message_bit_matches_scalar_reference(self) -> None:
        self.assertEqual(reference(IV, b"", 0, START | END | ROOT).hex(), VECTORS[0][0])
        blocks = [(1 << bit).to_bytes(64, "little") for bit in range(512)]
        digests = [digest for i in range(0, 512, 128) for digest in swar._short_hashes(blocks[i:i + 128])]
        self.assertEqual(digests, [reference(IV, block, 0, START | END | ROOT) for block in blocks])

    def test_chunk_counters_cross_32_bits_inside_one_batch(self) -> None:
        data = message(4096)
        for first in (0, (1 << 32) - 2, (1 << 32) - 1, (1 << 40) - 3, (1 << 54) - 4):
            expected = []
            for i in range(4):
                cv = IV
                for pos in range(0, 1024, 64):
                    block = data[i * 1024 + pos:i * 1024 + pos + 64]
                    cv = struct.unpack("<8I", reference(cv, block, first + i, {0: START, 960: END}.get(pos, 0)))
                expected.append(struct.pack("<8I", *cv))
            with self.subTest(first=first):
                self.assertEqual(swar._chunks(data, 0, 4, first), expected)

    def test_chunk_digests_do_not_depend_on_lane_count(self) -> None:
        data, base = b"\xee" * 5 + message(128 * 1024), (1 << 32) - 64
        expected = [swar._one_chunk(data, 5 + i * 1024, 1024, base + i, False) for i in range(128)]
        for n in (1, 2, 3, 15, 16, 17, 127, 128):
            with self.subTest(lanes=n):
                self.assertEqual(swar._chunks(data, 5, n, base), expected[:n])


class TreeAndBaoContracts(unittest.TestCase):
    def test_batch_threshold_changes_neither_digest_nor_outboard(self) -> None:
        sizes = (16385, 49153, 102400, 131071, 131072, 131073)
        keys = [i.to_bytes(32, "big") for i in range(133)]
        with patch.object(swar, "_BATCH", 256):  # No size below needs a split.
            whole = {size: sync.bao_create_outboard(message(size)) for size in sizes}
            levels = swar._merkle_levels(keys, None)
        self.assertEqual(whole[102400].root.hex(), VECTORS[102400][0])
        self.assertEqual([len(whole[size].outboard) // 64 for size in sizes], [1, 3, 6, 7, 7, 8])
        for batch in (1, 3, 16, 64, 128):
            with self.subTest(batch=batch), patch.object(swar, "_BATCH", batch):
                self.assertEqual(swar._merkle_levels(keys, None), levels)
                for size in sizes:
                    self.assertEqual(swar._subtree(message(size), 0, True), whole[size].root)
                    if batch >= 16:  # A batch below one Bao group would also record pairs inside groups.
                        self.assertEqual(sync.bao_create_outboard(message(size)), whole[size])

    def test_zero_messages_of_different_lengths_never_collide(self) -> None:
        sizes = [*range(131), *range(959, 1090), 2047, 2048, 2049]
        self.assertEqual(len({swar._subtree(bytes(size), 0, True) for size in sizes}), len(sizes))

    def test_group_chaining_value_binds_index_and_root_flag(self) -> None:
        group, tail = message(16384), message(100)
        values = [sync.bao_chunk_group_cv(group, i) for i in (0, 1, 2, 1 << 28, (1 << 50) - 1)]
        values.append(sync.bao_chunk_group_cv(group, 0, is_root=True))
        self.assertEqual(len(set(values)), 6)
        self.assertEqual(values[-1].hex(), VECTORS[16384][0])
        pair = values[0] + sync.bao_chunk_group_cv(tail, 1)
        self.assertEqual(sync.bao_create_outboard(group + tail), (sync._parent_cv(pair, True), pair))
        for data, index, root in ((group + b"x", 0, False), (group, 1 << 50, False), (group, 1, True), (group, -1, False)):
            for buffer in (data, bytearray(data)):
                with self.subTest(size=len(data), index=index, root=root), self.assertRaises(ValueError):
                    sync.bao_chunk_group_cv(buffer, index, is_root=root)

    def test_range_proofs_return_exact_slices_with_minimal_leaves(self) -> None:
        data = message(40001)
        root, outboard = sync.bao_create_outboard(data)
        edges = (0, 1, 1023, 1024, 1025, 16383, 16384, 16385, 32768, 39936, 39937, 40000, 40001)
        for i, start in enumerate(edges):
            for end in edges[i + 1:]:
                with self.subTest(start=start, end=end):
                    encoded = sync.bao_encode_range(data, root, outboard, start, end)
                    self.assertEqual(sync.bao_verify_range(root, len(data), encoded, start, end), data[start:end])
                    leaves = min(len(data), (end + 1023) // 1024 * 1024) - start // 1024 * 1024
                    pairs, odd = divmod(len(encoded) - leaves, 64)
                    self.assertEqual(odd, 0)
                    # Two edges, each at most ceil(log2(40 chunks)) deep, plus the pairs above whole groups.
                    self.assertTrue(0 <= pairs <= 2 * 6 + len(outboard) // 64, pairs)

    def test_bit_flip_anywhere_in_proof_is_refused_with_one_event(self) -> None:
        data = message(20000)
        root, outboard = sync.bao_create_outboard(data)
        encoded = sync.bao_encode_range(data, root, outboard, 15000, 18000)
        for at in [*range(0, len(encoded), 61), len(encoded) - 1]:
            broken, events = bytearray(encoded), []
            broken[at] ^= 1 << at % 8
            with self.subTest(at=at):
                refused = refusal(sync.bao_verify_range, root, 20000, bytes(broken), 15000, 18000, plane_b_sink=events)
                self.assertIn(refused, [(E_BAO_CHUNK_VERIFY, f"{part} mismatch") for part in ("parent pair", "chunk group")])
                want = {"event": "bao_chunk_verify", "code": refused[0], "ok": False, "detail": refused[1]}
                self.assertEqual(events, [want])

    def test_proof_framing_tampering_has_specific_refusals(self) -> None:
        data = message(33000)
        root, outboard = sync.bao_create_outboard(data)
        encoded = sync.bao_encode_range(data, root, outboard, 0, len(data))
        swapped = encoded[32:64] + encoded[:32] + encoded[64:]
        cases = ((root, 33000, encoded[:-1], "truncated Bao encoding"), (root, 33000, encoded + b"\0", "trailing Bao bytes"),
                 (root, 33000, swapped, "parent pair mismatch"), (bytes(32), 33000, encoded, "parent pair mismatch"),
                 (root, 32999, encoded, "chunk group mismatch"), (root[:31], 33000, encoded, "invalid root or byte range"),
                 (root, 33000, list(encoded), "invalid encoding"))
        for anchor, total, wire, detail in cases:
            with self.subTest(detail=detail, total=total):
                self.assertEqual(refusal(sync.bao_verify_range, anchor, total, wire, 0, total), (E_BAO_CHUNK_VERIFY, detail))


class StoreSyncContracts(unittest.TestCase):
    def test_rejected_json_consumes_no_sequence_number(self) -> None:
        manager, loop = sync.Store2ShardManager(), []
        loop.append(loop)
        with automerge() as documents:
            put(manager, "first")
            for bad in (math.nan, {"deep": [{"x": -math.inf}]}, loop, b"raw", {"set": {1}}, {("a",): 1}):
                with self.subTest(kind=type(bad).__name__), self.assertRaises((TypeError, ValueError)):
                    put(manager, bad)
            self.assertEqual([row["payload"] for row in manager.shards["p/d"]], ["first"])
            put(manager, "second")
            manager.sync_shard("p", "d")
        self.assertEqual([json.loads(record)["payload"] for _, record in documents[0].entries], ["first", "second"])
        self.assertEqual([key.split("/")[0] for key, _ in documents[0].entries], ["0", "1"])

    def test_incremental_tail_continues_content_addressed_sequence(self) -> None:
        manager = sync.Store2ShardManager()
        with automerge() as documents:
            total = 0
            for step in (1, 0, 4, 1, 0, 7):
                for _ in range(step):
                    put(manager, {"z": total, "a": "\u00e9"}, at=total)
                    total += 1
                saved = manager.sync_shard("p", "d")
                put(manager, step, kind="e")
                manager.sync_shard("p", "e")
        # The interleaved shard has its own document and offsets.
        self.assertEqual([document.batches for document in documents], [[1, 4, 1, 7], [1] * 6])
        records = [f'{{"doc_path":"note","op_kind":"set","payload":{{"a":"\\u00e9","z":{i}}},'
                   f'"record_time_ms":{i},"valid_time_ms":{i}}}' for i in range(total)]
        expected = [(f"{i}/{hashlib.sha256(r.encode()).hexdigest()}", r) for i, r in enumerate(records)]
        self.assertEqual(documents[0].entries, expected)
        self.assertEqual(saved, "\n".join(key for key, _ in expected).encode())

    def test_failed_commit_keeps_the_whole_tail_pending(self) -> None:
        manager = sync.Store2ShardManager()
        with automerge() as documents:
            put(manager, 0)
            manager.sync_shard("p", "d")
            put(manager, 1)
            put(manager, 2)
            documents[0].broken = True
            with self.assertRaisesRegex(OSError, "commit failed"):
                manager.sync_shard("p", "d")
            documents[0].broken = False
            put(manager, 3)
            manager.sync_shard("p", "d")
        self.assertEqual([json.loads(record)["payload"] for _, record in documents[0].entries], [0, 1, 2, 3])
        self.assertEqual(documents[0].batches, [1, 3])

    def test_history_is_isolated_from_callers_and_adapters(self) -> None:
        def adapter(_shard, rows):
            seen.append(json.dumps(rows))
            rows[0]["payload"]["list"].append("adapter")
            rows.clear()

        seen, payload, manager = [], {"list": [1]}, sync.Store2ShardManager(SimpleNamespace(sync_shard=adapter))
        entry = put(manager, payload)
        payload["list"].append("caller")
        entry["op_kind"] = "forged"
        manager.shards["p/d"][0]["payload"]["list"].append("reader")
        for _ in range(2):
            manager.sync_shard("p", "d")
        clean = [{"doc_path": "note", "op_kind": "set", "valid_time_ms": 1, "record_time_ms": 1, "payload": {"list": [1]}}]
        self.assertEqual(seen, [json.dumps(clean)] * 2)
        self.assertEqual(manager.shards, {"p/d": clean})

    def test_reentry_guard_is_per_thread_and_released_after_failure(self) -> None:
        def adapter(shard, _rows):
            if shard == "p/outer":
                nested.append(refusal(manager.sync_shard, "p", "inner"))
                worker = threading.Thread(target=lambda: other.append(refusal(manager.sync_shard, "p", "inner")))
                worker.start()
                worker.join(20)
                raise OSError("adapter failed")

        nested, other, manager = [], [], sync.Store2ShardManager(SimpleNamespace(sync=adapter))
        for turn in (1, 2):
            with self.subTest(turn=turn):
                try:
                    manager.sync_shard("p", "outer")
                except (OSError, MeshError) as exc:
                    self.assertEqual(str(exc), "adapter failed")
                self.assertEqual(nested, [(E_MESH_STORE2_UNAVAILABLE, "recursive shard sync")] * turn)
                self.assertEqual(other, [None] * turn)


class InventoryAndFramingContracts(unittest.TestCase):
    def test_inventory_lanes_are_domain_separated_and_checksum_is_64_bit(self) -> None:
        keys = [hashlib.sha256(bytes([i])).digest() for i in range(9)] + [b"\xff" * 32, bytes(31) + b"\x01"]
        expected = [(reference(IV, b"csl.iblt.chk.v1\0" + key, 0, 11), reference(IV, b"csl.iblt.map.v1\0" + key, 0, 11))
                    for key in keys]
        self.assertEqual(list(swar._iblt_hashes(keys)), [(int.from_bytes(a[:8], "little"), b) for a, b in expected])
        with pure():
            clean = sync.iblt_encode(keys, 64)
            self.assertEqual(sync.reconcile_inventories(keys, keys[2:], local_sketch=clean, symbol_count=64).method, "iblt")
            slot = next(i for i, cell in enumerate(clean.cells) if cell.count)
            for bit in (0, 31, 32, 63):
                cells = list(clean.cells)
                cells[slot] = replace(cells[slot], hash_xor=cells[slot].hash_xor ^ 1 << bit)
                forged = {"local_sketch": sync.IbltSketch(tuple(cells)), "symbol_count": 64}
                with self.subTest(bit=bit):
                    result = sync.reconcile_inventories(keys, keys[2:], **forged)
                    self.assertEqual((result.method, result.poison_detected), ("merkle", True))
                    self.assertEqual(result.diff, sync.IbltDiff(tuple(sorted(keys[:2])), ()))
                    refused = refusal(sync.reconcile_inventories, keys, keys[2:], allow_fallback=False, **forged)
                    self.assertEqual(refused, (E_IBLT_DECODE_POISON, "nonzero residual"))

    def test_dsse_framing_counts_bytes_and_encoding_is_canonical(self) -> None:
        pae = dsse.dsse_pae("http://example.com/HelloWorld", b"hello world")
        self.assertEqual(pae, b"DSSEv1 29 http://example.com/HelloWorld 11 hello world")
        self.assertEqual(dsse.dsse_pae("\u00e9", b"\xff\n"), b"DSSEv1 2 \xc3\xa9 2 \xff\n")
        self.assertNotEqual(dsse.dsse_pae("a", b"b 1 c"), dsse.dsse_pae("a 5 b", b"c"))
        self.assertEqual((dsse.b64url_encode_nopad(b"\xfb\xff"), dsse.b64url_decode("-_8")), ("-_8", b"\xfb\xff"))
        for text in ("A", "AB", "AAB", "AA==", "+/8", "AA\n", b"AA"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                dsse.b64url_decode(text)

    def test_rsl_chain_uses_fixed_width_preimage_and_refuses_any_edit(self) -> None:
        chain, previous = [], bytes(32)
        for seq, epoch in ((1, 1), (2, 256), (3, 256)):
            chain.append(rsl.RslEntry(seq, epoch, b"r" * 32, bytes([seq]) * 32, previous))
            wire = b"csl.rsl.v1\0" + struct.pack(">QQ", seq, epoch) + b"r" * 32 + bytes([seq]) * 32 + previous
            previous = hashlib.sha256(wire).digest()
            self.assertEqual(rsl.rsl_entry_digest(chain[-1]), previous)
        self.assertEqual(rsl.verify_rsl_chain_offline(chain), previous)
        edits = ((1, {"target_oid": b"x" * 32}, "ref or predecessor mismatch"), (2, {"seq": 4}, "sequence discontinuity"),
                 (2, {"epoch": 255}, "epoch rollback"), (0, {"prev_digest": b"x" * 32}, "invalid genesis link"))
        for index, change, detail in edits:
            with self.subTest(detail=detail):
                forged = [replace(entry, **change) if i == index else entry for i, entry in enumerate(chain)]
                self.assertEqual(refusal(rsl.verify_rsl_chain_offline, forged), (E_RSL_FENCE_STALE, detail))


class ParallelHashingContracts(unittest.TestCase):
    def test_threads_hash_different_messages_without_shared_state(self) -> None:
        gil = getattr(sys, "_is_gil_enabled", lambda: True)
        before, sizes = gil(), (1, 65, 1024, 1025, 2048, 8192, 8193, 16384)
        ready = threading.Barrier(len(sizes), timeout=30)
        inputs = [message(size) for size in sizes]
        swar._lanes.cache_clear()  # All threads also race to build the lane constants.

        def work(worker: int) -> list[tuple[int, str]]:
            ready.wait()
            order = [(worker + turn) % len(sizes) for turn in range(2 * len(sizes))]
            return [(sizes[i], sync._python_hash(inputs[i]).hex()) for i in order]

        with ThreadPoolExecutor(len(sizes)) as pool:
            results = list(pool.map(work, range(len(sizes))))
        for worker, digests in enumerate(results):
            self.assertEqual(len(digests), 2 * len(sizes))
            self.assertEqual(digests, [(size, VECTORS[size][0]) for size, _ in digests], f"worker {worker}")
        self.assertEqual(gil(), before)


if __name__ == "__main__":
    unittest.main()
