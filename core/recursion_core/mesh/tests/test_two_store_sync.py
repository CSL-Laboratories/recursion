"""Two-store mesh contracts and cross-language known answers."""
from __future__ import annotations

import hmac
import json
import re
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256, sha512
from pathlib import Path
from unittest.mock import Mock, patch

from recursion_core.mesh import (
    E_BAO_CHUNK_VERIFY, E_BAO_OUTBOARD_RATIO, E_IBLT_DECODE_POISON, E_IBLT_SPEEDUP,
    E_MESH_BANNED_CRYPTO, E_MESH_CHAR_CRDT_BANNED, E_MESH_GOLDEN_VECTOR_DRIFT,
    E_MESH_PCS_UNAVAILABLE, E_MESH_STORE2_UNAVAILABLE, MeshError,
    hw_dsse_multisig as dsse,
    storm_rsl as rsl,
    two_store_sync as sync,
)
from recursion_core.mesh.tests import test_hw_dsse_multisig as vectors

CRATES = Path(__file__).resolve().parents[4] / "native/crates"
KEYS = (b"\x11" * 32, b"\x22" * 32, b"\x33" * 32)
GOLDENS = {
    "GOLDEN_BAO_PAYLOAD_LEN": 65536,
    "GOLDEN_BAO_ROOT_HEX": "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe",
    "GOLDEN_BAO_OUTBOARD_LEN": 192,
    "GOLDEN_IBLT_KEY_A_HEX": "11" * 32,
    "GOLDEN_IBLT_KEY_B_HEX": "22" * 32,
    "GOLDEN_IBLT_CHK_A": 12398648319638326188,
    "GOLDEN_MERKLE_ROOT_AB_HEX": "524e5d04b6d46c748b0beaca63964c2da2629643dc927a8a4e8b4bcc47682e83",
    "GOLDEN_MERKLE_ROOT_ABC_HEX": "7876ccda12908a11cf6b705cbf1aa427ecd0689119b21826cde05580ea59e7ec",
    "GOLDEN_MERKLE_EMPTY_HEX": "c0b1c96ebc8fdc6a837e9dc30986a7fe35e2ee68db233be697cded8ed001af45",
    "GOLDEN_RSL_GENESIS_DIGEST_HEX": "2143cfe6f34d6df3e6ec71249fbabe04434634a20c0e094b59ea0c4ac85b66c3",
    "GOLDEN_RSL_STEP2_DIGEST_HEX": "49f45d0897e44be5c0dd3c5eb09369a04c83fb5315b7e59ac0b9d3b9d757c1e8",
    **{name: value for name, value in vars(vectors).items()
       if name.startswith("GOLDEN_") and isinstance(value, str)},
}


def _rust_goldens():
    table = {}
    for source in ("csl-crypto-jcs/src/bao_iblt.rs", "csl-crypto-jcs/src/dsse_multisig.rs",
                   "csl-ring-verus/src/rsl_fence.rs"):
        text = (CRATES / source).read_text(encoding="utf-8")
        # Each file ends with its test module. Include the extra cfg on rsl_fence.
        tests = text.split("#[cfg(test)]", 1)[1]
        declarations = re.findall(r"\bconst\s+(GOLDEN_\w+)\s*:[^=]+=\s*([^;]+);", tests)
        if not declarations or len(declarations) != len(re.findall(r"\bconst\s+GOLDEN_", tests)):
            raise AssertionError(f"unparsed golden declaration in {source}")
        for name, literal in declarations:
            if name in table:
                raise AssertionError(f"duplicate golden declaration {name}")
            table[name] = json.loads(literal)
    return table


def assert_golden_vector_parity(rust_table, py_table, *, plane_b_sink=None):
    for name in sorted(rust_table.keys() | py_table.keys()):
        if (name not in rust_table or name not in py_table
                or type(rust_table[name]) is not type(py_table[name])
                or rust_table[name] != py_table[name]):
            code = E_MESH_GOLDEN_VECTOR_DRIFT
            if plane_b_sink is not None:
                send = plane_b_sink if callable(plane_b_sink) else plane_b_sink.append
                send({"event": "mesh_golden_vector_drift", "code": code, "ok": False, "vector": name})
            raise MeshError(code, name)


def _payload(size):
    return bytes(i % 251 for i in range(size))


def _recomputed_goldens():
    a, b, c = KEYS
    payload = _payload(65536)
    root, outboard = sync.bao_create_outboard(payload)
    first = rsl.RslEntry(1, 7, a, b"\x21" * 32, bytes(32))
    genesis = rsl.rsl_entry_digest(first)
    second = rsl.RslEntry(2, 8, a, b, genesis)
    pae = dsse.dsse_pae(vectors.PAYLOAD_TYPE, vectors.PAYLOAD)
    policy = vectors._quorum()[0]["policy"]
    bound = dsse.dsse_policy_pae(vectors.PAYLOAD_TYPE, vectors.PAYLOAD, policy)
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("ascii")
    if bound != dsse.dsse_pae("csl.dsse.policy-bound.v1", canonical) + pae:
        raise AssertionError("policy binding differs")
    digest = sha256(bound).digest()
    challenge = dsse.b64url_encode_nopad(digest)
    auth = sha256(b"mesh.example").digest() + b"\x05\x00\x00\x00\x01"
    client = json.dumps({"type": "webauthn.get", "challenge": challenge,
                         "origin": "https://mesh.example", "crossOrigin": False},
                        separators=(",", ":")).encode("ascii")
    if client != vectors.CLIENT:
        raise AssertionError("WebAuthn client bytes differ")
    assertion = auth + sha256(client).digest()
    return {
        "GOLDEN_BAO_PAYLOAD_LEN": len(payload),
        "GOLDEN_BAO_ROOT_HEX": root.hex(),
        "GOLDEN_BAO_OUTBOARD_LEN": len(outboard),
        "GOLDEN_IBLT_KEY_A_HEX": a.hex(),
        "GOLDEN_IBLT_KEY_B_HEX": b.hex(),
        "GOLDEN_IBLT_CHK_A": sync.iblt_key_checksum(a),
        "GOLDEN_MERKLE_ROOT_AB_HEX": sync.merkle_root_keys([b, a, a]).hex(),
        "GOLDEN_MERKLE_ROOT_ABC_HEX": sync.merkle_root_keys([a, b, c]).hex(),
        "GOLDEN_MERKLE_EMPTY_HEX": sync.merkle_root_keys([]).hex(),
        "GOLDEN_RSL_GENESIS_DIGEST_HEX": genesis.hex(),
        "GOLDEN_RSL_STEP2_DIGEST_HEX": rsl.rsl_entry_digest(second).hex(),
        "GOLDEN_PAE_HEX": pae.hex(),
        "GOLDEN_PAE_SHA256_HEX": digest.hex(),
        "GOLDEN_CHALLENGE": challenge,
        "GOLDEN_AUTH_DATA_HEX": auth.hex(),
        **_ed25519_goldens(assertion),
        **_p256_goldens(assertion, bound),
    }


# Fixed public test seeds only. These calculations reproduce the Rust constants
# on a bare interpreter. They are never registered as verification backends.
def _ed25519_goldens(assertion):
    """Rebuild the three RFC 8032 fixture pairs, including both derived keys."""
    p = 2**255 - 19
    order = 2**252 + 27742317777372353535851937790883648493
    d = -121665 * pow(121666, -1, p) % p
    base = (15112221349535400772501151409588531511454012693041857206046113283949847762202,
            46316835694926478169428394003475163141307993866256225615783033603165251855960)

    def add(left, right):
        x, y = left
        u, v = right
        t = d * x * y * u * v % p
        return ((x * v + y * u) * pow(1 + t, -1, p) % p,
                (y * v + x * u) * pow(1 - t, -1, p) % p)

    def encoded_multiple(scalar):
        point = (0, 1)
        for bit in bin(scalar)[2:]:
            point = add(point, point)
            if bit == "1":
                point = add(point, base)
        x, y = point
        return (y | ((x & 1) << 255)).to_bytes(32, "little")

    table = {}
    for seed, suffix, (pub_hex, _) in zip(KEYS, ("", "_B", "_C"), vectors.ED25519_VECTORS, strict=True):
        expanded = sha512(seed).digest()
        scalar = (int.from_bytes(expanded[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
        public = encoded_multiple(scalar)
        if public.hex() != pub_hex:
            raise AssertionError(f"wrong fixture public key {suffix}")
        if not suffix:
            table["GOLDEN_ED25519_PUB_HEX"] = public.hex()
        r = int.from_bytes(sha512(expanded[32:] + assertion).digest(), "little") % order
        encoded_r = encoded_multiple(r)
        challenge = sha512(encoded_r + public + assertion).digest()
        s = (r + int.from_bytes(challenge, "little") * scalar) % order
        table[f"GOLDEN_ED25519_SIG{suffix}_HEX"] = (encoded_r + s.to_bytes(32, "little")).hex()
    return table


def _p256_goldens(assertion, pae):
    """Rebuild the compressed point, both low-S signatures and the assertion DER."""
    p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
    order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
    gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

    def multiple(scalar):
        x, y = gx, gy
        for bit in bin(scalar)[3:]:
            slope = (3 * x * x - 3) * pow(2 * y, -1, p) % p
            new_x = (slope * slope - 2 * x) % p
            x, y = new_x, (slope * (x - new_x) - y) % p
            if bit == "1":
                slope = (gy - y) * pow(gx - x, -1, p) % p
                new_x = (slope * slope - x - gx) % p
                x, y = new_x, (slope * (x - new_x) - y) % p
        return x, y

    seed = b"\x44" * 32
    scalar = int.from_bytes(seed, "big")
    x, y = multiple(scalar)
    sec1 = bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    table = {"GOLDEN_P256_SEC1_HEX": sec1.hex()}
    for message, name in ((assertion, "GOLDEN_P256_SIG_HEX"), (pae, "GOLDEN_P256_PAE_SIG_HEX")):
        # RFC 6979 section 3.2. Both known answers use the first candidate.
        z = int.from_bytes(sha256(message).digest(), "big") % order
        key, value = bytes(32), b"\x01" * 32
        for separator in (b"\x00", b"\x01"):
            key = hmac.digest(key, value + separator + seed + z.to_bytes(32, "big"), "sha256")
            value = hmac.digest(key, value, "sha256")
        k = int.from_bytes(hmac.digest(key, value, "sha256"), "big")
        r = multiple(k)[0] % order
        s = pow(k, -1, order) * (z + r * scalar) % order
        def integer(value):
            encoded = value.to_bytes((value.bit_length() + 8) // 8, "big")
            return bytes([2, len(encoded)]) + encoded

        body = integer(r) + integer(min(s, order - s))
        table[name] = (bytes([48, len(body)]) + body).hex()
        if message == assertion:
            table["GOLDEN_P256_DER_HEX"] = table[name]
    return table


class TwoStoreSyncTests(unittest.TestCase):
    def setUp(self):
        self.events = []

    def _check_event(self, code):
        self.assertEqual(len(self.events), 1)
        self.assertEqual(self.events[0]["code"], code)
        self.assertIs(self.events[0]["ok"], False)

    @contextmanager
    def _refused(self, code):
        self.events.clear()
        with self.assertRaises(MeshError) as raised:
            yield
        self.assertEqual(raised.exception.code, code)
        self._check_event(code)

    def test_keyhive_beekem_banned(self):
        """AT-W32C-03. Publish the membership change only after the RSL anchor."""
        members = ["alice", "bob"]
        mgr = sync.GroupKeyManager(protocol="mls", members=members, mls_engine=None,
                                   plane_b_sink=self.events)
        for protocol in ("Keyhive", "BeeKEM", "keyhive-v1", "BEekEM"):
            with self.subTest(protocol=protocol):
                with self._refused(E_MESH_BANNED_CRYPTO):
                    sync.GroupKeyManager(protocol=protocol, members=members, plane_b_sink=self.events)
                with self._refused(E_MESH_BANNED_CRYPTO):
                    mgr.select_protocol(protocol)
                self.assertEqual((mgr.protocol, mgr.members, mgr.epoch), ("mls", ("alice", "bob"), 0))

        with self._refused(E_MESH_PCS_UNAVAILABLE):
            mgr.remove_member("bob")
        self.assertEqual((mgr.members, mgr.epoch), (("alice", "bob"), 0))

        engine = Mock(spec=["advance_epoch"])
        engine.advance_epoch.return_value = 1
        digest = sha256(b'["alice"]').digest()
        entry = {"ok": True, "epoch": 1, "member_set_hash": digest.hex()}

        def anchor(epoch, member_set_hash):
            self.assertEqual((epoch, member_set_hash), (1, digest))
            self.assertEqual((mgr.members, mgr.epoch), (("alice", "bob"), 0))
            return entry

        self.events.clear()
        mgr = sync.GroupKeyManager(members=members, mls_engine=engine, rsl_anchor=anchor,
                                   plane_b_sink=self.events)
        receipt = mgr.remove_member("bob")
        engine.advance_epoch.assert_called_once_with(0, ("alice",))
        self.assertEqual(receipt, sync.GroupEpochAnchor(1, digest, entry))
        self.assertEqual((mgr.members, mgr.epoch), (("alice",), 1))
        self.assertEqual(self.events, [{"event": "epoch_advance", "code": "", "ok": True,
                                       "epoch": 1, "member_set_hash": digest.hex()}])

    def test_pending_epoch_retries_only_the_anchor(self):
        class Engine:
            epoch = 0

            def advance_epoch(engine, prev, remaining):
                self.assertEqual((prev, remaining), (engine.epoch, ("a", "c")))
                engine.epoch += 1
                return engine.epoch

        engine = Engine()
        digest = sha256(b'["a","c"]').hexdigest()
        good = {"ok": True, "epoch": 1, "member_set_hash": digest}
        bad = [None, {}, {"epoch": 1, "member_set_hash": digest}, dict(good, ok=False),
               dict(good, ok=1), dict(good, epoch=True), dict(good, epoch=2), {"ok": True, "epoch": 1},
               dict(good, member_set_hash="bad"), dict(good, membership_sha256="bad"), OSError("offline")]
        anchor = Mock(side_effect=[*bad, dict(good, membership_sha256=digest)])
        mgr = sync.GroupKeyManager(members="abc", mls_engine=engine, rsl_anchor=anchor, plane_b_sink=self.events)
        for _ in bad:
            with self._refused(E_MESH_PCS_UNAVAILABLE):
                mgr.remove_member("b")
            self.assertEqual((mgr.members, mgr.epoch, engine.epoch), (("a", "b", "c"), 0, 1))
            with self._refused(E_MESH_PCS_UNAVAILABLE):
                mgr.remove_member("a")
            with self._refused(E_MESH_PCS_UNAVAILABLE):
                mgr.select_protocol("dcgka")
        self.events.clear()
        receipt = mgr.remove_member("b")
        self.assertEqual((mgr.members, mgr.epoch, engine.epoch), (("a", "c"), 1, 1))
        self.assertEqual(receipt.member_set_hash.hex(), digest)
        self.assertEqual(anchor.call_count, len(bad) + 1)
        self.assertTrue(all(c.args == (1, receipt.member_set_hash) for c in anchor.call_args_list))
        self.assertEqual([e["event"] for e in self.events], ["epoch_advance"])
        mgr.select_protocol("dcgka")

    def test_anchor_required_and_rollback(self):
        engine = Mock(spec=["advance_epoch", "rollback_epoch"])
        engine.advance_epoch.return_value = 1
        mgr = sync.GroupKeyManager(members="ab", mls_engine=engine, plane_b_sink=self.events)
        with self._refused(E_MESH_PCS_UNAVAILABLE):
            mgr.remove_member("b")
        engine.advance_epoch.assert_not_called()
        for allow in (False, 1):
            mgr = sync.GroupKeyManager(members="ab", mls_engine=engine, allow_unanchored=allow,
                                       plane_b_sink=self.events)
            with self._refused(E_MESH_PCS_UNAVAILABLE):
                mgr.remove_member("b")
        engine.advance_epoch.assert_not_called()
        mgr = sync.GroupKeyManager(members="ab", mls_engine=engine, allow_unanchored=True)
        self.assertIsNone(mgr.remove_member("b").rsl_entry)
        engine.reset_mock()
        entry = {"ok": True, "epoch": 1, "membership_sha256": sha256(b'["b"]').hexdigest()}
        anchor = Mock(side_effect=[{"ok": False}, RuntimeError(), entry])
        mgr = sync.GroupKeyManager(members="ab", mls_engine=engine, rsl_anchor=anchor, plane_b_sink=self.events)
        for _ in range(2):
            with self._refused(E_MESH_PCS_UNAVAILABLE):
                mgr.remove_member("b")
            self.assertEqual((mgr.members, mgr.epoch), (("a", "b"), 0))
            mgr.select_protocol("mls")
        self.assertEqual(engine.rollback_epoch.call_count, 2)
        engine.rollback_epoch.assert_called_with(1)
        self.assertEqual(mgr.remove_member("a").rsl_entry, entry)
        self.assertEqual(engine.advance_epoch.call_count, 3)

    def test_reentrant_callbacks_and_concurrent_protocol_selection(self):
        entered, resume, failures = threading.Event(), threading.Event(), []

        def reenter():
            for fn, arg in ((mgr.remove_member, "a"), (mgr.select_protocol, "dcgka")):
                try:
                    fn(arg)
                except MeshError as exc:
                    failures.append(exc.code)

        def advance(epoch, remaining):
            reenter()
            entered.set()
            if not resume.wait(5):
                raise TimeoutError
            return epoch + 1

        def anchor(epoch, digest):
            reenter()
            return {"ok": True, "epoch": epoch, "membership_sha256": digest.hex()}

        mgr = sync.GroupKeyManager(members="ab", mls_engine=Mock(advance_epoch=advance), rsl_anchor=anchor)
        results = []
        worker = threading.Thread(target=lambda: results.append(mgr.remove_member("b")), daemon=True)
        worker.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaises(MeshError) as raised:
                mgr.select_protocol("dcgka")
            self.assertEqual(raised.exception.code, E_MESH_PCS_UNAVAILABLE)
        finally:
            resume.set()
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(failures, [E_MESH_PCS_UNAVAILABLE] * 4)
        self.assertEqual((mgr.protocol, results[0].epoch, mgr.members), ("mls", 1, ("a",)))

    def test_shard_names_and_source_suffixes(self):
        mgr = sync.Store2ShardManager(plane_b_sink=self.events)
        fields = dict(valid_time_ms=1, record_time_ms=1, payload={})
        for p, d in (("one/two", "three"), ("one", "two/three"), ("", "a"), ("a", "b\\c"),
                     ("p", "a" * 65), (None, "d"), ("p", "x\n")):
            with self.assertRaises(ValueError):
                mgr.apply_mutation(p, d, "x", op_kind="set", **fields)
            with self.assertRaises(ValueError):
                mgr.sync_shard(p, d)
        for ext in ("mjs", "cjs", "mts", "cts", "html", "css", "sh", "ps1", "sql", "yaml", "yml"):
            for op in ("Char_CRDT", " Text_CRDT ", " TeXT "):
                with self._refused(E_MESH_CHAR_CRDT_BANNED):
                    mgr.apply_mutation("p", "d", "x." + ext.upper(), op_kind=op, **fields)
        for path in ("desktop/ui/index.html", "desktop/ui/style.css", "desktop\\ui\\index.html",
                     "index.html", "style.css", "desktop/ui/app.js", "desktop/notes.txt"):
            for op in ("text_crdt", "char_crdt", "text"):
                with self.subTest(path=path, op=op):
                    with self._refused(E_MESH_CHAR_CRDT_BANNED):
                        mgr.apply_mutation("p", "d", path, op_kind=op, **fields)
        self.assertEqual(mgr.shards, {})
        note = mgr.apply_mutation("p", "d", "docs/notes.md", op_kind="text_crdt", **fields)
        self.assertEqual(note["doc_path"], "docs/notes.md")
        self.assertEqual(len(mgr.shards["p/d"]), 1)

    def test_concurrent_initial_sync_once(self):
        docs = []

        class Document(list):
            def __init__(doc):
                super().__init__()
                docs.append(doc)

            @contextmanager
            def transaction(doc):
                yield doc

            def put(doc, root, key, kind, record):
                doc.append(record)

            def save(doc):
                return tuple(doc)

        for empty in (True, False):
            docs.clear()
            mgr = sync.Store2ShardManager()
            if not empty:
                mgr.apply_mutation("p", "d", "note", op_kind="set", valid_time_ms=0, record_time_ms=1, payload=1)
            gate = threading.Barrier(8, timeout=5)

            def start(_):
                gate.wait()
                return mgr.sync_shard("p", "d")

            with (ThreadPoolExecutor(max_workers=8) as pool, patch("importlib.util.find_spec"),
                  patch.dict("sys.modules", {"automerge.core": Mock(Document=Document)})):
                snapshots = list(pool.map(start, range(8)))
            self.assertEqual(len(docs), 1)
            self.assertEqual(len(docs[0]), int(not empty))
            self.assertEqual(snapshots, [tuple(docs[0])] * 8)
            self.assertEqual(set(mgr._documents), {("p", "d")})

    def test_char_code_crdt_banned(self):
        """AT-W32C-04. No partial shard writes or loss of local history."""
        mgr = sync.Store2ShardManager(plane_b_sink=self.events)
        fields = {"valid_time_ms": 100, "record_time_ms": 125, "payload": {"revision": 1}}
        paths = ("core/recursion_core/mesh/pq_transport.py", "native/crates/csl-crypto-jcs/src/bao_iblt.rs",
                 "src/app.ts")
        for op in ("char_crdt", "text_crdt", "Text"):
            for path in paths:
                with self.subTest(op=op, path=path):
                    with self._refused(E_MESH_CHAR_CRDT_BANNED):
                        mgr.apply_mutation("project_id", "doc_kind", path, op_kind=op, **fields)
                    self.assertEqual(mgr.shards, {})

        entry = mgr.apply_mutation("project_id", "doc_kind", paths[0], op_kind="replace", **fields)
        expected = dict(fields, doc_path=paths[0], op_kind="replace")
        self.assertEqual(entry, expected)
        self.assertEqual(mgr.shards, {"project_id/doc_kind": [expected]})
        before = mgr.shards
        with patch.object(sync.importlib.util, "find_spec", return_value=None) as probe:
            with self._refused(E_MESH_STORE2_UNAVAILABLE):
                mgr.sync_shard("project_id", "doc_kind")
            probe.assert_called_once_with("automerge")
        self.assertEqual(mgr.shards, before)

    def test_shard_count_never_regresses(self):
        class Manager(sync.Store2ShardManager):
            def _shard_lock(self, key):
                lock = super()._shard_lock(key)
                if lock.locked():
                    resume.set()  # Second writer reached the busy shard.
                return lock

        class Document(list):
            @contextmanager
            def transaction(doc):
                yield doc
                if len(doc) == 1:
                    gate.wait()
                    self.assertTrue(resume.wait(5))
            def put(doc, root, key, kind, record):
                doc.append(json.loads(record))
            def save(doc):
                return mgr._documents["p", "d"][1], doc.copy()

        def write(i):
            mgr.apply_mutation("p", "d", "x", op_kind="set", valid_time_ms=i, record_time_ms=i, payload=i)
            return mgr.sync_shard("p", "d")

        with (ThreadPoolExecutor(max_workers=1) as pool, patch("importlib.util.find_spec"),
              patch.dict("sys.modules", {"automerge.core": Mock(Document=Document)})):
            for trial in range(100):
                mgr, gate, resume = Manager(), threading.Barrier(2, timeout=5), threading.Event()
                first = pool.submit(write, 1)
                gate.wait()
                second = write(2)
                resume.set()  # An unlocked writer could finish before the first.
                saved, entries = first.result(), mgr.shards["p/d"]
                self.assertEqual((saved, second), ((1, entries[:1]), (2, entries)), trial)
                self.assertEqual(mgr._documents["p", "d"], (entries, 2), trial)

    def test_bao_tampered_chunk(self):
        """AT-W32C-05. Only fully authenticated groups can reach the reader."""
        self.assertEqual(sync.BAO_GROUP_BYTES, 16384)
        for size, expected in ((0, 0), (16384, 0), (16385, 64), (65536, 192)):
            with self.subTest(size=size):
                data = _payload(size)
                root, outboard = sync.bao_create_outboard(data)
                self.assertEqual(sync.expected_outboard_bytes(size), expected)
                self.assertEqual(len(outboard), expected)
                sync.check_outboard_ratio(size, len(outboard))
                limit = size * 64 // 16384
                sync.check_outboard_ratio(size, limit)
                with self._refused(E_BAO_OUTBOARD_RATIO):
                    sync.check_outboard_ratio(size, limit + 1, plane_b_sink=self.events)
                if size not in (16384, 65536):
                    continue

                wire = sync.bao_encode_range(data, root, outboard, 0, size)
                self.assertEqual(sync.bao_verify_range(root, size, wire, 0, size), data)
                # Four groups start with the root pair and the left child pair.
                offset = 128 if size == 65536 else 0
                prefix = [data[:16384]] if offset else []
                target = offset + (16384 if prefix else 0)
                self.assertEqual(wire[target:target + 16384], data[target - offset:target - offset + 16384])
                damaged = bytearray(wire)
                damaged[target + 16383] ^= 1
                args = (root, size, bytes(damaged), 0, size)
                received = []
                with self._refused(E_BAO_CHUNK_VERIFY):
                    received.extend(sync.bao_stream_verified(*args, plane_b_sink=self.events))
                self.assertEqual(received, prefix)
                with self._refused(E_BAO_CHUNK_VERIFY):
                    sync.bao_verify_range(*args, plane_b_sink=self.events)

    def test_five_cells_and_allocation_limits(self):
        a, b, c = (v.to_bytes(4, "big") + bytes(28) for v in (1, 2, 5))
        self.assertEqual(sync.iblt_encode([a, b], 5).cells[1].count, 2)
        self.assertEqual(sync.iblt_encode([c], 5).cells[1].count, 1)
        result = sync.reconcile_inventories([a, b], [c], symbol_count=5, allow_fallback=False)
        self.assertEqual((result.method, result.diff), ("iblt", sync.IbltDiff((a, b), (c,))))
        for size in (0, 2, sync.MAX_IBLT_SYMBOLS + 1):
            with self._refused(E_IBLT_DECODE_POISON):
                sync.iblt_encode([], size, plane_b_sink=self.events)
            large = sync.IbltSketch((sync.IbltCell(),) * size)
            with self._refused(E_IBLT_DECODE_POISON):
                sync.iblt_decode(large, large, plane_b_sink=self.events)
        self.assertEqual(sync.iblt_encode([], sync.MAX_IBLT_SYMBOLS).symbol_count, 65536)
        sketch = sync.iblt_encode([a])
        with patch.object(sync, "IbltCell", side_effect=MemoryError):
            with self._refused(E_IBLT_DECODE_POISON):
                sync.iblt_encode([], plane_b_sink=self.events)
        with patch.object(sync, "deque", side_effect=MemoryError):
            with self._refused(E_IBLT_DECODE_POISON):
                sync.iblt_decode(sketch, sketch, plane_b_sink=self.events)

    def test_public_bounds_and_key_types(self):
        for n in (-1, 1 << 64, True, 1.0):
            for fn, args in (
                (sync.expected_outboard_bytes, (n,)), (sync.check_outboard_ratio, (n, 0)),
                (sync.check_outboard_ratio, (1, n)), (sync.bao_encode_range, (b"a", KEYS[0], b"", n, 1)),
                (sync.bao_verify_range, (KEYS[0], n, b"", 0, 0)), (sync.iblt_cell_indices, (KEYS[0], n)),
                (sync.iblt_encode, ([], n)), (sync.check_iblt_speedup, (n, 1)), (sync.check_iblt_speedup, (5, n)),
            ):
                with self.subTest(fn=fn, n=n), self.assertRaises(MeshError):
                    fn(*args)
            with self.assertRaises(MeshError):
                list(sync.bao_stream_verified(KEYS[0], 1, b"", 0, n))
            with self.assertRaises(ValueError):
                sync.bao_chunk_group_cv(b"", n)
            sketch = sync.IbltSketch((sync.IbltCell(hash_xor=n),) * 3)
            with self._refused(E_IBLT_DECODE_POISON):
                sync.iblt_decode(sketch, sketch, plane_b_sink=self.events)
        for k in (b"", bytes(31), bytes(33), bytearray(32), "x" * 32):
            for fn, args in (
                (sync.iblt_key_checksum, (k,)), (sync.iblt_cell_indices, (k, 3)), (sync.iblt_encode, ([k],)),
                (sync.merkle_root_keys, ([k],)), (sync.merkle_walk_diff, ([], [k])),
                (sync.bao_encode_range, (b"a", k, b"", 0, 0)), (sync.bao_verify_range, (k, 1, b"", 0, 0)),
            ):
                with self.subTest(fn=fn, k=k), self.assertRaises(MeshError):
                    fn(*args)
            sketch = sync.IbltSketch((sync.IbltCell(key_xor=k),) * 3)
            with self._refused(E_IBLT_DECODE_POISON):
                sync.iblt_decode(sketch, sketch, plane_b_sink=self.events)

    def test_iblt_impure_first_cell(self):
        for values in ((1, 4, 7), (1, 32, 33)):
            a, b, c = (bytes([i]) * 32 for i in values)
            local, peer = sync.iblt_encode([a, b], 8), sync.iblt_encode([c], 8)
            left, right = local.cells[0], peer.cells[0]
            self.assertEqual((left.count, right.count), (2, 1))
            mixed = left.add(-right.count, right.key_xor, right.hash_xor)
            self.assertNotEqual(sync.iblt_key_checksum(mixed.key_xor), mixed.hash_xor)
            self.assertEqual(sync.iblt_decode(local, peer), sync.IbltDiff((a, b), (c,)))

    def test_iblt_poisoned_symbols(self):
        """AT-W32C-06. Refuse poison or return the independently committed walk."""
        a, b, c = KEYS
        local, peer = (a, b), (b, c)
        clean, remote = sync.iblt_encode(local), sync.iblt_encode(peer)
        expected = sync.IbltDiff((a,), (c,))
        self.assertEqual(sync.iblt_decode(clean, remote), expected)
        roots = sync.merkle_root_keys(local), sync.merkle_root_keys(peer)
        self.assertEqual(roots[0].hex(), GOLDENS["GOLDEN_MERKLE_ROOT_AB_HEX"])

        def corrupt(index, **changes):
            cells = list(clean.cells)
            cells[index] = replace(cells[index], **changes)
            return sync.IbltSketch(tuple(cells))

        singleton = min(sync.iblt_cell_indices(a, clean.symbol_count))
        self.assertEqual(clean.cells[singleton].count - remote.cells[singleton].count, 1)
        zero = sync.iblt_encode((*local, bytes(32)))
        self.assertIn(sync.IbltCell(1, bytes(32), sync.iblt_key_checksum(bytes(32))), zero.cells)
        unused = next(i for i, cell in enumerate(clean.cells) if cell == remote.cells[i] == sync.IbltCell())
        poisoned = {
            "bad checksum": corrupt(singleton, hash_xor=clean.cells[singleton].hash_xor ^ 1),
            "zero key": zero,
            "residual": corrupt(unused, count=2),
        }
        for case, sketch in poisoned.items():
            with self.subTest(case=case):
                with self._refused(E_IBLT_DECODE_POISON):
                    sync.iblt_decode(sketch, remote, plane_b_sink=self.events)
                options = dict(local_sketch=sketch, peer_sketch=remote, plane_b_sink=self.events)
                with self._refused(E_IBLT_DECODE_POISON):
                    sync.reconcile_inventories(local, peer, allow_fallback=False, **options)
                self.events.clear()
                result = sync.reconcile_inventories(local, peer, allow_fallback=True, **options)
                self._check_event(E_IBLT_DECODE_POISON)
                self.assertIs(result.poison_detected, True)
                self.assertEqual(result.method, "merkle")
                self.assertEqual(result.diff, expected)
                self.assertEqual((result.local_root, result.peer_root), roots)

        # M2 uses the same big-endian u32 prefix and 16 cells as the Rust test.
        def key(i):
            return i.to_bytes(4, "big") + bytes(28)

        local = [key(i) for i in range(1, 513)]
        peer = [key(i) for i in range(1, 515) if i not in (64, 321)]
        sketch = sync.iblt_encode(peer, 16)
        diff = sync.iblt_decode(sync.iblt_encode(local, 16), sketch)
        self.assertEqual(diff, sync.IbltDiff((key(64), key(321)), (key(513), key(514))))
        iblt_bytes = sum(8 + len(cell.key_xor) + 8 for cell in sketch.cells)

        # Mirror the Rust receive callback on the actual Python walk. The
        # wire carries each visited peer digest and each divergent peer key.
        received, node = [], sync._MerkleTree.node

        def metered_node(tree, height, index):
            digest = node(tree, height, index)
            if tree.keys == peer:
                received.append(digest)
                if height == 0 and peer[index] != local[index]:
                    received.append(peer[index])
            return digest

        with patch.object(sync._MerkleTree, "node", metered_node):
            walked, _, _ = sync.merkle_walk_diff(local, peer)
        self.assertEqual(walked, diff)
        merkle_bytes = sum(map(len, received))
        self.assertEqual((merkle_bytes, iblt_bytes), (43_456, 768))
        speedup = sync.check_iblt_speedup(merkle_bytes, iblt_bytes)
        self.assertEqual(speedup, merkle_bytes / iblt_bytes)
        self.assertGreaterEqual(speedup, 5.0)
        self.assertEqual(sync.check_iblt_speedup(5 * iblt_bytes, iblt_bytes), 5.0)
        with self._refused(E_IBLT_SPEEDUP):
            sync.check_iblt_speedup(5 * iblt_bytes - 1, iblt_bytes, plane_b_sink=self.events)

    def test_rust_python_golden_vector_parity(self):
        """AT-W32C-12. Pin the complete Rust table and reproduce it independently."""
        rust = _rust_goldens()
        assert_golden_vector_parity(rust, GOLDENS, plane_b_sink=self.events)
        assert_golden_vector_parity(rust, _recomputed_goldens(), plane_b_sink=self.events)
        self.assertEqual(self.events, [])

        drift = rust.copy()
        root = bytearray.fromhex(drift["GOLDEN_BAO_ROOT_HEX"])
        root[0] ^= 1
        drift["GOLDEN_BAO_ROOT_HEX"] = root.hex()
        with self._refused(E_MESH_GOLDEN_VECTOR_DRIFT):
            assert_golden_vector_parity(drift, GOLDENS, plane_b_sink=self.events.append)


if __name__ == "__main__":
    unittest.main()
