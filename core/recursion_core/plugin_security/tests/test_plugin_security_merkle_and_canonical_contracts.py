"""Contracts of the plugin trust core, each held against an oracle written here and not taken from the product.

* batch Merkle inclusion proofs (RFC 9162 section 2.1): roots, paths, tampering, index confusion, tree shapes;
* the canonical form: exact types, non-finite numbers, surrogates, repeated keys, bounds, one spelling per value;
* the signature seam and the hybrid envelope: what is refused before a backend is asked, and what a verdict binds;
* capability upgrades: the decision against the plain set of things each record allows.

Pure standard library and memory only. Where a signature backend is needed, a stub verdict stands in for it at
the one seam (``signing._resolved``), so nothing here needs ``cryptography`` and nothing skips without it.
"""

from __future__ import annotations

import enum
import importlib
import itertools
import random
import sys
import threading
import unittest
from collections import OrderedDict, namedtuple
from datetime import datetime, timezone
from hashlib import sha256
from unittest import mock

from recursion_core.plugin_security import capability_diff as cd
from recursion_core.plugin_security import hybrid_trust as ht
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused

# The package exports a function named ``canonical`` over the submodule attribute.
cj = importlib.import_module("recursion_core.plugin_security.canonical")

MAX_INT = 2**53 - 1
THREADS = 8
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
# RFC 8032 section 7.1: the five public keys. Public test values, all of prime order.
ED_KEYS = tuple(map(bytes.fromhex, (
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
    "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf")))
# The two encodings of a point of order 8 (sign bit clear).
ORDER_8 = tuple(map(bytes.fromhex, (
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")))
SHAPED_SIGNATURE = ED_KEYS[1] + (1).to_bytes(32, "little")  # passes every shape check; a stub gives the verdict
NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
STAMP, LOG_ID = "2026-12-01T12:00:00Z", "recursion.example-log"


def outcome(call, *args, **kwargs):
    """``("refused", code, detail)`` or ``("returned", value)``: a missing refusal is a failed comparison."""
    try:
        return "returned", call(*args, **kwargs)
    except Refused as exc:
        return "refused", exc.code, exc.detail


def le32(value: int) -> bytes:
    return value.to_bytes(32, "little")


def flips(data: bytes):
    """Every copy of ``data`` with exactly one bit changed."""
    value = int.from_bytes(data, "big")
    return ((value ^ 1 << bit).to_bytes(len(data), "big") for bit in range(8 * len(data)))


def oracle_tree(leaves):
    """(root, one leaf-to-root path per leaf), straight from the recursive definition in RFC 9162 section 2.1."""
    if len(leaves) == 1:
        return sha256(b"\x00" + leaves[0]).digest(), [()]
    k = 1
    while 2 * k < len(leaves):
        k *= 2
    left, left_paths = oracle_tree(leaves[:k])
    right, right_paths = oracle_tree(leaves[k:])
    paths = [path + (right,) for path in left_paths] + [path + (left,) for path in right_paths]
    return sha256(b"\x01" + left + right).digest(), paths


def distinct(size: int) -> tuple[bytes, ...]:
    return tuple(b"leaf-%d" % i for i in range(size))


def spell(value) -> bytes:
    """An independent writer of the canonical form."""
    if value is None or type(value) is bool:
        return {None: b"null", True: b"true", False: b"false"}[value]
    if type(value) is int:
        return b"%d" % value
    if type(value) is str:
        short = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r", 34: '\\"', 92: "\\\\"}
        return ('"' + "".join(short.get(ord(c)) or (c if c >= " " else "\\u%04x" % ord(c)) for c in value)
                + '"').encode("utf-8", "surrogatepass")
    if type(value) is dict:
        return b"{" + b",".join(spell(key) + b":" + spell(value[key]) for key in sorted(value)) + b"}"
    return b"[" + b",".join(map(spell, value)) + b"]"


def random_text(rng: random.Random) -> str:
    return "".join(map(chr, rng.choices(range(128), k=rng.randrange(6))))


def random_value(rng: random.Random, depth: int = 0):
    kind = rng.randrange(5 if depth < 4 else 3)
    if kind < 3:
        return (rng.choice((None, True, False)), rng.randint(-MAX_INT, MAX_INT), random_text(rng))[kind]
    items = [random_value(rng, depth + 1) for _ in range(rng.randrange(6))]
    return items if kind == 3 else {random_text(rng): item for item in items}


def positions(bad):
    """``bad`` as the whole value and at each kind of place inside one."""
    return bad, [0, bad], (bad,), {"k": bad}, {"k": [{"m": bad}]}


def backend(ed=None, ml=None, *, name=signing.AUTO):
    """Put stub verdicts behind the signing seam, with an empty verdict cache, for the length of a ``with``."""
    found = signing._Resolved(name, ed, None if ed else signing.UNAVAILABLE, "stub", None, signing.SIGNING_UNAVAILABLE,
                              ml, None if ml else signing.PQC_UNAVAILABLE, None)
    return mock.patch.multiple(signing, _resolved=found, _VERIFY_CACHE={})


def yes(key, signature, message):
    return True


def hybrid_key(index: int) -> ht.HybridKey:
    return ht.HybridKey(ED_KEYS[index], bytes([index]) * ht.MLDSA65_PUBLIC_BYTES)


def envelope(key: ht.HybridKey) -> bytes:
    return ht.hybrid_envelope(key, SHAPED_SIGNATURE, bytes(ht.MLDSA65_SIGNATURE_BYTES))


def trust_domain() -> tuple[ht.TrustDomain, ht.TrustPolicy]:
    keys = [hybrid_key(i) for i in range(5)]
    anchors = ht.TrustPolicy(LOG_ID, (keys[0],), keys[1], tuple(keys[2:]), 2, 3600)
    return ht.TrustDomain(anchors, clock=lambda: NOW, backend=ht.CRYPTOGRAPHY), anchors


def revocations(epoch: int, *revoked: str) -> bytes:
    return ht.encode({"epoch": epoch, "issued_at": STAMP, "log_id": LOG_ID, "profile": ht.PROFILE,
                      "revoked": sorted(revoked)})


class ContractCase(unittest.TestCase):
    def assertRefused(self, code, detail, call, *args, **kwargs):
        got = outcome(call, *args, **kwargs)
        self.assertEqual(got, ("refused", code, got[-1] if detail is None else detail), ascii(args)[:200])

    def storm(self, work) -> list:
        """``work(n)`` on every thread at once. What a thread raised is a failure here, never a lost traceback."""
        self.addCleanup(sys.setswitchinterval, sys.getswitchinterval())
        sys.setswitchinterval(1e-6)  # a build with a GIL must interleave the threads too
        gil = getattr(sys, "_is_gil_enabled", lambda: True)
        before, barrier, results = gil(), threading.Barrier(THREADS), [None] * THREADS

        def run(n):
            try:
                barrier.wait(30)
                results[n] = ("done", work(n))
            except BaseException as exc:
                results[n] = ("raised", repr(exc))

        threads = [threading.Thread(target=run, args=(n,), daemon=True) for n in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual([kind for kind, _ in (r or ("stuck", None) for r in results)], ["done"] * THREADS, results)
        self.assertIs(gil(), before, "the GIL changed state under the threads")
        return [value for _, value in results]


class BatchMerkleTests(ContractCase):
    def test_certificate_transparency_known_roots(self):
        leaves = tuple(map(bytes.fromhex, ("", "00", "10", "2021", "3031", "40414243", "5051525354555657",
                                           "606162636465666768696a6b6c6d6e6f")))
        for size, root in ((0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                           (1, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"),
                           (5, "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4"),
                           (7, "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c"),
                           (8, "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328")):
            with self.subTest(size=size):
                self.assertEqual(ht.inclusion_proofs_batch(leaves[:size], ())[0].hex(), root)

    def test_every_shape_and_query_order_matches_the_recursive_definition(self):
        rng = random.Random(1154)
        for size in (*range(1, 34), 63, 64, 65, 127, 128, 129):
            with self.subTest(size=size):
                leaves = distinct(size)
                root, paths = oracle_tree(leaves)
                queries = range(size), rng.sample(range(size), size), rng.choices(range(size), k=9)
                self.assertEqual([query for query in queries if ht.inclusion_proofs_batch(leaves, tuple(query))
                                  != (root, tuple(paths[i] for i in query))], [])
                self.assertEqual([index for index, path in enumerate(paths) if ht.verify_inclusion(
                    leaves[index], index, size, path, root) is not True], [])

    def test_any_single_bit_change_is_refused(self):
        for size in (1, 5, 8):
            leaves = distinct(size)
            root, paths = ht.inclusion_proofs_batch(leaves, tuple(range(size)))
            for index, path in enumerate(paths):
                def accepts(leaf=leaves[index], path=path, root=root):
                    return ht.verify_inclusion(leaf, index, size, path, root)

                self.assertIs(accepts(), True)
                accepted = [("root", bad) for bad in flips(root) if accepts(root=bad)]
                accepted += [("leaf", bad) for bad in flips(leaves[index]) if accepts(leaf=bad)]
                for at, node in enumerate(path):
                    accepted += [(at, bad) for bad in flips(node) if accepts(path=(*path[:at], bad, *path[at + 1:]))]
                self.assertEqual(accepted[:3], [], (size, index))

    def test_a_proof_belongs_to_one_leaf_at_one_index(self):
        for size in range(2, 18):
            leaves = distinct(size)
            root, paths = ht.inclusion_proofs_batch(leaves, tuple(range(size)))
            accepted = {(leaf, at, proof) for leaf, at, proof in itertools.product(range(size), repeat=3)
                        if ht.verify_inclusion(leaves[leaf], at, size, paths[proof], root)}
            self.assertEqual(accepted, {(i, i, i) for i in range(size)}, size)

    def test_the_root_binds_leaf_order_and_leaf_count(self):
        for size in range(1, 17):
            leaves = distinct(size)
            root, _ = ht.inclusion_proofs_batch(leaves, ())
            # A repeated last leaf must never collide (an odd node rises; it is not paired with itself).
            others = [leaves + leaves[-1:], leaves + (b"",), *itertools.islice(itertools.permutations(leaves), 1, 121)]
            self.assertEqual([o for o in others if ht.inclusion_proofs_batch(o, ())[0] == root][:3], [], size)

    def test_threads_building_different_trees_never_mix_them(self):
        trees = [tuple(b"%d/%d" % (n, i) for i in range(37)) for n in range(THREADS)]
        expected = [oracle_tree(leaves) for leaves in trees]

        def wrong(n):
            turns = [((n + turn) % THREADS, tuple((n + turn * i) % 37 for i in range(9))) for turn in range(40)]
            return [(which, query) for which, query in turns if ht.inclusion_proofs_batch(trees[which], query)
                    != (expected[which][0], tuple(expected[which][1][i] for i in query))][:1]

        self.assertEqual(self.storm(wrong), [[]] * THREADS)


class CanonicalTests(ContractCase):
    def test_lookalike_types_are_refused_everywhere(self):
        class Liar(type):
            def __instancecheck__(cls, instance):
                return True

            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        text, number = type("Text", (str,), {}), type("Number", (int,), {})
        values = [text("x"), number(1), type("List", (list,), {})([1]), type("Dict", (dict,), {})(a=1),
                  type("Tuple", (tuple,), {})((1,)), OrderedDict(a=1), namedtuple("Pair", "a b")(1, 2),
                  enum.IntEnum("Level", "LOW").LOW, b"x", bytearray(b"x"), {1}, frozenset(), 1j,
                  Liar("Object", (), {})(), Liar("Number", (int,), {})(1), Liar("Real", (float,), {})(1.5),
                  *(type("Claims", (), {"__class__": kind})() for kind in (dict, list, str, int, bool))]
        for bad in values:
            for value in positions(bad):
                self.assertRefused("noncanonical_value", None, cj.canonical, value)
        for key in (text("k"), number(1), 1, True, None, (1,), b"k", 1.5):
            for value in ({key: 1}, [{"a": {key: 1}}]):
                self.assertRefused("noncanonical_value", "key", cj.canonical, value)
        for raw in ("1", bytearray(b"1"), memoryview(b"1"), type("Raw", (bytes,), {})(b"1"), None):
            self.assertRefused("noncanonical_value", "not bytes", cj.parse, raw)

    def test_floats_and_non_finite_numbers_have_no_form(self):
        for bad in (float("nan"), float("inf"), float("-inf"), 0.0, -0.0, 1.0, 1e308, 5e-324):
            for value in positions(bad):
                self.assertRefused("noncanonical_value", "float", cj.canonical, value)
        for token, detail in ((b"NaN", "non-finite"), (b"Infinity", "non-finite"), (b"-Infinity", "non-finite"),
                              (b"1.0", "float"), (b"1e2", "float"), (b"1E400", "float"), (b"-0.0", "float"),
                              (b"-0", "not in canonical form"), (b"nan", "not JSON"), (b"01", "not JSON")):
            for raw in (token, b"[" + token + b"]", b'{"a":[' + token + b"]}"):
                self.assertRefused("noncanonical_value", detail, cj.parse, raw)

    def test_surrogates_are_refused_as_text_and_as_keys(self):
        for bad in ("\ud800", "\udfff", "a\udc80", "\ud83d\ude00", "\ude00\ud83d", "\U0001f600", "\x80"):
            for value in positions(bad):
                self.assertRefused("noncanonical_value", "non-ASCII text", cj.canonical, value)
            self.assertRefused("noncanonical_value", "key", cj.canonical, [{bad: 1}])
        for spelled in (b"\\ud800", b"\\udfff", b"\\ud83d\\ude00", b"\\u0080"):
            self.assertRefused("noncanonical_value", "non-ASCII text", cj.parse, b'["' + spelled + b'"]')
            self.assertRefused("noncanonical_value", "key", cj.parse, b'{"' + spelled + b'":1}')
        self.assertRefused("noncanonical_value", "not JSON", cj.parse, b'"\xed\xa0\x80"')

    def test_a_repeated_key_is_named_however_it_is_spelled(self):
        for raw in (b'{"a":1,"a":1}', b'{"a":1,"a":2}', b'{"a":1,"\\u0061":1}', b'{"":0,"":0}',
                    b'[{"b":{"a":1,"c":2,"a":1}}]', b'{"a":{"x":1,"x":1},"a":1}', b'{"\\n":1,"\\u000a":1}'):
            self.assertRefused("noncanonical_value", "duplicate key", cj.parse, raw)
        self.assertEqual(cj.parse(b'{"a":{"a":1},"b":{"a":1}}'), {"a": {"a": 1}, "b": {"a": 1}})

    def test_depth_and_integer_bounds_are_exact_both_ways(self):
        for wrap in (lambda v: [v], lambda v: {"k": v}):
            for leaf in (0, "x", None, MAX_INT, -MAX_INT, []):
                fits = leaf
                for _ in range(32):
                    fits = wrap(fits)
                deep = wrap(fits)
                with self.subTest(wrap=type(fits).__name__, leaf=leaf):
                    self.assertEqual(outcome(cj.canonical, fits), ("returned", spell(fits)))
                    self.assertEqual(outcome(cj.parse, spell(fits)), ("returned", fits))
                    self.assertRefused("noncanonical_value", "too deep", cj.canonical, deep)
                    self.assertRefused("noncanonical_value", "too deep", cj.parse, spell(deep))
        for bad in (MAX_INT + 1, -MAX_INT - 1, 10**40):
            for value in positions(bad):
                self.assertRefused("noncanonical_value", "integer out of range", cj.canonical, value)
                self.assertRefused("noncanonical_value", "integer out of range", cj.parse, spell(value))

    def test_bytes_match_an_independent_writer_in_any_insertion_order(self):
        rng = random.Random(8785)

        def shuffled(value):
            if type(value) is dict:
                items = [(key, shuffled(item)) for key, item in value.items()]
                rng.shuffle(items)
                return dict(items)
            return tuple(map(shuffled, value)) if type(value) is list else value

        every = {chr(code) + "k": chr(code) for code in range(128)}
        for value in (every, "\\u007f", "\x7f\\u007f", *(random_value(rng) for _ in range(400))):
            raw = spell(value)
            self.assertEqual(cj.canonical(value), raw)
            self.assertEqual(cj.canonical(shuffled(value)), raw)
            self.assertEqual(cj.parse(raw), value)

    def test_one_value_has_one_spelling(self):
        # Every one-byte insertion, removal or replacement is refused, or is itself the one form of what it says.
        raw = b'{"a":[1,-20,true,null],"b":{"c":"x\\n\\u0001\\\\","d":""},"e":[]}'
        self.assertEqual(spell(cj.parse(raw)), raw)
        alphabet, seen = b' \t\n0-,:"\\/aAu1[]{}\x7f\x80', 0
        for at in range(len(raw) + 1):
            edits = {raw[:at] + raw[at + 1:]}
            for byte in alphabet:
                edits |= {raw[:at] + bytes((byte,)) + raw[at:], raw[:at] + bytes((byte,)) + raw[at + 1:]}
            for edit in edits - {raw}:
                got = outcome(cj.parse, edit)
                if got[0] == "returned":
                    seen += 1
                    self.assertEqual(spell(got[1]), edit)
        self.assertGreater(seen, 100)  # the accepted side was exercised too

    def test_a_change_between_the_check_and_the_copy_never_reaches_the_bytes(self):
        for change in (1.5, float("nan"), MAX_INT + 1, "\ud800", {2: 1}, object()):
            with self.subTest(change=type(change).__name__):
                live, check = [1], cj.check_value

                def changing(value, depth=0):
                    check(value, depth)
                    if value is live and len(live) == 1:  # checked and accepted: now another thread changes it
                        other = threading.Thread(target=live.append, args=(change,), daemon=True)
                        other.start()
                        other.join(30)

                with mock.patch.object(cj, "check_value", changing):
                    got = outcome(cj.canonical, {"a": live})
                self.assertIs(live[-1], change)  # the other thread did get in after the first check
                self.assertEqual(got[:2], ("refused", "noncanonical_value"))


class VerifierBoundaryTests(ContractCase):
    def test_malformed_points_and_scalars_never_reach_a_backend(self):
        asked, sign = [], 1 << 255
        key, good_r, one = ED_KEYS[0], ED_KEYS[1], le32(1)
        points = [le32(y | s) for y in (0, 1, P - 1, P, P + 1, 2**255 - 1) for s in (0, sign)]
        points += [le32(int.from_bytes(p, "little") | s) for p in ORDER_8 for s in (0, sign)]
        with backend(lambda *call: asked.append(call) or True):
            self.assertIs(signing.verify(key.hex(), (good_r + le32(L - 1)).hex(), b"m"), True)
            self.assertEqual(asked, [(key, good_r + le32(L - 1), b"m")])
            asked.clear()
            accepted = [s for s in (L, L + 1, 2**253, 2**256 - 1)
                        if signing.verify(key.hex(), (good_r + le32(s)).hex(), b"m")]
            accepted += [p.hex() for p in points if signing.verify(key.hex(), (p + one).hex(), b"m")]
            accepted += [p.hex() for p in points if signing.verify(p.hex(), (good_r + one).hex(), b"m")]
            text = SHAPED_SIGNATURE.hex()
            accepted += [bad for bad in (text.upper(), text + "\n", " " + text[1:], text[:-2], text + "00", None,
                                         SHAPED_SIGNATURE) if signing.verify(key.hex(), bad, b"m")]
            self.assertEqual((accepted, asked), ([], []))
            for bad in (key.hex().upper(), key.hex() + "\n", key.hex()[:-1], key, None):
                self.assertRefused("malformed_public_key", None, signing.verify, bad, text, b"m")

    def test_a_cached_verdict_binds_key_signature_message_and_backend(self):
        asked, genuine = [], (ED_KEYS[0], SHAPED_SIGNATURE, b"m")

        def exact(*call):
            asked.append(call)
            return call == genuine

        def ask(key=ED_KEYS[0], signature=SHAPED_SIGNATURE, message=b"m"):
            return signing.verify(key.hex(), signature.hex(), message)

        with backend(exact, name=signing.STDLIB):
            self.assertEqual([ask(), ask(message=bytearray(b"m"))], [True, True])
            self.assertEqual(asked, [genuine])  # the second answer came from the cache
            self.assertEqual([ask(key=ED_KEYS[2]), ask(signature=ED_KEYS[2] + le32(1)), ask(message=b"n")], [False] * 3)
            genuine = (ED_KEYS[0], SHAPED_SIGNATURE, b"n")
            self.assertIs(ask(message=b"n"), True)  # a False verdict is never kept
            never = signing._Resolved(signing.STDLIB, lambda *call: False, *([None] * 7))
            with mock.patch.object(signing, "_resolved", never):
                self.assertIs(ask(), False)  # nor is a verdict carried to another backend

    def test_hybrid_needs_exactly_true_twice_over_one_bound_message(self):
        key, payload, sealed = hybrid_key(0), b'{"a":1}', envelope(hybrid_key(0))
        ml_signature = bytes(ht.MLDSA65_SIGNATURE_BYTES)
        for purpose, ed, ml in itertools.product(ht.PURPOSES, (True, False, 1, "yes"), (True, False, 1, "yes")):
            asked = []
            with self.subTest(purpose=purpose, ed=ed, ml=ml), backend(
                    lambda *call: asked.append(call) or ed, lambda *call: asked.append(call) or ml):
                verdict = ht.verify_hybrid(key, purpose, payload, sealed, backend=ht.CRYPTOGRAPHY)
                self.assertIs(verdict, ed is True and ml is True)
                message = b"\x00".join((b"recursion.plugin.hybrid.%s/v1" % purpose.encode(), b"csl-cj/v0", b"hybrid:"
                                        + sha256(b"recursion.plugin.hybrid.key/v1\x00" + key.ed25519
                                                 + key.mldsa65).hexdigest().encode(), payload))
                self.assertEqual(asked, [(key.ed25519, SHAPED_SIGNATURE, message),
                                         (key.mldsa65, ml_signature, message)])
        with backend(yes, yes):
            self.assertIs(ht.verify_hybrid(hybrid_key(1), "manifest", payload, sealed, backend=ht.CRYPTOGRAPHY), False)

    def test_a_missing_half_refuses_and_moves_no_ratchet(self):
        for ed, ml, code in ((None, yes, "signature_backend_unavailable"), (yes, None, "pqc_backend_unavailable")):
            domain, anchors = trust_domain()
            body, sealed = revocations(1), envelope(anchors.revoker)
            with self.subTest(code=code):
                with backend(ed, ml):
                    self.assertRefused(code, None, ht.verify_hybrid, anchors.revoker, "revocations", body, sealed,
                                       backend=ht.CRYPTOGRAPHY)
                    self.assertRefused(code, None, domain.observe_revocations, body, sealed)
                self.assertEqual(domain.state, (None, None))


class TrustDomainTests(ContractCase):
    def test_batch_paths_admit_each_logged_plugin_at_its_own_index_only(self):
        domain, anchors = trust_domain()
        publisher, sealed = anchors.publishers[0], envelope(anchors.publishers[0])
        artifacts = [b"plugin %d" % i for i in range(5)]
        manifests = [ht.encode({"artifact_sha256": sha256(artifact).hexdigest(), "plugin_id": "p%d" % i,
                                "profile": ht.PROFILE, "publisher": publisher.key_id, "version": "1.0.%d" % i})
                     for i, artifact in enumerate(artifacts)]
        root, paths = ht.inclusion_proofs_batch(tuple(ht.log_leaf(m, sealed) for m in manifests), tuple(range(5)))
        checkpoint = ht.encode({"issued_at": STAMP, "log_id": LOG_ID, "profile": ht.PROFILE, "root": root.hex(),
                                "size": 5})
        with backend(yes, yes):
            domain.observe_revocations(revocations(3), envelope(anchors.revoker))
            domain.observe_checkpoint(checkpoint, tuple(map(envelope, anchors.witnesses[:2])))
            for plugin, index, proof in itertools.product(range(5), repeat=3):
                got = outcome(domain.admit, manifests[plugin], artifacts[plugin], sealed, index, paths[proof])
                with self.subTest(plugin=plugin, index=index, proof=proof):
                    if plugin == index == proof:
                        self.assertEqual(got, ("returned", ht.Admission(
                            "p%d" % plugin, "1.0.%d" % plugin, publisher.key_id,
                            sha256(artifacts[plugin]).hexdigest(), 5, 3)))
                    else:
                        self.assertEqual(got, ("refused", "inclusion_invalid", ""))

    def test_one_epoch_has_one_winner_among_racing_lists(self):
        domain, anchors = trust_domain()
        sealed = envelope(anchors.revoker)
        bodies = [revocations(1, "artifact:" + sha256(b"%d" % n).hexdigest()) for n in range(THREADS)]
        with backend(yes, yes):
            got = self.storm(lambda n: outcome(domain.observe_revocations, bodies[n], sealed))
            self.assertEqual(sorted(got), [("refused", "revocations_equivocation", "")] * (THREADS - 1)
                             + [("returned", 1)])
            again = [outcome(domain.observe_revocations, body, sealed) for body in bodies]
        self.assertEqual(again, got)  # the winner may repeat itself; no loser ever gets in

    def test_no_thread_moves_the_revocation_epoch_back(self):
        domain, anchors = trust_domain()
        sealed, bodies = envelope(anchors.revoker), {epoch: revocations(epoch) for epoch in range(1, 7)}

        def work(n):
            seen = [outcome(domain.observe_revocations, bodies[epoch], sealed) for epoch in range(6, 0, -1)]
            return seen, domain.state

        with backend(yes, yes):
            results = self.storm(work)
        expected = [("returned", 6)] + [("refused", "revocations_rollback", "")] * 5
        self.assertEqual(results, [(expected, (None, 6))] * THREADS)


class CapabilityUpgradeTests(ContractCase):
    def check_axis(self, axis, rules, atoms, allows, wire=lambda rule: rule):
        """Each upgrade between sets of up to two rules, judged by the plain set of things each side allows."""
        base = {name: [] for name in cd.AXES} | {"budgets": dict.fromkeys(cd.BUDGET_KEYS, 0)}
        sides = []
        for chosen in ((), *itertools.combinations(rules, 1), *itertools.combinations(rules, 2)):
            if axis == "filesystem" and len({root for root, _ in chosen}) != len(chosen):
                continue  # one root with two modes is refused as ambiguous, not compared
            sides.append((chosen, {atom for atom in atoms if any(allows(rule, atom) for rule in chosen)}))

        def record(seq, chosen):
            return {"schema": cd.SCHEMA, "plugin_id": "example", "release_seq": seq, "issued_at": STAMP,
                    "capabilities": base | {axis: [wire(rule) for rule in chosen]}}

        wrong = []
        for (old, had), (new, has) in itertools.product(sides, repeat=2):
            diff = cd.diff_upgrade(record(1, old), record(2, new))
            expected = "EXPANDED" if has - had else "NARROWED" if had - has else "UNCHANGED"
            if (diff.decision.name, bool(diff.consent_items), diff.auto_upgrade) != (
                    expected, expected == "EXPANDED", expected != "EXPANDED"):
                wrong.append((old, new, expected, diff.decision.name))
        self.assertEqual(wrong[:5], [])

    def test_network_upgrades_match_the_destinations_allowed(self):
        rules = ("*:*", "*:443", "*.a.io:443", "*.a.io:*", "a.io:443", "x.a.io:443", "x.a.io:*", "*.x.a.io:443")
        atoms = tuple(itertools.product(("a.io", "x.a.io", "y.a.io", "q.x.a.io", "xa.io", "b.io"), ("443", "80")))

        def allows(rule, atom):
            host, port = rule.split(":")
            return port in ("*", atom[1]) and (host in ("*", atom[0]) or (
                host.startswith("*.") and atom[0].endswith(host[1:])))

        self.check_axis("network", rules, atoms, allows)

    def test_filesystem_upgrades_match_the_files_allowed(self):
        roots = ("/", "/srv", "/srv/data", "/srv/data2", "C:/", "C:/srv")
        atoms = tuple(itertools.product(("/f", "/srv/f", "/srv/data/f", "/srv/data2/f", "C:/f", "C:/srv/f"),
                                        ("read", "write")))
        self.check_axis(
            "filesystem", tuple(itertools.product(roots, ("read", "read_write"))), atoms,
            lambda rule, atom: atom[0].startswith(rule[0].rstrip("/") + "/") and atom[1] in rule[1],
            lambda rule: {"root": rule[0], "mode": rule[1]})

    def test_env_and_secret_upgrades_match_the_names_allowed(self):
        def stem(rule, atom):
            return atom.startswith(rule[:-1]) if rule.endswith("*") else atom == rule

        self.check_axis("env", ("*", "P*", "PATH", "PATH*", "PATH_*", "PATH_X", "HOME"),
                        ("P", "PATH", "PATHS", "PATH_", "PATH_X", "HOME", "Q"), stem)
        self.check_axis("secret_scopes", ("*", "db", "db/*", "db/prod", "db/prod/*", "dbx"),
                        ("db", "db/prod", "db/prod/key", "db/dev", "dbx", "web"), stem)


if __name__ == "__main__":
    unittest.main()
