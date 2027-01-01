"""Wire parity, refusal ordering and peak allocations for TBW1 persistence."""

import base64
import contextlib
import hashlib
import json
import sqlite3
import struct
import tempfile
import tracemalloc
import unittest
import zlib
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from recursion_core.workspace import _persistence as p


class PersistenceTests(unittest.TestCase):
    def bundle(self, data=b"\x00\xffabc"):
        sha = hashlib.sha256(data).hexdigest()
        preimage = b"lazy_vfs.tree.v1\n/x\0%s\0%d\n" % (sha.encode("ascii"), len(data))
        tree = hashlib.sha256(preimage).hexdigest()
        boundary = p.BoundarySnapshot(tree, tree, tree, tree, 0, 0, 1, ("/x",), (), {"/x": sha},
                                      {}, {}, {sha: data}, (("/", (("x", "file"),)),))
        return p.FlightBundle("causal_flight_bundle.v1", "r", "fail", False, p.AmbientBoundary(),
                              boundary, (), assistant_claim="A\n\u2603")

    def test_turn_wire_image(self):
        turns = p.build_tbw1_turns(self.bundle())
        image = json.dumps(turns, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        self.assertEqual(hashlib.sha256(image).hexdigest(),
                         "1fb3d2e86fc50cc5e7b6beade40f67cd27442bdd154fd5c2ab1b05bceaff6730")

    @patch.dict(p.os.environ, RECURSION_NATIVE=" 0 ")
    @patch("recursion_core.plugin_security._native_dispatch.impl")
    def test_padded_zero_bypasses_native_dispatch(self, resolve):
        values = {str(i): "a" * 64 for i in range(256)}
        text = json.dumps(values, sort_keys=True, separators=(",", ":"))
        self.assertEqual(p._state_json(values), text)
        self.assertEqual(p._typed_state_map({"read_pre_json": text}, "read_pre_json"), values)
        resolve.assert_not_called()

    @patch.dict(p.os.environ, RECURSION_NATIVE="1")
    def test_shadow_divergence_and_strict_admission_errors_propagate(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        values = {str(i): "a" * 64 for i in range(256)}
        text = json.dumps(values, sort_keys=True, separators=(",", ":"))
        with patch.object(nd, "impl") as resolve:
            resolve.return_value.side_effect = nd.NativeDispatchError("E_JCS_SIZE")
            self.assertEqual(p._state_json(values), text)
            resolve.return_value.side_effect = nd.NativeDispatchError(nd.E_NATIVE_SHADOW_DIVERGENCE)
            with self.assertRaisesRegex(nd.NativeDispatchError, "^E_NATIVE_SHADOW_DIVERGENCE$"):
                p._state_json(values)
            for code in ("E_NATIVE_REQUIRED", nd.E_NATIVE_UNAVAILABLE):
                resolve.side_effect = nd.NativeDispatchError(code)
                with self.subTest(code=code), self.assertRaisesRegex(nd.NativeDispatchError, f"^{code}$"):
                    p._typed_state_map({"read_pre_json": text}, "read_pre_json")

    def test_large_state_maps_keep_ascii_escapes_and_strict_types(self):
        bundle = self.bundle()
        values = {f"/p{i:04}": "f" * 64 for i in reversed(range(300))}
        for extra in (None, '"\\\b\n', "\x7f", "\u00e9", "\ud800", "\U0001f600", 1.0, 2**60):
            with self.subTest(extra=ascii(extra)):
                doc = {**values, "/z": extra}
                expected = json.dumps(doc, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
                b = replace(bundle, boundary=bundle.boundary._replace(read_pre_values=doc))
                payload = p.build_tbw1_turns(b)[-1]["payload"]
                self.assertEqual(payload["read_pre_json"], expected)
                if extra is None or type(extra) is str:
                    actual = p._typed_state_map(payload, "read_pre_json")
                    self.assertEqual(list(actual.items()), sorted(doc.items()))
                else:
                    with self.assertRaisesRegex(ValueError, "^causal_field_invalid:read_pre_json$"):
                        p._typed_state_map(payload, "read_pre_json")

    def test_large_invalid_map_preserves_json_refusal_before_field_validation(self):
        prefix = '{"bad":true,"long":"' + "a" * 20000 + '",'
        for tail, reason in (('"bad":null}', "duplicate JSON key"), ('"z":1e999}', "non-finite JSON number"),
                             ('"z":NaN}', "non-finite JSON number")):
            with self.subTest(tail=tail), self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                p._typed_state_map({"write_pre_json": prefix + tail}, "write_pre_json")

    def test_tree_hash_deduplicates_bytes_without_trusting_the_claimed_digest(self):
        first, second = b"a", b"b"
        claim = "0" * 64
        prov = p.EvidenceProvenance(known_contents=(("/z", claim),), known_blobs=((claim, second),))
        tree = hashlib.sha256(b"lazy_vfs.tree.v1\n")
        for name, raw in ((b"/a", first), (b"/b", first), (b"/z", second)):
            tree.update(name + b"\0" + hashlib.sha256(raw).hexdigest().encode() + b"\x001\n")
        with patch.object(p, "make_blob", wraps=p.make_blob) as make:
            got = p.compute_touched_tree_digest({"/b": claim, "/a": claim}, {claim: first}, provenance=prov)
        self.assertEqual(got, tree.hexdigest())
        self.assertEqual([c.args[0] for c in make.call_args_list], [first, second])

    def test_field_chunk_bytes_on_both_sides_of_utf8_split(self):
        turns = []
        payload = {"out": "ab\u20ac!", "arg": "1234567", "keep": "abcde"}
        with patch.object(p, "_MAX_STR_FIELD_BYTES", 5), patch.object(p, "_RAW_BLOB_CHUNK_BYTES", 3):
            p._append_chunked_turn(turns, "r", "turn-p", "turn", payload)
        self.assertEqual(turns[-1]["payload"], {"arg": "", "out": "", "keep": "abcde",
                                               "chunked_fields": ["arg", "out"]})
        for turn, key, idx, piece in zip(turns[:-1], ["arg"] * 3 + ["out"] * 2, [0, 1, 2, 0, 1],
                                         [b"123", b"456", b"7", b"ab\xe2", b"\x82\xac!"], strict=True):
            self.assertEqual(turn["turn_id"], f"turn-r-fld-turn-p-{key}-c{idx}")
            row = turn["payload"]
            self.assertEqual(row["chunk_index"], idx)
            self.assertEqual(row["chunk_sha256"], hashlib.sha256(piece).hexdigest())
            self.assertEqual(row["full_sha256"], hashlib.sha256(payload[key].encode()).hexdigest())
            self.assertEqual(row["data_b64"], base64.b64encode(piece).decode())

    def test_chunk_conflict_cannot_hide_bad_index_or_digest(self):
        part = b"xy"
        sha = hashlib.sha256(part).hexdigest()
        store = {}
        p._record_chunk(store, "k", 0, 1, 2, "wrong", part, sha, "causal_blob")
        for idx, digest, reason in ((1, "", "index_invalid:k"), (0, "", "digest_mismatch:k:0"),
                                    (0, sha, "conflict:k:0")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, "^causal_blob_chunk_" + reason + "$"):
                p._record_chunk(store, "k", idx, 1, 2, sha, part, digest, "causal_blob")
        with self.assertRaisesRegex(ValueError, "^causal_blob_digest_mismatch:k$"):
            p._reassemble_chunks(store, "causal_blob")

    def load(self, data, *, corrupt_frame=False):
        turns = p.build_tbw1_turns(self.bundle())
        turns[0]["payload"]["data_b64"] = data
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flight #1.db"
            with contextlib.closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE config(key TEXT, value TEXT)")
                db.execute("INSERT INTO config VALUES('format','TBW1')")
                db.execute("CREATE TABLE turns(seq INTEGER, turn_id TEXT, frame BLOB, digest BLOB)")
                prev = bytes(32)
                for seq, turn in enumerate(turns, 1):
                    record = dict(turn, seq=seq, refs={}, at="2026-01-01T00:00:00.000Z")
                    raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
                    header = struct.pack("<4sBII32s", b"TBW1", 1, len(raw), zlib.crc32(raw), prev)
                    frame = header + zlib.compress(raw, 6)
                    prev = hashlib.sha256(frame).digest()
                    db.execute("INSERT INTO turns VALUES(?,?,?,?)",
                               (seq, turn["turn_id"], frame + b"!" if corrupt_frame else frame, prev))
                db.commit()
            return p.reconstruct_bundle_from_turns(path, "r")

    def test_frame_validation_precedes_base64_and_blob_integrity_checks(self):
        self.assertEqual(self.load("AP9h\nYmM=").boundary, self.bundle().boundary)
        with self.assertRaises(p.TurnLogRefusal) as caught:
            self.load("\u00e9", corrupt_frame=True)
        self.assertEqual(caught.exception.reason, "frame_refused:frame_truncated")
        with self.assertRaises(UnicodeEncodeError):
            self.load("\u00e9")
        with self.assertRaisesRegex(ValueError, "^causal_blob_digest_mismatch:"):
            self.load("AP9hYmQ=")
        with self.assertRaisesRegex(ValueError, "^causal_field_invalid:data_b64$"):
            self.load(12)

    def peak(self, fn, *args):
        active = tracemalloc.is_tracing()
        if not active:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            before = tracemalloc.get_traced_memory()[0]
            result = fn(*args)
            return result, tracemalloc.get_traced_memory()[1] - before
        finally:
            if not active:
                tracemalloc.stop()

    def test_estimation_hashes_large_ascii_in_bounded_space(self):
        text = "a" * (2**21 + 17)
        turns = [{"turn_id": "turn-r", "kind": "turn", "payload": {"a": text, "b": text, "c": "\u00e9"}}]
        digest = hashlib.sha256(text.encode()).hexdigest()
        kept = {hashlib.sha256(b"\xc3\xa9").hexdigest()}
        estimate, peak = self.peak(p.estimate_tbw1_bytes, turns, 2, kept)
        self.assertEqual(estimate, (96 + 6 + 4 + 3 * 97 + len(text) + 64, {digest}))
        self.assertLess(peak, 256 * 1024)

    def test_chunk_encoding_does_not_copy_a_raw_chunk(self):
        size = 1024 * 1024
        bundle = self.bundle(b"x" * size + b"!")
        with patch.object(p, "_RAW_BLOB_CHUNK_BYTES", size):
            turns, peak = self.peak(p.build_tbw1_turns, bundle)
        self.assertEqual(turns[1]["payload"]["data_b64"], "IQ==")
        self.assertEqual(turns[0]["payload"]["chunk_sha256"], hashlib.sha256(b"x" * size).hexdigest())
        self.assertLess(peak, 3 * size)

    def test_base64_decode_needs_only_the_output_buffer(self):
        data = bytes(range(256)) * 4096
        payload = {"data_b64": base64.b64encode(data).decode("ascii")}
        result, peak = self.peak(p._decode_data, payload)
        self.assertEqual(result, data)
        self.assertLess(peak, len(data) + 64 * 1024)
