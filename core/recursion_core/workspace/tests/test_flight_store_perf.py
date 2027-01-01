"""Flight store I/O bounds, canonical wire bytes, and scan contracts."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recursion_core.vfs.capture import tree_digest
from recursion_core.workspace import _flight_store as store, _types as wt


KEY = bytes(range(32))


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def signed(body):
    mac = hmac.new(KEY, canonical(body), hashlib.sha256).hexdigest()
    return canonical(dict(body, envelope_hmac=mac)) + b"\n"


class FlightStorePerfTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = store.FlightBundleStore(self.root)
        self.addCleanup(self.store.close)

    def test_large_read_uses_one_buffer_and_probes_eof(self):
        path = self.root / "bundle"
        raw = bytes(range(256)) * 4096
        path.write_bytes(raw)
        with patch.object(os, "read", wraps=os.read) as read:
            self.assertEqual(store._read_regular_file_bounded(path, len(raw)), raw)
        self.assertEqual([c.args[1] for c in read.call_args_list], [len(raw), 1])

    def test_short_reads_and_growth_after_fstat(self):
        path = self.root / "bundle"
        data = b"a" * 257
        real_read = os.read
        path.write_bytes(data)
        with patch.object(os, "read", lambda fd, n: real_read(fd, min(n, 13))):
            self.assertEqual(store._read_regular_file_bounded(path, len(data)), data)

        def append_after_stat(fd):
            info = real_fstat(fd)
            with path.open("ab") as out:
                out.write(b"xyz")
            return info

        real_fstat = os.fstat
        for initial in (b"", data):
            for slack in (0, 2, 3):
                path.write_bytes(initial)
                limit = len(initial) + slack
                with self.subTest(size=len(initial), slack=slack), patch.object(os, "fstat", append_after_stat):
                    if slack == 3:
                        self.assertEqual(store._read_regular_file_bounded(path, limit), initial + b"xyz")
                    else:
                        with self.assertRaisesRegex(ValueError, "^bundle_file_too_large$"):
                            store._read_regular_file_bounded(path, limit)

    def test_canonical_wire_and_redacted_digest(self):
        digest = tree_digest([])
        boundary = wt.BoundarySnapshot(digest, digest, digest, digest, 0, 0, 0, (), (), {}, {}, {}, {})
        claim = 'a,"envelope_hmac":"fake",\u2603' * 2048
        for env, expected in (({}, {}), ({"SESSION_ID": "private"}, {"SESSION_ID": "<redacted>"})):
            ambient = wt.AmbientBoundary.create(env_boundary=env)
            bundle = wt.FlightBundle(wt.BUNDLE_SCHEMA, "r", "pass", False, ambient, boundary, (), claim)
            raw = store._serialize_bundle_envelope(
                "test", bundle, hmac_key=KEY, source="test", recorded_seq=4, recorded_at=1.12345678,
                promoted=False, promotion_reason="ok",
            )
            amb = dict(permissions=[], env_boundary=expected, target_constraints={}, feature_flags={})
            sha = hashlib.sha256(canonical(amb)).hexdigest()
            snapshot = dict(pre_state_hash=digest, post_state_hash=digest, boundary_pre_hash=digest,
                            boundary_post_hash=digest, pre_generation=0, post_generation=0, total_workspace_files=0,
                            read_set=[], write_set=[], read_pre_values={}, write_pre_values={}, write_post_values={},
                            dir_listings={}, blobs_b64={})
            zdr = dict(schema="causal_flight_bundle.v1", run_id="r", outcome="pass", hard_task=False, steps=[],
                       ambient_boundary=amb, ambient_digest=sha, boundary=snapshot, persisted_turn_seqs=[],
                       zdr_local_only=True, network_calls=0)
            body = dict(envelope_schema="causal_flight_stored_bundle.v1", bundle_id="test", bundle=zdr,
                        assistant_claim=claim, cot_trace="", promoted=False, promotion_reason="ok", recorded_seq=4,
                        recorded_at=1.123457, source="test", rubric=None, zdr_ambient_digest=sha)
            self.assertEqual(raw, signed(body))
            snapshot["blobs_b64"] = {"a": "!"}
            zdr["steps"] = None
            with self.assertRaisesRegex(ValueError, "^blob_b64_invalid:a$"):
                store._deserialize_bundle_envelope("test", signed(body), hmac_key=KEY)

    def test_page_owns_rows_on_miss_and_hit_and_drops_stale_ids(self):
        folder = self.store.ensure_dirs()
        (folder.parent / store.HMAC_KEY_FILENAME).write_bytes(KEY.hex().encode("ascii"))
        for name, outcome in (("z", "pass"), ("m", "fail"), ("a", "pass"), ("d", "pass")):
            bundle = dict(schema="causal_flight_bundle.v1", outcome=outcome, steps=[], boundary={"read_set": ["/a"]})
            body = dict(envelope_schema="causal_flight_stored_bundle.v1", bundle_id=name, bundle=bundle)
            (folder / (name + ".json")).write_bytes(signed(body))
        (folder / "bad.json").write_bytes(b"{}")
        page = self.store.list_summaries_page
        with patch.object(store, "_read_regular_file_bounded", wraps=store._read_regular_file_bounded) as read:
            for _ in range(3):
                rows, count, cursor, err = page(limit=1, after="a", outcome="pass")
                self.assertEqual((count, cursor, err), (3, "d", None))
                self.assertEqual((rows[0]["bundle_id"], rows[0]["touched_paths"]), ("d", ["/a"]))
                rows[0]["bundle_id"] = "other"
                rows[0]["touched_paths"].clear()
            self.assertEqual(read.call_count, 5)
        (folder / "a.json").unlink()
        for after in ("a", "bad", "m"):
            self.assertEqual(page(after=after, outcome="pass"), ([], 0, None, "after_unknown"))
        self.assertNotIn("a", self.store._summary_cache)

    def test_budget_scan_skips_marker_parsing_and_prunes_by_sequence_then_name(self):
        folder = self.store.ensure_dirs()
        for name, seq in (("c", 2), ("b", 2), ("z", 1), ("a", 3)):
            path = folder / (name + ".json")
            path.write_bytes(canonical({"recorded_seq": seq}))
            os.utime(path, (1234567890, 1234567890))
        self.store.seed_from_disk()
        (folder / "extra.bin").write_bytes(b"abc")
        (folder.parent / ".seq.99").write_bytes(b"abcde")
        expected = 4 * len(b'{"recorded_seq":1}') + 8
        with patch.object(store, "_parse_seq_marker", side_effect=AssertionError):
            self.assertEqual(self.store.total_flight_bytes(), expected)
        rows, size = self.store._collect_evictable(exclude_id="a")
        self.assertEqual([row[3] for row in rows], ["z", "b", "c"])
        self.assertEqual(size, 3 * len(b'{"recorded_seq":1}'))
        for row in rows:
            self.assertEqual(row[4], folder / (row[3] + ".json"))


if __name__ == "__main__":
    unittest.main()
