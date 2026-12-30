"""Incremental verification for the Plane B JSONL ledger."""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.events import plane_b_ledger as b
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.plugin_security import signing


def checkpoint(ledger):
    return (ledger._size, ledger._last_seq, ledger._seal_count, ledger._first_unsealed,
            ledger._prev_digest, ledger._batch_hash.digest())


class PlaneBContracts(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.keys, self.signers = {}, []
        try:
            signing.signing_backend()
        except signing.Refused as err:
            self.skipTest(str(err))
        for name in ("agent:a", "host:b"):
            private, self.keys[name] = b.generate_ed25519_keypair()
            self.signers.append((name, private))
        self.envelope = b.sign_dsse_envelope(b.IN_TOTO_PAYLOAD_TYPE, b"{}", self.signers)

    def ledger(self):
        return self.enterContext(b.PlaneBLedger(self.root, self.keys))

    def assert_refused(self, writer, data, code, attempt=None):
        state, changes = checkpoint(writer), writer._conn.total_changes
        with self.assertRaises(b.PlaneBError) as caught:
            if attempt is None:
                writer.append_entry(self.envelope)
            else:
                attempt()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(writer.log_path.read_bytes(), data)
        self.assertEqual(checkpoint(writer), state)
        self.assertEqual(writer._conn.total_changes, changes)
        self.assertFalse(writer._conn.in_transaction)

    def test_direct_append_defaults_to_checkpoint_size(self):
        ledger = self.ledger()
        ledger.append_entry(self.envelope)
        prefix = ledger.log_path.read_bytes()
        ledger._append(b"line\n")
        self.assertEqual(ledger.log_path.read_bytes(), prefix + b"line\n")

    def test_peer_growth_rejects_changed_or_missing_checkpoint_row(self):
        writer, peer = self.ledger(), self.ledger()
        entry = writer.append_entry(self.envelope)
        peer.append_entry(self.envelope)
        data = writer.log_path.read_bytes()
        with peer._conn as conn:
            conn.execute("DROP TRIGGER pb_entry_no_upd")
            conn.execute("UPDATE pb_entry SET entry_sha256 = zeroblob(32) WHERE seq = ?", (entry.seq,))
        self.assert_refused(writer, data, b.E_PLANE_B_TRUNCATED)
        with peer._conn as conn:
            conn.execute("DROP TRIGGER pb_entry_no_del")
            conn.execute("DELETE FROM pb_entry WHERE seq = ?", (entry.seq,))
        self.assert_refused(writer, data, b.E_PLANE_B_TRUNCATED)

    def test_peer_growth_rejects_changed_checkpoint_timestamp(self):
        writer, peer = self.ledger(), self.ledger()
        entry = writer.append_entry(self.envelope, created_ms=42)
        peer.append_entry(self.envelope)
        data = writer.log_path.read_bytes()
        with peer._conn as conn:
            conn.execute("DROP TRIGGER pb_entry_no_upd")
            conn.execute("UPDATE pb_entry SET created_ms = 43 WHERE seq = ?", (entry.seq,))
        self.assert_refused(writer, data, b.E_PLANE_B_TRUNCATED)

    def grow_past_seal(self):
        writer, peer = self.ledger(), self.ledger()
        writer.append_entry(self.envelope)
        seal = writer.close_batch_seal(self.signers)
        writer.append_entry(self.envelope)
        peer.close_batch_seal(self.signers)
        return writer, peer, seal, writer.log_path.read_bytes()

    def test_peer_growth_rejects_changed_checkpoint_seal(self):
        writer, peer, seal, data = self.grow_past_seal()
        with peer._conn as conn:
            conn.execute("DROP TRIGGER pb_seal_no_upd")
            conn.execute("UPDATE pb_seal SET lines_sha256 = zeroblob(32) WHERE seal_seq = ?", (seal.seal_seq,))
        self.assert_refused(writer, data, b.E_PLANE_B_TRUNCATED)

    def test_peer_growth_rejects_missing_checkpoint_seal(self):
        writer, peer, seal, data = self.grow_past_seal()
        with peer._conn as conn:
            conn.execute("DROP TRIGGER pb_seal_no_del")
            conn.execute("DELETE FROM pb_seal WHERE seal_seq = ?", (seal.seal_seq,))
        self.assert_refused(writer, data, b.E_PLANE_B_TRUNCATED)

    def test_alternating_writers_verify_only_new_lines_until_full_audit(self):
        writers = self.ledger(), self.ledger()
        with mock.patch.object(b, "verify_dsse_threshold", wraps=b.verify_dsse_threshold) as verify:
            for i in range(200):
                verify.reset_mock()
                self.assertEqual(writers[i % 2].append_entry(self.envelope).seq, i + 1)
                self.assertEqual(verify.call_count, 2 if i else 1, i)
            verify.reset_mock()
            self.assertEqual(writers[0].close_batch_seal(self.signers).line_count, 200)
            self.assertEqual(verify.call_count, 201)
            verify.reset_mock()
            self.assertEqual(writers[0].verify_ledger().entry_count, 200)
            self.assertEqual(verify.call_count, 201)
            verify.reset_mock()
            self.ledger()
            self.assertEqual(verify.call_count, 201)

    def test_peer_seals_continue_open_batch_and_reset_next_batch(self):
        sealer, writer = self.ledger(), self.ledger()
        for count in range(1, 5):
            writer.append_entry(self.envelope)
            sealer.append_entry(self.envelope)
            seal = sealer.close_batch_seal(self.signers)
            self.assertEqual((seal.seal_seq, seal.line_count), (count, 2 if count == 1 else 3))
            with mock.patch.object(b, "verify_dsse_threshold", wraps=b.verify_dsse_threshold) as verify:
                entry = writer.append_entry(self.envelope)
                self.assertEqual(verify.call_count, 3)
            raw = sealer.log_path.read_bytes()
            batch = hashlib.sha256(raw.splitlines(keepends=True)[-1]).digest()
            self.assertEqual(checkpoint(writer), (len(raw), entry.seq, count, entry.seq, entry.entry_sha256, batch))
            sealer.verify_ledger()
            self.assertEqual(checkpoint(writer), checkpoint(sealer))

    def test_tail_anomalies_leave_bytes_and_checkpoint_untouched(self):
        writer, peer = self.ledger(), self.ledger()
        first = writer.append_entry(self.envelope)
        prefix = writer.log_path.read_bytes()
        peer.append_entry(self.envelope, created_ms=2)
        valid = peer.log_path.read_bytes()
        tail = valid[len(prefix):]
        row = json.loads(tail)
        bad_sig = base64.b64encode(bytes(64))
        sig = self.envelope["signatures"][0]["sig"].encode("ascii")
        truncated = b.E_PLANE_B_TRUNCATED
        cases = (
            (prefix, truncated),
            (valid[:-1], truncated),
            (valid + b"{", truncated),
            (valid + b"[" * 2000, truncated),
            (valid + b._encode(dict(row, seq=3, prev_sha256=peer._prev_digest.hex())) + b"\n", truncated),
            (prefix + tail.replace(first.entry_sha256.hex().encode("ascii"), b"0" * 64), truncated),
            (prefix + tail.replace(b'"created_ms":2', b'"created_ms":9'), truncated),
            (prefix + b" " + tail, truncated),
            (prefix + tail.replace(b'"seq":2', b'"seq":4'), b.E_PLANE_B_SEQ),
            (prefix + tail.replace(sig, bad_sig), b.E_PLANE_B_THRESHOLD),
        )
        for i, (data, code) in enumerate(cases):
            with self.subTest(case=i, code=code):
                writer.log_path.write_bytes(data)
                self.assert_refused(writer, data, code)
        writer.log_path.write_bytes(valid)
        peer.close_batch_seal(self.signers)
        sealed = peer.log_path.read_bytes()
        for data in (sealed + b"{}", sealed.replace(b'"first_seq":1', b'"first_seq":2')):
            writer.log_path.write_bytes(data)
            for attempt in (None, lambda: writer.close_batch_seal(self.signers), writer.verify_ledger, self.ledger):
                self.assert_refused(writer, data, truncated, attempt)
        writer.log_path.write_bytes(sealed)
        self.assertEqual(writer.append_entry(self.envelope).seq, 3)
        self.assertEqual(self.ledger().verify_ledger(), b.LedgerVerificationReport(3, 1, "UNVERIFIED"))

    def test_shrink_replays_from_start_and_missing_peer_seal_is_refused(self):
        writer = self.ledger()
        writer.append_entry(self.envelope)
        first = writer.log_path.read_bytes()
        writer.append_entry(self.envelope)
        both = writer.log_path.read_bytes()
        writer.log_path.write_bytes(first)
        with mock.patch.object(b, "verify_dsse_threshold", wraps=b.verify_dsse_threshold) as verify:
            self.assert_refused(writer, first, b.E_PLANE_B_TRUNCATED)
            self.assertEqual(verify.call_count, 2)  # Candidate and surviving first entry.
        writer.log_path.write_bytes(both)
        self.ledger().close_batch_seal(self.signers)
        writer.log_path.write_bytes(both)
        self.assert_refused(writer, both, b.E_PLANE_B_TRUNCATED)

    def test_growth_at_eof_does_not_publish_verified_peer_entries(self):
        writer, peer = self.ledger(), self.ledger()
        writer.append_entry(self.envelope)
        peer.append_entry(self.envelope)
        valid = writer.log_path.read_bytes()
        lines = writer._lines

        def grow_after_read(offset):
            yield from lines(offset)
            with writer.log_path.open("ab") as stream:
                stream.write(b"{")

        with mock.patch.object(writer, "_lines", grow_after_read):
            self.assert_refused(writer, valid + b"{", b.E_PLANE_B_TRUNCATED)

    def test_growth_during_open_blocks_append(self):
        writer, peer = self.ledger(), self.ledger()
        writer.append_entry(self.envelope)
        peer.append_entry(self.envelope)
        valid = writer.log_path.read_bytes()
        real_open = os.open

        def grow_then_open(path, flags, mode):
            with writer.log_path.open("ab") as stream:
                stream.write(b"{")
            return real_open(path, flags, mode)

        with mock.patch.object(os, "open", grow_then_open):
            self.assert_refused(writer, valid + b"{", b.E_PLANE_B_TRUNCATED)

    def test_concurrent_writers_agree_with_full_audit(self):
        writers = [self.ledger() for _ in range(4)]
        rounds = 32
        barrier = threading.Barrier(len(writers), timeout=30)

        def append_many(writer):
            seqs = []
            for _ in range(rounds):
                barrier.wait()
                seqs.append(writer.append_entry(self.envelope).seq)
            return seqs

        with ThreadPoolExecutor(max_workers=len(writers)) as pool:
            sequences = list(pool.map(append_many, writers))
        total = rounds * len(writers)
        self.assertEqual(sorted(n for seqs in sequences for n in seqs), list(range(1, total + 1)))
        audited = self.ledger()
        last_writer = max(writers, key=lambda writer: writer._last_seq)
        self.assertEqual(checkpoint(last_writer), checkpoint(audited))
        for writer in writers:
            self.assertEqual(writer.verify_ledger().entry_count, total)
            self.assertEqual(checkpoint(writer), checkpoint(audited))


if __name__ == "__main__":
    unittest.main()
