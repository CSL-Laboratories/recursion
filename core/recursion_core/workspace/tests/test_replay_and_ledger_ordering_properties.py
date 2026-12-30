"""Deterministic properties of workspace replay and the Plane-B log and index."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
import hashlib
import itertools
import json
from pathlib import Path
import random
import sqlite3
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from recursion_core.events import plane_b_ledger as pb
from recursion_core.events import turn_codec, turnlog
from recursion_core.plugin_security import signing
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _persistence, replay
from recursion_core.workspace._durable_io import DurableIOError
from recursion_core.workspace.flight_recorder import (
    AmbientBoundary, CausalFlightRecorder, export_zdr_bundle, load_bundle_from_turnlog, load_persisted_steps,
)
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _parallel_reads(read):
    start = threading.Barrier(4, timeout=10)

    def worker():
        start.wait()
        return [read() for _ in range(3)]

    with ThreadPoolExecutor(max_workers=start.parties) as pool:
        jobs = [pool.submit(worker) for _ in range(start.parties)]
        return [result for job in jobs for result in job.result(timeout=15)]


def _capture(values):
    mount = Mount(snapshot_from_files({"/x": b"old", "/untouched": b"outside the boundary"}))
    ambient = AmbientBoundary.create(permissions=("write", "read"), env_boundary={"LABEL": "\u2603"})
    with CausalFlightRecorder(clock=lambda: 1000) as recorder:
        session = recorder.start_session("sample", mount, mount.fork(mount.main), ambient_boundary=ambient)
        session.list_dir("/")
        session.read_file("/x")
        for i, value in enumerate(values):
            session.write_file("/x", value, span_id=f"child-{i}", parent_span_id="span-root")
            session.read_file("/x")
        session.record_tool_output("diag", "ok\n\u03bb", args={"nested": [None, {"flag": True}]})
        session.write_file("/tmp", b"")
        session.delete_file("/tmp")
        bundle, _ = session.finish(assistant_claim="done")
        return bundle


def _rubric(value):
    return SplitRubric((
        RubricCheck("last", "file_digest_equals", path="/x", expected=hashlib.sha256(value).hexdigest()),
        RubricCheck("removed", "file_absent", path="/tmp"),
    ))


def _records(bundle):
    return [dict(turn, seq=i, refs={}, at="2026-01-01T00:00:00.000Z")
            for i, turn in enumerate(_persistence.build_tbw1_turns(bundle), 1)]


def _frames(records, codec=turn_codec.CODEC_ZLIB):
    previous = turn_codec.GENESIS
    frames = []
    for record in records:
        frame = turn_codec.encode_frame(record, previous, codec)
        frames.append(frame)
        previous = turn_codec.frame_digest(frame)
    return frames


def _cold_log(path, records, omit=None):
    # Build a closed reader fixture directly so we can omit a row without
    # dropping append-only triggers or requiring a TurnLog writer lock.
    with closing(sqlite3.connect(path)) as db, db:
        for statement in turnlog._DDL:
            db.execute(statement)
        db.execute("INSERT INTO config VALUES ('format','TBW1')")
        for record, frame in zip(records, _frames(records), strict=True):
            if record["seq"] != omit:
                db.execute("INSERT INTO turns VALUES (?,?,?,?)",
                           (record["seq"], record["turn_id"], frame, turn_codec.frame_digest(frame)))


class ReplayProperties(unittest.TestCase):
    def test_order_and_reapplication_from_the_same_snapshot(self):
        samples = (b"", b"\xff\x00", "a\n\u2603".encode("utf-8"))
        rng = random.Random(238)
        cases = [(), *itertools.permutations(samples)]
        cases.extend(tuple(rng.choices(samples, k=n)) for n in (1, 2, 5, 9, 16))
        for values in cases:
            with self.subTest(values=values):
                bundle = _capture(values)
                before = _canonical(export_zdr_bundle(bundle))
                last = values[-1] if values else b"old"
                expected = {"/x": last, "/untouched": b"outside the boundary"}
                actions = replay.actions_from_bundle(bundle)
                self.assertEqual([s.step_index for s in bundle.steps], list(range(1, len(actions) + 1)))
                self.assertEqual([a.tool for a in actions], ["vfs.ls", "vfs.cat"]
                                 + ["vfs.write", "vfs.cat"] * len(values)
                                 + ["diag", "vfs.write", "vfs.delete"])
                reads = [base64.b64decode(a.output) if a.args["is_binary"] else a.output.encode("utf-8")
                         for a in actions if a.tool == "vfs.cat"]
                self.assertEqual(reads, [b"old", *values])
                self.assertEqual(bundle.boundary.post_state_hash, snapshot_from_files(expected).tree_digest)
                for _ in range(2):
                    mount, fork, digest = replay.reset_to_t0(bundle)
                    self.assertEqual(digest, bundle.boundary.pre_state_hash)
                    self.assertEqual(fork.view().lookup("/x").data, b"old")
                    again = replay.execute_trajectory(mount, fork, actions, run_id=bundle.run_id,
                                                      ambient_boundary=bundle.ambient_boundary,
                                                      assistant_claim=bundle.assistant_claim)
                    self.assertEqual({p: blob.data for p, blob in fork.view().items()}, expected)
                    self.assertEqual(again, bundle)
                    self.assertEqual(_canonical(export_zdr_bundle(again)), before)
                self.assertEqual(_canonical(export_zdr_bundle(bundle)), before)

    def test_order_sensitive_verdict_and_drift(self):
        bundle = _capture((b"first", b"second"))
        rubric = _rubric(b"first")
        actions = replay.actions_from_bundle(bundle)
        reversed_writes = actions[:2] + actions[4:6] + actions[2:4] + actions[6:]
        report = replay.replay_and_grade(bundle, rubric, corrected_actions=reversed_writes)
        self.assertTrue(report.t0_reset_before_original_verified)
        self.assertTrue(report.t0_reset_before_corrected_verified)
        self.assertEqual(report.replay_drift, 0.0)
        self.assertEqual(report.original_verdict.verdict, "FAIL")
        self.assertEqual(report.replayed_original_verdict, report.original_verdict)
        self.assertEqual(report.corrected_verdict.verdict, "PASS")
        self.assertNotEqual(report.original_post_state_hash, report.corrected_post_state_hash)
        # A stale read receipt must show drift even though the final tree still matches.
        steps = list(bundle.steps)
        steps[3] = steps[3]._replace(output="stale")
        drift = replay.replay_and_grade(replace(bundle, steps=tuple(steps)), rubric)
        self.assertEqual(drift.original_post_state_hash, drift.replayed_original_post_state_hash)
        self.assertFalse(drift.step_output_digests_matched)
        self.assertGreater(drift.replay_drift, 0.0)

    def test_frame_round_trip_and_chain_breaks(self):
        records = _records(_capture((b"abc", b"\x00\xfe")))
        self.assertEqual(replay.verify_tbw1_chain([]), [])
        for codec in (turn_codec.CODEC_ZLIB, turn_codec.CODEC_LZ4):
            frames = _frames(records, codec)
            for n in (1, 3, len(records)):
                with self.subTest(codec=codec, prefix=n):
                    decoded = replay.verify_tbw1_chain(frames[:n])
                    self.assertEqual(decoded, records[:n])
                    self.assertEqual(_frames(decoded, codec), frames[:n])
            for i in (1, len(frames) // 2, len(frames) - 1):
                prefix = frames[:i]
                damaged = frames[i][:-1] + bytes([frames[i][-1] ^ 1])
                for name, bad in (("flip", damaged), ("cut", frames[i][:-1]), ("duplicate", frames[i - 1])):
                    with self.subTest(codec=codec, i=i, case=name):
                        with self.assertRaises(DurableIOError) as caught:
                            replay.verify_tbw1_chain(prefix + [bad])
                        self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")

    def test_sequence_breaks_even_with_valid_frame_links(self):
        records = _records(_capture((b"a",)))
        for i in range(2, len(records)):
            for seq in (i, i + 2):
                with self.subTest(index=i, seq=seq):
                    changed = records[:i] + [dict(records[i], seq=seq)]
                    frames = _frames(changed)
                    previous = turn_codec.frame_digest(frames[-2])
                    self.assertEqual(turn_codec.decode_frame(frames[-1], previous), changed[-1])
                    with self.assertRaisesRegex(DurableIOError, f"expected seq {i + 1}, got {seq}") as caught:
                        replay.verify_tbw1_chain(frames)
                    self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")

    def test_cold_load_refuses_missing_rows(self):
        records = _records(_capture((b"abc",)))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for gap in (1, 2, len(records) - 1):
            with self.subTest(gap=gap):
                path = folder / f"gap-{gap}.db"
                _cold_log(path, records, omit=gap)
                with self.assertRaises(turnlog.TurnLogRefusal) as caught:
                    load_bundle_from_turnlog(path, "sample")
                self.assertEqual(caught.exception.reason, "chain_gap")

    def test_turnlog_retry_preserves_head_and_hydrated_payloads(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "turns.db"
        # Same condition as _NEED_LOCK in the recorder tests. Simulated
        # Windows has neither backend, so check its refusal explicitly.
        if turnlog.fcntl is None and turnlog.msvcrt is None:
            with self.assertRaises(turnlog.TurnLogRefusal) as caught:
                with closing(turnlog.TurnLog(path)):
                    self.fail("writer opened without file locking")
            self.assertEqual(caught.exception.reason, "file_lock_unsupported")
            self.assertFalse(path.exists())
            return

        values = tuple(b"x" * size for size in (4095, 4096, 4097))
        bundle = _capture(values)
        turns = _persistence.build_tbw1_turns(bundle)
        seqs = list(range(1, len(turns) + 1))
        with closing(turnlog.TurnLog(path, inline_threshold=4096, clock=lambda: 1000)) as log:
            self.assertEqual(log.append_turns(turns), seqs)
            head = log.head
            self.assertEqual(log.append_turns(turns[::-1]), seqs[::-1])
            self.assertEqual(log.head, head)
            self.assertEqual(log.verify(), len(turns))
            rows = load_persisted_steps(log, tuple(seqs))
            self.assertEqual([r["payload"] for r in rows], [t["payload"] for t in turns])
            reads = [r for r in rows if r["payload"].get("tool") == "vfs.cat"]
            self.assertEqual(["output" in r["refs"] for r in reads], [False, False, True, True])
        restored = load_bundle_from_turnlog(path, bundle.run_id)
        self.assertEqual(restored, replace(bundle, partial_workspace=True, persisted_turn_seqs=tuple(seqs)))
        self.assertEqual(replay.replay_and_grade(restored, _rubric(values[-1])).replay_drift, 0.0)

    def test_concurrent_live_and_detached_round_trip(self):
        bundle = _capture((b"", b"\xff\x00", "\u03bb".encode("utf-8")))
        records = _records(bundle)
        # Physical frame sequence and logical step order are distinct.
        count = len(bundle.steps)
        records[:count] = [dict(r, seq=i) for i, r in enumerate(reversed(records[:count]), 1)]
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "cold #1.db"
        _cold_log(path, records)
        rubric = _rubric("\u03bb".encode("utf-8"))
        expected = replace(bundle, persisted_turn_seqs=tuple(range(1, len(records) + 1)), partial_workspace=True)
        live = replay.replay_and_grade(bundle, rubric)
        cold = load_bundle_from_turnlog(path, bundle.run_id)
        self.assertEqual(cold, expected)
        self.assertIsNone(cold.t0_mount)
        self.assertEqual(replay.actions_from_bundle(cold), replay.actions_from_bundle(bundle))
        detached = replay.replay_and_grade(cold, rubric)
        self.assertFalse(live.detached_replay)
        self.assertTrue(detached.detached_replay)
        self.assertNotEqual(bundle.boundary.post_state_hash, bundle.boundary.boundary_post_hash)
        for report, digest in ((live, bundle.boundary.post_state_hash),
                               (detached, bundle.boundary.boundary_post_hash)):
            self.assertEqual(report.replayed_original_post_state_hash, digest)
            self.assertEqual(report.replayed_original_verdict.verdict, "PASS")
            self.assertTrue(report.step_output_digests_matched)
            self.assertTrue(report.t0_reset_before_original_verified)
            self.assertEqual(report.replay_drift, 0.0)

        def read():
            restored = load_bundle_from_turnlog(path, bundle.run_id)
            return restored, replay.replay_and_grade(bundle, rubric), replay.replay_and_grade(restored, rubric)

        for result in _parallel_reads(read):
            self.assertEqual(result, (expected, live, detached))


class _FixtureSigner:
    """Message-sensitive test double for hosts without the optional signing extra."""

    def __init__(self, label):
        self.label = label

    def sign(self, message):
        return hashlib.sha512(self.label + message).digest()

    @staticmethod
    def verify(key, signature, message):
        return _FixtureSigner(bytes.fromhex(key)).sign(message).hex() == signature


def _page(db, after, size):
    # PlaneBLedger exposes the index path but has no page API. Use the durable
    # sequence as an exclusive cursor and check rows against the append receipts.
    return db.execute(
        "SELECT seq, prev_sha256, entry_sha256, created_ms, dsse_envelope "
        "FROM pb_entry WHERE seq > ? ORDER BY seq LIMIT ?", (after, size),
    ).fetchall()


class LedgerProperties(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        try:
            private, _ = signing.signing_backend()
        except signing.Refused as exc:
            self.assertEqual(exc.code, signing.SIGNING_UNAVAILABLE)
            # Keep the real DSSE encoding, threshold checks and ledger audit.
            backend = SimpleNamespace(signing_backend=lambda: (_FixtureSigner, None),
                                      verify=_FixtureSigner.verify, key_id=signing.key_id, Refused=signing.Refused)
            self.enterContext(patch.object(pb, "signing", backend))
            private = None
        self.keys = {}
        self.registry = {}
        for name in ("agent:a", "agent:aa", "agent:aaa", "host:b"):
            seed = hashlib.sha256(name.encode("ascii")).digest()
            if private is None:
                self.keys[name] = _FixtureSigner(seed)
                self.registry[name] = seed.hex()
            else:
                key = private.from_private_bytes(seed)
                self.keys[name] = key
                self.registry[name] = key.public_key().public_bytes_raw().hex()

    def signers(self, agent="agent:aa"):
        return [(name, self.keys[name]) for name in (agent, "host:b")]

    def envelope(self, body, agent="agent:aa"):
        return pb.sign_dsse_envelope(pb.IN_TOTO_PAYLOAD_TYPE, body, self.signers(agent))

    def ledger(self):
        return pb.PlaneBLedger(self.root, self.registry)

    def test_append_order_chain_and_seal_ranges_survive_reopen(self):
        previous = bytes(32)
        prefix = b""
        index = []
        timestamps = [0, -1, -1, (1 << 63) - 1, -(1 << 63), 1, 0, 0, -4]
        for batch, (first, last) in enumerate(((1, 1), (2, 6), (7, 9)), 1):
            with self.ledger() as ledger:
                lines = []
                for seq in range(first, last + 1):
                    ts = timestamps[seq - 1]
                    envelope = self.envelope(bytes([seq % 2]))
                    entry = ledger.append_entry(envelope, created_ms=ts)
                    line = _canonical(dict(kind="entry", seq=seq, prev_sha256=previous.hex(),
                                           created_ms=ts, dsse=envelope)) + b"\n"
                    digest = hashlib.sha256(line).digest()
                    self.assertEqual(entry, pb.LedgerEntry(seq, previous, digest, ts))
                    index.append((seq, previous, digest, ts, _canonical(envelope)))
                    lines.append(line)
                    previous = digest
                    prefix += line
                    self.assertEqual(ledger.log_path.read_bytes(), prefix)
                seal = ledger.close_batch_seal(self.signers())
                self.assertEqual((seal.seal_seq, seal.first_seq, seal.last_seq, seal.line_count),
                                 (batch, first, last, len(lines)))
                self.assertEqual(seal.lines_sha256, hashlib.sha256(b"".join(lines)).digest())
                sealed = ledger.log_path.read_bytes()
                pb.verify_prefix_continuity(prefix, sealed)
                self.assertEqual(json.loads(sealed[len(prefix):])["kind"], "seal")
                prefix = sealed
                with self.assertRaises(pb.PlaneBError) as caught:
                    ledger.close_batch_seal(self.signers())
                self.assertEqual(caught.exception.code, pb.E_PLANE_B_SEQ)
                self.assertEqual(ledger.log_path.read_bytes(), prefix)
        with self.ledger() as ledger, closing(sqlite3.connect(ledger.index_path)) as db:
            self.assertEqual(ledger.verify_ledger(), pb.LedgerVerificationReport(9, 3, "UNVERIFIED"))
            self.assertEqual(_page(db, 0, 10), index)

    def test_cursor_stability_across_appends_seals_and_reopens(self):
        expected = []
        with self.ledger() as ledger, closing(sqlite3.connect(ledger.index_path)) as db:
            self.assertEqual(_page(db, 0, 1), [])
            for i in range(17):
                envelope = self.envelope(f"row {i}".encode("ascii"))
                receipt = ledger.append_entry(envelope, created_ms=10 - i % 3)
                expected.append((i + 1, receipt.prev_sha256, receipt.entry_sha256, 10 - i % 3, _canonical(envelope)))
                if i == 6:
                    head = _page(db, 0, 7)
                    self.assertEqual(head, expected)
                    cursor = head[-1][0]
                    self.assertEqual(_page(db, cursor, 3), [])
                    ledger.close_batch_seal(self.signers())
                if i > 6:
                    self.assertEqual(_page(db, 0, 7), head)
                    self.assertEqual(_page(db, cursor, 10), expected[7:])
        with self.ledger() as ledger, closing(sqlite3.connect(ledger.index_path)) as db:
            self.assertEqual(_page(db, cursor, 17), expected[7:])
            for size in (1, 2, 4, 7, 16, 17, 18):
                with self.subTest(size=size):
                    after = 0
                    for start in range(0, len(expected), size):
                        page = _page(db, after, size)
                        self.assertEqual(page, expected[start:start + size])
                        self.assertEqual(_page(db, after, size), page)
                        after = page[-1][0]
                    self.assertEqual(_page(db, after, size), [])

    def test_corrupt_lines_fail_on_audit_and_reopen_without_repair(self):
        with self.ledger() as ledger:
            for i in range(3):
                ledger.append_entry(self.envelope(bytes([i])), created_ms=i)
            path = ledger.log_path
            good = path.read_bytes()
            a, b, c = good.splitlines(keepends=True)
            broken = pb.E_PLANE_B_TRUNCATED
            cases = (
                ("gap", a + c, pb.E_PLANE_B_SEQ),
                ("repeat", a + a + c, pb.E_PLANE_B_SEQ),
                ("out of order", b + a + c, pb.E_PLANE_B_SEQ),
                ("malformed", a + b"{\n" + c, broken),
                ("invalid utf8", a + b"\xff\n" + c, broken),
                ("duplicate key", a + b'{"kind":"entry",' + b[1:] + c, broken),
                ("noncanonical", a + b" " + b + c, broken),
                ("missing LF", good[:-1], broken),
                ("torn tail", good[:-10], broken),
                ("missing tail", a + b, broken),
                ("wrong link", a + _canonical(dict(json.loads(b), prev_sha256="0" * 64)) + b"\n" + c, broken),
                ("bad payload", a + b.replace(b'"AQ=="', b'"AA=="') + c, pb.E_PLANE_B_THRESHOLD),
            )
            for name, data, code in cases:
                with self.subTest(name=name):
                    self.assertNotEqual(data, good)
                    path.write_bytes(data)
                    with self.assertRaises(pb.PlaneBError) as audit:
                        ledger.verify_ledger()
                    with self.assertRaises(pb.PlaneBError) as opened:
                        with self.ledger():
                            self.fail("corrupt log reopened")
                    for error in (audit.exception, opened.exception):
                        self.assertEqual(error.code, code)
                        if code == broken:
                            self.assertIn(pb.E_LEDGER_SEAL_BROKEN, error.detail)
                    self.assertEqual(path.read_bytes(), data)
                    path.write_bytes(good)
                    self.assertEqual(ledger.verify_ledger().entry_count, 3)
            self.assertEqual(ledger.append_entry(self.envelope(b"after"), created_ms=4).seq, 4)

    def test_sealed_range_cannot_be_rewritten_or_truncated(self):
        with self.ledger() as ledger:
            for i in range(3):
                ledger.append_entry(self.envelope(bytes([i])), created_ms=i)
            ledger.close_batch_seal(self.signers())
            good = ledger.log_path.read_bytes()
            a, b, c, seal = good.splitlines(keepends=True)
            for name, data in (
                ("missing entry", a + c + seal),
                ("missing seal", a + b + c),
                ("changed range", a + b + c + seal.replace(b'"last_seq":3', b'"last_seq":2')),
                ("changed timestamp", a + b.replace(b'"created_ms":1', b'"created_ms":9') + c + seal),
            ):
                with self.subTest(name=name):
                    with self.assertRaises(pb.PlaneBError) as prefix:
                        pb.verify_prefix_continuity(good, data)
                    self.assertEqual(prefix.exception.code, pb.E_PLANE_B_TRUNCATED)
                    ledger.log_path.write_bytes(data)
                    with self.assertRaises(pb.PlaneBError) as audit:
                        ledger.verify_ledger()
                    self.assertEqual(audit.exception.code, pb.E_PLANE_B_TRUNCATED)
                    self.assertIn(pb.E_LEDGER_SEAL_BROKEN, audit.exception.detail)
            ledger.log_path.write_bytes(good)
            self.assertEqual(ledger.verify_ledger(), pb.LedgerVerificationReport(3, 1, "UNVERIFIED"))

    def test_encoded_envelope_limit_and_atomic_refusal(self):
        limit = 262144
        space = limit - len(_canonical(self.envelope(b"")))
        self.assertEqual(space % 4, 0)
        body = b"\xff\x00x" * (space // 4)
        with self.ledger() as ledger, closing(sqlite3.connect(ledger.index_path)) as db:
            for size in (0, 1, 2, 3, 4095, 4096, 4097):
                ledger.append_entry(self.envelope(body[:size]), created_ms=size)
            # Base64 grows in fours. Vary the signer name by one byte to hit
            # the immediately adjacent encoded sizes without padding the JSON.
            for delta, agent in ((-1, "agent:a"), (0, "agent:aa"), (1, "agent:aaa")):
                envelope = self.envelope(body, agent)
                self.assertEqual(len(_canonical(envelope)), limit + delta)
                if delta <= 0:
                    entry = ledger.append_entry(envelope, created_ms=delta)
                    self.assertEqual(_page(db, entry.seq - 1, 1)[0][-1], _canonical(envelope))
                else:
                    before = ledger.log_path.read_bytes()
                    with self.assertRaises(pb.PlaneBError) as caught:
                        ledger.append_entry(envelope, created_ms=delta)
                    self.assertEqual(caught.exception.code, pb.E_PLANE_B_OVERSIZE)
                    self.assertEqual(ledger.log_path.read_bytes(), before)
                    self.assertEqual(_page(db, 9, 1), [])
            self.assertEqual(ledger.append_entry(self.envelope(b""), created_ms=1).seq, 10)
        with self.ledger() as ledger:
            self.assertEqual(ledger.verify_ledger().entry_count, 10)

    def test_concurrent_verify_and_index_reads_are_stable(self):
        with self.ledger() as ledger:
            for i in range(6):
                ledger.append_entry(self.envelope(bytes([i])), created_ms=0)
            ledger.close_batch_seal(self.signers())
            before = ledger.log_path.read_bytes()

            def read():
                with closing(sqlite3.connect(ledger.index_path)) as db:
                    return ledger.verify_ledger(), _page(db, 0, 3) + _page(db, 3, 3), ledger.log_path.read_bytes()

            expected = read()
            self.assertEqual(expected[0], pb.LedgerVerificationReport(6, 1, "UNVERIFIED"))
            self.assertEqual([row[0] for row in expected[1]], list(range(1, 7)))
            for observed in _parallel_reads(read):
                self.assertEqual(observed, expected)
            self.assertEqual(ledger.log_path.read_bytes(), before)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


if __name__ == "__main__":
    unittest.main()
