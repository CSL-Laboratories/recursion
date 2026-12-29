"""Seeded contracts for TBW1, committed event bytes and offline evidence."""

import base64
import json
import random
import sqlite3
import struct
import tempfile
import threading
import unittest
import zlib
from collections import Counter
from contextlib import closing
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from queue import SimpleQueue
from time import monotonic
from unittest.mock import patch

from recursion_core.events import compliance_export, db, hooks, turn_codec, turnlog
from recursion_core.events import plane_a_telemetry as telemetry
from recursion_core.events.tests.sqlite_wal_stub import REPAIRED
from recursion_core.hostos.computer_use import redact_accessibility_tree
from recursion_core.plugin_security import signing


AT = "2000-01-01T00:00:00.125Z"
ROWS = "SELECT position, log_id, seq, CAST(event AS BLOB) FROM event_log ORDER BY position"
TEXT = ("", "a", "\u00e9", "e\u0301", "\u6c34", "\U0001f600", "\u2028", "\t\n\r", '"\\')
LIMITS = (None, True, False, -(2**63), 2**63 - 1, -0.0, 5e-324, 1.7976931348623157e308)
_NEED_LOCK = unittest.skipIf(
    turnlog.fcntl is None and turnlog.msvcrt is None, "needs POSIX fcntl or Windows msvcrt file locking",
)


def clock():
    return 946684800.125


def compact(value, ascii_only=True):
    return json.dumps(value, sort_keys=True, ensure_ascii=ascii_only,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def text(rng):
    return "".join(rng.choices(TEXT, k=rng.randrange(1, 10)))


def nested(rng, depth=4):
    if depth == 0 or rng.randrange(4) == 0:
        return rng.choice((*LIMITS, text(rng), rng.uniform(-1e9, 1e9)))
    count = rng.randrange(4)
    if rng.randrange(2):
        return [nested(rng, depth - 1) for _ in range(count)]
    return {str(i) + text(rng): nested(rng, depth - 1) for i in range(count)}


def event(n, payload, session="ses-a"):
    return dict(session_id=session, run_id="wire", turn_id=f"turn-{n}", type="tool.result",
                source="plugin", trust="untrusted", payload=payload)


def stored_row(position, item):
    return position, item["session_id"], item["seq"], compact(item, False)


class DiskCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # As in the store tests, exercise real SQLite even on older interpreters.
        if db.sqlite_wal_affected(sqlite3.sqlite_version):
            self.enterContext(patch.object(sqlite3, "sqlite_version", REPAIRED))
        self.handles = turnlog.open_handles()

    def tearDown(self):
        self.assertEqual(turnlog.open_handles(), self.handles)
        for pattern in ("*.tbw-wal", "*.tbw-shm"):
            self.assertEqual(list(self.root.rglob(pattern)), [])


def turns(rng, count, threshold):
    pending = []
    for seq in range(1, count + 1):
        tid = f"turn-{seq}"
        # Only these three top-level strings can become blobs. Each is replaced every turn.
        width = threshold + seq % 3 - 1
        payload = dict(n=seq, data=[nested(rng)], shared="\u6c34" * threshold,
                       note="\u00e9" + "a" * (width - 2), output=f"{seq:03d}" + "z" * threshold)
        kind = rng.choice(sorted(turn_codec.KINDS))
        if kind.startswith("approval."):
            if kind == "approval.open" or not pending:
                kind = "approval.open"
                pending.append(tid)
            else:
                payload["approval"] = pending.pop(rng.randrange(len(pending)))
        yield dict(turn_id=tid, kind=kind, payload=payload)


def record_and_blobs(seq, turn, threshold):
    inline, refs, blobs = {}, {}, {}
    for name, value in turn["payload"].items():
        data = value.encode("utf-8") if isinstance(value, str) else b""
        if len(data) >= threshold and name != "approval":
            digest = sha256(data).digest()
            blobs[digest] = data
            refs[name] = dict(size=len(data), sha256=digest.hex())
        else:
            inline[name] = value
    return dict(turn, seq=seq, at=AT, payload=inline, refs=refs), blobs


def frame_header(codec, raw, prev):
    return struct.pack("<4sBII32s", b"TBW1", codec, len(raw), zlib.crc32(raw), prev)


def folded(items):
    latest, pending = {}, []
    for item in items:
        latest.update(item["payload"])
        if item["kind"] == "approval.open":
            pending.append(item["turn_id"])
        if "approval" in item["payload"]:
            pending.remove(item["payload"]["approval"])
    return dict(count=len(items), latest=latest, open_approvals=pending,
                kinds=dict(Counter(item["kind"] for item in items)))


@_NEED_LOCK
class TurnProperties(DiskCase):
    def check_chain(self, log, items, records, codec, snapshots, blobs, prior):
        with closing(turnlog._open_conn(log.path, readonly=True)) as conn:
            rows = conn.execute("SELECT seq, turn_id, frame, digest FROM turns ORDER BY seq").fetchall()
            self.assertEqual(rows[:len(prior)], prior)
            self.assertEqual(dict(conn.execute("SELECT digest, bytes FROM blobs")), blobs)
            snaps = conn.execute("SELECT seq, state FROM snapshot ORDER BY seq").fetchall()
        self.assertEqual([s for s, _ in snaps], snapshots)
        for s, packed in snaps:
            self.assertEqual(json.loads(zlib.decompress(packed))["head"], rows[s - 1][3].hex())
        prev = bytes(32)
        self.assertEqual(len(rows), len(items))
        for (seq, tid, frame, digest), record in zip(rows, records, strict=True):
            self.assertEqual((seq, tid), (record["seq"], record["turn_id"]))
            raw = compact(record)
            self.assertEqual(frame[:45], frame_header(codec, raw, prev))
            if codec == 1:
                self.assertEqual(frame[45:], zlib.compress(raw, 6))
            else:
                # Different LZ4 encoders may choose different valid matches.
                self.assertEqual(turn_codec.lz4_block_decompress(frame[45:], len(raw)), raw)
            prev = sha256(frame).digest()
            self.assertEqual(digest, prev)
        self.assertEqual(log.head, (len(items), prev))
        self.assertEqual(log.resume()[:3], (*log.head, folded(items)))
        self.assertEqual(log.verify(), len(items))
        self.assertIsNone(log.fault)
        return rows

    def test_seeded_batches_snapshots_gc_and_reload(self):
        for seed, codec, k, threshold in ((732, 1, 3, 6), (1739, 2, 5, 17), (8221, 1, 1, 9)):
            with self.subTest(seed=seed):
                self.exercise_log(seed, codec, k, threshold)

    def exercise_log(self, seed, codec, k, threshold):
        rng = random.Random(seed)
        path = self.root / f"{seed}.tbw"
        opts = dict(k=k, inline_threshold=threshold, codec="zlib" if codec == 1 else "lz4", clock=clock)
        items = list(turns(rng, 37, threshold))
        records, parts = zip(*(record_and_blobs(i, t, threshold) for i, t in enumerate(items, 1)))
        n, prior, snapshots, blobs = 0, [], [], {}

        def check(log):
            return self.check_chain(log, items[:n], records[:n], codec, snapshots, blobs, prior)

        while n < len(items):
            with closing(turnlog.TurnLog(path, **opts)) as log:
                check(log)
                for _ in range(rng.randint(2, 4)):
                    batch = items[n:n + rng.randint(1, 5)]
                    end = n + len(batch)
                    self.assertEqual(log.append_turns(deepcopy(batch)), list(range(n + 1, end + 1)))
                    for i in range(n + 1, end + 1):
                        if i % k == 0:
                            snapshots.append(i)
                        blobs.update(parts[i - 1])
                        self.assertEqual(log.read_turn(i)["payload"], items[i - 1]["payload"])
                    n = end
                    prior = check(log)
                    retry = rng.randrange(n)
                    self.assertEqual(log.append_turn(items[retry]), retry + 1)
                    if n == len(items) or rng.randrange(3) == 0:
                        retain = rng.randint(1, 3)
                        dropped = max(0, len(snapshots) - retain)
                        snapshots = snapshots[-retain:]
                        horizon = snapshots[0] if snapshots else 0
                        # The oldest kept snapshot needs its own strings plus all later records.
                        live = {d: b for part in parts[max(0, horizon - 1):n] for d, b in part.items()}
                        expected = dict(horizon=horizon, kept=len(live), swept=len(blobs) - len(live),
                                        snapshots_dropped=dropped)
                        self.assertEqual(log.gc(retain=retain), expected)
                        blobs = live
                        check(log)
                    if n == len(items):
                        break
        with closing(turnlog.TurnLog(path, **opts)) as log:
            check(log)
            with self.assertRaisesRegex(turnlog.TurnLogRefusal, "^blob_collected$"):
                log.read_turn(1)
            self.assertEqual(log.read_turn(n)["payload"], items[-1]["payload"])
            self.assertIsNone(log.fault)

    def test_single_byte_tampering_before_snapshot(self):
        for field, reason in (("payload", "frame_refused:crc_mismatch"),
                              ("digest", "frame_digest_mismatch"),
                              ("previous", "frame_refused:predecessor_mismatch")):
            with self.subTest(field=field):
                path = self.root / (field + ".tbw")
                items = [dict(turn_id=f"turn-{i}", kind="turn", payload={"v": f"QjZx{i}"}) for i in range(8)]
                with closing(turnlog.TurnLog(path, k=3, codec="lz4", clock=clock)) as log:
                    log.append_turns(items)
                    log.gc(retain=1)
                    self.assertEqual(log.verify(), 8)
                with closing(turnlog._open_conn(path)) as conn:
                    sql = "SELECT frame, digest FROM turns WHERE seq=2"
                    frame, digest = conn.execute(sql).fetchone()
                    # Flip a literal in the compressed body, leaving valid LZ4 and stale CRC.
                    pos = {"payload": frame.index(b"QjZx1", 45), "previous": 13, "digest": len(frame)}[field]
                    changed = bytearray(frame + digest)
                    changed[pos] ^= 1
                    trigger, = conn.execute(
                        "SELECT sql FROM sqlite_master WHERE name='turns_append_only_u'").fetchone()
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
                        conn.execute("UPDATE turns SET digest=digest WHERE seq=2")
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute("DROP TRIGGER turns_append_only_u")
                    conn.execute("UPDATE turns SET frame=?, digest=? WHERE seq=2", (changed[:-32], changed[-32:]))
                    conn.execute(trigger)
                    conn.execute("COMMIT")
                    self.assertEqual(b"".join(conn.execute(sql).fetchone()), changed)
                with closing(turnlog.TurnLog(path, k=3, codec="lz4", clock=clock)) as log:
                    self.assertEqual(log.resume().seq, 8)
                    with self.assertRaises(turnlog.TurnLogRefusal) as caught:
                        log.verify()
                    self.assertEqual(caught.exception.reason, reason)
                    self.assertEqual(log.fault, "reader:" + reason)
                    with self.assertRaises(turnlog.TurnLogRefusal) as blocked:
                        log.append_turn(dict(items[0], turn_id="turn-new"))
                    self.assertEqual(blocked.exception.reason, "fault_latched:reader:" + reason)

    def test_single_byte_change_in_live_blob_after_gc(self):
        items = list(turns(random.Random(613), 7, 12))
        for seq in (6, 7):  # A reference in the retained snapshot, then one in the tail.
            with self.subTest(seq=seq):
                path = self.root / f"blob-{seq}.tbw"
                opts = dict(k=3, inline_threshold=12, clock=clock)
                with closing(turnlog.TurnLog(path, **opts)) as log:
                    log.append_turns(items)
                    self.assertEqual(log.gc(retain=1)["horizon"], 6)
                    self.assertEqual(log.verify(), 7)
                raw = items[seq - 1]["payload"]["output"].encode("utf-8")
                with closing(turnlog._open_conn(path)) as conn:
                    changed = raw[:-1] + bytes([raw[-1] ^ 1])
                    update = conn.execute("UPDATE blobs SET bytes=? WHERE digest=?", (changed, sha256(raw).digest()))
                    self.assertEqual(update.rowcount, 1)
                with closing(turnlog.TurnLog(path, **opts)) as log:
                    for scan in (log.verify, log.resume):
                        with self.assertRaisesRegex(turnlog.TurnLogRefusal, "^blob_digest_mismatch$"):
                            scan()
                    self.assertEqual(log.fault, "reader:blob_digest_mismatch")


def layers(count):
    value = "\x00"
    for _ in range(count):
        value = [value]
    return value


@unittest.skipIf(db.fcntl is None, "EventStore requires POSIX locking")
class WireProperties(DiskCase):
    def test_wire_and_publication_order_after_reload(self):
        rng = random.Random(248137)
        expected, published, counts = [], [], Counter()
        path = self.root / "events.db"
        with closing(db.EventStore(path, clock=clock)) as store:
            unsubscribe = store.subscribe(published.append)
            for group in range(24):
                inputs, batch = [], []
                for _ in range(rng.randint(2, 6)):
                    i = len(expected) + 1
                    session = rng.choice(("ses-z", "ses-a", "run:wire"))
                    counts[session] += 1
                    payload = {text(rng): nested(rng), "edge": LIMITS[i % len(LIMITS)],
                               "unicode": list(TEXT), "index": i}
                    if i == 1:
                        payload["deep"] = layers(62)  # Event -> payload -> value, then down to depth 64.
                    if i in (2, 3, 4):
                        payload["long"] = "\u6c34" * 1365 + "x" * (i - 2)
                    item = event(i, payload, session)
                    inputs.append(item)
                    record = dict(deepcopy(item), seq=counts[session], time=AT)
                    batch.append(record)
                    expected.append(stored_row(i, record))
                if group % 2:
                    with store.transaction() as tx:
                        seqs = tuple(tx.append(item) for item in inputs)
                        inputs[0]["payload"].clear()
                else:
                    seqs = store.commit_ready(inputs)
                self.assertEqual(seqs, tuple(e["seq"] for e in batch))
                self.assertEqual(published[group], tuple(batch))
                published[group][0]["payload"].clear()
            unsubscribe()
            self.assertEqual(len(published), 24)
            self.assertEqual(store.read(ROWS), expected)
        with closing(db.EventStore(path)) as store:
            rows = store.read(ROWS)
            self.assertEqual(rows, expected)
            for _, _, _, raw in rows:
                self.assertEqual(db._wire(json.loads(raw)).encode("utf-8"), raw)

    def test_invalid_payload_rolls_back_whole_batch(self):
        with closing(db.EventStore(self.root / "events.db", clock=clock)) as store:
            published = []
            store.subscribe(published.append)
            good = event(1, {})
            for value, error in ((layers(63), ValueError), (float("nan"), ValueError),
                                 (float("inf"), ValueError), (-float("inf"), ValueError),
                                 ("\ud800", UnicodeEncodeError), ({1: "x"}, TypeError), ((), TypeError)):
                with self.subTest(value=repr(value)[:24]):
                    bad = event(2, {"data": value})
                    with self.assertRaises(error):
                        with store.transaction() as tx:
                            tx.append(good)
                            tx.append(bad)
                    with self.assertRaises(error):
                        store.commit_ready([good, bad])
                    self.assertEqual(store.read(ROWS), [])
                    self.assertEqual(published, [])
            self.assertEqual(store.commit_ready([good]), (1,))
            self.assertEqual(store.read(ROWS), [stored_row(1, dict(good, seq=1, time=AT))])

    def test_redaction_survives_storage_and_repeat_export(self):
        # The producer redacts. The store and exporter must preserve the resulting values exactly.
        rng = random.Random(6173)
        events = []
        for i in range(1, 33):
            marker = f"private-{i}-" + text(rng)
            public = {"role": "button", "value": text(rng)}
            private = {"role": rng.choice(("password", "secureInput", "pin")), "value": marker,
                       "children": [{"text": marker, "bounds": [0, i]}]}
            tree = {"children": [public, private]}
            original = deepcopy(tree)
            clean = redact_accessibility_tree(tree)
            self.assertEqual(tree, original)
            self.assertEqual(redact_accessibility_tree(clean), clean)
            self.assertEqual(clean["children"][0], public)
            hidden = clean["children"][1]
            self.assertTrue(hidden["redacted"])
            self.assertEqual((hidden["value"], hidden["children"][0]["text"]), ("[REDACTED]",) * 2)
            events.append(event(i, {"tree": clean, "other": nested(rng), "edge": LIMITS[i % len(LIMITS)]}))
        with closing(db.EventStore(self.root / "wire.db", clock=clock)) as store:
            self.assertEqual(store.commit_ready(events), tuple(range(1, 33)))
            raw = [row[3] for row in store.read(ROWS)]
        self.assertNotIn(b"private-", b"".join(raw))
        records = [json.loads(row) for row in raw]
        self.assertEqual(records, [dict(e, seq=i, time=AT) for i, e in enumerate(events, 1)])

        # Reuse the same test identities so even the signed files must match byte for byte.
        signers = None
        if compliance_export._signing_available():
            cls, _ = signing.signing_backend()
            signers = [(name, cls.from_private_bytes(sha256(name.encode("ascii")).digest()))
                       for name in ("agent:sample", "host:sample")]

        def export(folder, source):
            path = hooks.export_compliance_bundle("wire", self.root / folder, events=source, signers=signers)
            report = compliance_export.verify_bundle(path, allow_unsigned=signers is None)
            self.assertTrue(report["ok"])
            self.assertEqual(report["ed25519_verified"], signers is not None)
            self.assertEqual(report["line_count"], len(records))
            return {p.name: p.read_bytes() for p in path.iterdir()}, report["seal"]

        files, seal = export("first", records)
        reordered_keys = (dict(reversed(list(item.items()))) for item in records)
        self.assertEqual(export("again", reordered_keys), (files, seal))
        self.assertNotEqual(export("backwards", reversed(records))[1], seal)
        lines = files["attestations.intoto.jsonl"].splitlines(keepends=True)
        hashes = [sha256(line).hexdigest() for line in lines]
        summary = dict(line_count=len(lines), first_digest=hashes[0], last_digest=hashes[-1],
                       ordered_line_digests=hashes)
        self.assertEqual(seal, sha256(compact(summary)).hexdigest())
        for line, expected in zip(lines, map(json.loads, raw), strict=True):
            envelope = json.loads(line)
            self.assertEqual(line, compact(envelope) + b"\n")
            body = base64.b64decode(envelope["payload"], validate=True)
            self.assertNotIn(b"private-", body)
            statement = json.loads(body)
            self.assertEqual(compact(statement["predicate"]), compact(expected))
            digest = sha256(compact(expected)).hexdigest()
            self.assertEqual(statement["subject"], [{"name": "wire", "digest": {"sha256": digest}}])


class ContentBoundaryTests(DiskCase):
    def test_telemetry_rejection_is_repeatable_and_content_free(self):
        rng = random.Random(7009)
        with telemetry.NullTelemetry(clock=clock) as sink:
            sink.record(ts_ms=0, kind=1)
            for i in range(24):
                value = {"marker": "private-" + text(rng), "more": nested(rng)}
                name = rng.choice(("Prompt", "raw_MESSAGE", "Comment", "body", "reply"))
                for key, code in ((name, telemetry.E_PLANE_A_PROHIBITED_FIELD),
                                  ("agent_slot", telemetry.E_PLANE_A_CONTENT)):
                    for _ in range(2):
                        with self.assertRaises(telemetry.PlaneAError) as caught:
                            sink.record(ts_ms=i, kind=1, **{key: value})
                        self.assertEqual(str(caught.exception), code)
            self.assertEqual(sink._ring, [("pa_event", {"ts_ms": 0, "kind": 1})])
            self.assertEqual(sink.diagnostics, [telemetry.E_PLANE_A_NO_ENCRYPTION])

    def test_export_refusals_hide_content_and_leave_no_bundle(self):
        for bad in (float("nan"), object(), "\x00"):
            with self.assertRaises(compliance_export.ComplianceExportError) as caught:
                compliance_export.export_bundle("wire", self.root, events=[{"private-marker": [bad]}])
            self.assertEqual(caught.exception.code, compliance_export.E_COMPLIANCE_SEAL_MISMATCH)
            self.assertNotIn("private-marker", repr(caught.exception))
            self.assertEqual(list(self.root.iterdir()), [])


@unittest.skipIf(db.fcntl is None, "EventStore requires POSIX locking")
class ConcurrentProperties(DiskCase):
    def test_readers_observe_only_whole_commits(self):
        rng = random.Random(8801)
        events, items, expected, heads = [], [], [], [bytes(32)]
        for n in range(1, 73):
            payload = {"n": n, "data": [nested(rng)], "output": text(rng) + "x" * 24}
            events.append(event(n, payload))
            items.append(dict(turn_id=f"turn-{n}", kind="turn", payload=payload))
            expected.append(dict(deepcopy(events[-1]), seq=n, time=AT))
            record, _ = record_and_blobs(n, items[-1], 16)
            data = compact(record)
            header = frame_header(1, data, heads[-1])
            heads.append(sha256(header + zlib.compress(data, 6)).digest())
        rows = [stored_row(i, e) for i, e in enumerate(expected, 1)]
        groups = [(i, i + 3) for i in range(0, len(items), 3)]
        published, connections = [], SimpleQueue()
        # One writer per database. All three readers see each staged transaction
        # before COMMIT, then race both commits without assuming which wins.
        barrier = threading.Barrier(5, timeout=5)

        def staged():
            barrier.wait()
            barrier.wait()

        def write_events():
            for start, end in groups:
                self.assertEqual(store.commit_ready(events[start:end]), tuple(range(start + 1, end + 1)))

        def write_turns():
            for start, end in groups:
                self.assertEqual(log.append_turns(items[start:end]), list(range(start + 1, end + 1)))

        def observe(possible):
            seen = store.read(ROWS)
            self.assertIn(len(seen), possible)
            self.assertEqual(seen, rows[:len(seen)])
            n, digest, state = log.resume()[:3]
            self.assertIn(n, possible)
            self.assertEqual((digest, state), (heads[n], folded(items[:n])))
            verified = log.verify()
            self.assertIn(verified, possible)
            self.assertGreaterEqual(verified, n)
            if n:
                self.assertEqual(log.read_turn(n)["payload"], items[n - 1]["payload"])

        def read():
            for start, end in groups:
                barrier.wait()
                observe((start,))
                barrier.wait()
                observe((start, end))
            connections.put(store._readers.slot.conn)

        errors = SimpleQueue()

        def run(worker):
            try:
                worker()
            except BaseException as exc:
                errors.put(exc)
                barrier.abort()

        a, b = self.root / "events.db", self.root / "turns.tbw"
        with closing(db.EventStore(a, clock=clock)) as store, \
                closing(turnlog.TurnLog(b, k=5, inline_threshold=16, clock=clock)) as log:
            store.subscribe(published.append)
            store._before_commit = log._before_commit = staged
            workers = [threading.Thread(target=run, args=(fn,), daemon=True)
                       for fn in (write_events, write_turns, read, read, read)]
            for thread in workers:
                thread.start()
            deadline = monotonic() + 10
            for thread in workers:
                thread.join(max(0, deadline - monotonic()))
            self.assertFalse(any(t.is_alive() for t in workers))
            if not errors.empty():
                raise errors.get()
            self.assertEqual(published, [tuple(expected[i:j]) for i, j in groups])
            self.assertEqual(log.commit_trace, [("append", i + 1, j, 2) for i, j in groups])
            observe((len(items),))
            self.assertEqual(log.head, (len(items), heads[-1]))
            readers = [connections.get_nowait() for _ in range(3)]
            self.assertEqual(len(set(readers)), 3)
            readers.append(store._readers.slot.conn)
        self.assertFalse(log._writer.is_alive())
        self.assertIsNone(log.fault)
        self.assertEqual(turnlog.open_handles(), self.handles)
        self.assertEqual(store._reader_conns, [])
        for conn in [store._conn, *readers]:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
        with closing(db.EventStore(a)) as store, closing(turnlog.TurnLog(b, k=5, inline_threshold=16)) as log:
            observe((len(items),))


if __name__ == "__main__":
    unittest.main()
