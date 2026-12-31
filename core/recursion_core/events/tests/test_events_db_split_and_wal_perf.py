"""WAL append/query contracts. Test work counts, not machine-dependent timings."""

from __future__ import annotations

import ast
import hashlib
import json
import random
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recursion_core.events import db
from recursion_core.events.tests.sqlite_wal_stub import REPAIRED

CLOCK = 1700000000.125
STAMP = "2023-11-14T22:13:20.125Z"
RANGE = "SELECT seq, event FROM event_log WHERE log_id=? AND seq BETWEEN ? AND ? ORDER BY seq"


def event(n, log="ses-one"):
    return dict(session_id=log, run_id=None, turn_id=None, type="state.changed",
                source="core", trust="trusted", payload={"n": n})


def sequences():
    """Independent seeds keep any failing batch reproducible in isolation."""
    for seed in range(512):
        rnd = random.Random(seed)
        batch = []
        for i in range(rnd.randint(1, 64)):
            item = event(i, rnd.choice(("ses-one", "ses-two", "run:three")))
            item["payload"]["body"] = [
                rnd.choice(("", "\u00e9", "\U0001f600", "\x00\n", '"\\', "\u2028", "x" * 512)),
                {str(seed): rnd.choice((None, True, -0.0, -1.25e-21, 2 ** 70))},
            ]
            if rnd.randrange(2):
                item.update(run_id="three", type="engine.output", trust="untrusted", source="engine")
            if rnd.randrange(2):
                item["turn_id"] = "turn-a"
            for key in ("correlation_id", "command_id", "causation_id"):
                if rnd.randrange(2):
                    item[key] = f"token-{seed:04d}-{i}"
            batch.append(item)
        yield seed, batch


def replay(store):
    """Yield each call's result, exact stored bytes and a range from one of the logs."""
    position = 0
    for seed, batch in sequences():
        if seed % 2:
            with store.transaction(priority="log") as tx:
                seqs = tuple(tx.append(item) for item in batch)
        else:
            seqs = store.commit_ready(iter(batch))
        rows = store.read("SELECT position, log_id, seq, CAST(event AS BLOB) FROM event_log "
                          "WHERE position > ? ORDER BY position", (position,))
        position += len(batch)
        log, last = batch[-1]["session_id"], seqs[-1]
        size = 48 + seed % 153
        yield seqs, rows, store.read(RANGE, (log, last - size + 1, last))


class DatabaseSplit(unittest.TestCase):
    def test_components_stay_inside_the_store_lock_boundary(self):
        allowed = set("__future__ collections contextlib json os re sqlite3 threading time weakref".split())
        components = {"_db_storage", "_db_values", "_db_wal", "_db_writer"}
        for name in components:
            tree = ast.parse(Path(db.__file__).with_name(name + ".py").read_bytes())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    self.assertLessEqual({a.name for a in node.names}, allowed)
                elif isinstance(node, ast.ImportFrom):
                    if not node.level:
                        self.assertIn(node.module, allowed)
                    elif node.module:
                        self.assertEqual(node.level, 1)
                        self.assertIn(node.module, components)
                    else:
                        self.assertEqual(node.level, 1)
                        self.assertEqual([a.name for a in node.names], ["db"])

    def test_wal_differential(self):
        # The digest pins all event bytes from 4a31f370's unsplit implementation. Also
        # check each row against a whole-record encoder for useful diagnostics.
        if db.fcntl is None:
            store = db.FakeStore(clock=lambda: CLOCK)
        else:
            folder = self.enterContext(tempfile.TemporaryDirectory())
            if db.sqlite_wal_affected(sqlite3.sqlite_version):
                self.enterContext(patch.object(sqlite3, "sqlite_version", REPAIRED))
            store = db.EventStore(Path(folder) / "events.db", clock=lambda: CLOCK)
            self.assertEqual(store._query("PRAGMA synchronous"), [(2,)])
        self.addCleanup(store.close)
        self.assertEqual(store._query("PRAGMA journal_mode"), [("wal",)])
        digest = hashlib.sha256()
        logs = {}
        position = 0
        for (seed, batch), (seqs, rows, window) in zip(sequences(), replay(store), strict=True):
            with self.subTest(seed=seed):
                expected = []
                for item in batch:
                    position += 1
                    log = item["session_id"]
                    history = logs.setdefault(log, [])
                    seq = len(history) + 1
                    text = json.dumps(dict(item, seq=seq, time=STAMP), ensure_ascii=False,
                                      sort_keys=True, separators=(",", ":"), allow_nan=False)
                    history.append((seq, text))
                    expected.append((position, log, seq, text.encode("utf-8")))
                self.assertEqual(rows, expected)
                self.assertEqual(seqs, tuple(row[2] for row in expected))
                self.assertEqual(window, logs[batch[-1]["session_id"]][-(48 + seed % 153):])
                for row in rows:
                    digest.update(row[3])
        self.assertEqual(digest.hexdigest(), "71802219f2dd66449f9cc8d298967ce4682f8300b7fa6393a41df57fc611bab1")


class HotPaths(unittest.TestCase):
    def setUp(self):
        self.store = db.FakeStore(clock=lambda: CLOCK)
        self.addCleanup(self.store.close)

    def test_one_lookup_per_log_per_transaction(self):
        statements = []
        self.store._conn.set_trace_callback(statements.append)
        batch = [event(i, f"ses-{i % 2}") for i in range(64)]
        self.assertEqual(self.store.commit_ready(batch), tuple(i // 2 + 1 for i in range(64)))
        with self.store.transaction() as tx:
            self.assertEqual([tx.append(e) for e in batch], [i // 2 + 33 for i in range(64)])
        lookups = [s for s in statements if s.startswith("SELECT COALESCE(MAX(seq)")]
        self.assertEqual(len(lookups), 4)
        self.assertEqual(statements.count("COMMIT"), 2)
        self.assertEqual(sum(s.startswith("INSERT INTO event_log") for s in statements), 128)

    def test_caught_failure_rollback_and_intervening_writes(self):
        with self.store.transaction() as tx:
            self.assertEqual(tx.append(event(1)), 1)
            with self.assertRaises(UnicodeEncodeError):
                tx.append(event("\ud800"))
            self.assertEqual(tx.append(event(2)), 2)
            # Simulate a write outside the append helper on the same connection.
            self.store._conn.execute("INSERT INTO event_log(log_id,seq,event) VALUES ('ses-one',3,'{}')")
            self.assertEqual(tx.append(event(4)), 4)
        with self.assertRaisesRegex(ValueError, "abort"):
            with self.store.transaction() as tx:
                self.assertEqual(tx.append(event(5)), 5)
                raise ValueError("abort")
        self.assertEqual(self.store.commit_ready([event(5)]), (5,))

    def test_every_record_samples_the_clock_in_order(self):
        times = [0.0, 0.0005, 0.001, CLOCK, CLOCK, -0.25, 0.0]
        self.store._clock = iter(times).__next__
        self.store.commit_ready([event(i) for i in range(len(times))])
        self.assertEqual([row["time"] for row in self.store.events], [db._timestamp(t) for t in times])

    def test_failed_insert_leaves_reused_cursor_and_sequence_usable(self):
        with self.store.transaction() as tx:
            self.assertEqual(tx.append(event(1)), 1)
            cursor = tx._cursor
            self.assertIsNotNone(cursor)
            limit = self.store._conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4096)
            try:
                with self.assertRaises(sqlite3.DataError):
                    tx.append(event("x" * 8192))
            finally:
                self.store._conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, limit)
            self.assertEqual(tx.append(event(2)), 2)
            self.assertIs(tx._cursor, cursor)
        self.assertIsNone(tx._cursor)
        self.assertEqual([row["seq"] for row in self.store.events], [1, 2])

    def test_aborted_transaction_cannot_use_cached_sequence(self):
        with self.assertRaisesRegex(db.StoreError, "transaction_aborted"):
            with self.store.transaction() as tx:
                tx.append(event(1))
                self.store._conn.execute("ROLLBACK")
                with self.assertRaisesRegex(db.StoreError, "transaction_aborted"):
                    tx.append(event(2))
        self.assertEqual(self.store.events, [])

    def test_retaining_a_fetch_error_does_not_block_wal_checkpoint(self):
        self.store.commit_ready([event(1), event(2)])
        self.store._conn.execute("PRAGMA busy_timeout=1")
        try:
            self.store.read("SELECT CAST(X'ff' AS TEXT) FROM event_log")
        except sqlite3.OperationalError:
            # Check while the exception still holds the reader's frame.
            self.store.commit_ready([event(3)])
            self.assertEqual(self.store._query("PRAGMA wal_checkpoint(TRUNCATE)"), [(0, 0, 0)])
        else:
            self.fail("invalid UTF-8 decoded as text")

    def test_reused_cursor_sees_new_commits_and_survives_reentrant_sql(self):
        read = self.store.read
        self.assertEqual(read(RANGE, ("ses-one", 1, 48)), [])
        slot = self.store._readers.slot
        cursor = slot.cursor
        self.store.commit_ready([event(n) for n in range(64)])
        self.assertEqual(len(read(RANGE, ("ses-one", 1, 48))), 48)
        self.assertIsNotNone(cursor)
        self.assertIs(slot.cursor, cursor)
        slot.conn.create_function("nested", 0, lambda: read("SELECT count(*) FROM event_log")[0][0])
        self.assertEqual(read("SELECT nested(), seq FROM event_log ORDER BY position LIMIT 2"), [(64, 1), (64, 2)])
        self.assertFalse(slot.busy)
        with self.assertRaises(sqlite3.DatabaseError):
            read("SELECT * FROM receipts")
        self.assertIsNone(slot.cursor)
        self.assertEqual(read("SELECT ?", (42,)), [(42,)])
        self.store.close()
        self.assertIsNone(slot.cursor)


if __name__ == "__main__":
    unittest.main()
