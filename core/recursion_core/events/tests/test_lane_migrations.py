"""A lane's tables are brought to a later version in place: all of it or none of it, and nothing of another lane.

The approval queue's first version is the text every installed store was declared with, held here as a literal. Its
files are made on disk, closed and opened again, by the real store where it runs (POSIX) and elsewhere by the same
code over the same file without the file lock, so no test is skipped on any platform.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock

from recursion_core.approvals import model, store as rows
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.events import db as events_db
from recursion_core.events.db import CommitUnknown, EventStore, FakeStore, StoreError
from recursion_core.plugin_security import ApprovalGate

V1_SHA = "35f5d2b6b5d92ec519836877313aeb7b5cb76d86d0eb1ce35be5a216a765fa30"
V1 = ("CREATE TABLE approvals_records (approval_id TEXT PRIMARY KEY, state TEXT NOT NULL, "
      "expires_ms INTEGER NOT NULL, log_id TEXT NOT NULL, source TEXT NOT NULL, shown INTEGER NOT NULL, "
      "record TEXT NOT NULL); "
      "CREATE TABLE approvals_bindings (approval_id TEXT PRIMARY KEY, binding TEXT NOT NULL)")
INDEXES = ["approvals_records_" + name for name in
           ("engine_open_idx", "log_idx", "log_state_idx", "pending_idx", "vetoed_idx")]
NOW = 1_767_225_660  # 2026-01-01T00:01:00Z: after every request below, before every deadline but one
EFFECT = {"kind": "engine_tool", "engine": "claude", "session_id": None, "run_id": "r1", "tool": "Bash",
          "cwd": "/w", "input": {"a": 1}}
VETOED, DENIED = "a" + "1" * 63, "b" + "2" * 63

QUEUE_1 = ("CREATE TABLE queue_items (id INTEGER PRIMARY KEY, state TEXT NOT NULL); "
           "CREATE INDEX queue_state_idx ON queue_items(state)")
TO_2 = "ALTER TABLE queue_items ADD COLUMN owner TEXT; CREATE INDEX queue_owner_idx ON queue_items(owner)"
TO_3 = ("DROP INDEX queue_state_idx; CREATE TABLE queue_notes (id TEXT PRIMARY KEY, note TEXT); "
        "CREATE INDEX queue_notes_idx ON queue_notes(note); -- the notes of an item\n")
QUEUE_2, QUEUE_3 = QUEUE_1 + "; " + TO_2, QUEUE_1 + "; " + TO_2 + "; " + TO_3
STEPS = ((1, QUEUE_1, 2, TO_2), (2, QUEUE_2, 3, TO_3))
OTHER = "CREATE TABLE other_work (id TEXT); CREATE INDEX other_idx ON other_work(id)"


class OnDisk(FakeStore):
    """The store's code over a file that stays, with no file lock."""

    def __init__(self, path) -> None:
        self._setup(str(path), None)
        self._log, self.fail_commit = None, False
        self._open()


def opened(path):
    return OnDisk(path) if events_db.fcntl is None else EventStore(path)


class Interrupted:
    """The store's connection; ``act`` is called once, before or after the first statement that holds ``text``."""

    def __init__(self, real, text: str, act, *, after: bool = False) -> None:
        self._real, self._text, self._act, self._after = real, text, act, after

    def __getattr__(self, name):
        return getattr(self._real, name)

    def execute(self, sql, *args):
        if self._act is None or self._text not in sql:
            return self._real.execute(sql, *args)
        act, self._act = self._act, None
        if self._after:
            self._real.execute(sql, *args).fetchall()
        act()                                    # after the statement it never returns
        return self._real.execute(sql, *args)


def die_in_a_migration(path: str, *, use_on_disk: bool | None = None) -> None:
    """In a child: the process ends with every index made and the lane's row not yet written.

    ``use_on_disk`` is the parent's choice of store, which a simulated platform does not hand down to a child; the
    store's class is written to stdout.
    """
    setUpModule()
    store = opened(path) if use_on_disk is None else OnDisk(path) if use_on_disk else EventStore(path)
    print(type(store).__name__, end="", flush=True)
    store._conn = Interrupted(store._conn, "UPDATE lane_tables", lambda: os._exit(23))
    rows.register(store)


def raw(path):
    conn = sqlite3.connect(path, isolation_level=None)
    conn.text_factory = bytes
    return contextlib.closing(conn)


def schema(path) -> tuple:
    """Every object of the file by its exact text, in the order they were made, and the lanes' rows."""
    with raw(path) as conn:
        return (conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY rowid").fetchall(),
                conn.execute("SELECT * FROM lane_tables ORDER BY lane").fetchall())


def held(path) -> dict:
    """Every row of the approval tables, the log and the receipts, as stored bytes with their storage classes."""
    with raw(path) as conn:
        return {table: conn.execute(f"SELECT rowid, {kinds}, * FROM {table} ORDER BY rowid").fetchall()
                for table, kinds in (("approvals_records", "typeof(expires_ms), typeof(record)"),
                                     ("approvals_bindings", "typeof(binding)"), ("event_log", "typeof(event)"),
                                     ("receipts", "typeof(answer)"))}


def record(approval_id: str, state: str = "pending", minute: int = 5) -> dict:
    made = model.new_request(approval_id=approval_id, source="engine_tool", effect=dict(EFFECT), session_id=None,
                             run_id="r1", turn_id=None, requested_at="2026-01-01T00:00:00.000Z",
                             expires_at="2026-01-01T00:%02d:00.000Z" % minute)
    return dict(made, state=state)


def seed(path) -> None:
    """A store of version 1 as an installed one is: requests in every state, two damaged, and its other tables."""
    with contextlib.closing(opened(path)) as store:
        store.register_tables("approvals", 1, V1)
        with store.transaction() as tx:
            for number, (state, minute) in enumerate((("pending", 5), ("approved", 6), ("pending", 1),
                                                      ("denied", 5), ("expired", 5), ("consumed", 5))):
                made = record("apr-%d" % number, minute=minute)
                rows.insert(tx, made, {"approval_id": made["approval_id"], "run_id": "r1", "engine": "claude",
                                       "engine_request_id": "req-%d" % number, "bound_at": made["requested_at"]})
                tx.execute("UPDATE approvals_records SET state = ?, record = ? WHERE approval_id = ?",
                           (state, json.dumps(dict(made, state=state)), made["approval_id"]))
            insert = "INSERT INTO approvals_records VALUES (?, ?, ?, 'run:r1', ?, 0, {})"
            for key, state, digest in (("apr-v", "vetoed", "\\u0061" + VETOED[1:]), ("apr-w", "denied", DENIED)):
                tx.execute(insert.format("?"), (key, state, NOW * 1000, "plugin_effect",
                                                '{"path":"dir\\\\sub","digest":"%s"}' % digest))
            tx.execute(insert.format("?"), ("bad-deadline", "pending", "soon", "engine_tool", "{}"))
            tx.execute(insert.format("?"), ("bad-blob", "approved", NOW * 1000, "engine_tool", b"\xff\x00{"))
            tx.execute(insert.format("CAST(? AS TEXT)"), ("bad-text", "consumed", 1, "engine_tool", b'{"a":"\xff'))
            tx.receipt_put("t1", "approval.answer", "0" * 32, "c" * 64, {"code": "ok"})


class Case(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(prefix="lane-migrations-")
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        self.path = self.folder / "events.sqlite3"

    def open(self, path=None):
        store = opened(path or self.path)
        self.addCleanup(store.close)
        return store

    def refused(self, call) -> str:
        with self.assertRaises(StoreError) as caught:
            call()
        return caught.exception.code

    def traced(self, store, call) -> list:
        seen: list = []
        store._conn.set_trace_callback(seen.append)
        try:
            call()
        finally:
            store._conn.set_trace_callback(None)
        return seen


class ApprovalUpgradeTests(Case):
    def setUp(self) -> None:
        super().setUp()
        seed(self.path)
        self.before = held(self.path)

    def fresh(self) -> tuple:
        path = self.folder / "fresh.sqlite3"
        with contextlib.closing(opened(path)) as store:
            rows.register(store)
        return schema(path)

    def check_upgraded(self, store) -> None:
        self.assertEqual(schema(self.path), self.fresh())
        with raw(self.path) as conn:
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(), [(b"ok",)])
            self.assertEqual(conn.execute("SELECT version, ddl_sha256, tables FROM lane_tables").fetchall(), [
                (2, hashlib.sha256(rows.DDL.encode()).hexdigest().encode(),
                 b'["approvals_bindings", "approvals_records"]')])
            made = conn.execute("SELECT name FROM sqlite_master WHERE type = 'index' AND sql NOTNULL ORDER BY name")
            self.assertEqual([name.decode() for (name,) in made.fetchall()], INDEXES)
        for index, call in (("pending_idx", rows.pending), ("pending_idx", lambda tx: rows.due(tx, NOW * 1000)),
                            ("pending_idx", rows.next_deadline), ("pending_idx", rows.unshown),
                            ("engine_open_idx", rows.unresolved_engine),
                            ("vetoed_idx", lambda tx: rows.vetoed(tx, VETOED)),
                            ("log_idx", lambda tx: rows.list_summaries(tx, session_id="run:r1")),
                            ("log_state_idx", lambda tx: rows.list_summaries(tx, session_id="run:r1", state="denied"))):
            with store.transaction() as tx:
                spy = mock.Mock(**{"execute.return_value": []})
                call(spy)
                (sql, *params), = (asked.args for asked in spy.execute.call_args_list)
                plan = " | ".join(row[3] for row in tx.execute("EXPLAIN QUERY PLAN " + sql, *params))
            self.assertIn("INDEX approvals_records_%s" % index, plan)
            self.assertNotIn("TEMP B-TREE", plan)

    def test_the_first_version_is_the_text_every_installed_store_keeps(self) -> None:
        self.assertEqual(hashlib.sha256(V1.encode()).hexdigest(), V1_SHA)
        self.assertEqual(rows._V1_DDL, V1)
        self.assertEqual([(step[0], step[2]) for step in rows.MIGRATIONS], [(1, 2)])
        self.assertEqual(schema(self.path)[1], [(b"approvals", 1, V1_SHA.encode(),
                                                 b'["approvals_bindings", "approvals_records"]')])

    def test_the_queue_starts_on_a_store_of_the_first_version_with_every_row_kept(self) -> None:
        logging.disable(logging.CRITICAL)        # the damaged rows are reported, as they should be
        self.addCleanup(logging.disable, logging.NOTSET)
        store, queue, seen = self.open(), ApprovalQueue(clock=lambda: NOW), []
        real = ApprovalQueue.recover

        def recover(this):
            seen.append(held(self.path))         # as the upgrade left it, before recovery ends what it must
            return real(this)

        self.addCleanup(queue.stop)
        with mock.patch.object(ApprovalQueue, "recover", recover):
            self.assertEqual(queue.start(SimpleNamespace(store=store))["code"], "started")
        self.assertTrue(queue.ready)
        queue.stop()
        self.assertEqual(seen, [self.before])
        self.check_upgraded(store)
        after = held(self.path)
        self.assertEqual([row[3] for row in after["approvals_records"]],
                         [row[3] for row in self.before["approvals_records"]])
        self.assertEqual(after["event_log"][:len(self.before["event_log"])], self.before["event_log"])
        self.assertEqual(after["receipts"], self.before["receipts"])

    def test_a_plugin_gate_opens_a_store_of_the_first_version_with_every_row_kept(self) -> None:
        store = self.open()
        ApprovalGate(lambda *drawn: None, lambda credential: None, lambda: NOW, store=store)
        self.assertEqual(held(self.path), self.before)
        self.check_upgraded(store)
        with store.transaction() as tx:
            self.assertEqual([rows.vetoed(tx, digest) for digest in (VETOED, DENIED, "c" * 64)], [True, True, False])
            self.assertEqual(rows.load(tx, "apr-0")["state"], "pending")
            self.assertEqual(rows.binding_of(tx, "apr-0")["engine_request_id"], "req-0")
            self.assertEqual(set(rows.due(tx, NOW * 1000)), {"apr-2", "bad-deadline"})

    def test_an_upgraded_store_declares_again_with_no_write(self) -> None:
        with contextlib.closing(opened(self.path)) as store:
            rows.register(store)
        once = schema(self.path)
        for _ in range(3):
            with contextlib.closing(opened(self.path)) as store:
                cookie, changes = store._query("PRAGMA schema_version"), store._conn.total_changes
                seen = self.traced(store, lambda: rows.register(store))
                self.assertEqual([sql.split()[0] for sql in seen], ["SELECT"])
                self.assertEqual((store._query("PRAGMA schema_version"), store._conn.total_changes), (cookie, changes))
        self.assertEqual((schema(self.path), held(self.path)), (once, self.before))

    def test_an_interrupted_upgrade_leaves_the_first_version_and_the_next_try_makes_it(self) -> None:
        first = schema(self.path)
        points = [("BEGIN IMMEDIATE", True), ("FROM sqlite_master WHERE", False), ("pending_idx", False),
                  ("pending_idx", True), ("log_state_idx", True), ("log_idx", True), ("UPDATE lane_tables", False),
                  ("UPDATE lane_tables", True)]
        store = self.open()
        real = store._conn
        for text, after in points:
            for exc in (KeyboardInterrupt(), SystemExit(1), sqlite3.OperationalError("injected")):
                with self.subTest(text, after=after, exc=type(exc).__name__):
                    store._conn = Interrupted(real, text, mock.Mock(side_effect=exc), after=after)
                    with self.assertRaises(type(exc)) as caught:
                        rows.register(store)
                    self.assertIs(caught.exception, exc)
                    store._conn = real
                    self.assertFalse(real.in_transaction)
                    self.assertIsNone(store._failed)
                    self.assertFalse(events_db.in_transaction())
                    self.assertEqual((schema(self.path), held(self.path)), (first, self.before))
        rows.register(store)
        self.assertEqual(held(self.path), self.before)
        self.check_upgraded(store)

    def test_a_commit_that_does_not_return_fails_the_store_and_the_next_open_upgrades(self) -> None:
        store = self.open()
        store._conn = Interrupted(store._conn, "COMMIT", mock.Mock(side_effect=sqlite3.OperationalError("full")))
        with self.assertRaises(CommitUnknown), self.assertLogs(events_db.__name__, "ERROR"):
            rows.register(store)
        self.assertEqual(self.refused(lambda: rows.register(store)), "store_failed")
        store.close()
        again = self.open()
        rows.register(again)
        self.assertEqual(held(self.path), self.before)
        self.check_upgraded(again)

    def test_a_process_that_dies_in_the_upgrade_leaves_the_first_version(self) -> None:
        first, core = schema(self.path), str(pathlib.Path(events_db.__file__).parents[2])
        flag, kind = ("1", b"OnDisk") if events_db.fcntl is None else ("0", b"EventStore")
        done = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-c", "import sys; from recursion_core.events.tests import "
             "test_lane_migrations as t; t.die_in_a_migration(sys.argv[1], use_on_disk=sys.argv[2] == '1')",
             str(self.path), flag],
            env={**os.environ, "PYTHONPATH": core}, capture_output=True, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (23, b""))
        self.assertEqual(done.stdout, kind)      # where the real store runs, the child's was the real one
        self.assertEqual((schema(self.path), held(self.path)), (first, self.before))
        store = self.open()
        rows.register(store)
        self.assertEqual(held(self.path), self.before)
        self.check_upgraded(store)

    def test_what_another_writer_did_before_the_transaction_is_seen_in_it(self) -> None:
        def upgrade():                           # on a thread of its own: this one holds the store
            with contextlib.closing(OnDisk(self.path)) as other, ThreadPoolExecutor(1) as pool:
                pool.submit(rows.register, other).result(30)

        def tamper():
            with raw(self.path) as conn:
                conn.execute("UPDATE lane_tables SET ddl_sha256 = ?", ("f" * 64,))

        store = self.open()
        real = store._conn
        store._conn = Interrupted(real, "BEGIN IMMEDIATE", tamper)
        self.assertEqual(self.refused(lambda: rows.register(store)), "declaration_changed")
        self.assertFalse(real.in_transaction)
        with raw(self.path) as conn:
            conn.execute("UPDATE lane_tables SET ddl_sha256 = ?", (V1_SHA,))
        store._conn = Interrupted(real, "BEGIN IMMEDIATE", upgrade)
        rows.register(store)
        self.assertFalse(real.in_transaction)
        self.assertEqual(held(self.path), self.before)
        self.check_upgraded(store)

    def test_a_text_that_drifted_or_a_newer_store_is_refused_before_any_write(self) -> None:
        for version, sha in ((1, "f" * 64), (1, V1_SHA.upper()), (2, V1_SHA), (3, V1_SHA)):
            with self.subTest(version=version, sha=sha[:4]):
                with raw(self.path) as conn:
                    conn.execute("UPDATE lane_tables SET version = ?, ddl_sha256 = ?", (version, sha))
                kept, store = schema(self.path), self.open()
                seen = self.traced(store, lambda: self.assertEqual(
                    self.refused(lambda: rows.register(store)), "declaration_changed"))
                self.assertEqual([sql.split()[0] for sql in seen], ["SELECT"])
                self.assertIsNone(store._failed)
                store.close()
                self.assertEqual((schema(self.path), held(self.path)), (kept, self.before))

    def test_a_store_that_takes_no_migrations_is_given_the_declaration_alone(self) -> None:
        class Legacy:
            def register_tables(self, lane, version, ddl) -> None:
                self.got = (lane, version, ddl)

        for declare in (rows.register, ApprovalQueue().attach,
                        lambda store: ApprovalGate(lambda *drawn: None, lambda _: None, lambda: NOW, store=store)):
            legacy = Legacy()
            declare(legacy)
            self.assertEqual(legacy.got, ("approvals", 2, rows.DDL))
        modern = mock.Mock(SUPPORTS_LANE_MIGRATIONS=True)
        rows.register(modern)
        modern.register_tables.assert_called_once_with("approvals", 2, rows.DDL, migrations=rows.MIGRATIONS)


class LaneCase(Case):
    """A store that holds the queue's first version with two rows, and another lane's table with one."""

    def setUp(self) -> None:
        super().setUp()
        with contextlib.closing(opened(self.path)) as store:
            store.register_tables("other", 1, OTHER)
            store.register_tables("queue", 1, QUEUE_1)
            with store.transaction() as tx:
                tx.execute("INSERT INTO other_work VALUES ('theirs')")
                tx.execute("INSERT INTO queue_items VALUES (1, 'open'), (2, 'done')")
        self.first = schema(self.path)

    def rows_of(self, *tables) -> list:
        with raw(self.path) as conn:
            return [conn.execute("SELECT * FROM " + table).fetchall() for table in tables]

    def untouched(self, store) -> None:
        self.assertIsNone(store._failed)
        self.assertFalse(store._conn.in_transaction)
        self.assertEqual(schema(self.path), self.first)
        self.assertEqual(self.rows_of("queue_items", "other_work", "receipts"),
                         [[(1, b"open"), (2, b"done")], [(b"theirs",)], []])


class StepTests(LaneCase):
    def test_two_steps_are_one_change(self) -> None:
        store = self.open()
        broken = (STEPS[0], (2, QUEUE_2, 3, TO_3 + "; CREATE INDEX queue_bad_idx ON queue_items(absent)"))
        with self.assertRaisesRegex(sqlite3.OperationalError, "no such column"):
            store.register_tables("queue", 3, QUEUE_3, migrations=broken)
        self.untouched(store)                    # the first step, which was sound, is undone with the second
        seen = self.traced(store, lambda: store.register_tables("queue", 3, QUEUE_3, migrations=STEPS))
        self.assertEqual([sql for sql in seen if sql.split()[0] in ("BEGIN", "COMMIT")], ["BEGIN IMMEDIATE", "COMMIT"])
        self.assertEqual(self.rows_of("queue_items", "queue_notes", "other_work"),
                         [[(1, b"open", None), (2, b"done", None)], [], [(b"theirs",)]])
        with raw(self.path) as conn:
            self.assertIn((b"queue", 3, hashlib.sha256(QUEUE_3.encode()).hexdigest().encode(),
                           b'["queue_items", "queue_notes"]'), conn.execute("SELECT * FROM lane_tables").fetchall())
            names = {name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE name LIKE 'queue%'")}
        self.assertEqual(names, {b"queue_items", b"queue_notes", b"queue_owner_idx", b"queue_notes_idx"})
        with store.transaction() as tx:          # the new table is the lane's own, at once
            tx.execute("INSERT INTO queue_notes VALUES ('n', 'x')")
            tx.execute("UPDATE queue_items SET owner = 'me' WHERE id = 1")
        self.assertEqual((store._commits, store._rollbacks), (1, 0))

    def test_a_downgrade_a_missing_step_and_a_change_without_one_are_refused(self) -> None:
        store = self.open()
        for version, ddl, steps in ((1, QUEUE_1 + " ", STEPS[:0]), (2, QUEUE_2, ()), (3, QUEUE_3, STEPS[:1]),
                                    (3, QUEUE_3, STEPS[1:]), (2, QUEUE_2, ((1, QUEUE_1 + " ", 2, TO_2),))):
            with self.subTest(version=version, steps=len(steps)):
                self.assertEqual(self.refused(lambda: store.register_tables("queue", version, ddl, migrations=steps)),
                                 "declaration_changed")
                self.untouched(store)
        store.register_tables("queue", 2, QUEUE_2, migrations=STEPS[:1])
        store.close()
        store = self.open()
        self.first = schema(self.path)
        self.assertEqual(self.refused(lambda: store.register_tables("queue", 1, QUEUE_1)), "declaration_changed")
        self.assertEqual(schema(self.path), self.first)
        store.register_tables("queue", 3, QUEUE_3, migrations=STEPS)     # from between the steps: the last alone
        self.assertEqual(self.rows_of("queue_notes"), [[]])

    def test_a_step_reaches_nothing_but_its_own_lanes_schema(self) -> None:
        refusals = {
            "declaration_statement_made_nothing": ("SELECT 1", "SELECT * FROM queue_items",
                                                   "CREATE INDEX IF NOT EXISTS queue_state_idx ON queue_items(state)"),
            "declaration_wrote_rows": ("CREATE TABLE queue_copy AS SELECT * FROM queue_items",),
            "table_not_named_for_lane:evil": ("CREATE TABLE evil (a)",),
            "table_not_named_for_lane:queue_": ("CREATE TABLE queue_ (a)",),
            "table_not_named_for_lane:sqlite_stat1": ("ANALYZE",),       # which would make that table
            None: ("CREATE INDEX queue_r ON receipts(tenant)", "CREATE INDEX queue_o ON other_work(id)",
                   "CREATE INDEX other_idx ON queue_items(id)", "ALTER TABLE other_work ADD COLUMN x TEXT",
                   "ALTER TABLE receipts ADD COLUMN x TEXT", "ALTER TABLE queue_items RENAME TO evil",
                   "ALTER TABLE queue_items RENAME TO queue_evil", "DROP TABLE queue_items", "DROP TABLE other_work",
                   "DROP INDEX other_idx", "DROP TRIGGER receipts_append_only_d", "PRAGMA user_version = 9",
                   "PRAGMA writable_schema = ON", "INSERT INTO receipts VALUES ('t', 'm', 'c', 'd', 'a')",
                   "INSERT INTO queue_items VALUES (3, 'x', 'y')", "UPDATE queue_items SET state = 'x'",
                   "DELETE FROM queue_items", "UPDATE lane_tables SET version = 9", "DELETE FROM sqlite_master",
                   "CREATE VIEW queue_v AS SELECT 1", "CREATE TEMP TABLE queue_t (a)", "ATTACH ':memory:' AS queue_x",
                   "CREATE TABLE queue_c AS SELECT * FROM other_work", "COMMIT", "SAVEPOINT s",
                   "CREATE TRIGGER queue_g AFTER INSERT ON queue_items BEGIN SELECT 1; END")}
        store = self.open()
        for code, statements in refusals.items():        # each after two statements that are sound
            for sql in statements:
                with self.subTest(sql):
                    with self.assertRaises(StoreError if code else sqlite3.DatabaseError) as caught:
                        store.register_tables("queue", 2, QUEUE_2, migrations=((1, QUEUE_1, 2, TO_2 + "; " + sql),))
                    if code:
                        self.assertEqual(caught.exception.code, code)
                    self.untouched(store)
        store.register_tables("queue", 2, QUEUE_2, migrations=STEPS[:1])

    def test_a_lanes_row_that_claims_another_lanes_table_moves_nothing(self) -> None:
        for claimed, code in ((["queue_items", "receipts"], "table_not_named_for_lane:receipts"),
                              (["queue_gone", "queue_items"], "declaration_changed")):
            with self.subTest(claimed), raw(self.path) as conn:
                conn.execute("UPDATE lane_tables SET tables = ? WHERE lane = 'queue'", (json.dumps(claimed),))
                self.first, store = schema(self.path), self.open()
                self.assertEqual(code, self.refused(
                    lambda: store.register_tables("queue", 2, QUEUE_2, migrations=STEPS[:1])))
                self.untouched(store)
                store.close()

    def test_malformed_migrations_are_refused_before_the_store_is_asked_for(self) -> None:
        store, sound = self.open(), (1, QUEUE_1, 2, TO_2)
        wrong = [None, [sound], {1: sound}, "steps", iter((sound,)), (list(sound),), (sound[:3],), ((*sound, 1),),
                 (None,), (sound, (1, QUEUE_1, 3, TO_3))]
        wrong += [((first, QUEUE_1, to, TO_2),) for first, to in ((0, 1), (-1, 2), (2, 2), (3, 2), (1, 4), (True, 2),
                                                                  (1, True), (1.0, 2), (1, 2.0), ("1", 2), (None, 2))]
        wrong += [((1, text, 2, TO_2),) for text in (None, b"x", "", " \n", 1)]
        wrong += [((1, QUEUE_1, 2, text),) for text in (None, b"x", "", " \n", "-- nothing", ";")]
        with store._lock:                        # held: a check made after it is taken would never return
            for migrations in wrong:
                with self.subTest(repr(migrations)[:60]), self.assertRaises(TypeError):
                    store.register_tables("queue", 3, QUEUE_3, migrations=migrations)
        self.untouched(store)

    def test_each_decision_of_a_steps_rules_on_its_own(self) -> None:
        taken = {"queue_items", "queue_state_idx", "receipts"}
        rules = events_db._storage._MigrationRules({"queue_items"}, taken, "queue_")
        self.assertEqual(type(rules).__module__, events_db.__name__)
        allowed = """CREATE_TABLE queue_new, CREATE_INDEX queue_i queue_items, CREATE_INDEX queue_j queue_new,
            DROP_INDEX queue_state_idx queue_items, ALTER_TABLE main queue_items, ALTER_TABLE main queue_new,
            REINDEX queue_i, INSERT sqlite_master, UPDATE sqlite_schema sql, DELETE sqlite_master, READ queue_items id,
            READ queue_new id, READ sqlite_master sql, SELECT, FUNCTION None count"""
        denied = """CREATE_TABLE receipts, CREATE_TABLE queue_items, CREATE_TABLE evil, CREATE_TABLE queue_,
            CREATE_INDEX queue_state_idx queue_items, CREATE_INDEX queue_k receipts, DROP_INDEX other_idx other_work,
            ALTER_TABLE temp queue_items, ALTER_TABLE main other_work, REINDEX queue_state_idx, INSERT queue_items,
            UPDATE queue_items id, DELETE queue_new, READ receipts answer, DROP_TABLE queue_items, CREATE_VIEW queue_v,
            CREATE_TRIGGER queue_t queue_items, CREATE_TEMP_TABLE queue_t, PRAGMA user_version 9, ATTACH x, DETACH x,
            TRANSACTION COMMIT, SAVEPOINT BEGIN s"""
        for answer, calls in ((sqlite3.SQLITE_OK, allowed), (sqlite3.SQLITE_DENY, denied)):
            for call in calls.split(","):
                with self.subTest(call.strip()):
                    action, first, second = (call.split() + [None, None])[:3]
                    self.assertEqual(rules(getattr(sqlite3, "SQLITE_" + action), first, second, "main", None), answer)
        self.assertEqual(rules.misnamed, ["evil", "queue_"])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402,F401

if __name__ == "__main__":
    unittest.main()
