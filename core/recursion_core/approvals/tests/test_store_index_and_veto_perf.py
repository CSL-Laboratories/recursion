"""The approval queue's queries go by an index, and a refused row is read in Python only for a ``\\uXXXX`` escape.

The plans are read for the SQL the store's own functions issue, on the event store that declared the tables. The
answers are held to those of the same rows in the same tables with no index, so an index changes no result. What a
veto must still find (an escaped digest or member name, whole or damaged) is held beside what it no longer reads.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.approvals import model, store
from recursion_core.events.db import EventStore, FakeStore

DIGEST, OTHER = "a" + "1" * 63, "0" * 64
EFFECT = {"kind": "engine_tool", "engine": "claude", "session_id": None, "run_id": "r1", "tool": "Bash",
          "cwd": "/w", "input": {"a": 1}}
BASE = 1_767_225_900_000  # 2026-01-01T00:05:00Z
NAMES = {"approvals_records_" + name for name in
         ("pending_idx", "vetoed_idx", "engine_open_idx", "log_state_idx", "log_idx")}
V1_SHA = "35f5d2b6b5d92ec519836877313aeb7b5cb76d86d0eb1ce35be5a216a765fa30"  # what every version 1 store keeps
STATES = ("pending", "approved", "denied", "vetoed", "expired", "consumed", "unreadable")
INSERT = "INSERT INTO approvals_records VALUES (?, ?, ?, ?, ?, ?, ?)"


def record_text(approval_id: str, minute: int, run: str) -> str:
    held = model.new_request(approval_id=approval_id, source="engine_tool", effect=dict(EFFECT, run_id=run),
                             session_id=None, run_id=run, turn_id=None, requested_at="2026-01-01T00:00:00.000Z",
                             expires_at="2026-01-01T00:%02d:00.000Z" % minute)
    return json.dumps(held, separators=(",", ":"))


def many_rows() -> list:
    """Every state from both sources in three logs, deadlines that tie, damaged deadlines and damaged records."""
    rows = []
    for number in range(210):
        key, state, minute = "apr-%03d" % (number * 83 % 210), STATES[number % 7], 5 + number % 4
        run = "r%d" % (number % 3)
        text = record_text(key, minute, run)
        ends = {20: "soon", 21: 1.5, 22: b"\x01"}.get(number // 7, BASE + (minute - 5) * 60_000)
        rows.append((key, state, ends, "run:" + run, ("engine_tool", "plugin_effect")[number // 7 % 2],
                     number // 14 % 2, text[:-1] if number % 11 == 0 else text))
    return rows


class Plain:
    """A transaction's ``execute`` over the same tables with no index declared."""

    def __init__(self, case: unittest.TestCase) -> None:
        self.db = sqlite3.connect(":memory:")
        case.addCleanup(self.db.close)
        for statement in store.DDL.split(";"):
            if "CREATE TABLE" in statement:
                self.db.execute(statement)

    def execute(self, sql, params=()) -> list: return self.db.execute(sql, params).fetchall()


class Spy:
    """Passes a transaction's statements on and keeps them."""

    def __init__(self, tx) -> None:
        self.tx, self.seen = tx, []

    def execute(self, sql, params=()) -> list:
        self.seen.append((sql, params))
        return self.tx.execute(sql, params)


class StoreCase(unittest.TestCase):
    def setUp(self) -> None:
        self.store = FakeStore()
        self.addCleanup(self.store.close)
        store.register(self.store)

    def fill(self, rows) -> None:
        with self.store.transaction() as tx:
            tx.execute("DELETE FROM approvals_records")
            for row in rows:
                tx.execute(INSERT, row)


class IndexTests(StoreCase):
    def plan(self, call) -> str:
        with self.store.transaction() as tx:
            spy = Spy(tx)
            call(spy)
            (sql, params), = spy.seen
            return " | ".join(row[3] for row in tx.execute("EXPLAIN QUERY PLAN " + sql, params))

    def test_the_declaration_is_accepted_and_makes_the_five_indexes(self) -> None:
        self.assertIs(FakeStore.register_tables, EventStore.register_tables)  # the event store's own rules
        self.assertEqual((store.LANE, store.VERSION), ("approvals", 2))
        self.assertEqual(hashlib.sha256(store._V1_DDL.encode("utf-8")).hexdigest(), V1_SHA)
        self.assertEqual(store.MIGRATIONS, ((1, store._V1_DDL, 2, store._V2_INDEXES),))
        self.assertEqual(store.DDL, store._V1_DDL + "; " + store._V2_INDEXES)
        self.assertNotIn("IF NOT EXISTS", store.DDL.upper())
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(store.DDL)
        made = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'index' AND sql NOTNULL")}
        self.assertEqual(made, NAMES)

    def test_the_pending_queries_are_answered_from_the_index_in_its_order(self) -> None:
        for name, call in (("pending", store.pending), ("due", lambda tx: store.due(tx, BASE)),
                           ("next_deadline", store.next_deadline), ("unshown", store.unshown)):
            with self.subTest(name):
                plan = self.plan(call)
                self.assertIn("USING COVERING INDEX approvals_records_pending_idx", plan)
                self.assertNotIn("TEMP B-TREE", plan)

    def test_the_veto_and_engine_queries_read_only_their_own_rows(self) -> None:
        self.assertIn("SEARCH approvals_records USING INDEX approvals_records_vetoed_idx (source=? AND state=?)",
                      self.plan(lambda tx: store.vetoed(tx, DIGEST)))
        plan = self.plan(store.unresolved_engine)
        self.assertIn("USING COVERING INDEX approvals_records_engine_open_idx", plan)
        self.assertNotIn("TEMP B-TREE", plan)

    def test_a_list_of_one_session_and_state_goes_by_both(self) -> None:
        for after in (None, "apr-050"):
            with self.subTest(after=after):
                asked = {"session_id": "run:r1", "state": "consumed", "after": after}
                plan = self.plan(lambda tx: store.list_summaries(tx, **asked))
                self.assertIn("USING INDEX approvals_records_log_state_idx (log_id=? AND state=?", plan)
                self.assertNotIn("TEMP B-TREE", plan)

    def test_a_list_of_one_session_in_any_state_is_read_in_its_order(self) -> None:
        for after, terms in ((None, "(log_id=?)"), ("apr-050", "(log_id=? AND approval_id>?)")):
            with self.subTest(after=after):
                plan = self.plan(lambda tx: store.list_summaries(tx, session_id="run:r1", after=after))
                self.assertIn("USING INDEX approvals_records_log_idx " + terms, plan)
                self.assertNotIn("TEMP B-TREE", plan)

    def test_every_answer_is_the_one_the_tables_give_without_an_index(self) -> None:
        rows, plain = many_rows(), Plain(self)
        plain.db.executemany(INSERT, rows)
        self.fill(rows)

        def answers(tx) -> list:
            out = [store.pending(tx), store.next_deadline(tx), store.unshown(tx), store.unresolved_engine(tx)]
            out += [store.due(tx, now) for now in (0, BASE - 1, BASE, BASE + 60_000, BASE + 10**9)]
            for session in (None, "run:r0", "run:r1", "run:none"):
                for state in (None, *STATES):
                    after = None
                    for _ in range(40):
                        page, after = store.list_summaries(tx, session_id=session, state=state, limit=9, after=after)
                        out.append((session, state, page, after))
                        if after is None:
                            break
                    self.assertIsNone(after)
            return out

        with mock.patch.object(store.log, "error") as unreadable, self.store.transaction() as tx:
            got = answers(tx)
            skipped = unreadable.call_count
            self.assertEqual(got, answers(plain))
        self.assertGreater(skipped, 0)  # rows that cannot be read were met, and left out
        self.assertEqual(unreadable.call_count, 2 * skipped)
        pending = [row for row in rows if row[1] == "pending"]
        self.assertEqual(set(got[4]), {row[0] for row in pending if type(row[2]) is not int})  # due at 0: damaged ones
        self.assertEqual((len(got[4]), len(got[0])), (3, len(pending)))

    def test_readers_on_many_threads_see_the_same_rows(self) -> None:
        self.fill(many_rows())
        calls = (store.pending, store.next_deadline, store.unshown, store.unresolved_engine,
                 lambda tx: store.due(tx, BASE), lambda tx: store.vetoed(tx, DIGEST))
        with self.store.transaction() as tx:
            expected = [call(tx) for call in calls]
        gate, wrong, reader = threading.Barrier(8), [], SimpleNamespace(execute=self.store.read)

        def work() -> None:
            try:
                gate.wait(10)
                for _ in range(25):
                    if [call(reader) for call in calls] != expected:
                        wrong.append("another answer")
            except BaseException as exc:  # a thread's failure is the test's
                wrong.append(repr(exc))

        threads = [threading.Thread(target=work, daemon=True) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual((wrong, [thread for thread in threads if thread.is_alive()]), ([], []))


    def test_readers_beside_a_writer_see_only_whole_commits(self) -> None:
        """Each commit moves every row of a batch through one state after another, in two logs at once: whatever
        index a reader goes by, it sees a batch whole in one state, and each log as long as the other."""
        batch, rounds, text = 12, 60, record_text("apr-000", 5, "r1")
        keys = ["apr-%03d" % number for number in range(batch)]
        self.fill([(key, "pending", BASE, "run:r%d" % (number % 2), "engine_tool", 0, text)
                   for number, key in enumerate(keys)])
        gate, done, wrong, reads = threading.Barrier(7), threading.Event(), [], [0] * 6
        reader = SimpleNamespace(execute=self.store.read)
        listed = ("SELECT approval_id FROM approvals_records WHERE log_id = ? AND state != 'unreadable' "
                  "ORDER BY approval_id")

        def write() -> None:
            try:
                gate.wait(10)
                for number in range(rounds):
                    with self.store.transaction() as tx:
                        for key in keys:
                            tx.execute("UPDATE approvals_records SET state = ?, shown = ? WHERE approval_id = ?",
                                       (("consumed", "pending", "approved")[number % 3], number % 2, key))
            except BaseException as exc:  # a thread's failure is the test's
                wrong.append(repr(exc))
            finally:
                done.set()

        def read(slot: int) -> None:
            try:
                gate.wait(10)
                last = False
                while not last:
                    last = done.is_set()  # one whole pass after the writer's last commit
                    for got in (store.pending(reader), store.unshown(reader), store.unresolved_engine(reader)):
                        if got not in ([], keys):
                            wrong.append(got)
                    for log in (0, 1):
                        if [key for (key,) in reader.execute(listed, ("run:r%d" % log,))] != keys[log::2]:
                            wrong.append(log)
                    if store.next_deadline(reader) not in (None, BASE):
                        wrong.append("deadline")
                    reads[slot] += 1
            except BaseException as exc:
                wrong.append(repr(exc))

        threads = [threading.Thread(target=write, daemon=True)]
        threads += [threading.Thread(target=read, args=(slot,), daemon=True) for slot in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual((wrong, [thread for thread in threads if thread.is_alive()]), ([], []))
        self.assertGreater(min(reads), 0)
        with self.store.transaction() as tx:  # the last round left every row approved
            self.assertEqual((store.pending(tx), store.unresolved_engine(tx)), ([], keys))
            self.assertEqual(tx.execute("SELECT count(*) FROM approvals_records"), [(batch,)])


class VetoReadTests(StoreCase):
    def refused(self, *texts) -> None:
        self.fill([("apr-%d" % number, ("vetoed", "denied")[number % 2], BASE, "run:r1", "plugin_effect", 0, text)
                   for number, text in enumerate(texts)])

    def asked(self, digest: str) -> tuple:
        with mock.patch.object(store, "_unescaped", wraps=store._unescaped) as read, self.store.transaction() as tx:
            return store.vetoed(tx, digest), read.call_count

    def test_a_backslash_that_writes_no_character_by_number_is_not_read_in_python(self) -> None:
        self.refused(*(json.dumps({"digest": "%064x" % number, "path": "dir\\sub\\file\n", "say": '"%d"\t' % number})
                       for number in range(1, 51)))
        self.assertEqual(self.asked(DIGEST), (False, 0))
        self.assertEqual(self.asked("%064x" % 50), (True, 0))

    def test_an_escaped_digest_or_name_is_still_a_veto_whole_or_damaged(self) -> None:
        noise = '"path":"dir\\\\sub\\n",'
        every = "".join("\\u%04X" % ord(char) for char in DIGEST)
        for name, text in (("one character", '{%s"digest":"\\u0061%s"}' % (noise, DIGEST[1:])),
                           ("every character", '{%s"digest":"%s"}' % (noise, every)),
                           ("the name", '{%s"\\u0064igest":"%s"}' % (noise, DIGEST)),
                           ("the name and the digest", '{"\\u0064igest":"\\u0061%s"}' % DIGEST[1:])):
            self.assertEqual(json.loads(text)["digest"], DIGEST)
            for damage, kept in (("whole", text), ("cut short", text[:-1]), ("cut in front", text[1:])):
                with self.subTest(name, damage=damage):
                    self.refused(json.dumps({"digest": OTHER}), kept)
                    self.assertIs(self.asked(DIGEST)[0], True)
                    self.assertIs(self.asked("b" * 64)[0], False)

    def test_an_escape_in_the_refusal_of_another_effect_is_read_and_vetoes_nothing(self) -> None:
        self.refused('{"digest":"%s","say":"\\u00e9"}' % OTHER, '{"digest":"%s","say":"\\u00e9' % OTHER)
        self.assertEqual(self.asked(DIGEST), (False, 2))

    def test_the_module_stays_within_its_lines(self) -> None:
        self.assertLessEqual(len(Path(store.__file__).read_text(encoding="utf-8").splitlines()), 445)


if __name__ == "__main__":
    unittest.main()
