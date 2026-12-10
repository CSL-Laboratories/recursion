"""D46: ``EventStore.register_indexes``, the one narrow way a lane adds an index to a table it declared.

Run by itself: python3 core/recursion_core/events/tests/test_register_indexes.py
"""

from __future__ import annotations

import hashlib
import json
import unittest
from unittest import mock

from recursion_core.events import db as D

DDL = 'CREATE TABLE queue_items (item_id TEXT PRIMARY KEY, state TEXT NOT NULL, due INTEGER NOT NULL, body TEXT NOT NULL)'
OTHER = 'CREATE TABLE other_items (item_id TEXT PRIMARY KEY, state TEXT NOT NULL)'
DUE = ('queue__ix_due', "CREATE INDEX queue__ix_due ON queue_items (due, item_id) WHERE state = 'open'")
KIND_EXPR = "CASE WHEN json_valid(body) THEN json_extract(body, '$.kind') END"
KIND = ('queue__ix_kind', "CREATE INDEX queue__ix_kind ON queue_items (" + KIND_EXPR + ") "
        "WHERE state IN ('done', 'gone')")
BY_KIND = "SELECT item_id FROM queue_items WHERE state IN ('done', 'gone') AND " + KIND_EXPR + " = ?"
NEXT_DUE = "SELECT MIN(due) FROM queue_items WHERE state = 'open'"


def _store(test: unittest.TestCase, ddl: str = DDL) -> D.FakeStore:
    store = D.FakeStore()
    test.addCleanup(store.close)
    store.register_tables('queue', 1, ddl)
    return store


def _fill(store: D.FakeStore, count: int = 40, start: int = 0) -> None:
    with store.transaction() as tx:
        for n in range(start, start + count):
            state = ('open', 'done', 'gone', 'kept')[n % 4]
            body = json.dumps({'kind': f'k{n % 7}', 'n': n}) if n % 13 else 'not json'
            tx.execute('INSERT INTO queue_items VALUES (?, ?, ?, ?)', (f'i{n:05d}', state, 1000 - n, body))


def _indexes(store: D.FakeStore) -> dict:
    return dict(store._read("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND name LIKE 'queue!_!_ix!_%' "
                            "ESCAPE '!'"))


def _plan(store: D.FakeStore, sql: str, params=()) -> str:
    return ' | '.join(row[3] for row in store._read('EXPLAIN QUERY PLAN ' + sql, params))


class MadeAndChecked(unittest.TestCase):
    def test_both_indexes_are_made_checked_and_the_lane_row_is_untouched(self) -> None:
        store = _store(self)
        _fill(store)
        before = store._read("SELECT version, ddl_sha256, tables FROM lane_tables WHERE lane = 'queue'")
        self.assertIs(True, store.register_indexes('queue', (DUE, KIND)))
        self.assertEqual(dict((DUE, KIND)), _indexes(store))
        self.assertEqual(before, store._read("SELECT version, ddl_sha256, tables FROM lane_tables WHERE lane = 'queue'"))
        self.assertEqual([(1, hashlib.sha256(DDL.encode('utf-8')).hexdigest())], [row[:2] for row in before])
        listed = {row[1]: row[2:] for row in store._read('PRAGMA index_list(queue_items)')}
        self.assertEqual((0, 'c', 1), listed['queue__ix_due'])
        self.assertEqual((0, 'c', 1), listed['queue__ix_kind'])

    def test_the_queries_use_the_indexes_and_answer_as_a_scan_does(self) -> None:
        store = _store(self)
        _fill(store, 400)
        plain = {kind: store._read(BY_KIND, (kind,)) for kind in ('k1', 'k3', 'missing')}
        self.assertTrue(store.register_indexes('queue', (DUE, KIND)))
        self.assertIn('SEARCH queue_items USING INDEX queue__ix_kind (<expr>=?)', _plan(store, BY_KIND, ('k1',)))
        self.assertIn('USING COVERING INDEX queue__ix_due', _plan(store, NEXT_DUE))
        self.assertNotIn('TEMP B-TREE', _plan(store, BY_KIND, ('k1',)) + _plan(store, NEXT_DUE))
        self.assertEqual(plain, {kind: store._read(BY_KIND, (kind,)) for kind in plain})

    def test_rows_written_after_are_in_the_index_and_a_record_that_is_not_json_never_fails_a_write(self) -> None:
        store = _store(self)
        self.assertTrue(store.register_indexes('queue', (DUE, KIND)))
        _fill(store, 120)
        with store.transaction() as tx:
            tx.execute("INSERT INTO queue_items VALUES ('broken', 'done', 1, '{not json')")
            tx.execute("UPDATE queue_items SET body = 'still not json' WHERE item_id = 'i00001'")
        self.assertEqual([('ok',)], store._read('PRAGMA integrity_check'))
        through = store._read("SELECT count(*) FROM queue_items INDEXED BY queue__ix_kind WHERE state IN ('done', 'gone')")
        scanned = store._read("SELECT count(*) FROM queue_items NOT INDEXED WHERE state IN ('done', 'gone')")
        self.assertEqual(scanned, through)


class RefusedOrFalse(unittest.TestCase):
    def test_once_per_lane_and_only_for_a_lane_declared_here(self) -> None:
        store = _store(self)
        self.assertTrue(store.register_indexes('queue', (DUE,)))
        with self.assertRaises(D.StoreError) as again:
            store.register_indexes('queue', (KIND,))
        self.assertEqual('indexes_declared_once', str(again.exception))
        with self.assertRaises(D.StoreError) as undeclared:
            store.register_indexes('other', (('other__ix_state', 'CREATE INDEX other__ix_state ON other_items (state)'),))
        self.assertEqual('lane_not_declared', str(undeclared.exception))

    def test_the_grammar_refuses_unique_if_not_exists_a_schema_two_statements_and_foreign_names(self) -> None:
        store = _store(self)
        refused = (
            ('queue__ix_u', 'CREATE UNIQUE INDEX queue__ix_u ON queue_items (due)'),
            ('queue__ix_e', 'CREATE INDEX IF NOT EXISTS queue__ix_e ON queue_items (due)'),
            ('queue__ix_s', 'CREATE INDEX main.queue__ix_s ON queue_items (due)'),
            ('queue__ix_t', 'CREATE INDEX queue__ix_t ON main.queue_items (due)'),
            ('queue__ix_m', 'CREATE INDEX queue__ix_m ON queue_items (due); DROP TABLE queue_items'),
            ('queue__ix_n', 'CREATE INDEX queue__ix_other ON queue_items (due)'),
            ('other__ix_a', 'CREATE INDEX other__ix_a ON queue_items (due)'),
            ('queue_ix_a', 'CREATE INDEX queue_ix_a ON queue_items (due)'),
            ('queue__ix_' + 'a' * 41, 'CREATE INDEX queue__ix_' + 'a' * 41 + ' ON queue_items (due)'),
            ('queue__ix_l', 'create index queue__ix_l on queue_items (due)'),
        )
        for index in refused:
            with self.subTest(index=index[1]):
                with self.assertRaises(TypeError):
                    store.register_indexes('queue', (index,))
        with self.assertRaises(TypeError):
            store.register_indexes('queue', (DUE, DUE))
        self.assertEqual({}, _indexes(store))
        self.assertTrue(store.register_indexes('queue', (DUE,)))     # nothing above used up the lane's one call

    def test_an_index_on_another_lanes_table_or_a_helper_table_is_refused_before_anything_runs(self) -> None:
        for table in ('other_items', 'event_log', 'lane_tables', 'receipts', 'store_meta'):
            with self.subTest(table=table):
                store = _store(self)
                store.register_tables('other', 1, OTHER)
                with self.assertRaises(D.StoreError) as refused:
                    store.register_indexes('queue', (('queue__ix_x', f'CREATE INDEX queue__ix_x ON {table} (rowid)'),))
                self.assertEqual('index_not_on_lane_table:queue__ix_x', str(refused.exception))
                self.assertEqual({}, _indexes(store))
                self.assertTrue(store.register_indexes('queue', (DUE,)))   # the refusal used up nothing

    def test_the_authorizer_refuses_a_foreign_table_even_when_the_first_check_is_passed_by(self) -> None:
        store = _store(self)
        store.register_tables('other', 1, OTHER)
        # An index of a constant reads no column, so SQLite asks about the table only at CREATE INDEX.
        for table in ('other_items', 'event_log'):
            declared = (('queue__ix_x', table, None, f'CREATE INDEX queue__ix_x ON {table} (abs(1))'),)
            self.assertIs(False, store._make_indexes(frozenset({'queue_items'}), declared))
        declared = (('queue__ix_x', 'other_items', None, 'CREATE INDEX queue__ix_x ON other_items (state)'),)
        self.assertIs(False, store._make_indexes(frozenset({'queue_items'}), declared))
        self.assertEqual([], store._read("SELECT name FROM sqlite_master WHERE name = 'queue__ix_x'"))
        self.assertIsNone(store._failed)

    def test_sqlite_refuses_an_expression_that_is_not_deterministic_or_reads_another_table(self) -> None:
        for sql in ('CREATE INDEX queue__ix_r ON queue_items (random())',
                    'CREATE INDEX queue__ix_r ON queue_items ((SELECT count(*) FROM event_log))',
                    'CREATE INDEX queue__ix_r ON queue_items (due) WHERE (SELECT 1 FROM event_log)'):
            with self.subTest(sql=sql):
                store = _store(self)
                self.assertIs(False, store.register_indexes('queue', (('queue__ix_r', sql),)))
                self.assertEqual({}, _indexes(store))
                self.assertIsNone(store._failed)

    def test_a_shipped_name_whose_sql_differs_is_left_as_it_is_and_answers_false(self) -> None:
        store = _store(self)
        store._conn.execute('CREATE INDEX queue__ix_due ON queue_items (due)')   # what an older release made
        self.assertIs(False, store.register_indexes('queue', (DUE, KIND)))
        found = _indexes(store)
        self.assertEqual('CREATE INDEX queue__ix_due ON queue_items (due)', found['queue__ix_due'])
        self.assertEqual(KIND[1], found['queue__ix_kind'])
        _fill(store)                                                            # the store works as before

    def test_a_name_held_by_a_table_answers_false_and_the_other_index_is_made(self) -> None:
        store = _store(self, DDL + '; CREATE TABLE queue__ix_due (a TEXT)')
        self.assertIs(False, store.register_indexes('queue', (DUE, KIND)))
        self.assertEqual({'queue__ix_kind': KIND[1]}, _indexes(store))

    def test_a_check_that_fails_is_rolled_back_and_answers_false(self) -> None:
        store = _store(self)
        with mock.patch.object(D.EventStore, '_check_index', side_effect=D.StoreError('index_shape:queue__ix_due')):
            self.assertIs(False, store.register_indexes('queue', (DUE, KIND)))
        self.assertEqual({}, _indexes(store))
        self.assertIsNone(store._failed)
        _fill(store)

    def test_no_authorizer_is_left_on_the_connection(self) -> None:
        store = _store(self)
        self.assertTrue(store.register_indexes('queue', (DUE, KIND)))
        self.assertEqual([('queue',)], store._query('SELECT lane FROM lane_tables'))   # a helper table: read freely
        with store.transaction() as tx:
            with self.assertRaises(Exception):
                tx.execute('SELECT * FROM lane_tables')               # the lane's own rule is back in a transaction


class TheCheckDecides(unittest.TestCase):
    """``_check_index`` on its own: the grammar already keeps UNIQUE out, and this check would still catch one."""

    def test_a_unique_or_wrongly_partial_index_is_refused_and_a_right_one_passes(self) -> None:
        conn = D.sqlite3.connect(':memory:')
        self.addCleanup(conn.close)
        conn.execute(DDL)
        unique = "CREATE UNIQUE INDEX queue__ix_due ON queue_items (due, item_id) WHERE state = 'open'"
        conn.execute(unique)
        with self.assertRaises(D.StoreError) as refused:
            D.EventStore._check_index(conn, 'queue__ix_due', 'queue_items', "state = 'open'", unique)
        self.assertEqual('index_shape:queue__ix_due', str(refused.exception))
        conn.execute('DROP INDEX queue__ix_due')
        conn.execute(DUE[1])
        with self.assertRaises(D.StoreError):
            D.EventStore._check_index(conn, 'queue__ix_due', 'queue_items', None, DUE[1])     # said to be whole
        D.EventStore._check_index(conn, 'queue__ix_due', 'queue_items', "state = 'open'", DUE[1])


class TheAuthorizerDecides(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = D._IndexRules({'queue_items'}, {'queue__ix_due'})

    def decide(self, action, first, second=None, database='main'):
        return self.rules(action, first, second, database, None)

    def test_each_decision(self) -> None:
        S = D.sqlite3
        OK, DENY = S.SQLITE_OK, S.SQLITE_DENY
        self.assertEqual(DENY, self.decide(S.SQLITE_REINDEX, 'queue__ix_due'))           # not made yet
        self.assertEqual(OK, self.decide(S.SQLITE_CREATE_INDEX, 'queue__ix_due', 'queue_items'))
        self.assertEqual({'queue__ix_due'}, self.rules.made)
        self.assertEqual(OK, self.decide(S.SQLITE_REINDEX, 'queue__ix_due'))
        for case in ((S.SQLITE_CREATE_INDEX, 'queue__ix_due', 'queue_items', 'temp'),
                     (S.SQLITE_CREATE_INDEX, 'queue__ix_due', 'other_items', 'main'),
                     (S.SQLITE_CREATE_INDEX, 'queue__ix_due', 'event_log', 'main'),
                     (S.SQLITE_CREATE_INDEX, 'queue__ix_kind', 'queue_items', 'main'),
                     (S.SQLITE_CREATE_TEMP_INDEX, 'queue__ix_due', 'queue_items', 'temp'),
                     (S.SQLITE_REINDEX, 'queue__ix_due', None, 'temp'),
                     (S.SQLITE_INSERT, 'queue_items', None, 'main'),
                     (S.SQLITE_INSERT, 'sqlite_master', None, 'temp'),
                     (S.SQLITE_UPDATE, 'sqlite_temp_master', None, 'temp'),
                     (S.SQLITE_DELETE, 'sqlite_master', None, 'main'),
                     (S.SQLITE_READ, 'event_log', 'seq', 'main'),
                     (S.SQLITE_READ, 'queue_items', 'due', 'temp'),
                     (S.SQLITE_ATTACH, 'x.db', None, None),
                     (S.SQLITE_PRAGMA, 'writable_schema', '1', None),
                     (S.SQLITE_CREATE_TABLE, 'queue_more', None, 'main'),
                     (S.SQLITE_CREATE_TRIGGER, 'queue_t', 'queue_items', 'main'),
                     (S.SQLITE_DROP_INDEX, 'queue__ix_due', 'queue_items', 'main')):
            with self.subTest(case=case):
                self.assertEqual(DENY, self.decide(*case))
        for case in ((S.SQLITE_INSERT, 'sqlite_master', None, 'main'), (S.SQLITE_UPDATE, 'sqlite_master', None, 'main'),
                     (S.SQLITE_READ, 'queue_items', 'due', 'main'), (S.SQLITE_READ, 'queue_items', 'due', None),
                     (S.SQLITE_READ, 'sqlite_master', 'sql', 'main'), (S.SQLITE_FUNCTION, None, 'json_extract', None),
                     (S.SQLITE_SELECT, None, None, None)):
            with self.subTest(case=case):
                self.assertEqual(OK, self.decide(*case))


class TheGrammarReadsLiteralsAndTheCheckReadsOnlyTheLane(unittest.TestCase):
    """D46-1: a WHERE inside a literal is not the WHERE, and the count check reads no table but the lane's own."""

    def test_a_where_inside_a_literal_is_text_and_the_answer_never_depends_on_another_lane(self) -> None:
        probe = ("CREATE INDEX queue__ix_p ON queue_items (CASE WHEN body = 'x) WHERE due > 0 AND json(CASE WHEN "
                 "(SELECT state FROM other_items) = ''T'' THEN ''{}'' ELSE ''{'' END) IS NOT NULL --' THEN 1 END) "
                 "WHERE due > 0")
        self.assertEqual(('queue__ix_p', 'queue_items', 'due > 0'), D._split_index_sql(probe))
        for state in ('T', 'X'):
            with self.subTest(state=state):
                store = _store(self)
                store.register_tables('other', 1, OTHER)
                with store.transaction() as tx:
                    tx.execute('INSERT INTO other_items VALUES (?, ?)', ('o1', state))
                _fill(store)
                self.assertIs(True, store.register_indexes('queue', (('queue__ix_p', probe),)))
        head = 'CREATE INDEX queue__ix_a ON queue_items '
        for sql in (head + '(due) WHERE due > 0 -- c', head + '(due /* c */)', head + "(due) WHERE body = 'x",
                    head + '([due) WHERE x', head + '(due) x (y)', head + '(due)  WHERE due > 0'):
            with self.subTest(sql=sql):
                self.assertIsNone(D._split_index_sql(sql))

    def test_the_count_check_reads_no_table_but_the_lanes_own_and_leaves_no_authorizer(self) -> None:
        conn = D.sqlite3.connect(':memory:')
        self.addCleanup(conn.close)
        for ddl in (DDL, OTHER, DUE[1]):
            conn.execute(ddl)
        for where in ("state = 'open' AND (SELECT count(*) FROM other_items) >= 0",
                      "state = 'open' AND (SELECT count(*) FROM sqlite_master) >= 0"):
            with self.subTest(where=where):
                with self.assertRaises(D.sqlite3.DatabaseError):
                    D.EventStore._check_index(conn, 'queue__ix_due', 'queue_items', where, DUE[1])
        self.assertEqual([(0,)], conn.execute('SELECT count(*) FROM other_items').fetchall())


if __name__ == '__main__':
    unittest.main()
