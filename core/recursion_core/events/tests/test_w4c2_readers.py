"""W4c-2: ``read`` runs one SELECT on this thread's own read-only connection (``mode=ro``, ``query_only``).

It sees committed rows of lane tables and of the event log only, never an open transaction's rows, never waits for the
writer, and is refused inside a transaction and on a closed store. The connection's URI is built with ``str`` alone,
a Windows drive path included (checked here through ``ntpath`` on every OS).
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import shutil
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.events import db as D

BOUND_S = 60.0
POSIX = D.fcntl is not None


def event(i: int) -> dict:
    return {'session_id': 'run:w4c2', 'run_id': 'w4c2', 'turn_id': None, 'type': 'stop.requested', 'source': 'core',
            'trust': 'trusted', 'payload': {'i': i}}


def on_thread(fn):
    """Run ``fn`` on a thread of its own; return what it returned or raise what it raised."""
    out: dict = {}

    def run():
        try:
            out['value'] = fn()
        except BaseException as exc:    # noqa: BLE001 - raised again on the caller's thread
            out['error'] = exc
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(BOUND_S)
    if thread.is_alive():
        raise AssertionError('the reader waited')
    if 'error' in out:
        raise out['error']
    return out['value']


class ReaderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.store = D.FakeStore()
        self.addCleanup(self.store.close)

    def test_a_read_returns_committed_rows_on_a_read_only_connection(self) -> None:
        with self.store.transaction() as tx:
            tx.append(event(1))
            tx.append(event(2))
        self.assertEqual(self.store.read('SELECT seq FROM event_log WHERE log_id = ? ORDER BY seq', ('run:w4c2',)),
                         [(1,), (2,)])
        conn = self.store._readers.slot.conn
        with self.assertRaises(sqlite3.DatabaseError):  # the reader's authorizer refuses a pragma
            conn.execute('PRAGMA query_only')
        conn.set_authorizer(None)
        self.assertEqual(conn.execute('PRAGMA query_only').fetchone()[0], 1)
        conn.execute('PRAGMA query_only=OFF')           # with both guards off, mode=ro still refuses a write
        with self.assertRaises(sqlite3.OperationalError) as caught:
            conn.execute("INSERT INTO store_meta VALUES ('x', 1)")
        self.assertIn('readonly', str(caught.exception).replace(' ', '').replace('-', ''))

    def test_a_reader_never_sees_an_open_transaction_and_never_waits_for_it(self) -> None:
        count = 'SELECT count(*) FROM event_log'
        with self.store.transaction() as tx:            # BEGIN IMMEDIATE is held on this thread
            tx.append(event(1))
            self.assertEqual(on_thread(lambda: self.store.read(count)), [(0,)])
        self.assertEqual(on_thread(lambda: self.store.read(count)), [(1,)])

    def test_reads_of_helper_tables_attach_and_pragma_are_refused(self) -> None:
        self.store.register_tables('queue', 1, 'CREATE TABLE queue_items (id TEXT PRIMARY KEY)')
        with self.store.transaction() as tx:
            tx.execute("INSERT INTO queue_items VALUES ('a')")
            with self.assertRaises(D.StoreError) as caught:
                self.store.read('SELECT 1')
            self.assertEqual(str(caught.exception), 'read_in_transaction')
        self.assertEqual(self.store.read('SELECT id FROM queue_items'), [('a',)])
        self.assertEqual(self.store.read('WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 3) '
                                         'SELECT max(x) FROM n'), [(3,)])
        for sql in ('SELECT * FROM receipts', 'SELECT * FROM store_meta', 'SELECT * FROM lane_tables',
                    "ATTACH DATABASE ':memory:' AS other", 'PRAGMA query_only=OFF', 'PRAGMA journal_mode',
                    'SELECT name FROM sqlite_master', "INSERT INTO queue_items VALUES ('b')"):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.DatabaseError):
                self.store.read(sql)
        with self.assertRaises(TypeError):
            self.store.read(b'SELECT 1')

    def test_each_thread_has_its_own_reader_and_close_ends_them(self) -> None:
        barrier, conns = threading.Barrier(8, timeout=BOUND_S), []
        lock = threading.Lock()

        def reader():
            self.store.read('SELECT 1')
            with lock:
                conns.append(self.store._readers.slot.conn)
            barrier.wait()                              # all eight readers exist at once
        threads = [threading.Thread(target=reader, daemon=True) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(BOUND_S)
        self.assertEqual(len({id(conn) for conn in conns}), 8)
        self.assertEqual(len(self.store._reader_conns), 8)
        self.store.close()
        self.assertEqual(self.store._reader_conns, [])
        for conn in conns:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute('SELECT 1')
        with self.assertRaises(D.StoreError) as caught:
            self.store.read('SELECT 1')
        self.assertEqual(str(caught.exception), 'store_closed')
        with self.assertRaises(D.StoreError) as caught:
            on_thread(lambda: self.store.read('SELECT 1'))
        self.assertEqual(str(caught.exception), 'store_closed')

    def test_a_failed_store_refuses_a_read(self) -> None:
        self.store.read('SELECT 1')
        self.store._fail(OSError('disk'), 'probe')
        with self.assertRaises(D.StoreError) as caught:
            self.store.read('SELECT 1')
        self.assertEqual(str(caught.exception), 'store_failed')

    @unittest.skipUnless(POSIX, 'the real store runs where fcntl does')
    def test_the_real_store_reads_the_same_way(self) -> None:
        folder = tempfile.mkdtemp(prefix='w4c2 readers ?#%-')
        self.addCleanup(shutil.rmtree, folder, True)
        store = D.EventStore(os.path.join(folder, 'events.sqlite3'))
        self.addCleanup(store.close)
        with store.transaction() as tx:
            tx.append(event(1))
        self.assertEqual(on_thread(lambda: store.read('SELECT seq FROM event_log')), [(1,)])


class UriTest(unittest.TestCase):
    def test_a_posix_path_is_absolute_and_quoted(self) -> None:
        with mock.patch.object(D.os, 'path', posixpath), mock.patch.object(D.os, 'sep', '/'):
            self.assertEqual(D._reader_uri('/tmp/a b/e?#%\u00e9.sqlite3'),
                             'file:///tmp/a%20b/e%3F%23%25%C3%A9.sqlite3?mode=ro')
            self.assertEqual(D._reader_uri('//srv/x.sqlite3'), 'file:////srv/x.sqlite3?mode=ro')

    def test_a_windows_drive_path_gets_a_leading_slash(self) -> None:
        with mock.patch.object(D.os, 'path', ntpath), mock.patch.object(D.os, 'sep', '\\'):
            self.assertEqual(D._reader_uri('C:\\Users\\a b\\events.sqlite3'),
                             'file:///C:/Users/a%20b/events.sqlite3?mode=ro')
            self.assertEqual(D._reader_uri('C:\\Users\\a b\\e?#%-\u00e9.sqlite3'),
                             'file:///C:/Users/a%20b/e%3F%23%25-%C3%A9.sqlite3?mode=ro')

    def test_sqlite_opens_the_quoted_uri_of_an_odd_folder(self) -> None:
        # '?' is illegal in Windows NTFS folder names, so omit it on nt and still verify '?' quoting below.
        prefix = 'w4c2 uri #%-\u00e9' if os.name == 'nt' else 'w4c2 uri ?#%-\u00e9'
        folder = tempfile.mkdtemp(prefix=prefix)
        self.assertIn('%3F', D._reader_uri(os.path.join(folder, 'q?.sqlite3')))
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, 'x.sqlite3')
        with sqlite3.connect(path) as conn:
            conn.execute('CREATE TABLE t (v)')
        conn.close()
        reader = sqlite3.connect(D._reader_uri(path), uri=True)
        self.addCleanup(reader.close)
        self.assertEqual(reader.execute('SELECT count(*) FROM t').fetchone()[0], 0)
        with self.assertRaises(sqlite3.OperationalError):
            reader.execute('INSERT INTO t VALUES (1)')


if __name__ == '__main__':
    unittest.main()
