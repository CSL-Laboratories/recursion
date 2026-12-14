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
            self.assertEqual(D._reader_uri('C:\\Data\\a b\\events.sqlite3'),
                             'file:///C:/Data/a%20b/events.sqlite3?mode=ro')
            self.assertEqual(D._reader_uri('C:\\Data\\a b\\e?#%-\u00e9.sqlite3'),
                             'file:///C:/Data/a%20b/e%3F%23%25-%C3%A9.sqlite3?mode=ro')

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



def ioerr(text: str = 'disk I/O error') -> sqlite3.OperationalError:
    """An I/O error as SQLite's own module raises it: the code and its name are set on the instance."""
    exc = sqlite3.OperationalError(text)
    exc.sqlite_errorcode, exc.sqlite_errorname = sqlite3.SQLITE_IOERR, 'SQLITE_IOERR'
    return exc


class _Rows:
    """A cursor whose rows fail part way: the statement began, and fetching its rows raises ``error``."""

    def __init__(self, cursor, error) -> None:
        self.cursor, self.error = cursor, error

    def fetchall(self):
        raise self.error


class _BreaksOnFetch:
    """A reader connection whose statements begin as SQLite runs them and then fail while their rows are fetched."""

    def __init__(self, conn, error) -> None:
        self.conn, self.error = conn, error

    def execute(self, sql, params=()):
        return _Rows(self.conn.execute(sql, params), self.error)


class _BreaksOnPragma:
    """A reader connection SQLite opened whose first statement (``PRAGMA query_only=ON``) raises ``error``."""

    def __init__(self, conn, error) -> None:
        self.conn, self.error, self.released = conn, error, False

    def execute(self, sql, params=()):
        raise self.error

    def close(self) -> None:
        self.released = True
        self.conn.close()


class FatalReadFailsTheStoreTest(unittest.TestCase):
    """A read that finds I/O errors or corruption fails the store, as the writer's statements do (``_fatal``)."""

    def lane_store(self, store, rows: int) -> None:
        """A lane table of ``rows`` rows, an event, every frame copied into the file and the WAL emptied."""
        self.addCleanup(store.close)
        store.register_tables('broken', 1, 'CREATE TABLE broken_rows (id INTEGER PRIMARY KEY, v TEXT)')
        with store.transaction() as tx:
            tx.append(event(1))
        with store.transaction() as tx:
            for i in range(rows):
                tx.execute('INSERT INTO broken_rows VALUES (?, ?)', (i, 'v' * 500))
        self.assertEqual(store._query('PRAGMA wal_checkpoint(TRUNCATE)')[0][0], 0)

    def overwrite_page(self, store, page: int) -> None:
        with open(store._path, 'r+b') as file:
            file.seek((page - 1) * D._PAGE_SIZE)
            file.write(b'\xff' * D._PAGE_SIZE)
            file.flush()
            os.fsync(file.fileno())

    def append_one(self, store) -> None:
        with store.transaction() as tx:
            tx.append(event(9))

    def assert_refuses_everything(self, store) -> None:
        for name, call in (('read', lambda: store.read('SELECT count(*) FROM event_log')),
                           ('read on a new thread', lambda: on_thread(lambda: store.read('SELECT 1'))),
                           ('transaction', lambda: self.append_one(store)),
                           ('commit_ready', lambda: store.commit_ready([event(9)]))):
            with self.subTest(call=name):
                with self.assertRaises(D.StoreError) as caught:
                    call()
                self.assertEqual(str(caught.exception), 'store_failed')
        self.assertEqual(store._open_count, 0)

    def corrupt_lane_table_then_read(self, store) -> None:
        self.lane_store(store, 1)
        (root,), = store._query("SELECT rootpage FROM sqlite_master WHERE name = 'broken_rows'")
        self.overwrite_page(store, root)
        self.assertEqual(store.read('SELECT count(*) FROM event_log'), [(1,)])    # a healthy table still reads
        self.assertIsNone(store._failed)
        with self.assertRaises(sqlite3.DatabaseError) as caught:
            store.read('SELECT v FROM broken_rows')
        self.assertEqual(caught.exception.sqlite_errorcode & 0xFF, sqlite3.SQLITE_CORRUPT)
        self.assertIsNotNone(store._failed)
        self.assertTrue(store._failed.startswith('SQLITE_CORRUPT'), store._failed)
        self.assertFalse(store._readers.slot.busy)
        self.assert_refuses_everything(store)

    def test_a_corrupt_lane_table_found_by_a_read_fails_the_store(self) -> None:
        self.corrupt_lane_table_then_read(D.FakeStore())

    def test_a_corrupt_lane_table_found_by_a_read_fails_the_real_store(self) -> None:
        if not POSIX:
            self.skipTest('the real store runs where fcntl does')
        folder = tempfile.mkdtemp(None, 'w4c2-fatal-read-')
        self.addCleanup(shutil.rmtree, folder, True)
        self.corrupt_lane_table_then_read(D.EventStore(os.path.join(folder, 'events.sqlite3')))

    def test_corruption_found_while_rows_are_fetched_fails_the_store(self) -> None:
        store = D.FakeStore()
        self.lane_store(store, 64)
        (pages,), = store._query('PRAGMA page_count')
        self.overwrite_page(store, pages)          # the last leaf of the lane table: its first rows are whole
        probe = sqlite3.connect(D._reader_uri(store._path), uri=True)
        try:
            cursor = probe.execute('SELECT v FROM broken_rows ORDER BY id')
            self.assertEqual(len(cursor.fetchone()[0]), 500)  # the statement began and gave a row
            with self.assertRaises(sqlite3.DatabaseError):
                cursor.fetchall()
        finally:
            probe.close()
        self.assertIsNone(store._failed)
        with self.assertRaises(sqlite3.DatabaseError) as caught:
            store.read('SELECT v FROM broken_rows ORDER BY id')
        self.assertEqual(caught.exception.sqlite_errorcode & 0xFF, sqlite3.SQLITE_CORRUPT)
        self.assertIsNotNone(store._failed)
        self.assertTrue(store._failed.startswith('SQLITE_CORRUPT'), store._failed)
        self.assert_refuses_everything(store)

    def test_an_io_error_while_rows_are_fetched_fails_the_store_and_is_raised_itself(self) -> None:
        store = D.FakeStore()
        self.addCleanup(store.close)
        self.assertEqual(store.read('SELECT 1'), [(1,)])
        slot = store._readers.slot
        conn, error = slot.conn, ioerr()
        slot.conn = _BreaksOnFetch(conn, error)
        try:
            with self.assertRaises(sqlite3.OperationalError) as caught:
                store.read('SELECT count(*) FROM event_log')
        finally:
            slot.conn = conn
        self.assertIs(caught.exception, error)
        self.assertEqual(store._failed, 'SQLITE_IOERR')
        self.assertFalse(slot.busy)
        self.assert_refuses_everything(store)

    def test_a_reader_that_cannot_open_the_file_fails_the_store(self) -> None:
        store = D.FakeStore()
        self.addCleanup(store.close)
        store._reader_path = os.path.join(os.path.dirname(store._path), 'gone', 'events.sqlite3')
        with self.assertRaises(sqlite3.OperationalError) as caught:
            on_thread(lambda: store.read('SELECT 1'))
        self.assertEqual(caught.exception.sqlite_errorcode & 0xFF, sqlite3.SQLITE_CANTOPEN)
        self.assertEqual(store._failed, 'SQLITE_CANTOPEN')
        self.assertEqual(store._reader_conns, [])
        self.assert_refuses_everything(store)

    def test_a_fatal_error_on_a_new_reader_releases_it_and_fails_the_store(self) -> None:
        store = D.FakeStore()
        self.addCleanup(store.close)
        connect, opened, error = sqlite3.connect, [], ioerr()

        def broken(*args, **kwargs):
            opened.append(_BreaksOnPragma(connect(*args, **kwargs), error))
            return opened[-1]
        with mock.patch.object(D.sqlite3, 'connect', broken), self.assertRaises(sqlite3.OperationalError) as caught:
            on_thread(lambda: store.read('SELECT 1'))
        self.assertIs(caught.exception, error)
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].released)
        with self.assertRaises(sqlite3.ProgrammingError):    # the connection SQLite opened is gone
            opened[0].conn.execute('SELECT 1')
        self.assertEqual(store._failed, 'SQLITE_IOERR')
        self.assertEqual(store._reader_conns, [])
        self.assert_refuses_everything(store)

    def test_errors_a_caller_can_cause_leave_the_store_working(self) -> None:
        store = D.FakeStore()
        self.lane_store(store, 2)
        refused = sqlite3.SQLITE_AUTH
        for sql, code in (('SELEC 1', sqlite3.SQLITE_ERROR), ('SELECT * FROM nothing_here', sqlite3.SQLITE_ERROR),
                          ("SELECT json('{')", sqlite3.SQLITE_ERROR),
                          ('SELECT zeroblob(2000000000)', sqlite3.SQLITE_TOOBIG),
                          ("INSERT INTO broken_rows VALUES (9, 'w')", refused), ('DELETE FROM broken_rows', refused),
                          ("INSERT INTO event_log (log_id, seq, event) VALUES ('x', 1, '{}')", refused),
                          ('CREATE TEMP TABLE t (v)', refused), ("ATTACH DATABASE ':memory:' AS other", refused),
                          ('PRAGMA query_only=OFF', refused), ('PRAGMA journal_mode', refused),
                          ('BEGIN IMMEDIATE', refused), ('VACUUM', refused), ('SELECT * FROM receipts', refused),
                          ('SELECT name FROM sqlite_master', refused)):
            with self.subTest(sql=sql):
                self.assertIsNone(store._failed)
                with self.assertRaises(sqlite3.DatabaseError) as caught:
                    store.read(sql)
                self.assertEqual(caught.exception.sqlite_errorcode, code)
                self.assertFalse(D._fatal(caught.exception))
                self.assertIsNone(store._failed)
        self.assertIsNone(store._failed)
        conn = store._readers.slot.conn
        self.assertEqual(store.read('SELECT count(*) FROM broken_rows'), [(2,)])
        self.assertIs(store._readers.slot.conn, conn)
        self.assertEqual(on_thread(lambda: store.read('SELECT count(*) FROM event_log')), [(1,)])
        with store.transaction() as tx:
            self.assertEqual(tx.append(event(2)), 2)
        self.assertEqual(store.commit_ready([event(3)]), (3,))
        self.assertEqual(store.read('SELECT max(seq) FROM event_log'), [(3,)])
        self.assertIsNone(store._failed)

    def test_writers_and_readers_racing_a_fatal_read_all_stop_on_store_failed(self) -> None:
        store = D.FakeStore()
        self.lane_store(store, 1)
        (root,), = store._query("SELECT rootpage FROM sqlite_master WHERE name = 'broken_rows'")
        self.overwrite_page(store, root)
        start, found = threading.Barrier(9, timeout=BOUND_S), threading.Event()
        outcomes, raised = {}, []

        def writer(k: int) -> None:
            start.wait()
            while True:
                after = found.is_set()           # the store failed before this attempt began
                try:
                    if k % 2:
                        store.commit_ready([event(k)])
                    else:
                        with store.transaction() as tx:
                            tx.append(event(k))
                except D.StoreError as exc:
                    outcomes[k] = str(exc)
                    return
                except BaseException as exc:    # noqa: BLE001 - reported by the assertion below
                    outcomes[k] = repr(exc)
                    return
                if after:
                    outcomes[k] = 'written_after_the_store_failed'
                    return

        def reader(k: int) -> None:
            start.wait()
            while True:
                after = found.is_set()
                try:
                    store.read('SELECT count(*) FROM event_log')
                except D.StoreError as exc:
                    outcomes[k] = str(exc)
                    return
                except BaseException as exc:    # noqa: BLE001 - reported by the assertion below
                    outcomes[k] = repr(exc)
                    return
                if after:
                    outcomes[k] = 'read_after_the_store_failed'
                    return

        def breaker() -> None:
            start.wait()
            try:
                for _ in range(20):
                    store.read('SELECT count(*) FROM event_log')
                store.read('SELECT v FROM broken_rows')
            except BaseException as exc:        # noqa: BLE001 - checked below
                raised.append(exc)
            finally:
                found.set()
        threads = [threading.Thread(target=writer, args=(k,), daemon=True) for k in range(6)]
        threads += [threading.Thread(target=reader, args=(k,), daemon=True) for k in range(6, 8)]
        threads.append(threading.Thread(target=breaker, daemon=True))
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(BOUND_S)
        self.assertEqual([thread for thread in threads if thread.is_alive()], [])
        self.assertEqual(len(raised), 1)
        self.assertIsInstance(raised[0], sqlite3.DatabaseError)
        self.assertEqual(raised[0].sqlite_errorcode & 0xFF, sqlite3.SQLITE_CORRUPT)
        self.assertEqual(outcomes, {k: 'store_failed' for k in range(8)})
        self.assertTrue(store._failed.startswith('SQLITE_CORRUPT'), store._failed)
        self.assertTrue(store._guard.acquire(timeout=BOUND_S))      # nothing kept the guard
        store._guard.release()
        self.assertTrue(store._lock.acquire(timeout=BOUND_S))       # nor the writer's lock
        store._lock.release()
        self.assertEqual(store._open_count, 0)
        self.assert_refuses_everything(store)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == '__main__':
    unittest.main()
