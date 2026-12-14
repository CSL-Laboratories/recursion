"""W4c-2: the store's page size, recursive triggers and the SQLite it opened with.

A new file is given ``page_size=4096`` before the switch to WAL and a file of another page size is refused before
anything in it changes. The writer runs with ``recursive_triggers=ON``: without it a REPLACE deletes a row of the log
or of the receipts without firing their append-only delete triggers, so ``INSERT OR REPLACE`` could rewrite an event
and ``REPLACE INTO receipts`` an answer. ``sqlite_identity`` names the library: its version and source id.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock, skipUnless

from recursion_core.events import db as D

POSIX = D.fcntl is not None


def event(i: int) -> dict:
    return {'session_id': 'run:w4c2', 'run_id': 'w4c2', 'turn_id': None, 'type': 'stop.requested', 'source': 'core',
            'trust': 'trusted', 'payload': {'i': i}}


DIGEST = hashlib.sha256(b'w4c2').hexdigest()


class Stores:
    def folder(self) -> str:
        folder = tempfile.mkdtemp(prefix='w4c2-pragmas-')
        self.addCleanup(shutil.rmtree, folder, True)
        return folder

    def stores(self):
        """A FakeStore (every OS) and, where the real store runs, an EventStore."""
        made = [('FakeStore', D.FakeStore())]
        if POSIX:
            made.append(('EventStore', D.EventStore(os.path.join(self.folder(), 'events.sqlite3'))))
        for _, store in made:
            self.addCleanup(store.close)
        return made

    def seeded(self, store) -> None:
        with store.transaction() as tx:
            tx.append(event(1))
            tx.receipt_put('tenant', 'run.stop', 'command-0001', DIGEST, {'ok': True})


class PragmaTest(Stores, unittest.TestCase):
    def test_a_new_store_has_page_size_4096_and_recursive_triggers_on(self) -> None:
        for kind, store in self.stores():
            with self.subTest(store=kind):
                self.assertEqual(store._conn.execute('PRAGMA page_size').fetchone()[0], 4096)
                self.assertEqual(store._conn.execute('PRAGMA recursive_triggers').fetchone()[0], 1)

    def test_a_new_file_is_given_its_page_size_before_the_switch_to_wal(self) -> None:
        """SQLite's own default is 4096 since 3.12.0, so the value alone cannot show the setting: the order can."""
        connect, said = sqlite3.connect, []

        class Recording:
            def __init__(self, conn) -> None:
                self._conn = conn

            def execute(self, sql, *args):
                said.append(sql)
                return self._conn.execute(sql, *args)

            def __getattr__(self, name):
                return getattr(self._conn, name)
        with mock.patch.object(D.sqlite3, 'connect', lambda *a, **k: Recording(connect(*a, **k))):
            store = D.FakeStore()
        self.addCleanup(store.close)
        pragmas = [sql for sql in said if sql.startswith('PRAGMA page_size') or sql == 'PRAGMA journal_mode=WAL']
        self.assertEqual(pragmas, ['PRAGMA page_size=4096', 'PRAGMA journal_mode=WAL', 'PRAGMA page_size'])
        said.clear()
        with mock.patch.object(D.sqlite3, 'connect', lambda *a, **k: Recording(connect(*a, **k))):
            store.close()
            store._closed = False
            store._open()
        self.assertNotIn('PRAGMA page_size=4096', said, 'a file that exists is never given a page size')

    def test_replace_through_the_writer_connection_is_refused_append_only(self) -> None:
        for kind, store in self.stores():
            with self.subTest(store=kind):
                self.seeded(store)
                conn = store._conn
                forgeries = (
                    ("INSERT OR REPLACE INTO event_log (log_id, seq, event) VALUES ('run:w4c2', 1, 'forged')", ()),
                    ("REPLACE INTO receipts (tenant, method, command_id, payload_digest, answer) "
                     "VALUES ('tenant', 'run.stop', 'command-0001', ?, '{\"ok\":false}')", (DIGEST,)),
                )
                for sql, params in forgeries:
                    with self.assertRaises(sqlite3.IntegrityError) as caught:
                        conn.execute(sql, params)
                    self.assertIn('append_only', str(caught.exception))
                self.assertEqual([seq for seq, text in conn.execute('SELECT seq, event FROM event_log')
                                  if text != 'forged'], [1])
                self.assertEqual(conn.execute('SELECT answer FROM receipts').fetchall(), [('{"ok":true}',)])

    def test_replace_through_a_lane_transaction_is_still_refused_by_the_authorizer(self) -> None:
        for kind, store in self.stores():
            with self.subTest(store=kind):
                self.seeded(store)
                with self.assertRaises(sqlite3.DatabaseError):
                    with store.transaction() as tx:
                        tx.execute("INSERT OR REPLACE INTO event_log (log_id, seq, event) VALUES ('run:w4c2', 1, 'x')")
                self.assertEqual(store._conn.execute('SELECT count(*) FROM event_log').fetchone()[0], 1)

    def test_the_triggers_alone_let_replace_through_and_the_pragma_stops_it(self) -> None:
        """M3 on the store's own file, after it closed: a second connection with recursive_triggers OFF replaces
        seq 1; with ON, as the helper sets it, it is refused. So the pragma, not the triggers, is the guard."""
        for kind, store in self.stores():
            with self.subTest(store=kind):
                self.seeded(store)
                path = store.path
                copy = os.path.join(self.folder(), 'copy.sqlite3')
                store.close()
                with contextlib.closing(sqlite3.connect(path)) as source, \
                        contextlib.closing(sqlite3.connect(copy)) as target:
                    source.backup(target)
                for name, on in ((path, 1), (copy, 0)):
                    with contextlib.closing(sqlite3.connect(name, isolation_level=None)) as conn:
                        conn.execute(f'PRAGMA recursive_triggers={on}')
                        sql = "INSERT OR REPLACE INTO event_log (log_id, seq, event) VALUES ('run:w4c2', 1, 'forged')"
                        if on:
                            with self.assertRaises(sqlite3.IntegrityError):
                                conn.execute(sql)
                        else:
                            conn.execute(sql)
                        events = [text for (text,) in conn.execute('SELECT event FROM event_log')]
                        self.assertEqual(events == ['forged'], not on)


class IdentityTest(Stores, unittest.TestCase):
    def test_the_store_names_the_sqlite_it_opened_with(self) -> None:
        for kind, store in self.stores():
            with self.subTest(store=kind):
                version, source_id = store.sqlite_identity
                self.assertEqual(version, sqlite3.sqlite_version)
                with contextlib.closing(sqlite3.connect(':memory:')) as conn:
                    self.assertEqual(source_id, conn.execute('SELECT sqlite_source_id()').fetchone()[0])
                self.assertRegex(source_id, re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2} '))


@skipUnless(POSIX, 'the real store runs where fcntl does')
class PageSizeRefusalTest(Stores, unittest.TestCase):
    def store_file(self, page_size: int) -> str:
        """A file that is this store's in every other way (helper tables, application_id, user_version)."""
        path = os.path.join(self.folder(), 'events.sqlite3')
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        with contextlib.closing(sqlite3.connect(path, isolation_level=None)) as conn:
            conn.execute(f'PRAGMA page_size={page_size}')
            for statement in D._HELPER_DDL:
                conn.execute(statement)
            conn.execute(f'PRAGMA application_id={D.APPLICATION_ID}')
            conn.execute(f'PRAGMA user_version={D.SCHEMA_VERSION}')
            self.assertEqual(conn.execute('PRAGMA page_size').fetchone()[0], page_size)
        return path

    def test_a_file_of_another_page_size_is_refused_and_left_as_it_was(self) -> None:
        path = self.store_file(8192)
        with open(path, 'rb') as handle:
            before = hashlib.sha256(handle.read()).hexdigest()
        with self.assertRaises(D.StoreError) as caught:
            D.EventStore(path)
        self.assertEqual(str(caught.exception), 'page_size_unexpected')
        with open(path, 'rb') as handle:
            self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), before)
        with contextlib.closing(sqlite3.connect(path)) as conn:
            self.assertEqual(conn.execute('PRAGMA journal_mode').fetchone()[0], 'delete', 'not switched to WAL')
            self.assertEqual(conn.execute("SELECT value FROM store_meta WHERE key = 'epoch'").fetchone()[0], 0)

    def test_a_file_of_4096_opens_and_keeps_it(self) -> None:
        path = self.store_file(4096)
        store = D.EventStore(path)
        self.addCleanup(store.close)
        self.assertEqual(store.epoch, 1)
        store.close()
        again = D.EventStore(path)
        self.addCleanup(again.close)
        self.assertEqual((again.epoch, again._conn.execute('PRAGMA page_size').fetchone()[0]), (2, 4096))



from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == '__main__':
    unittest.main()
