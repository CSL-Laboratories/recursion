"""W4c-2: a reader belongs to its thread; when the thread ends, its connection is shut and its descriptor given back.

``read`` keeps one read-only connection per thread. The store must not hold that reader for the life of the store:
a daemon that answers each request on a short-lived thread would otherwise keep one SQLite connection (and its
descriptors) per thread it ever ran. A live thread still reuses its one reader, and ``close()`` still shuts every
reader of a live thread at once.
"""

from __future__ import annotations

import gc
import os
import sqlite3
import threading
import unittest

from recursion_core.events import db as D

BOUND_S = 60.0
THREADS = 100
COUNT = 'SELECT count(*) FROM event_log'
FD_DIR = '/proc/self/fd'


def event(i: int) -> dict:
    return {'session_id': 'run:w4c2', 'run_id': 'w4c2', 'turn_id': None, 'type': 'stop.requested', 'source': 'core',
            'trust': 'trusted', 'payload': {'i': i}}


def on_thread(fn):
    """Run ``fn`` on a short-lived thread of its own; return what it returned or raise what it raised."""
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
        raise AssertionError('the reader thread did not end')
    if 'error' in out:
        raise out['error']
    return out['value']


def is_open(conn) -> bool:
    try:
        conn.execute('SELECT 1').fetchall()
    except sqlite3.ProgrammingError:    # a shut connection
        return False
    return True


def descriptors() -> int:
    return len(os.listdir(FD_DIR))


class ReaderThreadCleanupTest(unittest.TestCase):
    def setUp(self) -> None:
        self.store = D.FakeStore()
        self.addCleanup(self.store.close)
        with self.store.transaction() as tx:
            tx.append(event(1))

    def test_the_readers_of_ended_threads_are_shut_and_not_kept(self) -> None:
        def one_read():
            self.assertEqual(self.store.read(COUNT), [(1,)])
            return self.store._readers.slot.conn
        conns = [on_thread(one_read) for _ in range(THREADS)]
        gc.collect()
        self.assertEqual(len({id(conn) for conn in conns}), THREADS)
        still_open = sum(1 for conn in conns if is_open(conn))
        self.assertEqual(still_open, 0, f'{still_open} of {THREADS} readers of ended threads are still open')
        self.assertLessEqual(len(self.store._reader_conns), 1)
        self.assertEqual(self.store.read(COUNT), [(1,)])  # the store still reads after its readers went

    @unittest.skipUnless(os.path.isdir(FD_DIR), 'needs /proc/self/fd (Linux)')
    def test_descriptors_do_not_grow_across_short_lived_reader_threads(self) -> None:
        self.assertEqual(self.store.read(COUNT), [(1,)])  # this thread's reader is part of the baseline
        on_thread(lambda: self.store.read(COUNT))         # so is any descriptor a first reader opens for good
        gc.collect()
        before = descriptors()
        for _ in range(THREADS):
            self.assertEqual(on_thread(lambda: self.store.read(COUNT)), [(1,)])
        gc.collect()
        after = descriptors()
        self.assertLessEqual(after, before, f'{after - before} descriptors kept by {THREADS} ended reader threads')

    def test_a_live_thread_reuses_its_one_reader_and_close_shuts_it(self) -> None:
        self.store.read(COUNT)
        first = self.store._readers.slot.conn
        for _ in range(5):
            self.store.read(COUNT)
            self.assertIs(self.store._readers.slot.conn, first)

        seen, ready, go, out = [], threading.Event(), threading.Event(), {}

        def live():
            for _ in range(5):
                self.store.read(COUNT)
                seen.append(self.store._readers.slot.conn)
            ready.set()
            go.wait(BOUND_S)
            try:
                self.store.read(COUNT)
            except D.StoreError as exc:
                out['error'] = str(exc)
        thread = threading.Thread(target=live, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(BOUND_S))
        gc.collect()
        self.assertEqual(len(seen), 5)
        self.assertEqual({id(conn) for conn in seen}, {id(seen[0])})
        self.assertIsNot(seen[0], first)
        self.assertTrue(is_open(seen[0]), 'a live thread lost its reader')
        self.store.close()
        self.assertFalse(is_open(seen[0]), 'close() left the reader of a live thread open')
        self.assertFalse(is_open(first))
        go.set()
        thread.join(BOUND_S)
        self.assertFalse(thread.is_alive())
        self.assertEqual(out.get('error'), 'store_closed')



from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == '__main__':
    unittest.main()
