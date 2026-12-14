"""The event store's writer waits, for a bounded time, for another connection's write lock (events/db.py).

Another connection to the same file (an in-process reader that takes a write transaction, an operator tool, a
checkpoint) can hold the database's write lock for a moment. The store's own ``BEGIN IMMEDIATE`` must then wait
for it, not fail at once with ``database is locked``. The lock cases hold the lock for HOLD_S on a connection of
their own and check that the store's writer went on only after the holder let go.

Plain readers matter too: in WAL mode a reader takes one of a few shared read-mark slots, and with many readers
in flight the writer's own read snapshot at ``BEGIN IMMEDIATE`` can find every slot busy for a moment. With no
busy wait that is ``database is locked`` at once. The race needs threads that really run at once: on a
free-threaded build with the GIL off, READERS reader threads beside a writer that commits often end it that way
usually within a second; under the GIL they seldom do, and there the case only checks the same outcome.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest

from recursion_core.events import db as D

BOUND_S = 30.0          # only ends a wait that would otherwise never end; it never decides a pass
HOLD_S = 0.4            # how long the other connection keeps the write lock
READERS = 32            # reader threads beside the writer
WRITE_S = 5.0           # how long the writer appends while they read


class QuickStore(D.EventStore):
    """The real store with synchronous=OFF, only so that it commits often: each commit is a moment in which a
    reader can race the writer. Locking and the busy wait are the same as the real store's."""

    _SYNCHRONOUS = 'OFF'
    _SYNCHRONOUS_LEVEL = 0


def event(n: int) -> dict:
    return {'session_id': 'run:run-1', 'run_id': 'run-1', 'turn_id': None, 'type': 'result', 'source': 'core',
            'trust': 'trusted', 'payload': {'n': n}}


class Holder:
    """Another connection to the store's file that takes the write lock, says so, keeps it for HOLD_S and then
    commits. ``releasing`` is set just before its COMMIT: a writer that got the lock found it set."""

    def __init__(self, path: str) -> None:
        self._path = path
        self.holding = threading.Event()
        self.releasing = threading.Event()
        self.error: BaseException | None = None
        self._thread = threading.Thread(target=self._run, name='write-lock-holder', daemon=True)

    def _run(self) -> None:
        try:
            with contextlib.closing(sqlite3.connect(self._path, isolation_level=None, timeout=BOUND_S)) as conn:
                conn.execute('BEGIN IMMEDIATE')
                conn.execute('SELECT COUNT(*) FROM event_log').fetchone()
                self.holding.set()
                time.sleep(HOLD_S)
                self.releasing.set()
                conn.execute('COMMIT')
        except BaseException as exc:    # noqa: BLE001 - reported by the test, not lost in the thread
            self.error = exc
            self.holding.set()

    def __enter__(self) -> 'Holder':
        self._thread.start()
        if not self.holding.wait(BOUND_S):
            raise AssertionError('the holder never took the write lock')
        if self.error is not None:
            raise AssertionError(f'the holder failed: {self.error!r}')
        return self

    def __exit__(self, *exc) -> None:
        self._thread.join(BOUND_S)


@unittest.skipIf(D.fcntl is None, 'the real store needs flock')
class StoreBusyWaitTests(unittest.TestCase):

    def path(self) -> str:
        folder = tempfile.mkdtemp(prefix='events-busy-test-')
        self.addCleanup(shutil.rmtree, folder, True)
        return os.path.join(folder, 'events.sqlite3')

    def logged(self, path: str) -> list:
        with contextlib.closing(sqlite3.connect(path)) as conn:
            return [json.loads(text)['payload']['n'] for (text,) in
                    conn.execute('SELECT event FROM event_log ORDER BY position')]

    def test_a_transaction_waits_for_another_connections_write_lock(self) -> None:
        path = self.path()
        store = D.EventStore(path)
        self.addCleanup(store.close)
        with store.transaction() as tx:
            tx.append(event(1))
        with Holder(path) as holder:
            with store.transaction() as tx:
                self.assertTrue(holder.releasing.is_set(),
                                'the writer went on while the other connection held the lock')
                tx.append(event(2))
        self.assertIsNone(holder.error)
        self.assertEqual(self.logged(path), [1, 2])
        with store.transaction() as tx:
            tx.append(event(3))
        self.assertEqual(self.logged(path), [1, 2, 3])

    def test_opening_the_store_waits_for_another_connections_write_lock(self) -> None:
        path = self.path()
        first = D.EventStore(path)
        with first.transaction() as tx:
            tx.append(event(1))
        epoch = first.epoch
        first.close()
        with Holder(path) as holder:
            second = D.EventStore(path)     # opening counts the epoch up in a write transaction of its own
            self.addCleanup(second.close)
            self.assertTrue(holder.releasing.is_set(), 'the store opened while the other connection held the lock')
        self.assertIsNone(holder.error)
        self.assertEqual(second.epoch, epoch + 1)
        with second.transaction() as tx:
            tx.append(event(2))
        self.assertEqual(self.logged(path), [1, 2])

    def test_a_reader_with_an_open_read_transaction_does_not_hold_up_the_writer(self) -> None:
        """WAL: a reader in the middle of a read does not take the write lock; appends go on beside it."""
        path = self.path()
        store = D.EventStore(path)
        self.addCleanup(store.close)
        with store.transaction() as tx:
            tx.append(event(1))
        with contextlib.closing(sqlite3.connect(path, isolation_level=None, timeout=BOUND_S)) as reader:
            reader.execute('BEGIN')
            self.assertEqual(reader.execute('SELECT COUNT(*) FROM event_log').fetchone()[0], 1)
            with store.transaction() as tx:
                tx.append(event(2))
            self.assertEqual(reader.execute('SELECT COUNT(*) FROM event_log').fetchone()[0], 1)
            reader.execute('COMMIT')
            self.assertEqual(reader.execute('SELECT COUNT(*) FROM event_log').fetchone()[0], 2)

    def test_the_store_connection_waits_thirty_seconds_for_a_busy_lock(self) -> None:
        store = D.EventStore(self.path())
        self.addCleanup(store.close)
        self.assertEqual(store._conn.execute('PRAGMA busy_timeout').fetchone()[0], 30000)

    def test_many_readers_beside_the_writer_never_stop_it(self) -> None:
        """READERS threads, each on a connection of its own, read the log while the store appends for WRITE_S:
        the writer never dies, no reader fails, every reader sees a count that only grows, and the log is gapless."""
        path = self.path()
        store = QuickStore(path)
        self.addCleanup(store.close)
        with store.transaction() as tx:
            tx.append(event(1))
        stop = threading.Event()
        start = threading.Barrier(READERS + 1)
        failures: list = []
        reads = [0] * READERS

        def read(slot: int) -> None:
            try:
                with contextlib.closing(sqlite3.connect(path, isolation_level=None, timeout=BOUND_S)) as conn:
                    start.wait(BOUND_S)
                    seen = 0
                    while not stop.is_set():
                        count = conn.execute('SELECT COUNT(*) FROM event_log').fetchone()[0]
                        if count < seen:
                            raise AssertionError(f'a reader saw the log shrink from {seen} to {count}')
                        seen = count
                        reads[slot] += 1
            except BaseException as exc:    # noqa: BLE001 - reported by the test, not lost in the thread
                failures.append(exc)
                with contextlib.suppress(threading.BrokenBarrierError):
                    start.abort()

        threads = [threading.Thread(target=read, args=(slot,), name=f'reader-{slot}', daemon=True)
                   for slot in range(READERS)]
        for thread in threads:
            thread.start()
        written = 1
        died = None
        try:
            start.wait(BOUND_S)
            until = time.monotonic() + WRITE_S
            while time.monotonic() < until and not failures:
                with store.transaction() as tx:
                    tx.append(event(written + 1))
                written += 1
        except BaseException as exc:    # noqa: BLE001 - the writer's death is the failure under test
            died = exc
        finally:
            stop.set()
            for thread in threads:
                thread.join(BOUND_S)
        self.assertIsNone(died, f'the writer died after {written} events beside {READERS} readers: {died!r}')
        self.assertEqual(failures, [])
        self.assertTrue(all(reads), f'a reader never read: {reads}')
        self.assertEqual(self.logged(path), list(range(1, written + 1)))



from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == '__main__':
    unittest.main()
