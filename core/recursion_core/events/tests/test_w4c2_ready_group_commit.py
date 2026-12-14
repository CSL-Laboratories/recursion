"""W4c-2: ``commit_ready`` commits ready-only writes of one rank in groups of at most _GROUP_MAX, each caller returning
only after its group's COMMIT returned.

The evidence: 64 callers released at once each find their own event from a fresh read-only connection the moment
they return; a held store gathers 16 callers into exactly two COMMITs; a group whose COMMIT raises fails every
member with ``CommitUnknown`` and publishes nothing; and a writer process killed at random points never loses a
seq it acknowledged (9 trials).
"""

from __future__ import annotations

import contextlib
import os
import random
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import skipUnless
import pathlib

from recursion_core.events import db as D

BOUND_S = 60.0
POSIX = D.fcntl is not None and hasattr(signal, 'SIGKILL')
CORE = pathlib.Path(__file__).resolve().parents[3]
LOG = 'run:w4c2'
SEED = int(os.environ.get('EVENTS_W4C2_SEED', '20261210'))


def stop_event(i: int, log: str = LOG) -> dict:
    return {'session_id': log, 'run_id': 'w4c2', 'turn_id': None, 'type': 'stop.requested', 'source': 'core',
            'trust': 'trusted', 'payload': {'i': i}}


def fresh_reader(path: str):
    return contextlib.closing(sqlite3.connect(D._reader_uri(path), uri=True))


def interpreter() -> list:
    """This interpreter with the same -X options (the free-threaded build keeps -X gil=0)."""
    options = [f'-X{key}' if value is True else f'-X{key}={value}' for key, value in sys._xoptions.items()]
    return [sys.executable, '-B', *options]


class Counting:
    """Stands in for the writer connection: counts COMMITs and the inserts of each group; may fail COMMITs."""

    def __init__(self, conn, fail_commits_after: int | None = None) -> None:
        self._conn, self._fail_after = conn, fail_commits_after
        self.commits, self.groups, self._inserts = 0, [], 0

    def execute(self, sql, *args):
        if sql.startswith('INSERT INTO event_log'):
            self._inserts += 1
        elif sql == 'COMMIT':
            if self._fail_after is not None and self.commits >= self._fail_after:
                raise sqlite3.OperationalError('disk I/O error')
            result = self._conn.execute(sql, *args)
            self.commits += 1
            self.groups.append(self._inserts)
            self._inserts = 0
            return result
        return self._conn.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._conn, name)


class Asking:
    """Stands in for the helper's lock and counts how many times it was asked for."""

    def __init__(self, lock) -> None:
        self._lock, self._changed, self.asked = lock, threading.Condition(), 0

    def acquire(self, *args, **kwargs):
        with self._changed:
            self.asked += 1
            self._changed.notify_all()
        return self._lock.acquire(*args, **kwargs)

    def release(self):
        self._lock.release()

    def locked(self):
        return self._lock.locked()

    def wait_for_askers(self, count: int) -> bool:
        with self._changed:
            return self._changed.wait_for(lambda: self.asked >= count, BOUND_S)

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()
        return False


class Callers:
    """Threads that each call commit_ready once and record what came back."""

    def __init__(self, case: unittest.TestCase, store, count: int, check=None) -> None:
        self.results: dict = {}
        self.errors: dict = {}
        self.threads = []
        self.barrier = threading.Barrier(count, timeout=BOUND_S)

        def run(i: int) -> None:
            try:
                self.barrier.wait()
                seqs = store.commit_ready([stop_event(i)])
                if check is not None:
                    check(i, seqs)
                self.results[i] = seqs
            except BaseException as exc:    # noqa: BLE001 - reported by the test thread
                self.errors[i] = exc
        for i in range(count):
            thread = threading.Thread(target=run, args=(i,), daemon=True)
            self.threads.append(thread)
            thread.start()
        self._case = case

    def join(self) -> None:
        for thread in self.threads:
            thread.join(BOUND_S)
            self._case.assertFalse(thread.is_alive())


class GroupCommitTest(unittest.TestCase):
    def folder(self) -> str:
        folder = tempfile.mkdtemp(prefix='w4c2-group-')
        self.addCleanup(shutil.rmtree, folder, True)
        return folder

    def store(self):
        store = D.EventStore(os.path.join(self.folder(), 'events.sqlite3')) if POSIX else D.FakeStore()
        self.addCleanup(store.close)
        return store

    def test_sixty_four_stops_are_each_durable_before_they_return(self) -> None:
        store = self.store()
        found = {}

        def check(i, seqs):
            (seq,) = seqs
            with fresh_reader(store.path) as conn:       # a connection of its own, opened after the return
                rows = conn.execute('SELECT event FROM event_log WHERE log_id = ? AND seq = ?', (LOG, seq)).fetchall()
            found[i] = len(rows) == 1 and f'"i":{i}' in rows[0][0]
        callers = Callers(self, store, 64, check)
        callers.join()
        self.assertEqual(callers.errors, {})
        self.assertEqual(sum(found.values()), 64, '64 of 64 durable before the caller returned')
        self.assertEqual(sorted(seq for seqs in callers.results.values() for seq in seqs), list(range(1, 65)))

    def test_a_held_store_gathers_sixteen_stops_into_two_commits(self) -> None:
        store = self.store()
        counting = Counting(store._conn)
        store._conn = counting
        asking = Asking(store._lock)
        store._lock = asking
        entered, release = threading.Event(), threading.Event()

        def holder():
            with store.transaction():
                entered.set()
                release.wait(BOUND_S)
        held = threading.Thread(target=holder, daemon=True)
        held.start()
        self.assertTrue(entered.wait(BOUND_S))
        callers = Callers(self, store, 16)
        self.assertTrue(asking.wait_for_askers(1 + 16))  # every item is queued once its caller asks for the lock
        release.set()
        held.join(BOUND_S)
        callers.join()
        self.assertEqual(callers.errors, {})
        self.assertEqual(counting.groups, [0, 8, 8], 'the held transaction, then two full groups')
        self.assertEqual(sorted(s for seqs in callers.results.values() for s in seqs), list(range(1, 17)))

    def test_groups_never_pass_the_limit_and_one_caller_commits_once(self) -> None:
        store = self.store()
        counting = Counting(store._conn)
        store._conn = counting
        callers = Callers(self, store, 64)
        callers.join()
        self.assertEqual(callers.errors, {})
        self.assertGreaterEqual(counting.commits, 8)
        self.assertLessEqual(max(counting.groups), D._GROUP_MAX)
        self.assertEqual(sum(counting.groups), 64)
        before = counting.commits
        self.assertEqual(store.commit_ready([stop_event(64)]), (65,))
        self.assertEqual(counting.commits - before, 1)
        self.assertEqual(store.commit_ready([]), ())
        self.assertEqual(counting.commits - before, 1, 'nothing to write commits nothing')

    def test_a_group_whose_commit_raises_fails_every_member_and_publishes_nothing(self) -> None:
        store = self.store()
        published = []
        store.subscribe(published.append)
        counting = Counting(store._conn, fail_commits_after=1)     # the holder's COMMIT passes, the group's fails
        store._conn = counting
        asking = Asking(store._lock)
        store._lock = asking
        entered, release = threading.Event(), threading.Event()

        def holder():
            with store.transaction():
                entered.set()
                release.wait(BOUND_S)
        held = threading.Thread(target=holder, daemon=True)
        held.start()
        self.assertTrue(entered.wait(BOUND_S))
        callers = Callers(self, store, 4)
        self.assertTrue(asking.wait_for_askers(1 + 4))
        release.set()
        held.join(BOUND_S)
        callers.join()
        self.assertEqual(callers.results, {})
        self.assertEqual(sorted(callers.errors), [0, 1, 2, 3])
        for error in callers.errors.values():
            self.assertIsInstance(error, D.CommitUnknown)
            self.assertEqual(str(error), 'commit_outcome_unknown')
        self.assertEqual(len({id(error) for error in callers.errors.values()}), 4, 'each member has its own')
        self.assertEqual(published, [])
        with self.assertRaises(D.StoreError) as caught:
            store.commit_ready([stop_event(9)])
        self.assertEqual(str(caught.exception), 'store_failed')
        with fresh_reader(store.path) as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM event_log').fetchone()[0], 0)

    def test_a_failed_commit_of_the_fake_fails_the_group_and_the_store_goes_on(self) -> None:
        store = D.FakeStore()
        self.addCleanup(store.close)
        store.fail_commit = True
        with self.assertRaises(OSError):
            store.commit_ready([stop_event(1), stop_event(2)])
        store.fail_commit = False
        self.assertEqual(store.events, [])
        self.assertEqual(store.commit_ready([stop_event(3), stop_event(4, 'run:other')]), (1, 1))
        self.assertEqual([event['payload']['i'] for event in store.events], [3, 4])

    def test_a_nine_caller_log_burst_lets_an_arriving_stop_run_after_the_first_group(self) -> None:
        store = self.store()
        holder_done = threading.Event()
        first_log_begun = threading.Event()
        stop_waiting = threading.Event()
        tx_log: list = []

        class Recording:
            def __init__(self, conn) -> None:
                self._conn = conn
                self._kinds: list = []

            def execute(self, sql, *args):
                if sql == 'BEGIN IMMEDIATE' and holder_done.is_set() and not first_log_begun.is_set():
                    result = self._conn.execute(sql, *args)
                    first_log_begun.set()
                    stop_waiting.wait(BOUND_S)
                    return result
                if sql.startswith('INSERT INTO event_log') and args:
                    text = args[0][2]
                    self._kinds.append('stop' if '"kind":"stop"' in text else 'log')
                elif sql == 'COMMIT':
                    result = self._conn.execute(sql, *args)
                    if self._kinds:
                        tx_log.append((self._kinds[0], len(self._kinds)))
                        self._kinds = []
                    return result
                return self._conn.execute(sql, *args)

            def __getattr__(self, name):
                return getattr(self._conn, name)

        class Gated:
            """Lets the ninth queued LOG caller take the lock first so its own item sits in the second group."""
            def __init__(self, lock) -> None:
                self._lock = lock
                self._changed = threading.Condition()
                self.early_asked = 0
                self.allow_early = threading.Event()
                self.ninth_asking = threading.Event()
                self.stop_asking = threading.Event()

            def wait_early(self, count: int) -> bool:
                with self._changed:
                    return self._changed.wait_for(lambda: self.early_asked >= count, BOUND_S)

            def acquire(self, *args, **kwargs):
                name = threading.current_thread().name
                if name.startswith('early-log-'):
                    with self._changed:
                        self.early_asked += 1
                        self._changed.notify_all()
                    self.allow_early.wait(BOUND_S)
                elif name == 'ninth-log':
                    self.ninth_asking.set()
                elif name == 'arriving-stop':
                    self.stop_asking.set()
                return self._lock.acquire(*args, **kwargs)

            def release(self):
                self._lock.release()

            def locked(self):
                return self._lock.locked()

            def __enter__(self):
                self.acquire()
                return self

            def __exit__(self, *exc):
                self.release()
                return False

        store._conn = Recording(store._conn)
        gated = Gated(store._lock)
        store._lock = gated
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        self.addCleanup(stop_waiting.set)
        self.addCleanup(gated.allow_early.set)

        def holder():
            with store.transaction():
                entered.set()
                release.wait(BOUND_S)
                holder_done.set()

        held = threading.Thread(target=holder, name='holder', daemon=True)
        held.start()
        self.assertTrue(entered.wait(BOUND_S))

        results: dict = {}
        errors: dict = {}

        def log_caller(idx: int, name: str):
            try:
                ev = {'session_id': LOG, 'run_id': 'w4c2', 'turn_id': None, 'type': 'stop.requested',
                      'source': 'core', 'trust': 'trusted', 'payload': {'kind': 'log', 'i': idx}}
                results[name] = store.commit_ready([ev], priority='log')
            except BaseException as exc:  # noqa: BLE001 - reported on test thread
                errors[name] = exc

        early_threads = []
        for idx in range(D._GROUP_MAX):
            name = f'early-log-{idx}'
            t = threading.Thread(target=log_caller, args=(idx, name), name=name, daemon=True)
            early_threads.append(t)
            t.start()
        self.assertTrue(gated.wait_early(D._GROUP_MAX))

        ninth = threading.Thread(target=log_caller, args=(D._GROUP_MAX, 'ninth-log'), name='ninth-log', daemon=True)
        ninth.start()
        self.assertTrue(gated.ninth_asking.wait(BOUND_S))

        def stop_caller():
            try:
                ev = {'session_id': LOG, 'run_id': 'w4c2', 'turn_id': None, 'type': 'stop.requested',
                      'source': 'core', 'trust': 'trusted', 'payload': {'kind': 'stop', 'i': 99}}
                results['arriving-stop'] = store.commit_ready([ev], priority='stop')
            except BaseException as exc:  # noqa: BLE001 - reported on test thread
                errors['arriving-stop'] = exc

        release.set()
        held.join(BOUND_S)
        self.assertTrue(first_log_begun.wait(BOUND_S))
        stop_thread = threading.Thread(target=stop_caller, name='arriving-stop', daemon=True)
        stop_thread.start()
        self.assertTrue(gated.stop_asking.wait(BOUND_S))
        stop_waiting.set()
        gated.allow_early.set()

        for t in (*early_threads, ninth, stop_thread):
            t.join(BOUND_S)
            self.assertFalse(t.is_alive(), t.name)
        self.assertEqual(errors, {})
        self.assertEqual(len(results), D._GROUP_MAX + 2)
        self.assertEqual(tx_log, [('log', D._GROUP_MAX), ('stop', 1), ('log', 1)])
        self.assertEqual(store._waiting, [0, 0, 0])
        self.assertFalse(store._lock.locked())

    def test_an_interruption_right_after_group_begin_rolls_back_and_leaves_the_store_usable(self) -> None:
        store = self.store()
        real_conn = store._conn
        armed = [True]

        class InterruptAfterBegin:
            def execute(self, sql, *args):
                result = real_conn.execute(sql, *args)
                if sql == 'BEGIN IMMEDIATE' and armed[0]:
                    armed[0] = False
                    raise KeyboardInterrupt('interrupt right after BEGIN')
                return result

            def __getattr__(self, name):
                return getattr(real_conn, name)

        store._conn = InterruptAfterBegin()
        with self.assertRaises(KeyboardInterrupt):
            store.commit_ready([stop_event(1)])
        self.assertFalse(real_conn.in_transaction, 'open transaction left behind after BEGIN interruption')
        self.assertEqual(store._open_count, 0)
        self.assertFalse(store._lock.locked())
        self.assertEqual(store._waiting, [0, 0, 0])
        self.assertFalse(D.in_transaction())
        self.assertEqual(store._ready[0], D.collections.deque())
        # Next ready write and regular transaction both succeed without nested-transaction OperationalError.
        self.assertEqual(store.commit_ready([stop_event(2)]), (1,))
        with store.transaction() as tx:
            self.assertEqual(tx.append(stop_event(3)), 2)

    def test_bad_input_is_refused_before_it_joins_a_group(self) -> None:
        store = D.FakeStore()
        self.addCleanup(store.close)
        for events, error in (([{'type': 'nope'}], ValueError), ({'a': 1}, TypeError), ('x', TypeError),
                              ([dict(stop_event(1), seq=3)], ValueError)):
            with self.subTest(events=events), self.assertRaises(error):
                store.commit_ready(events)
        with self.assertRaises(TypeError):
            store.commit_ready([stop_event(1)], priority='urgent')
        with store.transaction():
            with self.assertRaises(D.StoreError) as caught:
                store.commit_ready([stop_event(1)])
            self.assertEqual(str(caught.exception), 'nested_transaction')
        self.assertEqual(store._ready, (D.collections.deque(), D.collections.deque(), D.collections.deque()))
        self.assertEqual(store.commit_ready([stop_event(1)], priority='log'), (1,))
        store.close()
        with self.assertRaises(D.StoreError) as caught:
            store.commit_ready([stop_event(2)])
        self.assertEqual(str(caught.exception), 'store_closed')
        self.assertEqual(store._ready[0], D.collections.deque())


@skipUnless(POSIX, 'the crash cut kills a real store with SIGKILL semantics (os._exit) on POSIX')
class CrashCutTest(unittest.TestCase):
    def test_a_killed_writer_never_loses_an_acknowledged_seq(self) -> None:
        rng = random.Random(SEED)
        for trial in range(9):
            with self.subTest(trial=trial):
                folder = tempfile.mkdtemp(prefix='w4c2-crash-')
                self.addCleanup(shutil.rmtree, folder, True)
                path = os.path.join(folder, 'events.sqlite3')
                stop_after = rng.randrange(3, 120)
                argv = [*interpreter(), '-m', 'recursion_core.events.tests.w4c2_crash_child', path, '4',
                        str(stop_after), str(SEED + trial)]
                run = subprocess.run(argv, capture_output=True, text=True, timeout=BOUND_S * 4,
                                     env=dict(os.environ, PYTHONPATH=str(CORE)))
                self.assertEqual(run.returncode, 9, run.stderr)
                acked = [int(line.split()[1]) for line in run.stdout.splitlines() if line.startswith('acked ')]
                self.assertGreaterEqual(len(acked), stop_after)
                store = D.EventStore(path)
                try:
                    self.assertEqual(store._conn.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
                    seqs = [seq for (seq,) in store._conn.execute('SELECT seq FROM event_log ORDER BY seq')]
                finally:
                    store.close()
                self.assertTrue(set(acked) <= set(seqs), sorted(set(acked) - set(seqs)))
                self.assertEqual(seqs, list(range(1, len(seqs) + 1)), 'gapless')



from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == '__main__':
    unittest.main()
