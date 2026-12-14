"""W4c-2: owners are admitted to the one writer STOP > STATE > LOG.

No lower-rank BEGIN starts while a higher-rank caller waits, and a caller that got the helper's lock while a
higher-rank one arrived gives it back first. Every wait here is on an event or a barrier; nothing sleeps.
"""

from __future__ import annotations

import threading
import unittest

from recursion_core.events import db as D

BOUND_S = 60.0          # only ends a wait that would otherwise never end; it never decides a pass


class Instrumented:
    """Stands in for the helper's lock: counts who asks, records each acquire and release by thread name, and can
    run a one-shot hook of a named thread just before (``before``) or just after (``after``) its acquire."""

    def __init__(self, lock) -> None:
        self._lock, self._changed = lock, threading.Condition()
        self.asked, self.calls = 0, []
        self.before: dict = {}
        self.after: dict = {}

    def acquire(self, *args, **kwargs):
        name = threading.current_thread().name
        with self._changed:
            self.asked += 1
            self.calls.append((name, 'acquire'))
            self._changed.notify_all()
        hook = self.before.pop(name, None)
        if hook is not None:
            hook()
        got = self._lock.acquire(*args, **kwargs)
        hook = self.after.pop(name, None)
        if hook is not None:
            hook()
        return got

    def release(self):
        with self._changed:
            self.calls.append((threading.current_thread().name, 'release'))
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


class AdmissionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.store = D.FakeStore()
        self.addCleanup(self.store.close)
        self.lock = Instrumented(self.store._lock)
        self.store._lock = self.lock
        self.order: list = []
        self.threads: list = []
        self.errors: list = []

    def start(self, name: str, priority: str) -> threading.Thread:
        def run():
            try:
                with self.store.transaction(priority=priority):
                    self.order.append(name)
            except BaseException as exc:    # noqa: BLE001 - reported by the test thread
                self.errors.append((name, exc))
        thread = threading.Thread(target=run, name=name, daemon=True)
        self.threads.append(thread)
        thread.start()
        return thread

    def hold(self):
        """A 'state' transaction held open on its own thread until the returned event is set."""
        entered, release = threading.Event(), threading.Event()

        def run():
            with self.store.transaction():
                entered.set()
                release.wait(BOUND_S)
        thread = threading.Thread(target=run, name='holder', daemon=True)
        thread.start()
        self.assertTrue(entered.wait(BOUND_S))
        self.threads.append(thread)
        return release

    def finish(self) -> None:
        for thread in self.threads:
            thread.join(BOUND_S)
            self.assertFalse(thread.is_alive(), thread.name)
        self.assertEqual(self.errors, [])
        self.assertEqual(self.store._waiting, [0, 0, 0])
        self.assertFalse(self.store._lock.locked())

    def test_a_stop_that_arrives_after_a_log_write_begins_first(self) -> None:
        release = self.hold()
        self.start('log', 'log')
        self.assertTrue(self.lock.wait_for_askers(2))
        self.start('stop', 'stop')
        self.assertTrue(self.lock.wait_for_askers(3))
        release.set()
        self.finish()
        self.assertEqual(self.order, ['stop', 'log'])

    def test_nine_waiters_are_admitted_stop_then_state_then_log(self) -> None:
        release = self.hold()
        asked = 1
        for priority in ('log', 'state', 'stop'):
            for index in range(3):
                self.start(f'{priority}-{index}', priority)
            asked += 3
            self.assertTrue(self.lock.wait_for_askers(asked))
        release.set()
        self.finish()
        self.assertEqual([name.split('-')[0] for name in self.order], ['stop'] * 3 + ['state'] * 3 + ['log'] * 3)

    def test_a_log_waiter_that_got_the_lock_gives_it_back_to_a_stop(self) -> None:
        log_in, go_log, log_got, stop_in = (threading.Event() for _ in range(4))
        self.lock.before['log'] = lambda: (log_in.set(), go_log.wait(BOUND_S))
        self.lock.after['log'] = log_got.set
        self.lock.before['stop'] = lambda: (stop_in.set(), log_got.wait(BOUND_S))
        self.start('log', 'log')
        self.assertTrue(log_in.wait(BOUND_S))      # the log waiter passed its turn and is asking for the lock
        self.start('stop', 'stop')
        self.assertTrue(stop_in.wait(BOUND_S))     # the stop waiter is counted and asks for the lock after it
        go_log.set()
        self.finish()
        self.assertEqual(self.order, ['stop', 'log'])
        log_calls = [call for name, call in self.lock.calls if name == 'log']
        self.assertEqual(log_calls, ['acquire', 'release', 'acquire', 'release'], 'the first release gives it back')

    def test_an_unknown_priority_is_refused_and_an_interruption_leaves_nothing_counted(self) -> None:
        for priority in ('urgent', 'STOP', None, 0, b'stop'):
            with self.subTest(priority=priority), self.assertRaises(TypeError):
                self.store.transaction(priority=priority)

        class Interrupting(threading.Condition):
            def wait_for(self, predicate, timeout=None):
                raise KeyboardInterrupt
        self.store._turns = Interrupting(threading.Lock())
        with self.assertRaises(KeyboardInterrupt):
            with self.store.transaction(priority='log'):
                self.fail('no transaction begins')
        self.assertEqual(self.store._waiting, [0, 0, 0])
        self.assertFalse(self.store._lock.locked())
        self.store._turns = threading.Condition(threading.Lock())

        def interrupted():
            raise KeyboardInterrupt
        self.lock.before[threading.current_thread().name] = interrupted
        with self.assertRaises(KeyboardInterrupt):
            with self.store.transaction(priority='stop'):
                self.fail('no transaction begins')
        self.assertEqual(self.store._waiting, [0, 0, 0])
        self.assertFalse(self.store._lock.locked())
        with self.store.transaction(priority='log') as tx:
            tx.append({'session_id': 'run:w4c2', 'run_id': 'w4c2', 'turn_id': None, 'type': 'stop.requested',
                       'source': 'core', 'trust': 'trusted', 'payload': {}})
        self.assertEqual(len(self.store.events), 1)

    def test_a_caller_that_names_no_priority_asks_for_the_lock_once(self) -> None:
        release = self.hold()
        self.start('plain', 'state')
        self.assertTrue(self.lock.wait_for_askers(2))
        release.set()
        self.finish()
        self.assertEqual([call for name, call in self.lock.calls if name == 'plain'], ['acquire', 'release'])
        before = self.lock.asked
        with self.store.transaction():
            pass
        self.assertEqual(self.lock.asked - before, 1)


if __name__ == '__main__':
    unittest.main()
