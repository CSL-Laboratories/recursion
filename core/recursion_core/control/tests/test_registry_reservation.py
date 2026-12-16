"""D45 A.3: a durable registry persists with its in-memory lock released, and stays exactly as strict as before.

Every order is made by threading.Event; a short join only looks whether a thread is still waiting. Run by itself:
python3 core/recursion_core/control/tests/test_registry_reservation.py
"""

from __future__ import annotations

import threading
import unittest
from types import SimpleNamespace

from recursion_core.control.registry import (InMemoryRunRegistry, PersistOutcomeUnknown, RegistryFailed,
                                             StaleGeneration)

WAIT = 10.0


def record(run_id: str, key: str | None = None, **more) -> dict:
    rec = {'run_id': run_id, 'tenant': 't1', 'engine': 'claude_code', 'state': 'starting', 'cgroup': None,
           'start_key': None if key is None else {'client_key': key, 'engine': 'claude_code', 'prompt_sha256': '0' * 64}}
    rec.update(more)
    return rec


class Gated(InMemoryRunRegistry):
    """A durable registry whose ``_persist`` can be parked, made to fail, or made to answer 'unknown'."""

    _persists = True

    def __init__(self) -> None:
        super().__init__()
        self._init_reservations()
        self.persisted, self.poisoned = [], 0
        self.park = None            # (entered, release) events
        self.fail_with = None

    def _persist(self, rec: dict) -> None:
        if self.park is not None:
            entered, release = self.park
            entered.set()
            assert release.wait(WAIT)
        if self.fail_with is not None:
            raise self.fail_with
        self.persisted.append(rec['run_id'])

    def _on_poisoned(self) -> None:
        self.poisoned += 1


def in_thread(fn, *args):
    box = {}

    def run() -> None:
        try:
            box['value'] = fn(*args)
        except BaseException as exc:  # noqa: BLE001 - handed to the test
            box['error'] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, box


class TheInMemoryPathIsAsItWas(unittest.TestCase):
    def test_a_registry_that_does_not_persist_runs_todays_bodies(self) -> None:
        self.assertIs(False, InMemoryRunRegistry._persists)
        registry = InMemoryRunRegistry()
        seen, both = [], threading.Barrier(2, timeout=WAIT)

        def gate(snapshot):
            seen.append(snapshot['run_id'])
            both.wait()                                       # two writers reach the gate together, as before

        registry.commit_gate = gate
        first = in_thread(registry.put, record('r1'))
        second = in_thread(registry.put, record('r2'))
        for thread, _box in (first, second):
            thread.join(WAIT)
        self.assertEqual({'r1', 'r2'}, set(seen))
        self.assertEqual(['r1', 'r2'], [rec['run_id'] for rec in registry.list()])


class TheLockIsReleasedWhileAWritePersists(unittest.TestCase):
    def test_reads_of_every_run_answer_while_a_write_is_parked(self) -> None:
        registry = Gated()
        registry.put(record('r0'))
        registry.park = (threading.Event(), threading.Event())
        writer, box = in_thread(registry.put, record('r1'))
        self.assertTrue(registry.park[0].wait(WAIT))
        reader, got = in_thread(lambda: (registry.get('r0'), [r['run_id'] for r in registry.list()]))
        reader.join(WAIT)
        self.assertFalse(reader.is_alive(), 'a read waited behind a write that was persisting')
        self.assertEqual(['r0'], got['value'][1])               # the parked write is not visible before it is durable
        registry.park[1].set()
        writer.join(WAIT)
        self.assertEqual(['r0', 'r1'], [r['run_id'] for r in registry.list()])

    def test_two_writers_of_one_run_still_go_one_at_a_time(self) -> None:
        registry = Gated()
        stored = registry.put(record('r1'))
        entered, release = threading.Event(), threading.Event()
        registry.park = (entered, release)
        first, _first_box = in_thread(registry.put, dict(stored, state='running'))
        self.assertTrue(entered.wait(WAIT))
        registry.park = None                                  # the first writer holds its own events
        second, second_box = in_thread(registry.put, dict(stored, state='start_failed'))
        second.join(0.2)                                      # only looks: the order itself is the events'
        self.assertTrue(second.is_alive(), 'the second writer of the run did not wait for the first')
        release.set()
        first.join(WAIT)
        second.join(WAIT)
        self.assertIsInstance(second_box.get('error'), StaleGeneration)   # it compared against the installed copy
        self.assertEqual('running', registry.get('r1')['state'])


class FailuresAndPoison(unittest.TestCase):
    def test_a_definite_failure_leaves_memory_as_it_was_and_the_next_writer_proceeds(self) -> None:
        registry = Gated()
        stored = registry.put(record('r1'))
        registry.fail_with = OSError('disk')
        with self.assertRaises(OSError):
            registry.put(dict(stored, state='running'))
        self.assertEqual('starting', registry.get('r1')['state'])
        registry.fail_with = None
        self.assertEqual('running', registry.put(dict(stored, state='running'))['state'])
        self.assertEqual(0, registry.poisoned)

    def test_an_unknown_outcome_poisons_once_and_every_later_write_refuses(self) -> None:
        registry = Gated()
        stored = registry.put(record('r1'))
        registry.fail_with = PersistOutcomeUnknown('publish_outcome_unknown')
        with self.assertRaises(PersistOutcomeUnknown):
            registry.put(dict(stored, state='running'))
        registry.fail_with = None
        for attempt in (lambda: registry.put(record('r2')), lambda: registry.put(dict(stored, state='running')),
                        lambda: registry.find_start('t1', 'k'), lambda: registry.reap_orphans(lambda pid: True)):
            with self.assertRaises(RegistryFailed):
                attempt()
        self.assertEqual(1, registry.poisoned)

    def test_an_install_that_fails_after_a_persist_poisons_and_never_unreserves(self) -> None:
        registry = Gated()
        stored = registry.put(record('r1'))
        real = InMemoryRunRegistry._install_locked

        def broken(self_, run_id, token, staged):
            raise RuntimeError('interrupted inside install')

        InMemoryRunRegistry._install_locked = broken
        try:
            with self.assertRaises(RuntimeError):
                registry.put(dict(stored, state='running'))
        finally:
            InMemoryRunRegistry._install_locked = real
        self.assertEqual(['r1', 'r1'], registry.persisted)   # the second write is durable ...
        self.assertEqual('starting', registry.get('r1')['state'])   # ... and memory never caught up: so, poisoned
        with self.assertRaises(RegistryFailed):
            registry.put(dict(stored, state='running'))
        self.assertEqual(1, registry.poisoned)


class StartsJoinsAndReaps(unittest.TestCase):
    def park(self, registry):
        entered, release = threading.Event(), threading.Event()
        registry.park = (entered, release)
        return entered, release

    def test_a_second_start_with_the_same_key_waits_for_the_first_and_answers_it(self) -> None:
        registry = Gated()
        entered, release = self.park(registry)
        first, _ = in_thread(registry.put, record('r1', key='k'))
        self.assertTrue(entered.wait(WAIT))
        finder, found = in_thread(registry.find_start, 't1', 'k')
        finder.join(0.2)
        self.assertTrue(finder.is_alive(), 'find_start answered before the first start was durable')
        release.set()
        first.join(WAIT)
        finder.join(WAIT)
        self.assertEqual('r1', found['value']['run_id'])

    def test_when_the_first_start_fails_the_second_finds_nothing(self) -> None:
        registry = Gated()
        entered, release = self.park(registry)
        registry.fail_with = OSError('disk')
        first, first_box = in_thread(registry.put, record('r1', key='k'))
        self.assertTrue(entered.wait(WAIT))
        finder, found = in_thread(registry.find_start, 't1', 'k')
        release.set()
        first.join(WAIT)
        finder.join(WAIT)
        self.assertIsInstance(first_box.get('error'), OSError)
        self.assertIsNone(found['value'])

    def test_a_join_of_the_same_member_writes_nothing_and_a_new_member_bumps_the_generation(self) -> None:
        registry = Gated()
        stored = registry.put(record('r1', state='running', cgroup='/a/recursion-run-r1.service'))
        joined = registry.join_member('r1', stored['generation'], 'm1', 101)
        writes = len(registry.persisted)
        again = registry.join_member('r1', joined['generation'], 'm1', 101)
        self.assertEqual((writes, joined['generation']), (len(registry.persisted), again['generation']))
        self.assertEqual([{'member_id': 'm1', 'pid': 101}], again['members'])

    def test_a_reap_skips_a_run_with_a_write_in_flight_and_reaps_it_on_the_next_pass(self) -> None:
        registry = Gated()
        for run_id in ('r1', 'r2'):
            stored = registry.put(record(run_id, state='running', cgroup=f'/a/recursion-run-{run_id}.service'))
            registry.join_member(run_id, stored['generation'], 'm1', 7)
        current = registry.get('r1')
        entered, release = self.park(registry)
        writer, _ = in_thread(registry.put, dict(current, state='running'))
        self.assertTrue(entered.wait(WAIT))
        registry.park = None
        reaped = registry.reap_orphans(lambda pid: False)
        self.assertEqual(['r2'], [item['run_id'] for item in reaped])
        release.set()
        writer.join(WAIT)
        self.assertEqual(['r1'], [item['run_id'] for item in registry.reap_orphans(lambda pid: False)])


class TheDaemonsRegistry(unittest.TestCase):
    def test_publish_outcome_unknown_poisons_and_trips_the_daemon_registrys_latch(self) -> None:
        from recursion_core.daemon import PublishOutcomeUnknown
        from recursion_core.daemon.control_adapter import DurableRunRegistry

        failed = []

        def put(run_id, text):
            raise PublishOutcomeUnknown(5, 'publish_outcome_unknown')

        store = SimpleNamespace(control_all=lambda: [], control_put=put, fail=failed.append)
        registry = DurableRunRegistry(store)
        self.assertIs(True, registry._persists)
        with self.assertRaises(PersistOutcomeUnknown):
            registry.put(record('r1'))
        self.assertEqual(['registry_failed'], failed)
        with self.assertRaises(RegistryFailed):
            registry.put(record('r2'))


class AStartKeyIsHeldUntilItsFirstRunSettles(unittest.TestCase):
    def test_a_second_run_of_one_start_key_waits_behind_the_first_and_find_start_keeps_waiting(self) -> None:
        registry = Gated()
        entered, release = threading.Event(), threading.Event()
        registry.park = (entered, release)
        first = in_thread(registry.put, record('r1', key='k'))
        self.assertTrue(entered.wait(WAIT))
        registry.park = None
        registry.fail_with = OSError('disk')               # a definite failure, were the second run to persist now
        second = in_thread(registry.put, record('r2', key='k'))
        second[0].join(0.3)
        self.assertTrue(second[0].is_alive(), second[1])    # it waits behind r1 instead of persisting
        self.assertEqual({('t1', 'k'): 'r1'}, registry._reserved_starts)
        finder = in_thread(registry.find_start, 't1', 'k')
        finder[0].join(0.3)
        self.assertTrue(finder[0].is_alive(), finder[1])    # still waiting on r1, not None early
        registry.fail_with = None
        release.set()
        for thread, _box in (first, second, finder):
            thread.join(WAIT)
            self.assertFalse(thread.is_alive())
        self.assertNotIn('error', first[1])
        self.assertEqual('r1', finder[1]['value']['run_id'])
        self.assertEqual({}, registry._reserved_starts)


if __name__ == '__main__':
    unittest.main()
