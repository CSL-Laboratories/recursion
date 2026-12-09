"""CSL-941, CSL-942, CSL-943: the plugin's turn, the bound on the daemon's own time, and the names a long life keeps.

* CSL-941: a call that ends its host gives the kill under the plugin's turn and proves the end once that turn is let
  go: the plugin's next call is answered while the proof still reads the system, and the call that ended the host
  still returns only after its proof.
* CSL-942: a core request that never returns still ends the call at plugin_host.call_daemon_time_max_s, with the
  row's words, and the thread of that request ends once it returns; with no bound (or one no clock reaches) the
  request runs in the call's own thread, as before. ``_within`` itself: a value or an exception in time is handed
  back, a bound already spent runs nothing.
* CSL-943: a unit the system has shown ended is no longer kept as this life's; a running one, and one whose Stop is
  unconfirmed, are kept until the system shows them ended.

Every host here is a thread of the test on a copy of the host's end of the channel; no unit, no process and no
plugin code is started. Everything lives in one temporary folder of the test's own.
"""
from __future__ import annotations

import logging
import threading
import time
import unittest

from recursion_core.daemon import host_units
from recursion_core.daemon.tests import test_host_start as hs
from recursion_core.daemon.tests import test_host_stop_proof as sp
from recursion_core.daemon.tests import test_host_unit_calls as tc

JOIN_S = hs.JOIN_S
PROOF_S = 4.0  # the Stop bound of the turn test: its held proof reads that long at most (a test figure)
MOST_S = 0.6   # the bound on the daemon's own time in the core request tests (a test figure)


class HeldProof(tc.Hosts):
    """tc.Hosts whose read of the FIRST host's unit after its kill waits until the test lets it go (at most the read's
    own bound): a proof still reading the system. Each kill notes whether the plugin's turn was held."""

    def __init__(self, test, modes):
        super().__init__(test, modes)
        self.reading, self.go, self.units, self.kill_under_turn = threading.Event(), threading.Event(), None, []
        test.addCleanup(self.go.set)

    def kill_cgroup(self, group, unit):
        if self.units is not None:
            self.kill_under_turn.append(self.units._turns['stand.in'].locked())
        return super().kill_cgroup(group, unit)

    def unit_states(self, units, timeout_s):
        if self.started and self.started[0] in units:
            self.reading.set()
            self.go.wait(min(timeout_s, hs.CHILD_LIMIT_S))
        return super().unit_states(units, timeout_s)


class HangingCore:
    """The core service whose answer waits until the test lets it go: a core request that does not return."""

    def __init__(self, test):
        self.go, self.threads = threading.Event(), []
        test.addCleanup(self.go.set)

    def client_for(self, plugin_id):
        def answer(request):
            self.threads.append(threading.current_thread())
            self.go.wait(hs.CHILD_LIMIT_S)
            return b'{}'
        return answer


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class TheProofOfAnEndedHostHoldsNoTurn(tc._Units):
    def test_the_next_call_is_answered_while_the_ended_hosts_proof_still_reads(self):
        hosts = HeldProof(self, ['hang', 'answers'])
        units = self.units(hosts, call_deadline_s=0.3, start_deadline_s=5, stop_confirm_s=PROOF_S)
        hosts.units = units
        units.start('stand.in', *hs.package(hs.POLITE))
        with self.assertLogs(host_units.log, logging.ERROR):
            ending, first = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
            self.assertTrue(hosts.reading.wait(JOIN_S), 'the ended host was never proven')
            answering, second = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'next'}))
            answering.join(PROOF_S / 2)
            alive, still_proving = answering.is_alive(), ending.is_alive()
            hosts.go.set()
            for thread in (ending, answering):
                thread.join(JOIN_S)
        self.assertFalse(alive, "the plugin's next call waited behind the proof of the host the first call ended")
        self.assertEqual((second['value']['type'], second['value']['value']), ('result', 2))
        self.assertTrue(still_proving, 'the call that ended its host went on before its proof')
        self.assertEqual(first['error'].reason, 'timed_out')
        self.assertEqual(hosts.kill_under_turn[:1], [True])  # the kill itself is still given under the turn


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class ACoreRequestThatDoesNotReturnMeetsTheBound(tc._Units):
    def test_the_call_ends_timed_out_at_the_bound_with_the_row_named(self):
        hosts, core = tc.Hosts(self, ['core']), HangingCore(self)
        units = self.units(hosts, core, call_deadline_s=5, start_deadline_s=5, call_daemon_time_max_s=MOST_S)
        units.start('stand.in', *hs.package(hs.POLITE))
        thread, box = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
        thread.join(MOST_S + JOIN_S)
        alive = thread.is_alive()
        core.go.set()  # the request returns now, so no thread of the test is left waiting on it
        thread.join(JOIN_S)
        self.assertFalse(alive, "the call waited on a core request past its bound on the daemon's time")
        self.assertGreaterEqual(box['took'], MOST_S)
        caught = box['error']
        self.assertEqual(caught.reason, 'timed_out')
        self.assertIn("the daemon's own time on this host's requests passed its bound of 0.6 s "
                      '(plugin_host.call_daemon_time_max_s)', caught.detail)
        self.assertEqual(units.degraded, {'stand.in': 1})
        self.assertEqual(len(core.threads), 1)
        self.assertIsNot(core.threads[0], thread)
        core.threads[0].join(JOIN_S)
        self.assertFalse(core.threads[0].is_alive(), 'the thread of the dropped request did not end once it returned')

    def test_with_no_bound_the_core_request_runs_in_the_calls_own_thread(self):
        hosts, core = tc.Hosts(self, ['core']), HangingCore(self)
        core.go.set()  # answers at once
        units = self.units(hosts, core, call_deadline_s=5, start_deadline_s=5, call_daemon_time_max_s=None)
        units.start('stand.in', *hs.package(hs.POLITE))
        thread, box = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
        thread.join(JOIN_S)
        self.assertEqual((box['value']['type'], box['value']['value']), ('result', 1))
        self.assertEqual(core.threads, [thread])

    def test_a_bound_no_clock_reaches_runs_the_core_request_in_the_calls_own_thread(self):
        hosts, core = tc.Hosts(self, ['core']), HangingCore(self)
        core.go.set()  # answers at once
        units = self.units(hosts, core, call_deadline_s=5, start_deadline_s=5, call_daemon_time_max_s=10 ** 400)
        units.start('stand.in', *hs.package(hs.POLITE))
        thread, box = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
        thread.join(JOIN_S)
        self.assertEqual((box['value']['type'], box['value']['value']), ('result', 1))
        self.assertEqual(core.threads, [thread])


class TheBoundedWait(unittest.TestCase):
    def test_a_value_in_time_is_handed_back_from_a_thread_of_its_own(self):
        ran = []
        self.assertEqual(host_units._within(lambda: ran.append(threading.current_thread()) or 7, JOIN_S), (True, 7))
        self.assertEqual(len(ran), 1)
        self.assertIsNot(ran[0], threading.current_thread())

    def test_what_the_work_raises_in_time_is_raised_here(self):
        def work():
            raise LookupError('raised in the thread of the work')
        with self.assertRaisesRegex(LookupError, 'raised in the thread of the work'):
            host_units._within(work, JOIN_S)

    def test_a_bound_already_spent_runs_nothing(self):
        ran = []
        for seconds in (0.0, -1.0):
            self.assertEqual(host_units._within(lambda: ran.append(1), seconds), (False, None))
        self.assertEqual(ran, [])

    def test_no_bound_runs_the_work_in_this_thread(self):
        ran = []
        self.assertEqual(host_units._within(lambda: ran.append(threading.current_thread()) or 'v', None), (True, 'v'))
        self.assertEqual(ran, [threading.current_thread()])

    def test_work_past_the_bound_is_dropped_and_its_thread_ends_when_it_returns(self):
        go, started, ran = threading.Event(), threading.Event(), []
        self.addCleanup(go.set)

        def work():
            ran.append(threading.current_thread())
            started.set()
            go.wait(hs.CHILD_LIMIT_S)
            return 'late'
        began = time.monotonic()
        self.assertEqual(host_units._within(work, MOST_S), (False, None))
        self.assertGreaterEqual(time.monotonic() - began, MOST_S)
        self.assertTrue(started.wait(JOIN_S), 'the work never ran')
        go.set()
        ran[0].join(JOIN_S)
        self.assertFalse(ran[0].is_alive(), 'the thread of the dropped work did not end once it returned')


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class TheNamesALongLifeKeeps(hs._Folder):
    def units(self, system, **options):
        options.setdefault('stop_confirm_s', sp.SHORT)
        options.setdefault('stop_confirm_poll_s', sp.POLL)
        units = host_units.PluginHostUnits(system, self.state, hs.StandInCore(), python='/stand-in/python', **options)
        self.addCleanup(units.close)
        return units

    def test_a_unit_shown_ended_is_no_longer_kept_as_this_lifes(self):
        system = sp.FakeSystem(self)
        units = self.units(system)
        made = []
        for _ in range(3):
            made.append(units.start('stand.in', *hs.package(hs.POLITE)).unit)
            units.stop('stand.in')
        self.assertEqual(len(set(made)), 3)
        self.assertEqual(units._made, set())

    def test_a_running_unit_and_an_unconfirmed_one_are_kept_until_shown_ended(self):
        system = sp.FakeSystem(self, after_kill=sp.RESTARTING, after_stop=sp.RESTARTING)
        units = self.units(system)
        host = units.start('stand.in', *hs.package(hs.POLITE))
        self.assertEqual(units._made, {host.unit})  # running: a sweep leaves it alone
        with self.assertLogs(host_units.log, logging.ERROR):
            units.stop('stand.in')
        self.assertEqual(units._made, {host.unit})  # not shown ended: still left alone
        system.states[host.unit] = sp.GONE
        units.status()
        self.assertEqual(units._made, set())

    def test_a_sweep_after_the_unit_was_shown_ended_stops_nothing_of_it(self):
        system = sp.FakeSystem(self)
        units = self.units(system)
        unit = units.start('stand.in', *hs.package(hs.POLITE)).unit
        units.stop('stand.in')
        system.listed = [unit]
        self.assertEqual(units.sweep_strays(), [])
        self.assertEqual(system.stops, [])


if __name__ == '__main__':
    unittest.main()
