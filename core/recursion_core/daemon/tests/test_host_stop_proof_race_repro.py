"""Stop must prove every host it saw, including one another caller kills after the snapshot."""

import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

if sys.platform.startswith('linux'):
    from recursion_core.daemon import host_units as h
    from recursion_core.daemon.tests import test_host_stop_proof as proof


@unittest.skipUnless(sys.platform.startswith('linux'), 'the launcher is Linux only')
class StopProofRaceTests(unittest.TestCase):
    def make_host(self, system, *, starting=False):
        state = self.enterContext(tempfile.TemporaryDirectory())
        units = h.PluginHostUnits(system, state, None, stop_confirm_s=5, stop_confirm_poll_s=0.125)
        host = h.HostUnit('plugin', proof.UNIT, mock.Mock(), mock.Mock(), None)
        host.group = '/stand-in.slice/' + host.unit
        if starting:
            units._starting[host.plugin_id] = host
        else:
            host.life = h.RUNNING
            units._units[host.plugin_id] = host
        return units, host

    def race(self, units, host, stop, method, on_wait, *, advance=None):
        # Start the competing caller only once Stop has released the snapshot lock.
        entered, release = threading.Event(), threading.Event()
        winner = None
        operation = getattr(units._manager, method)
        kill, wait = units._kill, host._kill_done.wait

        def pause(*args, **kwargs):
            entered.set()
            if not release.wait(10):
                raise TimeoutError('winner was never released')
            return operation(*args, **kwargs)

        def compete(candidate, shown=None, deadline=None):
            nonlocal winner
            self.assertIs(candidate, host)
            self.assertNotIn(host.unit, units._ending)
            self.assertFalse(host.ended)
            self.assertIsNotNone(deadline)
            winner = pool.submit(kill, host)
            self.assertTrue(entered.wait(5))
            self.assertTrue(host.ended)
            if advance:
                advance(1)  # Part of the shared budget has already elapsed.
            result = kill(candidate, shown, deadline=deadline)
            self.assertIs(result, False)
            return result

        def observe_wait(timeout):
            self.assertTrue(units._lock.acquire(blocking=False))
            units._lock.release()
            return on_wait(timeout, release, wait)

        with (ThreadPoolExecutor(max_workers=1) as pool,
              mock.patch.object(units._manager, method, side_effect=pause) as operation_mock,
              mock.patch.object(host._kill_done, 'wait', side_effect=observe_wait) as waited,
              mock.patch.object(units, '_kill', side_effect=compete) as loser,
              mock.patch.object(units, '_confirm_all', wraps=units._confirm_all) as confirm):
            try:
                self.assertEqual(stop(), [])
                self.assertEqual(host._kill_done.is_set(), release.is_set())
            finally:
                release.set()
            loser.assert_called_once()
            self.assertIs(winner.result(timeout=5), True)
            waited.assert_called_once()
            operation_mock.assert_called_once()
            confirm.assert_called_once_with([host], loser.call_args.kwargs['deadline'])
        self.assertTrue(host._kill_done.is_set())

    def check_close(self, starting):
        system = proof.FakeSystem(self)
        units, host = self.make_host(system, starting=starting)

        def finish_kill(timeout, release, wait):
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, units._stop_confirm_s)
            self.assertEqual(system.killed, [])
            self.assertEqual(system.reads, [])
            release.set()
            self.assertTrue(wait(timeout))
            self.assertEqual(system.killed, [host.unit])
            return True

        self.race(units, host, units.close, 'kill_cgroup', finish_kill)
        self.assertEqual(system.reads, [host.unit])
        self.assertEqual(system.stops, [])
        self.assertEqual(host.life, h.LIFE_ENDED)
        self.assertNotIn(host.unit, units._ending)

    def test_close_waits_for_running_hosts_kill_then_proves_it(self):
        self.check_close(starting=False)

    def test_close_proves_starting_host_missing_from_ending_snapshot(self):
        self.check_close(starting=True)

    def test_silent_system_shares_one_deadline_with_the_winner(self):
        for method in ('unit_identity', 'kill_cgroup'):
            for action in ('stop', 'close'):
                with self.subTest(method=method, action=action):
                    self.check_timeout(method, action)

    def check_timeout(self, method, action):
        system = proof.SilentSystem(self)
        units, host = self.make_host(system, starting=method == 'kill_cgroup')
        if method == 'unit_identity':
            host.group = ''
        stop = units.close if action == 'close' else lambda: units.stop(host.plugin_id)
        bound, poll = units._stop_confirm_s, units._stop_confirm_poll_s
        # Charge every timeout to one virtual clock, without scheduler slack.
        clock = mock.Mock()
        clock.monotonic.return_value = 0

        def advance(seconds):
            clock.monotonic.return_value += seconds

        def timeout(seconds, release, wait):
            self.assertFalse(release.is_set())
            self.assertEqual(seconds, bound - 1)
            advance(seconds)
            return False

        clock.sleep.side_effect = advance
        with (mock.patch.object(h, 'time', clock), mock.patch.object(proof, 'time', clock),
              self.assertLogs(h.log, 'ERROR')):
            self.race(units, host, stop, method, timeout, advance=advance)
        self.assertEqual(clock.monotonic(), 3 * bound + poll)
        self.assertEqual(system.state_reads, [[host.unit], [host.unit]])
        self.assertEqual(system.stop_requests, [[host.unit]])
        self.assertEqual(host.life, h.UNCONFIRMED)

    def test_kill_exception_releases_waiters_without_a_second_kill(self):
        system = proof.FakeSystem(self)
        units, host = self.make_host(system)
        with mock.patch.object(system, 'kill_cgroup', side_effect=RuntimeError('failed')) as kill:
            with self.assertRaisesRegex(RuntimeError, 'failed'):
                units._kill(host)
            self.assertTrue(host._kill_done.is_set())
            self.assertFalse(units._kill(host))
            kill.assert_called_once()
