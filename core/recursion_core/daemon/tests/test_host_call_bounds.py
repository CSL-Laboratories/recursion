"""What a call meets: a start that waits for the turn, arguments that are not a mapping, and the bound on the
daemon's own time in one call. Every host is a thread of the test (test_host_unit_calls.Hosts or the one below);
no unit, no process and no plugin code is started."""
from __future__ import annotations

import socket
import threading
import time
import unittest

from recursion_core.daemon import host_units
from recursion_core.daemon.tests import test_host_start as hs
from recursion_core.daemon.tests import test_host_unit_calls as tc
from recursion_core.plugin_security import host_channel as hc

CORE_S = 0.2     # the daemon's own time on one core request of the tests (a test figure)
MOST_S = 0.6     # the bound on the daemon's time in those tests (a test figure)
SETTLE_S = 0.3   # how long a test lets a thread reach the turn it waits on (a test figure)
POLL_S = 0.01    # how often a test looks again at what a thread has reached (a test figure)
JOIN_S = hs.JOIN_S


class BusyHosts(tc.Hosts):
    """Hosts that answer a call with core requests without end: each answer of the daemon brings the next."""

    def start_piped(self, unit, argv, channel, *, properties=(), working_directory=None):
        if len(self.started) >= hs.HOSTS_PER_TEST:
            raise AssertionError('this test started more hosts than its count allows')
        self.started.append(unit)
        seen = []
        self.seen.append(seen)
        end = channel.dup()
        self.ends.append((unit, end))

        def host():
            try:
                end.sendall(hc.encode(hs.HELLO))
                number = 0
                for message in tc.frames(end, seen, self.stop):
                    if message['type'] == 'call' or number:  # the call, then every answer of the daemon's
                        self.called.set()
                        number += 1
                        end.sendall(hc.encode({'type': 'core', 'id': number, 'bytes_b64': hs.b64(b'{}')}))
            except (OSError, StopIteration):
                pass

        threading.Thread(target=host, daemon=True).start()
        return hs.StandInProcess()


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class ACallThatWaitsBehindAStart(tc._Units):
    def test_a_call_waiting_for_the_turn_when_a_start_comes_starts_no_host_and_ends_replaced(self):
        hosts = tc.Hosts(self, ['hang', 'answers'])
        units = self.units(hosts, call_deadline_s=None, start_deadline_s=5)
        units.start('stand.in', *hs.package(hs.POLITE))
        hanging, first = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'loop'}))
        self.assertTrue(hosts.called.wait(JOIN_S), 'the first host never read the call')
        waiting, second = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'next'}))
        time.sleep(SETTLE_S)  # the second call now waits for the turn the first holds
        starting, start = hs.in_thread(lambda: units.start('stand.in', *hs.package(hs.POLITE)))
        for thread in (hanging, waiting, starting):
            thread.join(JOIN_S)
            self.assertFalse(thread.is_alive())
        self.assertIsInstance(start.get('value'), host_units.HostUnit, start)
        self.assertEqual(len(hosts.started), 2)  # one spawn: the start's; no host of the old package
        self.assertEqual(first['error'].reason, 'replaced')
        if 'error' in second:  # it took the turn before the start
            self.assertEqual(second['error'].reason, 'replaced')
            self.assertEqual(second['error'].detail, host_units.REPLACED_DETAIL)
        else:  # the start took the turn first: its host answered
            self.assertEqual(second['value']['value'], 2)
        self.assertEqual(units.degraded, {})

    def test_a_call_ended_replaced_says_what_happened_and_that_it_may_be_sent_again(self):
        hosts = tc.Hosts(self, ['hang', 'answers'])
        units = self.units(hosts, call_deadline_s=None, start_deadline_s=5)
        units.start('stand.in', *hs.package(hs.POLITE))
        hanging, call = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'loop'}))
        self.assertTrue(hosts.called.wait(JOIN_S), 'the first host never read the call')
        units.start('stand.in', *hs.package(hs.POLITE))
        hanging.join(JOIN_S)
        error = call['error']
        self.assertEqual(error.reason, 'replaced')
        self.assertEqual(error.detail, 'a new start of the plugin ended the host this call waited on; the call was not '
                                       'answered and may be sent again')
        self.assertIn(error.detail, str(error))


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class ArgumentsThatAreNotAMapping(tc._Units):
    def test_arguments_that_are_not_a_mapping_end_in_call_refused_and_the_host_stays(self):
        hosts = tc.Hosts(self, ['answers'])
        units = self.units(hosts, call_deadline_s=5, start_deadline_s=5)
        units.start('stand.in', *hs.package(hs.POLITE))
        for args in (5, ['a'], [('command', 'x')], 'command', None):
            with self.subTest(args=args):
                with self.assertRaises(host_units.CallRefused) as caught:
                    units.call('stand.in', 'operator', args)
                self.assertEqual((caught.exception.reason, caught.exception.code), ('call_invalid', 'message_invalid'))
                self.assertIn('the arguments of a call are a mapping of names to values', str(caught.exception))
        self.assertEqual(units.degraded, {})
        self.answered_by(units, hosts, 1)

    def test_the_docstring_of_call_names_the_moved_deadline_its_bound_and_call_refused(self):
        text = ' '.join(host_units.PluginHostUnits.call.__doc__.split())
        self.assertIn("The deadline moves on by the daemon's own time on the host's core requests", text)
        self.assertIn('plugin_host.call_daemon_time_max_s', text)
        self.assertIn('CallRefused (``call_invalid``)', text)


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class TheDaemonsTimeInOneCallHasABound(tc._Units):
    def test_a_host_that_keeps_the_daemon_busy_ends_timed_out_at_the_bound_with_the_row_named(self):
        hosts = BusyHosts(self, ['busy'])
        units = self.units(hosts, tc.SlowCore(took=CORE_S), call_deadline_s=5, start_deadline_s=5,
                           call_daemon_time_max_s=MOST_S)
        units.start('stand.in', *hs.package(hs.POLITE))
        thread, box = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
        thread.join(MOST_S + CORE_S + JOIN_S)
        alive = thread.is_alive()
        if alive:
            units.stop('stand.in')  # never left running past the test
            thread.join(JOIN_S)
        self.assertFalse(alive, 'the call went on past its bound on the daemon\'s time')
        self.assertGreaterEqual(box['took'], MOST_S)
        caught = box['error']
        self.assertEqual(caught.reason, 'timed_out')
        self.assertIn("the daemon's own time on this host's requests passed its bound of 0.6 s "
                      '(plugin_host.call_daemon_time_max_s)', caught.detail)
        self.assertEqual(units.degraded, {'stand.in': 1})

    def test_with_no_bound_the_call_goes_on_as_before(self):
        hosts = BusyHosts(self, ['busy'])
        units = self.units(hosts, tc.SlowCore(took=CORE_S), call_deadline_s=5, start_deadline_s=5,
                           call_daemon_time_max_s=None)
        units.start('stand.in', *hs.package(hs.POLITE))
        thread, box = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
        thread.join(MOST_S * 3)
        self.assertTrue(thread.is_alive(), box)  # past three times the bound, still in its call
        units.stop('stand.in')
        thread.join(JOIN_S)
        self.assertEqual(box['error'].reason, 'stopped')

    def test_the_row_ships_300_s_takes_none_and_refuses_anything_else(self):
        self.assertEqual(host_units.CALL_DAEMON_TIME_MAX_S, 300.0)
        hosts = tc.Hosts(self, ['answers'])
        for bad in (0, -1, True, '5', float('nan'), float('inf')):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError) as caught:
                    self.units(hosts, call_daemon_time_max_s=bad)
                self.assertIn('call_daemon_time_max_s', str(caught.exception))
        self.assertEqual(self.units(hosts).bounds()['plugin_host.call_daemon_time_max_s'], 300.0)
        self.assertIsNone(self.units(hosts, call_daemon_time_max_s=None).status()['bounds'][
            'plugin_host.call_daemon_time_max_s'])

    def test_a_call_past_its_own_deadline_names_that_row(self):
        hosts = tc.Hosts(self, ['hang'])
        units = self.units(hosts, call_deadline_s=0.3, start_deadline_s=5)
        units.start('stand.in', *hs.package(hs.POLITE))
        with self.assertLogs(host_units.log, 'ERROR'):
            with self.assertRaises(host_units.HostUnavailable) as caught:
                units.call('stand.in', 'operator', {'command': 'x'})
        self.assertEqual(caught.exception.reason, 'timed_out')
        self.assertIn("by the call's deadline of 0.3 s (plugin_host.call_deadline_s)", caught.exception.detail)


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class ACallReplacedWhileItsOwnStartIsUnderWay(tc._Units):
    def test_it_ends_replaced_with_the_words_that_say_the_call_may_be_sent_again(self):
        hosts = tc.Hosts(self, ['answers', 'silent', 'answers'])
        units = self.units(hosts, call_deadline_s=None, start_deadline_s=None)
        first = units.start('stand.in', *hs.package(hs.POLITE))
        hosts.kill_cgroup('', first.unit)  # the host ends by itself
        with self.assertLogs(host_units.log, 'ERROR'):
            with self.assertRaises(host_units.HostUnavailable) as ended:
                units.call('stand.in', 'operator', {'command': 'x'})
        self.assertEqual(ended.exception.reason, 'ended')
        thread, box = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'y'}))
        deadline = time.monotonic() + JOIN_S
        while 'stand.in' not in units._starting and time.monotonic() < deadline:  # the call starts its own host
            time.sleep(POLL_S)
        self.assertEqual(len(hosts.started), 2)
        units.start('stand.in', *hs.package(hs.POLITE))  # replaces the host the call is starting
        thread.join(JOIN_S)
        self.assertFalse(thread.is_alive())
        error = box.get('error')
        self.assertIsInstance(error, host_units.HostUnavailable, box)
        self.assertEqual((error.reason, error.detail), ('replaced', host_units.REPLACED_DETAIL))
        self.assertIn('the call was not answered and may be sent again', str(error))
        self.answered_by(units, hosts, 3)



class RefusalFloodHosts(tc.Hosts):
    """Stand-in hosts for unsolicited refusal floods, malformed refusals, and immediate results."""

    def __init__(self, case, mode):
        super().__init__(case, ['answers'])
        self.mode = mode

    def start_piped(self, unit, argv, channel, *, properties=(), working_directory=None):
        if len(self.started) >= hs.HOSTS_PER_TEST:
            raise AssertionError('this test started more hosts than its count allows')
        self.started.append(unit)
        seen = []
        self.seen.append(seen)
        end = channel.dup()
        self.ends.append((unit, end))

        def host():
            try:
                end.sendall(hc.encode(hs.HELLO))
                for message in tc.frames(end, seen, self.stop):
                    if message.get('type') != 'call':
                        continue
                    self.called.set()
                    if self.mode == 'malformed':
                        end.sendall(hc.encode({'type': 'refusal', 'pad': 'x' * 1024}))
                    elif self.mode == 'instant_result':
                        end.sendall(hc.encode({'type': 'result', 'id': message['id'], 'value': 42}))
                    self.stop.wait(JOIN_S)
                    return
            except (OSError, StopIteration):
                pass

        threading.Thread(target=host, daemon=True).start()
        return hs.StandInProcess()


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class AnUnsolicitedRefusalFloodStillMeetsTheDeadline(tc._Units):
    @staticmethod
    def _keep_peer_flooding(hosts, host, batch):
        """Feed complete frames onto the peer socket as the sole writer so framing stays intact and GIL never starves."""
        _, peer = hosts.ends[0]
        real_receive = host.receive
        pending = b''

        def fed_receive(deadline=None):
            nonlocal pending
            if not hosts.stop.is_set():
                if not pending:
                    pending = batch
                try:
                    sent = peer.send(pending, socket.MSG_DONTWAIT)
                    pending = pending[sent:]
                except OSError:
                    pass
            return real_receive(deadline)

        host.receive = fed_receive

    def test_a_host_flooding_idless_refusals_ends_timed_out_at_the_deadline_with_bounded_refusals(self):
        hosts = RefusalFloodHosts(self, 'flood')
        units = self.units(hosts, call_deadline_s=0.05, start_deadline_s=5,
                           stop_confirm_s=0.3, stop_confirm_poll_s=0.02)
        units.start('stand.in', *hs.package(hs.POLITE))
        host = units.unit_of('stand.in')
        self.assertIsNotNone(host)
        self._keep_peer_flooding(hosts, host, hc.encode({
            'type': 'refusal', 'id': None, 'code': 'load_too_large', 'detail': 'flood',
        }) * 8)
        with self.assertLogs(host_units.log, 'ERROR'):
            thread, box = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
            thread.join(0.5)
            alive = thread.is_alive()
            if alive:
                hosts.stop.set()
                units.stop('stand.in')
                thread.join(JOIN_S)
            hosts.stop.set()
            self.assertFalse(alive, 'the call went on past call_deadline_s under an id-less refusal flood')
        self.assertLess(box['took'], 0.45)
        caught = box.get('error')
        self.assertIsInstance(caught, host_units.HostUnavailable, box)
        self.assertEqual(caught.reason, 'timed_out')
        self.assertIn('plugin_host.call_deadline_s', caught.detail)
        self.assertEqual(units.degraded, {'stand.in': 1})
        self.assertIsNone(units.unit_of('stand.in'))
        self.assertLessEqual(len(host.refusals), host_units._REFUSALS_MAX)
        self.assertGreater(host.refusals_dropped, 0)

    def test_a_host_flooding_mismatched_refusals_ends_timed_out_at_the_deadline(self):
        hosts = RefusalFloodHosts(self, 'flood')
        units = self.units(hosts, call_deadline_s=0.05, start_deadline_s=5,
                           call_daemon_time_max_s=None, stop_confirm_s=0.3, stop_confirm_poll_s=0.02)
        units.start('stand.in', *hs.package(hs.POLITE))
        host = units.unit_of('stand.in')
        self.assertIsNotNone(host)
        self._keep_peer_flooding(hosts, host, hc.encode({
            'type': 'refusal', 'id': 999999, 'code': 'call_failed', 'detail': 'wrong',
        }) * 8)
        with self.assertLogs(host_units.log, 'ERROR'):
            thread, box = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
            thread.join(0.5)
            alive = thread.is_alive()
            if alive:
                hosts.stop.set()
                units.stop('stand.in')
                thread.join(JOIN_S)
            hosts.stop.set()
            self.assertFalse(alive, 'the call went on past call_deadline_s under a mismatched refusal flood')
        self.assertLess(box['took'], 0.45)
        caught = box.get('error')
        self.assertIsInstance(caught, host_units.HostUnavailable, box)
        self.assertEqual(caught.reason, 'timed_out')
        self.assertIn('plugin_host.call_deadline_s', caught.detail)
        self.assertEqual(units.degraded, {'stand.in': 1})

    def test_a_malformed_idless_refusal_ends_the_host_without_retaining_it(self):
        hosts = RefusalFloodHosts(self, 'malformed')
        units = self.units(hosts, call_deadline_s=0.5, start_deadline_s=5,
                           stop_confirm_s=0.3, stop_confirm_poll_s=0.02)
        units.start('stand.in', *hs.package(hs.POLITE))
        host = units.unit_of('stand.in')
        self.assertIsNotNone(host)
        with self.assertLogs(host_units.log, 'ERROR'):
            with self.assertRaises(host_units.HostUnavailable) as caught:
                units.call('stand.in', 'operator', {'command': 'x'})
        hosts.stop.set()
        self.assertEqual(caught.exception.reason, 'ended')
        self.assertIn('message_invalid', caught.exception.detail)
        self.assertEqual(host.refusals, [])

    def test_an_already_buffered_matching_result_after_deadline_is_still_taken(self):
        hosts = RefusalFloodHosts(self, 'instant_result')
        units = self.units(hosts, call_deadline_s=0.05, start_deadline_s=5)
        units.start('stand.in', *hs.package(hs.POLITE))
        host = units.unit_of('stand.in')
        self.assertIsNotNone(host)
        real_receive = host.receive
        delayed = [False]

        def delayed_receive(deadline=None):
            if not delayed[0]:
                delayed[0] = True
                self.assertTrue(hosts.called.wait(JOIN_S))
                time.sleep(0.12)
            return real_receive(deadline)

        host.receive = delayed_receive
        answer = units.call('stand.in', 'operator', {'command': 'x'})
        hosts.stop.set()
        self.assertEqual(answer['type'], 'result')
        self.assertEqual(answer['value'], 42)
        self.assertEqual(units.degraded, {})

    def test_a_host_flooding_idless_refusals_with_no_call_deadline_still_meets_daemon_time_bound(self):
        hosts = RefusalFloodHosts(self, 'flood')
        units = self.units(hosts, call_deadline_s=None, call_daemon_time_max_s=0.1, start_deadline_s=5,
                           stop_confirm_s=0.3, stop_confirm_poll_s=0.02)
        units.start('stand.in', *hs.package(hs.POLITE))
        host = units.unit_of('stand.in')
        self.assertIsNotNone(host)
        self._keep_peer_flooding(hosts, host, hc.encode({
            'type': 'refusal', 'id': None, 'code': 'load_too_large', 'detail': 'flood',
        }) * 8)
        with self.assertLogs(host_units.log, 'ERROR'):
            thread, box = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
            thread.join(JOIN_S)
            alive = thread.is_alive()
            if alive:
                hosts.stop.set()
                units.stop('stand.in')
                thread.join(JOIN_S)
            hosts.stop.set()
            self.assertFalse(alive, 'the call went on past call_daemon_time_max_s under an id-less refusal flood')
        caught = box.get('error')
        self.assertIsInstance(caught, host_units.HostUnavailable, box)
        self.assertEqual(caught.reason, 'timed_out')
        self.assertIn('plugin_host.call_daemon_time_max_s', caught.detail)
        self.assertLessEqual(len(host.refusals), host_units._REFUSALS_MAX)
        self.assertGreater(host.refusals_dropped, 0)
        self.assertEqual(units.degraded, {'stand.in': 1})

if __name__ == '__main__':
    unittest.main()
