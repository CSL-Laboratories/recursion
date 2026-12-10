"""A start that waits for its load's answer (confirm_load, host.v1.json draft 11), and one that does not.

Every host here is a thread of the test on a copy of the host's end of the channel (test_host_unit_calls.Hosts'
pattern); no unit, no process and no plugin code is started.
"""
from __future__ import annotations

import socket
import threading
import time
import unittest

from recursion_core.daemon import host_units
from recursion_core.daemon.tests import test_host_start as hs
from recursion_core.daemon.tests.test_host_unit_calls import frames
from recursion_core.plugin_security import host_channel as hc

ANSWER = {'offers': ['operator'], 'bind_core': 'absent'}


class LoadHosts:
    """A stand-in user manager whose one host answers its load by ``mode``.

    answers: a result with ANSWER. refuses: a refusal with the load's id. unreadable: a refusal with id null.
    ignores: nothing (every stand-in on master). hangs_up: ends the channel. core_first: one core request, then the
    result; the daemon's answer to the core request is kept in ``core_answers``. Calls are answered with 'called'."""

    def __init__(self, test, mode):
        self.mode, self.loads, self.core_answers, self.ends = mode, [], [], []
        self.stop = threading.Event()
        test.addCleanup(self.hang_up_all)

    def start_piped(self, unit, argv, channel, *, properties=(), working_directory=None):
        end = channel.dup()
        self.ends.append((unit, end))

        def host():
            seen = []
            try:
                end.sendall(hc.encode(hs.HELLO))
                messages = frames(end, seen, self.stop)
                for message in messages:
                    if message['type'] == 'load':
                        self.loads.append(message)
                        load_id = message.get('id')
                        if self.mode == 'answers':
                            end.sendall(hc.encode({'type': 'result', 'id': load_id, 'value': ANSWER}))
                        elif self.mode == 'refuses':
                            end.sendall(hc.encode({'type': 'refusal', 'id': load_id, 'code': 'plugin_wall_unproven',
                                                   'detail': 'Missing: proven'}))
                        elif self.mode == 'unreadable':
                            end.sendall(hc.encode({'type': 'refusal', 'id': None, 'code': 'message_invalid',
                                                   'detail': 'load: files'}))
                        elif self.mode == 'hangs_up':
                            end.shutdown(socket.SHUT_RDWR)
                            return
                        elif self.mode == 'core_first':
                            end.sendall(hc.encode({'type': 'core', 'id': 1, 'bytes_b64': hs.b64(b'{}')}))
                            self.core_answers.append(next(messages))
                            end.sendall(hc.encode({'type': 'result', 'id': load_id, 'value': ANSWER}))
                    elif message['type'] == 'call':
                        end.sendall(hc.encode({'type': 'result', 'id': message['id'], 'value': 'called'}))
            except (OSError, StopIteration):
                pass

        threading.Thread(target=host, daemon=True).start()
        return hs.StandInProcess()

    def unit_identity(self, unit, timeout_s=None):
        return '/stand-in.slice/' + unit, 0

    def kill_cgroup(self, group, unit):
        for name, end in self.ends:
            if name == unit:
                try:
                    end.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        return True

    def unit_state(self, unit, timeout_s):
        return {'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead', 'Job': ''}

    def unit_states(self, units, timeout_s):
        return {unit: {**self.unit_state(unit, timeout_s), 'ControlGroup': '/stand-in.slice/' + unit} for unit in units}

    def hang_up_all(self):
        self.stop.set()
        for name, end in self.ends:
            self.kill_cgroup('', name)
            end.close()


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class AStartThatWaitsForItsLoad(hs._Folder):
    def units(self, hosts, core=hs.StandInCore(), **options):
        units = host_units.PluginHostUnits(hosts, self.state, core, python='/stand-in/python', **options)
        self.addCleanup(units.close)
        return units

    def test_by_default_the_load_carries_no_id_and_nothing_is_read_after_it(self):
        hosts = LoadHosts(self, 'ignores')
        host = self.units(hosts, start_deadline_s=5).start('stand.in', *hs.package(hs.POLITE))
        self.assertIsNone(host.load_answer)
        deadline = time.monotonic() + hs.JOIN_S
        while not hosts.loads and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertNotIn('id', hosts.loads[0])

    def test_the_answer_to_the_load_is_kept_and_its_id_is_never_a_calls(self):
        hosts = LoadHosts(self, 'answers')
        units = self.units(hosts, start_deadline_s=5, confirm_load=True)
        host = units.start('stand.in', *hs.package(hs.POLITE))
        self.assertEqual(host.load_answer, ANSWER)
        self.assertEqual(hosts.loads[0]['id'], 1)
        self.assertEqual(units.call('stand.in', 'operator', {'command': 'x'}), {'type': 'result', 'id': 2,
                                                                                'value': 'called'})

    def test_a_refused_load_ends_the_host_and_the_start_is_not_started(self):
        units = self.units(LoadHosts(self, 'refuses'), start_deadline_s=5, confirm_load=True)
        with self.assertRaises(host_units.HostUnavailable) as caught:
            units.start('stand.in', *hs.package(hs.POLITE))
        self.assertEqual(caught.exception.reason, 'not_started')
        self.assertEqual(caught.exception.detail, 'plugin_wall_unproven: Missing: proven')
        self.assertIsNone(units.unit_of('stand.in'))

    def test_a_load_the_host_could_not_read_ends_the_start_at_once(self):
        units = self.units(LoadHosts(self, 'unreadable'), start_deadline_s=30, confirm_load=True)
        began = time.monotonic()
        with self.assertRaises(host_units.HostUnavailable) as caught:
            units.start('stand.in', *hs.package(hs.POLITE))
        self.assertLess(time.monotonic() - began, 10, 'the start ran on toward its bound')
        self.assertEqual((caught.exception.reason, caught.exception.detail), ('not_started', 'message_invalid: load: files'))

    def test_no_answer_within_the_start_bound_names_the_start_row(self):
        units = self.units(LoadHosts(self, 'ignores'), start_deadline_s=0.3, call_deadline_s=None, confirm_load=True)
        with self.assertRaises(host_units.HostUnavailable) as caught:
            units.start('stand.in', *hs.package(hs.POLITE))
        self.assertEqual(caught.exception.reason, 'not_started')
        self.assertIn('plugin_host.start_deadline_s', caught.exception.detail)

    def test_a_host_that_ends_with_no_bound_at_all_is_not_started_not_a_private_error(self):
        units = self.units(LoadHosts(self, 'hangs_up'), start_deadline_s=None, call_deadline_s=None,
                           confirm_load=True)
        with self.assertRaises(host_units.HostUnavailable) as caught:
            units.start('stand.in', *hs.package(hs.POLITE))
        self.assertEqual(caught.exception.reason, 'not_started')

    def test_a_daemon_with_no_core_answers_a_core_request_during_the_load_core_unavailable(self):
        hosts = LoadHosts(self, 'core_first')
        host = self.units(hosts, core=None, start_deadline_s=5, confirm_load=True).start('stand.in',
                                                                                         *hs.package(hs.POLITE))
        self.assertEqual(host.load_answer, ANSWER)
        self.assertEqual(hosts.core_answers, [{'type': 'refusal', 'id': 1, 'code': 'core_unavailable',
                                               'detail': hc.CORE_UNAVAILABLE_DETAIL}])

    def test_confirm_load_is_true_or_false(self):
        with self.assertRaises(ValueError):
            self.units(LoadHosts(self, 'answers'), confirm_load='yes')


if __name__ == '__main__':
    unittest.main()
