"""Host unit inspection, proof and status with an in-memory user manager."""

import gc
from pathlib import PurePath
from types import MappingProxyType, SimpleNamespace
import tracemalloc
import unittest
from unittest.mock import Mock, patch

from recursion_core.daemon import host_units as h


UNIT = 'recursion-host-0123456789abcdef.service'
GONE = {'LoadState': 'not-found'}
QUEUED = {'ActiveState': 'inactive', 'SubState': 'dead', 'Job': '7 start'}
RESTARTING = {'ActiveState': 'failed', 'SubState': 'auto-restart'}


class HostUnitInspection(unittest.TestCase):
    def setUp(self):
        self.manager = Mock()
        with patch.object(h, 'require_launcher_platform'):
            self.units = h.PluginHostUnits(self.manager, '.', None, stop_confirm_s=2, stop_confirm_poll_s=0.25)

    def temporary_bytes(self, work, *args):
        gc.collect()
        if not tracemalloc.is_tracing():
            tracemalloc.start()
            self.addCleanup(tracemalloc.stop)
        tracemalloc.reset_peak()
        result = work(*args)
        retained, peak = tracemalloc.get_traced_memory()
        return result, peak - retained

    def test_unit_words_distinguish_missing_state_from_a_queued_job(self):
        self.assertEqual(h._shown({}), 'nothing that could be read')
        self.assertEqual(h._shown(dict(GONE, Job='queued')), 'the unit gone')
        for job in ('', ' \t\n', '\u00a0\u2003'):
            self.assertEqual(h._shown({'Job': job}), 'the unit ? (?)')
        for job in (None, 0, ' 7 start ', '\u200b'):
            self.assertEqual(h._shown(dict(QUEUED, Job=job)), 'the unit inactive (dead) with a job queued')

    def test_job_presence_does_not_copy_a_long_padded_value(self):
        state = dict(QUEUED, Job=' ' + 'x' * 65536 + ' ')
        words, extra = self.temporary_bytes(h._shown, state)
        self.assertEqual(words, 'the unit inactive (dead) with a job queued')
        self.assertLess(extra, 4096)

    def test_control_group_matches_path_components(self):
        for parent in ('/', '/slice/', '/a//./b/', '/..hidden/', '/a/../', 'relative/'):
            for leaf in (UNIT, UNIT + '/', UNIT + '/./', UNIT + '/..', 'prefix-' + UNIT, UNIT + '/child'):
                group = parent + leaf
                path = PurePath(group)
                expected = group if group.startswith('/') and '..' not in path.parts and path.name == UNIT else ''
                with self.subTest(group=group):
                    self.assertEqual(h._group_shown(MappingProxyType({'ControlGroup': group}), UNIT), expected)

    def test_untrusted_group_never_reaches_cgroup_kill(self):
        for group in (None, b'/slice', UNIT, '/slice/../' + UNIT, '/slice/prefix-' + UNIT, '/' + UNIT + '/child'):
            process = Mock()
            process.poll.return_value = None
            host = h.HostUnit('p', UNIT, None, process, None)
            with self.subTest(group=group), patch.object(h.os, 'rmdir'):
                self.assertTrue(self.units._kill(host, {'ControlGroup': group}))
                self.manager.kill_cgroup.assert_not_called()
                self.manager.unit_identity.assert_not_called()
                process.kill.assert_called_once_with()
                self.assertEqual(host.life, 'ending')

    def test_one_snapshot_copies_rows_and_fails_closed_on_bad_data(self):
        state = dict(QUEUED)
        self.manager.unit_states.return_value = {'a': state, 'b': MappingProxyType(state), 'extra': GONE}
        with patch.object(h, 'time', SimpleNamespace(monotonic=lambda: 10)):
            shown = self.units._unit_states(iter(('a', 'b', 'missing')), 9)
        self.manager.unit_states.assert_called_once_with(['a', 'b', 'missing'], 0.25)
        state.clear()
        self.assertEqual(shown, {'a': QUEUED, 'b': QUEUED, 'missing': {}})
        self.manager.unit_states.return_value = {'a': GONE, 'b': object()}
        self.assertEqual(self.units._unit_states(['a', 'b'], 0), {'a': {}, 'b': {}})

    def test_proof_retries_only_pending_units_and_status_rechecks_after_fallback(self):
        hosts = [h.HostUnit(name, name, None, None, None) for name in 'abc']
        units = self.units
        units._lives = {host.plugin_id: host for host in hosts}
        units._ending = units._lives.copy()
        units._made.update('abc')
        self.manager.unit_states.side_effect = [
            {'a': GONE, 'b': QUEUED, 'c': RESTARTING},
            {'b': {'ActiveState': 'failed', 'Job': '  '}, 'c': RESTARTING},
            {'c': GONE},
            OSError('unreadable'),
            {'c': GONE},
        ]
        clock = Mock()
        clock.monotonic.side_effect = [0, 0, 1.75, 1.75, 2, 2, 2]
        with patch.object(h, 'time', clock), self.assertLogs(h.log, 'ERROR'):
            self.assertFalse(units._confirm_all([*hosts, hosts[0]]))
        clock.sleep.assert_called_once_with(0.25)
        self.manager.stop_units.assert_called_once_with(['c'], 2)
        self.assertEqual([host.life for host in hosts], ['ended', 'ended', 'unconfirmed'])
        self.assertEqual(units._made, {'c'})
        self.assertFalse(units._ending)
        pending = units.status()
        self.assertEqual(pending['plugins']['c']['life'], 'unconfirmed')
        self.assertIn('auto-restart', pending['stop_unconfirmed'][0]['words'])
        self.assertIn('the unit gone', pending['stop_unconfirmed'][0]['words'])
        confirmed = units.status()
        self.assertEqual(confirmed['plugins']['c'], {'life': 'ended', 'unit': 'c', 'degraded': 0,
                                                    'stops_unconfirmed': 1})
        self.assertEqual(confirmed['stop_unconfirmed'], [])
        self.assertFalse(units._made)
        self.assertEqual([call.args[0] for call in self.manager.unit_states.call_args_list],
                         [list('abc'), list('bc'), ['c'], ['c'], ['c']])

    def test_status_includes_counter_only_plugins_and_returns_independent_rows(self):
        units = self.units
        units.degraded.update(a=1, b=2)
        units.stops_unconfirmed.update(b=3, c=4)
        units.starts_still_making[object()] = {'plugin': 'd', 'words': 'pending'}
        units.strays.append('old')
        report = units.status()
        self.assertEqual(report['plugins'], {
            'a': {'life': None, 'unit': None, 'degraded': 1, 'stops_unconfirmed': 0},
            'b': {'life': None, 'unit': None, 'degraded': 2, 'stops_unconfirmed': 3},
            'c': {'life': None, 'unit': None, 'degraded': 0, 'stops_unconfirmed': 4},
        })
        report['plugins']['a'].clear()
        report['strays'].clear()
        report['starts_still_making'][0].clear()
        again = units.status()
        self.assertEqual(again['plugins']['a']['degraded'], 1)
        self.assertEqual(again['strays'], ['old'])
        self.assertEqual(again['starts_still_making'], [{'plugin': 'd', 'words': 'pending'}])
        self.manager.unit_states.assert_not_called()

    def test_patched_exports_control_validation_and_stop_proof(self):
        with patch.object(h, '_deadline', return_value=0.75) as deadline:
            self.assertEqual(h._bound('stop_confirm_s', 2), 0.75)
        deadline.assert_called_once_with('stop_confirm_s', 2)
        host = h.HostUnit('p', UNIT, None, None, None)
        self.manager.unit_states.return_value = {UNIT: GONE}
        with patch.object(h, 'unit_shows_ended', return_value=False) as ended, self.assertLogs(h.log, 'ERROR'):
            self.assertFalse(self.units._confirm(host, deadline=0))
        ended.assert_called_once_with(GONE)
        self.assertEqual(host.life, 'unconfirmed')

    def test_status_drops_inspection_copies_before_building_report(self):
        count = 512
        states = {str(i): QUEUED for i in range(count)}
        units = self.units
        units._manager = SimpleNamespace(unit_states=lambda names, timeout: states)
        units._lives = {name: SimpleNamespace(plugin_id=name, unit=name, life='unconfirmed', stop_words='pending')
                        for name in states}
        units.unconfirmed = units._lives.copy()
        report, extra = self.temporary_bytes(units.status)
        self.assertEqual(len(report['plugins']), count)
        self.assertEqual(len(report['stop_unconfirmed']), count)
        # Allow several pointers per unit above the live result, but no second set of state dictionaries.
        self.assertLess(extra, 64 * count)


if __name__ == '__main__':
    unittest.main()
