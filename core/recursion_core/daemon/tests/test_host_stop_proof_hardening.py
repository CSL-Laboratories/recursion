"""Host teardown with a stand-in manager, controlled interleavings and no systemd dependency."""

import socket
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from recursion_core.daemon import host_units as h


UNIT = 'recursion-host-0123456789abcdef.service'
GONE = {'LoadState': 'not-found'}
BOUND, POLL = 5, 0.125


def group(unit):
    return '/test.slice/' + unit


class HostTests(unittest.TestCase):
    def setUp(self):
        if not sys.platform.startswith('linux'):
            self.enterContext(mock.patch.object(h, 'require_launcher_platform'))
        state = self.enterContext(tempfile.TemporaryDirectory())
        self.manager = mock.Mock()
        self.manager.kill_cgroup.return_value = True
        self.manager.unit_identity.side_effect = lambda unit, timeout_s: (group(unit), 0)
        self.manager.unit_states.side_effect = self.states
        self.units = h.PluginHostUnits(self.manager, state, None, stop_confirm_s=BOUND, stop_confirm_poll_s=POLL)

    def states(self, names, timeout):
        killed = {call.args[1] for call in self.manager.kill_cgroup.call_args_list}
        return {name: GONE if name in killed else {'ControlGroup': group(name)} for name in names}

    def host(self, *, known=False, unit=UNIT, plugin='plugin'):
        host = h.HostUnit(plugin, unit, mock.Mock(), mock.Mock(), None)
        host._process.poll.return_value = None
        if known:
            host.group = group(unit)
        return host

    def fake_launch(self):
        # Exercise the actual _start bookkeeping on every OS, without a Unix socket or a child.
        self.enterContext(mock.patch.object(h, '_unit_path_ok', return_value=True))
        self.enterContext(mock.patch.object(h, 'private_dir', side_effect=lambda path: path))
        channels = self.enterContext(mock.patch.object(h, 'socket'))
        channels.socketpair.return_value = (mock.Mock(), mock.Mock())
        self.enterContext(mock.patch.object(h.hc, 'DaemonEnd'))
        self.enterContext(mock.patch.object(h.HostUnit, 'start_refusal', return_value=None))
        self.enterContext(mock.patch.object(h.HostUnit, 'send'))
        self.send_frame = self.enterContext(mock.patch.object(h.HostUnit, 'send_frame'))
        self.receive = self.enterContext(mock.patch.object(h.HostUnit, 'receive', return_value={
            'type': 'hello', 'channel': h.hc.CHANNEL,
        }))

    def clock(self):
        clock = self.enterContext(mock.patch.object(h, 'time'))
        clock.monotonic.return_value = 0

        def advance(seconds):
            clock.monotonic.return_value += seconds

        clock.sleep.side_effect = advance
        return clock


class KillRecoveryTests(HostTests):
    def expired_start(self):
        host = self.host()
        killed = []
        self.units._kill_starting([host], 0, killed)
        self.assertEqual(killed, [host])
        self.assertTrue(host._kill_done.is_set())
        self.assertTrue(host._killed_without_group)
        host._process.kill.assert_called_once_with()
        self.manager.unit_states.assert_not_called()
        self.manager.unit_identity.assert_not_called()
        self.manager.kill_cgroup.assert_not_called()
        return host

    def test_proof_uses_existing_group_read_then_observes_end(self):
        clock = self.clock()
        host = self.expired_start()
        self.assertTrue(self.units._confirm_all([host], BOUND))
        self.assertEqual(clock.monotonic(), POLL)
        self.assertEqual(self.manager.unit_states.call_args_list, [
            mock.call([UNIT], BOUND), mock.call([UNIT], BOUND - POLL)])
        self.assertFalse(host._killed_without_group)
        self.assertEqual(host.life, h.LIFE_ENDED)
        self.assertEqual(host._sock.shutdown.call_count, 2)
        self.units._finish_untyped_kill(host)
        self.manager.unit_identity.assert_not_called()
        self.manager.kill_cgroup.assert_called_once_with(group(UNIT), UNIT)

    def test_end_proof_cancels_recovery_even_with_a_group_in_the_read(self):
        host = self.expired_start()
        self.manager.unit_states.side_effect = [{UNIT: {**GONE, 'ControlGroup': group(UNIT)}}]
        self.assertTrue(self.units._confirm_all([host]))
        self.assertFalse(host._killed_without_group)
        self.units._finish_untyped_kill(host)
        self.manager.unit_identity.assert_not_called()
        self.manager.kill_cgroup.assert_not_called()

    def test_final_read_can_supply_the_group_without_extending_the_deadline(self):
        clock = self.clock()
        host = self.expired_start()
        self.manager.unit_states.side_effect = [{UNIT: {}}, {UNIT: {'ControlGroup': group(UNIT)}}]
        with self.assertLogs(h.log, 'ERROR'):
            self.assertFalse(self.units._confirm_all([host], 0))
        self.assertEqual(clock.monotonic(), 0)
        self.assertEqual(self.manager.unit_states.call_count, 2)
        self.manager.unit_identity.assert_not_called()
        self.manager.kill_cgroup.assert_called_once_with(group(UNIT), UNIT)
        self.assertEqual(host.life, h.UNCONFIRMED)

    def test_start_thread_recovers_after_stop_saw_nothing(self):
        self.fake_launch()
        clock = self.clock()
        entered, resume = threading.Event(), threading.Event()

        def pause_hello(deadline):
            entered.set()
            self.assertTrue(resume.wait(10))
            return None

        def silent(names, timeout):
            clock.sleep(timeout)
            return {}

        self.receive.side_effect = pause_hello
        self.manager.unit_states.side_effect = silent
        self.manager.stop_units.side_effect = lambda names, timeout: clock.sleep(timeout)
        with ThreadPoolExecutor(1) as pool:
            start = pool.submit(self.units.start, 'plugin', b'', {})
            try:
                self.assertTrue(entered.wait(5))
                host = self.units._starting['plugin']
                with self.assertLogs(h.log, 'ERROR'):
                    self.assertEqual(self.units.close(), [])
                self.assertEqual(clock.monotonic(), 3 * BOUND + POLL)
                self.assertTrue(host._killed_without_group)
                self.manager.kill_cgroup.assert_not_called()
                self.manager.unit_identity.assert_not_called()
                self.assertEqual(self.manager.unit_states.call_args_list, [
                    mock.call([host.unit], BOUND), mock.call([host.unit], POLL), mock.call([host.unit], BOUND)])
                self.manager.stop_units.assert_called_once_with([host.unit], BOUND)
            finally:
                resume.set()
            with self.assertRaises(h.HostUnavailable) as caught:
                start.result(timeout=5)
        self.assertEqual(caught.exception.reason, h.STOPPED)
        self.assertFalse(host._killed_without_group)
        self.units._finish_untyped_kill(host)
        self.manager.unit_identity.assert_called_once_with(host.unit, timeout_s=BOUND)
        self.manager.kill_cgroup.assert_called_once_with(group(host.unit), host.unit)
        self.assertEqual(self.units._stopping, {})

    def test_late_start_finishes_the_kill_before_waiting_for_hello(self):
        self.fake_launch()

        def late(unit, *args, **kwargs):
            self.units._closed = True
            return mock.Mock()

        def hello(deadline):
            self.manager.kill_cgroup.assert_called_once()
            return None

        self.manager.start_piped.side_effect = late
        self.manager.unit_identity.side_effect = [('', 0), (group(UNIT), 0)]
        self.receive.side_effect = hello
        with mock.patch.object(h.secrets, 'token_hex', return_value='0123456789abcdef'):
            with self.assertRaises(h.HostUnavailable):
                self.units.start('plugin', b'', {})
        self.manager.kill_cgroup.assert_called_once_with(group(UNIT), UNIT)

    def test_post_check_uses_group_recorded_after_the_untyped_kill(self):
        self.fake_launch()

        def hello(deadline):
            host = self.units._starting['plugin']
            self.units._kill_starting([host], 0, [])
            self.assertTrue(host._killed_without_group)
            return {'type': 'hello', 'channel': h.hc.CHANNEL}

        self.receive.side_effect = hello
        with self.assertRaises(h.HostUnavailable):
            self.units.start('plugin', b'', {})
        host = self.units._lives['plugin']
        self.manager.unit_identity.assert_called_once()
        self.manager.kill_cgroup.assert_called_once_with(host.group, host.unit)
        self.assertFalse(host._killed_without_group)

    def test_bad_group_does_not_consume_claim_and_lookup_failure_is_bounded(self):
        host = self.expired_start()
        for value in ('', '/elsewhere.service', '/../' + UNIT):
            self.units._finish_untyped_kill(host, {'ControlGroup': value})
            self.assertTrue(host._killed_without_group)
        self.manager.unit_identity.side_effect = TimeoutError
        self.units._finish_untyped_kill(host)
        self.units._finish_untyped_kill(host)
        self.manager.unit_identity.assert_called_once_with(UNIT, timeout_s=BOUND)
        self.manager.kill_cgroup.assert_not_called()

    def test_concurrent_recovery_claims_group_once(self):
        host = self.expired_start()
        barrier = threading.Barrier(8, timeout=5)

        def finish(shown):
            barrier.wait()
            self.units._finish_untyped_kill(host, shown)

        with ThreadPoolExecutor(8) as pool:
            list(pool.map(finish, [None, {'ControlGroup': group(UNIT)}] * 4))
        self.manager.kill_cgroup.assert_called_once_with(group(UNIT), UNIT)
        self.assertLessEqual(self.manager.unit_identity.call_count, 1)
        self.assertFalse(host._killed_without_group)

    def test_known_group_failure_falls_back_to_process_without_repeating_kill(self):
        host = self.host(known=True)
        self.manager.kill_cgroup.return_value = False
        self.assertTrue(self.units._kill(host))
        host._process.kill.assert_called_once_with()
        self.assertFalse(host._killed_without_group)
        self.assertFalse(self.units._kill(host))
        self.units._finish_untyped_kill(host)
        self.manager.kill_cgroup.assert_called_once_with(host.group, UNIT)
        self.manager.unit_identity.assert_not_called()


class StopSnapshotTests(HostTests):
    def test_silent_manager_charges_only_remaining_budget_to_competing_kill(self):
        clock = self.clock()

        def silent(names, timeout):
            clock.sleep(timeout)
            raise TimeoutError

        self.manager.unit_states.side_effect = self.manager.stop_units.side_effect = silent
        for action in ('stop', 'close'):
            for known in (True, False):
                with self.subTest(action=action, known=known):
                    clock.monotonic.return_value = 0
                    self.manager.reset_mock()
                    host = self.host(known=known)
                    units = h.PluginHostUnits(self.manager, self.units._state, None,
                                              stop_confirm_s=BOUND, stop_confirm_poll_s=POLL)
                    (units._starting if known else units._units)[host.plugin_id] = host
                    entered, release = threading.Event(), threading.Event()
                    kill = units._kill

                    def pause(*args, **kwargs):
                        entered.set()
                        self.assertTrue(release.wait(10))
                        return True if known else ('', 0)

                    def compete(candidate, shown=None, deadline=None):
                        self.assertNotIn(candidate.unit, units._ending)
                        self.assertFalse(candidate.ended)
                        self.assertEqual(deadline, BOUND)
                        winners.append(pool.submit(kill, candidate))
                        self.assertTrue(entered.wait(5))
                        clock.sleep(1)
                        return kill(candidate, shown, deadline)

                    def wait(seconds):
                        clock.sleep(seconds)
                        return False

                    winners = []
                    operation = 'kill_cgroup' if known else 'unit_identity'
                    with (ThreadPoolExecutor(1) as pool,
                          mock.patch.object(self.manager, operation, side_effect=pause) as winner,
                          mock.patch.object(host._kill_done, 'wait', side_effect=wait) as waited,
                          mock.patch.object(units, '_kill', side_effect=compete) as loser,
                          mock.patch.object(units, '_confirm_all', wraps=units._confirm_all) as confirm):
                        try:
                            with self.assertLogs(h.log, 'ERROR'):
                                self.assertEqual(units.close() if action == 'close' else units.stop('plugin'), [])
                        finally:
                            release.set()
                        self.assertTrue(winners[0].result(timeout=5))
                        winner.assert_called_once()
                        loser.assert_called_once()
                        waited.assert_called_once_with(BOUND - 1)
                        confirm.assert_called_once_with([host], BOUND)
                    self.assertEqual(clock.monotonic(), 3 * BOUND + POLL)
                    self.assertEqual(self.manager.unit_states.call_args_list,
                                     [mock.call([UNIT], POLL), mock.call([UNIT], BOUND)])
                    self.manager.stop_units.assert_called_once_with([UNIT], BOUND)
                    self.assertEqual(host.life, h.UNCONFIRMED)
                    self.assertEqual(units._stopping, {})

    def check_gap(self, first, second, *, fails=False):
        units = self.units
        entered, resume = threading.Event(), threading.Event()
        paused = []
        kill = units._kill

        def pause(host, *args, **kwargs):
            if not entered.is_set():
                paused.append(host)
                entered.set()
                self.assertTrue(resume.wait(10))
            return kill(host, *args, **kwargs)

        with mock.patch.object(units, '_kill', new=pause), ThreadPoolExecutor(1) as pool:
            worker = pool.submit(first)
            try:
                self.assertTrue(entered.wait(5))
                host, = paused
                with units._lock:
                    self.assertNotIn(host.plugin_id, units._units)
                    self.assertNotIn(host.plugin_id, units._starting)
                    self.assertIs(units._stopping[host.unit], host)
                    self.assertNotIn(host.unit, units._ending)
                    self.assertFalse(host.ended)
                self.assertEqual(second(), [])
                self.assertEqual(host.life, h.LIFE_ENDED)
                self.assertEqual(units._stopping, {})
                self.assertNotIn(host.unit, units._ending)
                self.manager.kill_cgroup.assert_called_once_with(group(host.unit), host.unit)
                self.assertEqual(self.manager.unit_states.call_args.args[0], [host.unit])
            finally:
                resume.set()
            if fails:
                with self.assertRaises(h.HostUnavailable) as caught:
                    worker.result(timeout=5)
                self.assertEqual(caught.exception.reason, h.STOPPED)
            else:
                worker.result(timeout=5)
        self.assertEqual(units._stopping, {})
        self.manager.kill_cgroup.assert_called_once()

    def stop(self):
        return self.units.stop('plugin')

    def start(self):
        return self.units.start('plugin', b'', {})

    def test_close_sees_host_popped_by_stop(self):
        self.units._units['plugin'] = self.host(known=True)
        self.check_gap(self.stop, self.units.close)

    def test_stop_sees_host_popped_by_close(self):
        self.units._units['plugin'] = self.host(known=True)
        self.check_gap(self.units.close, self.stop)

    def test_close_sees_start_replacing_running_host(self):
        self.units._units['plugin'] = self.host(known=True)
        self.fake_launch()
        self.check_gap(self.start, self.units.close, fails=True)

    def test_close_sees_start_replacing_host_found_after_taking_turn(self):
        self.fake_launch()
        took_turn = self.units._took_turn

        def appeared(plugin):
            took_turn(plugin)
            with self.units._lock:
                self.units._units[plugin] = self.host(known=True)

        with mock.patch.object(self.units, '_took_turn', new=appeared):
            self.check_gap(self.start, self.units.close, fails=True)

    def test_stop_sees_start_failing_before_identity(self):
        self.fake_launch()
        self.receive.side_effect = OSError
        self.check_gap(self.start, self.stop, fails=True)
        self.manager.unit_identity.assert_not_called()
        self.assertEqual(self.manager.unit_states.call_count, 2)

    def test_stop_sees_start_popped_after_closed_check(self):
        self.fake_launch()
        self.send_frame.side_effect = lambda *args: setattr(self.units, '_closed', True)
        self.check_gap(self.start, self.stop, fails=True)

    def test_stop_snapshot_watches_only_matching_starts(self):
        first, other, last = h._Making(), h._Making(), h._Making()
        self.units._making.update({first: 'plugin', other: 'other', last: 'plugin'})
        with self.units._lock, mock.patch.object(self.units, '_watch', wraps=self.units._watch) as watch:
            _, _, making, _ = self.units._stop_snapshot([], [], lambda name: name == 'plugin')
        watch.assert_called_once()
        self.assertEqual(making, [first, last])

    def test_stop_filters_pending_hosts_and_deduplicates_by_unit(self):
        host, other = self.host(known=True), self.host(unit='other.service', plugin='other')
        self.units._stopping.update({UNIT: host, other.unit: other})
        self.units._units['plugin'] = host
        with mock.patch.object(self.units, '_kill', wraps=self.units._kill) as kill:
            self.assertEqual(self.stop(), [])
            kill.assert_called_once()
        self.assertEqual(self.units._stopping, {other.unit: other})
        self.assertFalse(other.ended)
        self.assertEqual(self.units.close(), [])
        self.assertEqual(self.units._stopping, {})

    def test_end_all_wakes_running_and_starting_hosts(self):
        running = self.host(known=True)
        starting = self.host(unit='starting.service', plugin='another')
        self.assertEqual(self.units._end_all([running], [starting]), [])
        for host in (running, starting):
            host._sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            self.assertEqual(host.life, h.LIFE_ENDED)

    def test_stop_during_core_reply_preserves_queued_result(self):
        host = self.host(known=True)
        self.units._units['plugin'] = host
        result = {'type': 'result', 'id': 1, 'value': 7}
        host.receive = mock.Mock(side_effect=[{'type': 'core', 'id': 2}, result])
        host.send_frame = mock.Mock(side_effect=[None, BrokenPipeError])
        host.end = mock.Mock()
        host.end.receive.side_effect = lambda request: self.units.close()
        with mock.patch.object(h, '_reply_frame', return_value=b'reply'):
            answer = self.units._exchange(host, {'id': 1}, b'call', None)
        self.assertEqual(answer, result)
        self.assertTrue(host.ended)
        host._sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)


class ChannelTests(HostTests):
    def test_wake_and_second_close_cannot_enter_after_close_is_claimed(self):
        host = self.host()
        entered, resume = threading.Event(), threading.Event()

        def pause():
            entered.set()
            self.assertTrue(resume.wait(10))

        with mock.patch.object(host, '_close_sock', side_effect=pause) as close, ThreadPoolExecutor(1) as pool:
            closing = pool.submit(host.close)
            try:
                self.assertTrue(entered.wait(5))
                host.wake()
                host._sock.shutdown.assert_not_called()
                host.close()
            finally:
                resume.set()
            closing.result(timeout=5)
            close.assert_called_once_with()

    def test_close_waits_for_shutdown_even_if_shutdown_raises(self):
        host = self.host()
        entered, release = threading.Event(), threading.Event()

        def shutdown(how):
            entered.set()
            self.assertTrue(release.wait(10))
            raise OSError

        host._sock.shutdown.side_effect = shutdown
        with ThreadPoolExecutor(1) as pool:
            wake = pool.submit(host.wake)
            try:
                self.assertTrue(entered.wait(5))
                host.close()
                host._sock.close.assert_not_called()
            finally:
                release.set()
            wake.result(timeout=5)
        host.wake()
        host.close()
        host._sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        host._sock.close.assert_called_once_with()
        self.assertEqual(host._io_users, 0)

    def test_concurrent_receive_wake_and_close_never_reuse_closed_socket(self):
        host = self.host()
        host._process.poll.return_value = 0
        readers = threading.Barrier(3, timeout=5)
        start = threading.Barrier(8, timeout=5)
        woken, closed = threading.Event(), threading.Event()

        def recv(size):
            readers.wait()
            self.assertTrue(woken.wait(5))
            return b''

        def shutdown(how):
            self.assertFalse(closed.is_set())
            woken.set()
            self.assertFalse(closed.is_set())

        def repeat(operation):
            start.wait()
            for _ in range(200):
                operation()

        host._sock.recv.side_effect = recv
        host._sock.shutdown.side_effect = shutdown
        host._sock.close.side_effect = closed.set
        with ThreadPoolExecutor(10) as pool:
            reads = [pool.submit(host.receive) for _ in range(2)]
            readers.wait()
            jobs = [pool.submit(repeat, op) for op in (host.close, host.wake) * 4]
            for job in reads + jobs:
                self.assertIsNone(job.result(timeout=10))
        self.assertTrue(woken.is_set())
        self.assertTrue(closed.is_set())
        host.wake()
        self.assertIsNone(host.receive())
        host._sock.close.assert_called_once_with()
        self.assertEqual(host._io_users, 0)
