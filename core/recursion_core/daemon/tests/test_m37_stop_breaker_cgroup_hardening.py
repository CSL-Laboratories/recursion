"""Offline regressions for Stop evidence, durable probes, FIFO I/O and lock lifetimes."""
from concurrent.futures import ThreadPoolExecutor
import errno
import json
import os
from pathlib import Path
import sqlite3
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, call, patch

from recursion_core import daemon
from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
from recursion_core.daemon import launcher
from recursion_core.daemon._compose_lifecycle import teardown_composition
from recursion_core.daemon.breaker import DurableRouteBreaker
from recursion_core.hostos import hooks
from recursion_core.plugin_security import breaker as store
from recursion_core.routes import ConnectionBreaker, contract as c

UNIT = 'recursion-run-demo.service'
GROUP = '/app.slice/' + UNIT
MOVED = '/other.slice/' + UNIT
ROUTE = ('subscription:demo', 'model-a', 'tenant')


class StopEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.registry = Mock()
        self.registry.control_identity.return_value = True, GROUP
        with patch.object(daemon, 'require_posix'), patch.object(launcher, 'require_launcher_platform'):
            self.manager = daemon.SystemdUserManager()
            self.service = daemon.Daemon(self.registry, self.manager, boot_id=lambda: 'boot')
            self.tree = launcher.UnitKillTree(self.service)
        self.manager.stop = Mock()

    def test_unconfigured_registry_mock_still_walks_supplied_cgroup(self):
        run = daemon.Run('demo', UNIT, True, 'stopping', 'boot', '')
        self.manager.observe = Mock(return_value='empty')
        self.manager.processes_gone = Mock(return_value=True)
        for factory in (Mock, MagicMock):
            for path, clear in ((None, None), (MOVED, False), (MOVED, None), (MOVED, True)):
                with self.subTest(registry=factory.__name__, path=path, clear=clear):
                    registry = self.service.registry = factory()
                    walk = self.manager.recorded_cgroup_clear = Mock(return_value=clear)
                    self.service._reconcile(run, cgroup=path)
                    if path is None:
                        self.assertEqual(self.service._recorded_cgroup_clear(run), (True, ''))
                        walk.assert_not_called()
                    else:
                        walk.assert_called_once_with(UNIT, MOVED)
                    if path is None or clear is True:
                        registry.state.assert_called_once_with('demo', 'terminated', '')
                    else:
                        registry.state.assert_called_once()
                        self.assertEqual(registry.state.call_args.args[1], 'stopping')

    def test_malformed_control_identities_fail_closed(self):
        for factory in (Mock, SimpleNamespace):
            for identity in (None, 'bad', (True,), (1, None), (True, 123), (True, {})):
                with self.subTest(registry=factory.__name__, identity=identity):
                    registry = factory(control_identity=Mock(return_value=identity), state=Mock())
                    self.assert_unreadable_identity(registry)
        with self.subTest(registry='non-mock with unconfigured control_identity'):
            self.assert_unreadable_identity(SimpleNamespace(control_identity=Mock(), state=Mock()))

    def assert_unreadable_identity(self, registry):
        run = daemon.Run('demo', UNIT, True, 'stopping', 'boot', '')
        self.service.registry = registry
        self.manager.observe = Mock(return_value='empty')
        self.manager.processes_gone = Mock(return_value=True)
        walk = self.manager.recorded_cgroup_clear = Mock(return_value=True)
        with self.assertLogs(daemon.log, 'ERROR'):
            self.assertEqual(self.service._recorded_cgroup_clear(run), (None, daemon.CGROUP_UNREAD))
            self.service._reconcile(run, cgroup=MOVED)
        walk.assert_not_called()
        registry.state.assert_called_once_with('demo', 'stopping', daemon.CGROUP_UNREAD.removeprefix('unit gone; '))

    def test_empty_unit_requires_both_paths_before_termination(self):
        run = daemon.Run('demo', UNIT, True, 'running', 'boot', '')
        self.manager.observe = Mock(return_value='empty')
        self.manager.processes_gone = Mock(return_value=True)
        for first, second, state in ((False, True, 'stopping'), (True, False, 'stopping'),
                                     (None, True, 'stopping'), (True, None, 'stopping'),
                                     (True, True, 'terminated')):
            with self.subTest(recorded=first, supplied=second):
                walk = self.manager.recorded_cgroup_clear = Mock(side_effect=[first, second])
                self.service._reconcile(run, cgroup=MOVED)
                self.assertEqual(walk.call_args_list, [call(UNIT, GROUP), call(UNIT, MOVED)])
                _, actual, detail = self.registry.state.call_args.args
                self.assertEqual(actual, state)
                if state == 'stopping':
                    self.assertIn('cgroup', detail)

    def test_terminal_row_does_not_skip_a_second_path_or_an_unreadable_record(self):
        self.registry.get.return_value = daemon.Run('demo', UNIT, True, 'terminated', 'boot', '')
        self.registry.control_document.return_value = {'cgroup': GROUP}
        for recorded, result in ((False, POPULATED), (None, UNKNOWN), (True, EMPTY)):
            with self.subTest(recorded=recorded):
                walk = self.manager.recorded_cgroup_clear = Mock(side_effect=[recorded, True])
                self.assertEqual(self.tree.confirm(MOVED, 0), result)
                self.assertEqual(walk.call_args_list, [call(UNIT, GROUP), call(UNIT, MOVED)])
        walk = self.manager.recorded_cgroup_clear = Mock(side_effect=[OSError('read failed'), False])
        with self.assertLogs(daemon.log, 'ERROR'):
            self.assertEqual(self.tree.confirm(MOVED, 0), POPULATED)
        self.assertEqual(walk.call_args_list, [call(UNIT, GROUP), call(UNIT, MOVED)])
        self.registry.control_identity.side_effect = ValueError('unreadable')
        with self.assertLogs(daemon.log, 'ERROR'):
            self.assertEqual(self.tree.confirm(MOVED, 0), UNKNOWN)

    def test_empty_existing_cgroup_is_not_death_during_activation(self):
        self.manager._process_still_live = Mock(return_value=False)
        for job, active, gone in (('12', 'inactive', False), ('0', 'activating', False),
                                  ('', 'reloading', False), ('0', 'inactive', True)):
            with self.subTest(job=job, active=active), patch.object(Path, 'read_text', return_value='populated 0\n'):
                self.manager._call = Mock(return_value=f'ControlGroup={GROUP}\nJob={job}\nActiveState={active}')
                self.assertEqual(self.manager.observe(UNIT), 'empty' if gone else 'unknown')
                self.assertIs(self.manager.processes_gone(UNIT), gone)

    @unittest.skipIf(os.name == "nt", "POSIX poll/fd")
    def test_pidfd_fallback_revisits_members_born_after_the_first_signal(self):
        manager = self.manager
        manager._recorded_cgroup_live = Mock(side_effect=[True, True, False])
        manager._subtree = Mock(side_effect=[([101], True), ([202], True)])
        manager._kill_member = Mock(return_value=True)
        clock = Mock()
        clock.monotonic.return_value = 1.0
        with (patch.object(daemon, 'time', clock), patch.object(os, 'open', side_effect=FileNotFoundError),
              patch.object(os, 'kill') as numeric_kill):
            self.assertIs(manager.recorded_cgroup_clear(UNIT, GROUP), True)
        self.assertEqual(manager._kill_member.call_args_list, [call(101, GROUP), call(202, GROUP)])
        numeric_kill.assert_not_called()


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        db = sqlite3.connect(':memory:', isolation_level=None, check_same_thread=False)
        db.execute('CREATE TABLE tripped (connection TEXT PRIMARY KEY, event_type TEXT NOT NULL)')
        with patch.object(store, 'open_store', return_value=db):
            self.stored = store.ConnectionBreaker('unused', clock=self.clock, probe_lease_seconds=3)
        self.addCleanup(self.stored.close)
        self.inner = ConnectionBreaker(self.clock, cooldown_s=1)
        self.breaker = DurableRouteBreaker(self.inner, self.stored)

    def clock(self):
        return self.now

    def trip(self, scope='connection'):
        limit = c.limit_signal(scope, 'test', model=ROUTE[1] if scope == 'model' else None)
        self.assertEqual(self.breaker.record(*ROUTE, {'code': c.PLAN_LIMIT, 'limit': limit}), 'opened')

    def probe(self, scope='connection'):
        self.trip(scope)
        self.now += 2
        answer = self.breaker.admit(*ROUTE, deadline_s=90)
        self.assertTrue(answer['admitted'] and answer['probe'])
        return answer['probe']

    def test_model_probe_cannot_lease_or_clear_a_later_connection_trip(self):
        with patch.object(self.stored, 'begin_probe', wraps=self.stored.begin_probe) as begin:
            token = self.probe('model')
            self.trip()
            self.assertEqual(self.breaker.record(*ROUTE, {'code': None}, token), 'closed')
            begin.assert_not_called()
        self.assertTrue(self.stored.tripped(ROUTE[0]))
        self.assertEqual(self.breaker.state(ROUTE[0]), 'open')

    def test_expired_store_lease_can_renew_on_the_same_trip(self):
        token = self.probe()
        self.now += 5
        with self.assertLogs('recursion_core.daemon.breaker', 'WARNING'):
            self.assertEqual(self.breaker.record(*ROUTE, {'code': None}, token), 'closed')
        self.assertFalse(self.stored.tripped(ROUTE[0]))

    def test_connection_probe_without_a_store_lease_can_clear_its_own_trip(self):
        with (patch.object(self.stored, 'begin_probe', side_effect=sqlite3.OperationalError('busy')),
              self.assertLogs('recursion_core.daemon.breaker', 'ERROR')):
            token = self.probe()
        self.assertEqual(self.breaker.record(*ROUTE, {'code': None}, token), 'closed')
        self.assertFalse(self.stored.tripped(ROUTE[0]))

    def test_new_trip_during_failed_reset_prevents_renewal(self):
        token = self.probe()
        reset = self.stored.reset_after_probe

        def supersede(connection, lease, ok):
            self.trip()  # invalidate the lease before the store can spend it
            return reset(connection, lease, ok)

        with (patch.object(self.stored, 'reset_after_probe', side_effect=supersede),
              patch.object(self.stored, 'begin_probe', wraps=self.stored.begin_probe) as begin):
            self.assertEqual(self.breaker.record(*ROUTE, {'code': None}, token), 'none')
            begin.assert_not_called()
        self.assertTrue(self.stored.tripped(ROUTE[0]))
        self.assertEqual(self.breaker.state(ROUTE[0]), 'open')
        self.now += 1  # the stale result must not restart or extend the new cooldown
        self.assertEqual(self.breaker.state(ROUTE[0]), 'half_open')

    def test_restore_admit_and_record_hold_the_transition_lock_through_store_calls(self):
        # Check from a different thread so an RLock cannot give a false positive.
        def available():
            if not self.breaker._lock.acquire(blocking=False):
                return False
            self.breaker._lock.release()
            return True

        with ThreadPoolExecutor(max_workers=1) as pool:
            def checked(method):
                def check(*args, **kwargs):
                    self.assertFalse(pool.submit(available).result(timeout=5), method.__name__)
                    return method(*args, **kwargs)
                return check

            for obj, name in ((self.inner, 'admit'), (self.inner, 'record'), (self.stored, 'report'),
                              (self.stored, 'tripped'), (self.stored, 'begin_probe'),
                              (self.stored, 'reset_after_probe')):
                self.enterContext(patch.object(obj, name, checked(getattr(obj, name))))
            self.assertTrue(self.breaker.admit(*ROUTE)['admitted'])
            token = self.probe()
            self.assertEqual(self.breaker.record(*ROUTE, {'code': None}, token), 'closed')
            self.assertTrue(pool.submit(available).result(timeout=5))


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(launcher, 'require_launcher_platform'))

    def prepare_launch(self):
        self.system = self.enterContext(patch.object(launcher, 'os'))
        self.system.open.side_effect = [11, 12, 13, 14]
        self.poll = self.enterContext(patch.object(launcher, 'select'))
        self.poller = self.poll.poll.return_value
        self.clock = self.enterContext(patch.object(launcher, 'time'))
        self.clock.monotonic.return_value = 1.0
        self.enterContext(patch.object(launcher, 'private_dir', return_value=Path('run')))
        self.enterContext(patch.object(launcher, '_unit_path_ok', return_value=True))
        self.process = self.enterContext(patch.object(launcher, 'UnitEngineProcess')).return_value
        self.ctx = launcher.RunContext('demo')
        manager = Mock()
        manager.unit_identity.return_value = GROUP, 123
        self.launch = launcher.ProductionLauncher('codex', Mock(), manager, '.', start_timeout_s=2)
        self.launch._wait_env_read = Mock()

    def spawn(self, env):
        return self.launch._spawn_unit(self.ctx, 'engine', ['engine'], env, Path('home'))

    def test_short_and_blocked_writes_finish_the_frame_before_waiting(self):
        self.prepare_launch()
        env = {'KEY': 'x' * 9000}
        payload = json.dumps(env).encode('utf-8')
        expected = b'%d\n' % len(payload) + payload
        received = bytearray()
        steps = iter([1, None, 4000, len(expected)])

        def write(fd, pending):
            self.assertEqual(fd, 14)
            count = next(steps)
            if count is None:
                raise BlockingIOError()
            received.extend(pending[:count])
            return min(count, len(pending))

        self.system.write.side_effect = write
        self.poller.poll.return_value = [(14, self.poll.POLLOUT)]
        self.launch._wait_env_read.side_effect = lambda fd: self.assertEqual(received, expected)
        self.assertIs(self.spawn(env), self.process)
        self.poller.register.assert_called_with(14, self.poll.POLLOUT)
        self.poller.poll.assert_called_once_with(2000)
        self.launch._wait_env_read.assert_called_once_with(14)
        self.assertIs(self.ctx.process, self.process)

    def test_write_timeout_fences_without_publishing(self):
        self.prepare_launch()
        self.clock.monotonic.side_effect = [1.0, 2.0, 2.5]
        self.system.write.side_effect = [2, BlockingIOError()]
        self.poller.poll.return_value = []
        with self.assertRaises(TimeoutError) as caught:
            self.spawn({})
        self.assertEqual(caught.exception.errno, errno.ETIMEDOUT)
        self.poller.poll.assert_called_once_with(500)
        self.assert_failed_launch()

    def test_zero_write_fences_without_publishing(self):
        self.prepare_launch()
        self.system.write.return_value = 0
        with self.assertRaises(OSError) as caught:
            self.spawn({})
        self.assertEqual(caught.exception.errno, errno.EIO)
        self.assert_failed_launch()

    def assert_failed_launch(self):
        self.launch._wait_env_read.assert_not_called()
        self.process.fence.assert_called_once_with('launch_failed')
        self.process.close.assert_called_once_with()
        self.system.close.assert_any_call(14)
        self.system.unlink.assert_called_once_with(Path('run/env.fifo'))
        self.assertIsNone(self.ctx.process)

    def test_newline_in_the_same_chunk_cannot_bypass_line_limit(self):
        proc = object.__new__(launcher.UnitEngineProcess)
        proc._buffer = bytearray(b'ok\n1234\n12345\n')
        proc._cursor = proc._scan = 0
        proc._over = None
        with patch.object(launcher, 'MAX_LINE_BYTES', 4):
            self.assertEqual(proc.read_line(0), 'ok')
            self.assertEqual(proc.read_line(0), '1234')
            with self.assertRaises(OSError) as caught:
                proc.read_line(0)
            self.assertEqual(caught.exception.errno, errno.EMSGSIZE)

    @unittest.skipIf(os.name == "nt", "POSIX poll/fd")
    @unittest.skipUnless(hasattr(os, 'pidfd_open'), 'Linux pidfd')
    def test_high_stdin_and_pidfd(self):
        import fcntl
        import subprocess

        def high(fd):
            try:
                dup = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 1024)
            except OSError as exc:
                if exc.errno in (errno.EINVAL, errno.EMFILE):
                    self.skipTest('descriptor limit too low')
                raise
            self.addCleanup(os.close, dup)
            return dup

        read, write = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        proc = object.__new__(launcher.UnitEngineProcess)
        proc._stdin = high(write)
        proc._lock = MagicMock()
        real_write = os.write
        blocked = True

        def block_once(fd, data):
            nonlocal blocked
            if blocked:
                blocked = False
                raise BlockingIOError()
            return real_write(fd, data)

        with patch.object(os, 'write', side_effect=block_once):
            proc.send('hello')
        self.assertEqual(os.read(read, 10), b'hello\n')
        with subprocess.Popen([sys.executable, '-I', '-S', '-c', 'input()'], stdin=subprocess.PIPE) as child:
            try:
                fd = os.pidfd_open(child.pid)
                self.addCleanup(os.close, fd)
                proc._pidfd = high(fd)
                proc._ended_seen = False
                self.assertFalse(proc._ended())
            finally:
                child.communicate(b'\n', timeout=10)
            self.assertTrue(proc._ended())


class LifecycleTests(unittest.TestCase):
    def test_delayed_outer_handoff_cannot_invalidate_a_new_adoption(self):
        owner = Mock()
        service = hooks.HostPersistenceService(hooks=owner, platform='linux')
        self.addCleanup(service.stop)
        ctx = SimpleNamespace(state_dir='demo')
        backend = Mock()
        backend.expected_lock_path.return_value = os.path.abspath('demo/lock')
        backend.verify_and_acquire_lock.side_effect = hooks.PersistenceRefused('scope_refused', 'already_running')
        first, second = Mock(held=True), Mock(held=True)
        with (patch.object(hooks, 'persistence_for', return_value=backend),
              patch.object(hooks, 'process_held_lock', side_effect=[first, second])):
            service.start(ctx)
            stale = first.add_release_listener.call_args.args[0]
            service.stop()
            first.remove_release_listener.assert_called_once_with(stale)
            service.start(ctx)
            current = second.add_release_listener.call_args.args[0]

        def check_unlocked():
            acquired = service._lock.acquire(blocking=False)
            if acquired:
                service._lock.release()
            return acquired

        orphan = Mock()
        with ThreadPoolExecutor(max_workers=1) as pool:
            orphan.release.side_effect = lambda: self.assertTrue(pool.submit(check_unlocked).result(timeout=5))
            stale(orphan)
        orphan.release.assert_called_once_with()
        owner.begin_close.assert_not_called()
        self.assertTrue(service.ready)
        self.assertIs(service._lock_handle, second)
        handoff = Mock()
        with self.assertLogs(hooks.__name__, 'ERROR'):
            current(handoff)
        self.assertFalse(service.ready)
        owner.begin_close.assert_called_once_with()
        service.stop()
        handoff.release.assert_called_once_with()

    def test_plugin_failure_still_closes_breaker_before_releasing_locks(self):
        for breaker_fails in (False, True):
            with self.subTest(breaker_fails=breaker_fails):
                order = Mock()
                error = RuntimeError('plugins failed')
                order.plugins.close.side_effect = error
                if breaker_fails:
                    order.breaker.close.side_effect = OSError('breaker failed')
                order.server.SUPPORTS_DEFERRED_LOCK_RELEASE = True
                order.mcp.SUPPORTS_DEFERRED_LOCK_RELEASE = True
                with self.assertRaises(RuntimeError) as caught:
                    teardown_composition(hooks=None, context=None, door=None, server=order.server,
                                         mcp_server=order.mcp, plugins=order.plugins, breaker=order.breaker,
                                         hostos_svc=order.host)
                self.assertIs(caught.exception, error)
                self.assertEqual(order.mock_calls, [
                    call.mcp.close(release_lock=False), call.server.close(release_lock=False),
                    call.plugins.close(), call.breaker.close(), call.host.release_for_composition(),
                    call.mcp.release_lock(), call.server.release_lock(),
                ])


if __name__ == '__main__':
    unittest.main()
