"""D45: the registry's wal mode on Linux. copy_publish stays the class default and is not touched here.

Run by itself: python3 core/recursion_core/daemon/tests/test_registry_wal.py
"""

from __future__ import annotations

import errno
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon import (EX_TEMPFAIL, AlreadyRunning, PublishOutcomeUnknown, Registry,
                                   RegistryDurabilityError, RegistryIntegrityError, RegistryWriteFailed)

try:
    from recursion_core.events.db import sqlite_wal_refusal
except ImportError:  # before #718
    sqlite_wal_refusal = None
LINUX = sys.platform.startswith('linux')
WHY = 'wal mode needs Linux and an SQLite that #718 passes'


def _usable() -> bool:
    return LINUX and sqlite_wal_refusal is not None and sqlite_wal_refusal() is None


class _Failing:
    """The writer connection, with one statement made to raise (a proxy: sqlite3.Connection cannot be patched)."""

    def __init__(self, conn, statement, error):
        self._conn, self._statement, self._error = conn, statement, error

    def execute(self, sql, *args):
        if sql == self._statement:
            raise self._error
        return self._conn.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _sqlite_error(kind, code, text):
    error = kind(text)
    error.sqlite_errorcode = code
    return error


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-registry-wal-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = self.tmp / 'state'
        self.state.mkdir(mode=0o700)

    def open(self, mode='wal'):
        registry = Registry(self.state, mode=mode)
        self.addCleanup(registry.close)
        return registry

    def raw(self):
        conn = sqlite3.connect(self.state / 'runs.sqlite3', isolation_level=None)
        self.addCleanup(conn.close)
        return conn


@unittest.skipUnless(LINUX, 'the registry runs on Linux only')
class TheDefault(_Base):
    def test_the_class_default_is_copy_publish_and_takes_no_sidecar_lock(self) -> None:
        self.assertEqual('copy_publish', Registry.__init__.__kwdefaults__['mode'])
        registry = Registry(self.state)
        self.addCleanup(registry.close)
        self.assertEqual('copy_publish', registry.mode)
        registry.add('r1', 'boot')
        self.assertFalse((self.state / 'runs.sqlite3.lock').exists())

    def test_an_unknown_mode_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            Registry(self.state, mode='fast')


@unittest.skipUnless(_usable(), WHY)
class InPlace(_Base):
    def test_writes_commit_in_place_with_no_copy_and_no_rename(self) -> None:
        registry = self.open()
        with mock.patch('os.replace', side_effect=AssertionError('wal mode renamed a file')):
            registry.add('r1', 'boot')
            registry.request_stop('r1')
            registry.state('r1', 'running')
            registry.control_put('r1', '{"run_id": "r1"}')
            registry.control_put('r1', '{"run_id": "r1", "state": "stopped"}')
        self.assertEqual(('stopping', True), (registry.get('r1').state, registry.get('r1').stop_requested))
        self.assertEqual([('r1', '{"run_id": "r1", "state": "stopped"}')], registry.control_all())
        raw = self.raw()
        self.assertEqual('wal', raw.execute('PRAGMA journal_mode').fetchone()[0])
        self.assertEqual(5, raw.execute("SELECT value FROM registry_meta WHERE key = 'commit_seq'").fetchone()[0])
        self.assertEqual(0o600, (self.state / 'runs.sqlite3.lock').stat().st_mode & 0o777)

    def test_a_second_process_is_refused_and_the_first_keeps_working(self) -> None:
        registry = self.open()
        with self.assertRaises(AlreadyRunning) as refused:
            Registry(self.state, mode='wal')
        self.assertIn('store_in_use', str(refused.exception))
        registry.add('r1', 'boot')

    def test_a_refused_open_leaves_no_lock_behind(self) -> None:
        with mock.patch.object(Registry, '_install_invariants', side_effect=RegistryIntegrityError('x')):
            with self.assertRaises(RegistryIntegrityError):
                Registry(self.state, mode='wal')
        self.open().add('r1', 'boot')

    def test_the_rules_in_the_file_hold_for_any_writer(self) -> None:
        registry = self.open()
        registry.add('r1', 'boot')
        registry.control_put('r1', '{}')
        registry.request_stop('r1')
        registry.close()
        raw = self.raw()
        raw.execute('PRAGMA recursive_triggers=ON')
        for sql, word in (("DELETE FROM runs", 'registry_append_only'),
                          ("DELETE FROM control_runs", 'registry_append_only'),
                          ("INSERT OR REPLACE INTO control_runs VALUES ('r1', '{}')", 'registry_append_only'),
                          ("UPDATE runs SET stop = 0", 'stop_intent_monotone'),
                          ("UPDATE runs SET state = 'running'", 'stop_never_running')):
            with self.subTest(sql=sql):
                with self.assertRaises(sqlite3.IntegrityError) as refused:
                    raw.execute(sql)
                self.assertIn(word, str(refused.exception))
        raw.execute("UPDATE runs SET state = 'terminated'")
        with self.assertRaises(sqlite3.IntegrityError) as sticky:
            raw.execute("UPDATE runs SET state = 'stopping'")
        self.assertIn('terminal_sticky', str(sticky.exception))

    def test_a_copy_publish_file_is_upgraded_and_a_rollback_and_a_second_upgrade_lose_nothing(self) -> None:
        old = Registry(self.state)
        old.add('r1', 'boot')
        old.control_put('r1', '{"a": 1}')
        old.close()
        wal = Registry(self.state, mode='wal')
        wal.add('r2', 'boot')
        wal.close()
        back = Registry(self.state)                       # copy_publish on the upgraded file: the rollback path
        back.add('r3', 'boot')
        back.control_put('r1', '{"a": 2}')                # INSERT OR REPLACE, recursive_triggers off there
        back.close()
        again = self.open()
        self.assertEqual(['r1', 'r2', 'r3'], [run.run_id for run in again.all()])
        self.assertEqual([('r1', '{"a": 2}')], again.control_all())
        self.assertEqual(2, self.raw().execute("SELECT value FROM registry_meta WHERE key = 'epoch'").fetchone()[0])

    def test_a_trigger_with_other_sql_is_refused(self) -> None:
        self.open().close()
        raw = self.raw()
        raw.execute('DROP TRIGGER runs_no_delete')
        raw.execute('CREATE TRIGGER runs_no_delete BEFORE DELETE ON runs BEGIN SELECT 1; END')
        raw.close()
        with self.assertRaises(RegistryIntegrityError) as refused:
            Registry(self.state, mode='wal')
        self.assertIn('registry_trigger_changed: runs_no_delete', str(refused.exception))

    def test_an_orphan_wal_with_frames_is_refused(self) -> None:
        (self.state / 'runs.sqlite3-wal').write_bytes(b'\x37\x7f\x06\x82' + bytes(60))
        os.chmod(self.state / 'runs.sqlite3-wal', 0o600)
        with self.assertRaises(RegistryIntegrityError) as refused:
            Registry(self.state, mode='wal')
        self.assertIn('registry_orphan_wal', str(refused.exception))

    def test_a_linked_sidecar_is_refused_before_sqlite_opens_it(self) -> None:
        self.open().close()
        (self.state / 'runs.sqlite3-shm').symlink_to(self.tmp / 'elsewhere')
        with self.assertRaises(RegistryIntegrityError) as refused:
            Registry(self.state, mode='wal')
        self.assertIn('store_sidecar', str(refused.exception))


@unittest.skipUnless(_usable(), WHY)
class FailuresAndTheLatch(_Base):
    def test_a_full_disk_is_rolled_back_truncated_and_definite(self) -> None:
        registry = self.open()
        registry.add('r1', 'boot')
        full = _sqlite_error(sqlite3.OperationalError, 13, 'database or disk is full')
        with self.assertRaises(RegistryWriteFailed) as refused:
            with registry._write() as db:
                db.execute("UPDATE runs SET detail = 'x'")
                raise full
        self.assertEqual(errno.ENOSPC, refused.exception.errno)
        self.assertEqual('', registry.get('r1').detail)    # nothing was written, and the registry still works
        self.assertEqual(0, (self.state / 'runs.sqlite3-wal').stat().st_size)
        registry.add('r2', 'boot')

    def test_an_io_error_at_commit_is_unknown_latches_and_runs_on_failed_once(self) -> None:
        registry = self.open()
        calls = []
        registry.on_failed = lambda: calls.append(EX_TEMPFAIL)
        registry.add('r1', 'boot')
        registry.db = _Failing(registry.db, 'COMMIT', _sqlite_error(sqlite3.OperationalError, 10 | (4 << 8), 'disk I/O'))
        with self.assertRaises(PublishOutcomeUnknown):
            registry.add('r2', 'boot')
        for attempt in (lambda: registry.get('r1'), lambda: registry.add('r3', 'boot'), registry.all):
            with self.assertRaises(RegistryDurabilityError):
                attempt()
        self.assertEqual([EX_TEMPFAIL], calls)

    def test_a_commit_interrupted_by_a_base_exception_latches_and_stays_itself(self) -> None:
        registry = self.open()
        calls = []
        registry.on_failed = lambda: calls.append(EX_TEMPFAIL)
        registry.add('r1', 'boot')
        registry.db = _Failing(registry.db, 'COMMIT', KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            registry.add('r2', 'boot')
        with self.assertRaises(RegistryDurabilityError):
            registry.get('r1')
        self.assertEqual([EX_TEMPFAIL], calls)

    def test_a_refused_change_is_rolled_back_and_the_registry_goes_on(self) -> None:
        registry = self.open()
        with self.assertRaises(KeyError):
            registry.request_stop('nobody')
        registry.add('r1', 'boot')
        self.assertIsNone(registry._failed)


@unittest.skipUnless(LINUX, 'the daemon runs on Linux only')
class TheDaemonExits75(unittest.TestCase):
    def test_the_failed_latch_ends_main_with_ex_tempfail(self) -> None:
        from recursion_core.daemon import __main__ as entry
        with mock.patch.object(entry, 'require_free_threaded'), mock.patch.object(entry, 'check_operator_linger'), \
                mock.patch.object(entry.signal, 'signal'), mock.patch.object(entry, 'UserLock'), \
                mock.patch.object(entry, 'Registry') as registry, mock.patch.object(entry, 'Daemon') as daemon, \
                mock.patch.object(entry, 'LoopbackGUI'), \
                mock.patch.dict(entry.os.environ, {'RECURSION_ENGINE_USER': ''}):
            daemon.return_value.sweep.side_effect = lambda: registry.return_value.on_failed()
            with self.assertRaises(SystemExit) as ended:
                entry.main(client=object(), door=object(), port=0, sweep_seconds=60)
        self.assertEqual(EX_TEMPFAIL, ended.exception.code)
        daemon.return_value.close.assert_called_once()

    def test_an_error_raised_after_the_latch_still_ends_main_with_ex_tempfail(self) -> None:
        from recursion_core.control import registry as control_registry
        from recursion_core.daemon import __main__ as entry
        raised = {
            'sweep, daemon registry': ('sweep', PublishOutcomeUnknown(errno.EIO, 'publish_outcome_unknown')),
            'reconcile, daemon registry': ('reconcile', PublishOutcomeUnknown(errno.EIO, 'publish_outcome_unknown')),
            'reconcile, control registry unknown': ('reconcile',
                                                    control_registry.PersistOutcomeUnknown('publish_outcome_unknown')),
            'reconcile, control registry failed': ('reconcile', control_registry.RegistryFailed('registry_failed')),
        }
        for name, (where, error) in raised.items():
            with self.subTest(name=name):
                with mock.patch.object(entry, 'require_free_threaded'), \
                        mock.patch.object(entry, 'check_operator_linger'), mock.patch.object(entry.signal, 'signal'), \
                        mock.patch.object(entry, 'UserLock'), mock.patch.object(entry, 'Registry') as registry, \
                        mock.patch.object(entry, 'Daemon') as daemon, mock.patch.object(entry, 'LoopbackGUI'), \
                        mock.patch.object(entry, 'compose_control') as compose, \
                        mock.patch.object(entry, 'EngineUnitManager'), \
                        mock.patch.dict(entry.os.environ, {'RECURSION_ENGINE_USER': ''}):

                    def latch_then_raise(*_args, **_kwargs):
                        registry.return_value.on_failed()
                        raise error

                    if where == 'sweep':
                        daemon.return_value.sweep.side_effect = latch_then_raise
                    else:
                        compose.return_value.control.reconcile.side_effect = latch_then_raise
                    with self.assertLogs('recursion_core.daemon', 'ERROR'):
                        with self.assertRaises(SystemExit) as ended:
                            entry.main(port=0, sweep_seconds=60)
                self.assertEqual(EX_TEMPFAIL, ended.exception.code)
                daemon.return_value.close.assert_called_once()

    def test_an_error_without_the_latch_is_not_swallowed(self) -> None:
        from recursion_core.daemon import __main__ as entry
        with mock.patch.object(entry, 'require_free_threaded'), mock.patch.object(entry, 'check_operator_linger'), \
                mock.patch.object(entry.signal, 'signal'), mock.patch.object(entry, 'UserLock'), \
                mock.patch.object(entry, 'Registry'), mock.patch.object(entry, 'Daemon') as daemon, \
                mock.patch.object(entry, 'LoopbackGUI'), \
                mock.patch.dict(entry.os.environ, {'RECURSION_ENGINE_USER': ''}):
            daemon.return_value.sweep.side_effect = RuntimeError('not the latch')
            with self.assertRaises(RuntimeError):
                entry.main(client=object(), door=object(), port=0, sweep_seconds=60)


if __name__ == '__main__':
    unittest.main()
