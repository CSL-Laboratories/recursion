"""Persistence failures at specific I/O boundaries, without timing races or live services."""

from contextlib import redirect_stdout
import errno
import io
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core.control import accept_risk
from recursion_core.daemon import evidence_installed as evidence
from recursion_core.plugin_security import registry
from recursion_core.plugin_security.tests.test_plugin_cli_install import ProfileCase
from recursion_core.plugin_security.tests.test_registry import _FixtureTree
from recursion_core.subscription_routes import policy


def _io(module, **calls):
    """Override only the module's OS calls, including POSIX-only names on Windows."""
    return mock.patch.object(module, 'os', SimpleNamespace(**(vars(os) | calls)))


def _close_error(fd):
    os.close(fd)
    raise OSError(errno.EIO, 'close failed')


class TempCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()


class RiskStoreTests(TempCase):
    def test_stores_sync_and_close_before_replacing(self):
        rows = {'setting': {'state': 'off'}}
        for writer, name in ((accept_risk._write_rows, accept_risk.REFUSALS),
                             (accept_risk._write_confirmations, accept_risk.CONFIRMATIONS)):
            with self.subTest(name=name):
                target = self.root / name
                target.write_bytes(b'previous')
                sync = mock.Mock(wraps=os.fsync)
                close = mock.Mock(wraps=os.close)

                def replace(source, dest):
                    self.assertEqual((source.parent, dest), (self.root, target))
                    self.assertEqual(target.read_bytes(), b'previous')
                    sync.assert_called_once()
                    close.assert_called_once_with(sync.call_args.args[0])
                    os.replace(source, dest)

                with _io(accept_risk, fsync=sync, close=close, replace=replace):
                    writer(self.root, rows)
                self.assertEqual(json.loads(target.read_bytes()), {'version': accept_risk.STORE_VERSION, 'rows': rows})
                if os.name == 'posix':
                    self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_failed_store_write_closes_descriptor_and_removes_only_temp(self):
        target = self.root / accept_risk.REFUSALS
        target.write_bytes(b'previous')
        for operation in ('fdopen', 'fsync', 'close', 'replace'):
            with self.subTest(operation=operation):
                close = mock.Mock(side_effect=_close_error if operation == 'close' else os.close)
                calls = {'close': close}
                if operation != 'close':
                    calls[operation] = mock.Mock(side_effect=OSError(errno.ENOSPC, operation))
                with _io(accept_risk, **calls), self.assertRaises(OSError) as raised:
                    accept_risk._write_rows(self.root, {'new': {}})
                self.assertEqual(raised.exception.errno, errno.EIO if operation == 'close' else errno.ENOSPC)
                close.assert_called_once()
                self.assertEqual(target.read_bytes(), b'previous')
                self.assertEqual(list(self.root.iterdir()), [target])

    def test_owned_read_refuses_folder_stat_and_file_close_errors(self):
        folder = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=42)
        file = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=42)
        for fault in ('folder stat', 'file close'):
            with self.subTest(fault=fault):
                error = OSError(errno.EIO, fault)
                stats = mock.Mock(side_effect=[error] if fault == 'folder stat' else [folder, file])
                close = mock.Mock(side_effect=[None] if fault == 'folder stat' else [error, None])
                with _io(accept_risk, geteuid=lambda: 42, open=mock.Mock(side_effect=[10, 11]),
                         fstat=stats, fdopen=mock.Mock(return_value=io.BytesIO(b'{}')), close=close):
                    result = accept_risk._read_owned(self.root / 'rows.json', owner=42, limit=100)
                self.assertEqual(result, (None, 'it cannot be read (OSError)'))
                self.assertEqual(close.call_args_list, [mock.call(10)] if fault == 'folder stat'
                                 else [mock.call(11), mock.call(10)])


class HermesConfigTests(TempCase):
    def test_only_missing_paths_count_as_absent(self):
        folder = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700)
        for path, before in (('.hermes', []), ('config.yaml', [folder])):
            with self.subTest(path=path):
                with _io(policy, lstat=mock.Mock(side_effect=before + [FileNotFoundError()])):
                    self.assertFalse(policy._hermes_config_is_ours('hermes', str(self.root)))
                with _io(policy, lstat=mock.Mock(side_effect=before + [OSError(errno.EIO, 'stat')])), \
                        self.assertRaises(policy.SubscriptionRouteRefused) as raised:
                    policy._hermes_config_is_ours('hermes', str(self.root))
                self.assertEqual(raised.exception.cause, 'hermes_config_blocks_adopt_override')
                self.assertEqual(raised.exception.detail, path)

    def test_config_read_errors_refuse_and_close_both_descriptors(self):
        folder = SimpleNamespace(st_mode=stat.S_IFDIR)
        file = SimpleNamespace(st_mode=stat.S_IFREG, st_uid=42, st_size=len(policy._HERMES_ADOPT_YAML))
        for fault in ('fstat', 'read', 'close'):
            with self.subTest(fault=fault):
                calls = dict(fstat=mock.Mock(return_value=file), read=mock.Mock(return_value=policy._HERMES_ADOPT_YAML),
                             close=mock.Mock())
                error = OSError(errno.EIO, fault)
                calls[fault].side_effect = [error, None] if fault == 'close' else error
                with _io(policy, lstat=mock.Mock(side_effect=[folder, file]), geteuid=lambda: 42,
                         open=mock.Mock(side_effect=[10, 11]), **calls), \
                        self.assertRaises(policy.SubscriptionRouteRefused) as raised:
                    policy._hermes_config_is_ours('hermes', str(self.root))
                self.assertEqual(raised.exception.cause, 'hermes_config_blocks_adopt_override')
                self.assertEqual(calls['close'].call_args_list, [mock.call(11), mock.call(10)])

    def test_switch_write_failure_removes_new_file_and_leaves_existing_file_alone(self):
        path = self.root / 'config.yaml'
        for fault, operation in (('write', mock.Mock(return_value=1)),
                                 ('fsync', mock.Mock(side_effect=OSError(errno.ENOSPC, 'sync'))),
                                 ('close', _close_error)):
            with self.subTest(fault=fault), _io(policy, **{fault: operation}):
                with self.assertRaises(OSError) as raised:
                    policy._create_adopt_switch(str(path))
                self.assertEqual(raised.exception.errno, errno.ENOSPC if fault == 'fsync' else errno.EIO)
                self.assertFalse(path.exists())
        path.write_bytes(b'existing')
        with self.assertRaises(FileExistsError):
            policy._create_adopt_switch(str(path))
        self.assertEqual(path.read_bytes(), b'existing')

    def test_failed_directory_publish_refuses_and_cleans_staged_switch(self):
        parent = self.root / '.hermes'

        def create(name, *, dir_fd):
            self.assertEqual(dir_fd, 10)
            staging, = self.root.iterdir()
            (staging / name).write_bytes(policy._HERMES_ADOPT_YAML)

        def rename(source, dest):
            self.assertEqual((Path(source) / 'config.yaml').read_bytes(), policy._HERMES_ADOPT_YAML)
            Path(dest).mkdir()
            (parent / 'config.yaml').write_bytes(b'other')
            raise OSError(errno.EIO, 'rename')

        with _io(policy, open=mock.Mock(return_value=10), close=mock.Mock(), fsync=mock.Mock(), rename=rename), \
                mock.patch.object(policy, '_create_adopt_switch', create), \
                self.assertRaises(policy.SubscriptionRouteRefused) as raised:
            policy._stage_hermes_dir('hermes', str(self.root), str(parent))
        self.assertEqual(raised.exception.cause, 'hermes_config_blocks_adopt_override')
        self.assertEqual(list(self.root.iterdir()), [parent])
        self.assertEqual((parent / 'config.yaml').read_bytes(), b'other')

    def test_directory_sync_is_best_effort_and_borrowed_fd_is_never_closed(self):
        close = mock.Mock(side_effect=OSError(errno.EIO, 'close'))
        sync = mock.Mock(side_effect=OSError(errno.EIO, 'sync'))
        with _io(policy, open=mock.Mock(return_value=10), close=close, fsync=sync):
            policy._fsync_dir(str(self.root))
            policy._fsync_dir(11)
        self.assertEqual(sync.call_args_list, [mock.call(10), mock.call(11)])
        close.assert_called_once_with(10)


class RegistryTests(ProfileCase):
    def setUp(self):
        super().setUp()
        self.write_registry()
        self.tree = _FixtureTree(self.registry)
        self.entry_dir = self.registry / 'registry' / 'fixture.unsigned'
        self.entry_path = self.entry_dir / 'entry.json'
        self.enterContext(mock.patch.object(registry, 'platform_gap', return_value=None))
        self.enterContext(mock.patch.object(registry, '_Tree', return_value=self.tree))

    def test_non_file_entry_is_reported_without_reading_it(self):
        for kind, code in (('link', 'registry_symlink'), ('dir', 'entry_unexpected_file'),
                           ('other', 'entry_unexpected_file')):
            listing = [('entry.json', str(self.entry_path), kind)]
            with self.subTest(kind=kind), mock.patch.object(self.tree, 'children', return_value=listing), \
                    mock.patch.object(self.tree, 'read') as read:
                report = registry.Report(self.tree.path)
                self.assertIsNone(registry._check_entry(report, self.tree, str(self.entry_dir), False))
                read.assert_not_called()
                self.assertEqual(report.codes(), [code])
                self.assertEqual(report.errors[0].path, 'registry/fixture.unsigned/entry.json')

    def test_entry_changes_between_listing_and_read_are_reported_and_tree_closed(self):
        path = str(self.entry_path)
        for error, code in ((registry._Symlink(path), 'registry_symlink'),
                            (registry._NotRegular(path), 'registry_unexpected_file'),
                            (OSError(errno.EIO, 'read failed'), 'root_unavailable')):
            with self.subTest(code=code), mock.patch.object(self.tree, 'read', side_effect=error) as read, \
                    mock.patch.object(self.tree, 'close') as close:
                report = registry.check_registry(self.registry)
                read.assert_called_once_with(path, registry.MAX_ENTRY_BYTES)
                close.assert_called_once_with()
                self.assertEqual(report.codes(), [code])
                self.assertEqual(report.checked, [])
                if code == 'root_unavailable':
                    self.assertEqual(report.errors[0].detail, 'read failed')
                else:
                    self.assertEqual(report.errors[0].path, 'registry/fixture.unsigned/entry.json')

    def test_release_absent_from_listing_stays_missing_even_if_visible_later(self):
        children = self.tree.children

        def listing(path):
            return [entry for entry in children(path) if entry[0] != '1.0.0']

        self.assertTrue((self.entry_dir / '1.0.0').is_dir())
        with mock.patch.object(self.tree, 'children', listing):
            report = registry.check_registry(self.registry)
        self.assertEqual(report.codes(), ['release_directory_missing'])
        self.assertEqual(report.errors[0].path, 'registry/fixture.unsigned/1.0.0')
        self.assertEqual(report.checked, [])


class InstalledEvidenceTests(TempCase):
    def setUp(self):
        super().setUp()
        wheel = self.root / 'package.whl'
        wheel.write_bytes(b'wheel')
        self.out = self.root / 'out'
        self.ev = evidence.InstalledHarness(self.out, self.root / 'venv', wheel, engine_binary=self.root / 'engine')
        self.ev.work.mkdir(parents=True)
        self.ev.config = self.root / '.config' / 'recursion'
        self.ev.run = mock.Mock(return_value=SimpleNamespace(stdout=f'{self.ev.venv}/package\n1\nFalse\n'))
        self.ev.systemctl = mock.Mock(return_value='')
        self.routes = evidence.routes_for(self.ev.engine_binary, self.ev.model)
        self.path = self.ev.config / 'routes.json'
        self.md = self.out / 'evidence.md'
        self.report = self.out / 'evidence.json'
        self.output = self.enterContext(redirect_stdout(io.StringIO()))

    def test_staged_mode_is_set_on_the_open_descriptor(self):
        sync = mock.Mock(wraps=os.fsync)
        chmod = mock.Mock()
        sizes = []

        def set_mode(fd, mode):
            sizes.append(os.fstat(fd).st_size)

        fchmod = mock.Mock(side_effect=set_mode)
        with _io(evidence, fchmod=fchmod, chmod=chmod, fsync=sync):
            with evidence._staged_text(self.md, 'draft', mode=0o640) as staged:
                sync.assert_called_once()
                fd = sync.call_args.args[0]
                fchmod.assert_called_once_with(fd, 0o640)
                chmod.assert_not_called()
                self.assertEqual(sizes, [staged.stat().st_size])
                with self.assertRaises(OSError):
                    os.fstat(fd)
        self.assertFalse(staged.exists())

    def test_create_routes_links_synced_private_sibling_without_fchmod(self):
        chmod = mock.Mock(wraps=os.chmod)
        synced = []

        def sync(fd):
            synced.append(os.fstat(fd).st_size)
            os.fsync(fd)

        def publish(source, dest):
            self.assertEqual((source.parent, dest), (self.path.parent, self.path))
            self.assertFalse(self.path.exists())
            self.assertEqual(json.loads(source.read_bytes()), self.routes)
            self.assertEqual(synced, [source.stat().st_size])
            chmod.assert_called_with(source, 0o600)
            os.link(source, dest)

        link = mock.Mock(side_effect=publish)
        with _io(evidence, chmod=chmod, fsync=sync, link=link) as ops:
            vars(ops).pop('fchmod', None)
            self.ev.prepare()
        link.assert_called_once()
        self.assertEqual(json.loads(self.path.read_bytes()), self.routes)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_existing_routes_are_neither_rewritten_nor_chmodded(self):
        self.path.parent.mkdir(parents=True)
        for matches in (True, False):
            with self.subTest(matches=matches):
                original = json.dumps(self.routes if matches else {'other': True}, indent=4).encode() + b'\n'
                self.path.write_bytes(original)
                os.utime(self.path, (1000000000, 1000000000))
                before = self.path.stat()
                chmod = mock.Mock(wraps=os.chmod)
                with _io(evidence, chmod=chmod, fsync=mock.Mock(side_effect=AssertionError('unexpected write'))):
                    if matches:
                        self.ev.prepare()
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'routes_present'):
                            self.ev.prepare()
                chmod.assert_called_once_with(self.ev.work, 0o700)
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(self.path.stat().st_mtime_ns, before.st_mtime_ns)

    def test_competing_routes_creator_wins_and_its_content_is_checked(self):
        for matches in (False, True):
            with self.subTest(matches=matches):
                winner = json.dumps(self.routes if matches else {'other': True}).encode() + b'\n'

                def race(source, dest):
                    dest.write_bytes(winner)
                    os.link(source, dest)  # The real filesystem returns EEXIST.

                with _io(evidence, link=race):
                    if matches:
                        self.ev.prepare()
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'routes_present'):
                            self.ev.prepare()
                self.assertEqual(self.path.read_bytes(), winner)
                self.assertEqual(list(self.path.parent.iterdir()), [self.path])
                self.path.unlink()

    def test_routes_sync_and_link_failures_leave_no_file(self):
        for operation in ('fsync', 'link'):
            failure = mock.Mock(side_effect=OSError(errno.ENOSPC, operation))
            with self.subTest(operation=operation), _io(evidence, **{operation: failure}):
                with self.assertRaises(OSError) as raised:
                    self.ev.prepare()
                self.assertEqual(raised.exception.errno, errno.ENOSPC)
                self.assertEqual(list(self.path.parent.iterdir()), [])
                self.ev.run.assert_not_called()

    def _previous_evidence(self):
        self.md.write_bytes(b'# Previous\n')
        self.report.write_bytes(b'{"previous": true}')
        if os.name == 'posix':
            self.md.chmod(0o640)
            self.report.chmod(0o600)
        self.ev.installed = {'version': 'test'}
        self.ev.checks = [{'check': 'ready', 'ok': True, 'detail': ''}]

    def _assert_previous_evidence(self):
        self.assertEqual(self.ev.out, self.out)
        self.assertEqual(set(self.out.iterdir()), {self.ev.work, self.md, self.report})
        self.assertEqual(self.md.read_bytes(), b'# Previous\n')
        self.assertEqual(self.report.read_bytes(), b'{"previous": true}')
        self.assertEqual(self.output.getvalue(), '')

    def test_first_publication_keeps_failed_check_and_exit_code(self):
        self.ev.engine_binary = None
        self.ev.checks = [{'check': 'ready', 'ok': False, 'detail': 'unavailable'}]
        self.assertEqual(self.ev.finish(), 1)
        self.assertEqual(json.loads(self.report.read_bytes())['checks'], self.ev.checks)
        self.assertIn(b'**stand-in engine**', self.md.read_bytes())
        self.assertIn(b'**FAIL**: ready (`unavailable`)', self.md.read_bytes())
        self.assertEqual(set(self.out.iterdir()), {self.ev.work, self.md, self.report})

    def test_finish_relabels_before_replacement_and_publishes_json_last(self):
        self._previous_evidence()
        modes = {p: stat.S_IMODE(p.stat().st_mode) for p in (self.md, self.report)}
        published = []
        sync = mock.Mock(wraps=os.fsync)

        def replace(source, dest):
            self.assertEqual(source.parent, dest.parent)
            self.assertNotEqual(source, dest)
            self.assertEqual(sync.call_count, 2)
            self.assertEqual(stat.S_IMODE(source.stat().st_mode), modes[dest])
            self.assertEqual(self.report.read_bytes(), b'{"previous": true}')
            if dest == self.md:
                self.assertEqual(self.md.read_bytes(), b'# Previous\n')
                markdown = source.read_text(encoding='utf-8')
                self.assertIn('installed build, one supervised session', markdown)
                self.assertIn(evidence.spec_label(), markdown)
                self.assertIn('a real agent CLI', markdown)
                self.assertIn('not run in installed mode', markdown)
            else:
                self.assertIn(b'installed build', self.md.read_bytes())
                data = json.loads(source.read_bytes())
                self.assertEqual(data['harness'], 'recursion_core/daemon/evidence_installed.py')
                self.assertEqual(data['spec'], evidence.spec_label())
                self.assertEqual(data['installed'], self.ev.installed)
                self.assertEqual(data['steps_written'], list(evidence.STEPS))
                self.assertEqual(data['work_dir'], str(self.ev.work))
            os.replace(source, dest)
            published.append(dest)

        with _io(evidence, fsync=sync, replace=replace):
            self.assertEqual(self.ev.finish(), 0)
        self.assertEqual(published, [self.md, self.report])
        self.assertEqual(set(self.out.iterdir()), {self.ev.work, self.md, self.report})
        self.assertEqual(self.ev.out, self.out)
        self.assertIn(f'{self.out}/evidence.md', self.output.getvalue())

    def test_base_harness_interruption_only_damages_drafts(self):
        self._previous_evidence()

        def interrupted(harness):
            (harness.out / 'evidence.json').write_bytes(b'{')
            raise OSError(errno.ENOSPC, 'draft')

        with mock.patch.object(evidence.e2e.Harness, 'finish', interrupted), self.assertRaises(OSError) as raised:
            self.ev.finish()
        self.assertEqual(raised.exception.errno, errno.ENOSPC)
        self._assert_previous_evidence()

    def test_disk_full_on_either_staged_file_preserves_both_artifacts(self):
        self._previous_evidence()
        for index in (0, 1):
            with self.subTest(index=index):
                sync = mock.Mock(side_effect=[None] * index + [OSError(errno.ENOSPC, 'sync')])
                replace = mock.Mock()
                with _io(evidence, fsync=sync, replace=replace), self.assertRaises(OSError) as raised:
                    self.ev.finish()
                self.assertEqual(raised.exception.errno, errno.ENOSPC)
                replace.assert_not_called()
                self._assert_previous_evidence()

    def test_mode_failure_before_publication_discards_both_temps(self):
        self._previous_evidence()
        chmod = mock.Mock(side_effect=[None, PermissionError(errno.EACCES, 'chmod')])
        with _io(evidence, fchmod=chmod), self.assertRaises(PermissionError):
            self.ev.finish()
        self._assert_previous_evidence()

    def test_failed_json_replace_leaves_complete_markdown_and_previous_json(self):
        self._previous_evidence()

        def replace(source, dest):
            if dest == self.report:
                raise OSError(errno.ENOSPC, 'replace')
            os.replace(source, dest)

        with _io(evidence, replace=replace), self.assertRaises(OSError) as raised:
            self.ev.finish()
        self.assertEqual(raised.exception.errno, errno.ENOSPC)
        self.assertEqual(self.report.read_bytes(), b'{"previous": true}')
        self.assertIn(b'installed build, one supervised session', self.md.read_bytes())
        self.assertEqual(set(self.out.iterdir()), {self.ev.work, self.md, self.report})
        self.assertEqual(self.output.getvalue(), '')

    def test_cli_recursion_and_invalid_json_use_bounded_fallback(self):
        stdout = 'x' * 2500 + 'tail'
        expected = {'unparsed_stdout': stdout[-2000:]}
        self.assertEqual(evidence.answer_of(stdout), expected)
        with mock.patch.object(evidence.json, 'loads', side_effect=RecursionError):
            self.assertEqual(evidence.answer_of(stdout), expected)
        self.assertEqual(evidence.answer_of('{"code":"ok"}'), {'code': 'ok'})
