"""Anything at the plugins path that is not a folder gives one refused row, and a good label map loads as before.

``$XDG_CONFIG_HOME/recursion/plugins`` is the install directory. When a regular file, a link that
leads nowhere, a link to a file or a FIFO stands there instead, the run loads no plugin, and the
plugin rows (``route_records``) and ``plugin.list`` (``inventory``) carry ONE refused row for that
path: what was found there and what to do (move it away and make the folder). What stands there is
looked at with ``lstat`` and is never opened, so a FIFO cannot make the start or a row wait. Each
call is bounded by ``PLUGIN_READ_GUARD_SECONDS`` (``test_plugin_read_guard``). A stand-in plugin
named on the command line writes a marker when its code runs, and the marker must stay absent.

The guard at the end: an install.json whose labels use the two accepted spellings loads every
granted plugin with its label, as it did before.
"""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from recursion_core.daemon import plugins
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.daemon.tests.test_plugin_read_guard import PLUGIN_READ_GUARD_SECONDS, TAIL
from recursion_core.plugin_security.tests.support import FakeGilProbe, needs_crypto

LINUX = os.name == 'posix' and os.uname().sysname == 'Linux'
LINUX_ONLY = ('Linux-only: the plugin host checks file ownership by uid; on Windows PluginHost refuses '
              'PlatformUnsupported, covered by daemon/tests/test_windows_refusal.py')
# What lstat finds at the plugins path, in the words of the refused row.
FOUND = {'file': 'a regular file', 'dangling link': 'a symbolic link (links are not followed)',
         'link to a file': 'a symbolic link (links are not followed)', 'fifo': 'a FIFO (named pipe)'}


@unittest.skipUnless(LINUX, LINUX_ONLY)
class NotAFolderTests(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-not-a-folder-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o700)
        self.opened, self.fifos = [], []
        real_open = os.open

        def recorded_open(path, *args, **kwargs):
            self.opened.append(os.fsdecode(path) if isinstance(path, (str, bytes, os.PathLike)) else repr(path))
            return real_open(path, *args, **kwargs)

        patcher = mock.patch.object(os, 'open', recorded_open)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._unblock)

    def _unblock(self):
        """Give a FIFO reader that waits a writer, so a failing case cannot hang the run."""
        for path in self.fifos:
            try:
                fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            except OSError:
                continue
            os.close(fd)

    def bounded(self, what, call):
        import threading
        box = {}

        def run():
            try:
                box['value'] = call()
            except BaseException as exc:  # noqa: BLE001 - re-raised in the test thread
                box['error'] = exc

        thread = threading.Thread(target=run, name='plugins-path-not-a-folder', daemon=True)
        thread.start()
        thread.join(PLUGIN_READ_GUARD_SECONDS)
        if thread.is_alive():
            self._unblock()
            thread.join(PLUGIN_READ_GUARD_SECONDS)
            self.fail('%s did not answer within %g s: something at the plugins path was opened'
                      % (what, PLUGIN_READ_GUARD_SECONDS))
        if 'error' in box:
            raise box['error']
        return box['value']

    def plant(self, kind, case):
        """A config directory whose plugins path is ``kind``, and one stand-in plugin elsewhere that marks a run."""
        root = self.tmp / ('%s-%s' % (kind.replace(' ', '-'), case))
        config = root / 'config' / 'recursion'
        config.mkdir(parents=True, mode=0o700)
        path = config / 'plugins'
        if kind == 'file':
            path.write_text('{}')
            os.chmod(path, 0o600)
        elif kind == 'dangling link':
            os.symlink(root / 'nowhere', path)
        elif kind == 'link to a file':
            target = root / 'install.json'
            target.write_text('{}')
            os.chmod(target, 0o600)
            os.symlink(target, path)
        else:
            os.mkfifo(path, 0o600)
            self.fifos.append(str(path))
        marks = root / 'marks'
        marks.mkdir(mode=0o700)
        source = ('open(%r, "w").close()\n' % str(marks / 'ran')).encode()
        named = root / 'named' / 'fixture.named'
        fx.write_plugin(named, source, plugin_id='fixture.named', permissions=('panel',))
        return config, path, named, marks

    def test_anything_but_a_folder_at_the_plugins_path_gives_one_refused_row(self):
        for kind, found in FOUND.items():
            for available in (True, False):
                with self.subTest(kind=kind, verification_available=available):
                    config, path, named, marks = self.plant(kind, available)

                    def start():
                        return plugins.PluginHost(config, config.parent / 'state', plugin_dirs=(named,),
                                                  gil_probe=FakeGilProbe(), verification_available=lambda: available)
                    with self.assertLogs('recursion_core.daemon.plugins', 'ERROR'):
                        host = self.bounded('the daemon start (PluginHost)', start)
                    self.addCleanup(host.close)
                    own = [r for r in host.records if r['source'] == str(path)]
                    self.assertEqual(len(own), 1, host.records)
                    record = own[0]
                    self.assertEqual((record['state'], record['code'], record['plugin_id']),
                                     ('refused', 'plugin_directory_untrusted', None))
                    self.assertIn('install directory %s %s; found: %s; ' % (path, plugins.DIRECTORY_REFUSED, found),
                                  record['detail'])
                    self.assertIn('it is not a folder, so it was not opened', record['detail'])
                    self.assertIn('move it away (or remove it) and make %s a directory of your own' % path,
                                  record['detail'])
                    self.assertTrue(record['detail'].endswith(', then restart the daemon'), record['detail'])
                    rows = self.bounded('the plugin rows (route_records)', host.route_records)
                    mine = [r for r in rows if r['id'] == 'plugin:plugins']
                    self.assertEqual(len(mine), 1, rows)
                    self.assertTrue(mine[0]['blocker'].startswith('refused: plugin_directory_untrusted: install '
                                                                  'directory %s ' % path), mine[0])
                    self.assertTrue(mine[0]['blocker'].endswith(TAIL), mine[0])
                    self.assertFalse(mine[0]['configured'])
                    listed = self.bounded('plugin.list (inventory)', host.inventory)
                    self.assertEqual([p for p in listed['plugins'] if p['source'] == str(path)], [record])
                    self.assertIn('found: %s' % found, listed['install_file'])
                    # nothing is loaded, none of its code ran, nothing at the plugins path was opened
                    self.assertIsNone(host.loader)
                    self.assertEqual([r['state'] for r in host.records], ['refused', 'refused'])
                    self.assertEqual(sorted(p.name for p in marks.iterdir()), [], 'plugin code ran')
                    self.assertEqual([p for p in self.opened if p == str(path) or p.startswith(str(path) + os.sep)],
                                     [])

    def test_no_folder_and_nothing_at_the_plugins_path_gives_no_row(self):
        config = self.tmp / 'none' / 'config' / 'recursion'
        config.mkdir(parents=True, mode=0o700)
        host = plugins.PluginHost(config, config.parent / 'state', gil_probe=FakeGilProbe(),
                                  verification_available=lambda: True)
        self.addCleanup(host.close)
        self.assertEqual((host.records, host.route_records()), ([], []))
        self.assertNotIn('install_file', host.inventory())


@unittest.skipUnless(LINUX, LINUX_ONLY)
@needs_crypto
class AcceptedLabelsTests(unittest.TestCase):
    """A guard: the two accepted spellings load every granted plugin with its label, as before."""

    def test_both_accepted_spellings_load_with_their_labels(self):
        tmp = Path(tempfile.mkdtemp(prefix='rc-labels-kept-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        os.chmod(tmp, 0o700)
        config = tmp / 'config' / 'recursion'
        grants, labels = [], {}
        for plugin_id, label in (('fixture.verified', 'verified'), ('fixture.nonverified', 'non_verified'),
                                 ('fixture.unlisted', None)):
            source = fx.OPERATOR_SOURCE + ('\nNAME = %r\n' % plugin_id).encode()
            manifest = fx.write_plugin(config / 'plugins' / plugin_id, source, plugin_id=plugin_id,
                                       permissions=('panel',))
            grants.append(fx.grant_for(source, plugin_id=plugin_id, permissions=('panel',)))
            if label is not None:
                labels[hashlib.sha256(manifest).hexdigest()] = label
        fx.write_install(config, grants=grants, registry_labels=labels)
        with self.assertNoLogs('recursion_core.daemon.plugins', 'WARNING'):
            host = plugins.PluginHost(config, tmp / 'state', gil_probe=FakeGilProbe())
        self.addCleanup(host.close)
        got = {r['plugin_id']: (r['state'], r['registry_label']) for r in host.records}
        self.assertEqual(got, {'fixture.verified': ('loaded', 'verified'),
                               'fixture.nonverified': ('loaded', 'non_verified'),
                               'fixture.unlisted': ('loaded', 'unlisted')})
        shown = {r['id']: r['blocker'].rpartition('; registry label: ')[2] for r in host.route_records()}
        self.assertEqual(shown, {'plugin:fixture.verified': 'verified' + TAIL,
                                 'plugin:fixture.nonverified': 'non-verified' + TAIL,
                                 'plugin:fixture.unlisted': 'unlisted' + TAIL})
        self.assertNotIn('install_file', host.inventory())


if __name__ == '__main__':
    unittest.main()
