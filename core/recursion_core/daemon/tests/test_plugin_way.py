"""No plugin is loaded from, and no install.json is trusted under, a folder another user can change on the way to
it, and nothing is read by a path that can be swapped between the look and the read.

Whoever can write a folder above the install directory (or above a --plugin directory) can rename that directory
away, put another in its place, or remove it. If the daemon judges the directory by its path and then reads by the
path again, the reserved hosts and credential prefixes of install.json can be dropped and a plugin that names them
runs in the daemon. Each case here builds its own folders in a temporary folder of its own and sets their modes
itself; every plugin.py writes a marker when its code runs, and the markers of the two plugins that name a reserved
host or a reserved credential prefix must stay absent. An audit hook records every file the process opens, so a
case can show that install.json was never opened.

The swaps are made certain by a stand-in wrapped around the host's own steps (the look, the opening of the
directory, the listing), never by a sleep. The races of the last class run real threads against the start, each a
hard count of builds (PLUGIN_RACE_BUILDS). Each start is bounded by PLUGIN_READ_GUARD_SECONDS of the read guard's
tests. ``python -m recursion_core.daemon.tests.test_plugin_way race [builds]`` prints the races' counts.
"""
import collections
import errno
import hashlib
import logging
import os
from pathlib import Path
import shlex
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.daemon import plugins
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.daemon.tests import test_plugin_read_guard as guard
from recursion_core.plugin_security import canonical
from recursion_core.plugin_security import loader as plugin_loader
from recursion_core.plugin_security.tests.test_manifest_v1 import NOTES_SOURCE, v1
from recursion_core.plugin_security.tests.support import FakeGilProbe

# The builds of each race below. It becomes a row of the person's settings file (shipped default 300, the count of
# the earlier races of this host) once that file is at this branch's base.
PLUGIN_RACE_BUILDS = 300

LINUX = sys.platform.startswith('linux')
LINUX_ONLY = 'Linux-only: folder modes, the sticky bit and uid ownership as the plugin host checks them'
SENTENCE = 'install.json was not read, so no plugin was loaded'
SOURCE = b'def registry():\n    return {"panels": []}\n'
# (name, permissions, network destinations, credential refs, granted by the person's install.json)
FOUR = (('res', ('network',), ('api.reserved.example:443',), (), True),
        ('cred', ('credential',), (), ('vault/token',), True),
        ('grant', ('panel',), (), (), True),
        ('plain', ('panel',), (), (), False))
RESERVED = {'hosts': ['reserved.example'], 'credential_prefixes': ['vault/']}
SOUND = {'res': ('refused', 'reserved_destination', None), 'cred': ('refused', 'reserved_credential', None),
         'grant': ('loaded', None, ['panel']), 'plain': ('loaded', None, [])}
UNRESTRICTED = {name: ('loaded', None, []) for name, *_ in FOUR}

_OPENED = []
_RECORDING = threading.Event()


def _audit(event, args):
    if event == 'open' and _RECORDING.is_set() and args and isinstance(args[0], (str, bytes, os.PathLike)):
        _OPENED.append(os.fsdecode(args[0]))


sys.addaudithook(_audit)

# Every folder the process lists by a path while recording (a listing by a descriptor carries no path).
_LISTED = []


def _audit_listing(event, args):
    if event in ('os.listdir', 'os.scandir') and _RECORDING.is_set() and args and isinstance(
            args[0], (str, bytes, os.PathLike)):
        _LISTED.append(os.fsdecode(args[0]))


sys.addaudithook(_audit_listing)


class _Lines(logging.Handler):
    def __init__(self):
        super().__init__(logging.ERROR)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _loosen_back(root):
    """Give every folder under ``root`` back to its owner, so the cleanup can remove it."""
    for top, folders, _ in os.walk(root):
        for name in folders:
            path = os.path.join(top, name)
            if not os.path.islink(path):
                try:
                    os.chmod(path, 0o700)
                except OSError:
                    pass


class Layout:
    """``base``/``config``/``recursion``/``plugins`` with install.json, four plugins named by --plugin in ``base``/own
    (or inside the install directory), and an alternative install directory ``recursion``/alt holding the other
    user's install.json: no reservation, and a grant for ``plain``."""

    def __init__(self, root, *, base=None, inner=False, install=True, labels=False):
        self.root = root
        self.base = base or root / 'b'
        self.xdg = self.base / 'config'
        self.config = self.xdg / 'recursion'
        self.installed = self.config / 'plugins'
        self.marks = root / 'marks'
        self.marks.mkdir(mode=0o700, exist_ok=True)
        self.config.mkdir(parents=True, mode=0o700, exist_ok=True)
        home = self.installed if inner else self.base / 'own'
        self.dirs, grants, self.sources, self.manifests = [], [], {}, {}
        for name, permissions, destinations, credentials, granted in FOUR:
            source = ('open(%r, "w").close()\n' % str(self.marks / name)).encode() + SOURCE
            manifest = canonical({'schema': 'csl-plugin-manifest/vNext', 'plugin_id': 'way.' + name,
                                  'version': '1.0.0', 'artifact_sha256': _digest(source),
                                  'dependency_lock_sha256': '0' * 64, 'install_scripts': [],
                                  'developer_key': fx.FAKE_DEVELOPER_KEY, 'permissions': list(permissions),
                                  'network_destinations': list(destinations), 'credential_refs': list(credentials)})
            fx.write_plugin(home / name, source, manifest=manifest)
            self.dirs.append(home / name)
            self.sources[name] = source
            self.manifests[name] = manifest
            if granted:
                grants.append(fx.grant_for(source, plugin_id='way.' + name, permissions=permissions))
        if install:
            extra = {'registry_labels': {_digest(m): 'verified' for m in self.manifests.values()}} if labels else {}
            fx.write_install(self.config, grants=grants, reserved=RESERVED, **extra)
        else:
            shutil.rmtree(self.installed, True)
        self.alt = self.config / 'alt'
        other = fx.write_install(self.root / 'other', grants=[
            fx.grant_for(self.sources['plain'], plugin_id='way.plain', permissions=('panel',))],
            reserved={'hosts': [], 'credential_prefixes': []})
        os.rename(other, self.alt)

    def ran(self):
        return sorted(p.name for p in self.marks.iterdir())

    def clear(self):
        for p in self.marks.iterdir():
            p.unlink()

    def build(self, dirs=None, available=True):
        """A start of the plugin host: (host, its error lines, the files it opened). An exception is returned."""
        lines = _Lines()
        logger = logging.getLogger('recursion_core.daemon.plugins')
        logger.addHandler(lines)
        del _OPENED[:]
        _RECORDING.set()
        try:
            host = plugins.PluginHost(self.config, self.root / 'state', plugin_dirs=self.dirs if dirs is None else dirs,
                                      gil_probe=FakeGilProbe(), verification_available=lambda: available)
        except Exception as exc:  # noqa: BLE001 - the case reports it
            host = exc
        finally:
            _RECORDING.clear()
            logger.removeHandler(lines)
        return host, lines.lines, list(_OPENED)


class _Unanswered:
    """A stand-in for os.open on a file system whose open is never answered (a FUSE or network file system that does
    not reply): an open of anything under ``root`` waits until the case releases it, as such an open would wait for
    ever. Every other open is the real one, and a FIFO it opens is recorded. A relative name opened with ``dir_fd``
    is placed by that descriptor's folder."""

    def __init__(self, root):
        self.root = os.path.realpath(root)
        self.release = threading.Event()
        self.waited, self.fifos = [], []
        self.real = os.open

    def _where(self, path, dir_fd):
        text = os.fsdecode(path)
        if not text.startswith('/'):
            text = os.path.join(os.readlink('/proc/self/fd/%d' % dir_fd) if dir_fd is not None else os.getcwd(), text)
        return os.path.realpath(text)

    def __call__(self, path, flags, mode=0o777, *, dir_fd=None):
        if isinstance(path, (str, bytes, os.PathLike)):
            target = self._where(path, dir_fd)
            if target == self.root or target.startswith(self.root + os.sep):
                self.waited.append(target)
                self.release.wait(2 * guard.PLUGIN_READ_GUARD_SECONDS)
                raise OSError(errno.EINTR, 'the stand-in open was never answered')
        fd = self.real(path, flags, mode, dir_fd=dir_fd)
        try:
            if stat.S_ISFIFO(os.fstat(fd).st_mode):
                self.fifos.append(os.fsdecode(path))
        except OSError:
            pass
        return fd


class _Owned:
    """An lstat result with another owner: the walk sees ``st_uid``, everything else is the real result."""

    def __init__(self, info, uid):
        self._info, self.st_uid = info, uid

    def __getattr__(self, name):
        return getattr(self._info, name)


class _Owner:
    """A stand-in for os.lstat that reports the owners in ``owners`` (whole path -> uid) for those folders: no test can
    make a folder another user's or root's, so the look is told so."""

    def __init__(self, owners):
        self.owners = {str(path): uid for path, uid in owners.items()}
        self.real = os.lstat

    def __call__(self, path, *args, **kwargs):
        info = self.real(path, *args, **kwargs)
        if kwargs.get('dir_fd') is None and isinstance(path, (str, bytes, os.PathLike)):
            uid = self.owners.get(os.fsdecode(path))
            if uid is not None:
                return _Owned(info, uid)
        return info


def outcome(host):
    return {Path(r['source']).name: (r['state'], r['code'], r.get('permissions')) for r in host.records
            if Path(r['source']).name in SOUND}


@unittest.skipUnless(LINUX, LINUX_ONLY)
class PluginWayTests(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-plugin-way-'))
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(_loosen_back, self.tmp)
        self.count = 0

    def layout(self, **kwargs):
        self.count += 1
        root = self.tmp / ('case-%d' % self.count)
        root.mkdir(mode=0o700)
        return Layout(root, **kwargs)

    def start(self, layout, dirs=None, available=True):
        box = {}

        def run():
            box['value'] = layout.build(dirs, available)

        thread = threading.Thread(target=run, name='plugin-way-start', daemon=True)
        thread.start()
        thread.join(guard.PLUGIN_READ_GUARD_SECONDS)
        self.assertFalse(thread.is_alive(), 'the start did not answer within %g s' % guard.PLUGIN_READ_GUARD_SECONDS)
        host, lines, opened = box['value']
        if isinstance(host, BaseException):
            self.fail('an exception left the plugin host constructor: %s: %s' % (type(host).__name__, host))
        self.addCleanup(host.close)
        return host, lines, opened

    def rows(self, host):
        """plugin.list's rows, {id: blocker}, bounded as the start is."""
        box = {}

        def run():
            box['value'] = {r['id']: r['blocker'] for r in host.route_records()}

        thread = threading.Thread(target=run, name='plugin-way-rows', daemon=True)
        thread.start()
        thread.join(guard.PLUGIN_READ_GUARD_SECONDS)
        self.assertFalse(thread.is_alive(), 'plugin.list did not answer within %g s' % guard.PLUGIN_READ_GUARD_SECONDS)
        return box['value']

    def assert_refused_for(self, layout, host, lines, opened, folder, dirs=None):
        """Every plugin refused plugin_directory_untrusted, none ran, install.json never opened, and the run says
        once, in its start and in plugin.list, which folder failed and what to do."""
        self.assertEqual(layout.ran(), [], 'plugin code ran')
        self.assertIsNone(host.loader)
        self.assertEqual([p for p in opened if p.endswith('install.json')], [], 'install.json was opened')
        for own in (layout.dirs if dirs is None else dirs):
            record = next(r for r in host.records if r['source'] == str(own))
            self.assertEqual((record['state'], record['code']), ('refused', 'plugin_directory_untrusted'), record)
        said = [line for line in lines if line.startswith(SENTENCE)]
        self.assertEqual(len(said), 1, lines)
        self.assertIn('the folder %s must be a directory owned by you or by root' % folder, said[0])
        self.assertTrue(said[0].endswith(', then restart the daemon'), said[0])
        self.assertEqual(host.inventory().get('install_file'), said[0])
        rows = {r['id']: r['blocker'] for r in host.route_records()}
        for name in SOUND:
            self.assertIn(str(folder), rows['plugin:' + name])
        return said[0]

    # (a1) ---------------------------------------------------------------------------------------------------------
    def test_a_loose_folder_above_the_install_directory_refuses_every_plugin_and_says_which(self):
        for where, mode, found in (('recursion', 0o777, 'group-writable, other-writable'),
                                   ('recursion', 0o770, 'group-writable'),
                                   ('config', 0o777, 'group-writable, other-writable'),
                                   ('config', 0o702, 'other-writable')):
            with self.subTest(folder=where, mode=oct(mode)):
                layout = self.layout()
                folder = layout.config if where == 'recursion' else layout.xdg
                os.chmod(folder, mode)
                host, lines, opened = self.start(layout)
                said = self.assert_refused_for(layout, host, lines, opened, folder)
                self.assertIn('; found: %s; make %s a directory owned by you or by root that group and other cannot '
                              'write (only its mode is wrong: chmod go-w -- %s), then restart the daemon'
                              % (found, folder, shlex.quote(str(folder))), said)
                self.assertIn('install directory %s lies under a folder another user can change' % layout.installed,
                              said)
                # the printed repair, made: the next start loads as with a sound way
                os.chmod(folder, mode & ~0o022)
                layout.clear()
                again, lines, _ = self.start(layout)
                self.assertEqual(outcome(again), SOUND)
                self.assertNotIn('install_file', again.inventory())

    # (a2) ---------------------------------------------------------------------------------------------------------
    def test_a_sticky_folder_whose_next_folder_down_is_your_own_does_not_refuse(self):
        shared = self.tmp / 'shared'
        shared.mkdir()
        os.chmod(shared, 0o1777)
        mine = shared / 'mine'
        mine.mkdir(mode=0o700)
        root = self.tmp / 'sticky-root'
        root.mkdir(mode=0o700)
        layout = Layout(root, base=mine)
        host, lines, _ = self.start(layout)
        self.assertEqual(outcome(host), SOUND)
        self.assertEqual(sorted(layout.ran()), ['grant', 'plain'])
        self.assertEqual([line for line in lines if line.startswith(SENTENCE)], [])

    # (a3) ---------------------------------------------------------------------------------------------------------
    def test_the_install_directory_swapped_after_its_look_is_never_read_by_its_path(self):
        """The swap comes at the last moment before install.json's bytes are read: after the install directory was
        opened where the host opens it once, else (a host that reads by path) after the look inside that read."""
        for action in ('swap', 'away', 'removed'):
            with self.subTest(action=action):
                layout = self.layout()
                done, armed = [], threading.Event()
                install, alt = layout.installed, layout.alt

                def change():
                    if done:
                        return
                    done.append(action)
                    if action == 'swap':  # the other user's directory renamed in, as with a writable parent
                        os.rename(install, layout.config / 'held')
                        os.rename(alt, install)
                    elif action == 'away':
                        os.rename(install, layout.config / 'held')
                    else:
                        shutil.rmtree(install)

                real_read, real_verdict = plugins._read_owned, plugins.plugin_directory_verdict

                def read(path, limit, **kwargs):
                    if Path(path) == install / 'install.json':
                        armed.set()
                        try:
                            return real_read(path, limit, **kwargs)
                        finally:
                            armed.clear()
                    got = real_read(path, limit, **kwargs)
                    if Path(path) == install and limit is getattr(plugins, 'OPEN_DIRECTORY', None):
                        change()
                    return got

                def verdict(path, *args, **kwargs):
                    got = real_verdict(path, *args, **kwargs)
                    if armed.is_set() and Path(path) == install:
                        change()
                    return got

                with mock.patch.object(plugins, '_read_owned', read), \
                        mock.patch.object(plugins, 'plugin_directory_verdict', verdict):
                    host, lines, _ = self.start(layout)
                self.assertEqual(done, [action], 'the stand-in did not reach the read of install.json')
                ran = layout.ran()
                self.assertNotIn('res', ran)
                self.assertNotIn('cred', ran)
                got = outcome(host)
                if got != SOUND:  # not the judged directory's own bytes: then every plugin is refused, with words
                    self.assertEqual(ran, [])
                    self.assertIsNone(host.loader)
                    for state, code, _ in got.values():
                        self.assertEqual(state, 'refused')
                    self.assertTrue(all(r['detail'] for r in host.records), host.records)
                    self.assertTrue(any(line.startswith('no plugin can load') or line.startswith(SENTENCE)
                                        for line in lines), lines)

    # (a4) ---------------------------------------------------------------------------------------------------------
    def test_a_missing_install_directory_is_no_install_file_only_under_a_folder_that_passes(self):
        layout = self.layout(install=False)
        os.chmod(layout.config, 0o777)
        host, lines, opened = self.start(layout)
        self.assert_refused_for(layout, host, lines, opened, layout.config)

        # under a sticky folder whose next folder down is missing: another user could make it
        shared = self.tmp / 'shared-a4'
        shared.mkdir()
        os.chmod(shared, 0o1777)
        root = self.tmp / 'a4-root'
        root.mkdir(mode=0o700)
        layout = Layout(root, base=shared / 'mine', install=False)
        shutil.rmtree(shared / 'mine')
        host, lines, opened = self.start(layout, dirs=[root / 'own2'])
        said = [line for line in lines if line.startswith(SENTENCE)]
        self.assertEqual(len(said), 1, lines)
        self.assertIn('the next folder down is missing, so another user could make it', said[0])
        self.assertIn('make %s, the next folder down, a directory of your own' % (shared / 'mine'), said[0])

        # the guard against refusing too much: no install directory under folders that pass loads unrestricted
        layout = self.layout(install=False)
        host, lines, _ = self.start(layout)
        self.assertEqual(outcome(host), UNRESTRICTED)
        self.assertEqual([line for line in lines if line.startswith(SENTENCE)], [])

    # (a5) ---------------------------------------------------------------------------------------------------------
    def test_a_plugin_directory_under_a_loose_folder_is_refused_and_names_the_folder(self):
        layout = self.layout()
        own = layout.base / 'own'
        os.chmod(own, 0o777)
        host, lines, opened = self.start(layout)
        self.assertEqual(layout.ran(), [])
        rows = {r['id']: r['blocker'] for r in host.route_records()}
        for directory in layout.dirs:
            record = next(r for r in host.records if r['source'] == str(directory))
            self.assertEqual((record['state'], record['code']), ('refused', 'plugin_directory_untrusted'))
            self.assertIn('the folder %s must be a directory owned by you or by root' % own, record['detail'])
            self.assertTrue(record['detail'].endswith('; found: group-writable, other-writable'), record['detail'])
            row = next(v for k, v in rows.items() if k.endswith(directory.name))
            self.assertIn('(only its mode is wrong: chmod go-w -- %s), then restart the daemon'
                          % shlex.quote(str(own)), row)
            self.assertEqual([p for p in opened if p.startswith(str(directory) + os.sep)], [])
        self.assertNotIn('install_file', host.inventory())  # install.json itself was read: its way passes

    # (a6) ---------------------------------------------------------------------------------------------------------
    def test_a_folder_that_vanishes_during_discovery_is_a_refusal_never_an_exception(self):
        layout = self.layout(inner=True)
        install = layout.installed
        identity = (os.lstat(install).st_dev, os.lstat(install).st_ino)
        moved = layout.config / 'moved'
        done = []

        def is_install(arg):
            if isinstance(arg, int):
                info = os.fstat(arg)
                return (info.st_dev, info.st_ino) == identity
            return Path(os.fsdecode(arg)) == install

        def wrap(real):
            def listing(arg='.', *args, **kwargs):
                if done or not is_install(arg):
                    return real(arg, *args, **kwargs)
                done.append(1)
                os.rename(install, moved)  # the install directory goes while it is listed
                got = real(arg, *args, **kwargs)
                shutil.rmtree(moved / 'grant')  # and one plugin folder in it after the listing
                return got
            return listing

        with mock.patch.object(os, 'listdir', wrap(os.listdir)), mock.patch.object(os, 'scandir', wrap(os.scandir)):
            host, lines, _ = self.start(layout, dirs=[])
        self.assertEqual(done, [1], 'the stand-in did not reach the listing')
        ran = layout.ran()
        self.assertNotIn('res', ran)
        self.assertNotIn('cred', ran)
        for record in host.records:
            if record['state'] != 'loaded':
                self.assertTrue(record['detail'], record)

    # (a7) ---------------------------------------------------------------------------------------------------------
    def test_one_look_at_the_install_directory_per_start(self):
        """The install directory is repaired by its owner right after the first look; the start keeps that look."""
        layout = self.layout()
        os.chmod(layout.installed, 0o770)
        real = plugins.plugin_directory_verdict
        done = []

        def verdict(path, *args, **kwargs):
            got = real(path, *args, **kwargs)
            if not done and Path(path) == layout.installed:
                done.append(1)
                os.chmod(layout.installed, 0o700)
            return got

        with mock.patch.object(plugins, 'plugin_directory_verdict', verdict):
            host, lines, _ = self.start(layout)
        self.assertEqual(done, [1])
        loaded = sorted(n for n, (state, _, _) in outcome(host).items() if state == 'loaded')
        said = host.install_file is not None
        self.assertEqual((said, loaded, layout.ran()), (True, [], []),
                         'the run said that no plugin was loaded: %s; loaded: %s' % (said, loaded))
        rows = {r['id']: r['blocker'] for r in host.route_records()}
        self.assertTrue(all('install.json was not read' in rows['plugin:' + n] for n in SOUND), rows)

    # files: looked at in the judged directory, compared on the OPENED descriptor ---------------------------------
    def swapped_at_open(self, target, action, opener=None):
        """os.open of the file ``target`` runs ``action`` just before the open, once: an open by its whole path, or by
        its name relative to a descriptor of the folder that held it when the case began. ``opener`` stands in for
        the real open (every open of the start goes through it) when given."""
        real, done = os.open, []
        opener = opener or real
        held = os.stat(target.parent)

        def aimed(path, kwargs):
            if not isinstance(path, (str, bytes, os.PathLike)):
                return False
            text = os.fsdecode(path)
            if text == str(target):
                return True
            if kwargs.get('dir_fd') is None or text != target.name:
                return False
            info = os.fstat(kwargs['dir_fd'])
            return (info.st_dev, info.st_ino) == (held.st_dev, held.st_ino)

        def recorded(path, *args, **kwargs):
            if not done and aimed(path, kwargs):
                done.append(1)
                undo = action()
                try:
                    return opener(path, *args, **kwargs)
                finally:
                    if undo is not None:
                        undo()
            return opener(path, *args, **kwargs)
        return mock.patch.object(os, 'open', recorded), done

    def test_the_opened_file_is_compared_by_its_descriptor_not_by_a_second_look_at_its_path(self):
        """Another file is put in place just for the open and the first put back right after it, so a second look
        at the path would find the file that was looked at; only the opened descriptor shows what was opened."""
        layout = self.layout()
        grant = layout.dirs[2]
        target = grant / 'manifest.json'
        other = layout.root / 'other.json'
        other.write_bytes(target.read_bytes().replace(b'way.grant', b'way.other'))
        os.chmod(other, 0o600)

        def action():
            held = grant / 'held.json'
            os.rename(target, held)
            os.rename(other, target)
            return lambda: (os.rename(target, other), os.rename(held, target))

        patcher, done = self.swapped_at_open(target, action)
        with patcher:
            host, _, _ = self.start(layout, dirs=[grant])
        self.assertEqual(done, [1])
        record, = [r for r in host.records if r['source'] == str(grant)]
        self.assertEqual((record['state'], record['code'], record['plugin_id']), ('refused', 'plugin_file_untrusted', None))
        self.assertIn('changed between the look and the open; nothing was read', record['detail'])
        self.assertEqual(layout.ran(), [])

    def test_a_swap_of_any_folder_above_a_file_between_the_look_and_the_open_reads_the_judged_file(self):
        """Each folder of the case above install.json and above a plugin's manifest.json is renamed away just before
        the file's open and a copy of it put in its place, the copy's install.json without the reservations: the file
        is opened relative to its judged folder, so the judged file's own bytes are read and the copy is not."""
        probe = self.layout()
        cases = [('install.json', probe.installed.relative_to(probe.root) / 'install.json'),
                 ('manifest.json', probe.dirs[2].relative_to(probe.root) / 'manifest.json')]
        for kind, relative in cases:
            for depth in range(1, len(relative.parts)):
                with self.subTest(file=kind, folder=str(Path(*relative.parts[:depth]))):
                    layout = self.layout()
                    target = layout.root / relative
                    folder = layout.root / Path(*relative.parts[:depth])

                    def action(folder=folder, target=target, kind=kind, layout=layout):
                        os.rename(folder, folder.with_name(folder.name + '.held'))
                        shutil.copytree(folder.with_name(folder.name + '.held'), folder, symlinks=True)
                        if kind == 'install.json':  # the copy's install.json is the other user's: no reservation
                            target.write_bytes((layout.alt / 'install.json').read_bytes())

                    patcher, done = self.swapped_at_open(target, action)
                    with patcher:
                        host, lines, _ = self.start(layout)
                    self.assertEqual(done, [1], 'the stand-in did not reach the open of %s' % target)
                    self.assertEqual(outcome(host), SOUND)
                    self.assertEqual(layout.ran(), ['grant', 'plain'])

    # (k1) the open relative to the judged folder: nothing the way leads to after the look is opened ---------------
    def test_a_file_is_opened_inside_its_judged_folder_whatever_its_way_leads_to_after_the_look(self):
        """Just before a file's open its folder is renamed away and a link put in its place to a folder where the
        same name is a FIFO, or lies on a file system whose open is never answered (a stand-in). The start answers
        within the bound, nothing there is opened and the judged files' own bytes are read."""
        for kind in ('install.json', 'manifest.json'):
            for plant in ('fifo', 'unanswered'):
                with self.subTest(file=kind, plant=plant):
                    layout = self.layout()
                    target = layout.installed / kind if kind == 'install.json' else layout.dirs[2] / kind
                    elsewhere = layout.root / 'elsewhere'
                    elsewhere.mkdir(mode=0o700)
                    if plant == 'fifo':
                        os.mkfifo(elsewhere / kind, 0o600)
                    else:
                        (elsewhere / kind).write_bytes(target.read_bytes())
                        os.chmod(elsewhere / kind, 0o600)
                    unanswered = _Unanswered(elsewhere if plant == 'unanswered' else layout.root / 'nowhere')
                    self.addCleanup(unanswered.release.set)

                    def action(folder=target.parent, elsewhere=elsewhere):
                        os.rename(folder, folder.with_name(folder.name + '.held'))
                        os.symlink(elsewhere, folder)

                    patcher, done = self.swapped_at_open(target, action, opener=unanswered)
                    try:
                        with patcher:
                            host, lines, _ = self.start(layout)
                    finally:
                        unanswered.release.set()
                    self.assertEqual(done, [1], 'the stand-in did not reach the open of %s' % target)
                    self.assertEqual((unanswered.waited, unanswered.fifos), ([], []))
                    self.assertEqual(outcome(host), SOUND)
                    self.assertEqual(layout.ran(), ['grant', 'plain'])

    def test_plugin_list_after_a_sound_start_opens_nothing_outside_the_judged_folders(self):
        """A sound start with verification unavailable, so plugin.list reads each row's label. Then the folder above
        the install directory, or above a plugin directory, is loosened, that directory is put away and a link left
        in its place to a file system whose open is never answered (a stand-in), and install.json is written again in
        the judged folder. plugin.list answers within the bound, from the judged folders' own bytes."""
        verified = '; registry label: verified; a label, not a gate'
        for which in ('install', 'plugin'):
            with self.subTest(directory=which):
                layout = self.layout(labels=True)
                host, _, _ = self.start(layout, available=False)
                rows = self.rows(host)
                self.assertTrue(all(rows['plugin:' + name].endswith(verified) for name in SOUND), rows)
                moved = layout.installed if which == 'install' else layout.dirs[0]
                os.chmod(moved.parent, 0o777)
                elsewhere = layout.root / 'elsewhere'
                shutil.copytree(moved, elsewhere, symlinks=True)
                held = moved.with_name(moved.name + '.held')
                os.rename(moved, held)
                os.symlink(elsewhere, moved)
                if which == 'install':  # a new install.json in the judged folder: plugin.list reads it again
                    fresh = held / 'fresh.json'
                    fresh.write_bytes((held / 'install.json').read_bytes())
                    os.chmod(fresh, 0o600)
                    os.replace(fresh, held / 'install.json')
                unanswered = _Unanswered(elsewhere)
                try:
                    with mock.patch.object(os, 'open', unanswered):
                        again = self.rows(host)
                finally:
                    unanswered.release.set()
                self.assertEqual(unanswered.waited, [])
                self.assertEqual(again, rows)

    # (k2) a folder that is not the person's own is never the one they are told to change --------------------------
    def test_a_folder_that_is_not_yours_is_never_named_as_the_one_to_change(self):
        other = os.geteuid() + 1
        for case in ('another user', 'root', 'sticky', 'another user, sticky, next folder missing'):
            with self.subTest(case=case):
                layout = self.layout()
                if case == 'another user':
                    failed, owners = layout.xdg, {layout.xdg: other}  # its mode is sound: only its owner fails
                elif case.endswith('missing'):  # its owner can remove what anyone makes in it: not the next folder
                    os.chmod(layout.xdg, 0o1777)
                    shutil.rmtree(layout.config)
                    failed, owners = layout.xdg, {layout.xdg: other}
                elif case == 'root':
                    os.chmod(layout.xdg, 0o777)
                    failed, owners = layout.xdg, {layout.xdg: 0}
                else:
                    os.chmod(layout.xdg, 0o1777)
                    failed, owners = layout.config, {layout.config: other}
                with mock.patch.object(os, 'lstat', _Owner(owners)):
                    host, lines, opened = self.start(layout)
                    said = self.assert_refused_for(layout, host, lines, opened, layout.xdg)
                    rows = self.rows(host)
                whose = 'root' if case == 'root' else 'another user'
                self.assertIn('leave %s as it is, since it is not yours (it belongs to %s): move %s to a folder of '
                              'your own' % (failed, whose, layout.installed), said)
                self.assertIn('start it with XDG_CONFIG_HOME set to a folder of your own', said)
                self.assertNotIn('make %s' % failed, said)
                for words in ('chmod', 'chown'):
                    self.assertNotIn(words, said)
                    self.assertTrue(all(words not in row for row in rows.values()), rows)

        # a --plugin directory under another user's folder: its row says to move it, install.json is read
        layout = self.layout()
        own = layout.base / 'own'
        with mock.patch.object(os, 'lstat', _Owner({own: other})):
            host, lines, opened = self.start(layout)
            rows = self.rows(host)
        self.assertEqual(layout.ran(), [])
        self.assertNotIn('install_file', host.inventory())
        for directory in layout.dirs:
            record = next(r for r in host.records if r['source'] == str(directory))
            self.assertEqual((record['state'], record['code']), ('refused', 'plugin_directory_untrusted'))
            row = next(v for k, v in rows.items() if k.endswith(directory.name))
            self.assertIn('leave %s as it is, since it is not yours (it belongs to another user): move %s to a folder '
                          'of your own and name its new place with --plugin, then restart the daemon'
                          % (own, directory), row)
            self.assertNotIn('chmod', row)

    # (k3) a folder that cannot be searched ----------------------------------------------------------------------
    def test_a_folder_you_cannot_search_is_named_and_no_exception_leaves_the_start(self):
        for mode in (0o600, 0o000):
            with self.subTest(mode=oct(mode)):
                layout = self.layout()
                os.chmod(layout.config, mode)
                try:
                    host, lines, opened = self.start(layout)
                finally:
                    os.chmod(layout.config, 0o700)
                self.assertEqual(layout.ran(), [])
                self.assertIsNone(host.loader)
                said = [line for line in lines if line.startswith(SENTENCE)]
                self.assertEqual(len(said), 1, lines)
                self.assertIn('lies under a folder you cannot search: the folder %s must let you look inside it; found: '
                              'not searchable by you' % layout.config, said[0])
                self.assertIn('chmod u+x -- %s' % shlex.quote(str(layout.config)), said[0])
                self.assertNotIn('make %s a directory' % layout.installed, said[0])
                for directory in layout.dirs:
                    record = next(r for r in host.records if r['source'] == str(directory))
                    self.assertEqual((record['state'], record['code']), ('refused', 'plugin_directory_untrusted'))

    # (k4) the two arms about another user, the opened directory, and the one verdict kept for the run -------------
    def test_the_arms_of_the_rule_about_another_user_hold(self):
        """A sticky folder whose next folder down is another user's is refused, and so is a folder above that another
        user owns although its mode is sound; the same folders as your own load."""
        other = os.geteuid() + 1
        for case in ('sticky', 'owner'):
            for whose in ('yours', 'another user'):
                with self.subTest(case=case, owner=whose):
                    layout = self.layout()
                    if case == 'sticky':
                        os.chmod(layout.xdg, 0o1777)
                    owners = {} if whose == 'yours' else {layout.config if case == 'sticky' else layout.xdg: other}
                    with mock.patch.object(os, 'lstat', _Owner(owners)):
                        host, lines, opened = self.start(layout)
                        if whose == 'yours':
                            self.assertEqual(outcome(host), SOUND)
                        else:
                            self.assert_refused_for(layout, host, lines, opened, layout.xdg)

    def test_the_install_directory_swapped_between_its_look_and_its_open_is_refused(self):
        layout = self.layout()
        install, alt = layout.installed, layout.alt

        def action():
            os.rename(install, layout.config / 'held')
            os.rename(alt, install)

        patcher, done = self.swapped_at_open(install, action)
        with patcher:
            host, lines, _ = self.start(layout)
        self.assertEqual(done, [1], 'the stand-in did not reach the open of the install directory')
        self.assertEqual(layout.ran(), [])
        self.assertIsNone(host.loader)
        self.assertTrue(all(r['state'] == 'refused' and 'changed between the look and the open' in r['detail']
                            for r in host.records), host.records)
        self.assertEqual(len([line for line in lines if line.startswith(SENTENCE)]), 1, lines)

    def test_folders_loosened_after_a_sound_start_leave_every_row_as_the_start_judged_it(self):
        layout = self.layout(labels=True)
        host, _, _ = self.start(layout, available=False)
        rows, inventory = self.rows(host), host.inventory()
        os.chmod(layout.installed, 0o770)
        for directory in layout.dirs:
            os.chmod(directory, 0o770)
        self.assertEqual(self.rows(host), rows)
        self.assertEqual(host.inventory(), inventory)
        self.assertTrue(all('not read' not in row for row in rows.values()), rows)

    # the sound way, as the read guard's tests have it: sound, no install.json, no install directory ---------------
    def test_with_a_sound_way_the_four_plugins_load_as_before(self):
        for form, expected in (('sound', SOUND), ('nofile', UNRESTRICTED), ('absent', UNRESTRICTED)):
            with self.subTest(form=form):
                layout = self.layout(install=form != 'absent')
                if form == 'nofile':
                    (layout.installed / 'install.json').unlink()
                host, lines, _ = self.start(layout)
                self.assertEqual(outcome(host), expected)
                self.assertEqual(layout.ran(), sorted(n for n, (s, _, _) in expected.items() if s == 'loaded'))
                self.assertEqual([line for line in lines if line.startswith(SENTENCE)], [])


@unittest.skipUnless(LINUX, LINUX_ONLY)
class PluginFolderByDescriptorTests(unittest.TestCase):
    """No plugin folder, and no install directory, is opened by its whole path in a start: the host walks the way
    from the root by descriptor, and the loader is handed the judged folder's descriptor. So a folder above that is
    swapped for a link into a file system whose open never answers (a stand-in) is never entered."""

    setUp, layout, start = PluginWayTests.setUp, PluginWayTests.layout, PluginWayTests.start

    def package(self, inner):
        """A signed version 1 package whose manifest lists files besides plugin.py, named by --plugin or inside the
        install directory (the signature check is stood in, as test_plugins does): (root, config, package)."""
        self.count += 1
        root = self.tmp / ('signed-%d' % self.count)
        config = root / 'config' / 'recursion'
        config.mkdir(parents=True, mode=0o700)
        raw = v1(fx.FAKE_DEVELOPER_KEY, source=fx.OPERATOR_SOURCE, plugin_id='fixture.operator', permissions=())
        fx.write_install(config, trusted={'dev': fx.FAKE_DEVELOPER_KEY})
        package = config / 'plugins' / 'fixture' if inner else root / 'own' / 'fixture'
        fx.write_plugin(package, fx.OPERATOR_SOURCE, manifest=raw, signature='test signature')
        (package / 'notes').mkdir(mode=0o700)
        (package / 'notes' / '__init__.py').write_bytes(b'')
        (package / 'notes' / 'index.py').write_bytes(NOTES_SOURCE)
        return root, config, package

    def signed_start(self, root, config, package, inner, opener=None, seam=None):
        """A start with the signed package, bounded by PLUGIN_READ_GUARD_SECONDS: (host, every path opened)."""
        box = {}

        def run():
            del _OPENED[:]
            _RECORDING.set()
            try:
                box['host'] = plugins.PluginHost(config, root / 'state', plugin_dirs=[] if inner else [package],
                                                 gil_probe=FakeGilProbe(), verification_available=lambda: True)
            except Exception as exc:  # noqa: BLE001 - the case reports it
                box['host'] = exc
            finally:
                _RECORDING.clear()
                box['opened'] = list(_OPENED)

        patches = [mock.patch.object(plugins, 'backend_available', return_value=True),
                   mock.patch('recursion_core.plugin_security.manifest.verify', return_value=True)]
        if opener is not None:
            patches.append(mock.patch.object(os, 'open', opener))
        if seam is not None:
            patches.append(mock.patch.object(plugin_loader, '_package_file_present', seam))
        for patcher in patches:
            patcher.start()
        try:
            thread = threading.Thread(target=run, name='plugin-way-signed-start', daemon=True)
            thread.start()
            thread.join(guard.PLUGIN_READ_GUARD_SECONDS)
            alive = thread.is_alive()
        finally:
            for patcher in reversed(patches):
                patcher.stop()
        self.assertFalse(alive, 'the start did not answer within %g s' % guard.PLUGIN_READ_GUARD_SECONDS)
        host = box['host']
        if isinstance(host, BaseException):
            self.fail('an exception left the plugin host constructor: %s: %s' % (type(host).__name__, host))
        self.addCleanup(host.close)
        return host, box['opened']

    def test_a_folder_above_swapped_at_the_hosts_open_is_never_entered(self):
        """The folder above the install directory, or above a --plugin directory, is renamed away and a link put in
        its place to a copy that lies on a file system whose open is never answered (a stand-in): just before the
        host opens the directory, or right after the verdict on it. At the open the folder above is already held by
        its descriptor, so the judged directory itself is opened and read; after the verdict the host's walk finds
        a link where the way had a folder and refuses the directory as changed. The start answers within the bound
        and nothing there is opened."""
        for when in ('at the open', 'after the verdict'):
            for which in ('the install directory', 'a --plugin directory'):
                with self.subTest(when=when, directory=which):
                    layout = self.layout()
                    install = which == 'the install directory'
                    target = layout.installed if install else layout.dirs[2]
                    above = target.parent
                    elsewhere = layout.root / 'elsewhere'
                    shutil.copytree(above, elsewhere, symlinks=True)
                    unanswered = _Unanswered(elsewhere)
                    self.addCleanup(unanswered.release.set)
                    real, done = plugins.plugin_directory_verdict, []

                    def swap(above=above, elsewhere=elsewhere):
                        os.rename(above, above.with_name(above.name + '.held'))
                        os.symlink(elsewhere, above)

                    def verdict(path, *args, target=target, swap=swap, done=done, real=real, **kwargs):
                        got = real(path, *args, **kwargs)
                        if not done and Path(path) == target:
                            done.append(1)
                            swap()
                        return got

                    if when == 'at the open':
                        patchers = [PluginWayTests.swapped_at_open(self, target, swap, opener=unanswered)[0]]
                    else:
                        patchers = [mock.patch.object(plugins, 'plugin_directory_verdict', verdict),
                                    mock.patch.object(os, 'open', unanswered)]
                    try:
                        for patcher in patchers:
                            patcher.start()
                        try:
                            host, lines, _ = self.start(layout, dirs=None if install else [target])
                        finally:
                            for patcher in reversed(patchers):
                                patcher.stop()
                    finally:
                        unanswered.release.set()
                    self.assertTrue(above.with_name(above.name + '.held').is_dir(), 'the stand-in did not swap')
                    self.assertEqual(unanswered.waited, [])
                    record = next((r for r in host.records if r['source'] == str(target)), {})
                    if when == 'at the open':
                        self.assertEqual(outcome(host) if install else (record['state'], record['plugin_id']),
                                         SOUND if install else ('loaded', 'way.grant'))
                    else:
                        self.assertEqual(layout.ran(), [])
                        self.assertEqual((record['state'], record['code']), ('refused', 'plugin_directory_untrusted'))
                        self.assertIn(plugins.CHANGED_WHILE_READ, record['detail'])

    def test_a_way_through_a_link_and_a_dotdot_is_walked_as_the_verdict_found_it(self):
        """A --plugin directory named through a link of your own, or with '..' in its path, is opened where the
        verdict found it: '..' after a link steps back from the link's target, as the system reads it."""
        layout = self.layout()
        own = layout.base / 'own'
        other = layout.base / 'other'
        (other / 'x').mkdir(parents=True, mode=0o700)
        os.chmod(other, 0o700)
        os.symlink(own, layout.base / 'lnk')
        os.symlink(other / 'x', own / 'tox')
        cases = ((layout.base / 'lnk' / 'grant', ('loaded', 'way.grant')),
                 (own / 'res' / '..' / 'grant', ('loaded', 'way.grant')),
                 (own / 'tox' / '..' / 'grant', ('refused', None)))  # other/grant: there is nothing there
        for path, expected in cases:
            with self.subTest(path=str(path.relative_to(layout.base))):
                layout.clear()
                host, _, _ = self.start(layout, dirs=[path])
                record, = [r for r in host.records if r['source'] == str(path)]
                self.assertEqual((record['state'], record['plugin_id']), expected, record)
                self.assertEqual(layout.ran(), ['grant'] if expected[0] == 'loaded' else [])

    @staticmethod
    def by_whole_path(opened, folders):
        """The opens, by a whole path, of any of ``folders`` or of anything in them."""
        return [p for p in opened for folder in folders if p == str(folder) or p.startswith(str(folder) + os.sep)]

    def test_no_plugin_folder_or_install_directory_is_opened_by_its_whole_path_in_a_start(self):
        for inner in (False, True):
            with self.subTest(package='inside the install directory' if inner else 'named by --plugin'):
                root, config, package = self.package(inner)
                host, opened = self.signed_start(root, config, package, inner)
                self.assertEqual([(r['state'], r.get('trust')) for r in host.records], [('loaded', 'signed')],
                                 host.records)
                self.assertEqual(self.by_whole_path(opened, [package, config / 'plugins']), [])
            with self.subTest(plugins='four, unsigned, ' + ('inside the install directory' if inner else
                                                            'named by --plugin')):
                layout = self.layout(inner=inner)
                host, _, opened = self.start(layout, dirs=[] if inner else None)
                self.assertEqual(outcome(host), SOUND)
                self.assertEqual(self.by_whole_path(opened, layout.dirs + [layout.installed]), [])

    def test_a_folder_above_swapped_at_the_loaders_check_is_never_entered(self):
        """Just before the loader looks for the listed files of a signed package, the folder above the package (the
        install directory for a package inside it) is renamed away and a link put in its place to a copy that lies
        on a file system whose open is never answered (a stand-in). The start answers within the bound, nothing
        there is opened, and the package is loaded from the judged folder."""
        for inner in (False, True):
            with self.subTest(package='inside the install directory' if inner else 'named by --plugin'):
                root, config, package = self.package(inner)
                above = package.parent
                elsewhere = root / 'elsewhere'
                shutil.copytree(above, elsewhere, symlinks=True)
                unanswered = _Unanswered(elsewhere)
                self.addCleanup(unanswered.release.set)
                real, done = plugin_loader._package_file_present, []

                def seam(directory, path, above=above, elsewhere=elsewhere, done=done, real=real):
                    if not done:
                        done.append(1)
                        os.rename(above, above.with_name(above.name + '.held'))
                        os.symlink(elsewhere, above)
                    return real(directory, path)

                try:
                    host, _ = self.signed_start(root, config, package, inner, opener=unanswered, seam=seam)
                finally:
                    unanswered.release.set()
                self.assertEqual(done, [1], "the stand-in did not reach the loader's check")
                self.assertEqual(unanswered.waited, [])
                self.assertEqual([(r['state'], r.get('trust')) for r in host.records], [('loaded', 'signed')],
                                 host.records)

    def test_a_signed_package_of_three_files_in_two_folders_is_verified_through_the_descriptor_alone(self):
        """A signed version 1 package of three files in two folders (plugin.py, notes/__init__.py, notes/index.py)
        is checked file by file before its code runs, and the record says so; nothing of the package folder is
        opened or listed by its whole path in the start, the loader's presence check and its verification
        included."""
        for inner in (False, True):
            with self.subTest(package='inside the install directory' if inner else 'named by --plugin'):
                root, config, package = self.package(inner)
                del _LISTED[:]
                host, opened = self.signed_start(root, config, package, inner)
                listed = list(_LISTED)
                self.assertEqual([(r['state'], r.get('trust'), r.get('verified')) for r in host.records],
                                 [('loaded', 'signed', plugins.VERIFIED_PACKAGE)], host.records)
                self.assertEqual(self.by_whole_path(opened, [package]), [])
                self.assertEqual(self.by_whole_path(listed, [package]), [])

    def test_a_package_folder_replaced_after_the_open_is_never_the_one_verified_or_loaded(self):
        """After the host has opened the package folder, and just before the loader is called or just before its
        verification, the folder is renamed away and another put in its place: one whose notes/index.py differs,
        or a copy that is the same byte for byte. The folder the host opened is the one verified and loaded (its
        files match, so the record says the package was verified, which the differing one could never give), and
        neither the replacement nor the renamed folder is opened or listed by its whole path."""
        for inner in (False, True):
            for step in ('the loader', 'the verification'):
                for kind in ('one that differs', 'the same bytes'):
                    with self.subTest(package='inside the install directory' if inner else 'named by --plugin',
                                      swapped_before=step, replacement=kind):
                        root, config, package = self.package(inner)
                        held = package.with_name(package.name + '.held')
                        other = root / 'replacement'
                        shutil.copytree(package, other, symlinks=True)
                        if kind == 'one that differs':
                            (other / 'notes' / 'index.py').write_bytes(NOTES_SOURCE + b'# replaced\n')
                        original = os.stat(package).st_ino
                        done = []

                        def swap(done=done, package=package, held=held, other=other):
                            if not done:
                                done.append(1)
                                os.rename(package, held)
                                os.rename(other, package)

                        if step == 'the loader':
                            real = plugin_loader.PluginLoader.load

                            def load(loader, *args, swap=swap, real=real, **kwargs):
                                swap()
                                return real(loader, *args, **kwargs)

                            patcher = mock.patch.object(plugin_loader.PluginLoader, 'load', load)
                        else:
                            real = plugin_loader._verify_package

                            def verify(directory, files, swap=swap, real=real):
                                swap()
                                return real(directory, files)

                            patcher = mock.patch.object(plugin_loader, '_verify_package', verify)
                        del _LISTED[:]
                        with patcher:
                            host, opened = self.signed_start(root, config, package, inner)
                        listed = list(_LISTED)
                        self.assertEqual(done, [1], 'the stand-in did not swap the folder')
                        self.assertEqual(os.stat(held).st_ino, original)
                        self.assertEqual([(r['state'], r.get('trust'), r.get('verified')) for r in host.records],
                                         [('loaded', 'signed', plugins.VERIFIED_PACKAGE)], host.records)
                        self.assertEqual(self.by_whole_path(opened, [package, held]), [])
                        self.assertEqual(self.by_whole_path(listed, [package, held]), [])


@unittest.skipUnless(LINUX, LINUX_ONLY)
class PluginWayWordsTests(unittest.TestCase):
    """What a person reads when the directory itself is not theirs, when they cannot list or enter it, and when a
    folder of root's above it cannot be searched; and that the install directory is listed by its descriptor."""

    setUp, layout, start, rows = PluginWayTests.setUp, PluginWayTests.layout, PluginWayTests.start, PluginWayTests.rows

    def start_at(self, config, dirs):
        """A start with the config folder ``config`` (a real folder of the system), bounded as the others."""
        box, lines = {}, _Lines()
        logger = logging.getLogger('recursion_core.daemon.plugins')

        def run():
            try:
                box['host'] = plugins.PluginHost(config, self.tmp / 'state', plugin_dirs=dirs, gil_probe=FakeGilProbe(),
                                                 verification_available=lambda: True)
            except Exception as exc:  # noqa: BLE001 - the case reports it
                box['host'] = exc
        logger.addHandler(lines)
        try:
            thread = threading.Thread(target=run, name='plugin-way-start-at', daemon=True)
            thread.start()
            thread.join(guard.PLUGIN_READ_GUARD_SECONDS)
            alive = thread.is_alive()
        finally:
            logger.removeHandler(lines)
        self.assertFalse(alive, 'the start did not answer within %g s' % guard.PLUGIN_READ_GUARD_SECONDS)
        host = box['host']
        if isinstance(host, BaseException):
            self.fail('an exception left the plugin host constructor: %s: %s' % (type(host).__name__, host))
        self.addCleanup(host.close)
        return host, lines.lines

    def test_a_directory_that_is_roots_or_another_users_is_never_named_as_the_one_to_change(self):
        """The install directory itself, or a --plugin directory itself, owned by root (a real folder of the system,
        /usr/lib) or by another user (a stand-in for the look): the start line and the row say to leave it as it is
        and to put what it holds in a folder of your own, and where the daemon then finds it; never to make it yours,
        never a chmod or a chown."""
        lib, other = Path('/usr/lib'), os.geteuid() + 1
        info = os.lstat(lib)
        real_root = os.geteuid() != 0 and info.st_uid == 0 and stat.S_ISDIR(info.st_mode)
        leave = 'leave %s as it is, since it is not yours (it belongs to %s): put what it holds in a folder of your own'
        for kind in ('install directory', '--plugin directory'):
            for whose in ('root', 'another user'):
                with self.subTest(directory=kind, owner=whose):
                    if whose == 'root' and not real_root:
                        self.skipTest('/usr/lib is not a folder of root here, or the tests run as root')
                    layout = self.layout()
                    if kind == 'install directory':
                        if whose == 'root':
                            with mock.patch.object(plugins, 'PLUGINS_DIR', lib.name):
                                host, lines = self.start_at(lib.parent, [])
                            failed = lib
                        else:
                            failed = layout.installed
                            with mock.patch.object(os, 'lstat', _Owner({failed: other})):
                                host, lines, _ = self.start(layout)
                        said = host.install_file or ''
                        words = (leave % (failed, whose)) + plugins.INSTALL_MOVED + ', then restart the daemon'
                        self.assertIn(words, said)
                        self.assertIn(said, lines)
                        record = next(r for r in host.records if r['source'] == str(failed))
                        self.assertIn(words, record['detail'])
                        shown = [said, record['detail']]
                    else:
                        failed = lib if whose == 'root' else layout.dirs[2]
                        owners = {} if whose == 'root' else {failed: other}
                        with mock.patch.object(os, 'lstat', _Owner(owners)):
                            host, lines, _ = self.start(layout, dirs=[failed])
                            row = self.rows(host)['plugin:' + failed.name]
                        words = (leave % (failed, whose)) + plugins.PLUGIN_MOVED + ', then restart the daemon'
                        self.assertIn(words, row)
                        line, = [line for line in lines if line.startswith('plugin at %s refused' % failed)]
                        self.assertIn(words, line)
                        shown = [row, line]
                    self.assertEqual(layout.ran(), [])
                    for text in shown:
                        self.assertNotIn('make %s' % failed, text)
                        self.assertNotIn('chmod', text)
                        self.assertNotIn('chown', text)

    def test_an_install_directory_you_cannot_list_or_enter_says_what_was_found_and_what_to_do(self):
        for mode, found, letters in ((0o000, 'cannot be entered by you, cannot be listed by you', 'rx'),
                                     (0o300, 'cannot be listed by you', 'r'),
                                     (0o600, 'cannot be entered by you', 'x')):
            with self.subTest(mode=oct(mode)):
                layout = self.layout()
                os.chmod(layout.installed, mode)
                try:
                    host, lines, opened = self.start(layout)
                    rows = self.rows(host)
                finally:
                    os.chmod(layout.installed, 0o700)
                self.assertEqual(layout.ran(), [])
                self.assertIsNone(host.loader)
                said = [line for line in lines if line.startswith(SENTENCE)]
                self.assertEqual(len(said), 1, lines)
                self.assertIn('the install directory %s must be a directory you can list and enter; found: %s; '
                              % (layout.installed, found), said[0])
                self.assertIn('(only its mode is wrong: chmod u+%s -- %s), then restart the daemon'
                              % (letters, shlex.quote(str(layout.installed))), said[0])
                self.assertNotIn(plugins.CHANGED_WHILE_READ, said[0])
                self.assertEqual([r['source'] for r in host.records if r['source'].endswith('install.json')], [])
                self.assertEqual([p for p in opened if p.endswith('install.json')], [])
                for name in SOUND:
                    self.assertIn('install.json was not read', rows['plugin:' + name])

    def test_a_folder_of_roots_that_you_cannot_search_is_never_yours_to_chmod(self):
        layout = self.layout()
        os.chmod(layout.config, 0o600)
        try:
            with mock.patch.object(os, 'lstat', _Owner({layout.config: 0})):
                host, lines, _ = self.start(layout)
        finally:
            os.chmod(layout.config, 0o700)
        said = [line for line in lines if line.startswith(SENTENCE)]
        self.assertEqual(len(said), 1, lines)
        self.assertIn('lies under a folder you cannot search: the folder %s' % layout.config, said[0])
        self.assertIn('leave %s as it is, since it is not yours (it belongs to root): move %s to a folder of your own'
                      % (layout.config, layout.installed), said[0])
        self.assertNotIn('chmod', said[0])
        self.assertEqual(layout.ran(), [])

    def test_the_install_directory_is_listed_by_its_descriptor(self):
        """Right after the install directory is opened, it is renamed away and the other user's directory (no plugin
        folder in it) renamed into its place: the plugin folders listed are the judged directory's own."""
        layout = self.layout(inner=True)
        install, alt = layout.installed, layout.alt
        real, done = plugins._read_owned, []

        def read(path, limit, **kwargs):
            got = real(path, limit, **kwargs)
            if not done and Path(path) == install and limit is plugins.OPEN_DIRECTORY:
                done.append(1)
                os.rename(install, layout.config / 'held')
                os.rename(alt, install)
            return got

        with mock.patch.object(plugins, '_read_owned', read):
            host, _, _ = self.start(layout, dirs=[])
        self.assertEqual(done, [1], 'the stand-in did not reach the open of the install directory')
        self.assertEqual(outcome(host), SOUND)
        self.assertEqual(layout.ran(), ['grant', 'plain'])


def race(kind, builds):
    """One race against the start, ``builds`` starts while a thread changes the folders:

    chmod (the owner's own): the install directory flips between 0700 and 0770.
    swap: the folder above it is group-writable, and the other user's directory is renamed into place and back.
    vanish: the folder above it is group-writable, and the (group-writable) install directory is renamed away and back.

    Returns {'reserved runs', 'exceptions', 'untrue sentences', 'loaded', 'said'}: counts of builds."""
    root = Path(tempfile.mkdtemp(prefix='rc-plugin-way-race-'))
    os.chmod(root, 0o700)
    tally = collections.Counter({'reserved runs': 0, 'exceptions': 0, 'untrue sentences': 0})
    stop = threading.Event()
    try:
        (root / 'r').mkdir(mode=0o700)
        layout = Layout(root / 'r')
        config, install, alt = layout.config, layout.installed, layout.alt
        if kind != 'chmod':
            os.chmod(config, 0o770)
        if kind == 'vanish':
            os.chmod(install, 0o770)

        def flip():
            i = 0
            while not stop.is_set():
                i += 1
                try:
                    if kind == 'chmod':
                        os.chmod(install, 0o770 if i % 2 else 0o700)
                    elif kind == 'swap':
                        os.rename(install, config / 'tmp')
                        os.rename(alt, install)
                        os.rename(install, alt)
                        os.rename(config / 'tmp', install)
                    else:
                        os.rename(install, config / 'away')
                        os.rename(config / 'away', install)
                except OSError:
                    pass

        thread = threading.Thread(target=flip, name='plugin-way-race', daemon=True)
        thread.start()
        try:
            for _ in range(builds):
                layout.clear()
                host, _, _ = layout.build()
                if isinstance(host, BaseException):
                    tally['exceptions'] += 1
                    continue
                ran = layout.ran()
                loaded = [r for r in host.records if r['state'] == 'loaded']
                said = host.install_file is not None
                tally['reserved runs'] += bool({'res', 'cred'} & set(ran))
                tally['untrue sentences'] += said and bool(loaded or ran)
                tally['loaded'] += bool(loaded)
                tally['said'] += said
                host.close()
        finally:
            stop.set()
            thread.join(guard.PLUGIN_READ_GUARD_SECONDS)
    finally:
        stop.set()
        _loosen_back(root)
        shutil.rmtree(root, True)
    return dict(tally)


@unittest.skipUnless(LINUX, LINUX_ONLY)
class PluginWayRaceTests(unittest.TestCase):
    """(a8) the races as the earlier reads ran them: no reserved run, no exception, no untrue sentence."""

    def test_races_against_the_start(self):
        for kind in ('chmod', 'swap', 'vanish'):
            with self.subTest(race=kind):
                started = time.monotonic()
                got = race(kind, PLUGIN_RACE_BUILDS)
                self.assertEqual((got['reserved runs'], got['exceptions'], got['untrue sentences']), (0, 0, 0),
                                 '%s: %s in %d builds (%.1f s)' % (kind, got, PLUGIN_RACE_BUILDS,
                                                                  time.monotonic() - started))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == '__main__':
    if sys.argv[1:2] == ['race']:
        builds = int(sys.argv[2]) if len(sys.argv) > 2 else PLUGIN_RACE_BUILDS
        print('py', sys.version.split()[0], 'gil', getattr(sys, '_is_gil_enabled', lambda: True)())
        for kind in ('chmod', 'swap', 'vanish'):
            print('RACE %s builds=%d %s' % (kind, builds, race(kind, builds)))
    else:
        unittest.main()
