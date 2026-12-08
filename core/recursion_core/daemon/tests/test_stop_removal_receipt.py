"""Stop removes an empty cgroup directory under the manager root and records proof removed.

A directory that still holds entries is left in place and stays proof empty. The logical
cgroup path on the record is not a host path; the manager joins it to its own root.
"""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from recursion_core.control.api import ControlAPI
from recursion_core.daemon import Daemon, Registry
from recursion_core.daemon import control_adapter as adapter
from recursion_core.daemon import launcher
from recursion_core.daemon.tests.test_adv1_stop_restart import GROUP, LINUX, ScriptedManager, show

BOOT = 'boot-removal'

# A child process this module starts for the wide tree. It refuses to run unless its
# parent test set RC_WIDE_CHILD_DEPTH to 1, and it starts no process of its own.
_WIDE_CHILD = '''
import errno, json, os, resource, sys, time
from pathlib import Path
from unittest import mock

if os.environ.get('RC_WIDE_CHILD_DEPTH') != '1':
    sys.exit(3)
os.environ['RC_WIDE_CHILD_DEPTH'] = '2'

from recursion_core.control.api import ControlAPI
from recursion_core.daemon import Daemon, Registry
from recursion_core.daemon import control_adapter as adapter
from recursion_core.daemon import launcher
from recursion_core.daemon.tests.test_adv1_stop_restart import GROUP, ScriptedManager, show

tmp, width, soft = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
tmp.mkdir()
root = tmp / 'cg'
unit = 'recursion-run-run-x.service'
directory = root / 'app.slice' / unit
children = [directory / ('c%d' % index) for index in range(width)]
directory.mkdir(parents=True)
for level in [directory] + children:
    level.mkdir(exist_ok=True)
    (level / 'cgroup.procs').write_text('')
    (level / 'cgroup.events').write_text('populated 0\\n')
manager = ScriptedManager(root, show(LoadState='not-found', ActiveState='inactive', SubState='dead',
                                     ControlGroup='', InvocationID='', MainPID='0',
                                     ExecMainStartTimestampMonotonic='0'), stop='not_loaded')
daemon = Daemon(Registry(tmp / 'state'), manager, boot_id=lambda: 'boot-wide')
daemon.registry.add('run-x', 'boot-wide')
registry = adapter.DurableRunRegistry(daemon.registry, processes=adapter.pid_alive(manager))
registry.put({'run_id': 'run-x', 'tenant': 't', 'engine': 'claude_code', 'state': 'running',
              'cgroup': GROUP, 'started_at': 1.0, 'stop': None, 'start_key': None})
api = ControlAPI(registry, launcher.UnitKillTree(daemon, poll_s=0.01), lambda p: {}, time.time,
                 confirm_timeout_s=0.3)
hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (min(soft, hard), hard))


def busy(path, dir_fd=None):
    raise OSError(errno.EBUSY, 'Device or resource busy')


with mock.patch('recursion_core.daemon.os.rmdir', busy):
    answer = api.call('run.stop', {'run_id': 'run-x'})
    direct = manager.remove_cleared_cgroup(unit, GROUP, marker='cg-wide')
run = api.call('run.status', {'run_id': 'run-x'})['run']
daemon.close()
print(json.dumps({'code': answer.get('code'), 'reason': answer.get('reason'), 'state': run.get('state'),
                  'proof': (run.get('stop_attestation') or {}).get('proof'), 'direct': direct,
                  'soft': resource.getrlimit(resource.RLIMIT_NOFILE)[0],
                  'left': sum(child.is_dir() for child in children)}))
'''


def _run_wide_child(code, folder, width, soft):
    """Run ``code`` in a child interpreter with the same ``-X`` options. Its last line is JSON."""
    import sys

    import recursion_core

    if os.environ.get('RC_WIDE_CHILD_DEPTH'):
        raise RuntimeError('the wide-tree child does not start another child')
    env = dict(os.environ, RC_WIDE_CHILD_DEPTH='1')
    package_root = str(Path(recursion_core.__file__).resolve().parents[1])
    env['PYTHONPATH'] = os.pathsep.join(p for p in (package_root, env.get('PYTHONPATH', '')) if p)
    options = [f'-X{key}' if value is True else f'-X{key}={value}' for key, value in sys._xoptions.items()]
    done = subprocess.run([sys.executable, *options, '-c', code, str(folder), str(width), str(soft)],
                          env=env, capture_output=True, text=True, timeout=120)
    lines = done.stdout.strip().splitlines()
    return done.returncode, done.stderr[-2000:], json.loads(lines[-1]) if lines else None


def proven_on(folder):
    """The stand-in for the mount check: a held folder on ``folder``'s file system is proven.

    A temporary root is not a cgroup2 mount, so the real check answers not proven there. The
    tests of the removal act stand this in, the way ``ScriptedManager`` stands in systemctl.
    """
    device = os.stat(folder).st_dev

    def proven(dir_fd, mountinfo=None):
        return os.fstat(dir_fd).st_dev == device

    return proven


def cgroup2_at(mount_point):
    """True when this process's mountinfo lists a cgroup2 mount at ``mount_point``."""
    try:
        lines = Path('/proc/self/mountinfo').read_text().splitlines()
    except OSError:
        return False
    for line in lines:
        fields = line.split()
        if '-' in fields[6:] and fields[4] == mount_point:
            if fields[fields.index('-', 6) + 1:][:1] == ['cgroup2']:
                return True
    return False


@unittest.skipUnless(LINUX, 'the daemon is Linux only')
class ManagerRemovalReceiptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-stop-rm-', dir=os.environ.get('TMPDIR')))
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / 'cg'
        stand_in = mock.patch('recursion_core.daemon.held_cgroup2_mount', proven_on(self.tmp))
        stand_in.start()
        self.addCleanup(stand_in.stop)

    def _api(self, manager, cgroup=GROUP, identity=None):
        daemon = Daemon(Registry(self.tmp / 'state'), manager, boot_id=lambda: BOOT)
        self.addCleanup(daemon.close)
        daemon.registry.add('run-x', BOOT)
        registry = adapter.DurableRunRegistry(daemon.registry, processes=adapter.pid_alive(manager))
        record = {'run_id': 'run-x', 'tenant': 't', 'engine': 'claude_code', 'state': 'running',
                  'cgroup': cgroup, 'started_at': 1.0, 'stop': None, 'start_key': None}
        if identity is not None:
            record['cgroup_identity'] = identity
        registry.put(record)
        api = ControlAPI(registry, launcher.UnitKillTree(daemon, poll_s=0.01), lambda p: {}, time.time,
                         confirm_timeout_s=0.3)
        return api

    def _forgotten(self):
        return ScriptedManager(self.root, show(LoadState='not-found', ActiveState='inactive', SubState='dead',
                                               ControlGroup='', InvocationID='', MainPID='0',
                                               ExecMainStartTimestampMonotonic='0'), stop='not_loaded')

    def test_stop_removes_an_empty_directory_under_the_manager_root(self):
        unit = 'recursion-run-run-x.service'
        directory = self.root / 'app.slice' / unit
        directory.mkdir(parents=True)
        api = self._api(self._forgotten())
        answer = api.call('run.stop', {'run_id': 'run-x'})
        proof = api.call('run.status', {'run_id': 'run-x'})['run']['stop_attestation']
        self.assertEqual(answer['code'], 'stopped', answer)
        self.assertEqual(proof['proof'], 'removed', proof)
        self.assertEqual(proof['cgroup'], GROUP)
        self.assertFalse(directory.exists())
        self.assertNotIn('exit_code', answer)

    def test_a_directory_that_still_holds_entries_stays_proof_empty(self):
        directory = self.root / GROUP.lstrip('/')
        directory.mkdir(parents=True)
        (directory / 'cgroup.procs').write_text('')
        (directory / 'cgroup.events').write_text('populated 0\n')
        api = self._api(self._forgotten())
        answer = api.call('run.stop', {'run_id': 'run-x'})
        proof = api.call('run.status', {'run_id': 'run-x'})['run']['stop_attestation']
        self.assertEqual((answer['code'], proof['proof']), ('stopped', 'empty'), (answer, proof))
        self.assertTrue(directory.is_dir())

    def test_an_empty_directory_outside_the_supervised_slice_is_never_removed(self):
        unit = 'recursion-run-run-x.service'
        directory = self.root / 'system.slice' / unit
        directory.mkdir(parents=True)
        cgroup = '/system.slice/' + unit
        api = self._api(self._forgotten(), cgroup=cgroup)
        answer = api.call('run.stop', {'run_id': 'run-x'})
        proof = api.call('run.status', {'run_id': 'run-x'})['run']['stop_attestation']
        self.assertNotEqual(proof['proof'], 'removed', (answer, proof))
        self.assertTrue(directory.is_dir())

    def test_a_symlink_in_the_slice_path_is_not_removed(self):
        unit = 'recursion-run-run-x.service'
        real = self.tmp / 'real-slice'
        directory = real / unit
        directory.mkdir(parents=True)
        self.root.mkdir(parents=True)
        (self.root / 'app.slice').symlink_to(real, target_is_directory=True)
        api = self._api(self._forgotten())
        answer = api.call('run.stop', {'run_id': 'run-x'})
        proof = api.call('run.status', {'run_id': 'run-x'})['run']['stop_attestation']
        self.assertNotEqual(proof['proof'], 'removed', (answer, proof))
        self.assertTrue(directory.is_dir())
        self.assertTrue((self.root / 'app.slice').is_symlink())

    def test_a_directory_whose_inode_is_not_the_recorded_one_stays(self):
        unit = 'recursion-run-run-x.service'
        directory = self.root / 'app.slice' / unit
        directory.mkdir(parents=True)
        info = directory.lstat()
        identity = {'st_dev': info.st_dev, 'st_ino': info.st_ino + 1}
        api = self._api(self._forgotten(), identity=identity)
        answer = api.call('run.stop', {'run_id': 'run-x'})
        proof = api.call('run.status', {'run_id': 'run-x'})['run']['stop_attestation']
        self.assertNotEqual(proof['proof'], 'removed', (answer, proof))
        self.assertTrue(directory.is_dir())

    def test_rmdir_enoent_is_not_answered_removed(self):
        unit = 'recursion-run-run-x.service'
        directory = self.root / 'app.slice' / unit
        directory.mkdir(parents=True)

        def vanish(path, dir_fd=None):
            raise OSError(errno.ENOENT, 'gone')

        api = self._api(self._forgotten())
        with mock.patch('recursion_core.daemon.os.rmdir', vanish), \
                mock.patch('recursion_core.control.api.os.rmdir', vanish):
            answer = api.call('run.stop', {'run_id': 'run-x'})
        proof = api.call('run.status', {'run_id': 'run-x'})['run']['stop_attestation']
        self.assertNotEqual(proof['proof'], 'removed', (answer, proof))
        self.assertEqual(proof['proof'], 'empty', proof)
        self.assertTrue(directory.is_dir())

    def test_ebusy_after_a_clear_walk_does_not_stay_pending(self):
        unit = 'recursion-run-run-x.service'
        directory = self.root / 'app.slice' / unit
        directory.mkdir(parents=True)
        (directory / 'cgroup.procs').write_text('')
        (directory / 'cgroup.events').write_text('populated 0\n')
        child = directory / 'child'
        child.mkdir()
        (child / 'cgroup.procs').write_text('')
        (child / 'cgroup.events').write_text('populated 0\n')

        def busy(path, dir_fd=None):
            raise OSError(errno.EBUSY, 'Device or resource busy')

        api = self._api(self._forgotten())
        with mock.patch('recursion_core.daemon.os.rmdir', busy), \
                mock.patch('recursion_core.control.api.os.rmdir', busy):
            answer = api.call('run.stop', {'run_id': 'run-x'})
        proof = api.call('run.status', {'run_id': 'run-x'})['run']['stop_attestation']
        self.assertEqual(answer['code'], 'stopped', answer)
        self.assertNotEqual(answer.get('reason'), 'cgroup_populated')
        self.assertEqual(proof['proof'], 'empty', proof)
        self.assertTrue(directory.is_dir())
        self.assertTrue(child.is_dir())

    def test_removal_without_a_recorded_stop_leaves_the_directory(self):
        """The path is proved and the marker is present. No recorded Stop, so it stays."""
        unit = 'recursion-run-run-x.service'
        directory = self.root / 'app.slice' / unit
        directory.mkdir(parents=True)
        daemon = Daemon(Registry(self.tmp / 'state-nostop'), self._forgotten(), boot_id=lambda: BOOT)
        self.addCleanup(daemon.close)
        daemon.registry.add('run-x', BOOT)
        daemon.registry.control_put('run-x', json.dumps({
            'run_id': 'run-x', 'cgroup': GROUP, 'cgroup_marker': 'cg-nostop'}))
        outcome = daemon.remove_cleared_cgroup('run-x', GROUP)
        self.assertNotEqual(outcome, 'removed')
        self.assertTrue(directory.is_dir())

    def test_a_dotdot_path_is_not_removed(self):
        """The climb is refused in the removal itself. The launcher also rejects it earlier."""
        unit = 'recursion-run-run-x.service'
        self.root.mkdir(parents=True)
        (self.root / 'app.slice').mkdir()
        outside = self.tmp / unit
        outside.mkdir()
        cgroup = '/app.slice/../../' + unit
        daemon = Daemon(Registry(self.tmp / 'state-dot'), self._forgotten(), boot_id=lambda: BOOT)
        self.addCleanup(daemon.close)
        daemon.registry.add('run-x', BOOT)
        daemon.registry.request_stop('run-x')
        daemon.registry.control_put('run-x', json.dumps({
            'run_id': 'run-x', 'cgroup': cgroup, 'cgroup_marker': 'cg-dot'}))
        outcome = daemon.remove_cleared_cgroup('run-x', cgroup)
        self.assertNotEqual(outcome, 'removed')
        self.assertTrue(outside.is_dir())

    def test_an_empty_marker_is_not_removed(self):
        unit = 'recursion-run-run-x.service'
        directory = self.root / 'app.slice' / unit
        directory.mkdir(parents=True)
        outcome = self._forgotten().remove_cleared_cgroup(unit, GROUP, marker='')
        self.assertNotEqual(outcome, 'removed')
        self.assertEqual(outcome, 'empty')
        self.assertTrue(directory.is_dir())

    def test_a_parent_swapped_between_the_check_and_rmdir_is_not_followed(self):
        """R2. The slice directory becomes a symlink in the rmdir call. The outside unit stays.

        The swap sits in the rmdir the product calls. The real removal runs with the
        arguments the product passed. The stored proof is not removed.
        """
        unit = 'recursion-run-run-x.service'
        directory = self.root / 'app.slice' / unit
        directory.mkdir(parents=True)
        outside = self.tmp / 'outside-swap'
        victim = outside / unit
        victim.mkdir(parents=True)
        real_rmdir = os.rmdir
        swapped = {'done': False}

        def attack(path, dir_fd=None):
            slice_dir = self.root / 'app.slice'
            if not swapped['done'] and slice_dir.is_dir() and not slice_dir.is_symlink():
                swapped['done'] = True
                slice_dir.rename(self.root / 'app.slice.held')
                slice_dir.symlink_to(outside, target_is_directory=True)
            if dir_fd is None:
                return real_rmdir(path)
            return real_rmdir(path, dir_fd=dir_fd)

        api = self._api(self._forgotten())
        with mock.patch('recursion_core.daemon.os.rmdir', attack), \
                mock.patch('recursion_core.control.api.os.rmdir', attack):
            answer = api.call('run.stop', {'run_id': 'run-x'})
        status = api.call('run.status', {'run_id': 'run-x'})['run']
        proof = status.get('stop_attestation') or {}
        self.assertTrue(victim.is_dir(), 'a directory outside the unit was removed')
        self.assertNotEqual(proof.get('proof'), 'removed', proof)
        self.assertNotEqual(answer['code'], 'stopped', answer)
        self.assertTrue(swapped['done'])

    def test_enotempty_with_an_unfinished_reread_is_not_empty(self):
        """R3. A child symlink makes the re-read unfinished. That result is not empty.

        rmdir of a directory that holds an entry answers ENOTEMPTY on this host. The
        remover used to report empty when that re-read could not be finished.
        """
        unit = 'recursion-run-run-x.service'
        directory = self.root / 'app.slice' / unit
        directory.mkdir(parents=True)
        (directory / 'cgroup.procs').write_text('')
        (directory / 'cgroup.events').write_text('populated 0\n')
        target = self.tmp / 'link-target'
        target.mkdir()
        (directory / 'child').symlink_to(target, target_is_directory=True)
        outcome = self._forgotten().remove_cleared_cgroup(unit, GROUP, marker='cg-unread')
        self.assertEqual(outcome, 'populated', outcome)
        self.assertTrue(directory.is_dir())
        self.assertTrue(target.is_dir())

    def test_evidence_stop_check_agrees_with_a_removed_proof(self):
        source = Path(__file__).resolve().parents[1].joinpath('evidence_e2e.py').read_text()
        self.assertNotIn("get('proof') == 'empty'", source)
        self.assertIn("in ('empty', 'removed')", source)

    def test_a_clear_ebusy_level_wider_than_the_descriptor_limit_is_stopped(self):
        """300 empty child cgroups at one level, with the soft descriptor limit lowered to 256
        in a child process this test starts. rmdir answers EBUSY.

        The daemon remover's second look keeps one open descriptor per level it stands in,
        so the Stop is stopped with proof empty, the remover itself answers empty, and every
        child folder stays.
        """
        code, err, got = _run_wide_child(_WIDE_CHILD, self.tmp / 'wide', 300, 256)
        self.assertEqual(code, 0, err)
        self.assertLess(got['soft'], 300, got)
        self.assertEqual((got['code'], got['state'], got['proof']), ('stopped', 'stopped', 'empty'), got)
        self.assertNotEqual(got['reason'], 'cgroup_populated', got)
        self.assertEqual(got['direct'], 'empty', got)
        self.assertEqual(got['left'], 300, got)

    def _level(self, directory, procs=''):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'cgroup.procs').write_text(procs)
        (directory / 'cgroup.events').write_text('populated 0\n')

    def _wide_leaf(self, name, procs_in_last=''):
        """A leaf with six child folders, each with one grandchild folder."""
        leaf = self.tmp / 'walk' / name / 'leaf'
        self._level(leaf)
        for index in range(6):
            self._level(leaf / f'c{index}', procs_in_last if index == 5 else '')
            self._level(leaf / f'c{index}' / 'g')
        return leaf

    def _held_walk(self, leaf, identity=None):
        """``read_held_cgroup`` on ``leaf``: its answer, the most directory descriptors and
        the most descriptors of any kind it held open at once, and the count it left open."""
        from recursion_core.daemon import read_held_cgroup

        def open_now():
            names = os.listdir('/proc/self/fd')
            return len(names), sum(os.path.isdir(f'/proc/self/fd/{n}') for n in names)

        real_open = os.open
        parent_fd = real_open(leaf.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            if identity is None:
                info = os.stat(leaf)
                identity = (info.st_dev, info.st_ino)
            base = open_now()
            peak = [0, 0]

            def counting_open(*args, **kwargs):
                fd = real_open(*args, **kwargs)
                now = open_now()
                peak[0] = max(peak[0], now[1] - base[1])
                peak[1] = max(peak[1], now[0] - base[0])
                return fd

            with mock.patch('recursion_core.daemon.os.open', counting_open):
                answer = read_held_cgroup(parent_fd, leaf.name, identity)
            left = open_now()[0] - base[0]
        finally:
            os.close(parent_fd)
        return answer, tuple(peak), left

    def test_the_held_walk_holds_one_descriptor_per_level_on_every_answer(self):
        """With the depth bound set to 2, the second look never holds more than three
        directory descriptors open at once, however wide a level is, and one more only while
        it reads a level's file. It leaves none open.

        A clear tree and a tree with a pid are read. Each refusal answers None: a leaf name
        that is a link to the identified folder, a leaf that is not the identified one, a
        folder that reads as one already visited, a tree past the node bound, and a tree
        past the depth bound.
        """
        import stat as stat_module

        bound = 3
        with mock.patch('recursion_core.daemon.CGROUP_WALK_MAX_DEPTH', 2):
            results = {}
            results['clear'] = (self._held_walk(self._wide_leaf('clear')), ([], False))
            pid = os.getpid()
            results['pid'] = (self._held_walk(self._wide_leaf('pid', f'{pid}\n')), ([pid], False))
            real = self._wide_leaf('link')
            real = real.rename(real.parent / 'real')
            (real.parent / 'leaf').symlink_to(real, target_is_directory=True)
            info = os.stat(real)
            results['link leaf'] = (self._held_walk(real.parent / 'leaf', (info.st_dev, info.st_ino)), None)
            leaf = self._wide_leaf('identity')
            info = os.stat(leaf)
            results['identity'] = (self._held_walk(leaf, (info.st_dev, info.st_ino + 1)), None)
            leaf = self._wide_leaf('cycle')
            leaf_info = os.stat(leaf)
            real_fstat = os.fstat

            def same_folder(fd):
                found = real_fstat(fd)
                return leaf_info if stat_module.S_ISDIR(found.st_mode) else found

            with mock.patch('recursion_core.daemon.os.fstat', same_folder):
                results['cycle'] = (self._held_walk(leaf), None)
            with mock.patch('recursion_core.daemon.CGROUP_WALK_MAX_NODES', 5):
                results['nodes'] = (self._held_walk(self._wide_leaf('nodes')), None)
            leaf = self._wide_leaf('depth')
            self._level(leaf / 'c0' / 'g' / 'd')
            results['depth'] = (self._held_walk(leaf), None)
        for case, ((answer, (directories, every), left), expected) in results.items():
            with self.subTest(case=case):
                if isinstance(answer, tuple):
                    answer = (sorted(answer[0]), answer[1])
                self.assertEqual(answer, expected)
                self.assertLessEqual(directories, bound)
                self.assertLessEqual(every, bound + 1)
                self.assertEqual(left, 0)

    def _sleeper(self):
        """A ``sleep`` child this test starts and ends itself. Nothing else is signalled."""
        proc = subprocess.Popen(['sleep', '300'])

        def end():
            if proc.poll() is None:
                proc.kill()
            proc.wait()

        self.addCleanup(end)
        return proc

    def _swap_in_rmdir(self, leafdir, child, move, busy):
        """An rmdir stand-in. On its first call the leaf lists ``child`` and ``move`` changes the path.

        Then the real rmdir runs with the arguments the product passed, or EBUSY is answered as
        a cgroup mount answers for a populated cgroup.
        """
        real_rmdir = os.rmdir
        state = {'done': False}

        def swap(path, dir_fd=None):
            if not state['done']:
                state['done'] = True
                (leafdir / 'cgroup.procs').write_text(f'{child.pid}\n')
                (leafdir / 'cgroup.events').write_text('populated 1\n')
                move()
            if busy:
                raise OSError(errno.EBUSY, 'Device or resource busy')
            if dir_fd is None:
                return real_rmdir(path)
            return real_rmdir(path, dir_fd=dir_fd)

        return swap, state

    def _r1(self, busy):
        unit = 'recursion-run-run-x.service'
        leafdir = self.root / 'app.slice' / unit
        leafdir.mkdir(parents=True)
        decoy = self.tmp / 'decoy'
        (decoy / unit).mkdir(parents=True)
        child = self._sleeper()

        def move():
            (self.root / 'app.slice').rename(self.root / 'app.slice.held')
            (self.root / 'app.slice').symlink_to(decoy, target_is_directory=True)

        swap, state = self._swap_in_rmdir(leafdir, child, move, busy)
        api = self._api(self._forgotten())
        with mock.patch('recursion_core.daemon.os.rmdir', swap), \
                mock.patch('recursion_core.control.api.os.rmdir', swap):
            answer = api.call('run.stop', {'run_id': 'run-x'})
        run = api.call('run.status', {'run_id': 'run-x'})['run']
        held = self.root / 'app.slice.held' / unit
        self.assertTrue(state['done'])
        self.assertEqual((answer['code'], answer.get('reason')), ('pending', 'cgroup_populated'), answer)
        self.assertIsNone(run.get('stop_attestation'), run)
        self.assertEqual((held / 'cgroup.procs').read_text().split(), [str(child.pid)])
        self.assertIsNone(child.poll(), 'the sleep child was signalled')
        self.assertTrue((decoy / unit).is_dir())

    def test_r1_a_live_pid_and_a_swapped_slice_inside_rmdir_stay_pending(self):
        """R1. Inside the rmdir call the leaf gains a live pid and app.slice is renamed aside,
        a link to a clear decoy put in its place. rmdir answers ENOTEMPTY.

        The second look reads the leaf through the parent folder the removal held, so the
        Stop is pending with no proof. The decoy is not read and not removed.
        """
        self._r1(busy=False)

    def test_r1_with_ebusy_as_a_cgroup_mount_answers_stays_pending(self):
        """R1 with rmdir answering EBUSY, as a cgroup mount answers for a populated cgroup."""
        self._r1(busy=True)

    def test_r2_a_live_pid_and_a_swapped_folder_above_the_root_stay_pending(self):
        """R2. Inside the rmdir call the leaf gains a live pid and the folder above the cgroup
        root is renamed aside, a link to a decoy tree put in its place.

        The second look reads the held folder, so the Stop is pending with no proof and the
        decoy tree's leaf of the same name stays.
        """
        unit = 'recursion-run-run-x.service'
        top = self.tmp / 'top'
        self.root = top / 'cg'
        leafdir = self.root / 'app.slice' / unit
        leafdir.mkdir(parents=True)
        decoytop = self.tmp / 'decoytop'
        (decoytop / 'cg' / 'app.slice' / unit).mkdir(parents=True)
        child = self._sleeper()

        def move():
            top.rename(self.tmp / 'top.held')
            top.symlink_to(decoytop, target_is_directory=True)

        swap, state = self._swap_in_rmdir(leafdir, child, move, busy=False)
        api = self._api(self._forgotten())
        with mock.patch('recursion_core.daemon.os.rmdir', swap), \
                mock.patch('recursion_core.control.api.os.rmdir', swap):
            answer = api.call('run.stop', {'run_id': 'run-x'})
        run = api.call('run.status', {'run_id': 'run-x'})['run']
        held = self.tmp / 'top.held' / 'cg' / 'app.slice' / unit
        self.assertTrue(state['done'])
        self.assertEqual((answer['code'], answer.get('reason')), ('pending', 'cgroup_populated'), answer)
        self.assertIsNone(run.get('stop_attestation'), run)
        self.assertEqual((held / 'cgroup.procs').read_text().split(), [str(child.pid)])
        self.assertIsNone(child.poll(), 'the sleep child was signalled')
        self.assertTrue((decoytop / 'cg' / 'app.slice' / unit).is_dir())


    def _clear_leaf(self):
        """The recorded leaf, read clear: no pid listed and populated 0."""
        unit = 'recursion-run-run-x.service'
        leafdir = self.root / 'app.slice' / unit
        leafdir.mkdir(parents=True)
        (leafdir / 'cgroup.procs').write_text('')
        (leafdir / 'cgroup.events').write_text('populated 0\n')
        return unit, leafdir

    def _stop_with_rmdir(self, rmdir):
        api = self._api(self._forgotten())
        with mock.patch('recursion_core.daemon.os.rmdir', rmdir), \
                mock.patch('recursion_core.control.api.os.rmdir', rmdir):
            answer = api.call('run.stop', {'run_id': 'run-x'})
        return answer, api.call('run.status', {'run_id': 'run-x'})['run']

    def test_a_leaf_renamed_inside_a_refused_rmdir_is_not_stopped(self):
        """Inside the rmdir call the leaf gains a live pid and is renamed in its own parent, then
        rmdir answers EBUSY. The held parent no longer holds the recorded name, but the renamed
        leaf still lists the live pid, so absence under that name proves nothing: the Stop is
        pending with no proof and the pid is not signalled.
        """
        unit, leafdir = self._clear_leaf()
        renamed = leafdir.parent / 'renamed.scope'
        child = self._sleeper()
        swap, state = self._swap_in_rmdir(leafdir, child, lambda: leafdir.rename(renamed), busy=True)
        answer, run = self._stop_with_rmdir(swap)
        self.assertTrue(state['done'])
        self.assertNotEqual(answer['code'], 'stopped', answer)
        self.assertEqual((answer['code'], answer.get('reason')), ('pending', 'cgroup_populated'), answer)
        self.assertIsNone(run.get('stop_attestation'), run)
        self.assertFalse(leafdir.exists())
        self.assertEqual((renamed / 'cgroup.procs').read_text().split(), [str(child.pid)])
        self.assertIsNone(child.poll(), 'the sleep child was signalled')

    def test_a_refused_rmdir_of_a_leaf_still_there_with_a_live_pid_stays_pending(self):
        """Inside the rmdir call the leaf gains a live pid and stays under its name; rmdir answers
        EBUSY. The Stop is pending with no proof, the leaf stays and the pid is not signalled.
        """
        unit, leafdir = self._clear_leaf()
        child = self._sleeper()
        swap, state = self._swap_in_rmdir(leafdir, child, lambda: None, busy=True)
        answer, run = self._stop_with_rmdir(swap)
        self.assertTrue(state['done'])
        self.assertEqual((answer['code'], answer.get('reason')), ('pending', 'cgroup_populated'), answer)
        self.assertIsNone(run.get('stop_attestation'), run)
        self.assertEqual((leafdir / 'cgroup.procs').read_text().split(), [str(child.pid)])
        self.assertIsNone(child.poll(), 'the sleep child was signalled')

    def test_a_refused_rmdir_of_a_clear_leaf_still_there_is_stopped_proof_empty(self):
        """rmdir answers EBUSY and the leaf is still under its name and reads clear: stopped with
        proof empty, and the leaf stays.
        """
        unit, leafdir = self._clear_leaf()

        def busy(path, dir_fd=None):
            raise OSError(errno.EBUSY, 'Device or resource busy')

        answer, run = self._stop_with_rmdir(busy)
        self.assertEqual(answer['code'], 'stopped', answer)
        self.assertEqual(run['stop_attestation']['proof'], 'empty', run)
        self.assertTrue(leafdir.is_dir())

    def test_a_done_rmdir_of_a_clear_leaf_is_stopped_proof_removed(self):
        """rmdir of the clear leaf succeeds: stopped with proof removed, and the leaf is gone."""
        unit, leafdir = self._clear_leaf()
        for name in ('cgroup.procs', 'cgroup.events'):
            (leafdir / name).unlink()  # a cgroup folder's files leave with it; a plain folder's do not
        real_rmdir = os.rmdir
        calls = []

        def done(path, dir_fd=None):
            calls.append(path)
            return real_rmdir(path) if dir_fd is None else real_rmdir(path, dir_fd=dir_fd)

        answer, run = self._stop_with_rmdir(done)
        self.assertEqual(calls, [unit])
        self.assertEqual(answer['code'], 'stopped', answer)
        self.assertEqual(run['stop_attestation']['proof'], 'removed', run)
        self.assertFalse(leafdir.exists())

    def test_the_remover_answers_after_a_refused_or_done_rmdir(self):
        """The manager's remover called directly: a leaf renamed inside a refused rmdir is
        populated (unknown), a leaf still there with a live pid is populated, a clear leaf
        still there is empty, and a done rmdir is removed.
        """
        def busy(path, dir_fd=None):
            raise OSError(errno.EBUSY, 'Device or resource busy')

        for case in ('renamed', 'live', 'clear', 'done'):
            with self.subTest(case=case):
                self.root = self.tmp / ('cg-' + case)
                unit, leafdir = self._clear_leaf()
                group = '/app.slice/' + unit
                rmdir = busy
                if case in ('renamed', 'live'):
                    child = self._sleeper()
                    move = (lambda: leafdir.rename(leafdir.parent / 'renamed.scope')) if case == 'renamed' \
                        else (lambda: None)
                    rmdir, state = self._swap_in_rmdir(leafdir, child, move, busy=True)
                if case == 'done':
                    for name in ('cgroup.procs', 'cgroup.events'):
                        (leafdir / name).unlink()
                    rmdir = os.rmdir
                manager = self._forgotten()
                with mock.patch('recursion_core.daemon.os.rmdir', rmdir):
                    outcome = manager.remove_cleared_cgroup(unit, group, marker='cg-' + case)
                expected = {'renamed': 'populated', 'live': 'populated', 'clear': 'empty', 'done': 'removed'}
                self.assertEqual(outcome, expected[case])
                if case in ('renamed', 'live'):
                    self.assertTrue(state['done'])
                    self.assertIsNone(child.poll(), 'the sleep child was signalled')


@unittest.skipUnless(LINUX, 'the daemon is Linux only')
class ManagerMountCheckTest(unittest.TestCase):
    """A Stop reads stopped only when the remover's held parent lies on a cgroup2 mount.

    No stand-in here: the root is a temporary folder, which is not a cgroup2 mount. A leaf
    moved out of its held parent there can hold a live process, so the Stop stays pending.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-stop-mount-', dir=os.environ.get('TMPDIR')))
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / 'cg'

    _api = ManagerRemovalReceiptTest._api
    _forgotten = ManagerRemovalReceiptTest._forgotten
    _sleeper = ManagerRemovalReceiptTest._sleeper

    def _moved(self, busy):
        """Inside the first rmdir the leaf gains the test's live child and is moved out."""
        unit = 'recursion-run-run-x.service'
        leafdir = self.root / 'app.slice' / unit
        leafdir.mkdir(parents=True)
        moved = self.tmp / 'moved-leaf'
        child = self._sleeper()
        real_rmdir = os.rmdir
        state = {'done': False}

        def swap(path, dir_fd=None):
            if not state['done']:
                state['done'] = True
                (leafdir / 'cgroup.procs').write_text(f'{child.pid}\n')
                (leafdir / 'cgroup.events').write_text('populated 1\n')
                leafdir.rename(moved)
            if busy:
                raise OSError(errno.EBUSY, 'Device or resource busy')
            if dir_fd is None:
                return real_rmdir(path)
            return real_rmdir(path, dir_fd=dir_fd)

        api = self._api(self._forgotten())
        with mock.patch('recursion_core.daemon.os.rmdir', swap), \
                mock.patch('recursion_core.control.api.os.rmdir', swap):
            answer = api.call('run.stop', {'run_id': 'run-x'})
        run = api.call('run.status', {'run_id': 'run-x'})['run']
        self.assertTrue(state['done'])
        self.assertEqual((moved / 'cgroup.procs').read_text().split(), [str(child.pid)])
        # The daemon's own remover answers pending, so its word reaches the Stop.
        self.assertEqual((answer['code'], answer.get('reason')), ('pending', 'cgroup_populated'), answer)
        self.assertIsNone(run.get('stop_attestation'), run)
        self.assertIsNone(child.poll(), 'the sleep child was signalled')
        again = api.call('run.stop', {'run_id': 'run-x'})
        run = api.call('run.status', {'run_id': 'run-x'})['run']
        self.assertEqual(again['code'], 'pending', again)
        self.assertIsNone(run.get('stop_attestation'), run)
        self.assertIsNone(child.poll(), 'the sleep child was signalled')

    def test_h1_a_leaf_moved_out_inside_a_refused_rmdir_stays_pending(self):
        """H1. rmdir answers EBUSY. The leaf is gone from the held parent, not removed."""
        self._moved(busy=True)

    def test_h2_a_leaf_moved_out_before_rmdir_stays_pending(self):
        """H2. The leaf is moved out first, so the real rmdir answers ENOENT."""
        self._moved(busy=False)

    def test_a_temporary_folder_is_not_proven(self):
        from recursion_core.daemon import held_cgroup2_mount
        fd = os.open(self.tmp, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.assertFalse(held_cgroup2_mount(fd))

    def test_a_mountinfo_that_cannot_be_read_or_has_no_line_is_not_proven(self):
        from recursion_core.daemon import held_cgroup2_mount
        fd = os.open(self.tmp, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        device = os.fstat(fd).st_dev
        number = f'{os.major(device)}:{os.minor(device)}'
        listed = self.tmp / 'mountinfo-listed'
        listed.write_text(f'30 1 {number} / {self.tmp} rw - cgroup2 cgroup2 rw\n')
        other = self.tmp / 'mountinfo-other'
        other.write_text(f'30 1 {os.major(device) + 1}:{os.minor(device)} / /x rw - cgroup2 cgroup2 rw\n'
                         f'31 1 {number} / {self.tmp} rw - ext4 /dev/x rw\n')
        self.assertTrue(held_cgroup2_mount(fd, mountinfo=listed))
        self.assertFalse(held_cgroup2_mount(fd, mountinfo=other))
        self.assertFalse(held_cgroup2_mount(fd, mountinfo=self.tmp / 'no-such-mountinfo'))
        self.assertFalse(held_cgroup2_mount(fd, mountinfo=self.tmp))

    def test_the_cgroup2_mount_read_only_is_proven(self):
        """/sys/fs/cgroup is only opened for reading. Nothing is written under it."""
        from recursion_core.daemon import held_cgroup2_mount
        if not cgroup2_at('/sys/fs/cgroup'):
            self.skipTest('this host does not mount cgroup2 at /sys/fs/cgroup')
        fd = os.open('/sys/fs/cgroup', os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.assertTrue(held_cgroup2_mount(fd))

    def _held_tmp(self):
        """A descriptor on the temporary folder and its device as mountinfo writes it."""
        fd = os.open(self.tmp, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        device = os.fstat(fd).st_dev
        return fd, device, f'{os.major(device)}:{os.minor(device)}'

    def _mountinfo(self, name, text):
        """A mountinfo file holding ``text`` as UTF-8 bytes, the way the kernel writes a name."""
        path = self.tmp / name
        path.write_bytes(text.encode('utf-8'))
        return path

    def test_a_unicode_space_in_a_mount_point_is_no_field_separator(self):
        """Only an ASCII space ends a field. A mount point of a plain file system whose name holds
        a no-break space (or another Unicode space) and the words ``- cgroup2`` is not proven."""
        from recursion_core.daemon import held_cgroup2_mount
        fd, _device, number = self._held_tmp()
        for space in ('\u00a0', '\u2003', '\u202f', '\u3000', '\u1680', '\x1f', '\x85'):
            with self.subTest(space=hex(ord(space))):
                point = space.join(['/tmp/a', 'b', '-', 'cgroup2', 'cgroup2', 'rw'])
                listed = self._mountinfo('mountinfo-space', f'31 1 {number} / {point} rw - ext4 /dev/x rw\n')
                self.assertFalse(held_cgroup2_mount(fd, mountinfo=listed))

    def test_a_line_break_other_than_newline_starts_no_line(self):
        """Only a newline ends a line. A mount point of another device that holds a carriage
        return, a line separator or another Unicode break, then a line forged with no-break
        spaces for this device, is not proven."""
        from recursion_core.daemon import held_cgroup2_mount
        fd, device, number = self._held_tmp()
        unrelated = f'{os.major(device) + 1}:{os.minor(device)}'
        forged = '\u00a0'.join(['30', '1', number, '/', '/x', 'rw', '-', 'cgroup2', 'cgroup2', 'rw'])
        for brk in ('\r', '\u2028', '\u2029', '\x85', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e'):
            with self.subTest(brk=hex(ord(brk))):
                listed = self._mountinfo('mountinfo-break',
                                         f'40 1 {unrelated} / /tmp/u{brk}{forged} rw - ext4 /dev/y rw\n'
                                         f'31 1 {number} / {self.tmp} rw - ext4 /dev/x rw\n')
                self.assertFalse(held_cgroup2_mount(fd, mountinfo=listed))

    def test_a_cgroup2_mount_point_with_an_escaped_space_is_proven(self):
        """The kernel writes a space in a mount point as ``\\040``. Such a cgroup2 line is still
        proven, also after optional fields and when the name holds a carriage return, a Unicode
        line break or a no-break space, which the kernel writes as they are."""
        from recursion_core.daemon import held_cgroup2_mount
        fd, _device, number = self._held_tmp()
        for point, optional in (('/sys/fs/my\\040cgroup', ''),
                                ('/sys/fs/my\\040cgroup', 'shared:5 unbindable '),
                                ('/sys/fs/my\\040cg\rroup', ''),
                                ('/sys/fs/my\\040cg\u2028roup', ''),
                                ('/sys/fs/my\\040cg\x85roup', 'shared:5 '),
                                ('/sys/fs/my\\040cg\u00a0roup', '')):
            with self.subTest(point=point, optional=optional):
                listed = self._mountinfo('mountinfo-escaped',
                                         f'29 1 8:1 / / rw - ext4 /dev/sda1 rw\n'
                                         f'30 1 {number} / {point} rw,nosuid {optional}- cgroup2 cgroup2 rw\n')
                self.assertTrue(held_cgroup2_mount(fd, mountinfo=listed))

if __name__ == '__main__':
    unittest.main()
