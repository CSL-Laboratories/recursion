"""CSL-728 same-uid leaf tests. Fake cgroupfs with real processes; not runtime certification.

The fake models a leaf as the process group of its main process (started with
start_new_session). It exercises the real trampoline, pidfd and evidence logic; it does
not prove kernel cgroup behaviour. Set RECURSION_CGROUP_ROOT to a writable delegated
cgroup v2 directory containing this process to run the live cell.
"""
import contextlib
import errno
import inspect
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import recursion_core.cgroup_leaf as cgroup_leaf
from recursion_core.cgroup_leaf import (Cgroup2, CleanupIncomplete, DelegatedRoot,
                                        LaunchError)

NOT_LINUX = os.name == 'nt' or not hasattr(os, 'pidfd_open')
LINUX_ONLY = ('Linux-only: the cgroup v2 leaf launcher needs pidfd, pipe2 and uid ownership; it refuses '
              'platform_unsupported on Windows; covered by WindowsRefusalTests')


def alive(pid):
    try:
        state = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
    except OSError:
        return False
    return state != 'Z'


def wait_file(path, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.read_text().strip():
            return path.read_text().strip()
        time.sleep(0.01)
    raise AssertionError(f'{path} never written')


class FakeCgroup(Cgroup2):
    def __init__(self, mount):
        super().__init__(mount)
        self.kill_broken = False
        self.events_broken = False
        self.member_override = None
        self.procs_override = None
        self.interrupts = 0  # cgroup.kill raises KeyboardInterrupt this many times
        self.interrupt_after_remove = False

    def make_leaf(self, leaf):
        os.mkdir(leaf, 0o755)
        for name in ('cgroup.procs', 'cgroup.kill', 'cgroup.events'):
            (leaf / name).touch()

    def open_procs(self, leaf):
        if self.procs_override:
            return os.open(self.procs_override, os.O_WRONLY | os.O_CLOEXEC)
        return super().open_procs(leaf)

    def main(self, leaf):
        text = (leaf / 'cgroup.procs').read_text().strip()
        return int(text) if text else None

    def kill(self, leaf):
        if self.interrupts:
            self.interrupts -= 1
            raise KeyboardInterrupt('second interrupt during cleanup')
        if self.kill_broken:
            raise OSError('cgroup.kill refused')
        main = self.main(leaf)
        if main:
            try:
                os.killpg(main, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def populated(self, leaf):
        if self.events_broken:
            return None
        main = self.main(leaf)
        if main is None:
            return False
        for entry in Path('/proc').iterdir():
            if entry.name.isdigit():
                try:
                    fields = (entry / 'stat').read_text().rsplit(')', 1)[1].split()
                except OSError:
                    continue
                if fields[0] != 'Z' and int(fields[2]) == main:
                    return True
        return False

    def member(self, pid):
        if self.member_override:
            return self.member_override
        for leaf in self.mount.rglob('cgroup.procs'):
            if leaf.read_text().strip() == str(pid):
                return leaf.parent
        return None

    def remove(self, leaf):
        for name in ('cgroup.procs', 'cgroup.kill', 'cgroup.events'):
            (leaf / name).unlink(missing_ok=True)
        os.rmdir(leaf)
        if self.interrupt_after_remove:
            self.interrupt_after_remove = False
            raise KeyboardInterrupt('interrupt right after rmdir')


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class LeafTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(os.path.realpath(self.temp.name))
        self.mount = base / 'cgroup'
        self.root_path = self.mount / 'user.slice' / 'delegated'
        self.root_path.mkdir(parents=True)
        for name in ('cgroup.procs', 'cgroup.kill', 'cgroup.controllers'):
            (self.root_path / name).touch()
        self.work = base / 'work'
        self.work.mkdir()
        self.fs = FakeCgroup(self.mount)
        self.root = DelegatedRoot(self.root_path, self.fs)
        self.cleanup_pids = []

    def tearDown(self):
        for pid in self.cleanup_pids:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.temp.cleanup()

    def sh(self, script):
        return ['/bin/sh', '-c', script]

    def leaves(self):
        return sorted(p.name for p in self.root_path.iterdir() if p.is_dir())

    def grandchild(self):
        return int(wait_file(self.work / 'gc'))

    # Exit paths
    def test_normal_return_kills_descendants(self):
        with self.root.launch('run-a', self.sh('sleep 60 & echo $! > gc; exit 3'),
                              cwd=self.work) as run:
            self.assertEqual(run.wait(5), 3)
            gc = self.grandchild()
            self.assertTrue(alive(gc))
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertEqual(run.outcome.returncode, 3)
        self.assertTrue(run.outcome.main_exit_seen)
        self.assertFalse(alive(gc))
        self.assertEqual(self.leaves(), [])

    def test_exception_kills_tree_and_propagates(self):
        with self.assertRaisesRegex(ValueError, 'body'):
            with self.root.launch('run-a', self.sh('sleep 60 & echo $! > gc; wait'),
                                  cwd=self.work) as run:
                gc = self.grandchild()
                raise ValueError('body')
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertFalse(alive(gc))
        self.assertFalse(alive(run.pid))

    def test_cancellation_kills_tree(self):
        with self.assertRaises(KeyboardInterrupt):
            with self.root.launch('run-a', self.sh('sleep 60 & echo $! > gc; wait'),
                                  cwd=self.work) as run:
                gc = self.grandchild()
                raise KeyboardInterrupt
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertFalse(alive(gc))

    def test_explicit_close_idempotent_and_thread_safe(self):
        run = self.root.launch('run-a', ['sleep', '60'])
        results = []
        threads = [threading.Thread(target=lambda: results.append(run.close())) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len({id(r) for r in results}), 1)
        self.assertEqual(results[0].state, 'leaf_empty')
        self.assertEqual(results[0].returncode, -signal.SIGKILL)

    # Launch race and failures
    def test_target_runs_already_inside_leaf(self):
        with self.root.launch('run-a', self.sh(f'cat {self.root_path}/run-a/cgroup.procs > seen;'
                                               ' echo $$ > me'), cwd=self.work) as run:
            run.wait(5)
        self.assertEqual(wait_file(self.work / 'seen'), str(run.pid))
        self.assertEqual(wait_file(self.work / 'me'), str(run.pid))

    def test_join_failure_never_execs_target(self):
        self.fs.procs_override = '/dev/full'
        with self.assertRaisesRegex(LaunchError, 'before exec'):
            self.root.launch('run-a', self.sh('touch ran'), cwd=self.work)
        time.sleep(0.1)
        self.assertFalse((self.work / 'ran').exists())
        self.assertEqual(self.leaves(), [])

    def test_exec_failure_is_launch_error_and_cleaned(self):
        with self.assertRaisesRegex(LaunchError, 'FileNotFoundError'):
            self.root.launch('run-a', ['/nonexistent/engine'])
        self.assertEqual(self.leaves(), [])

    def test_wrong_membership_refused_and_killed(self):
        self.fs.member_override = self.mount / 'elsewhere'
        with patch.object(cgroup_leaf.LeafRun, '_cleanup_after',
                          autospec=True, side_effect=cgroup_leaf.LeafRun._cleanup_after) as spy:
            with self.assertRaisesRegex(LaunchError, 'not in the leaf'):
                self.root.launch('run-a', ['sleep', '60'])
        run = spy.call_args.args[0]
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertFalse(alive(run.pid))
        self.assertEqual(self.leaves(), [])

    def test_popen_failure_keeps_original_error(self):
        with self.assertRaises(FileNotFoundError):
            self.root.launch('run-a', ['sleep', '1'], cwd=self.work / 'missing')
        self.assertEqual(self.leaves(), [])

    def test_no_fd_leak_on_failures(self):
        before = len(os.listdir('/proc/self/fd'))
        for n in range(5):
            with self.assertRaises(FileNotFoundError):
                self.root.launch(f'run-{n}', ['sleep', '1'], cwd=self.work / 'missing')
            with self.assertRaises(LaunchError):
                self.root.launch(f'run-x{n}', ['/nonexistent/engine'])
        self.assertEqual(len(os.listdir('/proc/self/fd')), before)

    # Evidence honesty
    def test_never_terminated_while_populated(self):
        self.fs.kill_broken = True  # pidfd kills the main, the grandchild keeps the leaf populated
        with self.assertRaises(CleanupIncomplete) as caught:
            with self.root.launch('run-a', self.sh('sleep 60 & echo $! > gc; wait'),
                                  cwd=self.work, kill_timeout=0.3) as run:
                gc = self.grandchild()
        self.cleanup_pids.append(run.pid)
        self.assertEqual(caught.exception.outcome.state, 'running')
        self.assertTrue(caught.exception.outcome.populated)
        self.assertTrue(alive(gc))
        self.assertEqual(self.leaves(), ['run-a'])  # populated leaf is never removed

    def test_escapee_unseen_so_never_terminated(self):
        # S5 / C1-27: a same-uid process that leaves the leaf is unseen and the leaf reads
        # empty while it lives. The fake models leaving as setsid (a new process group).
        script = ('setsid sh -c \'echo $$ > gc; exec sleep 60\' & '
                  'while [ ! -s gc ]; do sleep 0.01; done; exit 0')
        with self.root.launch('run-a', self.sh(script), cwd=self.work) as run:
            self.assertEqual(run.wait(5), 0)
            escapee = self.grandchild()
        self.cleanup_pids.append(escapee)
        self.assertTrue(alive(escapee))
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertFalse(run.outcome.escape_observable)
        self.assertEqual(self.leaves(), [])

    def test_launcher_never_books_terminated(self):
        source = Path(cgroup_leaf.__file__).read_text()
        self.assertNotIn("state = 'terminated'", source)
        self.assertNotIn('escape_observable=True', source)

    def test_unreadable_events_is_unknown(self):
        self.fs.events_broken = True
        with self.assertRaises(CleanupIncomplete) as caught:
            with self.root.launch('run-a', ['sleep', '60'], kill_timeout=0.2):
                pass
        self.assertEqual(caught.exception.outcome.state, 'unknown')
        self.assertEqual(self.leaves(), ['run-a'])

    def test_cleanup_failure_does_not_hide_original(self):
        self.fs.kill_broken = True
        self.fs.events_broken = True
        with self.assertRaisesRegex(ValueError, 'original') as caught:
            with self.root.launch('run-a', ['sleep', '60'], kill_timeout=0.2) as run:
                raise ValueError('original')
        self.cleanup_pids.append(run.pid)
        self.assertTrue(any('cleanup incomplete' in n for n in caught.exception.__notes__))

    def test_cleanup_raising_does_not_hide_original(self):
        with self.assertLogs(level='ERROR'), \
             self.assertRaisesRegex(ValueError, 'original') as caught:
            with self.root.launch('run-a', ['sleep', '60']) as run:
                self.fs.populated = lambda leaf: 1 / 0
                raise ValueError('original')
        run.proc.wait(5)  # killed by cgroup.kill and pidfd before the observer raised
        self.assertTrue(any('ZeroDivisionError' in n for n in caught.exception.__notes__))

    def orphan_leaf(self, name):
        leaf = self.root_path / name
        self.fs.make_leaf(leaf)
        orphan = subprocess.Popen(['sleep', '60'], start_new_session=True)
        self.cleanup_pids.append(orphan.pid)
        (leaf / 'cgroup.procs').write_text(str(orphan.pid))
        return orphan

    def test_sweep_of_unseen_leaf_is_empty_not_terminated(self):
        orphan = self.orphan_leaf('run-left')
        outcomes = self.root.sweep(keep=())
        orphan.wait(5)
        self.assertEqual(outcomes['run-left'].state, 'empty')
        self.assertFalse(outcomes['run-left'].main_exit_seen)
        self.assertEqual(self.leaves(), [])

    # Restart (finding 1): the registry's live runs survive the startup sweep
    def test_sweep_spares_registered_runs_and_adopt_kills_later(self):
        live = self.orphan_leaf('run-live')
        other = self.orphan_leaf('run-other-launcher')
        stale = self.orphan_leaf('run-stale')
        outcomes = self.root.sweep(keep={'run-live', 'run-other-launcher'})
        stale.wait(5)
        self.assertEqual(set(outcomes), {'run-stale'})
        self.assertTrue(alive(live.pid) and alive(other.pid))
        self.assertEqual(self.leaves(), ['run-live', 'run-other-launcher'])
        outcome = self.root.adopt('run-live').close()
        live.wait(5)
        self.assertEqual(outcome.state, 'empty')  # exit not seen by this process
        self.assertFalse(outcome.main_exit_seen)
        self.assertTrue(alive(other.pid))
        self.assertEqual(self.leaves(), ['run-other-launcher'])

    def test_sweep_has_no_kill_everything_default(self):
        self.assertIs(inspect.signature(DelegatedRoot.sweep).parameters['keep'].default,
                      inspect.Parameter.empty)
        for bad in ('run-live', b'run-live', ['../run-x']):
            with self.assertRaises((TypeError, ValueError), msg=repr(bad)):
                self.root.sweep(keep=bad)

    def test_adopted_leaf_works_as_context_manager_and_bad_leaf_is_not_walked(self):
        orphan = self.orphan_leaf('run-adopted')
        with self.root.adopt('run-adopted') as adopted:
            pass
        orphan.wait(5)
        self.assertEqual(adopted.outcome.state, 'empty')
        self.assertEqual(self.leaves(), [])

        outside = self.mount.parent / 'outside-victim'
        outside.mkdir()
        (outside / 'cgroup.procs').touch()
        touched = []

        class SymlinkSwapFs(FakeCgroup):
            def make_leaf(self, leaf):
                os.symlink(outside, leaf)

            def populated(self, leaf):
                touched.append(os.path.realpath(leaf))
                return super().populated(leaf)

        swap_root = DelegatedRoot(self.root_path, SymlinkSwapFs(self.mount))
        with self.assertRaises(PermissionError):
            swap_root.launch('run-swapped', ['true'])
        self.assertEqual(touched, [])

    def test_adopt_refuses_missing_or_bad_leaf(self):
        with self.assertRaises(PermissionError):
            self.root.adopt('run-missing')
        with self.assertRaises(ValueError):
            self.root.adopt('../run-x')

    # Unseen exit (finding 4): an empty leaf without a seen exit is kept
    def test_empty_leaf_with_unseen_exit_is_kept_with_its_pidfd(self):
        run = self.root.launch('run-a', ['sleep', '60'], kill_timeout=0.2)
        self.cleanup_pids.append(run.pid)
        self.fs.kill_broken = True
        with patch.object(self.fs, 'populated', return_value=False), \
             patch.object(cgroup_leaf.signal, 'pidfd_send_signal', side_effect=PermissionError):
            outcome = run.close()
        self.assertEqual(outcome.state, 'unknown')
        self.assertFalse(outcome.main_exit_seen)
        self.assertTrue(alive(run.pid))
        self.assertEqual(self.leaves(), ['run-a'])  # evidence kept
        self.assertIsNotNone(run.pidfd)  # kill handle kept
        self.fs.kill_broken = False
        retried = run.close()  # not final, so close() retries the kill
        self.assertEqual(retried.state, 'leaf_empty')
        self.assertEqual(retried.returncode, -signal.SIGKILL)
        self.assertIsNone(run.pidfd)
        self.assertEqual(self.leaves(), [])
        self.assertIs(run.close(), retried)  # final outcome is cached

    # Interrupted cleanup (finding 5): retried on every exit path
    def test_interrupt_during_cleanup_after_exception_is_retried(self):
        with self.assertLogs(level='ERROR'), \
             self.assertRaisesRegex(ValueError, 'body') as caught:
            with self.root.launch('run-a', self.sh('sleep 60 & echo $! > gc; wait'),
                                  cwd=self.work) as run:
                gc = self.grandchild()
                self.fs.interrupts = 2
                raise ValueError('body')
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertFalse(alive(gc))
        self.assertEqual(self.leaves(), [])
        notes = [n for n in caught.exception.__notes__ if 'KeyboardInterrupt' in n]
        self.assertEqual(len(notes), 2)

    def test_interrupt_during_cleanup_on_normal_exit_is_retried_and_propagates(self):
        with self.assertLogs(level='ERROR'), self.assertRaises(KeyboardInterrupt):
            with self.root.launch('run-a', self.sh('sleep 60 & echo $! > gc; wait'),
                                  cwd=self.work) as run:
                gc = self.grandchild()
                self.fs.interrupts = 1
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertFalse(alive(gc))
        self.assertEqual(self.leaves(), [])

    def test_interrupt_during_launch_cleanup_is_retried(self):
        self.fs.member_override = self.mount / 'elsewhere'
        self.fs.interrupts = 1
        with patch.object(cgroup_leaf.LeafRun, '_cleanup_after',
                          autospec=True, side_effect=cgroup_leaf.LeafRun._cleanup_after) as spy, \
             self.assertLogs(level='ERROR'), self.assertRaises(LaunchError):
            self.root.launch('run-a', ['sleep', '60'])
        run = spy.call_args.args[0]
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertFalse(alive(run.pid))

    def test_interrupt_after_rmdir_rebuilds_outcome(self):
        with self.assertLogs(level='ERROR'), self.assertRaises(KeyboardInterrupt):
            with self.root.launch('run-a', ['sleep', '60']) as run:
                self.fs.interrupt_after_remove = True
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertEqual(run.outcome.errors, ())
        self.assertEqual(self.leaves(), [])

    def test_interrupt_storm_keeps_leaf_for_the_sweep(self):
        with self.assertLogs(level='ERROR'), \
             self.assertRaisesRegex(ValueError, 'body') as caught:
            with self.root.launch('run-a', self.sh('sleep 60 & echo $! > gc; wait'),
                                  cwd=self.work) as run:
                gc = self.grandchild()
                self.fs.interrupts = cgroup_leaf.CLEANUP_ATTEMPTS
                raise ValueError('body')
        self.assertTrue(any('abandoned' in n for n in caught.exception.__notes__))
        self.assertIsNone(run.outcome)
        self.assertEqual(self.leaves(), ['run-a'])
        outcomes = self.root.sweep(keep=())  # the durable backstop after a crash
        self.assertEqual(outcomes['run-a'].state, 'empty')
        run.proc.wait(5)
        self.assertFalse(alive(gc))

    # Path constraints
    def test_root_constraints(self):
        (self.mount.parent / 'outside').mkdir()
        (self.mount.parent / 'outside' / 'cgroup.procs').touch()
        (self.mount.parent / 'outside' / 'cgroup.kill').touch()
        (self.mount.parent / 'link').symlink_to(self.root_path)
        for bad in (self.mount.parent / 'outside', self.mount, self.mount.parent / 'link',
                    Path('user.slice/delegated')):
            with self.assertRaises(PermissionError, msg=str(bad)):
                DelegatedRoot(bad, self.fs)
        (self.root_path / 'cgroup.kill').unlink()
        with self.assertRaisesRegex(PermissionError, 'cgroup.kill'):
            DelegatedRoot(self.root_path, self.fs)

    def test_leaf_names_constrained(self):
        for bad in ('../run-x', 'x', 'run-a/b', 'run-', 'run-' + 'a' * 65, 'run-a.b'):
            with self.assertRaises(ValueError, msg=bad):
                self.root.launch(bad, ['true'])
        self.assertEqual(self.leaves(), [])

    def test_existing_leaf_never_reused(self):
        self.fs.make_leaf(self.root_path / 'run-a')
        with self.assertRaises(FileExistsError):
            self.root.launch('run-a', ['true'])

    def test_empty_argv_refused(self):
        with self.assertRaises(ValueError):
            self.root.launch('run-a', [])

    def test_same_uid_only_no_cross_uid_switch(self):
        params = set(inspect.signature(DelegatedRoot.launch).parameters)
        self.assertFalse(params & {'user', 'group', 'uid', 'gid', 'extra_groups'})
        source = Path(cgroup_leaf.__file__).read_text()
        for forbidden in ('setuid', 'setresuid', '--uid', 'sudo'):
            self.assertNotIn(forbidden, source)

    def test_source_avoids_forbidden_primitives(self):
        source = Path(cgroup_leaf.__file__).read_text()
        for forbidden in ('preexec_fn', 'PDEATHSIG', 'prctl'):
            self.assertNotIn(forbidden, source)


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class RealCgroupTests(unittest.TestCase):
    """Live cell: runs only when a founder points RECURSION_CGROUP_ROOT at a delegated root."""
    @unittest.skipUnless(os.environ.get('RECURSION_CGROUP_ROOT'), 'no delegated cgroup root')
    def test_real_leaf_kill_tree(self):
        root = DelegatedRoot(os.environ['RECURSION_CGROUP_ROOT'])
        with tempfile.TemporaryDirectory() as work:
            with root.launch(f'run-test{os.getpid()}', ['/bin/sh', '-c',
                             'sleep 60 & echo $! > gc; setsid sleep 60 & wait'], cwd=work) as run:
                gc = int(wait_file(Path(work) / 'gc'))
            self.assertEqual(run.outcome.state, 'leaf_empty')
            wait_exit(gc)
            self.assertFalse(alive(gc))

    @unittest.skipUnless(os.environ.get('RECURSION_CGROUP_ROOT'), 'no delegated cgroup root')
    def test_real_double_forked_setsid_grandchild_stays_in_the_leaf_and_dies_with_it(self):
        # The kernel keeps a process in its cgroup through fork, setsid() and the exit of its
        # parent, so cgroup.kill reaches a grandchild that killpg of the main process misses.
        root = DelegatedRoot(os.environ['RECURSION_CGROUP_ROOT'])
        name = f'run-detached{os.getpid()}'
        leaf = root.leaf(name)
        with tempfile.TemporaryDirectory() as work:
            gc = None
            try:
                with root.launch(name, detached_tree_argv(Path(work) / 'gc', leaf), cwd=work) as run:
                    gc = int(wait_file(Path(work) / 'gc'))
                    assert_detached(self, gc, run.pid)
                    self.assertEqual(root.fs.member(gc), leaf)  # setsid() did not leave the leaf
                self.assertEqual(run.outcome.state, 'leaf_empty')
                wait_exit(gc)
                self.assertFalse(alive(gc))
                self.assertFalse(leaf.exists())
            finally:
                if gc is not None:
                    end_own(gc, leaf)


# A run whose process forks a child that forks a grandchild and exits; the grandchild calls
# setsid() and lives on (what a browser's helper processes do). Every stand-in ends by itself
# after TREE_LIFE_S seconds, a test value, so nothing outlives a failed test for long. The last
# argument is the leaf's mark: a forked process keeps its parent's command line, so the
# inherited-membership fake below reads membership from it (no stand-in calls exec).
DETACHED_TREE = '''import os, sys, time
gc_file, life = sys.argv[1], float(sys.argv[2])
here = os.path.dirname(gc_file)
deadline = time.monotonic() + life


def start(pid):
    with open('/proc/%d/stat' % pid) as f:
        return f.read().rsplit(')', 1)[1].split()[19]


def born(pid, forked):
    # The report of a fork into the case's folder: the child and its start, the parent (this process)
    # and its start, the moment just before the fork. The fake reads descent from it.
    part = os.path.join(here, 'born-%d.part' % pid)
    with open(part, 'w') as out:
        out.write('%d %s %d %s %d' % (pid, start(pid), os.getpid(), start(os.getpid()), forked))
    os.rename(part, os.path.join(here, 'born-%d' % pid))


def fork():
    # A child goes on only once its report is written, so a report never lags the child's own steps.
    forked = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    pid = os.fork()
    if pid == 0:
        while not os.path.exists(os.path.join(here, 'born-%d' % os.getpid())) and time.monotonic() < deadline:
            time.sleep(0.001)
    else:
        born(pid, forked)
    return pid


middle = fork()
if middle == 0:
    me = os.getpid()
    if fork() == 0:
        os.setsid()
        while os.getppid() == me and time.monotonic() < deadline:
            time.sleep(0.005)
        with open(gc_file + '.part', 'w') as out:
            out.write(str(os.getpid()))
        os.rename(gc_file + '.part', gc_file)
        time.sleep(max(0.0, deadline - time.monotonic()))
        os._exit(0)
    os._exit(0)
os.waitpid(middle, 0)
time.sleep(life)
'''
TREE_LIFE_S = '60'
LEAF_MARK = 'csl-test-leaf='


# leaf (as text) -> the folder the stand-ins of that leaf report each of their forks into (born-<pid>)
DESCENT = {}


def detached_tree_argv(gc_file, leaf):
    """Three processes at most: the main, the middle (exits at once) and the grandchild. They report
    their forks into gc_file's folder, which DESCENT records for the leaf."""
    DESCENT[str(leaf)] = Path(gc_file).parent
    return [sys.executable, '-I', '-S', '-c', DETACHED_TREE, str(gc_file), TREE_LIFE_S,
            f'{LEAF_MARK}{leaf}']
def stat_fields(pid):
    """state, ppid, pgrp, session, ... of pid (fields 3 onward of /proc/<pid>/stat)."""
    return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()


def marked(pid, leaf):
    try:
        parts = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
    except OSError:
        return False
    return f'{LEAF_MARK}{leaf}'.encode() in parts


def started(pid):
    """The start time of pid (field 22 of /proc/<pid>/stat), or None once it is gone: pid and start
    time together name one process, so a later process with the same number never matches."""
    try:
        return stat_fields(pid)[19]
    except (OSError, IndexError):
        return None


def since_boot_ns(wall_ns):
    """A moment of the wall clock (a file's modification time) in ns since boot, the clock of started_ns."""
    return wall_ns - time.time_ns() + time.clock_gettime_ns(time.CLOCK_BOOTTIME)


# How long the table below (and the fixture test of a process started before the attach) pauses
# between two steps whose order in time matters: far beyond one clock tick and beyond the coarse clock
# that stamps a file's modification time. A test value: it decides no result of the product.
ORDER_GAP_S = 0.2


# A process that has begun to exit reads its command line empty (the kernel drops it with the
# process's memory) while /proc can still show it running, and the kernel reads a cgroup
# unpopulated only after that, yet a moment before the process turns into a zombie. So after an
# empty answer a test waits for the grandchild to read Z or gone only while it has begun to exit:
# a grandchild that has not begun to exit is not waited for, and the assertion that follows fails
# at once. EXIT_WAIT_S bounds that exit window (wait_exit's timeout sets it per call). A test
# value: it decides no result of the product.
EXIT_WAIT_S = 2.0


def wait_exit(pid, timeout=EXIT_WAIT_S):
    """Wait, bounded by timeout, only while pid has begun to exit (no_command_line) and still reads
    alive; the assertion that follows says whether it is gone."""
    deadline = time.monotonic() + timeout
    while alive(pid) and no_command_line(pid) and time.monotonic() < deadline:
        time.sleep(0.005)


def no_command_line(pid):
    """pid reads no command line: it is in the middle of exec (the kernel has not yet set up its
    new arguments), or it has begun to exit, or /proc has no such process."""
    try:
        return Path(f'/proc/{pid}/cmdline').read_bytes() == b''
    except OSError:
        return True


def wait_exec(pid, timeout=EXIT_WAIT_S):
    """Wait, bounded by timeout (EXIT_WAIT_S, the same test value), while pid reads alive with no
    command line, as a process does for a moment in the middle of exec."""
    deadline = time.monotonic() + timeout
    while alive(pid) and no_command_line(pid) and time.monotonic() < deadline:
        time.sleep(0.005)


def end_own(pid, leaf):
    """SIGKILL pid only while it carries this leaf's mark: a stand-in of this test, never another process.

    The mark is read after the pidfd is opened, and the signal goes through that pidfd: it can reach
    only the process opened, never a later process given the same number. A pid already gone is
    nothing to end; any other error fails the caller with its own words.
    """
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        if marked(pid, leaf):
            signal.pidfd_send_signal(fd, signal.SIGKILL)
    except ProcessLookupError:
        pass
    finally:
        os.close(fd)


def marked_pids(leaf):
    """Every process whose command line carries this leaf's mark: the stand-ins a test ends."""
    return [int(entry.name) for entry in Path('/proc').iterdir()
            if entry.name.isdigit() and marked(int(entry.name), leaf)]


def end_marked(leaf):
    """End every stand-in of this leaf that still runs, whether or not a fake counts it a member."""
    for pid in marked_pids(leaf):
        end_own(pid, leaf)


def close_run(run):
    """run.close(), looked up when the cleanup runs, so a test that replaced close is honoured."""
    run.close()


def reap(run):
    """End a run's main and drop its pidfd, whatever a fixture under test left of them."""
    if run.proc is not None and run.proc.returncode is None:
        run.proc.kill()
        run.proc.wait(5)
    if run.pidfd is not None:
        fd, run.pidfd = run.pidfd, None
        os.close(fd)


def assert_detached(case, gc, main):
    """gc is in a session and process group of its own, and its parent is not the main process."""
    _, ppid, pgrp, session = stat_fields(gc)[:4]
    main_session = stat_fields(main)[3]
    case.assertEqual(int(session), gc)
    case.assertEqual(int(pgrp), gc)
    case.assertNotEqual(session, main_session)
    case.assertNotEqual(int(ppid), main)


class InheritedCgroup(FakeCgroup):
    """Membership the way cgroup v2 keeps it: a process joins the leaf when its number is written into
    the leaf's cgroup.procs, and a child forked by a member joins it at that fork; it stays through
    setsid() and through the exit of a parent. FakeCgroup models the leaf as the main's process group, so
    a setsid() grandchild is outside it there; here it stays inside.
    The attach: a number written into the leaf's cgroup.procs must name a live process that carries the
    leaf's mark (the main launched into the leaf with detached_tree_argv). A write the table makes through
    ``write_procs`` is recorded at the moment of the write, so a process that ends before any read is not
    lost; a write another writer made into the file itself (the trampoline's) is recorded the first time
    a read finds its process alive and marked (the launcher asks member() right after exec, while the
    main runs), at the file's modification time. A text that is not one process number reads as a write
    the kernel refuses: nothing is attached.
    The descent: every stand-in of these files reports each fork it makes into the case's own folder
    (DESCENT names it for the leaf): the child and its start, the parent and its start, and the moment
    just before the fork; the middle process of a detached tree reports the grandchild before it exits.
    A child is a member only when its parent was a member at that moment: written in before it, or a
    member by descent itself. No process joins by its start time or by its mark alone: one started before
    the attach, one forked before its parent was written in, one started by a process outside the leaf
    and one forked beside the process written all stay outside, as the kernel keeps them. A member counts
    by its pid and start time until it reads Z or gone, never by a command line read while it exits. A
    process without the mark is never a member, even one written in: the fake's kill must reach only
    stand-ins of the test (STAND_IN_TABLE marks those rows DIFFERS BY DESIGN). What the stand-in cannot
    know is in STAND_IN_TABLE as rows marked KERNEL ONLY. kill() ends every member, as cgroup.kill does.
    ``empty_reads`` records, for each populated() that answered False, whether ``watch`` was alive.
    """
    def __init__(self, mount):
        super().__init__(mount)
        self.watch = None
        self.empty_reads = []
        self.writes = {}  # leaf -> [(pid, ns since boot)], the writes write_procs took, oldest first
        self.joined = {}  # leaf -> {pid: (start time, ns since boot from which it is a member)}
        self.attached = {}  # leaf -> {pid: (start time, ns since boot of its write)}: live marked processes written in

    def write_procs(self, leaf, text):
        """One write of text into the leaf's cgroup.procs, taken or refused as the kernel takes it: one
        process number per write. Any other text is refused with EINVAL, a number of no live process
        with ESRCH, and a refused write changes nothing. A taken write lists the process in
        cgroup.procs (each number on a line of its own, as the kernel lists members), records the moment
        of the write and, when the process carries the leaf's mark, its attach at that moment."""
        words = text.split()
        if len(words) != 1 or not words[0].isdigit():
            raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))
        pid = int(words[0])
        if not alive(pid):
            raise OSError(errno.ESRCH, os.strerror(errno.ESRCH))
        now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        log = self.writes.setdefault(leaf, [])
        log.append((pid, now))
        (leaf / 'cgroup.procs').write_text(''.join(f'{p}\n' for p, _ in log))
        if marked(pid, leaf):
            self.attached.setdefault(leaf, {}).setdefault(pid, (started(pid), now))

    def written(self, leaf):
        """The writes the leaf's cgroup.procs took, oldest first, as (pid, ns since boot of the write):
        those write_procs took, or else the one write another writer made into the file, at its
        modification time. A text that is not one process number is a write the kernel refuses
        (EINVAL): no write was taken."""
        procs = leaf / 'cgroup.procs'
        try:
            text = procs.read_text()
            when = since_boot_ns(os.stat(procs).st_mtime_ns)
        except OSError:
            return []  # the leaf is gone
        log = self.writes.get(leaf)
        if log and text == ''.join(f'{p}\n' for p, _ in log):
            return list(log)
        word = text.strip()
        return [(int(word), when)] if word.isdigit() else []

    def attach(self, leaf):
        """The processes carrying this leaf's mark that were written into its cgroup.procs, each
        recorded at its write (write_procs) or the first time it was read alive so: {pid: (start time,
        ns since boot of its write)}. Empty while none was (nothing written, or the number of a process
        without the mark, or of no process)."""
        attached = self.attached.setdefault(leaf, {})
        for pid, when in self.written(leaf):
            if pid in attached or not alive(pid):
                continue
            wait_exec(pid)  # a main read in the middle of its exec reads no command line yet
            if marked(pid, leaf):
                attached[pid] = (started(pid), when)
        return attached

    def member(self, pid):
        """The leaf pid is a member of, as /proc/<pid>/cgroup names a process's cgroup, or None."""
        if self.member_override:
            return self.member_override
        for procs in self.mount.rglob('cgroup.procs'):
            if pid in self.members(procs.parent):  # the launcher asks right after exec, while its child runs
                return procs.parent
        return None

    @staticmethod
    def reports(leaf):
        """The forks the stand-ins of this leaf reported, in the folder DESCENT names for it: (child, its
        start, parent, its start, ns since boot just before the fork)."""
        folder = DESCENT.get(str(leaf))
        found = []
        for entry in Path(folder).glob('born-*') if folder is not None else ():
            if entry.name.endswith('.part'):
                continue
            try:
                child, child_start, parent, parent_start, forked = entry.read_text().split()
                found.append((int(child), child_start, int(parent), parent_start, int(forked)))
            except (OSError, ValueError):
                continue
        return found

    def members(self, leaf):
        attached = self.attach(leaf)
        if not attached:
            return []  # no attach recorded: nothing inherited the leaf
        joined = self.joined.setdefault(leaf, {})
        for pid, (start, when) in attached.items():
            if joined.get(pid, (None,))[0] != start:
                joined[pid] = (start, when)
        reports = self.reports(leaf)
        grew = True
        while grew:  # descent: a child joins when its parent was a member at the moment of the fork
            grew = False
            for child, child_start, parent, parent_start, forked in reports:
                if joined.get(child, (None,))[0] == child_start:
                    continue
                since = joined.get(parent)
                if since is not None and since[0] == parent_start and since[1] <= forked:
                    joined[child] = (child_start, 0)  # a member from its birth
                    grew = True
        return [pid for pid, (start, _) in joined.items() if alive(pid) and started(pid) == start]
    def kill(self, leaf):
        if self.interrupts:
            self.interrupts -= 1
            raise KeyboardInterrupt('second interrupt during cleanup')
        if self.kill_broken:
            raise OSError('cgroup.kill refused')
        for pid in self.members(leaf):
            end_own(pid, leaf)

    def populated(self, leaf):
        if self.events_broken:
            return None
        if self.members(leaf):
            return True
        if self.watch is not None:
            self.empty_reads.append(alive(self.watch))
        return False


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class DetachedGrandchildLeafTests(unittest.TestCase):
    """The double fork with the middle process exited, on every Linux host (fake cgroupfs)."""
    def setUp(self):
        # Each cleanup is registered as soon as its object exists, and every one runs even when an
        # earlier one raises: a failing step leaves no folder, no open pidfd and no live stand-in.
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(os.path.realpath(self.temp.name))
        self.mount = base / 'cgroup'
        self.root_path = self.mount / 'user.slice' / 'delegated'
        self.root_path.mkdir(parents=True)
        for name in ('cgroup.procs', 'cgroup.kill', 'cgroup.controllers'):
            (self.root_path / name).touch()
        self.work = base / 'work'
        self.work.mkdir()
        self.fs = InheritedCgroup(self.mount)
        self.root = DelegatedRoot(self.root_path, self.fs)
        self.leaf = self.root.leaf('run-a')
        self.addCleanup(end_marked, self.leaf)

    def launch(self, **kw):
        run = self.root.launch('run-a', detached_tree_argv(self.work / 'gc', self.leaf),
                               cwd=self.work, **kw)
        self.addCleanup(close_run, run)
        gc = int(wait_file(self.work / 'gc'))
        self.fs.watch = gc
        return run, gc

    def leaves(self):
        return sorted(p.name for p in self.root_path.iterdir() if p.is_dir())

    def test_double_forked_setsid_grandchild_ends_with_the_leaf(self):
        run, gc = self.launch()
        with run:
            assert_detached(self, gc, run.pid)
            self.assertEqual(sorted(self.fs.members(self.leaf)), sorted([run.pid, gc]))
            self.assertTrue(self.fs.populated(self.leaf))
        self.assertEqual(run.outcome.state, 'leaf_empty')
        self.assertIs(run.outcome.populated, False)
        self.assertTrue(run.outcome.main_exit_seen)
        wait_exit(gc)
        self.assertFalse(alive(gc))
        self.assertTrue(self.fs.empty_reads)
        # A check of the fake itself: its populated() reads empty only once gc reads Z or gone.
        # The product's side is the outcome and alive(gc) above (and, over the control API,
        # LeafKillTree.empty_with_grandchild_alive, which a real leaf fills too).
        self.assertFalse(any(self.fs.empty_reads))
        self.assertEqual(self.leaves(), [])

    def test_spared_grandchild_keeps_the_leaf_running_until_a_later_kill(self):
        # The cut: the kill of the tree spares the grandchild; only the main's pidfd is signalled.
        run, gc = self.launch(kill_timeout=0.3)
        with patch.object(self.fs, 'kill', lambda leaf: None), \
             self.assertLogs('recursion_core.cgroup_leaf', level='ERROR'):
            with self.assertRaises(CleanupIncomplete) as caught:
                with run:
                    assert_detached(self, gc, run.pid)
        outcome = caught.exception.outcome
        self.assertEqual(outcome.state, 'running')
        self.assertIs(outcome.populated, True)
        self.assertTrue(outcome.main_exit_seen)
        self.assertTrue(alive(gc))
        self.assertEqual(self.fs.empty_reads, [])
        self.assertEqual(self.leaves(), ['run-a'])  # a populated leaf is never removed
        retried = run.close()  # the kill restored: the next close reaches the grandchild
        self.assertEqual(retried.state, 'leaf_empty')
        wait_exit(gc)
        self.assertFalse(alive(gc))
        self.assertTrue(self.fs.empty_reads)
        self.assertFalse(any(self.fs.empty_reads))
        self.assertEqual(self.leaves(), [])


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class DetachedGrandchildFixtureTests(unittest.TestCase):
    """The fixtures of the detached-grandchild cases: they fail with words, they leave nothing
    behind when a step fails, and the fake does not read a member gone while it exits."""

    WINDOW_READS = 10  # test value: how many liveness reads the made exit window lasts

    def inner(self):
        """A fresh DetachedGrandchildLeafTests case, set up; this test runs its ending itself."""
        case = DetachedGrandchildLeafTests('test_double_forked_setsid_grandchild_ends_with_the_leaf')
        case.setUp()
        self.addCleanup(end_marked, case.leaf)
        self.addCleanup(case.doCleanups)  # a no-op once finish() ran them
        return case

    @staticmethod
    def finish(case):
        """What unittest does after a test: tearDown, then every cleanup the case registered."""
        try:
            case.tearDown()
        finally:
            case.doCleanups()

    def test_end_own_fails_with_words_when_the_pidfd_cannot_be_opened(self):
        leaf = Path(f'/csl-test-end-own-{os.getpid()}')  # only the text of the mark
        stand_in = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(60)',
                                     f'{LEAF_MARK}{leaf}'])
        self.addCleanup(stand_in.wait, 5)
        self.addCleanup(stand_in.kill)
        refused = PermissionError(errno.EPERM, 'pidfd_open refused by the test')
        with patch.object(os, 'pidfd_open', side_effect=refused):
            with self.assertRaisesRegex(PermissionError, 'pidfd_open refused by the test'):
                end_own(stand_in.pid, leaf)
        self.assertTrue(alive(stand_in.pid))

    def test_leaf_whose_cgroup_procs_names_no_marked_process_has_no_members(self):
        # The fake's attach gate, with no product cut: a marked process joins the leaf only once the
        # leaf's cgroup.procs names a live process that carries the leaf's mark. Nothing written, the
        # number of no process, or of a live process without the mark: no members, and populated()
        # reads empty, as the kernel's leaf would hold nobody. The last step is the control.
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        mount = Path(os.path.realpath(temp.name)) / 'cgroup'
        leaf = mount / 'user.slice' / 'delegated' / 'run-a'
        leaf.parent.mkdir(parents=True)
        InheritedCgroup(mount).make_leaf(leaf)
        stand_in = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(60)',
                                     f'{LEAF_MARK}{leaf}'])
        self.addCleanup(stand_in.wait, 5)
        self.addCleanup(stand_in.kill)
        wait_exec(stand_in.pid)  # Popen can return a moment before exec has set up the arguments
        self.assertTrue(marked(stand_in.pid, leaf))
        no_process = int(Path('/proc/sys/kernel/pid_max').read_text()) + 1  # above every pid
        for written, what in (('', 'nothing written'), (str(no_process), 'the number of no process'),
                              (str(os.getpid()), 'a live process without the mark')):
            with self.subTest(what):
                (leaf / 'cgroup.procs').write_text(written)
                fs = InheritedCgroup(mount)
                self.assertEqual(fs.members(leaf), [])
                self.assertIs(fs.populated(leaf), False)
        (leaf / 'cgroup.procs').write_text(str(stand_in.pid))
        fs = InheritedCgroup(mount)
        self.assertEqual(fs.members(leaf), [stand_in.pid])
        self.assertIs(fs.populated(leaf), True)

    def test_marked_process_started_before_the_attach_is_not_a_member(self):
        # A process carrying the leaf's mark runs; then the main starts and its number is written into
        # the leaf's cgroup.procs, as the trampoline writes it. The kernel moves only the process
        # written, so the one started before stays outside: the leaf's one member is the main.
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        mount = Path(os.path.realpath(temp.name)) / 'cgroup'
        leaf = mount / 'user.slice' / 'delegated' / 'run-a'
        leaf.parent.mkdir(parents=True)
        InheritedCgroup(mount).make_leaf(leaf)
        stand_ins = []
        for _ in range(2):
            time.sleep(ORDER_GAP_S * len(stand_ins))  # the main starts well after the first
            stand_in = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(60)',
                                         f'{LEAF_MARK}{leaf}'])
            self.addCleanup(stand_in.wait, 5)
            self.addCleanup(stand_in.kill)
            wait_exec(stand_in.pid)
            stand_ins.append(stand_in)
        before, main = stand_ins
        (leaf / 'cgroup.procs').write_text(str(main.pid))
        fs = InheritedCgroup(mount)
        self.assertEqual(fs.members(leaf), [main.pid])
        self.assertIs(fs.populated(leaf), True)
        self.assertIsNone(fs.member(before.pid))

    def test_launch_that_fails_waiting_leaves_no_open_pidfd_and_no_live_main(self):
        case = self.inner()
        launched = []
        launch = case.root.launch

        def keep(*args, **kw):
            launched.append(launch(*args, **kw))
            return launched[-1]

        never = AssertionError('gc never written (the test makes wait_file raise)')
        with patch.object(case.root, 'launch', keep), \
                patch.object(sys.modules[__name__], 'wait_file', side_effect=never):
            with self.assertRaises(AssertionError):
                case.launch()
        wait_file(case.work / 'gc')  # every stand-in exists before the case ends
        run = launched[0]
        self.addCleanup(reap, run)
        self.finish(case)
        self.assertIsNotNone(run.outcome)  # the run was closed
        self.assertIsNone(run.pidfd)
        self.assertFalse(alive(run.pid))

    def test_member_whose_mark_reads_empty_before_it_reads_z_is_still_a_member(self):
        # The seam: the module's /proc readers marked, alive and stat_fields. Once the fake's kill
        # has reached gc, gc's mark reads empty while gc still reads running for WINDOW_READS reads
        # of alive (the window a killed process shows in /proc before it turns into a zombie).
        case = self.inner()
        module = sys.modules[__name__]
        window = {'gc': None, 'fields': None, 'reads': 0}
        real_marked, real_alive, real_stat, real_kill = marked, alive, stat_fields, case.fs.kill

        def open_now(pid):
            return pid == window['gc'] and window['reads'] < self.WINDOW_READS

        def kill(leaf):
            fields = real_stat(case.fs.watch) if window['gc'] is None else None
            real_kill(leaf)
            if fields is not None:
                window['gc'], window['fields'] = case.fs.watch, ['R'] + fields[1:]

        def windowed_marked(pid, leaf):
            return False if pid == window['gc'] else real_marked(pid, leaf)

        def windowed_alive(pid):
            if open_now(pid):
                window['reads'] += 1
                return True
            return real_alive(pid)

        def windowed_stat(pid):
            return list(window['fields']) if open_now(pid) else real_stat(pid)

        try:
            with patch.object(case.fs, 'kill', kill), \
                    patch.object(module, 'marked', windowed_marked), \
                    patch.object(module, 'alive', windowed_alive), \
                    patch.object(module, 'stat_fields', windowed_stat):
                case.test_double_forked_setsid_grandchild_ends_with_the_leaf()
        finally:
            self.finish(case)
        self.assertIsNotNone(window['gc'])  # the window was made


# THE TABLE: the stand-in (InheritedCgroup) held to the kernel. Each row is a scenario in data: which
# processes run, which carry the leaf's mark, who forks whom and when, what is written into the leaf's
# cgroup.procs and when (several numbers in one write, or several writes), and the answers the KERNEL
# gives: whether each write is taken or refused (and with which errno), and at each look the leaf's
# members, whether it reads populated, and that every member and no other live process of the row
# reads the leaf as its cgroup. Every row carries ONE mark, in data:
#   EQUAL              the stand-in answers as the kernel does: the row runs against the stand-in on every
#                      Linux host, and against a leaf of the test's own under the delegated cgroup v2 root
#                      RECURSION_CGROUP_ROOT names, where it names one that holds this process (where none
#                      is named, that half is skipped with words)
#   DIFFERS BY DESIGN  the stand-in answers otherwise on purpose: the row carries why, and its proof, that
#                      every product cut reaching it (PRODUCT_CUTS names the rows each cut reaches) is red on
#                      the stand-in and on the kernel
#   KERNEL ONLY        the stand-in is not asked: the row says why it cannot know what the kernel knows
#                      there. The row runs on a delegated leaf only; where the host delegates none it is
#                      skipped with words that name the row
# StandInKernelTableTests prints the count of rows by mark.
#
# Steps (the names are the row's own processes):
#   ('start', 'M')                  a process carrying the leaf's mark; ('start', 'S', 'no mark') one without;
#                                   ('start', 'M', 'own session') one in a session and process group of its own
#   ('fork', 'M', 'C')              M forks C, which keeps M's command line, the mark with it
#   ('fork', 'M', 'G', 'detached')  M forks a middle process that forks G and exits; G calls setsid()
#   ('thread', 'M', 'T')            M starts a thread T
#   ('move', 'C')                   C writes its own number into the cgroup.procs of a sibling of the leaf
#   ('pause',)                      ORDER_GAP_S, so that what follows is later in time
#   ('write', 'M', 'taken')         one write into cgroup.procs and the kernel's answer: 'taken', or the
#                                   errno that refuses it. 'M S' writes both numbers in ONE write;
#                                   'no process' writes a number above pid_max
#   ('file', 'M', 'taken')          one write of M's number straight into the file, as another writer (the
#                                   trampoline) makes it: the stand-in reads it at the file's modification time
#   ('end', 'M')                    M is killed and reaped
#   ('killpg', 'M')                 SIGKILL to M's process group (M started with 'own session'), M reaped
#   ('kill',)                       the leaf's cgroup.kill, then the wait, bounded by EXIT_WAIT_S, for the
#                                   leaf to read unpopulated
#   ('look', ['M'], True)           the kernel's members and populated; on a row marked DIFFERS BY DESIGN
#                                   'stand-in' and the stand-in's own answer follow
#   ('alive', 'C')                  each process named still runs
#   ('gone', 'G', 'M')              each process named reads Z or gone (after wait_exit)
EQUAL, DIFFERS, KERNEL_ONLY = 'EQUAL', 'DIFFERS BY DESIGN', 'KERNEL ONLY'
MARKS = (EQUAL, DIFFERS, KERNEL_ONLY)
KERNEL_STEPS = ('move', 'killpg')  # steps only a kernel leaf takes; and ('start', name, 'own session')
TABLE_NO_MARK_WHY = (
    "The stand-in never counts a process without the leaf's mark, even one written in: its kill must reach "
    "only stand-ins of the test, never the test runner or any other process, and the kernel's answer here "
    "(the process is a member) would make it signal one.")
TABLE_NO_MARK_PROOF = (
    "A product cut reaches this row only through the trampoline's write naming a process other than the one "
    "that execs; every such cut is in PRODUCT_CUTS with this row named, and the invariant test runs each in a "
    "probe of its own against the stand-in and, where a root is delegated, the kernel: the trampoline writing "
    "its parent's number (the launcher's check cut), or its own number and then its parent's in a second write "
    "(the check kept), is red on the stand-in (no attach) and red on the kernel (the probe itself joins the "
    "leaf and the leaf's kill ends it).")
TABLE_COARSE_FILE_CLOCK = (
    "A write another writer made into the file is read by the stand-in at the file's modification time, a "
    "clock coarser than one fork: a fork just before the write can read as after it, and only the kernel knows "
    "on which side of the write the fork fell.")
TABLE_MOVE_OUT = (
    "A process that writes its own number into another cgroup's cgroup.procs leaves the leaf; the stand-in "
    "models no cgroup but the leaf and no such write, so it is not asked. The kernel's answer is what Stop's "
    "pin does not hold: the process is no member, the leaf's kill does not reach it, and it outlives Stop.")
TABLE_PROCESS_GROUP = (
    "A kill of a process group is a signal the kernel delivers by group, and the leaf's kill one it delivers "
    "by cgroup; the stand-in's kill is a loop over its own members and would answer this row by construction, "
    "so it is not asked. The kernel's answer: the grandchild in a session of its own outlives the kill of the "
    "main's group and stays a member, and only the leaf's kill ends it.")
STAND_IN_TABLE = [
    {'name': 'the main and a process without the mark in one write', 'mark': EQUAL,
     'steps': [('start', 'M'), ('start', 'S', 'no mark'), ('write', 'M S', 'EINVAL'), ('look', [], False)]},
    {'name': 'the main, then a process without the mark, in two writes', 'mark': DIFFERS,
     'steps': [('start', 'M'), ('start', 'S', 'no mark'), ('write', 'M', 'taken'), ('write', 'S', 'taken'),
               ('look', ['M', 'S'], True, 'stand-in', ['M'], True)],
     'differs': (TABLE_NO_MARK_WHY, TABLE_NO_MARK_PROOF)},
    {'name': 'empty, then the main written late', 'mark': EQUAL,
     'steps': [('start', 'M'), ('look', [], False), ('pause',), ('write', 'M', 'taken'), ('look', ['M'], True)]},
    {'name': 'a marked process started before the main is written in', 'mark': EQUAL,
     'steps': [('start', 'A'), ('pause',), ('start', 'M'), ('write', 'M', 'taken'), ('look', ['M'], True)]},
    {'name': 'the number of no process', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'no process', 'ESRCH'), ('look', [], False)]},
    {'name': 'the main written in after it forked its tree', 'mark': EQUAL,
     'steps': [('start', 'M'), ('fork', 'M', 'G', 'detached'), ('pause',), ('write', 'M', 'taken'),
               ('look', ['M'], True)]},
    {'name': 'a live process without the mark written in', 'mark': DIFFERS,
     'steps': [('start', 'S', 'no mark'), ('write', 'S', 'taken'), ('look', ['S'], True, 'stand-in', [], False)],
     'differs': (TABLE_NO_MARK_WHY, TABLE_NO_MARK_PROOF)},
    {'name': 'a child forked after the attach', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('fork', 'M', 'C'), ('look', ['C', 'M'], True)]},
    {'name': 'a detached grandchild forked after the attach, its middle process gone', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('fork', 'M', 'G', 'detached'), ('look', ['G', 'M'], True)]},
    {'name': 'the main ends after the attach', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('end', 'M'), ('look', [], False)]},
    {'name': 'the main written twice', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('write', 'M', 'taken'), ('look', ['M'], True)]},
    {'name': 'a marked process started before, written in by a second write', 'mark': EQUAL,
     'steps': [('start', 'A'), ('pause',), ('start', 'M'), ('write', 'M', 'taken'), ('write', 'A', 'taken'),
               ('look', ['A', 'M'], True)]},
    {'name': 'the kill reaches a detached grandchild', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('fork', 'M', 'G', 'detached'), ('kill',),
               ('look', [], False), ('gone', 'G', 'M')]},
    {'name': 'a child forked between two writes, the second of a marked process started before', 'mark': EQUAL,
     'steps': [('start', 'A'), ('pause',), ('start', 'M'), ('write', 'M', 'taken'), ('pause',), ('fork', 'M', 'C'),
               ('pause',), ('write', 'A', 'taken'), ('look', ['A', 'C', 'M'], True)]},
    {'name': 'a plain child forked before the attach, the main written in later', 'mark': EQUAL,
     'steps': [('start', 'M'), ('fork', 'M', 'C'), ('pause',), ('write', 'M', 'taken'), ('look', ['M'], True)]},
    {'name': 'the child written in, not the main, and then the child forks', 'mark': EQUAL,
     'steps': [('start', 'M'), ('fork', 'M', 'C'), ('pause',), ('write', 'C', 'taken'), ('fork', 'C', 'D'),
               ('look', ['C', 'D'], True)]},
    {'name': 'one write of the same number twice', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'M M', 'EINVAL'), ('look', [], False)]},
    {'name': 'the number of a process that has ended and been reaped', 'mark': EQUAL,
     'steps': [('start', 'M'), ('end', 'M'), ('write', 'M', 'ESRCH'), ('look', [], False)]},
    {'name': 'the main ends after the attach, its child forked after the attach stays', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('fork', 'M', 'C'), ('end', 'M'), ('look', ['C'], True)]},
    {'name': 'a marked process started after the attach by a process outside the leaf', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('pause',), ('start', 'X'), ('look', ['M'], True)]},
    {'name': 'a thread of a member', 'mark': EQUAL,
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('thread', 'M', 'T'), ('look', ['M'], True)]},
    {'name': 'the main written into the file after it forked a child', 'mark': EQUAL,
     'steps': [('start', 'M'), ('fork', 'M', 'C'), ('pause',), ('file', 'M', 'taken'), ('look', ['M'], True)]},
    {'name': 'the main written into the file in the moment after it forked a child', 'mark': KERNEL_ONLY,
     'steps': [('start', 'M'), ('fork', 'M', 'C'), ('file', 'M', 'taken'), ('look', ['M'], True)],
     'kernel only': TABLE_COARSE_FILE_CLOCK},
    {'name': 'a member that moves itself out of the leaf', 'mark': KERNEL_ONLY,
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('fork', 'M', 'C'), ('move', 'C'), ('look', ['M'], True),
               ('kill',), ('look', [], False), ('gone', 'M'), ('alive', 'C')],
     'kernel only': TABLE_MOVE_OUT},
    {'name': "a grandchild in a session of its own outlives a kill of the main's process group", 'mark': KERNEL_ONLY,
     'steps': [('start', 'M', 'own session'), ('write', 'M', 'taken'), ('fork', 'M', 'G', 'detached'),
               ('fork', 'M', 'C'), ('killpg', 'M'), ('gone', 'M', 'C'), ('look', ['G'], True), ('alive', 'G'),
               ('kill',), ('look', [], False), ('gone', 'G')],
     'kernel only': TABLE_PROCESS_GROUP},
]
TABLE_LIFE_S = '30'  # test value: every process of a row ends by itself after it, so nothing outlives a failed row long
TABLE_TASKS_MAX = 16  # test value: pids.max of the kernel's leaf of a row, where the pids controller is given
TABLE_STAND_IN = '''import os, sys, threading, time
ctl, life = sys.argv[1], float(sys.argv[2])
deadline = time.monotonic() + life


def tell(name, what=None):
    with open(os.path.join(ctl, name + '.part'), 'w') as out:
        out.write(str(os.getpid() if what is None else what))
    os.rename(os.path.join(ctl, name + '.part'), os.path.join(ctl, name))


def start(pid):
    with open('/proc/%d/stat' % pid) as f:
        return f.read().rsplit(')', 1)[1].split()[19]


def fork():
    # Each fork is reported into ctl (the child and its start, the parent and its start, the moment just
    # before the fork), and the child goes on only once its report is there.
    forked = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    pid = os.fork()
    if pid == 0:
        while not os.path.exists(os.path.join(ctl, 'born-%d' % os.getpid())) and time.monotonic() < deadline:
            time.sleep(0.001)
    else:
        tell('born-%d' % pid, '%d %s %d %s %d' % (pid, start(pid), os.getpid(), start(os.getpid()), forked))
    return pid


def linger(name):
    tell(name, threading.get_native_id())
    time.sleep(max(0.0, deadline - time.monotonic()))


def serve():
    while time.monotonic() < deadline:
        ask = os.path.join(ctl, 'fork-%d' % os.getpid())
        try:
            with open(ask) as f:
                child, how, *where = f.read().split()
            os.unlink(ask)
        except (OSError, ValueError):
            time.sleep(0.005)
            continue
        if how == 'child':
            if fork() == 0:
                tell(child)
                serve()
        elif how == 'thread':
            threading.Thread(target=linger, args=(child,), daemon=True).start()
        elif how == 'move':
            with open(where[0], 'w') as out:
                out.write(str(os.getpid()))
            tell(child)
        else:
            middle = fork()
            if middle == 0:
                me = os.getpid()
                if fork() == 0:
                    os.setsid()
                    while os.getppid() == me and time.monotonic() < deadline:
                        time.sleep(0.005)
                    tell(child)
                    serve()
                os._exit(0)
            os.waitpid(middle, 0)
    os._exit(0)


serve()
'''


class TableSide:
    """One half of a row: its leaf, its processes, its writes, its looks and its kill. Every process
    it starts and every leaf it makes is ended and removed by the row's own ExitStack."""
    half = None

    def __init__(self, stack):
        self.stack = stack
        self.ctl = Path(os.path.realpath(stack.enter_context(tempfile.TemporaryDirectory())))
        self.pids, self.popen, self.threads = {}, {}, {}

    def start(self, name, how=None):
        DESCENT[str(self.leaf)] = self.ctl  # where the row's stand-ins report their forks
        argv = [sys.executable, '-I', '-S', '-c', TABLE_STAND_IN, str(self.ctl), TABLE_LIFE_S]
        if how != 'no mark':
            argv.append(f'{LEAF_MARK}{self.leaf}')
        proc = subprocess.Popen(argv, cwd=self.ctl, start_new_session=how == 'own session')
        self.stack.callback(proc.wait, 5)
        self.stack.callback(proc.kill)
        wait_exec(proc.pid)
        self.pids[name], self.popen[name] = proc.pid, proc

    def ask(self, name, child, how, where=''):
        (self.ctl / 'ask.part').write_text(f'{child} {how} {where}')
        os.rename(self.ctl / 'ask.part', self.ctl / f'fork-{self.pids[name]}')
        return int(wait_file(self.ctl / child))

    def fork(self, parent, name, how='child'):
        self.pids[name] = self.ask(parent, name, how)

    def thread(self, name, thread):
        self.threads[thread] = self.ask(name, thread, 'thread')

    def numbers(self, text):
        if text == 'no process':
            return str(int(Path('/proc/sys/kernel/pid_max').read_text()) + 1)
        return '\n'.join(str(self.pids[name]) for name in text.split())

    def end(self, name):
        self.popen[name].kill()
        self.popen[name].wait(5)

    def killpg(self, name):
        group = os.getpgid(self.pids[name])
        if group == os.getpgrp():
            raise AssertionError(f"{name} is in the test's own process group: start it with 'own session'")
        os.killpg(group, signal.SIGKILL)
        self.popen[name].wait(5)

    def settle(self):
        deadline = time.monotonic() + EXIT_WAIT_S
        while self.populated() and time.monotonic() < deadline:
            time.sleep(0.005)

    def look(self):
        names = {pid: name for name, pid in self.pids.items()}
        members = sorted(names.get(pid, f'pid {pid}, of no process of the row') for pid in self.members())
        inside = sorted(name for name, pid in self.pids.items() if alive(pid) and self.member(pid) == self.leaf)
        return members, self.populated(), inside


class StandInSide(TableSide):
    half = 'stand-in'

    def __init__(self, stack):
        super().__init__(stack)
        mount = self.ctl / 'cgroup'
        self.leaf = mount / 'user.slice' / 'delegated' / 'run-table'
        self.leaf.parent.mkdir(parents=True)
        self.fs = InheritedCgroup(mount)
        self.fs.make_leaf(self.leaf)
        stack.callback(end_marked, self.leaf)

    def write(self, text):
        try:
            self.fs.write_procs(self.leaf, text)
        except OSError as exc:
            return errno.errorcode[exc.errno]
        return 'taken'

    def file_write(self, text):
        (self.leaf / 'cgroup.procs').write_text(text)
        return 'taken'

    def move(self, name):
        raise AssertionError('the stand-in is not asked to move a process: the row is KERNEL ONLY')

    def members(self):
        return self.fs.members(self.leaf)

    def populated(self):
        return self.fs.populated(self.leaf)

    def member(self, pid):
        return self.fs.member(pid)

    def kill(self):
        self.fs.kill(self.leaf)


class KernelSide(TableSide):
    half = 'kernel'

    def __init__(self, stack):
        super().__init__(stack)
        root = DelegatedRoot(os.environ['RECURSION_CGROUP_ROOT'])
        self.fs = root.fs
        self.leaf = root.leaf(f'run-table{os.getpid()}x{time.monotonic_ns()}')
        self.out = None
        stack.callback(end_marked, self.leaf)
        self.fs.make_leaf(self.leaf)
        stack.callback(self.remove)
        if (self.leaf / 'pids.max').exists():
            (self.leaf / 'pids.max').write_text(str(TABLE_TASKS_MAX))

    def remove(self):
        self.kill()
        self.settle()
        os.rmdir(self.leaf)

    def write(self, text):
        fd = os.open(self.leaf / 'cgroup.procs', os.O_WRONLY | os.O_CLOEXEC)
        try:
            os.write(fd, text.encode())
        except OSError as exc:
            return errno.errorcode[exc.errno]
        finally:
            os.close(fd)
        return 'taken'

    file_write = write

    def move(self, name):
        if self.out is None:
            self.out = self.leaf.parent / f'{self.leaf.name}out'
            os.mkdir(self.out)
            self.stack.callback(self.remove_out)
        self.ask(name, f'moved-{name}', 'move', self.out / 'cgroup.procs')

    def remove_out(self):
        end_marked(self.leaf)  # a process that moved out keeps the leaf's mark
        deadline = time.monotonic() + EXIT_WAIT_S
        while self.fs.populated(self.out) and time.monotonic() < deadline:
            time.sleep(0.005)
        os.rmdir(self.out)

    def members(self):
        return [int(word) for word in (self.leaf / 'cgroup.procs').read_text().split()]

    def populated(self):
        return self.fs.populated(self.leaf)

    def member(self, pid):
        return self.fs.member(pid)

    def kill(self):
        self.fs.kill(self.leaf)


# THE PRODUCT CUTS, in data beside the table: each a change of the product's cgroup_leaf/__init__.py, the
# rows of the table it reaches, and the KERNEL's verdict on the Stop pin's scenario under it (a run whose
# main forks a detached grandchild, launched, looked at and stopped). The invariant test runs each cut in a
# probe of its own (TABLE_PROBE: a child process that applies the cut to a copy of the product's text in
# memory and runs probe_verdict), against the stand-in on every Linux host and against a kernel leaf where
# a root is delegated: for every cut whose rows are not all KERNEL ONLY, the stand-in's verdict equals the
# kernel's. The first cut changes nothing: the control, green on both.
TRAMPOLINE_WRITE = "    os.write(procs, str(os.getpid()).encode())\n"
LAUNCHER_CHECK = ("        if where != self.leaf:\n            raise LaunchError",
                  "        if False:  # CUT: the launcher's check\n            raise LaunchError")
FORKED_WRITER = ("    _w = os.fork()  # CUT: a forked writer writes its own number{}; the main execs outside\n"
                 "    if _w == 0:\n"
                 "        os.close(err)\n"
                 "        os.write(procs, str(os.getpid()).encode())\n"
                 "{}"
                 "        os._exit(0)\n"
                 "{}")
WRITER_EXITS = FORKED_WRITER.format(' and exits', '', '    os.waitpid(_w, 0)\n')
WRITER_STAYS = FORKED_WRITER.format(' and stays', "        os.close(procs)\n        __import__('time').sleep(20)\n",
                                    "    __import__('time').sleep(0.2)\n")
KERNEL_RED = {'members': 'red', 'stop': 'red'}
PRODUCT_CUTS = [
    {'name': 'the control: no cut', 'edits': [], 'rows': [], 'kernel': {'members': 'green', 'stop': 'green'}},
    {'name': 'P1 the leaf kill dropped', 'rows': ['the kill reaches a detached grandchild'],
     'kernel': {'members': 'green', 'stop': 'red'},
     'edits': [("                self.fs.kill(self.leaf)\n", "                pass  # CUT P1\n")]},
    {'name': "P4 no write, the launcher's check kept", 'rows': ['empty, then the main written late'], 'kernel': KERNEL_RED,
     'edits': [(TRAMPOLINE_WRITE, "    pass  # CUT P4\n")]},
    {'name': "P4b no write, the launcher's check cut", 'rows': ['empty, then the main written late'], 'kernel': KERNEL_RED,
     'edits': [(TRAMPOLINE_WRITE, "    pass  # CUT P4b\n"), LAUNCHER_CHECK]},
    {'name': "P4c the number of no process, the launcher's check cut", 'rows': ['the number of no process'],
     'kernel': KERNEL_RED, 'edits': [(TRAMPOLINE_WRITE, "    os.write(procs, b'4194999')  # CUT P4c\n"), LAUNCHER_CHECK]},
    {'name': "P4d a late attach by the launcher, its check kept", 'rows': ['the main written in after it forked its tree'],
     'kernel': KERNEL_RED,
     'edits': [(TRAMPOLINE_WRITE, "    pass  # CUT P4d\n"),
               ("        where = self.fs.member(self.proc.pid)\n",
                "        __import__('time').sleep(0.5)  # CUT P4d: a late attach from the launcher\n"
                "        with open(os.path.join(str(self.leaf), 'cgroup.procs'), 'w') as _f:\n"
                "            _f.write(str(self.proc.pid))\n"
                "        where = self.fs.member(self.proc.pid)\n")]},
    {'name': "P4e its own number and a second in one write, the launcher's check cut",
     'rows': ['the main and a process without the mark in one write'], 'kernel': KERNEL_RED,
     'edits': [(TRAMPOLINE_WRITE, "    os.write(procs, (str(os.getpid()) + chr(10) + '1').encode())  # CUT P4e\n"),
               LAUNCHER_CHECK]},
    {'name': "P4f its parent's number, the launcher's check cut", 'rows': ['a live process without the mark written in'],
     'kernel': KERNEL_RED, 'edits': [(TRAMPOLINE_WRITE, "    os.write(procs, str(os.getppid()).encode())  # CUT P4f\n"),
                                LAUNCHER_CHECK]},
    {'name': "P4g its own number, then its parent's in a second write, the launcher's check kept",
     'rows': ['the main, then a process without the mark, in two writes'], 'kernel': KERNEL_RED,
     'edits': [(TRAMPOLINE_WRITE, TRAMPOLINE_WRITE + "    os.write(procs, str(os.getppid()).encode())  # CUT P4g\n")]},
    {'name': "D2a a forked writer writes its own number and exits, the launcher's check cut",
     'rows': ['the main ends after the attach'], 'kernel': KERNEL_RED, 'edits': [(TRAMPOLINE_WRITE, WRITER_EXITS), LAUNCHER_CHECK]},
    {'name': "D2b a forked writer writes its own number and stays, the launcher's check cut",
     'rows': ['a marked process started after the attach by a process outside the leaf'], 'kernel': KERNEL_RED,
     'edits': [(TRAMPOLINE_WRITE, WRITER_STAYS), LAUNCHER_CHECK]},
    {'name': "D2bk a forked writer writes its own number and stays, the launcher's check kept",
     'rows': ['a marked process started after the attach by a process outside the leaf'], 'kernel': KERNEL_RED,
     'edits': [(TRAMPOLINE_WRITE, WRITER_STAYS)]},
]
PROBE_ENV = 'CSL_TABLE_PROBE'  # set in a probe: the invariant test starts no probe from inside one
PROBE_MAX = 20  # the hard count of probes one run of the invariant test may start
PROBE_TIMEOUT_S = 90  # test value: a probe that runs longer is ended and the cut fails with words
PROBE_KILL_S = 1.0  # test value: the kill_timeout of a probe's run
TABLE_PROBE = '''import json, os, sys, types
core, spec = sys.argv[1], json.loads(sys.argv[2])
sys.path.insert(0, core)
import recursion_core
path = os.path.join(core, 'recursion_core', 'cgroup_leaf', '__init__.py')
with open(path) as f:
    source = f.read()
for old, new in spec['edits']:
    source = source.replace(old, new)
module = types.ModuleType('recursion_core.cgroup_leaf')
module.__file__, module.__path__, module.__package__ = path, [os.path.dirname(path)], module.__name__
sys.modules[module.__name__] = module
recursion_core.cgroup_leaf = module
exec(compile(source, path, 'exec'), module.__dict__)
from recursion_core.cgroup_leaf.tests import test_cgroup_leaf as table
for side in spec['sides']:
    table.probe_verdict(side, spec)
'''


def probe_verdict(side, spec):
    """Inside a probe, under the cut it applied: the Stop pin's scenario on the stand-in or on a kernel
    leaf, with the two checks of the pin's cases, each printed at once as 'green' or 'red: ' and what went
    wrong: 'members' (the leaf holds the main and the grandchild, no other), then 'stop' (Stop ends the
    grandchild and books leaf_empty)."""
    def say(what, answer):
        print(side, what, answer[:400].replace(chr(10), ' '), flush=True)

    work = Path(spec['work']) / side
    work.mkdir()
    if side == 'stand-in':
        mount = work / 'cgroup'
        root_path = mount / 'user.slice' / 'delegated'
        root_path.mkdir(parents=True)
        for name in ('cgroup.procs', 'cgroup.kill', 'cgroup.controllers'):
            (root_path / name).touch()
        fs = InheritedCgroup(mount)
        root = DelegatedRoot(root_path, fs)
        members = fs.members
    else:
        root = DelegatedRoot(spec['root'])

        def members(leaf):
            return [int(word) for word in (leaf / 'cgroup.procs').read_text().split()]
    leaf = root.leaf(spec['leaf'])
    said = []
    try:
        try:
            run = root.launch(spec['leaf'], detached_tree_argv(work / 'gc', leaf), cwd=work,
                              kill_timeout=PROBE_KILL_S)
        except Exception as exc:
            said += ['members', 'stop']
            say('members', f'red: the launch refused: {exc!r}')
            say('stop', f'red: the launch refused: {exc!r}')
            return
        gc = int(wait_file(work / 'gc'))
        try:
            with run:
                inside = sorted(members(leaf))
                said.append('members')
                say('members', 'green' if inside == sorted([run.pid, gc]) else
                    f'red: the leaf held {inside}, not the main {run.pid} and the grandchild {gc}')
        except Exception as exc:
            said.append('stop')
            say('stop', f'red: Stop: {exc!r}')
            return
        wait_exit(gc)
        said.append('stop')
        if alive(gc):
            say('stop', 'red: the grandchild outlived Stop')
        else:
            say('stop', 'green' if run.outcome.state == 'leaf_empty' else f'red: Stop booked {run.outcome.state}')
    except Exception as exc:
        for what in ('members', 'stop'):
            if what not in said:
                say(what, f'red: {exc!r}')
    finally:
        end_marked(leaf)


def clear_leaf(leaf):
    """End what a probe left in a kernel leaf of its own, then remove the leaf (bounded by EXIT_WAIT_S)."""
    end_marked(leaf)
    if not leaf.is_dir():
        return
    fs = Cgroup2()
    fs.kill(leaf)
    deadline = time.monotonic() + EXIT_WAIT_S
    while fs.populated(leaf) and time.monotonic() < deadline:
        time.sleep(0.005)
    os.rmdir(leaf)


def interpreter_options():
    """The -X options and -B of this interpreter, for a probe run as this test runs."""
    options = [f'-X{key}' if value is True else f'-X{key}={value}' for key, value in sys._xoptions.items()]
    return options + (['-B'] if sys.flags.dont_write_bytecode else [])


PROBE_CHECKS = ('members', 'stop')


def verdict(answer):
    """'green' or 'red' of a probe's answer; anything else (no answer) is itself."""
    if answer == 'green':
        return 'green'
    return 'red' if answer.startswith('red') else answer


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class StandInKernelTableTests(unittest.TestCase):
    """STAND_IN_TABLE run: every row not marked KERNEL ONLY against the stand-in, and every row against a
    leaf of the test's own under the delegated root RECURSION_CGROUP_ROOT names; where it names none, the
    kernel half is skipped with words and the stand-in half still runs against the answers the row writes
    for the kernel. Then PRODUCT_CUTS run: the stand-in's verdict on each equals the kernel's."""

    NO_ROOT = ('no delegated cgroup root: RECURSION_CGROUP_ROOT is unset, so this row is not run on the '
               "kernel; its stand-in half ran against the kernel's answers the row writes")

    def test_every_row_answers_as_the_kernel(self):
        counts = ', '.join(f"{sum(row.get('mark') == mark for row in STAND_IN_TABLE)} {mark}" for mark in MARKS)
        print(f'\nSTAND_IN_TABLE: {len(STAND_IN_TABLE)} rows: {counts}', file=sys.stderr)
        root = os.environ.get('RECURSION_CGROUP_ROOT')
        for row in STAND_IN_TABLE:
            with self.subTest(row=row['name'], half='the row'):
                self.check_row(row)
            if row.get('mark') != KERNEL_ONLY:
                with self.subTest(row=row['name'], half='stand-in'):
                    self.run_row(row, StandInSide)
            with self.subTest(row=row['name'], half='kernel'):
                if not root:
                    self.skipTest(self.no_root(row))
                self.run_row(row, KernelSide)

    def no_root(self, row):
        if row.get('mark') == KERNEL_ONLY:
            return (f"row {row['name']!r} is KERNEL ONLY and RECURSION_CGROUP_ROOT names no delegated cgroup "
                    'root here: the row is not run, and the stand-in is not asked')
        return self.NO_ROOT

    def test_a_row_without_exactly_one_mark_fails(self):
        row = {key: value for key, value in STAND_IN_TABLE[0].items() if key != 'mark'}
        for mark in (None, (EQUAL, KERNEL_ONLY), 'SAME'):
            with self.subTest(mark=mark):
                broken = dict(row) if mark is None else dict(row, mark=mark)
                with self.assertRaises(self.failureException):
                    self.check_row(broken)

    def check_row(self, row):
        """A row carries one mark: EQUAL; DIFFERS BY DESIGN with why, proof and a cut that reaches it;
        or KERNEL ONLY with the words that say why the stand-in is not asked."""
        mark = row.get('mark')
        self.assertIn(mark, MARKS, f'a row carries exactly one of the marks {MARKS}')
        differs = [step for step in row['steps'] if step[0] == 'look' and len(step) > 3]
        if mark == DIFFERS:
            why, proof = row.get('differs') or ('', '')
            self.assertTrue(why and proof, "a stand-in answer other than the kernel's needs its why and its proof")
            self.assertTrue(differs, 'DIFFERS BY DESIGN with no stand-in answer of its own')
            for step in differs:
                self.assertEqual(step[3], 'stand-in')
                self.assertNotEqual(step[1:3], step[4:6], "a stand-in answer equal to the kernel's is no difference")
            self.assertTrue([cut for cut in PRODUCT_CUTS if row['name'] in cut['rows']],
                            'DIFFERS BY DESIGN with no product cut named in PRODUCT_CUTS: its proof holds no run')
        else:
            self.assertNotIn('differs', row, 'why and proof on a row not marked DIFFERS BY DESIGN')
            self.assertFalse(differs, 'a stand-in answer of its own on a row not marked DIFFERS BY DESIGN')
        kernel_steps = [step for step in row['steps']
                        if step[0] in KERNEL_STEPS or step[0] == 'start' and step[2:] == ('own session',)]
        if mark == KERNEL_ONLY:
            self.assertTrue(row.get('kernel only'), 'KERNEL ONLY needs the words that say why the stand-in is not asked')
        else:
            self.assertNotIn('kernel only', row)
            self.assertFalse(kernel_steps, 'a step only a kernel leaf takes, on a row the stand-in is asked')

    def run_row(self, row, side_type):
        with contextlib.ExitStack() as stack:
            side = side_type(stack)
            for step in row['steps']:
                self.run_step(side, step)

    def run_step(self, side, step):
        kind, args = step[0], step[1:]
        if kind == 'start':
            side.start(args[0], args[1] if len(args) > 1 else None)
        elif kind == 'fork':
            side.fork(*args)
        elif kind == 'thread':
            side.thread(*args)
        elif kind == 'move':
            side.move(args[0])
        elif kind == 'pause':
            time.sleep(ORDER_GAP_S)
        elif kind == 'write':
            self.assertEqual(side.write(side.numbers(args[0])), args[1], f'the write of {args[0]!r}')
        elif kind == 'file':
            self.assertEqual(side.file_write(side.numbers(args[0])), args[1], f'the write of {args[0]!r} into the file')
        elif kind == 'end':
            side.end(args[0])
        elif kind == 'killpg':
            side.killpg(args[0])
        elif kind == 'kill':
            side.kill()
            side.settle()
        elif kind == 'look':
            members, populated = (args[3], args[4]) if side.half == 'stand-in' and len(args) > 2 else args[:2]
            self.assertEqual(side.look(), (sorted(members), populated, sorted(members)),
                             'members, populated, and the live processes of the row that read the leaf as theirs')
        elif kind == 'alive':
            for name in args:
                self.assertTrue(alive(side.pids[name]), f'{name} no longer runs')
        elif kind == 'gone':
            for name in args:
                wait_exit(side.pids[name])
                self.assertFalse(alive(side.pids[name]), f'{name} still runs')
        else:
            self.fail(f'unknown step {kind!r}')

    def test_every_product_cut_has_the_kernels_verdict_on_the_stand_in(self):
        if os.environ.get(PROBE_ENV):
            self.skipTest('inside a probe of this test: it starts no probe of its own')
        self.assertLessEqual(len(PRODUCT_CUTS), PROBE_MAX, 'more probes than the hard count PROBE_MAX allows')
        rows = {row['name']: row for row in STAND_IN_TABLE}
        root = os.environ.get('RECURSION_CGROUP_ROOT')
        source = Path(cgroup_leaf.__file__).read_text()
        for cut in PRODUCT_CUTS:
            with self.subTest(cut=cut['name']):
                for old, _ in cut['edits']:
                    self.assertEqual(source.count(old), 1, 'the cut changes one place of the product')
                for name in cut['rows']:
                    self.assertIn(name, rows, 'a row the cut names is in the table')
                asked = [name for name in cut['rows'] if rows[name]['mark'] != KERNEL_ONLY]
                stand_in, kernel = self.probe(cut, root)
                for what in PROBE_CHECKS:
                    print(f"\nPRODUCT_CUTS: {cut['name']}: {what}: stand-in {stand_in[what]}; "
                          f"kernel {kernel[what] if kernel else 'not run here'}", file=sys.stderr)
                    if kernel is not None:
                        self.assertEqual(verdict(kernel[what]), cut['kernel'][what],
                                         f'{what}: the kernel answers {kernel[what]}')
                    if cut['rows'] and not asked:
                        continue  # it reaches KERNEL ONLY rows alone: the stand-in is not asked
                    self.assertEqual(verdict(stand_in[what]), cut['kernel'][what],
                                     f"{what}: the stand-in answers {stand_in[what]}, the kernel "
                                     f"{cut['kernel'][what]}, on the rows {cut['rows']} under the cut {cut['name']}")

    def probe(self, cut, root):
        """One probe for the cut: its answers on the stand-in, and on a kernel leaf where root is given."""
        with contextlib.ExitStack() as stack:
            work = Path(os.path.realpath(stack.enter_context(tempfile.TemporaryDirectory())))
            name = f'run-probe{os.getpid()}x{time.monotonic_ns()}'
            stack.callback(end_marked, work / 'stand-in' / 'cgroup' / 'user.slice' / 'delegated' / name)
            if root:
                stack.callback(clear_leaf, Path(root) / name)
            spec = {'edits': cut['edits'], 'work': str(work), 'root': root, 'leaf': name,
                    'sides': ['stand-in', 'kernel'] if root else ['stand-in']}
            core = str(Path(cgroup_leaf.__file__).resolve().parents[2])
            argv = [sys.executable, *interpreter_options(), '-I', '-S', '-c', TABLE_PROBE, core, json.dumps(spec)]
            done = subprocess.run(argv, env=dict(os.environ, **{PROBE_ENV: '1'}), capture_output=True,
                                  text=True, timeout=PROBE_TIMEOUT_S)
        answers = {}
        for line in done.stdout.splitlines():
            side, what, answer = (line.split(' ', 2) + ['', ''])[:3]
            answers[side, what] = answer
        silent = f'no answer (exit {done.returncode}): {done.stderr.strip()[-300:]!r}'
        stand_in = {what: answers.get(('stand-in', what)) or silent for what in PROBE_CHECKS}
        if not root:
            return stand_in, None
        killed = done.returncode == -signal.SIGKILL and all(('stand-in', what) in answers for what in PROBE_CHECKS)
        kernel = {what: answers.get(('kernel', what))
                  or ("red: the probe joined the leaf and the leaf's kill ended it" if killed else silent)
                  for what in PROBE_CHECKS}
        return stand_in, kernel


if __name__ == '__main__':
    unittest.main()
