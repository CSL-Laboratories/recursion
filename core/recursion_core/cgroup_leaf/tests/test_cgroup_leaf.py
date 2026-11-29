"""CSL-728 same-uid leaf tests. Fake cgroupfs with real processes; not runtime certification.

The fake models a leaf as the process group of its main process (started with
start_new_session). It exercises the real trampoline, pidfd and evidence logic; it does
not prove kernel cgroup behaviour. Set RECURSION_CGROUP_ROOT to a writable delegated
cgroup v2 directory containing this process to run the live cell.
"""
import contextlib
import errno
import inspect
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
middle = os.fork()
if middle == 0:
    me = os.getpid()
    if os.fork() == 0:
        os.setsid()
        deadline = time.monotonic() + life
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


def detached_tree_argv(gc_file, leaf):
    """Three processes at most: the main, the middle (exits at once) and the grandchild."""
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


def started_ns(pid):
    """The start of pid in ns since boot (field 22 of /proc/<pid>/stat, whole clock ticks), or None once
    it is gone: compared with the moment of a write into the leaf's cgroup.procs."""
    start = started(pid)
    if start is None:
        return None
    return int(start) * 1_000_000_000 // os.sysconf('SC_CLK_TCK')


def since_boot_ns(wall_ns):
    """A moment of the wall clock (a file's modification time) in ns since boot, the clock of started_ns."""
    return wall_ns - time.time_ns() + time.clock_gettime_ns(time.CLOCK_BOOTTIME)


# /proc counts a process's start in whole clock ticks since boot, rounded down, so a process forked in
# the very tick of a write into cgroup.procs can read a start up to one tick before that write.
# START_SLACK_TICKS is that allowance. A test value: it decides no result of the product.
START_SLACK_TICKS = 1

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
    """Membership the way cgroup v2 keeps it: inherited at fork, kept through setsid() and through
    the exit of a parent. FakeCgroup models the leaf as the main's process group, so a setsid()
    grandchild is outside it there; here it stays inside. Membership is inherited from a recorded
    attach: a number written into the leaf's cgroup.procs (the trampoline's write) must name a live
    process that carries the leaf's mark, the main launched into the leaf with detached_tree_argv.
    The fake records each such process the first time it reads it so: when the launcher asks member()
    where its child is (right after exec, while the main runs), or else at the first scan. A process
    written in is a member; any other process whose command line carries the mark joins the leaf only
    if it started not earlier than the first such write, less START_SLACK_TICKS: the kernel moves
    only the process written, so one forked before the attach stays outside. So a launch that never
    writes cgroup.procs, or writes the number of any other process or of none, or writes the main in
    only after it forked its tree, leaves the tree outside, as the kernel's leaf would. The mark is
    read once, when a scan first sees the process alive (every stand-in is forked with it); from then
    on the process is a member until it reads Z or gone, by its pid and start time, never by a command
    line read while it exits. A process without the mark is never a member, even one written in: the
    fake's kill must reach only stand-ins of the test (STAND_IN_TABLE marks that row DIFFERS BY
    DESIGN). kill() ends every member, as cgroup.kill does.
    ``write_procs`` is one write into cgroup.procs taken or refused as the kernel does (the table's
    writes). A write another writer made into the file itself (the trampoline's) is read as one write
    at the file's modification time, and a text that is not one process number reads as a write the
    kernel refuses: nothing is attached.
    ``empty_reads`` records, for each populated() that answered False, whether ``watch`` was alive.
    """
    def __init__(self, mount):
        super().__init__(mount)
        self.watch = None
        self.empty_reads = []
        self.writes = {}  # leaf -> [(pid, ns since boot)], the writes write_procs took, oldest first
        self.joined = {}  # leaf -> {pid: start time}, filled only after an attach was recorded
        self.attached = {}  # leaf -> {pid: (start time, ns since boot of its write)}: live marked processes written in

    def write_procs(self, leaf, text):
        """One write of text into the leaf's cgroup.procs, taken or refused as the kernel takes it: one
        process number per write. Any other text is refused with EINVAL, a number of no live process
        with ESRCH, and a refused write changes nothing. A taken write lists the process in
        cgroup.procs (each number on a line of its own, as the kernel lists members) and records the
        moment of the write."""
        words = text.split()
        if len(words) != 1 or not words[0].isdigit():
            raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))
        pid = int(words[0])
        if not alive(pid):
            raise OSError(errno.ESRCH, os.strerror(errno.ESRCH))
        log = self.writes.setdefault(leaf, [])
        log.append((pid, time.clock_gettime_ns(time.CLOCK_BOOTTIME)))
        (leaf / 'cgroup.procs').write_text(''.join(f'{p}\n' for p, _ in log))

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
        """The live processes carrying this leaf's mark that were written into its cgroup.procs, each
        recorded the first time it was read so: {pid: (start time, ns since boot of its write)}. Empty
        while no such read was made (nothing written, or the number of a process without the mark, or
        of no process)."""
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

    def members(self, leaf):
        attached = self.attach(leaf)
        if not attached:
            return []  # no attach recorded: nothing inherited the leaf
        first = min(when for _, when in attached.values())
        slack = START_SLACK_TICKS * 1_000_000_000 // os.sysconf('SC_CLK_TCK')
        joined = self.joined.setdefault(leaf, {})
        for pid, (start, _) in attached.items():
            joined.setdefault(pid, start)
        for entry in Path('/proc').iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid in joined and joined[pid] == started(pid):
                continue  # already a member: its mark is not read again
            if marked(pid, leaf) and alive(pid):
                began = started_ns(pid)
                if began is not None and began >= first - slack:  # forked after the attach, not before it
                    joined[pid] = started(pid)
        return [pid for pid, start in joined.items() if alive(pid) and started(pid) == start]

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
# reads the leaf as its cgroup. StandInKernelTableTests runs every row against the stand-in on every
# Linux host, and against a leaf of the test's own under a delegated cgroup v2 root where
# RECURSION_CGROUP_ROOT names one that holds this process (where none is named, the kernel half is
# skipped with words). For every row the stand-in's answer EQUALS the kernel's, or the row is marked
# DIFFERS BY DESIGN with why, and with the product cuts that can reach it and that each is red on the
# stand-in and on the kernel. The next odd scenario is one more row.
#
# Steps (the names are the row's own processes):
#   ('start', 'M')                  a process carrying the leaf's mark; ('start', 'S', 'no mark') one without
#   ('fork', 'M', 'C')              M forks C, which keeps M's command line, the mark with it
#   ('fork', 'M', 'G', 'detached')  M forks a middle process that forks G and exits; G calls setsid()
#   ('pause',)                      ORDER_GAP_S, so that what follows is later in time
#   ('write', 'M', 'taken')         one write into cgroup.procs and the kernel's answer: 'taken', or the
#                                   errno that refuses it. 'M S' writes both numbers in ONE write;
#                                   'no process' writes a number above pid_max
#   ('end', 'M')                    M is killed and reaped
#   ('kill',)                       the leaf's cgroup.kill, then the wait, bounded by EXIT_WAIT_S, for the
#                                   leaf to read unpopulated
#   ('look', ['M'], True)           the kernel's members and populated; on a row marked DIFFERS BY DESIGN
#                                   'stand-in' and the stand-in's own answer follow
#   ('gone', 'G', 'M')              each process named reads Z or gone (after wait_exit)
TABLE_NO_MARK_WHY = (
    "The stand-in never counts a process without the leaf's mark, even one written in: its kill must reach "
    "only stand-ins of the test, never the test runner or any other process, and the kernel's answer here "
    "(the process is a member) would make it signal one.")
TABLE_NO_MARK_PROOF = (
    "A product cut reaches this row only through the trampoline's write naming a process other than the one "
    "that execs. The trampoline writing its parent's number with the launcher's check cut: red on the "
    "stand-in (six of the cases and fixture tests on each interpreter) and red on the kernel (the launcher itself joins the leaf and the first kill of the leaf ends the test run, on each interpreter). The trampoline writing its own number and "
    "a second one in one write: refused on the kernel and read as refused by the stand-in (the first row), "
    "red on both (on the kernel the trampoline fails before exec with EINVAL, four of four live cells; on the stand-in six of the cases and fixture tests).")
STAND_IN_TABLE = [
    {'name': 'the main and a process without the mark in one write',
     'steps': [('start', 'M'), ('start', 'S', 'no mark'), ('write', 'M S', 'EINVAL'), ('look', [], False)]},
    {'name': 'the main, then a process without the mark, in two writes',
     'steps': [('start', 'M'), ('start', 'S', 'no mark'), ('write', 'M', 'taken'), ('write', 'S', 'taken'),
               ('look', ['M', 'S'], True, 'stand-in', ['M'], True)],
     'differs': (TABLE_NO_MARK_WHY, TABLE_NO_MARK_PROOF)},
    {'name': 'empty, then the main written late',
     'steps': [('start', 'M'), ('look', [], False), ('pause',), ('write', 'M', 'taken'), ('look', ['M'], True)]},
    {'name': 'a marked process started before the main is written in',
     'steps': [('start', 'A'), ('pause',), ('start', 'M'), ('write', 'M', 'taken'), ('look', ['M'], True)]},
    {'name': 'the number of no process',
     'steps': [('start', 'M'), ('write', 'no process', 'ESRCH'), ('look', [], False)]},
    {'name': 'the main written in after it forked its tree',
     'steps': [('start', 'M'), ('fork', 'M', 'G', 'detached'), ('pause',), ('write', 'M', 'taken'),
               ('look', ['M'], True)]},
    {'name': 'a live process without the mark written in',
     'steps': [('start', 'S', 'no mark'), ('write', 'S', 'taken'), ('look', ['S'], True, 'stand-in', [], False)],
     'differs': (TABLE_NO_MARK_WHY, TABLE_NO_MARK_PROOF)},
    {'name': 'a child forked after the attach',
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('fork', 'M', 'C'), ('look', ['C', 'M'], True)]},
    {'name': 'a detached grandchild forked after the attach, its middle process gone',
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('fork', 'M', 'G', 'detached'), ('look', ['G', 'M'], True)]},
    {'name': 'the main ends after the attach',
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('end', 'M'), ('look', [], False)]},
    {'name': 'the main written twice',
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('write', 'M', 'taken'), ('look', ['M'], True)]},
    {'name': 'a marked process started before, written in by a second write',
     'steps': [('start', 'A'), ('pause',), ('start', 'M'), ('write', 'M', 'taken'), ('write', 'A', 'taken'),
               ('look', ['A', 'M'], True)]},
    {'name': 'the kill reaches a detached grandchild',
     'steps': [('start', 'M'), ('write', 'M', 'taken'), ('fork', 'M', 'G', 'detached'), ('kill',),
               ('look', [], False), ('gone', 'G', 'M')]},
]
TABLE_LIFE_S = '30'  # test value: every process of a row ends by itself after it, so nothing outlives a failed row long
TABLE_TASKS_MAX = 16  # test value: pids.max of the kernel's leaf of a row, where the pids controller is given
TABLE_STAND_IN = '''import os, sys, time
ctl, life = sys.argv[1], float(sys.argv[2])
deadline = time.monotonic() + life


def tell(name):
    with open(os.path.join(ctl, name + '.part'), 'w') as out:
        out.write(str(os.getpid()))
    os.rename(os.path.join(ctl, name + '.part'), os.path.join(ctl, name))


def serve():
    while time.monotonic() < deadline:
        ask = os.path.join(ctl, 'fork-%d' % os.getpid())
        try:
            with open(ask) as f:
                child, how = f.read().split()
            os.unlink(ask)
        except (OSError, ValueError):
            time.sleep(0.005)
            continue
        if how == 'child':
            if os.fork() == 0:
                tell(child)
                serve()
        else:
            middle = os.fork()
            if middle == 0:
                me = os.getpid()
                if os.fork() == 0:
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
        self.pids, self.popen = {}, {}

    def start(self, name, with_mark=True):
        argv = [sys.executable, '-I', '-S', '-c', TABLE_STAND_IN, str(self.ctl), TABLE_LIFE_S]
        if with_mark:
            argv.append(f'{LEAF_MARK}{self.leaf}')
        proc = subprocess.Popen(argv, cwd=self.ctl)
        self.stack.callback(proc.wait, 5)
        self.stack.callback(proc.kill)
        wait_exec(proc.pid)
        self.pids[name], self.popen[name] = proc.pid, proc

    def fork(self, parent, name, how='child'):
        (self.ctl / 'ask.part').write_text(f'{name} {how}')
        os.rename(self.ctl / 'ask.part', self.ctl / f'fork-{self.pids[parent]}')
        self.pids[name] = int(wait_file(self.ctl / name))

    def numbers(self, text):
        if text == 'no process':
            return str(int(Path('/proc/sys/kernel/pid_max').read_text()) + 1)
        return '\n'.join(str(self.pids[name]) for name in text.split())

    def end(self, name):
        self.popen[name].kill()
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

    def members(self):
        return [int(word) for word in (self.leaf / 'cgroup.procs').read_text().split()]

    def populated(self):
        return self.fs.populated(self.leaf)

    def member(self, pid):
        return self.fs.member(pid)

    def kill(self):
        self.fs.kill(self.leaf)


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class StandInKernelTableTests(unittest.TestCase):
    """STAND_IN_TABLE run: every row against the stand-in, and against a leaf of the test's own under
    the delegated root RECURSION_CGROUP_ROOT names; where it names none, the kernel half is skipped
    with words and the stand-in half still runs against the answers the row writes for the kernel."""

    NO_ROOT = ('no delegated cgroup root: RECURSION_CGROUP_ROOT is unset, so this row is not run on the '
               "kernel; its stand-in half ran against the kernel's answers the row writes")

    def test_every_row_answers_as_the_kernel(self):
        for row in STAND_IN_TABLE:
            with self.subTest(row=row['name'], half='the row'):
                self.check_row(row)
            with self.subTest(row=row['name'], half='stand-in'):
                self.run_row(row, StandInSide)
            with self.subTest(row=row['name'], half='kernel'):
                if not os.environ.get('RECURSION_CGROUP_ROOT'):
                    self.skipTest(self.NO_ROOT)
                self.run_row(row, KernelSide)

    def check_row(self, row):
        """A row is EQUAL, or DIFFERS BY DESIGN with why and proof: never a difference without them."""
        differs = [step for step in row['steps'] if step[0] == 'look' and len(step) > 3]
        if not differs:
            self.assertNotIn('differs', row, "DIFFERS BY DESIGN on a row where every answer is the kernel's")
            return
        why, proof = row.get('differs') or ('', '')
        self.assertTrue(why and proof, "a stand-in answer other than the kernel's needs its why and its proof")
        for step in differs:
            self.assertEqual(step[3], 'stand-in')
            self.assertNotEqual(step[1:3], step[4:6], "a stand-in answer equal to the kernel's is no difference")

    def run_row(self, row, side_type):
        with contextlib.ExitStack() as stack:
            side = side_type(stack)
            for step in row['steps']:
                self.run_step(side, step)

    def run_step(self, side, step):
        kind, args = step[0], step[1:]
        if kind == 'start':
            side.start(args[0], with_mark=len(args) == 1)
        elif kind == 'fork':
            side.fork(*args)
        elif kind == 'pause':
            time.sleep(ORDER_GAP_S)
        elif kind == 'write':
            self.assertEqual(side.write(side.numbers(args[0])), args[1], f'the write of {args[0]!r}')
        elif kind == 'end':
            side.end(args[0])
        elif kind == 'kill':
            side.kill()
            side.settle()
        elif kind == 'look':
            members, populated = (args[3], args[4]) if side.half == 'stand-in' and len(args) > 2 else args[:2]
            self.assertEqual(side.look(), (sorted(members), populated, sorted(members)),
                             'members, populated, and the live processes of the row that read the leaf as theirs')
        elif kind == 'gone':
            for name in args:
                wait_exit(side.pids[name])
                self.assertFalse(alive(side.pids[name]), f'{name} still runs')
        else:
            self.fail(f'unknown step {kind!r}')


if __name__ == '__main__':
    unittest.main()
