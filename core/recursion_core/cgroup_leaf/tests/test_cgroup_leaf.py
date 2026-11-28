"""CSL-728 same-uid leaf tests. Fake cgroupfs with real processes; not runtime certification.

The fake models a leaf as the process group of its main process (started with
start_new_session). It exercises the real trampoline, pidfd and evidence logic; it does
not prove kernel cgroup behaviour. Set RECURSION_CGROUP_ROOT to a writable delegated
cgroup v2 directory containing this process to run the live cell.
"""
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
    attach: the number the leaf's cgroup.procs holds (the trampoline's write) must name a live
    process that carries the leaf's mark, the main launched into the leaf with detached_tree_argv.
    The fake records that process the first time it reads it so: when the launcher asks member()
    where its child is (right after exec, while the main runs), or else at the first scan. Only then
    does a process whose command line carries the mark join the leaf, so a launch that never writes
    cgroup.procs, or that writes the number of any other process or of none, leaves the leaf without
    members, as the kernel's leaf would have none. The mark is read once, when a scan first sees the
    process alive (every stand-in is forked with it); from then on the process is a member until it
    reads Z or gone, by its pid and start time, never by a command line read while it exits.
    kill() ends every member, as cgroup.kill does.
    ``empty_reads`` records, for each populated() that answered False, whether ``watch`` was alive.
    """
    def __init__(self, mount):
        super().__init__(mount)
        self.watch = None
        self.empty_reads = []
        self.joined = {}  # leaf -> {pid: start time}, filled only after the attach was recorded
        self.attached = {}  # leaf -> (pid, start time) of the live marked process cgroup.procs named

    def attach(self, leaf):
        """The process the leaf's cgroup.procs names, recorded once it was read alive and carrying
        this leaf's mark; None while no such read was made (nothing written, or the number of a
        process without the mark, or of no process)."""
        if leaf not in self.attached:
            try:
                pid = self.main(leaf)
            except OSError:
                return None  # the leaf is gone
            if pid is None or not alive(pid):
                return None
            wait_exec(pid)  # a main read in the middle of its exec reads no command line yet
            if not marked(pid, leaf):
                return None
            self.attached[leaf] = (pid, started(pid))
        return self.attached[leaf]

    def member(self, pid):
        where = super().member(pid)
        if where is not None:
            self.attach(where)  # the launcher asks right after exec, while its child runs
        return where

    def members(self, leaf):
        if self.attach(leaf) is None:
            return []  # no attach recorded: nothing inherited the leaf
        joined = self.joined.setdefault(leaf, {})
        for entry in Path('/proc').iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid in joined and joined[pid] == started(pid):
                continue  # already a member: its mark is not read again
            if marked(pid, leaf) and alive(pid):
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


if __name__ == '__main__':
    unittest.main()
