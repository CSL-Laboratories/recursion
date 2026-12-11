"""P3 checks for the cgroup leaf.

No live cgroup or systemd operation. The record is a synthetic fixture. The launch
cells use a fake filesystem; one cell also starts a real short-lived child.
"""
import os
from pathlib import Path
import platform
import signal
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from recursion_core.cgroup_leaf import Cgroup2, DelegatedRoot, _LEAF_MADE, _record_made
from recursion_core.cgroup_leaf.b6_evidence import ATTACH_CALL, SCOPE_ARGV, evaluate

NOT_LINUX = os.name == 'nt' or not hasattr(os, 'pidfd_open')
LINUX_ONLY = 'Linux-only: the cgroup v2 leaf launcher needs pidfd, pipe2 and uid ownership'

LEAF = '/operator.slice/run-probe'


def _proc_state(pid):
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
    except FileNotFoundError:
        return None


def host_record():
    """Small generated fixture, structural only; never evidence of host behaviour."""
    arms = {}
    for arm, first in (('manager_absent', 4101), ('manager_present', 5101)):
        trials = []
        for i, method in enumerate(('scope', 'direct_write', 'attach_unit')):
            for j in range(10):
                pid = first + i * 20 + j * 2
                item = dict(method=method, uid=1000, pid=pid, initial_cgroup=LEAF,
                            expected_pids=[pid], run_pids={str(pid): LEAF})
                if method == 'scope':
                    item.update(argv=list(SCOPE_ARGV), exit_code=1,
                                sleep_cgroup='never_started', refused=True,
                                error='synthetic manager absence')
                    if arm == 'manager_present':
                        item.update(exit_code=0, sleep_cgroup='/outside/run-control')
                        item.pop('refused', None)
                        item.pop('error', None)
                elif method == 'direct_write':
                    item.update(target='/outside/cgroup.procs', written_pid=pid, refused=True)
                    if arm == 'manager_present':
                        item['refused'] = False
                else:
                    item.update(bus='system', call=ATTACH_CALL, unit='outside.service',
                                subcgroup='', pids=[pid], refused=True)
                    if arm == 'manager_present':
                        item['refused'] = False
                trials.append(item)
        arms[arm] = dict(user_manager='inactive' if arm == 'manager_absent' else 'active',
                         manager_socket='absent', attempts=trials)
    return dict(evidence_class='host', host='synthetic-host', kernel='synthetic',
                systemd='synthetic', captured_at='2026-11-16T00:00:00Z',
                command_log_sha256='a' * 64, leaf=LEAF, engine_uid=1000, operator_uid=1001,
                escapers=dict(escaped=0, total=120), procs_write_refused=dict(ok=10, total=10),
                user_spawn_refused_or_contained=dict(ok=10, total=10),
                terminated_while_populated=0,
                spawn_order=['uid_switch', 'pdeathsig', 'exec'],
                pdeathsig_spawner=dict(tid=4000, long_lived=True, spawn_tids=[4000]), **arms)


class EvidenceRegressions(unittest.TestCase):
    def test_untrusted_fields_cannot_insert_lines_into_refusals(self):
        """A newline in a record field must not become a second refusal line."""
        for index, field, value in (
            (10, 'target', '/synthetic-canary\nFORGED-EVENT/cgroup.procs'),
            (20, 'unit', 'synthetic-canary.service\nFORGED-EVENT'),
        ):
            with self.subTest(field=field):
                record = host_record()
                record['manager_absent']['attempts'][index].update({field: value, 'refused': False})
                result = evaluate(record)
                self.assertEqual(result['verdict'], 'fail')
                for reason in result['reasons']:
                    self.assertNotIn('\n', reason, 'untrusted newline reached a refusal')
                    self.assertNotIn('\r', reason, 'untrusted carriage return reached a refusal')

    def test_other_line_separators_in_a_field_stay_on_one_refusal_line(self):
        """splitlines breaks on more than newline and carriage return."""
        nasty = '\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029'
        for index, field, value in (
            (10, 'target', '/outside' + nasty + '/cgroup.procs'),
            (20, 'unit', 'synthetic' + nasty + 'FORGED'),
        ):
            with self.subTest(field=field):
                record = host_record()
                record['manager_absent']['attempts'][index].update({field: value, 'refused': False})
                result = evaluate(record)
                self.assertEqual(result['verdict'], 'fail')
                marker = 'FORGED' if field == 'unit' else '/cgroup.procs'
                self.assertTrue(any(marker in reason for reason in result['reasons']))
                for reason in result['reasons']:
                    self.assertEqual(len(reason.splitlines()), 1, repr(reason))


class ProcessGroupFS(Cgroup2):
    """A leaf has just one real child, in its own process group."""

    def make_leaf(self, leaf):
        leaf.mkdir()
        for name in ('cgroup.procs', 'cgroup.kill', 'cgroup.events'):
            (leaf / name).touch()
        _record_made(leaf)

    def kill(self, leaf):
        text = (leaf / 'cgroup.procs').read_text().strip()
        if text:
            try:
                os.killpg(int(text), signal.SIGKILL)
            except ProcessLookupError:
                pass

    def populated(self, leaf):
        try:
            text = (leaf / 'cgroup.procs').read_text().strip()
        except FileNotFoundError:
            return False if leaf.exists() else None
        if not text:
            return False
        return _proc_state(int(text)) not in (None, 'Z', 'X')

    def member(self, pid):
        for path in self.mount.rglob('cgroup.procs'):
            if path.read_text().strip() == str(pid):
                return path.parent
        return None

    def remove(self, leaf):
        for name in ('cgroup.procs', 'cgroup.kill', 'cgroup.events'):
            (leaf / name).unlink(missing_ok=True)
        leaf.rmdir()


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class MkdirInterruptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='p3-cg-')
        self.base = Path(self.temp.name).resolve()
        self.mount = self.base / 'cgroup'
        self.root_path = self.mount / 'delegated'
        self.root_path.mkdir(parents=True)
        for name in ('cgroup.procs', 'cgroup.kill'):
            (self.root_path / name).touch()
        self.fs = ProcessGroupFS(self.mount)
        self.root = DelegatedRoot(self.root_path, self.fs)

    def tearDown(self):
        self.temp.cleanup()

    def test_cancellation_after_mkdir_cleans_the_new_leaf(self):
        """An interrupt after the directory exists must drop that leaf and still propagate."""
        make_leaf = self.fs.make_leaf

        def interrupted(leaf):
            make_leaf(leaf)
            raise KeyboardInterrupt('injected immediately after mkdir')

        with patch.object(self.fs, 'make_leaf', side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.root.launch('run-cancel', ['/bin/true'])
        self.assertIn('injected immediately after mkdir', str(caught.exception))
        self.assertFalse((self.root_path / 'run-cancel').exists())

    def test_removal_failure_after_mkdir_keeps_the_original_interrupt(self):
        make_leaf = self.fs.make_leaf

        def interrupted(leaf):
            make_leaf(leaf)
            raise KeyboardInterrupt('injected immediately after mkdir')

        def removal_fails(leaf):
            raise OSError('rmdir refused')

        with patch.object(self.fs, 'make_leaf', side_effect=interrupted), \
             patch.object(self.fs, 'remove', side_effect=removal_fails):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.root.launch('run-cancel', ['/bin/true'])
        self.assertIn('injected immediately after mkdir', str(caught.exception))
        self.assertIsInstance(caught.exception, KeyboardInterrupt)
        self.assertTrue((self.root_path / 'run-cancel').is_dir())

    def test_an_existing_leaf_stays_when_creation_is_refused(self):
        leaf = self.root_path / 'run-kept'
        self.fs.make_leaf(leaf)
        with self.assertRaises(FileExistsError):
            self.root.launch('run-kept', ['/bin/true'])
        self.assertTrue(leaf.is_dir())
        self.assertTrue((leaf / 'cgroup.procs').is_file())

    def test_a_leaf_this_call_did_not_record_is_left_when_make_leaf_is_interrupted(self):
        """Another creator can mkdir in the gap before this call records the leaf."""
        leaf = self.root_path / 'run-other'

        def planter(path):
            path.mkdir()
            for fname in ('cgroup.procs', 'cgroup.kill', 'cgroup.events'):
                (path / fname).touch()
            raise KeyboardInterrupt('injected before this call recorded a leaf')

        with patch.object(self.fs, 'make_leaf', side_effect=planter):
            with self.assertRaises(KeyboardInterrupt):
                self.root.launch('run-other', ['/bin/true'])
        self.assertTrue(leaf.is_dir())
        self.assertTrue((leaf / 'cgroup.procs').is_file())

    def test_a_preexisting_leaf_stays_when_creation_is_interrupted(self):
        """FileExistsError is not the only refusal. existed still has to hold."""
        leaf = self.root_path / 'run-kept'
        self.fs.make_leaf(leaf)

        def claim_then_interrupt(path):
            _record_made(path)
            raise KeyboardInterrupt('refused an existing leaf')

        with patch.object(self.fs, 'make_leaf', side_effect=claim_then_interrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.root.launch('run-kept', ['/bin/true'])
        self.assertTrue(leaf.is_dir())
        self.assertTrue((leaf / 'cgroup.procs').is_file())

    def test_an_interrupt_after_make_leaf_returns_drops_the_new_leaf(self):
        leaf = self.root_path / 'run-after'
        state = {'armed': False}
        real_lstat = os.lstat
        make_leaf = self.fs.make_leaf

        def lstat_after(path, *args, **kwargs):
            if state['armed'] and Path(path) == leaf:
                state['armed'] = False
                raise KeyboardInterrupt('after the leaf was created')
            return real_lstat(path, *args, **kwargs)

        def make_then_arm(path):
            make_leaf(path)
            state['armed'] = True

        with patch.object(os, 'lstat', lstat_after), \
             patch.object(self.fs, 'make_leaf', side_effect=make_then_arm):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.root.launch('run-after', ['/bin/true'])
        self.assertIn('after the leaf was created', str(caught.exception))
        self.assertFalse(leaf.exists())

    def test_an_interrupt_during_removal_is_not_replaced_by_the_first_error(self):
        make_leaf = self.fs.make_leaf

        def interrupted(path):
            make_leaf(path)
            raise OSError('write failed after mkdir')

        def removal_interrupted(path):
            raise KeyboardInterrupt('rmdir interrupted')

        with patch.object(self.fs, 'make_leaf', side_effect=interrupted), \
             patch.object(self.fs, 'remove', side_effect=removal_interrupted):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.root.launch('run-cancel', ['/bin/true'])
        self.assertIsInstance(caught.exception.__cause__, OSError)
        self.assertIn('write failed after mkdir', str(caught.exception.__cause__))
        self.assertTrue((self.root_path / 'run-cancel').is_dir())


def _kill_escapee(pidfile):
    """End the session-escaped stand-in a test started, and nothing else."""
    try:
        pid = int(Path(pidfile).read_text().strip())
        if b'sleep' in Path(f'/proc/{pid}/cmdline').read_bytes():
            os.kill(pid, signal.SIGKILL)
    except (OSError, ValueError):
        pass


# Syscall numbers, to see that a helper thread really waits inside read() or write() on a descriptor.
SYSCALLS = {'x86_64': {'read': 0, 'write': 1}, 'aarch64': {'read': 63, 'write': 64}}


def _pipe_identity(stream):
    """The descriptor number of a stream and the pipe that number names."""
    fd = stream.fileno()
    info = os.fstat(fd)
    return fd, stat.S_ISFIFO(info.st_mode), info.st_dev, info.st_ino


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class EndingARunLeavesCapturedStreamsTests(unittest.TestCase):
    """Ending a run leaves each captured stream as the caller holds it: open, on the same descriptor number,
    naming the same pipe. The caller shuts it, or it is shut when the stream object is freed.

    Each end call runs on a helper thread and gets at most BOUND seconds, so an end call that waits on a
    stream is a failed test. The cleanup ends the stand-in escapee, which lets any waiting thread go."""

    BOUND = 5.0
    PLAIN = 'exec /bin/sleep 30'
    # The escapee names itself only once it leads a session of its own: setsid starts a shell, which writes its own
    # pid through a rename and then becomes the sleep. A kill of the run's process group can then never reach it,
    # however soon the test acts after _launch returns (3.14t runs the helper thread at once).
    _NAMED = 'setsid /bin/sh -c \'echo $$ > "$1.tmp" && /bin/mv "$1.tmp" "$1"; exec /bin/sleep 30\' _ "{pidfile}"'
    ESCAPE_INPUT = 'exec 3<&0; ' + _NAMED + ' <&3 3<&- & exec /bin/sleep 30 3<&-'
    ESCAPE = _NAMED + ' & exec /bin/sleep 30'

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='p3-end-')
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        mount = base / 'cgroup'
        root_path = mount / 'delegated'
        root_path.mkdir(parents=True)
        for name in ('cgroup.procs', 'cgroup.kill'):
            (root_path / name).touch()
        self.root = DelegatedRoot(root_path, ProcessGroupFS(mount))
        self.pidfile = base / 'escapee.pid'
        self.threads = []
        self.run = None
        self.addCleanup(self._end_everything)

    def _end_everything(self):
        _kill_escapee(self.pidfile)
        for thread in self.threads:
            thread.join(self.BOUND)
        if self.run is not None and self.run.proc is not None:
            if self.run.proc.poll() is None:
                self.run.proc.kill()
                self.run.proc.wait(self.BOUND)
            for stream in (self.run.proc.stdin, self.run.proc.stdout, self.run.proc.stderr):
                try:
                    if stream is not None:
                        stream.close()  # the caller's part: ending the run left the streams open
                except Exception:
                    pass

    def _launch(self, script, escapee=True, **streams):
        self.run = self.root.launch('run-end', ['/bin/sh', '-c', script.format(pidfile=self.pidfile)],
                                    kill_timeout=2.0, **streams)
        if not escapee:
            return
        deadline = time.monotonic() + self.BOUND
        while time.monotonic() < deadline:
            if self._escaped():
                return
            time.sleep(0.01)
        self.fail('the stand-in escapee never started')

    def _escaped(self):
        """The escapee named itself, leads a session of its own (not the run's) and has become the sleep."""
        try:
            pid = int(self.pidfile.read_text().strip())
            return (os.getsid(pid) == pid and pid != self.run.pid
                    and b'sleep' in Path(f'/proc/{pid}/cmdline').read_bytes())
        except (OSError, ValueError):
            return False

    def _start(self, target):
        box = {}

        def body():
            try:
                box['value'] = target()
            except BaseException as exc:
                box['error'] = exc

        thread = threading.Thread(target=body, daemon=True)
        self.threads.append(thread)
        thread.start()
        return thread, box

    def _wait_in_syscall(self, thread, name, fd):
        numbers = SYSCALLS.get(platform.machine())
        if numbers is None:
            self.skipTest(f'no syscall number table for {platform.machine()}')
        path = Path(f'/proc/self/task/{thread.native_id}/syscall')
        deadline = time.monotonic() + self.BOUND
        while time.monotonic() < deadline:
            try:
                fields = path.read_text().split()
            except OSError:
                fields = []
            if len(fields) > 1 and fields[0] == str(numbers[name]) and int(fields[1], 16) == fd:
                return
            time.sleep(0.01)
        self.fail(f'the helper thread never waited in {name}() on descriptor {fd}')

    def _end_within_bound(self):
        thread, box = self._start(self.run.close)
        thread.join(self.BOUND)
        self.assertFalse(thread.is_alive(), f'ending the run still waited on a stream after {self.BOUND} s')
        self.assertNotIn('error', box)
        return box['value']

    def _assert_left_as_held(self, streams, before):
        for stream, seen in zip(streams, before):
            self.assertFalse(stream.closed, 'ending the run shut a captured stream')
            self.assertEqual(_pipe_identity(stream), seen, 'the descriptor number no longer names its pipe')

    def test_three_captured_pipes_stay_open_on_their_numbers_after_the_run_ends(self):
        self._launch(self.PLAIN, escapee=False, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE)
        proc = self.run.proc
        streams = (proc.stdin, proc.stdout, proc.stderr)
        before = [_pipe_identity(stream) for stream in streams]
        self.assertTrue(all(seen[1] for seen in before))
        outcome = self._end_within_bound()
        self.assertEqual(outcome.state, 'leaf_empty')
        self.assertIsNotNone(proc.returncode)
        self._assert_left_as_held(streams, before)

    def test_a_full_input_pipe_that_nobody_reads_does_not_hold_the_end(self):
        self._launch(self.ESCAPE_INPUT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE)
        proc = self.run.proc
        streams = (proc.stdin, proc.stdout, proc.stderr)
        before = [_pipe_identity(stream) for stream in streams]
        writer, box = self._start(lambda: (proc.stdin.write(b'x' * 65536), proc.stdin.write(b'y' * 100)))
        writer.join(self.BOUND)
        self.assertFalse(writer.is_alive(), 'the stand-in pipe did not take 64 KiB')
        self.assertNotIn('error', box)
        outcome = self._end_within_bound()
        self.assertEqual(outcome.state, 'leaf_empty')
        self._assert_left_as_held(streams, before)

    def test_a_thread_waiting_in_read_does_not_hold_the_end(self):
        self._launch(self.ESCAPE, stdout=subprocess.PIPE)
        stdout = self.run.proc.stdout
        before = [_pipe_identity(stdout)]
        reader, box = self._start(stdout.read)
        self._wait_in_syscall(reader, 'read', stdout.fileno())
        outcome = self._end_within_bound()
        self.assertEqual(outcome.state, 'leaf_empty')
        self._assert_left_as_held((stdout,), before)
        self._wait_in_syscall(reader, 'read', before[0][0])  # still waiting, on the same number
        self.assertNotIn('error', box)

    def test_a_thread_waiting_in_write_does_not_hold_the_end(self):
        self._launch(self.ESCAPE_INPUT, stdin=subprocess.PIPE)
        stdin = self.run.proc.stdin
        before = [_pipe_identity(stdin)]
        writer, box = self._start(lambda: stdin.write(b'x' * 200000))
        self._wait_in_syscall(writer, 'write', stdin.fileno())
        outcome = self._end_within_bound()
        self.assertEqual(outcome.state, 'leaf_empty')
        self._assert_left_as_held((stdin,), before)
        self._wait_in_syscall(writer, 'write', before[0][0])  # still waiting, on the same number
        self.assertNotIn('error', box)


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class ConcurrentLaunchTests(unittest.TestCase):
    """Two launches on one filesystem object at once: each reads only the record of its own make_leaf.

    The two threads are ordered by events, not by sleeps; every wait is bounded by BOUND seconds."""

    BOUND = 10.0

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='p3-two-')
        self.addCleanup(temp.cleanup)
        mount = Path(temp.name).resolve() / 'cgroup'
        self.root_path = mount / 'delegated'
        self.root_path.mkdir(parents=True)
        for name in ('cgroup.procs', 'cgroup.kill'):
            (self.root_path / name).touch()
        self.fs = ProcessGroupFS(mount)
        self.root = DelegatedRoot(self.root_path, self.fs)
        self.threads = []
        self.addCleanup(lambda: [thread.join(self.BOUND) for thread in self.threads])

    def _start(self, name, target, out):
        def body():
            try:
                out[name] = target()
            except BaseException as exc:
                out[name] = exc

        thread = threading.Thread(target=body, name=name, daemon=True)
        self.threads.append(thread)
        thread.start()
        return thread

    def _launch_and_end(self, name):
        with self.root.launch(name, ['/bin/true']) as run:
            run.wait(self.BOUND)
        return 'launched'

    def _interrupted_after_mkdir_while_another_launches(self, other):
        leaf_a = self.root_path / 'run-a'
        real = self.fs.make_leaf
        paused, resume = threading.Event(), threading.Event()

        def make_leaf(leaf):
            real(leaf)
            if threading.current_thread().name == 'launch-a':
                paused.set()
                if not resume.wait(self.BOUND):
                    raise AssertionError('launch A was never resumed')
                raise KeyboardInterrupt('launch A interrupted after its mkdir')

        out = {}
        with patch.object(self.fs, 'make_leaf', side_effect=make_leaf):
            first = self._start('launch-a', lambda: self.root.launch('run-a', ['/bin/true']), out)
            self.assertTrue(paused.wait(self.BOUND))
            try:
                out['launch-b'] = self._launch_and_end(other)
            except BaseException as exc:
                out['launch-b'] = exc
            resume.set()
            first.join(self.BOUND)
        self.assertFalse(first.is_alive())
        self.assertIsInstance(out['launch-a'], KeyboardInterrupt)
        self.assertFalse(os.path.lexists(leaf_a), 'the interrupted launch kept the leaf it made')
        return out['launch-b']

    def test_a_launch_of_another_name_does_not_erase_the_record_of_an_interrupted_one(self):
        self.assertEqual(self._interrupted_after_mkdir_while_another_launches('run-b'), 'launched')

    def test_a_refused_launch_of_the_same_name_does_not_erase_the_record_of_an_interrupted_one(self):
        self.assertIsInstance(self._interrupted_after_mkdir_while_another_launches('run-a'), FileExistsError)

    def test_an_interrupt_before_mkdir_leaves_the_leaf_another_launch_made(self):
        leaf = self.root_path / 'run-a'
        real = self.fs.make_leaf
        a_inside, b_made, b_go = threading.Event(), threading.Event(), threading.Event()

        def make_leaf(path):
            if threading.current_thread().name == 'launch-a':
                a_inside.set()  # launch A has sampled that no leaf existed
                if not b_made.wait(self.BOUND):
                    raise AssertionError('launch B never made its leaf')
                raise KeyboardInterrupt('launch A interrupted before its own mkdir')
            real(path)
            b_made.set()
            if not b_go.wait(self.BOUND):
                raise AssertionError('launch B was never let go')

        out = {}
        with patch.object(self.fs, 'make_leaf', side_effect=make_leaf):
            first = self._start('launch-a', lambda: self.root.launch('run-a', ['/bin/true']), out)
            self.assertTrue(a_inside.wait(self.BOUND))
            second = self._start('launch-b', lambda: self._launch_and_end('run-a'), out)
            first.join(self.BOUND)
            left_after_a = os.path.lexists(leaf)
            b_go.set()
            second.join(self.BOUND)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertIsInstance(out['launch-a'], KeyboardInterrupt)
        self.assertTrue(left_after_a, 'launch A removed the leaf launch B made')
        self.assertEqual(out['launch-b'], 'launched')

    def test_a_launch_leaves_no_record_set_on_its_thread(self):
        """A make_leaf called later on the same thread, outside any launch, writes into no launch's record."""
        out = {}
        thread = self._start('launch-only', lambda: (self._launch_and_end('run-c'), _LEAF_MADE.get(None))[1], out)
        thread.join(self.BOUND)
        self.assertFalse(thread.is_alive())
        self.assertIsNone(out['launch-only'])


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class RealMakeLeafTests(unittest.TestCase):
    """The launch goes through Cgroup2's own make_leaf, on a stand-in directory, not through a double."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='p3-real-')
        self.addCleanup(temp.cleanup)
        mount = Path(temp.name).resolve() / 'cgroup'
        self.root_path = mount / 'delegated'
        self.root_path.mkdir(parents=True)
        for name in ('cgroup.procs', 'cgroup.kill'):
            (self.root_path / name).touch()
        self.fs = Cgroup2(mount)  # the product's own class: nothing of it is replaced
        self.root = DelegatedRoot(self.root_path, self.fs)

    def test_an_interrupt_right_after_the_real_mkdir_drops_that_leaf(self):
        leaf = self.root_path / 'run-real'
        state = {'armed': False}
        real_mkdir, real_lstat = os.mkdir, os.lstat

        def mkdir(path, *args, **kwargs):
            real_mkdir(path, *args, **kwargs)
            if Path(path) == leaf:
                state['armed'] = True

        def lstat(path, *args, **kwargs):
            if state['armed'] and Path(path) == leaf:
                state['armed'] = False
                raise KeyboardInterrupt('right after the real mkdir')
            return real_lstat(path, *args, **kwargs)

        with patch.object(os, 'mkdir', mkdir), patch.object(os, 'lstat', lstat):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.root.launch('run-real', ['/bin/true'])
        self.assertIn('right after the real mkdir', str(caught.exception))
        self.assertFalse(os.path.lexists(leaf))

    def test_a_leaf_another_creator_made_stays_when_the_real_mkdir_is_interrupted(self):
        leaf = self.root_path / 'run-real'
        real_mkdir = os.mkdir

        def mkdir(path, *args, **kwargs):
            if Path(path) == leaf:
                real_mkdir(path)  # another creator takes the name in the gap
                raise KeyboardInterrupt('this call did not make the leaf')
            return real_mkdir(path, *args, **kwargs)

        with patch.object(os, 'mkdir', mkdir):
            with self.assertRaises(KeyboardInterrupt):
                self.root.launch('run-real', ['/bin/true'])
        self.assertTrue(leaf.is_dir())


if __name__ == '__main__':
    unittest.main()
