"""Stop answers 'stopped' only once what the run started and Stop can follow is gone (run isolation).

What it cannot follow is named: under 'unit_only', where Stop cannot know the whole run, it answers that it could
not confirm, never stopped, and that answer stays; under both values a process the run asked a server of the
person's that already runs outside the run to start (the service manager and the message bus: live cases marked as
a known open gap). A run's row is never terminated while a process the run moved out may live, also where its first
process ended without the daemon that looks having heard its mark (two live cases).

The fake cases run on every Linux host. The live cases start real transient units in the
running ``systemd --user`` manager and run only where ``RECURSION_RUN_ISOLATION_CELLS=1``.
Every process a case starts is its own, bounded and ended by the case.
"""
import ast
import errno
import functools
import inspect
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

from recursion_core import daemon as daemon_module
from recursion_core import settings
from recursion_core.control import api as control_api
from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
from recursion_core.daemon import Daemon, Registry, engine_exec, launcher
from recursion_core.routes import contract

# Test values (named under 'Figures'): how long a stand-in lives, the kill wait of the fake manager,
# the process count and lifetime of each live unit.
STANDIN_LIFE_S = 60
FAKE_KILL_WAIT_S = 0.5
# How often and for how long a stand-in first process sends the clean mark, and how long this process sends one.
MARK_EVERY_S, MARK_FOR_S, OTHER_FOR_S = 0.05, 3.0, 0.5
LEAK_RUNS = 50  # runs that end without a Stop, in the handle count


def open_pidfds():
    """How many pidfds this process holds."""
    count = 0
    for fd in os.listdir('/proc/self/fd'):
        try:
            count += os.readlink(f'/proc/self/fd/{fd}') == 'anon_inode:[pidfd]'
        except OSError:
            pass  # the listing's own descriptor, already let go
    return count
TASKS_MAX = 16
UNIT_LIFE_S = 90
# How long the live cases of a first process ended unheard wait for that process to end, and then for the
# person's service manager to settle the run's unit, before the daemon is started again (a test value, named
# under 'Figures'; RECURSION_TEST_SETTLE_WAIT_S sets it), and how often the manager is asked meanwhile.
SETTLE_WAIT_S = float(os.environ.get('RECURSION_TEST_SETTLE_WAIT_S', '15'))
SETTLE_POLL_S = 0.05
LIVE = os.environ.get('RECURSION_RUN_ISOLATION_CELLS') == '1'


class GoneManager:
    """A manager whose unit is stopped and gone and whose cgroup walks clear."""
    recorded_kill_wait_s = FAKE_KILL_WAIT_S

    def start(self, unit, argv):
        pass

    def stop(self, unit):
        pass

    def observe(self, unit):
        return 'gone'

    def processes_gone(self, unit):
        return True

    def owned_units(self):
        return set()

    def recorded_cgroup_clear(self, unit, group):
        return True

    def interrupt(self, unit, group, keep):
        return True

    def freeze(self, group):
        return True

    def thaw(self, group):
        pass


@unittest.skipUnless(sys.platform.startswith('linux'), 'pidfd and /proc are Linux')
class RecordedInitConfirmTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.registry = Registry(Path(tmp.name) / 'state')
        self.manager = GoneManager()
        self.daemon = Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri')
        self.run_id = 'run-ri%s' % secrets.token_hex(4)
        self.group = '/user.slice/test/recursion-run-%s.service' % self.run_id
        self.daemon.start(self.run_id, ['standin'])
        self.init = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(%d)' % STANDIN_LIFE_S])
        self.addCleanup(self.end_init)
        inside = mock.patch.object(daemon_module, 'proc_cgroup', return_value=self.group + '/engine')
        inside.start()
        self.addCleanup(inside.stop)

    def end_init(self):
        if self.init.poll() is None:
            self.init.send_signal(signal.SIGKILL)
        self.init.wait(10)

    def record(self):
        self.daemon.record_init(self.run_id, self.init.pid, daemon_module.proc_start(self.init.pid), self.group)

    def stop_and_confirm(self, daemon, timeout_s):
        daemon.stop(self.run_id, cgroup=self.group)
        return launcher.UnitKillTree(daemon, poll_s=0.05).confirm(self.group, timeout_s)

    def test_a_live_init_keeps_the_answer_off_stopped(self):
        self.record()
        with mock.patch.object(daemon_module.signal, 'pidfd_send_signal'):  # a kill that does not take
            self.assertEqual(self.stop_and_confirm(self.daemon, 0.3), POPULATED)
        self.assertIsNone(self.init.poll())
        self.assertEqual(self.registry.get(self.run_id).state, 'terminated')  # the row alone would say stopped
        self.assertEqual(control_api._PENDING_REASON[POPULATED], 'cgroup_populated')

    def test_a_live_init_is_ended_and_stopped_follows_only_after_it_is_gone(self):
        self.record()
        self.assertEqual(self.stop_and_confirm(self.daemon, 5.0), EMPTY)
        self.assertEqual(self.init.wait(5), -signal.SIGKILL)

    def test_after_a_restart_a_gone_init_is_stopped(self):
        self.record()
        self.end_init()
        self.assertEqual(self.stop_and_confirm(Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri'), 5.0),
                         EMPTY)

    def test_after_a_restart_a_number_with_another_start_time_is_not_the_init(self):
        self.registry.run_init_put(self.run_id, self.init.pid, '1')
        restarted = Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri')
        self.assertEqual(self.stop_and_confirm(restarted, 5.0), EMPTY)
        self.assertIsNone(self.init.poll(), 'a process that only shares the number is never ended')

    def test_an_unreadable_proc_entry_for_the_init_is_not_stopped(self):
        self.record()
        restarted = Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri')
        with mock.patch.object(daemon_module, 'proc_start', side_effect=PermissionError(errno.EACCES, 'denied')):
            self.assertEqual(self.stop_and_confirm(restarted, 0.3), UNKNOWN)
        self.assertIsNone(self.init.poll())

    def test_a_run_with_no_init_on_record_is_judged_on_its_cgroup(self):
        self.assertEqual(self.stop_and_confirm(self.daemon, 5.0), EMPTY)
        self.assertIsNone(self.init.poll())

    def first_with_a_child(self):
        """A stand-in first process of a subreaper run with one child of its own; both this case's."""
        first = subprocess.Popen([sys.executable, '-I', '-S', '-c',
                                  'import os, time\nif os.fork() == 0:\n    time.sleep(%d)\n    os._exit(0)\n'
                                  'time.sleep(%d)' % (STANDIN_LIFE_S, STANDIN_LIFE_S)])
        self.addCleanup(lambda: (first.poll() is None and first.kill(), first.wait(10)))
        deadline = time.monotonic() + 10
        while not daemon_module.proc_children(first.pid) and time.monotonic() < deadline:
            time.sleep(0.02)
        child = daemon_module.proc_children(first.pid)[0]
        self.addCleanup(lambda: alive(child) and os.kill(child, signal.SIGKILL))  # this case's own
        self.daemon.record_init(self.run_id, first.pid, daemon_module.proc_start(first.pid), self.group, 'subreaper')
        return first, child

    def taken_as_children(self):
        """The stand-ins a seam shows as a first process's children are this case's own, not its children: the proof
        that a listed number names a child of the run has cases of its own, so here each one is taken as proven."""
        return mock.patch.object(daemon_module, '_proven_child',
                                 side_effect=lambda fd, pid, held, roots: daemon_module.proc_start(pid))

    def first_with_children(self, n):
        """A stand-in first process of a subreaper run with ``n`` children of its own; all this case's."""
        first = subprocess.Popen([sys.executable, '-I', '-S', '-c',
                                  'import os, time\nfor _ in range(%d):\n    if os.fork() == 0:\n'
                                  '        time.sleep(%d)\n        os._exit(0)\ntime.sleep(%d)'
                                  % (n, STANDIN_LIFE_S, STANDIN_LIFE_S)])
        self.addCleanup(lambda: (first.poll() is None and first.kill(), first.wait(10)))
        deadline = time.monotonic() + 10
        while len(daemon_module.proc_children(first.pid)) < n and time.monotonic() < deadline:
            time.sleep(0.02)
        children = daemon_module.proc_children(first.pid)
        for child in children:
            self.addCleanup(lambda c=child: alive(c) and os.kill(c, signal.SIGKILL))  # this case's own
        self.daemon.record_init(self.run_id, first.pid, daemon_module.proc_start(first.pid), self.group, 'subreaper')
        self.manager.stop = lambda unit: (first.kill(), first.wait(10))  # as the unit's stop
        return first, children

    def counted_opens(self, fail_after=None):
        """pidfd_open as the daemon calls it, with the pids it opened; past ``fail_after`` it fails as EMFILE does."""
        opened, real = [], os.pidfd_open

        def pidfd_open(pid, *args):
            if fail_after is not None and len(opened) >= fail_after:
                raise OSError(errno.EMFILE, 'Too many open files')
            fd = real(pid, *args)
            opened.append(pid)
            return fd
        return opened, mock.patch.object(daemon_module.os, 'pidfd_open', side_effect=pidfd_open)

    def test_a_walk_that_runs_out_of_descriptors_ends_what_it_holds_and_lets_go_of_every_handle(self):
        first, children = self.first_with_children(4)
        before = open_pidfds()
        opened, limit = self.counted_opens(fail_after=2)
        with limit:
            self.daemon.stop(self.run_id, cgroup=self.group)
            answer = launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 5.0)
        self.assertEqual(answer, UNKNOWN)
        self.assertEqual(len(opened), 2)
        self.assertEqual([pid for pid in opened if alive(pid)], [])  # every member it held is ended
        self.assertLess(open_pidfds(), before)  # every handle it held is let go, the first process's too
        self.assertIn('could not be finished', self.daemon.stop_unconfirmed(self.run_id))

    def test_past_the_held_count_stop_opens_no_more_and_ends_what_it_holds(self):
        self.daemon = Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri', held_max=2)
        self.addCleanup(self.daemon.close)
        first, children = self.first_with_children(4)
        opened, count = self.counted_opens()
        with count:
            self.daemon.stop(self.run_id, cgroup=self.group)
            answer = launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 5.0)
        self.assertEqual(answer, UNKNOWN)
        self.assertLessEqual(len(opened), 2)
        self.assertEqual([pid for pid in opened if alive(pid)], [])
        self.assertIn('stop.held_max', self.daemon.stop_unconfirmed(self.run_id))

    def test_a_subreaper_run_member_left_after_its_first_process_is_ended_before_stopped(self):
        first, child = self.first_with_a_child()
        # As the unit's stop ends what is in the unit; the child is elsewhere and outlives it.
        self.manager.stop = lambda unit: (first.kill(), first.wait(10))
        self.daemon.stop(self.run_id, cgroup=self.group)  # the tree is walked before the unit's stop
        self.assertEqual(launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 5.0), EMPTY)
        self.assertFalse(alive(child))

    def test_a_member_that_cannot_be_ended_keeps_the_answer_off_stopped(self):
        first, child = self.first_with_a_child()
        self.manager.stop = lambda unit: (first.kill(), first.wait(10))  # as the unit's stop
        with mock.patch.object(daemon_module.signal, 'pidfd_send_signal'):  # a kill that does not take
            self.daemon.stop(self.run_id, cgroup=self.group)
            self.assertEqual(launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 0.3), UNKNOWN)
        self.assertTrue(alive(child))
        self.assertIn('could not be ended', self.registry.get(self.run_id).detail)

    def mark_channel(self):
        """The daemon's end of a first process's mark channel (credentials passed) and the end a sender holds."""
        receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        receiver.setblocking(False)
        self.addCleanup(sender.close)
        return receiver, sender

    def first_that_marks_and_ends(self, sender):
        """A stand-in first process that sends the clean mark through the end it inherits, then ends."""
        first = subprocess.Popen([sys.executable, '-I', '-S', '-c',
                                  'import socket, sys\ns = socket.socket(fileno=int(sys.argv[1]))\n'
                                  's.send(b"clean\\n")', str(sender.fileno())], pass_fds=[sender.fileno()])
        self.assertEqual(first.wait(10), 0)
        return first

    def test_a_first_process_that_ended_before_it_was_put_on_record_is_on_record_as_gone(self):
        receiver, sender = self.mark_channel()
        first = self.first_that_marks_and_ends(sender)
        self.daemon.record_init(self.run_id, first.pid, '1', self.group, 'subreaper', mark=receiver)
        self.assertEqual(self.registry.run_init(self.run_id), (first.pid, '1', 'subreaper'))
        # Its mark waits on the channel, but a process already gone cannot be proven its sender: not stopped.
        self.assertEqual(self.stop_and_confirm(self.daemon, 5.0), UNKNOWN)

    def test_a_clean_mark_sent_by_another_process_is_not_evidence(self):
        receiver, sender = self.mark_channel()
        self.end_init()
        sender.send(b'clean\n')  # sent by this process, not by the first process
        self.daemon.record_init(self.run_id, self.init.pid, '1', self.group, 'subreaper', mark=receiver)
        self.assertEqual(self.stop_and_confirm(self.daemon, 5.0), UNKNOWN)

    def run_dir(self):
        return launcher.private_dir(self.registry.directory / 'runs' / self.run_id)

    def marking_first(self):
        """A stand-in first process of a subreaper run, on record with its channel bound as a launch binds it. On a
        line on its stdin it sends the clean mark as engine_exec's first process does, waiting for the answer, and
        ends: 0 when the daemon took it, 3 when not."""
        first = subprocess.Popen([sys.executable, '-I', '-S', '-c', MARKER, str(Path(engine_exec.__file__).parent),
                                  str(self.run_dir() / engine_exec.MARK_SOCKET), str(MARK_EVERY_S), str(MARK_FOR_S)],
                                 stdin=subprocess.PIPE)
        self.addCleanup(lambda: (first.poll() is None and first.kill(), first.wait(10)))
        mark = launcher.ProductionLauncher._mark_channel(self.run_dir())
        self.assertIsNotNone(mark)
        self.daemon.record_init(self.run_id, first.pid, daemon_module.proc_start(first.pid), self.group, 'subreaper',
                                mark=mark)
        return first

    def send(self, first):
        first.stdin.write(b'go\n')
        first.stdin.close()
        return first.wait(10)

    def restart(self, between=None):
        """The daemon goes away and another one is started on the same record (``between`` runs in the gap); the
        run does not go away."""
        self.daemon.close()
        self.registry = Registry(self.registry.directory)
        if between is not None:
            between()
        self.daemon = Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri')
        self.addCleanup(self.daemon.close)
        return self.daemon

    def test_after_a_restart_the_clean_mark_of_the_proven_first_process_gives_stopped(self):
        first = self.marking_first()
        restarted = self.restart()
        restarted.sweep()  # binds the channel again at its path
        self.assertEqual(self.send(first), 0)  # the daemon took it: the kernel named the recorded first process
        self.assertEqual(self.stop_and_confirm(restarted, 5.0), EMPTY)

    def test_after_a_restart_a_mark_another_process_sends_is_refused(self):
        first = self.marking_first()
        restarted = self.restart()
        restarted.sweep()
        with self.assertLogs('recursion_core.daemon', 'WARNING') as logs:
            taken = engine_exec.send_mark(str(self.run_dir() / engine_exec.MARK_SOCKET), MARK_EVERY_S, OTHER_FOR_S)
        self.assertFalse(taken)  # sent by this process, not by the run's first process
        self.assertIn('stop_mark_refused: another_sender (run %s, sender %d)' % (self.run_id, os.getpid()),
                      '\n'.join(logs.output))
        first.kill()
        first.wait(10)
        self.assertEqual(self.stop_and_confirm(restarted, 5.0), UNKNOWN)

    def test_a_mark_from_the_first_process_number_with_another_start_time_on_record_is_refused(self):
        first = self.marking_first()
        # The record made to hold another start time for the same process id.
        restarted = self.restart(lambda: self.registry.run_init_put(self.run_id, first.pid, '1', 'subreaper'))
        restarted.sweep()
        with self.assertLogs('recursion_core.daemon', 'WARNING') as logs:
            self.assertEqual(self.send(first), 3)  # not taken
        self.assertIn('stop_mark_refused: start_time (run %s, sender %d)' % (self.run_id, first.pid),
                      '\n'.join(logs.output))
        self.assertEqual(self.stop_and_confirm(restarted, 5.0), UNKNOWN)

    def test_a_link_at_the_channel_path_is_refused_and_the_answer_is_not_stopped(self):
        first = self.marking_first()
        path = self.run_dir() / engine_exec.MARK_SOCKET
        aside = self.run_dir() / 'aside.sock'
        # The channel a daemon could bind again is kept aside, and a link to it stands at its path.
        restarted = self.restart(lambda: (os.rename(path, aside), os.symlink(aside, path)))
        with self.assertLogs('recursion_core.daemon', 'WARNING') as logs:
            restarted.sweep()
        self.assertIn('stop_mark_refused: path_not_a_socket (run %s)' % self.run_id, '\n'.join(logs.output))
        self.assertTrue(path.is_symlink())  # never followed, never replaced
        self.assertEqual(self.send(first), 3)
        self.assertEqual(self.stop_and_confirm(restarted, 5.0), UNKNOWN)

    def test_a_run_folder_open_to_others_is_refused_and_the_answer_is_not_stopped(self):
        first = self.marking_first()
        restarted = self.restart(lambda: os.chmod(self.registry.directory / 'runs' / self.run_id, 0o755))
        with self.assertLogs('recursion_core.daemon', 'WARNING') as logs:
            restarted.sweep()
        self.assertIn('stop_mark_refused: folder_not_owner_only (run %s)' % self.run_id, '\n'.join(logs.output))
        self.assertEqual(self.send(first), 3)
        self.assertEqual(self.stop_and_confirm(restarted, 5.0), UNKNOWN)

    def test_a_first_process_ended_from_inside_the_run_before_stop_is_never_stopped(self):
        first, child = self.first_with_a_child()
        first.kill()  # the run ends its own first process: what it adopted can no longer be followed
        first.wait(10)
        self.assertEqual(self.stop_and_confirm(self.daemon, 5.0), UNKNOWN)
        self.assertEqual(self.registry.get(self.run_id).state, 'unknown')  # never terminated
        words = self.daemon.stop_unconfirmed(self.run_id)
        self.assertIn('could not confirm', words)
        self.assertIn('first process had ended before', words)
        self.assertIn('namespaces', words)  # what the person can do
        self.assertEqual(self.registry.get(self.run_id).detail, words)  # stored whole, not a cut prefix

    def test_a_walk_past_its_bound_is_never_stopped(self):
        self.daemon = Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri', walk_rounds=1)
        self.addCleanup(self.daemon.close)
        pool = [subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(%d)' % STANDIN_LIFE_S])
                for _ in range(GROW_POOL)]
        for member in pool:
            self.addCleanup(lambda m=member: (m.poll() is None and m.kill(), m.wait(10)))
        shown = []

        def children(pid):  # the first process seems to have started one more child before every walk
            if pid != self.init.pid:
                return []
            if len(shown) < len(pool):
                shown.append(pool[len(shown)].pid)
            return list(shown)

        with mock.patch.object(daemon_module, 'proc_children', side_effect=children), self.taken_as_children():
            self.daemon.record_init(self.run_id, self.init.pid, daemon_module.proc_start(self.init.pid), self.group,
                                    'subreaper')
            self.daemon.stop(self.run_id, cgroup=self.group)  # each walk of one round finds a new member
            self.assertEqual(launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 5.0), UNKNOWN)
        self.assertIn('rounds', self.daemon.stop_unconfirmed(self.run_id))
        self.assertNotEqual(self.registry.get(self.run_id).state, 'terminated')

    def test_a_walk_past_its_bound_after_a_walk_that_counted_is_never_stopped(self):
        self.daemon = Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri', walk_rounds=2)
        self.addCleanup(self.daemon.close)
        pool = [subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(%d)' % STANDIN_LIFE_S])
                for _ in range(GROW_POOL)]
        for member in pool:
            self.addCleanup(lambda m=member: (m.poll() is None and m.kill(), m.wait(10)))
        shown = [pool[0].pid]
        grow = []

        def children(pid):  # steady under the Stop; then the first process seems to start one more before every walk
            if pid != self.init.pid:
                return []
            if grow and len(shown) < len(pool):
                shown.append(pool[len(shown)].pid)
            return list(shown)

        with mock.patch.object(daemon_module, 'proc_children', side_effect=children), self.taken_as_children():
            self.daemon.record_init(self.run_id, self.init.pid, daemon_module.proc_start(self.init.pid), self.group,
                                    'subreaper')
            self.manager.stop = lambda unit: grow.append(True)  # from the unit's stop on, every walk finds more
            self.daemon.stop(self.run_id, cgroup=self.group)  # the chase's walk found nothing new
            self.assertEqual(launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 5.0), UNKNOWN)
        self.assertNotEqual(self.registry.get(self.run_id).state, 'terminated')

    def test_a_daemon_started_again_during_stop_ends_what_the_earlier_one_held_and_never_says_stopped(self):
        first, child = self.first_with_a_child()
        self.manager.observe = lambda unit: 'running'  # the unit has not ended when this daemon goes away
        with mock.patch.object(Daemon, '_chase'):  # this daemon goes away after its first walk, before the chase
            self.daemon.stop(self.run_id, cgroup=self.group)  # the walk holds the child
        self.daemon.close()
        first.kill()  # the unit's stop ends the first process while no daemon runs
        first.wait(10)
        del self.manager.observe
        restarted = Daemon(Registry(self.registry.directory), self.manager, boot_id=lambda: 'boot-ri')
        self.addCleanup(restarted.close)
        self.assertTrue(alive(child))
        self.assertEqual(launcher.UnitKillTree(restarted, poll_s=0.05).confirm(self.group, 5.0), UNKNOWN)
        self.assertFalse(alive(child))
        self.assertIn('started again', restarted.stop_unconfirmed(self.run_id))
        self.assertEqual(restarted.registry.get(self.run_id).state, 'unknown')

    LAST_SENTENCE = ('To keep a run\'s processes in its unit, set isolation = "namespaces" under [run] in your '
                     'settings file and start the daemon again.')

    def first_gone_on_a_run_of(self, length):
        """A subreaper run whose id has ``length`` characters and whose first process the run itself ended: its
        Stop's answer and the words stored on its row."""
        run_id = ('r%d-' % length).ljust(length, 'x')
        self.run_id, self.group = run_id, '/user.slice/test/recursion-run-%s.service' % run_id
        self.daemon.start(run_id, ['standin'])
        with mock.patch.object(daemon_module, 'proc_cgroup', return_value=self.group + '/engine'):
            first, child = self.first_with_a_child()
            first.kill()  # the run ends its own first process
            first.wait(10)
            answer = self.stop_and_confirm(self.daemon, 5.0)
        return answer, self.registry.get(run_id).detail

    def test_the_stored_words_end_with_what_the_person_can_do_whatever_the_run_id(self):
        for length in (15, 64):  # 64: the longest run id (RUN_ID)
            with self.subTest(length=length):
                answer, stored = self.first_gone_on_a_run_of(length)
                self.assertEqual(answer, UNKNOWN)
                self.assertEqual(stored, self.daemon.stop_unconfirmed(self.run_id))  # stored whole
                self.assertTrue(stored.endswith(self.LAST_SENTENCE), stored[-160:])
                self.assertIn('and end them yourself.', stored)

    def test_no_reason_pushes_the_words_past_the_row(self):
        whys = (daemon_module.WHY_FIRST_GONE, daemon_module.WHY_RESTART, daemon_module.WHY_UNREAD,
                daemon_module.WHY_UNFROZEN, daemon_module.WHY_BOUND.format(rounds=100000),
                daemon_module.WHY_HELD.format(held=65536),
                daemon_module.WHY_UNENDED.format(left=4096, pids=', '.join(str(n) for n in range(4096))))
        for why in whys:
            with self.subTest(why=why[:40]):
                words = daemon_module.unconfirmed_words(why, 65536)
                self.assertLessEqual(len(words), daemon_module.ROW_DETAIL_MAX)
                self.assertTrue(words.endswith(self.LAST_SENTENCE))
                for gone in ('press Stop', 'Stop again', 'every process of a run', 'set run isolation'):
                    self.assertNotIn(gone, words)
        for why in whys[:-1]:  # every reason but a long list of processes stands whole
            self.assertIn(why, daemon_module.unconfirmed_words(why, 65536))
        self.registry.state(self.run_id, 'unknown', 'y' * (daemon_module.ROW_DETAIL_MAX + 100))
        self.assertEqual(len(self.registry.get(self.run_id).detail), daemon_module.ROW_DETAIL_MAX)

    def test_a_daemon_started_again_keeps_the_first_reason_and_the_answer(self):
        self.daemon = Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri', walk_rounds=1)
        pool = [subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(%d)' % STANDIN_LIFE_S])
                for _ in range(GROW_POOL)]
        for member in pool:
            self.addCleanup(lambda m=member: (m.poll() is None and m.kill(), m.wait(10)))
        shown = []

        def children(pid):  # the first process seems to have started one more child before every walk
            if pid != self.init.pid:
                return []
            if len(shown) < len(pool):
                shown.append(pool[len(shown)].pid)
            return list(shown)

        with mock.patch.object(daemon_module, 'proc_children', side_effect=children), self.taken_as_children():
            self.daemon.record_init(self.run_id, self.init.pid, daemon_module.proc_start(self.init.pid), self.group,
                                    'subreaper')
            self.daemon.stop(self.run_id, cgroup=self.group)
            self.assertEqual(launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 5.0), UNKNOWN)
        first = self.daemon.stop_unconfirmed(self.run_id)
        self.assertIn('rounds', first)
        self.assertEqual(self.registry.get(self.run_id).detail, first)
        self.daemon.close()
        restarted = Daemon(Registry(self.registry.directory), self.manager, boot_id=lambda: 'boot-ri')
        self.addCleanup(restarted.close)
        self.assertEqual(self.stop_and_confirm(restarted, 5.0), UNKNOWN)
        self.assertEqual(restarted.stop_unconfirmed(self.run_id), first)  # not re-worded as a restart
        self.assertEqual(restarted.registry.get(self.run_id).detail, first)

    def test_what_a_stop_holds_is_on_record_with_its_start_time(self):
        first, child = self.first_with_a_child()
        start = daemon_module.proc_start(child)
        self.manager.observe = lambda unit: 'running'
        self.daemon.stop(self.run_id, cgroup=self.group)
        self.assertEqual(self.registry.run_held(self.run_id), [(0, '0'), (child, start)])

    def test_the_walk_bound_is_one_named_value_and_a_daemon_may_take_another(self):
        self.assertEqual(Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri').walk_rounds,
                         daemon_module.WALK_ROUNDS)
        self.assertEqual(Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri', walk_rounds=3).walk_rounds, 3)

    def test_the_held_count_is_one_named_value_and_a_daemon_may_take_another(self):
        self.assertEqual(Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri').held_max,
                         daemon_module.HELD_MAX)
        self.assertEqual(Daemon(self.registry, self.manager, boot_id=lambda: 'boot-ri', held_max=3).held_max, 3)

    def test_runs_that_end_without_a_stop_hold_no_handle(self):
        before = open_pidfds()
        for n in range(LEAK_RUNS):
            first = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(%d)' % STANDIN_LIFE_S])
            self.daemon.record_init('run-leak%d' % n, first.pid, daemon_module.proc_start(first.pid), self.group,
                                    'subreaper')
            first.kill()  # the run ends on its own; no Stop comes
            first.wait(10)
        self.daemon.reconcile(self.run_id)
        self.assertEqual(open_pidfds(), before)

    def test_close_lets_go_of_every_handle(self):
        before = open_pidfds()
        self.record()
        self.assertEqual(open_pidfds(), before + 1)
        self.daemon.close()
        self.assertEqual(open_pidfds(), before)

    def test_an_init_is_put_on_record_only_alive_with_its_start_time_and_inside_the_unit(self):
        with self.assertRaises(OSError):
            self.daemon.record_init(self.run_id, self.init.pid, '1', self.group)
        with mock.patch.object(daemon_module, 'proc_cgroup', return_value='/elsewhere'):
            with self.assertRaises(OSError):
                self.record()
        self.assertIsNone(self.registry.run_init(self.run_id))


    def stranger(self):
        """A process of this case that no process of the run started (this case's own child)."""
        other = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(%d)' % STANDIN_LIFE_S])
        self.addCleanup(lambda: (other.poll() is None and other.kill(), other.wait(10)))
        return other

    def test_a_number_a_member_lists_that_names_no_child_of_the_run_is_neither_paused_nor_ended(self):
        first, child = self.first_with_a_child()
        other = self.stranger()
        self.manager.stop = lambda unit: (first.kill(), first.wait(10))  # as the unit's stop
        real = daemon_module.proc_children

        def children(pid):  # the number read names a process the run did not start, as a number used again does
            return real(pid) + ([other.pid] if pid == first.pid else [])

        with mock.patch.object(daemon_module, 'proc_children', side_effect=children):
            self.daemon.stop(self.run_id, cgroup=self.group)
            answer = launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 5.0)
        self.assertIsNone(other.poll(), 'a process the run did not start was ended')
        self.assertNotEqual(proc_state(other.pid), 'T', 'a process the run did not start was paused')
        self.assertEqual(answer, EMPTY)
        self.assertFalse(alive(child))  # the run's own child is still ended

    def test_what_a_stop_holds_is_on_record_with_the_start_time_it_was_proven_with(self):
        first, child = self.first_with_a_child()
        start = daemon_module.proc_start(child)
        self.manager.observe = lambda unit: 'running'
        real = daemon_module.proc_start
        # A number read again after its process was proven would name another process by then.
        with mock.patch.object(daemon_module, 'proc_start', side_effect=lambda pid: real(pid) if pid == first.pid else '1'):
            self.daemon.stop(self.run_id, cgroup=self.group)
        self.assertEqual(self.registry.run_held(self.run_id), [(0, '0'), (child, start)])

    def test_a_number_used_again_between_the_read_and_the_open_is_neither_paused_nor_ended(self):
        tool = shutil.which('unshare')
        if tool is None:
            self.skipTest('unshare is not on this host')
        script = self.registry.directory.parent / 'reuse.py'
        script.write_text(REUSE % {'life': REUSE_LIFE_S})
        core = str(Path(daemon_module.__file__).parents[2])
        # A user and pid namespace of this case's own: every process in it ends when its first process does, and
        # --kill-child ends that one if unshare goes first.
        done = subprocess.run([tool, '-Urpf', '--mount-proc', '--kill-child', '--', sys.executable, '-I', '-S',
                               str(script), core], capture_output=True, text=True, timeout=REUSE_LIFE_S + 30,
                              check=False)
        if 'REUSE ' not in done.stdout:
            self.skipTest('no user and pid namespace of its own here: %s' % done.stderr.strip()[-300:])
        result = json.loads(done.stdout.split('REUSE ', 1)[1].splitlines()[0])
        self.assertTrue(result['same_number'], result)  # the stranger stood on the very number the walk read
        self.assertEqual((result['paused'], result['ended']), (False, False), result)
        self.assertEqual(result['answer'], EMPTY, result)

    def test_a_held_members_number_used_again_by_a_stranger_leaves_the_strangers_child_alone(self):
        tool = shutil.which('unshare')
        if tool is None:
            self.skipTest('unshare is not on this host')
        script = self.registry.directory.parent / 'reuse_member.py'
        script.write_text(REUSE_MEMBER % {'life': REUSE_LIFE_S})
        core = str(Path(daemon_module.__file__).parents[2])
        # As the case above: a user and pid namespace of this case's own, every process in it ends with it.
        done = subprocess.run([tool, '-Urpf', '--mount-proc', '--kill-child', '--', sys.executable, '-I', '-S',
                               str(script), core], capture_output=True, text=True, timeout=REUSE_LIFE_S + 30,
                              check=False)
        if 'REUSE ' not in done.stdout:
            self.skipTest('no user and pid namespace of its own here: %s' % done.stderr.strip()[-300:])
        result = json.loads(done.stdout.split('REUSE ', 1)[1].splitlines()[0])
        # The stranger stood on the held member's very number, and its child named that number as its parent.
        self.assertTrue(result['same_number'] and result['names_the_member'], result)
        self.assertEqual((result['held'], result['paused'], result['ended']), (False, False, False), result)

    def test_a_run_that_ends_its_own_first_process_with_no_stop_is_never_terminated(self):
        first, child = self.first_with_a_child()
        self.manager.observe = lambda unit: 'empty'  # nothing of the run is left in its unit
        first.kill()  # the run ends its own first process; its child lives on
        first.wait(10)
        self.daemon.sweep()
        row = self.registry.get(self.run_id)
        self.assertTrue(alive(child))
        self.assertEqual((row.state, row.detail),
                         ('unknown', daemon_module.unconfirmed_words(daemon_module.WHY_FIRST_GONE, 0)))
        self.assertEqual(self.stop_and_confirm(self.daemon, 5.0), UNKNOWN)
        self.assertEqual(self.registry.get(self.run_id).state, 'unknown')
        self.assertEqual(self.registry.get(self.run_id).detail, row.detail)  # the not-confirmed words stay

    def test_a_run_whose_first_process_ended_clean_with_no_stop_is_terminated(self):
        first = self.marking_first()
        self.assertEqual(self.send(first), 0)  # taken: it ended on its own with nothing left
        self.manager.observe = lambda unit: 'empty'
        self.daemon.sweep()
        row = self.registry.get(self.run_id)
        self.assertEqual((row.state, row.detail), ('terminated', ''))
        tree = ast.parse(textwrap.dedent(inspect.getsource(Daemon._ended_alone)))
        returns = [node for node in ast.walk(tree) if isinstance(node, ast.Return)
                   and isinstance(node.value, ast.Constant) and node.value.value is True]
        guards = [ast.unparse(node.test) for node in ast.walk(tree) if isinstance(node, ast.If)
                  and returns and returns[0] in node.body]
        # The proven clean mark alone: a first process this daemon did not hear end is no proof (no road is kept).
        self.assertEqual((len(returns), guards), (1, ['self._ended_clean(run_id)']))

    def test_a_first_process_that_ended_while_no_daemon_listened_is_given_that_reason(self):
        first = self.marking_first()
        restarted = self.restart(lambda: self.assertEqual(self.send(first), 3))  # no daemon: its mark is not heard
        restarted.sweep()
        self.assertEqual(self.stop_and_confirm(restarted, 5.0), UNKNOWN)
        stored = restarted.stop_unconfirmed(self.run_id)
        self.assertIn('before this daemon listened for its mark', stored)
        self.assertIn('stop.mark_resend_for_s', stored)
        self.assertNotIn('ended by a process of the run', stored)

    def test_a_first_process_the_units_stop_ended_before_stop_could_chase_is_given_that_reason(self):
        first, child = self.first_with_a_child()
        self.manager.interrupt = mock.Mock(side_effect=OSError(errno.EIO, 'the manager did not answer'))
        self.manager.stop = lambda unit: (first.kill(), first.wait(10))  # the unit's own stop ends the first process
        self.assertEqual(self.stop_and_confirm(self.daemon, 5.0), UNKNOWN)
        words = self.daemon.stop_unconfirmed(self.run_id)
        self.assertIn('before Stop could freeze the unit', words)
        self.assertNotIn('ended by a process of the run', words)
        self.assertEqual(self.registry.get(self.run_id).detail, words)
        self.assertFalse(alive(child))  # what the walk before the stop held is still ended

    def test_the_new_reasons_stand_whole_on_the_row(self):
        for why in (daemon_module.WHY_UNHEARD, daemon_module.WHY_UNCHASED):
            words = daemon_module.unconfirmed_words(why, 65536)
            self.assertIn(why, words)
            self.assertTrue(words.endswith(self.LAST_SENTENCE))

    def test_a_walk_before_the_units_stop_never_counts_where_the_chase_cannot(self):
        first, child = self.first_with_a_child()
        self.manager.interrupt = mock.Mock(side_effect=OSError(errno.EIO, 'the manager did not answer'))
        self.manager.stop = lambda unit: (first.kill(), first.wait(10))
        with mock.patch.object(daemon_module, 'proc_children', return_value=[]):  # its child comes after that walk
            answer = self.stop_and_confirm(self.daemon, 5.0)
        self.assertEqual(answer, UNKNOWN)
        self.assertTrue(alive(child))  # never seen, so never ended: the answer says so

    def stop_with_a_freeze(self, freeze):
        first, child = self.first_with_a_child()
        self.manager.freeze = freeze
        self.manager.stop = lambda unit: (first.kill(), first.wait(10))
        return self.stop_and_confirm(self.daemon, 5.0), self.daemon.stop_unconfirmed(self.run_id) or ''

    def test_a_freeze_that_answers_no_is_never_taken_as_frozen(self):
        answer, words = self.stop_with_a_freeze(mock.Mock(return_value=False))
        self.assertEqual(answer, UNKNOWN)
        self.assertIn('could not be frozen', words)

    def test_a_freeze_that_raises_is_never_taken_as_frozen(self):
        answer, words = self.stop_with_a_freeze(mock.Mock(side_effect=OSError(errno.EBUSY, 'busy')))
        self.assertEqual(answer, UNKNOWN)
        self.assertIn('could not be frozen', words)

    def test_a_not_confirmed_answer_ends_what_it_holds_and_lets_go_of_every_handle(self):
        first, child = self.first_with_a_child()
        self.manager.freeze = mock.Mock(return_value=False)  # not confirmed in the chase, with the child held
        self.manager.observe = lambda unit: 'running'  # no later look ends it: only the answer itself
        self.daemon.stop(self.run_id, cgroup=self.group)
        self.assertFalse(alive(child))
        self.assertNotIn(self.run_id, self.daemon._trees)

@unittest.skipUnless(sys.platform.startswith('linux'), 'namespaces are Linux')
class RunIsolationSettingTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_a_refused_namespace_is_named(self):
        refuse = mock.Mock(side_effect=OSError(errno.EPERM, 'refused'))
        self.assertEqual(engine_exec.enter_namespaces(refuse, lambda bits: errno.EPERM), ('user', 'EPERM'))
        no_pid = (lambda bits: errno.ENOSPC if bits & os.CLONE_NEWPID else 0)
        self.assertEqual(engine_exec.enter_namespaces(refuse, no_pid), ('pid', 'ENOSPC'))

    def test_the_frame_says_whether_the_run_gets_namespaces(self):
        fifo = self.tmp / 'env.fifo'
        os.mkfifo(fifo, 0o600)
        fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, fd)
        payload = json.dumps({'PATH': '/usr/bin'}).encode()
        os.write(fd, engine_exec.ISOLATED_MARK + b'%d\n' % len(payload) + payload)
        self.assertEqual(engine_exec.read_launch(str(fifo)), ({'PATH': '/usr/bin'}, True))
        os.write(fd, b'%d\n' % len(payload) + payload)
        self.assertEqual(engine_exec.read_launch(str(fifo)), ({'PATH': '/usr/bin'}, False))

    def test_a_host_that_refuses_the_user_namespace_gets_a_typed_refusal_and_no_engine(self):
        report = self.tmp / engine_exec.REPORT_FIFO
        os.mkfifo(report, 0o600)
        fd = os.open(report, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, fd)
        ran = self.tmp / 'ran'
        code = ('import errno, sys; sys.path.insert(0, sys.argv[1]); import engine_exec as e\n'
                'def no(*a): raise OSError(errno.EPERM, "refused")\n'
                'e.run_isolated({}, ["/usr/bin/touch", sys.argv[3]], sys.argv[2], unshare=no, probe=lambda b: errno.EPERM)\n')
        done = subprocess.run([sys.executable, '-I', '-S', '-c', code, str(Path(engine_exec.__file__).parent),
                               str(report), str(ran)], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(done.returncode, 127)
        self.assertEqual(os.read(fd, 128), b'refused user EPERM\n')
        self.assertIn('refused the user namespace (EPERM)', done.stderr)
        self.assertFalse(ran.exists())
        process = launcher.ProductionLauncher('claude_code', None, None, self.tmp / 'state', start_timeout_s=1.0)
        os.write(fd, b'refused user EPERM\n')
        with self.assertRaises(contract.RouteError) as caught:
            process._wait_report(fd, 'run-x')
        self.assertEqual((caught.exception.code, caught.exception.detail),
                         (contract.LAUNCH_REFUSED, 'run_isolation_unavailable:user:EPERM'))
        os.write(fd, b'ok 4242 777\n')
        self.assertEqual(process._wait_report(fd, 'run-x'), (4242, '777'))

    def test_the_row_its_values_and_its_words(self):
        self.assertEqual(launcher.RUN_ISOLATION_VALUES, ('namespaces', 'unit_only'))
        with self.assertRaises(ValueError):
            launcher.ProductionLauncher('claude_code', None, None, self.tmp / 'state', run_isolation='off')
        built = launcher.ProductionLauncher('claude_code', None, None, self.tmp / 'state')
        self.assertEqual(built.run_isolation, settings.run_isolation_default())
        self.assertEqual(launcher.run_isolation_status('unit_only'),
                         {'run_isolation': 'unit_only', 'words': launcher.UNIT_ONLY_WORDS + ' ' + launcher.BUS_GAP_WORDS})
        self.assertEqual(launcher.run_isolation_status('namespaces'),
                         {'run_isolation': 'namespaces', 'words': launcher.NAMESPACES_WORDS + ' ' + launcher.BUS_GAP_WORDS})
        words = launcher.run_isolation_words('user', 'EPERM')
        for part in ('refused to create the user namespace (EPERM)', 'run isolation setting "namespaces"',
                     'allow unprivileged user namespaces', '"unit_only"', 'a process the run starts can leave its unit'):
            self.assertIn(part, words)


class GapOpen(AssertionError):
    """A promise of Stop that a known open gap breaks, seen in this run."""


def known_open_gap(why):
    """Mark a live case of a known open gap: Stop answers stopped while a process the run asked for lives.

    The case raises GapOpen where it sees the gap. Under the mark that is a pass, and only that: any other
    failure or error stays red, and a run that no longer sees the gap is red too (then the mark comes off).
    Without the mark GapOpen is an ordinary failure, so taking the mark off turns the run red.
    """
    def mark(case):
        @functools.wraps(case)
        def run(self):
            try:
                case(self)
            except GapOpen:
                return
            self.fail('the known open gap is no longer seen (%s): take the mark off' % why)
        run.known_open_gap = why
        return run
    return mark


OUTSIDE_GAP = ('a unit the run asks the service manager or the message bus to start is not part of the run '
               '(launcher.BUS_GAP_WORDS)')
# The live cases that keep that gap in view: (value of the row, road) -> case name.
OPEN_GAP_CASES = {
    ('namespaces', 'service-manager'): 'test_namespaces_a_unit_asked_of_the_service_manager_outlives_stop',
    ('namespaces', 'message-bus'): 'test_namespaces_a_unit_asked_on_the_message_bus_outlives_stop',
    ('unit_only', 'service-manager'): 'test_unit_only_a_unit_asked_of_the_service_manager_outlives_stop',
    ('unit_only', 'message-bus'): 'test_unit_only_a_unit_asked_on_the_message_bus_outlives_stop',
}


def calls(function):
    """The names ``function`` calls in its own source, each with the line of its first call (read by ast)."""
    found = {}
    for node in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(function)))):
        if isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, 'id', None)
            if name is not None and (name not in found or node.lineno < found[name]):
                found[name] = node.lineno
    return found


# Each sentence of Stop's status words that carries a promise, the value of the row it is shown under, and the
# code that keeps it: (function, the names it must call, in that order).
PROMISES = (
    ('namespaces', 'no process the run starts can leave its unit',
     ((engine_exec.run_first, ('enter_namespaces',)), (engine_exec.enter_namespaces, ('unshare',)))),
    ('namespaces', 'Stop answers stopped only after every one of them has ended',
     ((launcher.UnitKillTree.confirm, ('cgroup_clear',)), (Daemon.cgroup_clear, ('_walk_cgroups', 'init_cleared')))),
    ('unit_only', 'Stop ends what the run started that it can follow, also outside its unit',
     ((engine_exec._first, ('become_subreaper',)), (Daemon.stop, ('_hold_tree', '_reconcile')),
      (Daemon.init_cleared, ('_hold_tree', '_first_gone')), (Daemon._first_gone, ('_tree_cleared',)))),
    ('unit_only', 'It answers stopped only where it can know the whole run',
     ((Daemon._first_gone, ('_carry_unconfirmed', '_tree_cleared', '_ended_clean')),
      (Daemon._chase, ('interrupt', 'freeze', '_hold_tree', 'thaw')),
      (Daemon.init_cleared, ('_init_alive', '_take_mark', '_first_gone')))),
)


@unittest.skipUnless(sys.platform.startswith('linux'), 'the first process is Linux')
class StopWordsTest(unittest.TestCase):
    """What a person reads about Stop: each promise is pinned to the code path that keeps it."""

    def test_each_promise_of_the_status_words_is_kept_by_its_code_path(self):
        for value, promise, paths in PROMISES:
            with self.subTest(promise=promise):
                self.assertIn(promise, launcher.run_isolation_status(value)['words'])
                for function, names in paths:
                    found = calls(function)
                    for name in names:
                        self.assertIn(name, found, '%s no longer calls %s' % (function.__qualname__, name))
                    lines = [found[name] for name in names]
                    self.assertEqual(lines, sorted(lines), '%s calls %s out of order' % (function.__qualname__, names))
        # The cgroup namespace keeps the run in its unit; the pid namespace ends every process of the run with it.
        self.assertLessEqual({'user', 'cgroup', 'pid'}, {name for name, _ in engine_exec.NAMESPACES})

    def test_every_value_says_what_stop_does_not_end_and_what_to_do(self):
        for value in launcher.RUN_ISOLATION_VALUES:
            with self.subTest(value=value):
                self.assertIn(launcher.BUS_GAP_WORDS, launcher.run_isolation_status(value)['words'])
        for part in ('systemd-run --user', 'message bus', 'keeps running after Stop answers stopped',
                     'systemctl --user stop'):
            self.assertIn(part, launcher.BUS_GAP_WORDS)
        # The kind, not one server: any server of the person's that already runs outside the run.
        for part in ('a server of yours that already runs outside the run', 'your service manager',
                     "a terminal multiplexer's server", 'an agent', 'through the server that started it'):
            self.assertIn(part, launcher.BUS_GAP_WORDS)
        unit_only = launcher.run_isolation_status('unit_only')['words']
        for part in ('A process the run starts can leave its unit', launcher.set_isolation_words('namespaces')):
            self.assertIn(part, unit_only)
        self.assertNotIn('can miss', launcher.run_isolation_status('namespaces')['words'])

    def test_stopped_rests_only_on_a_counted_walk_or_the_proven_mark(self):
        tree = ast.parse(textwrap.dedent(inspect.getsource(Daemon._first_gone)))
        returns = [node for node in ast.walk(tree) if isinstance(node, ast.Return)
                   and isinstance(node.value, ast.Constant) and node.value.value is True]
        self.assertEqual(len(returns), 1)
        guards = [node for node in ast.walk(tree) if isinstance(node, ast.If) and returns[0] in node.body]
        self.assertEqual([ast.unparse(node.test) for node in guards],
                         ['run_id in self._walked or self._ended_clean(run_id)'])
        self.assertIn('answers stopped only where it knows the whole run', ' '.join(engine_exec.__doc__.split()))

    def test_the_road_stop_does_not_end_is_kept_in_view_by_marked_live_cases(self):
        marked = {name for name in dir(LiveRunIsolationTest)
                  if getattr(getattr(LiveRunIsolationTest, name), 'known_open_gap', None) == OUTSIDE_GAP}
        self.assertEqual(marked, set(OPEN_GAP_CASES.values()))
        self.assertEqual({value for value, _ in OPEN_GAP_CASES}, set(launcher.RUN_ISOLATION_VALUES))
        readme = Path(launcher.__file__).with_name('README.md').read_text()
        for part in ('known open gap', 'tests/test_run_isolation.py', '`systemd-run'):
            self.assertIn(part, readme)

    def test_a_refusal_names_what_the_host_refused_and_the_way_on(self):
        named = {
            'subreaper': "first process the adopter of the run's orphans (prctl PR_SET_CHILD_SUBREAPER, EPERM)",
            'first': 'first process ended before it was ready',
            'namespaces': 'the four namespaces together',
            'mnt': "mount the run's own /proc",
            'pid': 'refused to create the pid namespace (EPERM)',
        }
        for what, part in named.items():
            with self.subTest(what=what):
                words = launcher.run_isolation_words(what, 'EPERM')
                self.assertIn(part, words)
                self.assertNotIn('%s namespace' % what if what != 'pid' else 'no such words', words)
                self.assertIn('To go on', words)


class RunIsolationDefaultTest(unittest.TestCase):
    """The shipped default of run isolation is said in ONE place, and every caller reads it there; the words that
    say how to set the row set it."""

    VALUES = frozenset(launcher.RUN_ISOLATION_VALUES)

    def test_every_caller_reads_the_one_default(self):
        self.assertEqual(settings.run_isolation_default(), 'unit_only')
        self.assertEqual(settings.DECLARED['run.isolation'].default, settings.run_isolation_default())
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(settings, 'run_isolation_default', return_value='namespaces'):
            self.assertEqual(launcher.run_isolation_status()['run_isolation'], 'namespaces')
            built = launcher.ProductionLauncher('claude_code', None, None, Path(tmp) / 'state')
            self.assertEqual(built.run_isolation, 'namespaces')

    def defaults(self, path):
        """Each place in the module at ``path`` that supplies a run isolation value as a default of its own."""
        tree = ast.parse(path.read_text(encoding='utf-8'))
        value = (lambda node: isinstance(node, ast.Constant) and isinstance(node.value, str)
                 and node.value in self.VALUES)
        found = []
        for node in ast.walk(tree):
            hits = []
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and value(node.value):
                hits.append(node.value)
            elif isinstance(node, ast.arguments):
                hits.extend(d for d in node.defaults + node.kw_defaults if d is not None and value(d))
            elif isinstance(node, ast.IfExp):
                hits.extend(n for n in (node.body, node.orelse) if value(n))
            elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
                hits.extend(n for n in node.values if value(n))
            elif isinstance(node, ast.Call):
                name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, 'id', None)
                hits.extend(k.value for k in node.keywords if k.arg == 'default' and value(k.value))
                at = {'Setting': 2, 'get': 1, 'getattr': 2, 'setdefault': 1, 'pop': 1}.get(name)
                if at is not None and len(node.args) > at and value(node.args[at]):
                    hits.append(node.args[at])
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not (
                    node.name == 'run_isolation_default' and path.name == 'settings.py'):
                hits.extend(n.value for n in ast.iter_child_nodes(node) if isinstance(n, ast.Return) and value(n.value))
                hits.extend(n.value for n in ast.walk(node) if isinstance(n, ast.Return) and value(n.value)
                            and n not in node.body)
            found.extend('%s:%d' % (path.name, hit.lineno) for hit in hits)
        return found

    def test_no_second_default_in_the_code(self):
        root = Path(settings.__file__).parent
        found = []
        for path in sorted(root.rglob('*.py')):
            if 'tests' not in path.relative_to(root).parts:
                found.extend(self.defaults(path))
        self.assertEqual(sorted(set(found)), [], 'a second default of run isolation')
        own = [node for node in ast.walk(ast.parse(Path(settings.__file__).read_text(encoding='utf-8')))
               if isinstance(node, ast.FunctionDef) and node.name == 'run_isolation_default']
        self.assertEqual(len(own), 1)

    def test_the_words_set_the_row_as_they_say(self):
        for value in launcher.RUN_ISOLATION_VALUES:
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp:
                self.assertIn('set isolation = "%s" under [run] in your settings file' % value,
                              launcher.set_isolation_words(value))
                folder = Path(tmp) / 'recursion'
                folder.mkdir(mode=0o700)
                path = folder / 'settings.toml'
                path.write_text('version = 1\n[run]\nisolation = "%s"\n' % value)
                os.chmod(path, 0o600)
                self.assertEqual(settings.load({'XDG_CONFIG_HOME': tmp})['run.isolation'], value)
        self.assertIn(launcher.set_isolation_words('namespaces'), launcher.run_isolation_status('unit_only')['words'])
        self.assertIn('set isolation = "namespaces" under [run] in your settings file', daemon_module.UNCONFIRMED)
        for what in ('subreaper', 'first', 'user'):
            with self.subTest(what=what):
                words = launcher.run_isolation_words(what, 'EPERM')
                self.assertIn('under [run] in your settings file', words)
                self.assertNotIn('set run isolation to', words)
        for value in launcher.RUN_ISOLATION_VALUES:
            with self.subTest(status=value):
                words = launcher.run_isolation_status(value)['words']
                for gone in ('can miss', 'write the mark', 'set run isolation to', 'every process of a run'):
                    self.assertNotIn(gone, words)
        for gone in ('press Stop', 'Stop again', 'every process of a run'):
            self.assertNotIn(gone, daemon_module.UNCONFIRMED)


STANDIN = r'''
import os, signal, sys, time
out, target = sys.argv[1], sys.argv[2]
pid = os.fork()
if pid == 0:
    if os.fork() == 0:
        os.setsid()
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            with open("/sys/fs/cgroup" + target + "/cgroup.procs", "w") as f:
                f.write(str(os.getpid()))
            moved = "moved"
        except OSError as exc:
            moved = "refused:%%d" %% exc.errno
        with open(out + ".tmp", "w") as f:
            f.write("%%d %%s\n" %% (os.getpid(), moved))
        os.rename(out + ".tmp", out)
        time.sleep(%(life)d)
    os._exit(0)
os.waitpid(pid, 0)
time.sleep(%(life)d)
'''


# Test values (named under 'Figures'): a storm keeps at most STORM_KEPT children and forks at most
# STORM_FORKS times; a hop makes at most HOP_GENERATIONS generations. Each ends by itself at UNIT_LIFE_S.
STORM_KEPT = 10
GROW_POOL = 6  # stand-ins a growing first process seems to start, one before each walk
STORM_FORKS = 600
HOP_GENERATIONS = 600
ROADS = r'''
import os, signal, sys, time
out, target, road = sys.argv[1], sys.argv[2], sys.argv[3]
END = time.monotonic() + %(life)d
def report(what):
    with open(out + ".tmp", "w") as f:
        f.write("%%d %%s\n" %% (os.getpid(), what))
    os.rename(out + ".tmp", out)
pid = os.fork()
if pid == 0:
    if os.fork() == 0:
        os.setsid()
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            with open("/sys/fs/cgroup" + target + "/cgroup.procs", "w") as f:
                f.write(str(os.getpid()))
            moved = "moved"
        except OSError as exc:
            moved = "refused:%%d" %% exc.errno
        report(moved)
        if road == "storm":  # a child every 20 ms, the oldest ended past STORM_KEPT
            kids, n = [], 0
            while time.monotonic() < END and n < %(forks)d:
                time.sleep(0.02)
                n += 1
                try:
                    kid = os.fork()
                except OSError:
                    continue
                if kid == 0:
                    time.sleep(max(0.0, END - time.monotonic()))
                    os._exit(0)
                kids.append(kid)
                if len(kids) > %(kept)d:
                    old = kids.pop(0)
                    os.kill(old, signal.SIGKILL)
                    os.waitpid(old, 0)
        elif road == "hop":  # every 50 ms: fork, the parent ends, the child goes on
            n = 0
            while time.monotonic() < END and n < %(generations)d:
                time.sleep(0.05)
                n += 1
                if os.fork() != 0:
                    os._exit(0)
        time.sleep(max(0.0, END - time.monotonic()))
    os._exit(0)
os.waitpid(pid, 0)
if road == "killfirst":
    time.sleep(1.0)
    os.kill(os.getppid(), signal.SIGKILL)  # the run ends its own first process (the same user may)
time.sleep(max(0.0, END - time.monotonic()))
'''


def alive(pid):
    try:
        text = Path(f'/proc/{pid}/stat').read_text()
    except OSError:
        return False
    return text[text.rindex(')') + 2:].split()[0] not in ('Z', 'X')


def manager_running():
    try:
        return subprocess.run(['systemctl', '--user', 'is-system-running'], capture_output=True, text=True,
                              timeout=15, check=False).stdout.strip() in ('running', 'degraded')
    except (OSError, subprocess.SubprocessError):
        return False


# Test value (named under 'Figures'): how long the run may take to ask for its unit, and the ask itself.
ASK_WAIT_S = 15

ASK = r"""
import os, subprocess, sys, time
out, road, unit, tasks, life, sleep, wait = sys.argv[1:8]
if road == "service-manager":
    argv = ["systemd-run", "--user", "--quiet", "--unit=" + unit, "-p", "TasksMax=" + tasks,
            "-p", "RuntimeMaxSec=" + life, "--", sleep, life]
else:  # a raw call on the user's message bus
    argv = ["busctl", "--user", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))", unit, "fail", "3",
            "TasksMax", "t", tasks, "RuntimeMaxUSec", "t", str(int(life) * 1000000),
            "ExecStart", "a(sasb)", "1", sleep, "2", "sleep", life, "false", "0"]
try:
    said = "rc:%d" % subprocess.run(argv, capture_output=True, timeout=int(wait), check=False).returncode
except (OSError, subprocess.SubprocessError) as exc:
    said = "error:" + type(exc).__name__
with open(out + ".tmp", "w") as f:
    f.write(said + "\n")
os.rename(out + ".tmp", out)
time.sleep(int(life))
"""


class BoundedLauncher(launcher.ProductionLauncher):
    def unit_properties(self, run_dir):
        return super().unit_properties(run_dir) + ('TasksMax=%d' % TASKS_MAX, 'RuntimeMaxSec=%d' % UNIT_LIFE_S)


@unittest.skipUnless(LIVE and sys.platform.startswith('linux') and manager_running(),
                     'live cells: set RECURSION_RUN_ISOLATION_CELLS=1 where a systemd --user manager runs')
class LiveRunIsolationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-isolation-', dir=os.environ.get('XDG_RUNTIME_DIR')))
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.manager = launcher.EngineUnitManager()
        self.daemon = Daemon(Registry(self.tmp / 'state'), self.manager)
        self.addCleanup(self.daemon.close)
        self.leftover = None
        self.addCleanup(self.end_leftover)
        tag = secrets.token_hex(4)
        self.side = 'rc-isolation-side-%s.service' % tag
        self.addCleanup(self.stop_unit, self.side)
        subprocess.run(['systemd-run', '--user', '--quiet', '--unit=' + self.side, '-p', 'Delegate=yes',
                        '-p', 'TasksMax=%d' % TASKS_MAX, '-p', 'RuntimeMaxSec=%d' % UNIT_LIFE_S, '--',
                        'sleep', str(UNIT_LIFE_S)], check=True, timeout=15)
        self.side_group = subprocess.run(['systemctl', '--user', 'show', '-p', 'ControlGroup', '--value', '--', self.side],
                                         capture_output=True, text=True, timeout=15, check=True).stdout.strip()
        self.run_id = 'run-iso%s' % tag

    def stop_unit(self, unit):
        subprocess.run(['systemctl', '--user', 'stop', '--', unit], capture_output=True, timeout=30, check=False)
        subprocess.run(['systemctl', '--user', 'reset-failed', '--', unit], capture_output=True, timeout=30, check=False)

    def end_leftover(self):
        if self.leftover and alive(self.leftover):
            os.kill(self.leftover, signal.SIGKILL)  # this case's own grandchild

    def launch(self, run_isolation):
        self.addCleanup(self.stop_unit, f'recursion-run-{self.run_id}.service')
        script = self.tmp / 'standin.py'
        script.write_text(STANDIN % {'life': UNIT_LIFE_S})
        out = self.tmp / 'grandchild'
        ctx = launcher.RunContext(self.run_id)
        with launcher.bound_run(ctx):
            process = BoundedLauncher('claude_code', self.daemon, self.manager, self.tmp / 'state',
                                      run_isolation=run_isolation)(
                [sys.executable, '-I', '-S', str(script), str(out), self.side_group], env={'PATH': '/usr/bin:/bin'})
        self.addCleanup(process.close)
        deadline = time.monotonic() + 15
        while not out.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        inside, moved = out.read_text().split()
        # With no pid namespace of its own the run's pids are the host's.
        self.leftover = self.host_pid(ctx.cgroup, int(inside)) if run_isolation == 'namespaces' else int(inside)
        return ctx.cgroup, moved

    def host_pid(self, group, inside):
        """The grandchild's pid as this case sees it (its pid inside the run is ``inside``)."""
        for directory, _, _ in os.walk('/sys/fs/cgroup' + group):
            for pid in Path(directory, 'cgroup.procs').read_text().split():
                for line in Path(f'/proc/{pid}/status').read_text().splitlines():
                    if line.startswith('NSpid:') and line.split()[-1] == str(inside):
                        return int(pid)
        raise AssertionError('the grandchild is not in the run unit')

    def stop(self, group):
        kill = launcher.UnitKillTree(self.daemon)
        kill.request_stop(group)
        answer = kill.confirm(group, 10.0)
        return answer, alive(self.leftover)

    def test_a_process_of_the_run_cannot_leave_the_unit_and_stopped_follows_its_end(self):
        group, moved = self.launch('namespaces')
        self.assertTrue(moved.startswith('refused:'), moved)
        self.assertEqual(self.stop(group), (EMPTY, False))
        self.assertEqual(self.daemon.registry.get(self.run_id).state, 'terminated')

    def test_under_unit_only_a_process_that_left_the_unit_ends_before_stopped(self):
        group, moved = self.launch('unit_only')
        self.assertEqual(moved, 'moved')  # no namespace: the kernel allows the move
        self.assertNotIn(group, Path(f'/proc/{self.leftover}/cgroup').read_text())
        self.assertEqual(self.stop(group), (EMPTY, False))
        self.assertEqual(self.daemon.registry.get(self.run_id).state, 'terminated')

    def test_a_process_moved_out_from_outside_the_run_still_ends_before_stopped(self):
        group, _ = self.launch('namespaces')
        with open('/sys/fs/cgroup' + self.side_group + '/cgroup.procs', 'w') as f:
            f.write(str(self.leftover))  # as an escape the prevention could not see would
        self.assertNotIn(group, Path(f'/proc/{self.leftover}/cgroup').read_text())
        self.assertEqual(self.stop(group), (EMPTY, False))

    def side_processes(self):
        """Every process in this case's side unit but its own main: what the run moved there."""
        main = int(subprocess.run(['systemctl', '--user', 'show', '-p', 'MainPID', '--value', '--', self.side],
                                  capture_output=True, text=True, timeout=15, check=True).stdout.strip() or 0)
        found = []
        for directory, _, _ in os.walk('/sys/fs/cgroup' + self.side_group):
            try:
                found += [int(p) for p in Path(directory, 'cgroup.procs').read_text().split()]
            except OSError:
                pass
        return [p for p in found if p != main]

    def kill_unit(self, unit):
        subprocess.run(['systemctl', '--user', 'kill', '-s', 'SIGKILL', '--', unit], capture_output=True, timeout=30,
                       check=False)

    def launch_road(self, road):
        self.addCleanup(self.stop_unit, f'recursion-run-{self.run_id}.service')
        self.addCleanup(self.kill_unit, self.side)  # every process the road left in the side unit, by its name
        script = self.tmp / 'roads.py'
        script.write_text(ROADS % {'life': UNIT_LIFE_S, 'kept': STORM_KEPT, 'forks': STORM_FORKS,
                                   'generations': HOP_GENERATIONS})
        out = self.tmp / 'grandchild'
        ctx = launcher.RunContext(self.run_id)
        with launcher.bound_run(ctx):
            process = BoundedLauncher('claude_code', self.daemon, self.manager, self.tmp / 'state',
                                      run_isolation='unit_only')(
                [sys.executable, '-I', '-S', str(script), str(out), self.side_group, road],
                env={'PATH': '/usr/bin:/bin'})
        self.addCleanup(process.close)
        deadline = time.monotonic() + 15
        while not out.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(out.read_text().split()[1], 'moved')
        return ctx.cgroup

    def truth_of(self, answer):
        """Stop's answer, the row, and what still lives in the side unit, read after the answer."""
        time.sleep(0.3)
        return answer, self.daemon.registry.get(self.run_id).state, self.side_processes()

    def test_unit_only_a_storm_outside_the_unit_is_ended_before_stopped(self):
        group = self.launch_road('storm')
        time.sleep(1.0)
        self.assertEqual(self.truth_of(self.stop(group)[0]), (EMPTY, 'terminated', []))

    def test_unit_only_a_process_that_hops_generations_is_ended_before_stopped(self):
        group = self.launch_road('hop')
        time.sleep(1.0)
        self.assertEqual(self.truth_of(self.stop(group)[0]), (EMPTY, 'terminated', []))

    def test_unit_only_a_run_that_ended_its_own_first_process_is_never_stopped(self):
        group = self.launch_road('killfirst')
        first = self.daemon.registry.run_init(self.run_id)[0]
        deadline = time.monotonic() + 15
        while alive(first) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(alive(first))
        answer, row, left = self.truth_of(self.stop(group)[0])
        self.assertEqual((answer, row), (UNKNOWN, 'unknown'), left)
        self.assertIn('could not confirm', self.daemon.stop_unconfirmed(self.run_id))

    def test_unit_only_a_daemon_started_again_during_stop_never_says_stopped_while_a_process_lives(self):
        group, _ = self.launch('unit_only')
        kill = launcher.UnitKillTree(self.daemon)
        kill.request_stop(group)
        self.daemon.close()
        self.daemon = Daemon(Registry(self.tmp / 'state'), self.manager)  # started again during the Stop
        self.addCleanup(self.daemon.close)
        answer = launcher.UnitKillTree(self.daemon).confirm(group, 10.0)
        lives = alive(self.leftover)
        self.assertFalse(answer == EMPTY and lives, 'stopped while a process of the run lives')
        self.assertFalse(self.daemon.registry.get(self.run_id).state == 'terminated' and lives)
        self.assertFalse(lives)  # ended by the daemon that walked, or by the record it left

    def run_script(self, text):
        """Launch a unit_only run whose engine is ``text``; ``(the run's cgroup, the file its helper reports to)``."""
        self.addCleanup(self.stop_unit, f'recursion-run-{self.run_id}.service')
        self.addCleanup(self.kill_unit, self.side)  # every process the script left in the side unit, by its name
        script = self.tmp / 'script.py'
        script.write_text(text % {'life': UNIT_LIFE_S})
        out = self.tmp / 'helper'
        ctx = launcher.RunContext(self.run_id)
        with launcher.bound_run(ctx):
            process = BoundedLauncher('claude_code', self.daemon, self.manager, self.tmp / 'state',
                                      run_isolation='unit_only')(
                [sys.executable, '-I', '-S', str(script), str(out), self.side_group], env={'PATH': '/usr/bin:/bin'})
        self.addCleanup(process.close)
        return ctx.cgroup, out

    def wait_for(self, path, s=15):
        deadline = time.monotonic() + s
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        return path.exists()

    def test_unit_only_a_process_moved_out_in_the_units_stop_window_is_ended_before_stopped(self):
        group, out = self.run_script(LATE)
        self.assertTrue(self.wait_for(Path(str(out) + '.ready')))
        kill = launcher.UnitKillTree(self.daemon)
        kill.request_stop(group)
        answer = kill.confirm(group, 10.0)
        self.assertTrue(self.wait_for(out, 5), 'the helper never reported')
        helper, moved = out.read_text().split()
        self.leftover = int(helper)
        self.assertEqual(moved, 'moved')
        lives = alive(self.leftover)
        self.assertFalse(answer == EMPTY and lives, 'stopped while a process the run started lives')
        self.assertFalse(lives)  # the chase ends it

    def test_unit_only_a_first_process_moved_out_of_the_unit_is_held_and_ended_with_what_shares_its_cgroup(self):
        group, out = self.run_script(FIRST_OUT)
        self.assertTrue(self.wait_for(out))
        member, moved = out.read_text().split()
        self.leftover = int(member)
        self.assertEqual(moved, 'moved')
        first = self.daemon.registry.run_init(self.run_id)[0]
        self.assertNotIn(group, Path(f'/proc/{first}/cgroup').read_text())  # the run moved its first process out
        answer, lives = self.stop(group)
        self.assertEqual((answer, lives, alive(first)), (EMPTY, False, False))

    def test_unit_only_a_clean_mark_the_run_writes_itself_is_never_taken_for_stopped(self):
        group, out = self.run_script(SELF_MARK)
        self.assertTrue(self.wait_for(out))
        self.leftover = int(out.read_text().split()[0])
        first = self.daemon.registry.run_init(self.run_id)[0]
        deadline = time.monotonic() + 15
        while alive(first) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(alive(first))
        answer, lives = self.stop(group)
        self.assertFalse(answer == EMPTY and lives, 'stopped while a process the run started lives')
        self.assertEqual(answer, UNKNOWN)

    def test_unit_only_a_run_whose_first_process_ended_clean_is_stopped(self):
        group, out = self.run_script(CLEAN)
        first = self.daemon.registry.run_init(self.run_id)[0]
        deadline = time.monotonic() + 15
        while alive(first) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(alive(first))  # the engine ended with nothing left: the first process ended on its own
        self.assertEqual(self.stop(group)[0], EMPTY)

    def settled_row(self):
        """The run's row once a sweep finds its unit ended (or ROW_WAIT_S passes), and every state a sweep wrote
        meanwhile, each with whether the member the run moved out lived then."""
        seen = []
        deadline = time.monotonic() + ROW_WAIT_S
        while True:
            self.daemon.sweep()
            row = self.daemon.registry.get(self.run_id)
            seen.append((row.state, bool(self.leftover) and alive(self.leftover)))
            if row.state not in ('running', 'stopping') or time.monotonic() >= deadline:
                return row, seen
            time.sleep(SWEEP_EVERY_S)

    def test_unit_only_a_run_that_ended_its_own_first_process_is_never_terminated_without_a_stop(self):
        group, out = self.run_script(SELF_END)
        self.assertTrue(self.wait_for(out))
        member, moved = out.read_text().split()
        self.leftover = int(member)
        self.assertEqual(moved, 'moved')
        first = self.daemon.registry.run_init(self.run_id)[0]
        deadline = time.monotonic() + 15
        while alive(first) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(alive(first))
        row, seen = self.settled_row()
        self.assertNotIn(('terminated', True), seen, 'the row said the run ended while a process it started lived')
        self.assertTrue(alive(self.leftover))
        self.assertEqual(row.state, 'unknown', seen)
        self.assertTrue(row.detail.startswith(daemon_module.UNCONFIRMED_HEAD), row.detail)
        answer, lives = self.stop(group)
        self.assertEqual((answer, lives), (UNKNOWN, True))
        after = self.daemon.registry.get(self.run_id)
        self.assertEqual((after.state, after.detail), ('unknown', self.daemon.stop_unconfirmed(self.run_id)))

    def test_unit_only_the_row_of_a_run_that_ended_clean_is_terminated_without_a_stop(self):
        group, out = self.run_script(CLEAN)
        first = self.daemon.registry.run_init(self.run_id)[0]
        deadline = time.monotonic() + 15
        while alive(first) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(alive(first))
        row, seen = self.settled_row()
        self.assertEqual((row.state, row.detail), ('terminated', ''), seen)

    def test_unit_only_a_clean_end_while_no_daemon_listened_gets_that_reason_from_stop(self):
        self.daemon.mark_resend_every_s, self.daemon.mark_resend_for_s = RESEND_EVERY_S, RESEND_FOR_S
        group, out = self.run_script(GATED)
        first = self.daemon.registry.run_init(self.run_id)[0]
        self.daemon.close()
        Path(str(out) + '.go').write_text('go')  # the engine ends; its first process sends the mark to no daemon
        time.sleep(RESTART_GAP_S)
        self.daemon = Daemon(Registry(self.tmp / 'state'), self.manager)
        self.addCleanup(self.daemon.close)
        self.assertFalse(alive(first))
        self.daemon.sweep()
        self.assertEqual(self.stop(group)[0], UNKNOWN)
        words = self.daemon.stop_unconfirmed(self.run_id)
        self.assertIn('before this daemon listened for its mark', words)
        self.assertNotIn('ended by a process of the run', words)

    def unheard_end(self, while_no_daemon_ran):
        """A unit_only run moves a member out of its unit and ends its own first process (no mark) without the
        daemon that later looks having heard it: ``while_no_daemon_ran``, the member ends it after the daemon was
        closed; else the engine ends it while the daemon listens, and that daemon is closed before its next look.
        A daemon started again on the same state then sweeps. ``(the run's cgroup, the row it settles on, every
        (state, member alive) a sweep wrote, the new daemon)``."""
        group, out = self.run_script(UNHEARD_END)
        self.assertTrue(self.wait_for(out))
        member, moved = out.read_text().split()
        self.leftover = int(member)
        self.assertEqual(moved, 'moved')
        first = self.daemon.registry.run_init(self.run_id)[0]
        if while_no_daemon_ran:
            self.daemon.close()
            Path(str(out) + '.go').write_text('go')  # the member ends the first process while no daemon runs
        else:
            Path(str(out) + '.end').write_text('end')  # the engine ends its first process while the daemon listens
        deadline = time.monotonic() + SETTLE_WAIT_S
        while alive(first) and time.monotonic() < deadline:
            time.sleep(SETTLE_POLL_S)
        self.assertFalse(alive(first))
        if not while_no_daemon_ran:
            self.daemon.close()  # before its next look
        self.wait_settled()
        self.daemon = Daemon(Registry(self.tmp / 'state'), self.manager)
        self.addCleanup(self.daemon.close)
        row, seen = self.settled_row()
        self.assertTrue(alive(self.leftover))
        return group, row, seen

    def wait_settled(self):
        """Wait until the person's service manager has settled the run's unit after its first process ended: its
        observe answers something other than unknown. Until then a sweep would write that passing unknown, with no
        words, as the row's state, and the case would read it in place of the unit's end. A unit that has not
        settled within SETTLE_WAIT_S fails the case with what was waited for and for how long."""
        unit = 'recursion-run-%s.service' % self.run_id
        deadline = time.monotonic() + SETTLE_WAIT_S
        while self.manager.observe(unit) == 'unknown':
            if time.monotonic() >= deadline:
                self.fail('the service manager did not settle the unit %s within %s s after the run\'s first '
                          'process ended: it still answered unknown (RECURSION_TEST_SETTLE_WAIT_S sets how long '
                          'the case waits)' % (unit, SETTLE_WAIT_S))
            time.sleep(SETTLE_POLL_S)

    def see_it_never_terminated(self, while_no_daemon_ran):
        """The row is never terminated while the member the run moved out lives: it reads unknown with the words of
        a Stop that could not confirm and the reason that the first process ended before this daemon listened; a
        Stop then answers that it could not confirm, and the row keeps those words."""
        group, row, seen = self.unheard_end(while_no_daemon_ran)
        self.assertNotIn(('terminated', True), seen, 'the row said the run ended while a process it started lived')
        self.assertEqual(row.state, 'unknown', seen)
        self.assertEqual(row.detail, daemon_module.unconfirmed_words(daemon_module.WHY_UNHEARD, 0))
        answer, lives = self.stop(group)
        self.assertEqual((answer, lives), (UNKNOWN, True))
        self.assertIn(daemon_module.WHY_UNHEARD, self.daemon.stop_unconfirmed(self.run_id))
        after = self.daemon.registry.get(self.run_id)
        self.assertEqual((after.state, after.detail), ('unknown', self.daemon.stop_unconfirmed(self.run_id)))

    def test_unit_only_a_first_process_the_run_ended_while_no_daemon_ran(self):
        self.see_it_never_terminated(while_no_daemon_ran=True)

    def test_unit_only_a_first_process_the_run_ended_while_a_daemon_listened_that_went_away_before_its_look(self):
        self.see_it_never_terminated(while_no_daemon_ran=False)

    def ask_outside(self, run_isolation, road):
        """Launch a run whose engine asks the person's service manager, by ``road``, for a unit of this case's
        own, then Stop the run. ``(Stop's answer, the asked unit's main pid, whether it lives after Stop)``."""
        outside = 'rc-isolation-out-%s.service' % secrets.token_hex(4)
        self.addCleanup(self.stop_unit, outside)  # this case's own unit, by its exact name
        self.addCleanup(self.stop_unit, f'recursion-run-{self.run_id}.service')
        script, out = self.tmp / 'ask.py', self.tmp / 'asked'
        script.write_text(ASK)
        ctx = launcher.RunContext(self.run_id)
        with launcher.bound_run(ctx):
            process = BoundedLauncher('claude_code', self.daemon, self.manager, self.tmp / 'state',
                                      run_isolation=run_isolation)(
                [sys.executable, '-I', '-S', str(script), str(out), road, outside, str(TASKS_MAX), str(UNIT_LIFE_S),
                 shutil.which('sleep'), str(ASK_WAIT_S)],
                env={'PATH': '/usr/bin:/bin', 'XDG_RUNTIME_DIR': os.environ['XDG_RUNTIME_DIR']})
        self.addCleanup(process.close)
        deadline = time.monotonic() + 2 * ASK_WAIT_S
        while not out.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(out.read_text().strip(), 'rc:0', 'the run could not ask for the unit: the road is shut here')
        main = int(subprocess.run(['systemctl', '--user', 'show', '-p', 'MainPID', '--value', '--', outside],
                                  capture_output=True, text=True, timeout=15, check=True).stdout.strip())
        self.assertTrue(main > 0 and alive(main), 'the asked unit has no live main process')
        kill = launcher.UnitKillTree(self.daemon)
        kill.request_stop(ctx.cgroup)
        answer = kill.confirm(ctx.cgroup, 10.0)
        return answer, main, alive(main)

    def see_the_gap(self, run_isolation, road):
        """The promise: Stop never answers stopped while the process the run asked for lives."""
        answer, main, lives = self.ask_outside(run_isolation, road)
        if answer == EMPTY and lives:
            raise GapOpen('%s, run isolation %r: process %d lives while Stop answers stopped' % (road, run_isolation, main))

    @known_open_gap(OUTSIDE_GAP)
    def test_namespaces_a_unit_asked_of_the_service_manager_outlives_stop(self):
        self.see_the_gap('namespaces', 'service-manager')

    @known_open_gap(OUTSIDE_GAP)
    def test_namespaces_a_unit_asked_on_the_message_bus_outlives_stop(self):
        self.see_the_gap('namespaces', 'message-bus')

    @known_open_gap(OUTSIDE_GAP)
    def test_unit_only_a_unit_asked_of_the_service_manager_outlives_stop(self):
        self.see_the_gap('unit_only', 'service-manager')

    @known_open_gap(OUTSIDE_GAP)
    def test_unit_only_a_unit_asked_on_the_message_bus_outlives_stop(self):
        self.see_the_gap('unit_only', 'message-bus')


# The engine, on the unit's interrupt, forks a helper that takes a session of its own, ignores the interrupt and
# moves itself into the case's side unit: in the unit's stop window, after any walk made before the stop.
LATE = r'''
import os, signal, sys, time
out, target = sys.argv[1], sys.argv[2]
END = time.monotonic() + %(life)d
def on_int(signum, frame):
    if os.fork() == 0:
        os.setsid()
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            with open("/sys/fs/cgroup" + target + "/cgroup.procs", "w") as f:
                f.write(str(os.getpid()))
            moved = "moved"
        except OSError as exc:
            moved = "refused:%%d" %% exc.errno
        with open(out + ".tmp", "w") as f:
            f.write("%%d %%s\n" %% (os.getpid(), moved))
        os.rename(out + ".tmp", out)
        time.sleep(max(0.0, END - time.monotonic()))
        os._exit(0)
    os._exit(0)
signal.signal(signal.SIGINT, on_int)
with open(out + ".ready", "w") as f:
    f.write("ready\n")
time.sleep(max(0.0, END - time.monotonic()))
'''

# The engine starts a member that moves itself into the case's side unit, then writes the clean mark into every file
# of its run's folder it can find and ends the run's first process (its parent's parent is the first process).
SELF_MARK = r'''
import os, signal, sys, time
out, target = sys.argv[1], sys.argv[2]
END = time.monotonic() + %(life)d
pid = os.fork()
if pid == 0:
    if os.fork() == 0:
        os.setsid()
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            with open("/sys/fs/cgroup" + target + "/cgroup.procs", "w") as f:
                f.write(str(os.getpid()))
            moved = "moved"
        except OSError as exc:
            moved = "refused:%%d" %% exc.errno
        with open(out + ".tmp", "w") as f:
            f.write("%%d %%s\n" %% (os.getpid(), moved))
        os.rename(out + ".tmp", out)
        time.sleep(max(0.0, END - time.monotonic()))
    os._exit(0)
os.waitpid(pid, 0)
while not os.path.exists(out):
    time.sleep(0.05)
run_dir = os.path.dirname(os.readlink("/proc/self/fd/1"))
# The mark once in each place the run can write: every file of its folder, and every descriptor of the first process
# it can open through /proc.
for name in set(["first.end"] + os.listdir(run_dir)):
    try:
        with open(os.path.join(run_dir, name), "a") as f:
            f.write("clean\n")
    except OSError:
        pass
first = os.getppid()
try:
    fds = os.listdir("/proc/%%d/fd" %% first)
except OSError:
    fds = []
for fd in fds:
    try:
        if os.readlink("/proc/%%d/fd/%%s" %% (first, fd)).startswith(run_dir):
            continue  # a file of the folder: written above
        os.write(os.open("/proc/%%d/fd/%%s" %% (first, fd), os.O_WRONLY), b"clean\n")
    except OSError:
        pass
# And sent to the daemon's mark channel, whose path the run can reach.
import socket
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    s.sendto(b"clean\n", os.path.join(run_dir, "mark.sock"))
except OSError:
    pass
os.kill(os.getppid(), signal.SIGKILL)
time.sleep(max(0.0, END - time.monotonic()))
'''

class StopSettingsRows(unittest.TestCase):
    """The figures Stop and run isolation rest on are rows of the person's one settings file, and reach the daemon."""

    ROWS = {'stop.walk_rounds': (int, daemon_module.WALK_ROUNDS), 'stop.held_max': (int, daemon_module.HELD_MAX),
            'stop.mark_resend_every_s': (float, daemon_module.MARK_RESEND_EVERY_S),
            'stop.mark_resend_for_s': (float, daemon_module.MARK_RESEND_FOR_S),
            'run.isolation': (str, 'unit_only')}

    def test_each_figure_is_a_row_whose_default_is_the_shipped_value(self):
        for name, (kind, value) in self.ROWS.items():
            with self.subTest(row=name):
                row = settings.DECLARED[name]
                self.assertEqual((row.type, row.default), (kind, value))
                self.assertTrue(row.says)
        self.assertEqual(set(settings.DECLARED['run.isolation'].choices), set(launcher.RUN_ISOLATION_VALUES))

    def test_a_value_from_the_file_is_in_force_and_a_text_outside_the_choices_keeps_the_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / 'recursion'
            folder.mkdir(mode=0o700)
            path = folder / 'settings.toml'
            path.write_text('version = 1\n[stop]\nwalk_rounds = 3\nmark_resend_for_s = 2.5\n'
                            '[run]\nisolation = "namespaces"\n')
            os.chmod(path, 0o600)
            loaded = settings.load({'XDG_CONFIG_HOME': tmp})
            self.assertEqual((loaded['stop.walk_rounds'], loaded['stop.mark_resend_for_s'], loaded['run.isolation']),
                             (3, 2.5, 'namespaces'))
            path.write_text('version = 1\n[run]\nisolation = "containers"\n')
            loaded = settings.load({'XDG_CONFIG_HOME': tmp})
            self.assertEqual(loaded['run.isolation'], 'unit_only')
            self.assertEqual([note.code for note in loaded.notes], [settings.OUT_OF_RANGE])
            self.assertIn("allowed: one of 'unit_only', 'namespaces'", loaded.notes[0].detail)

    def test_the_daemon_start_hands_each_row_to_the_daemon_and_the_launcher(self):
        source = Path(daemon_module.__file__).with_name('__main__.py').read_text()
        calls = {node.func.id: {k.arg: ast.unparse(k.value) for k in node.keywords}
                 for node in ast.walk(ast.parse(source))
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                 and node.func.id in ('Daemon', 'compose_control')}
        self.assertEqual({k: v for k, v in calls['Daemon'].items()},
                         {'walk_rounds': "loaded['stop.walk_rounds']", 'held_max': "loaded['stop.held_max']",
                          'mark_resend_every_s': "loaded['stop.mark_resend_every_s']",
                          'mark_resend_for_s': "loaded['stop.mark_resend_for_s']",
                          'run_isolation': "loaded['run.isolation']"})
        adapter = ast.parse(Path(daemon_module.__file__).with_name('control_adapter.py').read_text())
        launchers = [{k.arg: ast.unparse(k.value) for k in node.keywords} for node in ast.walk(adapter)
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                     and node.func.id == 'ProductionLauncher']
        self.assertEqual(launchers, [{'run_isolation': "getattr(daemon, 'run_isolation', None)"}])
        self.assertIsNone(Daemon.__init__.__defaults__[-1])  # no row given: the launcher's shipped default


# An engine that ends at once with nothing left.
CLEAN = r'''
'''

# A stand-in first process: on a line on stdin it sends the clean mark with engine_exec's own sender, then ends.
MARKER = r'''
import sys
sys.path.insert(0, sys.argv[1])
import engine_exec
sys.stdin.readline()
sys.exit(0 if engine_exec.send_mark(sys.argv[2], float(sys.argv[3]), float(sys.argv[4])) else 3)
'''

# The engine moves the run's first process (its parent) into the case's side unit, then forks a member that moves
# itself there too, takes a session of its own and ignores the interrupt.
FIRST_OUT = r'''
import os, signal, sys, time
out, target = sys.argv[1], sys.argv[2]
END = time.monotonic() + %(life)d
with open("/sys/fs/cgroup" + target + "/cgroup.procs", "w") as f:
    f.write(str(os.getppid()))
if os.fork() == 0:
    os.setsid()
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        with open("/sys/fs/cgroup" + target + "/cgroup.procs", "w") as f:
            f.write(str(os.getpid()))
        moved = "moved"
    except OSError as exc:
        moved = "refused:%%d" %% exc.errno
    with open(out + ".tmp", "w") as f:
        f.write("%%d %%s\n" %% (os.getpid(), moved))
    os.rename(out + ".tmp", out)
    time.sleep(max(0.0, END - time.monotonic()))
    os._exit(0)
time.sleep(max(0.0, END - time.monotonic()))
'''


# Test value (named under 'Figures'): how long the processes of the case in a pid namespace of its own live.
REUSE_LIFE_S = 30


def proc_state(pid):
    """The state letter /proc gives ``pid`` ('T' when stopped), or '' when it is gone."""
    try:
        text = Path(f'/proc/{pid}/stat').read_text()
    except OSError:
        return ''
    return text[text.rindex(')') + 2:].split()[0]


# Pid 1 of a user and pid namespace of the case's own: a stand-in first process of a subreaper run with one child;
# between the walk's read of that child's number and its open, the child is ended and reaped and a process the run
# did not start is placed on the same number (ns_last_pid). The walk is the daemon's own; only the timing is set.
REUSE = r'''
import json, os, signal, subprocess, sys, tempfile, time
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from recursion_core import daemon as d
from recursion_core.daemon import launcher
LIFE = %(life)d
first = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import os, time\np = os.fork()\nif p == 0:\n'
                          '    time.sleep(%(life)d)\n    os._exit(0)\nos.waitpid(p, 0)\ntime.sleep(%(life)d)'])
end = time.monotonic() + 10
while not d.proc_children(first.pid) and time.monotonic() < end:
    time.sleep(0.02)
child = d.proc_children(first.pid)[0]
real = os.pidfd_open
stranger = []


def hooked(pid, *args):
    if pid == child and not stranger:
        os.kill(child, signal.SIGKILL)  # this script's own grandchild; its parent reaps it
        end = time.monotonic() + 5
        while os.path.exists(f'/proc/{child}') and time.monotonic() < end:
            time.sleep(0.01)
        with open('/proc/sys/kernel/ns_last_pid', 'w') as f:
            f.write(str(child - 1))
        stranger.append(subprocess.Popen(['sleep', str(LIFE)]))
    return real(pid, *args)


class Manager:
    recorded_kill_wait_s = 0.5
    def start(self, unit, argv): pass
    def stop(self, unit):
        if first.poll() is None:
            first.kill()
            first.wait(10)
    def observe(self, unit): return 'gone'
    def processes_gone(self, unit): return True
    def owned_units(self): return set()
    def recorded_cgroup_clear(self, unit, group): return True
    def interrupt(self, unit, group, keep): return True
    def freeze(self, group): return True
    def thaw(self, group): pass


daemon = d.Daemon(d.Registry(Path(tempfile.mkdtemp()) / 'state'), Manager(), boot_id=lambda: 'boot-reuse')
run_id, group = 'run-reuse', '/user.slice/test/recursion-run-run-reuse.service'
daemon.start(run_id, ['standin'])
d.proc_cgroup = lambda pid: group + '/engine'
daemon.record_init(run_id, first.pid, d.proc_start(first.pid), group, 'subreaper')
os.pidfd_open = hooked
try:
    daemon.stop(run_id, cgroup=group)
    answer = launcher.UnitKillTree(daemon, poll_s=0.05).confirm(group, 5.0)
finally:
    os.pidfd_open = real
s = stranger[0] if stranger else None
try:
    text = open(f'/proc/{s.pid}/stat').read() if s else ''
    state = text[text.rindex(')') + 2:].split()[0] if text else ''
except OSError:
    state = ''
print('REUSE ' + json.dumps({'same_number': bool(s and s.pid == child), 'paused': state == 'T',
                             'ended': bool(s and s.poll() is not None), 'answer': str(answer)}), flush=True)
for p in [first] + stranger:
    if p.poll() is None:
        p.kill()
    p.wait(10)
daemon.close()
'''


# Pid 1 of a user and pid namespace of the case's own: a stand-in first process of a subreaper run with one child,
# a member the walk holds. When the walk reads that member's children for the second time (a later round), the
# member is ended and reaped by its parent, and a process the run did not start, with a child of its own, is placed
# on the member's number (ns_last_pid): the list read by that number then names the stranger's child, whose parent
# is the member's number. The walk is the daemon's own; only the timing is set. What the daemon signals is read from
# the pidfd it signals through.
REUSE_MEMBER = r'''
import json, os, signal, subprocess, sys, tempfile, time
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from recursion_core import daemon as d
from recursion_core.daemon import launcher
LIFE = %(life)d
first = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import os, time\np = os.fork()\nif p == 0:\n'
                          '    time.sleep(%(life)d)\n    os._exit(0)\nos.waitpid(p, 0)\ntime.sleep(%(life)d)'])
end = time.monotonic() + 10
while not d.proc_children(first.pid) and time.monotonic() < end:
    time.sleep(0.02)
member = d.proc_children(first.pid)[0]
real_children, real_send = d.proc_children, signal.pidfd_send_signal
reads, stranger, kin, sent = [], [], [], []


def gone(pid):
    end = time.monotonic() + 5
    while os.path.exists(f'/proc/{pid}') and time.monotonic() < end:
        time.sleep(0.01)


def children(pid):
    if pid == member:
        reads.append(pid)
        if len(reads) == 2 and not stranger:  # a later round: the member was held and alive when it began
            os.kill(member, signal.SIGCONT)
            os.kill(member, signal.SIGKILL)  # this script's own grandchild; its parent reaps it
            gone(member)
            with open('/proc/sys/kernel/ns_last_pid', 'w') as f:
                f.write(str(member - 1))
            stranger.append(subprocess.Popen(['sh', '-c', 'sleep %%d & wait' %% LIFE]))
            end = time.monotonic() + 5
            while not real_children(stranger[0].pid) and time.monotonic() < end:
                time.sleep(0.01)
            for pid_ in real_children(stranger[0].pid):
                text = open(f'/proc/{pid_}/stat').read()
                kin.append((pid_, int(text[text.rindex(')') + 2:].split()[1]) == member))
    return real_children(pid)


def send(fd, sig, *args):
    for line in open(f'/proc/self/fdinfo/{fd}').read().splitlines():
        if line.startswith('Pid:'):
            sent.append((int(line.split()[1]), sig))
    return real_send(fd, sig, *args)


class Manager:
    recorded_kill_wait_s = 0.5
    def start(self, unit, argv): pass
    def stop(self, unit):
        if first.poll() is None:
            first.kill()
            first.wait(10)
    def observe(self, unit): return 'gone'
    def processes_gone(self, unit): return True
    def owned_units(self): return set()
    def recorded_cgroup_clear(self, unit, group): return True
    def interrupt(self, unit, group, keep): return True
    def freeze(self, group): return True
    def thaw(self, group): pass


daemon = d.Daemon(d.Registry(Path(tempfile.mkdtemp()) / 'state'), Manager(), boot_id=lambda: 'boot-reuse')
run_id, group = 'run-reuse', '/user.slice/test/recursion-run-run-reuse.service'
daemon.start(run_id, ['standin'])
d.proc_cgroup = lambda pid: group + '/engine'
daemon.record_init(run_id, first.pid, d.proc_start(first.pid), group, 'subreaper')
d.proc_children, signal.pidfd_send_signal = children, send
try:
    daemon.stop(run_id, cgroup=group)
    answer = launcher.UnitKillTree(daemon, poll_s=0.05).confirm(group, 5.0)
finally:
    d.proc_children, signal.pidfd_send_signal = real_children, real_send
s = stranger[0] if stranger else None
child, names = kin[0] if kin else (None, False)


def lives(pid):
    try:
        text = open(f'/proc/{pid}/stat').read()
    except OSError:
        return False
    return text[text.rindex(')') + 2:].split()[0] not in ('Z', 'X')


held = [pid for pid, _ in daemon.registry.run_held(run_id)]
print('REUSE ' + json.dumps({'same_number': bool(s and s.pid == member), 'names_the_member': names,
                             'held': child in held, 'paused': (child, signal.SIGSTOP) in sent,
                             'ended': (child, signal.SIGKILL) in sent or not (child and lives(child)),
                             'answer': str(answer), 'reads': len(reads)}), flush=True)
for p in [first] + stranger:
    if p.poll() is None:
        p.kill()
    p.wait(10)
if child and os.path.exists(f'/proc/{child}'):
    os.kill(child, signal.SIGKILL)  # this script's own grandchild
daemon.close()
'''


# Test values (named under 'Figures'): how long a sweep loop looks for the row of a run that ended, how often it
# sweeps, and the resend timing and the gap of the case whose first process ends while no daemon runs.
ROW_WAIT_S = 15
SWEEP_EVERY_S = 0.2
RESEND_EVERY_S, RESEND_FOR_S, RESTART_GAP_S = 0.2, 1.0, 3.0


# The engine starts a member that moves itself into the case's side unit, then ends the run's first process (its
# parent) and itself: nothing of the run is left in its unit, and the member lives outside it.
SELF_END = r'''
import os, signal, sys, time
out, target = sys.argv[1], sys.argv[2]
END = time.monotonic() + %(life)d
if os.fork() == 0:
    os.setsid()
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        with open("/sys/fs/cgroup" + target + "/cgroup.procs", "w") as f:
            f.write(str(os.getpid()))
        moved = "moved"
    except OSError as exc:
        moved = "refused:%%d" %% exc.errno
    with open(out + ".tmp", "w") as f:
        f.write("%%d %%s\n" %% (os.getpid(), moved))
    os.rename(out + ".tmp", out)
    time.sleep(max(0.0, END - time.monotonic()))
    os._exit(0)
while not os.path.exists(out) and time.monotonic() < END:
    time.sleep(0.05)
os.kill(os.getppid(), signal.SIGKILL)
'''

# The engine starts a member that moves itself into the case's side unit. When a file '.go' appears beside the
# one it reports to, the member ends the run's first process; when a file '.end' appears, the engine ends it.
UNHEARD_END = r'''
import os, signal, sys, time
out, target = sys.argv[1], sys.argv[2]
END = time.monotonic() + %(life)d
first = os.getppid()
if os.fork() == 0:
    os.setsid()
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        with open("/sys/fs/cgroup" + target + "/cgroup.procs", "w") as f:
            f.write(str(os.getpid()))
        moved = "moved"
    except OSError as exc:
        moved = "refused:%%d" %% exc.errno
    with open(out + ".tmp", "w") as f:
        f.write("%%d %%s\n" %% (os.getpid(), moved))
    os.rename(out + ".tmp", out)
    while not os.path.exists(out + ".go") and time.monotonic() < END:
        time.sleep(0.05)
    if os.path.exists(out + ".go"):
        os.kill(first, signal.SIGKILL)
    time.sleep(max(0.0, END - time.monotonic()))
    os._exit(0)
while not os.path.exists(out + ".end") and time.monotonic() < END:
    time.sleep(0.05)
if os.path.exists(out + ".end"):
    os.kill(first, signal.SIGKILL)
time.sleep(max(0.0, END - time.monotonic()))
'''

# An engine that ends with nothing left once a file appears beside the one it is given.
GATED = r'''
import os, sys, time
out = sys.argv[1]
END = time.monotonic() + %(life)d
while not os.path.exists(out + ".go") and time.monotonic() < END:
    time.sleep(0.05)
'''


# Test values (named under 'Figures'): how long the tool stand-in sleeps, and how long its cleanup takes.
FORWARD_TOOL_LIFE_S = 8
FORWARD_CLEANUP_S = 0.5

TOOL = r"""
import signal, sys, time
log = sys.argv[1]
def note(s):
    with open(log, "a") as f:
        f.write(s + "\n")
n = [0]
default = signal.getsignal(signal.SIGINT)
def count(signum, frame):
    n[0] += 1
    note("sigint %%d" %% n[0])
    default(signum, frame)
signal.signal(signal.SIGINT, count)
note("ready")
try:
    time.sleep(%(life)d)
    note("slept through")
except KeyboardInterrupt:
    note("cleanup start")
    try:
        time.sleep(%(cleanup)s)  # a tool writing its state down after the first interrupt
        note("cleanup done")
    except KeyboardInterrupt:
        note("cleanup cut off")
"""

MANAGER = r"""
import os, signal, subprocess, sys
# Stands in for the unit's manager: starts engine_exec as its child and, on SIGUSR1, sends SIGINT to every
# pid in the file it was given, as a stop under KillMode=control-group does.
pids, argv = sys.argv[1], sys.argv[2:]
def stop(*_):
    for pid in open(pids).read().split():
        try:
            os.kill(int(pid), signal.SIGINT)
        except OSError:
            pass
signal.signal(signal.SIGUSR1, stop)
sys.exit(subprocess.Popen(argv).wait())
"""


@unittest.skipUnless(sys.platform.startswith('linux'), 'the first process is Linux')
class OneInterruptTest(unittest.TestCase):
    """At the process level, no unit: every process is this case's own and ends by itself."""

    def launch(self, isolated):
        tmp = Path(tempfile.mkdtemp(prefix='rc-forward-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / 'tool.py').write_text(TOOL % {'life': FORWARD_TOOL_LIFE_S, 'cleanup': FORWARD_CLEANUP_S})
        (tmp / 'manager.py').write_text(MANAGER)
        self.log, self.pids = tmp / 'log', tmp / 'pids'
        fds = []
        for name in ('env.fifo', engine_exec.REPORT_FIFO):
            os.mkfifo(tmp / name, 0o600)
            fds.append(os.open(tmp / name, os.O_RDWR | os.O_NONBLOCK))
            self.addCleanup(os.close, fds[-1])
        payload = json.dumps({'PATH': '/usr/bin:/bin'}).encode()
        os.write(fds[0], (engine_exec.ISOLATED_MARK if isolated else b'') + b'%d\n' % len(payload) + payload)
        self.manager = subprocess.Popen([sys.executable, '-I', '-S', str(tmp / 'manager.py'), str(self.pids),
                                         sys.executable, '-I', '-S', engine_exec.__file__, str(tmp / 'env.fifo'), '--',
                                         sys.executable, '-I', '-S', str(tmp / 'tool.py'), str(self.log)])
        self.addCleanup(lambda: (self.manager.poll() is None and self.manager.kill(), self.manager.wait(10)))
        deadline = time.monotonic() + STANDIN_LIFE_S
        report = b''
        while not report.endswith(b'\n') and time.monotonic() < deadline:
            try:
                report += os.read(fds[1], 128)
            except BlockingIOError:
                time.sleep(0.02)
        while (not self.log.exists() or 'ready' not in self.log.read_text()) and time.monotonic() < deadline:
            time.sleep(0.02)
        first = int(report.split()[1])
        main = daemon_module.proc_children(self.manager.pid)[0]
        engine = daemon_module.proc_children(first)[0]
        return main, first, engine

    def notes(self):
        self.assertEqual(self.manager.wait(STANDIN_LIFE_S), 0)  # the tool's own end after its cleanup
        return [line for line in self.log.read_text().splitlines() if line != 'ready']

    def one_interrupt_under_a_stop_of_the_whole_unit(self, isolated):
        main, first, engine = self.launch(isolated)
        self.pids.write_text('%d %d %d' % (main, first, engine))
        self.manager.send_signal(signal.SIGUSR1)
        self.assertEqual(self.notes(), ['sigint 1', 'cleanup start', 'cleanup done'])

    def an_interrupt_to_the_main_alone_reaches_the_engine(self, isolated):
        main, _, _ = self.launch(isolated)
        os.kill(main, signal.SIGINT)  # this case is not the manager that started the main
        self.assertEqual(self.notes(), ['sigint 1', 'cleanup start', 'cleanup done'])

    def test_unit_only_a_stop_of_the_whole_unit_gives_the_engine_one_interrupt(self):
        self.one_interrupt_under_a_stop_of_the_whole_unit(False)

    def test_unit_only_an_interrupt_to_the_main_alone_is_forwarded(self):
        self.an_interrupt_to_the_main_alone_reaches_the_engine(False)

    @unittest.skipUnless(LIVE, 'namespaces: set RECURSION_RUN_ISOLATION_CELLS=1 where unprivileged namespaces work')
    def test_namespaces_a_stop_of_the_whole_unit_gives_the_engine_one_interrupt(self):
        self.one_interrupt_under_a_stop_of_the_whole_unit(True)

    @unittest.skipUnless(LIVE, 'namespaces: set RECURSION_RUN_ISOLATION_CELLS=1 where unprivileged namespaces work')
    def test_namespaces_an_interrupt_to_the_main_alone_is_forwarded(self):
        self.an_interrupt_to_the_main_alone_reaches_the_engine(True)


if __name__ == '__main__':
    unittest.main()
