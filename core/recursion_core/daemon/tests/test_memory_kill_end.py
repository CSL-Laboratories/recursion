"""A run in whose cgroup the kernel counted a memory kill never reads as a plain end.

The real case makes a transient user unit exactly as the engine launcher makes it
(``launcher.EngineUnitManager``: ``KillMode=control-group``, ``Delegate=yes``, ``RemainAfterExit=yes`` and
the Stop properties), with a small ``MemoryMax`` added by the test only. The unit's main process forks one
child that takes memory until the kernel ends it, then exits 0, and systemd's own Result for the unit is
``success``. It is skipped, with its reason, where no user manager answers. The stand-in cases need no
systemd: the manager's calls and the cgroup files are stand-ins in a temporary folder.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from recursion_core.daemon import TERMINAL, Daemon, Registry
from recursion_core.daemon import launcher

KILL_WORDS = 'a process of this run was ended by the system for lack of memory'
UNKNOWN_WORDS = 'the memory kill count could not be read'
BOOT = 'boot-memory-kill'

# The unit's main process: one child takes memory until the kernel ends it; the main process lives on and
# exits 0. Measured on the build host: the child is killed by signal 9 and systemd's Result is success.
HUNGRY = r'''
import os, time
pid = os.fork()
if pid == 0:
    held = []
    for _ in range(64):
        held.append(b"\x01" * (8 << 20))
        time.sleep(0.01)
    os._exit(0)
os.waitpid(pid, 0)
os._exit(0)
'''


def user_manager_answers():
    if not sys.platform.startswith('linux'):
        return False
    if shutil.which('systemd-run') is None or shutil.which('journalctl') is None:
        return False
    try:
        state = subprocess.run(['systemctl', '--user', 'is-system-running'], capture_output=True, text=True,
                               timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return False
    return state in ('running', 'degraded')


@unittest.skipUnless(user_manager_answers(),
                     'needs a systemd --user manager that answers, with systemd-run and journalctl; none here')
class RealUnitMemoryKillTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-memory-kill-'))
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = self.tmp / 'state'
        self.manager = launcher.EngineUnitManager()
        self.daemon = Daemon(Registry(self.state), self.manager, boot_id=lambda: BOOT)
        self.addCleanup(self.daemon.close)

    def test_a_kill_in_the_run_is_said_although_systemd_says_success(self):
        run_id = 'memkill-%d-%d' % (os.getpid(), time.monotonic_ns() % 1000000)
        unit = f'recursion-run-{run_id}.service'
        self.addCleanup(subprocess.run, ['systemctl', '--user', 'stop', '--', unit], capture_output=True,
                        check=False, timeout=30)
        (self.state / 'runs' / run_id).mkdir(parents=True, mode=0o700)  # the launcher makes one for every run
        script = self.tmp / 'hungry.py'
        script.write_text(HUNGRY)
        # The test's own bound, so the kernel ends the child quickly; master's launch adds none of these.
        self.manager.prepare(unit, properties=('MemoryMax=64M', 'MemorySwapMax=0', 'TasksMax=16',
                                               'RuntimeMaxSec=60'))
        self.daemon.start(run_id, [sys.executable, '-I', '-S', str(script)])
        deadline = time.monotonic() + 60
        run = self.daemon.registry.get(run_id)
        while run.state not in TERMINAL and time.monotonic() < deadline:
            time.sleep(0.1)
            run = self.daemon.reconcile(run_id)
        self.assertEqual(run.state, 'terminated', run.detail)
        shown = subprocess.run(['systemctl', '--user', 'show', '--property=Result,ExecMainStatus', '--', unit],
                               capture_output=True, text=True, timeout=30).stdout
        self.assertIn('Result=success', shown)  # what systemd itself says of this run
        self.assertIn('ExecMainStatus=0', shown)
        self.assertIn(KILL_WORDS, run.detail)
        self.assertIn("the run's own exit was 0", run.detail)
        record = json.loads((self.state / 'runs' / run_id / 'end.json').read_text())
        self.assertEqual(record['end_cause'], 'memory_kill')
        self.assertGreaterEqual(record['memory_kills'], 1)
        self.assertIsNone(record['memory_kills_unknown'])
        self.assertEqual(record['unit_result'], 'success')


class StandInManager(launcher.EngineUnitManager):
    """The engine unit manager with its systemctl and journalctl calls answered from a table."""

    def __init__(self, root, *, show='', journal_any='', journal_kills='', refuse=None):
        super().__init__(root)
        self.show, self.journal_any, self.journal_kills, self.refuse = show, journal_any, journal_kills, refuse
        self.calls = []

    def _call(self, argv):
        self.calls.append(list(argv))
        if argv[0] == 'journalctl':
            if self.refuse is not None:
                raise self.refuse
            if any(arg.startswith('MESSAGE_ID=') for arg in argv):
                return self.journal_kills
            return self.journal_any
        return self.show


ENDED_SHOW = 'LoadState=loaded\nResult=success\nExecMainCode=1\nExecMainStatus=0\nControlGroup=\n'
STARTED = 'Started recursion-run-r1.service - a run.\n'
KILLED = 'recursion-run-r1.service: A process of this unit has been killed by the OOM killer.\n'


@unittest.skipUnless(os.name == 'posix', 'the engine unit manager is Linux only')
class ReadEndTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='rc-memory-kill-cg-'))
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_systemds_record_of_a_kill_is_counted_after_the_cgroup_is_gone(self):
        manager = StandInManager(self.root, show=ENDED_SHOW, journal_any=STARTED, journal_kills=KILLED * 2)
        end = manager.read_end('recursion-run-r1.service')
        self.assertEqual(end['memory_kills'], 2)
        self.assertIsNone(end['memory_kills_unknown'])
        self.assertEqual(end['unit_result'], 'success')
        self.assertEqual(end['exit'], '0')
        asked = [call for call in manager.calls if call[0] == 'journalctl']
        self.assertTrue(asked and all('USER_UNIT=recursion-run-r1.service' in call for call in asked), asked)

    def test_the_cgroups_own_count_is_read_where_it_still_stands(self):
        group = '/app.slice/recursion-run-r1.service'
        (self.root / group.lstrip('/')).mkdir(parents=True)
        (self.root / group.lstrip('/') / 'memory.events').write_text(
            'low 0\nhigh 0\nmax 40\noom 3\noom_kill 3\noom_group_kill 0\n')
        show = ENDED_SHOW.replace('ControlGroup=\n', f'ControlGroup={group}\n')
        manager = StandInManager(self.root, show=show, journal_any=STARTED, journal_kills=KILLED)
        self.assertEqual(manager.read_end('recursion-run-r1.service')['memory_kills'], 3)

    def test_a_journal_with_no_entry_of_the_run_gives_no_count(self):
        manager = StandInManager(self.root, show=ENDED_SHOW, journal_any='', journal_kills='')
        end = manager.read_end('recursion-run-r1.service')
        self.assertIsNone(end['memory_kills'])
        self.assertIn('no entry of this run', end['memory_kills_unknown'])

    def test_a_journal_that_cannot_be_read_gives_no_count(self):
        manager = StandInManager(self.root, show=ENDED_SHOW, refuse=FileNotFoundError(2, 'journalctl'))
        end = manager.read_end('recursion-run-r1.service')
        self.assertIsNone(end['memory_kills'])
        self.assertIn('could not be read', end['memory_kills_unknown'])

    def test_a_main_process_ended_by_a_signal_is_named(self):
        show = ENDED_SHOW.replace('Result=success', 'Result=signal').replace('ExecMainCode=1', 'ExecMainCode=2')
        show = show.replace('ExecMainStatus=0', 'ExecMainStatus=9')
        manager = StandInManager(self.root, show=show, journal_any=STARTED, journal_kills=KILLED)
        end = manager.read_end('recursion-run-r1.service')
        self.assertEqual((end['unit_result'], end['exit'], end['memory_kills']), ('signal', 'signal 9', 1))


class EndedManager:
    """A service manager whose one unit has ended, and which reads that end as ``end`` says."""

    def __init__(self, end):
        self.end = end

    def start(self, unit, argv):
        pass

    def stop(self, unit):
        pass

    def observe(self, unit):
        return 'empty'

    def processes_gone(self, unit):
        return True

    def owned_units(self):
        return set()

    def read_end(self, unit):
        return dict(self.end)


@unittest.skipUnless(os.name == 'posix', 'the daemon is Linux only')
class DaemonEndTest(unittest.TestCase):
    def ended(self, end, *, run_dir=True):
        tmp = Path(tempfile.mkdtemp(prefix='rc-memory-kill-d-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        daemon = Daemon(Registry(tmp / 'state'), EndedManager(end), boot_id=lambda: BOOT)
        self.addCleanup(daemon.close)
        if run_dir:
            (tmp / 'state' / 'runs' / 'r1').mkdir(parents=True, mode=0o700)
        run = daemon.start('r1', ['engine'])
        record = tmp / 'state' / 'runs' / 'r1' / 'end.json'
        return run, (json.loads(record.read_text()) if record.exists() else None)

    def test_a_counted_kill_is_named_and_recorded(self):
        run, record = self.ended({'unit_result': 'success', 'exit': '0', 'memory_kills': 2,
                                  'memory_kills_unknown': None})
        self.assertEqual(run.state, 'terminated')
        self.assertIn(KILL_WORDS + ' (2 processes)', run.detail)
        self.assertIn("the run's own exit was 0", run.detail)
        self.assertEqual((record['end_cause'], record['memory_kills'], record['unit_result']),
                         ('memory_kill', 2, 'success'))

    def test_a_count_that_could_not_be_read_is_said_and_is_not_a_kill(self):
        run, record = self.ended({'unit_result': 'success', 'exit': '0', 'memory_kills': None,
                                  'memory_kills_unknown': 'the journal holds no entry of this run'})
        self.assertIn(UNKNOWN_WORDS, run.detail)
        self.assertIn('the journal holds no entry of this run', run.detail)
        self.assertNotIn(KILL_WORDS, run.detail)
        self.assertEqual((record['end_cause'], record['memory_kills']), ('ended', None))
        self.assertEqual(record['memory_kills_unknown'], 'the journal holds no entry of this run')

    def test_no_kill_leaves_the_end_as_it_was(self):
        run, record = self.ended({'unit_result': 'success', 'exit': '0', 'memory_kills': 0,
                                  'memory_kills_unknown': None})
        self.assertEqual((run.state, run.detail), ('terminated', ''))
        self.assertEqual(record['end_cause'], 'ended')

    def test_a_run_without_its_own_directory_keeps_its_end_in_the_detail(self):
        run, record = self.ended({'unit_result': 'success', 'exit': '0', 'memory_kills': 1,
                                  'memory_kills_unknown': None}, run_dir=False)
        self.assertIn(KILL_WORDS, run.detail)
        self.assertIsNone(record)


if __name__ == '__main__':
    unittest.main()
