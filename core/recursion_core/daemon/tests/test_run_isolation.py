"""Stop answers 'stopped' only once what the run started and Stop can follow is gone (run isolation).

What it cannot follow is named: under 'unit_only' a process moved out of the unit after Stop last looked
while the first process lived; under both values a process the run asked the person's service manager or
message bus to start (live cases marked as a known open gap).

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
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

from recursion_core import daemon as daemon_module
from recursion_core.control import api as control_api
from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
from recursion_core.daemon import Daemon, Registry, engine_exec, launcher
from recursion_core.routes import contract

# Test values (named under 'Figures'): how long a stand-in lives, the kill wait of the fake manager,
# the process count and lifetime of each live unit.
STANDIN_LIFE_S = 60
FAKE_KILL_WAIT_S = 0.5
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

    def test_a_subreaper_run_member_left_after_its_first_process_is_ended_before_stopped(self):
        first, child = self.first_with_a_child()
        self.daemon.stop(self.run_id, cgroup=self.group)  # the tree is walked before the unit's stop
        first.kill()  # as the unit's stop ends what is in the unit; the child is elsewhere
        first.wait(10)
        self.assertTrue(alive(child))
        self.assertEqual(launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 5.0), EMPTY)
        self.assertFalse(alive(child))

    def test_a_member_that_cannot_be_ended_keeps_the_answer_off_stopped(self):
        first, child = self.first_with_a_child()
        self.daemon.stop(self.run_id, cgroup=self.group)
        first.kill()
        first.wait(10)
        with mock.patch.object(daemon_module.signal, 'pidfd_send_signal'):  # a kill that does not take
            self.assertEqual(launcher.UnitKillTree(self.daemon, poll_s=0.05).confirm(self.group, 0.3), UNKNOWN)
        self.assertTrue(alive(child))

    def test_a_first_process_that_ended_before_it_was_put_on_record_is_on_record_as_gone(self):
        self.end_init()
        self.daemon.record_init(self.run_id, self.init.pid, '1', self.group, 'subreaper')
        self.assertEqual(self.registry.run_init(self.run_id), (self.init.pid, '1', 'subreaper'))
        self.assertEqual(self.stop_and_confirm(self.daemon, 5.0), EMPTY)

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
        self.assertEqual(built.run_isolation, launcher.RUN_ISOLATION)
        self.assertEqual(launcher.run_isolation_status('unit_only'),
                         {'run_isolation': 'unit_only', 'words': launcher.UNIT_ONLY_WORDS + ' ' + launcher.BUS_GAP_WORDS})
        self.assertEqual(launcher.run_isolation_status('namespaces'),
                         {'run_isolation': 'namespaces', 'words': launcher.NAMESPACES_WORDS + ' ' + launcher.BUS_GAP_WORDS})
        words = launcher.run_isolation_words('user', 'EPERM')
        for part in ('refused to create the user namespace (EPERM)', 'run isolation setting "namespaces"',
                     'allow unprivileged user namespaces', '"unit_only"', 'Stop can miss a process the run moves out of its unit'):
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
      (Daemon.init_cleared, ('_hold_tree', '_tree_cleared')))),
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
        unit_only = launcher.run_isolation_status('unit_only')['words']
        for part in ('It can miss a process the run moved out of its unit', 'set run isolation to "namespaces"'):
            self.assertIn(part, unit_only)
        self.assertNotIn('can miss', launcher.run_isolation_status('namespaces')['words'])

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
