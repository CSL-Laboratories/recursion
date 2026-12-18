"""The plugin host's start as the daemon makes it, and the daemon's side of a host that gives no answer.

The core's folder is handed to a host as an argument and never taken from its environment; a restart that could not
find the host's own code, or keep its channel, says so on the channel; inherited descriptors are closed whatever the
limit; a call that gets no answer returns within its own deadline; each start loads its own caller's package; a channel
at any descriptor number is waited on; a property a host unit cannot carry is refused by name.

No systemd unit and no user manager is used. Every host these tests start is a child process or a thread of the test
itself, started by a stand-in for the user manager, in a temporary folder the test made; each test has a hard count on
the hosts it may start and a time each child may run, and ends every child it started.
"""
from __future__ import annotations

import base64
import errno
try:
    import fcntl
except ImportError:
    fcntl = None
import inspect
import json
import logging
import os
from pathlib import Path
try:
    import resource
except ImportError:
    resource = None
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import venv

from recursion_core import plugin_host
from recursion_core.control_transport.framing import HEADER
from recursion_core.daemon import host_units, launcher
from recursion_core.daemon.tests import test_adv2_realgil as realgil
from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.limits import ARTIFACT
from recursion_core.plugin_security.tests.support import manifest_bytes

LINUX = sys.platform.startswith('linux')
CORE = Path(__file__).resolve().parents[3]
# A free-threaded build runs the host with its lock check on; a build with the lock can only run it with the check off.
GIL_CHECK = 'on' if not getattr(sys, '_is_gil_enabled', lambda: True)() else 'off'
HOSTS_PER_TEST = 4      # the hard count on the hosts one test may start
CHILD_LIMIT_S = 60      # the longest a child of these tests may run before it is ended
JOIN_S = 5              # how long a test waits on a thread of its own that must have ended long before
HIGH_FD_HELD = 1100     # descriptors held so that the channel gets a number of 1024 or more
RESTARTED = '--restarted-once'
HELLO = {'type': 'hello', 'channel': hc.CHANNEL}
BYE = {'type': 'bye', 'reason': 'done'}
POLITE = b'def operator(command):\n    return {"echo": command}\n'
WHERE = b'''
import sys

def operator(command):
    return {"core": sys.modules["recursion_core"].__file__, "argv_tail": sys.orig_argv[-2:], "path0": sys.path[0]}
'''
LAST_WORD = b'import sys\n\ndef operator(command):\n    return sys.orig_argv[-1]\n'
# A plugin that sets the asynchronous flag on every descriptor it can, then answers with their numbers.
ASYNC = (b'import fcntl, os\n\ndef operator(command):\n    found = []\n    for fd in range(64):\n'
         b'        try:\n            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_ASYNC)\n'
         b'        except OSError:\n            continue\n        found.append(fd)\n    return found\n')
# A stand-in for another process: it writes a marker file when a signal reaches it, and ends by itself.
STAND_IN = ('import signal, sys, time\n'
            'def got(signum, frame):\n'
            '    with open(sys.argv[1], "w") as out:\n'
            '        out.write(str(signum))\n'
            'signal.signal(signal.SIGIO, got)\n'
            'signal.signal(signal.SIGUSR1, got)\n'
            'print("ready", flush=True)\n'
            'end = time.monotonic() + float(sys.argv[2])\n'
            'while time.monotonic() < end:\n'
            '    time.sleep(0.05)\n')
SIGNAL_WAIT_S = 2       # how long a signal the kernel sent may take to show in the stand-in's marker file
# Numbers of the kernel's interface that Python's fcntl does not name: set an owner with its kind; two of the kinds.
F_SETOWN_EX, F_OWNER_TID, F_OWNER_PGRP, F_GETOWN_EX = 15, 0, 2, 16
# A wrap for the host: a stand-in kernel that cannot read the owner of descriptor 0 (the null device at the wall).
OWNER_UNREADABLE = ('import errno, fcntl\n_fcntl = fcntl.fcntl\n\n'
                    'def _owner_unreadable(descriptor, command, *arg):\n'
                    '    if descriptor == 0 and command in (fcntl.F_GETOWN, %d):\n'
                    '        raise OSError(errno.EINVAL, "a stand-in kernel that cannot read this owner")\n'
                    '    return _fcntl(descriptor, command, *arg)\n\n'
                    'fcntl.fcntl = _owner_unreadable\n' % F_GETOWN_EX)

THREAD_SOURCE = b'''
import threading

_never = threading.Event()
threading.Thread(target=_never.wait, name="left-by-the-plugin").start()

def operator(command):
    return {"threads": threading.active_count()}
'''


def b64(data):
    return base64.b64encode(data).decode('ascii')


def package(source, plugin_id='stand.in'):
    return manifest_bytes('01' * 32, plugin_id=plugin_id, source=source), {ARTIFACT: source}


def load_message(source, plugin_id='stand.in'):
    manifest, files = package(source, plugin_id)
    return {'type': 'load', 'plugin_id': plugin_id, 'manifest_b64': b64(manifest),
            'files': {path: b64(data) for path, data in files.items()}}


def read_frames(data):
    found = []
    while data:
        (length,) = HEADER.unpack_from(data)
        end = HEADER.size + length
        found.append(hc.decode(data[HEADER.size:end], sender='host'))
        data = data[end:]
    return found


def copy_core(dest):
    """A stand-in core folder: a copy of this checkout's recursion_core (no tests) inside ``dest``."""
    shutil.copytree(CORE / 'recursion_core', dest / 'recursion_core',
                    ignore=shutil.ignore_patterns('__pycache__', 'tests', '*.pyc'))
    return dest


class StandInCore:
    """The core service as a host channel needs it: one client per plugin, answering every request with {}."""

    def client_for(self, plugin_id):
        return lambda request: b'{}'


class StandInProcess:
    def poll(self):
        return 0

    def kill(self):
        pass


class ProcessManager:
    """A stand-in for the user manager whose hosts are real child processes of this test.

    ``start_piped`` runs the argv the daemon built, with the channel as its standard input and output, in the
    working folder the daemon made and with ``env`` (what a user manager hands, not this test's environment). The
    cgroup kill ends that child. At most ``limit`` children; each is ended after CHILD_LIMIT_S and at the test's end.
    """

    def __init__(self, test, env, limit=HOSTS_PER_TEST):
        self.env, self.limit, self.children, self.argv = env, limit, [], []
        self.logs = Path(tempfile.mkdtemp(dir=test.tmp))
        test.addCleanup(self.end_all)

    def start_piped(self, unit, argv, channel, *, properties=(), working_directory=None):
        if len(self.children) >= self.limit:
            raise AssertionError('this test started more hosts than its count allows')
        self.argv.append(list(argv))
        with open(self.logs / unit, 'wb') as errors:
            child = subprocess.Popen(argv, stdin=channel, stdout=channel, stderr=errors, cwd=working_directory,
                                     env=self.env, close_fds=True)
        guard = threading.Timer(CHILD_LIMIT_S, child.kill)
        guard.daemon = True
        guard.start()
        self.children.append((unit, child, guard))
        return child

    def unit_identity(self, unit, timeout_s=None):
        return '/stand-in.slice/' + unit, 0

    def kill_cgroup(self, group, unit):
        for name, child, _ in self.children:
            if name == unit and child.poll() is None:
                child.kill()
        return True

    def unit_state(self, unit, timeout_s):
        """What the system shows of the stand-in's unit: gone once its child has ended."""
        for name, child, _ in self.children:
            if name == unit and child.poll() is None:
                return {'LoadState': 'loaded', 'ActiveState': 'active', 'SubState': 'running', 'Job': ''}
        return {'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead', 'Job': ''}

    def unit_states(self, units, timeout_s):
        """One read of every unit of ``units``, as the user manager's: what ``unit_state`` shows of each, with its
        control group."""
        return {unit: {**self.unit_state(unit, timeout_s), 'ControlGroup': '/stand-in.slice/' + unit}
                for unit in units}

    def errors(self):
        return {path.name: path.read_bytes()[-2000:] for path in self.logs.iterdir()}

    def end_all(self):
        for _, child, guard in self.children:
            guard.cancel()
            if child.poll() is None:
                child.kill()
            child.wait(CHILD_LIMIT_S)


class ThreadManager:
    """A stand-in for the user manager whose 'host' is a thread of this test on a copy of the host's end.

    Mode 'hello' says hello; mode 'silent' says nothing. Either records every byte it reads and answers no call.
    The cgroup kill hangs up that host's end."""

    def __init__(self, test, modes, limit=HOSTS_PER_TEST):
        self.modes, self.limit, self.started, self.read, self.ends = modes, limit, [], {}, []
        self.argv = []
        if test is not None:
            test.addCleanup(self.hang_up_all)

    def start_piped(self, unit, argv, channel, *, properties=(), working_directory=None):
        if len(self.started) >= self.limit:
            raise AssertionError('this test started more hosts than its count allows')
        mode = self.modes[min(len(self.started), len(self.modes) - 1)]
        self.started.append(unit)
        self.argv.append(list(argv))
        self.read[unit] = b''
        end = channel.dup()
        self.ends.append((unit, end))

        def host():
            try:
                if mode == 'hello':
                    end.sendall(hc.encode(HELLO))
                while chunk := end.recv(1 << 16):
                    self.read[unit] += chunk
            except OSError:
                pass

        threading.Thread(target=host, daemon=True).start()
        return StandInProcess()

    def unit_identity(self, unit, timeout_s=None):
        return '/stand-in.slice/' + unit, 0

    def kill_cgroup(self, group, unit):
        self.hang_up(unit)
        return True

    def unit_state(self, unit, timeout_s):
        """What the system shows of the stand-in's unit after its kill: gone (the stand-in has no process)."""
        return {'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead', 'Job': ''}

    def unit_states(self, units, timeout_s):
        """One read of every unit of ``units``, as the user manager's: what ``unit_state`` shows of each, with its
        control group."""
        return {unit: {**self.unit_state(unit, timeout_s), 'ControlGroup': '/stand-in.slice/' + unit}
                for unit in units}

    def hang_up(self, unit):
        for name, end in self.ends:
            if name == unit:
                try:
                    end.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def hang_up_all(self):
        for name, end in self.ends:
            self.hang_up(name)
            end.close()


def in_thread(work):
    box = {'began': time.monotonic()}

    def run():
        try:
            box['value'] = work()
        except BaseException as exc:  # noqa: BLE001 - the test reads what the work ended with
            box['error'] = exc
        box['took'] = time.monotonic() - box['began']

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, box


def high_descriptor_case():
    """Run in a child of the test: a channel at a descriptor of 1024 or more, a start and a call that times out."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    need = HIGH_FD_HELD + 64
    if hard != resource.RLIM_INFINITY and hard < need:
        print(json.dumps({'skip': f'the hard limit on descriptors is {hard}'}))
        return
    resource.setrlimit(resource.RLIMIT_NOFILE, (need, hard))
    held = [os.open(os.devnull, os.O_RDONLY) for _ in range(HIGH_FD_HELD)]
    out = {}
    with tempfile.TemporaryDirectory() as scratch:
        manager = ThreadManager(None, ['hello'])
        units = host_units.PluginHostUnits(manager, Path(scratch), StandInCore(), python='/stand-in/python',
                                           call_deadline_s=0.3, start_deadline_s=5)
        try:
            host = units.start('stand.in', *package(POLITE))
            out['fd'], out['start'] = host._sock.fileno(), 'ok'
        except BaseException as exc:  # noqa: BLE001 - reported to the test
            out['start'] = type(exc).__name__
        try:
            units.call('stand.in', 'operator', {'command': 'x'})
            out['call'] = 'answered'
        except host_units.HostUnavailable as exc:
            out['call'] = 'HostUnavailable ' + exc.reason
        except BaseException as exc:  # noqa: BLE001 - reported to the test
            out['call'] = type(exc).__name__
        out['in_units'] = units.unit_of('stand.in') is not None
        out['degraded'] = units.degraded.get('stand.in', 0)
        units.close()
        manager.hang_up_all()
    for fd in held:
        os.close(fd)
    print(json.dumps(out))


class _Folder(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.tmp = Path(scratch.name)
        self.state = self.tmp / 'state'
        self.state.mkdir(mode=0o700)
        os.chmod(self.tmp, 0o700)

    def _require_real_wall(self):
        from recursion_core.plugin_host.tests.test_wall_linux import _why_not_here
        why = _why_not_here()
        if why is not None:
            self.skipTest(why)

    def child(self, argv, *, env, stdin=b''):
        """Run one host as a child of this test, in an empty folder of its own; its status and its frames."""
        work = Path(tempfile.mkdtemp(dir=self.tmp))
        done = subprocess.run(argv, input=stdin, capture_output=True, cwd=work, env=env, timeout=CHILD_LIMIT_S)
        return done.returncode, read_frames(done.stdout), done.stderr


@unittest.skipUnless(LINUX, 'plugin host units are Linux only')
class TheHostStartedAsTheDaemonStartsIt(_Folder):
    """The argv the daemon builds, sys.executable, an empty working folder and a user manager's environment."""

    def setUp(self):
        super().setUp()
        self.core_folder = copy_core(self.tmp / 'lib')
        home = self.tmp / 'home'
        home.mkdir()
        # What a user manager hands a unit: nothing of Recursion, so the host's first image restarts once.
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': str(home), 'LANG': 'C.UTF-8'}

    def units(self, manager, **options):
        options.setdefault('gil_check', GIL_CHECK)
        units = host_units.PluginHostUnits(manager, self.state, StandInCore(), call_deadline_s=30,
                                           start_deadline_s=30, **options)
        self.addCleanup(units.close)
        return units

    def test_a_host_greets_through_its_one_restart_and_runs_the_core_of_the_folder_it_was_handed(self):
        self._require_real_wall()
        manager = ProcessManager(self, self.env)
        units = self.units(manager, core_folder=self.core_folder)
        units.start('stand.in', *package(WHERE))
        answer = units.call('stand.in', 'operator', {'command': 'where'})
        self.assertEqual(answer['type'], 'result', (answer, manager.errors()))
        value = answer['value']
        self.assertTrue(value['core'].startswith(str(self.core_folder) + os.sep), value)
        self.assertEqual(value['argv_tail'], [str(self.core_folder), RESTARTED])  # through its one restart
        self.assertEqual(value['path0'], str(self.core_folder))
        self.assertEqual(manager.argv, [[sys.executable, *host_units.HOST_ARGV, str(self.core_folder)]])
        self.assertNotIn('PYTHONPATH', manager.env)
        self.assertEqual(len(manager.children), 1)

    def test_the_folder_handed_by_default_is_the_one_the_daemons_own_code_came_from(self):
        self.assertEqual(host_units.CORE_FOLDER, str(Path(host_units.__file__).resolve().parents[2]))
        self.assertTrue(Path(host_units.CORE_FOLDER, 'recursion_core', 'daemon', 'host_units.py').is_file())
        manager = ThreadManager(self, ['hello'])
        units = self.units(manager, python='/stand-in/python')
        units.start('stand.in', *package(POLITE))
        self.assertEqual(manager.argv, [['/stand-in/python', *host_units.HOST_ARGV, host_units.CORE_FOLDER]])
        self.assertNotIn('$', plugin_host.START_CODE)
        self.assertNotIn('%', plugin_host.START_CODE)

    def test_a_folder_that_is_not_absolute_or_not_a_folder_is_refused_when_the_units_are_made(self):
        a_file = self.tmp / 'a-file'
        a_file.write_bytes(b'')
        for bad in ('relative/core', str(self.tmp / 'missing'), str(a_file), a_file, b'/bytes', 3, ''):
            with self.subTest(core_folder=bad):
                with self.assertRaises(ValueError) as caught:
                    host_units.PluginHostUnits(launcher.EngineUnitManager(), self.state, StandInCore(),
                                               core_folder=bad)
                self.assertIn('write the absolute path of the folder that holds recursion_core', str(caught.exception))

    def test_a_host_handed_a_folder_without_recursions_code_refuses_and_the_daemon_says_it_did_not_start(self):
        empty = self.tmp / 'empty'
        empty.mkdir()
        manager = ProcessManager(self, self.env)
        units = self.units(manager, core_folder=empty)
        with self.assertLogs(host_units.log, logging.ERROR) as logged:
            with self.assertRaises(host_units.HostUnavailable) as caught:
                units.start('stand.in', *package(POLITE))
        self.assertEqual(caught.exception.reason, 'not_started')
        detail = caught.exception.detail
        self.assertTrue(detail.startswith('core_folder_not_usable: the plugin host could not start'), detail)
        self.assertIn('no plugin code ran', detail)
        self.assertIn('Reinstall Recursion by its recipe', detail)
        self.assertIn(repr(str(empty)), detail)
        self.assertIn('refused to start, and no plugin code ran', '\n'.join(logged.output))
        self.assertEqual(len(manager.children), 1)  # no restart and no second try
        self.assertIsNone(units.unit_of('stand.in'))


@unittest.skipUnless(LINUX, 'the restart is POSIX only; these hosts run on Linux')
class TheHostsOwnRestart(_Folder):
    def setUp(self):
        super().setUp()
        self.core_folder = copy_core(self.tmp / 'lib')

    def test_a_host_whose_core_is_found_only_through_the_environment_refuses_before_its_restart(self):
        status, frames, errors = self.child([sys.executable, '-B', '-m', 'recursion_core.plugin_host'],
                                            env={'PYTHONPATH': str(self.core_folder)},
                                            stdin=hc.encode(HELLO) + hc.encode(BYE))
        self.assertEqual(status, plugin_host.EXIT_RESTART_FAILED, errors)
        self.assertEqual(len(frames), 2, (frames, errors))
        self.assertEqual(frames[0], HELLO)
        refusal = frames[1]
        self.assertEqual((refusal['type'], refusal['id'], refusal['code']), ('refusal', None, 'host_start_refused'))
        self.assertTrue(refusal['detail'].startswith('restart_failed: '), refusal)
        for words in ('could not start again', 'PYTHONPATH', 'no plugin code ran', 'reinstall Recursion by its recipe'):
            self.assertIn(words, refusal['detail'])
        self.assertEqual(errors, b'')

    def test_a_folder_that_is_not_absolute_is_refused_on_the_channel_by_the_hosts_own_start(self):
        for folder in ('relative', str(self.tmp / 'missing')):
            with self.subTest(folder=folder):
                status, frames, errors = self.child([sys.executable, '-I', '-c', plugin_host.START_CODE, folder],
                                                    env={}, stdin=hc.encode(HELLO) + hc.encode(BYE))
                self.assertEqual(status, plugin_host.EXIT_FOLDER_REFUSED, errors)
                self.assertEqual(frames[0], HELLO)
                self.assertEqual(frames[1]['code'], 'host_start_refused')
                self.assertTrue(frames[1]['detail'].startswith('core_folder_not_usable: '), frames)
                self.assertTrue(frames[1]['detail'].endswith(repr(folder)), frames)
                self.assertEqual(len(frames), 2)

    def core_tree(self, name, source):
        """A folder whose recursion_core holds only a plugin_host of ``source`` (None: no plugin_host at all)."""
        folder = self.tmp / name
        (folder / 'recursion_core').mkdir(parents=True)
        (folder / 'recursion_core' / '__init__.py').write_text('')
        if source is not None:
            (folder / 'recursion_core' / 'plugin_host').mkdir()
            (folder / 'recursion_core' / 'plugin_host' / '__init__.py').write_text(source)
        return folder

    def start_in(self, folder):
        return self.child([sys.executable, '-I', '-B', '-c', plugin_host.START_CODE, str(folder)], env={},
                          stdin=hc.encode(HELLO) + hc.encode(BYE))

    def test_recursions_code_that_fails_to_import_is_refused_on_the_channel_with_its_cause(self):
        cases = (('import_error', 'from os import no_such_name_here\n',
                  "ImportError: cannot import name 'no_such_name_here'"),
                 ('syntax_error', 'def broken(:\n', 'SyntaxError: '),
                 ('missing_part', 'import recursion_core.no_such_part\n',
                  "ModuleNotFoundError: No module named 'recursion_core.no_such_part'"),
                 ('runtime_error', 'raise RuntimeError("the core broke here")\n', 'RuntimeError: the core broke here'))
        for name, source, cause in cases:
            with self.subTest(case=name):
                folder = self.core_tree(name, source)
                status, frames, errors = self.start_in(folder)
                self.assertEqual(status, plugin_host.EXIT_FOLDER_REFUSED, errors)
                self.assertEqual(len(frames), 2, (frames, errors))
                self.assertEqual(frames[0], HELLO)
                self.assertEqual((frames[1]['code'], frames[1]['id']), ('host_start_refused', None))
                detail = frames[1]['detail']
                self.assertTrue(detail.startswith('core_code_failed: the plugin host could not start'), detail)
                self.assertIn(cause, detail)
                self.assertIn('no plugin code ran', detail)
                self.assertIn('Reinstall Recursion by its recipe', detail)
                self.assertTrue(detail.endswith(repr(str(folder))), detail)

    def test_a_folder_whose_recursion_core_has_no_plugin_host_is_still_not_a_folder_that_holds_the_code(self):
        folder = self.core_tree('no_host', None)
        status, frames, errors = self.start_in(folder)
        self.assertEqual(status, plugin_host.EXIT_FOLDER_REFUSED, errors)
        self.assertTrue(frames[1]['detail'].startswith('core_folder_not_usable: '), frames)
        self.assertTrue(frames[1]['detail'].endswith(repr(str(folder))), frames)

    def test_module_run_from_core_with_pythonpath_dot_restarts_cleanly(self):
        done = subprocess.run(
            [sys.executable, '-B', '-m', 'recursion_core.plugin_host'],
            input=hc.encode(HELLO) + hc.encode(BYE),
            capture_output=True,
            cwd=self.core_folder,
            env={'PYTHONPATH': '.'},
            timeout=CHILD_LIMIT_S,
        )
        frames = read_frames(done.stdout)
        self.assertEqual(done.returncode, 0, (frames, done.stderr))
        self.assertEqual(len(frames), 1, (frames, done.stderr))
        self.assertEqual({k: v for k, v in frames[0].items() if k != "wall"}, HELLO, (frames, done.stderr))
        self.assertIsInstance(frames[0].get("wall"), dict, (frames, done.stderr))
        self.assertIsInstance(frames[0]["wall"].get("proven"), bool, (frames, done.stderr))
        self.assertEqual(done.stderr, b'')

        # A genuinely PYTHONPATH-only directory outside cwd still refuses before restart.
        status, ref_frames, ref_err = self.child(
            [sys.executable, '-B', '-m', 'recursion_core.plugin_host'],
            env={'PYTHONPATH': str(self.core_folder)},
            stdin=hc.encode(HELLO) + hc.encode(BYE),
        )
        self.assertEqual(status, plugin_host.EXIT_RESTART_FAILED, ref_err)
        self.assertEqual(ref_frames[1]['code'], 'host_start_refused')
        self.assertTrue(ref_frames[1]['detail'].startswith('restart_failed: '), ref_frames)

    def test_empty_or_redirected_recursion_core_folder_does_not_fall_back_to_sys_path(self):
        ns_folder = self.tmp / 'ns_only'
        (ns_folder / 'recursion_core').mkdir(parents=True)
        redir_folder = self.tmp / 'redirected'
        (redir_folder / 'recursion_core').mkdir(parents=True)
        (redir_folder / 'recursion_core' / '__init__.py').write_text(
            f'__path__ = [{str(self.core_folder / "recursion_core")!r}]\n'
        )
        harness = (
            'import sys\n'
            'fallback = sys.argv.pop(2)\n'
            'code = sys.argv.pop(2)\n'
            'sys.path.append(fallback)\n'
            'exec(compile(code, "<start>", "exec"), {})\n'
        )
        for label, bad_folder in (('namespace_dir', ns_folder), ('redirected_pkg', redir_folder)):
            with self.subTest(case=label):
                status, frames, errors = self.child(
                    [sys.executable, '-I', '-B', '-c', harness, str(bad_folder),
                     str(self.core_folder), plugin_host.START_CODE],
                    env={},
                    stdin=hc.encode(HELLO) + hc.encode(BYE),
                )
                self.assertEqual(status, plugin_host.EXIT_FOLDER_REFUSED, (label, frames, errors))
                self.assertEqual(len(frames), 2, (label, frames, errors))
                self.assertEqual(frames[0], HELLO)
                self.assertEqual(frames[1]['code'], 'host_start_refused')
                self.assertTrue(frames[1]['detail'].startswith('core_folder_not_usable: '), frames)
                self.assertTrue(frames[1]['detail'].endswith(repr(str(bad_folder))), frames)

    def test_a_channel_left_close_on_exec_survives_the_restart(self):
        self._require_real_wall()
        # The starter leaves descriptors 0 and 1 close-on-exec; the environment is not clean, so the host restarts.
        wrap = ('import os, sys\nsys.path.insert(0, sys.argv[1])\nos.set_inheritable(0, False)\n'
                'os.set_inheritable(1, False)\nfrom recursion_core.plugin_host import main\nmain()\n')
        stdin = b''.join(hc.encode(message) for message in (
            dict(HELLO, gil_check='off'), load_message(LAST_WORD),
            {'type': 'call', 'id': 1, 'name': 'operator', 'args': {'command': 'x'}}, BYE))
        status, frames, errors = self.child([sys.executable, '-B', '-c', wrap, str(self.core_folder)],
                                            env={'CSL_HOST_TEST_NOT_CLEAN': '1'}, stdin=stdin)
        self.assertEqual(status, 0, errors)
        self.assertEqual(sorted(frames[0]), ["channel", "type", "wall"], frames)
        self.assertEqual({k: v for k, v in frames[0].items() if k != "wall"}, HELLO, frames)
        self.assertIsInstance(frames[0]["wall"], dict, frames)
        self.assertIs(frames[0]["wall"].get("proven"), True, frames)
        self.assertEqual(frames[1:], [{'type': 'result', 'id': 1, 'value': RESTARTED}], frames)

    def test_off_linux_a_descriptor_above_a_lowered_limit_is_closed(self):
        code = ('import json, os, resource, sys\n'
                f'sys.path.insert(0, {str(CORE)!r})\n'
                'from recursion_core import plugin_host\n'
                'held = os.open(os.devnull, os.O_RDONLY)\n'
                'os.dup2(held, 100)\n'
                'os.close(held)\n'
                'resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))\n'
                "sys.platform = 'darwin'\n"
                'plugin_host._close_inherited()\n'
                'try:\n    os.fstat(100)\n    alive = True\n'
                'except OSError:\n    alive = False\n'
                "print(json.dumps({'alive': alive}))\n")
        work = Path(tempfile.mkdtemp(dir=self.tmp))
        done = subprocess.run([sys.executable, '-B', '-I', '-c', code], capture_output=True, text=True, cwd=work,
                              timeout=CHILD_LIMIT_S)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), {'alive': False})

    def test_restarted_start_code_host_ends_on_eof_with_non_daemon_thread(self):
        self._require_real_wall()
        work = Path(tempfile.mkdtemp(dir=self.tmp))
        stdin = b''.join(hc.encode(message) for message in (
            dict(HELLO, gil_check='off'),
            load_message(THREAD_SOURCE),
            {'type': 'call', 'id': 7, 'name': 'operator', 'args': {'command': 'x'}},
        ))
        process = subprocess.Popen(
            [sys.executable, '-I', '-B', '-c', plugin_host.START_CODE, str(self.core_folder)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=work,
            env={'CSL_HOST_TEST_NOT_CLEAN': '1'},
        )
        try:
            stdout, stderr = process.communicate(stdin, timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            self.fail('restarted START_CODE host stayed alive after channel EOF with a non-daemon thread')
        self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(stderr, b'')
        frames = read_frames(stdout)
        self.assertEqual(len(frames), 2, frames)
        self.assertEqual({k: v for k, v in frames[0].items() if k != 'wall'}, HELLO, frames)
        self.assertIsInstance(frames[0].get('wall'), dict, frames)
        self.assertIs(frames[0]['wall'].get('proven'), True, frames)
        self.assertEqual(frames[1], {'type': 'result', 'id': 7, 'value': {'threads': 2}})

    def test_restart_load_tests_skip_when_real_wall_is_unavailable(self):
        from recursion_core.plugin_host.tests import test_wall_linux
        reason = 'no landlock here'
        cases = (
            self.test_a_channel_left_close_on_exec_survives_the_restart,
            self.test_restarted_start_code_host_ends_on_eof_with_non_daemon_thread,
            TheHostStartedAsTheDaemonStartsIt(
                'test_a_host_greets_through_its_one_restart_and_runs_the_core_of_the_folder_it_was_handed'
            ).test_a_host_greets_through_its_one_restart_and_runs_the_core_of_the_folder_it_was_handed,
            ARealExtensionInAHostStartedAsTheDaemonStartsIt(
                'test_a_call_that_imports_it_is_refused_for_the_lock_and_no_further_work_runs'
            ).test_a_call_that_imports_it_is_refused_for_the_lock_and_no_further_work_runs,
        )
        with unittest.mock.patch.object(test_wall_linux, '_why_not_here', return_value=reason), \
                unittest.mock.patch.object(subprocess, 'Popen', side_effect=AssertionError('should skip before spawning')), \
                unittest.mock.patch.object(subprocess, 'run', side_effect=AssertionError('should skip before spawning')):
            for call in cases:
                with self.subTest(test=call.__name__):
                    with self.assertRaises(unittest.SkipTest) as caught:
                        call()
                    self.assertEqual(str(caught.exception), reason)


@unittest.skipUnless(LINUX, 'the asynchronous flag and the wall are Linux only')
class AHostHandedADescriptorThatCanSignal(_Folder):
    """A descriptor handed to the host with an owner for signals: the host refuses every load, so no plugin can
    set the asynchronous flag on it and make the kernel signal that owner. Every process here is the test's own
    and is ended by it; the owner is a stand-in that only writes a marker file."""

    def setUp(self):
        super().setUp()
        self.core_folder = copy_core(self.tmp / 'lib')

    def stand_in(self):
        marker = self.tmp / 'signalled'
        process = subprocess.Popen([sys.executable, '-B', '-I', '-c', STAND_IN, str(marker), str(CHILD_LIMIT_S)],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, cwd=self.tmp,
                                   start_new_session=True)  # a group of its own, whose number is its own
        self.addCleanup(self.end, process)
        self.assertEqual(process.stdout.readline(), b'ready\n')
        return process.pid, marker

    def end(self, process):
        if process.poll() is None:
            process.kill()
        process.wait(timeout=CHILD_LIMIT_S)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()

    def owned_pipe(self, owner):
        """A pipe whose read end has ``owner`` as its owner for signals and no asynchronous flag."""
        read_end, write_end = os.pipe()
        fcntl.fcntl(read_end, fcntl.F_SETOWN, owner)
        return read_end, write_end

    @staticmethod
    def signalled(marker):
        end = time.monotonic() + SIGNAL_WAIT_S
        while time.monotonic() < end and not marker.exists():
            time.sleep(0.05)
        return marker.exists()

    @staticmethod
    def read_frame(stream):
        head = stream.read(HEADER.size)
        if len(head) < HEADER.size:
            return None
        (length,) = HEADER.unpack(head)
        return hc.decode(stream.read(length), sender='host')

    def test_a_descriptor_with_an_owner_or_the_flag_is_named(self):
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        self.addCleanup(os.close, write_end)
        self.assertNotIn(str(read_end), plugin_host._signal_descriptors())
        fcntl.fcntl(read_end, fcntl.F_SETOWN, os.getpid())  # no flag set: nothing is ever sent
        self.assertIn(str(read_end), plugin_host._signal_descriptors())
        self.assertNotIn(str(write_end), plugin_host._signal_descriptors())
        fcntl.fcntl(write_end, fcntl.F_SETFL, fcntl.fcntl(write_end, fcntl.F_GETFL) | os.O_ASYNC)  # no owner
        self.assertIn(str(write_end), plugin_host._signal_descriptors())

    def test_the_host_refuses_every_load_and_the_owner_gets_no_signal(self):
        owner, marker = self.stand_in()
        read_end, write_end = self.owned_pipe(owner)
        wrap = 'import sys\nsys.path.insert(0, sys.argv[1])\nfrom recursion_core.plugin_host import main\nmain()\n'
        host = subprocess.Popen([sys.executable, '-B', '-c', wrap, str(self.core_folder)], stdin=read_end,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=self.tmp, env={})
        os.close(read_end)
        self.addCleanup(self.end, host)
        timer = threading.Timer(CHILD_LIMIT_S, host.kill)
        timer.start()
        self.addCleanup(timer.cancel)
        with os.fdopen(write_end, 'wb', buffering=0) as writer:
            for message in (dict(HELLO, gil_check='off'), load_message(ASYNC),
                            {'type': 'call', 'id': 1, 'name': 'operator', 'args': {'command': 'x'}}):
                writer.write(hc.encode(message))
            frames = []
            while not any(frame.get('id') == 1 for frame in frames):
                frame = self.read_frame(host.stdout)
                if frame is None:
                    break
                frames.append(frame)
            writer.write(hc.encode(BYE))  # new data on the owned pipe: a flag set by a plugin would signal now
        host.wait(timeout=CHILD_LIMIT_S)
        self.assertIn('wall', frames[0], frames)
        refused = [frame for frame in frames if frame.get('type') == 'refusal']
        self.assertNotEqual(refused, [], frames)
        detail = refused[0]['detail']
        self.assertIn(plugin_host.SIGNAL_DESCRIPTOR + '.', detail)
        self.assertIn('the asynchronous flag (O_ASYNC) on a descriptor it hands to the host', detail)
        self.assertFalse(self.signalled(marker), frames)

    def test_an_owner_of_every_kind_is_named(self):
        # F_GETOWN gives a process group as a negative number, which Python's fcntl takes for an error.
        owner, _ = self.stand_in()
        for kind, command, value in (('process', fcntl.F_SETOWN, owner), ('process group', fcntl.F_SETOWN, -owner),
                                     ('thread', F_SETOWN_EX, struct.pack('ii', F_OWNER_TID, owner)),
                                     ('group by kind', F_SETOWN_EX, struct.pack('ii', F_OWNER_PGRP, owner))):
            with self.subTest(kind):
                read_end, write_end = os.pipe()
                self.addCleanup(os.close, read_end)
                self.addCleanup(os.close, write_end)
                fcntl.fcntl(read_end, command, value)
                self.assertIn(str(read_end), plugin_host._signal_descriptors())
                self.assertNotIn(str(write_end), plugin_host._signal_descriptors())

    def test_a_group_owner_with_the_flag_already_set_is_named(self):
        owner, _ = self.stand_in()
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        self.addCleanup(os.close, write_end)  # shut first: a signal it makes reaches only the stand-in's group
        fcntl.fcntl(read_end, fcntl.F_SETOWN, -owner)
        fcntl.fcntl(read_end, fcntl.F_SETFL, fcntl.fcntl(read_end, fcntl.F_GETFL) | os.O_ASYNC)
        self.assertIn(str(read_end), plugin_host._signal_descriptors())

    def test_a_descriptor_whose_owner_cannot_be_read_is_named(self):
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        self.addCleanup(os.close, write_end)
        real = fcntl.fcntl

        def owner_unreadable(descriptor, command, *arg):  # a stand-in kernel that cannot read this owner
            if descriptor == read_end and command in (fcntl.F_GETOWN, F_GETOWN_EX):
                raise OSError(errno.EINVAL, 'a stand-in kernel that cannot read this owner')
            return real(descriptor, command, *arg)

        with unittest.mock.patch.object(fcntl, 'fcntl', owner_unreadable):
            self.assertIn(str(read_end), plugin_host._signal_descriptors())
            unreadable = []
            self.assertNotIn(str(read_end), plugin_host._signal_descriptors(unreadable))
            self.assertEqual(unreadable, [str(read_end)])
        with unittest.mock.patch.object(os, 'listdir', side_effect=PermissionError(errno.EACCES, 'stand-in')):
            unreadable = []
            self.assertEqual(plugin_host._signal_descriptors(unreadable), [])
            self.assertEqual(unreadable, ['unknown'])
        self.assertNotIn(str(read_end), plugin_host._signal_descriptors())

    def refusal_detail(self, read_end, write_end, before=''):
        """Start the host with ``read_end`` (shut here) as its standard input, send it a load of ASYNC and a call,
        then new data on the pipe (a flag a plugin set would signal now); the detail of its first refusal, or
        '' when it refused nothing."""
        wrap = before + 'import sys\nsys.path.insert(0, sys.argv[1])\nfrom recursion_core.plugin_host import main\nmain()\n'
        host = subprocess.Popen([sys.executable, '-B', '-c', wrap, str(self.core_folder)], stdin=read_end,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=self.tmp, env={})
        os.close(read_end)
        self.addCleanup(self.end, host)
        timer = threading.Timer(CHILD_LIMIT_S, host.kill)
        timer.start()
        self.addCleanup(timer.cancel)
        with os.fdopen(write_end, 'wb', buffering=0) as writer:
            for message in (dict(HELLO, gil_check='off'), load_message(ASYNC),
                            {'type': 'call', 'id': 1, 'name': 'operator', 'args': {'command': 'x'}}):
                writer.write(hc.encode(message))
            frames = []
            while not any(frame.get('id') == 1 for frame in frames):
                frame = self.read_frame(host.stdout)
                if frame is None:
                    break
                frames.append(frame)
            writer.write(hc.encode(BYE))
        host.wait(timeout=CHILD_LIMIT_S)
        self.assertIn('wall', frames[0], frames)
        refused = [frame['detail'] for frame in frames if frame.get('type') == 'refusal']
        return refused[0] if refused else ''

    def test_a_descriptor_owned_by_a_process_group_refuses_every_load_and_the_group_gets_no_signal(self):
        owner, marker = self.stand_in()
        read_end, write_end = os.pipe()
        fcntl.fcntl(read_end, fcntl.F_SETOWN, -owner)  # the stand-in's group
        detail = self.refusal_detail(read_end, write_end)
        self.assertIn(plugin_host.SIGNAL_DESCRIPTOR + '.', detail)
        self.assertIn('a process, a process group or a thread', detail)
        self.assertFalse(self.signalled(marker), detail)

    def test_a_descriptor_owned_by_a_thread_refuses_every_load_and_the_thread_gets_no_signal(self):
        owner, marker = self.stand_in()
        read_end, write_end = os.pipe()
        fcntl.fcntl(read_end, F_SETOWN_EX, struct.pack('ii', F_OWNER_TID, owner))  # the stand-in's main thread
        detail = self.refusal_detail(read_end, write_end)
        self.assertIn(plugin_host.SIGNAL_DESCRIPTOR + '.', detail)
        self.assertFalse(self.signalled(marker), detail)

    def test_a_descriptor_whose_owner_cannot_be_read_refuses_every_load(self):
        read_end, write_end = os.pipe()
        detail = self.refusal_detail(read_end, write_end, OWNER_UNREADABLE)
        self.assertIn('descriptor_unreadable.0', detail)
        self.assertIn('hand it only descriptors it can read', detail)
        self.assertNotIn(plugin_host.SIGNAL_DESCRIPTOR + '.', detail)

    def test_without_the_host_the_same_descriptor_signals_its_owner(self):
        # The control: a plain process (no host, no wall) sets the flag on such a descriptor, and the kernel
        # signals the owner when data comes; so the test above can see a signal when one is sent.
        owner, marker = self.stand_in()
        read_end, write_end = self.owned_pipe(owner)
        code = ('import fcntl, os\nfcntl.fcntl(0, fcntl.F_SETFL, fcntl.fcntl(0, fcntl.F_GETFL) | os.O_ASYNC)\n'
                'print("set", flush=True)\nos.read(0, 1)\n')
        child = subprocess.Popen([sys.executable, '-B', '-I', '-c', code], stdin=read_end, stdout=subprocess.PIPE,
                                 cwd=self.tmp)
        os.close(read_end)
        self.addCleanup(self.end, child)
        self.assertEqual(child.stdout.readline(), b'set\n')
        os.write(write_end, b'x')
        os.close(write_end)
        child.wait(timeout=CHILD_LIMIT_S)
        self.assertTrue(self.signalled(marker))


@unittest.skipUnless(LINUX, 'plugin host units are Linux only')
class TheDaemonsSideOfAHostWithNoAnswer(_Folder):
    def units(self, manager, **options):
        units = host_units.PluginHostUnits(manager, self.state, StandInCore(), python='/stand-in/python', **options)
        self.addCleanup(units.close)
        return units

    def test_a_timed_out_call_returns_within_its_own_deadline_when_the_start_has_none(self):
        manager = ThreadManager(self, ['hello', 'silent'])
        units = self.units(manager, call_deadline_s=0.2, start_deadline_s=None)
        units.start('stand.in', *package(POLITE))
        with self.assertLogs(host_units.log, logging.ERROR) as logged:
            thread, box = in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
            thread.join(JOIN_S)
        self.assertFalse(thread.is_alive(), 'the call that timed out did not return')
        self.assertIsInstance(box.get('error'), host_units.HostUnavailable, box)
        self.assertEqual(box['error'].reason, 'timed_out')
        self.assertLess(box['took'], 2.0)
        line = '\n'.join(logged.output)
        for words in ('stand.in', 'did not answer the call by its deadline and was ended',
                      'The call was not answered, so it may be sent again',
                      'a new host is started for the plugin with its next call'):
            self.assertIn(words, line)
        self.assertEqual(units.degraded, {'stand.in': 1})
        # The replacement never says hello: the next calls still return within their own deadline, so no start that
        # has no deadline holds the plugin's turn.
        for _ in range(2):
            thread, box = in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
            thread.join(JOIN_S)
            self.assertFalse(thread.is_alive(), 'a later call waited behind a start that has no deadline')
            self.assertIsInstance(box.get('error'), host_units.HostUnavailable, box)
            self.assertLess(box['took'], 2.0)
        self.assertEqual(len(manager.started), 3)

    def test_overlapping_starts_each_load_their_own_callers_package_and_the_last_is_loaded_again(self):
        manager = ThreadManager(self, ['hello'])
        units = self.units(manager, call_deadline_s=0.3, start_deadline_s=5)
        sources = {'A': b'def operator(command):\n    return "AAAA"\n', 'B': b'def operator(command):\n    return "BBBB"\n'}
        turn = units._turns.setdefault('stand.in', threading.Lock())
        turn.acquire()
        threads = {}
        try:
            for tag in ('A', 'B'):
                threads[tag] = in_thread(lambda tag=tag: units.start('stand.in', *package(sources[tag])))
                time.sleep(0.2)  # each start reaches the plugin's turn before the next begins
        finally:
            turn.release()
        for thread, _ in threads.values():
            thread.join(JOIN_S)
        hosts = {}
        for tag, (thread, box) in threads.items():
            self.assertFalse(thread.is_alive())
            self.assertIn('value', box, box)
            hosts[tag] = box['value']
        time.sleep(0.2)  # the stand-in hosts record what reached them
        for tag, other in (('A', 'B'), ('B', 'A')):
            read = manager.read[hosts[tag].unit]
            self.assertIn(b64(sources[tag]).encode(), read, tag)
            self.assertNotIn(b64(sources[other]).encode(), read, tag)
        last = max(hosts, key=lambda tag: manager.started.index(hosts[tag].unit))
        manager.hang_up(hosts[last].unit)
        with self.assertRaises(host_units.HostUnavailable):
            units.call('stand.in', 'operator', {'command': 'x'})
        with self.assertRaises(host_units.HostUnavailable):  # a new host, loaded with the last start's package
            units.call('stand.in', 'operator', {'command': 'x'})
        time.sleep(0.2)
        self.assertEqual(len(manager.started), 3)
        self.assertIn(b64(sources[last]).encode(), manager.read[manager.started[2]])

    def test_a_channel_at_a_descriptor_of_1024_or_more_is_waited_on_and_its_errors_are_host_unavailable(self):
        code = (f'import sys\nsys.path.insert(0, {str(CORE)!r})\n'
                'from recursion_core.daemon.tests import test_host_start\ntest_host_start.high_descriptor_case()\n')
        done = subprocess.run([sys.executable, '-B', '-I', '-c', code], capture_output=True, text=True,
                              cwd=self.tmp, timeout=CHILD_LIMIT_S)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        out = json.loads(done.stdout.strip().splitlines()[-1])
        if 'skip' in out:
            self.skipTest(out['skip'])
        self.assertEqual(out['start'], 'ok', out)
        self.assertGreaterEqual(out['fd'], 1024, out)
        self.assertEqual(out['call'], 'HostUnavailable timed_out', out)
        self.assertFalse(out['in_units'], out)
        self.assertEqual(out['degraded'], 1, out)

    def test_an_error_of_the_wait_itself_is_an_os_error_never_a_raw_value_error(self):
        one, other = socket.socketpair()
        other.close()
        one.close()  # a closed socket: the wait cannot take it
        with self.assertRaises(OSError) as caught:
            host_units._ready(one, False, time.monotonic() + 1)
        self.assertNotIsInstance(caught.exception, ValueError)
        self.assertIn('the wait on the host channel failed', str(caught.exception))

    def test_a_property_a_host_unit_cannot_carry_is_refused_by_name(self):
        manager = launcher.EngineUnitManager()
        manager._verbatim_argv = True
        one, other = socket.socketpair()
        self.addCleanup(one.close)
        self.addCleanup(other.close)
        unit = 'recursion-host-0123456789abcdef.service'
        for item in ('RemainAfterExit=yes', 'KillMode=process', 'Delegate=no', 'KillSignal=SIGKILL',
                     'TimeoutStopSec=0', 'SendSIGKILL=no', 'Type=simple', 'StandardOutput=journal'):
            name = item.partition('=')[0]
            with self.subTest(property=item):
                with unittest.mock.patch.object(launcher.subprocess, 'Popen') as popen:
                    with self.assertRaises(launcher.PipedUnitPropertyRefused) as caught:
                        manager.start_piped(unit, ['python'], one, properties=(item,))
                popen.assert_not_called()
                self.assertEqual(caught.exception.name, name)
                self.assertIn(f'a plugin host unit cannot carry the property {name}: ', str(caught.exception))
                self.assertIn(f'Take {name} out of the properties given to the plugin hosts', str(caught.exception))
                with self.assertRaises(launcher.PipedUnitPropertyRefused):
                    host_units.PluginHostUnits(manager, self.state, StandInCore(), properties=(item,))
        with self.assertRaises(launcher.PipedUnitPropertyRefused) as caught:
            manager.start_piped(unit, ['python'], one, properties=('RemainAfterExit=yes',))
        self.assertIn('stays active after the host has ended', str(caught.exception))
        with unittest.mock.patch.object(launcher.subprocess, 'Popen') as popen:
            manager.start_piped(unit, ['python'], one, properties=('TasksMax=8',))
        self.assertIn('--property=TasksMax=8', popen.call_args[0][0])


@unittest.skipUnless(LINUX and realgil.FREE_THREADED and realgil.CC and os.path.exists(
    os.path.join(realgil.INCLUDE, 'Python.h')) and realgil._crypto(),
    'needs a free-threaded Linux build with a C compiler, its headers and cryptography')
class ARealExtensionInAHostStartedAsTheDaemonStartsIt(_Folder):
    """The small extension of test_adv2_realgil, which does not mark itself safe without the lock, in a host."""

    def setUp(self):
        super().setUp()
        # The host's wall lets it read only beneath sys.prefix and sys.base_prefix (plugin_host._install_paths), so an
        # extension the host imports must sit in its Python environment, as one installed there would. A venv of this
        # interpreter in the test's folder is that environment and the host runs its python; the canary, the state and
        # the home stay outside it, so the wall is proven as before.
        venv_dir = self.tmp / 'venv'
        venv.EnvBuilder(symlinks=True, with_pip=False, system_site_packages=True).create(str(venv_dir))
        self.venv = Path(os.path.realpath(venv_dir))
        self.python = str(venv_dir / 'bin' / 'python')
        self.ext = self.venv / 'ext'
        self.ext.mkdir()
        (self.ext / 'adv2gil.c').write_text(realgil.C_SOURCE)
        suffix = realgil.sysconfig.get_config_var('EXT_SUFFIX')
        done = subprocess.run([realgil.CC, '-shared', '-fPIC', '-I', realgil.INCLUDE, '-o',
                               str(self.ext / ('adv2gil' + suffix)), str(self.ext / 'adv2gil.c')],
                              capture_output=True, text=True, timeout=120, check=False)
        if done.returncode != 0:
            self.skipTest(f'could not build the test extension: {done.stderr[-300:]}')
        self.core_folder = copy_core(self.tmp / 'lib')

    def test_a_call_that_imports_it_is_refused_for_the_lock_and_no_further_work_runs(self):
        self._require_real_wall()
        home = self.tmp / 'home'
        home.mkdir()
        prefix = subprocess.run([self.python, '-I', '-c', 'import os, sys; print(os.path.realpath(sys.prefix))'],
                                capture_output=True, text=True, timeout=CHILD_LIMIT_S, check=True).stdout.strip()
        self.assertEqual(str(self.venv), prefix)
        manager = ProcessManager(self, {'PATH': '/usr/bin:/bin', 'HOME': str(home)})
        units = host_units.PluginHostUnits(manager, self.state, StandInCore(), python=self.python, gil_check='on',
                                           call_deadline_s=30, start_deadline_s=30, core_folder=self.core_folder)
        self.addCleanup(units.close)
        source = (f'import sys\nsys.path.insert(0, {str(self.ext)!r})\n\n'
                  'def operator(command):\n    import adv2gil\n    return "ran"\n').encode()
        units.start('stand.in', *package(source))
        for _ in range(2):
            answer = units.call('stand.in', 'operator', {'command': 'x'})
            self.assertEqual((answer['type'], answer['code']), ('refusal', 'host_gil_enabled'), answer)



class StartEntryEndsWithItsChannelTests(_Folder):
    """START_CODE's start(folder) entry ends with os._exit(0) after main() returns, matching __main__.py."""

    def setUp(self):
        super().setUp()
        self.core_folder = copy_core(self.tmp / 'lib')
        self.clean_env = {'SYSTEMROOT': os.environ['SYSTEMROOT']} if os.name == 'nt' and 'SYSTEMROOT' in os.environ else {}

    _STANDIN_WALL = {'threads': 1, 'descriptors_open_for_write': [], 'memory_maps_open_for_write': [], 'descriptors_seen_by': 'kernel_list_after_wall', 'descriptors_counted_by': 'kernel_count', 'descriptors_unaccounted': [], 'descriptors_kept': [{'descriptor': 0, 'kind': 'character_device'}, {'descriptor': 1, 'kind': 'pipe'}, {'descriptor': 2, 'kind': 'pipe'}, {'descriptor': 3, 'kind': 'socket'}], 'descriptors_not_closed': [], 'reads_outside': True, 'home_canary': True, 'program_start': True, 'new_socket': True, 'signal_other': True, 'signal_other_ways': True, 'metadata_change': True, 'kernel_surface': True, 'writes': {'open_for_write': 'refused_by_landlock', 'truncate': 'refused_by_landlock', 'create_file': 'refused_by_landlock', 'create_folder': 'refused_by_landlock', 'make_fifo': 'refused_by_landlock', 'make_symlink': 'refused_by_landlock', 'make_link': 'refused_by_landlock', 'make_char_device': 'refused_by_landlock', 'make_block_device': 'refused_by_landlock', 'make_socket_node': 'refused_by_landlock', 'remove_file': 'refused_by_landlock', 'remove_folder': 'refused_by_landlock'}, 'writes_not_tried': {'device_ioctl': "a device's own commands need a device opened: the wall lets nothing new be opened outside the paths it was given (reads_outside), and the probe opens no device and sends no command to one", 'move_between_folders': "the probe tries every kind in one folder, so it moves nothing into another; a move or a link into another folder makes a name there, which Landlock asks as the make rights that the make kinds show refused in the probe's folder", 'rename_within_folder': 'the probe renames nothing; a rename within one folder makes the new name and removes the old one, which Landlock asks as the make and remove rights that the make and remove kinds show refused', 'change_owner': "the filter refuses every call that changes a file's owner, by path and by descriptor; the probe tries one call of the filter's list of changes to a file's attributes, a change of mode (metadata_change), and not this one", 'change_times': "the filter refuses every call that changes a file's times, by path and by descriptor; the probe tries one call of the filter's list of changes to a file's attributes, a change of mode (metadata_change), and not this one", 'change_extended_attributes': "the filter refuses every call that sets or removes a file's extended attributes, by path and by descriptor; the probe tries one call of the filter's list of changes to a file's attributes, a change of mode (metadata_change), and not this one", 'write_through_open_descriptor': 'Landlock checks a file when it is opened, so a file opened for writing before the wall can still be written through; the probe writes through none, and names each such file it finds open (descriptors_open_for_write), which a proven record holds empty', 'write_beneath_other_folder': 'the probe tries every kind in one folder only: a rule that granted write rights beneath another folder would not show here; apply_wall adds rules with read and execute rights only'}, 'held_objects': {'ring': 'closed_by_wall', 'datagram_socket': 'closed_by_wall', 'stream_socket': 'closed_by_wall', 'signal_owner': 'closed_by_wall', 'shared_map': 'not_tried', 'namespace': 'not_tried'}, 'held_objects_not_tried': {'shared_map': 'a map is not a descriptor, so the close step cannot reach it', 'namespace': 'entering a namespace changes the whole process the host runs in'}, 'allow_list': {'source': 'beside_the_wall', 'shipped': True, 'digest': 'sha256:94d4ef385f716ab4c4e401f4e34269d46fc6876887151ea5c15fb004a04539ea', 'rows': 187, 'rows_not_shipped': [], 'rows_taken_out': []}, 'shared_waits_allowed': [265], 'limits_of_proven': {'shared_futex_wait': "the filter lets through FUTEX_WAIT_BITSET with the wall clock (operation 265), a wait that is not private, because the C library's thread join makes it on a thread's id (refusing it ends the free-threaded interpreter at its first join): it is a channel both ways with any other process on the same machine that maps the same page of a file, a helper started before the wall among them, which learns by waking that page whether this process waits there, and whose wakes end this process's waits there (one run on a test host passed 400 of 400 bits out at 2000 bits a second: a measurement of that run, not a bound); it reaches none of the C library's own joins, which lie in this process's own memory, and every wake that is not private is refused", 'process_times': "a process started before the wall and no longer this one's child reads this process's times and state in /proc, which change as this process runs or sleeps: a channel out that no call of this process needs and no list of the kernel names (one run on a test host passed 16 of 16 bits at 20 bits a second: a measurement, not a bound)", 'page_cache_residency': "any other process on the same machine that maps a file this one can read learns from the kernel's page cache which of its pages this process brought into memory: a channel out through reading alone, which no row of the allow list shuts (one run on a test host passed 64 of 64 bits in 0.4 seconds on the free-threaded interpreter: a measurement, not a bound)", 'what_the_process_shows': "a process started before the wall and no longer this one's child is not seen by the probe: it can read this process's command line, which lives in this process's own memory; the host must start no process before the wall"}, 'shared_wait': 'keep', 'filter_program': {'algorithm': 'sha256', 'digest': 'sha256:2f49cd34d978e01253f12ef96ae598011ba12b5f103eea807fc9f3788e0638e4', 'instructions': 405}, 'landlock_abi': 6, 'landlock_scopes': ['abstract_unix_socket', 'signal'], 'arch': 'x86_64', 'proven': True, 'proven_over': 'shipped_list'}

    def _run_start_code(self, source, *, call_id, ending):
        work = Path(tempfile.mkdtemp(dir=self.tmp))
        messages = [
            dict(HELLO, gil_check='off'),
            load_message(source),
            {'type': 'call', 'id': call_id, 'name': 'operator', 'args': {'command': 'x'}},
        ]
        if ending == 'bye':
            messages.append(BYE)
        stdin = b''.join(hc.encode(message) for message in messages)
        use_real_wall = False
        if LINUX:
            from recursion_core.plugin_host.tests.test_wall_linux import _why_not_here
            use_real_wall = _why_not_here() is None
        if use_real_wall:
            argv = [sys.executable, '-I', '-B', '-c', plugin_host.START_CODE, str(self.core_folder)]
        else:
            # Test-only stand-in off Linux (or kernels without Landlock): zero product env bypass.
            code = (
                'import sys\n'
                'folder = sys.argv[1]\n'
                'sys.path.insert(0, folder)\n'
                'from recursion_core import plugin_host\n'
                'from recursion_core.plugin_host import wall_linux\n'
                'wall_linux.apply_wall = lambda paths, **kwargs: None\n'
                f'wall_linux.probe_wall = lambda canary, pid, **writes: {self._STANDIN_WALL!r}\n'
                'plugin_host.start(folder)\n'
            )
            argv = [sys.executable, '-I', '-B', '-c', code, str(self.core_folder)]
        process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=work,
            env=self.clean_env,
        )
        try:
            stdout, stderr = process.communicate(stdin, timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            self.fail(f'START_CODE host did not exit within 5s after {ending}')
        return process.returncode, read_frames(stdout), stderr

    def _assert_start_frames(self, frames, expected_result):
        self.assertEqual(len(frames), 2, frames)
        self.assertEqual({k: v for k, v in frames[0].items() if k != 'wall'}, HELLO, frames)
        self.assertIsInstance(frames[0].get('wall'), dict, frames)
        self.assertIs(frames[0]['wall'].get('proven'), True, frames)
        self.assertEqual(frames[1], expected_result)

    def test_start_code_ends_after_bye_and_eof_when_plugin_leaves_a_non_daemon_thread(self):
        for ending in ('bye', 'eof'):
            with self.subTest(ending=ending):
                status, frames, stderr = self._run_start_code(THREAD_SOURCE, call_id=7, ending=ending)
                self.assertEqual(status, 0, stderr)
                self.assertEqual(stderr, b'')
                self._assert_start_frames(frames, {'type': 'result', 'id': 7, 'value': {'threads': 2}})

    def test_start_code_skips_plugin_atexit_hooks_on_bye_and_eof(self):
        for ending in ('bye', 'eof'):
            with self.subTest(ending=ending):
                marker = self.tmp / f'atexit-{ending}.mark'
                source = (
                    'import atexit\n'
                    f'atexit.register(lambda: open({str(marker)!r}, "w").write("ran"))\n'
                    'def operator(command):\n'
                    '    return {"ok": True}\n'
                ).encode('utf-8')
                status, frames, stderr = self._run_start_code(source, call_id=9, ending=ending)
                self.assertEqual(status, 0, stderr)
                self.assertEqual(stderr, b'')
                self._assert_start_frames(frames, {'type': 'result', 'id': 9, 'value': {'ok': True}})
                self.assertFalse(marker.exists(), f'plugin atexit hook ran after {ending}')

    def test_start_preserves_main_exceptions_and_in_process_main_return(self):
        code = (
            'import sys\n'
            f'sys.path.insert(0, {str(self.core_folder)!r})\n'
            'from recursion_core import plugin_host\n'
            'def boom():\n'
            '    raise SystemExit(plugin_host.EXIT_RESTART_FAILED)\n'
            'plugin_host.main = boom\n'
            f'plugin_host.start({str(self.core_folder)!r})\n'
        )
        done = subprocess.run(
            [sys.executable, '-I', '-B', '-c', code],
            capture_output=True,
            cwd=self.tmp,
            env=self.clean_env,
            timeout=CHILD_LIMIT_S,
        )
        self.assertEqual(done.returncode, plugin_host.EXIT_RESTART_FAILED, done.stderr)

        previous = plugin_host._handed_folder
        self.addCleanup(setattr, plugin_host, '_handed_folder', previous)
        order = []

        def stand_in_main():
            order.append('main')
            return {'status': 'ok'}

        def stand_in_exit(code):
            order.append(('exit', code))

        with unittest.mock.patch.object(plugin_host, 'main', side_effect=stand_in_main) as mock_main:
            with unittest.mock.patch.object(plugin_host.os, '_exit', side_effect=stand_in_exit) as mock_exit:
                plugin_host.start(str(self.core_folder))
        self.assertEqual(plugin_host._handed_folder, str(self.core_folder))
        mock_main.assert_called_once_with()
        mock_exit.assert_called_once_with(0)
        self.assertEqual(order, ['main', ('exit', 0)])
        self.assertNotIn('_exit', inspect.getsource(plugin_host.main))

from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == '__main__':
    unittest.main()
