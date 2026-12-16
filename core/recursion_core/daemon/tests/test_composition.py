"""The composed daemon: control API over the real socket, real launcher, real registry (CSL-738).

Everything here is the production code path except the service manager: ``ProcessUnitManager``
starts the unit's argv as a plain child process instead of asking ``systemd-run``, so the
trampoline, the FIFO environment, the route adapter, the control API, the durable registry, the
Unix socket, the CLI and the GUI door all run for real with the stand-in engine. The systemd
calls themselves are checked as argv here and against a real user manager by
``evidence_e2e.py`` (and by ``RealUserManagerTest`` where one is running).
"""
import _thread
import contextlib
import decimal
import http.client
import io
import json
import numbers
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.control import cli
from recursion_core.control.api import ControlAPI
from recursion_core.control.client import SocketAPI
from recursion_core.control.registry import (
    EMPTY, POPULATED, TIMEOUT, UNKNOWN, InMemoryRunRegistry, StaleGeneration, StopUnattested,
)
from recursion_core.control_transport import TransportBusy
from recursion_core.daemon import Daemon, Registry, Run, UnitNotLoaded
from recursion_core.daemon import control_adapter as adapter
from recursion_core.daemon import breaker as daemon_breaker
from recursion_core.daemon import engine_exec, launcher
from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.gui import panels as gui_panels
from recursion_core.gui import surface as gui_surface
from recursion_core.plugin_security.tests.support import FakeGilProbe, Key, needs_crypto
from recursion_core.routes import ClaudeCodeAdapter, ConnectionBreaker, RouteService
from recursion_core.routes import contract as c
from recursion_core.routes.launch import ReadTimeout
from recursion_core.routes.tests.fakes import FakeClock, request

LINUX = sys.platform.startswith('linux')
LINUX_ONLY = ('Linux-only: the composed daemon needs pidfd, FIFO stdio, AF_UNIX peer credentials and systemd '
              'user units; on Windows the launcher, compose_control and the daemon entry point refuse '
              'PlatformUnsupported (platform_unsupported) and the CLI answers control_api_unavailable; '
              'covered by WindowsRefusalTests in daemon/tests and control/tests')
STANDIN = Path(launcher.__file__).with_name('evidence_standin_engine.py')
BOOT = 'boot-1'


def until(predicate, seconds=15.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    return predicate()


class Units:
    """Stands in for the user manager's unit table: it outlives a daemon restart."""

    def __init__(self):
        self.procs, self.stubborn, self.started = {}, set(), []


class ProcessUnitManager(launcher.EngineUnitManager):
    """Runs a unit's argv as a child process with the stdio the launcher asked systemd for."""

    def __init__(self, units):
        super().__init__()
        self.units = units

    def start(self, unit, argv):
        with self._pending_lock:
            properties, cwd = self._pending.pop(unit, ((), None))
        props = dict(item.split('=', 1) for item in properties)
        self.units.started.append({'unit': unit, 'argv': list(argv), 'properties': props, 'cwd': cwd})
        stdin = os.open(props['StandardInput'].removeprefix('file:'), os.O_RDONLY | os.O_NONBLOCK)
        os.set_blocking(stdin, True)
        with open(props['StandardOutput'].removeprefix('append:'), 'ab') as out, \
                open(props['StandardError'].removeprefix('append:'), 'ab') as err:
            # The manager's own environment must never reach the engine: engine_exec replaces it.
            proc = subprocess.Popen(argv, stdin=stdin, stdout=out, stderr=err, cwd=cwd, start_new_session=True,
                                    env={'MANAGER_ONLY': 'must-not-reach-the-engine'})
        os.close(stdin)
        self.units.procs[unit] = proc

    def stop(self, unit):
        proc = self.units.procs.get(unit)
        if proc is None:
            raise UnitNotLoaded(unit)
        if unit in self.units.stubborn or proc.poll() is not None:
            return
        os.killpg(proc.pid, signal.SIGINT)
        try:
            proc.wait(2)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()

    def observe(self, unit):
        proc = self.units.procs.get(unit)
        if proc is None:
            return 'gone'
        return 'running' if proc.poll() is None else 'empty'

    def processes_gone(self, unit):
        proc = self.units.procs.get(unit)
        return proc is None or proc.poll() is not None

    def owned_units(self):
        return set(self.units.procs)

    def unit_identity(self, unit):
        return f'/test.slice/{unit}', self.units.procs[unit].pid

    def open_main_pidfd(self, group, pid):
        return os.pidfd_open(pid)


@unittest.skipUnless(LINUX, LINUX_ONLY)
class ComposedDaemonTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-compose-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o700)
        self.state = self.tmp / 'state'
        self.runtime = self.tmp / 'rt'
        self.runtime.mkdir(mode=0o700)
        (self.tmp / 'bin').mkdir(mode=0o700)
        self.engine = self.tmp / 'bin' / 'claude'
        shutil.copyfile(STANDIN, self.engine)
        os.chmod(self.engine, 0o700)
        try:  # with no user message the stand-in engine prints two lines and exits: an exec probe
            probe = subprocess.run([str(self.engine)], stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
                                   env={'PATH': '/usr/bin:/bin'}, check=False).stdout
        except (OSError, subprocess.SubprocessError):
            probe = b''
        if b'stand-in engine got no user message' not in probe:
            # Not a product condition: the stand-in engine has to be executable from the temp directory.
            self.skipTest('temp directory cannot execute the stand-in engine (noexec mount or no /usr/bin/python3)')
        self.units = Units()
        self.addCleanup(self.kill_units)
        self.environ = {'PATH': '/usr/bin:/bin', 'HOME': str(self.tmp), 'LANG': 'C.UTF-8',
                        'XDG_RUNTIME_DIR': str(self.runtime), 'XDG_CONFIG_HOME': str(self.tmp / 'config'),
                        'DAEMON_ONLY_SECRET_TOKEN': 'never-in-a-child'}
        self.routes = {'claude_code': {
            'route': {'engine': 'claude_code', 'model': 'stand-in-model', 'api_key_helper': 'absent',
                      'connection': {'kind': 'subscription', 'id': 'stand-in-login'}},
            'deadline_s': 120.0, 'binary': str(self.engine)}}
        self.open = []
        self.addCleanup(self.shutdown)

    def kill_units(self):
        for proc in self.units.procs.values():
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            proc.wait()

    def boot(self, **options):
        daemon = Daemon(Registry(self.state), ProcessUnitManager(self.units), boot_id=lambda: BOOT)
        daemon.sweep()
        composed = adapter.compose_control(daemon, self.state, environ=self.environ, routes=self.routes, **options)
        composed.control.reconcile()
        self.open.append((daemon, composed))
        return daemon, composed

    def shutdown(self):
        while self.open:
            daemon, composed = self.open.pop()
            composed.close()
            daemon.close()

    def api(self, composed):
        return SocketAPI(composed.server.path, timeout_s=30)

    def start(self, api, prompt='helper=0 fast=1', key=None):
        params = {'tenant': 't1', 'engine': 'claude_code', 'prompt': prompt}
        if key:
            params['client_key'] = key
        answer = api.call('run.start', params)
        self.assertEqual(answer['code'], 'started', answer)
        return answer['run']['run_id']

    def lines(self, run_id):
        path = self.state / 'runs' / run_id / 'stdout.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    # -- socket round trip: start, stream, inspect, Stop ---------------------------------------
    def test_start_stream_status_and_attested_stop_over_the_socket(self):
        _, composed = self.boot()
        api = self.api(composed)
        self.assertEqual(stat.S_IMODE(os.stat(composed.server.path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(Path(composed.server.path).parent).st_mode), 0o700)
        run_id = self.start(api, key='k1')
        unit = f'recursion-run-{run_id}.service'
        proc = self.units.procs[unit]
        first = until(lambda: (api.call('run.status', {'run_id': run_id})['run'].get('output') or {}).get('bytes'))
        self.assertTrue(first)
        later = until(lambda: (lambda b: b if b > first else None)(
            api.call('run.status', {'run_id': run_id})['run']['output']['bytes']))
        self.assertGreater(later, first)  # output arrives while the run is live
        status = api.call('run.status', {'run_id': run_id})['run']
        self.assertEqual((status['state'], status['observed']['state'], status['output']['complete']),
                         ('running', 'running', False))
        self.assertTrue(all(json.loads(line)['stand_in_engine'] for line in status['output']['lines']))
        self.assertEqual([r['run_id'] for r in api.call('run.list')['runs']], [run_id])
        self.assertEqual(api.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1',
                                                'client_key': 'k1'})['duplicate'], True)
        self.assertEqual(len(self.units.started), 1)  # the retry launched nothing

        receipt = api.call('run.stop', {'run_id': run_id})
        self.assertEqual((receipt['code'], receipt['state'], receipt.get('recorded')), ('stopped', 'stopped', None))
        self.assertIsNotNone(proc.poll())  # the receipt came after the process was gone, not before
        self.assertEqual(self.lines(run_id)[-1]['subtype'], 'stand_in_sigint')  # the engine was told to stop
        after = api.call('run.status', {'run_id': run_id})['run']
        self.assertEqual(after['state'], 'stopped')
        self.assertEqual(after['observed']['state'], 'terminated')
        self.assertEqual((after['stop_attestation']['proof'], after['stop_attestation']['cgroup']),
                         ('empty', f'/test.slice/{unit}'))
        self.assertTrue(after['output']['complete'])
        again = api.call('run.stop', {'run_id': run_id})
        self.assertEqual((again['code'], again['repeat']), ('stopped', True))
        self.assertEqual(api.call('run.stop', {'run_id': 'run-none'})['code'], 'run_unknown')
        self.assertEqual(api.call('run.kill', {})['code'], 'method_unknown')

    # -- a launch and its start timeout that meet -----------------------------------------------
    HELD_BOUND_S = 30.0  # only ends a wait that would otherwise never end; it never decides a pass

    def hold_launch(self):
        """Hold the launcher just before it publishes a launch, and make the start's wait run out
        exactly there. Nothing is timed: the launcher waits for ``release``, and the start's wait is
        entered only once the launcher has ``reached`` publication, then given no time at all."""
        gate = mock.Mock(reached=threading.Event(), release=threading.Event(), done=threading.Event(),
                         contexts=[], published=[])
        publish, wait = launcher.RunContext.launched, launcher.RunContext.wait_started

        def held(ctx, cgroup, process):
            gate.contexts.append(ctx)
            gate.reached.set()
            gate.release.wait(self.HELD_BOUND_S)
            gate.published.append(publish(ctx, cgroup, process))
            gate.done.set()
            return gate.published[-1]

        def runs_out(ctx, timeout_s):
            self.assertTrue(gate.reached.wait(self.HELD_BOUND_S), 'the launcher got as far as publishing')
            return wait(ctx, 0)

        for name, stand_in in (('launched', held), ('wait_started', runs_out)):
            patcher = mock.patch.object(launcher.RunContext, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(gate.release.set)
        return gate

    def test_a_launch_finished_after_its_start_gave_up_is_ended_and_never_published(self):
        """The start runs out of time at the moment the launcher has a live engine and is about to
        publish it. The start has answered ``launch_timeout`` and the control record says
        ``start_failed`` with no cgroup, so no Stop could find that engine: the launch must not be
        published, and its tree is ended under a Stop the daemon recorded."""
        daemon, composed = self.boot()
        control, gate = composed.control, self.hold_launch()
        first = control.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1',
                                           'client_key': 'late'})
        self.assertEqual((first['code'], (first.get('start_error') or {}).get('code')),
                         ('start_failed', 'launch_timeout'), first)
        run = first['run_id']
        proc = self.units.procs[f'recursion-run-{run}.service']
        self.assertIsNone(proc.poll(), 'a real engine process is alive behind the failed start')
        # A Stop sent in that window has no cgroup to act on; it is kept as intent and says so.
        stop = control.call('run.stop', {'run_id': run})
        self.assertEqual((stop['code'], stop.get('reason')), ('pending', 'cgroup_unknown'), stop)
        gate.release.set()
        self.assertTrue(gate.done.wait(self.HELD_BOUND_S), 'the launcher went on to publish')
        try:
            proc.wait(self.HELD_BOUND_S)
        except subprocess.TimeoutExpired:
            self.fail('the engine of a start that answered launch_timeout is still running')
        self.assertEqual(gate.published, [False], 'a launch whose start gave up is not published')
        for thread in threading.enumerate():
            if thread.name == f'recursion-run-{run}':
                thread.join(self.HELD_BOUND_S)
                self.assertFalse(thread.is_alive(), 'the route worker ended')
        ctx = gate.contexts[0]
        self.assertEqual((ctx.cgroup, ctx.process, len(self.units.started)), (None, None, 1))
        row = daemon.registry.get(run)
        self.assertEqual((row.stop_requested, row.state), (True, 'terminated'))  # ended under a recorded Stop
        status = control.call('run.status', {'run_id': run})['run']
        self.assertEqual((status['state'], status['cgroup'], status['observed']['state']),
                         ('start_failed', None, 'terminated'))
        # Stop of a start that failed keeps its standing answer; what matters is that nothing is alive.
        again = control.call('run.stop', {'run_id': run})
        self.assertEqual((again['code'], again.get('reason')), ('pending', 'cgroup_unknown'), again)

    def test_a_launch_published_as_its_start_gives_up_is_a_started_run(self):
        """The other order: the launcher publishes in the instant before the start gives the launch
        up. Giving up then finds a published launch and loses, so the start answers ``started`` and
        the run is an ordinary one that Stop reaches."""
        _, composed = self.boot()
        control, gate = composed.control, self.hold_launch()
        abandon = launcher.RunContext.abandon

        def too_late(ctx):
            gate.release.set()
            self.assertTrue(gate.done.wait(self.HELD_BOUND_S), 'the launcher published first')
            return abandon(ctx)

        patcher = mock.patch.object(launcher.RunContext, 'abandon', too_late)
        patcher.start()
        self.addCleanup(patcher.stop)
        answer = control.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1',
                                            'client_key': 'tie'})
        self.assertEqual((answer['code'], gate.published), ('started', [True]), answer)
        run = answer['run']['run_id']
        unit = f'recursion-run-{run}.service'
        proc = self.units.procs[unit]
        self.assertEqual((answer['run']['state'], answer['run']['cgroup']), ('running', f'/test.slice/{unit}'))
        self.assertIsNone(proc.poll())
        receipt = control.call('run.stop', {'run_id': run})
        self.assertEqual((receipt['code'], receipt['state']), ('stopped', 'stopped'), receipt)
        self.assertIsNotNone(proc.poll())  # the receipt came after the process was gone

    def test_a_start_that_gave_up_while_its_run_was_being_bound_launches_nothing(self):
        """The breaker store can keep a bind waiting for longer than the start waits. The start then
        gives up and answers ``launch_timeout`` while its run is still being bound. When the bind
        lands, the launcher has to look again before it launches anything: an engine started for a
        start that was already answered as failed is one nobody is waiting for. Nothing is timed:
        the bind is held on an event, and the start's wait is entered only once the bind is reached."""
        _, composed = self.boot()
        control = composed.control
        reached, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        bind, wait = composed.breaker._stored.bind_run, launcher.RunContext.wait_started

        def held_bind(*args, **kwargs):
            reached.set()
            release.wait(self.HELD_BOUND_S)
            return bind(*args, **kwargs)

        def runs_out(ctx, timeout_s):
            self.assertTrue(reached.wait(self.HELD_BOUND_S), 'the launcher got as far as binding the run')
            return wait(ctx, 0)

        with mock.patch.object(composed.breaker._stored, 'bind_run', side_effect=held_bind), \
                mock.patch.object(launcher.RunContext, 'wait_started', runs_out):
            answer = control.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1',
                                                'client_key': 'bound-late'})
            self.assertEqual((answer['code'], (answer.get('start_error') or {}).get('code')),
                             ('start_failed', 'launch_timeout'), answer)
            run = answer['run_id']
            self.assertEqual(self.units.started, [], 'nothing is launched while the run is being bound')
            release.set()
            for thread in threading.enumerate():
                if thread.name == f'recursion-run-{run}':
                    thread.join(self.HELD_BOUND_S)
                    self.assertFalse(thread.is_alive(), 'the route worker ended')
        self.assertEqual(self.units.started, [], 'an engine was launched for a start already answered as failed')
        self.assertEqual(control.call('run.status', {'run_id': run})['run']['state'], 'start_failed')

    def test_engine_gets_only_the_policy_environment_and_no_secret_is_in_the_unit_command(self):
        _, composed = self.boot()
        run_id = self.start(self.api(composed))
        init = until(lambda: next((l for l in self.lines(run_id) if l.get('subtype') == 'init'), None))
        home = self.state / 'homes' / 'claude_code'
        self.assertEqual(init['env_names'], ['HOME', 'LANG', 'PATH'])
        self.assertEqual(init['home'], str(home))
        self.assertEqual(stat.S_IMODE(os.stat(home).st_mode), 0o700)
        started = self.units.started[0]
        self.assertEqual(started['argv'][:4], [sys.executable, '-I', '-S', str(launcher.ENGINE_EXEC)])
        self.assertEqual(started['argv'][5:8], ['--', str(self.engine), '-p'])
        self.assertNotIn('never-in-a-child', json.dumps(started, default=str))
        self.assertFalse((self.state / 'runs' / run_id / 'env.fifo').exists())  # removed once it was read
        self.assertEqual(stat.S_IMODE(os.stat(self.state / 'runs' / run_id).st_mode), 0o700)
        self.assertEqual(started['cwd'], home)

    def test_run_that_finishes_reads_ended_with_its_route_result(self):
        daemon, composed = self.boot()
        api = self.api(composed)
        run_id = self.start(api, 'helper=0 fast=1 ticks=3')
        done = until(lambda: (lambda r: r if r.get('result') else None)(api.call('run.status', {'run_id': run_id})['run']))
        self.assertEqual((done['result']['status'], done['result']['text']),
                         ('ok', 'stand-in engine finished after 3 ticks'))
        until(lambda: daemon.reconcile(run_id).state == 'terminated')
        ended = api.call('run.status', {'run_id': run_id})['run']
        # Nobody stopped it: it is not "stopped", and it is no longer "running".
        self.assertEqual((ended['state'], ended['recorded_state'], ended['stop_attestation']), ('ended', 'running', None))
        listed = api.call('run.list')['runs'][0]
        self.assertEqual((listed['state'], listed['result']), ('ended', {'status': 'ok', 'code': None, 'detail': ''}))
        self.assertNotIn('output', listed)

    def test_stop_is_pending_until_the_tree_is_attested_gone(self):
        _, composed = self.boot(confirm_timeout_s=0.3)
        api = self.api(composed)
        run_id = self.start(api)
        unit = f'recursion-run-{run_id}.service'
        self.units.stubborn.add(unit)  # the stop request returns but the process stays
        receipt = api.call('run.stop', {'run_id': run_id})
        self.assertEqual((receipt['code'], receipt['state'], receipt['reason']), ('pending', 'pending', 'cgroup_populated'))
        self.assertIsNone(self.units.procs[unit].poll())
        status = api.call('run.status', {'run_id': run_id})['run']
        self.assertEqual((status['state'], status['stop_attestation'], status['observed']['state']),
                         ('stop_pending', None, 'stopping'))
        out = io.StringIO()
        self.assertEqual(cli.main(['stop', run_id], api, out), cli.EXIT_PENDING)
        self.units.stubborn.clear()
        composed.control.reconcile()  # the sweep's follow-up finishes the Stop through the same path
        self.assertEqual(api.call('run.status', {'run_id': run_id})['run']['state'], 'stopped')
        self.assertIsNotNone(self.units.procs[unit].poll())

    def test_start_refusals_are_typed_and_launch_nothing(self):
        self.routes['codex'] = {'route': {'engine': 'codex', 'model': 'm', 'connection': {
            'kind': 'api_key', 'id': 'key-1', 'credential_env': 'CODEX_API_KEY'}}, 'deadline_s': 30.0, 'binary': None}
        _, composed = self.boot()
        api = self.api(composed)
        no_route = api.call('run.start', {'tenant': 't1', 'engine': 'pi', 'prompt': 'x'})
        self.assertEqual((no_route['code'], no_route['start_error']['code']), ('start_failed', 'route_not_configured'))
        no_key = api.call('run.start', {'tenant': 't1', 'engine': 'codex', 'prompt': 'x'})
        self.assertEqual(no_key['start_error'], {'code': 'launch_refused', 'detail': 'no credential for key-1'})
        self.assertEqual(self.units.started, [])
        states = {r['state'] for r in api.call('run.list')['runs']}
        self.assertEqual(states, {'start_failed'})

    #: Routes the daemon has no credential custody for, each with what its method needs set in the
    #: daemon's environment. With those set the adapter itself accepts the route, so a refusal here is
    #: the daemon's own and not the adapter's "needs ... set".
    NO_CUSTODY_ROUTES = {
        'api_key_helper': ({'kind': 'api_key', 'id': 'work-helper', 'key_source': 'api_key_helper'}, {}),
        'bedrock': ({'kind': 'passthrough', 'id': 'aws-work', 'method': 'bedrock'},
                    {'CLAUDE_CODE_USE_BEDROCK': '1', 'AWS_REGION': 'us-east-1', 'AWS_PROFILE': 'work'}),
        'vertex': ({'kind': 'passthrough', 'id': 'gcp-work', 'method': 'vertex'},
                   {'CLAUDE_CODE_USE_VERTEX': '1', 'CLOUD_ML_REGION': 'us-east5',
                    'ANTHROPIC_VERTEX_PROJECT_ID': 'synthetic-project'}),
        'foundry': ({'kind': 'passthrough', 'id': 'azure-work', 'method': 'foundry'},
                    {'CLAUDE_CODE_USE_FOUNDRY': '1', 'ANTHROPIC_FOUNDRY_RESOURCE': 'synthetic-resource'}),
        'gateway': ({'kind': 'passthrough', 'id': 'gateway-work', 'method': 'gateway'},
                    {'ANTHROPIC_BASE_URL': 'https://gateway.invalid', 'ANTHROPIC_AUTH_TOKEN': 'synthetic-gateway-value'}),
    }

    def probe_engine(self):
        """An engine that leaves a file behind if it is ever executed, and then answers like a result."""
        ran = self.tmp / 'engine-ran'
        self.engine.write_text(
            '#!/usr/bin/python3 -I\nimport json, os, sys\n'
            f'open({str(ran)!r}, "w").write(json.dumps(sorted(os.environ)))\n'
            'sys.stdin.read()\n'
            'print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "ran"}), flush=True)\n')
        os.chmod(self.engine, 0o700)
        return ran

    def test_api_key_helper_route_does_not_silently_fall_back_to_personal_oauth_token(self):
        """R1-3: a helper-key or passthrough route is refused ``launch_refused`` and nothing is launched.
        Before, it started under the user's sign-in and was recorded as the other connection."""
        ran = self.probe_engine()
        self.environ['CLAUDE_CONFIG_DIR'] = str(self.tmp / 'custom-claude-cfg')
        self.environ['CLAUDE_CODE_OAUTH_TOKEN'] = 'synthetic-oauth-test-value'
        base = dict(self.environ)
        for name, (connection, needs) in self.NO_CUSTODY_ROUTES.items():
            with self.subTest(route=name):
                self.environ = {**base, **needs}
                self.routes = {'claude_code': {
                    'route': {'engine': 'claude_code', 'model': 'm', 'connection': dict(connection)},
                    'deadline_s': 60.0, 'binary': str(self.engine)}}
                try:
                    with mock.patch.object(adapter.log, 'error') as logged:
                        _, composed = self.boot()
                    api = self.api(composed)
                    composed.breaker.bind_run = binds = mock.Mock(return_value=None)
                    answer = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'hi'})
                    self.assertEqual(answer['code'], 'start_failed', answer)
                    self.assertEqual(answer['start_error']['code'], 'launch_refused', answer)
                    self.assertTrue(answer['start_error']['detail'].startswith('no credential custody: '), answer)
                    self.assertEqual(self.units.started, [], 'a unit was started')
                    self.assertFalse(ran.exists(), 'the engine was executed')
                    binds.assert_not_called()  # refused before the run is bound to the connection it names
                    run = api.call('run.status', {'run_id': answer['run_id']})['run']
                    self.assertEqual((run['state'], run['cgroup'], run['observed']), ('start_failed', None, None))
                    row = next(r for r in api.call('route.list')['routes'] if r['id'] == 'engine:claude_code')
                    self.assertEqual((row['configured'], row['sign_in']), (True, connection['kind']))
                    self.assertTrue(row['blocker'].startswith('launch_refused: no credential custody: '), row)
                    # Said once when the routes load, too: the operator need not start a run to find out.
                    said = [call.args[0] % call.args[1:] for call in logged.call_args_list]
                    self.assertTrue(any(line.startswith('route claude_code cannot start (launch_refused): '
                                                        'no credential custody: ') for line in said), said)
                finally:
                    self.shutdown()
                    self.kill_units()
                    self.units.started.clear()
                    self.units.procs.clear()
                    ran.unlink(missing_ok=True)

    def test_a_route_file_with_a_helper_key_route_refuses_that_route_and_starts_the_other(self):
        """R1-3 through ``routes.json``: the refused route does not take the subscription route with it."""
        ran = self.probe_engine()
        config = self.tmp / 'config' / 'recursion'
        config.mkdir(parents=True, mode=0o700)
        standin = self.tmp / 'bin' / 'codex-standin' / 'claude'
        standin.parent.mkdir(mode=0o700)
        shutil.copyfile(STANDIN, standin)
        os.chmod(standin, 0o700)
        routes = config / adapter.ROUTES_FILE
        routes.write_text(json.dumps({'routes': {'claude_code': {
            'model': 'm', 'connection': {'kind': 'api_key', 'id': 'work-helper', 'key_source': 'api_key_helper'},
            'deadline_s': 60, 'binary': str(self.engine)}}}))
        os.chmod(routes, 0o600)
        self.environ['CLAUDE_CODE_OAUTH_TOKEN'] = 'synthetic-oauth-test-value'
        self.routes = None  # read the operator's file
        with mock.patch.object(adapter.log, 'error'):
            _, composed = self.boot()
        api = self.api(composed)
        answer = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'hi'})
        self.assertEqual(answer['code'], 'start_failed', answer)
        self.assertEqual(answer['start_error']['code'], 'launch_refused', answer)
        self.assertEqual((self.units.started, ran.exists()), ([], False))
        self.shutdown()
        # The same file with the subscription route: it starts, as before.
        routes.write_text(json.dumps({'routes': {'claude_code': {
            'model': 'stand-in-model', 'api_key_helper': 'absent',
            'connection': {'kind': 'subscription', 'id': 'stand-in-login'},
            'deadline_s': 120, 'binary': str(standin)}}}))
        _, composed = self.boot()
        self.start(self.api(composed))
        self.assertEqual(len(self.units.started), 1)

    def test_a_fallback_route_without_custody_is_refused_with_the_route_that_lists_it(self):
        """R1-3 through ``limits.fallback``: once the primary connection is at a limit the route service
        launches the next fallback, so a helper-key or passthrough fallback would start under the sign-in
        too. The route that lists one is refused whole, before anything is bound or launched."""
        ran = self.probe_engine()
        self.environ['CLAUDE_CODE_OAUTH_TOKEN'] = 'synthetic-oauth-test-value'
        base = dict(self.environ)
        for name, (connection, needs) in self.NO_CUSTODY_ROUTES.items():
            with self.subTest(fallback=name):
                self.environ = {**base, **needs}
                self.routes = {'claude_code': {
                    'route': {'engine': 'claude_code', 'model': 'm', 'api_key_helper': 'absent',
                              'connection': {'kind': 'subscription', 'id': 'stand-in-login'},
                              'limits': {'on_limit': 'fallback', 'fallback': [
                                  {'engine': 'claude_code', 'model': 'm', 'connection': dict(connection)}]}},
                    'deadline_s': 60.0, 'binary': str(self.engine)}}
                try:
                    with mock.patch.object(adapter.log, 'error') as logged:
                        _, composed = self.boot()
                    # The primary is at its limit, which is when the service would switch to the fallback.
                    composed.breaker._stored.report('subscription:stand-in-login', 'plan_limit')
                    composed.breaker.bind_run = binds = mock.Mock(return_value=None)
                    api = self.api(composed)
                    answer = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'hi'})
                    self.assertEqual(answer['code'], 'start_failed', answer)
                    self.assertEqual(answer['start_error']['code'], 'launch_refused', answer)
                    self.assertTrue(answer['start_error']['detail'].startswith('no credential custody: fallback 1: '),
                                    answer)
                    self.assertEqual(self.units.started, [], 'a unit was started')
                    self.assertFalse(ran.exists(), 'the engine was executed')
                    binds.assert_not_called()
                    row = next(r for r in api.call('route.list')['routes'] if r['id'] == 'engine:claude_code')
                    self.assertTrue(row['blocker'].startswith('launch_refused: no credential custody: fallback 1: '), row)
                    said = [call.args[0] % call.args[1:] for call in logged.call_args_list]
                    self.assertTrue(any('no credential custody: fallback 1: ' in line for line in said), said)
                finally:
                    self.shutdown()
                    self.kill_units()
                    self.units.started.clear()
                    self.units.procs.clear()
                    ran.unlink(missing_ok=True)
        # The same list when it is only shown to the user (on_limit: ask): nothing is launched from it,
        # so the subscription route starts as it did before.
        self.environ = dict(base)
        self.routes = {'claude_code': {
            'route': {'engine': 'claude_code', 'model': 'm', 'api_key_helper': 'absent',
                      'connection': {'kind': 'subscription', 'id': 'other-login'},
                      'limits': {'on_limit': 'ask', 'fallback': [
                          {'engine': 'claude_code', 'model': 'm',
                           'connection': dict(self.NO_CUSTODY_ROUTES['api_key_helper'][0])}]}},
            'deadline_s': 60.0, 'binary': str(self.engine)}}
        _, composed = self.boot()
        self.start(self.api(composed), 'hi')
        self.assertEqual(len(self.units.started), 1)

    def test_route_unsupported_names_only_the_routes_without_custody(self):
        def entry(connection):
            return {'route': {'engine': 'claude_code', 'model': 'm', 'connection': connection}, 'deadline_s': 1.0}

        for name, (connection, _) in self.NO_CUSTODY_ROUTES.items():
            self.assertTrue(adapter.route_unsupported(entry(connection)).startswith('no credential custody: '), name)
        for allowed in ({'kind': 'subscription', 'id': 'login'},
                        {'kind': 'api_key', 'id': 'key-1', 'credential_env': 'ANTHROPIC_API_KEY'},
                        {'kind': 'api_key', 'id': 'key-1', 'credential_env': 'ANTHROPIC_API_KEY', 'key_source': 'custody'}):
            self.assertIsNone(adapter.route_unsupported(entry(allowed)), allowed)
        for malformed in (None, {}, {'route': None}, {'route': {}}, entry(None), entry('passthrough')):
            self.assertIsNone(adapter.route_unsupported(malformed), malformed)  # the route contract refuses these

        def with_limits(limits):
            listed = entry({'kind': 'subscription', 'id': 'login'})
            listed['route']['limits'] = limits
            return listed

        helper = {'engine': 'claude_code', 'model': 'm', 'connection': self.NO_CUSTODY_ROUTES['api_key_helper'][0]}
        other = {'engine': 'claude_code', 'model': 'm', 'connection': {'kind': 'subscription', 'id': 'other-login'}}
        # A fallback the service would launch from refuses the entry, and is named by its place in the list.
        self.assertEqual(adapter.route_unsupported(with_limits({'on_limit': 'fallback', 'fallback': [other, helper]})),
                         'no credential custody: fallback 2: a key_source api_key_helper route is not launched')
        self.assertIsNone(adapter.route_unsupported(with_limits({'on_limit': 'fallback', 'fallback': [other]})))
        # A list that is only shown to the user is never launched from: the subscription route stays as it was.
        for shown in ({'on_limit': 'ask', 'fallback': [helper]}, {'on_limit': 'wait', 'fallback': [helper]},
                      {'fallback': [helper]}):
            self.assertIsNone(adapter.route_unsupported(with_limits(shown)), shown)
        for malformed in ('fallback', {'on_limit': 'fallback'}, {'on_limit': 'fallback', 'fallback': 'x'},
                          {'on_limit': 'fallback', 'fallback': [None, 'x', {}]}):
            self.assertIsNone(adapter.route_unsupported(with_limits(malformed)), malformed)  # the contract refuses these

    # -- CLI -------------------------------------------------------------------------------------
    def run_cli(self, argv, path):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.run(argv, lambda: SocketAPI(path, timeout_s=30))
        return code, json.loads(out.getvalue())

    def test_cli_exit_codes_with_the_daemon_up_and_down(self):
        _, composed = self.boot()
        path = composed.server.path
        self.assertEqual(self.run_cli(['list'], path), (0, {'code': 'ok', 'runs': []}))
        code, started = self.run_cli(['start', '--tenant', 't1', '--engine', 'claude_code',
                                      '--prompt', 'helper=0 fast=1'], path)
        self.assertEqual((code, started['code']), (0, 'started'))
        run_id = started['run']['run_id']
        self.assertEqual(self.run_cli(['status', run_id], path)[0], 0)
        self.assertEqual(self.run_cli(['status', 'run-none'], path), (4, {'code': 'run_unknown', 'run_id': 'run-none'}))
        self.assertEqual(self.run_cli(['conditions'], path)[0], 0)
        code, receipt = self.run_cli(['stop', run_id], path)
        self.assertEqual((code, receipt['code']), (0, 'stopped'))
        self.shutdown()  # daemon down: the socket is gone
        code, answer = self.run_cli(['list'], path)
        self.assertEqual((code, answer['code'], answer['delivered']), (1, 'control_api_unavailable', False))
        code, answer = self.run_cli(['stop', run_id], path)
        self.assertEqual((code, answer['code']), (1, 'control_api_unavailable'))  # never "stopped" unanswered
        with mock.patch.dict(os.environ, {'XDG_RUNTIME_DIR': str(self.runtime)}):
            from recursion_core.control import __main__ as entry
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(entry.main(['list']), 1)
            self.assertEqual(json.loads(out.getvalue())['code'], 'control_api_unavailable')

    def test_packaged_entry_point_reaches_the_running_daemon(self):
        _, composed = self.boot()
        done = subprocess.run([sys.executable, '-B', '-m', 'recursion_core.control', 'list'], text=True,
                              capture_output=True, timeout=60, check=False,
                              env={'PYTHONPATH': str(Path(launcher.__file__).parents[2]),
                                   'XDG_RUNTIME_DIR': str(self.runtime), 'PATH': '/usr/bin:/bin'})
        self.assertEqual((done.returncode, json.loads(done.stdout)), (0, {'code': 'ok', 'runs': []}))

    def test_socket_api_reports_what_it_knows_about_delivery(self):
        class Client:
            def __init__(self, error=None, reply=None):
                self.error, self.reply = error, reply

            def request(self, message):
                if self.error:
                    raise self.error
                return self.reply

            def close(self):
                pass

        def api(client):
            return SocketAPI('/nonexistent/control.sock', connect=lambda path, timeout_s: client)

        self.assertEqual(api(Client(TransportBusy('busy'))).call('run.stop', {'run_id': 'r'}),
                         {'code': 'control_api_unavailable', 'delivered': False, 'detail': 'busy'})
        lost = api(Client(TimeoutError())).call('run.stop', {'run_id': 'r'})
        self.assertEqual((lost['code'], lost['delivered']), ('control_api_unavailable', 'unknown'))
        refused = api(Client(reply={'ok': False, 'error': {'code': 'scope_refused'}})).call('run.list')
        self.assertEqual(refused, {'code': 'control_api_unavailable', 'delivered': True, 'detail': 'daemon:scope_refused'})
        self.assertEqual(api(Client(reply={'ok': True, 'result': {'code': 'pending'}})).call('run.stop'),
                         {'code': 'pending'})

    def test_a_peer_inside_a_run_unit_gets_no_control(self):
        _, composed = self.boot()
        with mock.patch.object(adapter, 'peer_is_engine', return_value=True):
            answer = self.api(composed).call('run.list')
            # Refused at accept, before a connection slot or a frame (ADV1-4): the request was never delivered.
            self.assertEqual(answer, {'code': 'control_api_unavailable', 'delivered': False,
                                      'detail': 'daemon:scope_refused'})
            self.assertEqual(composed.server.refused, ['not_admitted'])
            # The per-request check stays: a peer that is inside a run unit by the time it sends a frame.
            conn = mock.Mock(peer=mock.Mock(pid=os.getpid()))
            self.assertEqual(composed.control.handle({'op': 'control', 'method': 'run.list', 'params': {}}, conn),
                             {'ok': False, 'error': {'code': 'scope_refused', 'detail': 'peer is inside a run unit'}})
        self.assertFalse(adapter.peer_is_engine(os.getpid()))
        for unreadable in (None, 0, -1, 2 ** 22 + 12345):
            self.assertTrue(adapter.peer_is_engine(unreadable))  # fail closed

    # -- GUI -------------------------------------------------------------------------------------
    def gui(self, gui, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection('127.0.0.1', gui.address[1], timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, response.read().decode()
        finally:
            conn.close()

    def test_gui_door_is_a_real_device_token_and_stop_is_the_same_stop(self):
        _, composed = self.boot()
        token_file = self.runtime / 'recursion' / 'gui-device-token'
        token = token_file.read_text().strip()
        self.assertEqual(stat.S_IMODE(os.stat(token_file).st_mode), 0o600)
        self.assertGreaterEqual(len(token), 40)
        run_id = self.start(self.api(composed))
        with LoopbackGUI(composed.client, composed.door, port=0) as gui:
            self.assertEqual(gui.address[0], '127.0.0.1')
            bearer = {'Authorization': 'Bearer ' + token}
            for headers in ({}, {'Authorization': 'Bearer ' + token[:-1]}, {'Authorization': 'Bearer '},
                            {'Cookie': 'recursion_device=wrong'}, {'Authorization': token}):
                status, page = self.gui(gui, 'GET', '/', headers)
                self.assertEqual(status, 401, headers)
                self.assertIn('device_not_authenticated', page)
            status, page = self.gui(gui, 'GET', '/', bearer)
            self.assertEqual(status, 200)
            # The inventory is the daemon's own: the configured route, the adapter with no route, no bar claimed.
            self.assertNotIn('Route inventory unavailable', page)
            self.assertNotIn('not_implemented', page)
            self.assertIn('<th scope="row">engine:claude_code</th><td>engine</td><td>claude_code</td><td>subscription</td>',
                          page)
            self.assertIn('route_not_configured: no entry for this engine in routes.json', page)
            self.assertIn('no bar evidence is recorded by the daemon', page)
            self.assertNotIn('MATURE', page)
            self.assertIn('gap:engine:gemini', page)  # what the daemon does not have is still a gap, not hidden
            # No plugin is installed: the O7 read has no source, and says so in words.
            status, read = self.gui(gui, 'GET', '/read?command=operator.health.inspect', bearer)
            self.assertEqual(status, 200)
            self.assertIn('Unavailable: control_api_503:unavailable: no operator plugin is installed', read)
            self.assertEqual(self.gui(gui, 'GET', '/', {'Cookie': 'a=b; recursion_device=' + token})[0], 200)
            origin = 'http://127.0.0.1:%d' % gui.address[1]
            form = {'Content-Type': 'application/x-www-form-urlencoded', 'Origin': origin}
            body = f'run_id={run_id}&confirm=explicit'
            self.assertEqual(self.gui(gui, 'POST', '/stop', form, body)[0], 401)  # no token: no Stop
            self.assertIsNone(self.units.procs[f'recursion-run-{run_id}.service'].poll())
            status, page = self.gui(gui, 'POST', '/stop', {**form, **bearer}, body)
            self.assertEqual(status, 200)
            self.assertIn('Stop state reported by the control API: <strong>stopped</strong>', page)
        self.assertEqual(self.api(composed).call('run.status', {'run_id': run_id})['run']['state'], 'stopped')
        self.shutdown()
        self.assertFalse(token_file.exists())
        self.assertFalse(adapter.DeviceDoor(self.runtime / 'recursion')({'HTTP_AUTHORIZATION': 'Bearer ' + token}))

    # -- route inventory, plugins and O7 reads through the daemon --------------------------------
    def install_fixture_plugin(self, key, source=fx.OPERATOR_SOURCE):
        config = Path(self.environ['XDG_CONFIG_HOME']) / 'recursion'
        fx.write_install(config, trusted={'dev': key.public}, grants=[fx.grant_for(source, key=key)])
        fx.write_plugin(config / 'plugins' / 'fixture', source, key=key)
        fx.ensure_revocation_store(self.state)
        return config / 'plugins' / 'fixture'

    def test_route_and_plugin_inventory_are_reads_of_the_running_daemon(self):
        _, composed = self.boot()
        api = self.api(composed)
        answer = api.call('route.list')
        self.assertEqual((answer['code'], answer['breaker_store']), ('ok', 'durable'))
        rows = {row['id']: row for row in answer['routes']}
        self.assertEqual(sorted(rows), ['engine:claude_code', 'engine:codex', 'plugin_panels', 'surface:cli'])
        self.assertEqual(rows['engine:claude_code']['breaker'],
                         {'connection': 'subscription:stand-in-login', 'state': 'closed', 'tripped_in_store': False})
        self.assertEqual((rows['engine:claude_code']['configured'], rows['engine:claude_code']['model']),
                         (True, 'stand-in-model'))
        self.assertEqual((rows['engine:codex']['configured'], rows['engine:codex']['blocker']),
                         (False, 'route_not_configured: no entry for this engine in routes.json'))
        self.assertTrue(all(row['maturity'] == 'beta' and row['bars'] == {} for row in rows.values()))
        plugins = api.call('plugin.list')
        self.assertEqual((plugins['code'], plugins['plugins']), ('ok', []))
        self.assertTrue(plugins['containment'].startswith('none:'))
        self.assertEqual(api.call('run.list'), {'code': 'ok', 'runs': []})  # the run methods are unchanged
        self.assertEqual(api.call('plugin.install')['code'], 'method_unknown')

    def test_missing_cryptography_is_visible_on_every_surface_and_the_daemon_keeps_running(self):
        config = Path(self.environ['XDG_CONFIG_HOME']) / 'recursion'
        marker = self.tmp / 'plugin-code-ran'
        source = f'open({str(marker)!r}, "w").close()\n'.encode() + fx.OPERATOR_SOURCE
        fx.write_install(config, grants=[fx.grant_for(source)])
        fx.write_plugin(config / 'plugins' / 'fixture', source)
        with self.assertLogs('recursion_core.daemon.plugins', 'ERROR'):
            _, composed = self.boot(plugin_options={'verification_available': lambda: False})  # SIMULATED: no cryptography
        api = self.api(composed)
        self.assertFalse(marker.exists())
        listed = api.call('plugin.list')
        self.assertEqual(listed['verification'], 'unavailable: cryptography missing; install recipe in plugin_security/README.md')
        self.assertEqual([(p['state'], p['code']) for p in listed['plugins']], [('refused', 'plugin_verification_unavailable')])
        row = next(r for r in api.call('route.list')['routes'] if r['class'] == 'plugin')
        self.assertEqual(row['blocker'], 'refused: plugin_verification_unavailable: cryptography missing; '
                                         'install recipe in plugin_security/README.md; registry label: unlisted; '
                                         'a label, not a gate')
        token = (self.runtime / 'recursion' / 'gui-device-token').read_text().strip()
        with LoopbackGUI(composed.client, composed.door, plugins=composed.plugins.registries, port=0) as gui:
            bearer = {'Authorization': 'Bearer ' + token}
            status, page = self.gui(gui, 'GET', '/', bearer)
            self.assertEqual(status, 200)
            self.assertIn('refused: plugin_verification_unavailable: cryptography missing', page)
            _, read = self.gui(gui, 'GET', '/read?command=operator.positions.inspect', bearer)
            self.assertIn('Unavailable: control_api_503:unavailable: plugin_verification_unavailable', read)
        run_id = self.start(api)  # runs, reads and Stop are untouched by the refusal
        self.assertEqual(api.call('run.stop', {'run_id': run_id})['code'], 'stopped')

    @needs_crypto
    def test_daemon_gui_reads_o7_through_the_loaded_plugin_and_the_one_venue_filter(self):
        self.install_fixture_plugin(Key())
        # SIMULATED GIL state (off): this suite also runs on GIL builds; the real probe runs in the evidence harness.
        _, composed = self.boot(plugin_options={'gil_probe': FakeGilProbe()})
        api = self.api(composed)
        listed = api.call('plugin.list')['plugins']
        self.assertEqual([(p['plugin_id'], p['state'], p['trust'], p['permissions']) for p in listed],
                         [('fixture.operator', 'loaded', 'signed', ['read', 'panel'])])
        rows = {row['id']: row for row in api.call('route.list')['routes']}
        self.assertTrue(rows['plugin:fixture.operator']['configured'])
        self.assertTrue(rows['plugin_panels']['configured'])
        self.assertIs(gui_surface.filter_venue_rows, gui_panels.filter_venue_rows)
        from recursion_core.daemon import __main__ as entry
        token = (self.runtime / 'recursion' / 'gui-device-token').read_text().strip()
        bearer = {'Authorization': 'Bearer ' + token}
        with mock.patch.object(gui_surface, 'filter_venue_rows', wraps=gui_panels.filter_venue_rows) as shared:
            # The daemon's own GUI entry (what main() calls), with the panels the plugin host loaded.
            gui = entry._start_gui(composed.client, composed.door, composed.plugins.registries, 0, announced=False)
            try:
                self.assertEqual(self.gui(gui, 'GET', '/panel?id=fixture.positions')[0], 401)
                status, home = self.gui(gui, 'GET', '/', bearer)
                self.assertEqual(status, 200)
                self.assertIn('Fixture positions', home)
                self.assertIn('loaded signed; permissions: read, panel', home)
                self.assertIn('gap:venue_use:kalshi:fixture_read', home)
                status, page = self.gui(gui, 'GET', '/panel?id=fixture.positions', bearer)
                self.assertEqual(status, 200)
                status, raw = self.gui(gui, 'GET', '/read?command=operator.positions.inspect', bearer)
                self.assertEqual(status, 200)
                _, broken = self.gui(gui, 'GET', '/panel?id=fixture.health', bearer)
            finally:
                gui.__exit__(None, None, None)
        # The declared venue filtered the rows after the read, in the one shared filter.
        self.assertEqual([call.args[1] for call in shared.call_args_list], ['kalshi'])
        read = shared.call_args_list[0].args[0]
        self.assertEqual([row['symbol'] for row in read['result']['positions']], ['FIXTURE-OWN-ROW', 'FIXTURE-OTHER-ROW'])
        self.assertIn('FIXTURE-OWN-ROW', page)
        self.assertNotIn('FIXTURE-OTHER-ROW', page)
        self.assertNotIn('FIXTURE-UNLABELLED-TOTAL', page)
        self.assertIn('Withheld: data not labelled <code>kalshi</code>', page)
        self.assertIn('Status reported by the control API: <strong>ok</strong>', page)
        # The unscoped read shows what the plugin answered; a failing reader is typed, not a page error.
        self.assertIn('FIXTURE-OTHER-ROW', raw)
        self.assertIn('Unavailable: control_api_502:unavailable: operator plugin failed: RuntimeError', broken)

    def test_no_second_copy_of_the_venue_filter_exists_in_core(self):
        import ast
        core = Path(launcher.__file__).parents[2]
        found = []
        for path in sorted(core.glob('recursion_core/**/*.py')):
            if '/tests/' in path.as_posix():
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and 'venue' in node.name \
                        and ('filter' in node.name or node.name.startswith('_venue_only')):
                    found.append(f'{path.relative_to(core).as_posix()}:{node.name}')
        self.assertEqual(found, ['recursion_core/gui/panels.py:filter_venue_rows', 'recursion_core/gui/panels.py:_venue_only'])
        daemon_gui = (Path(launcher.__file__).with_name('gui.py')).read_text(encoding='utf-8')
        self.assertIn('from recursion_core.gui import compose', daemon_gui)

    # -- TUI over the socket ---------------------------------------------------------------------
    def run_tui(self, lines):
        from recursion_core.control import tui as tui_entry
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {'XDG_RUNTIME_DIR': str(self.runtime)}):
            code = tui_entry.main(['--plain'], stdin=io.StringIO(''.join(line + '\n' for line in lines)),
                                  stdout=out, stderr=err, environ={'TERM': 'dumb'})
        return code, out.getvalue(), err.getvalue()

    def test_tui_start_list_status_and_stop_act_on_the_real_daemon(self):
        _, composed = self.boot()
        api = self.api(composed)
        code, text, err = self.run_tui(['start --tenant t1 --engine claude_code --prompt "helper=0 fast=1" --client-key tui-1',
                                        'list', 'q'])
        self.assertEqual((code, err), (0, ''))
        self.assertIn('answer run.start status=started', text)
        run, = api.call('run.list')['runs']
        run_id = run['run_id']
        unit = self.units.procs[f'recursion-run-{run_id}.service']
        self.assertIsNone(unit.poll())  # the TUI's start launched the real unit; closing the TUI stopped nothing
        self.assertEqual(run['start_key']['client_key'], 'tui-1')
        code, text, err = self.run_tui([f'status {run_id}', f'stop {run_id}', 'q'])
        self.assertEqual((code, err), (0, ''))
        self.assertIn('answer run.status status=ok', text)
        self.assertIn('answer run.stop status=stopped', text)
        self.assertIsNotNone(until(lambda: unit.poll()))
        self.assertEqual(api.call('run.status', {'run_id': run_id})['run']['state'], 'stopped')
        self.shutdown()  # daemon down: the TUI says so and raises nothing
        code, text, err = self.run_tui(['list', f'stop {run_id}', 'q'])
        self.assertEqual((code, err), (0, ''))
        self.assertIn('status=control_api_unavailable', text)
        self.assertIn('UNAVAILABLE: control API unavailable', text)
        self.assertNotIn('status=stopped', text)
        self.assertNotIn('Traceback', text)

    # -- durable breaker -------------------------------------------------------------------------
    def test_a_typed_limit_trips_the_breaker_and_the_trip_survives_a_daemon_restart(self):
        _, composed = self.boot()
        api = self.api(composed)
        run_id = self.start(api, 'limit=1')  # the STAND-IN engine prints a typed limit result; no vendor is involved
        done = until(lambda: (lambda r: r if r.get('result') else None)(api.call('run.status', {'run_id': run_id})['run']))
        self.assertEqual((done['result']['code'], done['result']['breaker_effect']), ('plan_limit', 'opened'))
        row = next(r for r in api.call('route.list')['routes'] if r['id'] == 'engine:claude_code')
        self.assertEqual(row['breaker'], {'connection': 'subscription:stand-in-login', 'state': 'open', 'tripped_in_store': True})
        refused = api.call('run.start', {'tenant': 't2', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1'})
        self.assertEqual((refused['code'], refused['start_error']['code']), ('start_failed', 'breaker_open'))
        self.shutdown()

        # A new daemon on the same state directory: nothing in memory, the trip is read from the store.
        _, composed = self.boot()
        api = self.api(composed)
        row = next(r for r in api.call('route.list')['routes'] if r['id'] == 'engine:claude_code')
        self.assertEqual((row['breaker']['state'], row['breaker']['tripped_in_store']), ('open', True))
        self.assertTrue(row['blocker'].startswith('breaker open on this connection (typed limit)'))
        with self.assertLogs('recursion_core.daemon.breaker', 'WARNING'):
            refused = api.call('run.start', {'tenant': 't2', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1'})
        self.assertEqual((refused['code'], refused['start_error']['code']), ('start_failed', 'breaker_open'))
        self.assertEqual(len(self.units.started), 1, 'the refused starts launched nothing')
        stored, created = daemon_breaker.open_breaker_store(self.state, clock=time.monotonic)
        self.addCleanup(stored.close)
        self.assertFalse(created)
        # The limited run is bound to host and recorded as faulted: no effect may cite it (4.2).
        with self.assertRaises(adapter.Refused) as caught:
            stored.check(run_id, 'subscription:stand-in-login', 'host')
        self.assertEqual(caught.exception.code, 'run_faulted')

    def test_fallback_route_validates_representable_connection_and_binds_launched_route(self):
        self.routes['claude_code']['route']['limits'] = {
            'on_limit': 'fallback',
            'fallback': [{'engine': 'claude_code', 'model': 'fallback-model', 'api_key_helper': 'absent',
                          'connection': {'kind': 'subscription', 'id': 'bad space id'}}]}
        _, composed = self.boot()
        api = self.api(composed)
        refused = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1'})
        self.assertEqual((refused['code'], (refused.get('start_error') or {}).get('code')),
                         ('start_failed', 'breaker_connection_unrepresentable'), refused)
        self.shutdown()

        self.routes['claude_code']['route']['limits'] = {
            'on_limit': 'fallback',
            'fallback': [{'engine': 'claude_code', 'model': 'fallback-model', 'api_key_helper': 'absent',
                          'connection': {'kind': 'subscription', 'id': 'fallback-login'}}]}
        _, composed = self.boot()
        composed.breaker._stored.report('subscription:stand-in-login', 'plan_limit')
        api = self.api(composed)
        started = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 ticks=1 fast=1'})
        self.assertEqual(started['code'], 'started', started)
        rid = started['run']['run_id']
        until(lambda: (api.call('run.status', {'run_id': rid})['run'].get('result') or {}).get('status') == 'ok')
        bound = composed.breaker._stored.check(rid, 'subscription:fallback-login', 'host')
        self.assertEqual(bound, {'provider': 'claude_code', 'model_version': 'fallback-model'})

    def test_cached_connection_cannot_launch_without_durable_binding(self):
        import sqlite3
        _, composed = self.boot()
        self.assertTrue(composed.breaker.admit('subscription:stand-in-login', 'm', 't1')['admitted'])
        with mock.patch.object(composed.breaker._stored, 'bind_run',
                               side_effect=sqlite3.OperationalError('disk I/O error')):
            answer = self.api(composed).call('run.start', {
                'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1'})
        self.assertEqual(answer['code'], 'start_failed', answer)
        self.assertEqual(answer['start_error']['code'], 'launch_refused', answer)
        self.assertIn('breaker_bind_failed:', answer['start_error']['detail'])
        self.assertEqual(self.units.started, [])
        rid = self.start(self.api(composed), 'helper=0 fast=1')
        self.assertEqual(self.api(composed).call('run.stop', {'run_id': rid})['code'], 'stopped')

    def test_only_a_fallback_list_the_daemon_would_launch_from_is_checked_for_its_connections(self):
        """A fallback list that is only shown to the user (``on_limit`` ask or wait) is never launched
        from, so a connection id in it that the breaker store cannot represent does not refuse the
        route that lists it. A list the daemon would launch from (``on_limit`` fallback) still does,
        and the route's own connection is checked whatever ``on_limit`` says."""
        pristine = json.loads(json.dumps(self.routes))
        listed = {'engine': 'claude_code', 'model': 'fallback-model', 'api_key_helper': 'absent',
                  'connection': {'kind': 'subscription', 'id': 'bad space id'}}  # valid for the route contract
        for on_limit in ('ask', 'wait', 'fallback'):
            for bad_primary in (False, True):
                with self.subTest(on_limit=on_limit, bad_primary=bad_primary):
                    self.routes = json.loads(json.dumps(pristine))
                    route = self.routes['claude_code']['route']
                    if bad_primary:
                        route['connection']['id'] = 'bad primary id'
                    route['limits'] = {'on_limit': on_limit, 'fallback': [dict(listed)]}
                    _, composed = self.boot()
                    try:
                        api = self.api(composed)
                        launched = len(self.units.started)
                        answer = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code',
                                                        'prompt': 'helper=0 fast=1'})
                        if bad_primary or on_limit == 'fallback':
                            self.assertEqual((answer['code'], (answer.get('start_error') or {}).get('code')),
                                             ('start_failed', 'breaker_connection_unrepresentable'), answer)
                            self.assertEqual(len(self.units.started), launched, 'a refused start launched nothing')
                        else:
                            self.assertEqual(answer['code'], 'started', answer)
                            self.assertEqual(len(self.units.started), launched + 1)
                            api.call('run.stop', {'run_id': answer['run']['run_id']})
                    finally:
                        self.shutdown()

    def test_every_route_in_a_fallback_list_the_daemon_would_launch_from_is_checked(self):
        """Not the first entry alone: the route service tries the list in order, so any entry can be the
        one that is launched. An id the store cannot represent refuses the start wherever it stands."""
        pristine = json.loads(json.dumps(self.routes))

        def listed(connection_id):
            return {'engine': 'claude_code', 'model': 'fallback-model', 'api_key_helper': 'absent',
                    'connection': {'kind': 'subscription', 'id': connection_id}}

        for place in (2, 3):
            with self.subTest(place_of_the_entry_in_the_list=place):
                entries = [listed(f'fallback-login-{number}') for number in range(1, place)] + [listed('bad space id')]
                self.routes = json.loads(json.dumps(pristine))
                self.routes['claude_code']['route']['limits'] = {'on_limit': 'fallback', 'fallback': entries}
                _, composed = self.boot()
                try:
                    answer = self.api(composed).call('run.start', {'tenant': 't1', 'engine': 'claude_code',
                                                                   'prompt': 'helper=0 fast=1'})
                    self.assertEqual((answer['code'], (answer.get('start_error') or {}).get('code')),
                                     ('start_failed', 'breaker_connection_unrepresentable'), answer)
                    self.assertEqual(self.units.started, [], 'a refused start launched nothing')
                finally:
                    self.shutdown()

    def test_a_launch_beside_a_breaker_with_no_admission_on_record_is_refused(self):
        """The launcher binds a run to what the breaker admitted for it. The route service asks the
        breaker before every launch, so no path in the daemon launches without that record. Here the
        record is made to go missing: the launch is refused, and no engine is started unbound."""
        _, composed = self.boot()
        admit_without_a_record = composed.breaker._inner.admit  # admits, and notes nothing on the run
        with mock.patch.object(composed.breaker, 'admit', side_effect=admit_without_a_record):
            answer = self.api(composed).call('run.start', {'tenant': 't1', 'engine': 'claude_code',
                                                           'prompt': 'helper=0 fast=1'})
        self.assertEqual(answer['code'], 'start_failed', answer)
        self.assertEqual(answer['start_error'], {'code': 'launch_refused', 'detail': 'breaker_admission_missing'})
        self.assertEqual(self.units.started, [])
        rid = self.start(self.api(composed), 'helper=0 fast=1')  # with the record, the same start launches
        self.assertEqual(self.api(composed).call('run.stop', {'run_id': rid})['code'], 'stopped')

    def test_the_pidfd_is_closed_when_the_process_wrapper_cannot_be_made(self):
        """The pidfd of the unit's main process is opened just before the wrapper that then owns it. When
        the wrapper cannot be made nothing owns the descriptor, and the launcher closes it with the rest
        of the failed launch. It stayed open before: one descriptor lost for each such failure."""
        _, composed = self.boot()
        api = self.api(composed)
        opened = []
        real_open = ProcessUnitManager.open_main_pidfd

        def open_and_note(manager, group, pid):
            pidfd = real_open(manager, group, pid)
            opened.append((pidfd, os.readlink(f'/proc/self/fd/{pidfd}')))  # the link names what the number is
            return pidfd

        def still_that_pidfd(pidfd, link):
            try:
                return os.readlink(f'/proc/self/fd/{pidfd}') == link
            except OSError:
                return False

        with mock.patch.object(ProcessUnitManager, 'open_main_pidfd', open_and_note), \
                mock.patch.object(launcher, 'UnitEngineProcess',
                                  side_effect=OSError('the process wrapper could not be made')):
            answer = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1'})
            self.assertEqual(answer['code'], 'start_failed', answer)
            self.assertEqual(len(opened), 1, 'the launch never got as far as the pidfd: nothing was tested')
            closed = until(lambda: not still_that_pidfd(*opened[0]), 5)
            if not closed:
                os.close(opened[0][0])  # not left open in the test process either
            self.assertTrue(closed, 'the pidfd of the failed launch was left open')
        self.assertEqual(len(self.units.started), 1)
        self.assertTrue(until(lambda: all(proc.poll() is not None for proc in self.units.procs.values())),
                        'the unit of the failed launch was left running')
        rid = self.start(api, 'helper=0 fast=1')  # the next start launches and stops as usual
        self.assertEqual(api.call('run.stop', {'run_id': rid})['code'], 'stopped')

    def engine_row(self, api):
        return next(r for r in api.call('route.list')['routes'] if r['id'] == 'engine:claude_code')

    def test_a_model_name_outside_the_id_grammar_starts_and_is_bound_as_given(self):
        """The store records a model as the route gives it when it is printable ASCII with no space, so a
        vendor's own spelling starts like any other name, and the run's binding holds the exact string."""
        pristine = json.loads(json.dumps(self.routes))
        for name in ('opus[1m]', 'claude-sonnet-4.5(beta)', 'a+b'):
            with self.subTest(model=name):
                self.routes = json.loads(json.dumps(pristine))
                self.routes['claude_code']['route']['model'] = name
                _, composed = self.boot()
                try:
                    api = self.api(composed)
                    launched = len(self.units.started)
                    answer = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code',
                                                    'prompt': 'helper=0 fast=1'})
                    self.assertEqual(answer['code'], 'started', answer)
                    self.assertEqual(len(self.units.started), launched + 1)
                    rid = answer['run']['run_id']
                    self.assertEqual(composed.breaker._stored.check(rid, 'subscription:stand-in-login', 'host'),
                                     {'provider': 'claude_code', 'model_version': name})
                    self.assertNotIn('breaker_model_unrepresentable', self.engine_row(api)['blocker'])
                    api.call('run.stop', {'run_id': rid})
                finally:
                    self.shutdown()

    def test_a_model_the_store_cannot_record_is_refused_before_the_breaker_is_asked(self):
        """Too long, a space, a control character, not ASCII: the run's binding could not hold the name. The start
        is refused with a code of its own before the breaker is asked and before anything is launched,
        and route.list names it as the route's blocker."""
        pristine = json.loads(json.dumps(self.routes))
        for name in ('m' * 129, 'claude sonnet 4.5', 'opus\x07', 'mod\u00e8le'):
            with self.subTest(model=ascii(name)[:24]):
                self.routes = json.loads(json.dumps(pristine))
                self.routes['claude_code']['route']['model'] = name
                _, composed = self.boot()
                try:
                    api = self.api(composed)
                    with mock.patch.object(composed.breaker, 'admit', wraps=composed.breaker.admit) as admit:
                        answer = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code',
                                                        'prompt': 'helper=0 fast=1'})
                    self.assertEqual(answer['code'], 'start_failed', answer)
                    self.assertEqual(answer['start_error'],
                                     {'code': 'breaker_model_unrepresentable', 'detail': 'model'})
                    admit.assert_not_called()
                    self.assertEqual(self.units.started, [], 'a refused start launched nothing')
                    self.assertEqual(self.engine_row(api)['blocker'], 'breaker_model_unrepresentable: model')
                finally:
                    self.shutdown()

    def test_a_fallback_model_the_store_cannot_record_refuses_only_a_list_the_daemon_would_launch_from(self):
        """As for a connection id: a fallback list that is only shown to the user (``on_limit`` ask or
        wait) is never launched from, so a model in it that the store cannot record blocks nothing. In
        a list the daemon would launch from it refuses the start, wherever it stands in the list."""
        pristine = json.loads(json.dumps(self.routes))

        def listed(model, login):
            return {'engine': 'claude_code', 'model': model, 'api_key_helper': 'absent',
                    'connection': {'kind': 'subscription', 'id': login}}

        cases = (('ask', 1, None), ('wait', 1, None),
                 ('fallback', 1, 'fallback 1: model'), ('fallback', 2, 'fallback 2: model'))
        for on_limit, place, refusal in cases:
            with self.subTest(on_limit=on_limit, place_of_the_entry_in_the_list=place):
                entries = [listed('fallback-model', f'fallback-login-{number}') for number in range(1, place)]
                entries.append(listed('mod\u00e8le', 'fallback-login-9'))
                self.routes = json.loads(json.dumps(pristine))
                self.routes['claude_code']['route']['limits'] = {'on_limit': on_limit, 'fallback': entries}
                _, composed = self.boot()
                try:
                    api = self.api(composed)
                    launched = len(self.units.started)
                    answer = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code',
                                                    'prompt': 'helper=0 fast=1'})
                    blocker = self.engine_row(api)['blocker']
                    if refusal is None:
                        self.assertEqual(answer['code'], 'started', answer)
                        self.assertEqual(len(self.units.started), launched + 1)
                        self.assertNotIn('breaker_model_unrepresentable', blocker)
                        api.call('run.stop', {'run_id': answer['run']['run_id']})
                    else:
                        self.assertEqual((answer['code'], answer.get('start_error')), (
                            'start_failed', {'code': 'breaker_model_unrepresentable', 'detail': refusal}), answer)
                        self.assertEqual(len(self.units.started), launched, 'a refused start launched nothing')
                        self.assertEqual(blocker, f'breaker_model_unrepresentable: {refusal}')
                finally:
                    self.shutdown()

    def test_a_route_with_no_model_is_still_the_validators_to_refuse(self):
        """A model that is missing, empty or not text is refused by the route validator, request_invalid,
        as it was before the store's rule was looked at before launch. That check leaves such a route
        alone, for the route itself and for a route in a fallback list the daemon would launch from."""
        pristine = json.loads(json.dumps(self.routes))
        for where in ('route', 'fallback'):
            for model in ('', None, 7, 'no model key'):
                with self.subTest(where=where, model=repr(model)):
                    self.routes = json.loads(json.dumps(pristine))
                    route = self.routes['claude_code']['route']
                    target = route
                    if where == 'fallback':
                        target = {'engine': 'claude_code', 'model': 'fallback-model', 'api_key_helper': 'absent',
                                  'connection': {'kind': 'subscription', 'id': 'fallback-login'}}
                        route['limits'] = {'on_limit': 'fallback', 'fallback': [target]}
                    if model == 'no model key':
                        del target['model']
                    else:
                        target['model'] = model
                    _, composed = self.boot()
                    try:
                        api = self.api(composed)
                        answer = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code',
                                                        'prompt': 'helper=0 fast=1'})
                        self.assertEqual(answer['code'], 'start_failed', answer)
                        self.assertEqual(answer['start_error'], {'code': 'request_invalid', 'detail': 'route.model'})
                        self.assertEqual(self.units.started, [], 'a refused start launched nothing')
                        self.assertNotIn('breaker_model_unrepresentable', self.engine_row(api)['blocker'])
                    finally:
                        self.shutdown()

    def test_a_breaker_store_that_cannot_be_read_refuses_starts_and_keeps_reads(self):
        path = daemon_breaker.store_path(self.state)
        Registry(self.state).close()
        path.parent.mkdir(mode=0o700)
        path.write_bytes(b'not a breaker store')
        with self.assertLogs('recursion_core.daemon.control_adapter', 'ERROR'):
            _, composed = self.boot()
        api = self.api(composed)
        self.assertEqual(api.call('run.list'), {'code': 'ok', 'runs': []})
        self.assertEqual(api.call('route.list')['breaker_store'], 'unavailable: breaker_store_invalid')
        refused = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1'})
        self.assertEqual((refused['code'], refused['start_error']),
                         ('start_failed', {'code': 'breaker_store_unavailable', 'detail': 'breaker_store_invalid'}))
        self.assertEqual(self.units.started, [])
        self.assertEqual(path.read_bytes(), b'not a breaker store')

    # -- restart ---------------------------------------------------------------------------------
    def test_restart_recovers_runs_and_reports_what_happened_while_the_daemon_was_down(self):
        _, composed = self.boot()
        api = self.api(composed)
        survivor = self.start(api, key='survivor')
        ended = self.start(api, key='ended')
        cut_short = self.start(api, key='cut-short')
        stopped = self.start(api, key='stopped')
        self.assertEqual(api.call('run.stop', {'run_id': stopped})['code'], 'stopped')
        self.shutdown()  # the daemon goes away; the units do not
        unit = 'recursion-run-%s.service'
        self.assertIsNone(self.units.procs[unit % survivor].poll())
        os.killpg(self.units.procs[unit % ended].pid, signal.SIGKILL)  # ends with no daemon watching
        self.units.procs[unit % ended].wait()
        # A Stop whose durable intent was written and whose receipt never was: the previous daemon
        # died between Daemon.stop's registry write and the control record.
        registry = Registry(self.state)
        registry.request_stop(cut_short)
        registry.close()

        daemon, composed = self.boot()
        api = self.api(composed)
        runs = {r['run_id']: r for r in api.call('run.list')['runs']}
        self.assertEqual(set(runs), {survivor, ended, cut_short, stopped})
        self.assertEqual((runs[survivor]['state'], runs[survivor]['observed']['state']), ('running', 'running'))
        self.assertEqual((runs[ended]['state'], runs[ended]['recorded_state']), ('ended', 'running'))
        self.assertEqual(runs[stopped]['state'], 'stopped')
        self.assertEqual(runs[stopped]['stop_attestation']['proof'], 'empty')
        # The sweep replayed the Stop, and the control record got its attested receipt.
        self.assertEqual(runs[cut_short]['state'], 'stopped')
        self.assertEqual(runs[cut_short]['stop_attestation']['cgroup'], f'/test.slice/{unit % cut_short}')
        self.assertIsNotNone(self.units.procs[unit % cut_short].poll())
        # Start dedupe survives the restart, and the survivor is still stoppable.
        replay = api.call('run.start', {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'helper=0 fast=1',
                                        'client_key': 'survivor'})
        self.assertEqual((replay['code'], replay['duplicate'], replay['run']['run_id']), ('started', True, survivor))
        self.assertEqual(len(self.units.started), 4)
        self.assertEqual(api.call('run.stop', {'run_id': survivor})['code'], 'stopped')
        self.assertIsNotNone(self.units.procs[unit % survivor].poll())

    def test_restart_settles_a_start_the_previous_daemon_never_finished_recording(self):
        daemon, composed = self.boot()
        registry = composed.control.registry
        intent = {'run_id': 'run-neverlaunched', 'tenant': 't1', 'engine': 'claude_code', 'state': 'starting',
                  'cgroup': None, 'started_at': 1.0, 'stop': None, 'start_key': None}
        registry.put(dict(intent))
        # A launch that reached the unit but not the control record.
        launched = self.start(self.api(composed))
        row = registry.get(launched)
        row.update(state='starting', cgroup=None)
        registry.put(row)
        self.shutdown()
        _, composed = self.boot()
        api = self.api(composed)
        self.assertEqual(api.call('run.status', {'run_id': 'run-neverlaunched'})['run']['state'], 'start_failed')
        adopted = api.call('run.status', {'run_id': launched})['run']
        self.assertEqual((adopted['state'], adopted['cgroup']),
                         ('running', f'/test.slice/recursion-run-{launched}.service'))
        self.assertEqual(api.call('run.stop', {'run_id': launched})['code'], 'stopped')

    def test_unobservable_unit_is_never_reported_running(self):
        daemon, composed = self.boot()
        api = self.api(composed)
        run_id = self.start(api)
        unit = f'recursion-run-{run_id}.service'
        proc = self.units.procs.pop(unit)  # the manager no longer knows the unit, and nothing saw it end
        self.addCleanup(lambda: (os.killpg(proc.pid, signal.SIGKILL), proc.wait()))
        daemon.sweep()
        status = api.call('run.status', {'run_id': run_id})['run']
        self.assertEqual((status['state'], status['recorded_state'], status['observed']['state']),
                         ('unknown', 'running', 'unknown'))
        receipt = api.call('run.stop', {'run_id': run_id})
        self.assertEqual(receipt['code'], 'stopped')  # stop answered "not loaded" and the unit is gone: attested
        self.units.procs[unit] = proc

    # -- durable control records -------------------------------------------------------------------
    def test_control_records_are_durable_and_keep_the_compare_and_swap(self):
        store = Registry(self.state)
        self.addCleanup(store.close)
        registry = adapter.DurableRunRegistry(store, processes=lambda pid: False)
        first = registry.put({'run_id': 'run-a', 'tenant': 't', 'engine': 'codex', 'state': 'running',
                              'cgroup': '/x/recursion-run-run-a.service', 'started_at': 1.0, 'stop': None,
                              'start_key': {'client_key': 'k', 'engine': 'codex', 'prompt_sha256': 'h'}})
        self.assertEqual(first['generation'], 1)
        with self.assertRaises(StaleGeneration):
            registry.put(dict(first, generation=0, state='starting'))
        stopped = dict(first, state='stopped', stop_attestation={
            'proof': 'empty', 'cgroup': first['cgroup'], 'cgroup_marker': first['cgroup_marker'],
            'member_ids': [], 'generation': 1})
        registry.put(stopped)
        reloaded = adapter.DurableRunRegistry(store, processes=lambda pid: False)
        self.assertEqual(reloaded.get('run-a')['state'], 'stopped')
        self.assertEqual(reloaded.get('run-a')['generation'], 2)
        self.assertEqual(reloaded.find_start('t', 'k')['run_id'], 'run-a')
        with self.assertRaises(StaleGeneration):  # stopped stays terminal after a restart too
            reloaded.put(dict(reloaded.get('run-a'), state='running'))
        self.assertNotEqual(reloaded._new_marker(), reloaded._new_marker())
        with self.assertRaises(ValueError):
            store.control_put('../escape', '{}')
        self.assertEqual(stat.S_IMODE(os.stat(self.state / 'runs.sqlite3').st_mode), 0o600)

    def test_a_stopped_record_with_no_attestation_is_refused_at_load(self):
        store = Registry(self.state)
        self.addCleanup(store.close)
        store.control_put('run-b', json.dumps({'run_id': 'run-b', 'tenant': 't', 'engine': 'codex', 'state': 'stopped',
                                               'cgroup': '/x/recursion-run-run-b.service', 'generation': 3}))
        with self.assertRaises(StopUnattested):
            adapter.DurableRunRegistry(store)

    def test_a_failed_durable_write_leaves_the_record_unchanged_and_is_typed(self):
        _, composed = self.boot()
        api = self.api(composed)
        run_id = self.start(api)
        before = composed.control.registry.get(run_id)
        with mock.patch.object(Registry, 'control_put', side_effect=OSError('disk')):
            receipt = api.call('run.stop', {'run_id': run_id})
        # Cleanup ran and was attested; the receipt says it is not recorded.
        self.assertEqual((receipt['code'], receipt['recorded']), ('stopped', False))
        self.assertEqual(composed.control.registry.get(run_id)['generation'], before['generation'])
        self.assertEqual(api.call('run.stop', {'run_id': run_id}).get('recorded'), None)  # written on the retry
        self.assertEqual(composed.control.registry.get(run_id)['state'], 'stopped')

    # -- route file --------------------------------------------------------------------------------
    def test_route_file_is_read_only_when_it_is_the_operators_and_nothing_is_defaulted(self):
        path = self.tmp / 'routes.json'
        self.assertEqual(adapter.load_routes(path), {})
        entry = {'model': 'm', 'connection': {'kind': 'subscription', 'id': 'login'}, 'deadline_s': 60,
                 'binary': '/opt/bin/claude'}
        path.write_text(json.dumps({'routes': {'claude_code': entry}}))
        os.chmod(path, 0o600)
        routes = adapter.load_routes(path)
        self.assertEqual(routes['claude_code'], {'route': {'model': 'm', 'engine': 'claude_code', 'connection': {
            'kind': 'subscription', 'id': 'login'}}, 'deadline_s': 60.0, 'binary': '/opt/bin/claude'})
        os.chmod(path, 0o666)
        with self.assertRaises(adapter.RoutesUnreadable):
            adapter.load_routes(path)
        os.chmod(path, 0o600)
        for bad in ({'routes': {'pi': entry}}, {'routes': {'codex': dict(entry, deadline_s=0)}},
                    {'routes': {'codex': dict(entry, binary='claude')}}, {'routes': []}, []):
            path.write_text(json.dumps(bad))
            with self.assertRaises(adapter.RoutesUnreadable):
                adapter.load_routes(path)
        path.write_text('{not json')
        with self.assertRaises(adapter.RoutesUnreadable):
            adapter.load_routes(path)


@unittest.skipUnless(LINUX, LINUX_ONLY)
class LauncherTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-launch-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o700)

    def launcher(self, engine='claude_code', daemon=None, manager=None):
        return launcher.ProductionLauncher(engine, daemon or mock.Mock(), manager or mock.Mock(), self.tmp)

    def refusal(self, call):
        with self.assertRaises(c.RouteError) as caught:
            call()
        self.assertEqual(caught.exception.code, c.LAUNCH_REFUSED)
        return caught.exception.detail

    def test_child_environment_is_the_policy_over_the_adapters_environment(self):
        make = self.launcher().child_environment
        home = str(self.tmp / 'homes' / 'claude_code')
        sub = make({'PATH': '/usr/bin:/bin', 'HOME': '/home/operator', 'LANG': 'C', 'CLAUDE_CODE_OAUTH_TOKEN': 'tok'})
        self.assertEqual((sub.auth_mode, sub.to_dict()), ('subscription', {
            'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HOME': home, 'CLAUDE_CODE_OAUTH_TOKEN': 'tok'}))
        key = make({'PATH': '/usr/bin:/bin', 'HOME': '/home/operator', 'ANTHROPIC_API_KEY': 'sk-route'})
        self.assertEqual((key.auth_mode, key['ANTHROPIC_API_KEY'], key['HOME']), ('api_key', 'sk-route', home))
        cloud = make({'PATH': '/usr/bin:/bin', 'CLAUDE_CODE_USE_BEDROCK': '1', 'AWS_REGION': 'us-east-1'})
        self.assertEqual((cloud.auth_mode, cloud['CLAUDE_CODE_USE_BEDROCK']), ('cloud_provider', '1'))
        self.assertNotIn('AWS_REGION', cloud)  # not on the policy's allowlist
        codex = self.launcher('codex').child_environment({'PATH': '/usr/bin:/bin', 'CODEX_API_KEY': 'ck'})
        self.assertEqual((codex.auth_mode, codex['CODEX_API_KEY']), ('api_key', 'ck'))

    def test_child_environment_refusals_are_typed_and_name_no_value(self):
        make = self.launcher().child_environment
        # A credential the route selected that the policy would silently drop: a different sign-in would run.
        gateway = self.refusal(lambda: make({'PATH': '/usr/bin:/bin', 'ANTHROPIC_AUTH_TOKEN': 'gw-secret'}))
        self.assertEqual(gateway, 'child_env:ANTHROPIC_AUTH_TOKEN:not_carried_by_policy')
        openai = self.refusal(lambda: self.launcher('codex').child_environment(
            {'PATH': '/usr/bin:/bin', 'OPENAI_API_KEY': 'ok-secret'}))
        self.assertEqual(openai, 'child_env:OPENAI_API_KEY:not_carried_by_policy')
        self.assertEqual(self.refusal(lambda: make({'PATH': '/usr/bin::/bin'})), 'child_env:PATH:path_empty_entry')
        both = self.refusal(lambda: make({'PATH': '/usr/bin', 'ANTHROPIC_API_KEY': 'k', 'CLAUDE_CODE_USE_VERTEX': '1'}))
        self.assertEqual(both, 'child_env:route:key_and_cloud_provider')
        with self.assertRaises(ValueError):
            self.launcher('pi')

    def test_launch_refuses_without_a_run_and_never_widens_the_launch(self):
        launch = self.launcher()
        self.assertEqual(self.refusal(lambda: launch(['claude'], env={})), 'no_run_context')
        ctx = launcher.RunContext('run-1')
        with launcher.bound_run(ctx):
            self.assertEqual(self.refusal(lambda: launch(['claude'], env={}, shell=True)), 'launch_option_denied')
            self.assertEqual(self.refusal(lambda: launch(['claude'], env={}, cwd='/')), 'launch_option_denied')
            self.assertEqual(self.refusal(lambda: launch('claude -p', env={})), 'argv_malformed')
            self.assertEqual(self.refusal(lambda: launch(['claude'], env={'PATH': '/nonexistent-dir-for-test'})),
                             'child_env:-:argv0_not_found')
            ctx.launches = 1
            self.assertEqual(self.refusal(lambda: launch(['claude'], env={})), 'run_already_launched')
            ctx.launches, ctx.cancelled = 0, True
            self.assertEqual(self.refusal(lambda: launch(['claude'], env={})), 'start_abandoned')
        self.assertEqual(self.refusal(lambda: launch(['claude'], env={})), 'no_run_context')
        launch._daemon.start.assert_not_called()

    def test_a_launcher_refusal_is_a_typed_route_result_not_an_engine_fault(self):
        clock = FakeClock()
        breaker = ConnectionBreaker(clock)
        service = RouteService({'claude_code': ClaudeCodeAdapter(self.launcher(), clock, lambda *_: '',
                                                                 {'PATH': '/usr/bin:/bin'})}, breaker, clock)
        result = service.handle(request())
        self.assertEqual((result['code'], result['detail'], result['breaker_effect']),
                         (c.LAUNCH_REFUSED, 'no_run_context', 'none'))

    def test_a_systemd_run_that_cannot_pass_argv_verbatim_refuses_the_launch(self):
        # ADV1-11: no --expand-environment=no, no launch. The flag is never dropped to make an old systemd work.
        for version in ('systemd 253 (253.5-1)\n', 'systemd 249\n', '', 'not systemd\n',
                        subprocess.CalledProcessError(1, ['systemd-run']), FileNotFoundError(2, 'systemd-run')):
            with self.subTest(version=version):
                manager = launcher.EngineUnitManager()
                calls = []

                def call(argv, version=version, calls=calls):
                    calls.append(argv)
                    if isinstance(version, BaseException):
                        raise version
                    return version

                manager._call = call
                with self.assertRaises(c.RouteError) as caught:
                    manager.start('recursion-run-run-1.service', ['/opt/claude', '$HOME'])
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 (c.LAUNCH_REFUSED, 'systemd_run_cannot_pass_argv_verbatim'))
                self.assertEqual(calls, [['systemd-run', '--version']])
        manager = launcher.EngineUnitManager()
        manager._call = lambda argv: 'systemd 254 (254.1)\n' if '--version' in argv else ''
        manager.start('recursion-run-run-1.service', ['/opt/claude', '$HOME'])

    def test_unit_command_carries_the_916_stop_properties_and_file_stdio(self):
        manager = launcher.EngineUnitManager()
        calls = []
        manager._call = lambda argv: calls.append(argv) or ('systemd 257 (257.13-1)\n' if '--version' in argv else '')
        run_dir = self.tmp / 'runs' / 'run-1'
        launch = self.launcher(manager=manager)
        manager.prepare('recursion-run-run-1.service', properties=launch.unit_properties(run_dir),
                        working_directory=self.tmp / 'homes' / 'claude_code')
        manager.start('recursion-run-run-1.service', launch.unit_argv('/opt/claude', ['claude', '-p'], run_dir / 'env.fifo'))
        self.assertEqual(calls, [['systemd-run', '--version'], [
            'systemd-run', '--user', '--quiet', '--unit=recursion-run-run-1.service', '--service-type=exec',
            '--expand-environment=no', '--property=KillMode=control-group', '--property=Delegate=yes', '--property=RemainAfterExit=yes',
            '--property=KillSignal=SIGINT', '--property=TimeoutStopSec=2s', '--property=SendSIGKILL=yes',
            f'--property=StandardInput=file:{run_dir}/stdin.fifo',
            f'--property=StandardOutput=append:{run_dir}/stdout.jsonl',
            f'--property=StandardError=append:{run_dir}/stderr.log',
            f'--working-directory={self.tmp}/homes/claude_code', '--',
            sys.executable, '-I', '-S', str(launcher.ENGINE_EXEC), f'{run_dir}/env.fifo', '--', '/opt/claude', '-p']])
        # No PartOf/BindsTo to the daemon, no environment and no PAM session in the unit command.
        self.assertFalse([a for a in calls[1] if 'PartOf' in a or 'BindsTo' in a or 'setenv' in a.lower()
                          or 'Environment' in a or 'PAMName' in a])
        with self.assertRaises(ValueError):
            manager.start('recursion-run-run-2.service', [])
        manager.start('recursion-run-run-3.service', ['/opt/claude'])
        self.assertEqual([call[:2] for call in calls[2:]], [['systemd-run', '--user']])  # the version is read once
        self.assertFalse(launcher._unit_path_ok('/tmp/with space/run'))
        self.assertFalse(launcher._unit_path_ok('/tmp/a/../b'))
        self.assertTrue(launcher._unit_path_ok(str(run_dir)))

    def test_unit_identity_and_pidfd_bind_to_the_units_cgroup(self):
        manager = launcher.EngineUnitManager()
        manager._call = lambda argv: 'ControlGroup=/app.slice/recursion-run-x.service\nMainPID=%d\n' % os.getpid()
        self.assertEqual(manager.unit_identity('recursion-run-x.service'),
                         ('/app.slice/recursion-run-x.service', os.getpid()))
        manager._call = lambda argv: 'ControlGroup=../escape\nMainPID=\n'
        self.assertEqual(manager.unit_identity('recursion-run-x.service'), ('', 0))
        # This process is not in that cgroup: a reused or foreign pid gets no pidfd.
        self.assertIsNone(manager.open_main_pidfd('/app.slice/recursion-run-x.service', os.getpid()))
        self.assertIsNone(manager.open_main_pidfd('', os.getpid()))
        own = Path('/proc/self/cgroup').read_text().splitlines()[0].split(':', 2)[-1]
        fd = manager.open_main_pidfd(own, os.getpid())
        self.assertIsNotNone(fd)
        os.close(fd)

    def test_kill_tree_answers_empty_only_on_an_attested_end(self):
        class FakeDaemon:
            def __init__(self, states, clear):
                self.states, self.clear = list(states), clear
                self.stopped, self.seen, self.walked = [], [], []

            def stop(self, run_id, *, cgroup=None):
                self.stopped.append((run_id, cgroup))

            def reconcile(self, run_id, *, cgroup=None):
                self.seen.append((run_id, cgroup))
                state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
                return Run(run_id, f'recursion-run-{run_id}.service', True, state, BOOT, '')

            def cgroup_clear(self, run_id, cgroup):
                self.walked.append((run_id, cgroup))
                return self.clear

        def tree(*states, clear=True):
            clock = FakeClock(0.0)
            daemon = FakeDaemon(states, clear)
            return daemon, launcher.UnitKillTree(daemon, poll_s=0.5, clock=clock, sleep=clock.advance)

        group = '/user.slice/app.slice/recursion-run-run-7.service'
        daemon, kill = tree('terminated')
        kill.request_stop(group)
        self.assertEqual(daemon.stopped, [('run-7', group)])  # the path goes to the daemon with the Stop
        self.assertEqual(kill.confirm(group, 5.0), EMPTY)
        self.assertEqual((daemon.seen, daemon.walked), ([('run-7', group)], [('run-7', group)]))
        self.assertEqual(tree('stopping', 'stopping', 'terminated')[1].confirm(group, 5.0), EMPTY)
        # A terminated row is not enough: the path itself has to read absent or empty in this call.
        self.assertEqual(tree('terminated', clear=False)[1].confirm(group, 2.0), POPULATED)
        self.assertEqual(tree('terminated', clear=None)[1].confirm(group, 2.0), UNKNOWN)
        watched, watching = tree('stopping', clear=False)
        self.assertEqual(watching.confirm(group, 2.0), POPULATED)
        self.assertEqual(watched.walked, [], 'the path is walked only once the row reads terminated')
        self.assertEqual(tree('running')[1].confirm(group, 2.0), POPULATED)
        self.assertEqual(tree('stopping')[1].confirm(group, 2.0), POPULATED)
        self.assertEqual(tree('unknown')[1].confirm(group, 2.0), UNKNOWN)
        self.assertEqual(tree('starting')[1].confirm(group, 2.0), TIMEOUT)
        self.assertEqual(tree('lost_reboot')[1].confirm(group, 2.0), UNKNOWN)  # nothing saw it end
        for bad in ('', 'recursion-run-run-7.service', '/a/../recursion-run-run-7.service', '/a/other.service', None):
            with self.assertRaises(ValueError):
                kill.request_stop(bad)
            with self.assertRaises(ValueError):
                kill.confirm(bad, 1.0)
        self.assertEqual(daemon.stopped, [('run-7', group)])

    def test_engine_process_reads_lines_until_the_main_process_is_gone(self):
        out = self.tmp / 'stdout.jsonl'
        out.write_bytes(b'')
        os.mkfifo(self.tmp / 'stdin.fifo', 0o600)
        stdin = os.open(self.tmp / 'stdin.fifo', os.O_RDWR | os.O_NONBLOCK)
        child_in = os.open(self.tmp / 'stdin.fifo', os.O_RDONLY | os.O_NONBLOCK)
        os.set_blocking(child_in, True)
        child_out = open(out, 'ab')
        child = subprocess.Popen([sys.executable, '-c', 'import sys, time\n'
                                  'line = sys.stdin.readline()\nprint("got " + line.strip(), flush=True)\n'
                                  'time.sleep(0.3)\nsys.stdout.write("tail-without-newline")'],
                                 stdin=child_in, stdout=child_out)
        os.close(child_in)
        child_out.close()
        self.addCleanup(child.wait)
        daemon = mock.Mock()
        process = launcher.UnitEngineProcess(daemon, 'run-1', stdin, out, os.pidfd_open(child.pid))
        self.addCleanup(process.close)
        with self.assertRaises(ReadTimeout):
            process.read_line(0.1)
        process.send('hello')
        process.close_stdin()
        with self.assertRaises(BrokenPipeError):
            process.send('after close')
        self.assertEqual(process.read_line(10), 'got hello')
        self.assertEqual(process.read_line(10), 'tail-without-newline')
        self.assertIsNone(process.read_line(10))
        process.fence('deadline')
        daemon.stop.assert_called_once_with('run-1')
        daemon.stop.side_effect = OSError('systemctl')
        with self.assertLogs(launcher.log, 'ERROR'):
            process.fence('again')  # a failed fence is logged, never raised into the route result
        self.assertEqual(process.fenced, ['deadline', 'again'])

    def test_engine_exec_reads_exactly_one_environment_and_refuses_anything_else(self):
        fifo = self.tmp / 'env.fifo'
        os.mkfifo(fifo, 0o600)
        fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, fd)
        payload = json.dumps({'HOME': '/h', 'PATH': '/usr/bin'}).encode()
        os.write(fd, b'%d\n' % len(payload) + payload)
        self.assertEqual(engine_exec.read_env(str(fifo)), {'HOME': '/h', 'PATH': '/usr/bin'})
        for bad in (b'x\n{}', b'999999\n{}', b'2\n[]', b'12\n{"A=B": "1"}', b'8\n{"A": 1}'):
            os.write(fd, bad)
            with self.assertRaises(ValueError):
                engine_exec.read_env(str(fifo))
            try:
                os.read(fd, 65536)  # drain what a refused read left behind
            except BlockingIOError:
                pass
        # End to end: the engine sees only the given environment, and a bad launch runs nothing.
        os.write(fd, b'%d\n' % len(payload) + payload)
        ran = subprocess.run([sys.executable, '-I', '-S', str(launcher.ENGINE_EXEC), str(fifo), '--', '/usr/bin/env'],
                             capture_output=True, text=True, timeout=30, env={'LEAK': '1'}, check=False)
        self.assertEqual(sorted(ran.stdout.split()), ['HOME=/h', 'PATH=/usr/bin'])
        refused = subprocess.run([sys.executable, '-I', '-S', str(launcher.ENGINE_EXEC), str(fifo), '--', 'env'],
                                 capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual((refused.returncode, refused.stdout), (127, ''))


class HeldRoute:
    """A route service that launches nothing: each request waits here until the test lets it go."""

    def __init__(self):
        self.changed = threading.Condition()
        self.calls = []  # (run id, release event), in the order the route workers got here

    def handle(self, request):
        release = threading.Event()
        with self.changed:
            self.calls.append((request['request_id'], release))
            self.changed.notify_all()
        release.wait()
        return {'request_id': request['request_id'], 'code': 'engine_exited', 'detail': 'held route let go'}

    def reached(self, count, bound_s):
        """True once ``count`` requests got here. ``bound_s`` only ends a wait that would never end."""
        with self.changed:
            return self.changed.wait_for(lambda: len(self.calls) >= count, bound_s)

    def let_go(self, index=None):
        with self.changed:
            held = self.calls if index is None else [self.calls[index]]
            for _, release in held:
                release.set()


@unittest.skipUnless(LINUX, LINUX_ONLY)
class StartInFlightTest(unittest.TestCase):
    """A start whose launch outlived the start timeout leaves its route worker running. A second start
    of that run id while the worker is still there is refused ``start_in_flight``. The refusal used to
    be raised while the starter held its own lock, and recording it takes that lock: the thread never
    came back, and every later start, every worker's cleanup and ``active()`` waited behind it.

    Each call that could wait for ever is made on its own thread. ``BOUND_S`` only ends a wait that
    would otherwise never end, so it decides how long a failure takes and never whether a test passes.
    """

    BOUND_S = 30.0
    ENTRY = {'route': {'engine': 'claude_code', 'model': 'held'}, 'deadline_s': 5}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-inflight-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.route = HeldRoute()
        self.addCleanup(self.route.let_go)
        # start_timeout_s=0: a start gives up at once, with no waiting, while its route worker is held.
        self.starter = adapter.RouteStarter(self.route, {'claude_code': self.ENTRY}, mock.Mock(closed=False),
                                            self.tmp, start_timeout_s=0)

    def answered(self, call, *args):
        """What ``call`` answered, or None if it has not answered at all."""
        box = []

        def run():
            try:
                box.append(('returned', call(*args)))
            except adapter.StartRefused as refused:
                box.append(('refused', refused.code))

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(self.BOUND_S)
        return box[0] if box else None

    def worker_ended(self, run_id):
        for thread in threading.enumerate():
            if thread.name == f'recursion-run-{run_id}':
                thread.join(self.BOUND_S)
                if thread.is_alive():
                    return False
        return True

    @staticmethod
    def params(run_id):
        return {'run_id': run_id, 'engine': 'claude_code', 'tenant': 't1', 'prompt': 'hi'}

    def test_a_second_start_of_a_run_still_in_flight_is_refused_and_the_starter_goes_on(self):
        starter, route = self.starter, self.route
        run, other = 'run-' + 'a' * 32, 'run-' + 'b' * 32
        self.assertEqual(self.answered(starter, self.params(run)), ('refused', 'launch_timeout'))
        self.assertTrue(route.reached(1, self.BOUND_S), 'the first route worker is held in the route')
        # The same run id again, while that worker is still there.
        self.assertEqual(self.answered(starter, self.params(run)), ('refused', 'start_in_flight'))
        self.assertEqual(starter.failures[run], {'code': 'start_in_flight', 'detail': ''})
        self.assertEqual([run_id for run_id, _ in route.calls], [run], 'the refused start launched nothing')
        # The starter is not wedged: it says the run is in flight, and another run id gets its own worker.
        self.assertEqual(self.answered(starter.active, run), ('returned', True))
        self.assertEqual(self.answered(starter, self.params(other)), ('refused', 'launch_timeout'))
        self.assertTrue(route.reached(2, self.BOUND_S), 'the other run reached the route')
        self.assertEqual(route.calls[1][0], other)
        # Once the first worker has ended, the run id is free and can be started again.
        route.let_go(0)
        self.assertTrue(self.worker_ended(run), 'the first route worker ended')
        self.assertEqual(self.answered(starter.active, run), ('returned', False))
        self.assertEqual(self.answered(starter, self.params(run)), ('refused', 'launch_timeout'))
        self.assertTrue(route.reached(3, self.BOUND_S), 'the run was launched again')
        self.assertEqual(route.calls[2][0], run)
        self.assertEqual(starter.failures[run], {'code': 'launch_timeout', 'detail': ''})

    def test_a_same_key_retry_while_the_first_launch_is_still_in_flight_is_answered(self):
        """The way a client gets there: the first ``run.start`` outlives the start timeout and answers
        ``start_failed``; the client retries with the same ``client_key`` while the route worker is
        still running; the control API relaunches under the same run id, and the starter refuses."""
        route = self.route
        api = ControlAPI(InMemoryRunRegistry(), mock.Mock(), self.starter, time.time)
        control = adapter.DaemonControl(api, api._registry, mock.Mock(), self.starter, self.tmp)
        start = {'tenant': 't1', 'engine': 'claude_code', 'prompt': 'hi', 'client_key': 'k1'}

        def outcome(params):
            answer = self.answered(control.call, 'run.start', params)
            self.assertIsNotNone(answer, 'run.start was answered')
            answer = answer[1]
            return answer['code'], answer.get('run_id'), (answer.get('start_error') or {}).get('code')

        code, run, error = outcome(start)
        self.assertEqual((code, error), ('start_failed', 'launch_timeout'))
        self.assertTrue(route.reached(1, self.BOUND_S), 'the first route worker is held in the route')
        self.assertEqual(outcome(start), ('start_failed', run, 'start_in_flight'))
        self.assertEqual([run_id for run_id, _ in route.calls], [run], 'the retry launched nothing')
        # Later starts are answered: another key gets a run of its own, and its worker reaches the route.
        code, later, error = outcome(dict(start, client_key='k2'))
        self.assertEqual((code, error), ('start_failed', 'launch_timeout'))
        self.assertNotEqual(later, run)
        self.assertTrue(route.reached(2, self.BOUND_S), 'the later start reached the route')
        # Once the first worker has ended, the same key launches the same run again.
        route.let_go(0)
        self.assertTrue(self.worker_ended(run), 'the first route worker ended')
        self.assertEqual(outcome(start), ('start_failed', run, 'launch_timeout'))
        self.assertTrue(route.reached(3, self.BOUND_S), 'the run was launched again')
        self.assertEqual(route.calls[2][0], run)


@unittest.skipUnless(LINUX, LINUX_ONLY)
class CompositionRootTest(unittest.TestCase):
    """``python -m recursion_core.daemon`` composes its own control adapter unless one is injected."""

    def run_main(self, **kwargs):
        from recursion_core.daemon import __main__ as entry
        with mock.patch.object(entry, 'require_free_threaded'), \
                mock.patch.object(entry, 'check_operator_linger'), \
                mock.patch.object(entry.signal, 'signal'), \
                mock.patch.object(entry, 'UserLock'), \
                mock.patch.object(entry, 'Registry'), \
                mock.patch.object(entry, 'Daemon') as daemon, \
                mock.patch.object(entry, 'LoopbackGUI') as gui, \
                mock.patch.object(entry, 'compose_control') as compose, \
                mock.patch.object(entry.threading, 'Event') as stopped, \
                mock.patch.dict(entry.os.environ, {'RECURSION_ENGINE_USER': ''}):
            stopped.return_value.wait.side_effect = [False, True]
            order = mock.Mock()
            order.attach_mock(daemon.return_value.sweep, 'sweep')
            order.attach_mock(compose, 'compose')
            order.attach_mock(compose.return_value.control.reconcile, 'reconcile')
            order.attach_mock(compose.return_value.close, 'close_control')
            order.attach_mock(daemon.return_value.close, 'close_daemon')
            entry.main(port=0, **kwargs)
            return entry, daemon, gui, compose, stopped, [call[0] for call in order.mock_calls if '()' not in call[0]]

    def test_daemon_serves_the_composed_control_adapter_to_the_gui(self):
        entry, daemon, gui, compose, stopped, order = self.run_main(sweep_seconds=1.5)
        manager = daemon.call_args.args[1]
        self.assertIsInstance(manager, launcher.EngineUnitManager)
        composed = compose.return_value
        gui.assert_called_once_with(composed.client, composed.door, plugins=(), port=0)
        compose.assert_called_once_with(daemon.return_value, mock.ANY, plugin_dirs=())
        # Sweep first, so recovered runs are observed before any surface can ask; never stop a run on exit.
        self.assertEqual(order, ['sweep', 'compose', 'reconcile', 'sweep', 'reconcile', 'close_control', 'close_daemon'])
        stopped.return_value.wait.assert_called_with(1.5)
        daemon.return_value.stop.assert_not_called()

    def test_an_injected_adapter_replaces_the_composition(self):
        entry, daemon, gui, compose, _, order = self.run_main(client=object(), door=bool)
        compose.assert_not_called()
        self.assertNotIsInstance(daemon.call_args.args[1], launcher.EngineUnitManager)
        self.assertEqual(order, ['sweep', 'sweep', 'close_daemon'])

    STOP_BOUND_S = 5.0  # how long a wait here lasts when what it waits for never comes; it never decides a pass

    def stopping(self, stack, event, held=None):
        """``main`` with stand-ins for everything but its stop: ``(entry, daemon, handlers, ended)``.

        ``event`` is the class ``main`` makes its stop Event of. ``handlers`` are the handlers ``main``
        installs, by signal number. ``ended`` is set when the thread ``main`` starts for its stop has
        returned, however it returned: a thread that dies in this stand-in before it comes to
        ``main``'s work sets it too. ``ended.started`` is true once the start has been asked for, and
        false again when the machine refuses, and ``ended`` is then never set. With ``held``
        (which must be an Event) that thread does nothing until ``held`` is set, and ``ended.parked``
        is set when it has come to wait there.

        Two things a test that uses this must know. ``main``'s handlers are NOT installed in the
        process (``entry.signal.signal`` is replaced, as in ``run_main``): a test plays a signal by
        calling ``handlers[number]``, and a real signal sent to the process would take its default
        action. And ``ended`` is set by that thread alone: ask ``ended.started`` first, and never
        wait on ``ended`` without a bound (``STOP_BOUND_S``), or a ``main`` that started no thread
        hangs the test. The bound is a real number above 0 and below 60, or a Decimal, and not a
        bool: anything else is refused here with one message, before anything is replaced.
        Two callers of this stand-in in one process share the patched module names, so a second
        stopping wins.

        The lock ``main`` makes is a real one that also says what met it: ``ended.waits`` is true once
        a thread came to it, found it held and so waits for it; ``ended.moved`` is set at that moment,
        and again when the thread has returned.
        """
        from recursion_core.daemon import __main__ as entry
        bound = self.STOP_BOUND_S
        # Decimal is a real number but not a numbers.Real: it is not registered, so it is named here.
        self.assertTrue(((isinstance(bound, numbers.Real) and not isinstance(bound, bool))
                         or isinstance(bound, decimal.Decimal)) and 0 < bound < 60,
                        'the bound must end a wait: with none, a broken stop hangs the file')
        handlers, ended = {}, threading.Event()
        ended.started, ended.waits, ended.moved, ended.parked = False, False, threading.Event(), threading.Event()
        self._ended_of_this_stand_in = ended  # a test's stand-in for the start can mark it without running the thread

        class Latch:
            def __init__(self):
                self.lock = _thread.allocate_lock()

            def acquire(self):
                if not self.lock.acquire(False):
                    ended.waits = True
                    ended.moved.set()
                    self.lock.acquire()
                return True

            def release(self):
                self.lock.release()

        def start(function, args):
            def run():
                try:    # the hold is inside it: whatever ends this thread, ``ended`` says that it has ended
                    if held is not None:
                        ended.parked.set()
                        held.wait()
                    function(*args)
                finally:
                    ended.set()
                    ended.moved.set()
            ended.started = True    # asked for, before the thread can be running and this call not yet returned
            try:
                thread = _thread.start_new_thread(run, ())
            except BaseException:
                ended.started = False    # the machine refused: no thread, and ``ended`` is never set
                raise
            return thread
        for name in ('require_free_threaded', 'check_operator_linger', 'UserLock', 'Registry', 'SystemdUserManager',
                     'LoopbackGUI', 'compose_control'):
            stack.enter_context(mock.patch.object(entry, name))
        daemon = stack.enter_context(mock.patch.object(entry, 'Daemon')).return_value
        stack.enter_context(mock.patch.object(entry.signal, 'signal', side_effect=handlers.__setitem__))
        threads = mock.MagicMock(wraps=threading)  # module-local: whatever else main takes from threading is real
        threads.Event = event
        stack.enter_context(mock.patch.object(entry, 'threading', threads))
        stack.enter_context(mock.patch.object(
            entry, '_thread', mock.Mock(allocate_lock=Latch, start_new_thread=start), create=True))
        stack.enter_context(mock.patch.dict(entry.os.environ, {'RECURSION_ENGINE_USER': ''}))
        return entry, daemon, handlers, ended

    def test_a_stop_signal_never_sets_the_event_on_the_thread_that_waits_on_it(self):
        """The handlers run on the main thread, and the main thread is the one that waits on the Event.

        ``Event.set`` takes the Event's lock: called from a handler it blocks for ever when the signal
        arrives while that thread holds the lock inside ``wait``, or while an earlier handler is still
        inside ``set`` (measured with real signals on both interpreters). Here the wait plays the
        signals: on the waiting thread it calls each installed handler, a SIGTERM and a SIGINT
        together, and then waits. The daemon stops, and no ``set`` ran on the waiting thread.

        The wait is bounded, so that a stop which never reaches the Event fails here and does not
        hang the file.
        """
        handlers, sets, bound = {}, [], self.STOP_BOUND_S

        class Watched(threading.Event):
            def set(self):
                sets.append(threading.get_ident())
                super().set()

            def wait(self, timeout=None):
                for number in (signal.SIGTERM, signal.SIGINT):
                    handlers[number](number, None)
                if not super().wait(bound):
                    raise AssertionError('the stop did not reach the Event')
                return True

        with contextlib.ExitStack() as stack:
            entry, daemon, installed, ended = self.stopping(stack, Watched)
            handlers = installed
            entry.main(port=0)
        self.assertEqual(sorted(handlers), sorted((signal.SIGTERM, signal.SIGINT)))
        self.assertTrue(sets, 'nothing set the Event')
        self.assertNotIn(threading.get_ident(), sets, 'a handler set the Event on the thread that waits on it')
        daemon.close.assert_called_once()

    def a_wait_that_runs_out(self, stack, held):
        """``main`` to its end under the stand-in, with the thread it starts for its stop held back by
        ``held``: ``(daemon, ended, ran_while_held)``. The wait itself plays the signal and then says
        that its time ran out.

        That the thread IS held back is asserted, not assumed: the wait goes on only once the thread
        has come to its hold, and fails when the thread has not come to it within the bound. Whether
        the thread ran while it was held is read when ``main`` has left and before the thread is let
        go. Nothing is raised while the thread is let go and waited for, so that what ``main`` raised
        is what the caller sees.
        """
        handlers, bound = {}, self.STOP_BOUND_S

        class RunsOut(threading.Event):
            def wait(self, timeout=None):
                if ended.started and not ended.parked.wait(bound):  # (a main that starts no thread has none to hold)
                    raise AssertionError('the thread main started was not held back')
                handlers[signal.SIGTERM](signal.SIGTERM, None)
                return super().wait(0)

        entry, daemon, installed, ended = self.stopping(stack, RunsOut, held)
        handlers = installed

        def sweep():
            self.assertEqual(daemon.sweep.call_count, 1, 'another sweep was started after the stop was asked for')
        daemon.sweep.side_effect = sweep
        try:
            entry.main(client=object(), door=bool, port=0, sweep_seconds=0.001)
        finally:
            ran_while_held = ended.is_set() or ended.waits
            try:    # a let-go that fails must not replace what main raised; KeyboardInterrupt still propagates
                held.set()
            except Exception:
                pass
            ended_in_time = not ended.started or ended.wait(bound)
        self.assertTrue(ended_in_time, 'the thread main started did not end')
        return daemon, ended, ran_while_held

    def test_a_stop_asked_for_as_a_wait_runs_out_starts_no_further_sweep(self):
        """The handler has run, the wait runs out, and the thread that sets the Event has not run yet.

        The stop must be kept all the same: the handler notes it on the main thread, and the loop
        reads the note before it starts anything. (Without the note the daemon swept once more, and a
        sweep can take as long as its calls to the unit manager do.) The thread is held back here,
        and the wait itself plays the signal and then says that its time ran out. That the thread IS
        held back is asserted, not assumed: the wait goes on only once the thread has come to its
        hold (the next test shows that), and when ``main`` has returned the thread has still not run.
        """
        with contextlib.ExitStack() as stack:
            daemon, ended, ran_while_held = self.a_wait_that_runs_out(stack, threading.Event())
        self.assertFalse(ran_while_held, 'the thread ran before it was let go: this test showed nothing')
        self.assertEqual(daemon.sweep.call_count, 1, 'the sweep of the start, and no other')
        daemon.close.assert_called_once()

    def test_the_wait_that_runs_out_does_not_go_on_before_the_thread_is_at_its_hold(self):
        """What the test above says of its own witness, shown once, with a thread that never comes to
        its hold: the machine takes the thread and does not run it. The wait must end there and say
        that the thread was not held back. This test's stand-in for the start marks ``ended`` set
        and does not park, so the failure is the hold guard's own message even when the wait for
        the thread's end would pass."""
        self.STOP_BOUND_S = 0.05    # this test waits its bound out once, for the hold; ended is already set

        def start_and_mark_ended(function, args):
            self._ended_of_this_stand_in.set()
            return 0

        with contextlib.ExitStack() as stack, mock.patch.object(
                _thread, 'start_new_thread', side_effect=start_and_mark_ended) as taken:
            with self.assertRaisesRegex(AssertionError, 'the thread main started was not held back'):
                self.a_wait_that_runs_out(stack, threading.Event())
        taken.assert_called_once()

    def test_nothing_sets_the_event_before_a_stop_is_asked_for(self):
        """The thread that sets the Event waits, on the lock ``main`` holds, until a handler lets it go.

        Were that lock free when the thread came to it, or were it not asked for at all, the Event
        would be set at once and every daemon would stop as it started. Time decides nothing here:
        the first wait goes on once that thread has either found the lock held or returned, and only
        the first of the two is right.
        """
        seen, handlers, bound = [], {}, self.STOP_BOUND_S

        class Quiet(threading.Event):
            def wait(self, timeout=None):
                if not ended.started:
                    raise AssertionError('main started no thread for its stop')
                if not seen:
                    seen.append((ended.moved.wait(bound), ended.waits, ended.is_set(), self.is_set()))
                handlers[signal.SIGTERM](signal.SIGTERM, None)
                if not super().wait(bound):
                    raise AssertionError('the stop did not reach the Event')
                return True

        with contextlib.ExitStack() as stack:
            entry, daemon, installed, ended = self.stopping(stack, Quiet)
            handlers = installed
            entry.main(port=0)
        self.assertEqual(seen, [(True, True, False, False)], 'four answers, as they stood before any stop was asked for: did '
                         'the thread show itself, does it wait for the lock, has it returned, is the Event set')
        self.assertTrue(ended.wait(bound), 'the thread main started did not end')
        daemon.close.assert_called_once()

    def test_a_start_that_fails_lets_the_stop_thread_go_without_any_signal(self):
        """``main``'s own clean-up lets that thread go, so it does not outlive a daemon that never ran."""
        with contextlib.ExitStack() as stack:
            entry, daemon, handlers, ended = self.stopping(stack, threading.Event)
            daemon.sweep.side_effect = ValueError('the start failed')
            try:
                with self.assertRaisesRegex(ValueError, 'the start failed'):
                    entry.main(client=object(), door=bool, port=0)
                self.assertTrue(ended.started, 'main started no thread for its stop')
                self.assertTrue(ended.wait(self.STOP_BOUND_S), 'the thread still waits after main has cleaned up')
                daemon.close.assert_called_once()
            finally:
                handlers[signal.SIGTERM](signal.SIGTERM, None)  # whatever this test found, it leaves no thread waiting

    def test_a_stop_thread_that_cannot_be_started_ends_the_start_with_the_daemon_shut(self):
        """A machine that can start no more threads. ``main`` does not go on without a way to be
        stopped: the refusal leaves it as it is, before any sweep and any surface, and its own
        clean-up still shuts the daemon."""
        class NeverWaitedOn(threading.Event):
            def wait(self, timeout=None):
                raise AssertionError('main went on to its loop with no thread for its stop')

        with contextlib.ExitStack() as stack:
            entry, daemon, handlers, ended = self.stopping(stack, NeverWaitedOn)
            refused = entry._thread.start_new_thread = mock.Mock(side_effect=RuntimeError("can't start new thread"))
            with self.assertRaisesRegex(RuntimeError, "can't start new thread"):
                entry.main(client=object(), door=bool, port=0)
            refused.assert_called_once()
            daemon.sweep.assert_not_called()
            entry.LoopbackGUI.assert_not_called()
            daemon.close.assert_called_once()

    def test_the_stand_in_says_started_only_of_a_thread_that_really_was(self):
        """The stand-in's own word, for a file that uses it. The machine refuses the thread under the
        stand-in's start (the test above replaces that start itself, so the stand-in's is never asked
        there). ``main`` ends as it does there; ``ended.started`` stays false and ``ended`` is not set,
        so a test that asks ``ended.started`` first, as the stand-in's text tells it to, waits for no
        thread. It used to be told that one was started."""
        class NeverWaitedOn(threading.Event):
            def wait(self, timeout=None):
                raise AssertionError('main went on to its loop with no thread for its stop')

        with contextlib.ExitStack() as stack:
            entry, daemon, handlers, ended = self.stopping(stack, NeverWaitedOn)
            alive = threading.active_count()
            with mock.patch.object(_thread, 'start_new_thread', side_effect=RuntimeError("can't start new thread")) as refused:
                with self.assertRaisesRegex(RuntimeError, "can't start new thread"):
                    entry.main(client=object(), door=bool, port=0)
            refused.assert_called_once()
            self.assertEqual(threading.active_count(), alive)
            self.assertEqual((ended.started, ended.is_set()), (False, False),
                             'no thread was started, and the stand-in must not say that one was')
            daemon.close.assert_called_once()

    def test_a_thread_that_dies_in_the_stand_in_before_mains_work_still_sets_ended(self):
        """The stand-in's own word again, for a file that uses it wrongly: a ``held`` that is not an
        Event. The thread dies at its hold. ``ended`` is set all the same, so the bounded wait on it
        ends and says that the thread is gone; it used to stay unset for ever. ``main`` is stopped by
        the witness of a wait that runs out, and so by the note its handler leaves (the thread that
        would have set its Event is dead); a ``main`` that does not read the note fails that witness
        at its second sweep, and does not go round here without end."""
        reported = threading.Event()

        class NotAnEvent:
            def wait(self):
                raise RuntimeError('a hold that cannot be waited on')

            def set(self):
                pass

        def report(unraisable):     # the dying thread's last word comes here, not to the run's stderr
            if 'a hold that cannot be waited on' in str(unraisable.exc_value):
                reported.set()
            else:
                sys.__unraisablehook__(unraisable)
        with contextlib.ExitStack() as stack, mock.patch.object(sys, 'unraisablehook', report):
            # The witness itself asserts that the thread has ended within the bound: that is this test.
            daemon, ended, ran_while_held = self.a_wait_that_runs_out(stack, NotAnEvent())
            self.assertTrue(reported.wait(self.STOP_BOUND_S), 'the thread did not die as this test means it to')
        self.assertEqual((ended.started, ended.is_set(), ended.parked.is_set(), ended.waits), (True, True, True, False),
                         'a thread was started, it has ended, it had come to its hold, and it never came to the lock')
        daemon.close.assert_called_once()

    def test_the_stand_in_refuses_a_bound_that_is_not_a_number_between_0_and_60(self):
        """A bound of the wrong kind ends no wait, or ends it too late to be of use. The stand-in
        refuses each with the same message before it replaces anything, a bound that is not a number
        among them: that one used to come out as a TypeError of the comparison."""
        from recursion_core.daemon import __main__ as entry
        before = (entry.signal.signal, entry.threading)
        for bound in (None, '5', [5.0], True, 0, 60, -1, float('nan'), float('inf')):
            with self.subTest(bound=bound), contextlib.ExitStack() as stack:
                self.STOP_BOUND_S = bound
                with self.assertRaisesRegex(AssertionError, 'the bound must end a wait'):
                    self.stopping(stack, threading.Event)
                self.assertEqual((entry.signal.signal, entry.threading), before, 'nothing was replaced')

    def test_a_let_go_that_fails_does_not_replace_what_main_raised(self):
        """What ``main`` raised is what the caller of the witness sees.

        The witness lets the thread go in a ``finally``. A ``held`` that is missing, or whose
        ``set`` raises, used to raise from there and the caller saw that instead. ``main`` is
        made to raise ``ValueError('the real failure')`` through ``_start_gui``: the witness
        replaces ``sweep`` itself, so the failure has to come from another seam.
        """
        from recursion_core.daemon import __main__ as entry

        class SetRaises:
            def wait(self):
                return None  # the thread goes on to its work and ends; it is not left parked

            def set(self):
                raise RuntimeError('a hold that cannot be let go')

        for held, name in ((None, 'none'), (SetRaises(), 'set raises')):
            with self.subTest(held=name), contextlib.ExitStack() as stack, \
                    mock.patch.object(entry, '_start_gui', side_effect=ValueError('the real failure')):
                with self.assertRaisesRegex(ValueError, 'the real failure'):
                    self.a_wait_that_runs_out(stack, held)

    def test_a_thread_still_in_its_hold_past_the_bound_is_what_the_end_wait_reports(self):
        """The witness waits, within the bound, for the thread it started to end.

        A hold whose ``wait`` blocks past the bound, and whose ``set`` does not let it go,
        must end here with the end-wait's own message. A wait replaced by ``True`` would let
        this pass. The hold ends on its own soon after, so no thread is left running.
        """
        self.STOP_BOUND_S = 0.05
        finished = threading.Event()

        class HoldsPastTheBound:
            def wait(self):
                try:
                    time.sleep(0.4)
                finally:
                    finished.set()

            def set(self):
                return None  # does not unblock wait

        with contextlib.ExitStack() as stack:
            with self.assertRaisesRegex(AssertionError, 'the thread main started did not end'):
                self.a_wait_that_runs_out(stack, HoldsPastTheBound())
        self.assertTrue(finished.wait(2), 'the thread was still inside its hold')
        time.sleep(0.05)  # tell() runs after the hold returns; let that thread leave

    def test_ended_started_is_true_before_start_new_thread_returns(self):
        """The thread can be running before ``start_new_thread`` returns.

        ``ended.started`` is true once the start has been asked for, so a reader in that
        window is not told that no thread exists. It used to be set only after the call
        returned, and was still false while the thread was already able to run.
        """
        from recursion_core.daemon import __main__ as entry
        seen, handlers = [], {}
        real_start = _thread.start_new_thread

        def pausing_start(function, args):
            seen.append(ended.started)  # before this call returns
            return real_start(function, args)

        class RunsOut(threading.Event):
            def wait(self, timeout=None):
                handlers[signal.SIGTERM](signal.SIGTERM, None)
                return super().wait(0)

        held = threading.Event()
        with contextlib.ExitStack() as stack:
            entry, _daemon, installed, ended = self.stopping(stack, RunsOut, held)
            handlers = installed
            try:
                with mock.patch.object(_thread, 'start_new_thread', side_effect=pausing_start):
                    entry.main(client=object(), door=bool, port=0, sweep_seconds=0.001)
            finally:
                held.set()
            self.assertTrue(ended.wait(self.STOP_BOUND_S), 'the thread main started did not end')
        self.assertEqual(seen, [True], 'started was still false while start_new_thread had not returned')

    def test_the_stand_in_accepts_a_real_number_that_is_not_a_bare_float(self):
        """A Decimal, a Fraction, a float subclass and an int subclass are numbers in the bound.

        The stand-in accepts each and returns. A check of the bare type used to refuse them
        with the message that says a bound is not a number.
        """
        import fractions

        class AsFloat(float):
            pass

        class AsInt(int):
            pass

        for bound in (decimal.Decimal('5'), fractions.Fraction(1, 2), AsFloat(5.0), AsInt(5)):
            with self.subTest(bound=bound), contextlib.ExitStack() as stack:
                self.STOP_BOUND_S = bound
                self.stopping(stack, threading.Event)

    def test_a_composition_that_cannot_start_stops_the_daemon_before_any_gui(self):
        from recursion_core.daemon import __main__ as entry
        with mock.patch.object(entry, 'require_free_threaded'), mock.patch.object(entry, 'check_operator_linger'), \
                mock.patch.object(entry.signal, 'signal'), mock.patch.object(entry, 'UserLock'), \
                mock.patch.object(entry, 'Registry'), mock.patch.object(entry, 'Daemon') as daemon, \
                mock.patch.object(entry, 'LoopbackGUI') as gui, \
                mock.patch.object(entry, 'compose_control', side_effect=StopUnattested('run-x')), \
                mock.patch.dict(entry.os.environ, {'RECURSION_ENGINE_USER': ''}):
            with self.assertRaises(StopUnattested):
                entry.main(port=0)
            gui.assert_not_called()
            daemon.return_value.close.assert_called_once()


@unittest.skipUnless(LINUX, LINUX_ONLY)
class RealUserManagerTest(unittest.TestCase):
    """The same launch and Stop against a real ``systemd --user`` manager, where one is running."""

    def test_launch_and_916_stop_in_a_real_transient_unit(self):
        try:
            state = subprocess.run(['systemctl', '--user', 'is-system-running'], capture_output=True, text=True,
                                   timeout=15, check=False).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            state = 'unavailable'
        if state not in ('running', 'degraded'):
            self.skipTest(f'needs a running systemd --user manager (is-system-running: {state or "no answer"}); '
                          'the same path is covered by daemon/evidence_e2e.py (evidence-S12/evidence.md)')
        tmp = Path(tempfile.mkdtemp(prefix='rc-unit-', dir=os.environ.get('XDG_RUNTIME_DIR')))
        self.addCleanup(shutil.rmtree, tmp, True)
        engine = tmp / 'claude'
        shutil.copyfile(STANDIN, engine)
        os.chmod(engine, 0o700)
        manager = launcher.EngineUnitManager()
        daemon = Daemon(Registry(tmp / 'state'), manager)
        self.addCleanup(daemon.close)
        run_id = 'run-test%d' % os.getpid()
        ctx = launcher.RunContext(run_id)
        self.addCleanup(lambda: subprocess.run(['systemctl', '--user', 'stop', f'recursion-run-{run_id}.service'],
                                               capture_output=True, check=False))
        with launcher.bound_run(ctx):
            process = launcher.ProductionLauncher('claude_code', daemon, manager, tmp / 'state')(
                [str(engine), '-p'], env={'PATH': '/usr/bin:/bin'})
        self.addCleanup(process.close)
        process.send(json.dumps({'message': {'content': [{'text': 'fast=1'}]}}))
        process.close_stdin()
        self.assertEqual(json.loads(process.read_line(20))['subtype'], 'init')
        kill = launcher.UnitKillTree(daemon)
        self.assertEqual(kill.confirm(ctx.cgroup, 0.5), POPULATED)
        kill.request_stop(ctx.cgroup)
        self.assertEqual(kill.confirm(ctx.cgroup, 10.0), EMPTY)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == '__main__':
    unittest.main()
