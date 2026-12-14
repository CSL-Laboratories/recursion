"""evidence_installed.py, the CSL-881 harness for an installed build: its argv, environment, labels and refusals.

Nothing here starts a process or touches systemd; the harness itself runs only on a disposable Linux host.
The module is loaded from its path, and it loads evidence_e2e.py the same way, so this runs on every OS.
"""
import ast
import contextlib
import fnmatch
import importlib.util
import io
import json
import tomllib
import unittest
from pathlib import Path
from unittest import mock

DAEMON = Path(__file__).resolve().parents[1]
REPO = DAEMON.parents[2]


def _load():
    spec = importlib.util.spec_from_file_location('evidence_installed_under_test', DAEMON / 'evidence_installed.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _constant(path, name):
    for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{path} assigns no {name}')


class EvidenceInstalledTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = _load()

    def test_it_runs_the_installed_console_scripts(self):
        self.assertEqual(self.m.tool('/v/bin', 'recursion-control', 'list'), ['/v/bin/recursion-control', 'list'])
        self.assertEqual(self.m.tool('/v/bin', 'recursiond', 'doctor', '--json'), ['/v/bin/recursiond', 'doctor', '--json'])

    def test_the_kill_names_the_installer_unit(self):
        unit = _constant(REPO / 'core' / 'recursion_core' / 'daemon_install' / 'unit.py', 'UNIT_NAME')
        self.assertEqual(self.m.UNIT, unit)
        self.assertEqual(self.m.kill_argv(), ['systemctl', '--user', 'kill', '--signal=SIGKILL', '--', unit])
        self.assertEqual(self.m.unit_state_argv()[-2:], ['--', unit])

    def test_no_python_variable_or_chosen_xdg_folder_reaches_a_child(self):
        given = {'HOME': '/h', 'PATH': '/usr/bin', 'PYTHONPATH': '/src/core', 'PYTHONHOME': '/x', 'PYTHON_GIL': '1',
                 'XDG_CONFIG_HOME': '/c', 'XDG_STATE_HOME': '/s', 'XDG_RUNTIME_DIR': '/run/user/1'}
        self.assertEqual(self.m.child_env(given), {'HOME': '/h', 'PATH': '/usr/bin', 'XDG_RUNTIME_DIR': '/run/user/1'})

    def test_the_label_is_the_current_pin_not_the_old_one(self):
        pin = json.loads((REPO / 'contract' / 'PRODUCT.pin.json').read_text(encoding='utf-8'))
        label = self.m.spec_label()
        self.assertIn(pin['commit'][:8], label)
        self.assertNotIn('d84cdd26', label)

    def test_relabel_rewrites_the_lines_evidence_e2e_writes(self):
        source = (DAEMON / 'evidence_e2e.py').read_text(encoding='utf-8')
        for text in (self.m.E2E_SPEC, self.m.E2E_TITLE, "'" + self.m.ENGINE_LINE, "'" + self.m.PLUGINS_LINE):
            self.assertIn(text, source)
        made = self.m.relabel('# Evidence: composed daemon, end to end (S12 steps 1 and 2, S34 steps 3 and 4)\n'
                              '- spec: PRODUCT.md d84cdd26 (CSLR-D-012)\n'
                              '- engine: **stand-in engine** (x)\n- plugins: **test plugins** y\n', 'L', '**E**')
        self.assertEqual(made, '# Evidence: installed build, one supervised session\n- spec: L\n'
                               '- engine: **E**\n- plugins and breaker: not run in installed mode\n')

    def test_the_route_has_the_daemon_route_fields(self):
        route = self.m.routes_for('/abs/claude', 'm')['routes']['claude_code']
        self.assertEqual(set(route), {'model', 'connection', 'api_key_helper', 'deadline_s', 'binary'})
        self.assertEqual(route['connection']['kind'], 'subscription')

    def test_the_written_steps_are_the_steps_the_run_records(self):
        tree = ast.parse((DAEMON / 'evidence_installed.py').read_text(encoding='utf-8'))
        recorded = [node.args[0].value for node in ast.walk(tree)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'step'
                    and node.args and isinstance(node.args[0], ast.Constant)]
        self.assertEqual(sorted(recorded), sorted(('preconditions', *self.m.STEPS)))
        self.assertEqual(len(set(self.m.STEPS)), len(self.m.STEPS))

    def test_the_tenant_is_the_one_csl_881_names(self):
        self.assertEqual((self.m.TENANT, self.m.e2e.TENANT), ('ship6', 'ship6'))

    def test_the_config_folders_are_made_one_by_one_and_owner_only(self):
        with mock.patch.object(self.m.Path, 'mkdir') as mkdir:
            self.m.make_private('/h/.config', '/h/.config/recursion')
        self.assertEqual(mkdir.call_args_list, [mock.call(mode=0o700, exist_ok=True)] * 2)

    def test_off_linux_it_refuses_before_anything_is_written(self):
        out = io.StringIO()
        with mock.patch.object(self.m.sys, 'platform', 'win32'), contextlib.redirect_stdout(out), \
                mock.patch.object(self.m.Path, 'mkdir') as mkdir:
            code = self.m.main(['--out', 'o', '--venv', 'v', '--wheel', 'w', '--disposable-host'])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())['code'], 'platform_unsupported')
        mkdir.assert_not_called()

    def test_without_the_disposable_host_flag_it_refuses_before_anything_is_written(self):
        out = io.StringIO()
        with mock.patch.object(self.m.sys, 'platform', 'linux'), contextlib.redirect_stdout(out), \
                mock.patch.object(self.m.Path, 'mkdir') as mkdir:
            code = self.m.main(['--out', 'o', '--venv', 'v', '--wheel', 'w'])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out.getvalue())['code'], 'disposable_host_required')
        mkdir.assert_not_called()

    def test_neither_the_wheel_nor_the_sdist_ships_it(self):
        build = tomllib.loads((REPO / 'pyproject.toml').read_text(encoding='utf-8'))['tool']['uv']['build-backend']
        self.assertTrue(any(fnmatch.fnmatch('recursion_core/daemon/evidence_installed.py', p) for p in build['wheel-exclude']))
        self.assertTrue(any(fnmatch.fnmatch('core/recursion_core/daemon/evidence_installed.py', p)
                            for p in build['source-exclude']))

    def test_relative_out_writes_an_absolute_standin_binary_path_in_routes(self):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wheel = root / 'csl_recursion.whl'
            wheel.write_bytes(b'wheel')
            (root / 'home').mkdir()
            cfg = root / 'home' / '.config' / 'recursion'
            old_cwd = os.getcwd()
            os.chdir(root)
            try:
                ev = self.m.InstalledHarness(out='rel-out', venv=root / 'venv', wheel=wheel)
                ev.out.mkdir(parents=True, exist_ok=True)
                ev.work.mkdir(parents=True)
                ev.config = cfg
                ev.run = lambda argv, **_kw: mock.Mock(
                    returncode=0,
                    stdout=f'{root}/venv/lib/recursion_core/__init__.py\n0.1.0\nFalse\n',
                    stderr='',
                )
                ev.systemctl = lambda *_a: 'running'
                with contextlib.redirect_stdout(io.StringIO()):
                    ev.prepare()
                written = json.loads((cfg / 'routes.json').read_text(encoding='utf-8'))
                binary = written['routes']['claude_code']['binary']
                self.assertTrue(Path(binary).is_absolute(), binary)
                self.assertTrue(ev.work.is_absolute(), str(ev.work))
                self.assertTrue(ev.out.is_absolute(), str(ev.out))
            finally:
                os.chdir(old_cwd)

    def test_check_11_fails_when_the_restarted_session_is_not_running(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wheel = root / 'csl_recursion.whl'
            wheel.write_bytes(b'wheel')
            for post_restart_running in (False, True):
                with self.subTest(post_restart_running=post_restart_running):
                    ev = self.m.InstalledHarness(out=root / f'out-{post_restart_running}', venv=root / 'venv', wheel=wheel)
                    ev.prepare = lambda: None
                    ev.checks = [{'check': 'preconditions', 'ok': True, 'detail': ''}]
                    cli_calls = {'list': 0, 'stop': 0}

                    def fake_cli(*argv):
                        cmd = argv[0]
                        if cmd == 'list':
                            cli_calls['list'] += 1
                            if cli_calls['list'] == 1:
                                return 1, {'code': 'control_api_unavailable'}, 0.01
                            return 0, {'runs': [{'run_id': 'r1'}, {'run_id': 'r2'}, {'run_id': 'r3'}]}, 0.01
                        if cmd == 'conditions':
                            return 0, {'code': 'ok'}, 0.01
                        if cmd == 'status':
                            return 4, {'code': 'run_not_found'}, 0.01
                        if cmd == 'stop':
                            cli_calls['stop'] += 1
                            if cli_calls['stop'] == 2:
                                return 0, {'code': 'stopped', 'repeat': True}, 0.01
                            return 0, {'code': 'stopped'}, 0.01
                        return 0, {'code': 'ok'}, 0.01

                    ev.cli = fake_cli
                    ev.recursiond = lambda *argv: (0, {'code': 'ok', 'checks': []}, '')
                    unit_calls = {'n': 0}

                    def fake_unit():
                        unit_calls['n'] += 1
                        if unit_calls['n'] <= 3:
                            return {'ActiveState': 'active', 'MainPID': '100', 'NRestarts': '0',
                                    'ControlGroup': '/user.slice/recursion-daemon.service'}
                        return {'ActiveState': 'active', 'MainPID': '200', 'NRestarts': '1',
                                'ControlGroup': '/user.slice/recursion-daemon.service'}

                    ev.daemon_unit = fake_unit
                    started_n = {'n': 0}

                    def fake_start(_prompt, _label):
                        started_n['n'] += 1
                        rid = f'r{started_n["n"]}'
                        return 0, {'code': 'started', 'run': {'state': 'running'}}, 0.01, rid, f'/user.slice/recursion-run-{rid}.service'

                    ev.start_run = fake_start
                    ev.unit_props = lambda unit: {'ActiveState': 'active', 'ControlGroup': f'/user.slice/{unit}'}
                    stream_bytes = iter([10, 20, 30, 40])

                    def fake_status(rid):
                        if rid == 'r1':
                            try:
                                b = next(stream_bytes)
                                return {'state': 'running', 'output': {'bytes': b}}
                            except StopIteration:
                                return {'state': 'stopped',
                                        'stop_attestation': {'proof': 'empty', 'cgroup': '/user.slice/recursion-run-r1.service'},
                                        'observed': {'state': 'terminated'}}
                        if rid == 'r2':
                            return {'state': 'ended', 'recorded_state': 'ended', 'observed': {'state': 'terminated'}, 'result': {}}
                        return {'state': 'running' if post_restart_running else 'ended'}

                    ev.status = fake_status
                    ev.cgroup_pids = lambda _g: [1234]
                    ev.pid_exists = lambda _p: True
                    ev.cleanup_view = lambda *_a: {'clean': True}
                    ev.is_clean = lambda _v: True
                    ev.run = lambda _argv, **_kw: mock.Mock(returncode=0, stdout='', stderr='')
                    ev.wait_for = lambda fn, _t: fn()
                    with mock.patch.object(self.m.time, 'sleep'), contextlib.redirect_stdout(io.StringIO()):
                        ev.main()
                    c11 = [c for c in ev.checks if c['check'].startswith('11 ')][0]
                    self.assertEqual(c11['ok'], post_restart_running, c11)

    def _starts_of_one_invocation(self, out, **kwargs):
        """The (prompt, client key) pairs one main() passes to start_run, every other call faked (nothing is started)."""
        ev = self.m.InstalledHarness(out=out, venv='/v', wheel='/w.whl', **kwargs)
        ev.prepare = lambda: None
        ev.checks = [{'check': 'preconditions', 'ok': True, 'detail': ''}]
        ev.cli = lambda *argv: (0, {'code': 'ok', 'runs': []}, 0.0)
        ev.recursiond = lambda *argv: (0, {'code': 'ok', 'checks': []}, '')
        ev.daemon_unit = lambda: {}
        ev.unit_props = lambda unit: {}
        ev.status = lambda rid: {}
        ev.cgroup_pids = lambda group: []
        ev.pid_exists = lambda pid: True
        ev.cleanup_view = lambda *a: {}
        ev.is_clean = lambda view: True
        ev.run = lambda argv, **kw: mock.Mock(returncode=0, stdout='', stderr='')
        ev.wait_for = lambda fn, seconds: fn()
        starts = []

        def fake_start(prompt, key):
            starts.append((prompt, key))
            return 0, {'code': 'started'}, 0.0, f'r{len(starts)}', f'/g/r{len(starts)}'

        ev.start_run = fake_start
        with mock.patch.object(self.m.time, 'sleep'), contextlib.redirect_stdout(io.StringIO()):
            ev.main()
        return starts

    def _start_keys_of_one_invocation(self, out, **kwargs):
        return [key for _prompt, key in self._starts_of_one_invocation(out, **kwargs)]

    def test_two_invocations_never_meet_in_the_durable_start_state(self):
        # A rerun on the same host reaches the same daemon registry, where start keys are durable per tenant.
        from recursion_core.control import api as control_api
        from recursion_core.control.registry import InMemoryRunRegistry
        from recursion_core.control.tests.fakes import FakeKillTree, FakeStarter

        first, second = self._starts_of_one_invocation('out-a'), self._starts_of_one_invocation('out-b')
        self.assertEqual((len(first), len(second)), (3, 3), (first, second))
        registry, kill, starter = InMemoryRunRegistry(), FakeKillTree(), FakeStarter()
        answers = []
        for clock, starts in ((1000.0, first), (2000.0, second)):
            api = control_api.ControlAPI(registry, kill, starter, clock=lambda c=clock: c)  # a restart between the two
            for prompt, key in starts:
                answers.append(api.call('run.start', {'tenant': self.m.TENANT, 'engine': 'claude_code',
                                                      'prompt': prompt, 'client_key': key}))
        seen = [(answer.get('code'), answer.get('duplicate')) for answer in answers]
        self.assertEqual(seen, [(control_api.STARTED, False)] * 6, (first, second, answers))
        self.assertEqual(len({answer['run']['run_id'] for answer in answers}), 6, answers)
        self.assertEqual(len(starter.calls), 6)
        self.assertEqual(sorted(rec['start_key']['client_key'] for rec in registry.list()),
                         sorted(key for _prompt, key in first + second))
        self.assertEqual({key for _p, key in first} & {key for _p, key in second}, set(), (first, second))

    def test_start_keys_are_ship6_one_run_tag_then_the_step_number(self):
        import re

        keys = self._start_keys_of_one_invocation('out-c')
        hits = [re.fullmatch(r'ship6-([0-9a-f]{12})-([0-9]+)', key) for key in keys]
        self.assertTrue(hits and all(hits), keys)
        self.assertEqual(len({hit.group(1) for hit in hits}), 1, keys)
        self.assertEqual([hit.group(2) for hit in hits], ['1', '2', '3'], keys)
        self.assertNotEqual(self._start_keys_of_one_invocation('out-d'), keys)
        self.assertEqual(self._start_keys_of_one_invocation('out-e', run_tag='t0'),
                         ['ship6-t0-1', 'ship6-t0-2', 'ship6-t0-3'])


if __name__ == '__main__':
    unittest.main()
