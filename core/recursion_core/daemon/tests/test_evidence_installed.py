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


if __name__ == '__main__':
    unittest.main()
