"""The script guard of ``test_stop_crash.py``: the gate runs that file as a script, so its tests must run there
and a failing test or a failing cell must exit non-zero. Red on master 68d48919, whose guard ran only the cells,
printed them and exited 0 whatever they read.

Each case runs a scratch copy of ``test_stop_crash.py`` with ``crash_child.py`` beside it and one cell per phase
(``RECURSION_CRASH_CELLS=1``), so a case stays short. Linux with /proc only, as the cells are.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[2]
SOURCE = HERE / 'test_stop_crash.py'
CHILD = HERE / 'crash_child.py'
GUARD = "\nif __name__ == '__main__':\n"
CELLS_HOST = sys.platform.startswith('linux') and Path('/proc/self/stat').exists()
FAILING_TEST = ('\n\nclass InjectedFailure(unittest.TestCase):\n'
                '    def test_injected(self):\n'
                '        self.assertEqual(1, 2)\n\n')
FAILING_CELL = "\n\ndef check_cell(result):\n    return ['injected']\n\n"


def _python():
    argv = [sys.executable, '-B', '-X', 'utf8']
    if sysconfig.get_config_var('Py_GIL_DISABLED'):
        argv += ['-X', 'gil=0']
    return argv


def _run_copy(injected='', *args):
    """Run a copy of test_stop_crash.py with ``injected`` placed just before its __main__ guard."""
    text = SOURCE.read_text(encoding='utf-8')
    head, guard, tail = text.rpartition(GUARD)
    if not guard:
        raise AssertionError('test_stop_crash.py has no __main__ guard')
    with tempfile.TemporaryDirectory(prefix='stop-crash-guard-') as temp:
        # crash_child.py puts parents[3] of itself on sys.path (core/ in the checkout): give it three folders.
        folder = Path(temp, 'a', 'b', 'c')
        folder.mkdir(parents=True)
        script = folder / SOURCE.name
        script.write_text(head + injected + guard + tail, encoding='utf-8')
        shutil.copy(CHILD, folder / CHILD.name)
        env = dict(os.environ, PYTHONPATH=str(CORE), RECURSION_CRASH_CELLS='1')
        return subprocess.run([*_python(), str(script), *args], cwd=temp, env=env, capture_output=True,
                              text=True, timeout=170)


@unittest.skipUnless(CELLS_HOST, 'the cells and their guard need Linux /proc')
class ScriptGuardTests(unittest.TestCase):
    def test_every_test_of_the_file_runs_and_passes(self):
        done = _run_copy()
        tests = len(re.findall(r'^    def test_', SOURCE.read_text(encoding='utf-8'), re.M))
        self.assertEqual(done.returncode, 0, done.stderr[-3000:])
        self.assertIn(f'Ran {tests} tests', done.stderr)
        self.assertRegex(done.stderr, r'\nOK\b')

    def test_a_failing_test_exits_non_zero(self):
        done = _run_copy(FAILING_TEST)
        self.assertEqual(done.returncode, 1, done.stderr[-3000:])
        self.assertIn('FAILED (failures=1)', done.stderr)

    def test_a_failing_cell_exits_non_zero(self):
        done = _run_copy(FAILING_CELL, 'cells')
        self.assertEqual(done.returncode, 1, done.stdout[-3000:] + done.stderr[-3000:])
        self.assertIn('  FAIL ', done.stdout)

    def test_passing_cells_alone_exit_0(self):
        done = _run_copy('', 'cells')
        self.assertEqual(done.returncode, 0, done.stdout[-3000:] + done.stderr[-3000:])
        self.assertEqual(len(re.findall(r'^\w+: 1/1 pass', done.stdout, re.M)), 4, done.stdout)


if __name__ == '__main__':
    unittest.main()
