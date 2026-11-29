"""Proposed S2b regressions; all fixtures are synthetic and live below TMPDIR.

Run from the repository root with PYTHONPATH=core, under capped.sh.
The assertions describe the intended behavior and intentionally fail on 7cde3ec3.
No real settings, credentials, provider, logind or systemd manager are used.
"""
import builtins
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from recursion_core.control.api import ControlAPI
from recursion_core.control.client import SocketAPI
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
from recursion_core.control_transport import UnixControlServer
from recursion_core.control_transport.framing import MAX_FRAME_BYTES
from recursion_core.daemon import control_adapter as adapter, engine_user, launcher
from recursion_core.routes import contract


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux launcher witnesses')
class S2bRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='s2b-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    @staticmethod
    def probe(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0 if argv[0] == 'loginctl' else 3,
                                           'no' if argv[0] == 'loginctl' else 'inactive', '')

    def inaccessible_runtime(self, leaf):
        uid = os.getuid() + 1
        directory = self.root / str(uid)
        path = directory / leaf
        path.parent.mkdir(parents=True)
        path.touch()
        os.chmod(directory, 0)
        self.addCleanup(os.chmod, directory, 0o700)
        # Establish the premise with lstat; lexists suppresses this same error.
        try:
            os.lstat(path)
        except PermissionError:
            return uid
        # The runner's credentials bypass directory modes (root keeps DAC override),
        # so the kernel cannot deny this search. A stand-in lstat denies it for this
        # one directory instead, and the probe under test still meets EACCES.
        outer_lstat = os.lstat

        def denying_lstat(target, *args, **kwargs):
            where = Path(target)
            if where == directory or directory in where.parents:
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(target))
            return outer_lstat(target, *args, **kwargs)

        denial = patch('os.lstat', denying_lstat)
        denial.start()
        self.addCleanup(denial.stop)
        with self.assertRaises(PermissionError):
            os.lstat(path)
        return uid

    def test_f01_manager_socket_eacces_is_not_absence(self):
        uid = self.inaccessible_runtime('systemd/private')
        with self.assertRaises(engine_user.EngineManagerPresent):
            engine_user.check_engine_no_user_manager(
                'csl-engine', uid, operator_uid=os.getuid(), call=self.probe,
                runtime_root=self.root)

    def test_f01_bus_eacces_is_not_absence(self):
        uid = self.inaccessible_runtime('bus')
        with self.assertRaises(engine_user.EngineManagerPresent):
            engine_user.signin_without_session_bus({}, uid, runtime_root=self.root)

    def test_f08_session_refusal_does_not_echo_arbitrary_option_values(self):
        # This is only a synthetic marker, never an actual key or credential.
        marker = 'S2B_PRIVATE_MARKER'
        refused = (
            f'--property=PAMName=login\n{marker}',
            f'-qpPAMName=login\n{marker}',
            f'--prop=PAMName={marker}',
            f'--prope=PAMName=login\n{marker}',
            f'--property=Environment=A\nPAMName={marker}',
            f'-pEnvironment=A\nPAMName={marker}',
            f'X=1\nPAMName={marker}',
            '-p',
            f'PAMName={marker}',
        )
        # '-p' and the following element are two argv elements, not one string.
        argvs = [
            ['systemd-run', element, '--', '/bin/true']
            for element in refused
            if element not in ('-p', f'PAMName={marker}')
        ]
        argvs.append(['systemd-run', '-p', f'PAMName={marker}', '--', '/bin/true'])
        argvs.append(['systemd-run', '--prop', f'PAMName={marker}', '--', '/bin/true'])
        for argv in argvs:
            with self.subTest(argv=argv):
                with self.assertRaises(engine_user.SessionLaunchRefused) as raised:
                    engine_user.refuse_session_launch(argv)
                text = str(raised.exception)
                self.assertNotIn(marker, text)
                self.assertNotIn('\n', text)
                self.assertNotIn('PAMName=', text)
        # A value that merely contains the letters is not the PAMName property.
        # ``-p=`` keeps the '=' in the attached argument, so the key is empty.
        # ``--p`` is an ambiguous prefix (property, path-property, pty, pipe).
        allowed = (
            '--property=Environment=S2B_EXAMPLE=PAMName=login',
            f'--property=Environment=S2B_EXAMPLE=PAMName=login\n{marker}',
            '-p=PAMName=login',
            '--p=PAMName=login',
        )
        for element in allowed:
            with self.subTest(element=element):
                engine_user.refuse_session_launch(['systemd-run', element, '--', '/bin/true'])
        # A second caller: the same spelling still refuses, and a plain command does not.
        with self.assertRaises(engine_user.SessionLaunchRefused):
            engine_user.refuse_session_launch(['systemd-run', '-qpPAMName=login', '--', '/bin/true'])
        engine_user.refuse_session_launch(['/opt/engine/bin/claude', '--print'])


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux launcher witnesses')
class S2bRunnerWithoutModeDenial(unittest.TestCase):
    """The f01 probes must still run where directory modes deny nothing (root keeps DAC override)."""

    def test_f01_probes_run_when_the_runner_bypasses_directory_modes(self):
        real_lstat = os.lstat
        spare = tempfile.gettempdir()

        def bypassing_lstat(path, *args, **kwargs):
            # A stand-in for a privileged runner: a mode of 0 does not deny the search.
            try:
                return real_lstat(path, *args, **kwargs)
            except PermissionError:
                return real_lstat(spare)

        names = ('test_f01_manager_socket_eacces_is_not_absence',
                 'test_f01_bus_eacces_is_not_absence')
        suite = unittest.TestSuite(S2bRegressions(name) for name in names)
        result = unittest.TestResult()
        with patch('os.lstat', bypassing_lstat):
            suite.run(result)
        self.assertEqual(result.testsRun, 2)
        self.assertEqual([str(test) for test, _ in result.failures + result.errors], [])
        self.assertEqual(result.skipped, [])


if __name__ == '__main__':
    print(f'Python={sys.version.split()[0]} GIL={getattr(sys, "_is_gil_enabled", lambda: "n/a")()}', flush=True)
    unittest.main(verbosity=2)
