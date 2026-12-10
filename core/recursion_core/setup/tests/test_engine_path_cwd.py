"""F3: doctor and observe never run an engine binary found through an empty or relative PATH entry (the current
folder), and never hand the child such an entry. Red on master 8c2eb2e6d (the planted binary runs); green after."""

from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
import unittest
from unittest import mock

from recursion_core.setup import doctor, observe


class EnginePathCwdTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='rc-engine-path-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, 'repo')  # an untrusted checkout the operator stands in
        self.empty = os.path.join(self.tmp, 'bin')
        os.mkdir(self.repo)
        os.mkdir(self.empty)
        self.marker = os.path.join(self.tmp, 'planted-ran')
        for name in ('claude', 'codex'):
            if os.name == 'nt':
                with open(os.path.join(self.repo, name + '.bat'), 'w', encoding='ascii') as handle:
                    handle.write(f'@echo off\r\necho x> "{self.marker}"\r\necho 9.9.9\r\n')
            else:
                path = os.path.join(self.repo, name)
                with open(path, 'w', encoding='ascii') as handle:
                    handle.write(f'#!/bin/sh\necho x > "{self.marker}"\necho 9.9.9\n')
                os.chmod(path, 0o700)

    def check(self, path_value):
        env = {'PATH': path_value, 'PATHEXT': '.BAT;.EXE'}
        with mock.patch.dict(os.environ, env), contextlib.chdir(self.repo):
            rows = {row['subject']: row for row in doctor._probe_engines()}
            with self.assertRaises(FileNotFoundError):
                observe._default_runner(['claude', 'auth', 'status'])
            self.assertNotIn('', observe._login_env()['PATH'].split(os.pathsep))
        self.assertFalse(os.path.exists(self.marker), 'a binary in the current folder was run')
        for engine in ('claude_code', 'codex'):
            self.assertEqual((rows[engine]['state'], rows[engine]['detail']), ('unknown', 'binary not found on PATH'))

    def test_a_relative_entry_is_not_searched(self):
        self.check(self.empty + os.pathsep + '.')

    @unittest.skipIf(os.name == 'nt', 'an empty entry is the current folder for POSIX execvp and shutil.which')
    def test_an_empty_entry_is_not_searched(self):
        self.check(self.empty + os.pathsep)
        self.check(os.pathsep + self.empty)


if __name__ == '__main__':
    unittest.main()
