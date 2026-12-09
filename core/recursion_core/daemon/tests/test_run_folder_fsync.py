"""F4: result.json and end.json are durable: the run folder is fsynced after each rename. Red on master
8c2eb2e6d (no descriptor of the run folder is fsynced); green after PR-RT3. Linux-only, as the daemon is."""

from __future__ import annotations

import os
import shutil
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon import Daemon
from recursion_core.daemon import control_adapter as adapter

LINUX = sys.platform.startswith('linux')


@unittest.skipUnless(LINUX, 'the daemon is Linux only')
class RunFolderFsyncTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='rc-run-fsync-'))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.folder = self.root / 'runs' / 'run-one'
        self.folder.mkdir(parents=True, mode=0o700)

    def folder_synced(self, act):
        real, synced = os.fsync, []

        def fsync(fd):
            found = os.fstat(fd)
            if stat.S_ISDIR(found.st_mode):
                synced.append((found.st_dev, found.st_ino))
            return real(fd)
        with mock.patch('os.fsync', side_effect=fsync):
            act()
        folder = os.stat(self.folder)
        return (folder.st_dev, folder.st_ino) in synced

    def test_the_result_rename_is_followed_by_a_folder_fsync(self):
        starter = adapter.RouteStarter(None, {}, None, self.root)
        record = {'status': 'ok', 'code': None, 'detail': ''}
        self.assertTrue(self.folder_synced(lambda: starter._record_result('run-one', record)))
        self.assertTrue((self.folder / 'result.json').is_file())

    def test_the_end_record_rename_is_followed_by_a_folder_fsync(self):
        daemon = object.__new__(Daemon)
        daemon.registry = types.SimpleNamespace(directory=str(self.root))
        self.assertTrue(self.folder_synced(lambda: daemon._write_end_record('run-one', {'reason': 'test'})))
        self.assertTrue((self.folder / 'end.json').is_file())


if __name__ == '__main__':
    unittest.main()
