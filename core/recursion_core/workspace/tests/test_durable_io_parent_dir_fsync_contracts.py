"""Directory writeback and descriptor lifetime at the ledger lock boundary."""

import errno
import json
import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core.workspace import _durable_io as dio

LOCK_FLAGS = (os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0)
              | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NOINHERIT", 0))


class LedgerParentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.latch = dio.TaintLatch()

    @unittest.skipUnless(os.name == "posix", "requires real directory descriptors")
    def test_real_parent_sync_order(self):
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        real_open, real_sync, real_close = os.open, os.fsync, os.close
        live = {}
        events = []

        def opened(path, mode, *args):
            fd = real_open(path, mode, *args)
            live[fd] = Path(path)
            events.append(("open", live[fd], mode))
            return fd

        def synced(fd):
            events.append(("fsync", live[fd]))
            real_sync(fd)

        def closed(fd):
            real_close(fd)
            events.append(("close", live.pop(fd)))

        a = self.root / "a"
        for parent, expected in ((self.root / "one", [self.root]), (a / "b/c", [self.root, a, a / "b"])):
            with self.subTest(parent=parent), mock.patch.object(os, "open", opened), \
                    mock.patch.object(os, "fsync", synced), mock.patch.object(os, "close", closed):
                events.clear()
                lock = parent / "ledger.lock"
                want = []
                for directory in expected:
                    want.extend([("open", directory, flags), ("fsync", directory), ("close", directory)])
                want.append(("open", lock, LOCK_FLAGS))
                with dio.locked_ledger(parent / "ledger", self.latch) as state:
                    self.assertEqual(events, want)
                    self.assertEqual(state, {})
                self.assertEqual(events, want + [("close", lock)])
                self.assertEqual(live, {})

    def test_existing_parent_opens_only_lock(self):
        with mock.patch.object(os, "open", wraps=os.open) as opened, mock.patch.object(os, "fsync") as sync:
            with dio.locked_ledger(self.root / "ledger", self.latch):
                pass
        opened.assert_called_once_with(self.root / "ledger.lock", LOCK_FLAGS, 0o600)
        sync.assert_not_called()

    def check_fake_os(self, name, parent, expected):
        # Keep pathlib native even when simulating the other platform's locking API.
        fake = mock.Mock(O_RDONLY=1, O_DIRECTORY=2, O_CLOEXEC=4, O_CREAT=os.O_CREAT, O_RDWR=os.O_RDWR)
        fake.name = name
        fake.open.side_effect = range(100, 101 + len(expected))
        modules = {"fcntl": mock.Mock(), "ctypes": mock.Mock(WinDLL=True), "msvcrt": mock.Mock()}
        calls = []
        for fd, directory in enumerate(expected, 100):
            calls.extend([mock.call.open(directory, 7), mock.call.fsync(fd), mock.call.close(fd)])
        lockfd = 100 + len(expected)
        calls.append(mock.call.open(parent / "ledger.lock", LOCK_FLAGS, 0o600))
        with mock.patch.object(dio, "os", fake), mock.patch.dict(sys.modules, modules):
            with dio.locked_ledger(parent / "ledger", self.latch):
                self.assertTrue(parent.is_dir())
                self.assertEqual(fake.mock_calls, calls)
        if name == "nt":
            calls.append(mock.call.lseek(lockfd, 0, fake.SEEK_SET))
        self.assertEqual(fake.mock_calls, calls + [mock.call.close(lockfd)])

    def test_fake_posix_syncs_only_parents_of_missing_directories(self):
        self.check_fake_os("posix", self.root / "one", [self.root])
        a = self.root / "a"
        self.check_fake_os("posix", a / "b/c", [self.root, a, a / "b"])
        self.check_fake_os("posix", a / "b/sibling", [a / "b"])
        self.check_fake_os("posix", a / "b/c", [])

    def test_windows_creates_parents_without_directory_sync(self):
        self.check_fake_os("nt", self.root / "a/b/c", [])

    @unittest.skipUnless(os.name == "posix", "requires real directory descriptors")
    def test_parent_writeback_error_closes_fd_and_prevents_lock(self):
        real_sync = os.fsync
        errors = [errno.EIO, errno.ENOSPC]
        if hasattr(errno, "EDQUOT"):
            errors.append(errno.EDQUOT)
        for number in errors:
            with self.subTest(errno=number):
                latch = dio.TaintLatch()
                a = self.root / str(number)
                path = a / "b/c/ledger"
                fault = OSError(number, "parent writeback")
                attempted = []

                def fail_second(fd):
                    attempted.append(fd)
                    if len(attempted) == 2:
                        raise fault
                    real_sync(fd)

                with (
                    mock.patch.object(os, "fsync", fail_second),
                    mock.patch.object(os, "open", wraps=os.open) as opened,
                    mock.patch.object(os, "close", wraps=os.close) as closed,
                ):
                    with self.assertRaises(dio.DurableIOError) as caught:
                        with dio.locked_ledger(path, latch):
                            self.fail("entered ledger after failed parent sync")
                self.assertEqual(caught.exception.code, "E_DIO_TAINTED_EIO")
                self.assertIs(caught.exception.__cause__, fault)
                self.assertIs(latch.taint_error, fault)
                self.assertEqual(latch.state, dio.DioState.TAINTED_EIO)
                self.assertEqual([Path(call.args[0]) for call in opened.call_args_list], [self.root, a])
                self.assertFalse(path.with_suffix(".lock").exists())
                self.assertEqual(closed.call_args_list, [mock.call(fd) for fd in attempted])
                for fd in attempted:
                    with self.assertRaises(OSError) as invalid:
                        os.fstat(fd)
                    self.assertEqual(invalid.exception.errno, errno.EBADF)

    def test_staging_stream_failure_closes_fd_and_removes_temp(self):
        path = self.root / "ledger"
        replace = mock.Mock()
        with mock.patch.object(os, "fdopen", side_effect=OSError("stream setup failed")) as stream, \
                mock.patch.object(os, "close", wraps=os.close) as closed:
            with self.assertRaisesRegex(OSError, "stream setup failed"):
                dio.publish_ledger(path, {}, self.latch, sync=dio.fsync_or_taint, replace=replace)
        fd = stream.call_args.args[0]
        if not closed.called:
            os.close(fd)  # Do not leak even when testing a broken implementation.
        closed.assert_called_once_with(fd)
        replace.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "requires POSIX locking and directory fsync")
    def test_concurrent_creators_sync_observed_chain_and_serialize_updates(self):
        path = self.root / "a/b/c/ledger"
        workers = 6
        ready = threading.Barrier(workers)
        local = threading.local()
        real_mkdir, real_sync = Path.mkdir, os.fsync

        def mkdir(directory, *args, **kwargs):
            # Make every writer observe the whole missing chain before any mkdir.
            if directory == path.parent and not local.started:
                local.started = True
                ready.wait(timeout=10)
            return real_mkdir(directory, *args, **kwargs)

        def sync(fd):
            local.synced.append(os.fstat(fd).st_ino)
            real_sync(fd)

        def update(_):
            local.started = False
            local.synced = []
            with dio.locked_ledger(path, self.latch) as state:
                before_publish = local.synced.copy()
                state["count"] = state.get("count", 0) + 1
                dio.publish_ledger(path, state, self.latch, sync=dio.fsync_or_taint, replace=dio.replace_atomic)
            return before_publish

        with mock.patch.object(Path, "mkdir", mkdir), mock.patch.object(os, "fsync", sync), \
                ThreadPoolExecutor(workers) as pool:
            results = list(pool.map(update, range(workers)))
        expected = [directory.stat().st_ino for directory in (self.root, self.root / "a", self.root / "a/b")]
        self.assertEqual(results, [expected] * workers)
        self.assertEqual(json.loads(path.read_bytes()), {"count": workers})
        self.assertEqual(self.latch.state, dio.DioState.CLEAN)


if __name__ == "__main__":
    unittest.main()
