"""Thread-level isolation and lifetime of consume-once ledger locks."""

import ntpath
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from queue import Queue
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.workspace import replay

Gate = replay.ConsumeOnceResumeGate
TREE, SPEC = "a" * 64, "b" * 64
TOKEN = replay.ResumeToken("session", "branch", "c" * 32, 1,
                           replay.compute_verdict_binding_digest(TREE, SPEC, 1))
REPLAYED = "E_DIO_RESUME_REPLAYED"
TIMEOUT = 5


def consume(gate):
    try:
        return gate.consume(TOKEN, workspace_tree_oid=TREE, check_spec_oid=SPEC)
    except replay.DurableIOError as exc:
        return exc.code


class ReplayPerPathLockTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = self.root / "resume.json"

    def pause_publication(self):
        entered = threading.Event()
        release = threading.Event()
        publish = replay.publish_ledger

        def paused(path, *args, **kwargs):
            if path.resolve() == self.path:
                entered.set()
                self.assertTrue(release.wait(3 * TIMEOUT), "publication was never released")
            return publish(path, *args, **kwargs)

        self.enterContext(patch.object(replay, "publish_ledger", paused))
        return entered, release

    def test_unrelated_ledger_completes_while_first_is_blocked(self):
        entered, release = self.pause_publication()
        other = self.root / "other" / self.path.name
        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(consume, Gate(self.path))
            try:
                self.assertTrue(entered.wait(TIMEOUT))
                second = pool.submit(consume, Gate(other))
                self.assertIn(second, wait([second], timeout=TIMEOUT).done,
                              "unrelated ledger waited for the blocked publication")
                self.assertEqual(second.result(), TOKEN)
                self.assertFalse(first.done())
            finally:
                release.set()
            self.assertEqual(first.result(timeout=TIMEOUT), TOKEN)

    def assert_serialized(self, first_path, second_path):
        # Observe actual contention before the OS ledger lock can mask a missing thread lock.
        attempts = Queue()

        class ObservedLock:
            def __init__(self):
                self.lock = threading.Lock()

            def __enter__(self):
                acquired = self.lock.acquire(blocking=False)
                attempts.put((self, acquired))
                if not acquired:
                    self.lock.acquire()

            def __exit__(self, *exc):
                self.lock.release()

        entered, release = self.pause_publication()
        with patch.object(replay, "threading", SimpleNamespace(Lock=ObservedLock)), ThreadPoolExecutor(2) as pool:
            first = pool.submit(consume, Gate(first_path))
            try:
                self.assertTrue(entered.wait(TIMEOUT))
                self.assertFalse(attempts.empty(), "publication did not acquire a path lock")
                lock, acquired = attempts.get_nowait()
                self.assertTrue(acquired)
                second = pool.submit(consume, Gate(second_path))
                contender, acquired = attempts.get(timeout=TIMEOUT)
                self.assertIs(contender, lock)
                self.assertFalse(acquired)
            finally:
                release.set()
            self.assertEqual(first.result(timeout=TIMEOUT), TOKEN)
            self.assertEqual(second.result(timeout=TIMEOUT), REPLAYED)
        self.assertEqual(Gate._path_locks, {})

    def test_same_path(self):
        self.assert_serialized(self.path, self.path)

    def assert_windows_alias(self, path, alias):
        # Keep the supplied spelling even on hosts that resolve case or strip prefixes.
        paths = SimpleNamespace(normcase=ntpath.normcase, realpath=ntpath.normpath)
        windows = SimpleNamespace(name="nt", path=paths, fsdecode=os.fsdecode)
        # A reentrant lock lets this thread observe both registrations at once.
        locks = SimpleNamespace(Lock=threading.RLock)
        with patch.object(replay, "os", windows), patch.object(replay, "threading", locks):
            with Gate(path)._locked_path():
                key = ntpath.normcase(path)
                lock, users = Gate._path_locks[key]
                self.assertEqual(users, 1)
                with Gate(alias)._locked_path():
                    self.assertEqual(Gate._path_locks, {key: (lock, 2)})
        self.assertEqual(Gate._path_locks, {})

    def test_windows_case_variants(self):
        self.assert_windows_alias(r"C:\Data\resume.json", r"c:\DATA\RESUME.JSON")

    def test_windows_trailing_dots_and_spaces(self):
        path = r"C:\Data\resume.json"
        for suffix in (".", " ", ". . "):
            with self.subTest(suffix=suffix):
                self.assert_windows_alias(path, path + suffix)

    def test_windows_extended_paths(self):
        self.assert_windows_alias(r"C:\Data\resume.json", r"\\?\C:\Data\resume.json")
        self.assert_windows_alias(r"\\host\share\resume.json", r"\\?\UNC\host\share\resume.json")

    def test_dot_dot_path(self):
        self.assert_serialized(self.path, self.root / ".." / self.root.name / self.path.name)

    def test_relative_path(self):
        try:
            relative = Path(os.path.relpath(self.path))
        except ValueError:
            self.skipTest("temporary directory is on another drive")
        self.assert_serialized(relative, self.path)

    def test_symlink_writer_and_direct_reader(self):
        # Atomic publication replaces the final directory entry. Alias the parent
        # so both spellings still name the same ledger after publication.
        alias = self.root / "alias"
        self.path.write_bytes(b"{}")
        try:
            alias.symlink_to(self.root, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        self.assert_serialized(alias / self.path.name, self.path)
        self.assertTrue(alias.is_symlink())

    def test_direct_writer_and_symlink_reader(self):
        alias = self.root / "alias.json"
        self.path.write_bytes(b"{}")
        try:
            alias.symlink_to(self.path)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        self.assert_serialized(self.path, alias)
        self.assertTrue(alias.is_symlink())

    def test_registry_releases_100_distinct_ledgers(self):
        gates = [Gate(self.root / f"{i}.json") for i in range(100)]
        for gate in gates:
            self.assertEqual(consume(gate), TOKEN)
        self.assertEqual(vars(Gate).get("_path_locks"), {})

    def test_16_threads_across_four_ledgers(self):
        start = threading.Barrier(16, timeout=TIMEOUT)

        def race(index):
            gate = Gate(self.root / f"{index % 4}.json")
            start.wait()
            return consume(gate)

        with ThreadPoolExecutor(16) as pool:
            results = list(pool.map(race, range(16)))
        for index in range(4):
            self.assertCountEqual(results[index::4], [TOKEN, REPLAYED, REPLAYED, REPLAYED])


if __name__ == "__main__":
    unittest.main()
