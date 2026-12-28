"""WAL durability, write cost and concurrent access for the POSIX run registry."""
from __future__ import annotations

import errno
import os
import select
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest import mock

from recursion_core import daemon
from recursion_core.events import db as events_db


POSIX = os.name == "posix" and hasattr(os, "getuid")
PROC_IO = Path("/proc/self/io")
RECORD = '{"cgroup":"/cg/a"}'


def _wchar():
    for line in PROC_IO.read_text(encoding="ascii").splitlines():
        if line.startswith("wchar:"):
            return int(line.split()[1])
    raise AssertionError("missing wchar in /proc/self/io")


class RegistryOptions(unittest.TestCase):
    def test_wal_mode_requires_an_actual_bool_before_platform_or_filesystem(self):
        with tempfile.TemporaryDirectory() as root:
            state = Path(root) / "state"
            for value in (1, 0, "true", None):
                with self.subTest(value=value), self.assertRaisesRegex(TypeError, "^wal_mode must be a bool$"):
                    daemon.Registry(state, wal_mode=value)
            with self.assertRaises(TypeError):
                daemon.Registry(state, True)
            self.assertEqual(list(Path(root).iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "native Windows refusal")
    def test_wal_refuses_windows_before_creating_state(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(daemon.PlatformUnsupported):
                daemon.Registry(Path(root) / "state", wal_mode=True)
            self.assertEqual(list(Path(root).iterdir()), [])


@unittest.skipUnless(POSIX, "requires POSIX registry")
class RegistryWalRefusal(unittest.TestCase):
    def test_sqlite_wal_affected_refuses_before_touching_filesystem(self):
        for version in ("3.45.1", "3.52.1"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as root:
                state = Path(root) / "state"
                with mock.patch.object(sqlite3, "sqlite_version", version):
                    with self.assertRaises(events_db.StoreError) as caught:
                        daemon.Registry(state, wal_mode=True)
                self.assertEqual(str(caught.exception), events_db.SQLITE_WAL_BUG)
                self.assertIn(version, caught.exception.detail)
                self.assertFalse(state.exists())
                self.assertEqual(list(Path(root).iterdir()), [])

    def test_default_does_not_require_wal_support(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(sqlite3, "sqlite_version", "3.45.1"):
            state = Path(root) / "state"
            with closing(daemon.Registry(state)) as registry:
                before = registry.path.stat().st_ino
                registry.add("one", "boot-1")
                self.assertNotEqual(registry.path.stat().st_ino, before)
                self.assertEqual(list(state.iterdir()), [registry.path])


class FaultConnection(sqlite3.Connection):
    """Fail one SQL statement on an otherwise real connection."""
    fault = None

    def execute(self, statement, *args, **kwargs):
        if self.fault and self.fault[0] == statement:
            _, error = self.fault
            self.fault = None
            raise error
        return super().execute(statement, *args, **kwargs)


@unittest.skipUnless(POSIX, "requires POSIX registry")
class RegistryWalDurability(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.state = Path(root.name) / "state"
        self.path = self.state / "runs.sqlite3"
        self.wal = self.state / "runs.sqlite3-wal"
        self.shm = self.state / "runs.sqlite3-shm"

    def check_pragmas(self, registry):
        with registry.lock:
            for name, value in (("journal_mode", "wal"), ("synchronous", 2), ("query_only", 1),
                                ("busy_timeout", 5000), ("wal_autocheckpoint", 1000)):
                self.assertEqual(registry.db.execute(f"PRAGMA {name}").fetchone(), (value,), name)
            self.assertFalse(registry.db.in_transaction)

    def test_wal_mode_full_sync_and_query_only(self):
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry:
            self.check_pragmas(registry)
            run = registry.add("run-a", "boot-1")
            self.assertEqual(run.state, "starting")
            self.assertFalse(run.stop_requested)
            self.check_pragmas(registry)
            registry.state("run-a", "running")
            self.assertEqual(registry.get("run-a").state, "running")
            self.check_pragmas(registry)
            registry.request_stop("run-a")
            stopped = registry.get("run-a")
            self.assertTrue(stopped.stop_requested)
            self.assertEqual(stopped.state, "stopping")
            self.assertEqual(registry.all(), [stopped])
            self.check_pragmas(registry)
            self.assertEqual(registry.control_identity("run-a"), (False, None))
            registry.control_put("run-a", RECORD)
            self.check_pragmas(registry)
            self.assertEqual(registry.control_document("run-a"), {"cgroup": "/cg/a"})
            self.assertEqual(registry.control_identity("run-a"), (True, "/cg/a"))

            self.assertEqual(registry.control_all(), [("run-a", RECORD)])
            registry._discard_connection(sqlite3.OperationalError("discard"))
            self.assertEqual(registry.all(), [stopped])
            with registry.lock:
                self.assertFalse(registry._control_table_ready)
                self.assertIsNone(registry._open_error)
            self.assertEqual(registry.control_identity("run-a"), (True, "/cg/a"))
            self.check_pragmas(registry)

    def test_upgrade_preserves_both_tables_and_subsequent_wal_writes(self):
        with closing(daemon.Registry(self.state, wal_mode=False)) as legacy:
            legacy.add("one", "boot-1")
            legacy.state("one", "running", "first")
            legacy.add("two", "boot-2")
            legacy.request_stop("two")
            legacy.control_put("one", RECORD)
            legacy.control_put("two", "{}")
            runs, records = legacy.all(), legacy.control_all()
            with legacy.lock:
                self.assertNotEqual(legacy.db.execute("PRAGMA journal_mode").fetchone(), ("wal",))
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry:
            self.check_pragmas(registry)
            self.assertEqual(registry.all(), runs)
            self.assertEqual(registry.control_all(), records)
            with mock.patch.object(os, "replace", side_effect=AssertionError("unexpected publish")):
                registry.add("three", "boot-3")
                registry.control_put("three", RECORD)
                registry.request_stop("one")
            self.check_pragmas(registry)
            self.check_modes()
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry:
            self.assertTrue(registry.get("one").stop_requested)
            self.assertEqual(registry.get("two"), runs[1])
            self.assertEqual(registry.control_identity("three"), (True, "/cg/a"))

    def check_legacy_publish(self, runs, records):
        with closing(daemon.Registry(self.state, wal_mode=False)) as legacy:
            self.assertEqual(legacy.all(), runs)
            self.assertEqual(legacy.control_all(), records)
            before = self.path.stat().st_ino
            added = legacy.add("zzz", "boot-2")
            self.assertNotEqual(self.path.stat().st_ino, before)
            self.assertEqual(legacy.all(), runs + [added])
            self.assertEqual(legacy.control_all(), records)
            self.assertFalse(self.wal.exists())
            self.assertFalse(self.shm.exists())
        with closing(daemon.Registry(self.state)) as reopened:
            self.assertEqual(reopened.all(), runs + [added])
            self.assertEqual(reopened.control_all(), records)

    def test_clean_wal_close_then_legacy_publish(self):
        statements = []
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry:
            registry.add("one", "boot-1")
            registry.add("two", "boot-2")
            registry.request_stop("two")
            registry.control_put("one", RECORD)
            runs, records = registry.all(), registry.control_all()
            with registry.lock:
                registry.db.set_trace_callback(statements.append)
        self.assertEqual(statements[-2:], ["PRAGMA query_only=OFF", "PRAGMA wal_checkpoint(TRUNCATE)"])
        self.assertFalse(self.wal.exists())
        self.assertFalse(self.shm.exists())
        self.check_legacy_publish(runs, records)

    @unittest.skipUnless(sys.platform == "linux" and PROC_IO.exists(), "requires Linux /proc/self/io")
    def test_o1_write_amplification_100_1000_5000(self):
        costs = {}
        for size in (100, 1000, 5000):
            with closing(daemon.Registry(self.state / str(size), wal_mode=True)) as registry:
                # Exclude seeding and connection teardown from the measured writes.
                with registry._write() as db:
                    db.executemany(
                        "INSERT INTO runs VALUES (?, ?, 0, 'running', 'boot-1', '', 0, 0)",
                        ((f"seed-{i}", f"recursion-run-seed-{i}.service") for i in range(size)))
                    db.execute(daemon._CONTROL_TABLE)
                    db.execute("INSERT INTO control_runs SELECT run_id, ? FROM runs", (RECORD,))
                before = _wchar()
                for i in range(10):
                    run_id = f"run-{i}"
                    registry.add(run_id, "boot-1")
                    registry.state(run_id, "running")
                    registry.request_stop(run_id)
                costs[size] = (_wchar() - before) / 30
                self.assertGreater(costs[size], 0, costs)
        self.assertLess(max(costs.values()), 100_000, costs)
        self.assertLess(max(costs.values()) / costs[100], 3.0, costs)

    def kill_writer(self, *, rollback=False):
        child_code = """
import signal
import sqlite3
sqlite3.sqlite_version = "3.53.1"
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from recursion_core.daemon import Registry

state = Path(sys.argv[2])
if sys.argv[3] == "wal":
    registry = Registry(state, wal_mode=True)
    with registry.lock:
        registry.db.execute("PRAGMA wal_autocheckpoint=0")
    registry.add("run-a", "boot-1")
    registry.state("run-a", "running")
    registry.add("run-b", "boot-2")
    registry.request_stop("run-a")
    registry.control_put("run-a", '{"cgroup":"/cg/a"}')
    registry.control_put("run-b", '{}')
else:
    db = sqlite3.connect(state / "runs.sqlite3", isolation_level=None)
    db.execute("PRAGMA journal_mode=DELETE")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA cache_size=3")
    db.execute("PRAGMA cache_spill=ON")
    db.execute("BEGIN IMMEDIATE")
    db.execute("DELETE FROM runs")
    db.execute("DELETE FROM control_runs")
    # Force dirty pages to spill, making a hot journal before COMMIT.
    db.executemany("INSERT INTO control_runs VALUES (?, zeroblob(8192))",
                   ((str(i),) for i in range(100)))
print("ready", flush=True)
signal.pause()
"""
        core = Path(daemon.__file__).resolve().parents[1]
        command = [sys.executable, "-B", "-c", child_code, str(core), str(self.state),
                   "rollback" if rollback else "wal"]
        with subprocess.Popen(command, stdout=subprocess.PIPE) as child:
            try:
                ready, _, _ = select.select([child.stdout], [], [], 30)
                self.assertTrue(ready, "child did not reach crash point")
                self.assertEqual(child.stdout.readline(), b"ready\n")
            finally:
                child.kill()
                child.wait(timeout=10)
            self.assertEqual(child.returncode, -signal.SIGKILL)

    def crash_rows(self, *, lose_shm=False, torn=False):
        self.kill_writer()
        size = self.wal.stat().st_size
        self.assertGreater(size, 32)
        self.assertTrue(self.shm.exists())
        # The main file alone cannot account for any of the committed rows.
        with closing(sqlite3.connect(self.path.as_uri() + "?immutable=1", uri=True)) as main:
            self.assertEqual(main.execute("SELECT count(*) FROM runs").fetchone(), (0,))
        if lose_shm:
            self.shm.unlink()
        if torn:
            with self.wal.open("ab") as tail:
                tail.write(b"!" * 137)
            self.assertEqual(self.wal.stat().st_size, size + 137)
        return [
            daemon.Run("run-a", "recursion-run-run-a.service", True, "stopping", "boot-1", ""),
            daemon.Run("run-b", "recursion-run-run-b.service", False, "starting", "boot-2", ""),
        ], [("run-a", RECORD), ("run-b", "{}")]

    def test_sigkill_then_legacy_publish_without_shm(self):
        self.check_legacy_publish(*self.crash_rows(lose_shm=True))

    def test_sigkill_then_legacy_publish_with_shm(self):
        self.check_legacy_publish(*self.crash_rows())

    def test_failed_legacy_replace_after_crash_preserves_checkpointed_rows(self):
        runs, records = self.crash_rows(lose_shm=True)
        with closing(daemon.Registry(self.state, wal_mode=False)) as legacy:
            with mock.patch.object(os, "replace", side_effect=OSError(errno.ENOSPC, "publish")):
                with self.assertRaises(OSError):
                    legacy.add("zzz", "boot-2")
            self.assertEqual(legacy.all(), runs)
            self.assertEqual(legacy.control_all(), records)
        self.check_legacy_publish(runs, records)

    def check_recovery(self, **options):
        runs, records = self.crash_rows(**options)
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry:
            self.assertEqual(registry.all(), runs)
            self.assertEqual(registry.control_all(), records)
            self.check_pragmas(registry)
            registry.request_stop("run-b")
            registry.control_put("run-b", RECORD)
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry:
            self.assertEqual(registry.get("run-a"), runs[0])
            self.assertTrue(registry.get("run-b").stop_requested)
            self.assertEqual(registry.control_cgroup("run-b"), "/cg/a")

    def test_sigkill_crash_durability_uncheckpointed_wal(self):
        self.check_recovery()

    def test_power_loss_rebuilds_missing_shm(self):
        self.check_recovery(lose_shm=True)

    def test_power_loss_ignores_torn_tail_after_commit(self):
        self.check_recovery(lose_shm=True, torn=True)

    def test_hot_rollback_journal_is_replayed_before_integrity_check(self):
        with closing(daemon.Registry(self.state)) as legacy:
            run = legacy.add("saved", "boot-1")
            legacy.control_put("saved", RECORD)
        self.kill_writer(rollback=True)
        journal = self.state / "runs.sqlite3-journal"
        with journal.open("rb") as stream:
            self.assertEqual(stream.read(8), bytes.fromhex("d9d505f920a163d7"))
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry:
            self.assertEqual(registry.all(), [run])
            self.assertEqual(registry.control_all(), [("saved", RECORD)])
            self.assertFalse(journal.exists())
            self.check_pragmas(registry)

    def check_barrier(self, number, *, stop):
        if stop:
            # Migrate a live row so the first WAL write is the stop intent.
            with closing(daemon.Registry(self.state)) as legacy:
                legacy.add("one", "boot-1")
                legacy.control_put("one", RECORD)
        manager = mock.Mock(spec=daemon.ServiceManager)
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry:
            service = daemon.Daemon(registry, manager, boot_id=lambda: "boot-1")
            start_one = lambda: service.start("one", ["fake"])
            stop_one = lambda: service.stop("one")
            pending = (stop_one if stop else start_one, registry.all, lambda: registry.get("one"),
                       registry.control_all, lambda: registry.control_identity("one"),
                       lambda: registry.control_document("one"), service.sweep, stop_one,
                       lambda: service.start("two", ["fake"]), lambda: registry.control_put("two", "{}"))
            with mock.patch.object(daemon, "_fsync_dir", side_effect=OSError(number, "io")) as sync:
                for index, operation in enumerate(pending):
                    with self.subTest(step=index):
                        before = sync.call_count
                        with self.assertRaises(daemon.RegistryDurabilityError) as caught:
                            operation()
                        self.assertEqual(caught.exception.errno, number)
                        self.assertGreater(sync.call_count, before)
                        with registry.lock:
                            self.assertFalse(registry._dir_durable)
                            self.assertIsNone(registry._wal_synced_inode)
                        self.check_pragmas(registry)
                        manager.start.assert_not_called()
                        manager.stop.assert_not_called()
            self.assertEqual(registry.all(), [
                daemon.Run("one", "recursion-run-one.service", stop,
                           "stopping" if stop else "starting", "boot-1", "")])
            self.assertEqual(registry.control_all(), [("one", RECORD)] if stop else [])
            with registry.lock:
                self.assertTrue(registry._dir_durable)
                self.assertIsNotNone(registry._wal_synced_inode)
            registry.add("after", "boot-1")

    def test_start_waits_for_enospc_directory_barrier(self):
        self.check_barrier(errno.ENOSPC, stop=False)

    def test_stop_waits_for_eio_directory_barrier(self):
        self.check_barrier(errno.EIO, stop=True)

    def test_interrupted_sync_and_failed_seal_invalidate_cached_inode(self):
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry, registry.lock:
            registry.add("one", "boot-1")
            self.assertIsNotNone(registry._wal_synced_inode)
            with mock.patch.object(registry, "_seal_files", side_effect=OSError(errno.EIO, "stat")):
                with self.assertRaises(OSError):
                    registry.all()
            self.assertFalse(registry._dir_durable)
            self.assertIsNone(registry._wal_synced_inode)
            with mock.patch.object(daemon, "_sync_directory", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    registry.control_all()
            self.assertFalse(registry._dir_durable)
            self.assertIsNone(registry._wal_synced_inode)
            with mock.patch.object(daemon, "_fsync_dir", wraps=daemon._fsync_dir) as sync:
                self.assertEqual(registry.get("one").state, "starting")
                registry.request_stop("one")
                sync.assert_called_once_with(self.state)

    def check_modes(self):
        for path in (self.path, self.wal, self.shm):
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o600, path)

    def test_umask_000_and_reseal_after_truncation(self):
        previous = os.umask(0)
        try:
            with closing(daemon.Registry(self.state, wal_mode=True)) as registry, registry.lock:
                registry.add("run-a", "boot-1")
                self.check_modes()
                registry.db.execute("PRAGMA query_only=OFF")
                try:
                    self.assertEqual(registry.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
                finally:
                    registry.db.execute("PRAGMA query_only=ON")
                self.assertEqual(self.wal.stat().st_size, 0)
                for path in (self.path, self.wal, self.shm):
                    path.chmod(0o644)
                registry._sync_wal()
                self.check_modes()
        finally:
            os.umask(previous)

    def test_lone_shm_and_recreated_wal_are_checked(self):
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry, registry.lock:
            registry.add("one", "boot-1")
            registry._discard_connection(sqlite3.OperationalError("discard"))
            self.assertFalse(self.wal.exists())
            self.shm.touch()
            self.shm.chmod(0o644)
            registry._sync_wal()
            self.assertIsNone(registry._wal_synced_inode)
            self.assertEqual(stat.S_IMODE(self.shm.stat().st_mode), 0o600)
            self.wal.touch(mode=0o600)
            registry._sync_wal()
            previous = registry._wal_synced_inode
            replacement = self.state / "new"
            replacement.touch(mode=0o600)
            os.replace(replacement, self.wal)
            with mock.patch.object(daemon, "_fsync_dir", wraps=daemon._fsync_dir) as sync:
                registry._sync_wal()
                sync.assert_called_once_with(self.state)
            self.assertNotEqual(previous, registry._wal_synced_inode)
            self.check_modes()

    def check_refusal(self, *, wal_mode=True):
        with mock.patch.object(sqlite3, "connect", side_effect=AssertionError("touched SQLite")) as connect:
            with self.assertRaises(daemon.RegistryIntegrityError):
                daemon.Registry(self.state, wal_mode=wal_mode)
            connect.assert_not_called()

    def test_refuse_unsafe_sidecars_before_sqlite(self):
        with closing(daemon.Registry(self.state)):
            pass
        target = self.state / "target"
        target.write_bytes(b"unchanged")
        target.chmod(0o644)
        for entry in (self.wal, self.shm, self.state / "runs.sqlite3-journal"):
            with self.subTest(name=entry.name):
                entry.symlink_to(target)
                self.check_refusal()
                self.assertTrue(entry.is_symlink())
                self.assertEqual(target.read_bytes(), b"unchanged")
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
                entry.unlink()
                os.link(target, entry)
                self.check_refusal(wal_mode=False)
                self.assertEqual(target.read_bytes(), b"unchanged")
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
                target.chmod(0o600)
                self.check_refusal()
                entry.unlink()
                target.chmod(0o644)
                entry.mkdir()
                self.check_refusal()
                entry.rmdir()
                entry.touch()
                entry.chmod(0o644)
                self.check_refusal()
                entry.chmod(0o600)
                real_lstat = os.lstat

                def foreign(path, *args, **kwargs):
                    info = real_lstat(path, *args, **kwargs)
                    if path == entry:
                        return mock.Mock(st_mode=info.st_mode, st_uid=os.getuid() + 1)
                    return info

                with mock.patch.object(os, "lstat", side_effect=foreign):
                    self.check_refusal()
                entry.unlink()

    def test_failed_seal_closes_fd_and_keeps_barrier_pending(self):
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry, registry.lock:
            registry.add("one", "boot-1")
            self.shm.chmod(0o644)
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EIO, "seal")) as chmod:
                with self.assertRaises(OSError):
                    registry._sync_wal()
            with self.assertRaises(OSError) as closed:
                os.fstat(chmod.call_args.args[0])
            self.assertEqual(closed.exception.errno, errno.EBADF)
            self.assertFalse(registry._dir_durable)
            self.assertIsNone(registry._wal_synced_inode)
            self.assertEqual(registry.get("one").state, "starting")
            self.check_modes()

    def fault_registry(self):
        connect = sqlite3.connect

        def open_db(*args, **kwargs):
            return connect(*args, **kwargs, factory=FaultConnection)

        with mock.patch.object(sqlite3, "connect", side_effect=open_db):
            return daemon.Registry(self.state, wal_mode=True)

    def test_rollback_on_base_exception_and_duplicate_key(self):
        with closing(self.fault_registry()) as registry:
            run = registry.add("one", "boot-1")
            with self.assertRaises(sqlite3.IntegrityError):
                registry.add("one", "boot-2")
            self.check_pragmas(registry)
            with self.assertRaises(KeyboardInterrupt):
                with registry._write() as db:
                    db.execute("DELETE FROM runs")
                    raise KeyboardInterrupt
            self.check_pragmas(registry)
            self.assertEqual(registry.all(), [run])
            with registry.lock:
                registry.db.fault = ("ROLLBACK", sqlite3.OperationalError("rollback"))
            with self.assertRaises(KeyError):
                registry.request_stop("missing")
            with registry.lock:
                self.assertIsNone(registry.db)
            self.assertEqual(registry.all(), [run])
            self.check_pragmas(registry)

    def test_begin_and_commit_errors_do_not_leave_writable_reader(self):
        with closing(self.fault_registry()) as registry, registry.lock:
            registry.db.fault = ("BEGIN IMMEDIATE", OSError(errno.EIO, "begin"))
            with self.assertRaises(OSError):
                registry.add("one", "boot-1")
            self.check_pragmas(registry)
            registry.db.fault = ("COMMIT", sqlite3.OperationalError("commit"))
            with self.assertRaises(sqlite3.OperationalError):
                registry.control_put("one", RECORD)
            self.assertIsNone(registry.db)
            self.assertFalse(registry._control_table_ready)
            self.assertEqual(registry.control_all(), [])
            self.check_pragmas(registry)

    def test_query_only_restore_failures_discard_and_recover(self):
        for index, error in enumerate((sqlite3.OperationalError("restore"), OSError(errno.EIO, "restore"),
                                       daemon.RegistryDurabilityError(errno.ENOSPC, "restore"),
                                       KeyboardInterrupt())):
            with self.subTest(error=error), closing(self.fault_registry()) as registry, registry.lock:
                conn = registry.db
                conn.fault = ("PRAGMA query_only=ON", error)
                with self.assertRaises(type(error)):
                    registry.add(str(index), "boot-1")
                self.assertIsNone(registry.db)
                with self.assertRaises(sqlite3.ProgrammingError):
                    conn.execute("SELECT 1")
                self.assertEqual(registry.get(str(index)).state, "starting")
                self.check_pragmas(registry)

    def test_failed_reopen_closes_validation_and_setup_connections(self):
        with closing(self.fault_registry()) as registry, registry.lock:
            run = registry.add("one", "boot-1")
            registry._discard_connection(OSError("discard"))
            connections = []
            connect = sqlite3.connect

            def fail_setup(*args, **kwargs):
                conn = connect(*args, **kwargs, factory=FaultConnection)
                connections.append(conn)
                conn.fault = ("PRAGMA query_only=ON", sqlite3.OperationalError("setup"))
                return conn

            with mock.patch.object(sqlite3, "connect", side_effect=fail_setup):
                with self.assertRaises(daemon.RegistryIntegrityError):
                    registry.all()
            self.assertIsNone(registry.db)
            self.assertEqual(len(connections), 2)
            for conn in connections:
                with self.assertRaises(sqlite3.ProgrammingError):
                    conn.execute("SELECT 1")
            self.assertEqual(registry.all(), [run])
            self.check_pragmas(registry)

    def test_failed_close_checkpoint_still_closes(self):
        with closing(self.fault_registry()) as registry, registry.lock:
            run = registry.add("one", "boot-1")
            conn = registry.db
            conn.fault = ("PRAGMA wal_checkpoint(TRUNCATE)", sqlite3.OperationalError("busy"))
            registry.close()
            self.assertIsNone(conn.fault)
            self.assertIsNone(registry.db)
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
            with self.assertRaisesRegex(RuntimeError, "Registry closed"):
                registry.all()
        with closing(daemon.Registry(self.state, wal_mode=False)) as legacy:
            self.assertEqual(legacy.all(), [run])

    def test_16_thread_concurrent_mutations_and_reads(self):
        workers = 16
        start = threading.Barrier(workers, timeout=30)
        with closing(daemon.Registry(self.state, wal_mode=True)) as registry:
            def mutate(worker):
                start.wait()
                for index in range(4):
                    run_id = f"run-{worker:02d}-{index}"
                    registry.add(run_id, "boot-1")
                    registry.state(run_id, "running")
                    self.assertEqual(registry.get(run_id).state, "running")
                    registry.request_stop(run_id)
                    registry.control_put(run_id, '{"cgroup":"/cg/' + run_id + '"}')
                    # A late running observation cannot erase an acknowledged stop.
                    registry.state(run_id, "running")
                    run = registry.get(run_id)
                    self.assertTrue(run.stop_requested)
                    self.assertEqual(run.state, "stopping")
                    self.assertIn(run, registry.all())
                    self.assertEqual(registry.control_identity(run_id), (True, f"/cg/{run_id}"))

            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(mutate, range(workers)))

            ids = [f"run-{worker:02d}-{index}" for worker in range(workers) for index in range(4)]
            self.assertEqual(registry.all(), [
                daemon.Run(key, f"recursion-run-{key}.service", True, "stopping", "boot-1", "")
                for key in ids])
            self.assertEqual(registry.control_all(), [
                (key, '{"cgroup":"/cg/' + key + '"}') for key in ids])
            self.check_pragmas(registry)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
