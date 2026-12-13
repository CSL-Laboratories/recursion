import sqlite3
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from recursion_core import daemon
from recursion_core.daemon import control_adapter as adapter


class RegistryTests(unittest.TestCase):
    def test_temp_setup(self):
        store = object.__new__(daemon.Registry)
        store.directory = Path(".")
        files = set()
        store._discard = files.discard
        with patch.object(daemon, "_create_private_file", files.add), \
                patch.object(sqlite3, "connect", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):
                store._open_temp()
        self.assertEqual(files, set())

    def test_reader_setup(self):
        class Reader(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql == "PRAGMA query_only=ON":
                    raise sqlite3.OperationalError("reader setup")
                return super().execute(sql, *args)

        store = object.__new__(daemon.Registry)
        store.path, store.db = Path("runs.sqlite3"), None
        with closing(Reader(":memory:")) as reader, patch.object(sqlite3, "connect", return_value=reader):
            with self.assertRaisesRegex(sqlite3.OperationalError, "reader setup"):
                store._reopen()
            self.assertIsNone(store.db)
            with self.assertRaises(sqlite3.ProgrammingError):
                reader.execute("SELECT 1")

    def test_checkpoint_interrupt(self):
        class Interrupted(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql.startswith("PRAGMA wal_checkpoint"):
                    raise KeyboardInterrupt
                return super().execute(sql, *args)

        store = object.__new__(daemon.Registry)
        with closing(Interrupted(":memory:")) as store.db:
            store.db.execute("PRAGMA query_only=ON")
            with self.assertRaises(KeyboardInterrupt):
                store._checkpoint_and_drop_journals()
            self.assertEqual(store.db.execute("PRAGMA query_only").fetchone(), (1,))


class RunTests(unittest.TestCase):
    def test_stop_origin(self):
        store, manager = Mock(), Mock()
        manager.observe.return_value = "empty"
        manager.processes_gone.return_value = True
        manager.read_end.return_value = {"memory_kills": 0}
        store.get.return_value = daemon.Run("r", "recursion-run-r.service", True, "stopping", "boot", "")
        with patch.object(daemon, "require_posix"):
            service = daemon.Daemon(store, manager, boot_id=lambda: "boot")
        service._write_end_record = Mock()
        service.stop("r")
        manager.stop.assert_called_once()
        store.state.assert_called_once_with("r", "terminated", "")
        manager.read_end.assert_not_called()

    def test_launch_at_timeout(self):
        go = threading.Event()
        wait = adapter.RunContext.wait_started

        def worker(ctx, request):
            if go.wait(5):
                ctx.launched("/unit", object())
                ctx.finished({"status": "ok"})

        def at_deadline(ctx, timeout):
            self.assertFalse(wait(ctx, timeout))
            go.set()
            with ctx.changed:
                self.assertTrue(ctx.changed.wait_for(lambda: ctx.result is not None, 5))
            return False

        routes = {"codex": {"route": {}, "deadline_s": 1}}
        starter = adapter.RouteStarter(None, routes, None, ".", start_timeout_s=0)
        starter._drive = worker
        params = {"run_id": "r", "tenant": "t", "engine": "codex", "prompt": "hello"}
        with patch.object(adapter.RunContext, "wait_started", at_deadline):
            try:
                answer = starter(params)
            except adapter.StartRefused as exc:
                self.fail(exc.code)
        self.assertEqual(answer, {"cgroup": "/unit"})
