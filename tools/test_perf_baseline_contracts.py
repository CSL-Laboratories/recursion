"""SQLite reporting and isolation contracts for the offline benchmark."""
from pathlib import Path
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
with mock.patch.object(sys, "path", [str(ROOT / "tools"), str(ROOT / "core"), *sys.path]):
    import perf_baseline as perf
    from recursion_core.events import db, turnlog


class TurnLogBenchmarkTests(unittest.TestCase):
    def test_cli_reports_worker_sqlite(self):
        output = subprocess.check_output([*perf._python(), perf.__file__, "--quick"])
        report = json.loads(output)
        runtime = report["runtime"]
        version = sqlite3.sqlite_version
        self.assertEqual(runtime["sqlite_version"], version)
        self.assertIs(runtime["sqlite_wal_stub_used"], db.sqlite_wal_affected(version))
        self.assertGreater(report["metrics"]["turnlog_append_tps"], 0)

    def test_worker_restores_refusal_after_real_appends(self):
        # Probe in the worker itself: process exit would hide a leaked version override.
        probe = """
import sqlite3
import sys
from pathlib import Path
from unittest.mock import patch
from perf_baseline import _worker
from recursion_core.events.turnlog import TurnLog, TurnLogRefusal

with patch.object(sqlite3, "sqlite_version", "3.45.1"):
    _worker()
    try:
        TurnLog(Path(sys.argv[1]) / "outside.db").close()
    except TurnLogRefusal as exc:
        print(sqlite3.sqlite_version, exc)
"""
        with tempfile.TemporaryDirectory() as parent:
            output = subprocess.check_output(
                [*perf._python(), "-c", probe, parent, "2"], cwd=ROOT, env=perf._child_env(),
            )
            self.assertEqual(list(Path(parent).iterdir()), [])
        result, refusal = output.decode("ascii").splitlines()
        metrics, runtime = json.loads(result)
        self.assertGreater(metrics["turnlog_append_tps"], 0)
        self.assertEqual(runtime["sqlite_version"], "3.45.1")
        self.assertIs(runtime["sqlite_wal_stub_used"], True)
        self.assertEqual(refusal, "3.45.1 store_sqlite_wal_bug")

    def test_failed_open_restores_refusal_and_removes_scratch(self):
        with tempfile.TemporaryDirectory() as parent, mock.patch.object(sqlite3, "sqlite_version", "3.45.1"):
            with mock.patch.object(turnlog, "_take_lock", side_effect=OSError("lock failed")):
                with self.assertRaisesRegex(OSError, "lock failed"):
                    perf._append(parent, perf._turns(), {})
            self.assertEqual(sqlite3.sqlite_version, "3.45.1")
            with self.assertRaisesRegex(turnlog.TurnLogRefusal, "^store_sqlite_wal_bug$"):
                turnlog.TurnLog(Path(parent) / "outside.db").close()
            self.assertEqual(list(Path(parent).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
