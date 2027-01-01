"""Run store reopen, ownership checks and partial Win32 result writes."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core import win32
from recursion_core.daemon import _crossos_store as store
from recursion_core.events.db import StoreError


class RunsDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = str(self.root / "crossos_runs.sqlite3")

    def test_committed_record_survives_reopen_and_uncommitted_update_does_not(self):
        with closing(store._init_runs_conn(self.db)) as conn:
            conn.execute("INSERT INTO crossos_runs VALUES ('r1', ?, 1.5)", ('{"run_id":"r1"}',))
            conn.commit()
            conn.execute("UPDATE crossos_runs SET record_json='{}'")
        with closing(store._init_runs_conn(self.db)) as conn:
            for setting, expected in (("synchronous", 2), ("journal_mode", "wal"), ("busy_timeout", 5000),
                                      ("wal_autocheckpoint", 4000), ("user_version", 1)):
                self.assertEqual(conn.execute(f"PRAGMA {setting}").fetchone(), (expected,))
            self.assertEqual(conn.execute("SELECT * FROM crossos_runs WHERE run_id='r1'").fetchall(),
                             [("r1", '{"run_id":"r1"}', 1.5)])
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO crossos_runs VALUES ('r1', '{}', 2)")

    def test_version_precedes_missing_table_and_views_do_not_count(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript("""
                CREATE TABLE crossos_runs (run_id TEXT);
                CREATE VIEW crossos_run_meta AS SELECT * FROM crossos_runs;
                PRAGMA user_version=2;
            """)
            mode = conn.execute("PRAGMA journal_mode").fetchone()
            for version, detail in ((2, "runs_db_version_unsupported"), (1, "runs_db_schema")):
                conn.execute(f"PRAGMA user_version={version}")
                with self.assertRaises(StoreError) as caught:
                    store._init_runs_conn(self.db)
                self.assertEqual((caught.exception.code, caught.exception.detail), ("store_corrupt", detail))
                self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone(), mode)

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and links")
    def test_sidecar_refusal_order_before_database_creation(self):
        wal, shm = Path(self.db + "-wal"), Path(self.db + "-shm")
        wal.touch()
        wal.chmod(0o644)
        shm.symlink_to(wal)
        for detail in ("runs_db_permissions_refused", "runs_db_not_regular"):
            with self.assertRaises(StoreError) as caught:
                store._posix_verify_and_prepare_runs_db(str(self.root), "crossos_runs.sqlite3")
            self.assertEqual((caught.exception.code, caught.exception.detail), ("store_unavailable", detail))
            self.assertFalse(Path(self.db).exists())
            wal.chmod(0o600)
        shm.unlink()
        os.link(wal, shm)
        with self.assertRaises(StoreError) as caught:
            store._posix_verify_and_prepare_runs_db(str(self.root), "crossos_runs.sqlite3")
        self.assertEqual(caught.exception.detail, "runs_db_not_regular")


class Win32StoreTests(unittest.TestCase):
    def test_failed_parent_release_during_open_preserves_error_order(self):
        for depth, error in ((1, OSError), (2, StoreError)):
            real = Mock()
            real.current_user_sid.return_value = "S-1-5-21-1-2-3-1001"
            real.probe_attributes.return_value = SimpleNamespace(is_reparse=False, is_dir=True)
            real.open_root.return_value = 1
            real.open_dir.side_effect = [2] * (depth - 1) + [PermissionError("open")]
            real.release_handle.side_effect = [None] * (depth - 1) + [OSError("release")]
            with (patch.object(win32, "_api", SimpleNamespace(Api=lambda: real), create=True),
                  patch.object(store, "win32_allowed_owners", return_value=frozenset()),
                  self.assertRaises(error) as caught):
                store._win32_open_verified_folder(r"C:\parent\leaf")
            self.assertEqual(real.release_handle.call_count, depth)
            if depth == 1:
                self.assertEqual(str(caught.exception), "release")
            else:
                self.assertEqual(caught.exception.detail, "state_dir_unavailable:OSError")

    def test_partial_writes_advance_in_the_same_binary_buffer(self):
        import ctypes
        from ctypes import wintypes

        payload = bytes(range(256)) * 65
        chunks = []

        @ctypes.CFUNCTYPE(wintypes.BOOL, wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                          ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p)
        def write(handle, address, size, written, overlapped):
            count = min(size, 997)
            chunks.append((address, size, ctypes.string_at(address, count)))
            written[0] = count
            return True

        self.assertTrue(store._win32_write_all(SimpleNamespace(WriteFile=write), ctypes, wintypes, 1, payload))
        self.assertEqual(b"".join(data for _, _, data in chunks), payload)
        self.assertEqual([(p - chunks[0][0], n) for p, n, _ in chunks],
                         [(i, len(payload) - i) for i in range(0, len(payload), 997)])

    def test_no_progress_or_failed_write_stops_without_publishing(self):
        import ctypes
        from ctypes import wintypes

        for success in (True, False):
            calls = []

            def write(handle, data, size, written, overlapped):
                calls.append((data, size))
                written._obj.value = 2 if len(calls) == 1 else (0 if success else size)
                return len(calls) == 1 or success

            kernel = SimpleNamespace(WriteFile=write, CloseHandle=Mock(return_value=True))
            fs = dict(ctypes=ctypes, wintypes=wintypes, k32=kernel, flush=Mock())
            with (patch.object(store, "_win32_publish_result_file") as publish,
                  patch.object(store, "_win32_unlink_tmp") as unlink, self.assertLogs(store.log, "WARNING")):
                self.assertFalse(store._win32_write_then_publish(fs, 8, b"ab\0cd", Path("result.json"), True))
            self.assertEqual(calls, [(b"ab\0cd", 5), (b"\0cd", 3)])
            fs["flush"].assert_not_called()
            kernel.CloseHandle.assert_called_once_with(8)
            publish.assert_not_called()
            unlink.assert_called_once_with(Path("result.json.tmp"))

    def test_file_checks_reject_in_order_and_release_each_handle(self):
        api = SimpleNamespace(FILE_OPEN=1, FILE_READ_ATTRIBUTES=128, READ_CONTROL=131072, WRITE_DAC=262144,
                              FILE_NON_DIRECTORY_FILE=64, FILE_OPEN_REPARSE_POINT=2097152, FILE_SHARE_ALL=7,
                              _nt_open=Mock(return_value=(0, 12)))
        with (patch.object(win32, "_api", api, create=True), patch.object(store, "win32_check_or_repair_owned") as own):
            for harden, code in ((False, "store_sidecar"), (True, "store_path")):
                for reparse, links, expected in ((True, 2, code + "_not_a_regular_file"),
                                                 (False, 2, code + "_hard_linked"), (False, 1, "volume_not_local")):
                    real = Mock()
                    real.describe.return_value = SimpleNamespace(is_reparse=reparse, is_dir=False)
                    real.links.return_value, real.local_volume.return_value = links, False
                    args = real, 7, "db-wal", "sid", frozenset(), "sddl"
                    with self.assertRaises(StoreError) as caught:
                        if harden:
                            store._win32_harden_file_dacl(*args)
                        else:
                            store._win32_check_existing_file(*args, code)
                    self.assertEqual((caught.exception.code, caught.exception.detail), ("store_unavailable", expected))
                    real.release_handle.assert_called_once_with(12)
            own.assert_not_called()


if __name__ == "__main__":
    unittest.main()
