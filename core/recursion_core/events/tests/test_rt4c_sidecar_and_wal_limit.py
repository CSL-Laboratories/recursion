"""RT4-C tests for -journal sidecar validation and PRAGMA journal_size_limit."""

from __future__ import annotations

import os
import tempfile
import unittest

from recursion_core.events.db import EventStore, FakeStore, StoreError


class SidecarAndWalLimitTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and hasattr(os, "symlink"), "POSIX symlink test")
    def test_a_linked_journal_sidecar_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "target")
            with open(target, "wb") as fh:
                fh.write(b"")
            os.chmod(target, 0o600)
            db_path = os.path.join(tmp, "events.sqlite3")
            os.symlink(target, db_path + "-journal")
            with self.assertRaises(StoreError) as ctx:
                EventStore._make_file(db_path)
            self.assertEqual(str(ctx.exception), "store_sidecar_not_a_regular_file")
            self.assertFalse(os.path.exists(db_path))

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "chmod"), "POSIX mode test")
    def test_a_group_readable_journal_sidecar_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "events.sqlite3")
            journal = db_path + "-journal"
            with open(journal, "wb") as fh:
                fh.write(b"")
            os.chmod(journal, 0o640)
            with self.assertRaises(StoreError) as ctx:
                EventStore._make_file(db_path)
            self.assertEqual(str(ctx.exception), "store_sidecar_not_private")
            self.assertFalse(os.path.exists(db_path))

    def test_the_store_caps_its_journal_size(self) -> None:
        store = FakeStore()
        try:
            limit = store._conn.execute("PRAGMA journal_size_limit").fetchone()[0]
            self.assertEqual(limit, 67108864)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
