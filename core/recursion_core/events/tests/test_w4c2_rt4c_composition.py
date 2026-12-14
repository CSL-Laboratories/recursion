"""Composed invariant checks for events/db.py after reconciling #725 and #726 on master."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from recursion_core.events import db as D

POSIX = D.fcntl is not None


class EventsDbReconciliationTests(unittest.TestCase):
    def _event(self, i: int) -> dict:
        return {
            "session_id": "run:reconcile",
            "run_id": "reconcile",
            "turn_id": None,
            "type": "stop.requested",
            "source": "core",
            "trust": "trusted",
            "payload": {"i": i},
        }

    def test_reconciled_store_preserves_wal_busy_timeout_journal_limit_page_size_and_triggers(self) -> None:
        stores = [("FakeStore", D.FakeStore())]
        if POSIX:
            folder = tempfile.mkdtemp(prefix="events-rec-")
            self.addCleanup(shutil.rmtree, folder, True)
            stores.append(("EventStore", D.EventStore(os.path.join(folder, "events.sqlite3"))))
        for kind, store in stores:
            self.addCleanup(store.close)
            with self.subTest(store=kind):
                conn = store._conn
                self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
                self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 30000)
                self.assertEqual(conn.execute("PRAGMA journal_size_limit").fetchone()[0], 64 * 1024 * 1024)
                self.assertEqual(conn.execute("PRAGMA page_size").fetchone()[0], 4096)
                self.assertEqual(conn.execute("PRAGMA recursive_triggers").fetchone()[0], 1)
                self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                seqs = store.commit_ready([self._event(1)], priority="stop")
                self.assertEqual(seqs, (1,))
                rows = store.read("SELECT seq FROM event_log WHERE log_id = ?", ("run:reconcile",))
                self.assertEqual(rows, [(1,)])

    @unittest.skipUnless(POSIX and hasattr(os, "symlink"), "POSIX symlink test")
    def test_reconciled_event_store_still_refuses_linked_rollback_journal(self) -> None:
        folder = tempfile.mkdtemp(prefix="events-rec-journal-")
        self.addCleanup(shutil.rmtree, folder, True)
        target = os.path.join(folder, "target")
        with open(target, "wb") as handle:
            handle.write(b"")
        os.chmod(target, 0o600)
        db_path = os.path.join(folder, "events.sqlite3")
        os.symlink(target, db_path + "-journal")
        with self.assertRaises(D.StoreError) as caught:
            D.EventStore(db_path)
        self.assertEqual(str(caught.exception), "store_sidecar_not_a_regular_file")
        self.assertFalse(os.path.exists(db_path))



from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
