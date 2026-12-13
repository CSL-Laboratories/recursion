import sqlite3
import threading
import unittest
from contextlib import nullcontext
from unittest.mock import Mock

from recursion_core.approvals import queue


class UnreadableWaiters(unittest.TestCase):
    def test_other_queue_is_woken(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        db.executescript(queue.rows.DDL)
        tx, store = Mock(), Mock()
        tx.execute.side_effect = lambda *a: db.execute(*a).fetchall()
        store.transaction.return_value = nullcontext(tx)
        writer, reader = queue.ApprovalQueue(), queue.ApprovalQueue()
        for q in (writer, reader):
            q.attach(store, declare_tables=False)
        for action in (writer.sweep, writer.recover):
            with self.subTest(action=action.__name__):
                key = "apr-" + action.__name__
                reader._done[key] = waiting = threading.Event()
                db.execute("INSERT INTO approvals_records VALUES "
                           "(?, 'pending', 0, 'ses-a', 'engine_tool', 0, '{')", (key,))
                with self.assertLogs(queue.log, "ERROR"):
                    action()
                row = db.execute("SELECT state FROM approvals_records WHERE approval_id = ?", (key,))
                self.assertEqual(row.fetchone(), ("unreadable",))
                self.assertTrue(waiting.is_set())
