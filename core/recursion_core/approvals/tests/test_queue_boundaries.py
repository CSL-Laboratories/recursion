import json
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest.mock import Mock

from recursion_core.approvals import store
from recursion_core.approvals.model import ApprovalRefused
from recursion_core.approvals.queue import ApprovalQueue


class Ledger(list):
    def __init__(self, db):
        super().__init__()
        self.db = db
        db.executescript(store.DDL)

    @contextmanager
    def transaction(self):
        with self.db:
            yield self

    def execute(self, *args):
        return self.db.execute(*args).fetchall()


class QueueTests(unittest.TestCase):
    def setUp(self):
        db = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(db.close)
        self.ledger = Ledger(db)
        self.now = 0
        self.queue = ApprovalQueue(clock=lambda: self.now, mint=lambda: "apr-a")
        self.queue.attach(self.ledger, declare_tables=False)

    def ask(self):
        effect = dict(kind="engine_tool", engine="local", session_id=None,
                      run_id="r", tool="read", cwd=None, input={})
        return self.queue.ask(effect, {"engine_request_id": "one"})

    @contextmanager
    def waiting(self):
        key = self.ask()
        entered = threading.Event()

        class Notice(threading.Event):
            def wait(self, timeout=None):
                entered.set()
                return super().wait(timeout)

        notice = self.queue._done[key] = Notice()
        with ThreadPoolExecutor(1) as pool:
            task = pool.submit(self.queue.wait, key, 10)
            try:
                self.assertTrue(entered.wait(5))
                yield task
                self.assertTrue(notice.is_set())
            finally:
                notice.set()

    def test_duplicate_insert_keeps_waiter(self):
        with self.waiting() as task:
            with self.assertRaises(ApprovalRefused) as caught:
                self.ask()
            self.assertIsInstance(caught.exception.__cause__, sqlite3.IntegrityError)
            self.now = 900
            self.assertEqual(len(self.queue.sweep()), 1)
        self.assertEqual(task.result()["state"], "expired")

    def test_long_deadline_bounds_wait(self):
        seconds = int(threading.TIMEOUT_MAX) + 60
        self.queue = ApprovalQueue(clock=lambda: 0, deadlines={"engine_tool": seconds})
        self.queue.attach(self.ledger, declare_tables=False)
        self.ask()
        wake = self.queue._wake = Mock()
        wake.wait.side_effect = lambda delay: self.queue._closing.set()
        self.queue._run()
        wake.wait.assert_called_once_with(threading.TIMEOUT_MAX)
        self.assertEqual(store.next_deadline(self.ledger), seconds * 1000)

    def test_list_omits_bad_revision(self):
        key = self.ask()
        self.assertEqual(store.list_summaries(self.ledger)[0][0]["approval_id"], key)
        bad = dict(self.ledger[0]["payload"], revision=0)
        self.ledger.execute("UPDATE approvals_records SET record = ?", (json.dumps(bad),))
        with self.assertLogs(store.__name__):
            self.assertEqual(store.list_summaries(self.ledger), ([], None))


if __name__ == "__main__":
    unittest.main()
