import contextlib
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from recursion_core.events import db


class SubscriberDelivery(unittest.TestCase):
    def test_delivery_when_logging_fails(self):
        store = db.EventStore.__new__(db.EventStore)
        store._setup(":memory:", lambda: 1)
        conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        store._conn = self.enterContext(contextlib.closing(conn))
        for statement in db._HELPER_DDL:
            conn.execute(statement)
        seen = []
        store.subscribe(Mock(side_effect=ValueError("subscriber")))
        store.subscribe(seen.extend)
        start = threading.Barrier(4, timeout=10)

        def write():
            start.wait()
            with store.transaction() as tx:
                tx.append(dict(session_id="ses-a", run_id=None, turn_id=None, type="state.changed",
                               source="core", trust="trusted", payload={}))

        with patch.object(db, "LOG") as log, ThreadPoolExecutor(max_workers=4) as pool:
            log.exception.side_effect = OSError("log unavailable")
            jobs = [pool.submit(write) for _ in range(4)]
            for job in jobs:
                job.result()
        self.assertEqual([row["seq"] for row in seen], [1, 2, 3, 4])
