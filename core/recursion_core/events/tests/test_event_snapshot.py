import contextlib
import json
import sqlite3
import unittest

from recursion_core.events.db import FakeStore


class EventSnapshot(unittest.TestCase):
    def test_order_and_ownership(self):
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            store = object.__new__(FakeStore)
            store._reader = lambda: contextlib.nullcontext(db)
            db.execute("CREATE TABLE event_log (position INTEGER, event TEXT)")
            self.assertEqual(store.events, [])
            insert = "INSERT INTO event_log VALUES (?, ?)"
            db.executemany(insert, [(2, '{"v":2}'), (1, '{"v":"\\u2603"}')])
            rows = store.events
            self.assertEqual(rows, [{"v": "\u2603"}, {"v": 2}])
            rows[0]["v"] = None
            self.assertEqual(store.events[0]["v"], "\u2603")
            db.execute(insert, (3, "{"))
            with self.assertRaises(json.JSONDecodeError):
                _ = store.events
