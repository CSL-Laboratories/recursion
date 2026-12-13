import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch
from uuid import uuid4

from recursion_core.events.db import FakeStore


class CommittedReads(unittest.TestCase):
    def setUp(self):
        # Exercise the reader independently of the file-backed writer.
        self.store = FakeStore.__new__(FakeStore)
        self.store._setup(":memory:", None)

    def test_reader_startup(self):
        class Reader(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql == "PRAGMA query_only=ON":
                    raise sqlite3.OperationalError("setup failed")
                return super().execute(sql, *args)

        with closing(Reader(":memory:")) as reader:
            with patch.object(sqlite3, "connect", return_value=reader):
                with self.assertRaisesRegex(sqlite3.OperationalError, "setup failed"):
                    _ = self.store.events
            with self.assertRaises(sqlite3.ProgrammingError):
                reader.cursor()

    def test_row_snapshot(self):
        uri = f"file:{uuid4().hex}?mode=memory&cache=shared"
        writer = self.enterContext(closing(sqlite3.connect(uri, uri=True)))
        self.store._lane_tables = {"pair_a", "pair_b"}
        for name in self.store._lane_tables:
            writer.execute(f"CREATE TABLE {name} (id INTEGER PRIMARY KEY, n INTEGER)")
            writer.execute(f"INSERT INTO {name} VALUES (1, 1)")
        writer.commit()
        reads = []

        class Reader(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql.startswith("SELECT"):
                    reads.append(sql)
                    if len(reads) == 2:
                        try:
                            with writer:
                                writer.execute("UPDATE pair_a SET n=2")
                                writer.execute("UPDATE pair_b SET n=2")
                        except sqlite3.OperationalError as err:
                            # A shared memory database holds read locks until the transaction ends.
                            if err.sqlite_errorcode & 255 != sqlite3.SQLITE_LOCKED:
                                raise
                return super().execute(sql, *args)

        with closing(Reader(uri, uri=True, isolation_level=None)) as reader:
            with patch.object(sqlite3, "connect", return_value=reader):
                rows = self.store.rows
        self.assertEqual(len(reads), 2)
        self.assertEqual([row["n"] for row in rows.values()], [1, 1])


if __name__ == "__main__":
    unittest.main()
