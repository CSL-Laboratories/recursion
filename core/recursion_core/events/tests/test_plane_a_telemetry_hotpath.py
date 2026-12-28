"""Scale, retention, and live-schema validation tests for Plane A telemetry."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import sqlite3
import threading
import unittest
from unittest import mock

from recursion_core.events import plane_a_telemetry as telemetry

_COUNT = 50_000


class _MemoryWriter(telemetry.PlaneATelemetry):
    """Exercise production write transactions on a private in-memory schema."""

    def __init__(self):
        telemetry._Telemetry.__init__(self, clock=lambda: 0)
        self._checkpoint = 0
        self._writer = sqlite3.connect(":memory:", check_same_thread=False)
        for ddl in telemetry._DDL:
            self._writer.execute(ddl)


class TelemetryTests(unittest.TestCase):
    def test_custom_driver_equality_cannot_hide_prohibited_names(self):
        class MisleadingName(str):
            def __eq__(self, other):
                return other == "kind"

        def factory(cursor, row):
            if cursor.description[0][0] == "cid" and row[1] == "kind":
                return row[:1] + (MisleadingName("prompt"),) + row[2:]
            return row

        store = self.enterContext(_MemoryWriter())
        store._writer.row_factory = factory
        with self.assertRaisesRegex(telemetry.PlaneAError, telemetry.E_PLANE_A_PROHIBITED_FIELD):
            store.record(ts_ms=0, kind=1)
        self.assertEqual(store._charged, 0)

    def test_content_and_error_precedence(self):
        class Integer(int):
            pass

        class Alias(str):
            # Even a string subclass pretending to be a checked column must
            # undergo the original prohibited-name check.
            def __hash__(self):
                return hash("kind")

            def __eq__(self, other):
                return other == "kind"

        store = self.enterContext(telemetry.NullTelemetry())
        for table, fields, reason, detail in (
            ("bad", {"x": object(), "sTrEsS": None}, telemetry.E_PLANE_A_PROHIBITED_FIELD, ""),
            ("pa_event", {"ts_ms": 1, Alias("prompt"): 1}, telemetry.E_PLANE_A_PROHIBITED_FIELD, ""),
            ("bad", {"x": None}, telemetry.E_PLANE_A_CONTENT, ""),
            ("bad", {"x": 1}, telemetry.E_PLANE_A_SCHEMA, ""),
            ("pa_event", {"kind": 2}, telemetry.E_PLANE_A_SCHEMA, "pa_event"),
            ("pa_meta", {"k": 1, "v": 2, "dwell_ms": None}, telemetry.E_PLANE_A_SCHEMA, "pa_meta"),
        ):
            with self.subTest(reason=reason), self.assertRaises(telemetry.PlaneAError) as error:
                store.record(table, **fields)
            self.assertEqual((error.exception.code, error.exception.detail), (reason, detail))
        for value in (float("nan"), float("inf"), -float("inf"), Integer(1), "1", None):
            with self.assertRaisesRegex(telemetry.PlaneAError, telemetry.E_PLANE_A_CONTENT):
                store.record(ts_ms=1, kind=value)
        self.assertEqual(store._charged, 0)
        store.record(ts_ms=1.0, kind=True, dwell_ms=None, latency_us=-0.0, agent_slot=False)
        store.record("pa_meta", v=10**400, k=1)
        self.assertEqual(store._charged, 2)

    def test_schema_still_checked_in_every_transaction(self):
        store = self.enterContext(_MemoryWriter())
        conn = store._writer
        store.record(ts_ms=0, kind=1)
        version, = conn.execute("PRAGMA schema_version").fetchone()
        conn.execute("ALTER TABLE pa_event ADD COLUMN prompt INTEGER")
        # A cached version alone would accept this changed schema.
        conn.execute(f"PRAGMA schema_version={version}")
        with self.assertRaisesRegex(telemetry.PlaneAError, telemetry.E_PLANE_A_PROHIBITED_FIELD):
            store.record(ts_ms=1, kind=1)
        self.assertFalse(conn.in_transaction)
        conn.execute("ALTER TABLE pa_event DROP COLUMN prompt")
        conn.execute("DROP TABLE pa_meta")
        conn.execute(telemetry._DDL[0].replace("1 AND 16", "1 AND 17"))
        with self.assertRaisesRegex(telemetry.PlaneAError, telemetry.E_PLANE_A_SCHEMA):
            store.record(ts_ms=2, kind=1)
        self.assertEqual(store._charged, 1)
        conn.execute("DROP TABLE pa_meta")
        conn.execute("create table pa_meta(k integer primary key check(k between 1 and 16),v integer not null) strict")
        store.record(ts_ms=3, kind=1)
        self.assertEqual(conn.execute("SELECT ts_ms FROM pa_event ORDER BY id").fetchall(), [(0,), (3,)])

    def test_equivalent_schema_rows_and_changed_metadata(self):
        store = self.enterContext(_MemoryWriter())
        conn = store._writer
        conn.row_factory = sqlite3.Row
        store.verify_schema()

        def factory(cursor, row):
            if cursor.description[0][0] == "cid":
                i, name, declared, required, default, pk = row
                return i + 1, name, declared.lower(), required, default, pk
            return row

        conn.row_factory = factory
        store.verify_schema()
        # A driver can present identical DDL but different column metadata.
        for column, value in ((2, "REAL"), (3, 0), (5, 1)):
            def changed(cursor, row):
                if cursor.description[0][0] == "cid" and row[1] == "ts_ms":
                    return row[:column] + (value,) + row[column + 1:]
                return row

            conn.row_factory = changed
            with self.assertRaisesRegex(telemetry.PlaneAError, telemetry.E_PLANE_A_SCHEMA):
                store.verify_schema()

    def test_50000_rolling_writes_bound_retention_and_work(self):
        class Tick(int):
            comparisons = 0

            def __le__(self, other):
                Tick.comparisons += 1
                return int.__le__(self, other)

        # Exactly 100 live timestamps, including the newest one.
        ticks = iter(range(0, _COUNT * 864, 864))
        store = self.enterContext(telemetry.NullTelemetry(max_ring=32, clock=lambda: Tick(next(ticks))))
        with mock.patch.object(telemetry, "PROHIBITED_FIELD_RE", wraps=telemetry.PROHIBITED_FIELD_RE) as regex:
            for i in range(_COUNT):
                store.record(ts_ms=i, kind=2, latency_us=i, dwell_ms=None, agent_slot=i % 1024)
                if i % 997 == 0:
                    self.assertLessEqual(len(store._writes), 200)
            regex.search.assert_not_called()
        self.assertLessEqual(Tick.comparisons, 2 * _COUNT)
        self.assertEqual(store._charged, 100)
        self.assertEqual(len(store._writes) - store._head, 100)
        self.assertEqual(sorted(row["ts_ms"] for _, row in store._ring), list(range(_COUNT - 32, _COUNT)))

    def test_50000_shed_writes_do_not_accumulate(self):
        now = 0
        store = self.enterContext(telemetry.NullTelemetry(clock=lambda: now, drive_capacity_bytes=200,
                                                         estimated_page_bytes=1))
        store.record(ts_ms=0, kind=1)
        for i in range(_COUNT):
            try:
                store.record(ts_ms=i, kind=1)
            except telemetry.PlaneAError as exc:
                self.assertEqual(exc.code, telemetry.E_DWPD_CEILING)
            else:
                self.fail("write admitted at the ceiling")
        self.assertEqual(store._writes, [(0, 1)])
        self.assertEqual(store.shed_count, _COUNT)
        self.assertEqual(store.diagnostics, [telemetry.E_DWPD_CEILING] * 1024)
        now = 86400
        store.record(ts_ms=1, kind=1)
        self.assertEqual(store._writes, [(86400, 1)])

    def test_50000_shared_writer_inserts(self):
        store = self.enterContext(_MemoryWriter())
        ready = threading.Barrier(4)

        def write(worker):
            ready.wait(timeout=30)
            for i in range(worker, _COUNT, 4):
                store.record(ts_ms=i, kind=worker + 1, id=i + 1)

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(write, range(4)))
        self.assertEqual(store._writes, [(0, _COUNT)])
        self.assertEqual(store._charged, _COUNT)
        self.assertEqual(store._writer.execute(
            "SELECT COUNT(*), SUM(ts_ms), SUM(id != ts_ms + 1 OR kind != ts_ms % 4 + 1) FROM pa_event"
        ).fetchone(), (_COUNT, _COUNT * (_COUNT - 1) // 2, 0))


if __name__ == "__main__":
    unittest.main()
