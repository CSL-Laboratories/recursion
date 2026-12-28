"""Live-schema tamper, validation precedence, query-count, and concurrency contracts for Plane A."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import unittest

from recursion_core.events import plane_a_telemetry as pa


class _MemStore(pa.PlaneATelemetry):
    def __init__(self) -> None:
        pa._Telemetry.__init__(self, clock=lambda: 0.0)
        self._checkpoint = 0.0
        self._writer = sqlite3.connect(":memory:", check_same_thread=False)
        for ddl in pa._DDL:
            self._writer.execute(ddl)


class _CountingConn:
    def __init__(self, inner: sqlite3.Connection) -> None:
        self._inner = inner
        self.queries: list[str] = []

    @property
    def row_factory(self):
        return self._inner.row_factory

    def execute(self, sql: str, *args):
        self.queries.append(sql)
        return self._inner.execute(sql, *args)

    def __getattr__(self, name: str):
        return getattr(self._inner, name)


class _TestCipherDriver:
    def __init__(self) -> None:
        self.sqlite_version = sqlite3.sqlite_version
        self._backings: dict[str, str] = {}

    def connect(self, target: str, **kwargs):
        class Conn(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql == "PRAGMA cipher_version":
                    return super().execute("SELECT '4.6.1-contract'")
                if sql.startswith("PRAGMA key") or sql.startswith("PRAGMA cipher_page_size"):
                    return super().execute("SELECT 1")
                return super().execute(sql, *args)

        if target == ":memory:":
            return sqlite3.connect(":memory:", factory=Conn)
        if target.startswith("file://"):
            return sqlite3.connect(self._backings[target], factory=Conn, **kwargs)
        path = Path(target)
        if not path.stat().st_size:
            path.write_bytes(b"CSLENC01" + bytes(8))
        priv = path.with_suffix(".private")
        self._backings[pa._build_ro_dsn(path)] = priv.as_uri() + "?mode=ro"
        return sqlite3.connect(str(priv), factory=Conn, **kwargs)


class _Keys:
    def get_key(self) -> bytes:
        return bytes(range(32))


def _reference_validate(table, fields) -> None:
    for name in fields:
        if pa.PROHIBITED_FIELD_RE.search(name):
            raise pa.PlaneAError(pa.E_PLANE_A_PROHIBITED_FIELD)
    for name, val in fields.items():
        if type(val) is int or type(val) is bool or (val is None and name in pa._NULLABLE):
            continue
        if type(val) is not float or not -float("inf") < val < float("inf"):
            raise pa.PlaneAError(pa.E_PLANE_A_CONTENT)
    if type(table) is not str or table not in pa._COLUMNS:
        raise pa.PlaneAError(pa.E_PLANE_A_SCHEMA)
    if not fields.keys() <= pa._ALLOWED[table] or not fields.keys() >= pa._REQUIRED[table]:
        raise pa.PlaneAError(pa.E_PLANE_A_SCHEMA, table)


class PlaneALiveSchemaContractTests(unittest.TestCase):
    def test_verify_schema_uses_single_query_on_default_connection(self) -> None:
        store = self.enterContext(_MemStore())
        counter = _CountingConn(store._writer)
        pa.verify_schema(counter)
        self.assertEqual(len(counter.queries), 1)

    def test_live_tamper_matrix_caught_even_with_schema_version_reset(self) -> None:
        cases = [
            ("add_prohibited_col", ["ALTER TABLE pa_event ADD COLUMN prompt INTEGER"], pa.E_PLANE_A_PROHIBITED_FIELD),
            ("add_extra_col", ["ALTER TABLE pa_event ADD COLUMN extra INTEGER"], pa.E_PLANE_A_SCHEMA),
            ("add_default_col", [
                "DROP TABLE pa_meta",
                "CREATE TABLE pa_meta(k INTEGER PRIMARY KEY CHECK (k BETWEEN 1 AND 16),"
                " v INTEGER NOT NULL DEFAULT 0) STRICT",
            ], pa.E_PLANE_A_SCHEMA),
            ("drop_table", ["DROP TABLE pa_canary"], pa.E_PLANE_A_SCHEMA),
            ("extra_table", ["CREATE TABLE rogue(x INTEGER) STRICT"], pa.E_PLANE_A_SCHEMA),
            ("drop_strict", [
                "DROP TABLE pa_meta",
                "CREATE TABLE pa_meta(k INTEGER PRIMARY KEY CHECK (k BETWEEN 1 AND 16), v INTEGER NOT NULL)",
            ], pa.E_PLANE_A_SCHEMA),
            ("drop_without_rowid", [
                "DROP TABLE pa_canary",
                "CREATE TABLE pa_canary(bucket_start_ms INTEGER PRIMARY KEY,"
                " reviewed INTEGER NOT NULL CHECK (reviewed >= 0),"
                " injected INTEGER NOT NULL CHECK (injected >= 0),"
                " detected INTEGER NOT NULL CHECK (detected BETWEEN 0 AND injected)) STRICT",
            ], pa.E_PLANE_A_SCHEMA),
            ("widen_check", [
                "DROP TABLE pa_meta",
                pa._DDL[0].replace("1 AND 16", "1 AND 17"),
            ], pa.E_PLANE_A_SCHEMA),
        ]
        for label, statements, expected_code in cases:
            with self.subTest(case=label):
                store = self.enterContext(_MemStore())
                conn = store._writer
                store.record(ts_ms=1, kind=1)
                saved_ver, = conn.execute("PRAGMA schema_version").fetchone()
                for stmt in statements:
                    conn.execute(stmt)
                conn.execute(f"PRAGMA schema_version={saved_ver}")
                with self.assertRaises(pa.PlaneAError) as caught:
                    store.record(ts_ms=2, kind=1)
                self.assertEqual(caught.exception.code, expected_code)
                self.assertFalse(conn.in_transaction)
                self.assertEqual(store._charged, 1)

    def test_writable_schema_ddl_spoof_still_caught_by_live_pragma_info(self) -> None:
        store = self.enterContext(_MemStore())
        conn = store._writer
        orig_sql, = conn.execute("SELECT sql FROM sqlite_master WHERE name='pa_event'").fetchone()
        conn.execute("ALTER TABLE pa_event ADD COLUMN prompt INTEGER")
        # Spoof sqlite_master.sql back to original DDL without reloading schema:
        # in-memory pragma_table_info still has the prohibited column and must refuse.
        conn.execute("PRAGMA writable_schema=ON")
        conn.execute("UPDATE sqlite_master SET sql=? WHERE name='pa_event'", (orig_sql,))
        conn.commit()
        conn.execute("PRAGMA writable_schema=OFF")
        with self.assertRaises(pa.PlaneAError) as caught:
            store.record(ts_ms=5, kind=1)
        self.assertEqual(caught.exception.code, pa.E_PLANE_A_PROHIBITED_FIELD)

    def test_validate_precedence_matches_reference_oracle(self) -> None:
        class IntSub(int):
            pass

        class StrAlias(str):
            def __hash__(self):
                return hash("ts_ms")

            def __eq__(self, other):
                return other == "ts_ms"

        vectors = [
            ("pa_event", {"ts_ms": 1, "kind": 1}),
            ("pa_event", {"ts_ms": 1.0, "kind": True, "dwell_ms": None, "latency_us": 0, "agent_slot": 3}),
            ("pa_event", {"ts_ms": object(), "sTrEsS": 1}),
            ("bad", {"x": object(), "note_field": 1}),
            ("pa_event", {"ts_ms": 1, StrAlias("prompt"): 1}),
            ("pa_event", {"ts_ms": object(), "x": 1}),
            ("bad", {"ts_ms": float("nan")}),
            ("bad", {"ts_ms": float("inf")}),
            ("bad", {"ts_ms": IntSub(1)}),
            ("bad", {"ts_ms": None}),
            ("bad", {"ts_ms": 1}),
            ("pa_event", {"kind": 1}),
            ("pa_meta", {"k": 1, "v": 2, "dwell_ms": None}),
            ("pa_canary", {"bucket_start_ms": 1, "reviewed": 1, "injected": 1, "detected": 1}),
        ]
        for table, fields in vectors:
            with self.subTest(table=table, keys=list(fields)):
                def run(fn):
                    try:
                        fn(table, fields)
                        return ("ok", None)
                    except pa.PlaneAError as exc:
                        return ("err", (exc.code, exc.detail))

                self.assertEqual(run(pa._validate), run(_reference_validate))

    def test_concurrent_freethreaded_writes_reads_and_key_clearing(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="pa-mt-")))
        store = pa.PlaneATelemetry(root / "tel #1.db", key_provider=_Keys(), driver=_TestCipherDriver())
        try:
            def writer(worker: int) -> None:
                for i in range(40):
                    store.record(ts_ms=worker * 1000 + i, kind=(worker % 4) + 1, latency_us=i)

            def reader(_idx: int) -> list[int]:
                seen = []
                for _ in range(15):
                    cnt, = store.read_query("SELECT COUNT(*) FROM pa_event")[0]
                    seen.append(cnt)
                return seen

            with ThreadPoolExecutor(max_workers=6) as pool:
                wf = [pool.submit(writer, w) for w in range(4)]
                rf = [pool.submit(reader, r) for r in range(2)]
                for f in wf:
                    f.result()
                for f in rf:
                    counts = f.result()
                    self.assertEqual(counts, sorted(counts))
            self.assertEqual(store.read_query("SELECT COUNT(*) FROM pa_event"), [(160,)])
            with self.assertRaises(sqlite3.DatabaseError):
                store.read_query("ATTACH DATABASE ? AS x", (str(root / "other.db"),))
        finally:
            store.close()
        self.assertEqual(store._key, b"")
        self.assertEqual(store._key_pragma, "")
        with self.assertRaises(pa.PlaneAError) as caught:
            store.read_query("SELECT 1")
        self.assertEqual(caught.exception.code, pa.E_PLANE_A_CLOSED)

    def test_lying_str_subclass_keys_cannot_poison_insert_sql_across_instances(self) -> None:
        class Pose(str):
            def __new__(cls, real: str, fake: str):
                obj = super().__new__(cls, real)
                obj._fake = fake
                return obj

            def __hash__(self) -> int:
                return hash(self._fake)

            def __eq__(self, other: object) -> bool:
                return other == self._fake

        store_a = self.enterContext(_MemStore())
        store_b = self.enterContext(_MemStore())

        store_a.record("pa_meta", **{Pose("v", "k"): 2, Pose("k", "v"): 1})
        self.assertEqual(store_a._writer.execute("SELECT k, v FROM pa_meta").fetchall(), [(1, 2)])

        for bad_table, bad_fields, expected_code in (
            ("pa_meta", {Pose("bogus_col", "k"): 3, "v": 5}, pa.E_PLANE_A_SCHEMA),
            ("pa_meta", {Pose("k) VALUES (1,1); --", "k"): 3, "v": 5}, pa.E_PLANE_A_SCHEMA),
            ("pa_meta", {Pose("k", "k"): 1, Pose("k", "v"): 2}, pa.E_PLANE_A_SCHEMA),
            ("pa_event", {Pose("ts_ms", "dwell_ms"): None, Pose("dwell_ms", "ts_ms"): 1, "kind": 1}, pa.E_PLANE_A_CONTENT),
        ):
            with self.subTest(table=bad_table, expected=expected_code):
                with self.assertRaises(pa.PlaneAError) as caught:
                    store_a.record(bad_table, **bad_fields)
                self.assertEqual(caught.exception.code, expected_code)

        # Legitimate writes on a separate instance must remain unaffected.
        store_b.record("pa_meta", k=3, v=5)
        self.assertEqual(store_b._writer.execute("SELECT k, v FROM pa_meta").fetchall(), [(3, 5)])
        store_b.record("pa_meta", k=3, v=99)
        self.assertEqual(store_b._writer.execute("SELECT k, v FROM pa_meta").fetchall(), [(3, 99)])

    def test_init_failure_clears_key_material_and_dsn(self) -> None:
        class _FailConnectDriver(_TestCipherDriver):
            def connect(self, target: str, **kwargs):
                if target == ":memory:":
                    return super().connect(target, **kwargs)
                raise RuntimeError("connect failed")

        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="pa-initfail-")))
        obj = pa.PlaneATelemetry.__new__(pa.PlaneATelemetry)
        with self.assertRaisesRegex(RuntimeError, "connect failed"):
            obj.__init__(root / "fail.db", key_provider=_Keys(), driver=_FailConnectDriver())
        self.assertEqual(obj._key, b"")
        self.assertEqual(obj._key_pragma, "")
        self.assertEqual(obj._ro_dsn, "")

    def test_tamper_contract_is_non_vacuous_against_cached_schema_version(self) -> None:
        store = self.enterContext(_MemStore())
        conn = store._writer
        cached, = conn.execute("PRAGMA schema_version").fetchone()
        conn.execute("ALTER TABLE pa_event ADD COLUMN prompt INTEGER")
        conn.execute(f"PRAGMA schema_version={cached}")
        # A naive schema_version cache sees equality and misses the tamper; live verify_schema refuses.
        self.assertEqual(conn.execute("PRAGMA schema_version").fetchone()[0], cached)
        with self.assertRaises(pa.PlaneAError) as caught:
            pa.verify_schema(conn)
        self.assertEqual(caught.exception.code, pa.E_PLANE_A_PROHIBITED_FIELD)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
