"""Local numeric telemetry. The only disk path requires a key and a cipher driver."""
from __future__ import annotations

import importlib
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Callable, Protocol

from recursion_core.events.db import sqlite_wal_affected

E_PLANE_A_NO_ENCRYPTION = "E_PLANE_A_NO_ENCRYPTION"
E_PLANE_A_SQLITE_WAL_AFFECTED = "E_PLANE_A_SQLITE_WAL_AFFECTED"
E_PLANE_A_SCHEMA = "E_PLANE_A_SCHEMA"
E_PLANE_A_PROHIBITED_FIELD = "E_PLANE_A_PROHIBITED_FIELD"
E_PLANE_A_CONTENT = "E_PLANE_A_CONTENT"
E_PLANE_A_READER_HELD = "E_PLANE_A_READER_HELD"
E_DWPD_CEILING = "E_DWPD_CEILING"
E_PLANE_A_KEY = "E_PLANE_A_KEY"
E_PLANE_A_CLOSED = "E_PLANE_A_CLOSED"

CHECKPOINT_INTERVAL_S: float = 60.0
READER_HOLD_LIMIT_MS: float = 50.0
DWPD_CEILING: float = 0.01
DEFAULT_DRIVE_CAPACITY_BYTES: int = 512 * 1024 * 1024 * 1024
PROHIBITED_FIELD_RE = re.compile(
    r"(?:text|prose|msg|message|comment|note|body|content|prompt|reply|summary|affect|emotion|"
    r"mood|sentiment|feeling|stress|frustrat|anger|valence|arousal|face|voice)", re.IGNORECASE)
_DSN_KEPT = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/._~:-")
_COLUMNS = {
    "pa_meta": ("k", "v"),
    "pa_event": ("id", "ts_ms", "kind", "dwell_ms", "latency_us", "agent_slot"),
    "pa_alarm_counter": ("bucket_start_ms", "alarm_class", "alarms", "escalations", "agents_active"),
    "pa_canary": ("bucket_start_ms", "reviewed", "injected", "detected"),
}
_NULLABLE = frozenset(("dwell_ms", "latency_us", "agent_slot"))
_WITHOUT_ROWID = {"pa_alarm_counter", "pa_canary"}
_DDL = (
    """CREATE TABLE pa_meta(
        k INTEGER PRIMARY KEY CHECK (k BETWEEN 1 AND 16), v INTEGER NOT NULL) STRICT""",
    """CREATE TABLE pa_event(
        id INTEGER PRIMARY KEY, ts_ms INTEGER NOT NULL CHECK (ts_ms BETWEEN 0 AND 9007199254740991),
        kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 64), dwell_ms INTEGER CHECK (dwell_ms >= 0),
        latency_us INTEGER CHECK (latency_us >= 0), agent_slot INTEGER CHECK (agent_slot BETWEEN 0 AND 1023)
    ) STRICT""",
    """CREATE TABLE pa_alarm_counter(
        bucket_start_ms INTEGER NOT NULL, alarm_class INTEGER NOT NULL CHECK (alarm_class BETWEEN 1 AND 32),
        alarms INTEGER NOT NULL CHECK (alarms >= 0), escalations INTEGER NOT NULL CHECK (escalations >= 0),
        agents_active INTEGER NOT NULL CHECK (agents_active >= 0), PRIMARY KEY (bucket_start_ms, alarm_class)
    ) STRICT, WITHOUT ROWID""",
    """CREATE TABLE pa_canary(
        bucket_start_ms INTEGER PRIMARY KEY, reviewed INTEGER NOT NULL CHECK (reviewed >= 0),
        injected INTEGER NOT NULL CHECK (injected >= 0), detected INTEGER NOT NULL CHECK (detected BETWEEN 0 AND injected)
    ) STRICT, WITHOUT ROWID""",
)


class PlaneAError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


class PlaneAKeyProvider(Protocol):
    def get_key(self) -> bytes: ...


def _expected_info(table, names):
    """Build the ordinary PRAGMA table_info rows for the fixed schema."""
    key_size = 2 if table == "pa_alarm_counter" else 1
    rows = []
    for i, name in enumerate(names, 1):
        if PROHIBITED_FIELD_RE.search(name):
            raise PlaneAError(E_PLANE_A_PROHIBITED_FIELD)
        required = name not in _NULLABLE and (table in _WITHOUT_ROWID or i > key_size)
        rows.append((i - 1, name, "INTEGER", int(required), None, i if i <= key_size else 0))
    return rows


def _build_insert_sql() -> dict[tuple[str, tuple[str, ...]], str]:
    out: dict[tuple[str, tuple[str, ...]], str] = {}
    for table, names in _COLUMNS.items():
        verb, req = ("INSERT" if table == "pa_event" else "INSERT OR REPLACE"), _REQUIRED[table]
        opt = [n for n in names if n not in req]
        for mask in range(1 << len(opt)):
            cols = tuple(n for n in names if n in req or (n in opt and mask & (1 << opt.index(n))))
            out[(table, cols)] = f"{verb} INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
    return out


_EXPECTED_INFO = {table: _expected_info(table, names) for table, names in _COLUMNS.items()}
_CHECKED_NAMES = frozenset(name for names in _COLUMNS.values() for name in names)
_ALLOWED = {table: frozenset(names) for table, names in _COLUMNS.items()}
_REQUIRED = {**_ALLOWED, "pa_event": frozenset(("ts_ms", "kind"))}
_INSERT_SQL = _build_insert_sql()
_INF = float("inf")


def _build_fast_verify_sql() -> str:
    """Single-query live schema check using power-of-two sums (exact bijection with count)."""
    master_cases, tlist_cases = [], []
    for idx, ((table, names), ddl) in enumerate(zip(_COLUMNS.items(), _DDL, strict=True)):
        bit, col_sum, lit_ddl = 1 << idx, (1 << len(names)) - 1, "'" + ddl.replace("'", "''") + "'"
        col_cases = " ".join(
            f"WHEN {r[0]} THEN (name='{r[1]}' AND type='INTEGER' AND \"notnull\"={r[3]}"
            f" AND dflt_value IS NULL AND pk={r[5]})*{1 << r[0]}"
            for r in _EXPECTED_INFO[table])
        master_cases.append(
            f"WHEN '{table}' THEN (m.sql={lit_ddl} AND (SELECT COUNT(*)={len(names)}"
            f" AND SUM(CASE cid {col_cases} ELSE -1000 END)={col_sum} FROM pragma_table_info('{table}')))*{bit}")
        tlist_cases.append(
            f"WHEN '{table}' THEN (type='table' AND ncol={len(names)}"
            f" AND wr={int(table in _WITHOUT_ROWID)} AND strict=1)*{bit}")
    n_tbl, tbl_sum, tlist_names = len(_COLUMNS), (1 << len(_COLUMNS)) - 1, ",".join(f"'{t}'" for t in _COLUMNS)
    return (
        f"SELECT COUNT(*)={n_tbl} AND SUM(CASE m.name {' '.join(master_cases)} ELSE -100 END)={tbl_sum}"
        f" AND (SELECT COUNT(*)={n_tbl} AND SUM(CASE name {' '.join(tlist_cases)} ELSE -100 END)={tbl_sum}"
        f" FROM pragma_table_list WHERE schema='main' AND name IN ({tlist_names}))"
        " FROM sqlite_master m WHERE m.type='table' AND m.name NOT GLOB 'sqlite_*'")


_FAST_VERIFY_SQL = _build_fast_verify_sql()


def _check_names(names):
    for name in names:
        # Only exact strings can reuse the check above. Never cache caller input.
        if type(name) is str and name in _CHECKED_NAMES:
            continue
        if PROHIBITED_FIELD_RE.search(name):
            raise PlaneAError(E_PLANE_A_PROHIBITED_FIELD)


def _matches_info(info, rows):
    # A driver can supply custom row or string types with their own
    # equality. Only use direct comparison for ordinary SQLite results.
    if type(info) is not list:
        return False
    for row in info:
        if (type(row) is not tuple or len(row) != 6 or type(row[1]) is not str
                or type(row[2]) is not str):
            return False
    return info == rows


def verify_schema(conn) -> None:
    # Check live catalog and PRAGMA metadata in every transaction via one query
    # when no custom row_factory is installed; fall back for any mismatch or hook.
    if getattr(conn, "row_factory", None) is None:
        fast = conn.execute(_FAST_VERIFY_SQL).fetchone()
        if type(fast) is tuple and len(fast) == 1 and type(fast[0]) is int and fast[0] == 1:
            return
    definitions = dict(conn.execute("SELECT name, sql FROM sqlite_master "
                                    "WHERE type='table' AND name NOT GLOB 'sqlite_*'"))
    if definitions.keys() != _COLUMNS.keys():
        raise PlaneAError(E_PLANE_A_SCHEMA, "unexpected table set")
    tables = {name: (kind, count, wr, strict)
              for schema, name, kind, count, wr, strict in conn.execute("PRAGMA table_list")
              if schema == "main"}
    for (table, expected), ddl in zip(_COLUMNS.items(), _DDL, strict=True):
        info = conn.execute(f"PRAGMA table_info({table})").fetchall()
        # Read every live row on every write. Only the expected side is constant.
        target = ("table", len(expected), int(table in _WITHOUT_ROWID), 1)
        rows = _EXPECTED_INFO[table]
        if not _matches_info(info, rows) or tables.get(table) != target:
            # Preserve prohibited-name precedence and accept equivalent driver
            # representations (case, row type, ignored cid and default).
            names = tuple(row[1] for row in info)
            _check_names(names)
            if names != expected or tables.get(table) != target:
                raise PlaneAError(E_PLANE_A_SCHEMA, table)
            for (_, _, declared, required, _, pk), row in zip(info, rows):
                if (declared.upper(), required, pk) != ("INTEGER", row[3], row[5]):
                    raise PlaneAError(E_PLANE_A_SCHEMA, table)
        # Compare the entire fixed definition. A CHECK in a comment cannot
        # substitute for a constraint, nor can an extra OR weaken its bounds.
        sql = definitions[table]
        if (type(sql) is not str or sql != ddl) and "".join(sql.upper().split()) != "".join(ddl.upper().split()):
            raise PlaneAError(E_PLANE_A_SCHEMA, table)


def _validate(table, fields):
    bad_content = False
    for name, val in fields.items():
        if type(name) is not str or name not in _CHECKED_NAMES:
            _check_names(fields)
            bad_content = any(not (type(v) is int or type(v) is bool or (v is None and k in _NULLABLE)
                                   or (type(v) is float and -_INF < v < _INF)) for k, v in fields.items())
            break
        vt = type(val)
        if not (vt is int or vt is bool or (val is None and name in _NULLABLE) or (vt is float and -_INF < val < _INF)):
            bad_content = True
    if bad_content:
        raise PlaneAError(E_PLANE_A_CONTENT)
    if type(table) is not str or table not in _COLUMNS:
        raise PlaneAError(E_PLANE_A_SCHEMA)
    if not (fields.keys() <= _ALLOWED[table] and fields.keys() >= _REQUIRED[table]):
        raise PlaneAError(E_PLANE_A_SCHEMA, table)


def _build_ro_dsn(db_path: Path) -> str:
    ro_target = os.path.abspath(str(db_path)).replace(os.sep, "/")
    if ro_target[1:2] == ":":
        ro_target = "/" + ro_target
    quoted = "".join(chr(b) if b in _DSN_KEPT else f"%{b:02X}" for b in os.fsencode(ro_target))
    return "file://" + quoted + "?mode=ro"


def _guard(drv):
    version = getattr(drv, "sqlite_version", sqlite3.sqlite_version)
    if sqlite_wal_affected(version):
        raise PlaneAError(E_PLANE_A_SQLITE_WAL_AFFECTED, version)


def _probe_cipher(driver):
    try:
        probe = driver.connect(":memory:")
        try:
            rows = probe.execute("PRAGMA cipher_version").fetchall()
            if len(rows) == 1 and len(rows[0]) == 1:
                version = rows[0][0]
                if isinstance(version, str) and version.strip():
                    return
        finally:
            probe.close()
    except Exception as err:
        raise PlaneAError(E_PLANE_A_NO_ENCRYPTION, "driver lacks SQLCipher encryption") from err
    raise PlaneAError(E_PLANE_A_NO_ENCRYPTION, "driver lacks SQLCipher encryption")


def _check_header(path):
    if path.exists() and path.stat().st_size >= 16:
        with path.open("rb") as stream:
            if stream.read(16) == b"SQLite format 3\x00":
                raise PlaneAError(E_PLANE_A_NO_ENCRYPTION, "plaintext SQLite header refused")


def _unlock_pragma(conn, key_pragma: str) -> None:
    conn.execute(key_pragma)
    conn.execute("PRAGMA cipher_page_size = 4096")


def _unlock(conn, key):
    _unlock_pragma(conn, f"PRAGMA key = \"x'{key.hex()}'\"")


def _authorize_reader(action, name, value, database, source):
    # SQLite can create a second file via ATTACH even on a read-only connection.
    if action == sqlite3.SQLITE_ATTACH or (action == sqlite3.SQLITE_PRAGMA and value is not None):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


class _Telemetry:
    def __init__(self, *, drive_capacity_bytes: int = DEFAULT_DRIVE_CAPACITY_BYTES,
                 window_days: float = 1.0, estimated_page_bytes: int = 4096,
                 write_amplification: float = 1.0, dwpd_ceiling: float = DWPD_CEILING,
                 clock: Callable[[], float] = time.monotonic,
                 on_diagnostic: Callable[[str], None] | None = None):
        if not all(0 < v < float("inf") for v in (drive_capacity_bytes, window_days,
                                                 estimated_page_bytes, write_amplification)):
            raise ValueError("invalid write budget")
        if not 0 <= dwpd_ceiling < float("inf"):
            raise ValueError("invalid ceiling")
        self._lock = threading.RLock()
        self._closed = False
        self._clock = clock
        self._callback = on_diagnostic
        self.diagnostics: list[str] = []
        self.shed_count = self.reader_held_count = 0
        self._days = window_days
        self._capacity = drive_capacity_bytes
        self._ceiling = dwpd_ceiling
        self._cost = estimated_page_bytes * write_amplification
        if not 0 < self._cost < float("inf"):
            raise ValueError("invalid physical write estimate")
        # At most one timestamp per admitted write, bounded by the DWPD
        # budget. Retain no field values in the accounting queue.
        self._writes: list[tuple[float, int]] = []
        self._head = self._charged = 0

    def _diagnose(self, code):
        self.diagnostics.append(code)
        del self.diagnostics[:-1024]
        if self._callback is not None:
            self._callback(code)

    def _check_open(self):
        if self._closed:
            raise PlaneAError(E_PLANE_A_CLOSED)

    def record(self, table: str = "pa_event", **fields) -> None:
        _validate(table, fields)
        with self._lock:
            self._check_open()
            now = self._clock()
            cutoff = now - self._days * 86400
            while self._head < len(self._writes) and self._writes[self._head][0] <= cutoff:
                self._charged -= self._writes[self._head][1]
                self._head += 1
            if self._head and self._head * 2 >= len(self._writes):
                del self._writes[:self._head]
                self._head = 0
            projected = (self._charged + 1) * self._cost
            if projected / self._days / self._capacity >= self._ceiling:
                self.shed_count += 1
                self._diagnose(E_DWPD_CEILING)
                raise PlaneAError(E_DWPD_CEILING)
            self._insert(table, fields, now)
            self._charged += 1
            if self._writes and self._writes[-1][0] == now:
                self._writes[-1] = now, self._writes[-1][1] + 1
            else:
                self._writes.append((now, 1))

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class NullTelemetry(_Telemetry):
    """Keep only a bounded numeric history when encryption is unavailable."""

    def __init__(self, *, max_ring: int = 1024, **options):
        super().__init__(**options)
        if max_ring < 1:
            raise ValueError("empty ring")
        self._limit = max_ring
        self._ring = []
        self._next = 0
        self._diagnose(E_PLANE_A_NO_ENCRYPTION)

    def _insert(self, table, fields, now):
        item = (table, fields)
        if len(self._ring) < self._limit:
            self._ring.append(item)
        else:
            self._ring[self._next] = item
        self._next = (self._next + 1) % self._limit


class PlaneATelemetry(_Telemetry):
    """Require cipher support even when the caller supplies the driver."""

    def __init__(self, db_path: Path, *, key_provider: PlaneAKeyProvider, driver, **options):
        super().__init__(**options)
        key = key_provider.get_key()
        if type(key) is not bytes or len(key) != 32:
            raise PlaneAError(E_PLANE_A_KEY, "expected 32 bytes")
        _guard(driver)
        _probe_cipher(driver)
        key_pragma = f"PRAGMA key = \"x'{key.hex()}'\""
        path = Path(db_path).absolute()
        ro_dsn = _build_ro_dsn(path)
        self._drv, self._key, self._key_pragma, self._path, self._ro_dsn = driver, b"", "", path, ""
        path.parent.mkdir(parents=True, exist_ok=True)
        # An existing empty file may need DDL but is never ours to unlink.
        try:
            with path.open("xb"):
                fresh = True
        except FileExistsError:
            fresh = False
            _check_header(path)
        initial = path.stat()
        sidecars = [Path(str(path) + suffix) for suffix in ("-wal", "-shm")]
        owned = [p for p in sidecars if not os.path.lexists(p)] if fresh else []
        conn = None
        try:
            self._writer = conn = driver.connect(str(path), check_same_thread=False)
            _unlock_pragma(conn, key_pragma)
            for setting in ("page_size = 4096", "journal_mode = WAL", "synchronous = NORMAL",
                            "wal_autocheckpoint = 1000", "foreign_keys = ON"):
                conn.execute("PRAGMA " + setting)
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                if initial.st_size == 0:
                    for ddl in _DDL:
                        conn.execute(ddl)
                verify_schema(conn)
            _check_header(path)
            self._checkpoint = self._clock()
            self._key, self._key_pragma, self._ro_dsn = key, key_pragma, ro_dsn
        except BaseException:
            if conn is not None:
                conn.close()
            self._key, self._key_pragma, self._ro_dsn = b"", "", ""
            if fresh and path.exists() and os.path.samestat(initial, path.stat()):
                for p in (*owned, path):
                    p.unlink(missing_ok=True)
            raise

    def verify_schema(self) -> None:
        with self._lock:
            self._check_open()
            verify_schema(self._writer)

    def _insert(self, table, fields, now):
        conn = self._writer
        if now - self._checkpoint >= CHECKPOINT_INTERVAL_S:
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
            self._checkpoint = now
        src = fields
        if not all(type(n) is str for n in fields):
            src = {str.__str__(n): v for n, v in fields.items()}
            if len(src) != len(fields) or not (src.keys() <= _ALLOWED[table] and src.keys() >= _REQUIRED[table]):
                raise PlaneAError(E_PLANE_A_SCHEMA, table)
            if any(v is None and k not in _NULLABLE for k, v in src.items()):
                raise PlaneAError(E_PLANE_A_CONTENT)
        cols = _COLUMNS[table] if len(src) == len(_COLUMNS[table]) else tuple(c for c in _COLUMNS[table] if c in src)
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            verify_schema(conn)
            conn.execute(_INSERT_SQL[(table, cols)], tuple(src[c] for c in cols))

    def read_query(self, sql: str, params: tuple[int | float, ...] = ()) -> list[tuple[object, ...]]:
        _guard(self._drv)
        with self._lock:
            self._check_open()
            key_pragma = self._key_pragma
            ro_dsn = self._ro_dsn
        t0 = self._clock()
        reader = self._drv.connect(ro_dsn, uri=True)
        try:
            _unlock_pragma(reader, key_pragma)
            reader.execute("PRAGMA query_only = 1")
            reader.execute("PRAGMA wal_autocheckpoint = 0")
            if reader.execute("PRAGMA query_only").fetchone() != (1,):
                raise PlaneAError(E_PLANE_A_SCHEMA, "reader is writable")
            if hasattr(reader, "set_authorizer"):
                reader.set_authorizer(_authorize_reader)
            return reader.execute(sql, params).fetchall()
        finally:
            reader.close()
            if (self._clock() - t0) * 1000.0 > READER_HOLD_LIMIT_MS:
                with self._lock:
                    self.reader_held_count += 1
                    self._diagnose(E_PLANE_A_READER_HELD)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._writer.close()
                self._key = b""
                self._key_pragma = ""
                super().close()


def open_plane_a(db_path: Path, *, key_provider: PlaneAKeyProvider | None = None, driver=None,
                 max_ring: int = 1024, **options) -> PlaneATelemetry | NullTelemetry:
    if key_provider is not None:
        if driver is None:
            try:
                driver = importlib.import_module("sqlcipher3")
            except (ImportError, OSError):
                pass
        if driver is not None:
            try:
                return PlaneATelemetry(db_path, key_provider=key_provider, driver=driver, **options)
            except PlaneAError as err:
                if err.code != E_PLANE_A_NO_ENCRYPTION:
                    raise
    return NullTelemetry(max_ring=max_ring, **options)
