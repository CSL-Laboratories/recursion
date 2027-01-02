"""Table declarations, SQLite authorizers and the lifetime of per-thread readers."""

from __future__ import annotations

import collections
import contextlib
import json
import os
import re
import sqlite3
import threading
import time
import weakref

from ._db_writer import StoreError, _fatal

# Bytes a reader's file URI keeps as they are; every other byte of the path is percent-encoded.
_URI_KEPT = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/._~:-')

_HELPER_DDL = (
    'CREATE TABLE store_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)',
    # A log's next seq is one more than its highest (the UNIQUE index answers that), so an append is ONE write.
    'CREATE TABLE event_log (position INTEGER PRIMARY KEY AUTOINCREMENT, log_id TEXT NOT NULL, '
    'seq INTEGER NOT NULL CHECK (seq >= 1), event TEXT NOT NULL, UNIQUE (log_id, seq))',
    'CREATE TABLE receipts (tenant TEXT NOT NULL, method TEXT NOT NULL, command_id TEXT NOT NULL, '
    'payload_digest TEXT NOT NULL, answer TEXT NOT NULL, PRIMARY KEY (tenant, method, command_id))',
    'CREATE TABLE lane_tables (lane TEXT PRIMARY KEY, version INTEGER NOT NULL, ddl_sha256 TEXT NOT NULL, '
    'tables TEXT NOT NULL)',
    # The log and the receipts are append-only in the file itself, not only by convention.
    "CREATE TRIGGER event_log_append_only_u BEFORE UPDATE ON event_log BEGIN SELECT RAISE(ABORT, 'append_only'); END",
    "CREATE TRIGGER event_log_append_only_d BEFORE DELETE ON event_log BEGIN SELECT RAISE(ABORT, 'append_only'); END",
    "CREATE TRIGGER receipts_append_only_u BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT, 'append_only'); END",
    "CREATE TRIGGER receipts_append_only_d BEFORE DELETE ON receipts BEGIN SELECT RAISE(ABORT, 'append_only'); END",
    "INSERT INTO store_meta VALUES ('epoch', 0)",
)


def _close_reader(conn) -> None:
    """Close one reader's connection (its ``release``): run once, by ``close()``, by the reader's own thread, or when
    the thread that held the reader has ended and the reader is gone."""
    with contextlib.suppress(sqlite3.Error):
        conn.close()


class _Reader:
    """One thread's read-only connection; ``busy`` while a statement of that thread runs on it.

    Only that thread's ``threading.local`` holds it; the store keeps a weak reference. When the thread ends the
    reader goes, and ``release`` closes the connection, so a short-lived thread leaves no connection and no
    descriptor behind."""

    __module__ = __package__ + ".db"

    __slots__ = ('conn', 'cursor', 'busy', 'release', '__weakref__')

    def __init__(self, conn) -> None:
        self.conn, self.cursor, self.busy = conn, None, False
        self.release = weakref.finalize(self, _close_reader, conn)
        self.release.atexit = False


def _reader_uri(path: str) -> str:
    """The ``file:`` URI of a read-only connection to ``path``: absolute, ``/`` between names, a ``/`` before a
    drive letter, and every byte outside ``_URI_KEPT`` percent-encoded (``?``, ``#`` and ``%`` among them)."""
    text = os.path.abspath(path).replace(os.sep, '/')
    if re.match(r'[A-Za-z]:', text):
        text = '/' + text
    quoted = ''.join(char if char in _URI_KEPT else ''.join(f'%{byte:02X}' for byte in char.encode('utf-8'))
                     for char in text)
    return 'file://' + quoted + '?mode=ro'


class _DeclarationRules:
    """The SQLite authorizer of one declaration: what each action of its statements may do. A temporary table and
    an attached file are other action codes, refused by the default; a name that exists (the helper's tables
    among them) is refused, so CREATE TABLE IF NOT EXISTS cannot pass quietly; a name beginning sqlite_ SQLite
    refuses itself. Every table is named <lane>_<name> (the Liaison's ruling of Nov 14, 4:03 PM). Its decisions
    are tested one by one as well as through SQLite, because SQLite does not ask about every object a statement
    touches (an index of a constant reads no column, review 2 of #373)."""

    __module__ = __package__ + ".db"

    _SCHEMA = ('sqlite_master', 'sqlite_schema')

    def __init__(self, taken, prefix: str) -> None:
        self.taken, self.prefix = frozenset(taken), prefix
        self.created: set = set()
        self.indexes: set = set()
        self.misnamed: list = []

    def __call__(self, action, first, second, database, source) -> int:
        if action == sqlite3.SQLITE_CREATE_TABLE:
            if first in self.taken:
                return sqlite3.SQLITE_DENY
            if not first.startswith(self.prefix) or first == self.prefix:
                self.misnamed.append(first)
                return sqlite3.SQLITE_DENY
            self.created.add(first)
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_CREATE_INDEX:
            # Only on a table this declaration made. A name that exists is refused by the statement rule:
            # CREATE INDEX IF NOT EXISTS on it makes no call here at all, and makes nothing.
            if second not in self.created:
                return sqlite3.SQLITE_DENY
            self.indexes.add(first)
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_REINDEX:              # what creating an index asks for, of that same index
            return sqlite3.SQLITE_OK if first in self.indexes else sqlite3.SQLITE_DENY
        if action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE) and first in self._SCHEMA:
            return sqlite3.SQLITE_OK                       # what a CREATE writes, and nothing a statement can name
        if action == sqlite3.SQLITE_READ and (first in self.created or first in self._SCHEMA):
            return sqlite3.SQLITE_OK
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY


class _MigrationRules:
    """The SQLite authorizer of one migration step: what ``_DeclarationRules`` allows, and on the tables the lane
    owns already also a new index, a dropped index and ALTER TABLE ... ADD COLUMN. ``taken`` is every name there
    before the step, so the name of an index the step drops is free again only in the next step. SQLite carries out
    the other forms of ALTER TABLE (a rename, a dropped column, an added column it must check rows for) through
    objects that are refused here. No row is written: an INSERT, UPDATE or DELETE is the schema's alone, and SQLite
    itself refuses a statement that names the schema."""

    __module__ = __package__ + ".db"

    _SCHEMA = ('sqlite_master', 'sqlite_schema')

    def __init__(self, owned, taken, prefix: str) -> None:
        self.owned, self.taken, self.prefix = frozenset(owned), frozenset(taken), prefix
        self.created: set = set()
        self.indexes: set = set()
        self.misnamed: list = []

    def __call__(self, action, first, second, database, source) -> int:
        if action == sqlite3.SQLITE_CREATE_TABLE:
            if first in self.taken:
                return sqlite3.SQLITE_DENY
            if not first.startswith(self.prefix) or first == self.prefix:
                self.misnamed.append(first)
                return sqlite3.SQLITE_DENY
            self.created.add(first)
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_CREATE_INDEX:
            if first in self.taken or not self._own(second):
                return sqlite3.SQLITE_DENY
            self.indexes.add(first)
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_DROP_INDEX:
            allowed = self._own(second)
        elif action == sqlite3.SQLITE_ALTER_TABLE:        # its first name is the database's
            allowed = first == 'main' and self._own(second)
        elif action == sqlite3.SQLITE_REINDEX:            # what creating an index asks for, of that same index
            allowed = first in self.indexes
        elif action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE):
            allowed = first in self._SCHEMA               # what CREATE, ALTER and DROP INDEX write
        elif action == sqlite3.SQLITE_READ:
            allowed = self._own(first) or first in self._SCHEMA
        else:
            allowed = action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION)
        return sqlite3.SQLITE_OK if allowed else sqlite3.SQLITE_DENY

    def _own(self, table) -> bool:
        return table in self.owned or table in self.created


def _has_sql(statement: str) -> bool:
    """Whether a piece of declaration text holds more than blanks, semicolons and comments. It reads from the start
    in order, as SQLite does: a ``--`` comment runs to the end of its line, a ``/*`` comment to its ``*/`` or to the
    end of the text, and the first character of anything else is SQL. So a comment marker inside another comment
    never hides a statement (review 3 of #373). The text that is executed is never altered."""
    position, end = 0, len(statement)
    while position < end:
        if statement[position] in ' \t\n\f\r;':
            position += 1
        elif statement.startswith('--', position):
            newline = statement.find('\n', position + 2)
            position = end if newline < 0 else newline + 1
        elif statement.startswith('/*', position):
            closing = statement.find('*/', position + 2)
            position = end if closing < 0 else closing + 2
        else:
            return True
    return False


def _statements(ddl: str):
    if type(ddl) is str:
        start = pos = 0
        while (end := ddl.find(';', pos)) >= 0:
            pos = end + 1
            statement = ddl[start:pos]
            if sqlite3.complete_statement(statement):
                yield statement
                start = pos
        tail = ddl[start:]
        if tail.strip():
            yield tail
        return

    statement = ''
    for line in ddl.splitlines(keepends=True):
        for char in line:
            statement += char
            if char == ';' and sqlite3.complete_statement(statement):
                yield statement
                statement = ''
    if statement.strip():
        yield statement


class Storage:
    """Connection state and lane schema operations for EventStore."""

    def _setup(self, path: str, clock) -> None:
        self._path = os.path.abspath(path)
        self._reader_path = self._path
        self._clock = clock if clock is not None else time.time
        self._lock = threading.Lock()            # the helper's lock: one transaction owner at a time
        self._guard = threading.Lock()           # closed, failed and the open count; never held while waiting
        self._publish_guard = threading.Lock()   # the publication queue; never held while a subscriber runs
        self._pending: collections.deque = collections.deque()
        self._publishing = False
        self._subscribers: list = []
        self._probes: list = []
        self._declared: dict = {}                # lane -> its tables, declared in this process
        self._lane_tables: set = set()
        self._open_count = 0
        self._commits = self._rollbacks = 0
        self._closed = False
        self._failed: str | None = None
        self._conn = None
        self._lock_fd = None
        self._epoch = 0
        self._turns = threading.Condition(threading.Lock())   # admission; never held while waiting for _lock
        self._waiting = [0, 0, 0]                              # callers not admitted yet, by rank
        self._ready = (collections.deque(), collections.deque(), collections.deque())
        self._readers = threading.local()
        self._reader_conns: list = []                          # a weak reference to each reader, for close()
        self._sqlite_identity = None

    def _lane_tables_only(self, action, first, second, database, source) -> int:
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE):
            return sqlite3.SQLITE_OK
        # The database name is not checked: SQLite names none for some reads it adds itself (an ORDER BY on an
        # integer primary key), and no lane can make a temporary table or attach a file (both are refused).
        if action in (sqlite3.SQLITE_READ, sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE) \
                and first in self._lane_tables:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    # -- read-only readers

    def _new_reader(self) -> _Reader:
        with self._guard:
            self._refuse_closed_or_failed()
        try:
            slot = _Reader(self._reader_connect())
        except sqlite3.Error as exc:        # _reader_connect has let its connection go already
            if _fatal(exc):
                self._fail(exc)
            raise
        with self._guard:
            closed = self._closed
            if not closed:          # the reader of a thread that ended is gone: drop its reference
                self._reader_conns = [ref for ref in self._reader_conns if ref() is not None]
                self._reader_conns.append(weakref.ref(slot))
        if closed:
            slot.release()
            raise StoreError('store_closed')
        self._readers.slot = slot
        return slot

    def _refuse_closed_or_failed(self) -> None:      # the caller holds the guard
        if self._closed:
            raise StoreError('store_closed')
        if self._failed is not None:
            raise StoreError('store_failed')

    def _read_rule(self, action, first, second, database, source) -> int:
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE):
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ and (first == 'event_log' or first in self._lane_tables):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    def _declare(self, lane: str, version: int, ddl: str, digest: str, migrations=None) -> frozenset:
        conn = self._conn
        rows = self._query('SELECT version, ddl_sha256, tables FROM lane_tables WHERE lane = ?', (lane,))
        if rows:
            kept, sha, tables = rows[0]
            if (kept, sha) == (version, digest):
                return frozenset(json.loads(tables))
            # The steps from what the file keeps to this version, found before anything is written: the first is
            # held to the kept text by its SHA-256, and a newer file or a missing step has none.
            plan = migrations or {}
            step = plan.get(kept)
            if step is None or step[0] != sha:
                raise StoreError('declaration_changed')
            steps, reached = [step[2]], step[1]
            while reached < version:
                step = plan.get(reached)
                if step is None:
                    raise StoreError('declaration_changed')
                steps.append(step[2])
                reached = step[1]
            if reached != version:
                raise StoreError('declaration_changed')
            return self._migrate(lane, version, digest, kept, sha, frozenset(json.loads(tables)), steps)
        taken = {name for (name,) in self._query("SELECT name FROM sqlite_master")}
        rules = _DeclarationRules(taken, lane + '_')
        try:
            self._statement('BEGIN IMMEDIATE')  # inside: an interruption right after it is rolled back below
            for statement in _statements(ddl):
                if not _has_sql(statement):
                    continue                    # a comment or blank text after the last statement
                (before,), = conn.execute('SELECT count(*) FROM sqlite_master').fetchall()
                conn.set_authorizer(rules)
                try:
                    conn.execute(statement)
                finally:
                    conn.set_authorizer(None)
                (after,), = conn.execute('SELECT count(*) FROM sqlite_master').fetchall()
                if after == before:             # CREATE ... IF NOT EXISTS on a name that exists, or a bare SELECT
                    raise StoreError('declaration_statement_made_nothing')
            added = {name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()} - taken
            if not added:
                raise StoreError('declaration_made_no_table')
            # CREATE TABLE ... AS SELECT makes rows without an INSERT the authorizer could refuse: a declaration
            # declares, so every table it made must be empty.
            for table in sorted(added):
                quoted = '"' + table.replace('"', '""') + '"'
                if conn.execute(f'SELECT 1 FROM {quoted} LIMIT 1').fetchall():
                    raise StoreError('declaration_wrote_rows')
            conn.execute('INSERT INTO lane_tables (lane, version, ddl_sha256, tables) VALUES (?, ?, ?, ?)',
                         (lane, version, digest, json.dumps(sorted(added))))
        except BaseException as exc:
            if _fatal(exc):
                self._fail(exc)
            self._rollback(counted=False)       # a declaration is not a transaction of the counts
            if rules.misnamed and isinstance(exc, sqlite3.DatabaseError):
                raise StoreError(f'table_not_named_for_lane:{rules.misnamed[0]}') from exc
            raise
        self._commit_once()
        return frozenset(added)

    def _migrate(self, lane: str, version: int, digest: str, cur_ver: int, cur_sha: str, owned: frozenset,
                 steps: list) -> frozenset:
        """Run ``steps`` on a lane the file keeps at ``cur_ver``, in one transaction: every step and the lane's new
        row, or nothing. What was read before BEGIN is read again after it."""
        conn, prefix, rules = self._conn, lane + '_', None
        row_sql = 'SELECT version, ddl_sha256, tables FROM lane_tables WHERE lane = ?'
        tables_sql = "SELECT name FROM sqlite_master WHERE type = 'table'"
        try:
            self._statement('BEGIN IMMEDIATE')  # inside: an interruption right after it is rolled back below
            rows = conn.execute(row_sql, (lane,)).fetchall()
            if rows and rows[0][:2] == (version, digest):       # brought here between the two reads
                self._rollback(counted=False)
                return frozenset(json.loads(rows[0][2]))
            before = {name for (name,) in conn.execute(tables_sql).fetchall()}
            if not rows or (*rows[0][:2], frozenset(json.loads(rows[0][2]))) != (cur_ver, cur_sha, owned) \
                    or not owned <= before:
                raise StoreError('declaration_changed')
            others = before - owned
            for step in steps:
                taken = {name for (name,) in conn.execute('SELECT name FROM sqlite_master').fetchall()}
                rules = _MigrationRules(owned, taken, prefix)
                for statement in filter(_has_sql, _statements(step)):
                    (cookie,), = conn.execute('PRAGMA schema_version').fetchall()
                    try:
                        conn.set_authorizer(rules)
                        conn.execute(statement)
                    finally:
                        conn.set_authorizer(None)
                    if conn.execute('PRAGMA schema_version').fetchall() == [(cookie,)]:
                        raise StoreError('declaration_statement_made_nothing')
                for table in sorted(rules.created):             # CREATE TABLE ... AS SELECT, as in _declare
                    quoted = '"' + table.replace('"', '""') + '"'
                    if conn.execute(f'SELECT 1 FROM {quoted} LIMIT 1').fetchall():
                        raise StoreError('declaration_wrote_rows')
                now = {name for (name,) in conn.execute(tables_sql).fetchall()}
                if not others <= now:
                    raise StoreError('declaration_changed')
                owned = frozenset(now - others)
                for table in sorted(owned):
                    if not table.startswith(prefix) or table == prefix:
                        raise StoreError(f'table_not_named_for_lane:{table}')
            conn.execute('UPDATE lane_tables SET version = ?, ddl_sha256 = ?, tables = ? WHERE lane = ?',
                         (version, digest, json.dumps(sorted(owned)), lane))
        except BaseException as exc:
            if _fatal(exc):
                self._fail(exc)
            self._rollback(counted=False)       # a migration is not a transaction of the counts
            if rules is not None and rules.misnamed and isinstance(exc, sqlite3.DatabaseError):
                raise StoreError(f'table_not_named_for_lane:{rules.misnamed[0]}') from exc
            raise
        self._commit_once()
        return owned

    # -- closing

    def close(self) -> None:
        """Close the store. Refused (``transactions_active``) while a transaction is open; a transaction that
        waited for its turn while the store closed is refused (``store_closed``) when its turn comes. A second
        close does nothing."""
        with self._guard:
            if self._open_count:
                raise StoreError('transactions_active')
            if self._closed:
                return
            self._closed = True
        with self._lock:              # a thread between taking the lock and reading "closed" finishes first
            if self._conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    self._conn.close()
            with self._guard:         # a busy reader is closed by its own thread when its statement returns
                live = [(ref, slot) for ref, slot in ((ref, ref()) for ref in self._reader_conns) if slot is not None]
                idle = [slot for _, slot in live if not slot.busy]
                self._reader_conns = [ref for ref, slot in live if slot.busy]
            for slot in idle:
                slot.release()
                slot.cursor = slot.conn = None
            self._release_file_lock()

    def _release_file_lock(self) -> None:
        if self._lock_fd is not None:
            os.close(self._lock_fd)   # closing the descriptor releases the flock
            self._lock_fd = None
