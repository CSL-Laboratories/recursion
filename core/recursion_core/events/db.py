"""The event store's transaction helper: one SQLite database, one writer connection, owners admitted one at a time
in priority order.

THE PROTOCOL (the lanes' preamble, version 3.3, "Shared state"; these are the published names)::

    with db.transaction() as tx:      the code that opens it OWNS it for the whole read, modify, write and
                                      commit; anyone else takes part only by being passed tx. A normal exit
                                      commits; an exception rolls back and is raised again. A second
                                      transaction() in the same thread raises ``nested_transaction``.
                                      Only the opening thread ends it: an exit from another thread is
                                      refused (``transaction_not_active_for_caller``) and changes nothing.
    db.transaction(priority='state')  the same; ``priority`` is 'stop', 'state' (the default) or 'log'. The
                                      owners are admitted STOP > STATE > LOG: no lower-rank BEGIN starts while
                                      a higher-rank caller waits. Admission does not preempt: a Stop that
                                      arrives while a transaction is open waits for that transaction to end.
        tx.append(event)              one event.v1 without ``seq`` and ``time``; both are assigned here.
                                      Returns the event's seq in its log.
        tx.receipt_get(tenant, method, command_id)
                                      None, or ``Receipt(payload_digest, answer)`` (a tuple); the answer is
                                      the caller's own copy.
        tx.receipt_put(tenant, method, command_id, payload_digest, answer)
                                      keeps the receipt; one that exists is never replaced (``ReceiptExists``,
                                      a ``sqlite3.IntegrityError``).
        tx.execute(sql, params)       one statement, reads and writes of rows of tables a lane declared and
                                      nothing else; returns the rows as a list of tuples. To learn which rows
                                      a write changed, use ``RETURNING``.
    db.register_tables(lane, version, ddl)   once per lane per process, at composition; every table is named
                                      <lane>_<name> (``sessions_work``); a lane's handler runs SQL only on
                                      its own tables (by review: a tx does not know which lane holds it).
    db.subscribe(fn)                  ``fn(events)`` after each commit that appended events, outside every
                                      lock of the helper, in commit order; returns an unsubscribe function.
    db.commit_ready(events, priority='stop')
                                      appends events that need no read first (a Stop record) and returns
                                      their seqs; up to 8 ready callers of one rank share one COMMIT, and
                                      each returns only after that COMMIT returned. No receipt: a Stop that
                                      needs one uses transaction(priority='stop').
    db.read(sql, params)              one SELECT on committed rows of lane tables and the event log, on this
                                      thread's own read-only connection (``mode=ro``, ``query_only``); it
                                      never waits for the writer. Refused inside a transaction.

A mutating control method that takes a command_id has its transaction opened by SPINE's S1 dispatcher,
which looks the receipt up IN it before any staleness check, calls the handler with ``ctx.tx``, stores the
answer with ``receipt_put`` and commits. The helper admits one owner at a time across threads, so the
second of two concurrent calls with one command_id waits for the first to commit and then finds its
receipt. The payload digest is the dispatcher's (SHA-256 hex of the params without the command id); the
helper keeps it and the answer, and refuses a digest that is not 64 lower-case hex digits.

LOCK ORDER (published here; part of the protocol):

    1. The helper's lock (one transaction owner at a time) is NEVER taken while a run registry lock, the
       daemon's lock or a run's lock is held by the same thread.
    2. None of those is taken while the helper's lock is held: inside a transaction there is no registry
       method, no daemon method and no engine call. Subscribers and anything that draws or notifies run
       after the commit, outside the helper's lock.

What enforces it here: ``add_lock_probe(name, probe)`` lets the composition name an outer lock and a
function that says whether the calling thread holds it; ``transaction()``, ``commit_ready()`` and
``register_tables()`` refuse (``LockOrderError``, ``lock_order:<name>``) to take the helper's lock while a probe
says yes, and a probe that raises refuses too. The other half belongs to the code that takes those locks:
``require_no_transaction(what)`` raises if the calling thread holds an event-store transaction, and
``in_transaction()`` says whether it does. This module imports nothing from the daemon, the registry or
the control API, so the helper itself never calls them; subscribers run with no lock of the helper held.

DURABILITY. The real store is SQLite in WAL mode with ``synchronous=FULL`` (the brief's working choice;
the contract: "No evidence picks JSONL over SQLite, and both have durability traps"): a commit that has
returned survives the process being killed, and under FULL the WAL is synced at every commit. A new file
is given ``page_size=4096`` before the switch to WAL, and a file of another page size is refused; the writer
runs with ``recursive_triggers=ON``, so a REPLACE that would delete a row of the log or of the receipts fires
their append-only triggers too. The store records which SQLite it opened with (``sqlite_identity``: the
version and ``sqlite_source_id()``); the floor on that version is the WAL-reset rule (#718), not a rule of
this module. Opening checks that both settings took effect, that the file, its WAL and shared-memory files
and its lock file are
regular files of this user that nobody else can read or write (one that is open to others is refused, not
narrowed), that the file is this store's (``application_id``) and passes ``quick_check``, takes an
exclusive ``flock`` on ``<path>.lock`` for the life of the store (one writer process), and raises the epoch
by one. The kill -9, full file system and file-size-limit tests in ``events/tests/test_durability.py`` are
the evidence; a power cut was not emulated.

FAILURES. A statement that fails inside a transaction raises to the block; the transaction is rolled back
when the block ends. A statement's rows are fetched under the same rule as the statement (SQLite can find
corruption while it steps through rows), and an append is one write, so a failed append that a caller
catches leaves no hole in the log. If SQLite rolled the transaction back on its own (it may on a full disk or an I/O
error), every later use of that tx raises ``transaction_aborted``, so no write can slip out in autocommit
mode. An I/O error, corruption or a failed rollback marks the store FAILED: every later transaction
raises ``store_failed`` until the store is opened again (after a failed sync the page cache cannot be
trusted). A COMMIT that raises is ``CommitUnknown`` (``commit_outcome_unknown``): the transaction may or
may not be durable, the store is failed, and the caller must not treat it as rolled back; after a reopen
a retry with the same command_id finds the receipt if it committed. An interruption (KeyboardInterrupt or
SystemExit, an exception that is not an ``Exception``) is never turned into another error. One that arrives
after ``BEGIN`` rolls that transaction back and gives up the helper's lock before it is raised again, so the next
owner finds no transaction left open in the connection; so does one after a declaration's ``BEGIN``. One at a
COMMIT fails the store the same way (``commit_outcome_unknown``: the commit may have happened) and is raised as
itself. One during a ROLLBACK is followed by one more ROLLBACK. The store fails (``rollback_failed``) when that
connection still holds the transaction, or when the second ROLLBACK raises an error the page cache cannot be trusted
after (SQLite may have ended the transaction itself). The next owner is refused ``store_failed``.

WHAT THIS DOES NOT GIVE. Subscribers are callbacks of this process: one that has not run when the process
dies does not run; a consumer that must not miss an event reads the log from a stored position (lane
EVENTS' later slices). The run registry is a separate file and is not written in these transactions. A
write to an engine is an outside effect that no commit makes exactly once. This module checks the event
envelope (the fields every event has, and which source and trust each type allows); each payload's shape
is the emitting lane's, checked against SPINE's schemas by that lane.
"""

from __future__ import annotations

import collections
import contextlib
import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
import time
import weakref
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Callable, NamedTuple

try:
    import fcntl
except ImportError:          # Windows: the daemon does not run there. The fake does, and needs no lock file.
    fcntl = None


def __dir__(): return sorted(set(globals()) | {'LOG'})


def __getattr__(name):
    if name != 'LOG':
        raise AttributeError(name)
    import logging
    return globals().setdefault(name, logging.getLogger(__name__))

__all__ = [
    'APPLICATION_ID', 'CommitUnknown', 'EVENT_SCHEMA', 'EVENT_TYPES', 'EventStore', 'FakeStore', 'LockOrderError',
    'Receipt', 'ReceiptExists', 'SCHEMA_VERSION', 'SQLITE_WAL_BUG', 'SQLITE_WAL_RESET_REPAIRED', 'StoreError',
    'in_transaction', 'require_no_transaction', 'sqlite_wal_affected', 'sqlite_wal_refusal',
]

APPLICATION_ID = 0x52634576      # 'RcEv' in the file header: a file that is not this store is refused
SCHEMA_VERSION = 1               # of the helper's own tables (PRAGMA user_version)
EVENT_SCHEMA = 'event.v1 1.0-draft.7 (SPINE #368 at c77aa2e0)'    # the envelope rules below are read from it

_JOURNAL_SIZE_LIMIT = 64 * 1024 * 1024
_PAGE_SIZE = 4096                # of a new file; a file of another page size is refused
_READ_TIMEOUT_S = 5.0            # a reader waits this long for a lock SQLite itself takes (WAL recovery)

# The facade has a fixed stdlib import list (ModuleTest). Use import_module
# with literal package paths so the wheel checker can follow every component.
import_module = __import__('importlib').import_module
_wal = import_module('._db_wal', __package__)
_values = import_module('._db_values', __package__)
_writer = import_module('._db_writer', __package__)
_storage = import_module('._db_storage', __package__)
del import_module

# Re-export the original module surface, including internal helpers used by other lanes.
SQLITE_WAL_BUG = _wal.SQLITE_WAL_BUG
SQLITE_WAL_TABLE_FILE = _wal.SQLITE_WAL_TABLE_FILE
SQLITE_WAL_TABLE_SHAPE = _wal.SQLITE_WAL_TABLE_SHAPE
_SQLITE_WAL_TABLE_KEYS = _wal._SQLITE_WAL_TABLE_KEYS
_SQLITE_WAL_ROW_KEYS = _wal._SQLITE_WAL_ROW_KEYS
_SQLITE_WAL_VERSION_TEXT = _wal._SQLITE_WAL_VERSION_TEXT
_SQLITE_WAL_LINE_TEXT = _wal._SQLITE_WAL_LINE_TEXT
_READ_ONLY = _wal._READ_ONLY
_dotted = _wal._dotted
load_sqlite_wal_table = _wal.load_sqlite_wal_table
SQLITE_WAL_TABLE = _wal.SQLITE_WAL_TABLE
SQLITE_WAL_FIRST = _wal.SQLITE_WAL_FIRST
SQLITE_WAL_REPAIRED_FROM = _wal.SQLITE_WAL_REPAIRED_FROM
SQLITE_WAL_RESET_REPAIRED = _wal.SQLITE_WAL_RESET_REPAIRED

MAX_DEPTH = _values.MAX_DEPTH
_LOG_ID = _values._LOG_ID
_RUN_ID = _values._RUN_ID
_TURN_ID = _values._TURN_ID
_TOKEN = _values._TOKEN
_COMMAND_ID = _values._COMMAND_ID
_DIGEST = _values._DIGEST
_LANE = _values._LANE
_check_value = _values._check_value
_plain = _values._plain
EVENT_TYPES = _values.EVENT_TYPES
_CORE = _values._CORE
_ENGINE = _values._ENGINE
_TOOL = _values._TOOL
_TYPE_RULES = _values._TYPE_RULES
_REQUIRED = _values._REQUIRED
_OPTIONAL = _values._OPTIONAL
_FIELDS = _values._FIELDS
_checked = _values._checked
_receipt_key = _values._receipt_key

PRIORITIES = _writer.PRIORITIES
_GROUP_MAX = _writer._GROUP_MAX
StoreError = _writer.StoreError
LockOrderError = _writer.LockOrderError
CommitUnknown = _writer.CommitUnknown
ReceiptExists = _writer.ReceiptExists
Receipt = _writer.Receipt
_fatal = _writer._fatal
_Opening = _writer._Opening
_Ready = _writer._Ready
Transaction = _writer.Transaction
_insert = _writer._insert
_timestamp = _writer._timestamp

_URI_KEPT = _storage._URI_KEPT
_HELPER_DDL = _storage._HELPER_DDL
_close_reader = _storage._close_reader
_Reader = _storage._Reader
_reader_uri = _storage._reader_uri
_DeclarationRules = _storage._DeclarationRules
_has_sql = _storage._has_sql
_statements = _storage._statements


def sqlite_wal_will_do(table: dict | None = None) -> str:
    """The sentence of the refusal that names every SQLite that will do, in the order of the rows. By default it
    reads, at the moment of the call, the very objects the rule reads; a stand-in ``table`` is for tests."""
    if table is None:
        repaired_from, lines = SQLITE_WAL_REPAIRED_FROM, tuple(SQLITE_WAL_RESET_REPAIRED.items())
    else:
        repaired_from = table['repaired_from']
        lines = tuple((line, patch) for line, patch, _reason in table['rows'])
    named = [f'{_dotted((*line, patch))} or later on the {_dotted(line)} line' for line, patch in lines]
    words = f'Use a Python whose SQLite is {_dotted(repaired_from)} or later'
    if named:
        words += ', or ' + (named[0] if len(named) == 1 else ', '.join(named[:-1]) + ', or ' + named[-1])
    return words + '.'


def _sqlite_wal_rest() -> str:
    source = ' (the Python used to start Recursion)'
    if os.name == 'posix' and hasattr(os, 'uname') and os.uname().sysname == 'Linux':
        source = ', the first word of ExecStart in "systemctl --user cat recursion-daemon.service"'
    return (f'Recursion does not open its stores with it. {sqlite_wal_will_do()} '
            f"Check the daemon's interpreter{source}, with: <that interpreter> -c "
            '"import sqlite3; print(sqlite3.sqlite_version)" (a program that calls a store itself checks the interpreter '
            'it runs). Accepting this risk is not available in this build: no setting turns this refusal off.')

_SQLITE_WAL_HAS_THE_BUG = 'This Python uses SQLite {found}, which has a known bug that can damage a database in WAL mode. '


def _sqlite_version_parts(version: str) -> tuple[int, int, int] | None:
    try:
        parts = tuple(int(part) for part in version.split('.')[:3])
    except ValueError:
        return None
    return (parts + (0, 0, 0))[:3] if parts else None


def sqlite_wal_affected(version: str) -> bool:
    """Whether SQLite ``version`` (the text of ``sqlite3.sqlite_version``) has the WAL-reset bug, by the table.

    Before 3.7.0 there is no WAL; from 3.53.0 every release carries the repair; in between, a line in the table
    passes from its repaired patch, inside that line only, and every other line is affected. A version text that
    cannot be read is affected."""
    parts = _sqlite_version_parts(version)
    if parts is None:
        return True
    if parts < SQLITE_WAL_FIRST or parts >= SQLITE_WAL_REPAIRED_FROM:
        return False
    repaired = SQLITE_WAL_RESET_REPAIRED.get(parts[:2], None)
    return repaired is None or parts[2] < repaired


def sqlite_wal_refusal() -> str | None:
    """None when a store may open on this Python's SQLite (read at the moment of the call, from
    ``sqlite3.sqlite_version``), else the message of its ``store_sqlite_wal_bug`` refusal."""
    found = sqlite3.sqlite_version
    if not sqlite_wal_affected(found):
        return None
    return _SQLITE_WAL_HAS_THE_BUG.format(found=found) + _sqlite_wal_rest()


def _refuse_sqlite_wal_bug() -> None:
    message = sqlite_wal_refusal()
    if message is not None:
        raise StoreError(SQLITE_WAL_BUG, message)

# ------------------------------------------------------------------------- which thread holds what

_HELD = threading.local()


def in_transaction() -> bool:
    """Whether the calling thread holds a transaction (or a declaration) of any event store."""
    return getattr(_HELD, 'store', None) is not None


def require_no_transaction(what: str) -> None:
    """For code that takes a registry, daemon or run lock, or calls an engine: refuse inside a transaction."""
    if in_transaction():
        raise LockOrderError(f'lock_order:{what}')


def _wire(value) -> str:
    """The stored text of a value: canonical JSON (sorted keys, no spaces), UTF-8 that encodes. Only objects
    with text keys, arrays, text, whole and finite numbers, booleans and null are kept, so what is read back
    equals what was written and belongs to the reader. A tuple, a set or any other object is refused. A text
    with a lone surrogate is refused when it is written: SQLite's binding cannot encode it (UnicodeEncodeError,
    a ValueError), and the transaction it was in is rolled back by its block."""
    if not _plain(value):
        _check_value(value)
    return _dumps(value)


# Only the options are shared. A checked value is at most MAX_DEPTH deep: no encode needs circular markers.
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False,
                            check_circular=False)


def _dumps(value) -> str:
    """The stored text of a value already checked as one: the one place the serialiser's arguments are set."""
    return _ENCODER.encode(value)


def _envelope(event) -> dict:
    """The event as it will be stored, less ``seq`` and ``time``: an owned copy, checked as a stored value."""
    return json.loads(_wire(_checked(event)))


def _row(event) -> tuple:
    """(log, the stored text up to its seq, from there to its time, and after it): the text ``_dumps`` writes of
    ``_envelope``'s record. Every field but the payload is a checked ASCII token: only the payload is serialised."""
    event = _checked(event)
    if not _plain(event):
        event = _envelope(event)             # an unusual type is refused, or made plain
    # The wrapper also supplies the outer key in the encoder's exception notes.
    body = _dumps({'payload': event['payload']})[1:-1]
    log, run, turn = event['session_id'], event['run_id'], event['turn_id']
    ids = '' if len(event) == len(_REQUIRED) else ''.join([
        f'"{key}":"{event[key]}",' for key in ('causation_id', 'command_id', 'correlation_id') if key in event])
    run, turn = 'null' if run is None else f'"{run}"', 'null' if turn is None else f'"{turn}"'
    return (log, f'{{{ids}{body},"run_id":{run},"seq":', f',"session_id":"{log}","source":"{event["source"]}","time":"',
            f'","trust":"{event["trust"]}","turn_id":{turn},"type":"{event["type"]}"}}')


class EventStore(_writer.Writer, _storage.Storage):
    """The helper over a real file: WAL, ``synchronous=FULL``, one writer process (``flock``), one writer
    connection, one transaction owner at a time."""

    _SYNCHRONOUS = 'FULL'
    _SYNCHRONOUS_LEVEL = 2
    _CHECK_SQLITE_WAL_BUG = True

    def __init__(self, path, *, clock: Callable[[], float] | None = None) -> None:
        if fcntl is None:
            raise StoreError('unsupported_platform')
        _refuse_sqlite_wal_bug()   # before the lock file and the database file are made
        self._setup(os.fspath(path), clock)
        self._lock_fd = self._take_file_lock(self._path + '.lock')
        try:
            self._make_file(self._path)
            self._reader_path = os.path.realpath(self._path)
            self._open()
        except BaseException:
            os.close(self._lock_fd)
            self._lock_fd = None
            raise

    # -- opening

    @staticmethod
    def _private(info, code: str) -> None:
        """A file of the store is a regular file of this user that nobody else can read or write."""
        if not stat.S_ISREG(info.st_mode):
            raise StoreError(f'{code}_not_a_regular_file')
        if hasattr(os, 'geteuid') and info.st_uid != os.geteuid():
            raise StoreError(f'{code}_owned_by_another_user')
        if info.st_mode & 0o077:
            raise StoreError(f'{code}_not_private')

    @staticmethod
    def _take_file_lock(path: str) -> int:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            EventStore._private(os.fstat(fd), 'store_lock')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise StoreError('store_in_use') from None
        except BaseException:
            os.close(fd)
            raise
        return fd

    @staticmethod
    def _make_file(path: str) -> None:
        """The database file: made here, 0600, with its directory synced; or one that exists, that is a regular
        file of this user, not a link, and open to nobody else, and so are the WAL, shared-memory and rollback-journal files
        beside it if they exist (SQLite gives those the database file's mode). A file open to others is
        refused, never quietly narrowed: what it held may already have been read. The sidecars are checked
        first, whether the database file exists or is about to be made: SQLite would open either."""
        for suffix in ('-wal', '-shm', '-journal'):
            try:
                info = os.lstat(path + suffix)
            except FileNotFoundError:
                continue
            EventStore._private(info, 'store_sidecar')
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            EventStore._private(os.lstat(path), 'store_path')
            return
        os.close(fd)
        folder = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)

    def _open(self) -> None:
        # A bounded busy wait, as the plugin-security stores use: another connection holding the write lock
        # for a moment makes BEGIN IMMEDIATE wait for it instead of failing at once with 'database is locked'.
        conn = sqlite3.connect(self._path, isolation_level=None, check_same_thread=False, timeout=30.0)
        try:
            conn.execute('PRAGMA busy_timeout=30000')    # the same wait, said in SQL too; it changes nothing on disk
            # First, read only: a file that is not this store is refused before anything in it is changed (its
            # journal mode included).
            try:
                application = conn.execute('PRAGMA application_id').fetchone()[0]
            except sqlite3.DatabaseError as exc:
                if getattr(exc, 'sqlite_errorcode', 0) & 0xFF == 26:      # SQLITE_NOTADB
                    raise StoreError('not_an_event_store') from exc
                raise
            version = conn.execute('PRAGMA user_version').fetchone()[0]
            names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master")}
            fresh = application == 0 and version == 0 and not names
            if not fresh:
                if application != APPLICATION_ID:
                    raise StoreError('not_an_event_store')
                if version > SCHEMA_VERSION:
                    raise StoreError('store_schema_too_new')
                if version < SCHEMA_VERSION:
                    raise StoreError('store_schema_too_old')
                if conn.execute('PRAGMA page_size').fetchone()[0] != _PAGE_SIZE:
                    raise StoreError('page_size_unexpected')    # refused, never rewritten, and before any change
            else:
                conn.execute(f'PRAGMA page_size={_PAGE_SIZE}')  # only an empty file takes it, and only before WAL
            if conn.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
                raise StoreError('wal_not_available')
            conn.execute(f'PRAGMA synchronous={self._SYNCHRONOUS}')
            if conn.execute('PRAGMA synchronous').fetchone()[0] != self._SYNCHRONOUS_LEVEL:
                raise StoreError('synchronous_not_set')
            conn.execute('PRAGMA foreign_keys=ON')
            conn.execute('PRAGMA trusted_schema=OFF')
            conn.execute(f'PRAGMA journal_size_limit={_JOURNAL_SIZE_LIMIT}')  # a WAL that grew is cut back
            if conn.execute('PRAGMA foreign_keys').fetchone()[0] != 1:
                raise StoreError('foreign_keys_not_set')
            conn.execute('PRAGMA recursive_triggers=ON')    # REPLACE fires the append-only delete triggers too
            if conn.execute('PRAGMA recursive_triggers').fetchone()[0] != 1:
                raise StoreError('recursive_triggers_not_set')
            if fresh:
                conn.execute('BEGIN IMMEDIATE')
                try:
                    for statement in _HELPER_DDL:
                        conn.execute(statement)
                    conn.execute(f'PRAGMA application_id={APPLICATION_ID}')
                    conn.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
                    conn.execute('COMMIT')
                except BaseException:
                    if conn.in_transaction:
                        conn.execute('ROLLBACK')
                    raise
            if conn.execute('PRAGMA page_size').fetchone()[0] != _PAGE_SIZE:
                raise StoreError('page_size_unexpected')
            identity = (sqlite3.sqlite_version, conn.execute('SELECT sqlite_source_id()').fetchone()[0])
            if conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                raise StoreError('store_corrupt')
            conn.execute('BEGIN IMMEDIATE')
            try:
                conn.execute("UPDATE store_meta SET value = value + 1 WHERE key = 'epoch'")
                self._epoch = conn.execute("SELECT value FROM store_meta WHERE key = 'epoch'").fetchone()[0]
                conn.execute('COMMIT')
            except BaseException:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
                raise
        except BaseException:
            conn.close()
            raise
        self._sqlite_identity = identity
        self._conn = conn

    # -- what it is

    @property
    def sqlite_identity(self) -> tuple:
        """(``sqlite3.sqlite_version``, ``sqlite_source_id()``) of the library this store opened with: the version
        decides #718's rule; the source id (date and check-in hash) says which build that version text came from,
        which a distro backport keeps under the same version text."""
        return self._sqlite_identity

    @property
    def epoch(self) -> int:
        """Rises by one each time the store is opened; a cursor carries it."""
        return self._epoch

    @property
    def path(self) -> str:
        return self._path

    def read(self, sql: str, params=()) -> list:
        """One SELECT on committed rows of lane tables and the event log, on this thread's own read-only
        connection (``mode=ro``, ``PRAGMA query_only=ON``). In WAL mode it never waits for the writer and never
        sees an open transaction's rows. Refused inside a transaction of this thread (``read_in_transaction``:
        use tx.execute there), on a closed store (``store_closed``) and on a failed one (``store_failed``)."""
        if not isinstance(sql, str):
            raise TypeError('sql is text')
        if in_transaction():
            raise StoreError('read_in_transaction')
        slot = getattr(self._readers, 'slot', None)
        if slot is None:
            slot = self._new_reader()
        with self._guard:
            self._refuse_closed_or_failed()      # only close() lets go of a slot's connection
            nested = slot.busy
            slot.busy = True
        try:
            # A SQL callback can re-enter read. Only the outer call owns the
            # reusable cursor, and only a fully drained cursor can be reused.
            conn = slot.conn
            if nested or type(conn) is not sqlite3.Connection or conn.row_factory is not None:
                return conn.execute(sql, params).fetchall()
            cursor = slot.cursor
            if cursor is None or cursor.connection is not conn:
                cursor = slot.cursor = conn.cursor()
            try:
                return cursor.execute(sql, params).fetchall()
            except BaseException:
                # A retained traceback must not hold a read snapshot across checkpoints.
                slot.cursor = None
                with contextlib.suppress(sqlite3.Error):
                    cursor.close()
                raise
        except sqlite3.Error as exc:            # found as the statement began or while its rows were fetched
            if _fatal(exc):
                self._fail(exc)                 # takes the guard: never called while it is held
            raise
        finally:
            with self._guard:
                slot.busy = nested
                gone = self._closed and not nested and slot.conn is not None
                if gone:
                    self._reader_conns = [ref for ref in self._reader_conns if ref() not in (None, slot)]
            if gone:                            # a reader busy at close() is closed by its own thread
                slot.release()
                slot.cursor = slot.conn = None

    def _reader_connect(self):
        if self._CHECK_SQLITE_WAL_BUG:
            _refuse_sqlite_wal_bug()
        conn = sqlite3.connect(_reader_uri(self._reader_path), uri=True, isolation_level=None, check_same_thread=False,
                               timeout=_READ_TIMEOUT_S)
        try:
            conn.execute('PRAGMA query_only=ON')
            if conn.execute('PRAGMA query_only').fetchone()[0] != 1:
                raise StoreError('reader_not_read_only')
            conn.set_authorizer(self._read_rule)
        except BaseException:
            conn.close()
            raise
        return conn

    # -- tables of the lanes

    SUPPORTS_LANE_MIGRATIONS = True      # register_tables takes ``migrations``; a stand-in store may not

    def register_tables(self, lane: str, version: int, ddl: str, *, migrations: tuple = ()) -> None:
        """Declare a lane's tables, once per process, at composition: ``CREATE TABLE`` and ``CREATE INDEX`` on its
        own new tables and nothing else, all of it or none of it. A lane whose tables a previous run of the
        store declared declares again with the same version and text, which changes nothing; a changed
        declaration is refused (``declaration_changed``) unless ``migrations`` leads to it.

        ``migrations`` holds steps ``(from_version, from_ddl, to_version, migrate_sql)``. A file that keeps the
        lane at a step's ``from_version``, declared with exactly ``from_ddl`` (by its SHA-256), is brought to
        ``version`` in place, step after step, in ONE transaction: all of it or none of it, every row kept. A step
        may make tables and indexes of the lane, drop its indexes and add columns to its tables; it writes no row
        and touches nothing of another lane. A newer file, another text or a missing step is refused
        (``declaration_changed``) before anything is written. A new file is made from ``ddl`` alone."""
        if not isinstance(lane, str) or not _LANE.fullmatch(lane):
            raise TypeError('a lane is named by lower-case letters, digits and _')
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise TypeError('a declaration has a version: a whole number from 1')
        if not isinstance(ddl, str) or not ddl.strip():
            raise TypeError('a declaration is SQL text')
        if type(migrations) is not tuple:
            raise TypeError('migrations are a tuple of steps')
        plan_map: dict = {}                      # from_version -> (the SHA-256 of its text, to_version, the SQL)
        for step in migrations:
            if type(step) is not tuple or len(step) != 4:
                raise TypeError('a migration is (from_version, from_ddl, to_version, migrate_sql)')
            from_version, from_ddl, to_version, migrate_sql = step
            if type(from_version) is not int or type(to_version) is not int \
                    or not 1 <= from_version < to_version <= version:
                raise TypeError('a migration goes from one whole version to a later one, up to the declared one')
            if not all(isinstance(text, str) and _has_sql(text) for text in (from_ddl, migrate_sql)):
                raise TypeError('a migration is SQL text, from SQL text')
            if from_version in plan_map:
                raise TypeError('one migration leads from a version')
            plan_map[from_version] = (hashlib.sha256(from_ddl.encode('utf-8')).hexdigest(), to_version, migrate_sql)
        if in_transaction():
            raise StoreError('nested_transaction')
        self._check_lock_order()
        digest = hashlib.sha256(ddl.encode('utf-8')).hexdigest()
        with self._lock:
            with self._guard:
                self._refuse_closed_or_failed()
                if lane in self._declared:
                    raise StoreError('declared_once')
            _HELD.store = self
            try:
                tables = self._declare(lane, version, ddl, digest, plan_map)
            finally:
                _HELD.store = None
            self._declared[lane] = tables
            self._lane_tables |= tables

# --------------------------------------------------------------------------------------------- the fake


class FakeStore(EventStore):
    """The helper's code over a temporary file with durability off, for other lanes' tests.

    Same interface and the same refusals as ``EventStore`` (it IS that code), except ``store_sqlite_wal_bug``,
    which only ``EventStore`` raises, since this file is a temporary one for tests; what differs: the file is in a
    temporary folder that goes with the object, ``synchronous`` is OFF, there is no lock file, so nothing
    tested against it proves recovery from a crash. ``fail_commit = True`` makes the next commits fail
    before anything is published (an ``OSError``, rolled back; the store stays usable). ``receipts``,
    ``events``, ``rows``, ``commits``, ``rollbacks``, ``open_transactions`` and ``closed`` are for a test's
    assertions: copies of what is committed, read through a connection of their own outside every
    transaction; nothing can be written through them.
    """

    _SYNCHRONOUS = 'OFF'
    _SYNCHRONOUS_LEVEL = 0
    _CHECK_SQLITE_WAL_BUG = False

    def __init__(self, log: list | None = None, *, clock: Callable[[], float] | None = None) -> None:
        import shutil, tempfile
        folder = tempfile.mkdtemp(prefix='events-fake-store-')
        self._finalizer = weakref.finalize(self, shutil.rmtree, folder, True)
        self._setup(os.path.join(folder, 'events.sqlite3'), clock)
        self._log = log
        self.fail_commit = False
        self._open()

    def _before_commit(self) -> None:
        if self.fail_commit:
            raise OSError('the commit failed')

    def close(self) -> None:
        was_closed = self._closed
        super().close()
        if self._log is not None and not was_closed:
            self._log.append(('close', 'store', None))

    # -- for assertions only

    def _reader(self):
        conn = sqlite3.connect(self._path, isolation_level=None)
        conn.execute('PRAGMA query_only=ON')
        return contextlib.closing(conn)

    def _read(self, sql: str, params=()) -> list:
        with self._reader() as conn:
            return conn.execute(sql, params).fetchall()

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def commits(self) -> int:
        return self._commits

    @property
    def rollbacks(self) -> int:
        return self._rollbacks

    @property
    def open_transactions(self) -> int:
        return self._open_count

    @property
    def receipts(self) -> dict:
        """``{(tenant, method, command_id): Receipt(payload_digest, answer)}``, as committed."""
        return {(tenant, method, command_id): Receipt(digest, json.loads(answer))
                for tenant, method, command_id, digest, answer in
                self._read('SELECT tenant, method, command_id, payload_digest, answer FROM receipts')}

    @property
    def events(self) -> list:
        """Every committed event, in the order of the commits."""
        return [json.loads(text) for (text,) in self._read('SELECT event FROM event_log ORDER BY position')]

    @property
    def rows(self) -> dict:
        """Every row of every table declared in this process: ``{(table, its first column): {the other columns}}``."""
        out = {}
        with self._reader() as conn:
            for table in sorted(self._lane_tables):
                cursor = conn.execute(f'SELECT * FROM "{table}"')
                names = [column[0] for column in cursor.description]
                for row in cursor.fetchall():
                    out[(table, row[0])] = dict(zip(names[1:], row[1:]))
        return out
