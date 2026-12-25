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
MAX_DEPTH = 64                   # of a stored value
_JOURNAL_SIZE_LIMIT = 64 * 1024 * 1024
PRIORITIES = ('stop', 'state', 'log')    # admission order to the one writer: a Stop never queues behind a log write
_GROUP_MAX = 8                   # ready-only writes committed together at most
_PAGE_SIZE = 4096                # of a new file; a file of another page size is refused
_READ_TIMEOUT_S = 5.0            # a reader waits this long for a lock SQLite itself takes (WAL recovery)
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

# ------------------------------------------------------------------------------------------- refusals

class StoreError(RuntimeError):
    """A refusal of the helper. ``str(exc)`` is its code; ``detail`` says more where there is more to say."""

    def __init__(self, code: str, detail: str = '') -> None:
        super().__init__(code)
        self.code, self.detail = code, detail

# The WAL-reset bug: the ONE rule and the ONE table for every store that keeps a person's data in WAL mode.
#
# SQLite's page (wal.html, section 11): the bug "is likely present in all version of SQLite from 3.7.0 (2010-07-21)
# through 3.51.2 (2026-01-09). It is fixed in version 3.51.3 (2026-03-13) and later. Backports of the fix are
# available for some earlier releases: 3.44.6 and 3.50.7." Each store calls the rule before it makes or opens a
# file: EventStore here, and the ledger, breaker and revocation stores (plugin_security.errors.refuse_sqlite_wal_bug,
# also called by plugin_security.stores before any open or create). A store added later calls it too: the test
# daemon/tests/test_sqlite_wal_bug.py pins every sqlite3.connect of these modules to its guarded entry. FakeStore
# does not: its file is a temporary one for tests, with durability off. No setting accepts this risk in this
# build. The table is SQLite's data, not code: sqlite_wal_repaired.json beside this file, of the shape
# SQLITE_WAL_TABLE_SHAPE, whose every row carries the SQLite page that says it. It is read per line: a repaired
# patch passes only inside its own (major, minor) line. The rule and the refusal's list of what will do read ONE
# read-only mapping, SQLITE_WAL_RESET_REPAIRED, so neither can be changed alone.

SQLITE_WAL_BUG = 'store_sqlite_wal_bug'     # the typed refusal of every store
SQLITE_WAL_TABLE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sqlite_wal_repaired.json')
SQLITE_WAL_TABLE_SHAPE = 1                   # the shape of that file this code reads; a new shape is a new number
_SQLITE_WAL_TABLE_KEYS = frozenset({'shape', 'about', 'first', 'first_reason', 'repaired_from',
                                    'repaired_from_reason', 'lines'})
_SQLITE_WAL_ROW_KEYS = frozenset({'line', 'first_repaired_patch', 'reason'})
_SQLITE_WAL_VERSION_TEXT = re.compile(r'([0-9]+)\.([0-9]+)\.([0-9]+)')
_SQLITE_WAL_LINE_TEXT = re.compile(r'([0-9]+)\.([0-9]+)')
_READ_ONLY = type(type.__dict__)  # types.MappingProxyType, with no new import: events/tests/test_db.py pins them

def _dotted(version: tuple[int, ...]) -> str:
    return '.'.join(str(part) for part in version)

def load_sqlite_wal_table(path=SQLITE_WAL_TABLE_FILE) -> dict:
    """The table of SQLite releases that carry the WAL-reset repair, read from ``path`` and checked whole.

    Returns ``first`` and ``repaired_from`` as (major, minor, patch) and ``rows`` as a tuple of
    ((major, minor), first repaired patch, reason) in the file's order, the order in which the refusal names them.
    A file of another shape, a key the shape does not have, a row or an end without its reason, a line given twice,
    a row that starts below ``first`` or at or past ``repaired_from`` (the rule never reads it), or a number that is
    not a whole number raises ValueError with words that name the file, the place and what to write."""
    def refuse(where: str, problem: str) -> ValueError:
        return ValueError(
            f'The SQLite WAL table {path} cannot be read: {where} {problem}. Recursion cannot open its stores until '
            'it can. Put back the file shipped with Recursion; a row is written as {"line": "3.52", '
            '"first_repaired_patch": 0, "reason": "<the SQLite page that says this line is repaired, and what it '
            'says>"}.')

    def reason(where: str, value: object) -> str:
        if type(value) is not str or not value.strip():
            raise refuse(where, 'has no reason: write which SQLite page says it, and what the page says')
        return value

    def version(where: str, value: object) -> tuple[int, int, int]:
        match = _SQLITE_WAL_VERSION_TEXT.fullmatch(value) if type(value) is str else None
        if match is None:
            raise refuse(where, f'is {value!r}, not a version such as "3.53.0"')
        return (int(match[1]), int(match[2]), int(match[3]))

    try:
        with open(path, encoding='utf-8') as handle:
            raw = json.loads(handle.read())
    except (OSError, ValueError) as exc:
        raise refuse('the file', f'is not a JSON file that can be read ({exc})') from exc
    if type(raw) is not dict:
        raise refuse('the file', 'is not a JSON object')
    unknown = sorted(set(raw) - _SQLITE_WAL_TABLE_KEYS)
    if unknown:
        raise refuse('the file', f'holds keys its shape does not have: {unknown}')
    shape = raw.get('shape')
    if type(shape) is not int or shape != SQLITE_WAL_TABLE_SHAPE:
        raise refuse('"shape"', f'is {shape!r}, and this Recursion reads shape {SQLITE_WAL_TABLE_SHAPE}')
    first = version('"first"', raw.get('first'))
    reason('"first"', raw.get('first_reason'))
    repaired_from = version('"repaired_from"', raw.get('repaired_from'))
    reason('"repaired_from"', raw.get('repaired_from_reason'))
    if type(raw.get('lines')) is not list:
        raise refuse('"lines"', 'is not a list of rows')
    rows, seen = [], set()
    for number, row in enumerate(raw['lines'], 1):
        where = f'row {number} of "lines"'
        if type(row) is not dict:
            raise refuse(where, 'is not a JSON object')
        unknown = sorted(set(row) - _SQLITE_WAL_ROW_KEYS)
        if unknown:
            raise refuse(where, f'holds keys its shape does not have: {unknown}')
        match = _SQLITE_WAL_LINE_TEXT.fullmatch(row['line']) if type(row.get('line')) is str else None
        if match is None:
            raise refuse(where, f'names the line {row.get("line")!r}, not a line such as "3.52"')
        line = (int(match[1]), int(match[2]))
        where = f'the row of line {row["line"]}'
        if line in seen:
            raise refuse(where, 'is given twice')
        if not first[:2] <= line <= repaired_from[:2]:
            raise refuse(where, f'lies outside the lines from {raw["first"]} to {raw["repaired_from"]}')
        patch = row.get('first_repaired_patch')
        if type(patch) is not int or patch < 0:
            raise refuse(where, f'gives the first repaired patch {patch!r}, not a whole number of 0 or more')
        start = (*line, patch)
        if start < first:
            raise refuse(where, f'starts at {_dotted(start)}, below "first" {raw["first"]}: no release there has '
                                'WAL, so the rule never reads this row; remove the row')
        if start >= repaired_from:
            raise refuse(where, f'starts at {_dotted(start)}, at or past "repaired_from" {raw["repaired_from"]}: every '
                                'release from there is repaired, so the rule never reads this row; remove the row')
        seen.add(line)
        rows.append((line, patch, reason(where, row.get('reason'))))
    return {'first': first, 'repaired_from': repaired_from, 'rows': tuple(rows)}

SQLITE_WAL_TABLE = load_sqlite_wal_table()  # read once, when the module is loaded
SQLITE_WAL_FIRST = SQLITE_WAL_TABLE['first']                  # WAL, and the bug with it, begins here
SQLITE_WAL_REPAIRED_FROM = SQLITE_WAL_TABLE['repaired_from']  # every release from here carries the repair
# (major, minor) -> the first patch release of that line that carries the repair; a line not in the table has none.
SQLITE_WAL_RESET_REPAIRED = _READ_ONLY({line: patch for line, patch, _reason in SQLITE_WAL_TABLE['rows']})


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
    return ('Recursion does not open its stores with it. ' + sqlite_wal_will_do() + ' '
            "Check the daemon's interpreter, the first word of ExecStart in "
            '"systemctl --user cat recursion-daemon.service", with: <that interpreter> -c '
            '"import sqlite3; print(sqlite3.sqlite_version)" (a program that calls a store itself checks the '
            'interpreter it runs). Accepting this risk is not available in this build: no setting turns this '
            'refusal off.')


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


class LockOrderError(StoreError):
    """The helper's lock was asked for by a thread that holds a lock which must come after it, or a lock that
    must come after it was asked for inside a transaction."""


class CommitUnknown(StoreError):
    """COMMIT raised: the transaction may or may not be durable. The store is failed until it is reopened."""


class ReceiptExists(sqlite3.IntegrityError):
    """A receipt with this (tenant, method, command_id) is kept already; a receipt is never replaced."""


Receipt = collections.namedtuple('Receipt', ('payload_digest', 'answer'))


# ------------------------------------------------------------------------- which thread holds what

_HELD = threading.local()


def in_transaction() -> bool:
    """Whether the calling thread holds a transaction (or a declaration) of any event store."""
    return getattr(_HELD, 'store', None) is not None


def require_no_transaction(what: str) -> None:
    """For code that takes a registry, daemon or run lock, or calls an engine: refuse inside a transaction."""
    if in_transaction():
        raise LockOrderError(f'lock_order:{what}')


# ------------------------------------------------------------------------------------ stored values

_LOG_ID = re.compile(r'(?:ses-[A-Za-z0-9_-]{1,60}|run:[A-Za-z0-9_-]{1,64})')
_RUN_ID = re.compile(r'[A-Za-z0-9_-]{1,64}')
_TURN_ID = re.compile(r'turn-[A-Za-z0-9_-]{1,59}')
_TOKEN = re.compile(r'[A-Za-z0-9._:-]{1,128}')
_COMMAND_ID = re.compile(r'[A-Za-z0-9._:-]{8,128}')
_DIGEST = re.compile(r'[0-9a-f]{64}')
_LANE = re.compile(r'[a-z][a-z0-9_]{0,31}')


def _check_value(value, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ValueError('value_too_deep')
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        return                      # a value that is not finite is refused by the serialiser
    if isinstance(value, dict):
        for key, inner in value.items():
            if not isinstance(key, str):
                raise TypeError('an object key is text')
            _check_value(inner, depth + 1)
        return
    if isinstance(value, list):
        for inner in value:
            _check_value(inner, depth + 1)
        return
    raise TypeError(f'not a JSON value: {type(value).__name__}')


def _wire(value) -> str:
    """The stored text of a value: canonical JSON (sorted keys, no spaces), UTF-8 that encodes. Only objects
    with text keys, arrays, text, whole and finite numbers, booleans and null are kept, so what is read back
    equals what was written and belongs to the reader. A tuple, a set or any other object is refused. A text
    with a lone surrogate is refused when it is written: SQLite's binding cannot encode it (UnicodeEncodeError,
    a ValueError), and the transaction it was in is rolled back by its block."""
    _check_value(value)
    return _dumps(value)


# Only the options are shared. Each encode builds its own circular-reference markers.
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def _dumps(value) -> str:
    """The stored text of a value already checked as one: the one place the serialiser's arguments are set."""
    return _ENCODER.encode(value)


def _timestamp(seconds: float) -> str:
    whole = int(seconds * 1000)
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(whole // 1000)) + '.%03dZ' % (whole % 1000)


# The envelope rules of event.v1 (EVENT_SCHEMA): the type list, and per type the sources it allows, the trust
# it requires and the ids it requires to be present. Every payload is the emitting lane's to shape.
EVENT_TYPES = frozenset({
    'state.changed', 'engine.output', 'tool.call', 'tool.result', 'approval.requested', 'approval.answered',
    'usage', 'limit', 'result', 'replay.gap', 'turn.started', 'turn.ended', 'steer.queued', 'steer.sent',
    'input.accepted', 'interrupt', 'stop.requested', 'stop.result', 'diff', 'checkpoint', 'fork',
    'workspace.grant', 'workspace.revoke', 'route.decision', 'effect.outcome_unknown',
})
_CORE, _ENGINE, _TOOL = frozenset({'core'}), frozenset({'engine'}), frozenset({'engine', 'plugin'})
_TYPE_RULES = {
    'state.changed': (_CORE, 'trusted', ()),
    'engine.output': (_ENGINE, None, ('run_id',)),
    'tool.call': (_TOOL, None, ()),
    'tool.result': (_TOOL, None, ()),
    'approval.requested': (_CORE, 'trusted', ()),
    'approval.answered': (_CORE, 'trusted', ()),
    'result': (_CORE, None, ()),
    'replay.gap': (_CORE, 'trusted', ()),
    'turn.started': (_CORE, None, ('turn_id',)),
    'turn.ended': (_CORE, None, ('turn_id',)),
    'steer.sent': (_CORE, None, ('turn_id',)),
    'input.accepted': (_ENGINE, None, ('turn_id',)),
    'interrupt': (_CORE, None, ()),
    'stop.requested': (_CORE, None, ()),
    'stop.result': (_CORE, 'trusted', ('run_id',)),
    'diff': (_CORE, None, ()),
    'checkpoint': (_CORE, None, ()),
    'fork': (_CORE, None, ()),
    'workspace.grant': (_CORE, None, ()),
    'workspace.revoke': (_CORE, None, ()),
    'route.decision': (_CORE, 'trusted', ()),
    'effect.outcome_unknown': (_CORE, 'trusted', ()),
}
_REQUIRED = ('session_id', 'run_id', 'turn_id', 'type', 'source', 'trust', 'payload')
_OPTIONAL = ('causation_id', 'correlation_id', 'command_id')


def _envelope(event) -> dict:
    """The event as it will be stored, less ``seq`` and ``time``; ValueError or TypeError when it breaks a rule
    of the envelope. A caller never supplies ``seq`` or ``time``: the helper assigns both."""
    if not isinstance(event, dict):
        raise TypeError('an event is an object')
    event = dict.copy(event)
    for key in ('seq', 'time'):
        if key in event:
            raise ValueError(f'assigned_by_the_store:{key}')
    unknown = set(event) - set(_REQUIRED) - set(_OPTIONAL)
    if unknown:
        raise ValueError(f'unknown_field:{sorted(unknown)[0]}')
    missing = [key for key in _REQUIRED if key not in event]
    if missing:
        raise ValueError(f'missing_field:{missing[0]}')
    log, run, turn = event['session_id'], event['run_id'], event['turn_id']
    if not isinstance(log, str) or not _LOG_ID.fullmatch(log):
        raise ValueError('session_id_not_a_log_id')
    if run is not None and (not isinstance(run, str) or not _RUN_ID.fullmatch(run)):
        raise ValueError('run_id_invalid')
    if turn is not None and (not isinstance(turn, str) or not _TURN_ID.fullmatch(turn)):
        raise ValueError('turn_id_invalid')
    kind, source, trust = event['type'], event['source'], event['trust']
    if kind not in EVENT_TYPES:
        raise ValueError('type_unknown')
    if source not in ('core', 'engine', 'plugin', 'client'):
        raise ValueError('source_unknown')
    if trust not in ('trusted', 'untrusted'):
        raise ValueError('trust_unknown')
    if source in ('engine', 'plugin') and trust != 'untrusted':
        raise ValueError('engine_or_plugin_content_is_untrusted')
    sources, required_trust, ids = _TYPE_RULES.get(kind, (None, None, ()))
    if sources is not None and source not in sources:
        raise ValueError(f'source_not_allowed_for:{kind}')
    if required_trust is not None and trust != required_trust:
        raise ValueError(f'trust_not_allowed_for:{kind}')
    for key in ids:
        if event[key] is None:
            raise ValueError(f'{key}_required_for:{kind}')
    if not isinstance(event['payload'], dict):
        raise TypeError('a payload is an object')
    for key, pattern in (('causation_id', _TOKEN), ('correlation_id', _TOKEN), ('command_id', _COMMAND_ID)):
        if key in event and (not isinstance(event[key], str) or not pattern.fullmatch(event[key])):
            raise ValueError(f'{key}_invalid')
    return json.loads(_wire(event))          # an owned copy, checked as a stored value


def _receipt_key(tenant, method, command_id) -> None:
    if not isinstance(tenant, str) or not tenant:          # common.v1: a tenant is any non-empty string
        raise TypeError('a receipt is keyed by a tenant: non-empty text')
    if not isinstance(method, str) or not _TOKEN.fullmatch(method):
        raise TypeError('a receipt is keyed by a method name')
    if not isinstance(command_id, str) or not _COMMAND_ID.fullmatch(command_id):
        raise TypeError('a receipt is keyed by a command_id: 8 to 128 of A-Z a-z 0-9 . _ : -')


def _fatal(exc: BaseException) -> bool:
    """An error after which the connection's view of the file cannot be trusted: I/O, corruption, a file that
    is not a database or cannot be opened, a broken lock protocol, a file that became read-only."""
    code = getattr(exc, 'sqlite_errorcode', None)
    return isinstance(exc, sqlite3.Error) and code is not None and (code & 0xFF) in (8, 10, 11, 14, 15, 26)


# ------------------------------------------------------------------------------------- the transaction


class Transaction:
    """One open transaction. Only the thread that opened it may use it, and only until it exits."""

    __slots__ = ('_store', '_owner', '_active', '_events')

    def __init__(self, store: 'EventStore') -> None:
        self._store = store
        self._owner = threading.get_ident()
        self._active = True
        self._events: list = []

    def _use(self) -> None:
        if not self._active or threading.get_ident() != self._owner:
            raise StoreError('transaction_not_active_for_caller')
        if self._store._failed is not None:
            raise StoreError('store_failed')

    def _run(self, sql: str, params=()) -> list:
        """Run one statement and fetch ALL its rows inside the same handler: SQLite can find corruption or an I/O
        error while it steps through rows, after the statement began, and that must fail the store too."""
        conn = self._store._conn
        if not conn.in_transaction:          # SQLite ended it on its own: nothing more may be written
            raise StoreError('transaction_aborted')
        try:
            return conn.execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            if _fatal(exc):
                self._store._fail(exc)
            raise

    def append(self, event) -> int:
        """One event.v1 without ``seq`` and ``time``; returns its seq, which is gapless in its log. The seq is
        read from the log itself and the event is ONE insert, so an append that fails writes nothing: a caller
        that catches the failure and goes on leaves no hole."""
        self._use()
        record = _envelope(event)
        log = record['session_id']
        (highest,), = self._run('SELECT COALESCE(MAX(seq), 0) FROM event_log WHERE log_id = ?', (log,))
        seq = highest + 1
        record['seq'] = seq
        record['time'] = _timestamp(self._store._clock())
        # ``record`` is _envelope's own decoded copy, already checked as a stored value, plus an int seq and an
        # ASCII time: the check is not walked again, and the text is _wire's own (the same _dumps).
        text = _dumps(record)
        self._run('INSERT INTO event_log (log_id, seq, event) VALUES (?, ?, ?)', (log, seq, text))
        self._events.append(text)
        return seq

    def receipt_get(self, tenant, method, command_id):
        """None, or ``Receipt(payload_digest, answer)``; the answer is the caller's own copy."""
        self._use()
        _receipt_key(tenant, method, command_id)
        rows = self._run('SELECT payload_digest, answer FROM receipts WHERE tenant = ? AND method = ? AND command_id = ?',
                         (tenant, method, command_id))
        return None if not rows else Receipt(rows[0][0], json.loads(rows[0][1]))

    def receipt_put(self, tenant, method, command_id, payload_digest, answer) -> None:
        """Keep the receipt in this transaction. One that exists is never replaced: ``ReceiptExists``."""
        self._use()
        _receipt_key(tenant, method, command_id)
        if not isinstance(payload_digest, str) or not _DIGEST.fullmatch(payload_digest):
            raise TypeError('a payload digest is SHA-256 as 64 lower-case hex digits')
        text = _wire(answer)
        try:
            self._run('INSERT INTO receipts (tenant, method, command_id, payload_digest, answer) VALUES (?, ?, ?, ?, ?)',
                      (tenant, method, command_id, payload_digest, text))
        except sqlite3.IntegrityError as exc:
            raise ReceiptExists('receipt_exists') from exc

    def execute(self, sql, params=()) -> list:
        """One statement on tables a lane declared: rows read, inserted, updated or deleted, and nothing else
        (no helper table, no schema change, no pragma, no attach, no transaction control). Returns the rows."""
        self._use()
        if not isinstance(sql, str):
            raise TypeError('sql is text')
        conn = self._store._conn
        conn.set_authorizer(self._store._lane_tables_only)
        try:
            return self._run(sql, params)
        finally:
            conn.set_authorizer(None)


class _Opening:
    """What ``transaction()`` returns: the transaction begins on ``__enter__`` and ends on ``__exit__``."""

    __slots__ = ('_store', '_tx', '_rank')

    def __init__(self, store: 'EventStore', rank: int = 1) -> None:
        self._store, self._tx, self._rank = store, None, rank

    def __enter__(self) -> Transaction:
        self._tx = self._store._begin(self._rank)
        return self._tx

    def __exit__(self, kind, exc, tb) -> bool:
        tx = self._tx
        if tx is not None and threading.get_ident() != tx._owner:
            # Only the opening thread ends it (Transaction's own rule); the transaction stays its owner's.
            raise StoreError('transaction_not_active_for_caller')
        self._tx = None
        if tx is not None:
            self._store._end(tx, exc)
        return False


class _Ready:
    """One caller's ready-only write: its records, and once a holder committed or failed them, the outcome."""

    __slots__ = ('records', 'done', 'seqs', 'error')

    def __init__(self, records: list) -> None:
        self.records, self.done, self.seqs, self.error = records, False, (), None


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

    __slots__ = ('conn', 'busy', 'release', '__weakref__')

    def __init__(self, conn) -> None:
        self.conn, self.busy = conn, False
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


# ------------------------------------------------------------------------------------------ the store


class EventStore:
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
        self._indexed: set = set()               # lanes whose indexes were declared in this process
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

    # -- lock order

    def add_lock_probe(self, name: str, probe: Callable[[], bool]) -> None:
        """Name a lock that must never be held when the helper's lock is taken, and a function that says whether
        the calling thread holds it. Made at composition, before the store is used."""
        if not isinstance(name, str) or not _TOKEN.fullmatch(name):
            raise TypeError('a lock probe has a name: a token')
        if not callable(probe):
            raise TypeError('a lock probe is a function of no arguments')
        with self._guard:
            self._probes.append((name, probe))

    def _check_lock_order(self) -> None:
        with self._guard:
            probes = tuple(self._probes)
        for name, probe in probes:
            try:
                held = probe()
            except Exception as exc:
                raise LockOrderError(f'lock_order:{name}') from exc
            if held:
                raise LockOrderError(f'lock_order:{name}')

    # -- the transaction

    def transaction(self, priority: str = 'state') -> _Opening:
        """``with store.transaction() as tx``; see the module's text. ``priority`` is one of PRIORITIES."""
        return _Opening(self, self._rank(priority))

    @staticmethod
    def _rank(priority) -> int:
        if type(priority) is not str or priority not in PRIORITIES:
            raise TypeError('priority')
        return PRIORITIES.index(priority)

    def _admit(self, rank: int) -> None:
        """Take the helper's lock in priority order: a caller waits while any caller of a higher rank waits, and a
        caller that got the lock while a higher one arrived gives it back first. With one rank in use (every
        caller that names none is 'state') this is exactly one self._lock.acquire()."""
        with self._turns:
            self._waiting[rank] += 1
        counted = True
        try:
            while True:
                with self._turns:
                    self._turns.wait_for(lambda: not any(self._waiting[:rank]))
                self._lock.acquire()
                try:
                    with self._turns:
                        if not any(self._waiting[:rank]):
                            self._waiting[rank] -= 1
                            counted = False
                            self._turns.notify_all()
                            return
                except BaseException:
                    self._lock.release()
                    raise
                self._lock.release()          # a higher rank arrived while this one waited for the lock
        except BaseException:
            if counted:
                with self._turns:
                    self._waiting[rank] -= 1
                    self._turns.notify_all()
            raise

    def _begin(self, rank: int = 1) -> Transaction:
        if in_transaction():
            raise StoreError('nested_transaction')
        self._check_lock_order()
        self._admit(rank)
        try:
            with self._guard:
                if self._closed:
                    raise StoreError('store_closed')
                if self._failed is not None:
                    raise StoreError('store_failed')
                self._open_count += 1
            try:
                self._statement('BEGIN IMMEDIATE')
                tx = Transaction(self)
                _HELD.store = self
                return tx
            except BaseException:
                # Whatever ended the opening after BEGIN, an interruption included: roll back what the connection
                # holds open, so that the next owner does not find this transaction still in it.
                _HELD.store = None
                try:
                    self._rollback(counted=False)
                finally:
                    with self._guard:           # given back even when the rollback itself is interrupted
                        self._open_count -= 1
                raise
        except BaseException:
            self._lock.release()
            raise

    def _end(self, tx: Transaction, error) -> None:
        committed = False
        try:
            if error is None:
                self._commit(tx)
                committed = True
            else:
                self._rollback()
        finally:
            tx._active = False
            _HELD.store = None
            with self._guard:
                self._open_count -= 1
            self._lock.release()
        if committed:
            self._publish()

    def _before_commit(self) -> None:
        """Where the fake can be told to fail a commit before anything is published."""

    def _commit(self, tx: Transaction) -> None:
        try:
            if self._failed is not None:
                raise StoreError('store_failed')
            if not self._conn.in_transaction:   # SQLite ended it on its own: there is nothing to commit
                raise StoreError('transaction_aborted')
            self._before_commit()
        except BaseException:
            self._rollback()
            raise
        try:
            self._conn.execute('COMMIT')
        except BaseException as exc:
            self._fail(exc, 'commit_outcome_unknown')
            with contextlib.suppress(Exception):
                if self._conn.in_transaction:
                    self._conn.execute('ROLLBACK')
            if not isinstance(exc, Exception):
                raise                           # an interruption stays itself; the store is failed all the same
            raise CommitUnknown('commit_outcome_unknown') from exc
        self._commits += 1
        if tx._events:
            with self._publish_guard:
                self._pending.append(tuple(tx._events))

    def _rollback(self, counted: bool = True) -> None:
        if counted:
            self._rollbacks += 1
        try:
            if self._conn.in_transaction:
                self._conn.execute('ROLLBACK')
        except sqlite3.Error as exc:
            self._fail(exc, 'rollback_failed')
        except BaseException as exc:            # an interruption during the rollback: it may not have run
            fatal_retry = False
            try:
                if self._conn.in_transaction:
                    self._conn.execute('ROLLBACK')
            except BaseException as retry:      # noqa: BLE001 - the first interruption is the one raised
                fatal_retry = _fatal(retry)
            # A fatal error can arrive after SQLite has already ended the transaction. The page cache is then
            # not to be trusted, so the store fails even though in_transaction is already false.
            if self._conn.in_transaction or fatal_retry:
                self._fail(exc, 'rollback_failed')
            raise

    def _statement(self, sql: str) -> None:
        self._query(sql)

    def _query(self, sql: str, params=()) -> list:
        """The helper's own statement, outside a lane's transaction: every row fetched under the fatal rule."""
        try:
            return self._conn.execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            if _fatal(exc):
                self._fail(exc)
            raise

    def _fail(self, exc: BaseException, why: str | None = None) -> None:
        with self._guard:
            if self._failed is None:
                self._failed = why or getattr(exc, 'sqlite_errorname', None) or type(exc).__name__
        __getattr__('LOG').error('event store failed (%s): %s', self._failed, exc)

    def _lane_tables_only(self, action, first, second, database, source) -> int:
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE):
            return sqlite3.SQLITE_OK
        # The database name is not checked: SQLite names none for some reads it adds itself (an ORDER BY on an
        # integer primary key), and no lane can make a temporary table or attach a file (both are refused).
        if action in (sqlite3.SQLITE_READ, sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE) \
                and first in self._lane_tables:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    # -- ready-only writes

    def commit_ready(self, events, *, priority: str = 'stop') -> tuple:
        """Append ``events`` (event.v1 without seq and time) durably and return their seqs, in priority order.

        For writes that need no read first (a Stop record). Up to _GROUP_MAX ready callers of one rank share one
        BEGIN IMMEDIATE ... COMMIT; each caller returns only after that COMMIT returned (``synchronous`` as the
        store sets it), so a returned seq is durable before the caller acknowledges anything. A group is atomic:
        one failure fails every member, and a COMMIT that raises is ``CommitUnknown`` for all of them. An
        interruption of a caller that waits withdraws its write unless a holder already took it, in which case
        the write is that holder's to finish, as a COMMIT that was interrupted is."""
        rank = self._rank(priority)
        if isinstance(events, (str, bytes, dict)):
            raise TypeError('events is a list of events')
        records = [_envelope(event) for event in events]     # checked here: a malformed event never fails a group
        if not records:
            return ()
        if in_transaction():
            raise StoreError('nested_transaction')
        self._check_lock_order()
        item = _Ready(records)
        queue = self._ready[rank]
        with self._turns:
            queue.append(item)
        try:
            while True:
                self._admit(rank)
                done = False
                try:
                    with self._guard:
                        refusal = None if item.done else ('store_closed' if self._closed else
                                                          'store_failed' if self._failed is not None else None)
                        if refusal is None and not item.done:
                            self._open_count += 1
                    if refusal is not None:
                        self._withdraw(queue, item)
                        raise StoreError(refusal)
                    if not item.done:
                        try:
                            with self._turns:
                                group = [queue.popleft() for _ in range(min(_GROUP_MAX, len(queue)))]
                            if not group:
                                # Taken by a holder that was interrupted before it marked the outcome: the write may
                                # or may not be in the log, and no one is left to say which.
                                item.error, item.done = StoreError('ready_outcome_unknown'), True
                            else:
                                self._commit_group(group)
                        finally:
                            with self._guard:
                                self._open_count -= 1
                    done = item.done
                finally:
                    self._lock.release()
                self._publish()
                if done:
                    break
        except BaseException:
            self._withdraw(queue, item)  # an interruption while waiting or between groups leaves no stale write
            raise
        if item.error is not None:
            raise item.error
        return item.seqs

    def _withdraw(self, queue: collections.deque, item: _Ready) -> None:
        with self._turns:
            with contextlib.suppress(ValueError):
                queue.remove(item)

    def _commit_group(self, group: list) -> None:
        """One BEGIN IMMEDIATE ... COMMIT for every write of ``group``, under the helper's lock; each item is marked
        done only after the COMMIT returned, or with the failure that ended the group."""
        tx = Transaction(self)
        with self._guard:
            failed = self._failed
        if failed is not None:
            self._settle(group, StoreError('store_failed'))
            return
        _HELD.store = self
        try:
            began = False
            try:
                self._statement('BEGIN IMMEDIATE')
                began = True
                outcomes = []
                for item in group:
                    seqs = []
                    for record in item.records:
                        record = dict(record)
                        log = record['session_id']
                        (highest,), = self._query('SELECT COALESCE(MAX(seq), 0) FROM event_log WHERE log_id = ?',
                                                  (log,))
                        record['seq'] = highest + 1
                        record['time'] = _timestamp(self._clock())
                        text = _dumps(record)
                        self._query('INSERT INTO event_log (log_id, seq, event) VALUES (?, ?, ?)',
                                    (log, highest + 1, text))
                        tx._events.append(text)
                        seqs.append(highest + 1)
                    outcomes.append(tuple(seqs))
            except BaseException:
                self._rollback(counted=began)
                raise
            self._commit(tx)
        except BaseException as exc:
            self._settle(group, exc)
            if not isinstance(exc, Exception):
                raise                           # an interruption stays itself in the thread that holds the lock
            return
        finally:
            tx._active = False
            _HELD.store = None
        for item, seqs in zip(group, outcomes):
            item.seqs, item.done = seqs, True

    def _settle(self, group: list, exc: BaseException) -> None:
        """Fail every member of a group. Each gets an exception of its own, chained to the one that ended the group;
        an interruption of the holder is ``CommitUnknown`` for the others when it came at the COMMIT."""
        with self._guard:
            failed = self._failed
        for item in group:
            at_commit = not isinstance(exc, Exception) and failed == 'commit_outcome_unknown'
            if isinstance(exc, CommitUnknown) or at_commit:
                own = CommitUnknown('commit_outcome_unknown')
            elif isinstance(exc, StoreError):
                own = StoreError(str(exc))
            elif not isinstance(exc, Exception):
                own = StoreError('ready_group_interrupted')
            else:
                try:
                    own = type(exc)(*exc.args)
                except Exception:               # noqa: BLE001 - a class that cannot be made again
                    own = StoreError('ready_group_failed')
            own.__cause__ = exc
            item.error, item.done = own, True

    # -- read-only readers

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
        with self._guard:
            if self._closed or slot.conn is None:
                raise StoreError('store_closed')
            if self._failed is not None:
                raise StoreError('store_failed')
            slot.busy = True
        try:
            return slot.conn.execute(sql, params).fetchall()
        except sqlite3.Error as exc:            # found as the statement began or while its rows were fetched
            if _fatal(exc):
                self._fail(exc)                 # takes the guard: never called while it is held
            raise
        finally:
            with self._guard:
                slot.busy = False
                gone = self._closed and slot.conn is not None
                if gone:
                    self._reader_conns = [ref for ref in self._reader_conns if ref() not in (None, slot)]
            if gone:                            # a reader busy at close() is closed by its own thread
                slot.release()
                slot.conn = None

    def _refuse_closed_or_failed(self) -> None:
        with self._guard:
            if self._closed:
                raise StoreError('store_closed')
            if self._failed is not None:
                raise StoreError('store_failed')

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

    def _read_rule(self, action, first, second, database, source) -> int:
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE):
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ and (first == 'event_log' or first in self._lane_tables):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    # -- after the commit

    def subscribe(self, fn: Callable[[tuple], object]) -> Callable[[], None]:
        """Call ``fn(events)`` with the events of each commit that appended any, after the commit, outside every
        lock of the helper, in commit order, one commit at a time. Each call gets its own copies. A subscriber
        that raises is logged and does not affect the commit, the caller or another subscriber, whatever it
        raises (``asyncio.CancelledError`` included) except an interruption (KeyboardInterrupt, SystemExit). An
        interruption is raised to the thread that delivers; the rest of that batch is not delivered, and the
        batches still queued go out with the next commit. Returns a function that unsubscribes."""
        if not callable(fn):
            raise TypeError('a subscriber is a function of one argument')
        entry = (object(), fn)       # a registration of its own: the same function may subscribe twice
        with self._publish_guard:
            self._subscribers.append(entry)

        def unsubscribe() -> None:
            """Remove THIS registration (by identity, not by equality); a second call does nothing."""
            with self._publish_guard:
                self._subscribers = [other for other in self._subscribers if other is not entry]
        return unsubscribe

    def _publish(self) -> None:
        """Deliver what is queued. One thread delivers at a time, in commit order; a commit made while another
        thread is delivering is delivered by that thread, so the caller of a commit may return before its
        subscribers have run. A subscriber may open a transaction of its own: no lock of the helper is held."""
        with self._publish_guard:
            if self._publishing:
                return
            self._publishing = True
        try:
            while True:
                with self._publish_guard:
                    if not self._pending:
                        self._publishing = False
                        return
                    batch = self._pending.popleft()
                    subscribers = [entry[1] for entry in self._subscribers]
                for fn in subscribers:
                    try:
                        fn(tuple(json.loads(text) for text in batch))
                    except (KeyboardInterrupt, SystemExit):
                        raise
                    except BaseException:    # noqa: BLE001 - a subscriber's failure is its own, CancelledError too
                        with contextlib.suppress(Exception): __getattr__('LOG').exception('an event-store subscriber failed')
        except BaseException:
            with self._publish_guard:
                self._publishing = False
            raise

    # -- tables of the lanes

    def register_tables(self, lane: str, version: int, ddl: str) -> None:
        """Declare a lane's tables, once per process, at composition: ``CREATE TABLE`` and ``CREATE INDEX`` on its
        own new tables and nothing else, all of it or none of it. A lane whose tables a previous run of the
        store declared declares again with the same version and text, which changes nothing; a changed
        declaration is refused (``declaration_changed``): no migration exists yet."""
        if not isinstance(lane, str) or not _LANE.fullmatch(lane):
            raise TypeError('a lane is named by lower-case letters, digits and _')
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise TypeError('a declaration has a version: a whole number from 1')
        if not isinstance(ddl, str) or not ddl.strip():
            raise TypeError('a declaration is SQL text')
        if in_transaction():
            raise StoreError('nested_transaction')
        self._check_lock_order()
        digest = hashlib.sha256(ddl.encode('utf-8')).hexdigest()
        with self._lock:
            with self._guard:
                if self._closed:
                    raise StoreError('store_closed')
                if self._failed is not None:
                    raise StoreError('store_failed')
                if lane in self._declared:
                    raise StoreError('declared_once')
            _HELD.store = self
            try:
                tables = self._declare(lane, version, ddl, digest)
            finally:
                _HELD.store = None
            self._declared[lane] = tables
            self._lane_tables |= tables

    def _declare(self, lane: str, version: int, ddl: str, digest: str) -> frozenset:
        conn = self._conn
        rows = self._query('SELECT version, ddl_sha256, tables FROM lane_tables WHERE lane = ?', (lane,))
        if rows:
            if (rows[0][0], rows[0][1]) != (version, digest):
                raise StoreError('declaration_changed')
            return frozenset(json.loads(rows[0][2]))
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
        try:
            conn.execute('COMMIT')
        except BaseException as exc:
            self._fail(exc, 'commit_outcome_unknown')
            with contextlib.suppress(Exception):
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
            if not isinstance(exc, Exception):
                raise                           # an interruption stays itself; the store is failed all the same
            raise CommitUnknown('commit_outcome_unknown') from exc
        return frozenset(added)

    # -- indexes of the lanes (D46)

    def register_indexes(self, lane: str, indexes: tuple) -> bool:
        """Declare indexes on tables ``lane`` declared in this process: once per lane per process, at composition,
        after ``register_tables``. Each index is ``(name, sql)``; ``name`` is ``<lane>__ix_<words>`` and ``sql`` is
        exactly ``CREATE INDEX <name> ON <table> (<terms>)``, with an optional `` WHERE <terms>``, on a table this
        lane declared (``_index_declaration``: never UNIQUE, never IF NOT EXISTS, never a schema name).

        The missing ones are made in one transaction, each under its own authorizer (``_IndexRules``: this lane's
        tables of ``main`` and nothing else), and then every declared index is checked with no authorizer set: in
        sqlite_master on its table with its exact SQL, not unique, partial exactly when it has a WHERE, as many rows
        through it as without it, and ``integrity_check`` of its table ``ok``. True when every declared index is in
        place and checked. False, and nothing changed by this call, when a check fails; False too for a name whose
        SQL differs from the declaration (left as it is: a shipped name's SQL never changes, a changed index ships
        under a new name) or a name another object holds. The store opens and every query stays right in each case:
        an index only changes how fast a query is. The lane's row of ``lane_tables`` is not read or written, so its
        version stays what ``register_tables`` declared."""
        declared = _index_declaration(lane, indexes)
        if in_transaction():
            raise StoreError('nested_transaction')
        self._check_lock_order()
        with self._lock:
            with self._guard:
                if self._closed:
                    raise StoreError('store_closed')
                if self._failed is not None:
                    raise StoreError('store_failed')
                tables = self._declared.get(lane)
                if tables is None:
                    raise StoreError('lane_not_declared')
                if lane in self._indexed:
                    raise StoreError('indexes_declared_once')
            for name, table, _where, _sql in declared:
                if table not in tables:
                    raise StoreError(f'index_not_on_lane_table:{name}')
            with self._guard:
                self._indexed.add(lane)
            _HELD.store = self
            try:
                return self._make_indexes(tables, declared)
            finally:
                _HELD.store = None

    def _make_indexes(self, tables: frozenset, declared: tuple) -> bool:
        conn = self._conn
        held = {name: (kind, table, sql) for name, kind, table, sql
                in self._query('SELECT name, type, tbl_name, sql FROM sqlite_master')}
        whole, missing, kept = True, [], []
        for name, table, where, sql in declared:
            found = held.get(name)
            if found is None:
                missing.append(name)
                kept.append((name, table, where, sql))
            elif found == ('index', table, sql):
                kept.append((name, table, where, sql))
            elif found[0] != 'index':
                LOG.warning('index %s is not made: a %s holds the name (index_name_taken)', name, found[0])
                whole = False
            else:
                LOG.warning('index %s is left as it is: its SQL is not this release\'s (index_mismatch)', name)
                whole = False
        rules = _IndexRules(tables, missing)
        try:
            self._statement('BEGIN IMMEDIATE')
            for name, _table, _where, sql in declared:
                if name in missing:
                    conn.set_authorizer(rules)
                    try:
                        conn.execute(sql)
                    finally:
                        conn.set_authorizer(None)   # the checks below read with no authorizer set
            if rules.made != set(missing):
                raise StoreError('index_statement_made_nothing')
            for name, table, where, sql in kept:
                self._check_index(conn, name, table, where, sql, tables)
            for table in sorted({item[1] for item in kept}):
                if conn.execute(f'PRAGMA integrity_check({table})').fetchall() != [('ok',)]:
                    raise StoreError(f'index_table_not_intact:{table}')
        except Exception as exc:                 # noqa: BLE001 - rolled back: the store is as it was, and False
            if _fatal(exc):
                self._fail(exc)
            self._rollback(counted=False)       # an index declaration is not a transaction of the counts
            LOG.warning('indexes are not in place (index_unverified): %s', exc)
            return False
        except BaseException:
            self._rollback(counted=False)
            raise
        try:
            conn.execute('COMMIT')
        except BaseException as exc:
            self._fail(exc, 'commit_outcome_unknown')
            with contextlib.suppress(Exception):
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
            if not isinstance(exc, Exception):
                raise                           # an interruption stays itself; the store is failed all the same
            raise CommitUnknown('commit_outcome_unknown') from exc
        return whole

    @staticmethod
    def _check_index(conn, name: str, table: str, where, sql: str, tables=None) -> None:
        """One declared index as it now stands; schema/pragma checks run with no authorizer set, and the WHERE count
        parity queries run under a read-only authorizer restricted to ``tables`` (defaulting to ``{table}``)."""
        found = conn.execute('SELECT type, tbl_name, sql FROM sqlite_master WHERE name = ?', (name,)).fetchall()
        if found != [('index', table, sql)]:
            raise StoreError(f'index_not_in_schema:{name}')
        listed = {row[1]: row for row in conn.execute(f'PRAGMA index_list({table})').fetchall()}
        row = listed.get(name)
        if row is None or row[2] != 0 or row[3] != 'c' or row[4] != (0 if where is None else 1):
            raise StoreError(f'index_shape:{name}')      # unique, made by a constraint, or partial otherwise
        clause = '' if where is None else ' WHERE ' + where
        read_rules = _IndexReadRules({table} if tables is None else tables)
        conn.set_authorizer(read_rules)
        try:
            through = conn.execute(f'SELECT count(*) FROM {table} INDEXED BY {name}{clause}').fetchall()
            plain = conn.execute(f'SELECT count(*) FROM {table} NOT INDEXED{clause}').fetchall()
        finally:
            conn.set_authorizer(None)
        if through != plain:
            raise StoreError(f'index_rows_differ:{name}')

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
                slot.conn = None
            self._release_file_lock()

    def _release_file_lock(self) -> None:
        if self._lock_fd is not None:
            os.close(self._lock_fd)   # closing the descriptor releases the flock
            self._lock_fd = None


class _DeclarationRules:
    """The SQLite authorizer of one declaration: what each action of its statements may do. A temporary table and
    an attached file are other action codes, refused by the default; a name that exists (the helper's tables
    among them) is refused, so CREATE TABLE IF NOT EXISTS cannot pass quietly; a name beginning sqlite_ SQLite
    refuses itself. Every table is named <lane>_<name> (the Liaison's ruling of Nov 14, 4:03 PM). Its decisions
    are tested one by one as well as through SQLite, because SQLite does not ask about every object a statement
    touches (an index of a constant reads no column, review 2 of #373)."""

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


# One index statement register_indexes takes: CREATE INDEX <name> ON <table> (<terms>), with an optional WHERE.
_INDEX_HEAD = re.compile(r'CREATE INDEX ([a-z][a-z0-9_]*) ON ([a-z][a-z0-9_]*) \(')


def _split_index_sql(sql: str):
    """Parse ``CREATE INDEX <name> ON <table> (<terms>)[ WHERE <where>]`` with balanced parentheses outside SQL
    quoted/bracketed literals, refusing semicolons and SQL comments outside literals."""
    head = _INDEX_HEAD.match(sql)
    if head is None or ';' in sql:
        return None

    def skip_literal(text: str, pos: int):
        ch, n = text[pos], len(text)
        if ch == '[':
            end = text.find(']', pos + 1)
            return None if end < 0 else end + 1
        pos += 1
        while pos < n:
            if text[pos] == ch:
                if pos + 1 < n and text[pos + 1] == ch:
                    pos += 2
                    continue
                return pos + 1
            pos += 1
        return None

    i, n, depth, close_at = head.end(), len(sql), 1, -1
    while i < n:
        ch = sql[i]
        if ch in ("'", '"', '`', '['):
            nxt = skip_literal(sql, i)
            if nxt is None:
                return None
            i = nxt
            continue
        if (ch == '-' and i + 1 < n and sql[i + 1] == '-') or (ch == '/' and i + 1 < n and sql[i + 1] == '*'):
            return None
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0:
                close_at = i
                break
        i += 1
    if close_at <= head.end():
        return None
    tail = sql[close_at + 1:]
    if not tail:
        return (head.group(1), head.group(2), None)
    if not tail.startswith(' WHERE ') or len(tail) == 7:
        return None
    where = tail[7:]
    j, m = 0, len(where)
    while j < m:
        ch = where[j]
        if ch in ("'", '"', '`', '['):
            nxt = skip_literal(where, j)
            if nxt is None:
                return None
            j = nxt
            continue
        if (ch == '-' and j + 1 < m and where[j + 1] == '-') or (ch == '/' and j + 1 < m and where[j + 1] == '*'):
            return None
        j += 1
    return (head.group(1), head.group(2), where)


class _IndexReadRules:
    """Read-only authorizer for ``_check_index`` count parity queries: only SELECT, SQLITE_FUNCTION, and READ of the
    lane's own tables in ``main`` (never ``sqlite_master``, ``event_log``, or another lane's tables)."""

    def __init__(self, tables) -> None:
        self.tables = frozenset(tables)

    def __call__(self, action, first, second, database, source) -> int:
        if action == sqlite3.SQLITE_READ and first in self.tables and database in ('main', None):
            return sqlite3.SQLITE_OK
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY


def _index_declaration(lane, indexes) -> tuple:
    """``indexes`` read by the one grammar ``register_indexes`` takes: ``((name, table, where, sql), ...)``, with
    ``where`` None for an index of every row. TypeError for anything else: a name that is not ``<lane>__ix_`` and 1 to
    40 of a-z, 0-9 and _, or is given twice; a statement that is not exactly ``CREATE INDEX <name> ON <table>
    (<terms>)`` with an optional `` WHERE <terms>`` (so never UNIQUE, IF NOT EXISTS, a schema name or a second
    statement), its terms read by ``_split_index_sql``."""
    if not isinstance(lane, str) or not _LANE.fullmatch(lane):
        raise TypeError('a lane is named by lower-case letters, digits and _')
    if not isinstance(indexes, tuple) or not indexes:
        raise TypeError('indexes are a tuple of (name, sql) pairs')
    named = re.compile(re.escape(lane) + r'__ix_[a-z0-9_]{1,40}')
    out, seen = [], set()
    for item in indexes:
        if not (isinstance(item, tuple) and len(item) == 2 and all(isinstance(part, str) for part in item)):
            raise TypeError('an index is a (name, sql) pair of texts')
        name, sql = item
        if not named.fullmatch(name) or name in seen:
            raise TypeError(f'index_name:{name}')
        found = _split_index_sql(sql)
        if found is None or found[0] != name:
            raise TypeError(f'index_statement:{name}')
        seen.add(name)
        out.append((name, found[1], found[2], sql))
    return tuple(out)


class _IndexRules:
    """The SQLite authorizer of one ``register_indexes`` call: CREATE INDEX of a declared name, in ``main``, on a table
    this lane declared, and what making that index reads and writes; everything else is refused, another lane's
    tables, the helper's tables and every other database among it. Its decisions are tested one by one as well as
    through SQLite, because SQLite does not ask about every object a statement touches."""

    _SCHEMA = ('sqlite_master', 'sqlite_schema')

    def __init__(self, tables, names) -> None:
        self.tables, self.names = frozenset(tables), frozenset(names)
        self.made: set = set()

    def __call__(self, action, first, second, database, source) -> int:
        if action == sqlite3.SQLITE_CREATE_INDEX:
            if database != 'main' or first not in self.names or second not in self.tables:
                return sqlite3.SQLITE_DENY
            self.made.add(first)
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_REINDEX:              # what creating an index asks for, of that same index
            return sqlite3.SQLITE_OK if database == 'main' and first in self.made else sqlite3.SQLITE_DENY
        if action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE) and first in self._SCHEMA and database == 'main':
            return sqlite3.SQLITE_OK                       # what a CREATE writes
        if action == sqlite3.SQLITE_READ and (first in self.tables or first in self._SCHEMA) \
                and database in ('main', None):            # SQLite names no database for some reads it adds itself
            return sqlite3.SQLITE_OK
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY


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
