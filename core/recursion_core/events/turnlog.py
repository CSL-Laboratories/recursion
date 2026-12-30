"""The turn log: an append-only, hash-chained log of TBW1 turn frames in its own SQLite file.

It is a separate file from the event store (``events/db.py``), with its own ``application_id`` (``TBW1``); it
never opens, locks or writes the event store's file, and a file that is not a turn log is refused before
anything in it is changed.

WHAT IS KEPT (tables)::

    config     key -> value: the format and the k and inline_threshold the file was made with
    turns      seq, turn_id (unique), frame (TBW1 bytes), digest (SHA-256 of the frame); append-only triggers
    blobs      digest -> bytes: a payload text of at least ``inline_threshold`` UTF-8 bytes, kept ONCE per
               content (keyed by the SHA-256 of its bytes, not by turn), so a repeated tool output is one row
    refcounts  digest -> how many turn frames refer to it (never lowered: turns are never removed)
    snapshot   seq -> the folded state at that seq and the digests of the blobs it refers to; one every k turns

CONNECTIONS (the 824-F1 rules). Every SQLite connection of this module and its tests is made by
``_open_conn``, which registers it in ``_OPEN`` (a lock-guarded ``weakref.WeakSet``) and returns a handle whose
``close()`` unregisters it and closes it. Readers are closed in ``finally`` by the thread that opened them.
``close()`` runs in this order: refuse new work, join the writer thread, wait for readers in flight, on a clean
shutdown ``PRAGMA wal_checkpoint(TRUNCATE)`` under ``synchronous=FULL``, close every reader still registered,
close the writer, release the file lock last. After a clean close no ``-wal`` or ``-shm`` file is left and the
file can be renamed (Windows refuses to rename a file with an open handle).

DURABILITY. WAL. The default class is ``synchronous=FULL``. ``synchronous="NORMAL"`` is for work that can be
rebuilt; a group that holds an approval open or close or an effect is raised to FULL before its
``BEGIN IMMEDIATE``, and so are ``gc()`` and the clean-shutdown checkpoint. An effect's ``EffectTicket`` is
settled only after COMMIT has returned. A commit that fails, or a reader that finds the file inconsistent,
trips the fault latch: every later commit is refused (``fault_latched:<why>``) until the file is reopened.

RETRY. ``append_turn`` with a ``turn_id`` that is kept already returns the kept seq when the body (kind,
payload, side-blob references) is the same, and refuses ``turn_id_conflict`` when it is not.

RESUME. ``resume()`` reads, on its own read-only connection: the config, the latest snapshot, the blobs that
snapshot refers to, the digest of the turn at the snapshot's seq, and the turns after it (fewer than k). It
never reads from genesis when a snapshot exists. ``verify()`` is the full scan from genesis.

Python stdlib only; no network, no listener, no child process.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import weakref
import zlib
from typing import Callable, NamedTuple

from recursion_core.events import _turnlog_state as _S, _wire_fast as _W
from recursion_core.events import db as D
from recursion_core.events import turn_codec as C

try:
    import fcntl
except ImportError:          # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:          # POSIX
    msvcrt = None

__all__ = [
    'APPLICATION_ID', 'EffectTicket', 'Resumed', 'TurnConflict', 'TurnLog', 'TurnLogRefusal', 'open_handles',
]

APPLICATION_ID = 0x54425731      # 'TBW1'
SCHEMA_VERSION = 1
_PAGE_SIZE = 4096
_GROUP_MAX = 64
_BUSY_MS = 30000
_SNAPSHOT_MAX = 64 * 1024 * 1024
_SYNC = {'FULL': 2, 'NORMAL': 1}
_CODECS = {'zlib': C.CODEC_ZLIB, 'lz4': C.CODEC_LZ4}
_URI_KEPT = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/._~:-')
_UPGRADE_KINDS = frozenset({'approval.open', 'approval.close', 'effect'})
_TURN_KEYS = frozenset({'turn_id', 'kind', 'payload'})

_DDL = (
    'CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
    'CREATE TABLE turns (seq INTEGER PRIMARY KEY, turn_id TEXT UNIQUE NOT NULL, frame BLOB NOT NULL, '
    'digest BLOB(32) NOT NULL)',
    "CREATE TRIGGER turns_append_only_u BEFORE UPDATE ON turns BEGIN SELECT RAISE(ABORT, 'append_only'); END",
    "CREATE TRIGGER turns_append_only_d BEFORE DELETE ON turns BEGIN SELECT RAISE(ABORT, 'append_only'); END",
    'CREATE TABLE blobs (digest BLOB(32) PRIMARY KEY, bytes BLOB NOT NULL)',
    'CREATE TABLE refcounts (digest BLOB(32) PRIMARY KEY, count INTEGER NOT NULL)',
    'CREATE TABLE snapshot (seq INTEGER PRIMARY KEY, state BLOB NOT NULL, blob_digests TEXT NOT NULL)',
)


class TurnLogRefusal(RuntimeError):
    """A refusal of the turn log; ``reason`` (also ``str(exc)``) says which."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class TurnConflict(TurnLogRefusal):
    """A turn_id that is kept already, with another body."""


class _StoreCorrupt(RuntimeError):
    """Persisted log corruption discovered during writer execution; always trips the latch."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ------------------------------------------------------------------------------- tracked connections

_OPEN_LOCK = threading.Lock()
_OPEN: 'weakref.WeakSet[_Handle]' = weakref.WeakSet()


def open_handles() -> int:
    """How many connections made by ``_open_conn`` are open now."""
    with _OPEN_LOCK:
        return len(_OPEN)


class _Handle:
    """One tracked SQLite connection. ``close()`` unregisters it from ``_OPEN`` and closes it; a second close
    does nothing."""

    __slots__ = ('_raw', 'path', 'readonly', '_lock', '__weakref__')

    def __init__(self, raw, path: str, readonly: bool) -> None:
        self._raw, self.path, self.readonly = raw, path, readonly
        self._lock = threading.Lock()

    @property
    def closed(self) -> bool:
        return self._raw is None

    @property
    def in_transaction(self) -> bool:
        return self._raw is not None and self._raw.in_transaction

    def _conn(self):
        raw = self._raw
        if raw is None:
            raise TurnLogRefusal('connection_closed')
        return raw

    def execute(self, sql: str, params=()):
        return self._conn().execute(sql, params)

    def set_trace_callback(self, fn) -> None:
        self._conn().set_trace_callback(fn)

    def close(self) -> None:
        with self._lock:
            raw, self._raw = self._raw, None
        with _OPEN_LOCK:
            _OPEN.discard(self)
        if raw is not None:
            raw.close()


def _reader_uri(path: str) -> str:
    text = os.path.abspath(path).replace(os.sep, '/')
    if re.match(r'[A-Za-z]:', text):
        text = '/' + text
    quoted = ''.join(char if char in _URI_KEPT else ''.join(f'%{byte:02X}' for byte in char.encode('utf-8'))
                     for char in text)
    return 'file://' + quoted + '?mode=ro'


def _open_conn(path, *, readonly: bool = False) -> _Handle:
    """THE one place a SQLite connection is made: registered in ``_OPEN`` before it is returned."""
    path = os.path.abspath(os.fspath(path))
    if readonly:
        raw = sqlite3.connect(_reader_uri(path), uri=True, isolation_level=None, check_same_thread=False,
                              timeout=_BUSY_MS / 1000)
    else:
        raw = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=_BUSY_MS / 1000)
    handle = _Handle(raw, path, readonly)
    with _OPEN_LOCK:
        _OPEN.add(handle)
    try:
        raw.execute(f'PRAGMA busy_timeout={_BUSY_MS}')
        if readonly:
            raw.execute('PRAGMA query_only=ON')
    except BaseException:
        handle.close()
        raise
    return handle


def _fatal(exc: BaseException) -> bool:
    code = getattr(exc, 'sqlite_errorcode', None)
    return isinstance(exc, sqlite3.Error) and code is not None and (code & 0xFF) in (8, 10, 11, 14, 15, 26)


# ------------------------------------------------------------------------------------------ files


def _make_parents(folder: str) -> None:
    """Make each missing parent folder on its own, top-down (BS-14: no ``parents=True`` with a mode, which
    would leave the intermediate folders to the umask while seeming to set them)."""
    missing = []
    while folder and not os.path.isdir(folder):
        missing.append(folder)
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    for item in reversed(missing):
        try:
            os.mkdir(item, 0o700)
        except FileExistsError:
            if not os.path.isdir(item):
                raise


def _header_application_id(path: str):
    """None for a missing or empty file; else the application_id in the SQLite header (read only)."""
    try:
        with open(path, 'rb') as handle:
            head = handle.read(100)
    except FileNotFoundError:
        return None
    if not head:
        return None
    if len(head) < 100 or not head.startswith(b'SQLite format 3\x00'):
        raise TurnLogRefusal('not_a_turn_log')
    return int.from_bytes(head[68:72], 'big')


def _take_lock(path: str) -> int:
    if fcntl is None and msvcrt is None:
        raise TurnLogRefusal('file_lock_unsupported')
    try:
        st = os.lstat(path)
        if os.path.islink(path) or (getattr(st, 'st_file_attributes', 0) & 0x400):
            raise TurnLogRefusal('not_a_turn_log')
    except FileNotFoundError:
        pass
    flags = (os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
             | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOINHERIT', 0))
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        if _S._is_nofollow_errno(exc.errno):
            raise TurnLogRefusal('not_a_turn_log') from None
        raise
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    except OSError:
        os.close(fd)
        raise TurnLogRefusal('turnlog_in_use') from None
    except BaseException:
        os.close(fd)
        raise
    return fd


def _drop_lock(fd: int) -> None:
    try:
        if fcntl is None and msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


# --------------------------------------------------------------------------------------- the state

_initial_state = _S._initial_state
_fold = _S._fold
_rollback_state = _S._rollback_state
_state_refs = _S._state_refs
_copy_state = _S._copy_state


def _check_state(state) -> None:
    _S._check_state(state, TurnLogRefusal)


# ------------------------------------------------------------------------------------- public kinds

EffectTicket = _S.EffectTicket
EffectTicket._refusal_cls = TurnLogRefusal


def _settle_all(tickets) -> None:
    _S._settle_all(tickets, TurnLogRefusal)


class Resumed(NamedTuple):
    seq: int
    digest: bytes
    state: dict
    statements: int
    rows: int


class _Prepared(NamedTuple):
    turn_id: str
    body: dict            # kind, payload, refs: what a retry is compared on
    body_bytes: bytes
    blobs: tuple          # (digest bytes, data bytes)


class _Request:
    __slots__ = ('op', 'items', 'tickets', 'full', 'done', 'result', 'error')

    def __init__(self, op: str, items=(), tickets=(), full: bool = False) -> None:
        self.op, self.items, self.tickets, self.full = op, items, tickets, full
        self.done = threading.Event()
        self.result = None
        self.error: BaseException | None = None


class _Counter:
    __slots__ = ('statements', 'rows')

    def __init__(self) -> None:
        self.statements = self.rows = 0

    def trace(self, _statement) -> None:
        self.statements += 1


def _timestamp(seconds: float) -> str:
    whole = int(seconds * 1000)
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(whole // 1000)) + '.%03dZ' % (whole % 1000)


# ------------------------------------------------------------------------------------------ the log


class TurnLog:
    """One turn log file, one writer thread with one writer connection, one writer process (file lock)."""

    def __init__(self, path, *, k: int = 9, inline_threshold: int = 4096, codec: str = 'zlib',
                 synchronous: str = 'FULL', clock: Callable[[], float] | None = None) -> None:
        if not isinstance(k, int) or isinstance(k, bool) or k < 1:
            raise TurnLogRefusal('k_invalid')
        if not isinstance(inline_threshold, int) or isinstance(inline_threshold, bool) or inline_threshold < 1:
            raise TurnLogRefusal('inline_threshold_invalid')
        if codec not in _CODECS:
            raise TurnLogRefusal('codec_unknown')
        if synchronous not in _SYNC:
            raise TurnLogRefusal('synchronous_invalid')
        self._path = os.path.abspath(os.fspath(path))
        self._k, self._threshold, self._codec = k, inline_threshold, _CODECS[codec]
        self._default_level = _SYNC[synchronous]
        self._clock = clock if clock is not None else time.time
        self._cond = threading.Condition(threading.Lock())
        self._queue: list = []
        self._closing = self._closed = False
        self._writer_error: TurnLogRefusal | None = None
        self._writer_cause: BaseException | None = None
        self._fault: str | None = None
        self._readers: set = set()
        self._active_readers = 0
        self._trace_lock = threading.Lock()
        self.commit_trace: list = []
        self._conn: _Handle | None = None
        self._lock_fd: int | None = None
        self._writer: threading.Thread | None = None
        self._close_lock = threading.Lock()
        if D.sqlite_wal_affected(sqlite3.sqlite_version):
            raise TurnLogRefusal(D.SQLITE_WAL_BUG)
        _make_parents(os.path.dirname(self._path))
        application = _header_application_id(self._path)
        if application not in (None, 0, APPLICATION_ID):
            raise TurnLogRefusal('not_a_turn_log')      # refused before any file beside it is made or locked
        self._lock_fd = _take_lock(self._path + '.lock')
        try:
            self._conn = self._open_writer()
            seq, digest, state = self._load(self._conn, _Counter(), materialize=False)[:3]
            self._head, self._state = (seq, digest), state
            self._open_map = {tid: idx for idx, tid in enumerate(state['open_approvals'])}
            self._writer = threading.Thread(target=self._write_loop, name='turnlog-writer', daemon=True)
            self._writer.start()
        except BaseException:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
            _drop_lock(self._lock_fd)
            self._lock_fd = None
            raise

    # -- opening

    def _open_writer(self) -> _Handle:
        if not os.path.exists(self._path):
            fd = os.open(self._path, os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
            os.close(fd)
        conn = _open_conn(self._path)
        try:
            application = conn.execute('PRAGMA application_id').fetchone()[0]
            version = conn.execute('PRAGMA user_version').fetchone()[0]
            names = conn.execute('SELECT count(*) FROM sqlite_master').fetchone()[0]
            fresh = application == 0 and version == 0 and names == 0
            if not fresh:
                if application != APPLICATION_ID:
                    raise TurnLogRefusal('not_a_turn_log')
                if version != SCHEMA_VERSION:
                    raise TurnLogRefusal('turnlog_schema_unexpected')
            else:
                conn.execute(f'PRAGMA page_size={_PAGE_SIZE}')
            if conn.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
                raise TurnLogRefusal('wal_not_available')
            conn.execute('PRAGMA trusted_schema=OFF')
            conn.execute('PRAGMA recursive_triggers=ON')
            self._set_level(conn, self._default_level)
            if fresh:
                conn.execute('BEGIN IMMEDIATE')
                try:
                    for statement in _DDL:
                        conn.execute(statement)
                    config = (('format', 'TBW1'), ('k', str(self._k)), ('inline_threshold', str(self._threshold)))
                    for key, value in config:
                        conn.execute('INSERT INTO config (key, value) VALUES (?, ?)', (key, value))
                    conn.execute(f'PRAGMA application_id={APPLICATION_ID}')
                    conn.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
                    conn.execute('COMMIT')
                except BaseException:
                    if conn.in_transaction:
                        conn.execute('ROLLBACK')
                    raise
        except BaseException:
            conn.close()
            raise
        return conn

    @staticmethod
    def _set_level(conn: _Handle, level: int) -> int:
        conn.execute(f'PRAGMA synchronous={level}')
        read = conn.execute('PRAGMA synchronous').fetchone()[0]
        if read != level:
            raise TurnLogRefusal('synchronous_not_set')
        return read

    # -- what it is

    @property
    def path(self) -> str:
        return self._path

    @property
    def fault(self) -> str | None:
        return self._fault

    @property
    def head(self) -> tuple:
        """(seq, digest) of the last committed turn."""
        return self._head

    def _trip(self, why: str) -> None:
        with self._cond:
            if self._fault is None:
                self._fault = why

    def _check_latch(self) -> None:
        if self._fault is not None:
            raise TurnLogRefusal(f'fault_latched:{self._fault}')

    def _record(self, what: str, first, last, level: int) -> None:
        with self._trace_lock:
            self.commit_trace.append((what, first, last, level))

    # hooks: no-ops here; a test or a crash child replaces them on the instance
    def _at(self, point: str) -> None:
        return None

    def _before_commit(self) -> None:
        return None

    def _after_commit(self) -> None:
        return None

    # -- appending

    def _owned(self, turn) -> dict:
        """The turn checked as a record and read back from its canonical text: the reference of ``_W.owned``."""
        if not isinstance(turn, dict):
            raise TurnLogRefusal('turn_not_an_object')
        if any(not isinstance(key, str) for key in turn):
            raise TurnLogRefusal('key_not_text')
        unknown, missing = set(turn) - _TURN_KEYS, _TURN_KEYS - set(turn)
        if unknown:
            raise TurnLogRefusal('unknown_field:' + sorted(unknown)[0])
        if missing:
            raise TurnLogRefusal('missing_field:' + sorted(missing)[0])
        try:
            C.validate_record(dict(turn, seq=1, at='2000-01-01T00:00:00.000Z', refs={}))
            return C._strict_loads(C.canonical(turn))
        except (C.TurnFrameError, ValueError, TypeError, RecursionError) as exc:
            raise TurnLogRefusal(getattr(exc, 'reason', 'turn_invalid')) from None

    def _prepare(self, turn) -> _Prepared:
        turn = (plain := _W.owned(turn)) or self._owned(turn)   # plain: None for a refusal or an unusual type
        turn_id, inline, refs, blobs = turn['turn_id'], {}, {}, []
        for name, value in turn['payload'].items():
            big = isinstance(value, str) and len(value.encode('utf-8')) >= self._threshold
            if big and not (turn['kind'] == 'approval.close' and name == 'approval'):
                data = value.encode('utf-8')
                digest = hashlib.sha256(data).digest()
                refs[name] = {'sha256': digest.hex(), 'size': len(data)}
                blobs.append((digest, data))
            else:
                inline[name] = value
        body = {'kind': turn['kind'], 'payload': inline, 'refs': refs}
        try:
            if plain is None:                   # ``owned`` has checked all of it, the size of each text included
                C.validate_record(dict(body, seq=1, turn_id=turn_id, at='2000-01-01T00:00:00.000Z'))
        except C.TurnFrameError as exc:
            raise TurnLogRefusal(exc.reason) from None
        return _Prepared(turn_id, body, _W.canonical(body), tuple(blobs))

    def append_turn(self, turn, *, ticket: EffectTicket | None = None) -> int:
        """Append one turn (``turn_id``, ``kind``, ``payload``); returns its seq. A retry of a kept turn_id with
        the same body returns the kept seq."""
        return self.append_turns([turn], tickets=None if ticket is None else [ticket])[0]

    def append_turns(self, turns, *, tickets=None) -> list:
        """Append the turns in ONE transaction (one group); returns their seqs in order. ``tickets``, when
        given, has one entry (an ``EffectTicket`` or None) per turn; a ticket is only for an effect."""
        turns = list(turns)
        if not turns:
            raise TurnLogRefusal('no_turns')
        tickets = [None] * len(turns) if tickets is None else list(tickets)
        if len(tickets) != len(turns):
            raise TurnLogRefusal('tickets_do_not_match_turns')
        items = tuple(self._prepare(turn) for turn in turns)
        for item, ticket in zip(items, tickets):
            if ticket is not None and (not isinstance(ticket, EffectTicket) or item.body['kind'] != 'effect'):
                raise TurnLogRefusal('ticket_requires_effect')
        full = any(item.body['kind'] in _UPGRADE_KINDS for item in items)
        return self._submit(_Request('append', items, tuple(tickets), full))

    def gc(self, *, retain: int = 2) -> dict:
        """Mark the blobs reachable from the retained snapshots and the turns after the oldest of them (the
        current state is among them), drop older snapshots, sweep the rest; under ``synchronous=FULL``."""
        if not isinstance(retain, int) or isinstance(retain, bool) or retain < 1:
            raise TurnLogRefusal('retain_invalid')
        return self._submit(_Request('gc', retain, (), True))

    def _submit(self, request: _Request):
        if self._writer is not None and threading.current_thread() is self._writer:
            raise TurnLogRefusal('submit_from_writer_thread')
        with self._cond:
            if self._writer_error is not None:
                fresh = TurnLogRefusal(self._writer_error.reason)
                fresh.__cause__ = self._writer_cause
                raise fresh
            if self._closing:
                raise TurnLogRefusal('turnlog_closed')
            self._queue.append(request)
            self._cond.notify_all()
        request.done.wait()
        if request.error is not None:
            raise request.error
        return request.result

    # -- the writer thread

    def _write_loop(self) -> None:
        while True:
            with self._cond:
                while not self._queue and not self._closing:
                    self._cond.wait()
                if not self._queue:
                    return
                if self._queue[0].op != 'append':
                    group = [self._queue.pop(0)]
                else:
                    count = 0
                    while count < len(self._queue) and count < _GROUP_MAX and self._queue[count].op == 'append':
                        count += 1
                    group, self._queue[:count] = self._queue[:count], []
            try:
                if group[0].op == 'gc':
                    self._run_gc(group[0])
                else:
                    self._commit_group(group)
            except BaseException as exc:            # never leave a caller waiting
                with self._cond:
                    refusal = TurnLogRefusal('writer_unavailable')
                    refusal.__cause__ = exc
                    self._writer_error = refusal
                    self._writer_cause = exc
                    pending, self._queue = group + self._queue, []
                    for request in pending:
                        if not request.done.is_set():
                            err = TurnLogRefusal('writer_unavailable')
                            err.__cause__ = exc
                            request.error = err if request.error is None else request.error
                            request.done.set()
                    self._cond.notify_all()
                return

    def _fail_group(self, group, exc: BaseException) -> None:
        for request in group:
            request.error = exc
            request.done.set()

    def _rollback(self) -> None:
        conn = self._conn
        if conn.in_transaction:
            try:
                conn.execute('ROLLBACK')
            except sqlite3.Error:
                self._trip('rollback_failed')

    def _commit_group(self, group: list) -> None:
        try:
            self._check_latch()
        except TurnLogRefusal as exc:
            self._fail_group(group, exc)
            return
        conn = self._conn
        upgrade = self._default_level != _SYNC['FULL'] and any(request.full for request in group)
        level = _SYNC['FULL'] if upgrade else self._default_level
        seq, digest = self._head
        tent = {'seq': seq, 'digest': digest, 'state': self._state}
        group_undo: list = []
        accepted, tickets = [], []
        try:
            read = self._set_level(conn, level)
            conn.execute('BEGIN IMMEDIATE')
            for request in group:
                saved_seq, saved_digest, mark = tent['seq'], tent['digest'], len(group_undo)
                conn.execute('SAVEPOINT request')
                try:
                    seqs = self._apply(conn, request.items, tent, group_undo)
                except (TurnLogRefusal, C.TurnFrameError, sqlite3.IntegrityError, ValueError, TypeError) as exc:
                    if _fatal(exc):
                        raise
                    conn.execute('ROLLBACK TO request')
                    conn.execute('RELEASE request')
                    _rollback_state(tent['state'], self._open_map, group_undo[mark:])
                    del group_undo[mark:]
                    tent['seq'], tent['digest'] = saved_seq, saved_digest
                    request.error = exc
                    continue
                conn.execute('RELEASE request')
                request.result = seqs
                accepted.append(request)
                tickets.extend((ticket, seq) for ticket, seq in zip(request.tickets, seqs) if ticket is not None)
            self._before_commit()
            with self._cond:
                self._check_latch()
                conn.execute('COMMIT')    # the group is durable from here on
                self._head = (tent['seq'], tent['digest'])
        except BaseException as exc:
            self._rollback()
            _rollback_state(tent['state'], self._open_map, group_undo)
            if isinstance(exc, _StoreCorrupt):
                self._trip(f'writer:{exc.reason}')
                refusal = TurnLogRefusal(exc.reason)
            else:
                self._trip('commit_failed' if not _fatal(exc) else 'store_fault')
                if isinstance(exc, TurnLogRefusal) and exc.reason.startswith('fault_latched:'):
                    refusal = exc
                else:
                    refusal = TurnLogRefusal('commit_failed')
                    refusal.__cause__ = exc
            for request in accepted:
                request.result = None
            for request in group:
                if request.error is None:
                    request.error = refusal
                request.done.set()
            if not isinstance(exc, Exception):
                raise
            return
        _settle_all(tickets)
        seqs = [seq for request in accepted for seq in request.result]
        self._record('append', min(seqs) if seqs else None, max(seqs) if seqs else None, read)
        try:
            self._after_commit()
        except Exception as exc:                    # noqa: BLE001 - the answer was lost, not the commit
            for request in accepted:
                request.error = exc
        for request in group:
            request.done.set()

    def _prev_digest(self, conn, seq: int) -> bytes:
        if seq == 1:
            return C.GENESIS
        rows = conn.execute('SELECT digest FROM turns WHERE seq = ?', (seq - 1,)).fetchall()
        if not rows:
            raise TurnLogRefusal('chain_gap')
        return bytes(rows[0][0])

    def _apply(self, conn, items, tent: dict, undo: list | None = None) -> list:
        seqs = []
        for index, item in enumerate(items):
            rows = conn.execute('SELECT seq, frame, digest FROM turns WHERE turn_id = ?', (item.turn_id,)).fetchall()
            existing = rows[0] if rows else None
            if existing is not None:
                row_seq, frame, row_digest = existing
                try:
                    prev = self._prev_digest(conn, row_seq)
                    kept = self._checked(row_seq, item.turn_id, frame, row_digest, prev, row_seq)
                except (TurnLogRefusal, C.TurnFrameError, TypeError, ValueError) as exc:
                    raise _StoreCorrupt(getattr(exc, 'reason', 'frame_row_corrupt')) from None
                kept_body = {'kind': kept['kind'], 'payload': kept['payload'], 'refs': kept['refs']}
                if C.canonical(kept_body) != item.body_bytes:
                    raise TurnConflict('turn_id_conflict')
                for digest, data in item.blobs:
                    eb = conn.execute('SELECT bytes FROM blobs WHERE digest = ?', (digest,)).fetchone()
                    if eb is not None and bytes(eb[0]) != data:
                        raise _StoreCorrupt('blob_digest_mismatch')
                seqs.append(row_seq)
                continue
            seq = tent['seq'] + 1
            for digest, data in item.blobs:
                existing_blob = conn.execute('SELECT bytes FROM blobs WHERE digest = ?', (digest,)).fetchone()
                if existing_blob is not None:
                    if bytes(existing_blob[0]) != data:
                        raise _StoreCorrupt('blob_digest_mismatch')
                else:
                    conn.execute('INSERT INTO blobs (digest, bytes) VALUES (?, ?)', (digest, data))
                conn.execute('INSERT INTO refcounts (digest, count) VALUES (?, 1) '
                             'ON CONFLICT (digest) DO UPDATE SET count = count + 1', (digest,))
                self._at('blob_staged')
            record = dict(item.body, seq=seq, turn_id=item.turn_id, at=_timestamp(self._clock()))
            frame = C.encode_frame(record, tent['digest'], self._codec)
            digest = C.frame_digest(frame)
            conn.execute('INSERT INTO turns (seq, turn_id, frame, digest) VALUES (?, ?, ?, ?)',
                         (seq, item.turn_id, frame, digest))
            tent['seq'], tent['digest'] = seq, digest
            _fold(tent['state'], record, open_map=self._open_map, undo=undo)
            seqs.append(seq)
            if seq % self._k == 0:
                self._write_snapshot(conn, seq, digest, tent['state'], self._open_map)
            if index == 1:
                self._at('group_partial')
        return seqs

    def _write_snapshot(self, conn, seq: int, digest: bytes, state: dict, open_map: dict | None = None) -> None:
        snap_state = state if open_map is None else {**state, 'open_approvals': list(open_map)}
        text = C.canonical({'head': digest.hex(), 'state': snap_state})
        if len(text) > _SNAPSHOT_MAX:
            raise TurnLogRefusal('snapshot_too_large')
        refs = json.dumps(_state_refs(state), separators=(',', ':'))
        conn.execute('INSERT INTO snapshot (seq, state, blob_digests) VALUES (?, ?, ?)',
                     (seq, zlib.compress(text, 6), refs))

    # -- reading

    def _reader_enter(self) -> _Handle:
        with self._cond:
            if self._closing:
                raise TurnLogRefusal('turnlog_closed')
            self._active_readers += 1
        try:
            conn = _open_conn(self._path, readonly=True)
        except BaseException:
            self._reader_exit(None)
            raise
        with self._cond:
            self._readers.add(conn)
        return conn

    def _reader_exit(self, conn) -> None:
        try:
            if conn is not None:
                conn.close()
        finally:
            with self._cond:
                self._readers.discard(conn)
                self._active_readers -= 1
                self._cond.notify_all()

    def _rows(self, conn, counter: _Counter, sql: str, params=()) -> list:
        rows = conn.execute(sql, params).fetchall()
        counter.rows += len(rows)
        return rows

    def _latest_snapshot(self, conn, counter: _Counter):
        rows = self._rows(conn, counter, 'SELECT seq, state, blob_digests FROM snapshot ORDER BY seq DESC LIMIT 1')
        return rows[0] if rows else None

    def _blob(self, conn, counter: _Counter, hexdigest: str) -> bytes:
        rows = self._rows(conn, counter, 'SELECT bytes FROM blobs WHERE digest = ?', (bytes.fromhex(hexdigest),))
        if not rows:
            return None
        data = bytes(rows[0][0])
        if hashlib.sha256(data).hexdigest() != hexdigest:
            raise TurnLogRefusal('blob_digest_mismatch')
        return data

    def _load_blobs(self, conn, counter: _Counter, digests) -> dict:
        loaded = {}
        for hexdigest in digests:
            data = self._blob(conn, counter, hexdigest)
            if data is None:
                raise TurnLogRefusal('snapshot_blob_missing')
            loaded[hexdigest] = data
        return loaded

    def _check_config(self, conn, counter: _Counter) -> None:
        config = dict(self._rows(conn, counter, 'SELECT key, value FROM config'))
        if config.get('format') != 'TBW1':
            raise TurnLogRefusal('not_a_turn_log')
        if config.get('k') != str(self._k) or config.get('inline_threshold') != str(self._threshold):
            raise TurnLogRefusal('config_mismatch')

    def _decode_snapshot(self, raw) -> dict:
        inflater = zlib.decompressobj()
        try:
            text = inflater.decompress(bytes(raw), _SNAPSHOT_MAX + 1)
        except zlib.error:
            raise TurnLogRefusal('snapshot_corrupt') from None
        if not inflater.eof or inflater.unused_data or len(text) > _SNAPSHOT_MAX:
            raise TurnLogRefusal('snapshot_corrupt')
        try:
            obj = C._strict_loads(text)
        except (C.TurnFrameError, RecursionError):
            raise TurnLogRefusal('snapshot_corrupt') from None
        if not isinstance(obj, dict) or set(obj) != {'head', 'state'} or not isinstance(obj['head'], str):
            raise TurnLogRefusal('snapshot_corrupt')
        _check_state(obj['state'])
        return obj

    @staticmethod
    def _parse_snapshot_refs(digests_text) -> list:
        if not isinstance(digests_text, str):
            raise TurnLogRefusal('snapshot_refs_corrupt')
        try:
            digests = json.loads(digests_text)
        except (ValueError, TypeError, RecursionError):
            raise TurnLogRefusal('snapshot_refs_corrupt') from None
        if not isinstance(digests, list) or not all(isinstance(d, str) for d in digests):
            raise TurnLogRefusal('snapshot_refs_corrupt')
        return digests

    def _load(self, conn, counter: _Counter, *, materialize: bool) -> tuple:
        """(seq, digest, stored state, loaded blobs): the latest snapshot, its blobs (when materializing) and the
        turns after it, every link of that tail checked."""
        self._check_config(conn, counter)
        loaded = {}
        snap = self._latest_snapshot(conn, counter)
        if snap is not None:
            snap_seq, raw_state, digests_text = snap
            obj = self._decode_snapshot(raw_state)
            head = self._rows(conn, counter, 'SELECT digest FROM turns WHERE seq = ?', (snap_seq,))
            if not head or bytes(head[0][0]).hex() != obj['head']:
                raise TurnLogRefusal('snapshot_head_mismatch')
            digests = self._parse_snapshot_refs(digests_text)
            if digests != _state_refs(obj['state']):
                raise TurnLogRefusal('snapshot_refs_mismatch')
            if materialize:
                loaded = self._load_blobs(conn, counter, digests)
            seq, prev, state = snap_seq, bytes(head[0][0]), obj['state']
        else:
            seq, prev, state = 0, C.GENESIS, _initial_state()
        tail = self._rows(conn, counter, 'SELECT seq, turn_id, frame, digest FROM turns WHERE seq > ? ORDER BY seq',
                          (seq,))
        tail_blobs = {}
        open_map = {tid: idx for idx, tid in enumerate(state['open_approvals'])}
        for row_seq, turn_id, frame, digest in tail:
            record = self._checked(row_seq, turn_id, frame, digest, prev, seq + 1)
            if materialize:
                for ref in record['refs'].values():
                    sha = ref['sha256']
                    if sha not in loaded and sha not in tail_blobs:
                        data = self._blob(conn, counter, sha)
                        if data is None:
                            raise TurnLogRefusal('tail_blob_missing')
                        tail_blobs[sha] = data
            _fold(state, record, open_map=open_map)
            seq, prev = row_seq, bytes(digest)
        state['open_approvals'] = list(open_map)
        if state['count'] != seq:
            raise TurnLogRefusal('state_count_mismatch')
        loaded.update(tail_blobs)
        return seq, prev, state, loaded

    @staticmethod
    def _checked(row_seq, turn_id, frame, digest, prev: bytes, expected_seq: int) -> dict:
        if row_seq != expected_seq:
            raise TurnLogRefusal('chain_gap')
        try:
            record = C.decode_frame(frame, prev)
        except C.TurnFrameError as exc:
            raise TurnLogRefusal('frame_refused:' + exc.reason) from None
        if C.frame_digest(bytes(frame)) != bytes(digest):
            raise TurnLogRefusal('frame_digest_mismatch')
        if record['seq'] != row_seq or record['turn_id'] != turn_id:
            raise TurnLogRefusal('frame_row_mismatch')
        return record

    @staticmethod
    def _materialize(state: dict, loaded: dict) -> dict:
        latest = {}
        for name, entry in state['latest'].items():
            if 'v' in entry:
                latest[name] = entry['v']
                continue
            data = loaded.get(entry['ref']['sha256'])
            if data is None:
                raise TurnLogRefusal('snapshot_blob_missing')
            latest[name] = data.decode('utf-8')
        return {'count': state['count'], 'kinds': dict(state['kinds']), 'latest': latest,
                'open_approvals': list(state['open_approvals'])}

    def _reading(self, work):
        """Run ``work(conn, counter)`` on a fresh read-only connection, closed in this thread in ``finally``; a
        refusal of the file's content trips the fault latch."""
        conn = self._reader_enter()
        counter = _Counter()
        try:
            conn.set_trace_callback(counter.trace)
            conn.execute('BEGIN')              # one read transaction: every statement sees the same commit
            try:
                return work(conn, counter)
            except TurnLogRefusal as exc:
                if exc.reason not in ('turnlog_closed', 'config_mismatch', 'turn_not_found', 'blob_collected'):
                    self._trip('reader:' + exc.reason)
                raise
            except sqlite3.Error as exc:
                if _fatal(exc):
                    self._trip('reader:store_fault')
                raise
        finally:
            try:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')   # a read transaction: nothing to keep
            except sqlite3.Error:
                pass
            finally:
                self._reader_exit(conn)

    def resume(self) -> Resumed:
        """Cold resume on a read-only connection of its own: the latest snapshot, its blobs, the tail."""
        def work(conn, counter):
            seq, digest, state, loaded = self._load(conn, counter, materialize=True)
            state = self._materialize(state, loaded)
            conn.set_trace_callback(None)
            return Resumed(seq, digest, state, counter.statements, counter.rows)
        return self._reading(work)

    def verify(self) -> int:
        """The full scan: every frame from genesis, every link, every snapshot's state and live blobs."""
        min_seq = self._head[0]
        def work(conn, counter):
            self._check_config(conn, counter)
            snaps = {s: (r, rt) for s, r, rt in conn.execute('SELECT seq, state, blob_digests FROM snapshot')}
            h_rows = conn.execute("SELECT value FROM config WHERE key = 'gc_horizon'").fetchall()
            try:
                horizon = int(h_rows[0][0]) if h_rows else 0
            except ValueError:
                raise TurnLogRefusal('config_corrupt') from None
            if horizon > 0 and horizon not in snaps: raise TurnLogRefusal('snapshot_missing')
            prev, seq, state, open_map, checked_blobs = C.GENESIS, 0, _initial_state(), {}, set()
            for row_seq, turn_id, frame, digest in conn.execute(
                    'SELECT seq, turn_id, frame, digest FROM turns ORDER BY seq'):
                record = self._checked(row_seq, turn_id, frame, digest, prev, seq + 1)
                seq, prev = row_seq, bytes(digest)
                _fold(state, record, open_map=open_map)
                if seq > horizon:
                    for ref in record['refs'].values():
                        sha = ref['sha256']
                        if sha not in checked_blobs:
                            if self._blob(conn, counter, sha) is None: raise TurnLogRefusal('tail_blob_missing')
                            checked_blobs.add(sha)
                if seq in snaps:
                    raw_state, refs_text = snaps.pop(seq)
                    obj = self._decode_snapshot(raw_state)
                    if prev.hex() != obj['head']: raise TurnLogRefusal('snapshot_head_mismatch')
                    refs = self._parse_snapshot_refs(refs_text)
                    if refs != _state_refs(obj['state']): raise TurnLogRefusal('snapshot_refs_mismatch')
                    if C.canonical(obj['state']) != C.canonical({**state, 'open_approvals': list(open_map)}):
                        raise TurnLogRefusal('snapshot_state_mismatch')
                    for sha in refs:
                        if sha not in checked_blobs:
                            if self._blob(conn, counter, sha) is None: raise TurnLogRefusal('snapshot_blob_missing')
                            checked_blobs.add(sha)
            if snaps: raise TurnLogRefusal('snapshot_head_mismatch')
            if seq < min_seq: raise TurnLogRefusal('chain_truncated')
            return seq
        return self._reading(work)

    def read_turn(self, seq: int) -> dict:
        """One turn's record with its side-blob texts put back into its payload."""
        if type(seq) is not int or not 0 <= seq <= (1 << 63) - 1: raise TurnLogRefusal('seq_invalid')
        def work(conn, counter):
            rows = self._rows(conn, counter, 'SELECT seq, turn_id, frame, digest FROM turns WHERE seq = ?', (seq,))
            if not rows: raise TurnLogRefusal('turn_not_found')
            record = self._checked(*rows[0], self._prev_digest(conn, seq), seq)
            payload = dict(record['payload'])
            for name, ref in record['refs'].items():
                data = self._blob(conn, counter, ref['sha256'])
                if data is None:
                    horizon = self._rows(conn, counter, "SELECT value FROM config WHERE key = 'gc_horizon'")
                    if horizon and seq <= int(horizon[0][0]):
                        raise TurnLogRefusal('blob_collected')
                    raise TurnLogRefusal('blob_missing')
                payload[name] = data.decode('utf-8')
            return dict(record, payload=payload)
        return self._reading(work)

    # -- collection

    def _run_gc(self, request: _Request) -> None:
        try:
            self._check_latch()
        except TurnLogRefusal as exc:
            self._fail_group([request], exc)
            return
        conn, retain = self._conn, request.items
        try:
            read = self._set_level(conn, _SYNC['FULL'])
            conn.execute('BEGIN IMMEDIATE')
            snaps = conn.execute('SELECT seq, state, blob_digests FROM snapshot ORDER BY seq DESC').fetchall()
            kept, dropped = snaps[:retain], snaps[retain:]
            horizon = kept[-1][0] if kept else 0
            reachable, kept_states = set(), {}
            for snap_seq, raw_state, digests_text in kept:
                obj = self._decode_snapshot(raw_state)
                head = conn.execute('SELECT digest FROM turns WHERE seq = ?', (snap_seq,)).fetchall()
                if not head or bytes(head[0][0]).hex() != obj['head']:
                    raise TurnLogRefusal('snapshot_head_mismatch')
                digests = self._parse_snapshot_refs(digests_text)
                if digests != _state_refs(obj['state']):
                    raise TurnLogRefusal('snapshot_refs_mismatch')
                kept_states[snap_seq] = obj['state']
                reachable.update(digests)
            chk_state, chk_open, prev, expected = _initial_state(), {}, C.GENESIS, 1
            for row_seq, turn_id, frame, digest in conn.execute(
                    'SELECT seq, turn_id, frame, digest FROM turns ORDER BY seq').fetchall():
                record = self._checked(row_seq, turn_id, frame, digest, prev, expected)
                if row_seq > horizon:
                    reachable.update(ref['sha256'] for ref in record['refs'].values())
                _fold(chk_state, record, open_map=chk_open)
                if row_seq in kept_states and C.canonical(kept_states[row_seq]) != C.canonical({**chk_state, 'open_approvals': list(chk_open)}):
                    raise TurnLogRefusal('snapshot_state_mismatch')
                prev, expected = bytes(digest), row_seq + 1
            if kept_states and C.canonical({**chk_state, 'open_approvals': list(chk_open)}) != C.canonical({**self._state, 'open_approvals': list(self._open_map)}):
                raise TurnLogRefusal('snapshot_state_mismatch')
            for snap_seq, _raw_state, _digests in dropped:
                conn.execute('DELETE FROM snapshot WHERE seq = ?', (snap_seq,))
            swept = 0
            for (digest,) in conn.execute('SELECT digest FROM blobs ORDER BY digest').fetchall():
                if bytes(digest).hex() not in reachable:
                    conn.execute('DELETE FROM blobs WHERE digest = ?', (digest,))
                    swept += 1
                    self._at('sweep_partial')
            conn.execute("INSERT INTO config (key, value) VALUES ('gc_horizon', ?) "
                         'ON CONFLICT (key) DO UPDATE SET value = excluded.value', (str(horizon),))
            kept_blobs = conn.execute('SELECT count(*) FROM blobs').fetchone()[0]
            self._before_commit()
            with self._cond:
                self._check_latch()
                conn.execute('COMMIT')
        except BaseException as exc:
            self._rollback()
            self._trip('gc_failed' if not _fatal(exc) else 'store_fault')
            self._set_level_quietly(conn, self._default_level)
            if isinstance(exc, TurnLogRefusal) and exc.reason.startswith('fault_latched:'):
                refusal = exc
            else:
                refusal = TurnLogRefusal('gc_failed')
                refusal.__cause__ = exc
            self._fail_group([request], refusal)
            if not isinstance(exc, Exception):
                raise
            return
        self._record('gc', None, None, read)
        self._set_level_quietly(conn, self._default_level)
        request.result = {'swept': swept, 'kept': kept_blobs, 'snapshots_dropped': len(dropped), 'horizon': horizon}
        request.done.set()

    def _set_level_quietly(self, conn, level: int) -> None:
        try:
            self._set_level(conn, level)
        except (sqlite3.Error, TurnLogRefusal):
            self._trip('synchronous_not_set')

    # -- closing

    def close(self) -> None:
        """Refuse new work, join the writer, wait for readers in flight, checkpoint (TRUNCATE, FULL) on a clean
        shutdown, close every reader, close the writer, release the file lock last. A second close does
        nothing."""
        if self._writer is not None and threading.current_thread() is self._writer:
            raise TurnLogRefusal('close_from_writer_thread')
        with self._close_lock:
            if self._closed:
                return
            with self._cond:
                self._closing = True
                self._cond.notify_all()
            if self._writer is not None:
                self._writer.join()
            with self._cond:
                while self._active_readers:
                    self._cond.wait()
                readers = list(self._readers)
                self._readers.clear()
            try:
                if self._fault is None and self._conn is not None:
                    try:
                        read = self._set_level(self._conn, _SYNC['FULL'])
                        busy = self._conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]
                        self._record('close', None, None, read)
                        if busy:
                            self._trip('checkpoint_busy')
                    except (sqlite3.Error, TurnLogRefusal):
                        self._trip('checkpoint_failed')
            finally:
                try:
                    for reader in readers:
                        reader.close()
                finally:
                    try:
                        if self._conn is not None:
                            self._conn.close()
                            self._conn = None
                    finally:
                        if self._lock_fd is not None:
                            fd, self._lock_fd = self._lock_fd, None
                            _drop_lock(fd)
                        self._closed = True
