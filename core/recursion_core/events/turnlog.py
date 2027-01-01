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

from recursion_core.events import _turnlog_replay as _replay, _turnlog_storage as _storage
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


# Helpers resolve shared bindings through events.turnlog at call time, including the handle registry.
_Handle = _storage._Handle
_reader_uri = _storage._reader_uri
_make_parents = _storage._make_parents
_header_application_id = _storage._header_application_id
_take_lock = _storage._take_lock
_drop_lock = _storage._drop_lock
_Counter = _replay._Counter

# ------------------------------------------------------------------------------- tracked connections

_OPEN_LOCK = threading.Lock()
_OPEN: 'weakref.WeakSet[_Handle]' = weakref.WeakSet()


def open_handles() -> int:
    """How many connections made by ``_open_conn`` are open now."""
    with _OPEN_LOCK:
        return len(_OPEN)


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


def _timestamp(seconds: float) -> str:
    whole = int(seconds * 1000)
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(whole // 1000)) + '.%03dZ' % (whole % 1000)


# ------------------------------------------------------------------------------------------ the log


class TurnLog(_storage.Storage, _replay.Replay):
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
        turn_id, inline, refs, blobs = turn['turn_id'], turn['payload'], {}, []
        for name, value in inline.items():
            big = isinstance(value, str) and len(value.encode('utf-8')) >= self._threshold
            if big and not (turn['kind'] == 'approval.close' and name == 'approval'):
                data = value.encode('utf-8')
                digest = hashlib.sha256(data).digest()
                refs[name] = {'sha256': digest.hex(), 'size': len(data)}
                blobs.append((digest, data))
        if refs:
            inline = {name: value for name, value in inline.items() if name not in refs}
        body = {'kind': turn['kind'], 'payload': inline, 'refs': refs}
        try:
            if plain is None:                   # ``owned`` has checked all of it, the size of each text included
                C.validate_record(dict(body, seq=1, turn_id=turn_id, at='2000-01-01T00:00:00.000Z'))
        except C.TurnFrameError as exc:
            raise TurnLogRefusal(exc.reason) from None
        return _Prepared(turn_id, body, _W.canonical(body), tuple(blobs))

    def _prepare_batch(self, turns):
        """Keep one copy of repeated tool output per request, with a reference for every field."""
        shared = {}
        for turn in turns:
            item = self._prepare(turn)
            if item.blobs:
                blobs = []
                for blob in item.blobs:
                    previous = shared.setdefault(blob[0], blob)
                    # A matching digest alone must never hide a different byte string from the writer.
                    blobs.append(previous if previous == blob else blob)
                item = item._replace(blobs=tuple(blobs))
            yield item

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
        tickets = (None,) * len(turns) if tickets is None else tuple(tickets)
        if len(tickets) != len(turns):
            raise TurnLogRefusal('tickets_do_not_match_turns')
        items = tuple(self._prepare_batch(turns))
        for item, ticket in zip(items, tickets):
            if ticket is not None and (not isinstance(ticket, EffectTicket) or item.body['kind'] != 'effect'):
                raise TurnLogRefusal('ticket_requires_effect')
        full = any(item.body['kind'] in _UPGRADE_KINDS for item in items)
        return self._submit(_Request('append', items, tickets, full))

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

    def _apply(self, conn, items, tent: dict, undo: list | None = None) -> list:
        seqs = []
        for index, item in enumerate(items):
            existing = conn.execute('SELECT seq, frame, digest FROM turns WHERE turn_id = ?',
                                    (item.turn_id,)).fetchone()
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

    # -- reading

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
        open_map = {tid: idx for idx, tid in enumerate(state['open_approvals'])}
        tail = conn.execute('SELECT seq, turn_id, frame, digest FROM turns WHERE seq > ? ORDER BY seq', (seq,))
        try:
            for row_seq, turn_id, frame, digest in tail:
                counter.rows += 1
                record = self._checked(row_seq, turn_id, frame, digest, prev, seq + 1)
                if materialize:
                    for ref in record['refs'].values():
                        sha = ref['sha256']
                        if sha not in loaded:
                            data = self._blob(conn, counter, sha)
                            if data is None:
                                raise TurnLogRefusal('tail_blob_missing')
                            loaded[sha] = data
                _fold(state, record, open_map=open_map)
                seq, prev = row_seq, bytes(digest)
        finally:
            tail.close()
        state['open_approvals'] = list(open_map)
        if state['count'] != seq:
            raise TurnLogRefusal('state_count_mismatch')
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

    def resume(self) -> Resumed:
        """Cold resume on a read-only connection of its own: the latest snapshot, its blobs, the tail."""
        def work(conn, counter):
            seq, digest, state, loaded = self._load(conn, counter, materialize=True)
            state = self._materialize(state, loaded)
            conn.set_trace_callback(None)
            return Resumed(seq, digest, state, counter.statements, counter.rows)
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
            self._mark_turns(conn, horizon, kept_states, reachable)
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
