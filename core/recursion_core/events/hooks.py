"""Lane EVENTS' registrant: the module composition imports.

``register(hooks)`` sets the event store's factory and nothing else. It opens
nothing, starts no thread and reads no state. Session, approval and workspace
methods stay with their own lanes: this module does not register their
handlers. The SESSIONS registrant registers nothing on purpose and is not
touched here.

This module also exposes the live TBW1 turn-log flight-recorder binding
(``open_turnlog``, ``bind_turnlog``, ``turnlog_of``, ``unbind_turnlog``,
``append_flight_turn``, ``encode_flight_frame``, ``decode_flight_frame``) so
causal workspace runs can store zero-truncation turn frames and SHA-256
deduplicated side-blobs on top of ``turnlog`` and ``turn_codec``.
"""

from __future__ import annotations

import os
import re
import weakref

from recursion_core.events import db as events_db
from recursion_core.events import turn_codec, turnlog
from recursion_core.events.db import EventStore, StoreError
from recursion_core.events.turnlog import (
    EffectTicket,
    Resumed,
    TurnConflict,
    TurnLog,
    TurnLogRefusal,
)

__all__ = [
    'EffectTicket',
    'EventStore',
    'Resumed',
    'STORE_FILE',
    'StoreError',
    'TURNLOG_FILE',
    'TurnConflict',
    'TurnLog',
    'TurnLogRefusal',
    'append_flight_turn',
    'bind_turnlog',
    'decode_flight_frame',
    'encode_flight_frame',
    'open_store',
    'open_turnlog',
    'register',
    'turnlog_of',
    'unbind_turnlog',
]

STORE_FILE = 'events.sqlite3'
TURNLOG_FILE = 'flight_turns.tbw1.sqlite3'
_SAFE_TURNLOG_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
_TURNLOGS: 'weakref.WeakKeyDictionary' = weakref.WeakKeyDictionary()


def open_store(state_dir) -> EventStore | None:
    """``factory(state_dir) ->`` the store in that directory.

    A state directory that is not a folder is ``StoreError('state_dir_not_a_folder')``.
    Anything the helper refuses (a damaged file, a second opener) is its own error,
    unchanged. An interruption is not turned into another error. On a platform
    without the store's file lock (Windows, where the daemon does not run) no store
    is composed: None, so the store's methods answer ``store_absent``.
    """
    try:
        folder = os.fspath(state_dir)
    except TypeError:
        raise StoreError('state_dir_not_a_folder') from None
    if not isinstance(folder, str) or not os.path.isdir(folder):
        raise StoreError('state_dir_not_a_folder')
    if events_db.fcntl is None:
        return None
    return EventStore(os.path.join(folder, STORE_FILE))


def open_turnlog(
    state_dir,
    *,
    filename: str = TURNLOG_FILE,
    k: int = 9,
    inline_threshold: int = 4096,
    codec: str = 'zlib',
    synchronous: str = 'FULL',
    clock=None,
) -> TurnLog:
    """Open a live TBW1 ``TurnLog`` inside ``state_dir`` with SHA-256 blob deduplication."""
    try:
        folder = os.fspath(state_dir)
    except TypeError:
        raise TurnLogRefusal('state_dir_not_a_folder') from None
    if not isinstance(folder, str) or not os.path.isdir(folder):
        raise TurnLogRefusal('state_dir_not_a_folder')
    if not isinstance(filename, str) or not _SAFE_TURNLOG_NAME.fullmatch(filename) or '..' in filename:
        raise TurnLogRefusal('turnlog_name_invalid')
    return turnlog.TurnLog(
        os.path.join(folder, filename),
        k=k,
        inline_threshold=inline_threshold,
        codec=codec,
        synchronous=synchronous,
        clock=clock,
    )


def bind_turnlog(hooks, state_dir, **kwargs) -> TurnLog:
    """Open and attach a live TBW1 ``TurnLog`` to ``hooks`` for zero-truncation turn capture."""
    if hooks is None:
        raise TypeError('hooks')
    existing = _TURNLOGS.get(hooks)
    if existing is not None:
        return existing
    log_handle = open_turnlog(state_dir, **kwargs)
    _TURNLOGS[hooks] = log_handle
    return log_handle


def turnlog_of(hooks) -> TurnLog | None:
    """Return the TBW1 ``TurnLog`` bound to ``hooks``, or None."""
    if hooks is None:
        return None
    return _TURNLOGS.get(hooks)


def unbind_turnlog(hooks) -> None:
    """Detach and shut down any TBW1 ``TurnLog`` bound to ``hooks``."""
    if hooks is None:
        return
    log_handle = _TURNLOGS.pop(hooks, None)
    if log_handle is not None:
        log_handle.close()


def append_flight_turn(
    log_handle: TurnLog,
    *,
    turn_id: str,
    kind: str,
    payload: dict,
    ticket: EffectTicket | None = None,
) -> int:
    """Append one zero-truncation turn record to ``log_handle`` (deduplicating large blobs)."""
    return log_handle.append_turn(
        {'turn_id': turn_id, 'kind': kind, 'payload': payload},
        ticket=ticket,
    )


def encode_flight_frame(
    record: dict,
    prev_digest: bytes = turn_codec.GENESIS,
    *,
    codec: int = turn_codec.CODEC_ZLIB,
) -> tuple[bytes, bytes]:
    """Encode a validated TBW1 turn record and return ``(frame_bytes, sha256_digest)``."""
    turn_codec.validate_record(record)
    frame = turn_codec.encode_frame(record, prev_digest, codec=codec)
    return frame, turn_codec.frame_digest(frame)


def decode_flight_frame(
    frame: bytes,
    expected_prev: bytes = turn_codec.GENESIS,
) -> dict:
    """Decode and validate one chained TBW1 turn frame."""
    return turn_codec.decode_frame(frame, expected_prev)


def register(hooks) -> None:
    """Set the event store's factory. Called once by ``hooks.compose()``."""
    if not callable(getattr(hooks, 'set', None)):
        raise TypeError('hooks')
    hooks.set('event_store', open_store)
