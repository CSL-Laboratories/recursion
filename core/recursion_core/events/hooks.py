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
import sys
import threading
import weakref

from recursion_core.events import db as events_db
from recursion_core.events.db import EventStore, StoreError

# Qualify postponed annotations so get_type_hints also resolves lazy exports.
_hooks = sys.modules[__name__]
_TURNLOG_TYPES = frozenset(("EffectTicket", "Resumed", "TurnConflict", "TurnLog", "TurnLogRefusal"))


def __dir__():
    return sorted(set(globals()) | _TURNLOG_TYPES | {"turn_codec", "turnlog"})


def __getattr__(name):
    if name == "turn_codec":
        from recursion_core.events import turn_codec as value
    elif name == "turnlog" or name in _TURNLOG_TYPES:
        from recursion_core.events import turnlog
        value = turnlog if name == "turnlog" else getattr(turnlog, name)
    else:
        raise AttributeError(name)
    return globals().setdefault(name, value)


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
    'export_compliance_bundle',
    'open_store',
    'open_turnlog',
    'register',
    'turnlog_of',
    'unbind_turnlog',
]

STORE_FILE = 'events.sqlite3'
TURNLOG_FILE = 'flight_turns.tbw1.sqlite3'
_SAFE_TURNLOG_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
_TURNLOG_LOCK = threading.Lock()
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


def _target_turnlog_path(state_dir, filename: str) -> str:
    from recursion_core.events.turnlog import TurnLogRefusal

    try:
        folder = os.fspath(state_dir)
    except TypeError:
        raise TurnLogRefusal('state_dir_not_a_folder') from None
    if not isinstance(folder, str) or not os.path.isdir(folder):
        raise TurnLogRefusal('state_dir_not_a_folder')
    if not isinstance(filename, str) or not _SAFE_TURNLOG_NAME.fullmatch(filename) or '..' in filename:
        raise TurnLogRefusal('turnlog_name_invalid')
    return os.path.join(folder, filename)


def open_turnlog(
    state_dir,
    *,
    filename: str = TURNLOG_FILE,
    k: int = 9,
    inline_threshold: int = 4096,
    codec: str = 'zlib',
    synchronous: str = 'FULL',
    clock=None,
) -> _hooks.TurnLog:
    """Open a live TBW1 ``TurnLog`` inside ``state_dir`` with SHA-256 blob deduplication."""
    from recursion_core.events import turnlog

    target = _target_turnlog_path(state_dir, filename)
    return turnlog.TurnLog(
        target,
        k=k,
        inline_threshold=inline_threshold,
        codec=codec,
        synchronous=synchronous,
        clock=clock,
    )


def bind_turnlog(hooks, state_dir, *, replace: bool = False, **kwargs) -> _hooks.TurnLog:
    """Open and attach a live TBW1 ``TurnLog`` to ``hooks`` under a synchronization lock."""
    if hooks is None:
        raise TypeError('hooks')
    # Verify hooks supports weak references before opening any TurnLog handle.
    weakref.ref(hooks)
    filename = kwargs.get('filename', TURNLOG_FILE)
    _target_turnlog_path(state_dir, filename)
    with _TURNLOG_LOCK:
        existing = _TURNLOGS.get(hooks)
        if existing is not None and not replace:
            return existing
        if existing is not None and replace:
            _TURNLOGS.pop(hooks, None)
            existing.close()
        log_handle = open_turnlog(state_dir, **kwargs)
        try:
            _TURNLOGS[hooks] = log_handle
        except BaseException:
            log_handle.close()
            raise
        return log_handle


def turnlog_of(hooks) -> _hooks.TurnLog | None:
    """Return the TBW1 ``TurnLog`` bound to ``hooks``, or None."""
    if hooks is None:
        return None
    with _TURNLOG_LOCK:
        try:
            return _TURNLOGS.get(hooks)
        except TypeError:
            return None


def unbind_turnlog(hooks) -> None:
    """Detach and shut down any TBW1 ``TurnLog`` bound to ``hooks`` without leaking handles."""
    if hooks is None:
        return
    with _TURNLOG_LOCK:
        try:
            log_handle = _TURNLOGS.pop(hooks, None)
        except TypeError:
            return
        if log_handle is not None:
            log_handle.close()


def append_flight_turn(
    log_handle: _hooks.TurnLog,
    *,
    turn_id: str,
    kind: str,
    payload: dict,
    ticket: _hooks.EffectTicket | None = None,
) -> int:
    """Append one zero-truncation turn record to ``log_handle`` (deduplicating large blobs)."""
    return log_handle.append_turn(
        {'turn_id': turn_id, 'kind': kind, 'payload': payload},
        ticket=ticket,
    )


_UNSET = object()


def encode_flight_frame(
    record: dict,
    prev_digest: bytes = _UNSET,
    *,
    codec: int = _UNSET,
) -> tuple[bytes, bytes]:
    """Encode a validated TBW1 turn record and return ``(frame_bytes, sha256_digest)``."""
    from recursion_core.events import turn_codec

    if prev_digest is _UNSET:
        prev_digest = turn_codec.GENESIS
    if codec is _UNSET:
        codec = turn_codec.CODEC_ZLIB
    turn_codec.validate_record(record)
    frame = turn_codec.encode_frame(record, prev_digest, codec=codec)
    return frame, turn_codec.frame_digest(frame)


def decode_flight_frame(
    frame: bytes,
    expected_prev: bytes = _UNSET,
) -> dict:
    """Decode and validate one chained TBW1 turn frame."""
    from recursion_core.events import turn_codec

    return turn_codec.decode_frame(frame, turn_codec.GENESIS if expected_prev is _UNSET else expected_prev)


def export_compliance_bundle(run_id, out_dir, *, events=None, ledger=None, **kwargs):
    import json
    from . import compliance_export

    with compliance_export._offline_egress_guard():
        if events is None:
            if ledger is None:
                raise compliance_export.ComplianceExportError(
                    compliance_export.E_COMPLIANCE_SEAL_MISMATCH, "events or ledger required")
            if hasattr(ledger, "log_path"):
                with open(ledger.log_path, encoding="utf-8") as stream:
                    events = [row["dsse"] for row in map(json.loads, stream)
                              if row.get("kind") == "entry" and isinstance(row.get("dsse"), dict)]
            else:
                events = ledger
        events = list(events)
        if not events:
            raise compliance_export.ComplianceExportError(
                compliance_export.E_COMPLIANCE_SEAL_MISMATCH, "at least one event required")
        return compliance_export.export_bundle(run_id, out_dir, events=events, **kwargs)


def register(hooks) -> None:
    """Set the event store's factory. Called once by ``hooks.compose()``."""
    if not callable(getattr(hooks, 'set', None)):
        raise TypeError('hooks')
    hooks.set('event_store', open_store)
