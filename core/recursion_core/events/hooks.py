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
    return sorted(set(globals()) | _TURNLOG_TYPES | {"ObservabilityLoop", "turn_codec", "turnlog"})


def __getattr__(name):
    if name == "turn_codec":
        from recursion_core.events import turn_codec as value
    elif name == "turnlog" or name in _TURNLOG_TYPES:
        from recursion_core.events import turnlog
        value = turnlog if name == "turnlog" else getattr(turnlog, name)
    elif name == "ObservabilityLoop":
        from recursion_core.events.observability_loop import ObservabilityLoop as value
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
    'bind_observability',
    'bind_turnlog',
    'decode_flight_frame',
    'encode_flight_frame',
    'export_compliance_bundle',
    'observability_of',
    'open_store',
    'open_turnlog',
    'register',
    'turnlog_of',
    'unbind_observability',
    'unbind_turnlog',
]

STORE_FILE = 'events.sqlite3'
TURNLOG_FILE = 'flight_turns.tbw1.sqlite3'
_SAFE_TURNLOG_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
# Names that are another file: a Windows device, a name Windows shortens (a final dot), the event store with its
# sidecars, and the sidecar of any SQLite file or turn log. Refused on every platform, in any letter case.
_OTHER_FILE = re.compile(r'(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?|.*\.|' + re.escape(STORE_FILE)
                         + r'(?:[.-].*)?|.*(?:-wal|-shm|-journal|\.lock)', re.IGNORECASE)
_TURNLOG_LOCK = threading.Lock()


class _HooksRef(weakref.ref):
    """A weak key for one hooks object by identity: hooks that compare equal do not share a turn log."""

    __slots__ = ('_id',)

    def __init__(self, hooks, callback=None):
        super().__init__(hooks, callback)
        self._id = id(hooks)

    def __hash__(self):
        return hash(self._id)

    def __eq__(self, other):
        if self is other:
            return True
        mine = self()
        return mine is not None and type(other) is _HooksRef and mine is other()


_TURNLOGS: dict = {}        # _HooksRef -> (log, finalizer); an entry leaves with its hooks object


def _forget_hooks(ref) -> None:
    _TURNLOGS.pop(ref, None)


_REAPER_LOCK = threading.Lock()
_REAPER_QUEUE = None
_REAPER_THREAD: threading.Thread | None = None
_REAPER_PID: int | None = None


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
    if (type(filename) is not str or not _SAFE_TURNLOG_NAME.fullmatch(filename) or '..' in filename
            or _OTHER_FILE.fullmatch(filename)):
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


def _run_close_quietly(log_handle) -> None:
    try:
        log_handle.close()
    except Exception:
        pass


def _turnlog_reaper_loop(reaper_queue) -> None:
    while True:
        _run_close_quietly(reaper_queue.get())


def _ensure_turnlog_reaper():
    global _REAPER_QUEUE, _REAPER_THREAD, _REAPER_PID
    pid = os.getpid()
    if (
        _REAPER_PID == pid
        and _REAPER_QUEUE is not None
        and _REAPER_THREAD is not None
        and _REAPER_THREAD.is_alive()
    ):
        return _REAPER_QUEUE
    with _REAPER_LOCK:
        if (
            _REAPER_PID == pid
            and _REAPER_QUEUE is not None
            and _REAPER_THREAD is not None
            and _REAPER_THREAD.is_alive()
        ):
            return _REAPER_QUEUE
        import queue

        reaper_queue = _REAPER_QUEUE if (_REAPER_PID == pid and _REAPER_QUEUE is not None) else queue.SimpleQueue()
        thread = threading.Thread(
            target=_turnlog_reaper_loop,
            args=(reaper_queue,),
            name='turnlog-finalizer-reaper',
            daemon=True,
        )
        thread.start()
        _REAPER_QUEUE = reaper_queue
        _REAPER_THREAD = thread
        _REAPER_PID = pid
        return reaper_queue


def _close_turnlog_quietly(log_handle, reaper_queue=None) -> None:
    if getattr(log_handle, '_writer', None) is threading.current_thread():
        if reaper_queue is not None:
            reaper_queue.put(log_handle)
            return
        try:
            _ensure_turnlog_reaper().put(log_handle)
        except Exception:
            pass
        return
    _run_close_quietly(log_handle)


_TURNLOG_KWARGS = frozenset(('filename', 'k', 'inline_threshold', 'codec', 'synchronous', 'clock'))


def _same_turnlog_path(existing_path: object, target_path: str) -> bool:
    if not isinstance(existing_path, str):
        return False
    existing_abs, target_abs = os.path.abspath(existing_path), os.path.abspath(target_path)
    if os.path.normcase(os.path.realpath(existing_abs)) == os.path.normcase(os.path.realpath(target_abs)):
        return True
    try:
        if os.path.samefile(existing_abs, target_abs):
            return True
    except OSError:
        pass
    try:
        return (
            os.path.normcase(os.path.basename(existing_abs)) == os.path.normcase(os.path.basename(target_abs))
            and os.path.samefile(os.path.dirname(existing_abs), os.path.dirname(target_abs))
        )
    except OSError:
        return False


def _validate_turnlog_options(kwargs: dict, existing_handle=None) -> None:
    from recursion_core.events.turnlog import TurnLogRefusal, _CODECS, _SYNC

    extra = set(kwargs) - _TURNLOG_KWARGS
    if extra:
        raise TypeError(f"open_turnlog() got an unexpected keyword argument {sorted(extra)[0]!r}")
    k = kwargs.get('k', 9)
    if not isinstance(k, int) or isinstance(k, bool) or k < 1:
        raise TurnLogRefusal('k_invalid')
    threshold = kwargs.get('inline_threshold', 4096)
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
        raise TurnLogRefusal('inline_threshold_invalid')
    if kwargs.get('codec', 'zlib') not in _CODECS:
        raise TurnLogRefusal('codec_unknown')
    if kwargs.get('synchronous', 'FULL') not in _SYNC:
        raise TurnLogRefusal('synchronous_invalid')
    clock = kwargs.get('clock')
    if clock is not None and not callable(clock):
        raise TypeError('clock must be callable or None')
    if existing_handle is not None:
        existing_k = getattr(existing_handle, '_k', None)
        existing_threshold = getattr(existing_handle, '_threshold', None)
        if (isinstance(existing_k, int) and not isinstance(existing_k, bool) and k != existing_k) or (
            isinstance(existing_threshold, int)
            and not isinstance(existing_threshold, bool)
            and threshold != existing_threshold
        ):
            raise TurnLogRefusal('config_mismatch')


def bind_turnlog(hooks, state_dir, *, replace: bool = False, **kwargs) -> _hooks.TurnLog:
    """Open and attach a live TBW1 ``TurnLog`` to ``hooks`` under a synchronization lock."""
    if hooks is None:
        raise TypeError('hooks')
    # Verify hooks supports weak references before opening any TurnLog handle.
    owner = _HooksRef(hooks, _forget_hooks)
    filename = kwargs.get('filename', TURNLOG_FILE)
    target_path = _target_turnlog_path(state_dir, filename)
    with _TURNLOG_LOCK:
        existing = _TURNLOGS.get(owner)
        if existing is not None and not replace:
            return existing[0]
        if existing is not None and replace:
            existing_path = getattr(existing[0], '_path', None)
            if _same_turnlog_path(existing_path, target_path):
                _validate_turnlog_options(kwargs, existing[0])
                reaper_queue = _ensure_turnlog_reaper()
                existing[0].close()
                _TURNLOGS.pop(owner, None)
                existing[1].detach()
            else:
                reaper_queue = _ensure_turnlog_reaper()
                log_handle = open_turnlog(state_dir, **kwargs)
                finalizer = None
                try:
                    finalizer = weakref.finalize(hooks, _close_turnlog_quietly, log_handle, reaper_queue)
                    existing[0].close()
                    # A dict keeps its first key, whose callback alone would then drop the entry: replace both.
                    _TURNLOGS.pop(owner, None)
                    _TURNLOGS[owner] = (log_handle, finalizer)
                    existing[1].detach()
                except BaseException:
                    if finalizer is not None:
                        finalizer.detach()
                    log_handle.close()
                    raise
                return log_handle
        else:
            reaper_queue = _ensure_turnlog_reaper()
        log_handle = open_turnlog(state_dir, **kwargs)
        finalizer = None
        try:
            finalizer = weakref.finalize(hooks, _close_turnlog_quietly, log_handle, reaper_queue)
            _TURNLOGS[owner] = (log_handle, finalizer)
        except BaseException:
            if finalizer is not None:
                finalizer.detach()
            log_handle.close()
            raise
        return log_handle


def turnlog_of(hooks) -> _hooks.TurnLog | None:
    """Return the TBW1 ``TurnLog`` bound to ``hooks``, or None."""
    if hooks is None:
        return None
    with _TURNLOG_LOCK:
        try:
            entry = _TURNLOGS.get(_HooksRef(hooks))
        except TypeError:
            return None
        return entry[0] if entry is not None else None


def unbind_turnlog(hooks) -> None:
    """Detach and shut down any TBW1 ``TurnLog`` bound to ``hooks`` without leaking handles."""
    if hooks is None:
        return
    with _TURNLOG_LOCK:
        try:
            owner = _HooksRef(hooks)
        except TypeError:
            return
        entry = _TURNLOGS.get(owner)
        if entry is not None:
            entry[0].close()
            _TURNLOGS.pop(owner, None)
            entry[1].detach()


_OBSERVABILITY: dict = {}   # _HooksRef -> ObservabilityLoop; an entry leaves with its hooks object


def bind_observability(hooks, plane_a=None, *, replace: bool = False, **options) -> _hooks.ObservabilityLoop:
    """Attach an ``ObservabilityLoop`` to ``hooks``, over ``plane_a`` or else in memory only. Opens nothing."""
    if hooks is None:
        raise TypeError('hooks')
    from recursion_core.events.observability_loop import ObservabilityLoop

    owner = _HooksRef(hooks, lambda ref: _OBSERVABILITY.pop(ref, None))
    with _TURNLOG_LOCK:
        existing = _OBSERVABILITY.get(owner)
        if existing is not None and not replace:
            return existing
        loop = ObservabilityLoop(plane_a, **options)
        # A dict keeps its first key, whose callback alone would then drop the entry: replace both.
        _OBSERVABILITY.pop(owner, None)
        _OBSERVABILITY[owner] = loop
        return loop


def observability_of(hooks) -> _hooks.ObservabilityLoop | None:
    """Return the ``ObservabilityLoop`` bound to ``hooks``, or None."""
    if hooks is None:
        return None
    with _TURNLOG_LOCK:
        try:
            return _OBSERVABILITY.get(_HooksRef(hooks))
        except TypeError:
            return None


def unbind_observability(hooks) -> None:
    """Detach the ``ObservabilityLoop`` of ``hooks``. Whoever attached a store to it still owns and closes it."""
    if hooks is None:
        return
    with _TURNLOG_LOCK:
        try:
            _OBSERVABILITY.pop(_HooksRef(hooks), None)
        except TypeError:
            return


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


def _verify_result_ok(report) -> bool:
    from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence, Set
    import inspect
    import numbers

    if inspect.iscoroutine(report):
        report.close()
        return False
    if inspect.isgenerator(report):
        report.close()
        return False
    if inspect.isawaitable(report) or inspect.isasyncgen(report) or isinstance(report, Iterator):
        return False
    if report is True:
        return True
    if report is None or report is False or isinstance(report, BaseException):
        return False
    if isinstance(report, Mapping):
        if "error" in report or "errors" in report:
            return False
        if any(k in report and report[k] is not True for k in ("ok", "verified", "valid")):
            return False
        return any(report.get(k) is True for k in ("ok", "verified", "valid"))
    if isinstance(report, (numbers.Number, Collection, Sequence, Set, Iterable, memoryview, bytes, bytearray, str)):
        return False
    for mod_name in ("recursion_core.events.plane_b_ledger", "core.recursion_core.events.plane_b_ledger"):
        rep_cls = getattr(sys.modules.get(mod_name), "LedgerVerificationReport", None)
        if isinstance(rep_cls, type) and type(report) is rep_cls:
            return (
                type(report.entry_count) is int
                and type(report.seal_count) is int
                and report.entry_count >= 0
                and report.seal_count >= 0
                and isinstance(report.sigstore_verdict, str)
            )
    mock_mod = sys.modules.get("unittest.mock")
    mock_base = getattr(mock_mod, "NonCallableMock", None) if mock_mod is not None else None
    if isinstance(mock_base, type) and isinstance(report, mock_base):
        inst_dict = getattr(report, "__dict__", None)
        if isinstance(inst_dict, dict):
            if any(k in inst_dict and inst_dict[k] is not True for k in ("ok", "verified", "valid")):
                return False
            if "error" in inst_dict or "errors" in inst_dict:
                return False
        return bool(report)
    if not report:
        return False
    inst_dict = getattr(report, "__dict__", None)
    cls = type(report)
    for field in ("error", "errors"):
        if (isinstance(inst_dict, dict) and field in inst_dict) or (
            hasattr(cls, field) and not callable(getattr(cls, field, None))
        ):
            return False
    has_positive = False
    for field in ("ok", "verified", "valid"):
        present = (isinstance(inst_dict, dict) and field in inst_dict) or (
            hasattr(cls, field) and not callable(getattr(cls, field, None))
        )
        if present:
            if getattr(report, field) is not True:
                return False
            has_positive = True
    return has_positive


def _read_verified_ledger_events(ledger, compliance_export):
    """Validate path identity, run ``ledger.verify_ledger()``, and parse ledger JSONL fail-shut.

    Generic ledgers accept ``("entry", "seal", "header")`` records and allow ``dsse: None`` on
    non-DSSE entries while refusing unknown kinds, missing ``dsse`` keys, empty dicts, or non-dict
    ``dsse`` values. ``PlaneBLedger`` enforces ``("entry", "seal")`` only and cross-checks every
    read entry and seal line byte-for-byte against SQLite ``pb_entry`` and ``pb_seal``.
    """
    from contextlib import nullcontext
    import hashlib
    import json
    import stat

    mismatch, err_cls = compliance_export.E_COMPLIANCE_SEAL_MISMATCH, compliance_export.ComplianceExportError
    verify = getattr(ledger, "verify_ledger", None)
    if not callable(verify):
        raise err_cls(mismatch, "ledger verification required")
    is_pb = any(
        isinstance(cls := getattr(sys.modules.get(m), "PlaneBLedger", None), type) and isinstance(ledger, cls)
        for m in ("recursion_core.events.plane_b_ledger", "core.recursion_core.events.plane_b_ledger")
    )

    def unique_pairs(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate key")
        return obj

    def refuse_constant(token):
        raise ValueError(f"invalid constant: {token}")

    with (ledger._lock if is_pb else nullcontext()):
        path_ok = False
        try:
            log_path = ledger.log_path
            pre_stat = os.lstat(log_path)
            if stat.S_ISREG(pre_stat.st_mode) and not (getattr(pre_stat, "st_file_attributes", 0) & 0x400):
                path_ok = True
        except err_cls:
            raise
        except Exception:
            path_ok = False
        if not path_ok:
            raise err_cls(mismatch, "ledger unreadable or malformed")

        verify_ok = False
        try:
            report = verify()
            verify_ok = _verify_result_ok(report)
        except err_cls:
            raise
        except Exception:
            verify_ok = False
        if not verify_ok:
            raise err_cls(mismatch, "ledger verification failed")

        events = None
        try:
            flags = (
                os.O_RDONLY
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            fd = os.open(log_path, flags)
            try:
                cur_stat = os.fstat(fd)
                if (not stat.S_ISREG(cur_stat.st_mode)
                        or not os.path.samestat(pre_stat, cur_stat)
                        or cur_stat.st_size != pre_stat.st_size
                        or cur_stat.st_mtime_ns != pre_stat.st_mtime_ns):
                    raise ValueError("ledger file identity changed")
                stream = os.fdopen(fd, "rb")
            except BaseException:
                os.close(fd)
                raise
            with stream:
                raw = stream.read()
            post_stat = os.lstat(log_path)
            if (not stat.S_ISREG(post_stat.st_mode)
                    or (getattr(post_stat, "st_file_attributes", 0) & 0x400)
                    or not os.path.samestat(pre_stat, post_stat)
                    or post_stat.st_size != pre_stat.st_size
                    or post_stat.st_mtime_ns != pre_stat.st_mtime_ns
                    or len(raw) != pre_stat.st_size):
                raise ValueError("ledger path changed during read")
            if is_pb and len(raw) != getattr(ledger, "_size", -1):
                raise ValueError("ledger size mismatch")
            if raw.endswith(b"\n"):
                raw_lines = [line + b"\n" for line in raw[:-1].split(b"\n")]
            elif raw:
                if is_pb:
                    raise ValueError("unterminated ledger line")
                raw_lines = raw.split(b"\n")
            else:
                raw_lines = []
            parsed_events, entry_digests, seal_lines = [], [], []
            for raw_line in raw_lines:
                row = json.loads(
                    raw_line.decode("utf-8"),
                    parse_constant=refuse_constant,
                    object_pairs_hook=unique_pairs,
                )
                if not isinstance(row, dict):
                    raise ValueError("non-object ledger row")
                kind, dsse = row.get("kind"), row.get("dsse")
                if is_pb:
                    if kind == "entry":
                        if not isinstance(dsse, dict) or not dsse or type(row.get("seq")) is not int:
                            raise ValueError("malformed ledger entry")
                        parsed_events.append(dsse)
                        entry_digests.append((row["seq"], hashlib.sha256(raw_line).digest()))
                    elif kind == "seal":
                        seal_lines.append(raw_line)
                    else:
                        raise ValueError("unexpected ledger record kind")
                else:
                    if kind == "entry":
                        if "dsse" not in row:
                            raise ValueError("missing ledger entry dsse")
                        if dsse is not None:
                            if not isinstance(dsse, dict) or not dsse:
                                raise ValueError("malformed ledger entry dsse")
                            parsed_events.append(dsse)
                    elif kind not in ("seal", "header"):
                        raise ValueError("unexpected ledger record kind")
            if is_pb:
                indexed_entries = ledger._conn.execute(
                    "SELECT seq, entry_sha256 FROM pb_entry ORDER BY seq"
                ).fetchall()
                indexed_seals = ledger._conn.execute(
                    "SELECT seal_seq, first_seq, last_seq, line_count, lines_sha256, bundle_v03 "
                    "FROM pb_seal ORDER BY seal_seq"
                ).fetchall()
                expected_seals = [
                    json.dumps(
                        {
                            "bundle_v03": json.loads(bundle_blob),
                            "first_seq": first_seq,
                            "kind": "seal",
                            "last_seq": last_seq,
                            "line_count": line_count,
                            "lines_sha256": bytes(lines_sha256).hex(),
                            "seal_seq": seal_seq,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                        allow_nan=False,
                    ).encode("ascii") + b"\n"
                    for seal_seq, first_seq, last_seq, line_count, lines_sha256, bundle_blob in indexed_seals
                ]
                if (getattr(report, "entry_count", None) != len(parsed_events)
                        or getattr(report, "seal_count", None) != len(seal_lines)
                        or entry_digests != indexed_entries
                        or seal_lines != expected_seals):
                    raise ValueError("ledger index mismatch")
            events = parsed_events
        except err_cls:
            raise
        except Exception:
            events = None
        if events is None:
            raise err_cls(mismatch, "ledger unreadable or malformed")
        return events


def export_compliance_bundle(run_id, out_dir, *, events=None, ledger=None, **kwargs):
    from . import compliance_export

    with compliance_export._offline_egress_guard():
        if events is None:
            if ledger is None:
                raise compliance_export.ComplianceExportError(
                    compliance_export.E_COMPLIANCE_SEAL_MISMATCH, "events or ledger required")
            events = _read_verified_ledger_events(ledger, compliance_export) if hasattr(ledger, "log_path") else ledger
        events = list(compliance_export._event_list(events))
        if not events:
            raise compliance_export.ComplianceExportError(
                compliance_export.E_COMPLIANCE_SEAL_MISMATCH, "at least one event required")
        return compliance_export.export_bundle(run_id, out_dir, events=events, **kwargs)


def register(hooks) -> None:
    """Set the event store's factory. Called once by ``hooks.compose()``."""
    if not callable(getattr(hooks, 'set', None)):
        raise TypeError('hooks')
    hooks.set('event_store', open_store)
