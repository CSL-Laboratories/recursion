"""Serialized DWPD sidecar locking and fail-closed clean-ledger retry helpers."""

from __future__ import annotations

import io
import os
import stat
import threading
import weakref
from pathlib import Path

from recursion_core.events import turnlog as _tl
from recursion_core.workspace import _dwpd
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace._types import strict_json

_SIDECAR_LOCKS_GUARD = threading.Lock()
# Weak: a lock lives while someone holds it, waits for it or keeps it. A dict would keep one for every path ever used.
_SIDECAR_LOCKS: weakref.WeakValueDictionary[str, threading.Lock] = weakref.WeakValueDictionary()


class _LedgerReader(io.FileIO):
    """Check the opened file on every read, even after the initial presence check."""

    def read(self, size=-1):
        info = os.fstat(self.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("dwpd ledger is not a regular file")
        limit = _dwpd._MAX_SIDECAR_BYTES
        if info.st_size > limit:
            raise ValueError("dwpd ledger too large")
        current = os.lstat(self.name)
        if (not stat.S_ISREG(current.st_mode) or not os.path.samestat(info, current)
                or getattr(current, "st_file_attributes", 0) & _dwpd._FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError("dwpd ledger is not a regular file")
        data = bytearray()
        remaining = min(size, limit + 1) if size >= 0 else limit + 1
        while remaining:
            chunk = os.read(self.fileno(), min(65536, remaining))
            if not chunk:
                break
            data.extend(chunk)
            remaining -= len(chunk)
        if len(data) > limit:
            raise ValueError("dwpd ledger too large")
        return bytes(data)


class _LedgerPath(type(Path())):
    """Keep Path.read_bytes as the byte-for-byte retry boundary, with a bounded binary stream."""

    def open(self, mode="r", *args, **kwargs):
        if mode != "rb":
            return super().open(mode, *args, **kwargs)

        def opener(path, flags):
            return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

        return _LedgerReader(self, mode, opener=opener)


def sidecar_lock(target: str | Path) -> threading.Lock:
    """Return a process-local lock guarding DWPD sidecar operations for ``target``."""
    path = os.fspath(target)
    if type(path) is not str or not path or "\x00" in path:
        raise ValueError("dwpd ledger path invalid")
    key = os.path.normcase(os.fspath(persist.dwpd_sidecar_path(path)))
    with _SIDECAR_LOCKS_GUARD:
        return _SIDECAR_LOCKS.setdefault(key, threading.Lock())


def flush_pending_clean_ledger(
    pending: tuple[Path, int, int, dict[str, int], persist.WalState],
    *,
    cur_day_ordinal: int,
    retrying: bool = False,
) -> tuple[bool, int | None]:
    """Persist or safely retire a pending clean DWPD ledger write.

    Returns ``(cleared, observed_bytes_today)``. On retry against an existing
    sidecar, acquires the process lock and TurnLog OS lockfile, fails closed on
    any read or parse error, and refuses to overwrite a newer or already-clean
    ledger.
    """
    target, day_ord, spent, files, wal = pending
    if (type(retrying) is not bool or not _dwpd._is_count(spent)
            or any(type(day) is not int or not 0 <= day <= _dwpd._MAX_DAY_ORDINAL for day in (day_ord, cur_day_ordinal))):
        raise ValueError("dwpd ledger retry fields invalid")
    files = dict(files)
    if any(not _dwpd._is_count(files.get(k, 0)) for k in ("db", "wal", "shm")):
        raise ValueError("dwpd ledger file map invalid")
    sidecar = _LedgerPath(persist.dwpd_sidecar_path(target))
    with sidecar_lock(target):
        if not _dwpd.sidecar_present(sidecar):
            persist.save_dwpd_ledger(
                target, day_ord, spent, pending_bytes=0,
                last_observed_files=files, last_observed_wal=wal,
            )
            return True, None
        lock_fd = None
        try:
            lock_fd = _tl._take_lock(f"{os.path.abspath(os.fspath(target))}.lock")
        except _tl.TurnLogRefusal as exc:
            if exc.reason == "turnlog_in_use":
                return True, None
            if exc.reason != "file_lock_unsupported":
                raise
        try:
            for _ in range(2):
                raw = sidecar.read_bytes()
                cur = strict_json(raw.decode("ascii"))
                _dwpd._validate_ledger(cur)
                bw = cur["bytes_written"]
                kind, pend = cur.get("pending_kind", ""), cur.get("pending_bytes", 0)
                can_write = (
                    cur["day_ordinal"] == day_ord and (
                        (kind == "checkpoint" and pend > 0 and bw <= spent)
                        or (kind == "" and pend == 0 and (
                            bw < spent or (not retrying and bw == spent and cur.get("last_observed_files") != files)
                        ))
                    )
                )
                if not can_write:
                    obs = bw if cur["day_ordinal"] == cur_day_ordinal else None
                    return True, obs
                if sidecar.read_bytes() == raw:
                    persist.save_dwpd_ledger(
                        target, day_ord, spent, pending_bytes=0,
                        last_observed_files=files, last_observed_wal=wal,
                    )
                    return True, None
            raise OSError("dwpd_ledger_concurrent_update")
        finally:
            if lock_fd is not None:
                _tl._drop_lock(lock_fd)
