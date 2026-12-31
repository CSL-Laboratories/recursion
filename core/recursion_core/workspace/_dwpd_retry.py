"""Serialized DWPD sidecar locking and fail-closed clean-ledger retry helpers."""

from __future__ import annotations

import os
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


def sidecar_lock(target: str | Path) -> threading.Lock:
    """Return a process-local lock guarding DWPD sidecar operations for ``target``."""
    key = os.path.normcase(os.path.abspath(os.fspath(persist.dwpd_sidecar_path(target))))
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
    sidecar = persist.dwpd_sidecar_path(target)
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
                if not isinstance(cur, dict):
                    raise ValueError("dwpd ledger schema invalid")
                bw = cur.get("bytes_written")
                kind, pend = cur.get("pending_kind", ""), cur.get("pending_bytes", 0)
                can_write = (
                    cur.get("day_ordinal") == day_ord and type(bw) is int and (
                        (kind == "checkpoint" and type(pend) is int and pend > 0 and bw <= spent)
                        or (kind == "" and pend == 0 and (
                            bw < spent or (not retrying and bw == spent and cur.get("last_observed_files") != files)
                        ))
                    )
                )
                if not can_write:
                    obs = bw if (cur.get("day_ordinal") == cur_day_ordinal and type(bw) is int) else None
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
