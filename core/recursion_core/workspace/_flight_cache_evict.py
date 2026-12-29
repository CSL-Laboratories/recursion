"""Eviction policy for the flight bundle RAM cache, which shares one byte ceiling with the summary cache.

Commits made while the state directory is unavailable live only in RAM, so the cache may hold the only copy
of a revision. Room is made in this order: bundles that disk can restore right now, cached summaries, bundles
that were persisted but cannot be checked at the moment, and last the revisions that were never persisted.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

from typing import Any

from recursion_core.workspace._flight_schema import MAX_IN_MEMORY_BUNDLES
from recursion_core.workspace._flight_store import _stat_identity
from recursion_core.workspace._types import FlightBundle

__all__ = ["admit_bundle_locked", "cached_revision_on_disk_locked", "is_unpersisted"]

# Cached meta key: stat identity of the file written for exactly this revision, or None if there is none.
_DISK_IDENTITY = "_disk_identity"


def is_unpersisted(meta: dict[str, Any]) -> bool:
    """Return whether the cached revision described by ``meta`` was never tied to a file of its own."""
    return meta.get(_DISK_IDENTITY) is None


def _written_identity(store: Any, bundle_id: str, recorded_seq: Any) -> tuple[int, int, int, int, int] | None:
    """Return the identity of the file the store just wrote for this revision, or None if it is not there."""
    entry = store._index.get(bundle_id)
    if entry is None or entry[0] != 1 or entry[1] != recorded_seq:
        return None
    info = store._lstat_reg(store._bundle_path(bundle_id))
    if info is None or (info.st_mtime_ns, info.st_size) != (entry[2], entry[3]):
        return None
    # The index holds inode 0 where the store does not record one (Windows).
    if entry[4] and info.st_ino != entry[4]:
        return None
    return _stat_identity(info)


def cached_revision_on_disk_locked(ctrl: Any, bundle_id: str) -> bool:
    """Return whether the exact cached revision of ``bundle_id`` can be read back from the store.

    An older revision, or a replacement file of equal size and mtime, differs in device or inode number.
    Anything that cannot be confirmed counts as not recoverable. Caller holds ``_store_lock`` and ``_lock``.
    """
    identity = ctrl._bundles[bundle_id][2].get(_DISK_IDENTITY)
    if identity is None:
        return False
    info = ctrl._store._lstat_reg(ctrl._store._bundle_path(bundle_id))
    return info is not None and _stat_identity(info) == identity


def admit_bundle_locked(
    ctrl: Any, bundle_id: str, bundle: FlightBundle, rubric_dict: dict[str, Any] | None,
    meta: dict[str, Any], entry_bytes: int, *, disk_backed: bool,
) -> bool:
    """Cache a committed revision; return False if that would have been its only copy and it cannot fit.

    A ``disk_backed`` revision never displaces one that disk cannot restore: it stays uncached instead.
    Caller holds ``_store_lock`` and ``_lock``, and then trims the summary cache to what the bundles leave.
    """
    cap, bundles = ctrl._max_cache_ram_bytes, ctrl._bundles
    if entry_bytes > cap and not disk_backed:
        return False  # refused, so the previous revision of this id stays current
    prior = bundles.pop(bundle_id, None)
    if prior is not None:
        ctrl._cache_ram_bytes = max(0, ctrl._cache_ram_bytes - prior[3])
    if entry_bytes > cap:
        return True

    victims: list[str] = []
    count, used = len(bundles), ctrl._cache_ram_bytes + entry_bytes
    summary_bytes = ctrl._store.summary_cache_bytes
    for old_id in list(bundles):
        if count < MAX_IN_MEMORY_BUNDLES and used + summary_bytes <= cap:
            break
        if cached_revision_on_disk_locked(ctrl, old_id):
            victims.append(old_id)
            count, used = count - 1, used - bundles[old_id][3]
    # From here on the summaries count as free: the caller trims them.
    if count >= MAX_IN_MEMORY_BUNDLES or used > cap:
        if disk_backed:
            return True
        chosen = set(victims)
        rest = [old_id for old_id in bundles if old_id not in chosen]
        rest.sort(key=lambda old_id: is_unpersisted(bundles[old_id][2]))  # stable: oldest first in each group
        for old_id in rest:
            if count < MAX_IN_MEMORY_BUNDLES and used <= cap:
                break
            victims.append(old_id)
            count, used = count - 1, used - bundles[old_id][3]
    for old_id in victims:
        del bundles[old_id]
    if not disk_backed:
        ctrl._in_memory_evicted += len(victims)
    identity = _written_identity(ctrl._store, bundle_id, meta.get("recorded_seq")) if disk_backed else None
    bundles[bundle_id] = (bundle, rubric_dict, {**meta, _DISK_IDENTITY: identity}, entry_bytes)
    ctrl._cache_ram_bytes = used
    return True
