"""LRU-bounded, byte-accounted summary cache for ``FlightBundleStore``.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import sys
import threading
from collections.abc import Callable, ItemsView, Mapping, ValuesView
from typing import Any

from recursion_core.vfs import names as vfs_names
from recursion_core.workspace._flight_schema import (
    FLIGHT_ENVELOPE_SCHEMA,
    _HEX64_RE,
    _VALID_OUTCOMES,
    _snapshot_json,
    _valid_utf8_str,
)
from recursion_core.workspace._types import BUNDLE_SCHEMA, clone_json_value, strict_json

__all__ = ["BoundedSummaryCache", "estimate_summary_entry_bytes", "parse_summary_bytes"]


def _stream_index_fingerprint(
    index: dict[str, tuple[int, int | None, int, int, int]],
) -> str | None:
    """Hash a locked store index, or defer to the original join for unusual inputs."""
    # Check before sorting so only the fallback invokes custom comparisons.
    keys = list(index)
    for key in keys:
        if type(key) is not str:
            return None
    keys.sort()
    digest = hashlib.sha256()
    update = digest.update
    separator = b""
    try:
        for key in keys:
            entry = index[key]
            if type(entry) is not tuple:
                return None
            gen, seq, mtime, size, ino = entry
            if (
                type(gen) is not int or (seq is not None and type(seq) is not int)
                or type(mtime) is not int or type(size) is not int or type(ino) is not int
            ):
                return None
            update(b"%b%b:%d:%d:%d" % (separator, key.encode("ascii"), size, mtime, ino))
            separator = b"\n"
    except ValueError:
        # Wrong tuple length, integer conversion limit, or UnicodeEncodeError.
        # Only the join can reproduce the full input and absolute error offsets.
        return None
    return digest.hexdigest()[:16]


def parse_summary_bytes(
    valid: str,
    raw: bytes,
    hmac_key: bytes,
    *,
    compute_hmac: Callable[[bytes, Mapping[str, Any]], str],
) -> dict[str, Any] | None:
    """Validate an envelope's HMAC and extract its summary row without hydrating blobs."""
    try:
        doc = strict_json(raw.decode("ascii"))  # the HMAC covers the parsed values, so a repeated key would pass it
        if (
            not isinstance(doc, dict)
            or doc.get("envelope_schema") != FLIGHT_ENVELOPE_SCHEMA
            or doc.get("bundle_id") != valid
            or type(stored_mac := doc.get("envelope_hmac")) is not str
            or not _HEX64_RE.fullmatch(stored_mac)
        ):
            return None
        zdr = doc.get("bundle")
        body = {k: v for k, v in doc.items() if k != "envelope_hmac"}
        if (
            not hmac.compare_digest(compute_hmac(hmac_key, body), stored_mac)
            or not isinstance(zdr, dict)
            or zdr.get("schema") != BUNDLE_SCHEMA
        ):
            return None
        outcome, braw, steps = zdr.get("outcome"), zdr.get("boundary"), zdr.get("steps")
        if (
            outcome not in _VALID_OUTCOMES
            or not isinstance(braw, dict)
            or not isinstance(steps, list)
            or not isinstance(read_set := braw.get("read_set", []), list)
            or not isinstance(write_set := braw.get("write_set", []), list)
        ):
            return None
        run_id, source = zdr.get("run_id"), doc.get("source", "unknown")
        hard_task, promoted = zdr.get("hard_task", False), doc.get("promoted", False)
        if (not _valid_utf8_str(run_id, max_bytes=128) or not _valid_utf8_str(source, allow_empty=True)
                or type(hard_task) is not bool or type(promoted) is not bool
                or any(type(step) is not dict for step in steps)):
            return None
        hashes = {}
        for field in ("pre_state_hash", "post_state_hash", "boundary_pre_hash", "boundary_post_hash"):
            if field in braw and (type(braw[field]) is not str or not _HEX64_RE.fullmatch(braw[field])):
                return None
            hashes[field] = braw.get(field, "")
        return {
            "bundle_id": valid,
            "run_id": run_id,
            "outcome": outcome,
            "hard_task": hard_task,
            "source": source,
            "step_count": len(steps),
            "touched_paths": sorted({vfs_names.canonical(p) for paths in (read_set, write_set) for p in paths}),
            **hashes,
            "size_bytes": len(raw),
            "promoted": promoted,
        }
    except (ValueError, UnicodeDecodeError, TypeError, KeyError, RecursionError):
        return None

_ENTRY_OVERHEAD_BYTES = 192
_DICT_ITEM_OVERHEAD_BYTES = 24


def estimate_summary_entry_bytes(
    bundle_id: str,
    sig: tuple[int, int, int, int, int],
    row: dict[str, Any] | None,
) -> int:
    """Return a conservative RAM byte estimate for one summary cache entry."""
    total = _ENTRY_OVERHEAD_BYTES + sys.getsizeof(bundle_id) + sys.getsizeof(sig)
    for part in sig:
        total += sys.getsizeof(part)
    if row is None:
        return total
    total += sys.getsizeof(row) + _DICT_ITEM_OVERHEAD_BYTES * len(row) + sum(map(sys.getsizeof, row))
    stack = [(v, 1) for v in row.values()]
    while stack:
        value, depth = stack.pop()
        if depth > 32:
            raise ValueError("JSON nests too deep")
        total += sys.getsizeof(value)
        if isinstance(value, dict):
            total += _DICT_ITEM_OVERHEAD_BYTES * len(value) + sum(map(sys.getsizeof, value))
            stack.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, (list, tuple)):
            stack.extend((v, depth + 1) for v in value)
    return total


def _valid_signature(sig: Any) -> bool:
    return type(sig) is tuple and len(sig) == 5 and all(type(part) is int for part in sig)


class BoundedSummaryCache(collections.OrderedDict):
    """LRU-bounded ``OrderedDict`` enforcing a strict byte ceiling on summary entries."""

    def __init__(self, max_bytes: int) -> None:
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValueError("max_summary_cache_bytes must be a non-negative int")
        super().__init__()
        self._lock = threading.RLock()
        self._max_bytes = max_bytes
        self._entry_bytes: dict[str, int] = {}
        self._bytes_used = 0

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def bytes_used(self) -> int:
        with self._lock:
            return self._bytes_used

    def _effective_cap(self, limit: int | None) -> int:
        if limit is None:
            return self._max_bytes
        if type(limit) is not int or limit < 0:
            raise ValueError("max_cache_bytes must be a non-negative int")
        return min(self._max_bytes, limit)

    def get_entry(
        self, bundle_id: str, sig: tuple[int, int, int, int, int], hmac_key: bytes,
    ) -> tuple[bool, dict[str, Any] | None]:
        if not _valid_signature(sig) or type(hmac_key) is not bytes:
            return False, None
        with self._lock:
            cached = super().get(bundle_id)
            if cached is None or cached[0] != sig or cached[1] != hmac_key:
                return False, None
            self.move_to_end(bundle_id)
        return True, clone_json_value(cached[2])

    def put_entry(
        self,
        bundle_id: str,
        sig: tuple[int, int, int, int, int],
        hmac_key: bytes,
        row: dict[str, Any] | None,
        *,
        limit: int | None = None,
    ) -> bool:
        cap = self._effective_cap(limit)
        if type(bundle_id) is not str or not _valid_signature(sig) or type(hmac_key) is not bytes:
            raise ValueError("invalid summary cache key")
        if row is not None and type(row) is not dict:
            raise ValueError("invalid summary cache row")
        row = _snapshot_json(row)
        cost = estimate_summary_entry_bytes(bundle_id, sig, row) + sys.getsizeof(hmac_key)
        with self._lock:
            self.pop(bundle_id, None)
            if cost > cap:
                self.trim(cap)
                return False
            while self and (self._bytes_used + cost) > cap:
                self.popitem(last=False)
            super().__setitem__(bundle_id, (sig, hmac_key, row))
            self._entry_bytes[bundle_id] = cost
            self._bytes_used += cost
            return True

    def trim(self, limit: int | None = None) -> int:
        cap = self._effective_cap(limit)
        with self._lock:
            evicted = 0
            while self and self._bytes_used > cap:
                self.popitem(last=False)
                evicted += 1
            return evicted

    def __getitem__(self, key: str) -> Any:
        sig, hmac_key, row = super().__getitem__(key)
        return sig, hmac_key, clone_json_value(row)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def items(self) -> ItemsView:
        return ItemsView(self)

    def values(self) -> ValuesView:
        return ValuesView(self)

    def __setitem__(self, key: str, value: Any) -> None:
        if not (isinstance(value, tuple) and len(value) == 3):
            raise TypeError("BoundedSummaryCache values must be (sig, hmac_key, row) tuples")
        self.put_entry(key, value[0], value[1], value[2])

    def setdefault(self, key: str, default: Any = None) -> Any:
        with self._lock:
            if key in self:
                return self[key]
            self[key] = default
            return self.get(key)

    def update(self, *args: Any, **kwargs: Any) -> None:
        items = dict(*args, **kwargs)
        for key, value in items.items():
            self[key] = value

    def __ior__(self, other: Any) -> "BoundedSummaryCache":
        self.update(other)
        return self

    def pop(self, key: str, *args: Any) -> Any:
        with self._lock:
            had = key in self
            result = super().pop(key, *args)
            if had:
                self._bytes_used = max(0, self._bytes_used - self._entry_bytes.pop(key, 0))
            return result

    def popitem(self, last: bool = True) -> tuple[str, Any]:
        with self._lock:
            key, value = super().popitem(last=last)
            self._bytes_used = max(0, self._bytes_used - self._entry_bytes.pop(key, 0))
            return key, value

    def __delitem__(self, key: str) -> None:
        with self._lock:
            super().__delitem__(key)
            self._bytes_used = max(0, self._bytes_used - self._entry_bytes.pop(key, 0))

    def clear(self) -> None:
        with self._lock:
            super().clear()
            self._entry_bytes.clear()
            self._bytes_used = 0
