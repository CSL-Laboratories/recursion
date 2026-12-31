"""LRU-bounded, byte-accounted summary cache for ``FlightBundleStore``.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import sys
from collections.abc import Callable, Mapping
from typing import Any

from recursion_core.workspace._flight_schema import (
    FLIGHT_ENVELOPE_SCHEMA,
    _HEX64_RE,
    _VALID_OUTCOMES,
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
        return {
            "bundle_id": valid,
            "run_id": str(zdr.get("run_id", valid)),
            "outcome": outcome,
            "hard_task": bool(zdr.get("hard_task", False)),
            "source": str(doc.get("source", "unknown")),
            "step_count": len(steps),
            "touched_paths": sorted({str(p) for p in (*read_set, *write_set)}),
            "pre_state_hash": str(braw.get("pre_state_hash", "")),
            "post_state_hash": str(braw.get("post_state_hash", "")),
            "boundary_pre_hash": str(braw.get("boundary_pre_hash", "")),
            "boundary_post_hash": str(braw.get("boundary_post_hash", "")),
            "size_bytes": len(raw),
            "promoted": bool(doc.get("promoted", False)),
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
    total += sys.getsizeof(row) + _DICT_ITEM_OVERHEAD_BYTES * len(row)
    stack = list(row.values())
    while stack:
        value = stack.pop()
        total += sys.getsizeof(value)
        if isinstance(value, dict):
            total += _DICT_ITEM_OVERHEAD_BYTES * len(value) + sum(map(sys.getsizeof, value))
            stack.extend(value.values())
        elif isinstance(value, (list, tuple)):
            stack.extend(value)
    return total


class BoundedSummaryCache(collections.OrderedDict):
    """LRU-bounded ``OrderedDict`` enforcing a strict byte ceiling on summary entries."""

    def __init__(self, max_bytes: int) -> None:
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValueError("max_summary_cache_bytes must be a non-negative int")
        super().__init__()
        self._max_bytes = max_bytes
        self._entry_bytes: dict[str, int] = {}
        self._bytes_used = 0

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def bytes_used(self) -> int:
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
        cached = super().get(bundle_id)
        if cached is not None and cached[0] == sig and cached[1] == hmac_key:
            self.move_to_end(bundle_id)
            return True, clone_json_value(cached[2])
        return False, None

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
        self.pop(bundle_id, None)
        row = clone_json_value(row)  # the entry is the cache's own: a later change to the caller's row is not cached
        cost = estimate_summary_entry_bytes(bundle_id, sig, row)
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
        evicted = 0
        while self and self._bytes_used > cap:
            self.popitem(last=False)
            evicted += 1
        return evicted

    def __setitem__(self, key: str, value: Any) -> None:
        if not (isinstance(value, tuple) and len(value) == 3):
            raise TypeError("BoundedSummaryCache values must be (sig, hmac_key, row) tuples")
        self.put_entry(key, value[0], value[1], value[2])

    def setdefault(self, key: str, default: Any = None) -> Any:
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
        had = key in self
        result = super().pop(key, *args)
        if had:
            self._bytes_used = max(0, self._bytes_used - self._entry_bytes.pop(key, 0))
        return result

    def popitem(self, last: bool = True) -> tuple[str, Any]:
        key, value = super().popitem(last=last)
        self._bytes_used = max(0, self._bytes_used - self._entry_bytes.pop(key, 0))
        return key, value

    def __delitem__(self, key: str) -> None:
        super().__delitem__(key)
        self._bytes_used = max(0, self._bytes_used - self._entry_bytes.pop(key, 0))

    def clear(self) -> None:
        super().clear()
        self._entry_bytes.clear()
        self._bytes_used = 0
