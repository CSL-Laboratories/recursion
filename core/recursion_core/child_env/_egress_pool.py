"""Bounded, thread-safe HTTP/1.1 keep-alive connection pool for ``EgressBroker``.

Every checkout is gated behind ``validate_egress`` in ``egress_broker.py`` before
calling ``checkout()``, pinning ``(transport, origin, resolved_ips, port, uds_path,
uds_identity, ssl_context_id)`` so DNS rebinding, proxy changes, UDS inode swaps,
and distinct ``SSLContext`` instances can never cross-reuse sockets.
"""

from __future__ import annotations

from collections.abc import Callable
import contextlib
import math
import os
import select
import selectors
import socket
import sys
import threading
import time
from typing import Any, NamedTuple
import weakref

__all__ = [
    "DEFAULT_IDLE_TTL_S",
    "DEFAULT_MAX_PER_KEY",
    "DEFAULT_MAX_TOTAL",
    "EgressConnectionPool",
    "PoolKey",
    "StalePooledWriteError",
    "close_socket_quietly",
    "is_idle_socket_healthy",
    "send_all_track_zero",
]

DEFAULT_MAX_TOTAL = 32
DEFAULT_MAX_PER_KEY = 8
DEFAULT_IDLE_TTL_S = 30.0

PoolKey = tuple[str, str, tuple[str, ...], int, str | None, tuple[int, int] | None, int | str | None]


class StalePooledWriteError(ConnectionError):
    """Pooled keep-alive socket failed at zero bytes written before any request reached the wire."""


def close_socket_quietly(sock: socket.socket | None) -> None:
    if sock is None:
        return
    with contextlib.suppress(OSError):
        sock.close()


def send_all_track_zero(
    sock: socket.socket,
    data: bytes,
    *,
    deadline_at: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Write all bytes in ``data`` within ``deadline_at``, raising ``StalePooledWriteError`` at 0 bytes sent."""
    view, sent = memoryview(data), 0
    settimeout = getattr(sock, "settimeout", None)
    while sent < len(view):
        if deadline_at is not None:
            rem = deadline_at - clock()
            if rem <= 0:
                raise TimeoutError("egress write timeout")
            if callable(settimeout):
                settimeout(max(0.001, rem))
        try:
            written = sock.send(view[sent:sent + 65536])
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            if sent == 0:
                raise StalePooledWriteError("pooled socket closed before write") from None
            raise
        if written == 0:
            if sent == 0:
                raise StalePooledWriteError("pooled socket closed before write")
            raise BrokenPipeError("socket connection broken during write")
        sent += written


def is_idle_socket_healthy(sock: socket.socket | None) -> bool:
    """Return True iff ``sock`` is open, selectable, has zero buffered TLS bytes, and no pending EOF/error."""
    if sock is None:
        return False
    pending_fn = getattr(sock, "pending", None)
    if callable(pending_fn):
        try:
            if pending_fn() > 0:
                return False
        except OSError:
            return False
    fileno_fn = getattr(sock, "fileno", None)
    if not callable(fileno_fn):
        return False
    try:
        fd = fileno_fn()
        if type(fd) is not int or fd < 0:
            return False
        if sys.platform == "win32":
            rlist, _, xlist = select.select([sock], [], [sock], 0.0)
            return not rlist and not xlist
        poll_fn = getattr(select, "poll", None)
        if poll_fn is not None:
            poller = poll_fn()
            poller.register(fd, select.POLLIN | select.POLLERR | select.POLLHUP | select.POLLNVAL)
            return not poller.poll(0)
        with selectors.DefaultSelector() as sel:
            sel.register(sock, selectors.EVENT_READ)
            return not sel.select(0.0)
    except (OSError, TypeError, ValueError):
        return False


def _uds_identity(uds_path: str | None) -> tuple[int, int] | None:
    if not uds_path:
        return None
    try:
        st = os.lstat(uds_path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


class _PoolEntry(NamedTuple):
    sock: socket.socket
    stored_at: float
    ssl_ctx_ref: weakref.ReferenceType[Any] | None
    seq: int


def _close_buckets(buckets: dict[PoolKey, list[_PoolEntry]], lock: threading.Lock) -> None:
    with lock:
        sockets = [entry.sock for entries in buckets.values() for entry in entries]
        buckets.clear()
    for sock in sockets:
        close_socket_quietly(sock)


class EgressConnectionPool:
    """Thread-safe bounded LIFO HTTP/1.1 keep-alive pool with idle health and TTL guards."""

    def __init__(
        self,
        *,
        max_total: int = DEFAULT_MAX_TOTAL,
        max_per_key: int = DEFAULT_MAX_PER_KEY,
        idle_ttl_s: float = DEFAULT_IDLE_TTL_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        for name, val in (("max_total", max_total), ("max_per_key", max_per_key)):
            if type(val) is not int or val < 1:
                raise ValueError(f"{name} must be a positive integer")
        if isinstance(idle_ttl_s, bool) or not isinstance(idle_ttl_s, (int, float)) or not math.isfinite(idle_ttl_s) or idle_ttl_s <= 0:
            raise ValueError("idle_ttl_s must be a finite positive number")
        self._max_total = max_total
        self._max_per_key = min(max_per_key, max_total)
        self._idle_ttl_s = float(idle_ttl_s)
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[PoolKey, list[_PoolEntry]] = {}
        self._total = 0
        self._seq = 0
        self._closed = False
        self._hits = 0
        self._misses = 0
        self._checkins = 0
        self._evictions = 0
        self._stale_dropped = 0
        self._checked_out: dict[int, tuple[weakref.ReferenceType[Any], bool, PoolKey]] = {}
        self._finalizer = weakref.finalize(self, _close_buckets, self._buckets, self._lock)

    def make_key(
        self,
        target: Any,
        *,
        ssl_context: Any = None,
        ssl_factory_id: int | None = None,
    ) -> PoolKey | None:
        """Build a strict security-pinned pool key for ``target`` (or ``None`` if unpoolable)."""
        uds_ident: tuple[int, int] | None = None
        if target.transport == "uds":
            uds_ident = _uds_identity(target.uds_path)
            if uds_ident is None:
                return None
        ssl_key: int | str | None = None
        if target.transport == "https":
            if ssl_context is not None:
                ssl_key = id(ssl_context)
            else:
                ssl_key = f"default:{ssl_factory_id}" if ssl_factory_id is not None else "default"
        return (
            target.transport,
            target.origin,
            tuple(sorted(set(target.resolved_ips))),
            int(target.port),
            target.uds_path,
            uds_ident,
            ssl_key,
        )

    def _track_checked_out_locked(self, sock: socket.socket, key: PoolKey, *, from_pool: bool) -> None:
        if len(self._checked_out) >= 64:
            dead = [k for k, entry in self._checked_out.items() if entry[0]() is None]
            for k in dead:
                self._checked_out.pop(k, None)
        try:
            self._checked_out[id(sock)] = (weakref.ref(sock), from_pool, key)
        except TypeError:
            pass

    def track_open(self, sock: socket.socket, key: PoolKey | None, *, from_pool: bool = False) -> None:
        """Record the open-time ``PoolKey`` for ``sock`` so check-in cannot cross-file a rotated endpoint."""
        if key is None:
            return
        with self._lock:
            if not self._closed:
                self._track_checked_out_locked(sock, key, from_pool=from_pool)

    def take_pooled_flag(self, sock: socket.socket | None) -> bool:
        """Consume and return True iff ``sock`` was checked out from this pool (preserving its open key)."""
        if sock is None:
            return False
        with self._lock:
            entry = self._checked_out.get(id(sock))
            if entry is None or entry[0]() is not sock:
                return False
            self._checked_out[id(sock)] = (entry[0], False, entry[2])
            return entry[1]

    def take_open_key(self, sock: socket.socket | None) -> PoolKey | None:
        """Pop and return the open-time ``PoolKey`` recorded for ``sock``, or ``None``."""
        if sock is None:
            return None
        with self._lock:
            entry = self._checked_out.pop(id(sock), None)
        return entry[2] if entry is not None and entry[0]() is sock else None

    def _prune_expired_locked(self, now: float, stale: list[socket.socket]) -> None:
        empty_keys: list[PoolKey] = []
        for key, bucket in self._buckets.items():
            kept: list[_PoolEntry] = []
            for entry in bucket:
                if now - entry.stored_at >= self._idle_ttl_s:
                    stale.append(entry.sock)
                    self._total -= 1
                    self._stale_dropped += 1
                else:
                    kept.append(entry)
            if kept:
                self._buckets[key] = kept
            else:
                empty_keys.append(key)
        for key in empty_keys:
            self._buckets.pop(key, None)

    def checkout(
        self,
        key: PoolKey | None,
        *,
        ssl_context: Any = None,
        now: float | None = None,
    ) -> socket.socket | None:
        """Pop the freshest healthy idle socket matching ``key``, or return ``None``."""
        if key is None:
            with self._lock:
                self._misses += 1
            return None
        ts = self._clock() if now is None else now
        stale: list[socket.socket] = []
        chosen: socket.socket | None = None
        with self._lock:
            if self._closed:
                self._misses += 1
                return None
            bucket = self._buckets.get(key)
            while bucket:
                entry = bucket.pop()
                self._total -= 1
                expired = (ts - entry.stored_at) >= self._idle_ttl_s
                ctx_mismatch = entry.ssl_ctx_ref is not None and entry.ssl_ctx_ref() is not ssl_context
                if not expired and not ctx_mismatch and is_idle_socket_healthy(entry.sock):
                    chosen = entry.sock
                    self._hits += 1
                    self._track_checked_out_locked(chosen, key, from_pool=True)
                    break
                stale.append(entry.sock)
                self._stale_dropped += 1
            if bucket is not None and not bucket:
                self._buckets.pop(key, None)
            if chosen is None:
                self._misses += 1
        for sock in stale:
            close_socket_quietly(sock)
        return chosen

    def checkin(
        self,
        key: PoolKey | None,
        sock: socket.socket,
        *,
        ssl_context: Any = None,
        now: float | None = None,
    ) -> bool:
        """Return a cleanly drained HTTP/1.1 keep-alive socket to the pool, or close it."""
        try:
            reusable = key is not None and is_idle_socket_healthy(sock)
            ctx_ref: weakref.ReferenceType[Any] | None = None
            if reusable and ssl_context is not None:
                try:
                    ctx_ref = weakref.ref(ssl_context)
                except TypeError:
                    reusable = False
            if reusable:
                ts = self._clock() if now is None else now
        except BaseException:
            self.take_open_key(sock)
            close_socket_quietly(sock)
            raise
        if not reusable:
            self.take_open_key(sock)
            close_socket_quietly(sock)
            return False
        evicted: list[socket.socket] = []
        stored = False
        with self._lock:
            self._checked_out.pop(id(sock), None)
            if not self._closed:
                if self._total >= self._max_total or len(self._buckets.get(key, ())) >= self._max_per_key:
                    self._prune_expired_locked(ts, evicted)
                bucket = self._buckets.setdefault(key, [])
                while len(bucket) >= self._max_per_key:
                    evicted.append(bucket.pop(0).sock)
                    self._total -= 1
                    self._evictions += 1
                while self._total >= self._max_total:
                    oldest_key = min(
                        (k for k, items in self._buckets.items() if items),
                        key=lambda k: self._buckets[k][0].seq,
                    )
                    oldest_bucket = self._buckets[oldest_key]
                    evicted.append(oldest_bucket.pop(0).sock)
                    self._total -= 1
                    self._evictions += 1
                    if not oldest_bucket:
                        self._buckets.pop(oldest_key, None)
                bucket = self._buckets.setdefault(key, [])
                self._seq += 1
                bucket.append(_PoolEntry(sock=sock, stored_at=ts, ssl_ctx_ref=ctx_ref, seq=self._seq))
                self._total += 1
                self._checkins += 1
                stored = True
        for dead in evicted:
            close_socket_quietly(dead)
        if not stored:
            close_socket_quietly(sock)
        return stored

    def idle_count(self) -> int:
        with self._lock:
            return self._total

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "idle": self._total,
                "hits": self._hits,
                "misses": self._misses,
                "checkins": self._checkins,
                "evictions": self._evictions,
                "stale_dropped": self._stale_dropped,
            }

    def close(self) -> None:
        with self._lock:
            self._closed = True
            sockets = [entry.sock for entries in self._buckets.values() for entry in entries]
            self._buckets.clear()
            self._total = 0
            self._checked_out.clear()
        for sock in sockets:
            close_socket_quietly(sock)

    def __enter__(self) -> EgressConnectionPool:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
