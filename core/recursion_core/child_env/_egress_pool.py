"""Bounded, thread-safe HTTP/1.1 keep-alive connection pool for ``EgressBroker``.

Every checkout is gated behind ``validate_egress`` in ``egress_broker.py`` before
calling ``checkout()``, pinning ``(transport, origin, resolved_ips, port, uds_path,
uds_identity, ssl_context_id)`` so DNS rebinding, proxy changes, UDS inode swaps,
and distinct ``SSLContext`` instances can never cross-reuse sockets.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
import contextlib
import itertools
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
_MAX_TIMEOUT_S = 1_000_000.0  # Windows stores socket timeouts in milliseconds in a C int.

PoolKey = tuple[str, str, tuple[str, ...], int, str | None, tuple[int, int] | None, int | str | None]


class StalePooledWriteError(ConnectionError):
    """Pooled keep-alive socket failed at zero bytes written before any request reached the wire."""


def close_socket_quietly(sock: socket.socket | None) -> None:
    if sock is None:
        return
    with contextlib.suppress(OSError):
        sock.close()


def _close_sockets_quietly(sockets: list[socket.socket]) -> None:
    first_exc: BaseException | None = None
    for sock in sockets:
        try:
            close_socket_quietly(sock)
        except BaseException as exc:  # noqa: BLE001 - finish closing remaining sockets before re-raising
            if first_exc is None:
                first_exc = exc
    if first_exc is not None:
        raise first_exc


def _is_finite_timestamp(value: object) -> bool:
    try:
        return (type(value) is int or type(value) is float) and math.isfinite(value)
    except OverflowError:  # an int no float can hold
        return False


def _tls_posture(ssl_context: Any) -> str:
    """The context's identity and how it verifies now, so tightening it never reuses a socket opened before."""
    names = ("verify_mode", "check_hostname", "minimum_version")
    return ":".join((str(id(ssl_context)), *(str(getattr(ssl_context, name, None)) for name in names)))


def _is_tls_eof_error(exc: BaseException) -> bool:
    tls = sys.modules.get("ssl")
    if tls is None:
        return False
    eof = getattr(tls, "SSLEOFError", None)
    zero = getattr(tls, "SSLZeroReturnError", None)
    tls_types = tuple(cls for cls in (eof, zero) if isinstance(cls, type) and issubclass(cls, BaseException))
    return bool(tls_types) and isinstance(exc, tls_types)


def _is_stale_write_error(exc: BaseException) -> bool:
    return isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)) or _is_tls_eof_error(exc)


def _send_chunk(sock: socket.socket, chunk: memoryview) -> int:
    written = sock.send(chunk)
    if type(written) is not int or not 0 <= written <= len(chunk):
        raise OSError("invalid socket write count")
    return written


def send_all_track_zero(
    sock: socket.socket,
    data: bytes,
    *,
    deadline_at: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Write all bytes in ``data`` within ``deadline_at``, raising ``StalePooledWriteError`` at 0 bytes sent."""
    if deadline_at is not None and not _is_finite_timestamp(deadline_at):
        raise TimeoutError("egress write timeout")
    view, sent = memoryview(data).cast("B"), 0
    settimeout = getattr(sock, "settimeout", None)
    while sent < len(view):
        if deadline_at is not None:
            now = clock()
            if not _is_finite_timestamp(now):
                raise TimeoutError("egress write timeout")
            rem = deadline_at - now
            if not _is_finite_timestamp(rem) or rem <= 0:
                raise TimeoutError("egress write timeout")
            if callable(settimeout):
                settimeout(min(rem, _MAX_TIMEOUT_S))
        try:
            written = _send_chunk(sock, view[sent:sent + 65536])
        except OSError as exc:
            if sent == 0 and _is_stale_write_error(exc):
                raise StalePooledWriteError("pooled socket closed before write") from None
            raise
        if written == 0:
            if sent == 0:
                raise StalePooledWriteError("pooled socket closed before write")
            raise BrokenPipeError("socket connection broken during write")
        sent += written
    if deadline_at is not None:
        now = clock()
        if not _is_finite_timestamp(now) or now > deadline_at:
            raise TimeoutError("egress write timeout")


def _wait_socket(sock: socket.socket, events: int, timeout_s: float, *, connect: bool = False) -> bool:
    if connect and sys.platform == "win32":
        _r, wlist, xlist = select.select([], [sock], [sock], timeout_s)
        return bool(wlist or xlist)
    with selectors.DefaultSelector() as sel:
        sel.register(sock, events)
        return bool(sel.select(timeout_s))


def _has_selectable_fd(sock: socket.socket) -> bool:
    fileno = getattr(sock, "fileno", None)
    if not callable(fileno): return False
    try: fd = fileno()
    except (OSError, TypeError, ValueError): return False
    return type(fd) is int and fd >= 0


def is_idle_socket_healthy(sock: socket.socket | None) -> bool:
    """Return True iff ``sock`` is open, selectable, has zero buffered TLS bytes, and no pending EOF/error."""
    if sock is None:
        return False
    pending_fn = getattr(sock, "pending", None)
    if callable(pending_fn):
        try:
            pending = pending_fn()
            if type(pending) is not int or pending != 0:
                return False
        except (OSError, ValueError):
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
    except (OSError, TypeError, ValueError, OverflowError):
        return False


def _uds_identity(uds_path: str | None) -> tuple[int, int] | None:
    if type(uds_path) is not str or not uds_path or "\0" in uds_path:
        return None
    try:
        st = os.lstat(uds_path)
    except (OSError, UnicodeError):
        return None
    return (st.st_dev, st.st_ino)


class _PoolEntry(NamedTuple):
    sock: socket.socket
    stored_at: float
    ssl_ctx_ref: weakref.ReferenceType[Any] | None
    seq: int
    weak_id: int | None = None


def _drain_dead_weak_locked(
    weak_socks: dict[int, weakref.ReferenceType[Any]],
    dead: deque[int],
) -> None:
    while True:
        try:
            key = dead.popleft()
        except IndexError:
            return
        weak_socks.pop(key, None)


def _on_weak_sock_dead(
    _ref: weakref.ReferenceType[Any],
    weak_socks: dict[int, weakref.ReferenceType[Any]],
    key: int,
    lock: threading.Lock,
    dead: deque[int],
) -> None:
    dead.append(key)
    while dead and lock.acquire(blocking=False):
        try:
            _drain_dead_weak_locked(weak_socks, dead)
        finally:
            lock.release()


def _close_weak_sockets(
    weak_socks: dict[int, weakref.ReferenceType[Any]],
    lock: threading.Lock,
    dead: deque[int] | None = None,
) -> None:
    with lock:
        if dead is not None:
            dead.clear()
        refs = list(weak_socks.values())
        weak_socks.clear()
    sockets = [sock for ref in refs if (sock := ref()) is not None]
    _close_sockets_quietly(sockets)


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
        if not _is_finite_timestamp(idle_ttl_s) or idle_ttl_s <= 0:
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
        self._weak_ids = itertools.count(1)
        self._weak_socks: dict[int, weakref.ReferenceType[Any]] = {}
        self._dead_weak_ids: deque[int] = deque()
        self._finalizer = weakref.finalize(
            self, _close_weak_sockets, self._weak_socks, self._lock, self._dead_weak_ids,
        )

    def make_key(
        self,
        target: Any,
        *,
        ssl_context: Any = None,
        ssl_factory_id: int | None = None,
    ) -> PoolKey | None:
        """Build a strict security-pinned pool key for ``target`` (or ``None`` if unpoolable)."""
        port = target.port
        if type(port) is not int or (port != 0 if target.transport == "uds" else not 1 <= port <= 65535):
            return None
        uds_ident: tuple[int, int] | None = None
        if target.transport == "uds":
            uds_ident = _uds_identity(target.uds_path)
            if uds_ident is None:
                return None
        ssl_key: int | str | None = None
        if target.transport == "https":
            if ssl_context is not None:
                ssl_key = _tls_posture(ssl_context)
            else:
                ssl_key = f"default:{ssl_factory_id}" if ssl_factory_id is not None else "default"
        return (
            target.transport,
            target.origin,
            tuple(sorted(set(target.resolved_ips))),
            port,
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
                self._register_locked(sock, key, from_pool=from_pool)

    def _register_locked(self, sock, key, *, from_pool: bool) -> None:
        try:
            self._track_checked_out_locked(sock, key, from_pool=from_pool)
        except BaseException:
            self._checked_out.pop(id(sock), None)
            raise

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

    def _is_expired(self, now: float, stored_at: float) -> bool:
        if not _is_finite_timestamp(now) or not _is_finite_timestamp(stored_at):
            return True
        age = now - stored_at
        return not (0.0 <= age < self._idle_ttl_s)

    def _discard_weak_locked(self, entry: _PoolEntry) -> None:
        if entry.weak_id is not None:
            self._weak_socks.pop(entry.weak_id, None)

    def _drop_idle_locked(self, sock: socket.socket) -> bool:
        """Remove ``sock`` if it is already idle here: filed twice, it would be lent to two callers at once."""
        for key, bucket in self._buckets.items():
            for index, entry in enumerate(bucket):
                if entry.sock is sock:
                    del bucket[index]
                    self._total -= 1
                    self._stale_dropped += 1
                    self._discard_weak_locked(entry)
                    if not bucket:
                        self._buckets.pop(key, None)
                    return True
        return False

    def _prune_expired_locked(self, now: float, stale: list[socket.socket]) -> None:
        empty_keys: list[PoolKey] = []
        for key, bucket in self._buckets.items():
            kept: list[_PoolEntry] = []
            for entry in bucket:
                if self._is_expired(now, entry.stored_at):
                    stale.append(entry.sock)
                    self._total -= 1
                    self._stale_dropped += 1
                    self._discard_weak_locked(entry)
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
        pending_sock: socket.socket | None = None
        try:
            while True:
                with self._lock:
                    _drain_dead_weak_locked(self._weak_socks, self._dead_weak_ids)
                    if self._closed:
                        self._misses += 1
                        break
                    bucket = self._buckets.get(key)
                    candidate: _PoolEntry | None = None
                    while bucket:
                        entry = bucket.pop()
                        pending_sock = entry.sock
                        self._total -= 1
                        self._discard_weak_locked(entry)
                        expired = self._is_expired(ts, entry.stored_at)
                        ctx_mismatch = entry.ssl_ctx_ref is not None and entry.ssl_ctx_ref() is not ssl_context
                        if not expired and not ctx_mismatch:
                            candidate = entry
                            break
                        stale.append(pending_sock)
                        pending_sock = None
                        self._stale_dropped += 1
                    if bucket is not None and not bucket:
                        self._buckets.pop(key, None)
                    if candidate is None:
                        self._misses += 1
                        break
                healthy = is_idle_socket_healthy(pending_sock)
                if not healthy:
                    stale.append(pending_sock)
                    pending_sock = None
                    with self._lock:
                        self._stale_dropped += 1
                    continue
                with self._lock:
                    _drain_dead_weak_locked(self._weak_socks, self._dead_weak_ids)
                    if self._closed:
                        stale.append(pending_sock)
                        pending_sock = None
                        self._misses += 1
                        break
                    self._register_locked(pending_sock, key, from_pool=True)
                    self._hits += 1
                    chosen, pending_sock = pending_sock, None
                    break
        finally:
            if pending_sock is not None:
                stale.append(pending_sock)
            try:
                _close_sockets_quietly(stale)
            except BaseException:
                if chosen is not None:
                    self.take_open_key(chosen)
                    _close_sockets_quietly([chosen])
                raise
        return chosen

    def checkin(
        self,
        key: PoolKey | None,
        sock: socket.socket,
        *,
        ssl_context: Any = None,
        now: float | None = None,
    ) -> bool:
        """Return a cleanly drained HTTP/1.1 keep-alive socket to the pool, or close it.

        A socket opened under another key, or one that is already idle here, is closed and never filed.
        """
        evicted: list[socket.socket] = []
        stored = False
        untracked = False
        try:
            reusable = key is not None and is_idle_socket_healthy(sock)
            ctx_ref: weakref.ReferenceType[Any] | None = None
            if reusable and ssl_context is not None:
                try:
                    ctx_ref = weakref.ref(ssl_context)
                except TypeError:
                    reusable = False
            ts = 0.0
            if reusable:
                raw_ts = self._clock() if now is None else now
                if _is_finite_timestamp(raw_ts):
                    ts = float(raw_ts)
                else:
                    reusable = False
            if not reusable:
                return False
            with self._lock:
                opened = self._checked_out.pop(id(sock), None)
                untracked = True
                misfiled = opened is not None and opened[0]() is sock and opened[2] != key
                if not self._drop_idle_locked(sock) and not misfiled and not self._closed:
                    _drain_dead_weak_locked(self._weak_socks, self._dead_weak_ids)
                    weak_id: int | None = None
                    sock_ref: weakref.ReferenceType[Any] | None = None
                    try:
                        wid = next(self._weak_ids)
                        sock_ref = weakref.ref(
                            sock,
                            lambda ref, ws=self._weak_socks, k=wid, lk=self._lock, dq=self._dead_weak_ids: (
                                _on_weak_sock_dead(ref, ws, k, lk, dq)
                            ),
                        )
                        weak_id = wid
                    except TypeError:
                        sock_ref = None
                    if self._total >= self._max_total or len(self._buckets.get(key, ())) >= self._max_per_key:
                        self._prune_expired_locked(ts, evicted)
                    bucket = self._buckets.get(key, [])
                    while len(bucket) >= self._max_per_key:
                        dropped = bucket.pop(0)
                        evicted.append(dropped.sock)
                        self._total -= 1
                        self._evictions += 1
                        self._discard_weak_locked(dropped)
                    while self._total >= self._max_total:
                        oldest_key = min(
                            (k for k, items in self._buckets.items() if items),
                            key=lambda k: self._buckets[k][0].seq,
                            default=None,
                        )
                        if oldest_key is None:
                            self._total = 0
                            break
                        oldest_bucket = self._buckets[oldest_key]
                        dropped = oldest_bucket.pop(0)
                        evicted.append(dropped.sock)
                        self._total -= 1
                        self._evictions += 1
                        if not oldest_bucket:
                            self._buckets.pop(oldest_key, None)
                        self._discard_weak_locked(dropped)
                    bucket = self._buckets.setdefault(key, [])
                    prev_seq, prev_total, prev_checkins = self._seq, self._total, self._checkins
                    try:
                        entry = _PoolEntry(sock, ts, ctx_ref, self._seq + 1, weak_id)
                        bucket.append(entry)
                        if weak_id is not None and sock_ref is not None:
                            self._weak_socks[weak_id] = sock_ref
                        self._seq += 1
                        self._total += 1
                        self._checkins += 1
                        stored = True
                    except BaseException:
                        if not stored:
                            if bucket and bucket[-1].sock is sock:
                                bucket.pop()
                            if not bucket:
                                self._buckets.pop(key, None)
                            if weak_id is not None:
                                self._weak_socks.pop(weak_id, None)
                            self._seq, self._total, self._checkins = prev_seq, prev_total, prev_checkins
                        raise
            return stored
        finally:
            if not stored and not untracked:
                with self._lock:
                    self._checked_out.pop(id(sock), None)
                    self._drop_idle_locked(sock)
            to_close = evicted if stored else [sock, *evicted]
            _close_sockets_quietly(to_close)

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
            self._weak_socks.clear()
            self._dead_weak_ids.clear()
            self._total = 0
            self._checked_out.clear()
        _close_sockets_quietly(sockets)

    def __enter__(self) -> EgressConnectionPool:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
