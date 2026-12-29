"""Bounded, thread-safe HTTP/1.1 keep-alive connection pool for ``EgressBroker``.

Every checkout is gated behind ``validate_egress`` in ``egress_broker.py`` before
calling ``checkout()``, pinning ``(transport, origin, resolved_ips, port, uds_path,
uds_identity, ssl_context_id)`` so DNS rebinding, proxy changes, UDS inode swaps,
and distinct ``SSLContext`` instances can never cross-reuse sockets.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Callable
import contextlib
import heapq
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
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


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
            rem = deadline_at - clock()
            if not _is_finite_timestamp(rem) or rem <= 0:
                raise TimeoutError("egress write timeout")
            if callable(settimeout):
                settimeout(rem)
        try:
            written = sock.send(view[sent:sent + 65536])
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
        rem_after = deadline_at - clock()
        if not _is_finite_timestamp(rem_after) or rem_after < 0:
            raise TimeoutError("egress write timeout")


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
    weak_id: int | None = None


class _SeqBucket:
    """O(1) LIFO/FIFO/by-seq idle bucket backed by OrderedDict without invoking socket equality."""

    __slots__ = ("_entries",)

    def __init__(self) -> None:
        self._entries: OrderedDict[int, _PoolEntry] = OrderedDict()

    def __len__(self) -> int:
        return len(self._entries)

    def __bool__(self) -> bool:
        return bool(self._entries)

    def __iter__(self):
        return iter(self._entries.values())

    def append(self, entry: _PoolEntry) -> None:
        self._entries[entry.seq] = entry

    def pop(self) -> _PoolEntry:
        return self._entries.popitem(last=True)[1]

    def popleft(self) -> _PoolEntry:
        return self._entries.popitem(last=False)[1]

    def pop_seq(self, seq: int) -> _PoolEntry | None:
        return self._entries.pop(seq, None)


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


def _drain_dead_checked_out_locked(
    checked_out: dict[int, tuple[weakref.ReferenceType[Any], bool, PoolKey]],
    dead: deque[tuple[int, weakref.ReferenceType[Any]]],
) -> None:
    while True:
        try:
            sock_id, dead_ref = dead.popleft()
        except IndexError:
            return
        entry = checked_out.get(sock_id)
        if entry is not None and entry[0] is dead_ref:
            checked_out.pop(sock_id, None)


def _on_checked_out_dead(
    ref: weakref.ReferenceType[Any],
    pool_ref: weakref.ReferenceType[EgressConnectionPool],
    sock_id: int,
    lock: threading.Lock,
    dead: deque[tuple[int, weakref.ReferenceType[Any]]],
) -> None:
    dead.append((sock_id, ref))
    while dead and lock.acquire(blocking=False):
        try:
            pool_obj = pool_ref()
            if pool_obj is None:
                dead.clear()
                return
            _drain_dead_checked_out_locked(pool_obj._checked_out, dead)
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
        if isinstance(idle_ttl_s, bool) or not isinstance(idle_ttl_s, (int, float)) or not math.isfinite(idle_ttl_s) or idle_ttl_s <= 0:
            raise ValueError("idle_ttl_s must be a finite positive number")
        self._max_total = max_total
        self._max_per_key = min(max_per_key, max_total)
        self._idle_ttl_s = float(idle_ttl_s)
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[PoolKey, _SeqBucket] = {}
        self._idle_order: OrderedDict[int, tuple[PoolKey, float]] = OrderedDict()
        self._expiry_min: list[tuple[float, int]] = []
        self._expiry_max: list[tuple[float, int]] = []
        self._total = 0
        self._seq = 0
        self._closed = False
        self._hits = 0
        self._misses = 0
        self._checkins = 0
        self._evictions = 0
        self._stale_dropped = 0
        self._checked_out: dict[int, tuple[weakref.ReferenceType[Any], bool, PoolKey]] = {}
        self._dead_checked_out: deque[tuple[int, weakref.ReferenceType[Any]]] = deque()
        self._self_ref: weakref.ReferenceType[EgressConnectionPool] = weakref.ref(self)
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
        _drain_dead_checked_out_locked(self._checked_out, self._dead_checked_out)
        sock_id = id(sock)
        try:
            ref = weakref.ref(
                sock,
                lambda r, pr=self._self_ref, sid=sock_id, lk=self._lock, dq=self._dead_checked_out: (
                    _on_checked_out_dead(r, pr, sid, lk, dq)
                ),
            )
            self._checked_out[sock_id] = (ref, from_pool, key)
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
            _drain_dead_checked_out_locked(self._checked_out, self._dead_checked_out)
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
            _drain_dead_checked_out_locked(self._checked_out, self._dead_checked_out)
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

    def _maybe_compact_heaps_locked(self) -> None:
        if self._total <= 0 and not self._buckets:
            self._idle_order.clear()
            self._expiry_min.clear()
            self._expiry_max.clear()
            return
        limit = max(64, 4 * self._total)
        if len(self._expiry_min) > limit or len(self._expiry_max) > limit:
            self._expiry_min = [(stored_at, seq) for seq, (_k, stored_at) in self._idle_order.items()]
            self._expiry_max = [(-stored_at, seq) for seq, (_k, stored_at) in self._idle_order.items()]
            heapq.heapify(self._expiry_min)
            heapq.heapify(self._expiry_max)

    def _pop_bucket_seq_locked(self, key: PoolKey, seq: int) -> _PoolEntry | None:
        bucket = self._buckets.get(key)
        if not bucket:
            return None
        entry = bucket.pop_seq(seq)
        if entry is not None and not bucket:
            self._buckets.pop(key, None)
        return entry

    def _expire_seq_locked(self, seq: int, stale: list[socket.socket]) -> None:
        rec = self._idle_order.pop(seq, None)
        if rec is None:
            return
        key, _stored_at = rec
        entry = self._pop_bucket_seq_locked(key, seq)
        if entry is None:
            return
        stale.append(entry.sock)
        self._total -= 1
        self._stale_dropped += 1
        self._discard_weak_locked(entry)

    def _prune_expired_locked(self, now: float, stale: list[socket.socket]) -> None:
        if not _is_finite_timestamp(now):
            for seq in list(self._idle_order):
                self._expire_seq_locked(seq, stale)
            self._maybe_compact_heaps_locked()
            return
        while self._expiry_min:
            top_ts, top_seq = self._expiry_min[0]
            if top_seq not in self._idle_order:
                heapq.heappop(self._expiry_min)
                continue
            if not self._is_expired(now, top_ts):
                break
            heapq.heappop(self._expiry_min)
            self._expire_seq_locked(top_seq, stale)
        while self._expiry_max:
            neg_ts, top_seq = self._expiry_max[0]
            if -neg_ts <= now:
                break
            heapq.heappop(self._expiry_max)
            if top_seq in self._idle_order:
                self._expire_seq_locked(top_seq, stale)
        self._maybe_compact_heaps_locked()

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
                        self._idle_order.pop(entry.seq, None)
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
                    self._maybe_compact_heaps_locked()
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
                    self._hits += 1
                    self._track_checked_out_locked(pending_sock, key, from_pool=True)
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
        """Return a cleanly drained HTTP/1.1 keep-alive socket to the pool, or close it."""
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
                _drain_dead_checked_out_locked(self._checked_out, self._dead_checked_out)
                self._checked_out.pop(id(sock), None)
                untracked = True
                if not self._closed:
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
                    existing_bucket = self._buckets.get(key)
                    if existing_bucket is not None:
                        while len(existing_bucket) >= self._max_per_key:
                            dropped = existing_bucket.popleft()
                            evicted.append(dropped.sock)
                            self._idle_order.pop(dropped.seq, None)
                            self._total -= 1
                            self._evictions += 1
                            if not existing_bucket:
                                self._buckets.pop(key, None)
                            self._discard_weak_locked(dropped)
                    while self._total >= self._max_total:
                        dropped: _PoolEntry | None = None
                        while self._idle_order:
                            oldest_seq, (cand_key, _cand_ts) = self._idle_order.popitem(last=False)
                            cand_bucket = self._buckets.get(cand_key)
                            if cand_bucket is None:
                                continue
                            dropped = cand_bucket.pop_seq(oldest_seq)
                            if dropped is None:
                                continue
                            if not cand_bucket:
                                self._buckets.pop(cand_key, None)
                            break
                        if dropped is None:
                            self._total = 0
                            break
                        evicted.append(dropped.sock)
                        self._total -= 1
                        self._evictions += 1
                        self._discard_weak_locked(dropped)
                    self._seq += 1
                    seq = self._seq
                    entry = _PoolEntry(sock=sock, stored_at=ts, ssl_ctx_ref=ctx_ref, seq=seq, weak_id=weak_id)
                    bucket = self._buckets.setdefault(key, _SeqBucket())
                    prev_total, prev_checkins = self._total, self._checkins
                    appended = False
                    try:
                        bucket.append(entry)
                        appended = True
                        if weak_id is not None and sock_ref is not None:
                            self._weak_socks[weak_id] = sock_ref
                        self._idle_order[seq] = (key, ts)
                        heapq.heappush(self._expiry_min, (ts, seq))
                        heapq.heappush(self._expiry_max, (-ts, seq))
                        self._total += 1
                        self._checkins += 1
                        self._maybe_compact_heaps_locked()
                        stored = True
                    except BaseException:
                        if not stored:
                            if appended:
                                bucket.pop_seq(seq)
                            if not bucket:
                                self._buckets.pop(key, None)
                            self._idle_order.pop(seq, None)
                            if weak_id is not None:
                                self._weak_socks.pop(weak_id, None)
                            self._total, self._checkins = prev_total, prev_checkins
                            if self._total == 0 and not self._buckets:
                                self._expiry_min.clear()
                                self._expiry_max.clear()
                        raise
            return stored
        finally:
            if not stored and not untracked:
                self.take_open_key(sock)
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
            self._idle_order.clear()
            self._expiry_min.clear()
            self._expiry_max.clear()
            self._weak_socks.clear()
            self._dead_weak_ids.clear()
            self._total = 0
            self._checked_out.clear()
            self._dead_checked_out.clear()
        _close_sockets_quietly(sockets)

    def __enter__(self) -> EgressConnectionPool:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
