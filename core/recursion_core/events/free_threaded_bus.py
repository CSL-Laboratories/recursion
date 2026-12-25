"""A bounded in-process event bus whose deliveries borrow the publisher's bytes, safe with the GIL off.

Built for CPython 3.12 and the free-threaded 3.14t build run with ``-X gil=0``. Standard library only.

The slab and its slots
    The bus owns ONE ``bytearray`` (the slab, never resized) cut into ``slots`` slots of ``slot_bytes`` each,
    used as a ring. ``publish`` copies the payload into a free slot through a fresh ``memoryview`` of the slab
    that it releases at once, and gives the slot the next sequence number. A slot is free when no queued
    delivery names it and no export pins it. When no slot is free the publisher waits up to its ``timeout``
    and then raises ``BusBackpressure``: the bus never overwrites a slot a reader may still see.

Leases (one export each)
    ``Subscription.poll`` hands out a ``SlabLease``. Each lease makes its own root view, a new
    ``memoryview(slab)[start:end]`` made read-only, through the buffer protocol (``__buffer__``). No
    ``memoryview`` object is ever shared between two leases, so one thread releasing its view can never leave
    another thread holding a released one (the ``mbuf->exports`` hazard). The slot stays pinned until the last
    view taken from the lease, slices included, is released (``__release_buffer__``).

Revocation at call exit
    ``SlabLease.revoke`` releases the lease's root view and marks the lease revoked: ``lease.view`` then raises
    ``LeaseRevoked`` and a kept reference to the old root view raises ``ValueError`` on use. ``dispatch`` and
    ``with lease:`` revoke when the call returns or raises, so nothing a handler kept stays readable after it.
    A slice a handler kept keeps its slot pinned (never rewritten) until it is released; ``stats`` counts it.

Order, overflow and shutdown
    Sequence numbers and the enqueue to every subscriber happen under one lock, in subscription order, so every
    subscriber of a topic sees the same order and each publisher's events in the order it published them. A full
    subscription either drops its oldest queued delivery (``DROP_OLDEST``) or is detached (``DISCONNECT``); both
    are counted. ``shutdown`` stops the bus, discards queued deliveries and revokes every live lease itself, so
    a clean stop never waits for ``__del__`` or interpreter exit. Call it once consumer threads have stopped.
    Racing ``shutdown`` calls are serialized: each waits until every lease is revoked and gets the one report.

Interpreter exit
    A bus not shut down by its owner is shut down by an ``atexit`` hook, which runs before module teardown:
    a lease kept in a module global is revoked there, while its class can still be found. Without that, the
    final release of such a view during teardown can find ``__release_buffer__`` already gone and CPython
    prints an ignored ``AttributeError``. A slice a caller still holds at exit cannot be released by the bus;
    ``shutdown`` reports it in ``residual_pins``. Release slices (``with`` blocks) before exit.
"""

from __future__ import annotations

import atexit
import collections
import threading
import time
import weakref
from dataclasses import dataclass

__all__ = ["DISCONNECT", "DROP_OLDEST", "BusBackpressure", "BusError", "BusStats", "BusStopped", "FreeThreadedBus",
           "LeaseRevoked", "ShutdownReport", "SlabLease", "Subscription"]

DROP_OLDEST = "drop_oldest"
DISCONNECT = "disconnect"
_POLICIES = (DROP_OLDEST, DISCONNECT)
_PYBUF_WRITABLE = 0x0001
_MAX_SLOTS = 1 << 16
_MAX_SLOT_BYTES = 1 << 24
_LIVE_LOCK = threading.Lock()
_LIVE: weakref.WeakSet = weakref.WeakSet()


class BusError(RuntimeError):
    """Base class of the bus's own refusals."""


class BusStopped(BusError):
    """The bus was shut down: no publish, subscribe or new export."""


class BusBackpressure(BusError):
    """No free slot came within the publisher's timeout; nothing was published."""


class LeaseRevoked(BusError):
    """The lease was revoked (call exit, ``revoke`` or ``shutdown``); its bytes may not be read through it."""


@dataclass(frozen=True)
class BusStats:
    published: int
    delivered: int
    revoked: int
    dropped: int
    disconnected: int
    backpressure: int
    pinned: int
    pending: int
    live_leases: int


@dataclass(frozen=True)
class ShutdownReport:
    revoked_leases: int
    discarded_pending: int
    residual_pins: int


class SlabLease:
    """One delivery: a read-only view of one slot, owned by one thread, revoked at the end of its call."""

    __slots__ = ("_bus", "_slot", "_sequence", "_topic", "_length", "_export", "_exported", "_root", "__weakref__")

    def __init__(self, bus: FreeThreadedBus, slot: int, sequence: int, topic: str, length: int) -> None:
        self._bus = bus
        self._slot = slot
        self._sequence = sequence
        self._topic = topic
        self._length = length
        self._export: memoryview | None = None
        self._exported = False
        self._root: memoryview | None = None

    @property
    def topic(self) -> str:
        return self._topic

    @property
    def sequence(self) -> int:
        return self._sequence

    @property
    def nbytes(self) -> int:
        return self._length

    @property
    def revoked(self) -> bool:
        return self._root is None

    @property
    def view(self) -> memoryview:
        """The lease's read-only root view. Slice it freely on the owning thread; never hand it to another."""

        root = self._root
        if root is None:
            raise LeaseRevoked(f"lease of sequence {self._sequence} was revoked")
        return root

    def tobytes(self) -> bytes:
        """A detached copy of the payload, which stays valid after the lease is revoked."""

        return self.view.tobytes()

    def revoke(self) -> bool:
        """Release the root view and refuse any later read through this lease. True when this call revoked it."""

        bus = self._bus
        with bus._lock:
            root = self._root
            if root is None:
                return False
            self._root = None
            bus._leases.discard(self)
            bus._revoked += 1
        try:
            root.release()
        except BufferError:
            # A buffer export of the root itself is still open; the slot stays pinned until that export ends.
            pass
        return True

    def __enter__(self) -> SlabLease:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.revoke()

    def __buffer__(self, flags: int) -> memoryview:
        if flags & _PYBUF_WRITABLE:
            raise BufferError("a slab lease is read-only")
        bus = self._bus
        with bus._lock:
            if self._exported:
                raise BufferError("a slab lease exports its slot once")
            if bus._sequences[self._slot] != self._sequence:
                raise LeaseRevoked(f"slot no longer holds sequence {self._sequence}")
            self._exported = True
            start = self._slot * bus._stride
            with memoryview(bus._slab) as whole:
                export = whole[start:start + self._length].toreadonly()
            bus._pins[self._slot] += 1
            self._export = export
            return export

    def __release_buffer__(self, view: memoryview) -> None:
        # Reads instance state only, never module globals, so a release that comes late in interpreter teardown
        # finds what it needs; a lease cleared by the collector simply has nothing left to unpin.
        export = getattr(self, "_export", None)
        if export is None or view is not export:
            return
        self._export = None
        view.release()
        bus = getattr(self, "_bus", None)
        if bus is not None:
            bus._unpin(self._slot)


class Subscription:
    """A bounded FIFO of deliveries for one topic. Poll it from one consumer thread."""

    def __init__(self, bus: FreeThreadedBus, ident: int, topic: str, capacity: int, policy: str) -> None:
        self._bus = bus
        self.ident = ident
        self.topic = topic
        self.capacity = capacity
        self.policy = policy
        self._queue: collections.deque[tuple[int, int]] = collections.deque()
        self._dropped = 0
        self._active = True

    @property
    def active(self) -> bool:
        with self._bus._lock:
            return self._active

    @property
    def pending(self) -> int:
        with self._bus._lock:
            return len(self._queue)

    @property
    def dropped(self) -> int:
        with self._bus._lock:
            return self._dropped

    def poll(self) -> SlabLease | None:
        """The next delivery as a live lease, or None. Revoke it (``with lease:``) when done."""

        bus = self._bus
        with bus._lock:
            if not self._queue:
                return None
            slot, sequence = self._queue.popleft()
            lease = SlabLease(bus, slot, sequence, self.topic, bus._lengths[slot])
            # The queued reference keeps the slot until the export below pins it; both happen under the lock.
            lease._root = memoryview(lease)
            bus._refs[slot] -= 1
            bus._leases.add(lease)
            bus._delivered += 1
            return lease

    def dispatch(self, handler, limit: int | None = None) -> int:
        """Call ``handler(lease)`` for queued deliveries; each lease is revoked as its call exits. Returns calls."""

        calls = 0
        while limit is None or calls < limit:
            lease = self.poll()
            if lease is None:
                break
            try:
                handler(lease)
            finally:
                lease.revoke()
            calls += 1
        return calls

    def cancel(self) -> int:
        """Detach from the bus and drop what is queued. Returns the number dropped."""

        bus = self._bus
        with bus._lock:
            return bus._detach_locked(self)

    def _offer_locked(self, slot: int, sequence: int) -> None:
        bus = self._bus
        if not self._active:
            return
        if len(self._queue) >= self.capacity:
            if self.policy == DISCONNECT:
                lost = bus._detach_locked(self) + 1  # what was queued, and the delivery that found it full
                self._dropped += lost
                bus._dropped += lost
                bus._disconnected += 1
                return
            old_slot, _ = self._queue.popleft()
            bus._refs[old_slot] -= 1
            self._dropped += 1
            bus._dropped += 1
        self._queue.append((slot, sequence))
        bus._refs[slot] += 1


class FreeThreadedBus:
    """A topic fan-out bus over one slab of constant size. Every method may be called from any thread."""

    def __init__(self, slots: int = 64, slot_bytes: int = 4096) -> None:
        for name, value, top in (("slots", slots, _MAX_SLOTS), ("slot_bytes", slot_bytes, _MAX_SLOT_BYTES)):
            if type(value) is not int or not 0 < value <= top:
                raise ValueError(f"{name} must be an int in 1..{top}")
        self._slot_count = slots
        self._stride = slot_bytes
        self._slab = bytearray(slots * slot_bytes)
        self._sequences = [0] * slots
        self._lengths = [0] * slots
        self._refs = [0] * slots
        self._pins = [0] * slots
        # Reentrant: a buffer release can run on a thread that already holds the lock (a collector pass).
        self._lock = threading.RLock()
        self._space = threading.Condition(self._lock)
        self._cursor = 0
        self._sequence = 0
        self._next_ident = 0
        self._routes: dict[str, list[Subscription]] = {}
        self._leases: set[SlabLease] = set()
        self._stopped = False
        self._report: ShutdownReport | None = None
        # Serializes whole shutdown calls. Taken before ``_lock`` and never while holding it.
        self._shutdown_lock = threading.Lock()
        self._published = 0
        self._delivered = 0
        self._revoked = 0
        self._dropped = 0
        self._disconnected = 0
        self._backpressure = 0
        with _LIVE_LOCK:
            _LIVE.add(self)

    @property
    def slot_bytes(self) -> int:
        return self._stride

    def subscribe(self, topic: str, capacity: int = 64, policy: str = DROP_OLDEST) -> Subscription:
        if type(topic) is not str or not topic:
            raise ValueError("topic must be a non-empty str")
        if type(capacity) is not int or capacity < 1:
            raise ValueError("capacity must be a positive int")
        if policy not in _POLICIES:
            raise ValueError(f"policy must be one of {_POLICIES}")
        with self._lock:
            if self._stopped:
                raise BusStopped("the bus was shut down")
            self._next_ident += 1
            sub = Subscription(self, self._next_ident, topic, capacity, policy)
            self._routes.setdefault(topic, []).append(sub)
            return sub

    def publish(self, topic: str, payload, timeout: float = 0.0) -> int:
        """Copy ``payload`` into a free slot and queue it to every subscriber of ``topic``. Returns its sequence."""

        if type(topic) is not str or not topic:
            raise ValueError("topic must be a non-empty str")
        with memoryview(payload) as source:
            if not source.c_contiguous:
                raise ValueError("payload must be C-contiguous")
            with source.cast("B") as flat:
                size = flat.nbytes
                if size > self._stride:
                    raise ValueError(f"payload of {size} bytes exceeds slot_bytes={self._stride}")
                return self._publish(topic, flat, size, timeout)

    def _publish(self, topic: str, flat: memoryview, size: int, timeout: float) -> int:
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._lock:
            while True:
                if self._stopped:
                    raise BusStopped("the bus was shut down")
                slot = self._free_slot_locked()
                if slot is not None:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._backpressure += 1
                    raise BusBackpressure(f"no free slot of {self._slot_count} within {timeout}s")
                self._space.wait(remaining)
            start = slot * self._stride
            with memoryview(self._slab) as whole:
                whole[start:start + size] = flat
            self._sequence += 1
            self._sequences[slot] = self._sequence
            self._lengths[slot] = size
            self._cursor = (slot + 1) % self._slot_count
            for sub in tuple(self._routes.get(topic, ())):
                sub._offer_locked(slot, self._sequence)
            self._published += 1
            return self._sequence

    def _free_slot_locked(self) -> int | None:
        slot = self._cursor
        for _ in range(self._slot_count):
            if not self._refs[slot] and not self._pins[slot]:
                return slot
            slot = (slot + 1) % self._slot_count
        return None

    def _unpin(self, slot: int) -> None:
        with self._lock:
            self._pins[slot] -= 1
            if not self._pins[slot] and not self._refs[slot]:
                self._space.notify_all()

    def _detach_locked(self, sub: Subscription) -> int:
        if not sub._active:
            return 0
        sub._active = False
        dropped = len(sub._queue)
        for slot, _ in sub._queue:
            self._refs[slot] -= 1
        sub._queue.clear()
        routes = self._routes.get(sub.topic)
        if routes is not None and sub in routes:
            routes.remove(sub)
            if not routes:
                del self._routes[sub.topic]
        self._space.notify_all()
        return dropped

    def stats(self) -> BusStats:
        with self._lock:
            return BusStats(
                published=self._published, delivered=self._delivered, revoked=self._revoked,
                dropped=self._dropped, disconnected=self._disconnected, backpressure=self._backpressure,
                pinned=sum(self._pins), pending=sum(self._refs), live_leases=len(self._leases),
            )

    def shutdown(self) -> ShutdownReport:
        """Stop the bus, discard queued deliveries and revoke every live lease. Idempotent, and safe to race.

        The first caller does the whole stop while holding ``_shutdown_lock`` and stores the report before it lets
        go; a racing or later caller waits on that lock and returns the same ``ShutdownReport`` object. Lock order
        is ``_shutdown_lock`` then ``_lock``, and ``_LIVE_LOCK`` is taken only with ``_lock`` released, so no
        caller ever waits on a lock held by a thread that waits on it.
        """

        with self._shutdown_lock:
            report = self._report
            if report is not None:
                return report
            with self._lock:
                self._stopped = True
                discarded = 0
                for subs in list(self._routes.values()):
                    for sub in list(subs):
                        discarded += self._detach_locked(sub)
                leases = list(self._leases)
                self._space.notify_all()
            revoked = sum(1 for lease in leases if lease.revoke())
            with _LIVE_LOCK:
                _LIVE.discard(self)
            with self._lock:
                report = ShutdownReport(revoked_leases=revoked, discarded_pending=discarded,
                                        residual_pins=sum(self._pins))
                self._report = report
            return report

    def __enter__(self) -> FreeThreadedBus:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.shutdown()


def _shutdown_live_buses() -> None:
    with _LIVE_LOCK:
        buses = list(_LIVE)
    for bus in buses:
        bus.shutdown()


atexit.register(_shutdown_live_buses)
