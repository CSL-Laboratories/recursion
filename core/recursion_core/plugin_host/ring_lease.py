"""A copy-free reader over the CSLIPC01 queue of ``polyglot_abi``: leased frames, a sidecar and slabs.

``LeasedRing`` keeps the queue of ``polyglot_abi.Ring`` exactly as it is. The bytes from ``offset`` to
``offset + queue_bytes(cap, slots)`` (the 40-byte header and N slots of a 24-byte slot header and ``cap``
data bytes) are the same bytes ``Ring`` writes for the same frames, put and consumed in the same order,
for every geometry: a worker that speaks CSLIPC01 reads them unchanged. What this endpoint adds lives in
a sidecar that starts on the first 64-byte boundary at or after the end of the queue, never inside it.
The sidecar is four kinds of 64-byte lines, each kind on lines of its own:

* the control line: the magic ``CSLLEAS1``, the highest epoch ``stop`` retired, the attach count and the
  flags (``RETIRED`` once the owner let go, ``STOPPED`` once an epoch was stopped);
* the commit words, one 8-byte word a slot: ``seq + 1`` once the frame of sequence ``seq`` is whole, and
  0 while its bytes are being copied;
* the pin counts, one 4-byte count a slot: how many leases hold the slot;
* the generation table, one 4-byte generation a slot, raised each time the slot is freed.

Writing a frame goes payload, then slot header, then commit word, then W. A copy cut short (a chunk
source that raises) leaves the commit word at 0 and W where it was, so no reader sees part of a frame.

Reading a frame takes a lease. ``lease`` checks the slot header and the commit word, computes the CRC32
over the shared bytes in place, and returns a read-only ``memoryview`` of exactly the frame: no byte of
it is copied. The slot stays pinned until ``release``; a producer never writes a pinned slot.
``release`` raises ``BufferError``, and the lease stays held, while a slice, cast or other view taken from
``data`` is alive, since that view would show the slot's next frame: release the view, then the lease. This
differs from ``Ring.take``, which copies first and checks the copy: a lease is for a producer the reader
trusts not to write a pinned slot (this process, or a worker that keeps the pin rule), and its CRC shows
damage at the moment of the check, not after. Use ``Ring.take`` when the peer is not trusted.

``stop`` retires the endpoint's epoch for good: later frames and later attaches at that epoch or an older
one are refused, a frame put but not yet leased is refused, and a lease already held may still be released.
``close`` refuses while any lease is held, and once every lease is released it lets go of the buffer. An
attach after the owner closed is refused until the owner creates the queue again.

One process-wide lock orders all endpoints; cross-process synchronization is not provided.
Producers that find every slot taken wait on that lock's
condition for a slot credit (a released frame) when they pass ``wait``, and a reader waits for a commit
the same way. The lock makes the endpoint safe for many producer threads and one or more reader threads,
with the GIL on or off.

``SlabPool`` is a generation-tagged slab allocator: ``alloc`` gives ``(slot_id, generation)``, and
``free`` refuses a generation that is not the slab's current one, so a stale handle never frees a slab
someone else holds now. A slab is zeroed as it is given back, so its next holder never reads the last one's
bytes. A queue slot is not zeroed: its bytes stay what ``Ring`` leaves there, and a lease shows only the
bytes of its own frame.

Standard library only; nothing here opens a file, a socket or a process.
"""

from __future__ import annotations

import struct
import threading
import time
import zlib
from collections import deque

from recursion_core.plugin_host.polyglot_abi import (
    HEADER,
    MAGIC,
    MAX_SLOTS,
    PEER_FAULTS,
    SLOT,
    U64,
    Refused,
    queue_bytes,
)

LINE = 64
SIDE_MAGIC = b"CSLLEAS1"
# Control line: magic, the highest epoch stop retired, attach count, flags.
CONTROL = struct.Struct("<8sQII")
COMMIT = struct.Struct("<Q")
COUNT = struct.Struct("<I")
RETIRED = 1
STOPPED = 2
U32 = (1 << 32) - 1
_W_AT = 16
_R_AT = 24
# Sidecar cursor shadows and next lease, outside the wire queue.
CURSORS = struct.Struct("<QQQ")
_SHARED_LOCK = threading.Lock()
_SPACE = threading.Condition(_SHARED_LOCK)
_READY = threading.Condition(_SHARED_LOCK)
# A commit word that is not sealed where the cursors say a frame is whole is the peer's doing.
LEASE_FAULTS = PEER_FAULTS | {"unsealed"}

# The one name a lease checks the shared bytes through, so a test can watch what it is given.
_crc32 = zlib.crc32


def _whole(value, low: int, high: int, what: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise Refused("bad_value", f"{what} must be an int from {low} to {high}")
    return value


def _lines(nbytes: int) -> int:
    return (nbytes + LINE - 1) // LINE


def sidecar_bytes(slots) -> int:
    """The sidecar's size: one control line, then the commit words, pin counts and generations."""
    _whole(slots, 1, MAX_SLOTS, "slots")
    return LINE * (1 + _lines(COMMIT.size * slots) + 2 * _lines(COUNT.size * slots))


def sidecar_offset(offset, cap, slots) -> int:
    """Where the sidecar starts in the buffer: the first 64-byte boundary at or after the queue's end."""
    _whole(offset, 0, U64, "offset")
    end = offset + queue_bytes(cap, slots)
    return (end + LINE - 1) // LINE * LINE


def leased_bytes(cap, slots, offset=0) -> int:
    """The bytes a ``LeasedRing`` takes from ``offset``: the queue, the padding and the sidecar."""
    return sidecar_offset(offset, cap, slots) + sidecar_bytes(slots) - offset


def _byte_view(buffer, *, writable: bool) -> memoryview:
    try:
        view = memoryview(buffer)
    except TypeError:
        raise Refused("bad_buffer", "the buffer does not export bytes") from None
    if view.ndim != 1 or view.itemsize != 1 or view.format != "B" or not view.c_contiguous:
        try:
            flat = view.cast("B") if view.c_contiguous else None
        except TypeError:
            flat = None
        view.release()
        if flat is None:
            raise Refused("bad_buffer", "the buffer must be one contiguous run of bytes")
        view = flat
    if writable and view.readonly:
        view.release()
        raise Refused("bad_buffer", "the buffer must be one contiguous run of bytes that can be written")
    return view


class _Frame:
    """Exports one frame's bytes (PEP 688), so that every view of them counts as an export of ``held``.

    A slice of a plain memoryview exports the ring's buffer itself, where it cannot be told from the ring's
    own view. A slice of a view of this object keeps ``held`` exported instead, and ``held.release()``
    raises ``BufferError`` until the last such view is gone.
    """

    __slots__ = ("_held",)

    def __init__(self, held: memoryview) -> None:
        self._held = held

    def __buffer__(self, flags: int) -> memoryview:
        return self._held


class Lease:
    """One frame held in place: ``data`` is a read-only view of its bytes until the ring releases it."""

    __slots__ = ("seq", "generation", "_raw", "_held", "_data", "_ring", "_live", "_length")

    def __init__(self, ring, seq: int, generation: int, raw: memoryview) -> None:
        self.seq = seq
        self.generation = generation
        self._raw = raw
        self._length = raw.nbytes
        self._held = raw.toreadonly()
        self._data = memoryview(_Frame(self._held))
        self._ring = ring
        self._live = True

    @property
    def data(self) -> memoryview:
        return self._data

    @property
    def live(self) -> bool:
        return self._live

    def __len__(self) -> int:
        return self._length if self._live else 0

    def _let_go(self) -> None:
        """Release every view of the frame, or raise ``BufferError`` and leave ``data`` readable."""
        self._data.release()
        try:
            self._held.release()
        except BufferError:
            self._data = memoryview(_Frame(self._held))
            raise BufferError("a view taken from the lease's data is still alive; release it first") from None
        self._raw.release()

    def __copy__(self):
        raise TypeError("a frame lease cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("a frame lease cannot be copied")


class LeasedRing:
    """One queue that many producers put into and readers lease from, frame by frame and in place."""

    @classmethod
    def open_v2(cls, descriptor, buf, *, role: str = "consumer", mac_key: bytes | None = None):
        from recursion_core.plugin_host import shm_ring

        return shm_ring.ShmRing.attach(buf, mac_key=mac_key, role=role, descriptor=descriptor)

    def __init__(self, buffer, offset=0, *, epoch, cap, slots, create=False) -> None:
        size = queue_bytes(cap, slots)
        _whole(epoch, 1, U64, "epoch")
        _whole(offset, 0, U64, "offset")
        if type(create) is not bool:
            raise Refused("bad_value", "create must be True or False")
        total = leased_bytes(cap, slots, offset)
        view = _byte_view(buffer, writable=True)
        try:
            if offset > view.nbytes - total:
                raise Refused("bad_buffer", "the queue and its sidecar do not fit in the buffer")
            self._view = view[offset:]
        finally:
            view.release()
        self.epoch, self.cap, self.slots = epoch, cap, slots
        self._size = size
        self._offset = offset
        self._side = sidecar_offset(offset, cap, slots) - offset
        self._commit_at = self._side + LINE
        self._pin_at = self._commit_at + LINE * _lines(COMMIT.size * slots)
        self._gen_at = self._pin_at + LINE * _lines(COUNT.size * slots)
        self.write_seq = 0
        self.read_seq = 0
        self._lease_seq = 0
        self._leases = 0
        self._active: dict[Lease, tuple[int, int]] = {}
        self._owner = create
        self._lock = _SHARED_LOCK
        self._space = _SPACE
        self._ready = _READY
        self._retired = False
        self._stopped = False
        self._closed = False
        try:
            with self._lock:
                if create:
                    self._create()
                else:
                    self._attach()
        except BaseException:
            # A refused attach lets go of the caller's buffer before it raises, as Ring does.
            self._view.release()
            raise

    # -- sidecar ----------------------------------------------------------------------------------

    def _control(self) -> tuple:
        return CONTROL.unpack_from(self._view, self._side)

    def _zero_sidecar(self) -> None:
        start = self._commit_at
        self._view[start:self._side + sidecar_bytes(self.slots)] = bytes(
            self._side + sidecar_bytes(self.slots) - start)

    def _create(self) -> None:
        old_stopped = 0
        old_magic, _, _, _, old_slots, old_cap = HEADER.unpack_from(self._view)
        if old_magic == MAGIC:
            try:
                # Alignment is relative to the original buffer offset.
                old_side = sidecar_offset(self._offset, old_cap, old_slots) - self._offset
                magic, prev_stopped, attached, _ = CONTROL.unpack_from(self._view, old_side)
                if magic == SIDE_MAGIC:
                    old_stopped = prev_stopped
                pins = old_side + LINE + LINE * _lines(COMMIT.size * old_slots)
                if magic == SIDE_MAGIC and (attached or any(
                        COUNT.unpack_from(self._view, pins + COUNT.size * i)[0]
                        for i in range(old_slots))):
                    raise Refused("busy", "the previous queue still has endpoints or leases")
            except (struct.error, OverflowError):
                raise Refused("bad_header", "the previous queue sidecar does not fit") from None
        magic, stopped, _, _ = self._control()
        retired_epoch = max(old_stopped, stopped if magic == SIDE_MAGIC else 0)
        if self.epoch <= retired_epoch:
            raise Refused("stopped", f"epoch {self.epoch} was stopped; start a later epoch")
        HEADER.pack_into(self._view, 0, MAGIC, self.epoch, 0, 0, self.slots, self.cap)
        self._zero_sidecar()
        CONTROL.pack_into(self._view, self._side, SIDE_MAGIC, retired_epoch, 1, 0)
        self._save_cursors()
        self._expect(0, 0)

    def _attach(self) -> None:
        magic, stopped, attached, flags = self._control()
        if magic != SIDE_MAGIC:
            raise Refused("bad_header", "the buffer holds no leased queue sidecar")
        if self.epoch <= stopped:
            raise Refused("stopped", f"epoch {self.epoch} was stopped; start a later epoch")
        if flags & RETIRED:
            raise Refused("retired", "the owner let go of this queue; it takes no late attach")
        self._sync()
        CONTROL.pack_into(self._view, self._side, SIDE_MAGIC, stopped, min(attached + 1, U32), flags)

    def _owns_epoch(self) -> bool:
        if self._closed:
            return False
        magic, epoch, _, _, slots, cap = HEADER.unpack_from(self._view)
        return (magic, epoch, slots, cap) == (MAGIC, self.epoch, self.slots, self.cap)

    def _save_cursors(self) -> None:
        CURSORS.pack_into(self._view, self._side + CONTROL.size,
                          self.write_seq, self.read_seq, self._lease_seq)

    def _sync(self) -> None:
        w, r, leased = CURSORS.unpack_from(self._view, self._side + CONTROL.size)
        self._expect(w, r)
        if not r <= leased <= w:
            raise Refused("bad_cursor", "the shared lease cursor is outside the queue")
        self.write_seq, self.read_seq, self._lease_seq = w, r, leased

    def _fence(self) -> None:
        magic, stopped, _, _ = self._control()
        if magic != SIDE_MAGIC:
            raise Refused("bad_header", "the queue sidecar was overwritten")
        if self.epoch <= stopped:
            self._stopped = True
            raise Refused("stopped", f"epoch {self.epoch} was stopped")

    def _commit_word(self, seq: int) -> int:
        return self._commit_at + COMMIT.size * (seq % self.slots)

    def _count(self, base: int, slot: int) -> int:
        return COUNT.unpack_from(self._view, base + COUNT.size * slot)[0]

    def _set_count(self, base: int, slot: int, value: int) -> None:
        COUNT.pack_into(self._view, base + COUNT.size * slot, value & U32)

    # -- the queue, as Ring keeps it ----------------------------------------------------------------

    def _expect(self, w: int, r: int) -> None:
        magic, epoch, seen_w, seen_r, slots, cap = HEADER.unpack_from(self._view, 0)
        if magic != MAGIC or epoch != self.epoch or slots != self.slots or cap != self.cap:
            raise Refused("bad_header", "the queue header does not match this endpoint's epoch and geometry")
        if not 0 <= seen_w - seen_r <= self.slots or (seen_w, seen_r) != (w, r):
            raise Refused("bad_cursor", "the queue cursors are not where this endpoint left them")

    def _slot(self, seq: int) -> int:
        return HEADER.size + (seq % self.slots) * (SLOT.size + self.cap)

    def _usable(self) -> None:
        if self._closed:
            raise Refused("closed", "this endpoint was closed")
        if self._retired:
            raise Refused("retired", "this endpoint was retired; start a new epoch")
        if self._stopped:
            raise Refused("stopped", f"epoch {self.epoch} was stopped")

    def _guarded(self, work, *args):
        with self._lock:
            self._usable()
            try:
                return work(*args)
            except Refused as refusal:
                if refusal.code in LEASE_FAULTS:
                    self._retired = True
                    self._space.notify_all()
                    self._ready.notify_all()
                raise

    @staticmethod
    def _deadline(wait):
        if wait is None:
            return None
        if type(wait) not in (int, float) or not 0 <= wait <= threading.TIMEOUT_MAX:
            raise Refused("bad_value", "wait is a number of seconds, 0 or more")
        return time.monotonic() + wait

    # -- producers ------------------------------------------------------------------------------

    def put(self, payload, *, wait=None) -> int:
        """Publish one frame and return its sequence. A full queue refuses, or waits ``wait`` seconds."""
        if type(payload) is not bytes:
            raise Refused("bad_payload", "a frame is bytes")
        if len(payload) > self.cap:
            raise Refused("frame_too_large", f"{len(payload)} bytes is more than this queue's cap of {self.cap}")
        return self._guarded(self._put, (payload,), self._deadline(wait))

    def put_staged(self, chunks, *, wait=None) -> int:
        """Publish one frame copied from ``chunks`` (bytes-like pieces) in order, sealed only when whole."""
        deadline = self._deadline(wait)
        # Iteration and buffer exports may call back into this or another ring.
        staged = bytearray()
        for chunk in chunks:
            with _byte_view(chunk, writable=False) as piece:
                if piece.nbytes > self.cap - len(staged):
                    raise Refused("frame_too_large", f"the chunks hold more than this queue's cap of {self.cap}")
                staged.extend(piece)
        return self._guarded(self._put, (staged,), deadline)

    def _put(self, chunks, deadline) -> int:
        while True:
            self._fence()
            self._sync()
            if self.write_seq == U64:
                raise Refused("cursor_exhausted", "this queue's sequence is used up; start a new epoch")
            if self.write_seq - self.read_seq < self.slots:
                break
            left = None if deadline is None else deadline - time.monotonic()
            if left is None or left <= 0:
                raise Refused("full", "every slot holds a frame the reader has not released")
            self._space.wait(left)
            self._usable()
        seq = self.write_seq
        slot = seq % self.slots
        if self._count(self._pin_at, slot):
            raise Refused("pinned", "the next slot is still leased")
        at = self._slot(seq)
        start = at + SLOT.size
        word = self._commit_word(seq)
        # Unsealed while the bytes are copied: payload, then slot header, then commit word, then W.
        COMMIT.pack_into(self._view, word, 0)
        length = 0
        for piece in chunks:  # only the checked bytes or the private staging buffer
            end = length + len(piece)
            self._view[start + length:start + end] = piece
            length = end
        with self._view[start:start + length] as frame:
            crc = _crc32(frame)
        SLOT.pack_into(self._view, at, self.epoch, seq, length, crc)
        COMMIT.pack_into(self._view, word, seq + 1)
        self.write_seq = seq + 1
        struct.pack_into("<Q", self._view, _W_AT, self.write_seq)
        self._save_cursors()
        self._ready.notify_all()
        return seq

    # -- readers --------------------------------------------------------------------------------

    def lease(self, *, wait=None) -> Lease:
        """Hold the next frame in place. Refuses an empty queue, or waits ``wait`` seconds for a frame."""
        return self._guarded(self._lease, self._deadline(wait))

    def _lease(self, deadline) -> Lease:
        self._fence()
        while True:
            self._sync()
            seq = self._lease_seq
            if seq < self.write_seq:
                break
            left = None if deadline is None else deadline - time.monotonic()
            if left is None or left <= 0:
                raise Refused("empty", "no frame is sealed past the last one leased")
            self._ready.wait(left)
            self._usable()
            self._fence()
        if COMMIT.unpack_from(self._view, self._commit_word(seq))[0] != seq + 1:
            raise Refused("unsealed", "the cursors say the frame is whole but its commit word is not sealed")
        at = self._slot(seq)
        # One snapshot of the slot header; this endpoint's own geometry alone gives every offset.
        epoch, seen, length, checksum = SLOT.unpack_from(self._view, at)
        if epoch != self.epoch or seen != seq:
            raise Refused("stale_frame", "the slot holds a frame of another epoch or sequence")
        if length > self.cap:
            raise Refused("bad_length", "the slot claims more bytes than its cap")
        start = at + SLOT.size
        raw = self._view[start:start + length]
        # The CRC runs over the shared bytes where they are: no copy of the frame is made.
        crc = _crc32(raw)
        if crc != checksum:
            raw.release()
            raise Refused("bad_crc", "the frame's bytes do not match its CRC32")
        slot = seq % self.slots
        generation = self._count(self._gen_at, slot)
        try:
            lease = Lease(self, seq, generation, raw)
            self._active[lease] = (seq, generation)
        except BaseException:
            raw.release()
            raise
        self._set_count(self._pin_at, slot, self._count(self._pin_at, slot) + 1)
        self._lease_seq = seq + 1
        self._save_cursors()
        self._leases += 1
        return lease

    def release(self, lease) -> None:
        """Let go of a lease; once every earlier frame is released too, its slot is free for a producer.

        Raises ``BufferError``, with the lease still held, while a view taken from ``lease.data`` is alive.
        """
        with self._lock:
            if type(lease) is not Lease or lease._ring is not self:
                raise Refused("bad_lease", "the lease is not one this endpoint gave")
            if not lease._live:
                raise Refused("released", "the lease was already released")
            self._unpin(lease)
            self._space.notify_all()

    def _unpin(self, lease: Lease) -> None:
        held = self._active.get(lease)
        if (held is None or type(lease.seq) is not int or type(lease.generation) is not int
                or held != (lease.seq, lease.generation)):
            raise Refused("bad_lease", "the lease does not match a live frame")
        seq, generation = held
        slot = seq % self.slots
        stale_gen = self._owns_epoch() and self._count(self._gen_at, slot) != generation
        lease._let_go()
        lease._live = False
        del self._active[lease]
        self._leases -= 1
        if stale_gen:
            self._retired = True
            self._space.notify_all()
            self._ready.notify_all()
            raise Refused("bad_lease", "the slot has changed generation")
        if not self._owns_epoch():
            return
        self._set_count(self._pin_at, slot, max(self._count(self._pin_at, slot) - 1, 0))
        self._sync()
        while self.read_seq < self._lease_seq:
            freed = self.read_seq % self.slots
            if self._count(self._pin_at, freed):
                break
            self._set_count(self._gen_at, freed, self._count(self._gen_at, freed) + 1)
            self.read_seq += 1
        struct.pack_into("<Q", self._view, _R_AT, self.read_seq)
        self._save_cursors()

    def sealed(self, seq) -> bool:
        """Whether the commit word of ``seq``'s slot says the frame of ``seq`` is whole."""
        _whole(seq, 0, U64 - 1, "seq")
        with self._lock:
            if self._closed:
                raise Refused("closed", "this endpoint was closed")
            return COMMIT.unpack_from(self._view, self._commit_word(seq))[0] == seq + 1

    def sidecar(self) -> dict:
        """The sidecar as numbers: control fields, commit words, pin counts and generations."""
        with self._lock:
            if self._closed:
                raise Refused("closed", "this endpoint was closed")
            magic, stopped, attached, flags = self._control()
            return {
                "magic": magic, "stopped_epoch": stopped, "attached": attached, "flags": flags,
                "commits": tuple(COMMIT.unpack_from(self._view, self._commit_at + COMMIT.size * i)[0]
                                 for i in range(self.slots)),
                "pins": tuple(self._count(self._pin_at, i) for i in range(self.slots)),
                "generations": tuple(self._count(self._gen_at, i) for i in range(self.slots)),
            }

    @property
    def leases(self) -> int:
        """How many leases this endpoint has given that are not yet released."""
        return self._leases

    # -- endings --------------------------------------------------------------------------------

    def stop(self) -> None:
        """Retire this epoch for good: no later frame, lease or attach at it or an older epoch."""
        with self._lock:
            if self._closed:
                raise Refused("closed", "this endpoint was closed")
            if self._owns_epoch():
                magic, stopped, attached, flags = self._control()
                if magic == SIDE_MAGIC:
                    CONTROL.pack_into(self._view, self._side, SIDE_MAGIC, max(stopped, self.epoch), attached,
                                      flags | STOPPED)
            self._stopped = True
            self._space.notify_all()
            self._ready.notify_all()

    def close(self) -> None:
        """Let go of the buffer. Refused while any lease is held; the owner's close refuses late attaches."""
        with self._lock:
            if self._closed:
                return
            if self._leases:
                raise Refused("leased", f"{self._leases} lease(s) are still held; release them first")
            if self._owns_epoch():
                magic, stopped, attached, flags = self._control()
                if magic == SIDE_MAGIC:
                    CONTROL.pack_into(self._view, self._side, SIDE_MAGIC, stopped, max(attached - 1, 0),
                                      flags | (RETIRED if self._owner else 0))
            self._closed = True
            self._retired = True
            self._view.release()
            self._space.notify_all()
            self._ready.notify_all()


class SlabPool:
    """``slot_count`` slabs of ``slot_size`` bytes, each handed out with the generation it has now."""

    def __init__(self, slot_count, slot_size) -> None:
        _whole(slot_count, 1, 1 << 16, "slot_count")
        _whole(slot_size, 1, 1 << 24, "slot_size")
        self.slot_count, self.slot_size = slot_count, slot_size
        self._slabs = [bytearray(slot_size) for _ in range(slot_count)]
        self._pins = [0] * slot_count
        self._generations = [0] * slot_count
        self._epoch = 1
        self._retired_epoch = 0
        self._slot_epochs = [1] * slot_count
        self._held = [False] * slot_count
        self._free = deque(range(slot_count))
        self._lock = threading.Lock()

    def alloc(self) -> tuple:
        """Take a free slab: ``(slot_id, generation)``. Refuses when every slab is held."""
        with self._lock:
            if not self._free:
                raise Refused("exhausted", "every slab is held")
            slot_id = self._free.popleft()
            self._slot_epochs[slot_id] = self._epoch
            self._held[slot_id] = True
            return slot_id, self._generations[slot_id]

    def _check(self, slot_id, generation) -> None:
        _whole(slot_id, 0, self.slot_count - 1, "slot_id")
        if type(generation) is not int or generation < 0:
            raise Refused("bad_value", "generation must be a nonnegative int")
        if not self._held[slot_id] or self._generations[slot_id] != generation:
            raise Refused("stale_generation", f"slab {slot_id} is not held at generation {generation}")

    def free(self, slot_id, generation) -> None:
        """Give a current slab back after its readers release it."""
        with self._lock:
            self._check(slot_id, generation)
            self._return_slot(slot_id)

    def _return_slot(self, slot_id):
        if self._pins[slot_id] or self._has_live_view(slot_id):
            raise Refused("E_LEASE_STALE_EPOCH", "slab still has readers")
        slab = self._slabs[slot_id]
        slab[:] = bytes(len(slab))  # while still held: a failure here leaves the slab with its holder
        self._generations[slot_id] += 1
        self._held[slot_id] = False
        self._free.append(slot_id)

    @property
    def epoch(self) -> int:
        with self._lock:
            return self._epoch

    def slot_epoch(self, slot_id) -> int:
        with self._lock:
            _whole(slot_id, 0, self.slot_count - 1, "slot_id")
            return self._slot_epochs[slot_id]

    def advance_epoch(self) -> int:
        with self._lock:
            self._epoch += 1
            return self._epoch

    def pin(self, slot_id, generation) -> int:
        with self._lock:
            self._check(slot_id, generation)
            self._pins[slot_id] += 1
            return self._pins[slot_id]

    def unpin(self, slot_id, generation) -> int:
        with self._lock:
            self._check(slot_id, generation)
            if not self._pins[slot_id]:
                raise Refused("E_LEASE_STALE_EPOCH", "slab is not pinned")
            self._pins[slot_id] -= 1
            return self._pins[slot_id]

    def _has_live_view(self, slot_id: int) -> bool:
        # The buffer protocol forbids resizing until the last export is released.
        slab = self._slabs[slot_id]
        try:
            slab.append(0)
            slab.pop()
        except BufferError:
            return True
        return False

    def retire(self, epoch: int) -> bool:
        with self._lock:
            if type(epoch) is not int or not self._retired_epoch < epoch < self._epoch:
                return False
            if any(born <= epoch and (self._pins[i] or self._has_live_view(i))
                   for i, born in enumerate(self._slot_epochs)):
                return False
            self._retired_epoch = epoch
            return True

    def reclaim(self, slot_id, generation, *, retire_epoch: int | None = None) -> None:
        with self._lock:
            self._check(slot_id, generation)
            limit = self._retired_epoch
            if retire_epoch is not None:
                limit = min(retire_epoch, limit) if type(retire_epoch) is int else -1
            if limit < 0 or self._slot_epochs[slot_id] > limit:
                raise Refused("E_LEASE_STALE_EPOCH", "slab has not retired")
            self._return_slot(slot_id)

    def view(self, slot_id, generation) -> memoryview:
        """A writable view of a held slab; refused for a stale generation. The caller releases it."""
        with self._lock:
            self._check(slot_id, generation)
            return memoryview(self._slabs[slot_id])

    def generation(self, slot_id) -> int:
        with self._lock:
            _whole(slot_id, 0, self.slot_count - 1, "slot_id")
            return self._generations[slot_id]
