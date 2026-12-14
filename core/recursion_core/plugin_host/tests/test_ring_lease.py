"""The copy-free leased ring over the CSLIPC01 queue, its sidecar, its slabs and the native probe.

Each test that a check-C cut aims at turns every refusal and every other exception of the code under
test into a value it compares (``attempt``), so a cut shows as an assertion and never as an error.
Every test runs the same with the GIL on or off.
"""

from __future__ import annotations

import hashlib
import os
import random
import struct
import sys
import sysconfig
import threading
import tracemalloc
import types
import unittest
import zlib
from unittest import mock

from recursion_core import _native
from recursion_core.plugin_host import polyglot_abi as abi
from recursion_core.plugin_host import ring_lease as rl

# The vector queue image of polyglot_abi, by SHA-256 (the same pin as test_polyglot_abi).
VECTOR_SHA256 = "2b716d952ca5f557248969e24af46b9d3f44f42032f1ac8bb2bbf80fba074e26"
# Sixteen geometries: (cap, slots, offset into the buffer).
GEOMETRIES = (
    (1, 1, 0), (1, 8, 3), (2, 3, 64), (7, 2, 5), (8, 3, 0), (15, 5, 17), (16, 4, 0), (17, 7, 63),
    (24, 1, 128), (31, 6, 1), (64, 8, 0), (100, 3, 40), (255, 2, 9), (1000, 5, 0), (4096, 8, 11),
    (65536, 2, 0),
)
PRODUCERS = 16
FRAMES = 4096
GUARD = 32


def attempt(work, *args, **kwargs):
    """``("ok", value)``, ``("refused", code)`` or ``("error", type name)``: never raises."""
    try:
        return "ok", work(*args, **kwargs)
    except abi.Refused as refusal:
        return "refused", refusal.code
    except Exception as error:  # noqa: BLE001 - every other failure becomes a value the test compares
        return "error", type(error).__name__


def leased_buffer(cap, slots, offset=0):
    return bytearray(offset + rl.leased_bytes(cap, slots, offset) + GUARD)


def take_one(ring):
    lease = ring.lease()
    data = bytes(lease.data)
    ring.release(lease)
    return data


def wire_run(cap, slots, offset, seed):
    """Run one geometry through Ring and LeasedRing side by side; return every mismatch found."""
    size = abi.queue_bytes(cap, slots)
    plain = bytearray(offset + size + GUARD)
    leased = leased_buffer(cap, slots, offset)
    producer = abi.Ring(plain, offset, epoch=9, cap=cap, slots=slots, create=True)
    consumer = abi.Ring(plain, offset, epoch=9, cap=cap, slots=slots)
    ring = rl.LeasedRing(leased, offset, epoch=9, cap=cap, slots=slots, create=True)
    found = []

    def compare(when):
        if plain[offset:offset + size] != leased[offset:offset + size]:
            found.append(("queue bytes differ", cap, slots, offset, when))
        if any(leased[:offset]):
            found.append(("bytes before the queue written", cap, slots, offset, when))

    compare("create")
    rng = random.Random(seed)
    for rnd in range(3):
        count = rng.randint(1, slots)
        payloads = [rng.randbytes(rng.randint(0, min(cap, 300))) for _ in range(count)]
        for payload in payloads:
            producer.put(payload)
            ring.put(payload)
        taken = consumer.take(count)
        producer.confirm()
        leases = [ring.lease() for _ in range(count)]
        got = [bytes(lease.data) for lease in leases]
        for lease in reversed(leases):
            ring.release(lease)
        if list(taken) != payloads or got != payloads:
            found.append(("frames differ", cap, slots, offset, rnd))
        compare(rnd)
    side = rl.sidecar_offset(offset, cap, slots)
    if side < offset + size or side % rl.LINE:
        found.append(("sidecar not after the queue on a line", cap, slots, offset))
    producer.release()
    consumer.release()
    ring.close()
    return found


class LeasedRingTest(unittest.TestCase):
    def test_waiting_readers_reserve_distinct_frames(self):
        ring = rl.LeasedRing(leased_buffer(8, 2), epoch=1, cap=8, slots=2, create=True)
        waiting = threading.Event()
        original = ring._ready.wait
        count = 0
        results = []

        def wait(timeout):
            nonlocal count
            count += 1
            if count == 2:
                waiting.set()
            return original(timeout)

        def read():
            results.append(attempt(ring.lease, wait=1))

        with mock.patch.object(ring._ready, "wait", side_effect=wait):
            threads = [threading.Thread(target=read) for _ in range(2)]
            for thread in threads:
                thread.start()
            self.assertTrue(waiting.wait(5))
            # Both frames are published before either waiting reader reacquires the lock.
            with ring._lock:
                ring._put((b"a",), None)
                ring._put((b"b",), None)
            for thread in threads:
                thread.join(5)
            self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual([status for status, _ in results], ["ok", "ok"])
        self.assertEqual(sorted((lease.seq, bytes(lease.data)) for _, lease in results),
                         [(0, b"a"), (1, b"b")])
        for _, lease in results:
            ring.release(lease)
        ring.close()

    def test_recreate_refuses_live_lease_and_attach(self):
        buffer = leased_buffer(16, 2)
        owner = rl.LeasedRing(buffer, epoch=1, cap=16, slots=2, create=True)
        attached = rl.LeasedRing(buffer, epoch=1, cap=16, slots=2)
        owner.put(b"held")
        lease = owner.lease()
        before = bytes(buffer)
        self.assertEqual(attempt(rl.LeasedRing, buffer, epoch=2, cap=16, slots=2, create=True),
                         ("refused", "busy"))
        self.assertEqual(bytes(buffer), before)
        self.assertEqual(bytes(lease.data), b"held")
        owner.stop()
        owner.release(lease)
        owner.close()
        self.assertEqual(attempt(rl.LeasedRing, buffer, epoch=2, cap=16, slots=2, create=True),
                         ("refused", "busy"))
        attached.close()
        fresh = rl.LeasedRing(buffer, epoch=2, cap=16, slots=2, create=True)
        fresh.close()
        buffer.extend(b"x")

    def test_stale_endpoint_cleanup_does_not_mutate_new_epoch(self):
        buffer = leased_buffer(16, 2)
        stale = rl.LeasedRing(buffer, epoch=1, cap=16, slots=2, create=True)
        stale.put(b"held")
        lease = stale.lease()
        # Model a foreign writer replacing the header despite the local create guard.
        struct.pack_into("<Q", buffer, 8, 2)
        before = bytes(buffer)
        stale.release(lease)
        self.assertEqual(bytes(buffer), before)
        stale.stop()
        self.assertEqual(bytes(buffer), before)
        stale.close()
        self.assertEqual(bytes(buffer), before)
        buffer.extend(b"x")

    def test_attached_cursors_and_out_of_order_releases(self):
        buffer = leased_buffer(16, 2)
        owner = rl.LeasedRing(buffer, epoch=1, cap=16, slots=2, create=True)
        owner.put(b"hello")
        attached = rl.LeasedRing(buffer, epoch=1, cap=16, slots=2)
        first = attached.lease()
        self.assertEqual(bytes(first.data), b"hello")
        owner.put(b"world")
        second = owner.lease()
        owner.release(second)
        self.assertEqual(abi.HEADER.unpack_from(buffer)[3], 0)
        attached.release(first)
        self.assertEqual(abi.HEADER.unpack_from(buffer)[2:4], (2, 2))
        owner.put(b"again")
        self.assertEqual(take_one(attached), b"again")
        plain = bytearray(abi.queue_bytes(16, 2))
        producer = abi.Ring(plain, epoch=1, cap=16, slots=2, create=True)
        consumer = abi.Ring(plain, epoch=1, cap=16, slots=2)
        for payload in (b"hello", b"world", b"again"):
            producer.put(payload)
            consumer.take(1)
            producer.confirm()
        self.assertEqual(buffer[:len(plain)], plain)
        producer.release()
        consumer.release()
        attached.close()
        owner.close()

    def test_slab_generation_never_wraps(self):
        pool = rl.SlabPool(1, 8)
        ancient = pool.alloc()
        pool.free(*ancient)
        pool._generations[0] = rl.U32
        last = pool.alloc()
        pool.free(*last)
        fresh = pool.alloc()
        self.assertEqual(fresh, (0, rl.U32 + 1))
        self.assertEqual(attempt(pool.free, *ancient), ("refused", "stale_generation"))
        with pool.view(*fresh) as view:
            view[0] = 42
        pool.free(*fresh)

    def test_vector_image_unchanged(self):
        self.assertEqual(hashlib.sha256(abi.vector_image()).hexdigest(), VECTOR_SHA256)
        buffer = leased_buffer(abi.VECTOR_CAP, abi.VECTOR_SLOTS)
        ring = rl.LeasedRing(buffer, epoch=abi.VECTOR_EPOCH, cap=abi.VECTOR_CAP, slots=abi.VECTOR_SLOTS,
                             create=True)
        for payload in abi.VECTOR_PAYLOADS:
            ring.put(payload)
        ring.close()
        image = bytes(buffer[:abi.queue_bytes(abi.VECTOR_CAP, abi.VECTOR_SLOTS)])
        self.assertEqual(hashlib.sha256(image).hexdigest(), VECTOR_SHA256)

    def test_ring_lease_wire_bytes_equal_ring(self):
        self.assertEqual(len(set(GEOMETRIES)), 16)
        results = [attempt(wire_run, cap, slots, offset, index) for index, (cap, slots, offset) in enumerate(GEOMETRIES)]
        self.assertEqual(results, [("ok", [])] * len(GEOMETRIES))

    def test_ring_lease_mpsc_4096(self):
        gil_check = getattr(sys, "_is_gil_enabled", None)
        free = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
        before = gil_check() if free else None
        if free and getattr(sys.flags, "gil", None) == 0:  # started with -X gil=0
            self.assertIs(before, False)
        cap, slots = 64, 8
        ring = rl.LeasedRing(leased_buffer(cap, slots), epoch=3, cap=cap, slots=slots, create=True)
        per = FRAMES // PRODUCERS
        errors = []
        start = threading.Barrier(PRODUCERS + 1)

        def frame(who, index):
            return struct.pack("<HH", who, index) + bytes([who]) * (index % (cap - 4))

        def produce(who):
            try:
                start.wait(30)
                for index in range(per):
                    ring.put(frame(who, index), wait=60)
            except BaseException as error:  # noqa: BLE001 - reported below as a value
                errors.append((who, repr(error)))

        threads = [threading.Thread(target=produce, args=(who,)) for who in range(PRODUCERS)]
        for thread in threads:
            thread.start()
        start.wait(30)
        seen = []
        bad = []
        last = {}
        for _ in range(FRAMES):
            outcome = attempt(ring.lease, wait=60)
            if outcome[0] != "ok":
                bad.append(outcome)
                break
            lease = outcome[1]
            who, index = struct.unpack_from("<HH", lease.data)
            if bytes(lease.data) != frame(who, index) or last.get(who, -1) + 1 != index:
                bad.append((who, index))
            last[who] = index
            seen.append((who, index))
            ring.release(lease)
        for thread in threads:
            thread.join(60)
        self.assertEqual([thread.is_alive() for thread in threads], [False] * PRODUCERS)
        self.assertEqual(errors, [])
        self.assertEqual(bad, [])
        self.assertEqual(len(seen), FRAMES)
        self.assertEqual(len(set(seen)), FRAMES)
        self.assertEqual(set(seen), {(who, index) for who in range(PRODUCERS) for index in range(per)})
        self.assertEqual(ring.leases, 0)
        self.assertEqual(attempt(ring.close), ("ok", None))
        if free:
            self.assertIs(gil_check(), before)

    def test_ring_lease_interrupted_copy_no_commit(self):
        cap, slots = 32, 2
        ring = rl.LeasedRing(leased_buffer(cap, slots), epoch=4, cap=cap, slots=slots, create=True)

        class Interrupted(Exception):
            pass

        def chunks():
            yield b"partial-"
            yield bytearray(b"bytes")
            raise Interrupted

        self.assertEqual(attempt(ring.put_staged, chunks()), ("error", "Interrupted"))
        self.assertEqual(attempt(ring.sealed, 0), ("ok", False))
        side = attempt(ring.sidecar)
        self.assertEqual(side[0], "ok")
        self.assertEqual(side[1]["commits"], (0, 0))
        self.assertEqual(attempt(ring.lease), ("refused", "empty"))
        self.assertEqual(attempt(ring.put_staged, (b"whole ", memoryview(b"frame"))), ("ok", 0))
        self.assertEqual(attempt(ring.sealed, 0), ("ok", True))
        self.assertEqual(attempt(take_one, ring), ("ok", b"whole frame"))
        self.assertEqual(attempt(ring.close), ("ok", None))

    def test_ring_lease_wrap_slot(self):
        cap, slots = 8, 3
        size = abi.queue_bytes(cap, slots)
        plain = bytearray(size)
        producer = abi.Ring(plain, epoch=6, cap=cap, slots=slots, create=True)
        consumer = abi.Ring(plain, epoch=6, cap=cap, slots=slots)
        buffer = leased_buffer(cap, slots)
        ring = rl.LeasedRing(buffer, epoch=6, cap=cap, slots=slots, create=True)
        mismatches = []
        for seq in range(4 * slots + 1):
            payload = bytes([0x41 + seq]) * (1 + seq % cap)
            producer.put(payload)
            consumer.take(1)
            producer.confirm()
            put = attempt(ring.put, payload)
            got = attempt(take_one, ring)
            at = abi.HEADER.size + (seq % slots) * (abi.SLOT.size + cap)
            header = abi.SLOT.unpack_from(buffer, at)
            if put != ("ok", seq) or got != ("ok", payload) or header[:3] != (6, seq, len(payload)):
                mismatches.append((seq, put, got, header[:3]))
            if bytes(buffer[:size]) != bytes(plain):
                mismatches.append((seq, "queue bytes differ from Ring"))
        self.assertEqual(mismatches, [])
        self.assertEqual(attempt(ring.close), ("ok", None))

    def test_ring_lease_release_allows_close(self):
        cap, slots = 16, 2
        buffer = leased_buffer(cap, slots)
        ring = rl.LeasedRing(buffer, epoch=2, cap=cap, slots=slots, create=True)
        self.assertEqual(attempt(ring.put, b"held"), ("ok", 0))
        outcome = attempt(ring.lease)
        self.assertEqual(outcome[0], "ok")
        lease = outcome[1]
        self.assertEqual(attempt(ring.close), ("refused", "leased"))
        self.assertEqual(attempt(lambda: bytes(lease.data)), ("ok", b"held"))
        self.assertEqual(attempt(ring.release, lease), ("ok", None))
        self.assertEqual(attempt(ring.release, lease), ("refused", "released"))
        self.assertEqual(attempt(lambda: bytes(lease.data)), ("error", "ValueError"))
        self.assertEqual(attempt(ring.close), ("ok", None))
        self.assertEqual(attempt(ring.put, b"late"), ("refused", "closed"))
        # Every view of the buffer is let go: it can be resized at once.
        self.assertEqual(attempt(buffer.extend, b"\x00"), ("ok", None))

    def test_ring_lease_stop_fence(self):
        cap, slots = 16, 4
        buffer = leased_buffer(cap, slots)
        owner = rl.LeasedRing(buffer, epoch=5, cap=cap, slots=slots, create=True)
        self.assertEqual(attempt(owner.put, b"one"), ("ok", 0))
        self.assertEqual(attempt(owner.put, b"two"), ("ok", 1))
        outcome = attempt(owner.lease)
        self.assertEqual(outcome[0], "ok")
        held = outcome[1]
        self.assertEqual(attempt(owner.stop), ("ok", None))
        self.assertEqual(attempt(owner.put, b"three"), ("refused", "stopped"))
        self.assertEqual(attempt(owner.lease), ("refused", "stopped"))
        self.assertEqual(attempt(owner.close), ("refused", "leased"))
        self.assertEqual(attempt(owner.release, held), ("ok", None))
        self.assertEqual(attempt(owner.close), ("ok", None))
        for epoch, create in ((5, False), (5, True), (4, True), (1, False)):
            self.assertEqual(attempt(rl.LeasedRing, buffer, epoch=epoch, cap=cap, slots=slots, create=create),
                             ("refused", "stopped"))
        fresh = attempt(rl.LeasedRing, buffer, epoch=6, cap=cap, slots=slots, create=True)
        self.assertEqual(fresh[0], "ok")
        self.assertEqual(attempt(fresh[1].put, b"new epoch"), ("ok", 0))
        self.assertEqual(attempt(take_one, fresh[1]), ("ok", b"new epoch"))
        self.assertEqual(attempt(fresh[1].close), ("ok", None))
        # The owner let go: a late attach is refused.
        self.assertEqual(attempt(rl.LeasedRing, buffer, epoch=6, cap=cap, slots=slots), ("refused", "retired"))
        # An endpoint of an older epoch is refused once the owner starts a new one in the same memory.
        other = leased_buffer(cap, slots)
        stale = rl.LeasedRing(other, epoch=7, cap=cap, slots=slots, create=True)
        self.assertEqual(attempt(stale.put, b"before"), ("ok", 0))
        self.assertEqual(attempt(take_one, stale), ("ok", b"before"))
        # Simulate an external overwrite; public create refuses live endpoints.
        struct.pack_into("<Q", other, 8, 8)
        newer = rl.LeasedRing(other, epoch=8, cap=cap, slots=slots)
        self.assertEqual(attempt(stale.put, b"late"), ("refused", "bad_header"))
        self.assertEqual(attempt(stale.put, b"late"), ("refused", "retired"))
        self.assertEqual(attempt(newer.lease), ("refused", "empty"))
        self.assertEqual(attempt(stale.close), ("ok", None))
        self.assertEqual(attempt(newer.close), ("ok", None))

    def test_ring_lease_stop_fence_survives_geometry_change(self):
        buffer = leased_buffer(128, 2)
        owner = rl.LeasedRing(buffer, epoch=5, cap=16, slots=2, create=True)
        self.assertEqual(attempt(owner.put, b"one"), ("ok", 0))
        self.assertEqual(attempt(owner.stop), ("ok", None))
        self.assertEqual(attempt(owner.close), ("ok", None))
        for epoch in (5, 4, 1):
            self.assertEqual(attempt(rl.LeasedRing, buffer, epoch=epoch, cap=128, slots=2, create=True),
                             ("refused", "stopped"))
        fresh = attempt(rl.LeasedRing, buffer, epoch=6, cap=128, slots=2, create=True)
        self.assertEqual(fresh[0], "ok")
        self.assertEqual(attempt(fresh[1].put, b"after"), ("ok", 0))
        self.assertEqual(attempt(take_one, fresh[1]), ("ok", b"after"))
        self.assertEqual(attempt(fresh[1].close), ("ok", None))
        self.assertEqual(attempt(rl.LeasedRing, buffer, epoch=5, cap=128, slots=2, create=True),
                         ("refused", "stopped"))
        self.assertEqual(attempt(rl.LeasedRing, buffer, epoch=5, cap=16, slots=2, create=True),
                         ("refused", "stopped"))

    def test_ring_lease_release_drops_pin_even_on_bad_cursor(self):
        cap, slots = 16, 2
        buffer = leased_buffer(cap, slots)
        owner = rl.LeasedRing(buffer, epoch=3, cap=cap, slots=slots, create=True)
        self.assertEqual(attempt(owner.put, b"hello"), ("ok", 0))
        leased = attempt(owner.lease)
        self.assertEqual(leased[0], "ok")
        # Corrupt the wire W cursor from 1 to 2 while the lease is held.
        struct.pack_into("<Q", buffer, 16, 2)
        self.assertEqual(attempt(owner.release, leased[1]), ("refused", "bad_cursor"))
        # Pin must be released without advancing the corrupted read cursor.
        self.assertEqual(owner.sidecar()["pins"], (0, 0))
        self.assertEqual(abi.HEADER.unpack_from(buffer)[3], 0)
        self.assertEqual(attempt(owner.close), ("ok", None))
        # A newer epoch can now be created cleanly without permanently refusing with busy.
        recreated = attempt(rl.LeasedRing, buffer, epoch=4, cap=cap, slots=slots, create=True)
        self.assertEqual(recreated[0], "ok")
        self.assertEqual(attempt(recreated[1].put, b"fresh"), ("ok", 0))
        self.assertEqual(attempt(take_one, recreated[1]), ("ok", b"fresh"))
        self.assertEqual(attempt(recreated[1].close), ("ok", None))

    def test_slab_stale_free_refused(self):
        pool = rl.SlabPool(1, 64)
        first = attempt(pool.alloc)
        self.assertEqual(first, ("ok", (0, 0)))
        self.assertEqual(attempt(pool.alloc), ("refused", "exhausted"))
        self.assertEqual(attempt(pool.free, 0, 0), ("ok", None))
        self.assertEqual(attempt(pool.free, 0, 0), ("refused", "stale_generation"))
        second = attempt(pool.alloc)
        self.assertEqual(second[0], "ok")
        slot_id, generation = second[1]
        self.assertEqual(slot_id, 0)
        self.assertNotEqual(generation, 0)
        self.assertEqual(attempt(pool.free, 0, 0), ("refused", "stale_generation"))
        self.assertEqual(attempt(pool.view, 0, 0), ("refused", "stale_generation"))
        self.assertEqual(attempt(pool.free, 0, generation), ("ok", None))
        many = rl.SlabPool(4, 8)
        handles = [many.alloc() for _ in range(4)]
        self.assertEqual(sorted(slot for slot, _ in handles), [0, 1, 2, 3])
        for slot, gen in handles:
            self.assertEqual(attempt(many.free, slot, gen), ("ok", None))
            self.assertEqual(attempt(many.free, slot, gen), ("refused", "stale_generation"))

    def test_ring_lease_no_full_frame_copy(self):
        cap = 64 * 1024
        ring = rl.LeasedRing(leased_buffer(cap, 2), epoch=1, cap=cap, slots=2, create=True)
        payload = bytes(range(256)) * (cap // 256)
        expected = zlib.crc32(payload)
        threshold = cap // 2

        def reads(copy):
            crossings = 0
            sums = set()
            for _ in range(64):
                ring.put(payload)
                tracemalloc.reset_peak()
                base = tracemalloc.get_traced_memory()[0]
                lease = ring.lease()
                if copy:
                    kept = bytes(lease.data)
                    sums.add(zlib.crc32(kept))
                    del kept
                else:
                    sums.add(zlib.crc32(lease.data))
                ring.release(lease)
                if tracemalloc.get_traced_memory()[1] - base >= threshold:
                    crossings += 1
            return crossings, sums == {expected}

        # Tracing starts and stops on this thread, with no worker thread of this module alive.
        tracemalloc.start()
        try:
            zero_copy = attempt(reads, False)
            control = attempt(reads, True)
        finally:
            tracemalloc.stop()
        self.assertEqual(control, ("ok", (64, True)))
        self.assertEqual(zero_copy, ("ok", (0, True)))
        self.assertEqual(attempt(ring.close), ("ok", None))

    def test_native_disable_switch(self):
        fake = types.ModuleType(_native.MODULE)
        fake.BUILD_TAG = _native.build_tag()
        clean_env = {key: value for key, value in os.environ.items() if key != _native.SWITCH}
        with mock.patch.dict(sys.modules, {_native.MODULE: fake}):
            with mock.patch.dict(os.environ, clean_env, clear=True):
                self.assertIs(_native.probe(), fake)
            with mock.patch.dict(os.environ, {_native.SWITCH: "0"}):
                with mock.patch.object(_native.importlib, "import_module") as importer:
                    self.assertIsNone(_native.probe())
                    self.assertEqual(importer.call_count, 0)
                self.assertIsNone(_native.probe())
            with mock.patch.dict(os.environ, clean_env, clear=True):
                tag = _native.build_tag()
                for wrong in (tag[:-1] if tag.endswith("t") else tag + "t", "cp27", "", None, 314):
                    fake.BUILD_TAG = wrong
                    self.assertIsNone(_native.probe())
                del fake.BUILD_TAG
                self.assertIsNone(_native.probe())
        with mock.patch.dict(sys.modules, {_native.MODULE: None}):
            with mock.patch.dict(os.environ, clean_env, clear=True):
                self.assertIsNone(_native.probe())
        free = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
        self.assertEqual(_native.build_tag().endswith("t"), free)


if __name__ == "__main__":
    unittest.main()
