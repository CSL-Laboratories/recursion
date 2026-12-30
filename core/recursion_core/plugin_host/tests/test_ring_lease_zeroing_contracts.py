"""No holder of a slab or a queue slot reads another holder's bytes: zeroed slabs, and refused releases."""

from __future__ import annotations

import threading
import unittest

from recursion_core.plugin_host import polyglot_abi as abi
from recursion_core.plugin_host import ring_lease as rl

CAP = 16


class SlabZeroingTests(unittest.TestCase):
    def fill(self, pool, handle, data):
        with pool.view(*handle) as view:
            view[:len(data)] = data
            view[-1] = 0xFF

    def read(self, pool, handle):
        with pool.view(*handle) as view:
            return bytes(view)

    def test_a_freed_slab_is_zero_for_its_next_holder(self):
        for size in (1, 8, 4096):
            with self.subTest(size=size):
                pool = rl.SlabPool(1, size)
                first = pool.alloc()
                self.fill(pool, first, b"secret"[:size])
                pool.free(*first)
                second = pool.alloc()
                self.assertEqual(second, (0, 1))
                self.assertEqual(self.read(pool, second), bytes(size))

    def test_a_reclaimed_slab_is_zero_for_its_next_holder(self):
        pool = rl.SlabPool(1, 32)
        first = pool.alloc()
        self.fill(pool, first, b"secret")
        pool.advance_epoch()
        self.assertTrue(pool.retire(1))
        pool.reclaim(*first)
        self.assertEqual(self.read(pool, pool.alloc()), bytes(32))

    def test_only_a_slab_that_is_given_back_is_zeroed(self):
        pool = rl.SlabPool(2, 8)
        kept, given = pool.alloc(), pool.alloc()
        for handle in (kept, given):
            self.fill(pool, handle, b"secret")
        before = self.read(pool, kept)
        pool.pin(*kept)
        with self.assertRaises(abi.Refused):  # pinned
            pool.free(*kept)
        pool.unpin(*kept)
        with pool.view(*kept) as view, self.assertRaises(abi.Refused):  # a live view
            pool.free(*kept)
        self.assertRaises(ValueError, len, view)
        with self.assertRaises(abi.Refused):  # a stale generation
            pool.free(kept[0], kept[1] + 1)
        pool.free(*given)
        self.assertEqual(self.read(pool, kept), before)
        self.assertEqual(self.read(pool, pool.alloc()), bytes(8))


class LeaseSliceTests(unittest.TestCase):
    def setUp(self):
        self.buf = bytearray(rl.leased_bytes(CAP, 1))
        self.ring = rl.LeasedRing(self.buf, epoch=1, cap=CAP, slots=1, create=True)

    def take(self, payload):
        self.ring.put(payload)
        return self.ring.lease()

    def finish(self, lease):
        """Release and close; then nothing may be left exporting the buffer."""
        self.ring.release(lease)
        self.assertIs(lease.live, False)
        self.assertRaises(ValueError, len, lease.data)
        self.ring.close()
        self.buf.append(0)

    def test_a_live_slice_refuses_the_release_and_never_shows_the_next_frame(self):
        lease = self.take(b"first-secret")
        sliced = lease.data[:5]
        with self.assertRaises(BufferError):
            self.ring.release(lease)
        # The lease is still held: the slot stays pinned and no producer can write under the slice.
        self.assertIs(lease.live, True)
        self.assertEqual((self.ring.leases, self.ring.sidecar()["pins"], self.ring.read_seq), (1, (1,), 0))
        with self.assertRaises(abi.Refused) as caught:
            self.ring.put(b"next-secret!")
        self.assertEqual(caught.exception.code, "full")
        self.assertEqual(bytes(sliced), b"first")
        self.assertEqual(bytes(lease.data), b"first-secret")
        self.assertIs(lease.data.readonly, True)
        sliced.release()
        self.ring.release(lease)
        self.assertEqual(self.ring.sidecar()["pins"], (0,))
        self.finish(self.take(b"next-secret!"))

    def test_every_kind_of_derived_view_refuses_the_release(self):
        kinds = {
            "slice": lambda data: data[2:6],
            "empty slice": lambda data: data[:0],
            "slice of a slice": lambda data: data[1:][1:],
            "cast": lambda data: data.cast("c"),
            "readonly": lambda data: data.toreadonly(),
            "view": memoryview,
        }
        for name, derive in kinds.items():
            with self.subTest(name):
                lease = self.take(b"payload")
                derived = derive(lease.data)
                self.assertIs(derived.readonly, True)
                for _ in range(2):  # a refused release can be tried again, and is refused again
                    with self.assertRaises(BufferError):
                        self.ring.release(lease)
                derived.release()
                self.ring.release(lease)
        self.finish(self.take(b"last"))

    def test_a_slice_taken_after_a_refused_release_counts_too(self):
        lease = self.take(b"payload")
        first = lease.data[:1]
        with self.assertRaises(BufferError):
            self.ring.release(lease)
        second = lease.data[1:]
        first.release()
        with self.assertRaises(BufferError):
            self.ring.release(lease)
        self.assertEqual(bytes(second), b"ayload")
        second.release()
        self.finish(lease)

    def test_a_slice_released_by_another_thread_lets_the_release_through(self):
        lease = self.take(b"payload")
        sliced = lease.data[:3]
        with self.assertRaises(BufferError):
            self.ring.release(lease)
        worker = threading.Thread(target=sliced.release)
        worker.start()
        worker.join(30)
        self.assertFalse(worker.is_alive())
        self.finish(lease)

    def test_a_shorter_frame_never_shows_the_longer_one_before_it(self):
        self.ring.release(self.take(b"a-long-secret"))
        lease = self.take(b"hi")
        self.assertEqual((bytes(lease.data), len(lease)), (b"hi", 2))
        self.finish(lease)


if __name__ == "__main__":
    unittest.main()
