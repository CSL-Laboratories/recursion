"""Faults at the ring's publication and release boundaries."""
import copy
import struct
import threading
import unittest
from unittest.mock import Mock, patch

from recursion_core.plugin_host import ring_lease as rl


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.buf = bytearray(rl.leased_bytes(8, 1))
        self.ring = rl.LeasedRing(self.buf, epoch=1, cap=8, slots=1, create=True)

    def take(self):
        self.ring.put(b"test")
        return self.ring.lease()

    def test_no_copy(self):
        lease = self.take()
        for copier in (copy.copy, copy.deepcopy):
            with self.assertRaises(TypeError):
                copier(lease)
        self.ring.release(lease)

    def test_lookalike_cannot_drop_next_pin(self):
        old = self.take()
        fake = rl.Lease(self.ring, old.seq, old.generation, memoryview(b"test"))
        self.ring.release(old)
        current = self.take()
        for seq, generation in [(old.seq, old.generation), (current.seq, current.generation)]:
            fake.seq, fake.generation = seq, generation
            with self.assertRaises(rl.Refused):
                self.ring.release(fake)
        self.assertEqual((self.ring.leases, self.ring.sidecar()["pins"]), (1, (1,)))
        self.ring.release(current)
        self.assertEqual(self.ring.leases, 0)

    def test_lease_metadata_must_match(self):
        lease = self.take()
        for attr in ("seq", "generation"):
            original = getattr(lease, attr)
            setattr(lease, attr, original + 1)
            with self.assertRaises(rl.Refused):
                self.ring.release(lease)
            setattr(lease, attr, original)
        self.ring.release(lease)

    def test_changed_slot_generation_releases_local_views_and_retires_ring(self):
        lease = self.take()
        rl.COUNT.pack_into(self.buf, self.ring._gen_at, lease.generation + 1)
        with self.assertRaises(rl.Refused) as caught:
            self.ring.release(lease)
        self.assertEqual(caught.exception.code, "bad_lease")
        self.assertIs(lease.live, False)
        self.assertEqual(self.ring.leases, 0)
        self.assertEqual(self.ring.sidecar()["pins"], (1,))
        self.assertEqual(self.ring.read_seq, 0)
        with self.assertRaises(rl.Refused) as caught:
            self.ring.put(b"x")
        self.assertEqual(caught.exception.code, "retired")
        with self.assertRaises(rl.Refused) as caught:
            self.ring.lease()
        self.assertEqual(caught.exception.code, "retired")
        with self.assertRaises(rl.Refused) as caught:
            self.ring.release(lease)
        self.assertEqual(caught.exception.code, "released")
        self.ring.close()
        self.buf.append(0)

    def test_generator_can_inspect_ring_and_excess_stops_iteration(self):
        def chunks():
            self.assertFalse(rl._SHARED_LOCK.locked())
            self.assertEqual(self.ring.sidecar()["pins"], (0,))
            yield b"1234"
            yield b"56789"
            self.fail("consumed past cap")

        with self.assertRaises(rl.Refused) as caught:
            self.ring.put_staged(chunks())
        self.assertEqual(caught.exception.code, "frame_too_large")
        self.assertEqual(self.ring.write_seq, 0)

    def test_export_blocks_release_until_retry(self):
        lease = self.take()
        view = lease._data
        lease._data = Mock(wraps=view)
        lease._data.release.side_effect = BufferError
        with self.assertRaises(BufferError):
            self.ring.release(lease)
        self.assertTrue(lease.live)
        self.assertEqual((self.ring.leases, self.ring.sidecar()["pins"]), (1, (1,)))
        lease._data = view
        self.ring.release(lease)
        self.ring.close()

    def test_constructor_failure_keeps_frame_available(self):
        self.ring.put(b"test")
        with patch.object(rl, "Lease", side_effect=MemoryError) as ctor, self.assertRaises(MemoryError):
            self.ring.lease()
        self.assertEqual((self.ring.leases, self.ring.sidecar()["pins"]), (0, (0,)))
        with self.assertRaises(ValueError):
            _ = ctor.call_args.args[-1].nbytes
        lease = self.ring.lease()
        self.assertEqual(lease.seq, 0)
        self.ring.release(lease)

    def test_length_during_release(self):
        lease = self.take()
        lease._raw.release()  # the instant before the final live flag write
        self.assertEqual(len(lease), 4)
        self.ring.release(lease)
        self.assertEqual(len(lease), 0)

    def test_overlapping_source_checksum(self):
        start = rl.HEADER.size + rl.SLOT.size
        self.buf[start:start + 5] = b"abcde"
        self.ring.put_staged([memoryview(self.buf)[start + 1:start + 5]])
        lease = self.ring.lease()
        self.assertEqual(bytes(lease.data), b"bcde")
        self.ring.release(lease)

    def test_wait_out_of_range(self):
        for bad in (float("nan"), float("inf"), 10**500, threading.TIMEOUT_MAX + 1):
            with self.subTest(bad=bad):
                with self.assertRaises(rl.Refused) as caught:
                    self.ring.put(b"", wait=bad)
                self.assertEqual(caught.exception.code, "bad_value")

    def test_other_writer_exhausted_cursor_during_wait(self):
        self.ring.put(b"x")

        def exhaust(timeout):
            struct.pack_into("<QQ", self.buf, 16, rl.U64, rl.U64)
            rl.CURSORS.pack_into(self.buf, self.ring._side + rl.CONTROL.size, *([rl.U64] * 3))

        with patch.object(self.ring._space, "wait", exhaust), self.assertRaises(rl.Refused) as caught:
            self.ring.put(b"y", wait=1)
        self.assertEqual(caught.exception.code, "cursor_exhausted")


if __name__ == "__main__":
    unittest.main()
