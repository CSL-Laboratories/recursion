"""CSLRING2 vectors, ownership, corruption, negotiation and OS handshakes."""

import ast
import ctypes
import errno
import hashlib
import json
import os
import platform
import random
import socket
import stat
import struct
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.plugin_host import polyglot_abi as abi
from recursion_core.plugin_host import ring_lease as v1
from recursion_core.plugin_host import shm_ring as r

SIZE = r.DATA_OFF + r.MIN_DATA_LEN
HAS_MEMFD = (hasattr(os, "memfd_create") and hasattr(socket, "AF_UNIX") and r.fcntl is not None)


class WireTests(unittest.TestCase):
    def setUp(self):
        self.buf = bytearray(SIZE)
        self.ring = r.ShmRing.create(self.buf, ring_id=1)
        self.addCleanup(self.ring.close)

    def refuses(self, code, fn, *args, **kwargs):
        with self.assertRaises(r.ShmRingError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(code, caught.exception.code)
        self.assertTrue(caught.exception.detail)

    def test_crc32c_mask_and_dispatch(self):
        self.assertEqual(r.crc32c(b"123456789"), 0xE3069283)
        self.assertEqual(r.crc32c(b""), 0)
        self.assertEqual(r.crc32c(b"56789", r.crc32c(b"1234")), 0xE3069283)
        self.assertEqual(r.mask_crc32c(0), 0xA282EAD8)
        self.assertEqual(r.mask_crc32c(1), 0xA284EAD8)
        rng = random.Random(0x82F63B78)
        for _ in range(500):
            n = rng.getrandbits(32)
            self.assertEqual(r.unmask_crc32c(r.mask_crc32c(n)), n)
        with mock.patch.object(r._native, "probe") as probe:
            probe.return_value.crc32c_masked.return_value = 99
            self.assertEqual(r.crc32c_masked(b"x"), 99)
            probe.return_value.crc32c_masked.assert_called_once_with(b"x")

    def test_golden_vector(self):
        data = r.golden_v2_vector()
        self.assertEqual(data, r.golden_v2_vector())
        self.assertEqual(data[:64], bytes.fromhex(
            "43534c52494e4732020000000001000006000000400000000010000000000000"
            "000040000000000008070605040302010100000000000000a029bcfe00000000"))
        self.assertEqual(data[64:128], struct.pack("<QQQQ32x", 64, 1, 1, 0))
        self.assertEqual(data[128:192], struct.pack("<QQQQ32x", 0, 0, 1, 0))
        self.assertEqual(data[192:r.DATA_OFF], bytes(r.DATA_OFF - 192))
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "8a6d5750df29c689e148c350082ded027662d740072e709481320f758dc571fc")

    def test_v1_frozen_bytes(self):
        image = abi.vector_image()
        self.assertEqual(hashlib.sha256(image).hexdigest(),
                         "2b716d952ca5f557248969e24af46b9d3f44f42032f1ac8bb2bbf80fba074e26")
        storage = bytearray(v1.leased_bytes(256, 4))
        queue = v1.LeasedRing(storage, epoch=1, cap=256, slots=4, create=True)
        self.addCleanup(queue.close)
        self.assertEqual(hashlib.sha256(storage).hexdigest(),
                         "3156bb7ef6cb7e84f14be21bc219958da6a272126ff95e25bfc394cb1680a66f")
        desc = r.build_descriptor(1)
        peer = v1.LeasedRing.open_v2(desc, self.buf)
        self.addCleanup(peer.close)
        self.assertEqual(self.ring.push(r.KIND_V1_FRAME, image), 0)
        self.assertEqual(peer.pop().data, image)
        self.refuses("E_RING_FRAME_CORRUPT", peer.push, 1, image)

    def test_header_tamper(self):
        for idx in (0, 8, 10, 12, 20, 24, 32, 40, 48, 56, 60, 96, 160, 216):
            with self.subTest(idx=idx):
                self.buf[idx] ^= 1
                self.refuses("E_SHM_BAD_HEADER", r.ShmRing.attach, self.buf)
                self.buf[idx] ^= 1
        for flags in (0, 2, 4, 8, 14):
            self.buf[16] = flags
            self.refuses("E_RING_BAD_FLAGS", r.ShmRing.attach, self.buf)
        self.buf[16] = 6
        self.refuses("E_SHM_SIZE", r.ShmRing.attach, self.buf[:255])
        self.refuses("E_SHM_SIZE", r.ShmRing.attach, memoryview(self.buf)[1:])
        self.refuses("E_SHM_BAD_HEADER", r.ShmRing.create, self.buf, data_len=123)

    def test_bounds(self):
        self.refuses("E_RING_OVERSIZE", self.ring.push, 1, bytes(r.MAX_FRAME_BYTES + 1))
        for kind in (True, -1, 0, 3, r.KIND_PAD):
            self.refuses("E_RING_BAD_KIND", self.ring.push, kind, b"")
        self.assertIsNone(self.ring.pop())
        block = bytes(r.MAX_FRAME_BYTES - 32)
        for i in range(4):
            self.assertEqual(i, self.ring.push(2, block))
        self.assertIsNone(self.ring.push(1, b""))
        for i in range(4):
            self.assertEqual(self.ring.pop(), r.RingRecord(block, i, 1, 2))
        self.assertIsNone(self.ring.pop())
        struct.pack_into("<Q", self.buf, 64, r.MAX_CURSOR)
        self.refuses("E_RING_EXHAUSTED", self.ring.push, 2, b"")

    def test_wrap_pad_crc_and_sequence(self):
        for off in (64, 128):
            struct.pack_into("<Q", self.buf, off, r.MIN_DATA_LEN - 64)
        self.assertEqual(self.ring.push(2, b"x" * 33), 1)
        hdr = struct.unpack_from("<IHHQQII", self.buf, SIZE - 64)
        self.assertEqual(hdr[:5], (32, r.KIND_PAD, 0, 0, 1))
        self.assertEqual(hdr[5], r.crc32c_masked(self.buf[-64:-40] + self.buf[-32:]))
        self.assertEqual(self.ring.pop(), r.RingRecord(b"x" * 33, 1, 1, 2))
        self.assertEqual(self.ring.cons_seq, 2)
        self.assertEqual(self.ring.head, self.ring.tail)

    def test_mac_mandatory(self):
        with mock.patch.dict("sys.modules", {"blake3": None}), mock.patch.object(r._native, "probe", return_value=None):
            self.refuses("E_RING_MAC_UNAVAILABLE", r.derive_mac_key, b"secret")
            self.refuses("E_RING_MAC_UNAVAILABLE", r.ShmRing.create, bytearray(SIZE), mac_key=bytes(32))

    def test_tagged_wrap_and_corrupt_tag_even_with_valid_crc(self):
        for machine, mode in (("AMD64", r.ExecutionMode.PY_TSO), ("aarch64", r.ExecutionMode.PY_VALIDATED)):
            with self.subTest(machine=machine), mock.patch.object(platform, "machine", return_value=machine):
                self._check_tagged_wrap_and_corrupt_tag(mode)

    def _check_tagged_wrap_and_corrupt_tag(self, mode):
        native = mock.Mock(spec=["blake3_hash"])
        native.blake3_hash.return_value = bytes(range(32))
        with mock.patch.object(r._native, "probe", return_value=native):
            key = r.derive_mac_key(b"secret")
            native.blake3_hash.assert_called_once_with(b"secret", derive_context=r.MAC_CONTEXT)
            buf = bytearray(SIZE)
            ring = r.ShmRing.create(buf, ring_id=13, mac_key=key)
            self.addCleanup(ring.close)
            self.assertEqual(ring.mode, mode)
            self.refuses("E_RING_MAC_UNAVAILABLE", r.ShmRing.attach, buf)
            for off in (64, 128):
                struct.pack_into("<Q", buf, off, r.MIN_DATA_LEN - 64)
            self.assertEqual(ring.push(2, b"hi"), 1)
            self.assertEqual(struct.unpack_from("<IHH", buf, SIZE - 64), (0, r.KIND_PAD, 1))
            start = r.DATA_OFF
            native.blake3_hash.assert_called_with(
                r.MAGIC + struct.pack("<Q", 13) + buf[start:start + 24] + b"hi", key=key)
            self.assertEqual(ring.pop().data, b"hi")
            start += 128
            ring.push(2, b"hi")
            buf[start + 34] ^= 1
            crc = r.crc32c_masked(buf[start:start + 24] + buf[start + 32:start + 66])
            struct.pack_into("<I", buf, start + 24, crc)
            with mock.patch.object(ring, "_read", wraps=ring._read) as read:
                with self.assertRaises(r.ShmRingError) as caught:
                    ring.pop()
                read.assert_called_once()
            self.assertEqual(caught.exception.code, "E_RING_FRAME_CORRUPT")
            self.assertEqual(caught.exception.detail, "authentication")
            self.assertEqual(ring.run_state, r.STATE_DEAD)

    def test_frame_bitflip_rejected(self):
        self.ring.mode = r.ExecutionMode.PY_TSO
        self.ring.push(2, b"sample")
        start = r.DATA_OFF
        original = self.buf[start:start + r.REC_ALIGN]
        # Flip an unknown flag bit to keep the declared body within the published bytes.
        for offset in (0, 4, 6, 8, 16, 24, 33):
            with self.subTest(offset=offset):
                self.ring._words[26] = r.STATE_RUN
                self.buf[start + offset] ^= 2 if offset == 6 else 1
                self.refuses("E_RING_CRC", self.ring.pop)
                self.assertEqual(self.ring.run_state, r.STATE_DEAD)
                self.assertEqual(self.ring.tail, 0)
                self.buf[start:start + r.REC_ALIGN] = original
        for offset, code in ((4, "E_RING_BAD_KIND"), (6, "E_RING_BAD_FLAGS"), (8, "E_RING_FRAME_CORRUPT"),
                             (16, "E_RING_STALE_EPOCH"), (28, "E_RING_FRAME_CORRUPT")):
            with self.subTest(forgery=offset):
                self.ring._words[26] = r.STATE_RUN
                self.buf[start + offset] ^= 2 if offset == 6 else 1
                crc = r.crc32c_masked(self.buf[start:start + 24] + b"sample")
                struct.pack_into("<I", self.buf, start + 24, crc)
                self.refuses(code, self.ring.pop)
                if code == "E_RING_FRAME_CORRUPT":
                    self.assertEqual(self.ring.run_state, r.STATE_DEAD)
                self.assertEqual(self.ring.tail, 0)
                self.buf[start:start + r.REC_ALIGN] = original
        self.ring._words[26] = r.STATE_RUN
        self.assertEqual(self.ring.pop().data, b"sample")

    def test_tso_oversize_payload_len_sets_dead(self):
        with mock.patch.object(r._native, "probe", return_value=None), \
                mock.patch.object(platform, "machine", return_value="AMD64"):
            ring = r.ShmRing.create(bytearray(SIZE))
        self.addCleanup(ring.close)
        self.assertEqual(ring.mode, r.ExecutionMode.PY_TSO)
        ring.push(r.KIND_CONTROL, b"hello")
        ring._buf[r.DATA_OFF:r.DATA_OFF + 4] = struct.pack("<I", 0x7FFFFFFF)
        self.refuses("E_RING_OVERSIZE", ring.pop)
        self.assertEqual(ring.run_state, r.STATE_DEAD)
        self.assertEqual(ring.tail, 0)
        self.refuses("E_RING_DEAD", ring.pop)

    def test_torn_and_invalid_headers_retry_once(self):
        self.ring.mode = r.ExecutionMode.PY_VALIDATED
        self.ring.push(2, b"test")
        start = r.DATA_OFF
        for size, kind, expected in ((0, 0, "E_RING_CRC"), (r.MAX_FRAME_BYTES + 1, 2, "E_RING_OVERSIZE"),
                                     (65, 2, "E_RING_FRAME_CORRUPT"), (4, 3, "E_RING_BAD_KIND")):
            with self.subTest(size=size, kind=kind):
                self.ring._words[26] = r.STATE_RUN
                hdr = struct.pack("<IHHQQ", size, kind, 0, 0, 1)
                crc = r.crc32c_masked(hdr + b"test")
                self.buf[start:start + 32] = hdr + struct.pack("<II", crc, 0) if size else bytes(32)
                with mock.patch.object(self.ring, "_read", wraps=self.ring._read) as read:
                    with self.assertRaises(r.ShmRingError) as caught:
                        self.ring.pop()
                    self.assertEqual(read.call_args_list, [mock.call(64, False)] * 2)
                self.assertEqual(caught.exception.code, "E_RING_CRC")
                self.assertEqual(caught.exception.detail, "unstable copy")
                self.assertEqual(caught.exception.__cause__.code, expected)
                self.assertEqual(self.ring.run_state, r.STATE_DEAD)
                self.assertEqual((self.ring.tail, self.ring.cons_seq), (0, 0))

    def test_validated_recovers_from_transient_torn_header(self):
        self.ring.mode = r.ExecutionMode.PY_VALIDATED
        self.ring.push(2, b"test")
        read = self.ring._read
        header = self.buf[r.DATA_OFF:r.DATA_OFF + 32]
        self.buf[r.DATA_OFF:r.DATA_OFF + 32] = bytes(32)

        def repair_after_read(head, lease):
            try:
                return read(head, lease)
            finally:
                self.buf[r.DATA_OFF:r.DATA_OFF + 32] = header

        with mock.patch.object(self.ring, "_read", side_effect=repair_after_read) as calls:
            self.assertEqual(self.ring.pop(), r.RingRecord(b"test", 0, 1, 2))
            self.assertEqual(calls.call_count, 2)
        self.assertEqual(self.ring.run_state, r.STATE_RUN)
        self.assertEqual(self.ring.tail, self.ring.head)

    def test_validated_copy_retries_once_and_dies(self):
        with mock.patch.object(platform, "machine", return_value="aarch64"):
            ring = r.ShmRing.create(bytearray(SIZE))
        self.addCleanup(ring.close)
        self.assertEqual(ring.mode, r.ExecutionMode.PY_VALIDATED)
        self.refuses("E_LEASE_STALE_EPOCH", ring.pop_lease)
        ring.push(2, b"try")
        ring._buf[r.DATA_OFF + 32] ^= 1
        with mock.patch.object(ring, "_read", wraps=ring._read) as read:
            self.refuses("E_RING_CRC", ring.pop)
            self.assertEqual(read.call_count, 2)
        self.assertEqual(ring.run_state, r.STATE_DEAD)
        self.refuses("E_RING_FRAME_CORRUPT", ring.push, 1, b"")

    def test_rollback_replay_xm_vc(self):
        self.ring.push(2, b"good", commit_tuple=(5, 3))
        self.ring.pop(commit_tuple=(5, 3))
        for pair in ((5, 3), (4, 3), (6, 2)):
            self.refuses("E_RING_ROLLBACK", self.ring.push, 2, b"old", commit_tuple=pair)
        self.ring.push(2, b"next", commit_tuple=(6, 4))
        self.refuses("E_RING_ROLLBACK", self.ring.pop, commit_tuple=(5, 3))
        self.assertEqual(self.ring.run_state, r.STATE_DEAD)

    @mock.patch.object(platform, "machine", return_value="AMD64")
    def test_stale_lease_epoch(self, machine):
        ring = r.ShmRing.create(bytearray(SIZE))
        self.addCleanup(ring.close)
        ring.push(1, b"pinned")
        ring.push(2, b"old")
        lease = ring.pop_lease()
        self.assertEqual(ring.advance_prod_epoch(), 2)
        self.assertEqual(ring.advance_cons_epoch(), 2)
        self.assertEqual((ring.pins_live, ring.pins_prev), (0, 1))
        self.refuses("E_RING_STALE_EPOCH", ring.advance_cons_epoch)
        self.refuses("E_RING_STALE_EPOCH", ring.retire, 1)
        lease.release()
        self.assertEqual(ring.retire(1), 1)
        self.refuses("E_RING_STALE_EPOCH", ring.pop)

    def test_slab_retirement_requires_quiescence(self):
        pool = v1.SlabPool(1, 8)
        slot, gen = pool.alloc()
        self.assertEqual(pool.advance_epoch(), 2)
        for limit in (None, 1, 10**9, True):
            with self.assertRaises(abi.Refused) as caught:
                pool.reclaim(slot, gen, retire_epoch=limit)
            self.assertEqual(caught.exception.code, "E_LEASE_STALE_EPOCH")
        with pool.view(slot, gen) as view:
            self.assertIs(type(view), memoryview)
            view[:] = b"12345678"
            child = view[1:]
            self.assertFalse(pool.retire(1))
            with self.assertRaises(abi.Refused):
                pool.free(slot, gen)
        self.assertFalse(pool.retire(1))
        self.assertEqual(child, b"2345678")
        child.release()
        self.assertEqual(pool.pin(slot, gen), 1)
        self.assertEqual(pool.pin(slot, gen), 2)
        self.assertEqual(pool.unpin(slot, gen), 1)
        self.assertFalse(pool.retire(1))
        with self.assertRaises(abi.Refused):
            pool.free(slot, gen)
        self.assertEqual(pool.unpin(slot, gen), 0)
        with self.assertRaises(abi.Refused):
            pool.unpin(slot, gen)
        self.assertTrue(pool.retire(1))
        self.assertFalse(pool.retire(1))
        with pool.view(slot, gen) as view:
            self.assertEqual(view, b"12345678")
            with self.assertRaises(abi.Refused):
                pool.reclaim(slot, gen, retire_epoch=10**9)
        pool.pin(slot, gen)
        with self.assertRaises(abi.Refused):
            pool.reclaim(slot, gen)
        pool.unpin(slot, gen)
        pool.reclaim(slot, gen)
        self.assertEqual(pool.alloc(), (slot, gen + 1))
        self.assertEqual(pool.slot_epoch(slot), pool.epoch)
        for method in (pool.pin, pool.unpin, pool.reclaim):
            with self.assertRaises(abi.Refused) as caught:
                method(slot, gen)
            self.assertEqual(caught.exception.code, "stale_generation")

    def test_younger_slab_view_does_not_block_retirement(self):
        pool = v1.SlabPool(2, 8)
        older = pool.alloc()
        pool.advance_epoch()
        newer = pool.alloc()
        with pool.view(*newer) as view:
            self.assertTrue(pool.retire(1))
            pool.reclaim(*older)
            self.assertEqual(len(view), 8)
            with self.assertRaises(abi.Refused):
                pool.reclaim(*newer, retire_epoch=10**9)
        pool.free(*newer)

    @mock.patch.object(platform, "machine", return_value="AMD64")
    def test_producer_close_independent_of_consumer_lease(self, machine):
        producer = r.ShmRing.attach(self.buf, role="producer")
        consumer = r.ShmRing.attach(self.buf, role="consumer")
        self.addCleanup(consumer.close)
        self.addCleanup(producer.close)
        released = mock.Mock()
        producer._resources.callback(released)
        producer.push(2, b"held")
        with consumer.pop_lease() as lease:
            self.assertEqual(producer.pins_live, 1)
            producer.close()
            released.assert_called_once_with()
            self.assertRaises(ValueError, len, producer._buf)
            self.refuses("E_RING_PIN_LEAK", consumer.close)
            self.assertEqual(lease.data, b"held")
        self.assertEqual(consumer.pins_live, 0)
        consumer.close()

    @mock.patch.object(platform, "machine", return_value="x86_64")
    def test_leases_zero_copy_and_ordered_release(self, machine):
        buf = bytearray(SIZE)
        ring = r.ShmRing.create(buf)
        for data in (b"first", b"second", b"copied"):
            ring.push(2, data)
        one, two = ring.pop_lease(), ring.pop_lease()
        self.assertIs(one.data.obj, buf)
        self.assertTrue(one.data.readonly)
        self.assertEqual(one.data, b"first")
        self.assertEqual(ring.pop().data, b"copied")
        self.assertEqual(ring.pins_live, 2)
        self.refuses("E_RING_PIN_LEAK", ring.close)
        two.release()
        two.release()
        self.assertEqual(ring.tail, 0)
        one.release()
        self.assertEqual((ring.tail, ring.cons_seq), (ring.head, 3))
        self.assertEqual((ring.pins_issued, ring.pins_released), (2, 2))
        ring.check_pin_conservation()
        ring.close()
        ring.close()

    def test_descriptor_and_negotiation(self):
        d = r.build_descriptor(1)
        offer = r.make_v2_offer(d)
        expected = dict(kind=r.OFFER_NAME, descriptor=d)
        self.assertEqual(offer, json.dumps(expected, sort_keys=True, separators=(",", ":")).encode())
        sender = mock.Mock()
        reply = mock.Mock(return_value=b'{"kind":"host.ring.v2.accept"}')
        self.assertEqual(r.negotiate_v2(sender, reply, d), (True, d))
        sender.assert_called_once_with(offer)
        reply.assert_called_once_with(2000)
        for response in (None, b"invalid", {}, dict(kind=r.ACCEPT_NAME, extra=True)):
            self.assertEqual(r.negotiate_v2(sender, lambda ms: response, d), (False, None))
        self.assertEqual(r.negotiate_v2(sender, mock.Mock(side_effect=TimeoutError), d), (False, None))
        self.assertEqual(r.negotiate_v2(sender, mock.Mock(side_effect=ValueError), d), (False, None))
        for change in (dict(extra=1), dict(ring_id=str(1 << 64)), dict(data_len=5000000), dict(epoch_base="01"),
                       dict(transport="win32_section"), dict(producer_principal="host:X"), dict(rec_align=1),
                       dict(flags=dict(d["flags"], crc_required=1)), dict(seals=[]), dict(data_off=0)):
            self.refuses("E_RING_DESCRIPTOR", r.validate_descriptor, dict(d, **change))
        self.refuses("E_RING_DESCRIPTOR", r.ShmRing.attach, self.buf, descriptor=dict(d, ring_id="2"))

    def test_negotiation_late_accept(self):
        d = r.build_descriptor(1)
        with mock.patch.object(r.time, "monotonic_ns", side_effect=[0, 2_000_000_001]):
            outcome = r.negotiate_v2(lambda _: None, lambda _: {"kind": r.ACCEPT_NAME}, d)
        self.assertEqual(outcome, (False, None))

    def test_native_ring_dispatch(self):
        module = mock.Mock(spec=["NativeSpscRing"])
        native = module.NativeSpscRing.attach.return_value
        native.try_push.return_value = 10
        native.try_pop.return_value = (10, 2, b"test")
        buf = bytearray(SIZE)
        with mock.patch.object(r._native, "probe", return_value=module):
            ring = r.ShmRing.create(buf)
        self.addCleanup(ring.close)
        module.NativeSpscRing.attach.assert_called_once_with(buf, "both", None)
        self.assertEqual(ring.mode, r.ExecutionMode.NATIVE)
        self.assertEqual(ring.push(2, b"test"), 10)
        native.try_push.assert_called_once_with(2, b"test")
        self.assertEqual(ring.pop(), r.RingRecord(b"test", 10, 1, 2))
        native.try_pop.assert_called_once_with()
        native.try_pop.return_value = (11, 7, 2, b"next")
        self.assertEqual(ring.cons_epoch, 1)
        self.assertEqual(ring.pop(), r.RingRecord(b"next", 11, 7, 2))
        native.try_pop.side_effect = r.ShmRingError("E_RING_CRC", "checksum")
        self.refuses("E_RING_CRC", ring.pop)
        self.assertEqual(ring.run_state, r.STATE_DEAD)

    def test_full_with_wrap_rejects_before_publishing_pad(self):
        struct.pack_into("<Q", self.buf, 64, r.MIN_DATA_LEN - 64)
        self.assertIsNone(self.ring.push(2, bytes(33)))
        self.assertEqual(self.ring.head, r.MIN_DATA_LEN - 64)
        self.assertEqual(self.ring.prod_seq, 0)
        self.assertEqual(self.buf[-64:], bytes(64))

    def test_spsc_contention(self):
        peer = r.ShmRing.attach(self.buf)
        self.addCleanup(peer.close)
        rng = random.Random(120)
        messages = [rng.randbytes(rng.randrange(200)) for _ in range(500)]
        done = threading.Event()

        def produce():
            try:
                for message in messages:
                    self.ring.push(2, message)
            finally:
                done.set()

        worker = threading.Thread(target=produce)
        worker.start()
        for i, message in enumerate(messages):
            item = peer.pop()
            if item is None:
                self.assertTrue(done.wait(5))
                item = peer.pop()
            self.assertEqual(item, r.RingRecord(message, i, 1, 2))
        worker.join(5)
        self.assertFalse(worker.is_alive())

    def receive(self, fds, size=SIZE, *, seals=True):
        data = json.dumps(r.build_descriptor(1), sort_keys=True, separators=(",", ":")).encode()
        regular = SimpleNamespace(st_mode=stat.S_IFREG, st_size=size)
        with mock.patch.object(socket, "recv_fds", create=True, return_value=(data, fds, 0, None)), \
                mock.patch.object(os, "fstat", return_value=regular), mock.patch.object(os, "close"), \
                mock.patch.object(r, "_sealed", side_effect=seals if isinstance(seals, list) else None,
                                  return_value=seals):
            return r.recv_memfd_ring(None)

    def test_reject_unsealed_memfd(self):
        with mock.patch.object(r.mmap, "mmap") as mapping:
            self.refuses("E_SHM_FD_COUNT", self.receive, [])
            self.refuses("E_SHM_FD_COUNT", self.receive, [40, 41])
            self.refuses("E_SHM_SIZE", self.receive, [40], SIZE + 1)
            self.refuses("E_RING_UNSEALED_MEMFD", self.receive, [40], seals=False)
            mapping.assert_not_called()
        if HAS_MEMFD:
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with a, b:
                try:
                    fd = os.memfd_create("test", os.MFD_ALLOW_SEALING | r.MFD_NOEXEC_SEAL)
                except OSError as err:
                    if err.errno != errno.EINVAL:
                        raise
                    fd = os.memfd_create("test", os.MFD_ALLOW_SEALING)
                self.addCleanup(os.close, fd)
                for n, seal in ((SIZE - 1, 0), (SIZE, 0), (SIZE, r.F_SEAL_SHRINK)):
                    os.ftruncate(fd, n)
                    if seal:
                        r.fcntl.fcntl(fd, r.F_ADD_SEALS, seal)
                    r.send_memfd_ring(a, fd, r.build_descriptor(1))
                    self.refuses("E_RING_UNSEALED_MEMFD", r.recv_memfd_ring, b)
                os.ftruncate(fd, SIZE + 1)
                r.fcntl.fcntl(fd, r.F_ADD_SEALS, r._seal_bits())
                r.send_memfd_ring(a, fd, r.build_descriptor(1))
                self.refuses("E_SHM_SIZE", r.recv_memfd_ring, b)

    def test_seal_mask_excludes_only_exec(self):
        with mock.patch.object(r, "fcntl") as api:
            for bits in (0, 7, 0x27, 0x2f, 0x37, 0x23, 0x25, 0x26, 0x47):
                with self.subTest(bits=bits):
                    api.fcntl.return_value = bits
                    self.assertIs(r._sealed(41), bits in (7, 0x27))
                    api.fcntl.assert_called_with(41, r.F_GET_SEALS)

    def test_request_noexec_and_fallback_only_on_einval(self):
        with mock.patch.object(r, "fcntl") as api, mock.patch.object(os, "memfd_create", create=True) as create, \
                mock.patch.object(os, "MFD_CLOEXEC", 1, create=True), \
                mock.patch.object(os, "MFD_ALLOW_SEALING", 2, create=True), \
                mock.patch.object(os, "ftruncate", create=True) as truncate, mock.patch.object(os, "close") as close, \
                mock.patch.object(r.mmap, "mmap", return_value=bytearray(SIZE)):
            create.side_effect = [OSError(errno.EINVAL, "old kernel"), 45]
            producer, fd, _ = r.create_memfd_ring()
            producer.close()
            self.assertEqual(fd, 45)
            self.assertEqual(create.call_args_list, [mock.call("csl-ring2", 11), mock.call("csl-ring2", 3)])
            truncate.assert_called_once_with(45, SIZE)
            api.fcntl.assert_called_once_with(45, r.F_ADD_SEALS, 7)
            close.assert_called_once_with(45)
            create.reset_mock()
            create.side_effect = PermissionError(errno.EPERM, "refused")
            with self.assertRaises(PermissionError):
                r.create_memfd_ring()
            create.assert_called_once_with("csl-ring2", 11)

    def test_seals_precede_size_and_mmap_failure_closes_fd(self):
        data = r.text_of(r.build_descriptor(1)).encode()
        for error in (ValueError("wrong size"), OSError(errno.EINVAL, "mapping")):
            calls = mock.Mock()
            calls.sealed.return_value = True
            calls.stat.return_value = SimpleNamespace(st_mode=stat.S_IFREG, st_size=SIZE)
            calls.mapping.side_effect = error
            with mock.patch.object(socket, "recv_fds", create=True, return_value=(data, [42], 0, None)), \
                    mock.patch.object(r, "_sealed", calls.sealed), mock.patch.object(os, "fstat", calls.stat), \
                    mock.patch.object(r.mmap, "mmap", calls.mapping), mock.patch.object(os, "close", calls.close):
                with self.assertRaises(r.ShmRingError) as caught:
                    r.recv_memfd_ring(None)
            self.assertEqual(caught.exception.code, "E_SHM_SIZE")
            self.assertIs(caught.exception.__cause__, error)
            self.assertEqual(calls.mock_calls, [mock.call.sealed(42), mock.call.stat(42),
                                                mock.call.mapping(42, SIZE), mock.call.close(42)])

    def test_unavailable_platform(self):
        with mock.patch.object(r, "fcntl", None):
            self.refuses("E_SHM_PLATFORM_UNAVAILABLE", r.create_memfd_ring)
            self.refuses("E_SHM_PLATFORM_UNAVAILABLE", r._sealed, 3)
        with mock.patch.object(os, "name", "posix"):
            self.refuses("E_SHM_PLATFORM_UNAVAILABLE", r.create_win32_section)

    def test_seal_drift_after_map(self):
        with mock.patch.object(r.mmap, "mmap", return_value=object()):
            self.refuses("E_RING_SEAL_DRIFT", self.receive, [40], seals=[True, False])
        self.ring.push(2, b"hold")
        self.ring.seal_checker = mock.Mock(side_effect=[True, False, False])
        self.refuses("E_RING_SEAL_DRIFT", self.ring.pop)
        self.refuses("E_RING_SEAL_DRIFT", self.ring.pop)
        self.assertEqual(self.ring.tail, 0)

    @unittest.skipUnless(HAS_MEMFD, "Linux memfd and fd passing")
    def test_scm_rights_end_to_end(self):
        producer, fd, d = r.create_memfd_ring()
        self.addCleanup(producer.close)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with a, b:
            r.send_memfd_ring(a, fd, d)
            consumer = r.recv_memfd_ring(b)
        self.addCleanup(consumer.close)
        self.assertIn(r.fcntl.fcntl(fd, r.F_GET_SEALS), (0x07, 0x27))
        producer.push(1, abi.vector_image())
        self.assertEqual(consumer.pop().data, abi.vector_image())
        self.assertEqual(consumer.tail, producer.head)

    def test_win32_section_guards(self):
        source = Path(r.__file__).read_text(encoding="ascii")
        self.assertNotIn("OpenFileMappingW", source)
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Name):
                self.assertNotEqual(node.id, "OpenFileMappingW")
            elif isinstance(node, ast.Attribute):
                self.assertNotEqual(node.attr, "OpenFileMappingW")
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotEqual(node.value, "OpenFileMappingW")

        ops = mock.Mock()
        ops.create.return_value = (99, 183)
        self.refuses("E_SHM_NAME_COLLISION", r.create_win32_section, win32_ops=ops)
        ops.close.assert_called_once_with(99)
        ops.create.return_value = (99, 0)
        ops.check_dacl.return_value = False
        self.refuses("E_SHM_DACL", r.create_win32_section, win32_ops=ops)
        ops.duplicate.assert_not_called()
        d = r.build_descriptor(1, transport="win32_section")
        self.refuses("E_SHM_OPEN_BY_NAME", r.attach_win32_section, "named", d, win32_ops=ops)
        for query in ((SIZE - 1, 0), (SIZE, 0x01000000)):
            ops.query.return_value = query
            self.refuses("E_SHM_SIZE", r.attach_win32_section, 99, d, win32_ops=ops)
        ops.map.assert_not_called()
        ops.query.return_value = (SIZE, 0)
        ops.map.return_value = object()
        for query in ((0, 0x40000, SIZE), (0x1000, 0, SIZE), (0x1000, 0x40000, SIZE - 1)):
            ops.virtual_query.return_value = query
            self.refuses("E_SHM_SIZE", r.attach_win32_section, 99, d, win32_ops=ops)
        ops.virtual_query.return_value = (0x1000, 0x40000, SIZE)
        ops.map.return_value = self.buf
        consumer = r.attach_win32_section(99, d, win32_ops=ops)
        self.addCleanup(consumer.close)
        self.ring.push(2, b"ok")
        self.assertEqual(consumer.pop().data, b"ok")

    @unittest.skipUnless(os.name == "nt" and hasattr(ctypes, "WinDLL"), "live Windows")
    def test_live_section(self):
        producer, handle, descriptor = r.create_win32_section()
        self.addCleanup(producer.close)
        consumer = r.attach_win32_section(handle, descriptor)
        self.addCleanup(consumer.close)
        producer.push(1, abi.vector_image())
        self.assertEqual(consumer.pop().data, abi.vector_image())
        # A second creation needs more than the granted query/read/write mask.
        # Windows may refuse access before reporting ERROR_ALREADY_EXISTS.
        with self.assertRaises(r.ShmRingError) as caught:
            r.create_win32_section(section_name_nonce=descriptor["section_name_nonce"])
        err = caught.exception
        if err.code == "E_SHM_DACL":
            self.assertEqual(err.detail, "section creation failed (5)")
        else:
            self.assertEqual(err.code, "E_SHM_NAME_COLLISION")


if __name__ == "__main__":
    unittest.main()
