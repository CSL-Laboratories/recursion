"""Contracts of the plugin host: the flat ABI and its frames, ring leases, CSLRING2, the bridge and the host program.

Every call under test goes through ``outcome``, which turns a refusal or any other exception into a value to compare,
so a broken contract shows as a failed assertion. Expected bytes are worked out here, never read back from the module
under test. One process: no socket, no child, no file.
"""

from __future__ import annotations

import base64
import os
import struct
import threading
import unittest
from collections import deque
from types import SimpleNamespace
from unittest import mock

from recursion_core import plugin_host as host
from recursion_core.plugin_host import _ring_host_bridge as bridge
from recursion_core.plugin_host import polyglot_abi as abi, ring_lease as rl, shm_ring as r, wall_linux
from recursion_core.plugin_security.limits import ARTIFACT

LAYOUT = (32, 8, 0, 4, 8, 16, 24, 32, 8, 0, 8, 16, 24, 28)
MIB, RING, TOP = 1 << 20, 1 << 22, 1 << 64
HEAD, PROD_SEQ, TAIL = 8, 9, 16  # 64-bit words of the CSLRING2 control block


def outcome(work, *args, **kwargs):
    """``("ok", value)``, ``("refused", code)`` or ``("error", type name)``; never raises."""
    try:
        return "ok", work(*args, **kwargs)
    except (abi.Refused, r.ShmRingError, bridge.RingHostBridgeError, host.hc.ChannelRefusal) as refusal:
        return "refused", refusal.code
    except Exception as error:  # noqa: BLE001 - every other failure is a value the test compares
        return "error", type(error).__name__


def race(count, work):
    """Run ``work(index)`` on threads let go together; every outcome, or ("hung", index) for one that never ended."""
    gate, seen = threading.Barrier(count), [("hung", index) for index in range(count)]

    def run(index):
        gate.wait(30)
        seen[index] = outcome(work, index)

    threads = [threading.Thread(target=run, args=(index,), daemon=True) for index in range(count)]
    for step in (threading.Thread.start, lambda thread: thread.join(60)):
        for thread in threads:
            step(thread)
    return seen


def masked_crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ (0x82F63B78 if crc & 1 else 0)
    crc ^= 0xFFFFFFFF
    return ((crc >> 15 | crc << 17 & 0xFFFFFFFF) + 0xA282EAD8) & 0xFFFFFFFF


def record(payload, *, size=None, kind=1, flags=0, seq=0, epoch=1, reserved=0):
    """One CSLRING2 record by hand, zero padded to 64 bytes, its checksum right for what it says."""
    header = struct.pack("<IHHQQ", len(payload) if size is None else size, kind, flags, seq, epoch)
    whole = header + struct.pack("<II", masked_crc32c(header + payload), reserved) + payload
    return whole + bytes(-len(whole) % 64)


class Contract(unittest.TestCase):
    def setUp(self):  # the pure-Python path, the one that defines the answer, on a host that may lease
        self.enterContext(mock.patch.dict(os.environ, RECURSION_NATIVE="0"))
        self.enterContext(mock.patch.object(r.platform, "machine", return_value="AMD64"))

    def refused(self, code, work, *args, **kwargs):
        self.assertEqual(("refused", code), outcome(work, *args, **kwargs))

    def ok(self, value, work, *args, **kwargs):
        self.assertEqual(("ok", value), outcome(work, *args, **kwargs))


class FlatAbiContracts(Contract):
    def test_only_the_published_layout_is_taken_from_a_report_or_a_probe(self):
        self.assertEqual((LAYOUT, True), (abi.FLAT_LAYOUT, abi.host_supported()))
        self.ok(LAYOUT, abi.check_layout, list(LAYOUT))
        wrong = [LAYOUT[:i] + (bad,) + LAYOUT[i + 1:] for i, n in enumerate(LAYOUT) for bad in (n + 1, float(n))]
        for shape in (*wrong, LAYOUT[:-1], LAYOUT + (0,), iter(LAYOUT)):
            self.refused("layout_mismatch", abi.check_layout, shape)
        for end, want in ((TOP - 1, ("ok", LAYOUT)), (TOP - 2, ("refused", "layout_mismatch"))):
            self.assertEqual(want, outcome(abi.check_layout_probe, (LAYOUT + (end,)).__getitem__))

    def test_a_kernel_answer_is_bounded_copied_and_its_buffer_let_go(self):
        answer = bytearray(b"abcdefgh")
        self.assertEqual([("ok", b"abcdefgh"[:size]) for size in range(9)],
                         [outcome(abi.read_response, answer, 0, size, 8) for size in range(9)])
        for code, *args in (("bad_value", 0, 9, 8), ("bad_value", 0, True, 8), ("bad_value", 0, 0, MIB + 1),
                            ("bad_value", False, 0, 8), ("kernel_status", 5, 8, 8), ("kernel_status", -1, 8, 8)):
            self.refused(code, abi.read_response, answer, *args)
        view = memoryview(bytes(16))
        for buffer in (answer[:7], view.cast("I"), view[::2], view.cast("B", (2, 8)), None):
            self.refused("bad_buffer", abi.read_response, buffer, 0, 1, 8)
        self.ok(None, answer.append, 0)  # no view of it is still held

    def test_a_queue_fits_exactly_and_never_leaves_its_own_bytes(self):
        self.assertEqual((40 + 24 + 1, 40 + 8 * (24 + MIB)), (abi.queue_bytes(1, 1), abi.queue_bytes(MIB, 8)))
        shape = dict(epoch=7, cap=8, slots=2)
        for change in (dict(cap=0), dict(cap=MIB + 1), dict(slots=0), dict(slots=9), dict(epoch=0), dict(epoch=TOP),
                       dict(epoch=True), dict(offset=-1), dict(create=1)):
            self.refused("bad_value", abi.Ring, bytearray(256), **{**shape, "create": True, **change})
        buffer = bytearray(b"\xa5" * 109)
        self.refused("bad_buffer", abi.Ring, buffer, 6, create=True, **shape)
        try:
            abi.Ring(buffer, 5, **shape)
        except abi.Refused as held:  # while the refusal is held, the buffer is already let go
            self.assertEqual(("bad_header", ("ok", None)), (held.code, outcome(buffer.extend, b"\xa5" * 3)))
        producer, consumer = (abi.Ring(buffer, 5, create=create, **shape) for create in (True, False))
        for turn in range(5):
            self.assertEqual([turn * 2, turn * 2 + 1], [producer.put(bytes([turn]) * 8), producer.put(b"")])
            self.ok((bytes([turn]) * 8, b""), consumer.take, 2)
            self.ok(None, producer.confirm)
        self.assertEqual((b"\xa5" * 5, b"\xa5" * 3), (bytes(buffer[:5]), bytes(buffer[-3:])))
        self.assertEqual(struct.pack("<8sQQQII", b"CSLIPC01", 7, 10, 10, 2, 8), bytes(buffer[5:45]))

    def test_the_callers_mistakes_keep_an_endpoint_and_the_peers_retire_it(self):
        def pair():
            buffer = bytearray(104)
            return buffer, *(abi.Ring(buffer, epoch=7, cap=8, slots=2, create=create) for create in (True, False))
        _, producer, consumer = pair()
        puts = [outcome(producer.put, payload) for payload in (bytearray(1), bytes(9), b"a", b"b", b"c")]
        self.assertEqual(["bad_payload", "frame_too_large", 0, 1, "full"], [value for _, value in puts])
        for count in (0, 3, True):
            self.refused("bad_value", consumer.take, count)
        self.ok((b"a", b"b"), consumer.take, 2)
        self.ok(None, producer.confirm)
        self.ok(2, producer.put, b"c")
        self.assertEqual(["bad_cursor", "retired"], [outcome(producer.confirm)[1] for _ in range(2)])  # not consumed
        for at, form, value, code in (
                (0, "<B", 0, "bad_header"), (8, "<Q", 8, "bad_header"), (32, "<I", 1, "bad_header"),
                (36, "<I", 7, "bad_header"), (16, "<Q", 2, "bad_cursor"), (24, "<Q", 1, "bad_cursor"),
                (40, "<Q", 6, "stale_frame"), (48, "<Q", 2, "stale_frame"), (56, "<I", 9, "bad_length"),
                (56, "<I", 2, "bad_crc"), (60, "<I", 0, "bad_crc"), (64, "<B", 0, "bad_crc")):
            with self.subTest(at=at, code=code):
                buffer, producer, consumer = pair()
                producer.put(b"abc")
                whole = bytes(buffer)
                struct.pack_into(form, buffer, at, value)
                damaged = bytes(buffer)
                self.refused(code, consumer.take, 1)
                self.assertEqual(damaged, bytes(buffer))
                buffer[:] = whole
                self.refused("retired", consumer.take, 1)

    def test_an_admission_is_the_whole_declaration_or_nothing(self):
        wanted = abi.Declaration(needs=("clock.read", "log.write"), fails=("io_error",))
        grant = abi.HostGrant(capabilities=("clock.read", "log.write", "net.open"), failures=("io_error", "late"))
        given = abi.admit(wanted, grant)
        self.assertEqual(({"clock.read", "log.write"}, {"io_error"}), (given.capabilities, given.failures))
        self.assertEqual(("log.write", "io_error"), (given.check_use("log.write"), given.check_failure("io_error")))
        self.refused("undeclared_capability", given.check_use, "net.open")  # granted, never declared
        self.refused("undeclared_failure", given.check_failure, "late")
        self.refused("not_granted", abi.admit, wanted, abi.HostGrant(("log.write",), ("io_error",)))
        self.refused("failure_not_handled", abi.admit, wanted, abi.HostGrant(grant.capabilities))
        for name in ("host", "host.shell", "approved", "air_gapped", "confined", "host_verified"):
            self.refused("reserved_capability", abi.Declaration, needs=(name,))
            self.refused("reserved_in_grant", abi.HostGrant, capabilities=(name,))
            self.refused("reserved_capability", given.check_use, name)
        self.ok(False, abi.is_reserved, "hosted.x")


class Turns:
    """Stands in for a ring's condition: each wait moves a fake clock and plays one step with the lock let go."""

    def __init__(self, clock, *steps):
        self.clock, self.steps, self.asked, self.notify_all = clock, deque(steps), [], int

    def wait(self, seconds):
        self.asked.append(seconds)
        passed, act = self.steps.popleft()  # a wait nobody expects is an IndexError, a value the test compares
        self.clock[0] += passed
        rl._SHARED_LOCK.release()
        try:
            act()
        finally:
            rl._SHARED_LOCK.acquire()


class LeaseContracts(Contract):
    def ring(self, epoch=3, slots=2, buffer=None, create=True):
        buffer = bytearray(rl.leased_bytes(8, slots)) if buffer is None else buffer
        return buffer, rl.LeasedRing(buffer, epoch=epoch, cap=8, slots=slots, create=create)

    def test_the_sidecar_starts_on_the_first_line_past_an_unchanged_queue(self):
        self.assertEqual([256] * 8, [rl.sidecar_bytes(slots) for slots in range(1, 9)])
        self.assertEqual([128, 128, 192], [rl.sidecar_offset(offset, 8, 1) for offset in (0, 56, 57)])
        shape, plain, buffer = dict(epoch=1, cap=8, slots=2, create=True), bytearray(104), bytearray(b"\xa5" * 388)
        self.refused("bad_buffer", rl.LeasedRing, memoryview(buffer)[:383], 5, **shape)
        buffer[5:109] = plain
        ring, wire = rl.LeasedRing(buffer, 5, **shape), abi.Ring(plain, **shape)
        self.assertEqual((0, 1), (ring.put(b"one"), ring.put_staged([b"t", bytearray(b"w"), memoryview(b"o")])))
        self.assertEqual((0, 1), (wire.put(b"one"), wire.put(b"two")))
        self.assertEqual((bytes(plain), b"\xa5" * 5, b"\xa5" * 4), (buffer[5:109], buffer[:5], buffer[384:]))

    def test_a_slot_is_free_only_when_every_earlier_lease_is_released(self):
        buffer, ring = self.ring()
        _, peer = self.ring(buffer=buffer, create=False)
        self.assertEqual((0, 1), (ring.put(b"one"), ring.put(b"two")))
        first, second = peer.lease(), peer.lease()
        self.refused("empty", peer.lease)
        buffer[64:67] = b"ONE"  # held in place: no copy
        self.assertEqual((b"ONE", b"two", True, 3), (first.data, second.data, first.data.readonly, len(first)))
        self.refused("bad_lease", ring.release, first)
        self.ok(None, peer.release, second)
        self.assertEqual([(1, 0), (0, 0), 2], [peer.sidecar()[key] for key in ("pins", "generations", "attached")])
        self.refused("full", ring.put, b"three")
        self.refused("leased", peer.close)
        self.ok(None, peer.release, first)
        self.refused("released", peer.release, first)
        self.assertEqual((False, 0, ("error", "ValueError")), (first.live, len(first), outcome(bytes, first.data)))
        self.assertEqual([(0, 0), (1, 1), (1, 2)], [peer.sidecar()[key] for key in ("pins", "generations", "commits")])
        self.assertEqual((2, True, False), (ring.put(b"three"), peer.sealed(2), peer.sealed(0)))
        self.assertEqual([("ok", None)] * 2, [outcome(peer.close) for _ in range(2)])
        self.refused("closed", peer.lease)
        self.refused("busy", self.ring, buffer=buffer, epoch=4)
        ring.close()
        self.refused("retired", self.ring, buffer=buffer, create=False)
        self.ok(0, lambda: self.ring(buffer=buffer, epoch=4)[1].put(b"next"))

    def test_a_stopped_epoch_never_comes_back(self):
        buffer, ring = self.ring(epoch=5)
        _, peer = self.ring(epoch=5, buffer=buffer, create=False)
        self.assertEqual((0, 1), (ring.put(b"held"), ring.put(b"left")))
        held = peer.lease()
        ring.stop()
        for work, *args in ((peer.lease,), (peer.put, b"x"), (ring.put, b"x"), (self.ring, 5, 2, buffer, False)):
            self.refused("stopped", work, *args)
        self.assertEqual([("ok", None)] * 3, [outcome(peer.release, held), outcome(peer.close), outcome(ring.close)])
        for epoch, want in ((4, ("refused", "stopped")), (5, ("refused", "stopped")), (6, ("ok", 0))):
            self.assertEqual(want, outcome(lambda: self.ring(epoch, buffer=buffer)[1].put(b"x")))

    def test_a_wait_ends_with_its_credit_its_deadline_or_the_stop(self):
        clock = [100.0]
        self.enterContext(mock.patch.object(rl, "time", SimpleNamespace(monotonic=lambda: clock[0])))
        _, ring = self.ring(slots=1)
        ring.put(b"a")
        lease = ring.lease()
        ring._space = Turns(clock, (0.5, int), (1.5, int))  # two wakeups that bring nothing
        self.refused("full", ring.put, b"b", wait=2)
        self.assertEqual([2.0, 1.5], ring._space.asked)
        ring._space = Turns(clock, (0.5, int), (0.25, lambda: ring.release(lease)))
        self.ok(1, ring.put, b"b", wait=2)
        self.assertEqual(b"b", ring.lease().data)
        ring._ready = Turns(clock, (1.0, int))
        self.refused("empty", ring.lease, wait=1)
        self.assertEqual({("refused", "bad_value")}, {outcome(ring.put, b"c", wait=wait) for wait in (-1, True, 1e999)})
        for ending, code in (("stop", "stopped"), ("close", "closed")):
            _, ring = self.ring(slots=1)
            ring.put(b"a")
            ring._space = Turns(clock, (0.5, getattr(ring, ending)))
            self.refused(code, ring.put, b"b", wait=2)

    def test_no_reader_sees_a_torn_or_damaged_frame(self):
        buffer, ring = self.ring()
        before = bytes(buffer)
        self.assertEqual(("error", "ZeroDivisionError"), outcome(ring.put_staged, (bytes(1 // n) for n in (1, 0))))
        for work, payload in ((ring.put_staged, [b"12345", b"6789"]), (ring.put, b"123456789")):
            self.refused("frame_too_large", work, payload)
        self.assertEqual(before, bytes(buffer))
        self.ok(0, ring.put_staged, [b"1234", b"5678"])
        for at, form, value, code in (
                (192, "<Q", 0, "unsealed"), (128, "<B", 0, "bad_header"), (168, "<Q", 2, "bad_cursor"),
                (40, "<Q", 9, "stale_frame"), (56, "<I", 9, "bad_length"), (64, "<B", 0, "bad_crc")):
            with self.subTest(code=code):
                buffer, ring = self.ring()
                ring.put(b"abc")
                struct.pack_into(form, buffer, at, value)
                self.refused(code, ring.lease)
                self.assertEqual((0, bytes(8)), (ring.leases, bytes(buffer[256:264])))  # nothing is pinned
                self.refused("retired", ring.lease)

    def test_many_producers_and_readers_pass_every_frame_once_and_in_order(self):
        taken = []
        _, ring = self.ring(slots=3)

        def work(index):
            if index < 4:
                return [ring.put(bytes((index, number)), wait=20) for number in range(48)]
            for _ in range(96):
                lease = ring.lease(wait=20)
                taken.append((lease.seq, *lease.data))
                ring.release(lease)

        seen = race(6, work)
        self.assertEqual(["ok"] * 6, [kind for kind, _ in seen], seen)
        put = [(seq, index, number) for index in range(4) for number, seq in enumerate(seen[index][1])]
        self.assertEqual(sorted(put), sorted(taken))
        self.assertEqual(list(range(192)), sorted(seq for seq, _, _ in taken))
        self.assertTrue(all(seqs == sorted(seqs) for _, seqs in seen[:4]))
        self.assertEqual([(0, 0, 0), (64, 64, 64)], [ring.sidecar()[key] for key in ("pins", "generations")])

    def test_racing_threads_never_share_a_slab_or_free_it_twice(self):
        pool = rl.SlabPool(3, 1)
        for turn in range(20):
            seen = sorted(race(8, lambda _: pool.alloc()))
            self.assertEqual([("ok", (slot, turn)) for slot in range(3)] + [("refused", "exhausted")] * 5, seen)
            for slot in range(3):
                freed = sorted(race(4, lambda _: pool.free(slot, turn)), key=repr)
                self.assertEqual([("ok", None)] + [("refused", "stale_generation")] * 3, freed)


class SharedRingContracts(Contract):
    def ring(self, **words):
        buffer = bytearray(4096 + RING)
        ring = r.ShmRing.create(buffer, ring_id=7)
        for name, value in words.items():
            struct.pack_into("<Q", buffer, 8 * globals()[name], value)
        return buffer, ring

    def words(self, buffer):
        return tuple(struct.unpack_from("<Q", buffer, 8 * word)[0] for word in (HEAD, PROD_SEQ, TAIL))

    def test_the_control_block_and_its_records_byte_for_byte(self):
        buffer, ring = self.ring()
        control = struct.pack("<8sHHIIIQQQQ", b"CSLRING2", 2, 0, 256, 6, 64, 4096, RING, 7, 1)
        self.assertEqual(control + struct.pack("<II", masked_crc32c(control), 0), bytes(buffer[:64]))
        buffer[4096:4288] = b"\xee" * 192
        self.assertEqual([0, 1], [ring.push(1, b"abc"), ring.push(2, memoryview(bytes(33)))])
        self.assertEqual(record(b"abc") + record(bytes(33), kind=2, seq=1), bytes(buffer[4096:4288]))
        self.assertEqual([(b"abc", 0, 1, 1), (bytes(33), 1, 1, 2)], [tuple(item) for item in ring.pop_many()])
        self.assertEqual((192, 2, 192), self.words(buffer))
        for code, kind, payload in (("E_RING_BAD_KIND", 0xFFFF, b""), ("E_RING_BAD_KIND", True, b""),
                                    ("E_RING_OVERSIZE", 1, bytes(MIB + 1)), ("E_RING_OVERSIZE", 1, bytearray(MIB + 1))):
            self.refused(code, ring.push, kind, payload)

    def test_a_full_ring_takes_nothing_and_a_wrap_is_padded(self):
        buffer, ring = self.ring(HEAD=RING, TAIL=64)  # one 64-byte place is free
        self.ok(None, ring.push, 1, bytes(33))
        self.assertEqual((RING, 0, 64), self.words(buffer))
        self.assertEqual([("ok", 0), ("ok", None)], [outcome(ring.push, 1, bytes(32)), outcome(ring.push, 1, b"")])
        buffer, ring = self.ring(HEAD=RING - 64, TAIL=64)
        self.ok(None, ring.push, 1, bytes(33))  # the pad or the frame would fit, not both
        self.assertEqual((RING - 64, 0, 64), self.words(buffer))
        struct.pack_into("<Q", buffer, 8 * TAIL, RING - 64)
        self.ok(1, ring.push, 1, b"w" * 64)
        self.assertEqual((record(bytes(32), kind=0xFFFF), record(b"w" * 64, seq=1)), (buffer[-64:], buffer[4096:4224]))
        self.ok((b"w" * 64, 1, 1, 1), ring.pop)
        self.assertEqual((RING + 128, 2, RING + 128), self.words(buffer))

    def test_cursors_stop_at_their_end_and_a_bad_one_is_refused(self):
        end, spent, corrupt = 1 << 63, ("refused", "E_RING_EXHAUSTED"), ("refused", "E_RING_FRAME_CORRUPT")
        for words, size, want in (
                (dict(HEAD=end, TAIL=end - RING), 0, spent), (dict(HEAD=end - 64, TAIL=end - 64), 33, spent),
                (dict(HEAD=end - 64, TAIL=end - 64), 32, ("ok", 0)), (dict(PROD_SEQ=TOP - 1), 0, spent),
                (dict(PROD_SEQ=TOP - 2), 0, ("ok", TOP - 2)), (dict(HEAD=32), 0, corrupt), (dict(TAIL=64), 0, corrupt),
                (dict(HEAD=RING + 64), 0, corrupt)):
            self.assertEqual(want, outcome(self.ring(**words)[1].push, 1, bytes(size)), words)

    def test_a_bad_record_is_never_delivered_and_damage_kills_the_ring(self):
        corrupt = "E_RING_FRAME_CORRUPT"
        for raw, code, dead in (
                (record(b"abc").replace(b"abc", b"abd"), "E_RING_CRC", True), (record(b"abc", size=33), corrupt, True),
                (record(b"abc", size=MIB + 1), "E_RING_OVERSIZE", True), (record(b"abc", reserved=1), corrupt, True),
                (record(b"abc", seq=1), corrupt, True), (record(b"abc", kind=0xFFFF), corrupt, True),
                (record(b"abc", kind=3), "E_RING_BAD_KIND", 0), (record(b"abc", flags=2), "E_RING_BAD_FLAGS", 0),
                (record(b"abc", epoch=0), "E_RING_STALE_EPOCH", 0), (record(b"abc", epoch=2), "E_RING_STALE_EPOCH", 0)):
            with self.subTest(code=code):
                buffer, ring = self.ring(HEAD=64, PROD_SEQ=1)
                buffer[4096:4160] = raw
                self.refused(code, ring.pop)
                self.assertEqual((64, 1, 0), self.words(buffer))
                self.refused("E_RING_DEAD" if dead else code, ring.pop)

    def test_leases_publish_in_order_and_old_epochs_retire_only_unpinned(self):
        buffer, ring = self.ring()
        self.assertEqual([0, 1, 2], ring.push_many([(1, b"a"), (1, b"b"), (1, b"c")]))
        first, second = ring.pop_lease(), ring.pop_lease()
        self.assertEqual((None, 0, 1), (second.release(), self.words(buffer)[2], ring.pins_live))
        self.refused("E_RING_PIN_LEAK", ring.close)
        self.assertEqual([("ok", None)] * 2, [outcome(first.release), outcome(first.release)])
        self.assertEqual((128, 0, 2, 2), (self.words(buffer)[2], ring.pins_live, ring.pins_issued, ring.pins_released))
        third, stale = ring.pop_lease(), "E_RING_STALE_EPOCH"
        self.assertEqual((2, 0, 1), (ring.advance_cons_epoch(), ring.pins_live, ring.pins_prev))
        self.refused(stale, ring.advance_cons_epoch)
        self.refused(stale, ring.retire, 1)
        self.ok(None, third.release)
        self.assertEqual([stale, 1, stale], [outcome(ring.retire, epoch)[1] for epoch in (2, 1, 0)])
        self.refused(stale, ring.push, 1, b"late")
        self.assertEqual((2, 3, (b"d", 3, 2, 1)), (ring.advance_prod_epoch(), ring.push(1, b"d"), tuple(ring.pop())))
        self.ok(None, ring.close)

    def test_racing_releases_keep_the_pin_count_and_free_the_whole_ring(self):
        buffer, ring = self.ring()
        for turn in range(1, 11):
            ring.push_many([(1, b"x")] * 8)
            leases = [ring.pop_lease() for _ in range(8)]
            self.assertEqual([("ok", None)] * 16, race(16, lambda index: leases[index // 2].release()))
            self.assertEqual((turn * 512, turn * 8, 0), (self.words(buffer)[2], ring.pins_released, ring.pins_live))


class BridgeContracts(Contract):
    def link(self, **options):
        lease, owner = SimpleNamespace(revoke=mock.Mock(), release=mock.Mock()), SimpleNamespace(plugin_id="demo")
        return owner, lease, bridge.attach(owner, lease_provider=lambda *_, **__: lease, **options)

    def test_a_lease_that_lapses_fences_the_ring_and_is_revoked_once(self):
        for field, value in (("live", False), ("valid", False), ("expired", True), ("revoked", True), ("granted", 1),
                             ("epoch", 2), ("plugin_id", "other"), ("expires_at", 0.0), ("live", lambda: False)):
            with self.subTest(field=field):
                owner, lease, link = self.link()
                self.assertEqual((0, b"a"), (link.push(1, b"a"), link.pop_lease().data))
                setattr(lease, field, value)
                self.refused("E_RING_LEASE_REFUSED", link.push, 1, b"b")
                self.assertEqual(("FENCED", True, None, 1, True),
                                 (link.state, link.revoked, link.lease, link.ring.pins_released, link.ring._closed))
                self.refused("E_RING_LEASE_REFUSED", link.pop)
                bridge.detach(owner)
                self.assertEqual(("DETACHED", None, 1), (link.state, owner._ring_bridge, lease.revoke.call_count))

    def test_ring_faults_fence_by_name_and_a_callers_mistake_does_not(self):
        buffer = bytearray(4096 + RING)
        _, _, link = self.link(buf=buffer)
        self.refused("E_RING_BAD_KIND", link.push, 9, b"a")
        self.assertEqual([("ok", None), ("ok", 0)], [outcome(link.pop), outcome(link.push, 1, b"abc")])
        buffer[4096 + 32] ^= 1
        self.refused("E_RING_FRAME_CRC", link.pop)
        _, lease, other = self.link()
        self.refused("E_RING_FRAME_OVERSIZE", other.push, 1, bytes(MIB + 1))
        self.assertEqual(("FENCED", "crc_tamper", "FENCED", "oversize", 1),
                         (link.state, link.reason, other.state, other.reason, lease.revoke.call_count))

    def test_a_forked_copy_touches_nothing_and_a_detach_gives_the_lease_back(self):
        owner, lease, link = self.link(epoch=5)
        self.ok(0, link.push, 1, b"a")
        with mock.patch.object(bridge.os, "getpid", return_value=os.getpid() + 1):
            for work, *args in ((link.push, 1, b"b"), (link.pop,), (link.fence,), (link.detach,)):
                self.refused("E_NATIVE_FORK_POISONED", work, *args)
        self.assertEqual(("ATTACHED", (b"a", 0, 5, 1)), (link.state, tuple(link.pop())))
        bridge.detach(owner)
        self.assertEqual((None, 1, 0), (owner._ring_bridge, lease.release.call_count, lease.revoke.call_count))

    def test_only_a_refused_lease_falls_back_to_the_pipe(self):
        for refusal in (dict(granted=False), dict(epoch=2), dict(plugin_id="other")):
            owner, lease = SimpleNamespace(plugin_id="demo"), SimpleNamespace(release=mock.Mock(), **refusal)
            options = dict(lease_provider=lambda *_, **__: lease)
            self.refused("E_RING_LEASE_REFUSED", bridge.attach, owner, **options)
            link = bridge.attach(owner, fallback_to_pipe=True, **options)
            self.assertEqual(("DETACHED", "CSLIPC01", None, 2),
                             (link.state, link.fallback_transport, link.ring, lease.release.call_count))
        lease = SimpleNamespace(release=mock.Mock(), token="t")
        for code, options in (("E_RING_DESCRIPTOR", dict(data_len=5, fallback_to_pipe=True)),
                              ("E_RING_LEASE_REFUSED", dict(seam_binder=lambda **_: False, ring_fd=4)),
                              ("E_RING_LEASE_REFUSED", dict(seam_binder=lambda **_: None, ring_fd=-1))):
            self.refused(code, bridge.attach, None, lease_provider=lambda *_, **__: lease, **options)
        self.assertEqual(3, lease.release.call_count)

    def test_one_of_many_racing_attaches_wins_even_while_its_lease_is_pending(self):
        owner, inner = SimpleNamespace(plugin_id="demo"), []

        def slow(_plugin, epoch):
            inner.extend(race(3, lambda _: bridge.attach(owner)))
            return SimpleNamespace(epoch=epoch)
        first = outcome(bridge.attach, owner, lease_provider=slow)
        self.assertEqual(([("refused", "E_RING_LEASE_REFUSED")] * 3, first), (inner, ("ok", owner._ring_bridge)))
        for _ in range(5):
            bridge.detach(owner)
            seen = race(6, lambda _: bridge.attach(owner))
            self.assertEqual((1, 5), (seen.count(("ok", owner._ring_bridge)), seen.count(inner[0])), seen)


PROVEN = {**dict.fromkeys(wall_linux.RECORD_CHECKS, True), "proven": True, "landlock_abi": 6,
          "landlock_scopes": ["abstract_unix_socket", "signal"],
          "writes": dict.fromkeys(wall_linux.WRITE_KINDS, "refused_by_landlock")}
HELLO, BYE = {"type": "hello", "channel": "csl-plugin-host/1"}, {"type": "bye", "reason": "done"}
SOURCE = """
def bind_core(ask): globals()["ask"] = ask
def registry(): return {"n": 1}
def operator(command): return ask(command.encode()).decode()
"""


def b64(text):
    return base64.b64encode(text.encode()).decode("ascii")


def load(id_):
    return {"type": "load", "id": id_, "plugin_id": "demo", "manifest_b64": b64("{}"), "files": {ARTIFACT: b64(SOURCE)}}


def call(id_, name="registry", **args):
    return {"type": "call", "id": id_, "name": name, "args": args}


class ProgramContracts(Contract):
    def program(self, *inbound, gil=(False,) * 20, wall=(PROVEN, "")):
        script, sent = deque(inbound), []
        wire = SimpleNamespace(script=script, sent=sent, send=sent.append, receive=script.popleft)
        return wire, host._Program(wire, SimpleNamespace(gil_enabled=mock.Mock(side_effect=gil)), wall)

    def answers(self, wire, field="code"):
        return [(m["id"], m.get("value", m.get(field))) for m in wire.sent if m["type"] in ("result", "refusal")]

    def test_the_conversation_from_hello_to_bye(self):
        asked, told = ({"type": "core", "id": 0, "bytes_b64": b64(text)} for text in ("ask", "told"))
        wire, program = self.program(call(0), HELLO, HELLO, load(1), load(2), call(3), call(4, "surfaces"),
                                     call(5, "run.request"), call(6, "other"), told, call(7, "operator", command="ask"),
                                     call(8), told, BYE, call(9))
        self.ok(None, program.serve)
        self.assertEqual({**HELLO, "wall": PROVEN}, wire.sent[0])
        self.assertEqual([
            (0, "message_invalid"), (None, "message_invalid"),
            (1, {"offers": ["operator", "registry"], "bind_core": "bound"}), (2, "message_invalid"), (3, {"n": 1}),
            (4, "call_not_offered"), (5, "call_reserved"), (6, "call_unknown"), (0, "message_invalid"),
            (7, "told"), (8, {"n": 1})], self.answers(wire))
        self.assertEqual(([asked], [call(9)]), ([m for m in wire.sent if m["type"] == "core"], list(wire.script)))
        self.assertEqual([("error", "RuntimeError"), ("error", "EOFError")],
                         [*race(1, lambda _: program._relay_core(b"x")), outcome(program._relay_core, b"x")])

    def test_no_wall_no_load_and_every_missing_proof_is_named(self):
        self.assertEqual([], host._wall_missing(PROVEN, ""))
        writes = {"writes." + kind: {"writes": {**PROVEN["writes"], kind: "error"}} for kind in PROVEN["writes"]}
        checks = {name: {name: 1} for name in (*wall_linux.RECORD_CHECKS, "proven")}
        for name, change in {**writes, **checks, "landlock_scopes": {"landlock_scopes": []}}.items():
            self.assertEqual([name], host._wall_missing({**PROVEN, **change}, ""))
        wire, program = self.program(wall=(None, "no"))
        program._dispatch(load(1))
        self.assertEqual(([(1, "plugin_wall_unproven")], False), (self.answers(wire), program._plugin_code_ran))

    def test_a_gil_that_comes_on_ends_the_work_and_says_what_ran(self):
        for check, gil, want, runs, state in (
                ("on", (False, False, True), [(2, "ran"), (3, "not_run")], 1, "enabled"),
                ("on", (False, True), [(2, "not_run"), (3, "not_run")], 0, "enabled_between_calls"),
                ("off", (False, True, True), [(2, 5), (3, 5)], 2, "enabled")):
            wire, program = self.program(gil=gil)
            program._gil_check = check
            program._dispatch(load(1))
            ran = program._handlers["registry"] = mock.Mock(return_value=5)
            seen = [outcome(program._dispatch, call(id_)) for id_ in (2, 3)]
            self.assertEqual(([("ok", None)] * 2, want, runs), (seen, self.answers(wire, "detail")[1:], ran.call_count))
            self.assertEqual((state, check == "off"), (program.status()["gil"], program.status()["accepting_work"]))
