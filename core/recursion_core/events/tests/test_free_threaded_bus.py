"""The free-threaded event bus (events/free_threaded_bus.py): leases, revocation at call exit, order and stress.

The stress cases run sixteen threads at once. On a free-threaded build with ``-X gil=0`` they really run in
parallel; under the GIL they interleave. Both must end with no released-view error, no wrong byte, no pin left
and the same fan-out digest as the model of what was published.
"""

from __future__ import annotations

import hashlib
import os
import struct
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.events import free_threaded_bus as B

CORE = Path(B.__file__).absolute().parents[2]
JOIN_S = 120.0  # only ends a wait that would otherwise never end; it never decides a pass
# A child interpreter that keeps a lease and its root view in module globals and exits without shutdown.
LEAK_AT_EXIT = (
    "import sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "from recursion_core.events import free_threaded_bus as B\n"
    "bus = B.FreeThreadedBus(slots=4, slot_bytes=64)\n"
    "sub = bus.subscribe('leak')\n"
    "bus.publish('leak', b'kept past exit')\n"
    "lease = sub.poll()\n"
    "kept = lease.view\n"
    "print('LEAKED', bytes(kept[2:6]).decode(), bus.stats().pinned)\n"
)


class LeaseLifecycleTests(unittest.TestCase):
    def test_a_lease_reads_the_published_bytes_read_only(self):
        with B.FreeThreadedBus(slots=4, slot_bytes=32) as bus:
            sub = bus.subscribe("t")
            seq = bus.publish("t", b"hello, slab")
            lease = sub.poll()
            self.assertEqual((seq, "t", 11), (lease.sequence, lease.topic, lease.nbytes))
            self.assertEqual(b"hello, slab", bytes(lease.view))
            self.assertTrue(lease.view.readonly)
            with self.assertRaises(TypeError):
                lease.view[0] = 0
            with self.assertRaises(BufferError):
                lease.__buffer__(1)
            with self.assertRaises(BufferError):
                memoryview(lease)
            lease.revoke()
            self.assertEqual(B.BusStats(1, 1, 1, 0, 0, 0, 0, 0, 0), bus.stats())

    def test_a_revoked_lease_and_its_kept_root_view_refuse_to_read(self):
        with B.FreeThreadedBus(slots=4, slot_bytes=32) as bus:
            sub = bus.subscribe("t")
            bus.publish("t", b"secret")
            lease = sub.poll()
            root = lease.view
            self.assertTrue(lease.revoke())
            self.assertFalse(lease.revoke())
            self.assertTrue(lease.revoked)
            with self.assertRaises(B.LeaseRevoked):
                lease.view
            with self.assertRaises(B.LeaseRevoked):
                lease.tobytes()
            with self.assertRaises(ValueError):
                bytes(root)
            self.assertEqual(0, bus.stats().pinned)

    def test_a_kept_slice_pins_its_slot_until_released_and_the_slot_is_never_rewritten(self):
        with B.FreeThreadedBus(slots=2, slot_bytes=16) as bus:
            sub = bus.subscribe("t")
            bus.publish("t", b"AAAAAAAA")
            lease = sub.poll()
            kept = lease.view[1:4]
            lease.revoke()
            self.assertEqual(1, bus.stats().pinned)
            for _ in range(6):  # every publish must take the other slot
                bus.publish("t", b"BBBBBBBB")
                with sub.poll() as other:
                    self.assertEqual(b"BBBBBBBB", bytes(other.view))
            self.assertEqual(b"AAA", bytes(kept))
            kept.release()
            self.assertEqual(0, bus.stats().pinned)

    def test_each_poll_makes_its_own_root_view(self):
        with B.FreeThreadedBus(slots=4, slot_bytes=16) as bus:
            first, second = bus.subscribe("t"), bus.subscribe("t")
            bus.publish("t", b"shared")
            one, two = first.poll(), second.poll()
            self.assertIsNot(one.view, two.view)
            one.revoke()
            self.assertEqual(b"shared", bytes(two.view))
            self.assertEqual(1, bus.stats().pinned)
            two.revoke()
            self.assertEqual(0, bus.stats().pinned)

    def test_payload_checks(self):
        with B.FreeThreadedBus(slots=2, slot_bytes=8) as bus:
            with self.assertRaises(ValueError):
                bus.publish("t", b"123456789")
            with self.assertRaises(ValueError):
                bus.publish("", b"x")
            with self.assertRaises(TypeError):
                bus.publish("t", "text")
            with self.assertRaises(ValueError):
                bus.subscribe("t", capacity=0)
            with self.assertRaises(ValueError):
                bus.subscribe("t", policy="block")
            self.assertEqual(1, bus.publish("t", memoryview(b"12345678")[::1]))
            with self.assertRaises(ValueError):
                B.FreeThreadedBus(slots=0)


class CallExitRevocationTests(unittest.TestCase):
    def test_dispatch_revokes_each_lease_as_its_call_returns(self):
        kept = []
        with B.FreeThreadedBus(slots=4, slot_bytes=16) as bus:
            sub = bus.subscribe("t")
            for text in (b"one", b"two", b"three"):
                bus.publish("t", text)

            def handler(lease):
                self.assertFalse(lease.revoked)
                kept.append((lease, lease.view, lease.tobytes()))

            self.assertEqual(3, sub.dispatch(handler))
            self.assertEqual([b"one", b"two", b"three"], [copy for _, _, copy in kept])
            for lease, root, _ in kept:
                self.assertTrue(lease.revoked)
                with self.assertRaises(B.LeaseRevoked):
                    lease.view
                with self.assertRaises(ValueError):
                    root.tobytes()
            stats = bus.stats()
            self.assertEqual((3, 3, 0, 0), (stats.delivered, stats.revoked, stats.pinned, stats.live_leases))

    def test_a_handler_that_raises_still_has_its_lease_revoked(self):
        seen = []
        with B.FreeThreadedBus(slots=4, slot_bytes=16) as bus:
            sub = bus.subscribe("t")
            bus.publish("t", b"boom")

            def handler(lease):
                seen.append(lease)
                raise KeyError("handler failed")

            with self.assertRaises(KeyError):
                sub.dispatch(handler)
            self.assertTrue(seen[0].revoked)
            self.assertEqual(0, bus.stats().pinned)

    def test_dispatch_honours_its_limit(self):
        with B.FreeThreadedBus(slots=8, slot_bytes=8) as bus:
            sub = bus.subscribe("t")
            for n in range(5):
                bus.publish("t", bytes([n]))
            self.assertEqual(2, sub.dispatch(lambda lease: None, limit=2))
            self.assertEqual(3, sub.pending)


class OverflowAndBackpressureTests(unittest.TestCase):
    def test_a_full_slab_refuses_at_once_and_counts_it(self):
        with B.FreeThreadedBus(slots=2, slot_bytes=8) as bus:
            sub = bus.subscribe("t", capacity=10)
            bus.publish("t", b"a")
            bus.publish("t", b"b")
            with self.assertRaises(B.BusBackpressure):
                bus.publish("t", b"c")
            self.assertEqual((1, 2, 2), (bus.stats().backpressure, bus.stats().pending, sub.pending))

    def test_a_waiting_publisher_goes_on_when_a_consumer_lets_a_slot_go(self):
        with B.FreeThreadedBus(slots=1, slot_bytes=8) as bus:
            sub = bus.subscribe("t", capacity=4)
            bus.publish("t", b"first")
            out = []
            publisher = threading.Thread(target=lambda: out.append(bus.publish("t", b"second", timeout=JOIN_S)))
            publisher.start()
            time.sleep(0.05)
            self.assertEqual([], out)
            with sub.poll() as lease:
                self.assertEqual(b"first", bytes(lease.view))
            publisher.join(JOIN_S)
            self.assertFalse(publisher.is_alive())
            self.assertEqual([2], out)
            with sub.poll() as lease:
                self.assertEqual(b"second", bytes(lease.view))

    def test_drop_oldest_keeps_the_newest_and_counts_the_rest(self):
        with B.FreeThreadedBus(slots=8, slot_bytes=8) as bus:
            sub = bus.subscribe("t", capacity=2, policy=B.DROP_OLDEST)
            for n in range(5):
                bus.publish("t", bytes([n]))
            got = []
            sub.dispatch(lambda lease: got.append(lease.tobytes()))
            self.assertEqual([b"\x03", b"\x04"], got)
            self.assertEqual((3, 3, 0), (sub.dropped, bus.stats().dropped, bus.stats().pending))

    def test_disconnect_detaches_a_slow_subscriber_and_spares_the_others(self):
        with B.FreeThreadedBus(slots=8, slot_bytes=8) as bus:
            slow = bus.subscribe("t", capacity=2, policy=B.DISCONNECT)
            other = bus.subscribe("t", capacity=8)
            for n in range(4):
                bus.publish("t", bytes([n]))
            self.assertFalse(slow.active)
            self.assertEqual((0, 3), (slow.pending, slow.dropped))
            self.assertEqual(4, other.pending)
            stats = bus.stats()
            self.assertEqual((1, 3, 4), (stats.disconnected, stats.dropped, stats.pending))
            self.assertEqual(0, slow.cancel())
            self.assertEqual(4, other.cancel())
            self.assertEqual(0, bus.stats().pending)


class FanoutOrderTests(unittest.TestCase):
    def test_fanout_order_and_digest_match_the_model_on_every_run(self):
        digests = []
        for _ in range(2):
            with B.FreeThreadedBus(slots=64, slot_bytes=64) as bus:
                topics = ("alpha", "beta", "gamma")
                subs = [bus.subscribe(topics[i % 3], capacity=256) for i in range(5)]
                model = []
                for n in range(60):
                    topic = topics[(n * 7) % 3]
                    payload = hashlib.sha256(b"%d" % n).digest()[: 8 + n % 24]
                    seq = bus.publish(topic, payload)
                    model.extend((sub.ident, seq, topic, hashlib.sha256(payload).hexdigest())
                                 for sub in subs if sub.topic == topic)
                seen = []
                for sub in subs:
                    sub.dispatch(lambda lease, sub=sub: seen.append(
                        (sub.ident, lease.sequence, lease.topic, hashlib.sha256(lease.view).hexdigest())))
                model.sort(key=lambda row: (row[0], row[1]))
                self.assertEqual(model, seen)
                digests.append(hashlib.sha256(repr(seen).encode()).hexdigest())
                self.assertEqual(hashlib.sha256(repr(model).encode()).hexdigest(), digests[-1])
        self.assertEqual(digests[0], digests[1])


class ShutdownTests(unittest.TestCase):
    def test_shutdown_revokes_live_leases_and_reports_what_is_left(self):
        bus = B.FreeThreadedBus(slots=4, slot_bytes=16)
        sub = bus.subscribe("t")
        for text in (b"a", b"b", b"c"):
            bus.publish("t", text)
        leaked = sub.poll()
        sliced = sub.poll()
        kept = sliced.view[0:1]
        report = bus.shutdown()
        self.assertEqual(B.ShutdownReport(revoked_leases=2, discarded_pending=1, residual_pins=1), report)
        self.assertIs(report, bus.shutdown())
        self.assertTrue(leaked.revoked and sliced.revoked)
        self.assertEqual(b"b", bytes(kept))
        kept.release()
        self.assertEqual(0, bus.stats().pinned)
        with self.assertRaises(B.BusStopped):
            bus.publish("t", b"late")
        with self.assertRaises(B.BusStopped):
            bus.subscribe("t")
        self.assertIsNone(sub.poll())

    def test_shutdown_wakes_a_waiting_publisher(self):
        bus = B.FreeThreadedBus(slots=1, slot_bytes=8)
        bus.subscribe("t")
        bus.publish("t", b"x")
        errors = []

        def wait():
            try:
                bus.publish("t", b"y", timeout=JOIN_S)
            except B.BusStopped as exc:
                errors.append(exc)

        publisher = threading.Thread(target=wait)
        publisher.start()
        time.sleep(0.05)
        bus.shutdown()
        publisher.join(JOIN_S)
        self.assertFalse(publisher.is_alive())
        self.assertEqual(1, len(errors))

    def test_a_lease_kept_until_interpreter_exit_is_revoked_before_teardown(self):
        flags = ["-X", "gil=0"] if getattr(sys, "_is_gil_enabled", lambda: True)() is False else []
        proc = subprocess.run([sys.executable, "-I", "-B", *flags, "-c", LEAK_AT_EXIT, str(CORE)],
                              capture_output=True, text=True, timeout=JOIN_S, check=False)
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertEqual("LEAKED pt p 1", proc.stdout.strip())
        self.assertNotIn("Exception ignored", proc.stderr)
        self.assertEqual("", proc.stderr.strip())

    def test_racing_shutdowns_all_wait_for_revocation_and_get_the_one_report(self):
        threads, trials = 8, 100
        revoke = B.SlabLease.revoke

        def slow_revoke(lease):
            time.sleep(0.001)  # widens the window a racing caller needs, so the GIL build sees the race too
            return revoke(lease)

        with mock.patch.object(B.SlabLease, "revoke", slow_revoke):
            for trial in range(trials):
                bus = B.FreeThreadedBus(slots=16, slot_bytes=8)
                sub = bus.subscribe("t", capacity=16)
                for n in range(10):
                    bus.publish("t", bytes([n]))
                leases = [sub.poll() for _ in range(6)]
                gate = threading.Barrier(threads)
                reports: list = [None] * threads

                def stop(k):
                    gate.wait(JOIN_S)
                    reports[k] = bus.shutdown()

                pool = [threading.Thread(target=stop, args=(k,)) for k in range(threads)]
                for worker in pool:
                    worker.start()
                for worker in pool:
                    worker.join(JOIN_S)
                self.assertFalse(any(worker.is_alive() for worker in pool), trial)
                again = bus.shutdown()
                self.assertEqual(B.ShutdownReport(revoked_leases=6, discarded_pending=4, residual_pins=0), again)
                self.assertTrue(all(report is again for report in reports), (trial, reports))
                self.assertTrue(all(lease.revoked for lease in leases), trial)
                self.assertEqual((0, 0, 0), (bus.stats().live_leases, bus.stats().pending, bus.stats().pinned))


class SixteenThreadStressTests(unittest.TestCase):
    PUBLISHERS = 8
    PER_PUBLISHER = 300
    TOPICS = 4

    @staticmethod
    def payload(pub: int, n: int) -> bytes:
        body = hashlib.sha256(b"%d/%d" % (pub, n)).digest() * 6
        return struct.pack(">II", pub, n) + body[: 24 + (pub * 31 + n) % 160]

    def test_eight_publishers_and_eight_subscribers_keep_every_byte_and_order(self):
        topics = [f"topic{t}" for t in range(self.TOPICS)]
        per_topic = self.PUBLISHERS // self.TOPICS * self.PER_PUBLISHER
        errors, released_errors = [], []
        with B.FreeThreadedBus(slots=32, slot_bytes=256) as bus:
            subs = [bus.subscribe(topics[i % self.TOPICS], capacity=per_topic) for i in range(8)]
            received = {sub.ident: [] for sub in subs}
            barrier = threading.Barrier(16)

            def publish(pub):
                try:
                    barrier.wait()
                    for n in range(self.PER_PUBLISHER):
                        bus.publish(topics[pub % self.TOPICS], self.payload(pub, n), timeout=JOIN_S)
                except BaseException as exc:  # noqa: BLE001  any failure is the finding
                    errors.append(repr(exc))

            def consume(sub):
                rows = received[sub.ident]
                flip = [False]

                def handler(lease):
                    flip[0] = not flip[0]
                    root = lease.view
                    head = root[:8]
                    pub, n = struct.unpack(">II", head)
                    tail = root[8:]
                    leaf = tail[4:12]
                    if flip[0]:
                        head.release()
                        tail.release()
                    expected = self.payload(pub, n)
                    if bytes(leaf) != expected[12:20] or bytes(root) != expected:
                        errors.append(f"wrong bytes pub={pub} n={n}")
                    leaf.release()
                    rows.append((lease.sequence, pub, n))

                try:
                    barrier.wait()
                    deadline = time.monotonic() + JOIN_S
                    while len(rows) < per_topic and time.monotonic() < deadline:
                        if not sub.dispatch(handler, limit=64):
                            time.sleep(0.0005)
                except ValueError as exc:
                    released_errors.append(repr(exc))
                except BaseException as exc:  # noqa: BLE001
                    errors.append(repr(exc))

            threads = [threading.Thread(target=publish, args=(p,)) for p in range(self.PUBLISHERS)]
            threads += [threading.Thread(target=consume, args=(sub,)) for sub in subs]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(JOIN_S)
            self.assertEqual([], [thread.name for thread in threads if thread.is_alive()])
            self.assertEqual([], released_errors)
            self.assertEqual([], errors)
            stats = bus.stats()
            total = len(subs) * per_topic
            self.assertEqual((self.PUBLISHERS * self.PER_PUBLISHER, total, total), (
                stats.published, stats.delivered, stats.revoked))
            self.assertEqual((0, 0, 0, 0), (stats.pinned, stats.pending, stats.live_leases, stats.dropped))
            by_topic = {}
            for sub in subs:
                rows = received[sub.ident]
                for pub in range(self.PUBLISHERS):
                    if pub % self.TOPICS == int(sub.topic[5:]):
                        self.assertEqual(list(range(self.PER_PUBLISHER)), [n for _, p, n in rows if p == pub])
                self.assertEqual(sorted(rows), rows)
                by_topic.setdefault(sub.topic, []).append(rows)
            for rows in by_topic.values():
                self.assertEqual(rows[0], rows[1])  # every subscriber of a topic saw one order
            model = sorted((t, p, n) for p in range(self.PUBLISHERS) for n in range(self.PER_PUBLISHER)
                           for t in range(8) if p % self.TOPICS == t % self.TOPICS)
            seen = sorted((int(sub.topic[5:]) + 4 * (i // 4), p, n) for i, sub in enumerate(subs)
                          for _, p, n in received[sub.ident])
            self.assertEqual(hashlib.sha256(repr(model).encode()).hexdigest(),
                             hashlib.sha256(repr(seen).encode()).hexdigest())
            self.assertEqual(B.ShutdownReport(0, 0, 0), bus.shutdown())

    def test_sixteen_readers_borrow_one_hot_slot_at_once(self):
        rounds = 150
        errors, released_errors = [], []
        with B.FreeThreadedBus(slots=4, slot_bytes=256) as bus:
            subs = [bus.subscribe("hot", capacity=rounds) for _ in range(16)]
            counts = [0] * 16
            barrier = threading.Barrier(17)

            def read(index):
                sub = subs[index]

                def handler(lease):
                    root = lease.view
                    middle = root[16:200]
                    leaf = middle[8:40]
                    if index % 2:
                        root_bytes = bytes(root)
                        middle.release()
                    else:
                        leaf_bytes = bytes(leaf)
                        leaf.release()
                        root_bytes = bytes(root)
                        if leaf_bytes != root_bytes[24:56]:
                            errors.append("leaf differs from its root")
                    if hashlib.sha256(root_bytes[8:]).digest()[:8] != root_bytes[:8]:
                        errors.append(f"torn payload at sequence {lease.sequence}")
                    counts[index] += 1

                try:
                    barrier.wait()
                    deadline = time.monotonic() + JOIN_S
                    while counts[index] < rounds and time.monotonic() < deadline:
                        if not sub.dispatch(handler):
                            time.sleep(0.0002)
                except ValueError as exc:
                    released_errors.append(repr(exc))
                except BaseException as exc:  # noqa: BLE001
                    errors.append(repr(exc))

            threads = [threading.Thread(target=read, args=(i,)) for i in range(16)]
            for thread in threads:
                thread.start()
            barrier.wait()
            for n in range(rounds):
                body = os.urandom(248)
                bus.publish("hot", hashlib.sha256(body).digest()[:8] + body, timeout=JOIN_S)
            for thread in threads:
                thread.join(JOIN_S)
            self.assertEqual([], [thread.name for thread in threads if thread.is_alive()])
            self.assertEqual(([], []), (released_errors, errors))
            self.assertEqual([rounds] * 16, counts)
            stats = bus.stats()
            self.assertEqual((0, 0, 0, 16 * rounds), (stats.pinned, stats.pending, stats.live_leases,
                                                      stats.revoked))


if __name__ == "__main__":
    unittest.main(verbosity=2)
