"""Regression tests for cross-broker callbacks and expired prefix leaders."""

import threading
import unittest
from concurrent.futures import Future

from recursion_core.fleet import quota_broker as quota


class SecretBrokerTests(unittest.TestCase):
    def start_worker(self, fn, *args):
        # A lock inversion must fail a bounded wait, not hang executor shutdown.
        result = Future()

        def run():
            try:
                result.set_result(fn(*args))
            except BaseException as exc:
                result.set_exception(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 0.1)
        return result

    def test_opposing_callbacks_can_cross_brokers(self):
        a, b = quota.SecretBroker({}), quota.SecretBroker({})
        a.store_secret("key", b"first")
        b.store_secret("key", b"second")
        entered = threading.Barrier(2, timeout=3.0)

        def cross(peer):
            def callback(snapshot):
                entered.wait()
                return len(snapshot), peer.with_secret("key", len)
            return callback

        ab = self.start_worker(a.with_secret, "key", cross(b))
        ba = self.start_worker(b.with_secret, "key", cross(a))
        self.assertEqual(ab.result(timeout=5), (5, 6))
        self.assertEqual(ba.result(timeout=5), (6, 5))
        self.assertEqual((a.active_calls, b.active_calls), (0, 0))

    def test_rotation_preserves_snapshot_and_rejects_its_return(self):
        original = bytearray(b"original")
        broker = quota.SecretBroker({("agent", "key"): original})

        def nested(current):
            self.assertEqual(broker.active_calls, 2)
            self.assertEqual(current, b"rotated")

        def callback(snapshot):
            self.assertIsInstance(snapshot, bytes)
            self.start_worker(broker.store_secret, "key", b"rotated").result(timeout=3)
            original[:] = b"overwritten"
            broker.with_secret("key", nested)
            self.assertEqual(broker.active_calls, 1)
            self.assertEqual(snapshot, b"original")
            return {"nested": [snapshot]}

        with self.assertRaises(quota.QuotaBrokerError) as caught:
            broker.with_secret("key", callback)
        self.assertEqual(caught.exception.code, quota.E_QUOTA_POLICY_LOCKED)
        self.assertEqual(caught.exception.detail, "secret material returned")
        self.assertEqual(broker.active_calls, 0)
        self.assertTrue(broker.wait_idle(timeout=0))

    def test_result_scan_is_active_but_allows_rotation(self):
        broker = quota.SecretBroker({})
        broker.store_secret("key", b"before")
        scanning = threading.Event()
        resume = threading.Event()

        class Result(list):
            def __iter__(self):
                scanning.set()
                if not resume.wait(5):
                    raise TimeoutError("result scan blocked")
                return super().__iter__()

        result = Result([42])
        call = self.start_worker(broker.with_secret, "key", lambda _: result)
        try:
            self.assertTrue(scanning.wait(3))
            self.start_worker(broker.store_secret, "key", b"after").result(timeout=3)
            self.assertEqual(broker.active_calls, 1)
            self.assertFalse(broker.wait_idle(timeout=0))
        finally:
            resume.set()
        self.assertIs(call.result(timeout=3), result)
        self.assertEqual(broker.active_calls, 0)

    def test_wait_idle_wakes_only_after_last_callback(self):
        broker = quota.SecretBroker({})
        broker.store_secret("key", b"material")
        entered = threading.Barrier(3, timeout=3.0)
        release = [threading.Event(), threading.Event()]
        waiting = threading.Event()

        def hold(index):
            entered.wait()
            self.assertTrue(release[index].wait(10))
            return index

        def wait():
            # The last callback cannot decrement until wait_idle releases the lock.
            with broker._idle:
                waiting.set()
                return broker.wait_idle(timeout=10)

        self.assertTrue(broker.wait_idle())
        calls = [self.start_worker(broker.with_secret, "key", lambda _, i=i: hold(i)) for i in range(2)]
        try:
            entered.wait()
            self.assertEqual(broker.active_calls, 2)
            self.assertFalse(broker.wait_idle(timeout=0))
            waiter = self.start_worker(wait)
            self.assertTrue(waiting.wait(3))
            release[0].set()
            self.assertEqual(calls[0].result(timeout=3), 0)
            self.assertEqual(broker.active_calls, 1)
            self.assertFalse(waiter.done())
        finally:
            for event in release:
                event.set()
        self.assertEqual(calls[1].result(timeout=3), 1)
        self.assertIs(waiter.result(timeout=3), True)
        self.assertEqual(broker.active_calls, 0)

    def test_callback_error_and_missing_key_leave_broker_idle(self):
        broker = quota.SecretBroker({})
        broker.store_secret("key", b"material")

        def fail(_):
            self.assertEqual(broker.active_calls, 1)
            raise ValueError("callback failed")

        with self.assertRaisesRegex(ValueError, "callback failed"):
            broker.with_secret("key", fail)
        self.assertEqual(broker.active_calls, 0)
        self.assertTrue(broker.wait_idle(timeout=0))
        with self.assertRaises(quota.QuotaBrokerError) as caught:
            broker.with_secret("missing", fail)
        self.assertEqual(caught.exception.code, quota.E_QUOTA_NO_CREDENTIAL)
        self.assertEqual(broker.active_calls, 0)

    def test_wait_idle_rejects_self_deadlock_and_invalid_timeouts(self):
        broker = quota.SecretBroker({})
        broker.store_secret("key", b"material")
        self.assertTrue(broker.wait_idle(threading.TIMEOUT_MAX))
        for bad in (float("nan"), float("inf"), float("-inf"), 1e300, -1, -0.01, True, False, "1"):
            with self.subTest(idle_timeout=bad):
                with self.assertRaisesRegex(ValueError, "^invalid timeout$"):
                    broker.wait_idle(timeout=bad)

        def inside(_):
            self.assertIs(broker.wait_idle(timeout=0), False)
            for bad in (float("nan"), float("inf"), -1, True, "1"):
                with self.assertRaises(ValueError):
                    broker.wait_idle(timeout=bad)
            for wait_arg in (None, 0.5):
                with self.assertRaises(quota.QuotaBrokerError) as caught:
                    broker.wait_idle(timeout=wait_arg)
                self.assertEqual(caught.exception.code, quota.E_QUOTA_BACKPRESSURE)
            return "ok"

        self.assertEqual(broker.with_secret("key", inside), "ok")
        self.assertEqual(broker.active_calls, 0)

    def test_invalid_or_empty_secret_material_rejected(self):
        store = {}
        broker = quota.SecretBroker(store)
        released = memoryview(b"secret")
        released.release()
        for bad in (b"", bytearray(), memoryview(b""), released, 4, True, "secret", None, [1, 2]):
            with self.subTest(bad=bad):
                with self.assertRaises(quota.QuotaBrokerError) as caught:
                    broker.store_secret("key", bad)
                self.assertEqual(caught.exception.code, quota.E_QUOTA_NO_CREDENTIAL)
                self.assertEqual(caught.exception.detail, "invalid secret material")
                self.assertNotIn(("agent", "key"), store)
                store[("agent", "raw")] = bad
                with self.assertRaises(quota.QuotaBrokerError) as caught:
                    broker.with_secret("raw", lambda _: self.fail("invalid material reached callback"))
                self.assertEqual(caught.exception.code, quota.E_QUOTA_NO_CREDENTIAL)
                self.assertEqual(caught.exception.detail, "invalid secret material")
        self.assertEqual(broker.active_calls, 0)

    def test_interruption_on_lock_release_cleans_up_call_counts(self):
        broker = quota.SecretBroker({("agent", "key"): b"material"})
        lock = broker._lock

        class InterruptOnce:
            def __enter__(self):
                lock.acquire()

            def __exit__(self, *args):
                lock.release()
                broker._lock = lock
                raise KeyboardInterrupt

        broker._lock = InterruptOnce()
        with self.assertRaises(KeyboardInterrupt):
            broker.with_secret("key", lambda _: self.fail("callback ran after interruption"))
        self.assertEqual(broker.active_calls, 0)
        self.assertEqual(broker._thread_calls, {})
        self.assertTrue(broker.wait_idle(0))

    def test_sixteen_threads_cross_call_and_rotate(self):
        brokers = quota.SecretBroker({}), quota.SecretBroker({})
        versions = ((b"left-0", b"left-1"), (b"right-0", b"right-1"))
        for broker, values in zip(brokers, versions):
            broker.store_secret("key", values[0])
        start = threading.Barrier(16, timeout=5.0)

        def worker(index):
            side = index % 2
            local, peer = brokers[side], brokers[1 - side]

            def cross(snapshot):
                self.assertIn(snapshot, versions[side])
                return peer.with_secret("key", lambda other: other in versions[1 - side])

            start.wait()
            for turn in range(100):
                local.store_secret("key", versions[side][turn % 2])
                self.assertTrue(local.with_secret("key", cross))

        workers = [self.start_worker(worker, i) for i in range(16)]
        for worker_result in workers:
            worker_result.result(timeout=10)
        for broker in brokers:
            self.assertEqual(broker.active_calls, 0)
            self.assertTrue(broker.wait_idle(timeout=0))


class PrefixLeaderTests(unittest.TestCase):
    def test_expired_ticket_cannot_signal_before_another_election(self):
        now = 0.0
        gate = quota.PrefixLeaderGate(clock=lambda: now)
        for signal in (gate.mark_cache_written, gate.finish_prefix_write):
            with self.subTest(signal=signal.__name__):
                ticket = gate.begin_prefix_write("key")
                now += quota.T_STREAM_S
                self.assertIs(signal(ticket), False)
                self.assertFalse(gate.is_sticky("key"))


if __name__ == "__main__":
    unittest.main()
