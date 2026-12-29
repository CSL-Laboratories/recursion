"""Regression tests for egress URL validation and connection pool safety/concurrency."""

from __future__ import annotations

import array
import gc
import ipaddress
import socket
import unittest
import weakref
from unittest import mock

from recursion_core.child_env import _egress_pool as pool_mod
from recursion_core.child_env import _egress_url as url_mod
from recursion_core.child_env import egress_broker as broker_mod
from recursion_core.child_env import policy as policy_mod


class EgressUrlHardeningTests(unittest.TestCase):
    def test_validate_ip_rejects_zone_ids_malformed_brackets_and_non_str(self) -> None:
        for bad in (
            None,
            123,
            "",
            "2606:2800:220:1:248:1893:25c8:1946%eth0",
            "2606:2800:220:1:248:1893:25c8:1946%1",
            "fe80::1%eth0",
            "[93.184.216.34]",
            "93.184.216.34]",
            "[93.184.216.34",
            "[[2606:2800:220:1:248:1893:25c8:1946]]",
            "[[::1]]",
        ):
            with self.subTest(bad=bad):
                self.assertEqual(url_mod.validate_ip_address(bad), "ip_malformed")  # type: ignore[arg-type]

        self.assertIsNone(url_mod.validate_ip_address("93.184.216.34"))
        self.assertIsNone(url_mod.validate_ip_address("[2606:2800:220:1:248:1893:25c8:1946]"))
        self.assertEqual(url_mod.validate_ip_address("::ffff:169.254.169.254"), "ssrf_metadata_refused")
        self.assertEqual(url_mod.validate_ip_address("::ffff:127.0.0.1"), "ssrf_loopback_refused")

    def test_ipv6_mapped_loopback_matches_policy_and_rejects_zone_ids(self) -> None:
        for host in (
            "[::ffff:127.0.0.1]",
            "[::FFFF:127.0.0.1]",
            "[::ffff:127.0.0.2]",
            "[::ffff:7f00:1]",
            "[0:0:0:0:0:ffff:7f00:1]",
            "[::1]",
            "[0:0:0:0:0:0:0:1]",
            "127.0.0.1",
            "localhost.",
            "[::ffff:169.254.169.254]",
        ):
            with self.subTest(host=host):
                self.assertEqual(
                    url_mod._is_canonical_loopback(host),
                    policy_mod._loopback_host(host),
                )

        target = broker_mod.validate_egress("http://[::ffff:127.0.0.1]:8080/v1")
        self.assertEqual(target.resolved_ips, (str(ipaddress.IPv6Address("::ffff:127.0.0.1")),))
        self.assertEqual(ipaddress.ip_address(target.resolved_ips[0]), ipaddress.IPv6Address("::ffff:127.0.0.1"))
        with self.assertRaises(broker_mod.EgressRefused) as err:
            broker_mod.validate_egress("http://[::ffff:169.254.169.254]:8080/v1")
        self.assertEqual(err.exception.cause, "plaintext_http_refused")
        self.assertEqual(url_mod.validate_ip_address("2606:4700::1111%eth0"), "ip_malformed")
        self.assertFalse(url_mod._is_canonical_loopback("[::ffff:127.0.0.1%eth0]"))

    def test_parse_host_ip_rejects_double_trailing_dot_and_non_str(self) -> None:
        self.assertIsNone(url_mod._parse_host_ip(None))  # type: ignore[arg-type]
        self.assertIsNone(url_mod._parse_host_ip("127.0.0.1.."))
        self.assertEqual(str(url_mod._parse_host_ip("127.0.0.1.")), "127.0.0.1")


class EgressPoolHardeningTests(unittest.TestCase):
    KEY = ("https", "https://api.example.com", ("93.184.216.34",), 443, None, None, "default")

    def _pair(self) -> tuple[socket.socket, socket.socket]:
        a, b = socket.socketpair()
        self.addCleanup(pool_mod.close_socket_quietly, a)
        self.addCleanup(pool_mod.close_socket_quietly, b)
        return a, b

    def test_reentrant_health_check_does_not_deadlock(self) -> None:
        a, _b = self._pair()

        class _InspectingSock:
            def __init__(self, inner: socket.socket, pool: pool_mod.EgressConnectionPool) -> None:
                self._inner = inner
                self._pool = pool
                self.stats_seen = None

            def pending(self) -> int:
                self.stats_seen = self._pool.stats()
                return 0

            def fileno(self) -> int:
                return self._inner.fileno()

            def close(self) -> None:
                self._inner.close()

        with pool_mod.EgressConnectionPool() as pool:
            wrapped = _InspectingSock(a, pool)
            self.assertTrue(pool.checkin(self.KEY, wrapped))  # type: ignore[arg-type]
            checked = pool.checkout(self.KEY)
            self.assertIs(checked, wrapped)
            self.assertIsNotNone(wrapped.stats_seen)

    def test_interrupted_checkout_closes_popped_and_stale_sockets(self) -> None:
        a1, b1 = self._pair()
        a2, _b2 = self._pair()
        with pool_mod.EgressConnectionPool() as pool:
            self.assertTrue(pool.checkin(self.KEY, a2))
            self.assertTrue(pool.checkin(self.KEY, a1))
            b1.sendall(b"dirty")
            with mock.patch.object(pool_mod, "is_idle_socket_healthy", side_effect=[False, KeyboardInterrupt]):
                with self.assertRaises(KeyboardInterrupt):
                    pool.checkout(self.KEY)
            self.assertEqual(pool.idle_count(), 0)
            self.assertEqual(a1.fileno(), -1)
            self.assertEqual(a2.fileno(), -1)

    def test_interrupted_checkin_closes_incoming_and_evicted_sockets(self) -> None:
        a1, _b1 = self._pair()
        a2, _b2 = self._pair()
        with pool_mod.EgressConnectionPool(max_total=1, max_per_key=1) as pool:
            self.assertTrue(pool.checkin(self.KEY, a1))
            pool.track_open(a2, self.KEY)
            with mock.patch.object(pool_mod, "_PoolEntry", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    pool.checkin(self.KEY, a2)
            self.assertEqual(pool.idle_count(), 0)
            self.assertEqual(a1.fileno(), -1)
            self.assertEqual(a2.fileno(), -1)
            self.assertIsNone(pool.take_open_key(a2))

        # Interrupt landing after bucket.append must roll back bucket and counters so next checkin works.
        a3, _b3 = self._pair()
        a4, _b4 = self._pair()
        with pool_mod.EgressConnectionPool(max_total=1, max_per_key=1) as pool2:
            class _FailOnceDict(dict):
                def __init__(self) -> None:
                    super().__init__()
                    self.tripped = False

                def __setitem__(self, k, v) -> None:
                    if not self.tripped:
                        self.tripped = True
                        raise KeyboardInterrupt("after append")
                    super().__setitem__(k, v)

            pool2._weak_socks = _FailOnceDict()
            with self.assertRaises(KeyboardInterrupt):
                pool2.checkin(self.KEY, a3)
            self.assertEqual(pool2.idle_count(), 0)
            self.assertEqual(pool2.stats()["checkins"], 0)
            self.assertEqual(pool2._buckets, {})
            self.assertEqual(a3.fileno(), -1)
            self.assertTrue(pool2.checkin(self.KEY, a4))
            self.assertEqual(pool2.idle_count(), 1)

        # Interrupt inside eviction _discard_weak_locked must not drift _total or leak evicted socket.
        a5, _b5 = self._pair()
        a6, _b6 = self._pair()
        a7, _b7 = self._pair()
        with pool_mod.EgressConnectionPool(max_total=1, max_per_key=1) as pool3:
            self.assertTrue(pool3.checkin(self.KEY, a5))
            with mock.patch.object(pool3, "_discard_weak_locked", side_effect=KeyboardInterrupt("evict")):
                with self.assertRaises(KeyboardInterrupt):
                    pool3.checkin(self.KEY, a6)
            self.assertEqual(pool3.idle_count(), 0)
            self.assertEqual(a5.fileno(), -1)
            self.assertEqual(a6.fileno(), -1)
            self.assertTrue(pool3.checkin(self.KEY, a7))
            self.assertEqual(pool3.idle_count(), 1)

    def test_interrupted_close_still_closes_remaining_sockets(self) -> None:
        socks = [mock.Mock() for _ in range(3)]
        socks[0].close.side_effect = KeyboardInterrupt("stop")
        pool = pool_mod.EgressConnectionPool()
        with mock.patch.object(pool_mod, "is_idle_socket_healthy", return_value=True):
            for s in socks:
                self.assertTrue(pool.checkin(self.KEY, s))
        with self.assertRaises(KeyboardInterrupt):
            pool.close()
        for s in socks:
            s.close.assert_called_once_with()

    def test_weak_finalizer_allows_cyclic_pool_collection(self) -> None:
        class _CyclicSock:
            def __init__(self, inner: socket.socket, owner: pool_mod.EgressConnectionPool) -> None:
                self._inner = inner
                self.owner = owner

            def fileno(self) -> int:
                return self._inner.fileno()

            def close(self) -> None:
                self._inner.close()

        a, _b = self._pair()
        pool = pool_mod.EgressConnectionPool()
        sock = _CyclicSock(a, pool)
        self.assertTrue(pool.checkin(self.KEY, sock))  # type: ignore[arg-type]
        pool_ref = weakref.ref(pool)
        sock_ref = weakref.ref(sock)
        del pool, sock
        gc.collect()
        self.assertIsNone(pool_ref())
        self.assertIsNone(sock_ref())

        # Unhashable weak-referenceable wrapper must check in without TypeError or __hash__ recursion.
        class _UnhashableSock:
            __hash__ = None  # type: ignore[assignment]

            def __init__(self, inner: socket.socket) -> None:
                self._inner = inner

            def fileno(self) -> int:
                return self._inner.fileno()

            def close(self) -> None:
                self._inner.close()

        a2, _b2 = self._pair()
        with pool_mod.EgressConnectionPool() as pool2:
            wrapped = _UnhashableSock(a2)
            self.assertTrue(pool2.checkin(self.KEY, wrapped))  # type: ignore[arg-type]
            self.assertIs(pool2.checkout(self.KEY), wrapped)

        # Interrupted stale close during checkout must also close already-selected healthy socket.
        stale_sock, _sb = self._pair()
        good_sock, _gb = self._pair()
        with pool_mod.EgressConnectionPool() as pool3:
            self.assertTrue(pool3.checkin(self.KEY, good_sock))
            self.assertTrue(pool3.checkin(self.KEY, stale_sock))
            with (
                mock.patch.object(pool_mod, "is_idle_socket_healthy", side_effect=[False, True]),
                mock.patch.object(pool_mod, "_close_sockets_quietly", side_effect=[KeyboardInterrupt("stale"), None]) as close_many,
            ):
                with self.assertRaises(KeyboardInterrupt):
                    pool3.checkout(self.KEY)
            self.assertEqual(close_many.call_count, 2)
            self.assertEqual(close_many.call_args_list[1].args[0], [good_sock])
            self.assertIsNone(pool3.take_open_key(good_sock))

    def test_invalid_timestamps_and_rollback_expire_entries(self) -> None:
        for bad_ts in (float("nan"), float("inf"), float("-inf"), True):
            a, _b = self._pair()
            with pool_mod.EgressConnectionPool(idle_ttl_s=10.0) as pool:
                self.assertFalse(pool.checkin(self.KEY, a, now=bad_ts))  # type: ignore[arg-type]
                self.assertEqual(a.fileno(), -1)

        a, _b = self._pair()
        with pool_mod.EgressConnectionPool(idle_ttl_s=10.0) as pool:
            self.assertTrue(pool.checkin(self.KEY, a, now=100.0))
            self.assertIsNone(pool.checkout(self.KEY, now=50.0))
            self.assertEqual(a.fileno(), -1)

        a2, _b2 = self._pair()
        with pool_mod.EgressConnectionPool(idle_ttl_s=10.0) as pool:
            self.assertTrue(pool.checkin(self.KEY, a2, now=100.0))
            self.assertIsNone(pool.checkout(self.KEY, now=float("nan")))
            self.assertEqual(a2.fileno(), -1)

    def test_send_all_track_zero_byte_cast_and_strict_deadline(self) -> None:
        sent_bytes = bytearray()
        timeouts: list[float] = []
        now = [10.0]

        class _Sock:
            def settimeout(self, t: float) -> None:
                timeouts.append(t)

            def send(self, buf: memoryview) -> int:
                sent_bytes.extend(buf)
                now[0] += 0.0005
                return len(buf)

        words = array.array("I", [0x01020304, 0x05060708])
        pool_mod.send_all_track_zero(_Sock(), memoryview(words), deadline_at=10.001, clock=lambda: now[0])  # type: ignore[arg-type]
        self.assertEqual(bytes(sent_bytes), words.tobytes())
        self.assertEqual(len(timeouts), 1)
        self.assertAlmostEqual(timeouts[0], 0.001, places=12)

        now[0] = 10.0
        with self.assertRaises(TimeoutError):
            pool_mod.send_all_track_zero(_Sock(), b"hi", deadline_at=10.0002, clock=lambda: now[0])


if __name__ == "__main__":
    unittest.main()
