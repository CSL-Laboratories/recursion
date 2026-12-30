"""A host's hand-over lock is dropped once nobody uses it, and never split; ``create_client`` checks its limits.

The lock tests run on every platform: the table is given loopback sockets of the test directly, or
``hand_over`` runs with its Linux-only steps replaced. ``test_handover.py`` covers those steps on Linux.
No test here connects to anything but its own socket pairs.
"""

from __future__ import annotations

import itertools
import os
import socket
import threading
import time
import unittest
from contextlib import contextmanager
from unittest import mock

import recursion_core.control_transport as ct
from recursion_core.plugin_security import handover
from recursion_core.plugin_security.handover import HANDED, HOST_SLOW, HandoverTable

WAIT = 20.0
THREADS = 8


def wait_until(predicate) -> bool:
    deadline = time.monotonic() + WAIT
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.001)
    return predicate()


class _Workers:
    """Threads that keep what they raised; ``finish`` answers the errors and names any thread still running."""

    def __init__(self) -> None:
        self.errors: list[object] = []
        self.threads: list[threading.Thread] = []

    def start(self, call, *args) -> None:
        def run() -> None:
            try:
                call(*args)
            except BaseException as exc:  # noqa: BLE001 - handed to the test
                self.errors.append(exc)

        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()

    def finish(self) -> list[object]:
        deadline = time.monotonic() + WAIT
        for thread in self.threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        return [*self.errors, *(f"stuck: {thread.name}" for thread in self.threads if thread.is_alive())]


class _Numbered:
    """The core's own duplicate of a socket, as ``hand_over`` uses it, with a number no other one has as its
    descriptor. Threads that open many real pairs at once can hang in the ``accept`` of Windows' ``socketpair``."""

    def __init__(self, number: int) -> None:
        self.number = number

    def detach(self) -> int:
        number, self.number = self.number, -1
        return number

    def close(self) -> None:
        self.number = -1


@contextmanager
def linux_steps_replaced(send, hold=lambda sock: sock.dup()):
    """``hand_over`` with only its own bookkeeping real: the platform, the host and the send are stand-ins."""

    def nothing(*_args) -> None:
        return None

    with mock.patch.multiple(
        handover, require_handover_platform=nothing, _require_process_descriptors=nothing, _check_host=nothing,
        _hold=hold, _sender=lambda channel: channel,
    ), mock.patch.object(HandoverTable, "_send", send):
        yield


class _TableCase(unittest.TestCase):
    def setUp(self) -> None:
        self.table = HandoverTable()

    def pair(self) -> tuple[socket.socket, socket.socket]:
        near, far = socket.socketpair()
        far.settimeout(WAIT)
        self.addCleanup(near.close)
        self.addCleanup(far.close)
        return near, far

    def open_descriptor(self) -> int:
        """Stands in for a process descriptor: ``hand_over`` itself only asks that it is open."""
        fd = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        return fd

    def keep(self, host_id: str) -> tuple[int, socket.socket]:
        """Put one connected socket in the table as ``hand_over`` does; answer its handle and the far end."""
        near, far = self.pair()
        with self.table._lock:
            handle = self.table._next
            self.table._next += 1
            self.table._hosts.setdefault(host_id, {})[handle] = near.detach()
        return handle, far

    def users(self, host_id: str) -> int:
        """How many calls hold or wait for the lock of ``host_id``."""
        with self.table._lock:
            entry = self.table._host_locks.get(host_id)
            return 0 if entry is None else entry.users

    def assert_no_locks(self) -> None:
        self.assertEqual(0, len(self.table._host_locks), "locks left behind")


class HostLockRetirementTests(_TableCase):
    def test_a_thousand_cut_hosts_leave_no_lock(self) -> None:
        for n in range(1000):
            self.assertEqual(0, self.table.cut_host(f"host-{n}"))
        self.assert_no_locks()
        self.assertEqual({}, self.table._hosts)

    def test_a_cut_host_with_sockets_ends_them_and_leaves_no_lock(self) -> None:
        far_ends = [self.keep("host-1")[1] for _ in range(3)]
        _, other = self.keep("host-2")
        self.assertEqual(3, self.table.cut_host("host-1"))
        for far in far_ends:
            self.assertEqual(b"", far.recv(1))
        self.assert_no_locks()
        self.assertEqual(1, len(self.table.handed("host-2")))
        self.assertEqual(1, self.table.cut_host("host-2"))
        self.assertEqual(b"", other.recv(1))

    def test_a_cut_of_one_handle_known_or_not_leaves_no_lock(self) -> None:
        handle, far = self.keep("host-1")
        self.assertFalse(self.table.cut("host-1", handle + 1))
        self.assertFalse(self.table.cut("never-seen", 1))
        self.assertTrue(self.table.cut("host-1", handle))
        self.assertEqual(b"", far.recv(1))
        self.assert_no_locks()

    def test_a_cut_that_raises_still_drops_the_lock_and_the_host_can_be_used_again(self) -> None:
        self.keep("host-1")
        self.keep("host-1")
        real, calls = handover._cut_fd, []

        def failing(fd: int) -> None:
            calls.append(fd)
            real(fd)
            raise OSError("cut failed")

        with mock.patch.object(handover, "_cut_fd", failing), self.assertRaisesRegex(OSError, "cut failed"):
            self.table.cut_host("host-1")
        self.assertEqual(2, len(calls))
        self.assert_no_locks()
        self.keep("host-1")
        self.assertEqual(1, self.table.cut_host("host-1"))
        self.assert_no_locks()

    def test_a_wait_that_is_interrupted_gives_its_count_back(self) -> None:
        class Interrupted:
            def __enter__(self) -> None:
                raise KeyboardInterrupt

            def __exit__(self, *_exc) -> None:
                raise AssertionError("released a lock that was never taken")

        with self.table._host_lock("host-1"):
            entry = self.table._host_locks["host-1"]
            real, entry.lock = entry.lock, Interrupted()
            with self.assertRaises(KeyboardInterrupt):
                self.table.cut_host("host-1")
            entry.lock = real
            self.assertEqual(1, self.users("host-1"))
            self.assertIs(entry, self.table._host_locks["host-1"])
        self.assert_no_locks()

    def test_a_hand_over_that_is_slow_or_raises_leaves_no_lock(self) -> None:
        (channel, _), (near, _), host_fd = self.pair(), self.pair(), self.open_descriptor()
        with linux_steps_replaced(lambda *_args: HOST_SLOW):
            result = self.table.hand_over("host-1", channel, near, b"x", host_pidfd=host_fd)
        self.assertEqual((HOST_SLOW, None), (result.outcome, result.handle))
        self.assert_no_locks()
        self.assertGreaterEqual(near.fileno(), 0)

        def broken(*_args) -> str:
            raise RuntimeError("send failed")

        with linux_steps_replaced(broken), self.assertRaisesRegex(RuntimeError, "send failed"):
            self.table.hand_over("host-1", channel, near, b"x", host_pidfd=host_fd)
        self.assert_no_locks()
        self.assertEqual((), self.table.handed("host-1"))
        self.assertEqual(-1, near.fileno())


class HostLockIdentityTests(_TableCase):
    def test_a_call_that_comes_after_the_holder_left_still_waits_for_the_one_that_was_waiting(self) -> None:
        """The split: were the lock dropped when the first call ends, the third would get a new one and run at
        the same time as the second."""
        inside, let_go = [], [threading.Event() for _ in range(3)]
        for event in let_go:
            self.addCleanup(event.set)

        def visit(n: int) -> None:
            with self.table._host_lock("host-1"):
                inside.append(n)
                if not let_go[n].wait(WAIT):
                    raise AssertionError(f"visit {n} was never let go")
                inside.remove(n)

        workers = _Workers()
        workers.start(visit, 0)
        self.assertTrue(wait_until(lambda: inside == [0]))
        first = self.table._host_locks["host-1"]
        workers.start(visit, 1)
        self.assertTrue(wait_until(lambda: self.users("host-1") == 2))
        let_go[0].set()
        self.assertTrue(wait_until(lambda: inside == [1] and self.users("host-1") == 1))
        workers.start(visit, 2)
        self.assertTrue(wait_until(lambda: self.users("host-1") == 2))
        self.assertIs(first, self.table._host_locks["host-1"])
        time.sleep(0.05)  # room for a third call with a lock of its own to get in
        self.assertEqual([1], inside)
        let_go[1].set()
        self.assertTrue(wait_until(lambda: inside == [2]))
        let_go[2].set()
        self.assertEqual([], workers.finish())
        self.assert_no_locks()

    def test_a_cut_host_in_progress_holds_up_its_own_host_and_no_other(self) -> None:
        self.keep("host-1")
        cutting, go_on, done = threading.Event(), threading.Event(), []
        self.addCleanup(go_on.set)
        real = handover._cut_fd

        def slow(fd: int) -> None:
            cutting.set()
            go_on.wait(WAIT)
            real(fd)

        workers = _Workers()
        with mock.patch.object(handover, "_cut_fd", slow):
            workers.start(lambda: done.append(("first", self.table.cut_host("host-1"))))
            self.assertTrue(cutting.wait(WAIT))
            workers.start(lambda: done.append(("second", self.table.cut_host("host-1"))))
            self.assertTrue(wait_until(lambda: self.users("host-1") == 2))
            self.assertEqual(0, self.table.cut_host("host-2"))
            self.assertEqual([], done)
            self.assertEqual(["host-1"], list(self.table._host_locks))
            go_on.set()
            self.assertEqual([], workers.finish())
        self.assertEqual([("first", 1), ("second", 0)], sorted(done))
        self.assert_no_locks()


class HostLockStressTests(_TableCase):
    def test_eight_threads_on_few_hosts_are_never_two_inside_one_host(self) -> None:
        rounds, hosts = 400, ("host-0", "host-1", "host-2")
        inside = dict.fromkeys(hosts, 0)
        entered = dict.fromkeys(hosts, 0)
        overlaps: list[str] = []
        start = threading.Barrier(THREADS)

        def work(n: int) -> None:
            start.wait(WAIT)
            for turn in range(rounds):
                host = hosts[(n + turn) % len(hosts)]
                with self.table._host_lock(host):
                    inside[host] += 1
                    if turn % 16 == 0:
                        time.sleep(0)
                    if inside[host] != 1:
                        overlaps.append(host)
                    entered[host] += 1  # a lost update here is an overlap too
                    inside[host] -= 1

        workers = _Workers()
        for n in range(THREADS):
            workers.start(work, n)
        self.assertEqual([], workers.finish())
        self.assertEqual([], overlaps)
        self.assertEqual(THREADS * rounds, sum(entered.values()))
        self.assert_no_locks()

    def test_eight_threads_handing_over_and_cutting_lose_no_socket_and_leave_no_lock(self) -> None:
        """Every kept descriptor is cut exactly once, one host's steps never overlap, and nothing stays."""
        rounds, hosts = 60, ("host-0", "host-1")
        guard = threading.Lock()
        inside = dict.fromkeys(hosts, 0)
        numbers = itertools.count(1)
        held: list[int] = []
        handles: list[int] = []
        ended: list[int] = []
        overlaps: list[str] = []
        start = threading.Barrier(THREADS)
        current = threading.local()  # the host the calling thread is working on

        def step() -> None:
            host = current.host
            inside[host] += 1
            time.sleep(0)
            if inside[host] != 1:
                overlaps.append(host)
            inside[host] -= 1

        def hold(_sock) -> _Numbered:
            with guard:
                held.append(next(numbers))
                return _Numbered(held[-1])

        def send(*_args) -> str:
            step()
            return HANDED

        def cut_fd(fd: int) -> None:
            step()
            with guard:
                ended.append(fd)

        def work(n: int) -> None:
            start.wait(WAIT)
            for turn in range(rounds):
                current.host = host = hosts[(n + turn) % len(hosts)]
                if (n + turn // 2) % 4 == 3:
                    self.table.cut_host(host)
                    continue
                with socket.socket() as sock:
                    result = self.table.hand_over(host, channel, sock, b"x", host_pidfd=host_fd)
                with guard:
                    handles.append(result.handle)
                if turn % 3 == 0:
                    self.table.cut(host, result.handle)

        channel, host_fd = socket.socket(), self.open_descriptor()
        self.addCleanup(channel.close)
        workers = _Workers()
        with linux_steps_replaced(send, hold), mock.patch.object(handover, "_cut_fd", cut_fd):
            for n in range(THREADS):
                workers.start(work, n)
            self.assertEqual([], workers.finish())
            for host in hosts:
                current.host = host
                self.table.cut_host(host)
        self.assertEqual([], overlaps)
        self.assertEqual(THREADS * rounds * 3 // 4, len(held))
        self.assertEqual(held, sorted(handles))  # both count from 1: every handle is given once
        self.assertEqual(held, sorted(ended))
        self.assertEqual({}, self.table._hosts)
        self.assert_no_locks()


class _IntSubclass(int):
    pass


class _FloatSubclass(float):
    pass


class _PosingMeta(type):
    """Makes a class that answers it is equal to any other class."""

    def __eq__(cls, _other: object) -> bool:
        return True

    def __hash__(cls) -> int:
        return hash(float)


class _Posing(metaclass=_PosingMeta):
    """Passes ``isinstance(x, float)`` and ``type(x) == float``, and notes any use of it as a number."""

    touched: list[str] = []

    @property
    def __class__(self):
        return float

    def _compare(self, _other: object) -> bool:
        self.touched.append("compared")
        return True

    __lt__ = __le__ = __gt__ = __ge__ = _compare

    def __float__(self) -> float:
        self.touched.append("converted")
        return 5.0

    def __index__(self) -> int:
        self.touched.append("converted")
        return 5


NAN, INF = float("nan"), float("inf")
OVER_LONGEST = 2_147_484  # seconds; one more than the longest wait allowed
BAD_TIMEOUTS = (None, NAN, INF, -INF, True, False, "x", "5", b"5", 0, 0.0, -0.0, -1, -0.5, 10**400, -(10**400), 1e300,
                OVER_LONGEST, 5 + 0j, [5], _IntSubclass(5), _FloatSubclass(5.0), _Posing())
BAD_FRAME_LIMITS = (None, NAN, INF, -INF, True, False, "x", 0, -1, 64.0, 2**32, 10**400, _IntSubclass(64), _Posing())
PLATFORMS = ("linux", "darwin", "win32", "cygwin", None)


class ClientLimitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.made: list[tuple[tuple, dict]] = []
        _Posing.touched.clear()

        def client(*args, **kwargs):
            self.made.append((args, kwargs))
            return self.made[-1]

        patch = mock.patch.multiple(ct, UnixControlClient=client, WindowsControlClient=client)
        patch.start()
        self.addCleanup(patch.stop)

    def refuses_each(self, name: str, values: tuple) -> None:
        for platform in PLATFORMS:
            for index, value in enumerate(values):
                with self.subTest(platform=platform, index=index, kind=type(value).__name__):
                    with self.assertRaisesRegex(ValueError, f"^{name} must be ") as caught:
                        ct.create_client("/run/x/control.sock", platform=platform, **{name: value})
                    self.assertIs(ValueError, type(caught.exception))
        self.assertEqual([], self.made)
        self.assertEqual([], _Posing.touched)

    def test_a_bad_timeout_is_refused_before_any_client_is_made(self) -> None:
        self.refuses_each("timeout_s", BAD_TIMEOUTS)

    def test_a_bad_frame_limit_is_refused_before_any_client_is_made(self) -> None:
        self.refuses_each("max_frame_bytes", BAD_FRAME_LIMITS)

    def test_good_limits_and_everything_else_reach_the_client_unchanged(self) -> None:
        cases = ({}, {"timeout_s": 5}, {"timeout_s": 0.001}, {"timeout_s": OVER_LONGEST - 1},
                 {"max_frame_bytes": 1}, {"max_frame_bytes": 2**32 - 1}, {"timeout_s": 60.0, "peer_cred": None})
        for platform in PLATFORMS:
            for kwargs in cases:
                with self.subTest(platform=platform, kwargs=kwargs):
                    self.assertEqual((("/x",), kwargs), ct.create_client("/x", platform=platform, **kwargs))

    def test_the_longest_timeout_is_one_a_socket_of_this_platform_takes(self) -> None:
        with socket.socket() as sock:
            sock.settimeout(OVER_LONGEST - 1)
            self.assertEqual(OVER_LONGEST - 1, sock.gettimeout())


class ClientLimitUnpatchedTests(unittest.TestCase):
    def test_the_real_client_is_reached_only_with_good_limits(self) -> None:
        for limits in ({"timeout_s": None}, {"timeout_s": INF}, {"max_frame_bytes": NAN}):
            with self.subTest(limits=limits), self.assertRaisesRegex(ValueError, "must be"):
                ct.create_client("/run/x/control.sock", platform="win32", **limits)
        with self.assertRaises(ct.PlatformNotSupported):
            ct.create_client("/run/x/control.sock", platform="win32", timeout_s=5.0, max_frame_bytes=64)


if __name__ == "__main__":
    unittest.main()
