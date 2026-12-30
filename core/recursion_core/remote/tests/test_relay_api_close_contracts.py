"""``RelayAPI.close()`` ends the shared session at once, whatever a persistent call is doing, and none opens after it.

"At once" is under ``AT_ONCE_S``, timed inside the closing thread around ``close()`` alone. A close that waits for
anything here waits for seconds, in every round; a round that a busy machine held up is run again (``rounds``).
"""

from __future__ import annotations

import functools
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from recursion_core.control_transport.framing import encode_frame
from recursion_core.remote.codec import UNAVAILABLE
from recursion_core.remote.ssh_transport import RelayAPI, RelayDeliveryUnknown, RelayNotDelivered, SshRelayClient
from recursion_core.remote.tests import support, test_ssh_transport as pipes

WATCHDOG_S = 30.0
AT_ONCE_S = 0.01
ROUNDS = 5
OK = {"ok": True, "result": {"code": "ok"}}
CLOSED = {"code": UNAVAILABLE, "delivered": False, "detail": "session_closed"}


class TooSlow(AssertionError):
    """``close()`` did not wait for the call, and still took longer than ``AT_ONCE_S``."""


def rounds(test):
    """Run ``test`` again, up to ``ROUNDS`` times, when it was only ``TooSlow``; any other failure stands."""
    @functools.wraps(test)
    def run(self):
        for left in reversed(range(ROUNDS)):
            try:
                return test(self)
            except TooSlow:
                if not left:
                    raise
    return run


class StalledSession:
    """A session whose request waits, as on a stalled relay, until ``close()`` ends it."""

    def __init__(self, error=None) -> None:
        self.error = error or RelayDeliveryUnknown("request:eof")
        self.entered, self.ended = threading.Event(), threading.Event()
        self.closed, self.closes = False, 0

    def request(self, message):
        self.entered.set()
        self.ended.wait(WATCHDOG_S)
        raise self.error

    def close(self) -> None:
        self.closes += 1
        self.closed = True
        self.ended.set()


class ReadySession:
    """A session that answers every request."""

    def __init__(self) -> None:
        self.closed, self.asked = False, 0

    def request(self, message):
        self.asked += 1
        return dict(OK)

    def close(self) -> None:
        self.closed = True


class CloseTestCase(unittest.TestCase):
    def api(self, *sessions):
        self.opened = []

        def connect():
            session = sessions[len(self.opened)]
            self.opened.append(session)
            return session

        return RelayAPI(persistent=True, connect=connect)

    def start(self, work):
        """Run ``work`` in a thread; return the thread and the list its result goes to."""
        results = []
        thread = threading.Thread(target=lambda: results.append(work()), daemon=True)
        thread.start()
        return thread, results

    def finish(self, thread):
        thread.join(WATCHDOG_S)
        self.assertFalse(thread.is_alive())

    def close_at_once(self, api, session=None):
        """Close from a thread of its own, so that a close that waits fails here and does not hang."""
        def close():
            began = time.perf_counter()
            api.close()
            return time.perf_counter() - began

        closing, took = self.start(close)
        closing.join(2.0)
        waited = closing.is_alive()
        if waited and session is not None:
            session.ended.set()  # let the stalled call go, so that no thread outlives the test
            closing.join(WATCHDOG_S)
        self.assertFalse(waited, "close() waited for the call in progress")
        if took[0] >= AT_ONCE_S:
            raise TooSlow(f"close() took {took[0] * 1000:.1f} ms")


class RelayAPICloseTests(CloseTestCase):
    @rounds
    def test_close_returns_at_once_and_ends_the_blocked_call(self) -> None:
        stalled = StalledSession()
        api = self.api(stalled, ReadySession())
        calling, answers = self.start(lambda: api.call("run.list"))
        self.assertTrue(stalled.entered.wait(WATCHDOG_S))
        self.close_at_once(api, stalled)
        self.finish(calling)
        self.assertEqual(answers, [{"code": UNAVAILABLE, "delivered": "unknown", "detail": "request:eof"}])
        self.assertEqual((stalled.closes, len(self.opened)), (1, 1))
        # A call made after the close opens a session of its own, as before.
        self.assertEqual(api.call("run.list"), {"code": "ok"})
        self.assertEqual(len(self.opened), 2)

    @rounds
    def test_a_call_ended_by_close_is_not_asked_again_in_a_new_session(self) -> None:
        # The one answer a persistent call retries on; after a close() it must not open a session.
        stalled = StalledSession(RelayNotDelivered("session_ended"))
        api = self.api(stalled, ReadySession())
        calling, answers = self.start(lambda: api.call("run.list"))
        self.assertTrue(stalled.entered.wait(WATCHDOG_S))
        self.close_at_once(api, stalled)
        self.finish(calling)
        self.assertEqual(answers, [{"code": UNAVAILABLE, "delivered": False, "detail": "session_ended"}])
        self.assertEqual(len(self.opened), 1)

    @rounds
    def test_a_call_waiting_its_turn_at_the_close_opens_no_session(self) -> None:
        stalled = StalledSession()
        api = self.api(stalled, ReadySession())
        calling, _ = self.start(lambda: api.call("run.list"))
        self.assertTrue(stalled.entered.wait(WATCHDOG_S))
        turn, waiting = api._call_lock, threading.Event()

        class Turn:
            """The call lock, saying when a second call has come to wait for it."""

            def __enter__(self):
                waiting.set()
                turn.acquire()

            def __exit__(self, *exc):
                turn.release()

        api._call_lock = Turn()
        queued, answers = self.start(lambda: api.call("run.get"))
        self.assertTrue(waiting.wait(WATCHDOG_S))
        self.close_at_once(api, stalled)
        self.finish(calling)
        self.finish(queued)
        self.assertEqual(answers, [CLOSED])
        self.assertEqual(len(self.opened), 1)

    @rounds
    def test_a_session_still_being_opened_at_the_close_is_closed_and_not_kept(self) -> None:
        entered, go = threading.Event(), threading.Event()
        sessions = [ReadySession(), ReadySession()]
        opened = []

        def connect():
            opened.append(sessions[len(opened)])
            entered.set()
            go.wait(WATCHDOG_S)
            return opened[-1]

        api = RelayAPI(persistent=True, connect=connect)
        calling, answers = self.start(lambda: api.call("run.list"))
        self.assertTrue(entered.wait(WATCHDOG_S))
        try:
            self.close_at_once(api)
        finally:
            go.set()
            self.finish(calling)
        self.assertEqual(answers, [CLOSED])
        self.assertEqual((sessions[0].closed, sessions[0].asked), (True, 0))
        self.assertEqual(api.call("run.list"), {"code": "ok"})
        self.assertEqual(len(opened), 2)

    def test_close_without_a_session_and_twice_is_harmless(self) -> None:
        session = ReadySession()
        api = self.api(session)
        api.close()
        self.assertEqual(api.call("run.list"), {"code": "ok"})
        api.close()
        api.close()
        self.assertTrue(session.closed)


class LingeringChild(pipes.Lingers):
    """An ssh child that only a kill ends. It says when somebody waits for its exit, and counts the kills."""

    def __init__(self, **options) -> None:
        super().__init__(**options)
        self.waited_for, self.kills = threading.Event(), 0

    def wait(self, timeout=None) -> int:
        self.waited_for.set()
        return super().wait(timeout)

    def kill(self) -> None:
        self.kills += 1
        super().kill()


class PausesAfter:
    """A lock that holds one thread right after it has released the lock for the ``nth`` time, until ``go``."""

    def __init__(self, lock, nth: int) -> None:
        self.lock, self.left, self.thread = lock, nth, None
        self.paused, self.go = threading.Event(), threading.Event()

    def __enter__(self):
        self.lock.acquire()

    def __exit__(self, *exc):
        self.lock.release()
        if threading.current_thread() is self.thread:
            self.left -= 1
            if self.left == 0:
                self.paused.set()
                self.go.wait(WATCHDOG_S)


# A real child that answers the hello and then neither reads nor ends, whatever happens to its stdin.
STALLED_CHILD = f"""
import sys, time
sys.stdin.buffer.read(4)
sys.stdout.buffer.write({encode_frame(pipes.HELLO)!r})
sys.stdout.buffer.flush()
time.sleep(600)
"""


class SshChildCloseTests(CloseTestCase):
    """The same promise with ``SshRelayClient`` sessions, at the first value of the close grace (5 s)."""

    def setUp(self) -> None:
        hosts = support.write_known_hosts(support.scratch_dir(self), [f"far.example {pipes.TYPE} {pipes.BLOB}"])
        self.target, self.spawned = pipes.target_for(hosts), []

    def relay(self, *children, **options) -> RelayAPI:
        queued = list(children)

        def spawn(argv, **kwargs):
            self.spawned.append(queued.pop(0))
            return self.spawned[-1]

        return RelayAPI(self.target, persistent=True, spawn=spawn, **options)

    def assert_collected(self, child) -> None:
        """The child has exited, its exit was collected, and its pipes are closed: now, or after its reaper."""
        for thread in threading.enumerate():
            if thread.name == "remote-ssh-reaper":
                self.finish(thread)
        self.assertIsNotNone(child.returncode)
        self.assertTrue(child.stdout.closed and child.stderr.closed)

    @rounds
    def test_close_during_the_cleanup_after_a_timeout_kills_the_child_and_does_not_wait(self) -> None:
        child = LingeringChild()
        api = self.relay(child, timeout_s=0.05)
        calling, answers = self.start(lambda: api.call("run.list"))
        self.assertTrue(child.waited_for.wait(WATCHDOG_S))  # the request timed out and waits for the child's exit
        self.assertEqual((child.kills, answers), (0, []))
        began = time.monotonic()
        try:
            self.close_at_once(api)
        finally:
            child.kill()  # let a cleanup that nobody cut short go
            self.finish(calling)
        self.assertLess(time.monotonic() - began, 2.0)  # the kill ended the cleanup too, long before its grace
        self.assertEqual(child.kills, 2)  # by the close(), and by this test
        self.assertEqual(answers, [{"code": UNAVAILABLE, "delivered": "unknown", "detail": "request:timeout"}])
        self.assert_collected(child)

    @rounds
    def test_close_during_the_cleanup_of_a_real_child_leaves_no_process(self) -> None:
        cleaning, children = threading.Event(), []

        class Child(subprocess.Popen):
            def wait(self, timeout=None):
                cleaning.set()
                return super().wait(timeout)

        def spawn(argv, **kwargs):
            children.append(Child([sys.executable, "-I", "-c", STALLED_CHILD], **kwargs))
            return children[-1]

        api = RelayAPI(self.target, persistent=True, spawn=spawn, timeout_s=0.05)
        calling, answers = self.start(lambda: api.call("run.list"))
        try:
            self.assertTrue(cleaning.wait(WATCHDOG_S))
            self.close_at_once(api)
        finally:
            for child in children:
                child.kill()
            self.finish(calling)
        self.assertEqual(answers, [{"code": UNAVAILABLE, "delivered": "unknown", "detail": "request:timeout"}])
        self.assertEqual(len(children), 1)
        self.assert_collected(children[0])

    @rounds
    def test_close_during_a_blocked_write_does_not_wait_and_the_child_is_collected(self) -> None:
        child = LingeringChild(block=True)
        api = self.relay(child)
        calling, answers = self.start(lambda: api.call("run.list"))
        self.assertTrue(child.blocked.wait(WATCHDOG_S))
        try:
            self.close_at_once(api)
        finally:
            child.kill()
            self.finish(calling)
        self.assertEqual(answers, [{"code": UNAVAILABLE, "delivered": False,
                                    "detail": "request:write:BrokenPipeError"}])
        self.assert_collected(child)

    @rounds
    def test_close_of_an_idle_session_gives_the_child_its_grace_behind_the_caller(self) -> None:
        child = LingeringChild()
        client = SshRelayClient(self.target, spawn=lambda argv, **kwargs: child, close_grace_s=0.3)
        self.close_at_once(client)
        self.assertTrue(client.closed)
        self.close_at_once(client)  # a second close() neither waits nor cuts the grace short
        self.assertEqual(child.kills, 0)
        self.assert_collected(child)
        self.assertEqual(child.kills, 1)

    @rounds
    def test_a_child_that_cannot_be_killed_does_not_keep_the_reaper_running(self) -> None:
        self.reaper_leaves_an_unkillable_child(busy=False)

    @rounds
    def test_nor_does_one_that_cannot_be_killed_during_a_request(self) -> None:
        self.reaper_leaves_an_unkillable_child(busy=True)

    def reaper_leaves_an_unkillable_child(self, *, busy: bool) -> None:
        # The reaper is no daemon thread: were it to wait for this child's exit, so would the interpreter's.
        class Unkillable(subprocess.Popen):
            refused = 0

            def kill(self) -> None:
                self.refused += 1
                raise PermissionError("the kill is refused")

        def spawn(argv, **kwargs):
            return Unkillable([sys.executable, "-I", "-c", STALLED_CHILD], **kwargs)

        def ask():
            with self.assertRaises(RelayDeliveryUnknown):
                client.request({"op": "x"})

        client = SshRelayClient(self.target, spawn=spawn, close_grace_s=0.05)
        child, threads = client._child, [client._reader, client._drain]
        try:
            if busy:
                threads.append(self.start(ask)[0])
                self.assertTrue(self.until(lambda: client._in_flight))
            before = set(threading.enumerate())
            self.close_at_once(client)
            reapers = [thread for thread in threading.enumerate()
                       if thread.name == "remote-ssh-reaper" and thread not in before]
            self.assertEqual([thread.daemon for thread in reapers], [False])
            reapers[0].join(5.0)  # its grace and its wait after the kill are about 1 s together
            self.assertFalse(reapers[0].is_alive(), "the reaper waits for a child that cannot be killed")
            self.assertIsNone(child.poll())  # it did not end because the child did
            self.assertGreaterEqual(child.refused, 1)
        finally:
            super(Unkillable, child).kill()
            child.wait(WATCHDOG_S)
            for thread in threads:
                self.finish(thread)
            for stream in (child.stdin, child.stdout, child.stderr):
                stream.close()

    @rounds
    def test_close_ends_a_session_whose_hello_does_not_come(self) -> None:
        child = LingeringChild(hello=None)
        api = self.relay(child, LingeringChild(answers=[OK]))
        calling, answers = self.start(lambda: api.call("run.list"))
        self.assertTrue(self.until(lambda: child.writes))
        began = time.monotonic()
        self.close_at_once(api)
        self.finish(calling)
        self.assertLess(time.monotonic() - began, 10.0)  # not the hello's 30 s
        self.assertEqual(answers, [CLOSED])
        self.assert_collected(child)
        self.assertEqual(api.call("run.list"), {"code": "ok"})  # a later call opens its own
        self.assertEqual(len(self.spawned), 2)
        self.spawned[1].kill()
        api.close()
        self.assert_collected(self.spawned[1])

    @rounds
    def test_a_child_still_being_started_at_the_close_is_killed(self) -> None:
        child, entered, go = LingeringChild(), threading.Event(), threading.Event()

        def spawn(argv, **kwargs):
            entered.set()
            go.wait(WATCHDOG_S)
            return child

        api = RelayAPI(self.target, persistent=True, spawn=spawn)
        calling, answers = self.start(lambda: api.call("run.list"))
        self.assertTrue(entered.wait(WATCHDOG_S))
        try:
            self.close_at_once(api)
        finally:
            go.set()
            self.finish(calling)
        self.assertEqual(answers, [CLOSED])
        self.assertGreaterEqual(child.kills, 1)
        self.assert_collected(child)

    @rounds
    def test_no_ssh_starts_after_a_close_that_came_while_the_key_was_being_checked(self) -> None:
        api = self.relay()  # it has no child to give: a start would fail the test
        checking, go = threading.Event(), threading.Event()
        pins = pipes.ssh_transport.pinned_fingerprints

        def slow_pins(*args):
            checking.set()
            go.wait(WATCHDOG_S)
            return pins(*args)

        with mock.patch.object(pipes.ssh_transport, "pinned_fingerprints", slow_pins):
            calling, answers = self.start(lambda: api.call("run.list"))
            self.assertTrue(checking.wait(WATCHDOG_S))
            try:
                self.close_at_once(api)
            finally:
                go.set()
                self.finish(calling)
        self.assertEqual((answers, self.spawned), ([CLOSED], []))

    def until(self, ready) -> bool:
        deadline = time.monotonic() + WATCHDOG_S
        while not ready():
            if time.monotonic() > deadline:
                return False
            time.sleep(0.001)
        return True


class NoSessionStartsAfterCloseTests(CloseTestCase):
    """The call is held right after it released the state lock with "not closed" in hand; a whole close() runs."""

    @rounds
    def test_a_close_between_the_check_and_the_connect_keeps_the_connect_from_starting(self) -> None:
        # The lock's first release reads the count of closes; the second is the check before the connect.
        for nth in (1, 2):
            with self.subTest(release=nth):
                api = self.api(ReadySession(), ReadySession())
                gate = api._state_lock = PausesAfter(api._state_lock, nth)

                def ask():
                    gate.thread = threading.current_thread()
                    return api.call("run.list")

                calling, answers = self.start(ask)
                self.assertTrue(gate.paused.wait(WATCHDOG_S))
                try:
                    self.close_at_once(api)
                    self.assertEqual(self.opened, [])
                finally:
                    gate.go.set()
                    self.finish(calling)
                self.assertEqual((answers, self.opened), ([CLOSED], []))
                self.assertEqual(api.call("run.list"), {"code": "ok"})  # a call made after the close opens one
                self.assertEqual(len(self.opened), 1)

    @rounds
    def test_a_close_between_the_connect_and_the_keeping_of_its_session_closes_it(self) -> None:
        # With a connect of the caller's own, the third release has the session kept: close() sees it there.
        session = ReadySession()
        api = self.api(session)
        gate = api._state_lock = PausesAfter(api._state_lock, 3)

        def ask():
            gate.thread = threading.current_thread()
            return api.call("run.list")

        calling, _ = self.start(ask)
        self.assertTrue(gate.paused.wait(WATCHDOG_S))
        try:
            self.close_at_once(api)
            self.assertTrue(session.closed)
        finally:
            gate.go.set()
            self.finish(calling)
        self.assertIsNone(api._session)
        self.assertEqual(len(self.opened), 1)


if __name__ == "__main__":
    unittest.main()
