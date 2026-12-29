"""Regression tests for turnlog transitions under failing hashes, locked-region GC and retained tracebacks."""

from __future__ import annotations

import gc
import shutil
import sys
import tempfile
import threading
import time
import unittest
import weakref
from pathlib import Path
from unittest import mock

from recursion_core.events import hooks
from recursion_core.events import turnlog as events_turnlog

_NEED_LOCK = unittest.skipIf(
    events_turnlog.fcntl is None and events_turnlog.msvcrt is None,
    "needs POSIX fcntl or Windows msvcrt file locking",
)
_WAIT = 10.0


class _WeakHooks:
    """Minimal weak-referenceable hooks stand-in."""


class _ArmedHashHooks:
    """Count ``__hash__`` calls on the arming thread and raise once from the Nth of them."""

    def __init__(self) -> None:
        self.calls, self.fail_at, self.thread = 0, None, None

    def arm(self, nth: int | None) -> None:
        self.calls, self.fail_at, self.thread = 0, nth, threading.current_thread()

    def __hash__(self) -> int:
        if threading.current_thread() is self.thread:
            self.calls += 1
            if self.calls == self.fail_at:
                raise RuntimeError("transient hash error")
        return object.__hash__(self)


class _IdleLog:
    """Synthetic TurnLog without a writer."""

    def __init__(self) -> None:
        self.close_calls = 0

    def close(self) -> None:
        self.close_calls += 1


def _capture(err: list[BaseException], fn) -> None:
    try:
        fn()
    except BaseException as exc:
        err.append(exc)


class _TransitionCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="events-hooks-edge-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _start(self, fn) -> tuple[threading.Thread, list[BaseException]]:
        err: list[BaseException] = []
        thread = threading.Thread(target=_capture, args=(err, fn), daemon=True)
        thread.start()
        return thread, err

    def _run_thread(self, fn, msg: str) -> list[BaseException]:
        thread, err = self._start(fn)
        thread.join(timeout=_WAIT)
        self.assertFalse(thread.is_alive(), msg)
        return err

    def _wait_until(self, predicate, msg: str) -> None:
        deadline = time.monotonic() + _WAIT
        while not predicate():
            self.assertLess(time.monotonic(), deadline, msg)
            time.sleep(0.005)

    def _append_with_callback(self, log, on_settle) -> tuple[threading.Thread, list[BaseException]]:
        """Append from a helper thread; ``on_settle`` then runs on the real TurnLog writer thread."""
        ticket = events_turnlog.EffectTicket(on_settle=on_settle)
        return self._start(lambda: hooks.append_flight_turn(
            log, turn_id="turn-1", kind="effect", payload={"op": "write"}, ticket=ticket))


class HashFailureTests(_TransitionCase):
    def _unbind_with_reentrant_writer(self, name: str, fail_at: int | None) -> tuple[int, list[BaseException]]:
        """Unbind a real log whose writer re-enters ``unbind_turnlog``; return hash calls and unbind errors."""
        owner = _ArmedHashHooks()
        log = hooks.bind_turnlog(owner, self.tmp, filename=name)
        in_callback, reenter, writer_err = threading.Event(), threading.Event(), []
        calls: list[int] = []

        def on_settle(_seq: int) -> None:
            in_callback.set()
            reenter.wait(timeout=_WAIT)
            if calls:
                _capture(writer_err, lambda: hooks.unbind_turnlog(owner))

        real_close = events_turnlog.TurnLog.close

        def close(handle) -> None:  # Re-enter only once teardown has begun, then run the real join.
            calls.append(owner.calls)
            reenter.set()
            real_close(handle)

        appender, append_err = self._append_with_callback(log, on_settle)
        self.assertTrue(in_callback.wait(timeout=_WAIT))

        def unbind() -> None:
            owner.arm(fail_at)
            hooks.unbind_turnlog(owner)

        with mock.patch.object(events_turnlog.TurnLog, "close", close):
            err = self._run_thread(unbind, f"unbind deadlocked (hash call {fail_at})")
        reenter.set()
        appender.join(timeout=_WAIT)
        self.assertFalse(appender.is_alive())
        self.assertEqual((append_err, writer_err), ([], []))
        self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)
        if hooks.turnlog_of(owner) is not None:  # Refused before teardown: the binding must stay usable.
            self.assertFalse(log._closed)
            hooks.unbind_turnlog(owner)
        self._wait_until(lambda: log._closed, "log never shut down")
        self.assertFalse(log._writer.is_alive())
        return (calls[0] if calls else 0), err

    @_NEED_LOCK
    def test_one_shot_hash_failure_at_any_point_never_deadlocks_real_close(self) -> None:
        before = events_turnlog.open_handles()
        hashes_before_close, err = self._unbind_with_reentrant_writer("clean.tbw1.sqlite3", None)
        self.assertEqual(err, [])
        self.assertGreater(hashes_before_close, 0)
        # The call right after the clean run's last one is where a hash-based marker lookup would fail.
        for nth in range(1, hashes_before_close + 3):
            with self.subTest(hash_call=nth):
                _, err = self._unbind_with_reentrant_writer(f"hash_{nth}.tbw1.sqlite3", nth)
                self.assertTrue(all(str(exc) == "transient hash error" for exc in err), err)
        gc.collect()
        self._wait_until(lambda: events_turnlog.open_handles() == before, "leaked SQLite handles")

    def test_marker_registration_never_hashes_hooks(self) -> None:
        owner, log = _ArmedHashHooks(), _IdleLog()
        seen: list[tuple[int, list]] = []

        def body(claimed, slot) -> None:
            with hooks._TURNLOG_LOCK:
                hooks._claim_turnlog_slot_locked(owner, claimed, slot)
            owner.arm(1)
            with hooks._ClosingHandle(owner, log):
                seen.append((owner.calls, list(claimed[0][1])))
            seen.append((owner.calls, list(claimed[0][1])))
            owner.arm(None)

        hooks._run_transition(owner, body)
        self.assertEqual(seen, [(0, [(log,)]), (0, [])])
        self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)


class LockedRegionFinalizerTests(_TransitionCase):
    def _unwedge(self) -> None:
        """Release a module lock stranded by a deadlocked helper so only this test fails."""
        if hooks._TURNLOG_LOCK.locked():
            hooks._TURNLOG_LOCK.release()

    @_NEED_LOCK
    def test_abandoned_owner_collected_in_locked_region_hands_off_real_close(self) -> None:
        before = events_turnlog.open_handles()
        owners = [_WeakHooks()]
        owner_ref = weakref.ref(owners[0])
        log = hooks.bind_turnlog(owners[0], self.tmp, filename="gc.tbw1.sqlite3")
        in_callback, query, writer_saw = threading.Event(), threading.Event(), []

        def on_settle(_seq: int) -> None:
            in_callback.set()
            query.wait(timeout=_WAIT)
            writer_saw.append(hooks.turnlog_of(other))  # Needs _TURNLOG_LOCK, held by the collecting thread.

        def tracer(frame, event, _arg):  # Interrupt as __enter__ returns: the with body and __exit__ never run.
            if (event == "return" and frame.f_code.co_name == "__enter__"
                    and frame.f_back.f_code is hooks._close_candidate.__code__):
                raise KeyboardInterrupt("abandoned after __enter__")
            return tracer

        def abandon() -> None:
            owner = owners.pop()
            sys.settrace(tracer)
            try:
                hooks.unbind_turnlog(owner)
            except KeyboardInterrupt as exc:
                kept = exc  # noqa: F841 -- frame -> kept -> traceback -> frame: only cyclic GC frees this
            finally:
                sys.settrace(None)

        def collect_in_locked_region() -> None:
            with hooks._TURNLOG_LOCK:
                query.set()
                gc.collect()
                self.assertIsNone(owner_ref())
                self.assertFalse(log._closed)

        other = _WeakHooks()
        appender, append_err = self._append_with_callback(log, on_settle)
        self.assertTrue(in_callback.wait(timeout=_WAIT))
        self.addCleanup(gc.enable)
        gc.disable()
        abandon()
        self.assertIsNotNone(owner_ref(), "only the traceback cycle may keep the owner alive")
        self.addCleanup(self._unwedge)
        self.assertEqual(self._run_thread(collect_in_locked_region, "finalizer deadlocked on _TURNLOG_LOCK"), [])
        self._wait_until(lambda: log._closed, "reaper never shut the log down")
        appender.join(timeout=_WAIT)
        self.assertFalse(appender.is_alive())
        self.assertEqual((append_err, writer_saw), ([], [None]))
        self.assertFalse(log._writer.is_alive())
        self.assertEqual(events_turnlog.open_handles(), before)

    def test_finalizer_stays_synchronous_unless_lock_is_held(self) -> None:
        idle, queued, queue = _IdleLog(), _IdleLog(), mock.Mock()
        closer_threads: list[threading.Thread] = []
        idle.close = lambda: closer_threads.append(threading.current_thread())
        flag = [False]
        hooks._close_turnlog_quietly(idle, queue, flag)
        self.assertEqual((closer_threads, flag), ([threading.current_thread()], [True]))
        queue.put.assert_not_called()
        self.assertFalse(hooks._TURNLOG_LOCK.locked())

        flag = [False]
        with hooks._TURNLOG_LOCK:
            hooks._close_turnlog_quietly(queued, queue, flag)
            self.assertTrue(hooks._TURNLOG_LOCK.locked())
        self.assertEqual((queued.close_calls, flag), (0, [False]))
        queue.put.assert_called_once_with((queued, flag))
        for _ in range(2):  # A duplicate hand-off must not shut the log down twice.
            hooks._reap_turnlog_item(queue.put.call_args.args[0])
        self.assertEqual((queued.close_calls, flag), (1, [True]))


class RetainedTracebackTests(_TransitionCase):
    def _interrupt_every_release(self, op) -> KeyboardInterrupt:
        """Run ``op`` with both release attempts interrupted; return the exception with its traceback."""
        with mock.patch.object(hooks, "_release_turnlog_slot_locked", side_effect=KeyboardInterrupt("release")) as rel:
            try:
                op()
            except KeyboardInterrupt as exc:
                self.assertEqual(rel.call_count, 2)
                return exc
        raise AssertionError("release was not interrupted")

    def test_retained_double_interrupt_never_strands_competing_threads(self) -> None:
        first, second, third = _IdleLog(), _IdleLog(), _IdleLog()
        owner = _WeakHooks()
        retained: list[BaseException] = []
        with mock.patch.object(hooks, "open_turnlog", side_effect=(first, second, third)):
            retained.append(self._interrupt_every_release(lambda: hooks.bind_turnlog(owner, self.tmp)))
            self.assertEqual(self._run_thread(
                lambda: hooks.bind_turnlog(owner, self.tmp, filename="b.tbw1.sqlite3", replace=True),
                "bind stranded by a retained bind traceback"), [])
            self.assertIs(hooks.turnlog_of(owner), second)

            retained.append(self._interrupt_every_release(lambda: hooks.unbind_turnlog(owner)))
            self.assertEqual(self._run_thread(
                lambda: hooks.bind_turnlog(owner, self.tmp), "bind stranded by a retained unbind traceback"), [])
            self.assertEqual(self._run_thread(
                lambda: hooks.unbind_turnlog(owner), "unbind stranded by a retained unbind traceback"), [])
        self.assertEqual([log.close_calls for log in (first, second, third)], [1, 1, 1])
        self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)
        # The exceptions stayed alive, tracebacks included, until every competing operation had finished.
        for exc in retained:
            names, tb = [], exc.__traceback__
            while tb is not None:
                names.append(tb.tb_frame.f_code.co_name)
                tb = tb.tb_next
            self.assertIn("_run_transition", names)

    def test_retained_interrupt_wakes_an_already_parked_waiter(self) -> None:
        owner, parked, retained, log = _WeakHooks(), threading.Event(), [], _IdleLog()
        waiters: list[tuple[threading.Thread, list[BaseException]]] = []
        real_wait = hooks._TURNLOG_COND.wait

        def tracked_wait(timeout=None):
            parked.set()
            return real_wait(timeout)

        def close() -> None:
            waiters.append(self._start(lambda: hooks.turnlog_of(owner) or hooks.unbind_turnlog(owner)))
            self.assertTrue(parked.wait(timeout=_WAIT))

        log.close = close
        with mock.patch.object(hooks, "open_turnlog", return_value=log), \
                mock.patch.object(hooks._TURNLOG_COND, "wait", side_effect=tracked_wait):
            hooks.bind_turnlog(owner, self.tmp)
            real_release, me = hooks._release_turnlog_slot_locked, threading.current_thread()

            def release(*args) -> None:  # Only the owning thread is interrupted; the waiter releases normally.
                if threading.current_thread() is me:
                    raise KeyboardInterrupt("release")
                real_release(*args)

            with mock.patch.object(hooks, "_release_turnlog_slot_locked", side_effect=release):
                try:
                    hooks.unbind_turnlog(owner)
                except KeyboardInterrupt as exc:
                    retained.append(exc)
                thread, err = waiters[0]
                thread.join(timeout=_WAIT)
                self.assertFalse(thread.is_alive(), "parked waiter stranded by a retained traceback")
        self.assertEqual((err, len(retained), len(waiters)), ([], 1, 1))
        self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)

    def test_running_transition_is_never_reclaimed_early(self) -> None:
        owner, closing, finish, log = _WeakHooks(), threading.Event(), threading.Event(), _IdleLog()

        def close() -> None:
            closing.set()
            finish.wait(timeout=_WAIT)

        log.close = close
        with mock.patch.object(hooks, "open_turnlog", return_value=log):
            hooks.bind_turnlog(owner, self.tmp)
        holder, holder_err = self._start(lambda: hooks.unbind_turnlog(owner))
        self.assertTrue(closing.wait(timeout=_WAIT))
        token = hooks._TURNLOG_INFLIGHT[owner]
        rival, rival_err = self._start(lambda: hooks.unbind_turnlog(owner))
        for _ in range(5):
            gc.collect()
            rival.join(timeout=0.06)  # Longer than one bounded waiter recheck.
            self.assertTrue(rival.is_alive(), "competitor stole a running transition")
            self.assertIs(hooks._TURNLOG_INFLIGHT.get(owner), token)
        finish.set()
        for thread in (holder, rival):
            thread.join(timeout=_WAIT)
            self.assertFalse(thread.is_alive())
        self.assertEqual((holder_err, rival_err), ([], []))
        self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402,F401

if __name__ == "__main__":
    unittest.main()
