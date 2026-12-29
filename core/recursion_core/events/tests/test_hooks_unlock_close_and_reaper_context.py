"""Regression tests for lock-free turnlog close and clean reaper context isolation."""

from __future__ import annotations

import contextvars
import gc
import inspect
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import weakref
from pathlib import Path
from unittest import mock

from recursion_core.events import db as events_db
from recursion_core.events import hooks
from recursion_core.events import turnlog as events_turnlog

_NEED_LOCK = unittest.skipIf(
    events_turnlog.fcntl is None and events_turnlog.msvcrt is None, "needs POSIX fcntl or Windows msvcrt file locking")


class _WeakHooks:
    """Minimal weak-referenceable hooks stand-in."""


class _CoordinatedTurnLog:
    """Synthetic TurnLog whose close() joins a writer running a settlement callback."""

    def __init__(self, path: str, *, on_settle=None, fail_close: bool = False, k: int = 9, threshold: int = 4096) -> None:
        self._path, self._k, self._threshold = path, k, threshold
        self._fail_close, self._on_settle, self.close_calls = fail_close, on_settle, 0
        self.close_entered, self.writer_done, self._start_close = threading.Event(), threading.Event(), threading.Event()
        self._writer = threading.Thread(target=self._writer_main, name="synthetic-turnlog-writer", daemon=True)
        self._writer.start()

    def _writer_main(self) -> None:
        self._start_close.wait(timeout=5.0)
        try:
            if self._on_settle is not None:
                self._on_settle()
        finally:
            self.writer_done.set()

    def close(self) -> None:
        self.close_calls += 1
        self.close_entered.set()
        self._start_close.set()
        self._writer.join(timeout=5.0)
        if self._writer.is_alive():
            raise TimeoutError("writer deadlocked during close")
        if self._fail_close:
            raise RuntimeError("close refused")


class TurnlogUnlockCloseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="events-hooks-unlock-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._last_trace_hits = 0

    def _p(self, name: str) -> str:
        return os.path.join(str(self.tmp), name)

    def _patch_pool(self, pool: dict):
        return mock.patch.object(hooks, "open_turnlog", side_effect=lambda _d, **kw: next(pool[kw["filename"]]))

    def _run_thread(self, fn, msg: str, timeout: float = 5.0) -> list[BaseException]:
        err: list[BaseException] = []
        t = threading.Thread(target=self._capture, args=(err, fn), daemon=True)
        t.start()
        t.join(timeout=timeout)
        self.assertFalse(t.is_alive(), msg)
        return err

    def _find_line(self, fn, needle: str) -> int:
        lines, start = inspect.getsourcelines(fn)
        for offset, text in enumerate(lines):
            if needle in text:
                return start + offset
        raise AssertionError(f"{needle!r} not found in {fn.__name__}")

    def _trace_interrupt(self, target_line: int, op, *, count: int = 1) -> None:
        hooks_file = os.path.normcase(os.path.abspath(hooks.__file__))
        fired = [0]

        def tracer(frame, event, _arg):
            if (event == "line" and fired[0] < count and frame.f_lineno == target_line
                    and os.path.normcase(os.path.abspath(frame.f_code.co_filename)) == hooks_file):
                fired[0] += 1
                raise KeyboardInterrupt(f"injected at line {target_line}")
            return tracer

        sys.settrace(tracer)
        try:
            op()
        finally:
            sys.settrace(None)
            self._last_trace_hits = fired[0]

    def test_unbind_and_replacements_do_not_deadlock_when_settlement_queries_or_binds(self) -> None:
        for mode in ("unbind", "replace_same_path", "replace_diff_path"):
            with self.subTest(mode=mode):
                owner, other = _WeakHooks(), _WeakHooks()
                fa, fb, fo = f"{mode}_a.tbw1.sqlite3", f"{mode}_b.tbw1.sqlite3", f"{mode}_other.tbw1.sqlite3"
                observed: dict[str, object] = {}

                def settle_cb() -> None:
                    observed["lock_held"] = hooks._TURNLOG_LOCK.locked()
                    observed["owner_lookup"] = hooks.turnlog_of(owner)
                    bound_other = hooks.bind_turnlog(other, self.tmp, filename=fo)
                    observed["other_bound"] = bound_other is hooks.turnlog_of(other)
                    hooks.unbind_turnlog(other)
                    observed["other_unbound"] = hooks.turnlog_of(other) is None
                    if mode == "unbind":
                        hooks.unbind_turnlog(owner)

                first = _CoordinatedTurnLog(self._p(fa), on_settle=settle_cb)
                other_log = _CoordinatedTurnLog(self._p(fo))
                second = _CoordinatedTurnLog(self._p(fa if mode == "replace_same_path" else fb))
                with self._patch_pool({fa: iter((first, second)), fb: iter((second,)), fo: iter((other_log,))}):
                    self.assertIs(hooks.bind_turnlog(owner, self.tmp, filename=fa), first)

                    def run_op() -> None:
                        if mode == "unbind":
                            hooks.unbind_turnlog(owner)
                        else:
                            hooks.bind_turnlog(owner, self.tmp, filename=(fa if mode == "replace_same_path" else fb), replace=True)

                    self.assertEqual(self._run_thread(run_op, f"{mode} deadlocked"), [])
                    self.assertTrue(first.writer_done.is_set())
                    self.assertEqual((observed["lock_held"], observed["other_bound"], observed["other_unbound"]), (False, True, True))
                    self.assertEqual((first.close_calls, other_log.close_calls), (1, 1))
                    if mode == "unbind":
                        self.assertEqual((observed["owner_lookup"], hooks.turnlog_of(owner)), (None, None))
                    else:
                        self.assertIs(observed["owner_lookup"], None if mode == "replace_same_path" else second)
                        self.assertIs(hooks.turnlog_of(owner), second)
                        hooks.unbind_turnlog(owner)
                        self.assertEqual(second.close_calls, 1)

                del owner, other
                gc.collect()
                self.assertEqual((first.close_calls, other_log.close_calls), (1, 1))
                if mode != "unbind":
                    self.assertEqual(second.close_calls, 1)

    def test_failed_close_restores_binding_for_unbind_and_both_replacements(self) -> None:
        for mode in ("unbind", "replace_same_path", "replace_diff_path"):
            with self.subTest(mode=mode):
                owner = _WeakHooks()
                fa, fb = f"fail_{mode}_a.tbw1.sqlite3", f"fail_{mode}_b.tbw1.sqlite3"
                stubborn, replacement = _CoordinatedTurnLog(self._p(fa), fail_close=True), _CoordinatedTurnLog(self._p(fb))
                with self._patch_pool({fa: iter((stubborn,)), fb: iter((replacement,))}):
                    hooks.bind_turnlog(owner, self.tmp, filename=fa)
                    with self.assertRaisesRegex(RuntimeError, "close refused"):
                        if mode == "unbind":
                            hooks.unbind_turnlog(owner)
                        elif mode == "replace_same_path":
                            hooks.bind_turnlog(owner, self.tmp, filename=fa, replace=True)
                        else:
                            hooks.bind_turnlog(owner, self.tmp, filename=fb, replace=True)
                    self.assertIs(hooks.turnlog_of(owner), stubborn)
                    if mode == "replace_diff_path":
                        self.assertEqual(replacement.close_calls, 1)
                    stubborn._fail_close = False
                    hooks.unbind_turnlog(owner)
                    self.assertIsNone(hooks.turnlog_of(owner))
                    self.assertEqual(stubborn.close_calls, 2)

    @_NEED_LOCK
    def test_real_turnlog_effect_ticket_settlement_during_unbind_never_deadlocks(self) -> None:
        if events_db.sqlite_wal_affected(sqlite3.sqlite_version):
            self.skipTest(f"SQLite {sqlite3.sqlite_version} affected by WAL bug")
        before = events_turnlog.open_handles()
        owner, other = _WeakHooks(), _WeakHooks()
        in_cb, release_cb = threading.Event(), threading.Event()
        seen: dict[str, object] = {}

        def on_settle(seq: int) -> None:
            in_cb.set()
            release_cb.wait(timeout=5.0)
            seen["seq"], seen["owner_during_unbind"] = seq, hooks.turnlog_of(owner)
            extra = hooks.bind_turnlog(other, self.tmp, filename="real_cb_other.tbw1.sqlite3")
            seen["extra_ok"] = extra is hooks.turnlog_of(other)
            hooks.unbind_turnlog(other)

        log_h = hooks.bind_turnlog(owner, self.tmp, filename="real_settle.tbw1.sqlite3")
        self.addCleanup(hooks.unbind_turnlog, owner)
        self.addCleanup(hooks.unbind_turnlog, other)
        ticket = events_turnlog.EffectTicket(on_settle=on_settle)
        append_err: list[BaseException] = []
        t_app = threading.Thread(target=self._capture, args=(append_err, lambda: hooks.append_flight_turn(
            log_h, turn_id="turn-effect-1", kind="effect", payload={"op": "write"}, ticket=ticket)))
        t_app.start()
        self.assertTrue(in_cb.wait(timeout=5.0), f"settlement callback never entered (append_err={append_err!r})")
        unbind_err: list[BaseException] = []
        t_unbind = threading.Thread(target=lambda: self._capture(unbind_err, lambda: hooks.unbind_turnlog(owner)))
        t_unbind.start()
        deadline = time.monotonic() + 5.0
        while hooks.turnlog_of(owner) is not None and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIsNone(hooks.turnlog_of(owner))
        release_cb.set()
        t_unbind.join(timeout=5.0)
        t_app.join(timeout=5.0)
        self.assertFalse(t_unbind.is_alive(), "unbind_turnlog deadlocked waiting on settlement callback")
        self.assertFalse(t_app.is_alive(), "append_flight_turn hung")
        self.assertEqual((unbind_err, append_err), ([], []))
        self.assertTrue(ticket.wait(timeout=5.0))
        self.assertIsNone(ticket.error)
        self.assertEqual((seen.get("seq"), seen.get("owner_during_unbind"), seen.get("extra_ok")), (1, None, True))
        self.assertEqual(events_turnlog.open_handles(), before)

    @staticmethod
    def _capture(err: list[BaseException], fn) -> None:
        try:
            fn()
        except BaseException as exc:
            err.append(exc)

    def test_reentrant_bind_from_writer_during_unbind_never_deadlocks(self) -> None:
        owner = _WeakHooks()
        f1, f2 = "re_1.tbw1.sqlite3", "re_2.tbw1.sqlite3"
        rebound_box: list[object] = []
        first = _CoordinatedTurnLog(self._p(f1), on_settle=lambda: rebound_box.append(hooks.bind_turnlog(owner, self.tmp, filename=f2)))
        second = _CoordinatedTurnLog(self._p(f2))
        with self._patch_pool({f1: iter((first,)), f2: iter((second,))}):
            hooks.bind_turnlog(owner, self.tmp, filename=f1)
            hooks.unbind_turnlog(owner)
            self.assertEqual((first.close_calls, rebound_box), (1, [second]))
            self.assertIs(hooks.turnlog_of(owner), second)
            hooks.unbind_turnlog(owner)
            self.assertEqual(second.close_calls, 1)
            self.assertIsNone(hooks.turnlog_of(owner))

    def test_slot_released_on_same_path_oserror_and_detach_base_exception(self) -> None:
        # S1: OSError from _same_turnlog_path during replace must release the claimed slot.
        owner_s1 = _WeakHooks()
        p1 = os.path.join(str(self.tmp), "slot_s1.tbw1.sqlite3")
        first_s1 = _CoordinatedTurnLog(p1)
        with mock.patch.object(hooks, "open_turnlog", return_value=first_s1):
            self.assertIs(hooks.bind_turnlog(owner_s1, self.tmp, filename=os.path.basename(p1)), first_s1)
            with mock.patch.object(hooks, "_same_turnlog_path", side_effect=OSError("winerror 1231")):
                with self.assertRaisesRegex(OSError, "winerror 1231"):
                    hooks.bind_turnlog(owner_s1, self.tmp, filename=os.path.basename(p1), replace=True)
            self.assertNotIn(owner_s1, hooks._TURNLOG_INFLIGHT)
            self.assertIs(hooks.turnlog_of(owner_s1), first_s1)

            self.assertEqual(
                self._run_thread(lambda: hooks.unbind_turnlog(owner_s1), "concurrent unbind hung after same_path OSError"), [])
            self.assertNotIn(owner_s1, hooks._TURNLOG_INFLIGHT)
            self.assertIsNone(hooks.turnlog_of(owner_s1))
            self.assertEqual(first_s1.close_calls, 1)

        # S2: BaseException (KeyboardInterrupt) during unbind detach() must still release the slot.
        owner_s2 = _WeakHooks()
        p2a = os.path.join(str(self.tmp), "slot_s2_a.tbw1.sqlite3")
        p2b = os.path.join(str(self.tmp), "slot_s2_b.tbw1.sqlite3")
        first_s2, second_s2 = _CoordinatedTurnLog(p2a), _CoordinatedTurnLog(p2b)
        pool_s2 = {os.path.basename(p2a): iter((first_s2,)), os.path.basename(p2b): iter((second_s2,))}
        created_fin: list[weakref.finalize] = []

        class _InterruptingFinalize(weakref.finalize):
            def __init__(self, *args, **kwargs) -> None:
                super().__init__(*args, **kwargs)
                self._failed_once = False
                created_fin.append(self)

            def detach(self):
                if not self._failed_once:
                    self._failed_once = True
                    raise KeyboardInterrupt("simulated interrupt during detach")
                return super().detach()

        with mock.patch.object(hooks, "open_turnlog", side_effect=lambda _d, **kw: next(pool_s2[kw["filename"]])):
            with mock.patch.object(hooks.weakref, "finalize", _InterruptingFinalize):
                self.assertIs(hooks.bind_turnlog(owner_s2, self.tmp, filename=os.path.basename(p2a)), first_s2)
            with self.assertRaises(KeyboardInterrupt):
                hooks.unbind_turnlog(owner_s2)
            self.assertNotIn(owner_s2, hooks._TURNLOG_INFLIGHT)
            self.assertIsNone(hooks.turnlog_of(owner_s2))
            self.assertEqual(first_s2.close_calls, 1)
            self.assertTrue(created_fin[0].alive)

            def run_bind_unbind() -> None:
                bound = hooks.bind_turnlog(owner_s2, self.tmp, filename=os.path.basename(p2b))
                if bound is not second_s2:
                    raise AssertionError(f"unexpected handle: {bound!r}")
                hooks.unbind_turnlog(owner_s2)

            self.assertEqual(self._run_thread(run_bind_unbind, "concurrent bind_turnlog hung after detach KeyboardInterrupt"), [])
            self.assertNotIn(owner_s2, hooks._TURNLOG_INFLIGHT)
            self.assertIsNone(hooks.turnlog_of(owner_s2))
            self.assertEqual(second_s2.close_calls, 1)
        # Even without manual detach(), GC firing the interrupted finalizer must not double-close first_s2.
        del owner_s2
        gc.collect()
        self.assertEqual(first_s2.close_calls, 1)

    def test_nested_writer_reentrancy_never_deadlocks(self) -> None:
        # Case 1: outer diff-path A->B, A writer unbinds B, B writer binds C.
        owner = _WeakHooks()
        fa, fb, fc = "nest_a.tbw1.sqlite3", "nest_b.tbw1.sqlite3", "nest_c.tbw1.sqlite3"
        c_handle, b_bound = _CoordinatedTurnLog(self._p(fc)), []
        b_handle = _CoordinatedTurnLog(self._p(fb), on_settle=lambda: b_bound.append(hooks.bind_turnlog(owner, self.tmp, filename=fc)))
        a_handle = _CoordinatedTurnLog(self._p(fa), on_settle=lambda: hooks.unbind_turnlog(owner))
        with self._patch_pool({fa: iter((a_handle,)), fb: iter((b_handle,)), fc: iter((c_handle,))}):
            self.assertIs(hooks.bind_turnlog(owner, self.tmp, filename=fa), a_handle)
            out: list[object] = []
            self.assertEqual(self._run_thread(
                lambda: out.append(hooks.bind_turnlog(owner, self.tmp, filename=fb, replace=True)),
                "nested A->B->C writer reentrancy deadlocked"), [])
            self.assertEqual((b_bound, out), ([c_handle], [c_handle]))
            self.assertIs(hooks.turnlog_of(owner), c_handle)
            self.assertEqual((a_handle.close_calls, b_handle.close_calls, c_handle.close_calls), (1, 1, 0))
            hooks.unbind_turnlog(owner)
            self.assertEqual(c_handle.close_calls, 1)

        # Case 2: same-path displaced teardown B writer reentrantly binds C without deadlocking.
        owner2 = _WeakHooks()
        f2a, f2b, f2c = "disp_a.tbw1.sqlite3", "disp_b.tbw1.sqlite3", "disp_c.tbw1.sqlite3"
        c2 = _CoordinatedTurnLog(self._p(f2c))
        b2 = _CoordinatedTurnLog(self._p(f2b), on_settle=lambda: hooks.bind_turnlog(owner2, self.tmp, filename=f2c, replace=True))
        a2_first = _CoordinatedTurnLog(self._p(f2a), on_settle=lambda: hooks.bind_turnlog(owner2, self.tmp, filename=f2b))
        a2_second = _CoordinatedTurnLog(self._p(f2a))
        with self._patch_pool({f2a: iter((a2_first, a2_second)), f2b: iter((b2,)), f2c: iter((c2,))}):
            hooks.bind_turnlog(owner2, self.tmp, filename=f2a)
            self.assertIs(hooks.bind_turnlog(owner2, self.tmp, filename=f2a, replace=True), c2)
            self.assertIs(hooks.turnlog_of(owner2), c2)
            self.assertEqual((a2_first.close_calls, b2.close_calls, a2_second.close_calls, c2.close_calls), (1, 1, 1, 0))
            hooks.unbind_turnlog(owner2)
            self.assertEqual(c2.close_calls, 1)

        # Case 3: diff-path rollback closes B whose writer reentrantly queries A cleanly.
        owner3 = _WeakHooks()
        f3a, f3b, rb_seen = "rb_a.tbw1.sqlite3", "rb_b.tbw1.sqlite3", []
        a3 = _CoordinatedTurnLog(self._p(f3a), fail_close=True)
        b3 = _CoordinatedTurnLog(self._p(f3b), on_settle=lambda: rb_seen.append(hooks.turnlog_of(owner3)))
        with self._patch_pool({f3a: iter((a3,)), f3b: iter((b3,))}):
            hooks.bind_turnlog(owner3, self.tmp, filename=f3a)
            with self.assertRaisesRegex(RuntimeError, "close refused"):
                hooks.bind_turnlog(owner3, self.tmp, filename=f3b, replace=True)
            self.assertEqual((rb_seen, b3.close_calls), ([a3], 1))
            self.assertIs(hooks.turnlog_of(owner3), a3)
            a3._fail_close = False
            hooks.unbind_turnlog(owner3)
            self.assertEqual(a3.close_calls, 2)

    def test_settrace_interrupts_and_rollback_hash_error_release_slot_and_wake_waiter(self) -> None:
        def run_one_shot(target_line: int, op) -> None:
            with self.assertRaises(KeyboardInterrupt):
                self._trace_interrupt(target_line, op)

        # Interrupt right before _close_entry in unbind_turnlog, and before notify_all() with an active waiter.
        unbind_line = self._find_line(hooks.unbind_turnlog, "_close_entry(hooks, entry)")
        notify_line = self._find_line(hooks._release_turnlog_slot_locked, "_TURNLOG_COND.notify_all()")

        owner = _WeakHooks()
        p1 = os.path.join(str(self.tmp), "trace_u.tbw1.sqlite3")
        h1 = _CoordinatedTurnLog(p1)
        with mock.patch.object(hooks, "open_turnlog", return_value=h1):
            hooks.bind_turnlog(owner, self.tmp, filename=os.path.basename(p1))
            run_one_shot(unbind_line, lambda: hooks.unbind_turnlog(owner))
            self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)
            self.assertIs(hooks.turnlog_of(owner), h1)
            self.assertEqual(h1.close_calls, 0)

            waiter_entered, waiter_done = threading.Event(), threading.Event()
            waiter_err: list[BaseException] = []
            real_wait = hooks._TURNLOG_COND.wait

            def notify_wait(*args, **kwargs):
                waiter_entered.set()
                return real_wait(*args, **kwargs)

            h1._on_settle = lambda: self.assertTrue(waiter_entered.wait(timeout=5.0))

            def run_waiter() -> None:
                self._capture(waiter_err, lambda: hooks.unbind_turnlog(owner))
                waiter_done.set()

            waiter = threading.Thread(target=run_waiter, daemon=True)
            with mock.patch.object(hooks._TURNLOG_COND, "wait", side_effect=notify_wait):
                helper = threading.Thread(
                    target=lambda: (self.assertTrue(h1.close_entered.wait(timeout=5.0)), waiter.start()), daemon=True)
                helper.start()
                try:
                    run_one_shot(notify_line, lambda: hooks.unbind_turnlog(owner))
                finally:
                    helper.join(timeout=5.0)
                self.assertTrue(waiter_done.wait(timeout=5.0), "waiter stayed asleep after interrupted notify_all")
                waiter.join(timeout=5.0)
            self.assertEqual(waiter_err, [])
            self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)
            self.assertIsNone(hooks.turnlog_of(owner))
            self.assertEqual(h1.close_calls, 1)

        class _FlakyHashHooks:
            def __init__(self) -> None:
                self.fail_next = False

            def __hash__(self) -> int:
                if self.fail_next:
                    self.fail_next = False
                    raise RuntimeError("transient hash error")
                return object.__hash__(self)

        flaky = _FlakyHashHooks()
        p2 = os.path.join(str(self.tmp), "flaky_hash.tbw1.sqlite3")
        h2 = _CoordinatedTurnLog(p2, fail_close=True, on_settle=lambda: setattr(flaky, "fail_next", True))
        with mock.patch.object(hooks, "open_turnlog", return_value=h2):
            hooks.bind_turnlog(flaky, self.tmp, filename=os.path.basename(p2))
            with self.assertRaisesRegex(RuntimeError, "transient hash error"):
                hooks.unbind_turnlog(flaky)
            self.assertNotIn(flaky, hooks._TURNLOG_INFLIGHT)
            h2._fail_close, h2._on_settle = False, None
            h2.close()

    def test_interrupted_publication_restores_prior_binding_before_disposing_candidate(self) -> None:
        pub_after_line = self._find_line(hooks._open_and_publish_turnlog, "if existing_winner is not None:")
        owner = _WeakHooks()
        p_a, p_b = os.path.join(str(self.tmp), "pub_a.tbw1.sqlite3"), os.path.join(str(self.tmp), "pub_b.tbw1.sqlite3")
        a_log, b_log = _CoordinatedTurnLog(p_a), _CoordinatedTurnLog(p_b)
        pool = {os.path.basename(p_a): iter((a_log,)), os.path.basename(p_b): iter((b_log,))}
        with mock.patch.object(hooks, "open_turnlog", side_effect=lambda _d, **kw: next(pool[kw["filename"]])):
            self.assertIs(hooks.bind_turnlog(owner, self.tmp, filename=os.path.basename(p_a)), a_log)
            with self.assertRaises(KeyboardInterrupt):
                self._trace_interrupt(
                    pub_after_line, lambda: hooks.bind_turnlog(owner, self.tmp, filename=os.path.basename(p_b), replace=True))
            self.assertIs(hooks.turnlog_of(owner), a_log)
            self.assertEqual((a_log.close_calls, b_log.close_calls), (0, 1))
            self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)
            hooks.unbind_turnlog(owner)
            self.assertEqual(a_log.close_calls, 1)
        del owner
        gc.collect()
        self.assertEqual((a_log.close_calls, b_log.close_calls), (1, 1))

    def test_reentrant_unbind_during_retirement_refuses_closed_handle_and_failed_displaced_keeps_finalizer(self) -> None:
        owner = _WeakHooks()
        fa, fb = "sup_a.tbw1.sqlite3", "sup_b.tbw1.sqlite3"
        a_log = _CoordinatedTurnLog(self._p(fa), on_settle=lambda: hooks.unbind_turnlog(owner))
        b_log = _CoordinatedTurnLog(self._p(fb))
        with self._patch_pool({fa: iter((a_log,)), fb: iter((b_log,))}):
            hooks.bind_turnlog(owner, self.tmp, filename=fa)
            with self.assertRaisesRegex(events_turnlog.TurnLogRefusal, "turnlog_closed"):
                hooks.bind_turnlog(owner, self.tmp, filename=fb, replace=True)
            self.assertIsNone(hooks.turnlog_of(owner))
            self.assertEqual((a_log.close_calls, b_log.close_calls), (1, 1))
            self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)

        owner2 = _WeakHooks()
        f2a, f2b = "fdisp_a.tbw1.sqlite3", "fdisp_b.tbw1.sqlite3"
        b_stubborn = _CoordinatedTurnLog(self._p(f2b), fail_close=True)
        a_first = _CoordinatedTurnLog(self._p(f2a), on_settle=lambda: hooks.bind_turnlog(owner2, self.tmp, filename=f2b))
        a_second = _CoordinatedTurnLog(self._p(f2a))
        fins, real_finalize = [], weakref.finalize

        def track_finalize(*args, **kwargs):
            fins.append(real_finalize(*args, **kwargs))
            return fins[-1]

        with self._patch_pool({f2a: iter((a_first, a_second)), f2b: iter((b_stubborn,))}), \
                mock.patch.object(hooks.weakref, "finalize", side_effect=track_finalize):
            hooks.bind_turnlog(owner2, self.tmp, filename=f2a)
            self.assertIs(hooks.bind_turnlog(owner2, self.tmp, filename=f2a, replace=True), a_second)
            self.assertEqual((a_first.close_calls, b_stubborn.close_calls), (1, 1))
            self.assertEqual((fins[0].alive, fins[1].alive, fins[2].alive), (False, True, True))
            hooks.unbind_turnlog(owner2)
            self.assertEqual((a_second.close_calls, fins[2].alive, fins[1].alive), (1, False, True))
            b_stubborn._fail_close = False
        del owner2
        gc.collect()
        self.assertEqual((b_stubborn.close_calls, fins[1].alive), (2, False))

    def test_interrupted_detach_never_double_closes_on_gc_across_replacement_modes(self) -> None:
        for mode in ("replace_same_path", "replace_diff_path"):
            with self.subTest(mode=mode):
                owner = _WeakHooks()
                fa, fb = f"id_{mode}_a.tbw1.sqlite3", f"id_{mode}_b.tbw1.sqlite3"
                target = fa if mode == "replace_same_path" else fb
                first, second = _CoordinatedTurnLog(self._p(fa)), _CoordinatedTurnLog(self._p(target))
                first_fin: list[weakref.finalize] = []

                class _FailFirstDetach(weakref.finalize):
                    def __init__(self, *args, **kwargs) -> None:
                        super().__init__(*args, **kwargs)
                        self._armed = not first_fin
                        first_fin.append(self)

                    def detach(self):
                        if self._armed:
                            self._armed = False
                            raise KeyboardInterrupt("interrupted detach")
                        return super().detach()

                with self._patch_pool({fa: iter((first, second)), fb: iter((second,))}):
                    with mock.patch.object(hooks.weakref, "finalize", _FailFirstDetach):
                        hooks.bind_turnlog(owner, self.tmp, filename=fa)
                    with self.assertRaises(KeyboardInterrupt):
                        hooks.bind_turnlog(owner, self.tmp, filename=target, replace=True)
                    self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)
                    self.assertIsNone(hooks.turnlog_of(owner))
                    self.assertEqual((first.close_calls, first_fin[0].alive), (1, True))
                del owner
                gc.collect()
                self.assertEqual(first.close_calls, 1)
                if mode == "replace_diff_path":
                    self.assertEqual(second.close_calls, 1)

    @_NEED_LOCK
    def test_writer_parked_before_close_wakes_and_real_turnlog_races_do_not_deadlock(self) -> None:
        # Part A: writer parks in _TURNLOG_COND.wait BEFORE _ClosingHandle runs; notify_all must wake it.
        owner = _WeakHooks()
        p_a, p_b = os.path.join(str(self.tmp), "park_a.tbw1.sqlite3"), os.path.join(str(self.tmp), "park_b.tbw1.sqlite3")
        start_writer, writer_parked, writer_done = threading.Event(), threading.Event(), threading.Event()
        wait_results, writer_err = [], []

        class _PreStartedTurnLog:
            def __init__(self, path: str) -> None:
                self._path, self._k, self._threshold, self.close_calls = path, 9, 4096, 0
                self._writer = threading.Thread(target=self._run, name="prestarted-writer", daemon=True)
                self._writer.start()

            def _run(self) -> None:
                start_writer.wait(timeout=5.0)
                TurnlogUnlockCloseTests._capture(writer_err, lambda: hooks.unbind_turnlog(owner))
                writer_done.set()

            def close(self) -> None:
                self.close_calls += 1
                self._writer.join(timeout=5.0)
                if self._writer.is_alive():
                    raise TimeoutError("pre-parked writer deadlocked during close")

        a_log, b_log = _PreStartedTurnLog(p_a), _CoordinatedTurnLog(p_b)
        real_wait = hooks._TURNLOG_COND.wait

        def track_wait(_timeout=None):
            writer_parked.set()
            res = real_wait(5.0)
            wait_results.append(res)
            return res

        def fake_open(_d, **kw):
            if kw["filename"] == os.path.basename(p_a):
                return a_log
            start_writer.set()
            if not writer_parked.wait(timeout=5.0):
                raise AssertionError("writer never entered _TURNLOG_COND.wait before close")
            return b_log

        with mock.patch.object(hooks, "open_turnlog", side_effect=fake_open), \
                mock.patch.object(hooks._TURNLOG_COND, "wait", side_effect=track_wait):
            hooks.bind_turnlog(owner, self.tmp, filename=os.path.basename(p_a))
            with self.assertRaisesRegex(events_turnlog.TurnLogRefusal, "turnlog_closed"):
                hooks.bind_turnlog(owner, self.tmp, filename=os.path.basename(p_b), replace=True)
        self.assertTrue(writer_done.wait(timeout=5.0))
        self.assertEqual(writer_err, [])
        self.assertEqual(wait_results, [True])
        self.assertEqual((a_log.close_calls, b_log.close_calls), (1, 1))
        self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)

        # Part B: real TurnLog unbind and diff-path replace racing live on_settle callbacks.
        if events_db.sqlite_wal_affected(sqlite3.sqlite_version):
            return
        before = events_turnlog.open_handles()
        for mode in ("unbind", "diff_replace"):
            for i in range(15):
                live_owner = _WeakHooks()
                fname_a, fname_b = f"race_{mode}_{i}_a.tbw1.sqlite3", f"race_{mode}_{i}_b.tbw1.sqlite3"
                log_h = hooks.bind_turnlog(live_owner, self.tmp, filename=fname_a)
                cb_ready = threading.Event()

                def on_settle(_seq: int, o=live_owner, ev=cb_ready) -> None:
                    ev.set()
                    try:
                        hooks.unbind_turnlog(o)
                    except events_turnlog.TurnLogRefusal as exc:
                        if exc.reason != "close_from_writer_thread":
                            raise

                ticket = events_turnlog.EffectTicket(on_settle=on_settle)
                t_app = threading.Thread(target=lambda h=log_h, n=f"turn-{mode}-{i}", tk=ticket: hooks.append_flight_turn(
                    h, turn_id=n, kind="effect", payload={"i": i}, ticket=tk), daemon=True)
                t_app.start()
                self.assertTrue(cb_ready.wait(timeout=5.0))
                def run_race(m=mode, o=live_owner, fb=fname_b) -> None:
                    if m == "unbind":
                        hooks.unbind_turnlog(o)
                    else:
                        try:
                            hooks.bind_turnlog(o, self.tmp, filename=fb, replace=True)
                        except events_turnlog.TurnLogRefusal as exc:
                            if exc.reason != "turnlog_closed":
                                raise
                        finally:
                            hooks.unbind_turnlog(o)

                self.assertEqual(self._run_thread(run_race, f"real TurnLog {mode} race #{i} deadlocked"), [])
                t_app.join(timeout=5.0)
                self.assertFalse(t_app.is_alive())
                self.assertTrue(ticket.wait(timeout=5.0))
                self.assertIsNone(ticket.error)
                self.assertNotIn(live_owner, hooks._TURNLOG_INFLIGHT)
        self.assertEqual(events_turnlog.open_handles(), before)

    def test_slot_release_survives_entry_interrupt_and_dead_lease_reclamation(self) -> None:
        entry_line = hooks._release_turnlog_slot_locked.__code__.co_firstlineno + 1  # first body line, whatever its text
        owner = _WeakHooks()
        fa, fb = "ent_a.tbw1.sqlite3", "ent_b.tbw1.sqlite3"
        h_a, h_b = _CoordinatedTurnLog(self._p(fa)), _CoordinatedTurnLog(self._p(fb))
        with self._patch_pool({fa: iter((h_a,)), fb: iter((h_b,))}):
            hooks.bind_turnlog(owner, self.tmp, filename=fa)
            # Single interrupt at release entry releases via outer finally even while kept_exc.__traceback__ stays alive.
            kept_exc: BaseException | None = None
            try:
                self._trace_interrupt(entry_line, lambda: hooks.unbind_turnlog(owner), count=1)
            except KeyboardInterrupt as exc:
                kept_exc = exc
            self.assertEqual(self._last_trace_hits, 1)
            self.assertIsNotNone(kept_exc)
            self.assertIsNotNone(kept_exc.__traceback__)
            self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)
            self.assertEqual(self._run_thread(
                lambda: (hooks.bind_turnlog(owner, self.tmp, filename=fb), hooks.unbind_turnlog(owner)),
                "second thread hung after release-entry interrupt"), [])
            del kept_exc

        # Double interrupt hitting both finally blocks evicts on frame unwind via _SlotLease.
        owner2 = _WeakHooks()
        h2 = _CoordinatedTurnLog(self._p("dbl_a.tbw1.sqlite3"))
        with mock.patch.object(hooks, "open_turnlog", return_value=h2):
            hooks.bind_turnlog(owner2, self.tmp, filename="dbl_a.tbw1.sqlite3")
            caught = False
            with mock.patch.object(
                hooks, "_release_turnlog_slot_locked", side_effect=lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt("entry"))
            ) as mock_rel:
                try:
                    hooks.unbind_turnlog(owner2)
                except KeyboardInterrupt:
                    caught = True
            self.assertTrue(caught)
            self.assertEqual(mock_rel.call_count, 2)
            self.assertNotIn(owner2, hooks._TURNLOG_INFLIGHT)
            self.assertEqual(self._run_thread(lambda: hooks.unbind_turnlog(owner2), "double-interrupt stranded slot"), [])

        # Sleeping waiter wakes via bounded wait(0.05) and evicts a dead-lease token without notify_all.
        owner3 = _WeakHooks()
        live_lease = hooks._SlotLease()
        lease_ref = weakref.ref(live_lease)
        wait_entered = threading.Event()
        real_wait = hooks._TURNLOG_COND.wait

        def track_wait(*args, **kwargs):
            wait_entered.set()
            return real_wait(*args, **kwargs)

        with hooks._TURNLOG_LOCK:
            hooks._TURNLOG_INFLIGHT[owner3] = [threading.Thread(), [], lease_ref, [None]]
        err3: list[BaseException] = []
        with mock.patch.object(hooks._TURNLOG_COND, "wait", side_effect=track_wait):
            t3 = threading.Thread(target=lambda: self._capture(err3, lambda: hooks.unbind_turnlog(owner3)), daemon=True)
            t3.start()
            self.assertTrue(wait_entered.wait(timeout=5.0))
            del live_lease
            gc.collect()
            self.assertIsNone(lease_ref())
            t3.join(timeout=5.0)
            self.assertFalse(t3.is_alive(), "sleeping waiter failed to evict dead-lease token")
        self.assertEqual(err3, [])
        self.assertNotIn(owner3, hooks._TURNLOG_INFLIGHT)

    def test_abandoned_closing_handle_collected_in_locked_region_never_deadlocks(self) -> None:
        owner, handle, canaries, markers = _WeakHooks(), _CoordinatedTurnLog(self._p("gc.tbw1.sqlite3")), [], []

        def tracer(frame, event, _arg):  # Interrupt as __enter__ returns: the with body and __exit__ never run.
            if (event == "return" and frame.f_code.co_name == "__enter__"
                    and frame.f_back.f_code is hooks._close_candidate.__code__):
                markers.extend(hooks._TURNLOG_INFLIGHT[owner][1])
                raise KeyboardInterrupt("abandoned after __enter__")
            return tracer

        def abandon() -> None:
            canary = _WeakHooks()
            canaries.append(weakref.ref(canary))
            sys.settrace(tracer)
            try:
                hooks.unbind_turnlog(owner)
            except KeyboardInterrupt as exc:
                kept = exc  # noqa: F841 -- frame -> kept -> traceback -> frame: only cyclic GC frees this
            finally:
                sys.settrace(None)

        def collect_in_locked_region() -> None:
            with hooks._TURNLOG_LOCK:
                self.assertIsNotNone(canaries[0]())
                gc.collect()
                self.assertIsNone(canaries[0]())

        with mock.patch.object(hooks, "open_turnlog", return_value=handle):
            hooks.bind_turnlog(owner, self.tmp)
        self.addCleanup(gc.enable)
        gc.disable()
        abandon()
        self.assertEqual((markers, handle.close_calls), ([(handle,)], 0))
        self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)
        try:
            self.assertEqual(self._run_thread(collect_in_locked_region, "GC deadlocked on _TURNLOG_LOCK"), [])
        except AssertionError:
            if hooks._TURNLOG_LOCK.locked():
                hooks._TURNLOG_LOCK.release()  # Unwedge the module lock so only this test fails.
            raise
        self.assertIs(hooks.turnlog_of(owner), handle)
        self.assertEqual(self._run_thread(lambda: hooks.unbind_turnlog(owner), "unbind hung after GC"), [])
        self.assertEqual(handle.close_calls, 1)

    def test_closing_handle_marker_is_removed_on_exit_and_on_interrupted_enter(self) -> None:
        owner, handle, token = _WeakHooks(), object(), [threading.current_thread(), [], None, [None]]
        with mock.patch.dict(hooks._TURNLOG_INFLIGHT.data, {weakref.ref(owner): token}):
            with hooks._ClosingHandle(owner, handle):
                self.assertEqual(token[1], [(handle,)])
            self.assertEqual(token[1], [])
            line = self._find_line(hooks._ClosingHandle.__enter__, "_TURNLOG_COND.notify_all()")
            with self.assertRaises(KeyboardInterrupt):
                self._trace_interrupt(line, hooks._ClosingHandle(owner, handle).__enter__)
            self.assertEqual((self._last_trace_hits, token[1]), (1, []))

    def test_existing_winner_unbound_during_candidate_teardown_refuses_closed_handle(self) -> None:
        owner = _WeakHooks()
        p_w, p_b = os.path.join(str(self.tmp), "win_w.tbw1.sqlite3"), os.path.join(str(self.tmp), "win_b.tbw1.sqlite3")
        w_log = _CoordinatedTurnLog(p_w)
        b_log = _CoordinatedTurnLog(p_b, on_settle=lambda: hooks.unbind_turnlog(owner))
        calls = [0]

        def fake_open(_d, **kw):
            calls[0] += 1
            if kw["filename"] == os.path.basename(p_b) and calls[0] == 1:
                hooks.bind_turnlog(owner, self.tmp, filename=os.path.basename(p_w))
                return b_log
            return w_log

        with mock.patch.object(hooks, "open_turnlog", side_effect=fake_open):
            with self.assertRaisesRegex(events_turnlog.TurnLogRefusal, "turnlog_closed"):
                hooks.bind_turnlog(owner, self.tmp, filename=os.path.basename(p_b), replace=False)
        self.assertIsNone(hooks.turnlog_of(owner))
        self.assertEqual((w_log.close_calls, b_log.close_calls), (1, 1))
        self.assertNotIn(owner, hooks._TURNLOG_INFLIGHT)


class TurnlogReaperContextTests(unittest.TestCase):
    def test_permanent_reaper_does_not_retain_initiating_contextvars(self) -> None:
        cv: contextvars.ContextVar[object | None] = contextvars.ContextVar("turnlog_reaper_probe", default=None)
        with hooks._REAPER_LOCK:
            saved = (hooks._REAPER_QUEUE, hooks._REAPER_THREAD, hooks._REAPER_PID)
            hooks._REAPER_QUEUE = hooks._REAPER_THREAD = hooks._REAPER_PID = None
        try:
            sentinel = _WeakHooks()
            ref = weakref.ref(sentinel)
            token = cv.set(sentinel)
            try:
                reaper_q = hooks._ensure_turnlog_reaper()
                reaper_thread = hooks._REAPER_THREAD
            finally:
                cv.reset(token)
            self.assertIsNotNone(reaper_thread)
            self.assertTrue(reaper_thread.is_alive())
            seen_in_reaper: list[object | None] = []
            closed_ev = threading.Event()

            class _ProbeHandle:
                def close(self) -> None:
                    seen_in_reaper.append(cv.get())
                    closed_ev.set()
            reaper_q.put(_ProbeHandle())
            self.assertTrue(closed_ev.wait(timeout=5.0), "reaper did not process synthetic handle")
            self.assertEqual(seen_in_reaper, [None])
            del sentinel
            deadline = time.monotonic() + 5.0
            while ref() is not None and time.monotonic() < deadline:
                gc.collect()
                time.sleep(0.01)
            self.assertIsNone(ref(), "permanent turnlog reaper retained initiating thread's ContextVar object")
            self.assertTrue(reaper_thread.is_alive())
        finally:
            with hooks._REAPER_LOCK:
                if saved[1] is not None and saved[1].is_alive():
                    hooks._REAPER_QUEUE, hooks._REAPER_THREAD, hooks._REAPER_PID = saved


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
