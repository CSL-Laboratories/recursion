"""Regression tests for _Win32PluginPool startup failures, drain guarantees, and 3.14t isolation."""

from __future__ import annotations

import contextvars
import gc
import sys
import threading
import time
import unittest
import weakref
from unittest import mock

from recursion_core.daemon import _crossos_plugins, _plugin_pool
from recursion_core.daemon._plugin_pool import _Win32PluginPool


class _Trackable:
    pass


def _wait_until(predicate, *, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class Win32PluginPoolHardeningTests(unittest.TestCase):
    def test_all_starters_fail_with_queued_tasks_settles_every_accepted_task_once(self) -> None:
        pool = _Win32PluginPool(max_workers=2, idle_timeout_s=0.1)
        real_start = threading.Thread.start
        starters_in_start = threading.Barrier(2, timeout=5.0)
        both_reserved = threading.Event()
        release_failures = threading.Event()
        fail_lock = threading.Lock()
        fail_count = 0

        def failing_start(thread_self: threading.Thread) -> None:
            nonlocal fail_count
            if thread_self.name == "csl-win32-plug":
                idx = starters_in_start.wait()
                if idx == 0:
                    both_reserved.set()
                self.assertTrue(release_failures.wait(5.0))
                with fail_lock:
                    fail_count += 1
                    num = fail_count
                raise RuntimeError(f"start-failed-{num}")
            real_start(thread_self)

        results: list[object] = [None] * 4
        errors: list[BaseException | None] = [None] * 4
        done_s1 = threading.Semaphore(0)
        done_s2 = threading.Semaphore(0)
        done_queued = threading.Semaphore(0)
        starter_exc: list[BaseException | None] = [None, None]
        ran: list[int] = []

        def run_starter(slot_idx: int, sem: threading.Semaphore) -> None:
            try:
                pool.submit(lambda n=slot_idx: ran.append(n) or n, (), results, errors, slot_idx, sem)
            except BaseException as exc:  # noqa: BLE001
                starter_exc[slot_idx] = exc

        with mock.patch.object(threading.Thread, "start", failing_start):
            t1 = threading.Thread(target=run_starter, args=(0, done_s1), daemon=True)
            t2 = threading.Thread(target=run_starter, args=(1, done_s2), daemon=True)
            t1.start()
            t2.start()
            self.assertTrue(both_reserved.wait(5.0))
            with pool._lock:
                self.assertEqual(pool._starting, 2)
                self.assertEqual(pool._active, 0)
                self.assertEqual(pool._workers, 2)

            # Queue two accepted tasks while both worker slots are reserved in start().
            pool.submit(lambda: ran.append(2) or "q2", (), results, errors, 2, done_queued)
            pool.submit(lambda: ran.append(3) or "q3", (), results, errors, 3, done_queued)
            with pool._lock:
                self.assertEqual(len(pool._queue), 2)

            release_failures.set()
            t1.join(5.0)
            t2.join(5.0)
            self.assertFalse(t1.is_alive())
            self.assertFalse(t2.is_alive())

        # Both starter callers observed their start RuntimeError and did not settle rejected tasks.
        self.assertIsInstance(starter_exc[0], RuntimeError)
        self.assertIsInstance(starter_exc[1], RuntimeError)
        self.assertFalse(done_s1.acquire(blocking=False))
        self.assertFalse(done_s2.acquire(blocking=False))

        # Both accepted queued tasks completed exactly once with error, leaving zero stranded work.
        self.assertTrue(done_queued.acquire(timeout=5.0))
        self.assertTrue(done_queued.acquire(timeout=5.0))
        self.assertFalse(done_queued.acquire(blocking=False))
        self.assertIsInstance(errors[2], RuntimeError)
        self.assertIsInstance(errors[3], RuntimeError)
        self.assertIsNone(results[2])
        self.assertIsNone(results[3])
        self.assertEqual(ran, [])
        with pool._lock:
            self.assertEqual(pool._active, 0)
            self.assertEqual(pool._starting, 0)
            self.assertEqual(pool._workers, 0)
            self.assertEqual(len(pool._queue), 0)
            self.assertEqual(len(pool._idle), 0)

        # Subsequent submissions on the same pool remain fully usable.
        post_results: list[object] = [None] * 4
        post_errors: list[BaseException | None] = [None] * 4
        post_done = threading.Semaphore(0)
        for idx in range(4):
            pool.submit(lambda n=idx: n * 10, (), post_results, post_errors, idx, post_done)
        for _ in range(4):
            self.assertTrue(post_done.acquire(timeout=5.0))
        self.assertFalse(post_done.acquire(blocking=False))
        self.assertEqual(post_errors, [None] * 4)
        self.assertEqual(post_results, [0, 10, 20, 30])
        self.assertTrue(_wait_until(lambda: pool._workers == 0, timeout=5.0))

    def test_partial_starter_failure_drains_queue_via_surviving_worker(self) -> None:
        pool = _Win32PluginPool(max_workers=2, idle_timeout_s=0.1)
        real_start = threading.Thread.start
        starters_in_start = threading.Barrier(2, timeout=5.0)
        both_reserved = threading.Event()
        release_first = threading.Event()
        release_second = threading.Event()

        def partial_start(thread_self: threading.Thread) -> None:
            if thread_self.name == "csl-win32-plug":
                turn = starters_in_start.wait()
                if turn == 0:
                    both_reserved.set()
                    self.assertTrue(release_first.wait(5.0))
                    raise RuntimeError("transient-start-error")
                self.assertTrue(release_second.wait(5.0))
            real_start(thread_self)

        results: list[object] = [None] * 3
        errors: list[BaseException | None] = [None] * 3
        done_s1 = threading.Semaphore(0)
        done_ok = threading.Semaphore(0)
        starter_exc: list[BaseException | None] = [None, None]

        def run_starter(slot_idx: int, sem: threading.Semaphore) -> None:
            try:
                pool.submit(lambda n=slot_idx: f"ok-{n}", (), results, errors, slot_idx, sem)
            except BaseException as exc:  # noqa: BLE001
                starter_exc[slot_idx] = exc

        with mock.patch.object(threading.Thread, "start", partial_start):
            t1 = threading.Thread(target=run_starter, args=(0, done_s1), daemon=True)
            t2 = threading.Thread(target=run_starter, args=(1, done_ok), daemon=True)
            t1.start()
            t2.start()
            self.assertTrue(both_reserved.wait(5.0))
            pool.submit(lambda: "queued-ok", (), results, errors, 2, done_ok)

            # Fail the first starter while the second starter is still reserved.
            release_first.set()
            self.assertTrue(_wait_until(lambda: any(e is not None for e in starter_exc), timeout=5.0))
            with pool._lock:
                self.assertEqual(pool._starting, 1)
                self.assertEqual(len(pool._queue), 1)
            # Allow the surviving starter to launch and drain the queued task.
            release_second.set()
            t1.join(5.0)
            t2.join(5.0)
            self.assertFalse(t1.is_alive())
            self.assertFalse(t2.is_alive())

        failed_idx = 0 if starter_exc[0] is not None else 1
        ok_idx = 1 - failed_idx
        self.assertIsInstance(starter_exc[failed_idx], RuntimeError)
        self.assertIsNone(starter_exc[ok_idx])
        ok_sem = done_ok if ok_idx == 1 else done_s1
        fail_sem = done_s1 if failed_idx == 0 else done_ok
        # Collect both the surviving starter's task and the queued task (index 2).
        if ok_sem is done_ok:
            self.assertTrue(done_ok.acquire(timeout=5.0))
            self.assertTrue(done_ok.acquire(timeout=5.0))
            self.assertFalse(done_ok.acquire(blocking=False))
            self.assertFalse(fail_sem.acquire(blocking=False))
        else:
            self.assertTrue(ok_sem.acquire(timeout=5.0))
            self.assertFalse(ok_sem.acquire(blocking=False))
            self.assertTrue(done_ok.acquire(timeout=5.0))
            self.assertFalse(done_ok.acquire(blocking=False))
        self.assertEqual(results[ok_idx], f"ok-{ok_idx}")
        self.assertEqual(results[2], "queued-ok")
        self.assertIsNone(errors[ok_idx])
        self.assertIsNone(errors[2])
        self.assertTrue(_wait_until(lambda: pool._workers == 0 and len(pool._queue) == 0, timeout=5.0))

    def test_aborted_launch_never_executes_task_when_thread_enters_late(self) -> None:
        pool = _Win32PluginPool(max_workers=1, idle_timeout_s=0.1)
        real_start = threading.Thread.start
        allow_worker_enter = threading.Event()
        worker_entered = threading.Event()
        spawned: list[threading.Thread] = []
        executed: list[str] = []

        def start_and_raise(thread_self: threading.Thread) -> None:
            if thread_self.name == "csl-win32-plug":
                orig_target = thread_self._target
                orig_args = thread_self._args

                def delayed_target(*args):
                    worker_entered.set()
                    allow_worker_enter.wait(5.0)
                    return orig_target(*args)

                thread_self._target = delayed_target
                thread_self._args = orig_args
                spawned.append(thread_self)
                real_start(thread_self)
                self.assertTrue(worker_entered.wait(5.0))
                raise RuntimeError("interrupted-after-spawn")
            real_start(thread_self)

        results: list[object] = [None]
        errors: list[BaseException | None] = [None]
        done = threading.Semaphore(0)

        with mock.patch.object(threading.Thread, "start", start_and_raise):
            with self.assertRaisesRegex(RuntimeError, "interrupted-after-spawn"):
                pool.submit(lambda: executed.append("should-not-run"), (), results, errors, 0, done)

        with pool._lock:
            self.assertEqual(pool._starting, 0)
            self.assertEqual(pool._active, 0)
        allow_worker_enter.set()
        self.assertEqual(len(spawned), 1)
        spawned[0].join(5.0)
        self.assertFalse(spawned[0].is_alive())
        self.assertEqual(executed, [])
        self.assertFalse(done.acquire(blocking=False))
        with pool._lock:
            self.assertEqual(pool._starting, 0)
            self.assertEqual(pool._active, 0)
            self.assertEqual(len(pool._idle), 0)

    def test_worker_crash_removes_dead_idle_slot_and_drains_queued_work(self) -> None:
        pool = _Win32PluginPool(max_workers=1, idle_timeout_s=0.1)
        crash_gate = threading.Event()
        worker_crashed = threading.Event()

        class _CrashingSemaphore:
            def __init__(self, _value: int = 0) -> None:
                self._released = threading.Event()

            def release(self) -> None:
                self._released.set()

            def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
                crash_gate.wait(5.0)
                worker_crashed.set()
                raise RuntimeError("simulated-slot-failure")

        results: list[object] = [None] * 4
        errors: list[BaseException | None] = [None] * 4
        done0 = threading.Semaphore(0)
        done_handed = threading.Semaphore(0)
        done_queued = threading.Semaphore(0)
        done_recovered = threading.Semaphore(0)

        hook_called = threading.Event()
        seen_unhandled: list[threading.ExceptHookArgs] = []

        def record_unhandled(args: threading.ExceptHookArgs) -> None:
            seen_unhandled.append(args)
            hook_called.set()

        with mock.patch.object(threading, "excepthook", record_unhandled):
            with mock.patch.object(_plugin_pool.threading, "Semaphore", _CrashingSemaphore):
                pool.submit(lambda: "first-ok", (), results, errors, 0, done0)
                self.assertTrue(done0.acquire(timeout=5.0))
                self.assertEqual(results[0], "first-ok")
                self.assertTrue(_wait_until(lambda: len(pool._idle) == 1, timeout=5.0))
                # Hand off task 1 into the waiting slot and queue task 2 behind it before the crash.
                pool.submit(lambda: "never-1", (), results, errors, 1, done_handed)
                pool.submit(lambda: "never-2", (), results, errors, 2, done_queued)
                with pool._lock:
                    self.assertEqual(len(pool._queue), 1)
                crash_gate.set()
                self.assertTrue(worker_crashed.wait(5.0))
                self.assertTrue(done_handed.acquire(timeout=5.0))
                self.assertTrue(done_queued.acquire(timeout=5.0))
                self.assertFalse(done_handed.acquire(blocking=False))
                self.assertFalse(done_queued.acquire(blocking=False))
                self.assertTrue(
                    _wait_until(
                        lambda: pool._active == 0 and len(pool._idle) == 0 and len(pool._queue) == 0,
                        timeout=5.0,
                    )
                )
            self.assertTrue(hook_called.wait(timeout=5.0))
            self.assertEqual(len(seen_unhandled), 1)
            self.assertIsInstance(seen_unhandled[0].exc_value, RuntimeError)
            crashed_thread = seen_unhandled[0].thread
            if crashed_thread is not None:
                crashed_thread.join(timeout=5.0)
                self.assertFalse(crashed_thread.is_alive())

        self.assertIsInstance(errors[1], RuntimeError)
        self.assertIsInstance(errors[2], RuntimeError)
        # After the crash cleaned _idle and _active, a new submission spawns a fresh worker cleanly.
        pool.submit(lambda: "recovered", (), results, errors, 3, done_recovered)
        self.assertTrue(done_recovered.acquire(timeout=5.0))
        self.assertIsNone(errors[3])
        self.assertEqual(results[3], "recovered")
        self.assertTrue(_wait_until(lambda: pool._workers == 0, timeout=5.0))

    def test_worker_slot_allocation_failure_settles_initial_and_queued_tasks(self) -> None:
        pool = _Win32PluginPool(max_workers=1, idle_timeout_s=0.1)
        in_sem_ctor = threading.Event()
        allow_sem_fail = threading.Event()

        def failing_semaphore(_value: int = 0) -> threading.Semaphore:
            in_sem_ctor.set()
            allow_sem_fail.wait(5.0)
            raise MemoryError("simulated-semaphore-oom")

        results: list[object] = [None] * 3
        errors: list[BaseException | None] = [None] * 3
        done0 = threading.Semaphore(0)
        done1 = threading.Semaphore(0)
        done2 = threading.Semaphore(0)

        hook_called = threading.Event()
        seen_unhandled: list[threading.ExceptHookArgs] = []

        def record_unhandled(args: threading.ExceptHookArgs) -> None:
            seen_unhandled.append(args)
            hook_called.set()

        with mock.patch.object(threading, "excepthook", record_unhandled):
            with mock.patch.object(_plugin_pool.threading, "Semaphore", failing_semaphore):
                pool.submit(lambda: "never-0", (), results, errors, 0, done0)
                self.assertTrue(in_sem_ctor.wait(timeout=5.0))
                with pool._lock:
                    self.assertEqual(pool._starting, 1)
                    self.assertEqual(pool._active, 0)
                pool.submit(lambda: "never-1", (), results, errors, 1, done1)
                with pool._lock:
                    self.assertEqual(len(pool._queue), 1)
                allow_sem_fail.set()
                self.assertTrue(done0.acquire(timeout=5.0))
                self.assertTrue(done1.acquire(timeout=5.0))
                self.assertFalse(done0.acquire(blocking=False))
                self.assertFalse(done1.acquire(blocking=False))
            self.assertTrue(hook_called.wait(timeout=5.0))
            self.assertEqual(len(seen_unhandled), 1)
            self.assertIsInstance(seen_unhandled[0].exc_value, MemoryError)
            crashed_thread = seen_unhandled[0].thread
            if crashed_thread is not None:
                crashed_thread.join(timeout=5.0)
                self.assertFalse(crashed_thread.is_alive())

        self.assertIsInstance(errors[0], MemoryError)
        self.assertIsInstance(errors[1], MemoryError)
        with pool._lock:
            self.assertEqual(pool._starting, 0)
            self.assertEqual(pool._active, 0)
            self.assertEqual(pool._workers, 0)
            self.assertEqual(len(pool._queue), 0)
            self.assertEqual(len(pool._idle), 0)

        pool.submit(lambda: "recovered-after-oom", (), results, errors, 2, done2)
        self.assertTrue(done2.acquire(timeout=5.0))
        self.assertIsNone(errors[2])
        self.assertEqual(results[2], "recovered-after-oom")
        self.assertTrue(_wait_until(lambda: pool._workers == 0, timeout=5.0))

    def test_submit_interrupt_at_any_line_never_leaks_starting_reservation(self) -> None:
        pool = _Win32PluginPool(max_workers=1, idle_timeout_s=0.1)
        submit_code = _Win32PluginPool.submit.__code__

        recording = True

        class _StubThread:
            def start(self) -> None:
                nonlocal recording
                recording = False
                raise RuntimeError("stub-start-stop")

        # Discover every distinct source line executed along the cold-start submit path.
        traced_lines: list[int] = []
        seen_lines: set[int] = set()

        def discover_tracer(frame, event, _arg):
            if (
                recording
                and frame.f_code is submit_code
                and event == "line"
                and frame.f_lineno not in seen_lines
            ):
                seen_lines.add(frame.f_lineno)
                traced_lines.append(frame.f_lineno)
            return discover_tracer

        with mock.patch.object(_plugin_pool, "_new_worker_thread", return_value=_StubThread()):
            sys.settrace(discover_tracer)
            try:
                pool.submit(lambda: "never", (), [None], [None], 0, threading.Semaphore(0))
            except RuntimeError as exc:
                self.assertEqual(str(exc), "stub-start-stop")
            finally:
                sys.settrace(None)

        self.assertGreaterEqual(len(traced_lines), 6)
        interrupted_lines = 0
        for target_lineno in traced_lines:
            results: list[object] = [None]
            errors: list[BaseException | None] = [None]
            done = threading.Semaphore(0)
            fired = False

            def inject_tracer(frame, event, _arg):
                nonlocal fired
                if (
                    not fired
                    and frame.f_code is submit_code
                    and event == "line"
                    and frame.f_lineno == target_lineno
                ):
                    fired = True
                    raise KeyboardInterrupt(f"injected-at-line-{target_lineno}")
                return inject_tracer

            with mock.patch.object(_plugin_pool, "_new_worker_thread", return_value=_StubThread()):
                sys.settrace(inject_tracer)
                try:
                    pool.submit(lambda: "never", (), results, errors, 0, done)
                except KeyboardInterrupt:
                    interrupted_lines += 1
                finally:
                    sys.settrace(None)

            self.assertFalse(pool._lock.locked(), f"lock held after interrupt at line {target_lineno}")
            with pool._lock:
                self.assertEqual(pool._starting, 0, f"leaked _starting at line {target_lineno}")
                self.assertEqual(pool._active, 0)
                self.assertEqual(pool._workers, 0)
                self.assertEqual(len(pool._queue), 0)
            self.assertFalse(done.acquire(blocking=False))

        self.assertEqual(interrupted_lines, len(traced_lines))
        ok_results: list[object] = [None]
        ok_errors: list[BaseException | None] = [None]
        ok_done = threading.Semaphore(0)
        pool.submit(lambda: "post-interrupt-ok", (), ok_results, ok_errors, 0, ok_done)
        self.assertTrue(ok_done.acquire(timeout=5.0))
        self.assertIsNone(ok_errors[0])
        self.assertEqual(ok_results[0], "post-interrupt-ok")
        self.assertTrue(_wait_until(lambda: pool._workers == 0, timeout=5.0))

    def test_contextvars_isolation_and_no_idle_task_retention(self) -> None:
        pool = _Win32PluginPool(max_workers=1, idle_timeout_s=5.0)
        var: contextvars.ContextVar[object] = contextvars.ContextVar("pool_test_var", default=None)

        ctx_obj = _Trackable()
        arg_obj = _Trackable()
        ctx_ref = weakref.ref(ctx_obj)
        arg_ref = weakref.ref(arg_obj)
        tok = var.set(ctx_obj)
        del ctx_obj

        seen_in_task1: list[object] = []
        tids: list[int] = []

        def task1(payload: _Trackable) -> str:
            tids.append(threading.get_ident())
            seen_in_task1.append(var.get())
            var.set("leaked-from-task1")
            return type(payload).__name__

        def task2() -> object:
            tids.append(threading.get_ident())
            return var.get()

        results: list[object] = [None, None]
        errors: list[BaseException | None] = [None, None]
        done1 = threading.Semaphore(0)
        pool.submit(task1, (arg_obj,), results, errors, 0, done1)
        del arg_obj

        self.assertTrue(done1.acquire(timeout=5.0))
        self.assertIsNone(errors[0])
        self.assertEqual(results[0], "_Trackable")
        self.assertEqual(seen_in_task1, [None])
        self.assertTrue(_wait_until(lambda: pool._active == 1 and len(pool._idle) == 1, timeout=5.0))

        var.reset(tok)
        del tok
        for _ in range(3):
            gc.collect()
        # Neither caller's ContextVar binding nor task1's argument is retained by the idle worker.
        self.assertIsNone(ctx_ref())
        self.assertIsNone(arg_ref())

        # Reusing the same warm worker starts with a clean Context (no bleed from task1) and exits cleanly.
        pool._idle_timeout_s = 0.05
        done2 = threading.Semaphore(0)
        pool.submit(task2, (), results, errors, 1, done2)
        self.assertTrue(done2.acquire(timeout=5.0))
        self.assertIsNone(errors[1])
        self.assertIsNone(results[1])
        self.assertEqual(len(tids), 2)
        self.assertEqual(tids[0], tids[1])
        self.assertTrue(_wait_until(lambda: pool._workers == 0, timeout=5.0))

    def test_freethreaded_concurrent_submit_with_intermittent_start_failures(self) -> None:
        pool = _Win32PluginPool(max_workers=2, idle_timeout_s=0.05)
        real_start = threading.Thread.start
        counter_lock = threading.Lock()
        attempts = 0

        def flaky_start(thread_self: threading.Thread) -> None:
            nonlocal attempts
            if thread_self.name == "csl-win32-plug":
                with counter_lock:
                    attempts += 1
                    n = attempts
                if n % 2 == 1:
                    raise RuntimeError(f"flaky-start-{n}")
            real_start(thread_self)

        n_threads = 8
        per_thread = 6
        total = n_threads * per_thread
        results: list[object] = [None] * total
        errors: list[BaseException | None] = [None] * total
        dones = [threading.Semaphore(0) for _ in range(total)]
        accepted = [False] * total
        rejected = [False] * total
        go = threading.Barrier(n_threads, timeout=5.0)

        def submitter(tid: int) -> None:
            go.wait()
            for j in range(per_thread):
                idx = tid * per_thread + j
                try:
                    pool.submit(lambda k=idx: k + 1, (), results, errors, idx, dones[idx])
                    accepted[idx] = True
                except RuntimeError:
                    rejected[idx] = True

        with mock.patch.object(threading.Thread, "start", flaky_start):
            threads = [threading.Thread(target=submitter, args=(i,), daemon=True) for i in range(n_threads)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10.0)
                self.assertFalse(t.is_alive())

        self.assertTrue(any(rejected))
        self.assertTrue(any(accepted))
        for idx in range(total):
            if accepted[idx]:
                self.assertTrue(dones[idx].acquire(timeout=5.0), f"task {idx} stranded")
                self.assertFalse(dones[idx].acquire(blocking=False), f"task {idx} double-settled")
                if errors[idx] is None:
                    self.assertEqual(results[idx], idx + 1)
                else:
                    self.assertIsInstance(errors[idx], RuntimeError)
            else:
                self.assertTrue(rejected[idx])
                self.assertFalse(dones[idx].acquire(blocking=False), f"rejected task {idx} settled")

        self.assertTrue(_wait_until(lambda: pool._workers == 0 and len(pool._queue) == 0, timeout=5.0))

        # Pool recovers cleanly after intermittent start failures.
        ok_res: list[object] = [None] * 3
        ok_err: list[BaseException | None] = [None] * 3
        ok_done = threading.Semaphore(0)
        for i in range(3):
            pool.submit(lambda k=i: k * 2, (), ok_res, ok_err, i, ok_done)
        for _ in range(3):
            self.assertTrue(ok_done.acquire(timeout=5.0))
        self.assertEqual(ok_err, [None, None, None])
        self.assertEqual(ok_res, [0, 2, 4])
        self.assertTrue(_wait_until(lambda: pool._workers == 0, timeout=5.0))

    def test_post_spawn_start_interrupt_never_runs_task_or_releases_shared_resources_early(self) -> None:
        pool, real_start = _Win32PluginPool(max_workers=2, idle_timeout_s=0.1), threading.Thread.start
        entered, spawned, executed = threading.Event(), [], []

        def start_then_ki(t: threading.Thread) -> None:
            if t.name == "csl-win32-plug":
                orig_t, orig_a = t._target, t._args
                t._target, t._args = (lambda *a: (entered.set(), orig_t(*a))[1]), orig_a
                spawned.append(t)
                real_start(t)
                self.assertTrue(entered.wait(timeout=5.0))
                time.sleep(0.02)
                raise KeyboardInterrupt("post-spawn-interrupt")
            real_start(t)

        done, accepted = threading.Semaphore(0), [False]
        with mock.patch.object(threading.Thread, "start", start_then_ki):
            with self.assertRaises(KeyboardInterrupt):
                pool.submit(lambda: executed.append("bad"), (), [None], [None], 0, done, accepted=accepted)
        spawned[0].join(timeout=5.0)
        self.assertFalse(spawned[0].is_alive())
        self.assertEqual((executed, accepted, done.acquire(blocking=False)), ([], [False], False))
        self.assertTrue(_wait_until(lambda: pool._workers == 0 and len(pool._idle) == 0, timeout=5.0))

        # End-to-end _load_plugins_win32 drain: accepted task 0 finishes before trust/root_h teardown.
        t0_started, allow_t0 = threading.Event(), threading.Event()
        root_rel, trust_closed, events, loader_err, start_n = threading.Event(), threading.Event(), [], [], 0

        class _FakeReal:
            def release_handle(self, _h: object) -> None: events.append("release_root"); root_rel.set()

        class _FakeTrust:
            def __init__(self, *_a, **_kw) -> None: pass
            def close(self) -> None: events.append("close_trust"); trust_closed.set()

        def fake_prep(_r, _rh, name, *_rest):
            if name == "plug-1":
                t0_started.set(); self.assertTrue(allow_t0.wait(timeout=5.0))
                self.assertFalse(root_rel.is_set() or trust_closed.is_set())
                events.append("task0_done")
            elif name == "plug-2":
                events.append("rejected_ran")
            return (b"m", "s", b"a", None, None)

        def second_ki(t: threading.Thread) -> None:
            nonlocal start_n
            if t.name == "csl-win32-plug":
                start_n += 1; real_start(t)
                if start_n == 2: time.sleep(0.02); raise KeyboardInterrupt("second-worker-post-spawn-ki")
                return
            real_start(t)

        load_pool = _Win32PluginPool(max_workers=2, idle_timeout_s=0.05)

        def run_loader() -> None:
            try: _crossos_plugins._load_plugins_win32("fake_root", object(), mock.Mock(gil_enabled=lambda: False))
            except BaseException as exc: loader_err.append(exc)  # noqa: BLE001

        with (
            mock.patch.object(_crossos_plugins, "_get_win32_pool", return_value=load_pool),
            mock.patch.object(_crossos_plugins, "_win32_read_plugin_file", return_value=None),
            mock.patch.object(_crossos_plugins, "_win32_prepare_one_plugin", side_effect=fake_prep),
            mock.patch.object(_crossos_plugins, "harden_crossos_revocation_sidecars", create=True),
            mock.patch("recursion_core.daemon._local_endpoint_win32.win32_open_verified_directory",
                       return_value=(_FakeReal(), object(), "S-1-5", frozenset(), 1)),
            mock.patch("recursion_core.daemon._local_endpoint_win32.win32_list_verified_dir",
                       return_value=[("plug-0", True, False), ("plug-1", True, False), ("plug-2", True, False)]),
            mock.patch("recursion_core.plugin_security.TrustStore", _FakeTrust),
            mock.patch("recursion_core.plugin_security.PluginLoader", lambda *a, **kw: object()),
            mock.patch.object(threading.Thread, "start", second_ki),
        ):
            t_load = threading.Thread(target=run_loader, daemon=True)
            t_load.start()
            self.assertTrue(t0_started.wait(timeout=5.0))
            time.sleep(0.05)
            self.assertFalse(root_rel.is_set() or trust_closed.is_set())
            allow_t0.set(); t_load.join(timeout=5.0); self.assertFalse(t_load.is_alive())
        self.assertEqual(len(loader_err), 1); self.assertIsInstance(loader_err[0], KeyboardInterrupt)
        self.assertEqual(events, ["task0_done", "close_trust", "release_root"])
        self.assertTrue(_wait_until(lambda: load_pool._workers == 0, timeout=5.0))

    def test_idle_handoff_release_failure_never_executes_rejected_task(self) -> None:
        for wake_before_raise in (False, True):
            with self.subTest(wake_before_raise=wake_before_raise):
                pool = _Win32PluginPool(max_workers=1, idle_timeout_s=0.05)
                res, err = [None, None, None], [None, None, None]
                d0, d1, d2 = threading.Semaphore(0), threading.Semaphore(0), threading.Semaphore(0)
                pool.submit(lambda: "warm", (), res, err, 0, d0)
                self.assertTrue(d0.acquire(timeout=5.0))
                self.assertTrue(_wait_until(lambda: len(pool._idle) == 1, timeout=5.0))
                with pool._lock:
                    real_sem = pool._idle[0].sem

                    class _BadReleaseSem:
                        def release(self) -> None:
                            if wake_before_raise: real_sem.release()
                            raise KeyboardInterrupt("handoff-release-failed")
                        def acquire(self, *a, **kw): return real_sem.acquire(*a, **kw)

                    pool._idle[0].sem = _BadReleaseSem()
                executed, accepted = [], [False, False, False]
                with self.assertRaises(KeyboardInterrupt):
                    pool.submit(lambda: executed.append("bad"), (), res, err, 1, d1, accepted=accepted)
                self.assertFalse(accepted[1])
                self.assertTrue(_wait_until(lambda: pool._workers == 0 and len(pool._idle) == 0, timeout=5.0))
                self.assertEqual((executed, d1.acquire(blocking=False)), ([], False))
                pool.submit(lambda: "recovered", (), res, err, 2, d2)
                self.assertTrue(d2.acquire(timeout=5.0))
                self.assertEqual((res[2], err[2]), ("recovered", None))
                self.assertTrue(_wait_until(lambda: pool._workers == 0, timeout=5.0))

    def test_exec_entry_oom_and_transfer_interrupts_settle_exactly_once(self) -> None:
        hook_ev, seen = threading.Event(), []

        def on_hook(args: threading.ExceptHookArgs) -> None: seen.append(args); hook_ev.set()

        def drain_hook() -> None:
            self.assertTrue(hook_ev.wait(timeout=5.0))
            if seen[0].thread is not None: seen[0].thread.join(timeout=5.0)
            hook_ev.clear(); seen.clear()

        # (a) _exec_task MemoryError on entry settles both initial and queued tasks once each.
        pool, entered, allow_oom = _Win32PluginPool(max_workers=1, idle_timeout_s=0.1), threading.Event(), threading.Event()
        res, err = [None, None, None], [None, None, None]
        d0, d1, d2 = threading.Semaphore(0), threading.Semaphore(0), threading.Semaphore(0)

        def oom_exec(_task) -> None:
            entered.set(); self.assertTrue(allow_oom.wait(timeout=5.0)); raise MemoryError("exec-entry-oom")

        with mock.patch.object(threading, "excepthook", on_hook):
            with mock.patch.object(_plugin_pool, "_exec_task", side_effect=oom_exec):
                pool.submit(lambda: "t0", (), res, err, 0, d0)
                self.assertTrue(entered.wait(timeout=5.0))
                pool.submit(lambda: "t1", (), res, err, 1, d1)
                allow_oom.set()
                self.assertTrue(d0.acquire(timeout=5.0) and d1.acquire(timeout=5.0))
                self.assertFalse(d0.acquire(blocking=False) or d1.acquire(blocking=False))
            drain_hook()
        self.assertIsInstance(err[0], MemoryError); self.assertIsInstance(err[1], MemoryError)
        pool.submit(lambda: "ok", (), res, err, 2, d2)
        self.assertTrue(d2.acquire(timeout=5.0) and res[2] == "ok")
        self.assertTrue(_wait_until(lambda: pool._workers == 0, timeout=5.0))

        # (b1) Exception clearing launch.task with overlapping references settles exactly once.
        class _FailClearLaunch(_plugin_pool._Launch):
            __slots__ = ("_t",)
            def __init__(self, task) -> None:
                self._t = task; self.gate = threading.Lock(); self.gate.acquire()
                self.state = _plugin_pool._LAUNCH_PENDING; self.worker_exc = None
            @property
            def task(self): return self._t
            @task.setter
            def task(self, val) -> None:
                if val is None and self.state == _plugin_pool._LAUNCH_COMMITTED:
                    raise RuntimeError("launch-clear-interrupted")
                self._t = val

        p_b1, e_b1, d_b1 = _Win32PluginPool(max_workers=1, idle_timeout_s=0.1), [None], threading.Semaphore(0)
        with mock.patch.object(threading, "excepthook", on_hook):
            with mock.patch.object(_plugin_pool, "_Launch", _FailClearLaunch):
                p_b1.submit(lambda: "never", (), [None], e_b1, 0, d_b1)
                self.assertTrue(d_b1.acquire(timeout=5.0))
            drain_hook()
        self.assertFalse(d_b1.acquire(blocking=False)); self.assertIsInstance(e_b1[0], RuntimeError)

        # (b2) Exception clearing idle slot.task with overlapping references settles exactly once.
        class _FailClearSlot(_plugin_pool._IdleSlot):
            __slots__ = ("_t", "_had_task")
            def __init__(self) -> None: self.sem = threading.Semaphore(0); self._t = None; self._had_task = False
            @property
            def task(self): return self._t
            @task.setter
            def task(self, val) -> None:
                if val is not None: self._had_task = True
                elif self._had_task: raise RuntimeError("slot-clear-interrupted")
                self._t = val

        p_b2, r_b2, e_b2 = _Win32PluginPool(max_workers=1, idle_timeout_s=0.5), [None, None], [None, None]
        d_b2a, d_b2b = threading.Semaphore(0), threading.Semaphore(0)
        with mock.patch.object(threading, "excepthook", on_hook):
            with mock.patch.object(_plugin_pool, "_IdleSlot", _FailClearSlot):
                p_b2.submit(lambda: "warm", (), r_b2, e_b2, 0, d_b2a)
                self.assertTrue(d_b2a.acquire(timeout=5.0))
                self.assertTrue(_wait_until(lambda: len(p_b2._idle) == 1, timeout=5.0))
                p_b2.submit(lambda: "handoff", (), r_b2, e_b2, 1, d_b2b)
                self.assertTrue(d_b2b.acquire(timeout=5.0))
            drain_hook()
        self.assertFalse(d_b2b.acquire(blocking=False)); self.assertIsInstance(e_b2[1], RuntimeError)
        self.assertTrue(_wait_until(lambda: p_b2._workers == 0 and len(p_b2._idle) == 0, timeout=5.0))

    def test_constructor_validation_and_module_reexports(self) -> None:
        with self.assertRaises(ValueError):
            _Win32PluginPool(max_workers=0)
        with self.assertRaises(ValueError):
            _Win32PluginPool(idle_timeout_s=-0.1)
        self.assertIs(_crossos_plugins._Win32PluginPool, _plugin_pool._Win32PluginPool)
        self.assertIs(_crossos_plugins._get_win32_pool, _plugin_pool._get_win32_pool)


if __name__ == "__main__":
    unittest.main()
