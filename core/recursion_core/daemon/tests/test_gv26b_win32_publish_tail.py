"""GV-26b regression tests for Win32 publication, run slot pacing and flusher QoS."""

from __future__ import annotations

import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import daemon, win32
from recursion_core.daemon import _crossos_store as store, _ephem_sqlite_flusher as sqlite
from recursion_core.daemon import _in_process_launcher as launcher, _inproc_fastpath as fp
from recursion_core.daemon import _win32_qos as qos, _win32_result_publish as publish, _win32_run_slots as slots
from recursion_core.hostos.persistence import is_native_win32


def _run_cold(code, *modules):
    core = Path(__file__).resolve().parents[3]
    code = "import sys\nsys.path.insert(0, sys.argv[1])\n" + code
    result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, str(core), *modules],
                            capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise AssertionError(result.stderr)


class BackgroundQosTests(unittest.TestCase):
    def setUp(self):
        import ctypes

        self.kernel = mock.Mock()
        self.kernel.GetCurrentThread.return_value = 123
        self.kernel.SetThreadInformation.return_value = self.kernel.SetThreadPriority.return_value = 1
        self.dll = mock.Mock(return_value=self.kernel)
        shim = SimpleNamespace(WinDLL=self.dll, byref=ctypes.byref, sizeof=ctypes.sizeof,
                               Structure=ctypes.Structure, c_void_p=ctypes.c_void_p,
                               c_int=ctypes.c_int, c_uint32=ctypes.c_uint32)
        self.enterContext(mock.patch.object(qos, "_win32_ctypes", return_value=shim))

    def test_platform_and_loader_guards(self):
        _run_cold("""
from types import SimpleNamespace
from recursion_core.daemon import _win32_qos as qos

qos.sys = SimpleNamespace(platform="win32")
qos.os = SimpleNamespace(name="nt")
loader = sys.modules["ctypes"] = SimpleNamespace(windll=object(), WinDLL=object())
assert qos._win32_ctypes() is loader
for obj, name, value in ((qos.sys, "platform", "linux"), (qos.os, "name", "posix"),
                         (loader, "windll", None), (loader, "WinDLL", None)):
    original = getattr(obj, name)
    setattr(obj, name, value)
    assert qos._win32_ctypes() is None, name
    assert qos.apply_win32_background_qos() is False, name
    assert qos.apply_win32_worker_qos() is False, name
    setattr(obj, name, original)
sys.modules["ctypes"] = None
assert qos._win32_ctypes() is None
""")

    def test_only_current_thread_opts_out_and_sets_requested_priority(self):
        import ctypes

        self.assertIn("apply_win32_background_qos", qos.__all__)
        for apply, kwargs, priority in (
            (qos.apply_win32_background_qos, {}, -1),
            (qos.apply_win32_worker_qos, {}, 1),
            (qos.apply_win32_worker_qos, {"elevate_priority": False}, None),
        ):
            with self.subTest(priority=priority):
                self.dll.reset_mock()
                self.kernel.reset_mock()
                self.assertIs(apply(**kwargs), True)
                self.dll.assert_called_once_with("kernel32", use_last_error=True)
                state = self.kernel.SetThreadInformation.call_args.args[2]._obj
                self.assertEqual((state.Version, state.ControlMask, state.StateMask), (1, 1, 0))
                calls = [mock.call.GetCurrentThread(),
                         mock.call.SetThreadInformation(123, 3, mock.ANY, ctypes.sizeof(state))]
                if priority is not None:
                    calls.append(mock.call.SetThreadPriority(123, priority))
                self.assertEqual(self.kernel.method_calls, calls)

    def test_errors_and_refusals(self):
        for method in ("GetCurrentThread", "SetThreadInformation", "SetThreadPriority"):
            for error in (None, OSError, AttributeError, ValueError):
                self.kernel.reset_mock()
                with self.subTest(method=method, error=error), mock.patch.object(
                    self.kernel, method, side_effect=error, return_value=0,
                ):
                    self.assertIs(qos.apply_win32_background_qos(), False)
                    if method == "GetCurrentThread":
                        self.kernel.SetThreadInformation.assert_not_called()
                        self.kernel.SetThreadPriority.assert_not_called()
                    else:
                        self.kernel.SetThreadPriority.assert_called_once_with(123, -1)
        self.dll.side_effect = OSError
        self.assertIs(qos.apply_win32_background_qos(), False)


class SlotPoolTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.create_tmp = self.enterContext(mock.patch.object(slots, "_win32_create_slot_tmp", return_value=77))
        self.close_dir = self.enterContext(mock.patch.object(slots, "_win32_close_handle"))
        self.delete_tmp = self.enterContext(mock.patch.object(slots, "_win32_delete_and_close"))
        self.worker_qos = self.enterContext(mock.patch.object(qos, "apply_win32_worker_qos"))

    def _pool(self, *, publish_during_create=False, **options):
        def creator(rid):
            path = self.root / rid
            path.mkdir()
            if publish_during_create:
                pool.begin_publish()
            return path, True, 42

        pool = slots._Win32RunSlotPool(creator, **options)
        self.addCleanup(pool.close)
        return pool

    def _observe_waits(self, pool):
        # Snapshot the worker's pacing decision with the condition still held.
        waits = queue.Queue()
        wait = pool._cond.wait

        def observe(timeout=None):
            waits.put((len(pool._ready), pool._publish_waiters, timeout))
            return wait(timeout)

        self.enterContext(mock.patch.object(pool._cond, "wait", observe))
        pool.activate()
        return lambda: waits.get(timeout=3)

    def test_debt_blocks_refill_until_release_or_exhaustion(self):
        pool = self._pool(size=8, low_water=0, quiet_window_s=0.0, debt_defer_s=5.0)
        next_wait = self._observe_waits(pool)
        self.assertEqual(next_wait(), (8, 0, None))
        self.assertFalse(pool.is_hot_path_busy())
        rid = pool.acquire()[0]
        ready, waiters, delay = next_wait()
        self.assertEqual((ready, waiters, self.create_tmp.call_count), (7, 0, 8))
        self.assertGreater(delay, 0)
        self.assertTrue(pool.is_hot_path_busy())
        self.assertFalse(pool.is_publishing())
        pool.begin_publish()
        self.assertTrue(pool.is_publishing())
        self.assertTrue(pool.is_hot_path_busy())
        pool.end_publish()
        self.assertFalse(pool.is_publishing())
        self.assertTrue(pool.is_hot_path_busy())
        pool.release_debt(rid)
        self.assertFalse(pool.is_hot_path_busy())
        self.assertEqual(next_wait(), (8, 0, None))
        self.assertEqual(self.create_tmp.call_count, 9)

        pool.acquire()
        self.assertEqual(next_wait()[0], 7)
        for _ in range(6):
            self.assertIsNotNone(pool.acquire())
        self.assertEqual(self.create_tmp.call_count, 9)
        self.assertIsNotNone(pool.acquire())
        self.assertEqual(next_wait()[0], 1)
        self.assertEqual(self.create_tmp.call_count, 10)
        self.assertEqual(len(pool._in_flight), 8)
        pool.close()
        self.worker_qos.assert_called_once_with(elevate_priority=False)

    def test_hot_path_hint_expires_during_a_long_run_and_clears_on_release(self):
        pool = self._pool(debt_defer_s=0.025)
        pool._activated = True  # exercise acquire() without starting the refill thread
        pool._ready.extend((rid, None, None, None) for rid in ("long", "short"))
        now = 0.001
        with mock.patch.object(slots, "time", SimpleNamespace(monotonic=lambda: now)):
            self.assertFalse(pool.is_hot_path_busy())
            long_run = pool.acquire()[0]
            self.assertTrue(pool.is_hot_path_busy())
            now = pool._last_acquire + 0.026
            self.assertIn(long_run, pool._in_flight)
            self.assertFalse(pool.is_hot_path_busy())
            pool.begin_publish()
            now += 10.0
            self.assertTrue(pool.is_hot_path_busy())
            pool.release_debt(long_run)
            self.assertTrue(pool.is_hot_path_busy())
            pool.end_publish()
            self.assertFalse(pool.is_hot_path_busy())
            short_run = pool.acquire()[0]
            self.assertTrue(pool.is_hot_path_busy())
            pool.release_debt(short_run)
            self.assertFalse(pool.is_hot_path_busy())

    def test_low_water_debt_is_optional_and_bounded_by_newest_acquire(self):
        for defer, expected in ((False, 0.0), (True, 4.0)):
            pool = self._pool(low_water=1, quiet_window_s=10.0, debt_defer_s=5.0, defer_debt_at_low_water=defer)
            pool._in_flight.update({"run-a": 100.0, "run-b": 102.0})
            pool._last_acquire = 102.0
            for ready in (0, 1):
                with self.subTest(defer=defer, ready=ready):
                    if ready:
                        pool._ready.append(("run-c", None, None, None))
                    self.assertEqual(pool._mint_wait_locked(103.0), expected)
                    self.assertEqual(pool._mint_wait_locked(105.0), 2.0 if defer else 0.0)
                    self.assertEqual(pool._mint_wait_locked(107.0), 0.0)
                    self.assertEqual(pool._mint_wait_locked(108.0), 0.0)

    def test_fresh_acquire_defers_refill_only_until_its_debt_is_released(self):
        for low_water, defer in ((0, False), (1, True)):
            with self.subTest(low_water=low_water, defer=defer):
                pool = self._pool(size=3, low_water=low_water, quiet_window_s=0.0,
                                  debt_defer_s=0.025, defer_debt_at_low_water=defer)
                pool._activated = True
                pool._ready.extend((rid, None, None, None) for rid in ("long", "fresh", "spare"))
                clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100.0, 110.0]))
                with mock.patch.object(slots, "time", clock):
                    long_run = pool.acquire()[0]
                    fresh = pool.acquire()[0]
                self.assertAlmostEqual(pool._mint_wait_locked(110.005), 0.020)
                pool.release_debt(fresh)
                self.assertEqual(pool._in_flight, {long_run: 100.0})
                self.assertEqual(pool._mint_wait_locked(110.006), 0.0)

    def test_empty_pool_waits_until_all_fresh_debt_is_released(self):
        pool = self._pool(size=2, low_water=0, quiet_window_s=0.0, debt_defer_s=5.0, defer_debt_at_low_water=True)
        next_wait = self._observe_waits(pool)
        self.assertEqual(next_wait(), (2, 0, None))
        first = pool.acquire()[0]
        self.assertEqual(next_wait()[0], 1)
        second = pool.acquire()[0]
        for rid in (first, second):
            ready, waiters, delay = next_wait()
            self.assertEqual((ready, waiters, self.create_tmp.call_count), (0, 0, 2))
            self.assertGreater(delay, 0.0)
            self.assertLessEqual(delay, 5.0)
            pool.release_debt(rid)
        self.assertEqual(next_wait(), (2, 0, None))
        self.assertEqual(self.create_tmp.call_count, 4)

    def test_end_publish_at_low_water_with_deferred_debt(self):
        clock = SimpleNamespace(monotonic=lambda: 100.0)
        for ready, waiters, debt_age, defer_s, notify in (
            (0, 0, 0, 5, False), (1, 0, 0, 5, False), (0, 1, 0, 5, True),
            (0, 0, None, 5, True), (0, 0, 0, 0, True), (0, 0, 5, 5, True),
        ):
            pool = self._pool(low_water=1, debt_defer_s=defer_s, defer_debt_at_low_water=True)
            if ready:
                pool._ready.append(("run-b", None, None, None))
            pool._publish_waiters = waiters
            if debt_age is not None:
                pool._in_flight["run-a"] = clock.monotonic() - debt_age
            with (self.subTest(ready=ready, waiters=waiters, debt_age=debt_age, defer_s=defer_s),
                  mock.patch.object(slots, "time", clock),
                  mock.patch.object(pool._cond, "notify_all") as wake):
                pool.begin_publish()
                pool.end_publish()
                self.assertEqual(wake.call_count, int(notify))

    def test_end_publish_wakes_worker_sleeping_past_newest_debt_deadline(self):
        for publish_defer, notify in ((2.0, False), (3.0, False), (4.0, True)):
            pool = self._pool(low_water=0, publish_defer_s=publish_defer, debt_defer_s=5.0)
            pool._ready.append(("spare", None, None, None))
            pool._in_flight.update({"long": 90.0, "fresh": 100.0})  # newest debt expires at 105
            clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[102.0, 103.0]))
            with (self.subTest(publish_defer=publish_defer), mock.patch.object(slots, "time", clock),
                  mock.patch.object(pool._cond, "notify_all") as wake):
                pool.begin_publish()
                self.assertEqual(pool._mint_wait_locked(102.0), publish_defer)
                pool.end_publish()
                self.assertEqual(wake.call_count, int(notify))
                self.assertEqual(pool._mint_wait_locked(103.0), 2.0)

    def test_only_last_publisher_wakes_workers_that_can_progress(self):
        now = 100.0
        clock = SimpleNamespace(monotonic=lambda: now)
        for waiters, ready, debt_age, defer, notify in (
            (0, 2, 0, 5, False), (0, 2, 5, 5, True), (0, 2, 6, 5, True),
            (1, 2, 0, 5, True), (0, 1, 0, 5, True),
            (0, 2, None, 5, True), (0, 2, 0, 0, True),
        ):
            pool = self._pool(low_water=1, debt_defer_s=defer)
            pool._ready.extend((str(i), None, None, None) for i in range(ready))
            pool._publish_waiters = waiters
            if debt_age is not None:
                pool._in_flight["run-a"] = now - debt_age
            with (self.subTest(waiters=waiters, ready=ready, debt_age=debt_age, defer=defer),
                  mock.patch.object(slots, "time", clock),
                  mock.patch.object(pool._cond, "notify_all") as wake):
                pool.begin_publish()
                pool.begin_publish()
                pool.end_publish()
                self.assertTrue(pool.is_hot_path_busy())
                wake.assert_not_called()
                pool.end_publish()
                self.assertEqual(wake.call_count, int(notify))
                self.assertEqual(pool._publish_started, 0.0)
                self.assertEqual(pool._last_publish_end, now)

    def _blocked_mint(self):
        pool = self._pool(size=1, publish_during_create=True, publish_defer_s=30)
        next_wait = self._observe_waits(pool)
        ready, waiters, delay = next_wait()
        self.assertEqual((ready, waiters), (0, 1))
        self.assertGreater(delay, 0)
        self.create_tmp.assert_not_called()
        return pool, next_wait

    def test_publish_between_directory_and_temp_create(self):
        pool, next_wait = self._blocked_mint()
        pool.end_publish()
        self.assertEqual(next_wait(), (1, 0, None))
        self.create_tmp.assert_called_once_with(42)

    def test_close_during_mid_mint_wait_releases_only_directory(self):
        pool, _ = self._blocked_mint()
        pool.close()
        self.assertIsNone(pool._thread)
        self.assertEqual(pool._publish_waiters, 0)
        self.create_tmp.assert_not_called()
        self.delete_tmp.assert_not_called()
        self.close_dir.assert_called_once_with(42)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_hung_publish_uses_original_deadline_even_after_spurious_wakeup(self):
        pool = self._pool(publish_during_create=True, publish_defer_s=5)
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 101, 103, 105]))
        with mock.patch.object(slots, "time", clock), mock.patch.object(pool._cond, "wait") as wait:
            slot = pool._mint()
        self.assertIsNotNone(slot)
        pool._ready.append(slot)
        self.assertEqual(wait.call_args_list, [mock.call(4), mock.call(2)])
        self.assertEqual(pool._publish_waiters, 0)
        self.assertTrue(pool.is_publishing())
        self.create_tmp.assert_called_once_with(42)


class LauncherAndFlusherTests(unittest.TestCase):
    def test_cold_imports_and_lazy_fastpath(self):
        _run_cold("""
import importlib
from recursion_core.daemon import _in_process_launcher as launcher
assert launcher._FASTPATH_MOD is None
assert 'recursion_core.daemon._inproc_fastpath' not in sys.modules
for module in sys.argv[2:]:
    importlib.import_module('recursion_core.daemon.' + module)
    assert 'ctypes' not in sys.modules, module
""", "_win32_qos", "_win32_run_slots", "_win32_result_publish", "_inproc_fastpath", "_ephem_sqlite_flusher")

    def test_fastpath_caches_first_import(self):
        with mock.patch.object(launcher, "_FASTPATH_MOD", None):
            self.assertIs(launcher._fastpath(), fp)
            with mock.patch.object(daemon, "_inproc_fastpath", object()):
                self.assertIs(launcher._fastpath(), fp)

    def test_normal_priority_worker_qos_precedes_two_batches_even_if_it_raises(self):
        for fails in (False, True):
            for stdout in (False, True):
                with self.subTest(fails=fails, stdout=stdout):
                    self._exercise_worker(stdout, fails)

    def _exercise_worker(self, stdout, fails):
        events = queue.Queue()

        def tune(*, elevate_priority):
            events.put(("qos", threading.current_thread().name))
            if fails:
                raise RuntimeError("QoS unavailable")
            return True

        def write(*args):
            events.put(("write", threading.current_thread().name))
            return True

        name = "inproc-stdout-flush" if stdout else "ephem-sqlite-flush"
        with (mock.patch.object(qos, "apply_win32_worker_qos", side_effect=tune) as apply,
              mock.patch.object(qos, "apply_win32_background_qos") as background,
              mock.patch.object(fp, "_write_stdout_safe", write)):
            if stdout:
                flusher = fp._CoalescedStdoutFlusher(batch_size=1)
            else:
                flusher = sqlite.EphemeralSqliteFlusher(threading.RLock(), write, batch_size=1)
                flusher.ensure_worker_started()
            try:
                for i in range(2):
                    if stdout:
                        self.assertTrue(flusher.enqueue("run-a", b"delta"))
                    else:
                        self.assertTrue(flusher.enqueue_locked_state("run-a", {}, None)[0])
                    if i == 0:
                        self.assertEqual(events.get(timeout=3), ("qos", name))
                    self.assertEqual(events.get(timeout=3), ("write", name))
            finally:
                if stdout:
                    flusher.close()
                else:
                    flusher.join(flusher.begin_close())
            apply.assert_called_once_with(elevate_priority=False)
            background.assert_not_called()

    def test_busy_stdout_backs_off_through_budget_and_resets_when_idle(self):
        flusher = fp._CoalescedStdoutFlusher(quiet_s=0.08, max_wait_s=1.5, publish_yield_s=0.002,
                                            publish_busy=lambda: True)
        now = 100.0
        clock = SimpleNamespace(monotonic=lambda: now)

        def advance(timeout):
            nonlocal now
            self.assertGreater(timeout, 0.0)
            now += timeout

        with flusher._cond, mock.patch.object(flusher._cond, "wait", side_effect=advance) as wait:
            flusher._first_ts = clock.monotonic()
            while flusher._yield_to_publish_locked(clock.monotonic()):
                self.assertLessEqual(wait.call_count, 12)
            self.assertAlmostEqual(now, 101.5)
            delays = [call.args[0] for call in wait.call_args_list]
            self.assertEqual(delays[:-1], [0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128] + [0.25] * 4)
            self.assertAlmostEqual(delays[-1], 0.246)
            self.assertEqual(flusher._yield_step, 0.002)

            flusher._first_ts = clock.monotonic()
            self.assertTrue(flusher._yield_to_publish_locked(clock.monotonic()))
            wait.assert_called_with(0.002)
            self.assertEqual(flusher._yield_step, 0.004)
            flusher._publish_busy = lambda: False
            self.assertFalse(flusher._yield_to_publish_locked(clock.monotonic()))
            self.assertEqual(flusher._yield_step, 0.002)

    def test_busy_stdout_worker_writes_at_budget_with_bounded_waits(self):
        flusher = fp._CoalescedStdoutFlusher(quiet_s=0.005, max_wait_s=0.12, publish_yield_s=0.002,
                                            publish_busy=lambda: True)
        landed = queue.Queue()

        def write(key, payload, opener):
            landed.put((time.monotonic(), key, payload))
            return True

        with (mock.patch.object(fp, "_write_stdout_safe", write),
              mock.patch.object(flusher._cond, "wait", wraps=flusher._cond.wait) as wait):
            try:
                start = time.monotonic()
                self.assertTrue(flusher.enqueue("run-a", b"delta"))
                written, key, payload = landed.get(timeout=3)
            finally:
                flusher.close()
            self.assertEqual((key, payload), ("run-a", b"delta"))
            self.assertGreaterEqual(written, start + 0.12)
            self.assertLessEqual(wait.call_count, 10)


class RenameTests(unittest.TestCase):
    def setUp(self):
        import ctypes

        self.api = SimpleNamespace(_ntdll=SimpleNamespace(NtSetInformationFile=mock.Mock(return_value=0)),
                                   _INVALID=-1, _IO_STATUS_BLOCK=ctypes.c_uint64)
        self.enterContext(mock.patch.object(win32, "_api", self.api, create=True))
        self.enterContext(mock.patch.multiple(publish, _BOUND_SET_INFO=None, _RENAME_TEMPLATES={}))

    def test_cached_binding_skips_lock_and_types_but_new_function_rebinds(self):
        import ctypes
        from ctypes import wintypes

        for _ in range(2):
            fn = self.api._ntdll.NtSetInformationFile = mock.Mock()
            self.assertIs(publish.ensure_nt_set_information_file(self.api), fn)
            self.assertIs(fn.restype, ctypes.c_ulong)
            self.assertEqual(fn.argtypes, [wintypes.HANDLE, ctypes.POINTER(self.api._IO_STATUS_BLOCK),
                                           ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int])
            with (mock.patch.object(publish, "_BIND_LOCK", None),
                  mock.patch.object(publish, "_ct_types", side_effect=AssertionError("cached binding"))):
                self.assertIs(publish.ensure_nt_set_information_file(self.api), fn)

    @staticmethod
    def _expected(leaf, replace):
        import ctypes

        name = leaf.encode("utf-16-le")
        head = publish._FileRenameInfoHead()
        head.ReplaceIfExists = int(replace)
        head.FileNameLength = len(name)
        prefix = bytes(head)[:type(head).FileName.offset]
        return (prefix + name).ljust(ctypes.sizeof(head), b"\0")

    def test_only_result_json_uses_immutable_templates(self):
        fn = self.api._ntdll.NtSetInformationFile
        expected = {}
        for replace in (False, True):
            for leaf in ("result.json", "a", "other-\U0001f30d.json"):
                raw = self._expected(leaf, replace)
                self.assertTrue(publish.rename_temp_handle_in_place(42, leaf, replace_if_exists=replace))
                handle, _, buf, size, kind = fn.call_args.args
                self.assertEqual((handle, buf.raw, size, kind), (42, raw, len(raw), 10))
                if leaf == "result.json":
                    expected[replace] = (raw, len(raw))
                    self.assertIsInstance(publish._RENAME_TEMPLATES[replace][0], bytes)
                    buf[0] = b"\xff"
                    with mock.patch.object(publish, "_BIND_LOCK", None):
                        self.assertTrue(publish.rename_temp_handle_in_place(42, replace_if_exists=replace))
                    self.assertEqual(fn.call_args.args[2].raw, raw)
                self.assertEqual(publish._RENAME_TEMPLATES, expected)

    def test_bad_leaves_never_reach_binding(self):
        with mock.patch.object(publish, "ensure_nt_set_information_file") as bind:
            for leaf in (None, b"x", "", ".", "..", "a/b", "a\\b", "a:stream", "\0", "\ud800", "x" * 32768):
                self.assertIs(publish.rename_temp_handle_in_place(42, leaf), False)
            bind.assert_not_called()
        self.assertFalse(publish._RENAME_TEMPLATES)

    def test_concurrent_reentrant_renames_have_private_buffers_and_status(self):
        import ctypes

        # The inner two requests rendezvous while both outer calls are still live.
        barrier = threading.Barrier(2, timeout=5)
        live = {}

        def dispatch(handle, iosb, buf, length, kind):
            live[handle] = ctypes.addressof(buf), ctypes.addressof(iosb._obj)
            if handle <= 2:
                self.assertTrue(publish.rename_temp_handle_in_place(handle + 2, replace_if_exists=replace))
            else:
                barrier.wait()
            self.assertEqual((buf.raw, length, kind), (expected, len(expected), 10))
            return 0

        self.api._ntdll.NtSetInformationFile = dispatch
        with ThreadPoolExecutor(max_workers=2) as workers:
            for replace in (False, True):
                live.clear()
                expected = self._expected("result.json", replace)
                futures = [workers.submit(publish.rename_temp_handle_in_place, h, replace_if_exists=replace)
                           for h in (1, 2)]
                for future in futures:
                    self.assertTrue(future.result(timeout=7))
                self.assertEqual(set(live), {1, 2, 3, 4})
                self.assertEqual(len({addr for pair in live.values() for addr in pair}), 8)


@unittest.skipUnless(is_native_win32(), "requires native Windows")
class NativeWindowsTests(unittest.TestCase):
    def test_background_worker_priority_and_process_class(self):
        import ctypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = kernel.GetCurrentThread.restype = ctypes.c_void_p
        kernel.GetPriorityClass.argtypes = kernel.GetThreadPriority.argtypes = (ctypes.c_void_p,)
        kernel.GetPriorityClass.restype = ctypes.c_uint32
        kernel.GetThreadPriority.restype = ctypes.c_int
        process = kernel.GetCurrentProcess()
        before = kernel.GetPriorityClass(process)
        self.assertNotEqual(before, 0)

        def worker():
            ok = qos.apply_win32_background_qos()
            return ok, kernel.GetThreadPriority(kernel.GetCurrentThread()), kernel.GetPriorityClass(process)

        with ThreadPoolExecutor(max_workers=1) as workers:
            self.assertEqual(workers.submit(worker).result(timeout=5), (True, -1, before))
        self.assertEqual(kernel.GetPriorityClass(process), before)

    def test_launcher_wiring(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        owner = launcher.InProcessLoopLauncher(state_dir=state, cache_runs_handle=True)
        self.addCleanup(owner.close)
        pool, flusher = owner._slot_pool, owner._stdout_flusher
        self.assertEqual((pool._size, pool._low_water, pool._quiet_window_s, pool._debt_defer_s), (8, 0, 0.0, 0.025))
        self.assertIs(pool._defer_debt_at_low_water, True)
        self.assertEqual(flusher._publish_busy, pool.is_hot_path_busy)
        self.assertEqual(flusher._dir_opener, owner._win32_open_run_dir_relative)
        self.assertEqual(flusher._on_flushed, owner._tail_cache.on_flushed)
        self.assertEqual((flusher._quiet_s, flusher._max_wait_s, flusher._batch_size, flusher._max_dirs_per_cycle),
                         (0.08, 1.5, 256, 1))
        self.assertIsNone(pool._thread)
        self.assertIsNone(flusher._thread)
        self.assertFalse((state / "runs").exists())

    def test_publish_then_refuse_collision_then_replace(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fs = store._get_win32_fs()
        api = fs["wapi"].Api()
        directory = api.open_root(str(root))
        self.addCleanup(api.release_handle, directory)
        result = root / "result.json"
        for replace, payload in ((False, b'{"n":1}'), (True, b'{"n":2}')):
            slot = publish.create_rename_capable_slot_tmp(directory)
            self.assertIsNotNone(slot)
            try:
                self.assertTrue(store._win32_write_all(fs["k32"], fs["ctypes"], fs["wintypes"], slot.handle, payload))
                if replace:
                    self.assertFalse(publish.rename_temp_handle_in_place(slot))
                    self.assertEqual(result.read_bytes(), b'{"n":1}')
                self.assertTrue(publish.rename_temp_handle_in_place(slot, replace_if_exists=replace))
            finally:
                store._win32_close_handle(slot)
            self.assertEqual(result.read_bytes(), payload)
            self.assertFalse((root / "result.json.tmp").exists())


if __name__ == "__main__":
    unittest.main()
