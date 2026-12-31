"""Daemon boundary regressions with in-memory Windows APIs and a scripted FIFO."""
from __future__ import annotations

import ctypes
import io
import math
import ntpath
import os
import stat
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

from recursion_core import win32
from recursion_core.control_transport.framing import decode_body, encode_frame
from recursion_core.daemon import RUN_ID, engine_exec, engine_user
from recursion_core.daemon import _run_context as context
from recursion_core.daemon import _run_observers as observers
from recursion_core.daemon import _summary_cache as cache
from recursion_core.daemon import _win32_qos as qos
from recursion_core.daemon import _win32_result_publish as publish
from recursion_core.daemon import _win32_run_slots as slots
from recursion_core.daemon._frame_scalar import _frame_scalar


class RunContextTests(unittest.TestCase):
    def test_partial_launch_does_not_publish_a_process_only_abandon_can_lose(self):
        for group, process in ((None, object()), ("unit", None)):
            ctx = context.RunContext("one")
            self.assertFalse(ctx.launched(group, process))
            self.assertTrue(ctx.abandon())
            self.assertIsNone(ctx.process)

    def test_shared_binding_restores_each_threads_own_outer_run(self):
        binding = context.bound_run(context.RunContext("shared"))
        entered, leave = threading.Event(), threading.Event()

        def worker():
            with context.bound_run("worker"):
                with binding:
                    entered.set()
                    self.assertTrue(leave.wait(5))
                return context._current.ctx

        with ThreadPoolExecutor(1) as pool, context.bound_run("caller"):
            with binding:
                task = pool.submit(worker)
                self.assertTrue(entered.wait(5))
            # Exit the first binding before the second, across threads.
            leave.set()
            self.assertEqual((context._current.ctx, task.result(5)), ("caller", "worker"))

    def test_arbitrary_precision_wait_clamps_before_float_conversion(self):
        self.assertEqual(context.bounded_wait_s(10 ** 400), context.MAX_WAIT_S)
        self.assertEqual(context.bounded_wait_s(-(10 ** 400)), 0.0)
        self.assertEqual(context.bounded_wait_s(math.nan), 0.0)

    def test_wait_needs_a_number(self):
        for bad in (True, "5", False):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                context.bounded_wait_s(bad)

    def test_abandon_wakes_waiters_and_ends_the_wait(self):
        ctx = context.RunContext("one")
        with mock.patch.object(ctx.changed, "notify_all") as wake:
            self.assertTrue(ctx.abandon())
            wake.assert_called_once_with()
        with mock.patch.object(ctx.changed, "wait", side_effect=AssertionError("waited")):
            self.assertFalse(ctx.wait_started(1))

    def test_finished_without_launch_cannot_be_published_later(self):
        for result in (None, {"status": "error"}):
            ctx = context.RunContext("one")
            ctx.finished(result)
            with mock.patch.object(ctx.changed, "wait", side_effect=AssertionError("waited")):
                self.assertFalse(ctx.wait_started(1))
            self.assertFalse(ctx.launched("late", object()))

    def test_a_second_publication_cannot_replace_the_process_to_stop(self):
        ctx = context.RunContext("one")
        first = object()
        self.assertTrue(ctx.launched("first", first))
        self.assertFalse(ctx.launched("second", object()))
        self.assertEqual((ctx.cgroup, ctx.process), ("first", first))


class ObserverTests(unittest.TestCase):
    def test_close_failure_makes_unit_unreadable(self):
        api = NS(O_RDONLY=0, O_NOFOLLOW=1, O_NONBLOCK=2, open=lambda path, flags: 7,
                 fstat=lambda fd: NS(st_mode=stat.S_IFREG, st_size=0),
                 read=lambda fd, count: b"", close=mock.Mock(side_effect=OSError))
        with mock.patch.object(observers, "os", api):
            self.assertIsNone(observers._unit_bytes("unit"))
        api.close.assert_called_once_with(7)

    def test_unavailable_home_does_not_break_the_profile_probe(self):
        with (mock.patch.dict(sys.modules, pwd=None), mock.patch.object(Path, "home", side_effect=RuntimeError)):
            self.assertEqual(observers._candidate_homes({}), [])

    def test_removal_uses_the_same_identity_and_equality_as_add(self):
        class Callback:
            def __eq__(self, other):
                return False

            def __call__(self, *args):
                pass

        reg, callback = observers.RunObserverRegistry(), Callback()
        reg.add(callback)
        reg.add(callback)
        reg.remove(callback)
        self.assertEqual(len(reg), 0)

    def test_failed_logging_cannot_abort_delivery_or_replace_first_interrupt(self):
        for failure in (ValueError(), GeneratorExit()):
            reg, last = observers.RunObserverRegistry(), mock.Mock()
            first = SystemExit(5)
            reg.add(mock.Mock(side_effect=first))
            reg.add(mock.Mock(side_effect=RuntimeError))
            reg.add(last)
            with (mock.patch.object(reg, "_failed", side_effect=failure),
                  self.assertRaises(SystemExit) as caught):
                reg.notify("run.stop", {}, {})
            self.assertIs(caught.exception, first)
            last.assert_called_once()

    def test_observer_edits_do_not_change_the_reply_or_the_next_delivery(self):
        reg, last = observers.RunObserverRegistry(), mock.Mock()
        params, answer = {"items": [1]}, {"run": {"state": "started"}}

        def edit(method, request, reply):
            request["items"].clear()
            reply["run"].clear()

        reg.add(edit)
        reg.add(last)
        reg.notify("run.start", params, answer)
        last.assert_called_once_with("run.start", {"items": [1]}, {"run": {"state": "started"}})
        self.assertEqual((params, answer), ({"items": [1]}, {"run": {"state": "started"}}))

    def test_deep_run_record_is_detached(self):
        value = leaf = []
        for _ in range(5000):
            value = [value]
        shown = observers.observe_run_record(None, {"detail": value})["detail"]
        for _ in range(5000):
            shown = shown[0]
        shown.append(1)
        self.assertEqual(leaf, [])

    def test_bad_home_does_not_hide_a_valid_account_home(self):
        home = str(Path.cwd())
        pwd = NS(getpwuid=lambda uid: NS(pw_dir=home))
        with (mock.patch.dict(sys.modules, pwd=pwd), mock.patch.object(os, "geteuid", return_value=1, create=True)):
            for invalid in (home + "\0bad", 123):
                with self.subTest(invalid=invalid):
                    self.assertEqual(observers._candidate_homes({"HOME": invalid}), [Path(home)])

    def read_unit(self, body):
        incoming = io.BytesIO(body)
        limit = observers._UNIT_MARKER_MAX

        def read(fd, size):
            self.assertLessEqual(size, limit + 1 - incoming.tell())
            return incoming.read(min(size, 3))

        info = NS(st_mode=stat.S_IFREG, st_size=5)
        api = NS(O_RDONLY=0, O_NOFOLLOW=1, O_NONBLOCK=2, open=lambda path, flags: 4,
                 fstat=lambda fd: info, read=read, close=mock.Mock())
        with mock.patch.object(observers, "os", api):
            data = observers._unit_bytes("unit")
        api.close.assert_called_once_with(4)
        return data

    def test_short_unit_reads_continue_to_eof(self):
        self.assertEqual(self.read_unit(b"unit\nmore"), b"unit\nmore")

    def test_growth_past_the_marker_limit_is_refused(self):
        self.assertIsNone(self.read_unit(b"x" * (observers._UNIT_MARKER_MAX + 2)))

    def test_bad_unit_path_is_an_unreadable_unit(self):
        with mock.patch.multiple(os, O_NOFOLLOW=1, O_NONBLOCK=2, create=True):
            self.assertIsNone(observers._unit_bytes("bad\0name"))


class CacheTests(unittest.TestCase):
    def test_status_budget_must_hold_at_least_an_empty_object(self):
        from recursion_core.daemon import control_adapter

        for budget in (-1, 1, True, math.nan, math.inf, 50.5):
            with (self.subTest(budget=budget), mock.patch.object(control_adapter, "RESULT_STATUS_BYTES", budget),
                  self.assertRaises(ValueError)):
                control_adapter._status_result({"status": "ok"})

    def test_limits_and_charges_are_nonnegative_plain_integers(self):
        for bad in (-1, True, 0.5, math.nan, math.inf, "1"):
            for args in ((bad, 10), (2, bad)):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    cache.SummaryCache(*args)

    def test_invalid_charge_cannot_poison_accounting_or_remove_an_entry(self):
        for bad in (-1, True, 0.5, math.nan, math.inf, "1"):
            store = cache.SummaryCache(1, 10)
            store.put("a", (1,), {}, 2)
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    store.put("a", (2,), {}, bad)
                self.assertEqual((store.size, store.get("a", (1,))), (2, {}))

    def test_both_cache_boundaries_detach_nested_members(self):
        store = cache.SummaryCache(2, 100)
        row = {"detail": [{"id": 1}]}
        store.put("a", (1,), row, cache.wire_size(row))
        row["detail"][0].clear()
        first = store.get("a", (1,))
        first["detail"].append(2)
        self.assertEqual(store.get("a", (1,)), {"detail": [{"id": 1}]})

    def test_deep_tuple_and_list_summaries_do_not_reenter_the_codec(self):
        for root in (lambda value: [value], lambda value: {"detail": (value,)}):
            node = leaf = []
            for _ in range(100000):
                node = [node]
            copied = cache.copy_summary(root(node))
            current = copied[0] if isinstance(copied, list) else copied["detail"][0]
            for _ in range(100000):
                current = current[0]
            current.append("mine")
            self.assertFalse(leaf)

    def test_a_container_copy_override_cannot_share_cache_storage(self):
        class Shared(dict):
            def copy(self):
                return self

        original = Shared(detail=Shared(items=[1]))
        cache.copy_summary(original)["detail"]["items"].clear()
        self.assertEqual(original["detail"]["items"], [1])

    def test_invalid_run_ids_are_not_looked_up_even_in_live_results(self):
        class Name(str):
            pass

        for bad in (Name("run"), "run\0", [], True, "../other"):
            with self.subTest(bad=bad):
                result = cache.observe_cached_result(
                    bad, full=True, state_dir=Path.cwd(), starter_results={"run": {}, "run\0": {}, "../other": {}},
                    run_id_re=RUN_ID, lock=threading.Lock(), list_cache=None, status_cache=None,
                    lstat_fn=None, read_fn=None, live_summary_fn=lambda *_: "live")
                self.assertIsNone(result)

    def test_tiny_status_budgets_even_when_field_names_do_not_fit(self):
        from recursion_core.daemon import control_adapter

        for budget in (2, 20, 60):
            with mock.patch.object(control_adapter, "RESULT_STATUS_BYTES", budget):
                shown = control_adapter._status_result(dict.fromkeys(cache._STATUS_RESULT_KEYS, "x" * 512))
                self.assertLessEqual(cache.wire_size(shown), budget)


class FrameTests(unittest.TestCase):
    def test_surrogate_rewrite_reads_stored_text(self):
        class Text(str):
            def __iter__(self):
                return iter("ok")

        framed = _frame_scalar({Text("\ud800"): [Text("bad\udfff")]})
        self.assertEqual(framed, {"\ufffd": ["bad\ufffd"]})

    def test_numeric_keys_cannot_make_duplicate_or_nonfinite_frame_keys(self):
        data = {1: "n", "1": "s", "1~2": 2, math.inf: 3, None: 4, "null": 5}
        framed = _frame_scalar(data)
        self.assertEqual(decode_body(encode_frame(framed)[4:]),
                         {"1~3": "n", "1": "s", "1~2": 2, "null~2": 3, "null~3": 4, "null": 5})


class TuningTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.multiple(qos, _GC_ACTIVE=0, _GIL_ACTIVE=0, _GC_MODIFIED=False,
                                              _GIL_MODIFIED=False, _GIL_SAVED_INTERVAL=None,
                                              _GC_SAVED_THRESHOLD=None, _TIMER_ACTIVE=0, _TIMER_WINMM=None,
                                              _APPLIED=None))
        self.enterContext(mock.patch.object(qos, "_gil_tuning_eligible", return_value=True))
        self.enterContext(mock.patch.object(qos, "gc", NS(get_threshold=lambda: (0, 10, 10))))
        self.enterContext(mock.patch.object(sys, "setswitchinterval"))
        self.dll = mock.Mock()
        self.ct = NS(WinDLL=lambda *a, **k: self.dll, c_uint=ctypes.c_uint, c_int=ctypes.c_int,
                     c_uint32=ctypes.c_uint32, c_void_p=ctypes.c_void_p, byref=ctypes.byref,
                     sizeof=ctypes.sizeof, ArgumentError=ctypes.ArgumentError)
        self.enterContext(mock.patch.object(qos, "_win32_ctypes", return_value=self.ct))

    def test_integer_cannot_release_someone_elses_runtime(self):
        class Pretend(tuple):
            pass

        token = qos.enter_daemon_runtime_tuning()
        for bad in (1, -1, 2, 100, Pretend((True, True))):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                qos.leave_daemon_runtime_tuning(bad)
        self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 1))
        qos.leave_daemon_runtime_tuning(token)

    def test_failed_token_allocation_releases_both_references(self):
        with mock.patch.object(qos, "_TuningToken", side_effect=MemoryError), self.assertRaises(MemoryError):
            qos.enter_daemon_runtime_tuning()
        self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (0, 0))

    def test_unavailable_timer_release_prevents_acquisition(self):
        del self.dll.timeEndPeriod
        self.dll.timeBeginPeriod.return_value = 0
        self.assertFalse(qos.enter_daemon_timer_tuning())
        self.dll.timeBeginPeriod.assert_not_called()

    def test_null_process_handle_does_not_record_success(self):
        self.dll.GetCurrentProcess.return_value = None
        self.assertFalse(qos.opt_out_win32_ecoqos())
        self.dll.SetProcessInformation.assert_not_called()

    def test_argument_errors_are_best_effort_failures(self):
        self.dll.SetProcessInformation.side_effect = ctypes.ArgumentError
        self.dll.SetThreadInformation.side_effect = ctypes.ArgumentError
        self.dll.timeBeginPeriod.side_effect = ctypes.ArgumentError
        for call in (qos.opt_out_win32_ecoqos, qos.apply_win32_worker_qos, qos.enter_daemon_timer_tuning):
            with self.subTest(call=call):
                self.assertFalse(call())
        self.dll.SetThreadPriority.assert_called_once()


class WindowsTests(unittest.TestCase):
    def setUp(self):
        self.api = mock.MagicMock(_INVALID=-1, Win32Refused=win32.Win32Refused, _IO_STATUS_BLOCK=ctypes.c_uint64)
        self.api._nt_open.return_value = (0, 32)
        self.set_info = self.api._ntdll.NtSetInformationFile
        self.set_info.return_value = 0
        self.enterContext(mock.patch.object(win32, "_api", self.api, create=True))
        self.enterContext(mock.patch.multiple(publish, _BOUND_SET_INFO=None, _RENAME_TEMPLATES={}))
        self.enterContext(mock.patch.object(publish, "is_native_win32", return_value=False))
        self.real = self.api.Api.return_value
        self.real.probe_attributes.return_value = NS(is_dir=True, is_reparse=False)
        self.real.open_root_attr.return_value = 11
        self.real.local_volume.return_value = True

    def test_handle_must_fit_a_pointer_without_truncation(self):
        for invalid in (True, -2, sys.maxsize * 2 + 3, "2", 2.0, publish.RenameCapableTempFile(True)):
            with self.subTest(handle=invalid):
                self.assertFalse(publish.rename_temp_handle_in_place(invalid))
                self.assertFalse(publish.mark_handle_delete_on_close(invalid))
        self.set_info.assert_not_called()

    def test_invalid_parent_cannot_create_a_temp_file(self):
        for handle in (True, -1, -2, "2", sys.maxsize * 2 + 3):
            with self.subTest(handle=handle):
                self.assertIsNone(publish.create_rename_capable_slot_tmp(handle))
        self.api._nt_open.assert_not_called()

    def test_ambiguous_windows_leaf_is_not_published(self):
        for leaf in ("con.txt", "COM1", "x.", "x ", "x\n", "x?", 'x"', "x\x7f", "x*"):
            with self.subTest(leaf=leaf):
                self.assertFalse(publish.rename_temp_handle_in_place(3, leaf))
        self.set_info.assert_not_called()
        self.assertTrue(publish.rename_temp_handle_in_place(3, "ok-\u00e9"))

    def test_truthy_string_never_authorizes_replacement(self):
        self.assertFalse(publish.rename_temp_handle_in_place(3, replace_if_exists="false"))
        self.set_info.assert_not_called()

    def test_pending_status_is_not_a_completed_rename_or_delete(self):
        self.set_info.return_value = 0x103
        self.assertFalse(publish.rename_temp_handle_in_place(3))
        self.assertFalse(publish.mark_handle_delete_on_close(3))

    def test_argument_conversion_failure_is_an_unsuccessful_publication(self):
        self.set_info.side_effect = ctypes.ArgumentError
        for call in (publish.rename_temp_handle_in_place, publish.mark_handle_delete_on_close):
            with self.subTest(call=call):
                self.assertFalse(call(3))

    def test_temp_cleanup_error_keeps_wrapper_interruption_as_context(self):
        interrupted = SystemExit()
        failed = OSError()
        with (mock.patch.object(publish, "RenameCapableTempFile", side_effect=interrupted),
              mock.patch.object(publish, "mark_handle_delete_on_close", side_effect=failed),
              self.assertRaises(OSError) as caught):
            publish.create_rename_capable_slot_tmp(5)
        self.assertIs(caught.exception, failed)
        self.assertIs(caught.exception.__context__, interrupted)
        self.api._release.assert_called_once_with(32)

    def test_failed_final_parent_release_does_not_leak_child(self):
        with mock.patch.object(slots, "os", NS(path=ntpath, fspath=os.fspath)):
            self.api._release.side_effect = [SystemExit, None]
            with self.assertRaises(SystemExit):
                slots._win32_open_dir_no_reparse(r"C:\runs")
            self.assertEqual(self.api._release.call_args_list, [mock.call(11), mock.call(32)])

    def test_invalid_child_cannot_open_another_directory(self):
        for bad in ("a/b", "a\\b", "x\0", "..", "con", "a:stream"):
            with self.subTest(bad=bad):
                self.assertIsNone(slots._win32_open_child_dir(self.api, self.real, 11, bad, 1, 1))
        self.api._nt_open.assert_not_called()

    def test_run_directory_must_already_be_a_direct_child(self):
        with mock.patch.object(slots, "os", NS(path=ntpath, fspath=os.fspath)):
            for other in ("C:\\bad\0\\..\\kit\\run", r"C:\kit\inside\..\run", "C:\\\u212ait\\run"):
                with self.subTest(path=other):
                    self.assertIsNone(slots._win32_open_run_dir_under(11, r"C:\kit", other))
            self.api._nt_open.assert_not_called()
            self.assertEqual(slots._win32_open_run_dir_under(11, r"C:\kit", r"C:\KIT\run"), 32)


class SlotTests(unittest.TestCase):
    def setUp(self):
        self.delete = self.enterContext(mock.patch.object(slots, "_win32_delete_and_close"))
        self.close = self.enterContext(mock.patch.object(slots, "_win32_close_handle"))
        self.enterContext(mock.patch.object(slots, "_win32_create_slot_tmp", return_value=2))
        self.enterContext(mock.patch.object(qos, "apply_win32_worker_qos", return_value=True))
        self.pool = slots._Win32RunSlotPool(lambda rid: None, size=1)
        self.addCleanup(self.pool.close)

    def test_interrupted_start_after_native_start_retains_worker(self):
        original = threading.Thread.start
        started = []

        def start(worker):
            started.append(worker)
            original(worker)
            raise SystemExit

        with mock.patch.object(threading.Thread, "start", start), self.assertRaises(SystemExit):
            self.pool.activate()
        try:
            self.assertIs(self.pool._thread, started[0])
            self.assertTrue(self.pool._activated)
        finally:
            self.pool.close()
            started[0].join(5)
        self.assertFalse(started[0].is_alive())

    def test_qos_interruption_allows_restart(self):
        self.pool._activated, self.pool._thread = True, threading.current_thread()
        with mock.patch.object(qos, "apply_win32_worker_qos", side_effect=SystemExit), self.assertRaises(SystemExit):
            self.pool._refill_loop()
        self.assertEqual((self.pool._thread, self.pool._activated), (None, False))

    def test_close_timeout_releases_creator_when_last_mint_finishes(self):
        entered, resume = threading.Event(), threading.Event()

        def create(run_id):
            entered.set()
            resume.wait(5)

        self.pool._creator = create
        self.pool.activate()
        worker = self.pool._thread
        try:
            self.assertTrue(entered.wait(5))
            self.pool.close(0)
        finally:
            resume.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual((self.pool._thread, self.pool._creator), (None, None))

    def test_interrupt_between_mint_and_enqueue_releases_both_handles(self):
        self.pool._activated, self.pool._thread = True, threading.current_thread()
        with (mock.patch.object(self.pool, "_mint", return_value=("run", None, 1, 2)),
              mock.patch.object(self.pool, "_ready", mock.MagicMock(**{"append.side_effect": SystemExit})),
              self.assertRaises(SystemExit)):
            self.pool._refill_loop()
        self.delete.assert_called_once_with(2)
        self.close.assert_called_once_with(1)

    def test_interrupted_acquire_does_not_lose_the_slot(self):
        self.pool._activated = True
        self.pool._ready.append(("run", None, 1, 2))
        with mock.patch.object(slots, "time", NS(monotonic=mock.Mock(side_effect=SystemExit))), self.assertRaises(SystemExit):
            self.pool.acquire()
        self.pool.close()
        self.delete.assert_called_once_with(2)
        self.close.assert_called_once_with(1)

    def test_discard_cleans_even_when_notification_is_interrupted(self):
        self.pool._claimed["run"] = (None, 1, 2)
        with mock.patch.object(self.pool._cond, "notify_all", side_effect=SystemExit), self.assertRaises(SystemExit):
            self.pool.discard("run")
        self.delete.assert_called_once_with(2)
        self.close.assert_called_once_with(1)

    def test_discard_and_take_ignore_non_string_ids(self):
        class Alias(str):
            pass

        self.pool._claimed["run"] = (None, 1, 2)
        self.pool._in_flight["run"] = 1.0
        for bad in (Alias("run"), [], True):
            with self.subTest(bad=bad):
                self.pool.release_debt(bad)
                self.assertIn("run", self.pool._in_flight)
                self.assertFalse(self.pool.discard(bad))
                self.assertIsNone(self.pool.take(bad))

    def test_fresh_debt_hint_expires_when_only_old_claims_remain(self):
        self.pool._activated = True
        self.pool._ready.extend((rid, None, None, None) for rid in ("old", "fresh"))
        clock = NS(monotonic=mock.Mock(side_effect=[1.0, 1.0, 100.0, 100.0]))
        with mock.patch.object(slots, "time", clock):
            self.pool.acquire()
            self.assertTrue(self.pool.is_hot_path_busy())
            self.pool.acquire()
            self.pool.release_debt("fresh")
            self.assertFalse(self.pool.is_hot_path_busy())

    def test_invalid_close_wait_still_releases_slots(self):
        for bad in (True, "1", -1, math.nan, -math.inf):
            with self.subTest(bad=bad):
                self.pool._claimed["run"] = (None, 1, 2)
                with self.assertRaises(ValueError):
                    self.pool.close(bad)
                self.assertFalse(self.pool._claimed)

    def test_interrupted_worker_check_still_releases_slots(self):
        self.pool._thread = mock.Mock()
        self.pool._thread.is_alive.side_effect = [SystemExit, False]
        self.pool._ready.append(("run", None, 1, 2))
        with self.assertRaises(SystemExit):
            self.pool.close()
        self.delete.assert_called_once_with(2)
        self.close.assert_called_once_with(1)

    def test_interrupted_close_notification_releases_claims(self):
        self.pool._claimed["run"] = (None, 1, 2)
        with mock.patch.object(self.pool._cond, "notify_all", side_effect=SystemExit), self.assertRaises(SystemExit):
            self.pool.close()
        self.delete.assert_called_once_with(2)
        self.close.assert_called_once_with(1)

    def test_failed_acquisition_wakeup_does_not_leave_an_unowned_claim(self):
        self.pool._activated = True
        self.pool._ready.append(("run", None, 1, 2))
        with mock.patch.object(self.pool._cond, "notify_all", side_effect=SystemExit), self.assertRaises(SystemExit):
            self.pool.acquire()
        self.assertFalse(self.pool._claimed or self.pool._in_flight)
        self.assertEqual(self.pool.acquire(), ("run", 1, 2))

    def test_only_a_confirmed_fresh_directory_is_ever_removed(self):
        self.pool._creator = lambda rid: ("folder", "false", 1)
        with mock.patch.object(os, "rmdir") as remove:
            self.assertIsNone(self.pool._mint())
        remove.assert_not_called()
        self.close.assert_called_once_with(1)


class ExecTests(unittest.TestCase):
    def read(self, body):
        stream = io.BytesIO(b"%d\n" % len(body) + body)
        api = NS(open=lambda path, flags: 7, close=mock.Mock(), O_RDONLY=0, O_NOFOLLOW=1, O_CLOEXEC=2,
                 fstat=lambda fd: NS(st_mode=stat.S_IFIFO, st_uid=5), geteuid=lambda: 5,
                 read=lambda fd, count: stream.read(min(count, 17)), fsencode=lambda v: v.encode("utf-8", "surrogateescape"))
        try:
            with mock.patch.object(engine_exec, "os", api):
                return engine_exec.read_env("fifo")
        finally:
            api.close.assert_called_once_with(7)

    def test_nesting_over_the_codec_limit_is_bad_environment_data(self):
        with self.assertRaises(ValueError):
            self.read(b"[" * engine_exec.MAX_ENV_BYTES)

    def test_environment_cannot_contain_unencodable_text(self):
        with self.assertRaises(ValueError):
            self.read(b'{"A":"\\ud800"}')

    def test_names_are_unique_in_the_exec_encoding(self):
        with self.assertRaises(ValueError):
            self.read(b'{"\\u00e9":"first","\\udcc3\\udca9":"second"}')
        self.assertEqual(self.read(b'{"OK":"' + b"x" * 4096 + b'"}'), {"OK": "x" * 4096})

    def test_invalid_launch_words_are_rejected_before_opening_the_fifo(self):
        executable = str(Path.cwd() / "engine")
        for word in ("x\0y", None, b"text"):
            with (self.subTest(word=word), mock.patch.object(engine_exec, "read_env") as read,
                  mock.patch.object(os, "execve", create=True) as launch,
                  mock.patch.object(os, "_exit", side_effect=SystemExit) as leave,
                  mock.patch.object(sys, "stderr", io.StringIO())):
                with self.assertRaises(SystemExit):
                    engine_exec.main(["shim", "env", "--", executable, word])
                leave.assert_called_once_with(127)
                read.assert_not_called()
                launch.assert_not_called()

    def test_exec_uses_the_same_argv_it_validated(self):
        executable = str(Path.cwd() / "engine")
        argv = ["shim", "env", "--", executable, "ok"]

        def read(path):
            argv[3:] = ["changed"]
            return {}

        with (mock.patch.object(engine_exec, "read_env", read), mock.patch.object(os, "execve", create=True) as launch,
              mock.patch.object(os, "_exit", side_effect=AssertionError("unexpected exit"))):
            engine_exec.main(argv)
        launch.assert_called_once_with(executable, [executable, "ok"], {})


class EngineUserTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(engine_user, "_account_uid", return_value=1001))
        self.enterContext(mock.patch.object(engine_user.os, "lstat", side_effect=FileNotFoundError))
        self.root = Path.cwd()
        self.linger = NS(stdout="no", stderr="", returncode=0)
        self.active = NS(stdout="inactive", stderr="", returncode=3)
        self.ask = mock.Mock(side_effect=lambda argv, **kw: self.linger if argv[0] == "loginctl" else self.active)

    def probe(self, operator=1000):
        return engine_user.check_engine_no_user_manager("engine", 1001, operator_uid=operator,
                                                         runtime_root=self.root, call=self.ask)

    def test_operator_uid_fits_uid_t(self):
        for uid in (2 ** 32 - 1, 2 ** 32 + 1001):
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                self.probe(uid)
        self.ask.assert_not_called()

    def test_a_malformed_account_uid_does_not_confirm_identity(self):
        for value in (1001.0, True):
            with (self.subTest(value=value), mock.patch.object(engine_user, "_account_uid", return_value=value),
                  self.assertRaises(ValueError)):
                engine_user.check_engine_no_user_manager("engine", int(value), operator_uid=1000,
                                                         runtime_root=self.root, call=self.ask)
        self.ask.assert_not_called()

    def test_relative_socket_root_cannot_prove_absence(self):
        for path in ("relative", str(self.root) + "\0bad"):
            with self.subTest(root=path):
                self.root = path
                with self.assertRaises(engine_user.EngineManagerPresent):
                    self.probe()
                with self.assertRaises(engine_user.EngineManagerPresent):
                    engine_user.signin_without_session_bus({}, 1001, path)
                self.ask.assert_not_called()

    def test_no_session_requires_a_completed_negative_probe(self):
        self.linger.stderr = "is not logged in or lingering"
        for code, answer in ((1, "yes"), (-9, ""), (True, ""), (127, "")):
            self.linger.returncode, self.linger.stdout = code, answer
            with self.subTest(code=code), self.assertRaises(engine_user.EngineManagerPresent):
                self.probe()

    def test_only_inactive_exit_status_confirms_absence(self):
        for code in (True, -9, 4, 127, 3.0):
            self.active.returncode = code
            with self.subTest(code=code), self.assertRaises(engine_user.EngineManagerPresent):
                self.probe()
        self.active.returncode = 3
        self.assertEqual(self.probe()["user_manager"], "inactive")

    def test_malformed_probe_text_is_doubt(self):
        for output in (b"no", "\u00a0no", 1, "\x1cno"):
            self.linger.stdout = output
            with self.subTest(output=output), self.assertRaises(engine_user.EngineManagerPresent):
                self.probe()

    def test_an_empty_command_is_not_a_launcher(self):
        with self.assertRaises(engine_user.SessionLaunchRefused):
            engine_user.refuse_session_launch(["", "arg"])

    def test_session_check_uses_a_snapshot_during_name_resolution(self):
        argv = ["systemd-run", "-M", "host", "--", "/x"]

        def resolve(name):
            argv[1:] = ["--", "/x"]
            return name

        with mock.patch.object(os.path, "realpath", resolve), self.assertRaises(engine_user.SessionLaunchRefused):
            engine_user.refuse_session_launch(argv)

    def test_pam_refusal_does_not_echo_untrusted_argument(self):
        with self.assertRaises(engine_user.SessionLaunchRefused) as caught:
            engine_user.refuse_session_launch(["systemd-run", "-pPAMName=\n\u00e9" + "x" * 5000])
        message = str(caught.exception)
        self.assertTrue(message.isascii() and message.isprintable())
        self.assertLess(len(message), 200)

    def test_bus_probe_requires_an_environment_mapping_of_valid_text(self):
        for env in ("HOME", [], {b"DBUS_SESSION_BUS_ADDRESS": "v"}, {"XDG_RUNTIME_DIR": None},
                    {"HOME": "x\0y"}, {"XDG_RUNTIME_DIR": str(self.root) + "\0bad"}):
            with self.subTest(env=env), self.assertRaises(engine_user.EngineManagerPresent):
                engine_user.signin_without_session_bus(env, 1001, self.root)


if __name__ == "__main__":
    unittest.main()
