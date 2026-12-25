"""Nested job, suspended-token verification and persistent worker contracts."""
from __future__ import annotations

import ast
import ctypes
import hashlib
import os
import secrets
import subprocess
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest import mock

from recursion_core.win32 import lpac_pool as lp

NATIVE = os.name == "nt" and hasattr(ctypes, "WinDLL")
SOURCE = Path(lp.__file__)
STATE = lp.SlotState


class RecordingBackend:
    """Track ordering, job lifetimes and exclusivity independently of the pool."""

    def __init__(self, status=True, mask=2):
        self.result = status, mask
        self.calls, self.profiles, self.launches = [], [], []
        self.jobs = {}
        self._lock = threading.Lock()
        self._active = set()
        self._next_handle = 100
        self._sessions = 7
        self.on_dispatch = None
        self.peak = 0

    def _handle(self):
        self._next_handle += 1
        return self._next_handle

    def create_job(self, limits):
        handle = self._handle()
        self.jobs[handle] = limits
        self.calls.append(("job", handle))
        return handle

    def create_profile(self, name):
        if name in self.profiles:
            raise AssertionError("profile created twice")
        self.profiles.append(name)
        self.calls.append(("profile", name))
        return f"S-1-15-2-{self._handle()}"

    def create_desktop(self, slot):
        self.calls.append(("desktop", slot.slot_id))
        return self._handle(), self._handle()

    def launch(self, slot, attributes, flags):
        slot.worker_pid = self._handle()
        slot.worker_handle = self._handle()
        slot.worker_start_time = self._handle()
        self.launches.append((attributes, flags))
        self.calls.append(("suspended", slot.worker_handle))

    def access_check(self, slot):
        if slot.state is not STATE.VERIFYING:
            raise AssertionError(slot.state)
        self.calls.append(("access", slot.worker_handle))
        return self.result

    def resume_thread(self, slot):
        self.calls.append(("resume", slot.worker_handle))

    def terminate_job(self, slot):
        self.calls.append(("terminate_job", slot.slot_job))
        del self.jobs[slot.slot_job]
        slot.slot_job = slot.worker_handle = 0

    def terminate_process(self, slot):
        self.calls.append(("terminate_process", slot.worker_handle))

    def dispatch(self, slot, argv):
        with self._lock:
            if slot.slot_id in self._active or slot.state is not STATE.BUSY:
                raise AssertionError("slot reused while busy")
            self._active.add(slot.slot_id)
            self.peak = max(self.peak, len(self._active))
            self.calls.append(("pipe", slot.worker_handle))
        try:
            if self.on_dispatch:
                self.on_dispatch(slot)
            return {"slot": slot.slot_id, "argv": argv}
        finally:
            with self._lock:
                self._active.remove(slot.slot_id)

    def logon_session_count(self):
        return self._sessions

    def close(self, slots, pool_job):
        with self._lock:
            if any(slots[i].slot_job for i in self._active):
                raise AssertionError("pool closed while dispatch in flight")
        self.calls.append(("close", pool_job))
        self.jobs.clear()


class LpacTests(unittest.TestCase):
    def setUp(self):
        self.backend = RecordingBackend()

    def pool(self, size=1, **kwargs):
        pool = lp.LpacPool(self.backend, pool_size=size, **kwargs)
        self.addCleanup(pool.close)
        return pool

    def refused(self, code, method, *args, **kwargs):
        with self.assertRaises(lp.LpacRefused) as result:
            method(*args, **kwargs)
        self.assertEqual(result.exception.code, code)
        return result.exception

    def names(self):
        return [name for name, _ in self.backend.calls]

    def test_class46_banned(self):
        """AT-W30B-01. Neither spelling nor a literal numeric query is permitted."""
        text = SOURCE.read_text(encoding="ascii")
        self.assertNotIn("TokenIsLessPrivilegedAppContainer", text)
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "attr", getattr(node.func, "id", ""))
                if name == "GetTokenInformation":
                    numbers = [arg.value for arg in node.args if isinstance(arg, ast.Constant)]
                    self.assertNotIn(46, numbers)
        self.assertNotIn("LogonUser", text)

    def test_accesscheck_mask_not_0x2(self):
        """AT-W30B-02. Never resume on a false status or inexact grant."""
        for status, mask, code in (
            (True, 3, "E_LPAC_ACCESS_MASK"), (True, 0, "E_LPAC_ACCESS_MASK"),
            (True, 6, "E_LPAC_ACCESS_MASK"), (True, 2.0, "E_LPAC_ACCESS_MASK"),
            (False, 2, "E_LPAC_ACCESSCHECK"), (False, 0, "E_LPAC_ACCESSCHECK"),
            (1, 2, "E_LPAC_ACCESSCHECK"),
        ):
            with self.subTest(status=status, mask=mask):
                self.backend = RecordingBackend(status, mask)
                pool = self.pool()
                self.refused(code, pool.provision_slot, 0)
                slot = pool.slots[0]
                self.assertIs(slot.state, STATE.QUARANTINED)
                self.assert_launch_cleaned(slot)
                self.assertNotIn("resume", self.names())
                self.refused("E_LPAC_SLOT_QUARANTINED", pool.provision_slot, 0)
                self.refused("E_LPAC_POOL_EXHAUSTED", pool.run_command, ("tool",))
                self.assertNotIn("pipe", self.names())

    def assert_launch_cleaned(self, slot):
        job, worker = self.backend.calls[-5][1], self.backend.calls[-4][1]
        self.assertEqual(self.backend.calls[-5:], [
            ("job", job), ("suspended", worker), ("access", worker),
            ("terminate_process", worker), ("terminate_job", job),
        ])
        self.assertEqual((slot.slot_job, slot.worker_handle), (0, 0))
        self.assertEqual(set(self.backend.jobs), {slot.pool_job})

    def test_capability_sid_excess(self):
        """AT-W30B-03. An allowlist alone never adds capabilities to a worker."""
        internet = "S-1-15-3-1"
        self.refused("E_LPAC_CAPABILITY_EXCESS", self.pool, capabilities=(internet,))
        self.refused("E_LPAC_CAPABILITY_EXCESS", self.pool,
                     allowed_capabilities=("internetClient",), capabilities=("internetClient",))
        pool = self.pool(allowed_capabilities=(internet,)).provision()
        self.assertEqual(pool.slots[0].capabilities, ())
        self.refused("E_LPAC_CAPABILITY_EXCESS", pool.run_command, ("work",), capabilities=(internet,))
        self.assertNotIn("pipe", self.names())

    def test_explicitly_requested_sid(self):
        requested = ("S-1-15-3-4",)
        pool = self.pool(allowed_capabilities=requested, capabilities=requested).provision()
        slot = pool.slots[0]
        attrs, _ = self.backend.launches[0]
        self.assertEqual(attrs[lp.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES],
                         (slot.appcontainer_sid, requested))
        self.assertEqual(pool.run_command(["tool"], capabilities=requested)["slot"], 0)
        self.refused("E_LPAC_CAPABILITY_EXCESS", pool.run_command, ["tool"],
                     capabilities=("S-1-15-3-5",))

    def test_pool_shape_and_profile_names(self):
        for bad in (0, -1, 17, 4.0, True):
            self.assertRaises(ValueError, self.pool, bad)
        for nonce in ("", "123", "X" * 16, "0" * 17):
            self.assertRaises(ValueError, self.pool, install_nonce_hex16=nonce)
        self.assertEqual(lp.POOL_SIZE_DEFAULT, 4)
        self.assertEqual(lp.POOL_SIZE_MAX, 16)
        pool = self.pool(16, install_nonce_hex16="0123456789abcdef")
        self.assertTrue(all(s.state is STATE.COLD for s in pool.slots))
        pool.provision()
        self.assertEqual(len(self.backend.profiles), 16)
        self.assertEqual(len({s.pool_job for s in pool.slots}), 1)
        self.assertEqual(len({s.slot_job for s in pool.slots}), 16)
        self.assertEqual(len({s.desktop for s in pool.slots}), 16)
        for i, slot in enumerate(pool.slots):
            self.assertEqual(slot.appcontainer_name, f"csl.slot.{i}.0123456789abcdef")
            self.assertEqual(slot.profile_created_count, 1)
            self.assertEqual(slot.commands_run, 0)
            self.assertIs(slot.state, STATE.IDLE)

    def test_attributes_and_suspended_order(self):
        slot = self.pool().provision_slot()
        attrs, flags = self.backend.launches[0]
        self.assertEqual(flags, 0x00080404)
        self.assertEqual(set(attrs), {0x20002, 0x20007, 0x20009, 0x2000D, 0x2000F})
        self.assertEqual(attrs[0x2000D], (slot.pool_job, slot.slot_job))
        self.assertEqual(attrs[0x2000F], 1)
        self.assertEqual(attrs[0x20009], (slot.appcontainer_sid, ()))
        self.assertEqual(attrs[0x20002], ("stdin", "stdout"))
        self.assertEqual(attrs[0x20007], (1 << 24) | (1 << 32) | (1 << 52) | (1 << 56))
        self.assertEqual(self.names(), ["job", "profile", "desktop", "job", "suspended", "access", "resume"])
        self.assertEqual(lp.REQUIRED_GRANTED_MASK, 2)
        self.assertEqual(lp.ALL_APP_PACKAGES_SID, "S-1-15-2-1")
        self.assertEqual(lp.ALL_RESTRICTED_APP_PACKAGES_SID, "S-1-15-2-2")

    def test_zero_breakaway(self):
        self.assertEqual(lp.POOL_JOB_LIMITS, 0x2400)
        self.assertEqual(lp.SLOT_JOB_LIMITS, 0x2408)
        for flag in (0x800, 0x1000, 0x1800):
            for arg in ("pool_job_limits", "slot_job_limits"):
                self.refused("E_LPAC_JOB_BREAKAWAY", self.pool, **{arg: lp.SLOT_JOB_LIMITS | flag})
        self.refused("E_LPAC_JOB_BREAKAWAY", self.pool, slot_job_limits=lp.POOL_JOB_LIMITS)
        self.assertEqual(self.backend.calls, [])
        slot = self.pool().provision_slot()
        self.assertEqual(self.backend.jobs[slot.pool_job], 0x2400)
        self.assertEqual(self.backend.jobs[slot.slot_job], 0x2408)

    def test_1000_commands_profiles_and_sessions(self):
        pool = self.pool().provision()
        slot = pool.slots[0]
        before = self.backend.logon_session_count()
        profiles = list(self.backend.profiles)
        original = slot.appcontainer_sid, slot.winsta, slot.desktop, slot.pool_job
        first_pid = slot.worker_pid
        for i in range(1000):
            result = pool.run_command(["test", str(i)])
            self.assertEqual(result["argv"], ("test", str(i)))
            self.assertIs(slot.state, STATE.IDLE)
            self.assertEqual(slot.commands_run, (i + 1) % 500)
        self.assertEqual(self.backend.logon_session_count() - before, 0)
        self.assertEqual(self.backend.profiles, profiles)
        self.assertEqual(original, (slot.appcontainer_sid, slot.winsta, slot.desktop, slot.pool_job))
        self.assertNotEqual(slot.worker_pid, first_pid)
        self.assertEqual(slot.profile_created_count, 1)
        self.assertEqual(self.names().count("pipe"), 1000)
        self.assertEqual(self.names().count("access"), 3)
        self.assertEqual(self.names().count("resume"), 3)
        self.assertEqual(self.names().count("terminate_job"), 2)
        self.assertEqual(len(self.backend.jobs), 2)

    def test_recycle_must_reverify(self):
        pool = self.pool().provision()
        slot = pool.slots[0]
        slot.commands_run = lp.SLOT_RECYCLE_AFTER - 1
        old = slot.slot_job
        self.backend.result = True, 3
        self.refused("E_LPAC_ACCESS_MASK", pool.run_command, ["last"])
        self.assertNotIn(old, self.backend.jobs)
        self.assertIs(slot.state, STATE.QUARANTINED)
        self.assertEqual(self.names().count("resume"), 1)
        self.assertEqual(self.backend.calls[-6], ("terminate_job", old))
        self.assert_launch_cleaned(slot)

    def test_repeated_provision_is_idempotent(self):
        pool = self.pool()
        with ThreadPoolExecutor(8) as executor:
            results = list(executor.map(pool.provision_slot, [0] * 64))
        self.assertTrue(all(s is pool.slots[0] for s in results))
        self.assertEqual(len(self.backend.profiles), 1)
        self.assertEqual(len(self.backend.launches), 1)

    def test_exhaustion_and_parallel_dispatch(self):
        pool = self.pool(4).provision()
        ready = threading.Barrier(5, timeout=10)
        release = threading.Event()

        def hold(slot):
            ready.wait()
            self.assertTrue(release.wait(10))

        self.backend.on_dispatch = hold
        with ThreadPoolExecutor(5) as executor:
            work = [executor.submit(pool.run_command, (str(i),)) for i in range(4)]
            try:
                ready.wait()
                self.refused("E_LPAC_POOL_EXHAUSTED", pool.run_command, ["late"])
                self.assertEqual(self.backend.peak, 4)
                self.assertTrue(all(s.state is STATE.BUSY for s in pool.slots))
                self.backend.on_dispatch = None
                waiting = executor.submit(pool.run_command, ["wait"], timeout=5)
            finally:
                release.set()
            self.assertEqual({f.result()["slot"] for f in work}, set(range(4)))
            self.assertEqual(waiting.result()["argv"], ("wait",))
        self.assertEqual(sum(s.commands_run for s in pool.slots), 5)

    def test_pipe_crash_quarantines_slot(self):
        pool = self.pool(2).provision()
        self.backend.on_dispatch = mock.Mock(side_effect=BrokenPipeError)
        with self.assertRaises(BrokenPipeError):
            pool.run_command(["lost"])
        self.assertIs(pool.slots[0].state, STATE.QUARANTINED)
        self.assertEqual(self.names()[-1], "terminate_job")
        self.backend.on_dispatch = None
        self.assertEqual(pool.run_command(["ok"])["slot"], 1)

    def hang_worker(self, *, broken_pipe):
        entered, stopped = threading.Event(), threading.Event()
        terminate = self.backend.terminate_job

        def hang(slot):
            entered.set()
            self.assertTrue(stopped.wait(5), "job termination never interrupted the pipe")
            if broken_pipe:
                raise BrokenPipeError

        def stop(slot):
            terminate(slot)
            stopped.set()

        self.backend.on_dispatch = hang
        self.backend.terminate_job = stop
        return entered, stopped

    def test_worker_command_timeout(self):
        self.assertEqual(lp.DEFAULT_COMMAND_TIMEOUT_S, 30.0)
        for options in (dict(command_timeout=0.05), dict(timeout=0.05)):
            with self.subTest(options=options):
                self.backend = RecordingBackend()
                pool = self.pool().provision()
                entered, stopped = self.hang_worker(broken_pipe="command_timeout" in options)
                self.refused("E_LPAC_TIMEOUT", pool.run_command, ["hung"], **options)
                self.assertTrue(entered.is_set() and stopped.is_set())
                self.assertEqual(self.names().count("terminate_job"), 1)
                self.assertIs(pool.slots[0].state, STATE.QUARANTINED)
                self.assertEqual(pool.slots[0].commands_run, 0)
                self.refused("E_LPAC_POOL_EXHAUSTED", pool.run_command, ["later"])

    def test_close_terminates_hung_worker(self):
        self.assertEqual(lp.DEFAULT_CLOSE_TIMEOUT_S, 5.0)
        pool = self.pool().provision()
        entered, stopped = self.hang_worker(broken_pipe=False)
        with ThreadPoolExecutor(2) as executor:
            pending = executor.submit(pool.run_command, ["hung"], command_timeout=20)
            try:
                self.assertTrue(entered.wait(5))
                self.refused("E_LPAC_POOL_EXHAUSTED", pool.run_command, ["later"], timeout=0)
                executor.submit(pool.close, timeout=0.05).result(timeout=2)
                self.assertTrue(stopped.is_set())
                self.refused("E_LPAC_TIMEOUT", pending.result, timeout=2)
            finally:
                stopped.set()
        self.assertEqual(self.names()[-2:], ["terminate_job", "close"])
        self.assertEqual(self.names().count("terminate_job"), 1)
        self.assertIs(pool.slots[0].state, STATE.QUARANTINED)
        self.assertFalse(self.backend.jobs)

    def test_close_aborts_all_busy_slots_after_failure(self):
        pool = self.pool(2).provision()
        for slot in pool.slots:
            slot.state = STATE.BUSY
        self.backend.terminate_job = mock.Mock(side_effect=[OSError("first abort"), None])
        self.assertRaisesRegex(OSError, "first abort", pool.close, timeout=0)
        self.assertEqual(self.backend.terminate_job.call_args_list, [mock.call(s) for s in pool.slots])
        self.assertTrue(all(s.state is STATE.QUARANTINED for s in pool.slots))
        self.assertEqual(self.backend.calls[-1], ("close", pool._pool_job))
        self.assertFalse(self.backend.jobs)

    def mock_native(self, argv=()):
        dlls = (ctypes, mock.Mock(), mock.Mock(), mock.Mock(), None, None)
        with mock.patch.object(lp, "_native", return_value=dlls):
            return lp.Win32LpacBackend(argv)

    def test_native_close_releases_all_handles_after_slot_failure(self):
        for failure in ("TerminateJobObject", "CloseDesktop", "CloseWindowStation"):
            with self.subTest(failure=failure):
                api = self.mock_native()
                kernel, user = api.k, api.u
                slots = [
                    lp.LpacSlot(0, "first", slot_job=11, desktop=12, winsta=13, worker_handle=14),
                    lp.LpacSlot(1, "second", slot_job=21, desktop=22, winsta=23, worker_handle=24),
                ]
                api._workers = {14: (15, 16, 17), 24: (25, 26, 27)}
                fn = kernel.TerminateJobObject if failure == "TerminateJobObject" else getattr(user, failure)
                fn.side_effect = [OSError(failure), True]
                with mock.patch.object(os, "close") as close, self.assertRaisesRegex(OSError, failure):
                    api.close(slots, 99)
                for call, handles in (
                    (kernel.TerminateJobObject, [11, 21]), (kernel.CloseHandle, [11, 15, 14, 21, 25, 24, 99]),
                    (user.CloseDesktop, [12, 22]), (user.CloseWindowStation, [13, 23]),
                ):
                    self.assertEqual([item.args[0].value for item in call.call_args_list], handles)
                self.assertCountEqual(close.call_args_list, [mock.call(fd) for fd in (16, 17, 26, 27)])
                self.assertFalse(api._workers)
                for slot in slots:
                    self.assertEqual((slot.slot_job, slot.worker_handle, slot.desktop, slot.winsta), (0, 0, 0, 0))

    def test_worker_launch_failure_closes_job(self):
        for launched in (False, True):
            with self.subTest(launched=launched):
                self.backend = RecordingBackend()
                original = self.backend.launch

                def fail(*args):
                    if launched:
                        original(*args)
                    raise OSError("launch failed")

                self.backend.launch = fail
                pool = self.pool()
                with self.assertRaisesRegex(OSError, "launch failed"):
                    pool.provision_slot()
                slot = pool.slots[0]
                self.assertEqual(self.names().count("terminate_process"), int(launched))
                self.assertEqual(self.names().count("terminate_job"), 1)
                self.assertEqual((slot.worker_handle, slot.slot_job), (0, 0))
                self.assertEqual(set(self.backend.jobs), {slot.pool_job})
                self.assertIs(slot.state, STATE.QUARANTINED)

    def test_concurrent_job_termination_closes_handles_once(self):
        api = self.mock_native()
        kernel = api.k
        slot = lp.LpacSlot(0, "local", slot_job=1, worker_handle=2)
        api._workers[2] = (3, 4, 5)
        with mock.patch.object(os, "close") as close, ThreadPoolExecutor(8) as threads:
            list(threads.map(api.terminate_job, [slot] * 32))
        self.assertEqual((slot.slot_job, slot.worker_handle), (0, 0))
        self.assertEqual(api._workers, {})
        self.assertEqual(kernel.TerminateJobObject.call_count, 1)
        self.assertEqual(kernel.TerminateJobObject.call_args.args[0].value, 1)
        self.assertCountEqual([call.args[0].value for call in kernel.CloseHandle.call_args_list], [1, 2, 3])
        self.assertCountEqual(close.call_args_list, [mock.call(4), mock.call(5)])

    @unittest.skipUnless(NATIVE, "requires Windows CRT descriptors")
    def test_get_process_times_failure_releases_launch_resources(self):
        api = self.mock_native([sys.executable])
        kernel = api.k
        slot = lp.LpacSlot(0, "local")
        pipe = os.pipe
        descriptors = []

        def track_pipe():
            pair = pipe()
            descriptors.extend(pair)
            return pair

        def create(*args):
            args[-1]._obj.process, args[-1]._obj.thread = 100, 101
            return True

        kernel.CreateProcessW.side_effect = create
        kernel.GetProcessTimes.side_effect = OSError("no process time")
        with mock.patch.object(api, "_attributes", return_value=(ctypes.create_string_buffer(1), {})), \
                mock.patch.object(os, "pipe", side_effect=track_pipe):
            with self.assertRaisesRegex(OSError, "no process time"):
                api.launch(slot, {}, lp.WORKER_FLAGS)
        self.assertFalse(api._workers)
        self.assertEqual(slot.worker_handle, 0)
        self.assertEqual(kernel.TerminateProcess.call_count, 1)
        self.assertEqual(kernel.TerminateProcess.call_args.args[0].value, 100)
        self.assertCountEqual([call.args[0].value for call in kernel.CloseHandle.call_args_list], [100, 101])
        self.assertEqual(len(descriptors), 4)
        for fd in descriptors:
            self.assertRaises(OSError, os.fstat, fd)

    def test_native_check_failure_quarantines(self):
        pool = self.pool()
        self.backend.access_check = mock.Mock(side_effect=OSError("token query failed"))
        self.refused("E_LPAC_ACCESSCHECK", pool.provision_slot)
        self.assertIs(pool.slots[0].state, STATE.QUARANTINED)
        self.assertEqual(self.names()[-2:], ["terminate_process", "terminate_job"])
        self.assertEqual(set(self.backend.jobs), {pool.slots[0].pool_job})
        self.assertEqual((pool.slots[0].worker_handle, pool.slots[0].slot_job), (0, 0))
        self.assertNotIn("resume", self.names())

    def test_close_waits_for_outstanding_pipe(self):
        pool = self.pool().provision()
        busy, unblock = threading.Event(), threading.Event()

        def pause(slot):
            busy.set()
            self.assertTrue(unblock.wait(10))

        self.backend.on_dispatch = pause
        with ThreadPoolExecutor(2) as executor:
            pending = executor.submit(pool.run_command, ["command"])
            try:
                self.assertTrue(busy.wait(10))
                closing = executor.submit(pool.close)
                with pool._condition:
                    self.assertTrue(pool._condition.wait_for(lambda: pool._closed, 10))
                self.assertFalse(closing.done())
                self.refused("E_LPAC_POOL_EXHAUSTED", pool.run_command, ["after-close"])
            finally:
                unblock.set()
            self.assertEqual(pending.result()["argv"], ("command",))
            closing.result()
        self.assertEqual(self.names()[-1], "close")

    def window_station_backend(self):
        api = self.mock_native([sys.executable])
        api.u.GetProcessWindowStation.return_value = 10
        api.u.CreateWindowStationW.return_value = 11
        api.u.CreateDesktopW.return_value = 12
        api._descriptor = mock.Mock(return_value=123)
        return api

    def test_create_window_station_is_create_only(self):
        api = self.window_station_backend()
        slot = lp.LpacSlot(7, "local")
        ws_name = lp._window_station_name(slot)
        self.assertEqual(ws_name, f"csl-ws-{hashlib.sha256(b'local').hexdigest()[:16]}-7")
        self.assertEqual(api.create_desktop(slot), (11, 12))
        self.assertEqual(lp.CWF_CREATE_ONLY, 0x1)
        api.u.CreateWindowStationW.assert_called_once_with(ws_name, 0x1, 0xF037F, mock.ANY)

    def test_invalid_window_station_name(self):
        for name in ("", "   ", "station\\desktop", "a/b", "station\0suffix", "a\x1fb", "a\nb", "a" * 241, 0):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "^invalid window station name$"):
                lp._window_station_name(lp.LpacSlot(0, "local", winsta_name=name))

    def test_create_window_station_failure(self):
        for err in (5, 183):
            with self.subTest(err=err), mock.patch.object(ctypes, "get_last_error", return_value=err, create=True):
                api = self.window_station_backend()
                api.u.CreateWindowStationW.return_value = 0
                exc = self.refused("E_LPAC_PLATFORM", api.create_desktop, lp.LpacSlot(0, "local"))
                self.assertIsInstance(exc.__cause__, OSError)
                self.assertIn(f"winerror={err}", str(exc))
                if err == 5:
                    self.assertIn("WinSta0", str(exc))
                api.u.CreateWindowStationW.assert_called_once_with(mock.ANY, 0x1, 0xF037F, mock.ANY)
                api.u.SetProcessWindowStation.assert_not_called()
                api.u.CreateDesktopW.assert_not_called()
                api.u.OpenWindowStationW.assert_not_called()
                api.u.CloseWindowStation.assert_not_called()
                api.k.LocalFree.assert_called_once_with(123)

    @unittest.skipUnless(NATIVE, "requires live Windows")
    def test_native_non_elevated_window_station_denied(self):
        if ctypes.WinDLL("shell32").IsUserAnAdmin():
            self.skipTest("requires non-elevated Windows token")
        api = lp.Win32LpacBackend()
        slot = self.pool().slots[0]
        slot.appcontainer_sid = "S-1-15-2-1-2-3-4-5-6-7"
        exc = self.refused("E_LPAC_PLATFORM", api.create_desktop, slot)
        self.assertIn("winerror=5", str(exc))
        self.assertIn("WinSta0", str(exc))

    def test_window_station_names_are_pool_specific(self):
        # Hold entropy fixed across installs, then vary it for a restart of the first install.
        with mock.patch.object(secrets, "token_hex", side_effect=["a" * 16, "a" * 16, "b" * 16]):
            pools = [self.pool(2, install_nonce_hex16=nonce) for nonce in ("0" * 16, "1" * 16, "0" * 16)]
        names = [pool.slots[0].winsta_name for pool in pools]
        self.assertEqual(len(set(names)), 3)
        for pool, name in zip(pools, names):
            self.assertRegex(name, r"^csl-ws-[0-9a-f]{16}-0$")
            self.assertEqual(pool.slots[1].winsta_name, name[:-1] + "1")

    @unittest.skipUnless(NATIVE, "requires Windows CRT descriptors")
    def test_launch_uses_created_pool_window_station(self):
        api = self.window_station_backend()
        slot = self.pool().slots[0]
        ws_name = slot.winsta_name
        self.addCleanup(api.close, [slot], 0)
        slot.winsta, slot.desktop = api.create_desktop(slot)
        api.u.CreateWindowStationW.assert_called_once_with(ws_name, 0x1, 0xF037F, mock.ANY)
        self.assertEqual(api.u.CreateDesktopW.call_args.args[0], "csl-desk")

        def create(*args):
            self.assertEqual(args[-2]._obj.desktop, f"{ws_name}\\csl-desk")
            args[-1]._obj.process, args[-1]._obj.thread = 100, 101
            return True

        api.k.CreateProcessW.side_effect = create
        with mock.patch.object(api, "_attributes", return_value=(ctypes.create_string_buffer(1), {})):
            api.launch(slot, {}, lp.WORKER_FLAGS)
        api.k.CreateProcessW.assert_called_once()

    def test_access_check_owner_and_package_passes(self):
        owner = "S-1-5-21-100-200-300-1001"
        api = self.mock_native()
        with mock.patch.object(api, "_current_user_sid", return_value=owner), \
                mock.patch.object(api, "_descriptor") as descriptor:
            api.access_check(lp.LpacSlot(0, "local", worker_handle=123))
        descriptor.assert_called_once_with(
            f"O:{owner}G:{owner}D:P(A;;0x3;;;{owner})(A;;0x1;;;S-1-15-2-1)(A;;0x2;;;S-1-15-2-2)"
        )

    @unittest.skipUnless(NATIVE, "requires live Windows")
    def test_native_current_process_cannot_pass_lpac_gate(self):
        api = lp.Win32LpacBackend()
        # GetCurrentProcess returns a pseudo-handle, never owned by the backend.
        ordinary = lp.LpacSlot(0, "local", worker_handle=-1)
        status, mask = api.access_check(ordinary)
        # The owner gets READ_CONTROL | WRITE_DAC plus both explicit bits.
        self.assertIs(status, True)
        self.assertEqual(mask, 0x60003)
        self.assertEqual(mask & 0x3, 3)
        self.assertNotEqual(mask, lp.REQUIRED_GRANTED_MASK)

        self.backend = RecordingBackend(status, mask)
        pool = self.pool(size=1)
        self.refused("E_LPAC_ACCESS_MASK", pool.provision_slot, 0)
        self.assertIs(pool.slots[0].state, STATE.QUARANTINED)
        self.assertNotIn("resume", self.names())

    @contextmanager
    def suspended_child(self, api, opt_out, *, allow_helper=True):
        c, k = ctypes, api.k
        ptr, dword = c.c_void_p, c.c_uint
        unpackaged = k.GetCurrentPackageFullName(c.byref(dword()), None) == 15700
        if unpackaged and allow_helper:
            # Avoid a failed profile lookup in the unpackaged host when a packaged launcher is available.
            apps = Path(os.environ["LOCALAPPDATA"]) / "Microsoft" / "WindowsApps"
            launchers = sorted(apps.glob("PythonSoftwareFoundation.Python.3.*_qbz5n2kfra8p0/python.exe"))
            if launchers:
                with self.packaged_child(api, opt_out, launchers[-1]) as child:
                    yield child
                return

        class Caps(c.Structure):
            _fields_ = [("sid", ptr), ("caps", ptr), ("count", dword), ("reserved", dword)]

        class StartupEx(c.Structure):
            _fields_ = [("cb", dword), ("strings", ptr * 3), ("dimensions", dword * 7),
                        ("flags", dword), ("show", c.c_ushort * 2), ("extra", ptr),
                        ("stdio", ptr * 3), ("attrs", ptr)]

        class Process(c.Structure):
            _fields_ = [("process", ptr), ("thread", ptr), ("pid", dword), ("tid", dword)]

        with ExitStack() as resources:
            sid = ptr()
            name = "csl.test." + secrets.token_hex(8)
            self.assertEqual(api.env.DeriveAppContainerSidFromAppContainerName(name, c.byref(sid)), 0)
            resources.callback(api.a.FreeSid, sid)
            attrs = {lp.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: Caps(sid, None, 0, 0)}
            if opt_out:
                attrs[lp.PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY] = dword(1)
            size = c.c_size_t()
            k.InitializeProcThreadAttributeList(None, len(attrs), 0, c.byref(size))
            buf = c.create_string_buffer(size.value)
            api._ok(k.InitializeProcThreadAttributeList(buf, len(attrs), 0, c.byref(size)))
            resources.callback(k.DeleteProcThreadAttributeList, buf)
            for attr, value in attrs.items():
                api._ok(k.UpdateProcThreadAttribute(buf, 0, attr, c.byref(value), c.sizeof(value), None, None))
            si, pi = StartupEx(), Process()
            si.cb, si.attrs = c.sizeof(si), c.addressof(buf)
            image = os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe")
            flags = lp.CREATE_SUSPENDED | lp.EXTENDED_STARTUPINFO_PRESENT
            if not k.CreateProcessW(image, None, None, None, False, flags, None, None, c.byref(si), c.byref(pi)):
                error = c.WinError(c.get_last_error())
                if error.winerror in (5, 1314):
                    self.skipTest(f"runner prohibits AppContainer launch: {error}")
                if unpackaged and error.winerror == 2 and os.path.isfile(image):
                    self.skipTest("unpackaged runner cannot launch without a registered profile")
                raise error
            try:
                yield pi.process, pi.pid
            finally:
                try:
                    api._ok(k.TerminateProcess(ptr(pi.process), 1))
                    self.assertEqual(k.WaitForSingleObject(ptr(pi.process), 5000), 0)
                finally:
                    k.CloseHandle(ptr(pi.thread))
                    k.CloseHandle(ptr(pi.process))

    @contextmanager
    def packaged_child(self, api, opt_out, executable):
        # Only the launch moves to a packaged Python. The test interpreter checks the live token.
        code = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from recursion_core.win32.tests.test_lpac_pool import LpacTests, lp\n"
            "test = LpacTests()\n"
            "with test.suspended_child(lp.Win32LpacBackend(), sys.argv[2] == '1', allow_helper=False) as (_, pid):\n"
            "    print(pid, flush=True)\n"
            "    sys.stdin.buffer.read(1)\n"
        )
        cmd = [executable, "-I", "-S", "-B", "-c", code, str(SOURCE.parents[2]), str(int(opt_out))]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as launcher:
            try:
                pid = int(launcher.stdout.readline())
                api.k.OpenProcess.restype = ctypes.c_void_p
                handle = api._ok(api.k.OpenProcess(0x1000, False, pid))
                try:
                    yield handle, pid
                finally:
                    api.k.CloseHandle(ctypes.c_void_p(handle))
            finally:
                launcher.stdin.close()
                self.assertEqual(launcher.wait(timeout=10), 0)

    def suspended_check(self, api, opt_out):
        with self.suspended_child(api, opt_out) as (handle, pid):
            return api.access_check(lp.LpacSlot(0, "local", worker_handle=handle, worker_pid=pid))

    @unittest.skipUnless(NATIVE, "requires live Windows")
    def test_native_suspended_appcontainer_and_lpac_masks(self):
        api = lp.Win32LpacBackend()
        standard = self.suspended_check(api, False)
        self.assertEqual(standard, (True, 0x3))
        self.backend = RecordingBackend(*standard)
        self.refused("E_LPAC_ACCESS_MASK", self.pool().provision_slot)
        self.assertNotIn("resume", self.names())
        restricted = self.suspended_check(api, True)
        self.assertEqual(restricted, (True, 0x2))
        self.backend = RecordingBackend(*restricted)
        self.assertIs(self.pool().provision_slot().state, STATE.IDLE)
        self.assertIn("resume", self.names())

    def test_close_idempotent(self):
        pool = self.pool().provision()
        pool.close()
        pool.close()
        self.assertEqual(self.names().count("close"), 1)
        self.assertFalse(self.backend.jobs)
        self.refused("E_LPAC_POOL_EXHAUSTED", pool.run_command, ["late"])

    def test_lab_gate(self):
        self.assertEqual(lp.get_eval_backends({}), {})
        for flag in ("0", "true", "yes", "1 ", 1, None):
            self.assertEqual(lp.get_eval_backends({"RECURSION_LAB_MXC": flag}), {})
        with mock.patch.dict(os.environ, {"RECURSION_LAB_MXC": "1"}):
            self.assertEqual(lp.get_eval_backends(), {"mxc": lp.MxcEvalBackend})
            self.assertEqual(lp.get_eval_backends({}), {})

    def test_cold_import(self):
        code = (
            "import sys\n"
            "sys.path.insert(0,sys.argv[1])\n"
            "import recursion_core.win32.lpac_pool\n"
            "assert 'recursion_core.win32._api' not in sys.modules\n"
            "assert 'ctypes' not in sys.modules\n"
        )
        subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, str(SOURCE.parents[2])],
                       timeout=30, check=True)

    @unittest.skipIf(NATIVE, "no Win32 DLL loader")
    def test_real_posix_import(self):
        with mock.patch.object(ctypes, "CDLL", side_effect=AssertionError):
            self.refused("E_LPAC_PLATFORM", lp.Win32LpacBackend)

    @unittest.skipUnless(NATIVE, "requires live Windows")
    def test_native_job_and_session_counter(self):
        api = lp.Win32LpacBackend()
        self.assertGreaterEqual(api.logon_session_count(), 1)
        for flags in (lp.POOL_JOB_LIMITS, lp.SLOT_JOB_LIMITS):
            job = api.create_job(flags)
            try:
                self.assertTrue(job)
                buf = api._job_info()
                self.assertTrue(api.k.QueryInformationJobObject(
                    ctypes.c_void_p(job), 9, ctypes.byref(buf), ctypes.sizeof(buf), None,
                ))
                self.assertEqual(buf.basic.flags, flags)
                if flags == lp.SLOT_JOB_LIMITS:
                    self.assertEqual(buf.basic.active, 1)
            finally:
                api.close([], job)

    @unittest.skipUnless(NATIVE, "requires live Windows")
    def test_native_attribute_buffer(self):
        api = lp.Win32LpacBackend()
        with ExitStack() as stack:
            pool, slot = api.create_job(lp.POOL_JOB_LIMITS), api.create_job(lp.SLOT_JOB_LIMITS)
            stack.callback(api.close, [], pool)
            stack.callback(api.close, [], slot)
            attrs = {
                0x20002: ("stdin", "stdout"),
                0x20007: lp.LPAC_MITIGATION_POLICY,
                0x20009: ("S-1-15-2-1-2-3-4-5-6-7", ()),
                0x2000D: (pool, slot),
                0x2000F: 1,
            }
            buf, values = api._attributes(attrs, (pool, slot), stack)
            self.assertGreater(ctypes.sizeof(buf), 0)
            self.assertEqual(set(values), set(attrs))


if __name__ == "__main__":
    unittest.main()
