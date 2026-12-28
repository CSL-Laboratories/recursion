"""Hardening regression tests for recursion_core.win32 paths, _api, lock, lpac_pool, and fake."""

from __future__ import annotations

import ctypes
import importlib.util
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core.hostos.persistence import is_native_win32
from recursion_core.win32 import fake as fake_mod
from recursion_core.win32 import lock as lock_mod
from recursion_core.win32 import lpac_pool as lp
from recursion_core.win32 import paths as paths_mod

USER = "S-1-5-21-111-222-333-1001"


class Win32PathsAndFakeHardeningTests(unittest.TestCase):
    def test_bare_drive_designators_and_non_ascii_sids_refused(self) -> None:
        for bad in ("C:", "c:", "\\\\?\\C:", "\\\\?\\c:"):
            with self.subTest(bad=bad), self.assertRaises(paths_mod.Win32Refused) as err:
                paths_mod.normalize_windows_path(bad)
            self.assertEqual(err.exception.reason, "path_refused")
        self.assertEqual(paths_mod.normalize_windows_path("c:\\"), "C:\\")
        self.assertEqual(paths_mod.normalize_windows_path("\\\\?\\c:\\"), "\\\\?\\C:\\")

        uni_sid = "S-\u0661-\u0665-\u0662\u0661-\u0661"
        with self.assertRaises(paths_mod.Win32Refused) as err:
            paths_mod.protected_sddl(uni_sid)
        self.assertEqual(err.exception.reason, "sid_refused")
        self.assertFalse(paths_mod.user_only_dacl(f"D:P(A;;FA;;;{uni_sid})", uni_sid))

    def test_interrupted_traversal_releases_child_without_double_closing_parent(self) -> None:
        api = fake_mod.RecordingFake(USER, r"C:\Local\App")
        releases: list[int] = []
        orig_release = api.release_handle

        def _interrupt_first_release(handle: int) -> None:
            releases.append(handle)
            orig_release(handle)
            if len(releases) == 1:
                raise KeyboardInterrupt("stop after parent close")

        with mock.patch.object(api, "release_handle", side_effect=_interrupt_first_release):
            with self.assertRaises(KeyboardInterrupt):
                paths_mod.open_state_dir_checked(api)
        self.assertEqual(len(set(releases)), len(releases))
        self.assertEqual(api.open_handles(), [])

    def test_fake_shared_tree_concurrent_lock_on_open_cleanup_and_parity(self) -> None:
        base = fake_mod.RecordingFake(USER, r"C:\Local")
        paths_mod.ensure_state_dir(base)
        barrier = threading.Barrier(8)

        def _try_acquire(_idx: int) -> bool:
            peer = fake_mod.RecordingFake(USER, r"C:\Local", tree=base.tree)
            ul = lock_mod.UserLock(peer)
            barrier.wait(5.0)
            try:
                ul.acquire()
                return True
            except paths_mod.Win32Refused as exc:
                self.assertEqual(exc.reason, "already_running")
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            wins = list(pool.map(_try_acquire, range(8)))
        self.assertEqual(sum(wins), 1)

        # on_open failure must release newly opened handle.
        broken = fake_mod.RecordingFake(USER, r"C:\Local")
        broken.on_open = lambda _p: (_ for _ in ()).throw(RuntimeError("boom"))
        with self.assertRaises(RuntimeError):
            lock_mod.UserLock(broken).acquire()
        self.assertEqual(broken.open_handles(), [])

        # Parity checks: reparse apply_handle, bad single component, move locked file.
        parity = fake_mod.RecordingFake(USER, r"C:\Local")
        parity.plant(r"C:\Local\Link", owner=USER, dacl=None, is_dir=True, is_reparse=True)
        root = parity.open_root("C:\\")
        local = parity.open_dir(root, "Local")
        link = parity.open_dir(local, "Link")
        with self.assertRaises(paths_mod.Win32Refused) as rep:
            parity.apply_handle(link, paths_mod.protected_sddl(USER))
        self.assertEqual(rep.exception.reason, "reparse_point")
        for bad_name in ("", ".", "..", "a\x00b"):
            with self.assertRaises(paths_mod.Win32Refused) as bad:
                parity.open_dir(local, bad_name)
            self.assertEqual(bad.exception.reason, "path_refused")
        parity.release_handle(link)
        parity.release_handle(local)
        parity.release_handle(root)

        held_fake = fake_mod.RecordingFake(USER, r"C:\Local")
        ul = lock_mod.UserLock(held_fake).acquire()
        try:
            with self.assertRaises(paths_mod.SharingViolation):
                held_fake.move(ul.path, r"C:\Local\Recursion\moved.lock")  # type: ignore[arg-type]
        finally:
            ul.release()


class Win32LockAndApiHardeningTests(unittest.TestCase):
    def test_lock_release_serializes_and_cleanup_handles_interrupts(self) -> None:
        fake = fake_mod.RecordingFake(USER, r"C:\Local")
        ul = lock_mod.UserLock(fake).acquire()
        entered = threading.Event()
        allow_finish = threading.Event()
        second_returned = threading.Event()
        orig_release = fake.release_handle

        def _slow_release(handle: int) -> None:
            entered.set()
            allow_finish.wait(5.0)
            orig_release(handle)

        with mock.patch.object(fake, "release_handle", side_effect=_slow_release):
            t1 = threading.Thread(target=ul.release)
            t2 = threading.Thread(target=lambda: (ul.release(), second_returned.set()))
            t1.start()
            self.assertTrue(entered.wait(5.0))
            t2.start()
            self.assertFalse(second_returned.wait(0.05))
            allow_finish.set()
            t1.join(5.0)
            t2.join(5.0)
        self.assertTrue(second_returned.is_set())
        self.assertEqual(fake.open_handles(), [])

        # Interrupted mutex acquire in acquire_in_state_dir still releases folder.
        fake2 = fake_mod.RecordingFake(USER, r"C:\Local")
        state, folder = paths_mod.open_state_dir(fake2)
        ul2 = lock_mod.UserLock(fake2)

        class _InterruptLock:
            def __enter__(self):
                raise KeyboardInterrupt("interrupted lock wait")

            def __exit__(self, *args):
                return False

        ul2._lock = _InterruptLock()  # type: ignore[assignment]
        with self.assertRaises(KeyboardInterrupt):
            ul2.acquire_in_state_dir(fake2, state, folder)
        self.assertEqual(fake2.open_handles(), [])

        # Failure releasing held handle in _acquire_in_state_dir still releases opened handle.
        fake3 = fake_mod.RecordingFake(USER, r"C:\Local")
        state3, folder3 = paths_mod.open_state_dir(fake3)
        ul3 = lock_mod.UserLock(fake3)
        orig_rel3 = fake3.release_handle
        calls3 = [0]

        def _fail_held_release(handle: int) -> None:
            calls3[0] += 1
            orig_rel3(handle)
            if handle != folder3 and calls3[0] == 2:
                raise KeyboardInterrupt("held release failed")

        with (
            mock.patch.object(lock_mod, "_join", side_effect=RuntimeError("join boom")),
            mock.patch.object(fake3, "release_handle", side_effect=_fail_held_release),
            self.assertRaises(KeyboardInterrupt),
        ):
            ul3.acquire_in_state_dir(fake3, state3, folder3)
        self.assertEqual(calls3[0], 3)
        self.assertEqual(fake3.open_handles(), [])

    def test_api_error_translation_and_checked_lock_release(self) -> None:
        spec = importlib.util.spec_from_file_location("win32_api_isolated", Path(paths_mod.__file__).with_name("_api.py"))
        assert spec and spec.loader
        wapi = importlib.util.module_from_spec(spec)
        with mock.patch.object(ctypes, "WinDLL", create=True):
            spec.loader.exec_module(wapi)
        api = wapi.Api()

        with mock.patch.object(ctypes, "get_last_error", return_value=5, create=True):
            err = wapi._last_error("OpenProcessToken")
        if is_native_win32():
            self.assertIsInstance(err, PermissionError)
            self.assertEqual(err.winerror, 5)
        else:
            self.assertIsInstance(err, OSError)
            self.assertEqual(err.errno, 5)

        wapi._kernel32.UnlockFileEx.return_value = 0
        wapi._kernel32.CloseHandle.return_value = 1
        api._locked.add(21)
        with (
            mock.patch.object(ctypes, "get_last_error", return_value=158, create=True),
            self.assertRaises(OSError),
        ):
            api.release_handle(21)
        wapi._kernel32.CloseHandle.assert_called_with(21)

        wapi._kernel32.UnlockFileEx.return_value = 1
        wapi._kernel32.CloseHandle.return_value = 0
        api._locked.add(22)
        with (
            mock.patch.object(ctypes, "get_last_error", return_value=6, create=True),
            self.assertRaises(OSError),
        ):
            api.release_handle(22)

    @unittest.skipUnless(os.name == "nt", "requires native Win32 handles")
    def test_native_reentrant_file_info_with_id_preserves_outer_file_meta(self) -> None:
        if not is_native_win32():
            self.skipTest("Simulated Windows has no native handles")
        import msvcrt
        from recursion_core.win32 import _api

        api = _api.Api()
        f1 = self.enterContext(tempfile.TemporaryFile(buffering=0))
        f2 = self.enterContext(tempfile.TemporaryFile(buffering=0))
        f1.write(b"outer-data")
        f2.write(b"in")
        h1, h2 = msvcrt.get_osfhandle(f1.fileno()), msvcrt.get_osfhandle(f2.fileno())
        real_get = _api._kernel32.GetFileInformationByHandle

        def _reenter(handle, info):
            res = real_get(handle, info)
            if handle == h1:
                self.assertEqual(api.file_info_with_id(h2)[:2], (False, False))
            return res

        with mock.patch.object(_api._kernel32, "GetFileInformationByHandle", _reenter):
            self.assertEqual(api.file_meta(h1)[-1], 10)


class LpacPoolHardeningTests(unittest.TestCase):
    def test_blocked_provisioning_does_not_starve_watchdog_or_close(self) -> None:
        entered_profile = threading.Event()
        unblock_profile = threading.Event()
        entered_dispatch = threading.Event()
        stopped_slot0 = threading.Event()

        class _Backend:
            def __init__(self) -> None:
                self.next_h = 10

            def _h(self) -> int:
                self.next_h += 1
                return self.next_h

            def create_job(self, _limits: int) -> int:
                return self._h()

            def create_profile(self, name: str) -> str:
                if ".1." in name:
                    entered_profile.set()
                    unblock_profile.wait(5.0)
                return f"S-1-15-2-{self._h()}"

            def create_desktop(self, _slot) -> tuple[int, int]:
                return self._h(), self._h()

            def launch(self, slot, _attrs, _flags) -> None:
                slot.worker_pid = self._h()
                slot.worker_handle = self._h()
                slot.worker_start_time = 1

            def access_check(self, _slot) -> tuple[bool, int]:
                return True, 2

            def resume_thread(self, _slot) -> None:
                pass

            def terminate_process(self, _slot) -> None:
                pass

            def terminate_job(self, slot) -> None:
                if slot.slot_id == 0:
                    stopped_slot0.set()
                slot.slot_job = slot.worker_handle = 0

            def dispatch(self, _slot, _argv) -> dict:
                entered_dispatch.set()
                stopped_slot0.wait(5.0)
                raise BrokenPipeError()

            def close(self, slots, _pool_job) -> None:
                for s in slots:
                    s.slot_job = s.worker_handle = 0

        pool = lp.LpacPool(_Backend(), pool_size=2)
        pool.provision_slot(0)
        with ThreadPoolExecutor(max_workers=3) as ex:
            f_cmd = ex.submit(pool.run_command, ("hang",), command_timeout=0.05)
            self.assertTrue(entered_dispatch.wait(5.0))
            f_prov = ex.submit(pool.provision_slot, 1)
            self.assertTrue(entered_profile.wait(5.0))
            # Slot 0 watchdog fires cleanly even while slot 1 is stuck in create_profile!
            with self.assertRaises(lp.LpacRefused) as err:
                f_cmd.result(timeout=2.0)
            self.assertEqual(err.exception.code, "E_LPAC_TIMEOUT")
            # Zero-timeout close also returns without waiting for unrelated create_profile.
            pool.close(timeout=0)
            unblock_profile.set()
            with self.assertRaises(lp.LpacRefused):
                f_prov.result(timeout=2.0)

    def test_close_waits_for_inflight_launch_and_never_uses_closed_pool_job(self) -> None:
        entered_launch = threading.Event()
        allow_launch = threading.Event()
        close_done = threading.Event()
        events: list[str] = []
        closed_handles: set[int] = set()
        used_closed_job = [False]
        resumed = [False]

        class _LaunchRaceBackend:
            def __init__(self) -> None:
                self.next_h = 100

            def _h(self) -> int:
                self.next_h += 1
                return self.next_h

            def create_job(self, _limits: int) -> int:
                return self._h()

            def create_profile(self, _name: str) -> str:
                return f"S-1-15-2-{self._h()}"

            def create_desktop(self, _slot) -> tuple[int, int]:
                return self._h(), self._h()

            def launch(self, slot, attrs, _flags) -> None:
                events.append("launch_enter")
                entered_launch.set()
                allow_launch.wait(5.0)
                pjob, _sjob = attrs[lp.PROC_THREAD_ATTRIBUTE_JOB_LIST]
                if pjob in closed_handles:
                    used_closed_job[0] = True
                slot.worker_pid = self._h()
                slot.worker_handle = self._h()
                slot.worker_start_time = 1
                events.append("launch_exit")

            def access_check(self, _slot) -> tuple[bool, int]:
                events.append("access_check")
                return True, lp.REQUIRED_GRANTED_MASK

            def resume_thread(self, _slot) -> None:
                resumed[0] = True
                events.append("resume_thread")

            def terminate_process(self, _slot) -> None:
                events.append("terminate_process")

            def terminate_job(self, slot) -> None:
                events.append("terminate_job")
                slot.slot_job = slot.worker_handle = 0

            def dispatch(self, _slot, _argv) -> dict:
                return {}

            def close(self, slots, pool_job) -> None:
                events.append("backend_close")
                if pool_job:
                    closed_handles.add(pool_job)
                for s in slots:
                    s.slot_job = s.worker_handle = s.desktop = s.winsta = 0

        pool = lp.LpacPool(_LaunchRaceBackend(), pool_size=1)
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_prov = ex.submit(pool.provision_slot, 0)
            self.assertTrue(entered_launch.wait(5.0))
            f_close = ex.submit(lambda: (pool.close(timeout=5.0), close_done.set()))
            with pool._condition:
                self.assertTrue(pool._condition.wait_for(lambda: pool._closing, 5.0))
            self.assertFalse(close_done.is_set())
            self.assertNotIn("backend_close", events)
            allow_launch.set()
            with self.assertRaises(lp.LpacRefused) as err:
                f_prov.result(timeout=5.0)
            self.assertEqual(err.exception.code, "E_LPAC_SLOT_QUARANTINED")
            f_close.result(timeout=5.0)

        self.assertTrue(close_done.is_set())
        self.assertFalse(used_closed_job[0])
        self.assertFalse(resumed[0])
        self.assertEqual(events.count("backend_close"), 1)
        self.assertLess(events.index("launch_exit"), events.index("backend_close"))
        self.assertLess(events.index("terminate_job"), events.index("backend_close"))
        self.assertIs(pool.slots[0].state, lp.SlotState.CLOSED)

        # Timeout=0 close during blocked launch must defer closing pool_job until launch settles.
        entered_launch.clear()
        allow_launch.clear()
        events.clear()
        closed_handles.clear()
        used_closed_job[0] = False
        resumed[0] = False
        pool2 = lp.LpacPool(_LaunchRaceBackend(), pool_size=1)
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_prov2 = ex.submit(pool2.provision_slot, 0)
            self.assertTrue(entered_launch.wait(5.0))
            pool2.close(timeout=0)
            self.assertEqual(closed_handles, set())
            allow_launch.set()
            with self.assertRaises(lp.LpacRefused):
                f_prov2.result(timeout=5.0)
        self.assertFalse(used_closed_job[0])
        self.assertFalse(resumed[0])
        self.assertEqual(len(closed_handles), 1)
        self.assertIs(pool2.slots[0].state, lp.SlotState.CLOSED)

        # Closing during recycle's terminate_job must not double-terminate or raise KeyError(0).
        from recursion_core.win32.tests.test_lpac_pool import RecordingBackend

        entered_term = threading.Event()
        release_term = threading.Event()

        class _SlowRecycle(RecordingBackend):
            def terminate_job(self, slot) -> None:
                super().terminate_job(slot)
                entered_term.set()
                release_term.wait(5.0)

        pool3 = lp.LpacPool(_SlowRecycle(), pool_size=1).provision()
        pool3.slots[0].commands_run = lp.SLOT_RECYCLE_AFTER - 1
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_cmd = ex.submit(pool3.run_command, ("echo",))
            self.assertTrue(entered_term.wait(5.0))
            f_close3 = ex.submit(pool3.close, timeout=5.0)
            with pool3._condition:
                self.assertTrue(pool3._condition.wait_for(lambda: pool3._closing, 5.0))
            release_term.set()
            self.assertEqual(f_cmd.result(timeout=5.0), {"slot": 0, "argv": ("echo",)})
            f_close3.result(timeout=5.0)
        self.assertIs(pool3.slots[0].state, lp.SlotState.CLOSED)

    def test_error_paths_with_timed_out_close_release_all_handles_and_profiles(self) -> None:
        class _TrackingBackend:
            def __init__(self, *, fail_on: str) -> None:
                self.fail_on = fail_on
                self.next_h = 200
                self.open_handles: dict[int, str] = {}
                self.open_profiles: set[str] = set()
                self.failed = False
                self.on_fail = None

            def _alloc(self, kind: str) -> int:
                self.next_h += 1
                self.open_handles[self.next_h] = kind
                return self.next_h

            def create_job(self, _limits: int) -> int:
                return self._alloc("job")

            def create_profile(self, name: str) -> str:
                self.open_profiles.add(name)
                return f"S-1-15-2-{self.next_h}"

            def create_desktop(self, _slot) -> tuple[int, int]:
                if self.fail_on == "create_desktop":
                    self.failed = True
                    if self.on_fail is not None:
                        self.on_fail()
                    raise OSError("desktop failed")
                return self._alloc("winsta"), self._alloc("desk")

            def launch(self, slot, _attrs, _flags) -> None:
                if self.fail_on == "recycle_launch" and slot.commands_run > 0:
                    self.failed = True
                    if self.on_fail is not None:
                        self.on_fail()
                    raise OSError("recycle launch failed")
                slot.worker_pid = 99
                slot.worker_handle = self._alloc("proc")
                slot.worker_start_time = 1

            def access_check(self, _slot) -> tuple[bool, int]:
                return True, lp.REQUIRED_GRANTED_MASK

            def resume_thread(self, _slot) -> None:
                pass

            def terminate_process(self, slot) -> None:
                self.open_handles.pop(slot.worker_handle, None)
                slot.worker_handle = 0

            def terminate_job(self, slot) -> None:
                self.open_handles.pop(slot.slot_job, None)
                self.open_handles.pop(slot.worker_handle, None)
                slot.slot_job = slot.worker_handle = 0

            def dispatch(self, _slot, _argv) -> dict:
                return {"ok": True}

            def close(self, slots, pool_job) -> None:
                if pool_job:
                    self.open_handles.pop(pool_job, None)
                for s in slots:
                    self.terminate_job(s)
                    self.open_handles.pop(s.desktop, None)
                    self.open_handles.pop(s.winsta, None)
                    self.open_profiles.discard(s.appcontainer_name)
                    s.desktop = s.winsta = 0

        # Case 1: provision_slot error + timed-out close(timeout=0) leaves zero leaked handles/profiles.
        # Interleave close(timeout=0) both via _is_closing hook (catches check-then-act gap) and inside failure.
        for mode in ("on_fail", "is_closing_gap"):
            with self.subTest(path="provision", mode=mode):
                be = _TrackingBackend(fail_on="create_desktop")
                pool = lp.LpacPool(be, pool_size=1)
                tripped = [False]

                def _trigger_close() -> None:
                    t = threading.Thread(target=pool.close, kwargs={"timeout": 0})
                    t.start()
                    t.join(5.0)

                if mode == "on_fail":
                    be.on_fail = _trigger_close
                else:
                    orig_ic = pool._is_closing

                    def _gap_ic() -> bool:
                        res = orig_ic()
                        if be.failed and not tripped[0]:
                            tripped[0] = True
                            _trigger_close()
                            return False
                        return res

                    pool._is_closing = _gap_ic  # type: ignore[method-assign]
                with self.assertRaises(OSError):
                    pool.provision_slot(0)
                if mode == "is_closing_gap" and not tripped[0]:
                    # Fixed code no longer calls _is_closing in except; confirm clean close works too.
                    pool.close(timeout=5.0)
                self.assertEqual(be.open_handles, {})
                self.assertEqual(be.open_profiles, set())
                self.assertEqual(pool._deferred_close_slots, set())
                self.assertFalse(pool._pool_job_deferred)

        # Case 2: recycle error + timed-out close(timeout=0) leaves zero leaked handles/profiles.
        for mode in ("on_fail", "is_closing_gap"):
            with self.subTest(path="recycle", mode=mode):
                be = _TrackingBackend(fail_on="recycle_launch")
                pool = lp.LpacPool(be, pool_size=1).provision()
                pool.slots[0].commands_run = lp.SLOT_RECYCLE_AFTER - 1
                tripped = [False]

                def _trigger_close() -> None:
                    t = threading.Thread(target=pool.close, kwargs={"timeout": 0})
                    t.start()
                    t.join(5.0)

                if mode == "on_fail":
                    be.on_fail = _trigger_close
                else:
                    orig_ic = pool._is_closing

                    def _gap_ic() -> bool:
                        res = orig_ic()
                        if be.failed and not tripped[0]:
                            tripped[0] = True
                            _trigger_close()
                            return False
                        return res

                    pool._is_closing = _gap_ic  # type: ignore[method-assign]
                with self.assertRaises(OSError):
                    pool.run_command(("echo",))
                if mode == "is_closing_gap" and not tripped[0]:
                    pool.close(timeout=5.0)
                self.assertEqual(be.open_handles, {})
                self.assertEqual(be.open_profiles, set())
                self.assertEqual(pool._deferred_close_slots, set())
                self.assertFalse(pool._pool_job_deferred)

    def test_closed_slots_transition_out_of_idle_and_concurrent_close_waits(self) -> None:
        from recursion_core.win32.tests.test_lpac_pool import RecordingBackend

        backend = RecordingBackend()
        pool = lp.LpacPool(backend, pool_size=1).provision()
        slot = pool.slots[0]
        self.assertIs(slot.state, lp.SlotState.IDLE)
        pool.close()
        self.assertIs(slot.state, lp.SlotState.CLOSED)
        self.assertEqual((slot.pool_job, slot.worker_pid, slot.worker_start_time), (0, 0, 0))

        # Non-str nonce, non-ASCII capability SID, and drive-relative worker exe refused.
        with self.assertRaises(ValueError):
            lp.LpacPool(RecordingBackend(), install_nonce_hex16=12345)  # type: ignore[arg-type]
        with self.assertRaises(lp.LpacRefused) as cap_err:
            lp.LpacPool(RecordingBackend(), allowed_capabilities=("S-1-15-3-\u0661",), capabilities=("S-1-15-3-\u0661",))
        self.assertEqual(cap_err.exception.code, "E_LPAC_CAPABILITY_EXCESS")

        dlls = (ctypes, mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock(), None)
        with mock.patch.object(lp, "_native", return_value=dlls):
            native = lp.Win32LpacBackend((r"\tools\worker.exe",))
        if os.name == "nt":
            with self.assertRaises(lp.LpacRefused) as exe_err:
                native.launch(lp.LpacSlot(0, "s"), {}, lp.WORKER_FLAGS)
            self.assertEqual(exe_err.exception.code, "E_LPAC_PLATFORM")

        # Ephemeral profile deletion checks HRESULT: failure retains for retry, S_OK removes.
        native._created_profiles.add("csl.slot.0.ephemeral")
        native.env.DeleteAppContainerProfile.return_value = 0x80070005
        native.close([], 0)
        self.assertIn("csl.slot.0.ephemeral", native._created_profiles)
        native.env.DeleteAppContainerProfile.return_value = 0
        native.close([], 0)
        self.assertNotIn("csl.slot.0.ephemeral", native._created_profiles)
        self.assertEqual(native.env.DeleteAppContainerProfile.call_count, 2)


if __name__ == "__main__":
    unittest.main()
