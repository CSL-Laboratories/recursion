"""Hardening regression tests for Win32 lock concurrency, name/ADS guards, and LPAC teardown."""

from __future__ import annotations

import ctypes
import importlib.util
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.hostos.persistence import is_native_win32
from recursion_core.win32 import lpac_pool as lp
from recursion_core.win32 import paths as paths_mod

USER_SID = "S-1-5-21-111-222-333-1001"


def _load_isolated_api():
    spec = importlib.util.spec_from_file_location(
        "win32_api_lock_ads_isolated",
        Path(paths_mod.__file__).with_name("_api.py"),
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    with mock.patch.object(ctypes, "WinDLL", create=True):
        spec.loader.exec_module(module)
    return module


def _make_mock_lpac_backend():
    k = mock.Mock()
    a = mock.Mock()
    u = mock.Mock()
    env = mock.Mock()
    lsa = mock.Mock()
    k.TerminateJobObject.return_value = 1
    k.CloseHandle.return_value = 1
    u.CloseDesktop.return_value = 1
    u.CloseWindowStation.return_value = 1
    env.DeleteAppContainerProfile.return_value = 0
    dlls = (ctypes, k, a, u, env, lsa)
    with mock.patch.object(lp, "_native", return_value=dlls):
        return lp.Win32LpacBackend(())


class ApiLockReleaseConcurrencyTests(unittest.TestCase):
    def test_concurrent_release_handle_unlocks_at_most_once(self) -> None:
        wapi = _load_isolated_api()
        api = wapi.Api()
        count_lock = threading.Lock()
        unlocks: dict[int, int] = {}

        def _fake_unlock(handle, *_args):
            time.sleep(0)
            with count_lock:
                unlocks[handle] = unlocks.get(handle, 0) + 1
            return 1

        wapi._kernel32.UnlockFileEx.side_effect = _fake_unlock
        wapi._kernel32.CloseHandle.return_value = 1

        for trial in range(200):
            handle = 1000 + trial
            api._locked.add(handle)
            barrier = threading.Barrier(2)
            errors: list[BaseException] = []

            def _worker(h: int = handle, bar: threading.Barrier = barrier) -> None:
                try:
                    bar.wait(5.0)
                    api.release_handle(h)
                except BaseException as exc:  # pragma: no cover - asserted empty
                    errors.append(exc)

            t1 = threading.Thread(target=_worker)
            t2 = threading.Thread(target=_worker)
            t1.start()
            t2.start()
            t1.join(5.0)
            t2.join(5.0)
            self.assertEqual(errors, [])
            self.assertEqual(unlocks.get(handle, 0), 1, f"trial {trial}: double unlock")
            self.assertNotIn(handle, api._locked)

    def test_concurrent_lock_and_release_preserves_locked_set_integrity(self) -> None:
        wapi = _load_isolated_api()
        api = wapi.Api()
        count_lock = threading.Lock()
        unlocks: dict[int, int] = {}
        closes: dict[int, int] = {}
        next_h = [2000]

        def _fake_again(*_args, **_kwargs):
            with count_lock:
                next_h[0] += 1
                return next_h[0]

        def _fake_unlock(handle, *_args):
            with count_lock:
                unlocks[handle] = unlocks.get(handle, 0) + 1
            return 1

        def _fake_close(handle):
            with count_lock:
                closes[handle] = closes.get(handle, 0) + 1
            return 1

        wapi._kernel32.LockFileEx.return_value = 1
        wapi._kernel32.UnlockFileEx.side_effect = _fake_unlock
        wapi._kernel32.CloseHandle.side_effect = _fake_close
        errors: list[BaseException] = []
        barrier = threading.Barrier(4)

        def _worker() -> None:
            try:
                barrier.wait(5.0)
                for _ in range(100):
                    held = api.lock(10)
                    api.release_handle(held)
            except BaseException as exc:  # pragma: no cover - asserted empty
                errors.append(exc)

        with mock.patch.object(api, "_again", side_effect=_fake_again):
            threads = [threading.Thread(target=_worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(5.0)
        self.assertEqual(errors, [])
        self.assertEqual(api._locked, set())
        self.assertEqual(len(unlocks), 400)
        self.assertTrue(all(v == 1 for v in unlocks.values()))
        self.assertTrue(all(closes.get(h, 0) == 1 for h in unlocks))

    @unittest.skipUnless(os.name == "nt", "requires native Win32 handles")
    def test_native_interleaved_tracked_and_nt_open_release_leaks_zero_handles(self) -> None:
        if not is_native_win32():
            self.skipTest("Simulated Windows has no native Win32 handles")
        from ctypes import wintypes
        from recursion_core.win32 import _api as wapi

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetProcessHandleCount.restype = wintypes.BOOL
        proc = k32.GetCurrentProcess()

        def _handle_count() -> int:
            cnt = wintypes.DWORD(0)
            self.assertTrue(k32.GetProcessHandleCount(proc, ctypes.byref(cnt)))
            return int(cnt.value)

        api = wapi.Api()
        with tempfile.TemporaryDirectory() as tmp:
            sub = Path(tmp) / "sub"
            sub.mkdir()
            (sub / "child.txt").write_bytes(b"ok")
            root = api.open_root(tmp)
            try:
                # Warm up once before taking the baseline count.
                d0 = api.open_dir(root, "sub")
                self.assertIsNotNone(d0)
                api.release_handle(d0)
                before = _handle_count()

                for _ in range(200):
                    # Pattern 1: tracked open_dir -> release_handle -> untracked _nt_open (LIFO handle reuse) -> release.
                    dh = api.open_dir(root, "sub")
                    self.assertIsNotNone(dh)
                    api.release_handle(dh)
                    st, uh = wapi._nt_open(
                        root, "sub", wapi.FILE_READ_ATTRIBUTES, wapi.FILE_OPEN,
                        wapi.FILE_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT,
                    )
                    self.assertEqual(st, 0)
                    self.assertIsNotNone(uh)
                    api.release_handle(uh)

                    # Pattern 2: daemon-style tracked dir + untracked child, both released via release_handle.
                    dh2 = api.open_dir(root, "sub")
                    self.assertIsNotNone(dh2)
                    st2, fh = wapi._nt_open(
                        dh2, "child.txt", wapi.FILE_READ_ATTRIBUTES, wapi.FILE_OPEN,
                        wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT,
                    )
                    self.assertEqual(st2, 0)
                    self.assertIsNotNone(fh)
                    api.release_handle(fh)
                    api.release_handle(dh2)

                after = _handle_count()
                self.assertEqual(after - before, 0, f"handle leak detected: before={before} after={after}")
            finally:
                api.release_handle(root)


class Win32NameAndAdsHardeningTests(unittest.TestCase):
    def test_one_name_and_api_openers_refuse_ads_devices_controls_and_trailing_chars(self) -> None:
        wapi = _load_isolated_api()
        api = wapi.Api()
        sddl = paths_mod.protected_sddl(USER_SID)
        class _EvilStr(str):
            def __iter__(self):
                return iter("safe")

            def partition(self, sep):
                return ("safe", "", "")

        bad_names = (
            "", ".", "..", "a\\b", "a/b",
            "daemon.lock:hidden_ads", "daemon.lock::$DATA", ":stream", "a:b",
            "CON", "con", "PRN", "AUX", "NUL", "NUL.txt", "NUL .lock",
            "COM0", "COM1", "COM9", "LPT0", "LPT1", "LPT9", "CLOCK$", "CONIN$", "CONOUT$",
            "trail.", "trail ", "daemon.lock.", "daemon.lock ",
            "bad\x00name", "bad\nname", "bad\rname", "bad\x1fname", "bad\x7fname",
            "\ud800", "a\udfffb",
            "wild*name", "wild?name", 'quote"name', "lt<name", "gt>name", "pipe|name",
            _EvilStr("daemon.lock:ads"), _EvilStr("..\\escape"), None, 123,
        )
        with (
            mock.patch.object(wapi, "_sddl_to_sd", return_value=ctypes.c_void_p(1)),
            mock.patch.object(wapi, "_nt_open") as nt_open,
        ):
            for bad in bad_names:
                with self.subTest(bad=bad):
                    with self.assertRaises(paths_mod.Win32Refused) as e1:
                        wapi._one_name(bad)  # type: ignore[arg-type]
                    self.assertEqual(e1.exception.reason, "path_refused")
                    with self.assertRaises(paths_mod.Win32Refused) as e2:
                        api.open_dir(10, bad)  # type: ignore[arg-type]
                    self.assertEqual(e2.exception.reason, "path_refused")
                    with self.assertRaises(paths_mod.Win32Refused) as e3:
                        api.create_dir(10, bad, sddl)  # type: ignore[arg-type]
                    self.assertEqual(e3.exception.reason, "path_refused")
                    with self.assertRaises(paths_mod.Win32Refused) as e4:
                        api.open_lock(10, bad, sddl)  # type: ignore[arg-type]
                    self.assertEqual(e4.exception.reason, "path_refused")
            self.assertEqual(nt_open.call_count, 0)

        for good in ("Recursion", "recursion-daemon.lock", "state_v1", "CONSOLE", "COM10"):
            self.assertEqual(wapi._one_name(good), good)

    @unittest.skipUnless(os.name == "nt", "requires native NTFS")
    def test_native_open_lock_refuses_ads_and_device_names_without_ntfs_writes(self) -> None:
        if not is_native_win32():
            self.skipTest("Simulated Windows has no native NTFS handles")
        from recursion_core.win32 import _api

        api = _api.Api()
        sddl = paths_mod.protected_sddl(api.current_user_sid())
        with tempfile.TemporaryDirectory() as tmp:
            folder = api.open_root(tmp)
            try:
                for bad in ("daemon.lock:hidden_ads", "CON", "NUL.txt", "trail.", "trail "):
                    with self.subTest(bad=bad), self.assertRaises(paths_mod.Win32Refused) as err:
                        api.open_lock(folder, bad, sddl)
                    self.assertEqual(err.exception.reason, "path_refused")
            finally:
                api.release_handle(folder)
            self.assertEqual(os.listdir(tmp), [])


class Win32PathsHardeningTests(unittest.TestCase):
    def test_device_names_surrogates_and_non_str_inputs_refused(self) -> None:
        for dev in ("COM0", "LPT0", "CLOCK$", "clock$.txt", "COM1 .log", "NUL.txt"):
            with self.subTest(dev=dev):
                self.assertTrue(paths_mod.is_device_name(dev))
                with self.assertRaises(paths_mod.Win32Refused) as err:
                    paths_mod.normalize_windows_path(f"C:\\Users\\demo\\{dev}")
                self.assertEqual(err.exception.reason, "path_refused")

        self.assertFalse(paths_mod.is_device_name(None))  # type: ignore[arg-type]
        self.assertFalse(paths_mod.is_device_name(42))  # type: ignore[arg-type]
        self.assertFalse(paths_mod.is_device_name("CONSOLE"))
        self.assertFalse(paths_mod.is_device_name("COM10"))

        for bad_path in ("C:\\Users\\a\ud800b", "C:\\Users\\a\udfffb", "C:\\Users\\demo:ads"):
            with self.subTest(bad_path=bad_path), self.assertRaises(paths_mod.Win32Refused) as err:
                paths_mod.normalize_windows_path(bad_path)
            self.assertEqual(err.exception.reason, "path_refused")

        self.assertEqual(
            paths_mod.normalize_windows_path(r"C:\Users\RUNNER~1\AppData\Local"),
            r"C:\Users\RUNNER~1\AppData\Local",
        )

        for bad_sid in (None, 123, b"S-1-5-21-1-2-3-1001"):
            with self.assertRaises(paths_mod.Win32Refused) as err:
                paths_mod.protected_sddl(bad_sid)  # type: ignore[arg-type]
            self.assertEqual(err.exception.reason, "sid_refused")
            self.assertFalse(paths_mod.user_only_dacl(f"D:P(A;;FA;;;{USER_SID})", bad_sid))  # type: ignore[arg-type]
        self.assertFalse(paths_mod.user_only_dacl(123, USER_SID))  # type: ignore[arg-type]


class LpacDeferredProfileAndDispatchHardeningTests(unittest.TestCase):
    def test_partial_close_preserves_active_deferred_slot_profiles(self) -> None:
        native = _make_mock_lpac_backend()
        slot0 = lp.LpacSlot(0, "csl.slot.0")
        slot1 = lp.LpacSlot(1, "csl.slot.1")
        slot2 = lp.LpacSlot(2, "csl.slot.2")
        native._created_profiles.update({"csl.slot.0", "csl.slot.1", "csl.slot.2"})

        native.close([slot0], 0)
        self.assertEqual(native._created_profiles, {"csl.slot.1", "csl.slot.2"})
        self.assertEqual(
            [call.args[0] for call in native.env.DeleteAppContainerProfile.call_args_list],
            ["csl.slot.0"],
        )

        native.close([slot1], 0)
        self.assertEqual(native._created_profiles, {"csl.slot.2"})
        self.assertEqual(
            [call.args[0] for call in native.env.DeleteAppContainerProfile.call_args_list],
            ["csl.slot.0", "csl.slot.1"],
        )

        native.close([slot2], 9001)
        self.assertEqual(native._created_profiles, set())
        self.assertEqual(
            [call.args[0] for call in native.env.DeleteAppContainerProfile.call_args_list],
            ["csl.slot.0", "csl.slot.1", "csl.slot.2"],
        )
        self.assertTrue(any(call.args[0].value == 9001 for call in native.k.CloseHandle.call_args_list))

        native._created_profiles.add("csl.slot.ephemeral")
        native.close([], 0)
        self.assertEqual(native._created_profiles, set())

    def test_pool_deferred_close_keeps_active_profile_until_slot_settles(self) -> None:
        native = _make_mock_lpac_backend()
        slot1_entered = threading.Event()
        release_slot1 = threading.Event()
        next_handle = [100]

        def _alloc() -> int:
            next_handle[0] += 1
            return next_handle[0]

        def _create_job(_limits):
            return _alloc()

        def _create_profile(name: str) -> str:
            with native._lock:
                native._created_profiles.add(name)
            return f"S-1-15-2-{abs(hash(name)) % 10000}"

        def _create_desktop(slot):
            if slot.slot_id == 1:
                slot1_entered.set()
                release_slot1.wait(5.0)
            return (_alloc(), _alloc())

        def _launch(slot, _attrs, _flags):
            slot.worker_handle = _alloc()
            slot.worker_pid = 2000 + slot.slot_id
            slot.worker_start_time = 1

        native.create_job = _create_job
        native.create_profile = _create_profile
        native.create_desktop = _create_desktop
        native.launch = _launch
        native.access_check = lambda _slot: (True, lp.REQUIRED_GRANTED_MASK)
        native.resume_thread = lambda _slot: None
        native.terminate_process = lambda _slot: None

        pool = lp.LpacPool(native, pool_size=2)
        pool.provision_slot(0)
        slot0_name = pool.slots[0].appcontainer_name
        slot1_name = pool.slots[1].appcontainer_name

        prov_errors: list[BaseException] = []

        def _provision_slot1() -> None:
            try:
                pool.provision_slot(1)
            except BaseException as exc:
                prov_errors.append(exc)

        t = threading.Thread(target=_provision_slot1)
        t.start()
        self.assertTrue(slot1_entered.wait(5.0))
        try:
            pool.close(timeout=0.02)
            self.assertNotIn(slot0_name, native._created_profiles)
            self.assertIn(slot1_name, native._created_profiles)
            deleted_so_far = [call.args[0] for call in native.env.DeleteAppContainerProfile.call_args_list]
            self.assertEqual(deleted_so_far, [slot0_name])
        finally:
            release_slot1.set()
            t.join(5.0)

        self.assertEqual(len(prov_errors), 1)
        self.assertIsInstance(prov_errors[0], lp.LpacRefused)
        self.assertEqual(native._created_profiles, set())
        deleted_all = [call.args[0] for call in native.env.DeleteAppContainerProfile.call_args_list]
        self.assertEqual(deleted_all, [slot0_name, slot1_name])

    def test_dispatch_handles_partial_writes_and_refuses_bad_json_payloads(self) -> None:
        native = _make_mock_lpac_backend()

        def _run_dispatch(reply_bytes: bytes, argv=("echo", "ok"), chunk: int | None = None):
            in_r, in_w = os.pipe()
            out_r, out_w = os.pipe()
            slot = lp.LpacSlot(0, "csl.slot.0")
            slot.worker_handle = 500
            native._workers[500] = (501, in_w, out_r)
            received = bytearray()
            real_write = os.write

            def _peer() -> None:
                try:
                    real_write(out_w, reply_bytes)
                finally:
                    os.close(out_w)
                try:
                    while True:
                        buf = os.read(in_r, 4096)
                        if not buf:
                            break
                        received.extend(buf)
                finally:
                    os.close(in_r)

            peer = threading.Thread(target=_peer)
            peer.start()
            write_calls = [0]
            try:
                def _chunked_write(fd: int, data) -> int:
                    if chunk is not None:
                        write_calls[0] += 1
                        if chunk == 0:
                            return 0
                        return real_write(fd, bytes(data)[:chunk])
                    return real_write(fd, data)

                with mock.patch("os.write", side_effect=_chunked_write):
                    res = native.dispatch(slot, argv)
            finally:
                native._workers.pop(500, None)
                os.close(in_w)
                os.close(out_r)
                peer.join(5.0)
            return res, bytes(received), write_calls[0]

        res, req, calls = _run_dispatch(b'{"ok": true}\n', ("echo", "partial-write-check"), chunk=3)
        self.assertEqual(res, {"ok": True})
        self.assertEqual(json.loads(req.decode("utf-8")), {"argv": ["echo", "partial-write-check"]})
        self.assertGreater(calls, 3)

        with self.assertRaises(lp.LpacRefused) as zero_err:
            _run_dispatch(b'{"ok": true}\n', ("echo", "zero"), chunk=0)
        self.assertEqual(zero_err.exception.code, "E_LPAC_SLOT_QUARANTINED")

        with self.assertRaises(lp.LpacRefused) as big_err:
            native.dispatch(lp.LpacSlot(0, "csl.slot.0"), ("x" * 70000,))
        self.assertEqual(big_err.exception.code, "E_LPAC_SLOT_QUARANTINED")

        res_float, _, _ = _run_dispatch(b'{"ok": true, "v": 1.25}\n', ("echo", "finite-float"))
        self.assertEqual(res_float, {"ok": True, "v": 1.25})

        for bad_reply in (
            b'{"x": NaN}\n',
            b'{"x": Infinity}\n',
            b'{"x": -Infinity}\n',
            b'{"a": 1e999}\n',
            b'{"a": -1e999}\n',
            b"[1, 2]\n",
            b'"plain-string"\n',
            b"{malformed\n",
            b"\xff\xfe\n",
        ):
            with self.subTest(bad_reply=bad_reply), self.assertRaises(lp.LpacRefused) as err:
                _run_dispatch(bad_reply)
            self.assertEqual(err.exception.code, "E_LPAC_SLOT_QUARANTINED")

    @unittest.skipUnless(os.name == "nt", "requires native Win32 DLLs")
    def test_native_backend_binds_explicit_64bit_ctypes_signatures(self) -> None:
        if not is_native_win32():
            self.skipTest("Simulated Windows has no native Win32 DLLs")
        backend = lp.Win32LpacBackend(())
        for dll, names in (
            (backend.k, ("CreateJobObjectW", "CreateProcessW", "UpdateProcThreadAttribute", "CloseHandle")),
            (backend.a, ("OpenProcessToken", "DuplicateTokenEx", "AccessCheck")),
            (backend.env, ("CreateAppContainerProfile", "DeleteAppContainerProfile")),
            (backend.lsa, ("LsaEnumerateLogonSessions", "LsaFreeReturnBuffer")),
        ):
            for name in names:
                fn = getattr(dll, name)
                with self.subTest(fn=name):
                    self.assertIsNotNone(fn.argtypes)
                    self.assertIsNotNone(fn.restype)


if __name__ == "__main__":
    unittest.main()
