"""Focused deterministic tests for GV-8c Win32 persistence fast paths and caches.

Runs across Linux, macOS, and Windows (no real Windows DLL loaded):
* ``InstanceLock.verify_held()`` re-verifies and repairs a weakened DACL on the live held
  lock handle without re-walking the directory chain, and returns ``False`` once released.
* ``HostPersistenceService.start()`` native-Win32 outer-lock adoption branch:
  - verifies live state root and held lock handle without a redundant lock walk;
  - ignores an outer lock belonging to a mismatched backend;
  - falls back cleanly to ``acquire_instance_lock`` if ``add_release_listener`` returns False.
* ``Win32Persistence.verify_and_acquire_lock`` preserves ``state_dir_unavailable`` on state-dir
  ``OSError`` and ``lock_failed`` on lock-phase ``OSError``.
* ``win32._api`` thread-safe ``_PROCESS_USER_SID`` and exact-key ``_ALIAS_SID_CACHE`` caching
  (bounded, never caching ``None``).
"""

from __future__ import annotations

import ctypes
import importlib.util
import ntpath
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

import recursion_core
from recursion_core.control import hooks as control_hooks
from recursion_core.hostos import hooks as hostos_hooks
from recursion_core.hostos import persistence as hostos_persistence
from recursion_core.hostos.persistence import (
    InstanceLock,
    PersistenceRefused,
    Win32Persistence,
)
from recursion_core.win32.fake import RecordingFake
from recursion_core.win32.paths import Probe, protected_sddl

_SID = "S-1-5-21-101-202-303-1001"
_LOCAL = "D:\\FastPath\\Local"
_STATE = _LOCAL + "\\Recursion"
_LOCK = _STATE + "\\recursion-daemon.lock"
_API_FILE = Path(recursion_core.__file__).resolve().parent / "win32" / "_api.py"


class _ProbeFastFake(RecordingFake):
    def probe_attributes(self, handle: int) -> Probe:
        obj, path = self._handles[handle]
        self.calls.append(("probe_attributes", path))
        return Probe(obj.is_dir, obj.is_reparse, None, None)


class Win32FastPathTests(unittest.TestCase):
    def test_verify_held_repairs_lock_dacl_without_walk_and_returns_false_after_release(self) -> None:
        fake = _ProbeFastFake(user_sid=_SID, local_appdata=_LOCAL)
        lock = Win32Persistence().acquire_instance_lock(api=fake)
        self.addCleanup(lock.release)
        self.assertTrue(lock.has_verifier)
        # Weaken the held lock file's DACL (same-user WRITE_DAC scenario) and verify live handle.
        fake.objects[_LOCK].dacl = f"D:(A;;FA;;;WD)(A;;FA;;;{_SID})"
        fake.calls.clear()
        self.assertTrue(lock.verify_held())
        self.assertEqual(protected_sddl(_SID), fake.objects[_LOCK].dacl)
        names = [call[0] for call in fake.calls]
        self.assertNotIn("open_root", names)
        self.assertNotIn("open_dir", names)
        self.assertIn("apply_handle", names)
        lock.release()
        self.assertFalse(lock.has_verifier)
        fake.calls.clear()
        self.assertFalse(lock.verify_held())
        self.assertEqual([], fake.calls)

    def test_native_win32_outer_adoption_mismatch_and_fallback_branches(self) -> None:
        tree: dict = {}

        def _make_fake(_api=None):
            return _ProbeFastFake(user_sid=_SID, local_appdata=_LOCAL, tree=tree)

        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(hostos_hooks, "is_native_win32", return_value=True),
            mock.patch.object(hostos_persistence, "win32_backend", side_effect=_make_fake),
            mock.patch.object(os.path, "abspath", side_effect=lambda p: p),
            mock.patch.object(os.path, "basename", side_effect=ntpath.basename),
            mock.patch.object(os.path, "lexists", return_value=True),
        ):
            # 1. Outer lock with mismatched backend is ignored by fast path; service acquires its own.
            bogus_outer = InstanceLock(path=_LOCK, backend="other_backend", releaser=lambda: None)
            self.addCleanup(bogus_outer.release)
            svc1 = hostos_hooks.HostPersistenceService(platform="win32")
            ctx1 = control_hooks.ServiceContext(state_dir=_STATE)
            svc1.start(ctx1)
            self.addCleanup(svc1.stop, ctx1)
            self.assertEqual("service", svc1.status()["lock_owner"])
            svc1.stop(ctx1)
            bogus_outer.release()

            # 2. Real outer lock with verifier is adopted after live state-root + held-lock verification.
            outer = Win32Persistence().acquire_instance_lock(_LOCAL)
            self.addCleanup(outer.release)
            svc2 = hostos_hooks.HostPersistenceService(platform="win32")
            ctx2 = control_hooks.ServiceContext(state_dir=_STATE)
            with (
                mock.patch.object(Win32Persistence, "acquire_instance_lock", side_effect=AssertionError("no walk")) as no_acq,
                mock.patch.object(outer, "verify_held", wraps=outer.verify_held) as verify_spy,
            ):
                svc2.start(ctx2)
                self.assertEqual(0, no_acq.call_count)
                self.assertEqual(1, verify_spy.call_count)
            self.assertEqual(("process", True), (svc2.status()["lock_owner"], svc2.ready))
            svc2.stop(ctx2)

            # 2b. If outer lock verification fails, start() refuses, unclaims key, and leaves no listener.
            svc_bad = hostos_hooks.HostPersistenceService(platform="win32")
            ctx_bad = control_hooks.ServiceContext(state_dir=_STATE)
            with (
                mock.patch.object(
                    outer, "verify_held", side_effect=PersistenceRefused("scope_refused", "dacl_refused", "tampered")
                ),
                self.assertRaises(PersistenceRefused) as bad_err,
            ):
                svc_bad.start(ctx_bad)
            self.assertEqual(("scope_refused", "dacl_refused"), (bad_err.exception.code, bad_err.exception.reason))
            self.assertIsNone(outer._handoff_listener)
            self.assertFalse(svc_bad.ready)
            # Key was unclaimed so a clean service can adopt the healthy outer lock immediately.
            svc_ok = hostos_hooks.HostPersistenceService(platform="win32")
            svc_ok.start(ctx_bad)
            self.assertEqual(("process", True), (svc_ok.status()["lock_owner"], svc_ok.ready))
            svc_ok.stop(ctx_bad)

            # 3. If add_release_listener returns False (outer released concurrently), falls back cleanly.
            svc3 = hostos_hooks.HostPersistenceService(platform="win32")
            ctx3 = control_hooks.ServiceContext(state_dir=_STATE)
            real_add = outer.add_release_listener

            def _raced_add(cb, *, take_ownership=False):
                outer.release()
                return real_add(cb, take_ownership=take_ownership)

            with mock.patch.object(outer, "add_release_listener", side_effect=_raced_add):
                svc3.start(ctx3)
            self.addCleanup(svc3.stop, ctx3)
            self.assertEqual(("service", True), (svc3.status()["lock_owner"], svc3.ready))
            svc3.stop(ctx3)

    def test_verify_and_acquire_lock_preserves_state_dir_vs_lock_oserror_reasons(self) -> None:
        fake1 = _ProbeFastFake(user_sid=_SID, local_appdata=_LOCAL)
        with (
            mock.patch.object(fake1, "open_root", side_effect=OSError("disk offline")),
            self.assertRaises(PersistenceRefused) as err1,
        ):
            Win32Persistence().verify_and_acquire_lock(api=fake1)
        self.assertEqual(("unavailable", "state_dir_unavailable"), (err1.exception.code, err1.exception.reason))

        fake2 = _ProbeFastFake(user_sid=_SID, local_appdata=_LOCAL)
        with (
            mock.patch.object(fake2, "open_lock", side_effect=OSError("lock io failed")),
            self.assertRaises(PersistenceRefused) as err2,
        ):
            Win32Persistence().verify_and_acquire_lock(api=fake2)
        self.assertEqual(("unavailable", "lock_failed"), (err2.exception.code, err2.exception.reason))
        self.assertEqual([], fake2.open_handles())

    def test_win32_api_process_sid_and_exact_alias_caches(self) -> None:
        calls: list[str] = []
        keep: list[object] = []

        def _buf(text: str) -> int:
            b = ctypes.create_unicode_buffer(text)
            keep.append(b)
            return ctypes.addressof(b)

        class _Lib:
            def __getattr__(self, name: str):
                def _fn(*args):
                    calls.append(name)
                    if name == "GetTokenInformation":
                        if args[2] is None:
                            args[4]._obj.value = 64
                            return 0
                        return 1
                    if name == "ConvertStringSidToSidW":
                        if args[0] == "LA":
                            args[1]._obj.value = 0x1A00
                            return 1
                        return 0
                    if name == "ConvertSidToStringSidW":
                        ptr = getattr(args[0], "value", args[0])
                        args[1]._obj.value = _buf("S-1-5-21-1-2-3-500" if ptr == 0x1A00 else _SID)
                        return 1
                    return 1
                return _fn

        lib = _Lib()
        last_err = [122]
        with (
            mock.patch.object(ctypes, "WinDLL", lambda *a, **kw: lib, create=True),
            mock.patch.object(ctypes, "get_last_error", lambda: last_err[0], create=True),
        ):
            spec = importlib.util.spec_from_file_location("win32_api_cache_test", _API_FILE)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            api = mod.Api()
            self.assertEqual(_SID, api.current_user_sid())
            self.assertEqual(_SID, api.current_user_sid())
            self.assertEqual(1, calls.count("OpenProcessToken"))

            self.assertEqual("S-1-5-21-1-2-3-500", mod._alias_sid("LA"))
            self.assertEqual("S-1-5-21-1-2-3-500", mod._alias_sid("LA"))
            self.assertEqual(1, calls.count("ConvertStringSidToSidW"))
            # Exact-key lookup: lowercase "la" is not aliased from "LA", and None is never cached.
            self.assertIsNone(mod._alias_sid("la"))
            self.assertIsNone(mod._alias_sid("la"))
            self.assertEqual(3, calls.count("ConvertStringSidToSidW"))


if __name__ == "__main__":
    unittest.main()
