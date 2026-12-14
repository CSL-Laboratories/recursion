"""The real Windows backend on a real Windows host, in a temporary folder.

Skipped anywhere else, including the simulated-Windows run on a POSIX host
(``sys.platform`` reads ``win32`` there, but ``os.path`` is not ``ntpath`` and no
Windows DLL exists). Importing this file loads no Windows DLL: ``_api`` is
imported inside the tests. ``_api.Api`` is used with ``local_appdata()``
answering a ``TemporaryDirectory``, so the person's own state folder is never
read or changed.

Cases: the state directory is made and its DACL reads back user-only; the SDDL
aliases ``LA`` and ``WD`` are read back as numeric SIDs (RID 500 and
``S-1-1-0``); a junction on the chain or at the state directory is refused; a second process
gets ``already_running``; the lock is taken again as soon as its holder is
killed; and a state directory or lock file planted with a read-only or an
inherit-only DACL, or a lock file planted read-only or write-only (a repair
that asked for ``WRITE_OWNER`` could not open any of them), is repaired.
"""
from __future__ import annotations

import ntpath
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

NATIVE = sys.platform == "win32" and os.name == "nt" and os.path is ntpath
WINDOWS_ONLY = "needs a real Windows host (kernel32, advapi32, ntdll); the fake runs everywhere"
CORE = Path(__file__).resolve().parents[3]
CHILD = """
import sys, time
from recursion_core.win32 import _api
from recursion_core.win32.lock import UserLock
from recursion_core.win32.paths import Win32Refused

class TempApi(_api.Api):
    def local_appdata(self):
        return sys.argv[1]

lock = UserLock(TempApi())
try:
    lock.acquire()
except Win32Refused as exc:
    print("refused", exc.reason, flush=True)
    sys.exit(3)
print("held", flush=True)
if sys.argv[2] == "hold":
    time.sleep(120)
lock.release()
"""


def _api_for(local: str) -> object:
    from recursion_core.win32 import _api

    class TempApi(_api.Api):
        def local_appdata(self) -> str:
            return local

    return TempApi()


def _junction(link: str, target: str) -> None:
    import _winapi

    _winapi.CreateJunction(target, link)


@unittest.skipUnless(NATIVE, WINDOWS_ONLY)
class NativeWindowsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="csl547-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.local = os.path.join(self.tmp.name, "Local")
        os.mkdir(self.local)
        self.api = _api_for(self.local)
        self.sid = self.api.current_user_sid()

    def _read_back(self, api: object) -> object:
        from recursion_core.win32.paths import open_state_dir

        _state, handle = open_state_dir(api)
        try:
            return api.describe(handle)
        finally:
            api.release_handle(handle)

    def _folder(self, path: str) -> object:
        """A handle on ``path`` by the same walk, with no check: for planting a DACL."""

        from recursion_core.win32.paths import normalize_windows_path, split_root

        root, names = split_root(normalize_windows_path(path))
        handle = self.api.open_root(root)
        for name in names:
            child = self.api.open_dir(handle, name)
            self.api.release_handle(handle)
            self.assertIsNotNone(child, name)
            handle = child
        return handle

    def _child(self, mode: str, local: str | None = None, **kwargs) -> subprocess.Popen:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(CORE)
        return subprocess.Popen([sys.executable, "-X", "utf8", "-B", "-c", CHILD, local or self.local, mode],
                                cwd=str(CORE), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                **kwargs)

    def test_the_state_directory_is_made_user_only_and_reads_back(self) -> None:
        from recursion_core.win32.paths import ensure_state_dir, normalize_windows_path, user_only_dacl

        path = ensure_state_dir(self.api)
        self.assertEqual(normalize_windows_path(self.local) + "\\Recursion", path)
        self.assertTrue(os.path.isdir(path))
        seen = self._read_back(self.api)
        self.assertEqual(self.sid.upper(), seen.owner.upper())
        self.assertTrue(user_only_dacl(seen.dacl, self.sid), seen.dacl)
        self.assertNotIn("(A;;FA;;;WD)", seen.dacl)

    def test_sddl_aliases_are_expanded_to_numeric_sids(self) -> None:
        from recursion_core.win32 import _api
        from recursion_core.win32.paths import user_only_dacl

        expanded = _api._expand_dacl_trustees("D:P(A;;FA;;;LA)(A;;FA;;;WD)")
        first, second = expanded[len("D:P("):-1].split(")(")
        admin = first.split(";")[5]
        self.assertRegex(admin, r"^S-1-5-21-\d+-\d+-\d+-500$", expanded)
        self.assertEqual("S-1-1-0", second.split(";")[5], expanded)
        self.assertTrue(user_only_dacl(_api._expand_dacl_trustees("D:P(A;;FA;;;LA)"), admin))
        self.assertFalse(user_only_dacl(_api._expand_dacl_trustees("D:P(A;;FA;;;WD)"), admin))
        self.assertEqual(f"D:P(A;;FA;;;{self.sid})", _api._expand_dacl_trustees(f"D:P(A;;FA;;;{self.sid})"))

    def test_a_junction_on_the_chain_or_at_the_state_directory_is_refused(self) -> None:
        from recursion_core.win32.paths import Win32Refused, ensure_state_dir

        target = os.path.join(self.tmp.name, "target")
        os.mkdir(target)
        link = os.path.join(self.tmp.name, "link")
        _junction(link, target)
        with self.assertRaises(Win32Refused) as caught:
            ensure_state_dir(_api_for(link))
        self.assertEqual("reparse_point", caught.exception.reason)
        self.assertEqual([], os.listdir(target))
        elsewhere = os.path.join(self.tmp.name, "elsewhere")
        os.mkdir(elsewhere)
        _junction(os.path.join(self.local, "Recursion"), elsewhere)
        with self.assertRaises(Win32Refused) as caught:
            ensure_state_dir(self.api)
        self.assertEqual("reparse_point", caught.exception.reason)
        self.assertEqual([], os.listdir(elsewhere))

    def test_a_second_process_gets_already_running(self) -> None:
        from recursion_core.win32.lock import UserLock

        held = UserLock(self.api).acquire()
        try:
            out, err = self._child("once").communicate(timeout=60)
            self.assertEqual("refused already_running", out.strip(), err)
        finally:
            held.release()
        child = self._child("once")
        out, err = child.communicate(timeout=60)
        self.assertEqual((0, "held"), (child.returncode, out.strip()), err)

    def test_the_lock_is_taken_again_as_soon_as_its_holder_is_killed(self) -> None:
        from recursion_core.win32.lock import LOCK_NAME, UserLock
        from recursion_core.win32.paths import Win32Refused

        child = self._child("hold")
        try:
            self.assertEqual("held", child.stdout.readline().strip())
            with self.assertRaises(Win32Refused) as caught:
                UserLock(self.api).acquire()
            self.assertEqual("already_running", caught.exception.reason)
        finally:
            child.kill()
            child.communicate(timeout=60)
        started = time.monotonic()
        held = None
        while held is None and time.monotonic() - started < 5.0:
            try:
                held = UserLock(self.api).acquire()
            except Win32Refused:
                time.sleep(0.01)
        self.assertIsNotNone(held, "the lock was not free within 5 s of the kill")
        held.release()
        self.assertTrue(os.path.isfile(os.path.join(self.local, "Recursion", LOCK_NAME)))

    def test_planted_read_only_and_inherit_only_dacls_are_repaired(self) -> None:
        from recursion_core.win32.lock import LOCK_NAME, UserLock
        from recursion_core.win32.paths import ensure_state_dir, protected_sddl, user_only_dacl

        state = ensure_state_dir(self.api)
        for planted in (f"D:P(A;;FR;;;{self.sid})", f"D:P(A;OICIIO;FA;;;{self.sid})"):
            with self.subTest(dacl=planted):
                handle = self._folder(state)
                try:
                    self.api.apply_handle(handle, f"O:{self.sid}G:{self.sid}{planted}")
                    self.assertFalse(user_only_dacl(self.api.describe(handle).dacl, self.sid))
                finally:
                    self.api.release_handle(handle)
                ensure_state_dir(self.api)
                seen = self._read_back(self.api)
                self.assertTrue(user_only_dacl(seen.dacl, self.sid), seen.dacl)
                self.assertEqual(self.sid.upper(), seen.owner.upper())
        UserLock(self.api).acquire().release()
        folder = self._folder(state)
        try:
            for planted in (f"D:P(A;;FR;;;{self.sid})", f"D:P(A;;0x120116;;;{self.sid})"):  # read only, write only
                with self.subTest(lock_dacl=planted):
                    opened = self.api.open_lock(folder, LOCK_NAME, protected_sddl(self.sid))
                    try:
                        self.api.apply_handle(opened, f"O:{self.sid}G:{self.sid}{planted}")
                    finally:
                        self.api.release_handle(opened)
                    held = UserLock(self.api).acquire()
                    held.release()
                    opened = self.api.open_lock(folder, LOCK_NAME, protected_sddl(self.sid))
                    try:
                        seen = self.api.describe(opened)
                    finally:
                        self.api.release_handle(opened)
                    self.assertTrue(user_only_dacl(seen.dacl, self.sid), seen.dacl)
                    self.assertEqual(self.sid.upper(), seen.owner.upper())
        finally:
            self.api.release_handle(folder)

    def test_renaming_or_deleting_the_held_lock_fails_and_blocks_a_second_holder(self) -> None:
        from recursion_core.win32.lock import LOCK_NAME, UserLock

        held = UserLock(self.api).acquire()
        lock_path = os.path.join(self.local, "Recursion", LOCK_NAME)
        renamed = lock_path + ".moved"
        try:
            with self.assertRaises(PermissionError):
                os.rename(lock_path, renamed)
            with self.assertRaises(PermissionError):
                os.remove(lock_path)
            self.assertTrue(os.path.isfile(lock_path))
            self.assertFalse(os.path.exists(renamed))
            out, err = self._child("once").communicate(timeout=60)
            self.assertEqual("refused already_running", out.strip(), err)
        finally:
            held.release()
        os.rename(lock_path, renamed)
        self.assertTrue(os.path.isfile(renamed))
        os.remove(renamed)


if __name__ == "__main__":
    unittest.main()
