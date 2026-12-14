"""RT8-A: a name too long for a UNICODE_STRING is refused before any open, and a lock is given back through the
backend that took it."""

from __future__ import annotations

import ctypes
import importlib.util
import unittest
from pathlib import Path
from unittest import mock

API_FILE = Path(__file__).resolve().parents[1] / "_api.py"
USER = "S-1-5-21-111-222-333-1001"
LOCAL = "D:/Profiles/u/AppData/Local"


class _Library:
    """kernel32, advapi32 and ntdll in one: NtCreateFile records the counts of its name; every call succeeds."""

    def __init__(self, opens: list) -> None:
        self._opens = opens

    def __getattr__(self, name: str):
        def call(*args):
            if name == "NtCreateFile":
                text = args[2]._obj.ObjectName.contents
                self._opens.append((text.Length, text.MaximumLength))
                args[0]._obj.value = 100 + len(self._opens)
                return 0
            return 1

        return call


class NameBoundTests(unittest.TestCase):
    def setUp(self) -> None:
        self.opens: list = []
        library = _Library(self.opens)
        for name, value in (("WinDLL", lambda *args, **kwargs: library), ("get_last_error", lambda: 0)):
            patcher = mock.patch.object(ctypes, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        spec = importlib.util.spec_from_file_location("win32_api_rt8a", API_FILE)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.api = self.module.Api()
        self.unit = ctypes.sizeof(ctypes.c_wchar)

    def test_a_name_whose_bytes_pass_a_16_bit_count_is_refused_before_any_open(self) -> None:
        from recursion_core.win32.paths import Win32Refused

        wraps = 0x10000 // self.unit  # its Length would be 0: the parent itself, opened once more
        for name in ("a" * wraps, "a" * (wraps + 3), "a" * (0xFFFF // self.unit)):
            for call in (lambda: self.api.open_dir(5, name), lambda: self.api.create_dir(5, name, "D:P"),
                         lambda: self.api.open_lock(5, name, "D:P")):
                with self.subTest(length=len(name)):
                    with self.assertRaises(Win32Refused) as caught:
                        call()
                    self.assertEqual("path_refused", caught.exception.reason)
        self.assertEqual([], self.opens)

    def test_the_longest_name_that_fits_is_opened_with_its_whole_length(self) -> None:
        longest = 0xFFFF // self.unit - 1
        self.api.open_dir(5, "a" * longest)
        self.assertEqual([(longest * self.unit, (longest + 1) * self.unit)], self.opens)


class LockBackendTests(unittest.TestCase):
    def test_the_lock_is_given_back_through_the_backend_that_took_it(self) -> None:
        from recursion_core.win32 import lock as lock_module
        from recursion_core.win32.fake import RecordingFake

        fake = RecordingFake(user_sid=USER, local_appdata=LOCAL)
        made: list = []

        class _Process:
            def __init__(self) -> None:
                self.released: list = []

            def __getattr__(self, name: str):
                return getattr(fake, name)

            def release_handle(self, handle: object) -> None:
                self.released.append(handle)
                fake.release_handle(handle)

        def backend(api: object | None = None) -> object:
            if api is not None:
                return api
            made.append(_Process())  # as paths.backend(None) on Windows: a new Api at every call
            return made[-1]

        with mock.patch.object(lock_module, "backend", backend):
            held = lock_module.UserLock(None).acquire()
            taken = held._handle
            held.release()
        self.assertIn(taken, made[0].released)
        self.assertEqual([], [handle for process in made[1:] for handle in process.released])
        second = lock_module.UserLock(fake).acquire()  # the byte lock was dropped: the next taker gets it
        second.release()


if __name__ == "__main__":
    unittest.main()
