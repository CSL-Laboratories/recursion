"""Offline regressions for Win32 handle ownership and child launches."""
from __future__ import annotations

import ctypes
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import win32
from recursion_core.child_env import launch, policy
from recursion_core.daemon import _win32_result_publish as publish, _win32_run_slots as slots
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.win32 import paths


class Interrupted(BaseException):
    """Exercise cleanup that must also run outside ordinary Exception handlers."""


class HandleCleanupTests(unittest.TestCase):
    def test_run_walk_releases_child_if_parent_release_is_interrupted(self):
        wapi = mock.Mock()
        api = wapi.Api.return_value
        api.probe_attributes.return_value = paths.Probe(True, False, None, None)
        api.open_root_attr.return_value = 10
        api.open_dir_attr.return_value = 11
        wapi._release.side_effect = [Interrupted(), None]
        directory = r"C:\Local\runs"
        with (mock.patch.object(win32, "_api", wapi, create=True),
              mock.patch.object(slots.os.path, "abspath", return_value=directory),
              self.assertRaises(Interrupted)):
            slots._win32_open_dir_no_reparse(directory)
        self.assertEqual(wapi._release.call_args_list, [mock.call(10), mock.call(11)])

    def test_unlock_interruption_still_closes_handle_in_order(self):
        # Load the backend in isolation so this test can run without a Windows DLL.
        spec = importlib.util.spec_from_file_location("m37_api", Path(paths.__file__).with_name("_api.py"))
        wapi = importlib.util.module_from_spec(spec)
        with mock.patch.object(ctypes, "WinDLL", create=True):
            spec.loader.exec_module(wapi)
        api = wapi.Api()
        api._locked.add(12)
        kernel = wapi._kernel32
        kernel.UnlockFileEx.side_effect = Interrupted()
        with self.assertRaises(Interrupted):
            api.release_handle(12)
        self.assertNotIn(12, api._locked)
        self.assertEqual(kernel.method_calls, [
            mock.call.UnlockFileEx(12, 0, *wapi._LOCK_BYTES, mock.ANY),
            mock.call.CloseHandle(12),
        ])

    def test_wrapper_interruption_marks_temp_for_deletion_before_release(self):
        wapi = mock.MagicMock()
        wapi._nt_open.return_value = (0, 13)
        for mark_result in (True, OSError()):
            with self.subTest(mark_result=mark_result):
                cleanup = mock.Mock()
                cleanup.mark.side_effect = [mark_result]
                wapi._release = cleanup.release
                with (mock.patch.object(win32, "_api", wapi, create=True),
                      mock.patch.object(publish, "RenameCapableTempFile", side_effect=Interrupted()),
                      mock.patch.object(publish, "mark_handle_delete_on_close", cleanup.mark),
                      self.assertRaises(Interrupted if mark_result is True else OSError)):
                    publish.create_rename_capable_slot_tmp(10)
                self.assertEqual(cleanup.method_calls, [mock.call.mark(13), mock.call.release(13)])

    def test_slot_close_drains_ready_and_claimed_handles_and_rethrows_first(self):
        pool = slots._Win32RunSlotPool(None)
        pool._ready.extend([("a", "run-a", 10, 11), ("b", "run-b", 20, 21)])
        pool._claimed["c"] = (None, 30, 31)
        cleanup = mock.Mock()
        first = Interrupted("first")
        cleanup.delete.side_effect = [first, Interrupted("second slot"), None]
        cleanup.close.side_effect = [Interrupted("same slot"), None, None]
        with (mock.patch.object(slots, "_win32_delete_and_close", cleanup.delete),
              mock.patch.object(slots, "_win32_close_handle", cleanup.close),
              mock.patch.object(slots.os, "rmdir", cleanup.rmdir)):
            with self.assertRaises(Interrupted) as caught:
                pool.close()
            self.assertIs(caught.exception, first)
            pool.close()
        self.assertEqual(cleanup.method_calls, [
            mock.call.delete(11), mock.call.close(10), mock.call.rmdir("run-a"),
            mock.call.delete(21), mock.call.close(20), mock.call.rmdir("run-b"),
            mock.call.delete(31), mock.call.close(30),
        ])


@unittest.skipUnless(os.name == "nt", "Windows native handles")
class ReentrantHandleTests(unittest.TestCase):
    def setUp(self):
        if not is_native_win32():
            self.skipTest("Simulated Windows has no native handles")
        import msvcrt
        from recursion_core.win32 import _api

        self.api = _api.Api()
        self.kernel = _api._kernel32

        def open_file(data):
            file = self.enterContext(tempfile.TemporaryFile(buffering=0))
            file.write(data)
            file.seek(0)
            return msvcrt.get_osfhandle(file.fileno())

        self.outer = open_file(b"outer")
        self.inner = open_file(b"in")

    def test_nested_file_meta_preserves_outer_size(self):
        get_info = self.kernel.GetFileInformationByHandle

        def reenter(handle, info):
            result = get_info(handle, info)
            if handle == self.outer:
                self.assertEqual(self.api.file_meta(self.inner)[-1], 2)
            return result

        with mock.patch.object(self.kernel, "GetFileInformationByHandle", reenter):
            self.assertEqual(self.api.file_meta(self.outer)[-1], 5)

    def test_nested_read_preserves_outer_buffer_and_count(self):
        read = self.kernel.ReadFile

        def reenter(handle, *args):
            result = read(handle, *args)
            if handle == self.outer:
                self.assertEqual(self.api.read_handle_bounded(self.inner, 8, regular_file=True), b"in")
            return result

        with mock.patch.object(self.kernel, "ReadFile", reenter):
            self.assertEqual(self.api.read_handle_bounded(self.outer, 8, regular_file=True), b"outer")


class PathAndLaunchTests(unittest.TestCase):
    def test_spawn_uses_the_validated_arguments_even_if_resolution_mutates_source(self):
        argv = ["engine", "original"]
        env = policy.ValidatedEnv({}, "codex", (), _seal=policy.ValidatedEnv._seal)
        popen = mock.Mock()

        def resolve(name, child_env):
            self.assertEqual(name, "engine")
            self.assertIs(child_env, env)
            argv[:] = ["other", "changed"]
            return "/resolved/engine"

        with (mock.patch.object(launch, "_posix_supported", return_value=True),
              mock.patch.object(launch, "_resolve_executable", resolve)):
            launch.spawn(argv, env, popen=popen)
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0], ["/resolved/engine", "original"])

    def test_unavailable_temp_roots_give_typed_refusal(self):
        with (mock.patch.object(tempfile, "gettempdir", side_effect=FileNotFoundError()),
              mock.patch.object(policy, "_private_parent", return_value=False)):
            self.assertEqual(policy._tmp_bases(), ["/tmp"])
            with self.assertRaises(policy.EnvRefused) as caught:
                policy._make_route_tmp()
        self.assertEqual((caught.exception.name, caught.exception.cause), ("TMPDIR", "tmp_root_unsafe"))


if __name__ == "__main__":
    unittest.main()
