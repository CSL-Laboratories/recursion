"""GV-23 durable result publication under NTFS contention and POSIX sync failures."""

from __future__ import annotations

import ast
import json
import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import win32
from recursion_core.daemon import _crossos_routes as routes, _crossos_store as store
from recursion_core.daemon._in_process_launcher import InProcessHandle, _BoundedOutputWriter
from recursion_core.daemon.launcher import RunContext
from recursion_core.hostos.persistence import is_native_win32

TMP = "result.json.tmp"
PIVOT = "result.durable.1.tmp"
DELAYS = (0.0, 0.0, 0.001, 0.002, 0.004, 0.008, 0.015, 0.025, 0.04, 0.06, 0.09, 0.12, 0.15)


def _os_error(code):
    exc = OSError(22, "test failure")
    exc.winerror = code
    return exc


class BindingTests(unittest.TestCase):
    def test_ctypes_imports_are_lazy(self):
        tree = ast.parse(Path(store.__file__).read_bytes())
        for stmt in tree.body:
            if isinstance(stmt, ast.FunctionDef) and stmt.name in ("_get_win32_fs", "_win32_handle_path"):
                continue
            for node in ast.walk(stmt):
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    modules = [node.module or ""]
                else:
                    continue
                for name in modules:
                    self.assertNotEqual(name.split(".")[0], "ctypes", f"line {node.lineno}")

    def test_flush_binding_is_optional_and_cached(self):
        from ctypes import wintypes

        for available in (False, True):
            kernel = SimpleNamespace(WriteFile=mock.Mock())
            if available:
                kernel.FlushFileBuffers = mock.Mock()
            api = SimpleNamespace(_kernel32=kernel, _INVALID=-1)
            with (self.subTest(available=available), mock.patch.object(win32, "_api", api, create=True),
                  mock.patch.object(store, "_WIN32_FS", None)):
                fs = store._get_win32_fs()
                self.assertIs(fs, store._get_win32_fs())
                self.assertIs(fs["flush"], getattr(kernel, "FlushFileBuffers", None))
                if available:
                    self.assertIs(fs["flush"].restype, wintypes.BOOL)
                    self.assertEqual(fs["flush"].argtypes, [wintypes.HANDLE])


@unittest.skipUnless(is_native_win32(), "requires native NTFS delete-pending handles")
class NativeDeletePendingTests(unittest.TestCase):
    @contextmanager
    def _pending(self):
        from recursion_core.win32 import _api as wapi

        with tempfile.TemporaryDirectory(prefix="gv23-ntfs-") as root:
            api = wapi.Api()
            dh = api.open_root(root)
            reader = None
            try:
                slot = store.create_rename_capable_slot_tmp(dh)
                self.assertIsInstance(slot, store.RenameCapableTempFile)
                try:
                    reader = wapi._kernel32.CreateFileW(
                        str(Path(root) / TMP), wapi.GENERIC_READ,
                        wapi.FILE_SHARE_READ | wapi.FILE_SHARE_WRITE | wapi.FILE_SHARE_DELETE,
                        None, wapi.OPEN_EXISTING, 0, None,
                    )
                    self.assertNotIn(reader, (0, None, wapi._INVALID))
                finally:
                    store._win32_delete_and_close(slot)
                # Prove deletion is pending while the independent reader still holds the file.
                opts = wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT
                status, probe = wapi._nt_open(dh, TMP, 0x40100000, wapi.FILE_OPEN, opts, share=wapi.FILE_SHARE_ALL)
                if probe is not None:
                    api.release_handle(probe)
                self.assertEqual((status, probe), (0xC0000056, None))
                yield dh, Path(root) / "result.json"
            finally:
                if reader not in (None, 0, wapi._INVALID):
                    api.release_handle(reader)
                api.release_handle(dh)

    def test_durable_writers_under_live_delete_pending_stress(self):
        for iteration in range(12):
            with (self.subTest(iteration=iteration), self._pending() as (dh, dst),
                  mock.patch.object(store, "_win32_publish_result_file", wraps=store._win32_publish_result_file) as publish):
                for relative in (True, False):
                    payload = json.dumps([iteration, relative]).encode()
                    if relative:
                        ok = store._win32_atomic_write_result_rel(
                            dh, payload, preopened_tmp=None, path=dst, publish_hardlink=True,
                        )
                    else:
                        ok = store._win32_atomic_write_result(dst, payload, publish_hardlink=True)
                    self.assertTrue(ok)
                    publish.assert_called_once_with(dst.with_name(PIVOT), dst)
                    publish.reset_mock()
                    self.assertEqual(dst.read_bytes(), payload)
                    self.assertEqual(list(dst.parent.glob("result.durable.*.tmp")), [])
                    dst.unlink()


class RelativeCreationTests(unittest.TestCase):
    def setUp(self):
        self.open = mock.Mock()
        api = SimpleNamespace(FILE_NON_DIRECTORY_FILE=0x40, FILE_SYNCHRONOUS_IO_NONALERT=0x20,
                              FILE_OPEN_REPARSE_POINT=0x200000, FILE_CREATE=2, FILE_SHARE_ALL=7, _nt_open=self.open)
        self.enterContext(mock.patch.object(win32, "_api", api, create=True))
        self.sleep = self.enterContext(mock.patch.object(store, "time")).sleep

    def _assert_opens(self, *names):
        self.assertEqual(self.open.call_args_list, [
            mock.call(17, name, 0x40100000, 2, 0x200060, attributes=0x100, share=7) for name in names
        ])

    def test_attempt_zero_is_unchanged(self):
        self.open.return_value = (0, 18)
        self.assertEqual(store._win32_create_result_tmp(17), 18)
        self.assertEqual(store._win32_create_result_tmp_ex(17), (18, TMP))
        self._assert_opens(TMP, TMP)
        self.sleep.assert_not_called()

    def test_fixed_leaf_retries_all_three_transient_statuses(self):
        self.open.side_effect = [(0xC0000056, None), (0xC0000043, None), (0xC0000022, None), (0, 18)]
        self.assertEqual(store._win32_create_result_tmp(17), 18)
        self._assert_opens(TMP, TMP, TMP, TMP)
        self.assertEqual(self.sleep.call_args_list, [mock.call(d) for d in DELAYS[:3]])

    def test_fixed_leaf_stops_on_collision_or_permanent_error(self):
        for statuses in ((0xC0000035,), (0xC0000043, 0xC000000D)):
            self.open.reset_mock()
            self.open.side_effect = [(st, None) for st in statuses]
            with self.subTest(statuses=statuses), self.assertLogs(store.log, "WARNING") as logs:
                self.assertIsNone(store._win32_create_result_tmp(17))
            self._assert_opens(*([TMP] * len(statuses)))
            self.assertIn(f"leaf={TMP} ntstatus=0x{statuses[-1]:08X}", logs.output[0])

    def test_fixed_leaf_retries_are_bounded(self):
        self.open.return_value = (0xC0000056, None)
        with self.assertLogs(store.log, "WARNING"):
            self.assertIsNone(store._win32_create_result_tmp(17))
        self._assert_opens(*([TMP] * 9))
        self.assertEqual(self.sleep.call_args_list, [mock.call(d) for d in DELAYS[:8]])

    def test_extended_creator_honors_patched_creator(self):
        with mock.patch.object(store, "_win32_create_result_tmp", side_effect=[18, None]) as create:
            self.assertEqual(store._win32_create_result_tmp_ex(17), (18, TMP))
            self.assertEqual(store._win32_create_result_tmp_ex(17), (None, TMP))
        self.assertEqual(create.call_args_list, [mock.call(17)] * 2)
        self.open.assert_not_called()

    def test_extended_creator_pivots_only_on_pending_or_collision(self):
        for status, leaf in ((0xC0000056, PIVOT), (0xC0000035, PIVOT), (0xC0000043, TMP), (0xC0000022, TMP)):
            with self.subTest(status=status):
                self.open.reset_mock()
                self.open.side_effect = [(status, None), (0, 18)]
                self.assertEqual(store._win32_create_result_tmp_ex(17), (18, leaf))
                self._assert_opens(TMP, leaf)
                self.assertFalse(any(c.args[0] for c in self.sleep.call_args_list))

    def test_pivoted_leaf_survives_sharing_violation_then_advances(self):
        self.open.side_effect = [(0xC0000056, None), (0xC0000043, None), (0xC0000035, None), (0, 18)]
        self.assertEqual(store._win32_create_result_tmp_ex(17), (18, "result.durable.3.tmp"))
        self._assert_opens(TMP, PIVOT, PIVOT, "result.durable.3.tmp")
        self.sleep.assert_called_with(0.001)

    def test_extended_creator_stops_and_logs_last_attempt(self):
        for statuses, leaf in (((0xC000000D,), TMP), ((0xC0000056, 0xC000000D), PIVOT),
                               ((0xC0000035,) * 10, "result.durable.9.tmp")):
            self.open.reset_mock()
            self.open.side_effect = [(st, None) for st in statuses]
            with self.subTest(statuses=statuses), self.assertLogs(store.log, "WARNING") as logs:
                self.assertEqual(store._win32_create_result_tmp_ex(17), (None, TMP))
            self.assertEqual(self.open.call_count, len(statuses))
            self.assertEqual(self.open.call_args.args[1], leaf)
            self.assertIn(f"leaf={leaf} ntstatus=0x{statuses[-1]:08X}", logs.output[0])


class PathCreationTests(unittest.TestCase):
    def setUp(self):
        self.dst = Path("run-gv23") / "result.json"
        self.create = mock.Mock()
        self.last_error = mock.Mock()
        self.fs = {"k32": SimpleNamespace(CreateFileW=self.create), "invalid": -1,
                   "ctypes": SimpleNamespace(get_last_error=self.last_error)}
        self.enterContext(mock.patch.object(store, "_get_win32_fs", return_value=self.fs))
        self.write = self.enterContext(mock.patch.object(store, "_win32_write_then_publish", return_value=True))
        self.sleep = self.enterContext(mock.patch.object(store, "time")).sleep

    def _attempts(self, errors, leaves, *, success=True):
        self.create.side_effect = [(-1, 0, None)[i % 3] for i in range(len(errors))] + ([27] if success else [])
        self.last_error.side_effect = errors
        self.assertIs(store._win32_atomic_write_result(self.dst, b"data", publish_hardlink=True), success)
        self.assertEqual(self.last_error.call_count, len(errors))
        self.assertEqual(self.create.call_args_list, [
            mock.call(os.path.abspath(self.dst.with_name(leaf)), 0x40000000, 7, None, 1, 0x80, None)
            for leaf in leaves
        ])
        if success:
            self.write.assert_called_once_with(self.fs, 27, b"data", self.dst, True, tmp_leaf=leaves[-1])
        else:
            self.write.assert_not_called()

    def test_first_create_succeeds_without_delay_or_error_lookup(self):
        self._attempts([], [TMP])
        self.sleep.assert_not_called()

    def test_sharing_and_lock_errors_reuse_leaf(self):
        self._attempts([32, 33], [TMP, TMP, TMP])

    def test_access_denied_and_existing_file_pivot_and_propagate_leaf(self):
        self._attempts([5, 80, 183, 33], [TMP, PIVOT, "result.durable.2.tmp", "result.durable.3.tmp",
                                         "result.durable.3.tmp"])
        self.sleep.assert_called_with(0.002)

    def test_permanent_failure_is_immediate(self):
        with self.assertLogs(store.log, "WARNING") as logs:
            self._attempts([3], [TMP], success=False)
        self.sleep.assert_not_called()
        self.assertIn(f"leaf={TMP} winerror=3 dst={self.dst}", logs.output[0])

    def test_permanent_failure_stops_retries_after_pivot(self):
        with self.assertLogs(store.log, "WARNING") as logs:
            self._attempts([183, 112], [TMP, PIVOT], success=False)
        self.assertIn(f"leaf={PIVOT} winerror=112 dst={self.dst}", logs.output[0])

    def test_pivot_exhaustion_reports_last_leaf_and_error(self):
        leaves = [TMP] + [f"result.durable.{i}.tmp" for i in range(1, 10)]
        with self.assertLogs(store.log, "WARNING") as logs:
            self._attempts([80] * 10, leaves, success=False)
        self.assertIn(f"leaf={leaves[-1]} winerror=80 dst={self.dst}", logs.output[0])
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list if c.args[0]], list(DELAYS[2:9]))


class FileOperationTests(unittest.TestCase):
    def setUp(self):
        self.tmp, self.dst = Path(PIVOT), Path("result.json")
        self.os = self.enterContext(mock.patch.object(store, "os"))
        self.os.path, self.os.fspath = os.path, os.fspath
        self.sleep = self.enterContext(mock.patch.object(store, "time")).sleep

    def test_transient_classification(self):
        self.assertEqual(store._WIN32_PUBLISH_DELAYS, DELAYS)
        for exc in (PermissionError(), _os_error(5), _os_error(32), _os_error(33)):
            self.assertTrue(store._is_win32_transient_error(exc))
        for exc in (OSError(), FileExistsError(), _os_error(80), _os_error(183), _os_error(112)):
            self.assertFalse(store._is_win32_transient_error(exc))

    def test_link_retries_then_unlinks_only_after_success(self):
        self.os.link.side_effect = [PermissionError(), _os_error(32), _os_error(33), None]
        with (mock.patch.object(store, "_win32_replace_result_file") as replace,
              mock.patch.object(store, "_win32_unlink_tmp", wraps=store._win32_unlink_tmp) as unlink):
            store._win32_publish_result_file(self.tmp, self.dst)
        self.assertEqual(self.os.mock_calls, [mock.call.link(self.tmp, self.dst)] * 4 + [mock.call.unlink(self.tmp)])
        self.assertEqual(self.sleep.call_args_list, [mock.call(d) for d in DELAYS[:3]])
        replace.assert_not_called()
        unlink.assert_called_once_with(self.tmp)

    def test_link_falls_back_immediately_on_exists_or_nontransient_error(self):
        for exc in (FileExistsError(), _os_error(112)):
            self.os.link.reset_mock()
            self.os.link.side_effect = exc
            with self.subTest(exc=exc), mock.patch.object(store, "_win32_replace_result_file") as replace:
                store._win32_publish_result_file(self.tmp, self.dst)
                self.os.link.assert_called_once_with(self.tmp, self.dst)
                replace.assert_called_once_with(self.tmp, self.dst)
        self.sleep.assert_not_called()
        self.os.unlink.assert_not_called()

    def test_link_exhaustion_replaces_once(self):
        self.os.link.side_effect = _os_error(5)
        store._win32_publish_result_file(self.tmp, self.dst)
        self.assertEqual(self.os.link.call_count, 1 + len(DELAYS))
        self.assertEqual(self.sleep.call_args_list, [mock.call(d) for d in DELAYS])
        self.os.replace.assert_called_once_with(self.tmp, self.dst)
        self.os.unlink.assert_not_called()

    def test_replace_retries_permission_and_sharing_failures(self):
        self.os.replace.side_effect = [PermissionError(), _os_error(32), None]
        store._win32_replace_result_file(self.tmp, self.dst)
        self.assertEqual(self.os.replace.call_args_list, [mock.call(self.tmp, self.dst)] * 3)

    def test_replace_raises_on_nontransient_error_or_exhaustion(self):
        for exc, attempts in ((_os_error(112), 1), (_os_error(33), len(DELAYS) + 1)):
            self.os.replace.reset_mock()
            self.sleep.reset_mock()
            self.os.replace.side_effect = exc
            with self.subTest(exc=exc), self.assertRaises(OSError) as caught:
                store._win32_replace_result_file(self.tmp, self.dst)
            self.assertIs(caught.exception, exc)
            self.assertEqual(self.os.replace.call_count, attempts)
            self.assertEqual(self.sleep.call_args_list, [mock.call(d) for d in DELAYS[:attempts - 1]])

    def test_live_slot_uses_handle_rename_without_retries_or_replace(self):
        slot = store.RenameCapableTempFile(0)
        with mock.patch.object(store, "rename_temp_handle_in_place", side_effect=[True, False]) as rename:
            store._win32_replace_result_file(slot, Path("ignored") / self.dst)
            with self.assertRaisesRegex(OSError, "in_handle_rename_failed"):
                store._win32_replace_result_file(slot, self.dst)
        self.assertEqual(rename.call_args_list, [mock.call(slot.handle, "result.json", replace_if_exists=False)] * 2)
        self.os.replace.assert_not_called()
        self.sleep.assert_not_called()

    def test_unlink_retries_only_transient_errors_and_is_best_effort(self):
        for failures, count in (([PermissionError(), _os_error(32), _os_error(33), None], 4),
                                ([FileNotFoundError()], 1), ([_os_error(112)], 1), ([_os_error(5)] * 10, 10)):
            with self.subTest(count=count):
                self.os.unlink.reset_mock()
                self.sleep.reset_mock()
                self.os.unlink.side_effect = failures
                self.assertIsNone(store._win32_unlink_tmp(self.tmp))
                self.assertEqual(self.os.unlink.call_args_list, [mock.call(self.tmp)] * count)
                self.assertEqual(self.sleep.call_args_list, [mock.call(d) for d in DELAYS[:count - 1]])


class WriteAndPublishTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv23-write-")))
        self.dst, self.tmp = root / "result.json", root / PIVOT
        self.trace = mock.Mock()
        self.trace.write.return_value = self.trace.flush.return_value = self.trace.close.return_value = True
        self.trace.last_error.return_value = 112
        self.trace.unlink.side_effect = store._win32_unlink_tmp
        self.fs = {"ctypes": SimpleNamespace(get_last_error=self.trace.last_error), "wintypes": object(),
                   "k32": SimpleNamespace(CloseHandle=self.trace.close), "flush": self.trace.flush}
        self.get_fs = self.enterContext(mock.patch.object(store, "_get_win32_fs", return_value=self.fs))
        self.enterContext(mock.patch.object(store, "_win32_write_all", self.trace.write))
        self.enterContext(mock.patch.object(store, "_win32_unlink_tmp", self.trace.unlink))
        self.enterContext(mock.patch.object(store, "_win32_publish_result_file", self.trace.publish))
        self.enterContext(mock.patch.object(store, "_win32_replace_result_file", self.trace.replace))

    def _write(self, durable=True):
        return store._win32_write_then_publish(self.fs, 27, b"data", self.dst, durable, tmp_leaf=PIVOT)

    def _order(self, *operations):
        self.assertEqual([call[0] for call in self.trace.method_calls], list(operations))

    def test_durable_flush_precedes_close_and_publication(self):
        with mock.patch.object(store, "_win32_create_result_tmp_ex", return_value=(27, PIVOT)) as create:
            self.assertTrue(store._win32_atomic_write_result_rel(17, b"data", path=self.dst, publish_hardlink=True))
        create.assert_called_once_with(17)
        self._order("write", "flush", "close", "publish")
        self.trace.flush.assert_called_once_with(27)
        self.trace.close.assert_called_once_with(27)
        self.trace.publish.assert_called_once_with(self.tmp, self.dst)

    def test_conventional_ephemeral_never_flushes(self):
        self.assertTrue(self._write(durable=False))
        self._order("write", "close", "replace")
        self.trace.replace.assert_called_once_with(self.tmp, self.dst)

    def test_optional_flush_unavailable_and_path_from_handle(self):
        del self.fs["flush"]
        with mock.patch.object(store, "_win32_handle_path", return_value=str(self.tmp)) as path:
            self.assertTrue(store._win32_write_then_publish(self.fs, 27, b"data", None, True, tmp_leaf=PIVOT))
        path.assert_called_once_with(27)
        self._order("write", "close", "publish")
        self.trace.publish.assert_called_once_with(str(self.tmp), str(self.dst))

    def _failed(self, phase, *, winerror=112):
        self.tmp.write_bytes(b"unpublished")
        with self.assertLogs(store.log, "WARNING") as logs:
            self.assertFalse(self._write())
        warning = logs.output[0]
        for field in (f"phase={phase}", f"winerror={winerror}", f"tmp_leaf={PIVOT}", f"dst={self.dst}"):
            self.assertIn(field, warning)
        self.trace.close.assert_called_once_with(27)
        self.trace.unlink.assert_called_once_with(self.tmp)
        self.assertFalse(self.tmp.exists() or self.dst.exists())
        self.trace.replace.assert_not_called()
        return warning

    def test_failed_flush_reads_error_before_close_and_removes_only_owned_temp(self):
        original = self.dst.with_name(TMP)
        original.write_bytes(b"held")
        self.trace.flush.return_value = 0
        self._failed("flush")
        self._order("write", "flush", "last_error", "close", "unlink")
        self.assertEqual(original.read_bytes(), b"held")

    def test_write_failure_skips_flush_and_publish(self):
        self.trace.write.return_value = False
        self._failed("write")
        self._order("write", "last_error", "close", "unlink")

    def test_failed_close_cannot_publish(self):
        self.trace.close.return_value = 0
        self._failed("close")
        self._order("write", "flush", "close", "last_error", "unlink")

    def test_missing_last_error_function_is_safe(self):
        self.fs["ctypes"] = object()
        self.trace.flush.return_value = False
        self._failed("flush", winerror=0)
        self._order("write", "flush", "close", "unlink")

    def test_os_errors_report_phase_and_codes_and_clean_up(self):
        for phase in ("write", "flush", "close", "publish"):
            with self.subTest(phase=phase):
                self.trace.reset_mock()
                op = getattr(self.trace, phase)
                op.side_effect = _os_error(55)
                warning = self._failed(phase, winerror=55)
                op.side_effect = None
                self.assertIn("errno=22", warning)
                self.assertIn("OSError", warning)
                if phase != "publish":
                    self.trace.publish.assert_not_called()

    def test_unresolved_handle_path_closes_without_publication(self):
        with mock.patch.object(store, "_win32_handle_path", return_value=None), self.assertLogs(store.log) as logs:
            self.assertFalse(store._win32_write_then_publish(self.fs, 27, b"data", None, True))
        self.assertIn("phase=path", logs.output[0])
        self._order("last_error", "close")

    def test_unavailable_fs_discards_preopened_handle_and_warns(self):
        self.get_fs.return_value = None
        with mock.patch.object(store, "_win32_delete_and_close") as discard, self.assertLogs(store.log, "WARNING") as logs:
            self.assertFalse(store._win32_atomic_write_result_rel(17, b"data", path=self.dst, preopened_tmp=27))
            self.assertFalse(store._win32_atomic_write_result(self.dst, b"data"))
        discard.assert_called_once_with(27)
        self.assertEqual(len(logs.records), 2)
        for record in logs.records:
            self.assertEqual(record.getMessage(), f"win32 result publish failed (phase=fs_unavailable dst={self.dst})")
        self._order()

    def test_failed_slot_creation_warns(self):
        with mock.patch.object(store, "create_rename_capable_slot_tmp", return_value=None), self.assertLogs(store.log) as logs:
            self.assertFalse(store._win32_atomic_write_result_rel(17, b"data", path=self.dst))
        self.assertIn("phase=slot_create", logs.output[0])
        self._order()

    def _slot(self, *, path=True, published=None):
        # Do not ask the native API for the identity of a synthetic handle.
        with mock.patch.object(store.RenameCapableTempFile, "__post_init__", return_value=None):
            self.slot = store.RenameCapableTempFile(27)
        return store._win32_atomic_write_result_rel(
            17, b"data", path=self.dst if path else None, preopened_tmp=self.slot, published_slot=published,
        )

    def test_rename_slot_fast_path_skips_flush_and_publishes_after_close(self):
        published = []
        self.assertTrue(self._slot(published=published))
        self._order("write", "replace", "close")
        self.trace.replace.assert_called_once_with(self.slot, self.dst)
        self.assertEqual(published, [self.slot])

    def test_slot_write_path_and_rename_failures_warn_and_discard(self):
        for phase in ("write", "path", "rename"):
            self.trace.reset_mock()
            self.trace.write.return_value = phase != "write"
            self.trace.replace.side_effect = _os_error(55) if phase == "rename" else None
            with (self.subTest(phase=phase), mock.patch.object(store, "_win32_handle_path", return_value=None),
                  mock.patch.object(store, "mark_handle_delete_on_close", return_value=True) as mark,
                  self.assertLogs(store.log, "WARNING") as logs):
                self.assertFalse(self._slot(path=phase != "path"))
                self.assertIn(f"phase={phase}", logs.output[0])
                self.assertIn("winerror=55" if phase == "rename" else "winerror=112", logs.output[0])
                mark.assert_called_once_with(27)
                self.trace.close.assert_called_once_with(27)
                self.trace.flush.assert_not_called()

    def test_slot_close_failure_logs_before_rollback(self):
        for raised in (False, True):
            self.trace.reset_mock()
            self.trace.close.return_value = 0
            self.trace.close.side_effect = _os_error(55) if raised else None
            published = []
            with (self.subTest(raised=raised), self.assertLogs(store.log, "WARNING") as logs,
                  mock.patch.object(store.RenameCapableTempFile, "discard_renamed", return_value=False) as rollback):
                self.assertFalse(self._slot(published=published))
                self.assertEqual(published, [])
                self.assertIn("phase=close", logs.output[0])
                self.assertIn("winerror=55" if raised else "winerror=112", logs.output[0])
                self.assertIn("phase=rollback", logs.output[1])
                rollback.assert_called_once_with(17, self.dst)
                self.trace.flush.assert_not_called()


class _RouteFixture(unittest.TestCase):
    rid = "run-gv23"

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv23-route-")))
        self.dst = root / "runs" / self.rid / "result.json"
        self.dst.parent.mkdir(parents=True)
        self.tmp = self.dst.with_name(TMP)
        self.starter = routes._CrossOSRouteStarter(None, {}, SimpleNamespace(), root)
        self.addCleanup(self.starter.close)
        self.proc = InProcessHandle(self.rid, "recursion_loop")
        self.addCleanup(self.proc.close)
        self.ctx = RunContext(self.rid)
        self.ctx.launched(f"/in-process/recursion-run-{self.rid}.service", self.proc)
        self.ctx._inproc_durable = True
        self.starter._active[self.rid] = self.ctx
        self.result = {"status": "ok", "text": "complete"}

    def _record(self):
        return self.starter._record_result(self.rid, self.result)

    def _assert_written(self):
        self.assertTrue(self.proc._result_written)
        self.assertNotIn(self.rid, self.starter.results)
        self.assertEqual(json.loads(self.dst.read_bytes()), self.result)
        self.assertFalse(self.tmp.exists())

    def _assert_fallback(self):
        with self.assertLogs(routes.log, "ERROR"):
            self.assertFalse(self._record())
        self.assertIs(self.starter.results[self.rid], self.result)
        self.assertFalse(self.proc._result_written)
        self.assertFalse(self.tmp.exists())


@unittest.skipUnless(is_native_win32(), "requires native Windows publication")
class NativeRouteTests(_RouteFixture):
    def setUp(self):
        super().setUp()
        from recursion_core.win32 import _api as wapi

        dh = wapi.Api().open_root(str(self.dst.parent))
        self.slot = store.create_rename_capable_slot_tmp(dh)
        self.proc._output_writer = _BoundedOutputWriter(pre_minted=(self.dst.parent, dh, self.slot), keep_dir_handle=True)
        self.assertIsInstance(self.slot, store.RenameCapableTempFile)
        fs = store._get_win32_fs()
        self.flush = mock.Mock(wraps=fs["flush"])
        self.enterContext(mock.patch.dict(fs, flush=self.flush))
        self.publish = self.enterContext(mock.patch.object(
            store, "_win32_publish_result_file", wraps=store._win32_publish_result_file,
        ))

    def test_durable_route_flushes_and_links_while_reader_pins_discarded_slot(self):
        from recursion_core.win32 import _api as wapi

        reader = wapi._kernel32.CreateFileW(str(self.tmp), wapi.GENERIC_READ, wapi.FILE_SHARE_ALL,
                                           None, wapi.OPEN_EXISTING, 0, None)
        self.assertNotIn(reader, (None, 0, wapi._INVALID))
        try:
            self.assertTrue(self._record())
            self.flush.assert_called_once()
            self.publish.assert_called_once_with(self.dst.with_name(PIVOT), self.dst)
            self.assertEqual(list(self.dst.parent.glob("result.durable.*.tmp")), [])
        finally:
            wapi._kernel32.CloseHandle(reader)
        self._assert_written()

    def test_ephemeral_route_renames_slot_without_flush_or_hardlink(self):
        self.ctx._inproc_durable = False
        with mock.patch.object(store, "_win32_replace_result_file", wraps=store._win32_replace_result_file) as replace:
            self.assertTrue(self._record())
        replace.assert_called_once_with(self.slot, self.dst)
        self.flush.assert_not_called()
        self.publish.assert_not_called()
        self._assert_written()

    def test_failed_flush_prevents_publication_and_retains_durable_result(self):
        def fail_flush(_handle):
            store._get_win32_fs()["ctypes"].set_last_error(112)
            return 0

        self.flush.side_effect = fail_flush
        with self.assertLogs(store.log, "WARNING") as logs:
            self._assert_fallback()
        self.assertIn("phase=flush winerror=112", logs.output[0])
        self.publish.assert_not_called()
        self.assertFalse(self.dst.exists())
        self.assertEqual(list(self.dst.parent.glob("result.durable.*.tmp")), [])


class PosixPublicationTests(_RouteFixture):
    folder = -42  # Avoid opening a directory through the Windows CRT.

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(routes, "is_native_win32", return_value=False))

    def _trace_io(self):
        # Keep actual file writes and renames, and isolate the directory and sync doubles to routes.
        local_os = SimpleNamespace(**vars(os))
        local_os.O_DIRECTORY = 0x10000
        local_os.O_CLOEXEC = 0x80000
        self.enterContext(mock.patch.object(routes, "os", local_os))
        self.trace = mock.Mock()

        def open_fd(name, flags, *args):
            if name == self.dst.parent:
                return self.folder
            self.fd = os.open(name, flags, *args)
            return self.fd

        def close_fd(fd):
            if fd != self.folder:
                os.close(fd)

        self.trace.open.side_effect = open_fd
        self.trace.close.side_effect = close_fd
        self.trace.write.side_effect = os.write
        self.trace.replace.side_effect = os.replace
        for name in ("open", "write", "fsync", "close", "replace"):
            setattr(local_os, name, getattr(self.trace, name))
        return local_os

    def test_durable_syncs_file_before_close_and_directory_after_rename(self):
        local_os = self._trace_io()
        self.assertTrue(self._record())
        self._assert_written()
        self.assertEqual(self.trace.method_calls, [
            mock.call.open(self.tmp, mock.ANY, 0o600),
            mock.call.write(self.fd, mock.ANY),
            mock.call.fsync(self.fd),
            mock.call.close(self.fd),
            mock.call.replace(self.tmp, self.dst),
            mock.call.open(self.dst.parent, os.O_RDONLY | local_os.O_DIRECTORY | local_os.O_CLOEXEC),
            mock.call.fsync(self.folder),
            mock.call.close(self.folder),
        ])

    def test_ephemeral_skips_all_syncs_and_directory_open(self):
        self.ctx._inproc_durable = False
        self._trace_io()
        self.assertTrue(self._record())
        self._assert_written()
        self.trace.fsync.assert_not_called()
        self.trace.open.assert_called_once_with(self.tmp, mock.ANY, 0o600)
        self.trace.replace.assert_called_once_with(self.tmp, self.dst)

    def test_platform_without_directory_flag_still_syncs_durable_file(self):
        local_os = self._trace_io()
        del local_os.O_DIRECTORY
        self.assertTrue(self._record())
        self._assert_written()
        self.trace.fsync.assert_called_once_with(self.fd)
        self.trace.open.assert_called_once_with(self.tmp, mock.ANY, 0o600)

    def test_file_sync_error_keeps_memory_fallback_and_removes_temp(self):
        self._trace_io()
        self.trace.fsync.side_effect = OSError("file sync")
        self._assert_fallback()
        self.trace.close.assert_called_once_with(self.fd)
        self.trace.replace.assert_not_called()
        self.assertFalse(self.dst.exists())

    def test_directory_sync_error_closes_folder_and_retains_published_file_and_fallback(self):
        self._trace_io()
        self.trace.fsync.side_effect = [None, OSError("directory sync")]
        with mock.patch.object(routes, "_discard_opened_result_temp") as discard:
            self._assert_fallback()
        discard.assert_not_called()
        self.assertEqual(self.trace.close.call_args_list, [mock.call(self.fd), mock.call(self.folder)])
        self.assertEqual(json.loads(self.dst.read_bytes()), self.result)

    def test_ephemeral_write_error_does_not_retain_result(self):
        self.ctx._inproc_durable = False
        self._trace_io()
        self.trace.write.side_effect = OSError("write")
        with self.assertLogs(routes.log, "ERROR"):
            self.assertFalse(self._record())
        self.trace.fsync.assert_not_called()
        self.assertNotIn(self.rid, self.starter.results)
        self.assertFalse(self.proc._result_written or self.tmp.exists() or self.dst.exists())

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "O_DIRECTORY"), "requires POSIX directory descriptors")
    def test_native_posix_durable_round_trip(self):
        self.assertTrue(self._record())
        self._assert_written()


if __name__ == "__main__":
    unittest.main()
