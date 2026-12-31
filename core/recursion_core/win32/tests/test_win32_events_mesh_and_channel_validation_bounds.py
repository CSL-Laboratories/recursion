"""Portable regression tests for Win32 ownership, event bounds, Bao and host framing."""

from __future__ import annotations

import ctypes
import importlib.util
import io
import sys
import threading
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.events import _lz4_native as lz4
from recursion_core.events import _turnlog_state as state
from recursion_core.events import _wire_fast as wire
from recursion_core.events import turn_codec as codec
from recursion_core.events import turnlog
from recursion_core.mesh import _blake3_swar as swar
from recursion_core.mesh import two_store_sync as sync
from recursion_core.plugin_host import _channel as channel
from recursion_core.win32 import _lpac_pool_guards as guards
from recursion_core.win32 import fake, paths
from recursion_core.win32.lpac_pool import LpacSlot


SID = "S-1-5-21-111-222-333-1001"
ROOT = "C:\\"
LOCAL = ROOT + "Local"


class Number(int):
    pass


class NativeApiTests(unittest.TestCase):
    def setUp(self):
        self.dll = mock.Mock()
        spec = importlib.util.spec_from_file_location(
            "_isolated_api", Path(paths.__file__).with_name("_api.py"))
        self.mod = importlib.util.module_from_spec(spec)
        with mock.patch.object(ctypes, "WinDLL", return_value=self.dll, create=True):
            spec.loader.exec_module(self.mod)
        self.api = self.mod.Api()

    def test_bad_bounds_never_reach_readfile(self):
        self.dll.ReadFile.return_value = True
        for bad in (True, False, Number(1), 1.0, -1, float("nan"), float("inf")):
            for limit, hint in ((bad, None), (16, bad)):
                with self.subTest(limit=limit, hint=hint), self.assertRaises(ValueError):
                    self.api.read_handle_bounded(1, limit, hint_size=hint)
        self.dll.ReadFile.assert_not_called()

    def test_read_policy_flags_require_booleans(self):
        self.dll.ReadFile.return_value = True
        for field in ("strict_limit", "regular_file"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.api.read_handle_bounded(1, 4, **{field: "false"})
        self.dll.ReadFile.assert_not_called()

    def test_a_hint_does_not_make_a_short_pipe_read_final(self):
        def read(handle, buf, want, count, overlapped):
            part = source.read(min(2, want))
            buf[:len(part)] = part
            count._obj.value = len(part)
            return True

        self.dll.ReadFile.side_effect = read
        for native in (False, True):
            self.mod._NATIVE_WIN32_DLLS = native
            source = io.BytesIO(b"ab\0cdef")
            self.assertEqual(self.api.read_handle_bounded(1, 4, hint_size=3), b"ab\0cd")
            self.assertEqual(source.tell(), 5)
            source.seek(0)
            with self.assertRaisesRegex(paths.Win32Refused, "file_too_large"):
                self.api.read_handle_bounded(1, 4, hint_size=3, strict_limit=True)
            self.assertEqual(self.mod._TLS.read_depth, 0)
            self.assertEqual(self.api.read_handle_bounded(1, 0), b"e")
            source.seek(0)
            self.assertEqual(self.api.read_handle_bounded(1, 9, hint_size=7, regular_file=True), b"ab\0cdef")

    def test_impossible_read_count_cannot_return_stale_scratch_bytes(self):
        def read(handle, buf, want, count, overlapped):
            count._obj.value = want + 1
            return True

        self.mod._NATIVE_WIN32_DLLS = True
        self.dll.ReadFile.side_effect = read
        with self.assertRaises(OSError):
            self.api.read_handle_bounded(1, 2, regular_file=True)
        self.assertEqual(self.mod._TLS.read_depth, 0)

    def test_interrupted_open_returns_the_new_handle(self):
        def interrupted(out, *args):
            out._obj.value = 93
            raise KeyboardInterrupt

        self.mod._NATIVE_WIN32_DLLS = True
        self.dll.NtCreateFile.side_effect = interrupted
        with self.assertRaises(KeyboardInterrupt):
            self.api.open_dir(4, "state")
        self.dll.CloseHandle.assert_called_once_with(93)
        self.assertEqual(self.mod._TLS.open_depth, 0)

    def test_descriptor_cleanup_interruption_closes_the_unreturned_handle(self):
        def create(out, *args):
            out._obj.value = 57
            return 0

        self.dll.NtCreateFile.side_effect = create
        self.dll.LocalFree.side_effect = KeyboardInterrupt
        for call in (self.api.create_dir, self.api.open_lock):
            with self.subTest(call=call):
                self.dll.CloseHandle.reset_mock()
                with self.assertRaises(KeyboardInterrupt):
                    call(4, "state", "D:P")
                self.dll.CloseHandle.assert_called_once_with(57)

    def test_direct_relative_open_only_accepts_a_component_or_reopen(self):
        self.dll.NtCreateFile.return_value = self.mod.STATUS_OBJECT_NAME_NOT_FOUND
        for name in ("a\\b", "x\0y", "..", "a:stream", "a/b"):
            with self.subTest(name=name), self.assertRaisesRegex(paths.Win32Refused, "path_refused"):
                self.mod._nt_open(3, name, 0, 1, 0)
        self.dll.NtCreateFile.assert_not_called()
        self.assertEqual(self.mod._nt_open(3, "", 0, 1, 0), (self.mod.STATUS_OBJECT_NAME_NOT_FOUND, None))

    def test_win32_strings_cannot_be_truncated_at_nul(self):
        self.dll.GetLongPathNameW.return_value = 0
        for call in (self.api.open_root, self.api.open_root_attr, self.api.long_path_name):
            with self.subTest(call=call), self.assertRaisesRegex(paths.Win32Refused, "path_refused"):
                call(ROOT + "\0suffix")
        self.dll.CreateFileW.assert_not_called()
        self.dll.GetLongPathNameW.assert_not_called()

    def test_single_name_and_descriptor_checks_match_the_fake(self):
        class Disguised(str):
            def __contains__(self, value):
                return False

        other = fake.RecordingFake(SID, LOCAL)
        parent = other.open_root(ROOT)
        self.addCleanup(other.kill)
        self.dll.NtCreateFile.return_value = self.mod.STATUS_OBJECT_NAME_NOT_FOUND
        for backend in (self.api, other):
            for name in ("leaf:stream", Disguised("x\\y")):
                with self.subTest(backend=backend, name=name), self.assertRaisesRegex(
                        paths.Win32Refused, "path_refused"):
                    backend.open_dir(parent, name)
            with self.subTest(backend=backend), self.assertRaisesRegex(paths.Win32Refused, "dacl_refused"):
                backend.open_lock(parent, "lock", "D:P\0suffix")
            with self.subTest(backend=backend), self.assertRaisesRegex(paths.Win32Refused, "path_refused"):
                backend.open_root(ROOT + "\0suffix")
        self.dll.ConvertStringSecurityDescriptorToSecurityDescriptorW.assert_not_called()
        self.dll.NtCreateFile.assert_not_called()


class TreeTests(unittest.TestCase):
    def setUp(self):
        self.api = fake.RecordingFake(SID, LOCAL)
        self.addCleanup(self.api.kill)
        self.root = self.api.open_root(ROOT)
        self.file = self.api.open_lock(self.root, "file", "D:P")

    def test_equal_non_integer_handles_cannot_release_or_reuse_a_live_handle(self):
        before = self.api.open_handles()
        for alias in (True, 1.0, Number(1)):
            for call in (self.api.describe, self.api.release_handle, lambda h: self.api.open_dir(h, "Local")):
                with self.subTest(alias=alias, call=call), self.assertRaises(KeyError):
                    call(alias)
        self.assertEqual(self.api.open_handles(), before)

    def test_a_move_cannot_discard_a_populated_folder(self):
        self.api.plant(LOCAL + "\\child", is_dir=False, owner=SID, dacl=None)
        self.api.plant(ROOT + "other", is_dir=True, owner=SID, dacl=None)
        before = self.api.objects
        for src, dst in (("other", "Local"), ("file", "other"), ("other", "file")):
            with self.subTest(src=src, dst=dst):
                with self.assertRaisesRegex(paths.Win32Refused, "path_refused"):
                    self.api.move(ROOT + src, ROOT + dst)
                self.assertEqual(self.api.objects, before)

    def test_directory_lock_and_file_as_parent_are_refused(self):
        before = self.api.open_handles()
        for call in (lambda: self.api.lock(self.root), lambda: self.api.create_dir(self.file, "sub", "D:P"),
                     lambda: self.api.move(LOCAL, ROOT + "file\\sub")):
            with self.subTest(call=call), self.assertRaisesRegex(paths.Win32Refused, "path_refused"):
                call()
        self.assertEqual(self.api.open_handles(), before)

    def test_related_paths_cannot_replace_their_own_tree(self):
        self.api.plant(LOCAL + "\\child", is_dir=True, owner=SID, dacl=None)
        before = self.api.objects
        for src, dst in ((LOCAL, "c:/LOCAL/./sub/child"), (LOCAL + "\\child", LOCAL)):
            with self.subTest(src=src):
                with self.assertRaisesRegex(paths.Win32Refused, "path_refused"):
                    self.api.move(src, dst)
                self.assertEqual(self.api.objects, before)

    def test_failed_moves_never_create_parents(self):
        before = self.api.objects
        with self.assertRaises(FileNotFoundError):
            self.api.move("D:/missing/from", LOCAL)
        self.api.lock(self.file)
        with self.assertRaises(paths.SharingViolation):
            self.api.move(ROOT + "file", "E:/missing/to")
        self.assertEqual(self.api.objects, before)


def backend(argv=()):
    dlls = (ctypes, *(mock.Mock() for _ in range(5)))
    return guards.Win32LpacBackendBase(argv, native_loader=lambda: dlls)


class WorkerTests(unittest.TestCase):
    def test_argv_is_owned_before_waiting(self):
        options = {"labels": [1]}
        args = guards._command(iter(("tool", options, 3)))
        options["labels"].append(4)
        self.assertEqual(args, ("tool", {"labels": [1]}, 3))

    def test_argv_collection_stops_by_the_wire_bound(self):
        def arguments():
            yield from (0 for _ in range(50))
            self.fail("exhausted an already oversized iterator")

        with mock.patch.object(guards, "REQUEST_MAX", 64), self.assertRaises(ValueError):
            guards._command(arguments())

    def test_a_single_oversized_argument_stops_input_immediately(self):
        def arguments():
            yield "x" * guards.REQUEST_MAX
            self.fail("read after oversized argument")

        with self.assertRaises(ValueError):
            guards._command(arguments())
        prefix = b'{"argv": ["'
        suffix = b'"]}\n'
        text = "x" * (guards.REQUEST_MAX - len(prefix + suffix))
        self.assertEqual(guards._request(guards._command([text])), prefix + text.encode() + suffix)
        with self.assertRaises(ValueError):
            guards._command(["\u2603" * len(text)])

    def test_ambiguous_or_truncated_arguments_are_refused(self):
        class Disguised(str):
            def __contains__(self, value):
                return False

        for arg in (("a\0b",), (Disguised("a\0b"),), ({"1": False, 1: True},), memoryview(b"text")):
            with self.subTest(arg=arg), self.assertRaises(ValueError):
                guards._command(arg)

    def test_worker_argv_is_not_a_bare_string(self):
        for arg in ("C:/worker", b"abc", bytearray(b"abc"), memoryview(b"abc")):
            with self.subTest(arg=arg), self.assertRaisesRegex(guards.LpacRefused, "E_LPAC_PLATFORM"):
                backend(arg)

    def test_station_limits_count_windows_code_units_and_validate_generated_names(self):
        slot = LpacSlot(0, "slot", winsta_name="\U0001f600" * 120)
        self.assertEqual(guards._window_station_name(slot), slot.winsta_name)
        for index, name in ((0, slot.winsta_name + "a"), (0, "bad\ud800"), ("x\\y", None), (True, None), (-1, None)):
            with self.subTest(index=index, name=name), self.assertRaises(ValueError):
                guards._window_station_name(LpacSlot(index, "slot", winsta_name=name))

    def test_invalid_profile_never_reaches_native_code(self):
        api = backend()
        api.env.CreateAppContainerProfile.return_value = 0
        for name in ("", "slot\0other", None):
            with self.subTest(name=name), self.assertRaisesRegex(guards.LpacRefused, "E_LPAC_PLATFORM"):
                api.create_profile(name)
        api.env.CreateAppContainerProfile.assert_not_called()

    def test_package_groups_cannot_be_used_as_a_worker_identity(self):
        api = backend()
        api._descriptor = mock.Mock(return_value=1)
        api.u.GetProcessWindowStation.return_value = 1
        api.u.CreateWindowStationW.return_value = 2
        for sid in (guards.ALL_APP_PACKAGES_SID, guards.ALL_RESTRICTED_APP_PACKAGES_SID, False, None):
            with self.subTest(sid=sid), self.assertRaisesRegex(guards.LpacRefused, "E_LPAC_PLATFORM"):
                api.create_desktop(LpacSlot(0, "slot", appcontainer_sid=sid))
        api._descriptor.assert_not_called()

    def test_descriptor_uses_the_checked_sid(self):
        class Slot:
            winsta_name = "ws"
            values = iter(("S-1-15-2-33", "S-1-15-2-33", "S-1-15-2-44"))

            @property
            def appcontainer_sid(self):
                return next(self.values)

        api = backend()
        api._descriptor = mock.Mock(return_value=1)
        api.u.GetProcessWindowStation.return_value = 10
        api.u.CreateWindowStationW.return_value = 11
        api.u.CreateDesktopW.return_value = 12
        api.create_desktop(Slot())
        api._descriptor.assert_called_once_with("D:P(A;;GA;;;OW)(A;;GA;;;S-1-15-2-33)")

    def test_interrupted_job_setup_releases_the_job(self):
        api = backend()
        api.k.CreateJobObjectW.return_value = 37
        api.k.SetInformationJobObject.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            api.create_job(guards.POOL_JOB_LIMITS)
        self.assertEqual([c.args[0].value for c in api.k.CloseHandle.call_args_list], [37])

    def test_profile_frees_sid_even_if_localfree_raises(self):
        api = backend()
        api.env.CreateAppContainerProfile.return_value = 0
        api.k.LocalFree.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            api.create_profile("profile")
        api.a.FreeSid.assert_called_once()

    def test_failed_desktop_cleanup_still_closes_station(self):
        api = backend()
        api._descriptor = mock.Mock(return_value=19)
        api.u.GetProcessWindowStation.return_value = 1
        api.u.CreateWindowStationW.return_value = 2
        api.u.CreateDesktopW.return_value = 3
        api.u.SetProcessWindowStation.side_effect = [True, OSError("restore")]
        api.u.CloseDesktop.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            api.create_desktop(LpacSlot(0, "slot"))
        api.k.LocalFree.assert_called_once_with(19)
        self.assertEqual(api.u.CloseWindowStation.call_args.args[0].value, 2)

    def test_bad_attribute_construction_frees_descriptor(self):
        api = backend()
        bad = object()
        api._descriptor = mock.Mock(return_value=bad)
        with self.assertRaises(TypeError):
            api.create_desktop(LpacSlot(0, "slot"))
        api.k.LocalFree.assert_called_once_with(bad)

    def test_station_and_desktop_are_unpublished_until_descriptor_release(self):
        api = backend()
        api._descriptor = mock.Mock(return_value=19)
        api.u.GetProcessWindowStation.return_value = 1
        api.u.CreateWindowStationW.return_value = 2
        api.u.CreateDesktopW.return_value = 3
        api.k.LocalFree.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            api.create_desktop(LpacSlot(0, "slot"))
        api.u.CloseDesktop.assert_called_once()
        api.u.CloseWindowStation.assert_called_once()

    def test_close_owns_a_single_snapshot_of_slots(self):
        api = backend()
        slot = LpacSlot(0, "slot", slot_job=3, desktop=4, winsta=5)
        api.close(iter([slot]), 0)
        self.assertEqual((slot.slot_job, slot.desktop, slot.winsta), (0, 0, 0))
        api.k.TerminateJobObject.assert_called_once()

    def test_failed_child_pipe_cleanup_unwinds_unpublished_process(self):
        api = backend(("C:/worker.exe",))
        slot = LpacSlot(0, "slot")
        pipes = mock.Mock(environ={"SystemRoot": "C:/Windows"})
        pipes.pipe.side_effect = [(10, 11), (12, 13)]
        pipes.close.side_effect = [KeyboardInterrupt, None, None, None]
        api._attributes = mock.Mock(return_value=(ctypes.create_string_buffer(1), {}))

        def start(*args):
            args[-1]._obj.process, args[-1]._obj.thread = 14, 15
            return True

        api.k.CreateProcessW.side_effect = start
        crt = SimpleNamespace(get_osfhandle=lambda fd: fd)
        with (mock.patch.dict(sys.modules, {"msvcrt": crt}), mock.patch.object(guards, "os", pipes),
              self.assertRaises(KeyboardInterrupt)):
            api.launch(slot, {}, guards.WORKER_FLAGS)
        self.assertEqual((slot.worker_handle, api._workers), (0, {}))
        api.k.TerminateProcess.assert_called_once()
        self.assertCountEqual([c.args[0].value for c in api.k.CloseHandle.call_args_list], [14, 15])
        self.assertCountEqual([c.args[0] for c in pipes.close.call_args_list], [10, 11, 12, 13])

    def test_duplicate_nested_reply_keys_and_non_utf8_are_quarantined(self):
        api = backend()
        api._workers[5] = (6, 7, 8)
        for line in (b'{"x":{"a":1,"\\u0061":2}}\n', '"yes"'.encode("utf-16-be") + b"\0\n"):
            pipes = mock.Mock()
            pipes.dup.side_effect = [17, 18]
            pipes.fdopen.return_value = io.BytesIO(line)
            pipes.write.side_effect = lambda fd, data: len(data)
            with self.subTest(line=line), mock.patch.object(guards, "os", pipes):
                with self.assertRaisesRegex(guards.LpacRefused, "E_LPAC_SLOT_QUARANTINED"):
                    api.dispatch(LpacSlot(0, "slot", worker_handle=5), ("tool",))
                self.assertEqual(pipes.close.call_args_list, [mock.call(18), mock.call(17)])


class FrameTests(unittest.TestCase):
    def test_only_buffers_are_frame_data(self):
        with mock.patch.object(lz4, "_dispatch_mode", return_value="0"):
            for value in (1, True, [0]):
                with self.subTest(value=value, op="compress"), self.assertRaises(TypeError):
                    lz4.compress_frame_lz4(value)
                with self.subTest(value=value, op="decode"), self.assertRaises(TypeError):
                    lz4.decompress_frame_lz4(value, 0)

    def test_buffers_use_stored_bytes(self):
        class Other(bytes):
            def __bytes__(self):
                return b"\x10x"

        with mock.patch.object(lz4, "_dispatch_mode", return_value="0"):
            self.assertEqual(lz4.compress_frame_lz4(Other(b"a")), b"\x10a")
            self.assertEqual(lz4.decompress_frame_lz4(Other(b"\x10a"), 1), b"a")
            self.assertEqual(lz4.decompress_frame_lz4(memoryview(b"\x10-a")[::2], 1), b"a")

    def test_length_is_an_exact_integer_before_any_fallback(self):
        for mode in ("0", "auto", "1"):
            with mock.patch.object(lz4, "_dispatch_mode", return_value=mode):
                for length in (True, 1.0, Number(1), float("nan"), float("inf"), None):
                    with self.subTest(mode=mode, length=length), self.assertRaisesRegex(
                            codec.TurnFrameError, "lz4_size_mismatch"):
                        lz4.decompress_frame_lz4(b"\x10a", length)

    def test_oversized_output_cannot_enter_the_pure_decoder(self):
        with (mock.patch.object(lz4, "lz4_block_decompress") as pure,
              self.assertRaisesRegex(codec.TurnFrameError, "frame_too_large")):
            lz4.decompress_frame_lz4(b"\0", codec.MAX_LENGTH + 1)
        pure.assert_not_called()

    def test_native_compression_cannot_exceed_its_output_contract(self):
        class NativeError(Exception):
            pass

        dispatch = mock.Mock(NativeDispatchError=NativeError)
        dispatch.impl.return_value.return_value = bytes(lz4.NATIVE_MAX_BYTES + 1)
        with (mock.patch.object(lz4, "_dispatch_mode", return_value="1"),
              mock.patch.object(lz4, "_dispatch_module", return_value=dispatch),
              self.assertRaisesRegex(NativeError, "E_LZ4_CORRUPT")):
            lz4.compress_frame_lz4(b"payload")


def turn(value):
    return {"kind": "turn", "turn_id": "turn-1", "payload": {"v": value}}


class WireTests(unittest.TestCase):
    def test_shared_values_charge_the_reference_budget_on_each_path(self):
        log = turnlog.TurnLog.__new__(turnlog.TurnLog)
        log._threshold = 20
        shared = ["a" * 6]
        with mock.patch.object(codec, "MAX_LENGTH", 16):
            for value in ([shared, shared], [0] * 16, ["a" * 8, "b" * 8],
                          {"k" * 15: None}, ["x" * 14, True]):
                with self.subTest(value=value):
                    with self.assertRaisesRegex(turnlog.TurnLogRefusal, "frame_too_large"):
                        log._owned(turn(value))
                    self.assertIsNone(wire.owned(turn(value)))
                    with self.assertRaisesRegex(turnlog.TurnLogRefusal, "frame_too_large"):
                        log._prepare(turn(value))
            for value in ([0] * 15, ["a" * 14], {"k" * 14: None}, "x" * 16):
                self.assertEqual(wire.owned(turn(value)), turn(value))

    def test_budget_is_shared_across_payload_fields(self):
        item = turn(["text"])
        item["payload"]["b"] = ["text"]
        with mock.patch.object(codec, "MAX_LENGTH", 11):
            self.assertIsNone(wire.owned(item))

    def test_exhausted_python_stack_defers_to_reference(self):
        with mock.patch.object(wire, "_own", side_effect=RecursionError):
            self.assertIsNone(wire.owned(turn([])))


class StateTests(unittest.TestCase):
    def assert_invalid(self, **changes):
        value = dict(count=1, kinds={"turn": 1}, latest={}, open_approvals=[])
        value.update(changes)
        raw = zlib.compress(codec.canonical({"head": "0" * 64, "state": value}))
        with self.assertRaisesRegex(turnlog.TurnLogRefusal, "snapshot_state_invalid"):
            turnlog.TurnLog.__new__(turnlog.TurnLog)._decode_snapshot(raw)

    def test_invalid_snapshot_counters_and_kinds(self):
        for kinds in ({"unknown": 1}, {"turn": 2}, {"turn": 1, "effect": 0}, {}):
            with self.subTest(kinds=kinds):
                self.assert_invalid(kinds=kinds)
        self.assert_invalid(count=codec.MAX_SEQ + 1, kinds={"turn": codec.MAX_SEQ + 1})
        self.assert_invalid(open_approvals=["turn-1"])
        for count, kinds in ((Number(1), {"turn": 1}), (1, {"turn": Number(1)})):
            with self.assertRaisesRegex(turnlog.TurnLogRefusal, "snapshot_state_invalid"):
                turnlog._check_state(dict(state._initial_state(), count=count, kinds=kinds))

    def test_latest_obeys_turn_field_and_value_limits(self):
        deep = 1
        for _ in range(codec.MAX_DEPTH):
            deep = [deep]
        for name, value in (("bad-name", 1), ("v", 1 << 63), ("v", deep)):
            with self.subTest(name=name, value=value):
                self.assert_invalid(latest={name: {"v": value}})
        with mock.patch.object(codec, "MAX_LENGTH", 8):
            turnlog._check_state(dict(state._initial_state(), count=2, kinds={"turn": 2},
                                       latest={k: {"v": ["a" * 6]} for k in ("a", "b")}))

    def test_cyclic_state_has_a_typed_refusal(self):
        value = []
        value.append(value)
        with self.assertRaisesRegex(turnlog.TurnLogRefusal, "snapshot_state_invalid"):
            turnlog._check_state(dict(state._initial_state(), count=1, kinds={"turn": 1},
                                       latest={"a": {"v": value}}))

    def test_rollback_restores_a_replaced_sequence_including_zero(self):
        before = {"turn-a": 0, "turn-b": 1}
        opened, folded, journal = before.copy(), state._initial_state(), []
        for tid in before:
            record = dict(kind="approval.open", turn_id=tid, seq=5, payload={}, refs={})
            state._fold(folded, record, open_map=opened, undo=journal)
        state._rollback_state(folded, opened, journal)
        self.assertEqual(list(opened.items()), list(before.items()))
        self.assertEqual(folded, state._initial_state())

    def test_close_is_journaled_before_removing_approval(self):
        class Interrupted(list):
            def append(self, entry):
                if entry[0] == "open_map_del":
                    raise KeyboardInterrupt
                super().append(entry)

        folded, opened, undo = state._initial_state(), {"turn-a": 1}, Interrupted()
        record = dict(kind="approval.close", payload={"approval": "turn-a"}, refs={})
        with self.assertRaises(KeyboardInterrupt):
            state._fold(folded, record, open_map=opened, undo=undo)
        state._rollback_state(folded, opened, undo)
        self.assertEqual(opened, {"turn-a": 1})
        self.assertEqual(folded, state._initial_state())

    def test_timeout_is_checked_even_after_settlement(self):
        ticket = turnlog.EffectTicket()
        self.assertFalse(ticket.wait(0))
        ticket._settle(7)
        for timeout in (True, False, Number(1), -1, -0.1, float("nan"), float("inf"),
                        float("-inf"), "1", threading.TIMEOUT_MAX * 2, 10 ** 400):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                ticket.wait(timeout)
        for timeout in (None, 0, 1.5, threading.TIMEOUT_MAX):
            self.assertTrue(ticket.wait(timeout))


class MeshTests(unittest.TestCase):
    def test_mutable_exporter_is_snapshotted_even_through_a_read_only_view(self):
        data = bytearray(b"a" * 2048)
        expected = sync.bao_create_outboard(bytes(data))
        original = swar._chunks

        def mutate(*args):
            data[:] = b"b" * len(data)
            return original(*args)

        with memoryview(data).toreadonly() as view, mock.patch.object(swar, "_chunks", mutate):
            self.assertEqual(sync.bao_create_outboard(view), expected)
        self.assertEqual(data[0], ord("b"))
        data.append(0)

    def test_span_bounds_are_checked_before_hashing_or_appending_proofs(self):
        data = bytes(16)
        for offset, size, counter in ((-1, 1, 0), (16, 1, 0), (0, -1, 0), (0, 17, 0), (0, 1, -1),
                                      (0, 1, 1 << 64), (0, True, 0), (False, 1, 0), (0, 1, Number(1))):
            with self.subTest(offset=offset, size=size, counter=counter), self.assertRaises(ValueError):
                swar._subtree_span(data, offset, size, counter, False, None)
        out = bytearray(b"prefix")
        with self.assertRaises(ValueError):
            swar._subtree_span(data, 0, 1 << 18, 0, True, out)
        self.assertEqual(out, b"prefix")
        with self.assertRaises(ValueError):
            swar._subtree(bytes(1025), (1 << 64) - 1, False)
        with self.assertRaises(ValueError):
            sync.bao_chunk_group_cv(b"data", is_root=1)

    def test_zero_byte_message_uses_the_final_block(self):
        self.assertEqual(swar._short_hashes([b"", b""]), [swar._subtree(b"", 0, True)] * 2)

    def test_single_chunk_batch_requires_equal_lengths_and_known_width(self):
        for messages in ([b"x", b"yy"], [bytes(1025)], [], [b"x"] * (swar._BATCH + 1), b"bytes"):
            with self.subTest(count=len(messages)), self.assertRaises(ValueError):
                swar._short_hashes(messages)
        for width in (False, 0, Number(1), swar._BATCH + 1):
            with self.subTest(width=width), self.assertRaises(ValueError):
                swar._lanes(width)

    def test_oversized_batch_stops_at_the_first_excess_message(self):
        def many():
            for _ in range(swar._BATCH + 1):
                yield b"message"
            self.fail("read past the first excess message")

        with self.assertRaises(ValueError):
            swar._short_hashes(many())


class ChannelTests(unittest.TestCase):
    def test_fdopen_failure_releases_each_duplicate_exactly_once(self):
        for failed in (0, 1):
            with self.subTest(failed=failed):
                fake_os = mock.Mock()
                fake_os.dup.side_effect = [20, 21]
                stream = io.BytesIO()
                fake_os.fdopen.side_effect = [stream] * failed + [KeyboardInterrupt]
                with mock.patch.object(channel, "os", fake_os), self.assertRaises(KeyboardInterrupt):
                    with channel._Channel.from_stdio():
                        self.fail("unexpected channel")
                self.assertEqual(fake_os.close.call_args_list,
                                 [mock.call(n) for n in reversed(range(20, 21 + failed))])
                if failed:
                    self.assertTrue(stream.closed)

    def test_impossible_write_counts_never_flush_a_partial_frame(self):
        with mock.patch.object(channel, "hc") as codec_mock:
            codec_mock.encode.return_value = b"frame"
            for count in (-1, 6, True, 1.0, Number(5)):
                writer = mock.Mock()
                writer.write.side_effect = [count, 1, 0]
                with self.subTest(count=count):
                    with self.assertRaises(OSError):
                        channel._Channel(None, writer).send({})
                    writer.write.assert_called_once()
                    writer.flush.assert_not_called()

    def test_oversize_drain_distinguishes_would_block_from_eof(self):
        reader = mock.Mock()
        reader.read.side_effect = [channel.HEADER.pack(1000000), b"prefix", None]
        with mock.patch.object(channel.hc, "frame_limit", return_value=1), self.assertRaises(BlockingIOError):
            channel._Channel(reader, None).receive()
        self.assertTrue(all(c.args[0] <= io.DEFAULT_BUFFER_SIZE for c in reader.read.call_args_list))

    def test_drain_and_short_reads_never_accept_extra_input(self):
        for limit in (1, 10):
            reader = mock.Mock()
            reader.read.side_effect = [channel.HEADER.pack(4), b"a", b"bcde", b""]
            with (self.subTest(limit=limit), mock.patch.object(channel.hc, "frame_limit", return_value=limit),
                  mock.patch.object(channel.hc, "decode") as decode, self.assertRaises(OSError)):
                channel._Channel(reader, None).receive()
            decode.assert_not_called()

    def test_single_read_owns_mutable_frame_bytes(self):
        reader = mock.Mock()
        body = bytearray(b"data")
        reader.read.side_effect = [channel.HEADER.pack(4), body]
        with mock.patch.object(channel.hc, "decode", return_value={}) as decode:
            channel._Channel(reader, None).receive()
        body[:] = b"next"
        decode.assert_called_once_with(b"data", sender="daemon")


if __name__ == "__main__":
    unittest.main()
