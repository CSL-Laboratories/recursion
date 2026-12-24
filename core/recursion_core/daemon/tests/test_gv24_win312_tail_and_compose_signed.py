"""GV-24 regression tests for installed plugin signatures and Windows dispatch latency."""

from __future__ import annotations

import ctypes
import dataclasses
import gc
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import win32
from recursion_core.daemon import Daemon, Registry, control_adapter, launcher
from recursion_core.daemon import _crossos_store as store, _frame_scalar as framing, _local_transport as transport
from recursion_core.daemon import _win32_qos as qos, _win32_result_publish as publish
from recursion_core.daemon._crossos_daemon import _observed_row_dict
from recursion_core.daemon._crossos_registry import CrossOSObservedRow
from recursion_core.daemon._ephem_sqlite_flusher import EphemeralSqliteFlusher
from recursion_core.daemon._inproc_fastpath import _CoalescedStdoutFlusher
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.plugin_security._signature_policy import REQUIRE_SIGNED
from recursion_core.plugin_security.tests.support import FakeGilProbe, Key, needs_crypto
from recursion_core.workspace._flight_handlers import PrelimBundleQueue

_LINUX = sys.platform.startswith("linux")


class _IdleUnitManager(launcher.EngineUnitManager):
    def owned_units(self):
        return set()

    def observe(self, unit):
        return "gone"

    def processes_gone(self, unit):
        return True


@unittest.skipUnless(_LINUX, "compose_control needs the Linux launcher and Unix control socket")
@needs_crypto
class ComposeControlSignatureParityTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv24-")))
        self.root.chmod(0o700)
        self.marker = self.root / "ran"
        self.source = (f"with open({str(self.marker)!r}, 'w') as f:\n    f.write('ran')\n".encode()
                       + fx.OPERATOR_SOURCE)

    def _compose(self, *, key=None, strip=False, **options):
        config = self.root / "config" / "recursion"
        state, runtime = self.root / "state", self.root / "rt"
        runtime.mkdir(mode=0o700)
        trusted = {"dev": key.public} if key else {}
        fx.write_install(config, trusted=trusted, grants=[fx.grant_for(self.source, key=key)])
        plugin = config / "plugins" / "fixture"
        fx.write_plugin(plugin, self.source, key=key)
        signature = plugin / "manifest.sig"
        self.assertEqual(signature.is_file(), key is not None)
        if strip:
            signature.unlink()
        fx.ensure_revocation_store(state)
        env = {"HOME": str(self.root), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
               "XDG_RUNTIME_DIR": str(runtime), "XDG_CONFIG_HOME": str(config.parent)}
        daemon = Daemon(Registry(state), _IdleUnitManager(), boot_id=lambda: "gv24")
        self.addCleanup(daemon.close)
        composed = control_adapter.compose_control(
            daemon, state, environ=env, routes={}, plugin_options={"gil_probe": FakeGilProbe(), **options},
        )
        self.addCleanup(composed.close)
        self.assertEqual(composed.plugins.loader._signature_policy, REQUIRE_SIGNED)
        record, = composed.plugins.records
        return record

    def _assert_missing(self, **options):
        with self.assertLogs("recursion_core.daemon.plugins", "ERROR"):
            record = self._compose(**options)
        self.assertEqual((record["state"], record["code"]), ("refused", "signature_missing"))
        self.assertFalse(self.marker.exists())

    def test_unsigned_with_bound_manual_grant_is_refused(self):
        self._assert_missing()

    def test_stripped_signature_is_refused(self):
        self._assert_missing(key=Key(), strip=True)

    def test_plugin_options_cannot_disable_signatures(self):
        self._assert_missing(require_signed=False)

    def test_trusted_ed25519_plugin_executes(self):
        record = self._compose(key=Key())
        self.assertEqual((record["state"], record["trust"]), ("loaded", "signed"))
        self.assertEqual(self.marker.read_bytes(), b"ran")


class FrameScalarFastPathTests(unittest.TestCase):
    def test_clean_ascii_preserves_identity_without_substitution(self):
        leaves = ["", "ascii\n", None, True, False, 2**64, -3.5, (), (), {}, []]
        tree = {"values": leaves, "nested": ({"x": 4}, [(), ()])}
        deep = tree
        for _ in range(sys.getrecursionlimit() + 10):
            deep = {"child": [(deep,)]}
        # Pass the same spy as the module sentinel so the identity guard takes the normal path.
        with mock.patch.object(framing, "_SURROGATE", wraps=framing._SURROGATE) as pattern:
            for value in [*leaves, tuple(leaves), leaves, tree, deep]:
                self.assertIs(framing._frame_scalar(value, surrogate=pattern), value)
            pattern.sub.assert_not_called()
        self.assertIs(framing._frame_scalar(deep), deep)

    def test_rewrites_surrogates_collisions_and_nonfinite_numbers(self):
        value = {"\ud800": "\udfff", "\ud801": (float("inf"), float("-inf")), "\ufffd": [float("nan")]}
        framed = framing._frame_scalar(value)
        self.assertEqual(list(framed.items()), [
            ("\ufffd~2", "\ufffd"), ("\ufffd~3", (None, None)), ("\ufffd", [None]),
        ])
        self.assertEqual(value["\ud800"], "\udfff")
        self.assertEqual(framing._frame_scalar("a\udfff"), "a\ufffd")
        for number in (float("inf"), float("-inf"), float("nan")):
            self.assertIsNone(framing._frame_scalar(number))

    def test_cycles_and_shared_children_keep_original_back_edges(self):
        cycle = []
        cycle.append(cycle)
        self.assertIs(framing._frame_scalar(cycle), cycle)
        dirty = {"bad": "\ud800"}
        dirty["self"] = dirty
        framed = framing._frame_scalar([dirty, dirty])
        self.assertIs(framed[0], framed[1])
        self.assertIsNot(framed[0], dirty)
        self.assertIs(framed[0]["self"], dirty)
        self.assertEqual(framed[0]["bad"], "\ufffd")
        self.assertEqual(dirty["bad"], "\ud800")

    def test_subclasses_preserve_iteration_counts_and_result_types(self):
        class Text(str):
            def isascii(self):
                raise AssertionError("subclass entered the ASCII scan")

        class Mapping(dict):
            iterations = visits = 0

            def __iter__(self):
                self.iterations += 1
                return super().__iter__()

            def items(self):
                self.visits += 1
                return super().items()

        class Items(list):
            pass

        class Pair(tuple):
            pass

        class Number(float):
            pass

        good = Text("plain")
        value = Mapping({Text("\ud800"): Items([Pair((Text("\udfff"), Number("nan")))]), 7: good})
        result, = framing._frame_scalar([value])
        self.assertEqual(result, {"\ufffd": [("\ufffd", None)], 7: "plain"})
        self.assertEqual((value.iterations, value.visits), (1, 3))
        self.assertIs(type(result["\ufffd"]), Items)
        self.assertIs(type(result["\ufffd"][0]), Pair)
        self.assertIs(result[7], good)
        self.assertIsNone(framing._frame_scalar(Number("inf")))
        for child in (good, Mapping(), Items(), Pair(), Number(1)):
            clean = {"key": child}
            with self.subTest(kind=type(child)), mock.patch.object(framing, "_SURROGATE", wraps=framing._SURROGATE) as pat:
                self.assertIs(framing._frame_scalar(clean, surrogate=pat), clean)
                pat.sub.assert_any_call("\ufffd", "key")

    def test_non_ascii_non_string_keys_objects_and_repeated_containers_fall_back(self):
        shared = ["clean"]
        for anomalous in (["\u00e9"], {"\u00e9": 1}, {42: "answer"}, [object()], [shared, shared]):
            value = {"ascii": anomalous}
            with self.subTest(value=value), mock.patch.object(framing, "_SURROGATE", wraps=framing._SURROGATE) as pat:
                self.assertIs(framing._frame_scalar(value, surrogate=pat), value)
                pat.sub.assert_any_call("\ufffd", "ascii")
        self.assertEqual(framing._frame_scalar({7: "\ud800"}), {7: "\ufffd"})

    def test_custom_pattern_sees_ascii_keys_and_values(self):
        pattern = mock.Mock(wraps=re.compile("x"))
        self.assertEqual(framing._frame_scalar({"x": ["ax"]}, surrogate=pattern), {"\ufffd": ["a\ufffd"]})
        self.assertEqual(framing._frame_scalar("xx", surrogate=pattern), "\ufffd\ufffd")
        self.assertEqual(pattern.sub.call_count, 3)


class Win32QosAndGilTuningTests(unittest.TestCase):
    @contextmanager
    def _windows(self, *, gil=True):
        with (mock.patch.object(sys, "platform", "win32"), mock.patch.object(os, "name", "nt"),
              mock.patch.object(sys, "_is_gil_enabled", return_value=gil, create=True)):
            yield

    def test_background_priority_guards_and_errors(self):
        kernel = mock.Mock()
        with (self._windows(), mock.patch.object(ctypes, "windll", object(), create=True),
              mock.patch.object(ctypes, "WinDLL", return_value=kernel, create=True) as dll):
            for module, name, value in (
                (sys, "platform", "linux"), (os, "name", "posix"), (ctypes, "windll", None), (ctypes, "WinDLL", None),
            ):
                with self.subTest(name=name), mock.patch.object(module, name, value):
                    self.assertIs(qos.apply_win32_background_qos(), False)
            dll.assert_not_called()
            kernel.GetCurrentThread.return_value = 0
            self.assertIs(qos.apply_win32_background_qos(), False)
            kernel.SetThreadPriority.assert_not_called()
            kernel.GetCurrentThread.return_value = 123
            kernel.SetThreadPriority.return_value = 1
            self.assertIs(qos.apply_win32_background_qos(), True)
            kernel.SetThreadPriority.assert_called_once_with(123, -1)
            kernel.SetThreadPriority.return_value = 0
            self.assertIs(qos.apply_win32_background_qos(), False)
            for method in (dll, kernel.GetCurrentThread, kernel.SetThreadPriority):
                for error in (OSError, AttributeError, ValueError):
                    with self.subTest(method=method, error=error):
                        method.side_effect = error
                        self.assertIs(qos.apply_win32_background_qos(), False)
                        method.side_effect = None
            kernel.SetPriorityClass.assert_not_called()
            kernel.SetProcessInformation.assert_not_called()

    @unittest.skipUnless(is_native_win32(), "native Windows thread scheduling")
    def test_live_background_priority_is_thread_only(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = kernel.GetCurrentThread.restype = ctypes.c_void_p
        kernel.GetPriorityClass.argtypes = kernel.GetThreadPriority.argtypes = (ctypes.c_void_p,)
        kernel.GetPriorityClass.restype = ctypes.c_uint32
        kernel.GetThreadPriority.restype = ctypes.c_int
        process = kernel.GetCurrentProcess()
        before = kernel.GetPriorityClass(process)
        self.assertNotEqual(before, 0)

        def worker():
            applied = qos.apply_win32_background_qos()
            return applied, kernel.GetThreadPriority(kernel.GetCurrentThread()), kernel.GetPriorityClass(process)

        with ThreadPoolExecutor(max_workers=1) as pool:
            self.assertEqual(pool.submit(worker).result(timeout=5), (True, -1, before))
        self.assertEqual(kernel.GetPriorityClass(process), before)

    @contextmanager
    def _isolated_tuning(self):
        with mock.patch.multiple(qos, _GIL_ACTIVE=0, _GIL_SAVED_INTERVAL=None, _GIL_MODIFIED=False,
                                 _GC_ACTIVE=0, _GC_SAVED_THRESHOLD=None, _GC_MODIFIED=False):
            threshold, interval = gc.get_threshold(), sys.getswitchinterval()
            try:
                yield
            finally:
                sys.setswitchinterval(interval)
                gc.set_threshold(*threshold)

    def test_gil_tuning_restores_only_at_last_leave(self):
        with self._isolated_tuning(), self._windows():
            sys.setswitchinterval(0.005)
            original = sys.getswitchinterval()
            self.assertIs(qos.enter_daemon_gil_tuning(), True)
            self.assertIs(qos.enter_daemon_gil_tuning(), True)
            self.assertEqual((qos._GIL_ACTIVE, qos._GIL_SAVED_INTERVAL, qos._GIL_MODIFIED), (2, original, True))
            self.assertAlmostEqual(sys.getswitchinterval(), 0.001)
            qos.leave_daemon_gil_tuning()
            self.assertEqual(qos._GIL_ACTIVE, 1)
            self.assertAlmostEqual(sys.getswitchinterval(), 0.001)
            qos.leave_daemon_gil_tuning()
            self.assertEqual(sys.getswitchinterval(), original)
            qos.leave_daemon_gil_tuning()
            self.assertEqual((qos._GIL_ACTIVE, qos._GIL_SAVED_INTERVAL, qos._GIL_MODIFIED), (0, None, False))
            self.assertEqual(sys.getswitchinterval(), original)

    def test_equal_and_shorter_intervals_are_never_written(self):
        for interval in (0.001, 0.0005):
            with (self.subTest(interval=interval), self._windows(), self._isolated_tuning(),
                  mock.patch.object(sys, "getswitchinterval", return_value=interval),
                  mock.patch.object(sys, "setswitchinterval") as write):
                self.assertTrue(qos.enter_daemon_gil_tuning())
                self.assertEqual((qos._GIL_ACTIVE, qos._GIL_SAVED_INTERVAL, qos._GIL_MODIFIED), (1, interval, False))
                qos.leave_daemon_gil_tuning()
                write.assert_not_called()

    def test_gil_tuning_skips_non_windows_and_free_threaded_builds(self):
        for platform, name, gil in (("linux", "nt", True), ("win32", "posix", True), ("win32", "nt", False)):
            with (self.subTest(platform=platform, name=name, gil=gil), self._isolated_tuning(),
                  self._windows(gil=gil), mock.patch.object(sys, "platform", platform),
                  mock.patch.object(os, "name", name), mock.patch.object(sys, "getswitchinterval") as read,
                  mock.patch.object(sys, "setswitchinterval") as write):
                self.assertIs(qos.enter_daemon_gil_tuning(), False)
                self.assertEqual(qos._GIL_ACTIVE, 0)
                read.assert_not_called()
                write.assert_not_called()

    def test_runtime_pairs_gc_and_gil(self):
        with self._isolated_tuning(), self._windows():
            original = gc.get_threshold(), sys.getswitchinterval()
            self.assertIs(qos.enter_daemon_runtime_tuning(), True)
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 1))
            qos.leave_daemon_runtime_tuning()
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (0, 0))
            self.assertEqual((gc.get_threshold(), sys.getswitchinterval()), original)

    def test_runtime_rolls_back_gc_on_interrupted_entry(self):
        with self._isolated_tuning(), mock.patch.object(qos, "enter_daemon_gil_tuning", side_effect=KeyboardInterrupt):
            original = gc.get_threshold()
            with self.assertRaises(KeyboardInterrupt):
                qos.enter_daemon_runtime_tuning()
            self.assertEqual((qos._GC_ACTIVE, gc.get_threshold()), (0, original))

    def test_runtime_releases_gc_even_if_gil_leave_raises(self):
        with self._isolated_tuning(), self._windows(gil=False):
            original = gc.get_threshold()
            self.assertTrue(qos.enter_daemon_runtime_tuning())
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 0))
            with mock.patch.object(qos, "leave_daemon_gil_tuning", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    qos.leave_daemon_runtime_tuning()
            self.assertEqual((qos._GC_ACTIVE, gc.get_threshold()), (0, original))

    def test_accept_loop_applies_worker_priority_once_before_selecting(self):
        server = mock.Mock(_auth_stage={})
        server._stop.is_set.side_effect = [False, False, True]
        order = []
        with (mock.patch.object(transport, "_apply_worker_qos", side_effect=lambda: order.append("qos")),
              mock.patch.object(transport.selectors, "DefaultSelector") as selector):
            selector.return_value.select.side_effect = lambda wait: order.append("select") or []
            transport._LoopbackAuthServer._accept_loop(server)
        self.assertEqual(order, ["qos", "select", "select"])
        server._release_wake_user.assert_called_once_with()

    def test_flushers_look_up_qos_at_start_and_tolerate_failure_or_missing_helper(self):
        for worker in (_CoalescedStdoutFlusher(), EphemeralSqliteFlusher(threading.RLock(), mock.Mock()),
                       PrelimBundleQueue(mock.Mock())):
            worker._closed = True
            with self.subTest(worker=type(worker).__name__):
                for failure in (None, RuntimeError):
                    with mock.patch.object(qos, "apply_win32_background_qos", side_effect=failure) as apply:
                        worker._run()
                        apply.assert_called_once_with()
                with mock.patch.dict(sys.modules, {"recursion_core.daemon._win32_qos": None}):
                    worker._run()

    def test_cold_imports_do_not_load_ctypes(self):
        modules = ("daemon._inproc_fastpath", "daemon._ephem_sqlite_flusher", "workspace._flight_handlers",
                   "daemon._win32_result_publish", "daemon._crossos_store")
        code = """
import importlib, sys
sys.path.insert(0, sys.argv[1])
for name in sys.argv[2:]:
    importlib.import_module('recursion_core.' + name)
    if 'ctypes' in sys.modules:
        raise AssertionError(name + ' loaded ctypes')
"""
        core = Path(__file__).resolve().parents[3]
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, str(core), *modules],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)


class Win32PosixRenameTests(unittest.TestCase):
    @contextmanager
    def _mock_nt(self, side_effect):
        api = SimpleNamespace(_INVALID=ctypes.c_void_p(-1).value, _IO_STATUS_BLOCK=ctypes.c_uint64)
        call = mock.Mock(side_effect=side_effect)
        with (mock.patch.object(win32, "_api", api, create=True),
              mock.patch.object(publish, "ensure_nt_set_information_file", return_value=call)):
            yield call

    @unittest.skipUnless(is_native_win32(), "native Windows result publication")
    def test_native_publication_then_collision_preserves_original(self):
        from recursion_core.win32 import _api as wapi

        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv24-nt-")))
        api = wapi.Api()
        directory = api.open_root(str(root))
        self.addCleanup(api.release_handle, directory)
        destination, temp = root / "result.json", root / "result.json.tmp"
        payload = b'{"ok":true}'
        self.assertIs(store.rename_temp_handle_in_place, publish.rename_temp_handle_posix)
        self.assertTrue(store._win32_atomic_write_result_rel(directory, payload, path=destination))
        self.assertFalse(temp.exists())
        self.assertEqual(destination.read_bytes(), payload)
        slot = publish.create_rename_capable_slot_tmp(directory)
        self.assertIsInstance(slot, publish.RenameCapableTempFile)
        try:
            self.assertFalse(publish.rename_temp_handle_posix(slot, replace_if_exists=False))
            self.assertTrue(temp.is_file())
        finally:
            store._win32_delete_and_close(slot)
        self.assertFalse(temp.exists())
        self.assertEqual(destination.read_bytes(), payload)

    def test_unsupported_extended_rename_retries_kind_10_with_same_name_and_flags(self):
        for status in (0xC0000003, 0xC00000BB, 0xC000000D):
            for replace in (False, True):
                with (self.subTest(status=status, replace=replace),
                      self._mock_nt([status - 2**32, 0]) as call):
                    leaf = "name-\u03bb.json"
                    self.assertTrue(publish.rename_temp_handle_posix(9, leaf, replace_if_exists=replace))
                    self.assertEqual([c.args[4] for c in call.call_args_list], [65, 10])
                    for invocation in call.call_args_list:
                        handle, _, buf, length, kind = invocation.args
                        self.assertEqual(handle, 9)
                        cls = publish._FileRenameInfoExHead if kind == 65 else publish._FileRenameInfoHead
                        head = cls.from_buffer(buf)
                        if kind == 65:
                            self.assertEqual(head.Flags, 3 if replace else 2)
                        else:
                            self.assertEqual(head.ReplaceIfExists, int(replace))
                        self.assertIsNone(head.RootDirectory)
                        end = cls.FileName.offset + head.FileNameLength
                        self.assertEqual(length, max(ctypes.sizeof(cls), end))
                        self.assertEqual(buf.raw[cls.FileName.offset:end], leaf.encode("utf-16-le"))

    def test_unsupported_propagates_legacy_failure(self):
        with self._mock_nt([0xC0000003, 0xC0000035]) as call:
            self.assertFalse(publish.rename_temp_handle_posix(8))
            self.assertEqual([c.args[4] for c in call.call_args_list], [65, 10])

    def test_collisions_errors_and_exceptions_are_never_retried(self):
        for failure in (0xC0000035, 0xC0000022, 0xC0000043, 0x80000000, -1, OSError("rename")):
            with (self.subTest(failure=failure), self._mock_nt([failure]) as call,
                  mock.patch.object(publish, "rename_temp_handle_in_place") as fallback):
                self.assertIs(publish.rename_temp_handle_posix(8), False)
                call.assert_called_once()
                self.assertEqual(call.call_args.args[4], 65)
                fallback.assert_not_called()

    def test_invalid_handles_and_unsafe_leaves_never_reach_nt(self):
        with self._mock_nt(AssertionError("unexpected rename")) as call:
            for handle in (None, 0, publish.RenameCapableTempFile(0), ctypes.c_void_p(-1).value):
                self.assertFalse(publish.rename_temp_handle_posix(handle))
            for leaf in (None, b"x", "", ".", "..", "a\\b", "a/b", "x:stream", "\0", "\ud800", "x" * 32768):
                self.assertFalse(publish.rename_temp_handle_posix(1, leaf))
            call.assert_not_called()

    def test_reentrant_calls_have_distinct_buffers_and_status_blocks(self):
        live = set()

        def reenter(handle, iosb, buf, length, kind):
            self.assertEqual(kind, 65)
            addresses = {ctypes.addressof(buf), ctypes.addressof(iosb._obj)}
            self.assertEqual(len(addresses), 2)
            self.assertTrue(live.isdisjoint(addresses))
            live.update(addresses)
            self.assertGreaterEqual(length, ctypes.sizeof(publish._FileRenameInfoExHead))
            before = buf.raw
            if handle == 1:
                self.assertTrue(publish.rename_temp_handle_posix(2, "inner.json", replace_if_exists=True))
                self.assertEqual(buf.raw, before)
            return 0x40000000

        with self._mock_nt(reenter):
            self.assertTrue(publish.rename_temp_handle_posix(1, "a"))
        self.assertEqual(len(live), 4)


class ObservedRowDictTests(unittest.TestCase):
    def test_matches_asdict_with_default_and_populated_fields(self):
        for row in (CrossOSObservedRow("running", "", "unit-1"),
                    CrossOSObservedRow("terminated", "stopped", "unit-2", stop_requested=True, exit_code=17)):
            with self.subTest(row=row):
                self.assertEqual(_observed_row_dict(row), dataclasses.asdict(row))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
