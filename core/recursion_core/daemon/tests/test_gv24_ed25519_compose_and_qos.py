"""GV-24 regression tests for installed plugin signatures and Windows dispatch latency."""

from __future__ import annotations

import dataclasses
import gc
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from recursion_core.daemon import Daemon, Registry, control_adapter, launcher
from recursion_core.daemon import _frame_scalar as framing, _local_transport as transport
from recursion_core.daemon import _win32_qos as qos
from recursion_core.daemon._crossos_daemon import _observed_row_dict
from recursion_core.daemon._crossos_registry import CrossOSObservedRow
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.plugin_security._signature_policy import REQUIRE_SIGNED
from recursion_core.plugin_security.tests.support import FakeGilProbe, Key, needs_crypto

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
              mock.patch.object(sys, "_is_gil_enabled", return_value=gil, create=True) as gil_enabled):
            yield gil_enabled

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
            token = qos.enter_daemon_runtime_tuning()
            self.assertEqual(token, (True, True))
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 1))
            qos.leave_daemon_runtime_tuning(token)
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (0, 0))
            self.assertEqual((gc.get_threshold(), sys.getswitchinterval()), original)

    def test_runtime_leave_accepts_legacy_bool_and_default(self):
        with self._isolated_tuning(), self._windows():
            original = gc.get_threshold(), sys.getswitchinterval()
            self.assertEqual(qos.enter_daemon_runtime_tuning(), (True, True))
            self.assertEqual(qos.enter_daemon_runtime_tuning(), (True, True))
            qos.leave_daemon_runtime_tuning(False)
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (2, 2))
            qos.leave_daemon_runtime_tuning(True)
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 1))
            qos.leave_daemon_runtime_tuning()
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (0, 0))
            self.assertEqual((gc.get_threshold(), sys.getswitchinterval()), original)

    def test_runtime_that_entered_before_gil_enabled_cannot_release_later_gil_tuning(self):
        with self._isolated_tuning(), self._windows(gil=False) as gil_enabled:
            gc.set_threshold(700, 10, 10)
            original = gc.get_threshold()
            sys.setswitchinterval(0.005)
            tok_a = qos.enter_daemon_runtime_tuning()
            self.assertEqual(tok_a, (True, False))
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 0))
            self.assertAlmostEqual(sys.getswitchinterval(), 0.005)
            tuned = gc.get_threshold()
            self.assertNotEqual(tuned, original)

            gil_enabled.return_value = True
            tok_b = qos.enter_daemon_runtime_tuning()
            self.assertEqual(tok_b, (True, True))
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (2, 1))
            self.assertAlmostEqual(sys.getswitchinterval(), 0.001)

            qos.leave_daemon_runtime_tuning(tok_a)
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 1))
            self.assertAlmostEqual(sys.getswitchinterval(), 0.001)
            self.assertEqual(gc.get_threshold(), tuned)

            qos.leave_daemon_runtime_tuning(tok_b)
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (0, 0))
            self.assertAlmostEqual(sys.getswitchinterval(), 0.005)
            self.assertEqual(gc.get_threshold(), original)

    def test_runtime_rolls_back_gc_on_interrupted_entry(self):
        with self._isolated_tuning(), mock.patch.object(qos, "enter_daemon_gil_tuning", side_effect=KeyboardInterrupt):
            original = gc.get_threshold()
            with self.assertRaises(KeyboardInterrupt):
                qos.enter_daemon_runtime_tuning()
            self.assertEqual((qos._GC_ACTIVE, gc.get_threshold()), (0, original))

    def test_runtime_releases_gc_even_if_gil_leave_raises(self):
        with self._isolated_tuning(), self._windows():
            original = gc.get_threshold()
            token = qos.enter_daemon_runtime_tuning()
            self.assertEqual(token, (True, True))
            self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 1))
            with mock.patch.object(qos, "leave_daemon_gil_tuning", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    qos.leave_daemon_runtime_tuning(token)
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

    def test_cold_imports_do_not_load_ctypes(self):
        modules = ("daemon._win32_qos", "daemon._inproc_fastpath", "daemon._ephem_sqlite_flusher",
                   "workspace._flight_handlers", "daemon._win32_result_publish", "daemon._crossos_store")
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


class ObservedRowDictTests(unittest.TestCase):
    def test_matches_asdict_with_default_and_populated_fields(self):
        for row in (CrossOSObservedRow("running", "", "unit-1"),
                    CrossOSObservedRow("terminated", "stopped", "unit-2", stop_requested=True, exit_code=17)):
            with self.subTest(row=row):
                self.assertEqual(_observed_row_dict(row), dataclasses.asdict(row))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
