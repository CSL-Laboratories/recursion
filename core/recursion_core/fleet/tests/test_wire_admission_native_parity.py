"""Strict wire parsing in Python, native and shadow modes."""

import json
import os
import subprocess
import sys
import threading
import timeit
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import median
from unittest.mock import Mock, patch

from recursion_core import _native
from recursion_core.approvals import effects
from recursion_core.fleet import _wire_admission_native as native_wire
from recursion_core.fleet import wire_admission as wire
from recursion_core.plugin_security import _native_dispatch as nd


def switches(mode, shadow="0"):
    return patch.dict(os.environ, RECURSION_NATIVE=mode, RECURSION_NATIVE_SHADOW=shadow)


def frame(size, ascii_only=False):
    """Fill a file.write request with a report, measured in UTF-8 bytes."""
    params = dict(mode="overwrite", text="")
    effect = dict(action="file.write", target=dict(kind="file", ref="report.md"), params=params)
    card = dict(schema=wire.EFFECT_CARD_SCHEMA, card_id="17", issued_at_ms=1700000000000,
                effect=effect, gate=dict(kind="filesystem", risk="medium"))
    def encode():
        return json.dumps(card, ensure_ascii=False, separators=(",", ":")).encode()

    row = "Integration tests {} all checks passed. ".format("-" if ascii_only else "\u2014")
    count, tail = divmod(size - len(encode()), len(row.encode()))
    params["text"] = row * count + " " * tail
    return encode()


def cli(raw):
    return next(wire.cli_frames([raw]))


class WireParseParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with switches("auto"):
            cls.wheel = _native.probe()
        cls.backends = ("0", "auto", "1") if cls.wheel is not None else ("0", "auto")
        cls.modes = [(mode, shadow) for mode in cls.backends for shadow in ("0", "1")]
        if os.environ.get("RECURSION_REQUIRE_NATIVE") == "1" and cls.wheel is None:
            raise AssertionError("A matching native wheel is required")

    def refused(self, fn, raw, **kwargs):
        with self.assertRaises(wire.WireAdmissionError) as raised:
            fn(raw, **kwargs)
        self.assertEqual(raised.exception.code, wire.E_WIRE_ADMISSION)
        return raised.exception

    def test_frame_sizes_and_entrypoints(self):
        for size in (4096, 32768, wire.MAX_FRAME_BYTES):
            raw = frame(size)
            self.assertEqual(len(raw), size)
            expected = effects.read_json_strict(raw.decode())
            for mode in self.modes:
                with self.subTest(size=size, mode=mode), switches(*mode):
                    for data in (raw, bytearray(raw), raw.decode()):
                        self.assertEqual(wire._decode_frame(data), expected)
                        self.assertEqual(cli(data), expected)
                        if type(data) is str:
                            self.refused(wire.admit_wire_frame, data)
                        else:
                            self.assertEqual(wire.admit_wire_frame(data), expected)

    def test_json_refusals(self):
        prefix = b'{"schema":"csl.effect-card/v1","value":'
        values = (b'{"x":1,"x":2}', b'"\xff"', b'"\\ud800"', b'{"\\udfff":0}', b'NaN',
                  b'Infinity', b'-Infinity', b'[' * 65 + b'0' + b']' * 65, b'9007199254740992',
                  b'1e20', b'9007199254740992.0', b'9007199254740992.5', b'-1E20',
                  # Binary64 rounds this halfway case to 2**53, outside the safe range.
                  b'9007199254740991.5', b'[{"child":[1e20]}]')
        cases = [prefix + value + b'}' for value in values]
        cases.append(b"\xef\xbb\xbf" + prefix + b'0}')
        for mode in self.modes:
            with switches(*mode):
                for raw in cases:
                    with self.subTest(mode=mode, raw=raw):
                        data = raw.ljust(4096)
                        self.refused(wire._decode_frame, data)
                        self.refused(cli, bytearray(data))
                        self.refused(wire.admit_wire_frame, data)
                self.refused(wire._decode_frame, '"\ud800"')

    def test_exact_type_and_byte_limits(self):
        class Text(str):
            pass

        class Blob(bytes):
            pass

        good = frame(4096)
        for mode in self.modes:
            with self.subTest(mode=mode), switches(*mode):
                for data in (b"", "", bytearray(), Text(good.decode()), Blob(good), memoryview(good),
                             good.ljust(wire.MAX_FRAME_BYTES + 1)):
                    for fn in (wire._decode_frame, cli):
                        self.assertEqual(self.refused(fn, data).detail, "invalid frame size")
                    detail = "unknown schema" if type(data) is str else "invalid frame size"
                    self.assertEqual(self.refused(wire.admit_wire_frame, data).detail, detail)
                for fn in (wire._decode_frame, wire.admit_wire_frame):
                    self.assertEqual(fn(good, max_bytes=4096), json.loads(good))
                    self.refused(fn, good, max_bytes=4095)
                self.refused(wire._decode_frame, '"\u00e9"', max_bytes=3)

    def test_number_values_and_types(self):
        raw = b'[4503599627370495.5,0.25,-3.14,1.0,-0.0,9007199254740991.0]'.ljust(4096)
        expected = [4503599627370495.5, 0.25, -3.14, 1, 0, effects.MAX_INT]
        for mode in self.modes:
            with self.subTest(mode=mode), switches(*mode):
                result = wire._decode_frame(raw)
                self.assertEqual(result, expected)
                self.assertEqual(list(map(type, result)), list(map(type, expected)))

    def test_dispatch_thresholds_and_fallback(self):
        raw = b'{"x":1}'
        with patch.object(nd, "_native_or_none", return_value=None) as select, \
                patch.object(effects, "read_json_strict", wraps=effects.read_json_strict) as read:
            with switches(" 0 "):
                wire._decode_frame(raw.ljust(4096))
            with switches("auto"), patch.dict(sys.modules, csl_recursion_native=None):
                wire._decode_frame(raw.ljust(4095))
                wire._decode_frame(raw.ljust(4096), wire.MAX_FRAME_BYTES + 1)
                select.assert_not_called()
                wire._decode_frame(raw.ljust(4096))
                select.assert_called_once_with("jcs_parse_strict", "auto", "auto")
            with switches("auto"), patch.dict(sys.modules, csl_recursion_native=object()):
                wire._decode_frame(raw.ljust(511))
                self.assertEqual(select.call_count, 1)
                wire._decode_frame(raw.ljust(512))
                self.assertEqual(select.call_count, 2)
            self.assertEqual(read.call_count, 6)

    def test_missing_operation_uses_wire_reader(self):
        raw = frame(4096)
        with switches("auto"), patch.object(nd, "_native_or_none", return_value=nd._parse_strict), \
                patch.object(effects, "read_json_strict", wraps=effects.read_json_strict) as read:
            self.assertEqual(wire.admit_wire_frame(raw), json.loads(raw))
            read.assert_called_once_with(raw.decode())

    def test_native_call_and_numeric_guard(self):
        parse = Mock(return_value=[1])
        with switches(" 1 "), patch.object(nd, "_native_or_none", return_value=parse), \
                patch.object(native_wire, "_has_integral_float",
                             wraps=native_wire._has_integral_float) as scan:
            self.assertEqual(wire._decode_frame(b"[1]", 3), [1])
            parse.assert_called_once_with(b"[1]", profile=nd.RFC, max_bytes=3)
            scan.assert_not_called()
            for raw in (b"[1e20]", b"[1E20]", b"[9007199254740992.0]"):
                parse.return_value = [{"x": [1e20]}]
                self.refused(wire._decode_frame, raw)
            self.assertEqual(scan.call_count, 3)

    def test_jcs_errors_retry_and_fail_closed(self):
        for exc in (nd.NativeDispatchError("E_JCS_SYNTAX"), ValueError("E_JCS_SYNTAX: JSON input")):
            with switches("1"), patch.object(nd, "_native_or_none", return_value=Mock(side_effect=exc)), \
                    patch.object(effects, "read_json_strict", wraps=effects.read_json_strict) as read:
                err = self.refused(wire._decode_frame, b'{"a":1,"a":2}')
                self.assertEqual(err.__cause__.code, "duplicate_key")
                self.assertIs(self.refused(wire._decode_frame, b"{}").__cause__, exc)
                self.assertEqual(read.call_count, 2)

    def test_runtime_faults_propagate(self):
        for code in ("E_NATIVE_SHADOW_DIVERGENCE", "E_NATIVE_REQUIRED", "E_FT_GIL_REENABLED",
                     "E_NATIVE_FORK_POISONED"):
            fault = nd.NativeDispatchError(code)
            for options in (dict(side_effect=fault), dict(return_value=Mock(side_effect=fault))):
                with switches("1"), patch.object(nd, "_native_or_none", **options):
                    with self.assertRaises(nd.NativeDispatchError) as caught:
                        wire._decode_frame(b"{}")
                    self.assertIs(caught.exception, fault)

    def test_real_backend_selection(self):
        with switches("auto"):
            if self.wheel is None:
                self.assertIsNone(native_wire._native_frame_parser(4096, 4096))
                with switches("1"), self.assertRaises(nd.NativeDispatchError) as caught:
                    wire._decode_frame(b"{}")
                self.assertEqual(caught.exception.code, "E_NATIVE_REQUIRED")
            else:
                with patch.object(self.wheel, "jcs_parse_strict", wraps=self.wheel.jcs_parse_strict) as parse:
                    raw = frame(4096)
                    self.assertEqual(wire.admit_wire_frame(raw), json.loads(raw))
                    parse.assert_called_once_with(raw, profile=nd.RFC, max_bytes=wire.MAX_FRAME_BYTES)

    def test_cold_import(self):
        core = Path(__file__).resolve().parents[3]
        script = """
import sys
sys.path.insert(0, sys.argv[1])
import recursion_core.fleet.wire_admission
import recursion_core.fleet._wire_admission_native
assert 'csl_recursion_native' not in sys.modules
assert 'recursion_core.plugin_security._native_dispatch' not in sys.modules
"""
        flags = ["-X", "gil=0"] if _native.free_threaded_build() else []
        subprocess.run([sys.executable, "-I", "-S", "-B", *flags, "-W", "error::RuntimeWarning",
                        "-c", script, str(core)], check=True, timeout=30)

    def test_four_threads(self):
        start = threading.Barrier(4)

        def decode(i):
            raw = frame(32768).replace(b'"17"', f'"1{i}"'.encode())
            expected = json.loads(raw)
            start.wait(timeout=15)
            for _ in range(64):
                self.assertEqual(wire._decode_frame(raw), expected)
                self.refused(wire._decode_frame, b'{"n":1e20}'.ljust(4096))

        with switches("1" if self.wheel else "auto"), ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(decode, range(4)))
        if _native.free_threaded_build():
            self.assertFalse(sys._is_gil_enabled())

    def test_medians(self):
        measure = os.environ.get("RECURSION_NATIVE_BENCH") == "1"
        if measure:
            self.assertIsNotNone(self.wheel)
        for ascii_only in (False, True):
            for size in (4096, 32768):
                raw = frame(size, ascii_only)
                expected = json.loads(raw)
                for fn in (wire._decode_frame, wire.admit_wire_frame):
                    times = []
                    for mode in self.backends:
                        with switches(mode):
                            self.assertEqual(fn(raw), expected)
                            if measure:
                                samples = timeit.repeat(lambda: fn(raw), number=300, repeat=9)
                                times.append(median(samples) * 1e6 / 300)
                    if not measure:
                        continue
                    pure, auto, strict = times
                    print(f"{_native.build_tag()} {fn.__name__} {size} {ascii_only=} median us "
                          f"0={pure:.3f} auto={auto:.3f} ({pure/auto:.2f}x) 1={strict:.3f} ({pure/strict:.2f}x)")


class WireSourceBudget(unittest.TestCase):
    """The line budgets and byte hygiene of .github/workflows/wave3a-w31c-fleet.yml."""

    LIMITS = {
        "fleet/__init__.py": 120,
        "fleet/wire_admission.py": 450,
        "fleet/quota_broker.py": 450,
        "fleet/blackboard.py": 450,
        "fleet/taint_airlock.py": 450,
        "fleet/arbitration.py": 400,
        "routes/acp_adapter.py": 400,
        "routes/local_serving_guard.py": 300,
    }

    @staticmethod
    def code(raw):
        return sum(bool(line.strip()) and not line.lstrip().startswith(b"#") for line in raw.splitlines())

    def test_code_lines_and_source_hygiene(self):
        package, helper = Path(wire.__file__).resolve().parents[1], "fleet/_wire_admission_native.py"
        counts = {}
        for name in (*self.LIMITS, helper):
            # A Windows checkout may use CRLF. The workflow reads LF.
            raw = (package / name).read_bytes().replace(b"\r\n", b"\n")
            lines = raw.splitlines()
            if name != helper:
                counts[name] = self.code(raw)
            with self.subTest(name=name):
                self.assertLessEqual(len(lines), 95 if name == helper else 800)
                self.assertLessEqual(counts.get(name, 0), self.LIMITS.get(name, 0))
                self.assertTrue(raw.isascii())
                self.assertNotIn(b"\r", raw)
                self.assertTrue(raw.endswith(b"\n") and not raw.endswith(b"\n\n"))
                self.assertEqual([line for line in lines if line.rstrip() != line], [])
        with self.subTest("combined"):
            self.assertLessEqual(sum(counts.values()), 2400, counts)
        with self.subTest("headroom under the combined cap"):
            self.assertLessEqual(counts["fleet/wire_admission.py"], 430)


if __name__ == "__main__":
    unittest.main()
