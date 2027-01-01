"""Effect-card integer profile, backend selection and encoding space bounds."""

import hashlib
import os
import subprocess
import sys
import tracemalloc
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core import _native
from recursion_core.approvals import effect_card as card
from recursion_core.plugin_security import _native_dispatch as dispatch

SCHEMA = "E_CARD_SCHEMA_VIOLATION"
RANGE = "E_CARD_INT_RANGE"
LIMIT = 9007199254740991


def switches(mode):
    return patch.dict(os.environ, RECURSION_NATIVE=mode, RECURSION_NATIVE_SHADOW="0")


class CardEncodingTests(unittest.TestCase):
    def refused(self, code, fn, value, detail=""):
        with self.assertRaises(card.EffectCardError) as caught:
            fn(value)
        self.assertEqual((caught.exception.code, caught.exception.detail), (code, detail))

    def test_utf16_order_escapes_and_signed_integer_limits(self):
        data = {"\ue000": 0, "\U00010000": {"\uffff": 1, "\U0001f600": 2},
                "s": '\x7f\x1f\t"\\\u2028', "a": [None, False, True, -LIMIT, LIMIT]}
        expected = (b'{"a":[null,false,true,-9007199254740991,9007199254740991],'
                    b'"s":"\x7f\\u001f\\t\\"\\\\\xe2\x80\xa8",'
                    b'"\xf0\x90\x80\x80":{"\xf0\x9f\x98\x80":2,"\xef\xbf\xbf":1},"\xee\x80\x80":0}')
        self.assertEqual(card.jcs_bytes(data), expected)
        self.assertEqual(card._digest(data), "sha256:" + hashlib.sha256(expected).hexdigest())
        self.assertEqual(card.parse_strict_jcs(expected), data)

    def test_card_profile_precedes_wider_native_profile(self):
        class Number(int):
            pass

        class Key(str):
            pass

        cycle = []
        cycle.append(cycle)
        with switches("auto"), patch.object(dispatch, "impl", side_effect=AssertionError):
            for value in (1.0, -0.0, float("nan"), (), [("x",)], Number(1), {Key("x"): 1}, cycle,
                          {"z": 0.5, "a": LIMIT + 1}, {0: LIMIT + 1}):
                self.refused(SCHEMA, card.jcs_bytes, value)
            for value in (-LIMIT - 1, 1 << 200, {"z": LIMIT + 1, "a": 0.5}, ["\udfff", LIMIT + 1]):
                self.refused(RANGE, card.jcs_bytes, value)

    def test_depth_and_output_limits_are_independent(self):
        value = 1
        for _ in range(64):
            value = [value]
        self.assertEqual(card.jcs_bytes(value), b"[" * 64 + b"1" + b"]" * 64)
        self.refused(SCHEMA, card.jcs_bytes, [value])
        for bad in ({"\udfff": 1}, {"a": ["\ud800"]}):
            self.refused(SCHEMA, card.jcs_bytes, bad)
        text = "x" * card.CALL_MAX
        expected = b'{"k":"' + text.encode() + b'"}'
        self.assertEqual(card.jcs_bytes({"k": text}), expected)
        self.refused(SCHEMA, card.parse_strict_jcs, expected)

    def test_float_detection_after_strict_reader(self):
        parse = card.parse_strict_jcs
        self.assertEqual(parse(b'{"k":"1e2, 0.1 1E+3","n":-0}'), {"k": "1e2, 0.1 1E+3", "n": 0})
        for raw in (b'{"n":-0.0}', b'{"n":[1e+2 ,0]}', b'{"n":1.0E-999\r\n}', b"1.5"):
            self.refused(SCHEMA, parse, raw, "float")
        self.refused("E_CARD_DUP_KEY", parse, br'{"k":1.0,"\u006b":0}')
        self.refused(RANGE, parse, b'{"k":1.0,"k":9007199254740992}')
        self.refused(RANGE, parse, b'{"k":-9007199254740992.0}')
        self.refused(SCHEMA, parse, br'{"a":1e0,"b":"\ud800"}')

    def test_no_eager_dispatch_and_zero_never_imports_it(self):
        script = (
            "import sys\n"
            "from recursion_core.approvals import effect_card as card\n"
            "card.jcs_bytes({'k': 1})\n"
            "print(sorted({'csl_recursion_native','recursion_core.plugin_security._native_dispatch',"
            "'cryptography'} & sys.modules.keys()))"
        )
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[3]), RECURSION_NATIVE="0")
        run = subprocess.run([sys.executable, "-S", "-B", "-c", script], env=env,
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.strip(), "[]")

    def test_live_dispatch_switch_and_replaced_operation(self):
        data = {"x": [1, 2]}
        raw = b'{"x":[1,2]}'
        first, second = Mock(return_value=raw), Mock(return_value=raw)
        wheel = SimpleNamespace(jcs_canonicalize=first)
        with switches("auto"), patch.object(_native, "probe", return_value=wheel):
            self.assertEqual(card._digest(data), "sha256:" + hashlib.sha256(raw).hexdigest())
            first.assert_called_once_with(data, profile="rfc8785/v1")
            wheel.jcs_canonicalize = second
            with switches(" 0 "), patch.object(dispatch, "impl", side_effect=AssertionError):
                self.assertEqual(card.jcs_bytes(data), raw)
            second.assert_not_called()
            self.assertEqual(card.jcs_bytes(data), raw)
            second.assert_called_once_with(data, profile="rfc8785/v1")

    def test_dispatch_cannot_reread_mutated_inputs(self):
        child = [1]
        data = {"k": [child, child]}

        def encode(snapshot, *, profile):
            child.append(1.0)
            self.assertEqual(snapshot, {"k": [[1], [1]]})
            return b'{"k":[[1],[1]]}'

        with switches("auto"), patch.object(dispatch, "impl", return_value=encode) as select:
            self.assertEqual(card.jcs_bytes(data), b'{"k":[[1],[1]]}')
            select.assert_called_once_with("jcs_canonicalize")
        self.refused(SCHEMA, card.jcs_bytes, data)

    def test_missing_wheel_and_dispatch_failures(self):
        with switches("auto"), patch.object(_native, "probe", return_value=None):
            self.assertEqual(card.jcs_bytes({"b": 1, "a": 2}), b'{"a":2,"b":1}')
        with switches("auto"), patch.object(dispatch, "impl") as select:
            op = select.return_value
            op.side_effect = dispatch.NativeDispatchError("E_JCS_SIZE")
            self.assertEqual(card.jcs_bytes([1]), b"[1]")
            op.side_effect = dispatch.NativeDispatchError(dispatch.E_NATIVE_SHADOW_DIVERGENCE)
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                card.jcs_bytes([1])
            self.assertEqual(caught.exception.code, dispatch.E_NATIVE_SHADOW_DIVERGENCE)
            op.side_effect, op.return_value = None, bytearray(b"[1]")
            self.refused(SCHEMA, card.jcs_bytes, [1])

    def test_original_validation_and_encoder_hooks(self):
        with switches("auto"), patch.object(dispatch, "impl", side_effect=AssertionError):
            with patch.object(card, "_value", side_effect=card.EffectCardError("custom")):
                self.refused("custom", card.jcs_bytes, {"x": 1})
            with patch.object(card, "text_of", return_value='"patched"') as encoder:
                self.assertEqual(card.jcs_bytes([1]), b'"patched"')
                self.refused(RANGE, card.jcs_bytes, [LIMIT + 1])
                encoder.assert_called_once_with([1])
            with patch.object(card, "text_of", side_effect=card.EffectRefused("bad")):
                self.refused(SCHEMA, card.jcs_bytes, {})

    def test_integer_array_peak_does_not_retain_one_string_per_number(self):
        values = list(range(8192))
        expected = b"[" + b",".join(str(i).encode() for i in values) + b"]"
        with patch.dict(os.environ, RECURSION_NATIVE_SHADOW="0"):
            self.assertEqual(card.jcs_bytes(values), expected)
            started = not tracemalloc.is_tracing()
            if started:
                tracemalloc.start()
            try:
                tracemalloc.reset_peak()
                before = tracemalloc.get_traced_memory()[0]
                raw = card.jcs_bytes(values)
                peak = tracemalloc.get_traced_memory()[1] - before
            finally:
                if started:
                    tracemalloc.stop()
        self.assertEqual(raw, expected)
        self.assertLess(peak, 6 * len(expected))


if __name__ == "__main__":
    unittest.main()
