"""The native RFC 8785 codec behind approvals.effects gives the Python rules' value, bytes and refusal code.

An in-memory backend stands in for the wheel, so every native branch runs everywhere. It is as lenient as
the wheel: an integral float out of range is returned as a float, 1.0 is written 1 and a tuple as a list.
Where the wheel is installed, the same contracts are held to it as well.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import types
import unittest
from contextlib import contextmanager
from itertools import product
from pathlib import Path
from unittest.mock import Mock, patch

from recursion_core import _native
from recursion_core.approvals import effects
from recursion_core.plugin_security import _native_dispatch as nd

CAP, LIMIT, PAD = effects.CALL_MAX, 2**53 - 1, "p" * 1100
RANGE = "integer_out_of_range"
MODES = (("auto", "0"), ("1", "0"), ("1", "1"))
PARSE, WRITE = "jcs_parse_strict", "jcs_canonicalize"
REFERENCE = {PARSE: nd._parse_strict, WRITE: nd._canonicalize}
with patch.dict(os.environ, RECURSION_NATIVE="auto"):
    WHEEL = _native.probe()
SOURCES = [REFERENCE] + ([{name: getattr(WHEEL, name) for name in REFERENCE}] if WHEEL is not None else [])


def backend(calls=None, source=REFERENCE, **replaced):
    """A module the dispatcher admits. Calls are recorded by name; ``replaced`` swaps an operation."""
    module = types.ModuleType(_native.MODULE)
    module.BUILD_TAG = _native.build_tag()
    module.NATIVE_VERSION = f"csl-native/{nd._effective_root_version()}/{module.BUILD_TAG}"
    for name, op in {**source, **replaced}.items():
        def run(data, _name=name, _op=op, **options):
            if calls is not None:
                calls.append(_name)
            return _op(data, **options)
        setattr(module, name, run)
    return module


@contextmanager
def native(module, mode="1", shadow="0"):
    with (patch.multiple(nd, _CACHE=(None,) * 4, _DIAGNOSTICS={}, _SHADOW_DISABLED=False, _GIL_REENABLED=False,
                         _GIL_LATCH_FN=None, _LAST_SHADOW_DIVERGENCE=None),
          patch.dict(sys.modules, {_native.MODULE: module}),
          patch.dict(os.environ, RECURSION_NATIVE=mode, RECURSION_NATIVE_SHADOW=shadow)):
        yield


def outcome(fn, *args):
    try:
        return repr(fn(*args))  # repr: 1 and 1.0 differ, and so does the order of members
    except effects.EffectRefused as refused:
        return refused.code


def call_of(value, tool="T"):
    return {"cwd": None, "input": {"v": value}, "tool": tool}


def effect_of(value):
    return {"kind": "engine_tool", "engine": "codex", "session_id": None, "run_id": "run-1", **call_of(value)}


def to_bytes(value):
    return effects._effect_bytes("rfc8785/v1", value)


def nested(levels, leaf="1"):
    return "[" * levels + leaf + "]" * levels


class NativeJcsTests(unittest.TestCase):
    def agree(self, fn, value, expected=None, used=True):
        """``fn(value)`` ends the same with the backend off, on, required and shadowed."""
        with patch.dict(os.environ, RECURSION_NATIVE="0"):
            pure = outcome(fn, value)
        if expected is not None:
            self.assertEqual(pure, expected)
        for source, (mode, shadow) in product(SOURCES, MODES):
            calls = []
            with self.subTest(mode=mode, shadow=shadow), native(backend(calls, source), mode, shadow):
                self.assertEqual(outcome(fn, value), pure)
                self.assertEqual(bool(calls), used)
        return pure

    def test_the_backend_is_as_lenient_as_the_wheel(self):
        for source in SOURCES:
            for token in (b"1e20", b"-1e20", b"9007199254740992.0", b"9007199254740992.5", b"9007199254740991.5"):
                self.assertIs(type(source[PARSE](token)), float)
            self.assertEqual(source[WRITE]([1.0, -0.0, (2,)]), b"[1,0,[2]]")

    def test_numbers_are_read_in_the_bound_form(self):
        cases = {"1.0": 1, "-0.0": 0, "-0": 0, "1E3": 1000, "1e-400": 0, "1.5": 1.5, "9007199254740991.0": LIMIT,
                 "9007199254740991.4": LIMIT, "-9007199254740991": -LIMIT, "1e20": RANGE, "-1e20": RANGE,
                 "9007199254740992": RANGE, "9007199254740992.0": RANGE, "9007199254740992.5": RANGE,
                 "9007199254740991.5": RANGE, "1e400": RANGE, "NaN": "not_a_number", "-Infinity": "not_a_number"}
        for token, bound in cases.items():
            for shape in ("%s", "[0,[%s]]", '{"k":[{"n":%s}]}'):
                with self.subTest(token=token, shape=shape):
                    text = '{"pad":"%s","v":%s}' % (PAD, shape % token)
                    held = bound if type(bound) is str else repr({"pad": PAD, "v": json.loads(shape % bound)})
                    self.agree(effects.read_json_strict, text, held)
                    self.agree(lambda raw: effects.read_call("T", raw, None)["input"], text, held)

    def test_refusals_keep_their_code_and_precedence(self):
        for body, code in (
            ('{"a":1,"a":2}', "duplicate_key"), (r'{"a":1,"\u0061":2}', "duplicate_key"),
            (r'"\ud800"', "lone_surrogate"), (r'{"\udfff":1}', "lone_surrogate"), ("[1,]", "not_json"),
            ('"\x01"', "not_json"), ("01", "not_json"), (r'["\ud800",1e20]', RANGE), ("[1e20,NaN]", RANGE),
            ("[NaN,1e20]", "not_a_number"), ('[1e20,{"a":1,"a":2}]', RANGE), ("[1e20,", RANGE),
            (nested(65), "too_deep"), (nested(66, ""), "too_deep"), (nested(5000), "too_deep"),
        ):
            with self.subTest(body=body[:40]):
                self.agree(effects.read_json_strict, '["%s",%s]' % (PAD, body), code)
        self.agree(effects.read_json_strict, "\ufeff" + json.dumps(PAD), "not_json")
        self.agree(effects.read_json_strict, '["%s","\ud800"]' % PAD, "lone_surrogate", used=False)
        self.agree(effects.read_json_strict, '["%s","\ud800",1e20]' % PAD, RANGE, used=False)

    def test_depth_64_is_taken_and_65_is_not(self):
        value = json.loads(nested(62))  # the call and its input are the two levels around it
        self.assertNotEqual(self.agree(to_bytes, call_of(value)), "too_deep")
        self.agree(to_bytes, call_of([value]), "too_deep", used=False)
        self.agree(effects.check_call, call_of(value), "None")
        self.agree(effects.check_call, call_of([value]), "too_deep", used=False)
        pad = " " * 1100
        self.agree(effects.read_json_strict, pad + nested(64), repr(json.loads(nested(64))))
        self.agree(effects.read_json_strict, pad + nested(65), "too_deep")
        cycle = []
        cycle += [cycle, cycle]
        self.agree(to_bytes, call_of(cycle), "too_deep", used=False)

    def test_what_the_wheel_would_rewrite_is_refused_before_it_is_called(self):
        for value, code in ((1.0, "not_normalised"), (-0.0, "not_normalised"), (float(LIMIT), "not_normalised"),
                            (1e20, RANGE), (-1e20, RANGE), (2.0**53, RANGE), ([1.0, 1e20], RANGE),
                            ([1.0, "\ud800"], "lone_surrogate"), ((), "not_a_json_value"),
                            ([1, (2,)], "not_a_json_value"), ([1.0, (2,)], "not_a_json_value")):
            for held in (value, [0.5, {"k": [value]}]):
                with self.subTest(value=held):
                    self.agree(to_bytes, call_of(held), code, used=False)
                    self.agree(effects.check_call, call_of(held), code, used=False)

    def test_what_the_wheel_refuses_keeps_its_python_code(self):
        class Text(str):
            pass

        for value, code in ((float("nan"), "number_out_of_range"), (float("-inf"), "number_out_of_range"),
                            (LIMIT + 1, RANGE), (-LIMIT - 1, RANGE), ("\udfff", "lone_surrogate"),
                            ({"\ud800": 1}, "lone_surrogate"), ({1: 2}, "not_a_json_value"),
                            ({Text("k"): 2}, "not_a_json_value"), (Text("x"), "not_a_json_value"),
                            (b"x", "not_a_json_value"), ([{2}], "not_a_json_value")):
            with self.subTest(value=repr(value)):
                self.agree(to_bytes, call_of(value), code)
                self.agree(effects.check_call, call_of(value), code)

    def test_bytes_digest_and_utf16_member_order(self):
        value = {"\ue000": 0.5, "\U00010000": [5e-324, 1e-7, LIMIT, None, True], "a": '\x7f\x1f\t"\\/\u2028', "": {}}
        raw = eval(self.agree(to_bytes, call_of(value)))  # the repr of the bytes
        self.assertLess(raw.index("\U00010000".encode()), raw.index("\ue000".encode()))
        self.assertEqual(json.loads(raw), call_of(value))
        self.agree(lambda effect: effects.bind("engine_tool", effect), effect_of(value))  # every field is in its repr

    def test_the_cap_is_on_the_call_and_not_on_the_codec(self):
        room = CAP - len(to_bytes(call_of("")))
        for text in ("x" * room, "\u00e9" * (room // 2) + "x" * (room % 2), '"' * (room // 2) + "x" * (room % 2)):
            self.agree(effects.check_call, call_of(text), "None")
            self.agree(effects.check_call, call_of(text + "x"), "too_large")
            self.agree(lambda value: len(to_bytes(value)), call_of(text + "x"), str(CAP + 1))
        self.agree(lambda effect: effects.bind("engine_tool", effect), effect_of("x" * CAP), "too_large")
        exact = json.dumps("x" * (CAP - 2))
        self.agree(lambda text: len(effects.read_json_strict(text)), exact, str(CAP - 2))
        self.agree(lambda text: effects.read_call("T", text, None), exact + " ", "too_large", used=False)
        for text in (exact + " ", json.dumps("\u00e9" * (CAP // 2), ensure_ascii=False)):  # the reader has no cap
            self.agree(lambda text: len(effects.read_json_strict(text)), text, str(len(json.loads(text))), used=False)

    def test_replaced_python_functions_are_used(self):
        class Text(str):
            pass

        calls, text = [], json.dumps({"v": PAD})
        with native(backend(calls)):
            with patch.object(effects, "text_of", return_value='"patched"') as writer:
                self.assertEqual(to_bytes(call_of(1)), b'"patched"')
                effects.check_call(call_of(1))
                self.assertEqual(writer.call_count, 2)
            with patch.object(json, "loads", return_value=[7]):
                self.assertEqual(effects.read_json_strict(text), [7])
            self.assertEqual(effects.read_json_strict(Text(text)), {"v": PAD})
            effects.text_of(call_of(PAD))
            effects.text_of(call_of(PAD), display=True)
            self.assertEqual(calls, [])
            with patch.object(effects, "read_json_strict", wraps=effects.read_json_strict) as reader:
                self.assertEqual(effects.read_call("T", text, None), call_of(PAD))
            reader.assert_called_once_with(text)
            self.assertEqual(calls, [PARSE, WRITE])

    def test_shadow_compares_once_and_does_not_recurse(self):
        calls, raw = [], b'{"cwd":null,"input":{"v":[1,2]},"tool":"T"}'
        with native(backend(calls, **{WRITE: lambda value, **_: raw}), shadow="1"), \
                patch.object(effects, "text_of", wraps=effects.text_of) as oracle, \
                patch.object(effects, "_ORIG_TEXT_OF", effects.text_of):
            self.assertEqual(to_bytes(call_of([1, 2])), raw)
            self.assertEqual(calls, [WRITE])
            self.assertEqual(sum(each.args == (call_of([1, 2]),) for each in oracle.call_args_list), 1)

    def test_native_faults_are_not_refusals(self):
        text, paths = json.dumps([PAD]), (to_bytes, effects.check_call)
        for code in ("E_NATIVE_REQUIRED", "E_NATIVE_SHADOW_DIVERGENCE", "E_FT_GIL_REENABLED", "E_NATIVE_FORK_POISONED"):
            fault = Mock(side_effect=nd.NativeDispatchError(code))
            with self.subTest(code=code), native(backend(**{PARSE: fault, WRITE: fault})):
                self.faults(code, effects.read_json_strict, text)
                for path in paths:
                    self.faults(code, path, call_of(1))
        with native(None):
            self.faults("E_NATIVE_REQUIRED", effects.read_json_strict, text)
            self.faults("E_NATIVE_REQUIRED", to_bytes, call_of(1))
        fault = nd.NativeDispatchError(nd.E_FT_GIL_REENABLED)
        with native(backend()), patch.object(nd, "_gil_guard", side_effect=fault):
            self.faults(nd.E_FT_GIL_REENABLED, effects.read_json_strict, text)
            self.faults(nd.E_FT_GIL_REENABLED, effects.check_call, call_of(1))
        with native(backend(**{PARSE: lambda raw, **_: [1], WRITE: lambda value, **_: b"{}"}), shadow="1"):
            self.faults(nd.E_NATIVE_SHADOW_DIVERGENCE, effects.read_json_strict, text)
            nd._SHADOW_DISABLED, nd._CACHE = False, (None,) * 4
            self.faults(nd.E_NATIVE_SHADOW_DIVERGENCE, to_bytes, call_of(1))
        with native(backend(**{PARSE: Mock(side_effect=MemoryError)})), self.assertRaises(MemoryError):
            effects.read_json_strict(text)

    def faults(self, code, fn, value):
        with self.assertRaises(nd.NativeDispatchError) as caught:
            fn(value)
        self.assertEqual(caught.exception.code, code)

    def test_a_native_refusal_alone(self):
        refuse = Mock(side_effect=nd.NativeDispatchError("E_JCS_SIZE"))
        with native(backend(**{PARSE: refuse, WRITE: refuse})):
            self.assertEqual(outcome(effects.read_json_strict, json.dumps([PAD])), "not_json")  # fails closed
            self.assertEqual(to_bytes(call_of(1)), b'{"cwd":null,"input":{"v":1},"tool":"T"}')  # the codec's cap only
        with native(backend(**{WRITE: lambda value, **_: bytearray(b"{}")})):
            self.assertEqual(to_bytes(call_of(1)), b'{"cwd":null,"input":{"v":1},"tool":"T"}')

    def test_when_the_backend_is_asked_for(self):
        def asked(mode, loaded, fn, value):
            with native(backend() if loaded else None, mode), \
                    patch.object(effects, "_native_jcs_op", return_value=None) as op:
                fn(value)
                return op.called

        read = effects.read_json_strict  # also reads WebAuthn client data, which mesh keeps off the codec below 256
        self.assertFalse(asked("1", True, read, '"' + "x" * 253 + '"'))
        for mode, loaded, size, expected in (
                ("auto", False, 1023, False), ("auto", False, 1024, True), ("auto", True, 255, False),
                ("auto", True, 256, True), ("1", False, 256, True), ("0", True, 2048, False), (" 0", True, 512, False)):
            with self.subTest(mode=mode, loaded=loaded, size=size):
                self.assertIs(asked(mode, loaded, read, '"' + "x" * (size - 2) + '"'), expected)
                if size != 255:  # no float byte or size floor gates the writer once the backend is loaded
                    large = "x" * (512 if size >= 1024 else 8)
                    self.assertIs(asked(mode, loaded, to_bytes, call_of(large)), expected)

    def test_import_and_small_calls_load_no_dispatcher(self):
        script = """
import sys
sys.path.insert(0, sys.argv[1])
from recursion_core.approvals import effects
NAMES = {'recursion_core.plugin_security._native_dispatch', 'csl_recursion_native'}
assert not NAMES & sys.modules.keys()
call = effects.read_call('T', '{"a": 1.0}', None)
assert effects._effect_bytes('rfc8785/v1', call) == b'{"cwd":null,"input":{"a":1},"tool":"T"}'
assert not NAMES & sys.modules.keys()
if sys.argv[2] == '0':
    effects.read_call('T', '{"a": "' + 'x' * 9000 + '"}', None)
    assert not NAMES & sys.modules.keys()
"""
        gil = ["-X", "gil=0"] if _native.free_threaded_build() else []
        for mode in ("auto", "0"):
            argv = [sys.executable, "-I", "-B", *gil, "-c", script, str(Path(__file__).resolve().parents[3]), mode]
            done = subprocess.run(argv, env={**os.environ, "RECURSION_NATIVE": mode}, capture_output=True,
                                  text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_four_threads_read_and_bind(self):
        faults, calls = [], []

        def work(seed, start):
            try:
                start.wait(30)
                for turn in range(40):
                    value = {"seed": seed, "turn": turn, "w": [0.5, "\U00010000" * 300], "pad": PAD}
                    call = effects.read_call("T", json.dumps({"v": value}), None)
                    bound = effects.bind("engine_tool", {**effect_of(0), **call})
                    if call != call_of(value) or json.loads(bound.canonical) != effect_of(value):
                        raise AssertionError((seed, turn))
            except BaseException as exc:  # noqa: BLE001 - reported by the main thread
                faults.append(exc)

        for source in SOURCES:
            calls.clear()
            start = threading.Barrier(4)
            threads = [threading.Thread(target=work, args=(seed, start), daemon=True) for seed in range(4)]
            with native(backend(calls, source)):
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(60)
            self.assertEqual(faults, [])
            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertEqual((calls.count(PARSE), calls.count(WRITE)), (160, 480))  # the read, the bind, its lines


@unittest.skipIf(WHEEL is None, "speed needs csl_recursion_native built for this interpreter")
class InstalledWheelSpeedTests(unittest.TestCase):
    def test_speed_on_32_kib(self):
        value = {"v": [{"path": "src/m%d.py" % i, "line": i, "ok": True, "old": "abc"} for i in range(620)]}
        text, call = json.dumps(value), {"cwd": None, "input": value, "tool": "T"}

        def timed(run):
            start = time.perf_counter()
            run()
            return time.perf_counter() - start

        for run in (lambda: effects.read_call("T", text, None), lambda: to_bytes(call)):
            best = {}
            for mode in ("0", "1"):
                with native(WHEEL, mode):
                    best[mode] = min(timed(run) for _ in range(40))
            print("32 KiB native speedup: %.1fx" % (best["0"] / best["1"]), file=sys.stderr)
            self.assertLess(best["1"], best["0"])  # the ratio is printed and not held: shared runners are noisy


if __name__ == "__main__":
    unittest.main()
