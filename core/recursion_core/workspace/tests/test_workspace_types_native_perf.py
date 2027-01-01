"""Workspace wire bytes, refusal ordering and temporary allocation limits."""

import hashlib
import json
import os
import subprocess
import sys
import tracemalloc
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.workspace import _types as wt


def reference(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def peak_bytes(fn):
    fn()
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        start = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        fn()
        return tracemalloc.get_traced_memory()[1] - start
    finally:
        if not tracing:
            tracemalloc.stop()


class WorkspaceWireTests(unittest.TestCase):
    def test_import_and_disabled_encoding_are_backend_free(self):
        script = """
import os, sys
sys.path.insert(0, sys.argv[1])
os.environ["RECURSION_NATIVE"] = "1"
from recursion_core.workspace import _types
os.environ["RECURSION_NATIVE"] = "0"
_types.canonical_json(["large"] * 256)
blocked = {"recursion_core.plugin_security._native_dispatch", "recursion_core._native",
           "csl_recursion_native", "cryptography"}
print(sorted(blocked.intersection(sys.modules)))
"""
        gil = ["-X", "gil=0"] if getattr(sys, "_is_gil_enabled", lambda: True)() is False else []
        result = subprocess.run([sys.executable, "-I", "-S", "-B", *gil, "-c", script,
                                 str(Path(wt.__file__).resolve().parents[2])],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "[]")

    def test_wire_profile_and_native_limits(self):
        deep = [None]
        for _ in range(65):
            deep = [deep]
        for item in (
            "\x7f\\u007f\\\x7f", "\ud800", ("\U0001f600", "\udfff"), {"\ue000": 0, "\U00010000": 1},
            [0.0, -0.0, 1.0, 1e-7, 1e22], 2**53, -(2**70), {1: "one"}, deep, "A" * 262144,
            [chr(n) for n in range(128)], {"z": True, "a": None, "\x7f": 2**53 - 1},
        ):
            wrapped = {"records": list(range(64)), "field": item}
            for obj in (item, wrapped):
                self.assertEqual(wt.canonical_json(obj), reference(obj))

    def test_workspace_error_order_is_the_standard_encoders(self):
        cycle = [0] * 64
        cycle.append(cycle)
        for obj in (cycle, {"items": cycle, "a": float("nan")}, {"a": object(), "z": [float("inf")] * 64},
                    {"a": 1, 2: [0] * 64}, [float("-inf"), object()] * 32, [object(), float("nan")] * 32):
            with self.assertRaises((TypeError, ValueError)) as expected:
                reference(obj)
            with self.assertRaises(type(expected.exception)) as actual:
                wt.canonical_json(obj)
            self.assertEqual(actual.exception.args, expected.exception.args)
        for text, reason in (('{"k":1,"k":2}', "duplicate JSON key"),
                             ('{"k":1,"k":1e999}', "non-finite JSON number"),
                             ('[NaN]', "non-finite JSON number")):
            with self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                wt.strict_json(text)

    def test_dispatch_rechecks_switch_probe_and_operation(self):
        from recursion_core import _native
        from recursion_core.plugin_security import _native_dispatch as nd

        obj = ["\x7f"] * 64
        raw = b'[' + b','.join([b'"\x7f"'] * 64) + b']'
        first, second = Mock(return_value=raw), Mock(return_value=raw)
        backend = SimpleNamespace(jcs_canonicalize=first)
        with (patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="0"),
              patch.object(_native, "probe", return_value=backend)):
            self.assertEqual(wt.canonical_json(obj), reference(obj))
            first.assert_called_once_with(obj, profile="csl-cj/v0")
            backend.jcs_canonicalize = second
            os.environ["RECURSION_NATIVE"] = " 0 "
            with patch.object(nd, "impl", side_effect=AssertionError("dispatch while disabled")):
                self.assertEqual(wt.canonical_json(obj), reference(obj))
            second.assert_not_called()
            os.environ["RECURSION_NATIVE"] = "auto"
            self.assertEqual(wt.canonical_json(obj), reference(obj))
            second.assert_called_once_with(obj, profile="csl-cj/v0")
            with patch.object(_native, "probe", return_value=None):
                self.assertEqual(wt.canonical_json(obj), reference(obj))
            self.assertEqual(second.call_count, 1)

    def test_profile_refusal_falls_back_and_admission_errors_propagate(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        obj = [1.0] * 64
        op = Mock(side_effect=nd.NativeDispatchError("E_JCS_FLOAT"))
        with patch.dict(os.environ, RECURSION_NATIVE="auto"), patch.object(nd, "impl", return_value=op) as resolve:
            self.assertEqual(wt.canonical_json(obj), reference(obj))
            resolve.assert_called_once_with("jcs_canonicalize")
            op.assert_called_once_with(obj, profile="csl-cj/v0")
            op.side_effect = nd.NativeDispatchError(nd.E_NATIVE_SHADOW_DIVERGENCE)
            with self.assertRaises(nd.NativeDispatchError) as err:
                wt.canonical_json(obj)
            self.assertEqual(err.exception.code, nd.E_NATIVE_SHADOW_DIVERGENCE)

    def test_exact_types_and_clone_isolation(self):
        class Meta(type):
            __hash__ = type.__hash__

            def __eq__(cls, other):
                raise AssertionError("type equality")

        class Pretender(str, metaclass=Meta):
            def __len__(self):
                raise AssertionError("subclass length")

        obj = {"x": Pretender("ok"), "rows": [("a", 2)] * 64}
        self.assertEqual(wt.canonical_json(obj), reference(obj))
        clone = wt.clone_json_value(obj)
        clone["rows"][0].append(3)
        self.assertEqual(clone["rows"][1], ["a", 2])
        self.assertEqual(obj["rows"][0], ("a", 2))
        self.assertIs(type(clone["x"]), str)
        with self.assertRaisesRegex(ValueError, "not enough values to unpack"):
            wt.EvidenceProvenance(known_contents=(("x",),)).approx_bytes()

    def test_digest_turn_and_redaction_use_exact_wire_bytes(self):
        env = {f"V{i}": "a" * 48 for i in range(80)}
        env["API_TOKEN"] = "test\x7f"
        ambient = wt.AmbientBoundary.create(permissions=("r",), env_boundary=env)
        doc = {"permissions": ["r"], "feature_flags": {}, "env_boundary": env, "target_constraints": {}}
        self.assertEqual(ambient.digest(), hashlib.sha256(reference(doc).encode("ascii")).hexdigest())
        self.assertEqual(ambient.to_dict(redact_env_secrets=True)["env_boundary"]["API_TOKEN"], "<redacted>")
        step = wt.ToolStep(2, "t", "cat", "/a", env, "\U0001f600")
        payload = step.to_turn_payload("r")
        self.assertEqual(payload["args_json"], reference(env))
        self.assertEqual(payload["output_sha256"], hashlib.sha256(b"\xf0\x9f\x98\x80").hexdigest())
        self.assertEqual(step.approx_bytes(), len(reference(env)) + 4 + len("catt/aspan-root") + 128)

    def test_record_encoders_remain_patchable(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        ambient = wt.AmbientBoundary.create(feature_flags={str(i): True for i in range(64)})
        step = wt.ToolStep(0, "t", "cmd", None, {"args": [1] * 64}, "")
        for hook in ("canonical_json", "_CANONICAL_ENCODE"):
            with (patch.object(wt, hook, return_value="12345") as encode,
                  patch.object(nd, "impl", side_effect=AssertionError("bypassed patch"))):
                self.assertEqual(ambient.digest(), hashlib.sha256(b"12345").hexdigest())
                self.assertEqual(step.to_turn_payload("r")["args_json"], "12345")
                self.assertEqual(wt.boundary_maps_ram_bytes((), (), {}, {}, {}, {"/": (("a", "file"),)}), 15)
                encode.assert_called_with({"/": [["a", "file"]]})

    def test_provenance_does_not_materialize_a_list_per_pair(self):
        pairs = tuple((f"p{i}", "z") for i in range(4096))
        prov = wt.EvidenceProvenance(known_contents=pairs, known_dirs=(("/", pairs),))
        expected = len(reference({"known_contents": pairs, "known_absent": [], "known_dirs": {"/": pairs}}))
        with patch.dict(os.environ, RECURSION_NATIVE_SHADOW="0"):
            self.assertEqual(prov.approx_bytes(), expected)
            self.assertLess(peak_bytes(prov.approx_bytes), 2 * expected + 16384)

    def test_native_digest_avoids_a_text_round_trip(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        env = {str(i): "v" * 1024 for i in range(64)}
        ambient = wt.AmbientBoundary.create(env_boundary=env)
        raw = reference({"permissions": [], "feature_flags": {}, "env_boundary": env,
                         "target_constraints": {}}).encode("ascii")

        def operation(obj, *, profile):
            self.assertEqual(profile, "csl-cj/v0")
            return raw

        with patch.dict(os.environ, RECURSION_NATIVE="auto"), patch.object(nd, "impl", return_value=operation):
            self.assertEqual(ambient.digest(), hashlib.sha256(raw).hexdigest())
            self.assertLess(peak_bytes(ambient.digest), 16384)
