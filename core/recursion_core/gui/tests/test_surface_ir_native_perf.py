"""S1 wire fixtures, dispatch boundaries and bounded validation."""

import hashlib
import os
import subprocess
import sys
import tracemalloc
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.gui import _surface_ir_contract as ir


DOC = {"z": "\x01\b\t\n\f\r\\", "a": [True, False, None, -9007199254740991]}
WIRE = br'{"a":[true,false,null,-9007199254740991],"z":"\u0001\b\t\n\f\r\\"}'
DIGEST = "3f8079fcb48706ed9cba9db2536ae4b79576c83029bbf904a94bc7f57a8fc9e8"
LARGE = [DOC] * 32
LARGE_WIRE = b"[" + b",".join([WIRE] * 32) + b"]"


class CanonicalTests(unittest.TestCase):
    def setUp(self):
        from recursion_core.plugin_security import _native_dispatch

        self.dispatch = _native_dispatch

    def refused(self, doc, reason):
        with self.assertRaises(ir.AdmissionError) as caught:
            ir.canonical_bytes(doc)
        self.assertEqual(str(caught.exception), "document: " + reason)

    def test_frozen_wire_and_digest(self):
        self.assertEqual(ir.canonical_bytes(DOC), WIRE)
        self.assertEqual(ir.document_digest(DOC), DIGEST)
        self.assertEqual(ir._canonical(DOC, as_bytes=False), WIRE.decode("ascii"))
        shared = ["\x7f", "a/b", '"']
        self.assertEqual(ir.canonical_bytes([shared, shared]), b'[["\x7f","a/b","\\""],["\x7f","a/b","\\""]]')

    def test_cold_dst_and_disabled_paths_leave_native_unloaded(self):
        code = """
import os, sys
sys.path.insert(0, sys.argv[1])
from recursion_core.gui import _surface_ir_contract as ir
from tests.dst import guard, ports
for mode in ("auto", "1"):
    os.environ["RECURSION_NATIVE"] = mode
    with guard.active():
        ports.AuthoritySink(ports.SimClock())
        assert ir.canonical_bytes({"k": [1]}) == b'{"k":[1]}'
os.environ["RECURSION_NATIVE"] = "0"
ir.document_digest({"k": "x" * 1024})
for name in ("recursion_core.plugin_security._native_dispatch", "recursion_core._native",
             "csl_recursion_native", "cryptography"):
    if name in sys.modules:
        raise AssertionError(name)
"""
        flags = ["-X", "gil=0"] if sys._xoptions.get("gil") == "0" else []
        subprocess.run([sys.executable, "-I", "-S", "-B", *flags, "-c", code, str(Path(__file__).resolve().parents[3])],
                       check=True, timeout=30)

    def test_dispatch_at_512_budget_units(self):
        with (patch.dict(os.environ, RECURSION_NATIVE="1"),
              patch.object(ir, "_native_bytes", return_value=None) as native):
            self.assertEqual(ir.canonical_bytes({"a": "x" * 508}), b'{"a":"' + b"x" * 508 + b'"}')
            native.assert_not_called()
            doc = {"a": "x" * 509}
            self.assertEqual(ir.canonical_bytes(doc), b'{"a":"' + b"x" * 509 + b'"}')
            native.assert_called_once_with(doc)

    def test_multi_widget_digest(self):
        from recursion_core.gui.tests.test_surface_ir import sample

        doc = sample()
        doc["widgets"][0]["rows"][2]["cells"][1] = 2  # Integer fare makes the five widgets V0-compatible.
        with (patch.dict(os.environ, RECURSION_NATIVE="auto"),
              patch.object(self.dispatch, "impl", wraps=self.dispatch.impl) as resolve):
            self.assertEqual(ir.document_digest(doc), "9dab4cee8053ed062549053c38ab2619054313e74e7439787229808421a57ef0")
            resolve.assert_called_once_with("jcs_canonicalize")

    def test_switch_and_live_backend_replacement(self):
        first = Mock(return_value=LARGE_WIRE)
        backend = SimpleNamespace(jcs_canonicalize=first)
        with (patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="0"),
              patch.object(self.dispatch, "_CACHE", (None,) * 4),
              patch.object(self.dispatch._native, "probe", return_value=backend),
              patch.object(self.dispatch, "impl", wraps=self.dispatch.impl) as resolve):
            self.assertEqual(ir.document_digest(LARGE), hashlib.sha256(LARGE_WIRE).hexdigest())
            resolve.assert_called_once_with("jcs_canonicalize")
            first.assert_called_once_with(LARGE, profile=self.dispatch.V0)
            backend.jcs_canonicalize = Mock(return_value=LARGE_WIRE)
            os.environ["RECURSION_NATIVE"] = " 0 "
            self.assertEqual(ir.canonical_bytes(LARGE), LARGE_WIRE)
            self.assertEqual(resolve.call_count, 1)
            backend.jcs_canonicalize.assert_not_called()
            os.environ["RECURSION_NATIVE"] = "1"
            self.assertEqual(ir._canonical(LARGE, as_bytes=False), LARGE_WIRE.decode("ascii"))
            backend.jcs_canonicalize.assert_called_once_with(LARGE, profile=self.dispatch.V0)

    def test_python_encoder_and_budget_replacements(self):
        with (patch.dict(os.environ, RECURSION_NATIVE="auto"),
              patch.object(self.dispatch, "impl", side_effect=AssertionError)):
            with patch.object(ir, "_encode", return_value='"patched"') as encode:
                self.assertEqual(ir.canonical_bytes(LARGE), b'"patched"')
                encode.assert_called_once_with(LARGE)
            with patch.object(ir, "_budget", wraps=ir._budget) as budget:
                self.assertEqual(ir.canonical_bytes({"key": ["x" * 512]}), b'{"key":["' + b"x" * 512 + b'"]}')
                self.assertEqual([call.args[1] for call in budget.call_args_list], [1, 2, 3])

    def test_python_only_spellings_and_surrogates(self):
        with (patch.dict(os.environ, RECURSION_NATIVE="1"),
              patch.object(self.dispatch, "impl", side_effect=AssertionError)):
            doc = {"n": [1.0, -0.0, 1e-9, 1e20]}
            self.assertEqual(ir.canonical_bytes(doc), b'{"n":[1.0,-0.0,1e-09,1e+20]}')
            keys = {"\U00010000": 0, "\ue000": 1}
            self.assertEqual(ir.canonical_bytes(keys), '{"\ue000":1,"\U00010000":0}'.encode())
            self.assertEqual(ir.canonical_bytes(["caf\xe9"]), b'["caf\xc3\xa9"]')
            for item in (doc, keys, "caf\xe9"):
                ir.canonical_bytes([LARGE, item])
            for doc in ({"\udfff": 0}, ["\ud800"], ["\x01" * 3000, "\ud800"]):
                self.refused(doc, "a lone surrogate, not Unicode text")

    def test_preflight_order_and_exact_types(self):
        class Text(str):
            def isascii(self):
                raise AssertionError

        cycle = []
        cycle.append(cycle)
        deep = {1: None}
        for _ in range(7):
            deep = [deep]
        cases = (
            (cycle, "nesting deeper than the S1 limit"),
            (deep, "a key that is not exact text"),
            ({Text("k"): 0}, "a key that is not exact text"),
            ([Text("v")], "a value that is not an exact JSON type"),
            ({"n": (1,)}, "a value that is not an exact JSON type"),
            (["\ud800", 2**53], "integer outside the exact JSON range"),
            ({"x" * 16385: float("nan")}, "non-finite number"),
            (["x" * 16384, float("inf")], "larger than the S1 byte limit"),
            ([[]] * 512, "more nodes than the S1 limit"),
            ([None] * 16385, "more nodes than the S1 limit"),
        )
        with (patch.dict(os.environ, RECURSION_NATIVE="1"),
              patch.object(self.dispatch, "impl", side_effect=AssertionError)):
            for doc, message in cases:
                with self.subTest(message=message):
                    self.refused(doc, message)

    def test_actual_wire_limits_and_expanded_aliases(self):
        self.assertEqual(len(ir.canonical_bytes("\xe9" * 8191)), 16384)
        self.assertEqual(len(ir.canonical_bytes("x" * 16382)), 16384)
        self.assertEqual(len(ir.canonical_bytes([[]] * 511)), 1534)
        for doc in ("\xe9" * 8192, "x" * 16383, ["\x00" * 3000], [-9007199254740991] * 16383):
            self.refused(doc, "larger than the S1 byte limit")

    def test_strict_and_shadow_errors_propagate(self):
        with patch.dict(os.environ, RECURSION_NATIVE="1"):
            for code in ("E_NATIVE_REQUIRED", "E_NATIVE_SHADOW_DIVERGENCE"):
                fault = self.dispatch.NativeDispatchError(code)
                with (patch.object(self.dispatch, "impl", side_effect=fault),
                      self.assertRaises(self.dispatch.NativeDispatchError) as caught):
                    ir.document_digest(LARGE)
                self.assertIs(caught.exception, fault)

    def test_preflight_allocation_bound(self):
        # Both the expanded list and the magnitude of the integer dwarf the budget.
        rows = [[0] * 4096] * 4096
        huge = -(1 << 4000000)
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            before = tracemalloc.get_traced_memory()[0]
            self.refused(rows, "larger than the S1 byte limit")
            self.refused([huge], "integer outside the exact JSON range")
            peak = tracemalloc.get_traced_memory()[1] - before
        finally:
            if not tracing:
                tracemalloc.stop()
        self.assertLess(peak, 64 * 1024)
