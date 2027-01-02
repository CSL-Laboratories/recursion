"""Code-mode translation, refusal precedence and bounded scratch space."""

from __future__ import annotations

import ast
import json
import tracemalloc
import unittest
from unittest.mock import patch

from recursion_core.gui import codemode as cm
from recursion_core.plugin_host.polyglot_abi import HostGrant


def measured(call, *args, **kwargs):
    active = tracemalloc.is_tracing()
    if not active:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        start = tracemalloc.get_traced_memory()[0]
        result = call(*args, **kwargs)
        return result, tracemalloc.get_traced_memory()[1] - start
    finally:
        if not active:
            tracemalloc.stop()


class TranslationTests(unittest.TestCase):
    def test_reducers_tool_and_widget_receipt(self):
        # Complete outcome captured from 1b52a5dab4d9.
        source = """rows = inputs['rows']
kept = filter_substr(rows, 'tag', 'p')
ranked = top_k_numeric(kept, 'n', 2)
args = {'rows': project_fields(ranked, ['tag'])}
answer = call('echo', args)
emit_widget({'kind': 'progress', 'done': len(ranked)})
result = [answer, group_by(ranked, 'n')]
"""
        rows = [{"tag": "p1", "n": 4}, {"tag": "p2", "n": 4}, {"tag": "p3", "n": 2}, {"tag": "x", "n": 8}]
        outcome = cm.run_cell(source, {"rows": rows}, grant=HostGrant(capabilities=("kv.rows", "tool.echo")),
                              tools={"echo": lambda args: args}, day="2026-12-31")
        payload = b'[{"rows":[{"tag":"p1"},{"tag":"p2"}]},{"4":[{"n":4,"tag":"p1"},{"n":4,"tag":"p2"}]}]'
        digest = "81237628382f2301c8136179c2c03a7c66ac8c436852d9ca141e73935b99bf34"
        echo = "76747a9af20c4cd2149c5e50c9107874a65f1bb6c927b2e27bcbc04d7ca2f961"
        self.assertIsNone(outcome.refused)
        self.assertEqual((outcome.payload, outcome.payload_sha256), (payload, digest))
        self.assertEqual(outcome.widget, {"kind": "progress", "done": 2})
        self.assertEqual(outcome.receipt, {
            "schema": "csl-codemode-cell/1", "day": "2026-12-31",
            "input_sha256": "dd16cbcd8fca822765520304261d0155cec8086a6058ef3d36b2e7d804686190",
            "calls": [{"tool": "echo", "args_sha256": echo, "output_sha256": echo, "output_bytes": 36}],
            "tool_bytes": 36, "context_bytes": 84, "steps": 7, "refusal_codes": [],
            "context_sha256": digest, "elision_spans": [],
        })

    def test_each_statement_charged_including_wide_literals(self):
        wide = "[" + "0," * 16 + "]"
        source = f"pass\nx = {wide}\npass\nif x:\n    pass\n    y = {wide}\nresult = 1"
        for steps, allocation, expected, count in (
            (7, 2176, None, 7), (6, 2176, "STEP_LIMIT", 6), (7, 2175, "ARITH_LIMIT", 6),
        ):
            with self.subTest(steps=steps, allocation=allocation):
                budget = cm.CellBudget(max_steps=steps, max_alloc_bytes=allocation)
                out = cm.run_cell(source, {}, grant=HostGrant(), tools={}, budget=budget)
                self.assertEqual((out.refused, out.receipt["steps"]), (expected, count))
                self.assertEqual(out.payload, b"" if expected else b"1")

    def test_custom_step_charge_can_vary_between_siblings(self):
        costs = iter((1, 4, 1))
        charge = cm._charge
        with patch.object(cm, "_charge", lambda cost: charge(next(costs))):
            out = cm.run_cell("pass\npass\nresult = 1", {}, grant=HostGrant(), tools={},
                              budget=cm.CellBudget(max_alloc_bytes=4))
        self.assertEqual((out.refused, out.receipt["steps"]), ("ARITH_LIMIT", 2))

    def test_bounded_wire_exact_bytes_and_deadline_cadence(self):
        value = [{"z": -0.0, "a": (1e30, "\x00\ud800\U0001f310", True, None)}] * 32
        expected = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        ticks = []
        got = cm._encode_bounded(value, "INVALID", max_bytes=len(expected), deadline_check=lambda: ticks.append(1))
        self.assertEqual(got, expected)
        self.assertEqual(len(ticks), 3)  # 1 list and 32 rows of 7 nodes, excluding keys.
        with self.assertRaisesRegex(cm._Refusal, "^FULL$"):
            cm._encode_bounded(value, "INVALID", max_bytes=len(expected) - 1, limit_code="FULL")


class BoundaryTests(unittest.TestCase):
    def test_lint_precedence_before_any_call(self):
        deep = "result = " + "-" * 63 + "1"
        calls = []
        grant = HostGrant(capabilities=("tool.echo",))
        for tail, code in (
            ("import os\n" + "pass\n" * 4096, "LINT_SIZE"),
            ("a = inputs._x\nimport os", "LINT_IMPORT"),
            ("a = len.__self__\nb = open", "LINT_PRIVATE_ATTRIBUTE"),
            ("a = inputs.x()", "LINT_CALL_TARGET"),
            ("result = sorted([], reverse=inputs)", "LINT_CALL_ARGS"),
            ("inputs[0:1] = []", "LINT_NODE"),
            ("break\n" + deep, "LINT_DEPTH"),
            (deep + "\nbreak", "LINT_SYNTAX"),
            (deep + "\nlen = 3", "LINT_REBIND"),
            ("for i in []:\n    pass\nelse:\n    continue", "LINT_SYNTAX"),
        ):
            with self.subTest(tail=tail[:40]):
                out = cm.run_cell("call('echo', {})\n" + tail, {}, grant=grant, tools={"echo": calls.append})
                self.assertEqual((out.refused, out.receipt["steps"], out.payload, out.widget), (code, 0, b"", None))
        self.assertEqual(calls, [])

    def test_inclusive_depth_and_node_limits(self):
        self.assertIsInstance(cm.lint("result = " + "-" * 62 + "1"), ast.Module)
        self.assertEqual(len(cm.lint("pass\n" * 4095).body), 4095)
        with self.assertRaisesRegex(cm._Refusal, "^LINT_SIZE$"):
            cm.lint("pass\n" * 4096)
        with patch.object(cm, "MAX_NODES", 4):
            self.assertIsInstance(cm.lint("x"), ast.Module)
            with self.assertRaisesRegex(cm._Refusal, "^LINT_SIZE$"):
                cm.lint("x = 1")

    def test_builtin_policy_uses_live_module_bindings(self):
        state = cm._Cell(cm.CellBudget(), frozenset(), {}, lambda: 0, cm.SpanStore())
        with patch.object(cm, "MAX_KEY_NODES", 2):
            with self.assertRaisesRegex(cm._Refusal, "^ARITH_LIMIT$"):
                state.bounded_dict([((1, 2), 3)])
        self.assertEqual(state.bounded_dict([((1, 2), 3)]), {(1, 2): 3})
        with patch.object(cm, "MAX_INT_BITS", 3), patch.object(cm, "_Refusal", ValueError):
            with self.assertRaisesRegex(ValueError, "^RESULT_BYTES$"):
                state.bounded_str(8)
        self.assertEqual(state.bounded_str(8), "8")

    def test_bounded_wire_rejects_non_json_and_fails_early(self):
        class Text(str):
            pass

        cyclic = []
        cyclic.append(cyclic)
        for value in ({Text("x"): 1}, Text("x"), [float("nan")], float("inf"), cyclic):
            with self.assertRaisesRegex(cm._Refusal, "^INVALID$"):
                cm._encode_bounded(value, "INVALID", max_bytes=1024)
        with self.assertRaisesRegex(cm._Refusal, "^FULL$"):
            cm._encode_bounded([object()] * 100, "INVALID", max_bytes=200, limit_code="FULL")


class AllocationTests(unittest.TestCase):
    def test_validation_scratch_for_wide_literal(self):
        source = "result = [" + "0," * 3000 + "]"
        tree = ast.parse(source)
        # Isolate the validator from the parser's arena.
        with patch.object(ast, "parse", lambda *args: tree):
            result, peak = measured(cm.lint, source)
        self.assertIs(result, tree)
        self.assertLess(peak, 128 << 10)

    def test_instrumentation_scratch_for_sibling_statements(self):
        tree = ast.parse("pass\n" * 512)
        result, peak = measured(cm._Instrument().visit, tree)
        self.assertLess(peak, 192 << 10)
        self.assertEqual(len(result.body), 1024)
        for charge, stmt in zip(result.body[::2], result.body[1::2], strict=True):
            self.assertEqual(charge.value.func.id, "_step")
            self.assertIsInstance(stmt, ast.Pass)

    def test_bounded_output_avoids_retaining_individual_tokens(self):
        values = list(range(10_000))
        expected = json.dumps(values, separators=(",", ":")).encode("ascii")
        result, peak = measured(cm._encode_bounded, values, "INVALID", max_bytes=len(expected))
        self.assertEqual(result, expected)
        self.assertLess(peak, 4 * len(expected))


if __name__ == "__main__":
    unittest.main()
