#!/usr/bin/env python3
"""Deterministic scaling, JSON equality parity, and iterative ref-stack tests for conformance/rules.py."""

from __future__ import annotations

from decimal import Decimal
import concurrent.futures
import importlib
import importlib.util
import sys
import threading
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).absolute().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from conformance import rules  # noqa: E402


def _load_ci_gate():
    spec = importlib.util.spec_from_file_location("rules_scale_ci_gate", ROOT / "tools" / "ci_gate.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ConformanceRulesScalingAndRefStackTests(unittest.TestCase):
    def test_unique_items_linear_key_count_and_zero_quadratic_same_calls(self) -> None:
        schema_set = {"u.json": {"type": "array", "uniqueItems": True}}
        orig_key = rules._json_key
        orig_same = rules._same

        for n in (128, 256, 512):
            key_calls = [0]
            same_calls = [0]

            def counted_key(val):
                key_calls[0] += 1
                return orig_key(val)

            def counted_same(a, b):
                same_calls[0] += 1
                return orig_same(a, b)

            with (
                mock.patch.object(rules, "_json_key", side_effect=counted_key),
                mock.patch.object(rules, "_same", side_effect=counted_same),
            ):
                distinct = [{"idx": i, "nested": [i, float(i) + 0.5]} for i in range(n)]
                self.assertTrue(rules.fits("u.json", distinct, schema_set))
            self.assertEqual(key_calls[0], n, f"expected exact linear {n} key builds, got {key_calls[0]}")
            self.assertEqual(same_calls[0], 0, f"expected 0 quadratic _same calls, got {same_calls[0]}")

            # Duplicate at tail must be rejected in expected-case linear key builds for normal JSON inputs.
            with mock.patch.object(rules, "_json_key", side_effect=counted_key):
                key_calls[0] = 0
                dup = list(range(n)) + [0.0]
                self.assertFalse(rules.fits("u.json", dup, schema_set))
            self.assertEqual(key_calls[0], n + 1)

    def test_unique_items_json_equality_edge_cases_and_deep_nesting(self) -> None:
        schema_set = {"u.json": {"type": "array", "uniqueItems": True}}
        same_nan = float("nan")

        accepted_cases = [
            ("bool_true_vs_int_1", [True, 1]),
            ("bool_false_vs_int_0", [False, 0]),
            ("bool_false_vs_float_0", [False, 0.0]),
            ("bool_vs_int_in_object", [{"a": True}, {"a": 1}]),
            ("huge_ints_distinct", [10**40, 10**40 + 1]),
            ("huge_int_beyond_float_range", [10**400, 10**400 + 1, float("inf")]),
            ("int_near_large_float", [int(1e30) + 1, 1e30]),
            ("nested_distinct_arrays", [[1, [2, 3]], [1, [3, 2]]]),
            ("distinct_objects", [{"a": 1, "b": 2}, {"a": 1, "b": 3}]),
            ("distinct_nans", [float("nan"), float("nan")]),
            ("same_nan_object_twice", [same_nan, same_nan]),
            ("nested_same_nan", [[same_nan], [same_nan]]),
            ("unhashable_distinct_fallback", [{1, 2}, {2, 3}]),
        ]
        for label, payload in accepted_cases:
            with self.subTest(accepted=label):
                self.assertTrue(rules.fits("u.json", payload, schema_set), label)

        rejected_cases = [
            ("int_1_vs_float_1", [1, 1.0]),
            ("int_0_vs_neg_zero", [0, -0.0]),
            ("float_0_vs_neg_zero", [0.0, -0.0]),
            ("exact_large_int_and_float", [int(1e30), 1e30]),
            ("huge_int_dup", [10**400, 10**400]),
            ("reordered_object_keys", [{"a": 1, "b": 2}, {"b": 2, "a": 1}]),
            ("nested_reordered_and_float", [{"x": [1, {"k": 0, "m": True}]}, {"x": [1.0, {"m": True, "k": -0.0}]}]),
            ("bool_dup", [True, False, True]),
            ("null_dup", [None, None]),
            ("unhashable_dup_fallback", [{1, 2}, {1, 2}]),
        ]
        for label, payload in rejected_cases:
            with self.subTest(rejected=label):
                self.assertFalse(rules.fits("u.json", payload, schema_set), label)

        # Non-exact-str and non-str dict keys keep parity with _same in both orders.
        class StrSub(str):
            pass

        self.assertFalse(rules.fits("u.json", [{"a": 1}, {StrSub("a"): 1}], schema_set))
        self.assertFalse(rules.fits("u.json", [{StrSub("a"): 1}, {"a": 1}], schema_set))
        self.assertFalse(rules.fits("u.json", [{1: "a"}, {1.0: "a"}], schema_set))

        # Deeply nested arrays exceeding default Python recursion limit must not raise RecursionError.
        deep_a: list = [1]
        deep_b: list = [1.0]
        deep_c: list = [True]
        for _ in range(1500):
            deep_a = [deep_a]
            deep_b = [deep_b]
            deep_c = [deep_c]
        self.assertFalse(rules.fits("u.json", [deep_a, deep_b], schema_set))
        self.assertTrue(rules.fits("u.json", [deep_a, deep_c], schema_set))
        self.assertTrue(rules.fits("c.json", deep_b, {"c.json": {"const": deep_a}}))
        self.assertFalse(rules.fits("c.json", deep_c, {"c.json": {"const": deep_a}}))

    def test_acyclic_ref_chains_2000_deep_without_raising_recursion_error(self) -> None:
        base_limit = sys.getrecursionlimit()

        # 2,000-link flat $defs chain ending in True and False.
        for terminal in (True, False):
            with self.subTest(terminal=terminal):
                defs = {f"d{i}": {"$ref": f"#/$defs/d{i + 1}"} for i in range(2000)}
                defs["d2000"] = terminal
                schemas = {"chain.json": {"$defs": defs, "$ref": "#/$defs/d0"}}
                self.assertIs(rules.fits("chain.json", {"any": 1}, schemas), terminal)

        # 2,000-link chain carrying sibling keywords (Draft 2020-12 semantics at start, middle, and end).
        defs_sib: dict = {}
        for i in range(2000):
            node: dict = {"$ref": f"#/$defs/d{i + 1}"}
            if i == 0:
                node["type"] = "object"
                node["required"] = ["count"]
            elif i == 1000:
                node["properties"] = {"count": {"type": "integer", "minimum": 10}}
            elif i == 1999:
                node["additionalProperties"] = False
                node["properties"] = {"count": {"maximum": 20}}
            defs_sib[f"d{i}"] = node
        defs_sib["d2000"] = True
        sib_schemas = {"sib.json": {"$defs": defs_sib, "$ref": "#/$defs/d0"}}
        self.assertTrue(rules.fits("sib.json", {"count": 15}, sib_schemas))
        self.assertFalse(rules.fits("sib.json", {"count": 5}, sib_schemas))
        self.assertFalse(rules.fits("sib.json", {"count": 25}, sib_schemas))
        self.assertFalse(rules.fits("sib.json", {"count": 15, "extra": 1}, sib_schemas))

        # Deeply nested combinator schema (allOf / not / if-then-else) also evaluates iteratively.
        nested: dict = {"type": "integer", "minimum": 1}
        for _ in range(1200):
            nested = {"allOf": [nested]}
        self.assertTrue(rules.fits("nest.json", 42, {"nest.json": nested}))
        self.assertFalse(rules.fits("nest.json", 0, {"nest.json": nested}))

        # Valid recursive data schema via items + $ref handles 1,500-deep nested arrays iteratively.
        rec_schema = {"rec.json": {"anyOf": [{"type": "integer"}, {"type": "array", "items": {"$ref": "#"}}]}}
        deep_ok: object = 7
        deep_bad: object = "not-an-int"
        for _ in range(1500):
            deep_ok = [deep_ok]
            deep_bad = [deep_bad]
        self.assertTrue(rules.fits("rec.json", deep_ok, rec_schema))
        self.assertFalse(rules.fits("rec.json", deep_bad, rec_schema))

        # Conditional if/then/else and oneOf parity across refs.
        cond_schemas = {
            "cond.json": {
                "$defs": {
                    "pos": {"type": "integer", "minimum": 1},
                    "even_like": {"enum": [2, 4, 6]},
                },
                "if": {"$ref": "#/$defs/pos"},
                "then": {"oneOf": [{"$ref": "#/$defs/even_like"}, {"minimum": 5}]},
                "else": {"const": 0},
            }
        }
        self.assertTrue(rules.fits("cond.json", 2, cond_schemas))
        self.assertTrue(rules.fits("cond.json", 5, cond_schemas))
        self.assertFalse(rules.fits("cond.json", 6, cond_schemas))
        self.assertTrue(rules.fits("cond.json", 0, cond_schemas))
        self.assertFalse(rules.fits("cond.json", -1, cond_schemas))

        # Recursion limit was never altered.
        self.assertEqual(sys.getrecursionlimit(), base_limit)

    def test_same_value_ref_cycles_still_raise_value_error_and_ci_gate_accounts(self) -> None:
        short_cycle = {"cyc.json": {"$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"$ref": "#/$defs/a"}}, "$ref": "#/$defs/a"}}
        with self.assertRaisesRegex(ValueError, "comes back to itself"):
            rules.fits("cyc.json", 1, short_cycle)

        long_defs = {f"d{i}": {"$ref": f"#/$defs/d{i + 1}"} for i in range(1999)}
        long_defs["d1999"] = {"$ref": "#/$defs/d0"}
        long_cycle = {"lcyc.json": {"$defs": long_defs, "$ref": "#/$defs/d0"}}
        with self.assertRaisesRegex(ValueError, "comes back to itself"):
            rules.fits("lcyc.json", 1, long_cycle)

        accounted = _load_ci_gate().assert_tests_accounted(ROOT)
        self.assertIn("tests/test_conformance_rules_scaling.py", accounted)

    def test_lazy_early_reject_allocation_and_falsy_list_subclass(self) -> None:
        big_arr = [0] * 65536
        big_obj = {f"k{i}": i for i in range(65536)}
        probes = [
            ("items_false", big_arr, {"x": {"items": False}}),
            ("additional_false", big_obj, {"x": {"additionalProperties": False}}),
            ("const_first", big_arr, {"x": {"items": {"const": 1}}}),
        ]
        for label, payload, schemas in probes:
            with self.subTest(probe=label):
                tracemalloc.start()
                try:
                    self.assertFalse(rules.fits("x", payload, schemas))
                    _, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
                self.assertLess(peak, 256 * 1024, f"{label} allocated {peak} bytes on early reject")

        class Quiet(list):
            def __bool__(self) -> bool:
                return False

        self.assertFalse(rules.fits("x", Quiet([1]), {"x": {"items": False}}))
        self.assertTrue(rules.fits("x", Quiet([]), {"x": {"items": False}}))
        self.assertTrue(rules.fits("x", Quiet([1]), {"x": {"items": True}}))
        self.assertTrue(rules._same(Quiet([1]), Quiet([1])))
        self.assertFalse(rules._same(Quiet([1]), Quiet([2])))

        # Nested multi-element arrays and dicts keep exact schema binding across siblings.
        nested_arr = {"x": {"items": {"items": {"type": "integer"}}}}
        self.assertTrue(rules.fits("x", [[1, 2], [3, 4]], nested_arr))
        self.assertFalse(rules.fits("x", [[1, 2], [3, "bad"]], nested_arr))
        nested_obj = {"x": {"additionalProperties": {"properties": {"v": {"type": "integer"}}}}}
        self.assertTrue(rules.fits("x", {"a": {"v": 1}, "b": {"v": 2}}, nested_obj))
        self.assertFalse(rules.fits("x", {"a": {"v": 1}, "b": {"v": "bad"}}, nested_obj))

    def test_cyclic_containers_and_schemas_terminate_while_diamonds_succeed(self) -> None:
        cyc: list = []
        cyc.append(cyc)
        self.assertTrue(rules.fits("x", [cyc], {"x": {"uniqueItems": True}}))
        self.assertTrue(rules.fits("x", [cyc, 1], {"x": {"uniqueItems": True}}))
        with self.assertRaises(RecursionError):
            rules.fits("x", [cyc, cyc], {"x": {"uniqueItems": True}})
        with self.assertRaises(RecursionError):
            rules._same(cyc, cyc)
        with self.assertRaises(RecursionError):
            rules.fits("x", cyc, {"x": {"items": {"$ref": "#"}}})

        cyc_schema: dict = {}
        cyc_schema["allOf"] = [cyc_schema]
        with self.assertRaises(RecursionError):
            rules.fits("x", 1, {"x": cyc_schema})

        # Valid shared subtrees and diamond schema DAGs still succeed with bounded allocation.
        shared = [1, 2]
        self.assertTrue(rules._same([shared, shared], [[1.0, 2], [1, 2.0]]))
        self.assertFalse(rules.fits("x", [[shared, shared], [[1, 2.0], [1.0, 2]]], {"x": {"uniqueItems": True}}))
        leaf = {"type": "integer", "minimum": 1}
        diamond_schema = {"x": {"properties": {"a": leaf, "b": leaf}, "allOf": [{"required": ["a"]}, {"required": ["b"]}]}}
        self.assertTrue(rules.fits("x", {"a": 1, "b": 2}, diamond_schema))

        dag: list = [0]
        for _ in range(15):
            dag = [dag, dag]
        tracemalloc.start()
        try:
            self.assertTrue(rules.fits("x", [dag, 1], {"x": {"uniqueItems": True}}))
            _, dag_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(dag_peak, 100 * 1024, f"depth-15 shared DAG allocated {dag_peak} bytes")

    def test_custom_python_subclasses_non_json_fallback_and_forward_same(self) -> None:
        class StrictInt(int):
            def __eq__(self, other) -> bool:
                return type(self) is type(other) and super().__eq__(other)

            def __ne__(self, other) -> bool:
                return not self == other

        u_schema = {"u.json": {"uniqueItems": True}}
        self.assertTrue(rules.fits("u.json", [1, StrictInt(1)], u_schema))
        self.assertTrue(rules.fits("u.json", [StrictInt(1), 1], u_schema))
        self.assertTrue(rules.fits("u.json", [[1], [StrictInt(1)]], u_schema))
        self.assertTrue(rules.fits("u.json", [{"a": 1}, {"a": StrictInt(1)}], u_schema))

        # Mixed fallback and keyed duplicate precedence matches base in both orders.
        class RaiseOnInt(int):
            def __eq__(self, other) -> bool:
                if type(other) is int:
                    raise TypeError("no int")
                return int.__eq__(self, other)

        with self.assertRaisesRegex(TypeError, "no int"):
            rules.fits("u.json", [RaiseOnInt(2), 1.0, 1], u_schema)
        self.assertFalse(rules.fits("u.json", [1.0, RaiseOnInt(2), 1], u_schema))

        class Fold(str):
            def __eq__(self, other) -> bool:
                return isinstance(other, Fold) and self.lower() == other.lower()

        fa, fb = Fold("a"), Fold("A")
        self.assertTrue(rules._same(fa, fb))
        self.assertTrue(rules.fits("c.json", fa, {"c.json": {"const": fb}}))
        self.assertFalse(rules.fits("u.json", [fa, fb], u_schema))

        mv1 = memoryview(bytearray(b"x"))
        mv2 = memoryview(bytearray(b"x"))
        self.assertTrue(rules.fits("u.json", [mv1], u_schema))
        self.assertFalse(rules.fits("u.json", [mv1, mv2], u_schema))
        self.assertTrue(rules.fits("u.json", [Decimal("sNaN")], u_schema))
        self.assertTrue(rules.fits("u.json", [Decimal("sNaN"), 1], u_schema))
        self.assertFalse(rules._same([1, Decimal("sNaN")], [2, Decimal("sNaN")]))

        # Subclasses overriding __len__ preserve exact iteration parity with base.
        class Sized(list):
            def __len__(self) -> int:
                return 0

        class SizedDict(dict):
            def __len__(self) -> int:
                return 0

        self.assertFalse(rules.fits("u.json", Sized([1, 1]), u_schema))
        self.assertTrue(rules.fits("u.json", Sized([1, 2]), u_schema))
        self.assertTrue(rules.fits("u.json", [Sized([1]), Sized([2])], u_schema))
        self.assertFalse(rules.fits("u.json", [Sized([1]), Sized([1])], u_schema))
        self.assertTrue(rules.fits("u.json", [SizedDict({"a": 1}), SizedDict({"a": 2})], u_schema))
        self.assertFalse(rules.fits("u.json", [SizedDict({"a": 1}), SizedDict({"a": 1.0})], u_schema))

    def test_concurrent_alias_import_and_reload_eval_consistency(self) -> None:
        conformance_dir = str(ROOT / "conformance")
        added_path = conformance_dir not in sys.path
        if added_path:
            sys.path.insert(0, conformance_dir)
        saved_eval = sys.modules.pop("_conformance_rules_eval", None)
        saved_bare = sys.modules.pop("rules", None)
        try:
            barrier = threading.Barrier(4)

            def _load(kind: str):
                barrier.wait(timeout=5)
                if kind == "reload":
                    return importlib.reload(rules)._EVAL
                if kind == "bare":
                    return importlib.import_module("rules")._EVAL
                return rules._load_eval()

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                eval_mods = list(pool.map(_load, ("reload", "bare", "direct", "direct")))

            self.assertEqual(len({id(m) for m in eval_mods}), 1)
            for mod in (rules, sys.modules["rules"]):
                self.assertIsNone(mod._json_key(memoryview(bytearray(b"x"))))
                self.assertTrue(mod.fits("u.json", [memoryview(bytearray(b"x"))], {"u.json": {"uniqueItems": True}}))
                self.assertFalse(mod.fits("u.json", [1, 1.0], {"u.json": {"uniqueItems": True}}))
        finally:
            if saved_eval is not None:
                sys.modules["_conformance_rules_eval"] = saved_eval
            if saved_bare is not None:
                sys.modules["rules"] = saved_bare
            else:
                sys.modules.pop("rules", None)
            if added_path and conformance_dir in sys.path:
                sys.path.remove(conformance_dir)


if __name__ == "__main__":
    unittest.main()
