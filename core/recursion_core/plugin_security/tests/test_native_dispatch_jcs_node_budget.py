"""Regression tests for JCS node-budget accounting, error precedence, and shadow snapshotting."""

from __future__ import annotations

import os
import threading
import time
import types
import unittest
from unittest.mock import patch

from recursion_core import _native
from recursion_core.plugin_security import _native_dispatch as nd
from recursion_core.plugin_security._native_dispatch import NativeDispatchError

_MAX_NODES = 262144


def _make_list_dag(levels: int, leaf=0):
    node = leaf
    for _ in range(levels):
        node = [node, node]
    return node


def _make_dict_dag(levels: int, leaf=0):
    node = leaf
    for _ in range(levels):
        node = {"a": node, "b": node}
    return node


def _make_fib_dag(levels: int):
    node = [0]
    for _ in range(levels):
        node = [node, [node]]
    return node


class _MockNativeError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _make_lockstep_module(jcs_fn) -> types.ModuleType:
    mod = types.ModuleType(_native.MODULE)
    mod.BUILD_TAG = _native.build_tag()
    mod.NATIVE_VERSION = f"csl-native/{nd._effective_root_version()}/{_native.build_tag()}"
    mod.is_fork_poisoned = lambda: False
    mod.jcs_canonicalize = jcs_fn
    mod.blake3_hash = lambda data, **kw: bytes(kw.get("out_len", 32))
    return mod


class JcsNodeBudgetAndPrecedenceTests(unittest.TestCase):
    def _assert_canon_code(self, obj, expected_code: str, *, profile: str = nd.RFC) -> None:
        with self.assertRaises(NativeDispatchError) as ctx:
            nd._canonicalize(obj, profile=profile)
        self.assertEqual(ctx.exception.code, expected_code)

    def test_exponential_list_dag_bounded_at_n20_and_n40(self) -> None:
        cases = (
            (20, nd.RFC, "E_JCS_SIZE"),
            (20, nd.V0, "E_JCS_SIZE"),
            (32, nd.V0, "E_JCS_SIZE"),
            (40, nd.RFC, "E_JCS_SIZE"),
            (40, nd.V0, "E_JCS_DEPTH"),
        )
        for levels, profile, expected in cases:
            with self.subTest(levels=levels, profile=profile):
                dag = _make_list_dag(levels)
                t0 = time.monotonic()
                self._assert_canon_code(dag, expected, profile=profile)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 5.0, f"list DAG n={levels} profile={profile} took {elapsed:.2f}s")

    def test_exponential_dict_and_asymmetric_dags_bounded(self) -> None:
        for name, dag in (
            ("dict_n20", _make_dict_dag(20)),
            ("dict_n40", _make_dict_dag(40)),
            ("fib_n30", _make_fib_dag(30)),
            ("str_dag_n18", _make_list_dag(18, leaf="a" * 512)),
        ):
            with self.subTest(name=name):
                t0 = time.monotonic()
                self._assert_canon_code(dag, "E_JCS_SIZE")
                self.assertLess(time.monotonic() - t0, 5.0)

    def test_snap_obj_bounds_exponential_dags_and_preserves_isolation(self) -> None:
        dag = _make_list_dag(40)
        t0 = time.monotonic()
        snap = nd._snap_obj(dag)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertIsNot(snap, dag)
        self.assertIs(snap[0], snap[1])
        dag[0] = "mutated"
        self.assertIsInstance(snap[0], list)

        dict_dag = _make_dict_dag(40)
        t0 = time.monotonic()
        dsnap = nd._snap_obj(dict_dag)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertIsNot(dsnap, dict_dag)
        self.assertIs(dsnap["a"], dsnap["b"])

        fib = _make_fib_dag(30)
        t0 = time.monotonic()
        fsnap = nd._snap_obj(fib)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertIsNot(fsnap, fib)

    def test_snap_obj_isolates_sorted_first_child_after_oversized_sibling(self) -> None:
        original = [1]
        obj = {"m": float("nan"), "z": [0] * 300_000, "a": original}
        snap = nd._snap_obj(obj)
        self.assertIsNot(snap["a"], original)
        original.append(2)
        self.assertEqual(snap["a"], [1])

    def test_snap_obj_shared_dags_under_50ms(self) -> None:
        for make_dag in (_make_list_dag, _make_dict_dag):
            with self.subTest(kind=make_dag.__name__):
                dag = make_dag(40)
                start = time.perf_counter()
                snap = nd._snap_obj(dag)
                self.assertLess(time.perf_counter() - start, 0.050)
                self.assertIsNot(snap, dag)

    def test_snap_obj_bounds_huge_flat_containers(self) -> None:
        big_list = [0] * 400_000
        snap_list = nd._snap_obj(big_list)
        self.assertEqual(len(snap_list), _MAX_NODES)
        self._assert_canon_code(snap_list, "E_JCS_SIZE")

        big_tuple = tuple(big_list)
        snap_tuple = nd._snap_obj(big_tuple)
        self.assertIs(type(snap_tuple), tuple)
        self.assertEqual(len(snap_tuple), _MAX_NODES)

        big_dict = {f"k{i:06d}": 0 for i in range(300_000)}
        snap_dict = nd._snap_obj(big_dict)
        self.assertEqual(len(snap_dict), _MAX_NODES)
        self._assert_canon_code(snap_dict, "E_JCS_SIZE")

    def test_oversized_string_precedes_later_nonfinite_and_syntax_faults(self) -> None:
        huge = "a" * (_MAX_NODES * 256)
        self._assert_canon_code([huge, float("nan")], "E_JCS_SIZE", profile=nd.RFC)
        self._assert_canon_code([huge, float("nan")], "E_JCS_SIZE", profile=nd.V0)
        self._assert_canon_code([huge, object()], "E_JCS_SIZE", profile=nd.RFC)

        # Exact single-character boundary in [s, float('nan')]:
        # root(1) + elem0(1) + (len(s)//256) + elem1(1) == 262144 vs 262145.
        under = "a" * (262141 * 256 + 255)
        over = "a" * (262142 * 256)
        self._assert_canon_code([under, float("nan")], "E_JCS_NONFINITE")
        self._assert_canon_code([over, float("nan")], "E_JCS_SIZE")

    def test_oversized_string_surrogate_vs_node_budget_boundary(self) -> None:
        # root str(1) + len//256 == 262144 -> surrogate check still runs.
        at_limit = ("a" * (262143 * 256 + 254)) + "\ud800"
        self._assert_canon_code(at_limit, "E_JCS_LONE_SURROGATE")
        # root str(1) + len//256 == 262145 -> node budget trips before surrogate scan.
        past_limit = ("a" * (_MAX_NODES * 256 - 1)) + "\ud800"
        self._assert_canon_code(past_limit, "E_JCS_SIZE")

    def test_overflowing_output_within_node_budget_keeps_sibling_faults(self) -> None:
        self._assert_canon_code(["a" * (_MAX_NODES * 8), object()], "E_JCS_SYNTAX")
        self._assert_canon_code(["a" * _MAX_NODES, 2**60], "E_JCS_INT_RANGE")
        self._assert_canon_code(["a" * 300_000, float("nan")], "E_JCS_NONFINITE")
        self._assert_canon_code(["a" * 300_000, 1], "E_JCS_SIZE")

    def test_string_255_vs_256_and_flat_list_exact_node_boundaries(self) -> None:
        # len == 255 charges 0 extra (total 1/item); len == 256 charges 1 extra (total 2/item).
        s255 = "a" * 255
        s256 = "a" * 256
        self._assert_canon_code([s255] * 131072 + [float("nan")], "E_JCS_NONFINITE")
        self._assert_canon_code([s256] * 131071 + [float("nan")], "E_JCS_NONFINITE")
        self._assert_canon_code([s256] * 131072 + [float("nan")], "E_JCS_SIZE")

        self._assert_canon_code([0] * 262142 + [float("nan")], "E_JCS_NONFINITE")
        self._assert_canon_code([0] * 262143 + [float("nan")], "E_JCS_SIZE")
        self._assert_canon_code([0] * 262142 + [object()], "E_JCS_SYNTAX")
        self._assert_canon_code([0] * 262143 + [object()], "E_JCS_SIZE")

    def test_dict_cost_formula_exact_ascii_and_utf8_bytes(self) -> None:
        # k=1000 keys of 16 UTF-8 bytes each -> key_bytes=16000, bits=10:
        # cost = 1000 + ((1000 + 16000 // 16) * 10) // 4 = 6000; dict total = 1 + 6000 + 1000 = 7001.
        ascii_d = {f"k{i:015d}": 0 for i in range(1000)}
        utf8_d = {("\u00e9" * 6) + f"{i:04d}": 0 for i in range(1000)}
        expected_total = 7001
        pad = _MAX_NODES - 1 - 37 * expected_total - 1
        for label, d in (("ascii", ascii_d), ("utf8", utf8_d)):
            with self.subTest(label=label):
                self._assert_canon_code([d] * 37 + [0] * pad + [float("nan")], "E_JCS_NONFINITE")
                self._assert_canon_code([d] * 37 + [0] * (pad + 1) + [float("nan")], "E_JCS_SIZE")

    def test_dict_precedence_insertion_order_utf16_and_budget_abort(self) -> None:
        # Exact boundary: root dict(1) + cost(3) + list(1) + 262138 zeros + object(1) == 262144 -> E_JCS_SYNTAX;
        # 262140 zeros trips budget inside "a" (nodes == 262145) -> immediate E_JCS_SIZE over "b".
        self._assert_canon_code({"b": object(), "a": [0] * 262_138}, "E_JCS_SYNTAX")
        self._assert_canon_code({"b": object(), "a": [0] * 262_140}, "E_JCS_SIZE")
        self._assert_canon_code({"b": object(), "a": [0] * 300_000}, "E_JCS_SIZE")
        self._assert_canon_code({"a": object(), "b": [0] * 300_000}, "E_JCS_SYNTAX")
        self._assert_canon_code({"b": 2**60, "a": object()}, "E_JCS_INT_RANGE")
        self._assert_canon_code(
            {"b": [0] * 257_000, "a": float("inf"), **{f"c{i:04d}": 0 for i in range(1000)}},
            "E_JCS_NONFINITE",
        )

        # Wide dict where cost > remaining validates children in insertion order before charging cost.
        wide = {"k00000": object(), **{f"k{i:05d}": 0 for i in range(1, 60_000)}}
        self._assert_canon_code(wide, "E_JCS_SYNTAX")
        wide_bad_key = {**{f"k{i:05d}": 0 for i in range(59_999)}, 1: 0}
        self._assert_canon_code(wide_bad_key, "E_JCS_ID_NOT_STRING")

        # Keys longer than 262144 normalize to "" during sort (matching py_jcs.rs Writer::text).
        self._assert_canon_code({"b": object(), "z" * 300_000: [0] * 300_000}, "E_JCS_SIZE")
        # UTF-16BE order places U+10000 (0xD800 0xDC00) before U+FFFF (0xFFFF).
        self._assert_canon_code({"\uffff": object(), "\U00010000": [0] * 300_000}, "E_JCS_SIZE")
        # Invalid key stops key scan before charging a later oversized key; valid key precedes budget abort.
        self._assert_canon_code({1: "ok", "a" * (_MAX_NODES * 256): 0}, "E_JCS_ID_NOT_STRING")
        self._assert_canon_code({"a": 1, "b" * (_MAX_NODES * 256): 2}, "E_JCS_SIZE")

    def test_cycles_shared_dags_depth_precedence_and_valid_large_payloads(self) -> None:
        leaf = {"k": [1, 2]}
        self.assertEqual(nd._canonicalize([leaf, leaf]), b'[{"k":[1,2]},{"k":[1,2]}]')
        self.assertEqual(nd._canonicalize([leaf, leaf], profile=nd.V0), b'[{"k":[1,2]},{"k":[1,2]}]')

        cyc_list: list = []
        cyc_list.append(cyc_list)
        self._assert_canon_code(cyc_list, "E_JCS_DEPTH")

        cyc_dict: dict = {}
        cyc_dict["self"] = cyc_dict
        self._assert_canon_code(cyc_dict, "E_JCS_DEPTH")

        a: list = []
        b = [a]
        a.append(b)
        self._assert_canon_code(a, "E_JCS_DEPTH")

        # Depth check runs before node charge even when the budget is already full.
        deep_rfc = 0
        for _ in range(64):
            deep_rfc = [deep_rfc]
        # root(1) + 262079 zeros + 64 nested lists(64) = 262144; leaf 0 is at depth 65 -> E_JCS_DEPTH.
        self._assert_canon_code([0] * 262079 + [deep_rfc], "E_JCS_DEPTH", profile=nd.RFC)

        # Valid payloads right at or under 262,144 bytes still succeed.
        max_str = "a" * (_MAX_NODES - 2)
        self.assertEqual(nd._canonicalize(max_str), b'"' + (b"a" * (_MAX_NODES - 2)) + b'"')
        self._assert_canon_code("a" * (_MAX_NODES - 1), "E_JCS_SIZE")

        big_ok_list = [0] * 50_000
        self.assertEqual(len(nd._canonicalize(big_ok_list)), 100_001)

        big_ok_dict = {f"{i:05d}": 0 for i in range(25_000)}
        encoded = nd._canonicalize(big_ok_dict)
        self.assertEqual(len(encoded), 250_001)
        self.assertEqual(nd._canonicalize(big_ok_dict, profile=nd.V0), encoded)

        # jcs_parse_strict with explicit max_bytes > 262144 remains unaffected by the canonicalize node budget.
        large_json = b"[" + (b"0," * 300_000) + b"0]"
        parsed = nd._parse(large_json, max_bytes=1_000_000)
        self.assertEqual(len(parsed), 300_001)


class JcsShadowParityAndConcurrencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = (
            nd._CACHE,
            nd._GIL_REENABLED,
            nd._GIL_LATCH_FN,
            nd._SHADOW_DISABLED,
            nd._LAST_SHADOW_DIVERGENCE,
            dict(nd._DIAGNOSTICS),
        )
        nd._CACHE = (None,) * 4
        nd._GIL_REENABLED = False
        nd._GIL_LATCH_FN = None
        nd._SHADOW_DISABLED = False
        nd._LAST_SHADOW_DIVERGENCE = None
        nd._DIAGNOSTICS.clear()
        self.addCleanup(self._restore)

    def _restore(self) -> None:
        (
            nd._CACHE,
            nd._GIL_REENABLED,
            nd._GIL_LATCH_FN,
            nd._SHADOW_DISABLED,
            nd._LAST_SHADOW_DIVERGENCE,
            diag,
        ) = self._saved
        nd._DIAGNOSTICS.clear()
        nd._DIAGNOSTICS.update(diag)

    def test_shadow_mode_no_divergence_on_oversized_and_dag_inputs(self) -> None:
        seen_calls: list[str] = []

        def fake_native_canon(obj, *, profile=nd.RFC):
            if isinstance(obj, list) and len(obj) == 2 and isinstance(obj[0], str) and len(obj[0]) >= _MAX_NODES * 256:
                seen_calls.append("huge_str")
                raise _MockNativeError("E_JCS_SIZE", "node budget")
            if isinstance(obj, list) and len(obj) == 2 and obj[0] is obj[1] and isinstance(obj[0], list):
                seen_calls.append("dag")
                raise _MockNativeError("E_JCS_SIZE", "node budget")
            if isinstance(obj, dict) and "b" in obj and "a" in obj and isinstance(obj["a"], dict) and len(obj["a"]) == 70_000:
                seen_calls.append("cross_key_dict")
                raise _MockNativeError("E_JCS_SYNTAX", "unsupported value")
            return nd._canonicalize(obj, profile=profile)

        mod = _make_lockstep_module(fake_native_canon)
        env = {_native.SWITCH: "1", "RECURSION_NATIVE_SHADOW": "1"}
        with patch.dict(os.environ, env, clear=False), patch.object(_native, "probe", return_value=mod):
            op = nd.impl("jcs_canonicalize")

            with self.assertRaises(_MockNativeError) as ctx1:
                op(["a" * (_MAX_NODES * 256), float("nan")])
            self.assertEqual(ctx1.exception.code, "E_JCS_SIZE")

            with self.assertRaises(_MockNativeError) as ctx2:
                op(_make_list_dag(40))
            self.assertEqual(ctx2.exception.code, "E_JCS_SIZE")

            # Cross-key dict where insertion key 0 consumes 200k nodes before failing at index 0
            # and insertion key 1 (sorted first) has 70k keys with a fault at k65000.
            sub_a = {f"k{i:05d}": 0 for i in range(70_000)}
            sub_a["k65000"] = 2**60
            cross_key = {"b": [object()] + [0] * 200_000, "a": sub_a}
            with self.assertRaises(_MockNativeError) as ctx3:
                op(cross_key)
            self.assertEqual(ctx3.exception.code, "E_JCS_SYNTAX")

            self.assertEqual(op({"b": [1, 2], "a": True}), b'{"a":true,"b":[1,2]}')
            self.assertFalse(nd._SHADOW_DISABLED)
            self.assertIsNone(nd._LAST_SHADOW_DIVERGENCE)
            self.assertEqual(seen_calls, ["huge_str", "dag", "cross_key_dict"])

    def test_concurrent_canonicalize_and_snap_obj_thread_safety(self) -> None:
        workers = 8
        barrier = threading.Barrier(workers)
        errors: list[BaseException] = []
        huge = "a" * (_MAX_NODES * 256)
        dag = _make_list_dag(40)
        valid = {"k": [1, True, None, "ok"], "a": 42}

        def run(idx: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                for _ in range(2):
                    if idx % 3 == 0:
                        with self.assertRaises(NativeDispatchError) as ctx:
                            nd._canonicalize(dag)
                        self.assertEqual(ctx.exception.code, "E_JCS_SIZE")
                        snap = nd._snap_obj(dag)
                        self.assertIs(snap[0], snap[1])
                    elif idx % 3 == 1:
                        with self.assertRaises(NativeDispatchError) as ctx:
                            nd._canonicalize([huge, float("nan")])
                        self.assertEqual(ctx.exception.code, "E_JCS_SIZE")
                    else:
                        self.assertEqual(nd._canonicalize(valid), b'{"a":42,"k":[1,true,null,"ok"]}')
                        self.assertEqual(nd._snap_obj(valid), valid)
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30.0)
            self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
