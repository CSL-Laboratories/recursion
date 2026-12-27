"""Parity and resource bounds for planning, rendering and workspace operations."""

from __future__ import annotations

import hashlib
import json
import random
import sys
import tracemalloc
import unittest
from itertools import combinations
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from recursion_core.gui import codemode, surface_render_plan as render
from recursion_core.routes import serving_profile as profile
from recursion_core.tui import damage, projection
from recursion_core.tui.sanitize import wrap
from recursion_core.workspace import _flight_workspace_capture as capture, split_rubric as rubric
from scripts.v3.planning.replay import kernel
from scripts.v3.planning.validation import contracts
from scripts.v3.planning.validation.canonical import M1AError, canonical_bytes, digest
from tools import perf_bench


def measured(call):
    """Measure only allocations made during the call, excluding fixtures."""
    active = tracemalloc.is_tracing()
    if not active:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = call()
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if not active:
            tracemalloc.stop()


class PlanningTests(unittest.TestCase):
    def test_chain_orders_shared_writes_without_closure(self):
        plan, tasks = perf_bench._dag(256)
        for task in tasks:
            task["payload"]["write_resource_paths"] = ["shared"]
        tasks.reverse()
        result, peak = measured(lambda: contracts.validate_dag(plan, tasks))
        self.assertEqual(result, (None, None))
        self.assertLess(peak, 2 * 1024 * 1024)
        tasks[0]["payload"]["dependency_node_ids"].clear()
        self.assertEqual(contracts.validate_dag(plan, tasks)[0], "E-DAG-DEPENDENCY")

    def test_branching_graph_and_conflict_witnesses(self):
        plan, tasks = perf_bench._dag(4)
        # The last two nodes are siblings, both transitively ordered after n000.
        plan["payload"]["dependency_edges"][-1]["from_node_id"] = "n001"
        left, right = [task["payload"] for task in tasks[-2:]]
        right["dependency_node_ids"] = ["n001"]
        tasks[0]["payload"]["write_resource_paths"] = ["out"]
        self.assertEqual(contracts.validate_dag(plan, tasks), (None, None))
        for field, value, kind in (
            ("write_resource_paths", ["out/2/sub"], "write-write"),
            ("read_resource_paths", ["out/2"], "read-write"),
            ("effect_keys", left["effect_keys"], "same-effect"),
        ):
            with self.subTest(kind=kind), mock.patch.dict(right, {field: value}):
                error, witness = contracts.validate_dag(plan, tasks[::-1])
                self.assertEqual(error, "E-DAG-CONFLICT")
                self.assertEqual(witness["object_ids"], ["n002", "n003"])
                self.assertEqual(witness["field_paths"], [kind])
                self.assertEqual(witness["content_digest"], digest(witness, omit_content_digest=True))

    def test_cycle_and_duplicate_ids_cannot_take_shortcut(self):
        plan, tasks = perf_bench._dag(3)
        tasks[0]["payload"]["dependency_node_ids"] = ["n002"]
        plan["payload"]["dependency_edges"].append({"from_node_id": "n002", "to_node_id": "n000"})
        error, witness = contracts.validate_dag(plan, tasks)
        self.assertEqual(error, "E-DAG-CYCLE")
        self.assertEqual(witness["object_ids"], ["n000", "n001", "n002"])
        plan, tasks = perf_bench._dag(1)
        plan["payload"]["task_node_refs"] *= 2
        self.assertEqual(contracts.validate_dag(plan, tasks * 2)[0], "E-DAG-CONFLICT")

    def test_reduce_exact_input_bound(self):
        base, events = perf_bench._replay_stream(kernel, 2)
        base = kernel.reduce(base, events[0])
        base["padding"] = ""
        size = len(canonical_bytes(base))
        for target in (262_143, 262_144, 262_145):
            with self.subTest(target=target):
                state = dict(base, padding="x" * (target - size))
                state["content_digest"] = digest(state, omit_content_digest=True)
                self.assertEqual(len(canonical_bytes(state)), target)
                if target > 262_144:
                    with self.assertRaises(M1AError) as failure:
                        kernel.reduce(state, events[1])
                    self.assertEqual(failure.exception.code, "E-SCHEMA-BOUND")
                else:
                    reduced = kernel.reduce(state, events[1])
                    self.assertEqual(reduced["content_digest"], digest(reduced, omit_content_digest=True))
                    self.assertEqual(reduced["last_event_sequence"], 2)

    def test_projection_fragments_utf16_order_and_cached_digest(self):
        state, events = perf_bench._replay_stream(kernel, 12)
        for event in events:
            state = kernel.reduce(state, event)
            self.assertEqual(state["content_digest"], digest(state, omit_content_digest=True))
        state.update({"\ue000": 1, "\U00010000": 2})
        full = b"".join(kernel._projection_bytes(state, omit_content_digest=False))
        self.assertEqual(full, canonical_bytes(state))
        expected = digest(state, omit_content_digest=True)
        state["content_digest"] = "obsolete"
        with mock.patch.object(kernel, "canonical_bytes", wraps=canonical_bytes) as encode:
            self.assertEqual(kernel._projection_digest(state), expected)
        cached = {id(item) for key in ("records", "object_states") for item in state[key]}
        self.assertFalse(any(id(c.args[0]) in cached for c in encode.call_args_list))

    def test_large_cached_records_do_not_require_a_full_projection_copy(self):
        state, events = perf_bench._replay_stream(kernel, 160)
        state["records"] = [event["primary_record"] for event in events]
        expected = digest(state, omit_content_digest=True)
        kernel._bind_projection(state)
        actual, peak = measured(lambda: kernel._projection_digest(state))
        self.assertEqual(actual, expected)
        self.assertLess(peak, 64 * 1024)


def reference_coalesce(rects, limit, height):
    boxes = [tuple(r) for r in rects if r[2] and r[3]]
    if len(boxes) > render.PAIRWISE_MAX:
        return sorted(render._bands(boxes, limit, height))

    def area(r):
        return r[2] * r[3]

    def cost(pair):
        a, b = (boxes[index] for index in pair)
        return area(render._bbox(a, b)) - area(a) - area(b)

    while True:
        hit = next(((i, j) for i, j in combinations(range(len(boxes)), 2)
                    if render._overlap(boxes[i], boxes[j])), None)
        if hit is None:
            if len(boxes) <= limit:
                return sorted(boxes)
            hit = min(combinations(range(len(boxes)), 2), key=cost)
        i, j = hit
        b = boxes.pop(j)
        boxes.append(render._bbox(boxes.pop(i), b))


class RenderTests(unittest.TestCase):
    def test_coalescing_matches_ordered_pair_scan(self):
        rng = random.Random(720)
        cases = [[], [(0, 0, 0, 1)], [(x % 8 * 4, x // 8 * 4, 2, 2) for x in range(64)]]
        cases.append(cases[-1] + [(80, 10, 4, 50)])
        for _ in range(80):
            span = rng.choice((12, 100))
            cases.append([(rng.randrange(span), rng.randrange(span), rng.randrange(10), rng.randrange(10))
                          for _ in range(rng.randrange(2, 28))])
        for index, rects in enumerate(cases):
            for limit in (1, 3, 8):
                with self.subTest(index=index, limit=limit):
                    self.assertEqual(render._coalesce(rects, limit, 120),
                                     reference_coalesce(rects, limit, 120))

    def test_merge_costs_are_recomputed_only_for_new_boxes(self):
        boxes = [(4 * x, 0, 1, 1) for x in range(48)]
        with mock.patch.object(render, "_bbox", wraps=render._bbox) as bbox:
            self.assertEqual(render._coalesce(boxes, 1, 10), [(0, 0, 189, 1)])
        self.assertLessEqual(bbox.call_count, len(boxes) ** 2)

    def test_bounded_encoding_and_deadlines(self):
        value = {"z": [None, 12.5, False], "a": ("\u754c\n", 0, True)}
        expected = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
        encode = codemode._encode_bounded
        self.assertEqual(encode(value, "BAD", max_bytes=len(expected)), expected)
        with self.assertRaisesRegex(codemode._Refusal, "^LIMIT$"):
            encode(value, "BAD", max_bytes=len(expected) - 1, limit_code="LIMIT")
        check = mock.Mock()
        encode([0] * 127, "BAD", max_bytes=256, deadline_check=check)
        self.assertEqual(check.call_count, 2)

    def test_exact_types_and_limits(self):
        class Text(str):
            pass

        deep = 0
        for _ in range(codemode.MAX_JSON_DEPTH + 1):
            deep = [deep]
        for item in (deep, 1 << codemode.MAX_INT_BITS, float("nan"), float("inf"),
                     Text("x"), {Text("x"): 1}, b"x", {1: 1}):
            with self.assertRaisesRegex(codemode._Refusal, "^BAD$"):
                codemode._encode_bounded(item, "BAD", max_bytes=1024)

    def test_many_tokens_have_bounded_peak(self):
        data = [0] * 20_000
        result, peak = measured(lambda: codemode._encode_bounded(data, "BAD", max_bytes=40_001))
        self.assertEqual(result, b"[" + b"0," * 19_999 + b"0]")
        self.assertLess(peak, 256 * 1024)


class TerminalTests(unittest.TestCase):
    def test_row_windows_match_scalar_wrap(self):
        for width in (1, 2, 7, 80, 512, 513):
            text = ("a" * width + "\u0301\u0300" + "b" * (width * 4)
                    + "\u754c" + "x" * (width + 1) + "\u0301" + "tail")
            expected = wrap(text, width)
            rows = projection.RowIndex(width)
            rows.append(text)
            for offset in (3, 0, 1, 2, len(expected) - 1):
                with self.subTest(width=width, offset=offset):
                    ids, window = rows.project(offset, 4, width)
                    self.assertEqual(window, expected[offset:offset + 4])
                    self.assertEqual(ids, [(0, offset + j) for j in range(len(window))])

    def test_ascii_rows_in_mixed_text_skip_scalar_scan(self):
        rows = projection.RowIndex(80)
        rows.append("x" * 801 + "\u754c")
        with mock.patch.object(projection, "cell_width", side_effect=AssertionError):
            self.assertEqual(rows.project(4, 5, 80)[1], ["x" * 80] * 5)

    def test_damage_columns_and_combining_rollback(self):
        for size in (0, 1, 31, 32, 33, 63, 64, 65, 4096):
            prefix = "x" * size
            self.assertEqual(damage._same_prefix(prefix + "q", prefix), size)
            plan = damage.plan([(prefix + "x", None)], [(prefix + "y", None)], size + 1, 1)
            self.assertEqual((plan.commands[0].col, plan.commands[0].text), (size, "y"))
        for old, new, col, suffix in (
            ("a\u0301b", "ab", 0, "ab"),
            ("xa", "xa\u0301", 1, "a\u0301"),
            ("\u754ca\u0301\u0300", "\u754ca\u0301b", 2, "a\u0301b"),
            ("x" * 32, "x" * 32 + "\u0300", 31, "x\u0300"),
        ):
            command, = damage.plan([(old, None)], [(new, None)], 80, 1).commands
            self.assertEqual((command.col, command.text), (col, suffix))


class PromptTests(unittest.TestCase):
    def test_unicode_values_and_control_characters(self):
        record = {"role": "user", "text": "\u754c\U0001f600\n\t\u0000\"\\\u0301"}
        expected = profile._stable(2, record)
        with mock.patch.object(profile, "_stable", side_effect=AssertionError):
            self.assertEqual(profile._stable_record(record), expected)
            prompt = profile.compile_prompt_with_head(b"", b"", history=[record] * 2, tail={})
            self.assertEqual(prompt.tiers[2], expected * 2)

    def test_unicode_keys_surrogates_and_volatile_records_take_fallback(self):
        keys = {"\ue000": "a", "\U00010000": "b"}
        with mock.patch.object(profile, "_stable", wraps=profile._stable) as stable:
            self.assertEqual(profile._stable_record(keys), '{"\U00010000":"b","\ue000":"a"}\n'.encode())
            stable.assert_called_once_with(2, keys)
        with self.assertRaisesRegex(ValueError, "surrogate"):
            profile._stable_record({"key": "\ud800"})
        with self.assertRaises(profile.PrefixJitter):
            profile._stable_record({"nonce": "\u754c"})


class RubricTests(unittest.TestCase):
    def grade(self, files, specs, repeat=1):
        checks = [rubric.RubricCheck(str(i), "file_json_equals", path, key, value)
                  for i, (path, key, value) in enumerate(specs)]
        grader = rubric.SplitRubric(checks)
        evidence = rubric.StateOnlyEvidence("pre", "post", files, dict.fromkeys(files, "hash"),
                                            {}, (), (), (), None)
        stripped = evidence, rubric.StrippedProseStats(0, 0, 0)
        bundle = SimpleNamespace(assistant_claim="", cot_trace="")
        with mock.patch.object(rubric, "strip_cot_and_prose", return_value=stripped), \
                mock.patch.object(rubric.json, "loads", wraps=json.loads) as loads:
            for _ in range(repeat):
                result = grader.grade(bundle)
            return result.checks, loads.call_count

    def test_identity_reuse_replacement_and_grade_scope(self):
        data = b'{"nested":{"a":1,"b":true},"c":null}'
        files = {"/a": data, "/b": data, "/c": bytes(bytearray(data))}
        self.assertIsNot(files["/c"], data)
        checks, parses = self.grade(files, [
            ("/a", "nested.a", 1), ("/b", "nested.b", True), ("/b", "c", None),
            ("/a", "nested.b", 1), ("/a", "nested.a", 1.0), ("/a", "missing", None),
            ("/c", "nested.a", 1), ("/a", "nested.a", 1),
        ], repeat=2)
        self.assertEqual(parses, 6)
        self.assertEqual([c.passed for c in checks], [True, True, True, False, False, False, True, True])

    def test_unsafe_inputs_are_never_shared(self):
        class Key(str):
            pass

        class Data(bytes):
            pass

        data = b'{"a":[1],"b":1}'
        for raw, key, expected in ((Data(data), "b", 1), (bytearray(data), "b", 1),
                                   (data, Key("b"), 1), (data, "a", [1])):
            checks, count = self.grade({"/a": raw}, [("/a", key, expected)] * 2)
            self.assertEqual(count, 2)
            self.assertTrue(all(c.passed for c in checks))

    def test_invalid_json_and_utf8(self):
        for raw in (b'{"a":', b'{"a":"\xff"}', b""):
            checks, _ = self.grade({"/a": raw}, [("/a", "a", 1)] * 2)
            self.assertEqual([c.detail for c in checks], ["invalid_json"] * 2)
            self.assertFalse(any(c.passed for c in checks))


class WorkspaceDiffTests(unittest.TestCase):
    @staticmethod
    def snapshot(data, *, skipped=(), stopped=False):
        files = {p: capture.WorkspaceFileEntry(p, p[1:], hashlib.sha256(v).hexdigest(), len(v), 420, v)
                 for p, v in data.items()}
        return capture.WorkspaceTreeSnapshot(
            "/", MappingProxyType(files), "tree", len(files), sum(map(len, data.values())),
            stopped, "limit" if stopped else None, len(skipped), (), frozenset(skipped), stopped,
        )

    def test_modify_only_and_additions_validate_without_ancestors(self):
        before = self.snapshot({"/a/b": b"x", "/z": b"z"})
        after = {"/z": b"y", "/a/b": b"x"}
        with mock.patch.object(capture.vfs_names, "ancestors", side_effect=AssertionError):
            diff = capture.compute_workspace_diff(before, self.snapshot(after))
            self.assertEqual((diff.modified_count, diff.unchanged_count), (1, 1))
            after.update({"/Z": b"y", "/m": b"m"})
            diff = capture.compute_workspace_diff(before, self.snapshot(after))
            self.assertEqual([(c.vfs_path, c.kind) for c in diff.changes],
                             [("/m", "added"), ("/z", "modified")])
            self.assertEqual(diff.omitted_paths, ("/Z",))
            after["relative"] = b"bad"
            with self.assertRaises(ValueError):
                capture.compute_workspace_diff(before, self.snapshot(after))

    def test_deletions_skips_and_type_replacements(self):
        before = self.snapshot({p: b"x" for p in ("/gone", "/d/a", "/x", "/skip/me", "/hidden")})
        data = {"/d": b"d", "/x/child": b"c", "/GONE": b"g"}
        for stopped in (False, True):
            after = self.snapshot(data, skipped=("/skip", "/hidden"), stopped=stopped)
            diff = capture.compute_workspace_diff(before, after)
            self.assertEqual(diff.deleted_count, 2 if stopped else 3)
            self.assertEqual(diff.added_count, 2 if stopped else 3)
            self.assertEqual(diff.t1_truncated, stopped)
            self.assertEqual(diff.omitted_paths, ("/GONE", "/gone", "/hidden", "/skip/me")
                             if stopped else ("/hidden", "/skip/me"))


if __name__ == "__main__":
    unittest.main()
