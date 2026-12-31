"""Allocation bounds and observable behavior of fleet reconciliation."""

from __future__ import annotations

import json
import unittest
from collections import UserDict, deque
from types import MappingProxyType
from unittest.mock import patch

from recursion_core.routes import _fleet_reconcile as fr
from recursion_core.routes import usage


class ReportTest(unittest.TestCase):
    def test_tool_fingerprints_keep_json_escaping_order_and_optional_fields(self) -> None:
        empty = {"type": "toolCall", "id": 'a"\\\n\ud800', "name": "\U0001f600", "arguments": {}}
        nested = {**empty, "type": "function_call", "arguments": {"z": [True, None], "a": {"k": 0.5}}}
        listed = [{**empty, field: value} for field, value in (("input", False), ("args", 0), ("function", {}))]
        message = UserDict({"content": [MappingProxyType(empty), {"type": []}, UserDict(nested)],
                            "tool_calls": [None, *listed]})
        names = ("id", "name", "arguments", "input", "args", "function")
        expected = tuple(json.dumps([call.get(name) for name in names], sort_keys=True)
                         for call in (empty, nested, *listed))
        self.assertEqual(fr._tool_calls(message), expected)
        self.assertEqual(fr._tool_calls({"content": "text"}), ())

    def test_tool_encoding_falls_back_only_for_value_and_recursion_errors(self) -> None:
        cycle = []
        cycle.append(cycle)
        calls = [{"id": 1, "name": "read", "args": cycle}, {"id": "b", "function": cycle}]
        self.assertEqual(fr._tool_calls({"tool_calls": calls}), ('[null, "read"]', '["b", null]'))
        with patch.object(fr.json, "dumps", side_effect=[RecursionError(), '["b", null]']) as dumps:
            self.assertEqual(fr._tool_calls({"tool_calls": calls[1:]}), ('["b", null]',))
            self.assertEqual(dumps.call_args.args, (["b", None],))
        with self.assertRaises(TypeError):
            fr._tool_calls({"tool_calls": [{"arguments": object()}]})

    def test_span_order_and_raw_output_precedence(self) -> None:
        def payload(start: int) -> dict:
            return {name: {"value": start + k} for k, name in enumerate((*usage.COUNTS, "cost_usd"))}

        first, second = payload(10), payload(20)
        data = {"spans": {"turn": first}}
        for value, expected in ((None, 8), (False, None), (0, 0), (1.0, None), (-1, None),
                                (usage.MAX_EXACT, usage.MAX_EXACT), (usage.MAX_EXACT + 1, None)):
            raw = {"output_tokens": value, "output": 8}
            for form in (dict, UserDict, MappingProxyType):
                with self.subTest(value=value, form=form):
                    message = form({"id": False, "content": "answer", "usage": form(raw)})
                    report = fr._report(data, message, frame=True)
                    self.assertEqual(report, fr._Report("", "answer", (), True, (10, expected, 12, 13, 14, 15)))
        spans = UserDict({"turn": MappingProxyType(second), "session_total": UserDict(first)})
        self.assertEqual(fr._figures({"spans": spans}, {}),
                         (20, None, 22, 23, 24, 25, 10, None, 12, 13, 14, 15))
        del first["output_tokens"]
        with self.assertRaises(KeyError):
            fr._figures(data, {"output": 8})

    def test_mapping_overrides_and_content_check_boundary(self) -> None:
        class Missing(dict):
            def get(self, key, default=None):
                return 42

        self.assertEqual(fr._first_present(Missing(output=0), "output_tokens", "output"), 0)
        blocks = [UserDict(type="text", text="x")] * (fr._CHECK_EVERY - 1)
        checks = []
        message = {"content": blocks}
        self.assertEqual(fr._message_text(message, lambda: checks.append(1)), "x" * len(blocks))
        self.assertFalse(checks)
        blocks.append(MappingProxyType({"type": "text", "text": "y"}))
        self.assertEqual(fr._message_text(message, lambda: checks.append(1)), "x" * (len(blocks) - 1) + "y")
        self.assertEqual(checks, [1])


class PairingWorkTest(unittest.TestCase):
    def test_repeated_keys_and_queues_scale_with_distinct_reports(self) -> None:
        repeated = fr._Report(text="same")
        unique = fr._Report(text="other")
        side = [repeated] * 3999 + [unique]
        with patch.object(fr, "_message_keys", wraps=fr._message_keys) as keys:
            lone = fr._lone_keys(side, side, {})
            self.assertLessEqual(keys.call_count, 4)
        self.assertEqual(lone(repeated, True), [])
        self.assertEqual(lone(unique, False), fr._message_keys(unique, False))
        pairs = {}
        with patch.object(fr, "deque", wraps=deque) as queues:
            fr._pair_reports(side, side, pairs, fr._message_keys, in_order=False)
            self.assertLessEqual(queues.call_count, 12)  # four final keys and two seen keys per report
        self.assertEqual(list(pairs.items()), list(enumerate(range(len(side)))))

    def test_reusing_keys_still_checks_before_pairing_each_batch_boundary(self) -> None:
        side = [fr._Report(text="same")] * (2 * fr._CHECK_EVERY)
        pairs, progress = {}, []

        def check() -> None:
            progress.append(len(pairs))
            if len(progress) == 4:
                raise TimeoutError

        with self.assertRaises(TimeoutError):
            fr._pair_reports(side, side, pairs, fr._message_keys, in_order=True, check=check)
        self.assertEqual(progress, [0, 0, fr._CHECK_EVERY - 1, len(side) - 1])
        self.assertNotIn(len(side) - 1, pairs)

    def test_fixed_indexes_and_ties_survive_regrouping(self) -> None:
        plain = fr._Report(text="x", figures=(1,))
        one, two = plain._replace(message_id="a"), plain._replace(message_id="b")
        seen, finals = [plain, one, one, plain], [plain, two, plain, plain]
        pairs = {1: 2, 0: 0, 3: 3}
        fr._pair_best(seen, finals, pairs, {2}, fr._no_check)
        tied = [(1, 2), (0, 0), (3, 1), (2, 3)]
        self.assertEqual(list(pairs.items()), tied)
        fr._pair_best(seen, finals, pairs, {2}, fr._no_check)
        self.assertEqual(list(pairs.items()), tied)
