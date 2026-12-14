"""Tests for code-mode cells (gui/codemode.py) and the warm worker (gui/codemode_worker.py)."""

from __future__ import annotations

import ast
import hashlib
import copy
import importlib.util
import io
import json
import os
import pathlib
import sys
import threading
import time
import unittest
from unittest.mock import patch

from recursion_core.gui import codemode, codemode_bridge, codemode_worker
from recursion_core.gui import surface_ir as ir
from recursion_core.gui.codemode import CellBudget, SpanStore, read_span, run_cell
from recursion_core.gui.codemode_worker import CodeModeWorker
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_host.polyglot_abi import HostGrant

DAY = "2026-12-14"
EXACT_BUILTINS = frozenset({"len", "min", "max", "sum", "sorted", "abs", "round", "int", "float", "str",
                            "bool", "dict", "list", "tuple", "set", "range", "enumerate", "isinstance",
                            "any", "all"})
FORBIDDEN = ("open", "getattr", "setattr", "delattr", "globals", "locals", "vars", "type", "object",
             "compile", "eval", "exec", "__import__", "input", "breakpoint")
HEAD_SHA256 = "e56e002a1ec64139d5e0e7ea21160e06f3771b7eb54d861a5346bf64ec7a24ac"
VECTOR_SHA256 = "2b716d952ca5f557248969e24af46b9d3f44f42032f1ac8bb2bbf80fba074e26"


def canon(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class Counting:
    """A tool handler that counts its invocations and its peak concurrency."""

    def __init__(self, delay=0.0):
        self.calls = 0
        self.active = 0
        self.peak = 0
        self.delay = delay
        self.lock = threading.Lock()

    def __call__(self, args):
        with self.lock:
            self.calls += 1
            self.active += 1
            self.peak = max(self.peak, self.active)
        time.sleep(self.delay)
        with self.lock:
            self.active -= 1
        return {"echo": args}


def cell(source, inputs=None, caps=(), tools=None, **kw):
    return run_cell(source, inputs or {}, grant=HostGrant(capabilities=tuple(caps)), tools=tools or {},
                    day=DAY, **kw)


class LintTests(unittest.TestCase):
    def test_cell_private_attribute_refused(self):
        for source in ("x = inputs.__class__", "x = len.__self__", "y = inputs._secret",
                       "z = str.__subclasses__"):
            outcome = cell(source)
            self.assertEqual(outcome.refused, "LINT_PRIVATE_ATTRIBUTE", source)
            self.assertEqual((outcome.payload, outcome.widget, outcome.receipt["steps"]), (b"", None, 0))
        self.assertEqual(cell("_x = 1").refused, "LINT_NAME")
        self.assertEqual(cell("inputs.items = 1").refused, "LINT_ATTRIBUTE_STORE")

    def test_cell_builtins_subset_exact(self):
        self.assertEqual(codemode.BUILTINS, EXACT_BUILTINS)
        for name in FORBIDDEN:
            self.assertNotIn(name, codemode.BUILTINS)
            self.assertEqual(cell(f"x = {name}").refused, "LINT_NAME", name)
            self.assertIn(cell(f"x = {name}('a')").refused, ("LINT_NAME", "LINT_CALL_TARGET"), name)
        for source, code in (("import os", "LINT_IMPORT"), ("from os import path", "LINT_IMPORT"),
                             ("x = [i for i in range(3)]", "LINT_NODE"), ("x = lambda: 1", "LINT_NODE"),
                             ("class A:\n    pass", "LINT_NODE"), ("global q", "LINT_NODE"),
                             ("del inputs", "LINT_NODE"), ("raise ValueError", "LINT_NODE"),
                             ("try:\n    x = 1\nexcept Exception:\n    pass", "LINT_NODE"),
                             ("with x:\n    pass", "LINT_NODE"), ("x = yield 1", "LINT_NODE"),
                             ("async def f():\n    await g()", "LINT_NODE"), ("x = 1 if 1 else", "LINT_SYNTAX"),
                             ("x = inputs.get('a')", "LINT_CALL_TARGET"), ("f = len\ny = f(1)", "LINT_CALL_TARGET"),
                             ("len = sorted", "LINT_REBIND"), ("x = sorted([1], key=len)", "LINT_CALL_ARGS"),
                             ("x = f'{1}'", "LINT_NODE")):
            self.assertEqual(cell(source).refused, code, source)
        outcome = cell("result = [len('ab'), min(3, 1), max([2, 5]), sum(range(4)), sorted([3, 1]), abs(-2), "
                       "round(2.5), int('7'), float(1), str(9), bool(0), dict(a=1), list((1,)), tuple([1]), "
                       "len(set([1, 1])), list(enumerate(['a'])), isinstance(1, int), any([0, 1]), all([])]")
        self.assertIsNone(outcome.refused)
        self.assertEqual(json.loads(outcome.payload),
                         [2, 1, 5, 6, [1, 3], 2, 2, 7, 1.0, "9", False, {"a": 1}, [1], [1], 1, [[0, "a"]],
                          True, True, True])


class CapabilityTests(unittest.TestCase):
    def test_cell_undeclared_tool_zero_calls(self):
        echo, secret = Counting(), Counting()
        tools = {"echo": echo, "secret": secret}
        caps = ("tool.echo",)
        outcome = cell("result = call('secret', {'q': 1})", caps=caps, tools=tools)
        self.assertEqual(secret.calls, 0)
        self.assertEqual(outcome.refused, "TOOL_NOT_GRANTED")
        self.assertEqual((outcome.payload, outcome.receipt["calls"]), (b"", []))
        outcome = cell("result = call_many([['echo', {}], ['secret', {}]])", caps=caps, tools=tools)
        self.assertEqual((echo.calls, secret.calls), (0, 0))
        self.assertEqual(outcome.refused, "TOOL_NOT_GRANTED")
        self.assertEqual(cell("result = call('nothing', {})", caps=("tool.nothing",), tools=tools).refused,
                         "TOOL_UNKNOWN")
        ok = cell("result = call('echo', {'q': 1})", caps=caps, tools=tools)
        self.assertEqual((ok.refused, json.loads(ok.payload), echo.calls), (None, {"echo": {"q": 1}}, 1))
        self.assertEqual(ok.receipt["calls"], [{
            "tool": "echo", "args_sha256": hashlib.sha256(b'{"q":1}').hexdigest(),
            "output_sha256": hashlib.sha256(b'{"echo":{"q":1}}').hexdigest(), "output_bytes": 16}])

    def test_cell_reserved_capability_refused(self):
        for name in ("host", "host.approve", "approved"):
            with self.assertRaises(polyglot_abi.Refused):
                HostGrant(capabilities=("tool.echo", name))
        echo = Counting()
        forged = HostGrant(capabilities=("tool.echo",))
        object.__setattr__(forged, "capabilities", forged.capabilities | {"host.approve"})
        outcome = run_cell("result = call('echo', {})", {}, grant=forged, tools={"echo": echo}, day=DAY)
        self.assertEqual(outcome.refused, "RESERVED_CAPABILITY")
        self.assertEqual((echo.calls, outcome.payload, outcome.receipt["steps"]), (0, b"", 0))
        self.assertEqual(codemode.check_grant(forged), "RESERVED_CAPABILITY")
        self.assertEqual(run_cell("result = 1", {}, grant=("tool.echo",), tools={}, day=DAY).refused, "BAD_GRANT")

    def test_cell_inputs_detached_and_kv_scoped(self):
        inputs = {"rows": [{"v": 1}], "hidden": 5}
        outcome = cell("rows = inputs['rows']\nrows[0]['v'] = 99\nresult = [rows, len(inputs)]", inputs,
                       caps=("kv.rows",))
        self.assertEqual(json.loads(outcome.payload), [[{"v": 99}], 1])
        self.assertEqual(inputs, {"rows": [{"v": 1}], "hidden": 5})
        self.assertEqual(cell("result = inputs['hidden']", inputs, caps=("kv.rows",)).refused, "CELL_ERROR")

    def test_cell_widget_capability(self):
        kit = "{'kind': 'metric', 'id': 'm', 'title': 'Load', 'unit': 'ms', 'points': [{'label': 'a', 'value': 1}]}"
        self.assertEqual(cell(f"emit_widget({kit})").refused, "WIDGET_NOT_GRANTED")
        outcome = cell(f"emit_widget({kit})\nresult = 1", caps=("widget.datachart",))
        self.assertEqual((outcome.refused, outcome.widget["kind"]), (None, "metric"))
        self.assertEqual(cell("emit_widget({'kind': 'progress', 'done': 1, 'total': 2})").refused, None)
        self.assertEqual(cell("emit_widget({'kind': 'script'})").refused, "WIDGET_INVALID")


class BudgetTests(unittest.TestCase):
    def test_cell_step_limit(self):
        budget = CellBudget(max_steps=1000)
        outcome = cell("n = 0\nwhile n < 50000:\n    n = n + 1\nresult = n", budget=budget)
        self.assertEqual(outcome.refused, "STEP_LIMIT")
        self.assertEqual((outcome.payload, outcome.receipt["steps"]), (b"", 1000))
        outcome = cell("n = 0\nfor i in range(990):\n    if i >= 0:\n        n = n + 1\nresult = n", budget=budget)
        self.assertEqual(outcome.refused, "STEP_LIMIT")
        self.assertEqual(cell("n = 0\nfor i in range(400):\n    n = n + 1\nresult = n", budget=budget).payload,
                         b"400")
        self.assertEqual(cell("x = range(5000)", budget=budget).refused, "STEP_LIMIT")
        with CodeModeWorker() as worker:
            started = time.monotonic()
            outcome = worker.run("while True:\n    pass", {}, grant=HostGrant(), budget=CellBudget(deadline_s=2.0))
            self.assertEqual(outcome.refused, "STEP_LIMIT")
            self.assertEqual(outcome.receipt["steps"], 10_000)
            self.assertLess(time.monotonic() - started, 2.0)

    def test_cell_payload_bound(self):
        self.assertEqual(codemode.PAYLOAD_CAP, 511)
        self.assertEqual(CellBudget().max_payload_bytes, 511)
        with self.assertRaises(ValueError):
            CellBudget(max_payload_bytes=512)
        for bad in (dict(max_steps=0), dict(max_parallel=33), dict(deadline_s=0), dict(max_steps=True)):
            with self.assertRaises(ValueError):
                CellBudget(**bad)
        source = "result = 'x' * inputs['n']"
        at = cell(source, {"n": 509}, caps=("kv.n",))
        self.assertEqual((len(at.payload), at.refused, at.receipt["elision_spans"]), (511, None, []))
        self.assertEqual(at.payload, b'"' + b"x" * 509 + b'"')
        over = cell(source, {"n": 510}, caps=("kv.n",))
        self.assertLessEqual(len(over.payload), 511)
        self.assertEqual(over.receipt["elision_spans"][0]["end"], 512)
        self.assertEqual(over.receipt["context_bytes"], len(over.payload))
        self.assertEqual(json.loads(over.payload)["raw_bytes"], 512)
        self.assertEqual(cell(source, {"n": 100}, caps=("kv.n",), budget=CellBudget(max_result_bytes=50)).refused,
                         "ARITH_LIMIT")
        self.assertEqual(cell("result = list(range(30))", budget=CellBudget(max_result_bytes=50)).refused,
                         "RESULT_BYTES")

    def test_cell_span_retrieval(self):
        source = ("rows = []\nfor i in range(40):\n    rows = rows + [{'id': i, 'name': 'row' + str(i)}]\n"
                  "result = {'rows': rows}")
        raw = canon({"rows": [{"id": i, "name": "row" + str(i)} for i in range(40)]})
        self.assertGreaterEqual(len(raw), 512)
        store = SpanStore()
        outcome = cell(source, spans=store)
        span = outcome.receipt["elision_spans"][0]
        self.assertEqual(span["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual((span["start"], span["end"]), (0, len(raw)))
        summary = json.loads(outcome.payload)
        self.assertEqual(summary["raw_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(summary["span"], [0, len(raw)])
        self.assertTrue(raw.startswith(summary["head"].encode("ascii")))
        self.assertLess(len(outcome.payload), 512)
        self.assertEqual(outcome.payload_sha256, hashlib.sha256(outcome.payload).hexdigest())
        self.assertNotEqual(outcome.payload_sha256, span["sha256"])
        self.assertEqual(read_span(outcome.receipt, store=store), raw)
        self.assertEqual(outcome.receipt["context_sha256"], outcome.payload_sha256)
        with self.assertRaises(KeyError):
            read_span(outcome.receipt, store=SpanStore())

    def test_cell_fanout_cap(self):
        budget = CellBudget(max_parallel=4)
        echo = Counting(delay=0.02)
        five = "result = call_many([['echo', {'i': 0}], ['echo', {'i': 1}], ['echo', {'i': 2}], " \
               "['echo', {'i': 3}], ['echo', {'i': 4}]])"
        outcome = cell(five, caps=("tool.echo",), tools={"echo": echo}, budget=budget)
        self.assertEqual(echo.calls, 0)
        self.assertEqual(outcome.refused, "FANOUT_LIMIT")
        four = "result = call_many([['echo', {'i': 0}], ['echo', {'i': 1}], ['echo', {'i': 2}], ['echo', {'i': 3}]])"
        outcome = cell(four, caps=("tool.echo",), tools={"echo": echo}, budget=budget)
        self.assertIsNone(outcome.refused)
        self.assertEqual(json.loads(outcome.payload), [{"echo": {"i": i}} for i in range(4)])
        self.assertEqual(echo.calls, 4)
        self.assertLessEqual(echo.peak, 4)
        self.assertEqual([c["tool"] for c in outcome.receipt["calls"]], ["echo"] * 4)
        self.assertEqual(CellBudget().max_parallel, 32)

    def test_cell_reducers_deterministic(self):
        rows = [{"n": "a", "v": 3}, {"n": "b", "v": 5}, {"n": "c", "v": 3}, {"n": "d", "v": 5}, {"n": "e"}]
        outcome = cell("r = inputs['rows']\nresult = [top_k_numeric(r, 'v', 3), project_fields(r, ['n']), "
                       "filter_substr(r, 'n', 'c'), group_by(r, 'v')]", {"rows": rows}, caps=("kv.rows",))
        top, names, found, groups = json.loads(outcome.payload)
        self.assertEqual([r["n"] for r in top], ["b", "d", "a"])
        self.assertEqual(names, [{"n": x} for x in "abcde"])
        self.assertEqual(found, [{"n": "c", "v": 3}])
        self.assertEqual(list(groups), ["3", "5"])


class WorkerTests(unittest.TestCase):
    def test_worker_warm_and_deadline_kill_reap(self):
        grant = HostGrant(capabilities=("kv.n",))
        with CodeModeWorker() as worker:
            first = worker.pid
            a = worker.run("result = inputs['n'] * 2", {"n": 21}, grant=grant)
            b = worker.run("result = inputs['n'] + 1", {"n": 21}, grant=grant)
            self.assertEqual((a.payload, b.payload), (b"42", b"22"))
            self.assertEqual((worker.pid, worker.starts), (first, 1))
            names = {name.upper() for name in worker.env_names}
            self.assertLessEqual(names, {"SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "TMPDIR", "WINDIR", "PATHEXT",
                                         "LANG", "LC_ALL", "TZ", "HOME", "USERPROFILE", "APPDATA",
                                         "LOCALAPPDATA"})
            if os.name == "nt":
                wanted = {"SYSTEMROOT", "COMSPEC", "TEMP", "TMP"} & {k.upper() for k in os.environ}
                self.assertLessEqual(wanted, names)
            started = time.monotonic()
            hang = worker.run("n = 0\nwhile True:\n    n = n + 1", {}, grant=grant,
                              budget=CellBudget(max_steps=50_000_000, deadline_s=0.5))
            self.assertLess(time.monotonic() - started, 5.0)
            self.assertEqual(hang.refused, "DEADLINE_EXCEEDED")
            self.assertEqual((hang.payload, hang.widget, hang.receipt["calls"], hang.receipt["steps"]),
                             (b"", None, [], 0))
            self.assertEqual(hang.receipt["refusal_codes"], ["DEADLINE_EXCEEDED"])
            self.assertEqual(worker.kills, 1)
            self.assertIsNotNone(worker.last_returncode)
            self.assertIsNone(worker.pid)
            again = worker.run("result = 7", {}, grant=grant)
            self.assertEqual(again.payload, b"7")
            self.assertNotEqual(worker.pid, first)
            self.assertEqual(worker.starts, 2)
        self.assertIsNone(worker.pid)
        self.assertEqual(worker.last_returncode, 0)


class ReviewRegressionTests(unittest.TestCase):
    def test_bytes_literals_and_defensive_arithmetic(self):
        for source in ("result = b'x' * 1000000", "result = b'a' + b'b'"):
            self.assertEqual(cell(source).refused, "LINT_NODE")
        guard = codemode._arith_guard(4)
        for value in (b"abc", bytearray(b"abc")):
            for op, a, b in (("mul", value, 2), ("mul", 2, value), ("add", value, value)):
                with self.assertRaises(codemode._Refusal) as caught:
                    guard(op, a, b)
                self.assertEqual(caught.exception.code, "ARITH_LIMIT")
            self.assertEqual(guard("mul", value, 1), value)

    def test_loop_control_context(self):
        for stmt in ("break", "continue"):
            for source in (stmt, "if True:\n    " + stmt,
                           "for i in range(1):\n    pass\nelse:\n    " + stmt):
                with self.assertRaises(codemode._Refusal) as caught:
                    codemode.lint(source)
                self.assertEqual(caught.exception.code, "LINT_SYNTAX")
                self.assertEqual(cell(source).refused, "LINT_SYNTAX")
            self.assertIsNone(cell("for i in range(1):\n    if True:\n        " + stmt).refused)
        self.assertIsNone(cell("for i in range(1):\n    for j in range(0):\n        pass\n"
                               "    else:\n        break").refused)

    def test_compile_syntax_backstop(self):
        with patch.object(codemode, "compile", side_effect=SyntaxError, create=True):
            self.assertEqual(cell("result = 1").refused, "LINT_SYNTAX")

    def test_final_execution_deadline(self):
        ticks = iter((0.0, 0.0, 0.002))
        outcome = cell("result = sum(range(10))", budget=CellBudget(deadline_s=0.001),
                       clock=lambda: next(ticks))
        self.assertEqual(outcome.refused, "DEADLINE_EXCEEDED")
        self.assertEqual((outcome.payload, outcome.widget), (b"", None))

    def test_post_serialization_deadline(self):
        for source in ("result = [1, 2, 3]", "result = 'x' * 600"):
            ticks = iter((0.0, 0.0, 0.0, 0.002))
            outcome = cell(source, budget=CellBudget(deadline_s=0.001), clock=lambda: next(ticks))
            self.assertEqual(outcome.refused, "DEADLINE_EXCEEDED")
            self.assertEqual((outcome.payload, outcome.widget), (b"", None))
            self.assertEqual(outcome.receipt["elision_spans"], [])

    def test_fanout_partial_failure_keeps_completed_accounting(self):
        def boom(_args):
            raise RuntimeError("boom")

        def bad_json(_args):
            return {"bad": float("nan")}

        for fail_name, fail_fn, expected in (("boom", boom, "TOOL_ERROR"),
                                             ("bad", bad_json, "TOOL_OUTPUT_NOT_JSON")):
            for order in ((("ok", {}), (fail_name, {})), ((fail_name, {}), ("ok", {}))):
                echo = Counting()
                source = f"result = call_many({list(order)!r})"
                outcome = cell(source, caps=("tool.ok", "tool." + fail_name),
                               tools={"ok": echo, fail_name: fail_fn})
                self.assertEqual(outcome.refused, expected)
                self.assertEqual(outcome.payload, b"")
                self.assertEqual(echo.calls, 1)
                self.assertEqual([c["tool"] for c in outcome.receipt["calls"]], ["ok"])
                self.assertGreater(outcome.receipt["tool_bytes"], 0)

    def test_elision_refused_when_span_store_cannot_retain(self):
        small_store = SpanStore(max_entries=4, max_bytes=600)
        outcome = cell("result = 'x' * 700", spans=small_store)
        self.assertEqual(outcome.refused, "RESULT_BYTES")
        self.assertEqual((outcome.payload, outcome.widget, outcome.receipt["elision_spans"]), (b"", None, []))
        zero_entries = SpanStore(max_entries=0, max_bytes=64 << 20)
        outcome2 = cell("result = 'x' * 700", spans=zero_entries)
        self.assertEqual(outcome2.refused, "RESULT_BYTES")
        self.assertEqual(outcome2.receipt["elision_spans"], [])

    def test_bounded_result_encoding_refuses_aliased_dag_early(self):
        import tracemalloc
        tracemalloc.start()
        try:
            outcome = cell("row = [0] * 1024\nresult = [row] * 1024",
                           budget=CellBudget(max_result_bytes=1024, deadline_s=5.0))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(outcome.refused, "RESULT_BYTES")
        self.assertEqual(outcome.payload, b"")
        self.assertLess(peak, 512 * 1024)
        # Deadline is also checked during incremental encoding of large valid structures.
        now = [0.0]

        def slow_clock():
            now[0] += 0.0002
            return now[0]

        timed = cell("result = [1] * 200", budget=CellBudget(max_result_bytes=10000, deadline_s=0.0005),
                     clock=slow_clock)
        self.assertEqual(timed.refused, "DEADLINE_EXCEEDED")
        self.assertEqual(timed.payload, b"")

    def test_bounded_widget_and_tool_encoding_refuses_aliased_dag_early(self):
        import tracemalloc
        tracemalloc.start()
        try:
            w_out = cell("row = [0] * 1024\nrows = [row] * 1024\n"
                         "emit_widget({'kind': 'progress', 'extra': rows})\nresult = 1")
            _, w_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(w_out.refused, "WIDGET_INVALID")
        self.assertEqual((w_out.payload, w_out.widget), (b"", None))
        self.assertLess(w_peak, 512 * 1024)
        now = [0.0]

        def slow_clock():
            now[0] += 0.0002
            return now[0]

        timed = cell("emit_widget({'kind': 'progress', 'extra': [1] * 200})\nresult = 1",
                     budget=CellBudget(deadline_s=0.0005), clock=slow_clock)
        self.assertEqual(timed.refused, "DEADLINE_EXCEEDED")
        self.assertEqual((timed.payload, timed.widget), (b"", None))
        echo = Counting()
        arg_out = cell("row = [0] * 1024\nrows = [row] * 1024\nresult = call('echo', {'extra': rows})",
                       caps=("tool.echo",), tools={"echo": echo}, budget=CellBudget(max_tool_bytes=1024))
        self.assertEqual(arg_out.refused, "ARGS_NOT_JSON")
        self.assertEqual(echo.calls, 0)

    def test_bounded_str_inplace_augassign_and_worker_post_deadline(self):
        import tracemalloc
        tracemalloc.start()
        try:
            str_out = cell("row = [0] * 1024\nrows = [row] * 1024\nresult = str(rows)",
                           budget=CellBudget(max_result_bytes=1024))
            _, str_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(str_out.refused, "RESULT_BYTES")
        self.assertLess(str_peak, 512 * 1024)
        # isinstance with str/range and in-place list += / *= aliasing semantics remain intact.
        alias = cell("x = [1]\ny = x\nx += [2]\nx *= 2\n"
                     "result = [y, isinstance('a', str), isinstance('a', (int, str)), str(42)]")
        self.assertIsNone(alias.refused)
        self.assertEqual(json.loads(alias.payload), [[1, 2, 1, 2], True, True, "42"])
        over_aug = cell("x = [0] * 10\nx += [0] * 10", budget=CellBudget(max_result_bytes=15))
        self.assertEqual(over_aug.refused, "ARITH_LIMIT")
        # Worker rechecks parent deadline after validating response and span transfer.
        from unittest import mock
        with CodeModeWorker() as worker:
            ticks = iter([100.0, 100.0, 101.0, 101.0, 101.0])
            with mock.patch.object(codemode_worker.time, "monotonic", side_effect=lambda: next(ticks, 101.0)):
                expired = worker.run("result = 'x' * 600", {}, grant=HostGrant(), budget=CellBudget(deadline_s=0.5))
            self.assertEqual(expired.refused, "DEADLINE_EXCEEDED")
            self.assertEqual((expired.payload, expired.widget), (b"", None))

    def test_bounded_sum_and_group_by_refuse_aliased_dag_early(self):
        import tracemalloc
        tracemalloc.start()
        try:
            s_out = cell("row = [0] * 1024\nrows = [row] * 1024\nresult = sum(rows, [])",
                         budget=CellBudget(max_result_bytes=1024))
            _, s_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(s_out.refused, "ARITH_LIMIT")
        self.assertLess(s_peak, 512 * 1024)
        tracemalloc.start()
        try:
            g_out = cell("row = [0] * 1024\nrows = [row] * 1024\nresult = group_by([{'v': rows}], 'v')",
                         budget=CellBudget(max_result_bytes=1024))
            _, g_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(g_out.refused, "RESULT_BYTES")
        self.assertLess(g_peak, 512 * 1024)
        ok = cell("result = [sum([1, 2, 3]), sum([[1], [2]], []), group_by([{'k': 1}, {'k': 1}], 'k')]")
        self.assertIsNone(ok.refused)
        self.assertEqual(json.loads(ok.payload), [6, [1, 2], {"1": [{"k": 1}, {"k": 1}]}])

    def test_slice_store_refused_and_project_fields_bounded(self):
        slice_out = cell("result = [0] * 10\nresult[len(result):] = result")
        self.assertEqual(slice_out.refused, "LINT_NODE")
        # Read-only slicing remains allowed.
        self.assertEqual(json.loads(cell("a = [1, 2, 3]\nresult = a[1:3]").payload), [2, 3])
        import tracemalloc
        tracemalloc.start()
        try:
            proj_out = cell(
                "row = {}\nfor i in range(1024):\n    row['k' + str(i)] = i\n"
                "fields = list(row)\nrows = [row] * 1024\nresult = project_fields(rows, fields)",
                budget=CellBudget(max_result_bytes=1024),
            )
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(proj_out.refused, "RESULT_BYTES")
        self.assertLess(peak, 1024 * 1024)

    def test_recursive_container_comparison_bounded(self):
        t0 = time.monotonic()
        dag = cell(
            "a = [0]\nb = [0]\nfor i in range(25):\n    a = [a, a]\n    b = [b, b]\nresult = a == b",
            budget=CellBudget(max_result_bytes=1024, deadline_s=0.5),
        )
        elapsed = time.monotonic() - t0
        self.assertIn(dag.refused, ("ARITH_LIMIT", "DEADLINE_EXCEEDED"))
        self.assertLess(elapsed, 0.5)
        # Chained comparisons preserve exact short-circuit semantics.
        chained = cell("x = 5\nresult = [0 < x < 10, 10 < x < 20, sorted([3, 1, 2]), min(3, 1), max([2, 9])]")
        self.assertIsNone(chained.refused)
        self.assertEqual(json.loads(chained.payload), [True, False, [1, 2, 3], 1, 9])

    def test_set_dict_subscript_hashable_keys_bounded(self):
        prefix = "a = (0,)\nb = (0,)\nfor i in range(25):\n    a = (a, a)\n    b = (b, b)\n"
        cases = (
            "s = {a, b}\nresult = len(s)",
            "d = {a: 1, b: 2}\nresult = len(d)",
            "s = set([a, b])\nresult = len(s)",
            "d = dict([(a, 1), (b, 2)])\nresult = len(d)",
            "d = {}\nd[a] = 1\nresult = d[b]",
        )
        for tail in cases:
            with self.subTest(tail=tail):
                t0 = time.monotonic()
                out = cell(prefix + tail, budget=CellBudget(deadline_s=0.05))
                elapsed = time.monotonic() - t0
                self.assertIn(out.refused, ("ARITH_LIMIT", "DEADLINE_EXCEEDED"))
                self.assertLess(elapsed, 0.25)
        ok = cell("d = {'a': 1}\nd['b'] = 2\nd2 = {**d, 'c': 3}\ns = {1, 2}\n"
                  "result = [d2['a'], d2['c'], len(s), len(set([1, 2, 2])), "
                  "dict([('k', 7)])['k'], isinstance(s, set), isinstance(d, dict)]")
        self.assertIsNone(ok.refused)
        self.assertEqual(json.loads(ok.payload), [1, 3, 2, 2, 7, True, True])

    def test_isinstance_dag_and_list_tuple_constructors_bounded(self):
        import tracemalloc
        tracemalloc.start()
        try:
            t0 = time.monotonic()
            dag_ok = cell("tp = (str,)\nfor i in range(16):\n    tp = (tp, tp)\n"
                          "result = [isinstance(1, tp), isinstance('a', tp), "
                          "isinstance([1], list), isinstance((1,), tuple)]",
                          budget=CellBudget(max_result_bytes=1024, deadline_s=0.1))
            dt = time.monotonic() - t0
            deep = cell("tp = (str,)\nfor i in range(40):\n    tp = (tp, tp)\n"
                        "result = isinstance(1, tp)",
                        budget=CellBudget(max_result_bytes=1024, deadline_s=0.1))
            big_list = cell("result = list(enumerate(range(100001)))",
                            budget=CellBudget(max_steps=100000, max_result_bytes=1024, deadline_s=0.1))
            big_tup = cell("result = tuple(enumerate(range(100001)))",
                           budget=CellBudget(max_steps=100000, max_result_bytes=1024, deadline_s=0.1))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIsNone(dag_ok.refused)
        self.assertEqual(json.loads(dag_ok.payload), [False, True, True, True])
        self.assertLess(dt, 0.1)
        self.assertEqual(deep.refused, "ARITH_LIMIT")
        self.assertIn(big_list.refused, ("RESULT_BYTES", "DEADLINE_EXCEEDED"))
        self.assertIn(big_tup.refused, ("RESULT_BYTES", "DEADLINE_EXCEEDED"))
        self.assertLess(peak, 1024 * 1024)

    def test_huge_int_string_limit_refused_and_worker_span_retention_checked(self):
        big_int = cell("result = 10 ** 5000")
        self.assertEqual(big_int.refused, "RESULT_NOT_JSON")
        self.assertEqual((big_int.payload, big_int.widget), (b"", None))
        with CodeModeWorker(spans=SpanStore(max_entries=4, max_bytes=10)) as worker:
            denied = worker.run("result = 'x' * 1000", {}, grant=HostGrant())
            self.assertEqual(denied.refused, "RESULT_BYTES")
            self.assertEqual((denied.payload, denied.widget, denied.receipt["elision_spans"]), (b"", None, []))
            self.assertEqual(worker.kills, 0)
            self.assertEqual(worker.run("result = 7", {}, grant=HostGrant()).payload, b"7")

    def test_range_budget_boundary_and_overflow(self):
        budget = CellBudget(max_steps=10)
        for expression in ("range(12)", "range(10000000)", "range(10 ** 100)", "range(24, 0, -2)"):
            self.assertEqual(cell("result = sum(" + expression + ")", budget=budget).refused, "STEP_LIMIT")
        for expression in ("range(11)", "range(22, 0, -2)", "range(0)"):
            self.assertIsNone(cell("result = sum(" + expression + ")", budget=budget).refused)

    def test_dotted_tool_abi_and_reserved_names(self):
        for name in ("echo.fetch", "echo.fetch.more"):
            echo = Counting()
            outcome = cell(f"result = call('{name}', {{}})", caps=("tool." + name,), tools={name: echo})
            self.assertIsNone(outcome.refused)
            self.assertEqual(echo.calls, 1)
            self.assertEqual(cell(f"result = call('{name}', {{}})", tools={name: echo}).refused,
                             "TOOL_NOT_GRANTED")
        for name in ("host", "host.approve", "echo.fetch.more.deep", "echo..fetch", "Echo.fetch", "x" * 61):
            echo = Counting()
            self.assertEqual(cell(f"result = call('{name}', {{}})", tools={name: echo}).refused, "TOOL_UNKNOWN")
            self.assertEqual(echo.calls, 0)

    def test_response_frame_escaping_bound(self):
        store = SpanStore()
        outcome = cell("result = '\\\\' * 2000", spans=store)
        span = outcome.receipt["elision_spans"][0]
        held = [[span["sha256"], read_span(outcome.receipt, store=store).decode("ascii")]]
        size = len(canon(codemode_worker._outcome_frame(outcome, held)))
        for limit, expected in ((size, None), (size - 1, "RESPONSE_BYTES")):
            stream = io.BytesIO()
            codemode_worker._write_outcome(stream, outcome, held, limit)
            self.assertLessEqual(len(stream.getvalue()) - 4, limit)
            stream.seek(0)
            decoded, _ = codemode_worker._validated_outcome(codemode_worker._read(stream, limit))
            self.assertEqual(decoded.refused, expected)
        stream = io.BytesIO()
        with self.assertRaises(ValueError):
            codemode_worker._write(stream, {"x": "\\" * 100}, 10)
        self.assertEqual(stream.getvalue(), b"")

    def test_worker_large_escaped_result(self):
        with CodeModeWorker() as worker:
            outcome = worker.run("result = '\\\\' * 17000000", {}, grant=HostGrant(),
                                 budget=CellBudget(max_result_bytes=40 << 20, deadline_s=60))
            self.assertEqual(outcome.refused, "RESPONSE_BYTES")
            self.assertEqual(worker.kills, 0)
            self.assertEqual(worker.run("result = 7", {}, grant=HostGrant()).payload, b"7")

    def test_malformed_outcome_schema_and_reap(self):
        good = codemode_worker._outcome_frame(cell("result = 1"), [])
        bad = [{"op": "outcome"}, None]
        for key in good:
            frame = copy.deepcopy(good)
            del frame[key]
            bad.append(frame)
        for key, value in (("payload", 1), ("payload", "\u0080"), ("payload_sha256", "0" * 64),
                           ("receipt", []), ("widget", []), ("refused", False), ("spans", None)):
            bad.append(dict(good, **{key: value}))
        for key in good["receipt"]:
            frame = copy.deepcopy(good)
            frame["receipt"][key] = False
            bad.append(frame)
        span_out = cell("result = 'x' * 600")
        span_frame = codemode_worker._outcome_frame(span_out, [["0" * 64, "bad"]])
        bad.append(span_frame)
        # One real child per malformed reply verifies every refusal kills and reaps.
        with CodeModeWorker() as worker:
            for frame in bad:
                worker._ensure()
                proc, reader = worker._proc, worker._reader
                with patch.object(worker, "_next", return_value=frame):
                    outcome = worker.run("result = 1", {}, grant=HostGrant())
                self.assertEqual(outcome.refused, "WORKER_LOST", frame)
                self.assertIsNone(worker.pid)
                self.assertIsNotNone(proc.returncode)
                self.assertFalse(reader.is_alive())
                self.assertTrue(proc.stdin.closed and proc.stdout.closed)


class ClassifierTests(unittest.TestCase):
    @staticmethod
    def runner():
        path = pathlib.Path(__file__).resolve().parents[4] / "tools" / "check_c_w1_1_codemode.py"
        spec = importlib.util.spec_from_file_location("check_c_w11", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_classifier_consumes_whole_report(self):
        runner = self.runner()
        test_id = "example.Tests.test_one"
        head = ("F\n" + runner.RULE_EQ + "\nFAIL: test_one (" + test_id + ")\n" + runner.RULE_DASH +
                '\nTraceback (most recent call last):\n  File "test.py", line 1, in test_one\n'
                '    self.assertEqual(1, 2)\nAssertionError: 1 != 2')
        foot = "\n\n" + runner.RULE_DASH + "\nRan 1 test in 0.001s\n\nFAILED (failures=1)\n"
        self.assertIsNone(runner.classify_killed(1, "", head + foot, test_id))
        for extra in ("\nValueError: unrelated failure", "\n  ValueError: unrelated failure",
                      "\nTraceback (most recent call last):", "\n  Traceback (most recent call last):",
                      "\nunknown", "\n  unknown", "\n", "\nAssertionError: second"):
            self.assertIsNotNone(runner.classify_killed(1, "", head + extra + foot, test_id), extra)
        for report in (head.replace("AssertionError:", "TypeError:") + foot,
                       head + foot + "junk", head + foot + "\n"):
            self.assertIsNotNone(runner.classify_killed(1, "", report, test_id))
        for left, right in (({"open"}, set()), ("a" * 64, "b" * 64),
                            ((None, b"0"), ("CELL_ERROR", b"")),
                            ((None, {"tag": 5}), (None, {"tag": 0}))):
            with self.assertRaises(AssertionError) as caught:
                self.assertEqual(left, right)
            report_head = head.rsplit("AssertionError:", 1)[0] + "AssertionError: " + str(caught.exception)
            self.assertIsNone(runner.classify_killed(1, "", report_head + foot, test_id))
            for extra in ("\nValueError: unrelated failure", "\n  Traceback (most recent call last):",
                          "\nunknown", "\n  unknown", "\n"):
                self.assertIsNotNone(runner.classify_killed(1, "", report_head + extra + foot, test_id))

    def test_classifier_subprocess_import_is_runner_local(self):
        runner = self.runner()
        tree = ast.parse(pathlib.Path(runner.__file__).read_text(encoding="ascii"))
        imports = [node for node in ast.walk(tree) if isinstance(node, ast.Import) and
                   any(alias.name == "subprocess" for alias in node.names)]
        self.assertEqual(len(imports), 1)
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "run_tests")
        self.assertIn(imports[0], function.body)


class InvariantTests(unittest.TestCase):
    def test_no_network_calls_or_listeners(self):
        seen, active = [], threading.Event()

        def hook(event, args):
            if active.is_set() and (event.startswith("socket.") or event.startswith("urllib")):
                seen.append(event)

        sys.addaudithook(hook)
        active.set()
        try:
            echo = Counting()
            cell("result = call_many([['echo', {}], ['echo', {}]])", caps=("tool.echo",), tools={"echo": echo})
            with CodeModeWorker() as worker:
                worker.run("result = 1", {}, grant=HostGrant())
        finally:
            active.clear()
        self.assertEqual(seen, [])
        banned = {"socket", "ssl", "http", "urllib", "asyncio", "selectors", "socketserver", "ftplib",
                  "smtplib", "xmlrpc", "multiprocessing"}
        for module in (codemode, codemode_worker, codemode_bridge):
            tree = ast.parse(pathlib.Path(module.__file__).read_text(encoding="ascii"))
            for node in ast.walk(tree):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else (
                    [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
                for name in names:
                    self.assertNotIn(name.split(".")[0], banned, module.__name__)

    def test_frozen_tool_head_and_abi_vector_unchanged(self):
        self.assertEqual(ir.TOOL_HEAD_SHA256, HEAD_SHA256)
        self.assertEqual(hashlib.sha256(ir.FROZEN_TOOL_HEAD.encode("ascii")).hexdigest(), HEAD_SHA256)
        self.assertEqual(ir.ARCHETYPES, ("ComparisonTable", "DataChart", "CitationCard", "MediaPreviewCard",
                                         "DiffAndFormCard"))
        self.assertEqual([t[0] for t in ir._TOOLS], ["inspect", "emit", "read", "operate"])
        self.assertEqual(hashlib.sha256(polyglot_abi.vector_image()).hexdigest(), VECTOR_SHA256)
        self.assertEqual(polyglot_abi.RESERVED_SPACE, "host")
        self.assertLessEqual(set(codemode.KIT_ARCHETYPES.values()), set(ir.ARCHETYPES))

    def test_cell_deep_ast_refused_in_process_and_worker(self):
        deep = "result = " + "-" * 500 + "1"
        out = cell(deep)
        self.assertEqual(out.refused, "LINT_DEPTH")
        with CodeModeWorker() as worker:
            bad = worker.run(deep, {}, grant=HostGrant())
            self.assertEqual(bad.refused, "LINT_DEPTH")
            ok = worker.run("result = 7", {}, grant=HostGrant())
            self.assertIsNone(ok.refused)
            self.assertEqual(json.loads(ok.payload.decode("ascii")), 7)


if __name__ == "__main__":
    unittest.main()
