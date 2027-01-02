"""Code-mode cells: a linted Python subset that reduces tool output before it reaches context.

A cell is source text in a small Python subset. ``run_cell`` parses it and refuses it on any node,
name or call target outside the allowlist, before one statement runs. It then charges one step at
every statement (loop bodies included), guards the operations that can grow without bound and charges
what they build to one cumulative allocation budget (``_codemode_guards``), and runs the cell in a
fresh namespace holding a detached copy of the granted inputs. A cell reads ``inputs``,
may call ``call``, ``call_many``, ``emit_widget``, the four local reducers and 20 builtins, and sets
``result``.

Capabilities follow ``polyglot_abi``: ``tool.<name>`` lets a cell call a host handler, ``kv.<key>``
shows it ``inputs[key]``, ``widget.<archetype_lower>`` lets it emit that widget. A grant that holds
any tier S0 name (``host`` and its dotted names, the reserved marks) refuses the whole cell before it
runs, and a registered handler whose ``tool.<name>`` is not granted is refused before it is invoked.

The payload is the canonical JSON of ``result`` and is at most ``max_payload_bytes`` (511 at most, so
every payload is under 512 bytes). A larger result is summarized to fit, with one elision span
``[0, raw_bytes)`` carrying the SHA-256 of the full raw bytes, which stay retrievable from a bounded
``SpanStore`` through ``read_span``. A refused cell returns no payload and no widget, only its receipt.

Standard library only. No sockets; threads only inside ``call_many``'s bounded pool.
"""

from __future__ import annotations

import ast
import builtins
import datetime
import hashlib
import json
import math
import re
import sys as _sys
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from io import BytesIO as _BytesIO

from ..plugin_host import polyglot_abi
from ..plugin_host.polyglot_abi import HostGrant
from ._codemode_builtins import _BoundedBuiltins
from ._codemode_guards import (MAX_ALLOC_BYTES, MAX_INT_BITS, MAX_JSON_DEPTH, _aug_guard, _arith_guard,
                               _CellGuards, _literal_cost, _Refusal)

__all__ = [
    "BUILTINS", "CellBudget", "CellOutcome", "KIT_ARCHETYPES", "PAYLOAD_CAP", "RECEIPT_KEYS",
    "SCHEMA", "SpanStore", "SPANS", "canonical_json", "check_grant", "lint", "read_span",
    "refused_outcome", "run_cell",
]

SCHEMA = "csl-codemode-cell/1"
PAYLOAD_CAP = 511
PAYLOAD_MIN = 192
MAX_SOURCE_CHARS = 65536
MAX_NODES = 4096
MAX_STEPS = 100_000_000
MAX_KEY_NODES = 4096
RECEIPT_KEYS = ("schema", "day", "input_sha256", "calls", "tool_bytes", "context_bytes", "steps",
                "refusal_codes", "context_sha256", "elision_spans")

BUILTINS = frozenset((
    "len", "min", "max", "sum", "sorted",
    "abs", "round", "int", "float",
    "str", "bool", "dict", "list", "tuple", "set",
    "range", "enumerate", "isinstance", "any", "all",
))
REDUCERS = ("filter_substr", "project_fields", "group_by", "top_k_numeric")
HOST_CALLS = ("call", "call_many", "emit_widget")
CALLABLE = BUILTINS | frozenset(REDUCERS) | frozenset(HOST_CALLS)
# Never callable and never readable by name, whatever the builtin subset holds.
DENIED_NAMES = frozenset(("open", "getattr", "setattr", "delattr", "globals", "locals", "vars", "type",
                          "object", "compile", "eval", "exec", "__import__", "input", "breakpoint"))
# Kit kinds that become an S1 archetype; their capability is ``widget.`` + the archetype lower cased.
KIT_ARCHETYPES = {"table": "ComparisonTable", "metric": "DataChart", "diff": "DiffAndFormCard"}
KIT_KINDS = frozenset(KIT_ARCHETYPES) | {"approval", "progress"}
MAX_WIDGET_BYTES = 16384

_ALLOWED = (
    ast.Module, ast.Expr, ast.Assign, ast.AugAssign, ast.If, ast.For, ast.While, ast.Break,
    ast.Continue, ast.Pass, ast.Name, ast.Load, ast.Store, ast.Constant, ast.BinOp, ast.UnaryOp,
    ast.BoolOp, ast.Compare, ast.IfExp, ast.Call, ast.keyword, ast.Attribute, ast.Subscript, ast.Slice,
    ast.Tuple, ast.List, ast.Dict, ast.Set, ast.operator, ast.unaryop, ast.boolop, ast.cmpop,
)
_KEY = re.compile(r"[a-z][a-z0-9_]{0,31}", re.ASCII)


@dataclass(frozen=True, slots=True)
class CellBudget:
    """Per-cell limits. Every field is an exact int (``deadline_s`` a finite positive number)."""
    max_steps: int = 10_000
    max_tool_bytes: int = 8 << 20
    max_result_bytes: int = 8 << 20
    max_payload_bytes: int = PAYLOAD_CAP
    max_parallel: int = 32
    deadline_s: float = 5.0
    max_alloc_bytes: int = MAX_ALLOC_BYTES

    def __post_init__(self):
        for name, low, high in (("max_steps", 1, MAX_STEPS), ("max_tool_bytes", 0, 1 << 30),
                                ("max_result_bytes", 1, 1 << 30),
                                ("max_payload_bytes", PAYLOAD_MIN, PAYLOAD_CAP), ("max_parallel", 1, 32),
                                ("max_alloc_bytes", 1, 4 << 30)):
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"{name} must be an int from {low} to {high}")
        d = self.deadline_s
        if type(d) not in (int, float) or not math.isfinite(d) or not 0 < d <= 3600:
            raise ValueError("deadline_s must be a finite number of seconds in (0, 3600]")


@dataclass(frozen=True, slots=True)
class CellOutcome:
    payload: bytes
    payload_sha256: str
    receipt: dict
    widget: dict | None
    refused: str | None


def _check_json(value, depth, code):
    if depth > MAX_JSON_DEPTH:
        raise _Refusal(code)
    t = type(value)
    if t is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise _Refusal(code)
            _check_json(item, depth + 1, code)
    elif t is list or t is tuple:
        for item in value:
            _check_json(item, depth + 1, code)
    elif t is float:
        if not math.isfinite(value):
            raise _Refusal(code)
    elif t is int:
        if value.bit_length() > MAX_INT_BITS:
            raise _Refusal(code)
    elif value is not None and t is not str and t is not bool:
        raise _Refusal(code)


def _encode_bounded(value, code: str, *, max_bytes: int, limit_code: str = "RESULT_BYTES",
                    deadline_check=None) -> bytes:
    """Incrementally validate and serialize canonical ASCII JSON, refusing over ``max_bytes`` early."""
    output = _BytesIO()
    total = nodes = 0

    def emit(piece: bytes) -> None:
        nonlocal total
        total += len(piece)
        if total > max_bytes:
            raise _Refusal(limit_code)
        output.write(piece)

    def walk(item, depth: int) -> None:
        nonlocal nodes
        if depth > MAX_JSON_DEPTH:
            raise _Refusal(code)
        nodes += 1
        if deadline_check is not None and (nodes & 63) == 0:
            deadline_check()
        t = type(item)
        if t is dict:
            n = len(item)
            if n and total + 6 * n + 1 > max_bytes:
                raise _Refusal(limit_code)
            keys = list(item.keys())
            for key in keys:
                if type(key) is not str:
                    raise _Refusal(code)
            keys.sort()
            emit(b"{")
            for idx, k in enumerate(keys):
                if idx:
                    emit(b",")
                if len(k) + 2 > max_bytes - total:
                    raise _Refusal(limit_code)
                emit(json.dumps(k, ensure_ascii=True).encode("ascii"))
                emit(b":")
                walk(item[k], depth + 1)
            emit(b"}")
        elif t is list or t is tuple:
            n = len(item)
            if n and total + 2 * n + 1 > max_bytes:
                raise _Refusal(limit_code)
            emit(b"[")
            for idx, elem in enumerate(item):
                if idx:
                    emit(b",")
                walk(elem, depth + 1)
            emit(b"]")
        elif t is str:
            if len(item) + 2 > max_bytes - total:
                raise _Refusal(limit_code)
            emit(json.dumps(item, ensure_ascii=True).encode("ascii"))
        elif t is bool:
            emit(b"true" if item else b"false")
        elif item is None:
            emit(b"null")
        elif t is int:
            if item.bit_length() > MAX_INT_BITS:
                raise _Refusal(code)
            try:
                emit(str(item).encode("ascii"))
            except ValueError:
                raise _Refusal(code) from None
        elif t is float:
            if not math.isfinite(item):
                raise _Refusal(code)
            emit(json.dumps(item, ensure_ascii=True, allow_nan=False).encode("ascii"))
        else:
            raise _Refusal(code)

    try:
        walk(value, 0)
    except (RecursionError, ValueError):
        raise _Refusal(code) from None
    finally:
        del walk  # Break the recursive closure's reference to the buffer and deadline callback.
    return output.getvalue()


def canonical_json(value, code="NOT_JSON") -> bytes:
    """Sorted-key, compact, ASCII JSON of exact JSON types; refuses anything else with ``code``."""
    _check_json(value, 0, code)
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("ascii")
    except (ValueError, TypeError, RecursionError):
        raise _Refusal(code) from None


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def lint(source) -> ast.Module:
    """Parse a cell and refuse anything outside the subset. Raises ``_Refusal`` with a LINT_ code."""
    if type(source) is not str or len(source) > MAX_SOURCE_CHARS or not source.isascii():
        raise _Refusal("LINT_SOURCE")
    try:
        tree = ast.parse(source, "<cell>", "exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise _Refusal("LINT_SYNTAX") from None
    # Grow a breadth-first queue in place. Size wins over every node error, and
    # the level boundaries give us depth without another walk of ordinary cells.
    nodes = [tree]
    if len(nodes) > MAX_NODES:
        raise _Refusal("LINT_SIZE")
    level_end = 1
    depth = 0
    for index, node in enumerate(nodes):
        if index == level_end:
            depth += 1
            level_end = len(nodes)
        if node._fields:
            for child in ast.iter_child_nodes(node):
                nodes.append(child)
                if len(nodes) > MAX_NODES:
                    raise _Refusal("LINT_SIZE")
    has_control = False
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            raise _Refusal("LINT_IMPORT")
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                raise _Refusal("LINT_PRIVATE_ATTRIBUTE")
            if not isinstance(node.ctx, ast.Load):
                raise _Refusal("LINT_ATTRIBUTE_STORE")
        if isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load):
            if isinstance(node.slice, ast.Slice):
                raise _Refusal("LINT_NODE")
        if not isinstance(node, _ALLOWED):
            raise _Refusal("LINT_NODE")
        if isinstance(node, ast.Constant) and type(node.value) is bytes:
            raise _Refusal("LINT_NODE")
        if isinstance(node, ast.Name):
            if node.id.startswith("_") or node.id in DENIED_NAMES:
                raise _Refusal("LINT_NAME")
            if not isinstance(node.ctx, ast.Load) and node.id in CALLABLE:
                raise _Refusal("LINT_REBIND")
        elif isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in CALLABLE:
                raise _Refusal("LINT_CALL_TARGET")
            if any(isinstance(a, ast.Starred) for a in node.args) or any(
                    k.arg is None or not isinstance(k.value, ast.Constant) for k in node.keywords):
                raise _Refusal("LINT_CALL_ARGS")
        elif isinstance(node, (ast.Break, ast.Continue)):
            has_control = True
    if has_control:
        _check_loop_control(tree)
    elif depth > 64:
        raise _Refusal("LINT_DEPTH")
    return tree


def _check_loop_control(tree):
    # With break/continue, depth and control errors compete in reverse child order.
    stack = [(tree, 0, 0)]
    while stack:
        node, loop_depth, ast_depth = stack.pop()
        if ast_depth > 64:
            raise _Refusal("LINT_DEPTH")
        if isinstance(node, (ast.Break, ast.Continue)) and not loop_depth:
            raise _Refusal("LINT_SYNTAX")
        for field, value in ast.iter_fields(node):
            nested = loop_depth + int(isinstance(node, (ast.For, ast.While)) and field == "body")
            for child in value if isinstance(value, list) else [value]:
                if isinstance(child, ast.AST):
                    stack.append((child, nested, ast_depth + 1))


# Statement lists that get a step charge before each statement.
_CHARGED_FIELDS = {
    ast.Module: ("body",), ast.If: ("body", "orelse"),
    ast.For: ("body", "orelse"), ast.While: ("body", "orelse"),
}
_GUARDED_OPS = {ast.Add: "add", ast.Mult: "mul", ast.Pow: "pow", ast.LShift: "lshift", ast.Mod: "mod"}
_BINARY_OPS = {
    **_GUARDED_OPS, ast.Sub: "sub", ast.MatMult: "matmul", ast.Div: "div", ast.FloorDiv: "floordiv",
    ast.RShift: "rshift", ast.BitOr: "or", ast.BitXor: "xor", ast.BitAnd: "and",
}
_CMP_OPS = {
    ast.Eq: "eq", ast.NotEq: "ne", ast.Lt: "lt", ast.LtE: "le", ast.Gt: "gt", ast.GtE: "ge",
    ast.In: "in", ast.NotIn: "not_in", ast.Is: "is", ast.IsNot: "is_not",
}


def _charge(cost):
    return ast.Expr(ast.Call(ast.Name("_step", ast.Load()), [ast.Constant(cost)] if cost else [], []))


_DEFAULT_CHARGE = _charge


class _Instrument(ast.NodeTransformer):
    def __init__(self):
        self._tmp = 0

    def _temp(self):
        self._tmp += 1
        return "_c%d" % self._tmp

    def visit_Constant(self, node):
        return node

    def visit_Name(self, node):
        return node

    def generic_visit(self, node):
        fields = _CHARGED_FIELDS.get(type(node), ())
        if not fields:
            return super().generic_visit(node)
        costs = {field: [_literal_cost(stmt) for stmt in getattr(node, field)] for field in fields}
        super().generic_visit(node)
        for field in fields:
            # Only the default zero-cost step is reusable. Siblings inherit the
            # same location, but a custom charge can vary by statement.
            step = None
            charged = []
            for cost, stmt in zip(costs[field], getattr(node, field), strict=True):
                if cost or _charge is not _DEFAULT_CHARGE:
                    charged.append(_charge(cost))
                else:
                    if step is None:
                        step = _charge(cost)
                    charged.append(step)
                charged.append(stmt)
            setattr(node, field, charged)
        return node

    def visit_BinOp(self, node):
        self.generic_visit(node)
        return ast.Call(ast.Name("_arith", ast.Load()),
                        [ast.Constant(_BINARY_OPS[type(node.op)]), node.left, node.right], [])

    def visit_UnaryOp(self, node):
        self.generic_visit(node)
        if isinstance(node.op, (ast.Not, ast.UAdd)) or isinstance(node.operand, ast.Constant):
            return node
        return ast.Call(ast.Name("_held", ast.Load()), [node], [])

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        target = node.target
        if isinstance(target, ast.Name):
            load = ast.Name(target.id, ast.Load())
        elif isinstance(target, ast.Subscript) and type(node.op) not in _GUARDED_OPS:
            # The object and the key are evaluated once, before the operand, as Python does.
            obj, key = self._temp(), self._temp()
            load = ast.Subscript(ast.NamedExpr(ast.Name(obj, ast.Store()), target.value),
                                 ast.NamedExpr(ast.Name(key, ast.Store()), target.slice), ast.Load())
            target = ast.Subscript(ast.Name(obj, ast.Load()), ast.Name(key, ast.Load()), ast.Store())
        else:
            raise _Refusal("LINT_NODE")
        return ast.Assign([target], ast.Call(ast.Name("_aug", ast.Load()),
                                             [ast.Constant(_BINARY_OPS[type(node.op)]), load, node.value], []))

    def visit_Compare(self, node):
        self.generic_visit(node)
        if len(node.ops) == 1:
            op = _CMP_OPS[type(node.ops[0])]
            return ast.Call(ast.Name("_cmp", ast.Load()),
                            [ast.Constant(op), node.left, node.comparators[0]], [])
        parts = []
        left = node.left
        for idx, (op_node, right) in enumerate(zip(node.ops, node.comparators)):
            op = _CMP_OPS[type(op_node)]
            if idx < len(node.ops) - 1:
                tmp_name = self._temp()
                bound = ast.NamedExpr(ast.Name(tmp_name, ast.Store()), right)
                parts.append(ast.Call(ast.Name("_cmp", ast.Load()), [ast.Constant(op), left, bound], []))
                left = ast.Name(tmp_name, ast.Load())
            else:
                parts.append(ast.Call(ast.Name("_cmp", ast.Load()), [ast.Constant(op), left, right], []))
        return ast.BoolOp(ast.And(), parts)

    def visit_Set(self, node):
        self.generic_visit(node)
        return ast.Call(ast.Name("_set", ast.Load()), [ast.Tuple(node.elts, ast.Load())], [])

    def visit_Dict(self, node):
        self.generic_visit(node)
        entries = [ast.Tuple([v], ast.Load()) if k is None else ast.Tuple([k, v], ast.Load())
                   for k, v in zip(node.keys, node.values)]
        return ast.Call(ast.Name("_dict", ast.Load()), [ast.Tuple(entries, ast.Load())], [])

    def visit_Subscript(self, node):
        self.generic_visit(node)
        if isinstance(node.slice, ast.Slice):
            parts = [part or ast.Constant(None) for part in (node.slice.lower, node.slice.upper, node.slice.step)]
            return ast.Call(ast.Name("_slice", ast.Load()), [node.value, *parts], [])
        node.slice = ast.Call(ast.Name("_key", ast.Load()), [node.slice], [])
        return node


def _compile(source):
    tree = lint(source)
    try:
        tree = ast.fix_missing_locations(_Instrument().visit(tree))
        return compile(tree, "<cell>", "exec")
    except SyntaxError:
        raise _Refusal("LINT_SYNTAX") from None
    except (RecursionError, MemoryError):
        raise _Refusal("LINT_DEPTH") from None


# ---------------------------------------------------------------------------------------------
# The span store: full raw bytes of elided results, bounded and keyed by their SHA-256.

class SpanStore:
    """Least recently used raw spans, at most ``max_entries`` and ``max_bytes`` in all."""

    def __init__(self, *, max_entries=256, max_bytes=64 << 20):
        self._max_entries, self._max_bytes = max_entries, max_bytes
        self._items = OrderedDict()
        self._size = 0
        self._lock = threading.Lock()

    def put(self, digest: str, raw: bytes) -> bool:
        if len(raw) > self._max_bytes or self._max_entries <= 0:
            return False
        with self._lock:
            old = self._items.pop(digest, None)
            if old is not None:
                self._size -= len(old)
            self._items[digest] = raw
            self._size += len(raw)
            while len(self._items) > self._max_entries or self._size > self._max_bytes:
                _, dropped = self._items.popitem(last=False)
                self._size -= len(dropped)
            return digest in self._items

    def get(self, digest: str) -> bytes | None:
        with self._lock:
            raw = self._items.get(digest)
            if raw is not None:
                self._items.move_to_end(digest)
            return raw


SPANS = SpanStore()


def read_span(receipt: dict, index: int = 0, *, store: SpanStore | None = None) -> bytes:
    """The full raw bytes behind one elision span, checked against the span's own SHA-256."""
    span = receipt["elision_spans"][index]
    raw = (SPANS if store is None else store).get(span["sha256"])
    if raw is None:
        raise KeyError("span no longer held")
    if len(raw) != span["end"] - span["start"] or _sha(raw) != span["sha256"]:
        raise ValueError("span bytes do not match their digest")
    return raw


def _elide(raw: bytes, cap: int, store: SpanStore):
    """A summary of ``raw`` in at most ``cap`` bytes, and its span."""
    digest = hashlib.sha256(raw).hexdigest()
    if not store.put(digest, raw):
        raise _Refusal("RESULT_BYTES")
    span = {"start": 0, "end": len(raw), "sha256": digest}

    def summary(head):
        return canonical_json({"elided": True, "head": head, "raw_bytes": len(raw), "raw_sha256": digest,
                               "span": [0, len(raw)]})
    room = cap - len(summary(""))
    text = raw.decode("ascii")
    used = 0
    for count, ch in enumerate(text):
        used += 2 if ch in '"\\' else 1
        if used > room:
            text = text[:count]
            break
    return summary(text), span


def _capabilities(grant) -> frozenset:
    """The grant's names, refusing the whole cell on any tier S0 name (polyglot_abi.is_reserved)."""
    if type(grant) is not HostGrant or type(grant.capabilities) is not frozenset:
        raise _Refusal("BAD_GRANT")
    names = set()
    for name in sorted(grant.capabilities, key=repr):
        try:
            if polyglot_abi.is_reserved(name):
                raise _Refusal("RESERVED_CAPABILITY")
        except polyglot_abi.Refused:
            raise _Refusal("BAD_GRANT") from None
        names.add(name)
    return frozenset(names)


class _Cell(_BoundedBuiltins, _CellGuards):
    """The per-call state of one cell. Nothing here is shared between calls."""

    _policy = _sys.modules[__name__]

    def __init__(self, budget, caps, tools, clock, store):
        self.budget, self.caps, self.tools, self.clock, self.store = budget, caps, tools, clock, store
        super().__init__(budget.max_result_bytes, budget.max_alloc_bytes)
        self.start = clock()
        self.steps = 0
        self.calls = []
        self.tool_bytes = 0
        self.widget = None
        self.lock = threading.Lock()

    def _check_deadline(self):
        if self.clock() - self.start > self.budget.deadline_s:
            raise _Refusal("DEADLINE_EXCEEDED")

    def step(self, cost=0):
        if self.steps >= self.budget.max_steps:
            raise _Refusal("STEP_LIMIT")
        self.steps += 1
        self._check_deadline()
        if cost:
            self.charge(cost)

    def admit_call(self, name, args):
        """Check one request before any handler runs: known, granted, JSON arguments."""
        try:
            reserved = polyglot_abi.is_reserved(name)
            polyglot_abi.is_reserved("tool." + name)
        except polyglot_abi.Refused:
            raise _Refusal("TOOL_UNKNOWN") from None
        if reserved or name not in self.tools:
            raise _Refusal("TOOL_UNKNOWN")
        if "tool." + name not in self.caps:
            raise _Refusal("TOOL_NOT_GRANTED")
        if type(args) is not dict:
            raise _Refusal("ARGS_NOT_JSON")
        arg_limit = max(self.budget.max_tool_bytes, MAX_WIDGET_BYTES)
        return name, _encode_bounded(args, "ARGS_NOT_JSON", max_bytes=arg_limit,
                                     limit_code="ARGS_NOT_JSON", deadline_check=self._check_deadline)

    def invoke(self, name, encoded_args):
        try:
            output = self.tools[name](json.loads(encoded_args))
        except Exception:
            raise _Refusal("TOOL_ERROR") from None
        return _encode_bounded(output, "TOOL_OUTPUT_NOT_JSON", max_bytes=self.budget.max_tool_bytes,
                               limit_code="TOOL_BYTES", deadline_check=self._check_deadline)

    def settle(self, name, encoded_args, encoded_output):
        with self.lock:
            self.tool_bytes += len(encoded_output)
            if self.tool_bytes > self.budget.max_tool_bytes:
                raise _Refusal("TOOL_BYTES")
            self.calls.append({"tool": name, "args_sha256": _sha(encoded_args),
                               "output_sha256": _sha(encoded_output), "output_bytes": len(encoded_output)})
        if self.clock() - self.start > self.budget.deadline_s:
            raise _Refusal("DEADLINE_EXCEEDED")
        return json.loads(encoded_output)

    def call(self, name, args):
        name, encoded = self.admit_call(name, args)
        return self.settle(name, encoded, self.invoke(name, encoded))

    def call_many(self, requests):
        if type(requests) not in (list, tuple) or not all(
                type(r) in (list, tuple) and len(r) == 2 for r in requests):
            raise _Refusal("FANOUT_ARGS")
        if len(requests) > self.budget.max_parallel:
            raise _Refusal("FANOUT_LIMIT")
        admitted = [self.admit_call(name, args) for name, args in requests]
        if not admitted:
            return []
        with ThreadPoolExecutor(max_workers=min(len(admitted), self.budget.max_parallel)) as pool:
            futures = [pool.submit(self.invoke, name, encoded) for name, encoded in admitted]
            outcomes = []
            for f in futures:
                try:
                    outcomes.append((f.result(), None))
                except _Refusal as err:
                    outcomes.append((None, err))
        results, first_error = [], None
        for (name, encoded), (out, err) in zip(admitted, outcomes):
            if err is not None:
                if first_error is None:
                    first_error = err
                continue
            try:
                results.append(self.settle(name, encoded, out))
            except _Refusal as settle_err:
                if first_error is None:
                    first_error = settle_err
        if first_error is not None:
            raise first_error
        return results

    def emit_widget(self, widget):
        if self.widget is not None:
            raise _Refusal("WIDGET_LIMIT")
        kind = widget.get("kind") if type(widget) is dict else None
        if type(kind) is not str or kind not in KIT_KINDS:
            raise _Refusal("WIDGET_INVALID")
        archetype = KIT_ARCHETYPES.get(kind)
        if archetype is not None and "widget." + archetype.lower() not in self.caps:
            raise _Refusal("WIDGET_NOT_GRANTED")
        encoded = _encode_bounded(widget, "WIDGET_INVALID", max_bytes=MAX_WIDGET_BYTES,
                                  limit_code="WIDGET_INVALID", deadline_check=self._check_deadline)
        self.widget = json.loads(encoded)
        return None


def _visible_inputs(inputs, caps):
    if type(inputs) is not dict or not all(type(k) is str and _KEY.fullmatch(k) for k in inputs):
        raise _Refusal("INPUT_INVALID")
    return {k: v for k, v in inputs.items() if "kv." + k in caps}


def _new_receipt(day):
    day = datetime.datetime.now(datetime.timezone.utc).date().isoformat() if day is None else day
    return {"schema": SCHEMA, "day": day, "input_sha256": None, "calls": [], "tool_bytes": 0,
            "context_bytes": 0, "steps": 0, "refusal_codes": [], "context_sha256": _sha(b""),
            "elision_spans": []}


def refused_outcome(code: str, *, day: str | None = None) -> CellOutcome:
    """An outcome that carries only a refusal: no payload, no widget, nothing from the cell."""
    receipt = _new_receipt(day)
    receipt["refusal_codes"].append(code)
    return CellOutcome(b"", _sha(b""), receipt, None, code)


def check_grant(grant) -> str | None:
    """The refusal code ``run_cell`` gives this grant before it runs anything, or None."""
    try:
        _capabilities(grant)
    except _Refusal as refusal:
        return refusal.code
    return None


def run_cell(source: str, inputs: dict, *, grant: HostGrant, tools: Mapping[str, Callable],
             budget: CellBudget | None = None, clock=time.monotonic, spans: SpanStore | None = None,
             day: str | None = None) -> CellOutcome:
    """Lint, instrument and run one cell; never raises for anything the cell or its tools do."""
    budget = CellBudget() if budget is None else budget
    if type(budget) is not CellBudget:
        raise TypeError("budget must be a CellBudget")
    store = SPANS if spans is None else spans
    receipt = _new_receipt(day)
    state = None
    try:
        caps = _capabilities(grant)
        visible = _visible_inputs(inputs, caps)
        encoded_inputs = canonical_json(visible, "INPUT_INVALID")
        named = source if type(source) is str else None
        receipt["input_sha256"] = _sha(canonical_json({"source": named, "inputs": visible}, "INPUT_INVALID"))
        code = _compile(source)
        handlers = dict(tools) if isinstance(tools, Mapping) else None
        if handlers is None or not all(type(k) is str and callable(v) for k, v in handlers.items()):
            raise _Refusal("BAD_TOOLS")
        state = _Cell(budget, caps, handlers, clock, store)
        arith = _arith_guard(budget.max_result_bytes, state)
        g = {}
        g.update({
            "__builtins__": {**{name: getattr(builtins, name) for name in BUILTINS},
                             "range": state.bounded_range, "str": state.bounded_str,
                             "isinstance": state.bounded_isinstance, "sum": state.bounded_sum,
                             "sorted": state.bounded_sorted, "min": state.bounded_min, "max": state.bounded_max,
                             "set": state.bounded_set, "dict": state.bounded_dict,
                             "list": state.bounded_list, "tuple": state.bounded_tuple,
                             "int": state.bounded_int, "abs": state.bounded_abs, "round": state.bounded_round},
            "_step": state.step, "_arith": arith, "_aug": _aug_guard(budget.max_result_bytes, arith, state),
            "_held": state.held, "_slice": state.bounded_slice,
            "_cmp": state.bounded_compare, "_set": state.bounded_set_literal, "_dict": state.bounded_dict_literal,
            "_key": state.bounded_key,
            "inputs": json.loads(encoded_inputs), "call": state.call, "call_many": state.call_many,
            "emit_widget": state.emit_widget, "filter_substr": state.bounded_filter_substr,
            "project_fields": state.bounded_project_fields, "group_by": state.bounded_group_by,
            "top_k_numeric": state.bounded_top_k_numeric,
        })
        try:
            exec(code, g)
        except _Refusal:
            raise
        except Exception:
            raise _Refusal("CELL_ERROR") from None
        if clock() - state.start > budget.deadline_s:
            raise _Refusal("DEADLINE_EXCEEDED")

        def _check_deadline():
            if clock() - state.start > budget.deadline_s:
                raise _Refusal("DEADLINE_EXCEEDED")

        raw = _encode_bounded(g.get("result"), "RESULT_NOT_JSON", max_bytes=budget.max_result_bytes,
                              deadline_check=_check_deadline)
        if len(raw) > budget.max_payload_bytes:
            payload, span = _elide(raw, budget.max_payload_bytes, store)
            receipt["elision_spans"].append(span)
        else:
            payload = raw
        if clock() - state.start > budget.deadline_s:
            raise _Refusal("DEADLINE_EXCEEDED")
        widget, refused = state.widget, None
    except _Refusal as refusal:
        payload, widget, refused = b"", None, refusal.code
        receipt["refusal_codes"].append(refusal.code)
        receipt["elision_spans"] = []
    if state is not None:
        receipt.update(calls=list(state.calls), tool_bytes=state.tool_bytes, steps=state.steps)
    receipt.update(context_bytes=len(payload), context_sha256=_sha(payload))
    return CellOutcome(payload, _sha(payload), receipt, widget, refused)
