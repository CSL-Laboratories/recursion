"""Code-mode cells: a linted Python subset that reduces tool output before it reaches context.

A cell is source text in a small Python subset. ``run_cell`` parses it and refuses it on any node,
name or call target outside the allowlist, before one statement runs. It then charges one step at
every statement (loop bodies included), guards the arithmetic that can grow without bound, and runs
the cell in a fresh namespace holding a detached copy of the granted inputs. A cell reads ``inputs``,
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
import io
import json
import math
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from ..plugin_host import polyglot_abi
from ..plugin_host.polyglot_abi import HostGrant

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
MAX_JSON_DEPTH = 32
MAX_STEPS = 100_000_000
MAX_SHIFT = 65536
MAX_INT_BITS = 1 << 20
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


class _Refusal(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class CellBudget:
    """Per-cell limits. Every field is an exact int (``deadline_s`` a finite positive number)."""
    max_steps: int = 10_000
    max_tool_bytes: int = 8 << 20
    max_result_bytes: int = 8 << 20
    max_payload_bytes: int = PAYLOAD_CAP
    max_parallel: int = 32
    deadline_s: float = 5.0

    def __post_init__(self):
        for name, low, high in (("max_steps", 1, MAX_STEPS), ("max_tool_bytes", 0, 1 << 30),
                                ("max_result_bytes", 1, 1 << 30),
                                ("max_payload_bytes", PAYLOAD_MIN, PAYLOAD_CAP), ("max_parallel", 1, 32)):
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


# ---------------------------------------------------------------------------------------------
# Canonical JSON, exact types only.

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
    buffer = io.BytesIO()
    total = nodes = 0
    def emit(piece: bytes) -> None:
        nonlocal total
        total += len(piece)
        if total > max_bytes:
            raise _Refusal(limit_code)
        buffer.write(piece)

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
            if not all(type(k) is str for k in keys):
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
        return buffer.getvalue()
    except (RecursionError, ValueError):
        raise _Refusal(code) from None
    finally:
        buffer.close()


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


# ---------------------------------------------------------------------------------------------
# Static lint and step instrumentation.

def lint(source) -> ast.Module:
    """Parse a cell and refuse anything outside the subset. Raises ``_Refusal`` with a LINT_ code."""
    if type(source) is not str or len(source) > MAX_SOURCE_CHARS or not source.isascii():
        raise _Refusal("LINT_SOURCE")
    try:
        tree = ast.parse(source, "<cell>", "exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise _Refusal("LINT_SYNTAX") from None
    nodes = list(ast.walk(tree))
    if len(nodes) > MAX_NODES:
        raise _Refusal("LINT_SIZE")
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
    return tree


# Statement lists that get a step charge before each statement.
_CHARGED_FIELDS = {
    ast.Module: ("body",), ast.If: ("body", "orelse"),
    ast.For: ("body", "orelse"), ast.While: ("body", "orelse"),
}
_GUARDED_OPS = {ast.Add: "add", ast.Mult: "mul", ast.Pow: "pow", ast.LShift: "lshift", ast.Mod: "mod"}
_CMP_OPS = {
    ast.Eq: "eq", ast.NotEq: "ne", ast.Lt: "lt", ast.LtE: "le", ast.Gt: "gt", ast.GtE: "ge",
    ast.In: "in", ast.NotIn: "not_in", ast.Is: "is", ast.IsNot: "is_not",
}


def _charge():
    return ast.Expr(ast.Call(ast.Name("_step", ast.Load()), [], []))


class _Instrument(ast.NodeTransformer):
    def __init__(self):
        self._tmp = 0

    def generic_visit(self, node):
        super().generic_visit(node)
        for field in _CHARGED_FIELDS.get(type(node), ()):
            charged = []
            for stmt in getattr(node, field):
                charged += [_charge(), stmt]
            setattr(node, field, charged)
        return node

    def visit_BinOp(self, node):
        self.generic_visit(node)
        op = _GUARDED_OPS.get(type(node.op))
        if op is None:
            return node
        return ast.Call(ast.Name("_arith", ast.Load()), [ast.Constant(op), node.left, node.right], [])

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        op = _GUARDED_OPS.get(type(node.op))
        if op is None:
            return node
        load = ast.Name(node.target.id, ast.Load()) if isinstance(node.target, ast.Name) else None
        if load is None:
            raise _Refusal("LINT_NODE")
        return ast.Assign([node.target], ast.Call(ast.Name("_aug", ast.Load()),
                                                  [ast.Constant(op), load, node.value], []))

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
                self._tmp += 1
                tmp_name = "_c%d" % self._tmp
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
            return node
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


def _arith_guard(limit):
    def sized(value):
        return len(value) if type(value) in (str, bytes, bytearray, list, tuple) else None

    def arith(op, a, b):
        if op == "add":
            la, lb = sized(a), sized(b)
            if la is not None and lb is not None and la + lb > limit:
                raise _Refusal("ARITH_LIMIT")
            return a + b
        if op == "mul":
            for seq, n in ((a, b), (b, a)):
                if sized(seq) is not None and type(n) is int and sized(seq) * n > limit:
                    raise _Refusal("ARITH_LIMIT")
            if type(a) is int and type(b) is int and a.bit_length() + b.bit_length() > MAX_INT_BITS:
                raise _Refusal("ARITH_LIMIT")
            return a * b
        if op == "pow":
            if type(a) in (int, float) and type(b) is int and abs(a) > 1 and \
                    abs(b) * max(int(abs(a)).bit_length(), 1) > MAX_INT_BITS:
                raise _Refusal("ARITH_LIMIT")
            return a ** b
        if op == "lshift":
            if type(b) is int and (b > MAX_SHIFT or (type(a) is int and a.bit_length() + b > MAX_INT_BITS)):
                raise _Refusal("ARITH_LIMIT")
            return a << b
        if type(a) is str:
            raise _Refusal("ARITH_LIMIT")  # printf formatting can widen without bound
        return a % b
    return arith


def _aug_guard(limit, arith):
    def aug(op, a, b):
        if op == "add" and type(a) is list:
            if not isinstance(b, (list, tuple, str, bytes, bytearray, dict, set, range)):
                raise _Refusal("CELL_ERROR")
            if len(a) + len(b) > limit:
                raise _Refusal("ARITH_LIMIT")
            a += b
            return a
        if op == "mul" and type(a) is list and type(b) is int:
            if len(a) * b > limit:
                raise _Refusal("ARITH_LIMIT")
            a *= b
            return a
        return arith(op, a, b)
    return aug


# ---------------------------------------------------------------------------------------------
# Reducers a cell may call. Plain data in, plain data out; none calls anything it is given.

def filter_substr(rows, field, needle):
    """Rows whose text ``field`` contains ``needle`` (case-sensitive), in order."""
    return [r for r in rows if type(r) is dict and type(r.get(field)) is str and needle in r[field]]


def project_fields(rows, fields):
    """Each dict row cut to ``fields``, in that order; an absent field is left out."""
    return [{f: r[f] for f in fields if f in r} for r in rows if type(r) is dict]


def group_by(rows, field, *, _to_str=str):
    """Rows grouped by the text form of ``field``, groups in first-seen order."""
    groups = {}
    for r in rows:
        if type(r) is dict and field in r:
            groups.setdefault(_to_str(r[field]), []).append(r)
    return groups


def top_k_numeric(rows, field, k):
    """The ``k`` rows with the largest numeric ``field``; ties keep their input order."""
    if type(k) is not int or k < 0:
        raise _Refusal("REDUCER_ARGS")
    scored = [(i, r) for i, r in enumerate(rows) if type(r) is dict and (type(r.get(field)) is int or (
        type(r.get(field)) is float and math.isfinite(r[field])))]
    scored.sort(key=lambda pair: (-pair[1][field], pair[0]))
    return [r for _, r in scored[:k]]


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


# ---------------------------------------------------------------------------------------------
# run_cell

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


class _Cell:
    """The per-call state of one cell. Nothing here is shared between calls."""

    def __init__(self, budget, caps, tools, clock, store):
        self.budget, self.caps, self.tools, self.clock, self.store = budget, caps, tools, clock, store
        self.start = clock()
        self.steps = 0
        self.calls = []
        self.tool_bytes = 0
        self.widget = None
        self.lock = threading.Lock()

    def _check_deadline(self):
        if self.clock() - self.start > self.budget.deadline_s:
            raise _Refusal("DEADLINE_EXCEEDED")

    def step(self):
        if self.steps >= self.budget.max_steps:
            raise _Refusal("STEP_LIMIT")
        self.steps += 1
        self._check_deadline()

    def bounded_range(self, *args):
        r = range(*args)
        try:
            size = len(r)
        except OverflowError:
            raise _Refusal("STEP_LIMIT") from None
        if size > self.budget.max_steps + 1:
            raise _Refusal("STEP_LIMIT")
        return r

    def bounded_str(self, obj="", *args):
        if args:
            raise _Refusal("CELL_ERROR")
        limit = self.budget.max_result_bytes
        t0 = type(obj)
        if t0 is str:
            if len(obj) > limit:
                raise _Refusal("RESULT_BYTES")
            return obj
        if t0 is int:
            if obj.bit_length() > MAX_INT_BITS:
                raise _Refusal("RESULT_BYTES")
            try:
                out = str(obj)
            except ValueError:
                raise _Refusal("RESULT_BYTES") from None
            if len(out) > limit:
                raise _Refusal("RESULT_BYTES")
            return out
        if obj is None or t0 in (bool, float):
            return str(obj)
        est = 0
        nodes = 0
        stack = [(obj, 0)]
        while stack:
            item, depth = stack.pop()
            if depth > MAX_JSON_DEPTH:
                raise _Refusal("RESULT_BYTES")
            nodes += 1
            if (nodes & 63) == 0:
                self._check_deadline()
            t = type(item)
            if t is list or t is tuple or t is set:
                n = len(item)
                est += 2 * n if n else 2
                if est > limit:
                    raise _Refusal("RESULT_BYTES")
                for elem in item:
                    stack.append((elem, depth + 1))
            elif t is dict:
                n = len(item)
                est += 4 * n if n else 2
                if est > limit:
                    raise _Refusal("RESULT_BYTES")
                for k, v in item.items():
                    stack.append((k, depth + 1))
                    stack.append((v, depth + 1))
            elif t is str:
                est += len(item) + 2
                if est > limit:
                    raise _Refusal("RESULT_BYTES")
            elif t is int:
                if item.bit_length() > MAX_INT_BITS:
                    raise _Refusal("RESULT_BYTES")
                est += max(1, (item.bit_length() * 3) // 10)
                if est > limit:
                    raise _Refusal("RESULT_BYTES")
            elif item is None or t in (bool, float):
                est += 1
                if est > limit:
                    raise _Refusal("RESULT_BYTES")
            else:
                raise _Refusal("RESULT_BYTES")
        try:
            out = str(obj)
        except (ValueError, RecursionError):
            raise _Refusal("RESULT_BYTES") from None
        if len(out) > limit:
            raise _Refusal("RESULT_BYTES")
        return out

    def bounded_isinstance(self, obj, classinfo):
        unwrap_map = (
            (self.bounded_str, str),
            (self.bounded_range, range),
            (self.bounded_set, set),
            (self.bounded_dict, dict),
            (self.bounded_list, list),
            (self.bounded_tuple, tuple),
        )
        cap = min(self.budget.max_result_bytes, MAX_KEY_NODES)
        seen = set()
        nodes = 0
        stack = [(classinfo, 0)]
        while stack:
            tp, depth = stack.pop()
            if depth > MAX_JSON_DEPTH:
                raise _Refusal("ARITH_LIMIT")
            nodes += 1
            if nodes > cap:
                raise _Refusal("ARITH_LIMIT")
            if (nodes & 63) == 0:
                self._check_deadline()
            if type(tp) is tuple:
                tid = id(tp)
                if tid in seen:
                    continue
                seen.add(tid)
                if nodes + len(tp) > cap:
                    raise _Refusal("ARITH_LIMIT")
                for elem in reversed(tp):
                    stack.append((elem, depth + 1))
                continue
            target = tp
            for bound_fn, real_cls in unwrap_map:
                if tp == bound_fn:
                    target = real_cls
                    break
            if isinstance(obj, target):
                return True
        return False

    def _consume_bounded(self, iterable):
        limit = self.budget.max_result_bytes
        out = []
        est = 2
        for idx, item in enumerate(iterable):
            if (idx & 63) == 0:
                self._check_deadline()
            t = type(item)
            if t is str:
                est += len(item) + 3
            elif t is tuple or t is list or t is set:
                est += 32 + 2 * len(item)
            elif t is dict:
                est += 32 + 4 * len(item)
            else:
                est += 2
            if est > limit:
                raise _Refusal("RESULT_BYTES")
            out.append(item)
        self._check_deadline()
        return out

    def bounded_list(self, iterable=()):
        return self._consume_bounded(iterable)

    def bounded_tuple(self, iterable=()):
        return tuple(self._consume_bounded(iterable))

    def bounded_sum(self, iterable, start=0):
        limit = self.budget.max_result_bytes
        ts = type(start)
        if ts in (str, bytes, bytearray):
            raise _Refusal("CELL_ERROR")
        if ts is list or ts is tuple:
            acc = list(start)
            if len(acc) > limit:
                raise _Refusal("ARITH_LIMIT")
            count = 0
            for item in iterable:
                count += 1
                if (count & 63) == 0:
                    self._check_deadline()
                if type(item) is not ts:
                    raise _Refusal("CELL_ERROR")
                if len(acc) + len(item) > limit:
                    raise _Refusal("ARITH_LIMIT")
                acc.extend(item)
            return acc if ts is list else tuple(acc)
        if ts is bool:
            total = int(start)
        elif ts in (int, float):
            total = start
        else:
            raise _Refusal("CELL_ERROR")
        count = 0
        for item in iterable:
            count += 1
            if (count & 63) == 0:
                self._check_deadline()
            if type(item) not in (int, float, bool):
                raise _Refusal("CELL_ERROR")
            total = total + item
            if type(total) is int and total.bit_length() > MAX_INT_BITS:
                raise _Refusal("ARITH_LIMIT")
        return total

    def bounded_filter_substr(self, rows, field, needle):
        limit = self.budget.max_result_bytes
        out = []
        count = 0
        for r in rows:
            count += 1
            if (count & 63) == 0:
                self._check_deadline()
            if type(r) is dict and type(r.get(field)) is str and needle in r[field]:
                out.append(r)
                if len(out) > limit:
                    raise _Refusal("RESULT_BYTES")
        return out

    def bounded_project_fields(self, rows, fields):
        limit = self.budget.max_result_bytes
        field_list = []
        for idx, f in enumerate(fields):
            if (idx & 63) == 0:
                self._check_deadline()
            field_list.append(f)
            if len(field_list) > limit:
                raise _Refusal("RESULT_BYTES")
        out = []
        entries = 0
        steps = 0
        for r in rows:
            steps += 1
            if (steps & 63) == 0:
                self._check_deadline()
            if type(r) is not dict:
                continue
            row = {}
            for f in field_list:
                steps += 1
                if (steps & 63) == 0:
                    self._check_deadline()
                if f in r:
                    row[f] = r[f]
                    entries += 1
                    if entries > limit:
                        raise _Refusal("RESULT_BYTES")
            out.append(row)
            if len(out) > limit:
                raise _Refusal("RESULT_BYTES")
        return out

    def bounded_group_by(self, rows, field):
        limit = self.budget.max_result_bytes
        groups = {}
        count = 0
        kept = 0
        for r in rows:
            count += 1
            if (count & 63) == 0:
                self._check_deadline()
            if type(r) is dict and field in r:
                groups.setdefault(self.bounded_str(r[field]), []).append(r)
                kept += 1
                if kept > limit:
                    raise _Refusal("RESULT_BYTES")
        return groups

    def bounded_top_k_numeric(self, rows, field, k):
        if type(k) is not int or k < 0:
            raise _Refusal("REDUCER_ARGS")
        limit = self.budget.max_result_bytes
        scored = []
        for i, r in enumerate(rows):
            if (i & 63) == 0:
                self._check_deadline()
            if type(r) is dict and (type(r.get(field)) is int or (
                    type(r.get(field)) is float and math.isfinite(r[field]))):
                scored.append((i, r))
                if len(scored) > limit:
                    raise _Refusal("RESULT_BYTES")
        scored.sort(key=lambda pair: (-pair[1][field], pair[0]))
        return [r for _, r in scored[:k]]

    def _bound_hashable(self, obj):
        t0 = type(obj)
        if obj is None or t0 in (bool, int, float, str):
            return obj
        cap = min(self.budget.max_result_bytes, MAX_KEY_NODES)
        nodes = 0
        stack = [(obj, 0)]
        while stack:
            item, depth = stack.pop()
            if depth > MAX_JSON_DEPTH:
                raise _Refusal("ARITH_LIMIT")
            nodes += 1
            if nodes > cap:
                raise _Refusal("ARITH_LIMIT")
            if (nodes & 63) == 0:
                self._check_deadline()
            t = type(item)
            if t is tuple:
                if nodes + len(item) > cap:
                    raise _Refusal("ARITH_LIMIT")
                for elem in item:
                    stack.append((elem, depth + 1))
            elif t in (list, dict, set):
                raise _Refusal("CELL_ERROR")
        self._check_deadline()
        return obj

    def bounded_key(self, key):
        return self._bound_hashable(key)

    def bounded_set_literal(self, elts):
        limit = self.budget.max_result_bytes
        out = set()
        for idx, elem in enumerate(elts):
            if (idx & 63) == 0:
                self._check_deadline()
            self._bound_hashable(elem)
            out.add(elem)
            if len(out) > limit:
                raise _Refusal("ARITH_LIMIT")
        return out

    def bounded_set(self, iterable=()):
        return self.bounded_set_literal(iterable)

    def bounded_dict_literal(self, entries):
        limit = self.budget.max_result_bytes
        out = {}
        count = 0
        for entry in entries:
            count += 1
            if (count & 63) == 0:
                self._check_deadline()
            if len(entry) == 1:
                mapping = entry[0]
                if not isinstance(mapping, Mapping):
                    raise _Refusal("CELL_ERROR")
                for k, v in mapping.items():
                    count += 1
                    if (count & 63) == 0:
                        self._check_deadline()
                    self._bound_hashable(k)
                    out[k] = v
                    if len(out) > limit:
                        raise _Refusal("ARITH_LIMIT")
            else:
                k, v = entry
                self._bound_hashable(k)
                out[k] = v
                if len(out) > limit:
                    raise _Refusal("ARITH_LIMIT")
        return out

    def bounded_dict(self, *args, **kwargs):
        if len(args) > 1:
            raise _Refusal("CELL_ERROR")
        limit = self.budget.max_result_bytes
        out = {}
        count = 0
        if args:
            src = args[0]
            if isinstance(src, Mapping):
                for k, v in src.items():
                    count += 1
                    if (count & 63) == 0:
                        self._check_deadline()
                    self._bound_hashable(k)
                    out[k] = v
                    if len(out) > limit:
                        raise _Refusal("ARITH_LIMIT")
            else:
                for item in src:
                    count += 1
                    if (count & 63) == 0:
                        self._check_deadline()
                    pair = tuple(item)
                    if len(pair) != 2:
                        raise _Refusal("CELL_ERROR")
                    self._bound_hashable(pair[0])
                    out[pair[0]] = pair[1]
                    if len(out) > limit:
                        raise _Refusal("ARITH_LIMIT")
        for k, v in kwargs.items():
            out[k] = v
            if len(out) > limit:
                raise _Refusal("ARITH_LIMIT")
        return out

    def _bound_container(self, obj, limit=None):
        t0 = type(obj)
        if obj is None or t0 in (bool, int, float, str):
            return
        cap = self.budget.max_result_bytes if limit is None else limit
        nodes = 0
        stack = [(obj, 0)]
        while stack:
            item, depth = stack.pop()
            if depth > MAX_JSON_DEPTH:
                raise _Refusal("ARITH_LIMIT")
            nodes += 1
            if nodes > cap:
                raise _Refusal("ARITH_LIMIT")
            if (nodes & 63) == 0:
                self._check_deadline()
            t = type(item)
            if t is list or t is tuple or t is set:
                if nodes + len(item) > cap:
                    raise _Refusal("ARITH_LIMIT")
                for elem in item:
                    stack.append((elem, depth + 1))
            elif t is dict:
                if nodes + 2 * len(item) > cap:
                    raise _Refusal("ARITH_LIMIT")
                for k, v in item.items():
                    stack.append((k, depth + 1))
                    stack.append((v, depth + 1))

    def bounded_compare(self, op, left, right):
        if op == "is":
            return left is right
        if op == "is_not":
            return left is not right
        self._bound_container(left)
        self._bound_container(right)
        self._check_deadline()
        if op == "eq":
            return left == right
        if op == "ne":
            return left != right
        if op == "lt":
            return left < right
        if op == "le":
            return left <= right
        if op == "gt":
            return left > right
        if op == "ge":
            return left >= right
        if op == "in":
            return left in right
        return left not in right

    def bounded_sorted(self, iterable, *, reverse=False):
        items = list(iterable)
        self._bound_container(items)
        self._check_deadline()
        return sorted(items, reverse=reverse)

    def bounded_min(self, *args, **kwargs):
        if kwargs:
            raise _Refusal("CELL_ERROR")
        if len(args) == 1:
            items = list(args[0])
            self._bound_container(items)
            self._check_deadline()
            return min(items)
        self._bound_container(args)
        self._check_deadline()
        return min(*args)

    def bounded_max(self, *args, **kwargs):
        if kwargs:
            raise _Refusal("CELL_ERROR")
        if len(args) == 1:
            items = list(args[0])
            self._bound_container(items)
            self._check_deadline()
            return max(items)
        self._bound_container(args)
        self._check_deadline()
        return max(*args)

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
        arith = _arith_guard(budget.max_result_bytes)
        g = {}
        g.update({
            "__builtins__": {**{name: getattr(builtins, name) for name in BUILTINS},
                             "range": state.bounded_range, "str": state.bounded_str,
                             "isinstance": state.bounded_isinstance, "sum": state.bounded_sum,
                             "sorted": state.bounded_sorted, "min": state.bounded_min, "max": state.bounded_max,
                             "set": state.bounded_set, "dict": state.bounded_dict,
                             "list": state.bounded_list, "tuple": state.bounded_tuple},
            "_step": state.step, "_arith": arith, "_aug": _aug_guard(budget.max_result_bytes, arith),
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
