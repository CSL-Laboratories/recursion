"""Resource guards for code-mode cells: allocation, big-integer and comparison bounds.

One C call cannot be interrupted by a cell's deadline, so whatever it may cost is bounded before it
starts. ``_CellGuards`` carries a cell's cumulative allocation counter: every value an instrumented
operation builds is charged once and never credited back, so holding many results that are each under
the per-value limit is refused with ``ARITH_LIMIT``. Values under ``_SMALL_BYTES`` are free; a literal
wide enough to hold many of them is charged by its own statement (``_literal_cost``).

Standard library only.
"""

from __future__ import annotations

import ast
import operator
import sys

MAX_JSON_DEPTH = 32
MAX_SHIFT = 65536
MAX_INT_BITS = 1 << 20
MAX_ROUND_DIGITS = 16384
MAX_ALLOC_BYTES = 256 << 20
MAX_ORDER_BYTES = 512 << 20
_SMALL_BYTES = 56
_NODE_BYTES = 16
_WIDE_LITERAL_BYTES = 1024

# Bytes one element adds to a sequence, at least; the exact size is charged once it is built.
_UNIT = {str: 1, bytes: 1, bytearray: 1, list: 8, tuple: 8}
_BINARY = {
    "add": operator.add, "sub": operator.sub, "mul": operator.mul, "matmul": operator.matmul,
    "div": operator.truediv, "floordiv": operator.floordiv, "mod": operator.mod, "pow": operator.pow,
    "lshift": operator.lshift, "rshift": operator.rshift, "or": operator.or_, "xor": operator.xor,
    "and": operator.and_,
}
# The operators a list, set or dict applies in place, so that an alias sees the change.
_INPLACE = {"add": operator.iadd, "sub": operator.isub, "mul": operator.imul,
            "or": operator.ior, "xor": operator.ixor, "and": operator.iand}
_COMPARE = {
    "eq": operator.eq, "ne": operator.ne, "lt": operator.lt, "le": operator.le, "gt": operator.gt,
    "ge": operator.ge, "is": operator.is_, "is_not": operator.is_not,
    "in": lambda left, right: left in right, "not_in": lambda left, right: left not in right,
}


class _Refusal(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _literal_cost(stmt) -> int:
    """Bytes the list, tuple, set and dict displays of one statement may hold; 0 when they are small."""
    cost, stack = 0, [stmt]
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            cost += 64 * (1 + len(node.elts))
        elif isinstance(node, ast.Dict):
            cost += 64 * (1 + len(node.values))
        # A nested statement is charged on its own.
        stack.extend(child for child in ast.iter_child_nodes(node) if not isinstance(child, ast.stmt))
    return cost if cost > _WIDE_LITERAL_BYTES else 0


class _CellGuards:
    """The cumulative allocation counter of one cell, and the builtins that need a bound."""

    def __init__(self, limit, max_alloc=MAX_ALLOC_BYTES):
        self.limit, self.max_alloc = limit, max_alloc
        self.alloc_bytes = 0

    def _check_deadline(self):
        """No clock of its own; a cell overrides this."""

    # -- allocation -------------------------------------------------------------------------

    def reserve(self, size):
        """Refuse a value of at least ``size`` bytes before it is built, charging nothing yet."""
        if self.alloc_bytes + size > self.max_alloc:
            raise _Refusal("ARITH_LIMIT")

    def charge(self, size):
        self.reserve(size)
        self.alloc_bytes += size

    def held(self, value):
        """Charge the exact shallow size of a value just built, and return it."""
        size = sys.getsizeof(value)
        if size >= _SMALL_BYTES:
            self.charge(size)
            if size > 4096:
                self._check_deadline()
        return value

    def bounded_slice(self, obj, start, stop, step):
        """``obj[start:stop:step]``; a whole-string slice is charged although CPython may share it."""
        part = slice(start, stop, step)
        unit = _UNIT.get(type(obj))
        if unit is not None:
            self.reserve(unit * len(range(*part.indices(len(obj)))))
        return self.held(obj[part])

    # -- numbers ----------------------------------------------------------------------------

    def bounded_int(self, *args, **kwargs):
        return self.held(int(*args, **kwargs))

    def bounded_abs(self, number):
        return self.held(abs(number))

    def bounded_round(self, number, ndigits=None):
        """``round``, without building ``10 ** -ndigits`` when the answer is 0 or the power is huge."""
        if type(number) in (int, bool) and type(ndigits) is int and ndigits < 0:
            # 10**k > 8**k, so 3k > bits puts number below half of 10**k, which rounds to 0.
            if -3 * ndigits > number.bit_length():
                return 0
            if -ndigits > MAX_ROUND_DIGITS:
                raise _Refusal("ARITH_LIMIT")
        return self.held(round(number, ndigits))

    # -- comparison -------------------------------------------------------------------------

    def _bound_container(self, obj):
        """Walk a container within the node cap; return the bytes one pass of comparisons may read."""
        t0 = type(obj)
        if obj is None or t0 in (bool, int, float, str):
            return 0
        cap = self.limit
        nodes = weight = 0
        stack = [(obj, 0)]
        while stack:
            item, depth = stack.pop()
            if depth > MAX_JSON_DEPTH:
                raise _Refusal("ARITH_LIMIT")
            nodes += 1
            if nodes > cap or weight > MAX_ORDER_BYTES:
                raise _Refusal("ARITH_LIMIT")
            if (nodes & 63) == 0:
                self._check_deadline()
            t = type(item)
            if t is str or t is bytes or t is bytearray:
                weight += len(item)
            elif t is int:
                weight += item.bit_length() >> 3
            elif t is list or t is tuple or t is set:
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
        return weight + _NODE_BYTES * nodes

    def _bound_order(self, *containers, passes=1):
        """Refuse comparisons that may read too much: aliased long strings cost far more than they hold."""
        if passes * sum([self._bound_container(c) for c in containers]) > MAX_ORDER_BYTES:
            raise _Refusal("ARITH_LIMIT")
        self._check_deadline()

    def bounded_compare(self, op, left, right):
        if op not in ("is", "is_not"):
            self._bound_order(left, right)
        return _COMPARE[op](left, right)

    def bounded_sorted(self, iterable, *, reverse=False):
        items = self.held(list(iterable))
        self._bound_order(items, passes=max(1, len(items).bit_length()))
        items.sort(reverse=reverse)
        return items

    def _extreme(self, pick, args, kwargs):
        if kwargs:
            raise _Refusal("CELL_ERROR")
        items = list(args[0]) if len(args) == 1 else args
        self._bound_order(items)
        return pick(items)

    def bounded_min(self, *args, **kwargs):
        return self._extreme(min, args, kwargs)

    def bounded_max(self, *args, **kwargs):
        return self._extreme(max, args, kwargs)


def _arith_guard(limit, meter=None):
    meter = _CellGuards(limit) if meter is None else meter

    def arith(op, a, b):
        if op == "add":
            unit = _UNIT.get(type(a))
            if unit is not None and type(b) in _UNIT:
                if len(a) + len(b) > limit:
                    raise _Refusal("ARITH_LIMIT")
                meter.reserve(unit * (len(a) + len(b)))
        elif op == "mul":
            for seq, n in ((a, b), (b, a)):
                unit = _UNIT.get(type(seq))
                if unit is not None and type(n) is int:
                    if len(seq) * n > limit:
                        raise _Refusal("ARITH_LIMIT")
                    meter.reserve(unit * len(seq) * n)
            if type(a) is int and type(b) is int and a.bit_length() + b.bit_length() > MAX_INT_BITS:
                raise _Refusal("ARITH_LIMIT")
        elif op == "pow":
            if type(a) in (int, float) and type(b) is int and abs(a) > 1 and \
                    abs(b) * max(int(abs(a)).bit_length(), 1) > MAX_INT_BITS:
                raise _Refusal("ARITH_LIMIT")
        elif op == "lshift":
            if type(b) is int and (b > MAX_SHIFT or (type(a) is int and a.bit_length() + b > MAX_INT_BITS)):
                raise _Refusal("ARITH_LIMIT")
        elif op == "mod" and type(a) is str:
            raise _Refusal("ARITH_LIMIT")  # printf formatting can widen without bound
        return meter.held(_BINARY[op](a, b))
    return arith


def _aug_guard(limit, arith, meter):
    def aug(op, a, b):
        t = type(a)
        if t not in (list, set, dict) or op not in _INPLACE or op == "mul" and type(b) is not int:
            return arith(op, a, b)
        if t is list and op == "add":
            if not isinstance(b, (list, tuple, str, bytes, bytearray, dict, set, range)):
                raise _Refusal("CELL_ERROR")
            if len(a) + len(b) > limit:
                raise _Refusal("ARITH_LIMIT")
            meter.reserve(8 * len(b))
        elif t is list and op == "mul":
            if len(a) * b > limit:
                raise _Refusal("ARITH_LIMIT")
            meter.reserve(8 * len(a) * (b - 1))
        before = sys.getsizeof(a)
        a = _INPLACE[op](a, b)
        meter.charge(max(0, sys.getsizeof(a) - before))
        return a
    return aug
