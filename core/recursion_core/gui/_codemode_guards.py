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
from itertools import chain

MAX_JSON_DEPTH = 32
MAX_SHIFT = 65536
MAX_INT_BITS = 1 << 20
MAX_ROUND_DIGITS = 16384
MAX_ALLOC_BYTES = 256 << 20
MAX_ORDER_BYTES = 512 << 20
_SMALL_BYTES = 56
_NODE_BYTES = 16
_KEY_NODES = 4096  # as codemode.MAX_KEY_NODES, for the keys that are bounded here
_WIDE_LITERAL_BYTES = 1024
_CHAR_BYTES = 80  # a character past Latin-1 is a new object each time a string is walked
_INT_BYTES = 32
_END = object()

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
        """``int``, held to the bit limit of every other operation: a hex string has no digit limit of its own."""
        if args and type(args[0]) is str and len(args[0]) > MAX_INT_BITS:
            raise _Refusal("ARITH_LIMIT")
        number = int(*args, **kwargs)
        if number.bit_length() > MAX_INT_BITS:
            raise _Refusal("ARITH_LIMIT")
        return self.held(number)

    def bounded_abs(self, number):
        return self.held(abs(number))

    def bounded_round(self, number, ndigits=None):
        """``round``, without building ``10 ** -ndigits`` when the answer is 0 or the power is huge."""
        if (type(number) is int or type(number) is bool) and type(ndigits) is int and ndigits < 0:
            # 10**k > 8**k, so 3k > bits puts number below half of 10**k, which rounds to 0.
            if -3 * ndigits > number.bit_length():
                return 0
            if -ndigits > MAX_ROUND_DIGITS:
                raise _Refusal("ARITH_LIMIT")
        return self.held(round(number, ndigits))

    # -- comparison -------------------------------------------------------------------------

    def _bound_container(self, obj, cap=None):
        """Walk a container within the node cap; return the bytes one pass of comparisons may read."""
        t0 = type(obj)
        if obj is None or t0 in (bool, int, float, str):
            return 0
        cap = self.limit if cap is None else min(cap, self.limit)
        nodes = weight = 0
        # One iterator per level, so that walking a wide container holds no copy of it.
        stack = [iter((obj,))]
        while stack:
            item = next(stack[-1], _END)
            if item is _END:
                stack.pop()
                continue
            if len(stack) - 1 > MAX_JSON_DEPTH:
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
                stack.append(iter(item))
            elif t is dict:
                if nodes + 2 * len(item) > cap:
                    raise _Refusal("ARITH_LIMIT")
                stack.append(chain.from_iterable(item.items()))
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

    def _gather(self, iterable):
        """``iterable`` as a list, and the bytes of the values made only to fill it.

        Refused before the list outgrows what is left of the budget. Only ``sorted`` keeps the list and
        charges it; ``min`` and ``max`` drop it, so they charge nothing.
        """
        t = type(iterable)
        if t is list or t is tuple or t is set or t is dict or t is str or t is range:
            unit = 0
            if t is range:
                unit = _INT_BYTES
            elif t is str and not iterable.isascii():
                unit = _CHAR_BYTES
            self.reserve((8 + unit) * len(iterable))
            return list(iterable), 0
        items, made = [], 0
        for item in iterable:  # an enumerate makes a new pair at every step
            made += sys.getsizeof(item)
            self.reserve(made + 8 * len(items))
            if (len(items) & 63) == 0:
                self._check_deadline()
            items.append(item)
        return items, made

    def bound_pairs(self, pairs):
        """A dict of key and value pairs, each key bounded before it is hashed.

        A tuple's hash is not cached: a small tuple that holds itself twice at every level takes
        exponential time in one C call.
        """
        out = {}
        for item in pairs:
            pair = self._gather(item)[0]
            if len(pair) != 2:
                raise _Refusal("CELL_ERROR")
            self._bound_container(pair[0], _KEY_NODES)
            self._check_deadline()
            out[pair[0]] = pair[1]
            if len(out) > self.limit:
                raise _Refusal("ARITH_LIMIT")
        return self.held(out)

    def bounded_sorted(self, iterable, *, reverse=False):
        items, made = self._gather(iterable)
        self.charge(made)
        self.held(items)
        self._bound_order(items, passes=max(1, len(items).bit_length()))
        items.sort(reverse=reverse)
        return items

    def _extreme(self, pick, args, kwargs):
        if kwargs:
            raise _Refusal("CELL_ERROR")
        items = self._gather(args[0])[0] if len(args) == 1 else args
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
            if (type(a) is int or type(a) is float) and type(b) is int and abs(a) > 1 and \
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
        elif t is dict and op == "or" and type(b) is not dict:
            b = meter.bound_pairs(b)
        before = sys.getsizeof(a)
        a = _INPLACE[op](a, b)
        meter.charge(max(0, sys.getsizeof(a) - before))
        return a
    return aug
