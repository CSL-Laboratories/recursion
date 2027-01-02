"""The size a plain copy takes at least as JSON, known before the JSON writer makes one byte of it.

``host_channel`` copies a value into plain values first, each container once however often it is met, and only then
writes the copy. The writer writes a container again at every place it is met: ``x = ["a" * 64]`` and then 25 times
``x = [x, x]`` is 26 small lists and 2.3 GiB of JSON. ``passes`` finds that from the copy, in time that grows with
the lists and dicts there are, never with the places they are met at, so such a value is refused and never written.
``too_deep`` then tells which of those is also nested past what the writer follows, and is named for that instead.
"""

from __future__ import annotations

import json
import sys

__all__ = ["passes", "too_deep"]

_SHORT = 1 << 32  # a whole number below it is counted as one digit, without working out how many it has
_SHALLOW = 500  # a nesting up to this is not tried on the writer (or up to half a lower recursion limit)
_FIRST_TRY = 1024  # the nesting tried on the writer first; each next try is twice as deep


def passes(plain: object, limit: int) -> bool:
    """True when ``plain`` takes more than ``limit`` bytes as JSON, whatever its text holds. False leaves it to be
    written and measured: the writer then makes at most about ten times ``limit`` bytes of it.

    Each part is counted as the least it is ever written as: a text as its characters and two quotes (an escape or a
    character of several bytes only adds to it), a whole number as its digits (3 for every 10 bits: log10(2) is a
    little over that), ``0.0`` for a float, ``true`` or ``null`` for the rest.

    ``plain`` is a copy ``host_channel`` made (exact ``dict`` with exact ``str`` keys, ``list``, ``str``, ``int``,
    ``float``, ``bool``, ``None``, and no container inside itself), so nothing of a plugin's runs here. The walk keeps
    its own stack: a container is read once, and where it holds others it waits there, as a tuple, until they are
    counted. The first one over ``limit`` ends the walk, since what holds it is larger still."""
    sizes: dict[int, int] = {}  # by id: the copy holds every container in it, so no id is used twice
    stack: list = [plain if type(plain) is list or type(plain) is dict else [plain]]
    limit += 0 if stack[0] is plain else 2  # a value alone is counted inside brackets of its own
    while stack:
        node = stack.pop()
        kind = type(node)
        if kind is tuple:
            vid, total, inner = node
            for item in inner:
                total += sizes[id(item)]
        else:
            vid = id(node)
            if vid in sizes:
                continue
            inner, count = [], len(node)
            total = 1 + (count or 1)  # the brackets and the commas
            if kind is dict:
                total += sum(map(len, node)) + 3 * count  # each key, its quotes and its colon
                node = node.values()
            for item in node:
                held = type(item)
                if held is str:
                    total += len(item) + 2
                elif held is int:
                    total += 1 if -_SHORT < item < _SHORT else (item.bit_length() - 1) * 3 // 10 + 1
                elif held is list or held is dict:
                    inner.append(item)
                else:
                    total += 3 if held is float else 4
            if inner and total <= limit:
                stack.append((vid, total, inner))
                stack += inner
                continue
        if total > limit:
            return True
        sizes[vid] = total
    return False


def _longest_path(plain: object) -> list[type]:
    """The types of the containers on the longest way down into ``plain``, outermost first. Each container is opened
    once however often it is met, and the walk keeps its own stack: a container waits there, in a tuple with those it
    holds, until their heights are known."""
    heights: dict[int, int] = {}  # by id, as in ``passes``: how many containers deep each one is, itself counted
    deepest: dict[int, object] = {}  # by id: the deepest of the containers it holds
    stack: list = [plain]
    while stack:
        node = stack.pop()
        kind = type(node)
        if kind is tuple:
            vid, inner = node
            child = max(inner, key=lambda item: heights[id(item)])
            heights[vid], deepest[vid] = heights[id(child)] + 1, child
        elif (kind is list or kind is dict) and id(node) not in heights:
            items = node if kind is list else node.values()
            inner = [item for item in items if type(item) is list or type(item) is dict]
            if inner:
                stack.append((id(node), inner))
                stack += inner
            else:
                heights[id(node)] = 1
    kinds: list[type] = []
    node = plain if id(plain) in heights else None
    while node is not None:
        kinds.append(type(node))
        node = deepest.get(id(node))
    return kinds


def too_deep(plain: object) -> bool:
    """True when ``plain``, a copy that ``passes`` found too large, is also nested deeper than the JSON writer follows.

    How deep that is differs with the interpreter, its build and the thread's stack, so the writer itself is asked. It
    is never handed ``plain``, only the longest way down into it: one container inside another and no text, first the
    outer ``_FIRST_TRY`` of them and then twice as many each time. So what it writes grows with the nesting there is,
    never with the places a container is met at, and ends within twice the nesting it follows."""
    kinds = _longest_path(plain)
    depth = len(kinds)
    if depth <= min(_SHALLOW, sys.getrecursionlimit() // 2):
        return False
    step = min(_FIRST_TRY, depth)
    while True:
        spine: object = 0
        for kind in reversed(kinds[:step]):
            spine = {"": spine} if kind is dict else [spine]
        try:
            json.dumps(spine, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        except RecursionError:
            return True
        if step == depth:
            return False
        step = min(step * 2, depth)
