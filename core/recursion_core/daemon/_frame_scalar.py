"""Scalar and nested JSON framing helpers for daemon control answers."""

from __future__ import annotations

import math
import re

_SURROGATE = re.compile(r'[\ud800-\udfff]')


def _clean_ascii_tree(value):
    """Check exact built-in containers without building a parallel tree or visiting scalar leaves twice."""
    stack = [value]
    seen = set()
    while stack:
        node = stack.pop()
        if not node:
            continue
        identity = id(node)
        if identity in seen:
            return False
        seen.add(identity)
        if type(node) is dict:
            for key in node:
                if type(key) is not str or not key.isascii():
                    return False
            node = node.values()
        for v in node:
            t = type(v)
            if t is str:
                if not v.isascii():
                    return False
            elif v is None or t is int or t is bool:
                continue
            elif t is float:
                if not math.isfinite(v):
                    return False
            elif t is dict or t is list or t is tuple:
                if v:
                    stack.append(v)
            else:
                return False
    return True


def _frame_scalar(value, *, surrogate=_SURROGATE):
    """A value ``framing.encode_frame`` can send. ``value`` itself is not changed.

    A lone surrogate code point becomes one U+FFFD. A non-finite float becomes None.
    A list, a tuple or an object is walked. When nothing needs that, ``value`` is returned
    as it stands, so a clean result stays the same object.

    Two object keys can frame to one text (two keys that differ only in lone surrogates, or
    a lone surrogate and a key that already holds U+FFFD). Every member stays on the answer: a key
    that was not rewritten keeps its name, and a rewritten key that meets a name already
    taken gets a counted mark, ``~2``, then ``~3``, until the name is free.

    The walk is an explicit stack. A call per nesting level raised ``RecursionError``
    out of ``run.list`` on a result the frame encoder can send.
    """
    if surrogate is _SURROGATE:
        t = type(value)
        if t is str:
            return value if value.isascii() else _SURROGATE.sub('\ufffd', value)
        if value is None or t is int or t is bool:
            return value
        if t is float:
            return value if math.isfinite(value) else None
        if (t is dict or t is list or t is tuple) and _clean_ascii_tree(value):
            return value
    return _rewrite_frame_scalar(value, surrogate)


def _wire_key(key):
    """The spelling JSON gives a non-string key. Nonfinite numbers frame as null."""
    if key is None:
        return 'null'
    if isinstance(key, bool):
        return 'true' if key else 'false'
    if isinstance(key, int):
        return int.__repr__(key)
    if isinstance(key, float):
        return float.__repr__(key) if math.isfinite(key) else 'null'
    return key


def _rewrite_frame_scalar(value, surrogate):
    """Keep the regex closure and rewrite bookkeeping off the clean ASCII path."""
    def frame_text(text):
        if type(text) is str:
            return surrogate.sub('\ufffd', text)
        # Propagate subclass __iter__ errors, but never trust its output or exhaust an unbounded iterator.
        iter(text)
        stored = str.__str__(text)
        if _SURROGATE.search(stored):
            return _SURROGATE.sub('\ufffd', stored)
        return text

    if isinstance(value, str):
        return frame_text(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if not isinstance(value, (dict, list, tuple)):
        return value

    # ``pending`` stops a cyclic object from walking forever. A repeated object is left as it is.
    framed = {}
    pending = set()
    stack = [('visit', value)]
    while stack:
        kind, node = stack.pop()
        if kind == 'visit':
            if id(node) in framed:
                continue
            if isinstance(node, str):
                framed[id(node)] = frame_text(node)
            elif isinstance(node, float):
                framed[id(node)] = node if math.isfinite(node) else None
            elif isinstance(node, dict):
                if id(node) in pending:
                    framed[id(node)] = node
                    continue
                pending.add(id(node))
                stack.append(('dict', node))
                for key, item in node.items():
                    stack.append(('visit', item))
                    if isinstance(key, str):
                        stack.append(('visit', key))
            elif isinstance(node, (list, tuple)):
                if id(node) in pending:
                    framed[id(node)] = node
                    continue
                pending.add(id(node))
                stack.append(('seq', node))
                for item in node:
                    stack.append(('visit', item))
            else:
                framed[id(node)] = node
        elif kind == 'dict':
            pending.discard(id(node))
            changed = False
            renamed = {}
            for key, item in node.items():
                if isinstance(key, str):
                    if framed[id(key)] is not key:
                        changed = True
                else:
                    name = _wire_key(key)
                    if name is not key and (name in node or (isinstance(key, float) and not math.isfinite(key))):
                        renamed[id(key)] = name
                        changed = True
                if framed[id(item)] is not item:
                    changed = True
            if not changed:
                framed[id(node)] = node
                continue
            out = {}
            kept = set()
            for key in node:
                if isinstance(key, str):
                    if framed[id(key)] is key:
                        kept.add(key)
                elif id(key) not in renamed:
                    kept.add(_wire_key(key))
            # Plain string names only grow. Other key types retain the original comparison behavior.
            suffixes = {} if type(node) is dict and all(type(key) is str for key in node) else None
            for key, item in node.items():
                new_key = framed[id(key)] if isinstance(key, str) else renamed.get(id(key), key)
                if new_key is not key:
                    base = new_key
                    count = suffixes.get(base, 1) if suffixes is not None else 1
                    if count > 1:
                        new_key = f'{base}~{count}'
                    while new_key in out or new_key in kept:
                        count += 1
                        new_key = f'{base}~{count}'
                    if suffixes is not None:
                        suffixes[base] = count
                out[new_key] = framed[id(item)]
            framed[id(node)] = out
        else:
            pending.discard(id(node))
            changed = False
            built = []
            for item in node:
                new_item = framed[id(item)]
                if new_item is not item:
                    changed = True
                built.append(new_item)
            # A named tuple takes its fields one by one, not as one sequence.
            framed[id(node)] = node if not changed else getattr(type(node), '_make', type(node))(built)
    return framed[id(value)]
