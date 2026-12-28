"""Fast plain-JSON copy, snapshot, and RFC 8785 precheck helpers for ``control.methods``."""
from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping

MAX_INT = 2**53 - 1
MAX_DEPTH = 64

_SURROGATE = re.compile('[\ud800-\udfff]')
_JCS_FAST = json.JSONEncoder(sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode
_PLAIN_SCALARS = frozenset((str, int, float, bool, type(None)))


class _NotPlain(Exception):
    """Sentinel for values that fall back to ``copy.deepcopy``."""


def _plain_copy(value, depth: int, seen: set[int]):
    kind = type(value)
    if kind in _PLAIN_SCALARS:
        return value
    if depth >= MAX_DEPTH:
        raise _NotPlain
    if kind is dict:
        ident = id(value)
        if ident in seen:
            raise _NotPlain
        seen.add(ident)
        nd, out = depth + 1, {}
        for k, v in value.items():
            if type(k) is not str:
                raise _NotPlain
            out[k] = v if type(v) in _PLAIN_SCALARS else _plain_copy(v, nd, seen)
        return out
    if kind is list:
        ident = id(value)
        if ident in seen:
            raise _NotPlain
        seen.add(ident)
        nd = depth + 1
        return [item if type(item) in _PLAIN_SCALARS else _plain_copy(item, nd, seen) for item in value]
    raise _NotPlain


def _copy_answer(value):
    try:
        return _plain_copy(value, 0, set())
    except _NotPlain:
        return copy.deepcopy(value)


def _is_jcs_fast(value, depth: int = 0) -> bool:
    """True when ``value`` is exact plain JSON with ASCII dict keys, bounded ints, no floats, and no surrogates."""
    kind = type(value)
    if kind is dict:
        if not value:
            return depth <= MAX_DEPTH
        nd = depth + 1
        if nd > MAX_DEPTH:
            return False
        for k, v in value.items():
            if type(k) is not str or not k.isascii():
                return False
            vt = type(v)
            if vt is str:
                if not v.isascii() and _SURROGATE.search(v) is not None:
                    return False
            elif vt is int:
                if not -MAX_INT <= v <= MAX_INT:
                    return False
            elif vt is not bool and v is not None and not _is_jcs_fast(v, nd):
                return False
        return True
    if kind is list or kind is tuple:
        if not value:
            return depth <= MAX_DEPTH
        nd = depth + 1
        if nd > MAX_DEPTH:
            return False
        for item in value:
            it = type(item)
            if it is str:
                if not item.isascii() and _SURROGATE.search(item) is not None:
                    return False
            elif it is int:
                if not -MAX_INT <= item <= MAX_INT:
                    return False
            elif it is not bool and item is not None and not _is_jcs_fast(item, nd):
                return False
        return True
    if depth > MAX_DEPTH:
        return False
    if kind is str:
        return value.isascii() or _SURROGATE.search(value) is None
    if kind is int:
        return -MAX_INT <= value <= MAX_INT
    return kind is bool or value is None


def _snapshot(value):
    kind = type(value)
    if kind in _PLAIN_SCALARS:
        return value
    if kind is dict:
        return {k: v if type(v) in _PLAIN_SCALARS else _snapshot(v) for k, v in value.items()}
    if kind is list:
        return [item if type(item) in _PLAIN_SCALARS else _snapshot(item) for item in value]
    if kind is tuple:
        return tuple(item if type(item) in _PLAIN_SCALARS else _snapshot(item) for item in value)
    if isinstance(value, Mapping):
        return {key: _snapshot(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_snapshot(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_snapshot(item) for item in value)
    return value


def _snap_jcs(value, depth: int, state: list):
    """Single-pass snapshot + JCS-fast check for command params; raises ValueError when nesting exceeds MAX_DEPTH."""
    if depth > MAX_DEPTH:
        raise ValueError('depth')
    kind = type(value)
    if kind is dict:
        if not value:
            return {}
        nd = depth + 1
        if nd > MAX_DEPTH:
            raise ValueError('depth')
        out = {}
        for k, v in value.items():
            if type(k) is not str or not k.isascii():
                state[0] = False
            vt = type(v)
            if vt is str:
                if not v.isascii() and _SURROGATE.search(v) is not None:
                    state[0] = False
                out[k] = v
            elif vt is int:
                if not -MAX_INT <= v <= MAX_INT:
                    state[0] = False
                out[k] = v
            elif vt is bool or v is None:
                out[k] = v
            elif vt is float:
                state[0] = False
                out[k] = v
            else:
                out[k] = _snap_jcs(v, nd, state)
        return out
    if kind is list:
        if not value:
            return []
        nd = depth + 1
        if nd > MAX_DEPTH:
            raise ValueError('depth')
        out = []
        for item in value:
            it = type(item)
            if it is str:
                if not item.isascii() and _SURROGATE.search(item) is not None:
                    state[0] = False
                out.append(item)
            elif it is int:
                if not -MAX_INT <= item <= MAX_INT:
                    state[0] = False
                out.append(item)
            elif it is bool or item is None:
                out.append(item)
            elif it is float:
                state[0] = False
                out.append(item)
            else:
                out.append(_snap_jcs(item, nd, state))
        return out
    state[0] = False
    return _snapshot(value)
