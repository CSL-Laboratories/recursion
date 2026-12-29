"""Bounded snapshots and validation for the pure-Python JCS oracle."""

from __future__ import annotations

import itertools
import math
import operator
import re

from .canonical import CANONICAL_PROFILE_V0 as V0, MAX_INT

_MAX_NODES, _LONE_SURROGATE = 262144, re.compile(r"[\ud800-\udfff]")


class NativeDispatchError(RuntimeError):
    def __init__(self, err_code: str, detail: str = "", payload=None):
        self.code, self.detail, self.payload = err_code, detail, payload
        super().__init__(f"{err_code}: {detail}" if detail else err_code)


def _require(ok, code, detail=""):
    if not ok: raise NativeDispatchError(code, detail)


def _remaining(budget): return max(0, _MAX_NODES - budget[0])


def _charge(budget, cost):
    budget[0] += cost
    _require(budget[0] <= _MAX_NODES, "E_JCS_SIZE", "node budget")


def _take_dict_items(value, cap):
    if len(value) <= cap:
        items = list(value.copy().items())
        return items[:cap] if len(items) > cap else items
    try: return list(itertools.islice(value.items(), cap))
    except RuntimeError: return list(itertools.islice(value.copy().items(), cap))


def _text(value, profile, budget=None):
    _require(type(value) is str, "E_JCS_ID_NOT_STRING")
    n = len(value)
    if budget is not None and n >= 256: _charge(budget, n // 256)
    ascii_ok = value.isascii()
    _require(ascii_ok or _LONE_SURROGATE.search(value) is None, "E_JCS_LONE_SURROGATE")
    _require(profile != V0 or ascii_ok, "E_JCS_NON_ASCII")
    if budget is not None and n > _MAX_NODES:
        budget[1] = True; return ""
    return value


def _utf16_pair_key(pair): return pair[0].encode("utf-16-be")


def _checked_seq(value, profile, left, budget, active):
    out, offset = [], 0
    budget[2] += 2
    if budget[2] > _MAX_NODES: budget[1] = True
    while True:
        cap = min(_remaining(budget) + 1, 64 if offset == 0 else 4096)
        chunk = value[offset:offset + cap]
        if not chunk: break
        for item in chunk:
            if offset and not budget[1]:
                budget[2] += 1
                if budget[2] > _MAX_NODES: budget[1] = True
            val = _checked(item, profile, left - 1, budget, active)
            if not budget[1]: out.append(val)
            offset += 1
        if len(chunk) < cap: break
    return out


def _checked_dict(value, profile, left, budget, active):
    items = _take_dict_items(value, _remaining(budget) + 1)
    pairs, fault, key_bytes, all_ascii = [], None, 0, True
    for index, (k, v) in enumerate(items):
        try: key = _text(k, profile, budget)
        except NativeDispatchError as exc:
            if budget[0] > _MAX_NODES: raise
            fault = (index, exc); break
        ascii_k = key.isascii(); all_ascii &= ascii_k
        klen = len(key) if ascii_k else len(key.encode("utf-8"))
        key_bytes += klen; pairs.append((key, index, v, klen))
    k = len(pairs)
    cost = k + ((k + (key_bytes // 16)) * k.bit_length()) // 4
    if cost > _remaining(budget):
        budget[1] = True
        for _, _, child, _ in pairs: _checked(child, profile, left - 1, budget, active)
        if fault is not None: raise fault[1]
    _charge(budget, cost)
    pairs.sort(key=operator.itemgetter(0) if all_ascii else _utf16_pair_key)
    out = {}
    budget[2] += 2
    if budget[2] > _MAX_NODES: budget[1] = True
    for i, (key, index, child, klen) in enumerate(pairs):
        if fault is not None and fault[0] < index: continue
        if not budget[1]:
            budget[2] += (1 if i else 0) + 3 + klen
            if budget[2] > _MAX_NODES: budget[1] = True
        try: val = _checked(child, profile, left - 1, budget, active)
        except NativeDispatchError as exc:
            if budget[0] > _MAX_NODES: raise
            fault = (index, exc)
        else:
            if not budget[1]: out[key] = val
    if fault is not None: raise fault[1]
    return out


def _checked(value, profile, left, budget=None, active=None):
    _require(left >= 0, "E_JCS_DEPTH")
    if budget is not None:
        budget[0] += 1
        if budget[0] > _MAX_NODES: raise NativeDispatchError("E_JCS_SIZE", "node budget")
    kind = type(value)
    if value is None or kind is bool:
        if budget is not None and not budget[1]:
            budget[2] += 4
            if budget[2] > _MAX_NODES: budget[1] = True
        return value
    if kind is str:
        text = _text(value, profile, budget)
        if budget is not None and not budget[1]:
            budget[2] += 2 + len(text)
            if budget[2] > _MAX_NODES: budget[1] = True
        return text
    if kind is int:
        _require(abs(value) <= MAX_INT, "E_JCS_INT_RANGE")
        if budget is not None and not budget[1]:
            budget[2] += 1
            if budget[2] > _MAX_NODES: budget[1] = True
        return value
    if kind is float:
        _require(profile != V0, "E_JCS_FLOAT"); _require(math.isfinite(value), "E_JCS_NONFINITE")
        if budget is not None and not budget[1]:
            budget[2] += 1
            if budget[2] > _MAX_NODES: budget[1] = True
        return int(value) if value.is_integer() and abs(value) <= MAX_INT else value
    if kind in (list, tuple):
        if budget is None: return [_checked(item, profile, left - 1) for item in value]
        oid = id(value); _require(oid not in active, "E_JCS_DEPTH"); active.add(oid)
        try: return _checked_seq(value, profile, left, budget, active)
        finally: active.discard(oid)
    if kind is dict:
        if budget is None: return {_text(k, profile): _checked(v, profile, left - 1) for k, v in value.copy().items()}
        oid = id(value); _require(oid not in active, "E_JCS_DEPTH"); active.add(oid)
        try: return _checked_dict(value, profile, left, budget, active)
        finally: active.discard(oid)
    raise NativeDispatchError("E_JCS_SYNTAX")


def _snap_obj(v, d=0, seen=None, memo=None):
    # A later dict item can sort first during validation. Cap each container,
    # but leave node accounting to the canonicalizers.
    t = type(v)
    if d > 64 or t not in (list, tuple, dict): return v
    seen = set() if seen is None else seen
    memo = {} if memo is None else memo
    oid = id(v)
    if oid in seen: return v
    key = (oid, d)
    entry = memo.get(key)
    if entry is not None and entry[0] is v: return entry[1]
    seen.add(oid)
    try:
        if t is dict:
            out = {k: _snap_obj(x, d + 1, seen, memo) for k, x in _take_dict_items(v, _MAX_NODES)}
        else:
            items = [_snap_obj(x, d + 1, seen, memo) for x in v[:_MAX_NODES]]
            out = items if t is list else tuple(items)
        memo[key] = (v, out)  # Keep the source alive so its id cannot be reused.
        return out
    finally: seen.discard(oid)
