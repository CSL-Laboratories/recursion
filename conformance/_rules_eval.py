#!/usr/bin/env python3
"""Iterative schema walk, JSON equality, uniqueItems, and _fits engine for conformance/rules.py."""

from __future__ import annotations

import math
import re

_END_LIST = ("/L",)
_END_DICT = ("/D",)


def _iter_dict_pairs(left: dict, right: dict):
    for key, item in left.items():
        yield (item, right[key])


def _iter_parts(base: str, parts: list, value):
    for part in parts:
        yield (base, part, value)


def _iter_items(base: str, sub, items: list):
    for item in items:
        yield (base, sub, item)


def _iter_props(base: str, props: dict, record: dict):
    for key, part in props.items():
        if key in record:
            yield (base, part, record[key])


def _iter_extra(base: str, sub, named: dict, record: dict):
    for key, item in record.items():
        if key not in named:
            yield (base, sub, item)


def _walk(
    name: str,
    schema,
    at: tuple,
    found: set,
    refs: list,
    same: dict,
    *,
    pointer,
    schema_map,
    schema_list,
    one_schema,
    same_value,
    rule_value,
    not_rules,
) -> None:
    """Iteratively record every schema location in DFS pre-order with active-path cycle detection."""
    active: set[int] = set()
    stack: list = []
    cur: tuple | None = (schema, at)
    while True:
        if cur is not None:
            cur_schema, cur_at = cur
            cur = None
            where = f"{name}#{pointer(cur_at)}"
            if isinstance(cur_schema, bool):
                found.add(cur_at)
            elif not isinstance(cur_schema, dict):
                raise ValueError(f"{where} is not a schema")
            else:
                sid = id(cur_schema)
                if sid in active:
                    raise RecursionError("cyclic schema object")
                active.add(sid)
                found.add(cur_at)
                edges = same.setdefault((name, cur_at), [])
                stack.append([sid, cur_at, where, edges, iter(cur_schema.items()), None])
        if not stack:
            return
        frame = stack[-1]
        sid, cur_at, where, edges, kw_iter, sub_iter = frame
        if sub_iter is not None:
            nxt = next(sub_iter, None)
            if nxt is not None:
                cur = nxt
                continue
            frame[5] = None
        for keyword, want in kw_iter:
            if keyword in ("$id", "$schema") and cur_at:
                raise ValueError(
                    f"{where} carries {keyword} below the root of its document, which this reader does not support"
                )
            if keyword in schema_map:
                if not isinstance(want, dict):
                    raise ValueError(f"{where}: {keyword} is not schemas by name")

                def _map_children(mapping=want, kw=keyword, base_at=cur_at):
                    for key, part in mapping.items():
                        yield (part, base_at + (kw, key))

                frame[5] = _map_children()
                break
            if keyword in schema_list:
                if not isinstance(want, list) or not want:
                    raise ValueError(f"{where}: {keyword} is not a list of schemas")

                def _list_children(lst=want, kw=keyword, base_at=cur_at, ed=edges):
                    for index, part in enumerate(lst):
                        child_at = base_at + (kw, index)
                        ed.append((name, child_at))
                        yield (part, child_at)

                frame[5] = _list_children()
                break
            if keyword in one_schema:
                child_at = cur_at + (keyword,)
                if keyword in same_value:
                    edges.append((name, child_at))
                cur = (want, child_at)
                break
            if keyword == "$ref":
                if not isinstance(want, str):
                    raise ValueError(f"{where}: $ref is not a string")
                refs.append((name, cur_at, want))
            elif keyword in rule_value:
                if not rule_value[keyword](want):
                    raise ValueError(f"{where}: the value of {keyword!r} is not of the form this reader reads")
            elif keyword not in not_rules:
                raise ValueError(f"the schema uses {keyword!r}, which this reader does not know")
        else:
            stack.pop()
            active.remove(sid)


def _same(one, other) -> bool:
    """Equal as JSON values: true is not 1, and 1 is 1.0."""
    active: set[tuple[int, int]] = set()
    stack: list = []
    cur: tuple | None = (one, other)
    while True:
        if cur is not None:
            left, right = cur
            cur = None
            if isinstance(left, bool) or isinstance(right, bool):
                if not (isinstance(left, bool) and isinstance(right, bool) and left == right):
                    return False
            elif isinstance(left, (int, float)) and isinstance(right, (int, float)):
                if not (left == right):
                    return False
            elif type(left) is not type(right):
                return False
            elif isinstance(left, list):
                if len(left) != len(right):
                    return False
                if type(left) is not list or len(left):
                    pair = (id(left), id(right))
                    if pair in active:
                        raise RecursionError("cyclic container comparison")
                    active.add(pair)
                    stack.append((pair, iter(zip(left, right))))
            elif isinstance(left, dict):
                if not (left.keys() == right.keys()):
                    return False
                if type(left) is not dict or len(left):
                    pair = (id(left), id(right))
                    if pair in active:
                        raise RecursionError("cyclic container comparison")
                    active.add(pair)
                    stack.append((pair, _iter_dict_pairs(left, right)))
            elif not (left == right):
                return False
        if not stack:
            return True
        pair, it = stack[-1]
        nxt = next(it, None)
        if nxt is None:
            stack.pop()
            active.remove(pair)
        else:
            cur = nxt


def _json_key(value):
    """Build a flat hashable key for exact built-in JSON tree values, or return None for fallback."""
    t = type(value)
    if t is type(None):
        return ("null",)
    if t is bool:
        return ("b", value)
    if t is int:
        return ("n", value)
    if t is float:
        return ("nan", object()) if math.isnan(value) else ("n", value)
    if t is str:
        return ("s", value)
    if t is not list and t is not dict:
        return None
    tokens: list = []
    seen_ids: set[int] = set()
    stack: list = [(0, value)]  # 0=value, 1=literal token
    while stack:
        tag, cur = stack.pop()
        if tag == 1:
            tokens.append(cur)
            continue
        ct = type(cur)
        if ct is type(None):
            tokens.append(("null",))
        elif ct is bool:
            tokens.append(("b", cur))
        elif ct is int:
            tokens.append(("n", cur))
        elif ct is float:
            tokens.append(("nan", object()) if math.isnan(cur) else ("n", cur))
        elif ct is str:
            tokens.append(("s", cur))
        elif ct is list:
            cid = id(cur)
            if cid in seen_ids:
                return None
            seen_ids.add(cid)
            tokens.append(("L", len(cur)))
            stack.append((1, _END_LIST))
            for child in reversed(cur):
                stack.append((0, child))
        elif ct is dict:
            cid = id(cur)
            if cid in seen_ids:
                return None
            seen_ids.add(cid)
            keys = list(cur.keys())
            if not all(type(k) is str for k in keys):
                return None
            keys.sort()
            tokens.append(("D", len(keys)))
            stack.append((1, _END_DICT))
            for k in reversed(keys):
                stack.append((0, cur[k]))
                stack.append((1, ("k", k)))
        else:
            return None
    return tuple(tokens)


def _unique_items(values: list, *, key_fn=_json_key, same_fn=_same) -> bool:
    """Return True iff every element of ``values`` is distinct under JSON Schema equality."""
    if type(values) is list and len(values) < 2:
        return True
    seen: dict = {}
    fallback: list[tuple[int, object]] = []
    for idx, item in enumerate(values):
        key = key_fn(item)
        if key is None:
            for prev_idx in range(idx):
                if same_fn(item, values[prev_idx]):
                    return False
            fallback.append((idx, item))
            continue
        match_idx = seen.get(key)
        if not fallback:
            if match_idx is not None:
                return False
            seen[key] = idx
            continue
        for fb_idx, fb_item in fallback:
            if match_idx is not None and fb_idx > match_idx:
                return False
            if same_fn(item, fb_item):
                return False
        if match_idx is not None:
            return False
        seen[key] = idx
    return True


def _fits(
    schemas: dict,
    base: str,
    schema,
    value,
    *,
    not_rules,
    kind_fn,
    same_fn,
    unique_fn,
    ms_fn,
    refused_exc,
) -> bool:
    """Iteratively evaluate ``value`` against ``schema`` with lazy continuation frames."""
    active: set[tuple[str, int, int]] = set()
    stack: list = []
    cur_task: tuple | None = (base, schema, value)
    res = True
    while True:
        if cur_task is not None:
            cur_base, cur_schema, cur_val = cur_task
            cur_task = None
            if isinstance(cur_schema, bool):
                res = cur_schema
            else:
                state_key = (cur_base, id(cur_schema), id(cur_val))
                if state_key in active:
                    raise RecursionError("cyclic value or schema evaluation")
                active.add(state_key)
                stack.append([
                    "schema", state_key, cur_base, cur_schema, cur_val, iter(cur_schema.items()),
                    isinstance(cur_val, str),
                    isinstance(cur_val, (int, float)) and not isinstance(cur_val, bool),
                    isinstance(cur_val, list),
                    isinstance(cur_val, dict),
                ])
                res = True
        if not stack:
            return res
        frame = stack[-1]
        kind = frame[0]
        if kind == "schema":
            if not res:
                active.remove(frame[1])
                stack.pop()
                continue
            cur_base, cur_schema, cur_val, kw_iter, text, number, array, record = frame[2:]
            for keyword, want in kw_iter:
                if keyword in not_rules:
                    continue
                if keyword == "$ref":
                    name, _, pointer = want.partition("#")
                    name, node = name or cur_base, schemas[name or cur_base]
                    for part in pointer.split("/")[1:]:
                        node = node[part.replace("~1", "/").replace("~0", "~")]
                    cur_task = (name, node, cur_val)
                    break
                if keyword == "allOf":
                    stack.append(["all", _iter_parts(cur_base, want, cur_val)])
                    res = True
                    break
                if keyword == "anyOf":
                    stack.append(["any", _iter_parts(cur_base, want, cur_val)])
                    res = False
                    break
                if keyword == "oneOf":
                    stack.append(["one", _iter_parts(cur_base, want, cur_val), 0, False])
                    break
                if keyword == "not":
                    stack.append(["not"])
                    cur_task = (cur_base, want, cur_val)
                    break
                if keyword == "if":
                    stack.append(["if", cur_base, cur_schema, cur_val])
                    cur_task = (cur_base, want, cur_val)
                    break
                if keyword == "items":
                    if array and want is not True:
                        stack.append(["all", _iter_items(cur_base, want, cur_val)])
                        res = True
                        break
                    ok = True
                elif keyword == "properties":
                    if record:
                        stack.append(["all", _iter_props(cur_base, want, cur_val)])
                        res = True
                        break
                    ok = True
                elif keyword == "additionalProperties":
                    if record:
                        stack.append(["all", _iter_extra(cur_base, want, cur_schema.get("properties", {}), cur_val)])
                        res = True
                        break
                    ok = True
                elif keyword == "type":
                    wanted = want if isinstance(want, list) else [want]
                    ok = kind_fn(cur_val) in wanted or (number and "number" in wanted)
                elif keyword == "enum":
                    ok = any(same_fn(cur_val, item) for item in want)
                elif keyword == "const":
                    ok = same_fn(cur_val, want)
                elif keyword == "minLength":
                    ok = not text or len(cur_val) >= want
                elif keyword == "maxLength":
                    ok = not text or len(cur_val) <= want
                elif keyword == "pattern":
                    ok = not text or re.search(want, cur_val) is not None
                elif keyword == "x-instant":
                    ok = True
                    if want and text:
                        try:
                            ms_fn(cur_val)
                        except refused_exc:
                            ok = False
                elif keyword == "minimum":
                    ok = not number or cur_val >= want
                elif keyword == "maximum":
                    ok = not number or cur_val <= want
                elif keyword == "exclusiveMinimum":
                    ok = not number or cur_val > want
                elif keyword == "minItems":
                    ok = not array or len(cur_val) >= want
                elif keyword == "maxItems":
                    ok = not array or len(cur_val) <= want
                elif keyword == "uniqueItems":
                    ok = not (want and array) or unique_fn(cur_val)
                elif keyword == "required":
                    ok = not record or all(name in cur_val for name in want)
                elif keyword == "dependentRequired":
                    ok = not record or all(
                        other in cur_val for name, others in want.items() if name in cur_val for other in others
                    )
                else:
                    raise ValueError(f"the schema uses {keyword!r}, which this reader does not know")
                if not ok:
                    active.remove(frame[1])
                    stack.pop()
                    res = False
                    break
            else:
                active.remove(frame[1])
                stack.pop()
                res = True
        elif kind == "all":
            if not res:
                stack.pop()
            else:
                nxt = next(frame[1], None)
                if nxt is None:
                    stack.pop()
                    res = True
                else:
                    cur_task = nxt
        elif kind == "any":
            if res:
                stack.pop()
            else:
                nxt = next(frame[1], None)
                if nxt is None:
                    stack.pop()
                    res = False
                else:
                    cur_task = nxt
        elif kind == "one":
            if frame[3]:
                if res:
                    frame[2] += 1
            else:
                frame[3] = True
            nxt = next(frame[1], None)
            if nxt is None:
                stack.pop()
                res = frame[2] == 1
            else:
                cur_task = nxt
        elif kind == "not":
            stack.pop()
            res = not res
        elif kind == "if":
            stack.pop()
            cur_task = (frame[1], frame[2].get("then" if res else "else", True), frame[3])
