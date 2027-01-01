"""Size, deadline and allocation checks for the cell's builtins and local reducers."""

from __future__ import annotations


class _BoundedBuiltins:
    """Mixin for _Cell. Its _policy refers to codemode so each call sees the live limits."""

    def bounded_range(self, *args):
        r = range(*args)
        try:
            size = len(r)
        except OverflowError:
            raise self._policy._Refusal("STEP_LIMIT") from None
        if size > self.budget.max_steps + 1:
            raise self._policy._Refusal("STEP_LIMIT")
        return r

    def bounded_str(self, obj="", *args):
        if args:
            raise self._policy._Refusal("CELL_ERROR")
        limit = self.budget.max_result_bytes
        t0 = type(obj)
        if t0 is str:
            if len(obj) > limit:
                raise self._policy._Refusal("RESULT_BYTES")
            return obj
        if t0 is int:
            if obj.bit_length() > self._policy.MAX_INT_BITS:
                raise self._policy._Refusal("RESULT_BYTES")
            try:
                out = str(obj)
            except ValueError:
                raise self._policy._Refusal("RESULT_BYTES") from None
            if len(out) > limit:
                raise self._policy._Refusal("RESULT_BYTES")
            return self.held(out)
        if obj is None or t0 in (bool, float):
            return str(obj)
        est = 0
        nodes = 0
        stack = [(obj, 0)]
        while stack:
            item, depth = stack.pop()
            if depth > self._policy.MAX_JSON_DEPTH:
                raise self._policy._Refusal("RESULT_BYTES")
            nodes += 1
            if (nodes & 63) == 0:
                self._check_deadline()
            t = type(item)
            if t is list or t is tuple or t is set:
                n = len(item)
                est += 2 * n if n else 2
                if est > limit:
                    raise self._policy._Refusal("RESULT_BYTES")
                for elem in item:
                    stack.append((elem, depth + 1))
            elif t is dict:
                n = len(item)
                est += 4 * n if n else 2
                if est > limit:
                    raise self._policy._Refusal("RESULT_BYTES")
                for k, v in item.items():
                    stack.append((k, depth + 1))
                    stack.append((v, depth + 1))
            elif t is str:
                est += len(item) + 2
                if est > limit:
                    raise self._policy._Refusal("RESULT_BYTES")
            elif t is int:
                if item.bit_length() > self._policy.MAX_INT_BITS:
                    raise self._policy._Refusal("RESULT_BYTES")
                est += max(1, (item.bit_length() * 3) // 10)
                if est > limit:
                    raise self._policy._Refusal("RESULT_BYTES")
            elif item is None or t in (bool, float):
                est += 1
                if est > limit:
                    raise self._policy._Refusal("RESULT_BYTES")
            else:
                raise self._policy._Refusal("RESULT_BYTES")
        try:
            out = str(obj)
        except (ValueError, RecursionError):
            raise self._policy._Refusal("RESULT_BYTES") from None
        if len(out) > limit:
            raise self._policy._Refusal("RESULT_BYTES")
        return self.held(out)

    def bounded_isinstance(self, obj, classinfo):
        unwrap_map = (
            (self.bounded_str, str),
            (self.bounded_int, int),
            (self.bounded_range, range),
            (self.bounded_set, set),
            (self.bounded_dict, dict),
            (self.bounded_list, list),
            (self.bounded_tuple, tuple),
        )
        cap = min(self.budget.max_result_bytes, self._policy.MAX_KEY_NODES)
        seen = set()
        nodes = 0
        stack = [(classinfo, 0)]
        while stack:
            tp, depth = stack.pop()
            if depth > self._policy.MAX_JSON_DEPTH:
                raise self._policy._Refusal("ARITH_LIMIT")
            nodes += 1
            if nodes > cap:
                raise self._policy._Refusal("ARITH_LIMIT")
            if (nodes & 63) == 0:
                self._check_deadline()
            if type(tp) is tuple:
                tid = id(tp)
                if tid in seen:
                    continue
                seen.add(tid)
                if nodes + len(tp) > cap:
                    raise self._policy._Refusal("ARITH_LIMIT")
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
                raise self._policy._Refusal("RESULT_BYTES")
            out.append(item)
        self._check_deadline()
        return self.held(out)

    def bounded_list(self, iterable=()):
        return self._consume_bounded(iterable)

    def bounded_tuple(self, iterable=()):
        return tuple(self._consume_bounded(iterable))

    def bounded_sum(self, iterable, start=0):
        limit = self.budget.max_result_bytes
        ts = type(start)
        if ts in (str, bytes, bytearray):
            raise self._policy._Refusal("CELL_ERROR")
        if ts is list or ts is tuple:
            acc = list(start)
            if len(acc) > limit:
                raise self._policy._Refusal("ARITH_LIMIT")
            count = 0
            for item in iterable:
                count += 1
                if (count & 63) == 0:
                    self._check_deadline()
                if type(item) is not ts:
                    raise self._policy._Refusal("CELL_ERROR")
                if len(acc) + len(item) > limit:
                    raise self._policy._Refusal("ARITH_LIMIT")
                acc.extend(item)
            return self.held(acc if ts is list else tuple(acc))
        if ts is bool:
            total = int(start)
        elif ts in (int, float):
            total = start
        else:
            raise self._policy._Refusal("CELL_ERROR")
        count = 0
        for item in iterable:
            count += 1
            if (count & 63) == 0:
                self._check_deadline()
            if type(item) not in (int, float, bool):
                raise self._policy._Refusal("CELL_ERROR")
            total = total + item
            if type(total) is int and total.bit_length() > self._policy.MAX_INT_BITS:
                raise self._policy._Refusal("ARITH_LIMIT")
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
                    raise self._policy._Refusal("RESULT_BYTES")
        return self.held(out)

    def bounded_project_fields(self, rows, fields):
        limit = self.budget.max_result_bytes
        field_list = []
        for idx, f in enumerate(fields):
            if (idx & 63) == 0:
                self._check_deadline()
            field_list.append(f)
            if len(field_list) > limit:
                raise self._policy._Refusal("RESULT_BYTES")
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
                        raise self._policy._Refusal("RESULT_BYTES")
            out.append(self.held(row))
            if len(out) > limit:
                raise self._policy._Refusal("RESULT_BYTES")
        return self.held(out)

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
                    raise self._policy._Refusal("RESULT_BYTES")
        for group in groups.values():
            self.held(group)
        return self.held(groups)

    def bounded_top_k_numeric(self, rows, field, k):
        if type(k) is not int or k < 0:
            raise self._policy._Refusal("REDUCER_ARGS")
        limit = self.budget.max_result_bytes
        scored = []
        for i, r in enumerate(rows):
            if (i & 63) == 0:
                self._check_deadline()
            if type(r) is dict and (type(r.get(field)) is int or (
                    type(r.get(field)) is float and self._policy.math.isfinite(r[field]))):
                scored.append(r)
                if len(scored) > limit:
                    raise self._policy._Refusal("RESULT_BYTES")
        self._bound_order([r[field] for r in scored], passes=max(1, len(scored).bit_length()))
        scored.sort(key=lambda r: r[field], reverse=True)  # a reversed sort is still stable
        return self.held(scored[:k])

    def _bound_hashable(self, obj):
        t0 = type(obj)
        if obj is None or t0 in (bool, int, float, str):
            return obj
        cap = min(self.budget.max_result_bytes, self._policy.MAX_KEY_NODES)
        nodes = 0
        stack = [(obj, 0)]
        while stack:
            item, depth = stack.pop()
            if depth > self._policy.MAX_JSON_DEPTH:
                raise self._policy._Refusal("ARITH_LIMIT")
            nodes += 1
            if nodes > cap:
                raise self._policy._Refusal("ARITH_LIMIT")
            if (nodes & 63) == 0:
                self._check_deadline()
            t = type(item)
            if t is tuple:
                if nodes + len(item) > cap:
                    raise self._policy._Refusal("ARITH_LIMIT")
                for elem in item:
                    stack.append((elem, depth + 1))
            elif t in (list, dict, set):
                raise self._policy._Refusal("CELL_ERROR")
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
                raise self._policy._Refusal("ARITH_LIMIT")
        return self.held(out)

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
                if not isinstance(mapping, self._policy.Mapping):
                    raise self._policy._Refusal("CELL_ERROR")
                for k, v in mapping.items():
                    count += 1
                    if (count & 63) == 0:
                        self._check_deadline()
                    self._bound_hashable(k)
                    out[k] = v
                    if len(out) > limit:
                        raise self._policy._Refusal("ARITH_LIMIT")
            else:
                k, v = entry
                self._bound_hashable(k)
                out[k] = v
                if len(out) > limit:
                    raise self._policy._Refusal("ARITH_LIMIT")
        return self.held(out)

    def bounded_dict(self, *args, **kwargs):
        if len(args) > 1:
            raise self._policy._Refusal("CELL_ERROR")
        limit = self.budget.max_result_bytes
        out = {}
        count = 0
        if args:
            src = args[0]
            if isinstance(src, self._policy.Mapping):
                for k, v in src.items():
                    count += 1
                    if (count & 63) == 0:
                        self._check_deadline()
                    self._bound_hashable(k)
                    out[k] = v
                    if len(out) > limit:
                        raise self._policy._Refusal("ARITH_LIMIT")
            else:
                for item in src:
                    count += 1
                    if (count & 63) == 0:
                        self._check_deadline()
                    pair = tuple(item)
                    if len(pair) != 2:
                        raise self._policy._Refusal("CELL_ERROR")
                    self._bound_hashable(pair[0])
                    out[pair[0]] = pair[1]
                    if len(out) > limit:
                        raise self._policy._Refusal("ARITH_LIMIT")
        for k, v in kwargs.items():
            out[k] = v
            if len(out) > limit:
                raise self._policy._Refusal("ARITH_LIMIT")
        return self.held(out)
