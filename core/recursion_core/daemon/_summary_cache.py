"""Bounded file-identity result summary cache and JSON sizing helpers for DaemonControl."""

from collections import OrderedDict
import errno
import json
import os
import re
import stat

_STATUS_RESULT_KEYS = ('contract', 'request_id', 'status', 'code', 'text', 'limit', 'events', 'detail',
                       'retry_at', 'breaker_effect', 'limit_notice')
_LIST_RESULT_KEYS = ('status', 'code', 'detail')
_LIST_CACHE_ENTRIES, _STATUS_CACHE_ENTRIES = 8192, 512
_LIST_CACHE_BYTES = _STATUS_CACHE_BYTES = 8 * 1024 * 1024
_JSON_ESCAPE = re.compile(r'["\\\x00-\x1f]')
_SURROGATE_PAIR = re.compile(r'[\ud800-\udbff][\udc00-\udfff]')

def _is_scalar(value):
    """An immutable JSON scalar, by type identity: a metaclass may define ``==``, so never ``in``."""
    kind = type(value)
    return value is None or kind is str or kind is int or kind is float or kind is bool

def clone_json_value(value):
    """Detach a JSON tree, retaining the codec's conversions for other types and keys."""
    try:
        return _clone_json_tree(value)
    except (RecursionError, TypeError):
        return json.loads(json.dumps(value))

def _clone_json_tree(value):
    kind = type(value)
    if kind is dict:
        out = {}
        for key, item in value.items():
            if type(key) is not str or not key.isascii() and _SURROGATE_PAIR.search(key):
                raise TypeError
            out[key] = _clone_json_tree(item)
        return out
    if kind is list:
        return [_clone_json_tree(item) for item in value]
    # The codec combines escaped surrogate pairs and enforces the interpreter's integer digit limit.
    if kind is str and not value.isascii() and _SURROGATE_PAIR.search(value):
        raise TypeError
    if not _is_scalar(value) or kind is int and value.bit_length() > 2100:
        raise TypeError
    return value

def wire_size(value):
    """Bytes ``value`` takes with the control frame's JSON separators."""
    return len(json.dumps(value, separators=(',', ':'), ensure_ascii=False, default=str).encode(
        'utf-8', 'surrogatepass'))

def text_prefix(value, avail):
    """Count escaped UTF-8 bytes without the two quotes already in the empty field."""
    if avail <= 0:
        return ''
    value = str.__str__(value)  # Ignore overridden slicing or encoding on a subclass.
    if value.isascii() and not _JSON_ESCAPE.search(value, 0, min(avail, len(value))):
        return value[:avail]
    for start in range(0, len(value), 4096):
        block = value[start:start + 4096]
        size = len(json.encoder.encode_basestring(block).encode('utf-8', 'surrogatepass')) - 2
        if size <= avail:
            avail -= size
            continue
        for index, char in enumerate(block, start):
            if char in '"\\\b\f\n\r\t':
                avail -= 2
            elif char < ' ':
                avail -= 6
            else:
                avail -= 1 if char.isascii() else len(char.encode('utf-8', 'surrogatepass'))
            if avail < 0:
                return value[:index]
    return value

def fit_prefix(short, key, kind, empty, *, budget, wire_size_fn=wire_size, text_prefix_fn=text_prefix, force=False):
    """Keep the longest prefix that fits; unless forced, preserve if emptying cannot help."""
    value = short.get(key)
    if not isinstance(value, kind) or (
            (type(value) is not kind or len(value) <= budget) and wire_size_fn(short) <= budget):
        return
    short[key] = empty
    avail = budget - wire_size_fn(short)
    if avail <= 0:
        if avail < 0 and not force:
            short[key] = value
        return
    if type(value) is kind:
        if kind is str:
            short[key] = text_prefix_fn(value, avail)
        else:
            count = 0
            for item in value:
                avail -= wire_size_fn(item) + bool(count)
                if avail < 0:
                    break
                count += 1
            short[key] = value[:count]
        if wire_size_fn(short) <= budget:
            return
    lo, hi = 0, len(value)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        short[key] = value[:mid]
        if wire_size_fn(short) <= budget:
            lo = mid
        else:
            hi = mid - 1
    short[key] = value[:lo]

def drop_if_that_fits(short, key, *, budget, wire_size_fn=wire_size):
    """Replace a bulky object with ``None`` when that brings ``short`` under ``budget``."""
    if short.get(key) is None or wire_size_fn(short) <= budget:
        return
    saved = short[key]
    short[key] = None
    if wire_size_fn(short) > budget:
        short[key] = saved

def status_result(result, *, budget, wire_size_fn, fit_chars, fit_items, drop):
    """Trim one field if possible. Otherwise reserve detail, limit, a text head, then events."""
    if type(budget) is not int or budget < 2:
        raise ValueError("status budget must hold a JSON object")
    if not isinstance(result, dict) or wire_size_fn(result) <= budget:
        return result
    keys = _STATUS_RESULT_KEYS if all(key in result for key in _STATUS_RESULT_KEYS) else _LIST_RESULT_KEYS
    short = {key: result[key] for key in keys if key in result}
    fit_chars(short, 'text')
    fit_items(short, 'events')
    drop(short, 'limit_notice')
    drop(short, 'limit')
    fit_chars(short, 'detail')
    if wire_size_fn(short) <= budget:
        return short
    for key, empty in (('limit_notice', None), ('limit', None), ('text', ''), ('events', []), ('detail', '')):
        if key in short:
            short[key] = empty
    if wire_size_fn(short) > budget:
        # Members no real result makes long, the largest first. A result file can hold anything.
        for key in sorted(short, key=lambda name: wire_size_fn(short[name]), reverse=True):
            if isinstance(short[key], str):
                fit_chars(short, key, force=True)
            elif key != 'events':
                short[key] = None
            if wire_size_fn(short) <= budget:
                break
        else:
            # Even the field names exceed this budget. Keep the basic list fields that fit.
            minimal = {}
            for key in _LIST_RESULT_KEYS:
                if key in short and wire_size_fn({**minimal, key: short[key]}) <= budget:
                    minimal[key] = short[key]
            return minimal
    if isinstance(result.get('detail'), str):
        short['detail'] = result['detail']
        fit_chars(short, 'detail', force=True)
    if 'limit' in short:
        short['limit'] = result['limit']
        if wire_size_fn(short) > budget:
            short['limit'] = None
    if 'text' in short and isinstance(result['text'], str):
        short['text'] = result['text'][:budget // 8]
        fit_chars(short, 'text', force=True)
    if 'events' in short and isinstance(result['events'], list):
        short['events'] = result['events']
        fit_items(short, 'events', force=True)
    return short

def result_sig(info):
    """Return file-identity signature for regular result files, or None if inode is zero."""
    if (not stat.S_ISREG(info.st_mode) or getattr(info, 'st_reparse_tag', 0)
            or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise OSError(errno.EINVAL, 'not a regular result file')
    if not info.st_ino:
        return None
    # On Windows, os.lstat and os.fstat disagree on st_ctime_ns but agree on st_birthtime_ns.
    meta_ns = getattr(info, 'st_birthtime_ns', 0) if os.name == 'nt' else getattr(info, 'st_ctime_ns', 0)
    return info.st_dev, info.st_ino, info.st_mtime_ns, meta_ns, info.st_size

def list_result(framed):
    return {key: framed.get(key) for key in _LIST_RESULT_KEYS}

def copy_summary(summary):
    """Copy scalar summaries directly; handle arbitrarily nested graphs iteratively."""
    if isinstance(summary, dict):
        out = dict.copy(summary)
        if all(_is_scalar(item) for item in out.values()):
            return out
    elif isinstance(summary, (list, tuple)):
        out = list(summary)
    else:
        return clone_json_value(summary)
    copies = {id(summary): out}
    pending = [out]
    while pending:
        node = pending.pop()
        for key, child in (node.items() if isinstance(node, dict) else enumerate(node)):
            if isinstance(child, (dict, list, tuple)):
                identity = id(child)
                if identity not in copies:
                    copies[identity] = dict.copy(child) if isinstance(child, dict) else list(child)
                    pending.append(copies[identity])
                node[key] = copies[identity]
    return out


class SummaryCache:
    """LRU bounded by both entry count and JSON bytes. Caller holds its lock for both caches."""

    def __init__(self, capacity, budget):
        if type(capacity) is not int or capacity < 0 or type(budget) is not int or budget < 0:
            raise ValueError("cache limits must be nonnegative integers")
        self.entries: OrderedDict[str, tuple[tuple[int, int, int, int, int], dict, int]] = OrderedDict()
        self.capacity, self.budget, self.size = capacity, budget, 0

    def discard(self, run_id):
        old = self.entries.pop(run_id, None)
        if old is not None:
            self.size -= old[2]

    def get(self, run_id, sig):
        summary = self._lookup(run_id, sig)
        return copy_summary(summary) if summary is not None else None

    def _lookup(self, run_id, sig):
        """Borrow a cache-owned snapshot. The polling path copies it after unlocking."""
        entry = self.entries.get(run_id)
        if entry is not None and entry[0] == sig:
            self.entries.move_to_end(run_id)
            return entry[1]
        return None

    def put(self, run_id, sig, summary, size):
        if type(size) is not int or size < 0:
            raise ValueError("summary size must be a nonnegative integer")
        if sig is not None and size <= self.budget:
            summary = copy_summary(summary)
        self._put_owned(run_id, sig, summary, size)

    def _put_owned(self, run_id, sig, summary, size):
        """Take ownership of an already private, measured disk summary."""
        self.discard(run_id)
        if sig is None or size > self.budget:
            return
        self.entries[run_id] = sig, summary, size
        self.size += size
        while len(self.entries) > self.capacity or self.size > self.budget:
            self.size -= self.entries.popitem(last=False)[1][2]

def observe_cached_result(
    run_id, *, full, state_dir, starter_results, run_id_re, lock, list_cache, status_cache,
    lstat_fn, read_fn, live_summary_fn,
):
    """Never hold the lock over I/O or replace an entry installed during a slow read."""
    if type(run_id) is not str or not run_id_re.fullmatch(run_id):
        return None
    kept = starter_results.get(run_id)
    if kept is not None:
        return live_summary_fn(kept, full)
    path = state_dir / 'runs' / run_id / 'result.json'
    caches = list_cache, status_cache
    with lock:
        before = list_cache.entries.get(run_id), status_cache.entries.get(run_id)
    try:
        sig = result_sig(lstat_fn(path))
        if sig is not None:
            with lock:
                cached = (status_cache if full else list_cache)._lookup(run_id, sig)
            if cached is not None:
                return copy_summary(cached)
        opened, brief, status = read_fn(path, sig)
        if opened is not None and result_sig(lstat_fn(path)) != opened:
            opened = None
    except (OSError, ValueError, RecursionError):
        opened = brief = status = None
    with lock:
        for cache, old, pair in zip(caches, before, (brief, status)):
            if cache.entries.get(run_id) is not old:
                continue
            if opened is None:
                cache.discard(run_id)
            else:
                cache._put_owned(run_id, opened, *pair)
    return copy_summary((status if full else brief)[0]) if brief is not None else None
