"""Incremental SHA-256 and record windows for prompt cache plans."""

from collections.abc import Callable
from itertools import islice
from typing import NamedTuple


class Seed(NamedTuple):
    factory: object
    tag: bytes
    static: bytes
    pinned: bytes
    copy_hash: Callable
    static_digest: str
    pinned_digest: str


class PrefixState:
    # Keep the hash out of the frozen dataclass's constructor, equality and pickle.
    __slots__ = ("_prefix",)

    def _resume(self, factory, tag, tiers):
        seed = getattr(self, "_prefix", None)
        if (seed and seed.factory is factory and seed.tag is tag
                and seed.static is tiers[0] and seed.pinned is tiers[1]):
            return seed.copy_hash()
        return None


def start(head, factory, tag, tiers):
    running = head._resume(factory, tag, tiers)
    if running is None:
        running = factory(tag)
        running.update(tiers[0])
        running.update(tiers[1])
    return running


def extend(running, digests, base, suffix):
    view, start = None, 0
    while start < len(suffix):
        end = suffix.index(b"\n", start) + 1
        if start == 0 and end == len(suffix):
            running.update(suffix)
        else:
            if view is None:
                view = memoryview(suffix)
            running.update(view[start:end])
        digests[base + end] = running.hexdigest()
        start = end


def window(tiers, marks, lookback, digests):
    """Return just the offsets needed for tier marks, or None for irregular marks or records."""
    static, history = len(tiers[0]), tiers[2]
    pinned = static + len(tiers[1])
    end = pinned + len(history)
    if type(marks) is not tuple or type(history) is not bytes or (history and history[-1] != 10):
        return None
    if not all(mark == static or mark == pinned or mark == end for mark in marks):
        return None
    if not history or end not in marks:
        return static, pinned
    count = lookback + 1
    if digests:
        if len(digests) <= count + 2:
            return tuple(digests)
        return static, pinned, *reversed(list(islice(reversed(digests), count)))
    ends = [end]
    pos = len(history) - 1
    while len(ends) < count and (pos := history.rfind(b"\n", 0, pos)) >= 0:
        ends.append(pinned + pos + 1)
    return static, pinned, *reversed(ends)


def prefix_digests(tiers, reads, head, factory, tag):
    """Reads are ordered and include all writes. Hash each intervening range exactly once."""
    result = {}
    views = tuple(map(memoryview, tiers[:3]))
    if not reads:
        return result
    static = len(tiers[0])
    pinned = static + len(tiers[1])
    running = head._resume(factory, tag, tiers) if head is not None else None
    if running is not None and all(end >= pinned or end == static for end in reads):
        result[static] = head._prefix.static_digest
        result[pinned] = head._prefix.pinned_digest
        index, base = 2, pinned
    else:
        running = factory(tag)
        index = base = 0
    at = base
    view = views[index]
    for end in reads:
        if end in result:
            continue
        while end > base + len(view):
            if at < base + len(view):
                running.update(view[at - base:])
            base += len(view)
            at = base
            index += 1
            view = views[index]
        running.update(view[at - base:end - base])
        result[end] = running.hexdigest()
        at = end
    return result
