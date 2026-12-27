"""Private airlock tracking, rollback and joint transaction helpers."""
from __future__ import annotations

import sqlite3
from contextlib import ExitStack, contextmanager, suppress

# Fences and quarantine imports are provisional. Reader masks carry the
# contributing row ids so rollback can recover committed labels.
_QUARANTINE_WRITE = object()


def _snapshot_frame(frame):
    snap = {}
    for op, _, *args in frame:
        if op in ("state", "quarantine"):
            store, agent, _, _ = args
            snap[id(store), agent] = store, store.get(agent) if isinstance(store, dict) else agent in store
    return snap


def _note_deferred(deferred, store, key, added=None):
    # Reasserting a provisional bit or fence leaves no snapshot delta.
    slot = id(store), key
    for post in deferred:
        post[slot] = 1 if added is None or isinstance(store, set) else post.get(slot, 0) | int(added)


def _retain_detached(air, board, candidates):
    if not candidates or board._deferred_undo:
        return
    from recursion_core.fleet.blackboard import BlackboardError

    with board._lock:
        # A detached airlock cannot recheck these rows on an outer rollback.
        cutoff = None
        if board._depth and board.conn.in_transaction:
            outer_inserted = {k for f in board._undo for op, k, *_ in f if op == "inserted"}
            outer_taints = sum(1 for f in board._undo for op, *_ in f if op == "db_taint")
            if outer_taints:
                with suppress(sqlite3.Error):
                    row = board.conn.execute(
                        "SELECT taint_id FROM bb_taint ORDER BY taint_id DESC LIMIT 1 OFFSET ?",
                        (outer_taints,),
                    ).fetchone()
                    cutoff = row[0] if row is not None else 0
        else:
            outer_inserted = set()
        masks = {}

        def committed(item):
            if item in outer_inserted:
                return 0
            if item not in masks:
                masks[item] = 0
                with suppress(BlackboardError, sqlite3.Error):
                    if cutoff is None:
                        masks[item] = board.effective_taint(item)
                    elif cutoff == 0:
                        if board.conn.execute("SELECT 1 FROM bb_entry WHERE entry_id=?", (item,)).fetchone() is None:
                            return 0
                    else:
                        for (mask,) in board.conn.execute(
                            """WITH RECURSIVE a(id) AS (
                                   SELECT entry_id FROM bb_entry WHERE entry_id=?
                                   UNION SELECT parent_id FROM bb_edge JOIN a ON child_id=a.id)
                               SELECT COALESCE(labels,0) FROM a
                               LEFT JOIN bb_taint ON entry_id=a.id AND taint_id <= ?""",
                            (item, cutoff),
                        ):
                            masks[item] |= mask
            return masks[item]

        for agent, items, ts in candidates:
            kept_items = [item for item in items if committed(item)]
            mask = 0
            for item in kept_items:
                mask |= committed(item)
            if not mask:
                continue
            air._contexts.setdefault(agent, set()).update(kept_items)
            old = air._sticky.get(agent, 0)
            added_new = bool(mask & ~old) or agent not in air._discovered
            if added_new:
                if type(ts) is not int:
                    with suppress(Exception):
                        ts = air._clock()
                if type(ts) is int:
                    air._sticky[agent] = old | mask
                    air._discovered[agent] = ts
            if agent in air._discovered and (deferred := getattr(air, "_deferred", None)):
                _note_deferred(deferred, air._sticky, agent, mask)
                _note_deferred(deferred, air._discovered, agent, None if added_new else 0)


def _shared_stores(air):
    return air._sticky, air._discovered, air._fenced, air._quarantined


def _propagate_deferred(air, events, owner=None):
    if air is None or not events:
        return
    # A board can appear once per savepoint. Recovery can run before the owner is pushed.
    active = {id(board): board._undo[-1] for board in air._bb_stack if board is not owner and board._undo}
    if not air._deferred and not active:
        return
    shared = _shared_stores(air)
    for op, key, *args in events:
        if op in ("state", "quarantine"):
            store, agent, _, added = args
            if any(store is candidate for candidate in shared):
                if air._deferred:
                    _note_deferred(air._deferred, store, agent, added)
                # Even a committed quarantine is external state, independent of the sibling's row ids.
                for frame in active.values():
                    frame.append(("state", None, store, agent, None, added))
        elif op == "discovered_keep":
            if air._deferred:
                _note_deferred(air._deferred, air._discovered, key, 0)
            for frame in active.values():
                frame.append(("discovered_keep", key))
        elif op in ("context", "quarantine_context", "context_keep") and args[0] is not None:
            item = args[0]
            if air._deferred:
                _note_deferred(air._deferred, air._contexts, (key, item))
            for frame in active.values():
                frame.append(("context_keep", key, item))


def _propagate_post(air, post):
    stores = {id(store): store for store in _shared_stores(air)}
    events = []
    for (store_id, key), value in post.items():
        if store_id == id(air._contexts):
            events.append(("context_keep", *key))
        else:
            store = stores[store_id]
            if store is air._discovered and value == 0:
                events.append(("discovered_keep", key))
            else:
                added = value if store is air._sticky else None
                events.append(("state", None, store, key, None, added))
    _propagate_deferred(air, events)


def _deferred_keep(air, snap, post):
    keep = dict(post)
    for slot, (store, before) in snap.items():
        _, agent = slot
        if isinstance(store, set):
            if agent in store and not before:
                keep[slot] = 1
        elif air is not None and (store is air._discovered or store is air._quarantined):
            if store.get(agent) != before:
                keep[slot] = 1
        elif added := store.get(agent, 0) & ~(before or 0):
            keep[slot] = keep.get(slot, 0) | added
            if air is not None and store is air._sticky:
                keep[id(air._discovered), agent] = 1
    return keep


def _restore_value(store, agent, old, added, kept):
    # Only masks merge bits. A retained timestamp or quarantine keeps its latest value.
    if isinstance(store, set):
        if not old and kept is None:
            store.discard(agent)
    elif old is None and kept is None:
        store.pop(agent, None)
    elif added is not None:
        dict.__setitem__(store, agent, (old or 0) | (kept or 0))
    elif not kept:
        if old is not None:
            dict.__setitem__(store, agent, old)


def _restore_frame(board, frame, air, keep=None):
    from recursion_core.fleet.blackboard import BlackboardError

    # Compare positions as well as ids: a subsequent quarantine cannot
    # invalidate an earlier discovery from a committed row.
    backwards = range(len(frame) - 1, -1, -1)
    inserted = {frame[i][1] for i in backwards if frame[i][0] == "inserted"}
    writes = {frame[i][1]: i for i in backwards if frame[i][0] in ("inserted", "db_taint", "quarantine")}
    for i, (op, key, *_) in enumerate(frame):
        if op == "db_taint":
            with suppress(sqlite3.Error):
                for child in board.descendants(key):
                    writes[child] = min(writes.get(child, len(frame)), i)
    keep = {} if keep is None else dict(keep)
    masks, retained = {}, []
    kept_discovered: dict[tuple[object, str], bool] = {}

    def committed_mask(item):
        if item in inserted:
            return 0
        if item not in masks:
            masks[item] = 0
            with suppress(BlackboardError, sqlite3.Error):
                masks[item] = board.effective_taint(item)
        return masks[item]

    for i in backwards:
        op, key, *args = frame[i]
        if op == "context_keep":
            keep[id(air._contexts), (key, args[0])] = 1
            retained.append(frame[i])
        elif op == "discovered_keep":
            keep.setdefault((id(air._discovered), key), 0)
            retained.append(frame[i])
        elif op == "quarantine_context":
            item, existed = args
            if not existed:
                bucket = air._contexts.get(key)
                if (id(air._contexts), (key, item)) in keep:
                    # The parent may still abort the insert behind that read.
                    retained.append(("context", key, item, False))
                elif committed_mask(item):
                    if bucket is None or item not in bucket:
                        set.add(air._contexts._ensure(key), item)
                    keep[id(air._contexts), (key, item)] = 1
                    # A parent rollback must recheck the source of this taint.
                    retained.append(("quarantine_context", key, item, False))
                elif bucket is not None:
                    bucket.discard(item)
        elif op in ("reader", "context"):
            # Only an aborted insert frees its row id. For shared contexts,
            # args[1] protects prior membership and keep protects later reads.
            mapping = board._readers if op == "reader" else air._contexts
            row = key if op == "reader" else args[0]
            bucket = mapping.get(key)
            if bucket is not None and row in inserted and (
                    op == "reader" or (not args[1] and (id(mapping), (key, row)) not in keep)):
                bucket.discard(args[0])
            if bucket is not None and not bucket and (op == "reader" or row is None):
                del mapping[key]
            elif row not in inserted:
                if op == "context" and row is not None:
                    keep[id(mapping), (key, row)] = 1
                    if bucket is None or row not in bucket:
                        set.add(mapping._ensure(key), row)
                retained.append(frame[i])
        elif op in ("state", "quarantine"):
            store, agent, old, added = args
            slot = id(store), agent
            if key is not _QUARANTINE_WRITE and not isinstance(key, tuple) and i < writes.get(key, len(frame)):
                # Preserve even an external reassertion of a provisional bit.
                keep[slot] = keep.get(slot, 0) | (1 if added is None else added)
                retained.append(frame[i])
                continue
            if op == "state" and isinstance(store, dict):
                committed = 0
                if isinstance(key, int):
                    committed = committed_mask(key)
                elif isinstance(key, tuple):
                    for item in key:
                        committed |= committed_mask(item)
                if air is not None and store is air._discovered:
                    if (key, agent) in kept_discovered:
                        keep_new_ts = kept_discovered.pop((key, agent))
                        if keep_new_ts:
                            keep[slot] = keep.get(slot, 0) | 1
                            retained.append((op, key, store, agent, old, None))
                        else:
                            keep.setdefault(slot, 0)
                            retained.append((op, key, store, agent, old, None) if board._depth > 1
                                            else ("discovered_keep", agent))
                elif committed and added is not None:
                    keep[slot] = keep.get(slot, 0) | committed
                    retained.append((op, key, store, agent, old, committed))
                    if air is not None and store is air._sticky:
                        kept_discovered[(key, agent)] = bool(committed & ~(old or 0))
            _restore_value(store, agent, old, added, keep.get(slot))
    if board._depth > 1:
        # Preserve chronological order for another rollback at the parent level.
        board._undo[-2].extend(reversed(retained))
    elif retained:
        _propagate_deferred(air, retained, board)


def _track_airlock(air):
    # Install once under the airlock lock. The innermost board owns joint
    # mutations, even when two boards share an airlock on the same thread.
    if air is None or hasattr(air, "_bb_stack"):
        return
    stack = air._bb_stack = []
    deferred = air._deferred = []

    class ContextIds(set):
        def __init__(self, ids, agent=None):
            super().__init__(ids)
            self.agent = agent

        def add(self, item):
            if stack:
                board = stack[-1]
                op = "quarantine_context" if board._source[0] is _QUARANTINE_WRITE else "context"
                board._undo[-1].append((op, self.agent, item, item in self))
            elif deferred:
                _note_deferred(deferred, air._contexts, (self.agent, item))
            super().add(item)

        def update(self, items):
            for item in items:
                self.add(item)

    class Contexts(dict):
        _ids_type = ContextIds

        def _ensure(self, agent):
            return super().setdefault(agent, ContextIds((), agent))

        def setdefault(self, agent, default):
            if stack and agent not in self:
                stack[-1]._undo[-1].append(("context", agent, None))
            return super().setdefault(agent, ContextIds(default, agent))

    class Quarantine(dict):
        def __setitem__(self, item, labels):
            if stack and self is air._quarantined:
                stack[-1]._undo[-1].append(("quarantine", item, self, item, self.get(item), None))
            elif not stack and self is air._quarantined and deferred:
                _note_deferred(deferred, self, item)
            super().__setitem__(item, labels)

    class Fences(set):
        def update(self, agents):
            for agent in agents:
                self.add(agent)

        def add(self, agent):
            if stack:
                stack[-1]._note(self, agent, True, agent in self)
            elif deferred:
                _note_deferred(deferred, self, agent)
            super().add(agent)

    air._contexts = Contexts((agent, ContextIds(ids, agent)) for agent, ids in air._contexts.items())
    air._quarantined, air._fenced = Quarantine(air._quarantined), Fences(air._fenced)


@contextmanager
def _ordered_airlocks(first, second):
    # Acquire each airlock once in ascending id order, before the board lock.
    pair = (first,) if first is second else (first, second)
    with ExitStack() as locks:
        for air in sorted(pair, key=id):
            if air is not None:
                locks.enter_context(air._lock)
        yield


@contextmanager
def _suspend_tracking(air):
    # The containers close over these lists. Buffer detached writes until
    # success so a failed quarantine cannot pin a provisional bit in any owner.
    post = {}
    if not getattr(air, "_bb_stack", None) and not getattr(air, "_deferred", None):
        yield post
        return
    stack, deferred = air._bb_stack, air._deferred
    owners, pending = stack[:], deferred[:]
    stack.clear()
    deferred[:] = [post]
    try:
        yield post
    finally:
        stack[:] = owners
        deferred[:] = pending + [p for p in deferred if p is not post]
        if post:
            _propagate_post(air, post)


def _replace_state(air, contexts, sticky, discovered, quarantined, fenced):
    # Undo frames hold the stores themselves, and deferred writes use their
    # ids. Bypass tracking hooks while restoring the contents of each store.
    ids_type = getattr(air._contexts, "_ids_type", None)
    buckets = {agent: ids_type(ids, agent) if ids_type else set(ids) for agent, ids in contexts}
    for store, contents in ((air._contexts, buckets), (air._sticky, sticky),
                            (air._discovered, discovered), (air._quarantined, quarantined)):
        dict.clear(store)
        dict.update(store, contents)
    set.clear(air._fenced)
    set.update(air._fenced, fenced)


def _validated_state(snapshot):
    if (not isinstance(snapshot.contexts, tuple) or not isinstance(snapshot.sticky, tuple)
            or not isinstance(snapshot.discovered, tuple) or not isinstance(snapshot.quarantined, tuple)
            or not isinstance(snapshot.fenced, frozenset)):
        raise TypeError("invalid TaintAirlockSnapshot fields")
    for pair in snapshot.contexts:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise TypeError("invalid context entry")
        agent, ids = pair
        if not isinstance(agent, str) or not isinstance(ids, frozenset):
            raise TypeError("invalid context entry")
        if any(type(item) is not int for item in ids):
            raise TypeError("invalid context entry id")
    sticky: dict[str, int] = {}
    for pair in snapshot.sticky:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise TypeError("invalid sticky entry")
        agent, mask = pair
        if not isinstance(agent, str) or not isinstance(mask, int) or isinstance(mask, bool):
            raise TypeError("invalid sticky entry")
        if not 0 < mask < 2**63:
            raise ValueError("invalid sticky taint mask")
        sticky[agent] = int(mask)
    discovered: dict[str, int] = {}
    for pair in snapshot.discovered:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise TypeError("invalid discovered entry")
        agent, timestamp = pair
        if not isinstance(agent, str) or type(timestamp) is not int:
            raise TypeError("invalid discovered entry")
        discovered[agent] = timestamp
    if sticky.keys() != discovered.keys():
        raise ValueError("mismatched sticky and discovered keys")
    quarantined: dict[int, int] = {}
    for pair in snapshot.quarantined:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise TypeError("invalid quarantined entry")
        item, mask = pair
        if type(item) is not int or not isinstance(mask, int) or isinstance(mask, bool):
            raise TypeError("invalid quarantined entry")
        if not 0 < mask < 2**63:
            raise ValueError("invalid quarantined taint mask")
        quarantined[item] = int(mask)
    if any(not isinstance(agent, str) for agent in snapshot.fenced):
        raise TypeError("invalid fenced agent")
    return snapshot.contexts, sticky, discovered, quarantined, set(snapshot.fenced)
