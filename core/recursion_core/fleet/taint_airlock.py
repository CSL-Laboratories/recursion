"""Sticky context labels, append-only quarantine and per-effect human clearance."""
from __future__ import annotations

import sqlite3, threading, time
from collections.abc import Collection, Mapping, Sequence
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from enum import IntFlag


class TaintLabel(IntFlag):
    UNTRUSTED_WEB = 1
    UNTRUSTED_REPO = 2
    TOOL_OUTPUT = 4
    SECRET_ADJACENT = 8


UNTRUSTED_WEB, UNTRUSTED_REPO, TOOL_OUTPUT, SECRET_ADJACENT = TaintLabel
E_AIRLOCK_TAINTED_EGRESS = "E_AIRLOCK_TAINTED_EGRESS"
E_AIRLOCK_TAINTED_EFFECT = E_AIRLOCK_TAINTED_EGRESS
E_AIRLOCK_SECURITY_CARD_REQUIRED = "E_AIRLOCK_SECURITY_CARD_REQUIRED"
E_AIRLOCK_FENCED = "E_AIRLOCK_FENCED"


class TaintAirlockError(RuntimeError):
    def __init__(self, error_code: str, detail: str = ""):
        self.code, self.detail = error_code, detail
        super().__init__(error_code, detail)


@dataclass(frozen=True)
class TaintEvent:
    entry_id: int
    labels: int
    phase: str
    fenced_agents: tuple[str, ...]
    retracted_ids: tuple[int, ...]
    at_ms: int


def _mask(labels):
    # An int subclass can compare as one mask and convert to another. bool is not a mask.
    labels = labels.value if type(labels) is TaintLabel else labels
    if type(labels) is not int or not 0 < labels < 2**63:
        raise ValueError("positive taint mask required")
    return labels


def untainted_ancestors(blackboard, entry_ids):
    with blackboard.transaction():
        candidates = {i for child in entry_ids for i in blackboard.ancestors(child)}
        return [i for i in sorted(candidates) if not blackboard.effective_taint(i)]


def _effect_params(agent_id, channel, target_ref, lineage_ids):
    return dict(agent_id=agent_id, channel=channel, target_ref=target_ref, lineage_ids=list(lineage_ids))


def build_security_card(agent_id, *, channel, target_ref, lineage_ids=(), signer, **kwargs):
    """Propose one precise effect using the agent's signing key."""
    from recursion_core.fleet.wire_admission import build_permission_effect_card
    return build_permission_effect_card(_effect_params(agent_id, channel, target_ref, lineage_ids),
                                        action="wire.egress", gate_kind="security", target_ref=target_ref,
                                        signer=signer, **kwargs)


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
        elif op in ("context", "context_keep") and args[0] is not None:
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
    elif kept is None:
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
    for i in backwards:
        op, key, *args = frame[i]
        if op == "context_keep":
            keep[id(air._contexts), (key, args[0])] = 1
            retained.append(frame[i])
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
                if op == "context" and row is not None and (bucket is None or row not in bucket):
                    set.add(mapping._ensure(key), row)
                retained.append(frame[i])
        elif op in ("state", "quarantine"):
            store, agent, old, added = args
            slot = id(store), agent
            if i < writes.get(key, len(frame)):
                # Preserve even an external reassertion of a provisional bit.
                keep[slot] = keep.get(slot, 0) | (added or 0)
                retained.append(frame[i])
                continue
            if op == "state" and isinstance(store, dict) and isinstance(key, int) and key not in inserted:
                # A surviving row can still carry labels from other ancestors.
                if key not in masks:
                    masks[key] = 0
                    with suppress(BlackboardError, sqlite3.Error):
                        masks[key] = board.effective_taint(key)
                committed = masks[key]
                if committed and (added is not None or store is air._discovered):
                    keep[slot] = keep.get(slot, 0) | committed
                    retained.append((op, key, store, agent, old, committed if added is not None else None))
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
                stack[-1]._undo[-1].append(("context", self.agent, item, item in self))
            elif deferred:
                _note_deferred(deferred, air._contexts, (self.agent, item))
            super().add(item)

        def update(self, items):
            for item in items:
                self.add(item)

    class Contexts(dict):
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
            # Quarantine fences its exact closure readers immediately after
            # record_taint, before writing the closure into _quarantined.
            if stack and (frame := stack[-1]._undo[-1]) and frame[0][0] == "db_taint":
                stack[-1]._source = frame[0][1], None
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


_JOINT_GATE = threading.RLock()


def _joint_gate():
    # A nested transaction may need a lower-id airlock while holding a board.
    return _JOINT_GATE


@contextmanager
def _ordered_airlocks(first, second):
    # Acquire each airlock once in ascending id order, before the board lock.
    pair = (first,) if first is second else (first, second)
    with ExitStack() as locks:
        for air in sorted(pair, key=id):
            if air is not None:
                locks.enter_context(air._lock)
        yield


class TaintAirlock:
    untainted_ancestors = staticmethod(untainted_ancestors)

    def __init__(self, *, clock_ms=None, trusted_proposers=None, trusted_approvers=None, replay_ledger=None,
                 card_ttl_ms=300_000):
        if type(card_ttl_ms) is not int or card_ttl_ms <= 0:
            raise ValueError("positive whole card lifetime required")
        self._lock = threading.RLock()
        self._clock = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._contexts: dict[str, set[int]] = {}
        self._sticky: dict[str, int] = {}
        self._discovered: dict[str, int] = {}
        self._quarantined: dict[int, int] = {}
        self._fenced: set[str] = set()
        self._proposers = dict(trusted_proposers or {})
        self._approvers = dict(trusted_approvers or {})
        self._ledger = replay_ledger
        self._ttl = card_ttl_ms

    @contextmanager
    def _joint(self, blackboard):
        if blackboard is None:
            with self._lock:
                yield
            return
        with _joint_gate():
            attached = getattr(blackboard, "_airlock", None)
            other = attached if isinstance(attached, TaintAirlock) else None
            with _ordered_airlocks(self, other), blackboard.transaction():
                if attached is self or not (stack := getattr(self, "_bb_stack", None)):
                    yield
                    return
                # The tracking containers close over this list. Suspend all local
                # owners in place and preserve writes from the unrelated board.
                saved, post = stack[:], {}
                stack.clear()
                self._deferred.append(post)
                try:
                    yield
                finally:
                    self._deferred[:] = [p for p in self._deferred if p is not post]
                    stack[:] = saved
                    _propagate_post(self, post)

    def _remember(self, agent_id, entry_ids):
        # A quarantine finds readers by exact id. One recorded as "1" would never be fenced.
        items = tuple(entry_ids)
        if type(agent_id) is not str or not agent_id or any(type(item) is not int for item in items):
            raise ValueError("exact agent and entry ids required")
        if items:
            self._contexts.setdefault(agent_id, set()).update(items)

    def record_context_read(self, agent_id, entry_id, *, blackboard=None):
        with self._joint(blackboard):
            labels = 0 if blackboard is None else blackboard.effective_taint(entry_id)
            self._remember(agent_id, (entry_id,))
            labels |= self._quarantined.get(entry_id, 0)
            if blackboard is not None:
                labels |= blackboard.agent_taint(agent_id) & ~self.agent_taint(agent_id)
            if labels:
                self.ingest_untrusted(agent_id, labels)
            if entry_id in self._quarantined:
                self._fenced.add(agent_id)
            if blackboard is not None:
                if mask := self.agent_taint(agent_id):
                    blackboard.record_agent_taint(agent_id, mask)
                if self.is_fenced(agent_id):
                    blackboard.fence_agents((agent_id,))

    def agent_taint(self, agent_id) -> int:
        with self._lock:
            return self._sticky.get(agent_id, 0)

    def is_fenced(self, agent_id) -> bool:
        with self._lock:
            # Only an exact str is certain to hash and compare like the fenced id.
            return type(agent_id) is not str or agent_id in self._fenced

    def check_turn(self, agent_id):
        if self.is_fenced(agent_id):
            raise TaintAirlockError(E_AIRLOCK_FENCED)

    def ingest_untrusted(self, agent_id: str, labels: int, *, entry_id: int | None = None):
        labels = _mask(labels)
        with self._lock:
            self._remember(agent_id, () if entry_id is None else (entry_id,))
            if stack := getattr(self, "_bb_stack", None):
                stack[-1]._note(self._sticky, agent_id, labels, self._sticky.get(agent_id))
                stack[-1]._note(self._discovered, agent_id, None, self._discovered.get(agent_id))
            elif deferred := getattr(self, "_deferred", None):
                _note_deferred(deferred, self._sticky, agent_id, labels)
                _note_deferred(deferred, self._discovered, agent_id)
            self._sticky[agent_id] = self.agent_taint(agent_id) | labels
            # A clock rollback must not make a card older than an earlier discovery look fresh.
            self._discovered[agent_id] = max(self._discovered.get(agent_id, 0), self._clock())

    def quarantine_tainted_entry(self, blackboard, entry_id: int, *, labels: int, system_lease,
                                 agent_contexts: Mapping[str, Collection[int]] | None = None) -> TaintEvent:
        from recursion_core.fleet.blackboard import BlackboardError, E_BB_LEASE
        # Hold the admission fence while closing the DAG. BEGIN IMMEDIATE keeps
        # other writers from adding a descendant between closure and pruning.
        with self._joint(blackboard):
            blackboard.record_taint(entry_id, labels, lease=system_lease)
            # Fencing other agents and revoking their claims is not an agent's decision.
            if not system_lease.author.startswith(("host:", "human:")):
                raise BlackboardError(E_BB_LEASE, "system lease required")
            closure = (entry_id, *blackboard.descendants(entry_id))
            for item in closure:
                for reader in blackboard.readers_of(item):
                    self._remember(reader, (item,))
            for agent, ids in (agent_contexts or {}).items():
                self._remember(agent, ids)
            affected = tuple(sorted(a for a, ids in self._contexts.items() if not ids.isdisjoint(closure)))
            self._fenced.update(affected)
            blackboard.fence_agents(affected)
            for item in closure:
                self._quarantined[item] = blackboard.effective_taint(item)
            for agent in affected:
                mask = 0
                for item in self._contexts[agent].intersection(closure):
                    mask |= self._quarantined[item]
                self.ingest_untrusted(agent, mask)
                blackboard.record_agent_taint(agent, mask)
            blackboard.revoke_claims_for_holders(affected)
            for item in closure:
                blackboard.append("retraction", system_lease.author, {"retracts": item, "source": entry_id},
                                  lease=system_lease, parent_ids=(item,))
            return TaintEvent(entry_id, int(labels), "PRUNE", affected, closure, self._clock())

    def _clearance(self, card, approval, params):
        from recursion_core.approvals import effect_card as cards
        from recursion_core.fleet.wire_admission import _card_bytes as raw
        now = self._clock()
        if not isinstance(card, cards.EffectCard) or self._proposers:
            card = cards.verify(raw(card), trusted_proposers=self._proposers)
        # verify_approval authenticates the verified card handle, the distinct
        # human signer, the bound digest, decision lifetime and single-use nonce.
        proposed = cards.parse_strict_jcs(card.canonical)
        effect, issued = proposed["effect"], proposed["issued_at_ms"]
        if (proposed["gate"]["kind"] != "security" or effect["action"] != "wire.egress"
                or effect["target"]["ref"] != params["target_ref"]
                or cards.jcs_bytes(effect["params"]) != cards.jcs_bytes(params)
                or not self._discovered.get(params["agent_id"], 0) <= issued <= now <= issued + self._ttl):
            return False
        decision = cards.verify_approval(raw(approval), card, trusted_approvers=self._approvers,
                                         replay_ledger=self._ledger, now_ms=now)
        return decision.decision == "approve" and decision.issued_at_ms >= issued

    def check_egress(self, agent_id: str, *, channel: str, target_ref: str, lineage_ids: Sequence[int] = (),
                     blackboard=None, security_card=None, approval=None) -> bool:
        from recursion_core.fleet.blackboard import BlackboardError
        if type(agent_id) is not str or not agent_id:
            raise TaintAirlockError(E_AIRLOCK_TAINTED_EGRESS, "missing agent")
        with self._joint(blackboard):
            ids = tuple(lineage_ids)
            if ids and blackboard is None:
                raise TaintAirlockError(E_AIRLOCK_TAINTED_EGRESS, "lineage requires a blackboard")
            if blackboard is not None:
                try:
                    labels = blackboard.agent_taint(agent_id)
                    for item in self._contexts.get(agent_id, set()).union(ids):
                        labels |= blackboard.effective_taint(item)
                    if blackboard.is_fenced(agent_id):
                        self._fenced.add(agent_id)
                    if labels & ~self.agent_taint(agent_id):
                        self.ingest_untrusted(agent_id, labels)
                    if mask := self.agent_taint(agent_id):
                        blackboard.record_agent_taint(agent_id, mask)
                    if self.is_fenced(agent_id):
                        blackboard.fence_agents((agent_id,))
                except BlackboardError as exc:
                    raise TaintAirlockError(E_AIRLOCK_TAINTED_EGRESS, "unknown lineage") from exc
            if not self.agent_taint(agent_id) and not self.is_fenced(agent_id):
                return True
            if security_card is not None and approval is not None:
                params = _effect_params(agent_id, channel, target_ref, ids)
                try:
                    if self._clearance(security_card, approval, params):
                        return True
                except (RuntimeError, ValueError, TypeError, KeyError, OSError, AttributeError) as exc:
                    raise TaintAirlockError(E_AIRLOCK_TAINTED_EGRESS, "unverified clearance") from exc
            raise TaintAirlockError(E_AIRLOCK_TAINTED_EGRESS, E_AIRLOCK_SECURITY_CARD_REQUIRED)
