"""Sticky context labels, append-only quarantine and per-effect human clearance."""
from __future__ import annotations

import threading
import time
from collections.abc import Collection, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from enum import IntFlag


class TaintLabel(IntFlag):
    UNTRUSTED_WEB = 1
    UNTRUSTED_REPO = 2
    TOOL_OUTPUT = 4
    SECRET_ADJACENT = 8


UNTRUSTED_WEB = TaintLabel.UNTRUSTED_WEB
UNTRUSTED_REPO = TaintLabel.UNTRUSTED_REPO
TOOL_OUTPUT = TaintLabel.TOOL_OUTPUT
SECRET_ADJACENT = TaintLabel.SECRET_ADJACENT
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


@dataclass(frozen=True)
class TaintAirlockSnapshot:
    contexts: tuple[tuple[str, frozenset[int]], ...]
    sticky: tuple[tuple[str, int], ...]
    discovered: tuple[tuple[str, int], ...]
    quarantined: tuple[tuple[int, int], ...]
    fenced: frozenset[str]


def _check_agent_id(agent_id):
    if not isinstance(agent_id, str):
        raise TypeError("expected string agent_id")


def _check_entry_id(entry_id):
    if type(entry_id) is not int:
        raise TypeError("expected integer entry_id")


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


class TaintAirlock:
    untainted_ancestors = staticmethod(untainted_ancestors)

    def __init__(self, *, clock_ms=None, trusted_proposers=None, trusted_approvers=None, replay_ledger=None,
                 card_ttl_ms=300_000):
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

    def snapshot(self) -> TaintAirlockSnapshot:
        """Capture immutable copies of the airlock's mutable reader and quarantine state."""
        with self._lock:
            return TaintAirlockSnapshot(
                contexts=tuple((a, frozenset(ids)) for a, ids in self._contexts.items()),
                sticky=tuple(self._sticky.items()),
                discovered=tuple(self._discovered.items()),
                quarantined=tuple(self._quarantined.items()),
                fenced=frozenset(self._fenced),
            )

    def _apply_snapshot(self, saved: TaintAirlockSnapshot) -> None:
        """Roll back under the lock without revalidating our own saved state."""
        self._contexts = {agent: set(ids) for agent, ids in saved.contexts}
        self._sticky = dict(saved.sticky)
        self._discovered = dict(saved.discovered)
        self._quarantined = dict(saved.quarantined)
        self._fenced = set(saved.fenced)

    def restore(self, snapshot: TaintAirlockSnapshot, *, preserve_sticky: bool = False) -> None:
        """Restore reader and quarantine state, optionally retaining all known taint and fences."""
        if not isinstance(snapshot, TaintAirlockSnapshot):
            raise TypeError("expected TaintAirlockSnapshot")
        if (not isinstance(snapshot.contexts, tuple) or not isinstance(snapshot.sticky, tuple)
                or not isinstance(snapshot.discovered, tuple) or not isinstance(snapshot.quarantined, tuple)
                or not isinstance(snapshot.fenced, frozenset)):
            raise TypeError("invalid TaintAirlockSnapshot fields")
        contexts: dict[str, set[int]] = {}
        for pair in snapshot.contexts:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise TypeError("invalid context entry")
            agent, ids = pair
            if not isinstance(agent, str) or not isinstance(ids, frozenset):
                raise TypeError("invalid context entry")
            if any(type(item) is not int for item in ids):
                raise TypeError("invalid context entry id")
            contexts[agent] = set(ids)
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
        fenced = set(snapshot.fenced)
        with self._lock:
            if preserve_sticky:
                for agent, mask in self._sticky.items():
                    sticky[agent] = sticky.get(agent, 0) | mask
                for agent, timestamp in self._discovered.items():
                    discovered[agent] = max(discovered.get(agent, timestamp), timestamp)
                for item, mask in self._quarantined.items():
                    quarantined[item] = quarantined.get(item, 0) | mask
                fenced.update(self._fenced)
            self._contexts, self._quarantined = contexts, quarantined
            self._sticky, self._discovered, self._fenced = sticky, discovered, fenced

    def record_context_read(self, agent_id, entry_id, *, blackboard=None):
        _check_agent_id(agent_id)
        _check_entry_id(entry_id)
        # All joint operations acquire the board before the airlock, including
        # reads initiated by the board while holding its writer lock.
        with blackboard.transaction() if blackboard is not None else nullcontext(), self._lock:
            labels = self._quarantined.get(entry_id, 0)
            if blackboard is not None:
                labels |= blackboard.effective_taint(entry_id)
                labels |= blackboard.agent_taint(agent_id) & ~self.agent_taint(agent_id)
            self._contexts.setdefault(agent_id, set()).add(entry_id)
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
            return agent_id in self._fenced

    def check_turn(self, agent_id):
        if self.is_fenced(agent_id):
            raise TaintAirlockError(E_AIRLOCK_FENCED)

    def ingest_untrusted(self, agent_id: str, labels: int, *, entry_id: int | None = None):
        _check_agent_id(agent_id)
        if entry_id is not None:
            _check_entry_id(entry_id)
        if not isinstance(labels, int) or isinstance(labels, bool) or not 0 < labels < 2**63:
            raise ValueError("positive taint mask required")
        with self._lock:
            now = self._clock()
            if type(now) is not int:
                raise ValueError("integer clock_ms required")
            if entry_id is not None:
                self._contexts.setdefault(agent_id, set()).add(entry_id)
            self._sticky[agent_id] = self.agent_taint(agent_id) | int(labels)
            self._discovered[agent_id] = now

    def quarantine_tainted_entry(self, blackboard, entry_id: int, *, labels: int, system_lease,
                                 agent_contexts: Mapping[str, Collection[int]] | None = None) -> TaintEvent:
        _check_entry_id(entry_id)
        if agent_contexts is not None and not isinstance(agent_contexts, Mapping):
            raise TypeError("expected agent_contexts mapping")
        # Hold the admission fence while closing the DAG. BEGIN IMMEDIATE keeps
        # other writers from adding a descendant between closure and pruning.
        with blackboard.transaction(), self._lock:
            saved = self.snapshot()
            try:
                blackboard.record_taint(entry_id, labels, lease=system_lease)
                retractor = system_lease.author if system_lease.author.startswith(("host:", "human:")) else None
                closure = (entry_id, *blackboard.descendants(entry_id))
                for item in closure:
                    for reader in blackboard.readers_of(item):
                        if isinstance(reader, str):
                            self._contexts.setdefault(reader, set()).add(item)
                for agent, ids in (agent_contexts or {}).items():
                    _check_agent_id(agent)
                    context = self._contexts.setdefault(agent, set())
                    for item in ids:
                        _check_entry_id(item)
                        context.add(item)
                # The retractor needs to append, but still inherits taint from every entry it read.
                readers = tuple(sorted(a for a, ids in self._contexts.items() if not ids.isdisjoint(closure)))
                affected = tuple(a for a in readers if a != retractor)
                self._fenced.update(affected)
                blackboard.fence_agents(affected)
                for item in closure:
                    self._quarantined[item] = blackboard.effective_taint(item)
                for agent in readers:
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
            except BaseException:
                self._apply_snapshot(saved)
                raise

    def _clearance(self, card, approval, params):
        from recursion_core.approvals import effect_card as cards

        def raw(value):
            if isinstance(value, dict):
                return cards.jcs_bytes(value)
            if isinstance(value, (cards.EffectCard, cards.EffectApproval)):
                return value.canonical
            return value

        now = self._clock()
        if not isinstance(card, cards.EffectCard) or self._proposers:
            card = cards.verify(raw(card), trusted_proposers=self._proposers)
        # verify_approval authenticates the verified card handle, the distinct
        # human signer, the bound digest, decision lifetime and single-use nonce.
        proposed = cards.parse_strict_jcs(card.canonical)
        effect = proposed["effect"]
        issued = proposed["issued_at_ms"]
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
        with blackboard.transaction() if blackboard is not None else nullcontext(), self._lock:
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
