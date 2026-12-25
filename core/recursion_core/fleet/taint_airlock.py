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

    def record_context_read(self, agent_id, entry_id, *, blackboard=None):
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
        if not isinstance(labels, int) or not 0 < labels < 2**63:
            raise ValueError("positive taint mask required")
        with self._lock:
            if entry_id is not None:
                self._contexts.setdefault(agent_id, set()).add(entry_id)
            self._sticky[agent_id] = self.agent_taint(agent_id) | int(labels)
            self._discovered[agent_id] = self._clock()

    def quarantine_tainted_entry(self, blackboard, entry_id: int, *, labels: int, system_lease,
                                 agent_contexts: Mapping[str, Collection[int]] | None = None) -> TaintEvent:
        # Hold the admission fence while closing the DAG. BEGIN IMMEDIATE keeps
        # other writers from adding a descendant between closure and pruning.
        with blackboard.transaction(), self._lock:
            blackboard.record_taint(entry_id, labels, lease=system_lease)
            closure = (entry_id, *blackboard.descendants(entry_id))
            for item in closure:
                for reader in blackboard.readers_of(item):
                    self._contexts.setdefault(reader, set()).add(item)
            for agent, ids in (agent_contexts or {}).items():
                self._contexts.setdefault(agent, set()).update(ids)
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
