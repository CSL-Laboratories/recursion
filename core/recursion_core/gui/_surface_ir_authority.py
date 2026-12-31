"""S1 compare-and-swap, approval, audit and Stop transitions under a single lock order."""

from __future__ import annotations

import math
import secrets
import threading
import time
from collections import deque
from copy import deepcopy

from ._surface_ir_contract import (
    ARCHETYPES, DOC_VERSION, MAX_BYTES, MAX_INT, SCOPE, TARGET_MIN, AdmissionError,
    check_tool_args, document_digest,
)
from ._surface_ir_host import (
    ACTIVE, AGENT, AUDIT_DEGRADED, AUDIT_OK, DATA_CLASS, DISPATCHED, EVENTS_MAX, HUMAN,
    OUTCOME_UNKNOWN, PINNED, REVOKED, SPOOL_MAX, ActionBinding, VetoLedger,
    _Ticket, _host_id, _host_ids, _operate_reply,
)


class SurfaceAuthority:
    """One authoritative state per S1 surface, one approval gate, one local Stop fence."""

    def __init__(self, *, allowed_capabilities=(), mode="SESSION_HOLD", hold_ttl_s=300,
                 max_surfaces=4, reuse_threshold=2, sources=(), audit=None, veto_ledger=None,
                 clock=time.monotonic):
        if type(mode) is not str or mode not in ("PER_CALL", "SESSION_HOLD"):
            raise ValueError("mode is PER_CALL or SESSION_HOLD")
        if type(hold_ttl_s) is not int or hold_ttl_s <= 0:
            raise ValueError("hold_ttl_s is a positive integer")
        if type(max_surfaces) is not int or max_surfaces <= 0:
            raise ValueError("max_surfaces is a positive integer")
        if (type(reuse_threshold) is not int and type(reuse_threshold) is not float
                or not reuse_threshold >= 0):
            raise ValueError("reuse_threshold is a non-negative number")
        self._policy = _host_ids(allowed_capabilities)
        self._mode = mode
        self._hold_ttl = hold_ttl_s
        self._max = max_surfaces
        self._reuse = reuse_threshold
        self._sources = tuple(sorted(_host_ids(sources)))
        self._audit = audit
        self._vetoes = VetoLedger() if veto_ledger is None else veto_ledger
        self._clock = clock
        self._mu = threading.Lock()
        self._fence = threading.Lock()
        self._flush = threading.Lock()
        self._surfaces = {}
        self._pending = {}
        self._dead_runs = set()
        self._next = 0
        self._ws_epoch = 0
        self._events = deque(maxlen=EVENTS_MAX)
        self._seq = 0
        self._effects = {}
        # Guarded by _fence: the Stop epoch, audits in flight, and the audit spools. Spooled and
        # Stop records are (sequence, record) pairs; _degraded_gen counts every latch and drop.
        # Lock order: _mu or _flush before _fence, never the reverse; stop() takes _fence alone.
        # Every agent write rechecks _epoch and commits inside one _fence block.
        self._epoch = 0
        self._inflight = 0
        self._degraded = False
        self._degraded_gen = 0
        self._dropped = 0
        self._audit_seq = 0
        self._spool = deque()
        self._stop_records = []

    # -- the agent's four tools -----------------------------------------------------------

    def inspect(self) -> dict:
        with self._mu:
            surfaces = [{"surface_id": s.surface_id, "lifecycle": s.lifecycle, "state_rev": s.rev}
                        for s in self._surfaces.values()]
            actions = sorted({a for s in self._surfaces.values() for a in s.bindings})
        return {
            "config": {"mode": self._mode, "hold_ttl_s": self._hold_ttl, "max_surfaces": self._max,
                       "reuse_threshold": self._reuse},
            "document_schema": {"version": DOC_VERSION, "scope": SCOPE, "archetypes": list(ARCHETYPES),
                                "max_bytes": MAX_BYTES, "target_min_px": TARGET_MIN},
            "sources": list(self._sources),
            "actions": actions,
            "surfaces": surfaces,
            "rings": {"S0": "host chrome outside #workspace; never drawn from S1",
                      "S1": "declarative widgets inside #workspace"},
        }

    def emit(self, document, expected_reuse, *, run_id, human, run_grant=(), bindings=()) -> dict:
        """Admit an agent document as a new surface. The host supplies run, human and bindings."""
        from .surface_ir import _Surface, admit_document

        def reply(status, reason=None, surface_id=None, state_rev=None):
            return {"status": status, "reason": reason, "surface_id": surface_id, "state_rev": state_rev}

        # An exact int or float in 0..MAX_INT; bool is refused. An int is compared as an int and
        # never turned into a float, so a huge JSON integer reads INVALID, not OverflowError.
        kind = type(expected_reuse)
        if not ((kind is int or (kind is float and math.isfinite(expected_reuse)))
                and 0 <= expected_reuse <= MAX_INT):
            return reply("INVALID", "EXPECTED_REUSE")
        if expected_reuse < self._reuse:
            return reply("DEGRADED_TO_PROSE", "LOW_REUSE")
        try:
            doc = admit_document(document)
        except AdmissionError:
            return reply("DEGRADED_TO_PROSE", "INVALID_DOCUMENT")
        _host_id(run_id, "run id")
        _host_id(human, "human")
        grant = _host_ids(run_grant)
        table = {}
        for b in bindings:
            if type(b) is not ActionBinding or b.action_id in table:
                raise ValueError("missing, invalid or duplicate binding")
            table[b.action_id] = b
        digest = document_digest(doc)
        with self._mu:
            with self._fence:
                if self._epoch:
                    return reply("STOPPED")
            if run_id in self._dead_runs:
                return reply("REVOKED", "RUN_ENDED")
            live = sum(1 for s in self._surfaces.values() if s.lifecycle != REVOKED)
            if live >= self._max:
                return reply("DEGRADED_TO_PROSE", "CAPACITY")
            self._next += 1
            sid = f"s{self._next}"
            surface = _Surface(sid, doc, digest, run_id, human, grant, table)
            if not table.keys() <= surface.buttons:
                raise ValueError("a binding names no ActionButton of this document")
            with self._fence:
                if self._epoch:
                    return reply("STOPPED")
                self._surfaces[sid] = surface
            return reply("OK", None, sid, surface.rev)

    def read(self, surface_id) -> dict:
        with self._mu:
            s = self._surfaces.get(surface_id) if type(surface_id) is str else None
            if s is None:
                raise KeyError("unknown surface")
            with self._fence:
                epoch = self._epoch
            affordances = [{"action_id": a, "effect": "E0", "leaf": c["id"], "pinned_by": s.pins.get(c["id"])}
                           for a, c in sorted(s.control_by_action.items())]
            affordances += [{"action_id": a, "effect": "E2", "bound": a in s.bindings}
                            for a in sorted(s.buttons)]
            return {"surface_id": s.surface_id, "lifecycle": s.lifecycle, "state_rev": s.rev,
                    "stop_epoch": epoch, "leaves": dict(s.leaves), "affordances": affordances,
                    "undo_target_rev": self._undo_target(s)}

    def operate(self, surface_id, expected_rev, action_id, value=None) -> dict:
        """The agent's one write: an E0 leaf patch or an E2 approval request, both under CAS."""
        try:
            args = {"surface_id": surface_id, "expected_rev": expected_rev, "action_id": action_id}
            if value is not None:
                args["value"] = value
            check_tool_args("surface.operate", args)
        except AdmissionError:
            return _operate_reply("INVALID_REQUEST")
        with self._mu:
            s = self._surfaces.get(surface_id)
            if s is None:
                return _operate_reply("UNKNOWN_SURFACE")
            with self._fence:
                stopped = self._epoch
            if stopped:
                return _operate_reply("STOPPED", s.rev)
            control = s.control_by_action.get(action_id)
            if control is not None:
                return self._patch(s, expected_rev, control["id"], value, AGENT)
            if action_id in s.buttons:
                return self._prepare(s, expected_rev, action_id)
            return _operate_reply("HOST_LOCAL" if action_id in s.host_local else "UNKNOWN_ACTION",
                                  s.rev)

    # -- the human side (host-authenticated channel) -----------------------------------------

    def user_delta(self, surface_id, expected_rev, leaf_id, value, *, human) -> dict:
        """A human edit from any client. Wins over intervening agent edits of the leaf."""
        with self._mu:
            s = self._surfaces.get(surface_id) if type(surface_id) is str else None
            if s is None:
                return _operate_reply("UNKNOWN_SURFACE")
            if type(human) is not str or human != s.human:
                return _operate_reply("HUMAN_ONLY", s.rev)
            if type(expected_rev) is not int or type(leaf_id) is not str or leaf_id not in s.controls:
                return _operate_reply("INVALID_REQUEST", s.rev)
            return self._patch(s, expected_rev, leaf_id, value, HUMAN)

    def undo(self, surface_id, expected_rev, *, human) -> dict:
        """Restore the value before the latest human edit no later write has superseded."""
        with self._mu:
            s = self._surfaces.get(surface_id) if type(surface_id) is str else None
            if s is None or type(human) is not str or human != s.human:
                return _operate_reply("HUMAN_ONLY")
            if type(expected_rev) is not int or expected_rev != s.rev:
                return _operate_reply("STALE", s.rev)
            target = self._undo_target(s)
            if target is None:
                return _operate_reply("NOTHING_TO_UNDO", s.rev)
            entry = next(e for e in s.history if e["rev"] == target)
            reply = self._patch(s, s.rev, entry["leaf"], entry["old"], HUMAN, kind="undo")
            if reply["status"] == "OK":
                s.undone.add(target)
            return reply

    def pin_leaf(self, surface_id, leaf_id, *, principal, human=None) -> dict:
        """Either side marks a leaf as theirs. A human pin blocks agent writes to it."""
        with self._mu:
            s = self._surfaces.get(surface_id) if type(surface_id) is str else None
            if s is None or type(leaf_id) is not str or leaf_id not in s.controls:
                return {"status": "UNKNOWN_LEAF"}
            if type(principal) is not str or principal not in (HUMAN, AGENT):
                return {"status": "INVALID_PRINCIPAL"}
            if principal == HUMAN:
                if type(human) is not str or human != s.human:
                    return {"status": "HUMAN_ONLY"}
                s.pins[leaf_id] = HUMAN
            else:
                if s.pins.get(leaf_id) == HUMAN:
                    return {"status": "PINNED_BY_HUMAN"}
                with self._fence:
                    if self._epoch:
                        return {"status": "STOPPED"}
                    s.pins[leaf_id] = AGENT
            return {"status": "PINNED", "pinned_by": s.pins[leaf_id]}

    def unpin_leaf(self, surface_id, leaf_id, *, principal, human=None) -> dict:
        """A human may lift any pin of the surface's own human; the agent only its own pins."""
        with self._mu:
            s = self._surfaces.get(surface_id) if type(surface_id) is str else None
            if s is None or type(leaf_id) is not str or leaf_id not in s.pins:
                return {"status": "NOT_PINNED"}
            if type(principal) is not str or principal not in (HUMAN, AGENT):
                return {"status": "INVALID_PRINCIPAL"}
            if principal == HUMAN and (type(human) is not str or human != s.human):
                return {"status": "HUMAN_ONLY"}
            if s.pins[leaf_id] == HUMAN and principal != HUMAN:
                return {"status": "HUMAN_ONLY"}
            with self._fence:
                if principal == AGENT and self._epoch:
                    return {"status": "STOPPED"}
                del s.pins[leaf_id]
            return {"status": "UNPINNED"}

    def pin_surface(self, surface_id, grant, *, human) -> dict:
        """A human keeps a surface past its author run; the run grant is replaced by ``grant``."""
        grant = _host_ids(grant)
        with self._mu:
            s = self._surfaces.get(surface_id) if type(surface_id) is str else None
            if s is None or type(human) is not str or human != s.human:
                return {"status": "HUMAN_ONLY"}
            if s.lifecycle != ACTIVE:
                return {"status": s.lifecycle}
            if not grant <= (self._policy & s.grant):
                return {"status": "CAPABILITY_DENIED"}
            s.grant = grant
            s.lifecycle = PINNED
            self._drop_tickets(s)
            s.holds.clear()
            return {"status": PINNED}

    def end_run(self, run_id) -> None:
        with self._mu:
            self._dead_runs.add(_host_id(run_id, "run id"))
            for s in self._surfaces.values():
                if s.run_id == run_id and s.lifecycle == ACTIVE:
                    s.lifecycle = REVOKED
                    self._drop_tickets(s)
                    s.holds.clear()

    def advance_workspace_epoch(self) -> int:
        """The host calls this when the workspace tree changes; every approval must be redone."""
        with self._mu:
            self._ws_epoch += 1
            self._pending.clear()
            for s in self._surfaces.values():
                s.holds.clear()
            return self._ws_epoch

    def events(self, after=0) -> list:
        with self._mu:
            return [(seq, deepcopy(event)) for seq, event in self._events if seq > after]

    # -- S0 approval channel ----------------------------------------------------------------

    def review(self, ticket) -> dict:
        """S0 reads the gate's own immutable lines, never an agent's copy."""
        with self._mu:
            item = self._pending.get(ticket) if type(ticket) is str else None
            if item is None:
                return {"status": "INVALID_TICKET"}
            error = self._valid(item, need_approval=False)
            if error:
                return {"status": error}
            return {"status": "OK", "lines": list(item.lines)}

    def approve(self, ticket, *, human) -> dict:
        with self._mu:
            item = self._pending.get(ticket) if type(ticket) is str else None
            if item is None:
                return {"status": "INVALID_TICKET"}
            s = self._surfaces[item.surface_id]
            if type(human) is not str or human != s.human:
                return {"status": "HUMAN_ONLY"}
            with self._fence:
                if self._epoch != item.epoch:
                    return {"status": "STOPPED"}
            error = self._valid(item, need_approval=False)
            if error:
                return {"status": error}
            if item.approved_until is not None:
                return {"status": "ALREADY_APPROVED"}
            until = float("inf")
            if self._mode == "SESSION_HOLD":
                # The clock is read before the fence, so a slow clock never holds up stop().
                until = self._clock() + self._hold_ttl
            approved = _Ticket(item.surface_id, item.action_id, item.state_rev,
                               item.workspace_tree_epoch, item.epoch, item.lines, item.scope, until)
            with self._fence:
                # A Stop may have landed since the check above; recheck it, then store the hold and
                # the approved ticket together, so no approval is granted once stop() has returned.
                if self._epoch != item.epoch:
                    return {"status": "STOPPED"}
                if self._mode == "SESSION_HOLD":
                    s.holds[item.scope] = until
                self._pending[ticket] = approved
            return {"status": "READY"}

    def deny(self, ticket, *, human) -> dict:
        """A human refusal is final for this widget digest and action, at every later state_rev."""
        with self._mu:
            item = self._pending.get(ticket) if type(ticket) is str else None
            if item is None:
                return {"status": "INVALID_TICKET"}
            s = self._surfaces[item.surface_id]
            if type(human) is not str or human != s.human:
                return {"status": "HUMAN_ONLY"}
            self._vetoes.add(s.digest, item.action_id)
            for key, other in tuple(self._pending.items()):
                if other.surface_id == s.surface_id and other.action_id == item.action_id:
                    del self._pending[key]
            for scope in [k for k in s.holds if k[4] == item.action_id]:
                del s.holds[scope]
            return {"status": "VETOED"}

    def commit(self, ticket) -> dict:
        """Reserve once, audit outside both locks, recheck, then dispatch or fence."""
        with self._mu:
            with self._fence:
                if self._epoch:
                    return {"status": "STOPPED"}
            item = self._pending.get(ticket) if type(ticket) is str else None
            if item is None:
                return {"status": "INVALID_TICKET"}
            error = self._valid(item, need_approval=True)
            if error:
                return {"status": error}
            del self._pending[ticket]
            with self._fence:
                self._inflight += 1
        record = {"event": "effect_intent", "ticket": ticket, "lines": list(item.lines)}
        try:
            delivered = self._deliver(record)
        finally:
            with self._fence:
                self._inflight -= 1
        if not delivered:
            return {"status": "AUDIT_FAILED"}
        with self._mu:
            error = self._valid(item, need_approval=True)
            if error:
                return {"status": error}
            with self._fence:
                if self._epoch != item.epoch:
                    return {"status": "STOPPED"}
                self._effects[ticket] = {"state": DISPATCHED, "epoch": item.epoch,
                                         "lines": item.lines}
            return {"status": "COMMITTED", "ticket": ticket}

    def settle(self, ticket, outcome) -> dict:
        """The host reports what a dispatched effect did. Allowed after Stop: it is the truth."""
        if type(outcome) is not str or outcome not in ("SUCCEEDED", "FAILED"):
            raise ValueError("outcome is SUCCEEDED or FAILED")
        with self._mu:
            record = self._effects.get(ticket) if type(ticket) is str else None
            if record is None:
                return {"status": "INVALID_TICKET"}
            if record["state"] != DISPATCHED:
                return {"status": "ALREADY_SETTLED"}
            record["state"] = outcome
            return {"status": outcome}

    def effects(self) -> list:
        """Each dispatched effect; unsettled ones dispatched before a Stop read OUTCOME_UNKNOWN."""
        with self._mu:
            with self._fence:
                epoch = self._epoch
            out = []
            for key, record in self._effects.items():
                state = record["state"]
                if state == DISPATCHED and epoch > record["epoch"]:
                    state = OUTCOME_UNKNOWN
                out.append({"ticket": key, "state": state, "lines": list(record["lines"])})
            return out

    # -- Stop and the audit trail ---------------------------------------------------------

    def stop(self) -> int:
        """STOP_BYPASS: one small lock, no I/O, no sink, no iteration, no waiting."""
        with self._fence:
            self._epoch += 1
            bypassed = self._inflight
            if bypassed:
                self._degraded = True
                self._degraded_gen += 1
            self._audit_seq += 1
            self._stop_records.append((self._audit_seq, {"event": "stop", "stop_epoch": self._epoch,
                                                         "audits_in_flight": bypassed}))
            return self._epoch

    @property
    def stop_epoch(self) -> int:
        with self._fence:
            return self._epoch

    def audit_state(self) -> dict:
        with self._fence:
            return {"state": AUDIT_DEGRADED if self._degraded else AUDIT_OK,
                    "stop_records": len(self._stop_records), "spooled": len(self._spool),
                    "dropped": self._dropped}

    def _deliver(self, record) -> bool:
        if self._audit is None:
            return True
        try:
            self._audit(dict(record))
            return True
        except Exception:
            with self._fence:
                self._degraded = True
                self._degraded_gen += 1
                if len(self._spool) >= SPOOL_MAX:
                    self._spool.popleft()
                    self._dropped += 1
                self._audit_seq += 1
                self._spool.append((self._audit_seq, dict(record)))
            return False

    def flush_audit(self) -> dict:
        """The host drains the spools to the sink from its own thread, Stop records first.

        While degraded, an explicit AUDIT_DEGRADED marker goes first and the latch is cleared only
        once the marker and every record have been delivered and nothing latched or dropped since
        the snapshot. Records are removed by sequence number, never by position, so a record a
        concurrent failure spools during the flush stays spooled. A Stop record is never dropped.
        """
        if self._audit is None:
            return self.audit_state()
        with self._flush:
            with self._fence:
                gen = self._degraded_gen
                marker = ({"event": AUDIT_DEGRADED, "dropped": self._dropped,
                           "stop_epoch": self._epoch} if self._degraded else None)
                stops = list(self._stop_records)
                spooled = list(self._spool)
            batch = ([(None, marker)] if marker else []) + stops + spooled
            sent = set()
            for seq, record in batch:
                try:
                    self._audit(dict(record))
                except Exception:
                    break
                sent.add(seq)
            with self._fence:
                self._stop_records = [entry for entry in self._stop_records if entry[0] not in sent]
                self._spool = deque(entry for entry in self._spool if entry[0] not in sent)
                if None in sent:
                    self._dropped -= marker["dropped"]
                    if len(sent) == len(batch) and self._degraded_gen == gen:
                        self._degraded = False
        return self.audit_state()

    # -- internals (callers hold _mu) -----------------------------------------------------

    def _drop_tickets(self, s) -> None:
        for key, item in tuple(self._pending.items()):
            if item.surface_id == s.surface_id:
                del self._pending[key]

    def _undo_target(self, s):
        touched = set()
        for entry in reversed(s.history):
            if entry["by"] == HUMAN and entry["kind"] == "edit" and entry["rev"] not in s.undone \
                    and entry["leaf"] not in touched:
                return entry["rev"]
            touched.add(entry["leaf"])
        return None

    def _patch(self, s, expected_rev, leaf, value, principal, kind="edit") -> dict:
        if s.lifecycle == REVOKED:
            return _operate_reply(REVOKED, s.rev)
        if expected_rev > s.rev:
            return _operate_reply("INVALID_REV", s.rev)
        if expected_rev != s.rev:
            oldest = s.history[0]["rev"] if s.history else s.rev + 1
            if expected_rev + 1 < oldest:
                # Some edit after expected_rev has left the history, so the patches since are not all
                # of them and would leave an older leaf stale. Ask for a full reread and carry the
                # whole current state instead.
                return _operate_reply("RESYNC_REQUIRED", s.rev, self._snapshot(s))
            if principal == AGENT or any(e["rev"] > expected_rev and e["by"] == HUMAN
                                         and e["leaf"] == leaf for e in s.history):
                return _operate_reply("CONFLICT", s.rev, [
                    self._delta(s, e) for e in s.history if e["rev"] > expected_rev
                ])
        if principal == AGENT and s.pins.get(leaf) == HUMAN:
            return _operate_reply("PINNED_BY_HUMAN", s.rev)
        from .surface_ir import check_control_value

        try:
            check_control_value(s.controls[leaf], value)
        except AdmissionError:
            return _operate_reply("INVALID_VALUE", s.rev)
        old = s.leaves[leaf]
        if type(old) is type(value) and old == value:
            return _operate_reply("UNCHANGED", s.rev)
        with self._fence:
            # An agent that passed the Stop check in operate() may have waited since; check again.
            if principal == AGENT and self._epoch:
                return _operate_reply("STOPPED", s.rev)
            s.rev += 1
            s.leaves[leaf] = value
            s.history.append({"rev": s.rev, "leaf": leaf, "old": old, "new": value, "by": principal,
                              "kind": kind})
            s.written[leaf] = s.history[-1]
        if principal == HUMAN:
            if s.pins.get(leaf) == AGENT:
                del s.pins[leaf]
            self._seq += 1
            self._events.append((self._seq, self.user_delta_event(s, s.rev, leaf, value)))
        # Any pending request bound to the old state_rev is now void; holds are keyed by state_rev.
        self._drop_tickets(s)
        return _operate_reply("OK", s.rev)

    @staticmethod
    def user_delta_event(s, rev, leaf, value) -> dict:
        """Human edits enter the model's context as visible, untrusted, data-only tool output."""
        return {"type": "surface.user_delta", "surface_id": s.surface_id, "first_rev": rev,
                "last_rev": rev, "patch": [{"op": "replace", "path": "/leaves/" + leaf, "value": value}],
                "principal": "untrusted_ui:" + s.surface_id, "data_class": DATA_CLASS, "visible": True}

    @staticmethod
    def _delta(s, e) -> dict:
        by = "untrusted_ui:" + s.surface_id if e["by"] == HUMAN else AGENT
        return {"op": "replace", "path": "/leaves/" + e["leaf"], "value": e["new"], "rev": e["rev"],
                "principal": by, "data_class": DATA_CLASS}

    def _snapshot(self, s) -> list:
        """The whole current state for RESYNC_REQUIRED: one replace per leaf, in document order.

        A written leaf keeps the rev and principal of its last write; a leaf never written reads
        at rev 1 from the agent, whose document admitted it.
        """
        out = []
        for leaf in s.controls:
            entry = s.written.get(leaf)
            if entry is None:
                out.append({"op": "replace", "path": "/leaves/" + leaf, "value": s.leaves[leaf],
                            "rev": 1, "principal": AGENT, "data_class": DATA_CLASS})
            else:
                out.append(self._delta(s, entry))
        return out

    def _authorize(self, s, binding):
        required = frozenset(binding.capabilities)
        effective = self._policy & s.grant & required
        return effective if effective == required else None

    def _prepare(self, s, expected_rev, action_id) -> dict:
        from .surface_ir import approval_lines

        if s.lifecycle == REVOKED:
            return _operate_reply(REVOKED, s.rev)
        with self._fence:
            epoch = self._epoch
        if epoch:
            return _operate_reply("STOPPED", s.rev)
        if expected_rev != s.rev:
            return _operate_reply("STALE", s.rev)
        binding = s.bindings.get(action_id)
        if binding is None:
            return _operate_reply("NOT_BOUND", s.rev)
        if (s.digest, action_id) in self._vetoes:
            return _operate_reply("VETOED", s.rev)
        effective = self._authorize(s, binding)
        if effective is None:
            return _operate_reply("CAPABILITY_DENIED", s.rev)
        lines = approval_lines(binding, human=s.human, surface_id=s.surface_id, widget_digest=s.digest,
                               author_run_id=s.run_id, effective=effective, mode=self._mode,
                               hold_ttl_s=self._hold_ttl, stop_epoch=epoch, state_rev=s.rev,
                               workspace_tree_epoch=self._ws_epoch)
        scope = (s.human, s.digest, s.run_id, s.surface_id, action_id, effective, epoch, s.rev,
                 self._ws_epoch)
        until = s.holds.get(scope)
        if until is not None and until <= self._clock():
            del s.holds[scope]
            until = None
        key = secrets.token_hex(16)
        ticket = _Ticket(s.surface_id, action_id, s.rev, self._ws_epoch, epoch, tuple(lines), scope, until)
        with self._fence:
            if self._epoch:
                return _operate_reply("STOPPED", s.rev)
            self._pending[key] = ticket
        return _operate_reply("APPROVAL_REQUIRED" if until is None else "READY", s.rev, None, key, lines)

    def _valid(self, item, *, need_approval):
        s = self._surfaces[item.surface_id]
        if s.lifecycle == REVOKED:
            return REVOKED
        if s.rev != item.state_rev or self._ws_epoch != item.workspace_tree_epoch:
            return "STALE_TICKET"
        if (s.digest, item.action_id) in self._vetoes:
            return "VETOED"
        if self._authorize(s, s.bindings[item.action_id]) is None:
            return "CAPABILITY_DENIED"
        if not need_approval:
            return None
        if item.approved_until is None:
            return "APPROVAL_REQUIRED"
        if self._clock() >= item.approved_until:
            return "HOLD_EXPIRED"
        return None
