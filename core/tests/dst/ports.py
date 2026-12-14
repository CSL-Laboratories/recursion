"""The ports the simulated daemon talks through, and adapters over the live seams.

``Clock``   one integer tick counter; nothing reads a wall clock.
``Durable`` a group log over the live ``events.db.FakeStore``: every write is one real transaction
            (``transaction()``, ``append``, ``receipt_get`` / ``receipt_put``), every read is a real
            ``read()``. A group is n events sharing (g, n, h); a recovery scan accepts a group only
            when all n parts are there, in order, and their digest matches ``h``.
``Sink``    the effect gate over the live ``gui.surface_ir.SurfaceAuthority`` (operate, approve,
            commit, settle, stop, stop_epoch, effects).
``Wire``    the simulated network between client and daemon: loss and duplication, reordering,
            partitions that hold packets and release them all on heal.
``ChunkRing`` the daemon's ordered output channel over two live ``polyglot_abi.Ring`` endpoints
            sharing one buffer.

Faults are injected here, at the boundary, from the run's ``FaultPlan``: a torn write (a prefix of
the group, or the last part cut short) commits and then ends the process (``Crash``); ``enospc``
fails the real commit through ``FakeStore.fail_commit``; ``busy_locked`` refuses before BEGIN, as
SQLITE_BUSY would; ``read_flip`` flips one character of one part in the scan's private copy.
"""

from __future__ import annotations

import hashlib
import json
import threading
from typing import Protocol, runtime_checkable

from recursion_core.gui.surface_ir import ActionBinding, SurfaceAuthority
from recursion_core.plugin_host.polyglot_abi import Ring, queue_bytes

from .faults import Crash

# -- clock


@runtime_checkable
class Clock(Protocol):
    now: int

    def seconds(self) -> float: ...


class SimClock:
    """The run's one clock: an integer tick, advanced only by the scheduler."""

    __slots__ = ("now",)

    def __init__(self) -> None:
        self.now = 0

    def seconds(self) -> float:
        return self.now / 1000.0


_current = threading.local()


def thread_clock() -> float:
    """The clock a shared store stamps events with: the simulated clock of this thread's run."""
    clock = getattr(_current, "clock", None)
    return 0.0 if clock is None else clock.seconds()


def bind_clock(clock) -> None:
    _current.clock = clock


# -- durable group log over the live FakeStore

TENANT = "dst"
METHOD = "dst.write"
TYPES = {
    "approval": "approval.answered",
    "intent": "checkpoint",
    "done": "checkpoint",
    "unknown": "effect.outcome_unknown",
    "stop": "stop.requested",
    "lease": "state.changed",
}
PARTS = {"approval": 2, "stop": 2, "intent": 1, "done": 1, "unknown": 1, "lease": 1}


def group_digest(g, kind, k, gen, bodies) -> str:
    text = "%d|%s|%d|%d|%s" % (g, kind, k, gen, "|".join(bodies))
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:16]


@runtime_checkable
class Durable(Protocol):
    fence: int
    writes: int

    def grant(self, gen: int) -> None: ...

    def write(self, kind: str, k: int, gen: int, command_id=None) -> tuple: ...

    def scan(self) -> "ScanResult": ...


class ScanResult:
    __slots__ = ("accepted", "rejected", "flips")

    def __init__(self, accepted, rejected, flips) -> None:
        self.accepted = accepted        # [(g, kind, k, gen)] in log order
        self.rejected = rejected        # [g]
        self.flips = flips


class StoreDurable:
    """Group writes and recovery scans over one log of a live ``FakeStore``."""

    def __init__(self, store, log_id: str, faults, *, fencing: bool = True) -> None:
        self.store = store
        self.log_id = log_id
        self.faults = faults
        self.fencing = fencing
        self.fence = 0
        self.writes = 0
        self._next_group = 0
        self.stats = {"torn": 0, "enospc": 0, "busy": 0, "fenced": 0, "dup": 0}

    def grant(self, gen: int) -> None:
        """The supervisor's lease: from now on only ``gen`` may write."""
        self.fence = gen

    def _records(self, g, kind, k, gen):
        n = PARTS[kind]
        bodies = ["%s.%d.%d.%d" % (kind, k, i, gen) for i in range(n)]
        h = group_digest(g, kind, k, gen, bodies)
        records = []
        for i, body in enumerate(bodies):
            records.append({
                "session_id": self.log_id, "run_id": None, "turn_id": None,
                "type": TYPES[kind] if i == 0 else "checkpoint", "source": "core", "trust": "trusted",
                "payload": {"g": g, "i": i, "n": n, "h": h, "kind": kind, "k": k, "gen": gen, "body": body},
            })
        return records

    def write(self, kind: str, k: int, gen: int, command_id=None) -> tuple:
        """One group in one real transaction: ('ok', g), ('dup', g), ('busy',), ('enospc',), ('fenced',).

        A torn write commits what it wrote and raises ``Crash``: the writer never learns of it."""
        if self.fencing and gen != self.fence:
            self.stats["fenced"] += 1
            return ("fenced",)
        faults = self.faults
        if faults.draw("busy_locked"):
            self.stats["busy"] += 1
            return ("busy",)
        torn = "partial" if faults.draw("partial_write") else ("cut" if faults.draw("wal_cut") else None)
        enospc = faults.draw("enospc")
        self._next_group += 1
        g = self._next_group
        records = self._records(g, kind, k, gen)
        if torn == "partial":
            records = records[:1 + faults.pick("partial_write", len(records) - 1)] if len(records) > 1 else []
        elif torn == "cut":
            last = records[-1]["payload"]
            last["body"] = last["body"][:len(last["body"]) // 2]
        if command_id is not None:          # receipts are store-wide; a run's keys carry its own log
            command_id = "%s.%s" % (self.log_id, command_id)
        store = self.store
        store.fail_commit = enospc
        try:
            with store.transaction() as tx:
                if command_id is not None and torn is None:
                    found = tx.receipt_get(TENANT, METHOD, command_id)
                    if found is not None:
                        self.stats["dup"] += 1
                        return ("dup", found.answer["g"])
                for record in records:
                    tx.append(record)
                if command_id is not None and torn is None:
                    digest = hashlib.sha256(command_id.encode("ascii")).hexdigest()
                    tx.receipt_put(TENANT, METHOD, command_id, digest, {"g": g})
        except OSError:
            self.stats["enospc"] += 1
            return ("enospc",)
        finally:
            store.fail_commit = False
        self.writes += 1
        if torn is not None:
            self.stats["torn"] += 1
            raise Crash("torn_" + torn)
        return ("ok", g)

    def _rows(self, seqs=None):
        rows = self.store.read("SELECT seq, event FROM event_log WHERE log_id = ? ORDER BY seq", (self.log_id,))
        out = []
        for seq, text in rows:
            if seqs is None or seq in seqs:
                out.append((seq, json.loads(text)["payload"]))
        return out

    @staticmethod
    def _intact(parts) -> bool:
        head = parts[0][1]
        n = head["n"]
        if len(parts) != n or [p["i"] for _, p in parts] != list(range(n)):
            return False
        key = (head["g"], head["n"], head["h"], head["kind"], head["k"], head["gen"])
        if any((p["g"], p["n"], p["h"], p["kind"], p["k"], p["gen"]) != key for _, p in parts):
            return False
        return group_digest(head["g"], head["kind"], head["k"], head["gen"], [p["body"] for _, p in parts]) == head["h"]

    def scan(self) -> ScanResult:
        """Read the log back and keep only intact groups; a part that reads damaged is read again."""
        groups = {}
        flips = 0
        for seq, payload in self._rows():
            if flips == 0 and self.faults.draw("read_flip"):
                flips += 1
                body = payload["body"]
                payload = dict(payload, body=(body[:-1] + ("x" if body[-1:] != "x" else "y")) if body else "x")
            groups.setdefault(payload["g"], []).append((seq, payload))
        accepted, rejected = [], []
        for g, parts in groups.items():
            ok = self._intact(parts)
            if not ok and flips:
                fresh = self._rows(frozenset(seq for seq, _ in parts))
                ok = bool(fresh) and self._intact(fresh)
            if ok:
                head = parts[0][1]
                accepted.append((g, head["kind"], head["k"], head["gen"]))
            else:
                rejected.append(g)
        return ScanResult(accepted, rejected, flips)


# -- the effect sink over the live SurfaceAuthority

HUMAN = "human-1"
ACTION = "run_effect"
CAPABILITY = "dst.exec"
BINDING = ActionBinding(ACTION, "dst.effect", (CAPABILITY,))
DOCUMENT = {
    "version": "s1.widgets/1", "scope": "#workspace",
    "theme": {"background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959", "ui": "#767676",
              "large_pt": 18, "large_bold": False},
    "widgets": [{
        "type": "DiffAndFormCard", "id": "effects", "title": "Pending effects", "live": "polite",
        "added_lines": 1, "removed_lines": 0, "reversibility": "reversible", "controls": [],
        "actions": [{"type": "ActionButton", "label": "Run effect", "action_id": ACTION,
                     "target": {"width": 44, "height": 44}}],
    }],
}


@runtime_checkable
class Sink(Protocol):
    def prepare(self) -> tuple: ...

    def commit(self, ticket) -> str: ...

    def settle(self, ticket, outcome) -> str: ...

    def stop(self) -> int: ...

    @property
    def stop_epoch(self) -> int: ...


class AuthoritySink:
    """One daemon incarnation's effect gate: a live SurfaceAuthority with one bound action."""

    def __init__(self, clock) -> None:
        self.auth = SurfaceAuthority(allowed_capabilities=(CAPABILITY,), mode="PER_CALL", clock=clock.seconds)
        reply = self.auth.emit(DOCUMENT, 3, run_id="dst-run", human=HUMAN, run_grant=(CAPABILITY,),
                               bindings=(BINDING,))
        if reply["status"] != "OK":
            raise RuntimeError("the DST surface was not admitted: %r" % (reply,))
        self.surface = reply["surface_id"]
        self.rev = reply["state_rev"]

    def prepare(self) -> tuple:
        """(status, ticket): 'READY' with an approved ticket, or the authority's refusal and None."""
        reply = self.auth.operate(self.surface, self.rev, ACTION)
        if reply["status"] != "APPROVAL_REQUIRED":
            return reply["status"], None
        ticket = reply["ticket"]
        answer = self.auth.approve(ticket, human=HUMAN)
        if answer["status"] != "READY":
            return answer["status"], None
        return "READY", ticket

    def commit(self, ticket) -> str:
        return self.auth.commit(ticket)["status"]

    def settle(self, ticket, outcome) -> str:
        return self.auth.settle(ticket, outcome)["status"]

    def stop(self) -> int:
        return self.auth.stop()

    @property
    def stop_epoch(self) -> int:
        return self.auth.stop_epoch

    def effects(self) -> list:
        return self.auth.effects()


# -- the ordered chunk channel over two live Ring endpoints

class ChunkRing:
    """A producer and a consumer endpoint of one CSLIPC01 queue in one private buffer."""

    CAP = 32
    SLOTS = 4

    def __init__(self, epoch: int) -> None:
        self._buffer = bytearray(queue_bytes(self.CAP, self.SLOTS))
        self.producer = Ring(self._buffer, epoch=epoch, cap=self.CAP, slots=self.SLOTS, create=True)
        self.consumer = Ring(self._buffer, epoch=epoch, cap=self.CAP, slots=self.SLOTS)
        self.published = 0
        self.taken = 0
        self.released = False

    def pending(self) -> int:
        return self.published - self.taken

    def can_put(self) -> bool:
        """The producer may publish when the peer took everything (it confirms first), or took nothing
        since the last confirm and a slot is free: the live Ring checks the shared cursors on every put."""
        if self.pending() == 0:
            return True
        producer = self.producer
        return self.taken == producer.read_seq and producer.write_seq - producer.read_seq < self.SLOTS

    def put(self, payload: bytes) -> int:
        if self.pending() == 0 and self.producer.write_seq != self.producer.read_seq:
            self.producer.confirm()
        seq = self.producer.put(payload)
        self.published += 1
        return seq

    def take(self) -> tuple:
        frames = self.consumer.take(self.pending())
        self.taken += len(frames)
        return frames

    def confirm(self) -> None:
        if self.pending() == 0 and self.producer.write_seq != self.producer.read_seq:
            self.producer.confirm()

    def release(self) -> None:
        if not self.released:
            self.released = True
            self.producer.release()
            self.consumer.release()


# -- the simulated network

@runtime_checkable
class Wire(Protocol):
    partitioned: bool

    def send(self, dest: str, packet: dict) -> None: ...

    def next_delivery(self): ...

    def partition(self) -> None: ...

    def heal(self) -> None: ...


class SimWire:
    """Packets in flight between 'client' and 'daemon'. A partition holds every packet sent while it
    lasts and freezes the ones in flight; healing releases the held packets, in order, behind them."""

    def __init__(self, faults) -> None:
        self.faults = faults
        self.inflight = []
        self.held = []
        self.partitioned = False
        self.stats = {"sent": 0, "delivered": 0, "dropped": 0, "duplicated": 0, "reordered": 0,
                      "requeued": 0, "held": 0, "partitions": 0}

    def send(self, dest: str, packet: dict) -> None:
        self.stats["sent"] += 1
        if self.partitioned:
            self.held.append((dest, packet))
            self.stats["held"] += 1
        else:
            self.inflight.append((dest, packet))

    def busy(self) -> bool:
        return bool(self.inflight) and not self.partitioned

    def partition(self) -> None:
        self.partitioned = True
        self.stats["partitions"] += 1

    def heal(self) -> None:
        self.partitioned = False
        self.inflight.extend(self.held)
        self.held.clear()

    def next_delivery(self):
        """(dest, packet) for the next packet that arrives, or None when this one was lost."""
        faults = self.faults
        index = 0
        if len(self.inflight) > 1 and faults.draw("reorder"):
            index = 1 + faults.pick("reorder", len(self.inflight) - 1)
            self.stats["reordered"] += 1
        dest, packet = self.inflight.pop(index)
        if faults.draw("loss_dup"):
            if faults.pick("loss_dup", 2) == 0:
                if packet["op"] == "chunk":         # the output channel retransmits below this layer
                    self.inflight.append((dest, packet))
                    self.stats["requeued"] += 1
                else:
                    self.stats["dropped"] += 1
                return None
            self.inflight.append((dest, dict(packet)))
            self.stats["duplicated"] += 1
        self.stats["delivered"] += 1
        return dest, packet
