"""The simulated daemon: four cooperative actors on one integer clock, checked after every step.

Actors. ``client`` sends human approvals and maybe a Stop over the wire and retransmits until each
is acknowledged; it reassembles the daemon's output chunks. ``wire`` delivers packets (with loss,
duplication, reordering and partitions) and pumps the daemon's chunk ring onto the network.
``writer`` is the daemon incarnation: it persists approvals durably, dispatches effects through
the live SurfaceAuthority, publishes output through the live Ring and writes its records through
the live FakeStore. ``supervisor`` grants leases (a generation each) and starts a new writer after
a crash or a stall; a stalled writer that wakes after it was replaced is a zombie, fenced by its
generation. Each step runs exactly one action of one ready actor; the scheduler picks the actor
from the seed's own stream, and the clock jumps to the next timer only when no actor is ready.

Daemon rules the invariants hold it to: an approval is durable before its effect is dispatched;
a Stop latches the authority's epoch before its ACK is issued, so no effect lands after the ACK;
a Stop is durable before the ACK, and a restarted writer replays it; an effect whose intent is
durable but whose completion is not is never run again (``effect.outcome_unknown``); a stale
generation writes nothing and runs nothing; chunks are published to the user in order, once.

Defect variants (``Recipe.defect``) each break one rule on purpose, so the harness can show it
finds the break at its first step: ``lost_approval`` (dispatch before the approval is durable),
``late_stop`` (ACK the Stop before latching it), ``replay_after_crash`` (recovery runs a claimed
effect again), ``stale_lease`` (no generation fence), ``chunk_reorder`` (publish chunks in arrival
order).
"""

from __future__ import annotations

import collections
import hashlib
import heapq
from typing import NamedTuple

from recursion_core.remote.relay import STOP_METHOD, is_stop_frame

from . import guard
from .faults import FAMILIES, Crash, FaultPlan, SeedStream
from .invariants import Verifier
from .ports import AuthoritySink, ChunkRing, SimClock, SimWire, StoreDurable, bind_clock

DEFECTS = ("lost_approval", "late_stop", "replay_after_crash", "stale_lease", "chunk_reorder")
DEFAULT_MAX_STEPS = 1500
RTO = 8                 # client retransmission timeout, ticks
CRASH_DETECT = 2        # ticks from a crash to the supervisor's restart
LEASE_TTL = 5           # ticks a stalled writer keeps its lease
BACKOFF = 3             # ticks a writer waits after SQLITE_BUSY or ENOSPC


class Recipe(NamedTuple):
    """Everything a run depends on. ``max_steps`` None is the default cap with the liveness check."""
    seed: int
    families: tuple = FAMILIES
    defect: str | None = None
    max_steps: int | None = None


class Violation(NamedTuple):
    code: str
    step: int
    detail: str


class Outcome(NamedTuple):
    seed: int
    steps: int
    ticks: int
    trace: str
    injected: tuple
    violation: Violation | None
    executed: int
    stopped: bool
    generations: int
    stats: dict

    def record(self) -> dict:
        """The canonical summary that enters the corpus digest."""
        return {
            "seed": self.seed, "steps": self.steps, "ticks": self.ticks, "trace": self.trace,
            "injected": list(self.injected), "executed": self.executed, "stopped": self.stopped,
            "generations": self.generations,
            "violation": None if self.violation is None else [self.violation.code, self.violation.step],
        }


def chunks_of(k: int) -> int:
    return 2 + (k % 2)


# ------------------------------------------------------------------------------------------ client

class Client:
    name = "client"

    def __init__(self, sim, rng: SeedStream) -> None:
        self.sim = sim
        self.count = 1 + rng.below(2) + (1 if rng.below(5) == 0 else 0)
        self.stop_at = 4 + rng.below(40) if rng.below(2) == 0 else None
        self.frames = {}
        self.acked = {}
        self.due = collections.deque()
        self.inbox = collections.deque()
        self.stop_acked = False
        self.next_chunk = {}
        self.buffer = {}
        self.published = {}
        for k in range(1, self.count + 1):
            key = "a%d" % k
            self.frames[key] = {"op": "control", "method": "approval.answer", "id": k}
            sim.timer(1 + rng.below(20), self._due, key)
        if self.stop_at is not None:
            self.frames["stop"] = {"op": "control", "method": STOP_METHOD}
            sim.timer(self.stop_at, self._due, "stop")

    def _due(self, key) -> None:
        if key in self.acked or (self.stop_acked and key != "stop"):
            return
        if key not in self.due:
            self.due.append(key)

    def finished(self) -> bool:
        if self.stop_at is not None and not self.stop_acked:
            return False
        return self.stop_acked or all(("a%d" % k) in self.acked for k in range(1, self.count + 1))

    def ready(self) -> bool:
        return bool(self.inbox or self.due)

    def step(self) -> str:
        if self.inbox:
            packet = self.inbox.popleft()
            if packet["op"] == "chunk":
                return self._chunk(packet)
            key = packet["key"]
            self.acked.setdefault(key, packet["status"])
            if key == "stop":
                self.stop_acked = True
            return "c:ack:%s:%s" % (key, packet["status"])
        key = self.due.popleft()
        if key in self.acked or (self.stop_acked and key != "stop"):
            return "c:skip:" + key
        self.sim.wire.send("daemon", dict(self.frames[key]))
        self.sim.timer(self.sim.clock.now + RTO, self._due, key)
        return "c:send:" + key

    def _publish(self, k, idx, n) -> None:
        self.published.setdefault(k, []).append(idx)
        self.sim.event("publish", k, idx, n)

    def _chunk(self, packet) -> str:
        k, idx, n = packet["k"], packet["idx"], packet["n"]
        if self.sim.recipe.defect == "chunk_reorder":
            self._publish(k, idx, n)                     # the defect: arrival order, duplicates kept
            return "c:chunk:%d:%d" % (k, idx)
        nxt = self.next_chunk.get(k, 0)
        held = self.buffer.setdefault(k, {})
        if idx < nxt or idx in held:
            return "c:chunk-dup:%d:%d" % (k, idx)
        held[idx] = n
        while nxt in held:
            self._publish(k, nxt, held.pop(nxt))
            nxt += 1
        self.next_chunk[k] = nxt
        return "c:chunk:%d:%d" % (k, idx)


# ------------------------------------------------------------------------------------------- wire

class WireActor:
    name = "wire"

    def __init__(self, sim) -> None:
        self.sim = sim

    def _ring(self):
        writer = self.sim.writer
        if writer is None or writer.status in ("dead", "stalled", "zombie"):
            return None
        ring = writer.ring
        return ring if ring.pending() else None

    def ready(self) -> bool:
        return self.sim.wire.busy() or self._ring() is not None

    def step(self) -> str:
        sim, wire = self.sim, self.sim.wire
        ring = self._ring()
        if ring is not None:
            for frame in ring.take():
                k, idx, n = (int(part) for part in frame.decode("ascii").split(":"))
                wire.send("client", {"op": "chunk", "k": k, "idx": idx, "n": n})
            return "w:pump"
        if sim.faults.draw("partition"):
            wire.partition()
            sim.timer(sim.clock.now + 4 + sim.faults.pick("partition", 12), self._heal, None)
            return "w:partition"
        delivery = wire.next_delivery()
        if delivery is None:
            return "w:lost"
        dest, packet = delivery
        if dest == "client":
            sim.client.inbox.append(packet)
            return "w:to-client"
        writer = sim.writer
        if writer is None or writer.status not in ("recovering", "running", "stalled"):
            return "w:daemon-down"
        if is_stop_frame(packet):
            writer.stop_inbox.append(packet)             # the reserved Stop slot: never behind other work
        else:
            writer.inbox.append(packet)
        return "w:to-daemon"

    def _heal(self, _) -> None:
        self.sim.wire.heal()


# ----------------------------------------------------------------------------------------- writer

class Writer:
    def __init__(self, sim, gen: int) -> None:
        self.sim = sim
        self.gen = gen
        self.name = "writer%d" % gen
        self.status = "recovering"
        self.phase = "lease"
        self._sink = None
        self.ring = ChunkRing(gen)
        self.tasks = collections.deque()
        self.inbox = collections.deque()
        self.stop_inbox = collections.deque()
        self.approved = set()
        self.persisting = set()
        self.prepared = set()
        self.tickets = {}
        self.stopped = False
        self.stop_persisted = False
        self.backoff_until = 0

    @property
    def sink(self) -> AuthoritySink:
        """This incarnation's own SurfaceAuthority, made on first use (a crash loses it with the rest)."""
        if self._sink is None:
            self._sink = AuthoritySink(self.sim.clock)
        return self._sink

    # -- scheduling

    def _task_ready(self, task) -> bool:
        if task[0] == "publish":
            return self.ring.can_put()
        if task[0] == "finish":
            return self.ring.pending() == 0
        return True

    def ready(self) -> bool:
        if self.status not in ("recovering", "running", "zombie"):
            return False
        if self.sim.clock.now < self.backoff_until:
            return False
        if self.status == "recovering" or self.stop_inbox:
            return True
        if self.tasks and self._task_ready(self.tasks[0]):
            return True
        return bool(self.inbox)

    def step(self) -> str:
        sim = self.sim
        if self.status != "zombie" and sim.faults.draw("crash"):
            if sim.faults.pick("crash", 3) == 0 and self.status == "running":
                return self._stall()
            return self._crash("crash")
        try:
            if self.status == "recovering":
                return self._recover()
            if self.stop_inbox:
                return self._on_stop()
            if self.tasks and self._task_ready(self.tasks[0]):
                return self._run(self.tasks.popleft())
            return self._on_frame(self.inbox.popleft())
        except Crash as crash:
            return self._crash(str(crash))

    # -- lifecycle

    def _release(self) -> None:
        self.ring.release()

    def _crash(self, why: str) -> str:
        self.status = "dead"
        self._release()
        self.sim.supervisor.notify_crash(self)
        return "%s:crash:%s" % (self.name, why)

    def _stall(self) -> str:
        self.status = "stalled"
        self.sim.timer(self.sim.clock.now + 10 + self.sim.faults.pick("crash", 10), self._wake, None)
        self.sim.supervisor.notify_stall(self)
        return "%s:stall" % self.name

    def _wake(self, _) -> None:
        if self.status == "stalled":
            self.status = "zombie" if self.sim.writer is not self else "running"

    def _fenced(self) -> str:
        self.status = "dead"
        self._release()
        self.sim.event("fenced", self.gen)
        return "%s:fenced" % self.name

    def _retry(self, task, why: str) -> str:
        self.tasks.appendleft(task)
        self.backoff_until = self.sim.clock.now + BACKOFF
        self.sim.timer(self.backoff_until, _noop, None)
        return "%s:%s:%s" % (self.name, task[0], why)

    def _send(self, packet) -> None:
        self.sim.wire.send("client", packet)

    def _write(self, kind, k, command_id=None):
        result = self.sim.durable.write(kind, k, self.gen, command_id)
        if result[0] in ("ok", "dup"):
            self.sim.event("acked", result[1])
        return result

    # -- recovery

    def _recover(self) -> str:
        sim = self.sim
        if self.phase == "lease":
            result = self._write("lease", -1)
            if result[0] in ("busy", "enospc"):
                self.backoff_until = sim.clock.now + BACKOFF
                sim.timer(self.backoff_until, _noop, None)
                return "%s:lease:%s" % (self.name, result[0])
            if result[0] == "fenced":
                return self._fenced()
            self.phase = "scan"
            return "%s:lease" % self.name
        scan = sim.durable.scan()
        sim.event("recovered", tuple(g for g, _, _, _ in scan.accepted), tuple(scan.rejected))
        kinds = collections.defaultdict(set)
        for _, kind, k, _ in scan.accepted:
            kinds[kind].add(k)
        if kinds["stop"]:
            self.sink.stop()
            self.stopped = self.stop_persisted = True
        self.approved.update(kinds["approval"])
        claimed = kinds["intent"]
        open_claims = sorted(claimed - kinds["done"] - kinds["unknown"])
        for k in open_claims:
            if sim.recipe.defect == "replay_after_crash":
                self.tasks.append(("prepare", k))        # the defect: a claimed effect runs again
            else:
                self.tasks.append(("unknown", k))
        if sim.recipe.defect != "replay_after_crash":
            self.prepared.update(claimed)
        for k in sorted(kinds["approval"] - claimed):
            self.tasks.append(("prepare", k))
        self.prepared.update(kinds["approval"])
        self.status = "running"
        self.phase = None
        return "%s:recover:%d:%d" % (self.name, len(scan.accepted), len(scan.rejected))

    # -- frames

    def _on_frame(self, frame) -> str:
        k = frame["id"]
        key = "a%d" % k
        if self.stopped:
            self._send({"op": "ack", "key": key, "status": "stopped"})
            return "%s:frame:%d:stopped" % (self.name, k)
        if k in self.approved:
            self._send({"op": "ack", "key": key, "status": "ok"})
            return "%s:frame:%d:reack" % (self.name, k)
        if k in self.persisting:
            return "%s:frame:%d:dup" % (self.name, k)
        self.persisting.add(k)
        persist_first = self.sim.recipe.defect != "lost_approval"
        if not persist_first:
            self.prepared.add(k)
            self.tasks.append(("prepare", k))           # the defect: dispatch is queued ahead of persist
        self.tasks.append(("persist", k))
        return "%s:frame:%d" % (self.name, k)

    def _on_stop(self) -> str:
        self.stop_inbox.popleft()
        if self.stop_persisted:
            self._ack_stop()
            return "%s:stop:reack" % self.name
        if self.stopped:
            return "%s:stop:dup" % self.name
        if self.sim.recipe.defect == "late_stop":
            self._ack_stop()                            # the defect: ACK first, latch later
            self.tasks.append(("latch",))
            return "%s:stop:early-ack" % self.name
        self.sink.stop()
        self.stopped = True
        self.tasks.appendleft(("persist_stop",))
        return "%s:stop:latched" % self.name

    def _ack_stop(self) -> None:
        self.sim.event("ack_stop", self.sink.stop_epoch)
        self._send({"op": "ack", "key": "stop", "status": "ok"})

    # -- tasks

    def _run(self, task) -> str:
        sim = self.sim
        what = task[0]
        name = self.name
        if what == "persist":
            k = task[1]
            result = self._write("approval", k, "dst-approval-%d" % k)
            if result[0] in ("busy", "enospc"):
                return self._retry(task, result[0])
            if result[0] == "fenced":
                return self._fenced()
            self.approved.add(k)
            self.persisting.discard(k)
            if sim.faults.draw("crash"):
                raise Crash("after_commit")
            self._send({"op": "ack", "key": "a%d" % k, "status": "ok"})
            if k not in self.prepared:
                self.prepared.add(k)
                self.tasks.append(("prepare", k))
            return "%s:persist:%d" % (name, k)
        if what == "prepare":
            k = task[1]
            status, ticket = self.sink.prepare()
            if status != "READY":
                sim.event("refused", k, status)
                return "%s:prepare:%d:%s" % (name, k, status)
            result = self._write("intent", k)
            if result[0] in ("busy", "enospc"):
                return self._retry(task, result[0])
            if result[0] == "fenced":
                return self._fenced()
            self.tickets[k] = ticket
            self.tasks.appendleft(("commit", k))       # dispatch follows its durable intent directly
            return "%s:prepare:%d" % (name, k)
        if what == "commit":
            k = task[1]
            ticket = self.tickets[k]
            status = self.sink.commit(ticket)
            if status != "COMMITTED":
                sim.event("refused", k, status)
                return "%s:commit:%d:%s" % (name, k, status)
            if sim.world.execute(k, self.gen, self.sink.stop_epoch) == "fenced":
                self.sink.settle(ticket, "FAILED")
                return self._fenced()
            if sim.faults.draw("crash"):
                raise Crash("after_execute")
            self.tasks.appendleft(("publish", k, 0))
            return "%s:commit:%d" % (name, k)
        if what == "publish":
            k, idx = task[1], task[2]
            n = chunks_of(k)
            self.ring.put(b"%d:%d:%d" % (k, idx, n))
            self.tasks.appendleft(("publish", k, idx + 1) if idx + 1 < n else ("finish", k))
            return "%s:publish:%d:%d" % (name, k, idx)
        if what == "finish":
            k = task[1]
            self.ring.confirm()
            result = self._write("done", k)
            if result[0] in ("busy", "enospc"):
                return self._retry(task, result[0])
            if result[0] == "fenced":
                return self._fenced()
            self.sink.settle(self.tickets[k], "SUCCEEDED")
            sim.event("done", k, chunks_of(k))
            return "%s:finish:%d" % (name, k)
        if what == "unknown":
            k = task[1]
            result = self._write("unknown", k)
            if result[0] in ("busy", "enospc"):
                return self._retry(task, result[0])
            if result[0] == "fenced":
                return self._fenced()
            sim.event("unknown", k)
            return "%s:unknown:%d" % (name, k)
        if what == "persist_stop":
            result = self._write("stop", -1)
            if result[0] in ("busy", "enospc"):
                return self._retry(task, result[0])
            if result[0] == "fenced":
                return self._fenced()
            self.stop_persisted = True
            if len(task) == 1:
                self._ack_stop()
            return "%s:persist_stop" % name
        if what == "latch":
            self.sink.stop()
            self.stopped = True
            self.tasks.appendleft(("persist_stop", "quiet"))
            return "%s:latch" % name
        raise AssertionError("unknown task %r" % (task,))


def _noop(_) -> None:
    return None


# ------------------------------------------------------------------------------------- supervisor

class Supervisor:
    name = "supervisor"

    def __init__(self, sim) -> None:
        self.sim = sim
        self.gen = 0
        self.todo = collections.deque([("start", None)])

    def ready(self) -> bool:
        return bool(self.todo)

    def step(self) -> str:
        sim = self.sim
        what, writer = self.todo.popleft()
        if what != "start" and (writer is not sim.writer or writer.status not in ("dead", "stalled")):
            return "s:%s:moot" % what
        self.gen += 1
        sim.durable.grant(self.gen)
        sim.event("grant", self.gen)
        fresh = Writer(sim, self.gen)
        sim.writer = fresh
        sim.writers.append(fresh)
        return "s:%s:%d" % (what, self.gen)

    def notify_crash(self, writer) -> None:
        self.sim.timer(self.sim.clock.now + CRASH_DETECT, self._queue, ("restart", writer))

    def notify_stall(self, writer) -> None:
        self.sim.timer(self.sim.clock.now + LEASE_TTL, self._queue, ("expire", writer))

    def _queue(self, item) -> None:
        self.todo.append(item)


# ------------------------------------------------------------------------------------------ world

class World:
    """The outside effect target. It takes a fencing token (the generation) with every effect."""

    def __init__(self, sim, fencing: bool) -> None:
        self.sim = sim
        self.fencing = fencing
        self.count = {}

    def execute(self, k: int, gen: int, epoch: int) -> str:
        if self.fencing and gen != self.sim.durable.fence:
            self.sim.event("exec_fenced", k, gen)
            return "fenced"
        self.count[k] = self.count.get(k, 0) + 1
        self.sim.event("exec", k, gen, epoch)
        return "ok"


# ----------------------------------------------------------------------------------------- the run

class Sim:
    def __init__(self, recipe: Recipe, store, log_id: str, *, root: SeedStream | None = None,
                 scratch=None) -> None:
        if recipe.defect is not None and recipe.defect not in DEFECTS:
            raise ValueError("unknown defect: %r" % (recipe.defect,))
        self.recipe = recipe
        root = SeedStream(recipe.seed) if root is None else root
        self.sched = root                       # the scheduler draws from the seed's root stream
        self.faults = FaultPlan(root, recipe.families)
        self.clock = SimClock()
        self.scratch = scratch
        self.store = store
        self.durable = StoreDurable(store, log_id, self.faults, fencing=recipe.defect != "stale_lease")
        self.wire = SimWire(self.faults)
        self.world = World(self, fencing=recipe.defect != "stale_lease")
        self.events = []
        self.sub_events = []
        self.step_no = 0
        self._timers = []
        self._timer_seq = 0
        self.writer = None
        self.writers = []
        self.supervisor = Supervisor(self)
        self.wire_actor = WireActor(self)
        self.client = Client(self, root.substream("client"))
        self.verifier = Verifier(self)

    # -- services for the actors

    def timer(self, tick: int, fn, arg) -> None:
        self._timer_seq += 1
        heapq.heappush(self._timers, (max(tick, self.clock.now), self._timer_seq, fn, arg))

    def event(self, kind, *data) -> None:
        self.events.append((kind,) + data)

    def _on_commit(self, batch) -> None:
        log = self.durable.log_id
        for event in batch:
            if event["session_id"] == log:
                self.sub_events.append(event)

    # -- the loop

    def _ready(self) -> list:
        ready = [actor for actor in (self.client, self.wire_actor, self.supervisor) if actor.ready()]
        ready.extend(writer for writer in self.writers if writer.ready())
        return ready

    def _advance(self) -> bool:
        if not self._timers:
            return False
        tick = self._timers[0][0]
        self.clock.now = tick
        while self._timers and self._timers[0][0] == tick:
            _, _, fn, arg = heapq.heappop(self._timers)
            fn(arg)
        return True

    def run(self) -> Outcome:
        recipe = self.recipe
        cap = DEFAULT_MAX_STEPS if recipe.max_steps is None else recipe.max_steps
        trace = hashlib.sha256(b"recursion-dst/trace/v1\n")
        violation = None
        capped = False
        bind_clock(self.clock)
        unsubscribe = self.store.subscribe(self._on_commit)
        try:
            with guard.active(self.scratch):
                while True:
                    ready = self._ready()
                    if not ready:
                        if self._advance():
                            continue
                        break
                    if self.step_no >= cap:
                        capped = True
                        break
                    actor = ready[self.sched.below(len(ready))] if len(ready) > 1 else ready[0]
                    self.step_no += 1
                    try:
                        label = actor.step()
                    except guard.GuardViolation as exc:
                        violation = Violation("guard", self.step_no, str(exc))
                        break
                    trace.update(b"%d %d %s\n" % (self.step_no, self.clock.now, label.encode("ascii")))
                    check_now = True
                    if check_now:
                        violation = self.verifier.check(self.step_no)
                        if violation is not None:
                            break
                if violation is None:
                    violation = self.verifier.check(self.step_no)
                if violation is None and not (capped and recipe.max_steps is not None):
                    violation = self.verifier.final(self.step_no, capped)
        finally:
            unsubscribe()
            bind_clock(None)
            for writer in self.writers:
                writer.ring.release()
        return Outcome(
            seed=recipe.seed, steps=self.step_no, ticks=self.clock.now, trace=trace.hexdigest(),
            injected=tuple(self.faults.injected[f] for f in FAMILIES), violation=violation,
            executed=sum(self.world.count.values()), stopped=self.client.stop_acked,
            generations=self.supervisor.gen,
            stats={"wire": dict(self.wire.stats), "durable": dict(self.durable.stats),
                   "verifier": dict(self.verifier.stats)},
        )
