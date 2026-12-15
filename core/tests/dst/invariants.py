"""The invariants, checked after every step; the first step that breaks one is the one reported.

The verifier never trusts the daemon's own bookkeeping. It reads the live store itself (``read()``
on the run's log, and the store's subscriber feed as a second view), decodes the groups with its
own code (not the recovery scan's), and walks the run's event list for what the actors did.

``approval_before_dispatch`` an effect runs only after an intact approval group for it is durable.
``stop_epoch``               an effect runs only while its authority's Stop epoch is still zero.
``stop_barrier``             the Stop ACK is issued only once the authority's epoch is latched,
                             the Stop is durable, and no effect runs after a Stop ACK.
``torn_group``               recovery never accepts a group that is not intact.
``lost_write``               recovery never drops an intact group, nor one the writer was told
                             was committed.
``contiguous_seq``           the log's seq is 1, 2, 3, ... in ``read()`` and in the subscriber feed.
``execution_unique``         no effect runs twice.
``lease_fencing``            every durable record and every effect carries the current
                             generation, and generations only rise.
``ordered_chunks``           the user sees each effect's chunks 0, 1, ..., n-1, once each.
``liveness`` (end of a run)  the client finished, the writer is idle, and every completed
                             effect's chunks were all published.
"""

from __future__ import annotations

import hashlib


def _digest(g, kind, k, gen, bodies) -> str:
    text = "%d|%s|%d|%d|%s" % (g, kind, k, gen, "|".join(bodies))
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:16]


class Verifier:
    def __init__(self, sim) -> None:
        from .sim import Violation
        self._violation = Violation
        self.sim = sim
        self.seen_events = 0
        self.seen_writes = -1
        self.last_seq = 0
        self.seen_sub = 0
        self.groups = {}
        self.intact = set()
        self.approved = set()
        self.durable_stops = set()
        self.gen = 0
        self.exec_count = {}
        self.stop_acked = False
        self.next_chunk = {}
        self.acked = set()
        self.done = {}
        self.stats = {"checks": 0, "torn_seen": 0, "rejected": 0, "recoveries": 0, "fenced": 0}

    def _v(self, code, step, detail):
        return self._violation(code, step, detail)

    # -- the durable log, read independently

    def _group_intact(self, parts) -> bool:
        first = parts[0]
        n = first["n"]
        if len(parts) != n:
            return False
        for i, part in enumerate(parts):
            if part["i"] != i or part["g"] != first["g"] or part["n"] != n or part["h"] != first["h"] \
                    or part["kind"] != first["kind"] or part["k"] != first["k"] or part["gen"] != first["gen"]:
                return False
        return _digest(first["g"], first["kind"], first["k"], first["gen"], [p["body"] for p in parts]) == first["h"]

    def _rows(self, step):
        sim = self.sim
        durable = sim.durable
        subs = sim.sub_events
        if durable.writes == self.seen_writes and len(subs) == self.seen_sub:
            return None
        self.seen_writes = durable.writes
        # View one: the store's own read() of the log's seq column.
        for (seq,) in sim.store.read("SELECT seq FROM event_log WHERE log_id = ? AND seq > ? ORDER BY seq",
                                     (durable.log_id, self.last_seq)):
            if seq != self.last_seq + 1:
                return self._v("contiguous_seq", step, "read view: seq %d after %d" % (seq, self.last_seq))
            self.last_seq = seq
        # View two: the subscriber feed, the committed events themselves, in commit order.
        if len(subs) != self.last_seq:
            return self._v("contiguous_seq", step, "views disagree: read %d, subscriber %d"
                           % (self.last_seq, len(subs)))
        for index in range(self.seen_sub, len(subs)):
            event = subs[index]
            if event["seq"] != index + 1:
                return self._v("contiguous_seq", step, "subscriber view: seq %r at %d" % (event["seq"], index + 1))
            self.seen_sub = index + 1
            payload = event["payload"]
            if payload["gen"] != self.gen:
                return self._v("lease_fencing", step, "record of generation %d while %d holds the lease"
                               % (payload["gen"], self.gen))
            g = payload["g"]
            parts = self.groups.setdefault(g, [])
            parts.append(payload)
            if len(parts) == payload["n"] and self._group_intact(parts):
                self.intact.add(g)
                if payload["kind"] == "approval":
                    self.approved.add(payload["k"])
                elif payload["kind"] == "stop":
                    self.durable_stops.add(g)
        return None

    # -- what the actors did

    def _event(self, step, event):
        kind = event[0]
        if kind == "exec":
            _, k, gen, epoch = event
            count = self.exec_count.get(k, 0) + 1
            self.exec_count[k] = count
            if count > 1:
                return self._v("execution_unique", step, "effect %d ran %d times" % (k, count))
            if k not in self.approved:
                return self._v("approval_before_dispatch", step, "effect %d ran with no durable approval" % k)
            if epoch != 0:
                return self._v("stop_epoch", step, "effect %d ran at Stop epoch %d" % (k, epoch))
            if self.stop_acked:
                return self._v("stop_barrier", step, "effect %d ran after the Stop ACK" % k)
            if gen != self.gen:
                return self._v("lease_fencing", step, "effect %d ran for generation %d while %d holds the lease"
                               % (k, gen, self.gen))
        elif kind == "grant":
            if event[1] <= self.gen:
                return self._v("lease_fencing", step, "generation %d granted after %d" % (event[1], self.gen))
            self.gen = event[1]
        elif kind == "ack_stop":
            if event[1] == 0:
                return self._v("stop_barrier", step, "Stop ACK issued before the epoch latched")
            if not self.durable_stops:
                return self._v("stop_barrier", step, "Stop ACK issued before durable Stop persistence")
            self.stop_acked = True
        elif kind == "acked":
            self.acked.add(event[1])
        elif kind == "recovered":
            _, accepted, rejected = event
            self.stats["recoveries"] += 1
            self.stats["rejected"] += len(rejected)
            self.stats["torn_seen"] = sum(1 for g in self.groups if g not in self.intact)
            kept = set(accepted)
            for g in accepted:
                if g not in self.intact:
                    return self._v("torn_group", step, "recovery accepted group %d, which is not intact" % g)
            for g in rejected:
                if g in self.intact:
                    return self._v("lost_write", step, "recovery rejected intact group %d" % g)
            for g in self.intact:
                if g not in kept:
                    return self._v("lost_write", step, "recovery dropped intact group %d" % g)
            for g in self.acked:
                if g not in kept:
                    return self._v("lost_write", step, "recovery dropped acknowledged group %d" % g)
        elif kind == "publish":
            _, k, idx, n = event
            expected = self.next_chunk.get(k, 0)
            if idx != expected or idx >= n:
                return self._v("ordered_chunks", step, "effect %d published chunk %d, expected %d of %d"
                               % (k, idx, expected, n))
            self.next_chunk[k] = expected + 1
        elif kind == "done":
            self.done[event[1]] = event[2]
        elif kind == "fenced":
            self.stats["fenced"] += 1
        return None

    def check(self, step):
        """Every invariant over what changed since the last check; the first violation, or None."""
        self.stats["checks"] += 1
        violation = self._rows(step)
        if violation is not None:
            return violation
        events = self.sim.events
        while self.seen_events < len(events):
            event = events[self.seen_events]
            self.seen_events += 1
            violation = self._event(step, event)
            if violation is not None:
                return violation
        return None

    def final(self, step, capped):
        """At the end of a run with the default cap: it must have ended, and ended done."""
        sim = self.sim
        if capped:
            return self._v("liveness", step, "the run did not end within the step cap")
        if not sim.client.finished():
            return self._v("liveness", step, "the client never got every acknowledgement")
        writer = sim.writer
        if writer is None or writer.status != "running" or writer.tasks or writer.inbox or writer.stop_inbox:
            return self._v("liveness", step, "the writer did not end idle")
        for k, n in self.done.items():
            if self.next_chunk.get(k, 0) != n:
                return self._v("liveness", step, "effect %d completed but %d of %d chunks were published"
                               % (k, self.next_chunk.get(k, 0), n))
        return None
