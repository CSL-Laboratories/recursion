"""The effect barrier: one decision for every effect a session asks to carry out, and a stop that never waits.

A session acts for one principal (``PrincipalKind``). Each effect it asks for is named by its class
(``EffectClass``) and passes through ``SoundgateBarrier.evaluate``, which returns one immutable
``BarrierDecision``: ``ALLOW``, ``HOLD_FOR_APPROVAL``, ``DENY`` or ``STOP_BYPASS``, with a stable reason code and
a sequence number that only grows.

What the barrier holds:

* The mode of a principal is a setting (``SoundgatePolicy``) with a default. A session of a ``REMOTE``, ``VOICE``
  or ``CONNECTOR`` principal starts under ``SESSION_HOLD``: every effect, a read included, is held for approval
  until an operator releases the hold. ``LOCAL_READONLY``, ``LOCAL_INTERACTIVE`` and ``PLUGIN`` are ``PER_CALL``:
  a read is allowed at once and every other effect is held for its own approval. An operator may set another
  mode for any principal; the policy refuses a table that is not complete and well typed.
* A principal the policy does not name, or an effect class that is not one of ours, is denied. A
  ``LOCAL_READONLY`` session is denied every effect that is not a read, approved or not.
* An effect that may run (``ALLOW``) or that opens a pending approval (``HOLD_FOR_APPROVAL``) is returned only
  after the audit sink has taken its record. If the sink raises, does not answer within the policy's timeout,
  or has too many records waiting, the effect is denied: an unrecorded effect never runs. A read allowed
  directly and every denial are recorded without waiting, since waiting could not make them safer. An override
  that names a record the sink was already handed is queued even past the backlog bound, so the record never
  shows an effect allowed that its caller was denied.
* ``EMERGENCY_STOP`` (or ``request_emergency_stop``) never waits on the sink. It sets the session's stop latch
  at once, wakes every caller still waiting on the sink (each of them is then denied), and leaves a stop marker
  that stays pending until the sink takes it. A marker the sink refused is offered again, once ahead of each
  later record and once more when the barrier retires: a sink that recovers takes it, and one that never does
  is not called in a loop. After the latch every other effect is denied. A stop asked for while as many markers
  as the backlog may hold are still pending is answered and numbered like any other, and counted as dropped: the
  latch is set and those markers say so, so repeated stops never grow the barrier without end.
* The sink is called on the barrier's own audit thread, in sequence order (a refused stop marker offered again
  aside), with no lock of the barrier held. A sink may call ``snapshot`` or ``request_emergency_stop`` without
  deadlock; a sink that calls ``evaluate`` or ``release_session_hold`` is answered at once with a denial, a read
  included, since it would otherwise wait on itself. That answer is numbered but not handed back to the sink,
  which would otherwise feed itself.
* A release of the session hold that does not take effect (the sink failed or did not answer, or the stop latch
  was set or the barrier retired while it waited) is followed by an override that names it, so the record of a
  release is never left standing for a hold that was kept.
* ``retire`` names every effect and every release still waiting on the sink in an override, queued ahead of
  the audit thread's end marker, and wakes each of their callers, who is then denied: nothing is allowed once
  the barrier retired. Nothing is queued behind that marker, where no thread would take it: a decision or a
  stop asked for afterwards is answered at once, numbered and counted as dropped, and leaves no pending record
  or stop marker. A second ``retire`` adds nothing.

Standard library only. Nothing is sent anywhere but to the sink the caller hands in.
"""

from __future__ import annotations

import enum
import itertools
import queue
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

__all__ = [
    "DEFAULT_AUDIT_TIMEOUT_S", "DEFAULT_MAX_PENDING_AUDIT", "MAX_AUDIT_TIMEOUT_S", "AuditRecord", "BarrierDecision",
    "BarrierMode", "BarrierSnapshot", "EffectClass", "PrincipalKind", "Reason", "SoundgateBarrier",
    "SoundgateConfigError", "SoundgatePolicy", "Verdict",
]

DEFAULT_AUDIT_TIMEOUT_S = 2.0      # how long an effect that may run waits for the sink to take its record
MAX_AUDIT_TIMEOUT_S = 60.0         # the longest wait a policy may set
DEFAULT_MAX_PENDING_AUDIT = 1024   # records handed to the sink and not yet taken; past this a waiting effect is denied


class PrincipalKind(enum.Enum):
    LOCAL_READONLY = "local_readonly"
    LOCAL_INTERACTIVE = "local_interactive"
    REMOTE = "remote"
    VOICE = "voice"
    CONNECTOR = "connector"
    PLUGIN = "plugin"


class EffectClass(enum.Enum):
    READ_ONLY = "read_only"
    WORKSPACE_WRITE = "workspace_write"
    PROCESS_EXEC = "process_exec"
    NETWORK_EGRESS = "network_egress"
    CREDENTIAL_ACCESS = "credential_access"
    EXTERNAL_SIDE_EFFECT = "external_side_effect"
    EMERGENCY_STOP = "emergency_stop"


class BarrierMode(enum.Enum):
    PER_CALL = "per_call"
    SESSION_HOLD = "session_hold"


class Verdict(enum.Enum):
    ALLOW = "allow"
    HOLD_FOR_APPROVAL = "hold_for_approval"
    DENY = "deny"
    STOP_BYPASS = "stop_bypass"


class Reason(enum.Enum):
    READ_DIRECT = "read_direct"
    APPROVED = "approved"
    AUTO_ALLOW = "auto_allow"
    PER_CALL_APPROVAL = "per_call_approval"
    SESSION_HOLD = "session_hold"
    UNKNOWN_PRINCIPAL = "unknown_principal"
    UNKNOWN_EFFECT = "unknown_effect"
    READ_ONLY_PRINCIPAL = "read_only_principal"
    STOPPED = "stopped"
    RETIRED = "retired"
    AUDIT_FAILED = "audit_failed"
    AUDIT_TIMEOUT = "audit_timeout"
    AUDIT_BACKLOG = "audit_backlog"
    AUDIT_REENTRY = "audit_reentry"
    EMERGENCY_STOP = "emergency_stop"
    HOLD_RELEASED = "hold_released"


class SoundgateConfigError(ValueError):
    """A policy that is not complete and well typed. The barrier is never built from one."""


_DEFAULT_MODES = (
    (PrincipalKind.LOCAL_READONLY, BarrierMode.PER_CALL),
    (PrincipalKind.LOCAL_INTERACTIVE, BarrierMode.PER_CALL),
    (PrincipalKind.REMOTE, BarrierMode.SESSION_HOLD),
    (PrincipalKind.VOICE, BarrierMode.SESSION_HOLD),
    (PrincipalKind.CONNECTOR, BarrierMode.SESSION_HOLD),
    (PrincipalKind.PLUGIN, BarrierMode.PER_CALL),
)


def _timeout_ok(value: object) -> bool:
    return (type(value) is int or type(value) is float) and 0 < value <= MAX_AUDIT_TIMEOUT_S


@dataclass(frozen=True, slots=True)
class SoundgatePolicy:
    """The barrier's settings, each with a default. ``modes`` names every principal exactly once.

    ``auto_allow`` lists (principal, effect) pairs an operator lets run under ``PER_CALL`` without a per-call
    approval; it never applies under ``SESSION_HOLD``, to ``EMERGENCY_STOP``, or to a ``LOCAL_READONLY``
    principal's non-read effect.
    """

    modes: object = _DEFAULT_MODES
    auto_allow: object = frozenset()
    audit_timeout_s: float = DEFAULT_AUDIT_TIMEOUT_S
    max_pending_audit: int = DEFAULT_MAX_PENDING_AUDIT
    _by_principal: Mapping = field(init=False, repr=False, compare=False, hash=False, default=None)

    def __post_init__(self) -> None:
        pairs = tuple(self.modes.items()) if isinstance(self.modes, Mapping) else self.modes
        if type(pairs) is not tuple or any(type(pair) is not tuple or len(pair) != 2 for pair in pairs):
            raise SoundgateConfigError("modes: a mapping or a tuple of (principal, mode) pairs")
        by_principal: dict = {}
        for principal, mode in pairs:
            if type(principal) is not PrincipalKind or type(mode) is not BarrierMode:
                raise SoundgateConfigError("modes: a principal or a mode is not one of ours")
            if principal in by_principal:
                raise SoundgateConfigError(f"modes: {principal.value} is named twice")
            by_principal[principal] = mode
        if set(by_principal) != set(PrincipalKind):
            raise SoundgateConfigError("modes: every principal must be named")
        kind = type(self.auto_allow)  # compared by identity: a metaclass may define ``==``
        if not (kind is frozenset or kind is set or kind is tuple or kind is list):
            raise SoundgateConfigError("auto_allow: a set of (principal, effect) pairs")
        items = tuple(self.auto_allow)  # every element is checked before any is hashed
        for pair in items:
            if type(pair) is not tuple or len(pair) != 2:
                raise SoundgateConfigError("auto_allow: a set of (principal, effect) pairs")
            principal, effect = pair
            if type(principal) is not PrincipalKind or type(effect) is not EffectClass:
                raise SoundgateConfigError("auto_allow: a principal or an effect is not one of ours")
            if effect is EffectClass.EMERGENCY_STOP:
                raise SoundgateConfigError("auto_allow: a stop is never mediated")
            if principal is PrincipalKind.LOCAL_READONLY and effect is not EffectClass.READ_ONLY:
                raise SoundgateConfigError("auto_allow: a read-only principal only reads")
        allowed = frozenset(items)
        if not _timeout_ok(self.audit_timeout_s):
            raise SoundgateConfigError(f"audit_timeout_s: a number of seconds in (0, {MAX_AUDIT_TIMEOUT_S:g}]")
        if type(self.max_pending_audit) is not int or not 1 <= self.max_pending_audit <= 1_000_000:
            raise SoundgateConfigError("max_pending_audit: a whole number in [1, 1000000]")
        object.__setattr__(self, "modes", tuple(sorted(by_principal.items(), key=lambda pair: pair[0].value)))
        object.__setattr__(self, "auto_allow", allowed)
        object.__setattr__(self, "_by_principal", MappingProxyType(by_principal))

    def mode_for(self, principal: object) -> BarrierMode | None:
        """The mode of ``principal``, or None for a principal that is not one of ours."""
        return self._by_principal.get(principal) if type(principal) is PrincipalKind else None

    def with_mode(self, principal: PrincipalKind, mode: BarrierMode) -> SoundgatePolicy:
        """A copy of this policy with ``principal`` under ``mode``; validated like any other."""
        if type(principal) is not PrincipalKind:  # checked before it is hashed: an equal key would keep ours
            raise SoundgateConfigError("modes: a principal or a mode is not one of ours")
        modes = dict(self._by_principal)
        modes[principal] = mode
        return SoundgatePolicy(modes=modes, auto_allow=self.auto_allow, audit_timeout_s=self.audit_timeout_s,
                               max_pending_audit=self.max_pending_audit)


@dataclass(frozen=True, slots=True)
class BarrierDecision:
    verdict: Verdict
    reason: Reason
    seq: int
    principal: object
    effect: object
    mode: BarrierMode | None


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """What the sink is handed. ``kind`` is ``decision``, ``stop``, ``override`` or ``release``; an override
    names in ``refers_to`` the decision it replaced after the sink failed, the stop latch was set or the
    barrier retired, or the release that did not take effect."""

    seq: int
    kind: str
    verdict: Verdict
    reason: Reason
    principal: object
    effect: object
    refers_to: int | None
    monotonic_ns: int


@dataclass(frozen=True, slots=True)
class BarrierSnapshot:
    """``dropped`` counts numbered records never handed to the sink: past the backlog bound (a stop past that many
    pending stop markers included), a sink's own call, or a record made after the barrier retired.
    ``audit_failures`` counts every call the sink refused, a stop marker offered again included; ``delivered``
    counts every record it took, each once."""

    stopped: bool
    retired: bool
    session_held: bool
    mode: BarrierMode | None
    last_seq: int
    pending_audit: int
    pending_stop_markers: tuple
    delivered: int
    audit_failures: int
    dropped: int


class _Ticket:
    __slots__ = ("record", "done", "ok", "override")

    def __init__(self, record: AuditRecord) -> None:
        self.record = record
        self.done = threading.Event()
        self.ok = False
        self.override: int | None = None  # at most one denial can supersede this record


_RETIRE = object()


class SoundgateBarrier:
    """The barrier of one session. ``sink`` takes one ``AuditRecord`` per call, on the barrier's audit thread."""

    def __init__(self, principal: object, sink: Callable[[AuditRecord], object],
                 policy: SoundgatePolicy | None = None) -> None:
        if policy is None:
            policy = SoundgatePolicy()
        if type(policy) is not SoundgatePolicy:
            raise SoundgateConfigError("policy: a SoundgatePolicy")
        if not callable(sink):
            raise SoundgateConfigError("sink: a callable that takes an AuditRecord")
        self._principal = principal
        self._policy = policy
        self._sink = sink
        self._mode = policy.mode_for(principal)
        self._lock = threading.RLock()
        self._seq = itertools.count(1)
        self._last_seq = 0
        self._held = self._mode is BarrierMode.SESSION_HOLD
        self._stopped = False
        self._retired = False
        self._waiting: set = set()
        self._releasing: _Ticket | None = None
        self._pending = 0
        self._stop_markers: dict = {}
        self._delivered = 0
        self._failures = 0
        self._dropped = 0
        self._queue: queue.SimpleQueue = queue.SimpleQueue()
        self._worker = threading.Thread(target=self._drain, name="soundgate-audit", daemon=True)
        try:
            self._worker.start()
        except BaseException:
            # start() can be interrupted after the thread has begun waiting.
            self._queue.put(_RETIRE)
            if self._worker.ident is not None:
                self._worker.join()
            raise

    # ----------------------------------------------------------------------------------- the audit thread

    def _drain(self) -> None:
        refused: list = []  # stop markers the sink refused, in sequence order
        last_seq = 0
        while True:
            ticket = self._queue.get()
            if ticket is not _RETIRE and ticket.record.seq == last_seq:
                continue  # an interrupted put was retried under the same lock
            # Each refused marker is offered again once ahead of every record taken and once at the end marker:
            # a sink that recovers takes it, and one that never does costs one call per record, never a loop.
            refused = [record for record in refused if not self._deliver(record, queued=False)]
            if ticket is _RETIRE:
                return
            last_seq = ticket.record.seq
            ok = self._deliver(ticket.record, queued=True)
            if not ok and ticket.record.kind == "stop":
                refused.append(ticket.record)
            ticket.ok = ok
            ticket.done.set()

    def _deliver(self, record: AuditRecord, *, queued: bool) -> bool:
        """Hand one record to the sink with no lock held and count the outcome. A stop marker offered again
        (``queued`` False) gave up its place in the backlog when the sink first refused it."""
        try:
            self._sink(record)
            ok = True
        except BaseException:  # a failing sink is a refusal, never a crash of the barrier
            ok = False
        with self._lock:
            if queued:
                self._pending -= 1
            if ok:
                self._delivered += 1
                self._stop_markers.pop(record.seq, None)
            else:
                self._failures += 1
        return ok

    def _new_ticket(self, kind: str, verdict: Verdict, reason: Reason, effect: object,
                    refers_to: int | None = None) -> _Ticket:
        seq = next(self._seq)
        self._last_seq = seq
        return _Ticket(AuditRecord(seq, kind, verdict, reason, self._principal, effect, refers_to, time.monotonic_ns()))

    def _enqueue(self, ticket: _Ticket, *, replaces: _Ticket | None = None) -> None:
        pending = self._pending + 1

        def publish():
            self._pending = pending
            if replaces is not None:
                replaces.override = ticket.record.seq
            if ticket.record.kind == "stop":
                self._stop_markers[ticket.record.seq] = ticket.record
            self._queue.put(ticket)

        try:
            publish()
        except BaseException:
            # The put may have succeeded. No other writer or delivery accounting can
            # interleave under _lock, so retry the same sequence and count it once.
            publish()
            raise

    def _record(self, kind: str, verdict: Verdict, reason: Reason, effect: object, *,
                keep: bool = False, quiet: bool = False) -> _Ticket:
        """Number a record and hand it to the audit thread. Call with the lock held: the number and the place
        in the queue are taken together, so the sink sees the numbers in order. Never blocks. Once the barrier
        retired nothing is queued: the audit thread stops at its end marker and would never take it."""
        ticket = self._new_ticket(kind, verdict, reason, effect)
        if quiet or self._retired or (self._pending >= self._policy.max_pending_audit and not keep):
            self._dropped += 1
        else:
            self._enqueue(ticket)
        return ticket

    def _decide(self, verdict: Verdict, reason: Reason, effect: object) -> BarrierDecision:
        ticket = self._record("decision", verdict, reason, effect,
                              quiet=threading.get_ident() == self._worker.ident)  # the sink is not fed its own call
        return BarrierDecision(verdict, reason, ticket.record.seq, self._principal, effect, self._mode)

    def _override(self, ticket: _Ticket, reason: Reason) -> int:
        """Called under the lock, including during retirement and interrupted finalization."""
        if ticket.override is not None:
            return ticket.override
        denial = self._new_ticket("override", Verdict.DENY, reason, ticket.record.effect, ticket.record.seq)
        self._enqueue(denial, replaces=ticket)
        return denial.record.seq

    def _interrupted(self, ticket: _Ticket) -> None:
        with self._lock:
            if ticket.record.kind == "release":
                self._held = True
            if self._releasing is ticket:
                self._releasing = None
            self._waiting.discard(ticket)
            if not self._retired:
                self._override(ticket, Reason.STOPPED if self._stopped else Reason.AUDIT_FAILED)

    # ----------------------------------------------------------------------------------------- the spine

    def evaluate(self, effect: object, *, approved: bool = False) -> BarrierDecision:
        """The decision on one effect. ``approved`` is True only when this exact call was approved."""
        if effect is EffectClass.EMERGENCY_STOP:
            return self.request_emergency_stop()
        on_worker = threading.get_ident() == self._worker.ident
        ticket = None
        try:
            with self._lock:
                if self._stopped:
                    return self._decide(Verdict.DENY, Reason.STOPPED, effect)
                if self._retired:
                    return self._decide(Verdict.DENY, Reason.RETIRED, effect)
                if on_worker:
                    return self._decide(Verdict.DENY, Reason.AUDIT_REENTRY, effect)
                if self._mode is None:
                    return self._decide(Verdict.DENY, Reason.UNKNOWN_PRINCIPAL, effect)
                if type(effect) is not EffectClass:
                    return self._decide(Verdict.DENY, Reason.UNKNOWN_EFFECT, effect)
                reads = effect is EffectClass.READ_ONLY
                if self._principal is PrincipalKind.LOCAL_READONLY and not reads:
                    return self._decide(Verdict.DENY, Reason.READ_ONLY_PRINCIPAL, effect)
                if approved is True:
                    verdict, reason = Verdict.ALLOW, Reason.APPROVED
                elif self._held:
                    verdict, reason = Verdict.HOLD_FOR_APPROVAL, Reason.SESSION_HOLD
                elif reads:
                    return self._decide(Verdict.ALLOW, Reason.READ_DIRECT, effect)
                elif (self._principal, effect) in self._policy.auto_allow:
                    verdict, reason = Verdict.ALLOW, Reason.AUTO_ALLOW
                else:
                    verdict, reason = Verdict.HOLD_FOR_APPROVAL, Reason.PER_CALL_APPROVAL
                if self._pending >= self._policy.max_pending_audit:
                    return self._decide(Verdict.DENY, Reason.AUDIT_BACKLOG, effect)
                ticket = self._new_ticket("decision", verdict, reason, effect)
                self._waiting.add(ticket)
                self._enqueue(ticket)
            taken = ticket.done.wait(self._policy.audit_timeout_s)
            with self._lock:
                self._waiting.discard(ticket)
                seq = ticket.record.seq
                if self._retired or self._stopped or not taken or not ticket.ok:
                    verdict = Verdict.DENY
                    reason = (Reason.RETIRED if self._retired else Reason.STOPPED if self._stopped
                              else Reason.AUDIT_TIMEOUT if not taken else Reason.AUDIT_FAILED)
                    seq = self._override(ticket, reason)
                return BarrierDecision(verdict, reason, seq, self._principal, effect, self._mode)
        except BaseException:
            if ticket is not None:
                self._interrupted(ticket)
            raise

    def request_emergency_stop(self) -> BarrierDecision:
        """Set the stop latch now. Never waits on the sink; the stop marker is delivered when the sink can take it.
        After ``retire`` the stop is still answered and latched, and no marker is left pending."""
        waiting: tuple = ()
        try:
            with self._lock:
                # Keep a sink's first stop, but never feed it another stop in response to its own marker.
                reentry = self._stopped and threading.get_ident() == self._worker.ident
                self._stopped = True
                waiting = tuple(self._waiting)  # each caller takes its own ticket out; until then retire() names it
                ticket = self._record("stop", Verdict.STOP_BYPASS, Reason.EMERGENCY_STOP, EffectClass.EMERGENCY_STOP,
                                      keep=True, quiet=reentry or len(self._stop_markers) >= self._policy.max_pending_audit)
        finally:  # an interrupted stop is latched, so it wakes them as well
            for other in waiting:
                other.done.set()
        return BarrierDecision(Verdict.STOP_BYPASS, Reason.EMERGENCY_STOP, ticket.record.seq, self._principal,
                               EffectClass.EMERGENCY_STOP, self._mode)

    def release_session_hold(self) -> bool:
        """An operator's release of the session hold. True once the sink has taken the record of it. One release
        is in flight at a time; one that does not take effect is followed by an override that names it."""
        if threading.get_ident() == self._worker.ident:
            return False
        ticket = None
        try:
            with self._lock:
                if self._stopped or self._retired or self._mode is None or not self._held:
                    return False
                if self._releasing is not None or self._pending >= self._policy.max_pending_audit:
                    return False
                ticket = self._releasing = self._new_ticket("release", Verdict.ALLOW, Reason.HOLD_RELEASED, None)
                self._enqueue(ticket)
                self._waiting.add(ticket)
            taken = ticket.done.wait(self._policy.audit_timeout_s)
            with self._lock:
                self._waiting.discard(ticket)
                released = not (self._retired or self._stopped) and taken and ticket.ok
                if released:
                    self._held = False
                elif not self._retired:  # retire() already named this release in an override
                    reason = (Reason.STOPPED if self._stopped else Reason.AUDIT_TIMEOUT if not taken
                              else Reason.AUDIT_FAILED)
                    self._override(ticket, reason)
                self._releasing = None
                return released
        except BaseException:
            if ticket is not None:
                self._interrupted(ticket)
            raise

    def snapshot(self) -> BarrierSnapshot:
        with self._lock:
            state = (self._stopped, self._retired, self._held, self._mode, self._last_seq, self._pending,
                     tuple(sorted(self._stop_markers)), self._delivered, self._failures, self._dropped)
        return BarrierSnapshot(*state)

    def _end(self, waiting: tuple) -> None:
        for ticket in waiting:
            self._override(ticket, Reason.RETIRED)
        self._retired = True  # from here on nothing is queued, so nothing waits behind the end marker
        self._queue.put(_RETIRE)

    def retire(self, timeout: float | None = None) -> None:
        """Deny every later effect and let the audit thread finish what it holds. Never blocks past ``timeout``.

        Every effect or release still waiting on the sink is named in an override queued ahead of the end marker,
        and its caller is woken and denied. A second call adds nothing. ``timeout`` is ``None`` or a plain int or
        float (zero or less waits for nothing, and a wait past what the platform can time is the longest it can);
        anything else is a ``TypeError``, and a NaN a ``ValueError``, before anything is changed."""
        if timeout is not None:
            if type(timeout) is not int and type(timeout) is not float:
                raise TypeError("timeout: None or a number of seconds")
            if timeout != timeout:
                raise ValueError("timeout: a NaN is no number of seconds")
            timeout = min(max(0.0, timeout), threading.TIMEOUT_MAX)
        waiting: tuple = ()
        try:
            with self._lock:
                if not self._retired:
                    waiting = tuple(sorted(self._waiting, key=lambda ticket: ticket.record.seq))
                    try:
                        self._end(waiting)
                    except BaseException:  # overrides are idempotent, including after an interrupted put
                        self._end(waiting)
                        raise
        finally:
            for ticket in waiting:
                ticket.done.set()
        if timeout is not None and threading.get_ident() != self._worker.ident:
            self._worker.join(timeout)
