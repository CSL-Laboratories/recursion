"""Opt-in numeric observations of sessions, and the alarm budget read from them.

An ObservabilityLoop writes only through a PlaneAWriteHandle. It holds no ledger, and a handle that is asked
for one refuses (E_PLANE_CROSSING). With nothing attached it writes to NullTelemetry, which keeps a bounded
number of rows in memory: no file, no thread. The caller that attaches a store keeps it, and closes it.

A field is a whole number under one of the names in FIELDS. Any other name is refused
(E_PLANE_A_PROHIBITED_FIELD) before its value is looked at, and the value is in no error.
"""
from __future__ import annotations

from dataclasses import replace
from fractions import Fraction
import math
import threading
import time
from types import MappingProxyType
from typing import Callable

from recursion_core.events.plane_a_telemetry import (
    E_DWPD_CEILING,
    E_PLANE_A_CONTENT,
    E_PLANE_A_PROHIBITED_FIELD,
    NullTelemetry,
    PlaneAError,
    PlaneATelemetry,
)
from recursion_core.events.split_plane import (
    Jhm3Metrics,
    Jhm3Thresholds,
    PlaneAWriteHandle,
    PlaneBLedger,
    evaluate_jhm3,
    forbid_plane_crossing,
)

ALARM_CEILING_PER_AGENT_HR = 0.12
MAX_WINDOW_HR = 24
BUCKET_MS = 60_000
MAX_INT = 2**53 - 1

# The pa_event.kind of each observation. A stored number never changes its meaning: add new ones at the end.
EVENT_KINDS = MappingProxyType({
    "turn": 1, "steer": 2, "queue": 3, "interrupt": 4, "fork": 5, "cache_hit": 6, "cache_miss": 7, "subagent": 8,
})
# The fields an observation may carry, each with its largest value.
FIELDS = MappingProxyType({"ts_ms": MAX_INT, "dwell_ms": MAX_INT, "latency_us": MAX_INT, "agent_slot": 1023})
_NOTHING_MEASURED = Jhm3Metrics(0, 0, 0, 0, 0, 0, 0, 0.0, (0.0,))


def _whole(value: object, top: int = MAX_INT, low: int = 0) -> int:
    if type(value) is not int or not low <= value <= top:
        raise PlaneAError(E_PLANE_A_CONTENT)
    return value


class ObservabilityLoop:
    """Record session observations as numbers, and hold the alarms of the last day against their budget."""

    def __init__(
        self,
        plane_a: PlaneATelemetry | NullTelemetry | None = None,
        *,
        alarm_ceiling_per_agent_hr: float = ALARM_CEILING_PER_AGENT_HR,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(plane_a, PlaneBLedger):
            forbid_plane_crossing("plane_a", "plane_b")
        if plane_a is not None and not isinstance(plane_a, (PlaneATelemetry, NullTelemetry)):
            raise TypeError("plane_a")
        ceiling = alarm_ceiling_per_agent_hr
        if type(ceiling) not in (int, float) or not math.isfinite(ceiling) or ceiling < 0:
            raise ValueError("alarm_ceiling_per_agent_hr")
        self.alarm_ceiling_per_agent_hr = ceiling
        self._handle = PlaneAWriteHandle(plane_a if plane_a is not None else NullTelemetry())
        self._clock, self._lock = clock, threading.Lock()
        # Held from the count of an alarm to the end of its write, and always taken before _lock. It is the store's
        # own RLock, as the store may call on_diagnostic, which may raise an alarm, while it holds that one: with a
        # second lock here, that alarm and a concurrent one could each wait for the other.
        self._alarm_write_lock = self.telemetry._lock
        self._buckets: dict[tuple[int, int], list[int]] = {}  # (bucket start, class) -> [alarms, escalations]
        self.shed_count = 0

    @property
    def telemetry(self) -> PlaneATelemetry | NullTelemetry:
        return self._handle._telemetry

    def append_entry(self, *args, **kwargs):
        """Refused: an observation is no ledger entry."""
        return self._handle.append_entry(*args, **kwargs)

    write_ledger = append_entry

    def _now_ms(self) -> int:
        return int(self._clock() * 1000)

    def _record(self, table: str, **fields: int) -> bool:
        try:
            self._handle.record(table, **fields)
        except PlaneAError as err:
            if err.code != E_DWPD_CEILING:
                raise
            with self._lock:
                self.shed_count += 1
            return False
        return True

    def observe(self, kind: str, **fields: int) -> bool:
        """Record one observation. False when the store's daily write budget is spent and the row was shed."""
        if type(kind) is not str or kind not in EVENT_KINDS:
            raise ValueError("kind")
        if not fields.keys() <= FIELDS.keys():
            raise PlaneAError(E_PLANE_A_PROHIBITED_FIELD)
        for name, value in fields.items():
            _whole(value, FIELDS[name])
        return self._record("pa_event", **{"ts_ms": self._now_ms(), **fields, "kind": EVENT_KINDS[kind]})

    def record_alarm(self, *, agents_active: int, alarms: int = 1, escalations: int = 0, alarm_class: int = 1) -> bool:
        """Count alarms raised now. They count against the budget also when the row itself is shed."""
        for value in (agents_active, alarms, escalations):
            _whole(value)
        _whole(alarm_class, 32, 1)
        now = self._now_ms()
        start = now - now % BUCKET_MS
        with self._alarm_write_lock:
            with self._lock:
                oldest = now - MAX_WINDOW_HR * 3_600_000 - BUCKET_MS
                if (start, alarm_class) not in self._buckets:
                    for key in [key for key in self._buckets if key[0] < oldest]:
                        del self._buckets[key]
                counts = self._buckets.setdefault((start, alarm_class), [0, 0])
                counts[0] += alarms
                counts[1] += escalations
                total, escalated = counts
            # The row of a bucket is replaced by each later one, so it carries the bucket's running total, and the
            # rows are written in the order of their totals.
            return self._record("pa_alarm_counter", bucket_start_ms=start, alarm_class=alarm_class, alarms=total,
                                escalations=escalated, agents_active=agents_active)

    def alarm_budget_status(
        self,
        window_hr: float,
        agents_active: int,
        *,
        metrics: Jhm3Metrics | None = None,
        thresholds: Jhm3Thresholds | None = None,
    ) -> dict[str, object]:
        """Hold the alarms of the last window_hr hours against the ceiling per agent-hour.

        A minute that is only partly inside the window counts whole, so the rate is never understated. Alarms
        from before this process started are not in it. jhm3 is split_plane.evaluate_jhm3 over metrics with the
        alarm and escalation rates measured here; without thresholds it answers that it is not configured, and
        does not pass. Which agent escalated is not recorded: the whole rate is held against one agent.
        """
        if type(window_hr) not in (int, float) or not 0 < window_hr <= MAX_WINDOW_HR:
            raise ValueError("window_hr")
        if type(agents_active) is not int or not 1 <= agents_active <= MAX_INT:
            raise ValueError("agents_active")
        now = self._now_ms()
        since = now - window_hr * 3_600_000
        with self._lock:
            inside = [counts for (start, _class), counts in self._buckets.items() if since < start + BUCKET_MS
                      and start <= now]
            alarms, escalations = (sum(counts[i] for counts in inside) for i in (0, 1))
        hours = Fraction(str(window_hr))
        rate = Fraction(alarms) / (hours * agents_active)
        verdict = evaluate_jhm3(
            replace(metrics if metrics is not None else _NOTHING_MEASURED,
                    operator_alarms_per_hr=float(alarms / hours),
                    agent_escalations_per_hr=(float(escalations / hours),), agents_active=agents_active),
            thresholds if thresholds is not None else Jhm3Thresholds(),
        )
        return {
            "window_hr": window_hr, "agents_active": agents_active, "alarms": alarms, "escalations": escalations,
            "rate_per_agent_hr": float(rate), "ceiling_per_agent_hr": self.alarm_ceiling_per_agent_hr,
            "breached": rate > Fraction(str(self.alarm_ceiling_per_agent_hr)),
            "jhm3": {"f1": verdict.f1, "f2": verdict.f2, "f3": verdict.f3, "passed": verdict.passed,
                     "reasons": verdict.reasons},
        }
