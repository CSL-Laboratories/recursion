"""Compose local telemetry and the ledger without delegating ledger authority."""
from __future__ import annotations

from dataclasses import dataclass
import itertools
import math
import threading
from typing import Sequence

from recursion_core.events.plane_a_telemetry import E_DWPD_CEILING, NullTelemetry, PlaneAError, PlaneATelemetry
from recursion_core.events.plane_b_ledger import PlaneBLedger

E_PLANE_CROSSING = "E_PLANE_CROSSING"
E_JHM3_UNCONFIGURED = "E_JHM3_UNCONFIGURED"
E_JHM3_CANARY_RATE = "E_JHM3_CANARY_RATE"
MAX_CANARY_COUNT = 1_000_000
MAX_CANARY_OUTCOMES = 10_000


class SplitPlaneError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


def forbid_plane_crossing(source_plane: str, target_plane: str) -> None:
    if source_plane == "plane_a" and target_plane == "plane_b":
        raise SplitPlaneError(E_PLANE_CROSSING, "telemetry cannot write the ledger")


class PlaneAWriteHandle:
    __slots__ = ("_telemetry",)

    def __init__(self, telemetry: PlaneATelemetry | NullTelemetry):
        self._telemetry = telemetry

    def record(self, table="pa_event", **fields):
        return self._telemetry.record(table, **fields)

    def append_entry(self, *args, **kwargs):
        forbid_plane_crossing("plane_a", "plane_b")

    write_ledger = append_entry


def _guard(caller):
    if isinstance(caller, (PlaneAWriteHandle, PlaneATelemetry, NullTelemetry)) or caller == "plane_a":
        forbid_plane_crossing("plane_a", "plane_b")


class SplitPlane:
    def __init__(self, plane_a: PlaneATelemetry | NullTelemetry, plane_b: PlaneBLedger):
        self._a, self._b = plane_a, plane_b
        self._lock = threading.Lock()
        self.plane_a_shed_count = 0
        self.last_plane_a_diagnostic = None

    def plane_a_handle(self) -> PlaneAWriteHandle:
        return PlaneAWriteHandle(self._a)

    def record_telemetry(self, table="pa_event", **fields) -> bool:
        try:
            self._a.record(table, **fields)
        except PlaneAError as err:
            if err.code != E_DWPD_CEILING:
                raise
            with self._lock:
                self.plane_a_shed_count += 1
                self.last_plane_a_diagnostic = err.code
            return False
        return True

    def append_ledger(self, dsse_envelope, *, caller=None, created_ms=None):
        _guard(caller)
        return self._b.append_entry(dsse_envelope, created_ms=created_ms)

    def close_ledger_seal(self, signers, *, caller=None):
        _guard(caller)
        return self._b.close_batch_seal(signers)


@dataclass(frozen=True)
class Jhm3Thresholds:
    s_min: float | None = None
    r_max: float | None = None
    aor_min: float | None = None
    survival_horizon_s: float | None = None
    alpha_aor: float = 0.05


@dataclass(frozen=True)
class Jhm3Metrics:
    merged_changes: int
    surviving_changes: int
    changed_lines: int
    rework_lines: int
    reviewed: int
    injected: int
    detected: int
    operator_alarms_per_hr: float
    agent_escalations_per_hr: tuple[float, ...]
    agents_active: int | None = None
    canary_outcomes: tuple[int, ...] | None = None


@dataclass(frozen=True)
class Jhm3Result:
    f1: bool
    f2: bool
    f3: bool
    passed: bool
    reasons: tuple[str, ...]


def _mixture_crosses(m, k, n, log_threshold):
    # Substitute p=m+(1-m)u, expand (1+odds*u)^k and integrate
    # u^j (1-u)^(n-k) exactly. Positive terms avoid cancellation.
    log_t = log_total = -math.log(n - k + 1)
    log_odds = math.log1p(-m) - math.log(m)
    for j in range(k):
        step = math.log(k - j) + log_odds - math.log(n - k + j + 2)
        log_t += step
        if log_t > log_total:
            log_total = log_t + math.log1p(math.exp(log_total - log_t))
        else:
            delta = log_t - log_total
            if step < 0.0 and delta < -55.0:
                break  # Successive ratios decrease, so the remaining terms are negligible.
            log_total += math.log1p(math.exp(delta))
        if log_total >= log_threshold + 1e-12:
            return True
    return False


def _ordered_crosses(m, outcomes, log_threshold):
    log_capital = correction = 0.0
    hits = 0
    for n, x in enumerate(outcomes):
        mean = hits / n if n else 0.5
        variance = mean * (1 - mean) if n >= 2 else 0.25
        diff = mean - m
        if diff > 0:
            bet = min(diff / (variance + diff * diff), 0.5 / m)
            # Compensate rounding at each prefix, including long runs of equal bets.
            increment = math.log1p(bet * (x - m)) - correction
            updated = log_capital + increment
            correction = (updated - log_capital) - increment
            log_capital = updated
            if log_capital >= log_threshold + 1e-12:
                return True
        hits += x
    return False


def anytime_bernoulli_lcb(detected: int, injected: int, *, alpha: float = 0.05,
                          outcomes: Sequence[int] | None = None) -> float:
    if (type(detected) is not int or type(injected) is not int
            or not 0 <= detected <= injected <= MAX_CANARY_COUNT or not 0 < alpha < 1):
        raise ValueError("invalid canary counts or alpha")
    if outcomes is not None:
        if hasattr(outcomes, "__len__") and (len(outcomes) > MAX_CANARY_OUTCOMES or len(outcomes) != injected):
            raise ValueError("canary outcomes disagree with counts")
        bounded = tuple(itertools.islice(outcomes, MAX_CANARY_OUTCOMES + 1))
        if (len(bounded) > MAX_CANARY_OUTCOMES or len(bounded) != injected
                or any(x not in (0, 1) for x in bounded) or sum(bounded) != detected):
            raise ValueError("canary outcomes disagree with counts")
        outcomes = bounded
    if not detected:
        return 0.0
    log_threshold = -math.log(alpha)
    lo, hi = 0.0, 1.0
    for _ in range(53):
        m = (lo + hi) / 2
        if outcomes is not None:
            crossed = _ordered_crosses(m, outcomes, log_threshold)
        elif detected == injected and injected <= 256:
            # All successes give sum(m**-j, j=0..n)/(n+1). Compare exactly
            # without a log margin while the integer powers fit in 14 Kbits.
            a, b = m.as_integer_ratio()
            p, q = alpha.as_integer_ratio()
            n = injected
            crossed = p * (b ** (n + 1) - a ** (n + 1)) > q * (n + 1) * (b - a) * a ** n
        else:
            crossed = _mixture_crosses(m, detected, injected, log_threshold)
        if crossed:
            lo = m
        else:
            hi = m
    # Round the reported endpoint inward as well. Decimal alpha values
    # such as 0.05 can round upward on conversion to binary64.
    return math.nextafter(lo, 0.0)


def evaluate_jhm3_with_lcb(metrics: Jhm3Metrics, thresholds: Jhm3Thresholds) -> tuple[Jhm3Result, float | None]:
    m, t = metrics, thresholds
    config = (t.s_min, t.r_max, t.aor_min, t.survival_horizon_s)
    if any(x is None or not math.isfinite(x) for x in config) or not 0 < t.alpha_aor < 1:
        return Jhm3Result(False, False, False, False, (E_JHM3_UNCONFIGURED,)), None
    reasons = []
    changes = (m.merged_changes, m.surviving_changes, m.changed_lines, m.rework_lines)
    f1 = (all(type(x) is int for x in changes)
          and m.merged_changes > 0 and m.changed_lines > 0 and 0 <= m.surviving_changes <= m.merged_changes
          and m.surviving_changes / m.merged_changes >= t.s_min
          and 0 <= m.rework_lines / m.changed_lines <= t.r_max)
    if not f1:
        reasons.append("F1")
    rate_ok = (type(m.reviewed) is int and type(m.injected) is int
               and m.reviewed > 0 and 0.02 <= m.injected / m.reviewed <= 0.04)
    if not rate_ok:
        reasons.append(E_JHM3_CANARY_RATE)
    lcb = None
    if rate_ok and type(m.detected) is int and 0 <= m.detected <= m.injected:
        lcb = anytime_bernoulli_lcb(m.detected, m.injected, alpha=t.alpha_aor,
                                    outcomes=m.canary_outcomes)
    f2 = lcb is not None and lcb >= t.aor_min
    if not f2:
        reasons.append("F2")
    rates = m.agent_escalations_per_hr
    n = m.agents_active if m.agents_active is not None else len(rates)
    alarms = m.operator_alarms_per_hr
    f3 = (type(n) is int and 1 <= len(rates) <= n
          and type(alarms) in (int, float) and math.isfinite(alarms) and 0.0 <= alarms <= 6.0
          and all(type(e) in (int, float) and math.isfinite(e) and 0.0 <= e <= 6.0 / n for e in rates)
          and math.fsum(rates) <= 6.0)
    if not f3:
        reasons.append("F3")
    return Jhm3Result(f1, f2, f3, f1 and f2 and f3, tuple(reasons)), lcb


def evaluate_jhm3(metrics: Jhm3Metrics, thresholds: Jhm3Thresholds) -> Jhm3Result:
    return evaluate_jhm3_with_lcb(metrics, thresholds)[0]
