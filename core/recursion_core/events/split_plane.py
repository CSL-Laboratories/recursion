"""Compose local telemetry and the ledger without delegating ledger authority."""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Context, Decimal, localcontext
from fractions import Fraction
import itertools
import math
import threading
from typing import Sequence

from recursion_core.events.plane_a_telemetry import E_DWPD_CEILING, NullTelemetry, PlaneAError, PlaneATelemetry
from recursion_core.events.plane_b_ledger import PlaneBLedger

E_PLANE_CROSSING, E_JHM3_UNCONFIGURED, E_JHM3_CANARY_RATE = "E_PLANE_CROSSING", "E_JHM3_UNCONFIGURED", "E_JHM3_CANARY_RATE"
MAX_CANARY_COUNT, MAX_CANARY_OUTCOMES = 1_000_000, 10_000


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
        self._a, self._b, self._lock = plane_a, plane_b, threading.Lock()
        self.plane_a_shed_count, self.last_plane_a_diagnostic = 0, None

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


_LOG_2PI_HALF, _EPS, _DEC_CTX = 0.5 * math.log(2.0 * math.pi), 2.220446049250313e-16, Context(prec=50, Emax=999999, Emin=-999999)


def _real(x) -> bool:
    return type(x) is int or (type(x) is float and math.isfinite(x))


def _log1mexp(z: float) -> float:
    return math.log1p(-math.exp(z)) if z < -0.6931471805599453 else (math.log(e) if z < 0.0 and (e := -math.expm1(z)) > 0.0 else -math.inf)


def _stirlerr(z: int) -> float:
    if z < 15:
        return math.lgamma(z) - ((z - 0.5) * math.log(z) - z + _LOG_2PI_HALF)
    return (inv := 1.0 / z) * (1 / 12 - (w := inv * inv) * (1 / 360 - w * (1 / 1260 - w * (1 / 1680 - w / 1188))))


def _kl_term(u: float, log_1pu: float) -> tuple[float, float]:
    if abs(u) >= 0.25:
        return (u - math.log1p(u), 8.0 * _EPS * (abs(u) + 1.0)) if u > -0.9 else (u - log_1pu, 8.0 * _EPS * (abs(u) + abs(log_1pu) + 32.0))
    w = (v := u / (2.0 + u)) * v
    val = u * v - 2.0 * v * w * (((((((w / 17 + 1 / 15) * w + 1 / 13) * w + 1 / 11) * w + 1 / 9) * w + 1 / 7) * w + 1 / 5) * w + 1 / 3)
    return val, 16.0 * _EPS * (abs(val) + u * u)


def _lentz(x, a, b, one, tiny, tol):
    qab, qap, qam = a + b, a + one, a - one
    md = d0 if (d0 := one - qab * x / qap) >= 0 else -d0
    c, h = one, (d := one / (tiny if md < tiny else d0))
    for j in range(1, 513):
        j2 = 2 * j
        for aa in (j * (b - j) * x / ((qam + j2) * (a + j2)), -(a + j) * (qab + j) * x / ((a + j2) * (qap + j2))):
            ad, ac = (d0 if (d0 := one + aa * d) >= 0 else -d0), (c0 if (c0 := one + aa / c) >= 0 else -c0)
            md = lo if (lo := ad if ad < ac else ac) < md else md
            d, c = one / (tiny if ad < tiny else d0), tiny if ac < tiny else c0
            h *= (delta := d * c)
        if one - tol <= delta <= one + tol:
            return h, md
    return one - one, -one


def _betacf(x: float, a: int, b: int) -> tuple[float, float]:
    h, md = _lentz(x, a, b, 1.0, 1e-300, 1e-14)
    if md < 0.0 or (h > 0.0 and md >= 1e-4 and math.isfinite(h)):
        return (0.0, 1.0) if md < 0.0 else (h, min(0.5, 64.0 * _EPS / (md * md)))
    with localcontext(_DEC_CTX):
        dh, dmd = _lentz(Decimal.from_float(float(x)), Decimal(a), Decimal(b), Decimal(1), Decimal("1e-300"), Decimal("1e-24"))
        return (float(dh), 1e-14) if dmd >= 0 and dh > 0 else (0.0, 1.0)


def _mix_const(k: int, n: int):
    a, b, tot = n - k + 1, k + 1, n + 2
    return a, b, tot, math.log(a), math.log(b), math.log(tot), _LOG_2PI_HALF - 0.5 * math.log(a * b / tot) + _stirlerr(a) + _stirlerr(b) - _stirlerr(tot)


def _mixture_crosses(m, k, n, log_threshold, _pre=None):
    target = log_threshold + 1e-12
    if not 0.0 < m < 1.0 or k <= 0:
        return 0.0 < m < 1.0 and -math.log(n + 1) >= target
    log_m, log_1m = (math.log1p(m - 1.0) if m > 0.5 else math.log(m)), math.log1p(-m)
    if k == n:
        return _log1mexp((n + 1) * log_m) - math.log(n + 1) - log_1m - n * log_m - 32.0 * _EPS * (n * (-log_m) - log_1m + math.log(n + 1) + abs(target) + 1.0) >= target
    if log_threshold >= 0.0 and m >= k / n:
        return False
    a, b, total, log_a, log_b, log_tot, const = _mix_const(k, n) if _pre is None else _pre
    num, den = float(m).as_integer_ratio()
    t1, e1 = _kl_term((diff := b * den - total * num) / (a * den), log_tot + log_1m - log_a)
    t2, e2 = _kl_term(-diff / (b * den), log_tot + log_m - log_b)
    log_scale = a * t1 + b * t2 + log_m + const
    if (log_scale_lo := log_scale - (2e-14 + a * e1 + b * e2 + 32.0 * _EPS * (abs(log_scale) + abs(target) + 1.0))) < target:
        return False
    if 1.0 - m < (a + 1.0) / (total + 2.0):
        return (cf_lo := (cr := _betacf(1.0 - m, a, b))[0] * (1.0 - cr[1])) > 0.0 and log_m - log_a + math.log(cf_lo) - 16.0 * _EPS * (abs(log_m) + log_a + 1.0) >= target
    lf_hi = -log_scale_lo + log_m - log_b + 8.0 * _EPS * (abs(log_m) + log_b + 1.0)
    if (r0 := (total * m / (b + 1.0)) * (1.0 + 4.0 * _EPS)) < 1.0 - 1e-6 and log_scale_lo + _log1mexp(lf_hi - math.log1p(-r0)) >= target + 1e-12:
        return True
    return (cr := _betacf(m, b, a))[0] > 0.0 and log_scale_lo + _log1mexp(lf_hi + math.log(cr[0] * (1.0 + cr[1]))) >= target


def _ordered_step(m: float, mean: float, v: float, x: int) -> float:
    return math.log1p(min((diff := mean - m) / (v + diff * diff), 0.5 / m) * (x - m)) if mean > m else 0.0


def _ordered_crosses(m, outcomes, log_threshold):
    log_cap = corr = 0.0
    hits = 0
    for n, x in enumerate(outcomes):
        if (mean := hits / n if n else 0.5) > m:
            inc = _ordered_step(m, mean, mean * (1.0 - mean) if n >= 2 else 0.25, x) - corr
            corr, log_cap = ((upd := log_cap + inc) - log_cap) - inc, upd
            if log_cap >= log_threshold + 1e-12:
                return True
        hits += x
    return False


def _ordered_interval_crosses(a: float, b: float, steps, target: float) -> bool:
    w2_8, la, lb, ca, cb, slack = 0.125 * (b - a) ** 2, 0.0, 0.0, 0.0, 0.0, 0.0
    for mean, v, sv, x in steps:
        if a >= mean:
            continue
        d_max, d_min = mean - a, mean - b
        den = v + d_min * d_min
        if a > 0.0 and d_min > 0.0 and b * d_max <= 0.4999999 * den:
            fa, fb, delta = _ordered_step(a, mean, v, x), _ordered_step(b, mean, v, x), w2_8 * (4.0 / den + 12.0 * d_max / (den * den))
        elif a > 0.0 and d_min > 0.0 and a * d_min >= 0.5000001 * (v + d_max * d_max):
            fa, fb, delta = _ordered_step(a, mean, v, x), _ordered_step(b, mean, v, x), (w2_8 / (a * a)) if x else 0.0
        else:
            lb_s = ((math.log1p(min(d_min / den, d_max / (v + d_max * d_max), 0.5 / b) * (1.0 - b)) if d_min > 0.0 else 0.0)
                    if x else math.log1p(-(min(b / (2.0 * sv), b * d_max / v, 0.5) if sv > 0.0 else 0.5)))
            fa, fb = (lb_s, lb_s) if a == 0.0 else (_ordered_step(a, mean, v, x), _ordered_step(b, mean, v, x))
            delta = 0.0 if a == 0.0 else max(0.0, max(fa, fb) - lb_s)
        ya, yb = fa - ca, fb - cb
        ca, cb, la, lb, slack = ((ta := la + ya) - la) - ya, ((tb := lb + yb) - lb) - yb, ta, tb, slack + delta
        if (la if la < lb else lb) - slack >= target:
            return True
    return False


def _ordered_lcb(outcomes: tuple[int, ...], log_threshold: float) -> float:
    extra = 0.0 if len(outcomes) <= 64 and log_threshold < 10.0 else 64.0 * _EPS * (len(outcomes) + abs(log_threshold))
    steps = [(m := (h / n if n else 0.5), v := (m * (1.0 - m) if n >= 2 else 0.25), math.sqrt(v), x)
             for n, (x, h) in enumerate(zip(outcomes, itertools.accumulate(outcomes, initial=0)))]
    stack = [(0.0, 1.0)]
    while stack:
        a, b = stack.pop()
        if _ordered_interval_crosses(a, b, steps, log_threshold + 1e-12 + extra):
            continue
        if (mid := (a + b) / 2.0) in (a, b) or b - a <= 2.0 ** -53:
            return math.nextafter(a, 0.0)
        stack = [(a, mid)] if not _ordered_crosses(mid, outcomes, log_threshold + extra) else stack + [(mid, b), (a, mid)]
    return math.nextafter(1.0, 0.0)


def anytime_bernoulli_lcb(detected: int, injected: int, *, alpha: float = 0.05,
                          outcomes: Sequence[int] | None = None) -> float:
    if (type(detected) is not int or type(injected) is not int or type(alpha) is not float
            or not 0 <= detected <= injected <= MAX_CANARY_COUNT or not 0.0 < alpha < 1.0):
        raise ValueError("invalid canary counts or alpha")
    if outcomes is not None:
        try:
            if isinstance(outcomes, (str, bytes, bytearray, dict, set, frozenset)) or (
                    hasattr(outcomes, "__len__") and (len(outcomes) > MAX_CANARY_OUTCOMES or len(outcomes) != injected)):
                raise ValueError
            outcomes = tuple(itertools.islice(outcomes, MAX_CANARY_OUTCOMES + 1))
            if len(outcomes) > MAX_CANARY_OUTCOMES or len(outcomes) != injected or any(type(x) is not int or x not in (0, 1) for x in outcomes) or sum(outcomes) != detected:
                raise ValueError
        except Exception as exc:
            raise ValueError("canary outcomes disagree with counts") from exc
    if not detected or outcomes is not None:
        return 0.0 if not detected else _ordered_lcb(outcomes, -math.log(alpha))
    log_threshold, pre, lo, hi = -math.log(alpha), (_mix_const(detected, injected) if detected < injected else None), 0.0, detected / injected
    for _ in range(53):
        m = (lo + hi) / 2
        if detected == injected <= 256:
            a, b, p, q = *m.as_integer_ratio(), *alpha.as_integer_ratio()
            crossed = p * (b ** (injected + 1) - a ** (injected + 1)) > q * (injected + 1) * (b - a) * a ** injected
        else:
            crossed = _mixture_crosses(m, detected, injected, log_threshold, pre)
        lo, hi = (m, hi) if crossed else (lo, m)
    return math.nextafter(lo, 0.0)


def evaluate_jhm3_with_lcb(metrics: Jhm3Metrics, thresholds: Jhm3Thresholds) -> tuple[Jhm3Result, float | None]:
    m, t = metrics, thresholds
    if (not isinstance(t, Jhm3Thresholds) or any(not _real(x) or not 0.0 <= x <= 1.0 for x in (t.s_min, t.r_max, t.aor_min))
            or not (_real(t.survival_horizon_s) and t.survival_horizon_s > 0.0 and _real(t.alpha_aor) and 0.0 < t.alpha_aor < 1.0)):
        return Jhm3Result(False, False, False, False, (E_JHM3_UNCONFIGURED,)), None
    if not isinstance(m, Jhm3Metrics):
        return Jhm3Result(False, False, False, False, ("F1", E_JHM3_CANARY_RATE, "F2", "F3")), None
    f1 = (all(type(x) is int for x in (m.merged_changes, m.surviving_changes, m.changed_lines, m.rework_lines))
          and m.merged_changes > 0 and m.changed_lines > 0 and 0 <= m.surviving_changes <= m.merged_changes and 0 <= m.rework_lines <= m.changed_lines
          and Fraction(m.surviving_changes, m.merged_changes) >= Fraction(str(t.s_min)) and Fraction(m.rework_lines, m.changed_lines) <= Fraction(str(t.r_max)))
    rate_ok = type(m.reviewed) is int and type(m.injected) is int and m.reviewed > 0 and m.injected * 50 >= m.reviewed and m.injected * 25 <= m.reviewed
    lcb = None
    if rate_ok and type(m.detected) is int and 0 <= m.detected <= m.injected <= (MAX_CANARY_COUNT if m.canary_outcomes is None else MAX_CANARY_OUTCOMES):
        try:
            lcb = anytime_bernoulli_lcb(m.detected, m.injected, alpha=t.alpha_aor, outcomes=m.canary_outcomes)
        except ValueError:
            pass
    f2, rates_snap, rates = lcb is not None and lcb >= t.aor_min, None, m.agent_escalations_per_hr
    try:
        if isinstance(rates, Sequence) and not isinstance(rates, (str, bytes, bytearray)) and 0 <= (n_r := len(rates)) <= MAX_CANARY_COUNT:
            rates_snap = snap if len(snap := tuple(itertools.islice(rates, n_r + 1))) == n_r else None
    except Exception:
        pass
    n = m.agents_active if m.agents_active is not None else (len(rates_snap) if rates_snap is not None else None)
    f3 = (rates_snap is not None and type(n) is int and 1 <= len(rates_snap) <= n and _real(m.operator_alarms_per_hr)
          and 0.0 <= m.operator_alarms_per_hr <= 6.0 and all(_real(e) and 0.0 <= e <= 6 / n for e in rates_snap) and math.fsum(rates_snap) <= 6.0)
    reasons = tuple(code for ok, code in ((f1, "F1"), (rate_ok, E_JHM3_CANARY_RATE), (f2, "F2"), (f3, "F3")) if not ok)
    return Jhm3Result(f1, f2, f3, f1 and f2 and f3, reasons), lcb


def evaluate_jhm3(metrics: Jhm3Metrics, thresholds: Jhm3Thresholds) -> Jhm3Result:
    return evaluate_jhm3_with_lcb(metrics, thresholds)[0]
