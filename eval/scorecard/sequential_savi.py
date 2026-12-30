"""Anytime-valid local promotion checks. Filing 75, row 59 (CX-8638/CX-8657/CX-8662).
Truncated mSPRT (arXiv:2509.07892) is permanently banned. Author erratum:
"Incorrect Assumptions, marginalized likelihood in the denominator does not necessarily result in supermartingale necessary for always valid inference."
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
from typing import Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
BANNED_ESTIMATORS: frozenset[str] = frozenset({"truncated_msprt", "msprt_truncated", "tmsprt"})
BANNED_CITATIONS: frozenset[str] = frozenset({"2509.07892"})
ESTIMATOR_REGISTRY: dict[str, object] = {}
E_SAVI_NON_ANYTIME_VALID = "E_SAVI_NON_ANYTIME_VALID"
E_SAVI_UNCONFIGURED = "E_SAVI_UNCONFIGURED"
E_SAVI_INVALID_INPUT = "E_SAVI_INVALID_INPUT"
E_SAVI_LEDGER_UNVERIFIED = "E_SAVI_LEDGER_UNVERIFIED"
_MAX_FLOAT = math.ldexp(2.0 - 2.0 ** -52, 1023)
_VERDICTS = {"PASS", "FAIL", "CONTINUE", "ROLLBACK", "REGRESSION",
             "IMPROVEMENT", "NO_DECISION", "ADMIT", "QUARANTINE"}


class BannedEstimatorError(RuntimeError):
    code = "E_SAVI_BANNED_ESTIMATOR"

    def __init__(self, detail):
        super().__init__(f"{self.code}: {detail}")


class SaviError(RuntimeError):
    def __init__(self, code, detail=""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _require(ok):
    if not ok:
        raise SaviError(E_SAVI_INVALID_INPUT)


# Exact finite int or float. The bounds also reject NaN, both infinities and
# integers beyond the float range, all without converting the value.
def _real(x):
    return (type(x) is int or type(x) is float) and -_MAX_FLOAT <= x <= _MAX_FLOAT


def _normalized(text):
    return re.sub(r"[^a-z0-9_]+", "", text.lower()), re.sub(r"[^a-z0-9]+", "", text.lower())


_TOKENS = {token: _normalized(token) for token in sorted(BANNED_ESTIMATORS | BANNED_CITATIONS)}


def _contains_banned_token(text: str) -> str | None:
    plain, compact = _normalized(text)
    return next((token for token, (a, b) in _TOKENS.items() if a in plain or b in compact), None)


def register(name: str, fn: object) -> None:
    if _contains_banned_token(name):
        raise BannedEstimatorError(name)
    ESTIMATOR_REGISTRY[name] = fn


def _scan(path):
    tree = ast.parse(path.read_bytes(), filename=str(path))
    allowed = {}
    own = path.resolve() == Path(__file__).resolve()
    if own:
        if ast.get_docstring(tree):
            allowed[tree.body[0].value] = "doc"
        for stmt in tree.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                if stmt.target.id in ("BANNED_ESTIMATORS", "BANNED_CITATIONS"):
                    for node in ast.walk(stmt.value):
                        if isinstance(node, ast.Constant) and isinstance(node.value, str):
                            allowed[node] = stmt.target.id
    matched = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            val = node.value
            names = (bytes(val).decode("latin-1") if isinstance(val, (bytes, bytearray)) else val,)
        elif isinstance(node, ast.alias):
            names = (node.name, node.asname)
        elif isinstance(node, (ast.Name, ast.Attribute, ast.keyword, ast.arg,
                               ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = (next(getattr(node, a) for a in ("id", "attr", "arg", "name") if hasattr(node, a)),)
        else:
            continue
        for name in names:
            if isinstance(name, str) and (token := _contains_banned_token(name)):
                if node not in allowed:
                    raise BannedEstimatorError(f"{path}:{node.lineno}: {token}")
                matched.add(allowed[node])
    if own and matched != {"doc", "BANNED_ESTIMATORS", "BANNED_CITATIONS"}:
        raise BannedEstimatorError(f"{path}: incomplete guard declarations")


def assert_no_banned_estimators(registry: Mapping[str, object] | None = None,
                                roots: Sequence[Path] | None = None) -> None:
    src = ESTIMATOR_REGISTRY if registry is None else registry
    for name in src.copy() if isinstance(src, dict) else tuple(src):
        if _contains_banned_token(name):
            raise BannedEstimatorError(name)
    if roots is None:
        roots = (REPO_ROOT / "core" / "recursion_core", REPO_ROOT / "eval" / "scorecard")
    for root in roots:
        for path in (root,) if root.is_file() else root.rglob("*.py"):
            if "tests" not in path.parts and not path.name.startswith(("test_", "tests_")):
                _scan(path)


def require_anytime_valid(procedure: str) -> None:
    if procedure not in {"safe_t_test", "ertc", "ertc_paired", "ertc_unpaired",
                         "e_process", "e_process_mixture", "betting_cs"}:
        raise SaviError(E_SAVI_NON_ANYTIME_VALID, procedure)


def combine_e_processes(values: Sequence[float]) -> float:
    _require(values and all(_real(x) and x >= 0 for x in values))
    try:
        return math.fsum(values) / len(values)
    except OverflowError:
        return math.fsum(x / len(values) for x in values)


class ErtcMonitor:
    """Single-writer aGRAPA stream. Retain crossings even if wealth subsequently falls."""

    def __init__(self, mode="paired", *, delta_0=0.0, alpha_roll=0.05, c=0.5, p_0=None):
        _require(mode in ("paired", "unpaired") and all(map(_real, (delta_0, alpha_roll, c))) and delta_0 >= 0)
        _require(0 < alpha_roll < 1 and 0 < c < 1 and (mode == "paired" or (_real(p_0) and 0 < p_0 < 1)))
        self.mode, self.delta_0, self.p_0 = mode, delta_0, p_0
        self._null = delta_0 if mode == "paired" else p_0
        self._cap = c / (1 + delta_0 if mode == "paired" else p_0)
        self._threshold = 1 / alpha_roll
        self.n = self.sum_d = self._squares = 0
        self._wealth = self.e_value = 1.0
        self._offset = self.log_e = 0.0
        self.crossed = False

    @property
    def decision(self):
        return "ROLLBACK" if self.crossed else "CONTINUE"

    def update(self, x_c: int, x_b: int) -> float:
        _require(self.mode == "paired" and all(type(x) is int and x in (0, 1) for x in (x_c, x_b)))
        return self._consume((x_c - x_b,), False)[0]

    def update_unpaired(self, x: int) -> float:
        _require(self.mode == "unpaired" and type(x) is int and x in (0, 1))
        return self._consume((x,), False)[0]

    def consume_diffs(self, diffs: Sequence[int], *, stop_on_cross: bool = True) -> bool:
        _require(self.mode == "paired")
        return self._consume(diffs, stop_on_cross)[1]

    def _consume(self, diffs, stop):
        n, total, sq = self.n, self.sum_d, self._squares
        e, offset, crossed = self._wealth, self._offset, self.crossed
        null, cap, threshold = self._null, self._cap, self._threshold
        if crossed and stop:
            _require(all(type(d) is int and -1 <= d <= 1 for d in diffs))
            return self.e_value, True
        if null == 0 and cap <= 0.8 and stop and not offset and threshold < 1e150:
            # For n=1 the sole positive bet is capped at min(cap, 0.8).
            # Later v + mean^2 = sq/n, and ties never change wealth.
            for n, d in enumerate(diffs, n + 1):
                if type(d) is not int or not -1 <= d <= 1:
                    raise SaviError(E_SAVI_INVALID_INPUT)
                if d == 0:
                    continue
                if total > 0:
                    bet = total / sq
                    bet = cap if bet > cap else bet
                    e *= 1.0 + bet if d == 1 else 1.0 - bet
                    if e >= threshold and (not offset or math.log(e) + offset >= math.log(threshold)):
                        total, sq, crossed = total + d, sq + 1, True
                        break
                    if e < 1e-150 or e > 1e150:
                        offset, e = offset + math.log(e), 1.0
                total, sq = total + d, sq + 1
            diffs = ()
        for d in diffs:
            _require(type(d) is int and -1 <= d <= 1)
            if n and (diff := total / n - null) > 0:
                # Form the variance numerator in integer arithmetic to
                # avoid cancellation on a constant stream near the null.
                variance = (n * sq - total * total) / (n * n) if n >= 2 else 0.25
                bet = total / sq if n >= 2 and null == 0 else diff / (variance + diff * diff)
                e *= 1 + min(bet, cap) * (d - null)
            n, total, sq = n + 1, total + d, sq + d * d
            if e >= threshold:
                crossed |= not offset or math.log(e) + offset >= math.log(threshold)
                if crossed and stop:
                    break
            if e > 1e150 or e < 1e-150:
                offset, e = offset + math.log(e), 1.0
        self.n, self.sum_d, self._squares = n, total, sq
        self._wealth, self._offset, self.crossed = e, offset, crossed
        self.log_e = math.log(e) + offset
        self.e_value = e if not offset else _exp(self.log_e)
        return self.e_value, crossed


def _exp(log_value):
    _require(not math.isnan(log_value))
    return math.exp(log_value) if log_value < 709.782712893384 else _MAX_FLOAT


def _golub_welsch(n):
    """Implicit QL on the Hermite Jacobi matrix. Rotate only the first row."""
    d = [0.0] * n
    e = [math.sqrt(i / 2) for i in range(1, n)] + [0.0]
    q = [1.0] + [0.0] * (n - 1)
    for left in range(n):
        while True:
            right = left
            while right < n - 1 and abs(e[right]) > math.ulp(abs(d[right]) + abs(d[right + 1])):
                right += 1
            if left == right:
                break
            g = (d[left + 1] - d[left]) / (2 * e[left])
            g = d[right] - d[left] + e[left] / (g + math.copysign(math.hypot(g, 1), g))
            s, c, p = 1.0, 1.0, 0.0
            for i in range(right - 1, left - 1, -1):
                f, b = s * e[i], c * e[i]
                e[i + 1] = r = math.hypot(f, g)
                s, c = f / r, g / r
                g = d[i + 1] - p
                r = (d[i] - g) * s + 2 * c * b
                p = s * r
                d[i + 1], g = g + p, c * r - b
                q[i + 1], q[i] = s * q[i] + c * q[i + 1], c * q[i] - s * q[i + 1]
            d[left] -= p
            e[left], e[right] = g, 0.0
    scale = math.sqrt(math.pi) / math.fsum(x * x for x in q)
    return tuple(zip(*sorted((x, scale * y * y) for x, y in zip(d, q))))


_gh = None


def gauss_hermite_256() -> tuple[tuple[float, ...], tuple[float, ...]]:
    global _gh
    if (value := _gh) is None:
        _gh = value = _golub_welsch(256)
    return value


def _t_scale(t, n, g):
    _require(type(n) is int and 2 <= n <= _MAX_FLOAT and _real(g) and g > 0 and (_real(t) or type(t) is float and math.isinf(t)))
    # Form the scale without ever squaring it.
    scale = math.sqrt(n - 1) * math.hypot(1, math.sqrt(n) * math.sqrt(g))
    return t / math.hypot(scale, t) if math.isfinite(t) else math.copysign(1, t)


def safe_t_two_sided_closed(t: float, n: int, g: float = 1.0) -> float:
    r = _t_scale(t, n, g)
    if math.isfinite(ng := n * float(g)):
        gain, log_ng = math.log1p(ng * r * r), math.log1p(ng)
    else:
        # At this scale 1 + n*g rounds to n*g, but the gain can still be tiny.
        log_ng = math.log(n) + math.log(g)
        c = math.sqrt(n) * math.sqrt(g) * r if t else 0.0
        gain = math.log1p(c * c) if math.isfinite(c * c) else 2 * math.log(abs(c))
    return min(_MAX_FLOAT / 2, _exp((n * gain - log_ng) / 2))


def safe_t_two_sided_quadrature(t: float, n: int, g: float = 1.0) -> float:
    # L(lambda) = exp(-lambda^2/2) E[exp(lambda*t*chi_n/sqrt(nu+t^2))].
    # Complete the square and rescale the Hermite nodes to absorb the
    # Gaussian factor. The symmetric chi moments obey a two-step recurrence.
    shift = _t_scale(t, n, g) * math.sqrt(2 * n) * math.sqrt(g)
    def moment(a):
        prev = math.exp(-a * a / 2)
        curr = prev + math.sqrt(math.pi / 2) * a * math.erf(a / math.sqrt(2)) if n % 2 == 0 else 1.0
        for k in range(1 + (n + 1) % 2, n, 2):
            prev, curr = curr, ((2 * k - 1 + a * a) * curr - (k - 1) * prev) / k
        return curr
    factor = math.hypot(1.0, shift / math.sqrt(2.0)) / (math.sqrt(math.pi) * math.hypot(1.0, math.sqrt(n) * math.sqrt(g)))
    # For n=2 a large shift leaves an unresolved |x| cusp. Integrate the
    # folded normal exactly by adding the two independent Gaussian variances.
    if n == 2 and abs(shift) > 4:
        return factor * math.sqrt(math.pi) * math.hypot(1.0, shift / math.sqrt(2.0))
    return factor * math.fsum(w * moment(shift * x) for x, w in zip(*gauss_hermite_256()))


def _beta(x, a, b):
    """Regularized incomplete beta via the modified Lentz fraction."""
    if x <= 0 or x >= 1:
        return x
    if x > (a + 1) / (a + b + 2):
        return 1 - _beta(1 - x, b, a)
    front = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                     + a * math.log(x) + b * math.log1p(-x)) / a
    c, d, value = math.inf, 1.0, 1.0
    for j in range(256):
        k = a + 2 * j
        odd = -(a + j) * (a + b + j) * x / (k * (k + 1))
        even = (j + 1) * (b - j - 1) * x / ((k + 1) * (k + 2))
        for coef in (odd, even):
            d = 1 / ((1 + coef * d) or 1e-300)
            c = (1 + coef / c) or 1e-300
            value *= c * d
        if abs(c * d - 1) < 2e-16:
            return front * value
    raise ArithmeticError("beta fraction did not converge")


def safe_t_one_sided_pair(t: float, n: int, g: float = 1.0) -> tuple[float, float]:
    e = safe_t_two_sided_closed(t, n, g)
    if t == 0.0:
        return e, e
    c = math.sqrt(n) * math.sqrt(g) * _t_scale(t, n, g)
    # Evaluate opposite beta tails directly without subtracting large e-values.
    # Near zero, 1 / (1 + c^2) rounds to one. Use the small argument
    # directly for the complement while it is well away from cancellation.
    norm = math.hypot(1, c)
    x = (c / norm) ** 2
    tail = _beta(x, 0.5, n / 2)
    small = e * (1 - tail if x < 1 / (n + 1) else _beta((1 / norm) ** 2, n / 2, 0.5))
    large = e * (1.0 + tail)
    return (small, large) if t >= 0 else (large, small)


def _average(a, b):
    return total * 0.5 if -_MAX_FLOAT <= (total := a + b) <= _MAX_FLOAT else a * 0.5 + b * 0.5


def _median(values):
    seq = sorted(values)
    return _average(seq[(len(seq) - 1) // 2], seq[len(seq) // 2])


def _weighted_select(rows, rank):
    # Linear-time median of medians. Sort bounded leaves in C.
    if len(rows) <= 512:
        for value, weight in sorted(rows):
            rank -= weight
            if rank < 0:
                return value
    groups = [(sorted(rows[i:i + 5])[2][0], 1) for i in range(0, len(rows) - 4, 5)]
    pivot = _weighted_select(groups, len(groups) // 2)
    lower = [row for row in rows if row[0] < pivot]
    if rank < (before := sum(w for _, w in lower)):
        return _weighted_select(lower, rank)
    after = before + sum(w for x, w in rows if x == pivot)
    return pivot if rank < after else _weighted_select([row for row in rows if row[0] > pivot], rank - after)


def hodges_lehmann(diffs: Sequence[float]) -> float:
    _require(diffs and all(map(_real, diffs)))
    data = sorted(diffs)
    if (n := len(data)) <= 256:
        return _median(_average(a, b) for i, a in enumerate(data) for b in data[i:])

    def bounds(limit):
        # Last column <= limit in each row. The frontier never moves right.
        j, count, ends = n - 1, 0, []
        for i, x in enumerate(data):
            while j >= i and _average(x, data[j]) > limit:
                j -= 1
            if j < i:
                break
            count += j - i + 1
            ends.append(j)
        return count, ends

    start, stop = 0, n * (n + 1) // 2
    low, high = (stop - 1) // 2, stop // 2
    left, right = list(range(n)), [n - 1] * n
    while stop - start > n:
        # Weight by remaining Walsh averages. At least a quarter of the
        # candidates disappear on either strict cut, regardless of spacing.
        rows = [(_average(data[i], data[(lo + hi) // 2]), hi - lo + 1)
                for i, (lo, hi) in enumerate(zip(left, right)) if lo <= hi]
        pivot = _weighted_select(rows, (stop - start) // 2)
        le, ends = bounds(pivot)
        if le <= low:
            start = le
            left[:len(ends)] = [j + 1 for j in ends]
            continue
        lt, below = bounds(math.nextafter(pivot, -math.inf))
        if lt > high:
            stop, right = lt, below
            continue
        # A middle rank is in the pivot's tie block. Only its immediate
        # predecessor or successor can supply the other middle rank.
        if low < lt:
            other = max(_average(data[i], data[j]) for i, j in enumerate(below))
        elif high >= le:
            ends.extend(range(len(ends) - 1, n - 1))
            other = min(_average(data[i], data[j + 1]) for i, j in enumerate(ends) if j + 1 < n)
        else:
            return pivot
        return _average(other, pivot)
    tail = sorted(_average(data[i], data[j]) for i, (lo, hi) in enumerate(zip(left, right)) for j in range(lo, hi + 1))
    return _average(tail[low - start], tail[high - start])


def delta_mde(n: int, *, alpha: float = 0.05, g: float = 1.0) -> float:
    _require(_real(alpha) and 0 < alpha < 1)
    if safe_t_two_sided_closed(math.inf, n, g) <= 1 / alpha:
        return math.inf
    lo, hi = 0.0, 1.0
    while safe_t_two_sided_closed(hi * math.sqrt(n), n, g) < 1 / alpha:
        hi *= 2
    for _ in range(60):
        mid = (lo + hi) / 2
        crossed = safe_t_two_sided_closed(mid * math.sqrt(n), n, g) >= 1 / alpha
        lo, hi = (lo, mid) if crossed else (mid, hi)
    return hi


@dataclass(frozen=True)
class SafeTResult:
    n: int
    nu: int
    dbar: float
    s: float
    t: float
    e_two_sided: float
    e_minus: float
    e_plus: float
    hl: float
    hl_rel: float | None
    mde_delta: float
    raw_mde: float
    verdict: str
    banner: str | None


def safe_t_test(score_a: Sequence[float], score_b: Sequence[float], *, alpha: float = 0.05,
                g: float = 1.0, hl_rel_min: float = 0.15) -> SafeTResult:
    n = len(score_a)
    _require(n == len(score_b) and n >= 2 and _real(hl_rel_min) and all(map(_real, (*score_a, *score_b))))
    diffs = [b - a for a, b in zip(score_a, score_b)]
    hl, base = hodges_lehmann(diffs), abs(_median(score_a))
    rel = 0.0 if hl == 0.0 else (r if base and math.isfinite(r := hl / base) else None)
    mean = s = t = 0.0
    if (scale := max((abs(x) for x in diffs), default=0.0)) > 0:
        u = [x / scale for x in diffs]
        mu = math.fsum(u) / n
        su = math.sqrt(math.fsum((x - mu) ** 2 for x in u) / (n - 1))
        mean, s = mu * scale, su * scale
        t = mu * math.sqrt(n) / su if su else (math.copysign(math.inf, mu) if mu else 0.0)
    e = safe_t_two_sided_closed(t, n, g)
    minus, plus = safe_t_one_sided_pair(t, n, g)
    mde = delta_mde(n, alpha=alpha, g=g)
    raw = mde * s if math.isfinite(mde) else math.inf
    verdict, banner = "NO_DECISION", None
    if minus >= 1 / alpha:
        verdict = "REGRESSION"
    elif plus >= 1 / alpha and rel is not None and rel >= hl_rel_min:
        verdict = "IMPROVEMENT"
    elif abs(hl) < raw:
        banner = f"NOISE: observed shift below MDE at n={n}"
    return SafeTResult(n, n - 1, mean, s, t, e, minus, plus, hl, rel, mde, raw, verdict, banner)


@dataclass(frozen=True)
class VerifierRecord:
    verifier_id: str
    awe_margin: float


@dataclass(frozen=True)
class PromotionPair:
    verifier_id: str
    score_a: float
    score_b: float
    cand_viol: int
    base_viol: int


@dataclass(frozen=True)
class GateResult:
    passed: bool
    reasons: tuple[str, ...]
    u_t: float | None = None


@dataclass(frozen=True)
class PromotionResult:
    passed: bool
    p1: GateResult
    p2: GateResult
    admitted_ids: tuple[str, ...]
    quarantined_ids: tuple[str, ...]


def filter_verifiers_p3(verifiers: Sequence[VerifierRecord]):
    admitted, quarantined = [], []
    for v in verifiers:
        _require(v.verifier_id not in admitted and v.verifier_id not in quarantined)
        (admitted if _real(v.awe_margin) and v.awe_margin >= 0.05 else quarantined).append(v.verifier_id)
    return tuple(admitted), tuple(quarantined)


def evaluate_p1(n_pairs: int, e_minus: float, ertc_crossed: bool,
                ledger_sigstore_verdict: str | None = None) -> GateResult:
    reasons = [] if ledger_sigstore_verdict in (None, "VERIFIED") else [E_SAVI_LEDGER_UNVERIFIED]
    if type(n_pairs) is not int or n_pairs < 1000 or ertc_crossed is not False or not _real(e_minus) or not 0 <= e_minus < 20:
        reasons.append("P1")
    return GateResult(not reasons, tuple(reasons))


def evaluate_p2(cand_viol: Sequence[int], base_viol: Sequence[int], *, p_base: float,
                margin_safety: float | None = None) -> GateResult:
    if not _real(margin_safety):
        return GateResult(False, (E_SAVI_UNCONFIGURED,))
    _require(len(cand_viol) == len(base_viol) and _real(p_base) and 0 <= p_base <= 1 and 0 <= margin_safety <= 1)
    monitor = ErtcMonitor(alpha_roll=0.01)
    # lambda=0.5/(1-m). Failures multiply by 1/2. Solve for the
    # per-success factor needed to reach 100 at each prefix.
    upper, hits = 1.0, 0
    for n, (x, y) in enumerate(zip(cand_viol, base_viol), 1):
        monitor.update(x, y)
        hits += x
        if n > hits:
            log_factor = (math.log(100) + hits * math.log(2)) / (n - hits)
            upper = min(upper, -math.expm1(-log_factor) / (1 - 0.5 * math.exp(-log_factor)))
    passed = monitor.n >= 300 and not monitor.crossed and upper <= p_base + margin_safety
    return GateResult(passed, () if passed else ("P2",), upper)


def evaluate_promotion_gates(verifiers: Sequence[VerifierRecord], pairs: Sequence[PromotionPair], *,
                             p_base: float, margin_safety: float | None = None,
                             ledger_sigstore_verdict: str | None = None) -> PromotionResult:
    admitted, quarantined = filter_verifiers_p3(verifiers)
    keep = set(admitted)
    rows = [p for p in pairs if p.verifier_id in keep]
    cand, base = [p.cand_viol for p in rows], [p.base_viol for p in rows]
    minus = (math.inf if len(rows) < 2 else
             safe_t_test([p.score_a for p in rows], [p.score_b for p in rows]).e_minus)
    crossed = ErtcMonitor().consume_diffs([x - y for x, y in zip(cand, base)])
    p1 = evaluate_p1(len(rows), minus, crossed, ledger_sigstore_verdict)
    p2 = evaluate_p2(cand, base, p_base=p_base, margin_safety=margin_safety)
    return PromotionResult(p1.passed and p2.passed, p1, p2, admitted, quarantined)


def serialize_decision_record(gate: str, verdict: str, e_value: float) -> str:
    _require(type(gate) is str and gate in {"P1", "P2", "P3", "ERTC", "SAFE_T"})
    _require(type(verdict) is str and verdict in _VERDICTS and _real(e_value) and e_value >= 0)
    record = dict(schema="csl.savi-decision/v1", gate=gate, verdict=verdict,
                  e_value_str=repr(0.0 if e_value == 0 else float(e_value)))
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


register("e_process_mixture", combine_e_processes)
register("ertc_paired", ErtcMonitor)
register("ertc_unpaired", lambda **kwargs: ErtcMonitor("unpaired", **kwargs))
register("safe_t_test", safe_t_test)
assert_no_banned_estimators(registry=ESTIMATOR_REGISTRY, roots=())

if __name__ == "__main__":
    assert_no_banned_estimators()
    print("PASS: no banned estimators found")
