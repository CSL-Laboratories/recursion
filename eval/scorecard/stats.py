"""Exact paired statistics: McNemar's exact test, a paired bootstrap (percentile and BCa), Holm's step-down.

* McNemar, exact and two-sided: only the discordant pairs count. With b and c the two discordant counts and
  n = b + c, p = min(1, 2 * sum_{i <= min(b, c)} C(n, i) / 2**n), as a ``Fraction``. Hand values:
  (5, 0) -> 1/16, (5, 1) -> 7/32, (6, 2) -> 37/128.
* Paired bootstrap: each resample draws task indices with replacement from a SHA-256 counter stream
  (``SHA-256(domain || seed || counter)``, rejection-sampled, so unbiased) and takes the mean of the paired
  differences at those indices: the two arms are always resampled together. The percentile interval is
  read at nearest ranks; the BCa interval adjusts those ranks by the bias and the jackknife acceleration.
  Every value returned is an exact ``Fraction`` drawn from the bootstrap distribution; the BCa rank is
  computed in floating point and quantised to 1e-9 before it becomes an integer rank.
* Holm-Bonferroni: hypotheses sorted by (p, name), so ties are ordered by name; the step-down stops at the
  first non-rejection, and adjusted p-values are the running maximum of min(1, (m - i) p).
"""
from __future__ import annotations

import hashlib
import math
from fractions import Fraction
from statistics import NormalDist

STREAM_DOMAIN = b"recursion-scorecard-bootstrap/1\x00"
_QUANT = 10 ** 9


def mcnemar_exact(pairs) -> dict:
    """Exact two-sided McNemar over paired outcomes [(a_passed, b_passed), ...]."""
    pairs = [(bool(a), bool(b)) for a, b in pairs]
    discordant = [(a, b) for a, b in pairs if a != b]
    n10 = sum(1 for a, b in discordant if a and not b)
    n01 = len(discordant) - n10
    n = len(discordant)
    tail = sum(math.comb(n, i) for i in range(min(n10, n01) + 1))
    return {"n10": n10, "n01": n01, "p": min(Fraction(1), Fraction(2 * tail, 2 ** n))}


class CounterStream:
    """Deterministic 64-bit draws: SHA-256(domain || seed || counter), 4 draws per block."""

    def __init__(self, seed: bytes):
        self._seed = bytes(seed)
        self._counter = 0
        self._buffer = []

    def next64(self) -> int:
        if not self._buffer:
            block = hashlib.sha256(STREAM_DOMAIN + self._seed + self._counter.to_bytes(8, "big")).digest()
            self._counter += 1
            self._buffer = [int.from_bytes(block[i:i + 8], "big") for i in (24, 16, 8, 0)]
        return self._buffer.pop()

    def below(self, n: int) -> int:
        """Uniform in 0..n-1 by rejection, so no residue bias."""
        if n < 1:
            raise ValueError("n must be positive")
        limit = (1 << 64) - (1 << 64) % n
        while True:
            value = self.next64()
            if value < limit:
                return value % n


def _rank(q: Fraction, count: int) -> int:
    """The nearest rank for quantile q in a list of ``count`` values, clamped to 1..count."""
    return min(count, max(1, math.ceil(q * count)))


def paired_bootstrap(a, b, *, resamples: int, seed: bytes, level=Fraction(19, 20)) -> dict:
    """Paired bootstrap of mean(a - b): estimate, percentile interval and BCa interval, all Fractions."""
    a, b = [Fraction(x) for x in a], [Fraction(x) for x in b]
    if len(a) != len(b) or not a:
        raise ValueError("a and b must be paired and non-empty")
    if isinstance(resamples, bool) or not isinstance(resamples, int) or resamples < 1:
        raise ValueError("resamples must be a positive int")
    level = Fraction(level)
    if not 0 < level < 1:
        raise ValueError("level must be in (0, 1)")
    n = len(a)
    den = math.lcm(*(x.denominator for x in a + b))
    ia, ib = [int(x * den) for x in a], [int(x * den) for x in b]
    stream = CounterStream(seed)
    totals = []
    for _ in range(resamples):
        total = 0
        for _ in range(n):
            i = stream.below(n)
            total += ia[i] - ib[i]
        totals.append(total)
    totals.sort()
    scale = n * den
    observed = sum(ia) - sum(ib)
    tail = (1 - level) / 2
    pct = tuple(Fraction(totals[_rank(q, resamples) - 1], scale) for q in (tail, 1 - tail))
    if len(set(x - y for x, y in zip(ia, ib))) == 1:
        return {"estimate": Fraction(observed, scale), "percentile": pct, "bca": pct, "resamples": resamples}
    # BCa: bias from the share below the estimate (ties count half), acceleration from the jackknife.
    below = sum(1 for t in totals if t < observed) + Fraction(sum(1 for t in totals if t == observed), 2)
    share = min(max(below / resamples, Fraction(1, 2 * resamples)), 1 - Fraction(1, 2 * resamples))
    normal = NormalDist()
    z0 = normal.inv_cdf(float(share))
    diffs = [x - y for x, y in zip(ia, ib)]
    mean = Fraction(sum(diffs), n)
    u = [Fraction(d) - mean for d in diffs]  # proportional to the jackknife deviations
    square = sum(x * x for x in u)
    accel = float(sum(x ** 3 for x in u)) / (6.0 * float(square) ** 1.5) if n > 1 and square else 0.0
    bca = []
    for q in (tail, 1 - tail):
        z = normal.inv_cdf(min(math.nextafter(1.0, 0.0), max(math.nextafter(0.0, 1.0), float(q))))
        denom = 1.0 - accel * (z0 + z)
        adjusted = normal.cdf(z0 + (z0 + z) / denom) if denom > 0 else (0.0 if q < Fraction(1, 2) else 1.0)
        bca.append(Fraction(totals[_rank(Fraction(round(adjusted * _QUANT), _QUANT), resamples) - 1], scale))
    return {"estimate": Fraction(observed, scale), "percentile": pct, "bca": tuple(bca), "resamples": resamples}


def holm(pvalues, alpha) -> list:
    """Holm-Bonferroni over [(name, p), ...]: rows sorted by (p, name) with adjusted p and the decision."""
    alpha = Fraction(alpha)
    rows = [(Fraction(p), str(name)) for name, p in pvalues]
    if len({name for _p, name in rows}) != len(rows):
        raise ValueError("hypothesis names must be unique")
    rows.sort()
    m = len(rows)
    out = []
    running = Fraction(0)
    rejecting = True
    for index, (p, name) in enumerate(rows):
        running = max(running, min(Fraction(1), (m - index) * p))
        rejecting = rejecting and p <= alpha / (m - index)
        out.append({"name": name, "p": p, "adjusted": running, "reject": rejecting})
    return out
