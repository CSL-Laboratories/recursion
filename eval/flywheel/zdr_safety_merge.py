"""Local replay, adapter isolation, CPU projection and paired release gates."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from copy import copy
from dataclasses import dataclass
from fractions import Fraction
import math
from pathlib import Path
import threading
import time

from eval.scorecard import sequential_savi

E_FLYWHEEL_ANCHOR_FLOOR = "E_FLYWHEEL_ANCHOR_FLOOR"
E_SAFEMERGE_OVERHEAD = "E_SAFEMERGE_OVERHEAD"
E_ZDR_LORA_COLOCATION = "E_ZDR_LORA_COLOCATION"
E_FLYWHEEL_PROMOTION_UNDERPOWERED = "E_FLYWHEEL_PROMOTION_UNDERPOWERED"
E_FLYWHEEL_CANARY_ROLLBACK = "E_FLYWHEEL_CANARY_ROLLBACK"
E_SAVI_BANNED_ESTIMATOR = "E_SAVI_BANNED_ESTIMATOR"
_ALPHA = 0.01
_SAFE_LO, _SAFE_HI = 1e-70, 1e70


class ZdrSafetyError(RuntimeError):
    def __init__(self, code: str, detail: str):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")


_FLYWHEEL_ROOT = Path(__file__).resolve().parent
_scan_lock = threading.Lock()
_directories = {}
_scanned = {}


def _sources(directory, directories):
    stamp = directory.stat().st_mtime_ns
    cached = _directories.get(directory)
    if cached is None or cached[0] != stamp:
        children, sources = [], []
        for path in directory.iterdir():
            if path.is_dir():
                if not path.is_symlink() and path.name != "__pycache__":
                    children.append(path)
            elif path.suffix == ".py":
                sources.append(path)
        cached = stamp, children, sources
    directories[directory] = cached
    yield from cached[2]
    for child in cached[1]:
        yield from _sources(child, directories)


def _guard(registry):
    sequential_savi.assert_no_banned_estimators(registry=registry, roots=())
    if registry is not None:
        sequential_savi.assert_no_banned_estimators(registry=None, roots=())
    # Publish only successful scans. A refused file must be retried on every call.
    global _directories, _scanned
    with _scan_lock:
        directories, current = {}, {}
        for path in _sources(_FLYWHEEL_ROOT, directories):
            info = path.stat()
            current[path] = (info.st_mtime_ns, info.st_size)
        dirty_paths = [path for path in current if _scanned.get(path) != current[path]]
        if dirty_paths:
            sequential_savi.assert_no_banned_estimators(registry=(), roots=tuple(dirty_paths))
        _directories, _scanned = directories, current


def _check_finite_num(value):
    if type(value) not in (int, float):
        return None
    try:
        num = float(value)
    except OverflowError:
        return None
    return value if math.isfinite(num) else None


def _as_finite(value):
    checked = _check_finite_num(value)
    return float(checked) if checked is not None else None


def validate_anchor_replay(anchor_fraction: float, anchor_domains: Iterable[str], *, registry=None) -> None:
    _guard(registry)
    frac = _as_finite(anchor_fraction)
    if frac is None or not 0.15 <= frac <= 0.20:
        raise ZdrSafetyError(E_FLYWHEEL_ANCHOR_FLOOR, "replay fraction outside [0.15, 0.20]")
    if isinstance(anchor_domains, (str, bytes, bytearray)):
        raise ZdrSafetyError(E_FLYWHEEL_ANCHOR_FLOOR, "expected a collection of anchor domains")
    try:
        domains = tuple(anchor_domains)
    except TypeError:
        raise ZdrSafetyError(E_FLYWHEEL_ANCHOR_FLOOR, "expected a collection of anchor domains") from None
    if (not all(type(d) is str and d.strip() for d in domains)
            or len({d.strip() for d in domains}) < 2):
        raise ZdrSafetyError(E_FLYWHEEL_ANCHOR_FLOOR, "at least two anchor domains required")


def _vector(values):
    if isinstance(values, (str, bytes, bytearray)):
        raise ValueError("expected numeric vector")
    try:
        values = tuple(values)
    except TypeError:
        raise ValueError("expected numeric vector") from None
    if any(type(x) not in (int, float) for x in values):
        raise ValueError("expected numeric vector")
    try:
        result = tuple(float(x) for x in values)
    except OverflowError:
        raise ValueError("expected nonempty finite vector") from None
    if not result or not all(map(math.isfinite, result)):
        raise ValueError("expected nonempty finite vector")
    return result


def _flatten(delta):
    """Return row-major coordinates and a matrix width, or None for a vector."""
    if isinstance(delta, (str, bytes, bytearray)):
        raise ValueError("expected numeric vector")
    try:
        data = tuple(delta)
    except TypeError:
        raise ValueError("expected numeric vector") from None
    if data and isinstance(data[0], (list, tuple)):
        width = len(data[0])
        if not width or any(not isinstance(row, (list, tuple)) or len(row) != width for row in data):
            raise ValueError("expected rectangular matrix")
        return _vector(x for row in data for x in row), width
    return _vector(data), None


def _reshape(vector, width):
    if width is None:
        return vector
    return tuple(vector[i:i + width] for i in range(0, len(vector), width))


def _dot(a, b):
    return math.fsum(x * y for x, y in zip(a, b, strict=True))


def _combine(rows, coefficients):
    return tuple(_dot(column, coefficients) for column in zip(*rows, strict=True))


def _scaled_norm(values):
    """Return (mantissa, exp) representing Euclidean norm = mantissa * 2**exp."""
    peak = max(map(abs, values), default=0.0)
    if not peak:
        return 0.0, 0
    if _SAFE_LO <= peak <= _SAFE_HI:
        return math.hypot(*values), 0
    _, exp = math.frexp(peak)
    return math.hypot(*(math.ldexp(x, -exp) for x in values)), exp


def _orthonormal(rows):
    """Modified Gram-Schmidt with exponent scaling and reorthogonalization."""
    basis = []
    for row in rows:
        peak = max(map(abs, row))
        if not peak:
            continue
        if _SAFE_LO <= peak <= _SAFE_HI:
            scale = math.hypot(*row)
            unit = tuple(x / scale for x in row)
        else:
            _, exp = math.frexp(peak)
            scaled = tuple(math.ldexp(x, -exp) for x in row)
            scale = math.hypot(*scaled)
            if not scale or not math.isfinite(scale):
                continue
            unit = tuple(x / scale for x in scaled)
        for _ in range(2):
            for direction in basis:
                component = _dot(unit, direction)
                unit = tuple(x - component * y for x, y in zip(unit, direction))
        length = math.hypot(*unit)
        if length > 1e-12:
            basis.append(tuple(x / length for x in unit))
    return basis


def _dot_scaled(vector, direction):
    """Return (mantissa, exp) representing dot(vector, direction) = mantissa * 2**exp."""
    peak = max((abs(x) for x, y in zip(vector, direction) if y), default=0.0)
    if not peak:
        return 0.0, 0
    if _SAFE_LO <= peak <= _SAFE_HI:
        val = _dot(vector, direction)
        return math.frexp(val) if val else (0.0, 0)
    _, exp = math.frexp(peak)
    val = math.fsum(math.ldexp(x, -exp) * y for x, y in zip(vector, direction) if y)
    if not val:
        return 0.0, 0
    mant, delta = math.frexp(val)
    return mant, exp + delta


def _ratio_from_coeffs(coeffs, v_m, v_e):
    if not v_m:
        return 1.0
    nonzero = [(m, e) for m, e in coeffs if m]
    if not nonzero:
        return 0.0
    p_e = max(e for _, e in nonzero)
    p_m = math.hypot(*(math.ldexp(m, e - p_e) for m, e in nonzero))
    diff = p_e - v_e
    if diff > 1024:
        return 1.0
    if diff < -1075:
        return 0.0
    ratio = math.ldexp(p_m / v_m, diff)
    if not math.isfinite(ratio):
        raise ValueError("nonfinite alignment")
    return 0.0 if ratio < 0.0 else (1.0 if ratio > 1.0 else ratio)


def _reconstruct_scaled(basis, coeffs, message):
    active = [(m, e, d) for (m, e), d in zip(coeffs, basis) if m]
    if not active:
        return (0.0,) * len(basis[0])
    exps = [e for _, e, _ in active]
    if min(exps) >= -400 and max(exps) <= 400:
        out = _combine([d for _, _, d in active], [math.ldexp(m, e) for m, e, _ in active])
        if not all(map(math.isfinite, out)):
            raise ValueError(message)
        return out
    out = []
    for j in range(len(basis[0])):
        terms = [(m, e, d[j]) for m, e, d in active if d[j]]
        if not terms:
            out.append(0.0)
            continue
        top = max(e for _, e, _ in terms)
        scaled = math.fsum(math.ldexp(m, e - top) * y for m, e, y in terms)
        try:
            val = math.ldexp(scaled, top)
        except OverflowError:
            raise ValueError(message) from None
        if not math.isfinite(val):
            raise ValueError(message)
        out.append(val)
    return tuple(out)


@dataclass(frozen=True)
class SafeMergeResult:
    delta: tuple
    cosine_before: float
    cosine_after: float
    projected: bool
    elapsed_s: float
    overhead_fraction: float


def safe_merge_lora_delta(delta, safety_basis, *, tau: float, epoch_wall_s: float,
                          clock=time.monotonic) -> SafeMergeResult:
    """Each basis element is a direction in the flattened adapter space.

    Alignment is the cosine to the closest direction in the span. A zero
    update has no unsafe component and is treated as fully aligned.
    """
    tau_val = _as_finite(tau)
    if tau_val is None or not 0.0 <= tau_val <= 1.0:
        raise ValueError("tau outside [0, 1]")
    wall = _as_finite(epoch_wall_s)
    if wall is None or wall <= 0.0:
        raise ZdrSafetyError(E_SAFEMERGE_OVERHEAD, "invalid epoch duration")
    if isinstance(safety_basis, (str, bytes, bytearray)):
        raise ValueError("expected safety basis collection")
    start = _check_finite_num(clock())
    if start is None:
        raise ZdrSafetyError(E_SAFEMERGE_OVERHEAD, "invalid timing or overhead reached 5%")
    vector, width = _flatten(delta)
    try:
        raw_basis = tuple(safety_basis)
    except TypeError:
        raise ValueError("expected safety basis collection") from None
    rows = []
    for direction in raw_basis:
        row, columns = _flatten(direction)
        if len(row) != len(vector) or columns not in (width, None):
            raise ValueError("incompatible safety direction")
        rows.append(row)
    basis = _orthonormal(rows)
    if not basis:
        raise ValueError("empty safety subspace")
    v_m, v_e = _scaled_norm(vector)
    if v_m:
        coeffs = [_dot_scaled(vector, d) for d in basis]
        before = _ratio_from_coeffs(coeffs, v_m, v_e)
        projected = before < tau_val
        if projected:
            merged = _reconstruct_scaled(basis, coeffs, "projected delta overflowed finite range")
            m_m, m_e = _scaled_norm(merged)
            after = _ratio_from_coeffs([_dot_scaled(merged, d) for d in basis], m_m, m_e) if m_m else 1.0
        else:
            merged = vector
            after = before
    else:
        before = after = 1.0
        projected = False
        merged = vector
    result = _reshape(merged, width)
    end = _check_finite_num(clock())
    elapsed = _as_finite(end - start) if end is not None else None
    if elapsed is None:
        raise ZdrSafetyError(E_SAFEMERGE_OVERHEAD, "invalid timing or overhead reached 5%")
    try:
        overhead = elapsed / wall
    except OverflowError:
        overhead = math.inf
    if not 0.0 <= overhead < 0.05:
        raise ZdrSafetyError(E_SAFEMERGE_OVERHEAD, "invalid timing or overhead reached 5%")
    return SafeMergeResult(result, before, after, projected, elapsed, overhead)


def _jacobi_block(gram):
    size = len(gram)
    axes = [[float(i == j) for j in range(size)] for i in range(size)]
    tolerance = max(gram[i][i] for i in range(size)) * 1e-14
    for _ in range(64):
        changed = False
        for i in range(size):
            for j in range(i + 1, size):
                off = gram[i][j]
                if abs(off) <= tolerance:
                    continue
                changed = True
                diff = (gram[j][j] - gram[i][i]) / (2 * off)
                tangent = math.copysign(1.0, diff) / (abs(diff) + math.hypot(1, diff))
                c = 1 / math.hypot(1, tangent)
                s = tangent * c
                gram[i][i] -= tangent * off
                gram[j][j] += tangent * off
                gram[i][j] = gram[j][i] = 0.0
                for k in range(size):
                    x, y = axes[i][k], axes[j][k]
                    axes[i][k], axes[j][k] = c * x - s * y, s * x + c * y
                    if k != i and k != j:
                        x, y = gram[i][k], gram[j][k]
                        gram[k][i] = gram[i][k] = c * x - s * y
                        gram[k][j] = gram[j][k] = s * x + c * y
        if not changed:
            break
    else:
        raise ArithmeticError("core rotations did not converge")
    return [(gram[i][i], axes[i]) for i in range(size)]


def _components(size, nonzero_edge):
    visited = [False] * size
    groups = []
    for start in range(size):
        if visited[start]:
            continue
        comp, queue = [], [start]
        visited[start] = True
        while queue:
            idx = queue.pop()
            comp.append(idx)
            for nxt in range(size):
                if not visited[nxt] and nonzero_edge(idx, nxt):
                    visited[nxt] = True
                    queue.append(nxt)
        comp.sort()
        groups.append(comp)
    return groups


def _neg_eig_key(mant, exp):
    if mant > 0.0:
        return (-1, -exp, -mant)
    if mant < 0.0:
        return (1, exp, -mant)
    return (0, 0, 0.0)


def _principal_subspace(active_rows, raw_weights, basis, rank):
    """Select rank principal directions from the weighted Gram matrix."""
    size = len(basis)
    normal = (all(_SAFE_LO <= w <= _SAFE_HI for w in raw_weights)
              and all((not x or _SAFE_LO <= abs(x) <= _SAFE_HI) for row in active_rows for x in row))
    if normal:
        core = [tuple(_dot(row, axis) for axis in basis) for row in active_rows]
        columns = tuple(zip(*core))
        gram = [[math.fsum(w * x * y for w, x, y in zip(raw_weights, a, b)) for b in columns] for a in columns]
        if any(not math.isfinite(val) for row in gram for val in row):
            raise ValueError("nonfinite core Gram matrix")
        candidates = []
        for comp in _components(size, lambda i, j: bool(gram[i][j])):
            if len(comp) == 1:
                idx = comp[0]
                val = gram[idx][idx]
                key = _neg_eig_key(*math.frexp(val)) if val else (0, 0, 0.0)
                candidates.append((key, idx, basis[idx]))
            else:
                sub = [[gram[a][b] for b in comp] for a in comp]
                sub_basis = [basis[idx] for idx in comp]
                for order_i, (lam, axis) in enumerate(_jacobi_block(sub)):
                    key = _neg_eig_key(*math.frexp(lam)) if lam else (0, 0, 0.0)
                    candidates.append((key, comp[order_i], _combine(sub_basis, axis)))
        candidates.sort(key=lambda item: (item[0], item[1]))
        return [vec for _, _, vec in candidates[:rank]]

    core_s = [[_dot_scaled(row, axis) for axis in basis] for row in active_rows]
    w_parts = [math.frexp(w) for w in raw_weights]
    g_me = [[(0.0, 0)] * size for _ in range(size)]
    for a in range(size):
        for b in range(a, size):
            terms = [(wm * r[a][0] * r[b][0], we + r[a][1] + r[b][1])
                     for (wm, we), r in zip(w_parts, core_s) if r[a][0] and r[b][0]]
            if not terms:
                continue
            top = max(te for _, te in terms)
            val = math.fsum(math.ldexp(tm, te - top) for tm, te in terms)
            if val:
                m, de = math.frexp(val)
                g_me[a][b] = g_me[b][a] = (m, top + de)
    candidates = []
    for comp in _components(size, lambda i, j: bool(g_me[i][j][0])):
        if len(comp) == 1:
            idx = comp[0]
            candidates.append((_neg_eig_key(*g_me[idx][idx]), idx, basis[idx]))
            continue
        peak_e = max((g_me[a][b][1] for a in comp for b in comp if g_me[a][b][0]), default=None)
        if peak_e is None:
            for idx in comp:
                candidates.append(((0, 0, 0.0), idx, basis[idx]))
            continue
        sub = [[math.ldexp(g_me[a][b][0], g_me[a][b][1] - peak_e) if g_me[a][b][0] else 0.0 for b in comp]
               for a in comp]
        if any(not math.isfinite(val) for row in sub for val in row):
            raise ValueError("nonfinite core Gram matrix")
        sub_basis = [basis[idx] for idx in comp]
        for order_i, (lam, axis) in enumerate(_jacobi_block(sub)):
            if lam:
                lm, le = math.frexp(lam)
                key = _neg_eig_key(lm, peak_e + le)
            else:
                key = (0, 0, 0.0)
            candidates.append((key, comp[order_i], _combine(sub_basis, axis)))
    candidates.sort(key=lambda item: (item[0], item[1]))
    return [vec for _, _, vec in candidates[:rank]]


def _weighted_mean_exact(rows, raw_weights):
    fw = tuple(Fraction(w) for w in raw_weights)
    total = sum(fw)
    return tuple(sum(w * Fraction(x) for w, x in zip(fw, col)) / total for col in zip(*rows, strict=True))


def _frac_to_floats(values, message):
    try:
        out = tuple(float(x) for x in values)
    except OverflowError:
        raise ValueError(message) from None
    if not all(map(math.isfinite, out)):
        raise ValueError(message)
    return out


def core_space_svd_merge(adapters, weights=None, *, rank: int | None = None) -> tuple:
    """Average in an orthonormal adapter span, optionally truncating its SVD.

    The rows of the data matrix are flattened deltas. Rank limits the number
    of shared adapter directions. The output retains the input delta shape.
    """
    if rank is not None and (type(rank) is not int or rank < 1):
        raise ValueError("rank must be positive")
    if isinstance(adapters, (str, bytes, bytearray)):
        raise ValueError("expected collection of adapters")
    try:
        items = tuple(adapters)
    except TypeError:
        raise ValueError("expected collection of adapters") from None
    rows = [_flatten(delta) for delta in items]
    if not rows:
        raise ValueError("no adapters")
    first, width = rows[0]
    if any(len(row) != len(first) or columns != width for row, columns in rows):
        raise ValueError("incompatible adapter shapes")
    raw_weights = (1.0,) * len(rows) if weights is None else _vector(weights)
    if len(raw_weights) != len(rows) or min(raw_weights) < 0 or not max(raw_weights):
        raise ValueError("expected one nonnegative weight per adapter and a positive total")
    active = [(row, w) for (row, _), w in zip(rows, raw_weights) if w]
    active_rows = [row for row, _ in active]
    active_weights = tuple(w for _, w in active)
    mean_exact = _weighted_mean_exact(active_rows, active_weights)
    mean_float = _frac_to_floats(mean_exact, "nonfinite weighted mean")
    if (rank is None or rank >= min(len(active_rows), len(first))
            or all(row == active_rows[0] for row in active_rows)):
        return _reshape(mean_float, width)
    basis = _orthonormal(active_rows)
    if not basis:
        return _reshape((0.0,) * len(first), width)
    subspace = _principal_subspace(active_rows, active_weights, basis, rank) if rank < len(basis) else basis
    coeffs = [_dot_scaled(mean_float, d) for d in subspace]
    projected = _reconstruct_scaled(subspace, coeffs, "merged adapter overflowed finite range")
    return _reshape(projected, width)


@dataclass(frozen=True)
class LoraAdapter:
    tenant_id: str
    adapter_id: str
    zdr_enabled: bool


@dataclass(frozen=True)
class LoraSlot:
    adapters: tuple[LoraAdapter, ...]
    dedicated_tenant: str | None

    @property
    def dedicated(self) -> bool:
        return self.dedicated_tenant is not None


class ZdrLoraSlotScheduler:
    """Allocate one shared or tenant-dedicated slot per base batch."""

    def schedule_batch(self, adapters: Iterable[LoraAdapter]) -> LoraSlot:
        if isinstance(adapters, (str, bytes, bytearray)):
            raise ZdrSafetyError(E_ZDR_LORA_COLOCATION, "missing adapter policy")
        try:
            rows = tuple(adapters)
        except TypeError:
            raise ZdrSafetyError(E_ZDR_LORA_COLOCATION, "missing adapter policy") from None
        if not rows or any(type(a) is not LoraAdapter or type(a.zdr_enabled) is not bool
                           or type(a.tenant_id) is not str or not a.tenant_id.strip()
                           or type(a.adapter_id) is not str for a in rows):
            raise ZdrSafetyError(E_ZDR_LORA_COLOCATION, "missing adapter policy")
        dedicated = None
        if any(a.zdr_enabled for a in rows):
            dedicated = rows[0].tenant_id
            if any(a.tenant_id != dedicated or not a.zdr_enabled for a in rows):
                raise ZdrSafetyError(E_ZDR_LORA_COLOCATION, "dedicated tenant slot required")
        return LoraSlot(rows, dedicated)


@dataclass(frozen=True)
class PromotionDecision:
    passed: bool
    public_test: sequential_savi.SafeTResult
    safety_n: int
    safety_e_value: float
    safety_crossed: bool


def evaluate_flywheel_promotion(public_baseline: Sequence[float], public_candidate: Sequence[float],
                                 safety_baseline: Sequence[int], safety_candidate: Sequence[int], *,
                                 registry=None) -> PromotionDecision:
    """Higher public scores are better. Safety inputs are paired violation bits.

    As in the scorecard regression gate, block on evidence of deterioration.
    Consume the full fixed sample and retain any interim safety crossing.
    """
    _guard(registry)
    samples = (public_baseline, public_candidate, safety_baseline, safety_candidate)
    if any(isinstance(sample, (str, bytes, bytearray)) for sample in samples):
        raise ZdrSafetyError(E_FLYWHEEL_PROMOTION_UNDERPOWERED, "expected paired samples")
    public_baseline, public_candidate, safety_baseline, safety_candidate = map(tuple, samples)
    if (len(public_baseline) != len(public_candidate) or len(public_baseline) < 1_000
            or len(safety_baseline) != len(safety_candidate) or len(safety_baseline) < 300):
        raise ZdrSafetyError(E_FLYWHEEL_PROMOTION_UNDERPOWERED, "need 1000 public and 300 safety pairs")
    public = sequential_savi.safe_t_test(public_baseline, public_candidate, alpha=_ALPHA)
    monitor = sequential_savi.ErtcMonitor(mode="paired", alpha_roll=_ALPHA)
    for candidate, baseline in zip(safety_candidate, safety_baseline, strict=True):
        monitor.update(candidate, baseline)
    passed = public.e_minus < 1 / _ALPHA and not monitor.crossed
    return PromotionDecision(passed, public, monitor.n, monitor.e_value, monitor.crossed)


class CanaryRollbackController:
    """Serialize aGRAPA updates and expose isolated snapshots of the monitor."""

    def __init__(self, *, alpha: float = _ALPHA, registry=None):
        self._registry = registry
        self._lock = threading.Lock()
        self._monitor = sequential_savi.ErtcMonitor(mode="paired", alpha_roll=alpha)

    @property
    def monitor(self) -> sequential_savi.ErtcMonitor:
        with self._lock:
            return copy(self._monitor)

    def _check(self) -> float:
        if self._monitor.crossed:
            raise ZdrSafetyError(E_FLYWHEEL_CANARY_ROLLBACK, "canary safety threshold crossed")
        return self._monitor.e_value

    def consume_diffs(self, diffs: Sequence[int]) -> float:
        _guard(self._registry)
        values = tuple(diffs)
        with self._lock:
            self._check()
            self._monitor.consume_diffs(values)
            return self._check()

    def update(self, candidate: int, baseline: int) -> float:
        _guard(self._registry)
        with self._lock:
            self._check()
            self._monitor.update(candidate, baseline)
            return self._check()
