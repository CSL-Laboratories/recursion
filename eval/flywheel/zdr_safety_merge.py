"""Local replay, adapter isolation, CPU projection and paired release gates."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from copy import copy
from dataclasses import dataclass
from fractions import Fraction
from itertools import chain
import math
from operator import mul
from pathlib import Path
import sys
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
_NUMERIC = frozenset((int, float))
# Between these magnitudes no product of two coordinates leaves the normal float range, and no norm overflows.
_LOW, _HIGH = 2.0 ** -480, 2.0 ** 1000
_DEPENDENT = 1e-12  # a row whose part outside the span of the earlier rows is at most this, relative, is dropped
_FULL_ALIGNMENT = 1 - 1e-12  # a full projection can measure this much under 1.0, so tau is not held above it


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


def validate_anchor_replay(anchor_fraction: float, anchor_domains: Iterable[str], *, registry=None) -> None:
    _guard(registry)
    if type(anchor_fraction) not in (int, float) or not 0.15 <= anchor_fraction <= 0.20:
        raise ZdrSafetyError(E_FLYWHEEL_ANCHOR_FLOOR, "replay fraction outside [0.15, 0.20]")
    if isinstance(anchor_domains, (str, bytes, bytearray)):
        raise ZdrSafetyError(E_FLYWHEEL_ANCHOR_FLOOR, "expected a collection of anchor domains")
    domains = tuple(anchor_domains)
    if (not all(isinstance(d, str) and d.strip() for d in domains)
            or len({d.strip() for d in domains}) < 2):
        raise ZdrSafetyError(E_FLYWHEEL_ANCHOR_FLOOR, "at least two anchor domains required")


def _vector(values):
    values = tuple(values)
    if not _NUMERIC.issuperset(map(type, values)):
        raise ValueError("expected numeric vector")
    result = tuple(map(float, values))
    if not result or not all(map(math.isfinite, result)):
        raise ValueError("expected nonempty finite vector")
    return result


def _flatten(delta):
    """Return row-major coordinates and a matrix width, or None for a vector."""
    data = tuple(delta)
    if data and isinstance(data[0], (list, tuple)):
        width = len(data[0])
        if not width or any(len(row) != width for row in data):
            raise ValueError("expected rectangular matrix")
        return _vector(x for row in data for x in row), width
    return _vector(data), None


def _reshape(vector, width):
    if width is None:
        return vector
    return tuple(vector[i:i + width] for i in range(0, len(vector), width))


def _dot(a, b):
    if len(a) != len(b):
        raise ValueError("vector lengths differ")
    return math.fsum(map(mul, a, b))


def _rescale(vector):
    """Divide by the power of two that puts the peak coordinate in [1, 2).

    Norms of the result neither overflow nor vanish. A coordinate far below the
    peak can vanish, so use the result for its norm or direction only.
    """
    peak = max(map(abs, vector))
    scale = math.ldexp(1.0, math.frexp(peak)[1] - 1) if peak else 1.0
    return tuple(x / scale for x in vector), scale


def _orthonormal(rows):
    """Modified Gram-Schmidt with reorthogonalization for nearly parallel rows."""
    basis = []
    for row in rows:
        length = math.hypot(*row)
        if not length:
            continue
        if not sys.float_info.min <= length < math.inf:
            row, _ = _rescale(row)
            length = math.hypot(*row)
        unit = tuple(x / length for x in row)
        for _ in range(2):
            for direction in basis:
                component = _dot(unit, direction)
                unit = tuple(x - component * y for x, y in zip(unit, direction))
        length = math.hypot(*unit)
        if length > _DEPENDENT:
            basis.append(tuple(x / length for x in unit))
    return basis


def _combine(rows, coefficients):
    return tuple(_dot(column, coefficients) for column in zip(*rows, strict=True))


def _project(vector, basis):
    return _combine(basis, tuple(_dot(vector, direction) for direction in basis))


def _integers(vector):
    """Return the exact integer multiple of a float vector by a power of two, and that power."""
    ratios = tuple(x.as_integer_ratio() for x in vector)
    scale = max(denominator for _, denominator in ratios)
    return tuple(numerator * (scale // denominator) for numerator, denominator in ratios), scale


def _project_exactly(vector, rows):
    """Project onto the span of the input rows in rational arithmetic: nothing overflows, vanishes or is rounded.

    An already normalized basis would not do: its rounding, times a huge vector,
    can exceed the projection. Gram-Schmidt runs on the weights of the rows, so
    only inner products read the coordinates. Dependent rows are dropped as in
    ``_orthonormal``.
    """
    vector, scale = _integers(vector)
    rows = [_integers(row)[0] for row in rows]  # the scale of a row does not change the span
    targets = [sum(map(mul, row, vector)) for row in rows]
    basis, total = [], (Fraction(0),) * len(rows)
    for index, row in enumerate(rows):
        products = [sum(map(mul, row, other)) for other in rows]
        weights = tuple(Fraction(i == index) for i in range(len(rows)))
        for direction, square in basis:
            component = sum(map(mul, direction, products)) / square
            weights = tuple(x - component * y for x, y in zip(weights, direction))
        square = sum(map(mul, weights, products))
        if square > Fraction(_DEPENDENT) ** 2 * products[index]:
            basis.append((weights, square))
            component = sum(map(mul, weights, targets)) / square
            total = tuple(x + component * y for x, y in zip(total, weights))
    shared = math.lcm(*(x.denominator for x in total))
    total = tuple(int(x * shared) for x in total)
    return tuple(Fraction(sum(map(mul, column, total)), shared * scale) for column in zip(*rows, strict=True))


def _alignment(vector, projection):
    length = math.hypot(*vector)
    if not length:
        return 1.0
    ratio = math.hypot(*projection) / length
    if not math.isfinite(ratio):  # min(1.0, nan) is 1.0, which would pass as fully aligned
        raise ValueError("non-finite safety alignment")
    return min(1.0, ratio)


def _measure(vector, basis, rows):
    """Return the alignment of a vector and its projection, exact where floats would lose a coordinate.

    ``basis`` is ``_orthonormal(rows)``. The exact projection reads the rows themselves.
    """
    length = math.hypot(*vector)
    if not length:
        return 1.0, vector
    if length <= _HIGH and min(map(abs, filter(None, chain(vector, *basis)))) >= _LOW:
        projection = _project(vector, basis)
        return _alignment(vector, projection), projection
    projection = _project_exactly(vector, rows)
    unit, scale = _rescale(vector)
    scale = Fraction(scale)
    return _alignment(unit, tuple(float(x / scale) for x in projection)), projection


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
    update has no unsafe component and is treated as fully aligned. The
    cosine after a projection is that of the rounded coordinates returned, and
    a projection that rounding moves back under tau is refused with ValueError.
    """
    if type(tau) not in (int, float) or not 0 <= tau <= 1:
        raise ValueError("tau outside [0, 1]")
    if type(epoch_wall_s) not in (int, float) or not 0 < epoch_wall_s < math.inf:
        raise ZdrSafetyError(E_SAFEMERGE_OVERHEAD, "invalid epoch duration")
    start = clock()
    vector, width = _flatten(delta)
    rows = []
    for direction in safety_basis:
        row, columns = _flatten(direction)
        if len(row) != len(vector) or columns not in (width, None):
            raise ValueError("incompatible safety direction")
        rows.append(row)
    basis = _orthonormal(rows)
    if not basis:
        raise ValueError("empty safety subspace")
    before, projection = _measure(vector, basis, rows)
    projected = before < tau
    merged, after = vector, before
    if projected:
        try:  # a projected coordinate can exceed the largest input one
            merged = tuple(map(float, projection))
        except OverflowError:
            raise ValueError("safety projection exceeds the float range") from None
        after, _ = _measure(merged, basis, rows)
        if after < min(tau, _FULL_ALIGNMENT):
            raise ValueError("rounding defeats the safety projection")
    result = _reshape(merged, width)
    elapsed = clock() - start
    overhead = elapsed / epoch_wall_s
    if not 0 <= overhead < 0.05:
        raise ZdrSafetyError(E_SAFEMERGE_OVERHEAD, "invalid timing or overhead reached 5%")
    return SafeMergeResult(result, before, after, projected, elapsed, overhead)


def _principal_directions(core, weights, rank):
    """Right singular directions of the sqrt-weighted rows in a small core.

    Cyclic Jacobi rotations diagonalize the symmetric Gram matrix. Track
    eigenvectors as rows, retaining the input order on equal eigenvalues.
    """
    size = len(core[0])
    columns = tuple(zip(*core))
    gram = [[math.fsum(w * x * y for w, x, y in zip(weights, a, b))
             for b in columns] for a in columns]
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
    order = sorted(range(size), key=lambda i: -gram[i][i])
    return [axes[i] for i in order[:rank]]


def core_space_svd_merge(adapters, weights=None, *, rank: int | None = None) -> tuple:
    """Average in an orthonormal adapter span, optionally truncating its SVD.

    The rows of the data matrix are flattened deltas. Rank limits the number
    of shared adapter directions. The output retains the input delta shape.
    """
    if rank is not None and (type(rank) is not int or rank < 1):
        raise ValueError("rank must be positive")
    rows = [_flatten(delta) for delta in adapters]
    if not rows:
        raise ValueError("no adapters")
    first, width = rows[0]
    if any(len(row) != len(first) or columns != width for row, columns in rows):
        raise ValueError("incompatible adapter shapes")
    weights = (1.0,) * len(rows) if weights is None else _vector(weights)
    if len(weights) != len(rows) or min(weights) < 0 or not max(weights):
        raise ValueError("expected one nonnegative weight per adapter and a positive total")
    total = math.fsum(weights)
    weights = tuple(w / total for w in weights)
    basis = _orthonormal(row for (row, _), w in zip(rows, weights) if w)
    if not basis:
        return _reshape((0.0,) * len(first), width)
    core = [tuple(_dot(row, axis) for axis in basis) for row, _ in rows]
    mean = _combine(core, weights)
    if rank is not None and rank < len(basis):
        mean = _project(mean, _principal_directions(core, weights, rank))
    return _reshape(_combine(basis, mean), width)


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
        rows = tuple(adapters)
        if not rows or any(type(a.zdr_enabled) is not bool or type(a.tenant_id) is not str
                           or not a.tenant_id.strip() for a in rows):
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
