"""Privacy lanes first, then cost: a local, metadata-only router across local, key, subscription and vendor lanes.

A request names its sensitivity; a lane names its privacy class. The router answers which lane a request may
use and what it should cost there. It never sees a prompt, opens no socket, reads no file and keeps nothing on
disk. It is a seam the daemon can call; nothing here is wired into a start path yet.

Three stages, in this order:

1. The privacy lane (``admitted_lanes``). A static table maps each sensitivity to the lane classes it may use.
   ``PRIVATE_REPO``, ``RESTRICTED_SECRET_ADJACENT`` and ``AIR_GAPPED_ONLY`` never reach a subscription lane or a
   lane with mandatory telemetry, whatever the price, latency, warm cache, budget, breaker state or selector.
   The stage reads no clock, cache, price or health. A second, independent check (``boundary_holds``) runs on
   its answer, and a lane that breaks the boundary refuses the whole request before any state is touched.
   Anything that is not an exact ``Sensitivity`` member is refused; ``parse_sensitivity`` maps wire text and
   refuses every other spelling.
2. Health and budget. A lane whose breaker is open, whose probe slot is taken, that is rate limited, too small,
   missing a capability, too slow for the request or too dear for either budget is excluded with one reason.
3. Selection. The lowest integer utility (exact cost plus a latency weight) wins and an exact tie goes to the
   lexically first ``lane_id``, whatever order the lanes were registered in. ``round_robin`` walks the same
   lexical ring.

Money is ``Decimal`` only, in a context this module owns (precision 18, exponent limits +-999999, every signal
trapped), so a caller's context, a huge exponent, NaN, sNaN, a subclass or float transport is refused in
constant time. A route reserves the full cold price; ``complete`` settles it exactly once and releases a warm
discount only when the caller confirms the cache hit. A reservation that is never completed expires after
``reservation_ttl_ns``: the reaper frees its in-flight slot and any probe slot, counts it as a failure of its
lane, and keeps the charge (or refunds it, with ``refund_expired=True``).

The KV affinity table is bounded (LRU over capacity, TTL over time); a clock sample older than the last one is a
miss, and the router refuses to route on a clock that moved backwards. ``kv_digest`` keys a cacheable token span
by a trust-domain namespace, so two workspaces never share a cache key. Use one router per trust domain and
budget; state lives in memory and does not survive a restart.

Receipts are canonical ASCII JSON with timestamps checked against RFC 3339 and against the range a UTC
``datetime`` can hold, after the offset is applied.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import (ROUND_HALF_EVEN, Clamped, Context, Decimal, DecimalException, DivisionByZero, FloatOperation,
                     Inexact, InvalidOperation, Overflow, Rounded, Subnormal, Underflow, localcontext)
from enum import Enum
from itertools import islice
from threading import Lock, RLock
from types import MappingProxyType

__all__ = [
    "Breaker", "BudgetLedger", "KvAffinity", "Lane", "LanePrivacy", "NoCompliantLaneError",
    "Policy", "PrivacyBoundaryError", "PrivacyCostRouter", "Rates", "Rejection", "Request",
    "RoutingReceipt", "Sensitivity",
    "admitted_lanes", "boundary_holds", "canonical_usd", "kv_digest", "loads_receipt", "money",
    "parse_sensitivity", "quote", "utility", "validate_receipt", "validate_rfc3339",
]

MAX_NS = 2**63 - 1
MAX_LANES = 256
CAPABILITIES = frozenset({"tools", "vision", "structured_json"})

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_USD = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,12})?")
_USD_WIRE = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{0,11}[1-9])?")
_DIGEST = re.compile(r"[a-f0-9]{64}")
_TIME = re.compile(
    r"(?P<year>[0-9]{4})-(?P<month>[0-9]{2})-(?P<day>[0-9]{2})"
    r"T(?P<hour>[0-9]{2}):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])(?:\.(?P<frac>[0-9]{1,9}))?"
    r"(?:Z|(?P<sign>[+-])(?P<off_h>[01][0-9]|2[0-3]):(?P<off_m>[0-5][0-9]))"
)
_KV_DOMAIN = b"csl-kv-affinity/1\x00"


# ----------------------------------------------------------------------------------------------- classes


class Sensitivity(Enum):
    PUBLIC_OPEN_SOURCE = "PUBLIC_OPEN_SOURCE"
    PRIVATE_REPO = "PRIVATE_REPO"
    RESTRICTED_SECRET_ADJACENT = "RESTRICTED_SECRET_ADJACENT"
    AIR_GAPPED_ONLY = "AIR_GAPPED_ONLY"


class LanePrivacy(Enum):
    LOCAL_ZERO_EGRESS = "LOCAL_ZERO_EGRESS"
    BYOK_ZDR_CONTRACT = "BYOK_ZDR_CONTRACT"
    SUBSCRIPTION_PUBLIC_ONLY = "SUBSCRIPTION_PUBLIC_ONLY"
    TELEMETRY_MANDATORY_UNTRUSTED = "TELEMETRY_MANDATORY_UNTRUSTED"


class Breaker(Enum):
    READY = "READY"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


_SENSITIVITY_BY_TEXT = MappingProxyType({member.value: member for member in Sensitivity})
_REASONS = frozenset((
    "DISABLED", "POLICY_DENIED", "AIR_GAPPED", "SENSITIVITY_DENIED", "TELEMETRY_DISABLED",
    "CIRCUIT_OPEN", "HALF_OPEN_IN_FLIGHT", "RATE_LIMITED", "IN_FLIGHT_LIMIT", "CONTEXT_WINDOW",
    "CAPABILITY_MISMATCH", "LATENCY_SLA", "PER_REQUEST_BUDGET", "SESSION_BUDGET", "LOWER_UTILITY", "ROUND_ROBIN",
))


def parse_sensitivity(text: object) -> Sensitivity:
    """The member whose value is exactly ``text``; any other value (another spelling, a subclass) is refused."""
    if type(text) is not str or text not in _SENSITIVITY_BY_TEXT:
        raise ValueError("unknown sensitivity")
    return _SENSITIVITY_BY_TEXT[text]


# ----------------------------------------------------------------------------------------------- checks


def validate_id(value: object) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise ValueError("invalid request, lane or model id")
    return value


def check_int(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"expected an integer in [{low}, {high}]")
    return value


def check_flag(value: object) -> bool:
    if type(value) is not bool:
        raise ValueError("expected a real boolean")
    return value


def _ids(values: object) -> frozenset:
    if type(values) not in (set, frozenset, tuple, list) or len(values) > MAX_LANES:
        raise ValueError("expected a bounded collection of identifiers")
    return frozenset(validate_id(x) for x in tuple(values))


def _caps(values: object) -> frozenset:
    caps = _ids(values)
    if not caps <= CAPABILITIES:
        raise ValueError("unknown capability")
    return caps


def validate_rfc3339(text: object) -> str:
    """An RFC 3339 instant: ``T``, seconds 00..59, 1..9 fraction digits, ``Z`` or an offset up to 23:59.

    The calendar date must exist, the hour is at most 23, and the instant, moved to UTC, must lie in
    ``[datetime.min, datetime.max]`` (0001-01-01T00:00:00Z through 9999-12-31T23:59:59.999999Z), so a
    consumer that converts it with ``astimezone(timezone.utc)`` never overflows. Sub-microsecond digits
    beyond ``datetime.max`` are refused too.
    """
    if type(text) is not str or not 20 <= len(text) <= 35:
        raise ValueError("invalid timestamp type or length")
    match = _TIME.fullmatch(text)
    if match is None:
        raise ValueError("invalid RFC 3339 syntax")
    digits = (match["frac"] or "").ljust(9, "0")
    try:
        local = datetime(int(match["year"]), int(match["month"]), int(match["day"]), int(match["hour"]),
                         int(match["minute"]), int(match["second"]), int(digits[:6]))
    except ValueError as exc:
        raise ValueError("invalid calendar date") from exc
    offset = timedelta(0)
    if match["sign"] is not None:
        offset = timedelta(hours=int(match["off_h"]), minutes=int(match["off_m"]))
        if match["sign"] == "-":
            offset = -offset
    try:
        instant = local - offset
    except OverflowError as exc:
        raise ValueError("UTC instant out of range") from exc
    if instant == datetime.max and int(digits[6:]) > 0:
        raise ValueError("UTC instant out of range")
    return text


def _utc_stamp(wall: object) -> str:
    if type(wall) is not datetime or wall.utcoffset() is None:
        raise ValueError("expected an aware datetime from the wall clock")
    try:
        utc = wall.astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError("UTC instant out of range") from exc
    return validate_rfc3339("%04d-%02d-%02dT%02d:%02d:%02d.%06dZ" % (
        utc.year, utc.month, utc.day, utc.hour, utc.minute, utc.second, utc.microsecond))


# ----------------------------------------------------------------------------------------------- money


# localcontext copies the template's flags and traps for each operation, independent
# of the caller's context. The template itself never performs arithmetic.
_EXACT = Context(prec=18, Emax=999999, Emin=-999999, clamp=0, capitals=1, rounding=ROUND_HALF_EVEN,
                 flags=[], traps=[Clamped, DivisionByZero, FloatOperation, Inexact, InvalidOperation,
                                  Overflow, Rounded, Subnormal, Underflow])


_QUANTA = tuple(Decimal((0, (1,), exp)) for exp in range(-12, 6))


def money(value: object) -> Decimal:
    """USD as text (up to six whole and twelve fractional digits) or an exact ``Decimal`` in the same bounds."""
    if type(value) is str:
        if len(value) > 19 or _USD.fullmatch(value) is None:
            raise ValueError("expected an unsigned decimal USD amount")
        return Decimal(value)
    if type(value) is not Decimal or not value.is_finite() or value.is_signed():
        raise ValueError("expected an unsigned finite Decimal or USD text")
    if not -12 <= value.adjusted() <= 5:
        raise ValueError("USD magnitude out of bounds")
    if not any(value.same_quantum(q) for q in _QUANTA):
        raise ValueError("USD scale out of bounds")
    try:
        with localcontext(_EXACT) as ctx:
            return ctx.create_decimal(value)
    except DecimalException as exc:
        raise ValueError("USD precision out of bounds") from exc


def canonical_usd(value: object) -> str:
    """The shortest exact plain spelling, ``0`` for zero."""
    amount = money(value)
    with localcontext(_EXACT):
        text = format(amount, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


@dataclass(frozen=True, slots=True)
class Rates:
    """USD per million tokens, at most five whole and six fractional digits each."""

    input_per_million: Decimal | str
    cached_per_million: Decimal | str
    output_per_million: Decimal | str

    def __post_init__(self) -> None:
        for name in ("input_per_million", "cached_per_million", "output_per_million"):
            rate = money(getattr(self, name))
            if rate.adjusted() > 4 or rate.as_tuple().exponent < -6:
                raise ValueError("expected up to five whole and six fractional digits")
            object.__setattr__(self, name, rate)
        if self.cached_per_million > self.input_per_million:
            raise ValueError("cached rate exceeds the uncached rate")


def quote(rates: Rates, input_tokens: int, kv_tokens: int, output_tokens: int, hit: bool) -> Decimal:
    """Exact price. The whole input is billed cold unless a matching KV span is warm."""
    if type(rates) is not Rates or type(hit) is not bool:
        raise ValueError("expected Rates and a boolean hit")
    check_int(input_tokens, 0, 1_000_000)
    check_int(kv_tokens, 0, input_tokens)
    check_int(output_tokens, 0, 1_000_000)
    cached = kv_tokens if hit else 0
    # The sum is below 2e11 with at most six fractional digits: 18 digits, exact.
    with localcontext(_EXACT):
        total = ((input_tokens - cached) * rates.input_per_million + cached * rates.cached_per_million
                 + output_tokens * rates.output_per_million)
        return total.scaleb(-6)


def utility(cost_usd: object, p95_ms: int, usd_per_ms: object) -> int:
    """Lower wins: cost plus latency times weight, in integer trillionths of a USD."""
    cost, weight = money(cost_usd), money(usd_per_ms)
    check_int(p95_ms, 0, 1_000_000)
    if weight > Decimal("0.1"):
        raise ValueError("latency weight exceeds 0.1 USD/ms")
    with localcontext(_EXACT):
        return _score(cost, p95_ms, weight)


def _score(cost: Decimal, p95_ms: int, weight: Decimal) -> int:
    return int(cost.scaleb(12)) + p95_ms * int(weight.scaleb(12))


class BudgetLedger:
    """One session budget. ``rejection`` is advisory; ``try_charge`` checks and charges atomically."""

    def __init__(self, session_budget_usd: object) -> None:
        self._budget = money(session_budget_usd)
        self._spent = Decimal(0)
        self._lock = Lock()

    @property
    def session_budget_usd(self) -> Decimal:
        return self._budget

    @property
    def spent(self) -> Decimal:
        with self._lock:
            return self._spent

    def _reason(self, cost: Decimal, cap: Decimal) -> str | None:
        if cost > cap:
            return "PER_REQUEST_BUDGET"
        # Compare against what remains: the difference always fits 18 digits, a rejected sum may not.
        if cost > self._budget - self._spent:
            return "SESSION_BUDGET"
        return None

    def _remaining(self) -> Decimal:
        with self._lock, localcontext(_EXACT):
            return self._budget - self._spent

    def rejection(self, cost: object, per_request_max_usd: object) -> str | None:
        return self._rejection(money(cost), money(per_request_max_usd))

    def _rejection(self, cost: Decimal, cap: Decimal) -> str | None:
        with self._lock, localcontext(_EXACT):
            return self._reason(cost, cap)

    def try_charge(self, cost: object, per_request_max_usd: object) -> bool:
        cost, cap = money(cost), money(per_request_max_usd)
        with self._lock, localcontext(_EXACT):
            if self._reason(cost, cap) is not None:
                return False
            self._spent += cost
            return True

    def refund(self, amount: object) -> None:
        amount = money(amount)
        with self._lock, localcontext(_EXACT):
            if amount > self._spent:
                raise ValueError("refund exceeds the charged total")
            self._spent -= amount


# ----------------------------------------------------------------------------------------------- KV affinity


def kv_digest(namespace: object, span: object) -> str:
    """SHA-256 of a cacheable leading token span, separated by trust domain: equal spans in two
    namespaces never share a digest, so one workspace cannot probe another's warm cache."""
    validate_id(namespace)
    if type(span) is not bytes:
        raise ValueError("expected the span as bytes")
    digest = hashlib.sha256(_KV_DOMAIN + namespace.encode("ascii") + b"\x00")
    digest.update(span)
    return digest.hexdigest()


def _kv_key(lane_id: object, model_id: object, digest: object, tokens: object, now_ns: object) -> tuple:
    validate_id(lane_id)
    validate_id(model_id)
    if type(digest) is not str or _DIGEST.fullmatch(digest) is None:
        raise ValueError("expected lowercase SHA-256 hex")
    check_int(tokens, 1, 1_000_000)
    check_int(now_ns, 0, MAX_NS)
    return lane_id, model_id, digest


class KvAffinity:
    """Bounded table of warm KV spans. Callers supply monotonic nanoseconds.

    Separate expiry and recency orders: expired spans leave before an unexpired one is evicted for space.
    A read promotes recency without renewing the TTL; a new observation renews it. A sample older than the
    last one proves nothing and reads as a miss.
    """

    def __init__(self, capacity: int, ttl_ns: int) -> None:
        self._capacity = check_int(capacity, 1, 1_000_000)
        self._ttl_ns = check_int(ttl_ns, 1, MAX_NS)
        self._tokens: OrderedDict = OrderedDict()
        self._expiry: OrderedDict = OrderedDict()
        self._last_ns = -1
        self._lock = Lock()

    def _advance(self, now_ns: int) -> bool:
        if now_ns < self._last_ns:
            return False
        self._last_ns = now_ns
        while self._expiry:
            oldest, expires_ns = next(iter(self._expiry.items()))
            if now_ns < expires_ns:
                break
            del self._expiry[oldest]
            del self._tokens[oldest]
        return True

    def hit(self, lane_id, model_id, digest, tokens, now_ns) -> bool:
        key = _kv_key(lane_id, model_id, digest, tokens, now_ns)
        with self._lock:
            if not self._advance(now_ns) or self._tokens.get(key) != tokens:
                return False
            self._tokens.move_to_end(key)
            return True

    def remember(self, lane_id, model_id, digest, tokens, now_ns) -> None:
        key = _kv_key(lane_id, model_id, digest, tokens, now_ns)
        with self._lock:
            if not self._advance(now_ns):
                return
            self._tokens[key] = tokens
            self._tokens.move_to_end(key)
            self._expiry[key] = min(MAX_NS, now_ns + self._ttl_ns)
            self._expiry.move_to_end(key)
            if len(self._tokens) > self._capacity:
                victim, _ = self._tokens.popitem(last=False)
                del self._expiry[victim]

    def __len__(self) -> int:
        with self._lock:
            return len(self._tokens)


# ----------------------------------------------------------------------------------------------- inputs


@dataclass(frozen=True, slots=True)
class Policy:
    allow_zdr_for_restricted: bool = False
    allow_telemetry: bool = False
    allowed_lane_ids: frozenset[str] | None = None

    def __post_init__(self) -> None:
        check_flag(self.allow_zdr_for_restricted)
        check_flag(self.allow_telemetry)
        if self.allowed_lane_ids is not None:
            object.__setattr__(self, "allowed_lane_ids", _ids(self.allowed_lane_ids))


@dataclass(frozen=True, slots=True)
class Lane:
    lane_id: str
    privacy: LanePrivacy
    model_id: str
    rates: Rates
    context_window: int = 100_000
    capabilities: frozenset[str] = frozenset()
    cold_p95_ms: int = 200
    warm_p95_ms: int = 50
    enabled: bool = True

    def __post_init__(self) -> None:
        validate_id(self.lane_id)
        validate_id(self.model_id)
        if type(self.privacy) is not LanePrivacy or type(self.rates) is not Rates:
            raise ValueError("expected LanePrivacy and Rates")
        check_int(self.context_window, 1, 2_000_000)
        check_int(self.cold_p95_ms, 0, 1_000_000)
        check_int(self.warm_p95_ms, 0, self.cold_p95_ms)
        check_flag(self.enabled)
        object.__setattr__(self, "capabilities", _caps(self.capabilities))


@dataclass(frozen=True, slots=True)
class Request:
    request_id: str
    sensitivity: Sensitivity
    input_tokens: int
    output_tokens: int
    kv_tokens: int = 0
    kv_sha256: str | None = field(default=None, repr=False)
    required_capabilities: frozenset[str] = frozenset()
    max_p95_ms: int = 1_000_000
    per_request_max_usd: Decimal | str = "1"

    def __post_init__(self) -> None:
        validate_id(self.request_id)
        if type(self.sensitivity) is not Sensitivity:
            raise ValueError("unknown sensitivity")
        check_int(self.input_tokens, 0, 1_000_000)
        check_int(self.output_tokens, 0, 1_000_000)
        check_int(self.kv_tokens, 0, self.input_tokens)
        if self.kv_tokens:
            if type(self.kv_sha256) is not str or _DIGEST.fullmatch(self.kv_sha256) is None:
                raise ValueError("expected a lowercase KV span SHA-256")
        elif self.kv_sha256 is not None:
            raise ValueError("a KV digest without KV tokens")
        check_int(self.max_p95_ms, 0, 1_000_000)
        object.__setattr__(self, "required_capabilities", _caps(self.required_capabilities))
        object.__setattr__(self, "per_request_max_usd", money(self.per_request_max_usd))


@dataclass(frozen=True, slots=True, order=True)
class Rejection:
    lane_id: str
    reason: str


# ----------------------------------------------------------------------------------------------- stage 1


_LOCAL = frozenset({LanePrivacy.LOCAL_ZERO_EGRESS})
_LOCAL_ZDR = _LOCAL | {LanePrivacy.BYOK_ZDR_CONTRACT}
_ALL = _LOCAL_ZDR | {LanePrivacy.SUBSCRIPTION_PUBLIC_ONLY, LanePrivacy.TELEMETRY_MANDATORY_UNTRUSTED}
_BASE = MappingProxyType({
    Sensitivity.PUBLIC_OPEN_SOURCE: _ALL,
    Sensitivity.PRIVATE_REPO: _LOCAL_ZDR,
    Sensitivity.RESTRICTED_SECRET_ADJACENT: _LOCAL,
    Sensitivity.AIR_GAPPED_ONLY: _LOCAL,
})
_PUBLIC_ONLY = frozenset({LanePrivacy.SUBSCRIPTION_PUBLIC_ONLY, LanePrivacy.TELEMETRY_MANDATORY_UNTRUSTED})


def boundary_holds(sensitivity: object, privacy: object, air_gapped: bool) -> bool:
    """The hard boundary, checked apart from the table: only public work reaches a subscription or telemetry
    lane, and air-gapped work (or any work on an air-gapped router) reaches only a local lane."""
    if type(sensitivity) is not Sensitivity or type(privacy) is not LanePrivacy:
        return False
    if air_gapped or sensitivity is Sensitivity.AIR_GAPPED_ONLY:
        return privacy is LanePrivacy.LOCAL_ZERO_EGRESS
    if privacy in _PUBLIC_ONLY:
        return sensitivity is Sensitivity.PUBLIC_OPEN_SOURCE
    return True


def admitted_lanes(request: Request, lanes, policy: Policy | None = None, *,
                   air_gapped: bool = False) -> tuple[tuple[Lane, ...], tuple[Rejection, ...]]:
    """``(admitted, rejected)``. No price, cache, clock or health is read; no opt-in loosens a stricter rule."""
    policy = Policy() if policy is None else policy
    if type(request) is not Request or type(policy) is not Policy:
        raise ValueError("expected Request and Policy")
    check_flag(air_gapped)
    allowed = _BASE.get(request.sensitivity, frozenset())
    if request.sensitivity is Sensitivity.RESTRICTED_SECRET_ADJACENT and policy.allow_zdr_for_restricted:
        allowed = _LOCAL_ZDR
    admitted, rejected, seen = [], [], set()
    for lane in lanes:
        if type(lane) is not Lane or lane.lane_id in seen or len(seen) >= MAX_LANES:
            raise ValueError(f"expected at most {MAX_LANES} uniquely named lanes")
        seen.add(lane.lane_id)
        if not lane.enabled:
            reason = "DISABLED"
        elif policy.allowed_lane_ids is not None and lane.lane_id not in policy.allowed_lane_ids:
            reason = "POLICY_DENIED"
        elif air_gapped and lane.privacy is not LanePrivacy.LOCAL_ZERO_EGRESS:
            reason = "AIR_GAPPED"
        elif lane.privacy not in allowed:
            reason = "SENSITIVITY_DENIED"
        elif lane.privacy is LanePrivacy.TELEMETRY_MANDATORY_UNTRUSTED and not policy.allow_telemetry:
            reason = "TELEMETRY_DISABLED"
        else:
            admitted.append(lane)
            continue
        rejected.append(Rejection(lane.lane_id, reason))
    return tuple(admitted), tuple(rejected)


# ----------------------------------------------------------------------------------------------- receipts


class NoCompliantLaneError(Exception):
    """No lane may take the request. Carries the first decisive reason per lane and never a digest."""

    def __init__(self, request: Request, rejected) -> None:
        self.request_id = request.request_id
        self.sensitivity = request.sensitivity
        self.rejected_lanes = tuple(sorted(rejected))
        super().__init__("no compliant lane for " + self.request_id + " ("
                         + ", ".join(r.lane_id + "=" + r.reason for r in self.rejected_lanes) + ")")

    @property
    def reasons(self) -> dict[str, str]:
        return {row.lane_id: row.reason for row in self.rejected_lanes}


class PrivacyBoundaryError(RuntimeError):
    """The lane table admitted a lane the hard boundary forbids; the request is refused and nothing changes."""


@dataclass(frozen=True, slots=True)
class RoutingReceipt:
    request_id: str
    sensitivity: Sensitivity
    selected_lane: str
    rejected_lanes: tuple[Rejection, ...]
    estimated_cost_usd: Decimal
    kv_affinity_hit: bool
    predicted_p95_ms: int
    decided_at: str
    privacy_boundary_passed: bool = field(default=True, init=False)

    def to_dict(self) -> dict:
        return validate_receipt({
            "request_id": self.request_id,
            "sensitivity": self.sensitivity.value,
            "selected_lane": self.selected_lane,
            "rejected_lanes": [{"lane_id": r.lane_id, "reason": r.reason} for r in self.rejected_lanes],
            "estimated_cost_usd": canonical_usd(self.estimated_cost_usd),
            "kv_affinity_hit": self.kv_affinity_hit,
            "predicted_p95_ms": self.predicted_p95_ms,
            "privacy_boundary_passed": self.privacy_boundary_passed,
            "decided_at": self.decided_at,
        })

    def canonical_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False)


_FIELDS = frozenset(("request_id", "sensitivity", "selected_lane", "rejected_lanes", "estimated_cost_usd",
                     "kv_affinity_hit", "privacy_boundary_passed", "decided_at", "predicted_p95_ms"))
_REJECTION_FIELDS = frozenset(("lane_id", "reason"))


def _exact_keys(value: object, fields: frozenset) -> dict:
    if type(value) is not dict or len(value) != len(fields):
        raise ValueError("expected an object with exactly the known fields")
    obj = value.copy()
    if any(type(key) is not str for key in obj) or obj.keys() != fields:
        raise ValueError("unexpected or missing field")
    return obj


def validate_receipt(mapping: object) -> dict:
    """Check a receipt made of built-in JSON values and return a detached copy."""
    obj = _exact_keys(mapping, _FIELDS)
    validate_id(obj["request_id"])
    winner = validate_id(obj["selected_lane"])
    validate_rfc3339(obj["decided_at"])
    parse_sensitivity(obj["sensitivity"])
    if type(obj["estimated_cost_usd"]) is not str or _USD_WIRE.fullmatch(obj["estimated_cost_usd"]) is None:
        raise ValueError("expected canonical decimal USD")
    if type(obj["kv_affinity_hit"]) is not bool or obj["privacy_boundary_passed"] is not True:
        raise ValueError("invalid receipt flags")
    latency = obj["predicted_p95_ms"]
    if type(latency) is not int or not 0 <= latency <= 1_000_000:
        raise ValueError("invalid p95 latency")
    rows = obj["rejected_lanes"]
    if type(rows) is not list or len(rows) > MAX_LANES - 1:
        raise ValueError(f"expected a list of at most {MAX_LANES - 1} rejected lanes")
    checked, previous = [], ""
    for row in rows:
        item = _exact_keys(row, _REJECTION_FIELDS)
        lane_id = validate_id(item["lane_id"])
        if lane_id <= previous or lane_id == winner:
            raise ValueError("expected distinct, sorted rejected lanes without the winner")
        if type(item["reason"]) is not str or item["reason"] not in _REASONS:
            raise ValueError("unknown rejection reason")
        checked.append(item)
        previous = lane_id
    obj["rejected_lanes"] = checked
    return obj


def _unique_object(pairs) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _refuse_number(_token: str):
    raise ValueError("expected an integer JSON number")


def _bounded_int(token: str) -> int:
    if len(token) > 7:
        raise ValueError("oversized JSON integer")
    return int(token)


def loads_receipt(text: object) -> dict:
    """Read one JSON receipt: unique keys, integer numbers only, at most 65536 characters."""
    if type(text) is not str or len(text) > 65_536:
        raise ValueError("expected at most 65536 characters of JSON text")
    try:
        value = json.loads(text, object_pairs_hook=_unique_object, parse_int=_bounded_int,
                           parse_constant=_refuse_number, parse_float=_refuse_number)
    except RecursionError as exc:
        raise ValueError("excessive JSON nesting") from exc
    return validate_receipt(value)


# ----------------------------------------------------------------------------------------------- router


@dataclass(slots=True)
class _Health:
    open_until: int = 0
    limited_until: int = 0
    probing: bool = False
    generation: int = 0

    def state(self, now: int) -> Breaker:
        if now < self.open_until:
            return Breaker.OPEN
        return Breaker.HALF_OPEN if self.open_until else Breaker.READY

    def trip(self, now: int, duration: int) -> None:
        # _reap/complete saturate at MAX_NS. Explicit route/open_circuit/rate_limit refuse overflow via _now(span).
        self.open_until = max(self.open_until, min(MAX_NS, now + duration))
        self.probing = False
        self.generation += 1


@dataclass(frozen=True, slots=True)
class _Prediction:
    lane: Lane
    hit: bool
    p95: int
    price: Decimal
    reserve: Decimal


@dataclass(frozen=True, slots=True)
class _Reservation:
    receipt: RoutingReceipt
    generation: int
    kv_key: tuple | None = field(repr=False)
    reserve: Decimal
    discount: Decimal
    deadline_ns: int


class PrivacyCostRouter:
    """Route once, then complete that receipt exactly once (or let the reaper expire it).

    The full cold price is held while work is outstanding. Only a trusted confirmation releases a predicted
    warm discount. One router per trust domain and budget.
    """

    def __init__(self, lanes, *, policy: Policy | None = None, air_gapped: bool = False,
                 session_budget_usd: object = "1000", usd_per_ms: object = "0.000001",
                 cache_capacity: int = 1024, cache_ttl_ns: int = 60_000_000_000,
                 failure_cooldown_ns: int = 10_000_000_000, max_in_flight: int = 4096,
                 reservation_ttl_ns: int = 300_000_000_000, refund_expired: bool = False,
                 strategy: str = "utility", clock_ns=time.monotonic_ns, wall_clock=None) -> None:
        try:
            items = tuple(islice(iter(lanes), MAX_LANES + 1))
        except TypeError as exc:
            raise ValueError("expected an iterable of lanes") from exc
        if len(items) > MAX_LANES or any(type(lane) is not Lane for lane in items):
            raise ValueError(f"expected up to {MAX_LANES} lanes")
        self._lanes = tuple(sorted(items, key=lambda lane: lane.lane_id))
        self._health = {lane.lane_id: _Health() for lane in self._lanes}
        if len(self._health) != len(self._lanes):
            raise ValueError("duplicate lane id")
        policy = Policy() if policy is None else policy
        if type(policy) is not Policy or not callable(clock_ns):
            raise ValueError("invalid policy or clock")
        if wall_clock is not None and not callable(wall_clock):
            raise ValueError("invalid wall clock")
        if type(strategy) is not str or strategy not in ("utility", "round_robin"):
            raise ValueError("invalid strategy")
        self._policy = policy
        self._air_gapped = check_flag(air_gapped)
        self._strategy = strategy
        self._cursor = ""
        self._weight = money(usd_per_ms)
        if self._weight > Decimal("0.1"):
            raise ValueError("latency weight exceeds 0.1 USD/ms")
        self._ledger = BudgetLedger(session_budget_usd)
        self._cache = KvAffinity(cache_capacity, cache_ttl_ns)
        self._cooldown = check_int(failure_cooldown_ns, 1, MAX_NS)
        self._maximum = check_int(max_in_flight, 1, 1_000_000)
        self._reservation_ttl = check_int(reservation_ttl_ns, 1, MAX_NS)
        self._refund_expired = check_flag(refund_expired)
        self._pending: OrderedDict[int, _Reservation] = OrderedDict()
        self._expired = 0
        self._clock_ns = clock_ns
        self._wall_clock = wall_clock if wall_clock is not None else (lambda: datetime.now(timezone.utc))
        self._last_ns = -1
        self._lock = RLock()

    # -- clock, health, reaper (callers hold self._lock)

    def _now(self, span: int = 0) -> int:
        now = check_int(self._clock_ns(), 0, MAX_NS)
        if now < self._last_ns:
            raise ValueError("monotonic clock moved backwards")
        if span and now > MAX_NS - span:
            raise ValueError("deadline exceeds MAX_NS")
        self._last_ns = now
        return now

    def _get_health(self, lane_id: object) -> _Health:
        if validate_id(lane_id) not in self._health:
            raise ValueError("unknown lane")
        return self._health[lane_id]

    def _reap(self, now: int) -> int:
        # Deadlines are now + one constant TTL on a clock that never goes back, so insertion order is deadline order.
        reaped = 0
        while self._pending:
            key, item = next(iter(self._pending.items()))
            if item.deadline_ns > now:
                break
            del self._pending[key]
            if self._refund_expired:
                self._ledger.refund(item.reserve)
            health = self._health[item.receipt.selected_lane]
            if health.generation == item.generation:
                health.trip(now, self._cooldown)
            reaped += 1
        self._expired += reaped
        return reaped

    # -- operator inputs

    def open_circuit(self, lane_id: str, duration_ns: int) -> None:
        check_int(duration_ns, 1, MAX_NS)
        with self._lock:
            health = self._get_health(lane_id)
            now = self._now(duration_ns)
            health.trip(now, duration_ns)

    def rate_limit(self, lane_id: str, duration_ns: int) -> None:
        check_int(duration_ns, 1, MAX_NS)
        with self._lock:
            health = self._get_health(lane_id)
            now = self._now(duration_ns)
            health.limited_until = max(health.limited_until, now + duration_ns)

    def breaker_state(self, lane_id: str) -> Breaker:
        with self._lock:
            return self._get_health(lane_id).state(self._now())

    def reap(self) -> int:
        """Expire every reservation whose deadline has passed; returns how many."""
        with self._lock:
            return self._reap(self._now())

    @property
    def spent_usd(self) -> Decimal:
        """Settled charges plus the full cold price of every outstanding reservation."""
        with self._lock:
            return self._ledger.spent

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    @property
    def expired_count(self) -> int:
        with self._lock:
            return self._expired

    @property
    def cache_entries(self) -> int:
        with self._lock:
            return len(self._cache)

    # -- routing

    def _unavailable(self, request: Request, lane: Lane, now: int) -> str | None:
        health = self._health[lane.lane_id]
        if health.state(now) is Breaker.OPEN: return "CIRCUIT_OPEN"
        if health.probing: return "HALF_OPEN_IN_FLIGHT"
        if now < health.limited_until: return "RATE_LIMITED"
        if len(self._pending) >= self._maximum: return "IN_FLIGHT_LIMIT"
        if request.input_tokens + request.output_tokens > lane.context_window: return "CONTEXT_WINDOW"
        if not request.required_capabilities <= lane.capabilities: return "CAPABILITY_MISMATCH"
        return None

    @staticmethod
    def _key(request: Request, lane: Lane) -> tuple | None:
        if request.kv_tokens:
            return lane.lane_id, lane.model_id, request.kv_sha256, request.kv_tokens
        return None

    def _predict(self, request: Request, lane: Lane, now: int) -> _Prediction:
        key = self._key(request, lane)
        hit = key is not None and self._cache.hit(*key, now)
        p95 = lane.warm_p95_ms if hit else lane.cold_p95_ms
        args = lane.rates, request.input_tokens, request.kv_tokens, request.output_tokens
        reserve = quote(*args, False)
        return _Prediction(lane, hit, p95, quote(*args, True) if hit else reserve, reserve)

    def _choose(self, candidates: list) -> _Prediction:
        if self._strategy == "round_robin":
            # Candidates keep the lexical order; continue around the ring after the last winner.
            for candidate in candidates:
                if candidate.lane.lane_id > self._cursor:
                    return candidate
            return candidates[0]
        # Predictions use exact quotes, validated latencies and the router's checked weight.
        with localcontext(_EXACT):
            return min(candidates, key=lambda p: (_score(p.price, p.p95, self._weight), p.lane.lane_id))

    def route(self, request: Request) -> RoutingReceipt:
        if type(request) is not Request:
            raise ValueError("expected a Request")
        # Stage 1 reads only immutable inputs and runs outside the lock.
        admitted, denied = admitted_lanes(request, self._lanes, self._policy, air_gapped=self._air_gapped)
        leaks = sorted(lane.lane_id for lane in admitted
                       if not boundary_holds(request.sensitivity, lane.privacy, self._air_gapped))
        if leaks:
            raise PrivacyBoundaryError("lane table admitted " + ", ".join(leaks) + " for "
                                       + request.sensitivity.value)
        rejected = list(denied)
        if not admitted:
            # A request every lane refuses touches no clock, cache, price, health or budget.
            raise NoCompliantLaneError(request, rejected)
        stamp = _utc_stamp(self._wall_clock())
        with self._lock:
            now = self._now(self._reservation_ttl)
            self._reap(now)
            remaining = self._ledger._remaining()
            candidates = []
            with localcontext(_EXACT):
                for lane in admitted:
                    reason = self._unavailable(request, lane, now)
                    if reason is None:
                        prediction = self._predict(request, lane, now)
                        if prediction.p95 > request.max_p95_ms: reason = "LATENCY_SLA"
                        elif prediction.reserve > request.per_request_max_usd: reason = "PER_REQUEST_BUDGET"
                        elif prediction.reserve > remaining: reason = "SESSION_BUDGET"
                    if reason is None: candidates.append(prediction)
                    else: rejected.append(Rejection(lane.lane_id, reason))
            if not candidates: raise NoCompliantLaneError(request, rejected)
            chosen = self._choose(candidates)
            winner = chosen.lane.lane_id
            label = "LOWER_UTILITY" if self._strategy == "utility" else "ROUND_ROBIN"
            rejected.extend(Rejection(p.lane.lane_id, label) for p in candidates if p is not chosen)
            receipt = RoutingReceipt(request.request_id, request.sensitivity, winner,
                                     tuple(sorted(r for r in rejected if r.lane_id != winner)), chosen.price,
                                     chosen.hit, chosen.p95, stamp)
            health = self._health[winner]
            with localcontext(_EXACT): discount = chosen.reserve - chosen.price
            reservation = _Reservation(receipt, health.generation, self._key(request, chosen.lane), chosen.reserve,
                                       discount, now + self._reservation_ttl)
            if not self._ledger.try_charge(chosen.reserve, request.per_request_max_usd):
                raise RuntimeError("inconsistent reservation under the session lock")
            self._pending[id(receipt)] = reservation
            if health.state(now) is Breaker.HALF_OPEN: health.probing = True
            if self._strategy == "round_robin": self._cursor = winner
            return receipt

    def complete(self, receipt: RoutingReceipt, *, success: bool, kv_hit_confirmed: bool = False) -> None:
        """Trusted adapter callback, once per receipt. A stale probe cannot reset a newer breaker."""
        check_flag(success)
        check_flag(kv_hit_confirmed)
        with self._lock:
            now = self._now()
            self._reap(now)
            item = self._pending.get(id(receipt))
            if item is None or item.receipt is not receipt:
                raise ValueError("unknown, already completed or expired reservation")
            if kv_hit_confirmed and not (success and receipt.kv_affinity_hit):
                raise ValueError("unexpected KV hit confirmation")
            if kv_hit_confirmed:
                self._ledger.refund(item.discount)
            health = self._health[receipt.selected_lane]
            if health.generation == item.generation:
                if success:
                    if item.kv_key is not None:
                        self._cache.remember(*item.kv_key, now)
                    if health.probing:
                        health.probing = False
                        health.open_until = 0
                        health.generation += 1
                else:
                    health.trip(now, self._cooldown)
            del self._pending[id(receipt)]
