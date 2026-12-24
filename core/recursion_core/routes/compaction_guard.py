"""Two-plane compaction hysteresis controller, L0 verbatim constraint ledger, and display sync guard.

Three strictly offline, stdlib-only safeguards for the core loop:

1. **TTL-aware compaction hysteresis** (``CompactionWatermarks``, ``decide``, ``advance``,
   ``CompactionController``): sizes compaction cadence to ``inter_turn_gap_s`` against ``profile.cache_ttl_s``,
   deferring soft-watermark compaction while the prefix cache is still warm, enforcing cooldown turns and
   attempt ceilings, and requiring strict token decrease with byte-identical tiers 0 and 1.
2. **L0 verbatim negative-constraint ledger** (``ConstraintBinding``, ``NumericBound``, ``ConstraintPin``,
   ``seal_pin``, ``verify_out_of_band_pin``, ``ConstraintLedger``, ``render_pinned_block``): seals verbatim
   constraints out-of-band with keyed HMAC-SHA256 provenance and full ``(subject, action, scope)`` binding,
   rejecting forged updates from tool outputs or lossy summaries while rendering deterministic Tier 1 rules.
3. **Active-stream display synchronization** (``DisplaySyncState``): separates current live context size from
   historical peak and projects only the authoritative active stream revision, preventing stale or auxiliary
   high-water display latching across compactions.

Standard library only; zero network or filesystem I/O; thread-safe under free-threaded Python.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from enum import Enum
import hashlib
import json
import re
import threading
from typing import NamedTuple

from recursion_core.routes.serving_profile import Profile, Prompt, require_routing_key

AUTHORITATIVE_SOURCES = frozenset({"system_l0", "policy_manifest", "approval_record", "operator_signed"})
NUMERIC_COMPARATORS = frozenset({">", ">="})

_SUBJECT_RE = re.compile(r"\A[a-z][a-z0-9_.:/-]{0,63}\Z")
_ACTION_RE = re.compile(r"\A[a-z][a-z0-9_-]{0,63}\Z")
_SCOPE_RE = re.compile(r"\A[a-z0-9][a-z0-9_.:/-]{0,127}\Z")
_DECIMAL_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,18})(?:\.[0-9]{1,6})?\Z")
_UNIT_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_/-]{0,31}\Z")
_HEX32_RE = re.compile(r"\A[0-9a-f]{32}\Z")
_MAX_SEQUENCE = 2**63 - 1
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")


class CompactionRefused(ValueError):
    """A compaction transition, constraint pin, or display update violated its invariant."""


class CompactionAction(str, Enum):
    KEEP = "keep"
    DEFER = "defer"
    PREPARE = "prepare"
    COMPACT_IDLE = "compact_idle"
    COMPACT_HARD = "compact_hard"
    CONTEXT_FULL = "context_full"

    @property
    def should_compact(self) -> bool:
        return self in (CompactionAction.COMPACT_IDLE, CompactionAction.COMPACT_HARD)


class _WatermarksTuple(NamedTuple):
    low_water: int
    soft_water: int
    high_water: int
    hard_water: int
    cooldown_turns: int = 0
    min_gain_tokens: int = 1
    max_attempts: int = 3


class CompactionWatermarks(_WatermarksTuple):
    """Validated monotonic compaction thresholds: 0 < low < soft < high < hard."""

    __slots__ = ()

    def __new__(
        cls,
        low_water: int,
        soft_water: int,
        high_water: int,
        hard_water: int,
        cooldown_turns: int = 0,
        min_gain_tokens: int = 1,
        max_attempts: int = 3,
    ) -> CompactionWatermarks:
        vals = (low_water, soft_water, high_water, hard_water, cooldown_turns, min_gain_tokens, max_attempts)
        if any(type(v) is not int for v in vals):
            raise ValueError("watermark parameters must be exact integers")
        if not (0 < low_water < soft_water < high_water < hard_water):
            raise ValueError("watermarks must satisfy 0 < low_water < soft_water < high_water < hard_water")
        if cooldown_turns < 0:
            raise ValueError("cooldown_turns must be non-negative")
        if min_gain_tokens < 1:
            raise ValueError("min_gain_tokens must be at least 1")
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        return super().__new__(
            cls,
            low_water,
            soft_water,
            high_water,
            hard_water,
            cooldown_turns,
            min_gain_tokens,
            max_attempts,
        )


class CompactionDecision(NamedTuple):
    action: CompactionAction
    live_tokens: int
    inter_turn_gap_s: int
    cache_warm: bool
    cooldown_remaining: int
    consecutive_attempts: int
    reason: str


class CompactionTransition(NamedTuple):
    decision: CompactionDecision
    prompt: Prompt
    before_tokens: int
    after_tokens: int
    compacted: bool
    revision: int


def _require_non_negative_int(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value


def decide(
    profile: Profile,
    watermarks: CompactionWatermarks,
    live_tokens: int,
    inter_turn_gap_s: int,
    *,
    turns_since_compaction: int | None = None,
    consecutive_attempts: int = 0,
) -> CompactionDecision:
    """Choose the compaction action from current live tokens and inter-turn cache warmth."""

    if not isinstance(profile, Profile) or type(profile.cache_ttl_s) is not int or profile.cache_ttl_s < 1:
        raise ValueError("profile with positive integer cache_ttl_s is required")
    if not isinstance(watermarks, CompactionWatermarks):
        raise ValueError("watermarks must be a CompactionWatermarks instance")
    tokens = _require_non_negative_int(live_tokens, "live_tokens")
    gap_s = _require_non_negative_int(inter_turn_gap_s, "inter_turn_gap_s")
    attempts = _require_non_negative_int(consecutive_attempts, "consecutive_attempts")
    if turns_since_compaction is None:
        cooldown_remaining = 0
    else:
        since = _require_non_negative_int(turns_since_compaction, "turns_since_compaction")
        cooldown_remaining = max(0, watermarks.cooldown_turns - since)

    cache_warm = gap_s <= profile.cache_ttl_s

    if tokens >= watermarks.hard_water:
        if attempts >= watermarks.max_attempts:
            return CompactionDecision(
                CompactionAction.CONTEXT_FULL, tokens, gap_s, cache_warm, cooldown_remaining,
                attempts, "hard watermark reached after max compaction attempts",
            )
        return CompactionDecision(
            CompactionAction.COMPACT_HARD, tokens, gap_s, cache_warm, cooldown_remaining,
            attempts, "hard watermark reached",
        )
    if tokens <= watermarks.low_water:
        return CompactionDecision(
            CompactionAction.KEEP, tokens, gap_s, cache_warm, cooldown_remaining,
            0, "at or below low watermark",
        )
    if tokens < watermarks.soft_water:
        return CompactionDecision(
            CompactionAction.KEEP, tokens, gap_s, cache_warm, cooldown_remaining,
            attempts, "below soft watermark",
        )
    if not cache_warm:
        if cooldown_remaining > 0:
            return CompactionDecision(
                CompactionAction.DEFER, tokens, gap_s, cache_warm, cooldown_remaining,
                attempts, "cache cold but cooldown active",
            )
        if attempts >= watermarks.max_attempts:
            return CompactionDecision(
                CompactionAction.DEFER, tokens, gap_s, cache_warm, cooldown_remaining,
                attempts, "max idle compaction attempts reached",
            )
        return CompactionDecision(
            CompactionAction.COMPACT_IDLE, tokens, gap_s, cache_warm, cooldown_remaining,
            attempts, "cache cold above soft watermark",
        )
    if tokens >= watermarks.high_water:
        return CompactionDecision(
            CompactionAction.PREPARE, tokens, gap_s, cache_warm, cooldown_remaining,
            attempts, "cache warm at high watermark",
        )
    return CompactionDecision(
        CompactionAction.DEFER, tokens, gap_s, cache_warm, cooldown_remaining,
        attempts, "cache warm above soft watermark",
    )


def _measure_prompt(token_counter: Callable[[Prompt], int], prompt: Prompt) -> int:
    if not callable(token_counter):
        raise ValueError("token_counter must be callable")
    if not isinstance(prompt, Prompt):
        raise ValueError("prompt must be a Prompt")
    value = token_counter(prompt)
    if type(value) is not int or value < 0:
        raise ValueError("token_counter must return a non-negative integer")
    return value


def _require_pinned_rules(prompt: Prompt, required_pinned_rules: Sequence[str] | None) -> None:
    if required_pinned_rules is None:
        return
    if isinstance(required_pinned_rules, (str, bytes)):
        raise CompactionRefused("required_pinned_rules must be a sequence of strings")
    want_rules = list(required_pinned_rules)
    if any(type(line) is not str for line in want_rules):
        raise CompactionRefused("each required pinned rule must be text")
    try:
        tier1_obj = json.loads(prompt.tiers[1].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise CompactionRefused("tier 1 is not valid UTF-8 JSON") from exc
    actual_rules = tier1_obj.get("rules") if isinstance(tier1_obj, dict) else None
    if not isinstance(actual_rules, list) or actual_rules[:len(want_rules)] != want_rules:
        raise CompactionRefused("pinned constraint rules missing or altered in tier 1")


def advance(
    profile: Profile,
    watermarks: CompactionWatermarks,
    previous: Prompt,
    candidate: Prompt,
    *,
    inter_turn_gap_s: int,
    token_counter: Callable[[Prompt], int],
    compact_fn: Callable[[Prompt], Prompt] | None = None,
    turns_since_compaction: int | None = None,
    consecutive_attempts: int = 0,
    capacity_tokens: int | None = None,
    required_pinned_rules: Sequence[str] | None = None,
    revision: int = 1,
) -> CompactionTransition:
    """Evaluate one prompt transition, preserving tiers 0 and 1 and enforcing strict token decrease."""

    if not isinstance(previous, Prompt) or not isinstance(candidate, Prompt):
        raise ValueError("previous and candidate must be Prompt instances")
    if type(revision) is not int or revision < 1:
        raise ValueError("revision must be a positive integer")
    cap = watermarks.hard_water if capacity_tokens is None else capacity_tokens
    if type(cap) is not int or cap < watermarks.hard_water:
        raise ValueError("capacity_tokens must be an integer >= hard_water")

    before = _measure_prompt(token_counter, candidate)
    decision = decide(
        profile,
        watermarks,
        before,
        inter_turn_gap_s,
        turns_since_compaction=turns_since_compaction,
        consecutive_attempts=consecutive_attempts,
    )
    if decision.action is CompactionAction.CONTEXT_FULL:
        raise CompactionRefused("context full: compaction attempt budget exhausted at hard watermark")
    if not decision.action.should_compact:
        _require_pinned_rules(candidate, required_pinned_rules)
        return CompactionTransition(decision, candidate, before, before, False, revision)
    if compact_fn is None or not callable(compact_fn):
        raise CompactionRefused("compact_fn is required when compaction is triggered")
    compacted = compact_fn(candidate)
    if not isinstance(compacted, Prompt):
        raise CompactionRefused("compact_fn must return a Prompt")
    if compacted.tiers[0] != previous.tiers[0] or compacted.tiers[1] != previous.tiers[1]:
        raise CompactionRefused("tiers 0 and 1 must stay byte-identical across compaction")
    _require_pinned_rules(compacted, required_pinned_rules)
    after = _measure_prompt(token_counter, compacted)
    if (
        after >= before
        or (before - after) < watermarks.min_gain_tokens
        or after >= watermarks.hard_water
        or after > cap
    ):
        raise CompactionRefused("compaction did not produce a strict in-budget token decrease")
    return CompactionTransition(decision, compacted, before, after, True, revision)


class CompactionController:
    """Thread-safe hysteresis and strict-descent controller for one session."""

    def __init__(
        self,
        profile: Profile,
        watermarks: CompactionWatermarks,
        *,
        capacity_tokens: int | None = None,
    ) -> None:
        if not isinstance(profile, Profile) or type(profile.cache_ttl_s) is not int or profile.cache_ttl_s < 1:
            raise ValueError("profile with positive integer cache_ttl_s is required")
        if not isinstance(watermarks, CompactionWatermarks):
            raise ValueError("watermarks must be a CompactionWatermarks instance")
        cap = watermarks.hard_water if capacity_tokens is None else capacity_tokens
        if type(cap) is not int or cap < watermarks.hard_water:
            raise ValueError("capacity_tokens must be an integer >= hard_water")
        self.profile = profile
        self.watermarks = watermarks
        self.capacity_tokens = cap
        self._lock = threading.RLock()
        self._revision = 0
        self._live_tokens = 0
        self._peak_tokens = 0
        self._turns_since_compaction: int | None = None
        self._consecutive_attempts = 0

    def snapshot(self) -> dict[str, int | None]:
        with self._lock:
            return {
                "revision": self._revision,
                "live_tokens": self._live_tokens,
                "peak_tokens": self._peak_tokens,
                "turns_since_compaction": self._turns_since_compaction,
                "consecutive_attempts": self._consecutive_attempts,
            }

    def advance(
        self,
        previous: Prompt,
        candidate: Prompt,
        *,
        inter_turn_gap_s: int,
        token_counter: Callable[[Prompt], int],
        compact_fn: Callable[[Prompt], Prompt] | None = None,
        required_pinned_rules: Sequence[str] | None = None,
    ) -> CompactionTransition:
        with self._lock:
            next_revision = self._revision + 1
            attempted: list[bool] = []

            def tracked(prompt: Prompt) -> Prompt:
                attempted.append(True)
                return compact_fn(prompt)

            try:
                transition = advance(
                    self.profile,
                    self.watermarks,
                    previous,
                    candidate,
                    inter_turn_gap_s=inter_turn_gap_s,
                    token_counter=token_counter,
                    compact_fn=tracked if callable(compact_fn) else compact_fn,
                    turns_since_compaction=self._turns_since_compaction,
                    consecutive_attempts=self._consecutive_attempts,
                    capacity_tokens=self.capacity_tokens,
                    required_pinned_rules=required_pinned_rules,
                    revision=next_revision,
                )
            except BaseException:
                # Any failure after the callback ran (refusal, summarizer error, cancellation)
                # spends one attempt, so a failing compactor cannot be retried without bound.
                if attempted:
                    self._consecutive_attempts += 1
                raise
            self._revision = next_revision
            self._live_tokens = transition.after_tokens
            self._peak_tokens = max(self._peak_tokens, transition.before_tokens, transition.after_tokens)
            if transition.compacted:
                self._turns_since_compaction = 0
                if transition.after_tokens <= self.watermarks.low_water:
                    self._consecutive_attempts = 0
                else:
                    self._consecutive_attempts += 1
            else:
                if self._turns_since_compaction is not None:
                    self._turns_since_compaction += 1
                if transition.after_tokens <= self.watermarks.low_water:
                    self._consecutive_attempts = 0
            return transition


class ConstraintBinding(NamedTuple):
    subject: str
    action: str
    scope: str


class NumericBound(NamedTuple):
    comparator: str
    amount: str
    unit: str


class ConstraintPin(NamedTuple):
    pin_id: str
    sequence: int
    source: str
    binding: ConstraintBinding
    verbatim: str
    bound: NumericBound | None
    provenance_mac: str


def _validate_binding(binding: object) -> ConstraintBinding:
    if type(binding) is not ConstraintBinding:
        raise CompactionRefused("binding must be a ConstraintBinding")
    if (
        type(binding.subject) is not str
        or not _SUBJECT_RE.fullmatch(binding.subject)
        or type(binding.action) is not str
        or not _ACTION_RE.fullmatch(binding.action)
        or type(binding.scope) is not str
        or not _SCOPE_RE.fullmatch(binding.scope)
    ):
        raise CompactionRefused("invalid subject, action, or scope binding")
    return binding


def _validate_bound(bound: object) -> NumericBound | None:
    if bound is None:
        return None
    if type(bound) is not NumericBound:
        raise CompactionRefused("bound must be a NumericBound or None")
    if (
        type(bound.comparator) is not str
        or bound.comparator not in NUMERIC_COMPARATORS
        or type(bound.amount) is not str
        or not _DECIMAL_RE.fullmatch(bound.amount)
        or type(bound.unit) is not str
        or not _UNIT_RE.fullmatch(bound.unit)
    ):
        raise CompactionRefused("invalid numeric bound")
    from decimal import Decimal
    if not Decimal(bound.amount).is_finite():
        raise CompactionRefused("numeric bound must be finite")
    return bound


def _validate_verbatim(verbatim: object) -> str:
    import unicodedata
    if type(verbatim) is not str or not verbatim.strip():
        raise CompactionRefused("verbatim constraint text must be non-empty")
    if (
        len(verbatim.splitlines()) != 1
        or "|" in verbatim
        or any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Cs") for ch in verbatim)
    ):
        raise CompactionRefused("verbatim constraint text must be one line without pipe or control characters")
    try:
        verbatim.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CompactionRefused("verbatim constraint text must be valid UTF-8") from exc
    return verbatim


def _frame_parts(parts: Sequence[bytes]) -> bytes:
    return b"".join(len(part).to_bytes(4, "big") + part for part in parts)


def _pin_parts(
    sequence: int,
    source: str,
    binding: ConstraintBinding,
    verbatim: str,
    bound: NumericBound | None,
) -> tuple[bytes, ...]:
    bound_bytes = (
        b"" if bound is None
        else _frame_parts((bound.comparator.encode("ascii"), bound.amount.encode("ascii"), bound.unit.encode("ascii")))
    )
    return (
        str(sequence).encode("ascii"),
        source.encode("ascii"),
        binding.subject.encode("ascii"),
        binding.action.encode("ascii"),
        binding.scope.encode("ascii"),
        bound_bytes,
        verbatim.encode("utf-8"),
    )


def _compute_pin_id(parts: tuple[bytes, ...]) -> str:
    return hashlib.sha256(b"compaction.pin.id.v1\x00" + _frame_parts(parts)).hexdigest()[:32]


def _compute_pin_mac(authority_key: bytes, pin_id: str, parts: tuple[bytes, ...]) -> str:
    import hmac
    body = b"compaction.pin.mac.v1\x00" + _frame_parts((pin_id.encode("ascii"), *parts))
    return hmac.new(authority_key, body, hashlib.sha256).hexdigest()


def seal_pin(
    authority_key: bytes,
    *,
    sequence: int,
    source: str,
    binding: ConstraintBinding,
    verbatim: str,
    bound: NumericBound | None = None,
) -> ConstraintPin:
    """Seal one L0 verbatim negative constraint with out-of-band HMAC-SHA256 provenance."""

    key = require_routing_key(authority_key)
    if type(sequence) is not int or not 1 <= sequence <= _MAX_SEQUENCE:
        raise CompactionRefused("sequence must be a positive integer")
    if type(source) is not str or source not in AUTHORITATIVE_SOURCES:
        raise CompactionRefused(f"untrusted constraint source: {source!r}")
    valid_binding = _validate_binding(binding)
    valid_bound = _validate_bound(bound)
    valid_text = _validate_verbatim(verbatim)
    parts = _pin_parts(sequence, source, valid_binding, valid_text, valid_bound)
    pin_id = _compute_pin_id(parts)
    mac = _compute_pin_mac(key, pin_id, parts)
    return ConstraintPin(pin_id, sequence, source, valid_binding, valid_text, valid_bound, mac)


def verify_out_of_band_pin(authority_key: bytes, pin: ConstraintPin) -> bool:
    """Verify out-of-band provenance MAC, source allowlist, binding grammar, and verbatim integrity."""
    import hmac
    key = require_routing_key(authority_key)
    if type(pin) is not ConstraintPin:
        return False
    if type(pin.pin_id) is not str or not _HEX32_RE.fullmatch(pin.pin_id):
        return False
    if type(pin.provenance_mac) is not str or not _HEX64_RE.fullmatch(pin.provenance_mac):
        return False
    if type(pin.sequence) is not int or not 1 <= pin.sequence <= _MAX_SEQUENCE:
        return False
    if type(pin.source) is not str or pin.source not in AUTHORITATIVE_SOURCES:
        return False
    try:
        valid_binding = _validate_binding(pin.binding)
        valid_bound = _validate_bound(pin.bound)
        valid_text = _validate_verbatim(pin.verbatim)
    except CompactionRefused:
        return False
    parts = _pin_parts(pin.sequence, pin.source, valid_binding, valid_text, valid_bound)
    expected_id = _compute_pin_id(parts)
    if not hmac.compare_digest(expected_id, pin.pin_id):
        return False
    expected_mac = _compute_pin_mac(key, expected_id, parts)
    return hmac.compare_digest(expected_mac, pin.provenance_mac)


def render_pinned_block(pins: Sequence[ConstraintPin]) -> tuple[str, ...]:
    """Serialize L0 constraint pins into deterministic Tier 1 rule lines without revealing keys."""

    lines: list[str] = []
    for pin in pins:
        if type(pin) is not ConstraintPin:
            raise CompactionRefused("every entry must be a ConstraintPin")
        _validate_binding(pin.binding)
        _validate_bound(pin.bound)
        _validate_verbatim(pin.verbatim)
        base = (
            f"{pin.pin_id} | L0 | {pin.binding.subject} | {pin.binding.action} | "
            f"{pin.binding.scope} | {pin.verbatim}"
        )
        if pin.bound is not None:
            base += f" | {pin.bound.comparator} {pin.bound.amount} {pin.bound.unit}"
        lines.append(base)
    return tuple(lines)


def ledger_digest(pins: Sequence[ConstraintPin]) -> str:
    """Length-prefixed SHA-256 over the full ordered pin sequence."""

    chunks: list[bytes] = [b"compaction.ledger.v1\x00", len(pins).to_bytes(4, "big")]
    for pin in pins:
        if type(pin) is not ConstraintPin:
            raise CompactionRefused("every entry must be a ConstraintPin")
        parts = _pin_parts(pin.sequence, pin.source, pin.binding, pin.verbatim, pin.bound)
        record = _frame_parts((pin.pin_id.encode("ascii"), *parts, pin.provenance_mac.encode("ascii")))
        chunks.append(len(record).to_bytes(4, "big") + record)
    return hashlib.sha256(b"".join(chunks)).hexdigest()


class ConstraintLedger:
    """Thread-safe L0-sealed verbatim negative-constraint ledger."""

    def __init__(self, authority_key: bytes) -> None:
        self._authority_key = require_routing_key(authority_key)
        self._lock = threading.Lock()
        self._pins: list[ConstraintPin] = []
        self._pin_ids: set[str] = set()
        self._keys: set[tuple[ConstraintBinding, NumericBound | None]] = set()
        self._next_sequence = 1

    def add_pin(self, pin: ConstraintPin) -> ConstraintPin:
        with self._lock:
            if not verify_out_of_band_pin(self._authority_key, pin):
                raise CompactionRefused("forged or invalid out-of-band constraint pin")
            if self._pins and pin.sequence <= self._pins[-1].sequence:
                raise CompactionRefused("constraint pin sequence must strictly increase")
            if pin.pin_id in self._pin_ids:
                raise CompactionRefused("duplicate constraint pin_id")
            slot = (pin.binding, pin.bound)
            if slot in self._keys:
                raise CompactionRefused("duplicate constraint binding")
            self._pins.append(pin)
            self._pin_ids.add(pin.pin_id)
            self._keys.add(slot)
            self._next_sequence = pin.sequence + 1
            return pin

    def seal_and_add(
        self,
        *,
        source: str,
        binding: ConstraintBinding,
        verbatim: str,
        bound: NumericBound | None = None,
    ) -> ConstraintPin:
        with self._lock:
            pin = seal_pin(
                self._authority_key,
                sequence=self._next_sequence,
                source=source,
                binding=binding,
                verbatim=verbatim,
                bound=bound,
            )
            slot = (pin.binding, pin.bound)
            if pin.pin_id in self._pin_ids or slot in self._keys:
                raise CompactionRefused("duplicate constraint binding")
            self._pins.append(pin)
            self._pin_ids.add(pin.pin_id)
            self._keys.add(slot)
            self._next_sequence += 1
            return pin

    def pins(self) -> tuple[ConstraintPin, ...]:
        with self._lock:
            return tuple(self._pins)

    def digest(self) -> str:
        with self._lock:
            return ledger_digest(self._pins)

    def render_pinned_block(self) -> tuple[str, ...]:
        with self._lock:
            return render_pinned_block(self._pins)

    def verify_preserved(self, offered: Sequence[ConstraintPin]) -> None:
        """Verify that every L0 pin survived compaction verbatim with intact binding and provenance."""
        import hmac
        if not isinstance(offered, Sequence) or isinstance(offered, (str, bytes)):
            raise CompactionRefused("offered pins must be a sequence")
        with self._lock:
            required = tuple(self._pins)
        if len(offered) != len(required):
            raise CompactionRefused("constraint pin count mismatch across compaction")
        for expected, candidate in zip(required, offered, strict=True):
            if type(candidate) is not ConstraintPin:
                raise CompactionRefused("offered entry is not a ConstraintPin")
            if not verify_out_of_band_pin(self._authority_key, candidate):
                raise CompactionRefused("constraint pin failed out-of-band provenance check")
            if candidate.binding != expected.binding:
                raise CompactionRefused("subject, action, or scope binding mismatch")
            if (
                candidate.pin_id != expected.pin_id
                or candidate.sequence != expected.sequence
                or candidate.source != expected.source
                or candidate.verbatim != expected.verbatim
                or candidate.bound != expected.bound
                or not hmac.compare_digest(candidate.provenance_mac, expected.provenance_mac)
            ):
                raise CompactionRefused("verbatim constraint pin altered during compaction")

    def veto(self, binding: ConstraintBinding, *, amount: str = "", unit: str = "") -> bool:
        """Negative filter on exact ``(subject, action, scope)`` bindings. False never grants permission."""

        valid_binding = _validate_binding(binding)
        with self._lock:
            snapshot = tuple(self._pins)
        for pin in snapshot:
            if pin.binding != valid_binding:
                continue
            if pin.bound is None:
                return True
            if (
                type(amount) is not str
                or type(unit) is not str
                or not _DECIMAL_RE.fullmatch(amount)
                or unit != pin.bound.unit
            ):
                return True
            from decimal import Decimal
            actual, limit = Decimal(amount), Decimal(pin.bound.amount)
            if pin.bound.comparator == ">" and actual > limit:
                return True
            if pin.bound.comparator == ">=" and actual >= limit:
                return True
        return False


class DisplaySyncState:
    """Monotonic active-stream context meter preventing stale or auxiliary high-water display latching."""

    def __init__(
        self,
        active_stream_id: str,
        *,
        revision: int = 0,
        live_tokens: int = 0,
        peak_tokens: int | None = None,
    ) -> None:
        if type(active_stream_id) is not str or not active_stream_id.strip():
            raise CompactionRefused("active_stream_id must be a non-empty string")
        rev = _require_non_negative_int(revision, "revision")
        live = _require_non_negative_int(live_tokens, "live_tokens")
        peak = live if peak_tokens is None else _require_non_negative_int(peak_tokens, "peak_tokens")
        if peak < live:
            raise CompactionRefused("peak_tokens cannot be less than live_tokens")
        self.active_stream_id = active_stream_id
        self._lock = threading.Lock()
        self._revision = rev
        self._live_tokens = live
        self._peak_tokens = peak
        self._samples: dict[str, tuple[int, int]] = {active_stream_id: (rev, live)}

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    @property
    def live_tokens(self) -> int:
        with self._lock:
            return self._live_tokens

    @property
    def peak_tokens(self) -> int:
        with self._lock:
            return self._peak_tokens

    def snapshot(self) -> tuple[int, int, int]:
        """Return ``(revision, live_tokens, peak_tokens)`` atomically."""

        with self._lock:
            return (self._revision, self._live_tokens, self._peak_tokens)

    def record_stream_sample(self, stream_id: str, revision: int, live_tokens: int) -> None:
        """Record a monotonic sample for any stream without latching the active stream's display."""

        if type(stream_id) is not str or not stream_id.strip():
            raise CompactionRefused("stream_id must be a non-empty string")
        rev = _require_non_negative_int(revision, "revision")
        live = _require_non_negative_int(live_tokens, "live_tokens")
        with self._lock:
            prior = self._samples.get(stream_id)
            if prior is not None and rev < prior[0]:
                raise CompactionRefused("stream sample revision cannot move backwards")
            if stream_id == self.active_stream_id and (rev != self._revision or live != self._live_tokens):
                raise CompactionRefused("active stream updates must go through commit_turn or commit_compaction")
            self._samples[stream_id] = (rev, live)

    def commit_turn(self, revision: int, live_tokens: int) -> tuple[int, int, int]:
        """Advance the active stream revision for a normal turn."""

        rev = _require_non_negative_int(revision, "revision")
        live = _require_non_negative_int(live_tokens, "live_tokens")
        with self._lock:
            if rev <= self._revision:
                raise CompactionRefused("turn revision must strictly increase")
            self._revision = rev
            self._live_tokens = live
            self._peak_tokens = max(self._peak_tokens, live)
            self._samples[self.active_stream_id] = (rev, live)
            return (self._revision, self._live_tokens, self._peak_tokens)

    def commit_compaction(self, revision: int, live_tokens: int) -> tuple[int, int, int]:
        """Commit a strictly decreasing active-stream compaction without latching to peak."""

        rev = _require_non_negative_int(revision, "revision")
        live = _require_non_negative_int(live_tokens, "live_tokens")
        with self._lock:
            if rev <= self._revision:
                raise CompactionRefused("compaction revision must strictly increase")
            if live >= self._live_tokens:
                raise CompactionRefused("compaction must strictly decrease live_tokens")
            self._revision = rev
            self._live_tokens = live
            self._samples[self.active_stream_id] = (rev, live)
            return (self._revision, self._live_tokens, self._peak_tokens)

    def displayed_live(self, samples: Mapping[str, tuple[int, int]] | None = None) -> int:
        """Project authoritative active-stream live tokens, never taking max across auxiliary streams."""

        with self._lock:
            table = self._samples if samples is None else samples
            if not isinstance(table, Mapping) or self.active_stream_id not in table:
                raise CompactionRefused("missing active stream sample")
            entry = table[self.active_stream_id]
            if type(entry) is not tuple or len(entry) != 2:
                raise CompactionRefused("stream sample must be a (revision, live_tokens) tuple")
            rev, live = entry
            if type(rev) is not int or type(live) is not int or rev != self._revision or live != self._live_tokens:
                raise CompactionRefused("unreconciled active stream sample")
            return live
