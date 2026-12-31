"""Offline compaction hysteresis, sealed L0 constraints and active-stream display sync."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from enum import Enum
import hashlib
import json
import re
import threading
from typing import NamedTuple

from recursion_core.routes._compaction_guard_types import (
    AUTHORITATIVE_SOURCES, NUMERIC_COMPARATORS,
    CompactionRefused, CompactionWatermarks,
    ConstraintBinding, ConstraintPin, NumericBound, _WatermarksTuple,
    _ACTION_RE, _DECIMAL_RE, _HEX32_RE, _HEX64_RE, _MAX_SEQUENCE, _SCOPE_RE, _SUBJECT_RE, _UNIT_RE,
    _frame_parts, _has_forbidden_characters, _require_non_negative_int,
)
from recursion_core.routes.serving_profile import Profile, Prompt, require_routing_key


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
    cooldown_remaining = 0
    if turns_since_compaction is not None:
        since = _require_non_negative_int(turns_since_compaction, "turns_since_compaction")
        cooldown = watermarks.cooldown_turns
        if since < cooldown:
            cooldown_remaining = cooldown - since

    cache_warm = gap_s <= profile.cache_ttl_s

    if tokens >= watermarks.hard_water:
        if attempts >= watermarks.max_attempts:
            action, reason = CompactionAction.CONTEXT_FULL, "hard watermark reached after max compaction attempts"
        else:
            action, reason = CompactionAction.COMPACT_HARD, "hard watermark reached"
    elif tokens <= watermarks.low_water:
        attempts = 0
        action, reason = CompactionAction.KEEP, "at or below low watermark"
    elif tokens < watermarks.soft_water:
        action, reason = CompactionAction.KEEP, "below soft watermark"
    elif not cache_warm:
        if cooldown_remaining > 0:
            action, reason = CompactionAction.DEFER, "cache cold but cooldown active"
        elif attempts >= watermarks.max_attempts:
            action, reason = CompactionAction.DEFER, "max idle compaction attempts reached"
        else:
            action, reason = CompactionAction.COMPACT_IDLE, "cache cold above soft watermark"
    elif tokens >= watermarks.high_water:
        action, reason = CompactionAction.PREPARE, "cache warm at high watermark"
    else:
        action, reason = CompactionAction.DEFER, "cache warm above soft watermark"
    return CompactionDecision(action, tokens, gap_s, cache_warm, cooldown_remaining, attempts, reason)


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
    for line in want_rules:
        if type(line) is not str:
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
        profile, watermarks, before, inter_turn_gap_s,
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
        or before - after < watermarks.min_gain_tokens
        or after >= watermarks.hard_water
        or after > cap
    ):
        raise CompactionRefused("compaction did not produce a strict in-budget token decrease")
    return CompactionTransition(decision, compacted, before, after, True, revision)


class CompactionController:
    """Thread-safe hysteresis and strict-descent controller for one session."""

    def __init__(
        self, profile: Profile, watermarks: CompactionWatermarks, *, capacity_tokens: int | None = None,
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
            attempted = False

            def tracked(prompt: Prompt) -> Prompt:
                nonlocal attempted
                attempted = True
                return compact_fn(prompt)

            try:
                transition = advance(
                    self.profile, self.watermarks, previous, candidate,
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
            elif self._turns_since_compaction is not None:
                self._turns_since_compaction += 1
            if transition.after_tokens <= self.watermarks.low_water:
                self._consecutive_attempts = 0
            elif transition.compacted:
                self._consecutive_attempts += 1
            return transition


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
    if type(verbatim) is not str or not verbatim.strip():
        raise CompactionRefused("verbatim constraint text must be non-empty")
    if _has_forbidden_characters(verbatim):
        raise CompactionRefused("verbatim constraint text must be one line without pipe or control characters")
    if verbatim.isascii():
        return verbatim
    try:
        verbatim.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CompactionRefused("verbatim constraint text must be valid UTF-8") from exc
    return verbatim


def _pin_parts(
    sequence: int, source: str, binding: ConstraintBinding, verbatim: str, bound: NumericBound | None,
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
    authority_key: bytes, *, sequence: int, source: str, binding: ConstraintBinding,
    verbatim: str, bound: NumericBound | None = None,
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
        self._bounds: dict[ConstraintBinding, tuple[NumericBound | None] | dict[NumericBound | None, None]] = {}
        self._next_sequence = 1

    def add_pin(self, pin: ConstraintPin) -> ConstraintPin:
        with self._lock:
            if not verify_out_of_band_pin(self._authority_key, pin):
                raise CompactionRefused("forged or invalid out-of-band constraint pin")
            if self._pins and pin.sequence <= self._pins[-1].sequence:
                raise CompactionRefused("constraint pin sequence must strictly increase")
            if pin.pin_id in self._pin_ids:
                raise CompactionRefused("duplicate constraint pin_id")
            return self._append(pin)

    def _append(self, pin: ConstraintPin) -> ConstraintPin:
        # A single bound is already an immutable snapshot. Only shared bindings
        # need an ordered index for constant-time duplicate checks.
        bounds = self._bounds.get(pin.binding)
        if bounds is None:
            self._bounds[pin.binding] = (pin.bound,)
        elif pin.bound in bounds:
            raise CompactionRefused("duplicate constraint binding")
        elif isinstance(bounds, tuple):
            self._bounds[pin.binding] = {bounds[0]: None, pin.bound: None}
        else:
            bounds[pin.bound] = None
        self._pins.append(pin)
        self._pin_ids.add(pin.pin_id)
        self._next_sequence = pin.sequence + 1
        return pin

    def seal_and_add(
        self, *, source: str, binding: ConstraintBinding, verbatim: str, bound: NumericBound | None = None,
    ) -> ConstraintPin:
        with self._lock:
            pin = seal_pin(
                self._authority_key, sequence=self._next_sequence, source=source,
                binding=binding, verbatim=verbatim, bound=bound,
            )
            if pin.pin_id in self._pin_ids:
                raise CompactionRefused("duplicate constraint binding")
            return self._append(pin)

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
            bounds = tuple(self._bounds.get(valid_binding, ()))
        for bound in bounds:
            if bound is None:
                return True
            if (
                type(amount) is not str
                or type(unit) is not str
                or not _DECIMAL_RE.fullmatch(amount)
                or unit != bound.unit
            ):
                return True
            from decimal import Decimal
            actual, limit = Decimal(amount), Decimal(bound.amount)
            if bound.comparator == ">" and actual > limit:
                return True
            if bound.comparator == ">=" and actual >= limit:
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
