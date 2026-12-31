"""Compaction thresholds, constraint records and their field and framing rules."""

from __future__ import annotations

from collections.abc import Sequence
import re
from typing import NamedTuple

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
        return super().__new__(cls, *vals)


def _require_non_negative_int(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value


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


def _has_forbidden_characters(text: str) -> bool:
    if "|" in text:
        return True
    # In ASCII the forbidden categories cover exactly C0 and DEL. Non-ASCII
    # spaces and private-use characters would be rejected by isprintable().
    if text.isascii():
        return not text.isprintable()
    import unicodedata
    return any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Cs") for ch in text)


def _frame_parts(parts: Sequence[bytes]) -> bytes:
    return b"".join(len(part).to_bytes(4, "big") + part for part in parts)
