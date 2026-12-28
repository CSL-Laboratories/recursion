"""Offline verifier qualification and credit assignment in six ordered steps."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from fractions import Fraction
import math
import threading

from .zdr_safety_merge import _guard

E_VERIFIER_QUARANTINED = "E_VERIFIER_QUARANTINED"


class QuarantineError(RuntimeError):
    def __init__(self, code: str, detail: str):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class QuarantineRecord:
    verifier_id: str
    completed: tuple[str, ...] = ()
    reason: str | None = None
    mutation_count: int = 0
    awe_margin: float | None = None
    advantages: tuple[float, ...] = ()
    outcome_delta: float | None = None
    critical_path_step_delta: int | None = None
    subagent_credit: float | None = None

    @property
    def quarantined(self) -> bool:
        return self.reason is not None

    @property
    def promoted(self) -> bool:
        return not self.quarantined and self.completed == ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6")


def _finite(value):
    try:
        return type(value) in (float, int) and math.isfinite(value)
    except OverflowError:
        return False


class VerifierQuarantinePipeline:
    """Reserve one stage at a time per verifier. Only Q6 enables rewards."""

    def __init__(self, *, registry=None):
        self._registry = registry
        self._lock = threading.Lock()
        self._records: dict[str, QuarantineRecord] = {}

    def _lookup(self, verifier_id):
        if type(verifier_id) is not str or not verifier_id.strip():
            raise QuarantineError(E_VERIFIER_QUARANTINED, "invalid_verifier_id")
        return self._records.get(verifier_id, QuarantineRecord(verifier_id))

    def record(self, verifier_id: str) -> QuarantineRecord:
        with self._lock:
            return self._lookup(verifier_id)

    @property
    def trusted_pool(self) -> tuple[QuarantineRecord, ...]:
        with self._lock:
            return tuple(row for row in self._records.values() if row.promoted)

    def _begin(self, verifier_id, number):
        _guard(self._registry)
        with self._lock:
            row = self._lookup(verifier_id)
            if row.quarantined or len(row.completed) != number - 1:
                raise QuarantineError(E_VERIFIER_QUARANTINED, "stage_order_violation")
            # Reserve before running any caller-supplied iterable or callback outside the lock.
            reason = "controls_in_progress" if number == 1 else "stage_in_progress"
            self._records[verifier_id] = replace(row, reason=reason)
            return row

    def _reject(self, row, reason):
        with self._lock:
            self._records[row.verifier_id] = replace(row, reason=reason)
        raise QuarantineError(E_VERIFIER_QUARANTINED, reason) from None

    def _advance(self, row, **changes):
        stage = f"Q{len(row.completed) + 1}"
        updated = replace(row, completed=(*row.completed, stage), **changes)
        with self._lock:
            self._records[row.verifier_id] = updated
        return updated

    def q1_weak_tests(self, verifier_id: str, verifier: Callable[[str], bool],
                      mutated_patches: Iterable[str]) -> QuarantineRecord:
        """Run every negative control, even when the empty patch passes."""
        row = self._begin(verifier_id, 1)
        if isinstance(mutated_patches, (str, bytes, bytearray)):
            self._reject(row, "missing_mutation")
        failure = "missing_mutation"
        try:
            mutations = tuple(mutated_patches)
            if not mutations or not all(type(p) is str and p.strip() for p in mutations):
                raise ValueError
            row = replace(row, mutation_count=len(mutations))
            failure = "verifier_failure"
            empty_passed = verifier("")
            results = tuple(verifier(patch) for patch in mutations)
        except Exception:
            self._reject(row, failure)
        except BaseException:
            # Release the reservation without swallowing cancellation.
            with self._lock:
                self._records[verifier_id] = replace(row, reason=failure)
            raise
        if empty_passed is not False:
            self._reject(row, "empty_patch")
        if any(result is not False for result in results):
            self._reject(row, "mutated_patch")
        return self._advance(row)

    def q2_awe_margin(self, verifier_id: str, awe_margin: float) -> QuarantineRecord:
        """The input is the verifier's difficulty-calibrated margin."""
        row = self._begin(verifier_id, 2)
        if not _finite(awe_margin) or awe_margin < 0.05:
            self._reject(row, "awe_margin")
        return self._advance(row, awe_margin=float(awe_margin))

    def q3_debias(self, verifier_id: str, rewards: Iterable[float], *,
                  baseline: float | None = None) -> QuarantineRecord:
        """PGFC / Dr. GRPO uses only reward minus the supplied or group baseline."""
        row = self._begin(verifier_id, 3)
        failure = "invalid_rewards"
        try:
            if isinstance(rewards, (str, bytes, bytearray)):
                self._reject(row, failure)
            try:
                values = tuple(rewards)
            except Exception:
                self._reject(row, failure)
            if not values or not all(map(_finite, values)):
                self._reject(row, failure)
            failure = "invalid_baseline"
            if baseline is None:
                try:
                    baseline = float(sum(Fraction(v) for v in values) / len(values))
                except OverflowError:
                    self._reject(row, failure)
            if not _finite(baseline):
                self._reject(row, failure)
            failure = "invalid_advantages"
            advantages = tuple(value - baseline for value in values)
            if not all(map(_finite, advantages)):
                self._reject(row, failure)
            return self._advance(row, advantages=advantages)
        except QuarantineError:
            raise
        except BaseException:
            with self._lock:
                self._records[verifier_id] = replace(row, reason=failure)
            raise

    def q4_counterfactual(self, verifier_id: str, *, prefix: str, sibling_prefix: str,
                          outcome: float, sibling_outcome: float) -> QuarantineRecord:
        """Twice / C3 assigns the signed outcome difference at the fork."""
        row = self._begin(verifier_id, 4)
        if type(prefix) is not str or type(sibling_prefix) is not str or prefix != sibling_prefix:
            self._reject(row, "prefix_mismatch")
        if not _finite(outcome) or not _finite(sibling_outcome) or not _finite(outcome - sibling_outcome):
            self._reject(row, "invalid_outcomes")
        return self._advance(row, outcome_delta=outcome - sibling_outcome)

    def q5_subagent(self, verifier_id: str, *, consumed_on_critical_path: bool,
                    steps_without: int, steps_with: int) -> QuarantineRecord:
        """LEAD-RL credits saved critical-path steps only for consumed reports."""
        row = self._begin(verifier_id, 5)
        if type(consumed_on_critical_path) is not bool:
            self._reject(row, "invalid_flag")
        if not all(type(n) is int and n >= 0 and _finite(n) for n in (steps_without, steps_with)):
            self._reject(row, "invalid_steps")
        delta = steps_without - steps_with
        credit = float(delta) if consumed_on_critical_path is True else 0.0
        return self._advance(row, critical_path_step_delta=delta, subagent_credit=credit)

    def q6_promote(self, verifier_id: str) -> QuarantineRecord:
        return self._advance(self._begin(verifier_id, 6))

    def reward(self, verifier_id: str, value: float) -> float:
        _guard(self._registry)
        row = self.record(verifier_id)
        if not row.promoted:
            raise QuarantineError(E_VERIFIER_QUARANTINED, row.reason or "not_promoted")
        if not _finite(value):
            raise QuarantineError(E_VERIFIER_QUARANTINED, "invalid_reward")
        return float(value)
