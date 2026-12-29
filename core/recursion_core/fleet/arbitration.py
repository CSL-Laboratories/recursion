"""Mechanical decisions first, independent review second, calibrated votes last."""
from __future__ import annotations

import math
import threading
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from fractions import Fraction
from itertools import combinations

E_ARB_DEBATE = "E_ARB_DEBATE"
E_ARB_ALARM_CEILING = "E_ARB_ALARM_CEILING"
E_ARB_PANEL_INVALID = "E_ARB_PANEL_INVALID"
E_ARB_CARA_UNGROUNDED = "E_ARB_CARA_UNGROUNDED"
ALARM_RATE_CEILING_PER_AGENT_HR = 0.12
_ALARM_CEILING_EXACT = Fraction(3, 25)

# Verdicts emitted by eval/scorecard/sequential_savi.py. Only PASS and FAIL decide a candidate.
_SAVI_VERDICTS = ("PASS", "FAIL", "CONTINUE", "ROLLBACK", "REGRESSION",
                  "IMPROVEMENT", "NO_DECISION", "ADMIT", "QUARANTINE")


class ArbitrationError(RuntimeError):
    def __init__(self, error_code: str, detail: str = ""):
        self.code, self.detail = error_code, detail
        super().__init__(error_code, detail)


@dataclass(frozen=True)
class OracleResult:
    oracle_id: str
    kind: str
    passed: bool
    decisive: bool
    candidate_id: str | None = None
    detail: str = ""


@dataclass(frozen=True)
class JudgeProfile:
    judge_id: str
    accuracy: float
    historical_verdicts: tuple[int, ...] = ()


@dataclass(frozen=True)
class PairwiseVote:
    judge_id: str
    cand_a: str
    cand_b: str
    winner_ab: str
    winner_ba: str
    quoted_spans: tuple[str, ...] = ()


@dataclass(frozen=True)
class ArbitrationResult:
    stage: int
    winner_id: str | None
    decisive: bool
    scores: tuple[tuple[str, float], ...]
    discarded_votes: int = 0
    reason: str = ""


def request_debate_round(*args, **kwargs):
    raise ArbitrationError(E_ARB_DEBATE, "Only independent one-round review is allowed")


multi_round_revision = request_debate_round


def mutual_information(xs, ys) -> float:
    """Empirical mutual information on the same sequence of historical tasks."""
    if not xs or len(xs) != len(ys):
        raise ArbitrationError(E_ARB_PANEL_INVALID, "empty or unaligned verdict histories")
    n = len(xs)
    left, right = Counter(xs), Counter(ys)
    joint = Counter(zip(xs, ys))
    return max(0.0, math.fsum(count / n * math.log2(count * n / (left[x] * right[y]))
                              for (x, y), count in joint.items()))


def judge_weight(p: float) -> float:
    if not math.isfinite(p):
        raise ArbitrationError(E_ARB_PANEL_INVALID, "nonfinite accuracy")
    clipped = max(0.55, min(0.95, p))
    return math.log(clipped / (1.0 - clipped))


def select_panel(judges: Sequence[JudgeProfile], *, tau_mi: float = 0.25, min_judges: int = 3,
                 max_judges: int = 5) -> tuple[JudgeProfile, ...]:
    if (not 3 <= min_judges <= max_judges <= 5 or not math.isfinite(tau_mi) or tau_mi < 0
            or len({j.judge_id for j in judges}) != len(judges)):
        raise ArbitrationError(E_ARB_PANEL_INVALID)
    judges = tuple(j for j in judges if len(set(j.historical_verdicts)) >= 2)
    ordered = sorted(judges, key=lambda j: (-judge_weight(j.accuracy), j.judge_id))
    compatible = set()
    for a, b in combinations(ordered, 2):
        if mutual_information(a.historical_verdicts, b.historical_verdicts) <= tau_mi:
            compatible.add((a.judge_id, b.judge_id))

    # Search compatible subsets. Taking only the best individual judge first
    # could exclude the only viable panel.
    def search(pool, needed):
        if not needed:
            return ()
        for i, judge in enumerate(pool):
            if len(pool) - i < needed:
                break
            rest = [other for other in pool[i + 1:] if (judge.judge_id, other.judge_id) in compatible]
            tail = search(rest, needed - 1)
            if tail is not None:
                return (judge, *tail)

    for size in range(min(max_judges, len(ordered)), min_judges - 1, -1):
        panel = search(ordered, size)
        if panel:
            return panel
    raise ArbitrationError(E_ARB_PANEL_INVALID, "insufficient independent judges")


def score_pairwise(artifacts, panel, votes, *, tau_mi=0.25) -> ArbitrationResult:
    if not artifacts or not 3 <= len(panel) <= 5:
        raise ArbitrationError(E_ARB_PANEL_INVALID)
    panel = select_panel(panel, tau_mi=tau_mi, min_judges=len(panel))
    weights = {j.judge_id: judge_weight(j.accuracy) for j in panel}
    wins, points = {a: [] for a in artifacts}, {a: [] for a in artifacts}
    seen, accepted, discarded = set(), 0, 0
    for vote in votes:
        a, b = vote.cand_a, vote.cand_b
        key = vote.judge_id, frozenset((a, b))
        if vote.judge_id not in weights or a == b or a not in artifacts or b not in artifacts or key in seen:
            raise ArbitrationError(E_ARB_PANEL_INVALID, "invalid or duplicate judge pair")
        if (type(vote.winner_ab) is not str or type(vote.winner_ba) is not str
                or vote.winner_ab not in (a, b) or vote.winner_ba not in (a, b)):
            raise ArbitrationError(E_ARB_PANEL_INVALID, "invalid pair winner")
        seen.add(key)
        spans = vote.quoted_spans
        if (isinstance(spans, (str, bytes)) or not isinstance(spans, Sequence) or not spans or any(
                not isinstance(span, str) or not span.strip() or span not in artifacts[a] and span not in artifacts[b]
                for span in spans)):
            discarded += 1
            continue
        accepted += 1
        weight = weights[vote.judge_id]
        if vote.winner_ab == vote.winner_ba:
            winner = vote.winner_ab
            loser = b if winner == a else a
            wins[winner].append(weight)
            wins[loser].append(-weight)
            points[winner].append(weight)
        else:
            points[a].append(weight / 2)
            points[b].append(weight / 2)
    copeland = {a: math.fsum(values) for a, values in wins.items()}
    ranking = sorted(artifacts, key=lambda a: (-copeland[a], -math.fsum(points[a]), a))
    scores = tuple((a, copeland[a]) for a in ranking)
    if not accepted:
        return ArbitrationResult(3, None, False, scores, discarded, E_ARB_CARA_UNGROUNDED if discarded else "no votes")
    return ArbitrationResult(3, ranking[0], True, scores, discarded, "weighted Copeland")


def mechanical_oracles(oracles, candidates=None):
    return _scan_oracles(oracles, candidates)[0]


def _validated_oracle(record, known) -> OracleResult:
    if isinstance(record, dict):
        from recursion_core.fleet.wire_admission import SAVI_DECISION_SCHEMA

        verdict = record.get("verdict")
        if record.get("schema") != SAVI_DECISION_SCHEMA or verdict not in _SAVI_VERDICTS:
            raise ArbitrationError(E_ARB_PANEL_INVALID, "invalid SAVI decision")
        record = OracleResult(record.get("gate", "savi"), "savi", verdict == "PASS",
                              verdict in ("PASS", "FAIL"), record.get("candidate_id"))
    if (not isinstance(record, OracleResult)
            or type(record.passed) is not bool or type(record.decisive) is not bool
            or not isinstance(record.oracle_id, str) or not record.oracle_id.strip()
            or not isinstance(record.kind, str) or not record.kind.strip()
            or not isinstance(record.detail, str)):
        raise ArbitrationError(E_ARB_PANEL_INVALID, "invalid oracle")
    candidate = record.candidate_id
    if candidate is not None:
        if not isinstance(candidate, str) or not candidate.strip():
            raise ArbitrationError(E_ARB_PANEL_INVALID, "invalid candidate")
        if known is not None and candidate not in known:
            raise ArbitrationError(E_ARB_PANEL_INVALID, "unknown candidate")
    return record


def _scan_oracles(oracles, candidates):
    known = set(candidates) if candidates is not None else None
    eliminated = set()
    passing = []
    global_fail = None
    for record in oracles:
        oracle = _validated_oracle(record, known)
        if not oracle.decisive:
            continue
        candidate = oracle.candidate_id
        reason = oracle.detail or oracle.oracle_id
        if candidate is None:
            if not oracle.passed and global_fail is None:
                global_fail = reason
        elif not oracle.passed:
            eliminated.add(candidate)
        else:
            passing.append((candidate, reason))

    if global_fail is not None:
        return ArbitrationResult(1, None, True, (), reason=global_fail), eliminated
    for candidate, reason in passing:
        if candidate not in eliminated:
            return ArbitrationResult(1, candidate, True, (), reason=reason), eliminated
    if known is not None and known <= eliminated:
        return ArbitrationResult(1, None, True, (), reason="all candidates eliminated"), eliminated
    return ArbitrationResult(1, None, False, (), reason="no decisive winner"), eliminated


def independent_review(task, artifact, reviewer, *, candidate_id=None, peer_verdicts=None,
                       max_rounds=1, rounds=1) -> ArbitrationResult:
    if peer_verdicts is not None or max_rounds != 1 or rounds != 1:
        request_debate_round()
    review = reviewer(task, artifact)
    if isinstance(review, (OracleResult, ArbitrationResult)):
        winner = review.winner_id if isinstance(review, ArbitrationResult) else (
            (review.candidate_id or candidate_id) if review.passed else None)
        return ArbitrationResult(2, winner if review.decisive else None, review.decisive, ())
    if isinstance(review, dict):
        decisive = review.get("decisive") is True
        return ArbitrationResult(2, review.get("winner_id", candidate_id) if decisive else None, decisive, ())
    return ArbitrationResult(2, candidate_id if review is True else None, review is True, ())


def arbitrate(task, artifacts, *, oracles=(), reviewer=None, judges=(), votes=(), tau_mi=0.25,
              peer_verdicts=None, max_rounds=1, rounds=1) -> ArbitrationResult:
    result, eliminated = _scan_oracles(oracles, artifacts)
    if result.decisive:
        return result
    if peer_verdicts is not None or max_rounds != 1 or rounds != 1:
        request_debate_round()
    remaining = {k: v for k, v in artifacts.items() if k not in eliminated}
    if reviewer is not None:
        for candidate, artifact in tuple(remaining.items()):
            result = independent_review(task, artifact, reviewer, candidate_id=candidate)
            if not result.decisive:
                continue
            if result.winner_id is None:
                del remaining[candidate]
                eliminated.add(candidate)
                continue
            if result.winner_id not in remaining:
                raise ArbitrationError(E_ARB_PANEL_INVALID, "unknown candidate")
            return result
        if not remaining:
            return ArbitrationResult(2, None, True, (), reason="all candidates rejected")
    panel = select_panel(judges, tau_mi=tau_mi)
    surviving_votes = (v for v in votes if v.cand_a not in eliminated and v.cand_b not in eliminated)
    return score_pairwise(remaining, panel, surviving_votes, tau_mi=tau_mi)


def _finite_number(value) -> bool:
    return type(value) is int or (isinstance(value, float) and math.isfinite(value))


class FairArbitrationScheduler:
    """One pending item per agent. Priority buys at most eight rounds of age.

    After eight rounds no new arrival can overtake a waiter. Each other
    pending agent can then go ahead at most once, even with immediate requeue.
    """

    def __init__(self, *, clock=None):
        self._lock = threading.Lock()
        self._round = 0
        self._waiting = {}
        self._alarms = []
        self._clock = clock

    def enqueue(self, agent_id, priority=0):
        if type(priority) is not int:
            raise ArbitrationError(E_ARB_PANEL_INVALID, "invalid priority")
        with self._lock:
            start, old_bonus = self._waiting.get(agent_id, (self._round, 0))
            bonus = max(old_bonus, min(8, priority))
            self._waiting[agent_id] = start, bonus

    def pop_next(self):
        with self._lock:
            if not self._waiting:
                return None

            def order(agent):
                start, bonus = self._waiting[agent]
                effective = self._round - start + bonus
                return -effective, start

            chosen = min(self._waiting, key=order)
            del self._waiting[chosen]
            self._round += 1
            return chosen

    def record_alarm(self, agent_id, at_s):
        if not _finite_number(at_s):
            raise ArbitrationError(E_ARB_ALARM_CEILING)
        with self._lock:
            self._alarms.append((agent_id, at_s))

    def check_alarm_rate(self, n_agents, window_s=3600.0) -> float:
        if type(n_agents) is not int or n_agents <= 0 or not _finite_number(window_s) or window_s <= 0:
            raise ArbitrationError(E_ARB_ALARM_CEILING, "invalid alarm window")
        clock = self._clock
        if clock is not None:
            now = clock()  # The callback may reenter the scheduler.
            if not _finite_number(now):
                raise ArbitrationError(E_ARB_ALARM_CEILING, "invalid alarm clock")
        with self._lock:
            if clock is None:
                now = max((t for _, t in self._alarms), default=0)
            hi = Fraction(now)
            win = Fraction(window_s)
            lo = hi - win
            count = sum(lo < Fraction(t) <= hi for _, t in self._alarms)
            exact_rate = Fraction(count * 3600) / (Fraction(n_agents) * win)
            if exact_rate > _ALARM_CEILING_EXACT:
                raise ArbitrationError(E_ARB_ALARM_CEILING)
            return float(exact_rate)
