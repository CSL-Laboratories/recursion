"""Compare estimated prefix reuse with observed turn usage and coordinate cold writes."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
import threading
import time
import weakref

from recursion_core.routes import prompt_cache_plan as planner, serving_profile as sp


def _billed_bps(profile, turn):
    # Delegate eligibility and provenance to the serving profile. Convert known
    # integer counts exactly so that 57 / 100 cannot truncate to 5699 bps.
    if sp.billed_reuse(profile, turn) is None:
        return None
    total = turn["input_tokens"]["value"]
    cached = turn["cache_read_tokens"]["value"]
    if not profile.input_counts_cache:
        total += cached + turn["cache_write_tokens"]["value"]
    return cached * 10000 // total


class TurnEstimate:
    """Aggregate tool rounds in bytes. Keep no prompt, header or usage payload."""

    def __init__(self):
        self.request_bytes = self.reused_bytes = self.gap_s = 0
        self.pinned = self.head = None
        self.head_bytes = 0
        self.all_zero = True

    def add(self, plan, reused_bytes, gap_s, round_usage):
        if type(reused_bytes) is not int or not 0 <= reused_bytes <= plan.request_bytes:
            raise ValueError("invalid reused byte count")
        if not self.request_bytes:
            self.gap_s = gap_s
        self.request_bytes += plan.request_bytes
        self.reused_bytes += reused_bytes
        self.pinned = plan.anchors[1].sha256
        self.head = plan.head_sha256
        self.head_bytes = plan.anchors[-1].end
        self.all_zero &= round_usage.get("cache_read_tokens") == 0


class CacheCalibrationTracker:
    """One ordered stream of turns. Positive drift means the planner overestimated reuse.

    Supply the ledger's byte count when the caller already observed the plan. Otherwise
    the tracker maintains its own ledger. All basis points are rounded down.
    """

    def __init__(self, profile, *, collapse_threshold_bps=5000, consecutive_zero_limit=2):
        if type(profile) is str:
            profile = sp.PROFILES.get(profile)
        if not isinstance(profile, sp.Profile):
            raise ValueError("a serving profile is required")
        if type(collapse_threshold_bps) is not int or not 0 <= collapse_threshold_bps <= 10000:
            raise ValueError("collapse_threshold_bps must be between 0 and 10000")
        if type(consecutive_zero_limit) is not int or consecutive_zero_limit < 1:
            raise ValueError("consecutive_zero_limit must be positive")
        self.profile = profile
        self._threshold = collapse_threshold_bps
        self._limit = consecutive_zero_limit
        self._lock = threading.Lock()
        self._ledger = None
        self._last = None
        self._streak = self._age = 0
        self._cause = None
        self._report = {"profile_id": profile.profile_id, "turns": 0}

    def report(self) -> dict:
        """A detached snapshot of the last turn."""
        with self._lock:
            return self._report.copy()

    def observe(self, plan: planner.RequestPlan, turn: Mapping, *, reused_bytes=None, inter_turn_gap_s=0) -> dict:
        """Reconcile one request with the turn payload from a usage event."""
        if not isinstance(plan, planner.RequestPlan) or plan.profile_id != self.profile.profile_id:
            raise ValueError("plan for a different profile")
        with self._lock:
            if reused_bytes is None:
                if self._ledger is None:
                    self._ledger = planner.CacheLedger(self.profile)
                reused_bytes = self._ledger.observe(plan)
            estimate = TurnEstimate()
            estimate.add(plan, reused_bytes, inter_turn_gap_s, {})
            return self._record(estimate, turn)

    def reconcile(self, estimate: TurnEstimate, turn: Mapping) -> dict:
        """Match a direct loop's combined request estimate to its one turn total."""
        with self._lock:
            return self._record(estimate, turn)

    def _record(self, estimate, turn):
        estimated = estimate.reused_bytes * 10000 // estimate.request_bytes
        if not isinstance(turn, Mapping) or turn.get("span") != "turn":
            turn = {}
        billed = _billed_bps(self.profile, turn)
        read = turn.get("cache_read_tokens")
        # The stream accumulator labels zero a lower bound, including when only some
        # calls reported counts. Require explicit zeros in every round in that case.
        zero = (isinstance(read, Mapping) and read.get("provenance") == "observed"
                and type(read.get("value")) is int and read["value"] == 0
                and (read.get("quality") == "known"
                     or (read.get("quality") == "lower_bound" and estimate.all_zero)))
        # Appending history changes the final digest on every normal turn.
        changed = False
        if self._last is not None:
            pinned, head, size = self._last
            changed = pinned != estimate.pinned or (head != estimate.head and estimate.head_bytes <= size)
        if self.profile.ttl_lifetime == "creation_anchored" and not changed:
            self._age += estimate.gap_s
        else:
            self._age = estimate.gap_s
        expired = self._age > self.profile.cache_ttl_s
        if changed or expired:
            self._age = 0
        if zero and estimated >= self._threshold:
            self._streak += 1
            if changed:
                self._cause = "head_changed"
            elif expired and self._cause != "head_changed":
                self._cause = "ttl_expired"
            elif self._cause is None:
                self._cause = "provider_eviction"
        else:
            self._streak, self._cause = 0, None
        collapse = self._streak >= self._limit
        self._last = estimate.pinned, estimate.head, estimate.head_bytes
        self._report = {
            "profile_id": self.profile.profile_id, "turns": self._report["turns"] + 1,
            "estimated_reuse_bps": estimated, "billed_reuse_bps": billed,
            "estimation_drift_bps": None if billed is None else estimated - billed,
            "consecutive_zero_turns": self._streak, "cache_collapse": collapse,
            "collapse_reason": self._cause if collapse else None,
        }
        return self._report.copy()


# Stickiness covers both active and failed writers. Keep the last outcome so
# followers can distinguish a failed lease from the broker's normal hit signal.
_warm_lock = threading.Lock()
_warm_by_gate = weakref.WeakKeyDictionary()


class PrefixCoherenceLease:
    """Use one PrefixLeaderGate per cache domain (provider, model and account).

    A successful exit publishes the prefix before waking followers. On failure
    followers compete for a fresh ticket instead of all doing the cold write.
    """

    def __init__(self, gate, head_sha256: str, *, clock=time.monotonic, deadline_at=None, cancel_event=None):
        if type(head_sha256) is not str or not head_sha256:
            raise ValueError("a prefix digest is required")
        self._gate, self._key = gate, head_sha256
        self._clock, self._deadline, self._cancel = clock, deadline_at, cancel_event
        self._ticket = None
        self.written = True

    @property
    def leader(self):
        return self._ticket is not None

    def _outcome(self):
        with _warm_lock:
            heads = _warm_by_gate.get(self._gate)
            if not heads or self._key not in heads:
                return None
            if self._gate.is_sticky(self._key):
                return heads[self._key]
            del heads[self._key]
            return None

    def __enter__(self):
        from recursion_core.fleet.quota_broker import E_QUOTA_BACKPRESSURE, QuotaBrokerError, T_STREAM_S
        from recursion_core.routes.engines.local_uds import StreamCancelled, StreamTimeout

        deadline = self._clock() + T_STREAM_S if self._deadline is None else self._deadline
        while True:
            if self._cancel is not None and self._cancel.is_set():
                raise StreamCancelled()
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise StreamTimeout("prefix wait expired")
            if self._outcome():
                return self
            timeout = min(remaining, 0.05) if self._cancel is not None else remaining
            try:
                ticket = self._gate.begin_prefix_write(self._key, allow_wait=True, timeout_s=timeout, requested_k=1)
            except QuotaBrokerError as exc:
                if exc.code != E_QUOTA_BACKPRESSURE:
                    raise
                if timeout >= remaining:
                    raise StreamTimeout("prefix wait expired") from None
                continue
            if ticket is False:
                if self._outcome() is False:
                    continue
                if self._cancel is not None and self._cancel.is_set():
                    raise StreamCancelled()
                if self._clock() >= deadline:
                    raise StreamTimeout("prefix wait expired")
                return self
            # Another writer may have completed between the warmth check and election.
            try:
                if not self._outcome():
                    self._ticket = ticket
            finally:
                if self._ticket is None:
                    self._gate.finish_prefix_write(ticket)
            return self

    def __exit__(self, exc_type, exc, traceback):
        ticket = self._ticket
        if ticket is None:
            return
        self._ticket = None
        written = False
        with _warm_lock:
            try:
                if exc_type is None and self.written:
                    written = self._gate.mark_cache_written(ticket)
            finally:
                if self._gate.finish_prefix_write(ticket):
                    heads = _warm_by_gate.setdefault(self._gate, OrderedDict())
                    heads[self._key] = written
                    heads.move_to_end(self._key)
                    if len(heads) > 4096:
                        heads.popitem(last=False)
