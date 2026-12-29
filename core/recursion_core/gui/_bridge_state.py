"""Monotonic run-state reconciliation, normalization, and bounded retention for WorkspaceBridge."""

from __future__ import annotations

from collections import OrderedDict

LIVE_STATES = frozenset({"starting", "running", "stop_pending", "pending"})
TERMINAL_STATES = frozenset({
    "stopped", "ended", "lost_reboot", "start_failed", "terminated",
    "completed", "failed", "cancelled", "canceled", "finished",
})
AUTHORITATIVE_STOP_STATES = TERMINAL_STATES | frozenset({"pending", "stop_pending"})
AUTHORITATIVE_STOP_CODES = TERMINAL_STATES | frozenset({"ok", "pending", "stop_pending"})


def normalize_state(raw) -> str | None:
    """Return a canonical lowercase non-empty built-in str for raw state, else None."""
    if not isinstance(raw, str):
        return None
    cleaned = str.strip(raw).lower()
    return cleaned or None


def is_live_state(raw) -> bool:
    return (norm := normalize_state(raw)) is not None and norm in LIVE_STATES


def is_terminal_state(raw) -> bool:
    return (norm := normalize_state(raw)) is not None and norm in TERMINAL_STATES


def is_authoritative_stop_state(raw) -> bool:
    return (norm := normalize_state(raw)) is not None and norm in AUTHORITATIVE_STOP_STATES


def is_authoritative_stop_code(data: dict) -> bool:
    """Return True when reply code is absent or an accepted stop outcome (never unknown/error)."""
    if "code" not in data:
        return True
    norm = normalize_state(data.get("code"))
    return norm is not None and norm in AUTHORITATIVE_STOP_CODES


def reconcile_run_view(run_dict: dict, effective: str | None, *, force_state: bool = True) -> dict:
    """Return a copy of run_dict with state, live, observed, run, and trace mirrors aligned."""
    if type(run_dict) is not dict or effective is None:
        return run_dict
    root = dict(run_dict)
    clones: dict[int, dict] = {id(run_dict): root}
    stack: list[tuple[dict, dict, bool]] = [(run_dict, root, force_state)]
    while stack:
        src, out, force = stack.pop()
        if force or "state" in out:
            out["state"] = effective
        if "live" in out and type(out["live"]) is bool:
            out["live"] = is_live_state(effective)
        obs = src.get("observed")
        if isinstance(obs, str) and (is_live_state(obs) or is_terminal_state(obs)):
            out["observed"] = effective
        for key, child_force in (("observed", False), ("run", True), ("trace", False)):
            child = src.get(key)
            if type(child) is not dict:
                continue
            existing = clones.get(id(child))
            if existing is not None:
                out[key] = existing
                if child_force and (force_state or existing is not root):
                    existing["state"] = effective
                continue
            copy_child = dict(child)
            clones[id(child)] = copy_child
            out[key] = copy_child
            stack.append((child, copy_child, child_force))
    return root


def reconcile_envelope(answer: dict, effective: str | None) -> dict:
    """Reconcile a start or stop answer envelope without inventing a top-level state key."""
    return reconcile_run_view(answer, effective, force_state=False)


def answer_finality_rank(run: dict, result: dict | None, raw_state: str | None) -> int:
    """Rank finality: 3=terminal result text, 2=terminal complete stream, 1=other terminal/result/complete, 0=partial."""
    raw_term = is_terminal_state(raw_state)
    has_res = bool(result is not None and isinstance(result.get("text"), str) and result["text"])
    done_stream = bool(type(run.get("output")) is dict and run["output"].get("complete") is True)
    if raw_term and has_res:
        return 3
    if raw_term and done_stream:
        return 2
    return 1 if (raw_term or has_res or done_stream) else 0


def stop_reply_mismatch(data, run_id: str, bounded_fn) -> dict | None:
    """Return an explicit unconfirmed response if stop reply is invalid or for another run_id."""
    if type(data) is not dict:
        return {"code": "unknown", "sent": True, "detail": "invalid_reply", "state": None,
                "run_id": run_id, "note": "The control API returned an invalid stop reply."}
    if "run_id" in data:
        reply_id = data["run_id"]
        if not isinstance(reply_id, str) or str.__eq__(reply_id, run_id) is not True:
            return {"code": "unknown", "sent": True, "detail": "run_id_mismatch", "state": None,
                    "run_id": run_id,
                    "note": "The control API answered for a different run id; check the run before assuming it stopped.",
                    "answer": bounded_fn(data, 8192)}
    return None


def build_stop_response(data: dict, run_id: str, *, state: str | None, code_ok: bool,
                        reconciled: dict, bounded_fn) -> dict:
    """Build the normalized WorkspaceBridge.stop() response envelope."""
    code_val = data.get("code") if isinstance(data.get("code"), str) else "not reported"
    reported = None if (not code_ok and state is None) else (state or "not reported")
    out = {"code": code_val, "sent": True, "state": reported, "run_id": run_id, "answer": bounded_fn(reconciled, 8192)}
    if not code_ok and state is None:
        out["detail"] = "unconfirmed_stop_outcome"
    return out


def _best_epoch(a: tuple[int, str, bool] | None, b: tuple[int, str, bool] | None) -> tuple[int, str, bool] | None:
    if a is None or b is None:
        return b if a is None else a
    if a[2] != b[2]:
        return a if a[2] else b
    return a if a[0] >= b[0] else b


def _active_turn_ids(sessions: OrderedDict) -> set[str]:
    return {rid for s in sessions.values() for t in s["turns"] if isinstance((rid := t.get("run_id")), str)}


class RunStateTracker:
    """Lock-guarded monotonic state tracker with eviction-safe in-flight read pinning."""

    def __init__(self, lock, *, max_runs: int) -> None:
        self._lock, self._max_runs = lock, max_runs
        self.state_gen = self.evicted_floor_gen = 0
        self.epochs: OrderedDict[str, tuple[int, str, bool]] = OrderedDict()
        self._inflight_run_reads: dict[str, int] = {}
        self._inflight_evicted: dict[str, tuple[int, str, bool]] = {}
        self._inflight_scan_gens: dict[int, int] = {}
        self._scan_evicted: dict[str, tuple[int, str, bool]] = {}
        self._turn_gens: dict[str, int] = {}
        self._answer_meta: dict[str, tuple[int, int, int]] = {}

    def begin_read(self, *, run_id: str | None = None) -> int:
        with self._lock:
            self.state_gen += 1
            gen = self.state_gen
            counts = self._inflight_run_reads if run_id is not None else self._inflight_scan_gens
            key = run_id if run_id is not None else gen
            counts[key] = counts.get(key, 0) + 1
            return gen

    def end_read(self, read_gen: int, *, run_id: str | None = None) -> None:
        with self._lock:
            if run_id is not None:
                left = self._inflight_run_reads.get(run_id, 0) - 1
                if left <= 0:
                    self._inflight_run_reads.pop(run_id, None)
                    self._inflight_evicted.pop(run_id, None)
                else:
                    self._inflight_run_reads[run_id] = left
                return
            left = self._inflight_scan_gens.get(read_gen, 0) - 1
            if left <= 0: self._inflight_scan_gens.pop(read_gen, None)
            else: self._inflight_scan_gens[read_gen] = left
            if not self._inflight_scan_gens:
                self._scan_evicted.clear()
            else:
                min_gen = min(self._inflight_scan_gens)
                for rid in [k for k, ep in self._scan_evicted.items() if ep[0] <= min_gen and not ep[2]]:
                    self._scan_evicted.pop(rid, None)

    def _turn_state_locked(self, run_id: str, sessions: OrderedDict) -> str | None:
        found = None
        for session in sessions.values():
            for turn in session["turns"]:
                if turn.get("run_id") == run_id and (st := normalize_state(turn.get("state"))) is not None:
                    if is_terminal_state(st): return st
                    found = st
        return found

    def lookup_prior_locked(self, run_id: str, runs: OrderedDict, sessions: OrderedDict) -> tuple[int, str, bool] | None:
        prior = _best_epoch(_best_epoch(self.epochs.get(run_id), self._inflight_evicted.get(run_id)),
                            self._scan_evicted.get(run_id))
        run_st = normalize_state((runs.get(run_id) or {}).get("state"))
        if run_st is not None and (prior is None or (is_terminal_state(run_st) and not prior[2])):
            prior = _best_epoch(prior, (self.evicted_floor_gen, run_st, is_terminal_state(run_st)))
        turn_st = self._turn_state_locked(run_id, sessions)
        if turn_st is not None and (prior is None or (is_terminal_state(turn_st) and not prior[2])):
            turn_gen = max(self.evicted_floor_gen, self._turn_gens.get(run_id, 0))
            prior = _best_epoch(prior, (turn_gen, turn_st, is_terminal_state(turn_st)))
        return prior

    def committed_state_locked(self, run_id: str, runs: OrderedDict, sessions: OrderedDict) -> str | None:
        prior = self.lookup_prior_locked(run_id, runs, sessions)
        return prior[1] if prior is not None else None

    def reconcile_locked(self, run_id: str, incoming, runs: OrderedDict, sessions: OrderedDict,
                         *, read_gen: int | None = None, authoritative: bool = False,
                         persist: bool = True, touch_lru: bool = True) -> str | None:
        norm, prior = normalize_state(incoming), self.lookup_prior_locked(run_id, runs, sessions)
        if norm is None:
            return prior[1] if prior is not None else None
        inc_term = norm in TERMINAL_STATES
        if prior is not None:
            prev_gen, prev_state, prev_term = prior
            if prev_term and not inc_term:
                if authoritative:
                    self.state_gen += 1
                    self._store_epoch_locked(run_id, (max(prev_gen, self.state_gen), prev_state, True),
                                             runs, persist=persist, touch_lru=touch_lru)
                elif persist and run_id not in self.epochs:
                    self._store_epoch_locked(run_id, prior, runs, persist=True, touch_lru=touch_lru)
                return prev_state
            stale = (not authoritative and read_gen is not None
                     and (read_gen < prev_gen or (read_gen <= self.evicted_floor_gen and run_id not in self.epochs))
                     and (prev_term or not inc_term))
            if stale:
                if persist and run_id not in self.epochs:
                    self._store_epoch_locked(run_id, prior, runs, persist=True, touch_lru=touch_lru)
                return prev_state
        if authoritative:
            self.state_gen += 1
            new_gen = self.state_gen
        else:
            new_gen = max(prior[0] if prior is not None else 0, read_gen if read_gen is not None else 0)
        self._store_epoch_locked(run_id, (new_gen, norm, inc_term), runs, persist=persist, touch_lru=touch_lru)
        return norm

    def _store_epoch_locked(self, run_id: str, epoch: tuple[int, str, bool], runs: OrderedDict,
                            *, persist: bool, touch_lru: bool) -> None:
        if run_id in self._inflight_evicted:
            self._inflight_evicted[run_id] = _best_epoch(self._inflight_evicted[run_id], epoch)
        if run_id in self._scan_evicted:
            self._scan_evicted[run_id] = _best_epoch(self._scan_evicted[run_id], epoch)
        if not persist: return
        self.epochs[run_id] = epoch
        if touch_lru:
            self.epochs.move_to_end(run_id)
            if run_id in runs: runs.move_to_end(run_id)

    def _record_eviction_locked(self, run_id: str, epoch: tuple[int, str, bool] | None) -> None:
        if epoch is None: return
        self.evicted_floor_gen = max(self.evicted_floor_gen, epoch[0])
        if self._inflight_run_reads.get(run_id, 0) > 0:
            self._inflight_evicted[run_id] = _best_epoch(self._inflight_evicted.get(run_id), epoch)
        if self._inflight_scan_gens and (epoch[0] > min(self._inflight_scan_gens) or epoch[2]):
            self._scan_evicted[run_id] = _best_epoch(self._scan_evicted.get(run_id), epoch)

    def trim_runs_locked(self, runs: OrderedDict) -> None:
        while len(runs) > self._max_runs:
            old_rid, _ = runs.popitem(last=False)
            self._record_eviction_locked(old_rid, self.epochs.pop(old_rid, None))
        while len(self.epochs) > self._max_runs:
            victim = next((k for k in self.epochs if k not in runs), None) or next(iter(self.epochs))
            self._record_eviction_locked(victim, self.epochs.pop(victim))

    def sync_turn_locked(self, run_id: str, entry: dict | None, state: str, sessions: OrderedDict,
                         *, gen: int | None = None) -> None:
        sid = entry.get("session_id") if entry is not None else None
        kept = sessions.get(sid) if sid else None
        for session_id, session in (((sid, kept),) if kept is not None else tuple(sessions.items())):
            for turn in session["turns"]:
                if turn.get("run_id") == run_id:
                    turn["state"] = state
                    if entry is not None and entry.get("session_id") is None: entry["session_id"] = session_id
                    if gen is not None:
                        self._turn_gens[run_id] = max(self._turn_gens.get(run_id, 0), gen)
                        if len(self._turn_gens) > self._max_runs:
                            active = _active_turn_ids(sessions)
                            for k in [x for x in self._turn_gens if x not in active]: self._turn_gens.pop(k, None)
                    return

    def keep_answer_locked(self, run_id: str, text: str, sessions: OrderedDict,
                           *, read_gen: int, finality_rank: int, max_kept: int) -> None:
        candidate = text[:max_kept]
        for session in sessions.values():
            for turn in session["turns"]:
                if turn.get("run_id") != run_id: continue
                existing, prev = turn.get("answer"), self._answer_meta.get(run_id)
                if existing is None:
                    update = True
                else:
                    prev_gen, prev_rank, prev_len = prev if prev is not None else (0, 1, len(existing))
                    update = (finality_rank > prev_rank or (
                        finality_rank == prev_rank and read_gen > prev_gen and len(candidate) > prev_len))
                if update:
                    turn["answer"] = candidate
                    self._answer_meta[run_id] = (read_gen, finality_rank, len(candidate))
                    if len(self._answer_meta) > self._max_runs:
                        active = _active_turn_ids(sessions)
                        for k in [x for x in self._answer_meta if x not in active]: self._answer_meta.pop(k, None)
                return
