"""Live daemon-to-sessions bridge connecting DaemonControl and SessionStore.

Hydrates runs from the control registry, observes live run.start / run.status / run.stop / run.list calls, and wires
CrossFamilyOrchestrator's turn and subagent launches and cascading Stops through DaemonControl's run.start and run.stop.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import os
import sys
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.sessions.store import (
    ENGINE_FAMILIES, MAX_MESSAGE_BYTES, TERMINAL_SUBAGENT_STATUSES, SessionError, SessionRecord, SubagentRecord,
)
from recursion_core.sessions.subagents import CrossFamilyOrchestrator

log = lazy_logger(__name__)

_ACTIVE_DAEMON_STATES = frozenset({"starting", "running"})
_FAILED_DAEMON_STATES = frozenset({"start_failed", "failed", "lost_reboot"})
_TERMINAL_DAEMON_STATES = frozenset({"stopped", "ended", "start_failed", "failed", "lost_reboot"})
_IN_PROCESS_SUBAGENT_ENGINES = frozenset({"recursion_loop"})
_MAX_EARLY_RESULTS = 256
# Above either, what the store has evicted is forgotten here too. What it still holds is kept whatever the count.
_MAX_TRACKED_RUNS = 4096
_MAX_TRACKED_SESSIONS = 2048
_MAX_PRUNED_IDS = 16384  # forgotten runs still known by id, a few MB; older ones are known by _pruned_filters only
# 256 KiB per Bloom filter and 2 MiB in all. A run adds two tokens, so the last 175,000 to 200,000 runs are known.
_PRUNED_FILTER_BITS, _PRUNED_FILTER_SLICE_CAP, _PRUNED_FILTER_MAX_SLICES = 1 << 21, 50_000, 8
_PRUNED_FILTER_SHIFT = _PRUNED_FILTER_BITS.bit_length() - 1


def _raw_run_state(run: Mapping[str, Any]) -> str:
    state = run.get("state")
    if type(state) is str and state and state not in _ACTIVE_DAEMON_STATES:
        return state
    observed = run.get("observed")
    if isinstance(observed, Mapping) and observed.get("state") in ("terminated", "lost_reboot"):
        return "ended" if observed.get("state") == "terminated" else "lost_reboot"
    return state if type(state) is str and state else "running"


def _merge_run_state(prev: str | None, candidate: str) -> str:
    if prev in _TERMINAL_DAEMON_STATES and candidate not in _TERMINAL_DAEMON_STATES:
        return prev
    return candidate


def _subagent_outcome_for_run(run: Mapping[str, Any]) -> tuple[str | None, Any, str | None]:
    state = run.get("state")
    if state == "stopped":
        return "stopped", None, None
    if state in _FAILED_DAEMON_STATES:
        return "failed", run.get("result"), f"daemon_state:{state}"
    observed = run.get("observed")
    obs_state, obs_detail = (observed.get("state"), observed.get("detail")) if isinstance(observed, Mapping) else (None, None)
    if obs_detail == "result_publish_failed":
        return "failed", None, "result_publish_failed"
    if state == "ended" or obs_state == "terminated":
        result, output = run.get("result"), run.get("output")
        if isinstance(result, Mapping):
            payload = dict(result)
            if output is not None and "output" not in payload:
                payload["output"] = copy.deepcopy(output)
            if result.get("status") == "error":
                code = result.get("code")
                detail = code if type(code) is str and code else "error"
                return "failed", payload, f"engine_error:{detail}"
            return "completed", payload, None
        return "completed", result if output is None else {"output": copy.deepcopy(output)}, None
    if obs_state == "lost_reboot":
        return "failed", run.get("result"), "daemon_state:lost_reboot"
    return None, None, None


def _bounded_prompt(value: object) -> str | None:
    with contextlib.suppress(UnicodeEncodeError):
        if type(value) is str and 0 < len(value.encode("utf-8")) <= MAX_MESSAGE_BYTES:
            return value
    return None


def _run_client_key(run: Mapping[str, Any]) -> str | None:
    start_key = run.get("start_key")
    ckey = start_key.get("client_key") if isinstance(start_key, Mapping) else None
    return ckey if type(ckey) is str and ckey else None


def _run_tenant(run: Mapping[str, Any]) -> str:
    tenant = run.get("tenant")
    return tenant if type(tenant) is str and tenant else "default"


def _started_at(run: Mapping[str, Any]) -> float | None:
    """The run's start time, or None for what is no finite number: nan, inf, a bool, an int too large for a float."""
    value = run.get("started_at")
    return float(value) if type(value) in (int, float) and abs(value) <= sys.float_info.max else None


def _extract_run_id(answer: Mapping[str, Any]) -> str | None:
    run = answer.get("run")
    if isinstance(run, Mapping) and type(run.get("run_id")) is str and run["run_id"]:
        return run["run_id"]
    rid = answer.get("run_id")
    return rid if type(rid) is str and rid else None


class DaemonSessionsBridge:
    """Thread-safe lifecycle bridge between DaemonControl and CrossFamilyOrchestrator."""

    def __init__(self, orchestrator: CrossFamilyOrchestrator, *, control: Any = None, control_registry: Any = None) -> None:
        self.orchestrator = orchestrator
        self._control = control
        self._registry = control_registry if control_registry is not None else getattr(control, "registry", None)
        self._lock = threading.RLock()
        self._lifecycle_lock = threading.RLock()  # attach and detach, each as a whole; taken before _lock
        self._tls = threading.local()
        self._nonce = os.urandom(12).hex()
        # run_id -> (kind, target_id, tenant) where kind in {"session", "session_turn", "subagent", "aborted_turn"}
        self._managed_runs: dict[str, tuple[str, str, str]] = {}
        # Unforgeable bridge-issued client_key -> (kind, target_id, tenant) while start is in flight.
        self._issued_keys: dict[str, tuple[str, str, str]] = {}
        self._session_runs: dict[str, list[str]] = {}
        self._pending_aborted_runs: dict[str, list[str]] = {}
        self._run_states: dict[str, str] = {}
        self._pending_turn_sessions: dict[str, int] = {}
        self._early_results: dict[str, Any] = {}
        self._prune_marks = (0, 0)  # sizes of _run_states and _session_runs up to which a prune is not tried again
        self._gen, self._run_gen = 0, {}  # writes of a run state so far, and run_id -> the number of its last one
        self._run_starts: dict[str, float] = {}  # run_id -> started_at, where known
        self._pruned: dict[str, float | None] = {}  # run_id -> started_at (None: unknown) of the runs pruned last
        self._pruned_filters: list[bytearray] = []  # oldest first: the pruned runs not in _pruned any more
        self._pruned_filter_inserts, self._pruned_has_undated, self._bloom_key = 0, False, os.urandom(16)
        self._attached = False

    def attach(self) -> None:
        with self._lifecycle_lock:
            if self._attached:
                return
            self._attached = True
            self.hydrate_from_registry()
            if not self._attached:  # detached from inside hydration, on this thread
                return
            if self._control is not None:
                self.orchestrator.set_starter(self.start_subagent_run)
                self.orchestrator.set_turn_starter(self.start_turn_run)
                self.orchestrator.set_stopper(self.stop_subagent_run)
                self.orchestrator.set_session_stopper(self.stop_session_runs)
                for owner, name, observer in reversed(self._observers()):
                    adder = getattr(owner, "add_" + name, None)
                    if callable(adder):
                        adder(observer)
            if self._registry is not None:
                self.orchestrator.set_refresh_hook(self.refresh_from_registry)

    def _observers(self) -> tuple[tuple[Any, str, Callable[..., None]], ...]:
        return ((getattr(self._control, "starter", None), "result_observer", self.on_run_result),
                (self._control, "run_observer", self.on_run_event))

    def detach(self) -> None:
        with self._lifecycle_lock:
            if not self._attached:
                return
            self._attached = False
            # First: removing an observer calls into the daemon, which can attach a later bridge from there.
            for name in ("starter", "turn_starter", "stopper", "session_stopper", "refresh_hook"):
                getattr(self.orchestrator, "set_" + name)(None)
            for owner, name, observer in self._observers():
                remover = getattr(owner, "remove_" + name, None)
                if callable(remover):
                    try:
                        remover(observer)
                    except Exception:  # noqa: BLE001 - teardown stays non-throwing
                        log.exception("failed to detach daemon observer: %s", name)
            with self._lock:
                self._early_results.clear()

    @contextlib.contextmanager
    def _nested(self, name: str) -> Iterator[None]:
        """Count one more level of name on this thread, for the length of the block."""
        depth = getattr(self._tls, name, 0)
        setattr(self._tls, name, depth + 1)
        try:
            yield
        finally:
            setattr(self._tls, name, depth)

    def _set_state_locked(self, run_id: str, state: str, started_at: float | None = None) -> None:
        """Every write of a run's state. A prune in progress sees by the new generation that the run is in use."""
        self._gen += 1
        self._run_states[run_id], self._run_gen[run_id] = state, self._gen
        if started_at is not None:
            self._run_starts[run_id] = started_at

    def _list_run_locked(self, session_id: str, run_id: str) -> None:
        runs = self._session_runs.setdefault(session_id, [])
        if run_id not in runs:
            runs.append(run_id)

    def _call_run_start(self, *, tenant: str, engine: str, prompt: str, client_key: str,
                        owner: tuple[str, str, str]) -> dict[str, Any]:
        params: dict[str, Any] = {"tenant": tenant, "engine": engine, "prompt": prompt, "client_key": client_key}
        with self._lock:
            self._issued_keys[client_key] = owner
        ephemeral_fn = getattr(self._registry, "ephemeral_in_process_commit", None)
        ephemeral = owner[0] == "subagent" and callable(ephemeral_fn)
        with self._nested("internal_start"), ephemeral_fn() if ephemeral else contextlib.nullcontext():
            answer = self._control.call("run.start", params)
        result = answer if isinstance(answer, Mapping) else {"code": "start_failed", "detail": "invalid_answer"}
        run = result.get("run") if isinstance(result.get("run"), Mapping) else None
        run_id, code = _extract_run_id(result), result.get("code")
        stop_code = result["stop"].get("code") if isinstance(result.get("stop"), Mapping) else None
        early_result, has_early = None, False
        is_inproc_sub = owner[0] == "subagent" and engine in _IN_PROCESS_SUBAGENT_ENGINES
        with self._lock:
            if run_id is not None and run_id in self._early_results:
                popped = self._early_results.pop(run_id)
                if is_inproc_sub and code in ("started", "start_unconfirmed"):
                    early_result, has_early = popped, True
            if run_id is not None and code in ("started", "start_unconfirmed"):
                self._managed_runs[run_id] = owner
                state = "stopped" if stop_code == "stopped" else "stop_pending" if stop_code == "pending" else None
                if state is None:
                    candidate = _raw_run_state(run) if run is not None else "starting"
                    state = _merge_run_state(self._run_states.get(run_id), candidate)
                self._set_state_locked(run_id, state, _started_at(run or {}))
                if owner[0] == "session_turn":
                    self._list_run_locked(owner[1], run_id)
            self._issued_keys.pop(client_key, None)
        out = dict(result)
        if has_early and stop_code not in ("stopped", "pending") and self._run_daemon_is_terminal(run_id):
            with self._lock:
                if self._run_states.get(run_id) not in ("stopped", "stop_pending"):
                    self._set_state_locked(run_id, _merge_run_state(self._run_states.get(run_id), "ended"))
                    out["_early_result"] = early_result
        self._prune_evicted_terminal()
        return out

    def _call_run_stop(self, run_id: str) -> Mapping[str, Any]:
        with self._nested("internal_stop"):
            answer = self._control.call("run.stop", {"run_id": run_id})
        return answer if isinstance(answer, Mapping) else {"code": "pending"}

    # -- outbound callbacks wired into CrossFamilyOrchestrator ------------------------------------
    def _run_starter_active(self, run_id: str) -> bool:
        active_fn = getattr(getattr(self._control, "starter", None), "active", None)
        with contextlib.suppress(Exception):  # fail-open so broken starter hooks cannot stall completion
            return callable(active_fn) and active_fn(run_id) is True
        return False

    def start_subagent_run(self, launch_payload: dict[str, Any]) -> dict[str, Any]:
        root_tid = launch_payload.get("root_thread_id")
        ses = self.orchestrator.store.get_session_by_thread(root_tid) if type(root_tid) is str else None
        tenant = ses.tenant if ses is not None and ses.tenant else "default"
        sub_id = launch_payload["subagent_id"]
        client_key = f"bridge:{self._nonce}:subagent:{sub_id}"
        answer = self._call_run_start(
            tenant=tenant, engine=launch_payload["target_engine"], prompt=launch_payload["prompt"],
            client_key=client_key, owner=("subagent", sub_id, tenant))
        code, child_run_id = answer.get("code"), _extract_run_id(answer)
        run = answer.get("run") if isinstance(answer.get("run"), Mapping) else None
        if code not in ("started", "start_unconfirmed") or child_run_id is None:
            detail = code if type(code) is str and code else "unknown"
            return {"start_failed": True, "detail": f"daemon_start:{detail}"}
        if isinstance(answer.get("stop"), Mapping) and answer["stop"].get("code") == "stopped":
            return {"run_id": child_run_id, "status": "stopped"}
        if "_early_result" in answer and self._run_daemon_is_terminal(child_run_id):
            synthetic = self._build_result_run_view(child_run_id, answer["_early_result"], normalized=True)
            terminal, res_val, err_val = _subagent_outcome_for_run(synthetic)
            if terminal is not None:
                return {"run_id": child_run_id, "status": terminal, "result": res_val, "error": err_val}
        if run is not None:
            terminal, result, error = _subagent_outcome_for_run(run)
            partial = terminal == "completed" and run.get("result") is None
            if terminal is not None and not (partial and self._run_starter_active(child_run_id)):
                return {"run_id": child_run_id, "status": terminal, "result": result, "error": error}
        if code == "start_unconfirmed":
            detail = answer.get("detail")
            return {"run_id": child_run_id, "status": "pending", "unconfirmed": True,
                    "detail": detail if type(detail) is str and detail else "start_unconfirmed"}
        return {"run_id": child_run_id, "status": "running"}

    def _release_pending_turn(self, session_id: str) -> None:
        with self._lock:
            rem = self._pending_turn_sessions.pop(session_id, 0) - 1
            if rem > 0:
                self._pending_turn_sessions[session_id] = rem

    def _clear_pending_aborted(self, session_id: str, run_id: str) -> None:
        with self._lock:
            pending_aborts = self._pending_aborted_runs.get(session_id)
            if pending_aborts is not None and run_id in pending_aborts:
                pending_aborts.remove(run_id)
                if not pending_aborts:
                    self._pending_aborted_runs.pop(session_id, None)

    def _abort_turn_run(self, session_id: str, run_id: str) -> None:
        confirmed = False
        try:
            code = self._call_run_stop(run_id).get("code")
            confirmed = code in ("stopped", "ended", "run_unknown")
            with self._lock:
                self._set_state_locked(run_id, "stopped" if code == "stopped" else "ended" if confirmed else "stop_pending")
        finally:
            with self._lock:
                if run_id in self._session_runs.get(session_id, ()):
                    self._session_runs[session_id].remove(run_id)
                tenant = self._managed_runs.get(run_id, ("", "", "default"))[2]
                self._managed_runs[run_id] = ("aborted_turn", session_id, tenant)
                if not confirmed:
                    aborted = self._pending_aborted_runs.setdefault(session_id, [])
                    if run_id not in aborted:
                        aborted.append(run_id)
            self._commit_turn(session_id)

    def _commit_turn(self, session_id: str) -> None:
        self._release_pending_turn(session_id)
        self._recompute_session_status(session_id)

    def start_turn_run(self, turn_payload: dict[str, Any]) -> dict[str, Any]:
        session_id = turn_payload["session_id"]
        tenant = turn_payload.get("tenant") or "default"
        raw_key = turn_payload.get("client_key")
        suffix = raw_key if type(raw_key) is str and raw_key else uuid.uuid4().hex[:16]
        client_key = f"bridge:{self._nonce}:turn:{session_id}:{suffix}"
        with self._lock:
            self._pending_turn_sessions[session_id] = self._pending_turn_sessions.get(session_id, 0) + 1
        try:
            answer = self._call_run_start(
                tenant=tenant, engine=turn_payload["engine"], prompt=turn_payload["prompt"],
                client_key=client_key, owner=("session_turn", session_id, tenant))
        except BaseException:
            self._release_pending_turn(session_id)
            raise
        code, run_id = answer.get("code"), _extract_run_id(answer)
        run = answer.get("run") if isinstance(answer.get("run"), Mapping) else None
        if code not in ("started", "start_unconfirmed") or run_id is None:
            self._release_pending_turn(session_id)
            detail = code if type(code) is str and code else "unknown"
            return {"code": "start_failed", "detail": f"daemon_start:{detail}"}
        settled = False

        def settle(action: Callable[..., None], *args: str) -> None:
            nonlocal settled
            if not settled:
                settled = True
                action(*args)

        out: dict[str, Any] = {
            "code": "start_unconfirmed" if code == "start_unconfirmed" else "ok",
            "run_id": run_id, "run": dict(run) if run is not None else {"run_id": run_id, "state": "starting"},
            "commit": lambda: settle(self._commit_turn, session_id),
            "abort": lambda: settle(self._abort_turn_run, session_id, run_id)}
        if code == "start_unconfirmed":
            out["unconfirmed"] = True
            if type(answer.get("detail")) is str and answer["detail"]:
                out["detail"] = answer["detail"]
        return out

    def stop_subagent_run(self, sub: SubagentRecord) -> Mapping[str, Any]:
        run_id, mine = sub.child_run_id, ("subagent", sub.subagent_id)
        with self._lock:  # an id that is another's run by now says that sub's own run is over
            owned = self._managed_runs.get(run_id, mine)[:2] == mine
        return self._call_run_stop(run_id) if run_id and owned else {"code": "stopped"}

    def _observe_record(self, record: Mapping[str, Any], *, full: bool = True) -> dict[str, Any]:
        observer = getattr(self._control, "observe_run", None)
        if callable(observer):
            with contextlib.suppress(Exception):  # observation errors never break reads
                enriched = observer(record, full=full)
                if isinstance(enriched, Mapping):
                    return dict(enriched)
        internal = getattr(self._control, "_observe", None)
        if callable(internal):
            copy_rec = dict(record)
            with contextlib.suppress(Exception):  # observation errors never break reads
                internal(copy_rec, full=full)
            return copy_rec
        return dict(record)

    def _read_observed_run(self, run_id: str, *, full: bool = True) -> dict[str, Any] | None:
        rec = self._registry.get(run_id) if self._registry is not None else None
        return self._observe_record(rec, full=full) if isinstance(rec, Mapping) else None

    def _try_read_run(self, run_id: str, *, full: bool = False) -> dict[str, Any] | None:
        with contextlib.suppress(Exception):  # the caller falls back to what it has
            return self._read_observed_run(run_id, full=full)
        return None

    def _list_observed_runs(self, *, full: bool = True) -> list[dict[str, Any]]:
        records = self._registry.list() if self._registry is not None else None
        return [self._observe_record(rec, full=full) for rec in records or () if isinstance(rec, Mapping)]

    def _run_is_terminal(self, run_id: str) -> bool:
        rec = self._try_read_run(run_id)
        with self._lock:
            if rec is not None:
                self._set_state_locked(
                    run_id, _merge_run_state(self._run_states.get(run_id), _raw_run_state(rec)), _started_at(rec))
            return self._run_states.get(run_id) in _TERMINAL_DAEMON_STATES

    def session_run_ids(self, sid: str) -> list[str]:
        with self._lock:
            return list(dict.fromkeys((*self._session_runs.get(sid, ()), *self._pending_aborted_runs.get(sid, ()))))

    def stop_session_runs(self, session: SessionRecord, *,
                          owns: Callable[[str], bool] = lambda _run_id: True) -> Mapping[str, Any]:
        sid, pending, stopped = session.session_id, [], []
        for run_id in reversed(self.session_run_ids(sid)):
            if self._run_is_terminal(run_id):
                self._clear_pending_aborted(sid, run_id)
                continue
            if not owns(run_id):  # a later session's under the same id; asked last, right before its Stop
                continue
            try:
                ans = self._call_run_stop(run_id)
            except Exception:  # noqa: BLE001 - unconfirmed stop stays pending
                pending.append(run_id)
                continue
            code = ans.get("code") if isinstance(ans, Mapping) else None
            state = "stopped" if code == "stopped" else "ended" if code in ("ended", "run_unknown") else "stop_pending"
            with self._lock:
                self._set_state_locked(run_id, state)
            if state == "stop_pending":
                pending.append(run_id)
                continue
            self._clear_pending_aborted(sid, run_id)
            if state == "stopped":
                stopped.append(run_id)
        if pending:
            return {"code": "pending", "pending_runs": pending, "stopped_runs": stopped}
        return {"code": "stopped" if stopped else "ended", "stopped_runs": stopped}

    def _busy_ids_locked(self) -> set[str]:
        """Sessions, subagents and runs that a start or an unconfirmed Stop still refers to."""
        aborted = self._pending_aborted_runs
        return {*self._pending_turn_sessions, *aborted, *(rid for runs in aborted.values() for rid in runs),
                *(owner[1] for owner in self._issued_keys.values())}

    def _prune_evicted_terminal(self) -> None:
        """Past the caps, forget the finished runs whose session or subagent the store has evicted.

        The store is asked without _lock held, so a run whose state was written since then is kept.
        """
        tracked, marks = len(self._run_states), self._prune_marks
        if ((tracked <= _MAX_TRACKED_RUNS or tracked <= marks[0])
                and (len(self._session_runs) <= _MAX_TRACKED_SESSIONS or len(self._session_runs) <= marks[1])
                or getattr(self._tls, "batch_depth", 0)):
            return
        done, store = (*_TERMINAL_DAEMON_STATES, None), self.orchestrator.store
        with self._lock:
            busy, state, gen = self._busy_ids_locked(), self._run_states.get, self._run_gen.get
            sessions = {sid: [(rid, gen(rid)) for rid in runs] for sid, runs in self._session_runs.items()
                        if sid not in busy and all(state(rid) in done for rid in runs)}
            runs = {rid: (self._managed_runs.get(rid), gen(rid), self._run_starts.get(rid))
                    for rid in {*self._run_states, *self._managed_runs} if rid not in busy and state(rid) in done}
        sessions = {sid: seen for sid, seen in sessions.items() if store.get_session(sid) is None}
        gone = {}
        for rid, (owner, seen_gen, start) in runs.items():
            if owner is not None:
                kept = (store.get_subagent if owner[0] == "subagent" else store.get_session)(owner[1]) is not None
                if kept and not (owner[0] == "aborted_turn" and tracked > _MAX_TRACKED_RUNS):
                    continue
                if start is None:  # its start was never confirmed, or named no time
                    start = _started_at(self._try_read_run(rid) or {})
                if kept and start is None:  # an aborted turn that could come back later as a session of its own
                    continue
            gone[rid] = owner, seen_gen, start
        with self._lock:
            busy = self._busy_ids_locked()
            for sid, seen in sessions.items():
                if sid not in busy and [(rid, gen(rid)) for rid in self._session_runs.get(sid, ())] == seen:
                    self._session_runs.pop(sid, None)
            listed = {rid for rids in self._session_runs.values() for rid in rids}
            for rid, (owner, seen_gen, start) in gone.items():
                if (rid in busy or rid in listed or gen(rid) != seen_gen or self._managed_runs.get(rid) is not owner
                        or (owner is not None and owner[1] in busy)):
                    continue
                for table in (self._managed_runs, self._run_states, self._run_gen, self._run_starts):
                    table.pop(rid, None)
                if owner is not None:  # with none, no session was made of it yet, and one still can be
                    self._pruned.pop(rid, None)  # an id pruned before goes last again
                    self._pruned[rid] = start
            self._trim_pruned_locked()
            # An eighth of growth before the next try, so tables full of kept runs are not scanned on every update.
            self._prune_marks = len(self._run_states) * 9 // 8, len(self._session_runs) * 9 // 8

    def _bloom_bits(self, token: bytes) -> tuple[int, ...]:
        value = int.from_bytes(hashlib.blake2b(token, digest_size=32, key=self._bloom_key).digest(), "little")
        return tuple((value >> (_PRUNED_FILTER_SHIFT * i)) & (_PRUNED_FILTER_BITS - 1) for i in range(12))

    def _bloom_add_locked(self, token: bytes) -> None:
        if not self._pruned_filters or self._pruned_filter_inserts >= _PRUNED_FILTER_SLICE_CAP:
            self._pruned_filters = [*self._pruned_filters, bytearray(_PRUNED_FILTER_BITS >> 3)][-_PRUNED_FILTER_MAX_SLICES:]
            self._pruned_filter_inserts = 0
        for bit in self._bloom_bits(token):
            self._pruned_filters[-1][bit >> 3] |= 1 << (bit & 7)
        self._pruned_filter_inserts += 1

    def _bloom_has_locked(self, token: bytes) -> bool:
        bits = self._bloom_bits(token) if self._pruned_filters else ()
        return any(all(part[bit >> 3] >> (bit & 7) & 1 for bit in bits) for part in self._pruned_filters)

    def _trim_pruned_locked(self) -> None:
        """Past the cap, move the runs pruned first to the filters: as id and start (*: unknown), and as id alone (?)."""
        if len(self._pruned) <= _MAX_PRUNED_IDS:
            return
        for rid in list(self._pruned)[:-_MAX_PRUNED_IDS]:
            start = self._pruned.pop(rid)
            self._pruned_has_undated = self._pruned_has_undated or start is None
            for mark in ("?", "*" if start is None else repr(start + 0.0)):  # + 0.0 makes -0.0 the 0.0 it equals
                self._bloom_add_locked(f"{rid}\0{mark}".encode("utf-8", "surrogatepass"))

    def _is_pruned_locked(self, run_id: str, state: str, start: float | None) -> bool:
        """Whether a record is of a pruned run. Another start time under the same id is a later launch."""
        if run_id in self._pruned:
            return start is None or self._pruned[run_id] in (None, start)
        if not self._pruned_filters or state == "running":  # a filter can be wrong, and must not hide a live run
            return False
        marks = ("?",) if start is None else (repr(start + 0.0), "*") if self._pruned_has_undated else (repr(start + 0.0),)
        return any(self._bloom_has_locked(f"{run_id}\0{mark}".encode("utf-8", "surrogatepass")) for mark in marks)

    def _sync_batch(self, records: list[Any]) -> None:
        """Sync records, and prune once after the last, when the outermost batch is over."""
        with self._nested("batch_depth"):
            for rec in records:
                if isinstance(rec, Mapping):
                    self.sync_run_record(rec)
        self._prune_evicted_terminal()

    # -- inbound daemon observation & registry hydration ------------------------------------------
    def hydrate_from_registry(self) -> None:
        if self._registry is None:
            return
        try:
            records = self._list_observed_runs(full=False)
        except Exception:  # noqa: BLE001 - unreadable registry never blocks startup
            log.debug("sessions bridge could not read initial control registry", exc_info=True)
            return
        # Oldest first: past the store's cap, the sessions kept are the latest ones.
        records.sort(key=lambda rec: _started_at(rec) or 0.0)
        self._sync_batch(records)

    def refresh_from_registry(self, hint: str | None = None, *, include_descendants: bool = True,
                              thread_id: str | None = None) -> None:
        if self._registry is None:
            return
        try:
            hint, thread_id = (value if type(value) is str and value else None for value in (hint, thread_id))
            primary = hint or thread_id
            if primary is not None:
                rec = self._read_observed_run(primary, full=False)
                if isinstance(rec, Mapping):
                    self.sync_run_record(rec)
                store = self.orchestrator.store
                root_sid, extra_ids = store.ancestor_lineage(hint, thread_id=thread_id)
                if thread_id is not None and thread_id != primary:
                    extra_ids.append(thread_id)
                with self._lock:
                    for key in filter(None, (primary, thread_id, root_sid)):
                        extra_ids.extend(self._session_runs.get(key, ()))
                        owner = self._managed_runs.get(key)
                        if owner is not None and owner[0] in ("session", "session_turn"):
                            extra_ids.extend(self._session_runs.get(owner[1], ()))
                ses = ((store.get_session(root_sid) if root_sid else None)
                       or store.get_session(primary) or store.get_session_by_thread(primary))
                if ses is not None:
                    with self._lock:
                        extra_ids.extend(self._session_runs.get(ses.session_id, ()))
                    if include_descendants:
                        active = store.descendant_subagents(ses.thread_id, active_only=True)
                        extra_ids.extend(desc.child_run_id for desc in active if desc.child_run_id)
                for rid in dict.fromkeys(extra_ids):
                    if rid != primary:
                        found = self._read_observed_run(rid, full=False)
                        if isinstance(found, Mapping):
                            self.sync_run_record(found)
                return
            records = self._list_observed_runs(full=False)
        except Exception:  # noqa: BLE001 - read-only refresh stays non-throwing
            return
        self._sync_batch(records)

    def on_run_event(self, method: str, params: Any, answer: Any) -> None:
        if not isinstance(answer, Mapping):
            return
        if method in ("run.start", "run.stop") and getattr(self._tls, "internal_" + method[4:], 0):
            return
        prompt = _bounded_prompt(params.get("prompt")) if method == "run.start" and isinstance(params, Mapping) else None
        allow_reset = method == "run.start" and answer.get("code") == "started"
        run = answer.get("run")
        if isinstance(run, Mapping):
            self.sync_run_record(run, initial_prompt=prompt, allow_reset=allow_reset, live=method == "run.start")
        if isinstance(answer.get("runs"), list):
            self._sync_batch(answer["runs"])
        if method == "run.stop":
            run_id = answer.get("run_id") or (params.get("run_id") if isinstance(params, Mapping) else None)
            if type(run_id) is str and run_id and answer.get("code") in ("stopped", "ended", "pending"):
                self._apply_stop_code(run_id, answer["code"])

    def _normalize_result_payload(self, payload: Any) -> Any:
        if not isinstance(payload, Mapping):
            return payload
        from recursion_core.daemon.control_adapter import _frame_scalar, _status_result
        return _status_result(_frame_scalar(dict(payload)))

    def _run_daemon_is_terminal(self, run_id: str) -> bool:
        row_fn = getattr(self._control, "_row", None)
        with contextlib.suppress(Exception):  # unreadable daemon state defers to refresh
            return callable(row_fn) and getattr(row_fn(run_id), "state", None) in ("terminated", "lost_reboot")
        return False

    def _build_result_run_view(self, run_id: str, payload: Any, *, normalized: bool = False) -> dict[str, Any]:
        run_view: dict[str, Any] = {
            "run_id": run_id, "state": "ended", "observed": {"state": "terminated"},
            "result": payload if normalized else self._normalize_result_payload(payload)}
        out_reader = getattr(self._control, "_output", None)
        with contextlib.suppress(Exception):  # best-effort output capture
            out_val = out_reader(run_id, live=False) if callable(out_reader) else None
            if out_val is not None:
                run_view["output"] = out_val
        return run_view

    def on_run_result(self, run_id: Any, result: Any) -> None:
        if type(run_id) is not str or not run_id:
            return
        with self._lock:
            entry = self._managed_runs.get(run_id)
            if entry is not None and (entry[0] != "subagent" or self._run_states.get(run_id) in ("stopped", "stop_pending")):
                return
        payload, normalized = (self._normalize_result_payload(result), True) if entry is None else (result, False)
        if entry is None:
            with self._lock:
                entry = self._managed_runs.get(run_id)
                if entry is None:
                    if len(self._early_results) >= _MAX_EARLY_RESULTS:
                        self._early_results.pop(next(iter(self._early_results)))
                    self._early_results[run_id] = payload
                    return
                if entry[0] != "subagent" or self._run_states.get(run_id) in ("stopped", "stop_pending"):
                    return
        target_id = entry[1]
        sub = self.orchestrator.store.get_subagent(target_id)
        if (sub is None or sub.target_engine not in _IN_PROCESS_SUBAGENT_ENGINES
                or sub.status in TERMINAL_SUBAGENT_STATUSES or sub.status == "stopping"
                or not self._run_daemon_is_terminal(run_id)):
            return
        if not normalized:
            payload = self._normalize_result_payload(result)
        with self._lock:
            if self._run_states.get(run_id) in ("stopped", "stop_pending"):
                return
            self._set_state_locked(run_id, _merge_run_state(self._run_states.get(run_id), "ended"))
        terminal, res_val, err_val = _subagent_outcome_for_run(self._build_result_run_view(run_id, payload, normalized=True))
        if terminal is not None:
            self.orchestrator.store.complete_subagent(
                target_id, status=terminal, result=res_val, error=err_val, allow_from_stopping=(terminal != "completed"))
        self._prune_evicted_terminal()

    def _apply_stop_code(self, run_id: str, code: str) -> None:
        with self._lock:
            entry = self._managed_runs.get(run_id)
            self._set_state_locked(run_id, code if code in ("stopped", "ended") else "stop_pending")
        self._prune_evicted_terminal()
        if entry is None:
            return
        kind, target_id, _tenant = entry
        if kind == "aborted_turn" and code in ("stopped", "ended"):
            self._clear_pending_aborted(target_id, run_id)
        elif kind == "subagent" and self.orchestrator.store.get_subagent(target_id) is not None:
            if code in ("stopped", "ended"):
                self.orchestrator.store.complete_subagent(target_id, status="stopped")
            elif code == "pending":
                self.orchestrator.store.mark_subagent_stopping(target_id)
        elif kind in ("session", "session_turn"):
            self._recompute_session_status(target_id)

    def sync_run_record(self, run: Mapping[str, Any], *, initial_prompt: str | None = None,
                        allow_reset: bool = False, live: bool = False) -> None:
        run_id, engine, store = run.get("run_id"), run.get("engine"), self.orchestrator.store
        if type(run_id) is not str or not run_id:
            return
        tenant, ckey, raw_state, start = _run_tenant(run), _run_client_key(run), _raw_run_state(run), _started_at(run)
        known_engine = type(engine) is str and engine in ENGINE_FAMILIES
        wanted = live or allow_reset or store.get_session(run_id) is not None
        with self._lock:
            entry, issued = self._managed_runs.get(run_id), self._issued_keys.get(ckey) if ckey is not None else None
            if entry is None and issued is None and not wanted and self._is_pruned_locked(run_id, raw_state, start):
                return  # the registry lists it for good, and it would come back here as a new session
            if entry is None and issued is not None and issued[2] == tenant:
                entry = self._managed_runs[run_id] = issued
                if entry[0] == "session_turn":
                    self._list_run_locked(entry[1], run_id)
            elif entry is not None and entry[2] != tenant:
                entry = None
            if entry is None and not known_engine and run_id not in self._run_states:
                return  # no session can be made of it, so nothing would ever prune it while it runs
            merged_state = raw_state if allow_reset else _merge_run_state(self._run_states.get(run_id), raw_state)
            self._set_state_locked(run_id, merged_state, start)
        if entry is not None:
            kind, target_id = entry[:2]
            if kind == "aborted_turn" and merged_state in _TERMINAL_DAEMON_STATES:
                self._clear_pending_aborted(target_id, run_id)
            elif kind == "subagent":
                self._sync_subagent_run(target_id, run)
            elif kind in ("session", "session_turn"):
                self._recompute_session_status(target_id, _observed={run_id: run})
            self._prune_evicted_terminal()
            return
        if not known_engine:
            return
        if store.get_session(run_id) is None:
            try:
                store.create_session(
                    engine=engine, tenant=tenant, session_id=run_id, thread_id=run_id, initial_prompt=initial_prompt)
            except SessionError:
                self._prune_evicted_terminal()
                return
        with self._lock:
            self._set_state_locked(run_id, self._run_states.get(run_id, merged_state), start)
            self._managed_runs[run_id] = ("session", run_id, tenant)
            self._early_results.pop(run_id, None)
            self._list_run_locked(run_id, run_id)
        self._recompute_session_status(run_id, _observed={run_id: run})

    def _recompute_session_status(self, session_id: str, *, _observed: Mapping[str, Mapping[str, Any]] | None = None) -> None:
        self._prune_evicted_terminal()
        with self._lock:
            if self._pending_turn_sessions.get(session_id, 0) > 0:
                return
            run_items = [(rid, self._run_states.get(rid)) for rid in self._session_runs.get(session_id, ())]
        ses = self.orchestrator.store.get_session(session_id)
        if ses is None:
            return
        states: set[str] = set()
        for rid, st in run_items:
            found: Mapping[str, Any] | None = _observed.get(rid) if _observed is not None else None
            if found is None and st not in _TERMINAL_DAEMON_STATES and self._registry is not None:
                found = self._try_read_run(rid)
            if found is not None:
                with self._lock:
                    st = _merge_run_state(self._run_states.get(rid), _merge_run_state(st, _raw_run_state(found)))
                    self._set_state_locked(rid, st, _started_at(found))
            if st is not None:
                states.add(st)
        if not states:
            return
        has_stop_pending, has_stopped = "stop_pending" in states, "stopped" in states
        has_active_subs = bool(self.orchestrator.store.descendant_subagents(ses.thread_id, active_only=True))
        if has_stop_pending:
            desired = "stopping"
        elif not _ACTIVE_DAEMON_STATES.isdisjoint(states):
            desired = "stopping" if ses.status == "stopping" else "active"
        elif has_active_subs:
            desired = "stopping" if (has_stopped or ses.status == "stopping") else "active"
        elif has_stopped or ses.status in ("stopping", "stopped"):
            desired = "stopped"
        else:
            desired = "ended"
        if ses.status != desired and not (ses.status == "stopped" and desired == "active"):
            with contextlib.suppress(SessionError):  # evicted since it was read
                self.orchestrator.store.mark_session_status(session_id, desired)

    def _sync_subagent_run(self, subagent_id: str, run: Mapping[str, Any]) -> None:
        sub = self.orchestrator.store.get_subagent(subagent_id)
        if sub is None or sub.status in TERMINAL_SUBAGENT_STATUSES:
            return
        terminal, result, error = _subagent_outcome_for_run(run)
        if terminal is None:
            return
        if terminal == "failed" and error == "result_publish_failed":
            self.orchestrator.store.complete_subagent(subagent_id, status="failed", error=error, allow_from_stopping=True)
            return
        # Let RouteStarter finish committing result.json before enriching a partial run.
        rid = run.get("run_id")
        if (run.get("output") is None or run.get("result") is None) and type(rid) is str and self._registry is not None:
            if terminal == "completed" and run.get("result") is None and self._run_starter_active(rid):
                return
            full_run = self._try_read_run(rid, full=True)
            if full_run is not None:
                run = full_run
                outcome = _subagent_outcome_for_run(run)
                terminal, result, error = outcome if outcome[0] is not None else (terminal, result, error)
        if terminal == "completed" and run.get("result") is None and type(rid) is str and self._run_starter_active(rid):
            return
        self.orchestrator.store.complete_subagent(subagent_id, status=terminal, result=result, error=error,
                                                  allow_from_stopping=(terminal != "completed"), stop_if_stopping=True)
