"""Live daemon-to-sessions bridge connecting DaemonControl and SessionStore.

Hydrates pre-existing runs from the daemon control registry, observes live
run.start / run.status / run.stop / run.list calls on DaemonControl, and wires
CrossFamilyOrchestrator turn launches, cross-family subagent launches, and
cascading Stops back through DaemonControl's real run.start and run.stop paths.
"""

from __future__ import annotations

import contextlib
import copy
import os
import threading
import uuid
from collections.abc import Callable, Mapping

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
    if type(state) is str and state in _FAILED_DAEMON_STATES:
        return "failed", run.get("result"), f"daemon_state:{state}"
    observed = run.get("observed")
    obs_state = observed.get("state") if isinstance(observed, Mapping) else None
    obs_detail = observed.get("detail") if isinstance(observed, Mapping) else None
    if obs_detail == "result_publish_failed":
        return "failed", None, "result_publish_failed"
    if state == "ended" or obs_state == "terminated":
        result = run.get("result")
        output = run.get("output")
        if isinstance(result, Mapping):
            payload = dict(result)
            if output is not None and "output" not in payload:
                payload["output"] = copy.deepcopy(output)
            if result.get("status") == "error":
                code = result.get("code")
                detail = code if type(code) is str and code else "error"
                return "failed", payload, f"engine_error:{detail}"
            return "completed", payload, None
        if output is not None:
            return "completed", {"output": copy.deepcopy(output)}, None
        return "completed", result, None
    if obs_state == "lost_reboot":
        return "failed", run.get("result"), "daemon_state:lost_reboot"
    return None, None, None


def _bounded_prompt(value: object) -> str | None:
    try:
        return value if type(value) is str and value and len(value.encode("utf-8")) <= MAX_MESSAGE_BYTES else None
    except UnicodeEncodeError:
        return None


def _run_client_key(run: Mapping[str, Any]) -> str | None:
    start_key = run.get("start_key")
    if not isinstance(start_key, Mapping):
        return None
    ckey = start_key.get("client_key")
    return ckey if type(ckey) is str and ckey else None


def _run_tenant(run: Mapping[str, Any]) -> str:
    tenant = run.get("tenant")
    return tenant if type(tenant) is str and tenant else "default"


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
        self._attached = False
        self._result_owner = None

    def attach(self) -> None:
        with self._lifecycle_lock, contextlib.ExitStack() as rollback:
            if self._attached:
                return
            rollback.callback(self.detach)
            self._attached = True
            self.hydrate_from_registry()
            if not self._attached:  # detached from inside hydration, on this thread
                return
            if self._control is not None:
                self.orchestrator.set_starter(self.start_subagent_run)
                self.orchestrator.set_turn_starter(self.start_turn_run)
                self.orchestrator.set_stopper(self.stop_subagent_run)
                self.orchestrator.set_session_stopper(self.stop_session_runs)
                adder = getattr(self._control, "add_run_observer", None)
                if callable(adder):
                    adder(self.on_run_event)
                starter = getattr(self._control, "starter", None)
                add_res = getattr(starter, "add_result_observer", None)
                if callable(add_res):
                    self._result_owner = starter
                    add_res(self.on_run_result)
            if self._registry is not None:
                self.orchestrator.set_refresh_hook(self.refresh_from_registry)
            rollback.pop_all()

    def detach(self) -> None:
        with self._lifecycle_lock:
            if not self._attached:
                return
            self._attached = False
            # First: removing an observer calls into the daemon, which can attach a later bridge from there.
            self.orchestrator.set_starter(None)
            self.orchestrator.set_turn_starter(None)
            self.orchestrator.set_stopper(None)
            self.orchestrator.set_session_stopper(None)
            self.orchestrator.set_refresh_hook(None)
            starter, self._result_owner = self._result_owner, None
            try:
                self._remove_observer(starter, "remove_result_observer", self.on_run_result)
            finally:
                try:
                    self._remove_observer(self._control, "remove_run_observer", self.on_run_event)
                finally:
                    with self._lock:
                        self._early_results.clear()

    @staticmethod
    def _remove_observer(owner, name, observer):
        try:
            remover = getattr(owner, name, None)
            if callable(remover):
                remover(observer)
        except Exception:  # noqa: BLE001 - teardown stays non-throwing
            log.exception("failed to detach daemon observer: %s", name)

    def _is_internal_start(self) -> bool:
        return getattr(self._tls, "internal_start", 0) > 0

    def _is_internal_stop(self) -> bool:
        return getattr(self._tls, "internal_stop", 0) > 0

    def _call_run_start(
        self, *, tenant: str, engine: str, prompt: str, client_key: str,
        owner: tuple[str, str, str],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"tenant": tenant, "engine": engine, "prompt": prompt, "client_key": client_key}
        depth = getattr(self._tls, "internal_start", 0)
        try:
            with self._lock:
                self._issued_keys[client_key] = owner
            self._tls.internal_start = depth + 1
            ephemeral = getattr(self._registry, "ephemeral_in_process_commit", None)
            with ephemeral() if owner[0] == "subagent" and callable(ephemeral) else contextlib.nullcontext():
                answer = self._control.call("run.start", params)
            return self._track_start(answer, engine, owner)
        finally:
            self._tls.internal_start = depth
            with self._lock:
                self._issued_keys.pop(client_key, None)

    def _track_start(self, answer: Any, engine: str, owner: tuple[str, str, str]) -> dict[str, Any]:
        result = answer if isinstance(answer, Mapping) else {"code": "start_failed", "detail": "invalid_answer"}
        run = result.get("run") if isinstance(result.get("run"), Mapping) else None
        run_id = _extract_run_id(result)
        code = result.get("code")
        stop_info = result.get("stop") if isinstance(result.get("stop"), Mapping) else None
        early_result: Any = None
        has_early = False
        is_inproc_sub = owner[0] == "subagent" and engine in _IN_PROCESS_SUBAGENT_ENGINES
        with self._lock:
            if run_id is not None and run_id in self._early_results:
                popped = self._early_results.pop(run_id)
                if is_inproc_sub and code in ("started", "start_unconfirmed"):
                    early_result = popped
                    has_early = True
            if run_id is not None and code in ("started", "start_unconfirmed"):
                self._managed_runs[run_id] = owner
                if stop_info is not None and stop_info.get("code") == "stopped":
                    self._run_states[run_id] = "stopped"
                elif stop_info is not None and stop_info.get("code") == "pending":
                    self._run_states[run_id] = "stop_pending"
                else:
                    candidate = _raw_run_state(run) if run is not None else "starting"
                    self._run_states[run_id] = _merge_run_state(self._run_states.get(run_id), candidate)
                if owner[0] == "session_turn":
                    runs = self._session_runs.setdefault(owner[1], [])
                    if run_id not in runs:
                        runs.append(run_id)
        out = dict(result)
        if has_early and run_id is not None and (stop_info is None or stop_info.get("code") not in ("stopped", "pending")):
            if self._run_daemon_is_terminal(run_id):
                with self._lock:
                    if self._run_states.get(run_id) not in ("stopped", "stop_pending"):
                        self._run_states[run_id] = _merge_run_state(self._run_states.get(run_id), "ended")
                        out["_early_result"] = early_result
        return out

    def _call_run_stop(self, run_id: str) -> Mapping[str, Any]:
        depth = getattr(self._tls, "internal_stop", 0)
        self._tls.internal_stop = depth + 1
        try:
            answer = self._control.call("run.stop", {"run_id": run_id})
        finally:
            self._tls.internal_stop = depth
        return answer if isinstance(answer, Mapping) else {"code": "pending"}

    # -- outbound callbacks wired into CrossFamilyOrchestrator ------------------------------------
    def _run_starter_active(self, run_id: str) -> bool:
        starter = getattr(self._control, "starter", None) if self._control is not None else None
        active_fn = getattr(starter, "active", None)
        if not callable(active_fn):
            return False
        try:
            return active_fn(run_id) is True
        except Exception:  # noqa: BLE001 - fail-open so broken starter hooks cannot stall completion
            return False

    def start_subagent_run(self, launch_payload: dict[str, Any]) -> dict[str, Any]:
        root_tid = launch_payload.get("root_thread_id")
        ses = self.orchestrator.store.get_session_by_thread(root_tid) if type(root_tid) is str else None
        tenant = ses.tenant if ses is not None and ses.tenant else "default"
        sub_id = launch_payload["subagent_id"]
        client_key = f"bridge:{self._nonce}:subagent:{sub_id}"
        answer = self._call_run_start(
            tenant=tenant, engine=launch_payload["target_engine"], prompt=launch_payload["prompt"],
            client_key=client_key, owner=("subagent", sub_id, tenant),
        )
        code = answer.get("code")
        run = answer.get("run") if isinstance(answer.get("run"), Mapping) else None
        child_run_id = _extract_run_id(answer)
        if code not in ("started", "start_unconfirmed") or child_run_id is None:
            detail = code if type(code) is str and code else "unknown"
            return {"start_failed": True, "detail": f"daemon_start:{detail}"}
        stop_info = answer.get("stop") if isinstance(answer.get("stop"), Mapping) else None
        if stop_info is not None and stop_info.get("code") == "stopped":
            return {"run_id": child_run_id, "status": "stopped"}
        if "_early_result" in answer and self._run_daemon_is_terminal(child_run_id):
            synthetic = self._build_result_run_view(child_run_id, answer["_early_result"], normalized=True)
            terminal, res_val, err_val = _subagent_outcome_for_run(synthetic)
            if terminal is not None:
                return {"run_id": child_run_id, "status": terminal, "result": res_val, "error": err_val}
        if run is not None:
            terminal, result, error = _subagent_outcome_for_run(run)
            if terminal is not None and not (
                terminal == "completed" and run.get("result") is None and self._run_starter_active(child_run_id)
            ):
                return {"run_id": child_run_id, "status": terminal, "result": result, "error": error}
        if code == "start_unconfirmed":
            detail = answer.get("detail")
            return {"run_id": child_run_id, "status": "pending", "unconfirmed": True,
                    "detail": detail if type(detail) is str and detail else "start_unconfirmed"}
        return {"run_id": child_run_id, "status": "running"}

    def _release_pending_turn(self, session_id: str) -> None:
        with self._lock:
            rem = self._pending_turn_sessions.get(session_id, 0) - 1
            if rem > 0:
                self._pending_turn_sessions[session_id] = rem
            else:
                self._pending_turn_sessions.pop(session_id, None)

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
            ans = self._call_run_stop(run_id)
            code = ans.get("code") if isinstance(ans, Mapping) else None
            confirmed = code in ("stopped", "ended", "run_unknown")
            with self._lock:
                self._run_states[run_id] = "stopped" if code == "stopped" else ("ended" if confirmed else "stop_pending")
        finally:
            with self._lock:
                runs = self._session_runs.get(session_id)
                if runs is not None and run_id in runs:
                    runs.remove(run_id)
                prev = self._managed_runs.get(run_id)
                tenant = prev[2] if prev is not None else "default"
                self._managed_runs[run_id] = ("aborted_turn", session_id, tenant)
                if not confirmed:
                    aborted = self._pending_aborted_runs.setdefault(session_id, [])
                    if run_id not in aborted:
                        aborted.append(run_id)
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
                client_key=client_key, owner=("session_turn", session_id, tenant),
            )
        except BaseException:
            self._release_pending_turn(session_id)
            raise
        code = answer.get("code")
        run = answer.get("run") if isinstance(answer.get("run"), Mapping) else None
        run_id = _extract_run_id(answer)
        if code not in ("started", "start_unconfirmed") or run_id is None:
            self._release_pending_turn(session_id)
            detail = code if type(code) is str and code else "unknown"
            return {"code": "start_failed", "detail": f"daemon_start:{detail}"}
        done_flag = False

        def commit() -> None:
            nonlocal done_flag
            if done_flag:
                return
            done_flag = True
            self._release_pending_turn(session_id)
            self._recompute_session_status(session_id)

        def abort() -> None:
            nonlocal done_flag
            if done_flag:
                return
            done_flag = True
            self._abort_turn_run(session_id, run_id)

        out: dict[str, Any] = {
            "code": "start_unconfirmed" if code == "start_unconfirmed" else "ok",
            "run_id": run_id, "run": dict(run) if run is not None else {"run_id": run_id, "state": "starting"},
            "commit": commit, "abort": abort,
        }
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
        if self._control is not None:
            observer = getattr(self._control, "observe_run", None)
            if callable(observer):
                try:
                    enriched = observer(record, full=full)
                except Exception:  # noqa: BLE001 - observation errors never break reads
                    enriched = None
                if isinstance(enriched, Mapping):
                    return dict(enriched)
            internal = getattr(self._control, "_observe", None)
            if callable(internal):
                copy_rec = dict(record)
                try:
                    internal(copy_rec, full=full)
                except Exception:  # noqa: BLE001 - observation errors never break reads
                    pass
                return copy_rec
        return dict(record)

    def _read_observed_run(self, run_id: str, *, full: bool = True) -> dict[str, Any] | None:
        if self._registry is None:
            return None
        rec = self._registry.get(run_id)
        if not isinstance(rec, Mapping):
            return None
        return self._observe_record(rec, full=full)

    def _list_observed_runs(self, *, full: bool = True) -> list[dict[str, Any]]:
        if self._registry is None:
            return []
        records = self._registry.list()
        if not isinstance(records, list):
            return []
        return [self._observe_record(rec, full=full) for rec in records if isinstance(rec, Mapping)]

    def _run_is_terminal(self, run_id: str) -> bool:
        if self._registry is not None:
            try:
                rec = self._read_observed_run(run_id, full=False)
            except Exception:  # noqa: BLE001 - fall back to cached state
                rec = None
            if isinstance(rec, Mapping):
                observed_state = _raw_run_state(rec)
                with self._lock:
                    st = _merge_run_state(self._run_states.get(run_id), observed_state)
                    self._run_states[run_id] = st
                return st in _TERMINAL_DAEMON_STATES
        with self._lock:
            return self._run_states.get(run_id) in _TERMINAL_DAEMON_STATES

    def session_run_ids(self, sid: str) -> list[str]:
        with self._lock:
            return list(dict.fromkeys((*self._session_runs.get(sid, ()), *self._pending_aborted_runs.get(sid, ()))))

    def stop_session_runs(
        self, session: SessionRecord, *, owns: Callable[[str], bool] = lambda _run_id: True,
    ) -> Mapping[str, Any]:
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
            if code == "stopped":
                with self._lock:
                    self._run_states[run_id] = "stopped"
                self._clear_pending_aborted(sid, run_id)
                stopped.append(run_id)
            elif code in ("ended", "run_unknown"):
                with self._lock:
                    self._run_states[run_id] = "ended"
                self._clear_pending_aborted(sid, run_id)
            else:
                with self._lock:
                    self._run_states[run_id] = "stop_pending"
                pending.append(run_id)
        if pending:
            return {"code": "pending", "pending_runs": pending, "stopped_runs": stopped}
        return {"code": "stopped" if stopped else "ended", "stopped_runs": stopped}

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
        records.sort(key=lambda rec: rec["started_at"] if isinstance(rec.get("started_at"), (int, float)) else 0.0)
        for rec in records:
            self.sync_run_record(rec)

    def refresh_from_registry(
        self,
        hint: str | None = None,
        *,
        include_descendants: bool = True,
        thread_id: str | None = None,
    ) -> None:
        if self._registry is None:
            return
        try:
            has_hint = type(hint) is str and bool(hint)
            has_tid = type(thread_id) is str and bool(thread_id)
            if has_hint or has_tid:
                primary = hint if has_hint else thread_id
                assert primary is not None
                rec = self._read_observed_run(primary, full=False)
                if isinstance(rec, Mapping):
                    self.sync_run_record(rec)
                root_sid, lineage_ids = self.orchestrator.store.ancestor_lineage(
                    hint if has_hint else None,
                    thread_id=thread_id if has_tid else None,
                )
                extra_ids: list[str] = list(lineage_ids)
                if has_tid and thread_id != primary:
                    extra_ids.append(thread_id)
                with self._lock:
                    for key in (primary, thread_id if has_tid else None, root_sid):
                        if key is None:
                            continue
                        extra_ids.extend(self._session_runs.get(key, ()))
                        owner = self._managed_runs.get(key)
                        if owner is not None and owner[0] in ("session", "session_turn"):
                            extra_ids.extend(self._session_runs.get(owner[1], ()))
                ses = (
                    (self.orchestrator.store.get_session(root_sid) if root_sid else None)
                    or self.orchestrator.store.get_session(primary)
                    or self.orchestrator.store.get_session_by_thread(primary)
                )
                if ses is not None:
                    with self._lock:
                        extra_ids.extend(self._session_runs.get(ses.session_id, ()))
                    if include_descendants:
                        for desc in self.orchestrator.store.descendant_subagents(ses.thread_id, active_only=True):
                            if desc.child_run_id:
                                extra_ids.append(desc.child_run_id)
                seen = {primary}
                for rid in extra_ids:
                    if rid not in seen:
                        seen.add(rid)
                        found = self._read_observed_run(rid, full=False)
                        if isinstance(found, Mapping):
                            self.sync_run_record(found)
                return
            records = self._list_observed_runs(full=False)
        except Exception:  # noqa: BLE001 - read-only refresh stays non-throwing
            return
        for rec in records:
            self.sync_run_record(rec)

    def on_run_event(self, method: str, params: Any, answer: Any) -> None:
        if not isinstance(answer, Mapping):
            return
        if method == "run.start" and self._is_internal_start():
            return
        if method == "run.stop" and self._is_internal_stop():
            return
        prompt = _bounded_prompt(params.get("prompt")) if method == "run.start" and isinstance(params, Mapping) else None
        allow_reset = method == "run.start" and answer.get("code") == "started"
        run = answer.get("run")
        if isinstance(run, Mapping):
            self.sync_run_record(run, initial_prompt=prompt, allow_reset=allow_reset)
        runs = answer.get("runs")
        if isinstance(runs, list):
            for item in runs:
                if isinstance(item, Mapping):
                    self.sync_run_record(item)
        if method == "run.stop":
            run_id = answer.get("run_id") or (params.get("run_id") if isinstance(params, Mapping) else None)
            code = answer.get("code")
            if type(run_id) is str and run_id and code in ("stopped", "ended", "pending"):
                self._apply_stop_code(run_id, code)

    def _normalize_result_payload(self, payload: Any) -> Any:
        if not isinstance(payload, Mapping):
            return payload
        from recursion_core.daemon.control_adapter import _frame_scalar, _status_result
        return _status_result(_frame_scalar(dict(payload)))

    def _run_daemon_is_terminal(self, run_id: str) -> bool:
        row_fn = getattr(self._control, "_row", None) if self._control is not None else None
        if not callable(row_fn):
            return False
        try:
            row = row_fn(run_id)
        except Exception:  # noqa: BLE001 - unreadable daemon state defers to refresh
            return False
        return row is not None and row is not False and getattr(row, "state", None) in ("terminated", "lost_reboot")

    def _build_result_run_view(self, run_id: str, payload: Any, *, normalized: bool = False) -> dict[str, Any]:
        run_view: dict[str, Any] = {
            "run_id": run_id, "state": "ended", "observed": {"state": "terminated"},
            "result": payload if normalized else self._normalize_result_payload(payload),
        }
        out_reader = getattr(self._control, "_output", None) if self._control is not None else None
        if callable(out_reader):
            try:
                out_val = out_reader(run_id, live=False)
            except Exception:  # noqa: BLE001 - best-effort output capture
                out_val = None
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
            payload = copy.deepcopy(payload)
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
            self._run_states[run_id] = _merge_run_state(self._run_states.get(run_id), "ended")
        terminal, res_val, err_val = _subagent_outcome_for_run(self._build_result_run_view(run_id, payload, normalized=True))
        if terminal is not None:
            self.orchestrator.store.complete_subagent(
                target_id, status=terminal, result=res_val, error=err_val, allow_from_stopping=(terminal != "completed"),
            )

    def _apply_stop_code(self, run_id: str, code: str) -> None:
        with self._lock:
            entry = self._managed_runs.get(run_id)
            self._run_states[run_id] = "stopped" if code == "stopped" else ("ended" if code == "ended" else "stop_pending")
        if entry is None:
            return
        kind, target_id, _tenant = entry
        if kind == "aborted_turn":
            if code in ("stopped", "ended"):
                self._clear_pending_aborted(target_id, run_id)
            return
        if kind == "subagent" and self.orchestrator.store.get_subagent(target_id) is not None:
            if code in ("stopped", "ended"):
                self.orchestrator.store.complete_subagent(target_id, status="stopped")
            elif code == "pending":
                self.orchestrator.store.mark_subagent_stopping(target_id)
            return
        if kind in ("session", "session_turn"):
            self._recompute_session_status(target_id)

    def sync_run_record(
        self, run: Mapping[str, Any], *, initial_prompt: str | None = None, allow_reset: bool = False,
    ) -> None:
        run_id = run.get("run_id")
        if type(run_id) is not str or not run_id:
            return
        tenant, ckey, raw_state = _run_tenant(run), _run_client_key(run), _raw_run_state(run)
        with self._lock:
            entry = self._managed_runs.get(run_id)
            if entry is not None and entry[2] != tenant:
                return
            merged_state = raw_state if allow_reset else _merge_run_state(self._run_states.get(run_id), raw_state)
            self._run_states[run_id] = merged_state
            if entry is None and ckey is not None:
                issued = self._issued_keys.get(ckey)
                if issued is not None and issued[2] == tenant:
                    entry = issued
                    self._managed_runs[run_id] = entry
                    if entry[0] == "session_turn":
                        runs = self._session_runs.setdefault(entry[1], [])
                        if run_id not in runs:
                            runs.append(run_id)
        if entry is not None:
            kind, target_id, _owner_tenant = entry
            if kind == "aborted_turn":
                if merged_state in _TERMINAL_DAEMON_STATES:
                    self._clear_pending_aborted(target_id, run_id)
                return
            if kind == "subagent":
                self._sync_subagent_run(target_id, run)
            elif kind in ("session", "session_turn"):
                self._recompute_session_status(target_id, _observed={run_id: run})
            return
        engine = run.get("engine")
        if type(engine) is not str or engine not in ENGINE_FAMILIES:
            return
        existing = self.orchestrator.store.get_session(run_id)
        if existing is None:
            try:
                self.orchestrator.store.create_session(
                    engine=engine, tenant=tenant, session_id=run_id, thread_id=run_id, initial_prompt=initial_prompt,
                )
            except SessionError:
                return
        with self._lock:
            self._managed_runs[run_id] = ("session", run_id, tenant)
            self._early_results.pop(run_id, None)
            runs = self._session_runs.setdefault(run_id, [])
            if run_id not in runs:
                runs.append(run_id)
        self._recompute_session_status(run_id, _observed={run_id: run})

    def _recompute_session_status(
        self, session_id: str, *, _observed: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> None:
        with self._lock:
            if self._pending_turn_sessions.get(session_id, 0) > 0:
                return
            run_items = [(rid, self._run_states.get(rid)) for rid in self._session_runs.get(session_id, ())]
        ses = self.orchestrator.store.get_session(session_id)
        if ses is None:
            return
        states: list[str] = []
        for rid, st in run_items:
            found: Mapping[str, Any] | None = _observed.get(rid) if _observed is not None else None
            if found is None and self._registry is not None:
                try:
                    found = self._read_observed_run(rid, full=False)
                except Exception:  # noqa: BLE001 - fall back to cached state
                    found = None
            if isinstance(found, Mapping):
                merged = _merge_run_state(st, _raw_run_state(found))
                with self._lock:
                    merged = _merge_run_state(self._run_states.get(rid), merged)
                    self._run_states[rid] = merged
                st = merged
            if st is not None:
                states.append(st)
        if not states:
            return
        has_active_run = any(st in _ACTIVE_DAEMON_STATES for st in states)
        has_stop_pending = any(st == "stop_pending" for st in states)
        has_stopped = any(st == "stopped" for st in states)
        has_active_subs = bool(self.orchestrator.store.descendant_subagents(ses.thread_id, active_only=True))
        if has_stop_pending:
            desired = "stopping"
        elif has_active_run or has_active_subs:
            desired = "stopping" if ses.status == "stopping" or (has_stopped and not has_active_run) else "active"
        else:
            desired = "stopped" if has_stopped or ses.status in ("stopping", "stopped") else "ended"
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
            try:
                full_run = self._read_observed_run(rid, full=True)
            except Exception:  # noqa: BLE001 - best-effort enrichment
                full_run = None
            if isinstance(full_run, Mapping):
                run = full_run
                full_term, full_res, full_err = _subagent_outcome_for_run(run)
                if full_term is not None:
                    terminal, result, error = full_term, full_res, full_err
        if terminal == "completed" and run.get("result") is None and type(rid) is str and self._run_starter_active(rid):
            return
        self.orchestrator.store.complete_subagent(
            subagent_id, status=terminal, result=result, error=error,
            allow_from_stopping=(terminal != "completed"), stop_if_stopping=True,
        )
