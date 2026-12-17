"""Live daemon-to-sessions bridge connecting DaemonControl and SessionStore.

Hydrates pre-existing runs from the daemon control registry, observes live
run.start / run.status / run.stop / run.list calls on DaemonControl, and wires
CrossFamilyOrchestrator turn launches, cross-family subagent launches, and
cascading Stops back through DaemonControl's real run.start and run.stop paths.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Mapping
from typing import Any

from recursion_core.sessions.store import (
    ENGINE_FAMILIES,
    MAX_MESSAGE_BYTES,
    TERMINAL_SESSION_STATUSES,
    TERMINAL_SUBAGENT_STATUSES,
    SessionError,
    SessionRecord,
    SubagentRecord,
)
from recursion_core.sessions.subagents import CrossFamilyOrchestrator

log = logging.getLogger(__name__)

_ACTIVE_DAEMON_STATES = frozenset({"starting", "running"})
_FAILED_DAEMON_STATES = frozenset({"start_failed", "failed", "lost_reboot"})
_SUBAGENT_KEY_PREFIX = "subagent:"
_TURN_KEY_PREFIX = "session_turn:"


def _session_status_for_run(run: Mapping[str, Any]) -> str:
    state = run.get("state")
    if state in _ACTIVE_DAEMON_STATES:
        return "active"
    if state == "stop_pending":
        return "stopping"
    if state == "stopped":
        return "stopped"
    if state == "ended" or state in _FAILED_DAEMON_STATES:
        return "ended"
    observed = run.get("observed")
    if isinstance(observed, Mapping) and observed.get("state") in ("terminated", "lost_reboot"):
        return "ended"
    return "active"


def _subagent_outcome_for_run(run: Mapping[str, Any]) -> tuple[str | None, Any, str | None]:
    state = run.get("state")
    if state == "stopped":
        return "stopped", None, None
    if state in _FAILED_DAEMON_STATES:
        return "failed", run.get("result"), f"daemon_state:{state}"
    observed = run.get("observed")
    obs_state = observed.get("state") if isinstance(observed, Mapping) else None
    if state == "ended" or obs_state == "terminated":
        result = run.get("result")
        if isinstance(result, Mapping) and result.get("status") == "error":
            code = result.get("code")
            detail = code if type(code) is str and code else "error"
            return "failed", dict(result), f"engine_error:{detail}"
        return "completed", result, None
    if obs_state == "lost_reboot":
        return "failed", run.get("result"), "daemon_state:lost_reboot"
    return None, None, None


def _bounded_prompt(value: object) -> str | None:
    if type(value) is not str or not value:
        return None
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value if len(encoded) <= MAX_MESSAGE_BYTES else None


def _run_client_key(run: Mapping[str, Any]) -> str | None:
    start_key = run.get("start_key")
    if not isinstance(start_key, Mapping):
        return None
    ckey = start_key.get("client_key")
    return ckey if type(ckey) is str and ckey else None


def _parse_tagged_key(ckey: str) -> tuple[str, str] | None:
    if ckey.startswith(_SUBAGENT_KEY_PREFIX):
        sub_id = ckey[len(_SUBAGENT_KEY_PREFIX) :]
        return ("subagent", sub_id) if sub_id else None
    if ckey.startswith(_TURN_KEY_PREFIX):
        rest = ckey[len(_TURN_KEY_PREFIX) :]
        session_id, sep, _ = rest.partition(":")
        return ("session_turn", session_id) if sep and session_id else None
    return None


class DaemonSessionsBridge:
    """Thread-safe lifecycle bridge between DaemonControl and CrossFamilyOrchestrator."""

    def __init__(
        self,
        orchestrator: CrossFamilyOrchestrator,
        *,
        control: Any = None,
        control_registry: Any = None,
    ) -> None:
        self.orchestrator = orchestrator
        self._control = control
        self._registry = control_registry if control_registry is not None else getattr(control, "registry", None)
        self._lock = threading.RLock()
        self._tls = threading.local()
        # run_id -> ("session", session_id) | ("session_turn", session_id) | ("subagent", subagent_id)
        self._managed_runs: dict[str, tuple[str, str]] = {}
        self._pending_keys: dict[str, tuple[str, str]] = {}
        self._session_runs: dict[str, list[str]] = {}
        self._attached = False

    def attach(self) -> None:
        with self._lock:
            if self._attached:
                return
            self._attached = True
        self.hydrate_from_registry()
        if self._control is not None:
            self.orchestrator.set_starter(self.start_subagent_run)
            self.orchestrator.set_turn_starter(self.start_turn_run)
            self.orchestrator.set_stopper(self.stop_subagent_run)
            self.orchestrator.set_session_stopper(self.stop_session_runs)
            adder = getattr(self._control, "add_run_observer", None)
            if callable(adder):
                adder(self.on_run_event)
        if self._registry is not None:
            self.orchestrator.set_refresh_hook(self.refresh_from_registry)

    def detach(self) -> None:
        with self._lock:
            if not self._attached:
                return
            self._attached = False
        if self._control is not None:
            remover = getattr(self._control, "remove_run_observer", None)
            if callable(remover):
                try:
                    remover(self.on_run_event)
                except Exception:  # noqa: BLE001 - teardown stays non-throwing
                    log.exception("failed to detach daemon run observer")
        self.orchestrator.set_starter(None)
        self.orchestrator.set_turn_starter(None)
        self.orchestrator.set_stopper(None)
        self.orchestrator.set_session_stopper(None)
        self.orchestrator.set_refresh_hook(None)

    def _is_internal_start(self) -> bool:
        return getattr(self._tls, "internal_start", 0) > 0

    def _is_internal_stop(self) -> bool:
        return getattr(self._tls, "internal_stop", 0) > 0

    def _call_run_start(
        self, *, tenant: str, engine: str, prompt: str, client_key: str,
        owner: tuple[str, str],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "tenant": tenant,
            "engine": engine,
            "prompt": prompt,
            "client_key": client_key,
        }
        with self._lock:
            self._pending_keys[client_key] = owner
        depth = getattr(self._tls, "internal_start", 0)
        self._tls.internal_start = depth + 1
        try:
            answer = self._control.call("run.start", params)
        finally:
            self._tls.internal_start = depth
        result = answer if isinstance(answer, Mapping) else {"code": "start_failed", "detail": "invalid_answer"}
        run = result.get("run") if isinstance(result.get("run"), Mapping) else None
        run_id = run.get("run_id") if run is not None and type(run.get("run_id")) is str else None
        with self._lock:
            if run_id is not None and result.get("code") == "started":
                self._managed_runs[run_id] = owner
                if owner[0] == "session_turn":
                    runs = self._session_runs.setdefault(owner[1], [])
                    if run_id not in runs:
                        runs.append(run_id)
            self._pending_keys.pop(client_key, None)
        return dict(result)

    def _call_run_stop(self, run_id: str) -> Mapping[str, Any]:
        depth = getattr(self._tls, "internal_stop", 0)
        self._tls.internal_stop = depth + 1
        try:
            answer = self._control.call("run.stop", {"run_id": run_id})
        finally:
            self._tls.internal_stop = depth
        return answer if isinstance(answer, Mapping) else {"code": "pending"}

    # -- outbound callbacks wired into CrossFamilyOrchestrator ------------------------------------
    def start_subagent_run(self, launch_payload: dict[str, Any]) -> dict[str, Any]:
        root_tid = launch_payload.get("root_thread_id")
        ses = self.orchestrator.store.get_session_by_thread(root_tid) if type(root_tid) is str else None
        tenant = ses.tenant if ses is not None and ses.tenant else "default"
        sub_id = launch_payload["subagent_id"]
        client_key = f"{_SUBAGENT_KEY_PREFIX}{sub_id}"
        answer = self._call_run_start(
            tenant=tenant,
            engine=launch_payload["target_engine"],
            prompt=launch_payload["prompt"],
            client_key=client_key,
            owner=("subagent", sub_id),
        )
        code = answer.get("code")
        run = answer.get("run") if isinstance(answer.get("run"), Mapping) else None
        if code != "started" or run is None or type(run.get("run_id")) is not str:
            detail = code if type(code) is str and code else "unknown"
            return {"start_failed": True, "detail": f"daemon_start:{detail}"}
        child_run_id = run["run_id"]
        terminal, result, error = _subagent_outcome_for_run(run)
        if terminal is not None:
            return {"run_id": child_run_id, "status": terminal, "result": result, "error": error}
        return {"run_id": child_run_id, "status": "running"}

    def start_turn_run(self, turn_payload: dict[str, Any]) -> dict[str, Any]:
        session_id = turn_payload["session_id"]
        raw_key = turn_payload.get("client_key")
        suffix = raw_key if type(raw_key) is str and raw_key else uuid.uuid4().hex[:16]
        client_key = f"{_TURN_KEY_PREFIX}{session_id}:{suffix}"
        answer = self._call_run_start(
            tenant=turn_payload.get("tenant") or "default",
            engine=turn_payload["engine"],
            prompt=turn_payload["prompt"],
            client_key=client_key,
            owner=("session_turn", session_id),
        )
        code = answer.get("code")
        run = answer.get("run") if isinstance(answer.get("run"), Mapping) else None
        if code != "started" or run is None or type(run.get("run_id")) is not str:
            detail = code if type(code) is str and code else "unknown"
            return {"code": "start_failed", "detail": f"daemon_start:{detail}"}
        return {"code": "ok", "run_id": run["run_id"], "run": dict(run)}

    def stop_subagent_run(self, sub: SubagentRecord) -> Mapping[str, Any]:
        if not sub.child_run_id:
            return {"code": "stopped"}
        return self._call_run_stop(sub.child_run_id)

    def stop_session_runs(self, session: SessionRecord) -> Mapping[str, Any]:
        with self._lock:
            run_ids = list(self._session_runs.get(session.session_id, ()))
        if not run_ids:
            return {"code": "stopped"}
        pending: list[str] = []
        stopped: list[str] = []
        for run_id in reversed(run_ids):
            try:
                ans = self._call_run_stop(run_id)
            except Exception:  # noqa: BLE001 - unconfirmed stop stays pending
                pending.append(run_id)
                continue
            code = ans.get("code") if isinstance(ans, Mapping) else None
            if code in ("stopped", "ended", "run_unknown"):
                stopped.append(run_id)
            else:
                pending.append(run_id)
        if pending:
            return {"code": "pending", "pending_runs": pending, "stopped_runs": stopped}
        return {"code": "stopped", "stopped_runs": stopped}

    # -- inbound daemon observation & registry hydration ------------------------------------------
    def hydrate_from_registry(self) -> None:
        if self._registry is None:
            return
        try:
            records = self._registry.list()
        except Exception:  # noqa: BLE001 - unreadable registry never blocks startup
            log.debug("sessions bridge could not read initial control registry", exc_info=True)
            return
        if not isinstance(records, list):
            return
        for rec in records:
            if isinstance(rec, Mapping):
                self.sync_run_record(rec)

    def refresh_from_registry(self, hint: str | None = None) -> None:
        if self._registry is None:
            return
        try:
            if type(hint) is str and hint:
                rec = self._registry.get(hint)
                if isinstance(rec, Mapping):
                    self.sync_run_record(rec)
                with self._lock:
                    extra_ids = list(self._session_runs.get(hint, ()))
                sub = self.orchestrator.store.get_subagent(hint)
                if sub is not None and sub.child_run_id:
                    extra_ids.append(sub.child_run_id)
                ses = self.orchestrator.store.get_session(hint) or self.orchestrator.store.get_session_by_thread(hint)
                if ses is not None:
                    for desc in self.orchestrator.store.descendant_subagents(ses.thread_id):
                        if desc.child_run_id:
                            extra_ids.append(desc.child_run_id)
                seen = {hint}
                for rid in extra_ids:
                    if rid not in seen:
                        seen.add(rid)
                        found = self._registry.get(rid)
                        if isinstance(found, Mapping):
                            self.sync_run_record(found)
                return
            records = self._registry.list()
        except Exception:  # noqa: BLE001 - read-only refresh stays non-throwing
            return
        if isinstance(records, list):
            for rec in records:
                if isinstance(rec, Mapping):
                    self.sync_run_record(rec)

    def on_run_event(self, method: str, params: Any, answer: Any) -> None:
        if not isinstance(answer, Mapping):
            return
        if method == "run.start" and self._is_internal_start():
            return
        if method == "run.stop" and self._is_internal_stop():
            return
        prompt = _bounded_prompt(params.get("prompt")) if method == "run.start" and isinstance(params, Mapping) else None
        run = answer.get("run")
        if isinstance(run, Mapping):
            self.sync_run_record(run, initial_prompt=prompt)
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

    def _apply_stop_code(self, run_id: str, code: str) -> None:
        with self._lock:
            entry = self._managed_runs.get(run_id)
        if entry is None:
            return
        kind, target_id = entry
        if kind == "subagent":
            if code in ("stopped", "ended"):
                sub = self.orchestrator.store.get_subagent(target_id)
                if sub is not None and sub.status not in TERMINAL_SUBAGENT_STATUSES:
                    self.orchestrator.store.complete_subagent(target_id, status="stopped")
            return
        if kind == "session":
            ses = self.orchestrator.store.get_session(target_id)
            if ses is None:
                return
            if code == "stopped" and self.orchestrator.store.descendant_subagents(ses.thread_id, active_only=True):
                desired = "stopping"
            else:
                desired = "stopped" if code == "stopped" else ("ended" if code == "ended" else "stopping")
            if ses.status != desired and ses.status not in TERMINAL_SESSION_STATUSES:
                self.orchestrator.store.mark_session_status(target_id, desired)

    def sync_run_record(self, run: Mapping[str, Any], *, initial_prompt: str | None = None) -> None:
        run_id = run.get("run_id")
        if type(run_id) is not str or not run_id:
            return
        ckey = _run_client_key(run)
        with self._lock:
            entry = self._managed_runs.get(run_id)
            if entry is None and ckey is not None:
                entry = self._pending_keys.get(ckey) or _parse_tagged_key(ckey)
                if entry is not None:
                    self._managed_runs[run_id] = entry
                    if entry[0] == "session_turn":
                        runs = self._session_runs.setdefault(entry[1], [])
                        if run_id not in runs:
                            runs.append(run_id)
        if entry is not None:
            kind, target_id = entry
            if kind == "subagent":
                self._sync_subagent_run(target_id, run)
            elif kind == "session":
                self._sync_session_status(target_id, run)
            return
        engine = run.get("engine")
        if type(engine) is not str or engine not in ENGINE_FAMILIES:
            return
        tenant = run.get("tenant") if type(run.get("tenant")) is str and run.get("tenant") else "default"
        existing = self.orchestrator.store.get_session(run_id)
        if existing is None:
            try:
                self.orchestrator.store.create_session(
                    engine=engine,
                    tenant=tenant,
                    session_id=run_id,
                    thread_id=run_id,
                    initial_prompt=initial_prompt,
                )
            except SessionError:
                return
        with self._lock:
            self._managed_runs[run_id] = ("session", run_id)
            runs = self._session_runs.setdefault(run_id, [])
            if run_id not in runs:
                runs.append(run_id)
        self._sync_session_status(run_id, run)

    def _sync_session_status(self, session_id: str, run: Mapping[str, Any]) -> None:
        ses = self.orchestrator.store.get_session(session_id)
        if ses is None:
            return
        desired = _session_status_for_run(run)
        if desired == "stopped" and self.orchestrator.store.descendant_subagents(ses.thread_id, active_only=True):
            desired = "stopping"
        if ses.status != desired and not (ses.status in TERMINAL_SESSION_STATUSES and desired == "active"):
            self.orchestrator.store.mark_session_status(session_id, desired)

    def _sync_subagent_run(self, subagent_id: str, run: Mapping[str, Any]) -> None:
        sub = self.orchestrator.store.get_subagent(subagent_id)
        if sub is None or sub.status in TERMINAL_SUBAGENT_STATUSES:
            return
        terminal, result, error = _subagent_outcome_for_run(run)
        if terminal is not None:
            self.orchestrator.store.complete_subagent(subagent_id, status=terminal, result=result, error=error)
