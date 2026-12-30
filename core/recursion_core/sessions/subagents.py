"""Cross-family subagent and live session orchestrator.

Coordinates live sessions, native cross-family subagent launches across engines
(Claude Code, Codex, OpenCode, Grok, Antigravity, Gemini CLI, Cursor, Pi,
Hermes), bounded cross-thread messaging, and truthful cascading Stop.
"""

from __future__ import annotations

import copy
import threading
import time
import weakref
from collections.abc import Callable, Mapping

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.sessions._session_budgets import carried_result, session_page, status_reply, turn_view
from recursion_core.sessions.store import (
    MAX_THREAD_INBOX,
    SESSION_STATUSES,
    TERMINAL_SESSION_STATUSES,
    TERMINAL_SUBAGENT_STATUSES,
    SessionError,
    SessionRecord,
    SessionStore,
    SubagentRecord,
    checked_metadata,
    family_for_engine,
    strict_text,
)

DEFAULT_AWAIT_TIMEOUT_MS = 30_000
MAX_TIMEOUT_MS = 300_000
AWAIT_REFRESH_INTERVAL_S = 0.025
DEFAULT_RECV_LIMIT = 64
# The codes that say a command took effect. A refusal never carries one, whoever names it.
ACCEPTED_CODES = frozenset({"ok", "start_unconfirmed", "stopped", "ended", "pending"})

if TYPE_CHECKING:
    Starter = Callable[[dict[str, Any]], Any]
    TurnStarter = Callable[[dict[str, Any]], Mapping[str, Any] | None]
    Stopper = Callable[[SubagentRecord], Mapping[str, Any] | None]
    SessionStopper = Callable[[SessionRecord], Mapping[str, Any] | None]
    RefreshHook = Callable[[str | None], None]
    RoutePolicy = Callable[[dict[str, Any]], str | tuple[str, str] | None]
else:
    Starter = TurnStarter = Stopper = SessionStopper = RefreshHook = RoutePolicy = Callable


def _mapping(params: object) -> dict[str, Any]:
    if params is None:
        return {}
    if not isinstance(params, Mapping) or any(type(key) is not str for key in params):
        raise SessionError("request_invalid", "params")
    return dict(params)


def _timeout_ms(value: object, default: int) -> int:
    if value is None:
        return default
    if type(value) is not int or not 0 <= value <= MAX_TIMEOUT_MS:
        raise SessionError("request_invalid", "timeout_ms")
    return value


def _reason(value: object, default: str) -> str:
    """value when it is text a reply can carry, else default."""

    try:
        return strict_text(value, field="detail")
    except SessionError:
        return default


class CrossFamilyOrchestrator:
    """Live session lifecycle, cross-family subagent spawning, and cross-thread messaging."""

    def __init__(
        self,
        store: SessionStore | None = None,
        *,
        starter: Starter | None = None,
        turn_starter: TurnStarter | None = None,
        stopper: Stopper | None = None,
        session_stopper: SessionStopper | None = None,
        refresh_hook: RefreshHook | None = None,
        route_policy: RoutePolicy | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.store = store if store is not None else SessionStore(clock=clock, monotonic=monotonic)
        self._starter = starter
        self._turn_starter = turn_starter
        self._stopper = stopper
        self._session_stopper = session_stopper
        self._refresh_hook = refresh_hook
        self._route_policy = route_policy
        self._clock, self._monotonic = clock, monotonic
        self._turn_locks_guard = threading.Lock()
        # A lock lives while a turn holds or awaits it, so finished sessions leave nothing here.
        self._turn_locks: weakref.WeakValueDictionary[str, threading.Lock] = weakref.WeakValueDictionary()

    def _turn_lock(self, sid: str) -> threading.Lock:
        with self._turn_locks_guard:
            return self._turn_locks.setdefault(sid, threading.Lock())

    def set_starter(self, starter: Starter | None) -> None:
        self._starter = starter

    def set_turn_starter(self, turn_starter: TurnStarter | None) -> None:
        self._turn_starter = turn_starter

    def set_stopper(self, stopper: Stopper | None) -> None:
        self._stopper = stopper

    def set_session_stopper(self, session_stopper: SessionStopper | None) -> None:
        self._session_stopper = session_stopper

    def set_refresh_hook(self, refresh_hook: RefreshHook | None) -> None:
        self._refresh_hook = refresh_hook

    def set_route_policy(self, route_policy: RoutePolicy | None) -> None:
        self._route_policy = route_policy

    def refresh(
        self,
        hint: str | None = None,
        *,
        include_descendants: bool = True,
        thread_id: str | None = None,
    ) -> None:
        hook = self._refresh_hook
        if hook is None:
            return
        try:
            bridge = getattr(hook, "__self__", None)
            if bridge is not None and getattr(bridge, "refresh_from_registry", None) == hook:
                bridge.refresh_from_registry(
                    hint, include_descendants=include_descendants, thread_id=thread_id,
                )
                return
            hook(hint)
            if type(thread_id) is str and thread_id and thread_id != hint:
                hook(thread_id)
            if hint is not None or thread_id is not None:
                seen = {x for x in (hint, thread_id) if type(x) is str and x}
                _root_sid, lineage = self.store.ancestor_lineage(hint, thread_id=thread_id)
                for anc_id in lineage:
                    if anc_id not in seen:
                        seen.add(anc_id)
                        hook(anc_id)
        except Exception:  # noqa: BLE001 - read-only refresh never breaks orchestration
            pass

    def _check_route_policy(self, descriptor: dict[str, Any]) -> None:
        policy = self._route_policy
        if policy is None:
            return
        try:
            verdict = policy(copy.deepcopy(descriptor))
        except Exception:  # noqa: BLE001 - refuse-by-default on policy failure
            raise SessionError("launch_refused", "route_policy_failed") from None
        if verdict is None:
            return
        if type(verdict) is str and verdict:
            raise SessionError("launch_refused", verdict)
        if (
            isinstance(verdict, tuple)
            and len(verdict) == 2
            and type(verdict[0]) is str
            and verdict[0]
            and verdict[0] not in ACCEPTED_CODES
            and type(verdict[1]) is str
        ):
            raise SessionError(verdict[0], verdict[1])
        raise SessionError("launch_refused", "route_policy_invalid")

    def register_root_thread(
        self, *, root_run_id: str, engine: str = "claude_code", family: str | None = None,
        thread_id: str | None = None,
    ) -> dict[str, Any]:
        """Explicitly register a top-level daemon run root thread."""

        try:
            entry = self.store.register_root_thread(
                root_run_id=root_run_id, engine=engine, family=family, thread_id=thread_id,
            )
            return {"code": "ok", "agent": entry, "thread_id": entry["thread_id"]}
        except SessionError as err:
            return err.answer()

    # -- live session methods ---------------------------------------------------------------------
    def session_start(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        try:
            data = _mapping(params)
            engine = data.get("engine")
            family = family_for_engine(engine, data.get("family"))
            tenant = data.get("tenant", "default")
            initial_prompt = data.get("prompt")
            self._check_route_policy(
                {
                    "kind": "session.start",
                    "engine": engine,
                    "family": family,
                    "tenant": tenant,
                }
            )
            rec = self.store.create_session(
                engine=engine,
                family=family,
                tenant=tenant,
                session_id=data.get("session_id"),
                thread_id=data.get("thread_id"),
                initial_prompt=initial_prompt,
                parent_session_id=data.get("parent_session_id"),
            )
            return {"code": "ok", "session": rec.to_dict()}
        except SessionError as err:
            return err.answer()

    def session_turn(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        try:
            data = _mapping(params)
            session_id = data.get("session_id")
            prompt = data.get("prompt")
            expected_revision = data.get("expected_revision")
            metadata = data.get("metadata")
            if metadata is not None and not isinstance(metadata, Mapping):
                raise SessionError("request_invalid", "metadata")
            # Read before any wait below: a Stop from here on refuses this turn, on an ended session too.
            stop_gen = self.store.stop_generation(session_id)
            self.refresh(session_id if type(session_id) is str else None)
            meta = dict(metadata) if metadata is not None else None
            launch_meta: dict[str, Any] = {}
            if type(session_id) is not str or not session_id:
                raise SessionError("request_invalid", "session_id")
            if self.store.get_session(session_id) is None:
                return {"code": "session_unknown", "detail": session_id}
            with self._turn_lock(session_id):
                run_id, ses_preview, commit_fn, abort_fn = None, None, None, None
                turn_unconfirmed, unconfirmed_detail = False, None
                if self._turn_starter is not None:
                    ses_preview = self.store.preview_turn(
                        session_id, prompt, expected_revision=expected_revision, metadata=meta, expected_stop_gen=stop_gen,
                    )
                    meta = checked_metadata(meta)  # detached: what was accepted here is what is recorded below
                    keys = [data.get(name) for name in ("client_key", "client_request_id", "command_id")]
                    client_key = next((key for key in keys if type(key) is str and key), None)
                    try:
                        launched = self._turn_starter({
                            "session_id": ses_preview.session_id, "thread_id": ses_preview.thread_id,
                            "tenant": ses_preview.tenant, "engine": ses_preview.engine, "family": ses_preview.family,
                            "prompt": prompt, "client_key": client_key,
                        })
                    except Exception as exc:  # noqa: BLE001 - report typed start_failed without leaking secrets
                        return {"code": "start_failed", "detail": type(exc).__name__}
                    if not isinstance(launched, Mapping) or launched.get("code") not in ("ok", "start_unconfirmed"):
                        d = launched.get("detail") if isinstance(launched, Mapping) else None
                        return {"code": "start_failed", "detail": _reason(d, "turn_start_failed")}
                    rid = launched.get("run_id")
                    if type(rid) is str and rid:
                        run_id = rid
                        launch_meta["run_id"] = rid
                    if launched.get("unconfirmed") or launched.get("code") == "start_unconfirmed":
                        turn_unconfirmed = True
                        unconfirmed_detail = _reason(launched.get("detail"), "start_unconfirmed")
                        launch_meta["unconfirmed"] = True
                    commit_fn = launched.get("commit") if callable(launched.get("commit")) else None
                    abort_fn = launched.get("abort") if callable(launched.get("abort")) else None
                try:
                    rec, turn = self.store.record_turn(
                        session_id, prompt, expected_revision=expected_revision, metadata=meta, run_id=run_id,
                        launch_metadata=launch_meta, expected_stop_gen=stop_gen,
                    )
                except BaseException:
                    self._cleanup_rejected_turn(abort_fn, run_id, ses_preview)
                    raise
                if commit_fn is not None:
                    try:
                        commit_fn()
                    except Exception:  # noqa: BLE001 - post-commit hook stays non-throwing
                        pass
            answer: dict[str, Any] = {
                "code": "start_unconfirmed" if turn_unconfirmed else "ok",
                "session": turn_view(rec, turn), "turn": turn,
            }
            if run_id is not None:
                answer["run_id"] = run_id
            if turn_unconfirmed and unconfirmed_detail:
                answer["detail"] = unconfirmed_detail
            return answer
        except SessionError as err:
            return err.answer()

    def _cleanup_rejected_turn(
        self, abort_fn: Callable[[], None] | None, run_id: str | None, ses_preview: SessionRecord | None,
    ) -> None:
        try:
            if abort_fn is not None:
                abort_fn()
            elif run_id is not None and ses_preview is not None and self._session_stopper is not None:
                if self.store.is_thread_stopped(ses_preview.thread_id):
                    self._session_stopper(ses_preview)
        except Exception:  # noqa: BLE001 - best-effort cleanup of rejected turn run
            pass

    def session_status(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        try:
            data = _mapping(params)
            sid = strict_text(data.get("session_id"), field="session_id")
            self.refresh(sid)
            rec = self.store.get_session(sid)
            if rec is None:
                return {"code": "session_unknown", "session_id": sid}
            return status_reply(rec, self.store.descendant_subagents(rec.thread_id))
        except SessionError as err:
            return err.answer()

    def session_list(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        try:
            data = _mapping(params)
            status = data.get("status")
            if status is not None and (type(status) is not str or status not in SESSION_STATUSES):
                raise SessionError("request_invalid", "status")
            self.refresh(None)
            records, next_after = self.store.list_sessions(
                limit=data.get("limit"),
                after=data.get("after"),
                status=status,
            )
            sessions, cut_after = session_page(records)
            answer: dict[str, Any] = {"code": "ok", "sessions": sessions}
            next_after = cut_after or next_after
            if next_after is not None:
                answer["next_after"] = next_after
            return answer
        except SessionError as err:
            return err.answer()

    def _stop_descendants(self, thread_id: str, stopper: Stopper | None = None) -> tuple[list[str], list[str]]:
        """Stop every active descendant subagent in thread_id truthfully.

        stopper stands in once a detach has removed the wired one: without it, the children not yet
        reached would be reported stopped while their runs go on.
        """

        active = self.store.descendant_subagents(thread_id, active_only=True)
        # Stop deepest leaves first so child trees wind down cleanly.
        active.sort(key=lambda sub: (-sub.depth, sub.created_at, sub.subagent_id))
        stopped_ids: list[str] = []
        pending_ids: list[str] = []
        for sub in active:
            confirmed = True
            stopper = self._stopper or stopper
            if stopper is not None:
                try:
                    verdict = stopper(sub)
                except Exception:  # noqa: BLE001 - unconfirmed stop is pending, never stopped
                    confirmed = False
                else:
                    if isinstance(verdict, Mapping):
                        code = verdict.get("code")
                        if code not in ("stopped", "ended", None):
                            confirmed = False
            try:
                if confirmed:
                    final = self.store.complete_subagent(sub.subagent_id, status="stopped", error=None)
                    if final.status == "stopped":
                        stopped_ids.append(sub.subagent_id)
                else:
                    final = self.store.mark_subagent_stopping(sub.subagent_id)
                    if final.status == "stopping":
                        pending_ids.append(sub.subagent_id)
            except SessionError:  # finished and evicted meanwhile; the rest of the cascade still runs
                continue
        return stopped_ids, pending_ids

    def stop_thread(self, thread_id: str) -> dict[str, Any]:
        """Propagate a truthful cascading Stop to thread_id and all active descendants."""

        stopper, session_stopper = self._stopper, self._session_stopper  # a detach may unwire them midway
        try:
            self.refresh(thread_id if type(thread_id) is str else None)
            root_tid = self.store.mark_thread_stopping(thread_id)
            ses = self.store.get_session_by_thread(root_tid)
            is_root = thread_id == root_tid
            already_ended = False
            if is_root and ses is not None:
                if ses.status in TERMINAL_SESSION_STATUSES:
                    already_ended = True
                else:
                    self.store.mark_session_status(ses.session_id, "stopping")
            stopped_ids, pending_ids = self._stop_descendants(thread_id, stopper)
            parent_pending = False
            parent_stopped_any = False
            session_stopper = self._session_stopper or session_stopper
            if is_root and ses is not None and session_stopper is not None:
                try:
                    verdict = session_stopper(ses)
                except Exception:  # noqa: BLE001 - unconfirmed stop stays pending
                    parent_pending = True
                else:
                    if isinstance(verdict, Mapping):
                        code = verdict.get("code")
                        if code not in ("stopped", "ended", None):
                            parent_pending = True
                        elif code == "stopped" and verdict.get("stopped_runs"):
                            parent_stopped_any = True
            if is_root and ses is not None:
                if pending_ids or parent_pending:
                    if ses.status != "stopping":
                        self.store.mark_session_status(ses.session_id, "stopping")
                elif not already_ended or parent_stopped_any or stopped_ids:
                    self.store.mark_session_status(ses.session_id, "stopped")
            if pending_ids or parent_pending:
                return {
                    "code": "pending",
                    "thread_id": thread_id,
                    "root_thread_id": root_tid,
                    "session_id": ses.session_id if ses is not None else None,
                    "stopped_subagents": stopped_ids,
                    "pending_subagents": pending_ids,
                }
            if already_ended and not stopped_ids and not parent_stopped_any:
                return {
                    "code": "ended",
                    "thread_id": thread_id,
                    "root_thread_id": root_tid,
                    "session_id": ses.session_id if ses is not None else None,
                    "stopped_subagents": [],
                    "pending_subagents": [],
                }
            return {
                "code": "stopped",
                "thread_id": thread_id,
                "root_thread_id": root_tid,
                "session_id": ses.session_id if ses is not None else None,
                "stopped_subagents": stopped_ids,
                "pending_subagents": [],
            }
        except SessionError as err:
            return err.answer()

    def session_stop(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        try:
            data = _mapping(params)
            if "session_id" in data and data["session_id"] is not None:
                sid = strict_text(data["session_id"], field="session_id")
                self.refresh(sid)
                rec = self.store.get_session(sid)
                if rec is None:
                    return {"code": "session_unknown", "session_id": sid}
                return self.stop_thread(rec.thread_id)
            if "thread_id" in data and data["thread_id"] is not None:
                tid = strict_text(data["thread_id"], field="thread_id")
                self.refresh(tid)
                return self.stop_thread(tid)
            raise SessionError("request_invalid", "session_id")
        except SessionError as err:
            return err.answer()

    # -- cross-family subagents -------------------------------------------------------------------
    def spawn_subagent(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        t0 = self._monotonic()
        try:
            data = _mapping(params)
            parent_run_id = data.get("parent_run_id")
            thread_id = data.get("thread_id", data.get("parent_thread_id"))
            target_engine = data.get("target_engine", data.get("engine"))
            target_family = data.get("target_family")
            role = data.get("role")
            prompt = data.get("prompt")
            depth = data.get("depth")

            # Sync live parent, thread, and full canonical ancestor chain (O(depth));
            # refresh all active descendants only if the swarm cap is hit.
            p_hint = parent_run_id if type(parent_run_id) is str and parent_run_id else None
            t_hint = thread_id if type(thread_id) is str and thread_id else None
            if p_hint is not None or t_hint is not None:
                self.refresh(p_hint or t_hint, include_descendants=False, thread_id=t_hint)
            validated_family = family_for_engine(target_engine, target_family)
            try:
                policy_descriptor = self.store.preview_subagent_spawn(
                    parent_run_id=parent_run_id, parent_thread_id=thread_id,
                    target_engine=target_engine, role=role, prompt=prompt,
                    target_family=validated_family, depth=depth,
                )
            except SessionError as first_err:
                if first_err.code != "delegation_limit" or first_err.detail != "max_thread_subagents_exceeded":
                    raise
                if p_hint is not None or t_hint is not None:
                    self.refresh(p_hint or t_hint, include_descendants=True, thread_id=t_hint)
                policy_descriptor = self.store.preview_subagent_spawn(
                    parent_run_id=parent_run_id, parent_thread_id=thread_id,
                    target_engine=target_engine, role=role, prompt=prompt,
                    target_family=validated_family, depth=depth,
                )
            self._check_route_policy(policy_descriptor)
            rec = self.store.register_subagent(
                parent_run_id=parent_run_id,
                parent_thread_id=thread_id,
                target_engine=target_engine,
                role=role,
                prompt=prompt,
                target_family=validated_family,
                depth=depth,
            )
            launch_payload = {
                "subagent_id": rec.subagent_id, "parent_run_id": rec.parent_run_id,
                "parent_thread_id": rec.parent_thread_id, "child_thread_id": rec.child_thread_id,
                "root_thread_id": rec.root_thread_id, "parent_engine": rec.parent_engine,
                "parent_family": rec.parent_family, "engine": rec.target_engine,
                "target_engine": rec.target_engine, "family": rec.target_family,
                "target_family": rec.target_family, "role": rec.role, "prompt": rec.prompt, "depth": rec.depth,
            }
            spawn_detail, stopper = None, self._stopper
            if self._starter is not None:
                try:
                    launched = self._starter(launch_payload)
                except Exception as exc:  # noqa: BLE001 - report typed start_failed without leaking secrets
                    return self._fail_launch(rec, type(exc).__name__)
                except BaseException as exc:  # an interrupt goes on, but not with the slot still taken
                    self._fail_launch(rec, type(exc).__name__)
                    raise
                if isinstance(launched, Mapping):
                    if launched.get("start_failed"):
                        return self._fail_launch(rec, _reason(launched.get("detail"), "start_failed"))
                    try:
                        rec, spawn_detail = self._bind_launched_child(rec, launched, stopper)
                    except Exception as exc:  # noqa: BLE001 - a registered subagent always leaves with a truthful state
                        return self._reject_launched_child(rec, launched, exc, stopper)
            handoff_ms = round((self._monotonic() - t0) * 1000.0, 3)
            rec = self.store.update_subagent_launch(rec.subagent_id, handoff_ms=handoff_ms)
            ans: dict[str, Any] = {
                "code": "start_unconfirmed" if spawn_detail else "ok",
                "subagent_id": rec.subagent_id, "parent_run_id": rec.parent_run_id,
                "parent_thread_id": rec.parent_thread_id, "child_thread_id": rec.child_thread_id,
                "root_thread_id": rec.root_thread_id, "parent_engine": rec.parent_engine,
                "parent_family": rec.parent_family, "target_engine": rec.target_engine,
                "target_family": rec.target_family, "role": rec.role,
                "depth": rec.depth, "status": rec.status, "child_run_id": rec.child_run_id, "handoff_ms": handoff_ms,
            }
            if spawn_detail:
                ans["detail"] = spawn_detail
            return ans
        except SessionError as err:
            return err.answer()

    def _fail_launch(self, rec: SubagentRecord, detail: str) -> dict[str, Any]:
        """Free the slot of a subagent whose launch failed and return the refusal."""

        try:
            self.store.complete_subagent(rec.subagent_id, status="failed", error=f"starter_error:{detail}")
        except SessionError:  # stopped and evicted with its session while its starter ran
            pass
        return {"code": "start_failed", "subagent_id": rec.subagent_id, "detail": detail}

    def _bind_launched_child(
        self, rec: SubagentRecord, launched: Mapping[str, Any], stopper: Stopper | None,
    ) -> tuple[SubagentRecord, str | None]:
        """Apply a starter's answer to rec. Returns (record, why the start is unconfirmed, or None).

        stopper is the one wired when the launch began, for a child whose launch outlives a detach.
        """

        stopper = self._stopper or stopper
        child_run_id = launched.get("run_id") or launched.get("child_run_id")
        if type(child_run_id) is not str or not child_run_id:
            child_run_id = None
        # Also without a run id: this raises when the record was evicted while its child was launching.
        rec = self.store.update_subagent_launch(rec.subagent_id, child_run_id=child_run_id)
        if rec.status == "stopped" or self.store.is_thread_stopped(rec.child_thread_id):
            if stopper is not None and rec.child_run_id:
                try:
                    verdict = stopper(rec)
                    confirmed = not isinstance(verdict, Mapping) or verdict.get("code") in ("stopped", "ended", None)
                except Exception:  # noqa: BLE001 - unconfirmed stop stays pending
                    confirmed = False
                if confirmed:
                    rec = self.store.complete_subagent(rec.subagent_id, status="stopped", error=None)
                else:
                    rec = self.store.mark_subagent_stopping(rec.subagent_id, allow_from_stopped=True)
            return rec, None
        status = launched.get("status")
        if type(status) is str and status in TERMINAL_SUBAGENT_STATUSES:
            error = launched.get("error")
            rec = self.store.complete_subagent(
                rec.subagent_id, status=status, result=launched.get("result"),
                error=None if error is None else _reason(error, "invalid_error"),
                allow_from_stopping=(status != "completed"),
            )
        elif launched.get("unconfirmed"):
            return rec, _reason(launched.get("detail"), "start_unconfirmed")
        elif status is None and "result" in launched and not launched.get("async"):
            rec = self.store.complete_subagent(
                rec.subagent_id, status="completed", result=launched.get("result"), allow_from_stopping=False,
            )
        return rec, None

    def _reject_launched_child(
        self, rec: SubagentRecord, launched: Mapping[str, Any], exc: Exception, stopper: Stopper | None,
    ) -> dict[str, Any]:
        """Fail a subagent whose launch cannot be recorded, which frees its slot, then stop what was launched."""

        detail = (exc.detail or exc.code) if isinstance(exc, SessionError) else type(exc).__name__
        child_run_id = launched.get("run_id") or launched.get("child_run_id")
        stopper = self._stopper or stopper
        self._fail_launch(rec, detail)  # even when it was evicted, what was launched still has to be stopped
        bound = self.store.get_subagent(rec.subagent_id)
        if bound is None:  # binding could not check the run id, so look for another agent holding it here
            bound = rec
            detail = "run_exists" if self.store.ancestor_lineage(child_run_id)[1] else "subagent_unknown"
        try:
            if callable(launched.get("abort")):
                launched["abort"]()
            elif stopper is not None and detail != "run_exists":  # a duplicate id names another agent's run
                stopper(bound if bound.child_run_id else bound._replace(child_run_id=child_run_id))
        except Exception:  # noqa: BLE001 - best-effort cleanup of a rejected child run
            pass
        return {"code": "start_failed", "subagent_id": rec.subagent_id, "detail": detail}

    def complete_subagent(
        self,
        subagent_id: str,
        *,
        status: str = "completed",
        result: Any = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        try:
            strict_text(subagent_id, field="subagent_id")
            strict_text(status, field="status")
            if error is not None:
                strict_text(error, field="error", allow_empty=True)
            rec = self.store.complete_subagent(subagent_id, status=status, result=result, error=error)
            return {"code": "ok", "subagent": rec.to_dict()}
        except SessionError as err:
            return err.answer()

    def await_subagent(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        try:
            data = _mapping(params)
            sub_id = strict_text(data.get("subagent_id"), field="subagent_id")
            timeout_ms = _timeout_ms(data.get("timeout_ms"), DEFAULT_AWAIT_TIMEOUT_MS)
            self.refresh(sub_id)
            timeout_s = timeout_ms / 1000.0
            if self._refresh_hook is None:
                rec, timed_out = self.store.await_subagent(sub_id, timeout_s)
            else:
                deadline = self._monotonic() + timeout_s
                timed_out = False
                while True:
                    rec = self.store.get_subagent(sub_id)
                    if rec is None or rec.status in TERMINAL_SUBAGENT_STATUSES:
                        break
                    remaining = deadline - self._monotonic()
                    if remaining <= 0.0:
                        timed_out = True
                        break
                    rec, slice_timed_out = self.store.await_subagent(sub_id, min(remaining, AWAIT_REFRESH_INTERVAL_S))
                    if rec is None or not slice_timed_out:
                        break
                    self.refresh(sub_id)
            if rec is None:
                return {"code": "subagent_unknown", "subagent_id": sub_id}
            if timed_out:
                return {
                    "code": "timeout",
                    "subagent_id": rec.subagent_id,
                    "status": rec.status,
                    "target_engine": rec.target_engine,
                    "target_family": rec.target_family,
                }
            result, cut = carried_result(rec)
            return {
                "code": "ok",
                "subagent_id": rec.subagent_id,
                "parent_run_id": rec.parent_run_id,
                "parent_thread_id": rec.parent_thread_id,
                "child_thread_id": rec.child_thread_id,
                "root_thread_id": rec.root_thread_id,
                "parent_engine": rec.parent_engine,
                "parent_family": rec.parent_family,
                "target_engine": rec.target_engine,
                "target_family": rec.target_family,
                "role": rec.role,
                "depth": rec.depth,
                "status": rec.status,
                "result": result,
                "error": rec.error,
                "completed_at": rec.completed_at,
                **cut,
            }
        except SessionError as err:
            return err.answer()

    # -- cross-thread directory & messaging -------------------------------------------------------
    def list_thread_agents(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        try:
            data = _mapping(params)
            tid = data.get("thread_id")
            self.refresh(tid if type(tid) is str else None)
            root_tid, agents = self.store.list_thread_agents(tid)
            return {"code": "ok", "thread_id": root_tid, "agents": agents}
        except SessionError as err:
            return err.answer()

    def send_thread_message(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        try:
            data = _mapping(params)
            msg = self.store.send_message(
                thread_id=data.get("thread_id"),
                from_agent_id=data.get("from_agent_id"),
                to_agent_id=data.get("to_agent_id"),
                body=data.get("body"),
            )
            return {"code": "ok", "message": msg.to_dict()}
        except SessionError as err:
            return err.answer()

    def recv_thread_messages(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        try:
            data = _mapping(params)
            timeout_ms = _timeout_ms(data.get("timeout_ms"), 0)
            limit = data.get("limit", min(DEFAULT_RECV_LIMIT, self.store._max_inbox))
            if type(limit) is not int or not 1 <= limit <= MAX_THREAD_INBOX:
                raise SessionError("request_invalid", "limit")
            root_tid, agent_id, messages = self.store.recv_messages(
                thread_id=data.get("thread_id"),
                agent_id=data.get("agent_id"),
                timeout_s=timeout_ms / 1000.0,
                limit=limit,
            )
            return {
                "code": "ok",
                "thread_id": root_tid,
                "agent_id": agent_id,
                "messages": [msg.to_dict() for msg in messages],
            }
        except SessionError as err:
            return err.answer()

    def dispatch(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Uniform control-style dispatch across session, subagent, and thread verbs."""

        table = {
            "session.start": self.session_start,
            "session.turn": self.session_turn,
            "session.status": self.session_status,
            "session.list": self.session_list,
            "session.stop": self.session_stop,
            "subagent.spawn": self.spawn_subagent,
            "subagent.await": self.await_subagent,
            "thread.agents.list": self.list_thread_agents,
            "thread.message.send": self.send_thread_message,
            "thread.message.recv": self.recv_thread_messages,
        }
        handler = table.get(method) if type(method) is str else None
        if handler is None:
            return {"code": "method_unknown", "detail": str(method)}
        return handler(params)
