"""Thread-safe session, subagent lineage, and cross-thread mailbox store.

All mutable structures are guarded by one re-entrant lock and condition variable
so concurrent spawns, awaits, and cross-thread deliveries remain deterministic
under free-threaded CPython 3.14t (-X gil=0) as well as CPython 3.12+.
"""

from __future__ import annotations

import collections
import copy
import re
import threading
import time
import uuid
from collections.abc import Callable
from types import MappingProxyType

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.sessions._session_budgets import MAX_TERMINAL_SESSIONS, detached_metadata, evict_terminal_sessions, take_messages

MAX_SUBAGENT_DEPTH = 4
MAX_THREAD_SUBAGENTS = 16
MAX_MESSAGE_BYTES = 64 * 1024
MAX_SESSION_TURNS = 1024
MAX_THREAD_INBOX = 256
MAX_THREAD_HISTORY = 1024
LIST_LIMIT_MAX = 1000

SESSION_STATUSES = frozenset({"active", "idle", "stopping", "stopped", "ended"})
TERMINAL_SESSION_STATUSES = frozenset({"stopped", "ended"})
SUBAGENT_STATUSES = frozenset({"queued", "running", "stopping", "completed", "failed", "stopped"})
TERMINAL_SUBAGENT_STATUSES = frozenset({"completed", "failed", "stopped"})

ENGINE_FAMILIES = MappingProxyType({
    "claude_code": "anthropic", "codex": "openai", "opencode": "opencode", "grok": "xai",
    "antigravity": "google", "gemini_cli": "google", "cursor": "cursor", "pi": "pi",
    "hermes": "hermes", "recursion_loop": "recursion",
})
_BOUND_ENGINES = frozenset({"claude_code", "codex", "grok", "antigravity", "gemini_cli"})
_FAMILY_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")

class SessionError(Exception):
    """Typed refusal raised by session and subagent store operations."""
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail

    def answer(self) -> dict[str, Any]:
        return {"code": self.code, "detail": self.detail} if self.detail else {"code": self.code}

class MetadataError(SessionError, TypeError):
    """Refused turn metadata. Also a TypeError: callers of the store saw one for a value that cannot be copied."""

def checked_metadata(metadata: object) -> dict[str, Any] | None:
    """Return a detached JSON copy of a turn's metadata, refusing what no reply could carry."""
    clean, refusal = detached_metadata(metadata)
    if refusal is not None:
        raise MetadataError("request_invalid", refusal)
    return clean or None

def strict_text(value: object, *, field: str, allow_empty: bool = False, max_bytes: int | None = None) -> str:
    """Validate that value is an exact UTF-8 str within optional byte bounds."""
    if type(value) is not str or (not allow_empty and not value):
        raise SessionError("request_invalid", field)
    try:
        size = len(value) if value.isascii() else len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise SessionError("request_invalid", field) from None
    if max_bytes is not None and size > max_bytes:
        detail = "message_too_large" if field == "body" else ("prompt_too_large" if field == "prompt" else field)
        raise SessionError("request_invalid", detail)
    return value

def family_for_engine(engine: object, explicit_family: object = None) -> str:
    """Return canonical model family for engine, refusing unknown or mismatched values."""
    eng = strict_text(engine, field="engine")
    if eng not in ENGINE_FAMILIES:
        raise SessionError("engine_unknown", eng)
    canonical = ENGINE_FAMILIES[eng]
    if explicit_family is None:
        return canonical
    fam = strict_text(explicit_family, field="target_family")
    if not _FAMILY_RE.fullmatch(fam):
        raise SessionError("request_invalid", "target_family")
    if eng in _BOUND_ENGINES and fam != canonical:
        raise SessionError("request_invalid", "family_mismatch")
    return fam

def _agent_entry(
    agent_id: str, kind: str, role: str, engine: str, family: str, depth: int, status: str,
    parent_agent_id: str | None, thread_id: str, parent_thread_id: str | None, child_thread_id: str,
) -> dict[str, Any]:
    return {
        "agent_id": agent_id, "kind": kind, "role": role, "engine": engine, "family": family,
        "depth": depth, "status": status, "parent_agent_id": parent_agent_id,
        "thread_id": thread_id, "parent_thread_id": parent_thread_id, "child_thread_id": child_thread_id,
    }

class _FrozenRecord:
    """Value semantics shared by the three immutable snapshots."""
    __slots__ = ()

    def __setattr__(self, name, value):
        raise AttributeError(f"cannot assign to field {name!r}")

    def __delattr__(self, name):
        raise AttributeError(f"cannot delete field {name!r}")

    def _values(self):
        return tuple(getattr(self, name) for name in self.__slots__)

    def __eq__(self, other):
        return self._values() == other._values() if type(other) is type(self) else NotImplemented

    def __hash__(self):
        return hash(self._values())

    def __repr__(self):
        fields = ", ".join(f"{name}={getattr(self, name)!r}" for name in self.__slots__)
        return f"{type(self).__qualname__}({fields})"

    def __reduce__(self):
        return type(self), self._values()

    def _replace(self, **changes):
        values = {name: getattr(self, name) for name in self.__slots__}
        values.update(changes)
        return type(self)(**values)
    __replace__ = _replace

class SessionRecord(_FrozenRecord):
    """Immutable snapshot of one live or ended session."""
    def __init__(
        self, session_id: str, thread_id: str, engine: str, family: str, status: str,
        turns: tuple[dict[str, Any], ...], created_at: float, updated_at: float,
        tenant: str = "default", revision: int = 1, parent_session_id: str | None = None,
    ) -> None:
        if type(self) is SessionRecord:
            fields = (session_id, thread_id, engine, family, status, turns, created_at, updated_at, tenant, revision, parent_session_id)
            for name, value in zip(self.__slots__, fields):
                object.__setattr__(self, name, value)
            return
        values = locals()
        for name in self.__slots__:
            object.__setattr__(self, name, values[name])

    # The typed constructor declares the fields in their public order.
    __annotations__ = __init__.__annotations__.copy()
    del __annotations__["return"]
    __slots__ = __match_args__ = tuple(__annotations__)

    def to_dict(self) -> dict[str, Any]:
        if type(self) is SessionRecord:
            out = {"session_id": self.session_id, "thread_id": self.thread_id, "engine": self.engine,
                   "family": self.family, "status": self.status, "turns": self.turns, "created_at": self.created_at,
                   "updated_at": self.updated_at, "tenant": self.tenant, "revision": self.revision,
                   "parent_session_id": self.parent_session_id}
        else:
            out = {k: getattr(self, k) for k in self.__slots__}
        out["turns"] = copy.deepcopy(list(self.turns))
        return out

class SubagentRecord(_FrozenRecord):
    """Immutable snapshot of one cross-family subagent in a thread lineage."""
    def __init__(
        self, subagent_id: str, parent_run_id: str, parent_thread_id: str, child_thread_id: str,
        target_engine: str, target_family: str, role: str, prompt: str, depth: int, status: str,
        result: Any, error: str | None, created_at: float, completed_at: float | None,
        parent_engine: str = "", parent_family: str = "", root_thread_id: str = "",
        child_run_id: str | None = None, handoff_ms: float = 0.0,
    ) -> None:
        values = locals()
        for name in self.__slots__:
            object.__setattr__(self, name, values[name])

    __annotations__ = __init__.__annotations__.copy()
    del __annotations__["return"]
    __slots__ = __match_args__ = tuple(__annotations__)

    def to_dict(self) -> dict[str, Any]:
        out = {k: getattr(self, k) for k in self.__slots__}
        out["result"] = copy.deepcopy(self.result)
        return out

class ThreadMessage(_FrozenRecord):
    """Immutable typed message delivered between two agents in one thread lineage."""
    def __init__(
        self, message_id: str, thread_id: str, from_agent_id: str, to_agent_id: str,
        from_family: str, to_family: str, body: str, seq: int, created_at: float,
    ) -> None:
        values = locals()
        for name in self.__slots__:
            object.__setattr__(self, name, values[name])

    __annotations__ = __init__.__annotations__.copy()
    del __annotations__["return"]
    __slots__ = __match_args__ = tuple(__annotations__)

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in self.__slots__}

class SessionStore:
    """Thread-safe store for sessions, cross-family subagents, and bounded thread mailboxes."""
    def __init__(
        self, *, clock: Callable[[], float] = time.time, monotonic: Callable[[], float] = time.monotonic,
        max_depth: int = MAX_SUBAGENT_DEPTH, max_thread_subagents: int = MAX_THREAD_SUBAGENTS,
        max_message_bytes: int = MAX_MESSAGE_BYTES, max_inbox: int = MAX_THREAD_INBOX,
        max_session_turns: int = MAX_SESSION_TURNS, max_terminal_sessions: int = MAX_TERMINAL_SESSIONS,
    ) -> None:
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._clock, self._monotonic = clock, monotonic
        self._max_depth, self._max_thread_subagents, self._max_message_bytes = max_depth, max_thread_subagents, max_message_bytes
        self._max_inbox, self._max_session_turns = max_inbox, max_session_turns
        self._session_ids = self._empty_history = None
        self._custom_status = False
        self._sessions, self._thread_to_session, self._thread_root, self._thread_stopped = {}, {}, {}, set()
        self._root_runs, self._subagents, self._run_to_subagent = {}, {}, {}
        self._child_thread_to_subagent, self._parent_of, self._children = {}, {}, {}
        self._thread_agents, self._agent_aliases, self._inboxes = {}, {}, {}
        self._thread_seq, self._thread_history = {}, {}
        self._thread_stop_gen: dict[str, int] = {}  # root thread -> Stops seen, also those of an ended session
        self._active_subagents_by_root: dict[str, set[str]] = {}
        self._root_aliases: dict[str, set[str]] = {}  # root thread -> run ids in _agent_aliases
        self._max_terminal_sessions = max(1, max_terminal_sessions)
        self._terminal_sessions: dict[str, None] = {}  # finished sessions, least recently used first
        self._evicted_cursors = collections.deque(maxlen=self._max_terminal_sessions)

    def _init_root_locked(
        self, agent_id: str, tid: str, eng: str, fam: str, parent_session_id: str | None = None,
    ) -> dict[str, Any]:
        self._root_runs[agent_id] = tid
        self._thread_root[tid] = tid
        entry = _agent_entry(agent_id, "session", "parent", eng, fam, 0, "active", parent_session_id, tid, None, tid)
        self._thread_agents[tid] = {agent_id: entry}
        self._thread_seq[tid] = 0
        # Empty histories share a deque until the first send, keeping the bound set at registration.
        if self._empty_history is None or self._empty_history.maxlen != MAX_THREAD_HISTORY:
            self._empty_history = collections.deque(maxlen=MAX_THREAD_HISTORY)
        self._thread_history[tid] = self._empty_history
        return entry

    def _require_root_locked(self, thread_id: str) -> str:
        root_tid = self._thread_root.get(thread_id)
        if root_tid is None:
            raise SessionError("thread_unknown", thread_id)
        return root_tid

    def _publish_status_locked(self, root_tid: str, agent_id: str, status: str) -> None:
        self._thread_agents[root_tid][agent_id]["status"] = status
        self._cond.notify_all()

    # -- sessions & explicit root threads ---------------------------------------------------------
    def create_session(
        self, *, engine: str, family: str | None = None, tenant: str = "default",
        session_id: str | None = None, thread_id: str | None = None,
        initial_prompt: str | None = None, parent_session_id: str | None = None,
    ) -> SessionRecord:
        eng, fam, ten = strict_text(engine, field="engine"), family_for_engine(engine, family), strict_text(tenant, field="tenant")
        prompt = strict_text(initial_prompt, field="prompt", max_bytes=self._max_message_bytes) if initial_prompt is not None else None
        parent = strict_text(parent_session_id, field="parent_session_id") if parent_session_id is not None else None
        sid = strict_text(session_id, field="session_id") if session_id is not None else f"ses-{uuid.uuid4().hex[:16]}"
        tid = strict_text(thread_id, field="thread_id") if thread_id is not None else f"thr-{uuid.uuid4().hex[:16]}"
        now = float(self._clock())
        turns: tuple[dict[str, Any], ...] = (({"turn_id": f"turn-{uuid.uuid4().hex[:12]}", "index": 1, "prompt": prompt, "created_at": now},) if prompt is not None else ())
        with self._lock:
            if sid in self._sessions or sid in self._subagents or sid in self._root_runs or sid in self._run_to_subagent:
                raise SessionError("conflict", "session_exists")
            if tid in self._thread_root:
                raise SessionError("conflict", "thread_exists")
            rec = SessionRecord(sid, tid, eng, fam, "active", turns, now, now, ten, 1, parent)
            self._session_ids = None
            self._sessions[sid], self._thread_to_session[tid] = rec, sid
            self._init_root_locked(sid, tid, eng, fam, parent)
            self._cond.notify_all()
            return rec

    def register_root_thread(
        self, *, root_run_id: str, engine: str = "claude_code", family: str | None = None,
        thread_id: str | None = None,
    ) -> dict[str, Any]:
        """Explicitly register a top-level run root thread (daemon-internal entry)."""
        rid, eng, fam = strict_text(root_run_id, field="root_run_id"), strict_text(engine, field="engine"), family_for_engine(engine, family)
        tid = strict_text(thread_id, field="thread_id") if thread_id is not None else f"thr-{uuid.uuid4().hex[:16]}"
        with self._lock:
            if rid in self._root_runs or rid in self._sessions or rid in self._subagents or rid in self._run_to_subagent:
                raise SessionError("conflict", "run_exists")
            if tid in self._thread_root:
                raise SessionError("conflict", "thread_exists")
            entry = self._init_root_locked(rid, tid, eng, fam)
            self._cond.notify_all()
            return copy.deepcopy(entry)

    def get_session(self, session_id: str) -> SessionRecord | None:
        with self._lock:
            return self._sessions.get(session_id)

    def get_session_by_thread(self, thread_id: str) -> SessionRecord | None:
        with self._lock:
            root = self._thread_root.get(thread_id)
            sid = self._thread_to_session.get(root) if root is not None else None
            return self._sessions.get(sid) if sid is not None else None

    def list_sessions(
        self, *, limit: int | None = None, after: str | None = None, status: str | None = None,
    ) -> tuple[list[SessionRecord], str | None]:
        if limit is not None and (type(limit) is not int or not 1 <= limit <= LIST_LIMIT_MAX):
            raise SessionError("request_invalid", "limit")
        if after is not None:
            strict_text(after, field="after")
        if status is not None and status not in SESSION_STATUSES:
            raise SessionError("request_invalid", "status")
        with self._lock:
            # The cursor's session may have left the status filter, or been evicted, since the last page.
            if after is not None and after not in self._sessions and after not in self._evicted_cursors:
                raise SessionError("request_invalid", "after_unknown")
            # Cache only keys. Turns and status updates replace records without changing their order.
            sessions = self._sessions
            if self._session_ids is None or len(self._session_ids) != len(sessions):
                self._session_ids = sorted(sessions)
            ids = self._session_ids
            if after is None and status is None and limit is None:
                return [sessions[sid] for sid in ids], None
            from bisect import bisect_right
            start = 0 if after is None else bisect_right(ids, after)
            # Custom equality can raise or re-enter the store even beyond the page boundary.
            if status is not None and (type(status) is not str or self._custom_status):
                records = [sessions[k] for k in ids[start:]]
                matches = [rec for rec in records if rec.status == status]
                if limit is not None and len(matches) > limit:
                    return matches[:limit], matches[limit - 1].session_id
                return matches, None
            ordered = []
            for i in range(start, len(ids)):
                rec = sessions[ids[i]]
                if status is None or rec.status == status:
                    if limit is not None and len(ordered) == limit:
                        return ordered, ordered[-1].session_id
                    ordered.append(rec)
            return ordered, None

    def _touch_terminal_locked(self, sid: str | None) -> None:
        if sid in self._terminal_sessions:
            self._terminal_sessions[sid] = self._terminal_sessions.pop(sid)

    def stop_generation(self, session_id: object) -> int:
        """Stops the session's root thread has seen; as expected_stop_gen it refuses a turn a later Stop overtook."""
        with self._lock:
            rec = self._sessions.get(session_id) if type(session_id) is str else None
            return self._thread_stop_gen.get(rec.thread_id, 0) if rec is not None else 0

    def _validate_turn_locked(self, sid: str, expected_revision: int | None, expected_stop_gen: int | None) -> SessionRecord:
        rec = self._sessions.get(sid)
        if rec is None:
            raise SessionError("session_unknown", sid)
        # Only an ended session's turn may lift the stop flag; on a live one it is a Stop in progress.
        if rec.status in ("stopping", "stopped") or (rec.status != "ended" and rec.thread_id in self._thread_stopped):
            raise SessionError("conflict", "session_not_active")
        if expected_stop_gen is not None and self._thread_stop_gen.get(rec.thread_id, 0) != expected_stop_gen:
            raise SessionError("conflict", "session_stopped")
        if expected_revision is not None and rec.revision != expected_revision:
            raise SessionError("conflict", "stale_revision")
        if len(rec.turns) >= self._max_session_turns:
            raise SessionError("conflict", "max_turns_exceeded")
        return rec

    def preview_turn(
        self, session_id: str, prompt: str, *, expected_revision: int | None = None,
        metadata: dict[str, Any] | None = None, expected_stop_gen: int | None = None,
    ) -> SessionRecord:
        sid = strict_text(session_id, field="session_id")
        strict_text(prompt, field="prompt", max_bytes=self._max_message_bytes)
        if expected_revision is not None and (type(expected_revision) is not int or expected_revision < 1):
            raise SessionError("request_invalid", "expected_revision")
        checked_metadata(metadata)
        with self._lock:
            rec = self._validate_turn_locked(sid, expected_revision, expected_stop_gen)
            self._touch_terminal_locked(sid)  # an ended session about to resume is not the next one to evict
            return rec

    def _register_session_run_locked(self, rec: SessionRecord, run_id: str) -> None:
        existing_root = self._root_runs.get(run_id)
        aliased = self._agent_aliases.get(key := (rec.thread_id, run_id))
        if ((existing_root is not None and existing_root != rec.thread_id)
                or (aliased is not None and aliased != rec.session_id)
                or run_id in self._subagents or run_id in self._run_to_subagent
                or (run_id in self._sessions and run_id != rec.session_id)):
            raise SessionError("conflict", "run_exists")
        self._root_runs[run_id] = rec.thread_id
        self._agent_aliases[key] = rec.session_id
        self._root_aliases.setdefault(rec.thread_id, set()).add(run_id)

    def record_turn(
        self, session_id: str, prompt: str, *, expected_revision: int | None = None,
        metadata: dict[str, Any] | None = None, run_id: str | None = None,
        launch_metadata: dict[str, Any] | None = None, expected_stop_gen: int | None = None,
    ) -> tuple[SessionRecord, dict[str, Any]]:
        """Append one turn. launch_metadata is the launcher's own, outside the size cap on metadata, so a
        turn that passed preview_turn is not refused for it once its run is live."""
        sid, body = strict_text(session_id, field="session_id"), strict_text(prompt, field="prompt", max_bytes=self._max_message_bytes)
        rid = strict_text(run_id, field="run_id") if run_id is not None else None
        if expected_revision is not None and (type(expected_revision) is not int or expected_revision < 1):
            raise SessionError("request_invalid", "expected_revision")
        meta = checked_metadata(metadata)
        if launch_metadata:
            if type(meta) is dict and type(launch_metadata) is dict:
                meta.update(launch_metadata)
            else:
                meta = {**(meta or {}), **launch_metadata}
        now = float(self._clock())
        with self._lock:
            rec = self._validate_turn_locked(sid, expected_revision, expected_stop_gen)
            turn: dict[str, Any] = {"turn_id": f"turn-{uuid.uuid4().hex[:12]}", "index": len(rec.turns) + 1, "prompt": body, "created_at": now}
            if meta:
                turn["metadata"] = meta
            # Everything that can fail comes first; from the run id on, each step commits.
            answer = copy.deepcopy(turn)
            updated = rec._replace(status="active", turns=rec.turns + (turn,), updated_at=now, revision=rec.revision + 1)
            if rid is not None:
                self._register_session_run_locked(rec, rid)
            self._sessions[sid] = updated
            self._terminal_sessions.pop(sid, None)
            self._thread_stopped.discard(rec.thread_id)
            self._publish_status_locked(rec.thread_id, sid, "active")
            return updated, answer

    def mark_session_status(self, session_id: str, status: str) -> SessionRecord:
        if status not in SESSION_STATUSES:
            raise SessionError("request_invalid", "status")
        now = float(self._clock())
        with self._lock:
            rec = self._sessions.get(session_id)
            if rec is None:
                raise SessionError("session_unknown", session_id)
            updated = rec._replace(status=status, updated_at=now, revision=rec.revision + 1)
            self._custom_status |= type(status) is not str
            self._sessions[session_id] = updated
            if status in ("stopping", "stopped", "ended"):
                self._thread_stopped.add(rec.thread_id)
            elif status == "active":
                self._thread_stopped.discard(rec.thread_id)
            self._publish_status_locked(rec.thread_id, session_id, status)
            self._terminal_sessions.pop(session_id, None)
            if status in TERMINAL_SESSION_STATUSES:
                self._terminal_sessions[session_id] = None
                evict_terminal_sessions(self)
                if self._session_ids is not None and len(self._session_ids) != len(self._sessions):
                    self._session_ids = None
            return updated

    # -- subagents & lineage ----------------------------------------------------------------------
    def _lookup_parent_locked(self, parent_run_id: str, parent_thread_id: str) -> tuple[str, str, str, str, str, int]:
        """Return (root_tid, canonical_parent_id, canonical_parent_tid, p_engine, p_family, parent_depth)."""
        supplied_root = self._thread_root.get(parent_thread_id)
        if supplied_root is None:
            raise SessionError("thread_not_found", parent_thread_id)
        # Check subagent bindings FIRST (by subagent_id, child_run_id, or thread-scoped alias).
        sub_id = parent_run_id if parent_run_id in self._subagents else self._run_to_subagent.get(parent_run_id)
        if sub_id is None:
            aliased = self._agent_aliases.get((supplied_root, parent_run_id))
            sub_id = aliased if aliased in self._subagents else None
        if sub_id is not None:
            sub = self._subagents[sub_id]
            if supplied_root != sub.root_thread_id or parent_thread_id not in (sub.child_thread_id, sub.root_thread_id):
                raise SessionError("scope_refused", "parent_thread_mismatch")
            return sub.root_thread_id, sub.subagent_id, sub.child_thread_id, sub.target_engine, sub.target_family, sub.depth
        if parent_thread_id in self._child_thread_to_subagent:
            raise SessionError("unknown_parent", parent_run_id)
        if self._root_runs.get(parent_run_id) == supplied_root:
            canonical = self._agent_aliases.get((supplied_root, parent_run_id), parent_run_id)
            info = self._thread_agents[supplied_root][canonical]
            return supplied_root, canonical, supplied_root, info["engine"], info["family"], 0
        raise SessionError("unknown_parent", parent_run_id)

    def _subtree_stopped_locked(self, root_tid: str, supplied_tid: str, canonical_parent: str) -> bool:
        """True if root, supplied thread, canonical parent, or ANY ancestor is stopped/stopping/terminal."""
        if root_tid in self._thread_stopped or supplied_tid in self._thread_stopped:
            return True
        sid = self._thread_to_session.get(root_tid)
        ses = self._sessions.get(sid) if sid is not None else None
        if ses is not None and (ses.status in TERMINAL_SESSION_STATUSES or ses.status == "stopping"):
            return True
        cur: str | None = canonical_parent
        seen: set[str] = set()
        while cur is not None and cur not in seen:
            seen.add(cur)
            sub = self._subagents.get(cur)
            if sub is None:
                break
            if (
                sub.child_thread_id in self._thread_stopped or sub.parent_thread_id in self._thread_stopped
                or sub.status in TERMINAL_SUBAGENT_STATUSES or sub.status == "stopping"
            ):
                return True
            cur = self._parent_of.get(cur)
        return False

    def _validate_spawn_locked(self, p_run: str, p_tid: str, depth: int | None) -> tuple[str, str, str, str, str, int]:
        root_tid, canonical_parent, canonical_p_tid, p_eng, p_fam, parent_depth = self._lookup_parent_locked(p_run, p_tid)
        if self._subtree_stopped_locked(root_tid, p_tid, canonical_parent):
            raise SessionError("conflict", "thread_stopped")
        effective_depth = (parent_depth + 1) if depth is None else max(parent_depth + 1, depth)
        if effective_depth > self._max_depth:
            raise SessionError("delegation_limit", "max_depth_exceeded")
        if len(self._active_subagents_by_root.get(root_tid, ())) >= self._max_thread_subagents:
            raise SessionError("delegation_limit", "max_thread_subagents_exceeded")
        return root_tid, canonical_parent, canonical_p_tid, p_eng, p_fam, effective_depth

    def _parse_spawn_args(
        self, parent_run_id: str, parent_thread_id: str, target_engine: str,
        role: str, prompt: str, target_family: str | None, depth: int | None,
    ) -> tuple[str, str, str, str, str, str]:
        p_run, p_tid = strict_text(parent_run_id, field="parent_run_id"), strict_text(parent_thread_id, field="thread_id")
        t_eng, t_fam = strict_text(target_engine, field="target_engine"), family_for_engine(target_engine, target_family)
        clean_role = strict_text(role, field="role")
        clean_prompt = strict_text(prompt, field="prompt", max_bytes=self._max_message_bytes)
        if depth is not None and (type(depth) is not int or depth < 0):
            raise SessionError("request_invalid", "depth")
        return p_run, p_tid, t_eng, t_fam, clean_role, clean_prompt

    def preview_subagent_spawn(
        self, *, parent_run_id: str, parent_thread_id: str, target_engine: str, role: str, prompt: str,
        target_family: str | None = None, depth: int | None = None,
    ) -> dict[str, Any]:
        p_run, p_tid, t_eng, t_fam, clean_role, _ = self._parse_spawn_args(parent_run_id, parent_thread_id, target_engine, role, prompt, target_family, depth)
        with self._lock:
            root_tid, canonical_parent, canonical_p_tid, p_eng, p_fam, effective_depth = self._validate_spawn_locked(p_run, p_tid, depth)
            return {
                "kind": "subagent.spawn", "root_thread_id": root_tid, "parent_run_id": canonical_parent,
                "thread_id": canonical_p_tid, "parent_engine": p_eng, "parent_family": p_fam,
                "target_engine": t_eng, "target_family": t_fam, "role": clean_role, "depth": effective_depth,
            }

    def register_subagent(
        self, *, parent_run_id: str, parent_thread_id: str, target_engine: str, role: str, prompt: str,
        target_family: str | None = None, depth: int | None = None,
    ) -> SubagentRecord:
        p_run, p_tid, t_eng, t_fam, clean_role, clean_prompt = self._parse_spawn_args(parent_run_id, parent_thread_id, target_engine, role, prompt, target_family, depth)
        now = float(self._clock())
        with self._lock:
            root_tid, canonical_parent, canonical_p_tid, p_eng, p_fam, effective_depth = self._validate_spawn_locked(p_run, p_tid, depth)
            sub_id, child_tid = f"sub-{uuid.uuid4().hex[:16]}", f"thr-{uuid.uuid4().hex[:16]}"
            rec = SubagentRecord(
                sub_id, canonical_parent, canonical_p_tid, child_tid, t_eng, t_fam, clean_role, clean_prompt,
                effective_depth, "running", None, None, now, None, p_eng, p_fam, root_tid,
            )
            self._subagents[sub_id], self._thread_root[child_tid] = rec, root_tid
            self._active_subagents_by_root.setdefault(root_tid, set()).add(sub_id)
            self._child_thread_to_subagent[child_tid], self._parent_of[sub_id] = sub_id, canonical_parent
            self._children.setdefault(canonical_parent, []).append(sub_id)
            self._children.setdefault(canonical_p_tid, []).append(sub_id)
            self._thread_agents[root_tid][sub_id] = _agent_entry(sub_id, "subagent", clean_role, t_eng, t_fam, effective_depth, "running", canonical_parent, root_tid, canonical_p_tid, child_tid)
            self._cond.notify_all()
            return rec

    def update_subagent_launch(self, subagent_id: str, *, child_run_id: str | None = None, handoff_ms: float | None = None) -> SubagentRecord:
        if child_run_id is not None:
            strict_text(child_run_id, field="child_run_id")
        with self._lock:
            rec = self._subagents.get(subagent_id)
            if rec is None:
                raise SessionError("subagent_unknown", subagent_id)
            if child_run_id:
                existing, aliased = self._run_to_subagent.get(child_run_id), self._agent_aliases.get((rec.root_thread_id, child_run_id))
                if (existing not in (None, subagent_id) or aliased not in (None, subagent_id)
                        or (child_run_id in self._subagents and child_run_id != subagent_id)
                        or child_run_id in self._root_runs or child_run_id in self._sessions):
                    raise SessionError("conflict", "run_exists")
            updated = rec._replace(child_run_id=child_run_id if child_run_id is not None else rec.child_run_id, handoff_ms=handoff_ms if handoff_ms is not None else rec.handoff_ms)
            self._subagents[subagent_id] = updated
            if child_run_id:
                self._run_to_subagent[child_run_id] = subagent_id
                self._agent_aliases[(rec.root_thread_id, child_run_id)] = subagent_id
                self._root_aliases.setdefault(rec.root_thread_id, set()).add(child_run_id)
            return updated

    def mark_subagent_stopping(self, subagent_id: str, *, allow_from_stopped: bool = False) -> SubagentRecord:
        with self._lock:
            rec = self._subagents.get(subagent_id)
            if rec is None:
                raise SessionError("subagent_unknown", subagent_id)
            if rec.status in TERMINAL_SUBAGENT_STATUSES and not (allow_from_stopped and rec.status == "stopped"):
                return rec
            updated = rec._replace(status="stopping", completed_at=None)
            self._subagents[subagent_id] = updated
            self._active_subagents_by_root.setdefault(rec.root_thread_id, set()).add(subagent_id)
            self._thread_stopped.add(rec.child_thread_id)
            self._publish_status_locked(rec.root_thread_id, subagent_id, "stopping")
            return updated

    def complete_subagent(
        self, subagent_id: str, *, status: str = "completed", result: Any = None, error: str | None = None,
        allow_from_stopping: bool = True, stop_if_stopping: bool = False,
    ) -> SubagentRecord:
        if status not in TERMINAL_SUBAGENT_STATUSES:
            raise SessionError("request_invalid", "status")
        now = float(self._clock())
        with self._lock:
            rec = self._subagents.get(subagent_id)
            if rec is None:
                raise SessionError("subagent_unknown", subagent_id)
            if rec.status in TERMINAL_SUBAGENT_STATUSES:
                return rec
            if rec.status == "stopping":
                if stop_if_stopping and status == "completed":
                    status, result, error = "stopped", None, None
                elif not allow_from_stopping:
                    return rec
            updated = rec._replace(status=status, result=copy.deepcopy(result), error=error, completed_at=now)
            self._subagents[subagent_id] = updated
            self._active_subagents_by_root[rec.root_thread_id].discard(subagent_id)
            self._touch_terminal_locked(self._thread_to_session.get(rec.root_thread_id))  # keep the result readable
            if status == "stopped":
                self._thread_stopped.add(rec.child_thread_id)
            self._publish_status_locked(rec.root_thread_id, subagent_id, status)
            return updated

    def get_subagent(self, subagent_id: str) -> SubagentRecord | None:
        with self._lock:
            return self._subagents.get(subagent_id)

    def ancestor_lineage(
        self, hint: str | None = None, *, thread_id: str | None = None,
    ) -> tuple[str | None, list[str]]:
        """Return (root_session_id, ordered_run_ids) for the full canonical ancestor chain."""
        with self._lock:
            root_tid = self._thread_root.get(thread_id) if type(thread_id) is str and thread_id else None
            starts, run_ids = [], {}

            def _add_run(rid: str | None) -> None:
                if type(rid) is str and rid:
                    run_ids[rid] = None

            for token in (hint, thread_id):
                if type(token) is not str or not token:
                    continue
                sid = token if token in self._subagents else self._run_to_subagent.get(token)
                sid = sid or self._child_thread_to_subagent.get(token)
                if sid is None and root_tid is not None:
                    aliased = self._agent_aliases.get((root_tid, token))
                    sid = aliased if aliased in self._subagents else None
                if sid is not None and sid not in starts:
                    starts.append(sid)
            if root_tid is None and type(hint) is str and hint:
                if starts:
                    root_tid = self._subagents[starts[0]].root_thread_id
                else:
                    root_tid = self._thread_root.get(hint) or self._root_runs.get(hint)
                    if root_tid is None and (ses_h := self._sessions.get(hint)) is not None:
                        root_tid = ses_h.thread_id
            if root_tid is not None and type(hint) is str and hint and not starts:
                aliased = self._agent_aliases.get((root_tid, hint))
                if aliased in self._subagents:
                    starts.append(aliased)

            seen_nodes: set[str] = set()
            for start in starts:
                cur: str | None = start
                while cur is not None and cur not in seen_nodes:
                    seen_nodes.add(cur)
                    sub = self._subagents.get(cur)
                    if sub is None:
                        _add_run(cur)
                        break
                    _add_run(sub.child_run_id)
                    if root_tid is None:
                        root_tid = sub.root_thread_id
                    cur = self._parent_of.get(cur)

            root_sid: str | None = None
            if root_tid is not None:
                _add_run(root_tid)
                root_sid = self._thread_to_session.get(root_tid)
                for aid, info in self._thread_agents.get(root_tid, {}).items():
                    if info.get("kind") == "session":
                        _add_run(aid)
            if root_sid is None and type(hint) is str and hint in self._sessions:
                root_sid = hint
            return root_sid, list(run_ids)

    def await_subagent(self, subagent_id: str, timeout_s: float) -> tuple[SubagentRecord | None, bool]:
        deadline = self._monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            rec = self._subagents.get(subagent_id)
            if rec is None:
                return None, False
            while rec.status not in TERMINAL_SUBAGENT_STATUSES:
                remaining = deadline - self._monotonic()
                if remaining <= 0.0:
                    return rec, True
                self._cond.wait(timeout=min(remaining, threading.TIMEOUT_MAX))
                rec = self._subagents.get(subagent_id)
                if rec is None:  # evicted with its session
                    return None, False
            return rec, False

    def is_thread_stopped(self, thread_id: str) -> bool:
        with self._lock:
            root = self._thread_root.get(thread_id)
            if thread_id in self._thread_stopped or (root is not None and root in self._thread_stopped):
                return True
            sub_id = self._child_thread_to_subagent.get(thread_id)
            return self._subtree_stopped_locked(root, thread_id, sub_id) if sub_id is not None and root is not None else False

    def mark_thread_stopping(self, thread_id: str) -> str:
        tid = strict_text(thread_id, field="thread_id")
        with self._lock:
            root_tid = self._require_root_locked(tid)
            self._thread_stopped.add(tid)
            if tid == root_tid:
                self._thread_stop_gen[tid] = self._thread_stop_gen.get(tid, 0) + 1
            for sub in self.descendant_subagents(tid, active_only=False):
                self._thread_stopped.add(sub.child_thread_id)
            return root_tid

    def descendant_subagents(self, thread_id: str, *, active_only: bool = False) -> list[SubagentRecord]:
        """Breadth-first traversal of subagents rooted at thread_id (root or child thread)."""
        with self._lock:
            if thread_id not in self._thread_root:
                return []
            root_sub = self._child_thread_to_subagent.get(thread_id)
            if root_sub is None:
                ids = self._active_subagents_by_root.get(thread_id, ()) if active_only else self._thread_agents[thread_id]
                found = sorted((self._subagents[i] for i in ids if i in self._subagents), key=lambda s: (s.depth, s.created_at, s.subagent_id))
            else:
                found, visited, queue = [], set(), collections.deque([root_sub])
                while queue:
                    sid = queue.popleft()
                    if sid not in visited:
                        visited.add(sid)
                        rec = self._subagents.get(sid)
                        if rec is not None:
                            found.append(rec)
                            queue.extend(cid for cid in self._children.get(sid, ()) if cid not in visited)
            return [s for s in found if s.status not in TERMINAL_SUBAGENT_STATUSES] if active_only else found

    def list_thread_agents(self, thread_id: str) -> tuple[str, list[dict[str, Any]]]:
        tid = strict_text(thread_id, field="thread_id")
        with self._lock:
            root_tid = self._require_root_locked(tid)
            return root_tid, [copy.deepcopy(info) for info in self._thread_agents.get(root_tid, {}).values()]

    # -- cross-thread mailboxes -------------------------------------------------------------------
    def _canonical_agent_locked(self, root_tid: str, agent_id: str) -> dict[str, Any] | None:
        agents = self._thread_agents.get(root_tid)
        return agents.get(self._agent_aliases.get((root_tid, agent_id), agent_id)) if agents else None

    def send_message(self, *, thread_id: str, from_agent_id: str, to_agent_id: str, body: str) -> ThreadMessage:
        tid, src_raw = strict_text(thread_id, field="thread_id"), strict_text(from_agent_id, field="from_agent_id")
        dst_raw, text = strict_text(to_agent_id, field="to_agent_id"), strict_text(body, field="body", max_bytes=self._max_message_bytes)
        now = float(self._clock())
        with self._lock:
            root_tid = self._require_root_locked(tid)
            src, dst = self._canonical_agent_locked(root_tid, src_raw), self._canonical_agent_locked(root_tid, dst_raw)
            if src is None or dst is None:
                raise SessionError("scope_refused", "agent_outside_thread")
            key = root_tid, dst["agent_id"]
            inbox = self._inboxes.get(key)
            if inbox is None:
                inbox = self._inboxes[key] = collections.deque()
            if len(inbox) >= self._max_inbox:
                raise SessionError("busy", "inbox_full")
            seq = self._thread_seq.get(root_tid, 0) + 1
            self._thread_seq[root_tid] = seq
            msg = ThreadMessage(f"msg-{uuid.uuid4().hex[:16]}", root_tid, src["agent_id"], dst["agent_id"], src["family"], dst["family"], text, seq, now)
            inbox.append(msg)
            history = self._thread_history[root_tid]
            if not history:
                history = self._thread_history[root_tid] = history.copy()
            history.append(msg)
            self._cond.notify_all()
            return msg

    def recv_messages(self, *, thread_id: str, agent_id: str, timeout_s: float = 0.0, limit: int = 64) -> tuple[str, str, list[ThreadMessage]]:
        tid, aid = strict_text(thread_id, field="thread_id"), strict_text(agent_id, field="agent_id")
        if type(limit) is not int or not 1 <= limit <= self._max_inbox:
            raise SessionError("request_invalid", "limit")
        deadline = self._monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            root_tid = self._require_root_locked(tid)
            agent = self._canonical_agent_locked(root_tid, aid)
            if agent is None:
                raise SessionError("scope_refused", "agent_outside_thread")
            canonical_id, inbox_key = agent["agent_id"], (root_tid, agent["agent_id"])
            while not self._inboxes.get(inbox_key):
                remaining = deadline - self._monotonic()
                if remaining <= 0.0:
                    return root_tid, canonical_id, []
                self._cond.wait(timeout=min(remaining, threading.TIMEOUT_MAX))
                self._require_root_locked(tid)  # the session may have been evicted during the wait
            return root_tid, canonical_id, take_messages(self._inboxes[inbox_key], limit)

    def thread_messages(self, thread_id: str) -> list[ThreadMessage]:
        tid = strict_text(thread_id, field="thread_id")
        with self._lock:
            return list(self._thread_history.get(self._require_root_locked(tid), ()))
