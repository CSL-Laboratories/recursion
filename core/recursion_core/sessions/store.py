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
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any

MAX_SUBAGENT_DEPTH = 4
MAX_THREAD_SUBAGENTS = 16
MAX_MESSAGE_BYTES = 64 * 1024
MAX_THREAD_INBOX = 256
MAX_THREAD_HISTORY = 1024
LIST_LIMIT_MAX = 1000

SESSION_STATUSES = frozenset({"active", "idle", "stopping", "stopped", "ended"})
TERMINAL_SESSION_STATUSES = frozenset({"stopped", "ended"})
SUBAGENT_STATUSES = frozenset({"queued", "running", "completed", "failed", "stopped"})
TERMINAL_SUBAGENT_STATUSES = frozenset({"completed", "failed", "stopped"})

ENGINE_FAMILIES = MappingProxyType({
    "claude_code": "anthropic",
    "codex": "openai",
    "opencode": "opencode",
    "grok": "xai",
    "antigravity": "google",
    "gemini_cli": "google",
    "cursor": "cursor",
    "pi": "pi",
    "hermes": "hermes",
    "recursion_loop": "recursion",
})
_BOUND_ENGINES = frozenset({"claude_code", "codex", "grok", "antigravity", "gemini_cli"})
_FAMILY_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")


class SessionError(Exception):
    """Typed refusal raised by session and subagent store operations."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail

    def answer(self) -> dict[str, Any]:
        return {"code": self.code, "detail": self.detail} if self.detail else {"code": self.code}


def strict_text(value: object, *, field: str, allow_empty: bool = False, max_bytes: int | None = None) -> str:
    """Validate that value is an exact UTF-8 str within optional byte bounds."""

    if type(value) is not str or (not allow_empty and not value):
        raise SessionError("request_invalid", field)
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise SessionError("request_invalid", field) from None
    if max_bytes is not None and len(encoded) > max_bytes:
        raise SessionError("request_invalid", "message_too_large" if field == "body" else field)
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


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """Immutable snapshot of one live or ended session."""

    session_id: str
    thread_id: str
    engine: str
    family: str
    status: str
    turns: tuple[dict[str, Any], ...]
    created_at: float
    updated_at: float
    tenant: str = "default"
    revision: int = 1
    parent_session_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id, "thread_id": self.thread_id, "engine": self.engine,
            "family": self.family, "status": self.status, "turns": copy.deepcopy(list(self.turns)),
            "created_at": self.created_at, "updated_at": self.updated_at, "tenant": self.tenant,
            "revision": self.revision, "parent_session_id": self.parent_session_id,
        }


@dataclass(frozen=True, slots=True)
class SubagentRecord:
    """Immutable snapshot of one cross-family subagent in a thread lineage."""

    subagent_id: str
    parent_run_id: str
    parent_thread_id: str
    child_thread_id: str
    target_engine: str
    target_family: str
    role: str
    prompt: str
    depth: int
    status: str
    result: Any
    error: str | None
    created_at: float
    completed_at: float | None
    parent_engine: str = ""
    parent_family: str = ""
    root_thread_id: str = ""
    child_run_id: str | None = None
    handoff_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "subagent_id": self.subagent_id, "parent_run_id": self.parent_run_id,
            "parent_thread_id": self.parent_thread_id, "child_thread_id": self.child_thread_id,
            "root_thread_id": self.root_thread_id, "parent_engine": self.parent_engine,
            "parent_family": self.parent_family, "target_engine": self.target_engine,
            "target_family": self.target_family, "role": self.role, "prompt": self.prompt,
            "depth": self.depth, "status": self.status, "result": copy.deepcopy(self.result),
            "error": self.error, "created_at": self.created_at, "completed_at": self.completed_at,
            "child_run_id": self.child_run_id, "handoff_ms": self.handoff_ms,
        }


@dataclass(frozen=True, slots=True)
class ThreadMessage:
    """Immutable typed message delivered between two agents in one thread lineage."""

    message_id: str
    thread_id: str
    from_agent_id: str
    to_agent_id: str
    from_family: str
    to_family: str
    body: str
    seq: int
    created_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id, "thread_id": self.thread_id,
            "from_agent_id": self.from_agent_id, "to_agent_id": self.to_agent_id,
            "from_family": self.from_family, "to_family": self.to_family,
            "body": self.body, "seq": self.seq, "created_at": self.created_at,
        }


class SessionStore:
    """Thread-safe store for sessions, cross-family subagents, and bounded thread mailboxes."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        max_depth: int = MAX_SUBAGENT_DEPTH,
        max_thread_subagents: int = MAX_THREAD_SUBAGENTS,
        max_message_bytes: int = MAX_MESSAGE_BYTES,
        max_inbox: int = MAX_THREAD_INBOX,
    ) -> None:
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._clock = clock
        self._monotonic = monotonic
        self._max_depth = max_depth
        self._max_thread_subagents = max_thread_subagents
        self._max_message_bytes = max_message_bytes
        self._max_inbox = max_inbox
        self._sessions: dict[str, SessionRecord] = {}
        self._thread_to_session: dict[str, str] = {}
        self._thread_root: dict[str, str] = {}
        self._thread_stopped: set[str] = set()
        self._subagents: dict[str, SubagentRecord] = {}
        self._child_thread_to_subagent: dict[str, str] = {}
        self._children: dict[str, list[str]] = {}
        self._thread_agents: dict[str, dict[str, dict[str, Any]]] = {}
        self._agent_aliases: dict[tuple[str, str], str] = {}
        self._inboxes: dict[tuple[str, str], collections.deque[ThreadMessage]] = {}
        self._thread_seq: dict[str, int] = {}
        self._thread_history: dict[str, collections.deque[ThreadMessage]] = {}

    # -- sessions ---------------------------------------------------------------------------------
    def create_session(
        self, *, engine: str, family: str | None = None, tenant: str = "default",
        session_id: str | None = None, thread_id: str | None = None,
        initial_prompt: str | None = None, parent_session_id: str | None = None,
    ) -> SessionRecord:
        eng = strict_text(engine, field="engine")
        fam = family_for_engine(eng, family)
        ten = strict_text(tenant, field="tenant")
        prompt = strict_text(initial_prompt, field="prompt") if initial_prompt is not None else None
        sid = strict_text(session_id, field="session_id") if session_id is not None else f"ses-{uuid.uuid4().hex[:16]}"
        tid = strict_text(thread_id, field="thread_id") if thread_id is not None else f"thr-{uuid.uuid4().hex[:16]}"
        now = float(self._clock())
        turns: tuple[dict[str, Any], ...] = ()
        if prompt is not None:
            turns = ({"turn_id": f"turn-{uuid.uuid4().hex[:12]}", "index": 1, "prompt": prompt, "created_at": now},)
        with self._lock:
            if sid in self._sessions:
                raise SessionError("conflict", "session_exists")
            if tid in self._thread_root:
                raise SessionError("conflict", "thread_exists")
            rec = SessionRecord(
                session_id=sid, thread_id=tid, engine=eng, family=fam, status="active",
                turns=turns, created_at=now, updated_at=now, tenant=ten, revision=1,
                parent_session_id=parent_session_id,
            )
            self._sessions[sid] = rec
            self._thread_to_session[tid] = sid
            self._thread_root[tid] = tid
            self._thread_agents[tid] = {
                sid: _agent_entry(sid, "session", "parent", eng, fam, 0, "active", parent_session_id, tid, None, tid)
            }
            self._thread_seq[tid] = 0
            self._thread_history[tid] = collections.deque(maxlen=MAX_THREAD_HISTORY)
            self._cond.notify_all()
            return rec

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
            ordered = [self._sessions[k] for k in sorted(self._sessions)]
            if status is not None:
                ordered = [rec for rec in ordered if rec.status == status]
            if after is not None:
                idx = next((i for i, rec in enumerate(ordered) if rec.session_id == after), None)
                if idx is None:
                    raise SessionError("request_invalid", "after_unknown")
                ordered = ordered[idx + 1 :]
            next_after = None
            if limit is not None and len(ordered) > limit:
                ordered = ordered[:limit]
                next_after = ordered[-1].session_id
            return ordered, next_after

    def record_turn(
        self, session_id: str, prompt: str, *, expected_revision: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[SessionRecord, dict[str, Any]]:
        sid = strict_text(session_id, field="session_id")
        body = strict_text(prompt, field="prompt")
        if expected_revision is not None and (type(expected_revision) is not int or expected_revision < 1):
            raise SessionError("request_invalid", "expected_revision")
        now = float(self._clock())
        with self._lock:
            rec = self._sessions.get(sid)
            if rec is None:
                raise SessionError("session_unknown", sid)
            if rec.status in TERMINAL_SESSION_STATUSES or rec.status == "stopping":
                raise SessionError("conflict", "session_not_active")
            if expected_revision is not None and rec.revision != expected_revision:
                raise SessionError("conflict", "stale_revision")
            turn: dict[str, Any] = {
                "turn_id": f"turn-{uuid.uuid4().hex[:12]}", "index": len(rec.turns) + 1,
                "prompt": body, "created_at": now,
            }
            if metadata:
                turn["metadata"] = copy.deepcopy(metadata)
            updated = replace(rec, status="active", turns=rec.turns + (turn,), updated_at=now, revision=rec.revision + 1)
            self._sessions[sid] = updated
            self._cond.notify_all()
            return updated, copy.deepcopy(turn)

    def mark_session_status(self, session_id: str, status: str) -> SessionRecord:
        if status not in SESSION_STATUSES:
            raise SessionError("request_invalid", "status")
        now = float(self._clock())
        with self._lock:
            rec = self._sessions.get(session_id)
            if rec is None:
                raise SessionError("session_unknown", session_id)
            updated = replace(rec, status=status, updated_at=now, revision=rec.revision + 1)
            self._sessions[session_id] = updated
            if status in ("stopping", "stopped", "ended"):
                self._thread_stopped.add(rec.thread_id)
            agents = self._thread_agents.get(rec.thread_id)
            if agents and session_id in agents:
                agents[session_id]["status"] = status
            self._cond.notify_all()
            return updated

    # -- subagents & lineage ----------------------------------------------------------------------
    def _lookup_parent_locked(
        self, parent_run_id: str, parent_thread_id: str, parent_engine: str | None, parent_family: str | None,
    ) -> tuple[str, str, str, str, int]:
        """Return (root_thread_id, canonical_parent_id, p_engine, p_family, parent_depth)."""

        sub_parent = self._subagents.get(parent_run_id)
        if sub_parent is None:
            sub_id = self._child_thread_to_subagent.get(parent_thread_id)
            sub_parent = self._subagents.get(sub_id) if sub_id is not None else None
        if sub_parent is not None:
            root_tid = sub_parent.root_thread_id
            if parent_thread_id in self._thread_root and self._thread_root[parent_thread_id] != root_tid:
                raise SessionError("scope_refused", "parent_thread_mismatch")
            return root_tid, sub_parent.subagent_id, sub_parent.target_engine, sub_parent.target_family, sub_parent.depth
        root_tid = self._thread_root.get(parent_thread_id)
        if root_tid is not None:
            sid = self._thread_to_session.get(root_tid)
            if sid is not None and sid in self._sessions:
                ses = self._sessions[sid]
                if parent_run_id != sid:
                    self._agent_aliases[(root_tid, parent_run_id)] = sid
                return root_tid, sid, ses.engine, ses.family, 0
            agents = self._thread_agents.get(root_tid, {})
            canonical = self._agent_aliases.get((root_tid, parent_run_id), parent_run_id)
            if canonical in agents:
                info = agents[canonical]
                return root_tid, canonical, info["engine"], info["family"], int(info["depth"])
            p_eng = parent_engine or "claude_code"
            p_fam = family_for_engine(p_eng, parent_family)
            agents[parent_run_id] = _agent_entry(
                parent_run_id, "session", "parent", p_eng, p_fam, 0, "active", None, root_tid, None, root_tid
            )
            return root_tid, parent_run_id, p_eng, p_fam, 0
        p_eng = parent_engine or "claude_code"
        p_fam = family_for_engine(p_eng, parent_family)
        self._thread_root[parent_thread_id] = parent_thread_id
        self._thread_agents[parent_thread_id] = {
            parent_run_id: _agent_entry(
                parent_run_id, "session", "parent", p_eng, p_fam, 0, "active",
                None, parent_thread_id, None, parent_thread_id,
            )
        }
        self._thread_seq[parent_thread_id] = 0
        self._thread_history[parent_thread_id] = collections.deque(maxlen=MAX_THREAD_HISTORY)
        return parent_thread_id, parent_run_id, p_eng, p_fam, 0

    def _active_subagent_count_locked(self, root_thread_id: str) -> int:
        return sum(
            1 for sub in self._subagents.values()
            if sub.root_thread_id == root_thread_id and sub.status not in TERMINAL_SUBAGENT_STATUSES
        )

    def register_subagent(
        self, *, parent_run_id: str, parent_thread_id: str, target_engine: str, role: str, prompt: str,
        target_family: str | None = None, depth: int | None = None,
        parent_engine: str | None = None, parent_family: str | None = None,
    ) -> SubagentRecord:
        p_run = strict_text(parent_run_id, field="parent_run_id")
        p_tid = strict_text(parent_thread_id, field="thread_id")
        t_eng = strict_text(target_engine, field="target_engine")
        t_fam = family_for_engine(t_eng, target_family)
        clean_role = strict_text(role, field="role")
        clean_prompt = strict_text(prompt, field="prompt", max_bytes=self._max_message_bytes)
        if depth is not None and (type(depth) is not int or depth < 0):
            raise SessionError("request_invalid", "depth")
        now = float(self._clock())
        with self._lock:
            root_tid, canonical_parent, p_eng, p_fam, parent_depth = self._lookup_parent_locked(
                p_run, p_tid, parent_engine, parent_family
            )
            if root_tid in self._thread_stopped or p_tid in self._thread_stopped:
                raise SessionError("conflict", "thread_stopped")
            parent_sub = self._subagents.get(canonical_parent)
            if parent_sub is not None and parent_sub.status in TERMINAL_SUBAGENT_STATUSES:
                raise SessionError("conflict", "parent_ended")
            computed_depth = parent_depth + 1
            effective_depth = computed_depth if depth is None else max(computed_depth, depth)
            if effective_depth > self._max_depth:
                raise SessionError("delegation_limit", "max_depth_exceeded")
            if self._active_subagent_count_locked(root_tid) >= self._max_thread_subagents:
                raise SessionError("delegation_limit", "max_thread_subagents_exceeded")
            sub_id = f"sub-{uuid.uuid4().hex[:16]}"
            child_tid = f"thr-{uuid.uuid4().hex[:16]}"
            rec = SubagentRecord(
                subagent_id=sub_id, parent_run_id=p_run, parent_thread_id=p_tid, child_thread_id=child_tid,
                target_engine=t_eng, target_family=t_fam, role=clean_role, prompt=clean_prompt,
                depth=effective_depth, status="running", result=None, error=None, created_at=now,
                completed_at=None, parent_engine=p_eng, parent_family=p_fam, root_thread_id=root_tid,
            )
            self._subagents[sub_id] = rec
            self._thread_root[child_tid] = root_tid
            self._child_thread_to_subagent[child_tid] = sub_id
            self._children.setdefault(canonical_parent, []).append(sub_id)
            self._children.setdefault(p_tid, []).append(sub_id)
            self._thread_agents[root_tid][sub_id] = _agent_entry(
                sub_id, "subagent", clean_role, t_eng, t_fam, effective_depth, "running",
                canonical_parent, root_tid, p_tid, child_tid,
            )
            self._cond.notify_all()
            return rec

    def update_subagent_launch(
        self, subagent_id: str, *, child_run_id: str | None = None, handoff_ms: float | None = None,
    ) -> SubagentRecord:
        with self._lock:
            rec = self._subagents.get(subagent_id)
            if rec is None:
                raise SessionError("subagent_unknown", subagent_id)
            updated = replace(
                rec,
                child_run_id=child_run_id if child_run_id is not None else rec.child_run_id,
                handoff_ms=handoff_ms if handoff_ms is not None else rec.handoff_ms,
            )
            self._subagents[subagent_id] = updated
            if child_run_id:
                self._agent_aliases[(rec.root_thread_id, child_run_id)] = subagent_id
            return updated

    def complete_subagent(
        self, subagent_id: str, *, status: str = "completed", result: Any = None, error: str | None = None,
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
            updated = replace(rec, status=status, result=copy.deepcopy(result), error=error, completed_at=now)
            self._subagents[subagent_id] = updated
            if status == "stopped":
                self._thread_stopped.add(rec.child_thread_id)
            agents = self._thread_agents.get(rec.root_thread_id)
            if agents and subagent_id in agents:
                agents[subagent_id]["status"] = status
            self._cond.notify_all()
            return updated

    def get_subagent(self, subagent_id: str) -> SubagentRecord | None:
        with self._lock:
            return self._subagents.get(subagent_id)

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
                self._cond.wait(timeout=remaining)
                rec = self._subagents[subagent_id]
            return rec, False

    def mark_thread_stopping(self, thread_id: str) -> str:
        tid = strict_text(thread_id, field="thread_id")
        with self._lock:
            if tid not in self._thread_root:
                raise SessionError("thread_unknown", tid)
            self._thread_stopped.add(tid)
            for sub in self.descendant_subagents(tid, active_only=False):
                self._thread_stopped.add(sub.child_thread_id)
            return self._thread_root[tid]

    def descendant_subagents(self, thread_id: str, *, active_only: bool = False) -> list[SubagentRecord]:
        """Breadth-first traversal of subagents rooted at thread_id (root or child thread)."""

        with self._lock:
            if thread_id not in self._thread_root:
                return []
            root_sub = self._child_thread_to_subagent.get(thread_id)
            if root_sub is None:
                found = [sub for sub in self._subagents.values() if sub.root_thread_id == thread_id]
                found.sort(key=lambda s: (s.depth, s.created_at, s.subagent_id))
            else:
                found, visited, queue = [], set(), collections.deque([root_sub])
                while queue:
                    sid = queue.popleft()
                    if sid in visited:
                        continue
                    visited.add(sid)
                    rec = self._subagents.get(sid)
                    if rec is not None:
                        found.append(rec)
                        queue.extend(cid for cid in self._children.get(sid, ()) if cid not in visited)
            return [s for s in found if s.status not in TERMINAL_SUBAGENT_STATUSES] if active_only else found

    def list_thread_agents(self, thread_id: str) -> tuple[str, list[dict[str, Any]]]:
        tid = strict_text(thread_id, field="thread_id")
        with self._lock:
            root_tid = self._thread_root.get(tid)
            if root_tid is None:
                raise SessionError("thread_unknown", tid)
            return root_tid, [copy.deepcopy(info) for info in self._thread_agents.get(root_tid, {}).values()]

    # -- cross-thread mailboxes -------------------------------------------------------------------
    def _canonical_agent_locked(self, root_tid: str, agent_id: str) -> dict[str, Any] | None:
        agents = self._thread_agents.get(root_tid)
        if not agents:
            return None
        return agents.get(self._agent_aliases.get((root_tid, agent_id), agent_id))

    def send_message(
        self, *, thread_id: str, from_agent_id: str, to_agent_id: str, body: str,
    ) -> ThreadMessage:
        tid = strict_text(thread_id, field="thread_id")
        src_raw = strict_text(from_agent_id, field="from_agent_id")
        dst_raw = strict_text(to_agent_id, field="to_agent_id")
        text = strict_text(body, field="body", max_bytes=self._max_message_bytes)
        now = float(self._clock())
        with self._lock:
            root_tid = self._thread_root.get(tid)
            if root_tid is None:
                raise SessionError("thread_unknown", tid)
            src = self._canonical_agent_locked(root_tid, src_raw)
            dst = self._canonical_agent_locked(root_tid, dst_raw)
            if src is None or dst is None:
                raise SessionError("scope_refused", "agent_outside_thread")
            inbox = self._inboxes.setdefault((root_tid, dst["agent_id"]), collections.deque())
            if len(inbox) >= self._max_inbox:
                raise SessionError("busy", "inbox_full")
            seq = self._thread_seq.get(root_tid, 0) + 1
            self._thread_seq[root_tid] = seq
            msg = ThreadMessage(
                message_id=f"msg-{uuid.uuid4().hex[:16]}", thread_id=root_tid,
                from_agent_id=src["agent_id"], to_agent_id=dst["agent_id"],
                from_family=src["family"], to_family=dst["family"], body=text, seq=seq, created_at=now,
            )
            inbox.append(msg)
            self._thread_history.setdefault(root_tid, collections.deque(maxlen=MAX_THREAD_HISTORY)).append(msg)
            self._cond.notify_all()
            return msg

    def recv_messages(
        self, *, thread_id: str, agent_id: str, timeout_s: float = 0.0, limit: int = 64,
    ) -> tuple[str, str, list[ThreadMessage]]:
        tid = strict_text(thread_id, field="thread_id")
        aid = strict_text(agent_id, field="agent_id")
        if type(limit) is not int or not 1 <= limit <= self._max_inbox:
            raise SessionError("request_invalid", "limit")
        deadline = self._monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            root_tid = self._thread_root.get(tid)
            if root_tid is None:
                raise SessionError("thread_unknown", tid)
            agent = self._canonical_agent_locked(root_tid, aid)
            if agent is None:
                raise SessionError("scope_refused", "agent_outside_thread")
            canonical_id = agent["agent_id"]
            inbox_key = (root_tid, canonical_id)
            while not self._inboxes.get(inbox_key):
                remaining = deadline - self._monotonic()
                if remaining <= 0.0:
                    return root_tid, canonical_id, []
                self._cond.wait(timeout=remaining)
            inbox = self._inboxes[inbox_key]
            out: list[ThreadMessage] = []
            while inbox and len(out) < limit:
                out.append(inbox.popleft())
            return root_tid, canonical_id, out

    def thread_messages(self, thread_id: str) -> list[ThreadMessage]:
        """Return ordered history of messages delivered in thread_id's lineage."""

        tid = strict_text(thread_id, field="thread_id")
        with self._lock:
            root_tid = self._thread_root.get(tid)
            if root_tid is None:
                raise SessionError("thread_unknown", tid)
            return list(self._thread_history.get(root_tid, ()))
