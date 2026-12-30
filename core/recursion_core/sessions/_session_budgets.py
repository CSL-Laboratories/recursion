"""Size and retention budgets for the session store and the replies built from it.

A control reply is one JSON frame of at most 1 MiB (control_transport.framing). A reply that
does not fit is refused after its handler ran, so an answer is cut here, before it is sent.
Nothing in this module launches, stops, or waits on a run.
"""

from __future__ import annotations

import copy
import json

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections import deque
    from collections.abc import Sequence
    from typing import Any

    from recursion_core.sessions.store import SessionRecord, SessionStore, SubagentRecord, ThreadMessage

MAX_METADATA_BYTES = 64 * 1024
MAX_METADATA_DEPTH = 64
MAX_TERMINAL_SESSIONS = 1024
WIRE_BUDGET_BYTES = 768 * 1024
# Room for the members around the bounded ones: code, run_id, cursors, and the truncation markers.
ENVELOPE_BYTES = 1024
# A 64 KiB prompt of control characters is 384 KiB of JSON, and session.turn carries its turn twice. The
# newest turn may pass the budget by this much, which still leaves the frame 64 KiB of room.
LATEST_TURN_GRACE_BYTES = 192 * 1024

# The frame's own encoding, built once.
_WIRE = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def wire_size(value: object) -> int:
    """UTF-8 bytes of value as compact JSON; 0 when no frame can carry it, whatever its size."""

    try:
        return len(_WIRE.encode(value).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return 0


def _too_deep(value: object) -> bool:
    level = [value]
    for _ in range(MAX_METADATA_DEPTH):
        level = [
            child for node in level if isinstance(node, (dict, list))
            for child in (node.values() if isinstance(node, dict) else node)
        ]
        if not level:
            return False
    return any(isinstance(node, (dict, list)) for node in level)


def detached_metadata(metadata: object) -> tuple[dict[str, Any] | None, str | None]:
    """Return (a detached JSON copy of metadata, None), or (None, the refusal detail)."""

    if metadata is None:
        return None, None
    if not isinstance(metadata, dict):
        return None, "metadata"
    try:
        text = _WIRE.encode(metadata)
        size = len(text.encode("utf-8"))
        clean = json.loads(text) if size <= MAX_METADATA_BYTES else None
    except (TypeError, ValueError, RecursionError):  # not JSON, a cycle, NaN, a surrogate, or too deep
        return None, "metadata"
    if clean is None:
        return None, "metadata_too_large"
    return (None, "metadata_too_deep") if _too_deep(clean) else (clean, None)


def _fields(rec: SessionRecord | SubagentRecord) -> dict[str, Any]:
    return {name: getattr(rec, name) for name in rec.__slots__}


def session_view(rec: SessionRecord, budget: int) -> tuple[dict[str, Any], int]:
    """Return (rec.to_dict() cut to its newest turns that fit budget, its wire size)."""

    view = _fields(rec)
    turns, view["turns"] = rec.turns, []
    used, first = wire_size(view), len(turns)
    while first:
        size = wire_size(turns[first - 1]) + 1
        grace = LATEST_TURN_GRACE_BYTES if first == len(turns) else 0
        if used + size > budget + grace:
            break
        used, first = used + size, first - 1
    view["turns"] = copy.deepcopy(list(turns[first:]))
    if first:
        view["turns_truncated"], view["turn_count"] = True, len(turns)
    return view, used


def turn_view(rec: SessionRecord, turn: dict[str, Any]) -> dict[str, Any]:
    """The session member of a session.turn reply, which also carries turn on its own."""

    return session_view(rec, WIRE_BUDGET_BYTES - ENVELOPE_BYTES - wire_size(turn))[0]


def session_page(records: Sequence[SessionRecord]) -> tuple[list[dict[str, Any]], str | None]:
    """Return (the leading sessions one reply can carry, the cursor when some were left out).

    Only a session too large for a reply of its own has its turns cut, and then it leads the page.
    """

    views: list[dict[str, Any]] = []
    left = WIRE_BUDGET_BYTES - ENVELOPE_BYTES
    for rec in records:
        view, size = session_view(rec, left)
        if views and (size > left or "turns_truncated" in view):
            return views, views[-1]["session_id"]
        views.append(view)
        left -= size + 1
    return views, None


def take_messages(inbox: deque[ThreadMessage], limit: int) -> list[ThreadMessage]:
    """Pop at least one message and at most what one reply can carry; the rest stay queued."""

    out, left = [], WIRE_BUDGET_BYTES - ENVELOPE_BYTES
    while inbox and len(out) < limit:
        left -= wire_size(inbox[0].to_dict()) + 1
        if out and left < 0:
            break
        out.append(inbox.popleft())
    return out


def carried_result(sub: SubagentRecord) -> tuple[Any, dict[str, Any]]:
    """Return (a copy of sub's result, {}), or (None, the truncation marker) when no reply can carry it."""

    if 0 < wire_size(sub.result) <= WIRE_BUDGET_BYTES - ENVELOPE_BYTES:
        return copy.deepcopy(sub.result), {}
    return None, {"truncated_fields": ["result"]}


def _fit_subagents(subs: Sequence[SubagentRecord], sizes: Sequence[int], left: int) -> list[dict[str, Any]]:
    """Keep subs within left bytes: active first, then latest finished; bodies go before entries do."""

    kept: dict[int, dict[str, Any]] = {}
    active = [i for i, sub in enumerate(subs) if sub.completed_at is None]
    finished = [i for i, sub in enumerate(subs) if sub.completed_at is not None]
    finished.sort(key=lambda i: subs[i].completed_at, reverse=True)
    for group in (active, finished):
        slim_sizes: dict[int, int] = {}
        for i in group:
            slim = _fields(subs[i])
            slim.update(prompt="", result=None, truncated_fields=["prompt", "result"])
            size = wire_size(slim) + 1
            if 1 < size <= left:  # a size of 1 is its comma alone: no frame can carry the rest
                kept[i], slim_sizes[i] = slim, size
                left -= size
        for i, size in slim_sizes.items():
            if sizes[i] > 1 and sizes[i] - size <= left:
                kept[i] = subs[i].to_dict()
                left -= sizes[i] - size
    return [kept[i] for i in sorted(kept)]


def status_reply(rec: SessionRecord, subs: Sequence[SubagentRecord]) -> dict[str, Any]:
    """The session.status answer: whole when it fits, else both lists cut and marked as cut."""

    budget = WIRE_BUDGET_BYTES - ENVELOPE_BYTES
    sizes = [wire_size(_fields(sub)) + 1 for sub in subs]
    total = sum(sizes)
    # Neither list can push the other out: subagents hold at most half unless the session leaves more.
    session, used = session_view(rec, budget - min(total, budget // 2))
    if total <= budget - used and 1 not in sizes:  # one body no frame can carry would lose the whole reply
        return {"code": "ok", "session": session, "subagents": [sub.to_dict() for sub in subs]}
    return {
        "code": "ok", "session": session, "subagents": _fit_subagents(subs, sizes, budget - used),
        "subagents_truncated": True, "subagent_count": len(subs),
    }


# -- terminal session retention (the caller holds the store's lock) ---------------------------------
def evict_terminal_sessions(store: SessionStore) -> None:
    """Forget the oldest finished sessions past the store's cap.

    The one that finished last stays, and so does any whose subagents still run: they need a root to
    be stopped through. The store can hold more than its cap until those subagents finish.
    """

    excess = len(store._terminal_sessions) - store._max_terminal_sessions
    if excess <= 0:
        return
    for sid in list(store._terminal_sessions)[:-1]:
        if not store._active_subagents_by_root.get(store._sessions[sid].thread_id):
            _forget_session(store, sid)
            excess -= 1
            if excess <= 0:
                return


def _forget_session(store: SessionStore, sid: str) -> None:
    tid = store._sessions.pop(sid).thread_id
    for agent_id in store._thread_agents.pop(tid, ()):
        sub = store._subagents.pop(agent_id, None)
        for table in (store._root_runs, store._parent_of, store._children):
            table.pop(agent_id, None)
        store._inboxes.pop((tid, agent_id), None)
        if sub is not None:
            for table in (store._thread_root, store._child_thread_to_subagent, store._children):
                table.pop(sub.child_thread_id, None)
            store._thread_stopped.discard(sub.child_thread_id)
    for run_id in store._root_aliases.pop(tid, ()):
        store._agent_aliases.pop((tid, run_id), None)
        store._root_runs.pop(run_id, None)
        store._run_to_subagent.pop(run_id, None)
    for table in (
        store._thread_to_session, store._thread_root, store._children, store._thread_seq,
        store._thread_history, store._thread_stop_gen, store._active_subagents_by_root,
    ):
        table.pop(tid, None)
    store._thread_stopped.discard(tid)
    del store._terminal_sessions[sid]
    # A client may be paging from this session; its id stays a valid cursor for a while.
    store._evicted_cursors.append(sid)
