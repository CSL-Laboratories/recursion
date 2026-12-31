"""Size and retention budgets for the session store, the replies built from it, and the records of a Stop.

A control reply is one JSON frame of at most 1 MiB (control_transport.framing). A reply that
does not fit is refused after its handler ran, so an answer is cut here, before it is sent.
Nothing in this module launches or waits on a run, and only the callbacks a Stop was given stop one.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections import deque
    from collections.abc import Sequence
    from typing import Any

    from recursion_core.sessions.store import (
        SessionRecord,
        SessionStore,
        SubagentRecord,
        ThreadMessage,
    )
    from recursion_core.sessions.subagents import CrossFamilyOrchestrator

from recursion_core.control._integrity import loads as _strict_loads

MAX_METADATA_BYTES = 64 * 1024
MAX_METADATA_DEPTH = 64
MAX_TERMINAL_SESSIONS = 1024
WIRE_BUDGET_BYTES = 768 * 1024
# Room for the members around the bounded ones: code, run_id, cursors, and the truncation markers.
ENVELOPE_BYTES = 1024
# A 64 KiB prompt of control characters is 384 KiB of JSON, and session.turn carries its turn twice. The
# newest turn may pass the budget by this much, which still leaves the frame 64 KiB of room.
LATEST_TURN_GRACE_BYTES = 192 * 1024
# What a launcher says about its launch is kept, and answered, up to this many bytes of JSON.
MAX_DETAIL_BYTES = 4096

# The frame's own encoding, built once.
_WIRE = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def wire_copy(value: object) -> tuple[Any, int]:
    """Return (value as the peer reads it from its frame, its UTF-8 bytes as compact JSON).

    (None, 0) when no frame can carry it, whatever its size: {1: 2, "1": 3} encodes, but as one key twice, and
    the reader refuses the whole frame for it. A copy has text for every key, so it can also be sorted.
    """

    try:
        text = _WIRE.encode(value)
        return _strict_loads(text), len(text.encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return None, 0


def wire_size(value: object) -> int:
    """The size wire_copy gives; 0 when no frame can carry value."""

    return wire_copy(value)[1]


def clip_detail(text: str) -> str:
    """text, or its start and an ellipsis when it is more than MAX_DETAIL_BYTES of JSON."""

    if len(text) <= MAX_DETAIL_BYTES and wire_size(text) <= MAX_DETAIL_BYTES:
        return text
    room = MAX_DETAIL_BYTES - 3
    head = text[:room]
    while (size := wire_size(head)) > room:
        head = head[:len(head) * room // size]
    return head + "..."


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


def detached_metadata(metadata: object, *, launcher: bool = False) -> tuple[dict[str, Any] | None, str | None]:
    """Return (a detached JSON copy of metadata, None), or (None, the refusal detail)."""

    if metadata is None:
        return None, None
    if not isinstance(metadata, dict):
        return None, "metadata"
    if launcher:
        # Launchers add run ids after preview, outside the caller's metadata byte allowance.
        clean, size = wire_copy(metadata)
        if not size:
            return None, "metadata"
        return (None, "metadata_too_deep") if _too_deep(clean) else (clean, None)
    try:
        data = bytearray()
        for part in _WIRE.iterencode(metadata):
            if len(data) + len(part) > MAX_METADATA_BYTES:
                return None, "metadata_too_large"
            data.extend(part.encode("utf-8"))
            if len(data) > MAX_METADATA_BYTES:
                return None, "metadata_too_large"
        clean = _strict_loads(data.decode("utf-8"))
    except (TypeError, ValueError, RuntimeError):  # includes RecursionError and concurrent dict resize
        return None, "metadata"
    return (None, "metadata_too_deep") if _too_deep(clean) else (clean, None)


def session_view(rec: SessionRecord, budget: int) -> tuple[dict[str, Any], int]:
    """Return (rec.to_dict() cut to its newest turns that fit budget, its wire size)."""

    view = rec._fields()
    turns, view["turns"] = view["turns"], []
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


def _cut_to_fit(fields: dict[str, Any], budget: int, none_when_cut: frozenset[str]) -> dict[str, Any]:
    """fields as a frame carries them, cut until all of them are at most budget bytes.

    A field no frame can carry goes first, then the largest ones, so a long one costs a small one nothing.
    truncated_fields names what was cut: None for the names in none_when_cut, and empty text for the others.
    """

    whole, size = wire_copy(fields)
    if 0 < size <= budget:
        return whole
    copies = {name: wire_copy(value) for name, value in fields.items()}
    sizes = {name: size for name, (_copy, size) in copies.items()}
    cut = {name for name, size in sizes.items() if not size}
    while sum(sizes.values()) > budget:
        largest = max(sizes, key=sizes.__getitem__)
        cut.add(largest)
        sizes[largest] = 0
    out = {name: copies[name][0] if name not in cut else None if name in none_when_cut else "" for name in fields}
    if cut:
        out["truncated_fields"] = [name for name in fields if name in cut]
    return out


def turn_reply(rec: SessionRecord, turn: dict[str, Any], run_id: str | None, detail: str | None) -> dict[str, Any]:
    """The session.turn answer: the turn on its own and in its session, whose oldest turns are cut to fit.

    detail says why the start is unconfirmed; None when it is confirmed.
    """

    fields: dict[str, Any] = {"turn": turn}
    if run_id is not None:
        fields["run_id"] = run_id
    if detail is not None:
        fields["detail"] = detail
    left = WIRE_BUDGET_BYTES - ENVELOPE_BYTES - wire_size(fields)
    fields["session"], used = session_view(rec, left)
    if used > left + LATEST_TURN_GRACE_BYTES:  # only ids that long can do it: no turn past the grace was taken
        fields = _cut_to_fit(fields, WIRE_BUDGET_BYTES - ENVELOPE_BYTES + LATEST_TURN_GRACE_BYTES, frozenset(fields))
    return {"code": "ok" if detail is None else "start_unconfirmed", **fields}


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


_AWAIT_FIELDS = (
    "subagent_id", "parent_run_id", "parent_thread_id", "child_thread_id", "root_thread_id", "parent_engine",
    "parent_family", "target_engine", "target_family", "role", "depth", "status", "result", "error", "completed_at",
)
_LAUNCH_FIELDS = (*_AWAIT_FIELDS[:-3], "child_run_id", "handoff_ms")
_NONE_WHEN_CUT = frozenset({"result", "error", "completed_at", "child_run_id"})


def _subagent_reply(code: str, fields: dict[str, Any]) -> dict[str, Any]:
    return {"code": code, **_cut_to_fit(fields, WIRE_BUDGET_BYTES - ENVELOPE_BYTES, _NONE_WHEN_CUT)}


def await_reply(sub: SubagentRecord) -> dict[str, Any]:
    """The subagent.await answer for a finished sub, cut until one frame can carry the whole of it."""

    return _subagent_reply("ok", {name: getattr(sub, name) for name in _AWAIT_FIELDS})


def launch_reply(sub: SubagentRecord, detail: str | None) -> dict[str, Any]:
    """The subagent.spawn answer for a launched sub, cut the same way. detail is as in turn_reply."""

    fields = {name: getattr(sub, name) for name in _LAUNCH_FIELDS}
    if detail is None:
        return _subagent_reply("ok", fields)
    return _subagent_reply("start_unconfirmed", {**fields, "detail": detail})


def _fit_subagents(subs: Sequence[SubagentRecord], sizes: Sequence[int], left: int) -> list[dict[str, Any]]:
    """Keep subs within left bytes: active first, then latest finished; bodies go before entries do."""

    kept: dict[int, dict[str, Any]] = {}
    active = [i for i, sub in enumerate(subs) if sub.completed_at is None]
    finished = [i for i, sub in enumerate(subs) if sub.completed_at is not None]
    finished.sort(key=lambda i: subs[i].completed_at, reverse=True)
    for group in (active, finished):
        slim_sizes: dict[int, int] = {}
        for i in group:
            slim = subs[i]._fields()
            slim.update(prompt="", result=None, truncated_fields=["prompt", "result"])
            size = wire_size(slim) + 1
            if 1 < size <= left:  # a size of 1 is its comma alone: no frame can carry the rest
                kept[i], slim_sizes[i] = slim, size
                left -= size
        for i, size in slim_sizes.items():
            if sizes[i] > 1 and sizes[i] - size <= left:
                kept[i] = wire_copy(subs[i]._fields())[0]
                left -= sizes[i] - size
    return [kept[i] for i in sorted(kept)]


def status_reply(rec: SessionRecord, subs: Sequence[SubagentRecord]) -> dict[str, Any]:
    """The session.status answer: whole when it fits, else both lists cut and marked as cut."""

    budget = WIRE_BUDGET_BYTES - ENVELOPE_BYTES
    sizes = [wire_size(sub._fields()) + 1 for sub in subs]
    total = sum(sizes)
    # Neither list can push the other out: subagents hold at most half unless the session leaves more.
    session, used = session_view(rec, budget - min(total, budget // 2))
    if total <= budget - used and 1 not in sizes:  # one body no frame can carry would lose the whole reply
        return {"code": "ok", "session": session, "subagents": [wire_copy(sub._fields())[0] for sub in subs]}
    return {
        "code": "ok", "session": session, "subagents": _fit_subagents(subs, sizes, budget - used),
        "subagents_truncated": True, "subagent_count": len(subs),
    }


# -- what a Stop records ----------------------------------------------------------------------------
def stop_confirmed(stopper: Callable[[SubagentRecord], Any] | None, sub: SubagentRecord) -> bool:
    """Ask stopper to stop sub. True when nothing of it runs on; an error is unconfirmed, never stopped."""

    if stopper is None:
        return True
    try:
        verdict = stopper(sub)
    except Exception:  # noqa: BLE001 - unconfirmed stop is pending, never stopped
        return False
    return not isinstance(verdict, Mapping) or verdict.get("code") in ("stopped", "ended", None)


class SessionTarget:
    """Pin a session across refresh, policy checks and launch, even if its ids are reused.

    The store creates the agent directory once per root. It keeps the directory through
    status changes and removes it on eviction.
    """

    __slots__ = ("store", "session_id", "thread_id", "root_id", "_agents", "stop_gen")

    def __init__(
        self, orchestrator: CrossFamilyOrchestrator, *, session_id: str | None = None, thread_id: str | None = None,
    ) -> None:
        self.store = orchestrator.store
        self.session_id, self.thread_id, self.root_id = session_id, thread_id, None
        self._agents: object = None
        with self.store._lock:
            self.known()
            self.stop_gen = self.store.stop_generation(session_id) if session_id is not None else 0

    def known(self) -> bool:
        """Whether the ids still name what they first named. Ids that named nothing so far are looked up again."""

        store = self.store
        with store._lock:
            if self._agents is None:
                if self.session_id is not None:
                    ses = store.get_session(self.session_id)
                    self.thread_id = ses.thread_id if ses is not None else None
                self.root_id = store._thread_root.get(self.thread_id)
                self._agents = store._thread_agents.get(self.root_id)
            return self._agents is not None and store._thread_agents.get(self.root_id) is self._agents

    def unknown(self) -> dict[str, Any]:
        """The answer when the ids name nothing, or no longer what they named."""

        if self.session_id is not None:
            return {"code": "session_unknown", "session_id": self.session_id}
        return {"code": "thread_unknown", "detail": self.thread_id}


class StopTarget(SessionTarget):
    """A Stop must keep the callbacks it began with even if the bridge detaches."""

    __slots__ = ("stopper", "session_stopper", "_runs")

    def __init__(
        self, orchestrator: CrossFamilyOrchestrator, *, session_id: str | None = None, thread_id: str | None = None,
    ) -> None:
        self.stopper, self.session_stopper = orchestrator._stopper, orchestrator._session_stopper
        self._runs: frozenset[str] = frozenset()
        super().__init__(orchestrator, session_id=session_id, thread_id=thread_id)

    def _bridge(self) -> Any:
        """The daemon bridge session_stopper belongs to, or None when it is any other callable."""

        bridge = getattr(self.session_stopper, "__self__", None)
        return bridge if getattr(bridge, "stop_session_runs", None) == self.session_stopper else None

    def begin(self) -> tuple[SessionRecord | None, list[SubagentRecord]] | None:
        """Flag the thread as stopping, and its session too when it is a live session's root thread.

        Returns (the session as it was before, the subagents to stop), or None when the target is gone.
        """

        store, bridge = self.store, self._bridge()
        ses = store.get_session_by_thread(self.thread_id)
        runs = bridge.session_run_ids(ses.session_id) if bridge is not None and ses is not None else ()
        with store._lock:
            if not self.known():
                return None
            self._runs = frozenset(runs)  # read while the target was there, so none of them is a later session's
            store.mark_thread_stopping(self.thread_id)
            ses = store.get_session_by_thread(self.root_id)
            if ses is not None and self.thread_id == self.root_id and ses.session_id not in store._terminal_sessions:
                store.mark_session_status(ses.session_id, "stopping")
            return ses, store.descendant_subagents(self.thread_id, active_only=True)

    def owns_run(self, run_id: str) -> bool:
        """Whether run_id, which the bridge listed under the session's id before this call, is the target's.

        The bridge lists runs by session id alone. While the target is there, no other session has had its id.
        Once it is gone, only the runs it had are its own, and not one whose id a later agent holds.
        """

        store = self.store
        with store._lock:
            return self.known() or (
                run_id in self._runs and run_id not in store._root_runs and run_id not in store._run_to_subagent)

    def stop_parent(self, ses: SessionRecord) -> Any:
        """Ask session_stopper to stop ses's own runs. Returns its verdict, or None when it was not asked."""

        if self.session_stopper is None:
            return None
        if self._bridge() is not None:
            return self.session_stopper(ses, owns=self.owns_run)
        store, sid = self.store, ses.session_id
        with store._lock:
            # Any other stopper is told the id alone, and would stop whatever run or session holds it by now. Only
            # a finished session is evicted, so ses has nothing left to stop.
            if not self.known() and (sid in store._root_runs or sid in store._run_to_subagent):
                return None
        return self.session_stopper(ses)

    def stopping(self) -> list[str]:
        """The ids of the target's subagents that are stopping now. An evicted target has none."""

        with self.store._lock:
            subs = self.store.descendant_subagents(self.thread_id, active_only=True) if self.known() else ()
            return [sub.subagent_id for sub in subs if sub.status == "stopping"]

    def mark(self, ses: SessionRecord, status: str) -> None:
        """Set ses's status, unless it was evicted: then its id is nobody's, or another session's."""

        with self.store._lock:
            if self.known():
                self.store.mark_session_status(ses.session_id, status)


def next_to_stop(store: SessionStore, sub: SubagentRecord) -> tuple[str | None, SubagentRecord | None]:
    """Read sub, a snapshot, again right before its stopper is asked. Returns as settle_subagent_stop does.

    One that finished meanwhile is not asked about: once it is evicted, its run id can be a later session's.
    """

    with store._lock:
        now = store.get_subagent(sub.subagent_id)
        if now is None or now.completed_at is not None:
            return ("stopped" if now is not None and now.status == "stopped" else None), None
        return None, now


def settle_subagent_stop(
    store: SessionStore, asked: SubagentRecord, confirmed: bool,
) -> tuple[str | None, SubagentRecord | None]:
    """Record the verdict a stopper gave about asked, a snapshot that may be stale by now.

    Returns (the state the verdict left, or None when it changed nothing, None). A child whose run id was bound
    after the snapshot was not what the stopper confirmed: (None, its record), to be asked about again, unless
    its launch already marked it stopping: it has asked the daemon to stop that run, and has no confirmation yet.
    """

    with store._lock:
        now = store.get_subagent(asked.subagent_id)
        if now is None:  # finished and evicted meanwhile
            return None, None
        if confirmed and now.completed_at is None and now.child_run_id != asked.child_run_id:
            if now.status != "stopping":
                return None, now
            confirmed = False
        if confirmed:
            wanted, final = "stopped", store.complete_subagent(asked.subagent_id, status="stopped", error=None)
        else:
            wanted, final = "stopping", store.mark_subagent_stopping(asked.subagent_id)
        return (wanted if final.status == wanted else None), None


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
            for table in (store._thread_root, store._child_thread_to_subagent):
                table.pop(sub.child_thread_id, None)
            store._thread_stopped.discard(sub.child_thread_id)
    for run_id in store._root_aliases.pop(tid, ()):
        store._agent_aliases.pop((tid, run_id), None)
        store._root_runs.pop(run_id, None)
        store._run_to_subagent.pop(run_id, None)
    for table in (
        store._thread_to_session, store._thread_root, store._thread_seq,
        store._thread_history, store._thread_stop_gen, store._active_subagents_by_root,
    ):
        table.pop(tid, None)
    store._thread_stopped.discard(tid)
    del store._terminal_sessions[sid]
    # A client may be paging from this session; its id stays a valid cursor for a while.
    store._evicted_cursors.append(sid)
