"""Steer, queue, interrupt and fork live sessions on top of CrossFamilyOrchestrator.

What an engine can do in the middle of a turn is asked of capability_probe(engine), which returns the driver
flags, as a mapping of booleans or as a collection of the flags that are on. With no probe, a probe that fails,
or nobody registered to act on the flag, a method takes the fallback the published method table names for it:
session.steer is queued as the next turn (next_turn), and session.interrupt stops the turn's runs and leaves
the session idle, to be resumed by its next turn (stop_then_resume). The state of the item session.steer answers
with says which it was: queued is the fallback.

The item in an answer has the members of queue.item.v1 and no others. priority, origin and trusted are internal:
items() and the approve callback show them. The session in the answer of session.interrupt and session.fork is a
session.v1, not the store's own form that session.status shows: what the methods keep besides, resume_cursor() and
fork_metadata() tell. Items are held in memory: a restart forgets them, as it forgets the
sessions. Nothing here starts a turn by itself:
deliver_next sends one item when its caller decides the session may go on. An item whose origin is "trigger"
(a schedule, a webhook, a plugin) is never trusted. It is not written into a turn in progress, and
deliver_next holds it until the approve callback it was given accepts exactly that text.

LOCKS. _lock guards this module's tables and is never held while an injector, interrupter, approval, probe or
the orchestrator runs. The store's lock may be taken inside it, never the other way round.
"""

from __future__ import annotations

import copy
import re
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from types import SimpleNamespace

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

    from recursion_core.sessions.store import SessionRecord
    from recursion_core.sessions.subagents import CrossFamilyOrchestrator

    Ask = Callable[[dict[str, Any]], object]  # an injector, an interrupter or an approval

from recursion_core.control.methods import payload_digest
from recursion_core.sessions._session_budgets import StopTarget
from recursion_core.sessions.store import TERMINAL_SESSION_STATUSES, SessionError, strict_text

MAX_QUEUE_DEPTH = 64
STEER_PRIORITY = 0  # the most urgent: a steer that could not go mid-turn is the next turn
DEFAULT_PRIORITY = 5
MAX_PRIORITY = 10
ORIGINS = ("human", "subagent", "trigger")  # most trusted first; an edit can only move an item to the right
_WIRE_KEYS = (  # every member of queue.item.v1, which allows no others
    "item_id", "session_id", "order", "text", "revision", "delivery", "state", "delivery_id", "turn_id", "created_at")
_ORIGIN_KEY = "origin"  # the wire key of who sent a message: one of ORIGINS, never an address
MAX_RECEIPTS = 512

_COMMAND_ID = re.compile(r"[A-Za-z0-9._:-]{8,128}")
_TOKEN = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_RUN_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PENDING_REASON = re.compile(
    r"cgroup_populated|confirm_timeout|confirm_unknown|member_alive|cgroup_changed|cgroup_unknown"
    r"|cleanup_error:[A-Za-z_][A-Za-z0-9_]{0,127}")
_PRINCIPAL_KINDS = ("owner", "device", "session", "plugin", "internal")


def _refusal_code(answer: object) -> bool:
    """Whether an injector or interrupter said no: False, or a mapping whose code is not ok."""
    return answer is False or (isinstance(answer, Mapping) and answer.get("code", "ok") != "ok")


def _timestamp(seconds: float) -> str:
    ms = int(seconds * 1000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ms // 1000)) + f".{ms % 1000:03d}Z"


def _choice(data: Mapping[str, Any], name: str, choices: tuple[str, ...], default: str) -> str:
    value = data.get(name, default)
    if type(value) is not str or value not in choices:
        raise SessionError("request_invalid", name)
    return value


def _priority(data: Mapping[str, Any], default: int) -> int:
    value = data.get("priority", default)
    if type(value) is not int or not 0 <= value <= MAX_PRIORITY:
        raise SessionError("request_invalid", "priority")
    return value


def _public(item: Mapping[str, Any]) -> dict[str, Any]:
    return {key: item[key] for key in _WIRE_KEYS}


def _live_turn(rec: SessionRecord) -> str | None:
    return rec.turns[-1]["turn_id"] if rec.status == "active" and rec.turns else None


def _expect_turn(data: Mapping[str, Any], live: str | None) -> None:
    expected = data.get("expected_turn_id")
    if expected is not None and strict_text(expected, field="expected_turn_id") != live:
        raise SessionError("conflict", "stale_turn")


def _fits(pattern: re.Pattern[str], value: object) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _principal(who: Mapping[str, Any] | None) -> dict[str, str]:
    """who as common.v1 has a principal. None is a call made in this process, for the owner."""
    if who is None:
        return {"kind": "owner", "id": "local"}
    if who.get("kind") not in _PRINCIPAL_KINDS:
        raise SessionError("scope_refused", "principal")
    return {"kind": who["kind"], "id": who["id"] if _fits(_TOKEN, who.get("id")) else "unknown"}


def _turn_run(rec: SessionRecord, turn: Mapping[str, Any]) -> str:
    """The run of turn. One that was launched with its session has the session's id."""
    run_id = (turn.get("metadata") or {}).get("run_id")
    return run_id if _fits(_RUN_ID, run_id) else rec.session_id


def _wire_turn(index: int, turn: Mapping[str, Any], state: str, ended: float | None, run_id: str) -> dict[str, Any]:
    return {
        "turn_id": turn["turn_id"], "index": index, "run_id": run_id, "state": state,
        "started_at": _timestamp(turn["created_at"]), "ended_at": None if ended is None else _timestamp(ended),
        "outcome": {"running": None, "ended": "done"}.get(state, state), "expires_at": None,
        "result": {"code": None, "detail": "", "result_ref": None} if state == "ended" else None,
    }


def _wire_stop(said: Mapping[str, Any], confirmed: bool, run_id: str, repeat: bool) -> dict[str, Any]:
    """What a stopper said, as stop.result.v1. It names one run: one still pending, if any, else the newest stopped."""
    code = "pending" if not confirmed else "ended" if said.get("code") == "ended" else "stopped"
    runs = (*(said.get("pending_runs" if code == "pending" else "stopped_runs") or ()), said.get("run_id"), run_id)
    stop = {"code": code, "run_id": next(run for run in runs if _fits(_RUN_ID, run) or run is run_id), "state": code}
    if code == "stopped":
        stop["repeat"] = repeat
    elif code == "pending":
        reason = said.get("reason")
        stop["reason"] = reason if _fits(_PENDING_REASON, reason) else "confirm_unknown"
    return stop


class SessionSteeringCoordinator:
    """Thread-safe steering, bounded queues, turn interrupts and forks for one orchestrator's sessions."""

    def __init__(
        self, orchestrator: CrossFamilyOrchestrator, *,
        capability_probe: Callable[[str], object] | None = None, max_queue_depth: int = MAX_QUEUE_DEPTH,
    ) -> None:
        if type(max_queue_depth) is not int or max_queue_depth < 1:
            raise ValueError("max_queue_depth")
        self._orch, self._store = orchestrator, orchestrator.store
        self._probe, self._max_depth = capability_probe, max_queue_depth
        self._lock = threading.RLock()
        self._queues: dict[str, SimpleNamespace] = {}  # session id -> thread_id, items, next_order
        self._item_session: dict[str, str] = {}
        self._drivers: dict[tuple[str, str], Ask] = {}  # (kind, session id)
        self._interrupts: dict[str, dict[str, Any]] = {}  # session id -> its last interrupt, the resume cursor
        self._forks: dict[str, dict[str, Any]] = {}  # fork's session id -> what it was forked from
        # session id -> turn id -> (state, when it ended, run id), of the turns the store's record does not say it of
        self._ends: dict[str, dict[str, tuple[str, float, str]]] = {}
        self._receipts: dict[tuple[str, str, str], tuple[str, dict[str, Any] | None]] = {}

    # -- what the engine side registers -----------------------------------------------------------
    def register_injector(self, session_id: str, injector: Ask) -> Callable[[], None]:
        """Register who writes into session_id's turn in progress. Returns the function that takes it back.

        injector(payload) returns once the engine has taken the message. False, or a mapping with a code other
        than ok, says that nothing was written. An exception leaves the outcome unknown.
        """
        return self._register("injector", session_id, injector)

    def register_interrupter(self, session_id: str, interrupter: Ask) -> Callable[[], None]:
        """Register who can pause session_id's turn in progress. It answers as an injector does, and starts no turn."""
        return self._register("interrupter", session_id, interrupter)

    def _register(self, kind: str, session_id: str, fn: Ask) -> Callable[[], None]:
        key = kind, strict_text(session_id, field="session_id")
        if not callable(fn):
            raise TypeError(kind)
        with self._lock:
            self._purge_locked()
            self._drivers[key] = fn

        def release() -> None:
            with self._lock:
                if self._drivers.get(key) is fn:
                    del self._drivers[key]

        return release

    def _supports(self, engine: str, flag: str) -> bool | None:
        """Whether engine declares flag on or off; None when nothing is declared."""
        if self._probe is None:
            return None
        try:
            flags = self._probe(engine)
            value = flags.get(flag) if isinstance(flags, Mapping) else flag in flags or None
            return value if type(value) is bool else None
        except Exception:  # noqa: BLE001 - a broken probe declares nothing, and the fallback is taken
            return None

    def _purge_locked(self) -> None:
        """Forget what belonged to sessions the store has evicted."""
        for sid in {*self._queues, *self._interrupts, *self._forks, *self._ends, *(sid for _, sid in self._drivers)}:
            if self._store.get_session(sid) is None:
                self._drop_queue_locked(sid)
                self._interrupts.pop(sid, None)
                self._forks.pop(sid, None)
                self._ends.pop(sid, None)
                for kind in ("injector", "interrupter"):
                    self._drivers.pop((kind, sid), None)

    def _drop_queue_locked(self, sid: str) -> None:
        queue = self._queues.pop(sid, None)
        for item_id in queue.items if queue is not None else ():
            self._item_session.pop(item_id, None)

    def _queue_locked(self, rec: SessionRecord) -> SimpleNamespace:
        queue = self._queues.get(rec.session_id)
        if queue is None or queue.thread_id != rec.thread_id:  # a later session under the same id starts afresh
            self._purge_locked()
            self._drop_queue_locked(rec.session_id)
            queue = self._queues[rec.session_id] = SimpleNamespace(thread_id=rec.thread_id, items={}, next_order=1)
        return queue

    def _session(self, data: Mapping[str, Any], *, live: bool = True) -> SessionRecord:
        """The session data names, refreshed. With live, one that is stopping or finished is refused."""
        sid = strict_text(data.get("session_id"), field="session_id")
        self._orch.refresh(sid)
        rec = self._store.get_session(sid)
        if rec is None:
            raise SessionError("session_unknown", sid)
        if live and (rec.status == "stopping" or rec.status in TERMINAL_SESSION_STATUSES):
            raise SessionError("conflict", "session_not_active")
        return rec

    def _command(self, method: str, target: str, params: Mapping[str, Any] | None, body: Callable) -> dict[str, Any]:
        """Run body once per command id and target. A refusal keeps no receipt, so it can be asked again."""
        key, answer = None, None
        try:
            if not isinstance(params, Mapping) or any(type(name) is not str for name in params):
                raise SessionError("request_invalid", "params")
            data = dict(params)
            if data.get("command_id") is not None:
                named, digest = self._identify(method, target, data)
                with self._lock:
                    held = self._receipts.get(named)
                    if held is None:
                        key = named
                        self._receipts[key] = digest, None
                if held is not None:
                    if held[0] != digest or held[1] is None:
                        raise SessionError(
                            "conflict", "command_id_reused" if held[0] != digest else "command_in_flight")
                    return copy.deepcopy(held[1])
            answer = body(data)
            return answer
        except SessionError as err:
            return err.answer()
        finally:
            if key is not None:
                self._settle_receipt(key, answer)

    @staticmethod
    def _identify(method: str, target: str, data: dict[str, Any]) -> tuple[tuple[str, str, str], str]:
        command_id = data["command_id"]
        if type(command_id) is not str or not _COMMAND_ID.fullmatch(command_id):
            raise SessionError("request_invalid", "command_id")
        try:
            return (method, strict_text(data.get(target), field=target), command_id), payload_digest(data)
        except ValueError:  # no canonical text, so no stable command
            raise SessionError("request_invalid", "params") from None

    def _settle_receipt(self, key: tuple[str, str, str], answer: dict[str, Any] | None) -> None:
        with self._lock:
            digest, _ = self._receipts.pop(key)
            if answer is not None and answer.get("code") in ("ok", "pending"):
                self._receipts[key] = digest, copy.deepcopy(answer)
            settled = [k for k, (_digest, kept) in self._receipts.items() if kept is not None]
            for old in settled[:max(0, len(self._receipts) - MAX_RECEIPTS)]:
                del self._receipts[old]

    # -- queue items (the caller holds _lock) -----------------------------------------------------
    def _add_locked(
        self, rec: SessionRecord, text: str, *, priority: int, source: str, delivery: str, state: str = "queued",
    ) -> dict[str, Any]:
        queue = self._queue_locked(rec)
        if state == "queued" and self._full_locked(queue):  # a direct write waits for no turn, so it needs no room
            raise SessionError("conflict", "queue_full")
        item = {
            "item_id": f"qi-{uuid.uuid4().hex[:16]}", "session_id": rec.session_id, "order": queue.next_order,
            "text": text, "revision": 1, "delivery": delivery, "state": state,
            "delivery_id": None if state == "queued" else f"dlv-{uuid.uuid4().hex[:16]}", "turn_id": None,
            "created_at": _timestamp(self._store._clock()), "priority": priority, _ORIGIN_KEY: source,
            "trusted": source != "trigger",
        }
        queue.next_order += 1
        queue.items[item["item_id"]] = item
        self._item_session[item["item_id"]] = rec.session_id
        return item

    def _full_locked(self, queue: SimpleNamespace, besides: dict[str, Any] | None = None) -> bool:
        """Whether the items other than besides leave no room. One being delivered keeps its place: it may return."""
        return sum(item["state"] in ("queued", "delivering") and item is not besides
                   for item in queue.items.values()) >= self._max_depth

    def _move_locked(self, item: dict[str, Any], state: str, turn_id: str | None = None) -> dict[str, Any]:
        """Change item's state, drop the oldest finished items past the bound, and return item's public form."""
        item.update(state=state, revision=item["revision"] + 1, turn_id=turn_id)
        if state in ("queued", "cancelled", "delivering"):
            item["delivery_id"] = f"dlv-{uuid.uuid4().hex[:16]}" if state == "delivering" else None
        queue = self._queues.get(item["session_id"])
        done = [i for i in queue.items.values() if i["state"] not in ("queued", "delivering")] if queue else []
        for old in done[:max(0, len(done) - self._max_depth)]:
            del queue.items[old["item_id"]], self._item_session[old["item_id"]]
        return _public(item)

    def _editable_locked(self, data: Mapping[str, Any]) -> dict[str, Any]:
        item_id = strict_text(data.get("item_id"), field="item_id")
        expected = data.get("expected_revision")
        if type(expected) is not int or expected < 1:
            raise SessionError("request_invalid", "expected_revision")
        queue = self._queues.get(self._item_session.get(item_id, ""))
        item = queue.items.get(item_id) if queue is not None else None
        if item is None:
            raise SessionError("item_unknown", item_id)
        if item["state"] != "queued" or item["revision"] != expected:
            raise SessionError("conflict", "item_not_queued" if item["state"] != "queued" else "stale_revision")
        return item

    def items(self, session_id: str) -> list[dict[str, Any]]:
        """Copies of session_id's items, internal members included, in the order they were made."""
        with self._lock:
            return [dict(i) for i in self._queues[session_id].items.values()] if session_id in self._queues else []

    def item_session(self, item_id: object) -> str | None:
        """The id of the session item_id is queued for, or None."""
        with self._lock:
            return self._item_session.get(item_id) if type(item_id) is str else None

    # -- session.steer ----------------------------------------------------------------------------
    def session_steer(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        """Write text into the turn in progress, or queue it ahead of everything else as the next turn."""
        return self._command("session.steer", "session_id", params, self._steer)

    def _steer(self, data: dict[str, Any]) -> dict[str, Any]:
        text = strict_text(data.get("text"), field="text", max_bytes=self._store._max_message_bytes)
        source = _choice(data, _ORIGIN_KEY, ORIGINS, "human")
        if source == "trigger":  # a steer runs under approvals already given to the turn it joins
            raise SessionError("scope_refused", "untrusted_origin")
        rec = self._session(data)
        live = _live_turn(rec)
        _expect_turn(data, live)
        mid_turn = live is not None and self._supports(rec.engine, "mid_turn_input") is True
        with self._lock:
            injector = self._drivers.get(("injector", rec.session_id)) if mid_turn else None
            item = self._add_locked(rec, text, priority=STEER_PRIORITY, source=source, delivery="steer",
                                    state="queued" if injector is None else "delivering")
            if injector is None:
                return {"code": "ok", "item": _public(item)}
        state = "outcome_unknown"  # also of a write that an exception cut short: it may have been sent
        try:
            answer = injector({
                "session_id": rec.session_id, "turn_id": live, "item_id": item["item_id"],
                "delivery_id": item["delivery_id"], "text": text, _ORIGIN_KEY: source,
            })
            state = "queued" if _refusal_code(answer) else "delivered"
        except Exception:  # noqa: BLE001 - reported as the item's state
            pass
        finally:
            with self._lock:
                full = state == "queued" and self._full_locked(self._queue_locked(rec), besides=item)
                done = self._move_locked(
                    item, "cancelled" if full else state, live if state == "delivered" else None)
        if full:  # nothing was written and there is no room to wait in
            raise SessionError("conflict", "queue_full")
        return {"code": "ok", "item": done}

    # -- session.queue, queue.update, queue.cancel ------------------------------------------------
    def session_queue(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        """Queue text for a later turn. The lowest priority number goes first, then the oldest item."""
        return self._command("session.queue", "session_id", params, self._enqueue)

    def _enqueue(self, data: dict[str, Any]) -> dict[str, Any]:
        text = strict_text(data.get("text"), field="text", max_bytes=self._store._max_message_bytes)
        priority, source = _priority(data, DEFAULT_PRIORITY), _choice(data, _ORIGIN_KEY, ORIGINS, "human")
        rec = self._session(data)
        with self._lock:
            return {"code": "ok", "item": _public(
                self._add_locked(rec, text, priority=priority, source=source, delivery="next_turn"))}

    def queue_update(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        """Edit an item that is still queued, at the revision its caller read.

        origin is who edits. The item keeps the less trusted of the two origins, so no edit launders one.
        """
        return self._command("queue.update", "item_id", params, self._update)

    def _update(self, data: dict[str, Any]) -> dict[str, Any]:
        if not {"text", "priority", "delivery"} & data.keys():
            raise SessionError("request_invalid", "no_change")
        editor = _choice(data, _ORIGIN_KEY, ORIGINS, "human")
        with self._lock:
            item = self._editable_locked(data)
            text = strict_text(data.get("text", item["text"]), field="text", max_bytes=self._store._max_message_bytes)
            delivery = _choice(data, "delivery", ("next_turn", "steer"), item["delivery"])
            source = max(item[_ORIGIN_KEY], editor, key=ORIGINS.index)
            urgent = data.get("delivery") == "steer"  # an item that waits is steered by being the next turn
            if urgent and source == "trigger":
                raise SessionError("scope_refused", "untrusted_origin")
            priority = _priority(data, STEER_PRIORITY if urgent else item["priority"])
            item.update({"text": text, "delivery": delivery, "priority": priority, _ORIGIN_KEY: source,
                         "trusted": source != "trigger"})
            return {"code": "ok", "item": self._move_locked(item, "queued")}

    def queue_cancel(self, params: Mapping[str, Any] | None) -> dict[str, Any]:
        """Withdraw an item that is still queued, at the revision its caller read."""
        return self._command("queue.cancel", "item_id", params, self._cancel)

    def _cancel(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return {"code": "ok", "item": self._move_locked(self._editable_locked(data), "cancelled")}

    # -- delivery ---------------------------------------------------------------------------------
    def deliver_next(self, session_id: str, *, approve: Ask | None = None) -> dict[str, Any]:
        """Send session_id's next item as a turn. Called by whoever decides that the session may go on.

        approve(item) is asked about an untrusted item, and only True sends it. Items left waiting for it do not
        block the trusted ones behind them; when nothing else is left, held_items counts them.

        A start that failed or is unconfirmed (start_failed, start_unconfirmed) may have sent the item: it becomes
        outcome_unknown, which is final, and is not sent again.
        """
        try:
            rec = self._session({"session_id": session_id}, live=False)
            if rec.status in ("stopping", "stopped"):
                raise SessionError("conflict", "session_not_active")
            if _live_turn(rec) is not None:
                raise SessionError("busy", "turn_in_progress")
            item = self._claim_next(rec, approve)
            if item is not None:
                return self._send(rec, item)
            held = [i for i in self.items(rec.session_id) if i["state"] == "queued"]
            return {"code": "ok", "item": None, "held_items": len(held)}
        except SessionError as err:
            return err.answer()

    def _claim_next(self, rec: SessionRecord, approve: Ask | None) -> dict[str, Any] | None:
        refused: set[str] = set()
        while True:
            with self._lock:
                ready = [item for item in self._queue_locked(rec).items.values() if item["state"] == "queued" and (
                    item["trusted"] or (approve is not None and item["item_id"] not in refused))]
                if not ready:
                    return None
                item = min(ready, key=lambda i: (i["priority"], i["order"]))
                if item["trusted"]:
                    return self._claim_locked(rec, item)
                shown = dict(item)
            try:
                approved = approve(dict(shown)) is True
            except Exception:  # noqa: BLE001 - an approval that failed was not given
                approved = False
            with self._lock:
                if approved and item == shown:  # what was approved is still what is queued
                    return self._claim_locked(rec, item)
                refused.add(shown["item_id"])

    def _claim_locked(self, rec: SessionRecord, item: dict[str, Any]) -> dict[str, Any]:
        if any(other["state"] == "delivering" for other in self._queue_locked(rec).items.values()):
            raise SessionError("busy", "delivery_in_progress")
        self._move_locked(item, "delivering")
        return item

    def _send(self, rec: SessionRecord, item: dict[str, Any]) -> dict[str, Any]:
        state, turn_id, answer = "outcome_unknown", None, None
        try:
            # expected_revision: a turn or a Stop since the session was read refuses this one, unsent.
            answer = self._orch.session_turn({
                "session_id": rec.session_id, "prompt": item["text"], "expected_revision": rec.revision,
                "client_key": item["delivery_id"],
                "metadata": {
                    "queue_item_id": item["item_id"], _ORIGIN_KEY: item[_ORIGIN_KEY], "trusted": item["trusted"]},
            })
            turn, code = answer.get("turn") or {}, answer.get("code")
            if code == "ok" and (turn.get("metadata") or {}).get("unconfirmed"):
                code = "start_unconfirmed"
            if code == "ok":
                state, turn_id = "delivered", turn.get("turn_id")
            elif code not in ("start_failed", "start_unconfirmed"):  # refused before the launch, so it was not sent
                state = "queued"
        finally:
            with self._lock:
                done = self._move_locked(item, state, turn_id)
        if state == "delivered":
            return {"code": "ok", "item": done, "run_id": answer.get("run_id")}
        out = {"code": code, "detail": answer.get("detail", ""), "item": done}
        if answer.get("run_id") is not None:  # a run that may be live: its caller can look at it, or stop it
            out["run_id"] = answer["run_id"]
        return out

    # -- a session in an answer, as session.v1 ------------------------------------------------------
    def _turn_ends(self, rec: SessionRecord) -> dict[str, tuple[str, float | None, str]]:
        """turn id -> (state, when it ended, run id) of rec's turns.

        The store keeps no end of a turn. One that nothing here cut short ended at the latest when the next turn
        began, or, for the last one, at the last change of its session.
        """
        with self._lock:
            known = dict(self._ends.get(rec.session_id, ()))
        last = {"active": "running", "stopping": "running", "stopped": "stopped"}.get(rec.status, "ended")
        ends = {}
        for n, turn in enumerate(rec.turns, 1):
            state, ended = ("ended", rec.turns[n]["created_at"]) if n < len(rec.turns) else (last, rec.updated_at)
            ends[turn["turn_id"]] = known.get(turn["turn_id"]) or (
                state, None if state == "running" else max(ended, turn["created_at"]), _turn_run(rec, turn))
        return ends

    def _end_turn(self, rec: SessionRecord, turn_id: str, state: str) -> None:
        turn = next(turn for turn in rec.turns if turn["turn_id"] == turn_id)
        with self._lock:
            if rec.session_id not in self._ends:
                self._purge_locked()
            self._ends.setdefault(rec.session_id, {})[turn_id] = (
                state, max(rec.updated_at, turn["created_at"]), _turn_run(rec, turn))

    def _bridge(self, target: StopTarget | None = None) -> Any:
        """The daemon bridge that keeps interrupted runs aside, or None when nothing does.

        With target, the one that was wired when target was read still counts after a detach.
        """
        wired = (self._orch._session_stopper, self._orch._refresh_hook, target and target.session_stopper)
        owners = (getattr(fn, "__self__", None) for fn in wired)
        return next((owner for owner in owners if hasattr(owner, "set_runs_aside")), None)

    def _view(
        self, rec: SessionRecord, pending_run: str | None = None, target: StopTarget | None = None,
    ) -> dict[str, Any]:
        """rec as session.v1. pending_run is the run whose Stop is not confirmed, if there is one."""
        sid, ends = rec.session_id, self._turn_ends(rec)
        turns = [_wire_turn(n, turn, *ends[turn["turn_id"]]) for n, turn in enumerate(rec.turns)]
        active = turns[-1] if turns and turns[-1]["state"] == "running" else None
        state = {"active": "idle" if active is None else "live", "idle": "idle", "stopping": "stop_pending"}.get(
            rec.status, "ended")
        run_id = None
        if state == "idle":  # its worker can outlive the turn, and only the daemon knows
            bridge = self._bridge(target)
            run_id = bridge.live_run(sid) if bridge is not None else None
        elif state != "ended":
            run_id = pending_run or (turns[-1]["run_id"] if turns else sid)
        with self._lock:
            cause = self._forks.get(sid)
        return {
            "session_id": sid, "created_at": _timestamp(rec.created_at), "tenant": rec.tenant,
            "principal": _principal(cause["forked_by"] if cause is not None else None),
            "parent_session_id": rec.parent_session_id,
            "spawn_kind": "fork" if cause is not None else "root" if rec.parent_session_id is None else "child",
            "state": state, "workspace": None,
            "route": {"engine": rec.engine, "model": None, "connection": {"kind": "passthrough", "id": rec.engine}},
            "engine_session_id": None, "worker": None if run_id is None else {"run_id": run_id, "alive": True},
            "active_turn_id": None if active is None else active["turn_id"], "turns": turns,
            "budget": {"cap_usd": 0}, "revision": rec.revision,
        }

    # -- session.interrupt ------------------------------------------------------------------------
    def session_interrupt(
        self, params: Mapping[str, Any] | None, *, requested_by: Mapping[str, Any] | None = None,
        stop_target: StopTarget | None = None,
    ) -> dict[str, Any]:
        """Interrupt the turn in progress and leave the session idle, ready for its next turn.

        Only the turn is interrupted: subagents it started go on. A Stop that is not confirmed answers pending and
        leaves the session stopping; asking again settles it. requested_by is the principal the server derived for
        the caller; one named in params is never read. stop_target is the session params names, when the caller had
        to refresh before this.
        """
        return self._command("session.interrupt", "session_id", params,
                             lambda data: self._interrupt(data, _principal(requested_by), stop_target))

    def resume_cursor(self, session_id: str) -> int | None:
        """The index of the turn an interrupt ended, until a later turn has begun."""
        with self._lock:
            mark, rec = self._interrupts.get(session_id), self._store.get_session(session_id)
        here = mark is not None and rec is not None and (rec.thread_id, len(rec.turns)) == (
            mark["thread_id"], mark["turn_index"])
        return mark["turn_index"] if here else None

    def _interrupt(
        self, data: dict[str, Any], asker: dict[str, str], stop_target: StopTarget | None = None,
    ) -> dict[str, Any]:
        sid = strict_text(data.get("session_id"), field="session_id")
        # Read before anything here can wait: a detach meanwhile unwires the stopper, and no stopper confirms all.
        target = stop_target if stop_target is not None else StopTarget(self._orch, session_id=sid)
        self._session(data, live=False)
        with self._orch._turn_lock(sid):  # no turn starts between reading the live turn and stopping it
            with self._store._lock:
                rec = self._store.get_session(sid) if target.known() else None
                gen = self._store.stop_generation(sid)
            with self._lock:
                mark = self._interrupts.get(sid)
            if rec is None:  # or evicted, and its id is a later session's
                raise SessionError("session_unknown", sid)
            again = (mark is not None and mark["pending"] and mark["thread_id"] == rec.thread_id
                     and mark["stop_gen"] == gen and len(rec.turns) == mark["turn_index"])
            if not again and (rec.status == "stopping" or rec.status in TERMINAL_SESSION_STATUSES):
                raise SessionError("conflict", "session_not_active")
            # An interrupt left pending is settled by who was asked then, when nobody else is wired by now.
            target.session_stopper = (
                target.session_stopper or self._orch._session_stopper or (mark["stopper"] if again else None))
            live = mark["turn_id"] if again else _live_turn(rec)
            _expect_turn(data, live)
            if live is None:
                return {"code": "ok", "session": self._view(rec, target=target),
                        "interrupt": {"turn_id": None, "requested_by": asker, "outcome": "no_live_turn"}}
            mark = {"thread_id": rec.thread_id, "turn_id": live, "turn_index": len(rec.turns), "stop_gen": gen,
                    "pending": True, "stopper": target.session_stopper}
            with self._lock:
                self._interrupts[sid] = mark
            if not again and self._pause(rec, live):
                stop, rec = None, self._leave_idle(rec, gen, target)
            else:
                stop, rec = self._stop_turn(rec, gen, again, target)
            mark["pending"] = pending = stop is not None and stop["code"] == "pending"
            if not pending:
                mark["stopper"] = None
                self._end_turn(rec, live, "interrupted" if stop is None else stop["code"])
            session = self._view(rec, stop["run_id"] if pending else None, target)
        outcome = "delivered" if stop is None else "fell_back_to_stop"
        return {"code": "pending" if pending else "ok", "session": session,
                "interrupt": {"turn_id": live, "requested_by": asker, "outcome": outcome},
                **({} if stop is None else {"stop": stop})}

    def _pause(self, rec: SessionRecord, turn_id: str) -> bool:
        """Ask the engine to end the turn. False, or any failure, is followed by the Stop, which is stronger."""
        with self._lock:
            interrupter = self._drivers.get(("interrupter", rec.session_id))
        if interrupter is None or self._supports(rec.engine, "interrupt") is not True:
            return False
        try:
            return not _refusal_code(interrupter({"session_id": rec.session_id, "turn_id": turn_id}))
        except Exception:  # noqa: BLE001 - not confirmed, so the turn is stopped
            return False

    def _leave_idle(self, rec: SessionRecord, gen: int, target: StopTarget) -> SessionRecord:
        """Settle rec as idle, also over the runs its engine kept alive when it ended the turn."""
        bridge = self._bridge(target)
        if bridge is not None:  # first, so no refresh in between reads the session as active from those runs
            bridge.set_runs_aside(rec.session_id)
        try:
            return self._settle(rec, gen, "idle")
        except SessionError:  # a real Stop won, and the session is stopped only when these runs are
            if bridge is not None:
                bridge.take_runs_back(rec.session_id)
            raise

    def _stop_turn(
        self, rec: SessionRecord, gen: int, again: bool, target: StopTarget,
    ) -> tuple[dict[str, Any], SessionRecord]:
        """Stop rec's runs through target's stopper, which a detach since it was read does not take away."""
        bridge, sid = target._bridge(), rec.session_id
        if bridge is not None:  # as while a turn of sid is launching: the bridge leaves its status alone
            with bridge._lock:
                bridge._pending_turn_sessions[sid] = bridge._pending_turn_sessions.get(sid, 0) + 1
        try:
            try:
                verdict = target.stop_parent(rec)  # None when no stopper was wired
            except Exception:  # noqa: BLE001 - an unconfirmed Stop is pending, never stopped
                verdict = {"code": "pending"}
            said = verdict if isinstance(verdict, Mapping) else {}
            confirmed = said.get("code") in ("stopped", "ended", None)
            if confirmed and bridge is not None:
                # The bridge derives a session's status from its runs, and one stopped run makes it stopped for
                # good. These runs are over; the next turn brings the session a run of its own.
                with bridge._lock:
                    bridge._session_runs.pop(sid, None)
            rec = self._settle(rec, gen, "idle" if confirmed else "stopping")
        finally:
            if bridge is not None:
                bridge._release_pending_turn(sid)
        return _wire_stop(said, confirmed, _turn_run(rec, rec.turns[-1]), again), rec

    def _settle(self, rec: SessionRecord, gen: int, status: str) -> SessionRecord:
        """Set rec's status, unless a real Stop has been asked for since gen was read: that one wins."""
        store, sid = self._store, rec.session_id
        with store._lock:
            now = store.get_session(sid)
            if now is None or now.thread_id != rec.thread_id:
                raise SessionError("session_unknown", sid)
            if store.stop_generation(sid) != gen:
                raise SessionError("conflict", "session_stopped")
            if status == "idle" and store.is_thread_stopped(rec.thread_id):
                store.mark_session_status(sid, "active")  # the only status that lifts the thread's stop flag
            return store.mark_session_status(sid, status)

    # -- session.fork -----------------------------------------------------------------------------
    def session_fork(
        self, params: Mapping[str, Any] | None, *, requested_by: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Branch a session after at_turn of its turns, or after the turn whose id at names.

        The branch is a session of its own over a copy of those turns. It is the record that is copied: the
        engine's own conversation is not. An engine that declares fork off is refused, as the table says.
        requested_by, as for session_interrupt, is the principal of the branch.
        """
        return self._command("session.fork", "session_id", params,
                             lambda data: self._fork(data, _principal(requested_by)))

    def fork_metadata(self, session_id: str) -> dict[str, Any] | None:
        """What session_id was forked from, or None when it is no fork."""
        with self._lock:
            return copy.deepcopy(self._forks.get(session_id))

    def _fork(self, data: dict[str, Any], asker: dict[str, str]) -> dict[str, Any]:
        store, source = self._store, self._session(data, live=False)
        if ("at" in data) == ("at_turn" in data):
            raise SessionError("request_invalid", "at_turn")
        if self._supports(source.engine, "fork") is False:
            raise SessionError("unsupported", "fork")
        self._orch._check_route_policy({
            "kind": "session.fork", "engine": source.engine, "family": source.family, "tenant": source.tenant})
        at_turn = data.get("at_turn")
        if "at" in data:
            at_turn = next((n for n, turn in enumerate(source.turns, 1) if turn["turn_id"] == data["at"]), None)
        if type(at_turn) is not int or not 0 <= at_turn <= len(source.turns):
            raise SessionError("request_invalid", "at" if "at" in data else "at_turn")
        turns, ends = copy.deepcopy(source.turns[:at_turn]), self._turn_ends(source)
        with store._lock:  # no reader sees the branch before its turns are in it
            fork = store.create_session(
                engine=source.engine, family=source.family, tenant=source.tenant, parent_session_id=source.session_id)
            store._sessions[fork.session_id] = fork._replace(turns=turns)
            fork = store.mark_session_status(fork.session_id, "idle")
        cause = {
            "source_session_id": source.session_id, "source_thread_id": source.thread_id,
            "source_revision": source.revision, "at_turn": at_turn,
            "at_turn_id": turns[-1]["turn_id"] if turns else None, "forked_at": fork.created_at,
            "forked_by": asker,
        }
        kept = {turn["turn_id"]: ends[turn["turn_id"]] for turn in turns}
        for turn_id, (state, _ended, run_id) in kept.items():
            if state == "running":  # it goes on in the source alone: in the branch it was cut short here
                kept[turn_id] = "interrupted", fork.created_at, run_id
        with self._lock:
            self._purge_locked()
            self._forks[fork.session_id], self._ends[fork.session_id] = cause, kept
        return {"code": "ok", "session": self._view(fork)}
