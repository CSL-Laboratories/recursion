"""Internal helpers for ``routes.engines.recursion_loop`` (cancellation, atomic compaction, tool runner)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
import inspect
import json
import math
import threading
import time
from typing import Any

from recursion_core.routes import serving_profile as sp
from recursion_core.routes import usage as u
from recursion_core.routes.engines.local_uds import StreamCancelled, StreamTimeout, ToolCallDelta

__all__ = [
    "CombinedCancel",
    "ToolCallAccumulator",
    "TurnUsageAccumulator",
    "accepts_cancel_event",
    "accumulate_tool_deltas",
    "combine_cancel",
    "compact_history_records",
    "group_history_atomic",
    "openai_messages",
    "openai_tools",
    "run_tool_cancellable",
    "tool_arguments",
    "tool_output",
    "usage_event",
]

_TOOL_POLL_S = 0.02
_CANCEL_GRACE_S = 0.05


class CombinedCancel:
    """Composite cancellation signal triggered when any constituent event is set."""

    __slots__ = ("_events",)

    def __init__(self, events: Sequence[Any]) -> None:
        flat: list[Any] = []
        seen: set[int] = set()
        for item in events:
            if item is None:
                continue
            children = item._events if isinstance(item, CombinedCancel) else (item,)
            for child in children:
                ident = id(child)
                if ident not in seen:
                    seen.add(ident)
                    flat.append(child)
        self._events = tuple(flat)

    def is_set(self) -> bool:
        return any(ev.is_set() for ev in self._events)

    def set(self) -> None:
        for ev in self._events:
            ev.set()

    def wait(self, timeout: float | None = None) -> bool:
        if self.is_set():
            return True
        if timeout is not None:
            try:
                tval = float(timeout)
            except OverflowError:
                tval = math.inf
            if math.isnan(tval) or tval <= 0:
                return self.is_set()
            timeout = None if (math.isinf(tval) or tval > threading.TIMEOUT_MAX) else tval
        if not self._events:
            if timeout is not None:
                threading.Event().wait(timeout)
            return False
        if len(self._events) == 1:
            return bool(self._events[0].wait(timeout))
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            if self.is_set():
                return True
            if deadline is None:
                step = 0.005
            else:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return self.is_set()
                step = min(0.005, rem)
            if self._events[0].wait(step):
                return True


def combine_cancel(*events: Any) -> Any:
    """Return None, a single event, or a ``CombinedCancel`` uniting all non-None events."""
    unique: list[Any] = []
    seen: set[int] = set()
    for ev in events:
        if ev is None:
            continue
        children = ev._events if isinstance(ev, CombinedCancel) else (ev,)
        for child in children:
            ident = id(child)
            if ident not in seen:
                seen.add(ident)
                unique.append(child)
    if not unique:
        return None
    if len(unique) == 1:
        return unique[0]
    return CombinedCancel(unique)


def group_history_atomic(history: Sequence[Mapping[str, Any]]) -> list[list[dict[str, Any]]]:
    """Partition history so each assistant ``tool_calls`` turn stays atomic with its ``role=tool`` replies."""
    items = [dict(entry) for entry in history]
    groups: list[list[dict[str, Any]]] = []
    idx = 0
    total = len(items)
    while idx < total:
        entry = items[idx]
        if entry.get("role") == "assistant" and entry.get("tool_calls"):
            group = [entry]
            idx += 1
            while idx < total and items[idx].get("role") == "tool":
                group.append(items[idx])
                idx += 1
            groups.append(group)
            continue
        groups.append([entry])
        idx += 1
    return groups


def compact_history_records(history: Sequence[Mapping[str, Any]], *, keep_recent: int) -> list[dict[str, Any]]:
    """Compact older history while keeping assistant ``tool_calls`` and matching ``role=tool`` messages atomic."""
    groups = group_history_atomic(history)
    if not groups:
        return []
    keep_groups = min(keep_recent, max(0, len(groups) - 1))
    older_groups, tail_groups = (groups[:-keep_groups], groups[-keep_groups:]) if keep_groups > 0 else (groups, [])
    older = [msg for grp in older_groups for msg in grp]
    tail = [msg for grp in tail_groups for msg in grp]
    # Guard against pre-existing orphan tool records at the start of the preserved tail.
    cut = 0
    while cut < len(tail) and tail[cut].get("role") == "tool":
        cut += 1
    if cut:
        older.extend(tail[:cut])
        del tail[:cut]
    summary = f"Compacted {len(older)} prior messages."
    if older and len(older) <= 4:
        brief = "; ".join(f"{e.get('role', 'msg')}:{str(e.get('content') or '')[:32]}" for e in older)[:100]
        summary = f"{summary} ({brief})"
    return [{"role": "assistant", "content": summary, "compacted_count": len(older)}, *tail]


def accepts_cancel_event(fn: Callable[..., Any]) -> bool:
    """Return True when ``fn`` accepts a ``cancel_event`` keyword argument."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if name == "cancel_event" and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def run_tool_cancellable(
    executor: Callable[..., Any],
    name: str,
    args: Mapping[str, Any],
    *,
    cancel_event: Any,
    deadline_at: float,
    clock: Callable[[], float],
    on_worker: Callable[[threading.Thread], None] | None = None,
    on_worker_done: Callable[[threading.Thread], None] | None = None,
) -> Any:
    """Run one tool invocation with cancellation-aware waiting and deadline enforcement."""
    if cancel_event is not None and cancel_event.is_set():
        raise StreamCancelled("cancelled before tool call")
    if clock() >= deadline_at:
        raise StreamTimeout("deadline exceeded before tool call")
    pass_cancel = accepts_cancel_event(executor)
    tool_cancel = threading.Event()
    effective_cancel = combine_cancel(cancel_event, tool_cancel)
    done = threading.Event()
    box: dict[str, Any] = {}
    state_lock = threading.Lock()
    worker_entered = False
    aborted = False

    def _worker() -> None:
        nonlocal worker_entered
        with state_lock:
            if aborted:
                done.set()
                return
            worker_entered = True
        try:
            if effective_cancel.is_set():
                raise StreamCancelled("cancelled before worker entry")
            if clock() >= deadline_at:
                box["expired"] = True
                return
            if pass_cancel:
                box["output"] = executor(name, args, cancel_event=effective_cancel)
            else:
                box["output"] = executor(name, args)
        except StreamCancelled:
            box["cancelled"] = True
        except Exception as exc:  # noqa: BLE001 - tool exceptions become structured error payloads
            box["error"] = type(exc).__name__
        except BaseException as exc:  # noqa: BLE001 - worker termination must never look like None
            box["error"] = type(exc).__name__
        finally:
            if not any(k in box for k in ("output", "cancelled", "expired", "error")):
                box["error"] = "WorkerTerminated"
            try:
                if on_worker_done is not None:
                    on_worker_done(threading.current_thread())
            finally:
                done.set()

    worker = threading.Thread(target=_worker, name=f"recursion-tool-{name[:24]}", daemon=True)
    registered = False
    try:
        if on_worker is not None:
            on_worker(worker)
            registered = True
        worker.start()
    except BaseException:
        tool_cancel.set()
        should_rollback = False
        with state_lock:
            if not worker_entered:
                aborted = True
                should_rollback = registered
        if should_rollback and on_worker_done is not None:
            on_worker_done(worker)
        raise

    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                tool_cancel.set()
                done.wait(_CANCEL_GRACE_S)
                raise StreamCancelled("cancelled during tool call")
            rem = deadline_at - clock()
            if rem <= 0:
                tool_cancel.set()
                done.wait(_CANCEL_GRACE_S)
                raise StreamTimeout("deadline exceeded during tool call")
            if done.wait(min(_TOOL_POLL_S, rem)):
                break
    except BaseException:
        tool_cancel.set()
        raise

    if cancel_event is not None and cancel_event.is_set():
        tool_cancel.set()
        raise StreamCancelled("cancelled after tool call")
    if box.get("cancelled"):
        raise StreamCancelled("tool signalled cancellation")
    if box.get("expired") or clock() >= deadline_at:
        tool_cancel.set()
        raise StreamTimeout("deadline exceeded after tool call")
    if "error" in box:
        return {"error": box["error"]}
    return box.get("output")


def _usage_payload(connection_id: str, model: str, span: str, raw_usage: Mapping[str, int], *,
                   partial_keys: frozenset[str] = frozenset()) -> dict:
    counts: dict[str, dict] = {}
    for key in u.COUNTS:
        val = u.whole(raw_usage.get(key))
        if val is not None:
            qual = "known" if (val > 0 and key not in partial_keys) else "lower_bound"
            counts[key] = u.measure(val, qual, "observed")
    return u.payload(connection_id, model, span, counts)


def usage_event(engine: str, raw_usage: Mapping[str, int], connection_id: str, model: str,
                profile: sp.Profile, *, span: str = "turn",
                call_usage: Mapping[str, int] | None = None,
                partial_keys: frozenset[str] = frozenset()) -> tuple[dict, float | None]:
    primary = _usage_payload(connection_id, model, span, raw_usage, partial_keys=partial_keys)
    spans: dict[str, dict] = {}
    if call_usage is not None and span != "call":
        spans["call"] = _usage_payload(connection_id, model, "call", call_usage)
    spans[span] = primary
    return u.event(f"{engine}.usage", spans), sp.billed_reuse(profile, primary)


class TurnUsageAccumulator:
    """Aggregate per-call usage across tool rounds and publish one cumulative ``turn`` total."""

    __slots__ = ("_engine", "_conn", "_model", "_profile", "_totals",
                 "_key_rounds", "_saturated", "_rounds", "_pending_call", "_emitted")

    def __init__(self, engine: str, connection_id: str, model: str, profile: sp.Profile) -> None:
        self._engine, self._conn, self._model, self._profile = engine, connection_id, model, profile
        self._totals: dict[str, int] = {}
        self._key_rounds: dict[str, int] = {}
        self._saturated: set[str] = set()
        self._rounds = 0
        self._pending_call: dict[str, int] | None = None
        self._emitted = False

    def record_round(self, raw_usage: Mapping[str, int] | None = None) -> None:
        self._rounds += 1
        clean: dict[str, int] = {}
        if raw_usage:
            for key in u.COUNTS:
                val = u.whole(raw_usage.get(key))
                if val is not None:
                    clean[key] = val
        if not clean:
            self._pending_call = None
            return
        for key, val in clean.items():
            total = self._totals.get(key, 0) + val
            if total > u.MAX_EXACT:
                self._totals[key] = u.MAX_EXACT
                self._saturated.add(key)
            else:
                self._totals[key] = total
            self._key_rounds[key] = self._key_rounds.get(key, 0) + 1
        self._pending_call = clean

    def emit_call(self, events: list[dict]) -> None:
        if self._pending_call is None:
            return
        ev, reuse = usage_event(
            self._engine, self._pending_call, self._conn, self._model, self._profile, span="call",
        )
        if reuse is not None:
            ev["data"]["billed_reuse"] = reuse
        events.append(ev)
        self._pending_call = None

    def emit_turn(self, events: list[dict], *, unread_if_empty: bool = False) -> None:
        if self._emitted:
            return
        if self._totals:
            partial = frozenset(k for k, cnt in self._key_rounds.items() if cnt < self._rounds) | self._saturated
            ev, reuse = usage_event(
                self._engine, self._totals, self._conn, self._model, self._profile,
                span="turn", call_usage=self._pending_call, partial_keys=partial,
            )
            if not partial and reuse is not None:
                ev["data"]["billed_reuse"] = reuse
            events.append(ev)
            self._pending_call = None
            self._emitted = True
        elif unread_if_empty:
            events.append(u.unread(f"{self._engine}.usage", self._conn, self._model, "turn", "no_report"))
            self._emitted = True


class ToolCallAccumulator:
    """Keep only the latest identifiers and argument fragments for each streamed call."""

    __slots__ = ("_by_index",)

    def __init__(self) -> None:
        self._by_index: dict[int, dict[str, Any]] = {}

    def add(self, delta: ToolCallDelta) -> None:
        slot = self._by_index.get(delta.index)
        if slot is None:
            slot = self._by_index[delta.index] = {"id": f"call_{delta.index}", "name": "", "parts": []}
        if delta.call_id:
            slot["id"] = delta.call_id
        if delta.name:
            slot["name"] = delta.name
        if delta.arguments_delta:
            slot["parts"].append(delta.arguments_delta)

    def calls(self) -> list[dict[str, Any]]:
        return [
            {"index": idx, "id": slot["id"], "name": slot["name"], "arguments": "".join(slot["parts"])}
            for idx, slot in sorted(self._by_index.items())
        ]


def accumulate_tool_deltas(deltas: Sequence[ToolCallDelta]) -> list[dict[str, Any]]:
    acc = ToolCallAccumulator()
    for delta in deltas:
        acc.add(delta)
    return acc.calls()


def openai_messages(system_prompt: str, pinned_rules: Sequence[str], facts: Mapping[str, Any],
                    history: Sequence[Mapping[str, Any]], turn_prompt: str) -> list[dict[str, Any]]:
    sys_parts = [system_prompt]
    if pinned_rules:
        sys_parts.append("RULES:\n" + "\n".join(pinned_rules))
    if facts:
        sys_parts.append("FACTS:\n" + json.dumps(dict(facts), sort_keys=True, separators=(",", ":")))
    messages: list[dict[str, Any]] = [{"role": "system", "content": "\n\n".join(sys_parts)}]
    for entry in history:
        msg: dict[str, Any] = {"role": str(entry.get("role", "user"))}
        for key in ("content", "tool_calls", "tool_call_id", "name"):
            if key in entry and entry[key] is not None:
                msg[key] = deepcopy(entry[key]) if key == "tool_calls" else entry[key]
        messages.append(msg)
    if turn_prompt:
        messages.append({"role": "user", "content": turn_prompt})
    return messages


def _finite_number(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("nonfinite tool argument")
    return value


def tool_arguments(raw: object) -> Mapping[str, Any] | None:
    if not isinstance(raw, str):
        return None
    try:
        parsed = json.loads(raw, parse_float=_finite_number, parse_constant=_finite_number) if raw.strip() else {}
    except (ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, Mapping) else {"value": parsed}


def tool_output(output: Any) -> str:
    try:
        if isinstance(output, str):
            output.encode("utf-8")
            return output
        return json.dumps(output, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        return '{"error":"invalid_tool_output"}'


def openai_tools(tools: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [
        {"type": "function", "function": {
            "name": str(t["name"]),
            "description": str(t.get("description", "")),
            "parameters": dict(t.get("parameters", {"type": "object", "properties": {}})),
        }}
        for t in sorted(tools, key=lambda item: str(item.get("name", "")))
    ]
