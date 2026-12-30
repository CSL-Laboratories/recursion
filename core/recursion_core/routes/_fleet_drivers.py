"""Shared JSONL/stdio CLI drivers and adapters for the multi-CLI engine fleet.

Every adapter speaks the ``recursion.route/v0`` contract through an injected ``launcher``
callable; nothing here spawns processes directly, reads credential files, or mutates
``os.environ``. Model output text is treated strictly as untrusted payload and is never
scanned for rate-limit, quota, or authentication keywords.
"""

from __future__ import annotations

import json
import math
import re
import sys
import time
from collections import Counter, deque
from collections.abc import Callable, Mapping
from typing import NamedTuple

from recursion_core.child_env import profile_for
from recursion_core.routes import contract as c
from recursion_core.routes import usage as u
from recursion_core.routes.base import Deadline, RouteAdapter, _Protocol, scalar
from recursion_core.routes.engines import opencode as oc
from recursion_core.routes.launch import ReadTimeout, child_env

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SURROGATE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")
_MAX_MODEL_LEN = 256
_MISSING = object()
_MAX_TURN_LIMITS = 32  # buckets one turn can fence, so a vendor cannot grow the breaker without end
_EXACT_STEPS = 4096  # text offsets compared before a repetitive payload keeps only the likeliest _MAX_OFFSETS
_MAX_OFFSETS = 4
_TOOL_CALLS = frozenset({"toolCall", "tool_call", "toolUse", "tool_use", "functionCall", "function_call"})

_LIMIT_ERROR_TAGS = frozenset({"rate_limit", "rate_limit_exceeded", "plan_limit", "usage_limit_exceeded"})
_AUTH_ERROR_TAGS = frozenset({"auth_failed", "authentication_failed", "unauthorized", "oauth_token_expired"})
_SAFE_ERROR_TAGS = frozenset({
    "api_error", "context_overflow", "content_filter", "engine_error", "internal_error",
    "invalid_request", "overloaded", "permission_denied", "timeout", "tool_error", "transport_error",
})

DEVIN_SCRUB = ("DEVIN_API_KEY", "DEVIN_HOME", "DEVIN_BASE_URL", "DEVIN_AUTH_TOKEN")
DEVIN_API_KEY_ENV = ("DEVIN_API_KEY",)


def validate_binary(binary: object, default: str) -> str:
    """Validate an optional executable override; refuse empty or control-byte values."""
    if binary is None:
        return default
    if not isinstance(binary, str) or not binary or _CONTROL.search(binary) or _SURROGATE.search(binary):
        raise ValueError("binary must be a non-empty string without control bytes")
    return binary


def validate_model(model: object) -> str:
    """Validate a model identifier before placing it into argv."""
    if (
        not isinstance(model, str)
        or not model
        or len(model) > _MAX_MODEL_LEN
        or model.startswith("-")
        or _CONTROL.search(model)
        or _SURROGATE.search(model)
        or any(ch.isspace() for ch in model)
    ):
        raise c.RouteError(c.LAUNCH_REFUSED, "model")
    return model


def _count_measure(value: object) -> dict:
    number = u.whole(value)
    if number is None:
        return u.unknown()
    return u.measure(number, "known" if number > 0 else "lower_bound", "observed")


def _cost_measure(value: object) -> dict:
    if type(value) is int:
        number: int | float | None = u.whole(value)
    elif type(value) is float and math.isfinite(value) and value >= 0:
        number = value
    else:
        number = None
    if number is None:
        return u.unknown()
    return u.measure(number, "known" if number > 0 else "lower_bound", "modelled")


def _first_present(raw: Mapping, *keys: str) -> object:
    for key in keys:
        if key in raw and raw[key] is not None:
            return raw[key]
    return None


def usage_event_from_dict(engine: str, raw: object, connection_id: str, model: str | None,
                          *, span: str = "turn") -> dict | None:
    """Convert a typed usage/stats object from a JSONL frame into a canonical ``routes.usage`` event."""
    if not isinstance(raw, Mapping):
        return None
    input_val = _first_present(raw, "input_tokens", "input")
    output_val = u.whole(_first_present(raw, "output_tokens", "output"))
    reasoning_val = u.whole(_first_present(raw, "reasoning_tokens", "thoughts", "reasoning"))
    cache_read_val = _first_present(raw, "cache_read_tokens", "cacheRead", "cached")
    cache_write_val = _first_present(raw, "cache_write_tokens", "cacheWrite")
    counts = {
        "input_tokens": _count_measure(input_val),
        "reasoning_tokens": _count_measure(reasoning_val),
        "cache_read_tokens": _count_measure(cache_read_val),
        "cache_write_tokens": _count_measure(cache_write_val),
    }
    if output_val is not None and reasoning_val is not None and output_val + reasoning_val <= u.MAX_EXACT:
        total_out = output_val + reasoning_val
        counts["output_tokens"] = u.measure(total_out, "known" if total_out > 0 else "lower_bound", "observed")
    elif output_val is not None or reasoning_val is not None:
        chosen = max(v for v in (output_val, reasoning_val) if v is not None)
        counts["output_tokens"] = u.measure(chosen, "lower_bound", "observed")
    else:
        counts["output_tokens"] = u.unknown()
    raw_cost = raw.get("cost_usd")
    if raw_cost is None:
        alt_cost = raw.get("cost")
        raw_cost = alt_cost.get("total") if isinstance(alt_cost, Mapping) else alt_cost
    cost = _cost_measure(raw_cost)
    payload = u.payload(connection_id, model, span, counts, cost)
    if all(payload[name] == u.unknown() for name in (*u.COUNTS, "cost_usd")):
        return None
    return u.event(f"{engine}.usage", {span: payload})


def _read_raw_line(process, deadline_at: float, clock: Callable[[], float]) -> str | None:
    remaining = deadline_at - clock()
    if remaining <= 0:
        raise Deadline()
    try:
        return process.read_line(remaining)
    except ReadTimeout:
        raise Deadline() from None


def _read_json_object(process, deadline_at: float, clock: Callable[[], float]) -> dict | None:
    line = _read_raw_line(process, deadline_at, clock)
    if line is None:
        return None
    try:
        obj = json.loads(line)
    except (ValueError, RecursionError):
        raise _Protocol("stdout line is not JSON") from None
    if not isinstance(obj, dict):
        raise _Protocol("stdout line is not a JSON object")
    return obj


def _error_fields(msg: Mapping) -> tuple[str | None, object, str | None, Mapping]:
    err = msg.get("error")
    if isinstance(err, Mapping):
        raw_tag = err.get("type") if isinstance(err.get("type"), str) else err.get("code")
        status = err.get("status") if "status" in err else msg.get("status")
        text = err.get("message") if isinstance(err.get("message"), str) else None
        return (raw_tag if isinstance(raw_tag, str) else None), status, text, err
    raw_tag = err if isinstance(err, str) else msg.get("code")
    status = msg.get("status")
    text = msg.get("message") if isinstance(msg.get("message"), str) else msg.get("result")
    return (raw_tag if isinstance(raw_tag, str) else None), status, (text if isinstance(text, str) else None), msg


def _finite_number(value: object) -> bool:
    # Identity, not membership: a metaclass __eq__ can equal any type. The range refuses NaN, inf and huge ints.
    t = type(value)
    return (t is int or t is float) and -sys.float_info.max <= value <= sys.float_info.max


def _reset_from(src: Mapping, msg: Mapping, clock: Callable[[], float],
                wall: Callable[[], float]) -> float | None:
    """The first usable vendor reset on the breaker clock: an epoch, else a retry-after wait.

    The error object is read before its envelope. A null, malformed or already past hint is skipped,
    so it never hides a usable one.
    """
    holders = (src,) if src is msg else (src, msg)
    for holder in holders:
        for key in ("resets_at", "resetsAt"):
            epoch = holder.get(key)
            reset_at = c.vendor_reset(epoch, clock, wall) if _finite_number(epoch) else None
            if reset_at is not None:
                return reset_at
    for holder in holders:
        wait = holder.get("retry_after_s")
        if _finite_number(wait):
            now = clock()
            deadline = now + float(wait)  # a tiny wait can round to now, which is no wait at all
            if math.isfinite(deadline) and deadline > now:
                return deadline
    return None


class _BareLimit(dict):
    """A limit signal that states neither its bucket nor a reset, so it can only repeat another signal.

    On its own it is an ordinary connection limit, the default bucket.
    """


def _merge_limit(new: dict | None, old: dict | None) -> dict | None:
    """Combine the limit signals of one turn; a reset counts only for the bucket it was given for.

    A bare signal adds nothing to another one. One bucket stays refused until its last known window
    resets. The signal reported is the connection-wide one, else the newest model's; every other bucket
    is kept under ``other_limits``, which ``limits.record_outcome`` books beside it. That list is flat: no
    signal in it has a list of its own.
    """
    if new is None or old is None:
        return old if new is None else new
    if isinstance(new, _BareLimit) or isinstance(old, _BareLimit):
        return old if isinstance(new, _BareLimit) else new
    buckets: dict[str | None, dict] = {}  # by model, newest last; None is the connection
    for stated in (*old.get("other_limits", ()), old, *new.get("other_limits", ()), new):
        signal = {name: value for name, value in stated.items() if name != "other_limits"}
        known = buckets.pop(signal["model"], None)
        if known is not None and known["reset_at"] is not None:
            if signal["reset_at"] is None or signal["reset_at"] < known["reset_at"]:
                signal = known
        buckets[signal["model"]] = signal
    lead = buckets.pop(None) if None in buckets else buckets.popitem()[1]
    others = list(buckets.values())[-(_MAX_TURN_LIMITS - 1):]
    return {**lead, "other_limits": others} if others else lead


def _typed_limit_from_msg(engine: str, msg: Mapping, source: str,
                          clock: Callable[[], float], wall: Callable[[], float]) -> dict | None:
    err_tag, status, _text, src = _error_fields(msg)
    if msg.get("type") in ("rate_limit", "limit"):
        if status not in (None, "rejected", 429):
            return None
    elif status != 429 and err_tag not in _LIMIT_ERROR_TAGS:
        return None
    reset_at = _reset_from(src, msg, clock, wall)
    scope = src.get("scope") if src.get("scope") is not None else msg.get("scope")
    raw_model = src.get("model") if src.get("model") is not None else msg.get("model")
    bucket_model = raw_model if isinstance(raw_model, str) and raw_model else None
    if scope == "model" and bucket_model is not None:
        return c.limit_signal("model", source, model=bucket_model, reset_at=reset_at)
    signal = c.limit_signal("connection", source, reset_at=reset_at)
    bucket_stated = scope is not None and scope != "model"  # "model" without a model id names no bucket
    return signal if bucket_stated or reset_at is not None else _BareLimit(signal)


def _classify_error_frame(engine: str, rid: str, msg: Mapping, limit: dict | None,
                          events: list[dict], model: str,
                          clock: Callable[[], float], wall: Callable[[], float]) -> dict:
    err_tag, status, message, _src = _error_fields(msg)
    chosen_limit = _merge_limit(_typed_limit_from_msg(engine, msg, f"{engine}.error", clock, wall), limit)
    if chosen_limit is not None:
        return c.result(rid, c.PLAN_LIMIT, limit=chosen_limit, events=events, detail="typed limit")
    if err_tag in _AUTH_ERROR_TAGS or status == 401:
        detail = err_tag if isinstance(err_tag, str) and err_tag in _AUTH_ERROR_TAGS else "401"
        return c.result(rid, c.AUTH_FAILED, events=events, detail=detail)
    if c.sounds_like_quota(message):
        return c.result(rid, c.SHORT_FAULT, events=events, detail=f"untyped quota-like text on {model}")
    detail = err_tag if isinstance(err_tag, str) and err_tag in _SAFE_ERROR_TAGS else "error"
    return c.result(rid, c.ENGINE_ERROR, events=events, detail=detail)


def _extract_content_text(content: object) -> list[str]:
    if isinstance(content, str):
        return [content] if content else []
    if isinstance(content, list):
        out: list[str] = []
        for block in content:
            if isinstance(block, Mapping) and block.get("type") == "text" and isinstance(block.get("text"), str):
                out.append(block["text"])
        return out
    return []


def _message_text(message: Mapping) -> str:
    return "".join(_extract_content_text(message.get("content")))


def _tool_calls(message: Mapping) -> tuple[str, ...]:
    """A fingerprint (id, name and arguments) of every tool call in a message."""
    content, listed = message.get("content"), message.get("tool_calls")
    calls = [block for block in content if isinstance(block, Mapping) and isinstance(block.get("type"), str)
             and block["type"] in _TOOL_CALLS] if isinstance(content, list) else []
    calls += [call for call in listed if isinstance(call, Mapping)] if isinstance(listed, list) else []
    out = []
    for call in calls:
        fields = [call.get(name) for name in ("id", "name", "arguments", "input", "args", "function")]
        try:
            out.append(json.dumps(fields, sort_keys=True))
        except (ValueError, RecursionError):  # arguments nested too deep to write: the id and name must do
            out.append(json.dumps([value if isinstance(value, str) else None for value in fields[:2]]))
    return tuple(out)


class _Report(NamedTuple):
    """One usage report and the message it is for. A ``usage`` frame names no message: ``frame`` is true."""

    usage: tuple
    message_id: str = ""
    text: str = ""
    tools: tuple[str, ...] = ()
    frame: bool = False


def _report(data: Mapping, message: Mapping | None = None) -> _Report:
    usage = tuple((span, name, tuple(value.items()) if isinstance(value, dict) else value)
                  for span, payload in data["spans"].items() for name, value in payload.items())
    if message is None:
        return _Report(usage, frame=True)
    message_id = message.get("id")
    return _Report(usage, message_id if isinstance(message_id, str) else "", _message_text(message),
                   _tool_calls(message))


def _consume_pi_message(engine: str, message: object, conn_id: str, model: str, text_parts: list[str],
                        events: list[dict], recorded: list[_Report], *,
                        collect_text: bool, record_usage: bool) -> tuple[bool, dict | None]:
    if not isinstance(message, Mapping) or message.get("role") != "assistant":
        return False, None
    if collect_text:
        text_parts.extend(_extract_content_text(message.get("content")))
    got_usage = False
    if record_usage and isinstance(message.get("usage"), Mapping):
        ev = usage_event_from_dict(engine, message["usage"], conn_id, model, span="turn")
        if ev is not None:
            events.append(ev)
            recorded.append(_report(ev["data"], message))
            got_usage = True
    err_frame: dict | None = None
    if message.get("stopReason") in ("error", "aborted"):
        err_frame = {
            "type": "error",
            "error": message.get("error") if message.get("error") is not None else message.get("stopReason"),
            "status": message.get("status"),
            "message": message.get("errorMessage"),
            "retry_after_s": message.get("retry_after_s"),
            "resets_at": message.get("resets_at"),
            "resetsAt": message.get("resetsAt"),
            "scope": message.get("scope"),
            "model": message.get("model"),
        }
    return got_usage, err_frame


def _message_keys(report: _Report, seen: bool) -> list[tuple]:
    """What a report and a final message share when they are one message, surest first.

    Text and tool calls must both agree. A side that lacks one of them is matched on the other: a final
    message files itself under what it has, and a seen report asks for what it lacks.
    """
    text, tools = report.text, report.tools
    keys: list[tuple] = [("whole", text, tools)] if text or tools else []
    if text:
        keys.append(("text", text, bool(tools) is not seen))
    if tools:
        keys.append(("tools", tools, bool(text) is not seen))
    return keys


def _call_keys(report: _Report, seen: bool) -> list[tuple]:
    """The message keys that hold a tool call, when the vendor gave every call an id: a sure identity."""
    if not all(call.startswith('["') and not call.startswith('["",') for call in report.tools):
        return []
    return [key for key in _message_keys(report, seen) if key[0] != "text" and report.tools]


def _id_keys(keys: list[tuple], report: _Report, seen: bool) -> list[tuple]:
    """The keys, each with a message id: two messages with different ids never share one."""
    ids = (None, report.message_id) if not seen else (report.message_id, "") if report.message_id else (None,)
    return [(key, message_id) for key in keys for message_id in ids]


def _lone_keys(seen: list[_Report], finals: list[_Report],
               pairs: dict[int, int]) -> Callable[[_Report, bool], list[tuple]]:
    """Message keys for the reports and messages that have exactly one possible partner left."""
    taken = set(pairs.values())
    asked = Counter(key for i, r in enumerate(seen) if i not in pairs
                    for key in _id_keys(_message_keys(r, True), r, True))
    filed = Counter(key for j, r in enumerate(finals) if j not in taken
                    for key in _id_keys(_message_keys(r, False), r, False))

    def keys(report: _Report, is_seen: bool) -> list[tuple]:
        found, others = _message_keys(report, is_seen), filed if is_seen else asked
        return found if sum(others[key] for key in _id_keys(found, report, is_seen)) == 1 else []

    return keys


def _usage_keys(report: _Report, seen: bool) -> list[tuple]:
    """Equal figures alone make a match only when one side has no text and no tool call to compare."""
    blank = not (report.text or report.tools)
    if seen:
        return [("any" if blank else "blank", report.usage)]
    return [("any", report.usage), *([("blank", report.usage)] if blank else [])]


def _pair_reports(seen: list[_Report], finals: list[_Report], pairs: dict[int, int],
                  keys: Callable[[_Report, bool], list[tuple]], *, in_order: bool) -> None:
    """Pair each seen report with the first free final message that shares a key, in ``O(N + M)``.

    Messages with different ids are never paired. The message is looked for after those of the reports
    before it. ``in_order`` also keeps it before those of the reports after it; otherwise an earlier free
    message is taken when there is no later one.
    """
    taken = set(pairs.values())
    ahead: dict[tuple, deque[int]] = {}
    passed: dict[tuple, deque[int]] = {}
    for j, final in enumerate(finals):
        if j not in taken:
            for key in _id_keys(keys(final, False), final, False):
                ahead.setdefault(key, deque()).append(j)
    before = [len(finals)] * len(seen)  # the first message already paired with a later report
    for i in range(len(seen) - 1, 0, -1):
        before[i - 1] = min(before[i], pairs.get(i, len(finals)))
    last = -1
    for i, report in enumerate(seen):
        for key in () if i in pairs else _id_keys(keys(report, True), report, True):
            later, earlier = ahead.get(key, deque()), passed.setdefault(key, deque())
            while later and (later[0] <= last or later[0] in taken):
                earlier.append(later.popleft())
            while earlier and earlier[0] in taken:
                earlier.popleft()
            if later and (not in_order or later[0] < before[i]):
                pairs[i] = later.popleft()
            elif earlier and not in_order:
                pairs[i] = earlier.popleft()
            else:
                continue
            taken.add(pairs[i])
            break
        last = max(last, pairs.get(i, -1))


def _unrecorded_usage(engine: str, messages: list, conn_id: str, model: str, recorded: list[_Report]) -> set[int]:
    """The indexes of the ``agent_end`` messages whose usage no earlier frame reported.

    The surest matches are made first, as they bound where the others may be: one message id, then the same
    identified tool calls, then content that only one message on each side has, then repeated content with
    equal figures, then with corrected figures, then equal figures alone. A ``usage`` frame that matches no
    message may be a total of several, so then nothing is added: a count is never taken twice.
    """
    indexes: list[int] = []
    finals: list[_Report] = []
    for index, entry in enumerate(messages):
        if isinstance(entry, Mapping) and entry.get("role") == "assistant":
            ev = usage_event_from_dict(engine, entry.get("usage"), conn_id, model, span="turn")
            if ev is not None:
                indexes.append(index)
                finals.append(_report(ev["data"], entry))
    pairs: dict[int, int] = {}  # seen report -> final message
    _pair_reports(recorded, finals, pairs, lambda r, _seen: [(r.message_id,)] if r.message_id else [], in_order=False)
    _pair_reports(recorded, finals, pairs, lambda r, seen: [(*key, r.usage) for key in _call_keys(r, seen)],
                  in_order=False)
    _pair_reports(recorded, finals, pairs, _call_keys, in_order=False)
    _pair_reports(recorded, finals, pairs, _lone_keys(recorded, finals, pairs), in_order=False)
    _pair_reports(recorded, finals, pairs, lambda r, seen: [(*key, r.usage) for key in _message_keys(r, seen)],
                  in_order=False)
    _pair_reports(recorded, finals, pairs, _message_keys, in_order=True)
    _pair_reports(recorded, finals, pairs, _usage_keys, in_order=True)
    figures = {final.usage for final in finals}
    if any(report.frame and i not in pairs and report.usage not in figures for i, report in enumerate(recorded)):
        return set()
    return set(indexes) - {indexes[j] for j in pairs.values()}


def _in_message_order(streamed: list[tuple[str, bool]], finals: list[str]) -> bool:
    """Whether every streamed piece is made of whole final messages, in order, whatever messages between
    them the stream lacked. A piece known to be one complete message must equal a final message; the last
    message of any other piece may be cut short.

    The work is linear in the messages: once ``_EXACT_STEPS`` and a few steps a message are spent, only the
    start and the furthest offsets are followed. A match missed that way leaves the streamed text as it is.
    """
    at = 0
    steps = _EXACT_STEPS + _MAX_OFFSETS * len(finals)
    for piece, complete in streamed:
        offsets = {0}  # how much of the piece the messages so far can account for
        while True:
            if at == len(finals):
                return False
            whole = finals[at]
            at += 1
            if complete:
                if piece == whole:
                    break
                continue
            rest = len(piece) - len(whole)
            if max(offsets) >= rest and any(o >= rest and whole.startswith(piece[o:]) for o in offsets):
                break
            steps -= len(offsets)
            offsets |= {o + len(whole) for o in offsets if piece.startswith(whole, o)}
            if steps < 0 and len(offsets) > _MAX_OFFSETS:
                offsets = {0, *sorted(offsets)[1 - _MAX_OFFSETS:]}
    return True


def _message_bound(message: object, text_parts: list[str], bounds: list[tuple[int, bool]]) -> tuple[int, bool]:
    """Where the piece a finished message ends, and whether that piece is the complete message: it is not
    when the message is another role's, or its own text differs from what was streamed."""
    if not isinstance(message, Mapping) or message.get("role") != "assistant":
        return len(text_parts), False
    piece = "".join(text_parts[bounds[-1][0] if bounds else 0:])
    text = _message_text(message)
    return len(text_parts), not text or text == piece


def _reconcile_agent_end_text(messages: list, text_parts: list[str], bounds: list[tuple[int, bool]]) -> None:
    """Take the text of every assistant message in ``agent_end`` when it accounts for all streamed text.

    Streamed text is not repeated; text the stream lacked (all of it, or some messages) is added in its
    place. A payload that does not account for the streamed text leaves that text as it is. ``bounds``
    holds the positions in ``text_parts`` where a streamed piece ends, and whether it is a complete message.
    """
    finals = [text for entry in messages if isinstance(entry, Mapping) and entry.get("role") == "assistant"
              if (text := _message_text(entry))]
    streamed: list[tuple[str, bool]] = []
    start = 0
    for end, complete in (*bounds, (len(text_parts), False)):
        if piece := "".join(text_parts[start:end]):
            streamed.append((piece, complete))
        start = end
    loose = not any(complete for _piece, complete in streamed)
    if (loose and "".join(text_parts) in "".join(finals)) or _in_message_order(streamed, finals):
        text_parts[:] = ["".join(finals)]


def _finish_turn(engine: str, rid: str, conn_id: str, model: str, text_parts: list[str], events: list[dict],
                 usage_seen: bool, limit: dict | None, last_error: dict | None,
                 clock: Callable[[], float], wall_clock: Callable[[], float]) -> dict:
    if not usage_seen:
        events.append(u.unread(f"{engine}.usage", conn_id, model, "session_total", "no_report"))
    if limit is not None:
        return c.result(rid, c.PLAN_LIMIT, limit=limit, events=events, detail="typed limit")
    if last_error is not None:
        return _classify_error_frame(engine, rid, last_error, limit, events, model, clock, wall_clock)
    return c.result(rid, None, text="".join(text_parts), events=events)


def drive_jsonl_turn(engine: str, process, request: dict, deadline_at: float, events: list[dict],
                     *, clock: Callable[[], float], wall_clock: Callable[[], float]) -> dict:
    """Drive one JSONL request/response turn for a CLI engine over stdin/stdout."""
    rid = request["request_id"]
    route = request["route"]
    model = route["model"]
    conn_id = c.connection_key(route)
    envelope = {"type": "user", "request_id": rid, "model": model, "prompt": request["prompt"]}
    process.send(json.dumps(envelope))
    usage_seen = False
    msg_delta_seen = False
    turn_msg_seen = False
    text_parts: list[str] = []
    bounds: list[tuple[int, bool]] = []  # where in text_parts a streamed piece ends; whether it is a whole message
    recorded: list[_Report] = []
    limit: dict | None = None
    last_error: dict | None = None
    try:
        process.close_stdin()
        while True:
            msg = _read_json_object(process, deadline_at, clock)
            if msg is None:
                if not usage_seen:
                    events.append(u.unread(f"{engine}.usage", conn_id, model, "session_total", "no_report"))
                if limit is not None:
                    return c.result(rid, c.PLAN_LIMIT, limit=limit, events=events, detail="exit after limit")
                if last_error is not None:
                    return _classify_error_frame(engine, rid, last_error, limit, events, model, clock, wall_clock)
                return c.result(rid, c.ENGINE_EXITED, events=events, detail="stdout ended before result")
            kind = msg.get("type")
            if kind in ("text", "delta"):
                chunk = msg.get("text")
                if isinstance(chunk, str):
                    text_parts.append(chunk)
            elif kind == "message":
                if msg.get("role") == "assistant":
                    chunks = _extract_content_text(msg.get("content"))
                    if msg.get("delta") is True:
                        text_parts.extend(chunks)
                    else:
                        joined = "".join(chunks)
                        if joined and "".join(text_parts) != joined:
                            text_parts.append(joined)
            elif kind == "item.completed":
                item = msg.get("item")
                if isinstance(item, Mapping) and item.get("type") in ("agent_message", "agentMessage", "message"):
                    if isinstance(item.get("text"), str):
                        text_parts.append(item["text"])
                    else:
                        text_parts.extend(_extract_content_text(item.get("content")))
            elif kind == "message_start":
                bounds.append((len(text_parts), False))
                msg_delta_seen = False
            elif kind == "message_update":
                ev = msg.get("assistantMessageEvent")
                if isinstance(ev, Mapping):
                    if ev.get("type") == "text_delta" and isinstance(ev.get("delta"), str):
                        text_parts.append(ev["delta"])
                        msg_delta_seen = True
                    elif ev.get("type") == "error":
                        last_error = dict(ev)
                        found = _typed_limit_from_msg(engine, ev, f"{engine}.error", clock, wall_clock)
                        limit = _merge_limit(found, limit)
            elif kind == "message_end":
                got_u, err_f = _consume_pi_message(
                    engine, msg.get("message"), conn_id, model, text_parts, events, recorded,
                    collect_text=not msg_delta_seen, record_usage=True,
                )
                bounds.append(_message_bound(msg.get("message"), text_parts, bounds))
                msg_delta_seen = False
                turn_msg_seen = True
                usage_seen = usage_seen or got_u
                if err_f is not None:
                    last_error = err_f
                    found = _typed_limit_from_msg(engine, err_f, f"{engine}.error", clock, wall_clock)
                    limit = _merge_limit(found, limit)
            elif kind == "turn_end":
                if not turn_msg_seen:
                    got_u, err_f = _consume_pi_message(
                        engine, msg.get("message"), conn_id, model, text_parts, events, recorded,
                        collect_text=not msg_delta_seen, record_usage=True,
                    )
                    usage_seen = usage_seen or got_u
                    if err_f is not None:
                        last_error = err_f
                        found = _typed_limit_from_msg(engine, err_f, f"{engine}.error", clock, wall_clock)
                        limit = _merge_limit(found, limit)
                bounds.append(_message_bound(msg.get("message"), text_parts, bounds))
                msg_delta_seen = False
                turn_msg_seen = False
                continue
            elif kind == "agent_end":
                messages = msg.get("messages")
                if isinstance(messages, list):
                    _reconcile_agent_end_text(messages, text_parts, bounds)
                    fresh = _unrecorded_usage(engine, messages, conn_id, model, recorded)
                    for index, entry in enumerate(messages):
                        got_u, err_f = _consume_pi_message(
                            engine, entry, conn_id, model, text_parts, events, recorded,
                            collect_text=False, record_usage=index in fresh,
                        )
                        usage_seen = usage_seen or got_u
                        if err_f is not None:
                            last_error = err_f
                            found = _typed_limit_from_msg(engine, err_f, f"{engine}.error", clock, wall_clock)
                            limit = _merge_limit(found, limit)
                return _finish_turn(engine, rid, conn_id, model, text_parts, events,
                                    usage_seen, limit, last_error, clock, wall_clock)
            elif kind == "turn.completed":
                raw_usage = msg.get("usage")
                if isinstance(raw_usage, Mapping):
                    ev = usage_event_from_dict(engine, raw_usage, conn_id, model, span="turn")
                    if ev is not None:
                        usage_seen = True
                        events.append(ev)
                return _finish_turn(engine, rid, conn_id, model, text_parts, events,
                                    usage_seen, limit, last_error, clock, wall_clock)
            elif kind == "usage":
                raw = msg.get("usage") if isinstance(msg.get("usage"), Mapping) else msg
                ev = usage_event_from_dict(engine, raw, conn_id, model, span="turn")
                if ev is not None:
                    usage_seen = True
                    events.append(ev)
                    recorded.append(_report(ev["data"]))
            elif kind in ("rate_limit", "limit"):
                events.append(c.event("limit", f"{engine}.{kind}", {
                    "status": scalar(msg.get("status")),
                    "scope": scalar(msg.get("scope")),
                }))
                found = _typed_limit_from_msg(engine, msg, f"{engine}.{kind}", clock, wall_clock)
                limit = _merge_limit(found, limit)
            elif kind == "error":
                last_error = msg
                found = _typed_limit_from_msg(engine, msg, f"{engine}.error", clock, wall_clock)
                limit = _merge_limit(found, limit)
            elif kind == "result":
                raw_usage = msg.get("usage") if isinstance(msg.get("usage"), Mapping) else msg.get("stats")
                if isinstance(raw_usage, Mapping):
                    ev = usage_event_from_dict(engine, raw_usage, conn_id, model, span="session_total")
                    if ev is not None:
                        usage_seen = True
                        events.append(ev)
                if not usage_seen:
                    events.append(u.unread(f"{engine}.usage", conn_id, model, "session_total", "no_report"))
                status = msg.get("status")
                is_err = msg.get("is_error") is True or status == "error" or isinstance(msg.get("error"), (str, Mapping))
                if not is_err and status in (None, "ok", "success") and msg.get("subtype") in (None, "success"):
                    final_text = msg.get("text") if isinstance(msg.get("text"), str) else msg.get("result")
                    if isinstance(final_text, str) and not text_parts:
                        text_parts.append(final_text)
                    return c.result(rid, None, text="".join(text_parts), events=events)
                return _classify_error_frame(engine, rid, msg, limit, events, model, clock, wall_clock)
    except BaseException:
        if not usage_seen:
            events.append(u.unread(f"{engine}.usage", conn_id, model, "session_total", "no_report"))
        raise


def drive_opencode(process, request: dict, deadline_at: float, events: list[dict],
                   *, clock: Callable[[], float], wall_clock: Callable[[], float]) -> dict:
    """Drive one ``opencode run --format json`` turn via ``routes.engines.opencode.Parser``."""
    rid = request["request_id"]
    route = request["route"]
    model = route["model"]
    conn_id = c.connection_key(route)
    try:
        parser = oc.Parser(connection_id=conn_id, model=model, wall=wall_clock, clock=clock)
    except ValueError as exc:
        raise _Protocol(f"opencode_{exc}") from None
    process.send(request["prompt"])
    process.close_stdin()
    seen_valid = False
    while True:
        line = _read_raw_line(process, deadline_at, clock)
        if line is None:
            break
        raw_line = line if line.endswith("\n") else line + "\n"
        anomalies_before = len(parser.anomalies)
        drafts = parser.feed(raw_line)
        if raw_line.strip() and len(parser.anomalies) == anomalies_before:
            seen_valid = True
        for draft in drafts:
            if draft["type"] == "usage":
                events.append(c.event("usage", "opencode.step_finish", {
                    name: dict(draft["payload"][name])
                    for name in ("input_tokens", "output_tokens", "reasoning_tokens",
                                 "cache_read_tokens", "cache_write_tokens", "cost_usd")
                }))
    if not seen_valid and parser.anomalies:
        raise _Protocol("opencode stdout is not valid JSON events")
    exit_code: int | None = None
    probe = getattr(process, "exit_code", _MISSING)
    if probe is not _MISSING:
        raw_code = probe() if callable(probe) else probe
        exit_code = raw_code if type(raw_code) is int else None
    parser.end(exit_code)
    return parser.route_result(rid)


class _DirectCliAdapter(RouteAdapter):
    """Direct CLI route adapter backed by a ``child_env`` profile or explicit scrub list."""

    default_binary = ""
    argv_prefix: tuple[str, ...] = ()
    fallback_scrub: tuple[str, ...] = ()
    fallback_key_names: tuple[str, ...] = ()

    def __init__(self, *args, binary: str | None = None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._binary = validate_binary(binary, self.default_binary)

    def argv(self, request: dict) -> list[str]:
        model = validate_model(request["route"]["model"])
        return [self._binary, *self.argv_prefix, "--model", model]

    def env(self, request: dict) -> dict[str, str]:
        conn = request["route"]["connection"]
        kind = conn["kind"]
        if kind not in ("subscription", "api_key"):
            raise c.RouteError(c.LAUNCH_REFUSED, f"connection kind {kind} not supported for {self.engine}")
        profile = profile_for(self.engine)
        scrub = profile.scrub if profile is not None else self.fallback_scrub
        allowed_keys = (profile.key_name,) if profile is not None and profile.key_name else self.fallback_key_names
        cred = self.credential(request, allowed_keys) if kind == "api_key" else None
        return child_env(self._parent_env, never=scrub, credential=cred)

    def drive(self, process, request: dict, deadline_at: float, events: list[dict]) -> dict:
        return drive_jsonl_turn(self.engine, process, request, deadline_at, events,
                                clock=self._clock, wall_clock=self._wall)


class GrokAdapter(_DirectCliAdapter):
    """xAI Grok CLI route adapter backed by ``child_env.ROUTE_PROFILES['grok']``."""

    engine = "grok"
    default_binary = "grok"
    argv_prefix = ("run", "--output-format", "json")


class GeminiCliAdapter(_DirectCliAdapter):
    """Google Gemini CLI route adapter backed by ``child_env.ROUTE_PROFILES['gemini_cli']``."""

    engine = "gemini_cli"
    default_binary = "gemini"
    argv_prefix = ("--output-format", "stream-json")


class DevinAdapter(_DirectCliAdapter):
    """Devin CLI route adapter with explicit credential scrubbing and JSONL stdio drive."""

    engine = "devin"
    default_binary = "devin"
    argv_prefix = ("run", "--output-format", "json")
    fallback_scrub = DEVIN_SCRUB
    fallback_key_names = DEVIN_API_KEY_ENV
