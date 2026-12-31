"""Shared JSONL/stdio CLI drivers and adapters for the multi-CLI engine fleet.

Every adapter speaks the ``recursion.route/v0`` contract through an injected ``launcher`` callable; nothing here
spawns processes directly, reads credential files, or mutates ``os.environ``. Model output text is treated strictly as
untrusted payload and is never scanned for rate-limit, quota, or authentication keywords.
"""

from __future__ import annotations

import json
import math
import re
import sys
from collections import Counter, OrderedDict, defaultdict
from collections.abc import Callable, Iterator, Mapping
from functools import partial
from heapq import heappop, heappush, heapreplace
from itertools import chain, repeat

from recursion_core.child_env import profile_for
from recursion_core.routes import contract as c
from recursion_core.routes import usage as u
from recursion_core.routes._fleet_reconcile import (
    _extract_content_text, _first_present, _message_bound, _reconcile_agent_end_text, _Report, _report,
    _unrecorded_usage,
)
from recursion_core.routes.base import Deadline, RouteAdapter, _Protocol, scalar
from recursion_core.routes.engines import opencode as oc
from recursion_core.routes.launch import ReadTimeout, child_env

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SURROGATE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")
_MAX_MODEL_LEN = 256
_HOLDERS = object()  # the key, which no JSON has, of what holds the hints of an error read from several copies
_CHECK_EVERY = 64  # messages of one frame between two looks at the deadline
_FREE = (None,)  # the taker of a message that has none
_MAX_TURN_LIMITS = 32  # buckets one turn can fence, so a vendor cannot grow the breaker without end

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
    if (not isinstance(model, str) or not model or len(model) > _MAX_MODEL_LEN or model.startswith("-")
            or _CONTROL.search(model) or _SURROGATE.search(model) or any(ch.isspace() for ch in model)):
        raise c.RouteError(c.LAUNCH_REFUSED, "model")
    return model


def _count_measure(value: object) -> dict:
    number = u.whole(value)
    return u.unknown() if number is None else u.measure(number, "known" if number > 0 else "lower_bound", "observed")


def _cost_measure(value: object) -> dict:
    number = value if type(value) is float and math.isfinite(value) and value >= 0 else u.whole(value)
    return u.unknown() if number is None else u.measure(number, "known" if number > 0 else "lower_bound", "modelled")


def usage_event_from_dict(engine: str, raw: object, connection_id: str, model: str | None,
                          *, span: str = "turn") -> dict | None:
    """Convert a typed usage/stats object from a JSONL frame into a canonical ``routes.usage`` event."""
    if not isinstance(raw, Mapping):
        return None
    output_val = u.whole(_first_present(raw, "output_tokens", "output"))
    reasoning_val = u.whole(_first_present(raw, "reasoning_tokens", "thoughts", "reasoning"))
    known = [value for value in (output_val, reasoning_val) if value is not None]
    counts = {
        "input_tokens": _count_measure(_first_present(raw, "input_tokens", "input")),
        "output_tokens": u.measure(max(known), "lower_bound", "observed") if known else u.unknown(),
        "reasoning_tokens": _count_measure(reasoning_val),
        "cache_read_tokens": _count_measure(_first_present(raw, "cache_read_tokens", "cacheRead", "cached")),
        "cache_write_tokens": _count_measure(_first_present(raw, "cache_write_tokens", "cacheWrite")),
    }
    if len(known) == 2 and sum(known) <= u.MAX_EXACT:
        counts["output_tokens"] = _count_measure(sum(known))
    if (cost := raw.get("cost_usd")) is None:
        cost = raw["cost"].get("total") if isinstance(raw.get("cost"), Mapping) else raw.get("cost")
    payload = u.payload(connection_id, model, span, counts, _cost_measure(cost))
    empty = all(payload[name] == u.unknown() for name in (*u.COUNTS, "cost_usd"))
    return None if empty else u.event(f"{engine}.usage", {span: payload})


def _read_raw_line(process, deadline_at: float, clock: Callable[[], float]) -> str | None:
    if (remaining := deadline_at - clock()) <= 0:
        raise Deadline()
    try:
        return process.read_line(remaining)
    except ReadTimeout:
        raise Deadline() from None


def _check_deadline(deadline_at: float, clock: Callable[[], float]) -> None:
    if clock() >= deadline_at:
        raise Deadline()


def _read_json_object(process, deadline_at: float, clock: Callable[[], float]) -> dict | None:
    if (line := _read_raw_line(process, deadline_at, clock)) is None:
        return None
    try:
        obj = json.loads(line)
    except (ValueError, RecursionError):
        raise _Protocol("stdout line is not JSON") from None
    if not isinstance(obj, dict):
        raise _Protocol("stdout line is not a JSON object")
    return obj


def _error_fields(msg: Mapping) -> tuple[str | None, object, str | None, Mapping]:
    """The tag, status, text and holder of an error. A tag or status its object lacks is read from the envelope."""
    err = msg.get("error")
    if isinstance(err, Mapping):
        raw_tag = next((tag for tag in (err.get("type"), err.get("code")) if isinstance(tag, str)), msg.get("code"))
        status = err.get("status") if err.get("status") is not None else msg.get("status")
        text = err.get("message") if isinstance(err.get("message"), str) else None
        return (raw_tag if isinstance(raw_tag, str) else None), status, text, err
    raw_tag = err if isinstance(err, str) else msg.get("code")
    status = msg.get("status")
    text = msg.get("message") if isinstance(msg.get("message"), str) else msg.get("result")
    return (raw_tag if isinstance(raw_tag, str) else None), status, (text if isinstance(text, str) else None), msg


def _holders(src: Mapping, msg: Mapping) -> tuple[Mapping, ...]:
    """What can hold a hint of the error ``msg``, the surest first: the error object is read before its envelope."""
    return msg.get(_HOLDERS) or ((src,) if src is msg else (src, msg))


def _finite_number(value: object) -> bool:
    # Identity, not membership: a metaclass __eq__ can equal any type. The range refuses NaN, inf and huge ints.
    t = type(value)
    return (t is int or t is float) and -sys.float_info.max <= value <= sys.float_info.max


def _reset_from(src: Mapping, msg: Mapping, clock: Callable[[], float], wall: Callable[[], float]) -> float | None:
    """The first usable vendor reset on the breaker clock: an epoch, else a wait. An unusable hint is skipped."""
    holders = _holders(src, msg)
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
    """A limit without its bucket or a reset: it can only repeat another one. Alone, it is one of the connection."""


def _merge_limit(new: dict | None, old: dict | None) -> dict | None:
    """Combine the limit signals of one turn; a reset counts only for the bucket it was given for.

    A bare signal adds nothing to another one. One bucket stays refused until its last known window resets. The signal
    reported is the connection-wide one, else the newest model's; every other bucket is kept under ``other_limits``,
    which ``limits.record_outcome`` books beside it. That list is flat: no signal in it has a list of its own.
    """
    if new is None or old is None:
        return old if new is None else new
    if isinstance(new, _BareLimit) or isinstance(old, _BareLimit):
        return old if isinstance(new, _BareLimit) else new
    buckets: dict[str | None, dict] = {}  # by model, newest last; None is the connection
    for stated in (*old.get("other_limits", ()), old, *new.get("other_limits", ()), new):
        signal = {name: value for name, value in stated.items() if name != "other_limits"}
        known, reset_at = buckets.pop(signal["model"], signal), signal["reset_at"]
        if known["reset_at"] is not None and (reset_at is None or reset_at < known["reset_at"]):
            signal = known
        buckets[signal["model"]] = signal
    lead = buckets.pop(None) if None in buckets else buckets.popitem()[1]
    others = list(buckets.values())[-(_MAX_TURN_LIMITS - 1):]
    return {**lead, "other_limits": others} if others else lead


def _is_limit_error(msg: Mapping) -> bool:
    err_tag, status, _text, _src = _error_fields(msg)
    return status == 429 or err_tag in _LIMIT_ERROR_TAGS


def _limit_bucket(src: Mapping, msg: Mapping) -> tuple[str | None, bool]:
    """The model that a limit is for, or None for the connection; and whether the limit says which."""
    scope = src.get("scope") if src.get("scope") is not None else msg.get("scope")
    raw_model = src.get("model") if src.get("model") is not None else msg.get("model")
    if scope == "model" and isinstance(raw_model, str) and raw_model:
        return raw_model, True
    return None, scope is not None and scope != "model"  # "model" without a model id names no bucket


def _typed_limit_from_msg(engine: str, msg: Mapping, source: str,
                          clock: Callable[[], float], wall: Callable[[], float]) -> dict | None:
    _tag, status, _text, src = _error_fields(msg)
    flat = msg.get("type") in ("rate_limit", "limit")
    if not (status in (None, "rejected", 429) if flat else _is_limit_error(msg)):
        return None
    reset_at = _reset_from(src, msg, clock, wall)
    bucket_model, bucket_stated = _limit_bucket(src, msg)
    if bucket_model is not None:
        return c.limit_signal("model", source, model=bucket_model, reset_at=reset_at)
    signal = c.limit_signal("connection", source, reset_at=reset_at)
    return signal if bucket_stated or reset_at is not None else _BareLimit(signal)


def _is_auth_error(msg: Mapping) -> bool:
    err_tag, status, _text, _src = _error_fields(msg)
    return err_tag in _AUTH_ERROR_TAGS or status == 401


def _surer_error(new: Mapping, old: Mapping | None) -> Mapping:
    """The error of a turn: the newest one, but an untyped one never hides a refused login."""
    return old if old is not None and _is_auth_error(old) and not _is_auth_error(new) else new


def _classify_error_frame(rid: str, msg: Mapping, limit: dict | None, events: list[dict], model: str) -> dict:
    """The result of a turn that ended in the error ``msg``. ``limit`` already holds any limit that this states.

    A retry hint counts from when its frame was read, so reading it again here would move the reset.
    """
    err_tag, _status, message, _src = _error_fields(msg)
    if limit is not None:
        return c.result(rid, c.PLAN_LIMIT, limit=limit, events=events, detail="typed limit")
    if _is_auth_error(msg):
        detail = err_tag if isinstance(err_tag, str) and err_tag in _AUTH_ERROR_TAGS else "401"
        return c.result(rid, c.AUTH_FAILED, events=events, detail=detail)
    if c.sounds_like_quota(message):
        return c.result(rid, c.SHORT_FAULT, events=events, detail=f"untyped quota-like text on {model}")
    detail = err_tag if isinstance(err_tag, str) and err_tag in _SAFE_ERROR_TAGS else "error"
    return c.result(rid, c.ENGINE_ERROR, events=events, detail=detail)


def _pi_error(message: object) -> dict | None:
    """The error that an assistant message ended with, as an error frame."""
    if not _is_assistant(message) or message.get("stopReason") not in ("error", "aborted"):
        return None
    names = ("error", "code", "status", "retry_after_s", "resets_at", "resetsAt", "scope", "model")
    return {"type": "error", "message": message.get("errorMessage"), **dict(zip(names, map(message.get, names)))}


def _error_key(err: Mapping, latest: float = math.inf) -> tuple:
    """What an error comes to, to look it up: two errors with the same key come to the same.

    A limit is its bucket and its usable hints, wherever each was stated: on the error, or on its envelope. Each
    value has its type: ``True == 1``, but only 1 is a wait. No clock is read: an epoch is the same one when past,
    and a wait so short that it may round away on a clock near ``latest`` does not hide the waits after it.
    """
    tag, status, text, src = _error_fields(err)
    if status != 429 and tag not in _LIMIT_ERROR_TAGS:
        return tuple((type(value), None if isinstance(value, (dict, list)) else value) for value in (tag, status, text))
    holders = _holders(src, err)
    epochs = [holder.get(name) for holder in holders for name in ("resets_at", "resetsAt")]
    hints = [holder.get("retry_after_s") for holder in holders]
    waits = [(type(one), one) for one in hints if _finite_number(one) and one > 0]
    # The count up to the first that is far above the rounding, also a while after ``latest``; None if none is.
    sure = next((count for count, (_type, one) in enumerate(waits, 1) if one >= 1024 * math.ulp(latest)), None)
    model, stated = _limit_bucket(src, err)
    return ("limit", model, stated or sure is not None, tuple(dict.fromkeys(waits[:sure])),
            tuple(dict.fromkeys((type(one), one) for one in epochs if _finite_number(one))))


def _message_id(message: Mapping) -> str:
    return message["id"] if isinstance(message.get("id"), str) else ""


def _is_assistant(message: object) -> bool:
    return isinstance(message, Mapping) and message.get("role") == "assistant"


def _first_id(*copies: object) -> str:
    """The first id that the copies of an assistant message give, or ""."""
    return next(filter(None, (_message_id(one) for one in copies if _is_assistant(one))), "")


def _opened_id(message: object) -> str | None:
    """The id of the message that a frame opens, "" if it gives none, or None if no assistant message is opened."""
    if _is_assistant(message):
        return _message_id(message)
    return None if isinstance(message, Mapping) and message.get("role") is not None else ""


def _stated_errors(frame: Mapping, message: object) -> list[tuple[Mapping, dict, dict]]:
    """The errors that an error frame states: its own, and that of each copy of the message it carries.

    Of what a copy lacks, the others are read, the innermost first. Each is given as it is; with their bucket and text;
    and with their hints for that bucket too. One that only failed counts if none says more. The one inside is last.
    """
    def failed(*copies: object) -> list[Mapping]:
        return [_pi_error({**one, "stopReason": "error"}) for one in copies if _is_assistant(one)]

    inside = failed(frame.get("error"))
    own = {name: value for name, value in frame.items() if name != "error"} if inside else frame
    copies = [*failed(frame.get("message"), message), own, *inside]
    fields = [_error_fields(one) for one in copies]
    buckets = [_limit_bucket(said[3], one) for said, one in zip(fields, copies)]
    stated = []
    for i, copy in enumerate(copies):
        order = [i, *(j for j in reversed(range(len(copies))) if j != i)]
        model, known = next((buckets[j] for j in order if buckets[j][1]), (None, False))
        held = [holder for j in order if buckets[j] in ((model, known), (None, False))
                for holder in _holders(fields[j][3], copies[j])]
        if not known and any(one.get("scope") == "model" for one in held):
            model = next((one["model"] for one in held if isinstance(one.get("model"), str) and one["model"]), None)
        whole = {"code": fields[i][0], "status": fields[i][1], "model": model,
                 "message": next((fields[j][2] for j in order if fields[j][2] is not None), None),
                 "scope": "model" if model is not None else "connection" if known else None}
        stated.append((copy, {**whole, _HOLDERS: _holders(fields[i][3], copy)}, {**whole, _HOLDERS: tuple(held)}))
    return [one for one, said in zip(stated, fields) if any(field is not None for field in said[:3])] or stated[-1:]


class _ErrorLog:
    """The errors that the frames of one turn stated, so that one that a later frame only repeats is not read again.

    Reading a retry hint again would move its reset. An error is repeated by an equal one of the same message. A
    message without an id can be any one message that its frame can repeat, but never two.
    """

    def __init__(self, latest: float) -> None:
        self._latest = latest  # about the last time that the turn can read on its clock
        self._ids: dict[tuple, dict[str, None]] = {}  # the messages that stated an error, by its key, in order
        self._unnamed: Counter[tuple] = Counter()  # how many more stated it without an id
        self.unbound: Counter[tuple] = Counter()  # those stated while no message was open, until a message repeats it
        self.message: Counter[tuple] = Counter()  # those without an id, among the errors of the open message
        self.turn: Counter[tuple] = Counter()  # and of the open turn; an error with a count of 0 was stated too
        self._listed: set[tuple] = set()  # the errors that only the last frame stated so far, by key and message
        # Who repeats which message in the last frame. One that was streamed without an id is (key, number) here.
        self._taker: dict[object, tuple] = {}  # by message, the keys of its taker; none if its id is listed
        # By key, at least how many takers must move on before it gets a message; inf if none can. It only rises.
        self._rank: defaultdict[tuple | None, float] = defaultdict(int, {None: -1})
        self._new: dict[tuple, Iterator] = {}  # by key, its messages that were not looked at yet
        self._held: dict[tuple, list] = {}  # by key and taker, the others; and how many of ``_lost`` are gone from them
        self._lost: defaultdict[tuple | None, list] = defaultdict(list)  # by taker, the messages that it gave away
        self._wait: defaultdict[tuple, list[tuple]] = defaultdict(list)  # by key, a heap of these by rank
        self._steps = self._pause = 0  # of the work on the last frame; and up to where a survey may go
        self._errors: dict[tuple, Mapping] = {}  # an error of each taker

    def _keys(self, err: Mapping, message_id: str) -> tuple[tuple, ...]:
        """The keys to look ``err`` up by. Without a bucket, it can repeat a copy whose bucket another copy named."""
        key = _error_key(err, self._latest)
        vague = ("vague", key)
        plain = vague not in self._ids or message_id in self._ids.get(key, ())
        return (key,) if plain or _limit_bucket(_error_fields(err)[3], err)[1] else (vague, key)

    def add(self, err: Mapping) -> None:
        """Take an error stated while no message was open. One message of its turn, or a listed one, can repeat it."""
        for count in (self._unnamed, self.unbound, self.turn):
            count[_error_key(err, self._latest)] += 1

    def add_vague(self, err: Mapping, read: Mapping, message_id: str, scope: Counter[tuple]) -> None:
        """Take a copy that was read as ``read``, so that it is not taken for another bucket when it comes alone."""
        if _is_limit_error(err) and _limit_bucket(_error_fields(err)[3], err)[0] != read["model"]:
            key = _error_key(err, self._latest)
            if not self._stated(key, message_id, scope, False):  # else it is found as it is
                self._take(("vague", key), message_id, scope)

    def repeats(self, err: Mapping, message_id: str, scope: Counter[tuple], bind: bool = True) -> bool:
        """Take the error of a streamed message. Returns whether an earlier frame of it, or in ``scope``, stated it.

        With ``bind``, one stated while no message was open can be of this message.
        """
        keys = self._keys(err, message_id)
        key = next((one for one in keys if self._stated(one, message_id, scope, bind)), keys[-1])
        return self._take(key, message_id, scope, bind)  # only this one: a message is one credit

    def _stated(self, key: tuple, message_id: str, scope: Counter[tuple], bind: bool) -> bool:
        """Whether ``_take`` would find it repeated. Takes nothing."""
        return bool(message_id in self._ids.get(key, ()) or (scope[key] if message_id else key in scope)
                    or (bind and scope is self.message and self.unbound[key]))

    def _take(self, key: tuple, message_id: str, scope: Counter[tuple], bind: bool = True) -> bool:
        ids = self._ids.setdefault(key, {})
        if bind and message_id not in ids and scope is self.message and not scope[key] and self.unbound[key]:
            self.unbound[key] -= 1  # the open message is the one that stated it
            scope[key] += 1
        if message_id in ids:
            repeated, change = True, 0
        elif message_id:
            change = -1 if (repeated := scope[key] > 0) else 0  # it was streamed without its id, and this is the id
            ids[message_id] = None
        else:
            change = 0 if (repeated := key in scope) else 1
        for count in (self._unnamed, self.turn, self.unbound if scope is self.unbound else self.message):
            count[key] = max(0, count[key] + change)
        self.message[key] += 0  # stated, also if no message is open
        return repeated

    def lists(self, err: Mapping | None, message_id: str, check: Callable[[], None]) -> Iterator[Mapping]:
        """Take a message of the last frame, and its error if it failed. Yields the errors that no message stated.

        A message is repeated once, whatever it stated. One without an id repeats any that is free, or that others
        without an id can free by repeating another. It gives way if the id is listed later: nothing is read ahead.
        """
        ousted = self._taker.get(message_id)
        if message_id:
            self._lost[ousted].append(message_id)
            self._taker[message_id] = ()
        if ousted and not self._repeat(ousted, check):
            yield self._errors[ousted]
        if err is None:
            return
        keys = self._keys(err, message_id)
        if message_id:
            if any(message_id in self._ids.get(key, ()) for key in keys) or (keys[-1], message_id) in self._listed:
                return
            self._listed.add((keys[-1], message_id))
            keys = tuple([("unnamed", key) for key in keys])  # it can only be one that was streamed without an id
        self._errors.setdefault(keys, err)
        if not self._repeat(keys, check):
            yield err

    def step(self, check: Callable[[], None]) -> None:
        """Count a step of the work on the last frame, and look at the deadline now and then."""
        self._steps += 1
        if self._steps % _CHECK_EVERY == 0:
            check()

    def _file(self, key: tuple, one: object) -> None:
        """Put a message that stated ``key`` to the others that have its taker, unless no way leads on from there."""
        taker = self._taker.get(one, _FREE)
        need = 1 + min(map(self._rank.__getitem__, taker), default=math.inf)
        if need < math.inf:
            if (key, taker) not in self._held:
                self._held[key, taker] = group = [len(self._lost[taker]), OrderedDict()]
                heappush(self._wait[key], (need, self._steps, taker, group))  # one for each step, so no two are equal
            self._held[key, taker][1][one] = None

    def _refile(self, key: tuple, taker: tuple, check: Callable[[], None]) -> None:
        """File the messages again that ``taker`` gave away since the last look, for each ``key`` when it needs them."""
        group, lost = self._held[key, taker], self._lost[taker]
        (seen, ones), group[0] = group, len(lost)
        for one in lost[seen:] if len(lost) - seen < len(ones) else [*ones]:
            self.step(check)
            if one in ones and self._taker.get(one, _FREE) != taker:
                del ones[one]
                self._file(key, one)

    def _nearest(self, key: tuple, check: Callable[[], None]) -> object:
        """A message that gives ``key`` its rank. If there is none, returns None, and the rank rises to the next one."""
        # The messages of a taker wait together, and are not looked at before ``key`` has the rank that they give it.
        if key not in self._new:
            plain = key[1] if key[0] == "unnamed" else key
            self._new[key] = chain(self._ids.get(key, ()), zip(repeat(plain), range(self._unnamed[plain])))
        for one in self._new[key]:  # it goes on where it stopped
            self.step(check)
            self._file(key, one)
            if one not in self._taker:
                return one
        rank, wait = self._rank, self._wait[key]
        while wait and wait[0][0] <= rank[key]:
            _need, _order, taker, group = wait[0]
            if group[0] < len(self._lost[taker]):
                self._refile(key, taker, check)
            self.step(check)
            need = 1 + min(map(rank.__getitem__, taker)) + (taker == (key,))  # its own are of no use until it lost them
            if group[1] and rank[key] < need < math.inf:
                heapreplace(wait, (need, self._steps, taker, group))
            elif group[1] and need < math.inf:
                return next(iter(group[1]))
            else:
                del self._held[key, heappop(wait)[2]]
        rank[key] = wait[0][0] if wait else math.inf
        return None

    def _survey(self, taker: tuple, check: Callable[[], None]) -> Iterator[tuple | None]:
        """Look for the way of ``_repeat`` through all keys, the nearest first. Yields it, or None at each pause."""
        # It goes on where it paused: until the way is found, no message moves on, so what it saw still holds.
        ways, rank, lost = {key: (0, taker, None) for key in taker}, self._rank, self._lost
        for key in (queue := [*ways]):  # it grows on the way
            (far, each, way), wait = ways[key], self._wait[key]
            if rank[key] == 0 and (one := self._nearest(key, check)) is not None:
                for other in queue:
                    self.step(check)
                    rank[other] = max(rank[other], far - ways[other][0])
                yield one, each, way
            while self._steps + len(wait) > self._pause:
                yield None
            for *_, held, group in [*wait]:
                self.step(check)
                if group[0] < len(lost[held]):
                    self._refile(key, held, check)
            for *_, held, group in wait:
                self.step(check)
                for other in held:
                    if other not in ways and rank[other] < math.inf and group[1]:
                        ways[other] = far + 1, held, (next(iter(group[1])), each, way)
                        queue.append(other)
        rank.update(dict.fromkeys(ways, math.inf))

    def _repeat(self, taker: tuple, check: Callable[[], None]) -> bool:
        """Give ``taker`` a message that stated one of its keys, if need be one whose taker can take another.

        Each step goes to a lower rank, so the way is a shortest one. Keys that lead only to each other would raise
        their ranks in turn without end: when one rises again, a survey may take as long as the search did so far.
        """
        way, each, rose, begun, limit, survey = None, taker, set(), self._steps, 0, self._survey(taker, check)
        while each != _FREE:
            key = min(each, key=self._rank.__getitem__)
            if self._rank[key] == math.inf:
                return False
            if (one := self._nearest(key, check)) is not None:
                way, each = (one, each, way), self._taker.get(one, _FREE)
                continue
            _one, each, way = way or (None, taker, None)
            if key in rose and (spent := self._steps - begun) > limit:
                limit, self._pause = 2 * spent, self._steps + spent
                way, each = (found, _FREE) if (found := next(survey, None)) else (way, each)
            rose.add(key)
        while way:
            self.step(check)  # between two moves, each message has one taker
            one, each, way = way
            self._lost[self._taker.get(one, _FREE)].append(one)
            self._taker[one] = each
        if self._steps - begun >= _CHECK_EVERY:
            check()  # so that no message after a long way is read too late
        return True


def drive_jsonl_turn(engine: str, process, request: dict, deadline_at: float, events: list[dict],
                     *, clock: Callable[[], float], wall_clock: Callable[[], float]) -> dict:
    """Drive one JSONL request/response turn for a CLI engine over stdin/stdout."""
    rid, route = request["request_id"], request["route"]
    model, conn_id = route["model"], c.connection_key(route)
    process.send(json.dumps({"type": "user", "request_id": rid, "model": model, "prompt": request["prompt"]}))
    usage_seen = msg_delta_seen = turn_msg_seen = False
    errors = _ErrorLog(deadline_at)
    text_parts: list[str] = []
    bounds: list[tuple[int, bool]] = []  # where in text_parts a streamed piece ends; whether it is a whole message
    recorded: list[_Report] = []
    limit: dict | None = None
    last_error: Mapping | None = None
    open_id: str | None = None  # the id of the open message, "" if it has none so far; None when none is open
    check = partial(_check_deadline, deadline_at, clock)

    def note_unread() -> None:
        if not usage_seen:
            events.append(u.unread(f"{engine}.usage", conn_id, model, "session_total", "no_report"))

    def finish(detail: str = "typed limit") -> dict:
        note_unread()
        if limit is not None:
            return c.result(rid, c.PLAN_LIMIT, limit=limit, events=events, detail=detail)
        if last_error is not None:
            return _classify_error_frame(rid, last_error, limit, events, model)
        return c.result(rid, None, text="".join(text_parts), events=events)

    def note_usage(raw: object, span: str) -> dict | None:
        nonlocal usage_seen
        ev = usage_event_from_dict(engine, raw, conn_id, model, span=span)
        if ev is not None:
            usage_seen = True
            events.append(ev)
        return ev

    def consume(message: object, *, collect_text: bool, record_usage: bool = True) -> None:
        """Take the text and the usage of an assistant message."""
        if _is_assistant(message):
            if collect_text:
                text_parts.extend(_extract_content_text(message.get("content")))
            if record_usage and (ev := note_usage(message.get("usage"), "turn")) is not None:
                recorded.append(_report(ev["data"], message))

    def note_error(err: Mapping | None) -> None:
        nonlocal limit, last_error
        if err is not None:
            last_error = _surer_error(err, last_error)
            limit = _merge_limit(_typed_limit_from_msg(engine, err, f"{engine}.error", clock, wall_clock), limit)

    def note_streamed(message: object, scope: Counter[tuple]) -> None:
        if (failed := _pi_error(message)) is not None and not errors.repeats(failed, _message_id(message), scope):
            note_error(failed)

    def note_frame(frame: Mapping, message: object = None) -> None:
        """Note an error frame. It is of the message it carries or, in an update, belongs to; else of the open one."""
        copies = (frame.get("error"), frame.get("message"), message)
        carried = any(map(_is_assistant, copies))
        if open_id is None and not carried:
            errors.add(frame)
            note_error(frame)
            return
        message_id = _first_id(*copies) or open_id or ""
        scope = errors.unbound if open_id is None else errors.message
        stated = _stated_errors(frame, message)
        for err in (err for _copy, *read in stated for err in read):
            if not errors.repeats(err, message_id, scope, carried):  # two frames without a message are two errors
                note_error(err)
        for copy, alone, _joined in stated:
            errors.add_vague(copy, alone, message_id, scope)

    try:
        process.close_stdin()
        while True:
            msg = _read_json_object(process, deadline_at, clock)
            if msg is None:
                if limit is not None or last_error is not None:
                    return finish("exit after limit")
                note_unread()
                return c.result(rid, c.ENGINE_EXITED, events=events, detail="stdout ended before result")
            kind = msg.get("type")
            if kind in ("text", "delta") and isinstance(msg.get("text"), str):
                text_parts.append(msg["text"])
            elif kind == "message" and msg.get("role") == "assistant":
                chunks = _extract_content_text(msg.get("content"))
                joined = "".join(chunks)
                if msg.get("delta") is True:
                    text_parts.extend(chunks)
                elif joined and "".join(text_parts) != joined:
                    text_parts.append(joined)
            elif kind == "item.completed":
                item = msg.get("item")
                if isinstance(item, Mapping) and item.get("type") in ("agent_message", "agentMessage", "message"):
                    whole = isinstance(item.get("text"), str)
                    text_parts.extend([item["text"]] if whole else _extract_content_text(item.get("content")))
            elif kind == "message_start":
                bounds.append((len(text_parts), False))
                msg_delta_seen = False
                errors.message.clear()
                open_id = _opened_id(msg.get("message"))
            elif kind == "message_update":
                ev = msg["assistantMessageEvent"] if isinstance(msg.get("assistantMessageEvent"), Mapping) else {}
                named = _first_id(ev.get("error"), ev.get("message"), msg.get("message"))
                if named and open_id and named != open_id:
                    errors.message.clear()  # another message is open now, although no frame started it
                open_id = named or open_id or _opened_id(msg.get("message"))
                if ev.get("type") == "text_delta" and isinstance(ev.get("delta"), str):
                    text_parts.append(ev["delta"])
                    msg_delta_seen = True
                elif ev.get("type") == "error":
                    note_frame(ev, msg.get("message"))
            elif kind == "message_end":
                consume(msg.get("message"), collect_text=not msg_delta_seen)
                bounds.append(_message_bound(msg.get("message"), text_parts, bounds))
                msg_delta_seen, turn_msg_seen = False, True
                note_streamed(msg.get("message"), errors.message)
                errors.message.clear()
                open_id = None
            elif kind == "turn_end":
                if not turn_msg_seen:
                    consume(msg.get("message"), collect_text=not msg_delta_seen)
                note_streamed(msg.get("message"), errors.turn)
                for count in (errors.message, errors.unbound, errors.turn):
                    count.clear()
                open_id = None
                bounds.append(_message_bound(msg.get("message"), text_parts, bounds))
                msg_delta_seen = turn_msg_seen = False
            elif kind == "agent_end":
                messages = msg.get("messages")
                try:
                    if isinstance(messages, list):
                        for entry in messages:  # first: the slower work below may not finish
                            errors.step(check)
                            if _is_assistant(entry):
                                for err in errors.lists(_pi_error(entry), _message_id(entry), check):
                                    note_error(err)
                        _reconcile_agent_end_text(messages, text_parts, bounds, check)
                        fresh = _unrecorded_usage(
                            messages, recorded, lambda raw: usage_event_from_dict(engine, raw, conn_id, model), check)
                        for index, entry in enumerate(messages):
                            if index % _CHECK_EVERY == _CHECK_EVERY - 1:
                                check()
                            consume(entry, collect_text=False, record_usage=index in fresh)
                    check()
                except Deadline:
                    if limit is None and last_error is None:
                        raise  # an answer can be too late; a limit or an error found is reported all the same
                return finish()
            elif kind == "turn.completed":
                note_usage(msg.get("usage"), "turn")
                return finish()
            elif kind == "usage":
                raw = msg.get("usage") if isinstance(msg.get("usage"), Mapping) else msg
                if (ev := note_usage(raw, "turn")) is not None:
                    recorded.append(_report(ev["data"], {"usage": raw}, frame=True))
            elif kind in ("rate_limit", "limit"):
                said = {name: scalar(msg.get(name)) for name in ("status", "scope")}
                events.append(c.event("limit", f"{engine}.{kind}", said))
                limit = _merge_limit(_typed_limit_from_msg(engine, msg, f"{engine}.{kind}", clock, wall_clock), limit)
            elif kind == "error":
                note_frame(msg)
            elif kind == "result":
                note_usage(msg["usage"] if isinstance(msg.get("usage"), Mapping) else msg.get("stats"), "session_total")
                note_unread()
                status = msg.get("status")
                is_err = (msg.get("is_error") is True or status == "error"
                          or isinstance(msg.get("error"), (str, Mapping))
                          or _error_fields(msg)[0] in _LIMIT_ERROR_TAGS | _AUTH_ERROR_TAGS | _SAFE_ERROR_TAGS)
                if not is_err and status in (None, "ok", "success") and msg.get("subtype") in (None, "success"):
                    final_text = msg.get("text") if isinstance(msg.get("text"), str) else msg.get("result")
                    if isinstance(final_text, str) and not text_parts:
                        text_parts.append(final_text)
                    return c.result(rid, None, text="".join(text_parts), events=events)
                note_error(msg)
                return _classify_error_frame(rid, last_error, limit, events, model)
    except BaseException:
        note_unread()
        raise


def drive_opencode(process, request: dict, deadline_at: float, events: list[dict],
                   *, clock: Callable[[], float], wall_clock: Callable[[], float]) -> dict:
    """Drive one ``opencode run --format json`` turn via ``routes.engines.opencode.Parser``."""
    rid, route = request["request_id"], request["route"]
    model, conn_id = route["model"], c.connection_key(route)
    try:
        parser = oc.Parser(connection_id=conn_id, model=model, wall=wall_clock, clock=clock)
    except ValueError as exc:
        raise _Protocol(f"opencode_{exc}") from None
    process.send(request["prompt"])
    process.close_stdin()
    seen_valid = False
    while (line := _read_raw_line(process, deadline_at, clock)) is not None:
        raw_line = line if line.endswith("\n") else line + "\n"
        anomalies_before = len(parser.anomalies)
        drafts = parser.feed(raw_line)
        seen_valid = seen_valid or bool(raw_line.strip() and len(parser.anomalies) == anomalies_before)
        for draft in drafts:
            if draft["type"] == "usage":
                counts = {name: dict(draft["payload"][name]) for name in (*u.COUNTS, "cost_usd")}
                events.append(c.event("usage", "opencode.step_finish", counts))
    if not seen_valid and parser.anomalies:
        raise _Protocol("opencode stdout is not valid JSON events")
    probe = getattr(process, "exit_code", None)
    raw_code = probe() if callable(probe) else probe
    parser.end(raw_code if type(raw_code) is int else None)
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
        return [self._binary, *self.argv_prefix, "--model", validate_model(request["route"]["model"])]

    def env(self, request: dict) -> dict[str, str]:
        kind = request["route"]["connection"]["kind"]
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
