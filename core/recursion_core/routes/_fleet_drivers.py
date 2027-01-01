"""Shared JSONL/stdio CLI drivers for ``recursion.route/v0`` adapters with an injected ``launcher``.
Nothing here spawns processes directly, reads credential files, or mutates ``os.environ``.
Model output is untrusted and never scanned for rate-limit, quota, or authentication keywords."""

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
from recursion_core.routes._fleet_drivers_helpers import (
    _error_fields, _is_assistant, _join_errors, _limit_bucket, _limit_hints, _mapping, _merge_buckets, _message_id,
)
from recursion_core.routes._fleet_reconcile import (
    _extract_content_text, _first_present, _message_bound, _reconcile_agent_end_text, _Report, _report,
    _unrecorded_usage,
)
from recursion_core.routes.base import Deadline, RouteAdapter, _Protocol, scalar
from recursion_core.routes.engines import opencode as oc
from recursion_core.routes.launch import ReadTimeout, child_env

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SURROGATE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")
_SPACE = re.compile(r"\s")
_LOADS = json.loads
_DECODER = json.JSONDecoder()
_JSON_TAIL = re.compile(r"[ \t\r\n]*")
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
    if binary is None:
        return default
    if not isinstance(binary, str) or not binary or _CONTROL.search(binary) or _SURROGATE.search(binary):
        raise ValueError("binary must be a non-empty string without control bytes")
    return binary


def validate_model(model: object) -> str:
    if (not isinstance(model, str) or not model or len(model) > _MAX_MODEL_LEN or model.startswith("-")
            or _CONTROL.search(model) or _SURROGATE.search(model)
            or (_SPACE.search(model) if type(model) is str else any(ch.isspace() for ch in model))):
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
    if not _mapping(raw):
        return None
    output = u.whole(_first_present(raw, "output_tokens", "output"))
    reasoning = u.whole(_first_present(raw, "reasoning_tokens", "thoughts", "reasoning"))
    inputs = u.whole(_first_present(raw, "input_tokens", "input"))
    read = u.whole(_first_present(raw, "cache_read_tokens", "cacheRead", "cached"))
    written = u.whole(_first_present(raw, "cache_write_tokens", "cacheWrite"))
    # Output includes reasoning. A missing addend or an inexact sum gives only a lower bound.
    exact = False
    if output is None:
        output = reasoning
    elif reasoning is not None:
        total = output + reasoning
        exact = total <= u.MAX_EXACT
        output = total if exact else max(output, reasoning)
    if (cost := raw.get("cost_usd")) is None:
        cost = raw.get("cost")
        if _mapping(cost):
            cost = cost.get("total")
    if type(cost) is not float or not math.isfinite(cost) or cost < 0:
        cost = u.whole(cost)
    return u._fleet_event(engine, connection_id, model, span, inputs, output, exact, reasoning, read, written, cost)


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
        if type(line) is str and line and line[0] == "{" and json.loads is _LOADS:
            obj, end = _DECODER.raw_decode(line)
            if end != len(line) and not _JSON_TAIL.fullmatch(line, end):
                raise ValueError("extra data")
        else:
            obj = json.loads(line)
    except (ValueError, RecursionError):
        raise _Protocol("stdout line is not JSON") from None
    if not isinstance(obj, dict):
        raise _Protocol("stdout line is not a JSON object")
    return obj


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
    """Combine the turn's limits. A bare signal adds nothing to another one."""
    if new is None or old is None:
        return old if new is None else new
    if isinstance(new, _BareLimit) or isinstance(old, _BareLimit):
        return old if isinstance(new, _BareLimit) else new
    return _merge_buckets(new, old, _MAX_TURN_LIMITS)


def _is_limit_error(msg: Mapping) -> bool:
    err_tag, status, _text, _src = _error_fields(msg)
    return status == 429 or err_tag in _LIMIT_ERROR_TAGS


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
    """Use the limit already read. Reading a retry hint again would move its reset."""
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
    if not _is_assistant(message) or message.get("stopReason") not in ("error", "aborted"):
        return None
    names = ("error", "code", "status", "retry_after_s", "resets_at", "resetsAt", "scope", "model")
    frame = {"type": "error", "message": message.get("errorMessage")}
    frame.update(zip(names, map(message.get, names)))
    return frame


def _error_key(err: Mapping, latest: float = math.inf) -> tuple:
    """Key a limit by bucket and typed hints without reading a clock. True equals 1 but is never a wait."""
    tag, status, text, src = _error_fields(err)
    if status != 429 and tag not in _LIMIT_ERROR_TAGS:
        return tuple((type(value), None if isinstance(value, (dict, list)) else value) for value in (tag, status, text))
    sure, waits, epochs = _limit_hints(_holders(src, err), latest, _finite_number)
    model, stated = _limit_bucket(src, err)
    return "limit", model, stated or sure, waits, epochs


def _first_id(*copies: object) -> str:
    for one in copies:
        if _is_assistant(one) and (name := _message_id(one)):
            return name
    return ""


def _opened_id(message: object) -> str | None:
    """The id of the message that a frame opens, "" if it gives none, or None if no assistant message is opened."""
    if _is_assistant(message):
        return _message_id(message)
    return None if _mapping(message) and message.get("role") is not None else ""


def _stated_errors(frame: Mapping, message: object) -> list[tuple[Mapping, dict, dict]]:
    """Read each error as given, with the shared bucket and text, and with the shared hints too."""
    def failed(*copies: object) -> list[Mapping]:
        return [_pi_error({**one, "stopReason": "error"}) for one in copies if _is_assistant(one)]

    inside = failed(frame.get("error"))
    own = {name: value for name, value in frame.items() if name != "error"} if inside else frame
    copies = [*failed(frame.get("message"), message), own, *inside]
    fields = [_error_fields(one) for one in copies]
    buckets = [_limit_bucket(said[3], one) for said, one in zip(fields, copies)]
    holders = [_holders(said[3], one) for said, one in zip(fields, copies)]
    return _join_errors(copies, fields, buckets, holders, _HOLDERS)


class _ErrorLog:
    """Match repeated errors in a turn so a replay never restarts a retry wait."""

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
        key = _error_key(err, self._latest)
        for count in (self._unnamed, self.unbound, self.turn):
            count[key] += 1

    def add_vague(self, err: Mapping, read: Mapping, message_id: str, scope: Counter[tuple]) -> None:
        """Take a copy that was read as ``read``, so that it is not taken for another bucket when it comes alone."""
        if _is_limit_error(err) and _limit_bucket(_error_fields(err)[3], err)[0] != read["model"]:
            key = _error_key(err, self._latest)
            if not self._stated(key, message_id, scope, False):  # else it is found as it is
                self._take(("vague", key), message_id, scope)

    def repeats(self, err: Mapping, message_id: str, scope: Counter[tuple], bind: bool = True) -> bool:
        """Match one streamed error, optionally binding an earlier unbound error to this message."""
        for key in self._keys(err, message_id):
            if self._stated(key, message_id, scope, bind):
                break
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
        """Yield new errors in the last frame. A streamed message can be repeated only once.
        A match without an id gives way if the id is listed later, without reading ahead.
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
            for _, _, held, group in wait.copy():
                self.step(check)
                if group[0] < len(lost[held]):
                    self._refile(key, held, check)
            for _, _, held, group in wait:
                self.step(check)
                for other in held:
                    if other not in ways and rank[other] < math.inf and group[1]:
                        ways[other] = far + 1, held, (next(iter(group[1])), each, way)
                        queue.append(other)
        rank.update(dict.fromkeys(ways, math.inf))

    def _repeat(self, taker: tuple, check: Callable[[], None]) -> bool:
        """Follow decreasing ranks to a free message, reassigning earlier matches along the shortest path.
        Cycles can raise ranks forever. On a repeated rise, budget as many survey steps as the search took.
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
    errors = None
    text_parts: list[str] = []
    counted = text_size = 0
    prefix, prefix_end = "", 0
    bounds: list[tuple[int, bool]] = []  # where in text_parts a streamed piece ends; whether it is a whole message
    recorded: list[_Report] = []
    limit: dict | None = None
    last_error: Mapping | None = None
    open_id: str | None = None  # the id of the open message, "" if it has none so far; None when none is open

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
        for _, alone, joined in stated:
            for err in (alone, joined):
                if not errors.repeats(err, message_id, scope, carried):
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
                continue
            if kind == "message" and msg.get("role") == "assistant":
                chunks = _extract_content_text(msg.get("content"))
                if msg.get("delta") is True:
                    text_parts.extend(chunks)
                elif joined := "".join(chunks):
                    # Only a whole message as long as the stream can repeat it. Count each part once.
                    while counted < len(text_parts):
                        text_size += len(text_parts[counted])
                        counted += 1
                    if len(joined) == text_size:
                        prefix += "".join(text_parts[prefix_end:])
                        prefix_end = counted
                        if joined == prefix:
                            continue
                    text_parts.append(joined)
                continue
            if errors is None and kind in ("message_start", "message_update", "message_end", "turn_end",
                                           "agent_end", "error"):
                errors = _ErrorLog(deadline_at)
            if kind == "item.completed":
                item = msg.get("item")
                if _mapping(item) and item.get("type") in ("agent_message", "agentMessage", "message"):
                    if isinstance(item.get("text"), str):
                        text_parts.append(item["text"])
                    else:
                        text_parts.extend(_extract_content_text(item.get("content")))
            elif kind == "message_start":
                bounds.append((len(text_parts), False))
                msg_delta_seen = False
                errors.message.clear()
                open_id = _opened_id(msg.get("message"))
            elif kind == "message_update":
                message = msg.get("message")
                ev = msg["assistantMessageEvent"] if _mapping(msg.get("assistantMessageEvent")) else {}
                named = _first_id(ev.get("error"), ev.get("message"), message)
                if named and open_id and named != open_id:
                    errors.message.clear()  # another message is open now, although no frame started it
                open_id = named or open_id or _opened_id(message)
                if ev.get("type") == "text_delta" and isinstance(ev.get("delta"), str):
                    text_parts.append(ev["delta"])
                    msg_delta_seen = True
                elif ev.get("type") == "error":
                    note_frame(ev, message)
            elif kind in ("message_end", "turn_end"):
                message, ending = msg.get("message"), kind == "turn_end"
                if not ending or not turn_msg_seen:
                    consume(message, collect_text=not msg_delta_seen)
                if not ending:
                    bounds.append(_message_bound(message, text_parts, bounds))
                note_streamed(message, errors.turn if ending else errors.message)
                errors.message.clear()
                open_id = None
                if ending:
                    errors.unbound.clear()
                    errors.turn.clear()
                    bounds.append(_message_bound(message, text_parts, bounds))
                msg_delta_seen, turn_msg_seen = False, not ending
            elif kind == "agent_end":
                check = partial(_check_deadline, deadline_at, clock)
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
                raw = msg.get("usage") if _mapping(msg.get("usage")) else msg
                if (ev := note_usage(raw, "turn")) is not None:
                    recorded.append(_report(ev["data"], {"usage": raw}, frame=True))
            elif kind in ("rate_limit", "limit"):
                source = f"{engine}.{kind}"
                said = {"status": scalar(msg.get("status")), "scope": scalar(msg.get("scope"))}
                events.append(c.event("limit", source, said))
                limit = _merge_limit(_typed_limit_from_msg(engine, msg, source, clock, wall_clock), limit)
            elif kind == "error":
                note_frame(msg)
            elif kind == "result":
                note_usage(msg["usage"] if _mapping(msg.get("usage")) else msg.get("stats"), "session_total")
                note_unread()
                status = msg.get("status")
                is_err = (msg.get("is_error") is True or status == "error"
                          or (msg.get("error") is not None and isinstance(msg["error"], (str, Mapping)))
                          or (tag := _error_fields(msg)[0]) in _LIMIT_ERROR_TAGS
                          or tag in _AUTH_ERROR_TAGS or tag in _SAFE_ERROR_TAGS)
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
        seen_valid = seen_valid or (not raw_line.isspace() and len(parser.anomalies) == anomalies_before)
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
    engine = default_binary = "grok"
    argv_prefix = ("run", "--output-format", "json")


class GeminiCliAdapter(_DirectCliAdapter):
    engine = "gemini_cli"
    default_binary = "gemini"
    argv_prefix = ("--output-format", "stream-json")


class DevinAdapter(_DirectCliAdapter):
    engine = default_binary = "devin"
    argv_prefix = ("run", "--output-format", "json")
    fallback_scrub = DEVIN_SCRUB
    fallback_key_names = DEVIN_API_KEY_ENV
