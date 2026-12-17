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
import time
from collections.abc import Callable, Mapping

from recursion_core.child_env import profile_for
from recursion_core.routes import contract as c
from recursion_core.routes import usage as u
from recursion_core.routes.base import Deadline, RouteAdapter, _Protocol, scalar
from recursion_core.routes.engines import opencode as oc
from recursion_core.routes.launch import ReadTimeout, child_env
from recursion_core.routes.wrapper_route import WRAPPER_ENGINES, WrapperRouteAdapter
from recursion_core.subscription_routes import AntigravityPin, WrapperInstall

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SURROGATE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")
_MAX_MODEL_LEN = 256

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


def usage_event_from_dict(engine: str, raw: object, connection_id: str, model: str | None,
                          *, span: str = "turn") -> dict | None:
    """Convert a typed usage object from a JSONL frame into a canonical ``routes.usage`` event."""
    if not isinstance(raw, Mapping):
        return None
    output_val = u.whole(raw.get("output_tokens"))
    reasoning_val = u.whole(raw.get("reasoning_tokens"))
    counts = {
        "input_tokens": _count_measure(raw.get("input_tokens")),
        "reasoning_tokens": _count_measure(reasoning_val),
        "cache_read_tokens": _count_measure(raw.get("cache_read_tokens")),
        "cache_write_tokens": _count_measure(raw.get("cache_write_tokens")),
    }
    if output_val is not None and reasoning_val is not None and output_val + reasoning_val <= u.MAX_EXACT:
        counts["output_tokens"] = u.measure(output_val + reasoning_val, "known" if output_val + reasoning_val > 0 else "lower_bound", "observed")
    elif output_val is not None or reasoning_val is not None:
        chosen = max(v for v in (output_val, reasoning_val) if v is not None)
        counts["output_tokens"] = u.measure(chosen, "lower_bound", "observed")
    else:
        counts["output_tokens"] = u.unknown()
    cost = _cost_measure(raw.get("cost_usd"))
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


def _typed_limit_from_msg(engine: str, msg: Mapping, source: str,
                          clock: Callable[[], float], wall: Callable[[], float]) -> dict | None:
    status = msg.get("status")
    err_tag = msg.get("error") if isinstance(msg.get("error"), str) else msg.get("code")
    if msg.get("type") in ("rate_limit", "limit"):
        if status not in (None, "rejected", 429):
            return None
    elif status != 429 and err_tag not in _LIMIT_ERROR_TAGS:
        return None
    reset_epoch = msg.get("resets_at") if "resets_at" in msg else msg.get("resetsAt")
    retry_after = msg.get("retry_after_s")
    if reset_epoch is not None:
        reset_at = c.vendor_reset(reset_epoch, clock, wall)
    elif type(retry_after) in (int, float) and math.isfinite(retry_after) and retry_after > 0:
        reset_at = clock() + float(retry_after)
    else:
        reset_at = None
    scope = msg.get("scope")
    bucket_model = msg.get("model") if isinstance(msg.get("model"), str) and msg.get("model") else None
    if scope == "model" and bucket_model is not None:
        return c.limit_signal("model", source, model=bucket_model, reset_at=reset_at)
    return c.limit_signal("connection", source, reset_at=reset_at)


def _classify_error_frame(engine: str, rid: str, msg: Mapping, limit: dict | None,
                          events: list[dict], model: str,
                          clock: Callable[[], float], wall: Callable[[], float]) -> dict:
    err_tag = msg.get("error") if isinstance(msg.get("error"), str) else msg.get("code")
    status = msg.get("status")
    frame_limit = _typed_limit_from_msg(engine, msg, f"{engine}.error", clock, wall)
    if frame_limit is not None and (limit is None or frame_limit["reset_at"] is not None):
        chosen_limit = frame_limit
    else:
        chosen_limit = limit
    if chosen_limit is not None:
        return c.result(rid, c.PLAN_LIMIT, limit=chosen_limit, events=events, detail="typed limit")
    if err_tag in _AUTH_ERROR_TAGS or status == 401:
        detail = err_tag if isinstance(err_tag, str) and err_tag in _AUTH_ERROR_TAGS else "401"
        return c.result(rid, c.AUTH_FAILED, events=events, detail=detail)
    message = msg.get("message") if isinstance(msg.get("message"), str) else msg.get("result")
    if c.sounds_like_quota(message):
        return c.result(rid, c.SHORT_FAULT, events=events, detail=f"untyped quota-like text on {model}")
    detail = err_tag if isinstance(err_tag, str) and err_tag in _SAFE_ERROR_TAGS else "error"
    return c.result(rid, c.ENGINE_ERROR, events=events, detail=detail)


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
    text_parts: list[str] = []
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
            elif kind == "usage":
                raw = msg.get("usage") if isinstance(msg.get("usage"), Mapping) else msg
                ev = usage_event_from_dict(engine, raw, conn_id, model, span="turn")
                if ev is not None:
                    usage_seen = True
                    events.append(ev)
            elif kind in ("rate_limit", "limit"):
                events.append(c.event("limit", f"{engine}.{kind}", {
                    "status": scalar(msg.get("status")),
                    "scope": scalar(msg.get("scope")),
                }))
                limit = _typed_limit_from_msg(engine, msg, f"{engine}.{kind}", clock, wall_clock) or limit
            elif kind == "error":
                last_error = msg
                limit = _typed_limit_from_msg(engine, msg, f"{engine}.error", clock, wall_clock) or limit
            elif kind == "result":
                raw_usage = msg.get("usage")
                if isinstance(raw_usage, Mapping):
                    ev = usage_event_from_dict(engine, raw_usage, conn_id, model, span="session_total")
                    if ev is not None:
                        usage_seen = True
                        events.append(ev)
                if not usage_seen:
                    events.append(u.unread(f"{engine}.usage", conn_id, model, "session_total", "no_report"))
                is_err = msg.get("is_error") is True or msg.get("status") == "error"
                if not is_err and msg.get("status") in (None, "ok") and msg.get("subtype") in (None, "success"):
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
    seen_step_finish = False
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
                seen_step_finish = True
                events.append(c.event("usage", "opencode.step_finish", {
                    name: dict(draft["payload"][name])
                    for name in ("input_tokens", "output_tokens", "reasoning_tokens",
                                 "cache_read_tokens", "cache_write_tokens", "cost_usd")
                }))
    if not seen_valid and parser.anomalies:
        raise _Protocol("opencode stdout is not valid JSON events")
    exit_code: int | None
    if hasattr(process, "exit_code"):
        probe = getattr(process, "exit_code")
        raw_code = probe() if callable(probe) else probe
        exit_code = raw_code if type(raw_code) is int else None
    else:
        exit_code = 0 if seen_step_finish else None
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


def _pin_valid(engine: str, pin: object) -> bool:
    if engine == "cursor":
        return isinstance(pin, WrapperInstall)
    return (
        isinstance(pin, tuple)
        and len(pin) == 4
        and all(isinstance(part, str) and bool(part) for part in pin[:3])
        and isinstance(pin[3], AntigravityPin)
    )


def _wrapper_argv(engine: str, pin: object, binary: str | None) -> Callable[[dict], list[str]]:
    def build(request: dict) -> list[str]:
        model = validate_model(request["route"]["model"])
        if binary is not None:
            exe = binary
        elif engine == "cursor":
            assert isinstance(pin, WrapperInstall)
            exe = pin.launcher_path
        else:
            assert isinstance(pin, tuple)
            exe = pin[2]
        if engine == "cursor":
            return [exe, "agent", "--print", "--output-format", "stream-json", "--model", model]
        return [exe, "run", "--format", "json", "--model", model]
    return build


class PinnedWrapperProxy(RouteAdapter):
    """Deny-by-default proxy for Cursor and Antigravity when composed without a static wrapper pin.

    When a request supplies a valid pin (``route['wrapper']`` for Cursor, ``route['pin']`` for
    Antigravity), this delegates straight to ``WrapperRouteAdapter`` so ``guard_cursor_then_spawn``
    or ``guard_antigravity_then_spawn`` runs on every launch. Without a pin it refuses
    with ``subscription_route_refused`` before touching the launcher.
    """

    def __init__(
        self,
        engine: str,
        launcher,
        clock: Callable[[], float],
        credentials,
        parent_env: Mapping[str, str],
        *,
        driver: Callable[..., dict],
        binary: str | None = None,
        operator_home: str | None = None,
        pre_launch: Callable[[], None] | None = None,
        wall_clock: Callable[[], float] | None = None,
    ) -> None:
        if engine not in WRAPPER_ENGINES:
            raise ValueError(engine)
        if pre_launch is not None and not callable(pre_launch):
            raise TypeError("pre_launch must be a 0-arg callable or None")
        super().__init__(launcher, clock, credentials, parent_env, wall_clock=wall_clock)
        self.engine = engine
        self._driver = driver
        self._binary = validate_binary(binary, "") if binary is not None else None
        self._operator_home = operator_home
        self._pre_launch = pre_launch

    def run(self, request: dict, deadline_at: float) -> dict:
        rid, route = request["request_id"], request["route"]
        if self._pre_launch is not None:
            try:
                self._pre_launch()
            except c.RouteError as err:
                return c.result(rid, err.code, detail=err.detail)
        pin = route.get("wrapper") if self.engine == "cursor" else route.get("pin")
        if pin is None:
            return c.result(rid, c.SUBSCRIPTION_ROUTE_REFUSED, detail="wrapper_pin_missing")
        if not _pin_valid(self.engine, pin):
            return c.result(rid, c.SUBSCRIPTION_ROUTE_REFUSED, detail="wrapper_pin_malformed")
        adapter = WrapperRouteAdapter(
            self.engine,
            self._launcher,
            self._clock,
            self._credentials,
            self._parent_env,
            argv=_wrapper_argv(self.engine, pin, self._binary),
            driver=self._driver,
            pin=pin,
            operator_home=self._operator_home,
            pre_launch=None,
            wall_clock=self._wall,
        )
        return adapter.run(request, deadline_at)
