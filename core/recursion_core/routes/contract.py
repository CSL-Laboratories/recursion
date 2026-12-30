"""One route contract for every engine adapter (CSL-797, candidate). See README.md.

The contract is plain dicts that round-trip through JSON, so a surface, an adapter or a later Rust
core can speak it without importing Python types. Every refusal and failure carries a typed code
from ``CODES``; nothing downstream reads wording.

Request::

    {"contract": "recursion.route/v0", "request_id": "r1", "tenant": "t1", "prompt": "...",
     "deadline_s": 120.0,
     "route": {"engine": "claude_code" | "codex" | "pi" | "hermes" | "opencode",
               "model": "<model id>",
               "connection": {"kind": "subscription" | "api_key" | "passthrough", "id": "<login or key id>",
                              "credential_env": "<name>",  # api_key, unless key_source is api_key_helper
                              "key_source": "custody" | "api_key_helper",  # claude_code api_key only
                              "method": "<built-in method>",  # passthrough (claude_code only)
                              "metered_per_model": false},
               "bare": false,                             # claude_code: refused on subscription only
               "api_key_helper": "absent" | "present",    # claude_code subscription: reported by the surface
               "billing_ack": "api_key_helper",           # the user chose to run billing their API key
               "limits": {"on_limit": "ask" | "wait" | "fallback", "fallback": [<route>, ...]},
               "profile": {...}}}                         # pi/hermes/opencode only (B3)

Result::

    {"contract", "request_id", "status": "ok" | "error", "code": None | <CODES>, "text",
     "limit": None | <limit signal>, "events": [<event>], "detail": str,
     "retry_at": None | float,     # when a BREAKER_OPEN / PROBE_IN_FLIGHT / SHORT_FAULT refusal may clear
     "breaker_effect": "none" | "opened" | "short_fault" | "closed" | "probe_released",
     "limit_notice": None | <limits.notice>}   # shown to the user at a limit; never a silent switch

Event::

    {"kind": "retry" | "usage" | "limit" | "text" | "fallback", "source": "<vendor field it was read from>", "data": {...}}

Limit signal (the only thing that can trip a connection's breaker)::

    {"scope": "connection" | "model", "model": str | None, "reset_at": float | None,
     "source": "<typed vendor field>"}

``reset_at`` is an absolute reading of the breaker clock (the same clock as deadlines). A vendor
``resetsAt`` is Unix epoch seconds and is translated with ``vendor_reset`` before it is stored.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Collection, Mapping

CONTRACT_VERSION = "recursion.route/v0"

OK = "ok"
# Typed result codes. Only PLAN_LIMIT fences a connection; SHORT_FAULT fences one model for one tenant
# briefly (grill Q23); every other code stays with its own request.
PLAN_LIMIT = "plan_limit"  # typed vendor limit signal; trips the connection (or vendor model bucket)
SHORT_FAULT = "short_fault"  # vague quota-sounding text outside the model payload (grill Q23)
ENGINE_ERROR = "engine_error"  # typed engine failure that is not a limit
AUTH_FAILED = "auth_failed"
PROTOCOL_ERROR = "protocol_error"  # engine output that does not parse as the protocol
ENGINE_EXITED = "engine_exited"  # stream ended before a result
DEADLINE_EXCEEDED = "deadline_exceeded"  # Recursion's own deadline: never an engine fault (S4)
BREAKER_OPEN = "breaker_open"
PROBE_IN_FLIGHT = "probe_in_flight"
SUBSCRIPTION_ROUTE_REFUSED = "subscription_route_refused"  # B3, from subscription_routes
LAUNCH_REFUSED = "launch_refused"  # e.g. a Codex config that would enable the updater (B11)
REQUEST_INVALID = "request_invalid"
ENGINE_UNKNOWN = "engine_unknown"
ROUTE_CHOICE_REQUIRED = "route_choice_required"  # the user must pick (e.g. apiKeyHelper outranks sign-in)

CODES = frozenset(
    {
        PLAN_LIMIT,
        SHORT_FAULT,
        ENGINE_ERROR,
        AUTH_FAILED,
        PROTOCOL_ERROR,
        ENGINE_EXITED,
        DEADLINE_EXCEEDED,
        BREAKER_OPEN,
        PROBE_IN_FLIGHT,
        SUBSCRIPTION_ROUTE_REFUSED,
        LAUNCH_REFUSED,
        REQUEST_INVALID,
        ENGINE_UNKNOWN,
        ROUTE_CHOICE_REQUIRED,
    }
)
# Codes that come from the engine run itself (as opposed to a refusal before launch).
ENGINE_CODES = frozenset({PLAN_LIMIT, SHORT_FAULT, ENGINE_ERROR, AUTH_FAILED, PROTOCOL_ERROR, ENGINE_EXITED})

ENGINES = ("claude_code", "codex", "pi", "hermes", "opencode")
PROFILE_ENGINES = ("pi", "hermes", "opencode")
CONNECTION_KINDS = ("subscription", "api_key", "passthrough")


def finite_number(value: object) -> bool:
    """True for an exact ``int`` or ``float`` that a float can hold. Never raises.

    Types are compared by identity: ``isinstance`` believes a ``__class__`` property, and
    ``in (int, float)`` believes a metaclass ``__eq__``. An int is converted, not compared with the
    float range, so the answer is ``math.isfinite``'s: ``10**400`` overflows and is refused, while an
    int just past the largest float rounds down to it and is kept. A caller that picks the latest of
    several resets with ``math.isfinite`` would otherwise have its pick refused here. A bool is not a
    number.
    """

    if not (type(value) is int or type(value) is float):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


def _exact_text(value: object) -> str | None:
    """``value`` as an exact ``str`` when it is a non-empty string, else None. Never raises.

    The real type is asked, not ``__class__``. A ``str`` subclass (an enum member) is copied to its plain
    text: a subclass may be unhashable, or format as something else, and it would reach the breaker key.
    """

    if not issubclass(type(value), str):
        return None
    return str.__str__(value) or None


class RouteError(Exception):
    """A typed refusal; ``code`` is one of ``CODES``."""

    def __init__(self, code: str, detail: str = "") -> None:
        assert code in CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


def validate_request(request: object, *, allowed_engines: Collection[str] | None = None) -> dict:
    """Return a normalised copy of ``request`` or raise ``RouteError(REQUEST_INVALID)``."""

    if not isinstance(request, Mapping):
        raise RouteError(REQUEST_INVALID, "request is not an object")
    texts = {"contract": _exact_text(request.get("contract"))}
    if texts["contract"] != CONTRACT_VERSION:
        raise RouteError(REQUEST_INVALID, "contract")
    for name in ("request_id", "tenant", "prompt"):
        texts[name] = _exact_text(request.get(name))
        if texts[name] is None:
            raise RouteError(REQUEST_INVALID, name)
    deadline = request.get("deadline_s")
    if not finite_number(deadline) or deadline <= 0:
        raise RouteError(REQUEST_INVALID, "deadline_s")
    route = request.get("route")
    if not isinstance(route, Mapping):
        raise RouteError(REQUEST_INVALID, "route")
    engine = _exact_text(route.get("engine"))
    valid_engines = ENGINES if allowed_engines is None else allowed_engines
    if engine is None:  # named, never formatted: str() raises for 10**5000 and for a deeply nested list
        raise RouteError(ENGINE_UNKNOWN, "route.engine")
    if engine not in valid_engines:
        raise RouteError(ENGINE_UNKNOWN, engine)
    model = _exact_text(route.get("model"))
    if model is None:
        raise RouteError(REQUEST_INVALID, "route.model")
    conn = route.get("connection")
    if not isinstance(conn, Mapping):
        raise RouteError(REQUEST_INVALID, "route.connection.kind")
    conn = dict(conn)
    conn_texts = {name: _exact_text(conn[name]) for name in
                  ("kind", "id", "key_source", "credential_env", "method") if name in conn}
    conn.update((name, text) for name, text in conn_texts.items() if text is not None)
    kind = conn_texts.get("kind")
    if kind not in CONNECTION_KINDS:
        raise RouteError(REQUEST_INVALID, "route.connection.kind")
    if conn_texts.get("id") is None:
        raise RouteError(REQUEST_INVALID, "route.connection.id")
    key_source = conn_texts.get("key_source", "custody")
    if key_source not in ("custody", "api_key_helper") or (key_source == "api_key_helper" and (
            kind != "api_key" or engine != "claude_code")):
        raise RouteError(REQUEST_INVALID, "route.connection.key_source")
    if kind == "api_key" and key_source == "custody" and conn_texts.get("credential_env") is None:
        raise RouteError(REQUEST_INVALID, "route.connection.credential_env")
    if kind == "passthrough" and (engine != "claude_code" or conn_texts.get("method") is None):
        raise RouteError(REQUEST_INVALID, "route.connection.method")
    if "limits" in route:
        from recursion_core.routes.limits import validate_limits  # local: limits imports this module

        validate_limits(route["limits"], allowed_engines=allowed_engines)
    if engine in PROFILE_ENGINES and not isinstance(route.get("profile"), Mapping):
        raise RouteError(REQUEST_INVALID, "route.profile")
    out = dict(request)
    out.update(texts)
    out["route"] = dict(route)
    out["route"].update(engine=engine, model=model, connection=conn)
    return out


def connection_key(route: Mapping) -> str:
    """The meter a route is billed through: the login or key, never the engine id (grill Q8)."""

    conn = route["connection"]
    return f"{conn['kind']}:{conn['id']}"


def vendor_reset(epoch: object, clock: Callable[[], float], wall: Callable[[], float]) -> float | None:
    """Translate a vendor Unix-epoch ``resetsAt`` onto ``clock``.

    ``clock`` is the breaker and deadline clock and may be monotonic. ``wall`` reads Unix epoch
    seconds (``time.time``). The same function for both leaves the number unchanged, which is what
    the fakes do. A value or a reading of either clock that is not a ``finite_number``, or a
    reset that is already past on ``clock``, becomes None so the breaker uses its own cooldown
    instead of treating a real epoch as eight days away.
    """

    if not finite_number(epoch):
        return None
    now, unix = clock(), wall()
    if not (finite_number(now) and finite_number(unix)):
        return None
    translated = now + (float(epoch) - unix)
    later = clock()
    return translated if finite_number(translated) and finite_number(later) and translated > later else None


def limit_signal(scope: str, source: str, *, model: str | None = None, reset_at: float | None = None) -> dict:
    """Build a limit signal. Adapters call this only from typed vendor fields, never from text.

    A model scope needs a model id string: the breaker ignores a signal that names anything else.
    """

    model = _exact_text(model) if scope == "model" else None
    if scope not in ("connection", "model") or (scope == "model" and model is None):
        raise ValueError(scope)
    if not finite_number(reset_at):
        reset_at = None
    return {"scope": scope, "model": model, "reset_at": reset_at, "source": source}


def event(kind: str, source: str, data: Mapping | None = None) -> dict:
    return {"kind": kind, "source": source, "data": dict(data or {})}


def result(request_id: str, code: str | None, *, text: str = "", limit: dict | None = None,
           events: list | None = None, detail: str = "", retry_at: float | None = None) -> dict:
    if code is not None and code not in CODES:
        raise ValueError(code)
    if type(request_id) is not str:  # a refused request's own id reaches here: a result stays strict JSON
        request_id = ""
    if not finite_number(retry_at):  # as a signal's reset_at: a result stays strict JSON
        retry_at = None
    return {
        "contract": CONTRACT_VERSION,
        "request_id": request_id,
        "status": OK if code is None else "error",
        "code": code,
        "text": text,
        "limit": limit,
        "events": list(events or []),
        "detail": detail,
        "retry_at": retry_at,
        "breaker_effect": "none",
        "limit_notice": None,
    }


# Words that sound like a quota. Seen outside the model payload (a typed error envelope's free text),
# they make at most a SHORT_FAULT on one model for one tenant (grill Q23); they never make a PLAN_LIMIT.
_QUOTA_WORDS = ("quota", "rate limit", "rate-limit", "usage limit", "limit reached", "exhausted", "too many requests")


def sounds_like_quota(text: object) -> bool:
    return isinstance(text, str) and any(word in text.lower() for word in _QUOTA_WORDS)
