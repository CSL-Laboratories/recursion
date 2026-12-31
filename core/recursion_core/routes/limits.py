"""What happens when a route hits a limit: shown, user-configurable, never a silent switch (Nov 8 briefing).

The owner's 2026-11-08 briefing: "when a subscription hits a limit, show it clearly and let the user switch. Model
or provider per request, what happens at a limit, and fallback order are all user-configurable. The
default is show and ask, never a silent switch."

* The model, engine and connection are already chosen per request (``route``).
* ``route.limits`` (or the user's default passed to ``RouteService``) sets ``on_limit``:

  - ``ask`` (default): nothing else runs; the result carries a ``limit_notice`` with the connection,
    scope, reset time and the user's choices (wait, each configured fallback route, cancel).
  - ``wait``: nothing else runs; the notice says the request waits for ``reset_at`` (the surface or
    daemon re-submits then; no scheduler lives here).
  - ``fallback``: the service tries the user's own ``fallback`` routes in the user's order. Every
    switch is visible: a ``fallback`` event and ``limit_notice.switched_to`` on the result.

* A fallback route is only ever one the user listed. Nothing here picks a route, model or provider
  by itself, and an empty fallback list with ``on_limit = "fallback"`` is refused as invalid.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping

from recursion_core.routes import contract as c

ON_LIMIT = ("ask", "wait", "fallback")
DEFAULT_LIMITS = {"on_limit": "ask", "fallback": []}
MAX_FALLBACK = 8
# Results that mean "this connection is at a limit now": a typed limit, a breaker still open on it, or
# its half-open probe still running (the connection has not shown it recovered). SHORT_FAULT is one model
# for one tenant for a minute (grill Q23), not a subscription limit, so it is not offered as a switch
# point, including the breaker's refusal while that short fence holds.
LIMIT_CODES = (c.PLAN_LIMIT, c.BREAKER_OPEN, c.PROBE_IN_FLIGHT)
_ROUTE_KEYS = {"engine", "model", "connection", "profile", "home", "bare", "api_key_helper", "billing_ack"}


def validate_limits(limits: object, *, allowed_engines: Collection[str] | None = None,
                    snapshot: bool = False) -> dict:
    """Normalise limits or raise ``RouteError(REQUEST_INVALID)``.

    Nested fallback data may be shared until the caller takes ownership.
    The routing loader deep-copies it. RouteService requests a snapshot here.
    """

    if allowed_engines is not None and (isinstance(allowed_engines, (str, bytes, bytearray, memoryview))
                                        or not isinstance(allowed_engines, Collection)):
        raise c.RouteError(c.REQUEST_INVALID, "allowed_engines")
    if not isinstance(limits, Mapping):
        raise c.RouteError(c.REQUEST_INVALID, "route.limits")
    try:
        limits = dict(limits)
    except Exception:
        raise c.RouteError(c.REQUEST_INVALID, "route.limits") from None
    if limits.keys() - {"on_limit", "fallback"}:
        raise c.RouteError(c.REQUEST_INVALID, "route.limits")
    on_limit = c._exact_text(limits.get("on_limit", "ask"))
    fallback = limits.get("fallback", [])
    if on_limit not in ON_LIMIT:
        raise c.RouteError(c.REQUEST_INVALID, "route.limits.on_limit")
    if type(fallback) is not list:
        raise c.RouteError(c.REQUEST_INVALID, "route.limits.fallback")
    fallback = fallback[:MAX_FALLBACK + 1]
    if len(fallback) > MAX_FALLBACK:
        raise c.RouteError(c.REQUEST_INVALID, "route.limits.fallback")
    if on_limit == "fallback" and not fallback:
        raise c.RouteError(c.REQUEST_INVALID, "route.limits.fallback is empty: nothing the user chose to switch to")
    routes = [_fallback_route(entry, allowed_engines, snapshot=snapshot) for entry in fallback]
    return {"on_limit": on_limit, "fallback": routes}


def _fallback_route(entry: object, allowed_engines: Collection[str] | None, *, snapshot: bool) -> dict:
    from recursion_core.routes.service import _clone_result

    try:
        if not isinstance(entry, Mapping):
            raise ValueError
        route = dict(entry)
        if route.keys() - _ROUTE_KEYS:
            raise ValueError
        probe = {"contract": c.CONTRACT_VERSION, "request_id": "limits", "tenant": "limits", "prompt": "-",
                 "deadline_s": 1.0, "route": route}
        validated = c.validate_request(probe, allowed_engines=allowed_engines)["route"]
        if isinstance(validated.get("profile"), Mapping):
            validated["profile"] = dict(validated["profile"])
        # Always check for cycles and excessive depth, even for validation alone.
        detached = _clone_result(validated)
        return detached if snapshot else validated
    except c.RouteError:
        raise
    except (LookupError, TypeError, ValueError, RuntimeError, OverflowError):
        raise c.RouteError(c.REQUEST_INVALID, "route.limits.fallback entry") from None


def describe(route: Mapping) -> dict:
    """What the user sees for a route: engine, model and connection key. Never a credential value."""

    return {"engine": route["engine"], "model": route["model"], "connection": c.connection_key(route)}


def notice(result: Mapping, route: Mapping, limits: Mapping) -> dict | None:
    """The visible limit notice for a result, or None when the result is not a limit."""

    if result.get("code") not in LIMIT_CODES:
        return None
    signal = result.get("limit")
    if not isinstance(signal, Mapping):
        signal = {}
    reset_at = result.get("retry_at")
    if not c.finite_number(reset_at):
        reset_at = signal.get("reset_at")
        if not c.finite_number(reset_at):
            reset_at = None
    here = describe(route)
    choices = [{"action": "wait", "until": reset_at}]
    choices += [{"action": "switch", "route": describe(r)} for r in limits["fallback"]]
    choices.append({"action": "cancel"})
    return {
        "message": f"{here['connection']} ({here['engine']}, {here['model']}) is at a usage limit",
        "route": here,
        "code": result["code"],
        "scope": signal.get("scope", _refusal_scope(result, here["connection"])),
        "source": signal.get("source", result.get("detail", "")),
        "reset_at": reset_at,
        "on_limit": limits["on_limit"],
        "choices": choices,
        "switched_to": None,
        "attempts": [here],
    }


def record_outcome(breaker, connection: str, model: str, tenant: str, result: dict, probe: str | None) -> str:
    """Book a result on the breaker, then every model bucket the same turn also found at its limit.

    ``result["limit"]`` is the signal reported to the caller. Its ``other_limits`` are the signals of other
    buckets: a model's own longer wait must outlast a connection-wide limit that ends sooner.
    """

    signal = result.get("limit") if result.get("code") == c.PLAN_LIMIT else None
    others = signal.get("other_limits") if isinstance(signal, dict) else None
    if type(others) is not list or not others:
        return breaker.record(connection, model, tenant, result, probe)
    from recursion_core.routes._fleet_drivers import _MAX_TURN_LIMITS
    from recursion_core.routes.breaker import _signal

    # As in the fleet driver, retain the newest buckets and the latest
    # reset for each. Only charge one failure per bucket on the backoff ladder.
    primary = _signal(signal)
    if primary is None:
        return breaker.record(connection, model, tenant, result, probe)
    buckets = {}
    for raw in others[-(_MAX_TURN_LIMITS - 1):]:
        other = _signal(raw)
        if other is None or other["scope"] != "model":
            continue
        name, reset = other["model"], other["reset_at"]
        previous = buckets.get(name, primary if name == primary["model"] else None)
        if previous is None or (reset is not None and (previous["reset_at"] is None or reset > previous["reset_at"])):
            buckets[name] = other
    if repeated := buckets.pop(primary["model"], None):
        result["limit"] = dict(signal, reset_at=repeated["reset_at"])
    effect = breaker.record(connection, model, tenant, result, probe)
    for other in buckets.values():
        breaker.record(connection, model, tenant, {"code": c.PLAN_LIMIT, "limit": other}, None)
    return effect


def _refusal_scope(result: Mapping, connection: str) -> str:
    """A breaker refusal names the key it hit in ``detail``: a model bucket key is model scope."""

    detail = result.get("detail")
    bucket = isinstance(detail, str) and detail.startswith(connection + "#model:")
    return "model" if bucket else "connection"
