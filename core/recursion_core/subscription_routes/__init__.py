"""Claude-subscription route refusal for Pi, Hermes and OpenCode profiles, plus the 2026-11-08 Copilot and Nous
own-loop routes and the 2026-11-09 wrapper pins (CSL-786, candidate). The Gemini CLI route was dropped by
owner call; Antigravity CLI is the Google route. See README.md."""

import threading as _threading

__all__ = [
    "COPILOT_STRIP_ENV",
    "COPILOT_TOKEN_ENV",
    "NOUS_ADAPTER",
    "OwnLoopDecision",
    "OwnLoopRouteRefused",
    "check_copilot_own_loop",
    "check_nous_own_loop",
    "nous_proxy_doctor",
    "spawn_copilot_own_loop",
    "spawn_nous_own_loop",
    "launch_env",
    "spawn_route_process",
    "AntigravityPin",
    "PackagePin",
    "WrapperInstall",
    "WrapperPinRefused",
    "measure_antigravity_pin",
    "measure_package_pin",
    "CLAUDE_SUBSCRIPTION_ENV",
    "ENGINES",
    "ENGINE_SELECTOR_ENV",
    "HERMES_ADOPT_EXTERNAL_LOGINS",
    "ENGINE_STORE_ENTRIES",
    "FORWARDED_LAUNCH_OPTIONS",
    "RouteDecision",
    "RouteRequirements",
    "SAFE_ENV",
    "SUBSCRIPTION_SIGN_INS",
    "SubscriptionRouteRefused",
    "check_antigravity_route",
    "check_cursor_route",
    "check_route",
    "guard_antigravity_then_spawn",
    "guard_cursor_then_spawn",
    "guard_then_spawn",
]

_LAZY_LOCK = _threading.RLock()
_MISSING = object()
_OWN_LOOP_NAMES = frozenset({
    "COPILOT_STRIP_ENV", "COPILOT_TOKEN_ENV", "NOUS_ADAPTER", "OwnLoopDecision", "OwnLoopRouteRefused",
    "check_copilot_own_loop", "check_nous_own_loop", "nous_proxy_doctor", "spawn_copilot_own_loop",
    "spawn_nous_own_loop",
})
_LAUNCH_NAMES = frozenset({"launch_env", "spawn_route_process"})
_POLICY_NAMES = frozenset({
    "CLAUDE_SUBSCRIPTION_ENV", "ENGINE_SELECTOR_ENV", "ENGINE_STORE_ENTRIES", "ENGINES",
    "FORWARDED_LAUNCH_OPTIONS", "HERMES_ADOPT_EXTERNAL_LOGINS", "SAFE_ENV", "SUBSCRIPTION_SIGN_INS",
    "RouteDecision", "RouteRequirements", "SubscriptionRouteRefused", "check_antigravity_route",
    "check_cursor_route", "check_route", "guard_antigravity_then_spawn", "guard_cursor_then_spawn",
    "guard_then_spawn",
})
_WRAPPER_NAMES = frozenset({
    "AntigravityPin", "PackagePin", "WrapperInstall", "WrapperPinRefused", "measure_antigravity_pin",
    "measure_package_pin",
})


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name not in _OWN_LOOP_NAMES and name not in _LAUNCH_NAMES and name not in _POLICY_NAMES and name not in _WRAPPER_NAMES:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _LAZY_LOCK:
        cached = globals().get(name, _MISSING)
        if cached is not _MISSING:
            return cached
    if name in _OWN_LOOP_NAMES:
        from recursion_core.subscription_routes.own_loop import (
            COPILOT_STRIP_ENV, COPILOT_TOKEN_ENV, NOUS_ADAPTER, OwnLoopDecision, OwnLoopRouteRefused,
            check_copilot_own_loop, check_nous_own_loop, nous_proxy_doctor, spawn_copilot_own_loop,
            spawn_nous_own_loop,
        )
    elif name in _LAUNCH_NAMES:
        from recursion_core.subscription_routes.validated_launch import launch_env, spawn_route_process
    elif name in _POLICY_NAMES:
        from recursion_core.subscription_routes.policy import (
            CLAUDE_SUBSCRIPTION_ENV, ENGINE_SELECTOR_ENV, ENGINE_STORE_ENTRIES, ENGINES, FORWARDED_LAUNCH_OPTIONS,
            HERMES_ADOPT_EXTERNAL_LOGINS, SAFE_ENV, SUBSCRIPTION_SIGN_INS, RouteDecision, RouteRequirements,
            SubscriptionRouteRefused, check_antigravity_route, check_cursor_route, check_route,
            guard_antigravity_then_spawn, guard_cursor_then_spawn, guard_then_spawn,
        )
    else:
        from recursion_core.subscription_routes.wrapper_pin import (
            AntigravityPin, PackagePin, WrapperInstall, WrapperPinRefused, measure_antigravity_pin,
            measure_package_pin,
        )
    value = locals()[name]
    with _LAZY_LOCK:
        return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
