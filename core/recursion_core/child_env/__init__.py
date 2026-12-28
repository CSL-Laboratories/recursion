"""New-core child environment (CSL-785, candidate). See README.md."""

import threading as _threading

__all__ = ["AUTH_MODES", "BASE_NAMES", "ENGINE_PROFILES", "ROUTE_PROFILES", "ChildRoute", "EngineProfile", "EnvRefused",
           "ValidatedEnv", "build_child_env", "profile_for", "spawn"]

_LAZY_LOCK = _threading.RLock()
_MISSING = object()
_POLICY_NAMES = frozenset({
    "AUTH_MODES", "BASE_NAMES", "ENGINE_PROFILES", "ROUTE_PROFILES", "ChildRoute", "EngineProfile",
    "EnvRefused", "ValidatedEnv", "build_child_env", "profile_for",
})


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name != "spawn" and name not in _POLICY_NAMES:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _LAZY_LOCK:
        cached = globals().get(name, _MISSING)
        if cached is not _MISSING:
            return cached
    if name == "spawn":
        from recursion_core.child_env.launch import spawn as value
    else:
        from recursion_core.child_env.policy import (
            AUTH_MODES, BASE_NAMES, ENGINE_PROFILES, ROUTE_PROFILES, ChildRoute, EngineProfile, EnvRefused,
            ValidatedEnv, build_child_env, profile_for,
        )

        value = locals()[name]
    with _LAZY_LOCK:
        return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
