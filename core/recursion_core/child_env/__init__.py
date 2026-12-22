"""New-core child environment (CSL-785, candidate). See README.md."""

__all__ = ["AUTH_MODES", "BASE_NAMES", "ENGINE_PROFILES", "ROUTE_PROFILES", "ChildRoute", "EngineProfile", "EnvRefused",
           "ValidatedEnv", "build_child_env", "profile_for", "spawn"]


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name == "spawn":
        from recursion_core.child_env.launch import spawn
    elif name in {
        "AUTH_MODES", "BASE_NAMES", "ENGINE_PROFILES", "ROUTE_PROFILES", "ChildRoute", "EngineProfile",
        "EnvRefused", "ValidatedEnv", "build_child_env", "profile_for",
    }:
        from recursion_core.child_env.policy import (
            AUTH_MODES, BASE_NAMES, ENGINE_PROFILES, ROUTE_PROFILES, ChildRoute, EngineProfile, EnvRefused,
            ValidatedEnv, build_child_env, profile_for,
        )
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    found = {key: value for key, value in locals().items() if key in __all__}
    globals().update(found)
    return found[name]


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
