"""Route contract, Claude Code and Codex adapters, connection-keyed breaker (CSL-797, candidate). See README.md."""

import threading as _threading

__all__ = [
    "CODES",
    "CONTRACT_VERSION",
    "ClaudeCodeAdapter",
    "CodexAdapter",
    "ConnectionBreaker",
    "GilBuildRefused",
    "ProfileRouteAdapter",
    "ReadTimeout",
    "RouteError",
    "RouteService",
    "check_daemon_config",
    "daemon_config",
    "profile_adapters",
    "require_free_threaded",
    "validate_request",
]

_LAZY_LOCK = _threading.RLock()
_MISSING = object()
_CODEX_NAMES = frozenset({"CodexAdapter", "check_daemon_config", "daemon_config"})
_CONTRACT_NAMES = frozenset({"CODES", "CONTRACT_VERSION", "RouteError", "validate_request"})
_LAUNCH_NAMES = frozenset({"GilBuildRefused", "ReadTimeout", "require_free_threaded"})
_PROFILE_ROUTE_NAMES = frozenset({"ProfileRouteAdapter", "profile_adapters"})
_LAZY_NAMES = (
    {"ConnectionBreaker", "ClaudeCodeAdapter", "RouteService"}
    | _CODEX_NAMES | _CONTRACT_NAMES | _LAUNCH_NAMES | _PROFILE_ROUTE_NAMES
)


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name not in _LAZY_NAMES:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _LAZY_LOCK:
        cached = globals().get(name, _MISSING)
        if cached is not _MISSING:
            return cached
    if name == "ConnectionBreaker":
        from recursion_core.routes.breaker import ConnectionBreaker
    elif name == "ClaudeCodeAdapter":
        from recursion_core.routes.claude_code import ClaudeCodeAdapter
    elif name in _CODEX_NAMES:
        from recursion_core.routes.codex import CodexAdapter, check_daemon_config, daemon_config
    elif name in _CONTRACT_NAMES:
        from recursion_core.routes.contract import CODES, CONTRACT_VERSION, RouteError, validate_request
    elif name in _LAUNCH_NAMES:
        from recursion_core.routes.launch import GilBuildRefused, ReadTimeout, require_free_threaded
    elif name in _PROFILE_ROUTE_NAMES:
        from recursion_core.routes.profile_route import ProfileRouteAdapter, profile_adapters
    else:
        from recursion_core.routes.service import RouteService
    value = locals()[name]
    with _LAZY_LOCK:
        return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
