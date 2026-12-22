"""Route contract, Claude Code and Codex adapters, connection-keyed breaker (CSL-797, candidate). See README.md."""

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


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name == "ConnectionBreaker":
        from recursion_core.routes.breaker import ConnectionBreaker
    elif name == "ClaudeCodeAdapter":
        from recursion_core.routes.claude_code import ClaudeCodeAdapter
    elif name in {"CodexAdapter", "check_daemon_config", "daemon_config"}:
        from recursion_core.routes.codex import CodexAdapter, check_daemon_config, daemon_config
    elif name in {"CODES", "CONTRACT_VERSION", "RouteError", "validate_request"}:
        from recursion_core.routes.contract import CODES, CONTRACT_VERSION, RouteError, validate_request
    elif name in {"GilBuildRefused", "ReadTimeout", "require_free_threaded"}:
        from recursion_core.routes.launch import GilBuildRefused, ReadTimeout, require_free_threaded
    elif name in {"ProfileRouteAdapter", "profile_adapters"}:
        from recursion_core.routes.profile_route import ProfileRouteAdapter, profile_adapters
    elif name == "RouteService":
        from recursion_core.routes.service import RouteService
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    found = {key: value for key, value in locals().items() if key in __all__}
    globals().update(found)
    return found[name]


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
