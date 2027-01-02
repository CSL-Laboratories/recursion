"""Routing: a default engine, a routing config the user writes, and a per-task hand pick that always wins.

Lane ROUTING, first slice: the config (``config``: the ``routing.json`` file, its schema in
``schema/routing_config.v1.json``, and the loader's cross-field rules) and the pure decision
(``router.decide``). Nothing here is wired into the daemon yet: no start path calls it, nothing is
registered, nothing is launched, written or emitted. There is no learned router (grill Q45).
"""

__all__ = [
    "CONFIG_FILE",
    "ENGINES",
    "VENDORS",
    "Config",
    "ConfigError",
    "Login",
    "Route",
    "RoutingUnreadable",
    "Rule",
    "catalog",
    "decide",
    "load",
    "load_config",
    "read_routing_file",
    "route_decision",
    "snapshot",
]

_ROUTER_NAMES = frozenset({"decide", "route_decision", "snapshot"})


def __getattr__(name: str):
    """Resolve one public name on first access (PEP 562); publish only that name."""
    if name in _ROUTER_NAMES:
        from recursion_core.routing import router as _mod
    elif name in __all__:
        from recursion_core.routing import config as _mod
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return globals().setdefault(name, getattr(_mod, name))


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


def load_privacy_cost_router():
    """Import the privacy and cost router on first use; no start path calls it yet."""
    from recursion_core.routing import privacy_cost_router
    return privacy_cost_router
