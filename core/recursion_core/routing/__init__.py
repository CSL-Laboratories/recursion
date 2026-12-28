"""Routing: a default engine, a routing config the user writes, and a per-task hand pick that always wins.

Lane ROUTING, first slice: the config (``config``: the ``routing.json`` file, its schema in
``schema/routing_config.v1.json``, and the loader's cross-field rules) and the pure decision
(``router.decide``). Nothing here is wired into the daemon yet: no start path calls it, nothing is
registered, nothing is launched, written or emitted. There is no learned router (grill Q45).
"""

import threading as _threading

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

_LAZY_LOCK = _threading.RLock()
_MISSING = object()
_ROUTER_NAMES = frozenset({"decide", "route_decision", "snapshot"})


def __getattr__(name: str):
    """Resolve one public name on first access (PEP 562); publish only that name."""
    if name not in _ROUTER_NAMES and name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _LAZY_LOCK:
        cached = globals().get(name, _MISSING)
        if cached is not _MISSING:
            return cached
    if name in _ROUTER_NAMES:
        from recursion_core.routing import router as _mod
    else:
        from recursion_core.routing import config as _mod
    value = getattr(_mod, name)
    with _LAZY_LOCK:
        return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
