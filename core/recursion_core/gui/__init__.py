"""Recursion's daemon-served operator GUI (PRODUCT.md O68, Recursion bar 4); no Tauri shell.

``surface.Application`` is a WSGI app over ``client.ControlClient``; ``inventory`` holds
the route rubric and the O50 beta tag. No order path, no own Stop, no socket binding.
The operator plugin's screens are plugin panels in this GUI and do not live here.
"""

import threading as _threading

__all__ = ["Application", "compose"]

_LAZY_LOCK = _threading.RLock()
_MISSING = object()


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name not in ("Application", "compose"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _LAZY_LOCK:
        cached = globals().get(name, _MISSING)
        if cached is not _MISSING:
            return cached
    if name == "Application":
        from .surface import Application as value
    else:
        from .composition import compose as value
    with _LAZY_LOCK:
        return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
