"""Recursion's daemon-served operator GUI (PRODUCT.md O68, Recursion bar 4); no Tauri shell.

``surface.Application`` is a WSGI app over ``client.ControlClient``; ``inventory`` holds
the route rubric and the O50 beta tag. No order path, no own Stop, no socket binding.
The operator plugin's screens are plugin panels in this GUI and do not live here.
"""

__all__ = ["Application", "compose"]


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name == "Application":
        from .surface import Application

        return globals().setdefault(name, Application)
    if name == "compose":
        from .composition import compose

        return globals().setdefault(name, compose)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
