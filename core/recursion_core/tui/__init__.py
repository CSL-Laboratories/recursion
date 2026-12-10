"""Recursion TUI: a full-screen client of the control API (CSL-799, candidate). See README.md."""

import sys as _sys

# Each name is read from its module the first time it is asked for (PEP 562), so ``recursion_core.tui.protocol``
# (which the control CLI imports) comes without the full-screen app and what it imports.
# ``from recursion_core.tui import X`` and ``recursion_core.tui.X`` give the same object as before.
_EXPORTS = {
    "Loop": "app",
    "TuiApp": "app",
    "call_api": "app",
    "COMMANDS": "protocol",
    "METHODS": "protocol",
    "SURFACE": "protocol",
    "CommandError": "protocol",
    "parse_command": "protocol",
    "OutputSanitizer": "sanitize",
}
# The modules an import of this package used to leave as its attributes (the three above and those the app
# imports). Each is still one when asked for; any other name that is not yet an attribute is an AttributeError.
_SUBMODULES = frozenset({"app", "events", "keymap", "keys", "protocol", "sanitize", "sessions", "view"})

__all__ = ["COMMANDS", "METHODS", "SURFACE", "CommandError", "Loop", "OutputSanitizer", "TuiApp", "call_api",
           "parse_command"]


def _load(module):
    """One module of this package, imported by a literal statement (nothing here imports by a computed name) and
    read back from ``sys.modules``, not from this package, whose ``__getattr__`` would be asked again."""
    if module == "app":
        import recursion_core.tui.app  # noqa: F401
    elif module == "events":
        import recursion_core.tui.events  # noqa: F401
    elif module == "keymap":
        import recursion_core.tui.keymap  # noqa: F401
    elif module == "keys":
        import recursion_core.tui.keys  # noqa: F401
    elif module == "protocol":
        import recursion_core.tui.protocol  # noqa: F401
    elif module == "sanitize":
        import recursion_core.tui.sanitize  # noqa: F401
    elif module == "sessions":
        import recursion_core.tui.sessions  # noqa: F401
    elif module == "view":
        import recursion_core.tui.view  # noqa: F401
    return _sys.modules[f"{__name__}.{module}"]


def __getattr__(name):
    if name in _EXPORTS:
        value = getattr(_load(_EXPORTS[name]), name)
        globals()[name] = value
        return value
    if name in _SUBMODULES:
        return _load(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | set(_EXPORTS) | _SUBMODULES)
