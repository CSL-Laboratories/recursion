"""Control API, CLI and Control MCP tool descriptors with truthful Stop (CSL-798, candidate). See README.md."""

import sys as _sys

# Each name is read from its module the first time it is asked for (PEP 562), so a module of this package that
# needs none of them (the CLI, the socket client) is imported without the control API and what it imports.
# ``from recursion_core.control import X`` and ``recursion_core.control.X`` give the same object as before.
_EXPORTS = {
    "CODES": "api",
    "PENDING": "api",
    "RUN_UNKNOWN": "api",
    "STOPPED": "api",
    "ControlAPI": "api",
    "codex_operator_snippet": "codex_config",
    "TOOLS": "mcp_tools",
    "call_tool": "mcp_tools",
    "descriptors": "mcp_tools",
    "InMemoryRunRegistry": "registry",
    "KillTree": "registry",
    "RunRegistry": "registry",
}
# The modules the names above come from, which an import of this package used to leave as its attributes. Each is
# still one when asked for; internal API split helpers load on demand through importlib; any other name that is not
# yet an attribute is an AttributeError, as before.
_SUBMODULES = frozenset(_EXPORTS.values())
_INTERNAL_HELPERS = frozenset({"_api_cgroup", "_api_stop"})

__all__ = [
    "CODES",
    "PENDING",
    "RUN_UNKNOWN",
    "STOPPED",
    "TOOLS",
    "ControlAPI",
    "InMemoryRunRegistry",
    "KillTree",
    "RunRegistry",
    "call_tool",
    "codex_operator_snippet",
    "descriptors",
]


def _load(module):
    """One module of this package, imported by a literal statement (nothing here imports by a computed name) and
    read back from ``sys.modules``, not from this package, whose ``__getattr__`` would be asked again."""
    if module == "api":
        import recursion_core.control.api  # noqa: F401
    elif module == "codex_config":
        import recursion_core.control.codex_config  # noqa: F401
    elif module == "mcp_tools":
        import recursion_core.control.mcp_tools  # noqa: F401
    elif module == "registry":
        import recursion_core.control.registry  # noqa: F401
    return _sys.modules[f"{__name__}.{module}"]


def __getattr__(name):
    if name in _EXPORTS:
        value = getattr(_load(_EXPORTS[name]), name)
        globals()[name] = value
        return value
    if name in _SUBMODULES:
        return _load(name)
    if name in _INTERNAL_HELPERS:
        import importlib

        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | set(_EXPORTS) | _SUBMODULES)
