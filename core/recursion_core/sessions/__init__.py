"""Live sessions, native cross-family subagents, and cross-thread messaging."""

from __future__ import annotations

import sys as _sys

_EXPORTS = {
    "SERVICE_NAME": "hooks",
    "SessionsService": "hooks",
    "handlers": "hooks",
    "install": "hooks",
    "orchestrator_of": "hooks",
    "register": "hooks",
    "service_of": "hooks",
    "ENGINE_FAMILIES": "store",
    "LIST_LIMIT_MAX": "store",
    "MAX_MESSAGE_BYTES": "store",
    "MAX_SESSION_TURNS": "store",
    "MAX_SUBAGENT_DEPTH": "store",
    "MAX_THREAD_HISTORY": "store",
    "MAX_THREAD_INBOX": "store",
    "MAX_THREAD_SUBAGENTS": "store",
    "SESSION_STATUSES": "store",
    "SUBAGENT_STATUSES": "store",
    "TERMINAL_SESSION_STATUSES": "store",
    "TERMINAL_SUBAGENT_STATUSES": "store",
    "SessionError": "store",
    "SessionRecord": "store",
    "SessionStore": "store",
    "SubagentRecord": "store",
    "ThreadMessage": "store",
    "family_for_engine": "store",
    "strict_text": "store",
    "DEFAULT_AWAIT_TIMEOUT_MS": "subagents",
    "MAX_TIMEOUT_MS": "subagents",
    "CrossFamilyOrchestrator": "subagents",
}
_SUBMODULES = frozenset(_EXPORTS.values())

__all__ = [
    "CrossFamilyOrchestrator",
    "DEFAULT_AWAIT_TIMEOUT_MS",
    "ENGINE_FAMILIES",
    "LIST_LIMIT_MAX",
    "MAX_MESSAGE_BYTES",
    "MAX_SESSION_TURNS",
    "MAX_SUBAGENT_DEPTH",
    "MAX_THREAD_HISTORY",
    "MAX_THREAD_INBOX",
    "MAX_THREAD_SUBAGENTS",
    "MAX_TIMEOUT_MS",
    "SERVICE_NAME",
    "SESSION_STATUSES",
    "SUBAGENT_STATUSES",
    "SessionError",
    "SessionRecord",
    "SessionStore",
    "SessionsService",
    "SubagentRecord",
    "TERMINAL_SESSION_STATUSES",
    "TERMINAL_SUBAGENT_STATUSES",
    "ThreadMessage",
    "family_for_engine",
    "handlers",
    "install",
    "orchestrator_of",
    "register",
    "service_of",
    "strict_text",
]


def _load(module: str):
    if module == "hooks":
        import recursion_core.sessions.hooks  # noqa: F401
    elif module == "store":
        import recursion_core.sessions.store  # noqa: F401
    elif module == "subagents":
        import recursion_core.sessions.subagents  # noqa: F401
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {module!r}")
    return _sys.modules[f"{__name__}.{module}"]


def __getattr__(name: str):
    module = _EXPORTS.get(name)
    if module is not None:
        return getattr(_load(module), name)
    if name in _SUBMODULES:
        return _load(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__) | _SUBMODULES)
