"""Live sessions, native cross-family subagents, and cross-thread messaging."""

from __future__ import annotations

from recursion_core.sessions.hooks import (
    SERVICE_NAME,
    SessionsService,
    handlers,
    install,
    orchestrator_of,
    register,
    service_of,
)
from recursion_core.sessions.store import (
    ENGINE_FAMILIES,
    LIST_LIMIT_MAX,
    MAX_MESSAGE_BYTES,
    MAX_SUBAGENT_DEPTH,
    MAX_THREAD_HISTORY,
    MAX_THREAD_INBOX,
    MAX_THREAD_SUBAGENTS,
    SESSION_STATUSES,
    SUBAGENT_STATUSES,
    TERMINAL_SESSION_STATUSES,
    TERMINAL_SUBAGENT_STATUSES,
    SessionError,
    SessionRecord,
    SessionStore,
    SubagentRecord,
    ThreadMessage,
    family_for_engine,
    strict_text,
)
from recursion_core.sessions.subagents import (
    DEFAULT_AWAIT_TIMEOUT_MS,
    MAX_TIMEOUT_MS,
    CrossFamilyOrchestrator,
)

__all__ = [
    "CrossFamilyOrchestrator",
    "DEFAULT_AWAIT_TIMEOUT_MS",
    "ENGINE_FAMILIES",
    "LIST_LIMIT_MAX",
    "MAX_MESSAGE_BYTES",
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
