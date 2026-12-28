"""The core's MCP client of tool servers: the protocol core over a pair of byte streams (``session.py``).

Standard library only. It starts no server process and ends none. Its limits on an outside
server are in ``limits.py``.
"""

import sys as _sys

_EXPORTS = {
    "BREACH_WINDOW_S": "limits",
    "CALL_CEILING_S": "limits",
    "CALL_DEADLINE_S": "limits",
    "INITIALIZE_DEADLINE_S": "limits",
    "MAX_BREACHES": "limits",
    "MAX_LIST_PAGES": "limits",
    "MAX_MESSAGE_BYTES": "limits",
    "MAX_SERVER_TEXT_CHARS": "limits",
    "MAX_TOOL_RESULT_TEXT_BYTES": "limits",
    "MAX_TOOLS": "limits",
    "MAX_UNSENT_ANSWER_BYTES": "limits",
    "ANSWERS_DROPPED": "session",
    "BAD_ANSWER": "session",
    "CALL_ABANDONED": "session",
    "CALL_CUT_CEILING": "session",
    "CALL_TIMEOUT": "session",
    "CLIENT_SHUT": "session",
    "INITIALIZE_REFUSED": "session",
    "LATEST_PROTOCOL": "session",
    "LEGACY_PROTOCOL": "session",
    "LIST_CUT_PAGES": "session",
    "LIST_CUT_TIME": "session",
    "MESSAGE_TOO_LARGE": "session",
    "OUTPUT_FAILED": "session",
    "PROTOCOL_UNSUPPORTED": "session",
    "RESULT_CUT": "session",
    "SERVER_CUT_OFF": "session",
    "SERVER_GONE": "session",
    "SERVER_ERROR": "session",
    "SERVER_REQUEST_REFUSED": "session",
    "SERVER_START_TIMEOUT": "session",
    "SESSION_NOT_OPEN": "session",
    "TOOL_LIST_CUT": "session",
    "McpClient": "session",
    "McpClientError": "session",
    "McpServerError": "session",
    "McpSessionEnded": "session",
    "ToolCall": "session",
    "ToolList": "session",
}
_SUBMODULES = frozenset(_EXPORTS.values())

__all__ = [
    "ANSWERS_DROPPED",
    "BAD_ANSWER",
    "BREACH_WINDOW_S",
    "CALL_ABANDONED",
    "CALL_CEILING_S",
    "CALL_CUT_CEILING",
    "CALL_DEADLINE_S",
    "CALL_TIMEOUT",
    "CLIENT_SHUT",
    "INITIALIZE_DEADLINE_S",
    "INITIALIZE_REFUSED",
    "LATEST_PROTOCOL",
    "LEGACY_PROTOCOL",
    "LIST_CUT_PAGES",
    "LIST_CUT_TIME",
    "MAX_BREACHES",
    "MAX_LIST_PAGES",
    "MAX_MESSAGE_BYTES",
    "MAX_SERVER_TEXT_CHARS",
    "MAX_TOOL_RESULT_TEXT_BYTES",
    "MAX_TOOLS",
    "MAX_UNSENT_ANSWER_BYTES",
    "MESSAGE_TOO_LARGE",
    "OUTPUT_FAILED",
    "PROTOCOL_UNSUPPORTED",
    "RESULT_CUT",
    "SERVER_CUT_OFF",
    "SERVER_GONE",
    "SERVER_ERROR",
    "SERVER_REQUEST_REFUSED",
    "SERVER_START_TIMEOUT",
    "SESSION_NOT_OPEN",
    "TOOL_LIST_CUT",
    "McpClient",
    "McpClientError",
    "McpServerError",
    "McpSessionEnded",
    "ToolCall",
    "ToolList",
]


def _load(module: str):
    if module == "limits":
        import recursion_core.control.mcp.client.limits  # noqa: F401
    elif module == "session":
        import recursion_core.control.mcp.client.session  # noqa: F401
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
