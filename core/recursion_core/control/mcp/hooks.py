"""Control MCP cross-family orchestration registrant (recursion_core.control.mcp.hooks).

Exposes the four additive cross-family orchestration MCP tools:
  * spawn_subagent      -> subagent.spawn
  * await_subagent      -> subagent.await
  * list_thread_agents  -> thread.agents.list
  * send_thread_message -> thread.message.send

Code-Over-Doc Precedence: control/mcp_tools.py TOOLS and control/mcp/tools.py
tool_table() stay strictly at the four legacy run tools so every legacy MCP
fixture and unit test remains intact. This registrant composes an additive
eight-tool provider (four legacy run tools plus four cross-family orchestration
tools) and wires JSON-RPC dispatch into LegacySession / server.serve via the
opt-in tools= and call_tool= parameters.
"""

from __future__ import annotations

import copy
import json
import threading
import weakref
from collections.abc import Callable, Mapping
from typing import Any, BinaryIO

from recursion_core.control import mcp_tools
from recursion_core.control.mcp import server, tools as mcp_table
from recursion_core.control.mcp.tools import Tool, check_arguments, tool_table
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions.store import MAX_MESSAGE_BYTES
from recursion_core.sessions.subagents import MAX_TIMEOUT_MS, CrossFamilyOrchestrator

__all__ = [
    "CROSS_FAMILY_TOOLS",
    "MCPOrchestrationService",
    "SERVICE_NAME",
    "composed_tool_table",
    "cross_family_descriptors",
    "cross_family_tool_table",
    "install",
    "provider_of",
    "register",
]

SERVICE_NAME = "mcp.cross_family"

_SPAWN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "parent_run_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "thread_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "target_engine": {"type": "string", "minLength": 1, "maxLength": 64},
        "target_family": {"type": "string", "minLength": 1, "maxLength": 64},
        "role": {"type": "string", "minLength": 1, "maxLength": 128},
        "prompt": {"type": "string", "minLength": 1, "maxLength": MAX_MESSAGE_BYTES},
        "depth": {"type": "integer", "minimum": 0, "maximum": 32},
    },
    "required": ["parent_run_id", "thread_id", "target_engine", "role", "prompt"],
    "additionalProperties": False,
}

_AWAIT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "subagent_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "timeout_ms": {"type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS},
    },
    "required": ["subagent_id"],
    "additionalProperties": False,
}

_LIST_AGENTS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "thread_id": {"type": "string", "minLength": 1, "maxLength": 128},
    },
    "required": ["thread_id"],
    "additionalProperties": False,
}

_SEND_MESSAGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "thread_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "from_agent_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "to_agent_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "body": {"type": "string", "minLength": 1, "maxLength": MAX_MESSAGE_BYTES},
    },
    "required": ["thread_id", "from_agent_id", "to_agent_id", "body"],
    "additionalProperties": False,
}

_MESSAGE_ANNOTATIONS = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": False,
    "openWorldHint": False,
}

CROSS_FAMILY_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "spawn_subagent",
        "method": "subagent.spawn",
        "title": "Spawn a cross-family subagent",
        "description": (
            "Start a child subagent on any target engine and model family in the current thread lineage."
        ),
        "inputSchema": _SPAWN_SCHEMA,
        "annotations": mcp_tools.START,
    },
    {
        "name": "await_subagent",
        "method": "subagent.await",
        "title": "Await subagent completion",
        "description": (
            "Wait for a spawned subagent to reach a terminal state and return its status, family, and output."
        ),
        "inputSchema": _AWAIT_SCHEMA,
        "annotations": mcp_tools.READ,
    },
    {
        "name": "list_thread_agents",
        "method": "thread.agents.list",
        "title": "List thread agents",
        "description": (
            "List parent, sibling, and child agents in a thread with engine, model family, depth, and live status."
        ),
        "inputSchema": _LIST_AGENTS_SCHEMA,
        "annotations": mcp_tools.READ,
    },
    {
        "name": "send_thread_message",
        "method": "thread.message.send",
        "title": "Send a thread message",
        "description": (
            "Deliver a typed message between two agents in the same thread lineage across any model family."
        ),
        "inputSchema": _SEND_MESSAGE_SCHEMA,
        "annotations": _MESSAGE_ANNOTATIONS,
    },
)

_PROVIDERS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


def cross_family_descriptors() -> list[dict[str, Any]]:
    """Return tools/list descriptors for the four cross-family orchestration tools."""

    out: list[dict[str, Any]] = []
    for entry in CROSS_FAMILY_TOOLS:
        annotations = {"title": entry["title"], **entry["annotations"]}
        out.append(
            {
                "name": entry["name"],
                "title": entry["title"],
                "description": entry["description"],
                "inputSchema": copy.deepcopy(entry["inputSchema"]),
                "annotations": annotations,
            }
        )
    return out


def cross_family_tool_table() -> tuple[Tool, ...]:
    """Build and schema-validate Tool entries for the four cross-family orchestration tools."""

    descriptors = {item["name"]: item for item in cross_family_descriptors()}
    built: list[Tool] = []
    for entry in CROSS_FAMILY_TOOLS:
        descriptor = copy.deepcopy(descriptors[entry["name"]])
        mcp_table._require_supported(descriptor["inputSchema"], entry["name"])
        if descriptor["inputSchema"].get("type") != "object":
            raise mcp_table.SchemaUnsupported(f"{entry['name']}: a tool's input schema must be an object")
        built.append(Tool(entry["name"], entry["method"], descriptor))
    return tuple(built)


def composed_tool_table() -> tuple[Tool, ...]:
    """Return the additive eight-tool table: four legacy run tools plus four cross-family tools."""

    return tool_table() + cross_family_tool_table()


def _format_tool_outcome(method: str, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(result, sort_keys=True)}],
        "structuredContent": result,
        "isError": mcp_tools.is_error(method, result),
    }


class MCPOrchestrationService:
    """S13 composition service providing additive cross-family MCP tools and dispatch."""

    def __init__(self, orchestrator: CrossFamilyOrchestrator | None = None) -> None:
        self.name = SERVICE_NAME
        self.orchestrator = orchestrator if orchestrator is not None else CrossFamilyOrchestrator()
        self._lock = threading.RLock()
        self._ready = False
        self._cross_tools = {tool.name: tool for tool in cross_family_tool_table()}

    @property
    def ready(self) -> bool:
        with self._lock:
            return self._ready

    def start(self, context=None) -> None:
        with self._lock:
            self._ready = True

    def stop(self, context=None) -> None:
        with self._lock:
            self._ready = False

    def tools(self) -> tuple[Tool, ...]:
        """Return all eight composed tools (four legacy run tools + four cross-family tools)."""

        return composed_tool_table()

    def cross_family_tools(self) -> tuple[Tool, ...]:
        """Return only the four cross-family orchestration tools."""

        return cross_family_tool_table()

    def call_tool(self, api: Any, name: str, arguments: Mapping[str, Any] | None) -> dict[str, Any]:
        """Dispatch a composed MCP tool call across legacy run verbs and cross-family orchestration."""

        tool = self._cross_tools.get(name) if type(name) is str else None
        if tool is None:
            return mcp_tools.call_tool(api, name, arguments)
        payload: Any = {} if arguments is None else dict(arguments) if isinstance(arguments, Mapping) else arguments
        problem = check_arguments(tool.input_schema, payload)
        if problem is not None:
            result = {"code": "request_invalid", "detail": problem}
            return _format_tool_outcome(tool.method, result)
        if self.orchestrator is not None:
            result = self.orchestrator.dispatch(tool.method, payload)
        else:
            result = api.call(tool.method, payload)
        return _format_tool_outcome(tool.method, result)

    def make_session(
        self,
        api: Any,
        write: Callable[[dict[str, Any]], Any],
        **kwargs: Any,
    ) -> server.LegacySession:
        """Create a LegacySession wired with the composed eight-tool table and dispatch seam."""

        return server.LegacySession(
            api,
            write,
            tools=self.tools(),
            call_tool=self.call_tool,
            **kwargs,
        )

    def serve(
        self,
        api: Any,
        instream: BinaryIO,
        outstream: BinaryIO,
        **kwargs: Any,
    ) -> int:
        """Serve MCP stdio with the composed eight-tool table and cross-family dispatch seam."""

        return server.serve(
            api,
            instream,
            outstream,
            tools=self.tools(),
            call_tool=self.call_tool,
            **kwargs,
        )


def install(hooks, orchestrator: CrossFamilyOrchestrator | None = None) -> MCPOrchestrationService:
    """Register MCPOrchestrationService into hooks and attach it for provider_of(hooks)."""

    if orchestrator is None:
        try:
            orchestrator = session_hooks.orchestrator_of(hooks)
        except KeyError:
            orchestrator = CrossFamilyOrchestrator()
    provider = MCPOrchestrationService(orchestrator)
    hooks.service(provider)
    _PROVIDERS[hooks] = provider
    return provider


def provider_of(hooks) -> MCPOrchestrationService:
    """Return the MCPOrchestrationService registered on hooks, or raise KeyError."""

    return _PROVIDERS[hooks]


def register(hooks) -> None:
    """Composition entry called once by control.hooks.compose(). Opens nothing."""

    install(hooks)
