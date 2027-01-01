"""Control MCP harness extension tool table and live dispatcher.

Composes the full Control MCP tool surface for live stdio and in-process sessions:

* Four legacy run verbs (``recursion_run_list``, ``recursion_run_status``,
  ``recursion_run_start``, ``recursion_run_stop``)
* Four cross-family orchestration tools (``spawn_subagent``, ``await_subagent``,
  ``list_thread_agents``, ``send_thread_message``)
* Three core harness extension tools:
  - ``recursion_codemode_run_cell`` -> ``ext.codemode.run``
  - ``recursion_plugin_tool_call``  -> ``ext.plugin.call``
  - ``recursion_mcp_client_call``   -> ``ext.mcp.call``
* Opt-in dynamic-widget tools (``recursion_surface_*`` -> ``ext.surface.*``)
* Dynamic per-granted-plugin MCP tool descriptors exported by admitted plugins.

All schemas adhere strictly to ``control/mcp/tools.py``'s supported JSON Schema subset so
``server.LegacySession`` validates every call before any side effect occurs.
"""

from __future__ import annotations

import importlib
import json
import os
import stat
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from recursion_core.control import mcp_tools
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp import tools as mcp_table
from recursion_core.control.mcp._ext_recovery import bounded_text
from recursion_core.control.mcp.tools import Tool, check_arguments

if TYPE_CHECKING:
    from recursion_core.control.mcp._ext_dispatch import ExtensionRuntime

__all__ = [
    "AllowlistedMcpServer",
    "CodeModeExecutor",
    "ComputerUseBridge",
    "EXTENSIONS_ENV",
    "EXTENSION_TOOLS",
    "ExtensionRuntime",
    "ExternalMcpBridge",
    "HOST_EXTENSION_TOOLS",
    "HOST_TOOLS_ENV",
    "PluginToolRegistry",
    "RegisteredPluginTool",
    "SURFACE_TRANSLATOR_ENV",
    "SURFACE_TRANSLATOR_TOOLS",
    "build_computer_use_effect",
    "cached_direct_loop_tool_bundle",
    "composed_extension_tool_table",
    "computer_use_arguments_digest",
    "dispatch",
    "extension_descriptors",
    "extension_tool_table",
    "extensions_enabled",
    "host_extension_descriptors",
    "host_extension_tool_table",
    "make_dispatcher",
    "surface_translator_tool_table",
]

_LAZY_EXPORTS = {
    name: module
    for module, names in (
        ("recursion_core.control.mcp._ext_computer_use", (
            "ComputerUseBridge", "build_computer_use_effect", "computer_use_arguments_digest",
        )),
        ("recursion_core.control.mcp._ext_plugins", (
            "PluginToolRegistry", "RegisteredPluginTool", "build_plugin_effect", "plugin_arguments_digest",
        )),
        ("recursion_core.control.mcp._ext_dispatch", (
            "AllowlistedMcpServer", "CodeModeExecutor", "ExtensionRuntime", "ExternalMcpBridge",
        )),
    )
    for name in names
}


def __getattr__(name: str) -> Any:
    module = _LAZY_EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(module), name)
    return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_EXPORTS))


EXTENSIONS_ENV = "RECURSION_MCP_EXTENSIONS"
HOST_TOOLS_ENV = "RECURSION_MCP_HOST_TOOLS"
SURFACE_TRANSLATOR_ENV = "RECURSION_MCP_SURFACE_TRANSLATOR"
_TRUSTED_MARKERS = ("gui-device-token", "mcp-extensions.json")
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})
_MISSING = object()

# Mirror gui.codemode and _ext_plugins so static descriptors need no extension runtime.
_MAX_SOURCE_CHARS = 65536
_PAYLOAD_MIN = 192
_PAYLOAD_CAP = 511
CONTROL_ENVELOPE_KEYS = frozenset({"approval_id", "effect", "connection", "run_id"})

_CODEMODE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "source": {"type": "string", "minLength": 1, "maxLength": _MAX_SOURCE_CHARS},
        "inputs": {"type": "object"},
        "grants": {"type": "string", "maxLength": 4096},
        "mode": {"type": "string", "minLength": 1, "maxLength": 16},
        "max_steps": {"type": "integer", "minimum": 1, "maximum": 1_000_000},
        "deadline_ms": {"type": "integer", "minimum": 10, "maximum": 30_000},
        "max_payload_bytes": {
            "type": "integer",
            "minimum": _PAYLOAD_MIN,
            "maximum": _PAYLOAD_CAP,
        },
        "publish_widget": {"type": "string", "minLength": 1, "maxLength": 8},
        "run_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "human": {"type": "string", "minLength": 1, "maxLength": 128},
        "expected_reuse": {"type": "integer", "minimum": 1, "maximum": 1000},
    },
    "required": ["source"],
    "additionalProperties": False,
}

_PLUGIN_CALL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "plugin_id": {"type": "string", "minLength": 1, "maxLength": 64},
        "tool_name": {"type": "string", "minLength": 1, "maxLength": 64},
        "arguments": {"type": "object"},
        "requested_capabilities": {"type": "string", "maxLength": 4096},
        "approval_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "effect": {"type": "object"},
        "run_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "connection": {"type": "string", "minLength": 1, "maxLength": 128},
    },
    "required": ["plugin_id", "tool_name"],
    "additionalProperties": False,
}

_MCP_CLIENT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "server_id": {"type": "string", "minLength": 1, "maxLength": 64},
        "action": {"type": "string", "minLength": 1, "maxLength": 16},
        "tool_name": {"type": "string", "minLength": 1, "maxLength": 128},
        "arguments": {"type": "object"},
        "deadline_ms": {"type": "integer", "minimum": 50, "maximum": 60_000},
    },
    "required": ["server_id"],
    "additionalProperties": False,
}

_EXT_LOCAL_ANNOTATIONS = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": False,
    "openWorldHint": False,
}

EXTENSION_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "recursion_codemode_run_cell",
        "method": "ext.codemode.run",
        "title": "Run a Code-Mode cell",
        "description": (
            "Execute a linted, bounded Python Code-Mode cell in-process or in an isolated worker "
            "with explicit capability grants and optional S1 widget publication."
        ),
        "inputSchema": _CODEMODE_SCHEMA,
        "annotations": _EXT_LOCAL_ANNOTATIONS,
    },
    {
        "name": "recursion_plugin_tool_call",
        "method": "ext.plugin.call",
        "title": "Call a granted plugin tool",
        "description": (
            "Invoke an admitted plugin-contributed tool guarded by polyglot ABI capabilities, "
            "core health, connection breaker, and operator approval gates."
        ),
        "inputSchema": _PLUGIN_CALL_SCHEMA,
        "annotations": _EXT_LOCAL_ANNOTATIONS,
    },
    {
        "name": "recursion_mcp_client_call",
        "method": "ext.mcp.call",
        "title": "Call an allowlisted external MCP server",
        "description": (
            "List or invoke tools on an explicitly allowlisted external MCP server over a "
            "validated safe transport."
        ),
        "inputSchema": _MCP_CLIENT_SCHEMA,
        "annotations": mcp_tools.START,
    },
)

_COMPUTER_USE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "action": {"type": "string", "minLength": 1, "maxLength": 32},
        "arguments": {"type": "object"},
        "approval_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "effect": {"type": "object"},
        "run_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "connection": {"type": "string", "minLength": 1, "maxLength": 128},
    },
    "required": ["action"],
    "additionalProperties": False,
}

_HOST_PERSISTENCE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "action": {"type": "string", "minLength": 1, "maxLength": 32},
        "platform": {"type": "string", "minLength": 1, "maxLength": 32},
        "service_action": {"type": "string", "minLength": 1, "maxLength": 16},
        "state_home": {"type": "string", "minLength": 1, "maxLength": 4096},
        "log_dir": {"type": "string", "minLength": 1, "maxLength": 4096},
        "local_appdata": {"type": "string", "minLength": 1, "maxLength": 4096},
        "user_sid": {"type": "string", "minLength": 1, "maxLength": 128},
        "label": {"type": "string", "minLength": 1, "maxLength": 128},
        "uid": {"type": "integer", "minimum": 0, "maximum": 4294967295},
    },
    "additionalProperties": False,
}

_COMPUTER_USE_ANNOTATIONS = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "idempotentHint": False,
    "openWorldHint": False,
}

HOST_EXTENSION_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "recursion_ext_computer_use",
        "method": "ext.computer_use",
        "title": "Run an approval-gated computer-use action",
        "description": (
            "Observe or interact with a desktop backend under strict validation, redaction, "
            "step/rate budgets, and cryptographically bound operator ApprovalGate enforcement."
        ),
        "inputSchema": _COMPUTER_USE_SCHEMA,
        "annotations": _COMPUTER_USE_ANNOTATIONS,
    },
    {
        "name": "recursion_ext_host_persistence",
        "method": "ext.host.persistence",
        "title": "Describe or plan cross-OS host persistence",
        "description": (
            "Read-only host persistence capability descriptor ('describe'), live lock status ('status'), "
            "and pure in-memory non-executing systemd/launchd/win32 service plan renderer ('plan_service')."
        ),
        "inputSchema": _HOST_PERSISTENCE_SCHEMA,
        "annotations": mcp_tools.READ,
    },
)


def _surface_tool(verb: str, title: str, text: str, returns: str, **args: str) -> dict[str, Any]:
    # Model-visible text of all four: at most 450 estimated tokens. The translator refuses unknown arguments.
    required = [name for name in args if name in ("surface_id", "base_rev")]
    return {
        "name": "recursion_surface_" + verb, "method": "ext.surface." + verb, "title": title,
        "description": f"{text} Returns {returns}", "returns": tuple(returns.split()),
        "inputSchema": {"type": "object", "properties": {name: {"type": kind} for name, kind in args.items()},
                        **({"required": required} if required else {})},
        "annotations": mcp_tools.READ if verb in ("inspect", "read") else _EXT_LOCAL_ANNOTATIONS,
    }


SURFACE_TRANSLATOR_TOOLS: tuple[dict[str, Any], ...] = (
    _surface_tool("inspect", "Inspect surfaces", "List surfaces.", "code surfaces limits catalog"),
    _surface_tool("read", "Read a surface", "Read a surface.", "code document state_rev user_deltas", surface_id="string"),
    _surface_tool("patch", "Create or patch a surface", "Create document at base_rev 0, or replace leaves by pointer.",
                  "code status state_rev user_deltas", surface_id="string", base_rev="integer", document="object",
                  changes="object"),
    _surface_tool("pin_request", "Request a pin", "Ask the human to pin.", "code status pin_id",
                  surface_id="string", base_rev="integer"),
)

_CORE_EXTENSION_NAMES = frozenset(entry["name"] for entry in EXTENSION_TOOLS)
_SURFACE_NAMES = frozenset(entry["name"] for entry in SURFACE_TRANSLATOR_TOOLS)
_HOST_EXTENSION_NAMES = frozenset(entry["name"] for entry in HOST_EXTENSION_TOOLS)
_LEGACY_NAMES = frozenset(entry["name"] for entry in mcp_tools.TOOLS)
_CROSS_NAMES = frozenset(entry["name"] for entry in mcp_hooks.CROSS_FAMILY_TOOLS)
_REAL_CHECK_ARGUMENTS = check_arguments


def _descriptors(entries: tuple[dict[str, Any], ...]) -> list[dict[str, Any]]:
    return [{"name": entry["name"], "title": entry["title"], "description": entry["description"],
             "inputSchema": mcp_table._clone_dict(entry["inputSchema"]),
             "annotations": {"title": entry["title"], **entry["annotations"]}} for entry in entries]


def extension_descriptors() -> list[dict[str, Any]]:
    """Return tools/list descriptors for the three core harness extension tools."""

    return _descriptors(EXTENSION_TOOLS)


def _build_static_templates(
    entries: tuple[dict[str, Any], ...],
    desc_fn: Callable[[], list[dict[str, Any]]],
) -> tuple[tuple[str, str, dict[str, Any]], ...]:
    descriptors = {item["name"]: item for item in desc_fn()}
    templates: list[tuple[str, str, dict[str, Any]]] = []
    for entry in entries:
        descriptor = descriptors[entry["name"]]
        mcp_table._require_supported(descriptor["inputSchema"], entry["name"])
        if descriptor["inputSchema"].get("type") != "object":
            raise mcp_table.SchemaUnsupported(f"{entry['name']}: a tool's input schema must be an object")
        templates.append((entry["name"], entry["method"], descriptor))
    return tuple(templates)


_DEFAULT_EXT_TOOLS = EXTENSION_TOOLS
_CACHED_EXT_TEMPLATES = _build_static_templates(EXTENSION_TOOLS, extension_descriptors)


def extension_tool_table() -> tuple[Tool, ...]:
    """Build and schema-validate Tool entries for the three core harness extension tools."""

    if EXTENSION_TOOLS is _DEFAULT_EXT_TOOLS:
        return tuple(Tool(name, method, mcp_table._clone_dict(desc)) for name, method, desc in _CACHED_EXT_TEMPLATES)
    return tuple(Tool(name, method, desc) for name, method, desc in _build_static_templates(EXTENSION_TOOLS, extension_descriptors))


def host_extension_descriptors() -> list[dict[str, Any]]:
    """Return tools/list descriptors for the host persistence and computer-use tools."""

    return _descriptors(HOST_EXTENSION_TOOLS)


_DEFAULT_HOST_EXT_TOOLS = HOST_EXTENSION_TOOLS
_CACHED_HOST_EXT_TEMPLATES = _build_static_templates(HOST_EXTENSION_TOOLS, host_extension_descriptors)


def host_extension_tool_table() -> tuple[Tool, ...]:
    """Build and schema-validate Tool entries for host persistence and computer-use tools."""

    if HOST_EXTENSION_TOOLS is _DEFAULT_HOST_EXT_TOOLS:
        return tuple(Tool(name, method, mcp_table._clone_dict(desc)) for name, method, desc in _CACHED_HOST_EXT_TEMPLATES)
    return tuple(Tool(name, method, desc) for name, method, desc in _build_static_templates(HOST_EXTENSION_TOOLS, host_extension_descriptors))


def surface_translator_tool_table() -> tuple[Tool, ...]:
    """Build and schema-validate Tool entries for the four opt-in dynamic-widget tools."""

    return tuple(Tool(name, method, desc) for name, method, desc in _build_static_templates(
        SURFACE_TRANSLATOR_TOOLS, lambda: _descriptors(SURFACE_TRANSLATOR_TOOLS)))


def _host_tools_env_flag(environ: Mapping[str, str] | None, name: str = HOST_TOOLS_ENV) -> bool | None:
    env = os.environ if environ is None else environ
    raw = env.get(name)
    if type(raw) is str and raw.strip():
        low = raw.strip().lower()
        if low in _TRUTHY:
            return True
        if low in _FALSY:
            return False
    return None


def _provider_for_api(api: Any) -> Any:
    if api is None:
        return None
    direct = getattr(api, "_mcp_provider", None)
    if direct is not None:
        return direct
    hooks = getattr(api, "_hooks", None)
    if hooks is None:
        return None
    try:
        return mcp_hooks.provider_of(hooks)
    except KeyError:
        return None


def _peek_provider_runtime(provider: Any) -> Any:
    """Avoid constructing a runtime for tool discovery on an empty install."""
    if provider is None:
        return None
    if not isinstance(provider, mcp_hooks.MCPOrchestrationService):
        return getattr(provider, "runtime", None)
    runtime = provider._runtime
    if runtime is not None:
        return runtime
    ctrl = provider._pending_control
    # The public property materializes the host, even as a getattr default.
    plugins = getattr(ctrl, "_plugins", _MISSING)
    if plugins is _MISSING:
        plugins = getattr(ctrl, "plugins", None)
    if plugins is None or (
        getattr(type(plugins), "_is_lazy_empty_host", False) is True and getattr(plugins, "_host", None) is None
    ):
        return None
    return provider.runtime


def _tools_from_exported_dicts(items: Any) -> list[Tool]:
    if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        return []
    out: list[Tool] = []
    reserved = _LEGACY_NAMES | _CROSS_NAMES | _CORE_EXTENSION_NAMES | _HOST_EXTENSION_NAMES | _SURFACE_NAMES
    for item in items:
        if isinstance(item, Tool):
            if type(item.name) is str and item.name not in reserved:
                out.append(item)
            continue
        if type(item) is not dict and not isinstance(item, Mapping):
            continue
        raw_desc = item.get("descriptor")
        desc = raw_desc if (type(raw_desc) is dict or isinstance(raw_desc, Mapping)) else item
        name = desc.get("name")
        schema = desc.get("inputSchema")
        if type(name) is not str or not name or (type(schema) is not dict and not isinstance(schema, Mapping)):
            continue
        if name in reserved:
            continue
        try:
            cloned = mcp_table._clone_dict(desc) if type(desc) is dict else mcp_table._clone_json(dict(desc))
            mcp_table._require_supported(cloned["inputSchema"], name)
            if cloned["inputSchema"].get("type") != "object":
                continue
            out.append(Tool(name, "ext.plugin.call", cloned))
        except (mcp_table.SchemaUnsupported, TypeError, ValueError, RecursionError):
            continue
    return out


def composed_extension_tool_table(
    api: Any = None,
    *,
    runtime: ExtensionRuntime | None = None,
    plugin_tools: Sequence[Tool | Mapping[str, Any]] | None = None,
    query_api: bool = False,
    include_host_tools: bool | None = None,
    environ: Mapping[str, str] | None = None,
    include_surface_translator: bool | None = None,
) -> tuple[Tool, ...]:
    """Return the full live tool table: legacy + cross-family + extensions + host/surface/plugin tools."""

    base = list(mcp_hooks.composed_tool_table()) + list(extension_tool_table())
    seen = {tool.name for tool in base}
    dynamic: list[Tool] = []
    want_host = include_host_tools if include_host_tools is not None else _host_tools_env_flag(environ)
    want_surface = include_surface_translator
    if want_surface is None:
        want_surface = _host_tools_env_flag(environ, SURFACE_TRANSLATOR_ENV)
    socket_host_names: set[str] | None = None

    if plugin_tools is not None:
        dynamic.extend(_tools_from_exported_dicts(plugin_tools))
    else:
        if runtime is None:
            provider = _provider_for_api(api)
            runtime = _peek_provider_runtime(provider)
            if want_surface is None and runtime is None and provider is not None:
                # A daemon that has not built its runtime yet: use the process flag that runtime will read.
                want_surface = _host_tools_env_flag(None, SURFACE_TRANSLATOR_ENV)
        if runtime is not None:
            dynamic.extend(runtime.plugins.tool_descriptors())
            if want_host is None and runtime.host_tools_enabled:
                want_host = True
            if want_surface is None:
                want_surface = getattr(runtime, "surface_tools_enabled", False)
        elif query_api and api is not None and callable(getattr(api, "call", None)):
            try:
                answer = api.call("ext.tools.list", {})
            except Exception:  # noqa: BLE001 - dynamic discovery failure keeps base tools serving
                answer = None
            if isinstance(answer, Mapping) and answer.get("code") == "ok":
                dynamic.extend(_tools_from_exported_dicts(answer.get("plugin_tools")))
                if want_surface is None:
                    want_surface = bool(answer.get("surface_tools"))
                raw_host = answer.get("host_tools")
                if want_host is None and isinstance(raw_host, Sequence) and not isinstance(raw_host, (str, bytes)):
                    socket_host_names = {item for item in raw_host if type(item) is str}

    if want_surface:
        dynamic = list(surface_translator_tool_table()) + dynamic
    if want_host is True:
        dynamic = list(host_extension_tool_table()) + dynamic
    elif want_host is None and socket_host_names:
        dynamic = [tool for tool in host_extension_tool_table() if tool.name in socket_host_names] + dynamic

    for tool in dynamic:
        if tool.name not in seen:
            seen.add(tool.name)
            base.append(tool)
    return tuple(base)


_DIRECT_BRIDGE_CACHE_LOCK = threading.Lock()
_DIRECT_BRIDGE_CACHE: dict[
    tuple[bool, bool, bool], tuple[tuple[Tool, ...], tuple[dict[str, Any], ...], frozenset[str]],
] = {}


def _openai_defs(raw_tools: tuple[Tool, ...]) -> tuple[dict[str, Any], ...]:
    return tuple(
        {"name": str(t.name), "description": str(t.descriptor.get("description", "")),
         "parameters": mcp_table._clone_json(t.input_schema)}
        for t in raw_tools
    )


def _own_bundle(
    entry: tuple[tuple[Tool, ...], tuple[dict[str, Any], ...], frozenset[str]],
) -> tuple[tuple[Tool, ...], tuple[dict[str, Any], ...], frozenset[str]]:
    """A caller's own copy of a cached bundle: descriptors are plain dicts, so the cached ones never leave."""
    raw_tools, openai_defs, names = entry
    return (
        tuple(Tool(t.name, t.method, mcp_table._clone_json(t.descriptor)) for t in raw_tools),
        tuple(mcp_table._clone_dict(item) for item in openai_defs), names,
    )


def cached_direct_loop_tool_bundle(
    api: Any, *, is_socket: bool, extensions_enabled: bool, environ: Mapping[str, str] | None = None,
) -> tuple[tuple[Tool, ...], tuple[dict[str, Any], ...], frozenset[str]]:
    """Return ``(raw_tools, openai_defs, tool_names)``, caching static tool sets; each caller owns its copy."""
    if not is_socket:
        provider = _provider_for_api(api) if extensions_enabled else None
        rt = _peek_provider_runtime(provider)
        has_dyn = bool(rt is not None and rt.plugins.tool_descriptors())
        if not has_dyn:
            want_host = _host_tools_env_flag(environ) if extensions_enabled else False
            if want_host is None and rt is not None and rt.host_tools_enabled:
                want_host = True
            want_surface = _host_tools_env_flag(environ, SURFACE_TRANSLATOR_ENV) if extensions_enabled else False
            if want_surface is None and rt is None and provider is not None:
                want_surface = _host_tools_env_flag(None, SURFACE_TRANSLATOR_ENV)
            elif want_surface is None:
                want_surface = getattr(rt, "surface_tools_enabled", False)
            key = (extensions_enabled, bool(want_host), bool(want_surface))
            with _DIRECT_BRIDGE_CACHE_LOCK:
                cached = _DIRECT_BRIDGE_CACHE.get(key)
            if cached is not None:
                return _own_bundle(cached)
            raw_tools = (
                composed_extension_tool_table(api, query_api=False, include_host_tools=bool(want_host), environ=environ,
                                              include_surface_translator=bool(want_surface))
                if extensions_enabled
                else mcp_table.tool_table()
            )
            openai_defs = _openai_defs(raw_tools)
            entry = (raw_tools, openai_defs, frozenset(item["name"] for item in openai_defs))
            with _DIRECT_BRIDGE_CACHE_LOCK:
                _DIRECT_BRIDGE_CACHE.setdefault(key, entry)
            return _own_bundle(entry)
    raw_tools = (
        composed_extension_tool_table(api, query_api=is_socket, environ=environ)
        if extensions_enabled
        else mcp_table.tool_table()
    )
    openai_defs = _openai_defs(raw_tools)
    return raw_tools, openai_defs, frozenset(item["name"] for item in openai_defs)


_SORTED_ENCODER = json.JSONEncoder(sort_keys=True, allow_nan=False)
_NO_ANSWER = {"code": "control_api_unavailable", "delivered": "unknown"}


def _format_outcome(method: str, result: Any) -> dict[str, Any]:
    body = result if isinstance(result, dict) else dict(_NO_ANSWER)
    try:
        text = _SORTED_ENCODER.encode(body)
    except (TypeError, ValueError, RecursionError):  # not JSON: whether the call took effect is not known
        body = dict(_NO_ANSWER)
        text = _SORTED_ENCODER.encode(body)
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": body,
        "isError": mcp_tools.is_error(method, body),
    }


def make_dispatcher(
    api: Any = None,
    *,
    runtime: ExtensionRuntime | None = None,
    orchestrator: Any = None,
    tools: Sequence[Tool] | None = None,
    forward_to_api: bool | None = None,
) -> Callable[[Any, str, Mapping[str, Any] | None], dict[str, Any]]:
    """Build a ``call_tool(api, name, arguments)`` dispatcher for the composed extension table."""

    table = (
        tuple(tools)
        if tools is not None
        else composed_extension_tool_table(api, runtime=runtime)
    )
    by_name = {tool.name: tool for tool in table}
    use_api_only = bool(forward_to_api) if forward_to_api is not None else (
        runtime is None and orchestrator is None
    )

    def _dispatch_core(
        target_api: Any, name: str, arguments: Mapping[str, Any] | None, validated_schema: Any = None,
    ) -> dict[str, Any]:
        active_api = api if target_api is None else target_api
        if type(name) is not str:
            return _format_outcome("unknown", {"code": "method_unknown", "detail": bounded_text(name, 128)})
        if name in _LEGACY_NAMES:
            return mcp_tools.call_tool(active_api, name, arguments)
        tool = by_name.get(name)
        if tool is None:
            return _format_outcome("unknown", {"code": "method_unknown", "detail": bounded_text(name, 128)})

        payload: Any = (
            {} if arguments is None else dict(arguments) if isinstance(arguments, Mapping) else arguments
        )
        if (
            validated_schema is None
            or check_arguments is not _REAL_CHECK_ARGUMENTS
            or validated_schema is not tool.input_schema
            or type(payload) is not dict
        ):
            problem = check_arguments(tool.input_schema, payload)
            if problem is not None:
                return _format_outcome(tool.method, {"code": "request_invalid", "detail": bounded_text(problem)})

        if name in _CROSS_NAMES:
            if not use_api_only and orchestrator is not None:
                result = orchestrator.dispatch(tool.method, payload)
            else:
                result = active_api.call(tool.method, payload)
            return _format_outcome(tool.method, result)

        if name in _CORE_EXTENSION_NAMES or name in _HOST_EXTENSION_NAMES or name in _SURFACE_NAMES:
            if not use_api_only and runtime is not None:
                result = runtime.dispatch(tool.method, payload)
            else:
                result = active_api.call(tool.method, payload)
            return _format_outcome(tool.method, result)

        # Dynamic granted-plugin tool descriptor: extract optional control envelope fields.
        tool_args = payload if type(payload) is dict else {}
        wrapped: dict[str, Any] = {"mcp_name": name}
        for key in CONTROL_ENVELOPE_KEYS:
            if key in tool_args:
                wrapped[key] = tool_args.pop(key)
        wrapped["arguments"] = tool_args
        if not use_api_only and runtime is not None:
            result = runtime.dispatch("ext.plugin.call", wrapped)
        else:
            result = active_api.call("ext.plugin.call", wrapped)
        return _format_outcome("ext.plugin.call", result)

    def _call(target_api: Any, name: str, arguments: Mapping[str, Any] | None) -> dict[str, Any]:
        return _dispatch_core(target_api, name, arguments)

    _call._call_prevalidated = _dispatch_core  # type: ignore[attr-defined]
    return _call


def dispatch(
    api: Any,
    name: str,
    arguments: Mapping[str, Any] | None = None,
    *,
    runtime: ExtensionRuntime | None = None,
    orchestrator: Any = None,
    tools: Sequence[Tool] | None = None,
    forward_to_api: bool | None = None,
) -> dict[str, Any]:
    """One-shot extension tool dispatch helper."""

    fn = make_dispatcher(
        api,
        runtime=runtime,
        orchestrator=orchestrator,
        tools=tools,
        forward_to_api=forward_to_api,
    )
    return fn(api, name, arguments)


def _has_trusted_marker(directory: str) -> bool:
    if not hasattr(os, "geteuid"):
        return False
    uid = os.geteuid()
    for name in _TRUSTED_MARKERS:
        candidate = os.path.join(directory, name)
        try:
            info = os.lstat(candidate)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_uid == uid and (info.st_mode & 0o077) == 0:
            return True
    return False


def extensions_enabled(api: Any, environ: Mapping[str, str] | None = None) -> bool:
    """Decide whether ``control.mcp.__main__`` serves the full composed extension tool surface.

    Precedence:
    1. Explicit ``RECURSION_MCP_EXTENSIONS`` environment override (``1/true/yes/on`` vs ``0/false/no/off``).
    2. For a ``CheckedSocketAPI`` against a Unix daemon socket: enabled automatically when the
       socket directory holds an owner-only regular non-symlink marker published by a composed
       daemon (``gui-device-token`` or ``mcp-extensions.json``), and stays at the four legacy
       run tools against bare legacy ``ControlAPI`` listeners with zero extra startup RPCs.
    3. For in-process APIs: enabled by default with zero unsolicited startup RPCs.
    """

    env = os.environ if environ is None else environ
    override = env.get(EXTENSIONS_ENV)
    if type(override) is str and override.strip():
        lower = override.strip().lower()
        if lower in _TRUTHY:
            return True
        if lower in _FALSY:
            return False
    from recursion_core.control.mcp import socket_check
    if isinstance(api, socket_check.CheckedSocketAPI):
        return _has_trusted_marker(os.path.dirname(api.path))
    return True
