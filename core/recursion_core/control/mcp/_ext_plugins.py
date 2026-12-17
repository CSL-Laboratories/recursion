"""Plugin MCP tool admission and guarded dispatch (polyglot_abi + plugin_security).

Admits plugin-contributed MCP tools through ``polyglot_abi`` (``Declaration``, ``HostGrant``,
``admit``, ``check_use``) and enforces ``plugin_security`` ``CoreHealth``, ``ConnectionBreaker``,
and ``ApprovalGate`` before every call. Any unregistered, ungranted, undeclared, or tier-S0
capability is refused by default.
"""

from __future__ import annotations

import copy
import json
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from recursion_core.control.mcp import tools as mcp_table
from recursion_core.control.mcp.tools import Tool, check_arguments
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import ApprovalGate, ConnectionBreaker, CoreHealth
from recursion_core.plugin_security import Refused as SecurityRefused

__all__ = [
    "PluginToolRegistry",
    "RegisteredPluginTool",
    "parse_capabilities",
]

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_MCP_NAME_RE = re.compile(r"[a-z][a-z0-9_]{1,63}", re.ASCII)
_SAFE_TOKEN_RE = re.compile(r"[^a-z0-9_]+", re.ASCII)
_RESERVED_TOOL_NAMES = frozenset({
    "spawn_subagent",
    "await_subagent",
    "list_thread_agents",
    "send_thread_message",
})
_MAX_PLUGIN_RESULT_BYTES = 256 * 1024
_DEFAULT_PLUGIN_SCHEMA: dict[str, Any] = {"type": "object"}


def parse_capabilities(raw: Any) -> tuple[frozenset[str] | None, str | None]:
    """Parse a comma-separated string, JSON array string, or sequence of capability names."""

    if raw is None or raw == "":
        return frozenset(), None
    items: list[str]
    if type(raw) is str:
        text = raw.strip()
        if not text:
            return frozenset(), None
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except ValueError:
                return None, "capabilities JSON array is invalid"
            if type(parsed) is not list or any(type(item) is not str for item in parsed):
                return None, "capabilities JSON array must hold strings"
            items = [item.strip() for item in parsed if item.strip()]
        else:
            items = [part.strip() for part in text.split(",") if part.strip()]
    elif type(raw) in (list, tuple):
        if any(type(item) is not str for item in raw):
            return None, "capabilities sequence must hold strings"
        items = [item.strip() for item in raw if item.strip()]
    else:
        return None, "capabilities must be a string or list of capability names"
    seen: list[str] = []
    for cap in items:
        if cap not in seen:
            seen.append(cap)
    return frozenset(seen), None


@dataclass(frozen=True, slots=True)
class RegisteredPluginTool:
    """One admitted plugin-contributed MCP tool."""

    plugin_id: str
    tool_name: str
    mcp_name: str
    title: str
    description: str
    input_schema: dict[str, Any]
    declaration: polyglot_abi.Declaration
    grant: polyglot_abi.HostGrant
    admission: polyglot_abi.Admission
    required_capabilities: tuple[str, ...]
    handler: Callable[[dict[str, Any]], Any]
    requires_approval: bool = False
    effect_kind: str | None = None
    read_only: bool = True
    destructive: bool = False


def _default_mcp_name(plugin_id: str, tool_name: str) -> str:
    left = _SAFE_TOKEN_RE.sub("_", plugin_id.lower()).strip("_") or "plugin"
    right = _SAFE_TOKEN_RE.sub("_", tool_name.lower()).strip("_") or "tool"
    return f"plugin_{left}_{right}"[:64]


def _plugin_tool_descriptor(entry: RegisteredPluginTool) -> dict[str, Any]:
    annotations = {
        "title": entry.title,
        "readOnlyHint": entry.read_only,
        "destructiveHint": entry.destructive,
        "idempotentHint": entry.read_only,
        "openWorldHint": False,
    }
    return {
        "name": entry.mcp_name,
        "title": entry.title,
        "description": entry.description,
        "inputSchema": copy.deepcopy(entry.input_schema),
        "annotations": annotations,
    }


class PluginToolRegistry:
    """Admits and dispatches plugin-contributed MCP tools with polyglot_abi & plugin_security gates."""

    def __init__(
        self,
        *,
        health: CoreHealth | None = None,
        gate: ApprovalGate | None = None,
        breaker: ConnectionBreaker | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._health = CoreHealth() if health is None else health
        self._gate = gate
        self._breaker = breaker
        self._tools: dict[tuple[str, str], RegisteredPluginTool] = {}
        self._by_mcp_name: dict[str, RegisteredPluginTool] = {}
        self._plugin_host: Any = None

    @property
    def health(self) -> CoreHealth:
        return self._health

    def set_security(
        self,
        *,
        health: CoreHealth | None = None,
        gate: ApprovalGate | None = None,
        breaker: ConnectionBreaker | None = None,
    ) -> None:
        with self._lock:
            if health is not None:
                self._health = health
            if gate is not None:
                self._gate = gate
            if breaker is not None:
                self._breaker = breaker

    def register_tool(
        self,
        *,
        plugin_id: str,
        tool_name: str,
        handler: Callable[[dict[str, Any]], Any],
        declaration: polyglot_abi.Declaration,
        grant: polyglot_abi.HostGrant,
        required_capabilities: Sequence[str] = (),
        mcp_name: str | None = None,
        title: str | None = None,
        description: str = "",
        input_schema: Mapping[str, Any] | None = None,
        requires_approval: bool = False,
        effect_kind: str | None = None,
        read_only: bool = True,
        destructive: bool = False,
    ) -> RegisteredPluginTool:
        if type(plugin_id) is not str or not _ID_RE.fullmatch(plugin_id):
            raise ValueError("plugin_id must be a safe ASCII identifier")
        if type(tool_name) is not str or not _ID_RE.fullmatch(tool_name):
            raise ValueError("tool_name must be a safe ASCII identifier")
        if not callable(handler):
            raise ValueError("handler must be callable")
        if type(requires_approval) is not bool:
            raise ValueError("requires_approval must be a bool")

        # Validate capability admission upfront: refuses ungranted needs and tier-S0 names.
        admission = polyglot_abi.admit(declaration, grant)
        req_caps = tuple(required_capabilities) if required_capabilities else tuple(sorted(declaration.needs))
        for cap in req_caps:
            admission.check_use(cap)

        chosen_name = _default_mcp_name(plugin_id, tool_name) if mcp_name is None else mcp_name
        if type(chosen_name) is not str or not _MCP_NAME_RE.fullmatch(chosen_name):
            raise ValueError("mcp_name must match ^[a-z][a-z0-9_]{1,63}$")
        if chosen_name.startswith("recursion_") or chosen_name in _RESERVED_TOOL_NAMES:
            raise ValueError(f"mcp_name {chosen_name!r} collides with a reserved MCP tool name")

        schema = copy.deepcopy(dict(_DEFAULT_PLUGIN_SCHEMA if input_schema is None else input_schema))
        mcp_table._require_supported(schema, chosen_name)
        if schema.get("type") != "object":
            raise mcp_table.SchemaUnsupported(f"{chosen_name}: inputSchema must be an object")

        entry = RegisteredPluginTool(
            plugin_id=plugin_id,
            tool_name=tool_name,
            mcp_name=chosen_name,
            title=title if type(title) is str and title else f"{plugin_id}:{tool_name}",
            description=(
                description
                if type(description) is str and description
                else f"Plugin tool {tool_name} contributed by {plugin_id}."
            ),
            input_schema=schema,
            declaration=declaration,
            grant=grant,
            admission=admission,
            required_capabilities=req_caps,
            handler=handler,
            requires_approval=requires_approval,
            effect_kind=effect_kind,
            read_only=bool(read_only),
            destructive=bool(destructive),
        )
        key = (plugin_id, tool_name)
        with self._lock:
            existing = self._by_mcp_name.get(chosen_name)
            if existing is not None and (existing.plugin_id, existing.tool_name) != key:
                raise ValueError(f"mcp_name {chosen_name!r} is already registered")
            self._tools[key] = entry
            self._by_mcp_name[chosen_name] = entry
        return entry

    def unregister_plugin(self, plugin_id: str) -> int:
        with self._lock:
            keys = [key for key in self._tools if key[0] == plugin_id]
            for key in keys:
                entry = self._tools.pop(key)
                self._by_mcp_name.pop(entry.mcp_name, None)
            return len(keys)

    def bind_plugin_host(self, plugin_host: Any) -> int:
        """Bind a live daemon PluginHost, adopting its health/gate and any granted tool exports."""

        if plugin_host is None:
            return 0
        with self._lock:
            self._plugin_host = plugin_host
            host_health = getattr(plugin_host, "health", None)
            if isinstance(host_health, CoreHealth):
                self._health = host_health
            host_gate = getattr(plugin_host, "gate", None)
            if self._gate is None and isinstance(host_gate, ApprovalGate):
                self._gate = host_gate
        loader = getattr(plugin_host, "loader", None)
        modules = getattr(plugin_host, "_modules", None)
        if loader is None or not isinstance(modules, Mapping):
            return 0
        added = 0
        for pid, mod in modules.items():
            exporter = getattr(mod, "mcp_tools", None)
            if not callable(exporter):
                continue
            perms = set(loader.permissions(pid))
            if not perms & {"read", "tool"}:
                continue
            granted_caps = frozenset(f"plugin.{p}" for p in perms if type(p) is str and p)
            try:
                specs = exporter()
            except Exception:  # noqa: BLE001 - malformed plugin export never breaks startup
                continue
            if not isinstance(specs, Sequence):
                continue
            for spec in specs:
                if not isinstance(spec, Mapping):
                    continue
                try:
                    decl = polyglot_abi.Declaration(needs=tuple(spec.get("needs", ())))
                    grant = polyglot_abi.HostGrant(capabilities=granted_caps)
                    self.register_tool(
                        plugin_id=pid,
                        tool_name=spec["name"],
                        handler=spec["handler"],
                        declaration=decl,
                        grant=grant,
                        title=spec.get("title"),
                        description=spec.get("description", ""),
                        input_schema=spec.get("inputSchema"),
                        requires_approval=bool(spec.get("requires_approval", False)),
                        effect_kind=spec.get("effect_kind"),
                        read_only=bool(spec.get("read_only", True)),
                        destructive=bool(spec.get("destructive", False)),
                    )
                    added += 1
                except Exception:  # noqa: BLE001 - ungranted or invalid tool stays excluded
                    continue
        return added

    def lookup_by_mcp_name(self, mcp_name: str) -> RegisteredPluginTool | None:
        if type(mcp_name) is not str:
            return None
        with self._lock:
            return self._by_mcp_name.get(mcp_name)

    def tool_descriptors(self) -> tuple[Tool, ...]:
        with self._lock:
            entries = sorted(self._by_mcp_name.values(), key=lambda item: item.mcp_name)
        built: list[Tool] = []
        for entry in entries:
            desc = _plugin_tool_descriptor(entry)
            mcp_table._require_supported(desc["inputSchema"], entry.mcp_name)
            built.append(Tool(entry.mcp_name, "ext.plugin.call", desc))
        return tuple(built)

    def export_descriptor_dicts(self) -> list[dict[str, Any]]:
        with self._lock:
            entries = sorted(self._by_mcp_name.values(), key=lambda item: item.mcp_name)
        return [
            {
                "plugin_id": entry.plugin_id,
                "tool_name": entry.tool_name,
                "mcp_name": entry.mcp_name,
                "descriptor": _plugin_tool_descriptor(entry),
            }
            for entry in entries
        ]

    @staticmethod
    def _refuse(reason: str, detail: str = "") -> dict[str, Any]:
        out: dict[str, Any] = {"code": "plugin_refused", "reason": reason}
        if detail:
            out["detail"] = detail
        return out

    def _check_breaker(
        self,
        entry: RegisteredPluginTool,
        params: Mapping[str, Any],
        effect: Mapping[str, Any] | None,
    ) -> dict[str, Any] | None:
        breaker = self._breaker
        if breaker is None:
            return None
        run_id = params.get("run_id")
        connection = params.get("connection")
        if effect is not None:
            if effect.get("plugin_id") != entry.plugin_id:
                return self._refuse("effect_plugin_mismatch", "effect plugin_id does not match tool owner")
            run_id = effect.get("run_id")
            connection = effect.get("connection")
        try:
            if type(run_id) is str and run_id and type(connection) is str and connection:
                breaker.check(run_id, connection, entry.plugin_id)
            elif type(connection) is str and connection:
                if breaker.tripped(connection):
                    return self._refuse("connection_tripped", f"connection {connection} is tripped")
        except SecurityRefused as exc:
            return self._refuse(exc.code, exc.detail)
        return None

    def call(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(params, Mapping):
            return {"code": "request_invalid", "detail": "params must be an object"}
        try:
            self._health.require_healthy()
        except SecurityRefused as exc:
            return self._refuse(exc.code, exc.detail)

        entry: RegisteredPluginTool | None = None
        mcp_name = params.get("mcp_name")
        plugin_id = params.get("plugin_id")
        tool_name = params.get("tool_name")
        with self._lock:
            if type(mcp_name) is str and mcp_name:
                entry = self._by_mcp_name.get(mcp_name)
            elif type(plugin_id) is str and type(tool_name) is str:
                entry = self._tools.get((plugin_id, tool_name))
        if entry is None:
            return self._refuse("tool_not_granted", "plugin tool is not admitted")

        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        elif type(arguments) is not dict:
            return {"code": "request_invalid", "detail": "arguments must be an object"}
        arg_problem = check_arguments(entry.input_schema, arguments)
        if arg_problem is not None:
            return {"code": "request_invalid", "detail": arg_problem}

        requested_caps, cap_err = parse_capabilities(params.get("requested_capabilities"))
        if cap_err is not None or requested_caps is None:
            return {"code": "request_invalid", "detail": cap_err or "invalid requested_capabilities"}
        try:
            for cap in entry.required_capabilities:
                entry.admission.check_use(cap)
            for cap in sorted(requested_caps):
                entry.admission.check_use(cap)
        except polyglot_abi.Refused as exc:
            return self._refuse(exc.code, exc.detail)

        effect = params.get("effect")
        if effect is not None and type(effect) is not dict:
            return {"code": "request_invalid", "detail": "effect must be an object"}

        breaker_refusal = self._check_breaker(entry, params, effect)
        if breaker_refusal is not None:
            return breaker_refusal

        approval_digest: str | None = None
        if entry.requires_approval:
            gate = self._gate
            if gate is None:
                return self._refuse("approval_gate_unconfigured", "approval gate is required for this tool")
            approval_id = params.get("approval_id")
            if type(approval_id) is not str or not approval_id or effect is None:
                return self._refuse("approval_required", "approval_id and effect are required")
            if effect.get("plugin_id") != entry.plugin_id:
                return self._refuse("effect_plugin_mismatch", "effect plugin_id does not match tool owner")
            if entry.effect_kind is not None and effect.get("kind") != entry.effect_kind:
                return self._refuse("effect_kind_mismatch", f"expected effect kind {entry.effect_kind}")
            try:
                approval_digest = gate.take(approval_id, effect)
                if gate.is_vetoed(approval_digest):
                    return self._refuse("approval_vetoed", "approval digest was vetoed")
            except SecurityRefused as exc:
                return self._refuse(exc.code, exc.detail)

        try:
            raw_result = entry.handler(copy.deepcopy(arguments))
            encoded = json.dumps(raw_result, sort_keys=True, allow_nan=False).encode("utf-8")
            if len(encoded) > _MAX_PLUGIN_RESULT_BYTES:
                return self._refuse("result_too_large", f"result exceeds {_MAX_PLUGIN_RESULT_BYTES} bytes")
            result_data = json.loads(encoded.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001 - plugin errors stay typed
            return {
                "code": "plugin_error",
                "plugin_id": entry.plugin_id,
                "tool_name": entry.tool_name,
                "detail": f"{type(exc).__name__}: {exc}",
            }

        answer: dict[str, Any] = {
            "code": "ok",
            "plugin_id": entry.plugin_id,
            "tool_name": entry.tool_name,
            "mcp_name": entry.mcp_name,
            "result": result_data,
        }
        if approval_digest is not None:
            answer["approval_digest"] = approval_digest
        return answer
