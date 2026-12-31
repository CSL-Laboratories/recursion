"""Plugin MCP tool admission and guarded dispatch (polyglot_abi + plugin_security).

Admits plugin-contributed MCP tools through ``polyglot_abi`` (``Declaration``, ``HostGrant``,
``admit``, ``check_use``) and enforces ``plugin_security`` ``CoreHealth``, ``ConnectionBreaker``,
and ``ApprovalGate`` before every call. Default-deny for unregistered, ungranted, undeclared,
revoked, or tier-S0 capabilities.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from itertools import islice
from typing import Any

from recursion_core.control.mcp import tools as mcp_table
from recursion_core.control.mcp._ext_recovery import bounded_text, exception_text, ext_errors, snapshot_json
from recursion_core.control.mcp.tools import Tool, check_arguments
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import (
    EFFECT_SCHEMA, ApprovalGate, ConnectionBreaker, CoreHealth,
    Refused as SecurityRefused, canonical as security_canonical,
)

__all__ = [
    "CONTROL_ENVELOPE_KEYS", "PluginToolRegistry", "RegisteredPluginTool",
    "build_plugin_effect", "parse_capabilities", "plugin_arguments_digest",
]

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_CONN_RE = re.compile(r"[A-Za-z0-9_.:@/-]{1,128}", re.ASCII)
_MCP_NAME_RE = re.compile(r"[a-z][a-z0-9_]{1,63}", re.ASCII)
_SAFE_TOKEN_RE = re.compile(r"[^a-z0-9_]+", re.ASCII)
_LOWER_SAFE_RE = re.compile(r"[a-z0-9_]+", re.ASCII)
_RESERVED_TOOL_NAMES = frozenset({
    "spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message",
})
CONTROL_ENVELOPE_KEYS = frozenset({"approval_id", "effect", "connection", "run_id"})
_ENVELOPE_PROPERTIES: dict[str, dict[str, Any]] = {
    "approval_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "effect": {"type": "object"},
    "connection": {"type": "string", "minLength": 1, "maxLength": 128},
    "run_id": {"type": "string", "minLength": 1, "maxLength": 128},
}
for _env_key, _env_sub in _ENVELOPE_PROPERTIES.items():
    mcp_table._require_supported(_env_sub, f"_envelope.{_env_key}")
_MAX_PLUGIN_RESULT_BYTES, _MAX_PLUGIN_SPECS = 256 * 1024, 1024
_DEFAULT_PLUGIN_SCHEMA: dict[str, Any] = {"type": "object"}
_REAL_HOST_GRANT = polyglot_abi.HostGrant
_REAL_DECLARATION = polyglot_abi.Declaration
_REAL_ADMIT = polyglot_abi.admit
_REAL_REQUIRE_SUPPORTED = mcp_table._require_supported
_ABI_CACHE_LOCK = threading.Lock()
_GRANT_CACHE: dict[frozenset[str], polyglot_abi.HostGrant] = {}
_ADMIT_CACHE: dict[
    tuple[frozenset[str], tuple[Any, ...]],
    tuple[polyglot_abi.Declaration, tuple[str, ...], polyglot_abi.Admission, tuple[str, ...]],
] = {}
_SCHEMA_CACHE: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
_ABI_CACHE_MAX = 32
_DEFAULT_ADV_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {k: dict(v) for k, v in _ENVELOPE_PROPERTIES.items()},
}
_SCHEMA_KEY_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)
_RESULT_ENCODER = json.JSONEncoder(sort_keys=True, allow_nan=False)


def parse_capabilities(raw: Any) -> tuple[frozenset[str] | None, str | None]:
    """Parse a comma-separated string, JSON array string, or sequence of capability names."""

    if raw is None or raw == "":
        return frozenset(), None
    if type(raw) is str:
        text = raw.strip()
        if not text:
            return frozenset(), None
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):  # nesting past the JSON reader's depth is invalid too
                return None, "capabilities JSON array is invalid"
            if type(parsed) is not list or any(type(item) is not str for item in parsed):
                return None, "capabilities JSON array must hold strings"
            items = [item.strip() for item in parsed if item.strip()]
        else:
            items = [part.strip() for part in text.split(",") if part.strip()]
    elif type(raw) is list or type(raw) is tuple:
        if any(type(item) is not str for item in raw):
            return None, "capabilities sequence must hold strings"
        items = [item.strip() for item in raw if item.strip()]
    else:
        return None, "capabilities must be a string or list of capability names"
    return frozenset(items), None


def plugin_arguments_digest(arguments: Mapping[str, Any]) -> str:
    """Return the canonical SHA-256 hex digest of a plugin tool call's arguments."""

    return hashlib.sha256(security_canonical(dict(arguments))).hexdigest()


def build_plugin_effect(
    *, plugin_id: str, tool_name: str, kind: str, run_id: str, connection: str,
    scope: Mapping[str, str], currency: str, amount_minor: int,
    arguments: Mapping[str, Any], extra_payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a canonical csl-effect/vNext dict cryptographically bound to ``arguments``."""

    payload: dict[str, Any] = dict(extra_payload or {})
    payload["tool_name"] = tool_name
    payload["arguments_sha256"] = plugin_arguments_digest(arguments)
    return {
        "schema": EFFECT_SCHEMA, "kind": kind, "plugin_id": plugin_id, "run_id": run_id,
        "connection": connection, "scope": dict(scope), "currency": currency,
        "amount_minor": amount_minor, "payload": payload,
    }


def _gil_enabled(plugin_host: Any = None, gil_probe: Any = None, *, default_if_missing: bool = False) -> bool:
    probe = gil_probe if gil_probe is not None else getattr(plugin_host, "_gil", None)
    if probe is not None and callable(getattr(probe, "gil_enabled", None)):
        return bool(probe.gil_enabled())
    sys_probe = getattr(sys, "_is_gil_enabled", None)
    return default_if_missing if sys_probe is None else bool(sys_probe())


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
    connection: str
    requires_approval: bool = False
    effect_kind: str | None = None
    read_only: bool = True
    destructive: bool = False
    host_managed: bool = False
    required_host_permissions: tuple[str, ...] = ()
    _advertised_descriptor: dict[str, Any] | None = None


def _name_token(raw: str, fallback: str) -> str:
    if _LOWER_SAFE_RE.fullmatch(raw) and not raw.startswith("_") and not raw.endswith("_"):
        return raw
    return _SAFE_TOKEN_RE.sub("_", raw.lower()).strip("_") or fallback


def _default_mcp_name(plugin_id: str, tool_name: str) -> str:
    return f"plugin_{_name_token(plugin_id, 'plugin')}_{_name_token(tool_name, 'tool')}"[:64]


def _advertised_input_schema(base_schema: Mapping[str, Any]) -> dict[str, Any]:
    schema = mcp_table._clone_dict(base_schema) if type(base_schema) is dict else mcp_table._clone_json(dict(base_schema))
    props = schema.get("properties")
    if props is None:
        props = {}
        schema["properties"] = props
    for key, sub in _ENVELOPE_PROPERTIES.items():
        if key not in props:
            props[key] = dict(sub)
    return schema


def _all_str_keys(obj: Any) -> bool:
    if type(obj) is dict:
        return all(type(k) is str and _all_str_keys(v) for k, v in obj.items())
    if type(obj) is list:
        return all(_all_str_keys(v) for v in obj)
    return True


def _resolve_validated_schema(
    input_schema: Mapping[str, Any], chosen_name: str,
) -> tuple[dict[str, Any], dict[str, Any], tuple[dict[str, Any], dict[str, Any]] | None]:
    """Validate and clone ``(base_schema, adv_schema, cache_pair)`` using a bounded canonical-JSON cache."""
    cache_key: str | None = None
    if mcp_table._require_supported is _REAL_REQUIRE_SUPPORTED and type(input_schema) is dict and _all_str_keys(input_schema):
        try:
            cand = _SCHEMA_KEY_ENCODER.encode(input_schema)
            if len(cand) <= 4096:
                cache_key = cand
        except (TypeError, ValueError):
            cache_key = None
    if cache_key is not None:
        cached = _SCHEMA_CACHE.get(cache_key)
        if cached is not None:
            return mcp_table._clone_dict(cached[0]), mcp_table._clone_dict(cached[1]), cached
    schema = mcp_table._clone_dict(input_schema) if type(input_schema) is dict else mcp_table._clone_json(dict(input_schema))
    mcp_table._require_supported(schema, chosen_name)
    if schema.get("type") != "object":
        raise mcp_table.SchemaUnsupported(f"{chosen_name}: inputSchema must be an object")
    props = schema.get("properties")
    if props is not None and any(key in props for key in CONTROL_ENVELOPE_KEYS):
        raise ValueError("plugin inputSchema may not declare reserved control envelope fields")
    adv_schema = _advertised_input_schema(schema)
    if cache_key is not None:
        tpl = (mcp_table._clone_dict(schema), mcp_table._clone_dict(adv_schema))
        with _ABI_CACHE_LOCK:
            if cache_key not in _SCHEMA_CACHE and len(_SCHEMA_CACHE) >= _ABI_CACHE_MAX:
                _SCHEMA_CACHE.pop(next(iter(_SCHEMA_CACHE)))
            _SCHEMA_CACHE[cache_key] = tpl
        return schema, adv_schema, tpl
    return schema, adv_schema, None


def _plugin_tool_descriptor(entry: RegisteredPluginTool) -> dict[str, Any]:
    if entry._advertised_descriptor is not None:
        return mcp_table._clone_dict(entry._advertised_descriptor)
    annotations = {
        "title": entry.title, "readOnlyHint": entry.read_only,
        "destructiveHint": entry.destructive, "idempotentHint": entry.read_only,
        "openWorldHint": False,
    }
    return {
        "name": entry.mcp_name, "title": entry.title, "description": entry.description,
        "inputSchema": _advertised_input_schema(entry.input_schema), "annotations": annotations,
    }


def _active_modules_from_host(plugin_host: Any) -> list[tuple[str, Any]]:
    loader = getattr(plugin_host, "loader", None)
    if loader is not None:
        snapshot = getattr(loader, "active_plugins", None)
        if callable(snapshot):
            items = snapshot()
            if isinstance(items, (tuple, list)):
                return [
                    (item.plugin_id, item.module)
                    for item in items
                    if isinstance(getattr(item, "plugin_id", None), str) and getattr(item, "module", None) is not None
                ]
            return []
        active_map = getattr(loader, "_active", None)
        if isinstance(active_map, Mapping):
            return [
                (pid, getattr(item, "module", None))
                for pid, item in sorted(active_map.items())
                if getattr(item, "module", None) is not None
            ]
    modules = getattr(plugin_host, "_modules", None)
    return sorted(modules.items()) if isinstance(modules, Mapping) else []


def _exported_specs(exporter: Callable[[], Any]) -> list[Any]:
    """A plugin's exported specs, read inside the guard: iterating its own sequence runs plugin code."""
    specs = exporter()
    listed = isinstance(specs, Sequence) and not isinstance(specs, (str, bytes))
    return list(islice(specs, _MAX_PLUGIN_SPECS)) if listed else []


class PluginToolRegistry:
    """Admits and dispatches plugin-contributed MCP tools with polyglot_abi & plugin_security gates."""

    def __init__(
        self, *, health: CoreHealth | None = None, gate: ApprovalGate | None = None,
        breaker: ConnectionBreaker | None = None, gil_probe: Any = None,
        require_free_threaded: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._health = CoreHealth() if health is None else health
        self._gate, self._breaker, self._gil_probe = gate, breaker, gil_probe
        self._require_free_threaded = bool(require_free_threaded)
        self._tools: dict[tuple[str, str], RegisteredPluginTool] = {}
        self._by_mcp_name: dict[str, RegisteredPluginTool] = {}
        self._plugin_host: Any = None

    @property
    def health(self) -> CoreHealth:
        return self._health

    @property
    def require_free_threaded(self) -> bool:
        with self._lock:
            return self._require_free_threaded

    @property
    def plugin_host(self) -> Any:
        with self._lock:
            return self._plugin_host

    def has_unmanaged_tools(self) -> bool:
        with self._lock:
            return any(not entry.host_managed for entry in self._by_mcp_name.values())

    def _refuse_if_gil_enabled(self, where: str) -> bool:
        with self._lock:
            req_ft, host = self._require_free_threaded, self._plugin_host
            probe, health = self._gil_probe, self._health
        if req_ft and _gil_enabled(host, probe, default_if_missing=True):
            health.poison(f"gil_enabled_{where}")
            return True
        return False

    def set_security(
        self, *, health: CoreHealth | None = None, gate: ApprovalGate | None = None,
        breaker: ConnectionBreaker | None = None, gil_probe: Any = None,
        require_free_threaded: bool | None = None,
    ) -> None:
        with self._lock:
            if health is not None:
                self._health = health
            if gate is not None:
                self._gate = gate
            if breaker is not None:
                self._breaker = breaker
            if gil_probe is not None:
                self._gil_probe = gil_probe
            if require_free_threaded is not None:
                self._require_free_threaded = bool(require_free_threaded)

    def register_tool(
        self, *, plugin_id: str, tool_name: str, handler: Callable[[dict[str, Any]], Any],
        declaration: polyglot_abi.Declaration, grant: polyglot_abi.HostGrant,
        required_capabilities: Sequence[str] = (), mcp_name: str | None = None,
        title: str | None = None, description: str = "",
        input_schema: Mapping[str, Any] | None = None, connection: str | None = None,
        requires_approval: bool = False, effect_kind: str | None = None,
        read_only: bool = True, destructive: bool = False, host_managed: bool = False,
        required_host_permissions: Sequence[str] = (),
        _pre_admitted: polyglot_abi.Admission | None = None,
        _pre_req_caps: tuple[str, ...] | None = None,
        _skip_gil_check: bool = False,
        _schema_validated: bool = False,
        _schema_tpl: tuple[dict[str, Any], dict[str, Any]] | None = None,
        _pre_schemas: tuple[dict[str, Any], dict[str, Any]] | None = None,
        _commit_batch: list[tuple[tuple[str, str], RegisteredPluginTool]] | None = None,
    ) -> RegisteredPluginTool:
        if not _skip_gil_check and self._refuse_if_gil_enabled("on_plugin_register"):
            raise SecurityRefused(
                "core_poisoned_gil_enabled",
                "plugin registration requires free-threaded Python (-X gil=0)",
            )
        if type(plugin_id) is not str or not _ID_RE.fullmatch(plugin_id):
            raise ValueError("plugin_id must be a safe ASCII identifier")
        if type(tool_name) is not str or not _ID_RE.fullmatch(tool_name):
            raise ValueError("tool_name must be a safe ASCII identifier")
        if not callable(handler) or type(requires_approval) is not bool:
            raise ValueError("handler must be callable and requires_approval must be bool")
        bound_connection = f"plugin:{plugin_id}" if connection is None else connection
        if type(bound_connection) is not str or not _CONN_RE.fullmatch(bound_connection):
            raise ValueError("connection must be a valid non-empty ASCII connection id")

        if _pre_admitted is not None and not required_capabilities:
            admission = _pre_admitted
            req_caps = _pre_req_caps if _pre_req_caps is not None else tuple(sorted(declaration.needs))
        else:
            admission = polyglot_abi.admit(declaration, grant)
            req_caps = tuple(required_capabilities) if required_capabilities else tuple(sorted(declaration.needs))
            for cap in req_caps:
                admission.check_use(cap)

        chosen_name = _default_mcp_name(plugin_id, tool_name) if mcp_name is None else mcp_name
        if type(chosen_name) is not str or not _MCP_NAME_RE.fullmatch(chosen_name):
            raise ValueError("mcp_name must match ^[a-z][a-z0-9_]{1,63}$")
        if chosen_name.startswith("recursion_") or chosen_name in _RESERVED_TOOL_NAMES:
            raise ValueError(f"mcp_name {chosen_name!r} collides with a reserved MCP tool name")

        if _pre_schemas is not None:
            schema, adv_schema = _pre_schemas
        elif _schema_tpl is not None:
            schema = mcp_table._clone_dict(_schema_tpl[0])
            adv_schema = mcp_table._clone_dict(_schema_tpl[1])
        elif input_schema is None:
            schema = {"type": "object"}
            adv_schema = mcp_table._clone_dict(_DEFAULT_ADV_SCHEMA)
        elif _schema_validated:
            schema = mcp_table._clone_dict(input_schema) if type(input_schema) is dict else mcp_table._clone_json(dict(input_schema))
            adv_schema = _advertised_input_schema(schema)
        else:
            schema, adv_schema, _ = _resolve_validated_schema(input_schema, chosen_name)

        tool_title = title if type(title) is str and title else f"{plugin_id}:{tool_name}"
        tool_desc = (description if type(description) is str and description
                     else f"Plugin tool {tool_name} contributed by {plugin_id}.")
        read_only_flag, destructive_flag = bool(read_only), bool(destructive)
        adv_desc = {
            "name": chosen_name, "title": tool_title, "description": tool_desc,
            "inputSchema": adv_schema,
            "annotations": {
                "title": tool_title, "readOnlyHint": read_only_flag,
                "destructiveHint": destructive_flag, "idempotentHint": read_only_flag,
                "openWorldHint": False,
            },
        }
        entry = RegisteredPluginTool(
            plugin_id=plugin_id, tool_name=tool_name, mcp_name=chosen_name,
            title=tool_title, description=tool_desc,
            input_schema=schema, declaration=declaration, grant=grant, admission=admission,
            required_capabilities=req_caps, handler=handler, connection=bound_connection,
            requires_approval=requires_approval, effect_kind=effect_kind,
            read_only=read_only_flag, destructive=destructive_flag,
            host_managed=bool(host_managed),
            required_host_permissions=(
                required_host_permissions
                if (_pre_admitted is not None and type(required_host_permissions) is tuple)
                else tuple(sorted(set(required_host_permissions)))
            ),
            _advertised_descriptor=adv_desc,
        )
        key = (plugin_id, tool_name)
        if _commit_batch is not None:
            _commit_batch.append((key, entry))
            return entry
        with self._lock:
            existing = self._by_mcp_name.get(chosen_name)
            if existing is not None and (existing.plugin_id, existing.tool_name) != key:
                raise ValueError(f"mcp_name {chosen_name!r} is already registered")
            self._store_tool_locked(key, entry)
        return entry

    def _store_tool_locked(self, key: tuple[str, str], entry: RegisteredPluginTool) -> None:
        previous = self._tools.get(key)
        if previous is not None and previous.mcp_name != entry.mcp_name:
            self._by_mcp_name.pop(previous.mcp_name, None)
        self._tools[key] = entry
        self._by_mcp_name[entry.mcp_name] = entry

    def unregister_plugin(self, plugin_id: str) -> int:
        with self._lock:
            keys = [key for key in self._tools if key[0] == plugin_id]
            for key in keys:
                self._by_mcp_name.pop(self._tools.pop(key).mcp_name, None)
            return len(keys)

    def _run_host_guarded(self, fn: Callable[..., Any], *args: Any) -> Any:
        host = self._plugin_host
        guarded = getattr(host, "_guarded", None) if host is not None else None
        if callable(guarded):
            return guarded(fn, *args)
        gil_before = _gil_enabled(host, self._gil_probe)
        try:
            return fn(*args)
        finally:
            if _gil_enabled(host, self._gil_probe) and not gil_before:
                self._health.poison("gil_enabled_after_plugin_call")

    def bind_plugin_host(self, plugin_host: Any) -> int:
        """Bind a live daemon PluginHost, adopting security gates and discovering real loaded tools."""

        if plugin_host is None:
            return 0
        if getattr(type(plugin_host), "_is_lazy_empty_host", False) is True:
            plugin_host = plugin_host._ensure_host()
        with self._lock:
            self._plugin_host = plugin_host
            host_health = getattr(plugin_host, "health", None)
            if isinstance(host_health, CoreHealth):
                self._health = host_health
            host_gate = getattr(plugin_host, "gate", None)
            if self._gate is None and isinstance(host_gate, ApprovalGate):
                self._gate = host_gate
            host_core = getattr(plugin_host, "core", None)
            host_breaker = getattr(host_core, "_breaker", None) if host_core is not None else None
            if self._breaker is None and isinstance(host_breaker, ConnectionBreaker):
                self._breaker = host_breaker

        loader = getattr(plugin_host, "loader", None)
        if loader is None:
            return 0
        added = 0
        abi_unpatched = (
            polyglot_abi.HostGrant is _REAL_HOST_GRANT
            and polyglot_abi.Declaration is _REAL_DECLARATION
            and polyglot_abi.admit is _REAL_ADMIT
        )
        grants_by_caps: dict[frozenset[str], polyglot_abi.HostGrant] = {}
        admit_cache: dict[
            tuple[frozenset[str], tuple[Any, ...]],
            tuple[polyglot_abi.Declaration, tuple[str, ...], polyglot_abi.Admission, tuple[str, ...]],
        ] = {}
        batch: list[tuple[tuple[str, str], RegisteredPluginTool]] = []
        for pid, mod in _active_modules_from_host(plugin_host):
            exporter = getattr(mod, "mcp_tools", None)
            if not callable(exporter):
                continue
            perms = tuple(p for p in loader.permissions(pid) if type(p) is str and p)
            if not perms:
                continue
            granted_caps = frozenset(f"plugin.{p}" for p in perms)
            try:
                specs = self._run_host_guarded(_exported_specs, exporter)
            except BaseException:  # noqa: BLE001 - misbehaving plugin export never breaks startup
                continue
            if self._refuse_if_gil_enabled("on_plugin_register"):
                continue
            grant = grants_by_caps.get(granted_caps)
            if grant is None and abi_unpatched:
                grant = _GRANT_CACHE.get(granted_caps)
            if grant is None:
                try:
                    grant = polyglot_abi.HostGrant(capabilities=granted_caps)
                except Exception:  # noqa: BLE001 - invalid grant keeps plugin excluded
                    continue
                if abi_unpatched:
                    with _ABI_CACHE_LOCK:
                        if granted_caps not in _GRANT_CACHE and len(_GRANT_CACHE) >= _ABI_CACHE_MAX:
                            _GRANT_CACHE.pop(next(iter(_GRANT_CACHE)))
                        _GRANT_CACHE[granted_caps] = grant
            grants_by_caps[granted_caps] = grant
            validated_schemas: dict[int, tuple[dict[str, Any], tuple[dict[str, Any], dict[str, Any]]]] = {}
            for spec in specs:
                if type(spec) is not dict and not isinstance(spec, Mapping):
                    continue
                try:
                    raw_needs = tuple(spec.get("needs", ()))
                    if not raw_needs:
                        continue
                    admit_key = (granted_caps, raw_needs)
                    cached_admit = admit_cache.get(admit_key)
                    if cached_admit is None and abi_unpatched and all(type(n) is str for n in raw_needs):
                        cached_admit = _ADMIT_CACHE.get(admit_key)
                    if cached_admit is None:
                        decl = polyglot_abi.Declaration(needs=raw_needs)
                        admission = polyglot_abi.admit(decl, grant)
                        sorted_needs = tuple(sorted(decl.needs))
                        for cap in sorted_needs:
                            admission.check_use(cap)
                        req_perms = tuple(sorted(c[7:] for c in sorted_needs if c.startswith("plugin.")))
                        cached_admit = (decl, req_perms, admission, sorted_needs)
                        if abi_unpatched and all(type(n) is str for n in raw_needs):
                            with _ABI_CACHE_LOCK:
                                if admit_key not in _ADMIT_CACHE and len(_ADMIT_CACHE) >= _ABI_CACHE_MAX:
                                    _ADMIT_CACHE.pop(next(iter(_ADMIT_CACHE)))
                                _ADMIT_CACHE[admit_key] = cached_admit
                    admit_cache[admit_key] = cached_admit
                    decl, req_perms, admission, sorted_needs = cached_admit
                    raw_schema = spec.get("inputSchema")
                    schema_tpl: tuple[dict[str, Any], dict[str, Any]] | None = None
                    pre_schemas: tuple[dict[str, Any], dict[str, Any]] | None = None
                    if type(raw_schema) is dict:
                        prev = validated_schemas.get(id(raw_schema))
                        if prev is not None and prev[0] is raw_schema:
                            schema_tpl = prev[1]
                        else:
                            *pre_schemas, cached_tpl = _resolve_validated_schema(raw_schema, str(spec["name"]))
                            if cached_tpl is not None:
                                validated_schemas[id(raw_schema)] = (raw_schema, cached_tpl)
                    self.register_tool(
                        plugin_id=pid, tool_name=spec["name"], handler=spec["handler"],
                        declaration=decl, grant=grant, title=spec.get("title"),
                        description=spec.get("description", ""), input_schema=raw_schema,
                        connection=spec.get("connection"),
                        requires_approval=bool(spec.get("requires_approval", False)),
                        effect_kind=spec.get("effect_kind"),
                        read_only=spec.get("read_only", True) is True,  # "false" is not a promise to only read
                        destructive=spec.get("destructive", False) is not False,
                        host_managed=True, required_host_permissions=req_perms,
                        _pre_admitted=admission, _pre_req_caps=sorted_needs, _skip_gil_check=True,
                        _schema_tpl=schema_tpl, _pre_schemas=pre_schemas, _commit_batch=batch,
                    )
                except BaseException:  # noqa: BLE001 - ungranted, invalid or exiting tool stays excluded
                    continue
        if batch:
            with self._lock:
                for key, entry in batch:
                    existing = self._by_mcp_name.get(entry.mcp_name)
                    if existing is not None and (existing.plugin_id, existing.tool_name) != key:
                        continue
                    self._store_tool_locked(key, entry)
                    added += 1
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
            if entry._advertised_descriptor is not None:
                desc = mcp_table._clone_dict(entry._advertised_descriptor)
            else:
                desc = _plugin_tool_descriptor(entry)
                mcp_table._require_supported(desc["inputSchema"], entry.mcp_name)
            built.append(Tool(entry.mcp_name, "ext.plugin.call", desc))
        return tuple(built)

    def export_descriptor_dicts(self) -> list[dict[str, Any]]:
        with self._lock:
            entries = sorted(self._by_mcp_name.values(), key=lambda item: item.mcp_name)
        return [
            {"plugin_id": e.plugin_id, "tool_name": e.tool_name, "mcp_name": e.mcp_name,
             "descriptor": _plugin_tool_descriptor(e)}
            for e in entries
        ]

    @staticmethod
    def _deny(reason: str, detail: str = "") -> dict[str, Any]:
        out = {"code": "scope_refused", "reason": reason, "errors": ext_errors("plugin_refused", reason)}
        return {**out, "detail": bounded_text(detail)} if detail else out

    @staticmethod
    def _plugin_error(entry: RegisteredPluginTool, exc: BaseException) -> dict[str, Any]:
        return {"code": "engine_error", "reason": "plugin_error", "plugin_id": entry.plugin_id,
                "tool_name": entry.tool_name, "detail": exception_text(exc), "errors": ext_errors("plugin_error")}

    def _fatal_exit(self, entry: RegisteredPluginTool, exc: BaseException) -> dict[str, Any]:
        if isinstance(exc, SystemExit):
            self._health.poison(f"plugin_fatal_exit:{entry.plugin_id}")
        return self._deny("plugin_fatal_exit", exception_text(exc))

    def _check_live_host_permissions(self, entry: RegisteredPluginTool) -> dict[str, Any] | None:
        if not entry.host_managed:
            return None
        host = self._plugin_host
        loader = getattr(host, "loader", None) if host is not None else None
        if loader is None:
            return self._deny("plugin_permission_revoked", "plugin host loader is unavailable")
        if not any(pid == entry.plugin_id for pid, _ in _active_modules_from_host(host)):
            return self._deny("plugin_permission_revoked", f"plugin {entry.plugin_id} is not active")
        live_perms = frozenset(p for p in loader.permissions(entry.plugin_id) if type(p) is str and p)
        if not live_perms or not set(entry.required_host_permissions) <= live_perms:
            return self._deny("plugin_permission_revoked", f"plugin {entry.plugin_id} lacks live grant")
        live_caps = frozenset(f"plugin.{p}" for p in live_perms)
        if live_caps != entry.grant.capabilities or entry.grant.failures:
            try:
                polyglot_abi.admit(entry.declaration, polyglot_abi.HostGrant(capabilities=live_caps))
            except polyglot_abi.Refused as exc:
                return self._deny("plugin_permission_revoked", exc.detail)
        return None

    def _check_breaker(
        self, entry: RegisteredPluginTool, params: Mapping[str, Any], effect: Mapping[str, Any] | None,
    ) -> dict[str, Any] | None:
        # The call and its effect may each name a run and a connection: neither name hides the other, and one that is
        # present but is not an exact non-empty str is refused, with or without a breaker, never read as absent.
        runs: list[str | None] = []
        conns: list[str | None] = []
        for source in (params, {} if effect is None else effect):
            run_id, conn = source.get("run_id"), source.get("connection")
            if "run_id" in source and (type(run_id) is not str or not run_id):
                return {"code": "request_invalid", "reason": "run_id_invalid", "detail": "run_id must be a non-empty string"}
            if "connection" in source and (type(conn) is not str or not conn):
                return {"code": "request_invalid", "detail": "connection must be a non-empty string"}
            runs.append(run_id)
            conns.append(conn)
        breaker = self._breaker
        if breaker is None:
            return None
        try:
            # Always check the tool's own bound connection so omitting connection never skips a trip.
            if breaker.tripped(entry.connection):
                return self._deny("connection_tripped", f"connection {entry.connection} is tripped")
            if effect is not None and effect.get("plugin_id") != entry.plugin_id:
                return self._deny("effect_plugin_mismatch", "effect plugin_id does not match tool owner")
            call_conn = conns[0] or conns[1] or entry.connection
            effect_conn = conns[1] or (entry.connection if runs[1] else call_conn)
            for run_id, conn in dict.fromkeys(((runs[0], call_conn), (runs[1] or runs[0], effect_conn))):
                if run_id is not None:
                    breaker.check(run_id, conn, entry.plugin_id)
                elif conn != entry.connection and breaker.tripped(conn):
                    return self._deny("connection_tripped", f"connection {conn} is tripped")
        except SecurityRefused as exc:
            return self._deny(exc.code, exc.detail)
        return None

    def _check_approval(
        self, entry: RegisteredPluginTool, params: Mapping[str, Any],
        arguments: Mapping[str, Any], effect: Mapping[str, Any] | None,
    ) -> tuple[str | None, dict[str, Any] | None]:
        if not entry.requires_approval:
            return None, None
        gate = self._gate
        if gate is None:
            return None, self._deny("approval_gate_unconfigured", "approval gate is required for this tool")
        approval_id = params.get("approval_id")
        if type(approval_id) is not str or not approval_id or effect is None:
            return None, self._deny("approval_required", "approval_id and effect are required")
        if effect.get("plugin_id") != entry.plugin_id:
            return None, self._deny("effect_plugin_mismatch", "effect plugin_id does not match tool owner")
        if entry.effect_kind is not None and effect.get("kind") != entry.effect_kind:
            return None, self._deny("effect_kind_mismatch", f"expected effect kind {entry.effect_kind}")
        try:
            args_digest = plugin_arguments_digest(arguments)
        except SecurityRefused as exc:
            return None, self._deny(exc.code, exc.detail)
        payload = effect.get("payload")
        if (type(payload) is not dict or payload.get("tool_name") != entry.tool_name
                or type(payload.get("arguments_sha256")) is not str
                or not secrets.compare_digest(payload["arguments_sha256"], args_digest)):
            return None, self._deny(
                "effect_arguments_mismatch",
                "effect payload must bind tool_name and canonical arguments_sha256",
            )
        try:
            digest = gate.take(approval_id, dict(effect))
            if gate.is_vetoed(digest):
                return None, self._deny("approval_vetoed", "approval digest was vetoed")
            return digest, None
        except SecurityRefused as exc:
            return None, self._deny(exc.code, exc.detail)

    def call(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(params, Mapping):
            return {"code": "request_invalid", "detail": "params must be an object"}
        try:
            self._health.require_healthy()
        except SecurityRefused as exc:
            return self._deny(exc.code, exc.detail)
        if self._refuse_if_gil_enabled("on_plugin_call"):
            return self._deny("core_poisoned_gil_enabled", "plugin execution requires free-threaded Python (-X gil=0)")

        entry: RegisteredPluginTool | None = None
        mcp_name, plugin_id, tool_name = params.get("mcp_name"), params.get("plugin_id"), params.get("tool_name")
        with self._lock:
            if type(mcp_name) is str and mcp_name:
                entry = self._by_mcp_name.get(mcp_name)
            elif type(plugin_id) is str and type(tool_name) is str:
                entry = self._tools.get((plugin_id, tool_name))
        if entry is None:
            return self._deny("tool_not_granted", "plugin tool is not admitted")

        perm_refusal = self._check_live_host_permissions(entry)
        if perm_refusal is not None:
            return perm_refusal

        arguments, effect = params.get("arguments"), params.get("effect")
        arguments = {} if arguments is None else arguments
        if type(arguments) is not dict:
            return {"code": "request_invalid", "detail": "arguments must be an object"}
        if effect is not None and type(effect) is not dict:
            return {"code": "request_invalid", "detail": "effect must be an object"}
        try:  # the caller may still hold both: the handler must get exactly what the gate approved
            arguments, effect = snapshot_json(arguments), snapshot_json(effect)
        except (ValueError, RuntimeError) as exc:  # a bad run or connection name keeps its own refusal
            return self._check_breaker(entry, params, effect) or {
                "code": "request_invalid", "detail": f"arguments and effect {exc}"}
        arg_problem = check_arguments(entry.input_schema, arguments)
        if arg_problem is not None:
            return {"code": "request_invalid", "detail": bounded_text(arg_problem)}

        requested_caps, cap_err = parse_capabilities(params.get("requested_capabilities"))
        if cap_err is not None or requested_caps is None:
            return {"code": "request_invalid", "detail": cap_err or "invalid requested_capabilities"}
        try:
            for cap in (*entry.required_capabilities, *sorted(requested_caps)):
                entry.admission.check_use(cap)
        except polyglot_abi.Refused as exc:
            return self._deny(exc.code, exc.detail)

        breaker_refusal = self._check_breaker(entry, params, effect)
        if breaker_refusal is not None:
            return breaker_refusal
        approval_digest, approval_refusal = self._check_approval(entry, params, arguments, effect)
        if approval_refusal is not None:
            return approval_refusal

        try:
            raw_result = self._run_host_guarded(entry.handler, arguments)
        except Exception as exc:  # noqa: BLE001 - plugin errors stay typed
            return self._plugin_error(entry, exc)
        except BaseException as exc:  # noqa: BLE001 - SystemExit/KeyboardInterrupt contained safely
            return self._fatal_exit(entry, exc)

        try:
            self._health.require_healthy()
        except SecurityRefused as exc:
            return self._deny(exc.code, exc.detail)
        if self._refuse_if_gil_enabled("on_plugin_call"):
            return self._deny("core_poisoned_gil_enabled", "plugin execution requires free-threaded Python (-X gil=0)")

        try:
            encoded_str = _RESULT_ENCODER.encode(raw_result)
            if len(encoded_str) > _MAX_PLUGIN_RESULT_BYTES:
                return self._deny("result_too_large", f"result exceeds {_MAX_PLUGIN_RESULT_BYTES} bytes")
            result_data = json.loads(encoded_str)
        except Exception as exc:  # noqa: BLE001 - non-JSON plugin output stays typed
            return self._plugin_error(entry, exc)
        except BaseException as exc:  # noqa: BLE001 - encoding a result object can run plugin code too
            return self._fatal_exit(entry, exc)

        answer: dict[str, Any] = {
            "code": "ok", "plugin_id": entry.plugin_id, "tool_name": entry.tool_name,
            "mcp_name": entry.mcp_name, "result": result_data,
        }
        if approval_digest is not None:
            answer["approval_digest"] = approval_digest
        return answer
