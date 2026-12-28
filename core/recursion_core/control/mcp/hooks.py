"""Control MCP cross-family orchestration and harness extension registrant.

Exposes the four additive cross-family orchestration MCP tools:
  * spawn_subagent      -> subagent.spawn
  * await_subagent      -> subagent.await
  * list_thread_agents  -> thread.agents.list
  * send_thread_message -> thread.message.send

And wires the live daemon control socket methods for cross-family orchestration and harness
extensions (``subagent.spawn``, ``subagent.await``, ``thread.agents.list``,
``thread.message.send``, ``ext.codemode.run``, ``ext.plugin.call``, ``ext.mcp.call``,
``ext.tools.list``) plus the table method ``plugin.call``.

Code-Over-Doc Precedence: ``control/mcp_tools.py`` ``TOOLS`` and ``control/mcp/tools.py``
``tool_table()`` stay strictly at the four legacy run tools, and ``composed_tool_table()`` /
``MCPOrchestrationService.tools()`` stay at eight tools (four legacy + four cross-family) so
every legacy and GV-2 contract test remains intact. The full live extension tool surface
(legacy + cross-family + Code-Mode + plugin tools + external MCP bridge) lives in
``control/mcp/extension_tools.py`` and is served by ``control/mcp/__main__.py``.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import threading
import weakref
from collections.abc import Callable, Mapping
from pathlib import Path

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control import hooks as control_hooks
from recursion_core.control import mcp_tools
from recursion_core.control.methods import INSTALL_TENANT, NotAccepted, Signal, payload_digest
from recursion_core.hostos import hooks as hostos_hooks
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions.store import MAX_MESSAGE_BYTES
from recursion_core.sessions.subagents import MAX_TIMEOUT_MS, CrossFamilyOrchestrator

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, BinaryIO
    from recursion_core.control.mcp import server
    from recursion_core.control.mcp._ext_dispatch import ExtensionRuntime
    from recursion_core.control.mcp.tools import Tool

log = lazy_logger(__name__)

# Mirrors ``_ext_host_config.MCP_EXTENSIONS_FILE`` so importing the registrant loads no extension runtime.
MCP_EXTENSIONS_FILE = "mcp-extensions.json"

# Environment opt-ins read by ``ExtensionRuntime.apply_host_env``; any one forces runtime construction.
_HOST_OPT_IN_ENVS = (
    "RECURSION_MCP_HOST_TOOLS",
    "RECURSION_MCP_COMPUTER_USE_OBSERVE",
    "RECURSION_COMPUTER_USE",
    "RECURSION_COMPUTER_USE_ENABLED",
    "RECURSION_COMPUTER_USE_ALLOW_OBSERVE",
    "RECURSION_COMPUTER_USE_ALLOW_HOST",
)

__all__ = [
    "CROSS_FAMILY_TOOLS",
    "MCPOrchestrationService",
    "SERVICE_NAME",
    "SOCKET_METHODS",
    "composed_tool_table",
    "cross_family_descriptors",
    "cross_family_tool_table",
    "install",
    "provider_of",
    "register",
]

SERVICE_NAME = "mcp.cross_family"

_ORCHESTRATION_METHODS = frozenset({
    "subagent.spawn",
    "subagent.await",
    "thread.agents.list",
    "thread.message.send",
    "thread.message.recv",
})
_EXTENSION_METHODS = frozenset({
    "ext.codemode.run",
    "ext.plugin.call",
    "ext.mcp.call",
    "ext.tools.list",
    "ext.computer_use",
    "ext.host.persistence",
})
SOCKET_METHODS = _ORCHESTRATION_METHODS | _EXTENSION_METHODS

_PLUGIN_TRANSIENT_REFUSALS = frozenset({
    "busy", "rate_limited", "request_invalid", "scope_refused", "timeout", "unavailable",
})
_PLUGIN_POST_EXEC_REFUSAL_REASONS = frozenset({
    "result_too_large", "plugin_fatal_exit", "core_poisoned", "core_poisoned_restart_required",
})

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
    "properties": {"thread_id": {"type": "string", "minLength": 1, "maxLength": 128}},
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
    "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False,
}

CROSS_FAMILY_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "spawn_subagent", "method": "subagent.spawn", "title": "Spawn a cross-family subagent",
        "description": "Start a child subagent on any target engine and model family in the current thread lineage.",
        "inputSchema": _SPAWN_SCHEMA, "annotations": mcp_tools.START,
    },
    {
        "name": "await_subagent", "method": "subagent.await", "title": "Await subagent completion",
        "description": "Wait for a spawned subagent to reach a terminal state and return its status, family, and output.",
        "inputSchema": _AWAIT_SCHEMA, "annotations": mcp_tools.READ,
    },
    {
        "name": "list_thread_agents", "method": "thread.agents.list", "title": "List thread agents",
        "description": "List parent, sibling, and child agents in a thread with engine, model family, depth, and live status.",
        "inputSchema": _LIST_AGENTS_SCHEMA, "annotations": mcp_tools.READ,
    },
    {
        "name": "send_thread_message", "method": "thread.message.send", "title": "Send a thread message",
        "description": "Deliver a typed message between two agents in the same thread lineage across any model family.",
        "inputSchema": _SEND_MESSAGE_SCHEMA, "annotations": _MESSAGE_ANNOTATIONS,
    },
)

_PROVIDERS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_PROVIDERS_LOCK = threading.Lock()
_ADMITTED_HOOKS = threading.local()
_MAX_PLUGIN_INFLIGHT = 1024


class _WakeSignal(Signal):
    """Lock-free interruption-safe completion signal supporting test attribute hooks."""


class _PluginInflight:
    """Per-command_id out-of-transaction execution state for ``plugin.call``."""

    __slots__ = ("digest", "done", "committed", "persisted", "answer", "error")

    def __init__(self, digest: str) -> None:
        self.digest = digest
        self.done, self.committed, self.persisted = _WakeSignal(), _WakeSignal(), False
        self.answer: dict[str, Any] | None = None
        self.error: dict[str, Any] | None = None


def _signal_event(event: Any) -> None:
    first_exc: BaseException | None = None
    while True:
        try:
            event.set()
            break
        except BaseException as exc:
            if first_exc is None:
                first_exc = exc
    if first_exc is not None:
        raise first_exc


def cross_family_descriptors() -> list[dict[str, Any]]:
    """Return tools/list descriptors for the four cross-family orchestration tools."""
    from recursion_core.control.mcp import tools as mcp_table

    return [
        {
            "name": entry["name"], "title": entry["title"], "description": entry["description"],
            "inputSchema": mcp_table._clone_dict(entry["inputSchema"]),
            "annotations": {"title": entry["title"], **entry["annotations"]},
        }
        for entry in CROSS_FAMILY_TOOLS
    ]


def _build_cross_family_templates() -> tuple[tuple[str, str, dict[str, Any]], ...]:
    from recursion_core.control.mcp import tools as mcp_table

    descriptors = {item["name"]: item for item in cross_family_descriptors()}
    templates: list[tuple[str, str, dict[str, Any]]] = []
    for entry in CROSS_FAMILY_TOOLS:
        descriptor = descriptors[entry["name"]]
        mcp_table._require_supported(descriptor["inputSchema"], entry["name"])
        if descriptor["inputSchema"].get("type") != "object":
            raise mcp_table.SchemaUnsupported(f"{entry['name']}: a tool's input schema must be an object")
        templates.append((entry["name"], entry["method"], descriptor))
    return tuple(templates)


_DEFAULT_CROSS_TOOLS = CROSS_FAMILY_TOOLS
_CACHED_CROSS_TEMPLATES: tuple[tuple[str, str, dict[str, Any]], ...] | None = None
_CROSS_TEMPLATES_LOCK = threading.Lock()


def _default_cross_templates() -> tuple[tuple[str, str, dict[str, Any]], ...]:
    global _CACHED_CROSS_TEMPLATES
    cached = _CACHED_CROSS_TEMPLATES
    if cached is None:
        with _CROSS_TEMPLATES_LOCK:
            cached = _CACHED_CROSS_TEMPLATES
            if cached is None:
                cached = _build_cross_family_templates()
                _CACHED_CROSS_TEMPLATES = cached
    return cached


def cross_family_tool_table() -> tuple[Tool, ...]:
    """Build and schema-validate Tool entries for the four cross-family orchestration tools."""

    from recursion_core.control.mcp import tools as mcp_table

    if CROSS_FAMILY_TOOLS is _DEFAULT_CROSS_TOOLS:
        return tuple(
            mcp_table.Tool(name, method, mcp_table._clone_dict(desc))
            for name, method, desc in _default_cross_templates()
        )
    return tuple(mcp_table.Tool(name, method, desc) for name, method, desc in _build_cross_family_templates())


def composed_tool_table() -> tuple[Tool, ...]:
    """Return the additive eight-tool table: four legacy run tools plus four cross-family tools."""

    from recursion_core.control.mcp import tools as mcp_table

    return mcp_table.tool_table() + cross_family_tool_table()


def _format_tool_outcome(method: str, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(result, sort_keys=True)}],
        "structuredContent": result,
        "isError": mcp_tools.is_error(method, result),
    }


class MCPOrchestrationService:
    """S13 composition service wiring cross-family orchestration and harness extensions."""

    def __init__(
        self,
        orchestrator: CrossFamilyOrchestrator | None = None,
        *,
        runtime: ExtensionRuntime | None = None,
        hooks: Any = None,
        extensions_config: str | os.PathLike[str] | None = None,
    ) -> None:
        self.name = SERVICE_NAME
        self.orchestrator = orchestrator if orchestrator is not None else CrossFamilyOrchestrator()
        self._lock = threading.RLock()
        self._explicit_runtime = runtime is not None
        self._applied_cu_on_start = False
        # The ExtensionRuntime is built on first use; bindings recorded before then are replayed in order.
        self._runtime: Any = runtime
        self._pending_control: Any = None
        self._pending_host_persistence: Callable[[], dict[str, Any]] | None = None
        self._pending_host_persistence_set = False
        self._pending_plugin_security: tuple[Any, Any, bool] | None = None
        self._hooks = hooks
        self._extensions_config = None if extensions_config is None else os.fspath(extensions_config)
        self._ready = False
        self._cross_tools: dict[str, Any] | None = None
        self._attached_control: Any = None
        self._orig_answer: Callable[..., Any] | None = None
        self._wrapped_answer: Callable[..., Any] | None = None
        self._plugin_lock = threading.Lock()
        self._plugin_inflight: dict[str, _PluginInflight] = {}

    @property
    def runtime(self) -> ExtensionRuntime:
        return self._ensure_runtime()

    @runtime.setter
    def runtime(self, value: Any) -> None:
        with self._lock:
            self._runtime = value

    def _ensure_runtime(self) -> ExtensionRuntime:
        rt = self._runtime
        if rt is not None:
            return rt
        with self._lock:
            if self._runtime is not None:
                return self._runtime
            from recursion_core.control.mcp._ext_dispatch import ExtensionRuntime

            rt = ExtensionRuntime()
            # Replay in startup order before publishing so no thread observes an unconfigured runtime.
            if self._pending_host_persistence_set:
                rt.bind_host_persistence(self._pending_host_persistence)
            if self._pending_control is not None:
                rt.bind_control(self._pending_control)
            if self._pending_plugin_security is not None:
                health, probe, req_ft = self._pending_plugin_security
                if probe is None:
                    from recursion_core.plugin_security.runtime import GilProbe

                    probe = GilProbe()
                rt.plugins.set_security(health=health, gil_probe=probe, require_free_threaded=req_ft)
            self._runtime = rt
            return rt

    def configure_plugin_security(
        self, *, health: Any = None, gil_probe: Any = None, require_free_threaded: bool = True,
    ) -> None:
        """Record plugin security settings; applied now if the runtime exists, else at construction."""

        with self._lock:
            self._pending_plugin_security = (health, gil_probe, bool(require_free_threaded))
            rt = self._runtime
            if rt is None:
                return
            probe = gil_probe
            if probe is None:
                from recursion_core.plugin_security.runtime import GilProbe

                probe = GilProbe()
            rt.plugins.set_security(
                health=health, gil_probe=probe, require_free_threaded=bool(require_free_threaded),
            )

    @property
    def ready(self) -> bool:
        with self._lock:
            return self._ready

    def _detach_control(self) -> None:
        with self._lock:
            control = self._attached_control
            orig = self._orig_answer
            wrapped = self._wrapped_answer
            self._attached_control = None
            self._orig_answer = None
            self._wrapped_answer = None
            self._pending_control = None
        if control is not None:
            if orig is not None and getattr(control, "_answer", None) is wrapped:
                control._answer = orig
            if getattr(control, "_mcp_provider", None) is self:
                try:
                    delattr(control, "_mcp_provider")
                except AttributeError:
                    pass

    def _attach_control(self, control: Any) -> None:
        orig_answer = getattr(control, "_answer", None)
        if not callable(orig_answer):
            return
        with self._lock:
            self._pending_control = control
            rt = self._runtime
            if rt is not None:
                rt.bind_control(control)

        def _wrapped_answer(method: Any, params: Any, reserved_bytes: int = 0, principal: Any = None) -> Any:
            if type(method) is not str or method not in SOCKET_METHODS:
                return orig_answer(method, params, reserved_bytes, principal)
            if principal is not None and not isinstance(principal, control_hooks.Principal):
                return {"code": "scope_refused", "detail": "relayed"}
            active_hooks = getattr(control, "_hooks", None) or self._hooks
            if active_hooks is not None:
                admitted_set = getattr(_ADMITTED_HOOKS, "ids", None)
                if admitted_set is None:
                    admitted_set = set()
                    _ADMITTED_HOOKS.ids = admitted_set
                hooks_id = id(active_hooks)
                methods_obj = getattr(active_hooks, "methods", None)
                in_table_dispatch = getattr(getattr(methods_obj, "_active", None), "scope", None) is not None
                already_admitted = in_table_dispatch or (hooks_id in admitted_set)
                if not already_admitted:
                    if not active_hooks.gate.enter():
                        return {"code": "unavailable", "detail": "daemon_closing"}
                    admitted_set.add(hooks_id)
                try:
                    eff = control_hooks.OWNER if principal is None else principal
                    refusal = active_hooks.authorize(eff, method, params)
                    if refusal is not None:
                        return dict(refusal)
                    return self.dispatch_socket_method(method, params)
                finally:
                    if not already_admitted:
                        admitted_set.discard(hooks_id)
                        active_hooks.gate.leave()
            return self.dispatch_socket_method(method, params)

        with self._lock:
            self._attached_control = control
            self._orig_answer = orig_answer
            self._wrapped_answer = _wrapped_answer
            control._answer = _wrapped_answer
            control._mcp_provider = self

    def _load_extensions_configs(self, context: Any) -> None:
        """Load owner-only extension configs ambient -> explicit (explicit wins); fail-closed on invalid files."""

        from recursion_core.control_transport import PlatformNotSupported

        candidates: list[str] = []
        if context is not None:
            state_dir = getattr(context, "state_dir", None)
            if state_dir:
                candidates.append(str(Path(state_dir) / MCP_EXTENSIONS_FILE))
            runtime_dir = getattr(context, "runtime_dir", None)
            if runtime_dir:
                candidates.append(str(Path(runtime_dir) / MCP_EXTENSIONS_FILE))
        try:
            client = sys.modules.get("recursion_core.control.client")
            if client is not None:
                sock_dir = os.path.dirname(client.socket_path(None))
            elif os.name != "nt" and hasattr(os, "getuid"):
                from recursion_core.hostos import select
                sock_dir = str(Path(select().runtime_dir(None, create=False)) / "recursion")
            else:
                sock_dir = None
            if sock_dir:
                candidates.append(os.path.join(sock_dir, MCP_EXTENSIONS_FILE))
        except PlatformNotSupported:
            pass
        env_cfg = os.environ.get("RECURSION_MCP_EXTENSIONS_CONFIG")
        if env_cfg:
            candidates.append(env_cfg)
        if self._extensions_config:
            candidates.append(self._extensions_config)

        # Deduplicate keeping the highest-precedence (last) occurrence of each existing path.
        deduped: list[str] = []
        seen: set[str] = set()
        for path in reversed(candidates):
            if not path or path in seen or not os.path.lexists(path):
                continue
            seen.add(path)
            deduped.append(path)
        deduped.reverse()

        if (
            not deduped
            and not self._applied_cu_on_start
            and not self._explicit_runtime
            and not any(os.environ.get(k) for k in _HOST_OPT_IN_ENVS)
        ):
            # No config file and no opt-in: a fresh runtime already starts with host tools disabled.
            return

        from recursion_core.control.mcp._ext_host_config import ComputerUseConfig

        if self._applied_cu_on_start:
            self.runtime.computer_use.apply_production_config(ComputerUseConfig(enabled=False))
            self.runtime.enable_host_tools(False)
            self._applied_cu_on_start = False
        pre_configured = self._explicit_runtime and self.runtime.computer_use.is_configured

        saw_computer_use = False
        config_failed = False
        for path in deduped:
            try:
                _count, cu_cfg = self.runtime.load_config(path)
                if cu_cfg is not None:
                    saw_computer_use = True
                    self._applied_cu_on_start = True
            except (OSError, ValueError, OverflowError, RecursionError) as exc:
                log.warning("refused mcp extensions config %s: %s", path, exc)
                config_failed = True
        if config_failed:
            self.runtime.computer_use.apply_production_config(ComputerUseConfig(enabled=False))
            self.runtime.enable_host_tools(False)
            self._applied_cu_on_start = True
        elif not saw_computer_use and not pre_configured:
            if self.runtime.apply_host_env():
                self._applied_cu_on_start = True

    def start(self, context=None) -> None:
        self._detach_control()
        self._load_extensions_configs(context)
        control = getattr(context, "control", None) if context is not None else None
        status_fn: Callable[[], dict[str, Any]] | None = None
        if self._hooks is not None:
            try:
                status_fn = hostos_hooks.service_of(self._hooks).status
            except KeyError:
                status_fn = None
        if status_fn is None and control is not None:
            ctrl_hp = getattr(control, "host_persistence_status", None)
            if callable(ctrl_hp):
                status_fn = ctrl_hp
        with self._lock:
            self._pending_host_persistence = status_fn
            self._pending_host_persistence_set = True
            rt = self._runtime
            if rt is not None:
                rt.bind_host_persistence(status_fn)
        if control is not None:
            self._attach_control(control)
        with self._lock:
            self._ready = True

    def stop(self, context=None) -> None:
        self._detach_control()
        with self._lock:
            self._pending_host_persistence = None
            self._pending_host_persistence_set = False
            rt = self._runtime
            self._ready = False
        with self._plugin_lock:
            pending = list(self._plugin_inflight.values())
            self._plugin_inflight.clear()
        for entry in pending:
            entry.done.set()
            entry.committed.set()
        if rt is not None:
            rt.bind_host_persistence(None)
            rt.close()

    def dispatch_socket_method(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Dispatch one daemon control socket orchestration or harness extension method."""

        payload = {} if params is None else params
        if method in _ORCHESTRATION_METHODS:
            return self.orchestrator.dispatch(method, payload)
        if method in _EXTENSION_METHODS:
            return self.runtime.dispatch(method, payload)
        return {"code": "method_unknown", "method": str(method)}

    def _peek_plugin_receipt(self, command_id: str) -> Any:
        hooks = self._hooks
        methods = getattr(hooks, "methods", None) if hooks is not None else None
        store = getattr(methods, "store", None) if methods is not None else None
        if store is None or not hasattr(store, "transaction"):
            return None
        with store.transaction() as tx:
            return tx.receipt_get(INSTALL_TENANT, "plugin.call", command_id)

    def _prune_plugin_inflight_locked(self) -> bool:
        if len(self._plugin_inflight) < _MAX_PLUGIN_INFLIGHT:
            return True
        for key in list(self._plugin_inflight):
            if self._plugin_inflight[key].persisted:
                self._plugin_inflight.pop(key, None)
                if len(self._plugin_inflight) < _MAX_PLUGIN_INFLIGHT:
                    return True
        return len(self._plugin_inflight) < _MAX_PLUGIN_INFLIGHT

    def _release_plugin_inflight(
        self, command_id: str, entry: _PluginInflight, *, done: bool = False, persisted: bool = False,
    ) -> None:
        with self._plugin_lock:
            if persisted:
                entry.persisted = True
            if self._plugin_inflight.get(command_id) is entry:
                self._plugin_inflight.pop(command_id, None)
        try:
            if done:
                _signal_event(entry.done)
        finally:
            _signal_event(entry.committed)

    def _prepare_plugin_call(self, _principal: Any, params: Mapping[str, Any]) -> str:
        """Execute ``plugin.call`` outside any EventStore transaction, then return ``INSTALL_TENANT``."""
        command_id = params.get("command_id")
        if not isinstance(command_id, str) or not command_id:
            return INSTALL_TENANT
        digest = payload_digest(params)
        while True:
            if self._peek_plugin_receipt(command_id) is not None:
                return INSTALL_TENANT
            with self._plugin_lock:
                existing = self._plugin_inflight.get(command_id)
                if existing is None:
                    if not self._prune_plugin_inflight_locked():
                        raise NotAccepted({"code": "unavailable", "detail": "plugin_inflight_full"})
                    inflight = _PluginInflight(digest)
                    self._plugin_inflight[command_id] = inflight
                    break
            existing.done.wait()
            if existing.error is not None:
                if existing.digest != digest:
                    raise NotAccepted({"code": "conflict", "detail": "command_id_reused"})
                raise NotAccepted(copy.deepcopy(existing.error))
            if existing.answer is None:
                continue
            if existing.digest == digest:
                return INSTALL_TENANT
            if self._peek_plugin_receipt(command_id) is not None:
                return INSTALL_TENANT
            existing.committed.wait(timeout=1.0)
            if self._peek_plugin_receipt(command_id) is not None:
                return INSTALL_TENANT
            raise NotAccepted({"code": "conflict", "detail": "command_id_reused"})

        executed, exec_slot = False, None
        try:
            if self._peek_plugin_receipt(command_id) is not None:
                self._release_plugin_inflight(command_id, inflight, done=True)
                return INSTALL_TENANT
            plugins = self.runtime.plugins
            tracker = getattr(plugins, "_exec_tracker", None)
            if tracker is None: answer = plugins.call(params)
            else:
                exec_slot, prev_slot = [plugins, False, False], getattr(tracker, "slot", None)
                tracker.slot = exec_slot
                try: answer = plugins.call(params)
                finally: tracker.slot = prev_slot
            tracked = bool(exec_slot and exec_slot[2])
            executed = bool(exec_slot[1]) if tracked else True
            if not isinstance(answer, dict) or not isinstance(answer.get("code"), str):
                raise TypeError("handler of plugin.call returned no answer")
            code = answer["code"]
            if code in _PLUGIN_TRANSIENT_REFUSALS:
                if executed if tracked else (code == "scope_refused" and answer.get("reason") in _PLUGIN_POST_EXEC_REFUSAL_REASONS):
                    inflight.error = stored = copy.deepcopy(answer)
                    try: _signal_event(inflight.done)
                    finally: _signal_event(inflight.committed)
                    raise NotAccepted(copy.deepcopy(stored))
                executed = False
                raise NotAccepted(answer)
            inflight.answer = copy.deepcopy(answer)
        except BaseException as exc:
            if exec_slot and exec_slot[1]: executed = True
            if not executed:
                self._release_plugin_inflight(command_id, inflight, done=True)
            elif inflight.error is None:
                inflight.error = {"code": "unavailable", "detail": f"tenant:{type(exc).__name__}"}
                try: _signal_event(inflight.done)
                finally: _signal_event(inflight.committed)
            raise
        _signal_event(inflight.done)
        return INSTALL_TENANT

    def handle_plugin_call(self, ctx: Any, params: Mapping[str, Any]) -> dict[str, Any]:
        """MethodTable command handler for ``plugin.call`` (receipted under INSTALL_TENANT)."""
        if ctx is None or not callable(getattr(ctx, "after_commit", None)):
            raise NotAccepted({"code": "unavailable", "detail": "plugin_requires_transaction"})
        command_id = params.get("command_id") if isinstance(params, Mapping) else None
        if not isinstance(command_id, str) or not command_id:
            raise NotAccepted({"code": "unavailable", "detail": "plugin_not_prepared"})
        with self._plugin_lock:
            inflight = self._plugin_inflight.get(command_id)
        if inflight is None:
            raise NotAccepted({"code": "unavailable", "detail": "plugin_not_prepared"})
        if inflight.error is not None:
            if inflight.digest != payload_digest(params):
                raise NotAccepted({"code": "conflict", "detail": "command_id_reused"})
            raise NotAccepted(copy.deepcopy(inflight.error))
        if inflight.answer is None:
            raise NotAccepted({"code": "unavailable", "detail": "plugin_not_prepared"})
        if inflight.digest != payload_digest(params):
            raise NotAccepted({"code": "conflict", "detail": "command_id_reused"})
        answer = copy.deepcopy(inflight.answer)
        ctx.after_commit(
            lambda cid=command_id, entry=inflight: self._release_plugin_inflight(cid, entry, persisted=True)
        )
        return answer

    def tools(self) -> tuple[Tool, ...]:
        """Return all eight composed tools (four legacy run tools + four cross-family tools)."""
        return composed_tool_table()

    def cross_family_tools(self) -> tuple[Tool, ...]:
        """Return only the four cross-family orchestration tools."""
        return cross_family_tool_table()

    def extension_tools(self) -> tuple[Tool, ...]:
        """Return the full live extension tool table (legacy + cross-family + extensions + plugins)."""
        from recursion_core.control.mcp import extension_tools as ext_mod
        return ext_mod.composed_extension_tool_table(runtime=self.runtime)

    def call_tool(self, api: Any, name: str, arguments: Mapping[str, Any] | None) -> dict[str, Any]:
        """Dispatch a composed MCP tool call across legacy run verbs and cross-family orchestration."""
        from recursion_core.control.mcp.tools import check_arguments
        cross_tools = self._cross_tools
        if cross_tools is None:
            with self._lock:
                cross_tools = self._cross_tools
                if cross_tools is None:
                    cross_tools = {tool.name: tool for tool in cross_family_tool_table()}
                    self._cross_tools = cross_tools
        tool = cross_tools.get(name) if type(name) is str else None
        if tool is None:
            return mcp_tools.call_tool(api, name, arguments)
        payload: Any = {} if arguments is None else dict(arguments) if isinstance(arguments, Mapping) else arguments
        problem = check_arguments(tool.input_schema, payload)
        if problem is not None:
            return _format_tool_outcome(tool.method, {"code": "request_invalid", "detail": problem})
        result = self.orchestrator.dispatch(tool.method, payload) if self.orchestrator is not None else api.call(tool.method, payload)
        return _format_tool_outcome(tool.method, result)

    def call_extension_tool(self, api: Any, name: str, arguments: Mapping[str, Any] | None) -> dict[str, Any]:
        """Dispatch across legacy, cross-family, Code-Mode, plugin, and external MCP client tools."""
        from recursion_core.control.mcp import extension_tools as ext_mod
        dispatcher = ext_mod.make_dispatcher(
            api, runtime=self.runtime, orchestrator=self.orchestrator,
            tools=self.extension_tools(), forward_to_api=False,
        )
        return dispatcher(api, name, arguments)

    def make_session(self, api: Any, write: Callable[[dict[str, Any]], Any], **kwargs: Any) -> server.LegacySession:
        """Create a LegacySession wired with the composed eight-tool table and dispatch seam."""
        from recursion_core.control.mcp import server
        return server.LegacySession(api, write, tools=self.tools(), call_tool=self.call_tool, **kwargs)

    def serve(self, api: Any, instream: BinaryIO, outstream: BinaryIO, **kwargs: Any) -> int:
        """Serve MCP stdio with the composed eight-tool table and cross-family dispatch seam."""
        from recursion_core.control.mcp import server
        return server.serve(api, instream, outstream, tools=self.tools(), call_tool=self.call_tool, **kwargs)

    def serve_extensions(self, api: Any, instream: BinaryIO, outstream: BinaryIO, **kwargs: Any) -> int:
        """Serve MCP stdio with the full extension tool table and live local/daemon dispatch."""
        from recursion_core.control.mcp import server
        return server.serve(
            api, instream, outstream, tools=self.extension_tools(), call_tool=self.call_extension_tool, **kwargs
        )


def install(
    hooks, orchestrator: CrossFamilyOrchestrator | None = None, *,
    runtime: ExtensionRuntime | None = None, extensions_config: str | os.PathLike[str] | None = None,
) -> MCPOrchestrationService:
    """Register MCPOrchestrationService and ``plugin.call`` into hooks for provider_of(hooks)."""
    if orchestrator is None:
        try:
            orchestrator = session_hooks.orchestrator_of(hooks)
        except KeyError:
            orchestrator = CrossFamilyOrchestrator()
    hostos_hooks.install(hooks)
    provider = MCPOrchestrationService(
        orchestrator, runtime=runtime, hooks=hooks, extensions_config=extensions_config
    )
    hooks.service(provider)
    methods = getattr(hooks, "methods", None)
    if methods is not None and "plugin.call" not in methods.registered():
        methods.register("plugin.call", provider.handle_plugin_call, tenant=provider._prepare_plugin_call)
    # The composition owns the service. A strong registry value would root its
    # own weak key through provider._hooks (needed for socket authorization).
    with _PROVIDERS_LOCK:
        _PROVIDERS[hooks] = weakref.ref(provider)
    return provider


def provider_of(hooks) -> MCPOrchestrationService:
    """Return the MCPOrchestrationService registered on hooks, or raise KeyError."""
    with _PROVIDERS_LOCK:
        ref = _PROVIDERS[hooks]
    provider = ref()
    if provider is None:
        raise KeyError(hooks)
    return provider


def register(hooks) -> None:
    """Composition entry called once by control.hooks.compose(). Opens nothing."""
    install(hooks)
