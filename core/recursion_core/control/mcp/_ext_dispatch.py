"""Execution engines for Control MCP harness extensions (Code-Mode & external MCP bridge).

Provides thread-safe executors consumed by ``extension_tools.py`` and ``control/mcp/hooks.py``:

* ``CodeModeExecutor``: runs bounded Code-Mode cells in-process (``gui.codemode``) or in an
  isolated worker subprocess (``gui.codemode_worker``), enforces ``polyglot_abi`` capability
  grants (refusing tier-S0 names), and optionally publishes emitted widgets onto a
  ``SurfaceAuthority`` through ``gui.codemode_bridge.WidgetBridge``.
* ``ExternalMcpBridge``: invokes allowlisted external MCP servers through
  ``control.mcp.client.McpClient`` with strict allowlist and safe-transport enforcement.
* ``ExtensionRuntime``: composes ``CodeModeExecutor``, ``PluginToolRegistry`` (from
  ``_ext_plugins``), and ``ExternalMcpBridge`` into one live dispatcher.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, BinaryIO

from recursion_core.control.mcp._ext_plugins import (
    PluginToolRegistry,
    RegisteredPluginTool,
    parse_capabilities,
)
from recursion_core.control.mcp.client import (
    CALL_DEADLINE_S,
    McpClient,
    McpClientError,
    McpServerError,
    McpSessionEnded,
)
from recursion_core.gui import codemode, codemode_bridge, codemode_worker, surface_ir
from recursion_core.plugin_host import polyglot_abi

__all__ = [
    "AllowlistedMcpServer",
    "CodeModeExecutor",
    "ExtensionRuntime",
    "ExternalMcpBridge",
    "PluginToolRegistry",
    "RegisteredPluginTool",
    "validate_server_target",
]

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_SHELL_BINARIES = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
})
_CHILD_ENV_ALLOW = frozenset({
    "PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP", "TMPDIR",
    "PATHEXT", "LANG", "LC_ALL", "TZ", "PYTHONPATH", "HOME", "USERPROFILE",
})


def _clean_stream(stream: Any) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except Exception:  # noqa: BLE001 - teardown stays non-throwing
        pass


def _parse_bool_flag(raw: Any, *, default: bool) -> bool | None:
    if raw is None:
        return default
    if type(raw) is bool:
        return raw
    if type(raw) is str:
        lower = raw.strip().lower()
        if lower in ("yes", "true", "1", "on"):
            return True
        if lower in ("no", "false", "0", "off"):
            return False
    return None


class CodeModeExecutor:
    """Thread-safe executor for Code-Mode cells with optional worker isolation and S1 bridge."""

    def __init__(
        self,
        *,
        spans: codemode.SpanStore | None = None,
        authority: surface_ir.SurfaceAuthority | None = None,
        host_tools: Mapping[str, Callable[[dict[str, Any]], Any]] | None = None,
        max_worker_deadline_s: float = 10.0,
        allow_worker: bool = True,
    ) -> None:
        self._lock = threading.RLock()
        self._spans = codemode.SpanStore() if spans is None else spans
        self._authority = (
            surface_ir.SurfaceAuthority(max_surfaces=32) if authority is None else authority
        )
        self._bridge = codemode_bridge.WidgetBridge(self._authority)
        self._host_tools: dict[str, Callable[[dict[str, Any]], Any]] = dict(host_tools or {})
        self._max_worker_deadline_s = float(max_worker_deadline_s)
        self._allow_worker = bool(allow_worker)
        self._worker: codemode_worker.CodeModeWorker | None = None

    @property
    def spans(self) -> codemode.SpanStore:
        return self._spans

    @property
    def authority(self) -> surface_ir.SurfaceAuthority:
        return self._authority

    @property
    def bridge(self) -> codemode_bridge.WidgetBridge:
        return self._bridge

    def register_host_tool(self, name: str, handler: Callable[[dict[str, Any]], Any]) -> None:
        if type(name) is not str or not name or not callable(handler):
            raise ValueError("host tool requires a non-empty name and callable handler")
        if polyglot_abi.is_reserved(name):
            raise polyglot_abi.Refused("reserved_capability", f"{name} is reserved")
        with self._lock:
            self._host_tools[name] = handler

    def read_span(self, receipt: dict[str, Any], index: int = 0) -> bytes:
        return codemode.read_span(receipt, index, store=self._spans)

    def _get_worker(self) -> codemode_worker.CodeModeWorker:
        with self._lock:
            if self._worker is None:
                self._worker = codemode_worker.CodeModeWorker(spans=self._spans)
            return self._worker

    def close(self) -> None:
        with self._lock:
            worker, self._worker = self._worker, None
        if worker is not None:
            worker.close()

    def run(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(params, Mapping):
            return {"code": "request_invalid", "detail": "params must be an object"}
        source = params.get("source")
        if type(source) is not str or not source:
            return {"code": "request_invalid", "detail": "source must be a non-empty string"}
        inputs = params.get("inputs")
        if inputs is None:
            inputs = {}
        elif type(inputs) is not dict:
            return {"code": "request_invalid", "detail": "inputs must be an object"}
        mode = params.get("mode", "inprocess")
        if mode not in ("inprocess", "worker"):
            return {"code": "request_invalid", "detail": "mode must be 'inprocess' or 'worker'"}
        if mode == "worker" and not self._allow_worker:
            return {"code": "codemode_refused", "refused": "WORKER_DISABLED", "mode": mode}

        caps, cap_err = parse_capabilities(params.get("grants"))
        if cap_err is not None or caps is None:
            return {"code": "request_invalid", "detail": cap_err or "invalid grants"}
        try:
            grant = polyglot_abi.HostGrant(capabilities=caps)
        except polyglot_abi.Refused as exc:
            return {
                "code": "codemode_refused",
                "refused": exc.code,
                "detail": exc.detail,
                "mode": mode,
            }
        grant_problem = codemode.check_grant(grant)
        if grant_problem is not None:
            return {"code": "codemode_refused", "refused": grant_problem, "mode": mode}

        max_steps = params.get("max_steps", 10_000)
        deadline_ms = params.get("deadline_ms", 5_000)
        max_payload_bytes = params.get("max_payload_bytes", codemode.PAYLOAD_CAP)
        if type(max_steps) is not int or not 1 <= max_steps <= 1_000_000:
            return {"code": "request_invalid", "detail": "max_steps must be an int in [1, 1000000]"}
        if type(deadline_ms) is not int or not 10 <= deadline_ms <= 30_000:
            return {"code": "request_invalid", "detail": "deadline_ms must be an int in [10, 30000]"}
        if type(max_payload_bytes) is not int or not codemode.PAYLOAD_MIN <= max_payload_bytes <= codemode.PAYLOAD_CAP:
            return {
                "code": "request_invalid",
                "detail": f"max_payload_bytes must be an int in [{codemode.PAYLOAD_MIN}, {codemode.PAYLOAD_CAP}]",
            }
        deadline_s = min(deadline_ms / 1000.0, self._max_worker_deadline_s if mode == "worker" else 30.0)
        budget = codemode.CellBudget(
            max_steps=max_steps,
            max_payload_bytes=max_payload_bytes,
            deadline_s=deadline_s,
        )

        publish_widget = _parse_bool_flag(params.get("publish_widget"), default=True)
        if publish_widget is None:
            return {"code": "request_invalid", "detail": "publish_widget must be 'yes' or 'no'"}
        run_id = params.get("run_id", "mcp-codemode")
        human = params.get("human", "operator")
        expected_reuse = params.get("expected_reuse", 2)
        if type(run_id) is not str or not run_id:
            return {"code": "request_invalid", "detail": "run_id must be a non-empty string"}
        if type(human) is not str or not human:
            return {"code": "request_invalid", "detail": "human must be a non-empty string"}
        if type(expected_reuse) is not int or expected_reuse < 1:
            return {"code": "request_invalid", "detail": "expected_reuse must be an int >= 1"}

        if mode == "worker":
            worker = self._get_worker()
            outcome = worker.run(source, inputs, grant=grant, budget=budget)
        else:
            with self._lock:
                tools = dict(self._host_tools)
            outcome = codemode.run_cell(
                source, inputs, grant=grant, tools=tools, budget=budget, spans=self._spans
            )

        if outcome.refused is not None:
            return {
                "code": "codemode_refused",
                "refused": outcome.refused,
                "mode": mode,
                "receipt": outcome.receipt,
            }

        payload_text = outcome.payload.decode("ascii")
        parsed_result = json.loads(payload_text) if payload_text else None
        bridge_reply: dict[str, Any] | None = None
        if outcome.widget is not None and publish_widget:
            bridge_reply = self._bridge.publish(
                outcome.widget,
                run_id=run_id,
                human=human,
                expected_reuse=expected_reuse,
            )
        return {
            "code": "ok",
            "mode": mode,
            "result": parsed_result,
            "payload_sha256": outcome.payload_sha256,
            "receipt": outcome.receipt,
            "widget": outcome.widget,
            "widget_bridge": bridge_reply,
        }


@dataclass(frozen=True, slots=True)
class AllowlistedMcpServer:
    """One explicitly allowlisted external MCP server target."""

    server_id: str
    transport: str  # "pipe" or "stdio"
    stream_factory: Callable[[], tuple[BinaryIO, BinaryIO, Callable[[], None] | None]] | None = None
    command: tuple[str, ...] = ()
    allowed_tools: frozenset[str] | None = None
    max_deadline_s: float = 15.0
    env_overrides: Mapping[str, str] | None = None


def validate_server_target(target: AllowlistedMcpServer) -> None:
    """Validate an allowlisted external MCP server target; refuse unsafe transports."""

    if not isinstance(target, AllowlistedMcpServer):
        raise ValueError("target must be an AllowlistedMcpServer")
    if type(target.server_id) is not str or not _ID_RE.fullmatch(target.server_id):
        raise ValueError("server_id must be a safe ASCII identifier")
    if target.transport not in ("pipe", "stdio"):
        raise ValueError(f"unsafe_transport: unsupported transport {target.transport!r}")
    if target.max_deadline_s <= 0 or target.max_deadline_s > CALL_DEADLINE_S:
        raise ValueError(f"max_deadline_s must be in (0, {CALL_DEADLINE_S}]")
    if target.transport == "pipe":
        if not callable(target.stream_factory):
            raise ValueError("unsafe_transport: pipe transport requires a callable stream_factory")
    else:
        if type(target.command) is not tuple or not target.command:
            raise ValueError("unsafe_transport: stdio transport requires a non-empty command tuple")
        if any(type(part) is not str or not part or "\x00" in part for part in target.command):
            raise ValueError("unsafe_transport: command arguments must be non-empty NUL-free strings")
        exe = target.command[0]
        if not os.path.isabs(exe):
            raise ValueError("unsafe_transport: stdio executable path must be absolute")
        if os.path.basename(exe).lower() in _SHELL_BINARIES:
            raise ValueError("unsafe_transport: shell wrapper executables are refused")


class ExternalMcpBridge:
    """Allowlisted external MCP client bridge backed by ``control.mcp.client.McpClient``."""

    def __init__(self, servers: Sequence[AllowlistedMcpServer] = ()) -> None:
        self._lock = threading.RLock()
        self._servers: dict[str, AllowlistedMcpServer] = {}
        for target in servers:
            self.register_server(target)

    def register_server(self, target: AllowlistedMcpServer) -> None:
        validate_server_target(target)
        with self._lock:
            self._servers[target.server_id] = target

    def unregister_server(self, server_id: str) -> bool:
        with self._lock:
            return self._servers.pop(server_id, None) is not None

    def list_servers(self) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self._servers.values(), key=lambda item: item.server_id)
        return [
            {
                "server_id": item.server_id,
                "transport": item.transport,
                "allowed_tools": None if item.allowed_tools is None else sorted(item.allowed_tools),
            }
            for item in items
        ]

    def _open_streams(
        self,
        target: AllowlistedMcpServer,
    ) -> tuple[BinaryIO, BinaryIO, Callable[[], None]]:
        if target.transport == "pipe":
            assert target.stream_factory is not None
            instream, outstream, closer = target.stream_factory()
            return instream, outstream, (closer if callable(closer) else (lambda: None))
        env = {k: v for k, v in os.environ.items() if k.upper() in _CHILD_ENV_ALLOW}
        if target.env_overrides:
            for key, value in target.env_overrides.items():
                if type(key) is str and type(value) is str and "\x00" not in key and "\x00" not in value:
                    env[key] = value
        proc = subprocess.Popen(
            list(target.command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            shell=False,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def tear_down() -> None:
            _clean_stream(proc.stdin)
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
            _clean_stream(proc.stdout)

        return proc.stdout, proc.stdin, tear_down

    def call(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(params, Mapping):
            return {"code": "request_invalid", "detail": "params must be an object"}
        if "command" in params or "transport" in params or "url" in params:
            return {
                "code": "mcp_client_refused",
                "reason": "unsafe_transport",
                "detail": "ad-hoc command, transport, or URL overrides are refused",
            }
        server_id = params.get("server_id")
        if type(server_id) is not str or not server_id:
            return {"code": "request_invalid", "detail": "server_id must be a non-empty string"}
        action = params.get("action", "call_tool")
        if action not in ("call_tool", "list_tools"):
            return {"code": "request_invalid", "detail": "action must be 'call_tool' or 'list_tools'"}

        with self._lock:
            target = self._servers.get(server_id)
        if target is None:
            return {
                "code": "mcp_client_refused",
                "reason": "server_not_allowlisted",
                "server_id": server_id,
            }

        tool_name = params.get("tool_name")
        arguments = params.get("arguments")
        if action == "call_tool":
            if type(tool_name) is not str or not tool_name:
                return {"code": "request_invalid", "detail": "tool_name is required for call_tool"}
            if target.allowed_tools is not None and tool_name not in target.allowed_tools:
                return {
                    "code": "mcp_client_refused",
                    "reason": "tool_not_allowlisted",
                    "server_id": server_id,
                    "tool_name": tool_name,
                }
            if arguments is None:
                arguments = {}
            elif type(arguments) is not dict:
                return {"code": "request_invalid", "detail": "arguments must be an object"}

        deadline_ms = params.get("deadline_ms", 5_000)
        if type(deadline_ms) is not int or not 50 <= deadline_ms <= 60_000:
            return {"code": "request_invalid", "detail": "deadline_ms must be an int in [50, 60000]"}
        deadline_s = min(deadline_ms / 1000.0, target.max_deadline_s)

        records: list[dict[str, Any]] = []
        instream = outstream = None
        tear_down: Callable[[], None] = lambda: None
        client: McpClient | None = None
        try:
            instream, outstream, tear_down = self._open_streams(target)
            client = McpClient(instream, outstream, on_record=records.append)
            client.open(deadline_s=deadline_s)
            if action == "list_tools":
                listed = client.list_tools(deadline_s=deadline_s)
                return {
                    "code": "ok",
                    "server_id": server_id,
                    "action": "list_tools",
                    "protocol_version": client.protocol_version,
                    "server_info": client.server_info,
                    "tools": list(listed),
                    "cut": listed.cut,
                    "reason": listed.reason,
                    "records": records,
                }
            assert type(tool_name) is str
            result = client.call_tool(tool_name, arguments, deadline_s=deadline_s)
            return {
                "code": "ok",
                "server_id": server_id,
                "action": "call_tool",
                "tool_name": tool_name,
                "protocol_version": client.protocol_version,
                "result": result,
                "records": records,
            }
        except McpServerError as exc:
            return {
                "code": "mcp_server_error",
                "server_id": server_id,
                "error": exc.error,
                "detail": exc.detail,
                "records": records,
            }
        except (McpClientError, McpSessionEnded) as exc:
            return {
                "code": "mcp_client_error",
                "server_id": server_id,
                "reason": exc.code,
                "detail": exc.detail or str(exc),
                "records": records,
            }
        except OSError as exc:
            return {
                "code": "mcp_client_error",
                "server_id": server_id,
                "reason": "transport_failed",
                "detail": f"{type(exc).__name__}: {exc}",
                "records": records,
            }
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:  # noqa: BLE001 - teardown stays non-throwing
                    pass
            _clean_stream(outstream)
            try:
                tear_down()
            except Exception:  # noqa: BLE001 - teardown stays non-throwing
                pass
            finally:
                _clean_stream(instream)


class ExtensionRuntime:
    """Composes Code-Mode, plugin MCP tools, and external MCP client bridge for live dispatch."""

    def __init__(
        self,
        *,
        codemode_executor: CodeModeExecutor | None = None,
        plugin_registry: PluginToolRegistry | None = None,
        mcp_bridge: ExternalMcpBridge | None = None,
    ) -> None:
        self.codemode = CodeModeExecutor() if codemode_executor is None else codemode_executor
        self.plugins = PluginToolRegistry() if plugin_registry is None else plugin_registry
        self.mcp_client = ExternalMcpBridge() if mcp_bridge is None else mcp_bridge

    def dispatch(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        payload: Mapping[str, Any] = {} if params is None else params
        if method == "ext.codemode.run":
            return self.codemode.run(payload)
        if method == "ext.plugin.call":
            return self.plugins.call(payload)
        if method == "ext.mcp.call":
            return self.mcp_client.call(payload)
        if method == "ext.tools.list":
            return {
                "code": "ok",
                "plugin_tools": self.plugins.export_descriptor_dicts(),
                "external_servers": self.mcp_client.list_servers(),
            }
        return {"code": "method_unknown", "method": str(method)}

    def close(self) -> None:
        self.codemode.close()
