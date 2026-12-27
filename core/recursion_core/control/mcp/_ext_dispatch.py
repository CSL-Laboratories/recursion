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
import math
import os
import re
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, BinaryIO

from recursion_core.control.mcp._ext_computer_use import (
    ComputerUseBridge, dispatch_host_persistence, mcp_host_status_snapshot,
)
from recursion_core.control.mcp._ext_host_config import (
    CONFIG_TOP_KEYS, MAX_CONFIG_BYTES, MCP_EXTENSIONS_FILE, MCP_EXTENSIONS_SCHEMA,
    ComputerUseConfig, computer_use_env_opt_in, load_extensions_doc, read_trusted_config_bytes,
)
from recursion_core.control.mcp._ext_plugins import (
    PluginToolRegistry, RegisteredPluginTool, parse_capabilities,
)
from recursion_core.control.mcp._ext_recovery import ext_errors
from recursion_core.control.mcp.client import (
    CALL_DEADLINE_S, McpClient, McpClientError, McpServerError, McpSessionEnded,
)
from recursion_core.gui import codemode, codemode_bridge, codemode_worker, surface_ir
from recursion_core.control_transport.framing import MAX_FRAME_BYTES
from recursion_core.plugin_host import polyglot_abi

__all__ = [
    "AllowlistedMcpServer", "CodeModeExecutor", "ComputerUseConfig", "ExtensionRuntime", "ExternalMcpBridge",
    "MAX_CONFIG_BYTES", "MCP_EXTENSIONS_FILE", "MCP_EXTENSIONS_SCHEMA",
    "PluginToolRegistry", "RegisteredPluginTool", "validate_server_target",
]

_MAX_CONFIG_SERVERS = 64
_CONFIG_TOP_KEYS = CONFIG_TOP_KEYS
_CONFIG_SERVER_KEYS = frozenset({"server_id", "transport", "command", "allowed_tools", "max_deadline_s", "env"})
_DANGEROUS_ENV_KEYS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "PYTHONSTARTUP", "PYTHONINSPECT",
})

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_SHELL_BINARIES = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
})
_CHILD_ENV_ALLOW = frozenset({
    "PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP", "TMPDIR",
    "PATHEXT", "LANG", "LC_ALL", "TZ", "PYTHONPATH", "HOME", "USERPROFILE",
})


def _identifier(value: object, limit: int = 128) -> bool:
    return type(value) is str and 0 < len(value) <= limit and value.isprintable() and bool(value.strip())


def _snapshot(params: Any) -> dict[str, Any] | None:
    """Copy bounded JSON before dispatch. Charge every visit, including repeated containers."""
    if not isinstance(params, Mapping) or len(params) > MAX_FRAME_BYTES // 4:
        return None
    remaining = MAX_FRAME_BYTES

    def visit(value: Any, depth: int) -> Any:
        nonlocal remaining
        if depth > 64 or remaining < 1:
            raise ValueError
        kind = type(value)
        if kind is str:
            if len(value) > remaining:
                raise ValueError
            remaining -= len(value.encode("utf-8")) + 2
            if not value.isprintable() or '"' in value or "\\" in value:
                remaining -= sum(5 if ord(c) < 32 and c not in "\b\f\n\r\t" else 1
                                 for c in value if c in '"\\' or ord(c) < 32)
        elif kind in (dict, list, tuple):
            if len(value) > remaining:
                raise ValueError
            remaining -= max(1, len(value)) + 1
            if kind is dict:
                remaining -= len(value)
                out = {}
                for key, item in value.items():
                    if type(key) is not str:
                        raise ValueError
                    out[visit(key, depth + 1)] = visit(item, depth + 1)
                return out
            return [visit(item, depth + 1) for item in value]
        elif value is None or kind is bool:
            remaining -= 5 if value is False else 4
        elif (kind is int and value.bit_length() <= 14300) or (kind is float and math.isfinite(value)):
            remaining -= len(str(value))
        else:
            raise ValueError
        return value

    try:
        data = visit(params if type(params) is dict else dict(params), 0)
    except (KeyError, TypeError, ValueError, RuntimeError):
        return None
    for key in ("action", "service_action", "plugin_id", "tool_name", "mcp_name", "approval_id",
                "run_id", "connection", "human"):
        if key in data and not _identifier(data[key]):
            return None
    for key in ("grants", "requested_capabilities"):
        raw = data.get(key)
        if type(raw) is str and (len(raw) > 4096 or re.match(r"\s*\[\s*\[", raw)):
            return None
    return data if remaining >= 0 else None


def _invalid() -> dict[str, Any]:
    return {"code": "request_invalid", "detail": "expected a bounded JSON object with valid identifiers",
            "errors": ext_errors("request_invalid")}


def _check_binding(data: dict[str, Any]) -> dict[str, Any] | None:
    effect = data.get("effect")
    if effect is None:
        return None
    if type(effect) is not dict:
        return _invalid()
    for key in ("run_id", "connection", "plugin_id"):
        if key in effect and not _identifier(effect[key]):
            return _invalid()
        if key in data and data[key] != effect.get(key):
            reason = "effect_plugin_mismatch" if key == "plugin_id" else "effect_context_mismatch"
            return {"code": "scope_refused", "reason": reason, "errors": ext_errors(reason)}
    payload = effect.get("payload")
    if type(payload) is dict and "arguments_sha256" in payload:
        digest = payload["arguments_sha256"]
        if type(digest) is not str or not re.fullmatch("[0-9a-f]{64}", digest):
            return {"code": "scope_refused", "reason": "effect_arguments_mismatch",
                    "errors": ext_errors("effect_arguments_mismatch")}
    if "amount_minor" in effect and type(effect["amount_minor"]) is not int:
        return _invalid()
    return None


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
        if type(max_worker_deadline_s) not in (float, int) or not 0 < max_worker_deadline_s <= threading.TIMEOUT_MAX:
            raise ValueError("invalid worker deadline")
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
        if not _identifier(name) or not callable(handler):
            raise ValueError("host tool requires a non-empty name and callable handler")
        if polyglot_abi.is_reserved(name):
            raise polyglot_abi.Refused("host_only", f"{name} is reserved")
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
        params = _snapshot(params)
        if params is None:
            return _invalid()
        source = params.get("source")
        if type(source) is not str or not source or len(source) > codemode.MAX_SOURCE_CHARS:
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
            return {"code": "scope_refused", "reason": "codemode_refused", "refused": "WORKER_DISABLED",
                    "mode": mode, "errors": ext_errors("codemode_refused")}

        caps, cap_err = parse_capabilities(params.get("grants"))
        if cap_err is not None or caps is None:
            return {"code": "request_invalid", "detail": cap_err or "invalid grants"}
        try:
            grant = polyglot_abi.HostGrant(capabilities=caps)
        except polyglot_abi.Refused as exc:
            return {"code": "scope_refused", "reason": "codemode_refused", "refused": exc.code,
                    "detail": exc.detail, "mode": mode, "errors": ext_errors("codemode_refused")}
        grant_problem = codemode.check_grant(grant)
        if grant_problem is not None:
            return {"code": "scope_refused", "reason": "codemode_refused", "refused": grant_problem,
                    "mode": mode, "errors": ext_errors("codemode_refused")}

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
        if type(expected_reuse) is not int or not 1 <= expected_reuse <= 1000:
            return {"code": "request_invalid", "detail": "expected_reuse must be an int in [1, 1000]"}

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
            return {"code": "scope_refused", "reason": "codemode_refused", "refused": outcome.refused,
                    "mode": mode, "receipt": outcome.receipt, "errors": ext_errors("codemode_refused")}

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
            "code": "ok", "mode": mode, "result": parsed_result,
            "payload_sha256": outcome.payload_sha256, "receipt": outcome.receipt,
            "widget": outcome.widget, "widget_bridge": bridge_reply,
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
    if type(target.max_deadline_s) not in (int, float) or not 0 < target.max_deadline_s <= CALL_DEADLINE_S:
        raise ValueError(f"max_deadline_s must be in (0, {CALL_DEADLINE_S}]")
    if target.allowed_tools is not None and (not isinstance(target.allowed_tools, frozenset)
                                              or not all(_identifier(t) for t in target.allowed_tools)):
        raise ValueError("invalid allowed_tools")
    if target.env_overrides is not None and (not isinstance(target.env_overrides, Mapping) or any(
        not _identifier(k, 32767) or "=" in k or k.upper() in _DANGEROUS_ENV_KEYS
        or type(v) is not str or "\0" in v for k, v in target.env_overrides.items()
    )):
        raise ValueError("unsafe_transport: invalid environment")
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
        if isinstance(target, AllowlistedMcpServer) and isinstance(target.env_overrides, Mapping):
            target = replace(target, env_overrides=dict(target.env_overrides))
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

    @staticmethod
    def _read_trusted_config_bytes(path: str) -> bytes:
        return read_trusted_config_bytes(path, max_bytes=MAX_CONFIG_BYTES)

    def _stage_config_with_host(self, path: str | os.PathLike[str]) -> tuple[list[AllowlistedMcpServer], ComputerUseConfig | None]:
        """Validate owner-only ``mcp-extensions.json`` into staged servers + optional host config without mutating."""

        entries, cu_cfg = load_extensions_doc(path, max_bytes=MAX_CONFIG_BYTES)
        if len(entries) > _MAX_CONFIG_SERVERS:
            raise ValueError(f"mcp_config_invalid: servers must have at most {_MAX_CONFIG_SERVERS} entries")
        staged: list[AllowlistedMcpServer] = []
        seen_ids: set[str] = set()
        for item in entries:
            if type(item) is not dict or set(item) - _CONFIG_SERVER_KEYS:
                raise ValueError("mcp_config_invalid: invalid server entry fields")
            transport = item.get("transport", "stdio")
            if transport != "stdio":
                raise ValueError("unsafe_transport: config files allow only stdio transport")
            cmd = item.get("command")
            if type(cmd) is not list or not cmd or any(type(p) is not str for p in cmd):
                raise ValueError("mcp_config_invalid: command must be a non-empty list of strings")
            allowed_raw = item.get("allowed_tools")
            if allowed_raw is None:
                allowed_tools = None
            elif type(allowed_raw) is list and all(type(t) is str and t for t in allowed_raw):
                allowed_tools = frozenset(allowed_raw)
            else:
                raise ValueError("mcp_config_invalid: allowed_tools must be a list of non-empty strings")
            deadline = item.get("max_deadline_s", 15.0)
            if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
                raise ValueError("mcp_config_invalid: max_deadline_s must be a number")
            env_raw = item.get("env")
            env_overrides: dict[str, str] | None = None
            if env_raw is not None:
                if type(env_raw) is not dict:
                    raise ValueError("mcp_config_invalid: env must be an object of strings")
                env_overrides = {}
                env_overrides.update(env_raw)
            target = AllowlistedMcpServer(
                server_id=item.get("server_id", ""),
                transport="stdio",
                command=tuple(cmd),
                allowed_tools=allowed_tools,
                max_deadline_s=deadline,
                env_overrides=env_overrides,
            )
            validate_server_target(target)
            if target.server_id in seen_ids:
                raise ValueError(f"mcp_config_invalid: duplicate server_id {target.server_id!r}")
            seen_ids.add(target.server_id)
            staged.append(target)
        return staged, cu_cfg

    def _commit_staged_servers(self, staged: Sequence[AllowlistedMcpServer]) -> int:
        with self._lock:
            for target in staged:
                self._servers[target.server_id] = target
        return len(staged)

    def load_config(self, path: str | os.PathLike[str]) -> int:
        """Load and validate allowlisted stdio MCP servers from an owner-only JSON config file."""

        staged, _cu_cfg = self._stage_config_with_host(path)
        return self._commit_staged_servers(staged)

    def _open_streams(
        self,
        target: AllowlistedMcpServer,
    ) -> tuple[BinaryIO, BinaryIO, Callable[[], None] | None, Callable[[], None]]:
        if target.transport == "pipe":
            assert target.stream_factory is not None
            instream, outstream, closer = target.stream_factory()
            return instream, outstream, None, (closer if callable(closer) else (lambda: None))
        env = {k: v for k, v in os.environ.items() if k.upper() in _CHILD_ENV_ALLOW}
        if target.env_overrides:
            env.update(target.env_overrides)
        proc = subprocess.Popen(
            list(target.command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=env, shell=False,
        )
        assert proc.stdin is not None and proc.stdout is not None

        proc_lock = threading.Lock()

        def terminate_before_close() -> None:
            with proc_lock:
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass

        def tear_down() -> None:
            terminate_before_close()
            _clean_stream(proc.stdin)
            _clean_stream(proc.stdout)

        return proc.stdout, proc.stdin, terminate_before_close, tear_down

    def call(self, params: Mapping[str, Any]) -> dict[str, Any]:
        params = _snapshot(params)
        if params is None:
            return _invalid()
        if "command" in params or "transport" in params or "url" in params:
            return {
                "code": "address_refused", "reason": "unsafe_transport",
                "detail": "ad-hoc command, transport, or URL overrides are refused",
                "errors": ext_errors("mcp_client_refused", "unsafe_transport"),
            }
        server_id = params.get("server_id")
        if type(server_id) is not str or not _ID_RE.fullmatch(server_id):
            return {"code": "request_invalid", "detail": "server_id must be a non-empty string"}
        action = params.get("action", "call_tool")
        if action not in ("call_tool", "list_tools"):
            return {"code": "request_invalid", "detail": "action must be 'call_tool' or 'list_tools'"}

        with self._lock:
            target = self._servers.get(server_id)
        if target is None:
            return {
                "code": "address_refused", "reason": "server_not_allowlisted",
                "server_id": server_id, "errors": ext_errors("mcp_client_refused", "server_not_allowlisted"),
            }

        tool_name = params.get("tool_name")
        arguments = params.get("arguments")
        if action == "call_tool":
            if type(tool_name) is not str or not tool_name:
                return {"code": "request_invalid", "detail": "tool_name is required for call_tool"}
            if target.allowed_tools is not None and tool_name not in target.allowed_tools:
                return {
                    "code": "address_refused", "reason": "tool_not_allowlisted",
                    "server_id": server_id, "tool_name": tool_name,
                    "errors": ext_errors("mcp_client_refused", "tool_not_allowlisted"),
                }
            if arguments is None:
                arguments = {}
            elif type(arguments) is not dict:
                return {"code": "request_invalid", "detail": "arguments must be an object"}

        deadline_ms = params.get("deadline_ms", 5_000)
        if type(deadline_ms) is not int or not 50 <= deadline_ms <= 60_000:
            return {"code": "request_invalid", "detail": "deadline_ms must be an int in [50, 60000]"}
        deadline_s = min(deadline_ms / 1000.0, target.max_deadline_s)
        hard_deadline = time.monotonic() + deadline_s

        records: list[dict[str, Any]] = []
        instream = outstream = None
        terminate_before_close: Callable[[], None] | None = None
        tear_down: Callable[[], None] | None = None
        teardown_lock = threading.Lock()
        client: McpClient | None = None
        deadline_lock = threading.Lock()
        finished = False
        closing_out = False
        hard_timed_out = threading.Event()
        active_call: list[Any] = []
        timer: threading.Timer | None = None

        def _tear_down_once() -> None:
            nonlocal tear_down
            with teardown_lock:
                if tear_down is None:
                    return
                closer, tear_down = tear_down, None
                try:
                    closer()
                except Exception:  # noqa: BLE001 - teardown stays non-throwing
                    pass

        def _timeout_reply() -> dict[str, Any]:
            hard_timed_out.set()  # the client's own timeout may beat the watchdog
            return {
                "code": "protocol_error", "server_id": server_id, "reason": "call_timeout",
                "detail": f"external MCP call exceeded absolute deadline ({deadline_s:.3f}s)",
                "records": list(records), "errors": ext_errors("call_timeout"),
            }

        def _deadline_reached(exc_code: str = "") -> bool:
            if hard_timed_out.is_set():
                return True
            now = time.monotonic()
            if now >= hard_deadline:
                return True
            return exc_code in ("mcp_call_timeout", "mcp_server_start_timeout") and (hard_deadline - now) <= 0.05

        def _on_hard_deadline() -> None:
            with deadline_lock:
                callbacks = ()
                should_tear_down = False
                if not finished:
                    should_tear_down = True
                    hard_timed_out.set()
                    in_flight = active_call[0] if active_call else None
                    callbacks = (terminate_before_close, getattr(in_flight, "abandon", None), getattr(client, "close", None))
                elif closing_out:
                    should_tear_down = True
            for fn in callbacks:
                if callable(fn):
                    try:
                        fn()
                    except Exception:  # noqa: BLE001 - watchdog stays non-throwing
                        pass
            if target.transport == "pipe" and should_tear_down:
                _tear_down_once()

        def _commit_ok(reply: dict[str, Any]) -> dict[str, Any]:
            nonlocal finished
            with deadline_lock:
                if hard_timed_out.is_set() or time.monotonic() >= hard_deadline:
                    return _timeout_reply()
                finished = True
            return reply

        try:
            instream, outstream, terminate_before_close, tear_down = self._open_streams(target)
            client = McpClient(instream, outstream, on_record=records.append)
            rem = hard_deadline - time.monotonic()
            if rem <= 0:
                return _timeout_reply()
            timer = threading.Timer(rem, _on_hard_deadline)
            timer.daemon = True
            timer.start()
            client.open(deadline_s=rem)
            rem = hard_deadline - time.monotonic()
            if rem <= 0 or hard_timed_out.is_set():
                return _timeout_reply()
            if action == "list_tools":
                listed = client.list_tools(deadline_s=rem)
                return _commit_ok({
                    "code": "ok", "server_id": server_id, "action": "list_tools",
                    "protocol_version": client.protocol_version, "server_info": client.server_info,
                    "tools": list(listed), "cut": listed.cut, "reason": listed.reason, "records": records,
                })
            assert type(tool_name) is str
            in_flight = client.begin_call(tool_name, arguments, deadline_s=rem)
            with deadline_lock:
                active_call.append(in_flight)
                already_due = hard_timed_out.is_set()
            if already_due:
                in_flight.abandon()
                return _timeout_reply()
            result = in_flight.wait()
            return _commit_ok({
                "code": "ok", "server_id": server_id, "action": "call_tool", "tool_name": tool_name,
                "protocol_version": client.protocol_version, "result": result, "records": records,
            })
        except McpServerError as exc:
            if _deadline_reached():
                return _timeout_reply()
            return {
                "code": "engine_error", "reason": "mcp_server_error", "server_id": server_id,
                "error": exc.error, "detail": exc.detail, "records": list(records),
                "errors": ext_errors("mcp_server_error"),
            }
        except (McpClientError, McpSessionEnded) as exc:
            if _deadline_reached(exc.code):
                return _timeout_reply()
            return {
                "code": "protocol_error", "server_id": server_id, "reason": exc.code,
                "detail": exc.detail or str(exc), "records": list(records),
                "errors": ext_errors("mcp_client_error", exc.code),
            }
        except (OSError, ValueError, TypeError, KeyError, OverflowError) as exc:
            if _deadline_reached():
                return _timeout_reply()
            return {
                "code": "protocol_error", "server_id": server_id, "reason": "transport_failed",
                "detail": f"{type(exc).__name__}: {exc}", "records": list(records),
                "errors": ext_errors("transport_failed"),
            }
        finally:
            with deadline_lock:
                finished = True
            for fn in (terminate_before_close, getattr(client, "close", None)):
                if callable(fn):
                    try:
                        fn()
                    except Exception:  # noqa: BLE001 - teardown stays non-throwing
                        pass
            # A stalled writer owns the buffer lock. Release its peer first on timeout,
            # and keep the watchdog armed through normal EOF in case the writer stalls.
            if target.transport == "pipe" and hard_timed_out.is_set():
                _tear_down_once()
            with deadline_lock:
                closing_out = True
            _clean_stream(outstream)
            if timer is not None:
                timer.cancel()
            _tear_down_once()
            _clean_stream(instream)


class ExtensionRuntime:
    """Composes Code-Mode, plugin MCP tools, and external MCP client bridge for live dispatch."""

    def __init__(
        self, *, codemode_executor: CodeModeExecutor | None = None,
        plugin_registry: PluginToolRegistry | None = None, mcp_bridge: ExternalMcpBridge | None = None,
        computer_use: ComputerUseBridge | None = None, advertise_host_tools: bool | None = None,
    ) -> None:
        self.codemode = CodeModeExecutor() if codemode_executor is None else codemode_executor
        self.plugins = PluginToolRegistry() if plugin_registry is None else plugin_registry
        self.mcp_client = ExternalMcpBridge() if mcp_bridge is None else mcp_bridge
        self.computer_use = ComputerUseBridge() if computer_use is None else computer_use
        self._advertise_host_tools = (computer_use is not None) if advertise_host_tools is None else bool(advertise_host_tools)
        self._host_persistence_status: Callable[[], dict[str, Any]] | None = None

    def bind_host_persistence(self, status_provider: Callable[[], dict[str, Any]] | None) -> None:
        self._host_persistence_status = status_provider if callable(status_provider) else None
        self.computer_use.bind_host_persistence(self._host_persistence_status)

    @property
    def host_tools_enabled(self) -> bool: return self._advertise_host_tools or self.computer_use.is_configured

    def enable_host_tools(self, enabled: bool = True) -> None: self._advertise_host_tools = bool(enabled)

    def load_config(self, path: str | os.PathLike[str]) -> tuple[int, ComputerUseConfig | None]:
        """Atomically load owner-only ``mcp-extensions.json`` servers and optional ``computer_use`` config."""

        staged, cu_cfg = self.mcp_client._stage_config_with_host(path)
        if cu_cfg is not None:
            enabled = self.computer_use.apply_production_config(cu_cfg)
            self.enable_host_tools(enabled)
        return self.mcp_client._commit_staged_servers(staged), cu_cfg

    def apply_host_env(self, environ: Mapping[str, str] | None = None) -> bool:
        """Apply explicit environment opt-in for host tools when no config file set ``computer_use``."""

        cfg = computer_use_env_opt_in(environ)
        if cfg is None:
            return False
        enabled = self.computer_use.apply_production_config(cfg)
        self.enable_host_tools(enabled)
        return enabled

    def bind_control(self, control: Any) -> None:
        """Bind daemon ``PluginHost`` and control security guards without enabling host tools."""

        if control is None:
            return
        self.plugins.bind_plugin_host(getattr(control, "plugins", None))
        self.computer_use.bind_control(control)
        if self._host_persistence_status is None:
            ctrl_hp = getattr(control, "host_persistence_status", None)
            if callable(ctrl_hp):
                self.bind_host_persistence(ctrl_hp)

    def dispatch(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if not _identifier(method):
            return _invalid()
        payload: Mapping[str, Any] = {} if params is None else params
        if method == "ext.codemode.run":
            return self.codemode.run(payload)
        if method == "ext.mcp.call":
            return self.mcp_client.call(payload)
        payload = _snapshot(payload)
        if payload is None:
            return _invalid()
        if method in ("ext.plugin.call", "ext.computer_use"):
            denial = _check_binding(payload)
            if denial is not None:
                return denial
            return (self.plugins if method == "ext.plugin.call" else self.computer_use).call(payload)
        if method == "ext.host.persistence":
            if "uid" in payload and (type(payload["uid"]) is not int or payload["uid"] < 0):
                return _invalid()
            return dispatch_host_persistence(payload, status_provider=self._host_persistence_status)
        if method == "ext.tools.list":
            host_tools = ["recursion_ext_computer_use", "recursion_ext_host_persistence"] if self.host_tools_enabled else []
            hp = mcp_host_status_snapshot(None, self._host_persistence_status)
            return {
                "code": "ok", "plugin_tools": self.plugins.export_descriptor_dicts(),
                "external_servers": self.mcp_client.list_servers(), "host_persistence": hp,
                "computer_use": self.computer_use.status(), "host_tools": host_tools,
            }
        return {"code": "method_unknown", "method": str(method)}

    def close(self) -> None:
        self.codemode.close()
