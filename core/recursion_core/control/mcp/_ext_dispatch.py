"""Dispatch Control MCP extensions for ``extension_tools.py`` and ``control/mcp/hooks.py``.

``ExtensionRuntime`` routes requests to bounded Code-Mode cells, admitted plugin tools,
allowlisted MCP servers and opt-in host tools.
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
from typing import TYPE_CHECKING, Any, BinaryIO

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
from recursion_core.control.mcp._ext_recovery import bounded_text, exception_text, ext_errors, snapshot_json
from recursion_core.control.mcp.client import (
    CALL_DEADLINE_S, McpClient, McpClientError, McpServerError, McpSessionEnded,
)
from recursion_core.gui import codemode, codemode_bridge, codemode_worker, surface_ir
from recursion_core.plugin_host import polyglot_abi

if TYPE_CHECKING:
    from recursion_core.control.mcp._ext_surface_translator import SurfaceTranslator

__all__ = [
    "AllowlistedMcpServer", "CodeModeExecutor", "ComputerUseConfig", "ExtensionRuntime", "ExternalMcpBridge",
    "MAX_CONFIG_BYTES", "MCP_EXTENSIONS_FILE", "MCP_EXTENSIONS_SCHEMA",
    "PluginToolRegistry", "RegisteredPluginTool", "validate_server_target",
]

_MAX_CONFIG_SERVERS = 64
_CONFIG_TOP_KEYS = CONFIG_TOP_KEYS
_CONFIG_SERVER_KEYS = frozenset({"server_id", "transport", "command", "allowed_tools", "max_deadline_s", "env"})
_DANGEROUS_ENV_KEYS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH",
    "PYTHONSTARTUP", "PYTHONINSPECT",
})

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_SHELL_BINARIES = frozenset({  # without .exe: see _is_shell
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "cmd", "powershell", "pwsh",
})
_CHILD_ENV_ALLOW = frozenset({
    "PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP", "TMPDIR",
    "PATHEXT", "LANG", "LC_ALL", "TZ", "PYTHONPATH", "HOME", "USERPROFILE",
})


_MAX_CAPS_NESTING = 16
_CAPS_TOO_DEEP = "capabilities JSON array is nested too deeply"


def _capabilities_too_deep(raw: Any) -> bool:
    """Bound JSON nesting by counting openers. A grantable name contains no brackets."""

    if type(raw) is not str or len(raw) <= _MAX_CAPS_NESTING or not raw.lstrip().startswith("["):
        return False
    arrays = raw.count("[")
    return arrays > _MAX_CAPS_NESTING or arrays + raw.count("{") > _MAX_CAPS_NESTING


def _release_all(*steps: Any) -> None:
    """Run every callable release step, whatever an earlier one raises. An ``Exception`` is dropped; an exit
    or an interrupt goes on to the caller, but only once every later step has run."""

    raised: BaseException | None = None
    for step in steps:
        if callable(step):
            try:
                step()
            except Exception:  # noqa: BLE001 - teardown stays non-throwing
                pass
            except BaseException as exc:  # noqa: BLE001 - held until the rest is released
                raised = exc if raised is None else raised
    if raised is not None:
        raise raised


def _is_shell(exe: str) -> bool:
    """Whether ``exe`` names a shell. Windows drops trailing dots and spaces from a file name, so they do too."""

    return os.path.basename(exe).lower().rstrip(" .").removesuffix(".exe").rstrip(" .") in _SHELL_BINARIES


def _spawnable(text: Any) -> bool:
    """Whether ``text`` can be handed to a child process: an exact, NUL-free str every OS can encode."""

    if type(text) is not str or "\x00" in text:
        return False
    if text.isascii():
        return True
    try:
        text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return False
    return True


def _checked_env(raw: Any) -> dict[str, str] | None:
    """A private copy of a server's environment overrides; refuses loader and interpreter injection keys."""

    if raw is None:
        return None
    if type(raw) is not dict and not isinstance(raw, Mapping):
        raise ValueError("mcp_config_invalid: env must be an object of strings")
    env = dict(raw)
    for key, value in env.items():
        if not _spawnable(key) or not _spawnable(value) or not key or "=" in key:
            raise ValueError("mcp_config_invalid: env entries must be NUL-free strings, with no = in a name")
        if key.upper() in _DANGEROUS_ENV_KEYS:
            raise ValueError(f"unsafe_transport: env key {bounded_text(key, 64)!r} is refused")
    return env


def _checked_tools(raw: Any) -> frozenset[str] | None:
    """A private copy of a tool allowlist. A bare str is refused: ``in`` would match any part of it."""

    if raw is None:
        return None
    if isinstance(raw, (frozenset, set, list, tuple)):
        for name in raw:
            if type(name) is not str or not name:
                break
        else:
            return frozenset(raw)
    raise ValueError("mcp_config_invalid: allowed_tools must be a list of non-empty strings")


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
        self._authority = surface_ir.SurfaceAuthority(max_surfaces=32) if authority is None else authority
        self._bridge = codemode_bridge.WidgetBridge(self._authority)
        # NaN compares false with everything, so min() in run would drop the cap; bool("no") is True.
        if (not (type(max_worker_deadline_s) is int or type(max_worker_deadline_s) is float)
                or not 0 < max_worker_deadline_s <= 3600):
            raise ValueError("max_worker_deadline_s must be a number in (0, 3600]")
        if type(allow_worker) is not bool:
            raise ValueError("allow_worker must be a boolean")
        self._max_worker_deadline_s, self._allow_worker = float(max_worker_deadline_s), allow_worker
        self._host_tools: dict[str, Callable[[dict[str, Any]], Any]] = {}
        if host_tools:
            for name, handler in dict(host_tools).items():
                self.register_host_tool(name, handler)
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
        if type(params) is not dict and not isinstance(params, Mapping):
            return {"code": "request_invalid", "detail": "params must be an object"}
        source = params.get("source")
        if type(source) is not str or not source:
            return {"code": "request_invalid", "detail": "source must be a non-empty string"}
        inputs = params.get("inputs")
        if inputs is not None and type(inputs) is not dict:
            return {"code": "request_invalid", "detail": "inputs must be an object"}
        mode = params.get("mode", "inprocess")
        if type(mode) is not str or mode not in ("inprocess", "worker"):
            return {"code": "request_invalid", "detail": "mode must be 'inprocess' or 'worker'"}
        if mode == "worker" and not self._allow_worker:
            return {"code": "scope_refused", "reason": "codemode_refused", "refused": "WORKER_DISABLED",
                    "mode": mode, "errors": ext_errors("codemode_refused")}

        if _capabilities_too_deep(params.get("grants")):
            return {"code": "request_invalid", "detail": _CAPS_TOO_DEEP}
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
        deadline_s = deadline_ms / 1000.0
        if mode == "worker":
            deadline_s = min(deadline_s, self._max_worker_deadline_s)
        budget = codemode.CellBudget(max_steps=max_steps, max_payload_bytes=max_payload_bytes, deadline_s=deadline_s)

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

        if inputs is None:
            inputs = {}
        if mode == "worker":
            outcome = self._get_worker().run(source, inputs, grant=grant, budget=budget)
        else:
            with self._lock:
                tools = self._host_tools.copy()
            outcome = codemode.run_cell(source, inputs, grant=grant, tools=tools, budget=budget, spans=self._spans)

        if outcome.refused is not None:
            return {"code": "scope_refused", "reason": "codemode_refused", "refused": outcome.refused,
                    "mode": mode, "receipt": outcome.receipt, "errors": ext_errors("codemode_refused")}

        payload_text = outcome.payload.decode("ascii")
        parsed_result = json.loads(payload_text) if payload_text else None
        bridge_reply: dict[str, Any] | None = None
        if outcome.widget is not None and publish_widget:
            bridge_reply = self._bridge.publish(outcome.widget, run_id=run_id, human=human, expected_reuse=expected_reuse)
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
    if type(target.transport) is not str or target.transport not in ("pipe", "stdio"):
        raise ValueError(f"unsafe_transport: unsupported transport {bounded_text(target.transport, 64)!r}")
    _checked_tools(target.allowed_tools)
    _checked_env(target.env_overrides)
    deadline = target.max_deadline_s
    # NaN compares false with everything, so ``min`` in ``call`` would drop the cap: the range is asked as a
    # positive test, and before ``isfinite``, which overflows on an int past the float range.
    if (not (type(deadline) is int or type(deadline) is float)
            or not 0 < deadline <= CALL_DEADLINE_S or not math.isfinite(deadline)):
        raise ValueError(f"max_deadline_s must be in (0, {CALL_DEADLINE_S}]")
    if target.transport == "pipe":
        if not callable(target.stream_factory):
            raise ValueError("unsafe_transport: pipe transport requires a callable stream_factory")
    else:
        if type(target.command) is not tuple or not target.command:
            raise ValueError("unsafe_transport: stdio transport requires a non-empty command tuple")
        for part in target.command:
            if not _spawnable(part) or not part:
                raise ValueError("unsafe_transport: command arguments must be non-empty NUL-free strings")
        exe = target.command[0]
        if not os.path.isabs(exe):
            raise ValueError("unsafe_transport: stdio executable path must be absolute")
        if _is_shell(exe):
            raise ValueError("unsafe_transport: shell wrapper executables are refused")


def _protocol_error(server_id: str, reason: str, detail: str, records: list[dict[str, Any]]) -> dict[str, Any]:
    return {"code": "protocol_error", "server_id": server_id, "reason": reason, "detail": detail,
            "records": records.copy(), "errors": ext_errors("mcp_client_error")}


def _noop() -> None:
    pass


class ExternalMcpBridge:
    """Allowlisted external MCP client bridge backed by ``control.mcp.client.McpClient``."""

    def __init__(self, servers: Sequence[AllowlistedMcpServer] = ()) -> None:
        self._lock = threading.RLock()
        self._servers: dict[str, AllowlistedMcpServer] = {}
        for target in servers:
            self.register_server(target)

    def register_server(self, target: AllowlistedMcpServer) -> None:
        validate_server_target(target)
        # Private copies, checked again as taken: the caller may still hold the set and the mapping.
        target = replace(target, allowed_tools=_checked_tools(target.allowed_tools),
                         env_overrides=_checked_env(target.env_overrides))
        with self._lock:
            self._servers[target.server_id] = target

    def unregister_server(self, server_id: str) -> bool:
        with self._lock:
            return self._servers.pop(server_id, None) is not None

    def list_servers(self) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self._servers.values(), key=lambda item: item.server_id)
        return [{"server_id": item.server_id, "transport": item.transport,
                 "allowed_tools": None if item.allowed_tools is None else sorted(item.allowed_tools)}
                for item in items]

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
            if type(item) is not dict or not item.keys() <= _CONFIG_SERVER_KEYS:
                raise ValueError("mcp_config_invalid: invalid server entry fields")
            transport = item.get("transport", "stdio")
            if transport != "stdio":
                raise ValueError("unsafe_transport: config files allow only stdio transport")
            cmd = item.get("command")
            if type(cmd) is not list or not cmd or any(type(p) is not str for p in cmd):
                raise ValueError("mcp_config_invalid: command must be a non-empty list of strings")
            deadline = item.get("max_deadline_s", 15.0)
            if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
                raise ValueError("mcp_config_invalid: max_deadline_s must be a number")
            if not 0 < deadline <= CALL_DEADLINE_S:  # before float(), which overflows on a long int
                raise ValueError(f"max_deadline_s must be in (0, {CALL_DEADLINE_S}]")
            target = AllowlistedMcpServer(
                server_id=item.get("server_id", ""), transport="stdio", command=tuple(cmd),
                allowed_tools=_checked_tools(item.get("allowed_tools")),
                max_deadline_s=float(deadline),
                env_overrides=_checked_env(item.get("env")),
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
            return instream, outstream, None, (closer if callable(closer) else _noop)
        env = {k: v for k, v in os.environ.items() if k.upper() in _CHILD_ENV_ALLOW}
        if target.env_overrides:
            env.update(target.env_overrides)  # checked and copied when the server was registered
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
            _release_all(terminate_before_close, proc.stdin.close, proc.stdout.close)

        return proc.stdout, proc.stdin, terminate_before_close, tear_down

    def call(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if type(params) is not dict and not isinstance(params, Mapping):
            return {"code": "request_invalid", "detail": "params must be an object"}
        if "command" in params or "transport" in params or "url" in params:
            return {
                "code": "address_refused", "reason": "unsafe_transport",
                "detail": "ad-hoc command, transport, or URL overrides are refused",
                "errors": ext_errors("mcp_client_refused", "unsafe_transport"),
            }
        server_id = params.get("server_id")
        if type(server_id) is not str or not server_id:
            return {"code": "request_invalid", "detail": "server_id must be a non-empty string"}
        action = params.get("action", "call_tool")
        if type(action) is not str or action not in ("call_tool", "list_tools"):
            return {"code": "request_invalid", "detail": "action must be 'call_tool' or 'list_tools'"}

        with self._lock:
            target = self._servers.get(server_id)
        if target is None:
            return {
                "code": "address_refused", "reason": "server_not_allowlisted",
                "server_id": bounded_text(server_id, 128),
                "errors": ext_errors("mcp_client_refused", "server_not_allowlisted"),
            }

        tool_name = params.get("tool_name")
        arguments = params.get("arguments")
        if action == "call_tool":
            if type(tool_name) is not str or not tool_name:
                return {"code": "request_invalid", "detail": "tool_name is required for call_tool"}
            if target.allowed_tools is not None and tool_name not in target.allowed_tools:
                return {
                    "code": "address_refused", "reason": "tool_not_allowlisted",
                    "server_id": server_id, "tool_name": bounded_text(tool_name, 128),
                    "errors": ext_errors("mcp_client_refused", "tool_not_allowlisted"),
                }
            if arguments is None:
                arguments = {}
            elif type(arguments) is not dict:
                return {"code": "request_invalid", "detail": "arguments must be an object"}
            try:  # before a server is started for a request that could never be written to it
                arguments = snapshot_json(arguments)
            except (ValueError, RuntimeError) as exc:
                return {"code": "request_invalid", "detail": f"arguments {exc}"}

        deadline_ms = params.get("deadline_ms", 5_000)
        if type(deadline_ms) is not int or not 50 <= deadline_ms <= 60_000:
            return {"code": "request_invalid", "detail": "deadline_ms must be an int in [50, 60000]"}
        deadline_s = min(deadline_ms / 1000.0, target.max_deadline_s)
        return self._call_server(target, server_id, action, tool_name, arguments, deadline_s)

    def _call_server(
        self, target: AllowlistedMcpServer, server_id: str, action: str, tool_name: Any, arguments: Any, deadline_s: float,
    ) -> dict[str, Any]:
        hard_deadline = time.monotonic() + deadline_s
        records: list[dict[str, Any]] = []
        instream = outstream = None
        terminate_before_close: Callable[[], None] | None = None
        tear_down: Callable[[], None] | None = None
        teardown_lock = threading.Lock()
        client: McpClient | None = None
        deadline_lock = threading.Lock()
        finished = closing_out = False
        hard_timed_out = threading.Event()
        active_call: Any = None
        timer: threading.Timer | None = None

        def _tear_down_once() -> None:
            nonlocal tear_down
            with teardown_lock:
                if tear_down is None:
                    return
                closer, tear_down = tear_down, None
                _release_all(closer)

        def _timeout_reply() -> dict[str, Any]:
            hard_timed_out.set()  # the client's own timeout may beat the watchdog
            detail = f"external MCP call exceeded absolute deadline ({deadline_s:.3f}s)"
            return _protocol_error(server_id, "call_timeout", detail, records)

        def _deadline_reached(exc_code: str = "") -> bool:
            if hard_timed_out.is_set():
                return True
            now = time.monotonic()
            return now >= hard_deadline or (
                exc_code in ("mcp_call_timeout", "mcp_server_start_timeout") and hard_deadline - now <= 0.05)

        def _on_hard_deadline() -> None:
            with deadline_lock:
                callbacks = ()
                should_tear_down = not finished or closing_out
                if not finished:
                    hard_timed_out.set()
                    callbacks = (terminate_before_close, getattr(active_call, "abandon", None),
                                 getattr(client, "close", None))
            _release_all(*callbacks, _tear_down_once if target.transport == "pipe" and should_tear_down else None)

        def _commit_ok(reply: dict[str, Any]) -> dict[str, Any]:
            nonlocal finished
            with deadline_lock:
                if hard_timed_out.is_set() or time.monotonic() >= hard_deadline:
                    return _timeout_reply()
                finished = True
            reply["records"] = records.copy()  # the client's record thread may still append to its own list
            return reply

        def _peer_first() -> None:
            # A stalled writer owns the buffer lock. Release its peer first on timeout,
            # and keep the watchdog armed through normal EOF in case the writer stalls.
            nonlocal closing_out
            if target.transport == "pipe" and hard_timed_out.is_set():
                _tear_down_once()
            with deadline_lock:
                closing_out = True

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
                    "tools": list(listed), "cut": listed.cut, "reason": listed.reason,
                })
            assert type(tool_name) is str
            in_flight = client.begin_call(tool_name, arguments, deadline_s=rem)
            with deadline_lock:
                active_call = in_flight
                already_due = hard_timed_out.is_set()
            if already_due:
                in_flight.abandon()
                return _timeout_reply()
            result = in_flight.wait()
            return _commit_ok({
                "code": "ok", "server_id": server_id, "action": "call_tool", "tool_name": tool_name,
                "protocol_version": client.protocol_version, "result": result,
            })
        except McpServerError as exc:
            if _deadline_reached():
                return _timeout_reply()
            return {
                "code": "engine_error", "reason": "mcp_server_error", "server_id": server_id,
                "error": exc.error, "detail": exc.detail, "records": records.copy(),
                "errors": ext_errors("mcp_server_error"),
            }
        except (McpClientError, McpSessionEnded) as exc:
            if _deadline_reached(exc.code):
                return _timeout_reply()
            return _protocol_error(server_id, exc.code, exc.detail or str(exc), records)
        except Exception as exc:  # noqa: BLE001 - a stream factory may raise anything; the daemon is owed an answer
            if _deadline_reached():
                return _timeout_reply()
            return _protocol_error(server_id, "transport_failed", exception_text(exc), records)
        finally:
            with deadline_lock:
                finished = True
            _release_all(
                terminate_before_close, getattr(client, "close", None), _peer_first,
                getattr(outstream, "close", None), getattr(timer, "cancel", None), _tear_down_once,
                getattr(instream, "close", None),
            )


class ExtensionRuntime:
    """Composes Code-Mode, plugin MCP tools, and external MCP client bridge for live dispatch."""

    def __init__(
        self, *, codemode_executor: CodeModeExecutor | None = None,
        plugin_registry: PluginToolRegistry | None = None, mcp_bridge: ExternalMcpBridge | None = None,
        computer_use: ComputerUseBridge | None = None, advertise_host_tools: bool | None = None,
        surface_translator: SurfaceTranslator | None = None,
    ) -> None:
        self.codemode = CodeModeExecutor() if codemode_executor is None else codemode_executor
        self.plugins = PluginToolRegistry() if plugin_registry is None else plugin_registry
        self.mcp_client = ExternalMcpBridge() if mcp_bridge is None else mcp_bridge
        self.computer_use = ComputerUseBridge() if computer_use is None else computer_use
        self._advertise_host_tools = (computer_use is not None) if advertise_host_tools is None else bool(advertise_host_tools)
        self._host_persistence_status: Callable[[], dict[str, Any]] | None = None
        self._surface_lock = threading.Lock()
        self._surface_translator = surface_translator
        self._closed = False  # terminal; guarded by _surface_lock
        self._advertise_surface_tools: bool | None = None

    @property
    def surface_translator(self) -> SurfaceTranslator:
        """The dynamic-widget translator, built on first use. Its host and human methods are never dispatched."""

        with self._surface_lock:
            if self._surface_translator is None:
                from recursion_core.control.mcp._ext_surface_translator import SurfaceTranslator

                translator = SurfaceTranslator()
                if self._closed:
                    translator.stop()  # a first use after close() must not open a writable one
                self._surface_translator = translator
            return self._surface_translator

    @property
    def surface_tools_enabled(self) -> bool:
        if self._advertise_surface_tools is not None:
            return self._advertise_surface_tools
        return _parse_bool_flag(os.environ.get("RECURSION_MCP_SURFACE_TRANSLATOR"), default=False) is True

    def enable_surface_tools(self, enabled: bool = True) -> None: self._advertise_surface_tools = bool(enabled)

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

    def call_plugin(self, params: Mapping[str, Any]) -> dict[str, Any]:
        """Call one admitted plugin tool, refusing a capability list nested too deep for the registry to parse."""

        if type(params) is dict or isinstance(params, Mapping):
            if _capabilities_too_deep(params.get("requested_capabilities")):
                return {"code": "request_invalid", "detail": _CAPS_TOO_DEEP}
        return self.plugins.call(params)

    def dispatch(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        payload: Mapping[str, Any] = {} if params is None else params
        if type(method) is not str:  # a subclass could answer == for every method
            return {"code": "method_unknown", "method": bounded_text(method, 128)}
        if method == "ext.codemode.run":
            return self.codemode.run(payload)
        if method == "ext.plugin.call":
            return self.call_plugin(payload)
        if method == "ext.mcp.call":
            return self.mcp_client.call(payload)
        if method == "ext.computer_use":
            return self.computer_use.call(payload)
        if method == "ext.host.persistence":
            return dispatch_host_persistence(payload, status_provider=self._host_persistence_status)
        if method.startswith("ext.surface."):
            return self.surface_translator.call(method, payload)
        if method == "ext.tools.list":
            host_tools = ["recursion_ext_computer_use", "recursion_ext_host_persistence"] if self.host_tools_enabled else []
            hp = mcp_host_status_snapshot(None, self._host_persistence_status)
            surface = {"surface_tools": [f"recursion_surface_{verb}" for verb in ("inspect", "read", "patch", "pin_request")]}
            return {
                "code": "ok", "plugin_tools": self.plugins.export_descriptor_dicts(),
                "external_servers": self.mcp_client.list_servers(), "host_persistence": hp,
                "computer_use": self.computer_use.status(), "host_tools": host_tools,
                **(surface if self.surface_tools_enabled else {}),
            }
        return {"code": "method_unknown", "method": bounded_text(method, 128)}

    def close(self) -> None:
        with self._surface_lock:
            self._closed = True
            if self._surface_translator is not None:  # kept, so late requests meet the stopped one
                self._surface_translator.stop()
        self.codemode.close()
