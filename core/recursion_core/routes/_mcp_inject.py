"""Opt-in, fail-closed Recursion MCP server auto-injection for launched engines.

Build a secret-free server spec and owner-only ephemeral config via ``routes._mcp_fs``,
or bind the in-process tool bridge for ``recursion_loop``. See ``_ENGINE_INJECTION_MODES``
for each engine's carrier.
"""

from __future__ import annotations

from collections import UserString
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import json
from operator import call
import os
import re
import sys
import threading
from types import MappingProxyType
from typing import Any
import weakref

from recursion_core.routes import contract as c
from recursion_core.routes._mcp_options import (
    MAX_SOCKET_PATH_LEN, McpInjectionError, ReadOnlyEnv, _has_bad_chars, bad_windows_parts, is_windows_unc,
    loads_unique, reduce_by_fields, validate_socket_path,
)

_FS_NAMES = frozenset((
    "check_gemini_system_settings_absent", "check_grok_home_absent", "cleanup_ephemeral_paths",
    "read_verified_ephemeral_json", "render_grok_mcp_toml", "validate_ephemeral_grok_home",
    "write_ephemeral_bundle", "write_ephemeral_config",
))


def __dir__():
    return sorted(set(globals()) | _FS_NAMES | {"tempfile"})


def __getattr__(name):
    if name == "tempfile":
        import tempfile as value
    elif name in _FS_NAMES:
        from recursion_core.routes import _mcp_fs
        value = getattr(_mcp_fs, name)
    else:
        raise AttributeError(name)
    return globals().setdefault(name, value)


__all__ = [
    "DirectLoopMcpBridge", "ENV_CONTROL_SOCKET", "ENV_GEMINI_SETTINGS", "ENV_GROK_HOME",
    "ENV_MCP_COMMAND", "ENV_MCP_CONFIG", "ENV_MCP_EXTENSIONS", "ENV_MCP_LINEAGE_FILE", "ENV_OPENCODE_CONFIG",
    "EphemeralMcpConfig", "MAX_ENV_VALUE_LEN", "MAX_SOCKET_PATH_LEN", "MCP_ENV_KEYS",
    "MCP_MODULE", "MCP_SERVER_NAME", "McpInjectionError", "McpLaunchRequest", "McpServerSpec",
    "SUPPORTED_ENGINES", "apply_claude_mcp_argv", "apply_codex_mcp_argv",
    "build_direct_loop_mcp_bridge", "build_mcp_server_spec", "injection_mode_for",
    "prepare_engine_mcp", "resolve_direct_loop_mcp", "resolve_mcp_request", "sanitize_mcp_env",
    "validate_ephemeral_gemini_settings", "validate_ephemeral_grok_home",
    "validate_ephemeral_mcp_config_path", "validate_ephemeral_opencode_config",
    "validate_guarded_mcp_env", "validate_python_executable", "validate_socket_path",
]

ENV_CONTROL_SOCKET = "RECURSION_CONTROL_SOCKET"
ENV_MCP_CONFIG = "RECURSION_MCP_CONFIG"
ENV_MCP_COMMAND = "RECURSION_MCP_COMMAND"
ENV_MCP_EXTENSIONS = "RECURSION_MCP_EXTENSIONS"
ENV_MCP_LINEAGE_FILE = "RECURSION_MCP_LINEAGE_FILE"
ENV_OPENCODE_CONFIG = "OPENCODE_CONFIG"
ENV_GEMINI_SETTINGS = "GEMINI_CLI_SYSTEM_SETTINGS_PATH"
ENV_GROK_HOME = "GROK_HOME"
_GROK_ENGINES = frozenset({"grok", "grok_build"})
MCP_ENV_KEYS = (ENV_CONTROL_SOCKET, ENV_MCP_CONFIG, ENV_MCP_COMMAND, ENV_MCP_EXTENSIONS)

MCP_SERVER_NAME = "recursion"
MCP_MODULE = "recursion_core.control.mcp"
MAX_ENV_VALUE_LEN = 4096

SUPPORTED_ENGINES = frozenset({
    "claude_code", "codex", "opencode", "antigravity", "cursor", "pi",
    "hermes", "grok", "grok_build", "gemini_cli", "devin", "recursion_loop",
})
_ENGINE_INJECTION_MODES = MappingProxyType({
    "claude_code": "argv_config_file", "codex": "argv_toml_override",
    "opencode": "native_config_env", "gemini_cli": "native_config_env",
    "grok": "native_config_env", "grok_build": "native_config_env",
    "recursion_loop": "inprocess_tool_bridge",
    "antigravity": "structured_env", "cursor": "structured_env", "pi": "structured_env",
    "hermes": "structured_env", "devin": "structured_env",
})

_SAFE_ENV_KEY = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_SAFE_ENGINE_TOKEN = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
_EPHEMERAL_DIR_NAME = re.compile(r"^recursion-mcp-[0-9a-f]{24}$")
_SERVER_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SERVER_ENV_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|AUTH|CREDENTIAL|COOKIE|"
    r"BEARER|PRIVATE|SIGNING|CERT|SESSION|PAT|APIKEY|OAUTH)(?:$|_)",
    re.IGNORECASE,
)
_BLOCKED_LOADER_PREFIXES = ("PYTHON", "LD_", "DYLD_", "NODE_", "SSL_", "CURL_", "HTTP_", "HTTPS_")
_BLOCKED_EXACT_KEYS = frozenset({"PATH", "IFS", "ENV", "BASH_ENV", "SHELLOPTS", "PS4", "CDPATH"})
_RESERVED_MCP_ENV_KEYS = frozenset({
    ENV_CONTROL_SOCKET, ENV_MCP_CONFIG, ENV_MCP_COMMAND, ENV_MCP_EXTENSIONS,
    ENV_MCP_LINEAGE_FILE, ENV_OPENCODE_CONFIG, ENV_GEMINI_SETTINGS, ENV_GROK_HOME, "GROK_CONFIG",
    "GROK_CONFIG_PATH", "RECURSION_MCP_HOST_TOOLS", "RECURSION_MCP_EXTENSIONS_CONFIG",
})
_ALLOWED_STATIC_ENV_KEYS = frozenset({
    "RECURSION_RUN_ID", "RECURSION_TENANT", "RECURSION_ENGINE",
    "LANG", "LC_ALL", "LC_CTYPE", "TZ", "NO_COLOR",
})


def injection_mode_for(engine: str) -> str:
    """Return the active MCP carrier mode for ``engine``."""
    return _ENGINE_INJECTION_MODES.get(engine, "structured_env")


@dataclass(frozen=True, slots=True)
class McpLaunchRequest:
    """Validated MCP injection parameters resolved from a route request and parent env."""

    socket_path: str
    config_dir: str | None = None
    python_executable: str | None = None
    extensions_enabled: bool = True
    extra_env: Mapping[str, str] = field(default_factory=dict)
    caller_grant: str | None = field(default=None, repr=False)
    __reduce__ = reduce_by_fields

    def __post_init__(self) -> None:
        object.__setattr__(self, "extra_env", ReadOnlyEnv(self.extra_env))


@dataclass(frozen=True, slots=True)
class McpServerSpec:
    """Immutable launch specification for the Recursion Control MCP stdio server."""

    name: str
    command: str
    args: tuple[str, ...]
    env: Mapping[str, str]
    socket_path: str
    lineage_file: str | None = None
    __reduce__ = reduce_by_fields

    def __post_init__(self) -> None:
        """Hold its own exact copies: the carriers write these fields into argv, JSON and TOML as they are."""
        args = _argv_list(self.args)
        if (any(type(text) is not str for text in (self.name, self.command, *args))
                or not _SERVER_NAME.fullmatch(self.name)):
            raise McpInjectionError("mcp_command_invalid")
        env = dict(self.env)
        for key, value in env.items():
            if type(key) is not str or not _SERVER_ENV_KEY.fullmatch(key):
                raise McpInjectionError("mcp_env_key_invalid")
            _validate_env_value(value, label="mcp_env_value_invalid")
        object.__setattr__(self, "args", tuple(args))
        object.__setattr__(self, "env", ReadOnlyEnv(env))

    def to_claude_config(self) -> dict[str, Any]:
        return {"mcpServers": {self.name: {"command": self.command, "args": list(self.args), "env": dict(self.env)}}}

    def to_opencode_config(self) -> dict[str, Any]:
        return {
            "mcp": {
                self.name: {
                    "type": "local", "command": [self.command, *self.args],
                    "environment": dict(self.env), "enabled": True,
                }
            }
        }

    def to_generic_config(self) -> dict[str, Any]:
        return self.to_claude_config()

    def config_for_engine(self, engine: str) -> dict[str, Any]:
        return self.to_opencode_config() if engine == "opencode" else self.to_claude_config()

    def command_json(self) -> str:
        return json.dumps({"command": self.command, "args": list(self.args)},
                          separators=(",", ":"), sort_keys=True, ensure_ascii=True)


def validate_python_executable(executable: object) -> str:
    """Validate an absolute Python interpreter path used to launch ``recursion_core.control.mcp``."""
    if type(executable) is not str or not executable:
        raise McpInjectionError("mcp_python_invalid")
    if len(executable) > MAX_SOCKET_PATH_LEN or _has_bad_chars(executable) or executable.startswith("-"):
        raise McpInjectionError("mcp_python_invalid")
    if executable.startswith("/"):
        parts = [p for p in executable.split("/") if p]
        if (not parts or executable.endswith("/") or "\\" in executable or any(p == ".." for p in parts)
                or is_windows_unc(executable)):
            raise McpInjectionError("mcp_python_invalid")
        return executable
    body = executable[4:] if executable.startswith("\\\\?\\") else executable
    if len(body) >= 3 and body[0].isascii() and body[0].isalpha() and body[1] == ":" and body[2] in ("\\", "/"):
        if body.endswith(("\\", "/")):
            raise McpInjectionError("mcp_python_invalid")
        parts = [p for p in body[3:].replace("/", "\\").split("\\") if p]
        if not parts or bad_windows_parts(parts):
            raise McpInjectionError("mcp_python_invalid")
        return executable
    raise McpInjectionError("mcp_python_not_absolute")


def _validate_env_value(value: object, *, label: str) -> str:
    if type(value) is not str or len(value) > MAX_ENV_VALUE_LEN or _has_bad_chars(value):
        raise McpInjectionError(label)
    return value


def _is_allowed_mcp_env_key(key: str) -> bool:
    if not _SAFE_ENV_KEY.fullmatch(key):
        return False
    if key in _BLOCKED_EXACT_KEYS or key.startswith(_BLOCKED_LOADER_PREFIXES):
        return False
    if _SECRET_KEY_RE.search(key):
        return False
    return key in _ALLOWED_STATIC_ENV_KEYS


def sanitize_mcp_env(env: Mapping[str, Any] | None) -> dict[str, str]:
    """Return a secret-free, closed-allowlist subset of ``env`` safe for MCP config files.

    Reserved MCP control variables (e.g. ``RECURSION_MCP_HOST_TOOLS``, ``RECURSION_MCP_CONFIG``,
    ``RECURSION_MCP_COMMAND``, ``RECURSION_CONTROL_SOCKET``, ``OPENCODE_CONFIG``,
    ``GEMINI_CLI_SYSTEM_SETTINGS_PATH``) are refused fail-closed so a request cannot smuggle
    privilege or config overrides into the MCP server.
    """
    if env is None:
        return {}
    if not isinstance(env, Mapping):
        raise McpInjectionError("mcp_env_invalid")
    clean: dict[str, str] = {}
    for raw_key, raw_val in env.items():
        if type(raw_key) is not str:
            raise McpInjectionError("mcp_env_key_invalid")
        if raw_key in _RESERVED_MCP_ENV_KEYS:
            raise McpInjectionError("mcp_env_reserved_key")
        if not _is_allowed_mcp_env_key(raw_key):
            continue
        val = _validate_env_value(raw_val, label="mcp_env_value_invalid")
        clean[raw_key] = val
    return clean


def validate_ephemeral_mcp_config_path(config_path: object, *, engine: str) -> str:
    """Validate that ``config_path`` matches an ephemeral per-run MCP config path for ``engine``."""
    if type(engine) is not str or not _SAFE_ENGINE_TOKEN.fullmatch(engine):
        raise McpInjectionError("mcp_engine_invalid")
    checked = validate_socket_path(config_path)
    parts = [p for p in checked.replace("\\", "/").split("/") if p]
    allowed_names = ("config.toml", f"{engine}-mcp.json") if engine in _GROK_ENGINES else (f"{engine}-mcp.json",)
    if len(parts) < 2 or parts[-1] not in allowed_names or not _EPHEMERAL_DIR_NAME.fullmatch(parts[-2]):
        raise McpInjectionError("mcp_config_untrusted_path")
    return checked


def _validate_ephemeral_server_env(
    env: object, sock: str, *, label: str, expected_extensions: str | None = None, expected_dir: str | None = None,
) -> None:
    if not isinstance(env, dict) or env.get(ENV_CONTROL_SOCKET) != sock:
        raise McpInjectionError(label)
    if expected_extensions is not None and env.get(ENV_MCP_EXTENSIONS) != expected_extensions:
        raise McpInjectionError(label)
    allowed_keys = _ALLOWED_STATIC_ENV_KEYS | {ENV_CONTROL_SOCKET, ENV_MCP_EXTENSIONS, ENV_MCP_LINEAGE_FILE}
    for k, v in env.items():
        if type(k) is not str or k not in allowed_keys:
            raise McpInjectionError(label)
        _validate_env_value(v, label=label)
        if k == ENV_MCP_EXTENSIONS and v not in ("0", "1"):
            raise McpInjectionError(label)
        if k == ENV_MCP_LINEAGE_FILE:
            from recursion_core.daemon._mcp_grants import validate_ephemeral_lineage_path

            try:
                validate_ephemeral_lineage_path(v, expected_dir=expected_dir)
            except McpInjectionError:
                raise McpInjectionError(label) from None


def _validate_mcp_args(args: object, *, expected_dir: str | None = None, label: str) -> str:
    if (
        not isinstance(args, list)
        or len(args) not in (4, 6)
        or args[0] != "-m"
        or args[1] != MCP_MODULE
        or args[2] != "--socket"
    ):
        raise McpInjectionError(label)
    sock = validate_socket_path(args[3])
    if len(args) == 6:
        from recursion_core.daemon._mcp_grants import LINEAGE_ARG_FLAG, validate_ephemeral_lineage_path

        if args[4] != LINEAGE_ARG_FLAG:
            raise McpInjectionError(label)
        try:
            validate_ephemeral_lineage_path(args[5], expected_dir=expected_dir)
        except McpInjectionError:
            raise McpInjectionError(label) from None
    return sock


def validate_ephemeral_opencode_config(
    config_path: object, *, expected_socket: str | None = None, expected_extensions: str | None = None,
) -> str:
    """Strictly validate an ephemeral ``OPENCODE_CONFIG`` file for the daemon's second-check guard."""
    from ._mcp_fs import read_verified_ephemeral_json
    checked, parsed = read_verified_ephemeral_json(
        config_path, filename="opencode-mcp.json", prefix="mcp_opencode_config",
    )
    if set(parsed) != {"mcp"} or not isinstance(parsed["mcp"], dict) or set(parsed["mcp"]) != {MCP_SERVER_NAME}:
        raise McpInjectionError("mcp_opencode_config_disallowed_keys")
    rec = parsed["mcp"][MCP_SERVER_NAME]
    if not isinstance(rec, dict) or set(rec) != {"type", "command", "environment", "enabled"}:
        raise McpInjectionError("mcp_opencode_config_disallowed_keys")
    if rec["type"] != "local" or rec["enabled"] is not True:
        raise McpInjectionError("mcp_opencode_config_invalid_entry")
    cmd = rec["command"]
    if not isinstance(cmd, list) or len(cmd) not in (5, 7):
        raise McpInjectionError("mcp_opencode_config_invalid_command")
    validate_python_executable(cmd[0])
    sock = _validate_mcp_args(
        cmd[1:], expected_dir=os.path.dirname(checked), label="mcp_opencode_config_invalid_command",
    )
    if expected_socket is not None and sock != expected_socket:
        raise McpInjectionError("mcp_opencode_config_socket_mismatch")
    _validate_ephemeral_server_env(
        rec["environment"], sock, label="mcp_opencode_config_invalid_env",
        expected_extensions=expected_extensions, expected_dir=os.path.dirname(checked),
    )
    return checked


def validate_ephemeral_gemini_settings(
    config_path: object, *, expected_socket: str | None = None, expected_extensions: str | None = None,
) -> str:
    """Strictly validate an ephemeral ``GEMINI_CLI_SYSTEM_SETTINGS_PATH`` file for ``ProductionLauncher``."""
    from ._mcp_fs import check_gemini_system_settings_absent, read_verified_ephemeral_json
    check_gemini_system_settings_absent()
    checked, parsed = read_verified_ephemeral_json(
        config_path, filename="gemini_cli-mcp.json", prefix="mcp_gemini_settings",
    )
    if set(parsed) != {"mcpServers"} or not isinstance(parsed["mcpServers"], dict) or set(parsed["mcpServers"]) != {MCP_SERVER_NAME}:
        raise McpInjectionError("mcp_gemini_settings_disallowed_keys")
    rec = parsed["mcpServers"][MCP_SERVER_NAME]
    if not isinstance(rec, dict) or set(rec) != {"command", "args", "env"}:
        raise McpInjectionError("mcp_gemini_settings_disallowed_keys")
    validate_python_executable(rec["command"])
    sock = _validate_mcp_args(
        rec["args"], expected_dir=os.path.dirname(checked), label="mcp_gemini_settings_invalid_command",
    )
    if expected_socket is not None and sock != expected_socket:
        raise McpInjectionError("mcp_gemini_settings_socket_mismatch")
    _validate_ephemeral_server_env(
        rec["env"], sock, label="mcp_gemini_settings_invalid_env",
        expected_extensions=expected_extensions, expected_dir=os.path.dirname(checked),
    )
    return checked


def validate_guarded_mcp_env(name: str, value: object) -> str:
    """Validate one reserved MCP env variable before preserving it past a guarded launcher."""
    if name == ENV_CONTROL_SOCKET:
        return validate_socket_path(value)
    if name == ENV_MCP_CONFIG:
        checked = validate_socket_path(value)
        if not checked.endswith((".json", ".toml")) or checked.startswith("\\\\.\\pipe\\"):
            raise McpInjectionError("mcp_config_path_invalid")
        return checked
    if name == ENV_OPENCODE_CONFIG:
        return validate_ephemeral_opencode_config(value)
    if name == ENV_GEMINI_SETTINGS:
        return validate_ephemeral_gemini_settings(value)
    if name == ENV_GROK_HOME:
        from ._mcp_fs import validate_ephemeral_grok_home
        return validate_ephemeral_grok_home(value)
    if name == ENV_MCP_COMMAND:
        raw = _validate_env_value(value, label="mcp_command_invalid")
        try:
            parsed = loads_unique(raw)
        except ValueError:
            raise McpInjectionError("mcp_command_invalid") from None
        if not isinstance(parsed, dict) or set(parsed) != {"command", "args"}:
            raise McpInjectionError("mcp_command_invalid")
        validate_python_executable(parsed["command"])
        _validate_mcp_args(parsed["args"], label="mcp_command_invalid")
        return raw
    if name == ENV_MCP_EXTENSIONS:
        if type(value) is not str or value not in ("0", "1"):
            raise McpInjectionError("mcp_extensions_invalid")
        return value
    raise McpInjectionError("mcp_env_key_invalid")


def build_mcp_server_spec(
    socket_path: str,
    *,
    python_executable: str | None = None,
    extensions_enabled: bool = True,
    extra_env: Mapping[str, Any] | None = None,
    lineage_file: str | None = None,
) -> McpServerSpec:
    """Construct an immutable, secret-free ``McpServerSpec`` for the live Recursion daemon socket."""
    checked_socket = validate_socket_path(socket_path)
    exe = validate_python_executable(sys.executable if python_executable is None else python_executable)
    if type(extensions_enabled) is not bool:
        raise McpInjectionError("mcp_extensions_invalid")
    env = sanitize_mcp_env(extra_env)
    env[ENV_CONTROL_SOCKET] = checked_socket
    env[ENV_MCP_EXTENSIONS] = "1" if extensions_enabled else "0"
    checked_lineage: str | None = None
    if lineage_file is not None:
        from recursion_core.daemon._mcp_grants import validate_ephemeral_lineage_path

        checked_lineage = validate_ephemeral_lineage_path(lineage_file)
        env[ENV_MCP_LINEAGE_FILE] = checked_lineage
    args = ("-m", MCP_MODULE, "--socket", checked_socket)
    return McpServerSpec(
        name=MCP_SERVER_NAME, command=exe, args=args, env=env, socket_path=checked_socket, lineage_file=checked_lineage,
    )


def _lookup_opt(route: Mapping[str, Any], request: Mapping[str, Any], *keys: str) -> tuple[bool, Any]:
    """The first set option, the route before the request. A null is unset: it never hides a value further on."""
    for source in (route, request):
        for key in keys:
            value = source.get(key)
            if value is not None:
                return True, value
    return False, None


def resolve_mcp_request(
    request: Mapping[str, Any] | None,
    parent_env: Mapping[str, str] | None = None,
) -> McpLaunchRequest | None:
    """Resolve opt-in MCP launch settings from ``request`` / ``route`` and ``parent_env``."""
    req = request if isinstance(request, Mapping) else {}
    raw_route = req.get("route")
    route = raw_route if isinstance(raw_route, Mapping) else {}
    env = parent_env if isinstance(parent_env, Mapping) else {}

    has_flag, flag_val = _lookup_opt(route, req, "inject_mcp")
    if has_flag and flag_val is not None:
        if type(flag_val) is not bool:
            raise McpInjectionError("mcp_inject_flag_invalid")
        if flag_val is False:
            return None

    has_sock, sock_val = _lookup_opt(route, req, "mcp_socket", "control_socket")
    raw_socket: object = None
    if has_sock and sock_val is not None:
        raw_socket = sock_val
    elif ENV_CONTROL_SOCKET in env and env[ENV_CONTROL_SOCKET] != "":
        raw_socket = env[ENV_CONTROL_SOCKET]

    if raw_socket is None:
        if flag_val is True:
            raise McpInjectionError("mcp_socket_missing")
        return None

    socket_path = validate_socket_path(raw_socket)
    _, raw_dir = _lookup_opt(route, req, "mcp_config_dir")
    if raw_dir is not None and (type(raw_dir) is not str or not raw_dir):
        raise McpInjectionError("mcp_config_dir_invalid")
    _, raw_py = _lookup_opt(route, req, "mcp_python")
    if raw_py is not None:
        validate_python_executable(raw_py)
    has_ext, raw_ext = _lookup_opt(route, req, "mcp_extensions")
    extensions_enabled = True if (not has_ext or raw_ext is None) else raw_ext
    if type(extensions_enabled) is not bool:
        raise McpInjectionError("mcp_extensions_invalid")
    _, raw_extra = _lookup_opt(route, req, "mcp_env")
    extra_env = sanitize_mcp_env(raw_extra)
    raw_grant = req.get("_mcp_caller_grant")
    if raw_grant is not None:
        from recursion_core.daemon._mcp_grants import is_valid_grant

        if not is_valid_grant(raw_grant):
            raise McpInjectionError("mcp_lineage_grant_invalid")
    return McpLaunchRequest(
        socket_path=socket_path, config_dir=raw_dir, python_executable=raw_py,
        extensions_enabled=extensions_enabled, extra_env=extra_env, caller_grant=raw_grant,
    )


def _toml_str(value: str) -> str:
    from recursion_core.control.codex_config import toml_string

    return toml_string(value)


def _toml_str_list(values: Sequence[str]) -> str:
    return "[" + ",".join(map(_toml_str, values)) + "]"


def _argv_list(argv: object) -> list[str]:
    # One text is a sequence too, and would become one argument per letter.
    if not isinstance(argv, Sequence) or isinstance(argv, (str, bytes, bytearray, memoryview, UserString)):
        raise McpInjectionError("mcp_command_invalid")
    return list(argv)


def apply_claude_mcp_argv(argv: Sequence[str], config_path: str) -> list[str]:
    """Append ``--mcp-config <config_path>`` to a Claude Code argv without mutating ``argv``."""
    checked = validate_guarded_mcp_env(ENV_MCP_CONFIG, config_path)
    return [*_argv_list(argv), "--mcp-config", checked]


def apply_codex_mcp_argv(argv: Sequence[str], spec: McpServerSpec) -> list[str]:
    """Insert ``-c mcp_servers.recursion.*`` TOML overrides before the final ``app-server`` token."""
    out = _argv_list(argv)
    overrides = [
        "-c", f"mcp_servers.{spec.name}.command={_toml_str(spec.command)}",
        "-c", f"mcp_servers.{spec.name}.args={_toml_str_list(spec.args)}",
    ]
    for key in sorted(spec.env):
        overrides.extend(("-c", f"mcp_servers.{spec.name}.env.{key}={_toml_str(spec.env[key])}"))
    idx = len(out)
    for pos in range(len(out) - 1, -1, -1):
        if out[pos] == "app-server":
            idx = pos
            break
    return [*out[:idx], *overrides, *out[idx:]]


class EphemeralMcpConfig:
    """Context-managed per-run MCP injection binding with deterministic cleanup."""

    def __init__(
        self,
        *,
        engine: str,
        active: bool,
        spec: McpServerSpec | None = None,
        run_dir: str | None = None,
        config_path: str | None = None,
    ) -> None:
        self.engine = engine
        self.active = active
        self.spec = spec
        self.run_dir = run_dir
        self.config_path = config_path
        self._cleaned = not active
        self._lock = threading.Lock()
        self._finalizer = None
        if active and (run_dir or config_path):
            from ._mcp_fs import cleanup_ephemeral_paths
            self._finalizer = weakref.finalize(self, cleanup_ephemeral_paths, run_dir, config_path)

    @property
    def cleaned(self) -> bool:
        with self._lock:
            return self._cleaned

    def apply_argv(self, argv: Sequence[str]) -> list[str]:
        if not self.active or self.spec is None or self.config_path is None:
            return _argv_list(argv)
        if self.engine == "claude_code":
            return apply_claude_mcp_argv(argv, self.config_path)
        if self.engine == "codex":
            return apply_codex_mcp_argv(argv, self.spec)
        return _argv_list(argv)

    def child_env_additions(self) -> dict[str, str]:
        if not self.active or self.spec is None or self.config_path is None:
            return {}
        out = {
            ENV_CONTROL_SOCKET: self.spec.socket_path,
            ENV_MCP_CONFIG: self.config_path,
            ENV_MCP_COMMAND: self.spec.command_json(),
        }
        if self.engine == "opencode":
            out[ENV_OPENCODE_CONFIG] = self.config_path
        elif self.engine == "gemini_cli":
            out[ENV_GEMINI_SETTINGS] = self.config_path
        elif self.engine in _GROK_ENGINES and self.run_dir is not None:
            out[ENV_GROK_HOME] = self.run_dir
        ext = self.spec.env.get(ENV_MCP_EXTENSIONS)
        if ext in ("0", "1"):
            out[ENV_MCP_EXTENSIONS] = ext
        return out

    def apply_env(self, env: Mapping[str, str]) -> dict[str, str]:
        merged = dict(env)
        if self.active:
            merged.update(self.child_env_additions())
        return merged

    def wrap_post_guard_launcher(self, launcher: Callable[..., Any]) -> Callable[..., Any]:
        """Inject MCP argv/env after ``subscription_routes`` guards validate the base child env."""
        if not self.active:
            return launcher

        def wrapped(argv, *, env, **kwargs):
            return launcher(self.apply_argv(argv), env=self.apply_env(env), **kwargs)

        return wrapped

    def cleanup(self) -> None:
        with self._lock:
            if self._cleaned:
                return
            self._cleaned = True
        try:
            from ._mcp_fs import cleanup_ephemeral_paths
            cleanup_ephemeral_paths(self.run_dir, self.config_path)
        except BaseException:
            # Interrupted part way: the finalizer stays armed and a second cleanup() starts again.
            with self._lock:
                self._cleaned = False
            raise
        if self._finalizer is not None:
            self._finalizer.detach()

    def __enter__(self) -> EphemeralMcpConfig:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.cleanup()


def prepare_engine_mcp(
    engine: str, request: Mapping[str, Any] | None, parent_env: Mapping[str, str] | None = None,
) -> EphemeralMcpConfig:
    """Prepare an opt-in ephemeral owner-only MCP config for ``engine`` (or a no-op binding)."""
    if type(engine) is not str or not _SAFE_ENGINE_TOKEN.fullmatch(engine):
        raise McpInjectionError("mcp_engine_invalid")
    resolved = resolve_mcp_request(request, parent_env)
    if resolved is None:
        return EphemeralMcpConfig(engine=engine, active=False)
    import tempfile
    from . import _mcp_fs
    if engine == "gemini_cli":
        _mcp_fs.check_gemini_system_settings_absent(parent_env)
    elif engine in _GROK_ENGINES:
        _mcp_fs.check_grok_home_absent(parent_env)
    filename = "config.toml" if engine in _GROK_ENGINES else f"{engine}-mcp.json"
    try:
        base_dir = resolved.config_dir if resolved.config_dir is not None else tempfile.gettempdir()
    except OSError:  # the host has no temporary folder this user can write to
        raise McpInjectionError("mcp_config_dir_missing") from None
    spec_box: list[McpServerSpec] = []

    def _render(lineage_path: str | None) -> bytes:
        built = build_mcp_server_spec(
            resolved.socket_path, python_executable=resolved.python_executable,
            extensions_enabled=resolved.extensions_enabled, extra_env=resolved.extra_env,
            lineage_file=lineage_path,
        )
        spec_box.append(built)
        if engine in _GROK_ENGINES:
            return _mcp_fs.render_grok_mcp_toml(built)
        return (json.dumps(built.config_for_engine(engine), sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")

    paths: list[Any] = []
    try:
        if resolved.caller_grant is None:
            paths.extend(_mcp_fs.write_ephemeral_config(base_dir, filename, _render(None)))
        else:
            paths.extend(_mcp_fs.write_ephemeral_bundle(base_dir, filename, _render, lineage_grant=resolved.caller_grant))
        return EphemeralMcpConfig(
            engine=engine, active=True, spec=spec_box[-1], run_dir=paths[0], config_path=paths[1])
    except BaseException:  # no object holds the files yet, so nothing else would remove them
        if paths:
            _mcp_fs.cleanup_ephemeral_paths(paths[0], paths[1])
        raise


@dataclass(frozen=True, slots=True)
class DirectLoopMcpBridge:
    """Native Recursion MCP tool-provider binding for ``recursion_loop.DirectLoopSession``."""

    tools: tuple[dict[str, Any], ...]
    tool_names: frozenset[str]
    tool_executor: Callable[..., Any]
    socket_path: str | None = None


def build_direct_loop_mcp_bridge(
    *, api: Any = None, socket_path: str | None = None, fallback_executor: Callable[..., Any] | None = None,
    environ: Mapping[str, str] | None = None, extensions_enabled: bool = True,
) -> DirectLoopMcpBridge:
    """Build a live Recursion MCP tool-provider bridge for ``DirectLoopSession``."""
    from recursion_core.control.mcp import extension_tools

    if type(extensions_enabled) is not bool:
        raise McpInjectionError("mcp_extensions_invalid")
    checked_socket = validate_socket_path(socket_path) if socket_path is not None else None
    owned: list[Any] = []  # the connection opened here, until it is closed

    def close_owned() -> None:  # off the list and closed in one C call: closed once, whoever asks first
        any(map(call, map(getattr, map(owned.pop, (-1,) * len(owned)), ("close",), (int,))))

    try:
        if api is None:
            if checked_socket is None:
                raise McpInjectionError("mcp_socket_missing")
            from recursion_core.control.mcp import socket_check
            from recursion_core.control.mcp._local_client import CheckedLocalControlAPI, LOCAL_ENDPOINT_ENV, check_local
            env = dict(environ or {})
            env[ENV_CONTROL_SOCKET] = env[LOCAL_ENDPOINT_ENV] = checked_socket
            sock_types = (socket_check.CheckedSocketAPI, CheckedLocalControlAPI)
            try:
                owned.append(check_local(env))
            except socket_check.SocketCheckFailed as exc:
                raise McpInjectionError(f"mcp_socket_check_failed:{exc.reason}") from None
            api = owned[0]
        else:
            sc_mod = sys.modules.get("recursion_core.control.mcp.socket_check")
            lc_mod = sys.modules.get("recursion_core.control.mcp._local_client")
            sock_types = tuple(t for t in (
                getattr(sc_mod, "CheckedSocketAPI", None),
                getattr(lc_mod, "CheckedLocalControlAPI", None),
                getattr(sys.modules.get("recursion_core.daemon._local_transport"), "CheckedLocalControlAPI", None),
            ) if isinstance(t, type))
        is_socket = isinstance(api, sock_types)
        if not callable(getattr(api, "call", None)):
            raise McpInjectionError("mcp_api_invalid")
        raw_tools, openai_defs, tool_names = extension_tools.cached_direct_loop_tool_bundle(
            api, is_socket=is_socket, extensions_enabled=extensions_enabled, environ=environ,
        )
        dispatch = extension_tools.make_dispatcher(api, tools=raw_tools, forward_to_api=True)
        fallback_cancel = False
        if fallback_executor is not None:
            from recursion_core.routes.engines._loop_helpers import accepts_cancel_event
            fallback_cancel = accepts_cancel_event(fallback_executor)

        def execute(name: str, args: Mapping[str, Any], *, cancel_event: Any = None) -> Any:
            if name in tool_names:
                outcome = dispatch(api, name, dict(args or {}))
                if isinstance(outcome, Mapping):
                    structured = outcome.get("structuredContent")
                    if isinstance(structured, Mapping):
                        if outcome.get("isError") is True:  # the body cannot deny the failure its envelope reports
                            return {**dict(structured), "isError": True}
                        return dict(structured)
                return outcome
            if fallback_executor is not None:
                if fallback_cancel:
                    return fallback_executor(name, args, cancel_event=cancel_event)
                return fallback_executor(name, args)
            return {"error": f"unknown_tool:{name}"}

        if owned and isinstance(api, CheckedLocalControlAPI):
            weakref.finalize(execute, close_owned)
        return DirectLoopMcpBridge(tools=openai_defs, tool_names=tool_names, tool_executor=execute, socket_path=checked_socket)
    except BaseException:
        close_owned()  # no bridge will, and a finalizer registered above then finds nothing left to close
        raise


def resolve_direct_loop_mcp(
    request: Mapping[str, Any] | None,
    parent_env: Mapping[str, str] | None = None,
    *,
    default_api: Any = None,
    default_socket: str | None = None,
    fallback_executor: Callable[..., Any] | None = None,
) -> DirectLoopMcpBridge | None:
    """Resolve optional in-process Recursion MCP tool wiring for ``RecursionLoopAdapter``."""
    req = request if isinstance(request, Mapping) else {}
    raw_route = req.get("route")
    route = raw_route if isinstance(raw_route, Mapping) else {}
    env = parent_env if isinstance(parent_env, Mapping) else {}

    has_flag, flag_val = _lookup_opt(route, req, "inject_mcp")
    if has_flag and flag_val is not None:
        if type(flag_val) is not bool:
            raise McpInjectionError("mcp_inject_flag_invalid")
        if flag_val is False:
            return None

    has_api, req_api = _lookup_opt(route, req, "mcp_api")
    api = req_api if (has_api and req_api is not None) else default_api
    has_sock, req_sock = _lookup_opt(route, req, "mcp_socket", "control_socket")
    sock: object = None
    if has_sock and req_sock is not None:
        sock = req_sock
    elif default_socket is not None:
        sock = default_socket
    elif ENV_CONTROL_SOCKET in env and env[ENV_CONTROL_SOCKET] != "":
        sock = env[ENV_CONTROL_SOCKET]

    if api is None and sock is None:
        if flag_val is True:
            raise McpInjectionError("mcp_socket_missing")
        return None
    has_ext, raw_ext = _lookup_opt(route, req, "mcp_extensions")
    ext_enabled = True if (not has_ext or raw_ext is None) else raw_ext
    return build_direct_loop_mcp_bridge(
        api=api, socket_path=sock, fallback_executor=fallback_executor,
        environ=env, extensions_enabled=ext_enabled,
    )
