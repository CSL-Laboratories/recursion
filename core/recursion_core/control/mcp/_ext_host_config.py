"""Fail-closed configuration and environment opt-in parsing for Control MCP host tools.

Defines the allowlisted ``computer_use`` block accepted inside owner-only
``mcp-extensions.json`` files and explicit environment opt-in parsing for
``ComputerUseBridge``. Strictly rejects unknown keys (including any shell, binary,
PATH, or trusted_bin_dirs override), booleans-as-ints, non-finite floats, and
out-of-range bounds. Importing this module performs no I/O and starts no process.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from recursion_core.hostos.computer_use import MAX_SCREEN_DIM

__all__ = [
    "COMPUTER_USE_CONNECTION",
    "COMPUTER_USE_OBSERVE_ENV",
    "CONFIG_TOP_KEYS",
    "HOST_TOOLS_ENV",
    "MAX_CONFIG_BYTES",
    "MCP_EXTENSIONS_FILE",
    "MCP_EXTENSIONS_SCHEMA",
    "ComputerUseConfig",
    "computer_use_env_opt_in",
    "load_extensions_doc",
    "parse_computer_use_config",
    "read_trusted_config_bytes",
    "validate_connection_id",
]

MAX_CONFIG_BYTES = 64 * 1024
MCP_EXTENSIONS_FILE = "mcp-extensions.json"
MCP_EXTENSIONS_SCHEMA = "csl-mcp-extensions/1"
CONFIG_TOP_KEYS = frozenset({"schema", "servers", "computer_use"})

COMPUTER_USE_CONNECTION = "host:computer_use"
HOST_TOOLS_ENV = "RECURSION_MCP_HOST_TOOLS"
COMPUTER_USE_OBSERVE_ENV = "RECURSION_MCP_COMPUTER_USE_OBSERVE"

_COMPUTER_USE_KEYS = frozenset({
    "enabled",
    "allow_observe",
    "max_steps",
    "max_actions_per_minute",
    "timeout_s",
    "width",
    "height",
    "connection",
})
_MAX_STEPS_LIMIT = 10_000
_MAX_ACTIONS_PER_MINUTE_LIMIT = 600
_MIN_TIMEOUT_S = 0.2
_MAX_TIMEOUT_S = 30.0
_CONNECTION_RE = re.compile(r"[A-Za-z0-9_.:@/-]{1,128}", re.ASCII)

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})


def validate_connection_id(value: Any, *, prefix: str = "mcp_config_invalid") -> str:
    """Validate a connection identifier matching durable breaker grammar ``[A-Za-z0-9_.:@/-]{1,128}``."""

    if type(value) is not str or not _CONNECTION_RE.fullmatch(value):
        raise ValueError(f"{prefix}: connection must match [A-Za-z0-9_.:@/-]{{1,128}}")
    return value


def _check_bool(value: Any, field: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"mcp_config_invalid: computer_use.{field} must be a boolean")
    return value


def _check_int(value: Any, field: str, lo: int, hi: int) -> int:
    if type(value) is not int or not (lo <= value <= hi):
        raise ValueError(f"mcp_config_invalid: computer_use.{field} must be an int in [{lo}, {hi}]")
    return value


def _check_timeout(value: Any) -> float:
    err = f"mcp_config_invalid: computer_use.timeout_s must be a finite number in [{_MIN_TIMEOUT_S}, {_MAX_TIMEOUT_S}]"
    if type(value) is int:
        if abs(value) > 1_000_000:
            raise ValueError(err)
        val = float(value)
    elif type(value) is float and math.isfinite(value):
        val = value
    else:
        raise ValueError(err)
    if not (_MIN_TIMEOUT_S <= val <= _MAX_TIMEOUT_S):
        raise ValueError(err)
    return val


@dataclass(frozen=True, slots=True)
class ComputerUseConfig:
    """Validated opt-in production configuration for ``ComputerUseBridge``."""

    enabled: bool = False
    allow_observe: bool = False
    max_steps: int = 200
    max_actions_per_minute: int = 60
    timeout_s: float = 5.0
    width: int = 1920
    height: int = 1080
    connection: str = COMPUTER_USE_CONNECTION
    explicit_bounds: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        _check_bool(self.enabled, "enabled")
        _check_bool(self.allow_observe, "allow_observe")
        _check_int(self.max_steps, "max_steps", 1, _MAX_STEPS_LIMIT)
        _check_int(self.max_actions_per_minute, "max_actions_per_minute", 1, _MAX_ACTIONS_PER_MINUTE_LIMIT)
        object.__setattr__(self, "timeout_s", _check_timeout(self.timeout_s))
        _check_int(self.width, "width", 1, MAX_SCREEN_DIM)
        _check_int(self.height, "height", 1, MAX_SCREEN_DIM)
        validate_connection_id(self.connection)
        _check_bool(self.explicit_bounds, "explicit_bounds")
        if not self.explicit_bounds and (self.width, self.height) != (1920, 1080):
            object.__setattr__(self, "explicit_bounds", True)


def parse_computer_use_config(raw: Any) -> ComputerUseConfig:
    """Strictly parse an allowlisted ``computer_use`` config object; reject any unknown key or bad bound."""

    if not isinstance(raw, Mapping):
        raise ValueError("mcp_config_invalid: computer_use must be an object")
    bad_keys = [k for k in raw if type(k) is not str or k not in _COMPUTER_USE_KEYS]
    if bad_keys:
        raise ValueError(
            "mcp_config_invalid: unsupported computer_use field(s): "
            + ", ".join(sorted(repr(k) for k in bad_keys))
        )
    return ComputerUseConfig(
        enabled=_check_bool(raw["enabled"], "enabled") if "enabled" in raw else False,
        allow_observe=_check_bool(raw["allow_observe"], "allow_observe") if "allow_observe" in raw else False,
        max_steps=_check_int(raw["max_steps"], "max_steps", 1, _MAX_STEPS_LIMIT) if "max_steps" in raw else 200,
        max_actions_per_minute=(
            _check_int(raw["max_actions_per_minute"], "max_actions_per_minute", 1, _MAX_ACTIONS_PER_MINUTE_LIMIT)
            if "max_actions_per_minute" in raw
            else 60
        ),
        timeout_s=_check_timeout(raw["timeout_s"]) if "timeout_s" in raw else 5.0,
        width=_check_int(raw["width"], "width", 1, MAX_SCREEN_DIM) if "width" in raw else 1920,
        height=_check_int(raw["height"], "height", 1, MAX_SCREEN_DIM) if "height" in raw else 1080,
        connection=(
            validate_connection_id(raw["connection"]) if "connection" in raw else COMPUTER_USE_CONNECTION
        ),
        explicit_bounds=("width" in raw or "height" in raw),
    )


def computer_use_env_opt_in(environ: Mapping[str, str] | None = None) -> ComputerUseConfig | None:
    """Parse explicit environment opt-in for host tools and separate desktop observation."""

    env = os.environ if environ is None else environ
    raw_host = env.get(HOST_TOOLS_ENV)
    if type(raw_host) is not str or not raw_host.strip():
        return None
    low = raw_host.strip().lower()
    if low in _FALSY:
        return ComputerUseConfig(enabled=False, allow_observe=False)
    if low in _TRUTHY:
        raw_obs = env.get(COMPUTER_USE_OBSERVE_ENV)
        allow_obs = type(raw_obs) is str and raw_obs.strip().lower() in _TRUTHY
        return ComputerUseConfig(enabled=True, allow_observe=allow_obs)
    return None


def read_trusted_config_bytes(path: str, *, max_bytes: int = MAX_CONFIG_BYTES) -> bytes:
    """Read an absolute, non-symlink, owner-only regular config file up to ``max_bytes``."""

    if not os.path.isabs(path):
        raise ValueError("mcp_config_untrusted: config path must be absolute")
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("mcp_config_untrusted: config must be a regular non-symlink file")
    if hasattr(os, "geteuid"):
        uid = os.geteuid()
        if info.st_uid != uid or (info.st_mode & 0o077) != 0:
            raise ValueError("mcp_config_untrusted: config must be owner-only mode 0600")
        pinfo = os.lstat(os.path.dirname(path))
        if stat.S_ISLNK(pinfo.st_mode) or not stat.S_ISDIR(pinfo.st_mode):
            raise ValueError("mcp_config_untrusted: config parent must be a real directory")
        if pinfo.st_uid not in (uid, 0) or (pinfo.st_mode & 0o022) != 0:
            raise ValueError("mcp_config_untrusted: config parent directory is group/other writable")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
        try:
            finfo = os.fstat(fd)
            if (finfo.st_dev, finfo.st_ino) != (info.st_dev, info.st_ino) or not stat.S_ISREG(finfo.st_mode):
                raise ValueError("mcp_config_untrusted: config file changed during open")
            if finfo.st_size > max_bytes:
                raise ValueError(f"mcp_config_invalid: config exceeds {max_bytes} bytes")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                raw = handle.read(max_bytes + 1)
        finally:
            if fd >= 0:
                os.close(fd)
    else:
        if info.st_size > max_bytes:
            raise ValueError(f"mcp_config_invalid: config exceeds {max_bytes} bytes")
        with open(path, "rb") as handle:
            raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"mcp_config_invalid: config exceeds {max_bytes} bytes")
    return raw


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"mcp_config_invalid: duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def load_extensions_doc(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_CONFIG_BYTES,
) -> tuple[list[Any], ComputerUseConfig | None]:
    """Read and validate the top-level ``mcp-extensions.json`` document atomically."""

    raw = read_trusted_config_bytes(os.fspath(path), max_bytes=max_bytes)

    def _reject_const(token: str) -> Any:
        raise ValueError(f"mcp_config_invalid: non-JSON constant {token}")

    try:
        doc = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_const,
            object_pairs_hook=_unique_object_pairs,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"mcp_config_invalid: {exc}") from None
    if type(doc) is not dict or set(doc) - CONFIG_TOP_KEYS:
        raise ValueError("mcp_config_invalid: root must be an object with schema/servers/computer_use")
    schema = doc.get("schema")
    if schema is not None and schema != MCP_EXTENSIONS_SCHEMA:
        raise ValueError(f"mcp_config_invalid: unsupported schema {schema!r}")
    if "servers" not in doc and "computer_use" not in doc:
        raise ValueError("mcp_config_invalid: config must declare servers and/or computer_use")
    cu_cfg = parse_computer_use_config(doc["computer_use"]) if "computer_use" in doc else None
    if "servers" in doc:
        entries = doc["servers"]
        if type(entries) is not list:
            raise ValueError("mcp_config_invalid: servers must be a list")
    else:
        entries = []
    return entries, cu_cfg
