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
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from recursion_core.control.mcp._ext_recovery import bounded_text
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
            + ", ".join(sorted(repr(bounded_text(k, 64)) for k in bad_keys[:8]))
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


def _win32_owner_safe_dacl(sddl: str | None, allowed_owners: frozenset[str]) -> bool:
    """Accept profile inheritance only when every grant names a trusted trustee."""
    from recursion_core.win32.paths import _ACE, _dacl_section, _flag_codes

    if not sddl or not sddl.isascii():
        return False
    section = _dacl_section(sddl)
    if section is None or not re.fullmatch(r"P?(?:AR)?(?:AI)?", section[0]):
        return False
    # A token's default owner can be a group. Never trust grants to broad groups.
    broad = {"WD", "S-1-1-0", "BU", "S-1-5-32-545", "AU", "S-1-5-11",
             "IU", "S-1-5-4", "AN", "S-1-5-7"}
    trusted = (allowed_owners - broad) | {"SY", "S-1-5-18", "BA", "S-1-5-32-544", "LA", "OW", "S-1-3-4"}
    body = section[1]
    pos = 0
    object_allow = False
    while pos < len(body):
        ace = _ACE.match(body, pos)
        if not ace or "(" in ace[1]:
            return False
        pos = ace.end()
        fields = ace[1].split(";")
        if len(fields) != 6:
            return False
        ace_type, ace_flags, rights, obj, inh, account = fields
        flags = _flag_codes(ace_flags)
        if len(flags) * 2 != len(ace_flags) or not flags <= {"OI", "CI", "NP", "IO", "ID"}:
            return False
        if not rights or obj or inh or not account:
            return False
        if ace_type == "D":
            continue
        if ace_type != "A":
            return False
        trustee = account.upper()
        if trustee in ("CO", "S-1-3-0"):
            if "IO" not in flags:
                return False
        elif trustee not in trusted:
            return False
        if "IO" not in flags:
            object_allow = True
    return object_allow


def _read_win32_trusted_config_bytes(path: str, max_bytes: int) -> bytes:
    """Verify the parent, then open and read the leaf relative to that same handle."""
    from recursion_core.control_transport.errors import InsecureSocketPath
    from recursion_core.daemon._local_endpoint_win32 import (
        _check_win32_component, _fast_final_path_dos, _final_path_matches,
        _get_native_api, _get_wapi, _is_local_volume_cached, _normalize_dir_cached,
        cached_native_allowed_owners,
    )
    from recursion_core.win32.paths import Win32Refused

    dir_h = file_h = None
    try:
        norm_dir, drive, has_names = _normalize_dir_cached(os.path.dirname(path))
        leaf = _check_win32_component(os.path.basename(path))
        if not has_names or ":" in leaf or leaf.endswith((" ", ".")):
            raise Win32Refused("path_refused")
        wapi = _get_wapi()
        real = _get_native_api()
        dir_h = wapi._kernel32.CreateFileW(
            norm_dir, wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.FILE_TRAVERSE,
            wapi.FILE_SHARE_ALL, None, wapi.OPEN_EXISTING,
            wapi.FILE_FLAG_BACKUP_SEMANTICS | wapi.FILE_FLAG_OPEN_REPARSE_POINT, None,
        )
        if dir_h in (None, 0, wapi._INVALID):
            dir_h = None
            if wapi.ctypes.get_last_error() in (wapi.ERROR_FILE_NOT_FOUND, wapi.ERROR_PATH_NOT_FOUND):
                raise FileNotFoundError(path)
            raise Win32Refused("directory_open_failed")

        dir_is_dir, dir_is_reparse, _, dir_vol, _ = real.file_meta(dir_h)
        if dir_is_reparse or not dir_is_dir:
            raise Win32Refused("reparse_point" if dir_is_reparse else "not_a_directory")
        final_path = _fast_final_path_dos(real, wapi, dir_h, drive, vol_serial=dir_vol)
        if not _final_path_matches(real, norm_dir, final_path):
            raise Win32Refused("reparse_point")
        allowed_owners = cached_native_allowed_owners(real.current_user_sid())
        dir_owner, dir_dacl = real.read_security_cached(dir_h)
        if (dir_owner or "").upper() not in allowed_owners | {"S-1-5-18", "S-1-5-32-544"}:
            raise Win32Refused("owner_mismatch")
        if not _is_local_volume_cached(real, wapi, dir_h, dir_vol):
            raise Win32Refused("volume_not_local")
        if not _win32_owner_safe_dacl(dir_dacl, allowed_owners):
            raise Win32Refused("dacl_refused")

        status, file_h = wapi._nt_open(
            dir_h, leaf,
            wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
            wapi.FILE_OPEN,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
            share=wapi.FILE_SHARE_ALL,
        )
        if file_h is None:
            if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
                raise FileNotFoundError(path)
            if status == wapi.STATUS_FILE_IS_A_DIRECTORY:
                raise Win32Refused("config must be a regular non-symlink file")
            raise Win32Refused("file_open_failed")
        is_dir, is_reparse, links, vol, file_size = real.file_meta(file_h)
        if is_reparse:
            raise Win32Refused("reparse_point")
        if is_dir:
            raise Win32Refused("config must be a regular non-symlink file")
        if links != 1:
            raise Win32Refused("hard_linked")
        owner, dacl = real.read_security_cached(file_h)
        if (owner or "").upper() not in allowed_owners:
            raise Win32Refused("owner_mismatch")
        if (dir_vol is None or vol != dir_vol) and not _is_local_volume_cached(real, wapi, file_h, vol):
            raise Win32Refused("volume_not_local")
        if not _win32_owner_safe_dacl(dacl, allowed_owners):
            raise Win32Refused("dacl_refused")
        if file_size > max_bytes:
            raise Win32Refused("file_too_large")
        return real.read_handle_bounded(file_h, max_bytes, hint_size=file_size, strict_limit=True, regular_file=True)
    except Win32Refused as exc:
        if exc.reason == "file_too_large":
            raise ValueError(f"mcp_config_invalid: config exceeds {max_bytes} bytes") from None
        raise ValueError(f"mcp_config_untrusted: {exc.reason}") from None
    except InsecureSocketPath as exc:
        raise ValueError(f"mcp_config_untrusted: {exc}") from None
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ValueError(f"mcp_config_untrusted: {type(exc).__name__}") from None
    finally:
        if file_h is not None:
            wapi._release(file_h)
        if dir_h is not None:
            wapi._release(dir_h)


def _is_native_win32() -> bool:
    if sys.platform != "win32":
        return False
    from recursion_core.daemon._local_endpoint import is_native_win32

    return is_native_win32()


def read_trusted_config_bytes(path: str, *, max_bytes: int = MAX_CONFIG_BYTES) -> bytes:
    """Read an absolute, non-symlink, owner-only regular config file up to ``max_bytes``."""
    if not os.path.isabs(path):
        raise ValueError("mcp_config_untrusted: config path must be absolute")
    if hasattr(os, "geteuid"):
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("mcp_config_untrusted: config must be a regular non-symlink file")
        uid = os.geteuid()
        if info.st_uid != uid or (info.st_mode & 0o077) != 0:
            raise ValueError("mcp_config_untrusted: config must be owner-only mode 0600")
        pinfo = os.lstat(os.path.dirname(path))
        if stat.S_ISLNK(pinfo.st_mode) or not stat.S_ISDIR(pinfo.st_mode):
            raise ValueError("mcp_config_untrusted: config parent must be a real directory")
        if pinfo.st_uid not in (uid, 0) or (pinfo.st_mode & 0o022) != 0:
            raise ValueError("mcp_config_untrusted: config parent directory is group/other writable")
    elif _is_native_win32():
        return _read_win32_trusted_config_bytes(path, max_bytes)
    else:
        info = os.lstat(path)
        reparse = stat.FILE_ATTRIBUTE_REPARSE_POINT
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & reparse):
            raise ValueError("mcp_config_untrusted: config must be a regular non-symlink file")
        pinfo = os.lstat(os.path.dirname(path))
        if (stat.S_ISLNK(pinfo.st_mode) or not stat.S_ISDIR(pinfo.st_mode)
                or getattr(pinfo, "st_file_attributes", 0) & reparse):
            raise ValueError("mcp_config_untrusted: config parent must be a real directory")
    # O_NONBLOCK: a FIFO swapped in after the lstat must reach the fstat check, not hang the open for a writer.
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK"):
        flags |= getattr(os, name, 0)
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
    if len(raw) > max_bytes:
        raise ValueError(f"mcp_config_invalid: config exceeds {max_bytes} bytes")
    return raw


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"mcp_config_invalid: duplicate JSON key {bounded_text(key, 64)!r}")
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
    except RecursionError:
        raise ValueError("mcp_config_invalid: config is nested too deeply") from None
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"mcp_config_invalid: {exc}") from None
    if type(doc) is not dict or set(doc) - CONFIG_TOP_KEYS:
        raise ValueError("mcp_config_invalid: root must be an object with schema/servers/computer_use")
    schema = doc.get("schema")
    if schema is not None and schema != MCP_EXTENSIONS_SCHEMA:
        raise ValueError(f"mcp_config_invalid: unsupported schema {bounded_text(schema, 64)!r}")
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
