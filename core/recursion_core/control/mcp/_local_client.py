"""Cross-OS local endpoint check for Control MCP (POSIX AF_UNIX or authenticated loopback).

Provides ``default_local_endpoint(environ)`` and ``check_local(environ)`` so Control MCP
connects natively on Windows, macOS, and Linux:

* Priority 1: explicit ``RECURSION_LOCAL_ENDPOINT`` from ``environ``.
* Priority 2 (Windows / macOS): explicit ``RECURSION_CONTROL_SOCKET`` from ``environ``
  (including ``python -m recursion_core.control.mcp --socket <path>``).
* Priority 3 (Windows / macOS): explicit ``RECURSION_RUNTIME_DIR`` from ``environ``.
* Priority 4 (Windows): ``<LOCALAPPDATA>\\Recursion\\runtime\\control.endpoint.json`` read
  strictly from ``environ`` (never falling back to host ``os.environ`` when ``environ`` is
  explicitly provided).
* Priority 5 (macOS): ``<XDG_RUNTIME_DIR>/recursion/control.sock`` when ``XDG_RUNTIME_DIR``
  is set in ``environ``, else
  ``<HOME>/Library/Application Support/Recursion/runtime/control.sock`` when ``HOME`` is set
  in ``environ`` (matching ``daemon._crossos_cli.default_local_dirs``).
* On Linux with ``RECURSION_LOCAL_ENDPOINT`` unset, delegates directly to
  ``socket_check.check(environ)``.

Every refusal is raised as ``socket_check.SocketCheckFailed(reason, detail)`` so
``control/mcp/__main__.py`` emits the exact same single JSON diagnostic line on stderr and
exits 1 before reading stdin or writing stdout.
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import sys
from collections.abc import Callable, Mapping
from typing import Any

from recursion_core.control.client import UNAVAILABLE
from recursion_core.control.mcp import socket_check
from recursion_core.control.mcp._ext_recovery import bounded_text
from recursion_core.control.mcp.socket_check import PROBE, CheckedSocketAPI, SocketCheckFailed
from recursion_core.control_transport.errors import (
    InsecureSocketPath,
    PlatformNotSupported,
    RemoteBindRefused,
    TransportRefused,
)
from recursion_core.control_transport.unix import DEFAULT_SOCKET_NAME
from recursion_core.daemon._local_transport import (
    ENDPOINT_FILE,
    TRANSPORT_UNIX,
    CheckedLocalControlAPI,
    check_local_endpoint,
)

LOCAL_ENDPOINT_ENV = "RECURSION_LOCAL_ENDPOINT"
CONTROL_SOCKET_ENV = socket_check.ENV_CONTROL_SOCKET
RUNTIME_DIR_ENV = "RECURSION_RUNTIME_DIR"
_MISSING_ENDPOINT_REASONS = frozenset({"endpoint_dir_missing", "endpoint_missing", "socket_missing"})


def _env_value(env: Mapping[str, str], key: str) -> str | None:
    raw = env.get(key)
    if type(raw) is str:
        stripped = raw.strip()
        if stripped:
            return stripped
    return None


def _is_windows() -> bool:
    return os.name == "nt" or sys.platform == "win32"


def _is_darwin() -> bool:
    return sys.platform == "darwin"


def _is_crossos_default_platform() -> bool:
    return _is_windows() or _is_darwin()


def _has_bad_path_chars(path: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in path)


def _is_win_drive_abs(path: str) -> bool:
    if len(path) >= 3 and path[0].isalpha() and path[1] == ":" and path[2] in ("\\", "/"):
        return True
    if path.startswith("\\\\?\\") and not path.upper().startswith("\\\\?\\UNC\\"):
        rest = path[4:]
        return len(rest) >= 3 and rest[0].isalpha() and rest[1] == ":" and rest[2] in ("\\", "/")
    return False


def _is_unc_or_scheme(path: str) -> bool:
    if (path.startswith("\\\\") and not path.startswith("\\\\?\\")) or path.upper().startswith("\\\\?\\UNC\\"):
        return True
    idx = path.find("://")
    return idx > 0 and path[0].isalpha() and all(ch.isalnum() or ch in "+.-" for ch in path[:idx])


def _is_abs_endpoint(path: str) -> bool:
    if _is_darwin():
        return path.startswith("/")
    if _is_win_drive_abs(path):
        return True
    if os.path.__name__ == "ntpath":
        return False
    return os.path.isabs(path)


def _is_abs_base_dir(path: str, *, allow_win_drive: bool) -> bool:
    if _has_bad_path_chars(path) or _is_unc_or_scheme(path):
        return False
    if ".." in path.replace("\\", "/").split("/"):
        return False
    if allow_win_drive and _is_win_drive_abs(path):
        return True
    if os.path.__name__ == "ntpath" and allow_win_drive:
        return False
    return path.startswith("/")


def _join_endpoint(base: str, *parts: str, posix_only: bool = False) -> str:
    if posix_only:
        return posixpath.join(base, *parts)
    if _is_win_drive_abs(base):
        return ntpath.join(base, *parts)
    return os.path.join(base, *parts)


def local_endpoint_from_env(environ: Mapping[str, str] | None = None) -> str | None:
    """Return the explicit ``RECURSION_LOCAL_ENDPOINT`` path if set and non-empty, else ``None``."""
    env = os.environ if environ is None else environ
    return _env_value(env, LOCAL_ENDPOINT_ENV)


def default_local_endpoint(environ: Mapping[str, str] | None = None) -> str | None:
    """Resolve the local control endpoint path strictly from ``environ`` (or ``os.environ`` if ``None``).

    Returns ``None`` on Linux when ``RECURSION_LOCAL_ENDPOINT`` is unset (so the caller falls
    back to ``socket_check.check``), or on Windows/macOS when no valid absolute default path
    can be constructed from ``environ``.
    """
    env = os.environ if environ is None else environ
    explicit = _env_value(env, LOCAL_ENDPOINT_ENV)
    if explicit is not None:
        return explicit
    override = _env_value(env, CONTROL_SOCKET_ENV)
    if override is None and env.get(CONTROL_SOCKET_ENV) is not None:
        raise SocketCheckFailed("socket_path_invalid", CONTROL_SOCKET_ENV)
    if not _is_crossos_default_platform():
        return None
    if override is not None:
        return override
    if _is_windows():
        rt_dir = _env_value(env, RUNTIME_DIR_ENV)
        if rt_dir is not None:
            if not _is_abs_base_dir(rt_dir, allow_win_drive=True):
                return None
            return _join_endpoint(rt_dir, ENDPOINT_FILE)
        local_app = _env_value(env, "LOCALAPPDATA")
        if local_app is None or not _is_abs_base_dir(local_app, allow_win_drive=True):
            return None
        return _join_endpoint(local_app, "Recursion", "runtime", ENDPOINT_FILE)
    rt_dir = _env_value(env, RUNTIME_DIR_ENV)
    if rt_dir is not None:
        if not _is_abs_base_dir(rt_dir, allow_win_drive=False):
            return None
        return _join_endpoint(rt_dir, DEFAULT_SOCKET_NAME, posix_only=True)
    xdg_rt = _env_value(env, "XDG_RUNTIME_DIR")
    if xdg_rt is not None:
        if not _is_abs_base_dir(xdg_rt, allow_win_drive=False):
            return None
        return _join_endpoint(xdg_rt, "recursion", DEFAULT_SOCKET_NAME, posix_only=True)
    home = _env_value(env, "HOME")
    if home is None or not _is_abs_base_dir(home, allow_win_drive=False):
        return None
    return _join_endpoint(
        home, "Library", "Application Support", "Recursion", "runtime", DEFAULT_SOCKET_NAME, posix_only=True,
    )


def _missing_endpoint_detail() -> str:
    if _is_windows():
        return "no local control endpoint configured (set LOCALAPPDATA or RECURSION_LOCAL_ENDPOINT)"
    return "no local control endpoint configured (set XDG_RUNTIME_DIR, HOME, or RECURSION_LOCAL_ENDPOINT)"


def _close_api(api: Any) -> None:
    closer = getattr(api, "close", None)
    if callable(closer):
        try:
            closer()
        except Exception:  # noqa: BLE001 - the failure already on its way is the one the caller must see
            pass


def check_local(
    environ: Mapping[str, str] | None = None,
    *,
    make_api: Callable[[str], Any] | None = None,
    win32_api: object | None = None,
    caller_grant: str | None = None,
) -> Any:
    """Verify the local control endpoint and run the canonical ``run.list`` liveness probe."""
    target = default_local_endpoint(environ)
    if target is None:
        if _is_crossos_default_platform():
            raise SocketCheckFailed("endpoint_unavailable", _missing_endpoint_detail())
        if make_api is None:
            return (
                socket_check.check(environ, caller_grant=caller_grant)
                if caller_grant is not None
                else socket_check.check(environ)
            )
        return (
            socket_check.check(environ, make_api=make_api, caller_grant=caller_grant)
            if caller_grant is not None
            else socket_check.check(environ, make_api=make_api)
        )

    if _has_bad_path_chars(target) or len(target) > 4096 or target.endswith(("/", "\\")):
        raise SocketCheckFailed("endpoint_insecure", "endpoint path is invalid")
    if not _is_abs_endpoint(target) and not _is_unc_or_scheme(target):
        raise SocketCheckFailed("endpoint_path_not_absolute", target)

    try:
        info = check_local_endpoint(target, api=win32_api)
    except PlatformNotSupported as exc:
        raise SocketCheckFailed("platform_unsupported", str(exc)) from None
    except RemoteBindRefused as exc:
        raise SocketCheckFailed("remote_bind_refused", str(exc)) from None
    except InsecureSocketPath as exc:
        reason = str(exc)
        if reason in _MISSING_ENDPOINT_REASONS:
            raise SocketCheckFailed("endpoint_unavailable", reason) from None
        raise SocketCheckFailed("endpoint_insecure", reason) from None
    except (TransportRefused, OSError) as exc:
        raise SocketCheckFailed("endpoint_unavailable", f"{type(exc).__name__}: {exc}") from None

    if info["transport"] == TRANSPORT_UNIX:
        socket_check.check_path(info["path"])
        api = (
            CheckedSocketAPI(info["path"], caller_grant=caller_grant)
            if make_api is None
            else make_api(info["path"])
        )
    else:
        api = (
            CheckedLocalControlAPI(info["path"], win32_api=win32_api, caller_grant=caller_grant)
            if make_api is None
            else make_api(info["path"])
        )

    try:
        answer = api.call(PROBE[0], dict(PROBE[1]))
        code = answer.get("code") if isinstance(answer, dict) else None
        if type(code) is not str or code == UNAVAILABLE:
            detail = answer.get("detail") if isinstance(answer, dict) else None
            raise SocketCheckFailed("daemon_unreachable", bounded_text(detail) if detail else "no control answer")
    except BaseException:  # an interrupt during the probe too: nobody else holds this client yet
        _close_api(api)
        raise
    return api


__all__ = [
    "CONTROL_SOCKET_ENV",
    "CheckedLocalControlAPI",
    "LOCAL_ENDPOINT_ENV",
    "RUNTIME_DIR_ENV",
    "check_local",
    "default_local_endpoint",
    "local_endpoint_from_env",
]
