"""Cross-OS local endpoint check for Control MCP (POSIX AF_UNIX or authenticated loopback).

Provides ``check_local(environ)`` so Control MCP can connect natively on Windows, macOS,
and Linux:

* When ``RECURSION_LOCAL_ENDPOINT`` is set in ``environ``, verifies that endpoint via
  ``control_transport.check_local_endpoint`` (supporting both POSIX AF_UNIX sockets and
  owner-only ``control.endpoint.json`` loopback descriptors on Windows/macOS/Linux),
  constructs a ``CheckedLocalControlAPI`` (or ``CheckedSocketAPI`` for a Unix socket), and
  runs the canonical ``PROBE = ("run.list", {"limit": 1})`` liveness probe.
* When ``RECURSION_LOCAL_ENDPOINT`` is unset, delegates directly to ``socket_check.check(environ)``
  so POSIX default runtime socket resolution and the staged legacy Windows refusal path remain
  100% aligned with ``control/mcp/__main__.py`` until default CLI activation in GV-9d-2.

Every refusal is raised as ``socket_check.SocketCheckFailed(reason, detail)`` so
``control/mcp/__main__.py`` emits the exact same single JSON diagnostic line on stderr and
exits 1 before reading stdin or writing stdout.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from typing import Any

from recursion_core.control.client import UNAVAILABLE
from recursion_core.control.mcp import socket_check
from recursion_core.control.mcp.socket_check import PROBE, CheckedSocketAPI, SocketCheckFailed
from recursion_core.control_transport.errors import (
    InsecureSocketPath,
    PlatformNotSupported,
    RemoteBindRefused,
    TransportRefused,
)
from recursion_core.control_transport.local import (
    TRANSPORT_UNIX,
    CheckedLocalControlAPI,
    check_local_endpoint,
)

LOCAL_ENDPOINT_ENV = "RECURSION_LOCAL_ENDPOINT"


def local_endpoint_from_env(environ: Mapping[str, str] | None = None) -> str | None:
    """Return the explicit ``RECURSION_LOCAL_ENDPOINT`` path if set and non-empty, else ``None``."""
    env = os.environ if environ is None else environ
    raw = env.get(LOCAL_ENDPOINT_ENV)
    if type(raw) is str:
        stripped = raw.strip()
        if stripped:
            return stripped
    return None


def _is_abs_endpoint(path: str) -> bool:
    if os.path.isabs(path):
        return True
    return len(path) >= 3 and path[0].isalpha() and path[1] == ":" and path[2] in ("\\", "/")


def check_local(
    environ: Mapping[str, str] | None = None,
    *,
    make_api: Callable[[str], Any] | None = None,
    win32_api: object | None = None,
) -> Any:
    """Verify the local control endpoint and run the canonical ``run.list`` liveness probe."""
    target = local_endpoint_from_env(environ)
    if target is None:
        return socket_check.check(environ) if make_api is None else socket_check.check(environ, make_api=make_api)

    if not _is_abs_endpoint(target):
        raise SocketCheckFailed("endpoint_path_not_absolute", target)

    try:
        info = check_local_endpoint(target, api=win32_api)
    except PlatformNotSupported as exc:
        raise SocketCheckFailed("platform_unsupported", str(exc)) from None
    except RemoteBindRefused as exc:
        raise SocketCheckFailed("remote_bind_refused", str(exc)) from None
    except InsecureSocketPath as exc:
        raise SocketCheckFailed("endpoint_insecure", str(exc)) from None
    except (TransportRefused, OSError) as exc:
        raise SocketCheckFailed("endpoint_unavailable", f"{type(exc).__name__}: {exc}") from None

    if info["transport"] == TRANSPORT_UNIX:
        socket_check.check_path(info["path"])
        api = CheckedSocketAPI(info["path"]) if make_api is None else make_api(info["path"])
    else:
        api = (
            CheckedLocalControlAPI(info["path"], win32_api=win32_api)
            if make_api is None
            else make_api(info["path"])
        )

    answer = api.call(PROBE[0], dict(PROBE[1]))
    code = answer.get("code") if isinstance(answer, dict) else None
    if not isinstance(code, str) or code == UNAVAILABLE:
        detail = answer.get("detail") if isinstance(answer, dict) else None
        raise SocketCheckFailed("daemon_unreachable", str(detail) if detail else "no control answer")
    return api


__all__ = [
    "CheckedLocalControlAPI",
    "LOCAL_ENDPOINT_ENV",
    "check_local",
    "local_endpoint_from_env",
]
