"""Local control transport for the new core (CSL-719; D02, D50, CX-026).

Linux: tested. macOS: designed in (same AF_UNIX family, ``LOCAL_PEERCRED``), not tested
here. Windows: labelled stub raising ``PlatformNotSupported`` (F40 follow-on).
There is no network listener; network-shaped addresses raise ``RemoteBindRefused``.
"""

from __future__ import annotations

import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from .errors import (
    FrameError,
    InsecureSocketPath,
    PeerNotAdmitted,
    PeerRefused,
    PlatformNotSupported,
    RemoteBindRefused,
    TransportBusy,
    TransportRefused,
)
from .handlers import Connection, with_ping_health
from .peercred import PeerCred, get_peer_cred
from .unix import TransportClient, TransportServer, UnixControlClient, UnixControlServer, refuse_remote_bind


_transport = sys.modules[__name__]


def __getattr__(name: str) -> Any:
    if name not in ("WindowsControlClient", "WindowsControlServer"):
        raise AttributeError(name)
    from .windows import WindowsControlClient, WindowsControlServer
    return globals().setdefault(name, locals()[name])


def __dir__():
    return sorted(set(globals()).union(__all__))


def _is_windows(platform: str) -> bool:
    return platform.startswith("win") or platform == "cygwin"


def create_server(directory: object, handler: Any, *, platform: str | None = None, **kwargs: Any) -> TransportServer:
    """The platform's server; Windows raises ``PlatformNotSupported`` (F40)."""
    if _is_windows(platform or sys.platform):
        return _transport.WindowsControlServer(directory, handler, **kwargs)
    return UnixControlServer(directory, handler, **kwargs)


def create_client(path: object, *, platform: str | None = None, **kwargs: Any) -> TransportClient:
    """The platform's client; Windows raises ``PlatformNotSupported`` (F40)."""
    if _is_windows(platform or sys.platform):
        return _transport.WindowsControlClient(path, **kwargs)
    return UnixControlClient(path, **kwargs)


__all__ = [
    "Connection",
    "FrameError",
    "InsecureSocketPath",
    "PeerCred",
    "PeerNotAdmitted",
    "PeerRefused",
    "PlatformNotSupported",
    "RemoteBindRefused",
    "TransportBusy",
    "TransportClient",
    "TransportRefused",
    "TransportServer",
    "UnixControlClient",
    "UnixControlServer",
    "WindowsControlClient",
    "WindowsControlServer",
    "create_client",
    "create_server",
    "get_peer_cred",
    "refuse_remote_bind",
    "with_ping_health",
]
