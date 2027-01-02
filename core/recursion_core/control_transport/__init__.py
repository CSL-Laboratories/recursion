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
from .peercred import PeerCred, checked_cred, get_peer_cred, valid_id
from .framing import MAX_FRAME_BYTES
from .unix import TransportClient, TransportServer, UnixControlClient, UnixControlServer, refuse_remote_bind


_transport = sys.modules[__name__]


def __getattr__(name: str) -> Any:
    if name not in ("WindowsControlClient", "WindowsControlServer"):
        raise AttributeError(name)
    from .windows import WindowsControlClient, WindowsControlServer
    return globals().setdefault(name, locals()[name])


def __dir__():
    return sorted(set(globals()).union(__all__))


def _is_windows(platform: str | None) -> bool:
    platform = sys.platform if platform is None else platform
    if type(platform) is not str or not platform or "\0" in platform:
        raise PlatformNotSupported("platform_unsupported")
    return platform.startswith("win") or platform == "cygwin"


def _check_options(path, options):
    import os

    if isinstance(path, str) and type(path) is not str or isinstance(path, bytes) and type(path) is not bytes:
        raise InsecureSocketPath("invalid socket path")
    name = options.get("name", "control.sock")
    if type(name) is not str or "\0" in name:
        raise InsecureSocketPath("invalid socket name")
    for key in ("max_frame_bytes", "reading_frame_bytes", "reading_max", "listen_backlog",
                "reserved_per_peer", "reserved_local"):
        if key in options and not (key == "reserved_per_peer" and options[key] is None):
            value = options[key]
            if type(value) is not int or (key == "max_frame_bytes" and not 0 < value <= MAX_FRAME_BYTES):
                raise ValueError(f"invalid {key}")
    if "timeout_s" in options:
        seconds = options["timeout_s"]
        if (type(seconds) is not float and type(seconds) is not int) or not 0 < seconds <= 2**31:
            raise ValueError("invalid timeout_s")
    if hasattr(os, "geteuid") and not valid_id(os.geteuid()):
        raise PeerRefused("peer credentials malformed")
    if "peer_cred" in options:
        getter = options["peer_cred"]
        options["peer_cred"] = lambda sock: checked_cred(getter(sock))


def create_server(directory: object, handler: Any, *, platform: str | None = None, **kwargs: Any) -> TransportServer:
    """The platform's server; Windows raises ``PlatformNotSupported`` (F40)."""
    if _is_windows(platform):
        return _transport.WindowsControlServer(directory, handler, **kwargs)
    _check_options(directory, kwargs)
    return UnixControlServer(directory, handler, **kwargs)


def create_client(path: object, *, platform: str | None = None, **kwargs: Any) -> TransportClient:
    """The platform's client; Windows raises ``PlatformNotSupported`` (F40)."""
    if _is_windows(platform):
        return _transport.WindowsControlClient(path, **kwargs)
    _check_options(path, kwargs)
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
