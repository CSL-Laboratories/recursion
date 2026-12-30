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


# The longest wait, in whole seconds, a socket takes on every platform: Windows refuses more milliseconds than a C int.
MAX_CLIENT_TIMEOUT_S = (2**31 - 1) // 1000
# The length header of a frame is four bytes.
MAX_CLIENT_FRAME_BYTES = 2**32 - 1


def _check_client_limits(limits: dict[str, Any]) -> None:
    """``ValueError`` for a ``timeout_s`` or ``max_frame_bytes`` that is given and is not a usable bound.

    Types are compared by identity: a bool, a subclass or an object posing as a number is refused before
    any of its own code runs. NaN fails the range test, as every comparison with it is false.
    """
    if "timeout_s" in limits:
        value = limits["timeout_s"]
        if not ((type(value) is int or type(value) is float) and 0 < value <= MAX_CLIENT_TIMEOUT_S):
            raise ValueError("timeout_s must be a finite, positive number of seconds (an int or a float, not a "
                             f"bool), at most {MAX_CLIENT_TIMEOUT_S}")
    if "max_frame_bytes" in limits:
        value = limits["max_frame_bytes"]
        if not (type(value) is int and 0 < value <= MAX_CLIENT_FRAME_BYTES):
            raise ValueError(f"max_frame_bytes must be a whole number from 1 to {MAX_CLIENT_FRAME_BYTES}")


def create_client(path: object, *, platform: str | None = None, **kwargs: Any) -> TransportClient:
    """The platform's client; Windows raises ``PlatformNotSupported`` (F40).

    A bad ``timeout_s`` or ``max_frame_bytes`` is a ``ValueError`` on every platform, before anything connects.
    """
    _check_client_limits(kwargs)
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
