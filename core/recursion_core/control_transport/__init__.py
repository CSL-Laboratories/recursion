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
    from .unix import TransportClient, TransportServer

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


_transport = sys.modules[__name__]
_LAZY_SUBMODULES: frozenset[str] = frozenset({
    "_unix_server_lifecycle",
    "framing",
    "handlers",
    "peercred",
    "unix",
})
_LAZY_EXPORTS: dict[str, str] = {
    "Connection": "handlers",
    "with_ping_health": "handlers",
    "PeerCred": "peercred",
    "get_peer_cred": "peercred",
    "TransportClient": "unix",
    "TransportServer": "unix",
    "UnixControlClient": "unix",
    "UnixControlServer": "unix",
    "refuse_remote_bind": "unix",
    "WindowsControlClient": "windows",
    "WindowsControlServer": "windows",
}


def _load_submodule(submod: str) -> Any:
    import importlib

    if submod == "handlers":
        return importlib.import_module(".handlers", __package__)
    if submod == "peercred":
        return importlib.import_module(".peercred", __package__)
    if submod == "unix":
        return importlib.import_module(".unix", __package__)
    if submod == "windows":
        return importlib.import_module(".windows", __package__)
    if submod == "framing":
        return importlib.import_module(".framing", __package__)
    if submod == "_unix_server_lifecycle":
        return importlib.import_module("._unix_server_lifecycle", __package__)
    raise AttributeError(submod)


def __getattr__(name: str) -> Any:
    if name in _LAZY_SUBMODULES:
        return _load_submodule(name)
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(name)
    return getattr(_load_submodule(target), name)


def __dir__():
    return sorted(set(globals()).union(__all__, _LAZY_SUBMODULES))


def _is_windows(platform: str) -> bool:
    return platform.startswith("win") or platform == "cygwin"


def create_server(directory: object, handler: Any, *, platform: str | None = None, **kwargs: Any) -> TransportServer:
    """The platform's server; Windows raises ``PlatformNotSupported`` (F40)."""
    if _is_windows(platform or sys.platform):
        return _transport.WindowsControlServer(directory, handler, **kwargs)
    return _transport.UnixControlServer(directory, handler, **kwargs)


def create_client(path: object, *, platform: str | None = None, **kwargs: Any) -> TransportClient:
    """The platform's client; Windows raises ``PlatformNotSupported`` (F40)."""
    if _is_windows(platform or sys.platform):
        return _transport.WindowsControlClient(path, **kwargs)
    return _transport.UnixControlClient(path, **kwargs)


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
