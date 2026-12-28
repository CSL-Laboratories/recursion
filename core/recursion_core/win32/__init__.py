"""Windows state directory and the one-daemon-per-user lock.

``_api`` holds the ctypes declarations. It is imported only when ``os.name == 'nt'``
and a caller asks for the real backend. Importing this package does not load a
Windows DLL.
"""
from __future__ import annotations

import sys as _sys

_EXPORTS = {
    "UserLock": "lock",
    "Win32Refused": "paths",
    "ensure_state_dir": "paths",
    "open_state_dir": "paths",
}
_SUBMODULES = frozenset(_EXPORTS.values())

__all__ = ["UserLock", "Win32Refused", "ensure_state_dir", "open_state_dir"]


def _load(module: str):
    if module == "lock":
        import recursion_core.win32.lock  # noqa: F401
    elif module == "paths":
        import recursion_core.win32.paths  # noqa: F401
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {module!r}")
    return _sys.modules[f"{__name__}.{module}"]


def __getattr__(name: str):
    module = _EXPORTS.get(name)
    if module is not None:
        return getattr(_load(module), name)
    if name in _SUBMODULES:
        return _load(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__) | _SUBMODULES)
