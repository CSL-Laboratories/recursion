"""The per-user daemon's systemd user unit and its stores: install, upgrade, uninstall (lane INSTALL).

Ported from branch cursor/csl-758-daemon-install-b4bd (59b96a7b, CSL-758), not merged; see README.md
for what changed. It writes files under the roots the caller passes and returns the
``systemctl --user`` commands that apply them. It runs none of them.
"""

import sys
import threading as _threading
import types

_LAZY_LOCK = _threading.RLock()
_MISSING = object()
_INSTALL_NAMES = frozenset({"Plan", "ensure_stores", "install", "leftovers", "plan_commands", "uninstall", "upgrade"})
_LAYOUT_NAMES = frozenset({"Owned", "Roots", "owned_paths"})
_UNIT_NAMES = frozenset({
    "DAEMON_MODULE", "MARKER", "STATE_HOME", "STOP_TIMEOUT_S", "UNIT_NAME", "daemon_exec_args", "render_unit",
    "service_fields",
})

__all__ = [
    "DAEMON_MODULE",
    "InstallRefused",
    "MARKER",
    "Owned",
    "Plan",
    "Roots",
    "STATE_HOME",
    "STOP_TIMEOUT_S",
    "UNIT_NAME",
    "daemon_exec_args",
    "ensure_stores",
    "install",
    "leftovers",
    "owned_paths",
    "plan_commands",
    "render_unit",
    "service_fields",
    "uninstall",
    "upgrade",
]

class _DaemonInstallModule(types.ModuleType):
    """Keep ``install`` bound to the exported function after a direct submodule import."""

    def __setattr__(self, name: str, value: object) -> None:
        if (
            name == "install"
            and isinstance(value, types.ModuleType)
            and value.__name__ == f"{self.__name__}.install"
        ):
            fn = getattr(value, "install", None)
            if fn is not None:
                with _LAZY_LOCK:
                    self.__dict__.setdefault(name, fn)
                return
        super().__setattr__(name, value)


sys.modules[__name__].__class__ = _DaemonInstallModule


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name != "InstallRefused" and name not in _INSTALL_NAMES and name not in _LAYOUT_NAMES and name not in _UNIT_NAMES:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _LAZY_LOCK:
        cached = globals().get(name, _MISSING)
        if cached is not _MISSING:
            return cached
    if name == "InstallRefused":
        from .errors import InstallRefused as value
    elif name in _INSTALL_NAMES:
        from .install import Plan, ensure_stores, install, leftovers, plan_commands, uninstall, upgrade

        value = locals()[name]
    elif name in _LAYOUT_NAMES:
        from .layout import Owned, Roots, owned_paths

        value = locals()[name]
    else:
        from .unit import (
            DAEMON_MODULE, MARKER, STATE_HOME, STOP_TIMEOUT_S, UNIT_NAME, daemon_exec_args, render_unit,
            service_fields,
        )

        value = locals()[name]
    with _LAZY_LOCK:
        return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
