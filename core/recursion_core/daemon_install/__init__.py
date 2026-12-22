"""The per-user daemon's systemd user unit and its stores: install, upgrade, uninstall (lane INSTALL).

Ported from branch cursor/csl-758-daemon-install-b4bd (59b96a7b, CSL-758), not merged; see README.md
for what changed. It writes files under the roots the caller passes and returns the
``systemctl --user`` commands that apply them. It runs none of them.
"""

import sys
import types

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
            if name in self.__dict__ and not isinstance(self.__dict__[name], types.ModuleType):
                return  # keep an explicit override (or the already-bound function)
            fn = getattr(value, "install", None)
            if fn is not None:
                super().__setattr__(name, fn)
                return
        super().__setattr__(name, value)


sys.modules[__name__].__class__ = _DaemonInstallModule


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name == "InstallRefused":
        from .errors import InstallRefused
    elif name in {"Plan", "ensure_stores", "install", "leftovers", "plan_commands", "uninstall", "upgrade"}:
        from .install import Plan, ensure_stores, install, leftovers, plan_commands, uninstall, upgrade
    elif name in {"Owned", "Roots", "owned_paths"}:
        from .layout import Owned, Roots, owned_paths
    elif name in {
        "DAEMON_MODULE", "MARKER", "STATE_HOME", "STOP_TIMEOUT_S", "UNIT_NAME", "daemon_exec_args", "render_unit",
        "service_fields",
    }:
        from .unit import (
            DAEMON_MODULE, MARKER, STATE_HOME, STOP_TIMEOUT_S, UNIT_NAME, daemon_exec_args, render_unit,
            service_fields,
        )
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return globals().setdefault(name, locals()[name])


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
