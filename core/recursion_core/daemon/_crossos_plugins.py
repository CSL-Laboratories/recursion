"""Cross-OS PluginHost construction, hook composition, and free-threaded GIL enforcement."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from recursion_core.control import hooks as control_hooks
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.daemon._crossos_store import open_crossos_event_store
from recursion_core.daemon.plugins import PluginHost
from recursion_core.plugin_security.runtime import GilProbe

__all__ = [
    "build_crossos_plugin_host",
    "compose_crossos_hooks",
    "default_crossos_plugin_config_dir",
    "wire_crossos_plugin_security",
]


def default_crossos_plugin_config_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve the installed plugin config directory matching ``plugin_security._entrypoints._config_dir``."""
    env = os.environ if environ is None else environ
    xdg = env.get("XDG_CONFIG_HOME")
    if isinstance(xdg, str) and xdg:
        return Path(xdg) / "recursion"
    home = env.get("HOME")
    if isinstance(home, str) and home:
        return Path(home) / ".config" / "recursion"
    return Path.home() / ".config" / "recursion"


def compose_crossos_hooks(
    *, workspace_roots: tuple[str | os.PathLike[str], ...] = (),
) -> control_hooks.Hooks:
    """Compose all installed ``control/hooks.py`` registrants plus ``recursion_loop`` and cross-OS EventStore."""
    hooks = control_hooks.Hooks()
    for name, load in control_hooks._LOADERS:
        try:
            module = load()
            if module is None:
                continue
            if name == "recursion_core.events.hooks":
                hooks.set("event_store", open_crossos_event_store)
            elif name == "recursion_core.routes.driver_hooks":
                module.register(hooks, include_direct_loop=True)
            elif name == "recursion_core.workspace.hooks" and workspace_roots:
                module.install(hooks, module.WorkspaceFlightService(workspace_roots=workspace_roots))
            else:
                module.register(hooks)
        except control_hooks.HookError:
            raise
        except Exception as exc:
            raise control_hooks.HookError(f"registrant {name}: {type(exc).__name__}: {exc}") from exc
    hooks.freeze()
    return hooks


def build_crossos_plugin_host(
    state_dir: str | os.PathLike[str],
    *,
    config_dir: str | os.PathLike[str] | None = None,
    environ: Mapping[str, str] | None = None,
    plugin_dirs: Sequence[str | os.PathLike[str]] = (),
    plugin_options: Mapping[str, Any] | None = None,
) -> PluginHost | None:
    """Construct a real ``PluginHost`` on Linux, or ``None`` on Windows/macOS (Option A)."""
    if not sys.platform.startswith("linux"):
        return None
    state_path = Path(state_dir)
    cfg_dir = Path(config_dir) if config_dir is not None else default_crossos_plugin_config_dir(environ)
    opts = dict(plugin_options or {})
    dirs = tuple(plugin_dirs or ())
    if dirs or "plugin_dirs" not in opts:
        opts["plugin_dirs"] = dirs
    return PluginHost(cfg_dir, state_path, **opts)


def wire_crossos_plugin_security(
    hooks: control_hooks.Hooks,
    *,
    plugin_host: Any = None,
    gil_probe: Any = None,
) -> Any:
    """Enforce ``require_free_threaded=True`` with a real ``GilProbe`` on the composed daemon runtime."""
    provider = mcp_hooks.provider_of(hooks)
    probe = gil_probe if gil_probe is not None else (getattr(plugin_host, "_gil", None) or GilProbe())
    health = plugin_host.health if plugin_host is not None else None
    provider.runtime.plugins.set_security(
        health=health,
        gil_probe=probe,
        require_free_threaded=True,
    )
    return provider
