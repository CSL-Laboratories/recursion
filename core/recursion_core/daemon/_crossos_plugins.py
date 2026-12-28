"""Cross-OS PluginHost construction, hook composition, and free-threaded GIL enforcement."""

from __future__ import annotations

import collections, hashlib, json, os, sqlite3, stat, sys, threading
import importlib.machinery
import importlib.util
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import FunctionType as _FunctionType

from recursion_core.control import hooks as control_hooks
from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.daemon import (
    _crossos_plugins_install as _install_impl,
    _crossos_plugins_loader as _loader_impl,
)
from recursion_core.daemon._local_endpoint import is_native_win32

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
    from recursion_core.plugin_security import (
        ApprovalGate, ConnectionBreaker, CoreHealth, LoadedPlugin, PluginLoader,
    )
    from recursion_core.plugin_security.loader import _Win32PackageSnapshot

# Resolved on first use so importing this module loads no plugin modules; tests may patch either.
PluginHost: Any = None
GilProbe: Any = None

__all__ = [
    "CrossOSPluginLoaderHost", "build_crossos_plugin_host", "compose_crossos_hooks",
    "default_crossos_plugin_config_dir", "load_crossos_signed_plugins", "open_crossos_revocation_store",
    "wire_crossos_plugin_security",
]

_HOST_EXPORTS = {"CrossOSPluginLoaderHost", "harden_crossos_revocation_sidecars", "open_crossos_revocation_store"}
_mod = sys.modules[__name__]
_FIND_SPEC = importlib.util.find_spec


def __getattr__(name):
    if name not in _HOST_EXPORTS:
        raise AttributeError(name)
    from . import _crossos_plugin_host
    return globals().setdefault(name, getattr(_crossos_plugin_host, name))


def __dir__():
    return sorted(set(globals()) | _HOST_EXPORTS)


_MAX_SIGNATURE_BYTES = 4096
_INSTALL_CACHE_LOCK = threading.Lock()
_INSTALL_CACHE: dict[tuple[bytes, str], dict[str, Any]] = {}
_INSTALL_CACHE_MAX = 8
_WIN32_POOL_LOCK = threading.Lock()
_WIN32_POOL: _Win32PluginPool | None = None


class _Win32PluginPool:
    """Zero-overhead Semaphore-woken warm daemon pool eliminating Future overhead on 3.14t."""

    def __init__(self, *, max_workers: int = 4, idle_timeout_s: float = 30.0) -> None:
        self._max_workers = max_workers
        self._idle_timeout_s = idle_timeout_s
        self._lock = threading.Lock()
        self._idle: list[list[Any]] = []
        self._queue: collections.deque[tuple[Any, ...]] = collections.deque()
        self._workers = 0

    def submit(
        self, fn: Any, args: tuple[Any, ...], results: list[Any], errors: list[BaseException | None],
        idx: int, done: threading.Semaphore,
    ) -> None:
        task = (fn, args, results, errors, idx, done)
        with self._lock:
            if self._idle:
                slot = self._idle.pop()
                slot[1] = task
                slot[0].release()
                return
            if self._workers >= self._max_workers:
                self._queue.append(task)
                return
            self._workers += 1
        try:
            threading.Thread(target=self._run, args=(task,), name="csl-win32-plug", daemon=True).start()
        except BaseException:
            with self._lock:
                self._workers -= 1
            raise

    def _run(self, first_task: tuple[Any, ...]) -> None:
        task: tuple[Any, ...] | None = first_task
        slot: list[Any] = [threading.Semaphore(0), None]
        try:
            while task is not None:
                fn, args, results, errors, idx, done = task
                task = None
                try:
                    results[idx] = fn(*args)
                except BaseException as exc:  # noqa: BLE001
                    errors[idx] = exc
                finally:
                    done.release()
                with self._lock:
                    if self._queue:
                        task = self._queue.popleft()
                        continue
                    slot[1] = None
                    self._idle.append(slot)
                acquired = slot[0].acquire(timeout=self._idle_timeout_s)
                with self._lock:
                    if slot[1] is not None:
                        task = slot[1]
                        slot[1] = None
                        if not acquired:
                            slot[0].acquire(blocking=False)
                        continue
                    if slot in self._idle:
                        self._idle.remove(slot)
                    self._workers -= 1
                    return
        except BaseException:
            with self._lock:
                self._workers -= 1
            raise


def _get_win32_pool() -> _Win32PluginPool:
    global _WIN32_POOL
    pool = _WIN32_POOL
    if pool is None:
        with _WIN32_POOL_LOCK:
            pool = _WIN32_POOL
            if pool is None:
                pool = _Win32PluginPool(max_workers=min(4, max(2, os.cpu_count() or 2)), idle_timeout_s=30.0)
                _WIN32_POOL = pool
    return pool


def default_crossos_plugin_config_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve the installed plugin config directory matching ``plugin_security._entrypoints._config_dir``."""
    env = os.environ if environ is None else environ
    xdg = env.get("XDG_CONFIG_HOME")
    if isinstance(xdg, str) and xdg:
        return Path(xdg) / "recursion"
    home = env.get("HOME")
    return (Path(home) if isinstance(home, str) and home else Path.home()) / ".config" / "recursion"


def _gil_probe_cls() -> Any:
    probe_cls = GilProbe
    if probe_cls is None:
        from recursion_core.plugin_security.runtime import GilProbe as probe_cls
    return probe_cls


def _missing_registrant(name, load):
    # Only shortcut ordinary source installs. Respect patched loaders, zip imports and custom finders.
    find, machinery = importlib.util.find_spec, importlib.machinery
    if (name in sys.modules or getattr(load, "__module__", None) != control_hooks.__name__
            or find is not _FIND_SPEC or getattr(find, "__globals__", None) is not vars(importlib.util)
            or sys.meta_path != [machinery.BuiltinImporter, machinery.FrozenImporter, machinery.PathFinder]):
        return False
    root = os.path.dirname(os.path.dirname(__file__))
    if not os.path.isdir(root) or list(sys.modules["recursion_core"].__path__) != [root]:
        return False
    path = os.path.join(root, *name.split(".")[1:])
    return not (os.path.exists(path + ".py") or os.path.exists(os.path.join(path, "__init__.py")))


def compose_crossos_hooks(
    *, workspace_roots: tuple[str | os.PathLike[str], ...] = (),
) -> control_hooks.Hooks:
    """Compose all installed ``control/hooks.py`` registrants plus ``recursion_loop`` and cross-OS EventStore."""
    from recursion_core.daemon._win32_qos import opt_out_win32_ecoqos

    opt_out_win32_ecoqos()
    hooks = control_hooks.Hooks()
    for name, load in control_hooks._LOADERS:
        try:
            if _missing_registrant(name, load):
                continue
            module = load()
            if module is None:
                continue
            if name == "recursion_core.events.hooks":
                from recursion_core.daemon._crossos_store import open_crossos_event_store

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


class _LazyEmptyLinuxPluginHost:
    """Defer host construction while preserving the empty install observed at boot."""

    _is_lazy_empty_host = True

    def __init__(self, cfg_dir: Path, state_path: Path, opts: dict[str, Any]) -> None:
        self._cfg_dir, self._state_path, self._opts = cfg_dir, state_path, opts
        self._lock = threading.Lock()
        self._host = None
        self._init_error: Exception | None = None
        self._closed = False

    def _ensure_host(self) -> Any:
        with self._lock:
            if self._host is not None:
                return self._host
            if self._init_error is not None:
                raise self._init_error.with_traceback(None) from None
            try:
                from .plugins import PluginHost
                host = PluginHost(self._cfg_dir, self._state_path, **self._opts, _empty_boot_verdict=True)
            except Exception as exc:
                self._init_error = exc
                raise
            if self._closed:
                host.close()
            self._host = host
            return host

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return getattr(self._ensure_host(), name)

    @property
    def registries(self):
        return self._host.registries if self._host is not None else ()

    def route_records(self):
        return self._host.route_records() if self._host is not None else []

    def status(self, plugin_id):
        if self._host is not None:
            return self._host.status(plugin_id)
        if not isinstance(plugin_id, str) or not plugin_id:
            return {"code": "request_invalid", "detail": "plugin_id"}
        return {"code": "plugin_unknown", "detail": plugin_id}

    def inventory(self):
        return self._ensure_host().inventory()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            host = self._host
        if host is not None:
            host.close()


def _refusal(source, code, detail):
    return {"source": os.fspath(source), "plugin_id": None, "state": "refused", "code": code, "detail": detail,
            "findings": [{"stage": "daemon", "code": code, "severity": "refuse", "detail": detail}]}


def build_crossos_plugin_host(
    state_dir: str | os.PathLike[str], *, config_dir: str | os.PathLike[str] | None = None,
    environ: Mapping[str, str] | None = None, plugin_dirs: Sequence[str | os.PathLike[str]] = (),
    plugin_options: Mapping[str, Any] | None = None, wave3b_runtime=None,
) -> PluginHost | _LazyEmptyLinuxPluginHost | CrossOSPluginLoaderHost | None:
    """Attach optional ring resources only after the signed host has been built."""
    from . import _runtime_wave3b
    options = dict(plugin_options or {})
    ring_options = options.pop("ring_options", None)
    host = _build_crossos_plugin_host(state_dir, config_dir=config_dir, environ=environ,
                                      plugin_dirs=plugin_dirs, plugin_options=options)
    if host is None:
        return None
    try:
        if isinstance(host, _LazyEmptyLinuxPluginHost):
            if ring_options is None and (wave3b_runtime is None or wave3b_runtime.cfg.get("ring_options") is None):
                return host
            host = host._ensure_host()
        _runtime_wave3b.plugin_phase(wave3b_runtime, plugin_host=host, **(ring_options or {}))
        return host
    except BaseException:
        host.close()
        raise


def _build_crossos_plugin_host(state_dir, *, config_dir, environ, plugin_dirs, plugin_options):
    """Linux ``PluginHost``; native Windows/macOS ``CrossOSPluginLoaderHost`` (fail-closed on refusal) or ``None``."""
    if not sys.platform.startswith("linux"):
        if (sys.platform == "win32" or os.name == "nt") and not is_native_win32():
            return None
        cfg_dir = Path(config_dir) if config_dir is not None else default_crossos_plugin_config_dir(environ)
        plugins_root = cfg_dir / "plugins"
        extra_dirs = tuple(plugin_dirs or ())
        installed = os.path.lexists(plugins_root)
        if not installed and not extra_dirs:
            return None
        opts = dict(plugin_options or {})
        gate, gil_probe = opts.get("gate"), opts.get("gil_probe")
        from recursion_core.daemon.plugins import PluginRefused
        from recursion_core.plugin_security import (
            CoreHealth, PluginLoader, Refused as SecurityRefused, ReservedEffects, TrustStore,
        )
        from recursion_core.plugin_security._signature_policy import REQUIRE_SIGNED
        records, verification, poisoned = (), "available", False
        if extra_dirs:
            detail = f"explicit plugin_dirs are not supported on {sys.platform}; install signed plugins under {plugins_root}"
            records = tuple(_refusal(d, "plugin_dirs_unsupported_on_platform", detail) for d in extra_dirs)
        if installed:
            try:
                host, _, _ = load_crossos_signed_plugins(
                    cfg_dir, state_dir=state_dir, gate=gate, require_free_threaded=True, gil_probe=gil_probe,
                )
                if records:
                    host.records += records
                return host
            except (SecurityRefused, PluginRefused) as exc:
                poisoned = exc.code == "core_poisoned_gil_enabled"
                detail = getattr(exc, "detail", "") or str(exc)
                records = (_refusal(plugins_root, exc.code, detail), *records)
                if exc.code == "plugin_verification_unavailable":
                    verification = f"unavailable: {detail}"
        health = CoreHealth()
        if poisoned:
            health.poison("gil_enabled_after_load:crossos")
        probe = gil_probe if gil_probe is not None else _gil_probe_cls()()
        loader = PluginLoader(TrustStore({}), {}, ReservedEffects(), health, gil_probe=probe, signature_policy=REQUIRE_SIGNED)
        return _mod.CrossOSPluginLoaderHost(loader, health, probe, gate=gate, records=records, verification=verification)
    state_path = Path(state_dir)
    cfg_dir = Path(config_dir) if config_dir is not None else default_crossos_plugin_config_dir(environ)
    opts = dict(plugin_options or {})
    opts['require_signed'] = True  # forced, never setdefault: no caller option weakens the composed runtime
    dirs = tuple(plugin_dirs or ())
    if (PluginHost is None and not dirs and opts.keys() == {"require_signed"}
            and not os.path.lexists(cfg_dir / "plugins") and not os.path.lexists(cfg_dir / "plugin-generations")):
        return _LazyEmptyLinuxPluginHost(cfg_dir, state_path, opts)
    if dirs or "plugin_dirs" not in opts:
        opts["plugin_dirs"] = dirs
    host_cls = PluginHost
    if host_cls is None:
        from recursion_core.daemon.plugins import PluginHost as host_cls
    return host_cls(cfg_dir, state_path, **opts)


def wire_crossos_plugin_security(hooks: control_hooks.Hooks, *, plugin_host: Any = None, gil_probe: Any = None) -> Any:
    """Require free threading. The provider supplies a real GilProbe when it builds the runtime."""
    from recursion_core.control.mcp import hooks as mcp_hooks

    provider = mcp_hooks.provider_of(hooks)
    if isinstance(plugin_host, _LazyEmptyLinuxPluginHost):
        with plugin_host._lock:
            plugin_host = plugin_host._host
    probe = gil_probe if gil_probe is not None else getattr(plugin_host, "_gil", None)
    if probe is None and GilProbe is not None:
        probe = GilProbe()
    health = plugin_host.health if plugin_host is not None else None
    provider.configure_plugin_security(health=health, gil_probe=probe, require_free_threaded=True)
    return provider


def _bind_helper(fn):
    bound = _FunctionType(fn.__code__, globals(), fn.__name__, fn.__defaults__, fn.__closure__)
    bound.__kwdefaults__ = dict(fn.__kwdefaults__) if fn.__kwdefaults__ is not None else None
    bound.__annotations__ = dict(fn.__annotations__)
    bound.__doc__ = fn.__doc__
    bound.__qualname__ = fn.__qualname__
    bound.__module__ = __name__
    return bound


for _src_mod, _names in (
    (_install_impl, ("_parse_install_bytes", "_decode_and_verify_signature")),
    (_loader_impl, (
        "_win32_refusal_type", "_win32_read_plugin_file", "_win32_verify_and_read_package_files",
        "_win32_prepare_one_plugin", "_load_plugins_win32", "_load_plugins_posix",
    )),
):
    for _fn_name in _names:
        globals()[_fn_name] = _bind_helper(getattr(_src_mod, _fn_name))
del _FunctionType, _install_impl, _loader_impl, _bind_helper, _src_mod, _names, _fn_name


def load_crossos_signed_plugins(
    config_dir: str | os.PathLike[str], *, state_dir: str | os.PathLike[str] | None = None,
    registry: Any = None, gate: ApprovalGate | None = None, breaker: ConnectionBreaker | None = None,
    require_free_threaded: bool = True, gil_probe: Any = None,
) -> tuple[CrossOSPluginLoaderHost, dict[str, LoadedPlugin], int]:
    """Load real Ed25519-signed plugins on free-threaded hosts with kernel ACL/ownership checks.

    Check the GIL, ownership, permissions, install metadata and signatures before execution.
    Optionally bind verified plugins to the tool registry.
    """
    from recursion_core.daemon._win32_qos import opt_out_win32_ecoqos
    from recursion_core.daemon.plugins import PLUGINS_DIR
    from recursion_core.plugin_security import CoreHealth, Refused as SecurityRefused, signing

    opt_out_win32_ecoqos()
    health = CoreHealth()
    probe = gil_probe if gil_probe is not None else _gil_probe_cls()()
    if require_free_threaded and probe.gil_enabled():
        health.poison("gil_enabled_before_load")
        raise SecurityRefused(
            "core_poisoned_gil_enabled",
            "cross-OS signed plugin loading requires free-threaded Python (-X gil=0)",
        )
    if not signing.backend_available():
        exe = sys.executable or ""
        python = f'"{exe}"' if any(c.isspace() for c in exe) else exe or "<the Python that runs Recursion>"
        fallback = f'cryptography missing. Run {python} -m pip install "cryptography>=43"'
        raise SecurityRefused("plugin_verification_unavailable", signing.unavailable_reason() or fallback)
    rev_path = _mod.open_crossos_revocation_store(state_dir, config_dir) if state_dir is not None else None
    plugins_root = os.path.join(os.fspath(config_dir), PLUGINS_DIR)
    if is_native_win32():
        loader, loaded_by_id, trust = _load_plugins_win32(plugins_root, health, probe, revocation_store=rev_path)
    elif os.name != "nt" and sys.platform != "win32":
        loader, loaded_by_id, trust = _load_plugins_posix(plugins_root, health, probe, revocation_store=rev_path)
    else:
        raise SecurityRefused("platform_unsupported", "kernel ownership verification unavailable on simulated platform")

    try:
        records = tuple({
            "source": os.path.join(plugins_root, lp.plugin_id), "plugin_id": lp.plugin_id, "state": "loaded",
            "code": None, "trust": lp.trust, "signer_key_id": lp.signer_key_id, "registry_label": lp.registry_label,
            "permissions": list(lp.permissions), "artifact_sha256": lp.artifact_sha256, "findings": list(lp.findings),
            "provides": [], "containment": "in process, same uid: not contained",
        } for lp in loaded_by_id.values())
        host = _mod.CrossOSPluginLoaderHost(loader, health, probe, gate=gate, records=records, trust=trust)
    except BaseException:
        trust.close()
        raise
    try:
        added = 0
        if registry is not None:
            added = registry.bind_plugin_host(host)
            registry.set_security(gate=gate, breaker=breaker, gil_probe=probe, require_free_threaded=require_free_threaded)
    except BaseException:
        host.close()
        raise
    return host, loaded_by_id, added
