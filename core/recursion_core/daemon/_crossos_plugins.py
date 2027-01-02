"""Cross-OS PluginHost construction, hook composition, and free-threaded GIL enforcement."""

from __future__ import annotations

import hashlib, importlib.machinery, importlib.util, json, os, sqlite3, stat, sys, threading, weakref
from collections.abc import Mapping, Sequence
from pathlib import Path

from recursion_core.control import hooks as control_hooks
from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.daemon._local_endpoint import is_native_win32
from recursion_core.daemon._plugin_pool import _Win32PluginPool, _get_win32_pool

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
    from recursion_core.plugin_security import ApprovalGate, ConnectionBreaker, CoreHealth, LoadedPlugin, PluginLoader
    from recursion_core.plugin_security.loader import _Win32PackageSnapshot

# Resolved on first use so importing this module loads no plugin modules; tests may patch either.
PluginHost: Any = None
GilProbe: Any = None

__all__ = ["CrossOSPluginLoaderHost", "build_crossos_plugin_host", "compose_crossos_hooks",
           "default_crossos_plugin_config_dir", "load_crossos_signed_plugins",
           "open_crossos_revocation_store", "wire_crossos_plugin_security"]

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
_MAX_PACKAGE_BYTES = 256 * 1024 * 1024  # one package's files, all held in memory until it is loaded
_INSTALL_CACHE_LOCK = threading.Lock()
_INSTALL_CACHE: dict[tuple[bytes, str], dict[str, Any]] = {}
_INSTALL_CACHE_MAX = 8

def default_crossos_plugin_config_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve the installed plugin config directory matching ``plugin_security._entrypoints._config_dir``."""
    env = os.environ if environ is None else environ
    xdg = env.get("XDG_CONFIG_HOME")
    if isinstance(xdg, str) and xdg:
        return Path(xdg) / "recursion"
    home = env.get("HOME")
    return (Path(home) if isinstance(home, str) and home else Path.home()) / ".config" / "recursion"

def _path_tuple(paths, name):
    # One str is a sequence of its characters: "/srv" would name "/" and folders of the working directory.
    found = () if isinstance(paths, (str, bytes)) else tuple(paths or ())
    if paths and not found:
        raise TypeError(f"{name} must be a sequence of non-empty paths")
    for path in found:
        if not os.fspath(path):
            raise TypeError(f"{name} must be a sequence of non-empty paths")
    return found

def _gil_probe_cls() -> Any:
    probe_cls = GilProbe
    if probe_cls is None:
        from recursion_core.plugin_security.runtime import GilProbe as probe_cls
    return probe_cls

def _registrant_on_disk(name, load) -> bool | None:
    """Whether the registrant's source is installed, decided without importing its parent package.

    ``None`` is undecided: only ordinary source installs are answered here. An already imported registrant, a
    patched loader, a zip import and any other finder go the normal way, through ``load``.
    """
    find, machinery = importlib.util.find_spec, importlib.machinery
    builtin, frozen, paths = machinery.BuiltinImporter, machinery.FrozenImporter, machinery.PathFinder
    standard = [[builtin, frozen, paths]]
    win_reg = getattr(machinery, "WindowsRegistryFinder", None)
    if win_reg is not None:
        standard.append([builtin, frozen, win_reg, paths])
    if (name in sys.modules or getattr(load, "__module__", None) != control_hooks.__name__
            or find is not _FIND_SPEC or getattr(find, "__globals__", None) is not vars(importlib.util)
            or sys.meta_path not in standard):
        return None
    root = os.path.dirname(os.path.dirname(__file__))
    if not os.path.isdir(root) or list(sys.modules["recursion_core"].__path__) != [root]:
        return None
    path = os.path.join(root, *name.split(".")[1:])
    return os.path.exists(path + ".py") or os.path.exists(os.path.join(path, "__init__.py"))

def _missing_registrant(name, load):
    return _registrant_on_disk(name, load) is False

class _LazyRoutingService:
    name, ready = "routing", False
    _handler, _lock = None, threading.Lock()

    def start(self, context): self.ready = True
    def stop(self, context): self.ready = False

    def handle(self, ctx, params):
        with self._lock:
            if self._handler is None:
                from recursion_core.routing.hooks import RoutingExplainService
                self._handler = RoutingExplainService().handle
        return self._handler(ctx, params)

class _LazyPluginBrokerService:
    """Stands in for ``plugin_security.host_hooks.PluginBrokerService`` until something asks for the broker."""
    name = "plugin_broker"

    def __init__(self, hooks):
        self._hooks_ref = weakref.ref(hooks)  # the composition holds this service: no strong reference back
        self._lock = threading.Lock()
        self._real, self._ready, self._started_ctx = None, False, None

    @property
    def ready(self) -> bool:
        real = self._real
        return self._ready if real is None else real.ready

    def start(self, context):
        with self._lock:
            if self._real is None:
                self._ready, self._started_ctx = True, context
            else:
                self._real.start(context)

    def stop(self, context):
        with self._lock:
            self._ready, self._started_ctx, real = False, None, self._real
        if real is not None:
            real.stop(context)  # waits for the plugin hosts to end, so not under the lock

    def _materialize(self):
        with self._lock:
            if self._real is not None:
                return self._real
            from recursion_core.plugin_security import host_hooks
            real = host_hooks.PluginBrokerService()
            if self._ready:
                real.start(self._started_ctx)
            self._real, self._started_ctx = real, None
            hooks = self._hooks_ref()
            if hooks is not None:
                host_hooks._SERVICES[hooks] = real
            return real

    def configure(self, **options):
        self._materialize().configure(**options)

    @property
    def broker(self):
        return self._materialize().broker

def compose_crossos_hooks(*, workspace_roots: tuple[str | os.PathLike[str], ...] = ()) -> control_hooks.Hooks:
    """Compose all installed ``control/hooks.py`` registrants plus ``recursion_loop`` and cross-OS EventStore."""
    from recursion_core.daemon._win32_qos import opt_out_win32_ecoqos
    workspace_roots = _path_tuple(workspace_roots, "workspace_roots")
    opt_out_win32_ecoqos()
    hooks = control_hooks.Hooks()
    for name, load in control_hooks._LOADERS:
        try:
            on_disk = _registrant_on_disk(name, load)
            if on_disk is False:
                continue
            if on_disk and name == "recursion_core.plugin_security.host_hooks":
                hooks.service(_LazyPluginBrokerService(hooks))
                continue
            if (name == "recursion_core.routing.hooks" and name not in sys.modules
                    and getattr(load, "__module__", None) == control_hooks.__name__):
                service = _LazyRoutingService()
                hooks.service(service)
                hooks.methods.register("route.explain", service.handle)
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
        if type(plugin_id) is not str or not plugin_id:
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
    options = dict(plugin_options) if plugin_options else {}
    plugin_dirs = _path_tuple(plugin_dirs, "plugin_dirs")
    if "plugin_dirs" in options:
        options["plugin_dirs"] = _path_tuple(options["plugin_dirs"], "plugin_dirs")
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
        from . import _runtime_wave3b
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
        opts = plugin_options if type(plugin_options) is dict else dict(plugin_options or {})
        gate, gil_probe = opts.get("gate"), opts.get("gil_probe")
        from recursion_core.daemon.plugins import PluginRefused
        from recursion_core.plugin_security import (
            CoreHealth, PluginLoader, Refused as SecurityRefused, ReservedEffects, TrustStore)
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
    opts = dict(plugin_options, require_signed=True) if plugin_options else {"require_signed": True}
    dirs = tuple(plugin_dirs or ())
    if (PluginHost is None and not dirs and len(opts) == 1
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

def _each_key_once(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("duplicate key")
    return found

def _parse_install_bytes(raw: bytes | None, path_label: str) -> dict[str, Any]:
    """Parse and strictly validate ``install.json`` with full ``daemon.plugins.read_install`` parity."""
    if raw is None:
        from recursion_core.plugin_security import ReservedEffects
        return {"trusted_keys": {}, "grants": {}, "reserved": ReservedEffects(),
                "authority_anchor": None, "registry_labels": {}}
    cache_key = (raw, path_label)
    cached = _INSTALL_CACHE.get(cache_key)
    if cached is not None:
        return {"trusted_keys": cached["trusted_keys"].copy(), "grants": cached["grants"].copy(),
                "reserved": cached["reserved"], "authority_anchor": cached["authority_anchor"],
                "registry_labels": cached["registry_labels"].copy()}
    from recursion_core.daemon.plugins import (
        SIGNER_KEY_ID_INVALID_TEXT, PluginRefused, _GRANT_KEYS, _INSTALL_KEYS, _registry_labels)
    from recursion_core.plugin_security import Grant, Refused as SecurityRefused, ReservedEffects
    from recursion_core.plugin_security.manifest import GRANT_KEY_ID_RULES, PERMISSIONS_V1, SHOWN_VALUE_CHARS
    invalid = "plugin_install_config_invalid"
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_each_key_once)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SecurityRefused(invalid, "not JSON") from None
    if not isinstance(data, dict) or not _INSTALL_KEYS.issuperset(data):
        raise SecurityRefused(invalid, "unknown field")
    keys = data.get("trusted_keys", {})
    if not isinstance(keys, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in keys.items()):
        raise SecurityRefused(invalid, "trusted_keys")
    grants: dict[str, Grant] = {}
    listed = data.get("grants", [])
    if not isinstance(listed, list):
        raise SecurityRefused(invalid, "grants")
    id_rules = GRANT_KEY_ID_RULES.items()
    for item in listed:
        if (not isinstance(item, dict) or not _GRANT_KEYS.issuperset(item)
                or "plugin_id" not in item or "artifact_sha256" not in item or "permissions" not in item):
            raise SecurityRefused(invalid, "grant fields")
        plugin_id, digest = item["plugin_id"], item["artifact_sha256"]
        perms, signer = item["permissions"], item.get("signer_key_id")
        acknowledged = item.get("unsigned_order_acknowledged", False)
        generation = item.get("order_after_revocation_generation")
        if not isinstance(plugin_id, str) or not isinstance(digest, str) or not isinstance(perms, list):
            raise SecurityRefused(invalid, "grant value")
        for permission in perms:
            if permission not in PERMISSIONS_V1:
                raise SecurityRefused(invalid, "grant value")
        if (type(acknowledged) is not bool or (generation is not None and type(generation) is not int)
                or plugin_id in grants):
            raise SecurityRefused(invalid, "grant value")
        refused = [name for name, rule in id_rules if not rule(item.get(name))]
        if "signer_key_id" in refused:
            raise SecurityRefused(invalid, SIGNER_KEY_ID_INVALID_TEXT % (ascii(plugin_id)[:SHOWN_VALUE_CHARS], path_label))
        if refused:
            raise SecurityRefused(invalid, "grant value")
        grants[plugin_id] = Grant(plugin_id, digest, signer, tuple(perms), acknowledged,
                                  item.get("order_after_revoked_key"), generation,
                                  developer_key_id=item.get("developer_key_id"))
    reserved = data.get("reserved", {})
    if not isinstance(reserved, dict) or not reserved.keys() <= {"hosts", "credential_prefixes"}:
        raise SecurityRefused(invalid, "reserved")
    hosts, prefixes = reserved.get("hosts", []), reserved.get("credential_prefixes", [])
    if (not isinstance(hosts, list) or not isinstance(prefixes, list)
            or not all(isinstance(v, str) and v for group in (hosts, prefixes) for v in group)):
        raise SecurityRefused(invalid, "reserved")
    anchor = data.get("authority_anchor")
    if not (anchor is None or isinstance(anchor, str)):
        raise SecurityRefused(invalid, "authority_anchor")
    if not isinstance(data.get("pins", {}), dict):
        raise SecurityRefused(invalid, "pins")
    try:
        labels = _registry_labels(data.get("registry_labels", {}))
    except PluginRefused as exc:
        raise SecurityRefused(exc.code, exc.detail) from None
    parsed = {"trusted_keys": keys, "grants": grants,
              "reserved": ReservedEffects(frozenset(hosts), tuple(prefixes)),
              "authority_anchor": anchor, "registry_labels": labels}
    with _INSTALL_CACHE_LOCK:
        if cache_key not in _INSTALL_CACHE and len(_INSTALL_CACHE) >= _INSTALL_CACHE_MAX:
            _INSTALL_CACHE.pop(next(iter(_INSTALL_CACHE)))
        _INSTALL_CACHE[cache_key] = {"trusted_keys": keys.copy(), "grants": grants.copy(),
                                     "reserved": parsed["reserved"], "authority_anchor": anchor,
                                     "registry_labels": dict(labels)}
    return parsed

def _win32_refusal_type():
    try:
        from recursion_core.win32.paths import Win32Refused
    except ImportError as exc:
        from recursion_core.plugin_security import Refused
        raise Refused("plugin_directory_untrusted", "Windows path validation unavailable") from exc
    return Win32Refused

def _win32_read_plugin_file(
    real: Any, dir_h: object, leaf: str, sid: str, allowed_owners: frozenset[str],
    max_bytes: int, *, label: str, missing_ok: bool = False, vol_serial: int | None = None,
) -> bytes | None:
    from recursion_core.daemon._local_endpoint_win32 import win32_read_verified_file_in_dir
    from recursion_core.plugin_security import Refused as SecurityRefused
    Win32Refused = _win32_refusal_type()
    try:
        return win32_read_verified_file_in_dir(real, dir_h, leaf, sid, allowed_owners, max_bytes,
                                               missing_ok=missing_ok, verified_volume_serial=vol_serial)
    except FileNotFoundError:
        raise SecurityRefused("plugin_file_missing", label) from None
    except Win32Refused as exc:
        if exc.reason == "file_too_large":
            raise SecurityRefused("plugin_file_too_large", f"{label}: exceeds {max_bytes} bytes") from None
        raise SecurityRefused("plugin_file_untrusted", f"{label}: {exc.reason}") from None
    except InsecureSocketPath as exc:
        raise SecurityRefused("plugin_file_untrusted", f"{label}: {exc}") from None
    except OSError as exc:
        raise SecurityRefused("plugin_file_unreadable", f"{label}: {type(exc).__name__}") from None

def _win32_verify_and_read_package_files(
    real: Any, pkg_h: object, pkg_dir: str, dir_name: str, parsed_manifest: Any, sid: str,
    allowed_owners: frozenset[str], *, vol_serial: int | None = None,
) -> tuple[bytes, _Win32PackageSnapshot]:
    """Kernel-verify owner, strict user-only DACL, non-reparse, and links == 1 for all package files on Win32."""
    from recursion_core.daemon._local_endpoint_win32 import win32_list_verified_dir, win32_open_verified_subdir
    from recursion_core.plugin_security import Refused as SecurityRefused
    from recursion_core.plugin_security.limits import ARTIFACT, MAX_ARTIFACT_BYTES
    from recursion_core.plugin_security.loader import _Win32PackageSnapshot
    Win32Refused = _win32_refusal_type()
    files_bytes: dict[str, bytes] = {}
    dir_entries: dict[str, list[tuple[str, bool]]] = {}
    open_subdirs: dict[str, object] = {}
    room = _MAX_PACKAGE_BYTES
    try:
        for rel_path, _digest in parsed_manifest.files:
            parent, sep, leaf = rel_path.rpartition("/")
            cur_h = open_subdirs.get(parent) if sep else pkg_h
            if cur_h is None and sep:
                cur_h, prefix = pkg_h, ""
                for index, seg in enumerate(parent.split("/")):
                    prefix = f"{prefix}/{seg}" if index else seg
                    handle = open_subdirs.get(prefix)
                    if handle is None:
                        try:
                            handle = win32_open_verified_subdir(
                                real, cur_h, seg, sid, allowed_owners, verified_volume_serial=vol_serial, list_dir=True,
                            )
                        except (InsecureSocketPath, Win32Refused, OSError) as exc:
                            raise SecurityRefused("plugin_directory_untrusted", f"{dir_name}/{prefix}: {exc}") from None
                        open_subdirs[prefix] = handle
                    cur_h = handle
            data = _win32_read_plugin_file(real, cur_h, leaf, sid, allowed_owners, MAX_ARTIFACT_BYTES,
                                           label=f"{dir_name}/{rel_path}", vol_serial=vol_serial)
            assert data is not None
            room -= len(data)
            if room < 0:
                raise SecurityRefused("plugin_file_too_large", f"{dir_name}: package exceeds {_MAX_PACKAGE_BYTES} bytes")
            files_bytes[rel_path] = data
        artifact_bytes = files_bytes.get(ARTIFACT)
        if artifact_bytes is None:
            artifact_bytes = _win32_read_plugin_file(real, pkg_h, ARTIFACT, sid, allowed_owners, MAX_ARTIFACT_BYTES,
                                                     label=f"{dir_name}/{ARTIFACT}", vol_serial=vol_serial)
            assert artifact_bytes is not None
        try:
            dir_entries[""] = [(n, d) for n, d, _r in win32_list_verified_dir(pkg_h, fallback_path=pkg_dir)]
            for rel_dir, sub_h in open_subdirs.items():
                path = os.path.join(pkg_dir, *rel_dir.split("/"))
                dir_entries[rel_dir] = [(n, d) for n, d, _r in win32_list_verified_dir(sub_h, fallback_path=path)]
        except OSError as exc:
            raise SecurityRefused("plugin_dir_unreadable", f"{dir_name}: {type(exc).__name__}") from None
        return artifact_bytes, _Win32PackageSnapshot(files_bytes=files_bytes, dir_entries=dir_entries)
    finally:
        for sub_h in reversed(open_subdirs.values()):
            real.release_handle(sub_h)

def _decode_and_verify_signature(
    dir_name: str, manifest_bytes: bytes, sig_bytes: bytes | None, loader: PluginLoader,
) -> tuple[Any, str]:
    from recursion_core.plugin_security._signature_policy import (
        REQUIRE_SIGNED, decode_signature_bytes, enforce_signature_policy)
    if sig_bytes is None:  # signature_missing precedence: no verify call without a signature
        enforce_signature_policy(policy=REQUIRE_SIGNED, signature_present=False, trust_state="unsigned",
                                 reason="signature_missing", label=dir_name)
    sig = decode_signature_bytes(sig_bytes, label=dir_name)
    parsed_manifest, trust_state, _kid, reason = loader.verify_signed_manifest(manifest_bytes, sig)
    enforce_signature_policy(policy=REQUIRE_SIGNED, signature_present=True, trust_state=trust_state,
                             reason=reason, label=dir_name)
    return parsed_manifest, sig

def _win32_prepare_one_plugin(
    real: Any, root_h: object, dir_name: str, pkg_dir: str, sid: str, allowed_owners: frozenset[str],
    vol_serial: int | None, loader: PluginLoader, labels: Mapping[str, str],
) -> tuple[bytes, str, bytes, str | None, _Win32PackageSnapshot]:
    """Kernel-verify one plugin package directory, verify its Ed25519 signature, and snapshot its files."""
    from recursion_core.daemon._local_endpoint_win32 import win32_open_verified_subdir
    from recursion_core.daemon.plugins import MANIFEST, SIGNATURE
    from recursion_core.plugin_security import Refused as SecurityRefused
    from recursion_core.plugin_security.limits import MAX_MANIFEST_BYTES
    Win32Refused = _win32_refusal_type()
    try:
        pkg_h = win32_open_verified_subdir(real, root_h, dir_name, sid, allowed_owners,
                                           verified_volume_serial=vol_serial, list_dir=True)
    except (InsecureSocketPath, Win32Refused, OSError) as exc:
        raise SecurityRefused("plugin_directory_untrusted", f"{dir_name}: {exc}") from None
    try:
        manifest_bytes = _win32_read_plugin_file(real, pkg_h, MANIFEST, sid, allowed_owners, MAX_MANIFEST_BYTES,
                                                 label=f"{dir_name}/{MANIFEST}", vol_serial=vol_serial)
        assert manifest_bytes is not None
        sig_bytes = _win32_read_plugin_file(real, pkg_h, SIGNATURE, sid, allowed_owners, _MAX_SIGNATURE_BYTES,
                                            label=f"{dir_name}/{SIGNATURE}", missing_ok=True, vol_serial=vol_serial)
        parsed_manifest, sig = _decode_and_verify_signature(dir_name, manifest_bytes, sig_bytes, loader)
        artifact_bytes, snapshot = _win32_verify_and_read_package_files(
            real, pkg_h, pkg_dir, dir_name, parsed_manifest, sid, allowed_owners, vol_serial=vol_serial,
        )
    finally:
        real.release_handle(pkg_h)
    label = labels.get(hashlib.sha256(manifest_bytes).hexdigest()) if labels else None
    return manifest_bytes, sig, artifact_bytes, label, snapshot

def _load_plugins_win32(
    plugins_root: str, health: CoreHealth, probe: GilProbe, *, revocation_store: str | None = None,
) -> tuple[PluginLoader, dict[str, LoadedPlugin], Any]:
    from recursion_core.daemon._local_endpoint_win32 import win32_list_verified_dir, win32_open_verified_directory
    from recursion_core.daemon.plugins import INSTALL_FILE, MAX_INSTALL_BYTES
    from recursion_core.plugin_security import PluginLoader, Refused as SecurityRefused, TrustStore
    from recursion_core.plugin_security._signature_policy import REQUIRE_SIGNED
    Win32Refused = _win32_refusal_type()
    try:
        real, root_h, sid, allowed_owners, vol_serial = win32_open_verified_directory(plugins_root, list_dir=True)
    except (InsecureSocketPath, Win32Refused, OSError) as exc:
        raise SecurityRefused("plugin_directory_untrusted", f"{plugins_root}: {exc}") from None
    trust: Any = None
    try:
        parallel = not probe.gil_enabled()
        install_path = os.path.join(plugins_root, INSTALL_FILE)
        raw_install = _win32_read_plugin_file(real, root_h, INSTALL_FILE, sid, allowed_owners, MAX_INSTALL_BYTES,
                                              label=install_path, missing_ok=True, vol_serial=vol_serial)
        install = _parse_install_bytes(raw_install, install_path)
        try:
            trust = TrustStore(install["trusted_keys"], revocation_store=revocation_store)
        except (OSError, sqlite3.Error) as exc:
            raise SecurityRefused("revocation_store_invalid", type(exc).__name__) from None
        # SQLite may have just made -wal/-shm with the token default DACL; protect them (``trust`` closes on refusal).
        _mod.harden_crossos_revocation_sidecars(revocation_store)
        labels: Mapping[str, str] = install["registry_labels"]
        loader = PluginLoader(trust, install["grants"], install["reserved"], health, gil_probe=probe,
                              signature_policy=REQUIRE_SIGNED)
        loaded_by_id: dict[str, LoadedPlugin] = {}
        try:
            entries = win32_list_verified_dir(root_h, fallback_path=plugins_root)
            candidate_dirs = [(name, os.path.join(plugins_root, name))
                              for name, is_dir, is_reparse in entries if is_dir or is_reparse]
        except OSError as exc:
            raise SecurityRefused("plugin_dir_unreadable", type(exc).__name__) from None
        if len(candidate_dirs) >= 2 and parallel:
            pool = _get_win32_pool()
            n_tail = len(candidate_dirs) - 1
            results: list[Any] = [None] * n_tail
            errors: list[BaseException | None] = [None] * n_tail
            dones = [threading.Semaphore(0) for _ in range(n_tail)]
            accepted = [False] * n_tail
            first_exc: BaseException | None = None
            try:
                for idx, done in enumerate(dones):
                    dir_name, pkg_dir = candidate_dirs[idx + 1]
                    args = (real, root_h, dir_name, pkg_dir, sid, allowed_owners, vol_serial, loader, labels)
                    pool.submit(_win32_prepare_one_plugin, args, results, errors, idx, done, accepted=accepted)
                try:
                    dir_name, pkg_dir = candidate_dirs[0]
                    first = _win32_prepare_one_plugin(real, root_h, dir_name, pkg_dir, sid, allowed_owners,
                                                      vol_serial, loader, labels)
                except BaseException as exc:
                    first_exc = exc
            finally:
                for idx, done in enumerate(dones):
                    # An interrupt while waiting is kept for later: root_h stays open until every worker is done.
                    while accepted[idx] and results[idx] is None and errors[idx] is None:
                        try:
                            done.acquire()
                            break
                        except BaseException as exc:
                            first_exc = exc if first_exc is None else first_exc
            if first_exc is not None:
                raise first_exc
            for error in errors:
                if error is not None:
                    raise error
            prepared = [first, *results]
        else:
            prepared = [_win32_prepare_one_plugin(real, root_h, name, path, sid, allowed_owners, vol_serial, loader, labels)
                        for name, path in candidate_dirs]
        for manifest_bytes, sig, artifact_bytes, label, snapshot in prepared:
            loaded = loader.load(manifest_bytes, sig, artifact_bytes, registry_label=label, package_dir=snapshot)
            loaded_by_id[loaded.plugin_id] = loaded
        return loader, loaded_by_id, trust
    except BaseException:
        if trust is not None:
            trust.close()  # no SQLite revocation handle outlives a refused load
        raise
    finally:
        real.release_handle(root_h)

def _load_plugins_posix(
    plugins_root: str, health: CoreHealth, probe: GilProbe, *, revocation_store: str | None = None,
) -> tuple[PluginLoader, dict[str, LoadedPlugin], Any]:
    from recursion_core.daemon.plugins import MANIFEST, SIGNATURE, PluginRefused, plugin_directory_verdict, read_install
    from recursion_core.plugin_security import PluginLoader, Refused as SecurityRefused, TrustStore
    from recursion_core.plugin_security._signature_policy import REQUIRE_SIGNED
    from recursion_core.plugin_security.limits import ARTIFACT, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES
    from recursion_core.plugin_security.loader import _FolderTree, _owned_by_operator, read_verified_posix_file
    root_path = Path(plugins_root)
    refusal = plugin_directory_verdict(root_path)
    if refusal is not None:
        raise SecurityRefused(refusal.code, refusal.detail)
    try:
        install = read_install(root_path)
    except PluginRefused as exc:
        raise SecurityRefused(exc.code, exc.detail) from None
    try:
        trust = TrustStore(install["trusted_keys"], revocation_store=revocation_store)
    except (OSError, sqlite3.Error) as exc:
        raise SecurityRefused("revocation_store_invalid", type(exc).__name__) from None
    try:
        labels: Mapping[str, str] = install["registry_labels"]
        loader = PluginLoader(trust, install["grants"], install["reserved"], health, gil_probe=probe,
                              signature_policy=REQUIRE_SIGNED)
        loaded_by_id: dict[str, LoadedPlugin] = {}
        root_tree = _FolderTree(root_path)
    except BaseException:
        trust.close()
        raise
    try:
        try:
            root_info = root_tree.folder_info("")
        except OSError as exc:
            raise SecurityRefused("plugin_directory_untrusted", f"{plugins_root}: {type(exc).__name__}") from None
        if not _owned_by_operator(root_info):
            raise SecurityRefused("plugin_directory_untrusted", f"{plugins_root}: untrusted directory")
        try:
            names = root_tree.names("")
            root_fd = root_tree.folder("")
        except OSError as exc:
            raise SecurityRefused("plugin_dir_unreadable", type(exc).__name__) from None
        for dir_name in names:
            try:
                mode = os.lstat(dir_name, dir_fd=root_fd).st_mode
            except OSError as exc:
                raise SecurityRefused("plugin_dir_unreadable", f"{dir_name}: {type(exc).__name__}") from None
            if not (stat.S_ISDIR(mode) or stat.S_ISLNK(mode)):
                continue
            pkg_path = root_path / dir_name
            pkg_refusal = plugin_directory_verdict(pkg_path)
            if pkg_refusal is not None:
                raise SecurityRefused(pkg_refusal.code, pkg_refusal.detail)
            pkg_tree = _FolderTree(pkg_path)
            try:
                try:
                    pkg_info = pkg_tree.folder_info("")
                    pkg_fd = pkg_tree.folder("")
                except OSError as exc:
                    raise SecurityRefused("plugin_directory_untrusted", f"{dir_name}: {type(exc).__name__}") from None
                if not _owned_by_operator(pkg_info):
                    raise SecurityRefused("plugin_directory_untrusted", f"{dir_name}: untrusted directory")
                manifest_bytes = read_verified_posix_file(pkg_tree, MANIFEST, MAX_MANIFEST_BYTES)
                assert manifest_bytes is not None
                sig_bytes = read_verified_posix_file(pkg_tree, SIGNATURE, _MAX_SIGNATURE_BYTES, missing_ok=True)
                _parsed_manifest, sig = _decode_and_verify_signature(dir_name, manifest_bytes, sig_bytes, loader)
                artifact_bytes = read_verified_posix_file(pkg_tree, ARTIFACT, MAX_ARTIFACT_BYTES)
                assert artifact_bytes is not None
                label = labels.get(hashlib.sha256(manifest_bytes).hexdigest()) if labels else None
                loaded = loader.load(manifest_bytes, sig, artifact_bytes, registry_label=label, package_dir=pkg_fd)
                loaded_by_id[loaded.plugin_id] = loaded
            finally:
                pkg_tree.close()
        return loader, loaded_by_id, trust
    except BaseException:
        trust.close()  # no SQLite revocation handle outlives a refused load
        raise
    finally:
        root_tree.close()

def load_crossos_signed_plugins(
    config_dir: str | os.PathLike[str], *, state_dir: str | os.PathLike[str] | None = None,
    registry: Any = None, gate: ApprovalGate | None = None, breaker: ConnectionBreaker | None = None,
    require_free_threaded: bool = True, gil_probe: Any = None,
) -> tuple[CrossOSPluginLoaderHost, dict[str, LoadedPlugin], int]:
    """Verify ownership, permissions, metadata and Ed25519 signatures before loading and optional binding."""
    from recursion_core.daemon._win32_qos import opt_out_win32_ecoqos
    from recursion_core.daemon.plugins import PLUGINS_DIR
    from recursion_core.plugin_security import CoreHealth, Refused as SecurityRefused, signing
    opt_out_win32_ecoqos()
    health = CoreHealth()
    probe = gil_probe if gil_probe is not None else _gil_probe_cls()()
    if require_free_threaded and probe.gil_enabled():
        health.poison("gil_enabled_before_load")
        raise SecurityRefused("core_poisoned_gil_enabled",
                              "cross-OS signed plugin loading requires free-threaded Python (-X gil=0)")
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
            "permissions": [*lp.permissions], "artifact_sha256": lp.artifact_sha256, "findings": [*lp.findings],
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
