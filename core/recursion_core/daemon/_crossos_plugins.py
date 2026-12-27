"""Cross-OS PluginHost construction, hook composition, and free-threaded GIL enforcement."""

from __future__ import annotations

import collections, hashlib, json, os, sqlite3, stat, sys, threading
import importlib.machinery
import importlib.util
from collections.abc import Mapping, Sequence
from pathlib import Path

from recursion_core.control import hooks as control_hooks
from recursion_core.control_transport.errors import InsecureSocketPath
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

def _parse_install_bytes(raw: bytes | None, path_label: str) -> dict[str, Any]:
    """Parse and strictly validate ``install.json`` with full ``daemon.plugins.read_install`` parity."""
    from recursion_core.daemon.plugins import (
        SIGNER_KEY_ID_INVALID_TEXT, PluginRefused, _GRANT_KEYS, _INSTALL_KEYS, _registry_labels,
    )
    from recursion_core.plugin_security import Grant, Refused as SecurityRefused, ReservedEffects
    from recursion_core.plugin_security.manifest import GRANT_KEY_ID_RULES, PERMISSIONS_V1, SHOWN_VALUE_CHARS

    if raw is None:
        return {"trusted_keys": {}, "grants": {}, "reserved": ReservedEffects(),
                "authority_anchor": None, "registry_labels": {}}
    cache_key = (raw, path_label)
    cached = _INSTALL_CACHE.get(cache_key)
    if cached is not None:
        return {"trusted_keys": dict(cached["trusted_keys"]), "grants": dict(cached["grants"]),
                "reserved": cached["reserved"], "authority_anchor": cached["authority_anchor"],
                "registry_labels": dict(cached["registry_labels"])}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SecurityRefused("plugin_install_config_invalid", "not JSON") from None
    if not isinstance(data, dict) or set(data) - _INSTALL_KEYS:
        raise SecurityRefused("plugin_install_config_invalid", "unknown field")
    keys = data.get("trusted_keys", {})
    if not isinstance(keys, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in keys.items()):
        raise SecurityRefused("plugin_install_config_invalid", "trusted_keys")
    grants: dict[str, Grant] = {}
    listed = data.get("grants", [])
    if not isinstance(listed, list):
        raise SecurityRefused("plugin_install_config_invalid", "grants")
    for item in listed:
        if (
            not isinstance(item, dict)
            or set(item) - _GRANT_KEYS
            or not {"plugin_id", "artifact_sha256", "permissions"} <= set(item)
        ):
            raise SecurityRefused("plugin_install_config_invalid", "grant fields")
        perms, signer = item["permissions"], item.get("signer_key_id")
        generation = item.get("order_after_revocation_generation")
        if (
            not isinstance(item["plugin_id"], str)
            or not isinstance(item["artifact_sha256"], str)
            or not isinstance(perms, list)
            or any(p not in PERMISSIONS_V1 for p in perms)
            or type(item.get("unsigned_order_acknowledged", False)) is not bool
            or not (generation is None or type(generation) is int)
            or item["plugin_id"] in grants
        ):
            raise SecurityRefused("plugin_install_config_invalid", "grant value")
        refused = [name for name, rule in GRANT_KEY_ID_RULES.items() if not rule(item.get(name))]
        if "signer_key_id" in refused:
            raise SecurityRefused(
                "plugin_install_config_invalid",
                SIGNER_KEY_ID_INVALID_TEXT % (ascii(item["plugin_id"])[:SHOWN_VALUE_CHARS], path_label),
            )
        if refused:
            raise SecurityRefused("plugin_install_config_invalid", "grant value")
        grants[item["plugin_id"]] = Grant(
            item["plugin_id"], item["artifact_sha256"], signer, tuple(perms),
            item.get("unsigned_order_acknowledged", False), item.get("order_after_revoked_key"), generation,
            developer_key_id=item.get("developer_key_id"),
        )
    reserved = data.get("reserved", {})
    hosts = reserved.get("hosts", []) if isinstance(reserved, dict) else None
    prefixes = reserved.get("credential_prefixes", []) if isinstance(reserved, dict) else None
    if (
        not isinstance(reserved, dict)
        or set(reserved) - {"hosts", "credential_prefixes"}
        or not isinstance(hosts, list)
        or not isinstance(prefixes, list)
        or not all(isinstance(v, str) and v for v in [*hosts, *prefixes])
    ):
        raise SecurityRefused("plugin_install_config_invalid", "reserved")
    anchor = data.get("authority_anchor")
    if not (anchor is None or isinstance(anchor, str)):
        raise SecurityRefused("plugin_install_config_invalid", "authority_anchor")
    if not isinstance(data.get("pins", {}), dict):
        raise SecurityRefused("plugin_install_config_invalid", "pins")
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
        _INSTALL_CACHE[cache_key] = {"trusted_keys": dict(keys), "grants": dict(grants),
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
        return win32_read_verified_file_in_dir(
            real, dir_h, leaf, sid, allowed_owners, max_bytes,
            missing_ok=missing_ok, verified_volume_serial=vol_serial,
        )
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

    artifact_bytes: bytes | None = None
    files_bytes: dict[str, bytes] = {}
    dir_entries: dict[str, list[tuple[str, bool]]] = {}
    open_subdirs: dict[tuple[str, ...], object] = {}
    try:
        for rel_path, _digest in parsed_manifest.files:
            parts = rel_path.split("/")
            cur_h = pkg_h
            prefix: tuple[str, ...] = ()
            for seg in parts[:-1]:
                prefix = (*prefix, seg)
                cached_h = open_subdirs.get(prefix)
                if cached_h is None:
                    try:
                        cached_h = win32_open_verified_subdir(
                            real, cur_h, seg, sid, allowed_owners, verified_volume_serial=vol_serial, list_dir=True,
                        )
                    except (InsecureSocketPath, Win32Refused, OSError) as exc:
                        raise SecurityRefused("plugin_directory_untrusted", f"{dir_name}/{'/'.join(prefix)}: {exc}") from None
                    open_subdirs[prefix] = cached_h
                cur_h = cached_h
            data = _win32_read_plugin_file(
                real, cur_h, parts[-1], sid, allowed_owners, MAX_ARTIFACT_BYTES,
                label=f"{dir_name}/{rel_path}", vol_serial=vol_serial,
            )
            assert data is not None
            files_bytes[rel_path] = data
            if rel_path == ARTIFACT:
                artifact_bytes = data
        if artifact_bytes is None:
            artifact_bytes = _win32_read_plugin_file(
                real, pkg_h, ARTIFACT, sid, allowed_owners, MAX_ARTIFACT_BYTES,
                label=f"{dir_name}/{ARTIFACT}", vol_serial=vol_serial,
            )
            assert artifact_bytes is not None
        try:
            dir_entries[""] = [(n, d) for n, d, _r in win32_list_verified_dir(pkg_h, fallback_path=pkg_dir)]
            for prefix, sub_h in open_subdirs.items():
                rel_dir = "/".join(prefix)
                dir_entries[rel_dir] = [
                    (n, d) for n, d, _r in win32_list_verified_dir(sub_h, fallback_path=os.path.join(pkg_dir, *prefix))
                ]
        except OSError as exc:
            raise SecurityRefused("plugin_dir_unreadable", f"{dir_name}: {type(exc).__name__}") from None
        return artifact_bytes, _Win32PackageSnapshot(files_bytes=files_bytes, dir_entries=dir_entries)
    finally:
        for sub_h in reversed(list(open_subdirs.values())):
            real.release_handle(sub_h)

def _decode_and_verify_signature(
    dir_name: str, manifest_bytes: bytes, sig_bytes: bytes | None, loader: PluginLoader,
) -> tuple[Any, str]:
    from recursion_core.plugin_security._signature_policy import (
        REQUIRE_SIGNED, decode_signature_bytes, enforce_signature_policy,
    )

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
        pkg_h = win32_open_verified_subdir(
            real, root_h, dir_name, sid, allowed_owners, verified_volume_serial=vol_serial, list_dir=True,
        )
    except (InsecureSocketPath, Win32Refused, OSError) as exc:
        raise SecurityRefused("plugin_directory_untrusted", f"{dir_name}: {exc}") from None
    try:
        manifest_bytes = _win32_read_plugin_file(
            real, pkg_h, MANIFEST, sid, allowed_owners, MAX_MANIFEST_BYTES,
            label=f"{dir_name}/{MANIFEST}", vol_serial=vol_serial,
        )
        assert manifest_bytes is not None
        sig_bytes = _win32_read_plugin_file(
            real, pkg_h, SIGNATURE, sid, allowed_owners, _MAX_SIGNATURE_BYTES,
            label=f"{dir_name}/{SIGNATURE}", missing_ok=True, vol_serial=vol_serial,
        )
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
        raw_install = _win32_read_plugin_file(
            real, root_h, INSTALL_FILE, sid, allowed_owners, MAX_INSTALL_BYTES,
            label=os.path.join(plugins_root, INSTALL_FILE), missing_ok=True, vol_serial=vol_serial,
        )
        install = _parse_install_bytes(raw_install, os.path.join(plugins_root, INSTALL_FILE))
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
            root_entries = win32_list_verified_dir(root_h, fallback_path=plugins_root)
            candidate_dirs = [
                (name, os.path.join(plugins_root, name))
                for name, is_dir, is_reparse in root_entries
                if is_dir or is_reparse
            ]
        except OSError as exc:
            raise SecurityRefused("plugin_dir_unreadable", type(exc).__name__) from None

        prepared: list[tuple[bytes, str, bytes, str | None, _Win32PackageSnapshot]] = []
        if len(candidate_dirs) >= 2 and parallel:
            pool = _get_win32_pool()
            tail = candidate_dirs[1:]
            n_tail = len(tail)
            results: list[Any] = [None] * n_tail
            errors: list[BaseException | None] = [None] * n_tail
            done = threading.Semaphore(0)
            submitted = 0
            first_exc: BaseException | None = None
            try:
                for idx, (dir_name, pkg_dir) in enumerate(tail):
                    pool.submit(
                        _win32_prepare_one_plugin,
                        (real, root_h, dir_name, pkg_dir, sid, allowed_owners, vol_serial, loader, labels),
                        results, errors, idx, done,
                    )
                    submitted += 1
                try:
                    prepared.append(_win32_prepare_one_plugin(
                        real, root_h, candidate_dirs[0][0], candidate_dirs[0][1],
                        sid, allowed_owners, vol_serial, loader, labels,
                    ))
                except BaseException as exc:
                    first_exc = exc
            finally:
                for _ in range(submitted):
                    done.acquire()
            for idx in range(n_tail):
                if errors[idx] is not None:
                    if first_exc is None:
                        first_exc = errors[idx]
                else:
                    prepared.append(results[idx])
            if first_exc is not None:
                raise first_exc
        else:
            for dir_name, pkg_dir in candidate_dirs:
                prepared.append(_win32_prepare_one_plugin(
                    real, root_h, dir_name, pkg_dir, sid, allowed_owners, vol_serial, loader, labels,
                ))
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
    from recursion_core.daemon.plugins import (
        MANIFEST, SIGNATURE, PluginRefused, plugin_directory_verdict, read_install,
    )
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
                loaded = loader.load(
                    manifest_bytes, sig, artifact_bytes, registry_label=label, package_dir=pkg_fd,
                )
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
