"""Stateless Win32 and POSIX signed-plugin package loader implementations.

Private implementation module bound into ``recursion_core.daemon._crossos_plugins``
globals on facade load. Owns no module-level mutable state.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import threading
from collections.abc import Mapping
from pathlib import Path

from recursion_core.control_transport.errors import InsecureSocketPath

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
    from recursion_core.plugin_security import CoreHealth, LoadedPlugin, PluginLoader
    from recursion_core.plugin_security.loader import _Win32PackageSnapshot
    from recursion_core.plugin_security.runtime import GilProbe

    _MAX_SIGNATURE_BYTES: int
    _mod: Any

    def _decode_and_verify_signature(
        dir_name: str, manifest_bytes: bytes, sig_bytes: bytes | None, loader: PluginLoader,
    ) -> tuple[Any, str]: ...
    def _get_win32_pool() -> Any: ...
    def _parse_install_bytes(raw: bytes | None, path_label: str) -> dict[str, Any]: ...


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
                        raise SecurityRefused(
                            "plugin_directory_untrusted", f"{dir_name}/{'/'.join(prefix)}: {exc}",
                        ) from None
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
                    (n, d)
                    for n, d, _r in win32_list_verified_dir(
                        sub_h, fallback_path=os.path.join(pkg_dir, *prefix),
                    )
                ]
        except OSError as exc:
            raise SecurityRefused("plugin_dir_unreadable", f"{dir_name}: {type(exc).__name__}") from None
        return artifact_bytes, _Win32PackageSnapshot(files_bytes=files_bytes, dir_entries=dir_entries)
    finally:
        for sub_h in reversed(list(open_subdirs.values())):
            real.release_handle(sub_h)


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
