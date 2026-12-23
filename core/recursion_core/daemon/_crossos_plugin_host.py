"""Cross-OS signed plugin loader host and its durable revocation store (non-Linux daemon runtimes)."""

from __future__ import annotations

import os
import secrets
import sqlite3
import stat
import threading
import weakref
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.daemon._local_endpoint import is_native_win32, win32_open_verified_dir

if TYPE_CHECKING:
    from recursion_core.plugin_security import ApprovalGate, CoreHealth, PluginLoader

__all__ = ["CrossOSPluginLoaderHost", "open_crossos_revocation_store"]

STORE_DIR = "plugin-security"  # matches daemon.breaker.STORE_DIR
REVOCATION_FILE = "revoked.sqlite3"  # matches daemon.plugins.REVOCATION_FILE
GENERATIONS_DIR = "plugin-generations"  # matches daemon.plugins.GENERATIONS_DIR
_SIDE_FILES = ("-wal", "-shm", "-journal")


def _store_was_made(rev_path: Path, cfg_abs: Path) -> bool:
    """True when the profile shows a store existed; a look that fails counts as True (fail closed)."""
    markers = (cfg_abs / GENERATIONS_DIR, cfg_abs / "generations",
               *(Path(str(rev_path) + suffix) for suffix in _SIDE_FILES))
    for marker in markers:
        try:
            os.lstat(marker)
        except FileNotFoundError:
            continue
        except OSError:
            return True
        return True
    return False


def _ensure_store_dir(state_abs: Path, store_dir: Path) -> None:
    from recursion_core.plugin_security import Refused as SecurityRefused

    if is_native_win32():
        from recursion_core.win32.paths import Win32Refused

        try:
            if not os.path.lexists(state_abs):
                real, handle, _sid, _sddl, _native = win32_open_verified_dir(str(state_abs), create=True, repair=False)
                real.release_handle(handle)
            real, handle, _sid, _sddl, _native = win32_open_verified_dir(str(store_dir), create=True, repair=False)
            real.release_handle(handle)
        except (InsecureSocketPath, Win32Refused, OSError) as exc:
            raise SecurityRefused("revocation_store_untrusted", f"{store_dir}: {exc}") from None
        return
    if os.name == "nt":
        raise SecurityRefused("platform_unsupported", "kernel ownership verification unavailable on simulated platform")
    try:
        if not os.path.lexists(state_abs):
            os.makedirs(state_abs, mode=0o700, exist_ok=True)
        if not os.path.lexists(store_dir):
            os.mkdir(store_dir, 0o700)
        info = os.lstat(store_dir)
    except OSError as exc:
        raise SecurityRefused("revocation_store_untrusted", f"{store_dir}: {type(exc).__name__}") from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise SecurityRefused("revocation_store_untrusted", f"{store_dir}: not an owner-only private folder")


def _create_store_without_dirfd(store_dir: str, rev_path: str) -> None:
    """Windows (no ``os.O_DIRECTORY``): temporary name, side-file check, ``open_store``, exclusive link."""
    from recursion_core.plugin_security import Refused as SecurityRefused, stores
    from recursion_core.plugin_security.errors import refuse_sqlite_wal_bug
    from recursion_core.plugin_security.manifest import (
        create_revocation_store as manifest_create_revocation_store,
    )

    stores._check_ancestors(store_dir, "revocation_store")
    stores._check_entry(store_dir, "revocation_store", folder=True, required=True)
    refuse_sqlite_wal_bug()
    tmp = os.path.join(store_dir, f".{REVOCATION_FILE}.{secrets.token_hex(8)}.tmp")
    try:
        manifest_create_revocation_store(tmp)
        for suffix in _SIDE_FILES:
            if os.path.lexists(tmp + suffix):
                raise SecurityRefused("revocation_store_invalid", f"the new store left a {suffix} file")
        stores.open_store(tmp, stores.REVOCATION_MAGIC).close()
        try:
            if os.link in os.supports_follow_symlinks:
                os.link(tmp, rev_path, follow_symlinks=False)
            else:
                os.link(tmp, rev_path)
        except FileExistsError:
            raise SecurityRefused("revocation_store_exists", REVOCATION_FILE) from None
    finally:
        for leftover in (tmp, *(tmp + suffix for suffix in _SIDE_FILES)):
            try:
                os.unlink(leftover)
            except FileNotFoundError:
                pass


def open_crossos_revocation_store(
    state_dir: str | os.PathLike[str], config_dir: str | os.PathLike[str],
) -> str:
    """Return ``<state>/plugin-security/revoked.sqlite3``, made empty only when no store ever existed.

    Parity with ``PluginHost._revocation_store``: a missing store where a published generation or
    a store side file shows one existed refuses ``revocation_store_missing`` (a new empty store
    would silently un-revoke keys). ``TrustStore`` then validates the file via ``stores.open_store``.
    """
    from recursion_core.plugin_security import Refused as SecurityRefused, stores

    state_abs = Path(os.path.abspath(os.fspath(state_dir)))
    cfg_abs = Path(os.path.abspath(os.fspath(config_dir)))
    store_dir = state_abs / STORE_DIR
    rev_path = store_dir / REVOCATION_FILE
    _ensure_store_dir(state_abs, store_dir)
    try:
        os.lstat(rev_path)
        return str(rev_path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise SecurityRefused("revocation_store_invalid", type(exc).__name__) from None
    if _store_was_made(rev_path, cfg_abs):
        raise SecurityRefused("revocation_store_missing", str(rev_path))
    try:
        if hasattr(os, "O_DIRECTORY"):
            stores.create_revocation_store(str(rev_path))
        else:
            _create_store_without_dirfd(str(store_dir), str(rev_path))
    except (OSError, sqlite3.Error) as exc:
        raise SecurityRefused("revocation_store_invalid", type(exc).__name__) from None
    return str(rev_path)


class CrossOSPluginLoaderHost:
    """Production in-process signed plugin loader host for non-Linux runtimes, with ``PluginHost`` reads."""

    def __init__(
        self, loader: PluginLoader, health: CoreHealth, gil_probe: Any, gate: ApprovalGate | None = None,
        *, records: Sequence[Mapping[str, Any]] = (), verification: str = "available", trust: Any = None,
    ) -> None:
        self.loader = loader
        self.health = health
        self._gil = gil_probe
        self.gate = gate
        self.core = None
        self._call_lock = threading.Lock()
        self._close_lock = threading.Lock()
        self.records: tuple[dict[str, Any], ...] = tuple(dict(r) for r in records)
        self.registries: tuple[Any, ...] = ()
        self.verification = verification
        self._trust = trust
        # The finalizer holds only ``trust.close`` (never ``self``), so it adds no reference cycle.
        self._finalizer = weakref.finalize(self, trust.close) if trust is not None else None

    def close(self) -> None:
        """Idempotent: release the revocation store's SQLite handle (Windows cannot delete an open file)."""
        with self._close_lock:
            finalizer, self._finalizer = self._finalizer, None
            trust, self._trust = self._trust, None
        if finalizer is not None:
            finalizer.detach()
        if trust is not None:
            trust.close()

    def _guarded(self, fn: Any, *args: Any) -> Any:
        with self._call_lock:
            self.health.require_healthy()
            try:
                return fn(*args)
            finally:
                if self._gil.gil_enabled():
                    self.health.poison("gil_enabled_after_plugin_call")

    def inventory(self) -> dict[str, Any]:
        plugins = []
        for item in (dict(r) for r in self.records):
            if item["state"] == "loaded" and self.loader is not None:
                item["permissions"] = list(self.loader.permissions(item["plugin_id"]))
            plugins.append(item)
        return {"plugins": plugins, "verification": self.verification, "core_poisoned": self.health.poisoned,
                "authority_profile": "not configured", "approvals_drawn": 0,
                "approval_surface": "none: no surface can approve or veto yet, so no effect is authorized",
                "containment": "none: plugins run in the daemon process and uid"}

    def status(self, plugin_id: Any) -> dict[str, Any]:
        if not isinstance(plugin_id, str) or not plugin_id:
            return {"code": "request_invalid", "detail": "plugin_id"}
        rows = [item for item in self.inventory()["plugins"] if item.get("plugin_id") == plugin_id]
        if not rows:
            return {"code": "plugin_unknown", "detail": plugin_id}
        return {"code": "ok", "plugin": next((r for r in rows if r["state"] == "loaded"), rows[0])}

    def route_records(self) -> list[dict[str, Any]]:
        from recursion_core.daemon.plugins import _SAFE_ID, _SHOWN

        rows = []
        for record in self.records:
            name = record.get("plugin_id") or Path(str(record.get("source", ""))).name
            if record["state"] == "loaded":
                note = "loaded %s; permissions: %s; provides: %s; in process, not contained" % (
                    record.get("trust"), ", ".join(self.loader.permissions(record["plugin_id"])) or "none",
                    ", ".join(record.get("provides") or ()) or "nothing")
            else:
                note = "refused: %s%s" % (record["code"], ": " + record["detail"] if record.get("detail") else "")
            note += "; registry label: %s; a label, not a gate" % _SHOWN.get(record.get("registry_label"), "unlisted")
            rows.append({"id": "plugin:" + _SAFE_ID.sub("_", name)[:80], "class": "plugin", "sign_in": "",
                         "configured": record["state"] == "loaded", "maturity": "beta", "beta": True, "bars": {},
                         "blocker": note})
        return rows

    def operator(self, command: Any) -> tuple[int, dict[str, Any]]:
        """``PluginHost.operator`` contract parity; no cross-OS plugin serves operator reads yet."""
        from recursion_core.daemon.plugins import CRYPTOGRAPHY_MISSING, VERIFICATION_UNAVAILABLE, _o7_read_refused
        from recursion_core.gui.client import ACTIONS, READS

        name = command.get("command") if isinstance(command, dict) else None
        if name in ACTIONS:
            return 503, {"error": "unavailable: operator interventions are not wired to the daemon; nothing was sent"}
        if name not in READS:
            return 400, {"error": "command_not_in_operator_contract"}
        refused = _o7_read_refused(command)
        if refused:
            return 400, {"error": f"operator_command_invalid: {refused}"}
        if self.health.poisoned:
            return 503, {"error": "unavailable: core_poisoned_restart_required"}
        if not self.records:
            return 503, {"error": "unavailable: no operator plugin is installed"}
        if self.verification != "available":
            return 503, {"error": f"unavailable: {VERIFICATION_UNAVAILABLE}: {CRYPTOGRAPHY_MISSING}"}
        return 503, {"error": "unavailable: no loaded plugin serves the operator contract"}
