"""Cross-OS signed plugin loader host and its durable revocation store (non-Linux daemon runtimes)."""

from __future__ import annotations

import os
import sqlite3
import stat
import sys
import threading
import weakref
from collections.abc import Mapping, Sequence
from pathlib import Path

from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.daemon._local_endpoint import (
    is_native_win32, win32_allowed_owners, win32_check_or_repair_owned, win32_open_verified_dir,
)

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
    from recursion_core.plugin_security import ApprovalGate, CoreHealth, PluginLoader

__all__ = ["CrossOSPluginLoaderHost", "harden_crossos_revocation_sidecars", "open_crossos_revocation_store"]

# Hold through publication and removal of the temporary hard link. A second
# opener must never see an otherwise valid store while it still has two names.
_store_lock = threading.Lock()

STORE_DIR = "plugin-security"  # matches daemon.breaker.STORE_DIR
REVOCATION_FILE = "revoked.sqlite3"  # matches daemon.plugins.REVOCATION_FILE
GENERATIONS_DIR = "plugin-generations"  # matches daemon.plugins.GENERATIONS_DIR
_SIDE_FILES = ("-wal", "-shm", "-journal")
# A refused row whose registry label was never read says why (``daemon.plugins`` parity), never "unlisted".
_DIR_REFUSAL_CODES = frozenset({"plugin_directory_untrusted", "plugin_dir_unreadable"})
_INSTALL_REFUSAL_CODES = frozenset({
    "plugin_install_config_invalid", "plugin_verification_unavailable", "revocation_store_untrusted",
    "revocation_store_missing", "revocation_store_invalid", "revocation_store_exists",
})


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


def _win32_open_store_dir(state_abs: Path, store_dir: Path) -> tuple[Any, object, str, frozenset[str], str, int | None]:
    """Native Win32: open (creating on first use) the verified store folder; caller releases ``dir_h``."""
    from recursion_core.daemon._local_endpoint_win32 import cached_protected_sddl, win32_open_verified_directory
    from recursion_core.plugin_security import Refused as SecurityRefused
    from recursion_core.win32.paths import Win32Refused

    dir_h = None
    try:
        if os.path.lexists(store_dir):
            real, dir_h, sid, allowed_owners, vol_serial = win32_open_verified_directory(str(store_dir), list_dir=False)
            sddl = cached_protected_sddl(sid)
        else:
            if not os.path.lexists(state_abs):
                real, handle, _sid, _sddl, _native = win32_open_verified_dir(str(state_abs), create=True, repair=False)
                real.release_handle(handle)
            real, dir_h, sid, sddl, is_native = win32_open_verified_dir(str(store_dir), create=True, repair=False)
            allowed_owners, vol_serial = win32_allowed_owners(real, sid, is_native=is_native), None
        held, dir_h = dir_h, None
        return real, held, sid, allowed_owners, sddl, vol_serial
    except (InsecureSocketPath, Win32Refused, OSError) as exc:
        raise SecurityRefused("revocation_store_untrusted", f"{store_dir}: {exc}") from None
    finally:
        if dir_h is not None:
            real.release_handle(dir_h)


def _win32_verify_revocation_file(
    real: Any, dir_h: object, name: str, sid: str, allowed_owners: frozenset[str], sddl: str, *, vol_serial: int | None = None,
) -> bool:
    """Native Win32 strict check (never repairs): False when absent, True when a safe regular file."""
    from recursion_core.daemon._local_endpoint_win32 import cached_user_only_dacl
    from recursion_core.plugin_security import Refused as SecurityRefused
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32.paths import Win32Refused

    try:
        status, fh = wapi._nt_open(
            dir_h, name, wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL, wapi.FILE_OPEN,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT, share=wapi.FILE_SHARE_ALL,
        )
        if fh is None:
            if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
                return False
            if status == wapi.STATUS_FILE_IS_A_DIRECTORY:
                raise SecurityRefused("revocation_store_untrusted", f"{name}: not a regular file")
            raise SecurityRefused("revocation_store_untrusted", f"{name}: open_failed:0x{status:08X}")
        try:
            is_dir, is_reparse, links, f_vol, _sz = real.file_meta(fh)
            if is_reparse or is_dir:
                raise SecurityRefused("revocation_store_untrusted", f"{name}: not a regular file")
            if links != 1:
                raise SecurityRefused("revocation_store_untrusted", f"{name}: hard_linked")
            if not ((vol_serial is not None and f_vol == vol_serial) or real.local_volume(fh)):
                raise SecurityRefused("revocation_store_untrusted", f"{name}: volume_not_local")
            owner, dacl = real.read_security_cached(fh)
            if (owner or "").upper() not in allowed_owners:
                raise SecurityRefused("revocation_store_untrusted", f"{name}: owner_mismatch")
            if not cached_user_only_dacl(dacl, sid):
                raise SecurityRefused("revocation_store_untrusted", f"{name}: dacl_refused")
        finally:
            real.release_handle(fh)
    except (Win32Refused, InsecureSocketPath, OSError) as exc:
        raise SecurityRefused("revocation_store_untrusted", f"{name}: {exc}") from None
    return True


def _win32_harden_revocation_file(
    real: Any, dir_h: object, name: str, sid: str, allowed_owners: frozenset[str], sddl: str, *, missing_ok: bool = False,
) -> None:
    """Native Win32: write the protected user-only DACL on a file we own (mirrors ``_crossos_store``)."""
    from recursion_core.plugin_security import Refused as SecurityRefused
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32.paths import Win32Refused

    try:
        status, fh = wapi._nt_open(
            dir_h, name, wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.WRITE_DAC, wapi.FILE_OPEN,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT, share=wapi.FILE_SHARE_ALL,
        )
        if fh is None:
            if missing_ok and status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
                return
            raise SecurityRefused("revocation_store_untrusted", f"{name}: dacl_hardening_failed:0x{status:08X}")
        try:
            seen = real.describe(fh)
            if seen.is_reparse or seen.is_dir:
                raise SecurityRefused("revocation_store_untrusted", f"{name}: not a regular file")
            if real.links(fh) != 1:
                raise SecurityRefused("revocation_store_untrusted", f"{name}: hard_linked")
            if not real.local_volume(fh):
                raise SecurityRefused("revocation_store_untrusted", f"{name}: volume_not_local")
            win32_check_or_repair_owned(real, fh, sid, allowed_owners, sddl, seen=seen, repair=True)
        finally:
            real.release_handle(fh)
    except (Win32Refused, InsecureSocketPath, OSError) as exc:
        raise SecurityRefused("revocation_store_untrusted", f"{name}: {exc}") from None


def _win32_verify_store_files(
    real: Any, dir_h: object, sid: str, allowed_owners: frozenset[str], sddl: str, vol_serial: int | None,
) -> bool:
    """Strictly verify ``revoked.sqlite3`` and, when it exists, every SQLite side file beside it."""
    for suffix in ("", *_SIDE_FILES):  # side files beside an absent store are left to _store_was_made
        name = REVOCATION_FILE + suffix
        if not (_win32_verify_revocation_file(real, dir_h, name, sid, allowed_owners, sddl, vol_serial=vol_serial) or suffix):
            return False
    return True


def harden_crossos_revocation_sidecars(rev_path: str | None) -> None:
    """Native Win32: give side files SQLite materialized after ``TrustStore`` opened the protected DACL."""
    if rev_path is None or not is_native_win32():
        return
    from recursion_core.daemon._local_endpoint_win32 import cached_protected_sddl, win32_open_verified_directory
    from recursion_core.plugin_security import Refused as SecurityRefused
    from recursion_core.win32.paths import Win32Refused

    store_dir = os.path.dirname(rev_path)
    dir_h = None
    try:
        real, dir_h, sid, allowed_owners, _vol = win32_open_verified_directory(store_dir, list_dir=False)
        sddl = cached_protected_sddl(sid)
        for suffix in _SIDE_FILES:
            _win32_harden_revocation_file(real, dir_h, REVOCATION_FILE + suffix, sid, allowed_owners, sddl, missing_ok=True)
    except (InsecureSocketPath, Win32Refused, OSError) as exc:
        raise SecurityRefused("revocation_store_untrusted", f"{store_dir}: {exc}") from None
    finally:
        if dir_h is not None:
            real.release_handle(dir_h)


def _ensure_store_dir(state_abs: Path, store_dir: Path) -> None:
    """POSIX/macOS only: an owner-only private store folder (native Win32 uses ``_win32_open_store_dir``)."""
    from recursion_core.plugin_security import Refused as SecurityRefused

    if sys.platform == "win32" or os.name == "nt":
        raise SecurityRefused("platform_unsupported", "kernel ownership verification unavailable on simulated platform")
    try:
        if not os.path.lexists(state_abs):
            os.makedirs(state_abs, mode=0o700, exist_ok=True)
        if not os.path.lexists(store_dir):
            try:
                os.mkdir(store_dir, 0o700)
            except FileExistsError:
                pass  # Verify the winner below, as for an existing directory.
        info = os.lstat(store_dir)
    except OSError as exc:
        raise SecurityRefused("revocation_store_untrusted", f"{store_dir}: {type(exc).__name__}") from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise SecurityRefused("revocation_store_untrusted", f"{store_dir}: not an owner-only private folder")


def _create_store_without_dirfd(
    store_dir: str, rev_path: str, *, win32_ctx: tuple[Any, object, str, frozenset[str], str] | None = None,
) -> None:
    """Windows (no ``os.O_DIRECTORY``): temporary name, side-file check, ``open_store``, DACL, exclusive link."""
    from recursion_core.plugin_security import Refused as SecurityRefused, stores
    from recursion_core.plugin_security.errors import refuse_sqlite_wal_bug
    from recursion_core.plugin_security.manifest import create_revocation_store as manifest_create_revocation_store

    stores._check_ancestors(store_dir, "revocation_store")
    stores._check_entry(store_dir, "revocation_store", folder=True, required=True)
    refuse_sqlite_wal_bug()
    tmp = os.path.join(store_dir, f".{REVOCATION_FILE}.{os.urandom(8).hex()}.tmp")
    try:
        manifest_create_revocation_store(tmp)
        for check in range(2):
            for suffix in _SIDE_FILES:
                if os.path.lexists(tmp + suffix):
                    raise SecurityRefused("revocation_store_invalid", f"the new store left a {suffix} file")
            if check == 0:
                stores.open_store(tmp, stores.REVOCATION_MAGIC).close()
        if win32_ctx is not None:
            real, dir_h, sid, allowed_owners, sddl = win32_ctx
            _win32_harden_revocation_file(real, dir_h, os.path.basename(tmp), sid, allowed_owners, sddl)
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


def _open_store_win32(state_abs: Path, cfg_abs: Path, store_dir: Path, rev_path: Path) -> str:
    """Native Win32: strict owner/DACL/links/volume check of the store and side files; create hardened."""
    from recursion_core.plugin_security import Refused as SecurityRefused

    real, dir_h, sid, allowed_owners, sddl, vol_serial = _win32_open_store_dir(state_abs, store_dir)
    try:
        if _win32_verify_store_files(real, dir_h, sid, allowed_owners, sddl, vol_serial):
            return str(rev_path)
        if _store_was_made(rev_path, cfg_abs):
            raise SecurityRefused("revocation_store_missing", str(rev_path))
        try:
            _create_store_without_dirfd(str(store_dir), str(rev_path), win32_ctx=(real, dir_h, sid, allowed_owners, sddl))
        except (OSError, sqlite3.Error) as exc:
            raise SecurityRefused("revocation_store_invalid", type(exc).__name__) from None
        if not _win32_verify_store_files(real, dir_h, sid, allowed_owners, sddl, vol_serial):
            raise SecurityRefused("revocation_store_invalid", f"{REVOCATION_FILE}: absent after creation")
        return str(rev_path)
    finally:
        real.release_handle(dir_h)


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
    native = is_native_win32()
    if not native:
        _ensure_store_dir(state_abs, store_dir)
    with _store_lock:
        if native:
            # Serialize both verified directory creates with the file check.
            return _open_store_win32(state_abs, cfg_abs, store_dir, rev_path)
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
        self._call_lock = threading.RLock()
        self._close_lock = threading.Lock()
        self._close_done = threading.Condition(self._close_lock)
        self._closing = self._closed = False
        self._closing_tid: int | None = None
        self.records: tuple[dict[str, Any], ...] = tuple(dict(r) for r in records)
        self.registries: tuple[Any, ...] = ()
        self.verification = verification
        self._trust = trust
        # The finalizer holds only ``trust.close`` (never ``self``), so it adds no reference cycle.
        self._finalizer = weakref.finalize(self, trust.close) if trust is not None else None

    def close(self) -> None:
        """Idempotent: release the revocation store's SQLite handle (Windows cannot delete an open file)."""
        tid = threading.get_ident()
        with self._close_done:
            if self._closing_tid == tid:
                return
            while self._closing:
                self._close_done.wait()
            if self._closed:
                return
            self._closing = True
            self._closing_tid = tid
            finalizer, self._finalizer = self._finalizer, None
            trust, self._trust = self._trust, None
        try:
            if finalizer is not None:
                finalizer.detach()
            if trust is not None:
                trust.close()
        finally:
            with self._close_done:
                self._closed = True
                self._closing = False
                self._closing_tid = None
                self._close_done.notify_all()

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
        from recursion_core.daemon.plugins import NOT_READ_DIRECTORY, NOT_READ_INSTALL, _SAFE_ID, _SHOWN

        rows = []
        for record in self.records:
            name = record.get("plugin_id") or Path(str(record.get("source", ""))).name
            shown = _SHOWN.get(record.get("registry_label"), "unlisted")
            if record["state"] == "loaded":
                note = "loaded %s; permissions: %s; provides: %s; in process, not contained" % (
                    record.get("trust"), ", ".join(self.loader.permissions(record["plugin_id"])) or "none",
                    ", ".join(record.get("provides") or ()) or "nothing")
            else:
                note = "refused: %s%s" % (record["code"], ": " + record["detail"] if record.get("detail") else "")
                if record.get("code") in _DIR_REFUSAL_CODES:
                    shown = NOT_READ_DIRECTORY
                elif record.get("plugin_id") is None or record.get("code") in _INSTALL_REFUSAL_CODES:
                    shown = NOT_READ_INSTALL
            note += "; registry label: %s; a label, not a gate" % shown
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
