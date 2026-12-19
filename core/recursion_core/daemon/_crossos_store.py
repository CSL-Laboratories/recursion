"""Cross-OS durable ``EventStore`` opener (POSIX ``flock`` and native Win32 ``LockFileEx``)."""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable
from typing import Any

from recursion_core.daemon._local_endpoint import win32_allowed_owners, win32_check_or_repair_owned
from recursion_core.events import db as events_db
from recursion_core.events import hooks as events_hooks
from recursion_core.hostos.persistence import is_native_win32


def _win32_open_verified_folder(folder: str) -> tuple[Any, object, str, frozenset[str], str]:
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32 import paths as wpaths

    real = wapi.Api()
    try:
        sid = real.current_user_sid()
        allowed_owners = win32_allowed_owners(real, sid, is_native=True)
        sddl = wpaths.protected_sddl(sid)
        root, names = wpaths.split_root(wpaths.normalize_windows_path(folder))
    except wpaths.Win32Refused as exc:
        raise events_db.StoreError("store_unavailable", exc.reason) from None
    if not names:
        raise events_db.StoreError("state_dir_not_a_folder")
    try:
        handle = real.open_root(root)
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"state_dir_unavailable:{type(exc).__name__}") from None
    try:
        seen = real.probe_attributes(handle)
        if seen.is_reparse:
            raise events_db.StoreError("store_unavailable", "reparse_point")
        if not seen.is_dir:
            raise events_db.StoreError("state_dir_not_a_folder")
        for part in names[:-1]:
            child = real.open_dir(handle, part)
            real.release_handle(handle)
            handle = child
            if handle is None:
                raise events_db.StoreError("state_dir_not_a_folder")
            seen = real.probe_attributes(handle)
            if seen.is_reparse:
                raise events_db.StoreError("store_unavailable", "reparse_point")
            if not seen.is_dir:
                raise events_db.StoreError("state_dir_not_a_folder")
        parent, handle = handle, None
        try:
            handle = real.open_dir(parent, names[-1])
        finally:
            real.release_handle(parent)
        if handle is None:
            raise events_db.StoreError("state_dir_not_a_folder")
        seen = real.describe(handle)
        if seen.is_reparse:
            raise events_db.StoreError("store_unavailable", "reparse_point")
        if not seen.is_dir:
            raise events_db.StoreError("state_dir_not_a_folder")
        if not real.local_volume(handle):
            raise events_db.StoreError("store_unavailable", "volume_not_local")
        win32_check_or_repair_owned(real, handle, sid, allowed_owners, sddl, seen=seen, repair=False)
        held, handle = handle, None
        return real, held, sid, allowed_owners, sddl
    except wpaths.Win32Refused as exc:
        raise events_db.StoreError("store_unavailable", exc.reason) from None
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"state_dir_unavailable:{type(exc).__name__}") from None
    finally:
        if handle is not None:
            real.release_handle(handle)


def _win32_check_existing_file(
    real: Any, dir_h: object, name: str, sid: str, allowed_owners: frozenset[str], sddl: str, code: str,
) -> None:
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32 import paths as wpaths

    try:
        status, fh = wapi._nt_open(
            dir_h, name, wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL, wapi.FILE_OPEN,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT, share=wapi.FILE_SHARE_ALL,
        )
    except (wpaths.Win32Refused, OSError) as exc:
        raise events_db.StoreError("store_unavailable", getattr(exc, "reason", f"{code}_unreadable")) from None
    if fh is None:
        if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
            return
        if status == wapi.STATUS_FILE_IS_A_DIRECTORY:
            raise events_db.StoreError("store_unavailable", f"{code}_not_a_regular_file")
        raise events_db.StoreError("store_unavailable", f"{code}_unreadable")
    try:
        seen = real.describe(fh)
        if seen.is_reparse or seen.is_dir:
            raise events_db.StoreError("store_unavailable", f"{code}_not_a_regular_file")
        if real.links(fh) != 1:
            raise events_db.StoreError("store_unavailable", f"{code}_hard_linked")
        if not real.local_volume(fh):
            raise events_db.StoreError("store_unavailable", "volume_not_local")
        win32_check_or_repair_owned(real, fh, sid, allowed_owners, sddl, seen=seen, repair=False)
    except wpaths.Win32Refused as exc:
        raise events_db.StoreError("store_unavailable", exc.reason) from None
    except OSError:
        raise events_db.StoreError("store_unavailable", f"{code}_unreadable") from None
    finally:
        real.release_handle(fh)


def _win32_harden_file_dacl(
    real: Any, dir_h: object, name: str, sid: str, allowed_owners: frozenset[str], sddl: str,
    *, create_if_missing: bool = False,
) -> None:
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32 import paths as wpaths

    try:
        sd = wapi._sddl_to_sd(sddl) if create_if_missing else None
        try:
            disp = wapi.FILE_OPEN_IF if create_if_missing else wapi.FILE_OPEN
            status, fh = wapi._nt_open(
                dir_h, name, wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.WRITE_DAC, disp,
                wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT,
                sd=sd, attributes=wapi.FILE_ATTRIBUTE_NORMAL if create_if_missing else 0, share=wapi.FILE_SHARE_ALL,
            )
        finally:
            if sd is not None:
                wapi._kernel32.LocalFree(sd)
    except (wpaths.Win32Refused, OSError) as exc:
        raise events_db.StoreError("store_unavailable", getattr(exc, "reason", f"store_dacl_hardening:{type(exc).__name__}")) from None
    if fh is None:
        if not create_if_missing and status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
            return
        raise events_db.StoreError("store_unavailable", f"store_dacl_hardening_failed:0x{status:08X}")
    try:
        seen = real.describe(fh)
        if seen.is_reparse or seen.is_dir:
            raise events_db.StoreError("store_unavailable", "store_path_not_a_regular_file")
        if real.links(fh) != 1:
            raise events_db.StoreError("store_unavailable", "store_path_hard_linked")
        if not real.local_volume(fh):
            raise events_db.StoreError("store_unavailable", "volume_not_local")
        win32_check_or_repair_owned(real, fh, sid, allowed_owners, sddl, seen=seen, repair=True)
    except wpaths.Win32Refused as exc:
        raise events_db.StoreError("store_unavailable", exc.reason) from None
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"store_dacl_hardening:{type(exc).__name__}") from None
    finally:
        real.release_handle(fh)


class CrossOSEventStore(events_db.EventStore):
    """Durable WAL ``EventStore`` backed by Win32 ``LockFileEx`` + owner-only DACL on native Windows."""

    def __init__(self, path: str | os.PathLike[str], *, clock: Callable[[], float] | None = None) -> None:
        if events_db.fcntl is not None:
            super().__init__(path, clock=clock)
            self._win32_lock: tuple[Any, object] | None = None
            return
        if not is_native_win32():
            raise events_db.StoreError("unsupported_platform")
        events_db._refuse_sqlite_wal_bug()
        self._lock_fd = None
        self._win32_lock = None
        db_path = os.path.abspath(os.fspath(path))
        folder, db_name = os.path.dirname(db_path), os.path.basename(db_path)
        from recursion_core.win32 import paths as wpaths

        real, dir_h, sid, allowed_owners, sddl = _win32_open_verified_folder(folder)
        opened_lock: object | None = None
        held_lock: object | None = None
        try:
            for suffix in ("", "-wal", "-shm", "-journal"):
                code = "store_path" if suffix == "" else "store_sidecar"
                _win32_check_existing_file(real, dir_h, db_name + suffix, sid, allowed_owners, sddl, code)
            try:
                opened_lock = real.open_lock(dir_h, db_name + ".lock", sddl)
                seen = real.describe(opened_lock)
                if seen.is_reparse or seen.is_dir:
                    raise events_db.StoreError("store_unavailable", "store_lock_not_a_regular_file")
                if real.links(opened_lock) != 1:
                    raise events_db.StoreError("store_unavailable", "store_lock_hard_linked")
                if not real.local_volume(opened_lock):
                    raise events_db.StoreError("store_unavailable", "volume_not_local")
                win32_check_or_repair_owned(real, opened_lock, sid, allowed_owners, sddl, seen=seen, repair=True)
                try:
                    held_lock = real.lock(opened_lock)
                except wpaths.SharingViolation:
                    raise events_db.StoreError("store_in_use") from None
            except wpaths.Win32Refused as exc:
                raise events_db.StoreError("store_unavailable", exc.reason) from None
            except OSError as exc:
                raise events_db.StoreError("store_unavailable", f"store_lock_unavailable:{type(exc).__name__}") from None
            real.release_handle(opened_lock)
            opened_lock = None
            _win32_harden_file_dacl(real, dir_h, db_name, sid, allowed_owners, sddl, create_if_missing=True)
            self._setup(db_path, clock)
            self._win32_lock = (real, held_lock)
            held_lock = None
            self._reader_path = os.path.realpath(self._path)
            self._open()
            for suffix in ("", "-wal", "-shm"):
                _win32_harden_file_dacl(real, dir_h, db_name + suffix, sid, allowed_owners, sddl, create_if_missing=False)
        except BaseException:
            if getattr(self, "_conn", None) is not None:
                with contextlib.suppress(Exception):
                    self.close()
            if opened_lock is not None:
                real.release_handle(opened_lock)
            if held_lock is not None:
                real.release_handle(held_lock)
            self._release_file_lock()
            raise
        finally:
            real.release_handle(dir_h)

    def _release_file_lock(self) -> None:
        super()._release_file_lock()
        lock_pair = getattr(self, "_win32_lock", None)
        if lock_pair is not None:
            self._win32_lock = None
            with contextlib.suppress(OSError):
                lock_pair[0].release_handle(lock_pair[1])


def open_crossos_event_store(
    state_dir: str | os.PathLike[str], *, clock: Callable[[], float] | None = None,
) -> events_db.EventStore:
    """Open the durable ``EventStore`` inside ``state_dir`` natively on Linux, macOS, or Windows."""
    if events_db.fcntl is None and not is_native_win32():
        raise events_db.StoreError("unsupported_platform")
    events_db._refuse_sqlite_wal_bug()
    try:
        folder = os.fspath(state_dir)
    except TypeError:
        raise events_db.StoreError("state_dir_not_a_folder") from None
    if not isinstance(folder, str) or not os.path.isdir(folder):
        raise events_db.StoreError("state_dir_not_a_folder")
    db_path = os.path.join(folder, events_hooks.STORE_FILE)
    if events_db.fcntl is not None:
        return events_db.EventStore(db_path, clock=clock)
    return CrossOSEventStore(db_path, clock=clock)


__all__ = ["CrossOSEventStore", "open_crossos_event_store"]
