"""Native Win32 folder/file ACL verification and atomic result helpers for ``_crossos_store``."""

from __future__ import annotations

import os
import stat
from pathlib import Path
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.daemon._local_endpoint import win32_allowed_owners, win32_check_or_repair_owned
from recursion_core.events import db as events_db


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
        reason = getattr(exc, "reason", f"store_dacl_hardening:{type(exc).__name__}")
        raise events_db.StoreError("store_unavailable", reason) from None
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


def _win32_open_stdout_fd(dir_handle: Any) -> int | None:
    import msvcrt
    from recursion_core.win32 import _api as wapi

    _st, sh = wapi._nt_open(
        dir_handle, "stdout.jsonl", 0x40100000, wapi.FILE_CREATE,
        wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
        attributes=0x100, share=wapi.FILE_SHARE_ALL,
    )
    if sh is None:
        return None
    try:
        return msvcrt.open_osfhandle(sh, os.O_WRONLY | os.O_APPEND)
    except OSError:
        wapi._kernel32.CloseHandle(sh)
        return None


def _win32_verify_parent_dir(path: Path) -> bool:
    """Confirm ``path.parent`` is a real local directory and not a symlink or junction."""
    try:
        st = os.lstat(os.path.abspath(os.fspath(path.parent)))
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and getattr(st, "st_reparse_tag", 0) == 0


def _win32_owner_security_attrs(wapi: Any) -> tuple[Any, Any]:
    """Allocate an owner-only ``SECURITY_ATTRIBUTES`` structure; caller must ``LocalFree(sd)``."""
    import ctypes
    from ctypes import wintypes
    from recursion_core.win32 import paths as wpaths

    class _SecAttrs(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    sid = wapi.Api().current_user_sid()
    sd = wapi._sddl_to_sd(wpaths.protected_sddl(sid))
    sa = _SecAttrs(ctypes.sizeof(_SecAttrs), sd, False)
    return sa, sd
