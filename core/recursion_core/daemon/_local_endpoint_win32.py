"""Fast native Win32 verified endpoint reader and bounded security caches.

Zero Windows DLLs are imported at module load time so POSIX/macOS hosts stay unaffected.
Every native fast read verifies live kernel state on the opened directory and file handles:
* ``GetFinalPathNameByHandleW(VOLUME_NAME_DOS)`` matches the normalized directory path
  case-insensitively (with live ``GetLongPathNameW`` expansion restricted solely to
  8.3 ``~`` components, which never resolves reparse points) and the directory itself
  is not a reparse point (any mismatch, junction/symlink ancestor, or missing directory
  falls back cleanly to the handle-by-handle ancestor walk in
  ``_local_endpoint.win32_open_verified_dir``).
* Directory owner, local fixed volume, and strict single-ACE user-only DACL are verified live.
* The endpoint leaf is opened strictly relative to ``dir_h`` via ``NtCreateFile`` with
  ``FILE_OPEN_REPARSE_POINT`` (100% TOCTOU-proof).
* File reparse/directory attributes, ``nNumberOfLinks == 1``, owner, local fixed volume,
  strict user-only DACL, ``FileIdInfo`` identity, and bounded ``ReadFile`` are all enforced.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.win32 import paths as wpaths

_CACHE_LOCK = threading.Lock()
_TOKEN_OWNER_CLASS = 4  # Win32 TOKEN_INFORMATION_CLASS.TokenOwner
_PROCESS_TOKEN_OWNER_SID: str | None = None
_NATIVE_OWNERS_CACHE: dict[str, frozenset[str]] = {}
_SDDL_CACHE: dict[str, str] = {}
_DACL_CACHE: dict[tuple[str | None, str], bool] = {}
_CACHE_MAX = 64
_SHARED_API: Any = None


def _get_native_api() -> Any:
    global _SHARED_API
    api = _SHARED_API
    if api is None:
        from recursion_core.win32 import _api as wapi

        api = wapi.Api()
        _SHARED_API = api
    return api


def _process_token_owner_sid() -> str | None:
    """Return this Windows process token's default object owner SID (``TokenOwner``)."""
    global _PROCESS_TOKEN_OWNER_SID
    with _CACHE_LOCK:
        if _PROCESS_TOKEN_OWNER_SID is not None:
            return _PROCESS_TOKEN_OWNER_SID
    import ctypes
    from ctypes import wintypes
    from recursion_core.win32 import _api as wapi

    class _TokenOwner(ctypes.Structure):
        _fields_ = [("Owner", ctypes.c_void_p)]

    tok = wintypes.HANDLE()
    if not wapi._advapi32.OpenProcessToken(wapi._kernel32.GetCurrentProcess(), wapi.TOKEN_QUERY, ctypes.byref(tok)):
        return None
    try:
        needed = wintypes.DWORD(0)
        wapi._advapi32.GetTokenInformation(tok, _TOKEN_OWNER_CLASS, None, 0, ctypes.byref(needed))
        if ctypes.get_last_error() != wapi.ERROR_INSUFFICIENT_BUFFER or not needed.value:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not wapi._advapi32.GetTokenInformation(tok, _TOKEN_OWNER_CLASS, buf, needed.value, ctypes.byref(needed)):
            return None
        sid = wapi._sid_string(_TokenOwner.from_buffer(buf).Owner)
    except OSError:
        return None
    finally:
        wapi._release(tok)
    with _CACHE_LOCK:
        _PROCESS_TOKEN_OWNER_SID = sid
    return sid


def cached_native_allowed_owners(user_sid: str) -> frozenset[str]:
    with _CACHE_LOCK:
        cached = _NATIVE_OWNERS_CACHE.get(user_sid)
    if cached is not None:
        return cached
    owners = {wpaths._sid_key(user_sid)}
    extra = _process_token_owner_sid()
    if extra:
        owners.add(wpaths._sid_key(extra))
    result = frozenset(owners)
    with _CACHE_LOCK:
        if user_sid not in _NATIVE_OWNERS_CACHE and len(_NATIVE_OWNERS_CACHE) >= _CACHE_MAX:
            _NATIVE_OWNERS_CACHE.pop(next(iter(_NATIVE_OWNERS_CACHE)))
        _NATIVE_OWNERS_CACHE[user_sid] = result
    return result


def cached_protected_sddl(user_sid: str) -> str:
    with _CACHE_LOCK:
        cached = _SDDL_CACHE.get(user_sid)
    if cached is not None:
        return cached
    result = wpaths.protected_sddl(user_sid)
    with _CACHE_LOCK:
        if user_sid not in _SDDL_CACHE and len(_SDDL_CACHE) >= _CACHE_MAX:
            _SDDL_CACHE.pop(next(iter(_SDDL_CACHE)))
        _SDDL_CACHE[user_sid] = result
    return result


def cached_user_only_dacl(dacl: str | None, user_sid: str) -> bool:
    key = (dacl, user_sid)
    with _CACHE_LOCK:
        cached = _DACL_CACHE.get(key)
    if cached is not None:
        return cached
    result = wpaths.user_only_dacl(dacl, user_sid)
    with _CACHE_LOCK:
        if key not in _DACL_CACHE and len(_DACL_CACHE) >= _CACHE_MAX:
            _DACL_CACHE.pop(next(iter(_DACL_CACHE)))
        _DACL_CACHE[key] = result
    return result


def _final_path_matches(real: Any, norm_dir: str, final_path: str | None) -> bool:
    """Return True iff ``final_path`` matches ``norm_dir`` without traversing any reparse point."""
    if final_path is None:
        return False
    expected_final = norm_dir if norm_dir.startswith("\\\\?\\") else ("\\\\?\\" + norm_dir)
    if final_path.lower() == expected_final.lower():
        return True
    if "~" not in norm_dir:
        return False
    root, names = wpaths.split_root(norm_dir)
    last_tilde = max((idx for idx, part in enumerate(names) if "~" in part), default=-1)
    if last_tilde < 0:
        return False
    short_prefix = root + "\\".join(names[: last_tilde + 1])
    long_prefix = real.long_path_name(short_prefix)
    if long_prefix is None:
        return False
    try:
        long_root, long_names = wpaths.split_root(wpaths.normalize_windows_path(long_prefix))
    except wpaths.Win32Refused:
        return False
    if long_root.lower() != root.lower() or len(long_names) != last_tilde + 1:
        return False
    for orig_part, exp_part in zip(names[: last_tilde + 1], long_names):
        if orig_part.lower() != exp_part.lower() and "~" not in orig_part:
            return False
    drive_root = root[4:] if root.startswith("\\\\?\\") else root
    expected_long = "\\\\?\\" + drive_root + "\\".join(long_names + names[last_tilde + 1 :])
    return final_path.lower() == expected_long.lower()


def fast_win32_read_verified_endpoint(
    directory: str,
    leaf: str,
    parse_payload: Callable[[bytes], dict[str, Any]],
    max_bytes: int,
) -> tuple[dict[str, Any], tuple[int, int]] | None:
    """Fast native Win32 verified endpoint read; returns ``None`` to fall back to handle walk."""
    from recursion_core.win32 import _api as wapi

    try:
        norm_dir = wpaths.normalize_windows_path(directory)
        _root, names = wpaths.split_root(norm_dir)
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_dir_refused:{exc.reason}") from None
    if not names:
        raise InsecureSocketPath("cannot use a drive root as a control endpoint directory")

    dir_h = wapi._kernel32.CreateFileW(
        norm_dir,
        wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.FILE_TRAVERSE,
        wapi.FILE_SHARE_ALL,
        None,
        wapi.OPEN_EXISTING,
        wapi.FILE_FLAG_BACKUP_SEMANTICS | wapi.FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if dir_h in (None, 0, wapi._INVALID):
        return None

    real = _get_native_api()
    file_h: object | None = None
    try:
        try:
            dir_is_dir, dir_is_reparse, _dir_links = real.file_info(dir_h)
            final_path = real.final_path_dos(dir_h)
        except OSError:
            return None
        if dir_is_reparse or not dir_is_dir or not _final_path_matches(real, norm_dir, final_path):
            return None

        sid = real.current_user_sid()
        allowed_owners = cached_native_allowed_owners(sid)
        dir_owner, dir_dacl = real.read_security_cached(dir_h)
        if (dir_owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if not real.local_volume(dir_h):
            raise InsecureSocketPath("volume_not_local")
        if not cached_user_only_dacl(dir_dacl, sid):
            raise InsecureSocketPath("win32_dir_refused:dacl_refused")

        status, fh = wapi._nt_open(
            dir_h, leaf,
            wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
            wapi.FILE_OPEN,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
            share=wapi.FILE_SHARE_ALL,
        )
        if fh is None:
            if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
                raise InsecureSocketPath("endpoint_missing")
            if status == wapi.STATUS_FILE_IS_A_DIRECTORY:
                raise InsecureSocketPath("endpoint_not_a_file")
            raise InsecureSocketPath(f"endpoint_open_failed:0x{status:08X}")
        file_h = fh

        is_dir, is_reparse, links, ident = real.file_info_with_id(file_h)
        if is_reparse:
            raise InsecureSocketPath("reparse_point")
        if is_dir:
            raise InsecureSocketPath("endpoint_not_a_file")
        file_owner, file_dacl = real.read_security_cached(file_h)
        if (file_owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if links != 1:
            raise InsecureSocketPath("hard_linked")
        if not real.local_volume(file_h):
            raise InsecureSocketPath("volume_not_local")
        if not cached_user_only_dacl(file_dacl, sid):
            raise InsecureSocketPath("dacl_refused")
        raw = real.read_handle_bounded(file_h, max_bytes)
        return parse_payload(raw), ident
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_endpoint_refused:{exc.reason}") from None
    except OSError as exc:
        raise InsecureSocketPath(f"endpoint_unreadable:{type(exc).__name__}") from None
    finally:
        if file_h is not None:
            wapi._release(file_h)
        wapi._release(dir_h)


def _check_win32_component(name: str) -> str:
    if not isinstance(name, str) or not name or name in (".", "..") or any(c in name for c in "/\\\x00"):
        raise InsecureSocketPath("invalid_path_component")
    return name


def win32_open_verified_directory(directory: str) -> tuple[Any, object, str, frozenset[str], int | None]:
    """Open ``directory`` on native Win32 verifying local volume, owner, non-reparse, and user-only DACL.

    Uses ``GetFinalPathNameByHandleW`` fast path when the path has no junction/symlink ancestors,
    and falls back to the root-to-leaf handle walk in ``_local_endpoint.win32_open_verified_dir``
    on any path mismatch. Caller must release the returned handle via ``real.release_handle(dir_h)``.
    """
    from recursion_core.daemon import _local_endpoint as ep_mod
    from recursion_core.win32 import _api as wapi

    try:
        norm_dir = wpaths.normalize_windows_path(directory)
        _root, names = wpaths.split_root(norm_dir)
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_dir_refused:{exc.reason}") from None
    if not names:
        raise InsecureSocketPath("cannot use a drive root as a plugin directory")

    dir_h = wapi._kernel32.CreateFileW(
        norm_dir,
        wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.FILE_TRAVERSE,
        wapi.FILE_SHARE_ALL,
        None,
        wapi.OPEN_EXISTING,
        wapi.FILE_FLAG_BACKUP_SEMANTICS | wapi.FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if dir_h not in (None, 0, wapi._INVALID):
        real = _get_native_api()
        keep_handle = False
        try:
            try:
                dir_is_dir, dir_is_reparse, _dir_links, vol_serial, _sz = real.file_meta(dir_h)
                final_path = real.final_path_dos(dir_h)
            except OSError:
                final_path = None
                dir_is_dir = False
                dir_is_reparse = True
                vol_serial = None
            if not dir_is_reparse and dir_is_dir and _final_path_matches(real, norm_dir, final_path):
                sid = real.current_user_sid()
                allowed_owners = cached_native_allowed_owners(sid)
                dir_owner, dir_dacl = real.read_security_cached(dir_h)
                if (dir_owner or "").upper() not in allowed_owners:
                    raise InsecureSocketPath("owner_mismatch")
                if not real.local_volume(dir_h):
                    raise InsecureSocketPath("volume_not_local")
                if not cached_user_only_dacl(dir_dacl, sid):
                    raise InsecureSocketPath("win32_dir_refused:dacl_refused")
                keep_handle = True
                return real, dir_h, sid, allowed_owners, vol_serial
        except wpaths.Win32Refused as exc:
            raise InsecureSocketPath(f"win32_dir_refused:{exc.reason}") from None
        finally:
            if not keep_handle:
                wapi._release(dir_h)

    real, dir_h, sid, _sddl, _is_native = ep_mod.win32_open_verified_dir(directory, create=False, repair=False)
    try:
        _is_d, _is_r, _lks, vol_serial, _sz = real.file_meta(dir_h)
    except OSError:
        vol_serial = None
    return real, dir_h, sid, cached_native_allowed_owners(sid), vol_serial


def win32_open_verified_subdir(
    real: Any,
    parent_h: object,
    name: str,
    user_sid: str,
    allowed_owners: frozenset[str],
    *,
    verified_volume_serial: int | None = None,
) -> object:
    """Open a child directory strictly relative to ``parent_h`` enforcing owner, local volume, non-reparse, and DACL."""
    from recursion_core.win32 import _api as wapi

    leaf = _check_win32_component(name)
    status, sub_h = wapi._nt_open(
        parent_h,
        leaf,
        wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.FILE_TRAVERSE,
        wapi.FILE_OPEN,
        wapi.FILE_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT,
        share=wapi.FILE_SHARE_ALL,
    )
    if sub_h is None:
        if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
            raise InsecureSocketPath("directory_missing")
        if status == wapi.STATUS_NOT_A_DIRECTORY:
            raise InsecureSocketPath("not_a_directory")
        raise InsecureSocketPath(f"directory_open_failed:0x{status:08X}")
    keep_handle = False
    try:
        is_dir, is_reparse, _links, vol_serial, _sz = real.file_meta(sub_h)
        if is_reparse:
            raise InsecureSocketPath("reparse_point")
        if not is_dir:
            raise InsecureSocketPath("not_a_directory")
        owner, dacl = real.read_security_cached(sub_h)
        if (owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if (verified_volume_serial is None or vol_serial != verified_volume_serial) and not real.local_volume(sub_h):
            raise InsecureSocketPath("volume_not_local")
        if not cached_user_only_dacl(dacl, user_sid):
            raise InsecureSocketPath("dacl_refused")
        keep_handle = True
        return sub_h
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_dir_refused:{exc.reason}") from None
    except OSError as exc:
        raise InsecureSocketPath(f"directory_unreadable:{type(exc).__name__}") from None
    finally:
        if not keep_handle:
            wapi._release(sub_h)


def win32_read_verified_file_in_dir(
    real: Any,
    dir_h: object,
    leaf: str,
    user_sid: str,
    allowed_owners: frozenset[str],
    max_bytes: int,
    *,
    missing_ok: bool = False,
    verified_volume_serial: int | None = None,
) -> bytes | None:
    """Open and read a regular file strictly relative to ``dir_h`` enforcing owner, DACL, links == 1, and size cap."""
    from recursion_core.win32 import _api as wapi

    name = _check_win32_component(leaf)
    status, file_h = wapi._nt_open(
        dir_h,
        name,
        wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
        wapi.FILE_OPEN,
        wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
        share=wapi.FILE_SHARE_ALL,
    )
    if file_h is None:
        if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
            if missing_ok:
                return None
            raise FileNotFoundError(name)
        if status == wapi.STATUS_FILE_IS_A_DIRECTORY:
            raise InsecureSocketPath("not_a_file")
        raise InsecureSocketPath(f"file_open_failed:0x{status:08X}")
    try:
        is_dir, is_reparse, links, vol_serial, file_size = real.file_meta(file_h)
        if is_reparse:
            raise InsecureSocketPath("reparse_point")
        if is_dir:
            raise InsecureSocketPath("not_a_file")
        if links != 1:
            raise InsecureSocketPath("hard_linked")
        owner, dacl = real.read_security_cached(file_h)
        if (owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if (verified_volume_serial is None or vol_serial != verified_volume_serial) and not real.local_volume(file_h):
            raise InsecureSocketPath("volume_not_local")
        if not cached_user_only_dacl(dacl, user_sid):
            raise InsecureSocketPath("dacl_refused")
        return real.read_handle_bounded(file_h, max_bytes, hint_size=file_size, strict_limit=True)
    finally:
        wapi._release(file_h)
