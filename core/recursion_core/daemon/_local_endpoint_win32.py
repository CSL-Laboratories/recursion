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

import os
import struct
import threading
from collections.abc import Callable

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.win32 import paths as wpaths

_CACHE_LOCK = threading.Lock()
_TOKEN_OWNER_CLASS = 4  # Win32 TOKEN_INFORMATION_CLASS.TokenOwner
_PROCESS_TOKEN_OWNER_SID: str | None = None
_NATIVE_OWNERS_CACHE: dict[str, frozenset[str]] = {}
_SDDL_CACHE: dict[str, str] = {}
_DACL_CACHE: dict[tuple[str | None, str], bool] = {}
_NORM_DIR_CACHE: dict[str, tuple[str, str, bool]] = {}
_PAYLOAD_CACHE: dict[tuple[Any, bytes], dict[str, Any]] = {}
_FIXED_VOL_SERIAL_CACHE: dict[int, bool] = {}
_DOS_DEV_CACHE: dict[tuple[str, int], str] = {}
_CACHE_MAX = 64
_PAYLOAD_CACHE_MAX = 16
_VOL_CACHE_MAX = 16
_FLAT_TYPES = (str, int, float, bool, type(None))
_SHARED_API: Any = None
_WAPI_MOD: Any = None
_REAL_LOCAL_VOLUME: Any = None
_REAL_FINAL_PATH_DOS: Any = None
_CTYPES_MOD: Any = None
_EP_MOD: Any = None
_NT_EXTRA_INIT = False
_NT_TLS = threading.local()
_FILE_LIST_DIRECTORY = 0x00000001
_STATUS_ACCESS_DENIED = 0xC0000022
_STATUS_NO_MORE_FILES = 0x80000006
_FILE_FULL_DIR_INFO_CLASS = 2
_REPARSE_TAG_NAME_SURROGATE = 0x20000000  # IsReparseTagNameSurrogate (symlink, mount point, WSL/container links)
_OBJECT_NAME_INFO_CLASS = 1


def _get_wapi() -> Any:
    global _WAPI_MOD, _REAL_LOCAL_VOLUME, _REAL_FINAL_PATH_DOS
    mod = _WAPI_MOD
    if mod is None:
        from recursion_core.win32 import _api as wapi

        _REAL_LOCAL_VOLUME = wapi.Api.local_volume
        _REAL_FINAL_PATH_DOS = wapi.Api.final_path_dos
        _WAPI_MOD = wapi
        return wapi
    return mod


def _get_native_api() -> Any:
    global _SHARED_API
    api = _SHARED_API
    if api is None:
        api = _get_wapi().Api()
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
    cached = _DACL_CACHE.get(key)
    if cached is not None:
        return cached
    result = wpaths.user_only_dacl(dacl, user_sid)
    with _CACHE_LOCK:
        if key not in _DACL_CACHE and len(_DACL_CACHE) >= _CACHE_MAX:
            _DACL_CACHE.pop(next(iter(_DACL_CACHE)))
        _DACL_CACHE[key] = result
    return result


def _normalize_dir_cached(directory: str) -> tuple[str, str, bool]:
    """Normalize a Windows directory path purely lexically and cache ``(norm_dir, drive, has_names)``."""
    cached = _NORM_DIR_CACHE.get(directory)
    if cached is not None:
        return cached
    norm_dir = wpaths.normalize_windows_path(directory)
    root, names = wpaths.split_root(norm_dir)
    drive = (root[4:6] if root.startswith("\\\\?\\") else root[:2])
    entry = (norm_dir, drive, bool(names))
    if len(directory) <= 512:
        with _CACHE_LOCK:
            if directory not in _NORM_DIR_CACHE and len(_NORM_DIR_CACHE) >= _CACHE_MAX:
                _NORM_DIR_CACHE.pop(next(iter(_NORM_DIR_CACHE)))
            _NORM_DIR_CACHE[directory] = entry
    return entry


def _ensure_nt_extras(wapi: Any) -> tuple[Any, Any]:
    """Lazily prototype ``QueryDosDeviceW``, ``NtQueryObject``, and ``NtQueryDirectoryFile`` and return (ctypes, TLS)."""
    global _NT_EXTRA_INIT, _CTYPES_MOD
    ct = _CTYPES_MOD
    if not _NT_EXTRA_INIT or ct is None:
        import ctypes
        from ctypes import wintypes

        with _CACHE_LOCK:
            if not _NT_EXTRA_INIT:
                wapi._kernel32.QueryDosDeviceW.restype = wintypes.DWORD
                wapi._kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
                wapi._ntdll.NtQueryObject.restype = ctypes.c_ulong
                wapi._ntdll.NtQueryObject.argtypes = [
                    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
                ]
                wapi._ntdll.NtQueryDirectoryFile.restype = ctypes.c_ulong
                wapi._ntdll.NtQueryDirectoryFile.argtypes = [
                    wintypes.HANDLE, wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                    ctypes.POINTER(wapi._IO_STATUS_BLOCK), ctypes.c_void_p, ctypes.c_ulong,
                    ctypes.c_int, ctypes.c_ubyte, ctypes.c_void_p, ctypes.c_ubyte,
                ]
                _CTYPES_MOD = ctypes
                _NT_EXTRA_INIT = True
        ct = ctypes
    tls = _NT_TLS
    if not hasattr(tls, "dos_buf"):
        tls.dos_buf = ct.create_unicode_buffer(256)
        tls.obj_buf = ct.create_string_buffer(1024)
        tls.obj_len = ct.c_ulong(0)
        tls.dir_buf = ct.create_string_buffer(4096)
        tls.iosb = wapi._IO_STATUS_BLOCK()
        tls.obj_us = wapi._UNICODE_STRING.from_buffer(tls.obj_buf)
    return ct, tls


def _is_local_volume_cached(real: Any, wapi: Any, handle: object, vol_serial: int | None) -> bool:
    """Verify fixed local volume, reusing cached positive verdicts only for unpatched native Win32."""
    unpatched = (
        vol_serial is not None
        and vol_serial != 0
        and getattr(wapi, "_NATIVE_WIN32_DLLS", False)
        and type(real) is wapi.Api
        and "local_volume" not in getattr(real, "__dict__", ())
        and wapi.Api.local_volume is _REAL_LOCAL_VOLUME
    )
    if unpatched and vol_serial in _FIXED_VOL_SERIAL_CACHE:
        return True
    ok = bool(real.local_volume(handle))
    if ok and unpatched:
        with _CACHE_LOCK:
            if vol_serial not in _FIXED_VOL_SERIAL_CACHE and len(_FIXED_VOL_SERIAL_CACHE) >= _VOL_CACHE_MAX:
                _FIXED_VOL_SERIAL_CACHE.pop(next(iter(_FIXED_VOL_SERIAL_CACHE)))
            _FIXED_VOL_SERIAL_CACHE[vol_serial] = True
    return ok


def _fast_final_path_dos(
    real: Any, wapi: Any, handle: object, drive: str, vol_serial: int | None = None,
) -> str | None:
    """Resolve live DOS final path via ``NtQueryObject`` + cached ``QueryDosDeviceW``, falling back to ``final_path_dos``."""
    if (
        not getattr(wapi, "_NATIVE_WIN32_DLLS", False)
        or type(real) is not wapi.Api
        or "final_path_dos" in getattr(real, "__dict__", ())
        or wapi.Api.final_path_dos is not _REAL_FINAL_PATH_DOS
    ):
        return real.final_path_dos(handle)
    ct, tls = _ensure_nt_extras(wapi)
    if len(drive) == 2 and drive[1] == ":":
        dev_key = (drive.upper(), vol_serial) if (vol_serial is not None and vol_serial != 0) else None
        dev = _DOS_DEV_CACHE.get(dev_key) if dev_key is not None else None
        from_cache = dev is not None
        if dev is None and wapi._kernel32.QueryDosDeviceW(drive, tls.dos_buf, 256):
            cand = tls.dos_buf.value
            if cand.startswith("\\Device\\"):
                dev = cand
                if dev_key is not None:
                    with _CACHE_LOCK:
                        if dev_key not in _DOS_DEV_CACHE and len(_DOS_DEV_CACHE) >= _VOL_CACHE_MAX:
                            _DOS_DEV_CACHE.pop(next(iter(_DOS_DEV_CACHE)))
                        _DOS_DEV_CACHE[dev_key] = dev
        if dev is not None:
            st = wapi._ntdll.NtQueryObject(handle, _OBJECT_NAME_INFO_CLASS, tls.obj_buf, 1024, ct.byref(tls.obj_len))
            if st == 0:
                us = tls.obj_us
                if us.Buffer and us.Length:
                    obj_name = ct.wstring_at(us.Buffer, us.Length >> 1)
                    dlen = len(dev)
                    if len(obj_name) > dlen and obj_name[dlen] == "\\" and obj_name[:dlen].lower() == dev.lower():
                        return "\\\\?\\" + drive + obj_name[dlen:]
                    if from_cache and dev_key is not None:
                        with _CACHE_LOCK:
                            _DOS_DEV_CACHE.pop(dev_key, None)
    return real.final_path_dos(handle)


def _parse_payload_cached(parse_payload: Callable[[bytes], dict[str, Any]], raw: bytes) -> dict[str, Any]:
    """Parse live endpoint bytes, reusing validated flat primitive dicts for byte-identical payloads."""
    key = (parse_payload, raw)
    cached = _PAYLOAD_CACHE.get(key)
    if cached is not None:
        return dict(cached)
    doc = parse_payload(raw)
    if type(doc) is dict and all(type(k) is str and type(v) in _FLAT_TYPES for k, v in doc.items()):
        with _CACHE_LOCK:
            if key not in _PAYLOAD_CACHE and len(_PAYLOAD_CACHE) >= _PAYLOAD_CACHE_MAX:
                _PAYLOAD_CACHE.pop(next(iter(_PAYLOAD_CACHE)))
            _PAYLOAD_CACHE[key] = dict(doc)
    return doc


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
    wapi = _get_wapi()

    try:
        norm_dir, drive, has_names = _normalize_dir_cached(directory)
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_dir_refused:{exc.reason}") from None
    if not has_names:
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
            dir_is_dir, dir_is_reparse, _dir_links, dir_vol_serial, _dir_sz = real.file_meta(dir_h)
            final_path = _fast_final_path_dos(real, wapi, dir_h, drive, vol_serial=dir_vol_serial)
        except OSError:
            return None
        if dir_is_reparse or not dir_is_dir or not _final_path_matches(real, norm_dir, final_path):
            return None

        sid = real.current_user_sid()
        allowed_owners = cached_native_allowed_owners(sid)
        dir_owner, dir_dacl = real.read_security_cached(dir_h)
        if dir_owner not in allowed_owners and (dir_owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if not _is_local_volume_cached(real, wapi, dir_h, dir_vol_serial):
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
        if file_owner not in allowed_owners and (file_owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if links != 1:
            raise InsecureSocketPath("hard_linked")
        if (ident[0] & 0xFFFFFFFF) != dir_vol_serial and not _is_local_volume_cached(real, wapi, file_h, ident[0] & 0xFFFFFFFF):
            raise InsecureSocketPath("volume_not_local")
        if not cached_user_only_dacl(file_dacl, sid):
            raise InsecureSocketPath("dacl_refused")
        raw = real.read_handle_bounded(file_h, max_bytes, regular_file=True)
        return _parse_payload_cached(parse_payload, raw), ident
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


def win32_open_verified_directory(
    directory: str, *, list_dir: bool = False,
) -> tuple[Any, object, str, frozenset[str], int | None]:
    """Open ``directory`` on native Win32 verifying local volume, owner, non-reparse, and user-only DACL.

    Uses ``GetFinalPathNameByHandleW`` fast path when the path has no junction/symlink ancestors,
    and falls back to the root-to-leaf handle walk in ``_local_endpoint.win32_open_verified_dir``
    on any path mismatch. Caller must release the returned handle via ``real.release_handle(dir_h)``.
    """
    global _EP_MOD
    wapi = _get_wapi()

    try:
        norm_dir, drive, has_names = _normalize_dir_cached(directory)
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_dir_refused:{exc.reason}") from None
    if not has_names:
        raise InsecureSocketPath("cannot use a drive root as a plugin directory")

    access = wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.FILE_TRAVERSE
    if list_dir:
        access |= _FILE_LIST_DIRECTORY | wapi.SYNCHRONIZE
    dir_h = wapi._kernel32.CreateFileW(
        norm_dir,
        access,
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
                final_path = _fast_final_path_dos(real, wapi, dir_h, drive, vol_serial=vol_serial)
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
                if not _is_local_volume_cached(real, wapi, dir_h, vol_serial):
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

    ep_mod = _EP_MOD
    if ep_mod is None:
        from recursion_core.daemon import _local_endpoint as ep_mod

        _EP_MOD = ep_mod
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
    list_dir: bool = False,
) -> object:
    """Open a child directory strictly relative to ``parent_h`` enforcing owner, local volume, non-reparse, and DACL."""
    wapi = _get_wapi()

    leaf = _check_win32_component(name)
    base_access = wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.FILE_TRAVERSE
    base_opts = wapi.FILE_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT
    if list_dir:
        status, sub_h = wapi._nt_open(
            parent_h, leaf, base_access | _FILE_LIST_DIRECTORY | wapi.SYNCHRONIZE,
            wapi.FILE_OPEN, base_opts | wapi.FILE_SYNCHRONOUS_IO_NONALERT, share=wapi.FILE_SHARE_ALL,
        )
        if sub_h is None and status == _STATUS_ACCESS_DENIED:
            status, sub_h = wapi._nt_open(parent_h, leaf, base_access, wapi.FILE_OPEN, base_opts, share=wapi.FILE_SHARE_ALL)
    else:
        status, sub_h = wapi._nt_open(parent_h, leaf, base_access, wapi.FILE_OPEN, base_opts, share=wapi.FILE_SHARE_ALL)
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
        if owner not in allowed_owners and (owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if (verified_volume_serial is None or vol_serial != verified_volume_serial) and not _is_local_volume_cached(real, wapi, sub_h, vol_serial):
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
    wapi = _get_wapi()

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
        if owner not in allowed_owners and (owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if (verified_volume_serial is None or vol_serial != verified_volume_serial) and not _is_local_volume_cached(real, wapi, file_h, vol_serial):
            raise InsecureSocketPath("volume_not_local")
        if not cached_user_only_dacl(dacl, user_sid):
            raise InsecureSocketPath("dacl_refused")
        return real.read_handle_bounded(file_h, max_bytes, hint_size=file_size, strict_limit=True, regular_file=True)
    finally:
        wapi._release(file_h)


_MAX_DIR_ENTRIES = 16384
_MAX_DIR_NAME_BYTES = 4 * 1024 * 1024


def win32_list_verified_dir(
    dir_h: object, *, fallback_path: str | None = None,
) -> list[tuple[str, bool, bool]]:
    """List sorted ``(name, is_real_dir, is_reparse)`` entries directly from a held Win32 directory handle."""
    wapi = _get_wapi()
    ct, tls = _ensure_nt_extras(wapi)
    buf = tls.dir_buf
    iosb = tls.iosb
    entries: list[tuple[str, bool, bool]] = []
    name_bytes = 0

    def add(name, size, is_dir, is_reparse):
        nonlocal name_bytes
        name_bytes += size
        if len(entries) >= _MAX_DIR_ENTRIES or name_bytes > _MAX_DIR_NAME_BYTES:
            raise OSError("directory listing exceeds limit")
        entries.append((name, is_dir, is_reparse))

    restart = 1
    qdir = wapi._ntdll.NtQueryDirectoryFile
    byref = ct.byref
    unpack = struct.unpack_from
    rep_flag = wapi.FILE_ATTRIBUTE_REPARSE_POINT
    dir_flag = wapi.FILE_ATTRIBUTE_DIRECTORY
    while True:
        st = qdir(dir_h, None, None, None, byref(iosb), buf, 4096, _FILE_FULL_DIR_INFO_CLASS, 0, None, restart)
        restart = 0
        if st == _STATUS_NO_MORE_FILES:
            break
        if st == _STATUS_ACCESS_DENIED and fallback_path is not None:
            entries.clear()
            name_bytes = 0
            with os.scandir(fallback_path) as it:
                for e in it:
                    is_rep = e.is_symlink() or (hasattr(e, "is_junction") and e.is_junction())
                    is_d = (not is_rep) and e.is_dir(follow_symlinks=False)
                    try:
                        size = len(e.name.encode("utf-16-le"))
                    except UnicodeEncodeError as exc:
                        raise OSError("invalid directory filename") from exc
                    add(e.name, size, is_d, is_rep)
            break
        if st != 0:
            raise wapi._status_error(st, "NtQueryDirectoryFile")
        raw, n_bytes = buf.raw, iosb.Information
        if type(n_bytes) is not int or not 0 < n_bytes <= min(4096, len(raw)):
            raise OSError("invalid directory buffer length")
        off = 0
        while True:
            if off + 68 > n_bytes:
                raise OSError("truncated directory record")
            nxt = unpack("<I", raw, off)[0]
            attrs, nlen, ea_size = unpack("<III", raw, off + 56)
            if nxt and (nxt % 8 or off + nxt + 68 > n_bytes):
                raise OSError("invalid directory record offset")
            end = off + 68 + nlen
            if not nlen or nlen % 2 or end > (off + nxt if nxt else n_bytes):
                raise OSError("invalid directory filename length")
            try:
                name = raw[off + 68 : end].decode("utf-16-le")
            except UnicodeDecodeError as exc:
                raise OSError("invalid directory filename") from exc
            if name not in (".", ".."):
                is_rep_raw = bool(attrs & rep_flag)
                has_dir = bool(attrs & dir_flag)
                is_rep = is_rep_raw and (has_dir or bool(ea_size & _REPARSE_TAG_NAME_SURROGATE))
                is_d = has_dir and not is_rep_raw
                add(name, nlen, is_d, is_rep)
            if nxt == 0:
                break
            off += nxt
    entries.sort(key=lambda item: item[0])
    return entries
