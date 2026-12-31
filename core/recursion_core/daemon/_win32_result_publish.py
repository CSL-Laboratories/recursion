"""Handle-relative publication of ephemeral Win32 results, without reopening the temp file."""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control._lazy_record import lazy_dataclass, lazy_field
from recursion_core.hostos.persistence import is_native_win32

__all__ = [
    "WIN32_EPHEM_RESULT_ACCESS", "FILE_RENAME_INFORMATION", "FILE_DISPOSITION_INFORMATION",
    "RenameCapableTempFile", "create_rename_capable_slot_tmp", "unwrap_win32_handle",
    "ensure_nt_set_information_file", "rename_temp_handle_in_place", "mark_handle_delete_on_close",
]

WIN32_EPHEM_RESULT_ACCESS = 0x40110000  # GENERIC_WRITE | SYNCHRONIZE | DELETE
FILE_RENAME_INFORMATION = 10
FILE_DISPOSITION_INFORMATION = 13
_BIND_LOCK = threading.RLock()
_BOUND_SET_INFO = None
_CT_CACHE = None
_RENAME_TEMPLATES: dict[bool, tuple[bytes, int]] = {}
_INVALID_HANDLE = 2 * sys.maxsize + 1
_STATUS_PENDING = 0x103


def _valid_handle(handle):
    # ctypes converts to a pointer modulo the word size, including for negative integers.
    return type(handle) is int and 0 < handle < _INVALID_HANDLE


def _valid_leaf(name):
    if type(name) is not str or not name or len(name) > 32767:
        return False
    if name == "result.json":
        return True
    from recursion_core.win32.paths import is_device_name

    return (not name.endswith((" ", ".")) and not is_device_name(name)
            and not any(ch in '\\/:<>"|?*' or ch < " " or ch == "\x7f" or "\ud800" <= ch <= "\udfff"
                        for ch in name))


def _ct_types():
    """Load ctypes and Win32 struct definitions lazily so cold imports stay ctypes-free."""
    global _CT_CACHE
    if _CT_CACHE is not None:
        return _CT_CACHE
    with _BIND_LOCK:
        if _CT_CACHE is not None:
            return _CT_CACHE
        import ctypes
        from ctypes import wintypes

        class _FileRenameInfoHead(ctypes.Structure):
            _fields_ = [
                ("ReplaceIfExists", wintypes.BOOLEAN),
                ("RootDirectory", wintypes.HANDLE),
                ("FileNameLength", ctypes.c_ulong),
                ("FileName", ctypes.c_wchar * 1),
            ]

        class _FileDispositionInfo(ctypes.Structure):
            _fields_ = [("DeleteFile", wintypes.BOOLEAN)]

        _CT_CACHE = (ctypes, wintypes, _FileRenameInfoHead, _FileDispositionInfo)
        return _CT_CACHE


def __getattr__(name: str) -> Any:
    if name == "_FileRenameInfoHead":
        return _ct_types()[2]
    if name == "_FileDispositionInfo":
        return _ct_types()[3]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _file_id(handle: int) -> bytes | None:
    """Capture volume and file ID while the slot still excludes rename and deletion."""
    ctypes = _ct_types()[0]
    from recursion_core.win32 import _api as wapi

    fid = wapi._FILE_ID_INFO()
    if wapi._kernel32.GetFileInformationByHandleEx(handle, wapi.FILE_ID_INFO, ctypes.byref(fid), wapi._FID_SIZE):
        return bytes(fid)
    return None


@lazy_dataclass(frozen=True, slots=True)
class RenameCapableTempFile:
    """Distinguish a DELETE-capable slot from a conventional durable temp handle."""

    handle: int
    _identity: bytes | None = lazy_field(init=False, default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        # Minted off the publication path. A failed close can be reported after rename.
        if is_native_win32() and _valid_handle(self.handle):
            ctypes = _ct_types()[0]
            try:
                object.__setattr__(self, "_identity", _file_id(self.handle))
            except (OSError, TypeError, ctypes.ArgumentError):
                pass

    def discard_renamed(self, dir_handle: Any, path: Any) -> bool:
        """Confirm rollback only after closing the verified file with deletion pending."""
        if self._identity is None or (dir_handle is None and path is None):
            return False
        ctypes = _ct_types()[0]
        from recursion_core.win32 import _api as wapi

        opened_dir = candidate = None
        marked = closed = False
        try:
            try:
                if dir_handle is None:
                    from ._inproc_fastpath import _win32_open_dir_no_reparse

                    opened_dir = dir_handle = _win32_open_dir_no_reparse(str(Path(os.fspath(path)).parent))
                if not _valid_handle(dir_handle):
                    return False
                _, candidate = wapi._nt_open(
                    dir_handle, "result.json", 0x00010000 | wapi.SYNCHRONIZE, wapi.FILE_OPEN,
                    wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
                    share=wapi.FILE_SHARE_NO_DELETE,
                )
                if _valid_handle(candidate) and _file_id(candidate) == self._identity:
                    marked = mark_handle_delete_on_close(candidate) is True
            finally:
                try:
                    if _valid_handle(candidate):
                        closed = bool(wapi._kernel32.CloseHandle(candidate))
                finally:
                    if _valid_handle(opened_dir):
                        try:
                            wapi._kernel32.CloseHandle(opened_dir)
                        except OSError:
                            pass
        except (OSError, TypeError, ValueError, ctypes.ArgumentError, wapi.Win32Refused):
            return False
        return marked and closed


def create_rename_capable_slot_tmp(dir_handle: Any) -> RenameCapableTempFile | None:
    if not _valid_handle(dir_handle):
        return None
    from recursion_core.win32 import _api as wapi

    try:
        _, h = wapi._nt_open(
            dir_handle, "result.json.tmp", WIN32_EPHEM_RESULT_ACCESS, wapi.FILE_CREATE,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
            attributes=0x100, share=wapi.FILE_SHARE_NO_DELETE,
        )
    except (OSError, wapi.Win32Refused):
        return None
    if not _valid_handle(h):
        return None
    try:
        return RenameCapableTempFile(handle=h)
    except BaseException:
        try:
            try:
                mark_handle_delete_on_close(h)
            finally:
                wapi._release(h)
        except BaseException:
            pass  # Preserve the original failure after attempting both cleanup steps.
        raise


def unwrap_win32_handle(handle: Any) -> int | None:
    return handle.handle if isinstance(handle, RenameCapableTempFile) else handle


def ensure_nt_set_information_file(wapi: Any) -> Any:
    """Bind once per Win32 backend. Never share a request buffer or I/O status block."""
    global _BOUND_SET_INFO
    fn = wapi._ntdll.NtSetInformationFile
    if fn is _BOUND_SET_INFO:
        return fn
    ctypes, wintypes, _, _ = _ct_types()
    with _BIND_LOCK:
        fn = wapi._ntdll.NtSetInformationFile
        if fn is not _BOUND_SET_INFO:
            fn.restype = ctypes.c_ulong
            fn.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(wapi._IO_STATUS_BLOCK), ctypes.c_void_p,
                ctypes.c_ulong, ctypes.c_int,
            ]
            _BOUND_SET_INFO = fn
        return fn


def _build_rename_buffer(ctypes, rename_head_cls, utf16_bytes: bytes, replace_if_exists: bool):
    filename_offset = rename_head_cls.FileName.offset
    # Even a single WCHAR needs the full padded structure. FileNameLength excludes padding.
    buf_len = max(ctypes.sizeof(rename_head_cls), filename_offset + len(utf16_bytes))
    buf = ctypes.create_string_buffer(buf_len)
    head = rename_head_cls(1 if replace_if_exists else 0, None, len(utf16_bytes))
    ctypes.memmove(buf, ctypes.byref(head), filename_offset)
    ctypes.memmove(ctypes.addressof(buf) + filename_offset, utf16_bytes, len(utf16_bytes))
    return buf, buf_len


def rename_temp_handle_in_place(
    handle: int, target_leaf: str = "result.json", *, replace_if_exists: bool = False,
) -> bool:
    """Rename within the same directory. A null RootDirectory requires a single leaf.

    ``target_leaf`` is exactly a ``str``: a subclass can pass the checks as one name and encode as another."""
    raw_h = unwrap_win32_handle(handle)
    if not _valid_handle(raw_h) or type(replace_if_exists) is not bool or not _valid_leaf(target_leaf):
        return False
    try:
        utf16_bytes = target_leaf.encode("utf-16-le")
    except UnicodeEncodeError:
        return False
    if not 0 < len(utf16_bytes) <= 0xFFFF:
        return False
    ctypes, _, rename_head_cls, _ = _ct_types()
    from recursion_core.win32 import _api as wapi

    if target_leaf == "result.json":
        # Cache only immutable bytes. Every NT request owns its writable buffer and status block.
        template = _RENAME_TEMPLATES.get(replace_if_exists)
        if template is None:
            with _BIND_LOCK:
                template = _RENAME_TEMPLATES.get(replace_if_exists)
                if template is None:
                    initial, length = _build_rename_buffer(ctypes, rename_head_cls, utf16_bytes, replace_if_exists)
                    _RENAME_TEMPLATES[replace_if_exists] = template = (initial.raw, length)
        raw_bytes, buf_len = template
        buf = ctypes.create_string_buffer(raw_bytes, buf_len)
    else:
        buf, buf_len = _build_rename_buffer(ctypes, rename_head_cls, utf16_bytes, replace_if_exists)
    iosb = wapi._IO_STATUS_BLOCK()
    set_info = ensure_nt_set_information_file(wapi)
    try:
        status = set_info(raw_h, ctypes.byref(iosb), buf, buf_len, FILE_RENAME_INFORMATION)
    except (OSError, ctypes.ArgumentError):
        return False
    return status != _STATUS_PENDING and (int(status) & 0x80000000) == 0


def mark_handle_delete_on_close(handle: Any) -> bool:
    raw_h = unwrap_win32_handle(handle)
    if not _valid_handle(raw_h):
        return False
    ctypes, _, _, disp_cls = _ct_types()
    from recursion_core.win32 import _api as wapi

    info = disp_cls(1)
    iosb = wapi._IO_STATUS_BLOCK()
    set_info = ensure_nt_set_information_file(wapi)
    try:
        status = set_info(
            raw_h, ctypes.byref(iosb), ctypes.byref(info), ctypes.sizeof(info), FILE_DISPOSITION_INFORMATION,
        )
    except (OSError, ctypes.ArgumentError):
        return False
    return status != _STATUS_PENDING and (int(status) & 0x80000000) == 0
