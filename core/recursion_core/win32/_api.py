"""ctypes declarations for the Windows state directory and the daemon lock.

Imported only when ``os.name == 'nt'`` and a caller asks for the real backend.

* ``open_root`` opens a drive root by its path (``CreateFileW`` with
  ``FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT``). Every other
  object is opened by ``NtCreateFile`` with ``OBJECT_ATTRIBUTES.RootDirectory``
  set to a held handle and ``ObjectName`` set to one name, or to no name to
  open the same object again: a full path is never resolved again. Each such
  open passes ``FILE_OPEN_REPARSE_POINT``, so a reparse point at the name is
  opened as itself and never followed, and none passes ``OBJ_INHERIT``, so no
  handle is inherited by a child process.
* A repair (``apply_handle``) opens the same object again with
  ``READ_CONTROL | WRITE_DAC`` and writes the DACL alone
  (``DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION``). It
  never asks for ``WRITE_OWNER`` and never writes the owner, which is set once,
  in the descriptor an object is created with.
* The daemon lock (``lock``) opens the lock file again with ``GENERIC_READ``,
  sharing read and write (not delete, so the lock file cannot be renamed or
  deleted out from under the holder), and takes an exclusive byte lock with
  ``LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)``.
  ``ERROR_LOCK_VIOLATION`` is ``SharingViolation``. The system drops the lock
  when that handle is closed or its process ends.
* ``links`` is ``nNumberOfLinks`` (``GetFileInformationByHandle``), and
  ``local_volume`` reads the device of the handle's volume
  (``NtQueryVolumeInformationFile``, ``FileFsDeviceInformation``): true only
  for a disk that is neither remote nor removable, the volumes
  ``GetDriveType`` reports as ``DRIVE_FIXED``.
* A DACL read back (``_read_security``) has each trustee that Windows wrote as
  a two-letter SDDL alias (the built-in Administrator of this machine, RID 500,
  comes back as ``LA``) turned into its numeric SID by ``ConvertStringSidToSidW``
  and ``ConvertSidToStringSidW``, so the check compares SIDs with SIDs. An alias
  Windows cannot convert is kept as it is, and the check refuses it.
"""
from __future__ import annotations

import ctypes
import os
import re
import threading
from ctypes import wintypes

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.win32.paths import Probe, SharingViolation, Win32Refused

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_ntdll = ctypes.WinDLL("ntdll")

_INVALID = ctypes.c_void_p(-1).value
# One ACE with no parenthesis inside it; a conditional ACE (which has one) is left as it is.
_ACE_TEXT = re.compile(r"\(([^()]*)\)")
_CACHE_LOCK = threading.Lock()
_PROCESS_USER_SID: str | None = None
_ALIAS_SID_CACHE: dict[str, str] = {}
_ALIAS_SID_CACHE_MAX = 64
_SD_CACHE: dict[bytes, tuple[str, str]] = {}
_SD_CACHE_MAX = 64
_SD_MIN_LENGTH = 20
_SELF_RELATIVE_FLAG = 0x80
_NATIVE_ADVAPI32 = isinstance(_advapi32, ctypes.CDLL)
_NATIVE_WIN32_DLLS = _NATIVE_ADVAPI32 and isinstance(_ntdll, ctypes.CDLL) and isinstance(_kernel32, ctypes.CDLL)
_UTF16_NAME_CACHE: dict[str, tuple[int, int, ctypes.Array]] = {}
_UTF16_NAME_CACHE_MAX = 64
_UTF16_TLS_MAX_BYTES = 508
_HOT_UTF16_NAMES = frozenset({
    "", "runs", "state", "runtime", "result.json", "result.json.tmp", "stdout.jsonl",
    "control.endpoint.json", "control.endpoint.json.tmp", "crossos_runs.sqlite3", "crossos_runs.sqlite3-wal",
    "crossos_runs.sqlite3-shm", "crossos_runs.sqlite3-journal", "events.sqlite3", "events.sqlite3-wal",
    "events.sqlite3-shm", "events.sqlite3.lock", "manifest.json", "manifest.sig",
})
_DYNAMIC_UTF16_NAME = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|[a-f0-9]{12,}", re.I)

TOKEN_QUERY = 0x0008
TokenUser = 1
ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
ERROR_LOCK_VIOLATION = 33
ERROR_INSUFFICIENT_BUFFER = 122

FILE_TRAVERSE = 0x00000020
FILE_READ_ATTRIBUTES = 0x00000080
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
SYNCHRONIZE = 0x00100000
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
FILE_SHARE_ALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
FILE_SHARE_NO_DELETE = FILE_SHARE_READ | FILE_SHARE_WRITE
OPEN_EXISTING = 3
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_ATTRIBUTE_TAG_INFO = 9
FILE_ID_INFO = 18
VOLUME_NAME_DOS = 0x0

# NtCreateFile
FILE_OPEN = 1
FILE_CREATE = 2
FILE_OPEN_IF = 3
FILE_DIRECTORY_FILE = 0x00000001
FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_OPEN_REPARSE_POINT = 0x00200000
OBJ_CASE_INSENSITIVE = 0x00000040
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
STATUS_OBJECT_NAME_COLLISION = 0xC0000035
STATUS_OBJECT_PATH_NOT_FOUND = 0xC000003A
STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA
STATUS_NOT_A_DIRECTORY = 0xC0000103

# NtQueryVolumeInformationFile
FileFsDeviceInformation = 4
FILE_DEVICE_DISK = 0x00000007
FILE_REMOVABLE_MEDIA = 0x00000001
FILE_REMOTE_DEVICE = 0x00000010

# LockFileEx: one byte at offset 0 stands for the whole file
LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
_LOCK_FLAGS = LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY
_LOCK_BYTES = (1, 0)

SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
SDDL_REVISION_1 = 1

# A folder on the walk, the state directory, and the lock file before its lock: attributes and security read.
# Only rights an object we own grants us whatever its DACL says: READ_CONTROL (and WRITE_DAC for a repair) as
# its owner, FILE_READ_ATTRIBUTES through the list right of the folder above. So a read-only or inherit-only DACL
# can still be read and replaced. No SYNCHRONIZE, so no synchronous I/O flag: these handles do no I/O.
_FOLDER_ACCESS = FILE_READ_ATTRIBUTES | READ_CONTROL
_FILE_ACCESS = FILE_READ_ATTRIBUTES | READ_CONTROL
# The second handle a repair writes the DACL through, and the one that holds the byte lock (after the repair).
_REPAIR_ACCESS = READ_CONTROL | WRITE_DAC
_LOCK_ACCESS = GENERIC_READ | SYNCHRONIZE
_NOFOLLOW = FILE_OPEN_REPARSE_POINT


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


class _FILE_ATTRIBUTE_TAG_INFO(ctypes.Structure):
    _fields_ = [("FileAttributes", wintypes.DWORD), ("ReparseTag", wintypes.DWORD)]


class _FILE_ID_INFO(ctypes.Structure):
    _fields_ = [("VolumeSerialNumber", ctypes.c_uint64), ("FileId", ctypes.c_ubyte * 16)]


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_ushort), ("MaximumLength", ctypes.c_ushort), ("Buffer", ctypes.c_void_p)]


class _OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ulong),
        ("RootDirectory", wintypes.HANDLE),
        ("ObjectName", ctypes.POINTER(_UNICODE_STRING)),
        ("Attributes", ctypes.c_ulong),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class _IO_STATUS_BLOCK(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p)]


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", wintypes.FILETIME),
        ("ftLastAccessTime", wintypes.FILETIME),
        ("ftLastWriteTime", wintypes.FILETIME),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


class _FILE_FS_DEVICE_INFORMATION(ctypes.Structure):
    _fields_ = [("DeviceType", ctypes.c_ulong), ("Characteristics", ctypes.c_ulong)]


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


def _prototypes() -> None:
    def bind(fn: Any, restype: Any, argtypes: list[Any]) -> None:
        fn.restype, fn.argtypes = restype, argtypes

    p, d, h, ul, b = ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE, ctypes.c_ulong, wintypes.BOOL
    ptr = ctypes.POINTER
    bind(_kernel32.GetCurrentProcess, h, [])
    bind(_kernel32.CloseHandle, b, [h])
    bind(_kernel32.LocalFree, p, [p])
    bind(_kernel32.CreateFileW, h, [wintypes.LPCWSTR, d, d, p, d, d, h])
    bind(_kernel32.GetFileInformationByHandleEx, b, [h, ctypes.c_int, p, d])
    bind(_kernel32.GetFileInformationByHandle, b, [h, ptr(_BY_HANDLE_FILE_INFORMATION)])
    bind(_kernel32.GetFinalPathNameByHandleW, d, [h, wintypes.LPWSTR, d, d])
    bind(_kernel32.GetLongPathNameW, d, [wintypes.LPCWSTR, wintypes.LPWSTR, d])
    bind(_kernel32.ReadFile, b, [h, p, d, ptr(d), p])
    bind(_kernel32.LockFileEx, b, [h, d, d, d, d, ptr(_OVERLAPPED)])
    bind(_kernel32.UnlockFileEx, b, [h, d, d, d, ptr(_OVERLAPPED)])
    bind(_ntdll.NtCreateFile, ul, [ptr(h), ul, ptr(_OBJECT_ATTRIBUTES), ptr(_IO_STATUS_BLOCK), p, ul, ul, ul, ul, p, ul])
    bind(_ntdll.NtQueryVolumeInformationFile, ul, [h, ptr(_IO_STATUS_BLOCK), p, ul, ctypes.c_int])
    bind(_ntdll.NtQuerySecurityObject, ul, [h, ul, p, ul, ptr(ul)])
    bind(_ntdll.RtlNtStatusToDosError, ul, [ul])
    bind(_advapi32.OpenProcessToken, b, [h, d, ptr(h)])
    bind(_advapi32.GetTokenInformation, b, [h, ctypes.c_int, p, d, ptr(d)])
    bind(_advapi32.ConvertSidToStringSidW, b, [p, ptr(p)])
    bind(_advapi32.ConvertStringSidToSidW, b, [wintypes.LPCWSTR, ptr(p)])
    bind(_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW, b, [wintypes.LPCWSTR, d, ptr(p), ptr(wintypes.ULONG)])
    bind(_advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW, b, [p, d, d, ptr(p), ptr(wintypes.ULONG)])
    bind(_advapi32.GetSecurityInfo, d, [h, ctypes.c_int, d, ptr(p), ptr(p), ptr(p), ptr(p), ptr(p)])
    bind(_advapi32.SetSecurityInfo, d, [h, ctypes.c_int, d, p, p, p, p])
    bind(_advapi32.GetSecurityDescriptorDacl, b, [p, ptr(b), ptr(p), ptr(b)])
    bind(_advapi32.GetSecurityDescriptorLength, d, [p])


_prototypes()
_WCHAR_SIZE = ctypes.sizeof(ctypes.c_wchar)
_OA_SIZE = ctypes.sizeof(_OBJECT_ATTRIBUTES)
_FID_SIZE = ctypes.sizeof(_FILE_ID_INFO)
_DEV_SIZE = ctypes.sizeof(_FILE_FS_DEVICE_INFORMATION)


class _Scratch(threading.local):
    def __init__(self) -> None:
        self.open_depth = self.sec_depth = self.vol_depth = 1  # ctypes buffer allocation can itself trigger an audit hook.
        self.us = _UNICODE_STRING()
        self.name_buf = ctypes.create_string_buffer(512)
        self.name_mv = memoryview(self.name_buf).cast("B")
        self.oa = _OBJECT_ATTRIBUTES(Length=_OA_SIZE, ObjectName=ctypes.pointer(self.us), Attributes=OBJ_CASE_INSENSITIVE)
        self.iosb = _IO_STATUS_BLOCK()
        self.handle = wintypes.HANDLE()
        self.info = _BY_HANDLE_FILE_INFORMATION()
        self.dev = _FILE_FS_DEVICE_INFORMATION()
        self.sd_buf = ctypes.create_string_buffer(512)
        self.sd_len = ctypes.c_ulong(0)
        self.read_buf = ctypes.create_string_buffer(65536)
        self.read_n = wintypes.DWORD(0)
        self.info_depth = self.read_depth = self.sec_depth = self.vol_depth = self.open_depth = 0


_TLS = _Scratch()


def _last_error(action: str, path: str | None = None) -> OSError:
    err = ctypes.get_last_error()
    return OSError(err, action, path, err)


def _status_error(status: int, action: str) -> OSError:
    err = _ntdll.RtlNtStatusToDosError(status)
    return OSError(err, f"{action} failed (NTSTATUS 0x{status:08X})", None, err)


def _sid_string(psid: object) -> str:
    raw = ctypes.c_void_p()
    if not _advapi32.ConvertSidToStringSidW(psid, ctypes.byref(raw)):
        raise _last_error("ConvertSidToStringSidW")
    try:
        return ctypes.wstring_at(raw.value)
    finally:
        _kernel32.LocalFree(raw)


def _alias_sid(alias: str) -> str | None:
    """The numeric SID of an SDDL alias such as ``LA`` or ``WD``, or None when Windows cannot convert it."""
    with _CACHE_LOCK:
        cached = _ALIAS_SID_CACHE.get(alias)
    if cached is not None:
        return cached
    psid = ctypes.c_void_p()
    if not _advapi32.ConvertStringSidToSidW(alias, ctypes.byref(psid)):
        return None
    try:
        numeric = _sid_string(psid)
    finally:
        _kernel32.LocalFree(psid)
    with _CACHE_LOCK:
        if len(_ALIAS_SID_CACHE) < _ALIAS_SID_CACHE_MAX:
            _ALIAS_SID_CACHE[alias] = numeric
    return numeric


def _expand_ace(match: re.Match) -> str:
    parts = match.group(1).split(";")
    if len(parts) != 6:
        return match.group(0)
    account = parts[5]
    if not account or account.upper().startswith("S-"):
        return match.group(0)
    numeric = _alias_sid(account)
    if numeric is None:
        return match.group(0)
    parts[5] = numeric
    return "(" + ";".join(parts) + ")"


def _expand_dacl_trustees(sddl: str) -> str:
    """``sddl`` with each ACE trustee written as an alias replaced by its numeric SID.

    ``ConvertSecurityDescriptorToStringSecurityDescriptorW`` writes a SID that has
    an alias as the alias (``S-1-5-21-...-500`` as ``LA``, ``S-1-1-0`` as ``WD``),
    while the owner comes back from ``ConvertSidToStringSidW`` as a number. A
    trustee already numeric, an empty one, an ACE that does not have six fields,
    and an alias that ``ConvertStringSidToSidW`` refuses are left unchanged.
    """

    return _ACE_TEXT.sub(_expand_ace, sddl)


def _sddl_to_sd(sddl: str) -> ctypes.c_void_p:
    sd = ctypes.c_void_p()
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, ctypes.byref(sd), None,
    ):
        raise _last_error("ConvertStringSecurityDescriptorToSecurityDescriptorW")
    return sd


def _sd_to_sddl(sd: object) -> str:
    raw = ctypes.c_void_p()
    if not _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
        sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, ctypes.byref(raw), None,
    ):
        raise _last_error("ConvertSecurityDescriptorToStringSecurityDescriptorW")
    try:
        return ctypes.wstring_at(raw.value)
    finally:
        _kernel32.LocalFree(raw)


def _release(handle: object, *, check: bool = False) -> None:
    if handle and handle != _INVALID and not _kernel32.CloseHandle(handle) and check:
        raise _last_error("CloseHandle")


def _one_name(name: str) -> str:
    """A single name below a held folder: no separator, no NUL, not ``.`` or ``..``."""
    if not isinstance(name, str) or name in ("", ".", "..") or any(ch in name for ch in "\\/\0"):
        raise Win32Refused("path_refused")
    return name


def _is_cacheable_utf16_name(name: str) -> bool:
    return name in _HOT_UTF16_NAMES or (
        len(name) <= 64 and "/" not in name and "\\" not in name
        and not name.startswith(("run-", "run_", "flight-", "tmp", ".tmp")) and not _DYNAMIC_UTF16_NAME.search(name)
    )


def _utf16_name(name: str, *, _use_tls: bool | None = None) -> tuple[int, int, ctypes.Array]:
    use_tls = _TLS.open_depth == 0 if _use_tls is None else _use_tls
    cached = _UTF16_NAME_CACHE.get(name) if use_tls else None
    if cached is not None:
        return cached
    try:
        raw = name.encode("utf-16-le")
    except UnicodeEncodeError:
        raise Win32Refused("path_refused") from None
    nbytes = len(raw)
    maxbytes = nbytes + 2
    if maxbytes > 0xFFFF:
        raise Win32Refused("path_refused")
    if not use_tls or nbytes > _UTF16_TLS_MAX_BYTES:
        return nbytes, maxbytes, ctypes.create_string_buffer(raw, maxbytes)
    if not _is_cacheable_utf16_name(name):
        _TLS.name_mv[:nbytes] = raw
        _TLS.name_mv[nbytes:maxbytes] = b"\x00\x00"
        return nbytes, maxbytes, _TLS.name_buf
    entry = (nbytes, maxbytes, ctypes.create_string_buffer(raw, maxbytes))
    with _CACHE_LOCK:
        if name not in _UTF16_NAME_CACHE and len(_UTF16_NAME_CACHE) >= _UTF16_NAME_CACHE_MAX:
            victim = next((k for k in _UTF16_NAME_CACHE if k not in _HOT_UTF16_NAMES), None)
            if victim is None:
                return entry
            del _UTF16_NAME_CACHE[victim]
        return _UTF16_NAME_CACHE.setdefault(name, entry)


def _nt_open(root: object, name: str, access: int, disposition: int, options: int,
             sd: object = None, attributes: int = 0, share: int = FILE_SHARE_ALL) -> tuple[int, int | None]:
    """Open relative to root (empty name reopens root). Return (NTSTATUS, non-inheritable handle or None)."""
    s = _TLS
    use_tls = _NATIVE_WIN32_DLLS and s.open_depth == 0
    try:
        if use_tls:
            s.open_depth = 1  # Audit hooks and signals can reenter before NtCreateFile returns.
        if _NATIVE_WIN32_DLLS:
            nbytes, maxbytes, buf = _utf16_name(name, _use_tls=use_tls)
        else:
            buf = ctypes.create_unicode_buffer(name)
            maxbytes = len(buf) * _WCHAR_SIZE
            if maxbytes > 0xFFFF:
                raise Win32Refused("path_refused")
            nbytes = maxbytes - _WCHAR_SIZE
        if use_tls:
            text, attrs, status_block, handle = s.us, s.oa, s.iosb, s.handle
            handle.value = None
        else:
            text, status_block, handle = _UNICODE_STRING(), _IO_STATUS_BLOCK(), wintypes.HANDLE()
            attrs = _OBJECT_ATTRIBUTES(Length=_OA_SIZE, ObjectName=ctypes.pointer(text), Attributes=OBJ_CASE_INSENSITIVE)
        text.Length, text.MaximumLength, text.Buffer = nbytes, maxbytes, ctypes.addressof(buf)
        attrs.RootDirectory, attrs.SecurityDescriptor = root, sd
        status = _ntdll.NtCreateFile(
            ctypes.byref(handle), access, ctypes.byref(attrs), ctypes.byref(status_block), None,
            attributes, share, disposition, options, None, 0,
        )
        return (status, None) if status >= 0x80000000 else (status, handle.value)
    finally:
        if use_tls:
            s.open_depth = 0


class Api:
    """Real Windows backend. One instance talks to kernel32, advapi32 and ntdll."""

    def __init__(self) -> None:
        self._locked: set[int] = set()

    def current_user_sid(self) -> str:
        global _PROCESS_USER_SID
        if _PROCESS_USER_SID is not None:
            return _PROCESS_USER_SID
        token = wintypes.HANDLE()
        if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
            raise _last_error("OpenProcessToken")
        try:
            needed = wintypes.DWORD(0)
            _advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
            if ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
                raise _last_error("GetTokenInformation")
            buf = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(token, TokenUser, buf, needed.value, ctypes.byref(needed)):
                raise _last_error("GetTokenInformation")
            user = _TOKEN_USER.from_buffer(buf)
            sid = _sid_string(user.User.Sid)
        finally:
            _release(token)
        with _CACHE_LOCK:
            _PROCESS_USER_SID = sid
        return sid

    def local_appdata(self) -> str:
        value = os.environ.get("LOCALAPPDATA", "")
        if not value:
            raise Win32Refused("localappdata_missing")
        return value

    def open_root(self, path: str) -> object:
        return self._open_root_access(path, _FOLDER_ACCESS)

    def open_root_attr(self, path: str) -> object:
        return self._open_root_access(path, FILE_READ_ATTRIBUTES)

    def _open_root_access(self, path: str, access: int) -> object:
        handle = _kernel32.CreateFileW(
            path, access, FILE_SHARE_ALL, None, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, None,
        )
        if handle in (None, 0, _INVALID):
            err = ctypes.get_last_error()
            if err in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND):
                raise FileNotFoundError(err, "drive root not found", path, err)
            raise OSError(err, "CreateFileW failed", path, err)
        return handle

    def open_dir(self, parent: object, name: str) -> object | None:
        return self._open_dir_access(parent, name, _FOLDER_ACCESS)

    def open_dir_attr(self, parent: object, name: str) -> object | None:
        return self._open_dir_access(parent, name, FILE_READ_ATTRIBUTES)

    def _open_dir_access(self, parent: object, name: str, access: int) -> object | None:
        status, handle = _nt_open(parent, _one_name(name), access, FILE_OPEN, FILE_DIRECTORY_FILE | _NOFOLLOW)
        if handle is not None:
            return handle
        if status in (STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND):
            return None
        if status == STATUS_NOT_A_DIRECTORY:
            raise Win32Refused("path_refused")
        raise _status_error(status, "NtCreateFile (open folder)")

    def create_dir(self, parent: object, name: str, sddl: str) -> object:
        sd = _sddl_to_sd(sddl)
        try:
            status, handle = _nt_open(
                parent, _one_name(name), _FOLDER_ACCESS, FILE_CREATE, FILE_DIRECTORY_FILE | _NOFOLLOW, sd=sd,
            )
        finally:
            _kernel32.LocalFree(sd)
        if handle is not None:
            return handle
        if status == STATUS_OBJECT_NAME_COLLISION:
            raise FileExistsError(name)
        raise _status_error(status, "NtCreateFile (create folder)")

    def open_lock(self, parent: object, name: str, sddl: str) -> object:
        sd = _sddl_to_sd(sddl)
        try:
            status, handle = _nt_open(
                parent, _one_name(name), _FILE_ACCESS, FILE_OPEN_IF, FILE_NON_DIRECTORY_FILE | _NOFOLLOW,
                sd=sd, attributes=FILE_ATTRIBUTE_NORMAL,
            )
        finally:
            _kernel32.LocalFree(sd)
        if handle is not None:
            return handle
        if status == STATUS_FILE_IS_A_DIRECTORY:
            raise Win32Refused("path_refused")
        raise _status_error(status, "NtCreateFile (open lock file)")

    def probe_attributes(self, handle: object) -> Probe:
        """Read directory and reparse-point attributes without reading the security descriptor."""
        return self._attributes(handle)

    def describe(self, handle: object) -> Probe:
        attrs = self._attributes(handle)
        if attrs.is_reparse:
            return attrs
        owner, dacl = self._read_security(handle)
        return Probe(attrs.is_dir, False, owner, dacl)

    def apply_handle(self, handle: object, sddl: str) -> None:
        if self._attributes(handle).is_reparse:
            raise Win32Refused("reparse_point")
        writer = self._again(handle, _REPAIR_ACCESS, _NOFOLLOW)
        try:
            self._write_security(writer, sddl)
        finally:
            _release(writer)

    def links(self, handle: object) -> int:
        info = _BY_HANDLE_FILE_INFORMATION()
        if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise _last_error("GetFileInformationByHandle")
        return int(info.nNumberOfLinks)

    def file_meta(self, handle: object) -> tuple[bool, bool, int, int, int]:
        """Return ``(is_dir, is_reparse, links, volume_serial, file_size)`` from one syscall."""
        use_tls = _NATIVE_WIN32_DLLS and _TLS.info_depth == 0
        if use_tls: _TLS.info_depth += 1
        try:
            info = _TLS.info if use_tls else _BY_HANDLE_FILE_INFORMATION()
            if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)): raise _last_error("GetFileInformationByHandle")
            attrs = info.dwFileAttributes
            return (bool(attrs & FILE_ATTRIBUTE_DIRECTORY), bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT),
                    info.nNumberOfLinks, info.dwVolumeSerialNumber, (info.nFileSizeHigh << 32) | info.nFileSizeLow)
        finally:
            if use_tls: _TLS.info_depth -= 1

    def file_info(self, handle: object) -> tuple[bool, bool, int]:
        """Return ``(is_dir, is_reparse, links)`` from one ``GetFileInformationByHandle`` syscall."""
        is_dir, is_reparse, links, _vol, _size = self.file_meta(handle)
        return is_dir, is_reparse, links

    def file_info_with_id(self, handle: object) -> tuple[bool, bool, int, tuple[int, int]]:
        """Return ``(is_dir, is_reparse, links, (st_dev, st_ino))`` matching ``os.fstat`` identity."""
        info, fid = _BY_HANDLE_FILE_INFORMATION(), _FILE_ID_INFO()
        if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise _last_error("GetFileInformationByHandle")
        attrs = info.dwFileAttributes
        if _kernel32.GetFileInformationByHandleEx(handle, FILE_ID_INFO, ctypes.byref(fid), _FID_SIZE):
            ident = (fid.VolumeSerialNumber, int.from_bytes(fid.FileId, "little"))
        else:
            ident = (info.dwVolumeSerialNumber, (info.nFileIndexHigh << 32) | info.nFileIndexLow)
        return bool(attrs & FILE_ATTRIBUTE_DIRECTORY), bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT), info.nNumberOfLinks, ident

    def final_path_dos(self, handle: object) -> str | None:
        """Return the ``VOLUME_NAME_DOS`` final path of ``handle``, or ``None`` if unavailable."""
        size = 512
        buf = ctypes.create_unicode_buffer(size)
        needed = int(_kernel32.GetFinalPathNameByHandleW(handle, buf, size, VOLUME_NAME_DOS))
        if needed == 0:
            return None
        if needed >= size:
            size = needed + 1
            buf = ctypes.create_unicode_buffer(size)
            needed = int(_kernel32.GetFinalPathNameByHandleW(handle, buf, size, VOLUME_NAME_DOS))
            if needed == 0 or needed >= size:
                return None
        return buf.value

    def long_path_name(self, path: str) -> str | None:
        """Expand 8.3 short path components via ``GetLongPathNameW`` without resolving reparse points."""
        size = max(512, len(path) + 64)
        buf = ctypes.create_unicode_buffer(size)
        needed = int(_kernel32.GetLongPathNameW(path, buf, size))
        if needed == 0:
            return None
        if needed >= size:
            size = needed + 1
            buf = ctypes.create_unicode_buffer(size)
            needed = int(_kernel32.GetLongPathNameW(path, buf, size))
            if needed == 0 or needed >= size:
                return None
        return buf.value

    def read_handle_bounded(
        self, handle: object, max_bytes: int, *, hint_size: int | None = None,
        strict_limit: bool = False, regular_file: bool = False,
    ) -> bytes:
        """Read up to ``max_bytes + 1`` bytes via ``ReadFile`` without over-allocating large buffers."""
        if strict_limit and hint_size is not None and hint_size > max_bytes:
            raise Win32Refused("file_too_large")
        limit = max_bytes + 1
        chunk_cap = min(limit, 65536)
        use_tls = _NATIVE_WIN32_DLLS and _TLS.read_depth == 0
        if use_tls: _TLS.read_depth += 1
        try:
            buf, read = (_TLS.read_buf, _TLS.read_n) if use_tls else (ctypes.create_string_buffer(chunk_cap), wintypes.DWORD(0))
            if regular_file and limit <= 65536:
                if not _kernel32.ReadFile(handle, buf, limit, ctypes.byref(read), None): raise _last_error("ReadFile")
                got = read.value
                if got > max_bytes and strict_limit: raise Win32Refused("file_too_large")
                return buf[:got]
            if hint_size is not None and 0 <= hint_size < chunk_cap and hint_size <= max_bytes:
                buf_len = min(limit, len(buf), max(hint_size + 1, 64))
                if not _kernel32.ReadFile(handle, buf, buf_len, ctypes.byref(read), None): raise _last_error("ReadFile")
                got = read.value
                if got <= hint_size and got < buf_len: return buf[:got]
                if got > max_bytes:
                    if strict_limit: raise Win32Refused("file_too_large")
                    return buf[:limit]
                chunks, total = [buf[:got]], got
            else:
                chunks, total = [], 0
            while total < limit:
                want = min(chunk_cap, limit - total)
                if not _kernel32.ReadFile(handle, buf, want, ctypes.byref(read), None): raise _last_error("ReadFile")
                got = int(read.value)
                if got == 0: break
                chunks.append(buf[:got]); total += got
                if total > max_bytes and strict_limit: raise Win32Refused("file_too_large")
            return chunks[0] if len(chunks) == 1 else b"".join(chunks)
        finally:
            if use_tls: _TLS.read_depth -= 1

    def read_security_cached(self, handle: object) -> tuple[str, str]:
        """Read live owner and expanded DACL via ``GetSecurityInfo``, caching self-relative SD decoding."""
        return self._read_security(handle)

    def local_volume(self, handle: object) -> bool:
        use_tls = _NATIVE_WIN32_DLLS and _TLS.vol_depth == 0
        try:
            if use_tls: _TLS.vol_depth = 1  # Held until the verdict: a reentrant query must not overwrite dev.
            info, status_block = (_TLS.dev, _TLS.iosb) if use_tls else (_FILE_FS_DEVICE_INFORMATION(), _IO_STATUS_BLOCK())
            status = _ntdll.NtQueryVolumeInformationFile(
                handle, ctypes.byref(status_block), ctypes.byref(info), _DEV_SIZE, FileFsDeviceInformation)
            if status >= 0x80000000: raise _status_error(status, "NtQueryVolumeInformationFile")
            return not (info.Characteristics & (FILE_REMOTE_DEVICE | FILE_REMOVABLE_MEDIA)) and info.DeviceType == FILE_DEVICE_DISK
        finally:
            if use_tls: _TLS.vol_depth = 0

    def lock(self, handle: object) -> object:
        held = self._again(
            handle, _LOCK_ACCESS, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | _NOFOLLOW,
            share=FILE_SHARE_NO_DELETE,
        )
        try:
            overlapped = _OVERLAPPED()
            if not _kernel32.LockFileEx(held, _LOCK_FLAGS, 0, _LOCK_BYTES[0], _LOCK_BYTES[1], ctypes.byref(overlapped)):
                err = ctypes.get_last_error()
                if err == ERROR_LOCK_VIOLATION:
                    raise SharingViolation(err, "the daemon lock is held")
                raise OSError(err, "LockFileEx failed", None, err)
            self._locked.add(held)
        except BaseException:
            _release(held)
            raise
        return held

    def release_handle(self, handle: object) -> None:
        locked = handle in self._locked
        unlock_err: OSError | None = None
        try:
            if locked:
                self._locked.discard(handle)
                if not _kernel32.UnlockFileEx(handle, 0, _LOCK_BYTES[0], _LOCK_BYTES[1], ctypes.byref(_OVERLAPPED())):
                    unlock_err = _last_error("UnlockFileEx")
        finally:
            _release(handle, check=locked and unlock_err is None)
        if unlock_err is not None:
            raise unlock_err

    def _again(self, handle: object, access: int, options: int, *, share: int = FILE_SHARE_ALL) -> int:
        """The object behind ``handle`` opened once more, by the handle and no name: no path is resolved."""
        status, again = _nt_open(handle, "", access, FILE_OPEN, options, share=share)
        if again is None:
            raise _status_error(status, "NtCreateFile (open again)")
        return again

    def _attributes(self, handle: object) -> Probe:
        info = _FILE_ATTRIBUTE_TAG_INFO()
        ok = _kernel32.GetFileInformationByHandleEx(
            handle, FILE_ATTRIBUTE_TAG_INFO, ctypes.byref(info), ctypes.sizeof(info),
        )
        if not ok:
            raise _last_error("GetFileInformationByHandleEx")
        return Probe(
            bool(info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY),
            bool(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT),
            None,
            None,
        )

    def _read_security(self, handle: object) -> tuple[str, str]:
        if _NATIVE_WIN32_DLLS:
            use_tls = _TLS.sec_depth == 0
            try:
                if use_tls: _TLS.sec_depth = 1  # Held until the copy: a reentrant read must not overwrite sd_buf.
                buf, size = (_TLS.sd_buf, _TLS.sd_len) if use_tls else (ctypes.create_string_buffer(512), ctypes.c_ulong(0))
                st = _ntdll.NtQuerySecurityObject(
                    handle, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, buf, 512, ctypes.byref(size))
                raw_nt = buf[:size.value] if st == 0 and size.value >= _SD_MIN_LENGTH else b""
            finally:
                if use_tls: _TLS.sec_depth = 0
            if raw_nt and raw_nt[3] & _SELF_RELATIVE_FLAG:
                cached = _SD_CACHE.get(raw_nt)
                if cached is not None: return cached
        owner = ctypes.c_void_p()
        sd = ctypes.c_void_p()
        err = _advapi32.GetSecurityInfo(
            handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner), None, None, None, ctypes.byref(sd),
        )
        if err:
            raise OSError(err, "GetSecurityInfo failed", None, err)
        try:
            raw: bytes | None = None
            if _NATIVE_ADVAPI32 and sd.value:
                length = int(_advapi32.GetSecurityDescriptorLength(sd))
                if length >= _SD_MIN_LENGTH:
                    candidate = ctypes.string_at(sd.value, length)
                    if len(candidate) >= _SD_MIN_LENGTH and (candidate[3] & _SELF_RELATIVE_FLAG):
                        raw = candidate
                        cached = _SD_CACHE.get(raw)
                        if cached is not None:
                            return cached
            result = (_sid_string(owner), _expand_dacl_trustees(_sd_to_sddl(sd)))
            if raw is not None:
                with _CACHE_LOCK:
                    if raw not in _SD_CACHE and len(_SD_CACHE) >= _SD_CACHE_MAX:
                        _SD_CACHE.pop(next(iter(_SD_CACHE)))
                    _SD_CACHE[raw] = result
            return result
        finally:
            _kernel32.LocalFree(sd)

    def _write_security(self, handle: object, sddl: str) -> None:
        sd = _sddl_to_sd(sddl)
        try:
            present = wintypes.BOOL()
            dacl = ctypes.c_void_p()
            dacl_defaulted = wintypes.BOOL()
            if not _advapi32.GetSecurityDescriptorDacl(
                sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(dacl_defaulted),
            ):
                raise _last_error("GetSecurityDescriptorDacl")
            if not present:
                raise Win32Refused("dacl_refused")
            err = _advapi32.SetSecurityInfo(
                handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None, None, dacl, None,
            )
            if err:
                raise OSError(err, "SetSecurityInfo failed", None, err)
        finally:
            _kernel32.LocalFree(sd)
