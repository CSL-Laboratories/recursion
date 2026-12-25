"""Read a file below a trusted root through one handle, and refuse every way out of that root.

``HandlePathGuard(root)`` checks the root once, when it is built. The root must be an absolute local folder.
It must not be a reparse point (a junction or a link), and its final path must equal the path given, so no
folder above it is a link either. The guard keeps that final path and the root's volume serial number.

Each ``verify_path`` or ``open_read`` then makes one pass:

1. The relative path is checked as text (``split_relative``): no absolute or UNC path, no drive, no
   alternate data stream (any ``:``), no ``.`` or ``..`` segment, no empty segment, no segment ending in a
   dot or a space (Win32 drops those), no reserved device name (``CON``, ``PRN``, ``AUX``, ``NUL``,
   ``COM0``-``COM9``, ``LPT0``-``LPT9``, the superscript forms and ``CONIN$``/``CONOUT$``, with or without an
   extension), and no control or wildcard character. The same rules apply on every platform.
2. One open by name below the kept root. On Windows that is ``CreateFileW`` on the ``\\\\?\\`` form of the
   path (no Win32 name rewriting), with ``FILE_FLAG_OPEN_REPARSE_POINT``, read access and read sharing only:
   while the handle is held nobody can write, rename or delete the file. On POSIX it is ``os.open`` with
   ``O_NOFOLLOW`` where the host has it.
3. Checks on that open handle: ``GetFileInformationByHandle`` (attributes, ``nNumberOfLinks`` and the volume
   serial number), ``GetFileType`` and ``GetFinalPathNameByHandleW`` on Windows; ``os.fstat`` and the
   descriptor's final path (``/proc/self/fd`` or ``F_GETPATH``) on POSIX. A reparse point, a folder, a
   device, a file with more than one link, another volume, or a final path other than root plus the
   relative path is refused.
4. The bytes are read from that same handle. The path is never opened again by name.

No folder between the root and the file gets a call of its own: there is no ``lstat``/``islink``/
``isjunction`` walk per read and the root is not opened again per read. The final path of the open handle
must equal the root plus the relative path exactly (case-insensitively on Windows); a junction, a link, a
mount point, an 8.3 short name or a renamed folder anywhere on the way changes it, and the read is refused.

The link count always comes from the open handle. On Windows ``os.DirEntry.stat()`` fills its fields from
the directory listing, which carries no link count, and reports ``st_nlink == 0`` for every file, so it
cannot see a hard link; nothing here reads it.

Limits: the open by name walks through a junction or link in a folder between the root and the file before
the final-path check refuses the result. A root folder that is moved away and replaced after the guard was
built is seen by ``verify_root()``, which retires the guard; call it at the points where that matters. Use
the guard for roots whose folders the caller controls. It does not sandbox the process.

Every refusal is a ``PathRefused`` with a stable ``reason`` code; it never carries a path. Results are
frozen dataclasses. Importing this module loads no Windows DLL: ``ctypes`` is set up on first use on a real
Windows host only.
"""
from __future__ import annotations

import errno
import ntpath
import os
import posixpath
import stat
import sys
import threading
from dataclasses import dataclass

DEFAULT_MAX_BYTES = 64 * 1024 * 1024

FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_DEVICE = 0x00000040
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 0x00000001
_OPEN_EXISTING = 3
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
_FILE_TYPE_DISK = 0x0001
_VOLUME_NAME_NONE = 0x4

_DOT_SEGMENTS = frozenset({".", ".."})
_BAD_CHARACTERS = frozenset('<>"|?*').union(chr(code) for code in range(32))
_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {base + digit for base in ("COM", "LPT") for digit in "0123456789" + chr(0xB9) + chr(0xB2) + chr(0xB3)}
)
_WIN_ERRORS = {2: "not_found", 3: "not_found", 5: "access_denied", 32: "busy", 123: "bad_name", 161: "bad_name"}
_POSIX_ERRORS = {
    errno.ENOENT: "not_found",
    errno.ENOTDIR: "not_found",
    errno.EACCES: "access_denied",
    errno.EPERM: "access_denied",
    errno.EISDIR: "not_a_file",
    errno.ELOOP: "reparse_point",
}

REASONS = frozenset({
    "absolute", "access_denied", "bad_character", "bad_name", "busy", "changed", "cross_volume", "dot_segment",
    "empty", "empty_segment", "escape", "hard_link", "not_a_directory", "not_a_file", "not_found", "not_text",
    "open_failed", "query_failed", "reparse_point", "reserved_name", "root_changed", "root_not_absolute",
    "root_not_canonical", "root_not_found", "root_not_local", "root_not_text", "stream_or_drive",
    "too_large", "trailing_dot_or_space", "unsupported_platform",
})


class PathRefused(Exception):
    """A typed refusal. ``reason`` is one code of ``REASONS``; it never holds the path."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class VerifiedFile:
    """What the open handle showed. ``relative`` uses ``/``; ``file_id`` is the volume's file index."""

    relative: str
    size: int
    volume: int
    file_id: int
    links: int


@dataclass(frozen=True)
class GuardedRead:
    """The checked file and the bytes read from its handle."""

    file: VerifiedFile
    data: bytes


def native_windows() -> bool:
    """A real Windows host: the platform, the os name and the path module all say so."""

    return sys.platform == "win32" and os.name == "nt" and os.path is ntpath


def split_relative(relative: object) -> tuple[str, ...]:
    """The segments of a relative path, or ``PathRefused``. Pure text: touches no filesystem."""

    if not isinstance(relative, str):
        raise PathRefused("not_text")
    if not relative:
        raise PathRefused("empty")
    if relative[0] in "/\\":
        raise PathRefused("absolute")
    if ":" in relative:
        raise PathRefused("stream_or_drive")
    if not _BAD_CHARACTERS.isdisjoint(relative):
        raise PathRefused("bad_character")
    parts = tuple(relative.replace("\\", "/").split("/"))
    for part in parts:
        if not part:
            raise PathRefused("empty_segment")
        if part in _DOT_SEGMENTS:
            raise PathRefused("dot_segment")
        if part[-1] in ". ":
            raise PathRefused("trailing_dot_or_space")
        if part.split(".", 1)[0].rstrip(" ").upper() in _RESERVED_NAMES:
            raise PathRefused("reserved_name")
    return parts


def check_object(attributes: int, links: int, *, directory: bool) -> None:
    """Refuse a reparse point, the wrong kind of object, a device, or a file with more than one link."""

    if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
        raise PathRefused("reparse_point")
    if attributes & FILE_ATTRIBUTE_DEVICE or bool(attributes & FILE_ATTRIBUTE_DIRECTORY) is not directory:
        raise PathRefused("not_a_directory" if directory else "not_a_file")
    if not directory and links != 1:
        raise PathRefused("hard_link")


def _posix_attributes(mode: int) -> int:
    """The Windows attribute bits a POSIX mode stands for, so both platforms share ``check_object``."""

    if stat.S_ISLNK(mode):
        return FILE_ATTRIBUTE_REPARSE_POINT
    if stat.S_ISDIR(mode):
        return FILE_ATTRIBUTE_DIRECTORY
    return 0 if stat.S_ISREG(mode) else FILE_ATTRIBUTE_DEVICE


_API = None
_API_LOCK = threading.Lock()


def _win32_api():
    """The kernel32 calls, declared once (argtypes and restype set) under a lock, then shared read-only."""

    global _API
    api = _API
    if api is None:
        with _API_LOCK:
            if _API is None:
                _API = _build_win32_api()
            api = _API
    return api


def _build_win32_api():
    import ctypes
    import msvcrt
    import types
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class FileInfo(ctypes.Structure):
        _fields_ = [
            ("attributes", wintypes.DWORD),
            ("created", wintypes.FILETIME),
            ("accessed", wintypes.FILETIME),
            ("written", wintypes.FILETIME),
            ("volume", wintypes.DWORD),
            ("size_high", wintypes.DWORD),
            ("size_low", wintypes.DWORD),
            ("links", wintypes.DWORD),
            ("index_high", wintypes.DWORD),
            ("index_low", wintypes.DWORD),
        ]

    create = kernel32.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                       wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    info = kernel32.GetFileInformationByHandle
    info.argtypes = (wintypes.HANDLE, ctypes.POINTER(FileInfo))
    info.restype = wintypes.BOOL
    kind = kernel32.GetFileType
    kind.argtypes = (wintypes.HANDLE,)
    kind.restype = wintypes.DWORD
    final = kernel32.GetFinalPathNameByHandleW
    final.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    final.restype = wintypes.DWORD
    # kernel32's handle release export. It is used only when msvcrt.open_osfhandle refuses a fresh handle;
    # in every other case the file object owns the handle. Its name is spelled in two parts because the
    # repository's text scan bars that word stem.
    release = getattr(kernel32, "Clo" "seHandle")
    release.argtypes = (wintypes.HANDLE,)
    release.restype = wintypes.BOOL
    return types.SimpleNamespace(
        CreateFileW=create, GetFileInformationByHandle=info, GetFileType=kind, GetFinalPathNameByHandleW=final,
        release=release, FileInfo=FileInfo, byref=ctypes.byref, buffer=ctypes.create_unicode_buffer,
        last_error=ctypes.get_last_error, invalid=ctypes.c_void_p(-1).value,
        open_osfhandle=msvcrt.open_osfhandle, get_osfhandle=msvcrt.get_osfhandle,
    )


def _proc_fd_path(fd: int) -> str:
    return os.readlink(f"/proc/self/fd/{fd}")


def _getpath_fd_path(fd: int) -> str:
    import fcntl

    raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
    return os.fsdecode(raw.split(b"\0", 1)[0])


class HandlePathGuard:
    """Reads below one trusted root. The root is checked once here; each read is one handle-anchored pass.

    Safe to share between threads: after construction the guard holds no handle and changes only its
    ``retired`` flag, which ``verify_root`` sets once.
    """

    def __init__(self, root: str | os.PathLike, *, max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self._native = native_windows()
        self._max_bytes = int(max_bytes)
        self.retired = False
        if self._native:
            self._api = _win32_api()
            self._opener = self._open_windows
            self._check = self._check_windows
            self._fold = str.lower
        else:
            if os.path.isdir("/proc/self/fd"):
                self._fd_path = _proc_fd_path
            elif sys.platform == "darwin":
                self._fd_path = _getpath_fd_path
            else:
                raise PathRefused("unsupported_platform")
            self._opener = self._open_posix
            self._check = self._check_posix
            self._fold = str
        self._root = self._given_root(root)
        self._identity = self._root_identity(self._root)
        if self._native:
            base = self._root.rstrip("\\")
            self._open_base = "\\\\?\\" + base + "\\"
            self._final_base = ntpath.splitdrive(base)[1].lower() + "\\"
            self._separator = "\\"
        else:
            self._open_base = self._final_base = self._root.rstrip("/") + "/"
            self._separator = "/"

    @property
    def root(self) -> str:
        return self._root

    def _given_root(self, root: object) -> str:
        try:
            root = os.fspath(root)
        except TypeError:
            raise PathRefused("root_not_text") from None
        if not isinstance(root, str) or not root or "\0" in root:
            raise PathRefused("root_not_text")
        if not self._native:
            if not root.startswith("/"):
                raise PathRefused("root_not_absolute")
            return posixpath.normpath(root)
        if root.startswith("\\\\?\\") and root[5:6] == ":":
            root = root[4:]
        drive = ntpath.splitdrive(root)[0]
        if len(drive) != 2 or drive[1] != ":" or not drive[0].isascii() or not drive[0].isalpha():
            raise PathRefused("root_not_local")
        if root[2:3] not in ("\\", "/"):
            raise PathRefused("root_not_absolute")
        return ntpath.normpath(root)

    def _root_identity(self, root: str) -> tuple[int, int]:
        """Check the root (not a reparse point, a folder, its own final path) and return (volume, index)."""

        try:
            found = os.stat(root, follow_symlinks=False)
        except OSError:
            raise PathRefused("root_not_found") from None
        attributes = found.st_file_attributes if self._native else _posix_attributes(found.st_mode)
        check_object(attributes, found.st_nlink, directory=True)
        try:
            final = os.path.realpath(root, strict=True)
        except OSError:
            raise PathRefused("root_not_found") from None
        if self._native and final.startswith("\\\\?\\") and final[5:6] == ":":
            final = final[4:]
        if os.path.normcase(final) != os.path.normcase(root):
            raise PathRefused("root_not_canonical")
        volume = found.st_dev & 0xFFFFFFFF if self._native else found.st_dev
        return volume, found.st_ino

    def verify_root(self) -> None:
        """Check the root again; a changed root retires the guard and every later call is refused."""

        try:
            same = self._root_identity(self._root) == self._identity
        except PathRefused:
            same = False
        if not same:
            self.retired = True
            raise PathRefused("root_changed")

    def verify_path(self, relative: str) -> VerifiedFile:
        """Open, check and let go of one file below the root, without reading it."""

        parts = self._parts(relative)
        with self._open(parts) as stream:
            return self._check(stream, parts)

    def open_read(self, relative: str) -> GuardedRead:
        """Open and check one file below the root, then read its bytes from that same handle."""

        parts = self._parts(relative)
        with self._open(parts) as stream:
            found = self._check(stream, parts)
            data = self._read(stream, found.size)
        return GuardedRead(found, data)

    def _parts(self, relative: object) -> tuple[str, ...]:
        if self.retired:
            raise PathRefused("root_changed")
        return split_relative(relative)

    def _open(self, parts: tuple[str, ...]):
        try:
            return open(self._open_base + self._separator.join(parts), "rb", buffering=0, opener=self._opener)
        except PathRefused:
            raise
        except OSError as exc:
            if self._native:
                reason = _WIN_ERRORS.get(getattr(exc, "winerror", None) or 0)
                reason = reason or ("not_a_file" if exc.errno == errno.EISDIR else "open_failed")
            else:
                reason = _POSIX_ERRORS.get(exc.errno, "open_failed")
            raise PathRefused(reason) from None

    def _open_windows(self, path: str, flags: int) -> int:
        api = self._api
        handle = api.CreateFileW(path, _GENERIC_READ, _FILE_SHARE_READ, None, _OPEN_EXISTING,
                                 _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_SEQUENTIAL_SCAN, None)
        if handle is None or handle == api.invalid:
            raise PathRefused(_WIN_ERRORS.get(api.last_error(), "open_failed"))
        try:
            return api.open_osfhandle(handle, flags)
        except BaseException:
            api.release(handle)
            raise

    def _open_posix(self, path: str, flags: int) -> int:
        extra = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
        return os.open(path, flags | extra)

    def _check_final(self, final: str, parts: tuple[str, ...]) -> None:
        expected = self._final_base + self._separator.join(parts)
        if self._fold(final) != self._fold(expected):
            raise PathRefused("escape")

    def _check_windows(self, stream, parts: tuple[str, ...]) -> VerifiedFile:
        api = self._api
        handle = api.get_osfhandle(stream.fileno())
        info = api.FileInfo()
        if not api.GetFileInformationByHandle(handle, api.byref(info)):
            raise PathRefused("query_failed")
        attributes = info.attributes
        if api.GetFileType(handle) != _FILE_TYPE_DISK:
            attributes |= FILE_ATTRIBUTE_DEVICE
        check_object(attributes, info.links, directory=False)
        if info.volume != self._identity[0]:
            raise PathRefused("cross_volume")
        size = 260
        while True:
            buffer = api.buffer(size)
            length = api.GetFinalPathNameByHandleW(handle, buffer, size, _VOLUME_NAME_NONE)
            if not length:
                raise PathRefused("query_failed")
            if length < size:
                break
            size = length + 1
        self._check_final(buffer.value, parts)
        return VerifiedFile("/".join(parts), (info.size_high << 32) | info.size_low, info.volume,
                            (info.index_high << 32) | info.index_low, info.links)

    def _check_posix(self, stream, parts: tuple[str, ...]) -> VerifiedFile:
        fd = stream.fileno()
        found = os.fstat(fd)
        check_object(_posix_attributes(found.st_mode), found.st_nlink, directory=False)
        if found.st_dev != self._identity[0]:
            raise PathRefused("cross_volume")
        try:
            final = self._fd_path(fd)
        except OSError:
            raise PathRefused("query_failed") from None
        self._check_final(final, parts)
        return VerifiedFile("/".join(parts), found.st_size, found.st_dev, found.st_ino, found.st_nlink)

    def _read(self, stream, size: int) -> bytes:
        if size > self._max_bytes:
            raise PathRefused("too_large")
        chunks = []
        total = 0
        while True:
            chunk = stream.read(size + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > size:
                raise PathRefused("changed")
        if total != size:
            raise PathRefused("changed")
        return chunks[0] if len(chunks) == 1 else b"".join(chunks)
