"""Windows handle confinement. Directory handles deny rename/delete while paths are in use.

``verify`` checks every held directory. ``verify_fd`` checks one opened file, the held root and the held
directories on that file's own path, so its cost follows the depth of the file and not the size of the
tree. When it left any held directory unchecked, a clean exit runs one full ``verify`` before the handles
close and raises if a directory moved, so nothing read under the guard is accepted without that check.
"""

import errno
import functools
import os
import stat
import threading
from contextlib import AbstractContextManager


def _win_handle_supported() -> bool:
    import ctypes
    return os.name == "nt" and hasattr(ctypes, "WinDLL")


def plain_path(info, path) -> bool:
    """True when ``path``, whose ``lstat`` is ``info``, is no link, junction or other reparse point."""
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        return False
    isjunction = getattr(os.path, "isjunction", None)
    return not os.path.islink(path) and not (isjunction is not None and isjunction(path))


def identity(path):
    """The device and inode of what ``path`` names now, or ``None`` when it names nothing."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino


def same_file(path, expected) -> None:
    """Raise ``OSError`` unless ``path`` still names the file whose ``identity`` was ``expected``."""
    found = identity(path)
    if found is None:
        raise FileNotFoundError(errno.ENOENT, "the file is gone", path)
    if found != expected:
        raise OSError(errno.ESTALE, "another file took its place", path)


def discard(path) -> None:
    """Unlink ``path``. Windows refuses a read-only file, so that is cleared first; the caller puts it back."""
    info = os.lstat(path)
    mode = stat.S_IMODE(info.st_mode)
    if not mode & stat.S_IWRITE and plain_path(info, path):  # chmod would follow a link to its target
        os.chmod(path, mode | stat.S_IWRITE)
    os.remove(path)


def _writable(path, mode) -> None:
    info = os.lstat(path)
    if plain_path(info, path):
        os.chmod(path, stat.S_IMODE(info.st_mode) | mode)


def remove_tree(root) -> None:
    """Remove a workspace even when its worker, now gone, left entries read-only. No link is followed."""
    import shutil  # loaded on use: a capture imports this module and stays cheap to start
    try:
        os.lstat(root)
    except FileNotFoundError:  # its worker, or an earlier release, removed it
        return
    try:
        shutil.rmtree(root)
    except PermissionError:
        _writable(root, stat.S_IRWXU)
        for parent, dirs, files in os.walk(root):
            for name in dirs:
                _writable(os.path.join(parent, name), stat.S_IRWXU)
            for name in files if os.name == "nt" else ():  # POSIX needs only the directory
                _writable(os.path.join(parent, name), stat.S_IWRITE)
        shutil.rmtree(root)


def abandon_tree(root, exc) -> None:
    """Clean up after ``exc``. A second failure is noted on it and never takes its place."""
    try:
        remove_tree(root)
    except OSError as left:
        exc.add_note(f"workspace cleanup failed at {root}: {type(left).__name__}")


def _child_prefix(prefix: str) -> str:
    return prefix if prefix.endswith("\\") else prefix + "\\"


class PathGuard(AbstractContextManager):
    def __init__(self, root, enabled=True):
        self.enabled = enabled and _win_handle_supported()
        self.root = root
        self._lock = threading.RLock()
        self.handles = {}
        self.prefix = None
        self.paths = {}
        self._by_final = {}
        self._unsettled = False  # verify_fd left a held directory for the next full verify

    def __enter__(self):
        if self.enabled:
            try:
                self.pin(self.root)
            except BaseException:
                self.__exit__(None, None, None)
                raise
        return self

    def __exit__(self, *args):
        with self._lock:
            failure = None
            try:
                if self.enabled:
                    if self._unsettled and not any(args):
                        try:
                            self.verify()
                        except BaseException as exc:
                            failure = exc
                    api = _api()
                    for handle in reversed(tuple(self.handles.values())):
                        try:
                            api.CloseHandle(handle)
                        except BaseException as exc:
                            if failure is None or (isinstance(failure, Exception)
                                                   and not isinstance(exc, Exception)):
                                failure = exc
                if failure is not None:
                    raise failure
            finally:
                self.handles.clear()
                self.paths.clear()
                self._by_final.clear()
                self._unsettled = False
                self.prefix = None

    def pin(self, path):
        if not self.enabled:
            return
        with self._lock:
            if path not in self.handles:
                self._pin(path)

    def _pin(self, path):
        api = _api()
        # No FILE_SHARE_DELETE: every ancestor remains in place until this guard closes.
        handle = api.CreateFileW(path, 0x80000000, 3, None, 3, 0x02200000, None)
        if handle == _invalid():
            raise OSError("cannot hold a plain directory")
        try:
            _plain_handle(api, handle)
            final = _final(api, handle)
            if self.prefix is None:
                expected = _normalized(os.path.realpath(self.root))
                if final != expected:
                    raise OSError("root handle path changed")
                self.prefix = final
            elif not final.startswith(_child_prefix(self.prefix)):
                raise OSError("directory handle escaped root")
            self.handles[path] = handle
            self.paths[path] = final
            self._by_final[final] = path
        except BaseException:
            self.handles.pop(path, None)
            self.paths.pop(path, None)
            api.CloseHandle(handle)
            raise

    def unpin(self, path):
        """Let go of one held directory, so that a rollback can remove it. Its ancestors stay held."""
        with self._lock:
            handle = self.handles.pop(path, None)
            if handle is not None:
                self._by_final.pop(self.paths.pop(path), None)
                _api().CloseHandle(handle)

    def verify(self):
        if not self.enabled:
            return
        with self._lock:
            api = _api()
            for path in self.handles:
                self._verify_held(api, path)
            self._unsettled = False

    def _verify_held(self, api, path):
        handle = self.handles[path]
        _plain_handle(api, handle)
        if _final(api, handle) != self.paths[path]:
            raise OSError("held directory moved")

    def verify_fd(self, fd):
        """Refuse ``fd`` unless it is a plain file beneath the held root and its held directories are in place."""
        if not self.enabled:
            return
        import msvcrt
        with self._lock:
            api = _api()
            handle = msvcrt.get_osfhandle(fd)
            _plain_handle(api, handle)
            final = _final(api, handle)
            if self.prefix is None or not final.startswith(_child_prefix(self.prefix)):
                raise OSError("file handle escaped root")
            checked = 1  # the root, last
            end = final.rfind("\\")
            while end > len(self.prefix):
                path = self._by_final.get(final[:end])
                if path is not None:
                    self._verify_held(api, path)
                    checked += 1
                end = final.rfind("\\", 0, end)
            if checked != len(self.handles):
                self._unsettled = True
            # Check the held canonical root immediately before the caller uses the file.
            self._verify_held(api, self.root)


def _normalized(path):
    if path.startswith("\\\\?\\"):
        path = path[4:]
        if path.startswith("UNC\\"):
            path = "\\\\" + path[4:]
    return os.path.normcase(os.path.normpath(path))


def _invalid():
    import ctypes
    return ctypes.c_void_p(-1).value


@functools.lru_cache(maxsize=None)
def _api():
    """kernel32 with every prototype set, built once and shared: a WinDLL per call is a large fixed cost."""
    import ctypes
    from ctypes import wintypes
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                               wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    api.CreateFileW.restype = wintypes.HANDLE
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL
    api.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    api.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    api.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    api.GetFileInformationByHandleEx.restype = wintypes.BOOL
    return api


@functools.lru_cache(maxsize=None)
def _attributes_type():
    import ctypes
    from ctypes import wintypes

    class Attributes(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    return Attributes


def _plain_handle(api, handle):
    import ctypes
    info = _attributes_type()()
    if not api.GetFileInformationByHandleEx(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
        raise OSError("cannot inspect opened handle")
    if info.attributes & 0x400 or info.tag:
        raise OSError("opened handle is a reparse point")


def _final(api, handle):
    import ctypes
    buffer = ctypes.create_unicode_buffer(32768)
    size = api.GetFinalPathNameByHandleW(handle, buffer, len(buffer), 0)
    if not size or size >= len(buffer):
        raise OSError("cannot resolve opened handle")
    return _normalized(buffer.value)
