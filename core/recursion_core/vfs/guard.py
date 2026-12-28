"""Windows handle confinement. Directory handles deny rename/delete while paths are in use."""

import os
import threading
from contextlib import AbstractContextManager


def _win_handle_supported() -> bool:
    import ctypes
    return os.name == "nt" and hasattr(ctypes, "WinDLL")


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

    def __enter__(self):
        if self.enabled:
            try:
                self.pin(self.root)
            except BaseException as exc:
                self.__exit__(type(exc), exc, exc.__traceback__)
                raise
        return self

    def __exit__(self, *args):
        in_flight = args[1] if len(args) > 1 else None
        with self._lock:
            failure = None
            try:
                if self.enabled:
                    api = _api()
                    for handle in reversed(tuple(self.handles.values())):
                        try:
                            _close_handle(api, handle)
                        except BaseException as exc:
                            if failure is None or (isinstance(failure, Exception)
                                                   and not isinstance(exc, Exception)):
                                failure = exc
                if in_flight is not None and isinstance(failure, Exception):
                    in_flight.add_note("CloseHandle failed during guard cleanup: %s" % failure)
                elif failure is not None:
                    raise failure
            finally:
                self.handles.clear()
                self.paths.clear()
                self.prefix = None

    def pin(self, path):
        if not self.enabled:
            return
        with self._lock:
            if path not in self.handles:
                self._pin(path)

    def unpin(self, path):
        if not self.enabled:
            return
        with self._lock:
            handle = self.handles.pop(path, None)
            self.paths.pop(path, None)
            if handle is not None:
                _close_handle(_api(), handle)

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
        except BaseException as exc:
            self.handles.pop(path, None)
            self.paths.pop(path, None)
            try:
                _close_handle(api, handle)
            except OSError as close_err:
                exc.add_note("CloseHandle failed during pin cleanup: %s" % close_err)
            raise

    def verify(self):
        if not self.enabled:
            return
        with self._lock:
            api = _api()
            for path, handle in self.handles.items():
                _plain_handle(api, handle)
                if _final(api, handle) != self.paths[path]:
                    raise OSError("held directory moved")

    def verify_fd(self, fd):
        if not self.enabled:
            return
        import msvcrt
        with self._lock:
            self.verify()
            api = _api()
            handle = msvcrt.get_osfhandle(fd)
            _plain_handle(api, handle)
            if self.prefix is None or not _final(api, handle).startswith(_child_prefix(self.prefix)):
                raise OSError("file handle escaped root")
            # Recheck the held canonical root immediately before the caller uses the file.
            if _final(api, self.handles[self.root]) != self.prefix:
                raise OSError("root handle moved")


def _normalized(path):
    if path.startswith("\\\\?\\"):
        path = path[4:]
        if path.startswith("UNC\\"):
            path = "\\\\" + path[4:]
    return os.path.normcase(os.path.normpath(path))


def _invalid():
    import ctypes
    return ctypes.c_void_p(-1).value


def _close_handle(api, handle):
    import ctypes
    res = api.CloseHandle(handle)
    if res is not None and not res:
        get_last_error = getattr(ctypes, "get_last_error", None)
        win_error = getattr(ctypes, "WinError", None)
        err = get_last_error() if get_last_error else 0
        raise win_error(err) if err and win_error else OSError("CloseHandle returned 0")


def _api():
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


def _plain_handle(api, handle):
    import ctypes
    from ctypes import wintypes

    class Attributes(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    info = Attributes()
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
