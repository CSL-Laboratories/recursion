"""Confined fixture I/O. Hold ancestor handles; refuse links and reparse points.

POSIX uses directory-relative O_NOFOLLOW opens. Windows opens every ancestor without
FILE_SHARE_DELETE, preventing replacement while the leaf is opened and checked.
"""
from contextlib import ExitStack, contextmanager
from functools import lru_cache
import os
from pathlib import Path, PurePath
import stat

from eval.txtar import TxtarError, check_name


def safe_relative(name: str) -> str:
    # A str subclass could answer the check and the later split differently.
    if type(name) is not str:
        raise ValueError("unsafe_path")
    try:
        return check_name(name)
    except TxtarError:
        raise ValueError("unsafe_path") from None


def plain(info):
    return not (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400)


def regular_file(info):
    return plain(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def identity(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


@lru_cache(maxsize=1)
def _windows_api():
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    release = kernel.CloseHandle
    release.argtypes = (wintypes.HANDLE,)
    return create, release


@contextmanager
def _windows_handle(path, directory=False, write=False):
    import ctypes
    import msvcrt
    from ctypes import wintypes

    create, release = _windows_api()
    try:
        before = path.lstat()
    except FileNotFoundError:
        before = None
    if before is not None and not plain(before):
        raise ValueError("unsafe_path")
    # Windows applies the share mode only to a handle with data access: FILE_LIST_DIRECTORY, never 0.
    access = 1 if directory else (0x40000000 if write else 0x80000000)
    handle = create(str(path), access, 3, None, 4 if write else 3, 0x02200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    if directory:
        try:
            after = path.lstat()
            if not plain(after) or not stat.S_ISDIR(after.st_mode) or before is None or not identity(before, after):
                raise ValueError("unsafe_path")
            yield None
        finally:
            release(handle)
    else:
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_BINARY | (os.O_WRONLY if write else os.O_RDONLY))
        except BaseException:
            release(handle)
            raise
        try:
            after = path.lstat()
            opened = os.fstat(fd)
            if not plain(after) or not identity(after, opened) or not regular_file(opened):
                raise ValueError("unsafe_path")
            if before is not None and not identity(before, opened):
                raise ValueError("unsafe_path")
            yield fd
        finally:
            os.close(fd)


@contextmanager
def confined(root, name, *, write=False):
    parts = safe_relative(name.as_posix() if isinstance(name, PurePath) else name).split("/")
    root = Path(os.path.realpath(root))
    with ExitStack() as stack:
        if os.name == "nt":
            current = root
            stack.enter_context(_windows_handle(current, directory=True))
            for part in parts[:-1]:
                current /= part
                if write:
                    current.mkdir(exist_ok=True)
                stack.enter_context(_windows_handle(current, directory=True))
            fd = stack.enter_context(_windows_handle(current / parts[-1], write=write))
        else:
            fd = os.open(os.fspath(root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            for part in parts[:-1]:
                if write:
                    try:
                        os.mkdir(part, dir_fd=fd)
                    except FileExistsError:
                        pass
                fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                stack.callback(os.close, fd)
            flags = os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_WRONLY | os.O_CREAT if write else os.O_RDONLY)
            fd = os.open(parts[-1], flags, 0o600, dir_fd=fd)
            stack.callback(os.close, fd)
            if not regular_file(os.fstat(fd)):
                raise ValueError("unsafe_path")
        # The stack owns the descriptor even if constructing the stream fails.
        with os.fdopen(fd, "wb" if write else "rb", closefd=False) as stream:
            if write:
                stream.truncate(0)
            yield stream
