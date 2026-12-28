"""POSIX pinned-directory, Windows CRT sharing/path-lock, and atomic record I/O for ``setup.observe``.

Leaf I/O module in the acyclic ``setup.observe`` dependency graph:
``_observe_paths`` -> ``_observe_io`` -> ``observe``.

Helpers look up sibling names on ``sys.modules.get("recursion_core.setup.observe")``
via ``_obs_attr`` with local fallback so every monkeypatch target on ``observe``
propagates identically without introducing any import cycle.
"""

from __future__ import annotations

import errno
import os
import random
import stat
import sys
import threading
import time

from recursion_core.setup import _observe_paths as _paths

_RECORD_CAP = 1024 * 1024
_POSIX_GETEUID = os.geteuid if hasattr(os, "geteuid") else None

_NT_SHARE_RETRIES = 30
_NT_SHARE_WINERRORS = (5, 32)  # ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
_NT_SHARE_FIRST_SLEEP = 0.002
_NT_SHARE_MAX_SLEEP = 0.06
_NT_SHARE_JITTER = 0.25
_NT_SHARE_DEADLINE = 4.0

_NT_PATH_LOCKS_GUARD = threading.Lock()
_NT_PATH_LOCKS: dict[str, list] = {}
_NT_KERNEL32 = None


def _obs_attr(name: str, default):
    mod = sys.modules.get("recursion_core.setup.observe")
    return getattr(mod, name, default) if mod is not None else default


def _extra_flag(name: str) -> int:
    os_mod = _obs_attr("os", os)
    value = getattr(os_mod, name, 0)
    return value if isinstance(value, int) and value else 0


def _supports_dir_fd() -> bool:
    os_mod = _obs_attr("os", os)
    extra_flag = _obs_attr("_extra_flag", _extra_flag)
    if os_mod.name != "posix":
        return False
    if not (extra_flag("O_DIRECTORY") and extra_flag("O_NOFOLLOW")):
        return False
    supported = getattr(os_mod, "supports_dir_fd", set())
    follow_supported = getattr(os_mod, "supports_follow_symlinks", set())
    return (
        os_mod.open in supported
        and os_mod.mkdir in supported
        and os_mod.rename in supported
        and os_mod.unlink in supported
        and os_mod.stat in supported
        and os_mod.stat in follow_supported
    )


def _require_trusted_chain(path: str) -> None:
    os_mod = _obs_attr("os", os)
    uid_fn = _obs_attr("_POSIX_GETEUID", _POSIX_GETEUID)
    trusted = (0, uid_fn())
    names = [name for name in os_mod.path.abspath(path).split("/") if name]
    current, links = "/", 0
    while True:
        info = os_mod.lstat(current)
        if info.st_uid not in trusted or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
            raise PermissionError(errno.EACCES, "a folder above the state folder is not trusted", current)
        if not names:
            return
        candidate = os_mod.path.join(current, names.pop(0))
        info = os_mod.lstat(candidate)
        if stat.S_ISLNK(info.st_mode):
            links += 1
            if info.st_uid not in trusted or links > 40:
                raise PermissionError(errno.EACCES, "a link above the state folder is not trusted", candidate)
            target = os_mod.readlink(candidate)
            if target.startswith("/"):
                current = "/"
            names[:0] = [part for part in target.split("/") if part]
            continue
        current = candidate


def _open_pinned_dir(state_home: str, *, home: str, base: str) -> int:
    """Walk from the canonicalized trusted base into ``observe`` and return its pinned fd."""

    os_mod = _obs_attr("os", os)
    uid_fn = _obs_attr("_POSIX_GETEUID", _POSIX_GETEUID)
    extra_flag = _obs_attr("_extra_flag", _extra_flag)
    text_under = _obs_attr("_text_under", lambda p, r: _paths.text_under(p, r, os_mod))
    require_chain = _obs_attr("_require_trusted_chain", _require_trusted_chain)
    dir_flags = (
        os_mod.O_RDONLY
        | extra_flag("O_DIRECTORY")
        | extra_flag("O_NOFOLLOW")
        | extra_flag("O_CLOEXEC")
    )
    norm_state = os_mod.path.abspath(state_home)
    if text_under(state_home, home):
        norm_home = os_mod.path.abspath(home)
        anchor = os_mod.path.realpath(norm_home)
        rel = os_mod.path.relpath(norm_state, norm_home)
        state_parts = [] if rel == "." else [p for p in rel.split(os_mod.sep) if p]
        steps = [(p, False) for p in state_parts] + [("recursion", False), ("observe", True)]
    elif norm_state == os_mod.sep:
        anchor = os_mod.sep
        steps = [("recursion", False), ("observe", True)]
    else:
        parent = os_mod.path.dirname(norm_state)
        leaf = os_mod.path.basename(norm_state)
        require_chain(parent)
        anchor = os_mod.path.realpath(parent)
        steps = [(leaf, False), ("recursion", False), ("observe", True)]

    cur = os_mod.open(anchor, dir_flags)
    try:
        for part, tighten in steps:
            created = False
            try:
                nxt = os_mod.open(part, dir_flags, dir_fd=cur)
            except FileNotFoundError:
                try:
                    os_mod.mkdir(part, 0o700, dir_fd=cur)
                    created = True
                except FileExistsError:
                    created = False
                nxt = os_mod.open(part, dir_flags, dir_fd=cur)
            if os_mod.fstat(nxt).st_uid != uid_fn():
                os_mod.close(nxt)
                raise PermissionError(errno.EPERM, "not this user's folder", part)
            try:
                if created or tighten:
                    os_mod.fchmod(nxt, 0o700)
            except BaseException:
                os_mod.close(nxt)
                raise
            os_mod.close(cur)
            cur = nxt
        return cur
    except BaseException:
        os_mod.close(cur)
        raise


def _is_link(target: str, *, dir_fd: int | None) -> bool:
    os_mod = _obs_attr("os", os)
    try:
        info = (
            os_mod.lstat(target)
            if dir_fd is None
            else os_mod.stat(target, dir_fd=dir_fd, follow_symlinks=False)
        )
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode)


def _nt_share_delay(attempt: int) -> float:
    """Sleep after failed attempt ``attempt`` (0 based): doubling from 2 ms, capped, plus up to 25% jitter.

    Without jitter the 29 sleeps of a full run add up to 1.502 s; with the most jitter, 1.8775 s.
    """

    first_sleep = _obs_attr("_NT_SHARE_FIRST_SLEEP", _NT_SHARE_FIRST_SLEEP)
    max_sleep = _obs_attr("_NT_SHARE_MAX_SLEEP", _NT_SHARE_MAX_SLEEP)
    jitter = _obs_attr("_NT_SHARE_JITTER", _NT_SHARE_JITTER)
    random_mod = _obs_attr("random", random)
    base = min(first_sleep * 2**attempt, max_sleep)
    return base * (1.0 + jitter * random_mod.random())


def _retry_nt_sharing(action, *, before=None):
    """Run ``action``; on Windows retry briefly while another caller holds the file.

    NTFS refuses a replace, chmod or open of a file another handle has open with
    ``PermissionError`` and winerror 5 or 32. Only that error is retried, only when
    ``os.name`` is ``"nt"``, up to ``_NT_SHARE_RETRIES`` attempts, sleeping
    ``_nt_share_delay`` between them, and never sleeping past ``_NT_SHARE_DEADLINE``
    seconds (``time.monotonic``) from the first attempt. On Windows ``before``
    runs ahead of every attempt, so a symlink put in place meanwhile is refused, never
    followed. Any other error is raised on the first attempt. Elsewhere ``action`` runs
    once, with no check added, no retry and no sleep.
    """

    os_mod = _obs_attr("os", os)
    if os_mod.name != "nt":
        return action()
    time_mod = _obs_attr("time", time)
    winerrors = _obs_attr("_NT_SHARE_WINERRORS", _NT_SHARE_WINERRORS)
    retries = _obs_attr("_NT_SHARE_RETRIES", _NT_SHARE_RETRIES)
    deadline_s = _obs_attr("_NT_SHARE_DEADLINE", _NT_SHARE_DEADLINE)
    delay_fn = _obs_attr("_nt_share_delay", _nt_share_delay)
    deadline = time_mod.monotonic() + deadline_s
    attempt = 0
    while True:
        if before is not None:
            before()
        try:
            return action()
        except PermissionError as exc:
            if (
                getattr(exc, "winerror", None) not in winerrors
                or attempt + 1 >= retries
            ):
                raise
            delay = delay_fn(attempt)
            if time_mod.monotonic() + delay > deadline:
                raise
        time_mod.sleep(delay)
        attempt += 1


def _nt_lock_key(path: str) -> str:
    os_mod = _obs_attr("os", os)
    full = path if os_mod.path.isabs(path) else os_mod.path.abspath(path)
    return os_mod.path.normcase(os_mod.path.normpath(full)).lower()


class _NtPathLock:
    """Serialize in-process Windows replace, chmod and read calls on the same record path."""

    __slots__ = ("_key", "_entry")

    def __init__(self, path: str) -> None:
        os_mod = _obs_attr("os", os)
        lock_key = _obs_attr("_nt_lock_key", _nt_lock_key)
        self._key = lock_key(path) if os_mod.name == "nt" else None
        self._entry = None

    def __enter__(self) -> None:
        key = self._key
        if key is None:
            return
        guard = _obs_attr("_NT_PATH_LOCKS_GUARD", _NT_PATH_LOCKS_GUARD)
        locks = _obs_attr("_NT_PATH_LOCKS", _NT_PATH_LOCKS)
        threading_mod = _obs_attr("threading", threading)
        with guard:
            entry = locks.get(key)
            if entry is None:
                entry = [threading_mod.RLock(), 0]
                locks[key] = entry
            entry[1] += 1
            self._entry = entry
        try:
            entry[0].acquire()
        except BaseException:
            self._release_ref()
            raise

    def __exit__(self, exc_type, exc, tb) -> None:
        entry = self._entry
        if entry is None:
            return
        try:
            entry[0].release()
        finally:
            self._release_ref()

    def _release_ref(self) -> None:
        key = self._key
        entry = self._entry
        self._entry = None
        if key is None or entry is None:
            return
        guard = _obs_attr("_NT_PATH_LOCKS_GUARD", _NT_PATH_LOCKS_GUARD)
        locks = _obs_attr("_NT_PATH_LOCKS", _NT_PATH_LOCKS)
        with guard:
            entry[1] -= 1
            if entry[1] == 0 and locks.get(key) is entry:
                del locks[key]


def _nt_kernel32():
    """Lazily bind ``kernel32`` ``SetLastError``/``GetLastError`` on real Windows, None elsewhere."""

    global _NT_KERNEL32
    obs = sys.modules.get("recursion_core.setup.observe")
    cached = getattr(obs, "_NT_KERNEL32", _NT_KERNEL32) if obs is not None else _NT_KERNEL32
    sys_mod = _obs_attr("sys", sys)
    if cached is None and sys_mod.platform == "win32":
        import ctypes

        windll = getattr(ctypes, "WinDLL", None)
        if windll is None:
            return None
        dll = windll("kernel32", use_last_error=False)
        dll.SetLastError.argtypes = [ctypes.c_uint32]
        dll.SetLastError.restype = None
        dll.GetLastError.argtypes = []
        dll.GetLastError.restype = ctypes.c_uint32
        _NT_KERNEL32 = dll
        if obs is not None:
            obs._NT_KERNEL32 = dll
        return dll
    return cached


def _open_record_nt(target_ref: str, flags: int) -> int:
    """Open ``target_ref`` via ``os.open``, preserving the Win32 error code dropped by the Windows CRT.

    On Windows ``os.open`` calls UCRT ``_wopen``, which reports ``ERROR_SHARING_VIOLATION`` (32) and
    ``ERROR_ACCESS_DENIED`` (5) as ``PermissionError(errno.EACCES)`` with ``winerror=None`` while
    leaving the thread-local Win32 last error set. Attaching that code lets ``_retry_nt_sharing``
    retry real sharing violations without retrying non-sharing ``PermissionError`` failures.
    """

    os_mod = _obs_attr("os", os)
    kernel32 = _obs_attr("_nt_kernel32", _nt_kernel32)()
    if kernel32 is not None:
        kernel32.SetLastError(0)
    try:
        return os_mod.open(target_ref, flags)
    except PermissionError as exc:
        if getattr(exc, "winerror", None) is None and kernel32 is not None:
            code = int(kernel32.GetLastError())
            if code:
                exc.winerror = code
        raise


def _unlink_regular(target: str, *, dir_fd: int | None) -> None:
    os_mod = _obs_attr("os", os)
    try:
        info = (
            os_mod.lstat(target)
            if dir_fd is None
            else os_mod.stat(target, dir_fd=dir_fd, follow_symlinks=False)
        )
    except FileNotFoundError:
        return
    if not stat.S_ISLNK(info.st_mode):
        if dir_fd is None:
            os_mod.unlink(target)
        else:
            os_mod.unlink(target, dir_fd=dir_fd)


def _write_flags() -> int:
    os_mod = _obs_attr("os", os)
    extra_flag = _obs_attr("_extra_flag", _extra_flag)
    return (
        os_mod.O_WRONLY
        | os_mod.O_CREAT
        | os_mod.O_EXCL
        | extra_flag("O_CLOEXEC")
        | extra_flag("O_NOINHERIT")
        | extra_flag("O_BINARY")
        | extra_flag("O_NOFOLLOW")
    )


def _write_bytes(path: str, blob: bytes, *, dir_fd: int | None = None) -> None:
    os_mod = _obs_attr("os", os)
    is_link = _obs_attr("_is_link", _is_link)
    get_flags = _obs_attr("_write_flags", _write_flags)
    retry = _obs_attr("_retry_nt_sharing", _retry_nt_sharing)
    unlink = _obs_attr("_unlink_regular", _unlink_regular)
    path_lock = _obs_attr("_NtPathLock", _NtPathLock)

    name = os_mod.path.basename(path)
    target_ref = name if dir_fd is not None else path
    if is_link(target_ref, dir_fd=dir_fd):
        raise OSError(errno.ELOOP, "link", path)
    directory = os_mod.path.dirname(path)
    flags = get_flags()
    fd = None
    tmp_ref = None
    for _attempt in range(16):
        tmp_name = f".{name}.{os_mod.getpid()}.{os_mod.urandom(8).hex()}.tmp"
        candidate = tmp_name if dir_fd is not None else os_mod.path.join(directory, tmp_name)
        if is_link(candidate, dir_fd=dir_fd):
            continue
        try:
            fd = (
                os_mod.open(candidate, flags, 0o600)
                if dir_fd is None
                else os_mod.open(candidate, flags, 0o600, dir_fd=dir_fd)
            )
            tmp_ref = candidate
            break
        except FileExistsError:
            fd = None
            continue
    if fd is None or tmp_ref is None:
        raise OSError(errno.EEXIST, "temp name", path)

    def check_not_link() -> None:
        if is_link(target_ref, dir_fd=None):
            raise OSError(errno.ELOOP, "link", path)

    replaced = False
    try:
        try:
            view = memoryview(blob)
            while view:
                written = os_mod.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, "short write", tmp_ref)
                view = view[written:]
            if hasattr(os_mod, "fchmod"):
                os_mod.fchmod(fd, 0o600)
            else:
                os_mod.chmod(tmp_ref, 0o600)
            os_mod.fsync(fd)
        finally:
            os_mod.close(fd)
        if dir_fd is None:
            with path_lock(path):
                if is_link(target_ref, dir_fd=None):
                    raise OSError(errno.ELOOP, "link", path)
                retry(lambda: os_mod.replace(tmp_ref, target_ref), before=check_not_link)
                replaced = True
                if not os_mod.path.islink(path):
                    retry(lambda: os_mod.chmod(path, 0o600), before=check_not_link)
        else:
            if is_link(target_ref, dir_fd=dir_fd):
                raise OSError(errno.ELOOP, "link", path)
            os_mod.replace(tmp_ref, target_ref, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
            os_mod.fsync(dir_fd)
    except BaseException:
        if not replaced:
            unlink(tmp_ref, dir_fd=dir_fd)
        raise


def _read_flags() -> int:
    os_mod = _obs_attr("os", os)
    extra_flag = _obs_attr("_extra_flag", _extra_flag)
    return (
        os_mod.O_RDONLY
        | extra_flag("O_CLOEXEC")
        | extra_flag("O_NOINHERIT")
        | extra_flag("O_BINARY")
        | extra_flag("O_NOFOLLOW")
    )


def _read_record(path: str, *, dir_fd: int | None = None) -> str:
    """The record bytes now at ``path``. A symlink is refused, not followed."""

    os_mod = _obs_attr("os", os)
    is_link = _obs_attr("_is_link", _is_link)
    get_flags = _obs_attr("_read_flags", _read_flags)
    open_nt = _obs_attr("_open_record_nt", _open_record_nt)
    retry = _obs_attr("_retry_nt_sharing", _retry_nt_sharing)
    path_lock = _obs_attr("_NtPathLock", _NtPathLock)
    read_fd = _obs_attr("_read_record_fd", _read_record_fd)

    target_ref = os_mod.path.basename(path) if dir_fd is not None else path
    if is_link(target_ref, dir_fd=dir_fd):
        raise OSError(errno.ELOOP, "link", path)
    flags = get_flags()
    if dir_fd is None:

        def check_not_link() -> None:
            if is_link(target_ref, dir_fd=None):
                raise OSError(errno.ELOOP, "link", path)

        with path_lock(path):
            fd = retry(lambda: open_nt(target_ref, flags), before=check_not_link)
            return read_fd(fd, path)
    fd = os_mod.open(target_ref, flags, dir_fd=dir_fd)
    return read_fd(fd, path)


def _read_record_fd(fd: int, path: str) -> str:
    os_mod = _obs_attr("os", os)
    record_cap = _obs_attr("_RECORD_CAP", _RECORD_CAP)
    try:
        chunks = []
        total = 0
        while True:
            block = os_mod.read(fd, 65536)
            if not block:
                break
            total += len(block)
            if total > record_cap:
                raise OSError(errno.EFBIG, "file is too large", path)
            chunks.append(block)
        try:
            return b"".join(chunks).decode("ascii")
        except UnicodeDecodeError:
            raise OSError(errno.EINVAL, "record", path) from None
    finally:
        os_mod.close(fd)
