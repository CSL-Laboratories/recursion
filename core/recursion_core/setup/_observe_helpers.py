"""Pinned directories, atomic record replacement and bounded readback for setup.observe.

Resolve the platform and other record operations through observe at call time so
a caller can replace them there, including during a Windows sharing retry.
"""

from __future__ import annotations

from .. import setup


def _supports_dir_fd() -> bool:
    observe = setup.observe
    if observe.os.name != "posix":
        return False
    if not (observe._extra_flag("O_DIRECTORY") and observe._extra_flag("O_NOFOLLOW")):
        return False
    supported = getattr(observe.os, "supports_dir_fd", set())
    follow_supported = getattr(observe.os, "supports_follow_symlinks", set())
    return (
        observe.os.open in supported
        and observe.os.mkdir in supported
        and observe.os.rename in supported
        and observe.os.unlink in supported
        and observe.os.stat in supported
        and observe.os.stat in follow_supported
    )


def _require_trusted_chain(path: str) -> None:
    observe = setup.observe
    trusted = (0, observe._POSIX_GETEUID())
    names = [name for name in observe.os.path.abspath(path).split("/") if name]
    current, links = "/", 0
    while True:
        info = observe.os.lstat(current)
        if info.st_uid not in trusted or (info.st_mode & 0o022 and not info.st_mode & observe.stat.S_ISVTX):
            raise PermissionError(observe.errno.EACCES, "a folder above the state folder is not trusted", current)
        if not names:
            return
        candidate = observe.os.path.join(current, names.pop(0))
        info = observe.os.lstat(candidate)
        if observe.stat.S_ISLNK(info.st_mode):
            links += 1
            if info.st_uid not in trusted or links > 40:
                raise PermissionError(observe.errno.EACCES, "a link above the state folder is not trusted", candidate)
            target = observe.os.readlink(candidate)
            if target.startswith("/"):
                current = "/"
            names[:0] = [part for part in target.split("/") if part]
            continue
        current = candidate


def _open_pinned_dir(state_home: str, *, home: str, base: str) -> int:
    """Walk from the canonicalized trusted base into ``observe`` and return its pinned fd."""

    observe = setup.observe
    dir_flags = (
        observe.os.O_RDONLY
        | observe._extra_flag("O_DIRECTORY")
        | observe._extra_flag("O_NOFOLLOW")
        | observe._extra_flag("O_CLOEXEC")
    )
    norm_state = observe.os.path.abspath(state_home)
    if observe._text_under(state_home, home):
        norm_home = observe.os.path.abspath(home)
        anchor = observe.os.path.realpath(norm_home)
        rel = observe.os.path.relpath(norm_state, norm_home)
        state_parts = [] if rel == "." else [p for p in rel.split(observe.os.sep) if p]
        steps = [(p, False) for p in state_parts] + [("recursion", False), ("observe", True)]
    elif norm_state == observe.os.sep:
        anchor = observe.os.sep
        steps = [("recursion", False), ("observe", True)]
    else:
        parent = observe.os.path.dirname(norm_state)
        leaf = observe.os.path.basename(norm_state)
        observe._require_trusted_chain(parent)
        anchor = observe.os.path.realpath(parent)
        steps = [(leaf, False), ("recursion", False), ("observe", True)]

    cur = observe.os.open(anchor, dir_flags)
    try:
        for part, tighten in steps:
            created = False
            try:
                nxt = observe.os.open(part, dir_flags, dir_fd=cur)
            except FileNotFoundError:
                try:
                    observe.os.mkdir(part, 0o700, dir_fd=cur)
                    created = True
                except FileExistsError:
                    created = False
                nxt = observe.os.open(part, dir_flags, dir_fd=cur)
            if observe.os.fstat(nxt).st_uid != observe._POSIX_GETEUID():
                observe.os.close(nxt)
                raise PermissionError(observe.errno.EPERM, "not this user's folder", part)
            try:
                if created or tighten:
                    observe.os.fchmod(nxt, 0o700)
            except BaseException:
                observe.os.close(nxt)
                raise
            observe.os.close(cur)
            cur = nxt
        return cur
    except BaseException:
        observe.os.close(cur)
        raise


def _is_link(target: str, *, dir_fd: int | None) -> bool:
    observe = setup.observe
    try:
        info = (
            observe.os.lstat(target)
            if dir_fd is None
            else observe.os.stat(target, dir_fd=dir_fd, follow_symlinks=False)
        )
    except FileNotFoundError:
        return False
    return observe.stat.S_ISLNK(info.st_mode)


def _nt_share_delay(attempt: int) -> float:
    """Sleep after failed attempt ``attempt`` (0 based): doubling from 2 ms, capped, plus up to 25% jitter.

    Without jitter the 29 sleeps of a full run add up to 1.502 s; with the most jitter, 1.8775 s.
    """

    observe = setup.observe
    base = min(observe._NT_SHARE_FIRST_SLEEP * 2**attempt, observe._NT_SHARE_MAX_SLEEP)
    return base * (1.0 + observe._NT_SHARE_JITTER * observe.random.random())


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

    observe = setup.observe
    if observe.os.name != "nt":
        return action()
    deadline = observe.time.monotonic() + observe._NT_SHARE_DEADLINE
    attempt = 0
    while True:
        if before is not None:
            before()
        try:
            return action()
        except PermissionError as exc:
            if (
                getattr(exc, "winerror", None) not in observe._NT_SHARE_WINERRORS
                or attempt + 1 >= observe._NT_SHARE_RETRIES
            ):
                raise
            delay = observe._nt_share_delay(attempt)
            if observe.time.monotonic() + delay > deadline:
                raise
        observe.time.sleep(delay)
        attempt += 1


def _nt_lock_key(path: str) -> str:
    observe = setup.observe
    full = path if observe.os.path.isabs(path) else observe.os.path.abspath(path)
    return observe.os.path.normcase(observe.os.path.normpath(full)).lower()


class _NtPathLock:
    """Serialize in-process Windows replace, chmod and read calls on the same record path."""

    __slots__ = ("_key", "_entry")

    def __init__(self, path: str) -> None:
        observe = setup.observe
        self._key = observe._nt_lock_key(path) if observe.os.name == "nt" else None
        self._entry = None

    def __enter__(self) -> None:
        observe = setup.observe
        key = self._key
        if key is None:
            return
        with observe._NT_PATH_LOCKS_GUARD:
            entry = observe._NT_PATH_LOCKS.get(key)
            if entry is None:
                entry = [observe.threading.RLock(), 0]
                observe._NT_PATH_LOCKS[key] = entry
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
        observe = setup.observe
        key = self._key
        entry = self._entry
        self._entry = None
        if key is None or entry is None:
            return
        with observe._NT_PATH_LOCKS_GUARD:
            entry[1] -= 1
            if entry[1] == 0 and observe._NT_PATH_LOCKS.get(key) is entry:
                del observe._NT_PATH_LOCKS[key]


def _open_record_nt(target_ref: str, flags: int) -> int:
    """Open ``target_ref`` via ``os.open``, preserving the Win32 error code dropped by the Windows CRT.

    On Windows ``os.open`` calls UCRT ``_wopen``, which reports ``ERROR_SHARING_VIOLATION`` (32) and
    ``ERROR_ACCESS_DENIED`` (5) as ``PermissionError(errno.EACCES)`` with ``winerror=None`` while
    leaving the thread-local Win32 last error set. Attaching that code lets ``_retry_nt_sharing``
    retry real sharing violations without retrying non-sharing ``PermissionError`` failures.
    """

    observe = setup.observe
    kernel32 = observe._nt_kernel32()
    if kernel32 is not None:
        kernel32.SetLastError(0)
    try:
        return observe.os.open(target_ref, flags)
    except PermissionError as exc:
        if getattr(exc, "winerror", None) is None and kernel32 is not None:
            code = int(kernel32.GetLastError())
            if code:
                exc.winerror = code
        raise


def _unlink_regular(target: str, *, dir_fd: int | None) -> None:
    observe = setup.observe
    try:
        info = (
            observe.os.lstat(target)
            if dir_fd is None
            else observe.os.stat(target, dir_fd=dir_fd, follow_symlinks=False)
        )
    except FileNotFoundError:
        return
    if not observe.stat.S_ISLNK(info.st_mode):
        if dir_fd is None:
            observe.os.unlink(target)
        else:
            observe.os.unlink(target, dir_fd=dir_fd)


def _write_flags() -> int:
    observe = setup.observe
    return (
        observe.os.O_WRONLY
        | observe.os.O_CREAT
        | observe.os.O_EXCL
        | observe._extra_flag("O_CLOEXEC")
        | observe._extra_flag("O_NOINHERIT")
        | observe._extra_flag("O_BINARY")
        | observe._extra_flag("O_NOFOLLOW")
    )


def _write_bytes(path: str, blob: bytes, *, dir_fd: int | None = None) -> None:
    observe = setup.observe
    name = observe.os.path.basename(path)
    target_ref = name if dir_fd is not None else path
    if observe._is_link(target_ref, dir_fd=dir_fd):
        raise OSError(observe.errno.ELOOP, "link", path)
    directory = observe.os.path.dirname(path)
    flags = observe._write_flags()
    fd = None
    tmp_ref = None
    for _attempt in range(16):
        tmp_name = f".{name}.{observe.os.getpid()}.{observe.os.urandom(8).hex()}.tmp"
        candidate = tmp_name if dir_fd is not None else observe.os.path.join(directory, tmp_name)
        if observe._is_link(candidate, dir_fd=dir_fd):
            continue
        try:
            fd = (
                observe.os.open(candidate, flags, 0o600)
                if dir_fd is None
                else observe.os.open(candidate, flags, 0o600, dir_fd=dir_fd)
            )
            tmp_ref = candidate
            break
        except FileExistsError:
            fd = None
            continue
    if fd is None or tmp_ref is None:
        raise OSError(observe.errno.EEXIST, "temp name", path)

    def check_not_link() -> None:
        if observe._is_link(target_ref, dir_fd=None):
            raise OSError(observe.errno.ELOOP, "link", path)

    replaced = False
    try:
        try:
            view = memoryview(blob)
            while view:
                written = observe.os.write(fd, view)
                if written <= 0:
                    raise OSError(observe.errno.EIO, "short write", tmp_ref)
                view = view[written:]
            if hasattr(observe.os, "fchmod"):
                observe.os.fchmod(fd, 0o600)
            else:
                observe.os.chmod(tmp_ref, 0o600)
            observe.os.fsync(fd)
        finally:
            observe.os.close(fd)
        if dir_fd is None:
            with observe._NtPathLock(path):
                if observe._is_link(target_ref, dir_fd=None):
                    raise OSError(observe.errno.ELOOP, "link", path)
                observe._retry_nt_sharing(lambda: observe.os.replace(tmp_ref, target_ref), before=check_not_link)
                replaced = True
                if not observe.os.path.islink(path):
                    observe._retry_nt_sharing(lambda: observe.os.chmod(path, 0o600), before=check_not_link)
        else:
            if observe._is_link(target_ref, dir_fd=dir_fd):
                raise OSError(observe.errno.ELOOP, "link", path)
            observe.os.replace(tmp_ref, target_ref, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
            observe.os.fsync(dir_fd)
    except BaseException:
        if not replaced:
            observe._unlink_regular(tmp_ref, dir_fd=dir_fd)
        raise


def _read_flags() -> int:
    observe = setup.observe
    return (
        observe.os.O_RDONLY
        | observe._extra_flag("O_CLOEXEC")
        | observe._extra_flag("O_NOINHERIT")
        | observe._extra_flag("O_BINARY")
        | observe._extra_flag("O_NOFOLLOW")
    )


def _read_record(path: str, *, dir_fd: int | None = None) -> str:
    """The record bytes now at ``path``. A symlink is refused, not followed."""

    observe = setup.observe
    target_ref = observe.os.path.basename(path) if dir_fd is not None else path
    if observe._is_link(target_ref, dir_fd=dir_fd):
        raise OSError(observe.errno.ELOOP, "link", path)
    flags = observe._read_flags()
    if dir_fd is None:

        def check_not_link() -> None:
            if observe._is_link(target_ref, dir_fd=None):
                raise OSError(observe.errno.ELOOP, "link", path)

        with observe._NtPathLock(path):
            fd = observe._retry_nt_sharing(lambda: observe._open_record_nt(target_ref, flags), before=check_not_link)
            return observe._read_record_fd(fd, path)
    fd = observe.os.open(target_ref, flags, dir_fd=dir_fd)
    return observe._read_record_fd(fd, path)


def _read_record_fd(fd: int, path: str) -> str:
    observe = setup.observe
    try:
        chunks = []
        total = 0
        size = 8192
        while True:
            block = observe.os.read(fd, size)
            if not block:
                break
            total += len(block)
            if total > observe._RECORD_CAP:
                raise OSError(observe.errno.EFBIG, "file is too large", path)
            chunks.append(block)
            if len(block) == size:
                size = 65536
        raw = b"".join(chunks)
        del chunks
        try:
            return raw.decode("ascii")
        except UnicodeDecodeError:
            raise OSError(observe.errno.EINVAL, "record", path) from None
    finally:
        observe.os.close(fd)
