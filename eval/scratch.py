"""Each attempt's own scratch runtime: a new TMPDIR and a new XDG_RUNTIME_DIR, removed afterwards.

Defaults (EVAL brief, item 3): XDG_RUNTIME_DIR under /dev/shm/csl-lanes-eval/<attempt> (tmpfs, as the
real runtime folder is) and TMPDIR under /var/tmp/csl-lanes-eval/<attempt> (outside every home: the
subscription-route guard refuses a route home inside the operator's home). The bases may be moved
for tests; they may never be inside the operator's home (TMPDIR) or be the real runtime folder.
The runner creates both folders, so it removes both; it removes nothing else.
DBUS_SESSION_BUS_ADDRESS is never passed on, so nothing an attempt starts reaches the user manager.
"""
from __future__ import annotations

import errno
import os
import re
import stat
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TMP_BASE = Path("/var/tmp/csl-lanes-eval")
DEFAULT_XDG_BASE = Path("/dev/shm/csl-lanes-eval")
ATTEMPT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class ScratchError(RuntimeError):
    pass


@dataclass
class Scratch:
    attempt_id: str
    tmpdir: Path
    xdg_runtime_dir: Path
    removed: bool | None = None

    @property
    def home(self) -> Path:
        return self.tmpdir / "home"


def _real_runtime_dir() -> Path:
    return Path(f"/run/user/{os.getuid()}")


def check_bases(tmp_base: Path, xdg_base: Path) -> None:
    tmp_base, xdg_base = Path(tmp_base), Path(xdg_base)
    if not tmp_base.is_absolute() or not xdg_base.is_absolute():
        raise ScratchError("scratch bases must be absolute paths")
    home = Path(os.path.expanduser("~")).resolve()
    tmp_resolved = tmp_base.resolve()
    if tmp_resolved == home or home in tmp_resolved.parents:
        raise ScratchError(f"TMPDIR base {tmp_base} is inside the home folder {home}")
    runtime = _real_runtime_dir()
    xdg_resolved = xdg_base.resolve()
    if xdg_resolved == runtime or runtime in xdg_resolved.parents:
        raise ScratchError(f"XDG_RUNTIME_DIR base {xdg_base} is the real runtime folder {runtime}")
    for base in (tmp_base, xdg_base):
        # The base, or the nearest part of it that exists, must be a folder: a file there (or a dangling
        # link) is the caller's mistake, refused here, not once per attempt.
        here = base
        while not os.path.lexists(here) and here != here.parent:
            here = here.parent
        if _is_link_or_reparse(base) or not here.is_dir():
            raise ScratchError(f"scratch base {base}: {here} is not a folder")


def _is_link_or_reparse(path: Path) -> bool:
    """True for POSIX symlinks, Windows directory junctions, or any NTFS reparse point."""
    try:
        if os.path.islink(path):
            return True
    except (OSError, ValueError):
        return False
    is_junction = getattr(os.path, "isjunction", None)
    if is_junction is not None:
        try:
            if is_junction(path):
                return True
        except (OSError, ValueError):
            pass
    try:
        info = os.lstat(path)
    except (OSError, ValueError):
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _clear_link_readonly(path: Path) -> None:
    """Clear the Windows read-only bit on a link/reparse point itself without following it."""
    if os.name != "nt":
        return
    if os.chmod in os.supports_follow_symlinks:
        try:
            os.chmod(path, stat.S_IWRITE, follow_symlinks=False)
            return
        except (OSError, NotImplementedError):
            pass
    import ctypes
    k32 = ctypes.windll.kernel32
    raw = str(path)
    attrs = k32.GetFileAttributesW(raw)
    if attrs != 0xFFFFFFFF and (attrs & 0x1):
        k32.SetFileAttributesW(raw, attrs & ~0x1)


def _unlink_reparse(path: Path) -> None:
    """Remove a symlink, Windows directory junction, or reparse point without following it."""
    try:
        path.unlink()
        return
    except OSError:
        pass
    try:
        os.rmdir(path)
    except PermissionError:
        _clear_link_readonly(path)
        try:
            path.unlink()
        except OSError:
            os.rmdir(path)


def _make_base(base: Path) -> None:
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = base.lstat()
    if _is_link_or_reparse(base) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise ScratchError(f"{base} is not a folder this user owns")


_USE_FD_RMTREE = (
    os.name != "nt"
    and {os.open, os.stat, os.unlink, os.rmdir} <= os.supports_dir_fd
    and os.scandir in os.supports_fd
    and os.stat in os.supports_follow_symlinks
)
_CHMOD_SUPPORTS_FD = os.chmod in os.supports_fd
_CHMOD_NOFOLLOW_DIR_FD = (
    os.chmod in os.supports_follow_symlinks and os.chmod in os.supports_dir_fd
)
_UNSUPPORTED_ERRNOS = frozenset(
    e for name in ("ENOTSUP", "EOPNOTSUPP", "ENOSYS") if (e := getattr(errno, name, None)) is not None
)


def _open_dir_nofollow(parent_fd: int, name: str, orig_st: os.stat_result) -> int:
    """Open child directory via ``parent_fd`` without following symlinks and verify inode identity."""
    dir_flag = getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    flags = os.O_RDONLY | dir_flag | nofollow | cloexec
    try:
        fd = os.open(name, flags, dir_fd=parent_fd)
    except PermissionError as perm_err:
        fd = None
        if _CHMOD_NOFOLLOW_DIR_FD:
            chmod_ok = False
            try:
                os.chmod(name, stat.S_IRWXU, dir_fd=parent_fd, follow_symlinks=False)
                chmod_ok = True
            except (NotImplementedError, ValueError):
                pass
            except OSError as chmod_err:
                if chmod_err.errno not in _UNSUPPORTED_ERRNOS:
                    raise
            if chmod_ok:
                fd = os.open(name, flags, dir_fd=parent_fd)
        if fd is None:
            o_path = getattr(os, "O_PATH", 0)
            if not o_path:
                raise perm_err
            pfd = os.open(name, o_path | dir_flag | nofollow | cloexec, dir_fd=parent_fd)
            try:
                p_st = os.fstat(pfd)
                if not stat.S_ISDIR(p_st.st_mode) or not os.path.samestat(orig_st, p_st):
                    raise OSError("Cannot call rmtree on a symbolic link")
                try:
                    os.chmod(f"/proc/self/fd/{pfd}", (p_st.st_mode & 0o7777) | stat.S_IRWXU)
                    fd = os.open(f"/proc/self/fd/{pfd}", os.O_RDONLY | dir_flag | cloexec)
                except OSError as proc_err:
                    raise perm_err from proc_err
            finally:
                os.close(pfd)
    try:
        fd_st = os.fstat(fd)
        if not stat.S_ISDIR(fd_st.st_mode) or not os.path.samestat(orig_st, fd_st):
            raise OSError("Cannot call rmtree on a symbolic link")
        if (fd_st.st_mode & stat.S_IRWXU) != stat.S_IRWXU and _CHMOD_SUPPORTS_FD:
            os.chmod(fd, (fd_st.st_mode & 0o7777) | stat.S_IRWXU)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _scandir_fd(dirfd: int) -> list[str]:
    """List directory entry names from an open directory descriptor."""
    with os.scandir(dirfd) as it:
        return [entry.name for entry in it]


def _rmtree_posix_fd(path: Path) -> None:
    """Descriptor-relative post-order removal on POSIX (immune to symlink-swap TOCTOU)."""
    target = Path(os.path.abspath(os.fspath(path)))
    if not target.name or target == target.parent:
        raise OSError(f"cannot remove root directory {target}")
    dir_flag = getattr(os, "O_DIRECTORY", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    try:
        root_parent_fd = os.open(target.parent, os.O_RDONLY | dir_flag | cloexec)
    except (FileNotFoundError, NotADirectoryError):
        return
    open_fds: list[int] = [root_parent_fd]
    try:
        try:
            root_st = os.stat(target.name, dir_fd=root_parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
            try:
                os.unlink(target.name, dir_fd=root_parent_fd)
            except FileNotFoundError:
                pass
            return
        root_fd = _open_dir_nofollow(root_parent_fd, target.name, root_st)
        open_fds.append(root_fd)
        stack: list[tuple[int, str, int, list[str]]] = [
            (root_parent_fd, target.name, root_fd, _scandir_fd(root_fd))
        ]
        while stack:
            parent_fd, name, dirfd, names = stack[-1]
            if not names:
                stack.pop()
                open_fds.remove(dirfd)
                os.close(dirfd)
                try:
                    os.rmdir(name, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
                continue
            child_name = names.pop()
            try:
                child_st = os.stat(child_name, dir_fd=dirfd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(child_st.st_mode) and not stat.S_ISLNK(child_st.st_mode):
                try:
                    child_fd = _open_dir_nofollow(dirfd, child_name, child_st)
                except FileNotFoundError:
                    continue
                open_fds.append(child_fd)
                stack.append((dirfd, child_name, child_fd, _scandir_fd(child_fd)))
            else:
                try:
                    os.unlink(child_name, dir_fd=dirfd)
                except FileNotFoundError:
                    continue
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def _rmtree(path: Path) -> None:
    if _USE_FD_RMTREE:
        _rmtree_posix_fd(path)
        return
    if _is_link_or_reparse(path):
        _unlink_reparse(path)
        return
    if not os.path.lexists(path):
        return
    if not path.is_dir():
        try:
            path.unlink()
        except OSError:
            os.chmod(path, stat.S_IRWXU)
            path.unlink()
        return
    # Iterative post-order removal: never descend into links or NTFS reparse points.
    stack: list[tuple[Path, bool]] = [(path, False)]
    while stack:
        cur, visited = stack.pop()
        if visited:
            try:
                os.rmdir(cur)
            except OSError:
                targets = (cur,) if cur == path else (cur.parent, cur)
                for item in targets:
                    try:
                        os.chmod(item, stat.S_IRWXU)
                    except OSError:
                        pass
                os.rmdir(cur)
            continue
        if _is_link_or_reparse(cur):
            _unlink_reparse(cur)
            continue
        if os.name != "nt":
            try:
                if (os.lstat(cur).st_mode & stat.S_IRWXU) != stat.S_IRWXU:
                    os.chmod(cur, stat.S_IRWXU)
            except OSError:
                if cur != path:
                    try:
                        os.chmod(cur.parent, stat.S_IRWXU)
                        os.chmod(cur, stat.S_IRWXU)
                    except OSError:
                        pass
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except PermissionError:
            if cur != path:
                try:
                    os.chmod(cur.parent, stat.S_IRWXU)
                except OSError:
                    pass
            os.chmod(cur, stat.S_IRWXU)
            with os.scandir(cur) as it:
                entries = list(it)
        stack.append((cur, True))
        for entry in entries:
            child = Path(entry.path)
            if _is_link_or_reparse(child):
                try:
                    _unlink_reparse(child)
                except OSError:
                    try:
                        os.chmod(cur, stat.S_IRWXU)
                    except OSError:
                        pass
                    _unlink_reparse(child)
            elif entry.is_dir(follow_symlinks=False):
                stack.append((child, False))
            else:
                try:
                    child.unlink()
                except OSError:
                    try:
                        os.chmod(cur, stat.S_IRWXU)
                    except OSError:
                        pass
                    if _is_link_or_reparse(child):
                        _unlink_reparse(child)
                        continue
                    try:
                        child.unlink()
                    except OSError:
                        try:
                            os.chmod(child, stat.S_IRWXU)
                        except OSError:
                            pass
                        child.unlink()


@contextmanager
def attempt(attempt_id: str, tmp_base: Path = DEFAULT_TMP_BASE, xdg_base: Path = DEFAULT_XDG_BASE):
    """Create both folders (never reusing one), yield them, remove both whatever happens."""
    if not ATTEMPT_ID.fullmatch(attempt_id):
        raise ScratchError(f"bad attempt id {attempt_id!r}")
    tmp_base, xdg_base = Path(tmp_base), Path(xdg_base)
    check_bases(tmp_base, xdg_base)
    _make_base(tmp_base)
    _make_base(xdg_base)
    tmpdir = tmp_base / attempt_id
    xdg = xdg_base / attempt_id
    scratch = Scratch(attempt_id, tmpdir, xdg)
    try:
        with ExitStack() as cleanup:
            for folder in (tmpdir, xdg):
                try:
                    folder.mkdir(mode=0o700)
                except FileExistsError:
                    raise ScratchError(f"{folder} already exists: an attempt folder is never reused") from None
                cleanup.callback(_rmtree, folder)
            scratch.home.mkdir(mode=0o700)
            yield scratch
    finally:
        scratch.removed = not os.path.lexists(tmpdir) and not os.path.lexists(xdg)


def environment(scratch: Scratch, *, home: Path | None = None, extra: dict | None = None) -> dict:
    """A clean environment for a process an attempt starts. Nothing is inherited but PATH.

    ``extra`` is applied FIRST and the attempt's own values after it, so nothing passed in can move
    TMPDIR, XDG_RUNTIME_DIR, HOME or PATH, or bring in DBUS_SESSION_BUS_ADDRESS."""
    env = dict(extra or {})
    env.update({
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "HOME": str(home if home is not None else scratch.home),
        "TMPDIR": str(scratch.tmpdir),
        "XDG_RUNTIME_DIR": str(scratch.xdg_runtime_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    return env
