"""Linux runtime requirements, private state files and durability primitives."""
from __future__ import annotations

import errno
try:
    import fcntl
except ImportError:  # Windows has no fcntl; require_posix() refuses before anything uses it
    fcntl = None
import os
import stat
import sys
import sysconfig
from dataclasses import dataclass
from pathlib import Path

from recursion_core.control._lazy_log import lazy_logger
from . import _override

log = lazy_logger("recursion_core.daemon")


def end_words(end):
    """What a person reads of a run's end beside ``terminated``: '' for a plain end.

    A run in whose cgroup the kernel counted a memory kill is never a plain end: the words name the kill
    and the run's own exit. Where the count could not be read the words say so, and why; the end is then
    what the unit's Result says.
    """
    result = end.get('unit_result') or 'unknown'
    kills = end.get('memory_kills')
    if type(kills) is int and kills > 0:
        return (f'a process of this run was ended by the system for lack of memory ({kills} processes); '
                f"the run's own exit was {end.get('exit') or 'unknown'} (systemd's result: {result})")
    if type(kills) is not int or kills < 0:  # None, or a value that is no count
        return (f"the run ended (systemd's result: {result}); the memory kill count could not be read: "
                f"{end.get('memory_kills_unknown') or 'no reason was given'}")
    return ''


def require_free_threaded():
    """Call at startup and after every plugin import (which may enable the GIL)."""
    check = getattr(sys, '_is_gil_enabled', None)
    if (sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 14)
            or not _override("sysconfig", sysconfig).get_config_var('Py_GIL_DISABLED')
            or check is None or check()):
        raise RuntimeError('Requires free-threaded CPython 3.14t with -X gil=0')


def read_boot_id(path=Path('/proc/sys/kernel/random/boot_id')):
    """Return this kernel boot's id, or None when it cannot be read."""
    try:
        value = path.read_text().strip()
    except OSError:
        return None
    return value or None


class PlatformUnsupported(RuntimeError):
    """This platform lacks the POSIX calls the user daemon needs (Windows). Nothing was started."""


def require_posix():
    """Refuse where flock, uid ownership or the no-follow open flags are missing.

    The daemon is Linux-only. Windows gets this typed refusal, never an AttributeError
    or ImportError, and never an unchecked lock, registry or systemd call.
    """
    if (os.name == 'nt' or _override("fcntl", fcntl) is None or not hasattr(os, 'getuid')
            or not hasattr(os, 'O_NOFOLLOW') or not hasattr(os, 'O_DIRECTORY')):
        raise PlatformUnsupported('platform_unsupported: the user daemon needs Linux '
                                  '(flock, uid ownership checks, O_NOFOLLOW, systemd user units)')


class AlreadyRunning(RuntimeError):
    pass


class RegistryIntegrityError(RuntimeError):
    """The registry file is torn or partial. It is not a fresh empty registry."""


class RegistryDurabilityError(OSError):
    """The new registry file is published, but the directory fsync did not finish.

    The rename can be visible to the next open without being crash-durable.
    The file stays in place. Callers must not start or stop a unit until a
    later directory fsync succeeds.
    """


class UserLock:
    """A kernel lease, not a stale PID/token-file check. Never unlink the inode."""
    def __init__(self, runtime: Path):
        self.path = runtime / 'recursion-daemon.lock'
        self.fd = None

    def __enter__(self):
        _override("require_posix", require_posix)()
        _override("_require_private_dir", _require_private_dir)(self.path.parent)  # parents 0700 whatever the umask; a link or another owner refused
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise PermissionError('Runtime lock must be owned by operator')
            if info.st_mode & 0o077:
                os.fchmod(fd, 0o600)
            locks = _override("fcntl", fcntl)
            locks.flock(fd, locks.LOCK_EX | locks.LOCK_NB)
        except BaseException as exc:
            os.close(fd)
            if isinstance(exc, BlockingIOError):
                raise AlreadyRunning('One daemon per user per machine') from exc
            raise
        self.fd = fd
        return self

    def __exit__(self, *args):
        fd, self.fd = self.fd, None  # first: a close that fails still ends the number, which the next open reuses
        if fd is not None:
            os.close(fd)


@dataclass(frozen=True)
class Run:
    run_id: str
    unit: str
    stop_requested: bool
    state: str
    boot_id: str | None
    detail: str


def _require_private_dir(directory: Path):
    """Create ``directory`` at mode 0700, including any missing parents.

    ``Path.mkdir(parents=True)`` creates missing parents at 0777 masked by the
    process umask, so umask 000 leaves them world-writable. ``os.mkdir``'s mode
    is masked the same way; ``chmod`` is the explicit mode and ignores umask.
    An existing directory this process owns is tightened to 0700. A directory
    owned by someone else, or a symlink, is refused.
    """
    directory = Path(directory)
    missing = []
    current = directory
    while True:
        try:
            info = current.lstat()
        except FileNotFoundError:
            missing.append(current)
            parent = current.parent
            if parent == current:
                break
            current = parent
            continue
        if stat.S_ISLNK(info.st_mode):
            raise PermissionError('Registry directory must be operator-owned mode 0700')
        break
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            if path.is_symlink():
                raise PermissionError('Registry directory must be operator-owned mode 0700')
        else:
            os.chmod(path, 0o700)
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise PermissionError('Registry directory must be operator-owned mode 0700') from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise PermissionError('Registry directory must be operator-owned mode 0700')
        # Group/other bits on a directory we own are tightened, not refused.
        if info.st_mode & 0o077:
            os.fchmod(fd, 0o700)
            info = os.fstat(fd)
            if info.st_mode & 0o077 or info.st_uid != os.getuid():
                raise PermissionError('Registry directory must be operator-owned mode 0700')
    finally:
        os.close(fd)


def _create_private_file(path: Path):
    """Create a new regular file at mode 0600. umask is not the mode."""
    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    except BaseException:  # the caller was given no file to discard
        os.unlink(path)
        raise


def _fsync_file(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(directory: Path):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_directory(directory: Path):
    """Fsync a directory immediately after its new entry is renamed into place.

    Two attempts. The renamed file is already visible, so a lasting failure is
    not a rolled-back write and not an acknowledged commit: it raises
    RegistryDurabilityError. Callers must not take an external action until a
    later call gets a directory fsync to succeed.
    """
    last = None
    for _ in range(2):
        try:
            _override("_fsync_dir", _fsync_dir)(directory)
            return
        except OSError as exc:
            last = exc
    err = last.errno if last is not None and last.errno is not None else errno.EIO
    raise RegistryDurabilityError(
        err, 'registry directory fsync did not finish; commit is not durable') from last


def _pid_is_gone(pid):
    """True only when the kernel reports that ``pid`` does not exist."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    except OSError as exc:
        return exc.errno in (errno.ENOENT, errno.ESRCH)
    return False
