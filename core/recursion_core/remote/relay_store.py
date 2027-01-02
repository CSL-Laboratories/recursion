"""What the relay keeps on the daemon's machine: the frame window of each key, and the record of refusals.

Both live in one folder, ``relay`` under the daemon's state folder (``control.client.state_directory``),
owner-only (a real directory of this uid, mode 0700, made on first use and refused when it is anything
else), under folders no other user can change (``check_private_directory``, the rule for the socket's
directory too). Every session of the relay is its own process (sshd starts one per SSH session), so what
must hold across sessions is kept here, each file under an exclusive ``flock`` while it is read and written.

* ``KeyWindow``: the times at which the frames of one key were forwarded inside the window, one file per
  key (``window-<key>.json``). Every session of that key shares it, so a cap of N frames in S seconds
  holds for the key, however many sessions it opens, one after another or at the same time. Times come
  from the relay's monotonic clock, read while the file's lock is held; a time later than now (a clock
  that started again, as after a restart of the machine) is dropped. A key's Stops are counted in a window
  of their own (``stop-window-<key>.json``), never in that one.
* ``RefusalRecord``: one JSON line per refusal the relay's rights and caps made (``refusals.jsonl``),
  newest last, at most ``max_entries`` lines kept (older lines are dropped first; ``None`` keeps every
  line, ``0`` keeps none). The person reads it with any text tool.

Both need POSIX file locks (``fcntl``). This module imports where they are absent (Windows); there the
folder, the window and the record refuse (``RelayStateRefused``, code ``FILE_LOCKS_ABSENT``) before a
file is made, opened or read. Nothing is ever kept without its lock.
"""

from __future__ import annotations

import errno
import json
import os
import secrets
import stat
from collections.abc import Callable

from recursion_core.remote.pairing import finite_number

try:  # the one place this module takes POSIX file locks from
    import fcntl
except ImportError:  # a host without them (Windows): require_file_locks refuses, never an unlocked file
    fcntl = None

RELAY_STATE_DIR = "relay"  # <state folder>/relay
WINDOW_FILE = "window-{key}.json"
# The Stop's own window of a key (relay.RELAY_MAX_STOP_FRAMES): a file of its own, so that no frame of the
# key's window is ever counted against a Stop. No key name begins "stop-window-", so no two files meet.
STOP_WINDOW_FILE = "stop-window-{key}.json"
RECORD_FILE = "refusals.jsonl"
FOLDER_MODE, FILE_MODE = 0o700, 0o600
_MAX_LINKS = 40  # as the kernel's own limit
_REPARSE_POINT = 0x400  # Windows' FILE_ATTRIBUTE_REPARSE_POINT: a junction is no symlink to lstat
_OPEN_FLAGS = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


# The code of the refusal on a host without POSIX file locks (a word a program reads; the words are for people).
FILE_LOCKS_ABSENT = "relay_state_no_file_locks"
# The codes of a window that cannot be counted: a clock with no finite time, a cap or a length that is no number.
CLOCK_INVALID = "relay_clock_invalid"
WINDOW_INVALID = "relay_window_invalid"


class RelayStateRefused(ValueError):
    """The relay's state on the daemon's machine cannot be kept safely: its folder is not a real owner-only
    directory of this uid, this host has no POSIX file locks (``code`` ``FILE_LOCKS_ABSENT``), or a window
    cannot be counted (``CLOCK_INVALID``, ``WINDOW_INVALID``)."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


def require_file_locks() -> None:
    """Refuse on a host without POSIX file locks. Every session of a key shares its window and the record,
    each kept under an exclusive lock; without one, sessions at the same time would lose each other's
    writes, so there is no weaker way to keep them and none is taken."""
    if fcntl is None:
        raise RelayStateRefused(
            "this host has no POSIX file locks (fcntl), which the relay's state needs to stay whole between "
            "sessions: run the relay on a Linux or macOS host", code=FILE_LOCKS_ABSENT)


def window_time(clock: Callable[[], float]) -> float:
    """One reading of a window's clock. NaN is in no window, so a frame timed by it would never be counted."""
    now = clock()
    if not finite_number(now):
        raise RelayStateRefused("the relay's clock gave no finite time", code=CLOCK_INVALID)
    return now


def _split(path: str) -> tuple[str, list[str]]:
    """The root and the names of an absolute path; a final or a doubled slash names nothing (``link/`` is ``link``)."""
    drive, rest = os.path.splitdrive(path.replace(os.sep, "/"))
    return drive + "/", [part for part in rest.split("/") if part]


def has_dot_segment(path: str) -> bool:
    """Whether a segment of ``path`` is ``.`` or ``..``: ``link/.`` names what a link points at, past any lstat."""
    return not {".", ".."}.isdisjoint(_split(path)[1])


def is_link(info: os.stat_result) -> bool:
    """Whether an lstat is of a link: a symlink, or any reparse point of Windows."""
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)


def check_ancestors(directory: str, owner: int, refuse: Callable[[str], Exception]) -> None:
    """Refuse (``raise refuse(words)``) unless no user but ``owner`` and root can change what ``directory`` names.

    Every folder above it, from the root down to the first that is missing, is a real directory of root's or
    ``owner``'s that group and others cannot write, but for a sticky one of root's (``/tmp``). A link on the
    way is followed only when it is root's, in a folder of root's that no one else can write (macOS: ``/var``,
    ``/tmp``). ``directory`` itself is not looked at."""
    here, names = _split(directory)
    todo = names[:-1][::-1]
    walked: list[tuple[str, os.stat_result]] = []
    links = 0
    while True:
        try:
            info = os.lstat(here)
        except FileNotFoundError:
            return  # nothing is there, nor below it
        if is_link(info):
            above = walked[-1][1] if walked else info
            if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or above.st_uid != 0 or above.st_mode & 0o022:
                raise refuse(f"{here} is a link, not a real directory")
            links += 1
            if links > _MAX_LINKS:
                raise refuse(f"more than {_MAX_LINKS} links on the way to {directory}")
            target = os.readlink(here)
            if target.startswith("/"):
                del walked[1:]
            todo.extend(reversed(target.split("/")))
        else:
            if not stat.S_ISDIR(info.st_mode):
                raise refuse(f"{here} is not a real directory")
            if info.st_uid not in (0, owner):
                raise refuse(f"{here} is owned by uid {info.st_uid}, not {owner} or root")
            if info.st_mode & 0o022 and not (info.st_mode & stat.S_ISVTX and info.st_uid == 0):
                raise refuse(f"{here} has mode {stat.S_IMODE(info.st_mode):04o}: group or others can write it")
            walked.append((here, info))
        while todo and todo[-1] in ("", ".", ".."):  # only a link of root's brings these
            if todo.pop() == ".." and len(walked) > 1:
                walked.pop()
        if not todo:
            return
        here = f"{walked[-1][0].rstrip('/')}/{todo.pop()}"


def _open_directory(path: str) -> int | None:
    """``path`` itself opened as a directory, never through a link; ``None`` on a host without the flags for it."""
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        return None
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))


def check_private_directory(directory: str, owner: int, refuse: Callable[[str], Exception]) -> None:
    """Refuse (``raise refuse(words)``) a ``directory`` that is not a real one of ``owner``'s, of mode exactly 0700,
    under folders no other user can change (``check_ancestors``). ``OSError`` when it cannot be looked at
    (``FileNotFoundError``: it is not there). The last word is of the open directory, so that a link put in its
    place after the first look is refused."""
    if has_dot_segment(directory):
        raise refuse(f"{directory} has a '.' or '..' segment; name the directory itself")
    root, names = _split(directory)
    path = root + "/".join(names)

    def check(info: os.stat_result) -> None:
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise refuse(f"{directory} is not a real directory")
        if info.st_uid != owner:
            raise refuse(f"{directory} is owned by uid {info.st_uid}, not {owner}")
        if stat.S_IMODE(info.st_mode) != FOLDER_MODE:
            raise refuse(f"{directory} has mode {stat.S_IMODE(info.st_mode):04o}, want 0700")

    check(os.lstat(path))
    check_ancestors(path, owner, refuse)
    try:
        fd = _open_directory(path)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENOTDIR):
            raise refuse(f"{directory} is not a real directory") from None
        raise
    if fd is not None:
        try:
            check(os.fstat(fd))
        finally:
            os.close(fd)


def relay_folder(state_dir: str, *, uid: int | None = None) -> str:
    """``<state_dir>/relay``, made owner-only when it is missing and checked every time, as is every folder above
    it, before anything is made.

    On a host without POSIX file locks it refuses first, before anything is made (``require_file_locks``)."""
    require_file_locks()
    if not os.path.isabs(state_dir):
        raise RelayStateRefused(f"the state folder {state_dir!r} is not an absolute path")
    if has_dot_segment(state_dir):
        raise RelayStateRefused(f"the state folder {state_dir!r} has a '.' or '..' segment")
    owner = os.geteuid() if uid is None else uid
    folder = os.path.join(state_dir, RELAY_STATE_DIR)
    check_ancestors(folder, owner, RelayStateRefused)
    missing, above = [folder], state_dir
    while not os.path.lexists(above) and os.path.dirname(above) != above:
        missing.append(above)
        above = os.path.dirname(above)
    for made in reversed(missing):  # every folder the relay makes itself is owner-only, whatever the umask
        try:
            os.mkdir(made, FOLDER_MODE)
        except FileExistsError:
            pass
    check_private_directory(folder, owner, RelayStateRefused)
    return folder


class _Locked:
    """Lock the current inode. Waiters on a replaced inode must reopen and lock its successor."""

    def __init__(self, path: str, *, read_only: bool = False) -> None:
        self.path = path
        self.flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) if read_only else _OPEN_FLAGS

    def __enter__(self) -> int:
        require_file_locks()
        while True:
            fd = os.open(self.path, self.flags, FILE_MODE)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                if os.path.samestat(os.fstat(fd), os.stat(self.path, follow_symlinks=False)):
                    self.fd = fd
                    return fd
            except BaseException:
                os.close(fd)
                raise
            os.close(fd)

    def __exit__(self, *exc) -> None:
        os.close(self.fd)  # closing the descriptor lets the lock go


def _read_all(fd: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    while chunk := os.read(fd, 65536):
        chunks.append(chunk)
    return b"".join(chunks)


def _check_same_folder(dir_fd: int | None, parent: str) -> None:
    if dir_fd is not None and not os.path.samestat(os.fstat(dir_fd), os.lstat(parent)):
        raise RelayStateRefused(f"{parent} was replaced while it was written to")


def _replace(path: str, data: bytes) -> None:
    """Put ``data`` in place of the file at ``path`` whole, and make the rename itself last. The folder is held open
    throughout, and where the host can, every name is taken in that open folder, so that a folder put in its
    place meanwhile is never written to."""
    parent, name = os.path.split(path)
    tmp = f".{name}.{secrets.token_hex(8)}.tmp"
    dir_fd = _open_directory(parent)
    try:
        # CPython lists rename, not replace, in supports_dir_fd; one renameat serves both.
        pinned = (dir_fd is not None and {os.open, os.unlink} <= os.supports_dir_fd
                  and not {os.replace, os.rename}.isdisjoint(os.supports_dir_fd))
        at, source, target = (dir_fd, tmp, name) if pinned else (None, os.path.join(parent, tmp), path)
        _check_same_folder(dir_fd, parent)
        # Keep both inodes locked across the rename. No separate lock file is needed.
        fd = os.open(source, _OPEN_FLAGS | os.O_EXCL, FILE_MODE, dir_fd=at)
        published = False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            _write_at_end(fd, data)
            os.fsync(fd)
            _check_same_folder(dir_fd, parent)
            os.replace(source, target, src_dir_fd=at, dst_dir_fd=at)
            published = True
            if dir_fd is not None:
                os.fsync(dir_fd)
        finally:
            try:
                os.close(fd)
            finally:
                if not published:
                    os.unlink(source, dir_fd=at)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


class KeyWindow:
    """The sliding window of one key, shared by every session of that key. With ``stop``, the key's Stop's
    own window (``STOP_WINDOW_FILE``), kept apart from the window of every other frame."""

    def __init__(self, folder: str, key: str, *, stop: bool = False) -> None:
        self.path = os.path.join(folder, (STOP_WINDOW_FILE if stop else WINDOW_FILE).format(key=key))

    def take(self, clock: Callable[[], float], max_frames: int, window_s: float) -> int | None:
        """Let one frame through and return ``None``, or return how many were already in the window.

        ``clock`` is read once the lock is held. A session that read it before waiting for the lock would
        find the time a session that went first wrote meanwhile later than its own now, drop it as a
        clock that started again, and let its frame through: the cap would not hold for sessions at
        the same time. ``OSError`` when the file cannot be read or written, ``RelayStateRefused`` when
        the clock, the cap or the length is no finite number; the caller refuses the frame then."""
        if type(max_frames) is not int or max_frames < 0 or not finite_number(window_s) or window_s <= 0:
            raise RelayStateRefused("a window is a whole number of frames in a positive finite number of seconds",
                                    code=WINDOW_INVALID)
        with _Locked(self.path) as fd:
            now = window_time(clock)
            try:
                stamps = json.loads(_read_all(fd) or b"[]")
            except ValueError:
                stamps = []  # a file cut short by a crash between truncate and write: an empty window
            if not isinstance(stamps, list):
                stamps = []
            # Between two finite numbers a time is finite: NaN, an infinity or an int no float holds is dropped.
            kept = [t for t in stamps if type(t) in (int, float) and now - window_s < t <= now]
            if len(kept) >= max_frames:
                if len(kept) != len(stamps):
                    _replace(self.path, json.dumps(kept).encode("ascii"))
                return len(kept)
            kept.append(now)
            _replace(self.path, json.dumps(kept).encode("ascii"))
            return None


class RefusalRecord:
    """The record of refusals on the daemon's machine, at most ``max_entries`` lines (``None``: no limit).

    With ``key`` given, the limit is that key's: only its own lines (``"key"`` of the line) are counted and
    trimmed, so a key set to keep fewer lines never deletes the lines of another key. With no key, every
    line counts."""

    def __init__(self, folder: str, max_entries: int | None, *, key: str | None = None) -> None:
        self.path = os.path.join(folder, RECORD_FILE)
        self.max_entries = max_entries
        self.key = key

    def add(self, event: dict) -> None:
        if self.max_entries == 0:
            return
        line = (json.dumps(event, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
        with _Locked(self.path) as fd:
            if self.max_entries is None:
                os.lseek(fd, 0, os.SEEK_END)
                _write_at_end(fd, line)
                return
            lines = _read_all(fd).splitlines(keepends=True)
            lines.append(line)
            own = [n for n, kept in enumerate(lines) if self.key is None or _key_of(kept) == self.key]
            if len(own) > self.max_entries:
                dropped = set(own[:len(own) - self.max_entries])
                _replace(self.path, b"".join(kept for n, kept in enumerate(lines) if n not in dropped))
            else:
                os.lseek(fd, 0, os.SEEK_END)
                _write_at_end(fd, line)


def _key_of(line: bytes) -> object:
    """The ``key`` a line of the record names; ``None`` for a line that is not a JSON object."""
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    return entry.get("key") if isinstance(entry, dict) else None


def _write_at_end(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def read_refusals(folder: str) -> list[dict]:
    """The record as a list of refusals, oldest first (for status and for tests)."""
    try:
        with _Locked(os.path.join(folder, RECORD_FILE), read_only=True) as fd:
            return [json.loads(line) for line in _read_all(fd).splitlines() if line.strip()]
    except FileNotFoundError:
        return []
