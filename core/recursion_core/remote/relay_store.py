"""What the relay keeps on the daemon's machine: the frame window of each key, and the record of refusals.

Both live in one folder, ``relay`` under the daemon's state folder (``control.client.state_directory``),
owner-only (a real directory of this uid, mode 0700, made on first use and refused when it is anything
else). Every session of the relay is its own process (sshd starts one per SSH session), so what must hold
across sessions is kept here, each file under an exclusive ``flock`` while it is read and written.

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
import re
import stat
import tempfile
from collections.abc import Callable, Iterable, Iterator

from recursion_core.control._integrity import loads
from recursion_core.control_transport.framing import MAX_FRAME_BYTES
from recursion_core.remote.pairing import finite_number, time_or_none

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
_OPEN_FLAGS = (getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
               | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
# Windows are one JSON array. Refusal logs can grow without limit, so bound each line separately.
_MAX_WINDOW_BYTES = 16 << 20
_KEY = re.compile(r"[A-Za-z0-9_.-]{1,71}")  # device- plus a 64-character id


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
    now = time_or_none(clock)
    if now is None:
        raise RelayStateRefused("the relay's clock gave no finite time", code=CLOCK_INVALID)
    return now


def _folder_path(folder: str) -> str:
    if type(folder) is not str or not folder or "\x00" in folder:
        raise RelayStateRefused("a state folder must be a nonempty path without NUL")
    return folder


def relay_folder(state_dir: str, *, uid: int | None = None) -> str:
    """``<state_dir>/relay``, made owner-only when it is missing and checked every time.

    On a host without POSIX file locks it refuses first, before anything is made (``require_file_locks``)."""
    require_file_locks()
    if uid is not None and (type(uid) is not int or uid < 0):
        raise RelayStateRefused("uid must be a non-negative integer")
    if not os.path.isabs(_folder_path(state_dir)):
        raise RelayStateRefused(f"the state folder {state_dir!r} is not an absolute path")
    missing, folder = [], state_dir
    while not os.path.lexists(folder) and os.path.dirname(folder) != folder:
        missing.append(folder)
        folder = os.path.dirname(folder)
    for made in reversed(missing):  # every folder the relay makes itself is owner-only, whatever the umask
        try:
            os.mkdir(made, FOLDER_MODE)
        except FileExistsError:
            pass
    folder = os.path.join(state_dir, RELAY_STATE_DIR)
    try:
        os.mkdir(folder, FOLDER_MODE)
    except FileExistsError:
        pass
    info = os.lstat(folder)  # lstat: a symlink is not a directory here, wherever it points
    owner = os.geteuid() if uid is None else uid
    if not stat.S_ISDIR(info.st_mode):
        raise RelayStateRefused(f"{folder} is not a real directory")
    if info.st_uid != owner:
        raise RelayStateRefused(f"{folder} is owned by uid {info.st_uid}, not {owner}")
    if stat.S_IMODE(info.st_mode) != FOLDER_MODE:
        raise RelayStateRefused(f"{folder} has mode {stat.S_IMODE(info.st_mode):04o}, want 0700")
    return folder


class _Locked:
    """Lock the current inode. Waiters on a replaced inode must reopen and lock its successor."""

    def __init__(self, path: str, *, read_only: bool = False) -> None:
        self.path = path
        self.flags = _OPEN_FLAGS | (os.O_RDONLY if read_only else os.O_RDWR | os.O_CREAT)

    def __enter__(self) -> int:
        require_file_locks()
        while True:
            try:
                if not stat.S_ISREG(os.lstat(self.path).st_mode):
                    raise OSError(errno.EINVAL, "relay state must be a regular file")
            except FileNotFoundError:
                pass
            fd = os.open(self.path, self.flags, FILE_MODE)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError(errno.EINVAL, "relay state must be a regular file")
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


def _window_data(fd: int) -> bytes:
    data = bytearray()
    while len(data) <= _MAX_WINDOW_BYTES:
        chunk = os.read(fd, min(65536, _MAX_WINDOW_BYTES + 1 - len(data)))
        if not chunk:
            return bytes(data)
        data.extend(chunk)
    raise RelayStateRefused("window file too large", code=WINDOW_INVALID)


def _replace(path: str, data: bytes | Iterable[bytes]) -> None:
    # Keep both inodes locked across the rename. No separate lock file is needed.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    published = False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        chunks = (data,) if isinstance(data, bytes) else data
        for chunk in chunks:
            _write_at_end(fd, chunk)
        os.fsync(fd)
        os.replace(tmp, path)
        published = True
    finally:
        try:
            os.close(fd)
        finally:
            if not published:
                try:
                    os.unlink(tmp)
                except FileNotFoundError:
                    pass


class KeyWindow:
    """The sliding window of one key, shared by every session of that key. With ``stop``, the key's Stop's
    own window (``STOP_WINDOW_FILE``), kept apart from the window of every other frame."""

    def __init__(self, folder: str, key: str, *, stop: bool = False) -> None:
        if type(stop) is not bool or type(key) is not str or not _KEY.fullmatch(key) or key in (".", ".."):
            raise RelayStateRefused("invalid window key or stop flag", code=WINDOW_INVALID)
        self.path = os.path.join(_folder_path(folder), (STOP_WINDOW_FILE if stop else WINDOW_FILE).format(key=key))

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
            data = _window_data(fd)
            try:
                stamps = json.loads(data or b"[]")
            except RecursionError:
                raise RelayStateRefused("window is too deeply nested", code=WINDOW_INVALID) from None
            except ValueError:
                stamps = []  # legacy truncated file
            if type(stamps) is not list:
                stamps = []
            kept = [t for t in stamps if finite_number(t) and t <= now and now - t < window_s]
            full = len(kept) >= max_frames
            if not full:
                kept.append(now)
            if not full or len(kept) != len(stamps):
                updated = json.dumps(kept, allow_nan=False).encode("ascii")
                if len(updated) > _MAX_WINDOW_BYTES:
                    raise RelayStateRefused("window file too large", code=WINDOW_INVALID)
                _replace(self.path, updated)
            return len(kept) if full else None


def _entry(line: bytes) -> dict:
    if len(line) > MAX_FRAME_BYTES:
        raise RelayStateRefused("refusal line too large")
    try:
        entry = loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        raise RelayStateRefused("invalid refusal JSON") from None
    if type(entry) is not dict:
        raise RelayStateRefused("a refusal must be an object")
    return entry


def _entries(fd: int) -> Iterator[tuple[bytes, dict]]:
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(fd, "rb", closefd=False) as source:
        while line := source.readline(MAX_FRAME_BYTES + 1):
            if len(line) > MAX_FRAME_BYTES or line.strip():
                yield line, _entry(line)


class RefusalRecord:
    """The record of refusals on the daemon's machine, at most ``max_entries`` lines (``None``: no limit).

    With ``key`` given, the limit is that key's: only its own lines (``"key"`` of the line) are counted and
    trimmed, so a key set to keep fewer lines never deletes the lines of another key. With no key, every
    line counts."""

    def __init__(self, folder: str, max_entries: int | None, *, key: str | None = None) -> None:
        if max_entries is not None and (type(max_entries) is not int or max_entries < 0):
            raise RelayStateRefused("max_entries must be a non-negative integer or None")
        if key is not None and type(key) is not str:
            raise RelayStateRefused("record key must be a string")
        self.path = os.path.join(_folder_path(folder), RECORD_FILE)
        self.max_entries = max_entries
        self.key = key

    def add(self, event: dict) -> None:
        if self.max_entries == 0:
            return
        if type(event) is not dict or any(type(name) is not str for name in event):
            raise RelayStateRefused("a refusal must be an object with string keys")
        try:
            line = (json.dumps(event, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
        except (TypeError, ValueError, RecursionError):
            raise RelayStateRefused("invalid refusal event") from None
        if not self._owns(_entry(line)):
            raise RelayStateRefused("record key mismatch")
        with _Locked(self.path) as fd:
            if self.max_entries is not None:
                count = sum(self._owns(entry) for _, entry in _entries(fd))
                if count >= self.max_entries:
                    _replace(self.path, self._trimmed(fd, count + 1 - self.max_entries, line))
                    return
            # Avoid copying an unlimited log on every append. Roll back partial writes under the lock.
            end = os.lseek(fd, 0, os.SEEK_END)
            if end:
                os.lseek(fd, -1, os.SEEK_END)
                if os.read(fd, 1) != b"\n":
                    line = b"\n" + line
            try:
                _write_at_end(fd, line)
            except BaseException:
                os.ftruncate(fd, end)
                raise

    def _owns(self, entry: dict) -> bool:
        return self.key is None or entry.get("key") == self.key

    def _trimmed(self, fd: int, drop: int, line: bytes) -> Iterator[bytes]:
        for raw, entry in _entries(fd):
            if drop and self._owns(entry):
                drop -= 1
            else:
                yield raw if raw.endswith(b"\n") else raw + b"\n"
        yield line


def _write_at_end(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if type(written) is not int or not 0 < written <= len(view):
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def read_refusals(folder: str) -> list[dict]:
    """The record as a list of refusals, oldest first (for status and for tests)."""
    require_file_locks()
    try:
        with _Locked(os.path.join(_folder_path(folder), RECORD_FILE), read_only=True) as fd:
            return [entry for _, entry in _entries(fd)]
    except FileNotFoundError:
        return []
