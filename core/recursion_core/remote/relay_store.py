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
import math
import os
import stat
import tempfile
from collections.abc import Callable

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
_OPEN_FLAGS = (
    os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
)


# The code of the refusal on a host without POSIX file locks (a word a program reads; the words are for people).
FILE_LOCKS_ABSENT = "relay_state_no_file_locks"


class RelayStateRefused(ValueError):
    """The relay's state on the daemon's machine cannot be kept safely: its folder is not a real owner-only
    directory of this uid, or this host has no POSIX file locks (``code`` ``FILE_LOCKS_ABSENT``)."""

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


def relay_folder(state_dir: str, *, uid: int | None = None) -> str:
    """``<state_dir>/relay``, made owner-only when it is missing and checked every time.

    On a host without POSIX file locks it refuses first, before anything is made (``require_file_locks``)."""
    require_file_locks()
    if not os.path.isabs(state_dir):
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
        self.flags = (
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        ) if read_only else _OPEN_FLAGS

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


def _replace(path: str, data: bytes) -> None:
    # Keep both inodes locked across the rename. No separate lock file is needed.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    published = False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        _write_at_end(fd, data)
        os.fsync(fd)
        os.replace(tmp, path)
        published = True
    finally:
        try:
            os.close(fd)
        finally:
            if not published:
                os.unlink(tmp)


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
        the same time. ``OSError`` when the file cannot be read or written; the caller refuses the
        frame then."""
        with _Locked(self.path) as fd:
            now = clock()
            try:
                stamps = json.loads(_read_all(fd) or b"[]")
            except ValueError:
                stamps = []  # a file cut short by a crash between truncate and write: an empty window
            if not isinstance(stamps, list):
                stamps = []
            kept = [t for t in stamps if _finite_number(t) and now - window_s < t <= now]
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
                _drop_incomplete_tail(fd)
                _append(fd, line)
                return
            raw = _read_all(fd)
            lines, incomplete_tail = _committed_lines(raw)
            lines.append(line)
            own = [n for n, kept in enumerate(lines) if self.key is None or _key_of(kept) == self.key]
            if len(own) > self.max_entries or incomplete_tail:
                dropped = set(own[:max(0, len(own) - self.max_entries)])
                _replace(self.path, b"".join(kept for n, kept in enumerate(lines) if n not in dropped))
            else:
                _append(fd, line)


def _finite_number(value: object) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _committed_end(raw: bytes) -> int:
    """Where committed lines end: a line counts once its trailing b'\\n' is written, for readers and writers alike."""
    return raw.rfind(b"\n") + 1


def _committed_lines(raw: bytes) -> tuple[list[bytes], bool]:
    """Committed lines with trailing b'\\n', split on b'\\n' alone (b'\\r' is JSON whitespace), plus tail flag."""
    cut = _committed_end(raw)
    return ([part + b"\n" for part in raw[:cut - 1].split(b"\n")] if cut else []), cut != len(raw)


def _drop_incomplete_tail(fd: int) -> None:
    end = os.lseek(fd, 0, os.SEEK_END)
    if end == 0:
        return
    os.lseek(fd, end - 1, os.SEEK_SET)
    if os.read(fd, 1) == b"\n":
        return
    pos = end
    while pos > 0:
        start = max(0, pos - 65536)
        want = pos - start
        os.lseek(fd, start, os.SEEK_SET)
        buf = bytearray()
        while len(buf) < want:
            part = os.read(fd, want - len(buf))
            if not part:
                raise OSError(errno.EIO, "short read")
            buf += part
        idx = buf.rfind(b"\n")
        if idx >= 0:
            os.ftruncate(fd, start + idx + 1)
            return
        pos = start
    os.ftruncate(fd, 0)


def _append(fd: int, data: bytes) -> None:
    end = os.lseek(fd, 0, os.SEEK_END)
    try:
        _write_at_end(fd, data)
    except BaseException:
        try:
            os.ftruncate(fd, end)
        except OSError:
            pass
        raise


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
            raw = _read_all(fd)
            return [json.loads(line) for line in _committed_lines(raw)[0] if line.strip()]
    except FileNotFoundError:
        return []
