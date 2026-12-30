"""Durability boundary for flight data and small, atomically published ledgers."""

from __future__ import annotations

import contextlib
import enum
import errno
import functools
import json
import os
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

RETRYABLE_WINERRORS = frozenset({5, 32})
REPLACE_BUDGET_S = 15.0
BACKOFF_BASE_S = 0.010
BACKOFF_CAP_S = 1.0
BACKOFF_FLOOR_S = 0.001
TAINT_ERRNOS = frozenset(getattr(errno, n) for n in ("EIO", "ENOSPC", "EDQUOT") if hasattr(errno, n))
TAINT_WINERRORS = frozenset({1117})
_OS_REPLACE = next((m.replace for m in (sys.modules.get("nt"), sys.modules.get("posix")) if m is not None), os.replace)
_PRIVATE_FLAGS = (getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                  | getattr(os, "O_NOINHERIT", 0))


class DioState(enum.Enum):
    CLEAN = "CLEAN"
    TAINTED_EIO = "TAINTED_EIO"


class DurableIOError(OSError):
    def __init__(self, msg, code: str, *, errno=None, winerror=None, filename=None):
        if errno is None and filename is None:
            super().__init__(msg)
        else:
            super().__init__(errno, msg, filename)
        self.code = code
        if errno is not None:
            self.errno = errno
        if winerror is not None:
            self.winerror = winerror
        if filename is not None:
            self.filename = filename

    @classmethod
    def from_error(cls, msg, code, err):
        return cls(msg, code=code, errno=err.errno, winerror=getattr(err, "winerror", None),
                   filename=err.filename)


class TaintLatch:
    """Keep the first writeback error in memory until process recovery."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sync = threading.Lock()
        self._error = None

    @property
    def state(self) -> DioState:
        return DioState.CLEAN if self.taint_error is None else DioState.TAINTED_EIO

    @property
    def taint_error(self) -> OSError | None:
        with self._lock:
            return self._error

    def check_writable(self) -> None:
        err = self.taint_error
        if err is not None:
            raise DurableIOError.from_error("store tainted by fsync", "E_DIO_TAINTED_EIO", err) from err

    def taint(self, err: OSError) -> None:
        with self._lock:
            if self._error is None:
                self._error = err


@dataclass(frozen=True)
class ReplaceReport:
    attempts: int
    waited_s: float
    last_winerror: int | None


def fsync_or_taint(fd: int, *, latch: TaintLatch) -> None:
    # Serialize the check with the flush, including when the OS releases the GIL.
    with latch._sync:
        latch.check_writable()
        try:
            os.fsync(fd)
        except OSError as err:
            if err.errno not in TAINT_ERRNOS and getattr(err, "winerror", None) not in TAINT_WINERRORS:
                raise
            latch.taint(err)
            raise DurableIOError.from_error(
                f"fsync failure tainted store: {err}", "E_DIO_TAINTED_EIO", err
            ) from err


def _fsync_directory(directory: str | Path, latch: TaintLatch) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dirfd = os.open(directory, flags)
    try:
        fsync_or_taint(dirfd, latch=latch)
    finally:
        os.close(dirfd)


@functools.cache
def _move_file():
    import ctypes

    if os.name == "nt" and hasattr(ctypes, "WinDLL"):
        move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
        move.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        move.restype = ctypes.c_int
        return move
    return None


def _replace_once(src_s: str, dst_s: str) -> None:
    move = _move_file() if os.name == "nt" and os.replace is _OS_REPLACE else None
    if move is None:
        os.replace(src_s, dst_s)
    elif not move(src_s, dst_s, 0x1 | 0x8):
        import ctypes

        err = ctypes.get_last_error()
        raise OSError(None, ctypes.FormatError(err), src_s, err, dst_s)


def replace_atomic(src, dst, *, latch: TaintLatch, budget_s: float = REPLACE_BUDGET_S,
                   clock=time.monotonic, sleep=time.sleep, rng=None, replace_fn=None) -> ReplaceReport:
    latch.check_writable()
    src_s, dst_s = os.fsdecode(src), os.fsdecode(dst)
    do_replace = replace_fn or _replace_once
    t0 = clock()
    attempts, waited, last_winerror = 0, 0.0, None
    while True:
        attempts += 1
        try:
            do_replace(src_s, dst_s)
            break
        except OSError as err:
            winerr = getattr(err, "winerror", None)
            if err.errno in TAINT_ERRNOS or winerr in TAINT_WINERRORS:
                latch.taint(err)
                raise DurableIOError.from_error(
                    f"atomic replace failure tainted store: {err}", "E_DIO_TAINTED_EIO", err
                ) from err
            if os.name != "nt" or winerr not in RETRYABLE_WINERRORS:
                raise DurableIOError.from_error(
                    f"non-retryable atomic replace error: {err}", "E_DIO_REPLACE_NONRETRYABLE", err
                ) from err
            last_winerror = winerr
            if clock() - t0 >= budget_s:
                raise DurableIOError.from_error(
                    f"atomic replace retry budget exhausted after {attempts} attempts",
                    "E_DIO_REPLACE_BUDGET_EXHAUSTED", err
                ) from err
            if rng is None:
                import random

                rng = random.SystemRandom()
            ceiling = min(BACKOFF_CAP_S, BACKOFF_BASE_S * (2 ** min(attempts - 1, 20)))
            delay = max(BACKOFF_FLOOR_S, rng.uniform(0.0, ceiling))
            sleep(delay)
            waited += delay
            latch.check_writable()
    # Publication already succeeded. Never retry the rename on a directory error.
    if os.name != "nt":
        _fsync_directory(os.path.dirname(dst_s) or ".", latch)
    return ReplaceReport(attempts, waited, last_winerror)


def _ledger_object(pairs):
    # A later duplicate could otherwise erase a consumed nonce or a cooldown.
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate ledger key")
    return obj


def _invalid_constant(token):
    raise ValueError("non-finite ledger number")


def _ensure_ledger_parent(parent: Path, latch: TaintLatch) -> None:
    missing = []
    if os.name != "nt":
        directory = parent
        while directory != directory.parent and not directory.exists():
            missing.append(directory)
            directory = directory.parent

    parent.mkdir(parents=True, exist_ok=True)
    # Persist each observed missing entry, even if another writer won the mkdir race.
    for directory in reversed(missing):
        _fsync_directory(directory.parent, latch)


@contextlib.contextmanager
def locked_ledger(path: Path, latch: TaintLatch):
    """Serialize read-modify-replace across processes on a stable sibling inode."""
    latch.check_writable()
    _ensure_ledger_parent(path.parent, latch)
    flags = os.O_CREAT | os.O_RDWR | _PRIVATE_FLAGS
    fd = os.open(path.with_name(path.name + ".lock"), flags, 0o600)
    win_locked = False
    try:
        if os.name == "nt":
            import ctypes

            if hasattr(ctypes, "WinDLL"):
                import msvcrt

                try:
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                except OSError as err:
                    raise DurableIOError.from_error(
                        "ledger lock busy", "E_DIO_REPLACE_BUDGET_EXHAUSTED", err
                    ) from err
                win_locked = True
        else:
            try:
                import fcntl
            except ImportError as exc:
                raise DurableIOError("ledger lock unavailable", code="E_DIO_REPLACE_NONRETRYABLE") from exc

            fcntl.flock(fd, fcntl.LOCK_EX)
        latch.check_writable()
        try:
            state = json.loads(path.read_bytes(), object_pairs_hook=_ledger_object, parse_constant=_invalid_constant)
        except FileNotFoundError:
            state = {}
        except (ValueError, RecursionError) as err:
            raise DurableIOError("corrupt ledger json", code="E_DIO_CHAIN_BREAK") from err
        if type(state) is not dict:
            raise DurableIOError("invalid ledger", code="E_DIO_CHAIN_BREAK")
        yield state
    finally:
        if win_locked:
            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


def publish_ledger(path: Path, state: dict, latch: TaintLatch, *, sync, replace) -> None:
    latch.check_writable()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _PRIVATE_FLAGS
    while True:
        tmp = path.with_name(f".{os.urandom(8).hex()}.tmp")
        try:
            fd = os.open(tmp, flags, 0o600)
            break
        except FileExistsError:
            continue
    try:
        # Keep ownership of the descriptor even if stream construction fails.
        try:
            with os.fdopen(fd, "w", encoding="ascii", closefd=False) as stream:
                json.dump(state, stream, allow_nan=False, separators=(",", ":"))
                stream.flush()
                sync(fd, latch=latch)
        finally:
            os.close(fd)
        replace(tmp, path, latch=latch)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
