"""Lock-preserving lifecycle helpers for ``UnixControlServer``.

Separates transport shutdown (stopping the accept loop, draining active workers, and unlinking
the bound socket) from exclusive socket-lock release so composition teardown can keep both
the transport lock and the hostos state-root lock held until every SQLite store has closed.
"""

from __future__ import annotations

import contextlib
import errno
import os
import selectors
import socket
import stat
import threading
import time

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from .errors import InsecureSocketPath

__all__ = [
    "acquire_server_lock",
    "close_server",
    "open_private_dir",
    "pause_failed_accept",
    "release_server_lock",
    "retire_server_thread",
    "rollback_server_start",
]

# The first and the longest pause after an accept that found no free file descriptor.
ACCEPT_BACKOFF_MIN_S, ACCEPT_BACKOFF_MAX_S = 0.002, 0.05

_fallback_cleanup_lock = threading.Lock()


def _normalize_dir_path(directory: str) -> str:
    """Strip redundant trailing separators and terminal ``.`` components while preserving ``/``."""
    if not directory:
        return directory
    path = directory
    while True:
        stripped = path.rstrip("/")
        if not stripped:
            return "/"
        if stripped.endswith("/."):
            path = stripped[:-2] or "/"
            continue
        return stripped


def _has_terminal_dotdot(path: str) -> bool:
    return path in (".", "..") or path.endswith("/..")


def open_private_dir(directory: str) -> int:
    """The checked socket folder, held open: what bind, chmod and unlink act in."""
    target = _normalize_dir_path(directory)
    if _has_terminal_dotdot(target):
        raise InsecureSocketPath(f"{directory} cannot end with a traversal component")
    try:
        fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
    except OSError as exc:
        raise InsecureSocketPath(f"{directory} cannot be held open: {type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise InsecureSocketPath(f"{directory} changed after it was checked")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    return fd


def rollback_server_start(
    sock: socket.socket | None,
    selector: selectors.BaseSelector | None,
    name: str,
    path: str,
    dir_fd: int,
    bound: bool,
    lock_fd: int | None,
    prelocked: bool,
) -> None:
    """Independently unwind every resource created during a failed ``start()``."""
    try:
        if selector is not None:
            with contextlib.suppress(OSError, ValueError):
                selector.close()
    finally:
        try:
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
        finally:
            try:
                if bound:
                    with contextlib.suppress(OSError):
                        if dir_fd >= 0:
                            os.unlink(name, dir_fd=dir_fd)
                        else:
                            os.unlink(path)
            finally:
                if not prelocked and lock_fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(lock_fd)


def acquire_server_lock(server: Any, ensure_private_dir: Any, acquire_lock: Any) -> None:
    """Acquire and hold ``server``'s exclusive socket lock before binding or serving."""

    with server._lock:
        if server._sock is not None:
            raise RuntimeError("server already started")
        if server._stop.is_set():
            raise RuntimeError("server already closed")
        if server._lock_fd is not None:
            return
        ensure_private_dir(server.directory)
        server._lock_fd = acquire_lock(server._path + ".lock")


def release_server_lock(server: Any) -> None:
    """Release ``server``'s exclusive socket lock fd if still held (idempotent)."""

    with getattr(server, "_cleanup_lock", _fallback_cleanup_lock):
        with server._lock:
            if server._sock is not None:
                server._close_on_retire = True  # Keep ownership until the listener has been unlinked.
                return
            lock_fd, server._lock_fd = server._lock_fd, None
            deferred_err = getattr(server, "_deferred_close_error", None)
            server._deferred_close_error = None
        try:
            if lock_fd is not None:
                os.close(lock_fd)
        finally:
            if deferred_err is not None:
                raise deferred_err


def pause_failed_accept(server: Any, exc: OSError) -> None:
    """Pause the accept thread after ``accept()`` ran out of file descriptors (EMFILE, ENFILE).

    The connection stays in the listen queue, so the listener is ready again at once and the loop would spin.
    Each failure in a row doubles the pause up to the cap, a successful accept resets it, and ``close()`` ends
    it at once. The same thread reads the staged first requests, so a pause takes at most half of the time the
    oldest one has left: a request that arrives in time is still read in time.
    """
    if exc.errno not in (errno.EMFILE, errno.ENFILE):
        return
    delay = min(max(server._accept_delay * 2, ACCEPT_BACKOFF_MIN_S), ACCEPT_BACKOFF_MAX_S)
    server._accept_delay = delay
    if server._stage:
        oldest = next(iter(server._stage.values()))
        delay = max(0.0, min(delay, (oldest.deadline - time.monotonic()) / 2))
    server._stop.wait(delay)


def _defer(server: Any, release_lock: bool) -> None:
    # Called under _lock, paired with retirement so the last thread cannot miss the request.
    server._close_on_retire = release_lock or bool(getattr(server, "_close_on_retire", False))


def retire_server_thread(server: Any, conn: Any = None) -> None:
    """The accept loop and workers retire only after disposing of their sockets."""
    with server._lock:
        if conn is None:
            server._thread = None
        else:
            worker = threading.current_thread()
            server._workers.discard(worker)
            server._worker_conns.pop(worker, None)
            server._conns.discard(conn)
        deferred = server._close_on_retire
        if deferred is None or server._thread is not None or server._workers or not server._stop.is_set():
            return
    _finish_close(server, deferred)


def close_server(server: Any, *, release_lock: bool = True) -> None:
    """Drain the server. On timeout the last thread to retire completes the close."""

    me = threading.current_thread()
    with server._lock:
        server._stop.set()
        thread = server._thread
    if thread is not None and thread is not me and thread.ident is not None:
        thread.join(timeout=5.0)
    with server._lock:
        accept_alive = thread is not None and server._thread is thread and thread.is_alive()
        workers = list(server._workers)
        own = getattr(server, "_worker_conns", {}).get(me)
        conns = [conn for conn in server._conns if conn is not own]
        if accept_alive or me in workers:
            _defer(server, release_lock)
            if me in workers and own is None:
                conns = []  # Cannot safely identify the handler's reply socket.
    for conn in conns:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    if accept_alive or me in workers:
        return
    drain_budget = server._idle_timeout_s + 1.0
    drain_deadline: float | None = None
    for worker in workers:
        if worker.ident is None:
            continue
        if drain_deadline is None:
            drain_deadline = time.monotonic() + drain_budget
            remaining = drain_budget
        else:
            remaining = max(0.0, drain_deadline - time.monotonic())
        worker.join(timeout=remaining)
    with server._lock:
        if any(worker.is_alive() for worker in server._workers):
            _defer(server, release_lock)
            return
    _finish_close(server, release_lock)


_SUPPORTS_DIR_FD_CLEANUP = (
    os.name != "nt"
    and hasattr(os, "O_DIRECTORY")
    and os.stat in getattr(os, "supports_dir_fd", ())
    and os.stat in getattr(os, "supports_follow_symlinks", ())
    and os.unlink in getattr(os, "supports_dir_fd", ())
)


def _can_use_dir_fd() -> bool:
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        return False
    if _SUPPORTS_DIR_FD_CLEANUP:
        return True
    return (
        os.stat in getattr(os, "supports_dir_fd", ())
        and os.stat in getattr(os, "supports_follow_symlinks", ())
        and os.unlink in getattr(os, "supports_dir_fd", ())
    )


def _unlink_bound_socket(server: Any, bound: tuple[int, int] | None) -> None:
    if bound is None:
        return
    directory = getattr(server, "directory", None)
    name = getattr(server, "_name", None)
    if (
        isinstance(directory, str)
        and directory
        and isinstance(name, str)
        and name
        and "/" not in name
        and name not in (".", "..")
        and _can_use_dir_fd()
    ):
        target = _normalize_dir_path(directory)
        if _has_terminal_dotdot(target):
            raise OSError(errno.EINVAL, "socket directory ends with traversal component", directory)
        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        dfd = os.open(target, flags)
        try:
            dst = os.fstat(dfd)
            if not stat.S_ISDIR(dst.st_mode):
                raise OSError(errno.ENOTDIR, "socket directory changed", directory)
            geteuid = getattr(os, "geteuid", None)
            uid = geteuid() if callable(geteuid) else None
            if uid is not None and (dst.st_uid != uid or (dst.st_mode & 0o022)):
                raise PermissionError(errno.EPERM, "socket directory permissions changed", directory)
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if (
                bound == (st.st_dev, st.st_ino)
                and stat.S_ISSOCK(st.st_mode)
                and (uid is None or st.st_uid == uid)
            ):
                os.unlink(name, dir_fd=dfd)
        finally:
            os.close(dfd)
        return
    st = os.lstat(server._path)
    if bound == (st.st_dev, st.st_ino):
        os.unlink(server._path)


def _finish_close(server: Any, release_lock: bool) -> None:
    # Never hold the cleanup lock across a join. The retiring thread may need it too.
    with getattr(server, "_cleanup_lock", _fallback_cleanup_lock):
        with server._lock:
            sock, server._sock = server._sock, None
            bound, server._bound = server._bound, None
            lock_fd = None
            releasing = release_lock or bool(getattr(server, "_close_on_retire", False))
            if releasing:
                lock_fd, server._lock_fd = server._lock_fd, None
            still_locked = server._lock_fd is not None
        cleanup_err: OSError | None = None
        try:
            if sock is not None:
                try:
                    sock.close()
                except OSError as exc:
                    cleanup_err = exc
                try:
                    _unlink_bound_socket(server, bound)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    if cleanup_err is None:
                        cleanup_err = exc
        finally:
            if lock_fd is not None:
                os.close(lock_fd)
        if cleanup_err is not None:
            if not releasing and still_locked:
                with server._lock:
                    if getattr(server, "_deferred_close_error", None) is None:
                        server._deferred_close_error = cleanup_err
                return
            raise cleanup_err
