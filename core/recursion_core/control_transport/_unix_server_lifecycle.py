"""Lock-preserving lifecycle helpers for ``UnixControlServer``.

Separates transport shutdown (stopping the accept loop, draining active workers, and unlinking
the bound socket) from exclusive socket-lock release so composition teardown can keep both
the transport lock and the hostos state-root lock held until every SQLite store has closed.
"""

from __future__ import annotations

import collections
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
    from collections.abc import Iterable
    from typing import Any

from .errors import InsecureSocketPath
from .peercred import valid_id

__all__ = [
    "RefusalHistory",
    "acquire_server_lock",
    "close_server",
    "open_lock_file",
    "open_private_dir",
    "private_dir_path",
    "release_server_lock",
    "retire_server_thread",
    "rollback_server_start",
]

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


def private_dir_path(directory: str) -> str:
    """``directory`` by its bare name: with a trailing ``/`` or ``/.`` even ``lstat`` follows a link there."""
    target = _normalize_dir_path(directory)
    if _has_terminal_dotdot(target):
        raise InsecureSocketPath(f"{directory} cannot end with a traversal component")
    return target


class RefusalHistory:
    """Why a server refused connections: the newest reasons, at most ``max_refused_history`` of them, and
    ``refused_count``, how many there were in all. The server's ``_lock`` guards both."""

    _max_refused_history = 4096

    def _keep_refused(self, limit: int) -> None:
        if type(limit) is not int or limit < 1:
            raise ValueError(f"max_refused_history must be a whole number, 1 or more; found {limit!r}")
        self._max_refused_history = limit
        self.refused = []

    @property
    def refused(self) -> list[str]:
        """The reasons kept, oldest first: the reader's own copy."""
        with self._lock:
            return list(self._refused)

    @refused.setter
    def refused(self, reasons: Iterable[str]) -> None:
        items = list(reasons)  # read whole first, so reasons that raise change nothing
        with self._lock:
            self._refused = collections.deque(items, maxlen=self._max_refused_history)
            self.refused_count = len(items)

    def _refuse(self, reason: str) -> None:
        with self._lock:
            self._refused.append(reason)
            self.refused_count += 1


def open_private_dir(directory: str) -> int:
    """The checked socket folder, held open: what the lock, bind, chmod and unlink act in."""
    if type(directory) is not str or not directory.startswith("/") or "\0" in directory:
        raise InsecureSocketPath("invalid socket directory")
    target = private_dir_path(directory)
    try:
        fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
    except OSError as exc:
        raise InsecureSocketPath(f"{directory} cannot be held open: {type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        uid = os.geteuid()
        if (not stat.S_ISDIR(st.st_mode) or not valid_id(uid) or not valid_id(st.st_uid)
                or st.st_uid != uid or st.st_mode & 0o077):
            raise InsecureSocketPath(f"{directory} changed after it was checked")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    return fd


def open_lock_file(path: str, flags: int, dir_fd: int) -> int:
    """Open the lock file ``path`` names in the held folder ``dir_fd``, never through the folder's path again."""
    if os.open in getattr(os, "supports_dir_fd", ()):
        return os.open(os.path.basename(path), flags, 0o600, dir_fd=dir_fd)
    return os.open(path, flags, 0o600)  # a host without openat; Linux and macOS have it


def _dispose(sock: socket.socket) -> None:
    try:
        sock.close()
    except BaseException:
        # Only detach a descriptor the socket still owns. Never retry a saved number.
        if isinstance(sock, socket.SocketType):
            fd = sock.detach()
            if fd >= 0:
                socket.close(fd)
        raise


def _component(name) -> bool:
    return type(name) is str and name not in ("", ".", "..") and "/" not in name and "\0" not in name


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
                    _dispose(sock)
        finally:
            try:
                if bound and _component(name):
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
        dir_fd = open_private_dir(server.directory)
        try:
            server._lock_fd = acquire_lock(server._path + ".lock", dir_fd=dir_fd)
        finally:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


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

    interrupted = None

    def attempt(action, *args, **kwargs):
        nonlocal interrupted
        try:
            action(*args, **kwargs)
        except BaseException as exc:
            if interrupted is None:
                interrupted = exc

    me = threading.current_thread()
    with server._lock:
        server._stop.set()
        thread = server._thread
    if thread is not None and thread is not me and thread.ident is not None:
        attempt(thread.join, timeout=5.0)
    with server._lock:
        accept_alive = thread is not None and server._thread is thread and thread.is_alive()
        workers = list(server._workers)
        own = getattr(server, "_worker_conns", {}).get(me)
        conns = [conn for conn in server._conns if conn is not own]
        if accept_alive or me in workers:
            _defer(server, release_lock)
            if me in workers and own is None:
                conns = []  # Cannot safely identify the handler's reply socket.

    def wake(connection):
        with contextlib.suppress(OSError):
            connection.shutdown(socket.SHUT_RDWR)

    for conn in conns:
        attempt(wake, conn)
    if accept_alive or me in workers:
        if interrupted is not None:
            raise interrupted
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
        attempt(worker.join, timeout=remaining)
    with server._lock:
        deferred = any(worker.is_alive() for worker in server._workers)
        if deferred:
            _defer(server, release_lock)
    if not deferred:
        _finish_close(server, release_lock)
    if interrupted is not None:
        raise interrupted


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
    if directory is not None or name is not None:
        if (type(directory) is not str or not directory.startswith("/") or "\0" in directory
                or not _component(name)):
            raise OSError(errno.EINVAL, "invalid socket path")
    if directory is not None and _can_use_dir_fd():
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
            if (not valid_id(uid) or not valid_id(dst.st_uid) or dst.st_uid != uid
                    or dst.st_mode & 0o022):
                raise PermissionError(errno.EPERM, "socket directory permissions changed", directory)
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if (
                bound == (st.st_dev, st.st_ino)
                and stat.S_ISSOCK(st.st_mode)
                and valid_id(st.st_uid) and st.st_uid == uid
            ):
                os.unlink(name, dir_fd=dfd)
        finally:
            os.close(dfd)
        return
    st = os.lstat(server._path)
    if bound != (st.st_dev, st.st_ino):
        return
    # Legacy path-only servers can supply just the bound device and inode.
    if directory is not None or hasattr(st, "st_mode") or hasattr(st, "st_uid"):
        uid = getattr(os, "geteuid", lambda: None)()
        owner = getattr(st, "st_uid", None)
        if not (stat.S_ISSOCK(getattr(st, "st_mode", 0)) and valid_id(uid) and valid_id(owner) and owner == uid):
            return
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
                    _dispose(sock)
                except OSError as exc:
                    cleanup_err = exc
                finally:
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
