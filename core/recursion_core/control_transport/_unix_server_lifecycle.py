"""Lock-preserving lifecycle helpers for ``UnixControlServer``.

Separates transport shutdown (stopping the accept loop, draining active workers, and unlinking
the bound socket) from exclusive socket-lock release so composition teardown can keep both
the transport lock and the hostos state-root lock held until every SQLite store has closed.
"""

from __future__ import annotations

import os
import socket
import threading

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

__all__ = [
    "acquire_server_lock",
    "close_server",
    "release_server_lock",
    "retire_server_thread",
]

_fallback_cleanup_lock = threading.Lock()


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
        if lock_fd is not None:
            os.close(lock_fd)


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
        if thread is not None and server._thread is thread and thread.is_alive():
            _defer(server, release_lock)
            return
        workers = list(server._workers)
        own = getattr(server, "_worker_conns", {}).get(me)
        conns = [conn for conn in server._conns if conn is not own]
        if me in workers:
            _defer(server, release_lock)
            if own is None:
                conns = []  # Cannot safely identify the handler's reply socket.
    for conn in conns:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    if me in workers:
        return
    for worker in workers:
        if worker.ident is not None:
            worker.join(timeout=server._idle_timeout_s + 1.0)
    with server._lock:
        if any(worker.is_alive() for worker in server._workers):
            _defer(server, release_lock)
            return
    _finish_close(server, release_lock)


def _finish_close(server: Any, release_lock: bool) -> None:
    # Never hold the cleanup lock across a join. The retiring thread may need it too.
    with getattr(server, "_cleanup_lock", _fallback_cleanup_lock):
        with server._lock:
            sock, server._sock = server._sock, None
            bound, server._bound = server._bound, None
            lock_fd = None
            if release_lock or getattr(server, "_close_on_retire", False):
                lock_fd, server._lock_fd = server._lock_fd, None
        try:
            if sock is not None:
                sock.close()
                try:
                    st = os.lstat(server._path)
                    if bound == (st.st_dev, st.st_ino):
                        os.unlink(server._path)
                except FileNotFoundError:
                    pass
        finally:
            if lock_fd is not None:
                os.close(lock_fd)
