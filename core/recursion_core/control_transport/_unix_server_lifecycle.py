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
]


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

    with server._lock:
        lock_fd, server._lock_fd = server._lock_fd, None
    if lock_fd is not None:
        os.close(lock_fd)


def close_server(server: Any, *, release_lock: bool = True) -> None:
    """Stop accepting connections, drain active workers, close/unlink socket, and optionally release lock."""

    server._stop.set()
    thread = server._thread
    if thread is not None:
        thread.join(timeout=5.0)
    with server._lock:
        workers = list(server._workers)
        conns = list(server._conns)
    for conn in conns:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    for worker in workers:
        if worker.ident is None or worker is threading.current_thread():
            continue
        worker.join(timeout=server._idle_timeout_s + 1.0)
    with server._lock:
        sock, server._sock = server._sock, None
        bound, server._bound = server._bound, None
        lock_fd = None
        if release_lock:
            lock_fd, server._lock_fd = server._lock_fd, None
    if sock is not None:
        sock.close()
        try:
            st = os.lstat(server._path)
        except FileNotFoundError:
            st = None
        if st is not None and bound == (st.st_dev, st.st_ino):
            try:
                os.unlink(server._path)
            except FileNotFoundError:
                pass
    if lock_fd is not None:
        os.close(lock_fd)
