"""Linux-first AF_UNIX control transport (CSL-719; D02, D50, CX-026).

The server listens only on a filesystem Unix socket inside an owner-only (0700) directory,
chmods the socket to 0600, and checks the peer's uid on every accepted connection before
reading a byte. A refused peer gets no frame back: there is no pre-auth face (CX-026). An
authenticated peer over the connection cap gets a typed ``busy`` frame instead. The uid
check is authentication only: the handler gets the peer's credentials and grants scopes.
The layer above may also pass ``admit``, asked at accept before a slot is taken: a peer it
refuses gets one typed frame and is closed, so it can never hold a slot. No connection holds a
slot before its whole first request is read: the accept thread reads every connection that has
not yet sent one (the reading stage) and gives a connection its slot only for a whole request,
so a connection that sends nothing, or half a request, holds none. And the layer above may name
``priority`` requests (Stop) with ``reserved_connections``: when every ordinary slot is
taken, a connection is served on a reserved slot for one such request, so ``busy`` does
not keep a Stop out. With ``peer_of`` the reserved slots are shared per peer: a request that
names a peer (a paired key whose requests a relay forwards) may hold at most
``reserved_per_peer`` of them at once, and all peers together never the ``reserved_local``
slots kept for requests that name none (this machine's own), so one peer cannot take them all.
Remote control reaches this socket over an SSH stdio relay; nothing here opens a network
listener, and any network-shaped address raises ``RemoteBindRefused``.

Linux is the tested path. macOS uses the same AF_UNIX family and is designed in through
``peercred.get_peer_cred``; Windows is a labelled stub (``windows.py``, F40).
"""

from __future__ import annotations

import contextlib
import errno
import math
import os
import re
import selectors
import socket
import stat
import threading
import time
from collections.abc import Callable

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from .errors import (
    FrameError, InsecureSocketPath, PeerNotAdmitted, PeerRefused,
    PlatformNotSupported, RemoteBindRefused, TransportBusy,
)
from .framing import HEADER, MAX_FRAME_BYTES, _recv_exact, decode_body, encode_frame, read_frame, write_frame
from ._unix_server_lifecycle import (
    acquire_server_lock, close_server, open_private_dir as _open_private_dir,
    release_server_lock, retire_server_thread, rollback_server_start,
)
from .handlers import Connection, Handler, Message
from .peercred import PeerCred, get_peer_cred
from ._unix_address import (
    BUSY_FRAME, DEFAULT_SOCKET_NAME, IDLE_TIMEOUT_S, LISTEN_BACKLOG, MAX_CONNECTIONS,
    NOT_ADMITTED_FRAME, PeerCredGetter, Protocol, READING_FRAME_BYTES, READING_MAX, READING_REASONS,
    RESERVED_NAMES, RESERVED_TIMEOUT_S, SHARE_REASONS, TransportClient, TransportServer,
    UNNAMED_PEER, _ACCEPT_POLL_S, _BUSY_MESSAGE, _HOST_PORT, _MAX_SUN_PATH,
    _NOT_ADMITTED_MESSAGE, _TRUNCATED_FRAME, _URL_SCHEME, _acquire_lock,
    _check_socket_ancestors, _clear_stale_socket, _is_bare_ipv6, _is_host,
    _network_address, _seconds, _trusted_parent, check_peer, check_reserved_shares,
    ensure_private_dir, fcntl, refuse_remote_bind as _refuse_remote_bind, require_unix_transport,
)
from ._unix_client import (
    UnixControlClient, _Prefix, _Staged, _close_quietly, _first_request, _handler_reply,
    _is_busy, _pending_refusal, _send_nowait, _send_quietly, _share_refusal, _transport_refusal,
)
from ._unix_serve import _UnixServeMixin


def __getattr__(name: str) -> Any:
    # Only refusals need shown_address and urllib.parse. Cache the function on the module
    # so _shown also honors a stand-in installed here.
    if name == "shown_address":
        from ..shown_address import shown_address

        globals()["shown_address"] = shown_address
        return shown_address
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _shown(address: str) -> str:
    show = globals().get("shown_address") or __getattr__("shown_address")
    return show(address)


def refuse_remote_bind(address: object) -> str:
    """Return ``address`` as an absolute socket path, or raise a typed refusal.

    Tuples, ints, URLs and ``host:port`` strings are network addresses and raise
    ``RemoteBindRefused``. Abstract-namespace names (leading NUL) have no filesystem
    permissions and relative paths depend on the cwd; both raise ``InsecureSocketPath``.
    """
    return _refuse_remote_bind(address, _show=_shown)


class UnixControlServer(_UnixServeMixin):
    """Owner-only AF_UNIX listener that hands each frame to ``handler`` and writes its reply.

    ``handler(request, connection)`` gets the peer's credentials and a per-connection
    ``Connection``; the uid check here is authentication only and grants no scope.
    ``peer_cred`` is injectable so tests can simulate a foreign uid without changing the
    real one; production uses ``get_peer_cred`` (SO_PEERCRED on Linux).

    ``admit(peer) -> bool`` is asked at accept, before a slot is taken. Anything but ``True``
    (an exception too) sends ``NOT_ADMITTED_FRAME`` and closes. ``priority(request) -> bool``
    with ``reserved_connections`` keeps that many extra slots for connections that arrive
    when the ordinary ones are all taken: each serves one request, within
    ``reserved_timeout_s``, and only if ``priority`` says so; any other request gets the
    ``busy`` frame, not delivered. The handler still sees every request it is given.

    ``peer_of(request) -> str | None`` names the peer a priority request on a reserved slot is counted
    under (None: this machine). A peer holds at most ``reserved_per_peer`` reserved slots at once (None:
    no bound of its own), and all peers together at most ``reserved_connections - reserved_local``, so
    ``reserved_local`` slots stay for requests that name no peer. A request over its peer's share gets a
    ``busy`` frame that says why (``reason``, the peer, the count it holds, the count allowed and the
    name a person changes, from ``reserved_names``), not delivered. ``peer_shares`` is what each peer
    holds now.

    No slot is taken at accept. After the uid check and ``admit``, the accept thread reads the connection at
    once, without blocking, and keeps it in its reading stage, holding no slot, until one whole frame is read;
    each turn of the stage reads every connection that has bytes once. A whole first request then takes an
    ordinary slot, or a reserved one if it is a priority request and every ordinary one is taken, or gets the
    ``busy`` frame, not delivered. A first request must be whole within ``first_request_timeout_s`` of the accept
    (None: ``idle_timeout_s``), or the connection is closed with no frame. One whose header announces more than
    ``reading_frame_bytes`` leaves the stage for an ordinary slot, which reads the rest as before (``busy`` if
    none is free). ``reading`` is how many connections the stage holds now.

    The stage holds at most ``reading_max`` connections. When one more comes, the oldest staged connection of the
    process that holds the most staged connections (its pid at accept; a peer with no pid is one holder) gets a
    ``busy`` frame (reason ``reading_full``, the bound under the name ``reading_max_name``), not delivered, and is
    let go. A connection that writes its request whole at connect leaves the stage on its first turn, so it is
    never the oldest that waits there.
    """

    SUPPORTS_DEFERRED_LOCK_RELEASE = True

    def __init__(
        self,
        directory: object,
        handler: Handler,
        *,
        name: str = DEFAULT_SOCKET_NAME,
        peer_cred: PeerCredGetter = get_peer_cred,
        max_connections: int = MAX_CONNECTIONS,
        idle_timeout_s: float = IDLE_TIMEOUT_S,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        admit: Callable[[PeerCred], bool] | None = None,
        priority: Callable[[Message], bool] | None = None,
        reserved_connections: int = 0,
        reserved_timeout_s: float = RESERVED_TIMEOUT_S,
        peer_of: Callable[[Message], str | None] | None = None,
        reserved_local: int = 0,
        reserved_per_peer: int | None = None,
        reserved_names: tuple[str, str, str] = RESERVED_NAMES,
        first_request_timeout_s: float | None = None,
        reading_frame_bytes: int = READING_FRAME_BYTES,
        reading_max: int = READING_MAX,
        reading_max_name: str = "reading_max",
        listen_backlog: int = LISTEN_BACKLOG,
    ) -> None:
        directory = refuse_remote_bind(directory)
        if not name or "/" in name or name in (".", ".."):
            raise InsecureSocketPath("socket name must be a single path component")
        if type(max_connections) is not int or max_connections < 1:
            raise ValueError("max_connections must be a positive integer")
        if (type(reserved_connections) is not int or reserved_connections < 0
                or (reserved_connections and not callable(priority))):
            raise ValueError("reserved_connections needs a priority test and cannot be negative")
        check_reserved_shares(reserved_connections, reserved_local, reserved_per_peer)
        idle_timeout_s = _seconds("idle_timeout_s", idle_timeout_s)
        first_request_timeout_s = (idle_timeout_s if first_request_timeout_s is None
                                   else _seconds("first_request_timeout_s", first_request_timeout_s))
        if isinstance(reading_frame_bytes, bool) or not isinstance(reading_frame_bytes, int) or reading_frame_bytes < 0:
            raise ValueError(f"reading_frame_bytes must be a whole number, 0 or more; found {reading_frame_bytes!r}")
        if isinstance(reading_max, bool) or not isinstance(reading_max, int) or reading_max < 1:
            raise ValueError(f"reading_max must be a whole number, 1 or more; found {reading_max!r}")
        if isinstance(listen_backlog, bool) or not isinstance(listen_backlog, int) or listen_backlog < 1:
            raise ValueError(f"listen_backlog must be a whole number, 1 or more; found {listen_backlog!r}")
        self._listen_backlog = listen_backlog
        # Checked only when it is used: a server with no reserved slots ignores it, as before.
        if reserved_connections:
            reserved_timeout_s = _seconds("reserved_timeout_s", reserved_timeout_s)
        self.directory = directory
        self._path = refuse_remote_bind(os.path.join(directory, name))
        self._name = name
        self._handler = handler
        self._peer_cred = peer_cred
        require_unix_transport()
        self._uid = os.geteuid()
        self._slots = threading.BoundedSemaphore(max_connections)
        self._admit = admit
        self._priority = priority
        self._reserved = threading.BoundedSemaphore(reserved_connections) if reserved_connections else None
        self._reserved_timeout_s = reserved_timeout_s
        self._peer_of = peer_of
        self._per_peer = reserved_per_peer
        self._peer_room = reserved_connections - reserved_local  # what all peers together may hold
        self._reserved_counts = (reserved_connections, reserved_local, reserved_per_peer)
        self._reserved_names = tuple(reserved_names)
        self._peer_held: dict[str, int] = {}
        self._idle_timeout_s = idle_timeout_s
        self._first_request_timeout_s = first_request_timeout_s
        self._reading_frame_bytes = reading_frame_bytes
        self._max_frame_bytes = max_frame_bytes
        # The reading stage: connections taken in whose first whole request is not read yet, oldest first. Only the
        # accept thread changes it; ``reading`` reads its size.
        self._stage: dict[int, _Staged] = {}
        self._next_stage_id = 0
        self._reading_max = reading_max
        self._reading_max_name = reading_max_name
        # The staged connections of each holder (the peer's pid at accept, None when it has none), oldest first.
        self._holders: dict[int | None, dict[int, _Staged]] = {}
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._cleanup_lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._lock_fd: int | None = None
        self._bound: tuple[int, int] | None = None
        self._thread: threading.Thread | None = None
        self._close_on_retire: bool | None = None
        self._workers: set[threading.Thread] = set()
        self._worker_conns: dict[threading.Thread, socket.socket] = {}
        self._conns: set[socket.socket] = set()
        self._next_conn_id = 0
        self.refused: list[str] = []
        self.accepted = 0

    @property
    def path(self) -> str:
        return self._path

    @property
    def reading(self) -> int:
        """How many connections the reading stage holds now: taken in, their first whole request not read yet."""
        return len(self._stage)

    @property
    def peer_shares(self) -> dict[str, int]:
        """The reserved slots each peer holds now (a peer holding none is not listed)."""
        with self._lock:
            return dict(self._peer_held)

    def acquire_lock(self) -> None:
        """Acquire and hold the exclusive socket lock before binding or serving."""
        acquire_server_lock(self, ensure_private_dir, _acquire_lock)

    def release_lock(self) -> None:
        """Release the exclusive socket lock if still held (idempotent)."""
        release_server_lock(self)

    def start(self) -> None:
        orphan: threading.Thread | None = None
        try:
            with self._lock:
                if self._sock is not None:
                    raise RuntimeError("server already started")
                if self._stop.is_set():
                    raise RuntimeError("server already closed")
                ensure_private_dir(self.directory)
                dir_fd = _open_private_dir(self.directory)
                prelocked = self._lock_fd is not None
                lock_fd = self._lock_fd
                sock = selector = None
                bound = started = False
                try:
                    if lock_fd is None:
                        lock_fd = _acquire_lock(self._path + ".lock")
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    _clear_stale_socket(self._path, dir_fd=dir_fd)
                    # The 0700 directory keeps other uids out of bind-to-chmod; chmod avoids process-wide umask races.
                    sock.bind(self._path)
                    bound = True
                    try:
                        st = os.lstat(self._name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        bound = False
                        raise InsecureSocketPath(f"{self._path} changed under us after bind") from None
                    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != self._uid:
                        raise InsecureSocketPath(f"{self._path} changed under us after bind")
                    os.chmod(self._name, 0o600, dir_fd=dir_fd)
                    st = os.lstat(self._name, dir_fd=dir_fd)
                    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != self._uid:
                        raise InsecureSocketPath(f"{self._path} changed under us after bind")
                    sock.listen(self._listen_backlog)
                    sock.setblocking(False)
                    selector = selectors.DefaultSelector()
                    selector.register(sock, selectors.EVENT_READ, None)
                    closed_dir, dir_fd = dir_fd, -1
                    os.close(closed_dir)
                    self._sock, self._lock_fd, self._bound = sock, lock_fd, (st.st_dev, st.st_ino)
                    self._thread = threading.Thread(
                        target=self._accept_loop,
                        args=(selector,),
                        name="control-transport-accept",
                        daemon=True,
                    )
                    self._thread.start()
                    started = True
                except BaseException:
                    if not started:
                        self._stop.set()
                        orphan = self._thread if self._thread and self._thread.is_alive() else None
                        self._sock = self._bound = self._thread = None
                        self._lock_fd = lock_fd if prelocked else None
                        rollback_server_start(
                            sock, selector, self._name, self._path, dir_fd, bound, lock_fd, prelocked
                        )
                    raise
                finally:
                    if dir_fd >= 0:
                        os.close(dir_fd)
        finally:
            if orphan is not None:
                with contextlib.suppress(RuntimeError):
                    orphan.join(timeout=1.0)

    def close(self, *, release_lock: bool = True) -> None:
        close_server(self, release_lock=release_lock)

    def __enter__(self) -> UnixControlServer:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _refuse(self, reason: str) -> None:
        with self._lock:
            self.refused.append(reason)

    def _accept_loop(self, selector: selectors.BaseSelector | None = None) -> None:
        """Stage first requests, polling at most until the oldest staged connection's deadline."""
        sock = self._sock
        try:
            if sock is None or self._stop.is_set():
                return
            if selector is None:
                selector = selectors.DefaultSelector()
                selector.register(sock, selectors.EVENT_READ, None)
            while not self._stop.is_set():
                wait = _ACCEPT_POLL_S
                if self._stage:
                    oldest = next(iter(self._stage.values()))
                    wait = max(0.0, min(wait, oldest.deadline - time.monotonic()))
                try:
                    ready = selector.select(wait)
                except (OSError, ValueError):
                    if self._stop.is_set():
                        return
                    continue
                for key, _ in ready:
                    try:
                        if key.data is None:
                            self._accept_one(sock, selector)
                        elif key.data.stage_id in self._stage:
                            self._read_staged(key.data, selector)
                    except MemoryError:
                        self._refuse("worker_start_failed")
                self._expire(selector)
        finally:
            if selector is not None:
                for staged in list(self._stage.values()):
                    self._unstage(staged, selector)
                    _close_quietly(staged.conn)
                selector.close()
            retire_server_thread(self)

    def _accept_one(self, sock: socket.socket, selector: selectors.BaseSelector) -> None:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        try:
            cred = check_peer(conn, self._peer_cred, self._uid)
        except PeerRefused as exc:
            self._refuse(str(exc))
            conn.close()
            return
        if self._admit is not None and not self._admitted(cred):
            # Before any slot: a peer the layer above refuses can never hold one.
            self._refuse("not_admitted")
            _send_nowait(conn, NOT_ADMITTED_FRAME)
            conn.close()
            return
        try:
            conn.setblocking(False)
        except OSError:
            conn.close()
            return
        self._next_stage_id += 1
        staged = _Staged(self._next_stage_id, conn, cred, time.monotonic() + self._first_request_timeout_s)
        with self._lock:
            self.accepted += 1
        self._stage[staged.stage_id] = staged
        self._holders.setdefault(staged.holder, {})[staged.stage_id] = staged
        # One read at once: a request written whole before the accept is whole now, and leaves the stage here.
        if self._read_staged(staged, selector) and staged.stage_id in self._stage:
            try:
                selector.register(conn, selectors.EVENT_READ, staged)
                staged.registered = True
            except (OSError, ValueError):
                self._unstage(staged, selector)
                _close_quietly(conn)
        while len(self._stage) > self._reading_max:
            self._make_room(selector)
