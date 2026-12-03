"""Linux-first AF_UNIX control transport (CSL-719; D02, D50, CX-026).

The server listens only on a filesystem Unix socket inside an owner-only (0700) directory,
chmods the socket to 0600, and checks the peer's uid on every accepted connection before
reading a byte. A refused peer gets no frame back: there is no pre-auth face (CX-026). An
authenticated peer over the connection cap gets a typed ``busy`` frame instead. The uid
check is authentication only: the handler gets the peer's credentials and grants scopes.
The layer above may also pass ``admit``, asked at accept before a slot is taken: a peer it
refuses gets one typed frame and is closed, so it can never hold a slot. And it may name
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

import errno
import ipaddress
import math
import numbers
import os
import re
import socket
import stat
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows has no fcntl; it is the F40 stub path
    fcntl = None  # type: ignore[assignment]

from .errors import (FrameError, InsecureSocketPath, PeerNotAdmitted, PeerRefused, PlatformNotSupported,
                     RemoteBindRefused, TransportBusy)
from .framing import HEADER, MAX_FRAME_BYTES, decode_body, encode_frame, read_frame, write_frame
from .handlers import Connection, Handler, Message
from .peercred import PeerCred, get_peer_cred

PeerCredGetter = Callable[[socket.socket], PeerCred]

DEFAULT_SOCKET_NAME = "control.sock"
MAX_CONNECTIONS = 16
# Whole-frame deadline: each request must arrive complete within this long of the server
# being ready for it (connect or previous reply), however the bytes are spaced.
IDLE_TIMEOUT_S = 30.0
# Sent, without reading anything, to an authenticated peer over the connection cap, so a
# client can tell "not delivered, server busy" from a refusal or a crash.
BUSY_FRAME = encode_frame(
    {"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False, "retryable": True}}
)
# Sent, without reading anything, to an authenticated peer the admission check refused.
NOT_ADMITTED_FRAME = encode_frame(
    {"ok": False, "error": {"code": "scope_refused", "layer": "transport", "delivered": False, "retryable": False}}
)
# A connection on a reserved slot must send its one priority request within this long.
RESERVED_TIMEOUT_S = 2.0
# The names of the three counts of the reserved slots: the server's refusal of its own arguments always uses these.
# The busy words of a reserved slot use the names the layer above passes, those a person changes (the daemon: its
# settings rows).
RESERVED_NAMES = ("reserved_connections", "reserved_local", "reserved_per_peer")
# What a priority request is counted under when ``peer_of`` cannot name its peer: a peer, never this machine.
UNNAMED_PEER = "(unreadable)"
# The reasons of the busy frame a reserved connection sends when the peer's share is in use, or when no reserved
# slot is open to a peer at all (the per peer count is 0, or the local count is the total); the client reads them.
SHARE_REASONS = ("peer_share_in_use", "peer_shares_in_use", "no_peer_share")
_ACCEPT_POLL_S = 0.1
# Floor of the one shutdown deadline shared by the accept thread and every handler. The deadline
# is also at least idle_timeout_s + 1, the per-handler drain already used for the daemon's default
# of 30 s, so that drain is never shortened. One clock for the whole shutdown, not a fresh wait
# per thread: many wedged handlers cannot stack this bound.
SHUTDOWN_DRAIN_BOUND_S = 15.0
# Linux sun_path is 108 bytes including the trailing NUL.
_MAX_SUN_PATH = 107
_URL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_HOST_PORT = re.compile(r"^\[?[^/\\]*\]?:\d+$")


class TransportServer(Protocol):
    """What a control API (for example #327's) needs from a server transport."""

    @property
    def path(self) -> str: ...

    def start(self) -> None: ...

    def close(self) -> None: ...


class TransportClient(Protocol):
    """What a control CLI needs from a client transport: one request, one response."""

    def request(self, message: Message) -> Message: ...

    def close(self) -> None: ...


def refuse_remote_bind(address: object) -> str:
    """Return ``address`` as an absolute socket path, or raise a typed refusal.

    Tuples, ints, URLs and ``host:port`` strings are network addresses and raise
    ``RemoteBindRefused``. Abstract-namespace names (leading NUL) have no filesystem
    permissions and relative paths depend on the cwd; both raise ``InsecureSocketPath``.
    """
    if isinstance(address, (tuple, list, int)) or isinstance(address, bool):
        raise RemoteBindRefused(f"remote_bind_refused: {address!r} is not an AF_UNIX path")
    if isinstance(address, os.PathLike):
        address = os.fspath(address)
    if isinstance(address, bytes):
        try:
            address = address.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InsecureSocketPath("socket path is not UTF-8") from exc
    if not isinstance(address, str):
        raise RemoteBindRefused(f"remote_bind_refused: {type(address).__name__} is not an AF_UNIX path")
    if _URL_SCHEME.match(address) and not address.startswith("unix://"):
        raise RemoteBindRefused(f"remote_bind_refused: {address!r}")
    if address.startswith("unix://"):
        address = address[len("unix://"):]
    if _HOST_PORT.match(address) or _is_host(address):
        raise RemoteBindRefused(f"remote_bind_refused: {address!r}")
    if not address or address.startswith("\0"):
        raise InsecureSocketPath("abstract or empty socket names are refused; use a 0700 directory")
    if "\0" in address:
        raise InsecureSocketPath("socket path contains a NUL byte")
    if not os.path.isabs(address):
        raise InsecureSocketPath("socket path must be absolute")
    if len(os.fsencode(address)) > _MAX_SUN_PATH:
        raise InsecureSocketPath("socket path is longer than sun_path allows")
    return address


def require_unix_transport() -> None:
    """Refuse where AF_UNIX, ``os.geteuid`` or ``flock`` is missing (Windows), instead of ``AttributeError``.

    Without them the owner checks cannot run, so nothing is bound or connected. Called after the
    address checks, so a network address still gets ``RemoteBindRefused``.
    """
    if os.name == "nt" or fcntl is None or not hasattr(os, "geteuid") or not hasattr(socket, "AF_UNIX"):
        raise PlatformNotSupported(
            "platform_unsupported: the AF_UNIX control transport needs POSIX (AF_UNIX, geteuid, flock); "
            "Windows is the F40 follow-on"
        )


def _is_host(address: str) -> bool:
    if address in ("localhost", "*"):
        return True
    try:
        ipaddress.ip_address(address.strip("[]"))
    except ValueError:
        return False
    return True


def ensure_private_dir(directory: str) -> None:
    """Create ``directory`` as 0700, or check an existing one is ours, real and 0700.

    An existing directory that is a symlink, belongs to another uid, or grants any group or
    other bit is refused, not repaired: the caller picked the wrong place.
    """
    require_unix_transport()
    try:
        os.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(directory)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise InsecureSocketPath(f"{directory} is not a real directory")
    if st.st_uid != os.geteuid():
        raise InsecureSocketPath(f"{directory} is owned by uid {st.st_uid}")
    if st.st_mode & 0o077:
        raise InsecureSocketPath(f"{directory} has mode {stat.S_IMODE(st.st_mode):04o}, want 0700")


def _acquire_lock(path: str) -> int:
    """Take an exclusive ``flock`` on ``path`` (a regular file of ours) and return its fd.

    Held for the server's lifetime, it serialises the stale-socket probe, unlink and bind:
    without it two servers starting on one stale socket can both bind, and the loser keeps
    listening on an unlinked inode nobody can reach. The lock file is never unlinked, so a
    later server always locks the same inode.
    """
    if fcntl is None:  # pragma: no cover - POSIX only
        raise InsecureSocketPath("no flock on this platform")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise InsecureSocketPath(f"{path} cannot be opened as our lock file: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise InsecureSocketPath(f"{path} exists and is not our lock file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise InsecureSocketPath(f"{path} is held: another server is starting or live") from exc
    except BaseException:
        os.close(fd)
        raise
    return fd


def _clear_stale_socket(path: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.geteuid():
        raise InsecureSocketPath(f"{path} exists and is not our socket")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(1.0)
        probe.connect(path)
    except OSError as exc:
        if exc.errno not in (errno.ECONNREFUSED, errno.ENOENT):
            raise
        os.unlink(path)
        return
    finally:
        probe.close()
    raise InsecureSocketPath(f"{path} is live: another server is listening")


def check_peer(sock: socket.socket, getter: PeerCredGetter, expected_uid: int) -> PeerCred:
    """Fail closed: unreadable credentials and a foreign uid both raise ``PeerRefused``."""
    try:
        cred = getter(sock)
    except Exception as exc:  # any getter failure is a refusal, never a dead accept loop
        raise PeerRefused(f"peer credentials unreadable: {exc}") from exc
    if not isinstance(cred, PeerCred) or type(cred.uid) is not int:
        raise PeerRefused("peer credentials malformed")
    if cred.uid != expected_uid:
        raise PeerRefused(f"peer uid {cred.uid} is not {expected_uid}")
    return cred


def _seconds(name: str, value: object) -> float:
    """``value`` as float seconds, if it is a finite, positive real number (an int, a float or another
    ``numbers.Real``, never a bool); else ``ValueError``. Zero, a negative or NaN served nothing, and NaN killed
    a worker in ``settimeout`` (the reads of #407 by DeepSeek: round 2 F3, round 3 N3 and N4)."""

    message = f"{name} must be a finite, positive real number of seconds (an int or a float, not a bool)"
    if isinstance(value, bool) or not isinstance(value, numbers.Real):
        raise ValueError(message)
    # Converted to a plain float ONCE, and that float is what is checked and kept: a subclass's own __float__ could
    # answer NaN after its value passed, and a tiny or huge real converts to 0.0 or overflows (round 1 of #407,
    # Codex GPT-6.1 Sol R1). Whatever that conversion raises is a ValueError (round 4: DeepSeek F2, Sol 1); an
    # interrupt is not an Exception and still propagates.
    try:
        seconds = float(value)
    except Exception:  # noqa: BLE001 - a real number that cannot be converted is not a number of seconds
        raise ValueError(message) from None
    if not math.isfinite(seconds) or not seconds > 0:
        raise ValueError(message)
    return seconds


def check_reserved_shares(total: int, local: int, per_peer: int | None) -> None:
    """Refuse arguments of the reserved slots that cannot all hold: ``local`` (kept for requests that name no peer)
    and ``per_peer`` (what one peer may hold; None: no bound of its own) are whole numbers, 0 or more, and this
    machine's share plus one peer's share fit in ``total``. A guard of the server's own arguments: the words name
    them by their own names (``RESERVED_NAMES``) with their values. Whoever builds the server answers a person
    before that (the daemon: its settings rows and the rule they hold, which hand it only counts that fit)."""

    total_name, local_name, per_peer_name = RESERVED_NAMES
    for name, value in ((local_name, local), (per_peer_name, per_peer)):
        if value is None and name == per_peer_name:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a whole number, 0 or more; found {value!r}")
    if local + (per_peer or 0) > total:
        raise ValueError(f"{local_name} ({local}) plus {per_peer_name} ({per_peer}) is more than {total_name} "
                         f"({total}); a server is not made with arguments that do not fit together")


class UnixControlServer:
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
    """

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
    ) -> None:
        directory = refuse_remote_bind(directory)
        if not name or "/" in name or name in (".", ".."):
            raise InsecureSocketPath("socket name must be a single path component")
        if max_connections < 1:
            raise ValueError("max_connections must be positive")
        if reserved_connections < 0 or (reserved_connections and priority is None):
            raise ValueError("reserved_connections needs a priority test and cannot be negative")
        check_reserved_shares(reserved_connections, reserved_local, reserved_per_peer)
        idle_timeout_s = _seconds("idle_timeout_s", idle_timeout_s)
        # Checked only when it is used: a server with no reserved slots ignores it, as before.
        if reserved_connections:
            reserved_timeout_s = _seconds("reserved_timeout_s", reserved_timeout_s)
        self.directory = directory
        self._path = refuse_remote_bind(os.path.join(directory, name))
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
        self._max_frame_bytes = max_frame_bytes
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._lock_fd: int | None = None
        self._bound: tuple[int, int] | None = None
        self._thread: threading.Thread | None = None
        self._workers: set[threading.Thread] = set()
        self._conns: set[socket.socket] = set()
        self._next_conn_id = 0
        self.refused: list[str] = []
        self.accepted = 0

    @property
    def path(self) -> str:
        return self._path

    @property
    def peer_shares(self) -> dict[str, int]:
        """The reserved slots each peer holds now (a peer holding none is not listed)."""
        with self._lock:
            return dict(self._peer_held)

    def start(self) -> None:
        with self._lock:
            if self._sock is not None:
                raise RuntimeError("server already started")
            if self._stop.is_set():
                raise RuntimeError("server already closed")
            ensure_private_dir(self.directory)
            lock_fd = _acquire_lock(self._path + ".lock")
            sock: socket.socket | None = None
            thread: threading.Thread | None = None
            bound = False
            try:
                # Everything after the lock is taken is inside this try, so a start that fails at any step gives
                # back what it took: a socket that cannot be made (EMFILE) no longer keeps the fd holding the
                # lock (sweep s7 D04), and an accept thread that cannot start no longer leaves the bound path,
                # the listener and the lock behind for a close() that then raised (s7 D05).
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                _clear_stale_socket(self._path)
                # The 0700 directory already keeps other uids out of the bind-to-chmod window;
                # chmod rather than umask because umask is process-wide and racy across threads.
                sock.bind(self._path)
                bound = True
                os.chmod(self._path, 0o600)
                st = os.lstat(self._path)
                if not stat.S_ISSOCK(st.st_mode) or st.st_uid != self._uid:
                    raise InsecureSocketPath(f"{self._path} changed under us after bind")
                sock.listen(socket.SOMAXCONN)
                sock.settimeout(_ACCEPT_POLL_S)
                self._sock = sock
                self._lock_fd = lock_fd
                self._bound = (st.st_dev, st.st_ino)
                thread = threading.Thread(target=self._accept_loop, name="control-transport-accept", daemon=True)
                self._thread = thread
                thread.start()
            except BaseException:
                if thread is not None and thread.ident is not None:
                    # Only an interrupt raised after the thread began can land here. Stop the loop
                    # before clearing the listener it reads, or its first line sees None.
                    self._stop.set()
                self._sock = None
                self._lock_fd = None
                self._bound = None
                self._thread = None
                if sock is not None:
                    sock.close()
                if bound:
                    try:
                        os.unlink(self._path)
                    except FileNotFoundError:
                        pass
                os.close(lock_fd)
                raise

    def close(self) -> None:
        """Stop accepting, wait for handlers that have begun, then give up the path and the lock.

        One deadline covers the accept thread and every started connection worker. Its length is the
        longer of ``SHUTDOWN_DRAIN_BOUND_S`` and ``idle_timeout_s + 1`` (the per-handler drain the
        daemon already had; 31 s at the default idle timeout). A handler still running inside that
        deadline keeps this call from giving up the path and the lock (sweep s7 D06: a short timed
        join returned, and the next owner took the lock, while a handler could still write). Each
        open connection is shut first, so a worker waiting for its peer ends at once. After the
        deadline, this call returns and gives up the path and the lock even if a handler has not
        returned, so two handlers each waiting on the other both return. The worst case is that one
        deadline, not one fresh wait per thread. Whether an incomplete drain should be reported is
        not decided here. A call from one of this server's own threads does not wait for that thread.
        """
        deadline = time.monotonic() + max(SHUTDOWN_DRAIN_BOUND_S, self._idle_timeout_s + 1.0)
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.ident is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._lock:
            workers = list(self._workers)
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for worker in workers:
            # A worker the accept loop has added but not yet started cannot be joined (nor can this thread, if a
            # handler shuts the server down): joining raised, and the listener and its lock were never released
            # (the round-2 read of #407 by DeepSeek, F2; the same on master). Its connection was shut above.
            if worker.ident is None or worker is threading.current_thread():
                continue
            worker.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._lock:
            sock, self._sock = self._sock, None
            lock_fd, self._lock_fd = self._lock_fd, None
            bound, self._bound = self._bound, None
        if sock is not None:
            sock.close()
            # Unlink only the inode we bound: if an operator removed our socket and a
            # successor bound the path, closing us must not take its socket away.
            try:
                st = os.lstat(self._path)
            except FileNotFoundError:
                st = None
            if st is not None and bound == (st.st_dev, st.st_ino):
                try:
                    os.unlink(self._path)
                except FileNotFoundError:
                    pass
        if lock_fd is not None:
            os.close(lock_fd)

    def __enter__(self) -> UnixControlServer:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _refuse(self, reason: str) -> None:
        with self._lock:
            self.refused.append(reason)

    def _accept_loop(self) -> None:
        sock = self._sock
        # Rollback can clear the listener before this thread runs. Returning is the stop; an
        # assertion here kills the thread, and under -O the next use of None would too.
        if sock is None:
            return
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                # The listener this loop captured may already have been dropped. An interrupt during
                # Thread.start can clear it before ident is visible; retrying on that socket spins.
                if self._stop.is_set() or self._sock is not sock:
                    return
                continue
            try:
                cred = check_peer(conn, self._peer_cred, self._uid)
            except PeerRefused as exc:
                self._refuse(str(exc))
                conn.close()
                continue
            if self._admit is not None and not self._admitted(cred):
                # Before any slot: a peer the layer above refuses can never hold one.
                self._refuse("not_admitted")
                _send_nowait(conn, NOT_ADMITTED_FRAME)
                conn.close()
                continue
            slots = self._slots
            if not slots.acquire(blocking=False):
                slots = self._reserved
                if slots is None or not slots.acquire(blocking=False):
                    # The peer is authenticated, so it gets a typed answer instead of a silent
                    # close it could not tell from a foreign-uid refusal.
                    self._refuse("max_connections")
                    _send_nowait(conn, BUSY_FRAME)
                    conn.close()
                    continue
            with self._lock:
                self._next_conn_id += 1
                connection = Connection(conn_id=self._next_conn_id, peer=cred)
            worker = threading.Thread(
                target=self._serve, args=(conn, connection, slots), name="control-transport-conn", daemon=True
            )
            with self._lock:
                self.accepted += 1
                self._workers.add(worker)
                self._conns.add(conn)
            try:
                worker.start()
            except RuntimeError:  # thread limit: drop this connection, keep accepting
                self._refuse("worker_start_failed")
                with self._lock:
                    self._workers.discard(worker)
                    self._conns.discard(conn)
                conn.close()
                slots.release()

    def _admitted(self, cred: PeerCred) -> bool:
        try:
            return self._admit(cred) is True  # type: ignore[misc]
        except Exception:  # an admission check that fails refuses; it never stops the accept loop
            return False

    def _serve(self, conn: socket.socket, connection: Connection, slots: threading.BoundedSemaphore) -> None:
        reserved = slots is not self._slots
        share = None  # the peer whose share this connection holds, once it holds one
        try:
            while not self._stop.is_set():
                deadline = time.monotonic() + (self._reserved_timeout_s if reserved else self._idle_timeout_s)
                try:
                    request = read_frame(conn, max_bytes=self._max_frame_bytes, deadline=deadline)
                except FrameError as exc:
                    _send_quietly(conn, {"ok": False, "error": {"code": "bad_frame", "detail": str(exc)}})
                    return
                except OSError:
                    return
                if request is None:
                    return
                if reserved and not self._is_priority(request):
                    # No handler saw it: the same "not delivered, busy" a peer over the cap gets.
                    self._refuse("max_connections")
                    _send_nowait(conn, BUSY_FRAME)
                    return
                if reserved:
                    peer = self._peer(request)
                    if peer is not None:
                        refusal = self._take_share(peer)
                        if refusal is not None:
                            # No handler saw it, as for a request over the cap; the frame says whose share is in use.
                            self._refuse(refusal["error"]["reason"])
                            _send_nowait(conn, encode_frame(refusal))
                            return
                        share = peer
                try:
                    response = self._handler(request, connection)
                    if not isinstance(response, dict):
                        raise TypeError("handler returned a non-object")
                except Exception:
                    response = {"ok": False, "error": {"code": "internal_error"}}
                response = _handler_reply(response)
                echo = {"id": request["id"]} if "id" in request else {}
                if echo and "id" not in response:
                    response = {**response, **echo}
                try:
                    conn.settimeout(self._idle_timeout_s)  # sendall's timeout bounds the whole write
                    write_frame(conn, response, max_bytes=self._max_frame_bytes)
                except FrameError:
                    # The request's id stays on the refusal, so the client reads it as this request's answer.
                    _send_quietly(conn, {"ok": False, "error": {"code": "response_too_large"}, **echo})
                    return
                except (TypeError, ValueError):
                    # A handler reply that is not JSON (a non-finite number, an object) must not kill the
                    # worker after the handler acted: the client gets a typed answer, not a silent close.
                    _send_quietly(conn, {"ok": False, "error": {"code": "internal_error"}, **echo})
                    return
                except OSError:
                    return
                if reserved:
                    return  # one priority request per reserved connection
        finally:
            # The slot is freed before the connection is closed, so a client that has seen the close finds it
            # free: a Stop sent right after it is served, not refused busy. The worker and its socket stay in
            # the server's sets until the socket is disposed of, so a server shutting down meanwhile still finds,
            # shuts and joins them (the round-1 reads of #407: Astra R2, Sol R1). A release that fails is recorded
            # (``conn_close_failed``) and the descriptor it left open, if any, is released directly, so no socket
            # stays open untracked; then the worker leaves the sets (round 2, DeepSeek F4; round 3, N2). The slots
            # bound the handlers that run; a worker that has freed its slot and not yet disposed of its socket is
            # not counted, so for a moment there can be several such tails. A peer's share is given back first.
            if share is not None:
                self._give_share(share)
            slots.release()
            try:
                conn.close()
            except OSError:
                self._refuse("conn_close_failed")
                try:
                    fd = conn.detach()   # -1 once the descriptor is already gone
                    if fd >= 0:
                        os.close(fd)
                except OSError:
                    pass
            finally:
                with self._lock:
                    self._workers.discard(threading.current_thread())
                    self._conns.discard(conn)


    def _peer(self, request: Message) -> str | None:
        """The peer a priority request is counted under, None for this machine. A ``peer_of`` that fails or
        answers something that is not a text counts the request under ``UNNAMED_PEER``: never as this machine's."""
        if self._peer_of is None:
            return None
        try:
            peer = self._peer_of(request)
        except Exception:  # noqa: BLE001 - a peer that cannot be named is still a peer
            return UNNAMED_PEER
        if peer is None:
            return None
        return peer if isinstance(peer, str) else UNNAMED_PEER

    def _take_share(self, peer: str) -> Message | None:
        """Count one reserved slot under ``peer``, or return the busy frame that says why it cannot hold one."""
        total, local, per_peer = self._reserved_counts
        total_name, local_name, per_peer_name = self._reserved_names
        with self._lock:
            held = self._peer_held.get(peer, 0)
            if (per_peer is not None and per_peer <= 0) or self._peer_room <= 0:
                # No reserved slot is open to any peer. The request is still served on an ordinary slot once one is
                # free, so sending it again can help (the frame says retryable); the counts open reserved slots.
                reason, limit, setting = SHARE_REASONS[2], 0, per_peer_name
                raised = ([f"{total_name} above {local_name}"] if self._peer_room <= 0 else []) + (
                    [f"{per_peer_name} to 1 or more"] if per_peer is not None and per_peer <= 0 else [])
                words = (f"busy: no connection kept for Stop is open to a paired key ({per_peer_name} = "
                         f"{per_peer}, {local_name} = {local}, {total_name} = {total}); this Stop of paired key "
                         f"{peer} was not delivered; it is served on an ordinary connection as soon as one is free, "
                         f"so sending it again can help; a Stop from this machine is not affected; so that a paired "
                         f"key's Stop gets a connection kept for Stop, raise {' and '.join(raised)}")
            elif per_peer is not None and held >= per_peer:
                reason, limit, setting = SHARE_REASONS[0], per_peer, per_peer_name
                words = (f"busy: paired key {peer} already holds its share of the connections kept for Stop "
                         f"({per_peer_name} = {per_peer}); request not delivered; send it again once that key's "
                         f"earlier Stop is answered, or raise {per_peer_name}; a Stop from this machine is not "
                         f"affected")
            elif sum(self._peer_held.values()) >= self._peer_room:
                reason, limit, setting = SHARE_REASONS[1], self._peer_room, local_name
                words = (f"busy: paired keys hold every connection kept for Stop that is not kept for this machine "
                         f"({total_name} = {total} less {local_name} = {local}); request of paired key {peer} not "
                         f"delivered; send it again once an earlier Stop is answered; a Stop from this machine is "
                         f"not affected")
            else:
                self._peer_held[peer] = held + 1
                return None
        return {"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False, "retryable": True,
                                       "reason": reason, "peer": peer, "held": held, "limit": limit,
                                       "setting": setting, "detail": words}}

    def _give_share(self, peer: str) -> None:
        with self._lock:
            held = self._peer_held.get(peer, 0) - 1
            if held > 0:
                self._peer_held[peer] = held
            else:
                self._peer_held.pop(peer, None)

    def _is_priority(self, request: Message) -> bool:
        try:
            return self._priority(request) is True  # type: ignore[misc]
        except Exception:
            return False


def _send_nowait(conn: socket.socket, frame: bytes) -> None:
    """Best effort, never blocking the caller: a transport frame fits any socket buffer."""
    try:
        conn.setblocking(False)
        conn.send(frame)
    except OSError:
        pass


# The transport-layer frames: what the accept loop sends a peer over the cap, and a peer it did not admit.
_BUSY_MESSAGE = decode_body(BUSY_FRAME[HEADER.size:])
_NOT_ADMITTED_MESSAGE = decode_body(NOT_ADMITTED_FRAME[HEADER.size:])


def _handler_reply(response: Message) -> Message:
    """A handler reply may not speak for the transport layer.

    ``layer: "transport"`` is reserved for the accept-path busy and not-admitted frames, which the
    client reads as "not delivered". A handler that saw the request and answered with that layer
    (a Stop that ran, then said busy) would make the client report not delivered and
    invite a duplicate retry. Such an error is rewritten to ``layer: "handler"`` and
    ``delivered: True``; the code is kept.
    """
    error = response.get("error")
    if isinstance(error, dict) and error.get("layer") == "transport":
        return {**response, "error": {**error, "layer": "handler", "delivered": True}}
    return response


def _is_busy(response: Message) -> bool:
    # Only the exact accept-path busy frame counts; handler replies can never match it
    # because ``_serve`` rewrites any handler error that claims the transport layer.
    return response == _BUSY_MESSAGE


def _send_quietly(conn: socket.socket, message: Message) -> None:
    """Best effort, and it never raises: a refusal that cannot be written must not be what ends the worker
    (the read of #385 by DeepSeek V4.1 Flash, F1)."""
    try:
        write_frame(conn, message)
    except (OSError, FrameError, TypeError, ValueError):
        pass


class UnixControlClient:
    """Connects to a ``UnixControlServer`` and checks the server's uid is ours too.

    The mutual check stops a client from talking to a socket another uid planted.
    """

    def __init__(
        self,
        path: object,
        *,
        timeout_s: float = 5.0,
        peer_cred: PeerCredGetter = get_peer_cred,
        max_frame_bytes: int = MAX_FRAME_BYTES,
    ) -> None:
        self.path = refuse_remote_bind(path)
        require_unix_transport()
        self._timeout_s = timeout_s
        self._max_frame_bytes = max_frame_bytes
        self._lock = threading.Lock()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout_s)
            sock.connect(self.path)
            check_peer(sock, peer_cred, os.geteuid())
        except BaseException:
            sock.close()
            raise
        self._sock: socket.socket | None = sock

    def request(self, message: Message) -> Message:
        """Send one frame and return its reply; any failure closes the client for good.

        A timeout or partial read leaves the stream mid-frame, so the next read would hand
        back an earlier request's late reply (a Stop's answer as a ping's). The socket is
        closed instead, and a reply whose ``id`` differs from the request's is refused.
        ``timeout_s`` bounds the whole reply, not each ``recv``. A server at its connection
        cap raises ``TransportBusy``, and one that did not admit this peer ``PeerNotAdmitted``:
        the request was not delivered.
        """
        with self._lock:
            sock = self._sock
            if sock is None:
                raise ConnectionError("client closed")
            try:
                deadline = time.monotonic() + self._timeout_s
                sock.settimeout(self._timeout_s)
                try:
                    write_frame(sock, message, max_bytes=self._max_frame_bytes)
                except OSError:
                    # The server may have answered and hung up before our write landed.
                    refusal = _pending_refusal(sock)
                    if refusal is not None:
                        raise refusal from None
                    raise
                response = read_frame(sock, max_bytes=self._max_frame_bytes, deadline=deadline)
                if response is None:
                    raise ConnectionError("server closed the connection")
                refusal = _transport_refusal(response)
                if refusal is not None:
                    raise refusal
                if "id" in message and response.get("id") != message["id"]:
                    raise FrameError("reply_id_mismatch")
            except BaseException:
                self._sock = None
                sock.close()
                raise
        return response

    def close(self) -> None:
        with self._lock:
            sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()

    def __enter__(self) -> UnixControlClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _transport_refusal(response: Message) -> TransportBusy | PeerNotAdmitted | None:
    if _is_busy(response):
        return TransportBusy("busy: server at its connection cap; request not delivered")
    share = _share_refusal(response)
    if share is not None:
        return TransportBusy(share)
    if response == _NOT_ADMITTED_MESSAGE:
        return PeerNotAdmitted("scope_refused: the server did not admit this peer; request not delivered")
    return None


def _share_refusal(response: Message) -> str | None:
    """The words of the busy frame a reserved connection sends when a peer's share is in use, else None. Only the
    transport sends it: a handler's reply that claims the transport layer is rewritten (``_handler_reply``)."""
    error = response.get("error")
    if (set(response) == {"ok", "error"} and response.get("ok") is False and isinstance(error, dict)
            and error.get("code") == "busy" and error.get("layer") == "transport" and error.get("delivered") is False
            and error.get("reason") in SHARE_REASONS and isinstance(error.get("detail"), str)):
        return error["detail"]
    return None


def _pending_refusal(sock: socket.socket) -> TransportBusy | PeerNotAdmitted | None:
    try:
        reply = read_frame(sock, deadline=time.monotonic() + 0.5)
    except (OSError, FrameError):
        return None
    return _transport_refusal(reply) if reply is not None else None
