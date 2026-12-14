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

import errno
import ipaddress
import math
import numbers
import os
import re
import selectors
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
from .framing import HEADER, MAX_FRAME_BYTES, _recv_exact, decode_body, encode_frame, read_frame, write_frame
from .handlers import Connection, Handler, Message
from .peercred import PeerCred, get_peer_cred

PeerCredGetter = Callable[[socket.socket], PeerCred]

DEFAULT_SOCKET_NAME = "control.sock"
MAX_CONNECTIONS = 16
# Whole-frame deadline: each request must arrive complete within this long of the server
# being ready for it (connect or previous reply), however the bytes are spaced. The daemon passes its
# settings rows instead (daemon.control_idle_ms between requests, daemon.stop_reserved_silent_ms for the first).
IDLE_TIMEOUT_S = 30.0
# The largest first request the reading stage reads itself; one announced larger is read on an ordinary slot, as
# before. The daemon passes its row daemon.control_reading_frame_bytes.
READING_FRAME_BYTES = 65536
# How many connections the reading stage holds at once; the daemon passes its row daemon.control_reading_max.
READING_MAX = 512
# How many connections may wait in the socket's listen queue to be taken in; the system caps it at its own limit
# (net.core.somaxconn on Linux). The daemon passes its row daemon.control_listen_backlog.
LISTEN_BACKLOG = 4096
# The reason of the busy frame the reading stage sends a connection it lets go to make room; the client reads it.
READING_REASONS = ("reading_full",)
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
        raise RemoteBindRefused(f"remote_bind_refused: a {type(address).__name__} is a network address, not an "
                                "AF_UNIX path; give the control socket's absolute path")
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
        raise RemoteBindRefused(_network_address(_shown(address)))
    if address.startswith("unix://"):
        address = address[len("unix://"):]
    if _HOST_PORT.match(address) or _is_host(address):
        # A bare IPv6 literal is framed in brackets first, so its host is shown and its zone id is not.
        shown = _shown("//[" + address + "]" if _is_bare_ipv6(address) else "//" + address)
        raise RemoteBindRefused(_network_address(shown))
    if not address or address.startswith("\0"):
        raise InsecureSocketPath("abstract or empty socket names are refused; use a 0700 directory")
    if "\0" in address:
        raise InsecureSocketPath("socket path contains a NUL byte")
    if not os.path.isabs(address):
        raise InsecureSocketPath("socket path must be absolute")
    if len(os.fsencode(address)) > _MAX_SUN_PATH:
        raise InsecureSocketPath("socket path is longer than sun_path allows")
    return address


def __getattr__(name: str) -> Any:
    # ``shown_address`` is imported the first time it is needed or asked for: only a refusal puts an address into
    # words, so a socket path that is taken never imports it (nor urllib.parse with it). Once imported it is an
    # attribute of this module as before, and ``_shown`` reads it from there, so a stand-in set there is used.
    if name == "shown_address":
        from ..shown_address import shown_address

        globals()["shown_address"] = shown_address
        return shown_address
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _shown(address: str) -> str:
    show = globals().get("shown_address") or __getattr__("shown_address")
    return show(address)


def _network_address(shown: str) -> str:
    # ``shown`` comes from shown_address: an address given here is never put into words as it was written.
    return (f"remote_bind_refused: {shown} is a network address, given where the control socket's absolute "
            "AF_UNIX path belongs; remote control reaches the socket over an SSH stdio relay")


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


def _is_bare_ipv6(address: str) -> bool:
    """True for an IPv6 literal given without brackets (``::1``, ``fe80::1%zone``)."""
    if not address.startswith("[") and ":" in address:
        try:
            return isinstance(ipaddress.ip_address(address), ipaddress.IPv6Address)
        except ValueError:
            return False
    return False


def ensure_private_dir(directory: str) -> None:
    """Create ``directory`` as 0700, or check an existing one is ours, real and 0700.

    An existing directory that is a symlink, belongs to another uid, or grants any group or
    other bit is refused, not repaired: the caller picked the wrong place.
    """
    require_unix_transport()
    _check_socket_ancestors(directory)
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


def _check_socket_ancestors(directory: str) -> None:
    """Refuse a socket folder whose parents another user could change: each folder above it, from ``/``, is
    root's or ours and, where group or others may write it, sticky; a link on the way is root's or ours and is
    followed (at most 40), with ``..`` stepped after symlinks as the kernel does. The rule
    ``plugin_security.stores`` holds a store's folders to."""
    trusted = (0, os.geteuid())
    raw = directory if directory.startswith("/") else os.path.join(os.getcwd(), directory)
    raw = raw.rstrip("/") or "/"
    names = [name for name in os.path.dirname(raw).split("/") if name]
    current, links = "/", 0
    _trusted_parent("/", os.lstat("/"), trusted)
    while names:
        # ``current`` holds no link, so ``current/..`` and ``current/.`` name what the kernel reaches there.
        part = names.pop(0)
        candidate = os.path.join(current, part)
        try:
            info = os.lstat(candidate)
        except OSError as exc:
            raise InsecureSocketPath(f"{candidate} cannot be checked: {type(exc).__name__}") from None
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid not in trusted:
                raise InsecureSocketPath(f"{candidate} is a link another user owns")
            links += 1
            if links > 40:
                raise InsecureSocketPath(f"more than 40 links above {directory}")
            try:
                target = os.readlink(candidate)
            except OSError as exc:
                raise InsecureSocketPath(f"{candidate} cannot be read: {type(exc).__name__}") from None
            if target.startswith("/"):
                current = "/"
            names[:0] = [item for item in target.split("/") if item]
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise InsecureSocketPath(f"{candidate} is not a directory")
        _trusted_parent(candidate, info, trusted)
        if part == "..":
            current = os.path.dirname(current)
        elif part != ".":
            current = candidate


def _trusted_parent(path: str, info: os.stat_result, trusted: tuple) -> None:
    if info.st_uid not in trusted:
        raise InsecureSocketPath(f"{path} is owned by uid {info.st_uid}")
    if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
        raise InsecureSocketPath(f"{path} can be written by group or others and is not sticky")


def _open_private_dir(directory: str) -> int:
    """The checked socket folder, held open: what bind, chmod and unlink below act in."""
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
    except OSError as exc:
        raise InsecureSocketPath(f"{directory} cannot be held open: {type(exc).__name__}") from None
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        os.close(fd)
        raise InsecureSocketPath(f"{directory} changed after it was checked")
    return fd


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


def _clear_stale_socket(path: str, *, dir_fd: int | None = None) -> None:
    """Remove a stale socket of ours at ``path``: through the held folder ``dir_fd`` when given, and only while it
    is still the inode that was probed."""
    name = os.path.basename(path) if dir_fd is not None else path
    try:
        st = os.lstat(name, dir_fd=dir_fd)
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
        try:
            now = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            return
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            raise InsecureSocketPath(f"{path} changed while it was probed")
        os.unlink(name, dir_fd=dir_fd)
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
        if max_connections < 1:
            raise ValueError("max_connections must be positive")
        if reserved_connections < 0 or (reserved_connections and priority is None):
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
    def reading(self) -> int:
        """How many connections the reading stage holds now: taken in, their first whole request not read yet."""
        return len(self._stage)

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
            dir_fd = _open_private_dir(self.directory)
            try:
                lock_fd = _acquire_lock(self._path + ".lock")
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                bound = False
                try:
                    _clear_stale_socket(self._path, dir_fd=dir_fd)
                    # The 0700 directory already keeps other uids out of the bind-to-chmod window;
                    # chmod rather than umask because umask is process-wide and racy across threads.
                    sock.bind(self._path)
                    bound = True
                    try:  # the bind landed in the held folder, or nothing here acts on what it made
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
                    sock.setblocking(False)  # the reading stage waits on it with the connections it reads
                except BaseException:
                    sock.close()
                    if bound:
                        try:
                            os.unlink(self._name, dir_fd=dir_fd)
                        except FileNotFoundError:
                            pass
                    os.close(lock_fd)
                    raise
            finally:
                os.close(dir_fd)
            self._sock = sock
            self._lock_fd = lock_fd
            self._bound = (st.st_dev, st.st_ino)
            self._thread = threading.Thread(target=self._accept_loop, name="control-transport-accept", daemon=True)
            self._thread.start()

    def close(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=5.0)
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
            worker.join(timeout=self._idle_timeout_s + 1.0)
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
        """The accept thread: takes connections in and reads each until its first whole request (the reading
        stage), then gives it a slot. A turn waits at most ``_ACCEPT_POLL_S``, or until the oldest staged
        connection's deadline; then it takes one connection in and reads every staged connection that has bytes,
        once each."""
        sock = self._sock
        assert sock is not None
        selector = selectors.DefaultSelector()
        try:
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
                    if key.data is None:
                        self._accept_one(sock, selector)
                    elif key.data.stage_id in self._stage:
                        self._read_staged(key.data, selector)
                self._expire(selector)
        finally:
            for staged in list(self._stage.values()):
                self._unstage(staged, selector)
                _close_quietly(staged.conn)
            selector.close()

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

    def _make_room(self, selector: selectors.BaseSelector) -> None:
        """Let go the oldest staged connection of the holder with the most staged connections (of two holding as
        many, the one whose oldest came first), with a busy frame that says why."""
        holder = max(self._holders, key=lambda h: (len(self._holders[h]), -next(iter(self._holders[h]))))
        staged = next(iter(self._holders[holder].values()))
        self._unstage(staged, selector)
        self._refuse(READING_REASONS[0])
        with self._lock:
            self.accepted -= 1  # let go for want of room: not counted as taken in
        _send_nowait(staged.conn, self._reading_full_frame())
        _close_quietly(staged.conn)

    def _reading_full_frame(self) -> bytes:
        limit, name = self._reading_max, self._reading_max_name
        words = (f"busy: this connection had not sent its whole request and was closed to make room: the daemon "
                 f"reads at most {limit} connections that have not sent one ({name} = {limit}), and the process "
                 f"holding the most of them loses its oldest first; request not delivered; send it again, written "
                 f"whole as soon as the connection is open; a Stop sent whole is not affected")
        return encode_frame({"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False,
                                                    "retryable": True, "reason": READING_REASONS[0], "limit": limit,
                                                    "setting": name, "detail": words}})

    def _read_staged(self, staged: _Staged, selector: selectors.BaseSelector) -> bool:
        """Read what ``staged`` has sent (its header, then its body: at most one first frame). True while it
        stays in the stage; False once it has left it (given a slot, refused or closed)."""
        buf = staged.buf
        for _ in range(2):
            if len(buf) >= HEADER.size:
                (length,) = HEADER.unpack_from(buf)
                if length > self._reading_frame_bytes or length > self._max_frame_bytes:
                    # Larger than the stage reads: an ordinary slot reads the rest, as before. Larger than any
                    # frame may be: the body is not read or decoded here; the worker refuses it as read_frame
                    # refuses a later request (bad_frame, frame_too_large), frees its slot and ends the connection.
                    self._unstage(staged, selector)
                    self._dispatch(staged, _Prefix(bytes(buf), length, staged.deadline), priority=False)
                    return False
                want = HEADER.size + length - len(buf)
            else:
                want = HEADER.size - len(buf)
            if want == 0:
                break
            try:
                chunk = staged.conn.recv(want)
            except (BlockingIOError, InterruptedError):
                return True
            except OSError:
                self._unstage(staged, selector)
                _close_quietly(staged.conn)
                return False
            if time.monotonic() >= staged.deadline:
                self._unstage(staged, selector)
                _close_quietly(staged.conn)
                return False
            if not chunk:
                self._unstage(staged, selector)
                if buf:
                    _send_nowait(staged.conn, _TRUNCATED_FRAME)
                _close_quietly(staged.conn)
                return False
            buf += chunk
            if len(chunk) < want:
                return True
        if len(buf) < HEADER.size or len(buf) < HEADER.size + HEADER.unpack_from(buf)[0]:
            return True
        self._unstage(staged, selector)
        try:
            first: Message | FrameError = decode_body(bytes(buf[HEADER.size:]))
        except FrameError as exc:
            first = exc
        priority = isinstance(first, dict) and self._reserved is not None and self._is_priority(first)
        self._dispatch(staged, first, priority=priority)
        return False

    def _unstage(self, staged: _Staged, selector: selectors.BaseSelector) -> None:
        self._stage.pop(staged.stage_id, None)
        held = self._holders.get(staged.holder)
        if held is not None:
            held.pop(staged.stage_id, None)
            if not held:
                del self._holders[staged.holder]
        if staged.registered:
            staged.registered = False
            try:
                selector.unregister(staged.conn)
            except (KeyError, ValueError, OSError):
                pass

    def _expire(self, selector: selectors.BaseSelector) -> None:
        """Close, with no frame, every staged connection whose first request was not whole by its deadline. The
        stage is in the order of arrival and every deadline is the same span after its arrival, so the expired
        ones are at its front."""
        now = time.monotonic()
        while self._stage:
            staged = next(iter(self._stage.values()))
            if staged.deadline > now:
                return
            self._unstage(staged, selector)
            _close_quietly(staged.conn)

    def _dispatch(self, staged: _Staged, first: object, *, priority: bool) -> None:
        """Give a connection whose first request is read (or announced too large to read here) its slot, and a
        worker that serves it from that request on; with no slot open to it, the ``busy`` frame. A paired peer's
        Stop is held to its share BEFORE it takes a reserved slot, so a peer over its share never holds a slot
        that a Stop from this machine needs."""
        conn = staged.conn
        slots = self._slots
        share = None
        if not slots.acquire(blocking=False):
            slots = self._reserved if priority else None
            if slots is not None and isinstance(first, dict):
                peer = self._peer(first)
                if peer is not None:
                    refusal = self._take_share(peer)
                    if refusal is not None:
                        # No handler saw it, as for a request over the cap; the frame says whose share is in use.
                        self._refuse(refusal["error"]["reason"])
                        _send_nowait(conn, encode_frame(refusal))
                        _close_quietly(conn)
                        return
                    share = peer
            if slots is None or not slots.acquire(blocking=False):
                if share is not None:
                    self._give_share(share)
                # The peer is authenticated, so it gets a typed answer instead of a silent
                # close it could not tell from a foreign-uid refusal.
                self._refuse("max_connections")
                with self._lock:
                    self.accepted -= 1  # refused for want of a slot: not counted as taken in
                _send_nowait(conn, BUSY_FRAME)
                _close_quietly(conn)
                return
        started = False
        worker = None
        try:
            try:
                conn.setblocking(True)
            except OSError:
                return
            with self._lock:
                self._next_conn_id += 1
                connection = Connection(conn_id=self._next_conn_id, peer=staged.cred)
            # ``share`` only when one was taken here: otherwise the worker is called exactly as before.
            worker = threading.Thread(target=self._serve, args=(conn, connection, slots, first),
                                      kwargs={} if share is None else {"share": share},
                                      name="control-transport-conn", daemon=True)
            with self._lock:
                self._workers.add(worker)
                self._conns.add(conn)
            try:
                worker.start()
            except RuntimeError:  # thread limit: drop this connection, keep accepting
                self._refuse("worker_start_failed")
                return
            started = True
        finally:
            if not started:  # any failure before the worker owns them: give back the slot, the share, the socket
                with self._lock:
                    if worker is not None:
                        self._workers.discard(worker)
                    self._conns.discard(conn)
                if share is not None:
                    self._give_share(share)
                slots.release()
                _close_quietly(conn)

    def _admitted(self, cred: PeerCred) -> bool:
        try:
            return self._admit(cred) is True  # type: ignore[misc]
        except Exception:  # an admission check that fails refuses; it never stops the accept loop
            return False

    def _serve(self, conn: socket.socket, connection: Connection, slots: threading.BoundedSemaphore,
               first: object = None, *, share: str | None = None) -> None:
        """Serve ``conn`` on ``slots``. ``first`` is its first request as the reading stage read it (a request, the
        FrameError its body gave, or a ``_Prefix`` of a frame larger than the stage reads); None: read it here."""
        reserved = slots is not self._slots
        # ``share``: the peer whose share this connection holds, once it holds one (taken in _dispatch for a Stop
        # that needed a reserved slot)
        try:
            while not self._stop.is_set():
                try:
                    if first is not None:
                        request, first = _first_request(conn, first, self._max_frame_bytes), None
                    else:
                        deadline = time.monotonic() + (self._reserved_timeout_s if reserved else self._idle_timeout_s)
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
                if reserved and share is None:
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


class _Staged:
    """A connection in the reading stage: taken in, its first whole request not read yet; it holds no slot."""

    __slots__ = ("stage_id", "conn", "cred", "deadline", "buf", "registered", "holder")

    def __init__(self, stage_id: int, conn: socket.socket, cred: PeerCred, deadline: float) -> None:
        self.stage_id, self.conn, self.cred, self.deadline = stage_id, conn, cred, deadline
        self.buf = bytearray()
        self.registered = False
        pid = cred.pid
        self.holder = pid if type(pid) is int and pid > 0 else None  # who it is counted under for making room


class _Prefix:
    """What the stage read of a first frame announced larger than it reads: the bytes so far and the length."""

    __slots__ = ("data", "length", "deadline")

    def __init__(self, data: bytes, length: int, deadline: float) -> None:
        self.data, self.length, self.deadline = data, length, deadline


def _first_request(conn: socket.socket, first: object, max_bytes: int) -> Message | None:
    """The first request the stage handed over: as read, as the FrameError its body gave, or read to its end from
    the ``_Prefix`` the stage read, within the first request's deadline (``read_frame``'s refusals)."""
    if isinstance(first, FrameError):
        raise first
    if not isinstance(first, _Prefix):
        return first  # type: ignore[return-value]
    if first.length > max_bytes:
        raise FrameError("frame_too_large")
    have = first.data[HEADER.size:]
    rest = _recv_exact(conn, first.length - len(have), first.deadline)
    if rest is None:
        raise FrameError("frame_truncated")
    return decode_body(have + rest)


def _close_quietly(conn: socket.socket) -> None:
    try:
        conn.close()
    except OSError:
        pass


def _send_nowait(conn: socket.socket, frame: bytes) -> None:
    """Best effort, never blocking the caller: a transport frame fits any socket buffer."""
    try:
        conn.setblocking(False)
        conn.send(frame)
    except OSError:
        pass


# What the reading stage sends a peer that ended its connection in the middle of its first frame, as a worker does.
_TRUNCATED_FRAME = encode_frame({"ok": False, "error": {"code": "bad_frame", "detail": "frame_truncated"}})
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
                if "id" in message and (
                    "id" not in response
                    or isinstance(response["id"], bool) != isinstance(message["id"], bool)
                    or response["id"] != message["id"]
                ):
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
    """The words of the busy frame a reserved connection sends when a peer's share is in use, or the reading stage
    sends a connection it let go to make room (``READING_REASONS``), else None. Only the transport sends it: a
    handler's reply that claims the transport layer is rewritten (``_handler_reply``)."""
    error = response.get("error")
    if (set(response) == {"ok", "error"} and response.get("ok") is False and isinstance(error, dict)
            and error.get("code") == "busy" and error.get("layer") == "transport" and error.get("delivered") is False
            and error.get("reason") in (*SHARE_REASONS, *READING_REASONS) and isinstance(error.get("detail"), str)):
        return error["detail"]
    return None


def _pending_refusal(sock: socket.socket) -> TransportBusy | PeerNotAdmitted | None:
    try:
        reply = read_frame(sock, deadline=time.monotonic() + 0.5)
    except (OSError, FrameError):
        return None
    return _transport_refusal(reply) if reply is not None else None
