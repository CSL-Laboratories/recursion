"""Address validation, owner-only directory checks, locking, and peer auth for AF_UNIX."""

from __future__ import annotations

import errno
import math
import os
import re
import socket
import stat
import sys
from collections.abc import Callable

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Protocol
    from .handlers import Message
else:
    Protocol = object
    Message = dict

_STDLIB_SOCKET = socket

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows has no fcntl; it is the F40 stub path
    fcntl = None  # type: ignore[assignment]

from .errors import InsecureSocketPath, PeerRefused, PlatformNotSupported, RemoteBindRefused
from .framing import HEADER, decode_body, encode_frame
from .peercred import PeerCred

PeerCredGetter = Callable[[socket.socket], PeerCred]

_FACADE_NAME = f"{__package__}.unix"


def _unix_attr(name: str, default: Any) -> Any:
    """Read an attribute from the ``unix`` facade when loaded so tests patching ``unix`` apply."""
    mod = sys.modules.get(_FACADE_NAME)
    if mod is None:
        return default
    return vars(mod).get(name, default)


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
# What the reading stage sends a peer that ended its connection in the middle of its first frame, as a worker does.
_TRUNCATED_FRAME = encode_frame({"ok": False, "error": {"code": "bad_frame", "detail": "frame_truncated"}})
# The transport-layer frames: what the accept loop sends a peer over the cap, and a peer it did not admit.
_BUSY_MESSAGE = decode_body(BUSY_FRAME[HEADER.size:])
_NOT_ADMITTED_MESSAGE = decode_body(NOT_ADMITTED_FRAME[HEADER.size:])
# A connection on a reserved slot must send its one priority request within this long.
RESERVED_TIMEOUT_S = 2.0
# Argument errors use these names. Busy replies use the caller's names (the daemon's settings rows).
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


def _default_shown(address: str) -> str:
    from ..shown_address import shown_address

    return shown_address(address)


def _network_address(shown: str) -> str:
    # ``shown`` comes from shown_address: an address given here is never put into words as it was written.
    return (f"remote_bind_refused: {shown} is a network address, given where the control socket's absolute "
            "AF_UNIX path belongs; remote control reaches the socket over an SSH stdio relay")


def refuse_remote_bind(address: object, *, _show: Callable[[str], str] | None = None) -> str:
    """Return ``address`` as an absolute socket path, or raise a typed refusal.

    Tuples, ints, URLs and ``host:port`` strings are network addresses and raise
    ``RemoteBindRefused``. Abstract-namespace names (leading NUL) have no filesystem
    permissions and relative paths depend on the cwd; both raise ``InsecureSocketPath``.
    """
    if isinstance(address, (tuple, list, int)) or isinstance(address, bool):
        raise RemoteBindRefused(f"remote_bind_refused: a {type(address).__name__} is a network address, not an "
                                "AF_UNIX path; give the control socket's absolute path")
    os_mod = _unix_attr("os", os)
    if isinstance(address, getattr(os_mod, "PathLike", os.PathLike)):
        address = getattr(os_mod, "fspath", os.fspath)(address)
    if isinstance(address, bytes):
        try:
            address = address.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InsecureSocketPath("socket path is not UTF-8") from exc
    if not isinstance(address, str):
        raise RemoteBindRefused(f"remote_bind_refused: {type(address).__name__} is not an AF_UNIX path")
    show = _show if _show is not None else _default_shown
    net_addr = _unix_attr("_network_address", _network_address)
    if _URL_SCHEME.match(address) and not address.startswith("unix://"):
        raise RemoteBindRefused(net_addr(show(address)))
    if address.startswith("unix://"):
        address = address[len("unix://"):]
    if _HOST_PORT.match(address) or _unix_attr("_is_host", _is_host)(address):
        # A bare IPv6 literal is framed in brackets first, so its host is shown and its zone id is not.
        bare_v6 = _unix_attr("_is_bare_ipv6", _is_bare_ipv6)(address)
        shown = show("//[" + address + "]" if bare_v6 else "//" + address)
        raise RemoteBindRefused(net_addr(shown))
    if not address or address.startswith("\0"):
        raise InsecureSocketPath("abstract or empty socket names are refused; use a 0700 directory")
    if "\0" in address:
        raise InsecureSocketPath("socket path contains a NUL byte")
    if not os_mod.path.isabs(address):
        raise InsecureSocketPath("socket path must be absolute")
    if len(os_mod.fsencode(address)) > _unix_attr("_MAX_SUN_PATH", _MAX_SUN_PATH):
        raise InsecureSocketPath("socket path is longer than sun_path allows")
    return address


def require_unix_transport() -> None:
    """Refuse where AF_UNIX, ``os.geteuid`` or ``flock`` is missing (Windows), instead of ``AttributeError``.

    Without them the owner checks cannot run, so nothing is bound or connected. Called after the
    address checks, so a network address still gets ``RemoteBindRefused``.
    """
    os_mod = _unix_attr("os", os)
    fcntl_mod = _unix_attr("fcntl", fcntl)
    sock_mod = _unix_attr("socket", socket)
    if os_mod.name == "nt" or fcntl_mod is None or not hasattr(os_mod, "geteuid") or not hasattr(sock_mod, "AF_UNIX"):
        raise PlatformNotSupported(
            "platform_unsupported: the AF_UNIX control transport needs POSIX (AF_UNIX, geteuid, flock); "
            "Windows is the F40 follow-on"
        )


def _is_host(address: str) -> bool:
    if "/" in address or "\\" in address:
        return False
    if address in ("localhost", "*"):
        return True
    import ipaddress
    try:
        ipaddress.ip_address(address.strip("[]"))
    except ValueError:
        return False
    return True


def _is_bare_ipv6(address: str) -> bool:
    """True for an IPv6 literal given without brackets (``::1``, ``fe80::1%zone``)."""
    if not address.startswith("[") and ":" in address and "/" not in address and "\\" not in address:
        import ipaddress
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
    _unix_attr("require_unix_transport", require_unix_transport)()
    _unix_attr("_check_socket_ancestors", _check_socket_ancestors)(directory)
    os_mod = _unix_attr("os", os)
    try:
        os_mod.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    st = os_mod.lstat(directory)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise InsecureSocketPath(f"{directory} is not a real directory")
    if st.st_uid != os_mod.geteuid():
        raise InsecureSocketPath(f"{directory} is owned by uid {st.st_uid}")
    if st.st_mode & 0o077:
        raise InsecureSocketPath(f"{directory} has mode {stat.S_IMODE(st.st_mode):04o}, want 0700")


def _check_socket_ancestors(directory: str) -> None:
    """Refuse a socket folder whose parents another user could change: each folder above it, from ``/``, is
    root's or ours and, where group or others may write it, sticky; a link on the way is root's or ours and is
    followed (at most 40), with ``..`` stepped after symlinks as the kernel does. The rule
    ``plugin_security.stores`` holds a store's folders to."""
    os_mod = _unix_attr("os", os)
    trusted = (0, os_mod.geteuid())
    raw = directory if directory.startswith("/") else os_mod.path.join(os_mod.getcwd(), directory)
    raw = raw.rstrip("/") or "/"
    names = [name for name in os_mod.path.dirname(raw).split("/") if name]
    current, links = "/", 0
    _unix_attr("_trusted_parent", _trusted_parent)("/", os_mod.lstat("/"), trusted)
    while names:
        # ``current`` holds no link, so ``current/..`` and ``current/.`` name what the kernel reaches there.
        part = names.pop(0)
        candidate = os_mod.path.join(current, part)
        try:
            info = os_mod.lstat(candidate)
        except OSError as exc:
            raise InsecureSocketPath(f"{candidate} cannot be checked: {type(exc).__name__}") from None
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid not in trusted:
                raise InsecureSocketPath(f"{candidate} is a link another user owns")
            links += 1
            if links > 40:
                raise InsecureSocketPath(f"more than 40 links above {directory}")
            try:
                target = os_mod.readlink(candidate)
            except OSError as exc:
                raise InsecureSocketPath(f"{candidate} cannot be read: {type(exc).__name__}") from None
            if target.startswith("/"):
                current = "/"
            names[:0] = [item for item in target.split("/") if item]
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise InsecureSocketPath(f"{candidate} is not a directory")
        _unix_attr("_trusted_parent", _trusted_parent)(candidate, info, trusted)
        if part == "..":
            current = os_mod.path.dirname(current)
        elif part != ".":
            current = candidate


def _trusted_parent(path: str, info: os.stat_result, trusted: tuple) -> None:
    if info.st_uid not in trusted:
        raise InsecureSocketPath(f"{path} is owned by uid {info.st_uid}")
    if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
        raise InsecureSocketPath(f"{path} can be written by group or others and is not sticky")


def _acquire_lock(path: str) -> int:
    """Take an exclusive ``flock`` on ``path`` (a regular file of ours) and return its fd.

    Held for the server's lifetime, it serialises the stale-socket probe, unlink and bind:
    without it two servers starting on one stale socket can both bind, and the loser keeps
    listening on an unlinked inode nobody can reach. The lock file is never unlinked, so a
    later server always locks the same inode.
    """
    fcntl_mod = _unix_attr("fcntl", fcntl)
    if fcntl_mod is None:  # pragma: no cover - POSIX only
        raise InsecureSocketPath("no flock on this platform")
    os_mod = _unix_attr("os", os)
    flags = os_mod.O_RDWR | os_mod.O_CREAT | getattr(os_mod, "O_NOFOLLOW", 0) | getattr(os_mod, "O_CLOEXEC", 0)
    try:
        fd = os_mod.open(path, flags, 0o600)
    except OSError as exc:
        raise InsecureSocketPath(f"{path} cannot be opened as our lock file: {exc}") from exc
    try:
        st = os_mod.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os_mod.geteuid():
            raise InsecureSocketPath(f"{path} exists and is not our lock file")
        try:
            fcntl_mod.flock(fd, fcntl_mod.LOCK_EX | fcntl_mod.LOCK_NB)
        except BlockingIOError as exc:
            raise InsecureSocketPath(f"{path} is held: another server is starting or live") from exc
    except BaseException:
        os_mod.close(fd)
        raise
    return fd


def _clear_stale_socket(path: str, *, dir_fd: int | None = None) -> None:
    """Remove a stale socket of ours at ``path``: through the held folder ``dir_fd`` when given, and only while it
    is still the inode that was probed."""
    os_mod = _unix_attr("os", os)
    name = os_mod.path.basename(path) if dir_fd is not None else path
    try:
        st = os_mod.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os_mod.geteuid():
        raise InsecureSocketPath(f"{path} exists and is not our socket")
    socket = _unix_attr("socket", _STDLIB_SOCKET)
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(1.0)
        probe.connect(path)
    except OSError as exc:
        if exc.errno not in (errno.ECONNREFUSED, errno.ENOENT):
            raise
        try:
            now = os_mod.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            return
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            raise InsecureSocketPath(f"{path} changed while it was probed")
        os_mod.unlink(name, dir_fd=dir_fd)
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
    a worker in ``settimeout``."""

    message = f"{name} must be a finite, positive real number of seconds (an int or a float, not a bool)"
    if isinstance(value, bool):
        raise ValueError(message)
    if not isinstance(value, (int, float)):
        import numbers
        if not isinstance(value, numbers.Real):
            raise ValueError(message)
    # Check the converted value once. A subclass may override __float__ or overflow.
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
