"""Hand a connected socket to a plugin host over its channel, and cut it again.

The core, and never a plugin, gives a plugin's host an open connection by passing its
descriptor over the host's channel, a Unix stream socket (SCM_RIGHTS). Nothing here
connects, checks a destination or starts a host: the caller does those and gives this
module the connected socket, the host's channel and a process descriptor of the host.

What this module keeps, each with its own test in ``tests/test_handover.py``:

- The receiving side takes a descriptor only with ``socket.recvmsg`` and the flag
  ``MSG_CMSG_CLOEXEC``, so the descriptor is close-on-exec from the moment it arrives
  and a child the host starts never inherits it. The standard library's
  ``socket.recv_fds`` is not used: on 3.12 and 3.14 it drops its ``flags`` argument.
  A message carrying more than one descriptor, or a cut control message
  (``MSG_CTRUNC``), closes every descriptor it brought and is refused.
- The receiving side sets its own blocking mode (the timeout it is given) on every
  socket it receives. The mode lives on the open connection both sides share, so
  without this the sender's mode would leak into the host. The sending side never
  changes the mode of the copy it keeps.
- Only a connected stream socket is handed over. A listening socket, one never
  connected, a datagram socket or any other kind is the caller's mistake
  (``ValueError``) before anything is sent, and stays the caller's.
- The socket's descriptor is taken once, as the core's own duplicate, when the call
  begins: that duplicate is what is checked, sent and kept. A close of the caller's
  socket by another thread while a send waits cannot make another file of the core
  reach the host.
- The sender keeps its own copy of each handed socket in a table per host. A cut is
  ``shutdown(SHUT_RDWR)`` on that copy: the host's read ends with end of file and its
  writes fail with EPIPE. ``close()`` alone would leave the host's copy working.
- Once the descriptor has gone with the first bytes, any error in sending the rest of
  the message, whatever its type, cuts the connection (``shutdown``, not only
  ``close``) before the error reaches the caller: nothing usable is left at the host.
  The rest is held to the same cap as the first send: a rest not sent in full by then
  (even through sends that each take part of it without blocking), or a send that
  takes none of it, cuts the connection the same way, refused ``channel_broken``.
- Every hand-over, ``cut`` and ``cut_host`` of a host holds that host's lock: a
  hand-over takes it before the host is checked, so a ``cut_host`` waits for a
  hand-over in progress, and for a ``cut`` still shutting a connection down. The
  host's lock is always taken before the table's lock, never the other way round.
- A send is capped in time, whatever timeout the channel object carries. A full
  channel answers ``HOST_SLOW``: the socket is not handed, not kept, and stays the
  caller's. A host whose process has ended is refused at once and the connection is
  closed.
- The host is named by a process descriptor (``os.pidfd_open``) the caller took when
  the host started, never by a bare process id: once a host has ended its process id
  can be given to another process, and the check would then be about that one. Where
  the platform or the kernel gives no process descriptor (no ``os.pidfd_open``, or a
  descriptor whose ``/proc/self/fdinfo`` names no process: Linux before 5.3) every
  hand-over is refused with ``platform_unsupported``.
- A host in another user namespace than the core's is refused: any process of the
  same user could take a socket out of such a host (``pidfd_getfd``). The host is
  named by the caller, because on a socket pair ``SO_PEERCRED`` names the process
  that made the pair, which is the core itself, not the host.
- Where handing over is not shown (anything but Linux, or a Python without
  ``SCM_RIGHTS``, ``MSG_CMSG_CLOEXEC`` or ``SO_PEERCRED``) every call is refused with
  ``platform_unsupported``.

Every refusal is the package's ``Refused``: ``platform_unsupported`` with the words of
``NOT_SHOWN``, or ``handover_refused`` with one of the reasons named below as detail.
"""

from __future__ import annotations

import array
import errno
import os
import select
import socket
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from socket import SocketType

from .errors import Refused

__all__ = [
    "HANDED", "HANDOVER_SEND_TIMEOUT_S", "HOST_SLOW", "NOT_SHOWN", "PLATFORM_CODE",
    "REFUSED_CODE", "HandoverResult", "HandoverTable", "handover_shown", "receive_handover",
    "require_handover_platform",
]

# First value of the later settings row broker.network.handover_send_timeout_s.
HANDOVER_SEND_TIMEOUT_S = 0.5

PLATFORM_CODE = "platform_unsupported"
NOT_SHOWN = "handing a connection to a plugin host is not shown on this platform"
REFUSED_CODE = "handover_refused"

# Reasons carried as the detail of ``handover_refused``.
HOST_GONE = "host_gone"
OTHER_USER_NAMESPACE = "other_user_namespace"
USER_NAMESPACE_UNREADABLE = "user_namespace_unreadable"
CHANNEL_BROKEN = "channel_broken"
DESCRIPTOR_COUNT = "descriptor_count"
CONTROL_TRUNCATED = "control_truncated"
NOT_A_SOCKET = "not_a_socket"

HANDED = "handed"
HOST_SLOW = "host_slow"

# Room for two descriptors: one is a hand-over, two is refused, more is cut (MSG_CTRUNC).
_ANCILLARY_FDS = 2
_POLL_SLICE_S = 0.02


@dataclass(frozen=True)
class HandoverResult:
    """``outcome`` is ``HANDED`` (``handle`` names the kept copy) or ``HOST_SLOW`` (``handle`` is None)."""

    outcome: str
    handle: int | None = None


def handover_shown(platform: str | None = None, sock_module=None) -> bool:
    """Whether handing a connection to a plugin host is shown on this platform.

    Linux only, and only where the socket module has ``SCM_RIGHTS``, ``MSG_CMSG_CLOEXEC``
    and ``SO_PEERCRED``. macOS and native Windows answer False: not shown there.
    """
    platform = sys.platform if platform is None else platform
    module = socket if sock_module is None else sock_module
    if type(platform) is not str or platform != "linux":
        return False
    return all(hasattr(module, name) for name in ("SCM_RIGHTS", "MSG_CMSG_CLOEXEC", "SO_PEERCRED"))


def require_handover_platform(platform: str | None = None, sock_module=None) -> None:
    """Raise ``Refused(platform_unsupported, NOT_SHOWN)`` where ``handover_shown`` is False."""
    if not handover_shown(platform, sock_module):
        raise Refused(PLATFORM_CODE, NOT_SHOWN)


def _require_process_descriptors() -> None:
    """The sending side names the host by a process descriptor: without one it is not shown."""
    if getattr(os, "pidfd_open", None) is None:
        raise Refused(PLATFORM_CODE, NOT_SHOWN)


def _fdinfo(fd: int) -> str:
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        return info.read()


def _pid_behind(host_pidfd: int) -> int:
    """The process id behind a process descriptor, read from the kernel at this moment."""
    try:
        text = _fdinfo(host_pidfd)
    except OSError:
        raise Refused(PLATFORM_CODE, NOT_SHOWN) from None
    pids = [line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("Pid:")]
    if (len(pids) != 1 or len(pids[0]) > 10 or not pids[0].isascii()
            or not pids[0].removeprefix("-").isdigit()):
        raise Refused(PLATFORM_CODE, NOT_SHOWN)
    pid = int(pids[0])
    if pid < 0:  # the process has ended and been reaped
        raise Refused(REFUSED_CODE, HOST_GONE)
    if pid == 0:  # a process outside the core's view of process ids
        raise Refused(REFUSED_CODE, USER_NAMESPACE_UNREADABLE)
    return pid


def _host_ended(host_pidfd: int) -> bool:
    poller = select.poll()
    poller.register(host_pidfd, select.POLLIN)
    return bool(poller.poll(0))


def _check_host(host_pidfd: int) -> None:
    """Refuse a host that has ended, or whose user namespace is not the core's own or cannot be read.

    What is looked at is the process behind the descriptor or nothing: the namespace is read
    by the process id the descriptor names now, and only if the descriptor then says the
    process has not ended was that read about the host.
    """
    host_pid = _pid_behind(host_pidfd)
    try:
        theirs = os.stat(f"/proc/{host_pid}/ns/user")
        mine = os.stat("/proc/self/ns/user")
    except FileNotFoundError:
        raise Refused(REFUSED_CODE, HOST_GONE) from None
    except OSError:
        raise Refused(REFUSED_CODE, USER_NAMESPACE_UNREADABLE) from None
    if _host_ended(host_pidfd):  # ended since: what was read may be another process
        raise Refused(REFUSED_CODE, HOST_GONE)
    if (theirs.st_dev, theirs.st_ino) != (mine.st_dev, mine.st_ino):
        raise Refused(REFUSED_CODE, OTHER_USER_NAMESPACE)


def _connected_stream(sock: socket.socket) -> bool:
    try:
        sock.getpeername()
        return sock.type == socket.SOCK_STREAM and not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
    except OSError:
        return False


def _wrap_fd(fd: int) -> socket.socket:
    try:
        return socket.socket(fileno=fd)
    except BaseException:
        os.close(fd)
        raise


def _hold(sock: socket.socket) -> socket.socket:
    """The core's own duplicate of ``sock``, taken once; refused unless it is a connected stream socket.

    The duplicate is close-on-exec. The mode of the shared connection is left as it was.
    """
    try:
        fd = os.dup(sock.fileno())
    except OSError:
        raise ValueError("sock is closed") from None
    try:
        blocking = os.get_blocking(fd)
    except BaseException:
        os.close(fd)
        raise
    held = _wrap_fd(fd)
    try:
        if os.get_blocking(fd) != blocking:  # restore the mode after a process-wide default timeout
            os.set_blocking(fd, blocking)
        if not _connected_stream(held):
            raise ValueError("sock must be a connected stream socket")
        return held
    except BaseException:
        held.close()
        raise


def _cut_fd(fd: int) -> None:
    """shutdown(SHUT_RDWR) on the kept copy, then close it. A peer already gone is no error."""
    sock = _wrap_fd(fd)
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError as exc:
        if exc.errno not in (errno.ENOTCONN, errno.EBADF):
            raise
    finally:
        sock.close()


def _check_id(host_id: str) -> None:
    if type(host_id) is not str or not host_id.strip() or not host_id.isprintable():
        raise TypeError("host_id must be a non-empty printable str")


def _timeout(value: object) -> bool:
    return (type(value) is int or type(value) is float) and 0 <= value <= threading.TIMEOUT_MAX


def _check_channel(channel: socket.socket) -> None:
    if channel.family != socket.AF_UNIX or channel.type != socket.SOCK_STREAM:
        raise ValueError("channel must be a Unix stream socket")


class HandoverTable:
    """The core's own copies of the sockets it handed to plugin hosts, one table per host."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hosts: dict[str, dict[int, int]] = {}
        self._host_locks: dict[str, tuple[threading.Lock, int]] = {}
        self._next = 1

    @contextmanager
    def _host_lock(self, host_id: str):
        """Count both owners and waiters. Retire the lock only when neither remains."""
        _check_id(host_id)
        with self._lock:
            lock, users = self._host_locks.get(host_id, (None, 0))
            if lock is None:
                lock = threading.Lock()
            self._host_locks[host_id] = lock, users + 1
        try:
            with lock:
                yield
        finally:
            with self._lock:
                _, users = self._host_locks[host_id]
                if users == 1:
                    del self._host_locks[host_id]
                else:
                    self._host_locks[host_id] = lock, users - 1

    def handed(self, host_id: str) -> tuple[int, ...]:
        """The handles of the sockets this table keeps for ``host_id``."""
        _check_id(host_id)
        with self._lock:
            return tuple(sorted(self._hosts.get(host_id, {})))

    def hand_over(self, host_id: str, channel: socket.socket, sock: socket.socket, payload: bytes,
                  *, host_pidfd: int, send_timeout_s: float = HANDOVER_SEND_TIMEOUT_S) -> HandoverResult:
        """Send ``sock`` with ``payload`` over ``channel`` to the host ``host_id``.

        ``host_pidfd`` is a process descriptor of the host's process (``os.pidfd_open``), taken
        when the host started; it stays the caller's. ``sock`` must be a connected stream socket.
        HANDED: the descriptor is in the channel and the table keeps the core's copy (``sock``
        is closed and must not be used by the caller). HOST_SLOW: the channel stayed full for
        ``send_timeout_s``, whatever timeout ``channel`` carries; nothing was handed or kept and
        ``sock`` is still the caller's. Every refusal closes ``sock``.
        """
        _check_id(host_id)
        if not isinstance(channel, socket.socket) or not isinstance(sock, socket.socket):
            raise TypeError("channel and sock must be sockets")
        if type(payload) is not bytes or not payload:
            raise TypeError("payload must be non-empty bytes")
        if type(host_pidfd) is not int or not 0 <= host_pidfd < (1 << 31):
            raise TypeError("host_pidfd must be a process descriptor (an int, 0 or more)")
        if not _timeout(send_timeout_s):
            raise TypeError("send_timeout_s must be a number of seconds, 0 or more")
        if sock.fileno() < 0:
            raise ValueError("sock is closed")
        try:
            require_handover_platform()
            _require_process_descriptors()
        except Refused:
            sock.close()
            raise
        _check_channel(channel)
        if channel is sock:
            raise ValueError("channel cannot be handed to itself")
        # Pin the process descriptor too. Its caller may close it while we
        # wait for the host lock, before the namespace and liveness checks.
        try:
            pidfd = os.dup(host_pidfd)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                raise ValueError("host_pidfd is not an open descriptor") from None
            raise
        try:
            held = _hold(sock)
        except BaseException:
            os.close(pidfd)
            raise
        try:
            with self._host_lock(host_id):
                try:
                    _check_host(pidfd)
                finally:
                    closing, pidfd = pidfd, None
                    os.close(closing)
                sender = _sender(channel)
                try:
                    # An interruption in sendmsg itself can follow kernel
                    # delivery. Only HOST_SLOW guarantees no descriptor went.
                    try:
                        outcome = self._send(channel, sender, held, payload, send_timeout_s)
                    finally:
                        if sender is not channel:
                            sender.close()
                    if outcome == HOST_SLOW:
                        held.close()
                        return HandoverResult(HOST_SLOW)
                    sock.close()
                    with self._lock:
                        handle = self._next
                        self._next += 1
                        result = HandoverResult(HANDED, handle)
                        host_map = self._hosts.setdefault(host_id, {})
                        fd = held.detach()
                        try:
                            host_map[handle] = fd
                        except BaseException:
                            host_map.pop(handle, None)
                            _cut_fd(fd)
                            raise
                    return result
                except BaseException:
                    if held.fileno() >= 0:
                        _cut_fd(held.detach())
                    raise
        except BaseException:
            try:
                held.close()
            finally:
                if sock.fileno() >= 0:
                    sock.close()
            raise
        finally:
            if pidfd is not None:
                os.close(pidfd)

    def _send(self, channel: socket.socket, sender: socket.socket, sock: socket.socket, payload: bytes,
              send_timeout_s: float) -> str:
        """One sendmsg with the descriptor through ``sender``, never blocking past the cap."""
        deadline = time.monotonic() + send_timeout_s
        flags = socket.MSG_DONTWAIT | getattr(socket, "MSG_NOSIGNAL", 0)
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [sock.fileno()]))]
        while True:
            try:
                sent = sender.sendmsg([payload], rights, flags)
                break
            except BlockingIOError:
                left = deadline - time.monotonic()
                if left <= 0:
                    return HOST_SLOW
                _wait_writable(channel, min(left, _POLL_SLICE_S))
                if time.monotonic() >= deadline:
                    return HOST_SLOW
            except (BrokenPipeError, ConnectionResetError):
                raise Refused(REFUSED_CODE, HOST_GONE) from None
        if type(sent) is not int or not 0 < sent <= len(payload):
            raise Refused(REFUSED_CODE, CHANNEL_BROKEN)
        if sent == len(payload):
            return HANDED
        rest = memoryview(payload)[sent:]
        while rest:
            if time.monotonic() >= deadline:
                raise Refused(REFUSED_CODE, CHANNEL_BROKEN)
            try:
                wrote = sender.send(rest, flags)
                if type(wrote) is not int or not 0 < wrote <= len(rest):
                    raise Refused(REFUSED_CODE, CHANNEL_BROKEN)
                rest = rest[wrote:]
            except BlockingIOError:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise Refused(REFUSED_CODE, CHANNEL_BROKEN) from None
                _wait_writable(channel, min(left, _POLL_SLICE_S))
            except OSError:
                raise Refused(REFUSED_CODE, CHANNEL_BROKEN) from None
        return HANDED

    def cut(self, host_id: str, handle: int) -> bool:
        """Cut one handed socket: shutdown(SHUT_RDWR) on the kept copy, then close it. False if unknown."""
        if type(handle) is not int or handle < 1:
            return False
        with self._host_lock(host_id):  # a cut_host of this host waits until the shutdown is done
            with self._lock:
                host_map = self._hosts.get(host_id)
                if host_map is None:
                    return False
                fd = host_map.pop(handle, None)
                if not host_map:
                    del self._hosts[host_id]
            if fd is None:
                return False
            _cut_fd(fd)
            return True

    def cut_host(self, host_id: str) -> int:
        """Cut every socket handed to ``host_id`` (a revoke, a grant change, Stop). Answers how many."""
        with self._host_lock(host_id):
            with self._lock:
                fds = list(self._hosts.pop(host_id, {}).values())
            first_error = None
            for fd in fds:
                try:
                    _cut_fd(fd)
                except BaseException as exc:
                    if first_error is None:
                        first_error = exc
            if first_error is not None:
                raise first_error
        return len(fds)


def _sender(channel: socket.socket) -> socket.socket:
    """What the send goes through: the channel, or a duplicate of it without a timeout of its own.

    A channel object with a timeout waits that timeout inside every send, past the cap; such a
    channel is non-blocking already, so the duplicate changes no mode.
    """
    if not channel.gettimeout():
        return channel
    sender = _wrap_fd(os.dup(channel.fileno()))
    try:
        sender.settimeout(0.0)
    except BaseException:
        sender.close()
        raise
    return sender


def _wait_writable(channel: socket.socket, timeout: float) -> None:
    poller = select.poll()
    poller.register(channel.fileno(), select.POLLOUT)
    poller.poll(max(0, int(timeout * 1000)))


def receive_handover(channel: socket.socket, bufsize: int, *, timeout: float | None):
    """Read one message from ``channel``; answer ``(data, sock)``, ``sock`` None when none came.

    The descriptor is taken with ``recvmsg`` and ``MSG_CMSG_CLOEXEC`` only. The received
    socket gets ``timeout`` as its own mode (None: blocking). A message with more than one
    descriptor, a cut control message, or a descriptor that is not a socket closes every
    descriptor it brought and raises ``Refused(handover_refused, <reason>)``.
    """
    if type(bufsize) is not int or not 0 < bufsize < (1 << 31):
        raise TypeError("bufsize must be a positive int within the receive limit")
    if timeout is not None and not _timeout(timeout):
        raise TypeError("timeout must be None or a number of seconds, 0 or more")
    require_handover_platform()
    # Reject incompatible native sockets before a potentially blocking read.
    # A recvmsg adapter is checked before returning anything it supplied.
    native = isinstance(channel, SocketType)
    if native:
        _check_channel(channel)
    fds = array.array("i")
    itemsize = fds.itemsize
    data, ancdata, msg_flags, _ = channel.recvmsg(
        bufsize, socket.CMSG_SPACE(_ANCILLARY_FDS * itemsize), socket.MSG_CMSG_CLOEXEC)
    try:
        truncated = msg_flags & socket.MSG_CTRUNC
        for level, kind, cdata in ancdata:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                end = len(cdata) - len(cdata) % itemsize
                fds.frombytes(cdata[:end])
                truncated |= end != len(cdata)
        if truncated:
            raise Refused(REFUSED_CODE, CONTROL_TRUNCATED)
        if len(fds) > 1:
            raise Refused(REFUSED_CODE, DESCRIPTOR_COUNT)
        if not fds:
            if not native:
                _check_channel(channel)
            return data, None
        try:
            sock = _wrap_fd(fds.pop())
        except OSError:
            raise Refused(REFUSED_CODE, NOT_A_SOCKET) from None
        try:
            sock.settimeout(timeout)
            if not native:
                _check_channel(channel)
            if not _connected_stream(sock):
                raise Refused(REFUSED_CODE, NOT_A_SOCKET)
            return data, sock
        except BaseException:
            sock.close()
            raise
    finally:
        first_error = None
        for fd in fds:
            try:
                os.close(fd)
            except BaseException as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error
