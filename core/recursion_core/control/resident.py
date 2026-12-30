"""Resident control client: one authenticated AF_UNIX connection kept across calls (CSL-238, PR-W1.3).

``ResidentAPI.call(method, params)`` answers exactly what ``SocketAPI.call`` answers (``client.py``): the
daemon's result, or ``control_api_unavailable`` with what is known about delivery. The difference is the
connection: ``SocketAPI`` connects once per call, ``ResidentAPI`` keeps one connection open and sends every
call on it, each with its own request ``id`` that the transport echoes back (``unix.py`` ``_serve``).

Rules the connection keeps:

* The peer is checked on every connect: its uid, read from the kernel (``SO_PEERCRED`` on Linux,
  ``LOCAL_PEERCRED`` on macOS, through ``peercred.get_peer_cred``), must be this process's effective uid.
  A peer with another uid, or one whose credentials cannot be read, is refused (``connect:PeerRefused``) and
  nothing is written to it.
* Every frame is held to ``MAX_FRAME_BYTES``: a request that encodes larger is refused before anything is
  connected (``not_sent:frame_too_large``), and a reply whose header announces more is refused before its
  body is read.
* A reconnect happens at most once per call, only on ``EPIPE`` or ``ECONNRESET``, and only while no byte of
  the request has been written. Once a byte has left, nothing is sent again: a Stop is never sent twice.
  An answer that does not come back is ``delivered: "unknown"``.
* The connection is tied to the daemon that accepted it: the identity of the socket file (device, inode,
  change time) is read at connect and again before each call. When it differs (the daemon restarted, or its
  socket is gone) the call answers ``control_api_unavailable`` with ``delivered: false`` and
  ``detail: "stale_epoch"`` and the connection is closed, so the next call connects afresh. A connection is
  never used across two daemons.
* One ``threading.Lock`` guards the connection, the socket I/O and the request id counter, so concurrent
  callers (free-threaded builds included) get unique ids, in order, with none skipped.

Where there is no Unix transport (Windows) every call answers ``control_api_unavailable`` with
``delivered: false`` and ``detail: "platform_unsupported"``, as ``SocketAPI`` does, and nothing is connected.
The connect, the peer read and the epoch read are parameters, so the logic runs under test on every
platform with stand-ins, and against the real transport where AF_UNIX is present.
"""

from __future__ import annotations

import errno
import os
import socket
import threading
import time
from collections.abc import Mapping

from recursion_core.control.client import DEFAULT_TIMEOUT_S, UNAVAILABLE, socket_path
from recursion_core.control_transport import (FrameError, PeerNotAdmitted, PeerRefused, PlatformNotSupported,
                                              TransportBusy, TransportRefused)
from recursion_core.control_transport.framing import HEADER, MAX_FRAME_BYTES, _recv_exact, decode_body, encode_frame
from recursion_core.control_transport.peercred import get_peer_cred
from recursion_core.control_transport.unix import _transport_refusal, refuse_remote_bind, require_unix_transport
from recursion_core.hostos import RuntimeDirRefused

__all__ = ["DEFAULT_TIMEOUT_S", "FRAME_LIMIT", "ResidentAPI", "socket_epoch"]

# The one frame limit, both ways. It is never above the transport's own.
FRAME_LIMIT = MAX_FRAME_BYTES
# The only errors a reconnect may follow, and then only before any byte of the request was written.
RECONNECT_ERRNOS = frozenset({errno.EPIPE, errno.ECONNRESET})
# The longest wait a socket takes, in seconds: poll() counts milliseconds in a C int.
TIMEOUT_MAX_S = 2_000_000.0


def socket_epoch(path: str):
    """The identity of the socket file at ``path``: ``(st_dev, st_ino, st_ctime_ns)``, or None when it is gone.

    A daemon that restarts binds a new socket file, so a connection made to the old one no longer matches."""
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (info.st_dev, info.st_ino, info.st_ctime_ns)


def connect_unix(path: str, *, timeout_s: float) -> socket.socket:
    """An AF_UNIX stream socket connected to ``path``, after the transport's own address and platform checks."""
    path = refuse_remote_bind(path)
    require_unix_transport()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout_s)
        sock.connect(path)
    except BaseException:
        sock.close()
        raise
    return sock


def _unavailable(delivered, detail: str) -> dict:
    return {"code": UNAVAILABLE, "delivered": delivered, "detail": detail}


def _close_quietly(sock) -> None:
    try:
        sock.close()
    except OSError:
        pass


class ResidentAPI:
    """``SocketAPI``'s ``call`` over one connection kept open; a context manager, and ``close()``.

    ``connect(path, timeout_s=...)`` returns a connected socket (default: ``connect_unix``).
    ``peer_uid_check(sock)`` returns the peer's credentials, anything with an int ``uid`` (default:
    ``peercred.get_peer_cred``); the uid must equal ``expected_uid`` (default: ``os.geteuid()``).
    ``epoch_of(path)`` returns the daemon's identity for that socket, or None (default: ``socket_epoch``).
    ``timeout_s`` is a number of seconds above 0 and at most ``TIMEOUT_MAX_S``; anything else is a ValueError here,
    where it would otherwise leave ``call`` untyped, from the socket.
    """

    def __init__(self, path: str | None = None, *, timeout_s: float = DEFAULT_TIMEOUT_S,
                 peer_uid_check=get_peer_cred, expected_uid: int | None = None, connect=connect_unix,
                 epoch_of=socket_epoch) -> None:
        if (type(timeout_s) is not int and type(timeout_s) is not float) or not 0 < timeout_s <= TIMEOUT_MAX_S:
            raise ValueError("timeout_s must be a positive number of seconds")
        self._unavailable = "platform_unsupported"
        try:
            self.path = path if path is not None else socket_path()
        except PlatformNotSupported:  # Windows: there is no socket to name; every call answers the typed refusal
            self.path = None
        except RuntimeDirRefused:  # macOS: the runtime folder is not the daemon's private one; nothing connects
            self.path, self._unavailable = None, "runtime_dir_refused"
        self._timeout_s = timeout_s
        self._peer_uid_check, self._expected_uid = peer_uid_check, expected_uid
        self._connect, self._epoch_of = connect, epoch_of
        self._lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._sock = None
        self._epoch = None
        self._aborted = False
        self._next_id = 0
        self.connections = 0  # how many connections were made, for the reader of a test or a log
        self.peer_pid = None  # the daemon's pid as the kernel gave it at the last connect, where it gives one

    # -- the call --------------------------------------------------------------------------------
    def call(self, method: str, params: dict | None = None) -> dict:
        if self.path is None:
            return _unavailable(False, self._unavailable)
        if params is not None and not isinstance(params, Mapping):
            return _unavailable(False, "not_sent:params_not_object")
        try:
            # Read before the lock (a mapping's own code may use this client), and by its items, never its truth
            # value: one that only says it is empty would be sent as {}.
            body = {} if params is None else dict(params)
        except Exception:  # noqa: BLE001 - params that cannot be read were not sent
            return _unavailable(False, "not_sent:params_not_object")
        with self._lock:
            if self._is_aborted():
                self._drop()
                return _unavailable(False, "client_closed")
            request_id = self._next_id + 1
            message = {"op": "control", "method": method, "params": body, "id": request_id}
            try:
                frame = encode_frame(message, max_bytes=FRAME_LIMIT)
            except FrameError as err:
                return _unavailable(False, f"not_sent:{err}")
            except (TypeError, ValueError):
                return _unavailable(False, "not_sent:frame_not_json")
            self._next_id = request_id
            try:
                return self._exchange(frame, request_id)
            except BaseException:
                # Cut short (Ctrl-C) with a frame half written or a reply unread: the next request would be read by
                # the daemon as the rest of this one.
                self._drop()
                raise
            finally:
                if self._is_aborted():
                    self._drop()

    def _is_aborted(self) -> bool:
        with self._state_lock:
            return self._aborted

    def _exchange(self, frame: bytes, request_id: int) -> dict:
        reconnected = False
        while True:
            if self._is_aborted():
                self._drop()
                return _unavailable(False, "client_closed")
            if self._sock is not None and self._is_stale():
                self._drop()
                return _unavailable(False, "stale_epoch")
            if self._sock is None:
                refused = self._open()
                if refused is not None:
                    return refused
            with self._state_lock:
                if self._aborted or self._sock is None:
                    sock = None
                else:
                    sock = self._sock
            if sock is None:
                self._drop()
                return _unavailable(False, "client_closed")
            written = 0
            deadline = time.monotonic() + self._timeout_s
            try:
                view = memoryview(frame)
                while written < len(frame):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("request deadline expired")
                    sock.settimeout(remaining)
                    sent = sock.send(view[written:])
                    if sent == 0:
                        raise ConnectionError("server closed during write")
                    written += sent
            except OSError as err:
                if self._is_aborted():
                    self._drop()
                    return _unavailable("unknown" if written else False, "client_closed")
                refusal = self._pending_refusal(sock) if not isinstance(err, TimeoutError) else None
                if refusal is not None:
                    self._drop()
                    return refusal
                if written == 0 and not reconnected and err.errno in RECONNECT_ERRNOS:
                    self._drop()  # nothing of this request left: the one reconnect, then the same frame again
                    reconnected = True
                    continue
                self._drop()
                return _unavailable("unknown" if written else False, f"request:{type(err).__name__}")
            return self._answer(sock, request_id, deadline)

    def _answer(self, sock, request_id: int, deadline: float) -> dict:
        try:
            reply = self._read(sock, deadline)
            if reply is None:
                raise ConnectionError("server closed the connection")
        except (OSError, TransportRefused) as err:
            self._drop()
            return _unavailable("unknown", f"request:{type(err).__name__}")
        refusal = _transport_refusal(reply)
        if refusal is not None:
            self._drop()
            return self._refused(refusal)
        if "id" not in reply:
            self._drop()
            # Only the frame parser's explicit refusal may omit correlation.
            error = reply.get("error")
            if reply.get("ok") is False and isinstance(error, dict) and error.get("code") == "bad_frame":
                return self._result(reply)
            return _unavailable("unknown", "request:FrameError")
        if type(reply["id"]) is not int or reply["id"] != request_id:  # exactly an int: 1.0 and True equal 1
            self._drop()  # an answer to another request: the stream cannot be trusted any more
            return _unavailable("unknown", "request:FrameError")
        return self._result(reply)

    @staticmethod
    def _refused(refusal: TransportRefused) -> dict:
        if isinstance(refusal, PeerNotAdmitted):  # refused at accept: no handler saw the request
            return _unavailable(False, "daemon:scope_refused")
        if isinstance(refusal, TransportBusy):
            return _unavailable(False, "busy")
        return _unavailable(False, f"request:{type(refusal).__name__}")

    @staticmethod
    def _result(reply: dict) -> dict:
        result = reply.get("result") if reply.get("ok") is True else None
        if isinstance(result, dict) and isinstance(result.get("code"), str):
            return result
        error = reply.get("error")
        code = error.get("code") if isinstance(error, dict) else None
        # The daemon saw the request and refused it before the control API (scope, bad op).
        return _unavailable(True, f"daemon:{code if isinstance(code, str) else 'invalid_reply'}")

    # -- the connection --------------------------------------------------------------------------
    def _open(self) -> dict | None:
        """Connect and check the peer; None when the connection is ready, else the call's answer."""
        if self._is_aborted():
            return _unavailable(False, "client_closed")
        try:
            before = self._epoch_of(self.path)
        except Exception:
            before = None
        try:
            sock = self._connect(self.path, timeout_s=self._timeout_s)
        except PlatformNotSupported:
            return _unavailable(False, "platform_unsupported")
        except (OSError, ValueError, TransportRefused) as err:  # ValueError: a path no socket address can carry
            return _unavailable(False, f"connect:{type(err).__name__}")
        try:
            self._check_peer(sock)
            try:
                epoch = self._epoch_of(self.path)
            except Exception:
                epoch = None
            if before is None or epoch is None or before != epoch:
                raise PeerRefused("the socket's identity cannot be read: no daemon epoch to hold the connection to")
        except PeerRefused as err:
            _close_quietly(sock)
            return _unavailable(False, f"connect:{type(err).__name__}")
        except BaseException:
            _close_quietly(sock)
            raise
        aborted = False
        with self._state_lock:
            if self._aborted:
                aborted = True
            else:
                self._sock = sock
        if aborted:
            _close_quietly(sock)
            return _unavailable(False, "client_closed")
        self._epoch = epoch
        self.connections += 1
        return None

    def _check_peer(self, sock) -> None:
        """Fail closed: unreadable credentials, a uid that is not an int, and a foreign uid all refuse."""
        try:
            cred = self._peer_uid_check(sock)
        except Exception as exc:  # any reader failure is a refusal
            raise PeerRefused(f"peer credentials unreadable: {exc}") from exc
        uid = getattr(cred, "uid", None)
        expected = self._expected_uid if self._expected_uid is not None else getattr(os, "geteuid", lambda: None)()
        if type(uid) is not int or type(expected) is not int:
            raise PeerRefused("peer credentials malformed")
        if uid != expected:
            raise PeerRefused(f"peer uid {uid} is not {expected}")
        self.peer_pid = getattr(cred, "pid", None)

    def _is_stale(self) -> bool:
        try:
            current = self._epoch_of(self.path)
        except Exception:  # an epoch that cannot be read is not the one the connection was made to
            return True
        return current is None or current != self._epoch

    @staticmethod
    def _read(sock, deadline: float) -> dict | None:
        header = _recv_exact(sock, HEADER.size, deadline)
        if header is None:
            return None
        (length,) = HEADER.unpack(header)
        if length > FRAME_LIMIT:
            raise FrameError("frame_too_large")
        body = _recv_exact(sock, length, deadline)
        if body is None:
            raise FrameError("frame_truncated")
        return decode_body(body)

    def _pending_refusal(self, sock) -> dict | None:
        """After a failed write: the busy or not-admitted frame the server may have sent before it hung up."""
        try:
            reply = self._read(sock, time.monotonic() + 0.5)
        except (OSError, TransportRefused):
            return None
        refusal = _transport_refusal(reply) if reply is not None else None
        return self._refused(refusal) if refusal is not None else None

    def _drop(self) -> None:
        with self._state_lock:
            sock, self._sock = self._sock, None
        self._epoch = None
        if sock is not None:
            _close_quietly(sock)

    # -- lifetime --------------------------------------------------------------------------------
    def abort(self) -> None:
        """Non-blocking close for interactive exit: drops idle socket immediately, or signals an
        in-flight socket with SHUT_RDWR without blocking behind a stalled request lock."""
        with self._state_lock:
            self._aborted = True
            sock = self._sock
        if self._lock.acquire(blocking=False):
            try:
                self._drop()
            finally:
                self._lock.release()
            return
        if sock is not None:
            shutdown = getattr(sock, "shutdown", None)
            if callable(shutdown):
                try:
                    shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        if self._lock.acquire(blocking=False):
            try:
                self._drop()
            finally:
                self._lock.release()

    def close(self) -> None:
        with self._lock:
            self._drop()

    def __enter__(self) -> ResidentAPI:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
