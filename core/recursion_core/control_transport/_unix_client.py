"""AF_UNIX control client, staged-connection records, and transport-frame helpers."""

from __future__ import annotations

import os
import socket
import threading
import time

TYPE_CHECKING = False
if TYPE_CHECKING:
    from .handlers import Message
else:
    Message = dict

_STDLIB_SOCKET = socket

from .errors import FrameError, PeerNotAdmitted, TransportBusy
from .framing import HEADER, MAX_FRAME_BYTES, _recv_exact, decode_body, read_frame, write_frame
from .peercred import PeerCred, get_peer_cred
from ._unix_address import (
    PeerCredGetter,
    READING_REASONS,
    SHARE_REASONS,
    _BUSY_MESSAGE,
    _NOT_ADMITTED_MESSAGE,
    _unix_attr,
    check_peer,
    refuse_remote_bind,
    require_unix_transport,
)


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
    recv_exact = _unix_attr("_recv_exact", _recv_exact)
    rest = recv_exact(conn, first.length - len(have), first.deadline)
    if rest is None:
        raise FrameError("frame_truncated")
    return _unix_attr("decode_body", decode_body)(have + rest)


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
    """Best effort, and it never raises: a refusal that cannot be written must not end the worker."""
    try:
        _unix_attr("write_frame", write_frame)(conn, message)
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
        self.path = _unix_attr("refuse_remote_bind", refuse_remote_bind)(path)
        _unix_attr("require_unix_transport", require_unix_transport)()
        self._timeout_s = timeout_s
        self._max_frame_bytes = max_frame_bytes
        self._lock = threading.Lock()
        socket = _unix_attr("socket", _STDLIB_SOCKET)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout_s)
            sock.connect(self.path)
            _unix_attr("check_peer", check_peer)(sock, peer_cred, _unix_attr("os", os).geteuid())
        except BaseException:
            sock.close()
            raise
        self._sock: _STDLIB_SOCKET.socket | None = sock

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
                deadline = _unix_attr("time", time).monotonic() + self._timeout_s
                sock.settimeout(self._timeout_s)
                try:
                    _unix_attr("write_frame", write_frame)(sock, message, max_bytes=self._max_frame_bytes)
                except OSError as exc:
                    time_mod = _unix_attr("time", time)
                    sock_mod = _unix_attr("socket", _STDLIB_SOCKET)
                    if not isinstance(exc, (TimeoutError, sock_mod.timeout)) and time_mod.monotonic() < deadline:
                        refusal = _unix_attr("_pending_refusal", _pending_refusal)(
                            sock, deadline=min(deadline, time_mod.monotonic() + 0.5)
                        )
                        if refusal is not None:
                            raise refusal from None
                    raise
                response = _unix_attr("read_frame", read_frame)(
                    sock, max_bytes=self._max_frame_bytes, deadline=deadline
                )
                if response is None:
                    raise ConnectionError("server closed the connection")
                refusal = _unix_attr("_transport_refusal", _transport_refusal)(response)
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
    if _unix_attr("_is_busy", _is_busy)(response):
        return TransportBusy("busy: server at its connection cap; request not delivered")
    share = _unix_attr("_share_refusal", _share_refusal)(response)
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


def _pending_refusal(sock: socket.socket, *, deadline: float | None = None) -> TransportBusy | PeerNotAdmitted | None:
    try:
        effective = _unix_attr("time", time).monotonic() + 0.5 if deadline is None else deadline
        reply = _unix_attr("read_frame", read_frame)(sock, deadline=effective)
    except (OSError, FrameError):
        return None
    return _unix_attr("_transport_refusal", _transport_refusal)(reply) if reply is not None else None
