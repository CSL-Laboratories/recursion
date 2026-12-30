"""Warm connection worker pool and fast buffered framing helpers for local control transport."""

from __future__ import annotations

import contextlib
import errno
import select
import selectors
import socket
import sys
import threading
import time
from collections.abc import Mapping

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control_transport.errors import (
    FrameError, PeerNotAdmitted, PlatformNotSupported, TransportBusy,
)
from recursion_core.control_transport.framing import (
    HEADER, decode_body, read_frame, read_frame_buffered, try_decode_chunk,
)
from recursion_core.control_transport.handlers import Message
from recursion_core.control_transport.unix import _transport_refusal

UNAVAILABLE = "control_api_unavailable"
# accept() found no free socket or file descriptor. 10024 is WSAEMFILE, which CPython maps to EMFILE only when it
# builds the error from a winerror.
_ACCEPT_EXHAUSTED = frozenset((errno.EMFILE, errno.ENFILE, 10024))
_ACCEPT_BACKOFF_MIN_S, _ACCEPT_BACKOFF_MAX_S = 0.002, 0.05


def _accept_selector(sock: socket.socket, wake_r: socket.socket, wake: object) -> selectors.BaseSelector:
    """Return a ready selector, closing it if either registration fails."""
    selector = selectors.DefaultSelector()
    try:
        selector.register(sock, selectors.EVENT_READ, None)
        selector.register(wake_r, selectors.EVENT_READ, wake)
    except BaseException:
        with contextlib.suppress(OSError, ValueError):
            selector.close()
        raise
    return selector


def _pause_failed_accept(server: Any, exc: OSError) -> None:
    """Pause the accept thread after ``accept()`` ran out of sockets or file descriptors.

    The connection stays in the listen queue, so the listener is ready again at once and the loop would spin.
    Each failure in a row doubles the pause up to the cap, a successful accept resets it, and ``close()`` ends
    it at once. The same thread reads the staged auth frames, so a pause takes at most half of the time the
    oldest one has left.
    """
    if exc.errno not in _ACCEPT_EXHAUSTED:
        return
    server._accept_delay = delay = min(max(server._accept_delay * 2, _ACCEPT_BACKOFF_MIN_S), _ACCEPT_BACKOFF_MAX_S)
    if server._auth_stage:
        oldest = next(iter(server._auth_stage.values()))
        delay = max(0.0, min(delay, (oldest.deadline - time.monotonic()) / 2))
    server._stop.wait(delay)


def _endpoint_fingerprint(info: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        info.get("transport"), info.get("path"), info.get("host"), info.get("port"),
        info.get("token"), info.get("pid"), info.get("started_ns"), info.get("endpoint_identity"),
    )


def _close_clients(clients: list[Any]) -> None:
    for client in clients:
        with contextlib.suppress(OSError):
            client.close()


def _close_idle_bucket(idle: list[tuple[Any, ...]], lock: threading.Lock) -> None:
    with lock:
        clients = [entry[1] for entry in idle]
        idle.clear()
    _close_clients(clients)


def _unavail(detail: str, delivered: bool | str = False) -> dict[str, Any]:
    return {"code": UNAVAILABLE, "delivered": delivered, "detail": detail}


def _map_call_err(err: BaseException, phase: str, delivered: bool | str = False) -> dict[str, Any]:
    if isinstance(err, PlatformNotSupported):
        return _unavail("platform_unsupported")
    if isinstance(err, TransportBusy):
        return _unavail("busy")
    if isinstance(err, PeerNotAdmitted):
        return _unavail("daemon:scope_refused")
    return _unavail(f"{phase}:{type(err).__name__}", delivered=delivered)


def _is_socket_idle_healthy(sock: socket.socket | None) -> bool:
    """True iff an idle request-response socket is open with zero pending EOF/error/bytes."""
    if sock is None:
        return False
    try:
        fd = sock.fileno()
        if fd < 0:
            return False
        if sys.platform == "win32":
            rlist, _, xlist = select.select([sock], [], [sock], 0.0)
            return not rlist and not xlist
        poll_fn = getattr(select, "poll", None)
        if poll_fn is not None:
            poller = poll_fn()
            poller.register(fd, select.POLLIN | select.POLLERR | select.POLLHUP | select.POLLNVAL)
            return not poller.poll(0)
        with selectors.DefaultSelector() as sel:
            sel.register(sock, selectors.EVENT_READ)
            return not sel.select(0.0)
    except (OSError, ValueError):
        return False


def _read_frame_fast(
    sock: socket.socket, buf: bytearray, *, max_bytes: int, timeout_s: float,
    deadline: float | None = None, fallback_deadline: float | None = None, nonblocking: bool = False,
) -> tuple[Message | None, bool]:
    """Read one frame reusing an already-configured socket timeout on the single-chunk fast path.

    The second element is True once the slow path set a per-read socket timeout (the caller restores its own).
    With ``nonblocking`` a buffered partial header never recvs here: the bounded slow path sets a timeout first.
    """
    if deadline is None:
        fb_dl = (time.monotonic() + timeout_s) if fallback_deadline is None else fallback_deadline
        if not buf:
            chunk = sock.recv(65536)
            if not chunk:
                return None, False
            done, msg = try_decode_chunk(chunk, buf, max_bytes=max_bytes)
            if done:
                return msg, False
        else:
            if len(buf) < HEADER.size and not nonblocking:
                chunk = sock.recv(65536)
                if not chunk:
                    raise FrameError("frame_truncated")
                buf.extend(chunk)
            if len(buf) >= HEADER.size:
                (length,) = HEADER.unpack_from(buf)
                if length > max_bytes:
                    buf.clear()
                    raise FrameError("frame_too_large")
                total = HEADER.size + length
                if len(buf) >= total:
                    body = bytes(buf[HEADER.size:total])
                    del buf[:total]
                    return decode_body(body), False
        deadline = fb_dl
    return read_frame_buffered(sock, buf, max_bytes=max_bytes, deadline=deadline), True


def _check_reply(reply: Message | None, expected_id: tuple[bool, Any] = (False, None)) -> Message:
    if reply is None:
        raise ConnectionError("server closed the connection")
    refusal = _transport_refusal(reply)
    if refusal is not None:
        raise refusal
    has_id, req_id = expected_id
    if has_id and ("id" not in reply or isinstance(reply["id"], bool) != isinstance(req_id, bool) or reply["id"] != req_id):
        raise FrameError("reply_id_mismatch")
    return reply


def _read_and_check_reply(
    sock: socket.socket, *, max_bytes: int, deadline: float, expected_id: tuple[bool, Any] = (False, None),
    buf: bytearray | None = None,
) -> Message:
    reply = (
        read_frame_buffered(sock, buf, max_bytes=max_bytes, deadline=deadline)
        if buf is not None
        else read_frame(sock, max_bytes=max_bytes, deadline=deadline)
    )
    return _check_reply(reply, expected_id)


def _apply_worker_qos() -> None:
    """Best-effort Win32 worker QoS for a connection worker thread; a missing helper or any failure is a no-op."""
    try:
        from ._win32_qos import apply_win32_worker_qos
    except ImportError:
        apply_win32_worker_qos = None
    if callable(apply_win32_worker_qos):
        try:
            apply_win32_worker_qos(elevate_priority=True)
        except Exception:  # noqa: BLE001
            pass


class _ConnWorkerPool:
    """Bounded Semaphore-woken warm daemon pool with clean close/join tracking."""

    def __init__(self, *, max_idle: int = 4, idle_timeout_s: float = 30.0, name: str = "local-control-conn") -> None:
        self._max_idle, self._idle_timeout_s, self._name = max_idle, idle_timeout_s, name
        self._lock = threading.Lock()
        self._idle: list[list[Any]] = []
        self._threads: set[threading.Thread] = set()
        self._closed = False

    def submit(self, fn: Any, *args: Any) -> threading.Thread | None:
        with self._lock:
            if self._closed:
                raise RuntimeError("conn_worker_pool_closed")
            if self._idle:
                slot = self._idle.pop()
                slot[1] = (fn, args)
                slot[0].release()
                return None
            worker = threading.Thread(target=self._run, args=(fn, args), name=self._name, daemon=True)
            self._threads.add(worker)
        try:
            worker.start()
        except BaseException:
            with self._lock:
                self._threads.discard(worker)
            raise
        return worker

    def _run(self, first_fn: Any, first_args: tuple[Any, ...]) -> None:
        me, fn, args = threading.current_thread(), first_fn, first_args
        slot: list[Any] = [threading.Semaphore(0), None]
        try:
            _apply_worker_qos()  # once per worker lifetime, never per connection
            while True:
                try:
                    fn(*args)
                finally:
                    fn, args = None, ()
                with self._lock:
                    if self._closed or len(self._idle) >= self._max_idle:
                        return
                    slot[1] = None
                    self._idle.append(slot)
                acquired = slot[0].acquire(timeout=self._idle_timeout_s)
                with self._lock:
                    if slot[1] is not None:
                        fn, args = slot[1]
                        slot[1] = None
                        if not acquired:
                            slot[0].acquire(blocking=False)
                        continue
                    if slot in self._idle:
                        self._idle.remove(slot)
                    return
        finally:
            with self._lock:
                self._threads.discard(me)

    def close_and_list(self) -> list[threading.Thread]:
        with self._lock:
            self._closed = True
            idle, threads = list(self._idle), list(self._threads)
            self._idle.clear()
        for slot in idle:
            slot[0].release()
        return threads
