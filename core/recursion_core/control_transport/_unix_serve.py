"""Reading-stage, worker dispatch, request serving, and reserved-share mixin for ``UnixControlServer``."""

from __future__ import annotations

import os
import selectors
import socket
import threading
import time

from .errors import FrameError
from .framing import HEADER, decode_body, encode_frame, read_frame, write_frame
from ._unix_server_lifecycle import retire_server_thread
from .handlers import Connection, Message
from .peercred import PeerCred
from ._unix_address import (
    BUSY_FRAME,
    READING_REASONS,
    SHARE_REASONS,
    UNNAMED_PEER,
    _TRUNCATED_FRAME,
    _unix_attr,
)
from ._unix_client import (
    _Prefix,
    _Staged,
    _close_quietly,
    _first_request,
    _handler_reply,
    _send_nowait,
    _send_quietly,
)


class _UnixServeMixin:
    """Mixin implementing reading-stage management, slot dispatch, per-peer shares, and request serving."""

    def _make_room(self, selector: selectors.BaseSelector) -> None:
        """Let go the oldest staged connection of the holder with the most staged connections (of two holding as
        many, the one whose oldest came first), with a busy frame that says why."""
        holder = max(self._holders, key=lambda h: (len(self._holders[h]), -next(iter(self._holders[h]))))
        staged = next(iter(self._holders[holder].values()))
        self._unstage(staged, selector)
        self._refuse(READING_REASONS[0])
        with self._lock:
            self.accepted -= 1  # let go for want of room: not counted as taken in
        _unix_attr("_send_nowait", _send_nowait)(staged.conn, self._reading_full_frame())
        _unix_attr("_close_quietly", _close_quietly)(staged.conn)

    def _reading_full_frame(self) -> bytes:
        limit, name = self._reading_max, self._reading_max_name
        words = (f"busy: this connection had not sent its whole request and was closed to make room: the daemon "
                 f"reads at most {limit} connections that have not sent one ({name} = {limit}), and the process "
                 f"holding the most of them loses its oldest first; request not delivered; send it again, written "
                 f"whole as soon as the connection is open; a Stop sent whole is not affected")
        return _unix_attr("encode_frame", encode_frame)({
            "ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False, "retryable": True,
                                   "reason": READING_REASONS[0], "limit": limit, "setting": name, "detail": words},
        })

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
                _unix_attr("_close_quietly", _close_quietly)(staged.conn)
                return False
            if _unix_attr("time", time).monotonic() >= staged.deadline:
                self._unstage(staged, selector)
                _unix_attr("_close_quietly", _close_quietly)(staged.conn)
                return False
            if not chunk:
                self._unstage(staged, selector)
                if buf:
                    _unix_attr("_send_nowait", _send_nowait)(staged.conn, _TRUNCATED_FRAME)
                _unix_attr("_close_quietly", _close_quietly)(staged.conn)
                return False
            buf += chunk
            if len(chunk) < want:
                return True
        if len(buf) < HEADER.size or len(buf) < HEADER.size + HEADER.unpack_from(buf)[0]:
            return True
        self._unstage(staged, selector)
        try:
            first: Message | FrameError = _unix_attr("decode_body", decode_body)(bytes(buf[HEADER.size:]))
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
        now = _unix_attr("time", time).monotonic()
        while self._stage:
            staged = next(iter(self._stage.values()))
            if staged.deadline > now:
                return
            self._unstage(staged, selector)
            _unix_attr("_close_quietly", _close_quietly)(staged.conn)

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
                        _unix_attr("_send_nowait", _send_nowait)(conn, _unix_attr("encode_frame", encode_frame)(refusal))
                        _unix_attr("_close_quietly", _close_quietly)(conn)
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
                _unix_attr("_send_nowait", _send_nowait)(conn, BUSY_FRAME)
                _unix_attr("_close_quietly", _close_quietly)(conn)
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
            threading_mod = _unix_attr("threading", threading)
            worker = threading_mod.Thread(target=self._serve, args=(conn, connection, slots, first),
                                          kwargs={} if share is None else {"share": share},
                                          name="control-transport-conn", daemon=True)
            with self._lock:
                self._workers.add(worker)
                self._worker_conns[worker] = conn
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
                        self._worker_conns.pop(worker, None)
                    self._conns.discard(conn)
                if share is not None:
                    self._give_share(share)
                slots.release()
                try:
                    _unix_attr("_close_quietly", _close_quietly)(conn)
                except BaseException:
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
        # that needed a reserved slot). Every dynamic facade lookup stays inside try/finally so cleanup always runs.
        try:
            while not self._stop.is_set():
                try:
                    if first is not None:
                        request = _unix_attr("_first_request", _first_request)(conn, first, self._max_frame_bytes)
                        first = None
                    else:
                        span = self._reserved_timeout_s if reserved else self._idle_timeout_s
                        deadline = _unix_attr("time", time).monotonic() + span
                        request = _unix_attr("read_frame", read_frame)(
                            conn, max_bytes=self._max_frame_bytes, deadline=deadline
                        )
                except FrameError as exc:
                    _unix_attr("_send_quietly", _send_quietly)(
                        conn, {"ok": False, "error": {"code": "bad_frame", "detail": str(exc)}}
                    )
                    return
                except OSError:
                    return
                if request is None or self._stop.is_set():
                    return
                if reserved and not self._is_priority(request):
                    # No handler saw it: the same "not delivered, busy" a peer over the cap gets.
                    self._refuse("max_connections")
                    _unix_attr("_send_nowait", _send_nowait)(conn, BUSY_FRAME)
                    return
                if reserved and share is None:
                    peer = self._peer(request)
                    if peer is not None:
                        refusal = self._take_share(peer)
                        if refusal is not None:
                            # No handler saw it, as for a request over the cap; the frame says whose share is in use.
                            self._refuse(refusal["error"]["reason"])
                            _unix_attr("_send_nowait", _send_nowait)(
                                conn, _unix_attr("encode_frame", encode_frame)(refusal)
                            )
                            return
                        share = peer
                try:
                    response = self._handler(request, connection)
                    if not isinstance(response, dict):
                        raise TypeError("handler returned a non-object")
                except Exception:
                    response = {"ok": False, "error": {"code": "internal_error"}}
                response = _unix_attr("_handler_reply", _handler_reply)(response)
                echo = {"id": request["id"]} if "id" in request else {}
                if echo and "id" not in response:
                    response = {**response, **echo}
                try:
                    conn.settimeout(self._idle_timeout_s)  # sendall's timeout bounds the whole write
                    _unix_attr("write_frame", write_frame)(conn, response, max_bytes=self._max_frame_bytes)
                except FrameError:
                    # The request's id stays on the refusal, so the client reads it as this request's answer.
                    _unix_attr("_send_quietly", _send_quietly)(
                        conn, {"ok": False, "error": {"code": "response_too_large"}, **echo}
                    )
                    return
                except (TypeError, ValueError):
                    # A handler reply that is not JSON (a non-finite number, an object) must not kill the
                    # worker after the handler acted: the client gets a typed answer, not a silent close.
                    _unix_attr("_send_quietly", _send_quietly)(
                        conn, {"ok": False, "error": {"code": "internal_error"}, **echo}
                    )
                    return
                except OSError:
                    return
                if reserved:
                    return  # one priority request per reserved connection
        finally:
            # Give back the share and slot before the peer observes the close, so Stop finds room.
            # Keep the worker tracked until its socket is disposed of, even on a failed close.
            # A handler that requested shutdown leaves final cleanup to the last worker.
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
                        try:
                            close_fd = _unix_attr("os", os).close
                        except BaseException:
                            close_fd = os.close
                        close_fd(fd)
                except OSError:
                    pass
            finally:
                retire_server_thread(self, conn)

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
