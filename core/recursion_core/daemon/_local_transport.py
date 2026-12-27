"""Cross-OS local control transport: native AF_UNIX on POSIX, authenticated loopback on Windows.

Use UnixControlServer on POSIX. Windows binds only 127.0.0.1, publishes an owner-only
token and authenticates both sides before admitting any control request.
"""

from __future__ import annotations

import contextlib, json, os
import select, selectors, socket
import sys, threading, time, weakref
from collections.abc import Callable, Mapping
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from ._local_endpoint import (
    AUTH_CLIENT_DOMAIN, AUTH_SERVER_DOMAIN, ENDPOINT_FILE, ENDPOINT_VERSION, MAX_ENDPOINT_FILE_BYTES,
    TRANSPORT_LOOPBACK_AUTH, TRANSPORT_UNIX, auth_proof, check_local_endpoint, is_lower_hex,
    is_native_win32, local_endpoint_path, posix_acquire_endpoint_lock, posix_read_verified_endpoint,
    posix_write_endpoint, release_endpoint_locks, select_transport_kind, validate_local_path,
    validate_single_name, win32_acquire_endpoint_lock, win32_read_verified_endpoint, win32_write_endpoint,
)
from recursion_core.control_transport.errors import (
    FrameError, PeerNotAdmitted, PeerRefused, PlatformNotSupported, RemoteBindRefused,
    TransportBusy, TransportRefused,
)
from recursion_core.control_transport.framing import HEADER, MAX_FRAME_BYTES, decode_body, encode_frame, write_frame
from recursion_core.control_transport.handlers import Connection, Handler, Message
from recursion_core.control_transport.peercred import PeerCred
from recursion_core.control_transport.unix import (
    BUSY_FRAME, DEFAULT_SOCKET_NAME, IDLE_TIMEOUT_S, NOT_ADMITTED_FRAME, UnixControlClient,
    UnixControlServer, _close_quietly, _handler_reply, _pending_refusal, _seconds, _send_nowait,
    _send_quietly,
)

_mod = sys.modules[__name__]
_HELPERS = frozenset(("_ConnWorkerPool", "_accept_selector", "_apply_worker_qos", "_check_reply", "_close_clients", "_close_idle_bucket",
                      "_endpoint_fingerprint", "_is_socket_idle_healthy", "_map_call_err", "_read_and_check_reply",
                      "_read_frame_fast", "_unavail"))

def __getattr__(name):
    if name not in _HELPERS:
        raise AttributeError(name)
    from . import _local_transport_helpers
    return globals().setdefault(name, getattr(_local_transport_helpers, name))

def __dir__():
    return sorted(set(globals()) | _HELPERS)

AUTH_OP = "auth"
AUTH_MAX_BYTES, AUTH_TIMEOUT_S = 512, 2.0
DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_AUTH_PENDING, _ACCEPT_POLL_S = 32, 64, 0.02
DEFAULT_CHECKED_MAX_IDLE, DEFAULT_CHECKED_IDLE_TTL_S = 4, 20.0
_WAKE = object()
_REAL_THREAD_CLS, _REAL_THREAD_START = threading.Thread, threading.Thread.start

class _StaleBeforeSendError(ConnectionError):
    """Idle keep-alive socket closed by peer before a single request byte was sent."""

class _AuthStaged:
    __slots__ = ("stage_id", "conn", "deadline", "buf", "registered")

    def __init__(self, stage_id: int, conn: socket.socket, deadline: float) -> None:
        self.stage_id, self.conn, self.deadline = stage_id, conn, deadline
        self.buf, self.registered = bytearray(), False

class _LoopbackAuthServer:
    """Owner-only mutually authenticated ``127.0.0.1:0`` ``TCP_NODELAY`` server using canonical framing."""

    SUPPORTS_DEFERRED_LOCK_RELEASE = True

    def __init__(
        self, directory: str, handler: Handler, *, name: str = ENDPOINT_FILE,
        max_connections: int = DEFAULT_MAX_CONNECTIONS, idle_timeout_s: float = IDLE_TIMEOUT_S,
        auth_timeout_s: float = AUTH_TIMEOUT_S, max_frame_bytes: int = MAX_FRAME_BYTES,
        admit: Callable[[PeerCred], bool] | None = None, listen_backlog: int = 128,
        max_auth_pending: int = DEFAULT_MAX_AUTH_PENDING, win32_api: object | None = None,
    ) -> None:
        self.directory, self._name = validate_local_path(directory, label="directory"), validate_single_name(name)
        self._path, self._lock_name = os.path.join(self.directory, self._name), self._name + ".lock"
        for field, val in (("max_connections", max_connections), ("listen_backlog", listen_backlog), ("max_auth_pending", max_auth_pending)):
            if isinstance(val, bool) or not isinstance(val, int) or val < 1:
                raise ValueError(f"{field} must be a positive int")
        self._idle_timeout_s, self._auth_timeout_s = _seconds("idle_timeout_s", idle_timeout_s), _seconds("auth_timeout_s", auth_timeout_s)
        self._max_frame_bytes, self._handler, self._admit = max_frame_bytes, handler, admit
        self._listen_backlog, self._max_auth_pending, self._win32_api = listen_backlog, max_auth_pending, win32_api
        self._uid = os.geteuid() if hasattr(os, "geteuid") else 0
        self._gid = os.getegid() if hasattr(os, "getegid") else None
        self._slots, self._stop, self._lock = threading.BoundedSemaphore(max_connections), threading.Event(), threading.Lock()
        self._sock = self._wake_r = self._wake_w = self._address = self._thread = None
        self._closed = self._release_on_retire = False
        self._token_bytes, self._endpoint_identity = b"", None
        self._posix_lock_fd, self._win32_lock = None, None
        self._workers: set[threading.Thread] = set()
        self._worker_pool = _mod._ConnWorkerPool(max_idle=4, idle_timeout_s=30.0, name="local-control-conn")
        self._conns: set[socket.socket] = set()
        self._wake_users, self._closing_wake_r = 0, False  # accept loop + live connections that select on _wake_r
        self._auth_stage: dict[int, _AuthStaged] = {}
        self._next_stage_id = self._next_conn_id = self.accepted = 0
        self.refused: list[str] = []

    @property
    def path(self) -> str: return self._path
    @property
    def address(self) -> tuple[str, int] | None: return self._address
    def _use_win32(self) -> bool: return self._win32_api is not None or is_native_win32()
    def _has_lock_locked(self) -> bool: return self._posix_lock_fd is not None or self._win32_lock is not None

    def _require_not_started_or_closed(self) -> None:
        if self._sock is not None: raise RuntimeError("server already started")
        if self._closed: raise RuntimeError("server already closed")

    def _acquire_lock_impl(self) -> None:
        if self._use_win32(): self._win32_lock = win32_acquire_endpoint_lock(self.directory, self._lock_name, api=self._win32_api)
        else: self._posix_lock_fd = posix_acquire_endpoint_lock(self.directory, self._lock_name)

    def acquire_lock(self) -> None:
        with self._lock:
            self._require_not_started_or_closed()
            if not self._has_lock_locked(): self._acquire_lock_impl()

    def release_lock(self) -> None:
        with self._lock:
            if self._closed and self._wake_users > 0: self._release_on_retire = True; return
            posix_fd, self._posix_lock_fd, win32_lock, self._win32_lock = self._posix_lock_fd, None, self._win32_lock, None
        release_endpoint_locks(posix_fd, win32_lock)

    def start(self) -> None:
        with self._lock:
            self._require_not_started_or_closed()
            prelocked = self._has_lock_locked()
            sock = wake_r = wake_w = selector = ident = None
            token_bytes, published = b"", []  # set last under self._lock; any rollback clears it first
            try:
                if not prelocked: self._acquire_lock_impl()
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                wake_r, wake_w = socket.socketpair()
                wake_r.setblocking(False); wake_w.setblocking(False)
                excl = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                if excl is not None:
                    with contextlib.suppress(OSError): sock.setsockopt(socket.SOL_SOCKET, excl, 1)
                sock.bind(("127.0.0.1", 0)); sock.listen(self._listen_backlog); sock.setblocking(False)
                selector = _mod._accept_selector(sock, wake_r, _WAKE)
                host, port = sock.getsockname()
                token = os.urandom(32).hex()
                token_bytes = token.encode("ascii")
                payload = json.dumps({
                    "v": ENDPOINT_VERSION, "transport": TRANSPORT_LOOPBACK_AUTH, "host": host, "port": port,
                    "token": token, "pid": os.getpid(), "started_ns": time.time_ns(),
                }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
                ident = (
                    win32_write_endpoint(self.directory, self._name, payload, api=self._win32_api)
                    if self._use_win32() else posix_write_endpoint(self.directory, self._name, payload)
                )
                thread = threading.Thread(target=self._accept_loop, args=(selector, published), name="local-control-accept", daemon=True)
                self._sock, self._wake_r, self._wake_w = sock, wake_r, wake_w
                self._token_bytes, self._endpoint_identity, self._wake_users = token_bytes, ident, 1
                thread.start()
                self._thread, self._address = thread, (host, port); published.append(True)  # last; rollback un-publishes
            except BaseException:  # un-publish first: the spawned thread must never adopt a later start()'s lifecycle
                published.clear(); self._sock = self._wake_r = self._wake_w = self._thread = self._address = None
                self._token_bytes, self._endpoint_identity, self._wake_users = b"", None, 0
                if selector is not None:
                    with contextlib.suppress(Exception): selector.close()
                for s in (sock, wake_r, wake_w):
                    if s is not None: _close_quietly(s)
                try: self._unlink_owned_endpoint(ident, token_bytes)
                finally:
                    if not prelocked and self._has_lock_locked():
                        posix_fd, self._posix_lock_fd, win32_lock, self._win32_lock = self._posix_lock_fd, None, self._win32_lock, None
                        release_endpoint_locks(posix_fd, win32_lock)
                raise

    def _release_wake_user(self, worker: threading.Thread | None = None, conn: socket.socket | None = None) -> None:
        """Drop one ``_wake_r`` user (and its worker/conn); the last one out after ``close()`` closes ``_wake_r``."""
        wake_r = posix_fd = win32_lock = None
        with self._lock:
            if worker is not None: self._workers.discard(worker)
            if conn is not None: self._conns.discard(conn)
            if self._wake_users > 0: self._wake_users -= 1
            if self._closing_wake_r and self._wake_users == 0: wake_r, self._wake_r = self._wake_r, None
            if self._wake_users == 0 and getattr(self, "_release_on_retire", False):
                posix_fd, self._posix_lock_fd, win32_lock, self._win32_lock = self._posix_lock_fd, None, self._win32_lock, None
                self._release_on_retire = False
        if wake_r is not None: _close_quietly(wake_r)
        if posix_fd is not None or win32_lock is not None: release_endpoint_locks(posix_fd, win32_lock)

    def _unlink_owned_endpoint(self, ident: tuple[int, int] | None, token_bytes: bytes) -> None:
        if ident is None or not token_bytes: return
        try:
            doc, current_ident = (
                win32_read_verified_endpoint(self._path, api=self._win32_api)
                if self._use_win32() else posix_read_verified_endpoint(self._path)
            )
        except TransportRefused: return
        import hmac
        if current_ident == ident and hmac.compare_digest(doc["token"].encode("ascii"), token_bytes):
            with contextlib.suppress(OSError): os.unlink(self._path)

    def close(self, *, release_lock: bool = True) -> None:
        with self._lock: self._closed, wake_w, thread = True, self._wake_w, self._thread
        self._stop.set()
        if wake_w is not None:
            with contextlib.suppress(OSError): wake_w.send(b"\x01")
        if thread is not None and thread is not threading.current_thread(): thread.join(timeout=5.0)
        pool_workers = self._worker_pool.close_and_list()
        with self._lock: workers, conns = list(self._workers), list(self._conns)
        for pw in pool_workers:
            if pw not in workers: workers.append(pw)
        for conn in conns:
            with contextlib.suppress(OSError): conn.shutdown(socket.SHUT_RDWR)
        join_deadline = time.monotonic() + min(self._idle_timeout_s + 1.0, 5.0)
        for worker in workers:
            if worker.ident is not None and worker is not threading.current_thread():
                worker.join(timeout=max(0.0, join_deadline - time.monotonic()))
        with self._lock:  # a worker still alive past the deadline keeps _wake_r; its _release_wake_user closes it
            sock, wake_r, wake_w = self._sock, self._wake_r, self._wake_w
            self._sock = self._wake_w = self._address = self._thread = None
            self._closing_wake_r, close_wake_r = True, self._wake_users == 0
            if close_wake_r: self._wake_r = None
            ident, self._endpoint_identity, token_bytes, self._token_bytes = self._endpoint_identity, None, self._token_bytes, b""
        for s in ((wake_r,) if close_wake_r else ()) + (wake_w, sock):
            if s is not None: _close_quietly(s)
        if sock is not None: self._unlink_owned_endpoint(ident, token_bytes)
        if release_lock: self.release_lock()

    def _refuse(self, reason: str) -> None:
        with self._lock: self.refused.append(reason)

    def _admitted(self, cred: PeerCred) -> bool:
        try: return self._admit(cred) is True  # type: ignore[misc]
        except Exception: return False  # noqa: BLE001

    def _refuse_conn(self, conn: socket.socket, reason: str, frame: bytes | None = None) -> None:
        self._refuse(reason)
        if frame is not None:
            _send_nowait(conn, frame)
            with contextlib.suppress(OSError): conn.shutdown(socket.SHUT_WR)
        _close_quietly(conn)

    def _accept_loop(self, selector: selectors.BaseSelector | None = None, published: list[bool] | None = None) -> None:
        if published is not None:
            with self._lock:  # start() holds the lock until it has published us or rolled back (even after a spawn)
                if not published: return  # rolled back: its reservation, sockets and lock were never ours
        sock, wake_r = self._sock, self._wake_r
        try:
            _mod._apply_worker_qos()
            if sock is None or wake_r is None: return  # close() finished first; finally still retires our reservation
            if selector is None:
                selector = _mod._accept_selector(sock, wake_r, _WAKE)
            while not self._stop.is_set():
                wait = _ACCEPT_POLL_S
                if self._auth_stage:
                    wait = max(0.0, min(wait, next(iter(self._auth_stage.values())).deadline - time.monotonic()))
                try:
                    ready = selector.select(wait)
                except (OSError, ValueError):
                    if self._stop.is_set(): return
                    continue
                for key, _ in ready:
                    if key.data is _WAKE: return
                    if key.data is None:
                        self._accept_one(sock, selector)
                    elif key.data.stage_id in self._auth_stage:
                        self._read_auth_staged(key.data, selector)
                self._expire_auth(selector)
        finally:
            try:
                if selector is not None:
                    for staged in list(self._auth_stage.values()):
                        with contextlib.suppress(Exception): self._drop_auth(staged, selector)  # one never skips the rest
                    with contextlib.suppress(OSError, ValueError): selector.close()
            finally: self._release_wake_user()  # even on OSError(EMFILE) or a failing _drop_auth / selector.close()

    def _accept_one(self, sock: socket.socket, selector: selectors.BaseSelector) -> None:
        try: conn, addr = sock.accept()
        except OSError: return
        if not isinstance(addr, tuple) or not addr or addr[0] != "127.0.0.1":
            self._refuse_conn(conn, "non_loopback_peer")
            return
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.setblocking(False)
        except OSError:
            _close_quietly(conn)
            return
        self._next_stage_id += 1
        staged = _AuthStaged(self._next_stage_id, conn, time.monotonic() + self._auth_timeout_s)
        self._auth_stage[staged.stage_id] = staged
        if self._read_auth_staged(staged, selector) and staged.stage_id in self._auth_stage:
            try:
                selector.register(conn, selectors.EVENT_READ, staged)
                staged.registered = True
            except (OSError, ValueError):
                self._drop_auth(staged, selector)
        while len(self._auth_stage) > self._max_auth_pending:
            self._drop_auth(next(iter(self._auth_stage.values())), selector, "auth_stage_full")

    def _drop_auth(self, staged: _AuthStaged, selector: selectors.BaseSelector, reason: str | None = None) -> bool:
        self._unstage_auth(staged, selector)
        if reason is not None: self._refuse(reason)
        _close_quietly(staged.conn)
        return False

    def _read_auth_staged(self, staged: _AuthStaged, selector: selectors.BaseSelector) -> bool:
        buf = staged.buf
        for _ in range(2):
            if len(buf) >= HEADER.size:
                (length,) = HEADER.unpack_from(buf)
                if length == 0 or length > AUTH_MAX_BYTES:
                    return self._drop_auth(staged, selector, "auth_frame_too_large")
                want = HEADER.size + length - len(buf)
            else:
                want = HEADER.size - len(buf)
            if want == 0: break
            try: chunk = staged.conn.recv(want)
            except (BlockingIOError, InterruptedError): return True
            except OSError: return self._drop_auth(staged, selector)
            if time.monotonic() >= staged.deadline: return self._drop_auth(staged, selector, "auth_timeout")
            if not chunk: return self._drop_auth(staged, selector)
            buf += chunk
            if len(chunk) < want:
                return True
        if len(buf) < HEADER.size or len(buf) < HEADER.size + HEADER.unpack_from(buf)[0]:
            return True
        self._unstage_auth(staged, selector)
        try:
            msg = decode_body(bytes(buf[HEADER.size:]))
        except FrameError:
            self._refuse_conn(staged.conn, "auth_bad_frame")
            return False
        import hmac
        nonce, proof = msg.get("nonce"), msg.get("proof")
        if (
            set(msg) != {"op", "nonce", "proof"} or msg.get("op") != AUTH_OP
            or not is_lower_hex(nonce, 32) or not is_lower_hex(proof, 64)
            or not hmac.compare_digest(
                proof.encode("ascii"), auth_proof(self._token_bytes, AUTH_CLIENT_DOMAIN, nonce).encode("ascii"),
            )
        ):
            self._refuse_conn(staged.conn, "auth_refused")
            return False
        server_ok_frame = encode_frame(
            {"ok": True, "op": AUTH_OP, "proof": auth_proof(self._token_bytes, AUTH_SERVER_DOMAIN, nonce)}
        )
        self._dispatch_authenticated(staged.conn, server_ok_frame)
        return False

    def _unstage_auth(self, staged: _AuthStaged, selector: selectors.BaseSelector) -> None:
        self._auth_stage.pop(staged.stage_id, None)
        if staged.registered:
            staged.registered = False
            with contextlib.suppress(KeyError, ValueError, OSError): selector.unregister(staged.conn)

    def _expire_auth(self, selector: selectors.BaseSelector) -> None:
        now = time.monotonic()
        while self._auth_stage and next(iter(self._auth_stage.values())).deadline <= now:
            self._drop_auth(next(iter(self._auth_stage.values())), selector, "auth_timeout")

    def _dispatch_authenticated(self, conn: socket.socket, auth_ok_frame: bytes) -> None:
        cred = PeerCred(pid=None, uid=self._uid, gid=self._gid)
        if self._admit is not None and not self._admitted(cred):
            self._refuse_conn(conn, "not_admitted", NOT_ADMITTED_FRAME); return
        if not self._slots.acquire(blocking=False):
            self._refuse_conn(conn, "max_connections", BUSY_FRAME); return
        patched = threading.Thread is not _REAL_THREAD_CLS or threading.Thread.start is not _REAL_THREAD_START
        started, worker, counted = False, None, False
        try:
            rem = auth_ok_frame
            if not patched and rem:
                try:
                    sent = conn.send(rem)
                    if sent > 0: rem = rem[sent:]
                except (BlockingIOError, InterruptedError): pass
                except OSError: return
            try: conn.setblocking(True)
            except OSError: return
            with self._lock:
                self.accepted += 1
                self._next_conn_id += 1
                connection = Connection(
                    conn_id=self._next_conn_id, peer=cred,
                    state={"transport": TRANSPORT_LOOPBACK_AUTH, "auth": "mutual_hmac_sha256"},
                )
                self._conns.add(conn)
                self._wake_users, counted = self._wake_users + 1, True
            if patched:
                worker = threading.Thread(
                    target=self._serve, args=(conn, connection, rem), name="local-control-conn", daemon=True,
                )
                with self._lock: self._workers.add(worker)
                try: worker.start()
                except RuntimeError: self._refuse("worker_start_failed"); return
            else:
                try: self._worker_pool.submit(self._serve, conn, connection, rem)
                except RuntimeError: self._refuse("worker_start_failed"); return
            started = True
        finally:
            if not started:
                if counted: self._release_wake_user(worker, conn)
                self._slots.release(); _close_quietly(conn)

    def _restore_timeout(self, conn: socket.socket) -> None:
        with contextlib.suppress(OSError): conn.settimeout(self._idle_timeout_s)

    def _serve_one(self, conn: socket.socket, connection: Connection, buf: bytearray, timeout_dirty: bool,
                   *, nonblocking: bool = False) -> tuple[bool, bool]:
        # nonblocking (Win32): the caller's select() is the only readiness wait; a partial frame falls back to a
        # bounded timeout read (timeout_dirty), and the reply restores non-blocking mode once it is written.
        try:
            if timeout_dirty and not nonblocking:
                conn.settimeout(self._idle_timeout_s)
                timeout_dirty = False
            request, timeout_dirty = _mod._read_frame_fast(
                conn, buf, max_bytes=self._max_frame_bytes, timeout_s=self._idle_timeout_s, nonblocking=nonblocking,
            )
        except (BlockingIOError, InterruptedError):  # nonblocking: spurious readiness, back to select()
            return (True, False) if nonblocking else (False, timeout_dirty)
        except FrameError as exc:
            if nonblocking or timeout_dirty: self._restore_timeout(conn)
            _send_quietly(conn, {"ok": False, "error": {"code": "request_invalid", "detail": str(exc)}})
            return False, timeout_dirty
        except OSError:
            return False, timeout_dirty
        if request is None: return False, timeout_dirty
        try:
            response = self._handler(request, connection)
            if not isinstance(response, dict): raise TypeError("handler returned a non-object")
        except Exception:  # noqa: BLE001
            response = {"ok": False, "error": {"code": "internal_error"}}
        response = _handler_reply(response)
        echo = {"id": request["id"]} if "id" in request else {}
        if echo and "id" not in response: response = {**response, **echo}
        try:
            if timeout_dirty:
                conn.settimeout(self._idle_timeout_s); timeout_dirty = False
                write_frame(conn, response, max_bytes=self._max_frame_bytes)
                if nonblocking: conn.setblocking(False)
            elif nonblocking:  # one send() of the encoded frame; only a short write waits (bounded) for the rest
                frame = encode_frame(response, max_bytes=self._max_frame_bytes)
                try: sent = conn.send(frame)
                except (BlockingIOError, InterruptedError): sent = 0
                if sent < len(frame):
                    conn.settimeout(self._idle_timeout_s)
                    conn.sendall(frame[sent:])
                    conn.setblocking(False)
            else:
                write_frame(conn, response, max_bytes=self._max_frame_bytes)
            return True, False
        except FrameError:
            if nonblocking: self._restore_timeout(conn)
            _send_quietly(conn, {"ok": False, "error": {"code": "reply_too_large"}, **echo})
        except (TypeError, ValueError):
            if nonblocking: self._restore_timeout(conn)
            _send_quietly(conn, {"ok": False, "error": {"code": "internal_error"}, **echo})
        except OSError: pass
        return False, timeout_dirty

    def _serve(self, conn: socket.socket, connection: Connection, auth_ok_frame: bytes) -> None:
        wake_r, buf, dirty = self._wake_r, bytearray(), False
        win_nb = sys.platform == "win32"  # select() below is then the only readiness wait on recv and send
        sel = None
        try:
            try:
                if not win_nb: sel = selectors.DefaultSelector()  # OSError(EMFILE) still releases slot and wake user
                if auth_ok_frame:
                    conn.settimeout(self._auth_timeout_s)
                    conn.sendall(auth_ok_frame)
                if win_nb: conn.setblocking(False)
                else: conn.settimeout(self._idle_timeout_s)
                if sel is not None:
                    sel.register(conn, selectors.EVENT_READ, conn)
                    if wake_r is not None: sel.register(wake_r, selectors.EVENT_READ, _WAKE)
            except (OSError, ValueError): return
            wait_socks = (conn, wake_r) if wake_r is not None else (conn,)
            while not self._stop.is_set():
                if not buf:
                    try:
                        if sel is None:
                            rlist, _, _ = select.select(wait_socks, (), (), self._idle_timeout_s)
                            if not rlist or self._stop.is_set() or (wake_r is not None and wake_r in rlist): return
                        else:
                            ready = sel.select(self._idle_timeout_s)
                            if not ready or self._stop.is_set() or any(k.data is _WAKE for k, _ in ready): return
                    except (OSError, ValueError): return
                ok, dirty = self._serve_one(conn, connection, buf, dirty, nonblocking=win_nb)
                if not ok: return
        finally:
            try:
                if sel is not None:
                    with contextlib.suppress(OSError, ValueError): sel.close()
                _close_quietly(conn)
            finally:
                self._slots.release(); self._release_wake_user(threading.current_thread(), conn)

class LocalControlServer:
    """Unified cross-OS local control server (AF_UNIX on POSIX, authenticated loopback on Windows)."""

    SUPPORTS_DEFERRED_LOCK_RELEASE = True

    def __init__(
        self, directory: str | os.PathLike[str], handler: Handler, *, transport: str = "auto",
        name: str | None = None, max_connections: int = DEFAULT_MAX_CONNECTIONS,
        idle_timeout_s: float = IDLE_TIMEOUT_S, auth_timeout_s: float = AUTH_TIMEOUT_S,
        max_frame_bytes: int = MAX_FRAME_BYTES, admit: Callable[[PeerCred], bool] | None = None,
        listen_backlog: int = 128, max_auth_pending: int = DEFAULT_MAX_AUTH_PENDING,
        platform: str | None = None, win32_api: object | None = None, **unix_kwargs: Any,
    ) -> None:
        self.transport_kind = select_transport_kind(transport, platform=platform)
        if self.transport_kind == TRANSPORT_UNIX:
            self._backend: Any = UnixControlServer(
                directory, handler, name=DEFAULT_SOCKET_NAME if name is None else name,
                max_connections=max_connections, idle_timeout_s=idle_timeout_s,
                max_frame_bytes=max_frame_bytes, admit=admit, listen_backlog=listen_backlog, **unix_kwargs,
            )
        else:
            self._backend = _LoopbackAuthServer(
                validate_local_path(directory, label="directory"), handler,
                name=ENDPOINT_FILE if name is None else name, max_connections=max_connections,
                idle_timeout_s=idle_timeout_s, auth_timeout_s=auth_timeout_s,
                max_frame_bytes=max_frame_bytes, admit=admit, listen_backlog=listen_backlog,
                max_auth_pending=max_auth_pending, win32_api=win32_api,
            )

    @property
    def path(self) -> str: return self._backend.path
    @property
    def endpoint_path(self) -> str: return self._backend.path
    @property
    def address(self) -> tuple[str, int] | None: return getattr(self._backend, "address", None)
    @property
    def accepted(self) -> int: return self._backend.accepted
    @property
    def refused(self) -> list[str]: return self._backend.refused
    def acquire_lock(self) -> None: self._backend.acquire_lock()
    def release_lock(self) -> None: self._backend.release_lock()
    def start(self) -> None: self._backend.start()
    def close(self, *, release_lock: bool = True) -> None: self._backend.close(release_lock=release_lock)
    def __enter__(self) -> LocalControlServer: self.start(); return self
    def __exit__(self, *exc: object) -> None: self.close()


class LocalControlClient:
    """Unified cross-OS keep-alive local control client (thread-safe on 3.14t)."""

    _sock_timeout_dirty: bool = True

    def __init__(
        self, endpoint_path: str | os.PathLike[str], *, timeout_s: float = 5.0,
        max_frame_bytes: int = MAX_FRAME_BYTES, win32_api: object | None = None,
        _verified: dict[str, Any] | None = None, **unix_kwargs: Any,
    ) -> None:
        self._timeout_s, self._max_frame_bytes, self._lock = _seconds("timeout_s", timeout_s), max_frame_bytes, threading.Lock()
        info = check_local_endpoint(endpoint_path, api=win32_api) if _verified is None else _verified
        self.path, self.transport_kind = info["path"], info["transport"]
        self._unix: UnixControlClient | None = None
        self._sock, self._rbuf, self._sock_timeout_dirty = None, bytearray(), False
        if self.transport_kind == TRANSPORT_UNIX:
            self._unix = UnixControlClient(self.path, timeout_s=self._timeout_s, max_frame_bytes=max_frame_bytes, **unix_kwargs)
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            t0 = time.monotonic()
            win_fast = sys.platform == "win32" and self._timeout_s >= 25.0
            if not win_fast: sock.settimeout(self._timeout_s)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.connect((info["host"], info["port"]))
            if win_fast: sock.settimeout(self._timeout_s)
            if sock.getpeername() != ("127.0.0.1", info["port"]): raise RemoteBindRefused("remote_bind_refused: unexpected peer endpoint")
            import hmac
            token_bytes, nonce = info["token"].encode("ascii"), os.urandom(16).hex()
            c_proof = auth_proof(token_bytes, AUTH_CLIENT_DOMAIN, nonce)
            expected_s_proof = auth_proof(token_bytes, AUTH_SERVER_DOMAIN, nonce).encode("ascii")
            write_frame(sock, {"op": AUTH_OP, "nonce": nonce, "proof": c_proof}, max_bytes=AUTH_MAX_BYTES)
            dl = (t0 + self._timeout_s) if (time.monotonic() - t0) > 0.05 * self._timeout_s else None
            try:
                raw_reply, self._sock_timeout_dirty = _mod._read_frame_fast(
                    sock, self._rbuf, max_bytes=MAX_FRAME_BYTES, timeout_s=self._timeout_s,
                    deadline=dl, fallback_deadline=t0 + self._timeout_s,
                )
                reply = _mod._check_reply(raw_reply)
            except TransportRefused: raise
            except ConnectionError: raise PeerRefused("auth_refused") from None
            s_proof = reply.get("proof")
            if (set(reply) != {"ok", "op", "proof"} or reply.get("ok") is not True or reply.get("op") != AUTH_OP
                    or not is_lower_hex(s_proof, 64) or not hmac.compare_digest(s_proof.encode("ascii"), expected_s_proof)):
                raise PeerRefused("auth_server_proof_invalid")
        except BaseException:
            sock.close(); raise
        self._sock = sock

    def is_idle_healthy(self) -> bool:
        """True iff this idle keep-alive client's socket has no pending EOF, error, or unread bytes."""
        unix = self._unix
        with (unix._lock if unix is not None else self._lock):
            if unix is None and self._rbuf: return False
            return _mod._is_socket_idle_healthy(unix._sock if unix is not None else self._sock)

    def _send_encoded(
        self, sock: socket.socket, frame: bytes, *, track_first: bool,
        deadline: float | None = None,
    ) -> float | None:
        total, sent, view = len(frame), 0, None
        while sent < total:
            if sent and deadline is None:
                deadline = dl if (dl := getattr(self, "_req_deadline", None)) is not None else (time.monotonic() + getattr(self, "_timeout_s", 60.0))
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0: raise TimeoutError("control write timeout")
                sock.settimeout(rem); self._sock_timeout_dirty = True
            chunk = frame if (sent == 0 and total <= 65536) else (view := view or memoryview(frame))[sent:sent + 65536]
            try: written = sock.send(chunk)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                if sent == 0 and track_first: raise _StaleBeforeSendError("peer closed idle socket before send") from None
                raise
            if written == 0:
                if sent == 0 and track_first: raise _StaleBeforeSendError("peer closed idle socket before send")
                raise ConnectionError("socket connection broken")
            sent += written
        return deadline

    def _request_encoded(self, message: Message, encoded: bytes, *, track_first: bool = False) -> Message:
        unix = self._unix
        with (unix._lock if unix is not None else self._lock):
            sock = unix._sock if unix is not None else self._sock
            if sock is None: raise ConnectionError("client closed")
            try:
                expected_id = (True, message["id"]) if "id" in message else (False, None)
                req_start = time.monotonic(); req_dl = req_start + self._timeout_s
                if unix is not None:
                    sock.settimeout(self._timeout_s)
                    try: self._send_encoded(sock, encoded, track_first=track_first, deadline=req_dl)
                    except OSError as exc:
                        if not isinstance(exc, TimeoutError) and (refusal := _pending_refusal(sock)) is not None: raise refusal from None
                        raise
                    return _mod._read_and_check_reply(sock, max_bytes=self._max_frame_bytes, deadline=req_dl, expected_id=expected_id)
                if getattr(self, "_sock_timeout_dirty", False): sock.settimeout(self._timeout_s); self._sock_timeout_dirty = False
                self._req_deadline = req_dl
                try: deadline = self._send_encoded(sock, encoded, track_first=track_first, deadline=(req_dl if len(encoded) > 32768 else None))
                finally: self._req_deadline = None
                rbuf = getattr(self, "_rbuf", None)
                if rbuf is None: rbuf = self._rbuf = bytearray()
                if deadline is None and (time.monotonic() - req_start) > 0.05 * self._timeout_s: deadline = req_dl
                reply, r_dirty = _mod._read_frame_fast(sock, rbuf, max_bytes=self._max_frame_bytes, timeout_s=self._timeout_s, deadline=deadline, fallback_deadline=req_dl)
                if r_dirty: self._sock_timeout_dirty = True
                return _mod._check_reply(reply, expected_id)
            except BaseException:
                if unix is not None: unix._sock = None
                else: self._sock = None
                sock.close(); raise

    def request(self, message: Message) -> Message:
        if self._unix is not None: return self._unix.request(message)
        return self._request_encoded(message, encode_frame(message, max_bytes=self._max_frame_bytes), track_first=False)

    def close(self) -> None:
        if self._unix is not None: self._unix.close(); return
        with self._lock: sock, self._sock = self._sock, None
        if sock is not None: sock.close()

    def __enter__(self) -> LocalControlClient: return self
    def __exit__(self, *exc: object) -> None: self.close()


class CheckedLocalControlAPI:
    """Thread-safe keep-alive control API client with mandatory per-call ACL and frame pre-validation."""

    def __init__(
        self, path: str | os.PathLike[str], *, timeout_s: float = 60.0,
        max_frame_bytes: int = MAX_FRAME_BYTES, win32_api: object | None = None,
        max_idle: int = DEFAULT_CHECKED_MAX_IDLE, idle_ttl_s: float = DEFAULT_CHECKED_IDLE_TTL_S,
        caller_grant: str | None = None,
    ) -> None:
        if isinstance(max_idle, bool) or not isinstance(max_idle, int) or max_idle < 0:
            raise ValueError("max_idle must be a non-negative int")
        self.path, self._timeout_s = os.fspath(path), _seconds("timeout_s", timeout_s)
        self._max_frame_bytes, self._win32_api, self._caller_grant = max_frame_bytes, win32_api, caller_grant
        self._max_idle, self._idle_ttl_s = max_idle, _seconds("idle_ttl_s", idle_ttl_s)
        self._lock, self._idle, self._epoch, self._closed = threading.Lock(), [], 0, False
        self._last_fp: tuple[Any, ...] | None = None
        self._finalizer = weakref.finalize(self, _mod._close_idle_bucket, self._idle, self._lock)

    def _drop_idle(self, *, mark_closed: bool = False) -> None:
        with self._lock:
            if mark_closed: self._closed = True
            self._epoch += 1; self._last_fp = None
            clients = [entry[1] for entry in self._idle]
            self._idle.clear()
        _mod._close_clients(clients)

    def _sync_epoch_locked(self, fp: tuple[Any, ...], stale: list[LocalControlClient]) -> int:
        if self._last_fp is not None and self._last_fp != fp:
            self._epoch += 1
            stale.extend(entry[1] for entry in self._idle)
            self._idle.clear()
        self._last_fp = fp
        return self._epoch

    def _checkout(self, fp: tuple[Any, ...]) -> tuple[LocalControlClient | None, int]:
        stale, chosen, now = [], None, time.monotonic()
        with self._lock:
            epoch = self._sync_epoch_locked(fp, stale)
            while self._idle:
                _efp, cand, stored_at = self._idle.pop()
                if now - stored_at < self._idle_ttl_s and cand.is_idle_healthy():
                    chosen = cand; break
                stale.append(cand)
        _mod._close_clients(stale)
        return chosen, epoch

    def _sync_epoch(self, fp: tuple[Any, ...]) -> int:
        stale: list[LocalControlClient] = []
        with self._lock: epoch = self._sync_epoch_locked(fp, stale)
        _mod._close_clients(stale)
        return epoch

    def _checkin(self, fp: tuple[Any, ...], client: LocalControlClient, checkout_epoch: int) -> None:
        clean = (client._sock is not None and not client._rbuf) if (type(client) is LocalControlClient and client._unix is None) else client.is_idle_healthy()
        if self._max_idle <= 0 or not clean:
            client.close(); return
        with self._lock:
            if not self._closed and self._epoch == checkout_epoch and self._last_fp == fp and len(self._idle) < self._max_idle:
                self._idle.append((fp, client, time.monotonic())); return
        client.close()

    def _check_endpoint(self) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        try:
            return check_local_endpoint(self.path, api=self._win32_api), None
        except PlatformNotSupported:
            self._drop_idle(); return None, _mod._unavail("platform_unsupported")
        except (TransportRefused, OSError) as exc:
            self._drop_idle(); return None, _mod._unavail(f"endpoint_check:{exc}")

    def _open_verified(self, info: dict[str, Any]) -> LocalControlClient:
        return LocalControlClient(
            self.path, timeout_s=self._timeout_s, max_frame_bytes=self._max_frame_bytes,
            win32_api=self._win32_api, _verified=info,
        )

    def close(self) -> None: self._drop_idle(mark_closed=True)
    def __enter__(self) -> CheckedLocalControlAPI: return self
    def __exit__(self, *exc: object) -> None: self.close()

    def call(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        info, err_reply = self._check_endpoint()
        if err_reply is not None or info is None:
            return err_reply or _mod._unavail("endpoint_check:unknown")
        if params is not None and not isinstance(params, Mapping):
            return _mod._unavail("request:params_not_an_object")
        message: Message = {"op": "control", "method": method, "params": dict(params or {})}
        if self._caller_grant is not None:
            message["caller_grant"] = self._caller_grant
        try:
            encoded = encode_frame(message, max_bytes=self._max_frame_bytes)
        except FrameError as exc:
            return _mod._unavail(f"request:{exc}")
        except (ValueError, TypeError) as exc:
            return _mod._unavail(f"request:frame_unencodable:{type(exc).__name__}")
        fp = _mod._endpoint_fingerprint(info)
        client, checkout_epoch = self._checkout(fp)
        reused = client is not None
        if client is None:
            try: client = self._open_verified(info)
            except (PlatformNotSupported, TransportBusy, PeerNotAdmitted, OSError, TransportRefused) as err:
                return _mod._map_call_err(err, "connect")
        try:
            reply = client._request_encoded(message, encoded, track_first=reused)
        except _StaleBeforeSendError:
            client.close()
            info, err_reply = self._check_endpoint()
            if err_reply is not None or info is None:
                return err_reply or _mod._unavail("endpoint_check:unknown")
            fp = _mod._endpoint_fingerprint(info)
            checkout_epoch = self._sync_epoch(fp)
            try: client = self._open_verified(info)
            except (PlatformNotSupported, TransportBusy, PeerNotAdmitted, OSError, TransportRefused) as err:
                return _mod._map_call_err(err, "connect")
            try: reply = client._request_encoded(message, encoded, track_first=False)
            except (TransportBusy, PeerNotAdmitted, OSError, TransportRefused) as err:
                client.close(); return _mod._map_call_err(err, "request", delivered="unknown")
        except (TransportBusy, PeerNotAdmitted, OSError, TransportRefused) as err:
            client.close(); return _mod._map_call_err(err, "request", delivered="unknown")
        result = reply.get("result") if reply.get("ok") is True else None
        if isinstance(result, dict) and isinstance(result.get("code"), str):
            self._checkin(fp, client, checkout_epoch)
            return result
        client.close()
        error = reply.get("error")
        code = error.get("code") if isinstance(error, dict) else None
        return _mod._unavail(f"daemon:{code if isinstance(code, str) else 'invalid_reply'}", delivered=True)


__all__ = [
    "AUTH_MAX_BYTES", "AUTH_OP", "AUTH_TIMEOUT_S", "CheckedLocalControlAPI", "ENDPOINT_FILE",
    "ENDPOINT_VERSION", "LocalControlClient", "LocalControlServer", "MAX_ENDPOINT_FILE_BYTES",
    "TRANSPORT_LOOPBACK_AUTH", "TRANSPORT_UNIX", "check_local_endpoint", "local_endpoint_path", "select_transport_kind",
]
