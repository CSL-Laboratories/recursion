"""Daemon-owned loopback socket for the shared GUI. No remote bind or auth bypass.

The control transport and device door are injected by the control-API adapter
(``control_adapter.compose_control`` in the running daemon). Constructed without
them, authentication refuses every request and the fallback transport reports
unavailable, never an invented empty route inventory.

Any local uid can connect to 127.0.0.1, and the Host and token checks run only after the
headers arrive. So each connection gets its own thread, the request line and headers must
arrive within ``HEADER_DEADLINE_S`` of the accept however the bytes are spaced, and the
number of threads is bounded: when every one is taken, the connection that has been sending
headers longest is closed to make room (ADV1-3). One slow client cannot hold the page or
its Stop.

Stop has capacity of its own (ADV2-3): when every request thread is busy answering (a slow
operator plugin, say), up to ``STOP_RESERVED_THREADS`` more connections are still read, and
only a Stop (``POST /stop``, or the workspace's ``POST /api/workspace/stop``) is answered on
them; any other request there gets 503. So busy read
threads never refuse a Stop (PRODUCT.md d84cdd26, 3.4 S6: Stop on every surface).

A Stop that had already arrived when its connection was closed to make room is carried out
all the same, under that same allowance; only its answer is lost. Any other request on such a
connection is dropped. A request body that ends before its ``Content-Length`` is refused by
the page (``gui.surface``), so a Stop cut short this way names no run at all.
"""
from collections.abc import Mapping
import io
import socket
from socketserver import TCPServer, ThreadingMixIn
from threading import Lock, Thread
import time
from wsgiref.simple_server import ServerHandler, WSGIRequestHandler, WSGIServer
from urllib.parse import unquote

from recursion_core.gui import compose
from recursion_core.gui.client import ControlClient, ControlError
from recursion_core.gui.workspace import STOP_PATH as WORKSPACE_STOP_PATH


def _unavailable(*_):
    raise ControlError("control_api_not_attached")


def _unpaired(_):
    return False


def _snapshot(plugin):
    """Materialise one plugin's panels and required subjects once.

    Validation at construction and the served application at bind must see the same
    declarations, so one-shot iterables (generators) are read exactly once here.
    """
    if not isinstance(plugin, Mapping):
        raise ValueError("plugin must be a mapping")
    snapshot = dict(plugin)
    if "panels" in snapshot:
        snapshot["panels"] = tuple(dict(p) if isinstance(p, Mapping) else p for p in snapshot["panels"])
    if "required" in snapshot:
        snapshot["required"] = {cls: tuple(subjects) for cls, subjects in snapshot["required"].items()}
    return snapshot


MAX_REQUEST_THREADS = 16
STOP_RESERVED_THREADS = 2  # beyond MAX_REQUEST_THREADS, for a POST to one of STOP_PATHS only
# The operator page's Stop and the workspace's Stop (gui.workspace): both go to the control API's run Stop.
STOP_PATHS = frozenset({"/stop", WORKSPACE_STOP_PATH})
RECV_TIMEOUT_S = 2.0      # one read or write
HEADER_DEADLINE_S = 5.0   # the request line and every header, from the accept
BODY_DEADLINE_S = 10.0    # the rest of the request, once the headers are in
MAX_LIVE_THREADS = 64     # connection threads alive at once, those of connections closed to make room included
DRAIN_CAP_BYTES = 1 << 20  # unread request bytes read and dropped after the answer, at most
DRAIN_DEADLINE_S = 1.0     # and for at most this long, from the end of the answer
MAX_DRAIN_THREADS = 8      # connections drained at once; past this a connection is not drained
KEEPALIVE_IDLE_S = 2.0     # max idle wait between requests on a persistent HTTP/1.1 connection
MAX_KEEPALIVE_REQUESTS = 256  # max requests served on one persistent HTTP/1.1 connection
LISTEN_BACKLOG = 64        # TCP listen queue size (avoids burst SYN resets on busy runners)


class _DeadlineReader(io.RawIOBase):
    """Socket reads that stop at a whole-request deadline, not only at a per-read timeout."""

    def __init__(self, sock, deadline):
        self._sock, self.deadline = sock, deadline

    def readable(self):
        return True

    def readinto(self, buffer):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("request deadline")
        self._sock.settimeout(min(left, RECV_TIMEOUT_S))
        return self._sock.recv_into(buffer)


def _drain_after_answer(sock, deadline, cap=DRAIN_CAP_BYTES):
    """RFC 9112 section 9.6: end the write side, then read and drop what the client still sends.

    The page answers a POST before it reads the body when it refuses the device, the Origin, the
    method or the length. Letting go of the socket with those bytes unread aborts it: the host sends
    a reset, and on Windows the reset also drops the answer the client has not read yet. Bounded by
    ``cap`` bytes and an absolute ``deadline``, so a client that keeps sending cannot hold the thread.
    Only this connection's own thread calls it, on its own socket.
    """
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        return  # the client is gone
    scratch = bytearray(min(65536, cap))
    while cap > 0:
        left = deadline - time.monotonic()
        if left <= 0:
            return
        try:
            sock.settimeout(left)
            got = sock.recv_into(scratch, min(len(scratch), cap))
        except OSError:
            return
        if not got:
            return
        cap -= got


class _BoundedInput:
    """WSGI input wrapper that never reads past ``Content-Length`` and records exact consumption."""

    def __init__(self, rfile, length):
        self._rfile = rfile
        self.remaining = length  # int >= 0 when Content-Length is exact, else None

    def read(self, size=-1):
        if self.remaining is None:
            return self._rfile.read(size)
        if self.remaining <= 0 or size == 0:
            return b""
        want = self.remaining if (size is None or size < 0) else min(size, self.remaining)
        data = self._rfile.read(want)
        self.remaining -= len(data)
        return data

    def readline(self, size=-1):
        if self.remaining is None:
            return self._rfile.readline(size)
        if self.remaining <= 0 or size == 0:
            return b""
        want = self.remaining if (size is None or size < 0) else min(size, self.remaining)
        data = self._rfile.readline(want)
        self.remaining -= len(data)
        return data


class _AnswerWriter(io.BufferedIOBase):
    """The connection's writes, as ``socketserver`` makes them, noting whether any answer byte went out."""

    def __init__(self, sock):
        self._sock, self.sent = sock, False
        self._buf = bytearray()
        self._buffering = False

    def writable(self):
        return True

    def write(self, data):
        with memoryview(data) as view:
            n = view.nbytes
            if self._buffering:
                self._buf += view
        if self._buffering:
            if len(self._buf) >= 65536:
                self.flush()
            return n
        self._sock.sendall(data)
        self.sent = True
        return n

    def flush(self):
        if self._buf:
            payload = bytes(self._buf)
            self._buf.clear()
            self._sock.sendall(payload)
            self.sent = True


class _WsgiHandler(ServerHandler):
    """WSGI handler that coalesces headers+body and negotiates opt-in HTTP/1.1 keep-alive."""

    def __init__(self, stdin, stdout, stderr, environ, *, want_keepalive=False, body_input=None, can_keepalive=None):
        super().__init__(stdin, stdout, stderr, environ, multithread=False)
        self.http_version = "1.1" if want_keepalive else "1.0"
        self._want_keepalive = want_keepalive
        self._body_input = body_input
        self._can_keepalive = can_keepalive
        self.keep_alive = False

    def cleanup_headers(self):
        super().cleanup_headers()
        if not self._want_keepalive:
            return
        try:
            code = int(self.status.split(" ", 1)[0])
        except (AttributeError, ValueError, IndexError):
            code = 500
        body_done = self._body_input is not None and self._body_input.remaining == 0
        allowed = (
            200 <= code < 400 and code not in (204, 304)
            and "Content-Length" in self.headers
            and body_done
            and (self._can_keepalive is None or self._can_keepalive())
        )
        if allowed:
            self.headers["Connection"] = "keep-alive"
            self.keep_alive = True
        else:
            self.headers["Connection"] = "close"
            self.keep_alive = False


def _connection_tokens(headers):
    tokens = set()
    for raw in headers.get_all("Connection", ()):
        for item in raw.split(","):
            tok = item.strip().lower()
            if tok:
                tokens.add(tok)
    return tokens


def _declared_body_length(headers):
    raw = headers.get("Content-Length")
    if raw is None:
        return 0
    if type(raw) is str and raw.isascii() and raw.isdigit() and len(raw) <= 12:
        return int(raw)
    return None


class _Handler(WSGIRequestHandler):
    disable_nagle_algorithm = True

    def setup(self):
        super().setup()
        self.connection.settimeout(RECV_TIMEOUT_S)
        self.rfile.close()
        self._reader = _DeadlineReader(self.connection, time.monotonic() + HEADER_DEADLINE_S)
        self.rfile = io.BufferedReader(self._reader)

    def _want_keepalive(self):
        if self.request_version != "HTTP/1.1" or self.command not in ("GET", "POST"):
            return False
        tokens = _connection_tokens(self.headers)
        return "keep-alive" in tokens and "close" not in tokens

    def handle(self):
        self.wfile = self._answer = _AnswerWriter(self.connection)
        served = 0
        try:
            while served < MAX_KEEPALIVE_REQUESTS:
                self._answer.sent = False
                self._answer._buffering = False
                self._answer._buf.clear()
                self.raw_requestline = self.rfile.readline(65537)
                if not self.raw_requestline:
                    return
                if len(self.raw_requestline) > 65536:
                    self.requestline = ""
                    self.request_version = ""
                    self.command = ""
                    self.send_error(414)
                    return
                if served > 0:
                    self._reader.deadline = time.monotonic() + HEADER_DEADLINE_S
                if not self.parse_request():
                    return
                want_ka = (served + 1 < MAX_KEEPALIVE_REQUESTS) and self._want_keepalive()
                body_len = _declared_body_length(self.headers) if want_ka else None
                body_input = _BoundedInput(self.rfile, body_len) if want_ka else None
                wsgi_in = body_input if body_input is not None else self.rfile
                handler = _WsgiHandler(
                    wsgi_in, self.wfile, self.get_stderr(), self.get_environ(),
                    want_keepalive=want_ka,
                    body_input=body_input,
                    can_keepalive=lambda: self.server.can_keepalive(self.connection),
                )
                handler.request_handler = self
                self._answer._buffering = True
                try:
                    handler.run(self.server.get_app())
                    self.wfile.flush()
                finally:
                    self._answer._buffering = False
                served += 1
                if not handler.keep_alive:
                    return
                if not self.server.park_keepalive(self.connection):
                    return
                self._reader.deadline = time.monotonic() + KEEPALIVE_IDLE_S
        except OSError:
            pass  # a slow or vanished client: its deadline, its timeout or the server closed the read

    def parse_request(self):
        parsed = super().parse_request()
        if parsed and self.request_version == "HTTP/0.9":
            # A request line with no version: http.server reads no headers for it on 3.13 and later (a plain
            # dict stands in), so there is no Host or token to check. Refused before any header is read.
            self.send_error(400, "a request needs an HTTP version")
            return False
        if parsed and (len(self.headers.get_all("Content-Length", ())) > 1
                       or self.headers.get("Transfer-Encoding") is not None):
            # One Content-Length and no transfer coding: this server reads a body by its length only.
            self.send_error(400, "ambiguous request length")
            return False
        self._reader.deadline = time.monotonic() + BODY_DEADLINE_S
        if parsed and not self.server.headers_read(self.connection, self.command, self.path):
            self.send_error(503, "GUI busy: every request thread is answering; only Stop is taken now")
            return False
        return parsed

    def finish(self):
        try:
            super().finish()
        finally:
            # Only an answer that went out is worth reading on for, and never past the request deadline.
            deadline = min(time.monotonic() + DRAIN_DEADLINE_S, self._reader.deadline)
            if (self._answer.sent and deadline > time.monotonic()
                    and self.server.begin_drain(self.connection)):
                _drain_after_answer(self.connection, deadline)

    def log_message(self, *_):
        # Request paths may contain identifiers. Do not log them or device headers.
        pass


class _Server(ThreadingMixIn, WSGIServer):
    """One daemon thread per connection: ``MAX_REQUEST_THREADS``, plus ``STOP_RESERVED_THREADS`` for Stop.

    Once an answer has gone out, its thread drains the connection (``_drain_after_answer``) outside
    both of those: it gives up its slot first (``begin_drain``), and at most ``MAX_DRAIN_THREADS``
    connections drain at once, each for at most ``DRAIN_DEADLINE_S`` and never past its own request
    deadline. So the threads stay bounded (and still counted toward ``MAX_LIVE_THREADS`` until
    ``_forget`` runs when the thread ends), and a client that keeps its connection open after the
    answer holds nothing the page or its Stop needs. A connection that got no answer (a deadline, a
    client gone) or was evicted to make room is not drained at all.
    """
    daemon_threads = True
    request_queue_size = LISTEN_BACKLOG

    def __init__(self, *args):
        self._gate = Lock()
        self._live = 0        # connection threads started and not yet ended (MAX_LIVE_THREADS)
        self._reading = {}    # connections still sending headers, oldest first
        self._working = {}    # connections whose request is being answered -> is it a Stop
        self._draining = set()  # answered connections whose unread request bytes are being dropped
        self._evicted = set()   # connections shut to make room: never drained
        self._shutting_down = False
        super().__init__(*args)

    def server_bind(self):
        """Bind loopback directly without HTTPServer's blocking socket.getfqdn() reverse-DNS lookup."""
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]
        self.setup_environ()

    def process_request(self, request, client_address):
        evicted = None
        with self._gate:
            # A connection closed to make room keeps its thread until that thread sees the end of its read.
            # Past MAX_LIVE_THREADS a new connection is refused at once, so a flood of connects never grows the
            # threads without bound, whatever the platform does with a read on a shut socket.
            spare = self._live < MAX_LIVE_THREADS
            # Readers fill what answering leaves free, and never fewer than Stop's reserve.
            readers = max(MAX_REQUEST_THREADS - len(self._working), STOP_RESERVED_THREADS)
            full = not spare or len(self._reading) >= readers
            if full and spare and self._reading:
                evicted = next(iter(self._reading))
                del self._reading[evicted]
                self._evicted.add(evicted)
                full = False
            if not full:
                self._reading[request] = None
                self._live += 1
        if evicted is not None:
            try:
                evicted.shutdown(socket.SHUT_RDWR)  # its thread sees the end of the read and leaves
            except OSError:
                pass
        if full:  # no thread may start for it now: refuse this one, never queue it
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._forget(request)
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._forget(request)

    def headers_read(self, request, method, path):
        """Move a connection from reading to answering. False: no thread may answer it now.

        A connection that was evicted while its request was already here is not answered, with one
        exception: a Stop. A Stop the daemon has received is carried out, counted under Stop's own
        allowance like any other Stop and tracked until it is done. Its connection was shut when it
        was evicted, so its client sees a closed connection and no answer.
        """
        # Match wsgiref's PATH_INFO decoding before deciding whether Stop owns a slot.
        path_info = unquote(path.split("?", 1)[0], encoding="iso-8859-1")
        stop = method == "POST" and path_info in STOP_PATHS
        with self._gate:
            if request not in self._reading and not stop:
                return False  # evicted: never dispatch a buffered GET/POST past the thread cap
            limit = MAX_REQUEST_THREADS + STOP_RESERVED_THREADS if stop else MAX_REQUEST_THREADS
            if len(self._working) >= limit:
                return False
            self._reading.pop(request, None)  # an evicted Stop is no longer there
            self._working[request] = stop
            return True

    def begin_drain(self, request):
        """The answer is out: give up the connection's slot. True: its thread may drain it now.

        Its request thread (or its place in Stop's reserve) is free from here on, so a client that
        keeps its connection open after the answer holds no slot the page or its Stop needs. Its
        thread still counts toward ``_live`` until ``_forget`` runs when the thread ends. The drain
        has its own bound: a connection evicted to make room, or one past ``MAX_DRAIN_THREADS``, is
        let go at once with no drain.
        """
        with self._gate:
            self._reading.pop(request, None)
            self._working.pop(request, None)
            if self._shutting_down or request in self._evicted or len(self._draining) >= MAX_DRAIN_THREADS:
                return False
            self._draining.add(request)
            return True

    def can_keepalive(self, request):
        """True if ``request`` may stay open for a subsequent HTTP/1.1 request."""
        with self._gate:
            if self._shutting_down or request in self._evicted:
                return False
            # Never hold a keep-alive slot for Stop or encroach on Stop's reserved reader slots.
            if self._working.get(request):
                return False
            return len(self._reading) + max(0, len(self._working) - 1) < MAX_REQUEST_THREADS

    def park_keepalive(self, request):
        """Release the working slot and return an HTTP/1.1 connection to the evictable reader pool."""
        with self._gate:
            self._working.pop(request, None)
            if self._shutting_down or request in self._evicted:
                return False
            if len(self._reading) + len(self._working) >= MAX_REQUEST_THREADS:
                return False
            self._reading[request] = None
            return True

    def close_idle_connections(self):
        """Shut down idle reader/keep-alive sockets so server shutdown never waits on idle clients."""
        with self._gate:
            self._shutting_down = True
            idle = list(self._reading)
            self._reading.clear()
            self._evicted.update(idle)
        for sock in idle:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _forget(self, request):
        """Once for each connection given a thread: when that thread ends, or when it could not be started."""
        with self._gate:
            self._reading.pop(request, None)
            self._working.pop(request, None)
            self._draining.discard(request)
            self._evicted.discard(request)
            self._live -= 1


class LoopbackGUI:
    """Lifecycle belongs to the daemon; port=0 is available for local socket tests."""
    def __init__(self, client=None, door=None, *, plugins=(), port=8765):
        self.client = client if client is not None else ControlClient(_unavailable)
        self.door = door if door is not None else _unpaired
        self.plugins, self.port = tuple(_snapshot(p) for p in plugins), port
        self.server = self.thread = None
        # Validate plugin panels before any bind, so a bad registry fails at startup
        # even when the port is occupied and the bind is retried later. Both compose()
        # calls read the same snapshot, so generator-backed panels are not lost.
        compose(self.client, self.door, frozenset(), frozenset(), plugins=self.plugins)

    def __enter__(self):
        server = _Server(("127.0.0.1", self.port), _Handler)
        try:
            host = "127.0.0.1:%d" % server.server_port
            server.set_app(compose(self.client, self.door, {host}, {"http://" + host}, plugins=self.plugins))
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05},
                            name="recursion-loopback-gui", daemon=True)
            thread.start()
        except BaseException:
            server.server_close()
            raise
        self.server, self.thread = server, thread
        return self

    @property
    def address(self):
        return self.server.server_address

    def __exit__(self, *_):
        self.server.close_idle_connections()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
