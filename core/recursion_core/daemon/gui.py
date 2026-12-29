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
import re
import socket
from threading import Condition, Lock, Thread
import time
from urllib.parse import unquote

from recursion_core.daemon._win32_qos import opt_out_win32_ecoqos
from recursion_core.gui.client import ControlClient, ControlError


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
WORKSPACE_STOP_PATH = "/api/workspace/stop"  # gui.workspace.STOP_PATH; literal keeps boot lazy
STOP_PATHS = frozenset({"/stop", WORKSPACE_STOP_PATH})
RECV_TIMEOUT_S = 2.0      # one read or write
HEADER_DEADLINE_S = 5.0   # the request line and every header, from the accept
BODY_DEADLINE_S = 10.0    # the rest of the request, once the headers are in
MAX_LIVE_THREADS = 64     # connection threads alive at once, those of connections closed to make room included
DRAIN_CAP_BYTES = 1 << 20  # unread request bytes read and dropped after the answer, at most
DRAIN_DEADLINE_S = 1.0     # and for at most this long, from the end of the answer
MAX_DRAIN_THREADS = 8      # connections drained at once; past this a connection is not drained
KEEPALIVE_IDLE_S = 2.0     # max idle wait between requests on a persistent HTTP/1.1 connection
MAX_KEEPALIVE_REQUESTS = 512  # max requests served on one persistent HTTP/1.1 connection
LISTEN_BACKLOG = 64        # TCP listen queue size (avoids burst SYN resets on busy runners)


class _DeadlineReader(io.RawIOBase):
    """Socket reads that stop at a whole-request deadline, not only at a per-read timeout."""

    def __init__(self, sock, deadline):
        self._sock, self.deadline = sock, deadline
        self._last_timeout = None

    def readable(self):
        return True

    def readinto(self, buffer):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("request deadline")
        want = min(left, RECV_TIMEOUT_S)
        last = self._last_timeout
        if last is None or want < last or want > last + 0.15:
            self._sock.settimeout(want)
            self._last_timeout = want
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
        if self._buf and (not self._buffering or len(self._buf) >= 65536):
            self.flush_final()

    def flush_final(self):
        if self._buf:
            payload = bytes(self._buf)
            self._buf.clear()
            self._sock.sendall(payload)
            self.sent = True


_TCHAR_BYTES = frozenset(b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_BAD_HDR_VAL_RE = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
_BAD_REQ_LINE_RE = re.compile(rb"[\x00-\x1f\x7f]")
_MAX_HEADERS = 100
_MAX_HEADER_BYTES = 65536


def _connection_tokens(headers):
    tokens = set()
    for raw in headers.get_all("Connection", ()):
        for item in raw.split(","):
            tok = item.strip().lower()
            if tok:
                tokens.add(tok)
    return tokens


def _declared_body_length(headers):
    return _parse_raw_cl(headers.get("Content-Length"))


def _parse_raw_cl(raw):
    if raw is None:
        return 0
    if type(raw) is str and raw.isascii() and raw.isdigit() and len(raw) <= 12:
        return int(raw)
    return None


def _parse_http11_headers(rfile):
    """Strict RFC 9112 HTTP/1.1 header reader returning ('ok', headers, conn_close, body_len) or ('error', code, msg)."""
    headers, conn_close, count, total_bytes = {}, False, 0, 0
    while True:
        line = rfile.readline(65537)
        if not line:
            return ("eof", 0, "", None)
        if line in (b"\r\n", b"\n"):
            if "host" not in headers:
                conn_close = True
            body_len = _parse_raw_cl(headers.get("content-length"))
            if body_len is None:
                return ("error", 400, "Invalid Content-Length", None)
            return ("ok", headers, conn_close, body_len)
        if len(line) > 65536:
            return ("error", 431, "Header line too long", None)
        total_bytes += len(line)
        if total_bytes > _MAX_HEADER_BYTES:
            return ("error", 431, "Request Header Fields Too Large", None)
        count += 1
        if count > _MAX_HEADERS:
            return ("error", 431, "Too many headers", None)
        if line.endswith(b"\r\n"):
            raw = line[:-2]
        elif line.endswith(b"\n"):
            raw = line[:-1]
        else:
            return ("error", 400, "Malformed header line", None)
        colon = raw.find(b":")
        if colon <= 0:
            return ("error", 400, "Malformed header", None)
        name_b = raw[:colon]
        if not _TCHAR_BYTES.issuperset(name_b):
            return ("error", 400, "Invalid header name", None)
        val_b = raw[colon + 1:]
        if _BAD_HDR_VAL_RE.search(val_b) is not None or b"\r" in val_b:
            return ("error", 400, "Invalid header value", None)
        lname = name_b.decode("ascii").lower()
        val = val_b.decode("iso-8859-1").strip(" \t")
        if lname == "transfer-encoding":
            return ("error", 400, "ambiguous request length", None)
        if lname == "content-length":
            if "content-length" in headers:
                return ("error", 400, "ambiguous request length", None)
            headers["content-length"] = val
        elif lname == "host":
            if "host" in headers:
                conn_close = True
                headers["host"] = f"{headers['host']},{val}"
            else:
                headers["host"] = val
        else:
            if lname == "connection":
                for item in val.split(","):
                    if item.strip().lower() == "close":
                        conn_close = True
            prev = headers.get(lname)
            headers[lname] = val if prev is None else f"{prev},{val}"


_WSGI_LOCK = Lock()
_WSGI_READY = False
_WSGI_CACHE = {}  # filled once under _WSGI_LOCK before _WSGI_READY; read-only afterwards
_WSGI_ORDER = ("TCPServer", "ThreadingMixIn", "ServerHandler", "WSGIRequestHandler", "WSGIServer",
               "_WsgiHandler", "_Handler", "_Server")
_WSGI_EXPORTS = frozenset(_WSGI_ORDER)


def _ensure_wsgi():
    """Build the server classes on first use: importing this module loads no socketserver/wsgiref (GV-20).

    Double-checked under ``_WSGI_LOCK`` (free-threaded safe); dependencies are published first, ``_WSGI_READY`` last.
    Methods read this module's timeout and cap constants at call time, so patching them still applies."""
    global _WSGI_READY
    if _WSGI_READY:
        return
    with _WSGI_LOCK:
        if _WSGI_READY:
            return
        from socketserver import TCPServer, ThreadingMixIn
        from wsgiref.simple_server import ServerHandler, WSGIRequestHandler, WSGIServer
        class _WsgiHandler(ServerHandler):
            """WSGI handler that coalesces headers+body and negotiates RFC 9112 HTTP/1.1 keep-alive."""

            def __init__(self, stdin, stdout, stderr, environ, *, want_keepalive=False, body_input=None, can_keepalive=None):
                super().__init__(stdin, stdout, stderr, environ, multithread=True)
                self.http_version, self.keep_alive = ("1.1" if want_keepalive else "1.0"), False
                self._want_keepalive, self._body_input, self._can_keepalive = want_keepalive, body_input, can_keepalive

            def cleanup_headers(self):
                super().cleanup_headers()
                if not self._want_keepalive:
                    return
                try:
                    code = int(self.status.split(" ", 1)[0])
                except (AttributeError, ValueError, IndexError):
                    code = 500
                body_done = self._body_input is not None and self._body_input.remaining == 0
                allowed = bool(200 <= code < 400 and code not in (204, 304) and "Content-Length" in self.headers
                               and body_done and (self._can_keepalive is None or self._can_keepalive()))
                self.headers["Connection"], self.keep_alive = ("keep-alive" if allowed else "close"), allowed

        class _Handler(WSGIRequestHandler):
            def setup(self):
                super().setup()
                try:
                    self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                self.connection.settimeout(RECV_TIMEOUT_S)
                self.rfile.close()
                self._reader = _DeadlineReader(self.connection, time.monotonic() + HEADER_DEADLINE_S)
                self.rfile = io.BufferedReader(self._reader)

            def _want_keepalive(self):
                if self.request_version != "HTTP/1.1" or self.command not in ("GET", "POST"):
                    return False
                if len(self.headers.get_all("Host", ())) != 1:
                    return False
                return "close" not in _connection_tokens(self.headers)

            def _handle_fast_http11(self, command, path, served):
                """Strict fast-path HTTP/1.1 GET/POST parser + single-write WSGI dispatch."""
                self.command, self.path, self.request_version = command, path, "HTTP/1.1"
                self.requestline = f"{command} {path} HTTP/1.1"
                kind, payload, conn_close, body_len = _parse_http11_headers(self.rfile)
                if kind == "eof":
                    return False
                if kind == "error":
                    self.send_error(payload, conn_close)
                    return False
                headers = payload
                self._reader.deadline = time.monotonic() + BODY_DEADLINE_S
                if not self.server.headers_read(self.connection, command, path):
                    self.send_error(503, "GUI busy: every request thread is answering; only Stop is taken now")
                    return False
                want_ka = (served + 1 < MAX_KEEPALIVE_REQUESTS) and not conn_close
                cl_raw = headers.get("content-length")
                body_input = _BoundedInput(self.rfile, body_len) if body_len is not None else None
                wsgi_in = body_input if body_input is not None else self.rfile
                raw_path, _, query = path.partition("?")
                env = {
                    "REQUEST_METHOD": command, "SCRIPT_NAME": "", "PATH_INFO": unquote(raw_path, "iso-8859-1"),
                    "QUERY_STRING": query, "SERVER_NAME": self.server.server_name,
                    "SERVER_PORT": str(self.server.server_port), "SERVER_PROTOCOL": "HTTP/1.1",
                    "SERVER_SOFTWARE": self.server_version, "GATEWAY_INTERFACE": "CGI/1.1",
                    "REMOTE_ADDR": self.address_string(), "REMOTE_HOST": "",
                    "CONTENT_TYPE": headers.get("content-type", "text/plain"), "CONTENT_LENGTH": cl_raw if cl_raw else "",
                    "wsgi.version": (1, 0), "wsgi.url_scheme": "http", "wsgi.input": wsgi_in,
                    "wsgi.errors": self.get_stderr(), "wsgi.multithread": True,
                    "wsgi.multiprocess": False, "wsgi.run_once": False,
                }
                for lname, val in headers.items():
                    norm = lname.replace("-", "_").upper()
                    if norm in ("CONTENT_TYPE", "CONTENT_LENGTH"):
                        continue
                    key = "HTTP_" + norm
                    prev_val = env.get(key)
                    env[key] = val if prev_val is None else (prev_val + "," + val)

                status_box, resp_headers_box = [None], [None]
                extra_chunks = []

                def start_response(status, response_headers, exc_info=None):
                    if exc_info is not None:
                        try:
                            if self._answer.sent:
                                raise exc_info[1].with_traceback(exc_info[2])
                        finally:
                            exc_info = None
                    elif status_box[0] is not None:
                        raise AssertionError("Headers already set!")
                    if "\r" in status or "\n" in status:
                        raise ValueError("invalid WSGI status line")
                    hdrs = list(response_headers)
                    for k, v in hdrs:
                        if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
                            raise ValueError("invalid WSGI header")
                    status_box[0], resp_headers_box[0] = status, hdrs
                    return extra_chunks.append

                result = None
                try:
                    result = self.server.get_app()(env, start_response)
                    chunks = extra_chunks + [bytes(c) for c in result if c]
                except Exception:
                    if not self._answer.sent:
                        err_body = b"A server error occurred.  Please contact the administrator."
                        raw_err = (
                            b"HTTP/1.1 500 Internal Server Error\r\n"
                            b"Content-Type: text/plain\r\n"
                            b"Content-Length: " + str(len(err_body)).encode("ascii") + b"\r\n"
                            b"Connection: close\r\n\r\n" + err_body
                        )
                        self._answer.write(raw_err)
                        self._answer.flush_final()
                    return False
                finally:
                    close_fn = getattr(result, "close", None)
                    if callable(close_fn):
                        close_fn()

                status = status_box[0] or "500 Internal Server Error"
                resp_headers = resp_headers_box[0] or []
                try:
                    code = int(status.split(" ", 1)[0])
                except (AttributeError, ValueError, IndexError):
                    code = 500
                has_cl = any(k.lower() == "content-length" for k, _ in resp_headers)
                if not has_cl and len(chunks) <= 1:
                    total_len = sum(len(c) for c in chunks)
                    resp_headers.append(("Content-Length", str(total_len)))
                    has_cl = True
                body_done = body_input is not None and body_input.remaining == 0
                keep_alive = (want_ka and 200 <= code < 400 and code not in (204, 304) and has_cl and body_done
                              and self.server.can_keepalive(self.connection))
                out = bytearray()
                out += b"HTTP/1.1 " + status.encode("iso-8859-1") + b"\r\n"
                for k, v in resp_headers:
                    if k.lower() == "connection":
                        continue
                    out += k.encode("iso-8859-1") + b": " + v.encode("iso-8859-1") + b"\r\n"
                out += b"Connection: keep-alive\r\n\r\n" if keep_alive else b"Connection: close\r\n\r\n"
                for chunk in chunks:
                    out += chunk
                self._answer._buffering = False
                self._answer.write(out)
                self._answer.flush_final()
                return keep_alive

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
                            self.requestline = self.request_version = self.command = ""
                            self.send_error(414)
                            return
                        if served > 0:
                            self._reader.deadline = time.monotonic() + HEADER_DEADLINE_S
                        if self.raw_requestline.endswith(b"\r\n"):
                            raw_line = self.raw_requestline[:-2]
                        elif self.raw_requestline.endswith(b"\n"):
                            raw_line = self.raw_requestline[:-1]
                        else:
                            self.requestline = self.request_version = self.command = ""
                            self.send_error(400, "Malformed request line")
                            return
                        if _BAD_REQ_LINE_RE.search(raw_line) is not None:
                            self.requestline = self.request_version = self.command = ""
                            self.send_error(400, "Invalid control character in request line")
                            return
                        line_s = raw_line.decode("iso-8859-1")
                        if (
                            line_s.endswith(" HTTP/1.1")
                            and (line_s.startswith("POST ") or line_s.startswith("GET "))
                            and line_s.count(" ") == 2
                        ):
                            cmd, req_path, _ver = line_s.split(" ")
                            if not req_path or (not req_path.startswith("/") and req_path != "*"):
                                self.requestline, self.request_version, self.command = line_s, "HTTP/1.1", cmd
                                self.send_error(400, "Invalid request target")
                                return
                            keep_alive = self._handle_fast_http11(cmd, req_path, served)
                            served += 1
                            if not keep_alive:
                                return
                            if not self.server.park_keepalive(self.connection):
                                return
                            self._reader.deadline = time.monotonic() + KEEPALIVE_IDLE_S
                            continue
                        if not self.parse_request():
                            return
                        want_ka = (served + 1 < MAX_KEEPALIVE_REQUESTS) and self._want_keepalive()
                        body_len = _declared_body_length(self.headers) if want_ka else None
                        body_input = _BoundedInput(self.rfile, body_len) if want_ka else None
                        wsgi_in = body_input if body_input is not None else self.rfile
                        handler = globals()["_WsgiHandler"](
                            wsgi_in, self.wfile, self.get_stderr(), self.get_environ(),
                            want_keepalive=want_ka,
                            body_input=body_input,
                            can_keepalive=lambda: self.server.can_keepalive(self.connection),
                        )
                        handler.request_handler = self
                        self._answer._buffering = True
                        try:
                            handler.run(self.server.get_app())
                            self.wfile.flush_final()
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
                if parsed:
                    total_hdr_bytes = 0
                    for hname, hval in self.headers.items():
                        total_hdr_bytes += len(hname) + len(hval) + 4
                        if total_hdr_bytes > _MAX_HEADER_BYTES:
                            self.send_error(431, "Request Header Fields Too Large")
                            return False
                        if _BAD_HDR_VAL_RE.search(hval.encode("iso-8859-1", "replace")) is not None or "\r" in hval:
                            self.send_error(400, "Invalid header value")
                            return False
                if parsed and (len(self.headers.get_all("Content-Length", ())) > 1
                               or self.headers.get("Transfer-Encoding") is not None
                               or _declared_body_length(self.headers) is None):
                    # One valid Content-Length and no transfer coding; missing/duplicate Host is refused 403 + close.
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
            _shutting_down = False
            request_queue_size = LISTEN_BACKLOG

            def __init__(self, *args):
                self._gate = Condition(Lock())
                self._live = 0        # connection threads started and not yet ended (MAX_LIVE_THREADS)
                self._reading = {}    # connections still sending headers, oldest first
                self._working = {}    # connections whose request is being answered -> is it a Stop
                self._draining = set()  # answered connections whose unread request bytes are being dropped
                self._evicted = set()   # connections shut to make room: never drained
                self._shutting_down = False
                super().__init__(*args)

            def server_bind(self):
                """Bind loopback directly without HTTPServer's blocking socket.getfqdn() reverse-DNS lookup."""
                exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                self.allow_reuse_address = exclusive is None
                if exclusive is not None: self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
                globals()["TCPServer"].server_bind(self)
                self.server_name, self.server_port = self.server_address[:2]
                self.setup_environ()

            def process_request(self, request, client_address):
                evicted = None
                with self._gate:
                    # A connection closed to make room keeps its thread until that thread sees the end of its read.
                    # Past MAX_LIVE_THREADS a new connection is refused at once, so a flood of connects never grows the
                    # threads without bound, whatever the platform does with a read on a shut socket.
                    spare = not self._shutting_down and self._live < MAX_LIVE_THREADS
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
                    if (self._shutting_down or request not in self._reading) and not stop:
                        return False  # evicted: never dispatch a buffered GET/POST past the thread cap
                    limit = MAX_REQUEST_THREADS + STOP_RESERVED_THREADS if stop else MAX_REQUEST_THREADS
                    if len(self._working) >= limit:
                        return False
                    self._reading.pop(request, None)  # an evicted Stop is no longer there
                    self._working[request] = stop
                    return True

            def _release_working(self, request):
                # Called under _gate on every path out of a handler.
                self._working.pop(request, None)
                if self._shutting_down and not self._working:
                    self._gate.notify_all()

            def wait_for_handlers(self):
                with self._gate:
                    self._gate.wait_for(lambda: not self._working, timeout=2.0)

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
                    self._release_working(request)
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
                    self._release_working(request)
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
                    self._release_working(request)
                    self._draining.discard(request)
                    self._evicted.discard(request)
                    self._live -= 1
        for cls in (_WsgiHandler, _Handler, _Server):
            cls.__qualname__ = cls.__name__  # module-level names, as before the lazy move
        g, built = globals(), (TCPServer, ThreadingMixIn, ServerHandler, WSGIRequestHandler, WSGIServer,
                               _WsgiHandler, _Handler, _Server)
        _WSGI_CACHE.update(zip(_WSGI_ORDER, built, strict=True))  # never mutated after _WSGI_READY
        for name in _WSGI_ORDER:  # dependency order, _Server last
            g.setdefault(name, _WSGI_CACHE[name])
        _WSGI_READY = True


def __getattr__(name):
    """PEP 562: the server classes (and the stdlib names they need) exist once first asked for.

    A name deleted after publication (cold ``mock.patch(..., create=True)`` teardown) is restored from the cache."""
    if name in _WSGI_EXPORTS:
        _ensure_wsgi()
        return globals().setdefault(name, _WSGI_CACHE[name])
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | _WSGI_EXPORTS)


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
        from recursion_core.gui import compose
        compose(self.client, self.door, frozenset(), frozenset(), plugins=self.plugins)

    def __enter__(self):
        opt_out_win32_ecoqos()
        from recursion_core.gui import compose
        _ensure_wsgi()
        g = globals()
        for k, v in _WSGI_CACHE.items():  # restore names a cold mock.patch teardown deleted; live mocks win
            g.setdefault(k, v)
        server = g["_Server"](("127.0.0.1", self.port), g["_Handler"])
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
        self.server.wait_for_handlers()
