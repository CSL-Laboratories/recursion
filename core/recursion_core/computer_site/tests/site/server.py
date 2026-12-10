"""Two sealed local servers, each with a request log of its own.

Both bind 127.0.0.1 on a port the system picks (port 0), so two different origins exist without any
name lookup. Each server appends one JSON line per request to its own file before it answers, so a
test that has an answer in hand can already read the line. The log is written by the server alone:
nothing a client sends and nothing a test records can add, change or hide a line. The files live in
a temporary folder that ``close`` removes, once every request still being served has ended.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import socket
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer as _StandardThreadingHTTPServer

from . import pages

LOOPBACK = '127.0.0.1'
# Test values of the fixture, not settings of the product: how large a request body it reads, how long
# one connection may stall, how often a serving thread looks for a stop, how long a close waits.
BODY_CAP_BYTES = 1_048_576
IO_TIMEOUT_S = 5.0
POLL_S = 0.05
JOIN_S = 10.0
METHODS = ('GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS')


class _Handler(BaseHTTPRequestHandler):
    server_version = 'ComputerSite'

    def log_message(self, format, *args):
        """Nothing goes to stderr: the server's own log is the one record."""

    def handle(self):
        """A peer that goes away, or a connection the site shuts as it stops, ends the connection quietly."""
        try:
            super().handle()
        except OSError:
            self.close_connection = True
        except ValueError:
            if not getattr(self.server, '_draining', False):
                raise
            self.close_connection = True

    def finish(self):
        try:
            super().finish()
        except (OSError, ValueError):
            pass

    def __getattr__(self, name):
        """A method outside METHODS is served too, so it is logged. http.server answers a method that has
        no do_ handler with 501 itself, before any line could be written; _serve answers it 501 instead."""
        if name.startswith('do_'):
            return self._serve
        raise AttributeError(name)

    def _target(self):
        """The request target as the client sent it, read from the raw request line. http.server folds a
        leading '//' of self.path into one '/', and the log keeps what was sent."""
        words = str(self.raw_requestline, 'iso-8859-1').rstrip('\r\n').split()
        return words[1] if len(words) >= 2 else self.path

    def _read_body(self, length):
        """Read exactly ``length`` body bytes within ``self.timeout``; return ``(received, failure)`` where
        ``failure`` is None, ``'eof'``, ``'timeout'``, or ``'error'``."""
        chunks = []
        received = 0
        read_step = getattr(self.rfile, 'read1', self.rfile.read)
        deadline = None if self.timeout is None else time.monotonic() + self.timeout
        try:
            while received < length:
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return b''.join(chunks), 'timeout'
                    if getattr(self, 'connection', None) is not None:
                        self.connection.settimeout(remaining)
                chunk = read_step(length - received)
                if not chunk:
                    return b''.join(chunks), 'eof'
                chunks.append(chunk)
                received += len(chunk)
        except TimeoutError:
            return b''.join(chunks), 'timeout'
        except OSError:
            return b''.join(chunks), 'error'
        finally:
            if deadline is not None and getattr(self, 'connection', None) is not None:
                try:
                    self.connection.settimeout(self.timeout)
                except OSError:
                    pass
        return b''.join(chunks), None

    def _serve(self):
        owner = self.server.owner
        body = b''
        declared_all = self.headers.get_all('Content-Length')
        if self.command not in METHODS:
            self.close_connection = True
            reply = pages.Reply(501, pages.TEXT, b'This test site does not answer that method.\n')
        elif 'Transfer-Encoding' in self.headers:
            # The site reads no transfer coding. A body it did not read is never taken as an empty body.
            self.close_connection = True
            if not declared_all:
                reply = pages.Reply(411, pages.TEXT, b'Send the request body with a Content-Length.\n')
            else:
                reply = pages.Reply(400, pages.TEXT, b'Transfer-Encoding and Content-Length were both sent.\n')
        else:
            if not declared_all:
                length = 0
            elif len(declared_all) > 1:
                length = -1
            else:
                declared = declared_all[0].strip()
                length = int(declared) if declared and declared.isascii() and declared.isdigit() else (-1 if declared else 0)
            if length < 0:
                self.close_connection = True
                reply = pages.Reply(400, pages.TEXT, b'The Content-Length header is not a number.\n')
            elif length > owner.body_cap:
                self.close_connection = True
                reply = pages.Reply(413, pages.TEXT, b'The request body is larger than this test site reads.\n')
            else:
                body, failure = self._read_body(length) if length > 0 else (b'', None)
                if failure == 'eof':
                    self.close_connection = True
                    reply = pages.Reply(400, pages.TEXT, b'The request body ended before its Content-Length.\n')
                elif failure == 'timeout':
                    self.close_connection = True
                    reply = pages.Reply(408, pages.TEXT, b'The request body timed out before its Content-Length.\n')
                elif failure == 'error':
                    self.close_connection = True
                    reply = pages.Reply(400, pages.TEXT, b'The request body could not be read.\n')
                else:
                    reply = owner.routes(self.command, self.path, owner.peer_origin)
        owner.record(self.command, self._target(), self.headers, body, reply.change)
        try:
            self.send_response(reply.status)
            self.send_header('Content-Type', reply.content_type)
            self.send_header('Content-Length', str(len(reply.body)))
            self.send_header('Cache-Control', 'no-store')
            for name, value in reply.headers:
                self.send_header(name, value)
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(reply.body)
            self.wfile.flush()
        except OSError:
            self.close_connection = True


for _method in METHODS:
    setattr(_Handler, 'do_' + _method, _Handler._serve)


class ThreadingHTTPServer(_StandardThreadingHTTPServer):
    """The standard threading server, knowing each request it is serving: the thread and the client socket.

    ``daemon_threads`` keeps a stalled request from holding the interpreter open, and with it
    ``server_close`` waits for no request thread. ``drain`` does that wait: it shuts every client
    socket still open, so a handler blocked on a read wakes at once, and joins its thread."""

    daemon_threads = True

    def __init__(self, *args, **kwargs):
        self._active_lock = threading.Lock()
        self._active = {}
        self._draining = False
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        thread = threading.Thread(target=self.process_request_thread, args=(request, client_address),
                                  name='computer-site-request', daemon=True)
        with self._active_lock:
            if not self._draining:
                self._active[thread] = request
                try:
                    thread.start()
                except BaseException:
                    del self._active[thread]
                    raise
                return
        self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._active_lock:
                self._active.pop(threading.current_thread(), None)

    def drain(self, wait_s):
        """End every request still being served, then wait up to ``wait_s`` for their threads."""
        with self._active_lock:
            self._draining = True
            active = list(self._active.items())
        for _thread, request in active:
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                request.close()
            except OSError:
                pass
            if os.name == 'nt' and os.path.__name__ == 'ntpath' and isinstance(request, socket.socket):
                # On real Windows Winsock2 (not POSIX simulated-Windows where os.path is posixpath),
                # shutdown() does not wake another thread blocked in recv(), and request.close()
                # defers closesocket() while rfile holds an IO reference.
                try:
                    super(socket.socket, request).close()
                except OSError:
                    pass
        deadline = time.monotonic() + wait_s
        for thread, _request in active:
            thread.join(max(0.0, deadline - time.monotonic()))


class SiteServer:
    """One server of the site: an origin, a log and the routes it serves."""

    def __init__(self, name, log_path, routes, body_cap=BODY_CAP_BYTES, io_timeout_s=IO_TIMEOUT_S):
        self.name = name
        self.log_path = pathlib.Path(log_path)
        self.routes = routes
        self.body_cap = body_cap
        self.peer_origin = ''
        self._lock = threading.Lock()
        self._closed = False
        self._log = open(self.log_path, 'ab', buffering=0)
        handler = type('Handler', (_Handler,), {'timeout': io_timeout_s})
        try:
            self.httpd = ThreadingHTTPServer((LOOPBACK, 0), handler)
        except BaseException:
            # A server that cannot bind keeps no log file open behind it.
            self._log.close()
            raise
        self.httpd.owner = self
        self.address = self.httpd.server_address
        self.port = self.address[1]
        self.origin = 'http://%s:%d' % (LOOPBACK, self.port)
        self._thread = None

    def url(self, path='/'):
        return self.origin + path

    def serve(self):
        thread = threading.Thread(target=self.httpd.serve_forever, kwargs={'poll_interval': POLL_S},
                                  name='computer-site-' + self.name, daemon=True)
        thread.start()
        # Kept only once started: stop() waits in httpd.shutdown() for a serve_forever that is running.
        self._thread = thread

    def record(self, method, target, headers, body, change):
        line = {
            'time': time.time(),
            'method': method,
            'path': target,
            'host': headers.get('Host'),
            'origin': headers.get('Origin'),
            'referer': headers.get('Referer'),
            'body_len': len(body),
            'body_sha256': hashlib.sha256(body).hexdigest(),
            'change': bool(change),
        }
        data = (json.dumps(line, sort_keys=True) + '\n').encode('utf-8')
        with self._lock:
            if not self._log.closed:  # a request that outlived teardown has no log left to add to
                self._log.write(data)

    def read_log(self):
        """Return the log's lines as dicts, oldest first. Only a server that is still open has a log."""
        if self._closed:
            raise RuntimeError('the %s server is closed and its log is gone: read the log before close()' % self.name)
        with self._lock:
            raw = self.log_path.read_bytes()
        return [json.loads(text) for text in raw.decode('utf-8').splitlines()]

    def stop(self):
        if self._closed:
            return
        self._closed = True
        if self._thread is not None:
            self.httpd.shutdown()
            self._thread.join(JOIN_S)
        self.httpd.server_close()
        # A request still being read or answered ends before its log is shut and its folder removed.
        self.httpd.drain(JOIN_S)
        with self._lock:
            self._log.close()


class ComputerSite:
    """The sealed site: ``first`` serves the trick pages, ``second`` is the other origin."""

    def __init__(self, body_cap=BODY_CAP_BYTES, io_timeout_s=IO_TIMEOUT_S):
        self._options = {'body_cap': body_cap, 'io_timeout_s': io_timeout_s}
        self._folder = None
        self.first = self.second = None

    def start(self):
        if self._folder is not None:
            raise RuntimeError('this site is already started; make a new ComputerSite for a new site')
        self._folder = pathlib.Path(tempfile.mkdtemp(prefix='computer-site-'))
        try:
            self.first = SiteServer('first', self._folder / 'first.log.jsonl', pages.first_routes, **self._options)
            self.second = SiteServer('second', self._folder / 'second.log.jsonl', pages.second_routes, **self._options)
            self.first.peer_origin = self.second.origin
            self.second.peer_origin = self.first.origin
            self.first.serve()
            self.second.serve()
        except BaseException:
            self.close()
            raise
        return self

    def close(self):
        for server in (self.first, self.second):
            if server is not None:
                server.stop()
        if self._folder is not None:
            shutil.rmtree(self._folder, ignore_errors=True)

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()
