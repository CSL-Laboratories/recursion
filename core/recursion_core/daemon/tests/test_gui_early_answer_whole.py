"""An early refusal from the loopback GUI reaches its client whole, with request bytes still unread.

The page answers some POSTs before it reads their bodies: the door refuses the device (401), a POST
comes without its Origin (403), the method is not the path's (405), the declared length is over the
page's cap (400), or the length is ambiguous (400). The server then ends the connection. Ending it
with body bytes still unread aborts it: the host sends a reset, and on Windows that reset also drops
the answer the client has not read yet, so the client gets a reset in place of the status and page.
RFC 9112 section 9.6 asks the server to stop sending first, then read what is still coming before it
lets the socket go. Each case runs on a real loopback socket ``TRIALS`` times, in two shapes, and
needs the whole answer every time. The client reads ``READ_AFTER_S`` after its last write, the way a
client still uploading reads only once its upload is done; an error after the whole answer is read
costs the client nothing and is not counted.

That drain must cost the page nothing else. Any local uid can reach 127.0.0.1 and send a Stop the
page refuses at once (no Host, no device), then keep the connection open. So a drained connection
holds neither a request thread nor Stop's reserve (PRODUCT.md 3.4 S6, ADV2-3), the drains have their
own bound, draining threads remain counted under ``MAX_LIVE_THREADS`` until they exit, and a
connection that got no answer, was cut at its timer or was evicted to make room is let go with no
drain at all (ADV1-3).
"""
import contextlib
import json
import select
import socket
import threading
import time
import unittest
from unittest import mock

from recursion_core.daemon import gui as gui_module
from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.gui.client import READS, ControlClient
from recursion_core.gui.tests.fakes import FakeControlAPI, wsgi_transport

TRIALS = 8
WAIT_S = 5.0
READ_AFTER_S = 0.02
# A form post over the page's 4096-byte cap, sent once the answer is in.
SMALL_BODY = b"run_id=" + b"a" * (8 * 1024)
# Sent with the head in one write: an upload the page never reads, still in flight when the early
# answer is written. On a Windows host this shape lost the answer in every trial before the drain.
LARGE_BODY = b"run_id=" + b"a" * (512 * 1024)
# A Stop the page refuses before it looks at anything else: no Host, no Origin, no device.
REFUSED_STOP = b"POST /stop HTTP/1.1\r\n\r\n"
STOP_FORM = b"run_id=run-1&confirm=explicit"
# The request timer a probe runs on, and how often a slow client sends its next byte.
SHORT_S = 0.25
DRIP_EVERY_S = 0.05


def _admit(_env):
    return True  # injected test device adapter, never a production default


def _head(method, port, length, *, origin=True, twice=False):
    host = b"127.0.0.1:%d" % port
    lines = [method + b" /stop HTTP/1.1", b"Host: " + host]
    if origin:
        lines.append(b"Origin: http://" + host)
    lines.append(b"Content-Type: application/x-www-form-urlencoded")
    lines += [b"Content-Length: %d" % length] * (2 if twice else 1)
    return b"\r\n".join(lines) + b"\r\n\r\n"


def _exchange(address, head, body, *, body_after_answer):
    """Send one request, read until the server ends the stream: (bytes read, error name or None)."""
    received = bytearray()
    try:
        with socket.create_connection(address, timeout=WAIT_S) as sock:
            if body_after_answer:
                sock.sendall(head)
                if not select.select([sock], [], [], WAIT_S)[0]:
                    return bytes(received), "no answer to the head"
                sock.sendall(body)
            else:
                sock.sendall(head + body)
            time.sleep(READ_AFTER_S)
            deadline = time.monotonic() + WAIT_S
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    return bytes(received), "the stream never ended"
                sock.settimeout(left)
                chunk = sock.recv(65536)
                if not chunk:
                    return bytes(received), None
                received += chunk
    except OSError as exc:  # ConnectionResetError (WSAECONNRESET 10054), ConnectionAbortedError, ...
        return bytes(received), type(exc).__name__


def _get(port, path):
    return b"GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (path, port)


def _read_to_end(sock):
    received = bytearray()
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return bytes(received)
        received += chunk


def _answer_and_hold(address, request, held):
    """Send one request, read its answer to the end of the stream, and keep the connection open."""
    sock = held.enter_context(socket.create_connection(address, timeout=WAIT_S))
    sock.sendall(request)
    return _read_to_end(sock)


def _operator_stop(address):
    raw, _ = _exchange(address, _head(b"POST", address[1], len(STOP_FORM)), STOP_FORM, body_after_answer=False)
    return raw


def _drip(address, head, drip):
    """Seconds from the connect until the server stops taking the bytes a client sends one at a time."""
    with socket.create_connection(address, timeout=WAIT_S) as sock:
        started = time.monotonic()
        try:
            sock.sendall(head)
            for byte in drip:
                time.sleep(DRIP_EVERY_S)
                sock.send(bytes([byte]))
        except OSError:
            return time.monotonic() - started
    return None


def _wait_for(predicate, seconds=WAIT_S):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)
    return True


def _whole_answer(raw):
    """(status, page complete) from one HTTP answer, or None when no status line and headers arrived."""
    head, sep, page = raw.partition(b"\r\n\r\n")
    if not sep:
        return None
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    lengths = [int(v) for k, _, v in (line.partition(b":") for line in lines[1:])
               if k.strip().lower() == b"content-length"]
    return status, lengths == [len(page)]


# (name, door, method, Origin sent, Content-Length twice, status the page answers before any body read)
CASES = (
    ("device_not_authenticated", None, b"POST", True, False, 401),
    ("origin_required", _admit, b"POST", False, False, 403),
    ("method_not_allowed", _admit, b"PUT", True, False, 405),
    ("length_over_cap", _admit, b"POST", True, False, 400),
    ("ambiguous_length", _admit, b"POST", True, True, 400),
)


class EarlyAnswerWholeTests(unittest.TestCase):
    def setUp(self):
        self.client = ControlClient(wsgi_transport(FakeControlAPI()))

    def _run(self, *, body, body_after_answer):
        for name, door, method, origin, twice, status in CASES:
            with self.subTest(case=name, body_after_answer=body_after_answer):
                failures = []
                with LoopbackGUI(self.client, door, port=0) as gui:
                    head = _head(method, gui.address[1], len(body), origin=origin, twice=twice)
                    for trial in range(TRIALS):
                        raw, error = _exchange(gui.address, head, body, body_after_answer=body_after_answer)
                        answer = _whole_answer(raw)
                        if answer != (status, True):
                            failures.append((trial, error, answer))
                self.assertEqual(failures, [], "%s: %d/%d trials lost the %d answer: %r"
                                 % (name, len(failures), TRIALS, status, failures[:3]))

    def test_body_sent_after_the_early_answer_leaves_the_answer_readable(self):
        self._run(body=SMALL_BODY, body_after_answer=True)

    def test_body_unread_in_the_socket_at_the_early_answer_leaves_the_answer_readable(self):
        self._run(body=LARGE_BODY, body_after_answer=False)


class _HeldReads:
    """The control API behind the page: an operator read waits for ``release``; each Stop is recorded."""

    def __init__(self):
        self.release, self.stops = threading.Event(), []
        self._api = wsgi_transport(FakeControlAPI())

    def __call__(self, method, path, body):
        if path == "/v1/operator":
            self.release.wait(4 * WAIT_S)
        elif path == "/v1/runs/stop":
            self.stops.append(json.loads(body))
        return self._api(method, path, body)


class DrainCostsThePageNothingTests(unittest.TestCase):
    def setUp(self):
        self.api = _HeldReads()
        self.addCleanup(self.api.release.set)

    def test_refused_stops_held_open_leave_stops_reserve_to_the_operator(self):
        """Every request thread waits on the control API, and two refused Stops are held open after
        their answers. The operator's Stop still has the reserve and is carried out."""
        with LoopbackGUI(ControlClient(self.api), _admit, port=0) as gui, contextlib.ExitStack() as held:
            read = _get(gui.address[1], b"/read?command=" + READS[0].encode())
            readers = [threading.Thread(target=_exchange, args=(gui.address, read, b""),
                                        kwargs={"body_after_answer": False}, daemon=True)
                       for _ in range(gui_module.MAX_REQUEST_THREADS)]
            for reader in readers:
                reader.start()
            try:
                self.assertTrue(_wait_for(lambda: len(gui.server._working) == gui_module.MAX_REQUEST_THREADS),
                                "the reads did not all reach the control API")
                refused = [_answer_and_hold(gui.address, REFUSED_STOP, held)
                           for _ in range(gui_module.STOP_RESERVED_THREADS)]
                stop = _operator_stop(gui.address)
            finally:
                self.api.release.set()
                for reader in readers:
                    reader.join(2 * WAIT_S)
        self.assertEqual([_whole_answer(raw) for raw in refused],
                         [(403, True)] * gui_module.STOP_RESERVED_THREADS)
        self.assertEqual(_whole_answer(stop), (200, True), stop[:200])
        self.assertIn(b"pending", stop)
        self.assertEqual(self.api.stops, [{"run_id": "run-1"}])

    def test_refused_stops_held_open_on_an_idle_page_leave_it_to_the_operator(self):
        """As many refused Stops as the page has request threads and Stop's reserve, all held open: the
        operator's page and Stop are still answered, and no more than ``MAX_DRAIN_THREADS`` drain."""
        count = gui_module.MAX_REQUEST_THREADS + gui_module.STOP_RESERVED_THREADS
        with LoopbackGUI(ControlClient(self.api), _admit, port=0) as gui, contextlib.ExitStack() as held:
            refused = [_answer_and_hold(gui.address, REFUSED_STOP, held) for _ in range(count)]
            draining = len(gui.server._draining)
            page, _ = _exchange(gui.address, _get(gui.address[1], b"/"), b"", body_after_answer=False)
            stop = _operator_stop(gui.address)
        self.assertEqual([_whole_answer(raw) for raw in refused], [(403, True)] * count)
        self.assertLessEqual(draining, gui_module.MAX_DRAIN_THREADS)
        self.assertEqual(_whole_answer(page), (200, True), page[:200])
        self.assertEqual(_whole_answer(stop), (200, True), stop[:200])
        self.assertEqual(self.api.stops, [{"run_id": "run-1"}])

    def test_draining_threads_stay_counted_in_live_and_return_to_zero(self):
        """Draining threads remain counted toward ``_live`` (under ``MAX_LIVE_THREADS``) while draining,
        and release their ``_live`` count cleanly once the connections close."""
        with LoopbackGUI(ControlClient(self.api), _admit, port=0) as gui:
            server = gui.server
            with contextlib.ExitStack() as held:
                raw = _answer_and_hold(gui.address, REFUSED_STOP, held)
                self.assertEqual(_whole_answer(raw), (403, True))
                self.assertTrue(_wait_for(lambda: len(server._draining) == 1),
                                "answered connection did not enter draining")
                with server._gate:
                    self.assertGreaterEqual(server._live, len(server._draining))
                    self.assertEqual(len(server._reading), 0)
                    self.assertEqual(len(server._working), 0)
            self.assertTrue(_wait_for(lambda: server._live == 0 and not server._draining and not server._evicted),
                            "live/draining/evicted accounting did not return to zero after close")

    def test_a_connection_cut_at_its_timer_is_not_kept_for_a_drain(self):
        """No answer went out, or the request deadline has passed: the connection is let go at its
        timer, never a ``DRAIN_DEADLINE_S`` later. Idle past the read timeout, idle past the header
        deadline, headers dripped past it, a body dripped past the body deadline."""
        limit = SHORT_S + gui_module.DRAIN_DEADLINE_S
        cases = (("idle, read timeout", "RECV_TIMEOUT_S", None),
                 ("idle, header deadline", "HEADER_DEADLINE_S", None),
                 ("dripped headers", "HEADER_DEADLINE_S", b"GET / HTTP/1.1\r\nX-Pad: " + b"x" * 64),
                 ("dripped body", "BODY_DEADLINE_S", b"a" * 64))
        for name, timer, drip in cases:
            with self.subTest(case=name), mock.patch.object(gui_module, timer, SHORT_S), \
                    LoopbackGUI(ControlClient(self.api), _admit, port=0) as gui:
                server = gui.server
                if drip is None:
                    with socket.create_connection(gui.address, timeout=WAIT_S):
                        started = time.monotonic()
                        self.assertTrue(_wait_for(lambda: server._reading), "the server did not take it")
                        self.assertTrue(_wait_for(lambda: not (server._reading or server._working
                                                               or server._draining)))
                        seconds = time.monotonic() - started
                else:
                    head = _head(b"POST", gui.address[1], 4000) if timer == "BODY_DEADLINE_S" else b""
                    seconds = _drip(gui.address, head, drip)
                self.assertIsNotNone(seconds, "the server kept taking bytes from a client past its timer")
                self.assertLess(seconds, limit, "%s: let go after %.3f s, a drain past the %.1f s timer"
                                % (name, seconds, SHORT_S))

    def test_an_answered_connection_evicted_before_its_drain_is_not_drained(self):
        """A request with two lengths is answered (400) while its connection still counts as reading;
        the page then fills its reading room and evicts it. Its thread lets it go with no drain."""
        arrived, go, outcome = threading.Event(), threading.Event(), []
        reserve = gui_module.STOP_RESERVED_THREADS
        with mock.patch.object(gui_module, "MAX_REQUEST_THREADS", reserve), \
                LoopbackGUI(ControlClient(self.api), _admit, port=0) as gui, contextlib.ExitStack() as held:
            begin_drain = gui.server.begin_drain

            def held_drain(request):
                arrived.set()
                go.wait(WAIT_S)
                outcome.append(begin_drain(request))
                return outcome[-1]

            gui.server.begin_drain = held_drain
            first = held.enter_context(socket.create_connection(gui.address, timeout=WAIT_S))
            first.sendall(_head(b"POST", gui.address[1], 1, twice=True))
            self.assertTrue(arrived.wait(WAIT_S), "the two-length request was not answered")
            # Room for ``reserve`` readers here: the last new one evicts the oldest, the answered one.
            for _ in range(reserve):
                held.enter_context(socket.create_connection(gui.address, timeout=WAIT_S))
            answer = _read_to_end(first)  # its stream ends only with the eviction's shutdown
            go.set()
            self.assertTrue(_wait_for(lambda: outcome), "the evicted connection's thread never went on")
        self.assertEqual(_whole_answer(answer), (400, True))
        self.assertEqual(outcome, [False])


if __name__ == "__main__":
    unittest.main()
