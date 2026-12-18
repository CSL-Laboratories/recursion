"""ResidentAPI: one authenticated connection kept across calls, with SocketAPI's answers (CSL-238, PR-W1.3).

The logic runs on every platform against an in-memory daemon (``FakeDaemon``: frames in, frames out, the
peer's uid and the socket's epoch set by the test). Where AF_UNIX and SO_PEERCRED are present (Linux) the same
checks also run against the real ``UnixControlServer``. Nothing here reaches a network.
"""

from __future__ import annotations

import errno
import json
import os
import shutil
import socket
import sys
import sysconfig
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

from recursion_core.control import resident
from recursion_core.control.client import UNAVAILABLE, SocketAPI
from recursion_core.control.resident import ResidentAPI
from recursion_core.control_transport.framing import HEADER, MAX_FRAME_BYTES, encode_frame

PATH = "/run/user/1000/recursion/control.sock"
UID = 1000
REAL_UNIX = (sys.platform.startswith("linux") and os.name != "nt" and hasattr(socket, "AF_UNIX")
             and hasattr(socket, "SO_PEERCRED") and hasattr(os, "geteuid"))
REAL_ONLY = "real AF_UNIX with SO_PEERCRED: Linux only"
BUSY = {"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False, "retryable": True}}
OVERSIZED = object()  # a handler answer: the reply frame announces MAX_FRAME_BYTES + 1


def answer(message: dict) -> dict:
    """The default daemon: every control call is ok and names what it was asked."""
    return {"ok": True, "result": {"code": "ok", "method": message.get("method"), "params": message.get("params")}}


class FakeConn:
    """One accepted connection: bytes written by the client become requests, replies wait to be read."""

    def __init__(self, daemon: FakeDaemon, plan: list) -> None:
        self.daemon, self.plan = daemon, plan
        self.inbox, self.outbox = bytearray(), bytearray()
        self.received: list[dict] = []
        self.read = 0
        self.closed = False
        self.family = getattr(socket, "AF_UNIX", -1)

    def settimeout(self, value) -> None:
        pass

    def send(self, data) -> int:
        if self.closed:
            raise OSError(errno.EBADF, "closed")
        data = bytes(data)
        if self.plan:
            step = self.plan.pop(0)
            if isinstance(step, BaseException):
                raise step
            data = data[:step]  # a short write of ``step`` bytes
        self.inbox += data
        self.daemon.bytes_in += len(data)
        self._serve()
        return len(data)

    def sendall(self, data) -> None:
        view = memoryview(bytes(data))
        while view:
            view = view[self.send(view):]

    def _serve(self) -> None:
        while len(self.inbox) >= HEADER.size:
            (length,) = HEADER.unpack(self.inbox[:HEADER.size])
            if len(self.inbox) < HEADER.size + length:
                return
            body, self.inbox = bytes(self.inbox[HEADER.size:HEADER.size + length]), self.inbox[HEADER.size + length:]
            message = json.loads(body.decode("utf-8"))
            self.received.append(message)
            with self.daemon.lock:
                self.daemon.seen.append(message)
            reply = self.daemon.handler(message)
            if reply is OVERSIZED:
                pad = MAX_FRAME_BYTES + 1 - len(json.dumps({"ok": True, "result": {"code": "ok", "pad": ""},
                                                            "id": message.get("id")}, separators=(",", ":")))
                raw = json.dumps({"ok": True, "result": {"code": "ok", "pad": "x" * pad}, "id": message.get("id")},
                                 separators=(",", ":")).encode()
                self.outbox += HEADER.pack(len(raw)) + raw
                continue
            if reply is None:  # the daemon hangs up without answering
                self.daemon.hangups += 1
                continue
            if "id" in message and "id" not in reply and reply != BUSY:
                reply = {**reply, "id": message["id"]}
            self.outbox += encode_frame(reply)

    def recv(self, n: int) -> bytes:
        if self.closed:
            raise OSError(errno.EBADF, "closed")
        chunk = bytes(self.outbox[:n])
        del self.outbox[:n]
        self.read += len(chunk)
        return chunk  # b"" once the replies are read: the daemon's end is closed

    def close(self) -> None:
        self.closed = True


class FakeDaemon:
    """The daemon behind ``connect``, ``peer`` and ``epoch_of``: what a test sets is what the client sees."""

    def __init__(self, handler=answer, uid: int = UID) -> None:
        self.handler, self.uid, self.epoch = handler, uid, ("dev", 1, 1)
        self.conns: list[FakeConn] = []
        self.plans: list[list] = []  # each new connection takes the next send plan
        self.connect_errors: list[BaseException] = []
        self.seen: list[dict] = []
        self.bytes_in = 0
        self.hangups = 0
        self.lock = threading.Lock()

    def connect(self, path, *, timeout_s):
        if self.connect_errors:
            raise self.connect_errors.pop(0)
        conn = FakeConn(self, self.plans.pop(0) if self.plans else [])
        self.conns.append(conn)
        return conn

    def peer(self, sock):
        return types.SimpleNamespace(pid=4242, uid=self.uid, gid=self.uid)

    def epoch_of(self, path):
        return self.epoch

    def api(self, **kwargs) -> ResidentAPI:
        options = {"timeout_s": 5.0, "connect": self.connect, "peer_uid_check": self.peer, "expected_uid": UID,
                   "epoch_of": self.epoch_of}
        return ResidentAPI(PATH, **{**options, **kwargs})


class SocketClient:
    """SocketAPI's client over the same FakeDaemon handler: one request per connection, no id."""

    def __init__(self, daemon: FakeDaemon) -> None:
        self.daemon = daemon

    def request(self, message: dict) -> dict:
        self.daemon.seen.append(message)
        return self.daemon.handler(message)

    def close(self) -> None:
        pass


def socket_api(daemon: FakeDaemon) -> SocketAPI:
    def connect(path, *, timeout_s):
        if daemon.connect_errors:
            raise daemon.connect_errors.pop(0)
        return SocketClient(daemon)

    return SocketAPI(PATH, timeout_s=5.0, connect=connect)


def ok_for(method: str, params: dict) -> dict:
    return {"code": "ok", "method": method, "params": params}


class ResidentTests(unittest.TestCase):
    maxDiff = None

    def test_resident_parity_with_socket_api(self) -> None:
        replies = {
            "run.status": {"ok": True, "result": {"code": "ok", "run": {"run_id": "r1", "state": "running"}}},
            "run.stop": {"ok": True, "result": {"code": "pending", "run_id": "r1"}},
            "run.list": {"ok": True, "result": {"code": "ok", "runs": []}},
            "run.nope": {"ok": False, "error": {"code": "scope_refused", "detail": "peer is inside a run unit"}},
            "run.odd": {"ok": True, "result": "not an object"},
            "run.bare": {"ok": False},
        }
        cases = [("run.status", {"run_id": "r1"}), ("run.stop", {"run_id": "r1"}), ("run.list", None),
                 ("run.nope", {}), ("run.odd", {}), ("run.bare", {}),
                 ("run.list", [("a", 1)]), ("run.list", {"x": float("nan")}), ("run.list", {"x": object()}),
                 ("run.start", {"tenant": "t", "engine": "e", "prompt": "x" * MAX_FRAME_BYTES})]

        def handler(message):
            return replies.get(message.get("method"), answer(message))

        daemon = FakeDaemon(handler)
        with daemon.api() as api:
            for method, params in cases:
                with self.subTest(method=method, params=repr(params)[:40]):
                    self.assertEqual(socket_api(FakeDaemon(handler)).call(method, params), api.call(method, params))
        self.assertEqual(len(daemon.conns), 1)  # one connection carried every call that was sent
        sent = [message["method"] for message in daemon.seen]
        self.assertEqual(sent, ["run.status", "run.stop", "run.list", "run.nope", "run.odd", "run.bare"])
        self.assertEqual([message["id"] for message in daemon.seen], [1, 2, 3, 4, 5, 6])  # no id lost on not_sent
        # Daemon down: the same answer, not delivered.
        for error in (FileNotFoundError(errno.ENOENT, "missing"), ConnectionRefusedError(errno.ECONNREFUSED, "x")):
            down_a, down_b = FakeDaemon(), FakeDaemon()
            down_a.connect_errors.append(error)
            down_b.connect_errors.append(error)
            with self.subTest(down=type(error).__name__), down_b.api() as api:
                self.assertEqual(socket_api(down_a).call("run.stop", {"run_id": "r1"}),
                                 api.call("run.stop", {"run_id": "r1"}))
        # No socket to name here (Windows) or a refused runtime folder: the same typed refusal as SocketAPI().
        if os.name == "nt" or not hasattr(os, "getuid"):
            with ResidentAPI(connect=self.fail_connect) as api:
                self.assertEqual(SocketAPI().call("run.status", {"run_id": "r1"}),
                                 api.call("run.status", {"run_id": "r1"}))
                self.assertEqual(api.call("run.status", {"run_id": "r1"}),
                                 {"code": UNAVAILABLE, "delivered": False, "detail": "platform_unsupported"})
            explicit = os.path.join(os.path.abspath(os.sep), "r3.sock")
            with ResidentAPI(explicit) as api:
                self.assertEqual(SocketAPI(explicit).call("run.stop", {"run_id": "r1"}),
                                 api.call("run.stop", {"run_id": "r1"}))
        # A busy server: not delivered, as SocketAPI reports TransportBusy.
        busy = FakeDaemon(lambda message: BUSY)
        with busy.api() as api:
            self.assertEqual(api.call("run.stop", {"run_id": "r1"}),
                             {"code": UNAVAILABLE, "delivered": False, "detail": "busy"})

    @staticmethod
    def fail_connect(*args, **kwargs):
        raise AssertionError("ResidentAPI connected where there is no Unix transport")

    def test_resident_peer_uid_refused(self) -> None:
        daemon = FakeDaemon(uid=UID + 1)
        with daemon.api() as api:
            got = api.call("run.stop", {"run_id": "r1"})
            self.assertEqual(got, {"code": UNAVAILABLE, "delivered": False, "detail": "connect:PeerRefused"})
            self.assertEqual(api.connections, 0)
        self.assertEqual(len(daemon.conns), 1)
        self.assertTrue(daemon.conns[0].closed)
        self.assertEqual(daemon.bytes_in, 0)  # nothing was written to a foreign peer
        for peer in (lambda sock: types.SimpleNamespace(uid=True), lambda sock: types.SimpleNamespace(uid="1000"),
                     lambda sock: object(), self.unreadable):
            refused = FakeDaemon()
            with self.subTest(peer=peer), refused.api(peer_uid_check=peer) as api:
                self.assertEqual(api.call("run.status", {"run_id": "r1"})["detail"], "connect:PeerRefused")
            self.assertEqual(refused.bytes_in, 0)
        same = FakeDaemon()
        with same.api() as api:
            self.assertEqual(api.call("run.status", {"run_id": "r1"}), ok_for("run.status", {"run_id": "r1"}))
            self.assertEqual(api.peer_pid, 4242)

    @staticmethod
    def unreadable(sock):
        raise OSError("no peer credential source")

    def test_resident_no_retry_after_write(self) -> None:
        # The connection takes 5 bytes of the frame, then breaks: nothing is sent again.
        daemon = FakeDaemon()
        daemon.plans.append([5, BrokenPipeError(errno.EPIPE, "broken pipe")])
        with daemon.api() as api:
            got = api.call("run.stop", {"run_id": "r1"})
            self.assertEqual(got, {"code": UNAVAILABLE, "delivered": "unknown", "detail": "request:BrokenPipeError"})
            self.assertEqual(len(daemon.conns), 1)
            self.assertEqual(daemon.bytes_in, 5)
            self.assertEqual(daemon.seen, [])
            self.assertTrue(daemon.conns[0].closed)
            # The next call connects afresh and sends its own request once.
            self.assertEqual(api.call("run.status", {"run_id": "r1"}), ok_for("run.status", {"run_id": "r1"}))
        self.assertEqual(len(daemon.conns), 2)
        self.assertEqual([m["method"] for m in daemon.seen], ["run.status"])
        # The whole frame written, then the daemon hung up without an answer: unknown, and no second send.
        hung = FakeDaemon(lambda message: None)
        with hung.api() as api:
            got = api.call("run.stop", {"run_id": "r1"})
            self.assertEqual(got, {"code": UNAVAILABLE, "delivered": "unknown", "detail": "request:ConnectionError"})
        self.assertEqual((len(hung.conns), hung.hangups, len(hung.seen)), (1, 1, 1))

    def test_resident_reconnect_before_write(self) -> None:
        for error in (BrokenPipeError(errno.EPIPE, "broken pipe"), ConnectionResetError(errno.ECONNRESET, "reset")):
            daemon = FakeDaemon()
            with self.subTest(error=type(error).__name__), daemon.api() as api:
                self.assertEqual(api.call("run.status", {"run_id": "r1"}), ok_for("run.status", {"run_id": "r1"}))
                # The daemon let the idle connection go: the next write fails before any byte leaves.
                daemon.conns[0].plan.append(error)
                self.assertEqual(api.call("run.stop", {"run_id": "r1"}), ok_for("run.stop", {"run_id": "r1"}))
                self.assertEqual(len(daemon.conns), 2)
                self.assertEqual([m["method"] for m in daemon.seen], ["run.status", "run.stop"])
                self.assertEqual([len(c.received) for c in daemon.conns], [1, 1])
                self.assertEqual(api.connections, 2)
        # At most once: the reconnected write fails the same way, and there is no third connection.
        twice = FakeDaemon()
        twice.plans += [[BrokenPipeError(errno.EPIPE, "x")], [BrokenPipeError(errno.EPIPE, "y")], []]
        with twice.api() as api:
            got = api.call("run.stop", {"run_id": "r1"})
            self.assertEqual(got, {"code": UNAVAILABLE, "delivered": False, "detail": "request:BrokenPipeError"})
        self.assertEqual((len(twice.conns), twice.bytes_in, twice.seen), (2, 0, []))
        # Any other error before the first byte: not delivered, and no reconnect.
        other = FakeDaemon()
        other.plans.append([OSError(errno.EIO, "io")])
        with other.api() as api:
            self.assertEqual(api.call("run.stop", {"run_id": "r1"}),
                             {"code": UNAVAILABLE, "delivered": False, "detail": "request:OSError"})
        self.assertEqual(len(other.conns), 1)

    def test_resident_oversized_frame_refused(self) -> None:
        self.assertEqual(resident.FRAME_LIMIT, MAX_FRAME_BYTES)
        daemon = FakeDaemon(lambda message: {"ok": True, "result": {"code": "ok"}})
        overhead = len(encode_frame({"op": "control", "method": "run.start", "params": {"prompt": ""}, "id": 1}))
        overhead -= HEADER.size
        with daemon.api() as api:
            # One byte over the limit: refused before anything is connected.
            got = api.call("run.start", {"prompt": "x" * (MAX_FRAME_BYTES - overhead + 1)})
            self.assertEqual(got, {"code": UNAVAILABLE, "delivered": False, "detail": "not_sent:frame_too_large"})
            self.assertEqual((daemon.conns, daemon.bytes_in), ([], 0))
            # Exactly the limit: sent, and the id the refused call did not use is this one's.
            got = api.call("run.start", {"prompt": "x" * (MAX_FRAME_BYTES - overhead)})
            self.assertEqual(got["code"], "ok")
            self.assertEqual(daemon.bytes_in, HEADER.size + MAX_FRAME_BYTES)
            self.assertEqual(daemon.seen[-1]["id"], 1)
        # A reply announced one byte over the limit: refused at its header, its body never read.
        big = FakeDaemon(lambda message: OVERSIZED)
        with big.api() as api:
            got = api.call("run.status", {"run_id": "r1"})
            self.assertEqual(got, {"code": UNAVAILABLE, "delivered": "unknown", "detail": "request:FrameError"})
        self.assertEqual(big.conns[0].read, HEADER.size)
        self.assertTrue(big.conns[0].closed)

    def test_resident_stale_epoch_fails_closed(self) -> None:
        daemon = FakeDaemon()
        with daemon.api() as api:
            self.assertEqual(api.call("run.status", {"run_id": "r1"}), ok_for("run.status", {"run_id": "r1"}))
            daemon.epoch = ("dev", 2, 7)  # the daemon restarted: a new socket file
            got = api.call("run.stop", {"run_id": "r1"})
            self.assertEqual(got, {"code": UNAVAILABLE, "delivered": False, "detail": "stale_epoch"})
            self.assertTrue(daemon.conns[0].closed)
            self.assertEqual(len(daemon.conns[0].received), 1)  # nothing of the Stop reached the old connection
            # The next call connects afresh to the new daemon.
            self.assertEqual(api.call("run.stop", {"run_id": "r1"}), ok_for("run.stop", {"run_id": "r1"}))
            self.assertEqual(len(daemon.conns), 2)
            self.assertEqual(len(daemon.conns[1].received), 1)
            daemon.epoch = None  # the socket is gone
            self.assertEqual(api.call("run.status", {"run_id": "r1"})["detail"], "stale_epoch")
            self.assertTrue(daemon.conns[1].closed)
        # An epoch that cannot be read at connect: no connection is kept.
        unread = FakeDaemon()
        unread.epoch = None
        with unread.api() as api:
            self.assertEqual(api.call("run.status", {"run_id": "r1"})["detail"], "connect:PeerRefused")
        self.assertEqual((unread.bytes_in, unread.conns[0].closed), (0, True))

    def test_connect_epoch_race_and_read_failures(self) -> None:
        for stage in ("connect", "peer", "before", "after", "missing_after"):
            with self.subTest(stage=stage):
                daemon = FakeDaemon()
                reads = []

                def epoch(path):
                    reads.append(path)
                    if (stage == "before" and len(reads) == 1
                            or stage == "after" and len(reads) == 2):
                        raise OSError("epoch unreadable")
                    if stage == "missing_after" and len(reads) == 2:
                        return None
                    return daemon.epoch

                def connect(path, *, timeout_s):
                    conn = daemon.connect(path, timeout_s=timeout_s)
                    if stage == "connect":
                        daemon.epoch = ("dev", 2, 2)
                    return conn

                def peer(sock):
                    if stage == "peer":
                        daemon.epoch = ("dev", 2, 2)
                    return daemon.peer(sock)

                with daemon.api(connect=connect, epoch_of=epoch, peer_uid_check=peer) as api:
                    self.assertEqual(api.call("run.stop"),
                                     {"code": UNAVAILABLE, "delivered": False, "detail": "connect:PeerRefused"})
                    self.assertEqual(api.connections, 0)
                    self.assertIsNone(api._sock)
                self.assertEqual(len(reads), 2)
                self.assertTrue(daemon.conns[0].closed)
                self.assertEqual(daemon.bytes_in, 0)

    def test_reply_requires_request_id(self) -> None:
        replies = [
            {"ok": True, "result": {"code": "stopped"}},
            {"ok": False, "error": {"code": "other"}},
            {"ok": True, "error": {"code": "bad_frame"}},
            *({"id": ident, "ok": True, "result": {"code": "stopped"}}
              for ident in (None, True, 2, "1")),
        ]
        for reply in replies:
            daemon = FakeDaemon()
            with self.subTest(reply=reply), daemon.api() as api:
                # Bypass FakeConn's normal automatic id echo, using real encoded frames.
                def connect(path, *, timeout_s):
                    conn = daemon.connect(path, timeout_s=timeout_s)
                    conn._serve = lambda: None
                    conn.outbox += encode_frame(reply)
                    return conn
                api._connect = connect
                self.assertEqual(api.call("run.stop"),
                                 {"code": UNAVAILABLE, "delivered": "unknown", "detail": "request:FrameError"})
                self.assertTrue(daemon.conns[0].closed)
        daemon = FakeDaemon()
        with daemon.api() as api:
            with patch.object(api, "_read", return_value={"ok": False, "error": {"code": "bad_frame"}}):
                self.assertEqual(api.call("run.stop"),
                                 {"code": UNAVAILABLE, "delivered": True, "detail": "daemon:bad_frame"})
            self.assertTrue(daemon.conns[0].closed)

    def test_partial_writes_share_deadline(self) -> None:
        daemon = FakeDaemon()
        now, timeouts, sends = [0.0], [], []

        def connect(path, *, timeout_s):
            conn = daemon.connect(path, timeout_s=timeout_s)
            conn.settimeout = timeouts.append

            def send(data):
                sends.append(now[0])
                now[0] += 0.6
                return 1

            conn.send = send
            return conn

        with daemon.api(connect=connect, timeout_s=1.0) as api:
            with patch.object(resident.time, "monotonic", side_effect=lambda: now[0]):
                self.assertEqual(api.call("run.stop"),
                                 {"code": UNAVAILABLE, "delivered": "unknown", "detail": "request:TimeoutError"})
            self.assertEqual(sends, [0.0, 0.6])
            self.assertEqual(timeouts, [1.0, 0.4])
            self.assertEqual(len(daemon.conns), 1)
            self.assertEqual(daemon.conns[0].read, 0)
            self.assertTrue(daemon.conns[0].closed)

    def test_zero_byte_send_fails_cleanly(self) -> None:
        for plan, delivered, count in (([0], False, 0), ([3, 0], "unknown", 3)):
            daemon = FakeDaemon()
            daemon.plans.append(plan)
            with self.subTest(plan=plan), daemon.api() as api:
                self.assertEqual(api.call("run.stop"),
                                 {"code": UNAVAILABLE, "delivered": delivered, "detail": "request:ConnectionError"})
                self.assertEqual(daemon.bytes_in, count)
                self.assertEqual(len(daemon.conns), 1)
                self.assertTrue(daemon.conns[0].closed)

    def test_resident_16_thread_ids_unique(self) -> None:
        threads, per_thread = 16, 12
        self.assertGreaterEqual(threads * per_thread, 192)
        gil_before = gil_state()
        daemon = FakeDaemon(lambda message: {"ok": True, "result": {
            "code": "ok", "id": message["id"], "tag": message["params"]["tag"]}})
        results: list[tuple[str, dict]] = []
        record = threading.Lock()
        with daemon.api() as api:
            barrier = threading.Barrier(threads)

            def worker(index: int) -> None:
                barrier.wait()
                for call in range(per_thread):
                    tag = f"t{index}-c{call}"
                    got = api.call("run.status", {"run_id": "r1", "tag": tag})
                    with record:
                        results.append((tag, got))

            pool = [threading.Thread(target=worker, args=(index,)) for index in range(threads)]
            for thread in pool:
                thread.start()
            for thread in pool:
                thread.join(60)
        self.assertEqual(len(results), threads * per_thread)
        for tag, got in results:
            self.assertEqual((got.get("code"), got.get("tag")), ("ok", tag))  # each caller got its own answer
        ids = [message["id"] for message in daemon.seen]
        self.assertEqual(len(ids), threads * per_thread)
        self.assertEqual(sorted(ids), list(range(1, threads * per_thread + 1)))  # none lost, none twice
        self.assertEqual(ids, sorted(ids))  # sent in the order they were taken
        self.assertEqual(len(daemon.conns), 1)
        self.assertEqual(gil_state(), gil_before)
        if gil_before is not None and getattr(sys.flags, "gil", None) == 0:
            self.assertIs(gil_before, False)
            self.assertIs(sys._is_gil_enabled(), False)


def gil_state():
    """``sys._is_gil_enabled()`` on a free-threaded build, else None."""
    if sysconfig.get_config_var("Py_GIL_DISABLED") and hasattr(sys, "_is_gil_enabled"):
        return sys._is_gil_enabled()
    return None


@unittest.skipUnless(REAL_UNIX, REAL_ONLY)
class RealSocketTests(unittest.TestCase):
    """The same rules against the real transport: UnixControlServer, SO_PEERCRED, a real socket file."""

    def setUp(self) -> None:
        from recursion_core.control_transport import UnixControlServer, with_ping_health

        self.runtime = tempfile.mkdtemp(prefix="rc-resident-")
        os.chmod(self.runtime, 0o700)
        self.addCleanup(shutil.rmtree, self.runtime, True)
        self.seen: list[dict] = []
        self.seen_lock = threading.Lock()
        self.server = UnixControlServer(os.path.join(self.runtime, "recursion"), with_ping_health(self.handle))
        self.server.start()
        self.addCleanup(self.server.close)

    def handle(self, message, conn):
        with self.seen_lock:
            self.seen.append(message)
        if message.get("method") == "run.status" and message["params"].get("run_id") == "gone":
            return {"ok": True, "result": {"code": "run_unknown", "run_id": "gone"}}
        return {"ok": True, "result": {"code": "ok", "method": message.get("method"), "params": message.get("params"),
                                       "id": message.get("id")}}

    def test_parity_and_one_connection(self) -> None:
        with ResidentAPI(self.server.path, timeout_s=10.0) as api:
            for method, params in (("run.status", {"run_id": "r1"}), ("run.status", {"run_id": "gone"}),
                                   ("run.list", {}), ("run.stop", {"run_id": "r1"})):
                expected = SocketAPI(self.server.path, timeout_s=10.0).call(method, params)
                got = api.call(method, params)
                expected.pop("id", None)
                got.pop("id", None)
                self.assertEqual(got, expected)
            self.assertEqual(api.connections, 1)
            self.assertEqual(api.peer_pid, os.getpid())
        missing = os.path.join(self.runtime, "missing", "control.sock")
        with ResidentAPI(missing) as api:
            self.assertEqual(api.call("run.stop", {"run_id": "r1"}),
                             SocketAPI(missing).call("run.stop", {"run_id": "r1"}))

    def test_foreign_uid_refused(self) -> None:
        with ResidentAPI(self.server.path, timeout_s=5.0, expected_uid=os.geteuid() + 1) as api:
            got = api.call("run.stop", {"run_id": "r1"})
        self.assertEqual(got, {"code": UNAVAILABLE, "delivered": False, "detail": "connect:PeerRefused"})
        self.assertEqual(self.seen, [])

    def test_restart_fails_closed_then_reconnects(self) -> None:
        from recursion_core.control_transport import UnixControlServer, with_ping_health

        with ResidentAPI(self.server.path, timeout_s=10.0) as api:
            self.assertEqual(api.call("run.status", {"run_id": "r1"})["code"], "ok")
            self.server.close()
            # A new socket file may reuse the inode; its change time is what then tells the two apart, and the
            # kernel's file clock is coarse (a few ms), so the restart waits past one of its ticks.
            time.sleep(0.05)
            self.server = UnixControlServer(os.path.join(self.runtime, "recursion"), with_ping_health(self.handle))
            self.server.start()
            self.addCleanup(self.server.close)
            self.assertEqual(api.call("run.stop", {"run_id": "r1"}),
                             {"code": UNAVAILABLE, "delivered": False, "detail": "stale_epoch"})
            self.assertEqual(api.call("run.stop", {"run_id": "r1"})["code"], "ok")
        self.assertEqual([m["method"] for m in self.seen], ["run.status", "run.stop"])

    def test_sixteen_threads_on_the_real_socket(self) -> None:
        with ResidentAPI(self.server.path, timeout_s=30.0) as api:
            barrier = threading.Barrier(16)
            answers: list[dict] = []
            lock = threading.Lock()

            def worker() -> None:
                barrier.wait()
                for _ in range(12):
                    got = api.call("run.status", {"run_id": "r1"})
                    with lock:
                        answers.append(got)

            pool = [threading.Thread(target=worker) for _ in range(16)]
            for thread in pool:
                thread.start()
            for thread in pool:
                thread.join(60)
        self.assertEqual([a["code"] for a in answers], ["ok"] * 192)
        self.assertEqual(sorted(m["id"] for m in self.seen), list(range(1, 193)))


if __name__ == "__main__":
    unittest.main()
