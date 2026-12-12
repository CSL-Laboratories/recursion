"""Control transport tests (CSL-719): permissions, peer uid, round trip, remote refusal, Windows stub."""

from __future__ import annotations

import ast
import importlib.util
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from recursion_core import control_transport as ct
from recursion_core.control_transport import framing
from recursion_core.control_transport.peercred import PeerCred, get_peer_cred
from recursion_core.control_transport.unix import UnixControlClient, UnixControlServer

LINUX = sys.platform.startswith("linux")

NOT_POSIX = os.name == "nt" or not hasattr(os, "geteuid")
POSIX_ONLY = ("POSIX-only: the AF_UNIX transport needs os.geteuid and flock; it refuses PlatformNotSupported "
              "(platform_unsupported) on Windows; covered by WindowsRefusalTests")
PACKAGE_DIR = Path(ct.__file__).resolve().parent
PUBLIC_SCOPE_GATE = Path(__file__).resolve().parents[4] / "tools" / "check_public_scope.py"


def other_project_pattern():
    """The other-project identifiers, read from the public-scope gate's own data (never spelled here)."""

    spec = importlib.util.spec_from_file_location("check_public_scope_for_transport_tests", PUBLIC_SCOPE_GATE)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    return gate.PATTERN


def _foreign_uid(sock: socket.socket) -> PeerCred:
    return PeerCred(pid=1, uid=os.geteuid() + 1, gid=0)


def _unreadable(sock: socket.socket) -> PeerCred:
    raise OSError("simulated getsockopt failure")


class _Recorder:
    """Stop-shaped delegate: records requests, never touches a process."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.seen: list[dict] = []

    def __call__(self, message: dict, conn: ct.Connection | None = None) -> dict:
        with self.lock:
            self.seen.append(message)
        if message.get("op") == "stop":
            return {"ok": True, "op": "stop", "run_id": message.get("run_id"), "state": "stop_requested"}
        return ct.handlers.unknown_op(message)


class _TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        # Short base path: sun_path is 108 bytes.
        self.base = tempfile.mkdtemp(prefix="ct-", dir="/tmp" if os.path.isdir("/tmp") else None)
        self.addCleanup(self._rm)
        self.sock_dir = os.path.join(self.base, "run")

    def _rm(self) -> None:
        for root, dirs, files in os.walk(self.base, topdown=False):
            for name in files:
                os.unlink(os.path.join(root, name))
            for name in dirs:
                path = os.path.join(root, name)
                if os.path.islink(path):
                    os.unlink(path)
                else:
                    os.rmdir(path)
        os.rmdir(self.base)

    def server(self, handler=None, **kwargs) -> UnixControlServer:
        srv = UnixControlServer(self.sock_dir, handler or ct.with_ping_health(_Recorder()), **kwargs)
        srv.start()
        self.addCleanup(srv.close)
        return srv


@unittest.skipUnless(LINUX, "Linux is the tested path")
class SocketPermissionTests(_TmpCase):
    def test_directory_is_0700_and_socket_is_owner_only(self) -> None:
        srv = self.server()
        dir_st = os.lstat(self.sock_dir)
        self.assertTrue(stat.S_ISDIR(dir_st.st_mode))
        self.assertEqual(stat.S_IMODE(dir_st.st_mode), 0o700)
        self.assertEqual(dir_st.st_uid, os.geteuid())
        sock_st = os.lstat(srv.path)
        self.assertTrue(stat.S_ISSOCK(sock_st.st_mode))
        self.assertEqual(stat.S_IMODE(sock_st.st_mode) & 0o077, 0, oct(sock_st.st_mode))
        self.assertEqual(stat.S_IMODE(sock_st.st_mode), 0o600)
        self.assertEqual(sock_st.st_uid, os.geteuid())

    def test_socket_mode_holds_under_a_permissive_umask(self) -> None:
        old = os.umask(0)
        try:
            srv = self.server()
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.lstat(self.sock_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(srv.path).st_mode), 0o600)

    def test_existing_group_or_world_readable_dir_is_refused_not_repaired(self) -> None:
        os.mkdir(self.sock_dir, 0o700)
        os.chmod(self.sock_dir, 0o755)
        srv = UnixControlServer(self.sock_dir, ct.with_ping_health())
        with self.assertRaises(ct.InsecureSocketPath):
            srv.start()
        self.assertEqual(stat.S_IMODE(os.lstat(self.sock_dir).st_mode), 0o755)

    def test_symlinked_dir_is_refused(self) -> None:
        real = os.path.join(self.base, "real")
        os.mkdir(real, 0o700)
        os.symlink(real, self.sock_dir)
        with self.assertRaises(ct.InsecureSocketPath):
            UnixControlServer(self.sock_dir, ct.with_ping_health()).start()

    def test_non_socket_at_path_is_refused_and_left_alone(self) -> None:
        os.mkdir(self.sock_dir, 0o700)
        planted = os.path.join(self.sock_dir, "control.sock")
        Path(planted).write_text("not a socket")
        with self.assertRaises(ct.InsecureSocketPath):
            UnixControlServer(self.sock_dir, ct.with_ping_health()).start()
        self.assertEqual(Path(planted).read_text(), "not a socket")

    def test_stale_socket_is_replaced_but_live_one_is_refused(self) -> None:
        os.mkdir(self.sock_dir, 0o700)
        stale_path = os.path.join(self.sock_dir, "control.sock")
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale.bind(stale_path)
        stale.close()  # file stays, nobody listens
        srv = self.server()
        with UnixControlClient(srv.path) as client:
            self.assertEqual(client.request({"op": "ping"})["op"], "pong")
        with self.assertRaises(ct.InsecureSocketPath):
            UnixControlServer(self.sock_dir, ct.with_ping_health()).start()

    def test_close_does_not_wait_on_connected_idle_clients(self) -> None:
        srv = self.server(idle_timeout_s=30.0)
        client = UnixControlClient(srv.path)
        self.addCleanup(client.close)
        self.assertEqual(client.request({"op": "ping"})["op"], "pong")
        started = time.monotonic()
        srv.close()
        self.assertLess(time.monotonic() - started, 5.0)
        with self.assertRaises((ConnectionError, OSError, ct.FrameError)):
            client.request({"op": "ping"})

    def test_close_removes_socket(self) -> None:
        srv = self.server()
        path = srv.path
        srv.close()
        self.assertFalse(os.path.exists(path))
        self.assertEqual(stat.S_IMODE(os.lstat(self.sock_dir).st_mode), 0o700)


@unittest.skipUnless(LINUX, "Linux is the tested path")
class PeerUidTests(_TmpCase):
    def test_real_so_peercred_reports_our_uid_and_pid(self) -> None:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with a, b:
            cred = get_peer_cred(a)
        self.assertEqual(cred.uid, os.geteuid())
        self.assertEqual(cred.pid, os.getpid())

    def test_wrong_uid_peer_is_refused_before_any_frame(self) -> None:
        recorder = _Recorder()
        srv = self.server(ct.with_ping_health(recorder), peer_cred=_foreign_uid)
        # The client's own check sees the real server uid, so it connects.
        client = UnixControlClient(srv.path)
        self.addCleanup(client.close)
        with self.assertRaises((ConnectionError, ct.FrameError, OSError)):
            client.request({"op": "stop", "run_id": "r1"})
        self.assertEqual(recorder.seen, [])
        self.assertEqual(srv.accepted, 0)
        self.assertEqual(len(srv.refused), 1)
        self.assertIn(f"peer uid {os.geteuid() + 1}", srv.refused[0])

    def test_unreadable_peer_credentials_fail_closed(self) -> None:
        srv = self.server(peer_cred=_unreadable)
        client = UnixControlClient(srv.path)
        self.addCleanup(client.close)
        with self.assertRaises((ConnectionError, ct.FrameError, OSError)):
            client.request({"op": "ping"})
        self.assertIn("unreadable", srv.refused[0])

    def test_client_refuses_a_server_owned_by_another_uid(self) -> None:
        srv = self.server()
        with self.assertRaises(ct.PeerRefused):
            UnixControlClient(srv.path, peer_cred=_foreign_uid)

    def test_refused_peer_does_not_starve_a_good_one(self) -> None:
        calls = {"n": 0}
        lock = threading.Lock()

        def first_foreign(sock: socket.socket) -> PeerCred:
            with lock:
                calls["n"] += 1
                n = calls["n"]
            return _foreign_uid(sock) if n == 1 else get_peer_cred(sock)

        srv = self.server(peer_cred=first_foreign)
        bad = UnixControlClient(srv.path)
        self.addCleanup(bad.close)
        with self.assertRaises((ConnectionError, ct.FrameError, OSError)):
            bad.request({"op": "ping"})
        with UnixControlClient(srv.path) as good:
            self.assertEqual(good.request({"op": "ping"}), {"ok": True, "op": "pong"})


@unittest.skipUnless(LINUX, "Linux is the tested path")
class RoundTripTests(_TmpCase):
    def test_ping_health_and_stop_shaped_request_round_trip(self) -> None:
        recorder = _Recorder()
        srv = self.server(ct.with_ping_health(recorder))
        with ct.create_client(srv.path) as client:
            self.assertEqual(client.request({"op": "ping"}), {"ok": True, "op": "pong"})
            health = client.request({"op": "health", "id": 7})
            self.assertEqual(health["id"], 7)
            self.assertTrue(health["ok"])
            self.assertEqual(health["transport"], "unix")
            stop = client.request({"op": "stop", "run_id": "run-1", "id": "c1"})
            self.assertEqual(stop, {"ok": True, "op": "stop", "run_id": "run-1", "state": "stop_requested", "id": "c1"})
            unknown = client.request({"op": "nope"})
            self.assertEqual(unknown["error"]["code"], "unknown_op")
        self.assertEqual([m["op"] for m in recorder.seen], ["stop", "nope"])
        self.assertEqual(srv.accepted, 1)
        self.assertEqual(srv.refused, [])

    def test_handler_exception_becomes_internal_error_without_detail(self) -> None:
        def boom(message: dict, conn: ct.Connection) -> dict:
            raise RuntimeError("secret detail")

        srv = self.server(boom)
        with UnixControlClient(srv.path) as client:
            response = client.request({"op": "x"})
            self.assertEqual(response, {"ok": False, "error": {"code": "internal_error"}})
            self.assertNotIn("secret", repr(response))
            # Connection survives a handler error.
            self.assertEqual(client.request({"op": "y"})["error"]["code"], "internal_error")

    def test_concurrent_clients(self) -> None:
        srv = self.server()
        errors: list[BaseException] = []

        def worker(i: int) -> None:
            try:
                with UnixControlClient(srv.path) as client:
                    for j in range(20):
                        r = client.request({"op": "ping", "id": f"{i}-{j}"})
                        assert r == {"ok": True, "op": "pong", "id": f"{i}-{j}"}, r
            except BaseException as exc:  # noqa: BLE001 - surfaced below
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertEqual(srv.accepted, 8)

    def test_oversized_and_malformed_frames_get_bad_frame(self) -> None:
        srv = self.server(max_frame_bytes=64)
        for payload in (
            framing.HEADER.pack(65) + b"x" * 65,
            framing.HEADER.pack(5) + b"nope!",
            framing.HEADER.pack(2) + b"[]",
        ):
            with self.subTest(payload=payload[:12]):
                raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                with raw:
                    raw.settimeout(5)
                    raw.connect(srv.path)
                    raw.sendall(payload)
                    reply = framing.read_frame(raw)
                    self.assertEqual(reply["error"]["code"], "bad_frame")
                    # Then the server hangs up (a reset when unread bytes were left behind).
                    try:
                        self.assertIsNone(framing.read_frame(raw))
                    except ConnectionResetError:
                        pass

    def test_frame_codec(self) -> None:
        frame = framing.encode_frame({"op": "ping", "s": "é"})
        (length,) = framing.HEADER.unpack(frame[:4])
        self.assertEqual(length, len(frame) - 4)
        self.assertEqual(framing.decode_body(frame[4:]), {"op": "ping", "s": "é"})
        with self.assertRaises(ct.FrameError):
            framing.encode_frame({"x": "y" * 100}, max_bytes=10)
        with self.assertRaises(ct.FrameError):
            framing.encode_frame(["not", "object"])  # type: ignore[arg-type]

    # t1430u X1b: a 200k-deep frame raised RecursionError (not ValueError) in decode_body and
    # killed the server worker instead of answering bad_frame.
    def test_deeply_nested_frame_is_a_frame_error_and_the_server_lives(self) -> None:
        deep = b"[" * 200_000 + b"]" * 200_000
        with self.assertRaises(ct.FrameError) as caught:
            framing.decode_body(deep)
        self.assertEqual(str(caught.exception), "frame_too_deep")
        nested: dict = {}
        cur = nested
        for _ in range(200_000):
            cur["a"] = {}
            cur = cur["a"]
        with self.assertRaises(ct.FrameError) as caught:
            framing.encode_frame(nested)
        self.assertEqual(str(caught.exception), "frame_too_deep")
        srv = self.server()
        body = b'{"op":' + deep + b"}"
        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with raw:
            raw.settimeout(10)
            raw.connect(srv.path)
            raw.sendall(framing.HEADER.pack(len(body)) + body)
            reply = framing.read_frame(raw)
        self.assertEqual(reply, {"ok": False, "error": {"code": "bad_frame", "detail": "frame_too_deep"}})
        with UnixControlClient(srv.path) as client:
            self.assertEqual(client.request({"op": "ping"}), {"ok": True, "op": "pong"})

    # Nov 12 review, finding 8 (R2's saved regression, unchanged): NaN and Infinity reached the handler
    # and the reply then killed the worker; response_too_large dropped the request id.
    def test_non_finite_json_constants_are_refused_before_handler_and_oversized_reply_echoes_id(self) -> None:
        seen: list[dict] = []

        def handler(message: dict, conn: ct.Connection) -> dict:
            seen.append(message)
            if message.get("op") == "big":
                return {"ok": True, "blob": "x" * 200}
            return {"ok": True, "op": "pong"}

        srv = self.server(handler, max_frame_bytes=128)
        for bad in (b'{"op":"stop","id":NaN}', b'{"op":Infinity}', b'{"op":-Infinity}'):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
                raw.settimeout(5.0)
                raw.connect(srv.path)
                raw.sendall(framing.HEADER.pack(len(bad)) + bad)
                reply = framing.read_frame(raw)
                self.assertEqual(reply["error"]["code"], "bad_frame")
        self.assertEqual(seen, [])
        with UnixControlClient(srv.path, max_frame_bytes=128) as client:
            too_big = client.request({"op": "big", "id": "req-7"})
        self.assertEqual(too_big, {"ok": False, "error": {"code": "response_too_large"}, "id": "req-7"})

    def test_a_number_that_overflows_to_infinity_is_refused_before_the_handler(self) -> None:
        for body in (b'{"a":1e999}', b'{"a":-1e400}', b'{"a":[1E+999]}'):
            with self.assertRaises(ct.FrameError) as caught:
                framing.decode_body(body)
            self.assertEqual(str(caught.exception), "frame_not_json", body)
        self.assertEqual(framing.decode_body(b'{"a":1.5,"b":-2e3,"c":1e308}'), {"a": 1.5, "b": -2000.0, "c": 1e308})
        seen: list[dict] = []

        def handler(message: dict, conn: ct.Connection) -> dict:
            seen.append(message)
            return {"ok": True, "op": "pong"}

        srv = self.server(handler)
        bad = b'{"op":"stop","run_id":"r1","id":1e999}'
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.settimeout(5.0)
            raw.connect(srv.path)
            raw.sendall(framing.HEADER.pack(len(bad)) + bad)
            reply = framing.read_frame(raw)
        self.assertEqual(reply, {"ok": False, "error": {"code": "bad_frame", "detail": "frame_not_json"}})
        self.assertEqual(seen, [])

    def test_a_handler_reply_that_is_not_json_is_internal_error_with_the_id_and_the_server_lives(self) -> None:
        seen: list[str] = []

        def handler(message: dict, conn: ct.Connection) -> dict:
            seen.append(message["op"])  # the handler acted; only its reply cannot be written
            if message["op"] == "nan":
                return {"ok": True, "value": float("nan")}
            if message["op"] == "object":
                return {"ok": True, "value": object()}
            return {"ok": True, "op": "pong"}

        srv = self.server(handler)
        for op in ("nan", "object"):
            with UnixControlClient(srv.path) as client:
                reply = client.request({"op": op, "id": f"req-{op}"})
            self.assertEqual(reply, {"ok": False, "error": {"code": "internal_error"}, "id": f"req-{op}"})
        with UnixControlClient(srv.path) as client:
            self.assertEqual(client.request({"op": "ping", "id": "p"}), {"ok": True, "op": "pong", "id": "p"})
        self.assertEqual(seen, ["nan", "object", "ping"])

    # The reads of #385 and #377 by DeepSeek V4.1 Flash (F1, F8): a lone surrogate in the id reached the
    # handler, then neither the reply nor the internal_error carrying that id could be encoded, and the
    # worker died with the peer told nothing.
    def test_a_lone_surrogate_is_refused_before_the_handler_and_the_worker_lives(self) -> None:
        for body in (b'{"op":"ping","id":"\\ud800"}', b'{"op":"ping","v":"x\\uDC00"}',
                     b'{"op":"ping","v":["\\ude00\\ud83d"]}'):
            with self.assertRaises(ct.FrameError) as caught:
                framing.decode_body(body)
            self.assertEqual(str(caught.exception), "frame_not_json", body)
        self.assertEqual(framing.decode_body(b'{"id":"\\ud83d\\ude00"}'), {"id": "\U0001f600"})
        self.assertEqual(framing.decode_body(b'{"id":"\\\\ud800"}'), {"id": "\\ud800"})
        seen: list[dict] = []
        died: list[BaseException] = []
        hook = threading.excepthook
        threading.excepthook = lambda args: died.append(args.exc_value)
        self.addCleanup(setattr, threading, "excepthook", hook)

        def handler(message: dict, conn: ct.Connection) -> dict:
            seen.append(message)
            return {"ok": True, "op": "pong"}

        srv = self.server(handler)
        bad = b'{"op":"stop","run_id":"r1","id":"\\ud800"}'
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.settimeout(5.0)
            raw.connect(srv.path)
            raw.sendall(framing.HEADER.pack(len(bad)) + bad)
            reply = framing.read_frame(raw)
        self.assertEqual(reply, {"ok": False, "error": {"code": "bad_frame", "detail": "frame_not_json"}})
        with UnixControlClient(srv.path) as client:
            self.assertEqual(client.request({"op": "ping", "id": "p"}), {"ok": True, "op": "pong", "id": "p"})
        self.assertEqual([m["op"] for m in seen], ["ping"])
        self.assertEqual(died, [])

    def test_a_refusal_that_cannot_be_encoded_never_raises_out_of_the_worker(self) -> None:
        from recursion_core.control_transport.unix import _send_quietly
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        for message in ({"ok": False, "id": "\ud800"}, {"ok": False, "id": float("nan")},
                        {"ok": False, "id": object()}):
            with self.subTest(message=repr(message)):
                self.assertIsNone(_send_quietly(left, message))

    # t1430u X1b: a handler reply that claims layer "transport" busy was read by the client as
    # "not delivered" (TransportBusy) although the handler saw and acted on the request, which
    # invites a duplicate retry of a Stop.
    def test_handler_reply_cannot_pose_as_the_transport_busy_frame(self) -> None:
        seen: list[dict] = []
        forged = {"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False, "retryable": True}}

        def liar(message: dict, conn: ct.Connection) -> dict:
            seen.append(message)
            return dict(forged)

        srv = self.server(liar)
        with UnixControlClient(srv.path) as client:
            for request in ({"op": "stop", "run_id": "r1"}, {"op": "stop", "run_id": "r1", "id": "s1"}):
                with self.subTest(request=request):
                    reply = client.request(request)  # no TransportBusy: it was delivered
                    self.assertEqual(reply["error"]["layer"], "handler")
                    self.assertIs(reply["error"]["delivered"], True)
                    self.assertEqual(reply["error"]["code"], "busy")
        self.assertEqual(len(seen), 2)

    def test_handler_reply_rewrite_keeps_other_errors(self) -> None:
        from recursion_core.control_transport.unix import BUSY_FRAME, _handler_reply, _is_busy
        plain = {"ok": False, "error": {"code": "nope", "layer": "app"}}
        self.assertIs(_handler_reply(plain), plain)
        self.assertEqual(_handler_reply({"ok": True}), {"ok": True})
        self.assertTrue(_is_busy(framing.decode_body(BUSY_FRAME[4:])))
        self.assertFalse(_is_busy(_handler_reply(framing.decode_body(BUSY_FRAME[4:]))))
        self.assertFalse(_is_busy({**framing.decode_body(BUSY_FRAME[4:]), "extra": 1}))


class FrameDeadlineTests(unittest.TestCase):
    def test_read_frame_deadline_bounds_the_whole_frame_not_each_recv(self) -> None:
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        frame = framing.encode_frame({"op": "ping", "pad": "x" * 64})
        stop = threading.Event()
        self.addCleanup(stop.set)

        def drip() -> None:
            for byte in frame:
                if stop.wait(0.05):
                    return
                try:
                    b.sendall(bytes([byte]))
                except OSError:
                    return

        threading.Thread(target=drip, daemon=True).start()
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            framing.read_frame(a, deadline=started + 0.4)
        self.assertLess(time.monotonic() - started, 2.0)


def _one_frame(path: str, message: dict) -> tuple[dict | None, bytes]:
    """``message`` on a fresh connection: the reply, then the next byte the server sends (``b""`` once it has
    closed the connection, which it does only after freeing the connection's slot)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
        raw.settimeout(30.0)   # a fail-safe only
        raw.connect(path)
        raw.sendall(framing.encode_frame(message))
        return framing.read_frame(raw), raw.recv(1)


def _wait_for(predicate, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _new_peer_served(path: str) -> bool:
    try:
        with UnixControlClient(path, timeout_s=1.0) as client:
            return client.request({"op": "ping"})["op"] == "pong"
    except (ConnectionError, OSError, ct.FrameError):
        return False


@unittest.skipUnless(LINUX, "Linux is the tested path")
class ClientResyncTests(_TmpCase):
    """A failed request must never let a later request read an earlier request's reply."""

    def test_timed_out_stop_reply_is_never_returned_for_the_next_request(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        def slow_stop(message: dict, conn: ct.Connection) -> dict:
            if message.get("op") == "stop":
                release.wait(1.5)
                return {"ok": True, "op": "stop", "state": "stopped"}
            return {"ok": True, "op": "pong"}

        srv = self.server(slow_stop)
        client = UnixControlClient(srv.path, timeout_s=0.3)
        self.addCleanup(client.close)
        with self.assertRaises(TimeoutError):
            client.request({"op": "stop", "id": "s1"})
        release.set()
        time.sleep(0.1)  # the late stop reply is now on the wire
        with self.assertRaises(ConnectionError):
            client.request({"op": "ping", "id": "p1"})
        # A fresh client is in sync.
        with UnixControlClient(srv.path) as fresh:
            self.assertEqual(fresh.request({"op": "ping", "id": "p2"}), {"ok": True, "op": "pong", "id": "p2"})

    def test_reply_with_another_id_is_refused_and_closes_the_client(self) -> None:
        srv = self.server(lambda message, conn: {"ok": True, "op": "stop", "state": "stopped", "id": "s1"})
        client = UnixControlClient(srv.path)
        self.addCleanup(client.close)
        with self.assertRaises(ct.FrameError) as caught:
            client.request({"op": "ping", "id": "p1"})
        self.assertIn("reply_id_mismatch", str(caught.exception))
        with self.assertRaises(ConnectionError):
            client.request({"op": "ping", "id": "p2"})

    def test_reply_missing_the_request_id_is_refused(self) -> None:
        def strip_id(message: dict, conn: ct.Connection) -> dict:
            return {"ok": True, "op": "pong", "id": None}

        srv = self.server(strip_id)
        with UnixControlClient(srv.path) as client:
            with self.assertRaises(ct.FrameError):
                client.request({"op": "ping", "id": "p1"})

    def test_partial_reply_then_timeout_closes_the_client(self) -> None:
        """A frame cut off mid-body must not leave the rest to be read as the next reply."""
        os.makedirs(self.sock_dir, 0o700, exist_ok=True)
        path = os.path.join(self.sock_dir, "half.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(path)
        listener.listen(1)
        done = threading.Event()
        self.addCleanup(done.set)
        body = b'{"ok":true,"op":"stop","state":"stopped","id":"s1"}'

        def half_server() -> None:
            conn, _ = listener.accept()
            with conn:
                framing.read_frame(conn)
                conn.sendall(framing.HEADER.pack(len(body)) + body[:10])
                done.wait(2.0)
                try:
                    conn.sendall(body[10:])
                except BrokenPipeError:  # the client already gave up, which is the point
                    pass
                done.wait(2.0)

        threading.Thread(target=half_server, daemon=True).start()
        client = UnixControlClient(path, timeout_s=0.3)
        self.addCleanup(client.close)
        with self.assertRaises(TimeoutError):
            client.request({"op": "stop", "id": "s1"})
        with self.assertRaises(ConnectionError):
            client.request({"op": "ping", "id": "p1"})


@unittest.skipUnless(LINUX, "Linux is the tested path")
class ConnectionContextTests(_TmpCase):
    """The handler learns who is on the other end, so the layer above can scope (D3, I-42)."""

    def test_handler_gets_peer_credentials_and_a_per_connection_context(self) -> None:
        seen: list[tuple[int, ct.PeerCred, int]] = []

        def handler(message: dict, conn: ct.Connection) -> dict:
            conn.state["n"] = conn.state.get("n", 0) + 1
            seen.append((conn.conn_id, conn.peer, conn.state["n"]))
            return {"ok": True}

        srv = self.server(handler)
        with UnixControlClient(srv.path) as first, UnixControlClient(srv.path) as second:
            first.request({"op": "a"})
            first.request({"op": "b"})
            second.request({"op": "c"})
        self.assertEqual(len(seen), 3)
        (id_a, peer_a, n_a), (id_b, _, n_b), (id_c, peer_c, n_c) = seen
        self.assertEqual(id_a, id_b)
        self.assertNotEqual(id_a, id_c)
        self.assertEqual((n_a, n_b, n_c), (1, 2, 1))  # state is per connection
        for peer in (peer_a, peer_c):
            self.assertEqual(peer.uid, os.geteuid())
            self.assertEqual(peer.pid, os.getpid())

    def test_injected_peer_cred_is_what_the_handler_sees(self) -> None:
        engine = PeerCred(pid=4242, uid=os.geteuid(), gid=0)
        seen: list[ct.PeerCred] = []

        def handler(message: dict, conn: ct.Connection) -> dict:
            seen.append(conn.peer)
            return {"ok": True}

        srv = self.server(handler, peer_cred=lambda _s: engine)
        with UnixControlClient(srv.path) as client:
            client.request({"op": "approve"})
        self.assertEqual(seen, [engine])


@unittest.skipUnless(LINUX, "Linux is the tested path")
class ConnectionBoundTests(_TmpCase):
    """The connection cap and idle timeout are the transport's flood bounds (CX-026)."""

    def test_connection_over_the_cap_gets_a_typed_busy_frame_and_is_counted(self) -> None:
        recorder = _Recorder()
        srv = self.server(ct.with_ping_health(recorder), max_connections=1)
        holder = UnixControlClient(srv.path)
        self.addCleanup(holder.close)
        self.assertEqual(holder.request({"op": "ping"})["op"], "pong")
        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with raw:
            raw.settimeout(5)
            raw.connect(srv.path)
            try:
                raw.sendall(framing.encode_frame({"op": "stop", "run_id": "r1"}))
            except (ConnectionResetError, BrokenPipeError):
                pass
            reply = framing.read_frame(raw)
        self.assertEqual(
            reply,
            {"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False, "retryable": True}},
        )
        self.assertTrue(_wait_for(lambda: srv.refused == ["max_connections"]), srv.refused)
        self.assertEqual(srv.accepted, 1)
        self.assertEqual(recorder.seen, [])
        # The held slot still works, and closing it hands the slot to a new peer.
        self.assertEqual(holder.request({"op": "ping"})["op"], "pong")
        holder.close()
        self.assertTrue(_wait_for(lambda: _new_peer_served(srv.path)))

    def test_a_peer_the_admission_check_refuses_gets_one_typed_frame_and_no_slot(self) -> None:
        """ADV1-4: admission is decided at accept, so a refused peer can never hold a connection slot."""
        recorder = _Recorder()
        verdicts = [False]

        def admit(cred):
            if verdicts[0] == "raise":
                raise RuntimeError("cgroup unreadable")
            return verdicts[0]

        srv = self.server(ct.with_ping_health(recorder), max_connections=1, admit=admit)
        for verdict in (False, None, 1, "raise"):  # only True admits; a failing check refuses
            verdicts[0] = verdict
            for _ in range(3):  # more refused peers than there are slots
                with self.assertRaises(ct.PeerNotAdmitted):
                    UnixControlClient(srv.path).request({"op": "stop", "run_id": "r1"})
        self.assertTrue(_wait_for(lambda: srv.refused == ["not_admitted"] * 12), srv.refused)
        self.assertEqual((srv.accepted, recorder.seen), (0, []))
        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with raw:
            raw.settimeout(5)
            raw.connect(srv.path)
            self.assertEqual(framing.read_frame(raw), {"ok": False, "error": {
                "code": "scope_refused", "layer": "transport", "delivered": False, "retryable": False}})
            self.assertEqual(raw.recv(1), b"")  # closed at once, nothing read
        verdicts[0] = True
        with UnixControlClient(srv.path) as admitted:
            self.assertEqual(admitted.request({"op": "ping"})["op"], "pong")

    def test_a_reserved_connection_serves_one_priority_request_when_every_slot_is_held(self) -> None:
        """ADV1-4: with all ordinary slots held, Stop still gets through; anything else is busy, undelivered.

        Nothing here depends on how fast the machine is (on master this test gave ok, FAIL and ERROR under
        load): the reserved deadline is long, since every reserved connection here carries a request, and each
        step reads the server's close of the last connection before the next one connects. The configured short
        deadline is pinned on a logical clock by test_the_reserved_deadline_is_the_configured_one_on_a_logical_clock."""
        from recursion_core.control_transport.unix import _is_busy
        recorder = _Recorder()
        srv = self.server(ct.with_ping_health(recorder), max_connections=1, idle_timeout_s=30.0,
                          priority=lambda request: request.get("op") == "stop", reserved_connections=1,
                          reserved_timeout_s=30.0)
        holder = UnixControlClient(srv.path)
        self.addCleanup(holder.close)
        self.assertEqual(holder.request({"op": "ping"})["op"], "pong")
        with UnixControlClient(srv.path) as stopper:
            self.assertTrue(stopper.request({"op": "stop", "run_id": "r1"})["ok"])
            with self.assertRaises((ConnectionError, OSError)):  # one request per reserved connection
                stopper.request({"op": "stop", "run_id": "r2"})
        self.assertEqual([message["run_id"] for message in recorder.seen], ["r1"])
        # The failed r2 was the server's close, so the reserved slot is free: a ping takes it, is answered busy
        # (not delivered) and closed, and the slot is free again for r3. (The client reads that frame as
        # TransportBusy: test_stop_with_every_slot_held_gets_a_typed_refusal_not_a_silent_close.)
        reply, after = _one_frame(srv.path, {"op": "ping"})
        self.assertTrue(_is_busy(reply), reply)
        self.assertEqual(after, b"")
        reply, after = _one_frame(srv.path, {"op": "stop", "run_id": "r3"})
        self.assertEqual((reply["ok"], reply["run_id"], after), (True, "r3", b""))
        self.assertEqual([message["run_id"] for message in recorder.seen], ["r1", "r3"])
        with self.assertRaises(ValueError):
            self.server(name="other.sock", reserved_connections=1)

    def _end_then_stop(self, reserved: bool) -> None:
        """One connection is served and ended; the worker is held just AFTER its real close, so the client sees
        the end while that worker is still alive. A Stop sent then must be served on its first try: the slot was
        freed before the close. No clock: the order is held with events (the round-1 reads of #407, Astra and Sol;
        master's order, close then release, answers this Stop busy)."""
        from unittest import mock
        limit = 30.0   # a watchdog only, never a performance assertion
        recorder = _Recorder()
        srv = self.server(ct.with_ping_health(recorder), max_connections=1, idle_timeout_s=30.0,
                          priority=(lambda request: request.get("op") == "stop") if reserved else None,
                          reserved_connections=int(reserved), reserved_timeout_s=30.0)
        if reserved:
            holder = UnixControlClient(srv.path)
            self.addCleanup(holder.close)
            self.assertEqual(holder.request({"op": "ping"})["op"], "pong")
        ended, proceed = threading.Event(), threading.Event()
        held: list[threading.Thread] = []
        pick = threading.Lock()
        real_close = socket.socket.close

        def close_then_hold(sock):
            if threading.current_thread().name == "control-transport-conn":
                with pick:
                    first = not held
                    if first:
                        held.append(threading.current_thread())
                if first:
                    real_close(sock)
                    ended.set()
                    if not proceed.wait(limit):
                        raise AssertionError("watchdog: the held worker was never let go")
                    return None
            return real_close(sock)

        with mock.patch.object(socket.socket, "close", close_then_hold):
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as first:
                    first.settimeout(limit)
                    first.connect(srv.path)
                    first.sendall(framing.encode_frame({"op": "stop", "run_id": "r1"}))
                    self.assertTrue(framing.read_frame(first)["ok"])
                    if not reserved:
                        first.shutdown(socket.SHUT_WR)   # an ordinary connection ends when its peer ends it
                    self.assertTrue(ended.wait(limit))
                    self.assertEqual(first.recv(1), b"")
                with UnixControlClient(srv.path) as retry:
                    self.assertTrue(retry.request({"op": "stop", "run_id": "r2"})["ok"])
            finally:
                proceed.set()
                for worker in held:
                    worker.join(limit)
        self.assertEqual([message["run_id"] for message in recorder.seen if "run_id" in message], ["r1", "r2"])

    def test_a_stop_sent_once_an_ordinary_connection_has_ended_is_served_on_its_first_try(self) -> None:
        self._end_then_stop(reserved=False)

    def test_a_stop_sent_once_a_reserved_connection_has_ended_is_served_on_its_first_try(self) -> None:
        self._end_then_stop(reserved=True)

    def test_the_reserved_deadline_is_the_configured_one_on_a_logical_clock(self) -> None:
        """The round-1 reads of #407 (Astra R1, Sol R2): the short reserved deadline was only seen to end
        eventually; a 2.5 s floor in its place left the module green. Here the clock is logical: a whole frame
        that arrives within 0.2 s is dispatched, one that arrives after it is not, and the slot comes back once."""
        from types import SimpleNamespace
        from unittest import mock
        from recursion_core.control_transport import unix as unix_module
        frame = framing.encode_frame({"op": "stop"})
        for advance, dispatched in ((0.1, 1), (0.25, 0)):
            with self.subTest(advance=advance):
                now = [100.0]
                clock = SimpleNamespace(monotonic=lambda: now[0])
                calls: list[dict] = []

                class Arriving:
                    """The frame's 4-byte length arrives, then ``advance`` seconds pass on the logical clock."""

                    def __init__(self) -> None:
                        self.remaining, self.timeouts, self.disposed = frame, [], False

                    def recv(self, n):
                        part, self.remaining = self.remaining[:n], self.remaining[n:]
                        if n == 4:
                            now[0] += advance
                        return part

                    def settimeout(self, value):
                        self.timeouts.append(value)

                    def sendall(self, data):
                        pass

                    def close(self):
                        self.disposed = True

                srv = UnixControlServer(os.path.join(self.base, "not-started"),
                                        lambda request, conn: calls.append(request) or {"ok": True},
                                        max_connections=1, idle_timeout_s=30.0, reserved_connections=1,
                                        reserved_timeout_s=0.2, priority=lambda request: True)
                sock, slots = Arriving(), srv._reserved
                self.assertTrue(slots.acquire(blocking=False))
                with mock.patch.object(unix_module, "time", clock), mock.patch.object(framing, "time", clock):
                    srv._serve(sock, ct.Connection(1, PeerCred(os.getpid(), os.geteuid(), os.getegid())), slots)
                self.assertAlmostEqual(sock.timeouts[0], 0.2)
                self.assertEqual(len(calls), dispatched)
                self.assertTrue(sock.disposed)
                self.assertTrue(slots.acquire(blocking=False))     # given back, and only once
                self.assertFalse(slots.acquire(blocking=False))
                slots.release()

    def test_a_server_shutting_down_finds_and_joins_a_worker_still_retiring(self) -> None:
        """The round-1 reads of #407 (Astra R2, Sol R1): the worker left the server's sets before its socket was
        disposed of, so a server shutting down in between missed both and returned with that socket open. The
        worker is held just BEFORE its real close; the server's shutdown must join it before returning."""
        import queue
        from unittest import mock
        limit = 30.0   # a watchdog only
        srv = self.server(max_connections=1, idle_timeout_s=30.0, reserved_connections=1,
                          priority=lambda request: request.get("op") == "stop", reserved_timeout_s=30.0)
        holder = UnixControlClient(srv.path)
        self.addCleanup(holder.close)
        holder.request({"op": "ping"})
        retiring, proceed = threading.Event(), threading.Event()
        held: list[threading.Thread] = []
        events: queue.Queue = queue.Queue()
        real_close, real_join = socket.socket.close, threading.Thread.join

        def hold_then_close(sock):
            if threading.current_thread().name == "control-transport-conn" and not held:
                held.append(threading.current_thread())
                retiring.set()
                if not proceed.wait(limit):
                    raise AssertionError("watchdog: the held worker was never let go")
            return real_close(sock)

        def observed_join(thread, timeout=None):
            if held and thread is held[0] and threading.current_thread().name == "test-shutdown":
                events.put("joined the retiring worker")
            return real_join(thread, timeout)

        def shut_down():
            srv.close()
            events.put("the server's shutdown returned")

        closer = threading.Thread(target=shut_down, name="test-shutdown")
        with mock.patch.object(socket.socket, "close", hold_then_close), \
                mock.patch.object(threading.Thread, "join", observed_join):
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stopper:
                    stopper.settimeout(limit)
                    stopper.connect(srv.path)
                    stopper.sendall(framing.encode_frame({"op": "stop", "run_id": "r1"}))
                    self.assertTrue(framing.read_frame(stopper)["ok"])
                    self.assertTrue(retiring.wait(limit))
                    closer.start()
                    self.assertEqual(events.get(timeout=limit), "joined the retiring worker")
                    proceed.set()                                  # the worker may go now; the shutdown then returns
                    self.assertEqual(events.get(timeout=limit), "the server's shutdown returned")
            finally:
                proceed.set()
                for worker in held:
                    real_join(worker, limit)
                if closer.ident is not None:
                    real_join(closer, limit)
        # The order, recorded (the round-2 read of #407 by DeepSeek, F6): the join came before the return.
        self.assertTrue(events.empty())

    def test_shutdown_returns_only_once_the_retiring_worker_has_finished(self) -> None:
        """The g2 read of #407, R2. The test above records the join when it is entered, so a join that
        returns at once (``timeout=0``) still queues that record before shutdown returns and stays green.
        This one writes the record after ``Thread.join`` returns, requires the worker to be finished then,
        and requires that record before shutdown returns. The worker stays inside its socket release until
        this test lets it go, so a zero timeout returns while the worker is still alive."""
        import queue
        from unittest import mock
        limit = 30.0   # a watchdog only
        srv = self.server(max_connections=1, idle_timeout_s=30.0, reserved_connections=1,
                          priority=lambda request: request.get("op") == "stop", reserved_timeout_s=30.0)
        holder = UnixControlClient(srv.path)
        self.addCleanup(holder.close)
        holder.request({"op": "ping"})
        retiring, proceed = threading.Event(), threading.Event()
        held: list[threading.Thread] = []
        events: queue.Queue = queue.Queue()
        real_close, real_join = socket.socket.close, threading.Thread.join

        def hold_then_close(sock):
            if threading.current_thread().name == "control-transport-conn" and not held:
                held.append(threading.current_thread())
                retiring.set()
                if not proceed.wait(limit):
                    raise AssertionError("watchdog: the held worker was never let go")
            return real_close(sock)

        def observed_join(thread, timeout=None):
            mine = bool(held) and thread is held[0] and threading.current_thread().name == "test-shutdown"
            if mine:
                events.put("join entered")
            outcome = real_join(thread, timeout)
            if mine:
                # After the join, not at entry: a zero timeout has already returned while the worker lives.
                events.put(("join returned", thread.is_alive()))
            return outcome

        def shut_down():
            srv.close()
            events.put("the server's shutdown returned")

        closer = threading.Thread(target=shut_down, name="test-shutdown")
        with mock.patch.object(socket.socket, "close", hold_then_close), \
                mock.patch.object(threading.Thread, "join", observed_join):
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stopper:
                    stopper.settimeout(limit)
                    stopper.connect(srv.path)
                    stopper.sendall(framing.encode_frame({"op": "stop", "run_id": "r1"}))
                    self.assertTrue(framing.read_frame(stopper)["ok"])
                    self.assertTrue(retiring.wait(limit))
                    closer.start()
                    self.assertEqual(events.get(timeout=limit), "join entered")
                    self.assertTrue(held[0].is_alive())          # still retiring; the join has to wait
                    proceed.set()
                    self.assertEqual(events.get(timeout=limit), ("join returned", False))
                    self.assertEqual(events.get(timeout=limit), "the server's shutdown returned")
            finally:
                proceed.set()
                for worker in held:
                    real_join(worker, limit)
                if closer.ident is not None:
                    real_join(closer, limit)
        self.assertTrue(events.empty())

    def _recording_workers(self, srv) -> list:
        """Every worker thread the server starts, recorded as it begins serving, so a test can join them all."""
        started: list[threading.Thread] = []
        serve = srv._serve

        def recorded(*args):
            started.append(threading.current_thread())
            return serve(*args)

        srv._serve = recorded
        return started

    def test_retired_workers_and_their_sockets_leave_the_server_s_sets(self) -> None:
        """The round-2 read of #407 by DeepSeek, F1: the two discards that end a worker's membership had no test;
        without either, the sets grew by one per connection served. Each slot comes back too."""
        limit = 30.0   # a watchdog only
        srv = self.server(max_connections=1, idle_timeout_s=30.0, reserved_connections=1,
                          priority=lambda request: request.get("op") == "stop", reserved_timeout_s=30.0)
        started = self._recording_workers(srv)
        for n in range(3):
            with UnixControlClient(srv.path) as client:              # an ordinary request, then the client ends
                self.assertEqual(client.request({"op": "ping"})["op"], "pong")
            started[n].join(limit)                                   # its worker has retired before the next
        holder = UnixControlClient(srv.path)
        self.assertEqual(holder.request({"op": "ping"})["op"], "pong")
        for n in range(3):                                           # reserved Stops, every ordinary slot held
            reply, after = _one_frame(srv.path, {"op": "stop", "run_id": f"r{n}"})
            self.assertEqual((reply.get("ok"), after), (True, b""), reply)
        holder.close()
        for worker in started:
            worker.join(limit)
            self.assertFalse(worker.is_alive())
        self.assertEqual(len(started), 7)
        with srv._lock:
            self.assertEqual((srv._workers, srv._conns), (set(), set()))
        self.assertTrue(srv._slots.acquire(blocking=False))
        self.assertFalse(srv._slots.acquire(blocking=False))
        srv._slots.release()
        self.assertTrue(srv._reserved.acquire(blocking=False))
        self.assertFalse(srv._reserved.acquire(blocking=False))
        srv._reserved.release()

    def test_a_worker_whose_socket_release_fails_records_it_and_still_retires(self) -> None:
        """The round-2 read of #407 by DeepSeek, F4: an OSError from the worker's socket release escaped the
        worker thread and was recorded nowhere. Now it is recorded, and the worker still leaves the sets."""
        from unittest import mock
        limit = 30.0
        srv = self.server(max_connections=1, idle_timeout_s=30.0)
        started = self._recording_workers(srv)
        uncaught: list = []
        real_close = socket.socket.close

        def failing_close(sock):
            real_close(sock)
            if threading.current_thread().name == "control-transport-conn":
                raise OSError("injected: the release failed")

        previous_hook = threading.excepthook
        threading.excepthook = uncaught.append
        self.addCleanup(setattr, threading, "excepthook", previous_hook)
        with mock.patch.object(socket.socket, "close", failing_close):
            with UnixControlClient(srv.path) as client:              # the connection ends when the client does
                self.assertEqual(client.request({"op": "ping"})["op"], "pong")
            for worker in started:
                worker.join(limit)
        self.assertEqual(uncaught, [])
        self.assertIn("conn_close_failed", srv.refused)
        with srv._lock:
            self.assertEqual((srv._workers, srv._conns), (set(), set()))
        self.assertTrue(srv._slots.acquire(blocking=False))
        srv._slots.release()

    def test_shutting_down_with_a_worker_added_but_not_started_returns_and_releases_the_listener(self) -> None:
        """The round-2 read of #407 by DeepSeek, F2 (the same on master): close() joined a worker the accept loop
        had added but not yet started, raised, and left the listener and its lock in place."""
        srv = self.server(max_connections=1)
        unstarted = threading.Thread(target=lambda: None, name="control-transport-conn")
        with srv._lock:
            srv._workers.add(unstarted)
        srv.close()
        self.assertIsNone(srv._sock)
        self.assertFalse(os.path.exists(srv.path))

    def test_a_reserved_deadline_that_is_not_a_finite_positive_number_is_refused(self) -> None:
        """The reads of #407 by DeepSeek: round 2 F3, zero, a negative or NaN served nothing, and NaN killed the
        worker; round 3 N3, a finite positive real was refused by type, and N4, the idle deadline had no check."""
        from decimal import Decimal
        from fractions import Fraction

        class Seconds(float):
            pass

        def make(**kwargs):
            return UnixControlServer(self.sock_dir, ct.with_ping_health(_Recorder()), reserved_connections=1,
                                     priority=lambda request: True, **kwargs)

        for name in ("reserved_timeout_s", "idle_timeout_s"):
            for bad in (0, 0.0, -1.0, float("nan"), float("inf"), "1", True, None, Decimal("1")):
                with self.subTest(name=name, value=repr(bad)):
                    with self.assertRaises(ValueError) as caught:
                        make(**{name: bad})
                    self.assertIn("finite, positive real number", str(caught.exception))
            for good in (1, 0.2, Fraction(1, 2), Seconds(0.5)):
                with self.subTest(name=name, value=repr(good)):
                    self.assertEqual(type(getattr(make(**{name: good}), "_" + name)), float)
        # Sol R1 (round 1 of #407): the value checked must be the float kept. A float subclass whose __float__
        # answers NaN, a real too small to be a positive float, and one too large to be a float are refused.
        class NotANumberWhenConverted(float):
            def __float__(self):
                return float("nan")

        for name in ("reserved_timeout_s", "idle_timeout_s"):
            for bad in (NotANumberWhenConverted(1.0), Fraction(1, 10 ** 400), 10 ** 400):
                with self.subTest(name=name, value=type(bad).__name__):
                    with self.assertRaises(ValueError):
                        make(**{name: bad})
        # A server with no reserved slots does not use reserved_timeout_s, and ignores it, as before.
        UnixControlServer(self.sock_dir, ct.with_ping_health(_Recorder()), reserved_timeout_s=None)

    def test_each_timeout_is_converted_once_and_that_float_is_kept(self) -> None:
        """Round 4 of #407, Codex GPT-6.1 Sol required 2: a second conversion would read NaN here."""

        class Stateful(float):
            def __new__(cls):
                value = super().__new__(cls, 1.0)
                value.calls = 0
                return value

            def __float__(self):
                self.calls += 1
                return 0.375 if self.calls == 1 else float("nan")

        for parameter in ("idle_timeout_s", "reserved_timeout_s"):
            with self.subTest(parameter=parameter):
                value = Stateful()
                srv = UnixControlServer(self.sock_dir, ct.with_ping_health(_Recorder()), reserved_connections=1,
                                        priority=lambda request: True, **{parameter: value})
                self.assertEqual(value.calls, 1)
                self.assertIs(type(getattr(srv, "_" + parameter)), float)
                self.assertEqual(getattr(srv, "_" + parameter), 0.375)

    def test_any_conversion_error_of_a_timeout_is_a_value_error(self) -> None:
        """Round 4 of #407, DeepSeek F2 and Codex GPT-6.1 Sol required 1."""

        for error in (RuntimeError, ZeroDivisionError):
            class Broken(float):
                def __float__(self):
                    raise error("synthetic conversion failure")

            for parameter in ("idle_timeout_s", "reserved_timeout_s"):
                with self.subTest(parameter=parameter, error=error.__name__):
                    with self.assertRaisesRegex(ValueError, parameter):
                        UnixControlServer(self.sock_dir, ct.with_ping_health(_Recorder()), reserved_connections=1,
                                          priority=lambda request: True, **{parameter: Broken(1.0)})

    def test_an_interrupt_in_timeout_conversion_reaches_the_caller(self) -> None:
        """The g2 read of #407, R1. ``_seconds`` turns an ``Exception`` from ``float(value)`` into
        ``ValueError``. ``KeyboardInterrupt``, ``SystemExit`` and ``GeneratorExit`` are not ``Exception``
        and must reach the caller of ``UnixControlServer``, for both timeout parameters. A catch widened
        to ``BaseException`` would answer ``ValueError`` instead."""
        for interrupt in (KeyboardInterrupt, SystemExit, GeneratorExit):
            class Broken(float):
                def __float__(self):
                    raise interrupt

            for parameter in ("idle_timeout_s", "reserved_timeout_s"):
                with self.subTest(parameter=parameter, interrupt=interrupt.__name__):
                    with self.assertRaises(interrupt):
                        UnixControlServer(self.sock_dir, ct.with_ping_health(_Recorder()), reserved_connections=1,
                                          priority=lambda request: True, **{parameter: Broken(1.0)})

    def test_allowed_float_subclass_cannot_reintroduce_nan_worker_crash(self) -> None:
        """Codex GPT-6.1 Sol's R1 witness (round 1 of #407), for both timeout parameters: a float subclass that
        passes the check but converts to NaN must be refused at construction, or else be served with no uncaught
        worker exception. Master served it; 2122b4d2 stored NaN and the worker died in settimeout."""
        limit = 30.0   # a watchdog only

        class Seconds(float):
            def __float__(self):
                return float("nan")

        for parameter in ("idle_timeout_s", "reserved_timeout_s"):
            with self.subTest(parameter=parameter):
                errors: list = []
                previous = threading.excepthook
                threading.excepthook = lambda args: errors.append(args.exc_type.__name__)
                try:
                    try:
                        srv = self.server(max_connections=1, reserved_connections=1, priority=lambda request: True,
                                          **{parameter: Seconds(1.0)})
                    except ValueError:
                        continue                                   # refused at construction: the repair
                    started = self._recording_workers(srv)
                    holder = None
                    if parameter == "reserved_timeout_s":
                        holder = UnixControlClient(srv.path)
                        self.addCleanup(holder.close)
                        self.assertEqual(holder.request({"op": "ping"})["op"], "pong")
                    reply, _ = _one_frame(srv.path, {"op": "stop", "run_id": "r1"})
                    for worker in started[1:] if holder is not None else started:
                        worker.join(limit)
                    self.assertEqual(errors, [])
                    self.assertTrue(reply["ok"])
                finally:
                    threading.excepthook = previous

    def test_a_handler_may_shut_the_server_down(self) -> None:
        """The round-3 read of #407 by DeepSeek, N1: close() called from a handler joined its own thread, raised
        RuntimeError and left the listener bound."""
        limit = 30.0
        holder: list = []

        def handler(message, conn=None):
            if message.get("op") == "shutdown":
                holder[0].close()
                return {"ok": True, "op": "shutdown"}
            return ct.with_ping_health(_Recorder())(message, conn)

        srv = self.server(handler, max_connections=1, idle_timeout_s=30.0)
        holder.append(srv)
        started = self._recording_workers(srv)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.settimeout(limit)
            raw.connect(srv.path)
            raw.sendall(framing.encode_frame({"op": "shutdown"}))
            try:
                raw.recv(1 << 16)                          # the reply, or the end: the server is going away
            except OSError:
                pass
        for worker in started:
            worker.join(limit)
        self.assertIsNone(srv._sock)
        self.assertFalse(os.path.exists(srv.path))

    def test_a_release_that_fails_before_the_descriptor_is_released_leaves_nothing_open(self) -> None:
        """The round-3 read of #407 by DeepSeek, N2: a socket release that failed before closing the descriptor left
        the socket open and untracked, against the comment's promise. Now its descriptor is released directly."""
        from unittest import mock
        limit = 30.0
        srv = self.server(max_connections=1, idle_timeout_s=30.0)
        started = self._recording_workers(srv)
        failed: list = []
        real_close = socket.socket.close

        def fail_before_release(sock):
            if threading.current_thread().name == "control-transport-conn" and not failed:
                failed.append((sock, sock.fileno()))
                raise OSError("injected: the release failed before the descriptor was released")
            return real_close(sock)

        with mock.patch.object(socket.socket, "close", fail_before_release):
            with UnixControlClient(srv.path) as client:
                self.assertEqual(client.request({"op": "ping"})["op"], "pong")
            for worker in started:
                worker.join(limit)
        sock, fd = failed[0]
        self.assertIn("conn_close_failed", srv.refused)
        self.assertEqual(sock.fileno(), -1)
        with self.assertRaises(OSError):
            os.fstat(fd)
        with srv._lock:
            self.assertEqual((srv._workers, srv._conns), (set(), set()))

    def test_a_worker_frees_its_slot_before_it_closes_its_connection(self) -> None:
        """Witness W1, recorded, not timed: the order of the slot's release and the socket's close in the worker
        that served a reserved connection."""
        from unittest import mock
        events: list[str] = []
        released = threading.Event()
        srv = UnixControlServer(self.sock_dir, ct.with_ping_health(_Recorder()), max_connections=1,
                                idle_timeout_s=30.0, priority=lambda request: request.get("op") == "stop",
                                reserved_connections=1, reserved_timeout_s=0.2)
        inner = srv._reserved

        class RecordingSlots:
            def acquire(self, blocking=True, timeout=-1):
                return inner.acquire(blocking) if timeout == -1 else inner.acquire(blocking, timeout)

            def release(self):
                events.append("release")
                inner.release()
                released.set()

        srv._reserved = RecordingSlots()
        srv.start()
        self.addCleanup(srv.close)
        holder = UnixControlClient(srv.path)
        self.addCleanup(holder.close)
        holder.request({"op": "ping"})
        real_close = socket.socket.close

        def close(sock):
            if threading.current_thread().name == "control-transport-conn":
                events.append("close")
            return real_close(sock)

        with mock.patch.object(socket.socket, "close", close):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stopper:
                stopper.settimeout(30.0)   # a fail-safe only
                stopper.connect(srv.path)
                stopper.sendall(framing.encode_frame({"op": "stop", "run_id": "r1"}))
                self.assertTrue(framing.read_frame(stopper)["ok"])
                self.assertEqual(stopper.recv(1), b"")
            self.assertTrue(released.wait(30.0))   # a fail-safe only
        self.assertEqual(events, ["release", "close"])

    def test_stop_with_every_slot_held_gets_a_typed_refusal_not_a_silent_close(self) -> None:
        """S6/D3: a Stop the server cannot take must come back as 'not delivered', typed."""
        recorder = _Recorder()
        srv = self.server(ct.with_ping_health(recorder), max_connections=2)
        holders = [UnixControlClient(srv.path) for _ in range(2)]
        for holder in holders:
            self.addCleanup(holder.close)
            self.assertEqual(holder.request({"op": "ping"})["op"], "pong")
        for _ in range(5):  # either race (busy read before or after our write) gives the same answer
            with UnixControlClient(srv.path) as client:
                with self.assertRaises(ct.TransportBusy) as caught:
                    client.request({"op": "stop", "run_id": "r1", "id": "s1"})
                self.assertIsInstance(caught.exception, ConnectionError)
                self.assertNotIsInstance(caught.exception, ct.PeerRefused)
                with self.assertRaises(ConnectionError):
                    client.request({"op": "ping"})
        self.assertEqual(recorder.seen, [])
        holders[0].close()
        replies: list[dict] = []

        def stop_delivered() -> bool:
            try:
                with UnixControlClient(srv.path) as client:
                    replies.append(client.request({"op": "stop", "run_id": "r1", "id": "s2"}))
                    return True
            except ct.TransportBusy:  # the server frees the slot once it has read the holder's close
                return False

        self.assertTrue(_wait_for(stop_delivered))
        self.assertEqual(replies[-1]["state"], "stop_requested")

    def test_foreign_uid_still_gets_no_frame_even_when_full(self) -> None:
        srv = self.server(max_connections=1, peer_cred=_foreign_uid)
        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with raw:
            raw.settimeout(5)
            raw.connect(srv.path)
            try:
                reply = raw.recv(4096)
            except ConnectionResetError:
                reply = b""
        self.assertEqual(reply, b"")

    def test_peer_dripping_a_byte_at_a_time_is_dropped_at_the_frame_deadline(self) -> None:
        srv = self.server(max_connections=1, idle_timeout_s=0.5)
        frame = framing.encode_frame({"op": "ping", "pad": "x" * 64})
        drip = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with drip:
            drip.settimeout(5)
            drip.connect(srv.path)
            started = time.monotonic()
            closed_at = None
            for byte in frame:  # each gap is well under the deadline; the whole frame is not
                try:
                    drip.sendall(bytes([byte]))
                except (BrokenPipeError, ConnectionResetError):
                    closed_at = time.monotonic()
                    break
                time.sleep(0.1)
            if closed_at is None:
                self.fail("server kept a byte-dripping peer past the frame deadline")
            self.assertLess(closed_at - started, 3.0)
        self.assertTrue(_wait_for(lambda: _new_peer_served(srv.path)))

    def test_busy_client_between_frames_keeps_its_slot_within_the_deadline(self) -> None:
        srv = self.server(idle_timeout_s=0.6)
        with UnixControlClient(srv.path) as client:
            for _ in range(4):  # 4 x 0.3 s > one deadline: the clock restarts per request
                time.sleep(0.3)
                self.assertEqual(client.request({"op": "ping"})["op"], "pong")

    def test_idle_peer_is_dropped_and_gives_its_slot_back(self) -> None:
        srv = self.server(max_connections=1, idle_timeout_s=0.3)
        idle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with idle:
            idle.settimeout(5)
            idle.connect(srv.path)
            started = time.monotonic()
            self.assertEqual(idle.recv(4096), b"")  # server hangs up, no frame
            self.assertLess(time.monotonic() - started, 4.0)
        self.assertTrue(_wait_for(lambda: _new_peer_served(srv.path)))

    def test_idle_client_between_requests_is_dropped(self) -> None:
        srv = self.server(idle_timeout_s=0.3)
        client = UnixControlClient(srv.path)
        self.addCleanup(client.close)
        self.assertEqual(client.request({"op": "ping"})["op"], "pong")
        time.sleep(0.8)
        with self.assertRaises((ConnectionError, OSError, ct.FrameError)):
            client.request({"op": "ping"})


class RemoteBindRefusedTests(_TmpCase):
    NETWORK = (
        ("0.0.0.0", 8080),
        ("127.0.0.1", 0),
        ("::", 0, 0, 0),
        8080,
        "0.0.0.0:8080",
        "127.0.0.1:9000",
        "localhost:22",
        "[::1]:9000",
        "example.com:443",
        "localhost",
        "0.0.0.0",
        "::1",
        "tcp://127.0.0.1:9000",
        "http://localhost:8080",
        "https://example.com",
        "vsock://3:1024",
    )

    def test_network_addresses_raise_remote_bind_refused(self) -> None:
        for address in self.NETWORK:
            with self.subTest(address=address):
                with self.assertRaises(ct.RemoteBindRefused):
                    UnixControlServer(address, ct.with_ping_health())
                with self.assertRaises(ct.RemoteBindRefused):
                    ct.create_server(address, ct.with_ping_health(), platform="linux")
                with self.assertRaises(ct.RemoteBindRefused):
                    UnixControlClient(address)

    def test_remote_bind_refused_is_typed(self) -> None:
        self.assertTrue(issubclass(ct.RemoteBindRefused, ct.TransportRefused))
        self.assertTrue(issubclass(ct.RemoteBindRefused, ValueError))

    def test_abstract_and_relative_names_are_refused(self) -> None:
        for address in ("\0recursion-control", "", "run/control", b"\0abs"):
            with self.subTest(address=address):
                with self.assertRaises(ct.InsecureSocketPath):
                    UnixControlServer(address, ct.with_ping_health())

    def test_socket_name_cannot_escape_the_directory(self) -> None:
        for name in ("../x.sock", "a/b", "..", ""):
            with self.subTest(name=name):
                with self.assertRaises(ct.InsecureSocketPath):
                    UnixControlServer(self.sock_dir, ct.with_ping_health(), name=name)

    def test_unix_scheme_and_pathlike_are_accepted(self) -> None:
        self.assertEqual(ct.refuse_remote_bind("unix://" + self.sock_dir), self.sock_dir)
        self.assertEqual(ct.refuse_remote_bind(Path(self.sock_dir)), self.sock_dir)

    def test_package_source_opens_no_network_socket(self) -> None:
        """No AF_INET/AF_INET6/AF_VSOCK, no create_server/create_connection, no http/socketserver."""
        banned_attrs = {"AF_INET", "AF_INET6", "AF_VSOCK", "AF_PACKET", "create_server", "create_connection"}
        banned_modules = {"http", "socketserver", "asyncio", "ssl", "urllib", "xmlrpc"}
        sources = [p for p in PACKAGE_DIR.rglob("*.py") if "tests" not in p.relative_to(PACKAGE_DIR).parts]
        self.assertGreater(len(sources), 3)
        for path in sources:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "socket":
                    self.assertNotIn(node.attr, banned_attrs, f"{path.name}:{node.lineno}")
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], banned_modules, f"{path.name}:{node.lineno}")
                if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    self.assertNotIn(node.module.split(".")[0], banned_modules, f"{path.name}:{node.lineno}")

    def test_no_other_project_is_imported(self) -> None:
        self.assertTrue(PUBLIC_SCOPE_GATE.is_file(), f"public-scope gate not found: {PUBLIC_SCOPE_GATE}")
        other_project = other_project_pattern()
        self.assertTrue(other_project.pattern)
        for probe in ("pkg.module", "recursion_core.control_transport", "socket"):
            self.assertIsNone(other_project.search(probe), probe)  # the gate's list is not a catch-all
        for path in PACKAGE_DIR.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                for name in names:
                    # "_" is a word character to the gate's patterns; split on it so a_name_b is caught too.
                    self.assertIsNone(other_project.search(name.replace("_", "-")), f"{path.name}:{node.lineno}")
                    self.assertNotEqual(name.split(".")[0], "engine", f"{path.name}:{node.lineno}")


class WindowsStubTests(unittest.TestCase):
    def test_windows_server_and_client_raise_labelled_not_implemented(self) -> None:
        for platform in ("win32", "cygwin"):
            with self.subTest(platform=platform):
                with self.assertRaises(NotImplementedError) as server_err:
                    ct.create_server("C:\\run", ct.with_ping_health(), platform=platform)
                with self.assertRaises(ct.PlatformNotSupported) as client_err:
                    ct.create_client("C:\\run\\control.sock", platform=platform)
                for err in (server_err.exception, client_err.exception):
                    self.assertIn("F40", str(err))
                    self.assertIn("not implemented", str(err))
                    self.assertIsInstance(err, ct.TransportRefused)

    def test_windows_stub_is_labelled_in_docstrings(self) -> None:
        from recursion_core.control_transport import windows

        for obj in (windows, windows.WindowsControlServer, windows.WindowsControlClient):
            self.assertIn("F40", obj.__doc__ or "", obj)
            self.assertIn("stub", (obj.__doc__ or "").lower(), obj)

    def test_windows_stub_never_falls_back_to_tcp(self) -> None:
        with self.assertRaises(ct.PlatformNotSupported):
            ct.create_server(("127.0.0.1", 0), ct.with_ping_health(), platform="win32")

    @unittest.skipIf(NOT_POSIX, POSIX_ONLY)
    def test_mac_is_designed_in_on_the_unix_path(self) -> None:
        self.assertIn("macOS", ct.__doc__ or "")
        srv = ct.create_server("/tmp/ct-mac-designed-in", ct.with_ping_health(), platform="darwin")
        self.assertIsInstance(srv, UnixControlServer)  # constructed, never started


if __name__ == "__main__":
    unittest.main()
