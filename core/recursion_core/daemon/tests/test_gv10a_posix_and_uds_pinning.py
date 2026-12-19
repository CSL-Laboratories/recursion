"""Stage-2 GV-10a regression tests: POSIX AF_UNIX stale retry, UDS inode pinning, and header safety.

Verifies the opposing-family audit cures across both Windows and POSIX:
1. ``LocalControlClient._request_encoded`` tracks zero-bytes-sent stale disconnects on the
   POSIX ``_unix`` transport path, preserves ``_pending_refusal`` (``TransportBusy`` /
   ``PeerNotAdmitted``) without retrying, never retries after bytes were sent, and
   ``CheckedLocalControlAPI.close()`` prevents subsequent re-caching.
2. ``EgressBroker.open_socket`` captures the open-time ``PoolKey`` (including UDS
   ``(st_dev, st_ino)``) and ``release_socket`` refuses check-in if the UDS path was
   unlinked/rebound to a new inode during the stream or mid-connect.
3. DNS round-robin ordering shares the pinned IP-set key while any IP-set change misses;
   ``_format_http_request`` refuses hop-by-hop framing-smuggling headers.
"""

from __future__ import annotations

import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.child_env import egress_broker as eb
from recursion_core.child_env._egress_pool import EgressConnectionPool, StalePooledWriteError, send_all_track_zero
from recursion_core.control_transport.errors import TransportBusy
from recursion_core.control_transport.framing import encode_frame, read_frame, write_frame
from recursion_core.control_transport.unix import BUSY_FRAME
from recursion_core.daemon import _local_endpoint as ep_mod
from recursion_core.daemon import _local_transport as local_mod
from recursion_core.daemon._local_transport import CheckedLocalControlAPI, LocalControlClient, LocalControlServer

_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and ep_mod.fcntl is not None


class _FakeUnixClient:
    """Minimal UnixControlClient stand-in backed by a real socketpair for cross-OS testing."""

    def __init__(self, sock: socket.socket) -> None:
        self._lock = threading.Lock()
        self._sock: socket.socket | None = sock

    def close(self) -> None:
        with self._lock:
            sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()


class TestPosixUnixStaleRetryAndCloseFinality(unittest.TestCase):
    def _wrap_unix_client(self, sock: socket.socket) -> LocalControlClient:
        client = object.__new__(LocalControlClient)
        client._timeout_s = 2.0
        client._max_frame_bytes = local_mod.MAX_FRAME_BYTES
        client._lock = threading.Lock()
        client.path = "/tmp/fake.sock"
        client.transport_kind = local_mod.TRANSPORT_UNIX
        client._unix = _FakeUnixClient(sock)  # type: ignore[assignment]
        client._sock = None
        return client

    def test_unix_transport_zero_byte_stale_retries_once_and_pending_busy_never_retries(self) -> None:
        info = {"transport": local_mod.TRANSPORT_UNIX, "path": "/tmp/fake.sock", "endpoint_identity": (1, 100)}
        req_msg = {"op": "control", "method": "ping", "params": {}}
        encoded = encode_frame(req_msg)

        # 1. Pending BUSY_FRAME before zero-byte write failure raises TransportBusy (NOT _StaleBeforeSendError).
        c_busy, s_busy = socket.socketpair()
        self.addCleanup(c_busy.close)
        self.addCleanup(s_busy.close)
        s_busy.sendall(BUSY_FRAME)
        s_busy.close()
        busy_client = self._wrap_unix_client(c_busy)
        with mock.patch.object(busy_client, "_send_encoded", side_effect=local_mod._StaleBeforeSendError("epipe")):
            with self.assertRaises(TransportBusy):
                busy_client._request_encoded(req_msg, encoded, track_first=True)
        self.assertIsNone(busy_client._unix._sock)

        # 2. Clean zero-byte EPIPE on reused _unix client triggers single CheckedLocalControlAPI retry.
        c_stale, s_stale = socket.socketpair()
        c_fresh, s_fresh = socket.socketpair()
        self.addCleanup(c_stale.close)
        self.addCleanup(s_stale.close)
        self.addCleanup(c_fresh.close)
        self.addCleanup(s_fresh.close)
        stale_client = self._wrap_unix_client(c_stale)
        fresh_client = self._wrap_unix_client(c_fresh)

        def serve_fresh() -> None:
            s_fresh.settimeout(2.0)
            frame = read_frame(s_fresh)
            if frame is not None:
                write_frame(s_fresh, {"ok": True, "result": {"code": "ok", "via": "fresh_unix"}})

        t_fresh = threading.Thread(target=serve_fresh, daemon=True)
        t_fresh.start()
        s_stale.close()

        opened: list[LocalControlClient] = []

        def fake_open(_info: dict) -> LocalControlClient:
            opened.append(fresh_client)
            return fresh_client

        api = CheckedLocalControlAPI("/tmp/fake.sock", timeout_s=2.0)
        self.addCleanup(api.close)
        fp = local_mod._endpoint_fingerprint(info)
        # Seed stale_client directly into _idle, bypassing pre-check so write hits zero-byte EPIPE.
        api._last_fp = fp
        api._idle.append((fp, stale_client, time.monotonic()))
        with (
            mock.patch.object(local_mod, "check_local_endpoint", return_value=info),
            mock.patch.object(stale_client, "is_idle_healthy", return_value=True),
            mock.patch.object(stale_client, "_send_encoded", side_effect=local_mod._StaleBeforeSendError("epipe")),
            mock.patch.object(api, "_open_verified", side_effect=fake_open),
        ):
            res = api.call("ping", {})
        t_fresh.join(2.0)
        self.assertEqual((res["code"], res["via"]), ("ok", "fresh_unix"))
        self.assertEqual(len(opened), 1)
        self.assertEqual(len(api._idle), 1)

        # 3. Close finality: once close() is called, subsequent calls never re-populate _idle.
        api.close()
        self.assertEqual(len(api._idle), 0)
        c_post, s_post = socket.socketpair()
        self.addCleanup(c_post.close)
        self.addCleanup(s_post.close)
        post_client = self._wrap_unix_client(c_post)

        def serve_post() -> None:
            s_post.settimeout(2.0)
            if read_frame(s_post) is not None:
                write_frame(s_post, {"ok": True, "result": {"code": "ok", "via": "post_close"}})

        t_post = threading.Thread(target=serve_post, daemon=True)
        t_post.start()
        with (
            mock.patch.object(local_mod, "check_local_endpoint", return_value=info),
            mock.patch.object(api, "_open_verified", return_value=post_client),
        ):
            res_post = api.call("ping", {})
        t_post.join(2.0)
        self.assertEqual(res_post["code"], "ok")
        self.assertEqual(len(api._idle), 0, "closed CheckedLocalControlAPI must never re-cache sockets")
        self.assertIsNone(post_client._unix._sock)

    @unittest.skipUnless(_POSIX_HOST, "requires native POSIX AF_UNIX transport")
    def test_live_posix_unix_keepalive_and_idle_eof_recovery(self) -> None:
        def echo(msg: dict, conn) -> dict:
            return {"ok": True, "result": {"code": "ok", "conn_id": conn.conn_id, "params": msg.get("params")}}

        with tempfile.TemporaryDirectory(prefix="gv10a-unix-") as tmp:
            with LocalControlServer(tmp, echo, transport="unix", idle_timeout_s=0.12) as srv:
                with CheckedLocalControlAPI(srv.endpoint_path, timeout_s=2.0) as api:
                    r1 = api.call("ping", {"n": 1})
                    r2 = api.call("ping", {"n": 2})
                    self.assertEqual((r1["code"], r2["code"]), ("ok", "ok"))
                    self.assertEqual((r1["conn_id"], r2["conn_id"], srv.accepted), (1, 1, 1))
                    time.sleep(0.30)
                    r3 = api.call("ping", {"n": 3})
                    self.assertEqual((r3["code"], r3["conn_id"], srv.accepted), ("ok", 2, 2))

    def test_control_client_write_preserves_overall_deadline_against_slow_draining_reader(self) -> None:
        # 1. Deterministic synthetic-clock proof: remaining timeout shrinks before every send().
        now = [50.0]
        timeouts_seen: list[float] = []

        class _SlowCtrlSock:
            def settimeout(self, t: float) -> None:
                timeouts_seen.append(round(t, 4))

            def send(self, buf: memoryview) -> int:
                now[0] += 0.02
                return min(1, len(buf))

        client = object.__new__(LocalControlClient)
        with mock.patch.object(local_mod.time, "monotonic", side_effect=lambda: now[0]):
            with self.assertRaises(TimeoutError):
                client._send_encoded(_SlowCtrlSock(), b"abcdef", track_first=True, deadline=50.05)  # type: ignore[arg-type]
        self.assertEqual(timeouts_seen, [0.05, 0.03, 0.01])

        # Zero-bytes-sent disconnect still raises _StaleBeforeSendError while deadline is active.
        class _DeadCtrlSock:
            def settimeout(self, _t: float) -> None:
                pass

            def send(self, _buf: memoryview) -> int:
                raise BrokenPipeError("peer gone before first byte")

        with self.assertRaises(local_mod._StaleBeforeSendError):
            client._send_encoded(_DeadCtrlSock(), b"hello", track_first=True, deadline=time.monotonic() + 1.0)  # type: ignore[arg-type]

        # 2. Live socketpair reproduction on both loopback (_sock) and POSIX (_unix) paths:
        #    768 KiB frame, 50 ms timeout_s, slow reader drains 16 KiB every 15 ms (< 50 ms).
        req_msg = {"op": "control", "method": "echo", "params": {"blob": "x" * (768 * 1024)}}
        encoded = encode_frame(req_msg)
        for mode in ("loopback", "unix"):
            with self.subTest(mode=mode):
                writer, reader = socket.socketpair()
                self.addCleanup(writer.close)
                self.addCleanup(reader.close)
                for sock, opt in ((writer, socket.SO_SNDBUF), (reader, socket.SO_RCVBUF)):
                    try:
                        sock.setsockopt(socket.SOL_SOCKET, opt, 4096)
                    except OSError:
                        pass
                stop_reader = threading.Event()
                self.addCleanup(stop_reader.set)

                def slow_drain(r: socket.socket = reader, ev: threading.Event = stop_reader) -> None:
                    r.settimeout(0.05)
                    while not ev.is_set():
                        try:
                            chunk = r.recv(16384)
                            if not chunk:
                                break
                        except (TimeoutError, socket.timeout):
                            continue
                        except OSError:
                            break
                        ev.wait(0.015)

                drainer = threading.Thread(target=slow_drain, daemon=True)
                drainer.start()
                if mode == "unix":
                    ctrl = self._wrap_unix_client(writer)
                    ctrl._timeout_s = 0.05
                else:
                    ctrl = object.__new__(LocalControlClient)
                    ctrl._timeout_s = 0.05
                    ctrl._max_frame_bytes = local_mod.MAX_FRAME_BYTES
                    ctrl._lock = threading.Lock()
                    ctrl.path = "/tmp/fake.json"
                    ctrl.transport_kind = local_mod.TRANSPORT_LOOPBACK_AUTH
                    ctrl._unix = None
                    ctrl._sock = writer
                try:
                    t0 = time.perf_counter()
                    with self.assertRaises(TimeoutError):
                        ctrl._request_encoded(req_msg, encoded, track_first=True)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    self.assertLess(elapsed_ms, 200.0, f"{mode} control write exceeded deadline: {elapsed_ms:.1f}ms")
                    if mode == "unix":
                        self.assertIsNone(ctrl._unix._sock)
                    else:
                        self.assertIsNone(ctrl._sock)
                finally:
                    stop_reader.set()
                    writer.close()
                    reader.close()
                    drainer.join(2.0)


class TestUdsInodePinningAndRequestHeaderSafety(unittest.TestCase):
    def test_uds_inode_swap_during_stream_or_connect_refuses_pool_checkin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv10a-uds-pin-") as tmp:
            sock_path = os.path.join(tmp, "infer.sock")
            with open(sock_path, "wb") as f:
                f.write(b"v1")
            st1 = os.lstat(sock_path)

            target = eb.EgressTarget("uds", "unix", "localhost", 0, "/v1/chat/completions", f"unix://{sock_path}",
                                     uds_path=sock_path)
            policy = eb.EgressPolicy(allow_uds=True, allow_loopback_http=True, allow_https=False,
                                     require_same_uid_uds=False)

            with eb.EgressBroker(policy=policy) as broker:
                # 1. Open at inode A, swap file to inode B while stream is active -> release MUST close & NOT pool!
                c1, s1 = socket.socketpair()
                self.addCleanup(c1.close)
                self.addCleanup(s1.close)
                with (
                    mock.patch.object(eb, "validate_egress", return_value=target),
                    mock.patch.object(eb.socket, "AF_UNIX", socket.AF_INET, create=True),
                    mock.patch.object(eb.socket, "socket", return_value=c1),
                    mock.patch.object(eb, "_connect_socket", return_value=None),
                ):
                    sock, validated = broker.open_socket(f"unix://{sock_path}", allow_pooled=True)
                self.assertIs(sock, c1)
                self.assertFalse(broker.take_pooled_flag(sock))

                # Rotate the UDS path to a brand-new inode (different file on disk).
                alt_path = os.path.join(tmp, "infer.sock.new")
                with open(alt_path, "wb") as f:
                    f.write(b"v2-rotated")
                os.replace(alt_path, sock_path)
                st2 = os.lstat(sock_path)
                if (st1.st_dev, st1.st_ino) == (st2.st_dev, st2.st_ino):
                    # Extremely rare FS inode reuse on same-volume replace: hold old inode open via another file.
                    os.unlink(sock_path)
                    filler = os.path.join(tmp, "hold")
                    with open(filler, "wb") as fh:
                        fh.write(b"hold")
                    with open(sock_path, "wb") as f:
                        f.write(b"v3-rotated")
                    st2 = os.lstat(sock_path)
                self.assertNotEqual((st1.st_dev, st1.st_ino), (st2.st_dev, st2.st_ino))

                stored = broker.release_socket(sock, validated, reusable=True)
                self.assertFalse(stored, "obsolete UDS socket after inode swap must NOT be filed under new key")
                self.assertEqual(sock.fileno(), -1)
                self.assertEqual(broker.pool.idle_count(), 0)

                # 2. Open at stable inode B -> take_pooled_flag preserves open_key -> release succeeds & pools!
                c2, s2 = socket.socketpair()
                self.addCleanup(c2.close)
                self.addCleanup(s2.close)
                with (
                    mock.patch.object(eb, "validate_egress", return_value=target),
                    mock.patch.object(eb.socket, "AF_UNIX", socket.AF_INET, create=True),
                    mock.patch.object(eb.socket, "socket", return_value=c2),
                    mock.patch.object(eb, "_connect_socket", return_value=None),
                ):
                    sock2, validated2 = broker.open_socket(f"unix://{sock_path}", allow_pooled=True)
                self.assertFalse(broker.take_pooled_flag(sock2))
                self.assertTrue(broker.release_socket(sock2, validated2, reusable=True))
                self.assertEqual(broker.pool.idle_count(), 1)

                # 3. Checkout reuses sock2 at stable inode B and sets pooled flag True!
                with mock.patch.object(eb, "validate_egress", return_value=target):
                    reused_sock, _ = broker.open_socket(f"unix://{sock_path}", allow_pooled=True)
                self.assertIs(reused_sock, c2)
                self.assertTrue(broker.take_pooled_flag(reused_sock))
                self.assertTrue(broker.release_socket(reused_sock, validated2, reusable=True))
                self.assertEqual(broker.pool.idle_count(), 1)

    def test_dns_round_robin_shares_pool_key_and_framing_headers_refused(self) -> None:
        with EgressConnectionPool() as pool:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            t1 = eb.EgressTarget("https", "https", "api.openai.com", 443, "/v1", "https://api.openai.com",
                                 resolved_ips=("93.184.216.34", "93.184.216.35"))
            t2 = eb.EgressTarget("https", "https", "api.openai.com", 443, "/v1", "https://api.openai.com",
                                 resolved_ips=("93.184.216.35", "93.184.216.34"))
            t3 = eb.EgressTarget("https", "https", "api.openai.com", 443, "/v1", "https://api.openai.com",
                                 resolved_ips=("93.184.216.34", "93.184.216.36"))
            self.assertEqual(pool.make_key(t1, ssl_context=ctx), pool.make_key(t2, ssl_context=ctx))
            self.assertNotEqual(pool.make_key(t1, ssl_context=ctx), pool.make_key(t3, ssl_context=ctx))

        loop_target = eb.EgressTarget("loopback_http", "http", "127.0.0.1", 8080, "/v1", "http://127.0.0.1:8080",
                                      resolved_ips=("127.0.0.1",))
        for bad_hdr in ("Transfer-Encoding", "TE", "Upgrade", "Expect"):
            with self.subTest(header=bad_hdr):
                with self.assertRaises(eb.EgressRefused) as err:
                    eb._format_http_request(loop_target, "POST", "/v1", {bad_hdr: "chunked"}, b"{}")
                self.assertEqual(err.exception.cause, "header_not_allowed")

    def test_pooled_write_preserves_overall_deadline_against_slow_draining_reader(self) -> None:
        loop_target = eb.EgressTarget("loopback_http", "http", "127.0.0.1", 8080, "/v1", "http://127.0.0.1:8080",
                                      resolved_ips=("127.0.0.1",))

        # 1. Deterministic synthetic-clock verification: remaining timeout shrinks before every send().
        now = [100.0]
        timeouts_seen: list[float] = []

        class _SlowPartialSock:
            def settimeout(self, t: float) -> None:
                timeouts_seen.append(round(t, 4))

            def send(self, buf: memoryview) -> int:
                now[0] += 0.02
                return min(1, len(buf))

        with eb.EgressBroker() as broker:
            with self.assertRaises(eb.EgressTimeout):
                broker.write_http_request(
                    _SlowPartialSock(), loop_target, "POST", "/v1", {}, b"abcdef",
                    timeout_s=0.05, cancel_event=None, clock=lambda: now[0], track_zero_send=True,
                )
        # First settimeout in _send_all_cancellable (0.05), then shrinking per chunk inside send_all_track_zero.
        self.assertEqual(timeouts_seen, [0.05, 0.05, 0.03, 0.01])

        # Zero-bytes-sent BrokenPipeError still raises StalePooledWriteError when deadline is active.
        class _DeadAtZeroSock:
            def settimeout(self, _t: float) -> None:
                pass

            def send(self, _buf: memoryview) -> int:
                raise BrokenPipeError("peer gone before first byte")

        with self.assertRaises(StalePooledWriteError):
            send_all_track_zero(_DeadAtZeroSock(), b"hello", deadline_at=time.monotonic() + 1.0)

        # 2. Real socketpair reproduction: slow reader drains 64 KiB every 15 ms (< 50 ms timeout_s),
        #    so every individual send() unblocks before 50 ms and ONLY overall deadline tracking fires EgressTimeout.
        writer, reader = socket.socketpair()
        self.addCleanup(writer.close)
        self.addCleanup(reader.close)
        for sock, opt in ((writer, socket.SO_SNDBUF), (reader, socket.SO_RCVBUF)):
            try:
                sock.setsockopt(socket.SOL_SOCKET, opt, 4096)
            except OSError:
                pass
        stop_reader = threading.Event()
        self.addCleanup(stop_reader.set)

        def slow_drain() -> None:
            reader.settimeout(0.05)
            while not stop_reader.is_set():
                try:
                    data = reader.recv(65536)
                    if not data:
                        break
                except (TimeoutError, socket.timeout):
                    continue
                except OSError:
                    break
                stop_reader.wait(0.015)

        drainer = threading.Thread(target=slow_drain, daemon=True)
        drainer.start()
        # 2 MiB guarantees >= 32 chunks across Windows, Linux, and macOS (~480 ms if deadline were reset per send).
        payload = b"x" * (2 * 1024 * 1024)
        try:
            with eb.EgressBroker() as broker:
                t0 = time.perf_counter()
                with self.assertRaises(eb.EgressTimeout):
                    broker.write_http_request(
                        writer, loop_target, "POST", "/v1", {}, payload,
                        timeout_s=0.05, cancel_event=None, track_zero_send=True,
                    )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 300.0, f"pooled write exceeded overall deadline: {elapsed_ms:.1f}ms")
        finally:
            stop_reader.set()
            writer.close()
            reader.close()
            drainer.join(2.0)


if __name__ == "__main__":
    unittest.main()
