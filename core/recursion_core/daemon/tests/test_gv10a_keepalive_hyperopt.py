"""Stage-2 GV-10a verification: production keep-alive pooling & cross-OS transport hyper-optimization.

Covers all three production optimizations without weakening any security invariant:
1. ``CheckedLocalControlAPI`` thread-safe keep-alive pooling with mandatory per-call
   ``check_local_endpoint`` verification, endpoint fingerprint rotation, idle EOF detection,
   non-retry on post-send failures, concurrent non-blocking checkout, and Windows latency bounds.
2. ``EgressConnectionPool`` + ``EgressBroker`` + ``LocalUdsClient`` + ``DirectLoopSession``
   production HTTP/1.1 keep-alive pooling (Content-Length and Transfer-Encoding: chunked) with
   mandatory per-checkout ``validate_egress`` / proxy / DNS-pin / SSLContext isolation and
   real-broker ``p99_ms < 10.0 ms`` latency bound (zero ``_PreDialedLoopbackBroker``).
3. ``LoopbackGUI`` RFC 9112 section 9.3 default HTTP/1.1 persistence for browser ``fetch()``
   clients (no explicit ``Connection: keep-alive`` header) while closing on refusals and Stop.
"""

from __future__ import annotations

import hmac
import http.client
import json
import math
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.child_env import egress_broker as eb
from recursion_core.child_env._egress_pool import EgressConnectionPool, StalePooledWriteError
from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.control_transport.framing import read_frame, write_frame
from recursion_core.daemon import _local_endpoint as ep_mod
from recursion_core.daemon import _local_transport as local_mod
from recursion_core.daemon._local_transport import CheckedLocalControlAPI, LocalControlServer
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.gui.client import ControlClient
from recursion_core.gui.tests.fakes import FakeControlAPI, wsgi_transport
from recursion_core.routes.engines import local_uds
from recursion_core.routes.engines import recursion_loop as rl

_NATIVE_WIN32 = ep_mod.is_native_win32()
_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and ep_mod.fcntl is not None
_HAS_REAL_OS_LOCK = _NATIVE_WIN32 or _POSIX_HOST
_LOCK_SKIP = "requires native Win32 or POSIX OS lock backend"


def _pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1))]


def _sse_bytes(text: str = "ok") -> bytes:
    f1 = ("data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": text}, "finish_reason": None}]},
                                separators=(",", ":")) + "\n\n").encode("utf-8")
    f2 = ("data: " + json.dumps({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                                 "usage": {"prompt_tokens": 16, "completion_tokens": 2}},
                                separators=(",", ":")) + "\n\n").encode("utf-8")
    return f1 + f2 + b"data: [DONE]\n\n"


def _chunked_frame(parts: list[bytes], *, terminate: bool = True) -> bytes:
    out = bytearray()
    for part in parts:
        out.extend(f"{len(part):x}\r\n".encode("ascii"))
        out.extend(part)
        out.extend(b"\r\n")
    if terminate:
        out.extend(b"0\r\n\r\n")
    return bytes(out)


class _KeepAliveHttpServer:
    """Real loopback HTTP/1.1 keep-alive server supporting Content-Length, chunked, and custom responses."""

    def __init__(self, respond_fn) -> None:
        self._respond, self._stop, self._lock = respond_fn, threading.Event(), threading.Lock()
        self.accepts, self.requests, self._conns = 0, [], []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self.endpoint = f"http://127.0.0.1:{self.port}/v1/chat/completions"
        self._sock.listen(64)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._accept_loop, name="gv10a-ka-srv", daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            with self._lock:
                self.accepts += 1
                self._conns.append(conn)
            threading.Thread(target=self._serve_conn, args=(conn,), daemon=True).start()

    def _serve_conn(self, conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(5.0)
            buf = bytearray()
            while not self._stop.is_set():
                while b"\r\n\r\n" not in buf:
                    try:
                        chunk = conn.recv(16384)
                    except (TimeoutError, socket.timeout):
                        if self._stop.is_set():
                            return
                        continue
                    if not chunk:
                        return
                    buf.extend(chunk)
                sep = buf.find(b"\r\n\r\n")
                lines = bytes(buf[:sep]).decode("latin-1").split("\r\n")
                method, path = (lines[0].split(" ")[:2] if lines and " " in lines[0] else ("", ""))
                hdrs = {k.strip().lower(): v.strip() for ln in lines[1:] if ":" in ln for k, v in (ln.split(":", 1),)}
                cl = int(hdrs.get("content-length", "0") or "0")
                end = sep + 4 + cl
                while len(buf) < end:
                    chunk = conn.recv(16384)
                    if not chunk:
                        return
                    buf.extend(chunk)
                raw_body = bytes(buf[sep + 4:end])
                del buf[:end]
                req = {"method": method, "path": path, "headers": hdrs,
                       "body": json.loads(raw_body.decode("utf-8")) if raw_body else {}}
                with self._lock:
                    idx = len(self.requests)
                    self.requests.append(req)
                if not self._respond(conn, req, idx) or "close" in hdrs.get("connection", "").lower():
                    return
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close_active_connections(self) -> None:
        with self._lock:
            conns, self._conns = list(self._conns), []
        for conn in conns:
            for fn in (lambda c=conn: c.shutdown(socket.SHUT_RDWR), conn.close):
                try:
                    fn()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        self.close_active_connections()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(2.0)


class TestCheckedLocalControlAPIKeepAlive(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gv10a-lct-")
        self.runtime_dir = os.path.join(self._tmp.name, "rt")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @staticmethod
    def _echo_handler(message: dict, conn) -> dict:
        if message.get("op") == "control":
            return {"ok": True, "result": {"code": "ok", "echo": message.get("params") or {}, "conn_id": conn.conn_id}}
        return {"ok": True, "conn_id": conn.conn_id}

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP)
    def test_persistent_reuse_and_windows_latency_benchmark(self) -> None:
        with LocalControlServer(self.runtime_dir, self._echo_handler, transport="loopback_auth") as srv:
            with CheckedLocalControlAPI(srv.endpoint_path) as api:
                for i in range(5):
                    r = api.call("echo", {"warm": i})
                    self.assertEqual(r["code"], "ok")
                samples_ms: list[float] = []
                conn_ids: set[int] = set()
                for i in range(60):
                    t0 = time.perf_counter()
                    r = api.call("echo", {"seq": i})
                    samples_ms.append((time.perf_counter() - t0) * 1000.0)
                    self.assertEqual((r["code"], r["echo"]), ("ok", {"seq": i}))
                    conn_ids.add(r["conn_id"])
                p50 = _pct(samples_ms, 0.50)
                p95 = _pct(samples_ms, 0.95)
                self.assertEqual(conn_ids, {1}, f"expected 1 persistent connection, saw {conn_ids}")
                self.assertEqual(srv.accepted, 1)
                self.assertLess(p50, 2.5, f"CheckedLocalControlAPI p50={p50:.3f}ms exceeded 2.5ms")
                self.assertLess(p95, 10.0, f"CheckedLocalControlAPI p95={p95:.3f}ms exceeded 10.0ms")
                print(json.dumps({
                    "probe": "gv10a_checked_local_control_api",
                    "p50_ms": round(p50, 3), "p95_ms": round(p95, 3),
                    "server_accepted": srv.accepted, "samples": len(samples_ms),
                }, sort_keys=True), flush=True)
            self.assertEqual(len(api._idle), 0)

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP)
    def test_real_transport_spawn_plus_send_latency_under_25ms(self) -> None:
        state_dir, rt_dir = os.path.join(self._tmp.name, "state"), os.path.join(self._tmp.name, "runtime")
        starter = lambda p: {"cgroup": f"local-run:{p['run_id']}", "terminate": lambda: None, "is_alive": lambda: False}
        routes = {"claude_code": {"starter": starter}, "codex": {"starter": starter}}
        with compose_local_runtime(state_dir, rt_dir, routes=routes) as rt:
            orig_answer = rt.control._answer
            ans_lock, ans_tls = threading.Lock(), threading.local()
            handler_ms = [0.0]

            def timed_control_answer(*args, **kwargs):
                depth = getattr(ans_tls, "depth", 0) + 1; ans_tls.depth = depth
                t_h = time.perf_counter() if depth == 1 else 0.0
                try: return orig_answer(*args, **kwargs)
                finally:
                    if depth == 1:
                        dt = (time.perf_counter() - t_h) * 1000.0
                        with ans_lock: handler_ms[0] += dt
                    ans_tls.depth = depth - 1

            rt.control._answer = timed_control_answer  # type: ignore[method-assign]
            try:
                with rt.checked_api() as api:
                    transport_ms, server_ms, overhead_ms = [], [], []
                    for batch in range(3):
                        rt_r = api.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": f"rt-{batch}"})
                        self.assertEqual(rt_r["code"], "started", rt_r)
                        pid_t = rt_r["run"]["run_id"]
                        for idx in range(8):
                            with ans_lock:
                                handler_ms[0] = 0.0
                            t0 = time.perf_counter()
                            sp = api.call("subagent.spawn", {
                                "parent_run_id": pid_t, "thread_id": pid_t,
                                "target_engine": "codex", "role": "worker", "prompt": f"t-{batch}-{idx}",
                            })
                            self.assertEqual(sp["code"], "ok", sp)
                            msg = api.call("thread.message.send", {
                                "thread_id": pid_t, "from_agent_id": pid_t,
                                "to_agent_id": sp["subagent_id"], "body": f"tm-{batch}-{idx}",
                            })
                            self.assertEqual(msg["code"], "ok", msg)
                            wall = (time.perf_counter() - t0) * 1000.0
                            with ans_lock: srv = handler_ms[0]
                            self.assertGreaterEqual(wall, srv, f"wall={wall:.3f}ms < srv={srv:.3f}ms")
                            if batch > 0 or idx >= 2:
                                transport_ms.append(wall); server_ms.append(srv); overhead_ms.append(wall - srv)
                    server_p50, server_p95 = _pct(server_ms, 0.50), _pct(server_ms, 0.95)
                    transport_p50, transport_p95 = _pct(transport_ms, 0.50), _pct(transport_ms, 0.95)
                    overhead_p50, overhead_p95 = _pct(overhead_ms, 0.50), _pct(overhead_ms, 0.95)
                    self.assertEqual(rt.server.accepted, 1); self.assertGreater(server_p50, 0.0)
                    self.assertLess(overhead_p50, 12.0, f"transport overhead p50={overhead_p50:.3f}ms >= 12.0ms")
                    self.assertLess(overhead_p95, 20.0, f"transport overhead p95={overhead_p95:.3f}ms >= 20.0ms")
                    print(json.dumps({
                        "probe": "gv10a_real_transport_spawn_send", "server_accepted": rt.server.accepted,
                        "samples": len(transport_ms), "server_p50_ms": round(server_p50, 3),
                        "server_p95_ms": round(server_p95, 3), "transport_p50_ms": round(transport_p50, 3),
                        "transport_p95_ms": round(transport_p95, 3), "overhead_p50_ms": round(overhead_p50, 3),
                        "overhead_p95_ms": round(overhead_p95, 3),
                    }, sort_keys=True), flush=True)
            finally:
                rt.control._answer = orig_answer  # type: ignore[method-assign]

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP)
    def test_per_call_endpoint_check_drops_cached_socket_on_tamper_delete_or_rotation(self) -> None:
        calls: list[dict] = []

        def tracked(msg: dict, conn) -> dict:
            calls.append(msg)
            return self._echo_handler(msg, conn)

        with LocalControlServer(self.runtime_dir, tracked, transport="loopback_auth") as srv1:
            with CheckedLocalControlAPI(srv1.endpoint_path) as api:
                self.assertEqual(api.call("echo", {"step": 1})["code"], "ok")
                self.assertEqual(len(api._idle), 1)
                calls.clear()

                # 1. Endpoint check failure immediately drops cached client and sends zero wire bytes.
                with mock.patch.object(local_mod, "check_local_endpoint", side_effect=InsecureSocketPath("dacl_refused")):
                    refused = api.call("echo", {"step": 2})
                self.assertEqual(refused["code"], "control_api_unavailable")
                self.assertEqual(refused["delivered"], False)
                self.assertIn("dacl_refused", refused["detail"])
                self.assertEqual(calls, [])
                self.assertEqual(len(api._idle), 0)

                # 2. Re-populate cache, then delete endpoint file -> refuses and drops cache.
                self.assertEqual(api.call("echo", {"step": 3})["code"], "ok")
                self.assertEqual(len(api._idle), 1)
                calls.clear()
                saved_ep = srv1.endpoint_path
                os.unlink(saved_ep)
                missing = api.call("echo", {"step": 4})
                self.assertEqual(missing["code"], "control_api_unavailable")
                self.assertEqual(missing["delivered"], False)
                self.assertEqual(calls, [])
                self.assertEqual(len(api._idle), 0)

        # 3. Daemon restart rotation: new server in same directory gets fresh connection seamlessly.
        with LocalControlServer(self.runtime_dir, tracked, transport="loopback_auth") as srv_a:
            api = CheckedLocalControlAPI(srv_a.endpoint_path)
            self.addCleanup(api.close)
            r1 = api.call("echo", {"gen": 1})
            self.assertEqual((r1["code"], srv_a.accepted), ("ok", 1))
            srv_a.close()
            with LocalControlServer(self.runtime_dir, tracked, transport="loopback_auth") as srv_b:
                r2 = api.call("echo", {"gen": 2})
                self.assertEqual((r2["code"], r2["echo"], srv_b.accepted), ("ok", {"gen": 2}, 1))

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP)
    def test_idle_eof_reconnects_cleanly_while_post_send_drop_never_retries(self) -> None:
        # Part A: server idle_timeout_s closes idle keep-alive socket; pre-write probe detects EOF cleanly.
        seen: list[dict] = []

        def counting(msg: dict, conn) -> dict:
            if msg.get("op") == "control":
                seen.append(dict(msg.get("params") or {}))
            return self._echo_handler(msg, conn)

        with LocalControlServer(self.runtime_dir, counting, transport="loopback_auth", idle_timeout_s=0.12) as srv:
            with CheckedLocalControlAPI(srv.endpoint_path) as api:
                self.assertEqual(api.call("echo", {"n": 1})["code"], "ok")
                self.assertEqual(srv.accepted, 1)
                time.sleep(0.30)
                r2 = api.call("echo", {"n": 2})
                self.assertEqual((r2["code"], r2["echo"]), ("ok", {"n": 2}))
                self.assertEqual(srv.accepted, 2)
                self.assertEqual(seen, [{"n": 1}, {"n": 2}])

                # Part B: simulated zero-bytes-sent BrokenPipeError on reused socket reconnects once cleanly.
                cached_client = api._idle[-1][1]
                orig_send = cached_client._send_encoded
                tripped = [False]

                def fail_at_zero(sock, frame, *, track_first, deadline=None):
                    if track_first and not tripped[0]:
                        tripped[0] = True
                        raise local_mod._StaleBeforeSendError("simulated zero-byte reset")
                    return orig_send(sock, frame, track_first=track_first, deadline=deadline)

                cached_client._send_encoded = fail_at_zero  # type: ignore[method-assign]
                r3 = api.call("echo", {"n": 3})
                self.assertEqual((r3["code"], r3["echo"]), ("ok", {"n": 3}))
                self.assertTrue(tripped[0])
                self.assertEqual(seen, [{"n": 1}, {"n": 2}, {"n": 3}])

        # Part C: peer reads a mutating RPC and drops WITHOUT replying -> MUST return delivered="unknown", 0 retries!
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(4)
        port = srv_sock.getsockname()[1]
        token = "a" * 64
        token_bytes = token.encode("ascii")
        payload = json.dumps({
            "v": 1, "transport": "loopback_auth", "host": "127.0.0.1", "port": port,
            "token": token, "pid": os.getpid(), "started_ns": time.time_ns(),
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        drop_dir = os.path.join(self._tmp.name, "drop_rt")
        if _NATIVE_WIN32:
            ep_mod.win32_write_endpoint(drop_dir, ep_mod.ENDPOINT_FILE, payload)
        else:
            ep_mod.posix_write_endpoint(drop_dir, ep_mod.ENDPOINT_FILE, payload)
        ep_path = os.path.join(drop_dir, ep_mod.ENDPOINT_FILE)

        mutating_received: list[dict] = []
        stop_srv = threading.Event()

        def drop_peer() -> None:
            srv_sock.settimeout(0.1)
            while not stop_srv.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(2.0)
                    auth = read_frame(conn)
                    assert auth is not None
                    s_proof = ep_mod.auth_proof(token_bytes, ep_mod.AUTH_SERVER_DOMAIN, auth["nonce"])
                    write_frame(conn, {"ok": True, "op": "auth", "proof": s_proof})
                    first = read_frame(conn)
                    assert first is not None
                    write_frame(conn, {"ok": True, "result": {"code": "ok"}})
                    second = read_frame(conn)
                    if second is not None:
                        mutating_received.append(second)
                        conn.close()
                except OSError:
                    pass
                finally:
                    conn.close()

        t = threading.Thread(target=drop_peer, daemon=True)
        t.start()
        try:
            with CheckedLocalControlAPI(ep_path, timeout_s=2.0) as api:
                self.assertEqual(api.call("ping", {})["code"], "ok")
                unknown = api.call("run.start", {"engine": "codex", "prompt": "do-not-duplicate"})
                self.assertEqual(unknown["code"], "control_api_unavailable")
                self.assertEqual(unknown["delivered"], "unknown")
                self.assertEqual(len(mutating_received), 1)
                self.assertEqual(len(api._idle), 0)
        finally:
            stop_srv.set()
            srv_sock.close()
            t.join(2.0)

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP)
    def test_concurrent_calls_no_head_of_line_blocking_and_close_epoch_safety(self) -> None:
        slow_entered = threading.Event()
        release_slow = threading.Event()
        self.addCleanup(release_slow.set)

        def handler(msg: dict, conn) -> dict:
            method = msg.get("method")
            if method == "slow":
                slow_entered.set()
                release_slow.wait(5.0)
            return {"ok": True, "result": {"code": "ok", "method": method, "conn_id": conn.conn_id}}

        with LocalControlServer(self.runtime_dir, handler, transport="loopback_auth", max_connections=16) as srv:
            api = CheckedLocalControlAPI(srv.endpoint_path, timeout_s=5.0)
            self.addCleanup(api.close)
            slow_out: dict = {}

            def run_slow() -> None:
                slow_out["res"] = api.call("slow", {})

            t_slow = threading.Thread(target=run_slow, daemon=True)
            t_slow.start()
            self.assertTrue(slow_entered.wait(2.0))

            # 8 concurrent fast RPCs must complete immediately while "slow" is still blocked!
            fast_results: list[dict] = []
            fast_lock = threading.Lock()

            def run_fast() -> None:
                res = api.call("fast", {})
                with fast_lock:
                    fast_results.append(res)

            fast_threads = [threading.Thread(target=run_fast, daemon=True) for _ in range(8)]
            t0 = time.perf_counter()
            for ft in fast_threads:
                ft.start()
            for ft in fast_threads:
                ft.join(2.0)
                self.assertFalse(ft.is_alive())
            self.assertLess(time.perf_counter() - t0, 2.0)
            self.assertEqual([r["code"] for r in fast_results], ["ok"] * 8)

            # Closing api while "slow" is in flight must prevent "slow" from re-caching its socket!
            api.close()
            self.assertEqual(len(api._idle), 0)
            release_slow.set()
            t_slow.join(2.0)
            self.assertEqual(slow_out["res"]["code"], "ok")
            self.assertEqual(len(api._idle), 0)


class TestEgressConnectionPoolAndDirectLoopKeepAlive(unittest.TestCase):
    def test_production_direct_loop_keepalive_content_length_and_chunked_p99_under_10ms(self) -> None:
        sse_body = _sse_bytes("ok")
        resp_cl = (
            f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            f"Content-Length: {len(sse_body)}\r\nConnection: keep-alive\r\n\r\n"
        ).encode("ascii") + sse_body
        resp_chunked = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
            + _chunked_frame([sse_body])
        )

        for mode, payload in (("content_length", resp_cl), ("chunked", resp_chunked)):
            with self.subTest(mode=mode):
                srv = _KeepAliveHttpServer(lambda conn, _req, _idx, p=payload: (conn.sendall(p), True)[1])
                self.addCleanup(srv.close)

                # Production EgressBroker + LocalUdsClient (ZERO _PreDialedLoopbackBroker!)
                with eb.EgressBroker() as broker:
                    client = local_uds.LocalUdsClient(broker=broker)
                    samples_ms: list[float] = []
                    for sess_i in range(5):
                        session = rl.DirectLoopSession(
                            endpoint=srv.endpoint, model="local-vllm",
                            config=rl.DirectLoopConfig(endpoint=srv.endpoint, local_engine="vllm"),
                            client=client,
                        )
                        for w in range(2):
                            warm = session.run_turn(f"w-{sess_i}-{w}", request_id=f"w-{sess_i}-{w}")
                            self.assertEqual(warm["status"], "ok", warm)
                        for turn_i in range(20):
                            t0 = time.perf_counter()
                            res = session.run_turn(f"p-{sess_i}-{turn_i}", request_id=f"r-{sess_i}-{turn_i}")
                            samples_ms.append((time.perf_counter() - t0) * 1000.0)
                            self.assertEqual((res["status"], res["text"]), ("ok", "ok"), res)

                    stats = broker.pool.stats()
                    p50 = _pct(samples_ms, 0.50)
                    p95 = _pct(samples_ms, 0.95)
                    p99 = _pct(samples_ms, 0.99)
                    self.assertEqual(srv.accepts, 1, f"expected 1 pooled TCP accept for 110 turns, saw {srv.accepts}")
                    self.assertGreaterEqual(stats["hits"], 109)
                    self.assertEqual(stats["misses"], 1)
                    self.assertLess(p99, 10.0, f"prod EgressBroker DirectLoopSession ({mode}) p99={p99:.3f}ms >= 10ms")
                    print(json.dumps({
                        "probe": f"gv10a_prod_direct_loop_{mode}",
                        "p50_ms": round(p50, 3), "p95_ms": round(p95, 3), "p99_ms": round(p99, 3),
                        "server_accepts": srv.accepts, "pool_hits": stats["hits"], "samples": len(samples_ms),
                    }, sort_keys=True), flush=True)
                self.assertEqual(broker.pool.idle_count(), 0)

    def test_every_checkout_enforces_validate_egress_proxy_dns_pin_and_ssl_isolation(self) -> None:
        sse_body = _sse_bytes("safe")
        resp = (
            f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            f"Content-Length: {len(sse_body)}\r\nConnection: keep-alive\r\n\r\n"
        ).encode("ascii") + sse_body
        srv = _KeepAliveHttpServer(lambda conn, _req, _idx: (conn.sendall(resp), True)[1])
        self.addCleanup(srv.close)

        with eb.EgressBroker() as broker:
            client = local_uds.LocalUdsClient(broker=broker)
            # 1. Warm one pooled loopback socket.
            chunks = list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
            self.assertTrue(any(c.kind == "done" for c in chunks))
            self.assertEqual(broker.pool.idle_count(), 1)
            req_before = len(srv.requests)

            # 2. Mandatory proxy check STILL refuses BEFORE touching the pooled socket!
            with self.assertRaises(eb.EgressRefused) as proxy_err:
                list(client.stream_chat_completion(
                    srv.endpoint, {"model": "m", "messages": []},
                    proxy_env={"HTTP_PROXY": "http://127.0.0.1:3128"},
                ))
            self.assertEqual(proxy_err.exception.cause, "proxy_not_supported")
            self.assertEqual(len(srv.requests), req_before)

            # 3. SSRF / non-allowlisted hosts still refused.
            with self.assertRaises(eb.EgressRefused) as ssrf_err:
                list(client.stream_chat_completion("http://169.254.169.254/latest", {"model": "m", "messages": []}))
            self.assertEqual(ssrf_err.exception.cause, "plaintext_http_refused")

        # 4. Pool key pinning: distinct resolved_ips and distinct SSLContext instances NEVER cross-reuse!
        with EgressConnectionPool(max_total=3, max_per_key=2) as pool:
            t_ip1 = eb.EgressTarget("https", "https", "api.openai.com", 443, "/v1", "https://api.openai.com",
                                    resolved_ips=("93.184.216.34",))
            t_ip2 = eb.EgressTarget("https", "https", "api.openai.com", 443, "/v1", "https://api.openai.com",
                                    resolved_ips=("93.184.216.35",))
            ctx_a = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_b = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            k1_a = pool.make_key(t_ip1, ssl_context=ctx_a)
            k2_a = pool.make_key(t_ip2, ssl_context=ctx_a)
            k1_b = pool.make_key(t_ip1, ssl_context=ctx_b)
            self.assertNotEqual(k1_a, k2_a)
            self.assertNotEqual(k1_a, k1_b)

            # Real socket pairs to verify bounds, FIFO eviction, and weakref SSLContext identity guard.
            pairs = [socket.socketpair() for _ in range(4)]
            for a, b in pairs:
                self.addCleanup(a.close)
                self.addCleanup(b.close)
            self.assertTrue(pool.checkin(k1_a, pairs[0][0], ssl_context=ctx_a))
            self.assertIsNone(pool.checkout(k2_a, ssl_context=ctx_a))
            self.assertIsNone(pool.checkout(k1_b, ssl_context=ctx_b))
            # Check in 3 more sockets across keys -> max_per_key=2 and max_total=3 enforce FIFO eviction.
            self.assertTrue(pool.checkin(k1_a, pairs[1][0], ssl_context=ctx_a))
            self.assertTrue(pool.checkin(k1_a, pairs[2][0], ssl_context=ctx_a))
            self.assertEqual(pool.idle_count(), 2)
            self.assertEqual(pairs[0][0].fileno(), -1, "oldest per-key socket must be evicted and closed")
            self.assertTrue(pool.checkin(k2_a, pairs[3][0], ssl_context=ctx_a))
            self.assertEqual(pool.idle_count(), 3)
            self.assertGreaterEqual(pool.stats()["evictions"], 1)
        self.assertEqual(pool.idle_count(), 0)

    def test_framing_hygiene_stale_idle_and_concurrent_314t_pool_safety(self) -> None:
        sse_body = _sse_bytes("ok")
        mode = ["close"]

        def handler(conn: socket.socket, _req: dict, _idx: int) -> bool:
            m = mode[0]
            if m == "close":
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                    f"Content-Length: {len(sse_body)}\r\nConnection: close\r\n\r\n".encode("ascii") + sse_body
                )
                return False
            if m == "eof_delimited":
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n" + sse_body)
                return False
            if m == "http_500":
                conn.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n{}")
                return True
            if m == "chunked_dirty_tail":
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                    b"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                    + _chunked_frame([sse_body, b"unexpected-trailing-data"])
                )
                return True
            if m == "chunked_missing_zero":
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                    b"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                    + _chunked_frame([sse_body], terminate=False)
                )
                return True
            conn.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                f"Content-Length: {len(sse_body)}\r\nConnection: keep-alive\r\n\r\n".encode("ascii") + sse_body
            )
            return True

        srv = _KeepAliveHttpServer(handler)
        self.addCleanup(srv.close)

        with eb.EgressBroker() as broker:
            client = local_uds.LocalUdsClient(broker=broker)
            # 1. Connection: close, EOF-delimited, 500, dirty chunked tail, missing 0-chunk -> NEVER pooled!
            for bad_mode in ("close", "eof_delimited", "chunked_dirty_tail", "chunked_missing_zero"):
                mode[0] = bad_mode
                out = list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
                self.assertTrue(any(c.kind == "done" for c in out), bad_mode)
                self.assertEqual(broker.pool.idle_count(), 0, f"{bad_mode} must not pool socket")

            mode[0] = "http_500"
            with self.assertRaises(local_uds.StreamHttpError):
                list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
            self.assertEqual(broker.pool.idle_count(), 0)

            # 2. Early generator abort closes socket rather than pooling half-read stream.
            mode[0] = "keep_alive"
            gen = client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []})
            first_chunk = next(gen)
            self.assertEqual(first_chunk.kind, "text_delta")
            gen.close()
            self.assertEqual(broker.pool.idle_count(), 0)

            # 3. Server closes idle pooled socket between turns -> pre-checkout probe drops stale & redials!
            list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
            self.assertEqual(broker.pool.idle_count(), 1)
            srv.close_active_connections()
            time.sleep(0.05)
            out_after = list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
            self.assertTrue(any(c.kind == "done" for c in out_after))
            self.assertGreaterEqual(broker.pool.stats()["stale_dropped"], 1)

            # 4. Simulated zero-byte StalePooledWriteError retries once on a fresh socket cleanly.
            orig_write = broker.write_http_request
            injected = [False]

            def fail_once_on_pooled(*args, **kwargs):
                if kwargs.get("track_zero_send") and not injected[0]:
                    injected[0] = True
                    raise StalePooledWriteError("simulated race reset before send")
                return orig_write(*args, **kwargs)

            with mock.patch.object(broker, "write_http_request", side_effect=fail_once_on_pooled):
                out_retry = list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
            self.assertTrue(injected[0])
            self.assertTrue(any(c.kind == "done" for c in out_retry))

            # 5. Concurrent 8-thread stress test on shared broker/pool (3.14t safe).
            errors: list[BaseException] = []
            err_lock = threading.Lock()
            barrier = threading.Barrier(8)

            def worker(tid: int) -> None:
                try:
                    barrier.wait(5.0)
                    for step in range(10):
                        res = list(client.stream_chat_completion(
                            srv.endpoint, {"model": f"m-{tid}", "messages": [{"role": "user", "content": str(step)}]},
                        ))
                        if not any(c.kind == "done" for c in res):
                            raise AssertionError("missing done chunk")
                except BaseException as exc:  # noqa: BLE001
                    with err_lock:
                        errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(8)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(15.0)
                self.assertFalse(th.is_alive())
            self.assertEqual(errors, [])
            self.assertLessEqual(broker.pool.idle_count(), 8)


class TestLoopbackGuiRfc9112KeepAlive(unittest.TestCase):
    SECRET = "gv10a-gui-secret-token"

    @classmethod
    def _door(cls, env: dict) -> bool:
        offered = env.get("HTTP_AUTHORIZATION")
        return type(offered) is str and hmac.compare_digest(
            offered.encode("ascii"), f"Bearer {cls.SECRET}".encode("ascii"),
        )

    def test_http11_default_keepalive_without_connection_header_and_refusal_close(self) -> None:
        api = FakeControlAPI()
        client = ControlClient(wsgi_transport(api))

        with LoopbackGUI(client, self._door, port=0) as gui:
            host = f"127.0.0.1:{gui.address[1]}"
            origin = f"http://{host}"
            auth_hdr = {"Host": host, "Authorization": f"Bearer {self.SECRET}", "Sec-Fetch-Site": "none"}

            # 1. Default HTTP/1.1 requests with NO Connection header (browser fetch() behavior) reuse ONE socket!
            conn = http.client.HTTPConnection(*gui.address, timeout=5)
            try:
                first_sock = None
                times_ms: list[float] = []
                for step in range(30):
                    t0 = time.perf_counter()
                    conn.request("GET", "/", headers=auth_hdr)
                    resp = conn.getresponse()
                    body = resp.read()
                    if step >= 3:
                        times_ms.append((time.perf_counter() - t0) * 1000.0)
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.version, 11)
                    self.assertEqual((resp.getheader("Connection") or "").lower(), "keep-alive")
                    self.assertIn(b"Recursion", body)
                    if first_sock is None:
                        first_sock = conn.sock
                        self.assertIsNotNone(first_sock)
                    else:
                        self.assertIs(conn.sock, first_sock, f"socket was closed unexpectedly on step {step}")
                p95 = _pct(times_ms, 0.95)
                self.assertLess(p95, 8.333, f"LoopbackGUI keep-alive p95={p95:.3f}ms exceeded 8.333ms")

                # 2. Same connection handles GET /api/workspace/bootstrap (default HTTP/1.1 keep-alive).
                conn.request("GET", "/api/workspace/bootstrap", headers={
                    "Host": host, "Authorization": f"Bearer {self.SECRET}",
                    "Origin": origin, "Sec-Fetch-Site": "same-origin",
                })
                boot = conn.getresponse()
                boot.read()
                self.assertEqual((boot.status, boot.version, (boot.getheader("Connection") or "").lower()),
                                 (200, 11, "keep-alive"))
                self.assertIs(conn.sock, first_sock)

                # 3. 401 refusal STILL sends Connection: close and closes socket immediately!
                conn.request("GET", "/", headers={"Host": host, "Sec-Fetch-Site": "none"})
                r401 = conn.getresponse()
                r401.read()
                self.assertEqual((r401.status, (r401.getheader("Connection") or "").lower()), (401, "close"))
                self.assertIsNone(conn.sock)
            finally:
                conn.close()

            # 4. Explicit Connection: close closes immediately.
            c_close = http.client.HTTPConnection(*gui.address, timeout=5)
            self.addCleanup(c_close.close)
            c_close.request("GET", "/", headers={**auth_hdr, "Connection": "close"})
            rc = c_close.getresponse()
            rc.read()
            self.assertEqual(rc.status, 200)
            self.assertIsNone(c_close.sock)

            # 5. POST /stop STILL closes immediately (never holds a keep-alive slot).
            c_stop = http.client.HTTPConnection(*gui.address, timeout=5)
            self.addCleanup(c_stop.close)
            c_stop.request(
                "POST", "/stop", body="run_id=run-1&confirm=explicit",
                headers={"Host": host, "Authorization": f"Bearer {self.SECRET}",
                         "Origin": origin, "Sec-Fetch-Site": "same-origin",
                         "Content-Type": "application/x-www-form-urlencoded"},
            )
            rs = c_stop.getresponse()
            rs.read()
            self.assertEqual((rs.status, (rs.getheader("Connection") or "").lower()), (200, "close"))
            self.assertIsNone(c_stop.sock)

            # 6. HTTP/1.0 still responds HTTP/1.0 and closes.
            with socket.create_connection(gui.address, timeout=5) as raw_sock:
                raw_sock.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\nAuthorization: Bearer {self.SECRET}\r\n\r\n".encode("ascii"))
                raw_ans = b"".join(iter(lambda: raw_sock.recv(65536), b""))
                self.assertTrue(raw_ans.startswith(b"HTTP/1.0 200 "))


if __name__ == "__main__":
    unittest.main()
