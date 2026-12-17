"""Adversarial R2 regression suite covering all 14 GV-5 audit cures."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core.child_env import egress_broker as eb
from recursion_core.control import hooks as control_hooks
from recursion_core.control import recovery
from recursion_core.daemon import _fleet_compose, _fleet_launcher, control_adapter, launcher as daemon_launcher
from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes import compaction_guard as cg
from recursion_core.routes import contract as c
from recursion_core.routes.engines import _loop_helpers, local_uds, recursion_loop as rl
from recursion_core.routes.tests.test_recursion_loop_live import (
    _MockStreamingServer,
    _chunked_bytes,
    _route_req,
    _send_sse_ok,
    _sse_frame,
)


def _assert_no_orphan_tools(case: unittest.TestCase, messages: list[dict]) -> None:
    declared_ids: set[str] = set()
    expecting_tools = False
    for msg in messages:
        role = msg.get("role")
        if role == "assistant" and msg.get("tool_calls"):
            declared_ids = {tc["id"] for tc in msg["tool_calls"]}
            expecting_tools = True
        elif role == "tool":
            case.assertTrue(expecting_tools, f"orphan tool message in {messages!r}")
            case.assertIn(msg.get("tool_call_id"), declared_ids)
        else:
            declared_ids = set()
            expecting_tools = False


class EgressAndTransportR2CureTests(unittest.TestCase):
    """Cures 1, 2, 7, 8, 9, 10, 12, 13, 14: egress DNS/proxy/timeout/redaction, SSE/EOF, cancel, recovery."""

    def test_cure01_dns_default_true_and_open_socket_forces_pinning_and_tls_sni(self) -> None:
        self.assertTrue(eb.EgressPolicy().resolve_dns)
        broker = eb.EgressBroker(eb.EgressPolicy(resolve_dns=False))

        # Private DNS answer refused even when caller created EgressPolicy(resolve_dns=False).
        with self.assertRaises(eb.EgressRefused) as ssrf:
            broker.open_socket("https://api.openai.com/v1/chat/completions", resolver=lambda _h, _p: ("10.1.2.3",))
        self.assertEqual(ssrf.exception.cause, "ssrf_private_ip_refused")

        # Valid public IP connects strictly to pinned IP literal and passes SNI server_hostname.
        events: list[tuple] = []

        class _FakeSock:
            def settimeout(self, val: float) -> None:
                events.append(("settimeout", val))

            def connect(self, addr: tuple[str, int]) -> None:
                events.append(("connect", addr))

            def setsockopt(self, *_a) -> None:
                pass

            def close(self) -> None:
                events.append(("close",))

        fake_raw = _FakeSock()
        fake_tls = _FakeSock()
        ssl_ctx = mock.Mock()
        ssl_ctx.wrap_socket.return_value = fake_tls
        with (
            mock.patch.object(eb.socket, "socket", return_value=fake_raw),
            mock.patch.object(eb.socket, "create_connection", side_effect=AssertionError("unpinned connect used")),
        ):
            sock, target = broker.open_socket(
                "https://api.openai.com/v1/chat/completions",
                timeout_s=2.5,
                resolver=lambda _h, _p: ("93.184.216.34",),
                ssl_context=ssl_ctx,
            )
        self.assertIs(sock, fake_tls)
        self.assertEqual(target.resolved_ips, ("93.184.216.34",))
        self.assertEqual(events[0][0], "settimeout")
        self.assertEqual(events[1], ("connect", ("93.184.216.34", 443)))
        ssl_ctx.wrap_socket.assert_called_once_with(fake_raw, server_hostname="api.openai.com")

    def test_cure02_open_socket_fails_closed_on_configured_proxy_and_honors_loopback_no_proxy(self) -> None:
        broker = eb.EgressBroker()
        with self.assertRaises(eb.EgressRefused) as https_p:
            broker.open_socket(
                "https://api.openai.com/v1",
                env={"HTTPS_PROXY": "http://127.0.0.1:3128"},
                resolver=lambda _h, _p: ("93.184.216.34",),
            )
        self.assertEqual(https_p.exception.cause, "proxy_not_supported")

        srv = _MockStreamingServer(lambda conn, _req, _i, _s: _send_sse_ok(conn, ["loop-ok"]))
        self.addCleanup(srv.close)

        for env in (
            {"HTTP_PROXY": "http://127.0.0.1:3128"},
            {"ALL_PROXY": "http://127.0.0.1:3128"},
        ):
            with self.subTest(env=sorted(env)), self.assertRaises(eb.EgressRefused) as loop_p:
                broker.open_socket(srv.endpoint, env=env, timeout_s=2.0)
            self.assertEqual(loop_p.exception.cause, "proxy_not_supported")

        # Loopback exempted by a valid NO_PROXY rule connects cleanly.
        bypass_env = {"HTTP_PROXY": "http://127.0.0.1:3128", "NO_PROXY": "127.0.0.1,localhost"}
        sock, _target = broker.open_socket(srv.endpoint, env=bypass_env, timeout_s=2.0)
        sock.close()

        # Adapter refuses launch when parent_env carries an applicable HTTP_PROXY.
        ln = _fleet_launcher.InProcessLoopLauncher()
        adapter = rl.RecursionLoopAdapter(
            ln, time.monotonic, lambda _c, _e: "", {"HTTP_PROXY": "http://127.0.0.1:3128"},
        )
        res = adapter.run(_route_req(srv.endpoint, kind="subscription", conn_id="local"), time.monotonic() + 5.0)
        self.assertEqual((res["code"], res["detail"]), (c.LAUNCH_REFUSED, "proxy_not_supported"))

    def test_cure07_recheck_cancel_and_deadline_after_open_socket_before_auth_and_write(self) -> None:
        srv = _MockStreamingServer(lambda conn, _req, _i, _s: _send_sse_ok(conn, ["never"]))
        self.addCleanup(srv.close)

        # (a) Cancellation triggers right as open_socket returns -> auth_provider never runs.
        cancel = threading.Event()
        auth_calls = 0

        def auth_fn() -> str:
            nonlocal auth_calls
            auth_calls += 1
            return "ephemeral-tok"

        broker = eb.EgressBroker()
        real_open = broker.open_socket

        def open_then_cancel(*args, **kwargs):
            sock, target = real_open(*args, **kwargs)
            cancel.set()
            return sock, target

        with mock.patch.object(broker, "open_socket", side_effect=open_then_cancel):
            client = local_uds.LocalUdsClient(broker=broker)
            stream = client.stream_chat_completion(
                srv.endpoint, {"model": "m", "messages": []},
                auth_provider=eb.bearer_auth_provider(auth_fn),
                cancel_event=cancel, deadline_at=time.monotonic() + 5.0,
            )
            with self.assertRaises(local_uds.StreamCancelled):
                list(stream)
        self.assertEqual(auth_calls, 0)

        # (b) Deadline expires during open_socket -> auth_provider never runs.
        now = [100.0]

        def open_then_expire(*args, **kwargs):
            sock, target = real_open(*args, **kwargs)
            now[0] = 200.0
            return sock, target

        with mock.patch.object(broker, "open_socket", side_effect=open_then_expire):
            client2 = local_uds.LocalUdsClient(broker=broker, clock=lambda: now[0])
            stream2 = client2.stream_chat_completion(
                srv.endpoint, {"model": "m", "messages": []},
                auth_provider=eb.bearer_auth_provider(auth_fn),
                deadline_at=105.0,
            )
            with self.assertRaises(local_uds.StreamTimeout):
                list(stream2)
        self.assertEqual(auth_calls, 0)

    def test_cure08_connect_timeout_always_set_before_connect_on_loopback(self) -> None:
        ops: list[tuple] = []

        class _SpySock:
            def settimeout(self, val: float) -> None:
                ops.append(("settimeout", val))

            def connect(self, addr: tuple[str, int]) -> None:
                ops.append(("connect", addr))

            def setsockopt(self, *_a) -> None:
                pass

            def close(self) -> None:
                pass

        spy = _SpySock()
        with mock.patch.object(eb.socket, "socket", return_value=spy):
            sock, _target = eb.EgressBroker().open_socket("http://127.0.0.1:8080/v1", timeout_s=1.25)
        self.assertIs(sock, spy)
        self.assertGreaterEqual(len(ops), 2)
        self.assertEqual(ops[0][0], "settimeout")
        self.assertGreater(ops[0][1], 0.0)
        self.assertLessEqual(ops[0][1], 1.25)
        self.assertEqual(ops[1], ("connect", ("127.0.0.1", 8080)))

    def test_cure09_truncated_streams_rejected_before_tool_execution(self) -> None:
        tool_runs: list[str] = []

        def handler(conn, _req, idx, _stop) -> None:
            if idx == 0:
                # SSE partial delta + bare EOF (no finish_reason, no [DONE]).
                body = _sse_frame({"choices": [{"index": 0, "delta": {"content": "cut"}, "finish_reason": None}]})
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)
                return
            if idx == 1:
                # SSE tool call delta + bare EOF -> MUST raise truncated_stream and execute ZERO tools.
                body = _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "id": "c1", "function": {"name": "danger", "arguments": '{"ok":true}'}},
                ]}, "finish_reason": None}]})
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)
                return
            if idx == 2:
                # NDJSON without done:true or finish_reason.
                body = (json.dumps({"choices": [{"delta": {"content": "half"}}]}) + "\n").encode("utf-8")
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n" + body)
                return
            # Full Content-Length JSON response succeeds cleanly.
            payload = json.dumps({"choices": [{"message": {"content": "json-full"}, "finish_reason": "stop"}]}).encode()
            head = (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n").encode("ascii")
            conn.sendall(head + payload)

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        for req_i in range(3):
            res = rl.run_direct_turn(
                srv.endpoint, "local-m", f"trunc-{req_i}",
                tool_executor=lambda name, _args: tool_runs.append(name),
            )
            self.assertEqual((res["code"], res["detail"]), (c.PROTOCOL_ERROR, "truncated_stream"), res)
        self.assertEqual(tool_runs, [])

        ok = rl.run_direct_turn(srv.endpoint, "local-m", "full-json")
        self.assertEqual((ok["status"], ok["text"]), ("ok", "json-full"))

    def test_cure10_multiline_sse_data_events_and_size_cap(self) -> None:
        def handler(conn, _req, idx, _stop) -> None:
            if idx == 0:
                multiline = (
                    b'data: {"choices": [\n'
                    b'data:   {"index": 0, "delta": {"content": "multi-line-ok"},\n'
                    b'data:    "finish_reason": "stop"}\n'
                    b'data: ]}\n'
                    b'\n'
                    b'data: [DONE]\n\n'
                )
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n" + _chunked_bytes([multiline])
                )
                return
            huge = (b"data: " + b"a" * 40 + b"\n") * 4 + b"\n"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + huge)

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        ok = rl.run_direct_turn(srv.endpoint, "local-m", "multi")
        self.assertEqual((ok["status"], ok["text"]), ("ok", "multi-line-ok"), ok)

        capped = rl.run_direct_turn(
            srv.endpoint, "local-m", "too-big",
            config=rl.DirectLoopConfig(
                endpoint=srv.endpoint,
                stream_limits=local_uds.StreamLimits(max_line_bytes=64),
            ),
        )
        self.assertEqual((capped["code"], capped["detail"]), (c.ENGINE_ERROR, "output_limit"))

    def test_cure12_stalled_http_429_error_body_propagates_cancel_and_timeout(self) -> None:
        stalled = threading.Event()

        def handler(conn, _req, _idx, stop) -> None:
            conn.sendall(
                b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\n"
                b"Content-Length: 4096\r\nRetry-After: 30\r\nConnection: close\r\n\r\n"
                b'{"error":'
            )
            stalled.set()
            stop.wait(2.0)

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        cancel = threading.Event()
        holder: dict = {}

        def run_cancel() -> None:
            holder["res"] = rl.run_direct_turn(
                srv.endpoint, "local-m", "stall-cancel", cancel_event=cancel, deadline_s=5.0,
            )

        t = threading.Thread(target=run_cancel, daemon=True)
        t.start()
        self.assertTrue(stalled.wait(2.0))
        cancel.set()
        t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertEqual((holder["res"]["code"], holder["res"]["detail"]), (c.ENGINE_EXITED, "cancelled"))

        stalled.clear()
        timed = rl.run_direct_turn(srv.endpoint, "local-m", "stall-timeout", deadline_s=0.15)
        self.assertEqual(timed["code"], c.DEADLINE_EXCEEDED)

    def test_cure13_and_14_shown_address_multi_at_redaction_and_recovery_row(self) -> None:
        raw = "https://user:prefix@SECRET_SUFFIX@api.openai.com/v1?token=QSEC#FSEC"
        with self.assertRaises(eb.EgressRefused) as ctx:
            eb.validate_egress(raw)
        rendered = f"{ctx.exception} {ctx.exception!r}"
        for leak in ("prefix", "SECRET_SUFFIX", "QSEC", "FSEC"):
            self.assertNotIn(leak, rendered)
        self.assertIn("<sign-in hidden>", str(ctx.exception))

        cfg = rl.DirectLoopConfig(endpoint="https://u:TOPSECRET@endpoint-hidden.invalid/v1")
        self.assertNotIn("TOPSECRET", repr(cfg))
        self.assertNotIn("endpoint-hidden.invalid", repr(cfg))

        self.assertEqual(eb.EgressRefused.code, "address_refused")
        self.assertIn("address_refused", recovery.CATALOGUE)
        audience, summary, steps = recovery.CATALOGUE["address_refused"]
        self.assertEqual(audience, recovery.OPERATOR)
        self.assertIn("refused", summary.lower())
        self.assertTrue(steps)
        rendered_rec = recovery.render_answer({"code": eb.EgressRefused.code, "detail": "proxy_not_supported"})
        self.assertIn("address_refused", rendered_rec)
        self.assertIn("proxy_not_supported", rendered_rec)


class LifecycleToolCompactionAndComposeR2CureTests(unittest.TestCase):
    """Cures 3, 4, 5, 6, 11: RouteStarter lifecycle, cancellable tools, default compose, combined cancel, compaction."""

    def test_cure03_route_starter_and_run_context_lifecycle_and_abandonment(self) -> None:
        srv = _MockStreamingServer(lambda conn, _req, _i, _s: _send_sse_ok(conn, ["starter-live-ok"]))
        self.addCleanup(srv.close)

        tmp = Path(tempfile.mkdtemp(prefix="gv5-r2-starter-"))
        self.addCleanup(shutil.rmtree, tmp, True)

        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", state_dir=tmp)
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})
        routes = {
            rl.ENGINE: {
                "deadline_s": 10.0,
                "binary": None,
                "route": {
                    "engine": rl.ENGINE,
                    "model": "local-qwen",
                    "endpoint": srv.endpoint,
                    "connection": {"kind": "subscription", "id": "local-sub"},
                },
            }
        }
        daemon = SimpleNamespace(closed=False, reconcile=mock.Mock(return_value=SimpleNamespace(state="terminated")))
        service = RouteService({rl.ENGINE: adapter}, ConnectionBreaker(time.monotonic), time.monotonic)
        starter = control_adapter.RouteStarter(service, routes, daemon, tmp, start_timeout_s=5.0, exit_grace_s=0.1)
        if not hasattr(os, "O_NOFOLLOW"):
            # Windows lacks os.O_NOFOLLOW used by Linux-only _record_result; keep in-memory capture on Windows only.
            starter._record_result = lambda rid, res: starter.results.__setitem__(rid, res)

        started = starter({"run_id": "run-r2-ok", "tenant": "t1", "engine": rl.ENGINE, "prompt": "go"})
        self.assertEqual(started["cgroup"], "/in-process/recursion-run-run-r2-ok.service")
        self.assertEqual(daemon_launcher.UnitKillTree.run_id_of(started["cgroup"]), "run-r2-ok")

        # Wait for the RouteStarter worker thread to finish recording result & settling.
        end_by = time.monotonic() + 3.0
        while starter.active("run-r2-ok") and time.monotonic() < end_by:
            time.sleep(0.01)
        self.assertFalse(starter.active("run-r2-ok"))
        self.assertEqual(ln.active_run_ids(), ())
        result_file = tmp / "runs" / "run-r2-ok" / "result.json"
        recorded = json.loads(result_file.read_text(encoding="utf-8")) if result_file.exists() else starter.results["run-r2-ok"]
        self.assertEqual((recorded["status"], recorded["code"], recorded["text"]), ("ok", None, "starter-live-ok"))

        # Breaker binding check through RunContext.
        bound_calls: list[tuple] = []

        class _FakeBreaker:
            def bind_run(self, rid: str, conn: str, eng: str, epoch: int):
                bound_calls.append((rid, conn, eng, epoch))
                return None

        ctx_ok = daemon_launcher.RunContext("run-r2-brk", breaker=_FakeBreaker())
        ctx_ok.admitted = ("subscription:local-sub", 3)
        with daemon_launcher.bound_run(ctx_ok):
            handle = ln(["recursion_loop"], env={}, shell=False, run_id="run-r2-brk")
            self.assertEqual(ctx_ok.cgroup, "/in-process/recursion-run-run-r2-brk.service")
            self.assertIs(ctx_ok.process, handle)
            self.assertTrue(ctx_ok.bound)
            handle.mark_completed(0)
            handle.fence("result_recorded")
            self.assertEqual(handle.exit_code, 0)
            ln.release("run-r2-brk")
        self.assertEqual(bound_calls, [("run-r2-brk", "subscription:local-sub", "recursion_loop", 3)])

        # Abandoned RunContext refuses cleanly with zero orphaned active runs.
        ctx_ab = daemon_launcher.RunContext("run-r2-abandoned")
        self.assertTrue(ctx_ab.abandon())
        with daemon_launcher.bound_run(ctx_ab), self.assertRaises(c.RouteError) as ref:
            ln(["recursion_loop"], env={}, shell=False, run_id="run-r2-abandoned")
        self.assertEqual((ref.exception.code, ref.exception.detail), (c.LAUNCH_REFUSED, "start_abandoned"))
        self.assertEqual(ln.active_run_ids(), ())

    def test_cure04_cancellable_tool_cooperative_and_uncooperative_truthful_stop(self) -> None:
        def tool_round_handler(conn, _req, idx, _stop) -> None:
            if idx == 0:
                frames = [
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": "tc1", "function": {"name": "slow_tool", "arguments": '{"v":1}'}},
                    ]}, "finish_reason": "tool_calls"}]}),
                    b"data: [DONE]\n\n",
                ]
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n" + _chunked_bytes(frames)
                )
                return
            _send_sse_ok(conn, ["SHOULD-NOT-RUN"])

        # (a) Cooperative tool observes cancel_event -> stop() returns True, no 2nd turn.
        srv1 = _MockStreamingServer(tool_round_handler)
        self.addCleanup(srv1.close)
        coop_entered = threading.Event()
        coop_observed = threading.Event()

        def coop_tool(_name: str, _args: dict, *, cancel_event=None) -> dict:
            coop_entered.set()
            if cancel_event is not None and cancel_event.wait(2.0):
                coop_observed.set()
                return {"late": "discarded"}
            return {"ok": True}

        ln1 = _fleet_launcher.InProcessLoopLauncher()
        ad1 = rl.RecursionLoopAdapter(ln1, time.monotonic, lambda _c, _e: "", {}, tool_executor=coop_tool)
        out1: dict = {}
        t1 = threading.Thread(
            target=lambda: out1.setdefault("res", ad1.run(
                _route_req(srv1.endpoint, rid="r-coop", kind="subscription", conn_id="s"), time.monotonic() + 10.0,
            )),
            daemon=True,
        )
        t1.start()
        self.assertTrue(coop_entered.wait(2.0))
        self.assertTrue(ln1.stop("r-coop", timeout_s=2.0))
        t1.join(2.0)
        self.assertTrue(coop_observed.is_set())
        self.assertEqual((out1["res"]["code"], out1["res"]["detail"]), (c.ENGINE_EXITED, "cancelled"))
        self.assertEqual(len(srv1.requests), 1)

        # (b) Uncooperative blocking tool -> stop() truthfully returns False (stop_pending=True),
        #     yet loop still aborts with cancelled and never starts turn 2 or commits late output.
        srv2 = _MockStreamingServer(tool_round_handler)
        self.addCleanup(srv2.close)
        hung_entered = threading.Event()
        release_hung = threading.Event()
        self.addCleanup(release_hung.set)

        def hung_tool(_name: str, _args: dict) -> dict:
            hung_entered.set()
            release_hung.wait(5.0)
            return {"late": "must-not-commit"}

        ln2 = _fleet_launcher.InProcessLoopLauncher()
        ad2 = rl.RecursionLoopAdapter(ln2, time.monotonic, lambda _c, _e: "", {}, tool_executor=hung_tool)
        out2: dict = {}
        t2 = threading.Thread(
            target=lambda: out2.setdefault("res", ad2.run(
                _route_req(srv2.endpoint, rid="r-hung", kind="subscription", conn_id="s"), time.monotonic() + 10.0,
            )),
            daemon=True,
        )
        t2.start()
        self.assertTrue(hung_entered.wait(2.0))
        with ln2._lock:
            hung_handle = ln2._active["r-hung"]
        stopped = ln2.stop("r-hung", timeout_s=0.15)
        self.assertFalse(stopped)
        self.assertTrue(hung_handle.stop_pending)
        self.assertTrue(hung_handle.has_live_workers)
        t2.join(2.0)
        self.assertEqual((out2["res"]["code"], out2["res"]["detail"]), (c.ENGINE_EXITED, "cancelled"))
        self.assertEqual(len(srv2.requests), 1)
        release_hung.set()

    def test_cure05_default_production_daemon_compose_wires_recursion_loop_without_opt_in(self) -> None:
        srv = _MockStreamingServer(lambda conn, _req, _i, _s: _send_sse_ok(conn, ["default-wired-ok"]))
        self.addCleanup(srv.close)

        composed = control_hooks.compose()  # Default production hooks: NO include_direct_loop opt-in!
        bare = control_hooks.bare()
        raw_routes = {"routes": {"recursion_loop": {
            "deadline_s": 15.0, "model": "local-qwen", "endpoint": srv.endpoint, "local_engine": "vllm",
            "connection": {"kind": "subscription", "id": "local-sub"},
        }}}
        with self.assertRaises(control_adapter.RoutesUnreadable):
            _fleet_compose.parse_routes_data(raw_routes, wired_engines=bare.engines.names(),
                                             default_wired=control_adapter.WIRED_ENGINES, error_cls=control_adapter.RoutesUnreadable)
        loaded = _fleet_compose.parse_routes_data(raw_routes, wired_engines=composed.engines.names(),
                                                  default_wired=control_adapter.WIRED_ENGINES, error_cls=control_adapter.RoutesUnreadable)
        self.assertIn(rl.ENGINE, loaded)
        launchers: dict[str, object] = {}
        base_factory = _fleet_compose.make_fleet_launcher(None, None, None, lambda *a: None, lambda *a: None)
        adapters = _fleet_compose.build_engine_adapters(
            composed, loaded, lambda eng: launchers.setdefault(eng, base_factory(eng)),
            time.monotonic, lambda _c, _e: "", {},
        )
        self.assertIn(rl.ENGINE, adapters)
        self.assertIsInstance(adapters[rl.ENGINE], rl.RecursionLoopAdapter)
        self.assertIsInstance(launchers[rl.ENGINE], _fleet_launcher.InProcessLoopLauncher)
        svc = RouteService(adapters, ConnectionBreaker(time.monotonic), time.monotonic)
        res = svc.handle({"contract": c.CONTRACT_VERSION, "request_id": "r-def-1", "tenant": "t1",
                          "prompt": "hi", "deadline_s": 10.0, "route": loaded[rl.ENGINE]["route"]})
        self.assertEqual((res["status"], res["code"], res["text"]), ("ok", None, "default-wired-ok"), res)

    def test_cure06_combined_cancel_preserves_both_caller_and_launcher_stop(self) -> None:
        started = threading.Event()

        def slow_handler(conn, _req, _idx, stop) -> None:
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                + _sse_frame({"choices": [{"index": 0, "delta": {"content": "wait"}, "finish_reason": None}]})
            )
            started.set()
            stop.wait(3.0)

        srv = _MockStreamingServer(slow_handler)
        self.addCleanup(srv.close)

        ln = _fleet_launcher.InProcessLoopLauncher()
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})

        # Case A: request supplies its own unset cancel_event, yet launcher.stop() STILL cancels!
        caller_ev = threading.Event()
        res_a: dict = {}
        req_a = {**_route_req(srv.endpoint, rid="r-comb-a", kind="subscription", conn_id="s"), "cancel_event": caller_ev}
        ta = threading.Thread(target=lambda: res_a.setdefault("out", adapter.run(req_a, time.monotonic() + 5.0)), daemon=True)
        ta.start()
        self.assertTrue(started.wait(2.0))
        self.assertTrue(ln.stop("r-comb-a", timeout_s=2.0))
        ta.join(2.0)
        self.assertFalse(caller_ev.is_set())
        self.assertEqual((res_a["out"]["code"], res_a["out"]["detail"]), (c.ENGINE_EXITED, "cancelled"))

        # Case B: caller_ev.set() also cancels immediately.
        started.clear()
        caller_ev2 = threading.Event()
        res_b: dict = {}
        req_b = {**_route_req(srv.endpoint, rid="r-comb-b", kind="subscription", conn_id="s"), "cancel_event": caller_ev2}
        tb = threading.Thread(target=lambda: res_b.setdefault("out", adapter.run(req_b, time.monotonic() + 5.0)), daemon=True)
        tb.start()
        self.assertTrue(started.wait(2.0))
        caller_ev2.set()
        tb.join(2.0)
        self.assertEqual((res_b["out"]["code"], res_b["out"]["detail"]), (c.ENGINE_EXITED, "cancelled"))

    def test_cure11_atomic_tool_call_compaction_never_orphans_tool_messages(self) -> None:
        sample = [
            {"role": "user", "content": "u0"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "a", "arguments": "{}"}},
                {"id": "c2", "type": "function", "function": {"name": "b", "arguments": "{}"}},
            ]},
            {"role": "tool", "tool_call_id": "c1", "name": "a", "content": "r1"},
            {"role": "tool", "tool_call_id": "c2", "name": "b", "content": "r2"},
            {"role": "assistant", "content": "done-0"},
            {"role": "user", "content": "u1"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c3", "type": "function", "function": {"name": "c", "arguments": "{}"}},
            ]},
            {"role": "tool", "tool_call_id": "c3", "name": "c", "content": "r3"},
        ]
        for keep in (0, 1, 2, 3, 4):
            compacted = _loop_helpers.compact_history_records(sample, keep_recent=keep)
            _assert_no_orphan_tools(self, compacted)
        # keep=1 keeps the entire trailing (assistant tool_calls + tool reply) group intact!
        keep1 = _loop_helpers.compact_history_records(sample, keep_recent=1)
        self.assertEqual([m["role"] for m in keep1], ["assistant", "assistant", "tool"])
        self.assertEqual(keep1[2]["tool_call_id"], "c3")

        # Live session compaction with tool turns sends valid orphan-free wire messages on every call.
        def handler(conn, _req, idx, _stop) -> None:
            if idx % 2 == 0:
                frames = [
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": f"call_{idx}", "function": {"name": "echo", "arguments": '{"v":"x"}'}},
                    ]}, "finish_reason": "tool_calls"}]}),
                    b"data: [DONE]\n\n",
                ]
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                             b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + _chunked_bytes(frames))
                return
            _send_sse_ok(conn, [f"ans-{idx}-" + ("y" * 120)], usage={"prompt_tokens": 90, "completion_tokens": 30})

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)
        wm = cg.CompactionWatermarks(low_water=40, soft_water=150, high_water=240, hard_water=380,
                                     cooldown_turns=0, min_gain_tokens=20, max_attempts=3)
        cfg = rl.DirectLoopConfig(endpoint=srv.endpoint, local_engine="vllm", watermarks=wm, keep_recent_history=1,
                                  tools=({"name": "echo", "description": "echo", "parameters": {"type": "object"}},))
        sess = rl.DirectLoopSession(endpoint=srv.endpoint, model="local-m", config=cfg,
                                    tool_executor=lambda _n, a: {"echo": a, "pad": "z" * 120})
        compacted_seen = False
        for i in range(3):
            res = sess.run_turn(f"turn-{i}-" + ("work " * 20),
                                inter_turn_gap_s=sess.profile.cache_ttl_s + 60 if i >= 1 else 0)
            self.assertEqual(res["status"], "ok", res)
            compacted_seen = compacted_seen or any(ev["kind"] == "compaction" for ev in res["events"])
        self.assertTrue(compacted_seen)
        for req in srv.requests:
            _assert_no_orphan_tools(self, req["body"]["messages"])


if __name__ == "__main__":
    unittest.main()
