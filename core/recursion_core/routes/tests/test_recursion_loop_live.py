"""Live streaming tests for ``recursion_loop``, ``local_uds``, and daemon in-process seam."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import socket
import tempfile
import threading
import time
import unittest

from recursion_core.child_env.egress_broker import EgressBroker, EgressPolicy, bearer_auth_provider
from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import _fleet_compose, _fleet_launcher
from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes import compaction_guard as cg
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks
from recursion_core.routes import prompt_cache_plan as pcp
from recursion_core.routes import serving_profile as sp
from recursion_core.routes.engines import local_uds
from recursion_core.routes.engines import recursion_loop as rl

HAS_POSIX_UDS = os.name != "nt" and hasattr(socket, "AF_UNIX") and hasattr(os, "geteuid")


def _sse_frame(obj: dict) -> bytes:
    return ("data: " + json.dumps(obj, separators=(",", ":")) + "\n\n").encode("utf-8")


def _chunked_bytes(parts: list[bytes]) -> bytes:
    out = bytearray()
    for part in parts:
        out.extend(f"{len(part):x}\r\n".encode("ascii"))
        out.extend(part)
        out.extend(b"\r\n")
    out.extend(b"0\r\n\r\n")
    return bytes(out)


class _MockStreamingServer:
    """Thread-safe local TCP or AF_UNIX HTTP/1.1 mock server for live streaming tests."""

    def __init__(self, handler, *, uds_path: str | None = None) -> None:
        self._handler = handler
        self._uds_path = uds_path
        self._stop = threading.Event()
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        self._conns: list[socket.socket] = []
        if uds_path is not None:
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock.bind(uds_path)
            os.chmod(uds_path, 0o600)
            self.endpoint = f"unix://{uds_path}"
        else:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind(("127.0.0.1", 0))
            port = self._sock.getsockname()[1]
            self.endpoint = f"http://127.0.0.1:{port}/v1/chat/completions"
        self._sock.listen(32)
        self._sock.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            if self._uds_path is None:
                try:
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            with self._lock:
                self._conns.append(conn)
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _read_request(self, conn: socket.socket) -> dict:
        conn.settimeout(3.0)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(16384)
            if not chunk:
                break
            buf.extend(chunk)
        sep = buf.find(b"\r\n\r\n")
        head = bytes(buf[:sep]).decode("latin-1") if sep >= 0 else ""
        body = bytearray(buf[sep + 4:]) if sep >= 0 else bytearray()
        lines = head.split("\r\n")
        method, path = (lines[0].split(" ")[:2] if lines and " " in lines[0] else ("", ""))
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        cl = int(headers.get("content-length", "0") or "0")
        while len(body) < cl:
            chunk = conn.recv(min(16384, cl - len(body)))
            if not chunk:
                break
            body.extend(chunk)
        parsed = json.loads(bytes(body).decode("utf-8")) if body else {}
        return {"method": method, "path": path, "headers": headers, "body": parsed}

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            req = self._read_request(conn)
            with self._lock:
                idx = len(self.requests)
                self.requests.append(req)
            self._handler(conn, req, idx, self._stop)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass
        self._thread.join(2.0)


def _send_sse_ok(conn: socket.socket, text_chunks: list[str], *, usage: dict | None = None,
                 chunked: bool = True) -> None:
    frames = [
        _sse_frame({"choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}]})
        for piece in text_chunks
    ]
    frames.append(_sse_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": usage}))
    frames.append(b"data: [DONE]\n\n")
    if chunked:
        body = _chunked_bytes(frames)
        head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
    else:
        body = b"".join(frames)
        head = (f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode("ascii")
    conn.sendall(head + body)


def _route_req(endpoint: str, *, rid: str = "r1", model: str = "local-qwen", prompt: str = "hello",
               kind: str = "api_key", conn_id: str = "k-loop", cred_env: str = "OPENAI_API_KEY",
               **extra) -> dict:
    conn: dict[str, object] = {"kind": kind, "id": conn_id}
    if kind == "api_key":
        conn["credential_env"] = cred_env
    return {
        "contract": c.CONTRACT_VERSION,
        "request_id": rid,
        "tenant": "t1",
        "prompt": prompt,
        "deadline_s": 15.0,
        "route": {"engine": rl.ENGINE, "model": model, "connection": conn, "endpoint": endpoint, **extra},
    }


class LiveWiringAndStreamingTests(unittest.TestCase):
    def test_driver_hooks_registration_in_process_launcher_and_live_sse_route_service(self) -> None:
        # register_direct_loop wires recursion_loop cleanly without breaking default 10-engine compose().
        hooks = control_hooks.Hooks()
        driver_hooks.register(hooks, include_direct_loop=True)
        self.assertIn(rl.ENGINE, hooks.engines.names())
        self.assertIn(rl.ENGINE, driver_hooks.DIRECT_LOOP_ENGINES)

        hooks_only = control_hooks.Hooks()
        driver_hooks.register_direct_loop(hooks_only)
        self.assertEqual(hooks_only.engines.names(), ("claude_code", "codex", "recursion_loop"))

        ephemeral_secret = "loop-ephemeral-secret-999"
        seen_auth: list[str] = []

        def handler(conn, req, _idx, _stop) -> None:
            seen_auth.append(req["headers"].get("authorization", ""))
            _send_sse_ok(
                conn,
                ["Hello ", "direct ", "loop!"],
                usage={"prompt_tokens": 100, "completion_tokens": 12,
                       "prompt_tokens_details": {"cached_tokens": 80}},
            )

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        launchers: dict[str, object] = {}
        base_factory = _fleet_compose.make_fleet_launcher(None, None, None, lambda *a: None, lambda *a: None)

        def capture_launcher(eng: str):
            ln = base_factory(eng)
            launchers[eng] = ln
            return ln

        routes = {rl.ENGINE: {"route": {"endpoint": srv.endpoint, "local_engine": "llama_server"}}}
        adapters = _fleet_compose.build_engine_adapters(
            hooks_only, routes, capture_launcher, time.monotonic,
            lambda cid, env: ephemeral_secret if (cid, env) == ("k-loop", "OPENAI_API_KEY") else "",
            {},
        )
        self.assertIsInstance(launchers[rl.ENGINE], _fleet_launcher.InProcessLoopLauncher)
        self.assertIsInstance(adapters[rl.ENGINE], rl.RecursionLoopAdapter)

        svc = RouteService({rl.ENGINE: adapters[rl.ENGINE]}, ConnectionBreaker(time.monotonic), time.monotonic)
        res = svc.handle(_route_req(srv.endpoint, local_engine="llama_server"))
        self.assertEqual((res["status"], res["code"], res["text"]), ("ok", None, "Hello direct loop!"), res)
        self.assertEqual(seen_auth, [f"Bearer {ephemeral_secret}"])
        self.assertNotIn(ephemeral_secret, json.dumps(res))
        self.assertEqual(launchers[rl.ENGINE].active_run_ids(), ())
        # llama_server profile adds cache_prompt=True and stream_options.include_usage=True.
        self.assertIs(srv.requests[0]["body"]["cache_prompt"], True)
        self.assertEqual(srv.requests[0]["body"]["stream_options"], {"include_usage": True})

        usage_ev = next(ev for ev in res["events"] if ev["kind"] == "usage")
        turn_span = usage_ev["data"]["spans"]["turn"]
        self.assertEqual((turn_span["input_tokens"]["value"], turn_span["output_tokens"]["value"],
                          turn_span["cache_read_tokens"]["value"]), (100, 12, 80))
        self.assertAlmostEqual(usage_ev["data"]["billed_reuse"], 0.8)

    def test_ndjson_and_local_engine_profiles_wired_to_serving_profile(self) -> None:
        self.assertEqual(local_uds.resolve_local_profile("llama-server").serving_profile.profile_id, "llama_server_v1")
        self.assertEqual(local_uds.resolve_local_profile("vllm").serving_profile, sp.PROFILES["vllm_apc_v1"])
        self.assertEqual(local_uds.resolve_local_profile("sglang").serving_profile, sp.PROFILES["sglang_radix_v1"])

        def handler(conn, _req, _idx, _stop) -> None:
            lines = [
                json.dumps({"choices": [{"delta": {"content": "nd-"}}]}),
                json.dumps({"choices": [{"delta": {"content": "json"}, "finish_reason": "stop"}],
                            "usage": {"input_tokens": 20, "output_tokens": 5}}),
            ]
            body = ("\n".join(lines) + "\n").encode("utf-8")
            head = (f"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode("ascii")
            conn.sendall(head + body)

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)
        deltas: list[str] = []
        res = rl.run_direct_turn(
            srv.endpoint, "local-vllm", "ping",
            config=rl.DirectLoopConfig(endpoint=srv.endpoint, local_engine="vllm"),
            on_delta=deltas.append,
        )
        self.assertEqual((res["status"], res["text"], deltas), ("ok", "nd-json", ["nd-", "json"]))


class ToolLoopCacheAndCompactionTests(unittest.TestCase):
    def test_multi_turn_tool_call_loop_and_prompt_cache_prefix_hits(self) -> None:
        def handler(conn, req, idx, _stop) -> None:
            if idx == 0:
                frames = [
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": "call_a", "function": {"name": "add", "arguments": '{"a":'}},
                        {"index": 1, "id": "call_b", "function": {"name": "mul", "arguments": '{"x":3'}},
                    ]}}]}),
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "function": {"arguments": '2,"b":5}'}},
                        {"index": 1, "function": {"arguments": ',"y":4}'}},
                    ]}, "finish_reason": "tool_calls"}],
                               "usage": {"prompt_tokens": 60, "completion_tokens": 18}}),
                    b"data: [DONE]\n\n",
                ]
                body = _chunked_bytes(frames)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                             b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + body)
                return
            tool_msgs = [m for m in req["body"]["messages"] if m.get("role") == "tool"]
            summary = ",".join(f"{m['name']}={m['content']}" for m in tool_msgs)
            _send_sse_ok(conn, [f"Done:{summary}"], usage={"prompt_tokens": 90, "completion_tokens": 9})

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        executed: list[tuple[str, dict]] = []

        def run_tool(name: str, args: dict) -> dict:
            executed.append((name, dict(args)))
            if name == "add":
                return {"sum": args["a"] + args["b"]}
            if name == "mul":
                return {"prod": args["x"] * args["y"]}
            return {"error": "unknown"}

        cfg = rl.DirectLoopConfig(
            endpoint=srv.endpoint,
            local_engine="sglang",
            system_prompt="Direct tool loop.",
            tools=(
                {"name": "mul", "description": "multiply", "parameters": {"type": "object", "required": ["y", "x"]}},
                {"name": "add", "description": "add", "parameters": {"type": "object", "required": ["b", "a"]}},
            ),
            facts={"repo": "recursion"},
            rules=("Never leak keys.",),
        )
        session = rl.DirectLoopSession(endpoint=srv.endpoint, model="qwen-local", config=cfg, tool_executor=run_tool)
        res = session.run_turn("compute both")
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(res["text"], 'Done:add={"sum":7},mul={"prod":12}')
        self.assertEqual([n for n, _ in executed], ["add", "mul"])
        # Tools were sorted deterministically for cache stability.
        self.assertEqual([t["function"]["name"] for t in srv.requests[0]["body"]["tools"]], ["add", "mul"])
        # Round 2 hit the Tier 0 + Tier 1 stable prefix cached in round 1.
        report = session.cache_ledger.report()
        self.assertEqual(report["turns"], 2)
        self.assertGreaterEqual(report["hits"], 1)
        self.assertGreater(report["reuse_bps"], 0)

    def test_compaction_guard_preserves_l0_pins_and_syncs_display(self) -> None:
        def handler(conn, _req, idx, _stop) -> None:
            _send_sse_ok(conn, [f"reply-{idx}-" + ("x" * 160)],
                         usage={"prompt_tokens": 120, "completion_tokens": 40})

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        key = b"k" * 32
        ledger = cg.ConstraintLedger(key)
        pin = ledger.seal_and_add(
            source="system_l0",
            binding=cg.ConstraintBinding("egress", "allow", "prod"),
            verbatim="Never call non-allowlisted endpoints",
        )
        wm = cg.CompactionWatermarks(
            low_water=40, soft_water=120, high_water=180, hard_water=240,
            cooldown_turns=0, min_gain_tokens=20, max_attempts=3,
        )
        cfg = rl.DirectLoopConfig(
            endpoint=srv.endpoint,
            local_engine="vllm",
            system_prompt="Compact safely.",
            watermarks=wm,
            constraint_ledger=ledger,
            keep_recent_history=1,
        )
        session = rl.DirectLoopSession(endpoint=srv.endpoint, model="local-m", config=cfg)
        compacted_events: list[dict] = []
        for turn_i in range(4):
            res = session.run_turn(
                f"turn-{turn_i}-" + ("payload " * 25),
                request_id=f"c-{turn_i}",
                inter_turn_gap_s=session.profile.cache_ttl_s + 60 if turn_i >= 2 else 0,
            )
            self.assertEqual(res["status"], "ok", res)
            compacted_events.extend(ev for ev in res["events"] if ev["kind"] == "compaction")
        self.assertTrue(compacted_events, "expected guarded compaction to fire once history exceeded soft/hard water")
        last_comp = compacted_events[-1]["data"]
        self.assertLess(last_comp["after_tokens"], last_comp["before_tokens"])
        # Active-stream display drops after compaction instead of latching to peak_tokens.
        self.assertLess(session.display_sync.live_tokens, session.display_sync.peak_tokens)
        # L0 verbatim pin survived compaction intact on the final outbound wire request.
        final_sys = srv.requests[-1]["body"]["messages"][0]["content"]
        self.assertIn(pin.pin_id, final_sys)
        self.assertIn("Never call non-allowlisted endpoints", final_sys)

        # Hard-watermark overflow with uncompactable prompt returns typed error without leaking.
        tiny_wm = cg.CompactionWatermarks(low_water=10, soft_water=20, high_water=30, hard_water=40, max_attempts=1)
        overflow_sess = rl.DirectLoopSession(
            endpoint=srv.endpoint, model="local-m",
            config=rl.DirectLoopConfig(endpoint=srv.endpoint, watermarks=tiny_wm),
        )
        over = overflow_sess.run_turn("x" * 400, request_id="over-1")
        self.assertEqual((over["status"], over["code"]), ("error", c.ENGINE_ERROR))
        self.assertIn(over["detail"], ("compaction_refused", "context_full"))

    def test_spoofed_headers_and_head_jitter_refused_before_socket(self) -> None:
        hits = 0

        def handler(conn, _req, _idx, _stop) -> None:
            nonlocal hits
            hits += 1
            _send_sse_ok(conn, ["nope"])

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        session = rl.DirectLoopSession(endpoint=srv.endpoint, model="m")
        spoofed = session.run_turn("hi", headers={"x-client-name": "claude-cli"})
        self.assertEqual(spoofed["code"], c.LAUNCH_REFUSED)
        self.assertEqual(hits, 0)

        jitter_cfg = rl.DirectLoopConfig(endpoint=srv.endpoint, system_prompt="Built at 2026-12-17T10:00:00Z")
        jitter_sess = rl.DirectLoopSession(endpoint=srv.endpoint, model="m", config=jitter_cfg)
        jittered = jitter_sess.run_turn("hi")
        self.assertEqual(jittered["code"], c.LAUNCH_REFUSED)
        self.assertEqual(hits, 0)


class CancellationErrorsConcurrencyAndPerfTests(unittest.TestCase):
    def test_truthful_stop_via_in_process_launcher_cancels_stalled_stream(self) -> None:
        started = threading.Event()

        def stalling_handler(conn, _req, _idx, stop_ev) -> None:
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                         b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
            first = _sse_frame({"choices": [{"delta": {"content": "part-"}}]})
            conn.sendall(f"{len(first):x}\r\n".encode("ascii") + first + b"\r\n")
            started.set()
            stop_ev.wait(5.0)

        srv = _MockStreamingServer(stalling_handler)
        self.addCleanup(srv.close)

        launcher = _fleet_launcher.InProcessLoopLauncher(rl.ENGINE)
        adapter = rl.recursion_loop_factory(
            launcher, time.monotonic, lambda *_: "", {},
            endpoint=srv.endpoint,
            stream_limits=local_uds.StreamLimits(read_poll_s=0.02),
        )
        out: dict[str, object] = {}
        got_delta = threading.Event()

        def run_req() -> None:
            req = _route_req(srv.endpoint, rid="stop-run-1", kind="subscription", conn_id="local")
            req["on_delta"] = lambda _chunk: got_delta.set()
            out["res"] = adapter.run(req, time.monotonic() + 10.0)

        worker = threading.Thread(target=run_req, daemon=True)
        worker.start()
        self.assertTrue(started.wait(2.0))
        self.assertTrue(got_delta.wait(2.0))
        t0 = time.perf_counter()
        self.assertTrue(launcher.stop("stop-run-1", reason="operator_stop"))
        worker.join(2.0)
        elapsed_s = time.perf_counter() - t0
        self.assertFalse(worker.is_alive())
        self.assertLess(elapsed_s, 1.0)
        res = out["res"]
        self.assertEqual((res["status"], res["code"], res["detail"], res["text"]),
                         ("error", c.ENGINE_EXITED, "cancelled", "part-"))
        self.assertEqual(launcher.active_run_ids(), ())

    def test_http_errors_egress_refusal_caps_and_protocol_errors(self) -> None:
        def handler(conn, _req, idx, _stop) -> None:
            if idx == 0:
                body = b'{"error":{"type":"rate_limit","message":"slow down"}}'
                conn.sendall(f"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: {len(body)}\r\n"
                             f"Connection: close\r\n\r\n".encode("ascii") + body)
            elif idx == 1:
                body = b'{"error":{"type":"auth","message":"bad key"}}'
                conn.sendall(f"HTTP/1.1 401 Unauthorized\r\nContent-Length: {len(body)}\r\n"
                             f"Connection: close\r\n\r\n".encode("ascii") + body)
            elif idx == 2:
                body = b"data: {not-valid-json\n\n"
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                             f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body)
            else:
                body = b"data: " + (b"x" * 2048) + b"\n\n"
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                             f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body)

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        adapter = rl.recursion_loop_factory(
            None, time.monotonic, lambda *_: "fake-key", {},
            stream_limits=local_uds.StreamLimits(max_line_bytes=512),
        )
        breaker = ConnectionBreaker(time.monotonic)
        svc = RouteService({rl.ENGINE: adapter}, breaker, time.monotonic)

        r429 = svc.handle(_route_req(srv.endpoint, rid="e1"))
        self.assertEqual((r429["code"], r429["breaker_effect"]), (c.PLAN_LIMIT, "opened"))
        self.assertIsNotNone(r429["limit"]["reset_at"])

        r401 = svc.handle(_route_req(srv.endpoint, rid="e2", conn_id="k-other"))
        self.assertEqual(r401["code"], c.AUTH_FAILED)

        rproto = svc.handle(_route_req(srv.endpoint, rid="e3", conn_id="k-other"))
        self.assertEqual(rproto["code"], c.PROTOCOL_ERROR)

        rlim = svc.handle(_route_req(srv.endpoint, rid="e4", conn_id="k-other"))
        self.assertEqual((rlim["code"], rlim["detail"]), (c.ENGINE_ERROR, "output_limit"))

        # SSRF / non-allowlisted / proxy bypass refused before connect.
        ssrf = svc.handle(_route_req("http://169.254.169.254/latest", rid="e5", conn_id="k-other"))
        self.assertEqual((ssrf["code"], ssrf["detail"]), (c.LAUNCH_REFUSED, "plaintext_http_refused"))
        bad_https = svc.handle(_route_req("https://evil.example/v1", rid="e6", conn_id="k-other"))
        self.assertEqual((bad_https["code"], bad_https["detail"]), (c.LAUNCH_REFUSED, "https_host_not_allowlisted"))

        bad_proxy_ad = rl.recursion_loop_factory(
            None, time.monotonic, lambda *_: "fake-key",
            {"HTTPS_PROXY": "http://127.0.0.1:3128", "NO_PROXY": "*"},
        )
        prox = bad_proxy_ad.run(_route_req(srv.endpoint, rid="e7"), time.monotonic() + 5.0)
        self.assertEqual((prox["code"], prox["detail"]), (c.LAUNCH_REFUSED, "no_proxy_wildcard"))

    @unittest.skipUnless(HAS_POSIX_UDS, "requires POSIX AF_UNIX and os.geteuid")
    def test_real_posix_af_unix_streaming_turn(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="gv5-live-uds-"))
        os.chmod(tmp, 0o700)
        self.addCleanup(shutil.rmtree, tmp, True)
        uds_path = str(tmp / "llama.sock")
        srv = _MockStreamingServer(
            lambda conn, _r, _i, _s: _send_sse_ok(conn, ["uds-", "stream-", "ok"],
                                                  usage={"prompt_tokens": 16, "completion_tokens": 6}),
            uds_path=uds_path,
        )
        self.addCleanup(srv.close)
        res = rl.run_direct_turn(
            srv.endpoint, "local-llama", "hello over uds",
            config=rl.DirectLoopConfig(endpoint=srv.endpoint, local_engine="llama_server"),
        )
        self.assertEqual((res["status"], res["text"]), ("ok", "uds-stream-ok"), res)

    def test_concurrent_turns_and_dispatch_latency_p99(self) -> None:
        def fast_handler(conn, _req, _idx, _stop) -> None:
            _send_sse_ok(conn, ["ok"], usage={"prompt_tokens": 10, "completion_tokens": 2}, chunked=False)

        srv = _MockStreamingServer(fast_handler)
        self.addCleanup(srv.close)

        # Concurrent free-threaded safety check.
        def one_worker(idx: int) -> str:
            res = rl.run_direct_turn(
                srv.endpoint, "fast-local", f"w-{idx}",
                config=rl.DirectLoopConfig(endpoint=srv.endpoint, local_engine="vllm"),
            )
            self.assertEqual(res["status"], "ok")
            return res["text"]

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(one_worker, range(16)))
        self.assertEqual(results, ["ok"] * 16)

        # Warmup + 40-turn latency sample.
        session = rl.DirectLoopSession(
            endpoint=srv.endpoint, model="fast-local",
            config=rl.DirectLoopConfig(endpoint=srv.endpoint, local_engine="vllm"),
        )
        for _ in range(5):
            self.assertEqual(session.run_turn("warmup")["status"], "ok")
        samples_ms: list[float] = []
        for idx in range(40):
            t0 = time.perf_counter()
            res = session.run_turn(f"ping-{idx}", request_id=f"bench-{idx}")
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
            self.assertEqual(res["status"], "ok")
        samples_ms.sort()
        p99_ms = samples_ms[int(0.99 * (len(samples_ms) - 1))]
        # Generous non-flaky CI ceiling (local measurements stay well under 10 ms).
        self.assertLess(p99_ms, 100.0, f"p99_ms={p99_ms:.2f}")


if __name__ == "__main__":
    unittest.main()
