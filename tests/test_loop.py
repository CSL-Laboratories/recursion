"""GV-7 executable probe: multi-CLI fleet, direct loop, zero-custody egress, and p99_ms bound."""

from __future__ import annotations

import collections
import json
import math
import selectors
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

_CORE_ROOT = str(Path(__file__).resolve().parents[1] / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.child_env.egress_broker import (
    EgressBroker,
    EgressPolicy,
    EgressRefused,
    bearer_auth_provider,
    validate_egress,
)
from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import _fleet_compose, _fleet_launcher
from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes import compaction_guard as cg
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks
from recursion_core.routes import serving_profile as sp
from recursion_core.routes.engines import EngineTable, local_uds
from recursion_core.routes.engines import recursion_loop as rl


def _sse_frame(obj: dict) -> bytes:
    return ("data: " + json.dumps(obj, separators=(",", ":")) + "\n\n").encode("utf-8")


def _sse_response(chunks: list[str], *, usage: dict | None = None) -> bytes:
    frames = [
        _sse_frame({"choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}]})
        for piece in chunks
    ]
    frames.append(_sse_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": usage}))
    frames.append(b"data: [DONE]\n\n")
    body = b"".join(frames)
    head = (
        f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    return head + body


class _LoopbackSseServer:
    """Selector-driven loopback HTTP/1.1 SSE server supporting fresh and pre-dialed sockets."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self._stop = threading.Event()
        self.requests: list[dict] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self.endpoint = f"http://127.0.0.1:{self.port}/v1/chat/completions"
        self._sock.listen(128)
        self._sock.setblocking(False)
        self._thread = threading.Thread(target=self._serve, name="gv7-loop-sse", daemon=True)
        self._thread.start()

    @staticmethod
    def _parse_complete_request(buf: bytearray) -> dict | None:
        sep = buf.find(b"\r\n\r\n")
        if sep < 0:
            return None
        head = bytes(buf[:sep]).decode("latin-1")
        lines = head.split("\r\n")
        method, path = (lines[0].split(" ")[:2] if lines and " " in lines[0] else ("", ""))
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        cl = int(headers.get("content-length", "0") or "0")
        body_start = sep + 4
        if len(buf) - body_start < cl:
            return None
        raw_body = bytes(buf[body_start:body_start + cl])
        parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        return {"method": method, "path": path, "headers": headers, "body": parsed}

    def _serve(self) -> None:
        idx = 0
        sel = selectors.DefaultSelector()
        sel.register(self._sock, selectors.EVENT_READ, data="accept")
        bufs: dict[socket.socket, bytearray] = {}
        try:
            while not self._stop.is_set():
                try:
                    ready = sel.select(timeout=0.05)
                except OSError:
                    break
                for key, _mask in ready:
                    if key.data == "accept":
                        while True:
                            try:
                                conn, _ = self._sock.accept()
                            except BlockingIOError:
                                break
                            except OSError:
                                break
                            conn.setblocking(False)
                            try:
                                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                            except OSError:
                                pass
                            bufs[conn] = bytearray()
                            sel.register(conn, selectors.EVENT_READ, data="conn")
                    else:
                        conn = key.fileobj
                        try:
                            chunk = conn.recv(16384)
                        except BlockingIOError:
                            continue
                        except OSError:
                            chunk = b""
                        if not chunk:
                            sel.unregister(conn)
                            bufs.pop(conn, None)
                            conn.close()
                            continue
                        buf = bufs[conn]
                        buf.extend(chunk)
                        req = self._parse_complete_request(buf)
                        if req is None:
                            continue
                        self.requests.append(req)
                        sel.unregister(conn)
                        bufs.pop(conn, None)
                        conn.setblocking(True)
                        try:
                            self._handler(conn, req, idx)
                            idx += 1
                        except OSError:
                            pass
                        finally:
                            try:
                                conn.close()
                            except OSError:
                                pass
        finally:
            for conn in list(bufs):
                try:
                    sel.unregister(conn)
                except Exception:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass
            sel.close()

    def shutdown(self) -> None:
        self._stop.set()
        self._thread.join(2.0)
        try:
            self._sock.close()
        except OSError:
            pass


class _PreDialedLoopbackBroker(EgressBroker):
    """Broker pre-dialing real loopback TCP sockets via EgressBroker to isolate OS SYN jitter."""

    def __init__(self, endpoint: str, count: int) -> None:
        super().__init__()
        self._pool: collections.deque[socket.socket] = collections.deque()
        self.refill(endpoint, count)

    def refill(self, endpoint: str, count: int) -> None:
        while len(self._pool) < count:
            sock, _target = super().open_socket(endpoint, timeout_s=2.0)
            self._pool.append(sock)

    def open_socket(self, target: object, **kwargs):
        validated = self.validate(
            target,
            env=kwargs.get("env"),
            resolver=kwargs.get("resolver"),
            cancel_event=kwargs.get("cancel_event"),
            timeout_s=kwargs.get("timeout_s"),
        )
        if self._pool:
            return self._pool.popleft(), validated
        return super().open_socket(target, **kwargs)

    def drain(self) -> None:
        while self._pool:
            sock = self._pool.popleft()
            try:
                sock.close()
            except OSError:
                pass


def _route_req(endpoint: str, *, rid: str = "gv7-r1", model: str = "local-qwen", **extra) -> dict:
    return {
        "contract": c.CONTRACT_VERSION,
        "request_id": rid,
        "tenant": "gv7",
        "prompt": "verify direct loop",
        "deadline_s": 15.0,
        "route": {
            "engine": rl.ENGINE,
            "model": model,
            "connection": {"kind": "api_key", "id": "k-gv7", "credential_env": "OPENAI_API_KEY"},
            "endpoint": endpoint,
            **extra,
        },
    }


class MultiCliAndDirectLoopProbe(unittest.TestCase):
    def test_ten_engine_fleet_and_direct_loop_wiring(self) -> None:
        seeded = EngineTable()
        self.assertEqual(seeded.names(), ("claude_code", "codex"))
        self.assertEqual(len(driver_hooks.FLEET_ENGINES), 8)
        self.assertIn(rl.ENGINE, driver_hooks.FACTORIES)

        composed = control_hooks.compose()
        expected_fleet = ("claude_code", "codex", *driver_hooks.FLEET_ENGINES)
        self.assertEqual(composed.engines.names(), expected_fleet)
        self.assertEqual(len(composed.engines.names()), 10)

        direct_hooks = control_hooks.Hooks()
        driver_hooks.register(direct_hooks, include_direct_loop=True)
        self.assertEqual(len(direct_hooks.engines.names()), 11)
        self.assertIn(rl.ENGINE, direct_hooks.engines.names())

        ephemeral_key = "gv7-ephemeral-token-001"
        seen_auth: list[str] = []

        def _handler(conn: socket.socket, req: dict, _idx: int) -> None:
            seen_auth.append(req["headers"].get("authorization", ""))
            conn.sendall(
                _sse_response(
                    ["Hello ", "GV-7 ", "loop"],
                    usage={
                        "prompt_tokens": 100,
                        "completion_tokens": 10,
                        "prompt_tokens_details": {"cached_tokens": 75},
                    },
                )
            )

        srv = _LoopbackSseServer(_handler)
        self.addCleanup(srv.shutdown)

        launchers: dict[str, object] = {}
        base_factory = _fleet_compose.make_fleet_launcher(None, None, None, lambda *a: None, lambda *a: None)

        def _capture_launcher(engine: str):
            ln = base_factory(engine)
            launchers[engine] = ln
            return ln

        adapters = _fleet_compose.build_engine_adapters(
            direct_hooks,
            {rl.ENGINE: {"route": {"endpoint": srv.endpoint, "local_engine": "llama_server"}}},
            _capture_launcher,
            time.monotonic,
            lambda cid, env_name: ephemeral_key if (cid, env_name) == ("k-gv7", "OPENAI_API_KEY") else "",
            {},
        )
        self.assertIsInstance(launchers[rl.ENGINE], _fleet_launcher.InProcessLoopLauncher)
        self.assertIsInstance(adapters[rl.ENGINE], rl.RecursionLoopAdapter)

        svc = RouteService({rl.ENGINE: adapters[rl.ENGINE]}, ConnectionBreaker(time.monotonic), time.monotonic)
        res = svc.handle(_route_req(srv.endpoint, local_engine="llama_server"))
        self.assertEqual((res["status"], res["code"], res["text"]), ("ok", None, "Hello GV-7 loop"), res)
        self.assertEqual(seen_auth, [f"Bearer {ephemeral_key}"])
        self.assertNotIn(ephemeral_key, json.dumps(res))
        usage_ev = next(ev for ev in res["events"] if ev["kind"] == "usage")
        self.assertAlmostEqual(usage_ev["data"]["billed_reuse"], 0.75)

    def test_egress_broker_refuses_ssrf_and_plaintext_http_with_address_refused(self) -> None:
        for url, cause in (
            ("http://169.254.169.254/latest/meta-data", "plaintext_http_refused"),
            ("http://api.openai.com/v1/chat/completions", "plaintext_http_refused"),
            ("https://evil.example/v1/chat/completions", "https_host_not_allowlisted"),
        ):
            with self.subTest(url=url), self.assertRaises(EgressRefused) as ctx:
                validate_egress(url)
            self.assertEqual(ctx.exception.code, "address_refused")
            self.assertEqual(ctx.exception.cause, cause)

        permissive = EgressPolicy(allowed_https_hosts=frozenset({"metadata.google.internal", "169.254.169.254"}))
        for meta_url in ("https://metadata.google.internal/computeMetadata/v1", "https://169.254.169.254/latest"):
            with self.subTest(meta_url=meta_url), self.assertRaises(EgressRefused) as ctx:
                validate_egress(meta_url, policy=permissive)
            self.assertEqual(ctx.exception.code, "address_refused")
            self.assertEqual(ctx.exception.cause, "ssrf_metadata_refused")

        with self.assertRaises(EgressRefused) as rebind:
            validate_egress("https://api.openai.com/v1", resolver=lambda _h, _p: ("10.0.0.4",))
        self.assertEqual((rebind.exception.code, rebind.exception.cause), ("address_refused", "ssrf_private_ip_refused"))

        secret = "tok-zero-custody-98765"
        broker = EgressBroker()
        provider = bearer_auth_provider(lambda: secret)
        target = broker.validate("http://127.0.0.1:8080/v1/chat/completions")
        self.assertNotIn(secret, repr(broker))
        self.assertNotIn(secret, repr(target))
        self.assertEqual(provider(target), ("authorization", f"Bearer {secret}"))

    def test_local_uds_client_serving_profile_prompt_cache_and_compaction_guard(self) -> None:
        self.assertEqual(local_uds.resolve_local_profile("llama_server").serving_profile.profile_id, "llama_server_v1")
        self.assertEqual(local_uds.resolve_local_profile("vllm").serving_profile, sp.PROFILES["vllm_apc_v1"])
        self.assertEqual(local_uds.resolve_local_profile("sglang").serving_profile, sp.PROFILES["sglang_radix_v1"])

        def _handler(conn: socket.socket, _req: dict, idx: int) -> None:
            conn.sendall(
                _sse_response(
                    [f"turn-{idx}-", "x" * 120],
                    usage={"prompt_tokens": 110, "completion_tokens": 25},
                )
            )

        srv = _LoopbackSseServer(_handler)
        self.addCleanup(srv.shutdown)

        client = local_uds.LocalUdsClient()
        chunks = list(
            client.stream_chat_completion(
                srv.endpoint,
                {"model": "local-vllm", "messages": [{"role": "user", "content": "ping"}]},
                local_engine="vllm",
            )
        )
        text = "".join(ch.text for ch in chunks if ch.kind == "text_delta")
        self.assertTrue(text.startswith("turn-0-"), text)
        self.assertTrue(any(ch.kind == "usage" for ch in chunks))
        self.assertTrue(any(ch.kind == "done" for ch in chunks))

        ledger = cg.ConstraintLedger(b"g" * 32)
        pin = ledger.seal_and_add(
            source="system_l0",
            binding=cg.ConstraintBinding("egress", "allow", "loopback"),
            verbatim="Keep L0 safety pins intact across compaction",
        )
        wm = cg.CompactionWatermarks(
            low_water=40, soft_water=110, high_water=170, hard_water=240,
            cooldown_turns=0, min_gain_tokens=20, max_attempts=3,
        )
        cfg = rl.DirectLoopConfig(
            endpoint=srv.endpoint,
            local_engine="sglang",
            system_prompt="GV-7 direct loop compaction check.",
            watermarks=wm,
            constraint_ledger=ledger,
            keep_recent_history=1,
        )
        session = rl.DirectLoopSession(endpoint=srv.endpoint, model="qwen-local", config=cfg)
        compactions: list[dict] = []
        for turn_i in range(4):
            res = session.run_turn(
                f"step-{turn_i}-" + ("token " * 24),
                request_id=f"gv7-c-{turn_i}",
                inter_turn_gap_s=session.profile.cache_ttl_s + 30 if turn_i >= 2 else 0,
            )
            self.assertEqual(res["status"], "ok", res)
            compactions.extend(ev for ev in res["events"] if ev["kind"] == "compaction")
        self.assertTrue(compactions)
        self.assertLess(session.display_sync.live_tokens, session.display_sync.peak_tokens)
        self.assertIn(pin.pin_id, srv.requests[-1]["body"]["messages"][0]["content"])
        self.assertGreaterEqual(session.cache_ledger.report()["hits"], 1)

    def test_hyperopt_direct_loop_dispatch_p99_ms_bound(self) -> None:
        canned = _sse_response(["ok"], usage={"prompt_tokens": 16, "completion_tokens": 2})

        def _fast_handler(conn: socket.socket, _req: dict, _idx: int) -> None:
            conn.sendall(canned)

        srv = _LoopbackSseServer(_fast_handler)
        self.addCleanup(srv.shutdown)

        sessions_count = 5
        turns_per_session = 20
        warmup_per_session = 2
        sample_count = sessions_count * turns_per_session
        rounds = 1
        batch_sockets = warmup_per_session + turns_per_session
        broker = _PreDialedLoopbackBroker(srv.endpoint, batch_sockets)
        self.addCleanup(broker.drain)
        client = local_uds.LocalUdsClient(broker=broker)

        samples_ms: list[float] = []
        total_hits = 0
        for sess_i in range(sessions_count):
            broker.refill(srv.endpoint, batch_sockets)
            session = rl.DirectLoopSession(
                endpoint=srv.endpoint,
                model="local-vllm",
                config=rl.DirectLoopConfig(
                    endpoint=srv.endpoint,
                    local_engine="vllm",
                    system_prompt="GV-7 hyperopt benchmark.",
                ),
                client=client,
            )
            for warm_i in range(warmup_per_session):
                warm = session.run_turn(f"warm-{sess_i}-{warm_i}", request_id=f"warm-{sess_i}-{warm_i}")
                self.assertEqual(warm["status"], "ok")

            for idx in range(turns_per_session):
                t0 = time.perf_counter()
                res = session.run_turn(f"ping-{sess_i}-{idx}", request_id=f"p99-{sess_i}-{idx}")
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.assertEqual(res["status"], "ok")
                self.assertEqual(res["text"], "ok")
                samples_ms.append(elapsed_ms)
            total_hits += session.cache_ledger.report()["hits"]

        self.assertGreaterEqual(total_hits, sample_count)
        samples_ms.sort()
        p99_ms = samples_ms[max(0, min(len(samples_ms) - 1, math.ceil(0.99 * len(samples_ms)) - 1))]
        p95_ms = samples_ms[max(0, min(len(samples_ms) - 1, math.ceil(0.95 * len(samples_ms)) - 1))]
        median_ms = samples_ms[len(samples_ms) // 2]
        limit_ms = 10.0
        metrics = {
            "probe": "multi_cli_and_direct_loop",
            "metric": "p99_ms",
            "value": round(p99_ms, 3),
            "p95_ms": round(p95_ms, 3),
            "median_ms": round(median_ms, 3),
            "limit": limit_ms,
            "unit": "ms",
            "samples": sample_count,
            "warmups": sessions_count * warmup_per_session,
            "rounds": rounds,
            "passed": p99_ms <= limit_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertLessEqual(p99_ms, limit_ms, f"p99_ms={p99_ms:.3f}ms exceeded {limit_ms}ms")


if __name__ == "__main__":
    unittest.main()
