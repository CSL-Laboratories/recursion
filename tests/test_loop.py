"""Stage-2 executable probe: live multi-CLI fleet, direct loop, zero-custody egress, and p99_ms bound."""

from __future__ import annotations

import json
import math
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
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
from recursion_core.daemon import launcher as daemon_launcher
from recursion_core.daemon.control_adapter import RouteStarter
from recursion_core.daemon.crossos_runtime import compose_local_runtime, spawn_isolated_process
from recursion_core.events import db as events_db
from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes import compaction_guard as cg
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks
from recursion_core.routes import serving_profile as sp
from recursion_core.routes._mcp_inject import MCP_MODULE
from recursion_core.routes.engines import EngineTable, local_uds
from recursion_core.routes.engines import recursion_loop as rl
from recursion_core.routes.launch import ReadTimeout


def setUpModule() -> None:
    if events_db.sqlite_wal_refusal() is not None:
        from recursion_core.events.tests import sqlite_wal_stub

        sqlite_wal_stub.setUpModule()


def _sse_frame(obj: dict) -> bytes:
    return ("data: " + json.dumps(obj, separators=(",", ":")) + "\n\n").encode("utf-8")


def _sse_response(chunks: list[str], *, usage: dict | None = None, keep_alive: bool = True) -> bytes:
    frames = [
        _sse_frame({"choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}]})
        for piece in chunks
    ]
    frames.append(_sse_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": usage}))
    frames.append(b"data: [DONE]\n\n")
    body = b"".join(frames)
    conn_hdr = "keep-alive" if keep_alive else "close"
    head = (
        f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
        f"Content-Length: {len(body)}\r\nConnection: {conn_hdr}\r\n\r\n"
    ).encode("ascii")
    return head + body


class _KeepAliveSseServer:
    """Real loopback HTTP/1.1 keep-alive SSE server tracking TCP accepts and requests."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.accepts = 0
        self.requests: list[dict] = []
        self._conns: list[socket.socket] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self.endpoint = f"http://127.0.0.1:{self.port}/v1/chat/completions"
        self._sock.listen(64)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._accept_loop, name="gv10b-loop-sse", daemon=True)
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
                headers = {
                    k.strip().lower(): v.strip()
                    for line in lines[1:]
                    if ":" in line
                    for k, v in (line.split(":", 1),)
                }
                cl = int(headers.get("content-length", "0") or "0")
                end = sep + 4 + cl
                while len(buf) < end:
                    chunk = conn.recv(16384)
                    if not chunk:
                        return
                    buf.extend(chunk)
                raw_body = bytes(buf[sep + 4:end])
                del buf[:end]
                req = {
                    "method": method,
                    "path": path,
                    "headers": headers,
                    "body": json.loads(raw_body.decode("utf-8")) if raw_body else {},
                }
                with self._lock:
                    idx = len(self.requests)
                    self.requests.append(req)
                keep = self._handler(conn, req, idx)
                if keep is False or "close" in headers.get("connection", "").lower():
                    return
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def shutdown(self) -> None:
        self._stop.set()
        with self._lock:
            conns, self._conns = list(self._conns), []
        for conn in conns:
            for fn in (lambda c=conn: c.shutdown(socket.SHUT_RDWR), conn.close):
                try:
                    fn()
                except OSError:
                    pass
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(2.0)


def _route_req(endpoint: str, *, rid: str = "gv10b-r1", model: str = "local-qwen", **extra) -> dict:
    return {
        "contract": c.CONTRACT_VERSION,
        "request_id": rid,
        "tenant": "gv10b",
        "prompt": "verify direct loop",
        "deadline_s": 15.0,
        "route": {
            "engine": rl.ENGINE,
            "model": model,
            "connection": {"kind": "api_key", "id": "k-gv10b", "credential_env": "OPENAI_API_KEY"},
            "endpoint": endpoint,
            **extra,
        },
    }


_CLI_PROTOCOL_SHIM = """
import json, os, sys

argv = sys.argv[1:]
binary = argv[0] if argv else ""
leaf = binary.rsplit("/", 1)[-1].rsplit("\\\\", 1)[-1]

if leaf == "claude":
    cfg_idx = argv.index("--mcp-config")
    cfg_path = argv[cfg_idx + 1]
    with open(cfg_path, encoding="ascii") as fh:
        mcp_cfg = json.loads(fh.read())
    rec = mcp_cfg["mcpServers"]["recursion"]
    user_line = sys.stdin.readline()
    user_msg = json.loads(user_line) if user_line else {}
    blocks = ((user_msg.get("message") or {}).get("content") or [])
    prompt = blocks[0].get("text", "") if blocks else ""
    payload = {
        "engine": "claude_code",
        "pid": os.getpid(),
        "prompt": prompt,
        "mcp_config_path": cfg_path,
        "mcp_command": rec["command"],
        "mcp_args": rec["args"],
        "mcp_env_socket": os.environ.get("RECURSION_CONTROL_SOCKET", ""),
        "mcp_env_ext": os.environ.get("RECURSION_MCP_EXTENSIONS", ""),
        "endpoint_exists": os.path.exists(rec["args"][-1]),
    }
    sys.stdout.write(json.dumps({
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "result": json.dumps(payload, sort_keys=True),
        "usage": {"input_tokens": 12, "output_tokens": 6},
    }) + "\\n")
    sys.stdout.flush()
    raise SystemExit(0)

if leaf == "codex":
    overrides = [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == "-c"]
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        method = msg.get("method")
        mid = msg.get("id")
        if method == "initialize":
            sys.stdout.write(json.dumps({"id": mid, "result": {"userAgent": "codex-shim"}}) + "\\n")
        elif method == "account/rateLimits/read":
            sys.stdout.write(json.dumps({
                "id": mid,
                "result": {"rateLimits": {"limitId": "codex", "primary": {"usedPercent": 1}}},
            }) + "\\n")
        elif method == "thread/start":
            sys.stdout.write(json.dumps({"id": mid, "result": {"thread": {"id": "thr-live-1"}}}) + "\\n")
        elif method == "turn/start":
            inp = (msg.get("params") or {}).get("input") or []
            prompt = inp[0].get("text", "") if inp else ""
            sys.stdout.write(json.dumps({"id": mid, "result": {"turn": {"id": "turn-live-1"}}}) + "\\n")
            payload = {
                "engine": "codex",
                "pid": os.getpid(),
                "prompt": prompt,
                "mcp_overrides": overrides,
                "mcp_env_socket": os.environ.get("RECURSION_CONTROL_SOCKET", ""),
                "mcp_env_ext": os.environ.get("RECURSION_MCP_EXTENSIONS", ""),
                "endpoint_exists": os.path.exists(os.environ.get("RECURSION_CONTROL_SOCKET", "")),
            }
            sys.stdout.write(json.dumps({
                "method": "item/completed",
                "params": {"item": {"type": "agentMessage", "text": json.dumps(payload, sort_keys=True)}},
            }) + "\\n")
            sys.stdout.write(json.dumps({
                "method": "turn/completed",
                "params": {"turn": {"id": "turn-live-1", "status": "completed"}},
            }) + "\\n")
            sys.stdout.flush()
            break
        sys.stdout.flush()
    raise SystemExit(0)

raise SystemExit(2)
"""


class _LiveSubprocessEngineProcess:
    """Real OS child subprocess implementing ``routes.launch.EngineProcess``."""

    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self._proc = proc
        self.fenced: list[str] = []
        self._stop_returned = False
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._reader = threading.Thread(target=self._pump_stdout, name="gv10b-cli-stdout", daemon=True)
        self._reader.start()

    def _pump_stdout(self) -> None:
        try:
            assert self._proc.stdout is not None
            for line in self._proc.stdout:
                self._lines.put(line.rstrip("\r\n"))
        except OSError:
            pass
        finally:
            self._lines.put(None)

    def send(self, line: str) -> None:
        assert self._proc.stdin is not None
        self._proc.stdin.write(line + "\n")
        self._proc.stdin.flush()

    def close_stdin(self) -> None:
        if self._proc.stdin is not None and not self._proc.stdin.closed:
            try:
                self._proc.stdin.close()
            except OSError:
                pass

    def read_line(self, timeout_s: float) -> str | None:
        try:
            return self._lines.get(timeout=max(0.01, float(timeout_s)))
        except queue.Empty:
            raise ReadTimeout("child stdout timed out") from None

    def fence(self, reason: str) -> None:
        self.fenced.append(reason)
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5.0)

    def close(self) -> None:
        self.close_stdin()
        if self._proc.poll() is None:
            try:
                self._proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.fence("close")
        for stream in (self._proc.stdout, self._proc.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
        self._reader.join(timeout=2.0)


class _LiveSubprocessFleetLauncher:
    """Launcher spawning real isolated OS child processes inside ``RouteStarter`` ``RunContext``."""

    def __init__(self, engine: str, shim_path: Path, state_dir: Path) -> None:
        self.engine = engine
        self._shim_path = shim_path
        self._state_dir = state_dir
        self._lock = threading.Lock()
        self.procs: dict[str, subprocess.Popen[str]] = {}
        self._isolated: dict[str, object] = {}

    def __call__(self, argv: list[str], *, env: dict[str, str], shell: bool = False) -> _LiveSubprocessEngineProcess:
        assert shell is False
        child_env = dict(env)
        for win_key in ("SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP"):
            if win_key in os.environ and win_key not in child_env:
                child_env[win_key] = os.environ[win_key]
        ctx = getattr(daemon_launcher._current, "ctx", None)
        if ctx is not None:
            (self._state_dir / "runs" / ctx.run_id).mkdir(parents=True, exist_ok=True)
        iso = spawn_isolated_process(
            [sys.executable, "-X", "utf8", "-B", str(self._shim_path), *argv],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=child_env,
        )
        proc = iso.process
        handle = _LiveSubprocessEngineProcess(proc)
        if ctx is not None:
            with self._lock:
                self.procs[ctx.run_id] = proc
                self._isolated[ctx.run_id] = iso
            ctx.launched(f"/local/recursion-run-{ctx.run_id}.service", handle)
        return handle

    def pop_isolated(self, run_id: str):
        with self._lock:
            return self._isolated.pop(run_id, None)

    def cleanup(self) -> None:
        with self._lock:
            procs = list(self.procs.values())
            leftover_iso = list(self._isolated.values())
            self._isolated.clear()
        for iso in leftover_iso:
            iso.terminate_and_close()
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3.0)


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

        ephemeral_key = "gv10b-ephemeral-token-001"
        seen_auth: list[str] = []

        def _handler(conn: socket.socket, req: dict, _idx: int) -> bool:
            seen_auth.append(req["headers"].get("authorization", ""))
            conn.sendall(
                _sse_response(
                    ["Hello ", "GV-10b ", "loop"],
                    usage={
                        "prompt_tokens": 100,
                        "completion_tokens": 10,
                        "prompt_tokens_details": {"cached_tokens": 75},
                    },
                )
            )
            return True

        srv = _KeepAliveSseServer(_handler)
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
            lambda cid, env_name: ephemeral_key if (cid, env_name) == ("k-gv10b", "OPENAI_API_KEY") else "",
            {},
        )
        self.assertIsInstance(launchers[rl.ENGINE], _fleet_launcher.InProcessLoopLauncher)
        self.assertIsInstance(adapters[rl.ENGINE], rl.RecursionLoopAdapter)

        svc = RouteService({rl.ENGINE: adapters[rl.ENGINE]}, ConnectionBreaker(time.monotonic), time.monotonic)
        res = svc.handle(_route_req(srv.endpoint, local_engine="llama_server"))
        self.assertEqual((res["status"], res["code"], res["text"]), ("ok", None, "Hello GV-10b loop"), res)
        self.assertEqual(seen_auth, [f"Bearer {ephemeral_key}"])
        self.assertNotIn(ephemeral_key, json.dumps(res))
        usage_ev = next(ev for ev in res["events"] if ev["kind"] == "usage")
        self.assertAlmostEqual(usage_ev["data"]["billed_reuse"], 0.75)

    def test_live_multi_cli_subprocesses_via_route_starter_with_mcp_injection(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv10b-multicli-")
        self.addCleanup(shutil.rmtree, tmp, True)
        state_dir = Path(tmp) / "state"
        runtime_dir = Path(tmp) / "runtime"
        mcp_cfg_dir = Path(tmp) / "mcp_cfg"
        mcp_cfg_dir.mkdir(parents=True)
        shim_path = Path(tmp) / "cli_shim.py"
        shim_path.write_text(_CLI_PROTOCOL_SHIM, encoding="ascii", newline="\n")

        starter_holder: list[RouteStarter | None] = [None]
        launchers: dict[str, _LiveSubprocessFleetLauncher] = {}

        def _dispatch_route(params: dict) -> dict:
            starter = starter_holder[0]
            assert starter is not None
            res = starter(params)
            iso = launchers[str(params["engine"])].pop_isolated(str(params["run_id"]))
            assert iso is not None
            return {**res, "isolated": iso}

        live_routes = {
            "claude_code": {"starter": _dispatch_route},
            "codex": {"starter": _dispatch_route},
        }
        with compose_local_runtime(state_dir, runtime_dir, routes=live_routes) as rt:
            live_endpoint = rt.endpoint_path
            hooks = control_hooks.compose()

            def _launcher_factory(engine: str):
                ln = _LiveSubprocessFleetLauncher(engine, shim_path, rt.state_dir)
                launchers[engine] = ln
                self.addCleanup(ln.cleanup)
                return ln

            routes_cfg = {
                "claude_code": {
                    "deadline_s": 30.0,
                    "binary": "claude",
                    "route": {
                        "engine": "claude_code",
                        "model": "claude-sonnet-4-6",
                        "connection": {"kind": "api_key", "id": "k-cc", "credential_env": "ANTHROPIC_API_KEY"},
                        "inject_mcp": True,
                        "mcp_config_dir": str(mcp_cfg_dir),
                    },
                },
                "codex": {
                    "deadline_s": 30.0,
                    "binary": "codex",
                    "route": {
                        "engine": "codex",
                        "model": "gpt-5",
                        "connection": {"kind": "api_key", "id": "k-cx", "credential_env": "OPENAI_API_KEY"},
                        "inject_mcp": True,
                        "mcp_config_dir": str(mcp_cfg_dir),
                    },
                },
            }

            def _creds(cid: str, env_name: str) -> str:
                if (cid, env_name) == ("k-cc", "ANTHROPIC_API_KEY"):
                    return "sk-ant-gv10b-ephemeral"
                if (cid, env_name) == ("k-cx", "OPENAI_API_KEY"):
                    return "sk-oai-gv10b-ephemeral"
                return ""

            adapters = _fleet_compose.build_engine_adapters(
                hooks,
                routes_cfg,
                _launcher_factory,
                time.monotonic,
                _creds,
                {"PATH": os.environ.get("PATH", "")},
            )
            svc = RouteService(
                {"claude_code": adapters["claude_code"], "codex": adapters["codex"]},
                ConnectionBreaker(time.monotonic),
                time.monotonic,
            )

            starter = RouteStarter(
                svc,
                routes_cfg,
                rt._daemon,
                rt.state_dir,
                start_timeout_s=15.0,
                exit_grace_s=2.0,
                engine_mcp_socket=live_endpoint,
            )
            starter_holder[0] = starter

            finished: dict[str, dict] = {}
            events: dict[str, threading.Event] = {}
            ev_lock = threading.Lock()

            def _on_result(run_id: str, result: dict) -> None:
                with ev_lock:
                    finished[run_id] = result
                    events.setdefault(run_id, threading.Event()).set()

            starter.add_result_observer(_on_result)
            self.addCleanup(starter.remove_result_observer, _on_result)

            with rt.checked_api() as api:
                cc_start = api.call(
                    "run.start", {"tenant": "gv10b", "engine": "claude_code", "prompt": "verify claude cli"},
                )
                cx_start = api.call(
                    "run.start", {"tenant": "gv10b", "engine": "codex", "prompt": "verify codex cli"},
                )
                self.assertEqual(cc_start["code"], "started", cc_start)
                self.assertEqual(cx_start["code"], "started", cx_start)
                cc_run_id = cc_start["run"]["run_id"]
                cx_run_id = cx_start["run"]["run_id"]

                for rid in (cc_run_id, cx_run_id):
                    with ev_lock:
                        evt = events.setdefault(rid, threading.Event())
                    self.assertTrue(evt.wait(timeout=15.0), f"timed out waiting for {rid}")
                    deadline = time.monotonic() + 5.0
                    while starter.active(rid) and time.monotonic() < deadline:
                        time.sleep(0.02)

                self.assertEqual(rt.server.accepted, 1)

            cc_disk = json.loads((rt.state_dir / "runs" / cc_run_id / "result.json").read_text(encoding="utf-8"))
            cx_disk = json.loads((rt.state_dir / "runs" / cx_run_id / "result.json").read_text(encoding="utf-8"))
            self.assertEqual((cc_disk["status"], cc_disk["code"]), ("ok", None), cc_disk)
            self.assertEqual((cx_disk["status"], cx_disk["code"]), ("ok", None), cx_disk)

            cc_info = json.loads(cc_disk["text"])
            cx_info = json.loads(cx_disk["text"])
            self.assertEqual(cc_info["engine"], "claude_code")
            self.assertEqual(cx_info["engine"], "codex")
            self.assertNotEqual(cc_info["pid"], os.getpid())
            self.assertNotEqual(cx_info["pid"], os.getpid())
            self.assertNotEqual(cc_info["pid"], cx_info["pid"])
            self.assertEqual(cc_info["prompt"], "verify claude cli")
            self.assertEqual(cx_info["prompt"], "verify codex cli")

            # Verify real MCP injection carried the live daemon endpoint into BOTH child OS processes.
            self.assertEqual(cc_info["mcp_args"], ["-m", MCP_MODULE, "--socket", live_endpoint])
            self.assertEqual(cc_info["mcp_env_socket"], live_endpoint)
            self.assertEqual(cc_info["mcp_env_ext"], "1")
            self.assertTrue(cc_info["endpoint_exists"])
            self.assertFalse(os.path.exists(cc_info["mcp_config_path"]))

            self.assertTrue(any("mcp_servers.recursion.command=" in ov for ov in cx_info["mcp_overrides"]))
            self.assertTrue(any(live_endpoint in ov or live_endpoint.replace("\\", "\\\\") in ov for ov in cx_info["mcp_overrides"]))
            self.assertEqual(cx_info["mcp_env_socket"], live_endpoint)
            self.assertEqual(cx_info["mcp_env_ext"], "1")
            self.assertTrue(cx_info["endpoint_exists"])
            self.assertEqual(os.listdir(mcp_cfg_dir), [])
            self.assertNotIn("sk-ant-gv10b-ephemeral", json.dumps(cc_disk))
            self.assertNotIn("sk-oai-gv10b-ephemeral", json.dumps(cx_disk))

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
        with EgressBroker() as broker:
            provider = bearer_auth_provider(lambda: secret)
            target = broker.validate("http://127.0.0.1:8080/v1/chat/completions")
            self.assertNotIn(secret, repr(broker))
            self.assertNotIn(secret, repr(target))
            self.assertEqual(provider(target), ("authorization", f"Bearer {secret}"))

    def test_local_uds_client_serving_profile_prompt_cache_and_compaction_guard(self) -> None:
        self.assertEqual(local_uds.resolve_local_profile("llama_server").serving_profile.profile_id, "llama_server_v1")
        self.assertEqual(local_uds.resolve_local_profile("vllm").serving_profile, sp.PROFILES["vllm_apc_v1"])
        self.assertEqual(local_uds.resolve_local_profile("sglang").serving_profile, sp.PROFILES["sglang_radix_v1"])

        def _handler(conn: socket.socket, _req: dict, idx: int) -> bool:
            conn.sendall(
                _sse_response(
                    [f"turn-{idx}-", "x" * 120],
                    usage={"prompt_tokens": 110, "completion_tokens": 25},
                )
            )
            return True

        srv = _KeepAliveSseServer(_handler)
        self.addCleanup(srv.shutdown)

        with local_uds.LocalUdsClient() as client:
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
            system_prompt="GV-10b direct loop compaction check.",
            watermarks=wm,
            constraint_ledger=ledger,
            keep_recent_history=1,
        )
        with local_uds.LocalUdsClient() as comp_client:
            session = rl.DirectLoopSession(endpoint=srv.endpoint, model="qwen-local", config=cfg, client=comp_client)
            compactions: list[dict] = []
            for turn_i in range(4):
                res = session.run_turn(
                    f"step-{turn_i}-" + ("token " * 24),
                    request_id=f"gv10b-c-{turn_i}",
                    inter_turn_gap_s=session.profile.cache_ttl_s + 30 if turn_i >= 2 else 0,
                )
                self.assertEqual(res["status"], "ok", res)
                compactions.extend(ev for ev in res["events"] if ev["kind"] == "compaction")
            self.assertTrue(compactions)
            self.assertLess(session.display_sync.live_tokens, session.display_sync.peak_tokens)
            self.assertIn(pin.pin_id, srv.requests[-1]["body"]["messages"][0]["content"])
            self.assertGreaterEqual(session.cache_ledger.report()["hits"], 1)

    def test_hyperopt_direct_loop_dispatch_p99_ms_bound(self) -> None:
        canned = _sse_response(["ok"], usage={"prompt_tokens": 16, "completion_tokens": 2}, keep_alive=True)

        def _fast_handler(conn: socket.socket, _req: dict, _idx: int) -> bool:
            conn.sendall(canned)
            return True

        srv = _KeepAliveSseServer(_fast_handler)
        self.addCleanup(srv.shutdown)

        sessions_count = 5
        turns_per_session = 20
        warmup_per_session = 2
        sample_count = sessions_count * turns_per_session
        warmups = sessions_count * warmup_per_session
        rounds = 1

        # 100% REAL production EgressBroker + EgressConnectionPool + LocalUdsClient (zero pre-dialing!).
        with EgressBroker() as broker:
            client = local_uds.LocalUdsClient(broker=broker)
            samples_ms: list[float] = []
            total_hits = 0
            for sess_i in range(sessions_count):
                session = rl.DirectLoopSession(
                    endpoint=srv.endpoint,
                    model="local-vllm",
                    config=rl.DirectLoopConfig(
                        endpoint=srv.endpoint,
                        local_engine="vllm",
                        system_prompt="GV-10b production keep-alive direct loop benchmark.",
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

            pool_stats = broker.pool.stats()
        self.assertEqual(broker.pool.idle_count(), 0)
        self.assertGreaterEqual(total_hits, sample_count)
        self.assertEqual(srv.accepts, 1, f"expected 1 keep-alive TCP accept across 110 turns, saw {srv.accepts}")
        self.assertGreaterEqual(pool_stats["hits"], 95, pool_stats)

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
            "warmups": warmups,
            "rounds": rounds,
            "pool_hits": pool_stats["hits"],
            "server_accepts": srv.accepts,
            "real_egress_broker": True,
            "passed": p99_ms <= limit_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertLessEqual(p99_ms, limit_ms, f"p99_ms={p99_ms:.3f}ms exceeded {limit_ms}ms")


if __name__ == "__main__":
    unittest.main()
