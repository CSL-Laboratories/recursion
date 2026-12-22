"""Stage-2 executable probe: live multi-CLI routes.toml, direct loop, zero-custody egress, and p99_ms bound."""

from __future__ import annotations

import json
import math
import os
import shutil
import socket
import sqlite3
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
    EgressBroker, EgressPolicy, EgressRefused, bearer_auth_provider, validate_egress,
)
from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import _fleet_compose, _fleet_launcher
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.events.db import EventStore
from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes import compaction_guard as cg
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks
from recursion_core.routes import serving_profile as sp
from recursion_core.routes._mcp_inject import MCP_MODULE
from recursion_core.routes.engines import EngineTable, local_uds
from recursion_core.routes.engines import recursion_loop as rl

_DROP_ENV_PREFIXES = ("RECURSION_LOOP_", "RECURSION_MCP_")
_DROP_ENV_EXACT = frozenset({"RECURSION_CONTROL_SOCKET", "RECURSION_LOCAL_ENDPOINT", "GROK_HOME"})


def _sqlite_runtime_meta() -> tuple[str, bool]:
    native = ".".join(str(part) for part in sqlite3.sqlite_version_info)
    stub_mod = sys.modules.get("recursion_core.events.tests.sqlite_wal_stub")
    if stub_mod is not None and isinstance(getattr(stub_mod, "FOUND", None), str):
        native = stub_mod.FOUND
    return native, sqlite3.sqlite_version != native


def setUpModule() -> None:
    if os.environ.get("RECURSION_ALLOW_SQLITE_WAL_STUB") == "1" and events_db.sqlite_wal_refusal() is not None:
        from recursion_core.events.tests import sqlite_wal_stub
        sqlite_wal_stub.setUpModule()


def _short_tempdir(prefix: str) -> str:
    return tempfile.mkdtemp(prefix=prefix, dir="/tmp" if sys.platform == "darwin" else None)


def _rmtree_strict(path: str) -> None:
    if not os.path.exists(path):
        return
    deadline = time.monotonic() + 3.0
    while True:
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _wait_runs_settled(rt, *run_ids: str, timeout_s: float = 8.0) -> None:
    rids = [r for r in run_ids if r]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline and any(rt.control.starter.active(r) for r in rids):
        time.sleep(0.02)
    still_active = [r for r in rids if rt.control.starter.active(r)]
    if still_active:
        raise AssertionError(f"runs did not settle within {timeout_s}s: {still_active}")


def _owner_only_write(path: Path, text: str) -> None:
    if os.name == "nt":
        from recursion_core.daemon._local_endpoint import win32_write_endpoint
        win32_write_endpoint(str(path.parent), path.name, text.encode("utf-8"))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_bytes(text.encode("utf-8"))
    os.chmod(path, 0o600)


def _clean_env(**extra: str) -> dict[str, str]:
    if os.name == "nt":
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(_DROP_ENV_PREFIXES) and k.upper() not in _DROP_ENV_EXACT
        }
    else:
        env = {"PATH": "/usr/bin:/bin"}
    env.update(extra)
    return env


def _make_cli_wrapper(folder: Path, stem: str, worker_code: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    worker = folder / f"{stem}_worker.py"
    worker.write_bytes(worker_code.encode("ascii"))
    if os.name == "nt":
        wrapper = folder / f"{stem}.cmd"
        wrapper.write_bytes(
            f'@"{sys.executable}" -X utf8 -B "{worker}" %*\r\n@exit /b %ERRORLEVEL%\r\n'.encode("ascii")
        )
        return wrapper
    wrapper = folder / stem
    wrapper.write_bytes(f'#!/bin/sh\nexec "{sys.executable}" -X utf8 -B "{worker}" "$@"\n'.encode("ascii"))
    os.chmod(wrapper, 0o700)
    return wrapper


def _wait_result_file(state_dir: Path, run_id: str, timeout_s: float = 15.0) -> dict:
    target = state_dir / "runs" / run_id / "result.json"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if target.is_file():
            try:
                return json.loads(target.read_text(encoding="utf-8"))
            except ValueError:
                pass
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {target}")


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
        self._thread = threading.Thread(target=self._accept_loop, name="gv11b-loop-sse", daemon=True)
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


def _route_req(endpoint: str, *, rid: str = "gv11b-r1", model: str = "local-qwen", **extra) -> dict:
    return {
        "contract": c.CONTRACT_VERSION,
        "request_id": rid,
        "tenant": "gv11b",
        "prompt": "verify direct loop",
        "deadline_s": 15.0,
        "route": {
            "engine": rl.ENGINE,
            "model": model,
            "connection": {"kind": "api_key", "id": "k-gv11b", "credential_env": "OPENAI_API_KEY"},
            "endpoint": endpoint,
            **extra,
        },
    }


_CODEX_WORKER_CODE = (
    "import json, os, sys\n"
    "argv = sys.argv[1:]\n"
    "overrides = [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == '-c']\n"
    "for raw in sys.stdin:\n"
    "    raw = raw.strip()\n"
    "    if not raw:\n"
    "        continue\n"
    "    msg = json.loads(raw)\n"
    "    method, mid = msg.get('method'), msg.get('id')\n"
    "    if method == 'initialize':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'userAgent': 'codex-live'}}) + '\\n')\n"
    "    elif method == 'account/rateLimits/read':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'rateLimits': {'limitId': 'codex', 'primary': {'usedPercent': 1}}}}) + '\\n')\n"
    "    elif method == 'thread/start':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'thread': {'id': 'thr-live-1'}}}) + '\\n')\n"
    "    elif method == 'turn/start':\n"
    "        inp = (msg.get('params') or {}).get('input') or []\n"
    "        prompt = inp[0].get('text', '') if inp else ''\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'turn': {'id': 'turn-live-1'}}}) + '\\n')\n"
    "        sock = os.environ.get('RECURSION_CONTROL_SOCKET', '')\n"
    "        payload = {\n"
    "            'engine': 'codex',\n"
    "            'pid': os.getpid(),\n"
    "            'prompt': prompt,\n"
    "            'has_api_key': bool(os.environ.get('CODEX_API_KEY')),\n"
    "            'mcp_overrides': overrides,\n"
    "            'mcp_env_socket': sock,\n"
    "            'mcp_env_ext': os.environ.get('RECURSION_MCP_EXTENSIONS', ''),\n"
    "            'endpoint_exists': bool(sock) and os.path.exists(sock),\n"
    "        }\n"
    "        sys.stdout.write(json.dumps({'method': 'item/completed', 'params': {'item': {'type': 'agentMessage', 'text': json.dumps(payload, sort_keys=True)}}}) + '\\n')\n"
    "        sys.stdout.write(json.dumps({'method': 'turn/completed', 'params': {'turn': {'id': 'turn-live-1', 'status': 'completed'}}}) + '\\n')\n"
    "        sys.stdout.flush()\n"
    "        break\n"
    "    sys.stdout.flush()\n"
)

_GROK_WORKER_CODE = (
    "import json, os, pathlib, sys, tomllib\n"
    "raw = sys.stdin.readline().strip()\n"
    "msg = json.loads(raw) if raw else {}\n"
    "grok_home = os.environ.get('GROK_HOME', '')\n"
    "cfg_path = pathlib.Path(grok_home) / 'config.toml'\n"
    "cfg = tomllib.loads(cfg_path.read_text(encoding='utf-8'))\n"
    "rec = cfg['mcp_servers']['recursion']\n"
    "sock = os.environ.get('RECURSION_CONTROL_SOCKET', '')\n"
    "payload = {\n"
    "    'engine': 'grok',\n"
    "    'pid': os.getpid(),\n"
    "    'prompt': msg.get('prompt', ''),\n"
    "    'has_api_key': bool(os.environ.get('XAI_API_KEY')),\n"
    "    'mcp_config_path': str(cfg_path),\n"
    "    'mcp_command': rec['command'],\n"
    "    'mcp_args': rec['args'],\n"
    "    'mcp_env_socket': sock,\n"
    "    'mcp_env_ext': os.environ.get('RECURSION_MCP_EXTENSIONS', ''),\n"
    "    'endpoint_exists': bool(sock) and os.path.exists(rec['args'][-1]),\n"
    "}\n"
    "sys.stdout.write(json.dumps({\n"
    "    'type': 'result', 'status': 'ok',\n"
    "    'text': json.dumps(payload, sort_keys=True),\n"
    "    'usage': {'input_tokens': 12, 'output_tokens': 6},\n"
    "}) + '\\n')\n"
    "sys.stdout.flush()\n"
)


class MultiCliAndDirectLoopProbe(unittest.TestCase):
    def setUp(self) -> None:
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest(
                f"host sqlite {sqlite3.sqlite_version} triggers intentional store_sqlite_wal_bug refusal "
                "(set RECURSION_ALLOW_SQLITE_WAL_STUB=1 to override)"
            )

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
        ephemeral_key = "gv11b-ephemeral-token-001"
        seen_auth: list[str] = []

        def _handler(conn: socket.socket, req: dict, _idx: int) -> bool:
            seen_auth.append(req["headers"].get("authorization", ""))
            conn.sendall(_sse_response(
                ["Hello ", "GV-11b ", "loop"],
                usage={"prompt_tokens": 100, "completion_tokens": 10, "prompt_tokens_details": {"cached_tokens": 75}},
            ))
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
            lambda cid, env_name: ephemeral_key if (cid, env_name) == ("k-gv11b", "OPENAI_API_KEY") else "",
            {},
        )
        self.assertIsInstance(launchers[rl.ENGINE], _fleet_launcher.InProcessLoopLauncher)
        self.assertIsInstance(adapters[rl.ENGINE], rl.RecursionLoopAdapter)
        svc = RouteService({rl.ENGINE: adapters[rl.ENGINE]}, ConnectionBreaker(time.monotonic), time.monotonic)
        res = svc.handle(_route_req(srv.endpoint, local_engine="llama_server"))
        self.assertEqual((res["status"], res["code"], res["text"]), ("ok", None, "Hello GV-11b loop"), res)
        self.assertEqual(seen_auth, [f"Bearer {ephemeral_key}"])
        self.assertNotIn(ephemeral_key, json.dumps(res))
        usage_ev = next(ev for ev in res["events"] if ev["kind"] == "usage")
        self.assertAlmostEqual(usage_ev["data"]["billed_reuse"], 0.75)

    def test_live_recursion_loop_streaming_and_stop_via_real_runtime(self) -> None:
        tmp = _short_tempdir("gv11b-loop-rt-")
        self.addCleanup(_rmtree_strict, tmp)
        expected_transport = "loopback_auth" if os.name == "nt" else "unix"
        # 1. Default compose_local_runtime with ZERO routes refuses endpoint_missing fail-closed.
        with compose_local_runtime(Path(tmp) / "sa", Path(tmp) / "ra", environ=_clean_env()) as rt:
            self.assertEqual(rt.transport_kind, expected_transport)
            with rt.checked_api() as api:
                refused = api.call("run.start", {"tenant": "gv11b", "engine": "recursion_loop", "prompt": "hi"})
            self.assertEqual(refused["code"], "start_failed", refused)
            self.assertEqual(refused["start_error"]["code"], "launch_refused", refused)
            self.assertEqual(refused["start_error"]["detail"], "endpoint_missing", refused)
        # 2. Live loopback SSE stream through default recursion_loop + EgressBroker + LocalControlServer.
        def _ok_handler(conn: socket.socket, _req: dict, _idx: int) -> bool:
            conn.sendall(_sse_response(
                ["Hello ", "GV-11b ", "stream"],
                usage={"prompt_tokens": 80, "completion_tokens": 12, "prompt_tokens_details": {"cached_tokens": 60}},
                keep_alive=False,
            ))
            return False
        srv_ok = _KeepAliveSseServer(_ok_handler)
        self.addCleanup(srv_ok.shutdown)
        env_ok = _clean_env(RECURSION_LOOP_ENDPOINT=srv_ok.endpoint, RECURSION_LOOP_LOCAL_ENGINE="llama_server", RECURSION_LOOP_MODEL="local-qwen")
        with compose_local_runtime(Path(tmp) / "sb", Path(tmp) / "rb", environ=env_ok) as rt:
            self.assertEqual(rt.transport_kind, expected_transport)
            run_ids: list[str] = []
            try:
                with rt.checked_api() as api:
                    started = api.call("run.start", {"tenant": "gv11b", "engine": "recursion_loop", "prompt": "stream live turn"})
                    self.assertEqual(started["code"], "started", started)
                    rid = started["run"]["run_id"]
                    run_ids.append(rid)
                    disk = _wait_result_file(rt.state_dir, rid)
                    self.assertEqual((disk["status"], disk["code"], disk["text"]), ("ok", None, "Hello GV-11b stream"), disk)
                    usage_ev = next(ev for ev in disk["events"] if ev["kind"] == "usage")
                    self.assertAlmostEqual(usage_ev["data"]["billed_reuse"], 0.75)
                    self.assertEqual(len(srv_ok.requests), 1)
                    self.assertEqual(rt.server.accepted, 1)
            finally:
                for r in reversed(run_ids):
                    rt.control.call("run.stop", {"run_id": r})
                _wait_runs_settled(rt, *run_ids)
        # 3. Slow live stream cancelled truthfully by run.stop through LocalControlServer.
        slow_started = threading.Event()
        slow_release = threading.Event()

        def _slow_handler(conn: socket.socket, _req: dict, _idx: int) -> bool:
            slow_started.set()
            head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
            first = _sse_frame({"choices": [{"index": 0, "delta": {"content": "partial"}, "finish_reason": None}]})
            try:
                conn.sendall(head + first)
                slow_release.wait(timeout=10.0)
                conn.sendall(_sse_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}) + b"data: [DONE]\n\n")
            except OSError:
                pass
            return False
        srv_slow = _KeepAliveSseServer(_slow_handler)
        self.addCleanup(srv_slow.shutdown)
        self.addCleanup(slow_release.set)
        env_slow = _clean_env(RECURSION_LOOP_ENDPOINT=srv_slow.endpoint, RECURSION_LOOP_LOCAL_ENGINE="llama_server")
        with compose_local_runtime(Path(tmp) / "sc", Path(tmp) / "rc", environ=env_slow) as rt:
            run_ids = []
            try:
                with rt.checked_api() as api:
                    started = api.call("run.start", {"tenant": "gv11b", "engine": "recursion_loop", "prompt": "slow live stream"})
                    self.assertEqual(started["code"], "started", started)
                    rid = started["run"]["run_id"]
                    run_ids.append(rid)
                    self.assertTrue(slow_started.wait(timeout=8.0), "slow SSE request never started")
                    stop_ans = api.call("run.stop", {"run_id": rid})
                self.assertEqual(stop_ans["code"], "stopped", stop_ans)
                self.assertEqual(rt._daemon.reconcile(rid).state, "terminated")
            finally:
                slow_release.set()
                for r in reversed(run_ids):
                    rt.control.call("run.stop", {"run_id": r})
                _wait_runs_settled(rt, *run_ids)

    def test_live_multi_cli_subprocesses_via_routes_toml_with_mcp_injection(self) -> None:
        tmp = _short_tempdir("gv11b-multicli-")
        self.addCleanup(_rmtree_strict, tmp)
        root = Path(tmp)
        state_dir, runtime_dir = root / "state", root / "runtime"
        mcp_cfg_dir = root / "mcp_cfg"
        mcp_cfg_dir.mkdir(parents=True)
        if os.name != "nt":
            os.chmod(mcp_cfg_dir, 0o700)
        bin_dir = root / "bin"
        codex_bin = _make_cli_wrapper(bin_dir, "fake_codex", _CODEX_WORKER_CODE)
        grok_bin = _make_cli_wrapper(bin_dir, "fake_grok", _GROK_WORKER_CODE)
        routes_toml = root / "cfg" / "routes.toml"
        esc_cx = str(codex_bin).replace("\\", "\\\\")
        esc_gk = str(grok_bin).replace("\\", "\\\\")
        esc_mcp = str(mcp_cfg_dir).replace("\\", "\\\\")
        _owner_only_write(
            routes_toml,
            (
                "[routes.codex]\n"
                "deadline_s = 30.0\n"
                f'binary = "{esc_cx}"\n'
                'model = "gpt-5"\n'
                "inject_mcp = true\n"
                f'mcp_config_dir = "{esc_mcp}"\n'
                "[routes.codex.connection]\n"
                'kind = "api_key"\n'
                'id = "k-cx"\n'
                'credential_env = "CODEX_API_KEY"\n'
                "\n"
                "[routes.grok]\n"
                "deadline_s = 30.0\n"
                f'binary = "{esc_gk}"\n'
                'model = "grok-4"\n'
                "inject_mcp = true\n"
                f'mcp_config_dir = "{esc_mcp}"\n'
                "[routes.grok.connection]\n"
                'kind = "api_key"\n'
                'id = "k-gk"\n'
                'credential_env = "XAI_API_KEY"\n'
            ),
        )

        def _creds(cid: str, env_name: str) -> str:
            if (cid, env_name) == ("k-cx", "CODEX_API_KEY"):
                return "sk-oai-gv11b-ephemeral"
            if (cid, env_name) == ("k-gk", "XAI_API_KEY"):
                return "sk-xai-gv11b-ephemeral"
            return ""
        expected_transport = "loopback_auth" if os.name == "nt" else "unix"
        mcp_name = "mcp.endpoint.json" if os.name == "nt" else "mcp.sock"
        expected_mcp_ep = str(runtime_dir / mcp_name)
        with compose_local_runtime(
            state_dir, runtime_dir, routes_config=routes_toml, credentials=_creds, environ=_clean_env(),
        ) as rt:
            self.assertEqual(rt.transport_kind, expected_transport)
            self.assertFalse((runtime_dir / mcp_name).exists())
            run_ids: list[str] = []
            try:
                with rt.checked_api() as api:
                    cx_start = api.call("run.start", {"tenant": "gv11b", "engine": "codex", "prompt": "verify codex cli"})
                    self.assertEqual(cx_start["code"], "started", cx_start)
                    cx_run_id = cx_start["run"]["run_id"]
                    run_ids.append(cx_run_id)
                    gk_start = api.call("run.start", {"tenant": "gv11b", "engine": "grok", "prompt": "verify grok cli"})
                    self.assertEqual(gk_start["code"], "started", gk_start)
                    gk_run_id = gk_start["run"]["run_id"]
                    run_ids.append(gk_run_id)
                    cx_disk = _wait_result_file(rt.state_dir, cx_run_id)
                    gk_disk = _wait_result_file(rt.state_dir, gk_run_id)
                    _wait_runs_settled(rt, cx_run_id, gk_run_id)
                    self.assertEqual(rt.server.accepted, 1)
                self.assertEqual((cx_disk["status"], cx_disk["code"]), ("ok", None), cx_disk)
                self.assertEqual((gk_disk["status"], gk_disk["code"]), ("ok", None), gk_disk)
                self.assertTrue((rt.state_dir / "runs" / cx_run_id / "stdout.jsonl").is_file())
                self.assertTrue((rt.state_dir / "runs" / gk_run_id / "stdout.jsonl").is_file())
                cx_info, gk_info = json.loads(cx_disk["text"]), json.loads(gk_disk["text"])
                self.assertEqual((cx_info["engine"], gk_info["engine"]), ("codex", "grok"))
                self.assertNotIn(os.getpid(), (cx_info["pid"], gk_info["pid"]))
                self.assertNotEqual(cx_info["pid"], gk_info["pid"])
                self.assertEqual((cx_info["prompt"], gk_info["prompt"]), ("verify codex cli", "verify grok cli"))
                self.assertTrue(cx_info["has_api_key"] and gk_info["has_api_key"])
                # Verify real scoped engine-MCP endpoint injection into BOTH real OS child processes.
                self.assertEqual(Path(cx_info["mcp_env_socket"]), Path(expected_mcp_ep))
                self.assertNotEqual(Path(cx_info["mcp_env_socket"]), Path(rt.endpoint_path))
                self.assertTrue(cx_info["mcp_env_ext"] == "1" and cx_info["endpoint_exists"])
                self.assertTrue(any("mcp_servers.recursion.command=" in ov for ov in cx_info["mcp_overrides"]))
                self.assertTrue(
                    any(expected_mcp_ep in ov or expected_mcp_ep.replace("\\", "\\\\") in ov for ov in cx_info["mcp_overrides"])
                )
                self.assertEqual(gk_info["mcp_args"], ["-m", MCP_MODULE, "--socket", expected_mcp_ep])
                self.assertEqual(Path(gk_info["mcp_env_socket"]), Path(expected_mcp_ep))
                self.assertTrue(gk_info["mcp_env_ext"] == "1" and gk_info["endpoint_exists"])
                self.assertFalse(os.path.exists(gk_info["mcp_config_path"]))
                self.assertEqual(os.listdir(mcp_cfg_dir), [])
                self.assertNotIn("sk-oai-gv11b-ephemeral", json.dumps(cx_disk))
                self.assertNotIn("sk-xai-gv11b-ephemeral", json.dumps(gk_disk))
            finally:
                for r in reversed(run_ids):
                    rt.control.call("run.stop", {"run_id": r})
                _wait_runs_settled(rt, *run_ids)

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
            conn.sendall(_sse_response([f"turn-{idx}-", "x" * 120], usage={"prompt_tokens": 110, "completion_tokens": 25}))
            return True
        srv = _KeepAliveSseServer(_handler)
        self.addCleanup(srv.shutdown)
        with local_uds.LocalUdsClient() as client:
            chunks = list(client.stream_chat_completion(
                srv.endpoint, {"model": "local-vllm", "messages": [{"role": "user", "content": "ping"}]}, local_engine="vllm",
            ))
            text = "".join(ch.text for ch in chunks if ch.kind == "text_delta")
            self.assertTrue(text.startswith("turn-0-"), text)
            self.assertTrue(any(ch.kind == "usage" for ch in chunks))
            self.assertTrue(any(ch.kind == "done" for ch in chunks))
        ledger = cg.ConstraintLedger(b"g" * 32)
        pin = ledger.seal_and_add(
            source="system_l0", binding=cg.ConstraintBinding("egress", "allow", "loopback"),
            verbatim="Keep L0 safety pins intact across compaction",
        )
        wm = cg.CompactionWatermarks(low_water=40, soft_water=110, high_water=170, hard_water=240, cooldown_turns=0, min_gain_tokens=20, max_attempts=3)
        cfg = rl.DirectLoopConfig(
            endpoint=srv.endpoint, local_engine="sglang", system_prompt="GV-11b direct loop compaction check.",
            watermarks=wm, constraint_ledger=ledger, keep_recent_history=1,
        )
        with local_uds.LocalUdsClient() as comp_client:
            session = rl.DirectLoopSession(endpoint=srv.endpoint, model="qwen-local", config=cfg, client=comp_client)
            compactions: list[dict] = []
            for turn_i in range(4):
                res = session.run_turn(
                    f"step-{turn_i}-" + ("token " * 24),
                    request_id=f"gv11b-c-{turn_i}",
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
        srv = _KeepAliveSseServer(lambda conn, _req, _idx: (conn.sendall(canned), True)[1])
        self.addCleanup(srv.shutdown)
        tmp = _short_tempdir("gv13b-o1-p99-")
        self.addCleanup(_rmtree_strict, tmp)
        env = _clean_env(RECURSION_LOOP_ENDPOINT=srv.endpoint, RECURSION_LOOP_LOCAL_ENGINE="vllm", RECURSION_LOOP_MODEL="local-vllm")
        sample_count, warmups = 100, 5
        run_start_samples_ms: list[float] = []
        samples_ms: list[float] = []
        timed_rids: list[str] = []
        broker: EgressBroker | None = None

        def _settle_fast(rt, rid, timeout_s=5.0):
            deadline = time.monotonic() + timeout_s
            while rt.control.starter.active(rid):
                if time.monotonic() >= deadline:
                    raise AssertionError(f"run did not settle within {timeout_s}s: {rid}")
                time.sleep(0.0005)

        with compose_local_runtime(Path(tmp) / "state", Path(tmp) / "runtime", environ=env) as rt:
            no_injected_starter = (
                not any(isinstance(e, dict) and callable(e.get("starter")) for e in rt.control._routes.values())
                and not any(isinstance(e, dict) and callable(e.get("starter")) for e in rt.control.starter._routes.values())
            )
            self.assertTrue(no_injected_starter)
            rs = rt.control.starter._route_starter
            adapter = rs._service._adapters[rl.ENGINE]
            self.assertIsInstance(adapter, rl.RecursionLoopAdapter)
            done_rids: set[str] = set()
            waiters: dict[str, threading.Event] = {}
            result_lock = threading.Lock()

            def _on_result(run_id, _res):
                with result_lock:
                    done_rids.add(run_id)
                    waiter = waiters.pop(run_id, None)
                    if waiter is not None:
                        waiter.set()

            def _wait_result_ready(rid: str, timeout_s: float = 15.0) -> None:
                with result_lock:
                    waiter = None if rid in done_rids else waiters.setdefault(rid, threading.Event())
                if waiter is not None and not waiter.wait(timeout=timeout_s):
                    raise AssertionError(f"timed out waiting for result observer: {rid}")

            rs.add_result_observer(_on_result)
            try:
                with rt.checked_api() as api:
                    for idx in range(warmups):
                        started = api.call("run.start", {"tenant": "gv13b", "engine": rl.ENGINE, "prompt": f"warm-{idx}"})
                        self.assertEqual(started["code"], "started", started)
                        rid = started["run"]["run_id"]
                        _wait_result_ready(rid)
                        st = api.call("run.status", {"run_id": rid})
                        self.assertEqual(st["code"], "ok", st)
                        st_res = st["run"]["result"]
                        self.assertEqual((st_res["status"], st_res["code"], st_res["text"]), ("ok", None, "ok"), st)
                        _settle_fast(rt, rid)
                    broker = adapter._shared_broker
                    shared_client = adapter._get_shared_client()
                    real_egress_broker = isinstance(broker, EgressBroker) and shared_client is not None and shared_client.broker is broker
                    self.assertTrue(real_egress_broker)
                    self.assertEqual(srv.accepts, 1, f"expected 1 pooled TCP accept across {warmups} live runs, saw {srv.accepts}")
                    for idx in range(sample_count):
                        t0 = time.perf_counter()
                        started = api.call("run.start", {"tenant": "gv13b", "engine": rl.ENGINE, "prompt": f"e2e-{idx}"})
                        run_start_samples_ms.append((time.perf_counter() - t0) * 1000.0)
                        self.assertEqual(started["code"], "started", started)
                        rid = started["run"]["run_id"]
                        _wait_result_ready(rid)
                        st = api.call("run.status", {"run_id": rid})
                        self.assertEqual(st["code"], "ok", st)
                        st_res = st["run"]["result"]
                        self.assertEqual((st_res["status"], st_res["code"], st_res["text"]), ("ok", None, "ok"), st)
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        samples_ms.append(elapsed_ms)
                        timed_rids.append(rid)
                        _settle_fast(rt, rid)
                    self.assertEqual(len(timed_rids), sample_count)
                    for trid in timed_rids:
                        disk = json.loads((rt.state_dir / "runs" / trid / "result.json").read_text(encoding="utf-8"))
                        self.assertEqual((disk["status"], disk["code"], disk["text"]), ("ok", None, "ok"), disk)
                    assert broker is not None
                    pool_stats = broker.pool.stats()
                    # Preserve the former direct-session cache/status coverage outside all timings.
                    sessions_count, turns_per_session, warmup_per_session = 5, 20, 2
                    total_hits, probe_rid = 0, rid
                    for sess_i in range(sessions_count):
                        session = rl.DirectLoopSession(
                            endpoint=srv.endpoint, model="local-vllm",
                            config=rl.DirectLoopConfig(endpoint=srv.endpoint, local_engine="vllm", system_prompt="GV-13b live loop."),
                            client=shared_client,
                        )
                        for warm_i in range(warmup_per_session):
                            st_w = api.call("run.status", {"run_id": probe_rid})
                            self.assertEqual(st_w["code"], "ok", st_w)
                            warm = session.run_turn(f"warm-{sess_i}-{warm_i}", request_id=f"warm-{sess_i}-{warm_i}")
                            self.assertEqual(warm["status"], "ok")
                        for idx in range(turns_per_session):
                            st = api.call("run.status", {"run_id": probe_rid})
                            res = session.run_turn(f"ping-{sess_i}-{idx}", request_id=f"p99-{sess_i}-{idx}")
                            self.assertEqual((st["code"], res["status"], res["text"]), ("ok", "ok", "ok"))
                        total_hits += session.cache_ledger.report()["hits"]
                legacy_pool_stats = broker.pool.stats()
                transport_kind, server_accepted = rt.transport_kind, rt.server.accepted
                real_local_transport = isinstance(rt.store, EventStore) and server_accepted >= 1 and transport_kind in ("unix", "loopback_auth")
            finally:
                rs.remove_result_observer(_on_result)

        self.assertIsNotNone(broker)
        assert broker is not None
        self.assertEqual(broker.pool.idle_count(), 0)
        self.assertGreaterEqual(total_hits, sample_count)
        self.assertEqual(srv.accepts, 1, f"expected 1 keep-alive TCP accept across {warmups + sample_count} runs, saw {srv.accepts}")
        self.assertGreaterEqual(pool_stats["hits"], warmups + sample_count - 1, pool_stats)
        self.assertGreaterEqual(legacy_pool_stats["hits"], 5 + sessions_count * warmup_per_session + sample_count - 1, legacy_pool_stats)
        self.assertEqual(server_accepted, 1)
        self.assertTrue(real_local_transport and real_egress_broker and no_injected_starter)
        self.assertEqual(len(samples_ms), sample_count)
        samples_ms.sort()
        run_start_samples_ms.sort()
        p99_ms = samples_ms[max(0, min(len(samples_ms) - 1, math.ceil(0.99 * len(samples_ms)) - 1))]
        p95_ms = samples_ms[max(0, min(len(samples_ms) - 1, math.ceil(0.95 * len(samples_ms)) - 1))]
        median_ms = samples_ms[len(samples_ms) // 2]
        limit_ms = 10.0
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        metrics = {
            "probe": "multi_cli_and_direct_loop", "metric": "p99_ms", "measured_path": "run.start->result.json->run.status",
            "value": round(p99_ms, 3), "p95_ms": round(p95_ms, 3), "median_ms": round(median_ms, 3),
            "run_start_median_ms": round(run_start_samples_ms[len(run_start_samples_ms) // 2], 3),
            "limit": limit_ms, "unit": "ms", "samples": sample_count, "warmups": warmups, "rounds": 1,
            "live_run_starts": warmups + sample_count, "pool_hits": pool_stats["hits"], "server_accepts": srv.accepts,
            "disk_results_verified": len(timed_rids), "transport_kind": transport_kind, "control_server_accepted": server_accepted,
            "real_local_transport": real_local_transport, "real_egress_broker": real_egress_broker,
            "no_injected_starter": no_injected_starter, "sqlite_version": sqlite_ver, "sqlite_stubbed": sqlite_stubbed,
            "passed": p99_ms <= limit_ms and real_local_transport and real_egress_broker and no_injected_starter,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertLessEqual(p99_ms, limit_ms, f"p99_ms={p99_ms:.3f}ms exceeded {limit_ms}ms")


if __name__ == "__main__":
    unittest.main()
