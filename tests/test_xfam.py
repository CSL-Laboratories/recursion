"""Stage-2 executable probe: live cross-family subagents, threads, MCP stdio, and handoff_ms bound."""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Mapping
from pathlib import Path

_CORE_ROOT = str(Path(__file__).resolve().parents[1] / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.control.mcp import extension_tools
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp.client import McpClient
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.events.db import EventStore
from recursion_core.routes._mcp_inject import (
    ENV_CONTROL_SOCKET, MCP_MODULE, apply_claude_mcp_argv, apply_codex_mcp_argv, prepare_engine_mcp,
)
from recursion_core.routes.engines.recursion_loop import DirectLoopSession
from recursion_core.sessions import CrossFamilyOrchestrator
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge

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
    base = "/tmp" if sys.platform == "darwin" else None
    return tempfile.mkdtemp(prefix=prefix, dir=base)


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


def _wait_swarm_settled(rt, *run_ids: str, timeout_s: float = 8.0) -> None:
    rids = [r for r in run_ids if r]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if (
            not any(rt.control.starter.active(r) for r in rids)
            and rt.control.call("flight.status", {}).get("active_sessions") == 0
        ):
            return
        time.sleep(0.005)
    still_active = [r for r in rids if rt.control.starter.active(r)]
    flight_active = rt.control.call("flight.status", {}).get("active_sessions")
    raise AssertionError(f"swarm did not settle within {timeout_s}s: active={still_active}, flight={flight_active}")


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
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(_DROP_ENV_PREFIXES) and k.upper() not in _DROP_ENV_EXACT}
    else:
        env = {"PATH": "/usr/bin:/bin"}
    env.update(extra)
    return env


def _make_cli_wrapper(folder: Path, stem: str, worker_code: str, *extra_args: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    worker = folder / f"{stem}_worker.py"
    worker.write_bytes(worker_code.encode("ascii"))
    quoted = "".join(f' "{a}"' for a in extra_args)
    if os.name == "nt":
        wrapper = folder / f"{stem}.cmd"
        wrapper.write_bytes(
            f'@"{sys.executable}" -X utf8 -B "{worker}"{quoted} %*\r\n@exit /b %ERRORLEVEL%\r\n'.encode("ascii")
        )
        return wrapper
    wrapper = folder / stem
    wrapper.write_bytes(
        f'#!/bin/sh\nexec "{sys.executable}" -X utf8 -B "{worker}"{quoted} "$@"\n'.encode("ascii")
    )
    os.chmod(wrapper, 0o700)
    return wrapper


_GROK_PARENT_WORKER = (
    "import sys, time\n"
    "sys.stdin.readline()\n"
    "time.sleep(60)\n"
)

_CODEX_SUBAGENT_WORKER = (
    "import hashlib, json, os, pathlib, sys, time\n"
    "flag = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] != '-' else None\n"
    "for raw in sys.stdin:\n"
    "    raw = raw.strip()\n"
    "    if not raw:\n"
    "        continue\n"
    "    msg = json.loads(raw)\n"
    "    method, mid = msg.get('method'), msg.get('id')\n"
    "    if method == 'initialize':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'userAgent': 'codex-xfam'}}) + '\\n')\n"
    "    elif method == 'account/rateLimits/read':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'rateLimits': {}}}) + '\\n')\n"
    "    elif method == 'thread/start':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'thread': {'id': 'thr-xfam'}}}) + '\\n')\n"
    "    elif method == 'turn/start':\n"
    "        inp = (msg.get('params') or {}).get('input') or []\n"
    "        prompt = inp[0].get('text', '') if inp else ''\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'turn': {'id': 'turn-xfam'}}}) + '\\n')\n"
    "        sys.stdout.flush()\n"
    "        if flag is not None and prompt == 'gp-work':\n"
    "            deadline = time.monotonic() + 15.0\n"
    "            while not flag.exists() and time.monotonic() < deadline:\n"
    "                time.sleep(0.01)\n"
    "        digest = hashlib.sha256(prompt.encode('utf-8')).hexdigest()\n"
    "        payload = {\n"
    "            'engine': 'codex', 'family': 'openai', 'pid': os.getpid(),\n"
    "            'prompt': prompt, 'prompt_sha256': digest,\n"
    "        }\n"
    "        sys.stdout.write(json.dumps({'method': 'item/completed', 'params': {'item': {'type': 'agentMessage', 'text': json.dumps(payload, sort_keys=True)}}}) + '\\n')\n"
    "        sys.stdout.write(json.dumps({'method': 'turn/completed', 'params': {'turn': {'id': 'turn-xfam', 'status': 'completed'}}}) + '\\n')\n"
    "        sys.stdout.flush()\n"
    "        break\n"
    "    sys.stdout.flush()\n"
)


def _write_xfam_routes_toml(root: Path, *, stop_flag: Path | None = None) -> Path:
    bin_dir = root / "bin"
    grok_bin = _make_cli_wrapper(bin_dir, "fake_grok", _GROK_PARENT_WORKER)
    codex_bin = _make_cli_wrapper(
        bin_dir, "fake_codex", _CODEX_SUBAGENT_WORKER, str(stop_flag) if stop_flag is not None else "-",
    )
    routes_toml = root / "cfg" / "routes.toml"
    esc_gk = str(grok_bin).replace("\\", "\\\\")
    esc_cx = str(codex_bin).replace("\\", "\\\\")
    _owner_only_write(
        routes_toml,
        (
            "[routes.grok]\n"
            "deadline_s = 60.0\n"
            f'binary = "{esc_gk}"\n'
            'model = "grok-4"\n'
            "[routes.grok.connection]\n"
            'kind = "subscription"\n'
            'id = "sub-grok"\n'
            "\n"
            "[routes.codex]\n"
            "deadline_s = 60.0\n"
            f'binary = "{esc_cx}"\n'
            'model = "gpt-5"\n'
            "[routes.codex.connection]\n"
            'kind = "subscription"\n'
            'id = "sub-codex"\n'
        ),
    )
    return routes_toml


def _sse_frame(obj: dict) -> bytes:
    return ("data: " + json.dumps(obj, separators=(",", ":")) + "\n\n").encode("utf-8")


class _HandoffLoopSseServer:
    """Loopback SSE server holding each swarm's streams open during fan-out, then draining cleanly."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._cond = threading.Condition()
        self.swarm_gate = threading.Event()
        self.requests: list[str] = []
        self._conns: list[socket.socket] = []
        self._head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
        self._first = _sse_frame({"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": None}]})
        self._tail = (
            _sse_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
            + b"data: [DONE]\n\n"
        )
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.endpoint = f"http://127.0.0.1:{self._sock.getsockname()[1]}/v1/chat/completions"
        self._sock.listen(64)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._accept_loop, name="gv11b-xfam-sse", daemon=True)
        self._thread.start()

    def wait_requests(self, count: int, timeout_s: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout_s
        with self._cond:
            while len(self.requests) < count:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._cond.wait(rem)
            return True

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            with self._cond:
                self._conns.append(conn)
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(5.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(16384)
                if not chunk:
                    return
                buf.extend(chunk)
            sep = buf.find(b"\r\n\r\n")
            headers = {
                k.strip().lower(): v.strip()
                for line in bytes(buf[:sep]).decode("latin-1").split("\r\n")[1:]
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
            raw = bytes(buf[sep + 4:end])
            doc = json.loads(raw.decode("utf-8")) if raw else {}
            msgs = doc.get("messages") or []
            prompt = str(msgs[-1].get("content", "")) if msgs and isinstance(msgs[-1], dict) else ""
            conn.sendall(self._head + self._first)
            with self._cond:
                self.requests.append(prompt)
                self._cond.notify_all()
            self.swarm_gate.wait(timeout=15.0)
            conn.sendall(self._tail)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def shutdown(self) -> None:
        self._stop.set()
        self.swarm_gate.set()
        with self._cond:
            conns, self._conns = list(self._conns), []
            self._cond.notify_all()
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


def _percentile(sorted_samples: list[float], q: float) -> float:
    return sorted_samples[max(0, min(len(sorted_samples) - 1, math.ceil(q * len(sorted_samples)) - 1))]


def _cleanup_subproc(test: unittest.TestCase, proc: subprocess.Popen[bytes]) -> None:
    def _done() -> None:
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    test.addCleanup(_done)


class CrossFamilySubagentsAndThreadsProbe(unittest.TestCase):
    def setUp(self) -> None:
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest(f"host sqlite {sqlite3.sqlite_version} triggers intentional store_sqlite_wal_bug refusal")

    def test_composition_sessions_hooks_daemon_bridge_and_real_subprocess_handoff(self) -> None:
        tmp_dir = _short_tempdir("gv11b-xfam-live-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        root = Path(tmp_dir)
        state_dir, runtime_dir = root / "state", root / "runtime"
        routes_toml = _write_xfam_routes_toml(root)

        with compose_local_runtime(state_dir, runtime_dir, routes_config=routes_toml, environ=_clean_env(), config_dir=root / "config") as rt:
            self.assertIsInstance(rt.store, EventStore)
            self.assertGreaterEqual(rt.store.epoch, 1)

            orch = session_hooks.orchestrator_of(rt.hooks)
            svc = session_hooks.service_of(rt.hooks)
            provider = mcp_hooks.provider_of(rt.hooks)
            self.assertIsInstance(orch, CrossFamilyOrchestrator)
            self.assertIs(svc.orchestrator, orch)
            self.assertIs(provider.orchestrator, orch)
            self.assertIsInstance(svc._bridge, DaemonSessionsBridge)

            eight = [tool.name for tool in mcp_hooks.composed_tool_table()]
            self.assertEqual(len(eight), 8)
            for name in ("spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"):
                self.assertIn(name, eight)

            ext_table = [tool.name for tool in extension_tools.composed_extension_tool_table(rt.control)]
            self.assertGreaterEqual(len(ext_table), 11)
            for name in ("spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"):
                self.assertIn(name, ext_table)

            run_ids: list[str] = []
            try:
                with rt.checked_api() as api:
                    started = api.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": "root task"})
                    self.assertEqual(started["code"], "started", started)
                    parent_id = started["run"]["run_id"]
                    run_ids.append(parent_id)

                    sub_prompt = "check cross-family handoff"
                    spawned = api.call("subagent.spawn", {
                        "parent_run_id": parent_id, "thread_id": parent_id,
                        "target_engine": "codex", "role": "auditor", "prompt": sub_prompt,
                    })
                    self.assertEqual(spawned["code"], "ok", spawned)
                    sub_id = spawned["subagent_id"]
                    if spawned.get("child_run_id"):
                        run_ids.append(str(spawned["child_run_id"]))
                    self.assertEqual((spawned["target_engine"], spawned["target_family"]), ("codex", "openai"))

                    listed = api.call("thread.agents.list", {"thread_id": parent_id})
                    self.assertEqual(listed["code"], "ok", listed)
                    self.assertEqual({a["engine"] for a in listed["agents"]}, {"grok", "codex"})
                    self.assertEqual({a["family"] for a in listed["agents"]}, {"xai", "openai"})

                    sent = api.call("thread.message.send", {
                        "thread_id": parent_id, "from_agent_id": parent_id,
                        "to_agent_id": sub_id, "body": "inspect slice gv11b",
                    })
                    self.assertEqual(sent["code"], "ok", sent)
                    inbox = api.call("thread.message.recv", {"thread_id": parent_id, "agent_id": sub_id, "timeout_ms": 500})
                    self.assertEqual(inbox["code"], "ok", inbox)
                    self.assertEqual(inbox["messages"][0]["body"], "inspect slice gv11b")

                    awaited = api.call("subagent.await", {"subagent_id": sub_id, "timeout_ms": 10_000})
                    self.assertEqual((awaited["code"], awaited["status"]), ("ok", "completed"), awaited)
                    child_doc = json.loads(awaited["result"]["text"])
                    self.assertEqual(child_doc["engine"], "codex")
                    self.assertEqual(child_doc["family"], "openai")
                    self.assertNotEqual(child_doc["pid"], os.getpid())
                    self.assertEqual(child_doc["prompt"], sub_prompt)
                    self.assertEqual(child_doc["prompt_sha256"], hashlib.sha256(sub_prompt.encode("utf-8")).hexdigest())

                    stopped = api.call("run.stop", {"run_id": parent_id})
                    self.assertEqual(stopped["code"], "stopped", stopped)
                    self.assertEqual(rt.server.accepted, 1)
            finally:
                for rid in reversed(run_ids):
                    rt.control.call("run.stop", {"run_id": rid})
                _wait_runs_settled(rt, *run_ids)
            self.assertGreaterEqual(len(rt.context.control_registry.list()), 2)

    def test_live_engine_mcp_injection_config_and_direct_loop_over_real_endpoint(self) -> None:
        tmp_dir = _short_tempdir("gv11b-xfam-mcp-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        state_dir = Path(tmp_dir) / "state"
        runtime_dir = Path(tmp_dir) / "runtime"
        cfg_dir = Path(tmp_dir) / "cfg"
        cfg_dir.mkdir(parents=True)
        if os.name != "nt":
            os.chmod(cfg_dir, 0o700)

        with compose_local_runtime(state_dir, runtime_dir, config_dir=Path(tmp_dir) / "config") as rt:
            live_ep = rt.endpoint_path
            with prepare_engine_mcp(
                "claude_code",
                {"route": {"mcp_socket": live_ep, "mcp_config_dir": str(cfg_dir)}},
                {},
            ) as cc_inj:
                self.assertTrue(cc_inj.active)
                assert cc_inj.config_path is not None
                cc_argv = apply_claude_mcp_argv(["claude", "-p"], cc_inj.config_path)
                cfg_path = cc_argv[cc_argv.index("--mcp-config") + 1]
                parsed = json.loads(Path(cfg_path).read_text(encoding="ascii"))
                rec = parsed["mcpServers"]["recursion"]
                self.assertEqual(rec["command"], sys.executable)
                self.assertEqual(rec["args"], ["-m", MCP_MODULE, "--socket", live_ep])
                self.assertEqual(rec["env"][ENV_CONTROL_SOCKET], live_ep)
                self.assertEqual(cc_inj.apply_env({})[ENV_CONTROL_SOCKET], live_ep)
            self.assertFalse(os.path.exists(cfg_path))

            with prepare_engine_mcp(
                "codex",
                {"route": {"mcp_config_dir": str(cfg_dir)}},
                {ENV_CONTROL_SOCKET: live_ep},
            ) as cx_inj:
                self.assertTrue(cx_inj.active)
                assert cx_inj.spec is not None
                cx_argv = apply_codex_mcp_argv(["codex", "app-server"], cx_inj.spec)
                self.assertTrue(any("mcp_servers.recursion.command=" in a for a in cx_argv))
                self.assertEqual(cx_inj.apply_env({})[ENV_CONTROL_SOCKET], live_ep)
            self.assertEqual(os.listdir(cfg_dir), [])

            with rt.checked_api() as api:
                loop_session = DirectLoopSession(
                    endpoint="http://127.0.0.1:1/v1/chat/completions",
                    model="local-m1",
                    mcp_api=api,
                )
                loop_tools = {t["name"] for t in loop_session.tools}
                self.assertTrue(
                    {"spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"} <= loop_tools
                )
                assert loop_session.mcp_bridge is not None
                listed = loop_session.mcp_bridge.tool_executor("recursion_run_list", {"limit": 5})
                self.assertEqual(listed["code"], "ok", listed)
                self.assertEqual(rt.server.accepted, 1)

    def test_crossos_cli_module_mcp_stdio_over_real_local_transport(self) -> None:
        tmp_dir = _short_tempdir("gv11b-xfam-cli-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        root = Path(tmp_dir)
        state_dir, runtime_dir = root / "state", root / "runtime"
        routes_toml = _write_xfam_routes_toml(root)

        with compose_local_runtime(state_dir, runtime_dir, routes_config=routes_toml, environ=_clean_env(), config_dir=root / "config") as rt:
            run_ids: list[str] = []
            try:
                with prepare_engine_mcp("claude_code", {"route": {"mcp_socket": rt.endpoint_path}}, {}) as mcp_inj:
                    assert mcp_inj.config_path is not None
                    server_cfg = json.loads(Path(mcp_inj.config_path).read_text(encoding="ascii"))["mcpServers"]["recursion"]
                    env = dict(os.environ)
                    env.update(server_cfg["env"])
                    env["PYTHONPATH"] = os.pathsep.join(p for p in (_CORE_ROOT, env.get("PYTHONPATH", "")) if p)
                    proc = subprocess.Popen(
                        [server_cfg["command"], "-X", "utf8", "-B", *server_cfg["args"]],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                    )
                    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
                    _cleanup_subproc(self, proc)

                    client = McpClient(proc.stdout, proc.stdin)
                    self.addCleanup(client.close)
                    init = client.open(deadline_s=8.0)
                    self.assertEqual(init["protocolVersion"], "2025-06-18")
                    names = {t["name"] for t in client.list_tools(deadline_s=8.0)}
                    self.assertTrue(
                        {"spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"} <= names, names,
                    )

                    root_ans = client.call_tool(
                        "recursion_run_start",
                        {"tenant": "t1", "engine": "grok", "prompt": "coordinate cross-family"},
                    )
                    self.assertFalse(root_ans["isError"], root_ans)
                    parent_id = root_ans["structuredContent"]["run"]["run_id"]
                    run_ids.append(parent_id)

                    sub_prompt = "audit crossos real subprocess"
                    spawned = client.call_tool(
                        "spawn_subagent",
                        {
                            "parent_run_id": parent_id, "thread_id": parent_id,
                            "target_engine": "codex", "role": "verifier", "prompt": sub_prompt,
                        },
                    )
                    self.assertFalse(spawned["isError"], spawned)
                    sub_id = spawned["structuredContent"]["subagent_id"]
                    if spawned["structuredContent"].get("child_run_id"):
                        run_ids.append(str(spawned["structuredContent"]["child_run_id"]))
                    self.assertEqual(spawned["structuredContent"]["target_family"], "openai")

                    listed = client.call_tool("list_thread_agents", {"thread_id": parent_id})
                    self.assertFalse(listed["isError"], listed)
                    self.assertEqual({a["engine"] for a in listed["structuredContent"]["agents"]}, {"grok", "codex"})

                    sent = client.call_tool(
                        "send_thread_message",
                        {
                            "thread_id": parent_id, "from_agent_id": parent_id,
                            "to_agent_id": sub_id, "body": "cross-family ping",
                        },
                    )
                    self.assertFalse(sent["isError"], sent)

                    awaited = client.call_tool("await_subagent", {"subagent_id": sub_id, "timeout_ms": 10_000})
                    self.assertFalse(awaited["isError"], awaited)
                    self.assertEqual(awaited["structuredContent"]["status"], "completed", awaited)
                    child_doc = json.loads(awaited["structuredContent"]["result"]["text"])
                    self.assertNotIn(child_doc["pid"], (os.getpid(), proc.pid))
                    self.assertEqual(child_doc["engine"], "codex")
                    self.assertEqual(child_doc["prompt"], sub_prompt)
                    self.assertEqual(child_doc["prompt_sha256"], hashlib.sha256(sub_prompt.encode("utf-8")).hexdigest())

                    stopped = client.call_tool("recursion_run_stop", {"run_id": parent_id})
                    self.assertFalse(stopped["isError"], stopped)
                    self.assertEqual(stopped["structuredContent"]["code"], "stopped")

                    client.close()
                    self.assertEqual(proc.wait(timeout=8), 0)
            finally:
                for rid in reversed(run_ids):
                    rt.control.call("run.stop", {"run_id": rid})
                _wait_runs_settled(rt, *run_ids)

    def test_hyperopt_cross_family_handoff_ms_bound(self) -> None:
        swarms, handoffs_per_swarm, rounds = 5, 10, 1
        sample_count = swarms * handoffs_per_swarm
        samples_ms: list[float] = []
        observed_pairs: list[tuple[str, str, str, str]] = []
        transport_kind = ""
        total_accepts = 0
        recv_ok_count = 0
        real_local_transport = False
        no_injected_starter = False

        sse = _HandoffLoopSseServer()
        self.addCleanup(sse.shutdown)
        bench_env = _clean_env(
            RECURSION_LOOP_ENDPOINT=sse.endpoint,
            RECURSION_LOOP_LOCAL_ENGINE="vllm",
            RECURSION_LOOP_MODEL="local-vllm",
        )
        tmp_dir = _short_tempdir("gv12b-xfam-bench-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        root_dir = Path(tmp_dir)
        state_dir, runtime_dir = root_dir / "state", root_dir / "runtime"
        routes_toml = _write_xfam_routes_toml(root_dir)
        expected_reqs = 0

        # Real routes.toml (grok OS subprocess) + default wired recursion_loop SSE: zero injected starter!
        with compose_local_runtime(state_dir, runtime_dir, routes_config=routes_toml, environ=bench_env, config_dir=root_dir / "config") as rt:
            self.assertIsInstance(rt.store, EventStore)
            transport_kind = rt.transport_kind
            no_injected_starter = all(
                not callable(v.get("starter")) for v in rt.control._routes.values() if isinstance(v, Mapping)
            ) and all(
                not callable(v.get("starter")) for v in rt.control.starter._routes.values() if isinstance(v, Mapping)
            )
            self.assertTrue(no_injected_starter)
            all_rids: list[str] = []
            active_swarm_rids: list[str] = []
            try:
                with rt.checked_api() as api, rt.checked_api() as recv_api:
                    for swarm_i in range(swarms):
                        sse.swarm_gate.clear()
                        root = api.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": f"bench-root-{swarm_i}"})
                        self.assertEqual(root["code"], "started", root)
                        parent_id = root["run"]["run_id"]
                        swarm_rids = [parent_id]
                        active_swarm_rids = swarm_rids
                        all_rids.append(parent_id)

                        def _one_handoff(tag: str) -> float:
                            nonlocal recv_ok_count
                            t0 = time.perf_counter()
                            sp = api.call("subagent.spawn", {
                                "parent_run_id": parent_id, "thread_id": parent_id,
                                "target_engine": "recursion_loop", "role": "worker", "prompt": tag,
                            })
                            self.assertEqual(sp["code"], "ok", sp)
                            pe, pf = sp["parent_engine"], sp["parent_family"]
                            te, tf = sp["target_engine"], sp["target_family"]
                            self.assertEqual((pe, pf, te, tf), ("grok", "xai", "recursion_loop", "recursion"), sp)
                            self.assertNotEqual(pe, te)
                            self.assertNotEqual(pf, tf)
                            sub_id = sp["subagent_id"]
                            if sp.get("child_run_id"):
                                child_rid = str(sp["child_run_id"])
                                swarm_rids.append(child_rid)
                                all_rids.append(child_rid)
                            msg = api.call("thread.message.send", {
                                "thread_id": parent_id, "from_agent_id": parent_id,
                                "to_agent_id": sub_id, "body": f"payload-{tag}",
                            })
                            self.assertEqual(msg["code"], "ok", msg)
                            inbox = recv_api.call("thread.message.recv", {
                                "thread_id": parent_id, "agent_id": sub_id, "timeout_ms": 500,
                            })
                            elapsed_ms = (time.perf_counter() - t0) * 1000.0
                            self.assertEqual(inbox["code"], "ok", inbox)
                            self.assertEqual(len(inbox["messages"]), 1)
                            recv_ok_count += 1
                            observed_pairs.append((pe, pf, te, tf))
                            return elapsed_ms

                        _one_handoff(f"warm-{swarm_i}")
                        expected_reqs += 1
                        for idx in range(handoffs_per_swarm):
                            samples_ms.append(_one_handoff(f"handoff-{swarm_i}-{idx}"))
                            expected_reqs += 1

                        self.assertTrue(sse.wait_requests(expected_reqs), f"saw {len(sse.requests)}/{expected_reqs} SSE requests")
                        sse.swarm_gate.set()
                        rt.control.call("run.stop", {"run_id": parent_id})
                        _wait_swarm_settled(rt, *swarm_rids)
                        active_swarm_rids = []
                    self.assertEqual(rt.server.accepted, 2)
                    total_accepts = rt.server.accepted
                    real_local_transport = (
                        isinstance(rt.store, EventStore) and total_accepts >= 2 and transport_kind in ("unix", "loopback_auth")
                    )
            finally:
                sse.swarm_gate.set()
                for rid in reversed(active_swarm_rids):
                    rt.control.call("run.stop", {"run_id": rid})
                _wait_swarm_settled(rt, *all_rids)

        self.assertEqual(len(sse.requests), expected_reqs)
        self.assertEqual(len(observed_pairs), sample_count + swarms)
        distinct_pairs = set(observed_pairs)
        self.assertEqual(len(distinct_pairs), 1, distinct_pairs)
        obs_pe, obs_pf, obs_te, obs_tf = next(iter(distinct_pairs))
        distinct_ef = bool(observed_pairs and all(pe != te and pf != tf for pe, pf, te, tf in observed_pairs))
        recv_over_transport = recv_ok_count == sample_count + swarms and total_accepts >= 2
        samples_ms.sort()
        p95_ms = _percentile(samples_ms, 0.95)
        median_ms = samples_ms[len(samples_ms) // 2]
        limit_ms = 25.0
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        passed = (p95_ms <= limit_ms) and distinct_ef and real_local_transport and no_injected_starter
        metrics = {
            "probe": "cross_family_subagents_and_threads", "metric": "handoff_ms",
            "value": round(p95_ms, 3), "p95_ms": round(p95_ms, 3), "median_ms": round(median_ms, 3),
            "limit": limit_ms, "unit": "ms", "samples": sample_count, "warmups": swarms, "rounds": rounds,
            "parent_engine": obs_pe, "parent_family": obs_pf, "target_engine": obs_te, "target_family": obs_tf,
            "distinct_engine_and_family": distinct_ef, "real_local_transport": real_local_transport,
            "recv_over_transport": recv_over_transport, "no_injected_starter": no_injected_starter,
            "sse_requests_total": len(sse.requests), "transport_kind": transport_kind,
            "server_accepts_total": total_accepts, "sqlite_version": sqlite_ver, "sqlite_stubbed": sqlite_stubbed,
            "passed": passed,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertTrue(distinct_ef)
        self.assertTrue(real_local_transport)
        self.assertTrue(no_injected_starter)
        self.assertLessEqual(p95_ms, limit_ms, f"handoff_ms p95={p95_ms:.3f}ms exceeded {limit_ms}ms")

    def test_terminal_grandparent_blocks_nested_delegation_after_ancestor_refresh(self) -> None:
        """An asynchronous OS exit of a grandparent blocks spawn beneath a still-running parent."""
        tmp_dir = _short_tempdir("gv11b-xfam-anc-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        root = Path(tmp_dir)
        stop_flag = root / "gp_exit.flag"
        routes_toml = _write_xfam_routes_toml(root, stop_flag=stop_flag)
        state_dir, runtime_dir = root / "state", root / "runtime"

        with compose_local_runtime(state_dir, runtime_dir, routes_config=routes_toml, environ=_clean_env(), config_dir=root / "config") as rt:
            run_ids: list[str] = []
            try:
                with rt.checked_api() as api:
                    root_ans = api.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": "anc-root"})
                    self.assertEqual(root_ans["code"], "started", root_ans)
                    root_id = root_ans["run"]["run_id"]
                    run_ids.append(root_id)

                    gp = api.call(
                        "subagent.spawn",
                        {
                            "parent_run_id": root_id, "thread_id": root_id,
                            "target_engine": "codex", "role": "grandparent", "prompt": "gp-work",
                        },
                    )
                    self.assertEqual(gp["code"], "ok", gp)
                    gp_sub_id, gp_tid, gp_run_id = gp["subagent_id"], gp["child_thread_id"], gp["child_run_id"]
                    self.assertTrue(gp_run_id)
                    run_ids.append(str(gp_run_id))

                    parent = api.call(
                        "subagent.spawn",
                        {
                            "parent_run_id": gp_sub_id, "thread_id": gp_tid,
                            "target_engine": "grok", "role": "parent", "prompt": "parent-work",
                        },
                    )
                    self.assertEqual(parent["code"], "ok", parent)
                    p_sub_id, p_tid, p_run_id = parent["subagent_id"], parent["child_thread_id"], parent["child_run_id"]
                    if p_run_id:
                        run_ids.append(str(p_run_id))

                    # Let grandparent OS subprocess exit naturally; reconciler updates durable registry
                    # out-of-band without pushing an inbound event to SessionStore.
                    stop_flag.write_text("exit\n", encoding="utf-8")
                    deadline = time.monotonic() + 12.0
                    while time.monotonic() < deadline:
                        if rt._daemon.reconcile(gp_run_id).state == "terminated":
                            break
                        time.sleep(0.02)
                    self.assertEqual(rt._daemon.reconcile(gp_run_id).state, "terminated")
                    orch = session_hooks.orchestrator_of(rt.hooks)
                    assert orch is not None
                    gp_before = orch.store.get_subagent(gp_sub_id)
                    self.assertIsNotNone(gp_before)
                    self.assertEqual(gp_before.status, "running")

                    # Full canonical ancestor chain refresh must detect terminal grandparent and refuse spawn.
                    blocked = api.call(
                        "subagent.spawn",
                        {
                            "parent_run_id": p_sub_id, "thread_id": p_tid,
                            "target_engine": "codex", "role": "child", "prompt": "must-refuse",
                        },
                    )
                    self.assertEqual(blocked["code"], "conflict", blocked)
                    self.assertEqual(blocked["detail"], "thread_stopped", blocked)
                    gp_after = orch.store.get_subagent(gp_sub_id)
                    self.assertIsNotNone(gp_after)
                    self.assertNotEqual(gp_after.status, "running")
            finally:
                for rid in reversed(run_ids):
                    rt.control.call("run.stop", {"run_id": rid})
                _wait_runs_settled(rt, *run_ids)


if __name__ == "__main__":
    unittest.main()
