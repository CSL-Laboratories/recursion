"""GV-7 executable probe: cross-family subagents, threads, MCP stdio, and handoff_ms bound."""

from __future__ import annotations

import io
import json
import math
import os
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

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.mcp import __main__ as mcp_entry
from recursion_core.control.mcp import extension_tools
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp.client import McpClient
from recursion_core.control.tests.fakes import FakeKillTree
from recursion_core.control_transport import UnixControlServer
from recursion_core.daemon.control_adapter import DaemonControl, DurableRunRegistry
from recursion_core.events import db as events_db
from recursion_core.events.db import EventStore, StoreError
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.routes._mcp_inject import ENV_CONTROL_SOCKET, ENV_MCP_CONFIG, MCP_MODULE, prepare_engine_mcp
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.codex import CodexAdapter
from recursion_core.routes.engines.recursion_loop import DirectLoopSession
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, claude_ok, codex_script, request as route_req
from recursion_core.sessions import CrossFamilyOrchestrator
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge

CAN_SERVE_UNIX = hasattr(socket, "AF_UNIX") and hasattr(socket, "SO_PEERCRED") and hasattr(os, "geteuid")
HANG_GUARD_S = 15.0


class _FakeDaemonRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[str, object] = {}

    def get(self, run_id: str):
        with self._lock:
            return self._rows[run_id]

    def set_row(self, run_id: str, row: object) -> None:
        with self._lock:
            self._rows[run_id] = row


class _FakeRow:
    def __init__(self, state: str = "active", detail: str = "", unit: str = "u-gv7") -> None:
        self.state = state
        self.detail = detail
        self.unit = unit
        self.stop_requested = False


class _FakeDaemon:
    def __init__(self) -> None:
        self.registry = _FakeDaemonRegistry()
        self.closed = False


class _Win32EventStore(EventStore):
    """Production ``EventStore`` on disk with Windows ``msvcrt`` exclusive file lock."""

    def __init__(self, path, *, clock=None) -> None:
        import msvcrt

        events_db._refuse_sqlite_wal_bug()
        self._setup(os.fspath(path), clock)
        fd = os.open(self._path + ".lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                raise StoreError("store_in_use") from None
            self._lock_fd = fd
            if not os.path.exists(self._path):
                db_fd = os.open(self._path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(db_fd)
            self._reader_path = os.path.realpath(self._path)
            self._open()
        except BaseException:
            self._release_file_lock()
            raise

    def _release_file_lock(self) -> None:
        if self._lock_fd is not None:
            import msvcrt

            fd = self._lock_fd
            self._lock_fd = None
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


def _open_real_event_store(db_path: Path) -> EventStore:
    return EventStore(str(db_path)) if events_db.fcntl is not None else _Win32EventStore(str(db_path))


class _EventStoreControlBridge:
    _CONTROL_DDL = "CREATE TABLE control_runs (run_id TEXT PRIMARY KEY, record TEXT NOT NULL)"

    def __init__(self, store: EventStore) -> None:
        self.store = store
        self.store.register_tables("control", 1, self._CONTROL_DDL)

    def control_put(self, run_id: str, document: str) -> None:
        with self.store.transaction() as tx:
            tx.execute(
                "INSERT OR REPLACE INTO control_runs (run_id, record) VALUES (?, ?)",
                (run_id, document),
            )

    def control_all(self) -> list[tuple[str, str]]:
        return [
            (str(row[0]), str(row[1]))
            for row in self.store.read("SELECT run_id, record FROM control_runs ORDER BY run_id")
        ]


def _percentile(sorted_samples: list[float], q: float) -> float:
    return sorted_samples[max(0, min(len(sorted_samples) - 1, math.ceil(q * len(sorted_samples)) - 1))]


class _FakeStarter:
    def __init__(self) -> None:
        self.results: dict[str, dict] = {}
        self.failures: dict[str, dict] = {}
        self.calls: list[dict] = []

    def __call__(self, params: dict) -> dict:
        self.calls.append(dict(params))
        return {"cgroup": f"/sys/fs/cgroup/gv7/{params['run_id']}"}

    def active(self, _run_id: str) -> bool:
        return False


def _boot_composed_daemon():
    tmp_dir = tempfile.mkdtemp(prefix="gv7-xfam-daemon-")
    store: EventStore | None = None
    composed = None
    ctx = None
    try:
        store = _open_real_event_store(Path(tmp_dir) / "events.sqlite3")
        bridge = _EventStoreControlBridge(store)
        registry = DurableRunRegistry(bridge)
        fake_starter = _FakeStarter()
        api = ControlAPI(registry, FakeKillTree(), fake_starter, clock=time.time)
        fake_daemon = _FakeDaemon()
        composed = control_hooks.compose()
        control = DaemonControl(
            api,
            registry,
            fake_daemon,
            fake_starter,
            Path(tmp_dir),
            hooks=composed,
        )
        ctx = control_hooks.ServiceContext(
            daemon=fake_daemon,
            registry=fake_daemon.registry,
            control_registry=registry,
            control=control,
            store=store,
            state_dir=Path(tmp_dir),
            clock=time.monotonic,
            closing=composed.closing,
        )
        composed.start_services(ctx)
    except BaseException:
        if composed is not None and ctx is not None:
            composed.begin_close()
            composed.finish_close(ctx)
        if store is not None:
            store.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise

    def _shut() -> None:
        try:
            composed.begin_close()
            composed.finish_close(ctx)
        finally:
            try:
                store.close()
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

    return control, composed, fake_daemon, fake_starter, store, _shut


def _make_composed_daemon(test: unittest.TestCase):
    control, composed, fake_daemon, fake_starter, store, shut = _boot_composed_daemon()
    test.addCleanup(shut)
    return control, composed, fake_daemon, fake_starter, store


_SUBPROC_SERVER_SCRIPT = """
import io, os, shutil, sys, tempfile, threading, time
from pathlib import Path
from recursion_core.control import hooks as control_hooks
from recursion_core.control.mcp import __main__ as mcp_entry
from recursion_core.control.tests.fakes import FakeKillTree, make_api
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.sessions import hooks as session_hooks

class _Reg:
    def __init__(self):
        self._lock = threading.Lock()
        self._rows = {}
    def get(self, rid):
        with self._lock:
            return self._rows[rid]
    def set_row(self, rid, row):
        with self._lock:
            self._rows[rid] = row

class _Row:
    def __init__(self, state='active'):
        self.state = state
        self.detail = ''
        self.unit = 'u-sub'
        self.stop_requested = False

class _Daemon:
    def __init__(self):
        self.registry = _Reg()
        self.closed = False

class _Starter:
    def __init__(self):
        self.results = {}
        self.failures = {}
        self.calls = []
    def active(self, _rid):
        return False

tmp = tempfile.mkdtemp(prefix='gv7-mcp-sub-')
try:
    api, reg, _kill, _st = make_api(FakeKillTree())
    daemon = _Daemon()
    starter = _Starter()
    composed = control_hooks.compose()
    control = DaemonControl(api, reg, daemon, starter, Path(tmp), hooks=composed)
    ctx = control_hooks.ServiceContext(
        daemon=daemon, registry=daemon.registry, control_registry=reg, control=control,
        store=None, state_dir=Path(tmp), clock=time.monotonic, closing=composed.closing,
    )
    composed.start_services(ctx)
    orch = session_hooks.orchestrator_of(composed)
    orig_answer = control._answer
    def _auto_complete_answer(method, params, reserved_bytes=0, principal=None):
        ans = orig_answer(method, params, reserved_bytes, principal)
        if method == 'run.start' and isinstance(ans, dict) and ans.get('code') == 'started':
            rid = ans['run']['run_id']
            daemon.registry.set_row(rid, _Row('active'))
        elif method == 'thread.message.send' and isinstance(ans, dict) and ans.get('code') == 'ok':
            to_id = (params or {}).get('to_agent_id', '')
            rec = orch.store.get_subagent(to_id)
            if rec is not None and rec.child_run_id:
                inbox = orch.recv_thread_messages({
                    'thread_id': rec.root_thread_id, 'agent_id': rec.subagent_id, 'timeout_ms': 100,
                })
                heard = inbox['messages'][-1]['body'] if inbox.get('messages') else ''
                starter.results[rec.child_run_id] = {
                    'status': 'ok',
                    'text': f'codex heard: {heard}',
                    'engine': rec.target_engine,
                    'family': rec.target_family,
                }
                daemon.registry.set_row(rec.child_run_id, _Row('terminated'))
        return ans
    control._answer = _auto_complete_answer
    try:
        rc = mcp_entry.main(
            [], environ={}, stdin=sys.stdin.buffer, stdout=sys.stdout.buffer,
            stderr=io.StringIO(), check=lambda _env: control,
        )
    finally:
        composed.begin_close()
        composed.finish_close(ctx)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
raise SystemExit(rc)
"""


class CrossFamilySubagentsAndThreadsProbe(unittest.TestCase):
    def test_composition_sessions_hooks_daemon_bridge_and_tool_tables(self) -> None:
        control, composed, fake_daemon, fake_starter, store = _make_composed_daemon(self)
        self.assertIsInstance(store, EventStore)
        self.assertGreaterEqual(store.epoch, 1)
        orch = session_hooks.orchestrator_of(composed)
        svc = session_hooks.service_of(composed)
        provider = mcp_hooks.provider_of(composed)

        self.assertIsInstance(orch, CrossFamilyOrchestrator)
        self.assertIs(svc.orchestrator, orch)
        self.assertIs(provider.orchestrator, orch)
        self.assertIsInstance(svc._bridge, DaemonSessionsBridge)

        eight = [tool.name for tool in mcp_hooks.composed_tool_table()]
        self.assertEqual(len(eight), 8)
        for name in ("spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"):
            self.assertIn(name, eight)

        ext_table = [tool.name for tool in extension_tools.composed_extension_tool_table(control)]
        self.assertGreaterEqual(len(ext_table), 11)
        for name in ("spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"):
            self.assertIn(name, ext_table)

        started = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root task"})
        self.assertEqual(started["code"], "started", started)
        parent_id = started["run"]["run_id"]
        fake_daemon.registry.set_row(parent_id, _FakeRow("active"))

        spawned = control.call(
            "subagent.spawn",
            {
                "parent_run_id": parent_id,
                "thread_id": parent_id,
                "target_engine": "codex",
                "role": "auditor",
                "prompt": "check cross-family handoff",
            },
        )
        self.assertEqual(spawned["code"], "ok", spawned)
        self.assertEqual((spawned["target_engine"], spawned["target_family"]), ("codex", "openai"))
        sub_id = spawned["subagent_id"]
        child_run_id = spawned["child_run_id"]

        listed = control.call("thread.agents.list", {"thread_id": parent_id})
        self.assertEqual(listed["code"], "ok", listed)
        self.assertEqual({a["engine"] for a in listed["agents"]}, {"claude_code", "codex"})
        self.assertEqual({a["family"] for a in listed["agents"]}, {"anthropic", "openai"})

        sent = control.call(
            "thread.message.send",
            {
                "thread_id": parent_id,
                "from_agent_id": parent_id,
                "to_agent_id": sub_id,
                "body": "inspect slice gv7",
            },
        )
        self.assertEqual(sent["code"], "ok", sent)
        inbox = orch.recv_thread_messages({"thread_id": parent_id, "agent_id": sub_id, "timeout_ms": 500})
        self.assertEqual(inbox["messages"][0]["body"], "inspect slice gv7")

        fake_starter.results[child_run_id] = {"status": "ok", "text": "verified by codex"}
        fake_daemon.registry.set_row(child_run_id, _FakeRow("terminated"))
        awaited = control.call("subagent.await", {"subagent_id": sub_id, "timeout_ms": 2000})
        self.assertEqual((awaited["code"], awaited["status"]), ("ok", "completed"), awaited)
        self.assertEqual(awaited["result"]["text"], "verified by codex")
        persisted = store.read("SELECT run_id FROM control_runs ORDER BY run_id")
        self.assertGreaterEqual(len(persisted), 2)

    def test_live_engine_mcp_injection_config_points_to_active_socket(self) -> None:
        control, _composed, _fake_daemon, _fake_starter, _store = _make_composed_daemon(self)
        sock = "/run/user/1000/recursion/control.sock"
        cfg_dir = tempfile.mkdtemp(prefix="gv9c-xfam-mcp-")
        self.addCleanup(shutil.rmtree, cfg_dir, True)
        clock = FakeClock()

        captured_cc: dict[str, object] = {}

        def _cc_launch(argv, env):
            cfg_path = argv[argv.index("--mcp-config") + 1]
            with open(cfg_path, encoding="ascii") as fh:
                captured_cc["cfg"] = json.loads(fh.read())
            captured_cc["path"] = cfg_path
            captured_cc["env"] = dict(env)
            return claude_ok("mcp-wired")

        cc_adapter = ClaudeCodeAdapter(
            FakeLauncher(_cc_launch, clock), clock, lambda *_: "sk-test", {"PATH": "/usr/bin"},
        )
        cc_req = route_req(engine="claude_code", model="claude-sonnet-4-6", kind="api_key",
                           conn_id="k1", credential_env="ANTHROPIC_API_KEY")
        cc_req["route"]["mcp_socket"] = sock
        cc_req["route"]["mcp_config_dir"] = cfg_dir
        res_cc = cc_adapter.run(cc_req, deadline_at=clock() + 60.0)
        self.assertEqual("ok", res_cc["status"])
        rec = captured_cc["cfg"]["mcpServers"]["recursion"]
        self.assertEqual(sys.executable, rec["command"])
        self.assertEqual(["-m", MCP_MODULE, "--socket", sock], rec["args"])
        self.assertEqual(sock, rec["env"][ENV_CONTROL_SOCKET])
        self.assertEqual(sock, captured_cc["env"][ENV_CONTROL_SOCKET])
        self.assertFalse(os.path.exists(str(captured_cc["path"])))

        cx_launcher = FakeLauncher(lambda argv, env: codex_script("cx-wired"), clock)
        cx_adapter = CodexAdapter(cx_launcher, clock, lambda *_: "sk-test",
                                  {"PATH": "/usr/bin", ENV_CONTROL_SOCKET: sock})
        cx_req = route_req(engine="codex", model="gpt-5")
        cx_req["route"]["mcp_config_dir"] = cfg_dir
        self.assertEqual("ok", cx_adapter.run(cx_req, deadline_at=clock() + 60.0)["status"])
        self.assertTrue(any("mcp_servers.recursion.command=" in a for a in cx_launcher.calls[0]["argv"]))
        self.assertEqual(sock, cx_launcher.calls[0]["env"][ENV_CONTROL_SOCKET])
        self.assertEqual([], os.listdir(cfg_dir))

        loop_session = DirectLoopSession(
            endpoint="http://127.0.0.1:1/v1/chat/completions", model="local-m1", mcp_api=control,
        )
        loop_tools = {t["name"] for t in loop_session.tools}
        self.assertTrue({"spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"} <= loop_tools)
        assert loop_session.mcp_bridge is not None
        listed_via_bridge = loop_session.mcp_bridge.tool_executor("recursion_run_list", {"limit": 5})
        self.assertEqual("ok", listed_via_bridge["code"], listed_via_bridge)

    def test_out_of_process_stdio_mcp_server_cross_family_handoff(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(p for p in (_CORE_ROOT, env.get("PYTHONPATH", "")) if p)
        proc = subprocess.Popen(
            [sys.executable, "-X", "utf8", "-B", "-c", _SUBPROC_SERVER_SCRIPT],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        def _cleanup_proc() -> None:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    stream.close()
                except OSError:
                    pass

        self.addCleanup(_cleanup_proc)
        client = McpClient(proc.stdout, proc.stdin)
        self.addCleanup(client.close)

        init = client.open(deadline_s=5.0)
        self.assertEqual(init["protocolVersion"], "2025-06-18")
        names = {t["name"] for t in client.list_tools(deadline_s=5.0)}
        self.assertTrue(
            {"spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"} <= names,
            names,
        )

        root = client.call_tool(
            "recursion_run_start",
            {"tenant": "t1", "engine": "claude_code", "prompt": "coordinate cross-family"},
        )
        self.assertFalse(root["isError"], root)
        parent_id = root["structuredContent"]["run"]["run_id"]

        spawned = client.call_tool(
            "spawn_subagent",
            {
                "parent_run_id": parent_id,
                "thread_id": parent_id,
                "target_engine": "codex",
                "role": "verifier",
                "prompt": "audit output",
            },
        )
        self.assertFalse(spawned["isError"], spawned)
        sub_id = spawned["structuredContent"]["subagent_id"]
        self.assertEqual(spawned["structuredContent"]["target_family"], "openai")

        listed = client.call_tool("list_thread_agents", {"thread_id": parent_id})
        self.assertFalse(listed["isError"], listed)
        self.assertEqual({a["engine"] for a in listed["structuredContent"]["agents"]}, {"claude_code", "codex"})

        sent = client.call_tool(
            "send_thread_message",
            {
                "thread_id": parent_id,
                "from_agent_id": parent_id,
                "to_agent_id": sub_id,
                "body": "cross-family ping",
            },
        )
        self.assertFalse(sent["isError"], sent)

        awaited = client.call_tool("await_subagent", {"subagent_id": sub_id, "timeout_ms": 3000})
        self.assertFalse(awaited["isError"], awaited)
        self.assertEqual(awaited["structuredContent"]["status"], "completed")
        self.assertEqual(awaited["structuredContent"]["result"]["text"], "codex heard: cross-family ping")

        client.close()
        self.assertEqual(proc.wait(timeout=5), 0)

    @unittest.skipUnless(CAN_SERVE_UNIX, "requires POSIX AF_UNIX and SO_PEERCRED")
    def test_posix_cli_module_mcp_stdio_over_unix_socket(self) -> None:
        control, _composed, fake_daemon, fake_starter, _store = _make_composed_daemon(self)
        runtime_dir = tempfile.mkdtemp(prefix="gv7-xfam-unix-")
        self.addCleanup(shutil.rmtree, runtime_dir, True)
        sock_dir = os.path.join(runtime_dir, "recursion")

        def _handle(message, _conn):
            if message.get("op") != "control":
                return {"ok": False, "error": {"code": "unknown_op"}}
            return {
                "ok": True,
                "result": control._answer(message["method"], message.get("params"), 0, control_hooks.OWNER),
            }

        unix_srv = UnixControlServer(sock_dir, _handle)
        unix_srv.start()
        self.addCleanup(unix_srv.close)

        marker = os.path.join(sock_dir, "gui-device-token")
        fd = os.open(marker, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, b"gv7-token\n")
        finally:
            os.close(fd)

        with prepare_engine_mcp("claude_code", {"route": {"mcp_socket": unix_srv.path}}, {}) as mcp_inj:
            assert mcp_inj.config_path is not None
            with open(mcp_inj.config_path, encoding="ascii") as fh:
                server_cfg = json.loads(fh.read())["mcpServers"]["recursion"]
            env = dict(os.environ)
            env.update(server_cfg["env"])
            env["PYTHONPATH"] = os.pathsep.join(p for p in (_CORE_ROOT, env.get("PYTHONPATH", "")) if p)
            proc = subprocess.Popen(
                [server_cfg["command"], *server_cfg["args"]],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

            def _cleanup_proc() -> None:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=5)
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    try:
                        stream.close()
                    except OSError:
                        pass

            self.addCleanup(_cleanup_proc)
            client = McpClient(proc.stdout, proc.stdin)
            self.addCleanup(client.close)
            client.open(deadline_s=5.0)
            names = {t["name"] for t in client.list_tools(deadline_s=5.0)}
            self.assertTrue({"spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"} <= names)

            root = client.call_tool("recursion_run_start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})
            parent_id = root["structuredContent"]["run"]["run_id"]
            fake_daemon.registry.set_row(parent_id, _FakeRow("active"))

            spawned = client.call_tool(
                "spawn_subagent",
                {
                    "parent_run_id": parent_id,
                    "thread_id": parent_id,
                    "target_engine": "codex",
                    "role": "checker",
                    "prompt": "verify unix mcp",
                },
            )
            self.assertFalse(spawned["isError"], spawned)
            sub_id = spawned["structuredContent"]["subagent_id"]
            child_run_id = spawned["structuredContent"]["child_run_id"]
            fake_starter.results[child_run_id] = {"status": "ok", "text": "unix ok"}
            fake_daemon.registry.set_row(child_run_id, _FakeRow("terminated"))
            awaited = client.call_tool("await_subagent", {"subagent_id": sub_id, "timeout_ms": 2000})
            self.assertEqual(awaited["structuredContent"]["status"], "completed")

            client.close()
            self.assertEqual(proc.wait(timeout=5), 0)

    def test_hyperopt_cross_family_handoff_ms_bound(self) -> None:
        swarms = 5
        handoffs_per_swarm = 10
        sample_count = swarms * handoffs_per_swarm
        rounds = 1
        samples_ms: list[float] = []

        for swarm_i in range(swarms):
            control, composed, fake_daemon, _fake_starter, store, shut_daemon = _boot_composed_daemon()
            try:
                self.assertIsInstance(store, EventStore)
                orch = session_hooks.orchestrator_of(composed)

                c2s_r, c2s_w = os.pipe()
                s2c_r, s2c_w = os.pipe()
                server_in = os.fdopen(c2s_r, "rb")
                server_out = os.fdopen(s2c_w, "wb")
                client_in = os.fdopen(s2c_r, "rb")
                client_out = os.fdopen(c2s_w, "wb")
                served = threading.Event()

                def _serve(ctrl=control, s_in=server_in, s_out=server_out, done=served) -> None:
                    try:
                        mcp_entry.main(
                            [], environ={}, stdin=s_in, stdout=s_out,
                            stderr=io.StringIO(), check=lambda _env: ctrl,
                        )
                    finally:
                        done.set()

                srv_thread = threading.Thread(target=_serve, name=f"gv7-xfam-pipe-{swarm_i}", daemon=True)
                srv_thread.start()
                client = McpClient(client_in, client_out)
                try:
                    client.open(deadline_s=5.0)
                    root = client.call_tool(
                        "recursion_run_start",
                        {"tenant": "t1", "engine": "claude_code", "prompt": f"bench-root-{swarm_i}"},
                    )
                    self.assertFalse(root["isError"], root)
                    parent_id = root["structuredContent"]["run"]["run_id"]
                    fake_daemon.registry.set_row(parent_id, _FakeRow("active"))

                    def _one_handoff(tag: str) -> float:
                        t0 = time.perf_counter()
                        sp = client.call_tool(
                            "spawn_subagent",
                            {
                                "parent_run_id": parent_id,
                                "thread_id": parent_id,
                                "target_engine": "codex",
                                "role": "worker",
                                "prompt": tag,
                            },
                        )
                        self.assertFalse(sp["isError"], sp)
                        sub_id = sp["structuredContent"]["subagent_id"]
                        msg = client.call_tool(
                            "send_thread_message",
                            {
                                "thread_id": parent_id,
                                "from_agent_id": parent_id,
                                "to_agent_id": sub_id,
                                "body": f"payload-{tag}",
                            },
                        )
                        self.assertFalse(msg["isError"], msg)
                        inbox = orch.recv_thread_messages({"thread_id": parent_id, "agent_id": sub_id, "timeout_ms": 500})
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        self.assertEqual(len(inbox["messages"]), 1)
                        return elapsed_ms

                    if swarm_i == 0:
                        for w_i in range(2):
                            _one_handoff(f"warm-{w_i}")

                    for idx in range(handoffs_per_swarm):
                        samples_ms.append(_one_handoff(f"handoff-{swarm_i}-{idx}"))
                finally:
                    client.close()
                    served.wait(HANG_GUARD_S)
                    srv_thread.join(timeout=HANG_GUARD_S)
                    for stream in (server_out, server_in, client_out, client_in):
                        try:
                            stream.close()
                        except OSError:
                            pass
            finally:
                shut_daemon()

        samples_ms.sort()
        p95_ms = _percentile(samples_ms, 0.95)
        median_ms = samples_ms[len(samples_ms) // 2]
        limit_ms = 25.0
        metrics = {
            "probe": "cross_family_subagents_and_threads",
            "metric": "handoff_ms",
            "value": round(p95_ms, 3),
            "p95_ms": round(p95_ms, 3),
            "median_ms": round(median_ms, 3),
            "limit": limit_ms,
            "unit": "ms",
            "samples": sample_count,
            "warmups": 2,
            "rounds": rounds,
            "passed": p95_ms <= limit_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertLessEqual(p95_ms, limit_ms, f"handoff_ms p95={p95_ms:.3f}ms exceeded {limit_ms}ms")


if __name__ == "__main__":
    unittest.main()
