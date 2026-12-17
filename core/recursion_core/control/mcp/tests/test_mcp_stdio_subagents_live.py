"""Live tests for out-of-process / stdio MCP subagents, threads, and harness extensions.

Verifies ``control/mcp/__main__.py`` and ``control/mcp/hooks.py`` wired against a real composed
``DaemonControl`` + ``control.hooks.compose()`` + ``SessionsService`` + ``MCPOrchestrationService``:

* Cross-OS live stdio pipe test driving ``entry.main`` with ``McpClient``: advertises all 11
  core tools plus dynamic granted-plugin tools and executes live ``recursion_run_start``,
  ``spawn_subagent``, ``list_thread_agents``, ``send_thread_message``, ``await_subagent``,
  ``recursion_codemode_run_cell``, ``recursion_plugin_tool_call``, dynamic plugin tools, and
  ``recursion_mcp_client_call`` through the daemon's real control path.
* Measures live MCP subagent handoff latency (``handoff_ms``).
* Security and lifecycle gates: refuses ``RELAYED_PEER``, refuses run-unit peers, refuses calls
  after ``begin_close()``, and detaches ``_answer`` cleanly on ``stop_services()``.
* Linux real-subprocess + Unix control socket + ``DeviceDoor`` marker test verifying
  ``python -m recursion_core.control.mcp`` auto-enables extensions against a composed daemon
  while staying at the four legacy tools against bare legacy listeners.
"""

from __future__ import annotations

import io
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

import recursion_core
from recursion_core.control import hooks as control_hooks
from recursion_core.control.mcp import __main__ as entry
from recursion_core.control.mcp import extension_tools, hooks as mcp_hooks, server, socket_check
from recursion_core.control.mcp._ext_dispatch import AllowlistedMcpServer
from recursion_core.control.mcp.client import McpClient
from recursion_core.control.tests.fakes import FakeKillTree, make_api
from recursion_core.control_transport import UnixControlServer
from recursion_core.daemon.control_adapter import RELAYED_PEER, DaemonControl
from recursion_core.plugin_host import polyglot_abi

CAN_SERVE = hasattr(socket, "AF_UNIX") and hasattr(socket, "SO_PEERCRED") and hasattr(os, "geteuid")
CORE_ROOT = str(Path(recursion_core.__file__).resolve().parent.parent)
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
    def __init__(self, state: str = "active", detail: str = "", unit: str = "u-1") -> None:
        self.state = state
        self.detail = detail
        self.unit = unit
        self.stop_requested = False


class _FakeDaemon:
    def __init__(self) -> None:
        self.registry = _FakeDaemonRegistry()
        self.closed = False


class _FakeStarter:
    def __init__(self) -> None:
        self.results: dict[str, dict] = {}
        self.failures: dict[str, dict] = {}
        self.calls: list[dict] = []

    def active(self, _run_id: str) -> bool:
        return False


def _make_composed_daemon(test: unittest.TestCase):
    """Compose a real DaemonControl with control.hooks.compose() (Sessions + MCP services)."""

    tmp_dir = tempfile.mkdtemp(prefix="mcp-stdio-daemon-")
    test.addCleanup(shutil.rmtree, tmp_dir, True)
    api, registry, _kill, _starter = make_api(FakeKillTree())
    fake_daemon = _FakeDaemon()
    fake_starter = _FakeStarter()
    composed = control_hooks.compose()
    control = DaemonControl(
        api,
        registry,
        fake_daemon,
        fake_starter,
        Path(tmp_dir),
        hooks=composed,
    )
    context = control_hooks.ServiceContext(
        daemon=fake_daemon,
        registry=fake_daemon.registry,
        control_registry=registry,
        control=control,
        store=None,
        state_dir=Path(tmp_dir),
        clock=time.monotonic,
        closing=composed.closing,
    )
    composed.start_services(context)

    def _shut() -> None:
        composed.begin_close()
        composed.finish_close(context)

    test.addCleanup(_shut)
    return control, composed, context, fake_daemon, fake_starter, tmp_dir


def _make_pipe_ext_factory():
    class _PeerAPI:
        def call(self, method: str, params: dict | None = None) -> dict:
            return {"code": "ok", "runs": [{"run_id": "remote-r1", "state": "running"}]}

    peer_api = _PeerAPI()

    def _factory():
        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        s_in = os.fdopen(c2s_r, "rb")
        s_out = os.fdopen(s2c_w, "wb")
        c_in = os.fdopen(s2c_r, "rb")
        c_out = os.fdopen(c2s_w, "wb")
        done = threading.Event()

        def _run() -> None:
            try:
                server.serve(peer_api, s_in, s_out)
            finally:
                done.set()

        t = threading.Thread(target=_run, name="stdio-ext-peer", daemon=True)
        t.start()

        def _tear_down() -> None:
            done.wait(HANG_GUARD_S)
            t.join(timeout=HANG_GUARD_S)
            for stream in (s_out, s_in):
                try:
                    stream.close()
                except OSError:
                    pass

        return c_in, c_out, _tear_down

    return _factory


class StdioComposedDaemonLiveTest(unittest.TestCase):
    def test_stdio_entry_serves_subagents_threads_and_all_extensions_over_live_daemon(self) -> None:
        control, composed, _ctx, fake_daemon, fake_starter, _tmp = _make_composed_daemon(self)
        provider = mcp_hooks.provider_of(composed)
        provider.runtime.plugins.register_tool(
            plugin_id="alpha",
            tool_name="echo",
            handler=lambda args: {"echo": args["msg"]},
            declaration=polyglot_abi.Declaration(needs=("text.read",)),
            grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
            title="Alpha echo",
            description="Echoes a short string.",
            input_schema={
                "type": "object",
                "properties": {"msg": {"type": "string", "minLength": 1}},
                "required": ["msg"],
                "additionalProperties": False,
            },
        )
        provider.runtime.mcp_client.register_server(
            AllowlistedMcpServer(server_id="peer-1", transport="pipe", stream_factory=_make_pipe_ext_factory())
        )

        # Connect McpClient directly to entry.main() over real OS pipes.
        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        server_in = os.fdopen(c2s_r, "rb")
        server_out = os.fdopen(s2c_w, "wb")
        client_in = os.fdopen(s2c_r, "rb")
        client_out = os.fdopen(c2s_w, "wb")
        stderr_buf = io.StringIO()
        exit_codes: list[int] = []
        served = threading.Event()

        def _run_entry() -> None:
            try:
                code = entry.main(
                    [],
                    environ={},
                    stdin=server_in,
                    stdout=server_out,
                    stderr=stderr_buf,
                    check=lambda _env: control,
                )
                exit_codes.append(code)
            finally:
                served.set()

        srv_thread = threading.Thread(target=_run_entry, name="mcp-entry-live", daemon=True)
        srv_thread.start()
        client = McpClient(client_in, client_out)

        def _cleanup_pipes() -> None:
            client.close()
            served.wait(HANG_GUARD_S)
            srv_thread.join(timeout=HANG_GUARD_S)
            for stream in (server_out, server_in, client_out, client_in):
                try:
                    stream.close()
                except OSError:
                    pass

        self.addCleanup(_cleanup_pipes)

        init = client.open(deadline_s=5.0)
        self.assertEqual("2025-06-18", init["protocolVersion"])
        tool_names = [t["name"] for t in client.list_tools(deadline_s=5.0)]
        expected = {
            "recursion_run_list",
            "recursion_run_status",
            "recursion_run_start",
            "recursion_run_stop",
            "spawn_subagent",
            "await_subagent",
            "list_thread_agents",
            "send_thread_message",
            "recursion_codemode_run_cell",
            "recursion_plugin_tool_call",
            "recursion_mcp_client_call",
            "plugin_alpha_echo",
        }
        self.assertEqual(expected, set(tool_names))

        # 1. Start parent root run through legacy MCP verb -> auto-hydrated into SessionsService.
        root = client.call_tool(
            "recursion_run_start",
            {"tenant": "t1", "engine": "codex", "prompt": "orchestrate research"},
        )
        self.assertFalse(root["isError"])
        parent_run_id = root["structuredContent"]["run"]["run_id"]
        fake_daemon.registry.set_row(parent_run_id, _FakeRow("active"))

        # 2. Spawn cross-family child subagent (claude_code from codex root) & measure handoff_ms.
        t0 = time.perf_counter()
        spawned = client.call_tool(
            "spawn_subagent",
            {
                "parent_run_id": parent_run_id,
                "thread_id": parent_run_id,
                "target_engine": "claude_code",
                "role": "verifier",
                "prompt": "verify invariants",
            },
        )
        handoff_ms = (time.perf_counter() - t0) * 1000.0
        self.assertFalse(spawned["isError"], spawned)
        spawn_body = spawned["structuredContent"]
        self.assertEqual("ok", spawn_body["code"])
        sub_id = spawn_body["subagent_id"]
        child_run_id = spawn_body["child_run_id"]
        self.assertTrue(child_run_id)
        self.assertEqual("claude_code", spawn_body["target_engine"])
        self.assertEqual("anthropic", spawn_body["target_family"])
        # Generous non-flaky CI threshold; locally measured handoff_ms is well under 25.0 ms.
        self.assertLess(handoff_ms, 250.0)

        # 3. List thread agents across families.
        listed = client.call_tool("list_thread_agents", {"thread_id": parent_run_id})
        self.assertFalse(listed["isError"])
        agents = listed["structuredContent"]["agents"]
        self.assertEqual(2, len(agents))
        self.assertEqual({"codex", "claude_code"}, {a["engine"] for a in agents})

        # 4. Send cross-family thread message between root and child subagent.
        sent = client.call_tool(
            "send_thread_message",
            {
                "thread_id": parent_run_id,
                "from_agent_id": parent_run_id,
                "to_agent_id": sub_id,
                "body": "check edge case 42",
            },
        )
        self.assertFalse(sent["isError"])
        self.assertEqual("ok", sent["structuredContent"]["code"])

        # 5. Mark child daemon run terminated with result and await_subagent over live MCP stdio.
        fake_starter.results[child_run_id] = {"status": "ok", "text": "all invariants hold"}
        fake_daemon.registry.set_row(child_run_id, _FakeRow("terminated"))
        awaited = client.call_tool("await_subagent", {"subagent_id": sub_id, "timeout_ms": 2000})
        self.assertFalse(awaited["isError"], awaited)
        await_body = awaited["structuredContent"]
        self.assertEqual("ok", await_body["code"])
        self.assertEqual("completed", await_body["status"])
        self.assertEqual("all invariants hold", await_body["result"]["text"])

        # 6. Live harness extension tools over the same MCP stdio session.
        cm = client.call_tool(
            "recursion_codemode_run_cell",
            {"source": "result = {'sum': sum(inputs['v'])}", "inputs": {"v": [3, 4]}, "grants": "kv.v"},
        )
        self.assertFalse(cm["isError"])
        self.assertEqual({"sum": 7}, cm["structuredContent"]["result"])

        dyn_pl = client.call_tool("plugin_alpha_echo", {"msg": "live-dynamic"})
        self.assertFalse(dyn_pl["isError"])
        self.assertEqual({"echo": "live-dynamic"}, dyn_pl["structuredContent"]["result"])

        gen_pl = client.call_tool(
            "recursion_plugin_tool_call",
            {"plugin_id": "alpha", "tool_name": "echo", "arguments": {"msg": "live-generic"}},
        )
        self.assertFalse(gen_pl["isError"])
        self.assertEqual({"echo": "live-generic"}, gen_pl["structuredContent"]["result"])

        ext = client.call_tool(
            "recursion_mcp_client_call",
            {"server_id": "peer-1", "action": "call_tool", "tool_name": "recursion_run_list", "arguments": {}},
        )
        self.assertFalse(ext["isError"])
        self.assertEqual(
            "remote-r1",
            ext["structuredContent"]["result"]["structuredContent"]["runs"][0]["run_id"],
        )

        # Clean EOF shutdown returns exit status 0.
        client.close()
        self.assertTrue(served.wait(HANG_GUARD_S))
        self.assertEqual([0], exit_codes)

    def test_socket_method_security_and_lifecycle_detach(self) -> None:
        control, composed, ctx, _daemon, _starter, _tmp = _make_composed_daemon(self)
        # RELAYED_PEER is refused on every socket extension / orchestration method.
        for method in sorted(mcp_hooks.SOCKET_METHODS):
            refused = control._answer(method, {}, 0, RELAYED_PEER)
            self.assertEqual({"code": "scope_refused", "detail": "relayed"}, refused, method)

        # Peer inside a run unit is refused by hooks.authorize.
        run_unit_peer = control_hooks.Principal("owner", "local", in_run_unit=True)
        unit_refused = control._answer("ext.codemode.run", {"source": "result = 1"}, 0, run_unit_peer)
        self.assertEqual("scope_refused", unit_refused["code"])

        # After begin_close(), gate refuses new socket extension calls cleanly.
        composed.begin_close()
        closing = control.call("ext.codemode.run", {"source": "result = 1"})
        self.assertEqual({"code": "unavailable", "detail": "daemon_closing"}, closing)

        # After finish_close(), _answer is cleanly detached so control reverts to base behavior.
        composed.finish_close(ctx)
        self.assertFalse(hasattr(control, "_mcp_provider"))
        after_stop = control.call("ext.codemode.run", {"source": "result = 1"})
        self.assertEqual("method_unknown", after_stop["code"])

    def test_extensions_enabled_override_and_legacy_socket_preservation(self) -> None:
        dummy_sock = socket_check.CheckedSocketAPI("/nonexistent/recursion/control.sock")
        # Bare legacy socket without marker files keeps legacy 4-tool mode.
        self.assertFalse(extension_tools.extensions_enabled(dummy_sock, environ={}))
        # Explicit environment overrides win.
        self.assertTrue(
            extension_tools.extensions_enabled(dummy_sock, environ={extension_tools.EXTENSIONS_ENV: "1"})
        )
        self.assertFalse(
            extension_tools.extensions_enabled(object(), environ={extension_tools.EXTENSIONS_ENV: "0"})
        )
        # In-process APIs default to enabled.
        self.assertTrue(extension_tools.extensions_enabled(object(), environ={}))


@unittest.skipUnless(CAN_SERVE, "requires AF_UNIX, SO_PEERCRED and os.geteuid (POSIX/Linux)")
class OutOfProcessUnixSocketMcpLiveTest(unittest.TestCase):
    def test_subprocess_mcp_auto_enables_against_composed_daemon_socket(self) -> None:
        control, composed, _ctx, fake_daemon, fake_starter, _tmp = _make_composed_daemon(self)
        provider = mcp_hooks.provider_of(composed)
        provider.runtime.plugins.register_tool(
            plugin_id="unixdemo",
            tool_name="upper",
            handler=lambda args: {"text": args["text"].upper()},
            declaration=polyglot_abi.Declaration(needs=("text.read",)),
            grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
            input_schema={
                "type": "object",
                "properties": {"text": {"type": "string", "minLength": 1}},
                "required": ["text"],
                "additionalProperties": False,
            },
        )

        runtime_dir = tempfile.mkdtemp(prefix="mcp-unix-live-")
        self.addCleanup(shutil.rmtree, runtime_dir, True)
        sock_dir = os.path.join(runtime_dir, "recursion")

        def _handle(message, conn):
            if message.get("op") != "control":
                return {"ok": False, "error": {"code": "unknown_op"}}
            return {
                "ok": True,
                "result": control._answer(
                    message["method"], message.get("params"), 0, control_hooks.OWNER
                ),
            }

        unix_srv = UnixControlServer(sock_dir, _handle)
        unix_srv.start()
        self.addCleanup(unix_srv.close)

        # Publish owner-only gui-device-token marker (identical to compose_control -> DeviceDoor.publish).
        marker = os.path.join(sock_dir, "gui-device-token")
        fd = os.open(marker, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, b"test-device-token\n")
        finally:
            os.close(fd)

        env = dict(os.environ)
        env["XDG_RUNTIME_DIR"] = runtime_dir
        env["PYTHONPATH"] = os.pathsep.join(p for p in (CORE_ROOT, env.get("PYTHONPATH", "")) if p)
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "recursion_core.control.mcp"],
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
        names = [t["name"] for t in client.list_tools(deadline_s=5.0)]
        self.assertIn("spawn_subagent", names)
        self.assertIn("recursion_codemode_run_cell", names)
        self.assertIn("plugin_unixdemo_upper", names)

        # Full out-of-process subagent + extension calls over the real Unix socket.
        root = client.call_tool(
            "recursion_run_start",
            {"tenant": "t1", "engine": "codex", "prompt": "root"},
        )
        parent_id = root["structuredContent"]["run"]["run_id"]
        fake_daemon.registry.set_row(parent_id, _FakeRow("active"))

        spawned = client.call_tool(
            "spawn_subagent",
            {
                "parent_run_id": parent_id,
                "thread_id": parent_id,
                "target_engine": "gemini_cli",
                "role": "analyst",
                "prompt": "analyze output",
            },
        )
        self.assertFalse(spawned["isError"])
        self.assertEqual("gemini_cli", spawned["structuredContent"]["target_engine"])

        upper = client.call_tool("plugin_unixdemo_upper", {"text": "hello"})
        self.assertFalse(upper["isError"])
        self.assertEqual({"text": "HELLO"}, upper["structuredContent"]["result"])

        cell = client.call_tool(
            "recursion_codemode_run_cell",
            {"source": "result = 21 * 2"},
        )
        self.assertFalse(cell["isError"])
        self.assertEqual(42, cell["structuredContent"]["result"])

        client.close()
        self.assertEqual(0, proc.wait(timeout=5))


if __name__ == "__main__":
    unittest.main()
