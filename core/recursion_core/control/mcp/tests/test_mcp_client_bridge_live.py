"""Live tests for ExternalMcpBridge, extension load latency, and free-threaded concurrency.

Exercises:
* ``recursion_mcp_client_call`` over allowlisted pipe and stdio subprocess transports using the
  live ``control.mcp.client.McpClient`` session core
* Default-deny refusal of unlisted servers, non-allowlisted tools, and unsafe transports
* Measured extension tool table + capability admission latency (``load_ms``)
* Multi-threaded concurrent dispatch across Code-Mode, plugin tools, and external MCP client
  under CPython 3.12 and free-threaded CPython 3.14t (``-X gil=0``).
"""

from __future__ import annotations

import os
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import recursion_core
from recursion_core.control import recovery
from recursion_core.control.mcp import extension_tools, server
from recursion_core.control.mcp._ext_dispatch import (
    AllowlistedMcpServer,
    ExtensionRuntime,
    validate_server_target,
)
from recursion_core.plugin_host import polyglot_abi

CORE_ROOT = str(Path(recursion_core.__file__).resolve().parent.parent)
HANG_GUARD_S = 15.0


def _make_pipe_mcp_server_factory(api_answer: dict | None = None):
    """Build a stream_factory spawning an in-process Control MCP server over real os.pipe()."""

    class _StubAPI:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict | None]] = []

        def call(self, method: str, params: dict | None = None) -> dict:
            self.calls.append((method, params))
            if api_answer is not None:
                return dict(api_answer)
            return {"code": "ok", "runs": [{"run_id": "ext-run-1", "state": "running"}]}

    api = _StubAPI()

    def _factory():
        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        server_in = os.fdopen(c2s_r, "rb")
        server_out = os.fdopen(s2c_w, "wb")
        client_in = os.fdopen(s2c_r, "rb")
        client_out = os.fdopen(c2s_w, "wb")
        done = threading.Event()

        def _serve() -> None:
            try:
                server.serve(api, server_in, server_out)
            finally:
                done.set()

        thread = threading.Thread(target=_serve, name="ext-mcp-peer", daemon=True)
        thread.start()

        def _tear_down() -> None:
            done.wait(HANG_GUARD_S)
            thread.join(timeout=HANG_GUARD_S)
            for stream in (server_out, server_in):
                try:
                    stream.close()
                except OSError:
                    pass

        return client_in, client_out, _tear_down

    return api, _factory


class ExternalMcpClientBridgeLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.runtime = ExtensionRuntime()
        self.addCleanup(self.runtime.close)
        self.dispatcher = extension_tools.make_dispatcher(runtime=self.runtime)

    def test_allowlisted_pipe_mcp_server_list_and_call_roundtrip(self) -> None:
        peer_api, factory = _make_pipe_mcp_server_factory()
        self.runtime.mcp_client.register_server(
            AllowlistedMcpServer(
                server_id="local-peer",
                transport="pipe",
                stream_factory=factory,
                allowed_tools=frozenset({"recursion_run_list"}),
            )
        )
        listed = self.dispatcher(
            None,
            "recursion_mcp_client_call",
            {"server_id": "local-peer", "action": "list_tools"},
        )
        self.assertFalse(listed["isError"])
        list_body = listed["structuredContent"]
        self.assertEqual("ok", list_body["code"])
        self.assertEqual("2025-06-18", list_body["protocol_version"])
        self.assertIn("recursion_run_list", [t["name"] for t in list_body["tools"]])

        called = self.dispatcher(
            None,
            "recursion_mcp_client_call",
            {
                "server_id": "local-peer",
                "action": "call_tool",
                "tool_name": "recursion_run_list",
                "arguments": {},
            },
        )
        self.assertFalse(called["isError"])
        call_body = called["structuredContent"]
        self.assertEqual("ok", call_body["code"])
        self.assertEqual(
            "ext-run-1",
            call_body["result"]["structuredContent"]["runs"][0]["run_id"],
        )
        self.assertEqual([], call_body["records"])
        self.assertEqual(1, len(peer_api.calls))

        blocked_tool = self.dispatcher(
            None,
            "recursion_mcp_client_call",
            {
                "server_id": "local-peer",
                "action": "call_tool",
                "tool_name": "recursion_run_stop",
                "arguments": {"run_id": "ext-run-1"},
            },
        )
        self.assertTrue(blocked_tool["isError"])
        self.assertEqual("tool_not_allowlisted", blocked_tool["structuredContent"]["reason"])

    def test_allowlisted_stdio_subprocess_mcp_server_roundtrip(self) -> None:
        boot = (
            "import sys\n"
            "from recursion_core.control.mcp import server\n"
            "class A:\n"
            "    def call(self, m, p=None):\n"
            "        return {'code': 'ok', 'runs': [{'run_id': 'sub-1', 'state': 'ended'}]}\n"
            "server.serve(A(), sys.stdin.buffer, sys.stdout.buffer)\n"
        )
        self.runtime.mcp_client.register_server(
            AllowlistedMcpServer(
                server_id="subproc-mcp",
                transport="stdio",
                command=(sys.executable, "-B", "-c", boot),
                env_overrides={"PYTHONPATH": CORE_ROOT},
                max_deadline_s=10.0,
            )
        )
        res = self.dispatcher(
            None,
            "recursion_mcp_client_call",
            {
                "server_id": "subproc-mcp",
                "action": "call_tool",
                "tool_name": "recursion_run_list",
                "arguments": {},
                "deadline_ms": 10000,
            },
        )
        self.assertFalse(res["isError"])
        body = res["structuredContent"]
        self.assertEqual("ok", body["code"])
        self.assertEqual("sub-1", body["result"]["structuredContent"]["runs"][0]["run_id"])

    def test_refuses_unlisted_servers_and_unsafe_transports(self) -> None:
        unlisted = self.dispatcher(
            None,
            "recursion_mcp_client_call",
            {"server_id": "unlisted-remote", "action": "list_tools"},
        )
        self.assertTrue(unlisted["isError"])
        self.assertEqual("address_refused", unlisted["structuredContent"]["code"])
        self.assertEqual("server_not_allowlisted", unlisted["structuredContent"]["reason"])
        self.assertTrue(unlisted["structuredContent"]["errors"][0]["recovery"])

        override = self.runtime.mcp_client.call(
            {"server_id": "x", "transport": "http", "url": "http://127.0.0.1:9999"}
        )
        self.assertEqual("address_refused", override["code"])
        self.assertEqual("unsafe_transport", override["reason"])
        self.assertTrue(override["errors"][0]["recovery"])

        for bad in (
            AllowlistedMcpServer("bad-http", transport="http"),
            AllowlistedMcpServer("bad-rel", transport="stdio", command=("python3", "-m", "x")),
            AllowlistedMcpServer(
                "bad-shell",
                transport="stdio",
                command=(os.path.join(os.path.dirname(sys.executable), "bash"), "-c", "true"),
            ),
            AllowlistedMcpServer(
                "bad-cmd",
                transport="stdio",
                command=(os.path.join(os.path.dirname(sys.executable), "cmd.exe"), "/c", "echo"),
            ),
        ):
            with self.assertRaises(ValueError):
                validate_server_target(bad)


class ExtensionPerformanceAndConcurrencyTest(unittest.TestCase):
    def test_extension_tool_table_and_capability_load_ms(self) -> None:
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        for idx in range(8):
            runtime.plugins.register_tool(
                plugin_id=f"p{idx}",
                tool_name="echo",
                handler=lambda args, idx=idx: {"idx": idx, "v": args.get("v", "")},
                declaration=polyglot_abi.Declaration(needs=(f"cap.read_{idx}",)),
                grant=polyglot_abi.HostGrant(capabilities=(f"cap.read_{idx}",)),
            )
        extension_tools.composed_extension_tool_table(runtime=runtime)
        samples_ms: list[float] = []
        for _ in range(25):
            t0 = time.perf_counter()
            table = extension_tools.composed_extension_tool_table(runtime=runtime)
            polyglot_abi.admit(
                polyglot_abi.Declaration(needs=("cap.read_0",)),
                polyglot_abi.HostGrant(capabilities=("cap.read_0",)),
            ).check_use("cap.read_0")
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
            self.assertEqual(19, len(table))
        samples_ms.sort()
        median_ms = samples_ms[len(samples_ms) // 2]
        # Generous non-flaky CI ceiling (local measured median is well under 15.0 ms).
        self.assertLess(median_ms, 150.0)

    def test_concurrent_multithreaded_extension_dispatch_is_safe(self) -> None:
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        runtime.plugins.register_tool(
            plugin_id="mt",
            tool_name="double",
            handler=lambda args: {"n": args["n"] * 2},
            declaration=polyglot_abi.Declaration(needs=("math.compute",)),
            grant=polyglot_abi.HostGrant(capabilities=("math.compute",)),
            input_schema={
                "type": "object",
                "properties": {"n": {"type": "integer"}},
                "required": ["n"],
                "additionalProperties": False,
            },
        )
        _, factory = _make_pipe_mcp_server_factory()
        runtime.mcp_client.register_server(
            AllowlistedMcpServer(server_id="mt-peer", transport="pipe", stream_factory=factory)
        )
        table = extension_tools.composed_extension_tool_table(runtime=runtime)
        dispatcher = extension_tools.make_dispatcher(runtime=runtime, tools=table)

        def _worker(i: int) -> tuple[int, int, str]:
            cm = dispatcher(
                None,
                "recursion_codemode_run_cell",
                {"source": "result = inputs['x'] + 1", "inputs": {"x": i}, "grants": "kv.x"},
            )
            pl = dispatcher(None, "plugin_mt_double", {"n": i})
            ext = dispatcher(
                None,
                "recursion_mcp_client_call",
                {"server_id": "mt-peer", "action": "list_tools"},
            )
            return (
                cm["structuredContent"]["result"],
                pl["structuredContent"]["result"]["n"],
                ext["structuredContent"]["code"],
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_worker, range(16)))
        for idx, (cm_val, pl_val, ext_code) in enumerate(results):
            self.assertEqual(idx + 1, cm_val)
            self.assertEqual(idx * 2, pl_val)
            self.assertEqual("ok", ext_code)

    def test_stalled_stdio_server_with_large_request_terminates_without_deadlock(self) -> None:
        stall_script = (
            "import json, sys, time\n"
            "line = sys.stdin.readline()\n"
            "req = json.loads(line)\n"
            "resp = {'jsonrpc': '2.0', 'id': req['id'], 'result': {"
            "'protocolVersion': '2025-06-18', 'capabilities': {'tools': {}}, "
            "'serverInfo': {'name': 'stall', 'version': '1'}}}\n"
            "sys.stdout.write(json.dumps(resp) + '\\n')\n"
            "sys.stdout.flush()\n"
            "time.sleep(30.0)\n"
        )
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        runtime.mcp_client.register_server(
            AllowlistedMcpServer(
                server_id="stall-peer",
                transport="stdio",
                command=(os.path.abspath(sys.executable), "-u", "-c", stall_script),
                allowed_tools=frozenset({"big_tool"}),
                max_deadline_s=2.0,
            )
        )
        t0 = time.monotonic()
        res = runtime.mcp_client.call(
            {
                "server_id": "stall-peer",
                "action": "call_tool",
                "tool_name": "big_tool",
                "arguments": {"blob": "x" * (256 * 1024)},
                "deadline_ms": 300,
            }
        )
        elapsed = time.monotonic() - t0
        self.assertEqual("protocol_error", res["code"])
        self.assertTrue(res["errors"][0]["recovery"])
        self.assertLess(elapsed, 6.0)

    def test_progress_flood_cannot_extend_absolute_deadline(self) -> None:
        progress_script = (
            "import json, sys, time\n"
            "for raw in sys.stdin:\n"
            "    msg = json.loads(raw)\n"
            "    method = msg.get('method')\n"
            "    if method == 'initialize':\n"
            "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {"
            "'protocolVersion': '2025-06-18', 'capabilities': {'tools': {}}, "
            "'serverInfo': {'name': 'flood', 'version': '1'}}}\n"
            "        sys.stdout.write(json.dumps(out) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "    elif method == 'tools/call':\n"
            "        tok = msg.get('params', {}).get('_meta', {}).get('progressToken')\n"
            "        t_end = time.monotonic() + 1.5\n"
            "        step = 0\n"
            "        while time.monotonic() < t_end:\n"
            "            step += 1\n"
            "            note = {'jsonrpc': '2.0', 'method': 'notifications/progress', "
            "'params': {'progressToken': tok, 'progress': step}}\n"
            "            sys.stdout.write(json.dumps(note) + '\\n')\n"
            "            sys.stdout.flush()\n"
            "            time.sleep(0.04)\n"
            "        done = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {"
            "'content': [{'type': 'text', 'text': 'late'}], 'isError': False}}\n"
            "        sys.stdout.write(json.dumps(done) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "        break\n"
        )
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        runtime.mcp_client.register_server(
            AllowlistedMcpServer(
                server_id="flood-peer",
                transport="stdio",
                command=(os.path.abspath(sys.executable), "-u", "-c", progress_script),
                allowed_tools=frozenset({"slow_progress"}),
                max_deadline_s=0.2,
            )
        )
        import subprocess as _subprocess
        from unittest import mock as _mock

        spawned: list[_subprocess.Popen[bytes]] = []
        real_popen = _subprocess.Popen

        def _tracking_popen(*args, **kwargs):
            proc = real_popen(*args, **kwargs)
            spawned.append(proc)
            return proc

        t0 = time.monotonic()
        with _mock.patch("recursion_core.control.mcp._ext_dispatch.subprocess.Popen", side_effect=_tracking_popen):
            res = runtime.mcp_client.call(
                {
                    "server_id": "flood-peer",
                    "action": "call_tool",
                    "tool_name": "slow_progress",
                    "arguments": {},
                    "deadline_ms": 200,
                }
            )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.7)
        self.assertEqual(1, len(spawned))
        self.assertIsNotNone(spawned[0].poll())
        self.assertEqual("protocol_error", res["code"])
        self.assertEqual("call_timeout", res["reason"])
        self.assertTrue(res["errors"][0]["recovery"])
        rendered = recovery.render_answer(res)
        self.assertIn(res["errors"][0]["message"], rendered)
        self.assertIn(res["errors"][0]["recovery"], rendered)

        # Also verify pipe transport where >= 2 increasing progress frames arrive before cutoff.
        progress_sent: list[int] = []

        def _pipe_flood_factory():
            import json as _json

            c2s_r, c2s_w = os.pipe()
            s2c_r, s2c_w = os.pipe()
            s_in, s_out = os.fdopen(c2s_r, "rb"), os.fdopen(s2c_w, "wb")
            c_in, c_out = os.fdopen(s2c_r, "rb"), os.fdopen(c2s_w, "wb")
            done_evt = threading.Event()
            stop_evt = threading.Event()

            def _serve() -> None:
                try:
                    for raw in s_in:
                        msg = _json.loads(raw.decode("utf-8"))
                        method = msg.get("method")
                        if method == "initialize":
                            ans = {"jsonrpc": "2.0", "id": msg["id"], "result": {
                                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                                "serverInfo": {"name": "pipe-flood", "version": "1"}}}
                            s_out.write((_json.dumps(ans) + "\n").encode("utf-8"))
                            s_out.flush()
                        elif method == "tools/call":
                            tok = msg.get("params", {}).get("_meta", {}).get("progressToken")
                            for step in range(1, 40):
                                if stop_evt.is_set():
                                    break
                                note = {"jsonrpc": "2.0", "method": "notifications/progress",
                                        "params": {"progressToken": tok, "progress": step}}
                                s_out.write((_json.dumps(note) + "\n").encode("utf-8"))
                                s_out.flush()
                                progress_sent.append(step)
                                stop_evt.wait(0.025)
                            break
                except OSError:
                    pass
                finally:
                    for st in (s_out, s_in):
                        try:
                            st.close()
                        except OSError:
                            pass
                    done_evt.set()

            srv_thread = threading.Thread(target=_serve, name="pipe-flood-peer", daemon=True)
            srv_thread.start()

            def _tear_down() -> None:
                stop_evt.set()
                done_evt.wait(HANG_GUARD_S)
                srv_thread.join(timeout=HANG_GUARD_S)

            return c_in, c_out, _tear_down

        runtime.mcp_client.register_server(
            AllowlistedMcpServer(
                server_id="pipe-flood",
                transport="pipe",
                stream_factory=_pipe_flood_factory,
                allowed_tools=frozenset({"slow_progress"}),
                max_deadline_s=0.18,
            )
        )
        t1 = time.monotonic()
        pipe_res = runtime.mcp_client.call(
            {
                "server_id": "pipe-flood",
                "action": "call_tool",
                "tool_name": "slow_progress",
                "arguments": {},
                "deadline_ms": 180,
            }
        )
        pipe_elapsed = time.monotonic() - t1
        self.assertLess(pipe_elapsed, 0.7)
        self.assertGreaterEqual(len(progress_sent), 2)
        self.assertEqual("protocol_error", pipe_res["code"])
        self.assertEqual("call_timeout", pipe_res["reason"])


if __name__ == "__main__":
    unittest.main()
