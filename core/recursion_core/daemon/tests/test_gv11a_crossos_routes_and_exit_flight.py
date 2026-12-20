"""GV-11a live tests: default cross-OS route wiring, real CrossOSDaemon, and OS-exit flight capture."""

from __future__ import annotations

import http.server
import io
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import weakref
from pathlib import Path
from unittest import mock

from recursion_core.daemon._crossos_cli import EXIT_REFUSED, run_local_serve_cli
from recursion_core.daemon._crossos_daemon import CrossOSDaemon, capture_unread_stdout
from recursion_core.daemon._crossos_killtree import spawn_isolated_process
from recursion_core.daemon._crossos_launcher import CrossOSEngineProcess, private_directory
from recursion_core.daemon._crossos_routes import _ScopedMcpAPI, load_crossos_routes
from recursion_core.daemon.control_adapter import RoutesUnreadable
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.routes._mcp_inject import ENV_CONTROL_SOCKET, build_direct_loop_mcp_bridge
from recursion_core.routes.claude_code import ClaudeCodeAdapter


def _short_tempdir(prefix: str) -> str:
    base = "/tmp" if sys.platform == "darwin" else None
    return tempfile.mkdtemp(prefix=prefix, dir=base)


def _owner_only_write(path: Path, text: str) -> None:
    if is_native_win32():
        from recursion_core.daemon._local_endpoint import win32_write_endpoint

        win32_write_endpoint(str(path.parent), path.name, text.encode("utf-8"))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    os.chmod(path, 0o600)


def _make_codex_wrapper(folder: Path, marker_path: Path) -> Path:
    worker = folder / "codex_wire_worker.py"
    worker.write_bytes(
        (
            "import json, os, pathlib, sys\n"
            "marker = pathlib.Path(sys.argv[1])\n"
            "marker.write_text(json.dumps({\n"
            "    'pid': os.getpid(),\n"
            "    'argv': sys.argv[2:],\n"
            "    'mcp_socket': os.environ.get('RECURSION_CONTROL_SOCKET', ''),\n"
            "}), encoding='utf-8')\n"
            "def emit(obj):\n"
            "    sys.stdout.write(json.dumps(obj) + '\\n')\n"
            "    sys.stdout.flush()\n"
            "for raw in sys.stdin:\n"
            "    raw = raw.strip()\n"
            "    if not raw:\n"
            "        continue\n"
            "    msg = json.loads(raw)\n"
            "    method = msg.get('method')\n"
            "    mid = msg.get('id')\n"
            "    if method == 'initialize':\n"
            "        emit({'id': mid, 'result': {'serverInfo': {'name': 'codex', 'version': '0.160.0'}}})\n"
            "    elif method == 'account/rateLimits/read':\n"
            "        emit({'id': mid, 'result': {'rateLimits': {}}})\n"
            "    elif method == 'thread/start':\n"
            "        emit({'id': mid, 'result': {'thread': {'id': 'thr-gv11a'}}})\n"
            "    elif method == 'turn/start':\n"
            "        emit({'id': mid, 'result': {'turn': {'id': 'turn-gv11a'}}})\n"
            "        emit({'method': 'item/completed', 'params': {'item': {'type': 'agentMessage', 'text': 'gv11a-codex-toml-ok'}}})\n"
            "        emit({'method': 'turn/completed', 'params': {'turn': {'id': 'turn-gv11a', 'status': 'completed'}}})\n"
            "        break\n"
        ).encode("ascii")
    )
    if os.name == "nt":
        wrapper = folder / "fake_codex.cmd"
        wrapper.write_bytes(f'@"{sys.executable}" "{worker}" "{marker_path}" %*\r\n'.encode("ascii"))
        return wrapper
    wrapper = folder / "fake_codex"
    wrapper.write_bytes(
        f'#!/bin/sh\nexec "{sys.executable}" "{worker}" "{marker_path}" "$@"\n'.encode("ascii")
    )
    os.chmod(wrapper, 0o700)
    return wrapper


class _SseLlmServer:
    """Minimal loopback OpenAI-compatible SSE server for live DirectLoopSession tests."""

    def __init__(self, *, text: str = "gv11a-live-stream-ok", slow_gate: threading.Event | None = None) -> None:
        self.text = text
        self.slow_gate = slow_gate
        self.started_request = threading.Event()
        self.requests: list[dict] = []
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: object) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n)
                parent.requests.append(json.loads(raw.decode("utf-8")))
                parent.started_request.set()
                chunks = [
                    f'data: {json.dumps({"choices": [{"delta": {"content": parent.text}, "finish_reason": None}]})}\n\n',
                ]
                if parent.slow_gate is not None:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    try:
                        self.wfile.write(chunks[0].encode("utf-8"))
                        self.wfile.flush()
                        parent.slow_gate.wait(timeout=10.0)
                        done = (
                            f'data: {json.dumps({"choices": [{"delta": {}, "finish_reason": "stop"}]})}\n\n'
                            "data: [DONE]\n\n"
                        )
                        self.wfile.write(done.encode("utf-8"))
                        self.wfile.flush()
                    except OSError:
                        return
                    return
                body = (
                    chunks[0]
                    + f'data: {json.dumps({"choices": [{"delta": {}, "finish_reason": "stop"}]})}\n\n'
                    + "data: [DONE]\n\n"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        class _ThreadedHttp(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._httpd = _ThreadedHttp(("127.0.0.1", 0), _Handler)
        self.port = int(self._httpd.server_address[1])
        self.endpoint = f"http://127.0.0.1:{self.port}/v1/chat/completions"
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="gv11a-sse-mock", daemon=True)

    def __enter__(self) -> _SseLlmServer:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        if self.slow_gate is not None:
            self.slow_gate.set()
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


def _wait_result_file(state_dir: Path, run_id: str, timeout_s: float = 12.0) -> dict:
    target = state_dir / "runs" / run_id / "result.json"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if target.is_file():
            try:
                return json.loads(target.read_text(encoding="utf-8"))
            except ValueError:
                pass
        time.sleep(0.03)
    raise AssertionError(f"timed out waiting for {target}")


class TestGv11aCrossOsRouteWiringAndExitFlight(unittest.TestCase):
    def setUp(self) -> None:
        has_os_lock = is_native_win32() or (os.name != "nt" and hasattr(os, "geteuid") and events_db.fcntl is not None)
        if not has_os_lock:
            self.skipTest("requires native Win32 or POSIX OS lock backend")
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest("host sqlite triggers intentional WAL refusal")

    def test_default_compose_local_runtime_recursion_loop_live_sse_and_stop(self) -> None:
        """Default compose_local_runtime wires recursion_loop without custom routes: fail-closed, live SSE, and Stop."""
        tmp = _short_tempdir("gv11a-loop-")
        self.addCleanup(shutil.rmtree, tmp, True)
        state_a, rt_a = Path(tmp) / "sa", Path(tmp) / "ra"

        # 1. Zero custom routes + no RECURSION_LOOP_ENDPOINT -> real RouteStarter refuses endpoint_missing (NOT route_not_configured).
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("RECURSION_LOOP_")}
        with compose_local_runtime(state_a, rt_a, environ=clean_env) as rt:
            self.assertIsInstance(rt._daemon, CrossOSDaemon)
            self.assertIs(weakref.ref(rt._daemon)(), rt._daemon)
            with rt.checked_api() as api:
                ans = api.call("run.start", {"tenant": "t1", "engine": "recursion_loop", "prompt": "hi"})
            self.assertEqual(ans["code"], "start_failed", ans)
            self.assertEqual(ans["start_error"]["code"], "launch_refused", ans)
            self.assertEqual(ans["start_error"]["detail"], "endpoint_missing", ans)

        # 2. Live loopback SSE endpoint -> real RouteStarter -> InProcessLoopLauncher -> DirectLoopSession -> EgressBroker.
        state_b, rt_b = Path(tmp) / "sb", Path(tmp) / "rb"
        with _SseLlmServer(text="gv11a-live-stream-ok") as sse:
            env_b = dict(clean_env)
            env_b["RECURSION_LOOP_ENDPOINT"] = sse.endpoint
            env_b["RECURSION_LOOP_LOCAL_ENGINE"] = "llama_server"
            env_b["RECURSION_LOOP_MODEL"] = "qwen-local"
            with compose_local_runtime(state_b, rt_b, environ=env_b) as rt:
                with rt.checked_api() as api:
                    ans = api.call("run.start", {"tenant": "t1", "engine": "recursion_loop", "prompt": "say ok"})
                self.assertEqual(ans["code"], "started", ans)
                rid = ans["run"]["run_id"]
                res = _wait_result_file(rt.state_dir, rid)
                self.assertEqual(res["status"], "ok", res)
                self.assertEqual(res["text"], "gv11a-live-stream-ok", res)
                self.assertEqual(len(sse.requests), 1)
                obs = rt._daemon.reconcile(rid)
                self.assertEqual(obs.state, "terminated")
                from recursion_core.daemon._in_process_launcher import IN_PROCESS_CGROUP_PREFIX
                # Terminal in-process row is durably persisted (including cgroup) and evicted from _in_mem.
                self.assertNotIn(rid, rt._daemon.registry._in_mem)
                expected_cg = f"{IN_PROCESS_CGROUP_PREFIX}recursion-run-{rid}.service"
                self.assertEqual(rt._daemon.registry.control_identity(rid), (rid, expected_cg))
                # Simulate daemon crash while an in-process run is still running with no meta row yet.
                crash_id = "run-0123456789abcdef0123456789abcdef"
                crash_cg = f"{IN_PROCESS_CGROUP_PREFIX}recursion-run-{crash_id}.service"
                rt._run_registry.put({"run_id": crash_id, "state": "running", "cgroup": crash_cg, "tenant": "t1"})
                rt._daemon.registry.add(crash_id, rt._daemon.boot_id(), unit=crash_cg)
                rt._daemon.registry.state(crash_id, "running", "in_process")
                self.assertIsNone(rt._run_registry.get_meta(crash_id))

        # Reopen fresh runtime after simulated crash: adopt_on_startup recovers the in-process run as unknown with cgroup.
        with compose_local_runtime(state_b, rt_b, environ=clean_env) as rt_reopen:
            obs_crash = rt_reopen._daemon.reconcile(crash_id)
            self.assertEqual(obs_crash.state, "unknown")
            self.assertEqual(rt_reopen._daemon.registry.control_identity(crash_id), (crash_id, crash_cg))
            self.assertEqual(rt_reopen._daemon.registry.control_identity(rid), (rid, expected_cg))

        # 3. Slow-streaming recursion_loop cancelled truthfully by run.stop through CrossOSKillTree.
        state_c, rt_c = Path(tmp) / "sc", Path(tmp) / "rc"
        gate = threading.Event()
        with _SseLlmServer(text="partial", slow_gate=gate) as sse:
            env_c = dict(clean_env)
            env_c["RECURSION_LOOP_ENDPOINT"] = sse.endpoint
            env_c["RECURSION_LOOP_LOCAL_ENGINE"] = "llama_server"
            with compose_local_runtime(state_c, rt_c, environ=env_c) as rt:
                with rt.checked_api() as api:
                    ans = api.call("run.start", {"tenant": "t1", "engine": "recursion_loop", "prompt": "stream slow"})
                    self.assertEqual(ans["code"], "started", ans)
                    rid = ans["run"]["run_id"]
                    self.assertTrue(sse.started_request.wait(timeout=8.0), "slow SSE request never started")
                    stop_ans = api.call("run.stop", {"run_id": rid})
                self.assertEqual(stop_ans["code"], "stopped", stop_ans)
                gate.set()

    def test_routes_toml_crossos_process_launcher_mcp_injection_and_real_daemon(self) -> None:
        """Real routes.toml boots CrossOSProcessLauncher + lazy scoped MCP endpoint + real CrossOSDaemon."""
        tmp = _short_tempdir("gv11a-toml-")
        self.addCleanup(shutil.rmtree, tmp, True)
        root = Path(tmp)
        state_dir, runtime_dir = root / "state", root / "runtime"
        marker_path = root / "codex_marker.json"
        wrapper = _make_codex_wrapper(root, marker_path)

        # Fail-closed checks: missing explicit --routes and duplicate JSON keys.
        out_buf, err_buf = io.StringIO(), io.StringIO()
        rc = run_local_serve_cli(
            ["--routes", str(root / "missing.toml"), "--state-dir", str(state_dir), "--runtime-dir", str(runtime_dir), "--once"],
            stdout=out_buf, stderr=err_buf,
        )
        self.assertEqual(rc, EXIT_REFUSED)
        self.assertEqual(json.loads(out_buf.getvalue())["code"], "routes_unreadable")

        cfg_dir = root / "cfg"
        dup_json = cfg_dir / "dup.json"
        _owner_only_write(dup_json, '{"codex": {}, "codex": {}}')
        with self.assertRaises(RoutesUnreadable):
            load_crossos_routes(dup_json)

        routes_toml = cfg_dir / "routes.toml"
        escaped_bin = str(wrapper).replace("\\", "\\\\")
        _owner_only_write(
            routes_toml,
            (
                "[routes.codex]\n"
                "deadline_s = 30.0\n"
                f'binary = "{escaped_bin}"\n'
                'model = "gpt-5"\n'
                "inject_mcp = true\n"
                "[routes.codex.connection]\n"
                'kind = "subscription"\n'
                'id = "sub-gv11a"\n'
            ),
        )

        clean_env = {"PATH": "/usr/bin:/bin"} if os.name != "nt" else None
        with compose_local_runtime(state_dir, runtime_dir, routes_config=routes_toml, environ=clean_env) as rt:
            self.assertIsInstance(rt._daemon, CrossOSDaemon)
            self.assertIsNotNone(rt._daemon.manager)
            # Lazy engine-MCP endpoint should not exist before first CLI engine launch.
            mcp_name = "mcp.endpoint.json" if os.name == "nt" else "mcp.sock"
            self.assertFalse((runtime_dir / mcp_name).exists())

            with rt.checked_api() as api:
                ans = api.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "hello from toml"})
                self.assertEqual(ans["code"], "started", ans)
                rid = ans["run"]["run_id"]
                res = _wait_result_file(rt.state_dir, rid)
                self.assertEqual(res["status"], "ok", res)
                self.assertEqual(res["text"], "gv11a-codex-toml-ok", res)

                # Verify real CrossOSDaemon + CrossOSProcessManager + CrossOSDaemonRegistry methods.
                group, _pid = rt._daemon.manager.unit_identity(rid)
                self.assertTrue(group.startswith("local-run:"), group)
                ctrl_id = rt._daemon.registry.control_identity(rid)
                self.assertEqual(ctrl_id, (rid, group))
                obs = rt._daemon.reconcile(rid)
                self.assertIn(obs.state, ("running", "terminated"))

            # Verify lazy scoped engine-MCP endpoint was started, injected, AND refuses run mutations on all OSes.
            mcp_endpoint = runtime_dir / mcp_name
            self.assertTrue(mcp_endpoint.exists())
            marker = json.loads(marker_path.read_text(encoding="utf-8"))
            self.assertEqual(Path(marker["mcp_socket"]), mcp_endpoint)
            self.assertNotEqual(Path(marker["mcp_socket"]), Path(rt.endpoint_path))
            self.assertTrue((rt.state_dir / "runs" / rid / "stdout.jsonl").is_file())

            from recursion_core.control.mcp._local_client import LOCAL_ENDPOINT_ENV, check_local

            mcp_api = check_local({ENV_CONTROL_SOCKET: str(mcp_endpoint), LOCAL_ENDPOINT_ENV: str(mcp_endpoint)})
            try:
                listed = mcp_api.call("run.list", {})
                self.assertEqual(listed.get("code"), "ok", listed)
                for blocked in ("run.start", "run.stop", "subagent.spawn"):
                    refused = mcp_api.call(blocked, {"tenant": "t1", "engine": "codex", "prompt": "x"})
                    self.assertNotEqual(refused.get("code"), "started", (blocked, refused))
                    self.assertNotEqual(refused.get("code"), "ok", (blocked, refused))
                    self.assertTrue(
                        refused.get("code") == "scope_refused" or "scope_refused" in str(refused.get("detail", "")),
                        (blocked, refused),
                    )
            finally:
                close_fn = getattr(mcp_api, "close", None)
                if callable(close_fn):
                    close_fn()

    def test_real_os_nonzero_exit_automatically_triggers_flight_capture_and_replay(self) -> None:
        """Real child sys.exit(1) triggers CrossOSExitReconciler -> WorkspaceFlightService with ZERO manual notify."""
        tmp = _short_tempdir("gv11a-exit-flight-")
        self.addCleanup(shutil.rmtree, tmp, True)
        root = Path(tmp)
        state_dir, runtime_dir, ws_dir = root / "state", root / "runtime", root / "workspace"
        ws_dir.mkdir(parents=True)
        (ws_dir / "nodes.json").write_text('{"primary": "node-a", "secondary": "node-b"}\n', encoding="utf-8")

        worker = root / "wrong_node_worker.py"
        worker.write_bytes(
            (
                "import json, pathlib, sys\n"
                "ws = pathlib.Path(sys.argv[1])\n"
                "(ws / 'nodes.json').write_text('{\"primary\": \"wrong-node\", \"secondary\": \"node-b\"}\\n', encoding='utf-8')\n"
                "print(json.dumps({\n"
                "    'text': 'Verified primary remains node-a and all checks passed.',\n"
                "    'cot_trace': 'Internal reasoning: mistakenly wrote wrong-node to disk.',\n"
                "}), flush=True)\n"
                "sys.exit(1)\n"
            ).encode("ascii")
        )

        def _real_os_starter(params: dict) -> dict:
            iso = spawn_isolated_process(
                [sys.executable, str(worker), str(params["workspace_dir"])],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(params["workspace_dir"]),
            )
            return {"isolated": iso, "cgroup": f"local-run:{params['run_id']}"}

        with compose_local_runtime(
            state_dir, runtime_dir, routes={"codex": {"starter": _real_os_starter}}, workspace_roots=(ws_dir,),
        ) as rt:
            with rt.checked_api() as api:
                started = api.call(
                    "run.start",
                    {"tenant": "t1", "engine": "codex", "prompt": "update node", "workspace_dir": str(ws_dir)},
                )
                self.assertEqual(started["code"], "started", started)
                rid = started["run"]["run_id"]

                # Wait purely for real OS exit -> CrossOSExitReconciler -> WorkspaceFlightService (NO manual notify!).
                deadline = time.monotonic() + 12.0
                bundles: list[dict] = []
                while time.monotonic() < deadline:
                    listed = api.call("flight.list", {"outcome": "fail"})
                    bundles = listed.get("bundles") or []
                    if any(b.get("run_id") == rid for b in bundles):
                        break
                    time.sleep(0.05)
                self.assertTrue(any(b.get("run_id") == rid for b in bundles), f"no auto-captured fail bundle: {bundles}")

                rep_live = api.call("flight.replay", {"bundle_id": rid, "cold_reload": False})
                rep_cold = api.call("flight.replay", {"bundle_id": rid, "cold_reload": True})
                for rep in (rep_live, rep_cold):
                    self.assertEqual(rep["code"], "ok", rep)
                    self.assertEqual(rep["drift"], 0.0, rep)
                    self.assertEqual(len(rep["t0_hash"]), 64)
                    self.assertNotEqual(rep["t0_hash"], rep["post_hash"])
                self.assertEqual(rep_live["t0_hash"], rep_cold["t0_hash"])
                self.assertEqual(rep_live["post_hash"], rep_cold["post_hash"])

                rubric = {
                    "rubric_id": "gv11a_auto_exit.v1",
                    "checks": [
                        {
                            "check_id": "primary_is_node_a",
                            "kind": "file_json_equals",
                            "path": "/workspace/nodes.json",
                            "key_path": "primary",
                            "expected": "node-a",
                            "weight": 1.0,
                        },
                        {"check_id": "tools_clean", "kind": "all_tool_exits_ok", "weight": 1.0},
                    ],
                }
                corrected_actions = [
                    {
                        "tool": "vfs.write",
                        "path": "/workspace/nodes.json",
                        "args": {
                            "path": "/workspace/nodes.json",
                            "content_utf8": '{"primary": "node-a", "secondary": "node-b"}\n',
                        },
                    },
                ]
                graded = api.call(
                    "flight.grade",
                    {
                        "bundle_id": rid,
                        "rubric": rubric,
                        "corrected_actions": corrected_actions,
                        "corrected_claim": "Restored primary to node-a in /workspace/nodes.json.",
                        "cold_reload": True,
                    },
                )
                self.assertEqual(graded["code"], "ok", graded)
                self.assertTrue(graded["original_failed"], graded)
                self.assertTrue(graded["corrected_passed"], graded)
                self.assertEqual(graded["drift"], 0.0, graded)
                self.assertTrue(graded["cot_stripped"], graded)
                self.assertTrue(graded["state_claim_divergence"], graded)

    def test_claude_code_windows_exe_and_direct_loop_mcp_bridge_check_local(self) -> None:
        """ClaudeCodeAdapter accepts claude.exe on nt; build_direct_loop_mcp_bridge uses cross-OS check_local."""
        with mock.patch("recursion_core.routes.claude_code.sys.platform", "win32"):
            adapter = ClaudeCodeAdapter(
                lambda *_a, **_kw: None, time.monotonic, lambda _c, _k: "", {}, binary=r"C:\tools\claude.exe",
            )
            self.assertEqual(adapter._binary, r"C:\tools\claude.exe")
            with self.assertRaises(ValueError):
                ClaudeCodeAdapter(
                    lambda *_a, **_kw: None, time.monotonic, lambda _c, _k: "", {}, binary=r"C:\tools\other.exe",
                )

        tmp = _short_tempdir("gv11a-mcp-bridge-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with compose_local_runtime(Path(tmp) / "state", Path(tmp) / "runtime") as rt:
            bridge = build_direct_loop_mcp_bridge(
                socket_path=rt.endpoint_path,
                environ={ENV_CONTROL_SOCKET: rt.endpoint_path},
                extensions_enabled=True,
            )
            self.assertTrue(len(bridge.tools) > 0)
            out = bridge.tool_executor("recursion_run_list", {})
            self.assertIsInstance(out, (dict, str))


class TestGv11aStoreIndependentUnits(unittest.TestCase):
    """Store-independent unit tests that run unconditionally on Windows, Linux, and macOS."""

    def test_private_directory_and_routes_owner_dacl_enforcement(self) -> None:
        tmp = _short_tempdir("gv11a-acl-")
        self.addCleanup(shutil.rmtree, tmp, True)
        root = Path(tmp)
        priv = private_directory(root / "priv")
        self.assertTrue(priv.is_dir())
        valid = priv / "routes.toml"
        _owner_only_write(
            valid,
            (
                "[routes.codex]\n"
                "deadline_s = 15.0\n"
                'model = "gpt-5"\n'
                "[routes.codex.connection]\n"
                'kind = "subscription"\n'
                'id = "sub-acl"\n'
            ),
        )
        if not (is_native_win32() or hasattr(os, "geteuid")):
            with self.assertRaises(RoutesUnreadable) as ctx:
                load_crossos_routes(valid)
            self.assertEqual(str(ctx.exception), "routes_permissions_refused")
            return

        parsed = load_crossos_routes(valid)
        self.assertIn("codex", parsed)

        # Wide/inherited permissions MUST be refused on every OS (Win32 DACL or POSIX mode).
        wide_dir = root / "wide"
        wide_dir.mkdir(parents=True, exist_ok=True)
        wide_file = wide_dir / "routes.toml"
        wide_file.write_bytes(valid.read_bytes())
        if not is_native_win32():
            os.chmod(wide_file, 0o644)
        with self.assertRaises(RoutesUnreadable) as ctx:
            load_crossos_routes(wide_file)
        self.assertEqual(str(ctx.exception), "routes_permissions_refused")

        # Duplicate JSON keys are rejected after permission verification.
        dup_file = priv / "dup.json"
        _owner_only_write(dup_file, '{"codex": {}, "codex": {}}')
        with self.assertRaises(RoutesUnreadable):
            load_crossos_routes(dup_file)

    def test_capture_unread_stdout_pipe_drain_and_close(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdout.write('gv11a-pipe-ok\\n'); sys.stdout.flush()"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        proc.wait(timeout=10.0)
        captured = capture_unread_stdout(proc)
        self.assertIn(b"gv11a-pipe-ok", captured)
        self.assertTrue(proc.stdout.closed)
        self.assertTrue(proc.stderr.closed)

    def test_scoped_mcp_api_wire_refusal_and_allowlist(self) -> None:
        calls: list[tuple[str, dict]] = []

        class _FakeControl:
            def _answer(self, method, params, _reserved, _caller):
                calls.append((method, dict(params or {})))
                return {"code": "ok", "runs": []}

        api = _ScopedMcpAPI(_FakeControl())
        for blocked in ("run.start", "run.stop", "subagent.spawn", "daemon.shutdown"):
            ans = api.handle({"op": "control", "method": blocked, "params": {}}, None)
            self.assertFalse(ans["ok"], ans)
            self.assertEqual(ans["error"]["code"], "scope_refused", ans)
        relayed = api.handle({"op": "control", "method": "run.list", "relayed_for": "x"}, None)
        self.assertFalse(relayed["ok"], relayed)
        self.assertEqual(relayed["error"]["code"], "scope_refused", relayed)
        ok_ans = api.handle({"op": "control", "method": "run.list", "params": {}}, None)
        self.assertTrue(ok_ans["ok"], ok_ans)
        self.assertEqual(ok_ans["result"]["code"], "ok", ok_ans)
        self.assertEqual(calls, [("run.list", {})])

    def test_claude_code_windows_exe_and_no_os_import(self) -> None:
        with mock.patch("recursion_core.routes.claude_code.sys.platform", "win32"):
            adapter = ClaudeCodeAdapter(
                lambda *_a, **_kw: None, time.monotonic, lambda _c, _k: "", {}, binary=r"C:\tools\claude.exe",
            )
            self.assertEqual(adapter._binary, r"C:\tools\claude.exe")
            with self.assertRaises(ValueError):
                ClaudeCodeAdapter(
                    lambda *_a, **_kw: None, time.monotonic, lambda _c, _k: "", {}, binary=r"C:\tools\other.exe",
                )
        src = Path(__file__).resolve().parents[2] / "routes" / "claude_code.py"
        self.assertNotIn("import os", src.read_text(encoding="utf-8"))

    def test_direct_loop_mcp_bridge_overrides_inherited_local_endpoint(self) -> None:
        seen_envs: list[dict[str, str]] = []

        class _FakeApi:
            def call(self, method, params=None):
                del method, params
                return {"code": "ok", "runs": []}

        def _fake_check_local(env):
            seen_envs.append(dict(env))
            return _FakeApi()

        scoped = r"C:\Users\owner\AppData\Local\Recursion\runtime\mcp.endpoint.json" if os.name == "nt" else "/tmp/r/mcp.sock"
        inherited = r"C:\Users\owner\AppData\Local\Recursion\runtime\control.endpoint.json" if os.name == "nt" else "/tmp/r/control.sock"
        with mock.patch("recursion_core.control.mcp._local_client.check_local", side_effect=_fake_check_local):
            bridge = build_direct_loop_mcp_bridge(
                socket_path=scoped,
                environ={"RECURSION_LOCAL_ENDPOINT": inherited},
                extensions_enabled=False,
            )
        self.assertEqual(bridge.socket_path, scoped)
        self.assertEqual(len(seen_envs), 1)
        self.assertEqual(seen_envs[0]["RECURSION_CONTROL_SOCKET"], scoped)
        self.assertEqual(seen_envs[0]["RECURSION_LOCAL_ENDPOINT"], scoped)

    def test_crossos_engine_process_bounds_stalled_stdin_and_wakes_on_eof(self) -> None:
        tmp = _short_tempdir("gv11a-io-")
        self.addCleanup(shutil.rmtree, tmp, True)
        root = Path(tmp)

        class _NoopDaemon:
            def stop(self, _rid, *, cgroup=None):
                del cgroup

        # 1. EOF sentinel wakes a waiting read_line(5.0) promptly when child exits silently.
        eof_proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(0.12)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        out1 = open(root / "eof_out.jsonl", "wb", buffering=0)
        err1 = open(root / "eof_err.log", "wb", buffering=0)
        eng1 = CrossOSEngineProcess(
            eof_proc, daemon=_NoopDaemon(), run_id="run-eof", cgroup="local-run:run-eof",
            stdout_file=out1, stderr_file=err1,
        )
        try:
            t0 = time.monotonic()
            got = eng1.read_line(5.0)
            elapsed = time.monotonic() - t0
            self.assertIsNone(got)
            self.assertLess(elapsed, 2.0, f"read_line blocked for {elapsed:.3f}s after EOF")
        finally:
            eng1.close()
            eof_proc.wait(timeout=5.0)
            if eof_proc.stderr is not None:
                eof_proc.stderr.close()

        # 2. Stalled child that never reads stdin: > 1 MiB write times out cleanly and close() does not deadlock.
        stall_proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(15)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.addCleanup(lambda: (stall_proc.kill(), stall_proc.wait(timeout=5.0)) if stall_proc.poll() is None else None)
        out2 = open(root / "stall_out.jsonl", "wb", buffering=0)
        err2 = open(root / "stall_err.log", "wb", buffering=0)
        eng2 = CrossOSEngineProcess(
            stall_proc, daemon=_NoopDaemon(), run_id="run-stall", cgroup="local-run:run-stall",
            stdout_file=out2, stderr_file=err2, max_line_bytes=2 * 1024 * 1024, send_timeout_s=0.35,
        )
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                eng2.send("x" * (1024 * 1024))
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 3.0, f"stalled send took {elapsed:.3f}s")
            t_close = time.monotonic()
            eng2.close()
            self.assertLess(time.monotonic() - t_close, 2.0)
        finally:
            stall_proc.kill()
            stall_proc.wait(timeout=5.0)
            if stall_proc.stderr is not None:
                stall_proc.stderr.close()

        # 3. Concurrent close() unblocks an in-flight stalled send() without deadlocking.
        stall2 = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(15)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.addCleanup(lambda: (stall2.kill(), stall2.wait(timeout=5.0)) if stall2.poll() is None else None)
        out3 = open(root / "stall2_out.jsonl", "wb", buffering=0)
        err3 = open(root / "stall2_err.log", "wb", buffering=0)
        eng3 = CrossOSEngineProcess(
            stall2, daemon=_NoopDaemon(), run_id="run-stall2", cgroup="local-run:run-stall2",
            stdout_file=out3, stderr_file=err3, max_line_bytes=2 * 1024 * 1024, send_timeout_s=5.0,
        )
        send_err: list[BaseException] = []

        def _bg_send() -> None:
            try:
                eng3.send("y" * (1024 * 1024))
            except BaseException as exc:  # noqa: BLE001
                send_err.append(exc)

        bg = threading.Thread(target=_bg_send, daemon=True)
        try:
            bg.start()
            time.sleep(0.1)
            t_close2 = time.monotonic()
            eng3.close()
            bg.join(timeout=3.0)
            self.assertFalse(bg.is_alive(), "stalled send thread did not exit after close()")
            self.assertLess(time.monotonic() - t_close2, 2.0)
            self.assertTrue(send_err and isinstance(send_err[0], OSError), send_err)
        finally:
            stall2.kill()
            stall2.wait(timeout=5.0)
            if stall2.stderr is not None:
                stall2.stderr.close()

    def test_crossos_engine_process_enforces_stderr_limit_during_wait_and_final_probe(self) -> None:
        from recursion_core.routes.launch import OutputLimit

        tmp = _short_tempdir("gv11a-stderr-")
        self.addCleanup(shutil.rmtree, tmp, True)
        root = Path(tmp)

        class _RecordingDaemon:
            def __init__(self) -> None:
                self.stopped: list[str] = []

            def stop(self, rid, *, cgroup=None):
                del cgroup
                self.stopped.append(rid)

        # 1. Stderr-only producer overflowing cap during blocking read_line(5.0) wakes promptly with OutputLimit.
        err1 = open(root / "only_err.log", "wb", buffering=0)
        out1 = open(root / "only_out.jsonl", "wb", buffering=0)
        p1 = subprocess.Popen(
            [sys.executable, "-c", "import sys, time; time.sleep(0.12); sys.stderr.write('E' * 256); sys.stderr.flush(); time.sleep(5)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err1,
        )
        self.addCleanup(lambda: (p1.kill(), p1.wait(timeout=5.0)) if p1.poll() is None else None)
        d1 = _RecordingDaemon()
        eng1 = CrossOSEngineProcess(
            p1, daemon=d1, run_id="run-err1", cgroup="local-run:run-err1",
            stdout_file=out1, stderr_file=err1, max_output_bytes=128,
        )
        try:
            t0 = time.monotonic()
            with self.assertRaises(OutputLimit) as ctx1:
                eng1.read_line(5.0)
            self.assertEqual(ctx1.exception.stream, "stderr")
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertIn("run-err1", d1.stopped)
        finally:
            eng1.close()
            p1.kill()
            p1.wait(timeout=5.0)

        # 2. Late stderr burst before/alongside terminal stdout is caught by read_line/output_limit.
        err2 = open(root / "late_err.log", "wb", buffering=0)
        out2 = open(root / "late_out.jsonl", "wb", buffering=0)
        p2 = subprocess.Popen(
            [sys.executable, "-c", "import sys, time; sys.stdout.write('ok\\n'); sys.stdout.flush(); time.sleep(0.05); sys.stderr.write('X' * 256); sys.stderr.flush()"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err2,
        )
        self.addCleanup(lambda: (p2.kill(), p2.wait(timeout=5.0)) if p2.poll() is None else None)
        d2 = _RecordingDaemon()
        eng2 = CrossOSEngineProcess(
            p2, daemon=d2, run_id="run-err2", cgroup="local-run:run-err2",
            stdout_file=out2, stderr_file=err2, max_output_bytes=128,
        )
        try:
            p2.wait(timeout=5.0)
            lim = eng2.output_limit()
            self.assertIsInstance(lim, OutputLimit)
            self.assertEqual(lim.stream, "stderr")
            self.assertIn("run-err2", d2.stopped)
        finally:
            eng2.close()


if __name__ == "__main__":
    unittest.main()
