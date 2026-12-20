"""Stage-2 executable probe: live cross-family subagents, threads, MCP stdio, and handoff_ms bound."""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_CORE_ROOT = str(Path(__file__).resolve().parents[1] / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.control.mcp import extension_tools
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp.client import McpClient
from recursion_core.daemon.crossos_runtime import (
    compose_local_runtime,
    spawn_isolated_process,
)
from recursion_core.events import db as events_db
from recursion_core.events.db import EventStore
from recursion_core.routes._mcp_inject import (
    ENV_CONTROL_SOCKET,
    MCP_MODULE,
    apply_claude_mcp_argv,
    apply_codex_mcp_argv,
    prepare_engine_mcp,
)
from recursion_core.routes.engines.recursion_loop import DirectLoopSession
from recursion_core.sessions import CrossFamilyOrchestrator
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge


def setUpModule() -> None:
    if events_db.sqlite_wal_refusal() is not None:
        from recursion_core.events.tests import sqlite_wal_stub

        sqlite_wal_stub.setUpModule()

_CODEX_WORKER_SCRIPT = (
    "import hashlib, json, os, sys; "
    "run_id, prompt = sys.argv[1], sys.argv[2]; "
    "digest = hashlib.sha256(prompt.encode('utf-8')).hexdigest(); "
    "print(json.dumps({"
    "'engine': 'codex', 'family': 'openai', 'run_id': run_id, "
    "'pid': os.getpid(), 'prompt': prompt, 'prompt_sha256': digest"
    "}, sort_keys=True), flush=True)"
)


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


def _real_subprocess_routes(state_holder: list[Path | None], spawned: list[subprocess.Popen]) -> dict[str, dict]:
    """Routes launching real isolated OS child processes for parent and cross-family subagent runs."""

    def _start_claude_parent(_params: dict) -> dict:
        iso = spawn_isolated_process(
            [sys.executable, "-B", "-c", "import time; time.sleep(60)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        spawned.append(iso.process)
        return {"isolated": iso}

    def _start_codex_worker(params: dict) -> dict:
        run_id = str(params["run_id"])
        prompt = str(params.get("prompt", ""))
        base_state = state_holder[0]
        assert base_state is not None
        run_dir = base_state / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        stdout_path = run_dir / "stdout.jsonl"
        with open(stdout_path, "wb") as out_fh:
            iso = spawn_isolated_process(
                [sys.executable, "-X", "utf8", "-B", "-c", _CODEX_WORKER_SCRIPT, run_id, prompt],
                stdin=subprocess.DEVNULL,
                stdout=out_fh,
                stderr=subprocess.DEVNULL,
            )
        spawned.append(iso.process)
        return {"isolated": iso}

    return {
        "claude_code": {"starter": _start_claude_parent},
        "codex": {"starter": _start_codex_worker},
    }


def _reap_spawned(spawned: list[subprocess.Popen]) -> None:
    for proc in spawned:
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        if proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=3.0)
            except (OSError, subprocess.SubprocessError):
                pass


class CrossFamilySubagentsAndThreadsProbe(unittest.TestCase):
    def test_composition_sessions_hooks_daemon_bridge_and_real_subprocess_handoff(self) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="gv10b-xfam-live-")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        state_dir = Path(tmp_dir) / "state"
        runtime_dir = Path(tmp_dir) / "runtime"
        state_holder: list[Path | None] = [None]
        spawned_procs: list[subprocess.Popen] = []
        self.addCleanup(_reap_spawned, spawned_procs)

        routes = _real_subprocess_routes(state_holder, spawned_procs)
        with compose_local_runtime(state_dir, runtime_dir, routes=routes) as rt:
            state_holder[0] = rt.state_dir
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

            with rt.checked_api() as api:
                started = api.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root task"})
                self.assertEqual(started["code"], "started", started)
                parent_id = started["run"]["run_id"]

                sub_prompt = "check cross-family handoff"
                spawned = api.call(
                    "subagent.spawn",
                    {
                        "parent_run_id": parent_id,
                        "thread_id": parent_id,
                        "target_engine": "codex",
                        "role": "auditor",
                        "prompt": sub_prompt,
                    },
                )
                self.assertEqual(spawned["code"], "ok", spawned)
                self.assertEqual((spawned["target_engine"], spawned["target_family"]), ("codex", "openai"))
                sub_id = spawned["subagent_id"]

                listed = api.call("thread.agents.list", {"thread_id": parent_id})
                self.assertEqual(listed["code"], "ok", listed)
                self.assertEqual({a["engine"] for a in listed["agents"]}, {"claude_code", "codex"})
                self.assertEqual({a["family"] for a in listed["agents"]}, {"anthropic", "openai"})

                sent = api.call(
                    "thread.message.send",
                    {
                        "thread_id": parent_id,
                        "from_agent_id": parent_id,
                        "to_agent_id": sub_id,
                        "body": "inspect slice gv10b",
                    },
                )
                self.assertEqual(sent["code"], "ok", sent)
                inbox = api.call("thread.message.recv", {"thread_id": parent_id, "agent_id": sub_id, "timeout_ms": 500})
                self.assertEqual(inbox["code"], "ok", inbox)
                self.assertEqual(inbox["messages"][0]["body"], "inspect slice gv10b")

                awaited = api.call("subagent.await", {"subagent_id": sub_id, "timeout_ms": 10_000})
                self.assertEqual((awaited["code"], awaited["status"]), ("ok", "completed"), awaited)
                out_lines = awaited["result"]["output"]["lines"]
                self.assertGreaterEqual(len(out_lines), 1, awaited)
                child_doc = json.loads(out_lines[-1])
                self.assertEqual(child_doc["engine"], "codex")
                self.assertEqual(child_doc["family"], "openai")
                self.assertNotEqual(child_doc["pid"], os.getpid())
                self.assertEqual(child_doc["prompt"], sub_prompt)
                self.assertEqual(child_doc["prompt_sha256"], hashlib.sha256(sub_prompt.encode("utf-8")).hexdigest())

                stopped = api.call("run.stop", {"run_id": parent_id})
                self.assertEqual(stopped["code"], "stopped", stopped)
                self.assertEqual(rt.server.accepted, 1)

            self.assertGreaterEqual(len(rt.context.control_registry.list()), 2)

    def test_live_engine_mcp_injection_config_and_direct_loop_over_real_endpoint(self) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="gv10b-xfam-mcp-")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        state_dir = Path(tmp_dir) / "state"
        runtime_dir = Path(tmp_dir) / "runtime"
        cfg_dir = Path(tmp_dir) / "cfg"
        cfg_dir.mkdir(parents=True)

        with compose_local_runtime(state_dir, runtime_dir) as rt:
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
        tmp_dir = tempfile.mkdtemp(prefix="gv10b-xfam-cli-")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        state_dir = Path(tmp_dir) / "state"
        runtime_dir = Path(tmp_dir) / "runtime"
        state_holder: list[Path | None] = [None]
        spawned_procs: list[subprocess.Popen] = []
        self.addCleanup(_reap_spawned, spawned_procs)

        routes = _real_subprocess_routes(state_holder, spawned_procs)
        with compose_local_runtime(state_dir, runtime_dir, routes=routes) as rt:
            state_holder[0] = rt.state_dir
            with prepare_engine_mcp("claude_code", {"route": {"mcp_socket": rt.endpoint_path}}, {}) as mcp_inj:
                assert mcp_inj.config_path is not None
                server_cfg = json.loads(Path(mcp_inj.config_path).read_text(encoding="ascii"))["mcpServers"]["recursion"]
                env = dict(os.environ)
                env.update(server_cfg["env"])
                env["PYTHONPATH"] = os.pathsep.join(p for p in (_CORE_ROOT, env.get("PYTHONPATH", "")) if p)
                proc = subprocess.Popen(
                    [server_cfg["command"], "-X", "utf8", "-B", *server_cfg["args"]],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                )
                assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
                _cleanup_subproc(self, proc)

                client = McpClient(proc.stdout, proc.stdin)
                self.addCleanup(client.close)
                init = client.open(deadline_s=8.0)
                self.assertEqual(init["protocolVersion"], "2025-06-18")
                names = {t["name"] for t in client.list_tools(deadline_s=8.0)}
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

                sub_prompt = "audit crossos real subprocess"
                spawned = client.call_tool(
                    "spawn_subagent",
                    {
                        "parent_run_id": parent_id,
                        "thread_id": parent_id,
                        "target_engine": "codex",
                        "role": "verifier",
                        "prompt": sub_prompt,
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

                awaited = client.call_tool("await_subagent", {"subagent_id": sub_id, "timeout_ms": 10_000})
                self.assertFalse(awaited["isError"], awaited)
                self.assertEqual(awaited["structuredContent"]["status"], "completed", awaited)
                out_lines = awaited["structuredContent"]["result"]["output"]["lines"]
                child_doc = json.loads(out_lines[-1])
                self.assertNotIn(child_doc["pid"], (os.getpid(), proc.pid))
                self.assertEqual(child_doc["engine"], "codex")
                self.assertEqual(child_doc["prompt"], sub_prompt)
                self.assertEqual(child_doc["prompt_sha256"], hashlib.sha256(sub_prompt.encode("utf-8")).hexdigest())

                stopped = client.call_tool("recursion_run_stop", {"run_id": parent_id})
                self.assertFalse(stopped["isError"], stopped)
                self.assertEqual(stopped["structuredContent"]["code"], "stopped")

                client.close()
                self.assertEqual(proc.wait(timeout=8), 0)

    def test_hyperopt_cross_family_handoff_ms_bound(self) -> None:
        swarms = 5
        handoffs_per_swarm = 10
        sample_count = swarms * handoffs_per_swarm
        rounds = 1
        samples_ms: list[float] = []
        total_accepts = 0
        transport_kind = ""

        def _cb_starter(params: dict) -> dict:
            return {
                "cgroup": f"local-run:{params['run_id']}",
                "terminate": lambda: None,
                "is_alive": lambda: False,
            }

        routes = {"claude_code": {"starter": _cb_starter}, "codex": {"starter": _cb_starter}}

        for swarm_i in range(swarms):
            tmp_dir = tempfile.mkdtemp(prefix=f"gv10b-xfam-bench-{swarm_i}-")
            try:
                state_dir = Path(tmp_dir) / "state"
                runtime_dir = Path(tmp_dir) / "runtime"
                with compose_local_runtime(state_dir, runtime_dir, routes=routes) as rt:
                    self.assertIsInstance(rt.store, EventStore)
                    transport_kind = rt.transport_kind
                    with rt.checked_api() as api, rt.checked_api() as recv_api:
                        root = api.call(
                            "run.start",
                            {"tenant": "t1", "engine": "claude_code", "prompt": f"bench-root-{swarm_i}"},
                        )
                        self.assertEqual(root["code"], "started", root)
                        parent_id = root["run"]["run_id"]

                        def _one_handoff(tag: str) -> float:
                            t0 = time.perf_counter()
                            sp = api.call(
                                "subagent.spawn",
                                {
                                    "parent_run_id": parent_id,
                                    "thread_id": parent_id,
                                    "target_engine": "codex",
                                    "role": "worker",
                                    "prompt": tag,
                                },
                            )
                            self.assertEqual(sp["code"], "ok", sp)
                            sub_id = sp["subagent_id"]
                            msg = api.call(
                                "thread.message.send",
                                {
                                    "thread_id": parent_id,
                                    "from_agent_id": parent_id,
                                    "to_agent_id": sub_id,
                                    "body": f"payload-{tag}",
                                },
                            )
                            self.assertEqual(msg["code"], "ok", msg)
                            inbox = recv_api.call(
                                "thread.message.recv",
                                {"thread_id": parent_id, "agent_id": sub_id, "timeout_ms": 500},
                            )
                            elapsed_ms = (time.perf_counter() - t0) * 1000.0
                            self.assertEqual(inbox["code"], "ok", inbox)
                            self.assertEqual(len(inbox["messages"]), 1)
                            return elapsed_ms

                        _one_handoff(f"warm-{swarm_i}")

                        for idx in range(handoffs_per_swarm):
                            samples_ms.append(_one_handoff(f"handoff-{swarm_i}-{idx}"))

                    self.assertEqual(rt.server.accepted, 2)
                    total_accepts += rt.server.accepted
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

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
            "warmups": swarms,
            "rounds": rounds,
            "real_local_transport": True,
            "recv_over_transport": True,
            "transport_kind": transport_kind,
            "server_accepts_total": total_accepts,
            "passed": p95_ms <= limit_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertLessEqual(p95_ms, limit_ms, f"handoff_ms p95={p95_ms:.3f}ms exceeded {limit_ms}ms")

    def test_terminal_grandparent_blocks_nested_delegation_after_ancestor_refresh(self) -> None:
        """An asynchronous OS exit of a grandparent blocks spawn beneath a still-running parent."""
        with tempfile.TemporaryDirectory(prefix="gv10b-xfam-anc-") as tmp_dir:
            stop_flag = Path(tmp_dir) / "gp_exit.flag"
            alive: dict[str, bool] = {}
            gp_procs: list[object] = []

            def _ctrl_starter(params: dict) -> dict:
                rid = params["run_id"]
                if params.get("prompt") == "gp-work":
                    iso = spawn_isolated_process(
                        [
                            sys.executable, "-c",
                            "import pathlib, sys, time\n"
                            "p = pathlib.Path(sys.argv[1])\n"
                            "deadline = time.monotonic() + 15.0\n"
                            "while not p.exists() and time.monotonic() < deadline:\n"
                            "    time.sleep(0.01)\n",
                            str(stop_flag),
                        ],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    )
                    gp_procs.append(iso.process)
                    return {"isolated": iso, "pid": iso.process.pid, "cgroup": f"local-run:{rid}"}
                alive[rid] = True

                def _stop() -> None:
                    alive[rid] = False

                return {
                    "cgroup": f"local-run:{rid}",
                    "terminate": _stop,
                    "is_alive": lambda r=rid: alive.get(r, False),
                }

            routes = {"claude_code": {"starter": _ctrl_starter}, "codex": {"starter": _ctrl_starter}}
            state_dir, runtime_dir = Path(tmp_dir) / "state", Path(tmp_dir) / "runtime"
            with compose_local_runtime(state_dir, runtime_dir, routes=routes) as rt:
                with rt.checked_api() as api:
                    root = api.call(
                        "run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "anc-root"},
                    )
                    self.assertEqual(root["code"], "started", root)
                    root_id = root["run"]["run_id"]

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

                    parent = api.call(
                        "subagent.spawn",
                        {
                            "parent_run_id": gp_sub_id, "thread_id": gp_tid,
                            "target_engine": "claude_code", "role": "parent", "prompt": "parent-work",
                        },
                    )
                    self.assertEqual(parent["code"], "ok", parent)
                    p_sub_id, p_tid = parent["subagent_id"], parent["child_thread_id"]

                    # Let grandparent OS subprocess exit naturally; reconciler updates durable registry
                    # out-of-band without pushing an inbound event to SessionStore.
                    stop_flag.write_text("exit\n", encoding="utf-8")
                    gp_procs[0].wait(timeout=10)
                    rt._reconciler.reconcile_run(gp_run_id)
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


if __name__ == "__main__":
    unittest.main()
