"""End-to-end tests for live DaemonControl <-> SessionsService lifecycle wiring.

Exercises real control.hooks.compose(), DaemonControl, ControlAPI, InMemoryRunRegistry,
SessionsService.start()/stop(), DaemonSessionsBridge, and MCPOrchestrationService
without touching OS processes or sockets (runs on both Windows and Linux, PY312 and PY314T).
"""

from __future__ import annotations

import json
import pathlib
import queue
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp.framing import Frame
from recursion_core.control.registry import EMPTY, POPULATED, InMemoryRunRegistry
from recursion_core.control.tests.fakes import FakeKillTree, FakeStarter, run_ids
from recursion_core.control.tests.test_seams import FakeStore
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions.store import SessionError
from recursion_core.sessions.subagents import CrossFamilyOrchestrator


class _FakeDaemonRegistry:
    def get(self, run_id: str):
        raise KeyError(run_id)


def _make_composed_daemon(*, kill: FakeKillTree | None = None, pre_runs: list[dict] | None = None):
    tmpdir = tempfile.TemporaryDirectory()
    state_dir = pathlib.Path(tmpdir.name)
    registry = InMemoryRunRegistry()
    for item in pre_runs or ():
        registry.put(dict(item))
    kill_tree = kill if kill is not None else FakeKillTree(answers=(EMPTY,))
    starter = FakeStarter()
    starter.results = {}
    starter.failures = {}
    api = ControlAPI(registry, kill_tree, starter, clock=lambda: 1000.0, new_run_id=run_ids())
    hooks = control_hooks.compose()
    store = FakeStore()
    hooks.store = store
    hooks.methods.store = store
    daemon = SimpleNamespace(registry=_FakeDaemonRegistry())
    control = DaemonControl(api, registry, daemon, starter, state_dir, hooks=hooks)
    context = control_hooks.ServiceContext(
        daemon=daemon,
        registry=daemon.registry,
        control_registry=registry,
        control=control,
        store=store,
        state_dir=state_dir,
        clock=time.monotonic,
        closing=hooks.closing,
    )
    hooks.start_services(context)
    return tmpdir, hooks, control, registry, kill_tree, starter, context, store


def _shutdown_harness(tmpdir, hooks, context, store) -> None:
    try:
        hooks.stop_services(context)
    finally:
        try:
            store.close()
        finally:
            tmpdir.cleanup()


def _mcp_call(session, out_q: queue.Queue, req_id: int, name: str, arguments: dict) -> dict:
    session.receive(
        Frame(
            message={
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
    )
    reply = out_q.get(timeout=5.0)
    assert "result" in reply, reply
    return reply["result"]


class DaemonLifecycleWiringTests(unittest.TestCase):
    def test_preexisting_registry_runs_hydrated_on_start_services(self) -> None:
        pre = [
            {
                "run_id": "run-pre-1",
                "tenant": "t-hyd",
                "engine": "claude_code",
                "state": "running",
                "cgroup": "/sys/fs/cgroup/fake/run-pre-1",
                "started_at": 900.0,
                "stop": None,
                "start_key": None,
            }
        ]
        tmpdir, hooks, control, _reg, _kill, _starter, context, store = _make_composed_daemon(pre_runs=pre)
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        listed = control.call("session.list", {})
        self.assertEqual(listed["code"], "ok")
        self.assertEqual([s["session_id"] for s in listed["sessions"]], ["run-pre-1"])
        self.assertEqual(listed["sessions"][0]["family"], "anthropic")
        self.assertEqual(listed["sessions"][0]["status"], "active")

        status = control.call("session.status", {"session_id": "run-pre-1"})
        self.assertEqual(status["code"], "ok")
        self.assertEqual(status["session"]["tenant"], "t-hyd")
        self.assertEqual(status["session"]["thread_id"], "run-pre-1")

    def test_live_run_start_populates_session_list_and_status(self) -> None:
        tmpdir, hooks, control, registry, _kill, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        started = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "bootstrap"})
        self.assertEqual(started["code"], "started")
        run_id = started["run"]["run_id"]

        listed = control.call("session.list", {})
        self.assertEqual(listed["code"], "ok")
        self.assertEqual([s["session_id"] for s in listed["sessions"]], [run_id])
        self.assertEqual(listed["sessions"][0]["turns"][0]["prompt"], "bootstrap")

        status = control.call("session.status", {"session_id": run_id})
        self.assertEqual(status["code"], "ok")
        self.assertEqual(status["session"]["status"], "active")
        self.assertEqual(status["session"]["engine"], "claude_code")

        # Mark the daemon run ended in registry; run.status observer syncs session to ended.
        rec = dict(registry.get(run_id))
        rec["state"] = "ended"
        registry.put(rec)
        rs = control.call("run.status", {"run_id": run_id})
        self.assertEqual(rs["code"], "ok")
        after = control.call("session.status", {"session_id": run_id})
        self.assertEqual(after["session"]["status"], "ended")

    def test_session_turn_launches_real_daemon_run_without_duplicate_session(self) -> None:
        tmpdir, hooks, control, _reg, _kill, starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        root = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "turn one"})
        self.assertEqual(root["code"], "started")
        root_id = root["run"]["run_id"]
        self.assertEqual(len(starter.calls), 1)

        # Stale expected_revision refuses before launching any daemon run.
        stale = control.call(
            "session.turn",
            {
                "command_id": "cmd-stale-0001",
                "session_id": root_id,
                "prompt": "nope",
                "expected_revision": 99,
            },
        )
        self.assertEqual(stale["code"], "conflict")
        self.assertEqual(stale["detail"], "stale_revision")
        self.assertEqual(len(starter.calls), 1)

        # Valid turn launches a second real daemon run and keeps one root session.
        turn = control.call(
            "session.turn",
            {"command_id": "cmd-turn-0001", "session_id": root_id, "prompt": "turn two"},
        )
        self.assertEqual(turn["code"], "ok", turn)
        turn_run_id = turn["run_id"]
        self.assertNotEqual(turn_run_id, root_id)
        self.assertEqual(len(starter.calls), 2)
        self.assertEqual(starter.calls[1]["engine"], "claude_code")
        self.assertEqual(starter.calls[1]["prompt"], "turn two")

        # Receipt replay does not launch a third run.
        replay = control.call(
            "session.turn",
            {"command_id": "cmd-turn-0001", "session_id": root_id, "prompt": "turn two"},
        )
        self.assertEqual(replay["code"], "ok")
        self.assertEqual(replay["run_id"], turn_run_id)
        self.assertEqual(len(starter.calls), 2)

        # session.list shows only the single root session, never a phantom duplicate for turn_run_id.
        listed = control.call("session.list", {})
        self.assertEqual([s["session_id"] for s in listed["sessions"]], [root_id])
        self.assertEqual(len(listed["sessions"][0]["turns"]), 2)

    def test_cross_family_subagent_and_mcp_spawn_launch_real_child_daemon_runs(self) -> None:
        tmpdir, hooks, control, registry, _kill, starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        orch = session_hooks.orchestrator_of(hooks)
        provider = mcp_hooks.provider_of(hooks)

        root = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "parent work"})
        root_id = root["run"]["run_id"]

        # Direct orchestrator cross-family spawn parented to the real daemon run_id.
        sub1 = orch.spawn_subagent(
            {
                "parent_run_id": root_id,
                "thread_id": root_id,
                "target_engine": "codex",
                "role": "auditor",
                "prompt": "audit module",
            }
        )
        self.assertEqual(sub1["code"], "ok", sub1)
        self.assertEqual(sub1["parent_family"], "anthropic")
        self.assertEqual(sub1["target_family"], "openai")
        self.assertTrue(sub1["child_run_id"].startswith("run-"))
        self.assertEqual(starter.calls[-1]["engine"], "codex")

        # MCP JSON-RPC spawn_subagent on the shared composed provider.
        out_q: queue.Queue = queue.Queue()
        mcp_session = provider.make_session(control, out_q.put)
        self.addCleanup(mcp_session.close)
        mcp_session.receive(
            Frame(
                message={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                }
            )
        )
        self.assertEqual(out_q.get(timeout=5.0)["result"]["protocolVersion"], "2025-06-18")
        mcp_session.receive(Frame(message={"jsonrpc": "2.0", "method": "notifications/initialized"}))

        spawn_res = _mcp_call(
            mcp_session,
            out_q,
            2,
            "spawn_subagent",
            {
                "parent_run_id": root_id,
                "thread_id": root_id,
                "target_engine": "opencode",
                "role": "verifier",
                "prompt": "verify output",
            },
        )
        self.assertFalse(spawn_res["isError"], spawn_res)
        sub2 = spawn_res["structuredContent"]
        self.assertEqual(sub2["code"], "ok")
        self.assertEqual(sub2["target_family"], "opencode")
        self.assertTrue(sub2["child_run_id"].startswith("run-"))
        self.assertEqual(starter.calls[-1]["engine"], "opencode")

        # session.list still contains ONLY the root daemon run (no phantom root sessions for subagents).
        listed = control.call("session.list", {})
        self.assertEqual([s["session_id"] for s in listed["sessions"]], [root_id])

        # MCP list_thread_agents sees parent + both cross-family children.
        agents_res = _mcp_call(mcp_session, out_q, 3, "list_thread_agents", {"thread_id": root_id})
        self.assertFalse(agents_res["isError"])
        families = {a["engine"]: a["family"] for a in agents_res["structuredContent"]["agents"]}
        self.assertEqual(families, {"claude_code": "anthropic", "codex": "openai", "opencode": "opencode"})

        # Ending child run 1 in registry is reflected automatically on await_subagent via refresh hook.
        rec1 = dict(registry.get(sub1["child_run_id"]))
        rec1["state"] = "ended"
        registry.put(rec1)
        awaited = _mcp_call(
            mcp_session,
            out_q,
            4,
            "await_subagent",
            {"subagent_id": sub1["subagent_id"], "timeout_ms": 500},
        )
        self.assertFalse(awaited["isError"], awaited)
        self.assertEqual(awaited["structuredContent"]["status"], "completed")

        # Failing child run 2 observed via run.status transitions subagent 2 to failed.
        rec2 = dict(registry.get(sub2["child_run_id"]))
        rec2["state"] = "failed"
        registry.put(rec2)
        control.call("run.status", {"run_id": sub2["child_run_id"]})
        awaited2 = orch.await_subagent({"subagent_id": sub2["subagent_id"], "timeout_ms": 500})
        self.assertEqual(awaited2["code"], "ok")
        self.assertEqual(awaited2["status"], "failed")
        self.assertEqual(awaited2["error"], "daemon_state:failed")

    def test_cascading_session_stop_calls_real_run_stop_and_honors_pending(self) -> None:
        tmpdir, hooks, control, registry, kill, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        orch = session_hooks.orchestrator_of(hooks)
        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "p1"})["run"]["run_id"]
        turn = control.call("session.turn", {"command_id": "cmd-turn-stop1", "session_id": root_id, "prompt": "p2"})
        turn_id = turn["run_id"]
        sub = orch.spawn_subagent(
            {
                "parent_run_id": root_id,
                "thread_id": root_id,
                "target_engine": "codex",
                "role": "worker",
                "prompt": "child work",
            }
        )
        child_id = sub["child_run_id"]

        stopped = orch.session_stop({"session_id": root_id})
        self.assertEqual(stopped["code"], "stopped", stopped)
        self.assertEqual(stopped["stopped_subagents"], [sub["subagent_id"]])
        expected_cgroups = {
            f"/sys/fs/cgroup/fake/{child_id}",
            f"/sys/fs/cgroup/fake/{turn_id}",
            f"/sys/fs/cgroup/fake/{root_id}",
        }
        self.assertEqual(set(kill.requests), expected_cgroups)
        for rid in (root_id, turn_id, child_id):
            self.assertEqual(registry.get(rid)["state"], "stopped")
        self.assertEqual(control.call("session.status", {"session_id": root_id})["session"]["status"], "stopped")

        # Truthful pending Stop when kill tree reports POPULATED.
        p_tmp, p_hooks, p_ctrl, _p_reg, _p_kill, _p_st, p_ctx, p_store = _make_composed_daemon(
            kill=FakeKillTree(answers=(POPULATED,))
        )
        self.addCleanup(_shutdown_harness, p_tmp, p_hooks, p_ctx, p_store)
        p_orch = session_hooks.orchestrator_of(p_hooks)
        p_root = p_ctrl.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "p"})["run"]["run_id"]
        pending = p_orch.session_stop({"session_id": p_root})
        self.assertEqual(pending["code"], "pending")
        self.assertEqual(p_ctrl.call("session.status", {"session_id": p_root})["session"]["status"], "stopping")

    def test_stop_during_launch_race_and_alias_collision_guards(self) -> None:
        orch = CrossFamilyOrchestrator()
        entered = threading.Event()
        release = threading.Event()
        stopped_run_ids: list[str] = []

        def slow_starter(_payload: dict) -> dict:
            entered.set()
            release.wait(timeout=5.0)
            return {"run_id": "run-late-child", "status": "running"}

        def recording_stopper(sub) -> dict:
            if sub.child_run_id:
                stopped_run_ids.append(sub.child_run_id)
            return {"code": "stopped"}

        orch.set_starter(slow_starter)
        orch.set_stopper(recording_stopper)
        ses = orch.session_start({"engine": "claude_code", "prompt": "root"})["session"]
        holder: dict[str, dict] = {}

        def do_spawn() -> None:
            holder["spawn"] = orch.spawn_subagent(
                {
                    "parent_run_id": ses["session_id"],
                    "thread_id": ses["thread_id"],
                    "target_engine": "codex",
                    "role": "worker",
                    "prompt": "slow launch",
                }
            )

        t = threading.Thread(target=do_spawn)
        t.start()
        self.assertTrue(entered.wait(timeout=5.0))
        stop_ans = orch.stop_thread(ses["thread_id"])
        self.assertEqual(stop_ans["code"], "stopped")
        release.set()
        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(stopped_run_ids, ["run-late-child"])
        self.assertEqual(holder["spawn"]["status"], "stopped")

        # Late stop-during-launch returning pending must keep subagent truthfully "stopping".
        p_orch = CrossFamilyOrchestrator()
        p_entered, p_release = threading.Event(), threading.Event()
        p_orch.set_starter(lambda _p: (p_entered.set(), p_release.wait(timeout=5.0), {"run_id": "run-late-pend"})[2])
        p_orch.set_stopper(lambda sub: {"code": "pending"} if sub.child_run_id else {"code": "stopped"})
        p_ses = p_orch.session_start({"engine": "claude_code", "prompt": "p-root"})["session"]
        p_box: dict[str, dict] = {}
        pt = threading.Thread(
            target=lambda: p_box.setdefault(
                "spawn",
                p_orch.spawn_subagent(
                    {
                        "parent_run_id": p_ses["session_id"],
                        "thread_id": p_ses["thread_id"],
                        "target_engine": "codex",
                        "role": "late-pend",
                        "prompt": "slow",
                    }
                ),
            )
        )
        pt.start()
        self.assertTrue(p_entered.wait(timeout=5.0))
        p_orch.stop_thread(p_ses["thread_id"])
        p_release.set()
        pt.join(timeout=5.0)
        self.assertEqual(p_box["spawn"]["status"], "stopping")
        self.assertEqual(p_orch.store.get_subagent(p_box["spawn"]["subagent_id"]).status, "stopping")

        # Alias / subagent_id collision guard in update_subagent_launch.
        orch2 = CrossFamilyOrchestrator()
        s2 = orch2.session_start({"engine": "claude_code", "prompt": "root2"})["session"]
        a = orch2.spawn_subagent(
            {
                "parent_run_id": s2["session_id"],
                "thread_id": s2["thread_id"],
                "target_engine": "codex",
                "role": "a",
                "prompt": "a",
            }
        )
        b = orch2.spawn_subagent(
            {
                "parent_run_id": s2["session_id"],
                "thread_id": s2["thread_id"],
                "target_engine": "opencode",
                "role": "b",
                "prompt": "b",
            }
        )
        with self.assertRaises(SessionError) as ctx:
            orch2.store.update_subagent_launch(b["subagent_id"], child_run_id=a["subagent_id"])
        self.assertEqual((ctx.exception.code, ctx.exception.detail), ("conflict", "run_exists"))

    def test_stop_services_detaches_observer_without_stopping_runs(self) -> None:
        tmpdir, hooks, control, registry, kill, _starter, context, store = _make_composed_daemon()
        try:
            orch = session_hooks.orchestrator_of(hooks)
            root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "live"})["run"]["run_id"]
            self.assertEqual(len(control._run_observers), 1)

            hooks.stop_services(context)
            self.assertEqual(len(control._run_observers), 0)
            self.assertEqual(kill.requests, [])
            self.assertEqual(registry.get(root_id)["state"], "running")

            # A subsequent run.start does not mutate the detached orchestrator.
            after_id = control.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "after"})["run"]["run_id"]
            self.assertIsNone(orch.store.get_session(after_id))
        finally:
            try:
                store.close()
            finally:
                tmpdir.cleanup()

    def test_concurrent_turns_spawns_and_lists_no_duplicate_sessions(self) -> None:
        tmpdir, hooks, control, _reg, _kill, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        orch = session_hooks.orchestrator_of(hooks)
        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        errors: list[Exception] = []
        barrier = threading.Barrier(8)

        def worker(idx: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                if idx < 3:
                    ans = control.call(
                        "session.turn",
                        {"command_id": f"cmd-conc-{idx:04d}", "session_id": root_id, "prompt": f"turn {idx}"},
                    )
                    assert ans["code"] == "ok", ans
                elif idx < 6:
                    ans = orch.spawn_subagent(
                        {
                            "parent_run_id": root_id,
                            "thread_id": root_id,
                            "target_engine": "codex" if idx % 2 else "opencode",
                            "role": f"worker-{idx}",
                            "prompt": f"sub {idx}",
                        }
                    )
                    assert ans["code"] == "ok", ans
                else:
                    for _ in range(10):
                        listed = control.call("session.list", {})
                        assert listed["code"] == "ok", listed
                        assert [s["session_id"] for s in listed["sessions"]] == [root_id], listed
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
        self.assertEqual(errors, [])
        listed = control.call("session.list", {})
        self.assertEqual([s["session_id"] for s in listed["sessions"]], [root_id])
        self.assertEqual(len(listed["sessions"][0]["turns"]), 4)
        self.assertEqual(len(orch.store.descendant_subagents(root_id)), 3)

    def test_session_stop_stops_live_turn_run_after_root_run_ended(self) -> None:
        # Ordering A: root run ends -> session.turn launches live turn -> session.stop stops turn run.
        tmpdir, hooks, control, registry, kill, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "t1"})["run"]["run_id"]
        rec = dict(registry.get(root_id))
        rec["state"] = "ended"
        registry.put(rec)
        control.call("run.status", {"run_id": root_id})
        self.assertEqual(control.call("session.status", {"session_id": root_id})["session"]["status"], "ended")

        turn = control.call("session.turn", {"command_id": "cmd-after-end1", "session_id": root_id, "prompt": "t2"})
        self.assertEqual(turn["code"], "ok", turn)
        turn_id = turn["run_id"]
        self.assertEqual(control.call("session.status", {"session_id": root_id})["session"]["status"], "active")

        stopped = orch.session_stop({"session_id": root_id})
        self.assertEqual(stopped["code"], "stopped", stopped)
        self.assertIn(f"/sys/fs/cgroup/fake/{turn_id}", kill.requests)
        self.assertEqual(registry.get(turn_id)["state"], "stopped")
        self.assertEqual(control.call("session.status", {"session_id": root_id})["session"]["status"], "stopped")

        # Ordering B: turn launched -> root run ends while turn still live -> session stays active, stop honors pending.
        p_tmp, p_hooks, p_ctrl, p_reg, p_kill, _p_st, p_ctx, p_store = _make_composed_daemon(
            kill=FakeKillTree(answers=(POPULATED,))
        )
        self.addCleanup(_shutdown_harness, p_tmp, p_hooks, p_ctx, p_store)
        p_orch = session_hooks.orchestrator_of(p_hooks)

        p_root = p_ctrl.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "r1"})["run"]["run_id"]
        p_turn = p_ctrl.call("session.turn", {"command_id": "cmd-live-pend1", "session_id": p_root, "prompt": "r2"})["run_id"]
        p_rec = dict(p_reg.get(p_root))
        p_rec["state"] = "ended"
        p_reg.put(p_rec)
        p_ctrl.call("run.status", {"run_id": p_root})
        self.assertEqual(p_ctrl.call("session.status", {"session_id": p_root})["session"]["status"], "active")

        pending = p_orch.session_stop({"session_id": p_root})
        self.assertEqual(pending["code"], "pending", pending)
        self.assertIn(f"/sys/fs/cgroup/fake/{p_turn}", p_kill.requests)
        self.assertEqual(p_ctrl.call("session.status", {"session_id": p_root})["session"]["status"], "stopping")

    def test_turn_run_can_serve_as_cross_family_subagent_parent(self) -> None:
        tmpdir, hooks, control, _reg, _kill, starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        turn = control.call("session.turn", {"command_id": "cmd-parent-trn1", "session_id": root_id, "prompt": "turn 2"})
        self.assertEqual(turn["code"], "ok", turn)
        turn_id = turn["run_id"]

        sub = orch.spawn_subagent(
            {
                "parent_run_id": turn_id,
                "thread_id": root_id,
                "target_engine": "codex",
                "role": "turn-child",
                "prompt": "inspect turn",
            }
        )
        self.assertEqual(sub["code"], "ok", sub)
        self.assertEqual((sub["depth"], sub["parent_family"], sub["target_family"]), (1, "anthropic", "openai"))
        self.assertTrue(sub["child_run_id"].startswith("run-"))
        self.assertEqual(starter.calls[-1]["engine"], "codex")

        msg = orch.send_thread_message(
            {"thread_id": root_id, "from_agent_id": turn_id, "to_agent_id": sub["subagent_id"], "body": "from turn"}
        )
        self.assertEqual(msg["code"], "ok", msg)
        self.assertEqual((msg["message"]["from_family"], msg["message"]["to_family"]), ("anthropic", "openai"))

    def test_forged_tagged_client_key_cannot_hijack_other_tenant_session_or_subagent(self) -> None:
        tmpdir, hooks, control, registry, _kill, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        victim_root = control.call("run.start", {"tenant": "victim", "engine": "claude_code", "prompt": "v"})["run"]["run_id"]
        victim_sub = orch.spawn_subagent(
            {
                "parent_run_id": victim_root,
                "thread_id": victim_root,
                "target_engine": "codex",
                "role": "v-worker",
                "prompt": "work",
            }
        )
        self.assertEqual(victim_sub["code"], "ok")
        sub_id = victim_sub["subagent_id"]

        # Attacker in another tenant sends forged tagged client_keys.
        forged_turn = control.call(
            "run.start",
            {
                "tenant": "attacker",
                "engine": "codex",
                "prompt": "spoof turn",
                "client_key": f"session_turn:{victim_root}:spoof",
            },
        )["run"]["run_id"]
        forged_sub = control.call(
            "run.start",
            {
                "tenant": "attacker",
                "engine": "codex",
                "prompt": "spoof sub",
                "client_key": f"subagent:{sub_id}",
            },
        )["run"]["run_id"]
        same_tenant_spoof = control.call(
            "run.start",
            {
                "tenant": "victim",
                "engine": "codex",
                "prompt": "spoof same tenant",
                "client_key": f"subagent:{sub_id}",
            },
        )["run"]["run_id"]

        # Failing the forged runs must never alter victim_sub or hijack victim_root.
        for rid in (forged_turn, forged_sub, same_tenant_spoof):
            rec = dict(registry.get(rid))
            rec["state"] = "failed"
            registry.put(rec)
            control.call("run.status", {"run_id": rid})

        self.assertEqual(orch.store.get_subagent(sub_id).status, "running")
        self.assertEqual(control.call("session.status", {"session_id": victim_root})["session"]["status"], "active")
        listed = {s["session_id"]: s["tenant"] for s in control.call("session.list", {})["sessions"]}
        self.assertEqual(
            listed,
            {
                victim_root: "victim",
                forged_turn: "attacker",
                forged_sub: "attacker",
                same_tenant_spoof: "victim",
            },
        )


if __name__ == "__main__":
    unittest.main()
