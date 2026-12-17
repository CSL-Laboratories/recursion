"""End-to-end and concurrency tests for live sessions, cross-family subagents, and MCP exposure."""

from __future__ import annotations

import json
import os
import queue
import threading
import time
import unittest
from typing import Any

from recursion_core.control import hooks as control_hooks
from recursion_core.control import mcp_tools
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp import server as mcp_server
from recursion_core.control.mcp import tools as mcp_table
from recursion_core.control.mcp.framing import Frame, encode
from recursion_core.control.tests.test_seams import FakeStore
from recursion_core.sessions import (
    ENGINE_FAMILIES, MAX_MESSAGE_BYTES, MAX_SUBAGENT_DEPTH, MAX_THREAD_INBOX,
    MAX_THREAD_SUBAGENTS, CrossFamilyOrchestrator, SessionStore,
)
from recursion_core.sessions import hooks as session_hooks

INIT_MSG = {
    "jsonrpc": "2.0", "id": "init-1", "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "xfam-test", "version": "1.0"}},
}


class _DummyControlAPI:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def call(self, method: str, params: dict | None = None) -> dict:
        self.calls.append((method, params))
        return {"code": "ok", "runs": []} if method == "run.list" else {"code": "ok", "method": method}


class _QueueCapture:
    def __init__(self) -> None:
        self.messages: queue.Queue[dict] = queue.Queue()

    def __call__(self, message: dict) -> bool:
        encode(message)
        self.messages.put(message)
        return True

    def next(self, timeout: float = 10.0) -> dict:
        return self.messages.get(timeout=timeout)


class _PipeCapture:
    def __init__(self) -> None:
        self._buf = b""
        self._lock = threading.Lock()
        self.messages: queue.Queue[dict] = queue.Queue()

    def write(self, data: bytes) -> int:
        with self._lock:
            self._buf += data
            while b"\n" in self._buf:
                line, self._buf = self._buf.split(b"\n", 1)
                self.messages.put(json.loads(line.decode("utf-8")))
        return len(data)

    def flush(self) -> None:
        pass

    def next(self, timeout: float = 10.0) -> dict:
        return self.messages.get(timeout=timeout)


class CompositionAndHooksTest(unittest.TestCase):
    def test_compose_loads_sessions_and_mcp_hooks_cleanly(self) -> None:
        composed = control_hooks.compose()
        orchestrator = session_hooks.orchestrator_of(composed)
        sessions_svc = session_hooks.service_of(composed)
        mcp_provider = mcp_hooks.provider_of(composed)

        self.assertIsInstance(orchestrator, CrossFamilyOrchestrator)
        self.assertIs(sessions_svc.orchestrator, orchestrator)
        self.assertIs(mcp_provider.orchestrator, orchestrator)
        for name in ("session.list", "session.status", "session.turn"):
            self.assertIn(name, composed.methods.registered())

        ctx = control_hooks.ServiceContext(store=None)
        composed.start_services(ctx)
        try:
            self.assertTrue(sessions_svc.ready)
            self.assertTrue(mcp_provider.ready)
            self.assertTrue(composed.service_ready(session_hooks.SERVICE_NAME))
            self.assertTrue(composed.service_ready(mcp_hooks.SERVICE_NAME))
        finally:
            composed.stop_services(ctx)
        self.assertFalse(sessions_svc.ready)
        self.assertFalse(mcp_provider.ready)

    def test_opt_in_lifecycle_methods_dispatch_with_receipts(self) -> None:
        store = FakeStore()
        self.addCleanup(store.close)
        hooks = control_hooks.Hooks()
        orch = CrossFamilyOrchestrator()
        session_hooks.install(hooks, orch, include_lifecycle_methods=True)
        mcp_hooks.install(hooks, orch)
        hooks.freeze()
        hooks.store = store
        hooks.methods.store = store

        for name in ("session.start", "session.turn", "session.status", "session.list", "session.stop"):
            self.assertIn(name, hooks.methods.registered())

        started = hooks.methods.dispatch(
            "session.start", {"command_id": "cmd-start-0001", "engine": "claude_code", "prompt": "boot"},
            control_hooks.OWNER, None,
        )
        self.assertEqual(started["code"], "ok", started)
        sid = started["session"]["session_id"]
        self.assertEqual(started["session"]["family"], "anthropic")

        replay = hooks.methods.dispatch(
            "session.start", {"command_id": "cmd-start-0001", "engine": "claude_code", "prompt": "boot"},
            control_hooks.OWNER, None,
        )
        self.assertEqual(replay["session"]["session_id"], sid)

        turn = hooks.methods.dispatch(
            "session.turn",
            {"command_id": "cmd-turn-0001", "session_id": sid, "prompt": "follow up", "expected_revision": 1},
            control_hooks.OWNER, None,
        )
        self.assertEqual((turn["code"], turn["session"]["revision"]), ("ok", 2))

        listed = hooks.methods.dispatch("session.list", {}, control_hooks.OWNER, None)
        self.assertEqual([item["session_id"] for item in listed["sessions"]], [sid])
        status = hooks.methods.dispatch("session.status", {"session_id": sid}, control_hooks.OWNER, None)
        self.assertEqual(len(status["session"]["turns"]), 2)
        stopped = hooks.methods.dispatch(
            "session.stop", {"command_id": "cmd-stop-0001", "session_id": sid}, control_hooks.OWNER, None,
        )
        self.assertEqual(stopped["code"], "stopped", stopped)

    def test_legacy_four_mcp_tools_remain_unchanged(self) -> None:
        self.assertEqual(len(mcp_tools.TOOLS), 4)
        self.assertEqual(
            [tool.name for tool in mcp_table.tool_table()],
            ["recursion_run_list", "recursion_run_status", "recursion_run_start", "recursion_run_stop"],
        )
        composed_tools = mcp_hooks.composed_tool_table()
        self.assertEqual(len(composed_tools), 8)
        self.assertEqual(
            [tool.name for tool in composed_tools[4:]],
            ["spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"],
        )
        for tool in mcp_hooks.cross_family_tool_table():
            mcp_table._require_supported(tool.input_schema, tool.name)
            self.assertIs(tool.input_schema.get("additionalProperties"), False)


class CrossFamilyOrchestrationTest(unittest.TestCase):
    def test_parent_claude_spawns_codex_and_opencode_messages_and_awaits(self) -> None:
        orch = CrossFamilyOrchestrator()
        workers: list[threading.Thread] = []

        def starter(req: dict[str, Any]) -> dict[str, Any]:
            sub_id, root_tid = req["subagent_id"], req["root_thread_id"]
            engine, family = req["target_engine"], req["target_family"]

            def worker() -> None:
                inbox = orch.recv_thread_messages({"thread_id": root_tid, "agent_id": sub_id, "timeout_ms": 5000})
                self.assertEqual((inbox["code"], len(inbox["messages"])), ("ok", 1))
                msg = inbox["messages"][0]
                reply = orch.send_thread_message({
                    "thread_id": root_tid, "from_agent_id": sub_id, "to_agent_id": req["parent_run_id"],
                    "body": f"ack from {engine}/{family}: {msg['body']}",
                })
                self.assertEqual(reply["code"], "ok")
                orch.complete_subagent(
                    sub_id, status="completed", result={"engine": engine, "family": family, "heard": msg["body"]},
                )

            thread = threading.Thread(target=worker, daemon=True)
            workers.append(thread)
            thread.start()
            return {"run_id": f"run-{sub_id}", "status": "running"}

        orch.set_starter(starter)
        parent = orch.session_start({"engine": "claude_code", "prompt": "coordinate work"})
        parent_id, thread_id = parent["session"]["session_id"], parent["session"]["thread_id"]
        self.assertEqual((parent["code"], parent["session"]["family"]), ("ok", "anthropic"))

        codex = orch.spawn_subagent({
            "parent_run_id": parent_id, "thread_id": thread_id,
            "target_engine": "codex", "role": "code-verifier", "prompt": "inspect diff",
        })
        opencode = orch.spawn_subagent({
            "parent_run_id": parent_id, "thread_id": thread_id,
            "target_engine": "opencode", "role": "doc-auditor", "prompt": "check docs",
        })
        self.assertEqual((codex["code"], opencode["code"]), ("ok", "ok"))
        self.assertEqual((codex["parent_family"], codex["target_family"]), ("anthropic", "openai"))
        self.assertEqual((opencode["parent_family"], opencode["target_family"]), ("anthropic", "opencode"))
        self.assertLessEqual(codex["handoff_ms"], 25.0)
        self.assertLessEqual(opencode["handoff_ms"], 25.0)

        listed = orch.list_thread_agents({"thread_id": thread_id})
        by_id = {agent["agent_id"]: agent for agent in listed["agents"]}
        self.assertEqual(set(by_id), {parent_id, codex["subagent_id"], opencode["subagent_id"]})
        self.assertEqual(by_id[codex["subagent_id"]]["family"], "openai")
        self.assertEqual(by_id[opencode["subagent_id"]]["family"], "opencode")

        m1 = orch.send_thread_message({
            "thread_id": thread_id, "from_agent_id": parent_id, "to_agent_id": codex["subagent_id"], "body": "audit A",
        })
        m2 = orch.send_thread_message({
            "thread_id": thread_id, "from_agent_id": parent_id, "to_agent_id": opencode["subagent_id"], "body": "docs B",
        })
        self.assertEqual((m1["message"]["from_family"], m1["message"]["to_family"]), ("anthropic", "openai"))
        self.assertEqual((m2["message"]["from_family"], m2["message"]["to_family"]), ("anthropic", "opencode"))
        self.assertLess(m1["message"]["seq"], m2["message"]["seq"])

        res_codex = orch.await_subagent({"subagent_id": codex["subagent_id"], "timeout_ms": 5000})
        res_open = orch.await_subagent({"subagent_id": opencode["subagent_id"], "timeout_ms": 5000})
        self.assertEqual((res_codex["code"], res_codex["status"], res_codex["result"]["heard"]), ("ok", "completed", "audit A"))
        self.assertEqual((res_open["code"], res_open["status"], res_open["result"]["heard"]), ("ok", "completed", "docs B"))

        replies = orch.recv_thread_messages({"thread_id": thread_id, "agent_id": parent_id, "limit": 10})
        self.assertEqual(len(replies["messages"]), 2)
        self.assertEqual({m["from_family"] for m in replies["messages"]}, {"openai", "opencode"})
        self.assertEqual({m["to_family"] for m in replies["messages"]}, {"anthropic"})
        for thread in workers:
            thread.join(timeout=5.0)

    def test_invariants_depth_active_cap_payload_isolation_and_route_policy(self) -> None:
        orch = CrossFamilyOrchestrator()
        ses = orch.session_start({"engine": "codex"})
        sid, tid = ses["session"]["session_id"], ses["session"]["thread_id"]

        cur_parent, cur_thread = sid, tid
        for expected_depth in range(1, MAX_SUBAGENT_DEPTH + 1):
            sp = orch.spawn_subagent({
                "parent_run_id": cur_parent, "thread_id": cur_thread,
                "target_engine": "claude_code" if expected_depth % 2 else "gemini_cli",
                "role": f"hop-{expected_depth}", "prompt": "step",
            })
            self.assertEqual((sp["code"], sp["depth"]), ("ok", expected_depth))
            cur_parent, cur_thread = sp["subagent_id"], sp["child_thread_id"]

        too_deep = orch.spawn_subagent({
            "parent_run_id": cur_parent, "thread_id": cur_thread,
            "target_engine": "grok", "role": "too-deep", "prompt": "step", "depth": 0,
        })
        self.assertEqual(too_deep, {"code": "delegation_limit", "detail": "max_depth_exceeded"})

        oversized = orch.send_thread_message({
            "thread_id": tid, "from_agent_id": sid, "to_agent_id": cur_parent, "body": "x" * (MAX_MESSAGE_BYTES + 1),
        })
        self.assertEqual(oversized, {"code": "request_invalid", "detail": "message_too_large"})

        other_sid = orch.session_start({"engine": "grok"})["session"]["session_id"]
        isolated = orch.send_thread_message({
            "thread_id": tid, "from_agent_id": other_sid, "to_agent_id": sid, "body": "intrude",
        })
        self.assertEqual(isolated, {"code": "scope_refused", "detail": "agent_outside_thread"})

        cap_orch = CrossFamilyOrchestrator()
        cap_ses = cap_orch.session_start({"engine": "claude_code"})
        cap_sid, cap_tid = cap_ses["session"]["session_id"], cap_ses["session"]["thread_id"]
        for idx in range(MAX_THREAD_SUBAGENTS):
            ans = cap_orch.spawn_subagent({
                "parent_run_id": cap_sid, "thread_id": cap_tid, "target_engine": "codex", "role": f"w-{idx}", "prompt": "p",
            })
            self.assertEqual(ans["code"], "ok", ans)
        overflow = cap_orch.spawn_subagent({
            "parent_run_id": cap_sid, "thread_id": cap_tid, "target_engine": "codex", "role": "over", "prompt": "p",
        })
        self.assertEqual(overflow, {"code": "delegation_limit", "detail": "max_thread_subagents_exceeded"})

        first_sub = cap_orch.list_thread_agents({"thread_id": cap_tid})["agents"][1]["agent_id"]
        for idx in range(MAX_THREAD_INBOX):
            self.assertEqual(cap_orch.send_thread_message({
                "thread_id": cap_tid, "from_agent_id": cap_sid, "to_agent_id": first_sub, "body": f"m{idx}",
            })["code"], "ok")
        self.assertEqual(cap_orch.send_thread_message({
            "thread_id": cap_tid, "from_agent_id": cap_sid, "to_agent_id": first_sub, "body": "full",
        }), {"code": "busy", "detail": "inbox_full"})

        def deny_policy(req: dict[str, Any]):
            if req.get("target_engine") == "grok":
                return ("scope_refused", "grok_blocked")
            if req.get("target_engine") == "pi":
                raise RuntimeError("policy crashed")
            return None

        pol_orch = CrossFamilyOrchestrator(route_policy=deny_policy)
        pol_ses = pol_orch.session_start({"engine": "claude_code"})
        p_sid, p_tid = pol_ses["session"]["session_id"], pol_ses["session"]["thread_id"]
        self.assertEqual(
            pol_orch.spawn_subagent({"parent_run_id": p_sid, "thread_id": p_tid, "target_engine": "grok", "role": "r", "prompt": "p"}),
            {"code": "scope_refused", "detail": "grok_blocked"},
        )
        self.assertEqual(
            pol_orch.spawn_subagent({"parent_run_id": p_sid, "thread_id": p_tid, "target_engine": "pi", "role": "r", "prompt": "p"}),
            {"code": "launch_refused", "detail": "route_policy_failed"},
        )
        self.assertEqual(
            pol_orch.spawn_subagent({
                "parent_run_id": p_sid, "thread_id": p_tid, "target_engine": "claude_code",
                "target_family": "openai", "role": "r", "prompt": "p",
            }),
            {"code": "request_invalid", "detail": "family_mismatch"},
        )

    def test_cascading_stop_propagates_and_truthfully_reports_pending(self) -> None:
        stopped_seen: list[str] = []
        orch = CrossFamilyOrchestrator(stopper=lambda sub: (stopped_seen.append(sub.subagent_id) or {"code": "stopped"}))
        ses = orch.session_start({"engine": "claude_code"})
        sid, tid = ses["session"]["session_id"], ses["session"]["thread_id"]

        child = orch.spawn_subagent({
            "parent_run_id": sid, "thread_id": tid, "target_engine": "codex", "role": "child", "prompt": "work",
        })
        grandchild = orch.spawn_subagent({
            "parent_run_id": child["subagent_id"], "thread_id": child["child_thread_id"],
            "target_engine": "antigravity", "role": "grandchild", "prompt": "subwork",
        })
        awaited: dict[str, Any] = {}
        waiter = threading.Thread(
            target=lambda: awaited.setdefault(
                "ans", orch.await_subagent({"subagent_id": grandchild["subagent_id"], "timeout_ms": 5000})
            ),
            daemon=True,
        )
        waiter.start()

        stop_ans = orch.session_stop({"session_id": sid})
        self.assertEqual(stop_ans["code"], "stopped", stop_ans)
        self.assertEqual(set(stop_ans["stopped_subagents"]), {child["subagent_id"], grandchild["subagent_id"]})
        self.assertEqual(stopped_seen[0], grandchild["subagent_id"])
        waiter.join(timeout=5.0)
        self.assertFalse(waiter.is_alive())
        self.assertEqual(awaited["ans"]["status"], "stopped")
        self.assertEqual(orch.session_stop({"session_id": sid})["code"], "ended")
        self.assertEqual(
            orch.spawn_subagent({"parent_run_id": sid, "thread_id": tid, "target_engine": "codex", "role": "late", "prompt": "p"}),
            {"code": "conflict", "detail": "thread_stopped"},
        )

        pending_orch = CrossFamilyOrchestrator(stopper=lambda _sub: {"code": "pending"})
        p_ses = pending_orch.session_start({"engine": "codex"})
        p_sid, p_tid = p_ses["session"]["session_id"], p_ses["session"]["thread_id"]
        p_child = pending_orch.spawn_subagent({
            "parent_run_id": p_sid, "thread_id": p_tid, "target_engine": "claude_code", "role": "c", "prompt": "p",
        })
        p_stop = pending_orch.session_stop({"session_id": p_sid})
        self.assertEqual((p_stop["code"], p_stop["pending_subagents"]), ("pending", [p_child["subagent_id"]]))

    def test_p1_depth_reset_and_alias_overwrite_refused(self) -> None:
        counter = [0]

        def launch(req: dict[str, Any]) -> dict[str, Any]:
            counter[0] += 1
            return {"run_id": f"run-d{req['depth']}-{counter[0]}", "status": "running"}

        orch = CrossFamilyOrchestrator(starter=launch)
        ses = orch.session_start({"engine": "claude_code"})
        sid, root_tid = ses["session"]["session_id"], ses["session"]["thread_id"]
        cur_parent, cur_thread, leaf = sid, root_tid, None
        for d in range(1, MAX_SUBAGENT_DEPTH + 1):
            leaf = orch.spawn_subagent({
                "parent_run_id": cur_parent, "thread_id": cur_thread,
                "target_engine": "codex" if d % 2 else "opencode", "role": f"hop-{d}", "prompt": "go",
            })
            self.assertEqual((leaf["code"], leaf["depth"]), ("ok", d), leaf)
            cur_parent, cur_thread = leaf["child_run_id"], leaf["child_thread_id"]
        assert leaf is not None
        leaf_run_id, leaf_sub_id = leaf["child_run_id"], leaf["subagent_id"]

        for bad_parent in (leaf_run_id, leaf_sub_id):
            self.assertEqual(
                orch.spawn_subagent({"parent_run_id": bad_parent, "thread_id": root_tid,
                                     "target_engine": "grok", "role": "bypass", "prompt": "escape"}),
                {"code": "delegation_limit", "detail": "max_depth_exceeded"},
            )
        self.assertEqual(
            orch.spawn_subagent({"parent_run_id": "impostor-run", "thread_id": root_tid,
                                 "target_engine": "codex", "role": "r", "prompt": "p"}),
            {"code": "unknown_parent", "detail": "impostor-run"},
        )
        sent = orch.send_thread_message({
            "thread_id": root_tid, "from_agent_id": sid, "to_agent_id": leaf_run_id, "body": "for-leaf",
        })
        self.assertEqual((sent["code"], sent["message"]["to_agent_id"]), ("ok", leaf_sub_id))
        self.assertEqual([m["body"] for m in orch.recv_thread_messages({"thread_id": root_tid, "agent_id": leaf_sub_id})["messages"]], ["for-leaf"])
        self.assertEqual(orch.recv_thread_messages({"thread_id": root_tid, "agent_id": sid})["messages"], [])

    def test_p1_invented_thread_refused_and_explicit_root_works(self) -> None:
        started_calls: list[dict[str, Any]] = []
        orch = CrossFamilyOrchestrator(starter=lambda req: started_calls.append(req) or {"status": "running"})
        self.assertEqual(
            orch.spawn_subagent({"parent_run_id": "fake-run", "thread_id": "fake-root-999",
                                 "target_engine": "codex", "role": "rogue", "prompt": "bypass"}),
            {"code": "thread_not_found", "detail": "fake-root-999"},
        )
        self.assertEqual(started_calls, [])
        self.assertNotIn("fake-root-999", orch.store._thread_root)
        self.assertEqual(orch.register_root_thread(root_run_id="run-top-1", thread_id="thr-top-1", engine="codex")["code"], "ok")
        child = orch.spawn_subagent({"parent_run_id": "run-top-1", "thread_id": "thr-top-1",
                                     "target_engine": "claude_code", "role": "helper", "prompt": "assist"})
        self.assertEqual((child["code"], child["depth"], child["parent_family"]), ("ok", 1, "openai"))

    def test_p1_concurrent_subtree_stop_blocks_grandchild_spawn(self) -> None:
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def blocking_stopper(_sub):
            entered.set()
            release.wait(timeout=5.0)
            return {"code": "stopped"}

        orch = CrossFamilyOrchestrator(stopper=blocking_stopper)
        ses = orch.session_start({"engine": "claude_code"})
        sid, root_tid = ses["session"]["session_id"], ses["session"]["thread_id"]
        child_a = orch.spawn_subagent({"parent_run_id": sid, "thread_id": root_tid,
                                       "target_engine": "codex", "role": "a", "prompt": "run"})
        self.assertEqual(child_a["code"], "ok")
        stop_box: dict[str, Any] = {}
        stop_thread = threading.Thread(
            target=lambda: stop_box.setdefault("ans", orch.stop_thread(child_a["child_thread_id"])), daemon=True,
        )
        stop_thread.start()
        self.assertTrue(entered.wait(timeout=5.0))
        for tid_arg in (root_tid, child_a["child_thread_id"]):
            self.assertEqual(
                orch.spawn_subagent({"parent_run_id": child_a["subagent_id"], "thread_id": tid_arg,
                                     "target_engine": "gemini_cli", "role": "grandchild", "prompt": "sneak"}),
                {"code": "conflict", "detail": "thread_stopped"},
            )
        release.set()
        stop_thread.join(timeout=5.0)
        self.assertEqual((stop_thread.is_alive(), stop_box["ans"]["code"]), (False, "stopped"))
        self.assertEqual(stop_box["ans"]["stopped_subagents"], [child_a["subagent_id"]])
        self.assertEqual(orch.store.descendant_subagents(child_a["child_thread_id"], active_only=True), [])

    def test_p2_stop_truthfulness_policy_metadata_sanitized_error_and_turn_bounds(self) -> None:
        orch_ref: list[CrossFamilyOrchestrator] = []

        def racing_stopper(sub):
            orch_ref[0].complete_subagent(sub.subagent_id, status="completed", result={"done": True})
            return {"code": "stopped"}

        stop_orch = CrossFamilyOrchestrator(stopper=racing_stopper)
        orch_ref.append(stop_orch)
        s0 = stop_orch.session_start({"engine": "claude_code"})["session"]
        c0 = stop_orch.spawn_subagent({"parent_run_id": s0["session_id"], "thread_id": s0["thread_id"],
                                       "target_engine": "codex", "role": "racer", "prompt": "p"})
        st = stop_orch.session_stop({"session_id": s0["session_id"]})
        self.assertEqual((st["code"], st["stopped_subagents"], stop_orch.store.get_subagent(c0["subagent_id"]).status),
                         ("stopped", [], "completed"))

        seen: list[dict[str, Any]] = []
        pol_orch = CrossFamilyOrchestrator(route_policy=lambda desc: (seen.append(desc) and None))
        s1 = pol_orch.session_start({"engine": "claude_code"})["session"]
        c1 = pol_orch.spawn_subagent({"parent_run_id": s1["session_id"], "thread_id": s1["thread_id"],
                                      "target_engine": "codex", "role": "lvl1", "prompt": "p"})
        c2 = pol_orch.spawn_subagent({"parent_run_id": c1["subagent_id"], "thread_id": c1["child_thread_id"],
                                      "target_engine": "opencode", "role": "lvl2", "prompt": "p", "depth": 0})
        self.assertEqual((c2["code"], c2["depth"]), ("ok", 2))
        self.assertEqual((seen[-1]["depth"], seen[-1]["parent_engine"], seen[-1]["parent_family"], seen[-1]["target_engine"]),
                         (2, "codex", "openai", "opencode"))

        err_orch = CrossFamilyOrchestrator(starter=lambda _r: (_ for _ in ()).throw(RuntimeError("sk-secret-value")))
        s2 = err_orch.session_start({"engine": "claude_code"})["session"]
        failed = err_orch.spawn_subagent({"parent_run_id": s2["session_id"], "thread_id": s2["thread_id"],
                                          "target_engine": "codex", "role": "boom", "prompt": "p"})
        aw = err_orch.await_subagent({"subagent_id": failed["subagent_id"], "timeout_ms": 1000})
        self.assertEqual((failed["code"], aw["status"], aw["error"]), ("start_failed", "failed", "starter_error:RuntimeError"))
        self.assertNotIn("sk-secret", str(aw))

        bound_orch = CrossFamilyOrchestrator(store=SessionStore(max_session_turns=2))
        s3 = bound_orch.session_start({"engine": "claude_code"})["session"]
        self.assertEqual(bound_orch.session_turn({"session_id": s3["session_id"], "prompt": "a" * (MAX_MESSAGE_BYTES + 1)}),
                         {"code": "request_invalid", "detail": "prompt_too_large"})
        self.assertEqual(bound_orch.session_turn({"session_id": s3["session_id"], "prompt": "t1"})["code"], "ok")
        self.assertEqual(bound_orch.session_turn({"session_id": s3["session_id"], "prompt": "t2"})["code"], "ok")
        self.assertEqual(bound_orch.session_turn({"session_id": s3["session_id"], "prompt": "t3"}),
                         {"code": "conflict", "detail": "max_turns_exceeded"})


class MCPJsonRpcDispatchTest(unittest.TestCase):
    def test_mcp_session_and_stdio_serve_cross_family_tools(self) -> None:
        composed = control_hooks.compose()
        orch = session_hooks.orchestrator_of(composed)
        provider = mcp_hooks.provider_of(composed)
        api = _DummyControlAPI()
        orch.set_starter(lambda req: {"status": "completed", "result": {"echo": req["prompt"], "family": req["target_family"]}})
        ses = orch.session_start({"engine": "claude_code", "prompt": "mcp parent"})
        parent_id, thread_id = ses["session"]["session_id"], ses["session"]["thread_id"]

        # Default LegacySession still advertises exactly the 4 legacy tools.
        legacy_out = _QueueCapture()
        legacy = mcp_server.LegacySession(api, legacy_out)
        legacy.receive(Frame(message=INIT_MSG))
        self.assertEqual(legacy_out.next()["result"]["protocolVersion"], "2025-06-18")
        legacy.receive(Frame(message={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        self.assertEqual(len(legacy_out.next()["result"]["tools"]), 4)
        legacy.close()

        # Composed provider over real server.serve pipe serves all 8 tools and executes cross-family flow.
        read_fd, write_fd = os.pipe()
        instream = os.fdopen(read_fd, "rb")
        out = _PipeCapture()
        status_box: list[int] = []
        thread = threading.Thread(target=lambda: status_box.append(provider.serve(api, instream, out)), daemon=True)
        thread.start()

        def send(msg: dict[str, Any]) -> None:
            os.write(write_fd, encode(msg))

        try:
            send(INIT_MSG)
            self.assertEqual(out.next()["result"]["protocolVersion"], "2025-06-18")

            send({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
            names = [item["name"] for item in out.next()["result"]["tools"]]
            self.assertEqual(len(names), 8)
            self.assertEqual(names[4:], ["spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message"])

            send({"jsonrpc": "2.0", "id": 11, "method": "tools/call",
                  "params": {"name": "list_thread_agents", "arguments": {"thread_id": thread_id, "bogus": 1}}})
            self.assertEqual(out.next()["error"]["code"], -32602)

            send({"jsonrpc": "2.0", "id": 12, "method": "tools/call",
                  "params": {"name": "recursion_run_list", "arguments": {}}})
            self.assertIs(out.next()["result"]["isError"], False)
            self.assertEqual(api.calls[-1], ("run.list", {}))

            send({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {
                "name": "spawn_subagent",
                "arguments": {"parent_run_id": parent_id, "thread_id": thread_id, "target_engine": "codex",
                              "role": "reviewer", "prompt": "check invariants"},
            }})
            spawn_ans = out.next()
            self.assertIs(spawn_ans["result"]["isError"], False, spawn_ans)
            spawned = spawn_ans["result"]["structuredContent"]
            self.assertEqual(spawned["target_family"], "openai")
            self.assertLessEqual(spawned["handoff_ms"], 25.0)
            sub_id = spawned["subagent_id"]

            send({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {
                "name": "send_thread_message",
                "arguments": {"thread_id": thread_id, "from_agent_id": parent_id, "to_agent_id": sub_id, "body": "hello"},
            }})
            msg_ans = out.next()
            self.assertIs(msg_ans["result"]["isError"], False, msg_ans)
            self.assertEqual(msg_ans["result"]["structuredContent"]["message"]["to_family"], "openai")

            send({"jsonrpc": "2.0", "id": 15, "method": "tools/call",
                  "params": {"name": "list_thread_agents", "arguments": {"thread_id": thread_id}}})
            agents_ans = out.next()
            self.assertEqual(len(agents_ans["result"]["structuredContent"]["agents"]), 2)

            send({"jsonrpc": "2.0", "id": 16, "method": "tools/call",
                  "params": {"name": "await_subagent", "arguments": {"subagent_id": sub_id, "timeout_ms": 2000}}})
            await_ans = out.next()
            self.assertEqual(await_ans["result"]["structuredContent"]["status"], "completed")
            self.assertEqual(await_ans["result"]["structuredContent"]["result"]["family"], "openai")
        finally:
            os.close(write_fd)
            thread.join(timeout=10.0)
            instream.close()
        self.assertEqual((thread.is_alive(), status_box), (False, [0]))


class FreeThreadedConcurrencyTest(unittest.TestCase):
    def test_eight_threads_twenty_ops_zero_races_zero_drops(self) -> None:
        orch = CrossFamilyOrchestrator(
            starter=lambda req: {"status": "completed", "result": {"engine": req["target_engine"], "family": req["target_family"]}}
        )
        engines = ("codex", "opencode", "gemini_cli", "grok", "antigravity", "claude_code")
        ses = orch.session_start({"engine": "claude_code", "prompt": "stress root"})
        parent_id, thread_id = ses["session"]["session_id"], ses["session"]["thread_id"]

        workers_count, ops_per_worker = 8, 20
        barrier = threading.Barrier(workers_count)
        errors: list[BaseException] = []
        spawned_ids: list[str] = []
        sent_seqs: list[int] = []
        lock = threading.Lock()

        def run_worker(wid: int) -> None:
            try:
                barrier.wait(timeout=10.0)
                for step in range(ops_per_worker):
                    eng = engines[(wid + step) % len(engines)]
                    sp = orch.spawn_subagent({
                        "parent_run_id": parent_id, "thread_id": thread_id,
                        "target_engine": eng, "role": f"w{wid}-op{step}", "prompt": f"p-{wid}-{step}",
                    })
                    if sp.get("code") != "ok" or sp["target_family"] != ENGINE_FAMILIES[eng]:
                        raise AssertionError(f"spawn failed: {sp}")
                    sub_id = sp["subagent_id"]
                    msg = orch.send_thread_message({
                        "thread_id": thread_id, "from_agent_id": parent_id,
                        "to_agent_id": sub_id, "body": f"ping-{wid}-{step}",
                    })
                    if msg.get("code") != "ok":
                        raise AssertionError(f"send failed: {msg}")
                    rec = orch.recv_thread_messages({"thread_id": thread_id, "agent_id": sub_id, "timeout_ms": 2000})
                    if rec.get("code") != "ok" or len(rec["messages"]) != 1 or rec["messages"][0]["body"] != f"ping-{wid}-{step}":
                        raise AssertionError(f"recv failed: {rec}")
                    aw = orch.await_subagent({"subagent_id": sub_id, "timeout_ms": 2000})
                    if aw.get("code") != "ok" or aw.get("status") != "completed":
                        raise AssertionError(f"await failed: {aw}")
                    with lock:
                        spawned_ids.append(sub_id)
                        sent_seqs.append(msg["message"]["seq"])
            except BaseException as exc:  # noqa: BLE001 - capture worker error
                with lock:
                    errors.append(exc)

        t0 = time.monotonic()
        threads = [threading.Thread(target=run_worker, args=(idx,)) for idx in range(workers_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30.0)
            self.assertFalse(thread.is_alive())
        elapsed_s = time.monotonic() - t0

        expected_total = workers_count * ops_per_worker
        self.assertEqual(errors, [], f"worker errors: {errors!r}")
        self.assertEqual((len(spawned_ids), len(set(spawned_ids))), (expected_total, expected_total))
        self.assertEqual(sorted(sent_seqs), list(range(1, expected_total + 1)))
        self.assertEqual(len(orch.list_thread_agents({"thread_id": thread_id})["agents"]), expected_total + 1)
        self.assertLess(elapsed_s, 15.0)


if __name__ == "__main__":
    unittest.main()
