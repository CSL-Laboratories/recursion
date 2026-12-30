"""Thread, mailbox, and subagent scope contracts of the engine-MCP endpoint.

Every call goes through the real EngineMcpHandler, DaemonControl, and DaemonSessionsBridge; only the
kernel cgroup read, the process launch, and the kill tree are stand-ins.
"""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
from recursion_core.daemon import _mcp_endpoint as endpoint, control_adapter as adapter
from recursion_core.daemon._crossos_routes import _ScopedMcpAPI
from recursion_core.daemon._mcp_grants import RunCallerGrantStore
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions.store import MAX_THREAD_INBOX

RECV = "thread.message.recv"
EXT_RUN_CALLS = (
    ("ext.codemode.run", {"source": "result = 6 * 7", "publish_widget": "no"}),
    ("ext.plugin.call", {"mcp_name": "recursion_plugin_none", "arguments": {}}),
    ("ext.computer_use", {"action": "status"}),
)


class _KillTree:
    def request_stop(self, _cgroup: str) -> None:
        pass

    def confirm(self, _cgroup: str, _timeout_s: float) -> str:
        return EMPTY


class ThreadScopeContracts(unittest.TestCase):
    def setUp(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="rc-mcp-thr-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        reg = InMemoryRunRegistry()
        api = ControlAPI(
            reg, _KillTree(),
            lambda params: {"cgroup": f"/sys/fs/cgroup/recursion-run-{params['run_id']}.service"},
            lambda: 1000.0,
        )

        def missing(run_id):
            raise KeyError(run_id)

        daemon = types.SimpleNamespace(registry=types.SimpleNamespace(get=missing), closed=False)
        hooks = control_hooks.Hooks()
        session_hooks.install(hooks)
        mcp_hooks.install(hooks)
        hooks.freeze()
        self.control = adapter.DaemonControl(
            api, reg, daemon, types.SimpleNamespace(results={}), tmp, routes={}, hooks=hooks,
        )
        ctx = control_hooks.ServiceContext(
            daemon=daemon, registry=daemon.registry, control_registry=reg, control=self.control,
            store=None, state_dir=tmp, clock=lambda: 1000.0, closing=hooks.closing,
        )
        hooks.start_services(ctx)
        self.addCleanup(lambda: (hooks.begin_close(), hooks.finish_close(ctx)))
        self.orchestrator = session_hooks.orchestrator_of(hooks)
        self.store = self.orchestrator.store
        self.assertIsInstance(session_hooks.service_of(hooks)._bridge, session_hooks.DaemonSessionsBridge)
        self.lineage = endpoint.RunLineageStore()
        self.handler = endpoint.EngineMcpHandler(self.control, lineage=self.lineage)
        self.victim = self.start_run("t1")
        self.attacker = self.start_run("t2")

    # -- helpers ----------------------------------------------------------------------------------
    def start_run(self, tenant: str) -> str:
        started = self.control.call("run.start", {"tenant": tenant, "engine": "claude_code", "prompt": "p"})
        self.assertEqual("started", started["code"], started)
        return started["run"]["run_id"]

    def raw(self, caller: str, method: str, params) -> dict:
        cgroup = f"0::/user.slice/app.slice/recursion-run-{caller}.service\n"
        conn = types.SimpleNamespace(peer=types.SimpleNamespace(pid=4242))
        with mock.patch.object(endpoint, "_read_proc_cgroup", return_value=cgroup):
            return self.handler.handle({"op": "control", "method": method, "params": params}, conn)

    def call(self, caller: str, method: str, params) -> dict:
        answer = self.raw(caller, method, params)
        self.assertTrue(answer["ok"], answer)
        return answer["result"]

    def spawn(self, caller: str, thread_id: str) -> tuple[str, str]:
        out = self.call(caller, "subagent.spawn", {
            "thread_id": thread_id, "target_engine": "codex", "role": "worker", "prompt": "w",
        })
        self.assertEqual("ok", out["code"], out)
        return out["subagent_id"], out["child_run_id"]

    def send(self, caller: str, thread_id, to_agent_id, **extra) -> dict:
        return self.call(caller, "thread.message.send", {
            "thread_id": thread_id, "to_agent_id": to_agent_id, "body": "hello", **extra,
        })

    def admit_recv(self):
        """recv is not on the engine allowlist; admit it here to reach the guard behind it."""
        return mock.patch.object(
            endpoint, "ENGINE_MCP_ALLOWED_METHODS", endpoint.ENGINE_MCP_ALLOWED_METHODS | {RECV},
        )

    def inbox(self, thread_id: str, agent_id: str) -> list[dict]:
        out = self.orchestrator.recv_thread_messages({"thread_id": thread_id, "agent_id": agent_id})
        self.assertEqual("ok", out["code"], out)
        return out["messages"]

    def assert_refused(self, answer: dict, detail: str) -> None:
        self.assertEqual({"code": "scope_refused", "detail": detail}, answer)

    # -- cross-run and cross-tenant ---------------------------------------------------------------
    def test_cross_tenant_send_cannot_forge_or_flood_the_victim(self) -> None:
        stop = self.call(self.attacker, "run.stop", {"run_id": self.victim})
        self.assert_refused(stop, "run_stop_requires_descendant_lineage")
        for _ in range(MAX_THREAD_INBOX):
            forged = self.send(self.attacker, self.victim, self.victim, from_agent_id=self.victim)
            self.assert_refused(forged, "thread_outside_caller_lineage")
        for sender in ({}, {"from_agent_id": self.attacker}, {"from_agent_id": None}):
            with self.subTest(sender=sender):
                self.assert_refused(
                    self.send(self.attacker, self.victim, self.victim, **sender), "thread_outside_caller_lineage",
                )
        self.assertEqual([], self.inbox(self.victim, self.victim))
        self.assertEqual([], self.store.thread_messages(self.victim))

    def test_cross_tenant_child_thread_id_is_refused_too(self) -> None:
        sub_id, _child = self.spawn(self.victim, self.victim)
        child_thread = self.store.get_subagent(sub_id).child_thread_id
        self.assert_refused(
            self.send(self.attacker, child_thread, sub_id, from_agent_id=self.victim), "thread_outside_caller_lineage",
        )
        self.assertEqual([], self.inbox(self.victim, sub_id))

    def test_same_tenant_sibling_run_is_refused(self) -> None:
        sibling = self.start_run("t1")
        self.assert_refused(
            self.send(sibling, self.victim, self.victim, from_agent_id=self.victim), "thread_outside_caller_lineage",
        )
        self.assertEqual([], self.inbox(self.victim, self.victim))

    def test_cross_run_reads_are_refused(self) -> None:
        sub_id, _child = self.spawn(self.victim, self.victim)
        self.assertEqual("ok", self.send(self.victim, self.victim, sub_id)["code"])
        listed = self.call(self.attacker, "thread.agents.list", {"thread_id": self.victim})
        self.assert_refused(listed, "thread_outside_caller_lineage")
        self.orchestrator.complete_subagent(sub_id, result="victim secret")
        awaited = self.call(self.attacker, "subagent.await", {"subagent_id": sub_id, "timeout_ms": 0})
        self.assert_refused(awaited, "subagent_outside_caller_lineage")
        with self.admit_recv():
            for agent in (sub_id, self.victim, self.attacker, None):
                read = self.call(self.attacker, RECV, {"thread_id": self.victim, "agent_id": agent})
                self.assert_refused(read, "thread_outside_caller_lineage")
        self.assertEqual(1, len(self.inbox(self.victim, sub_id)))

    def test_unknown_ids_look_the_same_as_foreign_ids(self) -> None:
        listed = self.call(self.attacker, "thread.agents.list", {"thread_id": "thr-none"})
        self.assert_refused(listed, "thread_outside_caller_lineage")
        awaited = self.call(self.attacker, "subagent.await", {"subagent_id": "sub-none"})
        self.assert_refused(awaited, "subagent_outside_caller_lineage")

    def test_unlisted_thread_and_session_methods_stay_refused(self) -> None:
        methods = (
            RECV, "thread.agents", "thread.messages", "session.list", "session.status",
            "session.turn", "session.start", "session.stop", "subagent.complete",
        )
        params = {"thread_id": self.attacker, "session_id": self.attacker}
        for method in methods:
            with self.subTest(method=method):
                answer = self.raw(self.attacker, method, params)
                self.assertFalse(answer["ok"], answer)
                self.assertEqual("method_not_admitted_on_engine_mcp_socket", answer["error"]["detail"])

    def test_method_allowlisted_without_a_scope_rule_fails_closed(self) -> None:
        widened = endpoint.ENGINE_MCP_ALLOWED_METHODS | {"session.status", "session.list"}
        with mock.patch.object(endpoint, "ENGINE_MCP_ALLOWED_METHODS", widened):
            for method in ("session.status", "session.list"):
                answer = self.call(self.attacker, method, {"session_id": self.victim})
                self.assert_refused(answer, "method_has_no_run_scope_rule")

    # -- inside one thread ------------------------------------------------------------------------
    def test_same_thread_sender_cannot_be_spoofed(self) -> None:
        sub_a, run_a = self.spawn(self.victim, self.victim)
        sub_b, run_b = self.spawn(self.victim, self.victim)
        for forged in (self.victim, sub_b, run_b, self.attacker, "run-none", "", 7, ["x"]):
            with self.subTest(forged=forged):
                self.assert_refused(
                    self.send(run_a, self.victim, sub_b, from_agent_id=forged), "from_agent_id_mismatch",
                )
        self.assert_refused(
            self.send(self.victim, self.victim, sub_b, from_agent_id=sub_a), "from_agent_id_mismatch",
        )
        self.assertEqual([], self.store.thread_messages(self.victim))

    def test_parent_child_and_peer_messages_succeed(self) -> None:
        sub_a, run_a = self.spawn(self.victim, self.victim)
        sub_b, _run_b = self.spawn(self.victim, self.victim)
        child_thread = self.store.get_subagent(sub_a).child_thread_id
        cases = (
            (self.victim, self.victim, sub_a, {}, self.victim),
            (self.victim, self.victim, sub_a, {"from_agent_id": self.victim}, self.victim),
            (run_a, self.victim, self.victim, {}, sub_a),
            (run_a, self.victim, self.victim, {"from_agent_id": run_a}, sub_a),
            (run_a, child_thread, self.victim, {"from_agent_id": sub_a}, sub_a),
            (run_a, self.victim, sub_b, {"from_agent_id": None}, sub_a),
        )
        for caller, thread_id, to_agent, extra, sender in cases:
            with self.subTest(caller=caller, to_agent=to_agent, extra=extra):
                sent = self.send(caller, thread_id, to_agent, **extra)
                self.assertEqual("ok", sent["code"], sent)
                self.assertEqual(sender, sent["message"]["from_agent_id"])
                self.assertEqual(to_agent, sent["message"]["to_agent_id"])
        self.assertEqual([self.victim] * 2, [m["from_agent_id"] for m in self.inbox(self.victim, sub_a)])
        self.assertEqual([sub_a] * 3, [m["from_agent_id"] for m in self.inbox(self.victim, self.victim)])

    def test_later_session_turn_run_keeps_its_session_thread(self) -> None:
        turn = self.orchestrator.session_turn({"session_id": self.victim, "prompt": "again"})
        self.assertEqual("ok", turn["code"], turn)
        sub_id, _child = self.spawn(turn["run_id"], self.victim)
        for claimed in (None, turn["run_id"], self.victim):
            sent = self.send(turn["run_id"], self.victim, sub_id, from_agent_id=claimed)
            self.assertEqual("ok", sent["code"], sent)
            self.assertEqual(self.victim, sent["message"]["from_agent_id"])

    def test_in_lineage_listing_and_await_succeed(self) -> None:
        sub_id, child_run = self.spawn(self.victim, self.victim)
        self.orchestrator.complete_subagent(sub_id, result="done")
        for caller in (self.victim, child_run):
            listed = self.call(caller, "thread.agents.list", {"thread_id": self.victim})
            self.assertEqual({self.victim, sub_id}, {a["agent_id"] for a in listed["agents"]})
            awaited = self.call(caller, "subagent.await", {"subagent_id": sub_id, "timeout_ms": 0})
            self.assertEqual(("ok", "done"), (awaited["code"], awaited["result"]))

    def test_descendant_run_thread_is_readable_but_not_writable_as_it(self) -> None:
        started = self.call(self.victim, "run.start", {"tenant": "t1", "engine": "codex", "prompt": "c"})
        child = started["run"]["run_id"]
        listed = self.call(self.victim, "thread.agents.list", {"thread_id": child})
        self.assertEqual("ok", listed["code"], listed)
        self.assert_refused(
            self.send(self.victim, child, child, from_agent_id=child), "from_agent_id_mismatch",
        )
        upward = self.call(child, "thread.agents.list", {"thread_id": self.victim})
        self.assert_refused(upward, "thread_outside_caller_lineage")

    def test_inbox_guard_allows_own_and_descendant_only(self) -> None:
        sub_a, run_a = self.spawn(self.victim, self.victim)
        sub_b, run_b = self.spawn(self.victim, self.victim)
        with self.admit_recv():
            for caller, agent in ((run_a, sub_a), (run_a, run_a), (run_a, None), (self.victim, sub_a)):
                with self.subTest(caller=caller, agent=agent):
                    self.assertEqual("ok", self.send(self.victim, self.victim, sub_a)["code"])
                    read = self.call(caller, RECV, {"thread_id": self.victim, "agent_id": agent})
                    self.assertEqual(("ok", sub_a, 1), (read["code"], read["agent_id"], len(read["messages"])))
            for agent in (self.victim, sub_b, run_b, "run-none", "", 7):
                with self.subTest(refused=agent):
                    read = self.call(run_a, RECV, {"thread_id": self.victim, "agent_id": agent})
                    self.assert_refused(read, "agent_id_outside_caller_lineage")

    # -- malformed input and the grant path -------------------------------------------------------
    def test_missing_or_malformed_input_fails_closed(self) -> None:
        for bad in (None, "", 7, True, ["x"], {"a": 1}):
            for method, field in (
                ("thread.message.send", "thread_id"), ("thread.agents.list", "thread_id"),
                ("subagent.await", "subagent_id"),
            ):
                with self.subTest(method=method, bad=bad):
                    answer = self.call(self.attacker, method, {field: bad, "to_agent_id": self.victim, "body": "x"})
                    self.assertEqual({"code": "request_invalid", "detail": field}, answer)
        self.assertEqual(
            {"code": "request_invalid", "detail": "thread_id"}, self.call(self.attacker, "thread.message.send", None),
        )
        for params in ([], "x", 7, True):
            with self.subTest(params=params):
                answer = self.raw(self.attacker, "thread.message.send", params)
                self.assertEqual({"ok": False, "error": {"code": "request_invalid"}}, answer)
        self.assertEqual([], self.store.thread_messages(self.victim))

    def test_missing_orchestrator_fails_closed(self) -> None:
        with mock.patch.object(self.control, "_mcp_provider", None):
            listed = self.call(self.victim, "thread.agents.list", {"thread_id": self.victim})
        self.assert_refused(listed, "thread_outside_caller_lineage")

    def test_caller_grant_path_enforces_the_same_scope(self) -> None:
        grants = RunCallerGrantStore()
        scoped = _ScopedMcpAPI(self.control, lineage=self.lineage, grants=grants)
        params = {"thread_id": self.victim, "from_agent_id": self.victim, "to_agent_id": self.victim, "body": "x"}
        wire = scoped.handle({
            "op": "control", "method": "thread.message.send", "params": params,
            "caller_grant": grants.issue(self.attacker),
        }, None)
        self.assert_refused(wire["result"], "thread_outside_caller_lineage")
        bound = scoped.for_run(self.attacker).call("thread.message.send", params)
        self.assert_refused(bound, "thread_outside_caller_lineage")
        self.assertEqual([], self.inbox(self.victim, self.victim))

    # -- the cross-OS facade: calls without a verified caller run ---------------------------------
    def scoped_api(self) -> tuple[_ScopedMcpAPI, RunCallerGrantStore]:
        grants = RunCallerGrantStore()
        return _ScopedMcpAPI(self.control, lineage=self.lineage, grants=grants), grants

    def assert_grantless_refused(self, scoped: _ScopedMcpAPI, method: str, params) -> None:
        """Both grantless entry points refuse, and neither reaches the owner-authority control."""
        refusal = {"code": "scope_refused", "detail": "caller_lineage_unavailable"}
        frame = {"op": "control", "method": method, "params": params}
        with mock.patch.object(self.control, "_answer", return_value={"code": "dispatched"}) as answer:
            with self.subTest(method=method, params=params, entry="call"):
                self.assertEqual(refusal, scoped.call(method, params))
            for wire in (frame, {**frame, "caller_grant": None}):
                with self.subTest(method=method, params=params, entry="handle", frame=sorted(wire)):
                    self.assertEqual({"ok": False, "error": refusal}, scoped.handle(wire, None))
        with self.subTest(method=method, params=params, entry="dispatch"):
            answer.assert_not_called()

    def test_requires_caller_grant_covers_every_scoped_method(self) -> None:
        scoped = {m for m in endpoint.ENGINE_MCP_ALLOWED_METHODS if endpoint.requires_caller_grant(m)}
        self.assertEqual({
            "run.start", "run.stop", "subagent.spawn", "subagent.await", "thread.agents.list", "thread.message.send",
        }, scoped)
        for method in (RECV, "thread.new", "session.status", "session.turn", "subagent.complete"):
            self.assertTrue(endpoint.requires_caller_grant(method), method)
        for method in ("run.list", "run.status", "route.list", "ext.tools.list", "threads", "sessions.list", ""):
            self.assertFalse(endpoint.requires_caller_grant(method), method)

    def test_grantless_facade_refuses_every_scoped_method(self) -> None:
        sub_id, _child = self.spawn(self.victim, self.victim)
        cases = (
            ("thread.message.send", {
                "thread_id": self.victim, "from_agent_id": self.victim, "to_agent_id": self.victim, "body": "x",
            }),
            ("thread.agents.list", {"thread_id": self.victim}),
            ("thread.agents.list", None),
            ("subagent.await", {"subagent_id": sub_id, "timeout_ms": 0}),
            ("subagent.spawn", {"thread_id": self.victim, "target_engine": "codex", "role": "w", "prompt": "p"}),
            ("run.start", {"tenant": "t1", "engine": "codex", "prompt": "p"}),
            ("run.stop", {"run_id": self.victim}),
        )
        for scoped in (self.scoped_api()[0], _ScopedMcpAPI(self.control)):
            for method, params in cases:
                self.assert_grantless_refused(scoped, method, params)

    def test_grantless_facade_cannot_forge_or_read_real_state(self) -> None:
        sub_id, _child = self.spawn(self.victim, self.victim)
        self.orchestrator.complete_subagent(sub_id, result="victim secret")
        scoped, _grants = self.scoped_api()
        scoped.call("thread.message.send", {
            "thread_id": self.victim, "from_agent_id": self.victim, "to_agent_id": sub_id, "body": "forged",
        })
        self.assertEqual([], self.store.thread_messages(self.victim))
        awaited = scoped.call("subagent.await", {"subagent_id": sub_id, "timeout_ms": 0})
        self.assertNotIn("victim secret", repr(awaited))

    def test_grantless_facade_refuses_methods_allowlisted_later(self) -> None:
        later = (RECV, "thread.new", "session.status", "session.turn", "subagent.complete")
        params = {"thread_id": self.victim, "session_id": self.victim, "agent_id": self.victim}
        widened = endpoint.ENGINE_MCP_ALLOWED_METHODS | set(later)
        scoped, _grants = self.scoped_api()
        with mock.patch.object(endpoint, "ENGINE_MCP_ALLOWED_METHODS", widened):
            for method in later:
                self.assert_grantless_refused(scoped, method, params)

    def test_grantless_facade_still_serves_unscoped_reads(self) -> None:
        scoped, _grants = self.scoped_api()
        self.assertEqual("ok", scoped.call("run.list", {})["code"])
        wire = scoped.handle({"op": "control", "method": "run.list", "params": {}}, None)
        self.assertEqual((True, "ok"), (wire["ok"], wire["result"]["code"]), wire)

    def test_verified_facade_callers_keep_their_own_thread(self) -> None:
        sub_id, _child = self.spawn(self.victim, self.victim)
        self.orchestrator.complete_subagent(sub_id, result="done")
        scoped, grants = self.scoped_api()
        grant = grants.issue(self.victim)

        def by_grant(method, params):
            wire = scoped.handle({"op": "control", "method": method, "params": params, "caller_grant": grant}, None)
            self.assertTrue(wire["ok"], wire)
            return wire["result"]

        def by_run(method, params):
            return scoped.call_as(self.victim, method, params)

        for call in (by_grant, by_run, scoped.for_run(self.victim).call):
            sent = call("thread.message.send", {"thread_id": self.victim, "to_agent_id": sub_id, "body": "x"})
            self.assertEqual("ok", sent["code"], sent)
            self.assertEqual(self.victim, sent["message"]["from_agent_id"])
            listed = call("thread.agents.list", {"thread_id": self.victim})
            self.assertEqual({self.victim, sub_id}, {a["agent_id"] for a in listed["agents"]})
            awaited = call("subagent.await", {"subagent_id": sub_id, "timeout_ms": 0})
            self.assertEqual(("ok", "done"), (awaited["code"], awaited["result"]))
        self.assertEqual(3, len(self.inbox(self.victim, sub_id)))
        grants.revoke(self.victim)
        self.assert_refused(by_run("thread.agents.list", {"thread_id": self.victim}), "caller_grant_revoked")
        frame = {"op": "control", "method": "thread.agents.list", "params": {"thread_id": self.victim}}
        for bad in (grant, "0" * 64, "", 7):
            wire = scoped.handle({**frame, "caller_grant": bad}, None)
            self.assertFalse(wire["ok"], wire)
            self.assertEqual("caller_grant_invalid_or_revoked", wire["error"]["detail"])

    # -- ext.* calls that name a run --------------------------------------------------------------
    def test_requires_caller_grant_for_ext_calls_depends_on_run_id(self) -> None:
        for method, params in EXT_RUN_CALLS:
            for named in (self.victim, "run-none", "", 0, False, [], {}):
                self.assertTrue(endpoint.requires_caller_grant(method, {**params, "run_id": named}), (method, named))
            for free in (None, {}, params, {**params, "run_id": None}, [], "run_id", 7):
                self.assertFalse(endpoint.requires_caller_grant(method, free), (method, free))
        # Only methods with an optional run_id look at params; run.status stays an unscoped read.
        for method in ("ext.tools.list", "ext.mcp.call", "ext.host.persistence", "run.status"):
            self.assertFalse(endpoint.requires_caller_grant(method, {"run_id": self.victim}), method)
        for method in ("run.stop", "thread.agents.list", "subagent.await"):
            self.assertTrue(endpoint.requires_caller_grant(method, {}), method)

    def test_grantless_ext_calls_naming_a_run_fail_closed(self) -> None:
        for scoped in (self.scoped_api()[0], _ScopedMcpAPI(self.control)):
            for method, params in EXT_RUN_CALLS:
                for named in (self.victim, "run-none", "", 0, False):
                    self.assert_grantless_refused(scoped, method, {**params, "run_id": named})
                # call() turns key/value pairs into a dict, so they must not hide a run_id.
                with mock.patch.object(self.control, "_answer") as answer:
                    refused = scoped.call(method, [*params.items(), ("run_id", self.victim)])
                self.assert_refused(refused, "caller_lineage_unavailable")
                answer.assert_not_called()

    def test_grantless_ext_calls_without_a_run_still_work(self) -> None:
        scoped, _grants = self.scoped_api()
        for method, base in EXT_RUN_CALLS:
            for params in (base, {**base, "run_id": None}):
                frame = {"op": "control", "method": method, "params": params}
                with self.subTest(method=method, params=params), mock.patch.object(
                    self.control, "_answer", return_value={"code": "dispatched"},
                ) as answer:
                    self.assertEqual({"code": "dispatched"}, scoped.call(method, params))
                    self.assertEqual({"ok": True, "result": {"code": "dispatched"}}, scoped.handle(frame, None))
                    self.assertEqual([mock.call(method, params, 0, control_hooks.OWNER)] * 2, answer.call_args_list)
        for method, params in (EXT_RUN_CALLS[0], EXT_RUN_CALLS[2]):  # the real dispatcher, not a stand-in
            wire = scoped.handle({"op": "control", "method": method, "params": params}, None)
            for result in (scoped.call(method, params), wire["result"]):
                self.assertEqual("ok", result["code"], result)

    def test_verified_ext_calls_stay_inside_the_caller_lineage(self) -> None:
        started = self.call(self.victim, "run.start", {"tenant": "t1", "engine": "codex", "prompt": "c"})
        child = started["run"]["run_id"]
        scoped, grants = self.scoped_api()
        grant = grants.issue(self.victim)

        def by_grant(method, params):
            wire = scoped.handle({"op": "control", "method": method, "params": params, "caller_grant": grant}, None)
            self.assertTrue(wire["ok"], wire)
            return wire["result"]

        for call in (by_grant, scoped.for_run(self.victim).call):
            for method, params in EXT_RUN_CALLS:
                with mock.patch.object(self.control, "_answer", return_value={"code": "dispatched"}) as answer:
                    for own in (self.victim, child):
                        self.assertEqual({"code": "dispatched"}, call(method, {**params, "run_id": own}))
                    self.assertEqual(2, answer.call_count)
                    for foreign in (self.attacker, "run-none", ""):
                        self.assert_refused(call(method, {**params, "run_id": foreign}), "run_id_outside_caller_lineage")
                    self.assertEqual(2, answer.call_count)
            cell = call("ext.codemode.run", {**EXT_RUN_CALLS[0][1], "run_id": child})
            self.assertEqual(("ok", 42), (cell["code"], cell["result"]), cell)

    # -- ext.* calls that name a run inside their approval effect ---------------------------------
    def test_grantless_ext_effects_naming_a_run_fail_closed(self) -> None:
        for scoped in (self.scoped_api()[0], _ScopedMcpAPI(self.control)):
            for method, params in EXT_RUN_CALLS:
                for named in (self.victim, "run-none", "", 0, False):
                    self.assertTrue(endpoint.requires_caller_grant(method, {"effect": {"run_id": named}}))
                    for top in ({}, {"run_id": None}):
                        self.assert_grantless_refused(scoped, method, {**params, **top, "effect": {"run_id": named}})
        for method, params in EXT_RUN_CALLS:  # an effect that names no run stays an unscoped call
            for effect in (None, {}, {"run_id": None}, {"kind": "x"}, [], "run_id", 7):
                self.assertFalse(endpoint.requires_caller_grant(method, {**params, "effect": effect}), (method, effect))
        self.assertFalse(endpoint.requires_caller_grant("ext.mcp.call", {"effect": {"run_id": self.victim}}))

    def test_verified_ext_effects_stay_inside_the_caller_lineage(self) -> None:
        started = self.call(self.victim, "run.start", {"tenant": "t1", "engine": "codex", "prompt": "c"})
        child = started["run"]["run_id"]
        scoped, grants = self.scoped_api()

        def by_grant(caller, method, params):
            frame = {"op": "control", "method": method, "params": params, "caller_grant": grants.issue(caller)}
            wire = scoped.handle(frame, None)
            self.assertTrue(wire["ok"], wire)
            return wire["result"]

        def by_run(caller, method, params):
            return scoped.for_run(caller).call(method, params)

        foreign = [(self.attacker, {"effect": {"run_id": rid}}) for rid in (self.victim, child, "run-none", "", 7)]
        foreign += [  # an in-lineage run_id in one place must not hide a foreign one in the other
            (self.attacker, {"run_id": self.attacker, "effect": {"run_id": self.victim}}),
            (self.attacker, {"run_id": self.victim, "effect": {"run_id": self.attacker}}),
            (child, {"run_id": child, "effect": {"run_id": self.victim}}),  # a child may not act as its parent
        ]
        own = [{"effect": {"run_id": rid}} for rid in (self.victim, child, None)]
        own.append({"run_id": self.victim, "effect": {"run_id": child}})
        for call in (self.call, by_grant, by_run):
            for method, params in EXT_RUN_CALLS:
                with mock.patch.object(self.control, "_answer", return_value={"code": "dispatched"}) as answer:
                    for caller, named in foreign:
                        refused = call(caller, method, {**params, **named})
                        self.assert_refused(refused, "run_id_outside_caller_lineage")
                    answer.assert_not_called()
                    for named in own:
                        self.assertEqual({"code": "dispatched"}, call(self.victim, method, {**params, **named}))


if __name__ == "__main__":
    unittest.main()
