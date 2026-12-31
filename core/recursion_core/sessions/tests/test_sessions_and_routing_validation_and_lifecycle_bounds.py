"""Deterministic regressions for store isolation, interrupted launches and routing inputs."""

from __future__ import annotations

import copy
import dataclasses
import io
import stat
import unittest
from collections import UserDict
from types import SimpleNamespace
from unittest import mock

from recursion_core.routing import config, router
from recursion_core.sessions import CrossFamilyOrchestrator, SessionError, SessionStore, SessionsService, strict_text
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions import _session_budgets as budgets
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge

ROOT = dict(engine="codex", session_id="root", thread_id="thread")
CHILD = dict(parent_run_id="root", parent_thread_id="thread", target_engine="pi", role="worker", prompt="work")
TURN = dict(session_id="root", prompt="next")
INBOX = dict(thread_id="thread", agent_id="root")


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.store = SessionStore(max_terminal_sessions=1)
        self.root = self.store.create_session(**ROOT, initial_prompt="original")
        self.orch = CrossFamilyOrchestrator(self.store)

    def invalid(self, detail, action, *args, **kwargs):
        with self.assertRaises(SessionError) as raised:
            action(*args, **kwargs)
        self.assertEqual(raised.exception.answer(), {"code": "request_invalid", "detail": detail})

    def replace_root(self):
        self.store.mark_session_status("root", "ended")
        self.store.create_session(engine="pi", session_id="other")
        self.store.mark_session_status("other", "ended")
        return self.store.create_session(**ROOT, tenant="later")


class ValidationTests(StoreCase):
    def test_byte_limit_is_an_exact_integer(self):
        for limit in (True, 1.5, float("inf"), float("nan")):
            with self.subTest(limit=limit):
                self.invalid("max_bytes", strict_text, "x", field="body", max_bytes=limit)

    def test_invalid_launch_metadata_cannot_poison_the_turn_history(self):
        for metadata in ({"n": float("nan")}, {"key": {1: "one", "1": "two"}}, {"bad": "\ud800"}, ["x"]):
            with self.subTest(metadata=ascii(metadata)):
                self.invalid("metadata", self.store.record_turn, "root", "next", launch_metadata=metadata)
        self.assertIs(self.store.get_session("root"), self.root)

    def test_malformed_params_mapping_returns_a_typed_error(self):
        class Changing(UserDict):
            def __iter__(self):
                raise RuntimeError("resized")

        self.assertEqual(self.orch.session_start(Changing(engine="pi")), {"code": "request_invalid", "detail": "params"})
        self.assertEqual(self.orch.session_turn(dict(TURN, metadata=Changing(x=1))),
                         {"code": "request_invalid", "detail": "metadata"})

    def test_broken_starter_mapping_cannot_leak_a_slot(self):
        class Changing(UserDict):
            def __getitem__(self, key):
                raise RuntimeError("resized")

        self.orch.set_starter(lambda _: Changing(run_id="run"))
        answer = self.orch.spawn_subagent(CHILD)
        self.assertEqual(answer["code"], "start_failed")
        self.assertFalse(self.store.descendant_subagents("thread", active_only=True))

    def test_broken_turn_answer_cannot_commit(self):
        class Changing(UserDict):
            def __getitem__(self, key):
                raise RuntimeError("resized")

        self.orch.set_turn_starter(lambda _: Changing(code="ok"))
        self.assertEqual(self.orch.session_turn(TURN)["code"], "start_failed")
        self.assertIs(self.store.get_session("root"), self.root)

    def test_store_limits_must_be_integers(self):
        for name in ("max_depth", "max_thread_subagents", "max_message_bytes",
                     "max_inbox", "max_session_turns", "max_terminal_sessions"):
            for bad in (False, True, -1, 1.5, float("inf"), float("nan"), "10", None, 10**400):
                with self.subTest(name=name, value=bad):
                    self.invalid(name, SessionStore, **{name: bad})

    def test_handoff_is_validated_before_binding_the_run(self):
        child = self.store.register_subagent(**CHILD)
        for bad in (True, -0.1, float("nan"), float("inf"), "1", 10**400):
            with self.subTest(value=bad):
                self.invalid("handoff_ms", self.store.update_subagent_launch, child.subagent_id,
                             handoff_ms=bad, child_run_id="unused")
                self.assertIsNone(self.store.get_subagent(child.subagent_id).child_run_id)
                self.assertNotIn("unused", self.store._run_to_subagent)

    def test_wait_seconds_do_not_coerce_flags_or_strings(self):
        for bad in (False, "0", None, 10**400):
            with self.subTest(value=bad):
                self.invalid("timeout_s", self.store.await_subagent, "missing", bad)
                self.invalid("timeout_s", self.store.recv_messages, **INBOX, timeout_s=bad)

    def test_stop_generation_is_an_exact_nonnegative_integer(self):
        for call in (self.store.preview_turn, self.store.record_turn):
            for bad in (False, 0.0, -1, "0"):
                with self.subTest(method=call.__name__, value=bad):
                    self.invalid("expected_stop_gen", call, "root", "work", expected_stop_gen=bad)
        self.assertIs(self.store.get_session("root"), self.root)

    def test_status_values_are_exact_text(self):
        class Text(str):
            pass

        child = self.store.register_subagent(**CHILD)
        for bad in ([], Text("ended")):
            with self.subTest(value=bad):
                self.invalid("status", self.store.list_sessions, status=bad)
                self.invalid("status", self.store.mark_session_status, "root", bad)
        for bad in ({}, Text("completed")):
            with self.subTest(value=bad):
                self.invalid("status", self.store.complete_subagent, child.subagent_id, status=bad)

    def test_store_rejects_mutable_or_unencodable_errors(self):
        child = self.store.register_subagent(**CHILD)
        for error in ({"reason": []}, "\ud800"):
            with self.subTest(error=ascii(error)):
                self.invalid("error", self.store.complete_subagent, child.subagent_id, status="failed", error=error)
        self.assertEqual(self.store.get_subagent(child.subagent_id).status, "running")

    def test_duplicate_json_names_in_metadata_refuse_before_launch(self):
        called = []
        self.orch.set_turn_starter(lambda _: called.append(True) or {"code": "ok"})
        for duplicate in ({1: 2, "1": 3}, {True: 1, "true": 2}, {None: 0, "null": 3}):
            with self.subTest(duplicate=duplicate):
                reply = self.orch.session_turn(dict(TURN, metadata={"nested": [duplicate]}))
                self.assertEqual(reply, {"code": "request_invalid", "detail": "metadata"})
        self.assertEqual(called, [])
        self.assertIs(self.store.get_session("root"), self.root)

    def test_metadata_stops_reading_once_over_budget(self):
        class Unreachable(list):
            def __iter__(self):
                raise AssertionError("read beyond budget")

        metadata = {"first": "x" * budgets.MAX_METADATA_BYTES, "tail": Unreachable([1])}
        self.assertEqual(budgets.detached_metadata(metadata), (None, "metadata_too_large"))

    def test_default_receive_limit_respects_custom_capacity(self):
        store = SessionStore(max_inbox=1)
        store.create_session(**ROOT)
        store.send_message(thread_id="thread", from_agent_id="root", to_agent_id="root", body="one")
        self.assertEqual([m.body for m in store.recv_messages(**INBOX)[2]], ["one"])
        self.invalid("limit", store.recv_messages, **INBOX, limit=2)

    def test_deep_result_returns_a_typed_refusal_and_can_be_retried(self):
        child = self.store.register_subagent(**CHILD)
        value = []
        for _ in range(5000):
            value = [value]
        self.assertEqual(self.orch.complete_subagent(child.subagent_id, result=value),
                         {"code": "request_invalid", "detail": "result"})
        self.assertEqual(self.store.get_subagent(child.subagent_id).status, "running")
        self.assertEqual(self.orch.complete_subagent(child.subagent_id, result="ok")["code"], "ok")


class OwnershipTests(StoreCase):
    def test_reentrant_completion_during_result_copy_cannot_overwrite_the_winner(self):
        sid = self.store.register_subagent(**CHILD).subagent_id
        store = self.store

        class Result:
            def __deepcopy__(self, memo):
                store.complete_subagent(sid, status="stopped")
                return {"done": True}

        returned = store.complete_subagent(sid, result=Result())
        self.assertEqual((returned.status, store.get_subagent(sid).result), ("stopped", None))

    def test_constructor_and_replacement_take_ownership_of_nested_content(self):
        source = ({"prompt": "before"},)
        session = self.root._replace(turns=source)
        items = []
        child = self.store.register_subagent(**CHILD)._replace(result={"items": items})
        source[0].clear()
        items.append(1)
        self.assertEqual(session.turns, ({"prompt": "before"},))
        self.assertEqual(child.result, {"items": []})

    def test_record_reads_do_not_expose_turns(self):
        self.root.turns[0]["prompt"] = "changed"
        updated, _ = self.store.record_turn("root", "next", metadata={"tags": ["a"]})
        for rec in (updated, self.store.get_session("root"), self.store.get_session_by_thread("thread"),
                    self.store.list_sessions()[0][0], self.store.preview_turn("root", "third")):
            rec.turns[1]["metadata"]["tags"].append("changed")
        turns = self.orch.session_status({"session_id": "root"})["session"]["turns"]
        self.assertEqual((turns[0]["prompt"], turns[1]["metadata"]), ("original", {"tags": ["a"]}))

    def test_nested_launcher_metadata_is_owned_by_the_store(self):
        meta = {"extra": [{"name": "original"}]}
        self.store.record_turn("root", "next", launch_metadata=meta)
        meta["extra"][0].clear()
        self.assertEqual(self.store.get_session("root").turns[-1]["metadata"], {"extra": [{"name": "original"}]})

    def test_record_reads_do_not_expose_results(self):
        sid = self.store.register_subagent(**CHILD).subagent_id
        done = self.store.complete_subagent(sid, result={"items": ["first"]})
        for rec in (done, self.store.get_subagent(sid), self.store.descendant_subagents("thread")[0],
                    self.store.await_subagent(sid, 0)[0]):
            rec.result["items"].clear()
        self.assertEqual(self.orch.await_subagent({"subagent_id": sid})["result"], {"items": ["first"]})

    def test_waiting_receiver_cannot_consume_a_replacement_sessions_mail(self):
        def replace(timeout):
            self.replace_root()
            self.store.send_message(thread_id="thread", from_agent_id="root", to_agent_id="root", body="later")

        with mock.patch.object(self.store._cond, "wait", replace):
            with self.assertRaises(SessionError) as raised:
                self.store.recv_messages(**INBOX, timeout_s=10)
        self.assertEqual(raised.exception.code, "thread_unknown")
        self.assertEqual([msg.body for msg in self.store.recv_messages(**INBOX)[2]], ["later"])

    def test_thread_id_equal_to_another_familys_agent_id_does_not_link_trees(self):
        child = self.store.register_subagent(**CHILD)
        self.store.create_session(engine="pi", session_id="other", thread_id=child.subagent_id)
        other = self.store.register_subagent(**dict(CHILD, parent_run_id="other", parent_thread_id=child.subagent_id))
        stopped = self.orch.stop_thread(child.child_thread_id)
        self.assertEqual(stopped["stopped_subagents"], [child.subagent_id])
        self.assertEqual(self.store.get_subagent(other.subagent_id).status, "running")

    def test_evicting_an_unrelated_thread_cannot_break_child_traversal(self):
        child = self.store.register_subagent(**CHILD)
        grandchild = self.store.register_subagent(**dict(
            CHILD, parent_run_id=child.subagent_id, parent_thread_id=child.child_thread_id))
        self.store.create_session(engine="pi", session_id="other", thread_id=child.subagent_id)
        self.store.mark_session_status("other", "ended")
        self.store.create_session(engine="pi", session_id="third")
        self.store.mark_session_status("third", "ended")
        self.assertEqual(self.store.descendant_subagents(child.child_thread_id), [child, grandchild])

    def test_retention_recovers_when_children_finish_without_another_session_ending(self):
        children = []
        for i in range(4):
            sid = f"s{i}"
            self.store.create_session(engine="pi", session_id=sid, thread_id=sid)
            children.append(self.store.register_subagent(**dict(CHILD, parent_run_id=sid, parent_thread_id=sid)))
            self.store.mark_session_status(sid, "ended")
        for child in children:
            self.store.complete_subagent(child.subagent_id)
        self.assertEqual(list(self.store._terminal_sessions), ["s3"])
        self.assertEqual(self.store.get_subagent(children[-1].subagent_id).status, "completed")

    def test_turn_replaced_during_refresh_does_not_launch(self):
        calls = []
        self.orch.refresh = lambda _: self.replace_root()
        self.orch.set_turn_starter(lambda payload: calls.append(payload) or {"code": "ok"})
        reply = self.orch.session_turn(TURN)
        self.assertEqual((reply["code"], calls), ("session_unknown", []))
        self.assertEqual(self.store.get_session("root").turns, ())

    def test_turn_replaced_during_launch_is_aborted(self):
        aborted = []

        def start(_):
            self.replace_root()
            return {"code": "ok", "run_id": "old", "abort": lambda: aborted.append("old")}

        self.orch.set_turn_starter(start)
        reply = self.orch.session_turn(TURN)
        self.assertEqual((reply["code"], aborted), ("session_unknown", ["old"]))
        self.assertEqual(self.store.get_session("root").turns, ())
        self.assertNotIn("old", self.store._root_runs)

    def test_spawn_policy_cannot_authorize_a_replacement_family(self):
        def policy(_descriptor):
            self.replace_root()

        self.orch.set_route_policy(policy)
        reply = self.orch.spawn_subagent(CHILD)
        self.assertEqual(reply["code"], "thread_unknown")
        self.assertEqual(self.store.descendant_subagents("thread"), [])

    def test_turn_uses_the_starter_it_checked(self):
        preview = self.store.preview_turn

        def detach(*args, **kwargs):
            self.orch.set_turn_starter(None)
            return preview(*args, **kwargs)

        self.orch.set_turn_starter(lambda _: {"code": "ok", "run_id": "launched"})
        with mock.patch.object(self.store, "preview_turn", detach):
            reply = self.orch.session_turn(TURN)
        self.assertEqual((reply["code"], reply.get("run_id")), ("ok", "launched"))

    def test_interrupted_binding_aborts_launch_and_frees_the_slot(self):
        aborted = []
        self.orch.set_starter(lambda _: {"run_id": "child", "abort": lambda: aborted.append(True)})
        with mock.patch.object(self.store, "update_subagent_launch", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.orch.spawn_subagent(CHILD)
        self.assertEqual(aborted, [True])
        self.assertEqual(self.store.descendant_subagents("thread", active_only=True), [])

    def test_bad_explicit_run_ids_are_not_treated_as_missing(self):
        aborted = []
        for bad in (False, [], 42, ""):
            with self.subTest(bad=bad):
                answer = {"run_id": bad, "abort": lambda: aborted.append(True)}
                self.orch.set_starter(lambda _: answer)
                self.assertEqual(self.orch.spawn_subagent(CHILD)["code"], "start_failed")
                self.orch.set_turn_starter(lambda _: dict(answer, code="ok"))
                self.assertEqual(self.orch.session_turn(TURN)["code"], "request_invalid")
        self.assertEqual(len(aborted), 8)
        self.assertEqual(self.store.descendant_subagents("thread", active_only=True), [])
        self.assertIs(self.store.get_session("root"), self.root)


class CommandTargetTests(StoreCase):
    def turn_command(self):
        registered = {}

        def register(method, handler, **opts):
            registered[method] = (opts.get("tenant"), handler)

        class Hooks:
            methods = SimpleNamespace(register=register)

            def service(self, service):
                self.sessions = service

        session_hooks.install(Hooks(), self.orch)
        return registered["session.turn"]

    def test_command_target_cannot_change_after_tenant_resolution(self):
        tenant, turn = self.turn_command()
        params = dict(TURN)
        self.assertEqual(tenant(None, params), "default")
        self.replace_root()
        with self.assertRaises(session_hooks.NotAccepted) as raised:
            turn(None, params)
        self.assertEqual(raised.exception.answer["code"], "session_unknown")
        self.assertEqual(self.store.get_session("root").turns, ())

    def test_stop_after_tenant_resolution_prevents_an_ended_session_resuming(self):
        self.store.mark_session_status("root", "ended")
        tenant, turn = self.turn_command()
        params = dict(TURN)
        tenant(None, params)
        self.orch.session_stop({"session_id": "root"})
        with self.assertRaises(session_hooks.NotAccepted) as raised:
            turn(None, params)
        self.assertEqual(raised.exception.answer, {"code": "conflict", "detail": "session_stopped"})

    def test_status_refresh_cannot_return_a_later_tenants_session(self):
        self.orch.refresh = lambda _: self.replace_root()
        answer = self.orch.session_status({"session_id": "root"})
        self.assertEqual(answer, {"code": "session_unknown", "session_id": "root"})


class BridgeTests(StoreCase):
    def test_detach_uses_the_starter_that_registered_the_observer(self):
        results = []
        starter = SimpleNamespace(add_result_observer=results.append, remove_result_observer=results.remove)
        control = SimpleNamespace(starter=starter)
        bridge = DaemonSessionsBridge(self.orch, control=control)
        bridge.attach()
        self.assertEqual(results, [bridge.on_run_result])
        control.starter = None
        bridge.detach()
        self.assertEqual(results, [])

    def test_early_result_is_isolated_from_later_edits(self):
        bridge = DaemonSessionsBridge(self.orch)
        payload = [{"nested": []}]
        bridge.on_run_result("child", payload)
        payload[0]["nested"].append("changed")
        self.assertEqual(bridge._early_results["child"], [{"nested": []}])

    def test_exception_during_start_does_not_reserve_the_client_key(self):
        def fail(_method, params):
            issued.append(params["client_key"])
            raise KeyboardInterrupt

        issued = []
        bridge = DaemonSessionsBridge(self.orch, control=SimpleNamespace(call=fail))
        with self.assertRaises(KeyboardInterrupt):
            bridge.start_turn_run(dict(TURN, engine="codex"))
        self.assertFalse(bridge._pending_turn_sessions)
        self.assertFalse(bridge._issued_keys)
        bridge.sync_run_record({"run_id": "independent", "start_key": {"client_key": issued[0]}, "engine": "pi"})
        self.assertIsNotNone(self.store.get_session("independent"))

    def test_ephemeral_context_construction_restores_thread_state(self):
        registry = SimpleNamespace(ephemeral_in_process_commit=mock.Mock(side_effect=SystemExit))
        bridge = DaemonSessionsBridge(self.orch, control_registry=registry)
        with self.assertRaises(SystemExit):
            bridge.start_subagent_run(dict(CHILD, root_thread_id="thread", subagent_id="sub"))
        self.assertFalse(bridge._is_internal_start())
        self.assertEqual(bridge._issued_keys, {})
        bridge.on_run_event("run.start", {}, {"code": "started", "run": {"run_id": "external", "engine": "pi"}})
        self.assertIsNotNone(self.store.get_session("external"))

    def test_interrupted_attach_rolls_back_and_can_be_retried(self):
        observers = []

        def add(callback):
            observers.append(callback)
            raise KeyboardInterrupt

        control = SimpleNamespace(add_run_observer=add, remove_run_observer=observers.remove)
        bridge = DaemonSessionsBridge(self.orch, control=control)
        with self.assertRaises(KeyboardInterrupt):
            bridge.attach()
        self.assertEqual(observers, [])
        self.assertIsNone(self.orch._starter)
        control.add_run_observer = observers.append
        bridge.attach()
        self.assertEqual(observers, [bridge.on_run_event])
        bridge.detach()
        self.assertEqual(observers, [])

    def test_interrupted_detach_still_removes_other_observer_and_cached_results(self):
        runs, results = [], []

        def remove(callback):
            results.remove(callback)
            raise KeyboardInterrupt

        starter = SimpleNamespace(add_result_observer=results.append, remove_result_observer=remove)
        control = SimpleNamespace(starter=starter, add_run_observer=runs.append, remove_run_observer=runs.remove)
        service = SessionsService(self.orch)
        service.start(SimpleNamespace(control=control))
        bridge = service._bridge
        bridge.on_run_result("unknown", "early")
        with self.assertRaises(KeyboardInterrupt):
            service.stop()
        self.assertEqual((runs, results, bridge._early_results), ([], [], {}))
        self.assertFalse(service.ready)

    def test_stop_during_context_lookup_overtakes_start(self):
        service = SessionsService(self.orch)

        class Context:
            @property
            def control(self):
                service.stop()
                return SimpleNamespace()

        service.start(Context())
        self.assertFalse(service.ready)
        self.assertIsNone(self.orch._starter)

    def test_restart_inside_registry_lookup_keeps_only_the_new_observer(self):
        service = SessionsService(self.orch)
        old, current = [], []
        later = SimpleNamespace(add_run_observer=current.append, remove_run_observer=current.remove)

        class Control:
            add_run_observer = old.append
            remove_run_observer = old.remove

            @property
            def registry(self):
                service.start(SimpleNamespace(control=later))

        service.start(SimpleNamespace(control=Control()))
        self.assertIs(service.control, later)
        self.assertEqual((len(old), len(current)), (0, 1))
        service.stop()
        self.assertEqual(current, [])

    def test_wrong_tenant_observation_does_not_replace_an_owner_or_end_its_session(self):
        bridge = DaemonSessionsBridge(self.orch)
        run = {"run_id": "live", "tenant": "first", "engine": "pi", "state": "running"}
        bridge.sync_run_record(run)
        bridge.sync_run_record(dict(run, tenant="other", state="ended"))
        self.assertEqual(bridge._managed_runs["live"], ("session", "live", "first"))
        self.assertEqual(self.store.get_session("live").status, "active")
        self.assertEqual(bridge._run_states["live"], "running")

    def test_malformed_child_state_does_not_raise_or_prevent_later_completion(self):
        bridge = DaemonSessionsBridge(self.orch)
        sub = self.store.register_subagent(**CHILD)
        bridge._managed_runs["child"] = ("subagent", sub.subagent_id, "default")
        bridge.sync_run_record({"run_id": "child", "state": []})
        self.assertEqual(self.store.get_subagent(sub.subagent_id).status, "running")
        bridge.sync_run_record({"run_id": "child", "state": "ended"})
        self.assertEqual(self.store.get_subagent(sub.subagent_id).status, "completed")


def routing_data():
    login = dict(id="main", connection_id="account", vendor="openai", kind="subscription", engines=["codex"])
    route = dict(engine="codex", model="model", connection={"kind": "subscription", "id": "account"})
    raw = dict(version=1, logins=[login], default={"engine": "codex"}, rules=[])
    return raw, {"codex": {"route": route, "deadline_s": 1}}


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.raw, self.routes = routing_data()
        self.cfg = config.load_config(self.raw, self.routes, {})
        self.detection = {"engines": {"codex": {"routable": True}}}

    def test_bound_route_deadlines_must_be_positive_finite_numbers(self):
        for bad in (False, True, -1, 0, "1", None, 10**400):
            with self.subTest(value=bad):
                self.routes["codex"]["deadline_s"] = bad
                with self.assertRaises(config.ConfigError) as raised:
                    config.load_config(self.raw, self.routes, {})
                self.assertEqual(raised.exception.code, "bad_config")

    def test_route_engine_must_agree_with_the_binding(self):
        self.routes["codex"]["route"]["engine"] = "pi"
        with self.assertRaises(config.ConfigError) as raised:
            config.load_config(self.raw, self.routes, {})
        self.assertEqual(raised.exception.code, "login_route_mismatch")

    def test_shared_subscription_cannot_hide_an_unknown_sign_in_vendor(self):
        self.raw["logins"][0]["engines"].append("pi")
        self.routes["pi"] = copy.deepcopy(self.routes["codex"])
        self.routes["pi"]["route"].update(engine="pi", profile={"provider": "unknown"})
        with self.assertRaises(config.ConfigError) as raised:
            config.load_config(self.raw, self.routes, {})
        self.assertEqual(raised.exception.code, "login_route_mismatch")

    def test_lone_surrogates_cannot_reach_config_or_decisions(self):
        for key in ("model", "metadata"):
            with self.subTest(key=key):
                _, routes = routing_data()
                routes["codex"]["route"][key] = "\ud800"
                with self.assertRaises(config.ConfigError):
                    config.load_config(self.raw, routes, {})
        with self.assertRaises(config.ConfigError):
            config.load_config(self.raw, dict(self.routes, **{"\udfff": None}), {})

    def test_direct_route_and_config_constructors_take_ownership(self):
        limits = {"fallback": [self.routes["codex"]["route"]]}
        route = config.Route("codex", limits=limits)
        cfg = dataclasses.replace(self.cfg, routes=self.routes, default=route)
        self.routes["codex"]["route"]["model"] = "edited"
        limits["fallback"].clear()
        self.assertEqual(router.decide(cfg, self.detection, {})["model"], "model")
        self.assertEqual(route.limits["fallback"][0]["model"], "model")

    def test_direct_config_login_indexes_are_owned(self):
        logins, indexes = dict(self.cfg.logins), dict(self.cfg.engine_login)
        cfg = dataclasses.replace(self.cfg, logins=logins, engine_login=indexes)
        logins.clear()
        indexes.clear()
        self.assertEqual(cfg.logins, self.cfg.logins)
        self.assertEqual(cfg.engine_login, self.cfg.engine_login)

    def test_direct_catalog_treats_engine_and_connection_as_plain_text(self):
        class Wrong(str):
            def __hash__(self):
                return hash("codex")

            def __eq__(self, other):
                return True

        self.assertEqual(config.catalog({Wrong("unknown"): self.routes["codex"]}, {}), {})
        self.routes["codex"]["route"]["connection"]["id"] = Wrong("other")
        self.assertEqual(list(config.catalog(self.routes, {})), ["other"])
        self.assertIs(type(next(iter(config.catalog(self.routes, {})))), str)

    def test_tags_copy_must_not_turn_bare_text_into_individual_tags(self):
        class Tags(list):
            def copy(self):
                return "abc"

        answer = router.decide(self.cfg, self.detection, {"tags": Tags()})
        self.assertEqual((answer["ok"], answer.get("code")), (False, "bad_task"))

    def test_changed_tags_are_refused(self):
        class Tags(list):
            def copy(self):
                raise RuntimeError("changed")

        answer = router.decide(self.cfg, self.detection, {"tags": Tags()})
        self.assertEqual(answer["code"], "bad_task")

    def test_hand_pick_is_snapshotted_before_tags_are_copied(self):
        hand = {"engine": "codex", "model": "first"}

        class Tags(list):
            def copy(self):
                hand.update(engine="pi", model="later")
                return []

        answer = router.decide(self.cfg, self.detection, {"tags": Tags(), "hand_pick": hand})
        self.assertEqual(answer.get("hand_pick"), {"engine": "codex", "model": "first"})

    def test_malformed_mapping_keys_fail_closed(self):
        class BadKeys(UserDict):
            def keys(self):
                return [[]]

            def __getitem__(self, key):
                return {}

        self.assertEqual(router.snapshot({"engines": BadKeys()}), (None, "detection_malformed"))
        answer = router.decide(self.cfg, self.detection, {"hand_pick": BadKeys()})
        self.assertEqual(answer["code"], "bad_hand_pick")

    def test_a_boolean_impersonator_cannot_authorize_a_route(self):
        class Flag:
            __class__ = bool

        self.detection["engines"]["codex"]["routable"] = Flag()
        self.assertEqual(router.snapshot(self.detection), (None, "detection_malformed"))


class RoutingFileTests(unittest.TestCase):
    def reader(self, contents=b"{}", **options):
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1, st_size=len(contents))
        fields = dict(O_RDONLY=0, O_NOFOLLOW=1, O_NONBLOCK=2, geteuid=lambda: 1, fspath=lambda path: path,
                      open=mock.Mock(return_value=42), fstat=lambda fd: info, close=mock.Mock(),
                      fdopen=mock.Mock(return_value=io.BytesIO(contents)))
        fake = SimpleNamespace(**{**fields, **options})
        self.enterContext(mock.patch.object(config, "os", fake))
        return fake

    def test_a_short_read_cannot_hide_a_trailing_document(self):
        class Short(io.BytesIO):
            def read(self, size):
                return super().read(min(2, size))

        stream = Short(b"{}{}")
        fake = self.reader(b"{}{}", fdopen=mock.Mock(return_value=stream))
        with self.assertRaises(config.RoutingUnreadable):
            config.read_routing_file("example")
        self.assertTrue(stream.closed)
        fake.close.assert_called_once_with(42)

    def test_known_oversize_is_rejected_before_reading(self):
        fake = self.reader(b" " * (config._MAX_ROUTING_BYTES + 1))
        with self.assertRaises(config.RoutingUnreadable):
            config.read_routing_file("example")
        fake.fdopen.assert_not_called()
        fake.close.assert_called_once_with(42)

    def test_missing_safe_open_flags_refuse_before_open(self):
        fake = self.reader()
        for flag in ("O_NOFOLLOW", "O_NONBLOCK"):
            with self.subTest(flag=flag), mock.patch.object(fake, flag, 0):
                with self.assertRaises(config.RoutingUnreadable):
                    config.read_routing_file("example")
        fake.open.assert_not_called()

    def test_invalid_path_is_unreadable_before_loading_either_file(self):
        from recursion_core.daemon import control_adapter

        with mock.patch.object(control_adapter, "load_routes", return_value={}) as read:
            for invalid in ("bad\x00path", None, 2):
                with self.subTest(path=invalid), self.assertRaises(config.RoutingUnreadable):
                    config.load(invalid, {})
            read.assert_not_called()

    def test_routes_stat_failures_are_typed(self):
        from recursion_core.daemon import control_adapter

        with mock.patch.object(control_adapter, "load_routes", side_effect=PermissionError):
            with self.assertRaises(config.RoutingUnreadable):
                config.load("folder", {})

    def test_invalid_file_argument_has_a_typed_refusal(self):
        with mock.patch.object(config.os, "geteuid", create=True, return_value=0), \
                mock.patch.object(config.os, "O_NOFOLLOW", create=True, new=1), \
                mock.patch.object(config.os, "O_NONBLOCK", create=True, new=2):
            with self.assertRaises(config.RoutingUnreadable):
                config.read_routing_file(3)


if __name__ == "__main__":
    unittest.main()
