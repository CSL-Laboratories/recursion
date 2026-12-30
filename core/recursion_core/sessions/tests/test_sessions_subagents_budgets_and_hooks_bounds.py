"""Bounds of the subagent orchestrator, the reply budgets, and the sessions service lifecycle.

Each race is held open at its exact point by a callback the orchestrator itself makes, so no test
sleeps or depends on scheduling. A reply is checked with the control socket's own encoder.
"""

from __future__ import annotations

import threading
import unittest
from types import SimpleNamespace

from recursion_core.control.methods import NotAccepted
from recursion_core.control_transport.framing import encode_frame
from recursion_core.sessions import CrossFamilyOrchestrator, SessionStore
from recursion_core.sessions import hooks as session_hooks

ROOT, TID = "ses-root", "thr-root"
SPAWN = {"parent_run_id": ROOT, "thread_id": TID, "target_engine": "grok", "role": "r", "prompt": "p"}
WAIT_S = 30


def _rooted(**options):
    store = SessionStore(**options)
    store.create_session(engine="codex", session_id=ROOT, thread_id=TID)
    return store


def _unwire(orch):
    """What DaemonSessionsBridge.detach does to the orchestrator."""
    for setter in (orch.set_starter, orch.set_turn_starter, orch.set_stopper, orch.set_session_stopper,
                   orch.set_refresh_hook):
        setter(None)


class StopDuringDetachTests(unittest.TestCase):
    def _family(self, count=3):
        """Returns (an orchestrator, its live child run ids)."""
        orch = CrossFamilyOrchestrator(_rooted())
        runs = [f"run-{number}" for number in range(count)]
        for run_id in runs:
            sub = orch.spawn_subagent(SPAWN)
            orch.store.update_subagent_launch(sub["subagent_id"], child_run_id=run_id)
        return orch, runs

    def test_a_detach_midway_does_not_report_unstopped_children_as_stopped(self):
        orch, runs = self._family()
        asked, parents = [], []

        def stopper(sub):
            asked.append(sub.child_run_id)
            _unwire(orch)
            return {"code": "stopped"}

        orch.set_stopper(stopper)
        orch.set_session_stopper(lambda ses: parents.append(ses.session_id) or {"code": "stopped"})
        answer = orch.session_stop({"session_id": ROOT})
        self.assertEqual(sorted(asked), runs)
        self.assertEqual(parents, [ROOT])
        self.assertEqual((answer["code"], len(answer["stopped_subagents"])), ("stopped", 3))

    def test_a_refused_stop_stays_pending_after_a_detach(self):
        orch, _runs = self._family()
        orch.set_stopper(lambda _sub: _unwire(orch) or {"code": "pending"})
        answer = orch.session_stop({"session_id": ROOT})
        self.assertEqual((answer["code"], len(answer["pending_subagents"])), ("pending", 3))
        self.assertEqual(orch.store.get_session(ROOT).status, "stopping")

    def test_a_child_stopped_while_launching_is_stopped_after_a_detach(self):
        for run_id in ("run-late", "\ud800"):  # one that can be bound, and one that cannot
            with self.subTest(ascii(run_id)):
                orch, stopped = CrossFamilyOrchestrator(_rooted()), []

                def starter(_payload, orch=orch, run_id=run_id):
                    orch.session_stop({"session_id": ROOT})
                    _unwire(orch)
                    return {"run_id": run_id}

                orch.set_starter(starter)
                orch.set_stopper(lambda sub, seen=stopped: seen.append(sub.child_run_id) or {"code": "stopped"})
                orch.spawn_subagent(SPAWN)
                self.assertEqual(stopped, [None, run_id])

    def test_an_evicted_child_does_not_end_the_cascade(self):
        store = _rooted(max_terminal_sessions=1)
        store.create_session(engine="codex", session_id="ses-other", thread_id="thr-other")
        parents = []
        orch = CrossFamilyOrchestrator(store)
        child = orch.spawn_subagent(SPAWN)["subagent_id"]
        store.mark_session_status(ROOT, "ended")

        def stopper(_sub):
            store.complete_subagent(child, result="done")
            store.mark_session_status("ses-other", "ended")
            self.assertIsNone(store.get_subagent(child))
            return {"code": "ended"}

        orch.set_stopper(stopper)
        orch.set_session_stopper(lambda ses: parents.append(ses.session_id) or {"code": "ended"})
        answer = orch.stop_thread(TID)
        self.assertEqual(parents, [ROOT])
        self.assertEqual((answer["code"], answer["stopped_subagents"]), ("ended", []))


class LaunchTests(unittest.TestCase):
    def test_an_interrupted_starter_frees_its_slot(self):
        for interrupt in (KeyboardInterrupt, SystemExit):
            with self.subTest(interrupt.__name__):
                def starter(_payload, interrupt=interrupt):
                    raise interrupt

                orch = CrossFamilyOrchestrator(_rooted(max_thread_subagents=1), starter=starter)
                with self.assertRaises(interrupt):
                    orch.spawn_subagent(SPAWN)
                self.assertEqual(orch.store.descendant_subagents(TID, active_only=True), [])
                self.assertEqual(
                    orch.store.descendant_subagents(TID)[0].error, f"starter_error:{interrupt.__name__}")
                orch.set_starter(None)
                self.assertEqual(orch.spawn_subagent(SPAWN)["code"], "ok")

    def test_text_no_frame_can_carry_never_reaches_a_record_or_a_reply(self):
        for launched, code, error in (
            ({"start_failed": True, "detail": "\ud800"}, "start_failed", "starter_error:start_failed"),
            ({"run_id": "r", "unconfirmed": True, "detail": "\ud800"}, "start_unconfirmed", None),
            ({"run_id": "r", "status": "failed", "error": "\ud800"}, "ok", "invalid_error"),
            ({"run_id": "r", "status": "failed", "error": {1}}, "ok", "invalid_error"),
            ({"run_id": "r", "status": "failed", "error": "plain"}, "ok", "plain"),
        ):
            with self.subTest(ascii(launched)):
                orch = CrossFamilyOrchestrator(_rooted(), starter=lambda _payload, launched=launched: launched)
                answer = orch.spawn_subagent(SPAWN)
                encode_frame(answer)
                encode_frame(orch.session_status({"session_id": ROOT}))
                self.assertEqual(answer["code"], code)
                self.assertEqual(orch.store.get_subagent(answer["subagent_id"]).error, error)

    def test_a_turns_refusal_text_is_encodable(self):
        for code, expected in (("no", "turn_start_failed"), ("start_unconfirmed", "start_unconfirmed")):
            orch = CrossFamilyOrchestrator(
                _rooted(), turn_starter=lambda _payload, code=code: {"code": code, "detail": "\ud800"})
            answer = orch.session_turn({"session_id": ROOT, "prompt": "p"})
            self.assertEqual(answer["detail"], expected)
            encode_frame(answer)

    def test_an_unusable_client_key_does_not_hide_the_usable_one(self):
        seen = []
        orch = CrossFamilyOrchestrator(
            _rooted(), turn_starter=lambda payload: seen.append(payload["client_key"]) or {"code": "ok"})
        for extra in ({"client_key": 7}, {"client_key": True, "client_request_id": ["x"]}, {"client_key": ""}):
            orch.session_turn({"session_id": ROOT, "prompt": "p", "command_id": "cmd-1", **extra})
        orch.session_turn({"session_id": ROOT, "prompt": "p", "client_key": 7})
        self.assertEqual(seen, ["cmd-1", "cmd-1", "cmd-1", None])

    def test_metadata_changed_during_the_launch_is_recorded_as_it_was_accepted(self):
        metadata = {"nested": {"k": 1}}

        def launch(_payload):
            metadata["nested"]["k"] = float("nan")
            return {"code": "ok", "run_id": "run-1"}

        orch = CrossFamilyOrchestrator(_rooted(), turn_starter=launch)
        answer = orch.session_turn({"session_id": ROOT, "prompt": "p", "metadata": metadata})
        self.assertEqual(answer["code"], "ok", answer.get("detail"))
        self.assertEqual(answer["turn"]["metadata"], {"nested": {"k": 1}, "run_id": "run-1"})

    def test_a_policy_refusal_cannot_look_accepted(self):
        for code in ("ok", "stopped", "pending"):
            with self.subTest(code):
                orch = CrossFamilyOrchestrator(_rooted(), route_policy=lambda _d, code=code: (code, ""))
                refused = {"code": "launch_refused", "detail": "route_policy_invalid"}
                self.assertEqual(orch.session_start({"engine": "codex"}), refused)
                self.assertEqual(orch.spawn_subagent(SPAWN), refused)
        orch.set_route_policy(lambda _d: ("budget_exceeded", "daily"))
        self.assertEqual(orch.spawn_subagent(SPAWN), {"code": "budget_exceeded", "detail": "daily"})


class CompletionAndReplyTests(unittest.TestCase):
    def test_complete_subagent_answers_malformed_arguments(self):
        class Text(str):
            __slots__ = ()

        orch = CrossFamilyOrchestrator(_rooted())
        child = orch.spawn_subagent(SPAWN)["subagent_id"]
        for args, options, detail in (
            (([],), {}, "subagent_id"), ((child,), {"status": []}, "status"),
            ((child,), {"status": Text("completed")}, "status"), ((child,), {"error": {"x": 1}}, "error"),
            ((child,), {"status": "failed", "error": "\ud800"}, "error"),
        ):
            with self.subTest(detail=detail, options=ascii(options)):
                self.assertEqual(
                    orch.complete_subagent(*args, **options), {"code": "request_invalid", "detail": detail})
                self.assertEqual(orch.store.get_subagent(child).status, "running")
        self.assertEqual(orch.complete_subagent(child, status="failed", error="")["code"], "ok")

    def test_one_result_no_frame_can_carry_does_not_lose_the_replies(self):
        for name, result in (
            ("nan", {"n": float("nan")}), ("inf", [float("-inf")]), ("surrogate", "\ud800"), ("set", {1}),
            ("huge int", 10 ** 5000), ("too large", "x" * (1024 * 1024)),
        ):
            with self.subTest(name):
                orch = CrossFamilyOrchestrator(_rooted())
                bad, good = (orch.spawn_subagent(SPAWN)["subagent_id"] for _ in range(2))
                orch.store.complete_subagent(bad, result=result)
                orch.store.complete_subagent(good, result={"output": "fine"})
                status = orch.session_status({"session_id": ROOT})
                encode_frame(status)
                shown = {sub["subagent_id"]: sub for sub in status["subagents"]}
                self.assertEqual(shown[good], orch.store.get_subagent(good).to_dict())
                self.assertEqual((shown[bad]["status"], shown[bad]["result"]), ("completed", None))
                self.assertIn("result", shown[bad]["truncated_fields"])
                awaited = orch.await_subagent({"subagent_id": bad, "timeout_ms": 0})
                encode_frame(awaited)
                self.assertEqual((awaited["code"], awaited["status"], awaited["result"]), ("ok", "completed", None))
                self.assertEqual(awaited["truncated_fields"], ["result"])
                whole = orch.await_subagent({"subagent_id": good, "timeout_ms": 0})
                self.assertEqual(whole["result"], {"output": "fine"})
                self.assertNotIn("truncated_fields", whole)

    def test_recv_without_a_limit_works_on_a_small_inbox(self):
        orch = CrossFamilyOrchestrator(_rooted(max_inbox=4))
        orch.store.send_message(thread_id=TID, from_agent_id=ROOT, to_agent_id=ROOT, body="hi")
        answer = orch.recv_thread_messages({"thread_id": TID, "agent_id": ROOT})
        self.assertEqual([message["body"] for message in answer.get("messages", ())], ["hi"], answer)
        refused = orch.recv_thread_messages({"thread_id": TID, "agent_id": ROOT, "limit": 5})
        self.assertEqual(refused, {"code": "request_invalid", "detail": "limit"})


class _Control:
    """The observer surface of DaemonControl. fail is raised by the last step of an attach."""

    def __init__(self, fail=None):
        self.observers, self.fail = [], fail

    def add_run_observer(self, observer):
        self.observers.append(observer)
        if self.fail is not None:
            raise self.fail

    def remove_run_observer(self, observer):
        if observer in self.observers:
            self.observers.remove(observer)


class ServiceTests(unittest.TestCase):
    def assert_released(self, service, *controls):
        self.assertFalse(service.ready)
        self.assertEqual([control.observers for control in controls], [[] for _ in controls])
        orch = service.orchestrator
        self.assertEqual(
            [orch._starter, orch._turn_starter, orch._stopper, orch._session_stopper, orch._refresh_hook,
             service.store, service.control, service.control_registry], [None] * 8)

    def test_a_failed_start_is_not_ready_and_leaves_nothing_wired(self):
        for fail in (RuntimeError("x"), KeyboardInterrupt()):
            with self.subTest(type(fail).__name__):
                service, control = session_hooks.SessionsService(), _Control(fail)
                with self.assertRaises(type(fail)):
                    service.start(SimpleNamespace(control=control))
                self.assert_released(service, control)
                service.start(SimpleNamespace(control=_Control()))
                self.assertTrue(service.ready)

    def test_a_start_that_cannot_build_its_bridge_detaches_the_earlier_one(self):
        class Broken:
            @property
            def registry(self):
                raise RuntimeError("closed")

        service, old = session_hooks.SessionsService(), _Control()
        service.start(SimpleNamespace(control=old))
        with self.assertRaises(RuntimeError):
            service.start(SimpleNamespace(control=Broken()))
        self.assert_released(service, old)

    def test_the_service_is_ready_only_once_its_bridge_is_attached(self):
        service, seen = session_hooks.SessionsService(), []
        registry = SimpleNamespace(get=lambda _run_id: None, list=lambda: seen.append(service.ready) or [])
        service.start(SimpleNamespace(control_registry=registry))
        self.assertEqual((seen, service.ready), ([False], True))

    def test_a_stop_from_inside_attach_is_not_undone(self):
        service, control = session_hooks.SessionsService(), _Control()
        registry = SimpleNamespace(get=lambda _run_id: None, list=lambda: service.stop() or [])
        service.start(SimpleNamespace(control=control, control_registry=registry))
        self.assert_released(service, control)

    def test_a_refusal_is_never_accepted_with_a_receipt(self):
        verdicts = [("budget_exceeded", "daily"), "policy", None]
        orch = CrossFamilyOrchestrator(route_policy=lambda _d: verdicts.pop(0))
        start = session_hooks.handlers(orch)["session.start"]
        for code in ("budget_exceeded", "launch_refused"):
            with self.assertRaises(NotAccepted) as caught:
                start(None, {"engine": "codex"})
            self.assertEqual(caught.exception.answer["code"], code)
        self.assertEqual(start(None, {"engine": "codex"})["code"], "ok")

    def test_concurrent_spawns_and_a_stop_leave_no_slot_taken(self):
        stopped, lock = [], threading.Lock()

        def stopper(sub):
            with lock:
                stopped.append(sub.child_run_id)
            return {"code": "stopped"}

        orch = CrossFamilyOrchestrator(
            _rooted(), starter=lambda payload: {"run_id": f"run-{payload['subagent_id']}"}, stopper=stopper)
        gate, answers = threading.Barrier(9), []

        def spawn():
            gate.wait(WAIT_S)
            answers.append(orch.spawn_subagent(SPAWN))

        threads = [threading.Thread(target=spawn, daemon=True) for _ in range(8)]
        for thread in threads:
            thread.start()
        gate.wait(WAIT_S)
        orch.session_stop({"session_id": ROOT})
        for thread in threads:
            thread.join(WAIT_S)
            self.assertFalse(thread.is_alive())
        self.assertEqual(len(answers), 8)
        self.assertEqual(orch.store.descendant_subagents(TID, active_only=True), [])
        for sub in orch.store.descendant_subagents(TID):
            self.assertIn(sub.child_run_id, stopped)


if __name__ == "__main__":
    unittest.main()
