"""Whose session and runs a Stop reaches, what it may call stopped, and the replies of a launch.

Each race is held open at its exact point by a callback the orchestrator, the bridge, or the daemon itself
makes, so no test sleeps or depends on scheduling, and every wait on another thread has a limit.
"""

from __future__ import annotations

import json
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control_transport.framing import MAX_FRAME_BYTES, encode_frame
from recursion_core.sessions import CrossFamilyOrchestrator, SessionStore
from recursion_core.sessions import _session_budgets as budgets
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge
from recursion_core.sessions.tests.test_daemon_lifecycle_wiring import (
    _make_composed_daemon,
    _shutdown_harness,
)

ROOT, TID, OTHER = "ses-root", "thr-root", "ses-other"
SPAWN = {"parent_run_id": ROOT, "thread_id": TID, "target_engine": "grok", "role": "r", "prompt": "p"}
TURN = {"session_id": ROOT, "prompt": "p"}
WAIT_S = 10
CONTROL_CHARS = "\x01" * 50_000


def _rooted(**options):
    store = SessionStore(**options)
    store.create_session(engine="codex", session_id=ROOT, thread_id=TID)
    return store


def _evictable(session_id=ROOT):
    """A store that keeps one finished session, and a second session to push the first one out with."""

    store = SessionStore(max_terminal_sessions=1)
    store.create_session(engine="codex", session_id=session_id, thread_id=TID)
    store.create_session(engine="codex", session_id=OTHER, thread_id="thr-other")
    return store


class _ThreadCase(unittest.TestCase):
    def background(self, target, *args):
        thread = threading.Thread(target=target, args=args, daemon=True)
        thread.start()
        return thread

    def joined(self, thread):
        thread.join(WAIT_S)
        self.assertFalse(thread.is_alive())

    def waited(self, event):
        self.assertTrue(event.wait(WAIT_S))


class ReplacedDuringRefreshTests(unittest.TestCase):
    """P1-1: the session is evicted during a refresh of the Stop, and its thread is a later session's."""

    def _stop(self, request, later_id, at):
        """Returns (the answer, the sessions the parent stopper was told, the store, the child of the later session)."""

        store, told, asked, later = _evictable(), [], [], []
        store.mark_session_status(ROOT, "ended")
        orch = CrossFamilyOrchestrator(store)
        orch.set_stopper(lambda sub: asked.append(sub.subagent_id))
        orch.set_session_stopper(lambda ses: told.append(ses.session_id) or {"code": "stopped", "stopped_runs": ["r"]})
        refresh, calls = orch.refresh, []

        def replacing(*args, **options):
            calls.append(args)
            if len(calls) == at:
                store.mark_session_status(OTHER, "ended")
                self.assertIsNone(store.get_session(ROOT))
                store.create_session(engine="codex", session_id=later_id, thread_id=TID)
                later.append(orch.spawn_subagent({**SPAWN, "parent_run_id": later_id})["subagent_id"])
            return refresh(*args, **options)

        orch.refresh = replacing
        answer = orch.session_stop(request) if isinstance(request, dict) else orch.stop_thread(request)
        self.assertEqual(len(later), 1)
        self.assertEqual((told, asked), ([], []))
        self.assertEqual(store.get_session(later_id).status, "active")
        self.assertFalse(store.is_thread_stopped(TID))
        self.assertEqual(store.get_subagent(later[0]).status, "running")
        return answer

    def test_a_stop_by_session_leaves_the_later_session_alone(self):
        for later_id in (ROOT, "ses-later"):
            for at in (1, 2):
                with self.subTest(later=later_id, refresh=at):
                    answer = self._stop({"session_id": ROOT}, later_id, at)
                    self.assertEqual(answer, {"code": "session_unknown", "session_id": ROOT})

    def test_a_stop_by_thread_leaves_the_later_session_alone(self):
        for later_id in (ROOT, "ses-later"):
            for request, at in (({"thread_id": TID}, 1), ({"thread_id": TID}, 2), (TID, 1)):
                with self.subTest(later=later_id, request=request, refresh=at):
                    answer = self._stop(request, later_id, at)
                    self.assertEqual(answer, {"code": "thread_unknown", "detail": TID})

    def test_a_target_the_refresh_brings_in_is_still_stopped(self):
        for request in ({"session_id": ROOT}, {"thread_id": TID}, TID):
            with self.subTest(request):
                store, told = SessionStore(), []

                def hydrate(_hint, store=store):
                    if store.get_session(ROOT) is None:
                        store.create_session(engine="codex", session_id=ROOT, thread_id=TID)

                orch = CrossFamilyOrchestrator(store, refresh_hook=hydrate, session_stopper=told.append)
                answer = orch.session_stop(request) if isinstance(request, dict) else orch.stop_thread(request)
                self.assertEqual((answer["code"], [ses.session_id for ses in told]), ("stopped", [ROOT]))


class _DaemonCase(_ThreadCase):
    def daemon(self, *, lifecycle_methods=False):
        """A composed daemon whose run.stop calls are listed in self.stops."""

        def register(hooks):
            session_hooks.install(hooks, CrossFamilyOrchestrator(), include_lifecycle_methods=lifecycle_methods)

        with mock.patch.object(session_hooks, "register", register):
            tmpdir, hooks, control, registry, _kill, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
        self.stops, call = [], control.call

        def counted(method, params=None, **options):
            if method == "run.stop":
                self.stops.append(params["run_id"])
            return call(method, params, **options)

        control.call = counted
        return hooks, control, registry


class ReplacementRunTests(_DaemonCase):
    """P1-2: the session is evicted while its child is stopped, and a later one under its id has a daemon run."""

    def _stop(self, session_id, replace):
        """Stop session_id, and call replace(store, orchestrator, control) once it is evicted."""

        _hooks, control, registry = self.daemon()
        store, stopping = _evictable(session_id), []
        orch = CrossFamilyOrchestrator(store)
        bridge = DaemonSessionsBridge(orch, control=control, control_registry=registry)
        bridge.attach()
        self.addCleanup(bridge.detach)
        child = orch.spawn_subagent({**SPAWN, "parent_run_id": session_id})
        store.mark_session_status(session_id, "ended")
        stop_child = orch._stopper

        def stopper(sub):
            verdict = stop_child(sub)
            store.complete_subagent(sub.subagent_id, status="stopped")
            store.mark_session_status(OTHER, "ended")
            self.assertIsNone(store.get_session(session_id))
            replace(store, orch, control)
            stopping.append(sub.child_run_id)
            return verdict

        orch.set_stopper(stopper)
        answer = orch.session_stop({"session_id": session_id})
        self.assertEqual((stopping, answer["session_id"]), ([child["child_run_id"]], session_id))
        self.assertEqual(self.stops, [child["child_run_id"]])
        return store, registry

    def test_a_later_daemon_run_under_the_same_id_is_not_stopped(self):
        def replace(_store, _orch, control):
            started = control.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "p"})
            self.assertEqual(started["run"]["run_id"], "run-2")

        store, registry = self._stop("run-2", replace)
        self.assertEqual((registry.get("run-2")["state"], store.get_session("run-2").status), ("running", "active"))

    def test_a_later_turn_whose_run_is_not_recorded_yet_is_not_stopped(self):
        launched, commit, turns = threading.Event(), threading.Event(), []
        self.addCleanup(commit.set)

        def replace(store, orch, _control):
            store.create_session(engine="codex", session_id=ROOT, thread_id="thr-later")
            record = store.record_turn

            def held(*args, **options):
                launched.set()
                self.assertTrue(commit.wait(WAIT_S))
                return record(*args, **options)

            store.record_turn = held
            turns.append(self.background(lambda: turns.append(orch.session_turn(TURN))))
            self.waited(launched)

        registry = self._stop(ROOT, replace)[1]
        commit.set()
        self.joined(turns[0])
        self.assertEqual((turns[1]["code"], registry.get(turns[1]["run_id"])["state"]), ("ok", "running"))

    def test_only_its_own_runs_are_asked_about_after_the_id_was_used_again(self):
        store = _evictable()
        bridge = DaemonSessionsBridge(CrossFamilyOrchestrator(store))
        orch, asked = bridge.orchestrator, []
        bridge._control = SimpleNamespace(
            call=lambda _method, params: asked.append(params["run_id"]) or {"code": "stopped"})
        orch.set_session_stopper(bridge.stop_session_runs)
        orch.spawn_subagent(SPAWN)
        store.mark_session_status(ROOT, "ended")
        bridge._session_runs[ROOT] = ["run-reused"]
        bridge._pending_aborted_runs[ROOT] = ["run-aborted"]

        def stopper(sub):
            store.complete_subagent(sub.subagent_id, status="stopped")
            store.mark_session_status(OTHER, "ended")
            store.create_session(engine="codex", session_id=ROOT, thread_id="thr-later")
            store.record_turn(ROOT, "p", run_id="run-reused")
            bridge._session_runs[ROOT].append("run-later")
            return {"code": "stopped"}

        orch.set_stopper(stopper)
        self.assertEqual(orch.session_stop({"session_id": ROOT})["code"], "stopped")
        self.assertEqual((asked, store.get_session(ROOT).status), (["run-aborted"], "active"))

    def test_a_session_that_is_still_there_has_all_its_runs_stopped(self):
        hooks, control, registry = self.daemon()
        orch = session_hooks.orchestrator_of(hooks)
        root = control.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "p"})["run"]["run_id"]
        turn = orch.session_turn({"session_id": root, "prompt": "p"})["run_id"]
        self.assertEqual(orch.session_stop({"session_id": root})["code"], "stopped")
        self.assertEqual((self.stops, registry.get(root)["state"]), ([turn, root], "stopped"))


class StopCommandTests(_DaemonCase):
    """P1-3: session.stop as a command, which resolves its tenant before its handler runs."""

    def test_a_detach_while_the_tenant_is_resolved_still_stops_the_daemon_runs(self):
        hooks, control, registry = self.daemon(lifecycle_methods=True)
        orch, service = session_hooks.orchestrator_of(hooks), session_hooks.service_of(hooks)
        root = control.call("run.start", {"tenant": "t", "engine": "claude_code", "prompt": "p"})["run"]["run_id"]
        child = orch.spawn_subagent({**SPAWN, "parent_run_id": root, "thread_id": root})["child_run_id"]
        get = registry.get

        def detaching(run_id):
            registry.get = get
            service.stop()
            return get(run_id)

        registry.get = detaching
        command = {"command_id": "cmd-stop-0001", "session_id": root}
        answer = control.call("session.stop", command)
        self.assertIsNone(orch._stopper)
        self.assertEqual((answer["code"], self.stops), ("stopped", [child, root]))
        self.assertEqual([registry.get(run_id)["state"] for run_id in (root, child)], ["stopped"] * 2)
        self.assertEqual(control.call("session.stop", command), answer)
        self.assertEqual(self.stops, [child, root])

    def test_what_a_replay_read_is_not_used_by_a_later_command(self):
        hooks, control, _registry = self.daemon(lifecycle_methods=True)
        roots = [control.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "p"})["run"]["run_id"]
                 for _ in range(2)]
        commands = [{"command_id": f"cmd-stop-000{n}", "session_id": root} for n, root in enumerate(roots)]
        for number in (0, 0, 1):
            answer = control.call("session.stop", commands[number])
            self.assertEqual((answer["code"], answer["session_id"]), ("stopped", roots[number]))
        self.assertEqual(self.stops, roots)

    def test_a_session_replaced_while_its_tenant_is_resolved_is_unknown(self):
        store, told = _evictable(), []
        store.mark_session_status(ROOT, "ended")

        def replace(_hint):
            if store.get_session(OTHER).status == "active":
                store.mark_session_status(OTHER, "ended")
                store.create_session(engine="codex", session_id=ROOT, thread_id=TID, tenant="t-later")

        orch = CrossFamilyOrchestrator(store, refresh_hook=replace, session_stopper=told.append)
        tenant_of, _stop = session_hooks._stop_command(orch)
        with self.assertRaises(session_hooks.NotAccepted) as caught:
            tenant_of(None, {"session_id": ROOT})
        self.assertEqual(caught.exception.answer, {"code": "session_unknown", "session_id": ROOT})
        self.assertEqual((told, store.get_session(ROOT).status), ([], "active"))


class OutstandingChildStopTests(_ThreadCase):
    """P1-4: a launch binds its run id during the parent's Stop, and the daemon has not confirmed its Stop yet."""

    def _race(self, verdict, bind_in):
        """The launch waits in its daemon stopper while the parent's Stop finishes. bind_in says who lets it bind."""

        store, launching, bind = _rooted(), threading.Event(), threading.Event()
        outstanding, release, spawned = threading.Event(), threading.Event(), []
        self.addCleanup(release.set)
        self.addCleanup(bind.set)

        def starter(_payload):
            launching.set()
            self.assertTrue(bind.wait(WAIT_S))
            return {"run_id": "run-1"}

        def let_bind():
            bind.set()
            self.waited(outstanding)

        def stopper(sub):
            if sub.child_run_id is None:
                if bind_in == "child":
                    let_bind()
                return {"code": "stopped"}
            outstanding.set()
            self.assertTrue(release.wait(WAIT_S))
            return {"code": verdict}

        def session_stopper(_ses):
            if bind_in == "parent":
                let_bind()
            return {"code": "stopped", "stopped_runs": ["run-0"]}

        orch = CrossFamilyOrchestrator(store, starter=starter, stopper=stopper, session_stopper=session_stopper)
        spawn = self.background(lambda: spawned.append(orch.spawn_subagent(SPAWN)))
        self.waited(launching)
        answers = []
        stop = self.background(lambda: answers.append(orch.session_stop({"session_id": ROOT})))
        self.joined(stop)
        during = store.descendant_subagents(TID)[0]
        release.set()
        self.joined(spawn)
        self.assertEqual((during.child_run_id, during.status), ("run-1", "stopping"))
        self.assertEqual((answers[0]["code"], answers[0]["stopped_subagents"], answers[0]["pending_subagents"]),
                         ("pending", [], [during.subagent_id]))
        self.assertEqual(store.get_session(ROOT).status, "stopping")
        return orch, store.get_subagent(during.subagent_id), spawned[0]

    def test_the_parent_is_not_stopped_while_the_childs_stop_is_outstanding(self):
        for bind_in in ("parent", "child"):
            for verdict, status in (("pending", "stopping"), ("stopped", "stopped")):
                with self.subTest(bind_in=bind_in, verdict=verdict):
                    orch, child, spawned = self._race(verdict, bind_in)
                    self.assertEqual((child.status, spawned["status"]), (status, status))
                    orch.set_stopper(None)
                    self.assertEqual(orch.session_stop({"session_id": ROOT})["code"], "stopped")

    def test_a_late_pending_does_not_reopen_a_child_another_stop_confirmed(self):
        store, orch = _rooted(), None

        def starter(_payload):
            orch.session_stop({"session_id": ROOT})
            return {"run_id": "run-1"}

        def stopper(sub):
            if sub.child_run_id is None:
                return {"code": "stopped"}
            orch.set_stopper(lambda _sub: {"code": "stopped"})
            self.assertEqual(orch.session_stop({"session_id": ROOT})["code"], "stopped")
            return {"code": "pending"}

        orch = CrossFamilyOrchestrator(store, starter=starter, stopper=stopper)
        self.assertEqual(orch.spawn_subagent(SPAWN)["status"], "stopped")
        self.assertEqual(store.get_session(ROOT).status, "stopped")


class ReopenedChildTests(_DaemonCase):
    """A child stopped by an earlier call binds its run while a Stop of its parent stops the parent's own run."""

    def test_the_parent_is_pending_while_the_daemon_stops_the_childs_run(self):
        hooks, control, registry = self.daemon(lifecycle_methods=True)
        orch = session_hooks.orchestrator_of(hooks)
        root = control.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "p"})["run"]["run_id"]
        launching, launch, stopping, release = (threading.Event() for _ in range(4))
        self.addCleanup(release.set)
        self.addCleanup(launch.set)
        start, call, spawned, answers = orch._starter, control.call, [], []

        def starter(payload):
            launching.set()
            self.assertTrue(launch.wait(WAIT_S))
            return start(payload)

        def held(method, params=None, **options):
            if method == "run.stop" and params["run_id"] != root:
                stopping.set()
                self.assertTrue(release.wait(WAIT_S))
            elif method == "run.stop":
                launch.set()
                self.assertTrue(stopping.wait(WAIT_S))
            return call(method, params, **options)

        orch.set_starter(starter)
        control.call = held
        spawn = self.background(
            lambda: spawned.append(orch.spawn_subagent({**SPAWN, "parent_run_id": root, "thread_id": root})))
        self.waited(launching)
        child = orch.store.descendant_subagents(root)[0]
        self.assertEqual(orch.stop_thread(child.child_thread_id)["code"], "stopped")
        command = {"command_id": "cmd-stop-race1", "session_id": root}
        self.joined(self.background(lambda: answers.append(call("session.stop", command))))
        during = orch.store.get_subagent(child.subagent_id)
        self.assertEqual((during.status, registry.get(during.child_run_id)["state"]), ("stopping", "running"))
        self.assertEqual((answers[0]["code"], answers[0]["stopped_subagents"], answers[0]["pending_subagents"]),
                         ("pending", [], [child.subagent_id]))
        self.assertEqual(orch.store.get_session(root).status, "stopping")
        release.set()
        self.joined(spawn)
        self.assertEqual((spawned[0]["status"], registry.get(during.child_run_id)["state"]), ("stopped", "stopped"))
        again = call("session.stop", {**command, "command_id": "cmd-stop-race2"})
        self.assertEqual((again["code"], again["pending_subagents"]), ("ended", []))


class ReusedChildRunTests(_ThreadCase):
    """A child finishes while an earlier one is stopped, its session is evicted, and its run id is used again."""

    def _family(self):
        """Returns (the store, a bridge wired to a daemon stand-in, the run ids it was asked to stop, the children)."""

        store, asked = _evictable(), []
        bridge = DaemonSessionsBridge(CrossFamilyOrchestrator(store))
        bridge._control = SimpleNamespace(call=lambda _method, params: asked.append(params["run_id"]) or self.on_stop())
        bridge.orchestrator.set_stopper(bridge.stop_subagent_run)
        children = []
        for run_id in ("run-a", "run-b"):
            child = bridge.orchestrator.spawn_subagent(SPAWN)["subagent_id"]
            children.append(store.update_subagent_launch(child, child_run_id=run_id))
            bridge._managed_runs[run_id] = ("subagent", child, "default")
        store.mark_session_status(ROOT, "ended")
        return store, bridge, asked, children

    def _finish(self, store, children):
        for child in children:
            store.complete_subagent(child.subagent_id, status="stopped")

    def _reuse(self, store, bridge, run_id):
        store.mark_session_status(OTHER, "ended")
        self.assertIsNone(store.get_session(ROOT))
        store.create_session(engine="codex", session_id=run_id, thread_id=run_id)
        bridge._managed_runs[run_id] = ("session", run_id, "t")

    def _stop(self, bridge):
        answers = []
        self.joined(self.background(lambda: answers.append(bridge.orchestrator.session_stop({"session_id": ROOT}))))
        return answers[0]

    def test_a_later_session_under_the_run_id_of_a_finished_child_is_not_stopped(self):
        store, bridge, asked, children = self._family()

        def on_stop():
            if len(asked) == 1:
                self._finish(store, children)
                later.append(({"run-a", "run-b"} - set(asked)).pop())
                self._reuse(store, bridge, later[0])
            return {"code": "stopped"}

        later, self.on_stop = [], on_stop
        self.assertEqual(self._stop(bridge)["code"], "ended")
        self.assertEqual((len(asked), store.get_session(later[0]).status), (1, "active"))
        self.assertNotEqual(asked, later)

    def test_a_child_that_finished_meanwhile_is_not_asked_about_and_still_reported(self):
        store, bridge, asked, children = self._family()

        def on_stop():
            self._finish(store, children)
            return {"code": "stopped"}

        self.on_stop = on_stop
        answer = self._stop(bridge)
        self.assertEqual((len(asked), answer["code"]), (1, "stopped"))
        self.assertEqual(sorted(answer["stopped_subagents"]), sorted(child.subagent_id for child in children))

    def test_the_bridge_does_not_stop_a_run_that_is_another_owners_by_now(self):
        store, bridge, asked, children = self._family()
        self.on_stop = lambda: {"code": "stopped"}
        self._finish(store, children)
        self._reuse(store, bridge, "run-b")
        self.assertEqual(bridge.stop_subagent_run(children[1]), {"code": "stopped"})
        self.assertEqual(asked, [])
        bridge.stop_subagent_run(children[0])
        self.assertEqual(asked, ["run-a"])


class WrappedSessionStopperTests(_DaemonCase):
    """The bridge's session stopper behind a lambda, which cannot be told which runs are the target's."""

    def test_a_later_session_under_the_same_id_is_not_stopped(self):
        _hooks, control, registry = self.daemon()
        store, answers = _evictable("run-2"), []
        orch = CrossFamilyOrchestrator(store)
        bridge = DaemonSessionsBridge(orch, control=control, control_registry=registry)
        bridge.attach()
        self.addCleanup(bridge.detach)
        child = orch.spawn_subagent({**SPAWN, "parent_run_id": "run-2"})
        store.mark_session_status("run-2", "ended")

        def stopper(sub):
            verdict = bridge.stop_subagent_run(sub)
            store.complete_subagent(sub.subagent_id, status="stopped")
            store.mark_session_status(OTHER, "ended")
            started = control.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "p"})
            self.assertEqual(started["run"]["run_id"], "run-2")
            return verdict

        orch.set_stopper(stopper)
        orch.set_session_stopper(lambda ses: bridge.stop_session_runs(ses))
        self.joined(self.background(lambda: answers.append(orch.session_stop({"session_id": "run-2"}))))
        self.assertEqual((self.stops, answers[0]["code"]), ([child["child_run_id"]], "ended"))
        self.assertEqual((registry.get("run-2")["state"], store.get_session("run-2").status), ("running", "active"))

    def test_an_id_that_is_a_run_of_another_session_by_now_is_not_told(self):
        for hold in ("turn", "child"):
            with self.subTest(hold):
                store, told = _evictable(), []
                orch = CrossFamilyOrchestrator(store, session_stopper=lambda ses, told=told: told.append(ses))
                orch.spawn_subagent(SPAWN)
                store.mark_session_status(ROOT, "ended")

                def stopper(sub, store=store, orch=orch, hold=hold):
                    store.complete_subagent(sub.subagent_id, status="stopped")
                    store.mark_session_status(OTHER, "ended")
                    store.create_session(engine="codex", session_id="ses-later", thread_id=TID)
                    if hold == "turn":
                        store.record_turn("ses-later", "p", run_id=ROOT)
                    else:
                        later = orch.spawn_subagent({**SPAWN, "parent_run_id": "ses-later"})
                        store.update_subagent_launch(later["subagent_id"], child_run_id=ROOT)

                orch.set_stopper(stopper)
                self.assertEqual(orch.session_stop({"session_id": ROOT})["code"], "ended")
                self.assertEqual((told, store.get_session("ses-later").status), ([], "active"))


class _Control:
    """The observer surface of DaemonControl. on_remove runs once, inside the first removal."""

    def __init__(self, on_remove=None, before=True):
        self.observers, self.on_remove, self.before = [], on_remove, before

    def add_run_observer(self, observer):
        self.observers.append(observer)

    def remove_run_observer(self, observer):
        act, self.on_remove = self.on_remove, None
        if act is not None and self.before:
            act()
        if observer in self.observers:
            self.observers.remove(observer)
        if act is not None and not self.before:
            act()


def _context(control):
    return SimpleNamespace(control=control, control_registry=SimpleNamespace(list=list))


class ReentrantRemovalTests(unittest.TestCase):
    """P2-1: the service is started or stopped again from inside the removal of an observer."""

    def assert_wired_to(self, service, control):
        self.assertTrue(service.ready)
        self.assertIs(service.control, control)
        self.assertEqual(len(control.observers), 1)
        orch, bridge = service.orchestrator, control.observers[0].__self__
        wired = (orch._starter, orch._turn_starter, orch._stopper, orch._session_stopper, orch._refresh_hook)
        self.assertEqual([getattr(callback, "__self__", None) for callback in wired], [bridge] * 5)

    def assert_released(self, service, *controls):
        self.assertFalse(service.ready)
        self.assertEqual([control.observers for control in controls], [[] for _ in controls])
        orch = service.orchestrator
        self.assertEqual(
            [orch._starter, orch._turn_starter, orch._stopper, orch._session_stopper, orch._refresh_hook], [None] * 5)

    def test_a_start_from_inside_a_stop_stays_wired(self):
        for before in (True, False):
            with self.subTest(before=before):
                service, later = session_hooks.SessionsService(), _Control()
                first = _Control(lambda service=service, later=later: service.start(_context(later)), before)
                service.start(_context(first))
                service.stop()
                self.assert_wired_to(service, later)
                service.stop()
                self.assert_released(service, first, later)

    def test_a_start_from_inside_a_restart_overtakes_it_and_leaks_nothing(self):
        for before in (True, False):
            with self.subTest(before=before):
                service, second, later = session_hooks.SessionsService(), _Control(), _Control()
                first = _Control(lambda service=service, later=later: service.start(_context(later)), before)
                service.start(_context(first))
                service.start(_context(second))
                self.assert_wired_to(service, later)
                service.stop()
                self.assert_released(service, first, second, later)

    def test_a_start_without_a_control_keeps_no_callback_of_the_stopped_bridge(self):
        for before in (True, False):
            for again in ("stop", "start"):
                with self.subTest(before=before, again=again):
                    service, calls = session_hooks.SessionsService(CrossFamilyOrchestrator(_rooted())), []
                    orch, later = service.orchestrator, SimpleNamespace(control_registry=SimpleNamespace(list=list))
                    seen = []

                    def restart(service=service, orch=orch, later=later, seen=seen):
                        service.start(later)
                        seen.append([orch._starter, orch._turn_starter, orch._stopper, orch._session_stopper])

                    first = _Control(restart, before)
                    first.call = lambda method, _params, calls=calls: calls.append(method) or {
                        "code": "started", "run": {"run_id": "run-leaked", "state": "running"}}
                    service.start(_context(first))
                    service.stop() if again == "stop" else service.start(_context(_Control()))
                    self.assertTrue(service.ready)
                    self.assertIsNone(service.control)
                    self.assertIs(orch._refresh_hook.__self__, service._bridge)
                    seen.append([orch._starter, orch._turn_starter, orch._stopper, orch._session_stopper])
                    self.assertEqual(seen, [[None] * 4] * 2)
                    self.assertIsNone(orch.spawn_subagent(SPAWN)["child_run_id"])
                    self.assertEqual((orch.session_stop({"session_id": ROOT})["code"], calls), ("stopped", []))
                    service.stop()
                    self.assert_released(service, first)

    def test_a_stop_from_inside_a_restart_is_not_undone(self):
        service, second = session_hooks.SessionsService(), _Control()
        first = _Control(service.stop)
        service.start(_context(first))
        service.start(_context(second))
        self.assert_released(service, first, second)
        service.start(_context(second))
        self.assert_wired_to(service, second)


class ResultKeyTests(unittest.TestCase):
    """P2-2: a result whose keys are not all text is answered as the frame's reader sees it."""

    def test_mixed_keys_reach_an_mcp_await(self):
        mixed = {1: "one", "2": "two", "nested": [{None: 1, "x": {True: 2, "y": (3, 4)}}]}
        shown = {"1": "one", "2": "two", "nested": [{"null": 1, "x": {"true": 2, "y": [3, 4]}}]}
        orch = CrossFamilyOrchestrator(_rooted())
        child = orch.spawn_subagent(SPAWN)["subagent_id"]
        orch.store.complete_subagent(child, result=mixed)
        service = mcp_hooks.MCPOrchestrationService(orch)
        outcome = service.call_tool(None, "await_subagent", {"subagent_id": child, "timeout_ms": 0})
        self.assertFalse(outcome["isError"])
        self.assertEqual(outcome["structuredContent"]["result"], shown)
        self.assertEqual(json.loads(outcome["content"][0]["text"]), outcome["structuredContent"])
        status = orch.session_status({"session_id": ROOT})
        self.assertEqual(status["subagents"][0]["result"], shown)
        json.dumps(status, sort_keys=True)

    def test_keys_that_repeat_as_text_are_still_refused(self):
        orch = CrossFamilyOrchestrator(_rooted())
        child = orch.spawn_subagent(SPAWN)["subagent_id"]
        orch.store.complete_subagent(child, result={1: 2, "1": 3})
        service = mcp_hooks.MCPOrchestrationService(orch)
        answer = service.call_tool(None, "await_subagent", {"subagent_id": child, "timeout_ms": 0})["structuredContent"]
        self.assertEqual((answer["result"], answer["truncated_fields"]), (None, ["result"]))


class LaunchReplyTests(unittest.TestCase):
    """P2-3: a launch that took effect is always answered in one frame."""

    LIMIT = budgets.WIRE_BUDGET_BYTES + budgets.LATEST_TURN_GRACE_BYTES

    def assert_fits(self, answer):
        size = len(encode_frame(answer))
        self.assertLessEqual(size, self.LIMIT)
        self.assertLess(self.LIMIT, MAX_FRAME_BYTES)

    def test_a_turn_with_the_largest_prompt_and_a_long_detail(self):
        launched = {"code": "start_unconfirmed", "run_id": "run-1", "detail": CONTROL_CHARS}
        orch = CrossFamilyOrchestrator(_rooted(), turn_starter=lambda _payload: launched)
        prompt = "\x01" * (64 * 1024)
        answer = orch.session_turn({**TURN, "prompt": prompt, "metadata": {"k": "v" * 60_000}})
        self.assert_fits(answer)
        self.assertEqual((answer["code"], answer["run_id"], answer["turn"]["prompt"]), ("start_unconfirmed", "run-1", prompt))
        self.assertEqual(answer["session"]["turns"], [answer["turn"]])
        self.assertTrue(answer["detail"].startswith("\x01") and answer["detail"].endswith("..."))

    def test_a_spawn_with_a_long_role_and_a_long_detail(self):
        launched = {"run_id": "run-1", "unconfirmed": True, "detail": CONTROL_CHARS}
        for role, cut in (("r" * 750_000, None), ("r" * 1_040_000, ["role"])):
            with self.subTest(len(role)):
                orch = CrossFamilyOrchestrator(_rooted(), starter=lambda _payload: launched)
                answer = orch.spawn_subagent({**SPAWN, "role": role})
                self.assert_fits(answer)
                self.assertEqual((answer["code"], answer["child_run_id"]), ("start_unconfirmed", "run-1"))
                self.assertEqual((answer.get("truncated_fields"), answer["role"]), (cut, "" if cut else role))
                self.assertEqual(orch.store.get_subagent(answer["subagent_id"]).role, role)

    def test_a_confirmed_launch_with_long_ids(self):
        sid, tid = "s" * 400_000, "t" * 400_000
        store = SessionStore()
        store.create_session(engine="codex", session_id=sid, thread_id=tid)
        orch = CrossFamilyOrchestrator(
            store, starter=lambda _payload: {"run_id": "run-1"},
            turn_starter=lambda _payload: {"code": "ok", "run_id": "run-2"})
        spawned = orch.spawn_subagent({**SPAWN, "parent_run_id": sid, "thread_id": tid})
        self.assert_fits(spawned)
        self.assertEqual((spawned["code"], spawned["child_run_id"], spawned["role"]), ("ok", "run-1", "r"))
        turn = orch.session_turn({"session_id": sid, "prompt": "\x01" * (64 * 1024)})
        self.assert_fits(turn)
        self.assertEqual((turn["code"], turn["run_id"], turn["turn"]["index"]), ("ok", "run-2", 1))
        self.assertEqual((turn["session"], turn["truncated_fields"]), (None, ["session"]))

    def test_the_detail_of_a_failed_launch_is_cut_too(self):
        refused = {"code": "no", "start_failed": True, "detail": "x" * MAX_FRAME_BYTES}
        orch = CrossFamilyOrchestrator(
            _rooted(), starter=lambda _payload: refused, turn_starter=lambda _payload: refused)
        for answer in (orch.spawn_subagent(SPAWN), orch.session_turn(TURN)):
            self.assert_fits(answer)
            self.assertEqual((answer["code"], len(answer["detail"])), ("start_failed", budgets.MAX_DETAIL_BYTES - 2))

    def test_a_detail_is_cut_only_when_it_is_too_long(self):
        whole = "x" * (budgets.MAX_DETAIL_BYTES - 2)
        self.assertEqual(budgets.clip_detail(whole), whole)
        for text in (whole + "x", CONTROL_CHARS, "\u20ac" * 5000, "x" * 4000 + "\x01" * 5000):
            clipped = budgets.clip_detail(text)
            self.assertLessEqual(budgets.wire_size(clipped), budgets.MAX_DETAIL_BYTES)
            self.assertTrue(clipped.endswith("...") and text.startswith(clipped[:-3]) and len(clipped) > 600)


if __name__ == "__main__":
    unittest.main()
