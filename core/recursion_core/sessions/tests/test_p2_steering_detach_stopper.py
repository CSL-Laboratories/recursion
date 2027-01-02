"""An interrupt keeps the stopper it began with: a detach while it reads the registry confirms no Stop.

The daemon cases run the real compose(), DaemonControl and DaemonSessionsBridge over in-memory fakes, and the
sessions service is stopped from inside the registry read that the interrupt waits on.
"""

from __future__ import annotations

import pathlib
import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control.registry import EMPTY, POPULATED
from recursion_core.control.tests.fakes import FakeKillTree
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions import steering as steering_module
from recursion_core.sessions.steering import SessionSteeringCoordinator
from recursion_core.sessions.store import SessionStore
from recursion_core.sessions.subagents import CrossFamilyOrchestrator
from recursion_core.sessions.tests import test_p2_steerable_sessions_and_observability as p2

CONTEXT = SimpleNamespace(principal=control_hooks.OWNER)
UNCONFIRMED = {  # how the kill goes unconfirmed -> the kill tree of it
    "pending": lambda: FakeKillTree(answers=(POPULATED,)),
    "request raises": lambda: FakeKillTree(request_error=OSError("gone")),
}


class DetachCase(p2.SteeringCase):
    def live(self, probe=None, by="session.turn", **options):
        """A daemon with one live run, launched as by says: as a turn of a session, or as a run that became one."""
        hooks, control, registry, kill = self.daemon(probe, **options)
        orch, work = session_hooks.orchestrator_of(hooks), {"tenant": "t1", "engine": "claude_code"}
        if by == "run.start":
            sid = run = control.call("run.start", {**work, "prompt": "p"})["run"]["run_id"]
        else:
            sid = orch.session_start(work)["session"]["session_id"]
            run = self.call(hooks, control, by, session_id=sid, prompt="p")["run_id"]
        return SimpleNamespace(
            control=control, registry=registry, kill=kill, sid=sid, run=run, cgroup=f"/sys/fs/cgroup/fake/{run}",
            orch=orch, steering=session_hooks.steering_of(hooks), service=session_hooks.service_of(hooks))

    def detach_in_next_read(self, d) -> None:
        """Stop the sessions service from inside the next read of the registry."""
        get = d.registry.get

        def detaching(run_id):
            d.registry.get = get
            d.service.stop()
            return get(run_id)

        self.assertIsNotNone(d.orch._session_stopper)
        d.registry.get = detaching

    def ways(self, d):
        """(name, ask) of a command, whose tenant is resolved first, and of a direct call."""
        return {
            "command": lambda n: d.control.call(
                "session.interrupt", {"command_id": f"cmd-int-{n:04}", "session_id": d.sid}),
            "direct": lambda n: d.steering.session_interrupt({"session_id": d.sid}),
        }


class DetachTests(DetachCase):
    def test_a_detach_during_the_read_still_stops_the_run(self) -> None:
        for way, by in product(("command", "direct"), ("run.start", "session.turn")):
            with self.subTest(way=way, by=by):
                d = self.live(by=by)
                ask = self.ways(d)[way]
                self.detach_in_next_read(d)
                done = ask(1)
                self.assertIsNone(d.orch._session_stopper)
                self.assertEqual(d.kill.requests, [d.cgroup])
                self.assertEqual(d.registry.get(d.run)["state"], "stopped")
                self.assertEqual((done["code"], done["stop"]["code"], done["session"]["state"]),
                                 ("ok", "stopped", "idle"), done)
                self.assertEqual(d.orch.store.get_session(d.sid).status, "idle")
                if by == "session.turn":  # the other session is named after its run, which session.v1 does not allow
                    self.check("session.interrupt", done)

    def test_a_detach_during_the_read_leaves_an_unconfirmed_stop_pending_until_it_is_confirmed(self) -> None:
        for way in ("command", "direct"):
            for why, kill in UNCONFIRMED.items():
                with self.subTest(way=way, why=why):
                    d = self.live(kill=kill())
                    ask, call, stops = self.ways(d)[way], d.control.call, []
                    d.control.call = lambda method, params, call=call, stops=stops: (
                        method == "run.stop" and stops.append(params["run_id"])) or call(method, params)
                    self.detach_in_next_read(d)
                    # No later ask, with nobody wired any more, takes the missing stopper for a confirmation.
                    for n in (1, 2):
                        done = ask(n)
                        self.assertEqual((stops, d.kill.requests[:1]), ([d.run] * n, [d.cgroup]))
                        self.assertEqual((done["code"], done["stop"]["code"], done["session"]["state"]),
                                         ("pending", "pending", "stop_pending"), done)
                        self.assertEqual(d.orch.store.get_session(d.sid).status, "stopping")
                        self.assertNotEqual(d.registry.get(d.run)["state"], "stopped")
                        self.check("session.interrupt", done)
                    d.kill.answers, d.kill.request_error = [EMPTY], None
                    done = ask(3)
                    self.assertEqual((done["code"], done["stop"]["code"], done["session"]["state"]),
                                     ("ok", "stopped", "idle"), done)
                    self.assertEqual((stops, d.registry.get(d.run)["state"]), ([d.run] * 3, "stopped"))

    def test_a_stopper_that_raises_after_a_detach_is_pending(self) -> None:
        d = self.live()
        self.detach_in_next_read(d)
        with mock.patch.object(type(d.service._bridge), "session_run_ids", side_effect=RuntimeError("private")):
            done = d.steering.session_interrupt({"session_id": d.sid})
        self.assertEqual((done["code"], done["stop"]["code"], done["session"]["state"]),
                         ("pending", "pending", "stop_pending"), done)

    def test_a_cooperative_interrupt_still_names_the_worker_it_left_alive(self) -> None:
        d = self.live(lambda engine: p2.ALL_FLAGS)
        d.steering.register_interrupter(d.sid, lambda payload: None)
        self.detach_in_next_read(d)
        done = self.ways(d)["command"](1)
        self.assertEqual((done["code"], done["interrupt"]["outcome"], done["session"]["state"]),
                         ("ok", "delivered", "idle"), done)
        self.assertEqual(done["session"]["worker"], {"run_id": d.run, "alive": True})
        self.assertEqual(d.kill.requests, [])


class TargetPerCommandTests(DetachCase):
    def test_a_replay_answers_the_same_and_stops_nothing_again(self) -> None:
        d = self.live()
        ask = self.ways(d)["command"]
        self.detach_in_next_read(d)
        done = ask(1)
        self.assertEqual([ask(1), ask(1)], [done, done])
        self.assertEqual(d.kill.requests, [d.cgroup])
        # What the replays read is not used by the next command of the thread, which is for another session.
        other = d.orch.session_start({"engine": "codex", "tenant": "t1", "prompt": "q"})["session"]["session_id"]
        answer = d.control.call("session.interrupt", {"command_id": "cmd-int-0002", "session_id": other})
        self.assertEqual((answer["code"], answer["session"]["session_id"]), ("ok", other))
        self.assertEqual(d.kill.requests, [d.cgroup])

    def test_a_target_is_used_once_by_its_own_command_and_thread(self) -> None:
        orch, steering, sid = p2._live()
        taken: list = []

        def record(params, *, requested_by, stop_target):
            taken.append(stop_target and stop_target.session_id)
            if params.get("boom"):
                raise RuntimeError("boom")
            return {"code": "ok"}

        tenant_of, handler = session_hooks._interrupt_command(steering, control_hooks.Hooks())
        params, boom, twin = {"session_id": sid}, {"session_id": sid, "boom": True}, {"session_id": sid}
        with mock.patch.object(steering, "session_interrupt", record), ThreadPoolExecutor(1) as pool:
            self.assertEqual(tenant_of(None, params), "t1")
            pool.submit(handler, CONTEXT, params).result(30)  # another thread's
            handler(CONTEXT, params)
            handler(CONTEXT, params)  # taken already
            self.assertEqual(taken, [None, sid, None])

            tenant_of(None, params)
            handler(CONTEXT, twin)  # equal, but not the same command
            handler(CONTEXT, params)
            self.assertEqual(taken[3:], [None, None])

            tenant_of(None, boom)
            with self.assertRaisesRegex(RuntimeError, "boom"):
                handler(CONTEXT, boom)
            handler(CONTEXT, params)
            self.assertEqual(taken[5:], [sid, None])

            for refused in ({"session_id": "ses-none"}, {"session_id": 1}, {}):
                tenant_of(None, params)
                with self.assertRaises(session_hooks.NotAccepted):
                    tenant_of(None, refused)
                handler(CONTEXT, params)
            tenant_of(None, params)
            with mock.patch.object(orch, "refresh", side_effect=OSError("read")), self.assertRaises(OSError):
                tenant_of(None, params)
            handler(CONTEXT, params)
            self.assertEqual(taken[7:], [None] * 4)

    def test_a_session_replaced_while_it_is_read_is_unknown_and_not_stopped(self) -> None:
        for way in ("command", "direct"):
            with self.subTest(way=way):
                store, told = SessionStore(max_terminal_sessions=1), []
                make = lambda tenant, store=store: store.create_session(
                    engine="codex", session_id="ses-1", thread_id="thr-1", tenant=tenant, initial_prompt="p")
                make("t1")
                other = store.create_session(engine="codex").session_id

                def replace(_hint, store=store, make=make, other=other):
                    if store.get_session(other).status == "active":
                        store.mark_session_status("ses-1", "ended")
                        store.mark_session_status(other, "ended")
                        make("t-later")

                orch = CrossFamilyOrchestrator(store, refresh_hook=replace, session_stopper=told.append)
                steering = SessionSteeringCoordinator(orch)
                unknown = {"code": "session_unknown", "session_id": "ses-1"}
                if way == "command":
                    tenant_of, _handler = session_hooks._interrupt_command(steering, control_hooks.Hooks())
                    with self.assertRaises(session_hooks.NotAccepted) as caught:
                        tenant_of(None, {"session_id": "ses-1"})
                    self.assertEqual(caught.exception.answer, unknown)
                else:
                    self.assertEqual(steering.session_interrupt({"session_id": "ses-1"})["code"], "session_unknown")
                now = store.get_session("ses-1")
                self.assertEqual((told, now.status, now.tenant), ([], "active", "t-later"))


class StandaloneTests(DetachCase):
    def test_without_a_bridge_the_fallback_is_as_before(self) -> None:
        orch, steering, sid = p2._live()
        self.assertIsNone(orch._session_stopper)
        done = steering.session_interrupt({"session_id": sid})
        self.assertEqual((done["code"], done["session"]["state"], done["interrupt"]["outcome"]),
                         ("ok", "idle", "fell_back_to_stop"))
        self.assertEqual(done["stop"], {"code": "stopped", "run_id": sid, "state": "stopped", "repeat": False})
        self.check("session.interrupt", done)
        self.assertEqual(orch.session_turn({"session_id": sid, "prompt": "go on"})["code"], "ok")

    def test_the_direct_handlers_still_take_a_coordinator_and_hooks_alone(self) -> None:
        _orch, steering, sid = p2._live()
        handler = session_hooks.steering_handlers(steering, control_hooks.Hooks())["session.interrupt"]
        done = handler(CONTEXT, {"session_id": sid})
        self.assertEqual((done["code"], done["session"]["state"]), ("ok", "idle"))

    def test_the_files_keep_to_their_size_limits(self) -> None:
        for path, most in ((steering_module.__file__, 770), (session_hooks.__file__, 475), (__file__, 240)):
            self.assertLessEqual(len(pathlib.Path(path).read_text(encoding="utf-8").splitlines()), most, path)


if __name__ == "__main__":
    unittest.main()
