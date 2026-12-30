"""Size budgets, Stop generations, bridge lifecycle, and retention of the live session store.

Every reply is checked against the control socket's own encoder (``encode_frame``), so a test here
fails for the reason a client would see: ``frame_too_large``. Races are held open with events at the
exact point they need, never with a sleep that has to be long enough.
"""

from __future__ import annotations

import json
import random
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.control_transport.framing import encode_frame
from recursion_core.sessions import CrossFamilyOrchestrator, SessionError, SessionStore
from recursion_core.sessions import _session_budgets as budgets
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions import store as store_module
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge
from recursion_core.sessions.tests.test_daemon_lifecycle_wiring import _make_composed_daemon, _shutdown_harness

ROOT, TID = "ses-root", "thr-root"
KIB = 1024
WAIT_S = 30


def _spawn(store, parent=ROOT, thread=TID, prompt="work"):
    return store.register_subagent(
        parent_run_id=parent, parent_thread_id=thread, target_engine="grok", role="worker", prompt=prompt)


def _rooted(**options):
    store = SessionStore(**options)
    store.create_session(engine="codex", session_id=ROOT, thread_id=TID)
    return store


def _nested(depth):
    value = {}
    for _ in range(depth - 1):
        value = {"n": value}
    return value


def _metadata_of(size):
    """Metadata whose compact JSON is exactly size bytes."""
    return {"m": "x" * (size - len('{"m":""}'))}


class _Case(unittest.TestCase):
    def assert_refused(self, code, detail, call, *args, **kwargs):
        with self.assertRaises(SessionError) as caught:
            call(*args, **kwargs)
        self.assertEqual((caught.exception.code, caught.exception.detail), (code, detail))

    def assert_fits(self, answer, limit=budgets.WIRE_BUDGET_BYTES):
        self.assertLessEqual(len(encode_frame(answer)), limit)

    def run_thread(self, call):
        """Start call on a thread that is joined, and its exception reported, at cleanup."""
        failures = []

        def body():
            try:
                call()
            except BaseException as exc:  # noqa: BLE001 - reported by the cleanup below
                failures.append(exc)

        thread = threading.Thread(target=body, daemon=True)
        thread.start()

        def finish():
            thread.join(WAIT_S)
            self.assertFalse(thread.is_alive())
            self.assertEqual(failures, [])
        self.addCleanup(finish)
        return thread


class _DaemonCase(_Case):
    def compose(self, **options):
        tmpdir, hooks, control, registry, kill, starter, context, store = _make_composed_daemon(**options)
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
        return SimpleNamespace(orch=session_hooks.orchestrator_of(hooks), control=control, registry=registry, starter=starter)

    def start_run(self, made, prompt="p"):
        return made.control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": prompt})["run"]["run_id"]

    def turn(self, made, sid, number, prompt="p", **extra):
        return made.control.call("session.turn", {
            "command_id": f"cmd-turn-{number:04d}", "session_id": sid, "prompt": prompt, **extra})


class TurnMetadataTests(_DaemonCase):
    def _bad(self):
        cycle = {}
        cycle["self"] = cycle
        return {
            "cycle": cycle, "nan": {"n": float("nan")}, "inf": {"n": [float("-inf")]}, "surrogate": {"s": "\ud800"},
            "surrogate key": {"\ud800": 1}, "not json": {"h": threading.Lock()}, "very deep": _nested(20_000),
            "too deep": _nested(budgets.MAX_METADATA_DEPTH + 1), "too large": _metadata_of(64 * KIB + 1),
            "multibyte": {"m": "\u20ac" * (22 * KIB)}, "not a mapping": ["x"],
        }

    def test_bad_metadata_is_refused_by_preview_and_record_with_nothing_changed(self):
        store = _rooted()
        store.record_turn(ROOT, "first")
        store.mark_session_status(ROOT, "ended")
        before = store.get_session(ROOT)
        for name, bad in self._bad().items():
            with self.subTest(name):
                for call, extra in ((store.preview_turn, {}), (store.record_turn, {"run_id": "run-1"})):
                    with self.assertRaises(SessionError) as caught:
                        call(ROOT, "p", metadata=bad, **extra)
                    self.assertEqual(caught.exception.code, "request_invalid")
                self.assertIs(store.get_session(ROOT), before)
                self.assertTrue(store.is_thread_stopped(TID))
                self.assertNotIn("run-1", store._root_runs)
                self.assertNotIn((TID, "run-1"), store._agent_aliases)
        store.record_turn(ROOT, "p", run_id="run-1")

    def test_bad_metadata_never_launches_a_run(self):
        launched = []
        orch = CrossFamilyOrchestrator(turn_starter=launched.append)
        sid = orch.session_start({"engine": "codex"})["session"]["session_id"]
        for name, bad in self._bad().items():
            with self.subTest(name):
                answer = orch.session_turn({"session_id": sid, "prompt": "p", "metadata": bad})
                self.assertEqual(answer["code"], "request_invalid")
        self.assertEqual(launched, [])

    def test_daemon_refuses_600_kib_of_metadata_before_run_start(self):
        made = self.compose()
        sid = self.start_run(made)
        answer = self.turn(made, sid, 1, metadata=_metadata_of(600 * KIB))
        self.assertEqual((answer["code"], answer["detail"]), ("request_invalid", "metadata_too_large"))
        self.assertEqual(len(made.starter.calls), 1)
        self.assertEqual(len(made.control.call("session.status", {"session_id": sid})["session"]["turns"]), 1)

    def test_metadata_at_the_cap_is_not_refused_once_its_run_is_live(self):
        made = self.compose()
        sid = self.start_run(made)
        metadata = _metadata_of(64 * KIB)
        answer = self.turn(made, sid, 1, metadata=metadata)
        self.assertEqual(answer["code"], "ok", answer.get("detail"))
        self.assertEqual(answer["turn"]["metadata"], {**metadata, "run_id": answer["run_id"]})
        self.assertEqual(len(made.starter.calls), 2)

    def test_metadata_at_the_depth_limit_reaches_the_frame(self):
        orch = CrossFamilyOrchestrator()
        sid = orch.session_start({"engine": "codex"})["session"]["session_id"]
        metadata = _nested(budgets.MAX_METADATA_DEPTH)
        answer = orch.session_turn({"session_id": sid, "prompt": "p", "metadata": metadata})
        self.assertEqual(answer["turn"]["metadata"], metadata)
        self.assert_fits(answer)

    def test_whichever_copy_fails_nothing_is_committed(self):
        deepcopy = store_module.copy.deepcopy
        for failing in range(3):
            store, calls = _rooted(), []
            store.mark_session_status(ROOT, "ended")
            before = store.get_session(ROOT)

            def copied(value):
                calls.append(1)
                if len(calls) == failing + 1:
                    raise RecursionError
                return deepcopy(value)

            with self.subTest(failing=failing), mock.patch.object(store_module.copy, "deepcopy", copied):
                try:
                    store.record_turn(ROOT, "p", metadata={"a": [1]}, run_id="run-1")
                except RecursionError:
                    self.assertIs(store.get_session(ROOT), before)
                    self.assertTrue(store.is_thread_stopped(TID))
                    self.assertNotIn("run-1", store._root_runs)
                    self.assertEqual(store._thread_agents[TID][ROOT]["status"], "ended")
                else:
                    self.assertGreater(failing, 0)  # the first copy is always one that is made


class RejectedChildTests(_Case):
    def _orchestrator(self, answers):
        """One subagent slot, a starter giving answers in turn, and a stopper that records run ids."""
        stopped, queue = [], iter(answers)
        orch = CrossFamilyOrchestrator(
            _rooted(max_thread_subagents=1), starter=lambda _payload: next(queue),
            stopper=lambda sub: stopped.append(sub.child_run_id) or {"code": "stopped"})
        return orch, stopped

    def _spawn(self, orch):
        return orch.spawn_subagent({
            "parent_run_id": ROOT, "thread_id": TID, "target_engine": "grok", "role": "r", "prompt": "p"})

    def assert_failed_and_free(self, orch, answer, detail):
        self.assertEqual((answer["code"], answer["detail"]), ("start_failed", detail))
        rec = orch.store.get_subagent(answer["subagent_id"])
        self.assertEqual((rec.status, rec.error, rec.child_run_id), ("failed", f"starter_error:{detail}", None))
        self.assertEqual(orch.store.descendant_subagents(TID, active_only=True), [])
        self.assertEqual(self._spawn(orch)["code"], "ok")

    def test_malformed_child_run_id_frees_the_slot_and_stops_the_launch(self):
        orch, stopped = self._orchestrator([{"run_id": "\ud800"}, {"run_id": "run-ok"}])
        self.assert_failed_and_free(orch, self._spawn(orch), "child_run_id")
        self.assertEqual(stopped, ["\ud800"])

    def test_duplicate_child_run_id_frees_the_slot_and_leaves_the_other_run_alone(self):
        orch, stopped = self._orchestrator([{"run_id": "run-taken"}, {"run_id": "run-ok"}])
        orch.store.register_root_thread(root_run_id="run-taken")
        self.assert_failed_and_free(orch, self._spawn(orch), "run_exists")
        self.assertEqual(stopped, [])

    def test_a_starters_own_abort_is_used_when_it_gives_one(self):
        aborted = []
        orch, stopped = self._orchestrator([
            {"run_id": "\ud800", "abort": lambda: aborted.append(1)}, {"run_id": "run-ok"}])
        self.assert_failed_and_free(orch, self._spawn(orch), "child_run_id")
        self.assertEqual((aborted, stopped), ([1], []))

    def test_cleanup_that_raises_still_answers_and_frees_the_slot(self):
        orch, _ = self._orchestrator([{"run_id": "\ud800"}, {"run_id": "run-ok"}])
        with mock.patch.object(orch, "_stopper", side_effect=OSError):
            answer = self._spawn(orch)
        self.assert_failed_and_free(orch, answer, "child_run_id")

    def test_a_result_that_cannot_be_copied_frees_the_slot(self):
        orch, _ = self._orchestrator([{"result": threading.Lock()}, {"run_id": "run-ok"}])
        self.assert_failed_and_free(orch, self._spawn(orch), "TypeError")


class EvictedChildTests(_DaemonCase):
    """A Stop confirms a child with no run id yet, and its record is evicted before its starter returns."""

    def _spawn_evicted(self, launched):
        """Spawn a child evicted during its launch. Returns (the answer, its id, the run ids stopped)."""
        store, stopped, children = _rooted(max_terminal_sessions=1), [], []
        store.create_session(engine="codex", session_id="ses-other", thread_id="thr-other")

        def starter(payload):
            children.append(payload["subagent_id"])
            self.assertEqual(orch.session_stop({"session_id": ROOT})["stopped_subagents"], children)
            store.mark_session_status("ses-other", "ended")
            self.assertIsNone(store.get_subagent(children[0]))
            stopped.clear()  # that Stop had no run id to give
            return launched

        orch = CrossFamilyOrchestrator(
            store, starter=starter, stopper=lambda sub: stopped.append(sub.child_run_id) or {"code": "stopped"})
        answer = orch.spawn_subagent({
            "parent_run_id": ROOT, "thread_id": TID, "target_engine": "grok", "role": "r", "prompt": "p"})
        return answer, children[0], stopped

    def test_the_launch_is_still_aborted_or_stopped(self):
        aborted = []
        abort = {"abort": lambda: aborted.append(1)}
        for launched, expected in (
            ({"run_id": "run-1", **abort}, ([1], [])), (abort, ([1], [])),
            ({"run_id": "run-1"}, ([], ["run-1"])), ({"run_id": "run-1", "status": "running"}, ([], ["run-1"])),
        ):
            with self.subTest(sorted(launched)):
                aborted.clear()
                answer, child, stopped = self._spawn_evicted(launched)
                self.assertEqual((aborted, stopped), expected)
                self.assertEqual(answer, {"code": "start_failed", "subagent_id": child, "detail": "subagent_unknown"})

    def test_a_run_id_another_agent_holds_is_left_alone(self):
        answer, _, stopped = self._spawn_evicted({"run_id": "ses-other"})
        self.assertEqual((answer["code"], answer["detail"], stopped), ("start_failed", "run_exists", []))

    def test_the_daemon_run_is_stopped(self):
        made = self.compose()
        sid, other = self.start_run(made), self.start_run(made)
        made.orch.store._max_terminal_sessions = 1
        start = type(made.starter).__call__

        def evicted_inside_run_start(starter, params):
            self.assertEqual(made.orch.session_stop({"session_id": sid})["code"], "stopped")
            self.assertEqual(made.orch.session_stop({"session_id": other})["code"], "stopped")
            self.assertIsNone(made.orch.store.get_session(sid))
            return start(starter, params)

        with mock.patch.object(type(made.starter), "__call__", evicted_inside_run_start):
            answer = made.orch.spawn_subagent({
                "parent_run_id": sid, "thread_id": sid, "target_engine": "grok", "role": "r", "prompt": "p"})
        self.assertEqual(len(made.starter.calls), 3)
        self.assertEqual(made.registry.get(made.starter.calls[-1]["run_id"])["state"], "stopped")
        self.assertEqual((answer["code"], answer["detail"]), ("start_failed", "subagent_unknown"))


class ReplyBudgetTests(_DaemonCase):
    def test_sixteen_65kb_turns_through_the_daemon_always_fit_a_frame(self):
        made = self.compose()
        sid = self.start_run(made)
        prompts = [f"{number:02d}" + "x" * 64_998 for number in range(16)]
        for number, prompt in enumerate(prompts):
            answer = self.turn(made, sid, number, prompt)
            self.assertEqual(answer["code"], "ok", answer.get("detail"))
            self.assert_fits(answer)
            self.assertEqual(answer["session"]["turns"][-1], answer["turn"])
            status = made.control.call("session.status", {"session_id": sid})
            listed = made.control.call("session.list", {})
            for reply, session in ((status, status["session"]), (listed, listed["sessions"][0])):
                self.assert_fits(reply)
                self.assertEqual(session["turns"][-1]["prompt"], prompt)
        self.assertEqual(len(made.starter.calls), 17)
        session = status["session"]
        self.assertEqual((session["turns_truncated"], session["turn_count"]), (True, 17))
        shown = [turn["index"] for turn in session["turns"]]
        self.assertEqual(shown, list(range(18 - len(shown), 18)))  # the newest ones, in order, with no gap
        self.assertGreaterEqual(len(shown), 11)
        self.assertEqual(len(made.orch.store.get_session(sid).turns), 17)  # only the reply is cut

    def test_a_session_that_fits_is_answered_whole(self):
        orch = CrossFamilyOrchestrator()
        orch.session_start({"engine": "codex", "session_id": ROOT, "thread_id": TID, "prompt": "one"})
        turned = orch.session_turn({"session_id": ROOT, "prompt": "two", "metadata": {"k": [1]}})
        sub = _spawn(orch.store)
        orch.store.complete_subagent(sub.subagent_id, result={"output": "done"})
        whole = orch.store.get_session(ROOT).to_dict()
        self.assertEqual(turned["session"], whole)
        self.assertEqual(orch.session_status({"session_id": ROOT}), {
            "code": "ok", "session": whole, "subagents": [orch.store.get_subagent(sub.subagent_id).to_dict()]})
        self.assertEqual(orch.session_list(), {"code": "ok", "sessions": [whole]})
        whole["turns"][1]["metadata"]["k"].append(2)
        self.assertEqual(orch.store.get_session(ROOT).turns[1]["metadata"], {"k": [1]})

    def test_the_largest_turn_there_can_be_fits_and_is_shown(self):
        # Each control character is one byte of prompt and six of JSON.
        orch = CrossFamilyOrchestrator()
        sid = orch.session_start({"engine": "codex"})["session"]["session_id"]
        for _ in range(3):
            answer = orch.session_turn({
                "session_id": sid, "prompt": "\x01" * (64 * KIB), "metadata": _metadata_of(64 * KIB)})
            for reply in (answer, orch.session_status({"session_id": sid})):
                self.assert_fits(reply, 960 * KIB)
                self.assertEqual(reply["session"]["turns"][-1], answer["turn"])

    def test_list_pages_by_size_and_covers_every_session_once(self):
        orch = CrossFamilyOrchestrator()
        turns = {"s0": 1, "s1": 16, "s2": 0, "s3": 5, "s4": 5, "s5": 16, "s6": 1}
        for sid, count in turns.items():
            orch.session_start({"engine": "codex", "session_id": sid})
            for _ in range(count):
                orch.store.record_turn(sid, "x" * 65_000)
        for limit in (None, 2):
            seen, params = [], {} if limit is None else {"limit": limit}
            while True:
                page = orch.session_list(params)
                self.assert_fits(page)
                self.assertTrue(page["sessions"])
                seen.extend(page["sessions"])
                if "next_after" not in page:
                    break
                self.assertEqual(page["next_after"], page["sessions"][-1]["session_id"])
                params["after"] = page["next_after"]
            self.assertEqual([session["session_id"] for session in seen], sorted(turns))
            for session in seen:  # only a session no page can hold whole is cut
                self.assertEqual("turns_truncated" in session, turns[session["session_id"]] == 16)

    def test_status_with_large_subagents_keeps_every_active_one_and_the_newest_turn(self):
        clock = iter(range(1_000_000))
        orch = CrossFamilyOrchestrator(_rooted(clock=lambda: float(next(clock))))
        for _ in range(16):
            orch.store.record_turn(ROOT, "x" * 65_000)
        finished = []
        for _ in range(3000):
            finished.append(_spawn(orch.store).subagent_id)
            orch.store.complete_subagent(finished[-1], result={"output": "y" * 400})
        active = {_spawn(orch.store, prompt="z" * 65_000).subagent_id for _ in range(16)}
        status = orch.session_status({"session_id": ROOT})
        self.assert_fits(status)
        self.assertEqual((status["subagents_truncated"], status["subagent_count"]), (True, 3016))
        self.assertEqual(status["session"]["turns"][-1]["index"], 16)
        shown = {sub["subagent_id"]: sub for sub in status["subagents"]}
        self.assertLessEqual(active, set(shown))
        for sub_id, sub in shown.items():
            if "truncated_fields" in sub:
                self.assertEqual((sub["prompt"], sub["result"]), ("", None))
            else:
                self.assertEqual(sub, orch.store.get_subagent(sub_id).to_dict())
        kept = [sub_id for sub_id in finished if sub_id in shown]
        self.assertEqual(kept, finished[len(finished) - len(kept):])


class StopGenerationTests(_DaemonCase):
    def test_stop_of_an_ended_session_refuses_the_turn_being_launched(self):
        made = self.compose()
        sid = self.start_run(made)
        made.registry.put({**made.registry.get(sid), "state": "ended"})
        self.assertEqual(made.control.call("session.status", {"session_id": sid})["session"]["status"], "ended")
        start, stops = type(made.starter).__call__, []

        def stopped_inside_run_start(starter, params):
            # The run is starting and nothing outside run.start knows its id yet, so this Stop cannot reach it.
            stops.append(made.orch.session_stop({"session_id": sid})["code"])
            return start(starter, params)

        with mock.patch.object(type(made.starter), "__call__", stopped_inside_run_start):
            answer = self.turn(made, sid, 1)
        self.assertEqual(stops, ["ended"])
        self.assertEqual((answer["code"], answer["detail"]), ("conflict", "session_stopped"))
        self.assertEqual(made.registry.get(made.starter.calls[-1]["run_id"])["state"], "stopped")
        self.assertEqual(len(made.orch.store.get_session(sid).turns), 1)
        # That Stop is over: a turn asked for after it resumes the session.
        self.assertEqual(self.turn(made, sid, 2)["code"], "ok")

    def test_stop_refuses_a_turn_still_waiting_behind_another_launch(self):
        orch, launches, aborted = CrossFamilyOrchestrator(_rooted()), [], []
        orch.store.mark_session_status(ROOT, "ended")
        launching, release, waiting = threading.Event(), threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def launch(_payload):
            launches.append(1)
            launching.set()
            release.wait(WAIT_S)
            return {"code": "ok", "run_id": f"run-{len(launches)}", "abort": lambda: aborted.append(1)}

        orch.set_turn_starter(launch)
        answers = {}

        def ask(name):
            answers[name] = orch.session_turn({"session_id": ROOT, "prompt": name})

        first = self.run_thread(lambda: ask("first"))
        self.assertTrue(launching.wait(WAIT_S))
        turn_lock = orch._turn_lock

        def watched(sid):
            lock = turn_lock(sid)
            waiting.set()
            return lock

        with mock.patch.object(orch, "_turn_lock", watched):
            second = self.run_thread(lambda: ask("second"))
            self.assertTrue(waiting.wait(WAIT_S))
        orch.session_stop({"session_id": ROOT})
        release.set()
        first.join(WAIT_S)
        second.join(WAIT_S)
        refused = {"code": "conflict", "detail": "session_stopped"}
        self.assertEqual(answers, {"first": refused, "second": refused})
        self.assertEqual((len(launches), len(aborted)), (1, 1))

    def test_only_a_root_stop_moves_the_generation_and_direct_callers_may_ignore_it(self):
        store = _rooted()
        child = _spawn(store)
        seen = store.stop_generation(ROOT)
        store.mark_thread_stopping(child.child_thread_id)
        store.record_turn(ROOT, "p", expected_stop_gen=seen)
        store.mark_session_status(ROOT, "ended")
        store.mark_thread_stopping(TID)
        for call in (store.preview_turn, store.record_turn):
            self.assert_refused("conflict", "session_stopped", call, ROOT, "p", expected_stop_gen=seen)
        store.record_turn(ROOT, "p")


class InboxBudgetTests(_Case):
    def _drain(self, body, count):
        orch = CrossFamilyOrchestrator(_rooted())
        child = _spawn(orch.store)
        bodies = [f"{number:02d}{body}" for number in range(count)]
        for text in bodies:
            orch.store.send_message(thread_id=TID, from_agent_id=child.subagent_id, to_agent_id=ROOT, body=text)
        received, sizes = [], []
        while True:
            answer = orch.recv_thread_messages({"thread_id": TID, "agent_id": ROOT})
            self.assert_fits(answer)
            if not answer["messages"]:
                break
            sizes.append(len(answer["messages"]))
            received.extend(message["body"] for message in answer["messages"])
        self.assertEqual(received, bodies)
        return sizes

    def test_twenty_65kb_messages_arrive_in_order_with_none_lost(self):
        self.assertEqual(self._drain("x" * 64_998, 20), [12, 8])

    def test_the_budget_counts_escaped_json_not_text(self):
        self.assertEqual(self._drain("\x01" * (64 * KIB - 2), 3), [1, 1, 1])

    def test_small_messages_are_still_bounded_by_limit_alone(self):
        self.assertEqual(self._drain("x", 70), [64, 6])


class _Observed:
    """The observer surface of DaemonControl and its starter."""

    def __init__(self):
        self.run_observers, self.result_observers = [], []
        self.starter = SimpleNamespace(
            add_result_observer=self.result_observers.append,
            remove_result_observer=lambda observer: self._drop(self.result_observers, observer))
        self.on_remove = lambda: None

    def add_run_observer(self, observer):
        self.run_observers.append(observer)

    def remove_run_observer(self, observer):
        self.on_remove()
        self._drop(self.run_observers, observer)

    @staticmethod
    def _drop(observers, observer):
        if observer in observers:
            observers.remove(observer)


class BridgeLifecycleTests(_Case):
    def assert_unwired(self, orch, *controls):
        for control in controls:
            self.assertEqual((control.run_observers, control.result_observers), ([], []))
        self.assertEqual(
            [orch._starter, orch._turn_starter, orch._stopper, orch._session_stopper, orch._refresh_hook], [None] * 5)

    def _held_registry(self):
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def listed():
            entered.set()
            release.wait(WAIT_S)
            return []
        return SimpleNamespace(list=listed, get=lambda _run_id: None), entered, release

    def test_detach_during_attach_leaves_nothing_wired(self):
        orch, control = CrossFamilyOrchestrator(), _Observed()
        registry, entered, release = self._held_registry()
        bridge = DaemonSessionsBridge(orch, control=control, control_registry=registry)
        attaching = self.run_thread(bridge.attach)
        self.assertTrue(entered.wait(WAIT_S))
        detaching = self.run_thread(bridge.detach)
        detaching.join(0.2)  # an unserialized detach finishes here, ahead of the attach it should undo
        release.set()
        attaching.join(WAIT_S)
        detaching.join(WAIT_S)
        self.assert_unwired(orch, control)

    def test_detach_from_inside_hydration_leaves_nothing_wired(self):
        orch, control = CrossFamilyOrchestrator(), _Observed()
        registry = SimpleNamespace(get=lambda _run_id: None)
        bridge = DaemonSessionsBridge(orch, control=control, control_registry=registry)
        registry.list = lambda: bridge.detach() or []
        bridge.attach()
        self.assert_unwired(orch, control)

    def test_service_stop_reaches_a_bridge_its_start_has_not_attached_yet(self):
        service, old, new = session_hooks.SessionsService(), _Observed(), _Observed()
        service.start(SimpleNamespace(control=old))
        removing, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        old.on_remove = lambda: (removing.set(), release.wait(WAIT_S))
        starting = self.run_thread(lambda: service.start(SimpleNamespace(control=new)))
        self.assertTrue(removing.wait(WAIT_S))
        stopping = self.run_thread(service.stop)
        stopping.join(0.2)
        release.set()
        starting.join(WAIT_S)
        stopping.join(WAIT_S)
        self.assertFalse(service.ready)
        self.assert_unwired(service.orchestrator, old, new)


class RetentionTests(_DaemonCase):
    def _finish(self, store, number, status="ended"):
        sid, tid = f"ses-{number:05d}", f"thr-{number:05d}"
        store.create_session(engine="codex", session_id=sid, thread_id=tid)
        store.record_turn(sid, "p", run_id=f"run-{number:05d}")
        sub = _spawn(store, sid, tid)
        store.update_subagent_launch(sub.subagent_id, child_run_id=f"old-{number:05d}")
        store.update_subagent_launch(sub.subagent_id, child_run_id=f"child-{number:05d}")
        store.send_message(thread_id=tid, from_agent_id=sub.subagent_id, to_agent_id=sid, body="hi")
        store.mark_subagent_stopping(sub.subagent_id)
        store.complete_subagent(sub.subagent_id, status="stopped")
        store.mark_thread_stopping(tid)
        store.mark_session_status(sid, status)
        return sub

    @staticmethod
    def _tables(store):
        return {name: table for name, table in vars(store).items()
                if isinstance(table, (dict, set)) and name != "_evicted_cursors"}

    def test_three_thousand_sessions_leave_what_the_cap_alone_would(self):
        store = SessionStore()
        for number in range(3000):
            self._finish(store, number, ("ended", "stopped")[number % 2])
            if number == budgets.MAX_TERMINAL_SESSIONS - 1:
                at_cap = {name: len(table) for name, table in self._tables(store).items()}
        self.assertEqual(at_cap["_sessions"], 1024)
        self.assertEqual(at_cap["_subagents"], 1024)
        self.assertEqual({name: len(table) for name, table in self._tables(store).items()}, at_cap)
        self.assertEqual([rec.session_id for rec in store.list_sessions()[0]],
                         [f"ses-{number:05d}" for number in range(3000 - 1024, 3000)])

    def test_no_table_names_an_evicted_session_and_its_ids_are_free_again(self):
        store = SessionStore(max_terminal_sessions=1)
        gone = self._finish(store, 1)
        self._finish(store, 2)
        text = repr(self._tables(store))
        for token in ("00001", gone.subagent_id, gone.child_thread_id):
            self.assertNotIn(token, text)
        self._finish(store, 1)

    def test_active_sessions_and_those_with_running_subagents_stay(self):
        store = _rooted(max_terminal_sessions=2)
        store.create_session(engine="codex", session_id="busy", thread_id="thr-busy")
        child = _spawn(store, "busy", "thr-busy")
        store.mark_session_status("busy", "ended")
        for number in range(6):
            self._finish(store, number)
        self.assertEqual([rec.session_id for rec in store.list_sessions()[0]], ["busy", "ses-00005", ROOT])
        store.complete_subagent(child.subagent_id, result="kept")
        self.assertEqual(store.await_subagent(child.subagent_id, 0)[0].result, "kept")
        self._finish(store, 6)
        self._finish(store, 7)
        self.assertEqual([rec.session_id for rec in store.list_sessions()[0]], ["ses-00006", "ses-00007", ROOT])

    def test_an_ended_session_being_resumed_is_not_the_next_to_go(self):
        store = SessionStore(max_terminal_sessions=2)
        self._finish(store, 1)
        self._finish(store, 2)
        store.preview_turn("ses-00001", "p")
        self._finish(store, 3)
        store.record_turn("ses-00001", "p")
        self._finish(store, 4)
        self._finish(store, 5)
        self.assertEqual(store.get_session("ses-00001").status, "active")
        self.assertIsNone(store.get_session("ses-00002"))

    def test_a_page_cursor_outlives_its_session(self):
        store = SessionStore(max_terminal_sessions=2)
        self._finish(store, 1)
        self._finish(store, 2)
        _, after = store.list_sessions(limit=1)
        self._finish(store, 3)
        self.assertIsNone(store.get_session(after))
        self.assertEqual([rec.session_id for rec in store.list_sessions(after=after)[0]], ["ses-00002", "ses-00003"])
        self.assert_refused("request_invalid", "after_unknown", store.list_sessions, after="never")

    def test_waiters_on_an_evicted_session_are_answered(self):
        store = SessionStore(max_terminal_sessions=1)
        self._finish(store, 1)
        store.recv_messages(thread_id="thr-00001", agent_id="ses-00001")
        with mock.patch.object(store._cond, "wait", side_effect=lambda timeout: self._finish(store, 2)):
            self.assert_refused("thread_unknown", "thr-00001", store.recv_messages,
                                thread_id="thr-00001", agent_id="ses-00001", timeout_s=WAIT_S)

    def test_daemon_registry_does_not_bring_evicted_sessions_back(self):
        # The registry lists by run id; run ids here run against the order the runs were started in.
        runs = [{"run_id": f"run-{9 - number}", "tenant": "t1", "engine": "codex", "state": "ended",
                 "started_at": 100.0 + number, "cgroup": "", "stop": None, "start_key": None} for number in range(10)]
        registry = InMemoryRunRegistry()
        for run in runs:
            registry.put(run)
        orch = CrossFamilyOrchestrator(SessionStore(max_terminal_sessions=3))
        bridge = DaemonSessionsBridge(orch, control_registry=registry)
        bridge.attach()
        self.addCleanup(bridge.detach)
        for _ in range(3):
            listed = orch.session_list()
            self.assertEqual([session["session_id"] for session in listed["sessions"]], ["run-0", "run-1", "run-2"])

    def test_turn_locks_do_not_outlive_their_turns(self):
        orch = CrossFamilyOrchestrator()
        for number in range(50):
            orch.session_start({"engine": "codex", "session_id": f"s{number}"})
            self.assertEqual(orch.session_turn({"session_id": f"s{number}", "prompt": "p"})["code"], "ok")
        self.assertEqual(len(orch._turn_locks), 0)


class _NoScan(dict):
    """A table that can be looked up in but not walked."""

    def _refuse(self, *_args):
        raise AssertionError("walked every subagent")

    __iter__ = values = items = keys = _refuse


class ActiveSubagentTests(_Case):
    def test_spawn_checks_never_walk_finished_subagents(self):
        store = _rooted()
        for _ in range(5000):
            store.complete_subagent(_spawn(store).subagent_id)
        active = {_spawn(store).subagent_id for _ in range(15)}
        store._subagents = _NoScan(store._subagents)
        request = dict(parent_run_id=ROOT, parent_thread_id=TID, target_engine="grok", role="r", prompt="p")
        self.assertEqual(store.preview_subagent_spawn(**request)["depth"], 1)
        active.add(store.register_subagent(**request).subagent_id)
        self.assert_refused("delegation_limit", "max_thread_subagents_exceeded", store.preview_subagent_spawn, **request)
        self.assertEqual({sub.subagent_id for sub in store.descendant_subagents(TID, active_only=True)}, active)

    def test_the_active_set_agrees_with_the_records_after_any_sequence(self):
        rng, store = random.Random(238), _rooted()
        ids = []
        for _ in range(3000):
            step = rng.randrange(4)
            if step == 0 or not ids:
                try:
                    ids.append(_spawn(store).subagent_id)
                except SessionError as err:
                    self.assertEqual(err.detail, "max_thread_subagents_exceeded")
            elif step == 1:
                store.mark_subagent_stopping(rng.choice(ids), allow_from_stopped=rng.random() < 0.5)
            else:
                store.complete_subagent(rng.choice(ids), status=rng.choice(("completed", "failed", "stopped")))
            expected = {sub.subagent_id for sub in store._subagents.values()
                        if sub.status not in store_module.TERMINAL_SUBAGENT_STATUSES}
            self.assertEqual(store._active_subagents_by_root[TID], expected)


class ConcurrencyTests(_Case):
    def test_mixed_traffic_under_eviction_keeps_the_tables_consistent(self):
        store = SessionStore(max_terminal_sessions=4)
        orch, start = CrossFamilyOrchestrator(store), threading.Barrier(8)
        allowed = {"session_unknown", "thread_unknown", "thread_not_found", "subagent_unknown", "conflict"}

        def one(worker, number):
            sid, tid = f"s-{worker}-{number}", f"t-{worker}-{number}"
            store.create_session(engine="codex", session_id=sid, thread_id=tid)
            sub = _spawn(store, sid, tid)
            store.update_subagent_launch(sub.subagent_id, child_run_id=f"r-{worker}-{number}")
            store.send_message(thread_id=tid, from_agent_id=sub.subagent_id, to_agent_id=sid, body="hi")
            store.record_turn(sid, "p", run_id=f"q-{worker}-{number}")
            store.complete_subagent(sub.subagent_id)
            store.mark_session_status(sid, "ended")

        def work(worker):
            start.wait(WAIT_S)
            for number in range(60):
                try:
                    one(worker, number)
                except SessionError as err:  # the neighbour's Stop below came first
                    self.assertIn(err.code, allowed)
                other = f"s-{(worker + 1) % 8}-{number}"
                for answer in (orch.session_turn({"session_id": other, "prompt": "p"}), orch.session_stop({"session_id": other})):
                    self.assertIn(answer["code"], allowed | {"ok", "ended", "stopped"})
                json.dumps(orch.session_list())

        for thread in [self.run_thread(lambda worker=worker: work(worker)) for worker in range(8)]:
            thread.join(WAIT_S * 2)
        live = set(store._sessions)
        roots = {rec.thread_id for rec in store._sessions.values()}
        self.assertEqual(set(store._thread_to_session.values()), live)
        self.assertEqual(set(store._thread_agents), roots)
        self.assertEqual({sub.root_thread_id for sub in store._subagents.values()} - roots, set())
        self.assertEqual(set(store._thread_root.values()), roots)
        self.assertEqual(set(store._run_to_subagent.values()) - set(store._subagents), set())
        self.assertEqual(set(store._root_runs.values()) - roots, set())
        terminal = {sid for sid, rec in store._sessions.items() if rec.status in store_module.TERMINAL_SESSION_STATUSES}
        self.assertEqual(set(store._terminal_sessions), terminal)
        self.assertLessEqual(len(terminal), 4)


if __name__ == "__main__":
    unittest.main()
