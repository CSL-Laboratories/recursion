"""Session store hardening regressions, and the store and router contracts that go with them.

Every ``*RegressionTests`` test fails on the store as it was before the hardening. The
``*ContractTests`` tests hold before and after it: they pin the behaviour a fix must not
change, and the router invariants the same audit checked and found already true.
"""

from __future__ import annotations

import copy
import json
import random
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from recursion_core.routing import config as routing_config
from recursion_core.routing import router
from recursion_core.routing.tests import fixtures
from recursion_core.sessions import CrossFamilyOrchestrator, SessionError, SessionStore

ROOT, TID = "ses-root", "thr-root"


def _store_with_child():
    store = SessionStore()
    store.create_session(engine="codex", session_id=ROOT, thread_id=TID)
    return store, _spawn(store)


def _spawn(store, parent=ROOT, thread=TID):
    return store.register_subagent(
        parent_run_id=parent, parent_thread_id=thread, target_engine="grok", role="worker", prompt="work")


class _StoreCase(unittest.TestCase):
    def assert_refused(self, code, detail, call, *args, **kwargs):
        with self.assertRaises(SessionError) as caught:
            call(*args, **kwargs)
        self.assertEqual((caught.exception.code, caught.exception.detail), (code, detail))


class PagingRegressionTests(_StoreCase):
    def test_cursor_survives_its_session_leaving_the_status_filter(self):
        orch = CrossFamilyOrchestrator()
        for sid in ("a", "b", "c"):
            orch.session_start({"engine": "codex", "session_id": sid})
        first = orch.session_list({"status": "active", "limit": 1})
        self.assertEqual(([s["session_id"] for s in first["sessions"]], first["next_after"]), (["a"], "a"))
        orch.store.mark_session_status("a", "ended")
        rest = orch.session_list({"status": "active", "after": first["next_after"]})
        self.assertEqual(rest["code"], "ok")
        self.assertEqual([s["session_id"] for s in rest["sessions"]], ["b", "c"])


class PagingContractTests(_StoreCase):
    def test_unknown_cursor_is_still_refused(self):
        store = SessionStore()
        store.create_session(engine="codex", session_id="b")
        for after in ("a", "c"):
            for status in (None, "active"):
                self.assert_refused("request_invalid", "after_unknown", store.list_sessions, after=after, status=status)

    def test_pages_cover_every_session_once(self):
        store = SessionStore()
        for number in range(7):
            store.create_session(engine="codex", session_id=f"s{number}")
        seen, after = [], None
        while True:
            page, after = store.list_sessions(limit=3, after=after)
            seen.extend(rec.session_id for rec in page)
            if after is None:
                break
        self.assertEqual(seen, [f"s{number}" for number in range(7)])


class IdentityRegressionTests(_StoreCase):
    def test_session_cannot_take_the_run_id_of_a_live_subagent(self):
        store, child = _store_with_child()
        store.update_subagent_launch(child.subagent_id, child_run_id="run-1")
        self.assert_refused("conflict", "session_exists", store.create_session,
                            engine="codex", session_id="run-1", thread_id="thr-2")
        self.assertIsNone(store.get_session("run-1"))
        self.assert_refused("thread_unknown", "thr-2", store.list_thread_agents, "thr-2")
        self.assertEqual(_spawn(store, "run-1", child.child_thread_id).parent_run_id, child.subagent_id)

    def test_empty_or_malformed_child_run_id_never_replaces_the_recorded_one(self):
        store, child = _store_with_child()
        store.update_subagent_launch(child.subagent_id, child_run_id="run-1")
        for bad in ("", "\ud800", 7):
            with self.subTest(bad=ascii(bad)):
                self.assert_refused("request_invalid", "child_run_id", store.update_subagent_launch,
                                    child.subagent_id, child_run_id=bad)
                self.assertEqual(store.get_subagent(child.subagent_id).child_run_id, "run-1")

    def test_parent_session_id_is_validated_text(self):
        # json.loads turns an escaped lone surrogate into a str that no UTF-8 encoder accepts.
        surrogate = json.loads('"\\ud800"')
        for bad in (surrogate, {"nested": []}, 7, ""):
            with self.subTest(bad=ascii(bad)):
                orch = CrossFamilyOrchestrator()
                answer = orch.session_start({"engine": "codex", "parent_session_id": bad})
                self.assertEqual(answer, {"code": "request_invalid", "detail": "parent_session_id"})
                listed = orch.session_list()
                self.assertEqual(listed["sessions"], [])
                json.dumps(listed, ensure_ascii=False).encode("utf-8")


class IdentityContractTests(_StoreCase):
    def test_non_ascii_text_round_trips_as_utf8(self):
        orch = CrossFamilyOrchestrator()
        name = "s\u00e9ance-\u4f1a\u8bdd-\U0001f680"
        orch.session_start({"engine": "codex", "session_id": name, "parent_session_id": name + "-parent", "prompt": name})
        wire = json.dumps(orch.session_status({"session_id": name}), ensure_ascii=False).encode("utf-8")
        session = json.loads(wire.decode("utf-8"))["session"]
        self.assertEqual((session["session_id"], session["parent_session_id"], session["turns"][0]["prompt"]),
                         (name, name + "-parent", name))

    def test_launch_update_without_a_run_id_keeps_the_recorded_one(self):
        store, child = _store_with_child()
        store.update_subagent_launch(child.subagent_id, child_run_id="run-1")
        updated = store.update_subagent_launch(child.subagent_id, handoff_ms=1.5)
        self.assertEqual((updated.child_run_id, updated.handoff_ms), ("run-1", 1.5))


class TurnAtomicityRegressionTests(_StoreCase):
    def test_uncopyable_metadata_leaves_no_run_registered(self):
        store = SessionStore()
        for sid in ("a", "b"):
            store.create_session(engine="codex", session_id=sid)
        before = store.get_session("a")
        with self.assertRaises(TypeError):
            store.record_turn("a", "p", run_id="run-1", metadata={"handle": threading.Lock()})
        self.assertIs(store.get_session("a"), before)
        updated, _ = store.record_turn("b", "p", run_id="run-1")  # the id was never taken
        self.assertEqual(len(updated.turns), 1)


class TurnAtomicityContractTests(_StoreCase):
    def test_metadata_is_detached_from_the_caller(self):
        store = SessionStore()
        store.create_session(engine="codex", session_id="a")
        metadata = {"tags": ["one"]}
        _, turn = store.record_turn("a", "p", metadata=metadata)
        metadata["tags"].append("two")
        turn["metadata"]["tags"].append("three")
        self.assertEqual(store.get_session("a").turns[0]["metadata"], {"tags": ["one"]})


class StopRegressionTests(_StoreCase):
    def test_turn_does_not_lift_a_stop_in_progress(self):
        store, _child = _store_with_child()
        store.mark_thread_stopping(TID)
        self.assert_refused("conflict", "session_not_active", store.preview_turn, ROOT, "p")
        self.assert_refused("conflict", "session_not_active", store.record_turn, ROOT, "p", run_id="run-1")
        self.assertTrue(store.is_thread_stopped(TID))
        self.assert_refused("conflict", "thread_stopped", _spawn, store)

    def test_concurrent_turns_cannot_reopen_a_stopped_thread(self):
        workers = 4
        for _round in range(20):
            store, _child = _store_with_child()
            running, stopped = threading.Barrier(workers + 1), threading.Event()

            def turns():
                running.wait(timeout=10)
                while True:
                    last = stopped.is_set()  # one more attempt is always made after the stop
                    try:
                        store.record_turn(ROOT, "p")
                    except SessionError as err:
                        if last or err.detail != "max_turns_exceeded":
                            return err.detail
                        # The turns filled the session before the stop landed; the attempt after it still counts.
                        stopped.wait(timeout=10)
                        continue
                    if last:
                        return "accepted"

            with ThreadPoolExecutor(workers) as pool:
                results = [pool.submit(turns) for _ in range(workers)]
                running.wait(timeout=10)
                store.mark_thread_stopping(TID)
                stopped.set()
                answers = [result.result(timeout=30) for result in results]
            self.assertEqual(answers, ["session_not_active"] * workers)
            self.assertTrue(store.is_thread_stopped(TID))

    def test_orchestrated_stop_during_launch_rejects_and_aborts_the_turn(self):
        aborted = []
        orch = CrossFamilyOrchestrator()
        ses = orch.session_start({"engine": "codex"})["session"]

        def launch(_payload):
            # The first step of stop_thread lands between the preview and the commit.
            orch.store.mark_thread_stopping(ses["thread_id"])
            return {"code": "ok", "run_id": "run-1", "abort": lambda: aborted.append("run-1")}

        orch.set_turn_starter(launch)
        answer = orch.session_turn({"session_id": ses["session_id"], "prompt": "p"})
        self.assertEqual(answer, {"code": "conflict", "detail": "session_not_active"})
        self.assertEqual(aborted, ["run-1"])
        self.assertTrue(orch.store.is_thread_stopped(ses["thread_id"]))


class StopContractTests(_StoreCase):
    def test_ended_session_still_resumes_with_a_turn(self):
        store, _child = _store_with_child()
        store.mark_session_status(ROOT, "ended")
        self.assertTrue(store.is_thread_stopped(TID))
        updated, _ = store.record_turn(ROOT, "again")
        self.assertEqual(updated.status, "active")
        self.assertFalse(store.is_thread_stopped(TID))

    def test_stopping_a_child_thread_leaves_the_root_open_for_turns(self):
        store, child = _store_with_child()
        store.mark_thread_stopping(child.child_thread_id)
        store.record_turn(ROOT, "p")
        self.assertTrue(store.is_thread_stopped(child.child_thread_id))
        self.assertFalse(store.is_thread_stopped(TID))


class LineageRegressionTests(_StoreCase):
    def test_root_thread_lineage_names_its_root_run(self):
        store = SessionStore()
        store.register_root_thread(root_run_id="run-root", thread_id=TID)
        self.assertEqual(store.ancestor_lineage(thread_id=TID), (None, [TID, "run-root"]))

    def test_refresh_by_root_thread_reaches_the_root_run(self):
        orch = CrossFamilyOrchestrator()
        orch.register_root_thread(root_run_id="run-root", thread_id=TID)
        refreshed = []
        orch.set_refresh_hook(refreshed.append)
        self.assertEqual(orch.list_thread_agents({"thread_id": TID})["code"], "ok")
        self.assertIn("run-root", refreshed)


class LineageContractTests(_StoreCase):
    def test_child_lineage_is_ordered_and_has_no_siblings(self):
        store, child = _store_with_child()
        sibling = _spawn(store)
        store.update_subagent_launch(child.subagent_id, child_run_id="run-1")
        store.update_subagent_launch(sibling.subagent_id, child_run_id="run-2")
        self.assertEqual(store.ancestor_lineage(child.subagent_id), (ROOT, ["run-1", ROOT, TID]))


class LongWaitRegressionTests(_StoreCase):
    TIMEOUTS = (float("inf"), threading.TIMEOUT_MAX * 4)

    def _later(self, call):
        timer = threading.Timer(0.05, call)
        timer.start()
        self.addCleanup(timer.join)

    def test_await_accepts_a_timeout_past_the_platform_limit(self):
        for timeout in self.TIMEOUTS:
            with self.subTest(timeout=timeout):
                store, child = _store_with_child()
                self._later(lambda: store.complete_subagent(child.subagent_id, result="done"))
                rec, timed_out = store.await_subagent(child.subagent_id, timeout)
                self.assertEqual((rec.status, rec.result, timed_out), ("completed", "done", False))

    def test_recv_accepts_a_timeout_past_the_platform_limit(self):
        for timeout in self.TIMEOUTS:
            with self.subTest(timeout=timeout):
                store, child = _store_with_child()
                self._later(lambda: store.send_message(
                    thread_id=TID, from_agent_id=child.subagent_id, to_agent_id=ROOT, body="hi"))
                _, _, messages = store.recv_messages(thread_id=TID, agent_id=ROOT, timeout_s=timeout)
                self.assertEqual([msg.body for msg in messages], ["hi"])


class LongWaitContractTests(_StoreCase):
    def test_short_and_nan_timeouts_still_time_out(self):
        store, child = _store_with_child()
        for timeout in (0.0, -1.0, 0.01, float("nan")):
            with self.subTest(timeout=timeout):
                rec, timed_out = store.await_subagent(child.subagent_id, timeout)
                self.assertEqual((rec.status, timed_out), ("running", True))
                self.assertEqual(store.recv_messages(thread_id=TID, agent_id=ROOT, timeout_s=timeout)[2], [])


class RouterContractTests(unittest.TestCase):
    """The audit found no router defect; these pin what it checked."""

    ODD = (None, True, 0, 1.5, "", "x", "\ud800", "codex", "signed_out", [], {}, ["cheap"], [""], [None], {"engine": "codex"})

    def _odd_or(self, rng, value):
        return rng.choice(self.ODD) if rng.random() < 0.1 else value

    def _detection(self, rng):
        rows = {}
        for engine in routing_config.ENGINES:
            up = rng.random() < 0.6
            row = {"routable": self._odd_or(rng, up), "reason": self._odd_or(rng, None if up else "signed_out")}
            if rng.random() < 0.85:
                rows[engine] = self._odd_or(rng, row) if rng.random() < 0.3 else row
        return self._odd_or(rng, {"engines": rows})

    def _task(self, rng):
        task = {"task_kind": self._odd_or(rng, rng.choice(("review", "search", "chat"))),
                "tags": self._odd_or(rng, rng.choice(([], ["cheap"], ["cheap", "fast"])))}
        if rng.random() < 0.4:
            hand = {"engine": rng.choice(routing_config.ENGINES), "model": self._odd_or(rng, "m")}
            task["hand_pick"] = self._odd_or(rng, hand)
        return self._odd_or(rng, task)

    def test_json_shaped_inputs_route_only_to_a_routable_bound_engine(self):
        rng = random.Random(238)
        no_hermes = copy.deepcopy(fixtures.CONFIG)
        no_hermes["logins"] = [login for login in no_hermes["logins"] if login["engines"] != ["hermes"]]
        refuse = dict(copy.deepcopy(fixtures.CONFIG), undetected_rule="refuse")
        configs = [fixtures.config(), fixtures.config(refuse), fixtures.config(no_hermes)]
        routed = refused = 0
        for _ in range(6000):
            cfg, detection, task = rng.choice(configs), self._detection(rng), self._task(rng)
            before = copy.deepcopy((detection, task))
            answer = router.decide(cfg, detection, task)
            self.assertEqual((detection, task), before)
            json.dumps(answer, ensure_ascii=False).encode("utf-8")
            if not answer["ok"]:
                refused += 1
                self.assertTrue(answer["code"] and answer["reason"])
                self.assertIsNone(router.route_decision(answer))
                continue
            routed += 1
            engine, hand = answer["engine"], task.get("hand_pick")
            self.assertIs(detection["engines"][engine]["routable"], True)
            self.assertEqual(answer["login"], cfg.engine_login[engine])
            self.assertEqual(answer["connection"]["id"], cfg.logins[answer["login"]].connection_id)
            self.assertEqual(answer["reason"] == "hand_pick", hand is not None)
            if hand is not None:
                self.assertEqual(engine, hand["engine"])
        self.assertGreater(routed, 500)
        self.assertGreater(refused, 500)

    def test_concurrent_decisions_on_one_config_agree(self):
        cfg = fixtures.config()
        tasks = [{"task_kind": "review"}, {"tags": ["cheap"]}, {"task_kind": "chat"}, {"hand_pick": {"engine": "codex"}}]
        expected = [router.decide(cfg, fixtures.SENTRY, task) for task in tasks]
        with ThreadPoolExecutor(8) as pool:
            futures = [pool.submit(router.decide, cfg, fixtures.SENTRY, tasks[i % 4]) for i in range(400)]
            answers = [future.result(timeout=30) for future in futures]
        self.assertEqual(answers, [expected[i % 4] for i in range(400)])


if __name__ == "__main__":
    unittest.main()
