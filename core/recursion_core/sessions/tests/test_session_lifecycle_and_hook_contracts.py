"""Contracts for live session transitions, hook boundaries and registry recovery."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import itertools
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call

from recursion_core.control.hooks import OWNER, Hooks
from recursion_core.control.methods import NotAccepted
from recursion_core.daemon.control_adapter import ControlRecordInvalid, DurableRunRegistry
from recursion_core.sessions import (
    MAX_MESSAGE_BYTES,
    CrossFamilyOrchestrator,
    SessionError,
    SessionsService,
    handlers,
    install,
)
from recursion_core.sessions.hooks import DaemonSessionsBridge


START = dict(engine="codex", tenant="team", session_id="root", thread_id="main", prompt="one")
TURN = dict(session_id="root", prompt="two", expected_revision=1)
TARGET = dict(session_id="root")


class SessionCase(unittest.TestCase):
    def setUp(self):
        self.orch = CrossFamilyOrchestrator(clock=lambda: 10.0)
        self.store = self.orch.store
        self.api = handlers(self.orch)
        self.initial = self.api["session.start"](None, dict(START))["session"]

    def current(self):
        return self.store.get_session("root").to_dict()

    def refused(self, method, params, code, detail):
        before = self.orch.session_list()
        with self.assertRaises(NotAccepted) as caught:
            self.api[method](None, params)
        self.assertEqual(caught.exception.answer, {"code": code, "detail": detail})
        self.assertEqual(self.orch.session_list(), before)


class LifecycleTests(SessionCase):
    def test_creation_reserves_both_names_atomically(self):
        first = self.initial
        self.assertEqual((first["status"], first["revision"], first["family"]), ("active", 1, "openai"))
        self.assertEqual((first["created_at"], first["updated_at"]), (10.0, 10.0))
        self.assertEqual([(t["index"], t["prompt"]) for t in first["turns"]], [(1, "one")])
        self.refused("session.start", dict(START, thread_id="spare"), "conflict", "session_exists")
        self.refused("session.start", dict(START, session_id="other"), "conflict", "thread_exists")
        self.assertIsNone(self.store.get_session_by_thread("spare"))
        second = self.orch.session_start(dict(START, session_id="other", thread_id="spare"))
        self.assertEqual(second["session"], self.store.get_session_by_thread("spare").to_dict())
        self.assertEqual(self.store.get_session_by_thread("main").to_dict(), first)

    def test_idle_and_ended_resume_only_on_a_fresh_turn(self):
        for status in ("idle", "ended"):
            with self.subTest(status=status):
                prior = self.current()
                parked = self.store.mark_session_status("root", status)
                self.assertEqual(parked.revision, prior["revision"] + 1)
                self.assertEqual(self.store.is_thread_stopped("main"), status == "ended")
                stale = dict(TURN, expected_revision=prior["revision"])
                self.refused("session.turn", stale, "conflict", "stale_revision")
                self.assertEqual(self.current(), parked.to_dict())
                fresh = dict(TURN, prompt=status, expected_revision=parked.revision)
                reply = self.api["session.turn"](None, fresh)
                record = reply["session"]
                self.assertEqual((record["status"], record["revision"]), ("active", parked.revision + 1))
                self.assertEqual(record["turns"], prior["turns"] + [reply["turn"]])
                self.assertEqual(reply["turn"]["index"], len(record["turns"]))
                self.assertEqual(reply["turn"]["prompt"], status)
                self.assertEqual(record, self.current())
                self.assertFalse(self.store.is_thread_stopped("main"))
                self.assertEqual(self.store.list_thread_agents("main")[1][0]["status"], "active")

    def test_invalid_status_and_missing_targets_preserve_history(self):
        for sid, state, code, detail in (
            ("root", "paused", "request_invalid", "status"),
            ("absent", "active", "session_unknown", "absent"),
        ):
            with self.assertRaises(SessionError) as caught:
                self.store.mark_session_status(sid, state)
            self.assertEqual(caught.exception.answer(), {"code": code, "detail": detail})
        self.refused("session.turn", dict(TURN, session_id="absent"), "session_unknown", "absent")
        self.assertEqual(self.orch.session_stop({"session_id": "absent", "thread_id": "main"}),
                         {"code": "session_unknown", "session_id": "absent"})
        self.assertEqual(self.current(), self.initial)
        self.assertFalse(self.store.is_thread_stopped("main"))

    def test_stop_failure_blocks_turns_until_confirmation_and_afterwards(self):
        stop = Mock(side_effect=[OSError("unavailable"), {"code": "stopped"}])
        launch = Mock()
        self.orch.set_session_stopper(stop)
        self.orch.set_turn_starter(launch)
        for code, status in (("pending", "stopping"), ("stopped", "stopped")):
            answer = self.orch.session_stop(TARGET)
            self.assertEqual((answer["code"], answer["thread_id"]), (code, "main"))
            self.assertEqual(self.current()["status"], status)
            self.assertTrue(self.store.is_thread_stopped("main"))
            self.assertEqual(self.current()["turns"], self.initial["turns"])
            params = dict(TURN, expected_revision=self.current()["revision"])
            self.refused("session.turn", params, "conflict", "session_not_active")
        self.assertEqual([c.args[0].status for c in stop.call_args_list], ["active", "stopping"])
        launch.assert_not_called()
        ended = self.current()
        self.orch.set_session_stopper(None)
        self.assertEqual(self.orch.session_stop({"thread_id": "main"})["code"], "ended")
        self.assertEqual(self.current(), ended)

    def test_short_command_sequences_against_revision_model(self):
        for actions in itertools.product(("turn", "stale", "stop"), repeat=4):
            with self.subTest(actions=actions):
                orch = CrossFamilyOrchestrator()
                orch.session_start(START)
                revision, stopped, prompts = 1, False, ["one"]
                for i, action in enumerate(actions):
                    if action == "stop":
                        answer = orch.session_stop(TARGET)
                        self.assertEqual(answer["code"], "ended" if stopped else "stopped")
                        if not stopped:
                            revision += 2  # stopping, then stopped
                            stopped = True
                    else:
                        expected = revision if action == "turn" else revision + 1
                        answer = orch.session_turn(dict(TURN, expected_revision=expected, prompt=str(i)))
                        if stopped or action == "stale":
                            detail = "session_not_active" if stopped else "stale_revision"
                            self.assertEqual(answer, {"code": "conflict", "detail": detail})
                        else:
                            self.assertEqual(answer["code"], "ok")
                            prompts.append(str(i))
                            revision += 1
                    row = orch.session_status(TARGET)["session"]
                    self.assertEqual(row["status"], "stopped" if stopped else "active")
                    self.assertEqual(row["revision"], revision)
                    self.assertEqual([t["prompt"] for t in row["turns"]], prompts)


class HookTests(SessionCase):
    def test_refused_turn_has_no_receipt_and_can_retry_under_session_tenant(self):
        hooks = Hooks()
        install(hooks, self.orch, include_lifecycle_methods=True)
        hooks.freeze()
        tx = Mock()
        tx.receipt_get.return_value = None
        store = Mock()
        store.transaction.side_effect = lambda: nullcontext(tx)
        hooks.methods.store = store
        launch = Mock(side_effect=[ValueError("private"), {"code": "ok"}])
        self.orch.set_turn_starter(launch)
        params = dict(TURN, command_id="turn-001", tenant="other")

        def send(**changes):
            return hooks.methods.dispatch("session.turn", {**params, **changes}, OWNER, None)

        self.assertEqual(send(session_id="absent"), {"code": "session_unknown", "session_id": "absent"})
        self.assertEqual(send(session_id="\udfff"), {"code": "request_invalid", "detail": "params"})
        store.transaction.assert_not_called()
        launch.assert_not_called()
        self.assertEqual(send(), {"code": "start_failed", "detail": "ValueError"})
        tx.receipt_put.assert_not_called()
        self.assertEqual(self.current(), self.initial)
        answer = send()
        self.assertEqual((answer["code"], answer["session"]["revision"]), ("ok", 2))
        self.assertEqual(launch.call_count, 2)
        self.assertEqual(launch.call_args.args[0]["tenant"], "team")
        key = ("team", "session.turn", "turn-001")
        self.assertEqual(tx.receipt_get.call_args_list, [call(*key), call(*key)])
        tx.receipt_put.assert_called_once()
        self.assertEqual(tx.receipt_put.call_args.args[:3], key)
        self.assertEqual(tx.receipt_put.call_args.args[-1], answer)

    def test_command_refusals_and_read_errors_are_distinct(self):
        launch = Mock()
        self.orch.set_turn_starter(launch)
        for bad in ([], b"{}", {1: "bad"}):
            for verb in ("session.start", "session.turn", "session.stop"):
                self.refused(verb, bad, "request_invalid", "params")
            for verb in ("session.status", "session.list"):
                self.assertEqual(self.api[verb](None, bad), {"code": "request_invalid", "detail": "params"})
        for field, values in (
            ("prompt", (None, "", b"\xff", "\ud800", ["text"])),
            ("session_id", (None, "", 3)),
            ("expected_revision", (True, 0, -1, 1.0, "1")),
            ("metadata", ([], False, "data")),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    self.refused("session.turn", {**TURN, field: value}, "request_invalid", field)
        launch.assert_not_called()
        self.assertEqual(self.current(), self.initial)

    def test_unencodable_identifier_cannot_name_or_stop_a_session(self):
        bad = dict(session_id="\udfff")
        self.refused("session.start", {**START, **bad}, "request_invalid", "session_id")
        self.refused("session.stop", dict(bad, thread_id="main"), "request_invalid", "session_id")
        self.assertEqual(self.api["session.status"](None, bad),
                         {"code": "request_invalid", "detail": "session_id"})
        self.assertFalse(self.store.is_thread_stopped("main"))

    def test_utf8_byte_limits_for_initial_prompt_turn_and_inbox(self):
        for i, char in enumerate(("a", "\u00e9", "\u96ea", "\U0001f680")):
            with self.subTest(char=char):
                n, extra = divmod(MAX_MESSAGE_BYTES, len(char.encode("utf-8")))
                text = char * n + "x" * extra
                self.assertEqual(len(text.encode("utf-8")), MAX_MESSAGE_BYTES)
                too_big = text + "y"
                sid, tid = f"s{i}", f"t{i}"
                start = dict(START, session_id=sid, thread_id=tid, prompt=too_big)
                self.refused("session.start", start, "request_invalid", "prompt_too_large")
                rec = self.api["session.start"](None, dict(start, prompt=text))["session"]
                self.assertEqual(rec["turns"][0]["prompt"], text)
                turn = dict(TURN, session_id=sid, prompt=too_big)
                self.refused("session.turn", turn, "request_invalid", "prompt_too_large")
                reply = self.api["session.turn"](None, dict(turn, prompt=text))
                self.assertEqual(reply["turn"]["prompt"], text)
                address = dict(thread_id=tid, from_agent_id=sid, to_agent_id=sid)
                for body, detail in ((too_big, "message_too_large"), ("\ud800", "body"), (b"\xff", "body")):
                    self.assertEqual(self.orch.send_thread_message(dict(address, body=body)),
                                     {"code": "request_invalid", "detail": detail})
                message = self.orch.send_thread_message(dict(address, body=text))["message"]
                self.assertEqual((message["seq"], message["body"]), (1, text))
                inbox = self.orch.recv_thread_messages(dict(thread_id=tid, agent_id=sid))
                self.assertEqual(inbox["messages"], [message])

    def test_route_policy_refuses_malformed_verdicts_and_exceptions(self):
        params = dict(START, session_id="new", thread_id="other")
        policy = Mock(side_effect=[False, "", ("bad", 1), ValueError("private"), None])
        self.orch.set_route_policy(policy)
        for reason in ["route_policy_invalid"] * 3 + ["route_policy_failed"]:
            self.assertEqual(self.api["session.start"](None, params), {"code": "launch_refused", "detail": reason})
            self.assertIsNone(self.store.get_session("new"))
            self.assertIsNone(self.store.get_session_by_thread("other"))
        self.assertEqual(self.orch.session_start(params)["session"]["tenant"], "team")
        descriptor = dict(kind="session.start", engine="codex", family="openai", tenant="team")
        self.assertEqual(policy.call_args_list, [call(descriptor)] * 5)

    def test_starter_exception_and_bad_replies_never_commit(self):
        def broken(payload):
            payload["prompt"] = "changed"
            raise RuntimeError("private")

        self.orch.set_turn_starter(broken)
        params = dict(TURN)
        self.refused("session.turn", params, "start_failed", "RuntimeError")
        self.assertEqual(params, TURN)
        for bad in (None, [], {}, {"code": "refused", "detail": 3}):
            starter = Mock(return_value=bad)
            self.orch.set_turn_starter(starter)
            self.refused("session.turn", params, "start_failed", "turn_start_failed")
            starter.assert_called_once()
        self.assertEqual(self.current(), self.initial)
        self.orch.set_turn_starter(None)
        self.assertEqual(self.orch.session_turn(params)["session"]["revision"], 2)

    def test_commit_error_and_mutated_replies_leave_one_owned_turn(self):
        commit = Mock(side_effect=OSError("private"))
        abort = Mock()
        start = Mock(return_value=dict(code="ok", run_id="run-2", commit=commit, abort=abort))
        self.orch.set_turn_starter(start)
        metadata = {"labels": ["a"], "run_id": "caller"}
        reply = self.api["session.turn"](None, dict(TURN, metadata=metadata, command_id="cmd"))
        start.assert_called_once_with(dict(session_id="root", thread_id="main", tenant="team",
                                           engine="codex", family="openai", prompt="two", client_key="cmd"))
        commit.assert_called_once_with()
        abort.assert_not_called()
        self.assertEqual(reply["code"], "ok")
        metadata["labels"].append("b")
        reply["turn"]["metadata"]["labels"].clear()
        reply["session"]["turns"][-1]["metadata"].clear()
        self.api["session.status"](None, TARGET)["session"]["turns"][0].clear()
        self.refused("session.turn", TURN, "conflict", "stale_revision")
        start.assert_called_once()
        row = self.current()
        self.assertEqual((row["revision"], len(row["turns"])), (2, 2))
        self.assertEqual(row["turns"][0], self.initial["turns"][0])
        self.assertEqual(row["turns"][1]["metadata"], {"labels": ["a"], "run_id": "run-2"})

    def test_refresh_exception_preserves_reads_and_validation(self):
        refresh = Mock(side_effect=LookupError("private"))
        self.orch.set_refresh_hook(refresh)
        self.assertEqual(self.api["session.list"](None, {})["sessions"], [self.initial])
        self.assertEqual(self.api["session.status"](None, TARGET)["session"], self.initial)
        stale = self.orch.session_turn(dict(TURN, expected_revision=2))
        self.assertEqual(stale, {"code": "conflict", "detail": "stale_revision"})
        self.assertEqual(refresh.call_args_list, [call(None), call("root"), call("root")])
        self.assertEqual(self.current(), self.initial)


class BridgeTests(unittest.TestCase):
    def test_rebinding_and_repeated_teardown_release_both_observers(self):
        service = SessionsService()
        self.addCleanup(service.stop)
        old, new = Mock(), Mock()
        for control in (old, new):
            control.registry = None
            service.start(SimpleNamespace(control=control, store="local"))
            self.assertTrue(service.ready)
            control.add_run_observer.assert_called_once()
            control.starter.add_result_observer.assert_called_once()
            control.remove_run_observer.assert_not_called()
        old.remove_run_observer.assert_called_once_with(old.add_run_observer.call_args.args[0])
        old.starter.remove_result_observer.assert_called_once_with(
            old.starter.add_result_observer.call_args.args[0])
        self.assertIs(service.control, new)
        service.stop()
        service.stop()
        self.assertFalse(service.ready)
        self.assertIsNone(service.store)
        self.assertIsNone(service.control)
        new.remove_run_observer.assert_called_once_with(new.add_run_observer.call_args.args[0])
        new.starter.remove_result_observer.assert_called_once_with(
            new.starter.add_result_observer.call_args.args[0])
        service.dispatch("session.start", START)
        self.assertEqual(service.dispatch("session.turn", TURN)["code"], "ok")
        new.call.assert_not_called()

    def test_bad_event_shapes_do_not_hide_valid_siblings(self):
        orch = CrossFamilyOrchestrator()
        bridge = DaemonSessionsBridge(orch)
        row = dict(engine="codex", run_id="valid", state="running")
        invalid = [None, b"x", [], {}, dict(row, run_id=3), dict(row, engine="unknown")]
        for bad in invalid:
            bridge.on_run_event("run.start", {}, bad)
            bridge.on_run_event("run.start", {}, {"run": bad})
        self.assertEqual(orch.session_list()["sessions"], [])
        bridge.on_run_event("run.list", None, {"runs": invalid + [row] + invalid})
        self.assertEqual([s["session_id"] for s in orch.session_list()["sessions"]], ["valid"])
        bridge.on_run_event("run.stop", {"run_id": "valid"}, {"code": "garbage"})
        self.assertEqual(orch.store.get_session("valid").status, "active")

    def test_event_discards_only_invalid_prompt(self):
        orch = CrossFamilyOrchestrator()
        bridge = DaemonSessionsBridge(orch)
        full = "\U0001f680" * (MAX_MESSAGE_BYTES // 4)
        for i, prompt in enumerate((full, full + "a", b"\xff", "\ud800", [], "")):
            run = dict(engine="codex", run_id=str(i), state="running", tenant="team")
            bridge.on_run_event("run.start", {"prompt": prompt}, {"code": "started", "run": run})
            rec = orch.store.get_session(str(i))
            self.assertEqual((rec.tenant, rec.status, rec.revision), ("team", "active", 1))
            self.assertEqual([turn["prompt"] for turn in rec.turns], [full] if i == 0 else [])

    def test_damaged_control_record_refuses_partial_hydration_then_recovers(self):
        # SessionStore is live. Supply file-backed rows at the daemon's control_all
        # boundary so DurableRunRegistry owns serialization and validation.
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

        def control_all():
            return [(path.name, path.read_bytes()) for path in sorted(folder.iterdir())]

        def control_put(key, text):
            (folder / key).write_text(text, encoding="utf-8")

        rows = SimpleNamespace(control_all=control_all, control_put=control_put)
        writer = DurableRunRegistry(rows)
        for key in ("a", "b"):
            writer.put(dict(run_id=key, engine="codex", state="running", tenant="\u96ea"))
        path = folder / "b"
        valid = path.read_bytes()
        registry = SimpleNamespace(list=Mock(side_effect=lambda: DurableRunRegistry(rows).list()))
        service = SessionsService()
        self.addCleanup(service.stop)
        for data, error in (
            (valid[:-1], json.JSONDecodeError),
            (b"", json.JSONDecodeError),
            (b"\xff", UnicodeDecodeError),
            (b"[]", ControlRecordInvalid),
            (b'{"run_id":"a"}', ControlRecordInvalid),
        ):
            with self.subTest(error=error, size=len(data)):
                path.write_bytes(data)
                with self.assertRaises(error):
                    DurableRunRegistry(rows)
                registry.list.reset_mock()
                service.start(SimpleNamespace(control_registry=registry))
                registry.list.assert_called_once_with()
                self.assertTrue(service.ready)
                self.assertEqual(service.dispatch("session.list"), {"code": "ok", "sessions": []})
                self.assertEqual(registry.list.call_count, 2)
                self.assertEqual(path.read_bytes(), data)
        path.write_bytes(valid)
        sessions = service.dispatch("session.list")["sessions"]
        self.assertEqual([(s["session_id"], s["tenant"], s["status"]) for s in sessions],
                         [("a", "\u96ea", "active"), ("b", "\u96ea", "active")])
        path.write_bytes(valid[:5])
        self.assertEqual(service.dispatch("session.list")["sessions"], sessions)


class ConcurrentTurnTests(SessionCase):
    def test_one_launch_per_revision_under_contention(self):
        workers = 8
        barrier = threading.Barrier(workers, timeout=3)
        launch = Mock(return_value={"code": "ok"})
        self.orch.set_turn_starter(launch)

        def submit(index, revision):
            barrier.wait()
            return self.orch.session_turn(dict(TURN, expected_revision=revision, prompt=str(index)))

        prompts = ["one"]
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for revision in range(1, 9):
                results = list(pool.map(submit, range(workers), itertools.repeat(revision), timeout=4))
                winners = [i for i, result in enumerate(results) if result["code"] == "ok"]
                self.assertEqual(len(winners), 1)
                winner = winners[0]
                for i, result in enumerate(results):
                    if i != winner:
                        self.assertEqual(result, {"code": "conflict", "detail": "stale_revision"})
                prompts.append(str(winner))
                self.assertEqual(launch.call_count, revision)
                self.assertEqual(launch.call_args.args[0]["prompt"], str(winner))
                self.assertEqual(results[winner]["session"], self.current())
                self.assertEqual(self.current()["revision"], revision + 1)
        turns = self.current()["turns"]
        self.assertEqual([t["prompt"] for t in turns], prompts)
        self.assertEqual([t["index"] for t in turns], list(range(1, 10)))
        self.assertEqual(len({t["turn_id"] for t in turns}), 9)

    def test_independent_sessions_can_launch_together(self):
        barrier = threading.Barrier(2, timeout=3)

        def launch(payload):
            barrier.wait()
            return {"code": "ok", "run_id": "run-" + payload["session_id"]}

        self.orch.set_turn_starter(launch)
        self.orch.session_start(dict(START, session_id="other", thread_id="second"))
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = {sid: pool.submit(self.orch.session_turn, dict(TURN, session_id=sid, prompt=sid))
                       for sid in ("root", "other")}
            for sid, future in futures.items():
                reply = future.result(timeout=4)
                self.assertEqual(reply["code"], "ok")
                self.assertEqual(reply["run_id"], "run-" + sid)
                row = self.store.get_session(sid)
                self.assertEqual((row.revision, row.turns[-1]["prompt"]), (2, sid))
                self.assertEqual(row.turns[-1]["metadata"], {"run_id": "run-" + sid})

    def test_stop_between_preview_and_record_aborts_once_even_when_abort_raises(self):
        entered, release = threading.Event(), threading.Event()
        commit, abort = Mock(), Mock(side_effect=RuntimeError("private"))

        def launch(payload):
            entered.set()
            if not release.wait(3):
                raise TimeoutError()
            return dict(code="ok", run_id="unused", commit=commit, abort=abort)

        self.orch.set_turn_starter(launch)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(self.orch.session_turn, TURN)
            try:
                self.assertTrue(entered.wait(3))
                self.assertEqual(self.orch.session_stop(TARGET)["code"], "stopped")
                stopped = self.current()
            finally:
                release.set()
            self.assertEqual(pending.result(timeout=3), {"code": "conflict", "detail": "session_not_active"})
        abort.assert_called_once_with()
        commit.assert_not_called()
        self.assertEqual(self.current(), stopped)
        self.assertEqual(stopped["turns"], self.initial["turns"])
        self.assertEqual(self.orch.register_root_thread(root_run_id="unused", thread_id="fresh")["code"], "ok")
