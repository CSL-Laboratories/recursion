"""A queued message whose turn start is unconfirmed is quarantined: neither delivered nor ever sent again.

The sessions here are a real CrossFamilyOrchestrator's, whose turn starter says what the daemon's would say.
"""

from __future__ import annotations

import pathlib
import unittest
from unittest import mock

from recursion_core.sessions import steering as steering_module
from recursion_core.sessions.steering import SessionSteeringCoordinator
from recursion_core.sessions.subagents import CrossFamilyOrchestrator
from recursion_core.sessions.tests import test_p2_steerable_sessions_and_observability as p2

ITEM_SCHEMA = "queue.item.v1.json"
WIRE_KEYS = {"item_id", "session_id", "order", "text", "revision", "delivery", "state", "delivery_id", "turn_id",
             "created_at"}
UNCONFIRMED = {"code": "start_unconfirmed", "run_id": "run-unconf-1", "detail": "registry_write_timeout"}


class Starter:
    """A turn starter that gives its answers in order, then confirms every launch."""

    def __init__(self, *answers) -> None:
        self.answers, self.calls = list(answers), []

    def __call__(self, payload):
        self.calls.append(payload)
        answer = self.answers.pop(0) if self.answers else {"code": "ok", "run_id": f"run-ok-{len(self.calls)}"}
        if isinstance(answer, Exception):
            raise answer
        return answer

    @property
    def prompts(self):
        return [call["prompt"] for call in self.calls]


class UnconfirmedStartTests(unittest.TestCase):
    def session(self, *answers, texts=("one",)):
        """(orchestrator, coordinator, session id, starter) of an idle session with texts queued."""
        orch, starter = CrossFamilyOrchestrator(), Starter(*answers)
        sid = orch.session_start({"engine": "codex", "tenant": "t1", "prompt": "first"})["session"]["session_id"]
        orch.set_turn_starter(starter)
        steering = SessionSteeringCoordinator(orch)
        for text in texts:
            self.assertEqual(steering.session_queue({"session_id": sid, "text": text})["code"], "ok")
        orch.store.mark_session_status(sid, "idle")
        return orch, steering, sid, starter

    def check_item(self, item, state) -> None:
        """item is a queue.item.v1 in state, by the local rules and, where it is installed, by jsonschema."""
        self.assertEqual(item.keys(), WIRE_KEYS)
        self.assertEqual(item.keys(), {*steering_module._WIRE_KEYS})
        self.assertEqual(item["state"], state)
        if state == "queued":
            self.assertIsNone(item["delivery_id"])
        else:
            self.assertIs(type(item["delivery_id"]), str)
            self.assertTrue(item["delivery_id"].startswith("dlv-"), item)
        if state == "delivered":
            self.assertIs(type(item["turn_id"]), str)
        else:
            self.assertIsNone(item["turn_id"])
        self.assertTrue(p2._valid(p2._schema(ITEM_SCHEMA), item, ITEM_SCHEMA), item)
        if p2._wire() is not None:
            wire, schemas = p2._wire()
            self.assertEqual(wire.leaf_errors(schemas.validator(ITEM_SCHEMA), item), [])

    def check_never_resent(self, orch, steering, sid, starter, item) -> None:
        """item stays as it is, and neither another delivery nor an edit sends it again."""
        calls = len(starter.calls)
        for _ in range(2):
            orch.store.mark_session_status(sid, "idle")
            self.assertEqual(steering.deliver_next(sid, approve=lambda shown: True),
                             {"code": "ok", "item": None, "held_items": 0})
        named = {"item_id": item["item_id"], "expected_revision": item["revision"]}
        for refused in (steering.queue_cancel(named), steering.queue_update({**named, "text": "again"})):
            self.assertEqual(refused, {"code": "conflict", "detail": "item_not_queued"})
        self.assertEqual(len(starter.calls), calls)
        kept = next(i for i in steering.items(sid) if i["item_id"] == item["item_id"])
        self.assertEqual({key: kept[key] for key in WIRE_KEYS}, item)

    def test_an_unconfirmed_start_is_surfaced_and_its_item_quarantined(self) -> None:
        orch, steering, sid, starter = self.session(UNCONFIRMED)
        answer = steering.deliver_next(sid)
        self.assertEqual({key: answer[key] for key in answer if key != "item"}, UNCONFIRMED)
        self.check_item(answer["item"], "outcome_unknown")
        self.assertEqual(starter.calls[0]["client_key"], answer["item"]["delivery_id"])

        turn = orch.store.get_session(sid).turns[-1]
        self.assertEqual(turn["prompt"], "one")
        self.assertIs(turn["metadata"]["unconfirmed"], True)
        self.assertEqual(turn["metadata"]["run_id"], "run-unconf-1")
        self.assertEqual(turn["metadata"]["queue_item_id"], answer["item"]["item_id"])

        # The launch may be running: the session is busy until somebody says that it is not.
        self.assertEqual(steering.deliver_next(sid), {"code": "busy", "detail": "turn_in_progress"})
        self.check_never_resent(orch, steering, sid, starter, answer["item"])
        self.assertEqual(starter.prompts, ["one"])
        self.assertIs(orch.store.get_session(sid).turns[-1]["metadata"]["unconfirmed"], True)

    def test_the_item_behind_a_quarantined_one_is_still_delivered(self) -> None:
        orch, steering, sid, starter = self.session(UNCONFIRMED, texts=("one", "two"))
        first = steering.deliver_next(sid)
        self.assertEqual((first["code"], first["item"]["text"]), ("start_unconfirmed", "one"))
        orch.store.mark_session_status(sid, "idle")

        second = steering.deliver_next(sid)
        turn = orch.store.get_session(sid).turns[-1]
        self.assertEqual(second, {"code": "ok", "item": second["item"], "run_id": "run-ok-2"})
        self.check_item(second["item"], "delivered")
        self.assertEqual((second["item"]["text"], second["item"]["turn_id"]), ("two", turn["turn_id"]))
        self.assertNotIn("unconfirmed", turn["metadata"])
        self.assertNotEqual(first["item"]["delivery_id"], second["item"]["delivery_id"])
        self.check_never_resent(orch, steering, sid, starter, first["item"])
        self.assertEqual(starter.prompts, ["one", "two"])

    def test_every_way_a_starter_says_unconfirmed(self) -> None:
        for launched, expected in (
            ({"code": "start_unconfirmed", "detail": "no_run"}, {"detail": "no_run"}),
            ({"code": "start_unconfirmed"}, {"detail": "start_unconfirmed"}),
            ({"code": "ok", "unconfirmed": True, "run_id": "run-2"},
             {"detail": "start_unconfirmed", "run_id": "run-2"}),
        ):
            with self.subTest(launched=launched):
                orch, steering, sid, starter = self.session(launched)
                answer = steering.deliver_next(sid)
                self.assertEqual(answer, {"code": "start_unconfirmed", "item": answer["item"], **expected})
                self.check_item(answer["item"], "outcome_unknown")
                self.assertIs(orch.store.get_session(sid).turns[-1]["metadata"]["unconfirmed"], True)
                self.check_never_resent(orch, steering, sid, starter, answer["item"])

    def test_an_ok_answer_whose_turn_is_unconfirmed_is_not_a_delivery(self) -> None:
        orch, steering, sid, starter = self.session(UNCONFIRMED)
        real = orch.session_turn
        with mock.patch.object(orch, "session_turn", lambda params: {**real(params), "code": "ok"}):
            answer = steering.deliver_next(sid)
        self.assertEqual(answer, {**UNCONFIRMED, "item": answer["item"]})
        self.check_item(answer["item"], "outcome_unknown")
        self.check_never_resent(orch, steering, sid, starter, answer["item"])

    def test_a_failed_start_is_quarantined_as_before(self) -> None:
        for launched, detail in (({"code": "start_failed", "detail": "daemon_start:x"}, "daemon_start:x"),
                                 (RuntimeError("private"), "RuntimeError")):
            with self.subTest(detail=detail):
                orch, steering, sid, starter = self.session(launched)
                answer = steering.deliver_next(sid)
                self.assertEqual(answer, {"code": "start_failed", "detail": detail, "item": answer["item"]})
                self.check_item(answer["item"], "outcome_unknown")
                self.assertEqual(len(orch.store.get_session(sid).turns), 1)
                self.check_never_resent(orch, steering, sid, starter, answer["item"])

    def test_a_turn_that_raises_is_quarantined_and_the_error_goes_on(self) -> None:
        orch, steering, sid, starter = self.session()
        with mock.patch.object(orch, "session_turn", side_effect=RuntimeError("boom")):
            with self.assertRaisesRegex(RuntimeError, "boom"):
                steering.deliver_next(sid)
        item = {key: steering.items(sid)[0][key] for key in WIRE_KEYS}
        self.check_item(item, "outcome_unknown")
        self.check_never_resent(orch, steering, sid, starter, item)
        self.assertEqual(starter.calls, [])

    def test_a_refusal_before_the_launch_queues_the_item_again(self) -> None:
        for refusal in ({"code": "busy", "detail": "turn_in_progress"},
                        {"code": "conflict", "detail": "stale_revision"}):
            with self.subTest(code=refusal["code"]):
                orch, steering, sid, starter = self.session()
                with mock.patch.object(orch, "session_turn", return_value=refusal):
                    answer = steering.deliver_next(sid)
                self.assertEqual(answer, {**refusal, "item": answer["item"]})
                self.check_item(answer["item"], "queued")
                self.assertEqual(starter.calls, [])
                sent = steering.deliver_next(sid)
                self.assertEqual((sent["code"], sent["run_id"]), ("ok", "run-ok-1"))
                self.check_item(sent["item"], "delivered")
                self.assertEqual(sent["item"]["item_id"], answer["item"]["item_id"])

    def test_the_module_and_its_first_test_file_keep_to_the_size_limit(self) -> None:
        for path in (steering_module.__file__, p2.__file__):
            lines = pathlib.Path(path).read_text(encoding="utf-8").splitlines()
            self.assertLessEqual(len(lines), 800, path)


if __name__ == "__main__":
    unittest.main()
