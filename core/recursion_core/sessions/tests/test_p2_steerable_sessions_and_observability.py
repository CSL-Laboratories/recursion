"""Steering, queueing, interrupting and forking live sessions, and the opt-in numeric observability loop.

The daemon cases run the real compose(), DaemonControl and DaemonSessionsBridge over in-memory fakes, so they
run unchanged on Windows and Linux, on CPython 3.12 and on free-threaded 3.14.
"""

from __future__ import annotations

import gc
import importlib.util
import json
import os
import pathlib
import re
import sys
import tempfile
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache, partial
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control.registry import EMPTY, POPULATED
from recursion_core.control.tests.fakes import FakeKillTree
from recursion_core.events import hooks as events_hooks
from recursion_core.events import observability_loop as obs
from recursion_core.events import plane_a_telemetry as plane_a
from recursion_core.events import split_plane
from recursion_core.fleet.arbitration import ALARM_RATE_CEILING_PER_AGENT_HR
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions.steering import SessionSteeringCoordinator
from recursion_core.sessions.subagents import CrossFamilyOrchestrator
from recursion_core.sessions.tests.test_daemon_lifecycle_wiring import _make_composed_daemon, _shutdown_harness

SIX = ("session.steer", "session.queue", "session.interrupt", "session.fork", "queue.update", "queue.cancel")
SCHEMAS = pathlib.Path(__file__).resolve().parents[4] / "schemas/control/v1"
ALL_FLAGS = {"mid_turn_input": True, "interrupt": True, "fork": True}


def _live(probe=None, prompts=("first",), **options):
    """(orchestrator, coordinator, session id) of a session whose last prompt is a turn in progress."""
    orch = CrossFamilyOrchestrator()
    sid = orch.session_start({"engine": "codex", "tenant": "t1", "prompt": prompts[0]})["session"]["session_id"]
    for prompt in prompts[1:]:
        assert orch.session_turn({"session_id": sid, "prompt": prompt})["code"] == "ok"
    return orch, SessionSteeringCoordinator(orch, capability_probe=probe, **options), sid


def _internal(steering, item):
    """The internal form of a queued item, with its priority, origin and trusted."""
    return next(i for i in steering.items(item["session_id"]) if i["item_id"] == item["item_id"])


@lru_cache(None)
def _wire():
    """(conformance/wire_client.py, its SchemaSet), or None without jsonschema (the free-threaded interpreter)."""
    if importlib.util.find_spec("jsonschema") is None:
        return None
    with mock.patch.object(sys, "path", [str(SCHEMAS.parents[2] / "conformance"), *sys.path]):
        wire = importlib.import_module("wire_client")
    return wire, wire.SchemaSet(SCHEMAS)


@lru_cache(None)
def _schema(name):
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


TYPES = {"object": dict, "array": list, "string": str, "null": type(None), "boolean": bool, "integer": int,
         "number": (int, float)}


def _valid(rule, value, file) -> bool:
    """Whether value is valid under rule, a schema of file. It knows the keywords of the accepted answers alone."""
    ok = lambda part, inner=value: _valid(part, inner, file)  # noqa: E731
    if "$ref" in rule:
        target, _, name = rule["$ref"].partition("#/$defs/")
        found = _schema(target or file)
        if not _valid(found["$defs"][name] if name else found, value, target or file):
            return False
    kinds, known = rule.get("type", [*TYPES]), rule.get("properties", {})
    fields, items, text = (value if isinstance(value, kind) else None for kind in (dict, list, str))
    return (any(isinstance(value, TYPES[kind]) and (kind == "boolean") == isinstance(value, bool)
                for kind in ([kinds] if isinstance(kinds, str) else kinds))
            and value in rule.get("enum", [value]) and value == rule.get("const", value)
            and all(map(ok, rule.get("allOf", ()))) and ("anyOf" not in rule or any(map(ok, rule["anyOf"])))
            and not ("not" in rule and ok(rule["not"]))
            and ("if" not in rule or ok(rule.get("then" if ok(rule["if"]) else "else", {})))
            and (fields is None or fields.keys() >= {*rule.get("required", ())}
                 and (rule.get("additionalProperties", True) or fields.keys() <= known.keys())
                 and all(ok(known[name], fields[name]) for name in fields.keys() & known.keys()))
            and all(ok(rule.get("items", {}), inner) for inner in items or ())
            and (text is None or re.search(rule.get("pattern", ""), text) is not None
                 and rule.get("minLength", 0) <= len(text) <= rule.get("maxLength", len(text)))
            and (type(value) not in (int, float) or value >= rule.get("minimum", value)))


class SteeringCase(unittest.TestCase):
    def daemon(self, probe=None, **options):
        """(hooks, control, registry, kill) of the lifecycle tests' daemon, with the six methods opted in to it."""
        register = partial(session_hooks.install, include_steering_methods=True, capability_probe=probe)
        with mock.patch.object(session_hooks, "register", register):
            tmpdir, hooks, control, registry, kill, _starter, context, store = _make_composed_daemon(**options)
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)
        return hooks, control, registry, kill

    def call(self, hooks, control, method, principal=None, **params):
        """method asked by principal, or by the owner through the control API, under a command id of its own."""
        params = {"command_id": f"cmd-{uuid.uuid4().hex}", **params}
        return hooks.methods.dispatch(method, params, principal, None) if principal else control.call(method, params)

    def check(self, method, *answers, valid=True) -> None:
        """Each of answers is, or is not, what methods.v1 publishes as an accepted answer of method."""
        accepted = _schema("methods.v1.json")["$defs"][f"answer.{method}"]["anyOf"][0]
        for answer in answers:
            self.assertIs(_valid(accepted, answer, "methods.v1.json"), valid, answer)
            if _wire() is not None:  # the two agree
                wire, schemas = _wire()
                errors = wire.leaf_errors(schemas.validator(f"methods.v1.json#/$defs/answer.{method}"), answer)
                self.assertEqual(not errors, valid, (errors, answer))


class AlarmStore(plane_a.NullTelemetry):
    """Keeps pa_alarm_counter as the encrypted store does: a row replaces the last one under its primary key."""

    def __init__(self, before=lambda fields: None, **options) -> None:
        super().__init__(**options)
        self.before, self.rows = before, {}

    def record(self, table="pa_event", **fields) -> None:
        self.before(fields)
        super().record(table, **fields)

    def _insert(self, table, fields, now) -> None:
        self.rows[fields["bucket_start_ms"], fields["alarm_class"]] = fields["alarms"]


class SteerTests(SteeringCase):
    def test_steer_goes_mid_turn_only_with_the_flag_and_an_injector_and_else_queues_next(self) -> None:
        seen: list[dict] = []
        orch, steering, sid = _live(lambda engine: ALL_FLAGS)
        turn_id = orch.store.get_session(sid).turns[-1]["turn_id"]
        no_injector = steering.session_steer({"session_id": sid, "text": "a"})
        self.assertEqual((no_injector["code"], no_injector["item"]["state"]), ("ok", "queued"))
        self.assertEqual(_internal(steering, no_injector["item"])["priority"], 0)

        release = steering.register_injector(sid, seen.append)
        params = {"command_id": "cmd-steer-0001", "session_id": sid, "text": "b", "expected_turn_id": turn_id}
        sent = steering.session_steer(params)
        self.assertEqual(sent["code"], "ok")
        self.assertEqual((sent["item"]["state"], sent["item"]["turn_id"]), ("delivered", turn_id))
        self.assertEqual([(s["text"], s["turn_id"]) for s in seen], [("b", turn_id)])
        # The same command id replays its answer and writes nothing; another payload under it is refused.
        self.assertEqual(steering.session_steer(params), sent)
        self.assertEqual(len(seen), 1)
        self.assertEqual(steering.session_steer({**params, "text": "c"}),
                         {"code": "conflict", "detail": "command_id_reused"})
        self.assertEqual(steering.session_steer({"session_id": sid, "text": "x", "expected_turn_id": "turn-old"}),
                         {"code": "conflict", "detail": "stale_turn"})
        release()
        self.assertEqual(steering.session_steer({"session_id": sid, "text": "d"})["item"]["state"], "queued")
        self.assertEqual(len(seen), 1)

        for probe in (None, lambda engine: {"mid_turn_input": False}, lambda engine: 1 / 0):
            orch, steering, sid = _live(probe)
            steering.register_injector(sid, seen.append)
            self.assertEqual(steering.session_steer({"session_id": sid, "text": "e"})["item"]["state"], "queued")
        self.assertEqual(len(seen), 1)

    def test_a_refused_injection_queues_and_a_broken_one_is_never_sent_again(self) -> None:
        orch, steering, sid = _live(lambda engine: {"mid_turn_input"})
        steering.register_injector(sid, lambda payload: {"code": "busy"})
        refused = steering.session_steer({"session_id": sid, "text": "a"})
        self.assertEqual((refused["code"], refused["item"]["state"]), ("ok", "queued"))
        self.assertEqual(steering.queue_cancel({"item_id": refused["item"]["item_id"],
                                                "expected_revision": refused["item"]["revision"]})["code"], "ok")

        steering.register_injector(sid, lambda payload: 1 / 0)
        broken = steering.session_steer({"session_id": sid, "text": "b"})
        self.assertEqual((broken["code"], broken["item"]["state"]), ("ok", "outcome_unknown"))
        orch.store.mark_session_status(sid, "idle")
        self.assertIsNone(steering.deliver_next(sid)["item"], "it may have been sent, so it is not resent")

    def test_nothing_else_is_delivered_while_a_write_is_under_way(self) -> None:
        orch, steering, sid = _live(lambda engine: ALL_FLAGS)
        steering.session_queue({"session_id": sid, "text": "next"})
        during: list[dict] = []

        def injector(payload):
            orch.store.mark_session_status(sid, "idle")
            during.append(steering.deliver_next(sid))

        steering.register_injector(sid, injector)
        self.assertEqual(steering.session_steer({"session_id": sid, "text": "now"})["item"]["state"], "delivered")
        self.assertEqual(during, [{"code": "busy", "detail": "delivery_in_progress"}])
        self.assertEqual(steering.deliver_next(sid)["item"]["text"], "next")

    def test_the_whole_steer_answer_is_the_published_one_mid_turn_and_as_the_next_turn(self) -> None:
        hooks, control, _registry, _kill = self.daemon(lambda engine: ALL_FLAGS)
        orch, steering = session_hooks.orchestrator_of(hooks), session_hooks.steering_of(hooks)
        sid = orch.session_start({"engine": "claude_code", "tenant": "t1", "prompt": "p"})["session"]["session_id"]
        turn_id = orch.store.get_session(sid).turns[-1]["turn_id"]
        answers = []
        for n, injector in enumerate((None, lambda p: None, lambda p: False, lambda p: 1 / 0)):
            if injector is not None:
                steering.register_injector(sid, injector)
            params = {"command_id": f"cmd-steer-{n:04}", "session_id": sid, "text": "s", "expected_turn_id": turn_id}
            answers += [control.call("session.steer", params), control.call("session.steer", params)]  # and a replay
        self.assertEqual([answer["item"]["state"] for answer in answers[::2]],
                         ["queued", "delivered", "queued", "outcome_unknown"])
        self.assertEqual(answers[::2], answers[1::2])
        self.check("session.steer", *answers)
        self.check("session.steer", {**answers[0], "fallback_used": "next_turn"}, valid=False)

    def test_terminal_sessions_refuse_every_way_in(self) -> None:
        for status in ("stopped", "ended", "stopping"):
            with self.subTest(status=status):
                seen: list[dict] = []
                orch, steering, sid = _live(lambda engine: ALL_FLAGS)
                steering.register_injector(sid, seen.append)
                orch.store.mark_session_status(sid, status)
                refusal = {"code": "conflict", "detail": "session_not_active"}
                self.assertEqual(steering.session_steer({"session_id": sid, "text": "a"}), refusal)
                self.assertEqual(steering.session_queue({"session_id": sid, "text": "a"}), refusal)
                self.assertEqual(steering.session_interrupt({"session_id": sid}), refusal)
                self.assertEqual((seen, steering.items(sid)), ([], []))
                self.assertEqual(orch.store.get_session(sid).status, status)
        self.assertEqual(steering.session_steer({"session_id": "ses-none", "text": "a"})["code"], "session_unknown")


class QueueTests(SteeringCase):
    def test_depth_bounds_revision_cas_and_delivery_order(self) -> None:
        orch, steering, sid = _live(max_queue_depth=3)
        put = lambda text, **more: steering.session_queue({"session_id": sid, "text": text, **more})  # noqa: E731
        low, high = put("low", priority=9)["item"], put("high", priority=1)["item"]
        mid = put("mid")["item"]
        self.assertEqual([low["order"], high["order"], mid["order"]], [1, 2, 3])
        self.assertEqual(put("over"), {"code": "conflict", "detail": "queue_full"})
        self.assertEqual(steering.session_steer({"session_id": sid, "text": "over"})["detail"], "queue_full")
        for bad in (-1, 11, True, "1", 1.0):
            self.assertEqual(put("x", priority=bad), {"code": "request_invalid", "detail": "priority"})
        self.assertEqual(put("x", origin="root"), {"code": "request_invalid", "detail": "origin"})

        edit = {"item_id": low["item_id"], "expected_revision": 1, "text": "low2", "priority": 0}
        edited = steering.queue_update(edit)["item"]
        self.assertEqual((edited["revision"], edited["text"]), (2, "low2"))
        self.assertEqual(_internal(steering, edited)["priority"], 0)
        self.assertEqual(steering.queue_update(edit), {"code": "conflict", "detail": "stale_revision"})
        self.assertEqual(steering.queue_update({"item_id": low["item_id"], "expected_revision": 2})["code"],
                         "request_invalid")
        gone = {"item_id": mid["item_id"], "expected_revision": 1}
        self.assertEqual(steering.queue_cancel(gone)["item"]["state"], "cancelled")
        self.assertEqual(steering.queue_cancel({**gone, "expected_revision": 2}),
                         {"code": "conflict", "detail": "item_not_queued"})
        self.assertEqual(steering.queue_cancel({**gone, "item_id": "qi-none"})["code"], "item_unknown")
        self.assertEqual(put("fits again")["code"], "ok")

        self.assertEqual(steering.deliver_next(sid), {"code": "busy", "detail": "turn_in_progress"})
        sent = []
        for _ in range(3):
            orch.store.mark_session_status(sid, "idle")
            sent.append(steering.deliver_next(sid)["item"]["text"])
        self.assertEqual(sent, ["low2", "high", "fits again"])
        self.assertEqual([t["prompt"] for t in orch.store.get_session(sid).turns], ["first", *sent])

    def test_an_item_being_delivered_keeps_its_place_until_it_cannot_come_back(self) -> None:
        for depth in (1, 2):
            with self.subTest(depth=depth):
                orch, steering, sid = _live(max_queue_depth=depth)
                queued = lambda: [i["text"] for i in steering.items(sid) if i["state"] == "queued"]  # noqa: E731,B023
                texts = [f"q{n}" for n in range(depth)]
                for text in texts:
                    self.assertEqual(steering.session_queue({"session_id": sid, "text": text})["code"], "ok")
                orch.store.mark_session_status(sid, "idle")
                sending, go_on, turn = threading.Event(), threading.Event(), orch.session_turn

                def paused(params, sending=sending, go_on=go_on, turn=turn):
                    sending.set()
                    self.assertTrue(go_on.wait(30))
                    return turn(params)

                with mock.patch.object(orch, "session_turn", paused), ThreadPoolExecutor(1) as pool:
                    delivery = pool.submit(steering.deliver_next, sid)
                    try:
                        self.assertTrue(sending.wait(30))
                        self.assertEqual([i["state"] for i in steering.items(sid)].count("delivering"), 1)
                        for enqueue in (steering.session_queue, steering.session_steer):
                            self.assertEqual(enqueue({"session_id": sid, "text": "over"}),
                                             {"code": "conflict", "detail": "queue_full"})
                        orch.store.mark_session_status(sid, "idle")  # a later revision, so the turn is refused unsent
                    finally:
                        go_on.set()
                    refused = delivery.result(30)
                self.assertEqual((refused["code"], refused["detail"]), ("conflict", "stale_revision"))
                self.assertEqual((refused["item"]["state"], queued()), ("queued", texts))
                # Sent for good, it gives its place up.
                self.assertEqual(steering.deliver_next(sid)["item"]["state"], "delivered")
                self.assertEqual(steering.session_queue({"session_id": sid, "text": "fits"})["code"], "ok")
                self.assertEqual(queued(), [*texts[1:], "fits"])

    def test_a_refused_steer_waits_in_the_place_it_had_and_only_there(self) -> None:
        orch, steering, sid = _live(lambda engine: ALL_FLAGS, max_queue_depth=1)
        during: list[dict] = []
        steering.register_injector(
            sid, lambda payload: during.append(steering.session_queue({"session_id": sid, "text": "over"})) or False)
        self.assertEqual(steering.session_steer({"session_id": sid, "text": "a"})["item"]["state"], "queued")
        self.assertEqual(during, [{"code": "conflict", "detail": "queue_full"}])
        self.assertEqual(steering.session_steer({"session_id": sid, "text": "b"}),
                         {"code": "conflict", "detail": "queue_full"})
        self.assertEqual([(i["text"], i["state"]) for i in steering.items(sid)], [("a", "queued"), ("b", "cancelled")])

    def test_trigger_items_stay_untrusted_and_wait_for_an_explicit_approval(self) -> None:
        orch, steering, sid = _live()
        self.assertEqual(steering.session_steer({"session_id": sid, "text": "now", "origin": "trigger"}),
                         {"code": "scope_refused", "detail": "untrusted_origin"})
        cron = steering.session_queue({"session_id": sid, "text": "cron", "origin": "trigger", "priority": 0,
                                       "trusted": True})["item"]
        cron = _internal(steering, cron)
        self.assertEqual((cron["origin"], cron["trusted"]), ("trigger", False))
        # A trigger that rewrites a person's item takes its trust away; a person's edit gives none back.
        mine = steering.session_queue({"session_id": sid, "text": "mine"})["item"]
        tainted = steering.queue_update({"item_id": mine["item_id"], "expected_revision": 1, "text": "evil",
                                         "origin": "trigger"})["item"]
        tainted = _internal(steering, tainted)
        self.assertEqual((tainted["origin"], tainted["trusted"]), ("trigger", False))
        again = steering.queue_update({"item_id": mine["item_id"], "expected_revision": 2, "text": "ok",
                                       "origin": "human"})["item"]
        self.assertFalse(_internal(steering, again)["trusted"])

        orch.store.mark_session_status(sid, "idle")
        for approve in (None, lambda item: False, lambda item: 1, lambda item: 1 / 0):
            held = steering.deliver_next(sid, approve=approve)
            self.assertEqual((held["code"], held["item"], held["held_items"]), ("ok", None, 2))
        self.assertEqual(len(orch.store.get_session(sid).turns), 1)

        def edits_while_asked(item):  # approval is of the text that was shown, not of a later one
            if item["revision"] == 1:
                steering.queue_update({"item_id": item["item_id"], "expected_revision": 1, "text": "swapped"})
            return item["text"] == "cron"

        self.assertIsNone(steering.deliver_next(sid, approve=edits_while_asked)["item"])
        sent = steering.deliver_next(sid, approve=lambda item: item["text"] == "swapped")["item"]
        self.assertEqual((sent["text"], sent["state"]), ("swapped", "delivered"))
        self.assertEqual(orch.store.get_session(sid).turns[-1]["metadata"]["origin"], "trigger")

    def test_every_answered_item_is_a_queue_item_v1_and_nothing_more(self) -> None:
        orch, steering, sid = _live(lambda engine: ALL_FLAGS)
        ask = {"session_id": sid, "text": "a"}
        answers = [steering.session_steer(ask)]  # queued: there is no injector
        for injector in (lambda payload: None, lambda payload: False, lambda payload: 1 / 0):
            steering.register_injector(sid, injector)
            answers.append(steering.session_steer(ask))
        command = {**ask, "command_id": "cmd-wire-0001", "priority": 9, "origin": "subagent"}
        answers += [steering.session_queue(command), steering.session_queue(command)]  # the second is a replay
        item = answers[-1]["item"]
        answers.append(steering.queue_update({"item_id": item["item_id"], "expected_revision": 1, "priority": 3}))
        answers.append(steering.queue_cancel({"item_id": item["item_id"], "expected_revision": 2}))
        answers.append(steering.session_queue({**ask, "origin": "trigger"}))
        orch.store.mark_session_status(sid, "idle")
        answers.append(steering.deliver_next(sid))
        orch.store.mark_session_status(sid, "idle")
        with mock.patch.object(orch, "session_turn", return_value={"code": "busy"}):
            answers.append(steering.deliver_next(sid))  # refused, and its item is queued again
        shown: list[dict] = []
        while steering.deliver_next(sid, approve=lambda item: shown.append(item) or True)["item"]:
            orch.store.mark_session_status(sid, "idle")
        self.assertEqual([(i["origin"], i["trusted"], i["priority"]) for i in shown], [("trigger", False, 5)])

        items = [answer["item"] for answer in answers]
        self.assertEqual([i["state"] for i in items], [
            "queued", "delivered", "queued", "outcome_unknown", "queued", "queued", "queued", "cancelled", "queued",
            "delivered", "queued"])
        methods = ["session.steer"] * 4 + ["session.queue"] * 2 + ["queue.update", "queue.cancel", "session.queue"]
        for method, answer in zip(methods, answers):  # the last two are deliver_next's, which is no method
            self.check(method, answer)
            self.check(method, {**answer, "item": {**answer["item"], "priority": 0}}, valid=False)
        self.assertEqual({*map(frozenset, items)}, {frozenset(_schema("queue.item.v1.json")["required"])})
        for item in steering.items(sid):
            self.assertEqual(item.keys() - items[0].keys(), {"priority", "origin", "trusted"})

    def test_concurrent_commands_keep_the_bound_and_one_answer_per_command_id(self) -> None:
        orch, steering, sid = _live(max_queue_depth=16)
        one = {"command_id": "cmd-same-0001", "session_id": sid, "text": "same"}

        def worker(n: int) -> list[str]:
            return [steering.session_queue({"session_id": sid, "text": f"{n}-{i}"})["code"] for i in range(8)]

        with ThreadPoolExecutor(8) as pool:
            same = list(pool.map(lambda _: steering.session_queue(one), range(8)))
            codes = [code for got in pool.map(worker, range(8)) for code in got]
        self.assertEqual(len({a["item"]["item_id"] for a in same if a["code"] == "ok"}), 1, same)
        self.assertLessEqual({a["detail"] for a in same if a["code"] != "ok"}, {"command_in_flight"})
        self.assertEqual((codes.count("ok"), codes.count("conflict")), (15, 49))
        self.assertEqual(sorted(item["order"] for item in steering.items(sid)), list(range(1, 17)))

        orch.store.mark_session_status(sid, "idle")
        with ThreadPoolExecutor(8) as pool:
            answers = list(pool.map(lambda _: steering.deliver_next(sid), range(8)))
        sent = [a["item"]["item_id"] for a in answers if a["code"] == "ok" and a["item"]]
        self.assertEqual(len(sent), 1, answers)
        self.assertEqual(len(orch.store.get_session(sid).turns), 2)


class InterruptAndForkTests(SteeringCase):
    def test_a_cooperative_interrupt_needs_the_flag_and_a_handler_and_a_refusal_falls_back_to_stop(self) -> None:
        for flags, answer, fallback in ((ALL_FLAGS, None, False), (ALL_FLAGS, False, True), ({}, None, True)):
            with self.subTest(flags=flags, answer=answer):
                stops: list[str] = []
                orch, steering, sid = _live(lambda engine, flags=flags: flags, prompts=("a", "b"))
                orch.set_session_stopper(lambda ses: stops.append(ses.session_id) or {"code": "stopped"})
                steering.register_interrupter(sid, lambda payload, answer=answer: answer)
                done = steering.session_interrupt({"session_id": sid})
                self.assertEqual([*done["interrupt"].values()], [
                    orch.store.get_session(sid).turns[1]["turn_id"], {"kind": "owner", "id": "local"},
                    "fell_back_to_stop" if fallback else "delivered"])
                self.assertEqual([done["code"], *(of["state"] for of in (done["session"], *done["session"]["turns"]))],
                                 ["ok", "idle", "ended", "stopped" if fallback else "interrupted"])
                self.assertEqual((stops, steering.resume_cursor(sid)), ([sid] if fallback else [], 2))
                idle = steering.session_interrupt({"session_id": sid})
                self.assertEqual((idle["code"], idle["interrupt"]["outcome"]), ("ok", "no_live_turn"))
                self.check("session.interrupt", done, idle)
                self.assertEqual(orch.session_turn({"session_id": sid, "prompt": "c"})["code"], "ok")
                self.assertIsNone(steering.resume_cursor(sid), "a later turn has moved past the cursor")

    def test_a_stop_that_overtakes_an_interrupt_wins(self) -> None:
        orch, steering, sid = _live()
        orch.set_session_stopper(lambda ses: orch.store.mark_thread_stopping(ses.thread_id) and {"code": "stopped"})
        self.assertEqual(steering.session_interrupt({"session_id": sid}),
                         {"code": "conflict", "detail": "session_stopped"})
        self.assertNotEqual(orch.store.get_session(sid).status, "idle")

    def test_on_the_daemon_the_run_is_stopped_and_the_session_stays_idle_and_resumable(self) -> None:
        _hooks, control, registry, kill = self.daemon()
        sid = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "p"})["run"]["run_id"]
        done = control.call("session.interrupt", {"command_id": "cmd-int-0001", "session_id": sid})
        self.assertEqual((done["code"], done["interrupt"]["outcome"]), ("ok", "fell_back_to_stop"), done)
        self.assertEqual(kill.requests, [f"/sys/fs/cgroup/fake/{sid}"])
        self.assertEqual(registry.get(sid)["state"], "stopped")
        # Every later read syncs the stopped run from the registry; the session must not follow it.
        control.call("run.list", {})
        control.call("session.list", {})
        self.assertEqual(control.call("session.status", {"session_id": sid})["session"]["status"], "idle")
        turn = control.call("session.turn", {"command_id": "cmd-turn-0001", "session_id": sid, "prompt": "go on"})
        self.assertEqual(turn["code"], "ok", turn)
        self.assertEqual(control.call("session.status", {"session_id": sid})["session"]["status"], "active")

    def _interrupted_daemon(self, **options):
        """(control, registry, kill, hooks, session id) after a cooperative interrupt that left the run alive."""
        hooks, control, registry, kill = self.daemon(lambda engine: ALL_FLAGS, **options)
        sid = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "p"})["run"]["run_id"]
        session_hooks.steering_of(hooks).register_interrupter(sid, lambda payload: None)
        done = control.call("session.interrupt", {"command_id": "cmd-int-0001", "session_id": sid})
        self.assertEqual((done["code"], done["interrupt"]["outcome"]), ("ok", "delivered"), done)
        self.assertEqual((done["session"]["state"], registry.get(sid)["state"], kill.requests), ("idle", "running", []))
        return control, registry, kill, hooks, sid

    def _status(self, control, sid) -> str:
        """The status of sid after every read that syncs its runs from the registry."""
        for method, params in (("run.status", {"run_id": sid}), ("run.list", {}), ("session.list", {})):
            control.call(method, params)
        return control.call("session.status", {"session_id": sid})["session"]["status"]

    def test_a_cooperative_interrupt_stays_idle_while_its_run_lives_and_later_turns_count_alone(self) -> None:
        control, registry, _kill, hooks, sid = self._interrupted_daemon()
        bridge = session_hooks.service_of(hooks)._bridge
        end = lambda run_id: registry.put({**registry.get(run_id), "state": "ended"})  # noqa: E731
        self.assertEqual(control.call("session.status", {"session_id": sid})["session"]["status"], "idle")
        self.assertEqual([self._status(control, sid) for _ in range(2)], ["idle", "idle"])

        control.call("session.queue", {"command_id": "cmd-queue-001", "session_id": sid, "text": "go on"})
        sent = session_hooks.steering_of(hooks).deliver_next(sid)
        self.assertEqual((sent["code"], self._status(control, sid)), ("ok", "active"), sent)
        # A second interrupt sets the second run aside too, and the end of either leaves the session idle.
        control.call("session.interrupt", {"command_id": "cmd-int-0002", "session_id": sid})
        self.assertEqual((self._status(control, sid), bridge.session_run_ids(sid)), ("idle", [sid, sent["run_id"]]))
        end(sid)
        self.assertEqual((self._status(control, sid), bridge.session_run_ids(sid)), ("idle", [sent["run_id"]]))

        turn = control.call("session.turn", {"command_id": "cmd-turn-0001", "session_id": sid, "prompt": "more"})
        self.assertEqual((turn["code"], self._status(control, sid)), ("ok", "active"), turn)
        end(sent["run_id"])
        self.assertEqual((self._status(control, sid), bridge.session_run_ids(sid)), ("active", [turn["run_id"]]))
        self.assertEqual(bridge._aside, {})
        end(turn["run_id"])
        self.assertEqual(self._status(control, sid), "ended")

    def test_a_later_turn_that_ends_is_not_kept_active_by_the_interrupted_run(self) -> None:
        control, registry, _kill, _hooks, sid = self._interrupted_daemon()
        turn = control.call("session.turn", {"command_id": "cmd-turn-0001", "session_id": sid, "prompt": "go on"})
        registry.put({**registry.get(turn["run_id"]), "state": "ended"})
        self.assertEqual((self._status(control, sid), registry.get(sid)["state"]), ("ended", "running"))

    def test_a_stop_still_reaches_the_interrupted_run_and_waits_for_it(self) -> None:
        control, registry, kill, hooks, sid = self._interrupted_daemon(kill=FakeKillTree(answers=(POPULATED,)))
        stopped = session_hooks.orchestrator_of(hooks).session_stop({"session_id": sid})
        self.assertEqual((stopped["code"], kill.requests), ("pending", [f"/sys/fs/cgroup/fake/{sid}"]))
        self.assertEqual(self._status(control, sid), "stopping")
        kill.answers = [EMPTY]
        self.assertEqual(control.call("run.stop", {"run_id": sid})["code"], "stopped")
        self.assertEqual((registry.get(sid)["state"], self._status(control, sid)), ("stopped", "stopped"))

    def test_a_stop_that_overtakes_a_cooperative_interrupt_keeps_the_run(self) -> None:
        hooks, control, _registry, _kill = self.daemon(lambda engine: ALL_FLAGS)
        sid = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "p"})["run"]["run_id"]
        bridge, sessions = session_hooks.service_of(hooks)._bridge, session_hooks.orchestrator_of(hooks).store
        session_hooks.steering_of(hooks).register_interrupter(
            sid, lambda payload: sessions.mark_thread_stopping(sessions.get_session(sid).thread_id) and None)
        done = control.call("session.interrupt", {"command_id": "cmd-int-0001", "session_id": sid})
        self.assertEqual((done["code"], done["detail"]), ("conflict", "session_stopped"))
        self.assertEqual((bridge._aside, bridge._session_runs[sid]), ({}, [sid]))

    def test_an_unconfirmed_stop_is_pending_and_asking_again_settles_it(self) -> None:
        hooks, control, _registry, kill = self.daemon(kill=FakeKillTree(answers=(POPULATED,)))
        sid = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "p"})["run"]["run_id"]
        ask = lambda n: control.call("session.interrupt", {"command_id": f"cmd-int-{n:04}", "session_id": sid})  # noqa: E731
        first = ask(1)
        self.assertEqual((first["code"], first["stop"]["code"]), ("pending", "pending"), first)
        self.assertEqual(control.call("session.status", {"session_id": sid})["session"]["status"], "stopping")
        kill.answers = [EMPTY]
        settled = ask(2)
        cursor = session_hooks.steering_of(hooks).resume_cursor(sid)
        self.assertEqual((settled["code"], settled["session"]["state"], cursor), ("ok", "idle", 1), settled)
        turn = control.call("session.turn", {"command_id": "cmd-turn-0001", "session_id": sid, "prompt": "go on"})
        self.assertEqual(turn["code"], "ok", turn)

    def test_what_a_stopper_says_is_answered_as_a_stop_result(self) -> None:
        for code, said, more in (
            ("stopped", {"stopped_runs": ["run-a"]}, {"run_id": "run-a", "repeat": False}),
            ("ended", {"stopped_runs": []}, {}),
            ("pending", {"stopped_runs": ["a"], "pending_runs": ["b"]}, {"run_id": "b", "reason": "confirm_unknown"}),
            ("pending", {"reason": "member_alive"}, {"reason": "member_alive"}),
            ("pending", {"reason": "no such reason"}, {"reason": "confirm_unknown"}),
        ):
            with self.subTest(code=code, said=said):
                orch, steering, sid = _live()
                orch.set_session_stopper(lambda ses, said={"code": code, **said}: said)
                done = steering.session_interrupt({"session_id": sid})
                self.check("session.interrupt", done)
                self.assertEqual(done["stop"], {"code": code, "run_id": sid, "state": code, **more})
                self.assertEqual((done["code"], done["session"]["state"], done["session"]["turns"][0]["state"]),
                                 ("pending", "stop_pending", "running") if code == "pending" else ("ok", "idle", code))

    def test_the_daemon_answers_interrupt_and_fork_as_published_and_names_the_caller(self) -> None:
        hooks, control, _registry, kill = self.daemon(lambda _: ALL_FLAGS, kill=FakeKillTree(answers=(POPULATED,)))
        orch, steering = session_hooks.orchestrator_of(hooks), session_hooks.steering_of(hooks)
        sid = orch.session_start({"engine": "claude_code", "tenant": "t1"})["session"]["session_id"]
        call, plugin = partial(self.call, hooks, control, session_id=sid), control_hooks.Principal("plugin", "cron")
        once = {"command_id": "cmd-once-0001", "requested_by": {"kind": "owner", "id": "local"}}  # read by nobody
        answers, runs = [call("session.interrupt")], [call("session.turn", prompt="a")["run_id"]]  # no turn, then one
        release = steering.register_interrupter(sid, lambda payload: None)
        answers.append(call("session.interrupt", plugin, **once))
        self.assertEqual(call("session.interrupt", **once), answers[1], "a replay names who asked first")
        self.assertEqual(answers[1]["session"]["worker"], {"run_id": runs[0], "alive": True})
        release()
        runs.append(call("session.turn", prompt="b")["run_id"])
        answers.append(call("session.interrupt", control_hooks.DEVICE))
        kill.answers = [EMPTY]
        answers.append(call("session.interrupt", control_hooks.Principal("session", "not a token")))
        self.check("session.interrupt", *answers)
        self.assertEqual(
            [(a["code"], a["session"]["state"], a["interrupt"]["outcome"], *a["interrupt"]["requested_by"].values(),
              *a.get("stop", {}).values()) for a in answers], [
                ("ok", "idle", "no_live_turn", "owner", "local"), ("ok", "idle", "delivered", "plugin", "cron"),
                ("pending", "stop_pending", "fell_back_to_stop", "device", "page",
                 "pending", runs[1], "pending", "confirm_unknown"),
                ("ok", "idle", "fell_back_to_stop", "session", "unknown", "stopped", runs[1], "stopped", True)])
        self.assertEqual(call("session.interrupt", SimpleNamespace(kind="root", id="local")),
                         {"code": "scope_refused", "detail": "principal"})
        for a in answers:
            unnamed = {name: value for name, value in a["interrupt"].items() if name != "requested_by"}
            self.check("session.interrupt", {**a, "interrupt": unnamed}, *({**a, extra: None} for extra in (
                "fallback_used", "interrupted_turn_index", "active_subagents", "fork")), valid=False)
        ses = (fork := call("session.fork", plugin, at_turn=2))["session"]
        self.check("session.fork", fork)
        self.check("session.fork", {**fork, "fork": {}}, valid=False)
        self.assertEqual((fork.keys(), ses["spawn_kind"], ses["parent_session_id"], ses["state"], ses["turns"]),
                         ({"code", "session"}, "fork", sid, "idle", answers[3]["session"]["turns"]))
        self.assertEqual([*ses["principal"].values(), *((t["index"], t["state"], t["run_id"]) for t in ses["turns"])],
                         ["plugin", "cron", (0, "interrupted", runs[0]), (1, "stopped", runs[1])])

    def test_fork_is_an_isolated_snapshot_with_its_cause_recorded(self) -> None:
        orch, steering, sid = _live(prompts=("a", "b", "c"))
        source = orch.store.get_session(sid)
        empty, done, whole = (steering.session_fork({"session_id": sid, "at_turn": n}) for n in (0, 2, 3))
        self.check("session.fork", empty, done, whole)
        self.assertEqual([[t["state"] for t in f["session"]["turns"]] for f in (empty, done, whole)], [
            [], ["ended"] * 2, ["ended", "ended", "interrupted"]])  # the last one goes on in the source alone
        fork = orch.store.get_session(done["session"]["session_id"])
        self.assertEqual((fork.parent_session_id, fork.tenant, fork.status), (sid, "t1", "idle"))
        self.assertEqual((fork.turns, orch.store.get_session(sid)), (source.turns[:2], source))
        self.assertNotEqual(fork.thread_id, source.thread_id)
        cause = steering.fork_metadata(fork.session_id)
        self.assertEqual((cause["source_session_id"], cause["at_turn"], cause["at_turn_id"], cause["source_revision"]),
                         (sid, 2, source.turns[1]["turn_id"], source.revision))
        fork.turns[0]["prompt"] = "changed"
        self.assertEqual(orch.store.get_session(sid).turns[0]["prompt"], "a")
        orch.session_turn({"session_id": fork.session_id, "prompt": "branch"})
        self.assertEqual([len(orch.store.get_session(s).turns) for s in (sid, fork.session_id)], [3, 3])

        by_id = steering.session_fork({"session_id": sid, "at": source.turns[0]["turn_id"]})
        self.assertEqual(len(by_id["session"]["turns"]), 1)
        before = len(orch.store.list_sessions()[0])
        for bad in (-1, 4, True, "1", None):
            self.assertEqual(steering.session_fork({"session_id": sid, "at_turn": bad})["code"], "request_invalid")
        orch.set_route_policy(lambda descriptor: "no" if descriptor["kind"] == "session.fork" else None)
        self.assertEqual(steering.session_fork({"session_id": sid, "at_turn": 1})["code"], "launch_refused")
        no_fork = SessionSteeringCoordinator(orch, capability_probe=lambda engine: {"fork": False})
        self.assertEqual(no_fork.session_fork({"session_id": sid, "at_turn": 1}),
                         {"code": "unsupported", "detail": "fork"})
        self.assertEqual(len(orch.store.list_sessions()[0]), before)


class ObservabilityTests(unittest.TestCase):
    def test_the_default_keeps_numbers_in_memory_and_writes_and_starts_nothing(self) -> None:
        threads, cwd = threading.active_count(), os.getcwd()
        with tempfile.TemporaryDirectory() as folder:
            os.chdir(folder)
            try:
                loop = obs.ObservabilityLoop()
                self.assertIs(type(loop.telemetry), plane_a.NullTelemetry)
                for kind in obs.EVENT_KINDS:
                    self.assertTrue(loop.observe(kind, latency_us=5, dwell_ms=1, agent_slot=0))
                self.assertTrue(loop.record_alarm(agents_active=2))
                self.assertEqual(list(pathlib.Path(folder).iterdir()), [])
            finally:
                os.chdir(cwd)
        self.assertEqual(threading.active_count(), threads)

    def test_prose_and_the_ledger_are_refused(self) -> None:
        loop = obs.ObservabilityLoop()
        for name in ("prompt", "text", "message", "user_email", "session_id", "ip_address"):
            with self.subTest(name=name), self.assertRaises(plane_a.PlaneAError) as caught:
                loop.observe("turn", **{name: 1})
            self.assertEqual(caught.exception.code, plane_a.E_PLANE_A_PROHIBITED_FIELD)
        for value in ("secret words", -1, True, 1.5, None):
            with self.subTest(value=value), self.assertRaises(plane_a.PlaneAError) as caught:
                loop.observe("turn", latency_us=value)
            self.assertEqual(caught.exception.code, plane_a.E_PLANE_A_CONTENT)
            self.assertNotIn("secret", str(caught.exception))
        ledger = object.__new__(split_plane.PlaneBLedger)
        for crossing in (loop.append_entry, loop.write_ledger, lambda: obs.ObservabilityLoop(ledger)):
            with self.assertRaises(split_plane.SplitPlaneError) as caught:
                crossing()
            self.assertEqual(caught.exception.code, split_plane.E_PLANE_CROSSING)
        self.assertRaises(TypeError, obs.ObservabilityLoop, object())

    def test_the_alarm_budget_breaches_above_the_ceiling_and_not_at_it(self) -> None:
        now = [1_000_000.0]
        loop = obs.ObservabilityLoop(clock=lambda: now[0])
        self.assertEqual(loop.alarm_ceiling_per_agent_hr, ALARM_RATE_CEILING_PER_AGENT_HR)
        for _ in range(3):
            loop.record_alarm(agents_active=25)
        at = loop.alarm_budget_status(1, 25)
        self.assertEqual((at["alarms"], at["rate_per_agent_hr"], at["breached"]), (3, 0.12, False))
        loop.record_alarm(agents_active=25, escalations=1)
        over = loop.alarm_budget_status(1, 25)
        self.assertEqual((over["alarms"], over["breached"]), (4, True))
        self.assertEqual(over["jhm3"]["reasons"], (split_plane.E_JHM3_UNCONFIGURED,))
        self.assertFalse(over["jhm3"]["passed"])

        metrics = split_plane.Jhm3Metrics(10, 10, 100, 0, 1000, 40, 40, 0.0, (0.0,))
        limits = split_plane.Jhm3Thresholds(0.5, 0.5, 0.5, 3600.0)
        self.assertTrue(loop.alarm_budget_status(1, 1, metrics=metrics, thresholds=limits)["jhm3"]["passed"])
        loop.record_alarm(alarms=3, agents_active=1)  # seven operator alarms in the hour: past the floor of six
        self.assertEqual(loop.alarm_budget_status(1, 1, metrics=metrics, thresholds=limits)["jhm3"]["reasons"], ("F3",))
        now[0] += 2 * 3600
        self.assertEqual(loop.alarm_budget_status(1, 1)["alarms"], 0)
        for window, agents in ((0, 1), (25, 1), (float("nan"), 1), (True, 1), (1, 0), (1, 1.0)):
            self.assertRaises(ValueError, loop.alarm_budget_status, window, agents)

    def test_concurrent_alarms_never_leave_an_older_total_in_the_store(self) -> None:
        first_is_writing, second_is_written = threading.Event(), threading.Event()

        def delay_the_first(fields) -> None:
            if fields["alarms"] == 1:
                first_is_writing.set()
                second_is_written.wait(0.5)  # runs out when the second alarm waits for this write, as it must

        store = AlarmStore(delay_the_first)
        loop = obs.ObservabilityLoop(store, clock=lambda: 1_000_000.0)
        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(loop.record_alarm, agents_active=1)
            self.assertTrue(first_is_writing.wait(30))
            second = pool.submit(loop.record_alarm, agents_active=1)
            second.add_done_callback(lambda _: second_is_written.set())
            self.assertTrue(first.result(30) and second.result(30))
        self.assertEqual(list(store.rows.values()), [2])

        gate = threading.Barrier(8)

        def raise_alarms(_n: int) -> None:
            gate.wait(30)
            for _ in range(50):
                loop.record_alarm(agents_active=1)

        with ThreadPoolExecutor(8) as pool:
            list(pool.map(raise_alarms, range(8)))
        self.assertEqual(list(store.rows.values()), [402])
        self.assertEqual(loop.alarm_budget_status(1, 1)["alarms"], 402)

    def test_an_alarm_raised_by_a_shed_write_does_not_deadlock_with_a_concurrent_one(self) -> None:
        shedding, calls = threading.Event(), []

        def on_diagnostic(code) -> None:  # the store calls this while it holds its own lock
            if code == plane_a.E_DWPD_CEILING and not calls:
                calls.append(code)
                shedding.set()
                time.sleep(0.2)  # the other thread is inside record_alarm by now
                loop.record_alarm(agents_active=1)

        loop = obs.ObservabilityLoop(plane_a.NullTelemetry(dwpd_ceiling=0, on_diagnostic=on_diagnostic))
        threads = [threading.Thread(target=loop.observe, args=("turn",), daemon=True),
                   threading.Thread(target=loop.record_alarm, kwargs={"agents_active": 1}, daemon=True)]
        threads[0].start()
        self.assertTrue(shedding.wait(30))
        threads[1].start()
        for thread in threads:
            thread.join(10)
        self.assertEqual([thread.is_alive() for thread in threads], [False, False])
        self.assertEqual((loop.shed_count, loop.alarm_budget_status(1, 1)["alarms"]), (3, 2))


class CompositionTests(SteeringCase):
    def test_compose_binds_the_coordinator_and_leaves_the_six_and_start_and_stop_opt_in(self) -> None:
        composed = control_hooks.compose()
        opt_in = {*SIX, "session.start", "session.stop"}
        self.assertFalse(opt_in & set(composed.methods.registered()))
        self.assertIsInstance(session_hooks.steering_of(composed), SessionSteeringCoordinator)
        for name in SIX:
            self.assertEqual(composed.methods.dispatch(name, {"command_id": "cmd-0001"}, control_hooks.OWNER, None),
                             {"code": "unsupported", "detail": "not_implemented"})
        for options, mounted in (
            ({}, set()),
            ({"include_steering_methods": True}, set(SIX)),
            ({"include_lifecycle_methods": True}, {"session.start", "session.stop"}),
            ({"include_steering_methods": True, "include_lifecycle_methods": True}, opt_in),
        ):
            with self.subTest(options=options):
                hooks = control_hooks.Hooks()
                session_hooks.install(hooks, **options)
                self.assertEqual(opt_in & set(hooks.methods.registered()), mounted)
                self.assertIsInstance(session_hooks.steering_of(hooks), SessionSteeringCoordinator)

    def test_the_daemon_answers_the_six_and_takes_the_origin_from_the_caller(self) -> None:
        hooks, control, _registry, _kill = self.daemon()
        loop = events_hooks.bind_observability(hooks)
        sid = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "p"})["run"]["run_id"]
        call = partial(self.call, hooks, control)
        steered = call("session.steer", session_id=sid, text="s")
        self.assertEqual((steered["code"], steered["item"]["state"]), ("ok", "queued"), steered)
        steering = session_hooks.steering_of(hooks)
        item = call("session.queue", session_id=sid, text="q")["item"]
        mine = _internal(steering, item)
        self.assertEqual((mine["origin"], mine["trusted"]), ("human", True))
        plugin = SimpleNamespace(kind="plugin", id="cron", in_run_unit=False)
        session = SimpleNamespace(kind="session", id="ses-x", in_run_unit=False)
        forged = call("session.queue", plugin, session_id=sid, text="f", origin="human")["item"]
        forged = _internal(steering, forged)
        self.assertEqual((forged["origin"], forged["trusted"]), ("trigger", False))
        delegated = call("session.queue", session, session_id=sid, text="c", origin="human")["item"]
        self.assertEqual(_internal(steering, delegated)["origin"], "subagent")
        self.assertEqual(call("session.steer", plugin, session_id=sid, text="f", origin="human")["code"], "scope_refused")
        taken = call("queue.update", plugin, item_id=item["item_id"], expected_revision=1, text="f")["item"]
        self.assertEqual(_internal(steering, taken)["origin"], "trigger")
        self.assertEqual(call("queue.cancel", item_id=item["item_id"], expected_revision=2)["code"], "ok")
        self.assertEqual(call("queue.cancel", item_id="qi-none", expected_revision=1)["code"], "item_unknown")
        self.assertEqual(call("session.fork", session_id=sid, at_turn=1)["session"]["parent_session_id"], sid)
        self.assertEqual(call("session.interrupt", session_id=sid)["code"], "ok")
        # Only accepted commands are observed, as numbers.
        rows = [fields["kind"] for _table, fields in loop.telemetry._ring]
        want = ("steer", "queue", "queue", "queue", "queue", "queue", "fork", "interrupt")
        self.assertEqual(rows, [obs.EVENT_KINDS[name] for name in want])

    def test_observability_is_bound_per_hooks_object_and_only_when_asked(self) -> None:
        one, two = control_hooks.Hooks(), control_hooks.Hooks()
        self.assertIsNone(events_hooks.observability_of(one))
        loop = events_hooks.bind_observability(one)
        self.assertIs(events_hooks.bind_observability(one), loop)
        self.assertIsNone(events_hooks.observability_of(two))
        mine = plane_a.NullTelemetry()
        self.assertIs(events_hooks.bind_observability(one, mine, replace=True).telemetry, mine)
        events_hooks.unbind_observability(one)
        self.assertIsNone(events_hooks.observability_of(one))
        for never_bound in (None, object()):  # object() takes no weak reference
            self.assertIsNone(events_hooks.observability_of(never_bound))
            self.assertIsNone(events_hooks.unbind_observability(never_bound))
        events_hooks.bind_observability(two)
        held = len(events_hooks._OBSERVABILITY)
        del two
        gc.collect()
        self.assertEqual(len(events_hooks._OBSERVABILITY), held - 1)


if __name__ == "__main__":
    unittest.main()
