"""Contracts for tool exits, exact numeric types, daemon record bounds, story replies and banners.

Everything here is in-process and small: no engine, provider, network, file or sleep is used.
"""

from __future__ import annotations

import asyncio
import json
import math
import sys
import unittest

from recursion_core.gui import agent_stories
from recursion_core.gui.agent_stories import (
    MAX_BANNER_BYTES, MAX_NESTING, MAX_REPLY_CHARS, AgentStoryError, AgentStoryFeed, QuietWindowScheduler,
    nested_beyond, story_from_storm_overlap, validate_story,
)
from recursion_core.gui.codemode import CellBudget, run_cell
from recursion_core.gui.workspace_bridge import MAX_TRACE, BadInput, WorkspaceBridge, _bounded
from recursion_core.plugin_host.polyglot_abi import HostGrant

BUSY = {"typing": True}
STORY_ID = "st_0123456789abcdef"
HUMAN = "human:reader"


class _EqualsEveryType(type):
    """A metaclass whose classes compare equal to int, float and str, so ``in`` accepts them."""

    def __eq__(cls, other):
        return True

    def __hash__(cls):
        return hash(int)


class Spoof(metaclass=_EqualsEveryType):
    pass


class SpoofNumber(metaclass=_EqualsEveryType):
    """Passes range checks as well, so only an exact type check refuses it."""

    def __float__(self):
        return 1.0

    def _yes(self, _other):
        return True

    __lt__ = __le__ = __gt__ = __ge__ = _yes


def story(**changes):
    return dict(dict(id=STORY_ID, project_id="demo", author_principal="agent:builder", archetype="live_progress",
                     body=dict(done=2, total=3, unit="checks"), created_at_ms=1, ring_state="unseen"), **changes)


def nested(levels, leaf=1):
    """``leaf`` inside ``levels`` lists."""
    for _ in range(levels):
        leaf = [leaf]
    return leaf


def cell(source, tools, **budget):
    grant = HostGrant(capabilities=frozenset("tool." + name for name in tools))
    return run_cell(source, {}, grant=grant, tools=tools, budget=CellBudget(**budget), day="2026-12-30")


def raiser(error):
    def handler(_args):
        raise error
    return handler


class ToolExitTests(unittest.TestCase):
    ERRORS = (SystemExit(3), SystemExit(), GeneratorExit(), asyncio.CancelledError(), BaseException("odd"),
              RuntimeError("plain"))

    def check(self, source, error, calls=0):
        outcome = cell(source, {"bad": raiser(error), "good": lambda args: args})
        self.assertEqual((outcome.refused, outcome.payload, outcome.widget), ("TOOL_ERROR", b"", None))
        self.assertEqual(outcome.receipt["refusal_codes"], ["TOOL_ERROR"])
        self.assertEqual(len(outcome.receipt["calls"]), calls)

    def test_no_tool_exit_escapes_a_call(self):
        for error in self.ERRORS:
            with self.subTest(error=repr(error)):
                self.check("result = call('bad', {})", error)

    def test_no_tool_exit_escapes_a_fan_out_and_its_siblings_are_still_accounted(self):
        for error in self.ERRORS:
            with self.subTest(error=repr(error)):
                self.check("result = call_many([['good', {}], ['bad', {}], ['good', {}]])", error, calls=2)

    def test_an_operator_interrupt_still_stops_the_host(self):
        for source in ("result = call('bad', {})", "result = call_many([['bad', {}]])"):
            with self.subTest(source=source), self.assertRaises(KeyboardInterrupt):
                cell(source, {"bad": raiser(KeyboardInterrupt())})

    def test_the_shared_deadline_check_still_refuses_after_the_cell_body(self):
        ticks = iter([0.0])
        outcome = run_cell("result = 1", {}, grant=HostGrant(capabilities=frozenset()), tools={},
                           budget=CellBudget(deadline_s=1), clock=lambda: next(ticks, 5.0), day="2026-12-30")
        self.assertEqual(outcome.refused, "DEADLINE_EXCEEDED")


class BudgetTests(unittest.TestCase):
    def test_deadline_refuses_everything_but_a_finite_exact_number_with_value_error(self):
        for bad in (10 ** 400, -10 ** 400, 10 ** 5000, math.inf, -math.inf, math.nan, 0, -1, 3601, 3600.5, True,
                    "5", None, Spoof(), SpoofNumber()):
            with self.subTest(kind=type(bad).__name__), self.assertRaisesRegex(ValueError, "deadline_s"):
                CellBudget(deadline_s=bad)

    def test_deadline_keeps_its_ordinary_range(self):
        for good in (1, 0.001, 5.0, 3600, 3600.0):
            self.assertEqual(CellBudget(deadline_s=good).deadline_s, good)


class FakeClient:
    """A ControlClient stand-in that answers every page method with one record."""

    def __init__(self, answer):
        self.answer = answer

    def control(self, _method, _params):
        return self.answer

    def stop_run(self, _run_id):
        return self.answer


class DaemonRecordTests(unittest.TestCase):
    def strict(self, value):
        return json.dumps(value, allow_nan=False)

    def test_non_finite_numbers_are_withheld_at_any_position(self):
        for bad in (math.nan, math.inf, -math.inf):
            for record in (bad, [bad], {"a": {"b": [1, bad]}}, {bad: 1}):
                with self.subTest(record=repr(record)):
                    self.assertEqual(_bounded(record), {"withheld": "not JSON data"})

    def test_the_nesting_cap_is_exact_for_lists_dicts_and_tuples(self):
        deepest = nested(MAX_NESTING)
        self.assertIs(_bounded(deepest), deepest)
        refused = {"withheld": "nested deeper than %d levels" % MAX_NESTING}
        self.assertEqual(_bounded([deepest]), refused)
        self.assertEqual(_bounded({"run": deepest}), refused)
        self.assertEqual(_bounded((deepest,)), refused)
        self.assertEqual(_bounded(nested(MAX_NESTING, leaf={})), refused)

    def test_any_depth_and_any_cycle_gives_a_marker(self):
        limit = sys.getrecursionlimit()
        for levels in (limit // 2, limit + 100, 100_000):
            with self.subTest(levels=levels):
                self.assertEqual(list(_bounded(nested(levels))), ["withheld"])
        cycle = []
        cycle.extend((cycle, cycle))
        self.assertEqual(_bounded(cycle), {"withheld": "not JSON data"})

    def test_size_limit_and_ordinary_records_are_unchanged(self):
        self.assertEqual(_bounded("x" * MAX_TRACE), {"withheld": "record larger than %d bytes" % MAX_TRACE})
        for record in ({"code": "ok", "rows": [1, 2.5, None, True, "a"]}, [], {}, 0, "text"):
            self.assertIs(_bounded(record), record)

    def test_bridge_answers_stay_strict_json_for_hostile_daemon_records(self):
        for hostile in (nested(100_000), nested(MAX_NESTING), math.nan, math.inf):
            answer = {"code": "ok", "state": "ended", "run_id": "run-1", "extra": hostile,
                      "run": {"run_id": "run-1", "state": "ended", "extra": [hostile]},
                      "runs": [{"run_id": "run-1", "state": "ended", "extra": hostile}]}
            bridge = WorkspaceBridge(FakeClient(answer))
            for op, params, pick in (
                ("run.status", {"run_id": "run-1"}, lambda out: out["trace"]),
                ("run.list", {}, lambda out: out["runs"][0]),
                ("run.stop", {"run_id": "run-1", "confirm": "explicit"}, lambda out: out["answer"]),
                ("run.start", {"engine": "codex", "prompt": "go"}, lambda out: out["answer"]),
                ("session.start", {"engine": "codex", "prompt": "go"}, lambda out: out["answer"]),
            ):
                with self.subTest(op=op, hostile=type(hostile).__name__):
                    out = bridge.dispatch(op, params)
                    self.assertEqual(list(pick(out)), ["withheld"])
                    self.strict(out)

    def test_surface_compile_still_dispatches(self):
        bridge = WorkspaceBridge(None)
        with self.assertRaises(BadInput) as caught:
            bridge.dispatch("surface.compile", {"resume": 1})
        self.assertEqual(caught.exception.code, "resume")


class _Refusals(unittest.TestCase):
    def setUp(self):
        self.events = []

    def refused(self, code, detail, call, *args, **kwargs):
        before = len(self.events)
        with self.assertRaises(AgentStoryError) as caught:
            call(*args, **kwargs)
        self.assertEqual((caught.exception.code, caught.exception.detail), (code, detail))
        self.assertEqual(self.events[before:], [{"code": code, "detail": detail}])


class StoryTests(_Refusals):
    CODE = "E_STORY_STATE_UNBOUND"

    def feed(self):
        feed = AgentStoryFeed(on_plane_b=self.events.append)
        feed.publish(story())
        return feed

    def test_replies_are_capped_and_need_a_published_story(self):
        feed = self.feed()
        longest = "x" * MAX_REPLY_CHARS
        self.assertEqual(feed.reply(STORY_ID, longest, HUMAN)["text"], longest)
        self.refused(self.CODE, "reply exceeds size limit", feed.reply, STORY_ID, longest + "x", HUMAN)
        self.refused(self.CODE, "reply exceeds size limit", feed.reply, STORY_ID, "x" * (1 << 20), HUMAN)
        for unknown in ("st_" + "f" * 16, "never published", "s" * (1 << 20)):
            self.refused(self.CODE, "unknown story", feed.reply, unknown, "note", HUMAN)
        self.assertEqual([r["text"] for r in feed.user_replies], [longest])

    def test_bridge_replies_are_refused_as_bad_input(self):
        bridge = WorkspaceBridge(None, default_human_principal=HUMAN, on_plane_b=self.events.append)
        bridge.dispatch("supervisory.story.publish", {"story": story()})
        for params in ({"story_id": STORY_ID, "text": "x" * (1 << 20)},
                       {"story_id": "st_" + "f" * 16, "text": "note"}):
            with self.assertRaises(BadInput) as caught:
                bridge.dispatch("supervisory.story.reply", params)
            self.assertEqual(caught.exception.code, self.CODE)
        self.assertEqual([e["code"] for e in self.events], [self.CODE] * 2)
        self.assertEqual(bridge._stories.user_replies, [])
        self.assertEqual(bridge.dispatch("supervisory.story.reply", {"story_id": STORY_ID, "text": "note"})["code"],
                         "ok")

    def test_story_timestamps_are_exact_integers_and_every_refusal_is_reported(self):
        feed = self.feed()
        for bad in (Spoof(), SpoofNumber(), 1.0, True, "1", None, -1, 1 << 53, 10 ** 5000, math.nan):
            with self.subTest(kind=type(bad).__name__):
                changed = story(id="st_" + "1" * 16, created_at_ms=bad)
                self.refused(self.CODE, "invalid creation time", validate_story, changed,
                             on_plane_b=self.events.append)
                self.refused(self.CODE, "invalid creation time", feed.publish, changed)
        self.assertEqual([s["id"] for s in feed.stories], [STORY_ID])

    def test_bridge_reports_a_spoofed_timestamp_as_a_story_refusal(self):
        bridge = WorkspaceBridge(None, on_plane_b=self.events.append)
        with self.assertRaises(BadInput) as caught:
            bridge.dispatch("supervisory.story.publish", {"story": story(created_at_ms=Spoof())})
        self.assertEqual(caught.exception.code, self.CODE)
        self.assertEqual(self.events, [{"code": self.CODE, "detail": "invalid creation time"}])

    def test_spoofed_or_unprintable_values_elsewhere_in_a_story_are_reported(self):
        for bad, detail in ((Spoof(), "invalid value"), (10 ** 5000, "story is not JSON data")):
            changed = story(body=dict(done=bad, total=3, unit="checks"))
            self.refused(self.CODE, detail, validate_story, changed, on_plane_b=self.events.append)

    def test_overlap_stories_check_their_timestamp_too(self):
        overlap = dict(contract_id="base", overlapping_contracts=[], overlapping_paths=[], overlapping_symbols=[])
        meta = dict(story_id=STORY_ID, project_id="demo", author_principal="agent:builder", source_event_id="e1",
                    on_plane_b=self.events.append)
        self.assertEqual(story_from_storm_overlap(overlap, created_at_ms=5, **meta)["created_at_ms"], 5)
        self.refused(self.CODE, "invalid creation time", story_from_storm_overlap, overlap,
                     created_at_ms=Spoof(), **meta)


class BannerTests(_Refusals):
    CODE = "E_BANNER_QUIET_WINDOW"

    def scheduler(self, **kwargs):
        return QuietWindowScheduler(on_plane_b=self.events.append, **kwargs)

    def assertUntouched(self, scheduler):
        self.assertEqual((scheduler.tokens, scheduler._last_s), (scheduler.capacity, None))
        self.assertEqual((scheduler.queue, scheduler.digest_stories, scheduler.header_needs_you, scheduler.shown),
                         ([], [], [], {}))

    def test_banner_size_cap_is_exact_and_leaves_no_state(self):
        scheduler = self.scheduler()
        room = MAX_BANNER_BYTES - len(json.dumps({"id": "a", "title": ""}))
        for title in ("x" * (room + 1), "x" * (1 << 20)):
            for extra in ({}, {"blocking": True}):
                self.refused(self.CODE, "banner exceeds size limit", scheduler.enqueue,
                             dict(id="a", title=title, **extra), ui_state=BUSY, now_s=0)
        self.assertUntouched(scheduler)
        shown = scheduler.enqueue({"id": "a", "title": "x" * room}, ui_state={}, now_s=0)
        self.assertEqual((shown["state"], len(shown["title"])), ("SHOWN", room))

    def test_banner_text_must_be_exact_strings(self):
        class Text(str):
            pass

        scheduler = self.scheduler()
        for name in ("title", "text"):
            for bad in ({"a": 1}, ["a"], 7, None, True, Text("a")):
                with self.subTest(name=name, kind=type(bad).__name__):
                    self.refused(self.CODE, "invalid banner text", scheduler.enqueue, {"id": "a", name: bad},
                                 ui_state={}, now_s=0)
        self.assertUntouched(scheduler)

    def test_digest_labels_are_strings(self):
        scheduler = self.scheduler()
        for i in range(2):
            scheduler.enqueue({"id": str(i)}, ui_state={}, now_s=0)
        for banner in ({"id": "t", "title": "title"}, {"id": "x", "text": "text"}, {"id": "key"}):
            self.refused("E_UX_ALARM_BUDGET", "banner added to digest", scheduler.enqueue, banner,
                         ui_state={}, now_s=0)
        self.refused(self.CODE, "invalid banner text", scheduler.enqueue, {"id": "d", "title": {"a": 1}},
                     ui_state={}, now_s=0)
        digest, = scheduler.digest_stories
        self.assertEqual([row["label"] for row in digest["body"]["items"]], ["title", "text", "key"])

    def test_deep_banners_are_refused_without_a_recursion_error(self):
        scheduler = self.scheduler()
        for levels in (MAX_NESTING, sys.getrecursionlimit() // 2):
            self.refused(self.CODE, "banner nested too deeply", scheduler.enqueue,
                         {"id": "a", "blocking": True, "extra": nested(levels)}, ui_state=BUSY, now_s=0)
        self.assertUntouched(scheduler)
        fits = {"id": "a", "extra": nested(MAX_NESTING - 1)}
        self.assertEqual(scheduler.enqueue(fits, ui_state={}, now_s=0)["state"], "SHOWN")

    def test_scheduling_samples_are_exact_numbers(self):
        detail = "invalid scheduling sample"
        for bad in (Spoof(), SpoofNumber(), True, "1", 10 ** 400, math.nan, math.inf, -1):
            with self.subTest(kind=type(bad).__name__):
                scheduler = self.scheduler()
                self.refused(self.CODE, detail, scheduler.enqueue, {"id": "a"}, ui_state={}, now_s=bad)
                self.refused(self.CODE, detail, scheduler.flush, {}, bad)
                self.assertUntouched(scheduler)
                clocked = self.scheduler(clock=lambda sample=bad: sample)
                self.refused(self.CODE, detail, clocked.enqueue, {"id": "a"}, ui_state={})
                self.assertUntouched(clocked)

    def test_bridge_banners_are_refused_as_bad_input(self):
        bridge = WorkspaceBridge(None, on_plane_b=self.events.append, clock=lambda: 10.0)
        for banner in ({"id": "a", "title": "x" * (1 << 20)}, {"id": "a", "title": {"a": 1}}):
            with self.assertRaises(BadInput) as caught:
                bridge.dispatch("supervisory.quiet.schedule", {"banner": banner, "ui_state": {}})
            self.assertEqual(caught.exception.code, self.CODE)
        self.assertEqual([e["code"] for e in self.events], [self.CODE] * 2)


class HelperTests(unittest.TestCase):
    def test_exact_types_ignore_a_metaclass_that_equals_everything(self):
        self.assertTrue(type(Spoof()) == int and type(SpoofNumber()) == float)
        for value in (Spoof(), SpoofNumber(), True):
            self.assertFalse(agent_stories._exact(value, int, float))
        self.assertTrue(agent_stories._exact(1, int, float) and agent_stories._exact(1.0, int, float))

    def test_nesting_counts_containers_not_scalars(self):
        self.assertFalse(nested_beyond(1, 0))
        self.assertTrue(nested_beyond([], 0))
        self.assertFalse(nested_beyond({"a": (1, [2])}, 3))
        self.assertTrue(nested_beyond({"a": (1, [2])}, 2))


if __name__ == "__main__":
    unittest.main()
