"""``run.list`` frames only the members it shows, and a starter remembers a bounded number of refused starts.

``_live_summary`` used to frame a kept result whole (every event of it) and then pick three members. The oracle
here is that older order, ``full_framed``: the answers must be the same, value by value and type by type. The
speed claim is timed only with ``RECURSION_RUN_BENCH=1``; without it a result whose events refuse to be read
proves the same thing without a clock.
"""

from __future__ import annotations

import collections
import decimal
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import control_adapter as adapter

CAP = 1024      # the most refused starts a RouteStarter remembers
REFUSED = 2600
RUNS, EVENTS = 100, 1000
LONE, PAIR = "\ud800", "\ud83d\ude00"
NAN, INF = float("nan"), float("inf")


class Text(str):
    pass


class Unread(list):
    """Events no list answer has a reason to read."""

    def __iter__(self):
        raise AssertionError("run.list read the events of a kept result")


def full_framed(result, full):
    """The summary as it was made before: the whole result framed first, the members picked after."""
    framed = adapter._frame_scalar(result)
    return adapter._copy_summary(adapter._status_result(framed) if full else adapter._list_result(framed))


def differs(left, right):
    """Where two answers differ (type, key order, value), or None. Iterative: some cases nest past the stack."""
    pending, seen = [(left, right, "$")], set()
    while pending:
        a, b, at = pending.pop()
        if type(a) is not type(b):
            return "%s: %s is not %s" % (at, type(a).__name__, type(b).__name__)
        if isinstance(a, (dict, list, tuple)):
            if (id(a), id(b)) in seen:
                continue
            seen.add((id(a), id(b)))
            if len(a) != len(b) or isinstance(a, dict) and list(a) != list(b):
                return at + ": members"
            keys = list(a) if isinstance(a, dict) else range(len(a))
            pending.extend((a[key], b[key], at[:60] + "." + ascii(key)) for key in keys)
        elif a is not b and a != b:
            return at + ": value"
    return None


def nested(depth, leaf):
    for _ in range(depth):
        leaf = [leaf]
    return leaf


def odd_results():
    shared, loop = [LONE, NAN, {"k": 1}], [LONE]
    loop.append(loop)
    base = {"contract": "c", "request_id": "r", "status": "ok", "code": None, "detail": "d", "text": "t",
            "events": [{"n": 1, "t": "x"}]}
    details = {
        "none": None, "empty text": "", "zero": 0, "false": False, "big int": 1 << 4000, "float": 1.5,
        "minus zero": -0.0, "nan": NAN, "inf": INF, "minus inf": -INF, "lone surrogate": "a" + LONE + "b",
        "surrogate pair": PAIR, "astral": "\U0001f600", "text subclass": Text("plain"),
        "text subclass surrogate": Text(LONE), "empty list": [], "empty object": {}, "list": [1, NAN, LONE, [INF]],
        "tuple": (1, LONE, NAN), "object": {"a": {"b": [NAN, {"c": LONE}]}}, "surrogate key": {LONE: 1},
        "colliding keys": {LONE: 1, "\udc00": 2, "\ufffd": 3, "\ufffd~2": 4}, "int keys": {1: NAN, 2: LONE},
        "ordered": collections.OrderedDict(b=1, a=LONE), "bytes": b"\xff", "set": {1}, "decimal": decimal.Decimal(1),
        "shared twice": [shared, shared], "cyclic": loop, "deep clean": nested(5000, "x"),
        "deep odd": nested(5000, LONE),
    }
    cases = {"detail " + label: dict(base, detail=value) for label, value in details.items()}
    cases.update({
        "empty": {}, "no known member": {"other": LONE}, "only status": {"status": "ok"},
        "no detail": {"status": "ok", "code": NAN}, "odd status and code": dict(base, status=LONE, code=INF),
        "one list in two members": dict(base, code=shared, detail=shared),
        "detail shared with events": dict(base, detail=shared, events=[shared, shared]),
        "odd events only": dict(base, events=[NAN, LONE, {LONE: 1, "\ufffd": 2}]),
        "near names": {LONE + "status": 1, "status" + LONE: 2, "status": 3, "detail\ufffd": 4, "code~2": 5},
        "mixed keys": {None: 1, 2: LONE, ("t",): NAN, "status": "ok"},
        "text subclass names": {Text("status"): "ok", Text("detail"): LONE},
        "default object": collections.defaultdict(list, status="ok", text=LONE),
        "ordered object": collections.OrderedDict(detail=LONE, status="ok"),
        "large text": dict(base, text="\u20ac" * 200_000, detail="x" * 300_000),
    })
    return cases


class ListSummaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="list-bounds-")
        self.addCleanup(tmp.cleanup)
        self.starter = SimpleNamespace(results={})
        self.control = adapter.DaemonControl(SimpleNamespace(call=self.answer), None,
                                             SimpleNamespace(registry={}), self.starter, Path(tmp.name))

    def answer(self, method, params):
        return {"code": "ok", "runs": [{"run_id": run_id, "state": "stopped"} for run_id in self.starter.results]}

    def listed(self):
        answer = self.control.call("run.list", {})
        self.assertEqual(answer["code"], "ok")
        self.assertNotIn("next_after", answer)
        return [run["result"] for run in answer["runs"]]

    def test_odd_results_list_as_when_framed_whole(self):
        cases = odd_results()
        self.assertGreaterEqual(len(cases), 30)
        for label, result in cases.items():
            with self.subTest(case=label):
                before = dict(result)
                summary = adapter._live_summary(result, False)
                self.assertIsNone(differs(summary, full_framed(result, False)))
                self.assertEqual(list(summary), ["status", "code", "detail"])
                self.assertIsNot(summary, result)
                self.assertTrue(len(before) == len(result) and all(result[key] is before[key] for key in before))
                if isinstance(result.get("detail"), (dict, list)):
                    self.assertIsNot(summary["detail"], result["detail"], "the answer must not alias the result")

    def test_a_full_summary_is_unchanged(self):
        for label, result in odd_results().items():
            if not label.startswith(("detail deep", "detail cyclic", "detail set", "mixed keys")):
                with self.subTest(case=label):
                    self.assertIsNone(differs(adapter._live_summary(result, True), full_framed(result, True)))

    def test_a_result_that_is_no_object_still_raises(self):
        for value in (None, "text", 1, ["status"]):
            for summary in (adapter._live_summary, full_framed):
                with self.subTest(value=value, summary=summary.__name__), self.assertRaises(AttributeError):
                    summary(value, False)

    def test_a_list_never_reads_the_events(self):  # red without the change, and no clock is involved
        self.starter.results["run-one"] = {"status": "ok", "code": None, "detail": LONE, "events": Unread([1])}
        self.assertEqual(self.listed(), [{"status": "ok", "code": None, "detail": "\ufffd"}])

    @unittest.skipUnless(os.environ.get("RECURSION_RUN_BENCH") == "1", "a timing; set RECURSION_RUN_BENCH=1")
    def test_a_list_of_long_runs_is_ten_times_faster(self):
        for run in range(RUNS):
            self.starter.results["run-%03d" % run] = {
                "status": "ok", "code": None, "detail": "d%d" % run, "text": "done",
                "events": [{"seq": n, "type": "assistant", "text": "event %d" % n} for n in range(EVENTS)]}

        def best(rounds):
            taken = []
            for _ in range(rounds):
                start = time.perf_counter_ns()
                answer = self.listed()
                taken.append(time.perf_counter_ns() - start)
            return min(taken), answer

        after_ns, after = best(15)
        with mock.patch.object(adapter, "_live_summary", full_framed):
            before_ns, before = best(5)
        self.assertEqual(after, before)
        ratio = before_ns / max(after_ns, 1)
        print("\nrun.list, %d runs x %d events: %.2f ms -> %.3f ms (%.0fx)"
              % (RUNS, EVENTS, before_ns / 1e6, after_ns / 1e6, ratio), flush=True)
        self.assertGreaterEqual(ratio, 10)


class RefusedStartsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="refused-starts-")
        self.addCleanup(tmp.cleanup)
        routes = {"claude_code": {"deadline_s": 1, "route": {}, "binary": None}}
        self.starter = adapter.RouteStarter(mock.Mock(), routes, mock.Mock(), tmp.name)

    def refuse(self, run_id, engine="absent", code="route_not_configured"):
        with self.assertRaises(adapter.StartRefused) as refused:
            self.starter({"run_id": run_id, "engine": engine, "tenant": "t", "prompt": "p"})
        self.assertEqual(refused.exception.code, code)

    def test_only_the_newest_refusals_are_kept(self):
        names = ["run-%05d" % n for n in range(REFUSED)]
        for name in names:
            self.refuse(name)
            self.assertLessEqual(len(self.starter.failures), CAP)
            self.assertEqual(self.starter.failures[name], {"code": "route_not_configured", "detail": "absent"})
        self.assertEqual(list(self.starter.failures), names[-CAP:])

    def test_a_run_refused_again_counts_as_the_newest(self):
        for n in range(CAP):
            self.refuse("run-%05d" % n)
        self.refuse("run-00000")
        self.assertEqual(len(self.starter.failures), CAP, "a repeat takes no second place")
        self.refuse("run-new")
        self.assertIn("run-00000", self.starter.failures)
        self.assertNotIn("run-00001", self.starter.failures)

    def test_failed_worker_starts_are_bounded_too(self):
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("no thread")):
            for n in range(CAP + 50):
                self.refuse("run-%05d" % n, "claude_code", "worker_start_failed")
        self.assertEqual(len(self.starter.failures), CAP)
        self.assertEqual(self.starter.failures["run-%05d" % (CAP + 49)],
                         {"code": "worker_start_failed", "detail": "RuntimeError"})
        self.assertFalse(self.starter.active("run-%05d" % (CAP + 49)))

    def test_refusals_from_many_threads_stay_bounded(self):
        errors, gate = [], threading.Barrier(8)

        def work(worker):
            try:
                gate.wait(30)
                for n in range(REFUSED // 8):
                    self.refuse("run-%d-%05d" % (worker, n))
            except BaseException as exc:  # noqa: BLE001 - reported by the test's own thread
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(worker,), daemon=True) for worker in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(len(self.starter.failures), CAP)


if __name__ == "__main__":
    unittest.main()
