"""Contracts of the identical-wire fast path in ``gui.surface_render_plan.diff_render_plans``.

A plan made by ``compile_surface_plan`` carries a private seal: the very ``bytes`` object the compiler
wrote. Two sealed plans with equal wires diff to empty damage without decoding. Every other plan (built
by hand, copied with ``dataclasses.replace``, or mutated past the frozen guard) is decoded as before.

The oracle is the full decode path itself: ``unsealed`` drops the seal and changes nothing else, and the
spy proves which path ran.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import inspect
import json
import pickle
import threading
import time
import tracemalloc
import unittest
from contextlib import contextmanager
from unittest import mock

from recursion_core.gui import surface_render_plan as rp
from recursion_core.gui.surface_render_plan import (
    RenderPlan, RenderPlanRefused, Viewport, apply_damage_patch, compile_surface_plan, decode_render_plan,
    diff_render_plans, rasterize_commands,
)

VP = Viewport(320, 400)
EMPTY = (False, "none", ())


def document(rows=4, mark="a", color="#1a1a1a"):
    target = {"width": 44, "height": 44}
    return {
        "version": "s1.widgets/1", "scope": "#workspace",
        "theme": {"background": "#ffffff", "text": color, "large_text": "#595959", "ui": "#767676",
                  "large_pt": 18, "large_bold": False},
        "widgets": [
            {"type": "ComparisonTable", "id": "routes", "title": "Ways to the venue", "live": "off",
             "columns": [
                 {"id": "mode", "label": "Mode", "kind": "text", "action_id": "sort_mode", "target": target},
                 {"id": "fare", "label": "Fare", "kind": "number", "action_id": "sort_fare", "target": target}],
             "sort_key": "fare", "direction": "asc",
             "rows": [{"id": f"r{i}", "cells": [f"Mode {mark}{i}", i * 2],
                       "provenance": f"https://transit.example.org/r{i}"} for i in range(rows)]},
            {"type": "DataChart", "id": "seats", "title": "Open seats", "live": "polite", "style": "bar",
             "unit": "seats", "baseline_zero": True, "axis_break_shown": False,
             "points": [{"label": f"{9 + i:02d}:00", "value": i * 3} for i in range(4)]},
        ],
    }


def large_plan():
    """A plan of nearly two hundred commands, compiled afresh so no two calls share a ``bytes`` object."""
    return compile_surface_plan(document(rows=60), Viewport(1600, 4096))


def unsealed(plan):
    """The same plan with no seal: the diff has to decode it."""
    return None if plan is None else dataclasses.replace(plan)


def poke(plan, **changes):
    """Mutate a frozen plan in place, as hostile in-process code could; the seal is left as it was."""
    for name, value in changes.items():
        object.__setattr__(plan, name, value)
    return plan


def fresh_bytes(raw):
    """An equal ``bytes`` object that is not ``raw``."""
    return bytes(bytearray(raw))


def by_hand(wire, like):
    """``RenderPlan`` through its public constructor: ``like``'s metadata around any ``wire``."""
    values = {f.name: getattr(like, f.name) for f in dataclasses.fields(RenderPlan) if f.init}
    return RenderPlan(**{**values, "wire": wire})


def resign(body):
    """Canonical bytes of ``body`` under a freshly computed digest: a forger can do this much."""
    body = {key: value for key, value in body.items() if key != "plan_digest"}
    body["plan_digest"] = hashlib.sha256(rp._canonical(body)).hexdigest()
    return rp._canonical(body)


def outcome(prev, curr, **kw):
    """The patch, or the type and text of what was raised, so refusals compare too."""
    try:
        return diff_render_plans(prev, curr, **kw)
    except Exception as err:  # noqa: BLE001 - the exception is the result under comparison
        return type(err), str(err)


def shape(patch):
    return patch.full, patch.reason, patch.regions


@contextmanager
def work_spy():
    """Counts plan decodes and per-command canonicalizations made by the module."""
    counts = {"decode": 0, "canonical": 0}
    decode, canonical = RenderPlan.as_dict, rp._canonical

    def spy_decode(self):
        counts["decode"] += 1
        return decode(self)

    def spy_canonical(value):
        counts["canonical"] += 1
        return canonical(value)

    with mock.patch.object(RenderPlan, "as_dict", spy_decode), mock.patch.object(rp, "_canonical", spy_canonical):
        yield counts


class PlanCase(unittest.TestCase):

    def assert_decoded(self, prev, curr):
        """The pair is not taken on trust: at least one side is decoded, and the full path agrees."""
        with work_spy() as counts:
            got = outcome(prev, curr)
        self.assertGreater(counts["decode"], 0)
        self.assertEqual(got, outcome(unsealed(prev), unsealed(curr)))
        return got


class FastPathTests(PlanCase):

    def test_identical_sealed_plans_do_no_decoding(self):
        prev, curr = compile_surface_plan(document(), VP), compile_surface_plan(document(), VP)
        self.assertIsNot(prev.wire, curr.wire)
        for left, right in ((prev, curr), (prev, prev)):
            with work_spy() as counts:
                patch = diff_render_plans(left, right)
            self.assertEqual(counts, {"decode": 0, "canonical": 0})
            self.assertEqual(shape(patch), EMPTY)
            self.assertEqual((patch.width, patch.height), (320, 400))
            self.assertEqual((patch.prev_digest, patch.curr_digest), (prev.plan_digest, curr.plan_digest))
        with work_spy() as counts:
            oracle = diff_render_plans(unsealed(prev), unsealed(curr))
        self.assertEqual(counts["decode"], 2)
        self.assertGreater(counts["canonical"], 0)
        self.assertEqual(diff_render_plans(prev, curr), oracle)


class ParityTests(unittest.TestCase):

    def plans(self):
        base = document()
        swapped = document()
        swapped["widgets"].reverse()
        return [
            compile_surface_plan(base, VP),
            compile_surface_plan(document(), VP),
            compile_surface_plan(document(mark="b"), VP),
            compile_surface_plan(document(rows=9), VP),
            compile_surface_plan(document(color="#000000"), VP),
            compile_surface_plan(swapped, VP),
            compile_surface_plan(base, VP, scroll_y=7),
            compile_surface_plan(base, VP, pinned_ids=frozenset({"seats"})),
            compile_surface_plan(base, VP, stop_epoch=1),
            compile_surface_plan(base, VP, target="canvas2d"),
            compile_surface_plan(base, Viewport(320, 400, 2000)),
            compile_surface_plan(base, Viewport(300, 400)),
            compile_surface_plan(base, Viewport(320, 380)),
            compile_surface_plan(base, Viewport(1, 1)),
        ]

    def test_every_pair_matches_the_full_diff(self):
        plans = self.plans()
        reasons = set()
        for i, prev in enumerate([None, *plans]):
            for j, curr in enumerate(plans):
                for limit in (1, 3, 8):
                    with self.subTest(prev=i - 1, curr=j, max_regions=limit):
                        got = diff_render_plans(prev, curr, max_regions=limit)
                        self.assertEqual(got, diff_render_plans(unsealed(prev), unsealed(curr), max_regions=limit))
                        if prev is not None and shape(got) == EMPTY:
                            self.assertEqual(prev.commands, curr.commands)
                        reasons.add(got.reason)
        self.assertLessEqual({"initial", "viewport", "dpr", "target", "stop_epoch", "none", "damage"}, reasons)

    def test_patches_repaint_exactly(self):
        plans = [p for p in self.plans() if p.viewport == VP]
        frames = [rasterize_commands(p) for p in plans]
        for i, prev in enumerate(plans):
            for j, curr in enumerate(plans):
                with self.subTest(prev=i, curr=j):
                    patch = diff_render_plans(prev, curr)
                    self.assertTrue(apply_damage_patch(frames[i], prev, curr, patch) == frames[j])

    def test_invalidation_reasons_win_over_equal_wires(self):
        for name, value, reason in (("viewport", Viewport(319, 400), "viewport"),
                                    ("viewport", Viewport(320, 400, 1001), "dpr"),
                                    ("target", "canvas2d", "target"), ("stop_epoch", 1, "stop_epoch")):
            for side in ("prev", "curr"):
                with self.subTest(reason=reason, side=side):
                    prev, curr = compile_surface_plan(document(), VP), compile_surface_plan(document(), VP)
                    poke(prev if side == "prev" else curr, **{name: value})
                    self.assertEqual(prev.wire, curr.wire)
                    patch = diff_render_plans(prev, curr)
                    size = (0, 0, curr.viewport.width, curr.viewport.height)
                    self.assertEqual(shape(patch), (True, reason, (size,)))
                    self.assertEqual(patch, diff_render_plans(unsealed(prev), unsealed(curr)))

    def test_arguments_are_checked_before_the_fast_path(self):
        plan = compile_surface_plan(document(), VP)
        for limit in (0, 9, -1, True, 1.0, "8", None):
            with self.subTest(max_regions=limit):
                with self.assertRaises(RenderPlanRefused) as caught:
                    diff_render_plans(plan, plan, max_regions=limit)
                self.assertEqual(caught.exception.code, "INVALID_ARGUMENT")
        for prev, curr in ((plan, None), (plan, plan.as_dict()), (plan.wire, plan), (object(), plan)):
            with self.assertRaises(RenderPlanRefused) as caught:
                diff_render_plans(prev, curr)
            self.assertEqual(caught.exception.code, "INVALID_PLAN")

    def test_command_free_plans(self):
        body = compile_surface_plan(document(), VP).as_dict()
        body.update(commands=[], counts={"commands": 0, "text_runs": 0}, estimated_ops=0)
        wire = resign(body)
        self.assertEqual(decode_render_plan(wire)["commands"], [])
        like = compile_surface_plan(document(), VP)
        none_a, none_b = by_hand(wire, like), by_hand(fresh_bytes(wire), like)
        self.assertEqual(shape(diff_render_plans(none_a, none_b)), EMPTY)
        self.assertEqual(diff_render_plans(None, none_a).reason, "initial")
        for prev, curr in ((none_a, like), (like, none_a)):
            patch = diff_render_plans(prev, curr)
            self.assertEqual((patch.full, patch.reason), (False, "damage"))
            self.assertEqual(patch.regions, ((0, 0, 320, 400),))


class TamperTests(PlanCase):

    def test_malformed_equal_wires_still_raise(self):
        good = compile_surface_plan(document(), VP)
        for bad in (b"", b"{}", b"[]", b"null", b"not json", b"\xff\xfe", good.wire[:-1], good.wire + b"x",
                    b'{"commands":null}', b'{"commands":[NaN]}'):
            makers = {
                "constructor": lambda raw: by_hand(raw, good),
                "replace": lambda raw: dataclasses.replace(good, wire=raw),
                "mutation": lambda raw: poke(compile_surface_plan(document(), VP), wire=raw),
            }
            for name, make in makers.items():
                with self.subTest(wire=bad[:20], maker=name):
                    prev, curr = make(bad), make(fresh_bytes(bad))
                    self.assertEqual(prev.wire, curr.wire)
                    got = self.assert_decoded(prev, curr)
                    self.assertIsInstance(got, tuple)
                    self.assertTrue(issubclass(got[0], Exception), got)
                    self.assertEqual(self.assert_decoded(prev, prev), got)

    def test_wires_that_are_not_exact_bytes_are_never_trusted(self):
        class Liar(bytes):
            def __eq__(self, other):
                return True

            __hash__ = bytes.__hash__

        good = compile_surface_plan(document(), VP)
        other = compile_surface_plan(document(mark="z"), VP)
        # No wire and no seal are the same object too; that must not read as a sealed plan.
        blank = poke(compile_surface_plan(document(), VP), wire=None, _seal=None)
        self.assertTrue(issubclass(self.assert_decoded(blank, blank)[0], TypeError))
        for kind in (Liar, bytearray, lambda raw: raw.decode("ascii")):
            fake = kind(other.wire)
            # Even with a matching seal, a wire of another type is decoded.
            curr = poke(compile_surface_plan(document(), VP), wire=fake, _seal=fake)
            for prev in (good, curr):
                patch = self.assert_decoded(prev, curr)
                self.assertEqual(patch.reason, "damage" if prev is good else "none")

    def test_swapped_wire_loses_the_seal(self):
        good = compile_surface_plan(document(), VP)
        other = compile_surface_plan(document(mark="z"), VP)
        want = shape(diff_render_plans(good, other))
        self.assertEqual(want[1], "damage")
        for forged in (dataclasses.replace(good, wire=other.wire),
                       poke(compile_surface_plan(document(), VP), wire=other.wire)):
            self.assertEqual(shape(self.assert_decoded(good, forged)), want)
            # The forged plan now has the other plan's bytes: truly no damage, but only after a decode.
            self.assertEqual(shape(self.assert_decoded(other, forged)), EMPTY)

    def test_one_unsealed_side_or_an_equal_copy_is_decoded(self):
        good, twin = compile_surface_plan(document(), VP), compile_surface_plan(document(), VP)
        copied = poke(compile_surface_plan(document(), VP), wire=fresh_bytes(good.wire))
        for prev, curr in ((good, unsealed(twin)), (unsealed(good), twin), (good, copied), (copied, good)):
            self.assertEqual(shape(self.assert_decoded(prev, curr)), EMPTY)

    def test_any_changed_command_reports_damage(self):
        good = compile_surface_plan(document(), VP)
        body = good.as_dict()
        self.assertGreater(len(body["commands"]), 20)
        for index in range(len(body["commands"])):
            for change in ("color", "drop"):
                with self.subTest(index=index, change=change):
                    forged = copy.deepcopy(body)
                    if change == "color":
                        forged["commands"][index]["color"] = "#123456"
                    else:
                        del forged["commands"][index]
                    # The metadata, the digest field included, still claims to be the untouched plan.
                    for curr in (by_hand(resign(forged), good),
                                 poke(compile_surface_plan(document(), VP), wire=resign(forged))):
                        for left, right in ((good, curr), (curr, good)):
                            patch = self.assert_decoded(left, right)
                            self.assertNotEqual(shape(patch), EMPTY)
                            self.assertTrue(patch.regions)

    def test_mismatched_digest_metadata_never_applies(self):
        good, forged = compile_surface_plan(document(), VP), compile_surface_plan(document(), VP)
        poke(forged, plan_digest="0" * 64)
        honest = diff_render_plans(good, good)
        patch = diff_render_plans(good, forged)
        self.assertEqual(patch, diff_render_plans(unsealed(good), unsealed(forged)))
        self.assertEqual(patch.curr_digest, "0" * 64)
        frame = rasterize_commands(good)
        for bad_patch, curr in ((patch, good), (honest, forged)):
            with self.assertRaises(RenderPlanRefused) as caught:
                apply_damage_patch(frame, good, curr, bad_patch)
            self.assertEqual(caught.exception.code, "DIGEST_MISMATCH")

    def test_the_seal_is_private_and_not_part_of_the_value(self):
        plan = compile_surface_plan(document(), VP)
        plain = unsealed(plan)
        self.assertIs(plan._seal, plan.wire)
        self.assertIsNone(plain._seal)
        self.assertEqual((plan, hash(plan), repr(plan)), (plain, hash(plain), repr(plain)))
        self.assertNotIn("_seal", repr(plan))
        self.assertNotIn("_seal", inspect.signature(RenderPlan).parameters)
        self.assertEqual(len(inspect.signature(RenderPlan).parameters), 10)
        with self.assertRaises(TypeError):
            RenderPlan(**{f.name: getattr(plan, f.name) for f in dataclasses.fields(plan)})
        with self.assertRaises((TypeError, ValueError)):  # the type depends on the Python version
            dataclasses.replace(plan, _seal=plan.wire)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            plan._seal = b""
        for other in (copy.copy(plan), copy.deepcopy(plan), pickle.loads(pickle.dumps(plan))):
            self.assertEqual(other, plan)
            self.assertEqual(diff_render_plans(plan, other), diff_render_plans(plan, plan))


class CostTests(unittest.TestCase):

    def setUp(self):
        self.prev, self.curr = large_plan(), large_plan()
        self.slow_prev, self.slow_curr = unsealed(self.prev), unsealed(self.curr)
        self.assertGreater(self.prev.command_count, 150)

    def test_speedup_is_at_least_ten_times(self):
        def best(prev, curr, rounds):
            times = []
            for _ in range(rounds):
                start = time.perf_counter_ns()
                diff_render_plans(prev, curr)
                times.append(time.perf_counter_ns() - start)
            return max(1, min(times))

        # Best-of-many on both sides: a descheduled round is dropped instead of deciding the ratio.
        ratio = best(self.slow_prev, self.slow_curr, 15) / best(self.prev, self.curr, 200)
        self.assertGreater(ratio, 10.0)

    def test_peak_memory_is_at_least_ten_times_lower(self):
        def peak(prev, curr):
            diff_render_plans(prev, curr)
            tracemalloc.start()
            try:
                before = tracemalloc.get_traced_memory()[0]
                diff_render_plans(prev, curr)
                return max(1, tracemalloc.get_traced_memory()[1] - before)
            finally:
                tracemalloc.stop()

        self.assertGreater(peak(self.slow_prev, self.slow_curr), 10 * peak(self.prev, self.curr))

    def test_threads_agree_on_shared_plans(self):
        want = diff_render_plans(self.slow_prev, self.slow_curr)
        barrier, results, errors = threading.Barrier(8), [], []

        def work():
            try:
                barrier.wait(timeout=60)
                results.extend(diff_render_plans(self.prev, self.curr) for _ in range(50))
            except BaseException as err:  # reported below, never swallowed
                errors.append(repr(err))

        threads = [threading.Thread(target=work) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 400)
        self.assertTrue(all(patch == want for patch in results))


if __name__ == "__main__":
    unittest.main()
