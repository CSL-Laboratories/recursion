"""Wire, damage and raster fixtures from the original S1 plan compiler."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import unittest
from unittest.mock import patch

from recursion_core.gui import surface_render_plan as rp
from recursion_core.gui.tests.test_surface_render_plan import GOLDEN_PLAN_DIGEST, resign, sample, sparkline


def pinned(doc, scroll=40):
    return rp.compile_surface_plan(doc, rp.Viewport(640, 900, 1250),
                                   pinned_ids=frozenset({"seats"}), scroll_y=scroll)


def fills(order):
    plan = rp.compile_surface_plan(sample(), rp.Viewport(20, 10))
    body = plan.as_dict()
    commands = [dict(body["commands"][0], rect=[x, 0, 8, 8]) for x in order]
    body.update(commands=commands, counts={"commands": len(order), "text_runs": 0}, estimated_ops=len(order))
    wire = resign(body)
    rp.decode_render_plan(wire)
    return replace(plan, wire=wire, plan_digest=body["plan_digest"], command_count=len(order),
                   text_run_count=0, estimated_ops=len(order))


class RenderPlanParityTests(unittest.TestCase):
    def test_class_origins(self):
        for cls in (rp.Viewport, rp.RenderPlan, rp.DamagePatch, rp.RenderPlanRefused,
                    rp._Card, rp._Metrics, rp._Emitter):
            self.assertEqual(cls.__module__, "recursion_core.gui.surface_render_plan")

    def test_dense_sparkline_wire_and_raster(self):
        plan = rp.compile_surface_plan(sparkline(sample(rows=60, points=40)), rp.Viewport(960, 3600),
                                       target="canvas2d")
        self.assertEqual(plan.plan_digest, "97931a0bd10e08b8e7826e62f1189be8bd38b601d2917beb7f89029335ce46c1")
        self.assertEqual(hashlib.sha256(plan.wire).hexdigest(),
                         "a0e8a90b986b55e7b2cf5a18ff2de16c2dd3a823c7f23457ce67d0ea8554f2e4")
        self.assertEqual(hashlib.sha256(rp.rasterize_commands(plan)).hexdigest(),
                         "c778c0554aba262346d187d3999677880de9d2da7a5533932fbd128b62fe2185")

    def test_sorted_digest_field_with_quoted_schema_and_backslash(self):
        doc = sample()
        doc["widgets"][0]["title"] = r'Alpha,"schema":"fake" \ Beta'
        plan = rp.compile_surface_plan(doc, rp.Viewport(640, 1200))
        decoded = rp.decode_render_plan(plan.wire)
        self.assertEqual(decoded["commands"][2]["text"], r'Alpha,"schema":"fake" \\ Beta')
        self.assertEqual(resign(decoded), plan.wire)
        self.assertEqual(rp.text_span("A<\u2603>\U00010000"), r"A\u003c\u2603\u003e\U00010000")

    def test_fractional_extrema_and_missing_point(self):
        doc = sparkline(sample())
        chart = doc["widgets"][1]
        doc["widgets"] = [chart]
        chart["points"] = [{"label": "point", "value": v} for v in (None, -1.3, 0.1, 1.5, 2)]
        plan = rp.compile_surface_plan(doc, rp.Viewport(373, 480, 1250))
        self.assertEqual(plan.commands[-1]["bars"],
                         [[186, 94, 5, 5], [254, 116, 5, 5], [323, 138, 5, 5], [348, 160, 5, 5]])
        for point in chart["points"]:
            point["value"] = None
        empty = rp.compile_surface_plan(doc, plan.viewport)
        self.assertNotIn("bar_series", {cmd["kind"] for cmd in empty.commands})

    def test_pinned_cell_edit_and_scroll_damage(self):
        doc = sample(rows=9, points=7)
        before = pinned(doc)
        self.assertEqual(before.plan_digest, GOLDEN_PLAN_DIGEST)
        self.assertEqual(hashlib.sha256(before.wire).hexdigest(),
                         "5fd77c952adc39db808e64bb6d06fa1fd1f2d857d499561393594c951989c06f")
        scrolled = pinned(doc, 115)
        doc["widgets"][0]["rows"][4]["cells"][0] = "Walk"
        edited = pinned(doc)
        for after, digest, regions in (
            (edited, "6b9a054bbab52d9a3eb607911680452cc85b6dc50bd4fc9a1f6dad87f9fb8b8c",
             ((20, 426, 60, 22),)),
            (scrolled, "dd17e2ca55b662c51524eb8fbeebd2dd6d2494a3737ae22860ebb80a40968fae",
             ((10, 221, 620, 5), (10, 226, 630, 113), (10, 339, 630, 113), (10, 452, 630, 113),
              (10, 565, 630, 113), (10, 678, 630, 113), (10, 791, 620, 109))),
        ):
            damage = rp.diff_render_plans(before, after)
            self.assertEqual(damage, rp.DamagePatch(False, "damage", regions, 640, 900,
                                                    GOLDEN_PLAN_DIGEST, digest))
            actual = rp.apply_damage_patch(rp.rasterize_commands(before), before, after, damage)
            self.assertEqual(actual, rp.rasterize_commands(after))

    def test_duplicate_draws_match_first_occurrences_in_paint_order(self):
        repeated, ordered, swapped = fills([0, 10, 0]), fills([0, 10]), fills([10, 0])
        for old, new in ((repeated, ordered), (ordered, repeated)):
            damage = rp.diff_render_plans(old, new)
            self.assertEqual((damage.reason, damage.regions), ("damage", ((0, 0, 8, 8),)))
        for old, new in ((repeated, swapped), (swapped, repeated)):
            damage = rp.diff_render_plans(old, new)
            self.assertEqual((damage.full, damage.reason, damage.regions), (True, "order", ((0, 0, 20, 10),)))

    def test_equal_wire_still_checks_fences_and_arguments(self):
        plan = pinned(sample())
        with self.assertRaisesRegex(rp.RenderPlanRefused, "INVALID_ARGUMENT"):
            rp.diff_render_plans(plan, plan, max_regions=True)
        self.assertEqual(rp.diff_render_plans(plan, replace(plan, stop_epoch=1)).reason, "stop_epoch")
        self.assertEqual(rp.diff_render_plans(plan, replace(plan, target="canvas2d")).reason, "target")
        self.assertEqual(rp.diff_render_plans(plan, replace(plan, viewport=rp.Viewport(640, 900))).reason, "dpr")

    def test_wire_is_authoritative_and_decoded_commands_are_private(self):
        before, after = fills([0]), fills([10])
        before.commands[0]["rect"][0] = 10
        self.assertEqual(rp.diff_render_plans(before, fills([0])).reason, "none")
        stale = replace(after, plan_digest=before.plan_digest)
        self.assertEqual(rp.diff_render_plans(before, stale).regions, ((0, 0, 8, 8), (10, 0, 8, 8)))

    def test_coalescing_ties_and_band_threshold(self):
        rects = [(0, 0, 4, 4), (12, 0, 4, 4), (0, 12, 4, 4), (12, 12, 4, 4)]
        self.assertEqual(rp._coalesce(rects, 3, 16), [(0, 0, 16, 4), (0, 12, 4, 4), (12, 12, 4, 4)])
        with patch.object(rp, "PAIRWISE_MAX", 3):
            self.assertEqual(rp._coalesce(rects, 3, 16), [(0, 0, 16, 4), (0, 12, 16, 4)])

    def test_layout_uses_live_address_policy_and_stop_fence(self):
        doc = sample()
        viewport = rp.Viewport(640, 1200)
        with patch.object(rp, "shown_address", lambda *args, **kw: "hidden"):
            plan = rp.compile_surface_plan(doc, viewport)
        self.assertIn(b"row r0 provenance: hidden", plan.wire)
        self.assertIn(b"source: hidden", plan.wire)
        authority = rp.SurfaceAuthority()

        def stop_during_layout(*args, **kw):
            authority.stop()
            return "hidden"

        with patch.object(rp, "shown_address", stop_during_layout):
            with self.assertRaisesRegex(rp.RenderPlanRefused, "STOPPED"):
                rp.compile_surface_plan(doc, viewport, authority=authority)


if __name__ == "__main__":
    unittest.main()
