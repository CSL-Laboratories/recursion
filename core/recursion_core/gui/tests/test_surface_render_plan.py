"""Tests for the S1 desktop render-plan compiler (gui/surface_render_plan.py).

Every document here is built from plain values in this file and admitted by the live
``surface_ir.admit_document``. The raster oracle checks that a damage patch repaints exactly what a
full repaint paints.
"""

from __future__ import annotations

import hashlib
import json
import sys
import sysconfig
import threading
import unittest
from unittest import mock

from recursion_core.gui import surface_ir as ir
from recursion_core.gui import surface_render_plan as rp
from recursion_core.gui.surface_ir import SurfaceAuthority
from recursion_core.gui.surface_render_plan import (
    RenderPlanRefused, Viewport, apply_damage_patch, compile_surface_plan, decode_render_plan,
    diff_render_plans, encode_render_plan, rasterize_commands, text_span,
)

DIGEST = "ab" * 32
# The frozen S1 tool head this module must leave alone (G4).
TOOL_HEAD_SHA256 = "e56e002a1ec64139d5e0e7ea21160e06f3771b7eb54d861a5346bf64ec7a24ac"
# The plan_digest of one fixed compile; the same on Windows, Linux and macOS, 3.12 and 3.14t.
GOLDEN_PLAN_DIGEST = "1c8ea94a3614d57966732fe6c35588887bb54e97939b3a6a1f46a5eff63628c3"
FIVE = ("ComparisonTable", "DataChart", "CitationCard", "MediaPreviewCard", "DiffAndFormCard")
KINDS = {"fill_rect", "stroke_rect", "text_run", "bar_series", "diff_row"}
LAYER_Z = {"chrome": 0, "transcript": 1, "pins": 2, "overlays": 3}
FORBIDDEN = (b"<", b">", b"onclick", b"url(", b"action_id", b"approval", b"host.", b"javascript", b'"book"',
             b"\x1b", b"\r", b"\t")


def tgt():
    return {"width": 44, "height": 44}


def sample(rows=3, points=3):
    table_rows = [{"id": f"r{i}", "cells": [f"Mode {i}", i * 2 + 0.5, i % 2 == 0],
                   "provenance": f"https://transit.example.org/r{i}"} for i in range(rows)]
    chart_points = [{"label": f"{9 + i:02d}:00", "value": None if i == 1 else i * 3}
                    for i in range(points)]
    return {
        "version": "s1.widgets/1", "scope": "#workspace",
        "theme": {"background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959", "ui": "#767676",
                  "large_pt": 18, "large_bold": False},
        "widgets": [
            {"type": "ComparisonTable", "id": "routes", "title": "Ways to the venue", "live": "off",
             "columns": [
                 {"id": "mode", "label": "Mode", "kind": "text", "action_id": "sort_mode", "target": tgt()},
                 {"id": "fare", "label": "Fare", "kind": "number", "action_id": "sort_fare", "target": tgt()},
                 {"id": "step_free", "label": "Step free", "kind": "boolean", "action_id": "sort_step",
                  "target": tgt()}],
             "sort_key": "fare", "direction": "asc", "rows": table_rows},
            {"type": "DataChart", "id": "seats", "title": "Open seats by hour", "live": "polite",
             "style": "bar", "unit": "seats", "baseline_zero": True, "axis_break_shown": False,
             "points": chart_points},
            {"type": "CitationCard", "id": "cite", "title": "Opening hours", "live": "off",
             "claim": "The venue opens at 9.", "url": "https://venue.example.org/hours",
             "published_at": "2026-11-30T08:00:00Z", "retrieved_at": "2026-12-01T09:30:00.5+01:00",
             "badge": "PARTIAL", "quote": "Doors open at nine.", "action_id": "open_cite", "target": tgt()},
            {"type": "MediaPreviewCard", "id": "map", "title": "Venue map", "live": "off",
             "media_kind": "image", "artifact_id": "map_png",
             "alt_text": "Street map with the venue entrance on the north side", "width_px": 640,
             "height_px": 480, "sha256": DIGEST, "caption": "North entrance"},
            {"type": "DiffAndFormCard", "id": "booking", "title": "Booking changes", "live": "polite",
             "added_lines": 3, "removed_lines": 1, "reversibility": "reversible",
             "controls": [
                 {"type": "toggle", "id": "notify", "label": "Notify me", "action_id": "set_notify",
                  "target": tgt(), "value": False},
                 {"type": "select", "id": "seat", "label": "Seat", "action_id": "set_seat", "target": tgt(),
                  "options": ["Aisle", "Window"], "value": "Aisle"},
                 {"type": "stepper", "id": "party", "label": "Party size", "action_id": "set_party",
                  "target": tgt(), "min": 1, "max": 9, "step": 1, "value": 2}],
             "actions": [
                 {"type": "ActionButton", "label": "Book seats", "action_id": "book", "target": tgt()}]},
        ],
    }


def sparkline(doc):
    chart = doc["widgets"][1]
    chart.update({"style": "sparkline", "baseline_zero": False, "axis_break_shown": True})
    return doc


def resign(plan_dict):
    """``plan_dict`` with a freshly computed plan_digest, as canonical bytes (a forger can do this)."""
    body = {key: value for key, value in plan_dict.items() if key != "plan_digest"}
    canon = json.dumps(body, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    plan_dict["plan_digest"] = hashlib.sha256(canon).hexdigest()
    return json.dumps(plan_dict, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def every_rect(cmd):
    yield cmd["rect"]
    yield cmd["scissor"]
    yield from cmd.get("bars", ())


def inside(rect, bounds):
    x, y, w, h = rect
    bx, by, bw, bh = bounds
    return bx <= x and by <= y and x + w <= bx + bw and y + h <= by + bh


def overlap(a, b):
    return a[0] < b[0] + b[2] and b[0] < a[0] + a[2] and a[1] < b[1] + b[3] and b[1] < a[1] + a[3]


def refusal(test, code, call, *args, **kw):
    with test.assertRaises(RenderPlanRefused) as caught:
        call(*args, **kw)
    test.assertTrue(caught.exception.code == code, f"refusal code {caught.exception.code} != {code}")


class SurfaceRenderPlanTests(unittest.TestCase):

    def test_decode_refuses_malformed_pinned_identifiers(self):
        plan = compile_surface_plan(sample(), Viewport(640, 1200))
        for pins in ([{}], [[]], ["cite", 0], [None], [True], [""], ["Bad"], ["bad-id"],
                     ["a" * 41], ["cite", "cite"], ["routes", "cite"]):
            with self.subTest(pins=pins):
                forged = plan.as_dict()
                forged["pinned"] = pins
                refusal(self, "INVALID_PLAN", decode_render_plan, resign(forged))

    def test_wide_wrapping_preserves_all_characters(self):
        text = "a" * 270 + "MISSING" + "b" * 323
        self.assertEqual(len(text), 600)
        for index, field, prefix in ((2, "claim", "claim: "), (2, "quote", "quote: "),
                                     (3, "caption", "caption: "), (3, "alt_text", "alt: ")):
            for target in rp.TARGETS:
                with self.subTest(field=field, target=target):
                    doc = sample()
                    widget = doc["widgets"][index]
                    payload = text[:512] if field == "alt_text" else text
                    widget[field] = payload
                    doc["widgets"] = [widget]
                    plan = compile_surface_plan(doc, Viewport(2544, 1200, 1000), target=target)
                    runs = [c["text"] for c in plan.commands if c["kind"] == "text_run"]
                    start = next(i for i, run in enumerate(runs) if run.startswith(prefix))
                    emitted = "".join(runs[start:start + 3])
                    self.assertIn("MISSING", emitted)
                    self.assertEqual(emitted, prefix + payload)
                    self.assertTrue(all(len(run) <= 256 for run in runs))

    def test_small_titles_and_headers_use_normal_contrast_color(self):
        for pt, bold in ((18, False), (14, True)):
            doc = sample()
            doc["theme"].update(large_text="#888888", large_pt=pt, large_bold=bold)
            ir.admit_document(doc)
            for target in rp.TARGETS:
                with self.subTest(pt=pt, bold=bold, target=target):
                    plan = compile_surface_plan(doc, Viewport(640, 1600), target=target)
                    runs = [c for c in plan.commands if c["kind"] == "text_run"]
                    expected = {w["title"] for w in doc["widgets"]}
                    expected.update(c["label"] for c in doc["widgets"][0]["columns"])
                    headings = [c for c in runs if c["text"] in expected]
                    self.assertEqual({c["text"] for c in headings}, expected)
                    self.assertEqual({c["size"] for c in headings}, {14, 16})
                    self.assertEqual({c["color"] for c in runs}, {doc["theme"]["text"]})

    def test_sparkline_baseline_zero_honored(self):
        def bar_x(values, *, baseline_zero, axis_break=False):
            doc = sparkline(sample())
            chart = doc["widgets"][1]
            chart["baseline_zero"] = baseline_zero
            chart["axis_break_shown"] = axis_break
            chart["points"] = [{"label": f"p{i}", "value": v} for i, v in enumerate(values)]
            doc["widgets"] = [chart]
            plan = compile_surface_plan(doc, Viewport(640, 800))
            series = next(c for c in plan.commands if c["kind"] == "bar_series")
            base = series["rect"][0]
            span = series["rect"][2] - 4
            return [b[0] - base for b in series["bars"]], span

        xs_pos, span = bar_x([10, 20], baseline_zero=True)
        self.assertEqual(xs_pos, [span // 2, span])
        xs_neg, span = bar_x([-20, -10], baseline_zero=True)
        self.assertEqual(xs_neg, [0, span // 2])
        xs_const, span = bar_x([10, 10], baseline_zero=True)
        self.assertEqual(xs_const, [span, span])
        xs_zero, _ = bar_x([0, 0], baseline_zero=True)
        self.assertEqual(xs_zero, [0, 0])
        xs_break, span = bar_x([10, 20], baseline_zero=False, axis_break=True)
        self.assertEqual(xs_break, [0, span])

    def test_table_row_provenance_preserved_and_diffed(self):
        doc_a = sample()
        doc_b = sample()
        doc_b["widgets"][0]["rows"][0]["provenance"] = "https://other.example/route-alt"
        plan_a = compile_surface_plan(doc_a, Viewport(640, 1200))
        plan_b = compile_surface_plan(doc_b, Viewport(640, 1200))
        texts_a = [c["text"] for c in plan_a.commands if c["kind"] == "text_run"]
        texts_b = [c["text"] for c in plan_b.commands if c["kind"] == "text_run"]
        orig_shown = rp.shown_address(doc_a["widgets"][0]["rows"][0]["provenance"],
                                      schemes=("https",), plain_path=True)
        self.assertTrue(any("provenance:" in t and orig_shown in t for t in texts_a))
        self.assertTrue(any("provenance:" in t and "other.example/route-alt" in t for t in texts_b))
        self.assertNotEqual(plan_a.plan_digest, plan_b.plan_digest)
        patch = diff_render_plans(plan_a, plan_b)
        self.assertNotEqual(patch.reason, "none")
        self.assertTrue(patch.regions)

    def test_compile_all_five_live_archetypes_both_targets(self):
        head, head_sha = ir.FROZEN_TOOL_HEAD, ir.TOOL_HEAD_SHA256
        self.assertEqual(head_sha, TOOL_HEAD_SHA256)
        self.assertEqual(hashlib.sha256(head.encode("ascii")).hexdigest(), TOOL_HEAD_SHA256)
        self.assertEqual(tuple(ir.ARCHETYPES), FIVE)
        self.assertEqual(rp.TARGETS, ("webgpu", "canvas2d"))
        by_target = {}
        for doc in (sample(), sparkline(sample())):
            for target in rp.TARGETS:
                plan = compile_surface_plan(doc, Viewport(640, 1200), target=target)
                self.assertEqual(plan.target, target)
                cmds = plan.commands
                self.assertEqual({c["widget"] for c in cmds} - {""}, {"routes", "seats", "cite", "map", "booking"})
                self.assertEqual({c["kind"] for c in cmds}, KINDS)
                types = {w["id"]: w["type"] for w in doc["widgets"]}
                self.assertEqual({types[c["widget"]] for c in cmds if c["widget"]}, set(FIVE))
                wire = encode_render_plan(plan)
                self.assertTrue(wire.isascii())
                for word in FORBIDDEN:
                    self.assertFalse(word in wire, word)
                decoded = decode_render_plan(wire)
                self.assertEqual(decoded, plan.as_dict())
                self.assertEqual(decoded["schema"], "surface_render_plan.v1")
                self.assertEqual(decoded["doc_digest"], ir.document_digest(ir.admit_document(doc)))
                texts = [c["text"] for c in cmds if c["kind"] == "text_run"]
                self.assertIn("Ways to the venue", texts)
                self.assertIn("action: Book seats", texts)
                self.assertTrue(any(t.startswith("claim: The venue") for t in texts))
                by_target.setdefault(target, []).append(cmds)
        self.assertEqual(by_target["webgpu"], by_target["canvas2d"])
        self.assertEqual(ir.FROZEN_TOOL_HEAD, head)
        self.assertEqual(ir.TOOL_HEAD_SHA256, TOOL_HEAD_SHA256)

    def test_scissor_rects_strictly_clamped_to_viewport(self):
        viewports = (Viewport(1, 1), Viewport(3, 500), Viewport(2000, 40), Viewport(16384, 7),
                     Viewport(50, 50, 4000), Viewport(640, 120, 500), Viewport(320, 240, 1500))
        docs = (sample(rows=60, points=20), sparkline(sample(rows=5, points=40)))
        seen = 0
        for vp in viewports:
            bounds = [0, 0, vp.width, vp.height]
            for doc in docs:
                for scroll in (0, 7, 100, 10**6):
                    for pins in (frozenset(), frozenset({"seats"}), frozenset({"routes", "booking"})):
                        plan = compile_surface_plan(doc, vp, scroll_y=scroll, pinned_ids=pins)
                        for cmd in plan.commands:
                            for rect in every_rect(cmd):
                                self.assertEqual(len(rect), 4)
                                self.assertTrue(all(type(v) is int for v in rect))
                                self.assertGreaterEqual(rect[2], 0)
                                self.assertGreaterEqual(rect[3], 0)
                                self.assertTrue(inside(rect, bounds), (vp, scroll, cmd["kind"], rect))
                            self.assertTrue(inside(cmd["rect"], cmd["scissor"]))
                            seen += 1
        self.assertGreater(seen, 1000)

    def test_painter_layer_order_strict(self):
        self.assertEqual(rp.LAYERS, ("chrome", "transcript", "pins", "overlays"))
        self.assertEqual(rp.LAYER_ORDER, LAYER_Z)
        plan = compile_surface_plan(sample(rows=20), Viewport(400, 300), pinned_ids=frozenset({"cite"}),
                                    scroll_y=50)
        cmds = plan.commands
        zs = [c["z"] for c in cmds]
        self.assertTrue(zs == sorted(zs), "painter layers out of order")
        for cmd in cmds:
            self.assertEqual(cmd["z"], LAYER_Z[cmd["layer"]])
        self.assertEqual({c["layer"] for c in cmds}, set(LAYER_Z))
        self.assertEqual((cmds[0]["kind"], cmds[0]["layer"], cmds[0]["rect"]),
                         ("fill_rect", "chrome", [0, 0, 400, 300]))
        self.assertEqual({c["widget"] for c in cmds if c["layer"] == "pins"}, {"cite"})
        self.assertNotIn("cite", {c["widget"] for c in cmds if c["layer"] == "transcript"})
        tampered = plan.as_dict()
        tampered["commands"] = list(reversed(tampered["commands"]))
        refusal(self, "INVALID_PLAN", decode_render_plan, resign(tampered))

    def test_damage_patch_coalesces_to_8_and_matches_full_repaint(self):
        doc = sample(rows=12, points=6)
        vp, target, pins, scroll = Viewport(320, 480), "webgpu", frozenset(), 0
        prev, grid = None, None
        partial, coalesced = 0, 0
        for frame in range(60):
            step = frame % 6
            if step == 0:
                for i, row in enumerate(doc["widgets"][0]["rows"]):
                    row["cells"][0] = f"m{frame}r{i}" + "x" * (frame % 5)
            elif step == 1:
                doc["widgets"][1]["points"][frame % 6]["value"] = frame
            elif step == 2:
                pins = frozenset() if pins else frozenset({"cite"})
            elif step == 3:
                scroll = (scroll + 37) % 150
            elif step == 4:
                doc["widgets"][3]["title"] = f"Venue map {frame}"
            if frame == 30:
                vp = Viewport(300, 480)
            if frame == 45:
                vp = Viewport(300, 480, 2000)
            if frame == 50:
                target = "canvas2d"
            curr = compile_surface_plan(doc, vp, target=target, pinned_ids=pins, scroll_y=scroll)
            patch = diff_render_plans(prev, curr)
            self.assertLessEqual(len(patch.regions), 8)
            if prev is None or prev.viewport != curr.viewport or prev.target != curr.target:
                self.assertTrue(patch.full, (frame, patch.reason))
                self.assertEqual(patch.regions, ((0, 0, vp.width, vp.height),))
            bounds = [0, 0, vp.width, vp.height]
            for i, region in enumerate(patch.regions):
                self.assertTrue(inside(region, bounds))
                self.assertTrue(region[2] > 0 and region[3] > 0)
                for other in patch.regions[i + 1:]:
                    self.assertFalse(overlap(region, other))
            if not patch.full:
                partial += 1
                coalesced += len(patch.regions) == 8
            frame_bytes = apply_damage_patch(grid, prev, curr, patch)
            self.assertTrue(frame_bytes == rasterize_commands(curr), f"frame {frame} differs")
            prev, grid = curr, frame_bytes
        self.assertGreater(partial, 30)
        self.assertGreater(coalesced, 0)
        same = diff_render_plans(prev, prev)
        self.assertEqual((same.full, same.reason, same.regions), (False, "none", ()))
        refusal(self, "INVALID_ARGUMENT", diff_render_plans, prev, prev, max_regions=9)
        refusal(self, "INVALID_ARGUMENT", diff_render_plans, prev, prev, max_regions=0)
        one = diff_render_plans(prev, compile_surface_plan(sample(rows=12, points=6), vp, target=target,
                                                           pinned_ids=pins, scroll_y=scroll), max_regions=1)
        self.assertLessEqual(len(one.regions), 1)

    def test_stop_epoch_dominance_and_full_repaint(self):
        doc, vp = sample(), Viewport(320, 240)
        auth = SurfaceAuthority()
        live = compile_surface_plan(doc, vp, authority=auth, stop_epoch=0)
        self.assertEqual(live.stop_epoch, 0)
        self.assertEqual(auth.stop(), 1)
        refusal(self, "STOPPED", compile_surface_plan, doc, vp, authority=auth, stop_epoch=0)
        refusal(self, "STOPPED", compile_surface_plan, doc, vp, authority=auth, stop_epoch=1)
        refusal(self, "STALE_EPOCH", compile_surface_plan, doc, vp, authority=SurfaceAuthority(), stop_epoch=1)
        refusal(self, "INVALID_ARGUMENT", compile_surface_plan, doc, vp, authority=object())
        before = compile_surface_plan(doc, vp, stop_epoch=0)
        after = compile_surface_plan(doc, vp, stop_epoch=1)
        self.assertEqual(before.commands, after.commands)
        self.assertNotEqual(before.plan_digest, after.plan_digest)
        patch = diff_render_plans(before, after)
        self.assertTrue(patch.full)
        self.assertEqual(patch.reason, "stop_epoch")
        self.assertEqual(patch.regions, ((0, 0, 320, 240),))
        self.assertEqual(diff_render_plans(after, after).regions, ())
        repainted = apply_damage_patch(rasterize_commands(before), before, after, patch)
        self.assertTrue(repainted == rasterize_commands(after))

    def test_sanitizes_control_and_rejects_unadmitted_docs(self):
        hostile = "ok\x1b]52;c;SGVsbG8=\x07 \x1b[31mred\x1b[0m \x9b2J " + chr(0x202E) + "<b> caf" + chr(0xE9)
        span = text_span(hostile)
        self.assertTrue(span.isascii())
        self.assertTrue(all(" " <= ch <= "~" for ch in span))
        for word in ("\x1b", "\x07", "\x9b", "SGVsbG8=", "[31m", "<", ">"):
            self.assertNotIn(word, span)
        self.assertIn("OSC 52", span)
        self.assertIn("red", span)
        self.assertEqual(text_span("Plain text 1.5"), "Plain text 1.5")
        vp = Viewport(320, 240)
        bad_version = sample()
        bad_version["version"] = "s1.widgets/2"
        refusal(self, "INVALID_DOCUMENT", compile_surface_plan, bad_version, vp)
        escaped = sample()
        escaped["widgets"][0]["title"] = "Routes\x1b[2J"
        refusal(self, "INVALID_DOCUMENT", compile_surface_plan, escaped, vp)
        markup = sample()
        markup["widgets"][2]["claim"] = "see <script>x</script>"
        refusal(self, "INVALID_DOCUMENT", compile_surface_plan, markup, vp)
        extra = sample()
        extra["widgets"][3]["html"] = "x"
        refusal(self, "INVALID_DOCUMENT", compile_surface_plan, extra, vp)
        refusal(self, "INVALID_DOCUMENT", compile_surface_plan, [sample()], vp)
        for target in ("webgl", "WEBGPU", "", None, 1):
            refusal(self, "UNKNOWN_TARGET", compile_surface_plan, sample(), vp, target=target)
        for args in ((0, 10), (True, 10), (10.0, 10), (-1, 5), (10, 10, 499), (10, 10, 4001), (10, 10, True),
                     (16385, 10)):
            refusal(self, "INVALID_VIEWPORT", Viewport, *args)
        refusal(self, "INVALID_VIEWPORT", compile_surface_plan, sample(), (320, 240))
        refusal(self, "INVALID_ARGUMENT", compile_surface_plan, sample(), vp, pinned_ids=frozenset({"nope"}))
        refusal(self, "INVALID_ARGUMENT", compile_surface_plan, sample(), vp, pinned_ids={"cite"})
        refusal(self, "INVALID_ARGUMENT", compile_surface_plan, sample(), vp, stop_epoch=-1)
        refusal(self, "INVALID_ARGUMENT", compile_surface_plan, sample(), vp, scroll_y=True)
        wire = encode_render_plan(compile_surface_plan(sample(), vp))
        self.assertTrue(all(0x20 <= b <= 0x7E for b in wire))

    def test_plan_bounds_and_wire_roundtrip(self):
        vp = Viewport(640, 1200)
        plan = compile_surface_plan(sample(), vp)
        raw = encode_render_plan(plan)
        self.assertEqual(raw, encode_render_plan(compile_surface_plan(sample(), vp)))
        self.assertEqual(decode_render_plan(raw), plan.as_dict())
        self.assertEqual(plan.command_count, len(plan.commands))
        self.assertLessEqual(len(raw), rp.MAX_PLAN_BYTES)
        self.assertGreater(plan.estimated_ops, 0)
        self.assertTrue(plan.fits_120hz_budget)
        self.assertEqual((rp.MAX_DRAW_COMMANDS, rp.MAX_TEXT_RUNS, rp.MAX_SCISSOR_REGIONS, rp.MAX_PLAN_BYTES),
                         (2048, 1024, 8, 131072))
        with mock.patch.object(rp, "MAX_DRAW_COMMANDS", 10):
            refusal(self, "TOO_MANY_COMMANDS", compile_surface_plan, sample(), vp)
        with mock.patch.object(rp, "MAX_TEXT_RUNS", 5):
            refusal(self, "TOO_MANY_TEXT_RUNS", compile_surface_plan, sample(), vp)
        with mock.patch.object(rp, "MAX_PLAN_BYTES", 1000):
            refusal(self, "PLAN_TOO_LARGE", compile_surface_plan, sample(), vp)
        # A real admitted document over the real text-run bound: 16 columns by 64 rows of cells.
        big = sample()
        big["widgets"].append({
            "type": "ComparisonTable", "id": "grid", "title": "Grid", "live": "off",
            "columns": [{"id": f"c{j}", "label": f"C{j}", "kind": "number", "action_id": f"sort_c{j}",
                         "target": tgt()} for j in range(16)],
            "sort_key": "c0", "direction": "asc",
            "rows": [{"id": f"g{i}", "cells": [i] * 16, "provenance": "https://t.example.org/g"}
                     for i in range(64)]})
        ir.admit_document(big)
        refusal(self, "TOO_MANY_TEXT_RUNS", compile_surface_plan, big, Viewport(1600, 16384))
        self.assertEqual(compile_surface_plan(big, Viewport(1600, 400)).text_run_count <= rp.MAX_TEXT_RUNS, True)
        refusal(self, "DUPLICATE_KEY", decode_render_plan, b'{"schema":"surface_render_plan.v1",' + raw[1:])
        refusal(self, "DIGEST_MISMATCH", decode_render_plan,
                raw.replace(plan.plan_digest.encode("ascii"), b"0" * 64))
        refusal(self, "DIGEST_MISMATCH", decode_render_plan, raw.replace(b"#1a1a1a", b"#000000"))
        ops = b'"estimated_ops":%d' % plan.estimated_ops
        refusal(self, "NON_FINITE", decode_render_plan, raw.replace(ops, b'"estimated_ops":NaN'))
        refusal(self, "NON_FINITE", decode_render_plan, raw.replace(ops, b'"estimated_ops":Infinity'))
        refusal(self, "NON_INTEGER", decode_render_plan, raw.replace(ops, b'"estimated_ops":1.5'))
        refusal(self, "PLAN_TOO_LARGE", decode_render_plan, b" " * (rp.MAX_PLAN_BYTES + 1))
        refusal(self, "INVALID_PLAN", decode_render_plan, raw.decode("ascii"))
        refusal(self, "INVALID_PLAN", decode_render_plan, b"\xff")
        forged = plan.as_dict()
        forged["commands"] = [{}] * (rp.MAX_DRAW_COMMANDS + 1)
        refusal(self, "TOO_MANY_COMMANDS", decode_render_plan, resign(forged))
        for mutate in (lambda d: d["commands"][1]["rect"].__setitem__(2, 10**6),
                       lambda d: d["commands"][1].__setitem__("scissor", [-1, 0, 5, 5]),
                       lambda d: next(c for c in d["commands"] if c["kind"] == "text_run").__setitem__(
                           "text", "<script>x</script>"),
                       lambda d: d["commands"][1].__setitem__("kind", "html"),
                       lambda d: d["commands"][1].__setitem__("z", True),
                       lambda d: d.__setitem__("estimated_ops", d["estimated_ops"] + 1),
                       lambda d: d.__setitem__("target", "webgl"),
                       lambda d: d.__setitem__("schema", "surface_render_plan.v0")):
            forged = plan.as_dict()
            mutate(forged)
            with self.assertRaises(RenderPlanRefused):
                decode_render_plan(resign(forged))

    def test_16_threads_deterministic_digest_314t(self):
        if sysconfig.get_config_var("Py_GIL_DISABLED") and sys._xoptions.get("gil") == "0":
            self.assertIs(sys._is_gil_enabled(), False)
        vp = Viewport(640, 900, 1250)
        pins = frozenset({"seats"})
        reference = compile_surface_plan(sample(rows=9, points=7), vp, pinned_ids=pins, scroll_y=40)
        golden = encode_render_plan(reference)
        self.assertEqual(reference.plan_digest, GOLDEN_PLAN_DIGEST)
        barrier = threading.Barrier(16)
        results, errors = [None] * 16, []

        def work(index):
            try:
                barrier.wait(timeout=60)
                out = []
                for _ in range(4):
                    plan = compile_surface_plan(sample(rows=9, points=7), vp, pinned_ids=pins, scroll_y=40)
                    out.append((plan.plan_digest, encode_render_plan(plan),
                                diff_render_plans(reference, plan).reason))
                results[index] = out
            except BaseException as err:  # reported below, never swallowed
                errors.append(repr(err))

        threads = [threading.Thread(target=work, args=(i,)) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        self.assertEqual(errors, [])
        self.assertFalse(any(thread.is_alive() for thread in threads))
        flat = [item for out in results for item in out]
        self.assertEqual(len(flat), 64)
        self.assertEqual({item[0] for item in flat}, {reference.plan_digest})
        self.assertEqual({item[1] for item in flat}, {golden})
        self.assertEqual({item[2] for item in flat}, {"none"})
        self.assertEqual(hashlib.sha256(golden).hexdigest(), hashlib.sha256(encode_render_plan(
            compile_surface_plan(sample(rows=9, points=7), vp, pinned_ids=pins, scroll_y=40))).hexdigest())


if __name__ == "__main__":
    unittest.main()
