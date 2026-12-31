"""S1 differential fixtures captured from origin/master at 361672262693.

Each digest covers an ordered stream of complete outputs. Keep the oracle independent
of the checkout and of the accelerated workspace projection.
"""

import hashlib
import json
import random
import unittest
from dataclasses import astuple

from recursion_core.gui import surface_ir as ir
from recursion_core.gui import surface_render_plan as plans
from recursion_core.gui.tests.test_surface_ir import sample


def documents(count):
    rng = random.Random(12731)
    names = ("Rail", "Caf\xe9", "\u6771\u4eac", "A\\B", 'City "express"', "Rail")
    numbers = (None, 0, -0.0, 2.5, 1e-9, 1e12, 2**53 - 1)
    for _ in range(count):
        doc = sample()
        table, chart, cite, media, form = doc["widgets"]
        table["direction"] = rng.choice(("asc", "desc"))
        table["sort_key"] = rng.choice(("mode", "fare", "step_free"))
        table["rows"] = [
            dict(id=f"r{i}", cells=[rng.choice(names), rng.choice(numbers), rng.choice((True, False, None))],
                 provenance=f"https://transit.example.org/line/{i}?to=xn--west")
            for i in range(rng.randint(1, 12))
        ]
        chart["style"] = rng.choice(("sparkline", "bar"))
        chart["points"] = [
            dict(label=rng.choice(names), value=rng.choice((None, 0, 1.25, i)))
            for i in range(rng.randint(1, 12))
        ]
        if chart["style"] == "sparkline":
            chart.update(baseline_zero=False, axis_break_shown=True)
            chart["points"][0]["value"] = -2.5
        cite["quote"] = rng.choice((*names, None))
        media["caption"] = rng.choice((*names, None))
        form["controls"][2]["value"] = rng.choice(names)
        form["controls"][3]["value"] = rng.randint(1, 9)
        rng.shuffle(doc["widgets"])
        yield doc


def invalid_documents(count):
    rng = random.Random(7492)
    for doc in documents(count):
        widgets = {w["id"]: w for w in doc["widgets"]}
        table = widgets["routes"]
        control = rng.choice(widgets["booking"]["controls"])
        widget = rng.choice(doc["widgets"])
        target, key, value = rng.choice((
            (widget, "title", rng.choice(("AIR...GAPPED", "\uff1cimg", "\u202e", "onClick = x"))),
            (widget, "type", []),
            (widget, "live", 1),
            (widget, "extra", False),
            (doc["theme"], "large_pt", True),
            (doc["theme"], "ui", "#ffffff"),
            (table["columns"][1], "action_id", "sort_mode"),
            (rng.choice(table["rows"]), "provenance", "https://a.xn--west.example.org/path"),
            (rng.choice(table["rows"]), "cells", ["a", False, None]),
            (control["target"], "width", 23),
            (control, "value", None),
            (widgets["cite"], "claim", "\ud800"),
            (widgets["cite"], "published_at", "2026-02-29T00:00:00Z"),
            (widgets["map"], "sha256", "A" * 64),
            (widgets["map"], "caption", "\x00"),
            (widgets["seats"]["points"][0], "value", 2**53),
            (widgets["seats"], "axis_break_shown", widgets["seats"]["baseline_zero"]),
        ))
        target[key] = value
        yield doc


def projections(doc, index):
    leaves = {"party": index % 9 + 1, "note": "Window \\ seat", "notify": True}
    yield ir.admit_document(doc)
    yield ir.loads_document(ir.canonical_bytes(doc))
    yield ir.document_digest(doc)
    yield ir.render_desktop(doc, leaves)
    yield ir.render_plain(doc, leaves, ascii_only=True)
    yield ir.render_plain(doc, leaves, ascii_only=False)


def layout(doc, index):
    view = plans.Viewport(640 + index, 480, 1250)
    target = ("webgpu", "canvas2d")[index % 2]
    first = plans.compile_surface_plan(doc, view, target=target)
    second = plans.compile_surface_plan(doc, view, target=target, scroll_y=24)
    return first.wire.decode("ascii"), second.wire.decode("ascii"), astuple(plans.diff_render_plans(first, second))


def digest(values):
    result = hashlib.sha256()
    for value in values:
        result.update(json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii"))
        result.update(b"\n")
    return result.hexdigest()


class SurfaceParityTests(unittest.TestCase):
    def test_projections(self):
        outputs = (list(projections(doc, i)) for i, doc in enumerate(documents(64)))
        self.assertEqual(digest(outputs), "1839077e4795e9c3b12691d12c6b6931bb9dccab12b8f969b587cd22f1d10d0e")

    def test_layout_and_damage(self):
        outputs = (layout(doc, i) for i, doc in enumerate(documents(16)))
        self.assertEqual(digest(outputs), "12e20c676d33b7b5e0cdef3093b9477abb7b673c527bbf48ab9cbfaacacdae92")

    def test_refusal_paths(self):
        messages = []
        for i, doc in enumerate(invalid_documents(128)):
            with self.subTest(case=i):
                for call in (ir.admit_document, ir.render_plain, ir.render_desktop):
                    with self.assertRaises(ir.AdmissionError) as refused:
                        call(doc)
                    messages.append(str(refused.exception))
        self.assertEqual(digest(messages), "9086d41c55e63e8fc905ebbbc69ac119dafcff438e3d72836eee46cf21f2f379")

    def test_normalized_delimiters_and_chrome(self):
        for text, reason in (
            ("JaVaScRiPt\uff1a", "markup or script text"),
            ("OnKeyDown \uff1d alert", "markup or script text"),
            ("\uff1cscript", "markup or script text"),
            ("\uff33\uff10", "S0 host chrome word in an S1 slot"),
            ("trusted_host", "S0 host chrome word in an S1 slot"),
            ("approved <\x01", "control, format, invisible or unassigned character"),
        ):
            with self.subTest(text=ascii(text)), self.assertRaises(ir.AdmissionError) as refused:
                ir.guard_text(text, "slot", chrome=True)
            self.assertEqual(str(refused.exception), "slot: " + reason)
        for text in ("unapproved", "s01", "trusted hostnames", "colon: x=y", "only"):
            self.assertEqual(ir.guard_text(text, chrome=True), text)

    def test_snapshots_and_node_storage_are_private(self):
        doc = sample()
        rows = doc["widgets"][0]["rows"]
        rows[1]["cells"] = rows[0]["cells"]
        snapshot = ir.admit_document(doc)
        copy_rows = snapshot["widgets"][0]["rows"]
        copy_rows[0]["cells"][0] = "Edit"
        self.assertEqual(copy_rows[1]["cells"][0], "Walk")
        self.assertEqual(rows[0]["cells"][0], "Walk")
        nodes = ir.render_desktop(doc)
        first, second = (section["children"][0] for section in nodes[:2])
        first["attrs"]["id"] = "changed"
        first["aria"]["label"] = "changed"
        first["children"].append({})
        self.assertEqual((second["attrs"], second["aria"], second["children"]), ({}, {}, []))
        self.assertNotEqual(ir.render_desktop(doc), nodes)

    def test_history_conflict_before_and_after_eviction(self):
        auth = ir.SurfaceAuthority()
        sid = auth.emit(sample(), 2, run_id="run", human="reader")["surface_id"]
        for rev in range(1, ir.HISTORY_MAX + 2):
            auth.user_delta(sid, rev, "note", str(rev), human="reader")
        stale = auth.operate(sid, 2, "set_party", 3)
        self.assertEqual(stale["status"], "CONFLICT")
        self.assertEqual([p["rev"] for p in stale["conflict"]], list(range(3, ir.HISTORY_MAX + 3)))
        self.assertEqual(auth.operate(sid, 1, "set_party", 3)["status"], "RESYNC_REQUIRED")
        self.assertEqual(auth.user_delta(sid, 2, "note", "x", human="reader")["status"], "CONFLICT")
        self.assertEqual(auth.user_delta(sid, 2, "party", 3, human="reader")["status"], "OK")


if __name__ == "__main__":
    unittest.main()
