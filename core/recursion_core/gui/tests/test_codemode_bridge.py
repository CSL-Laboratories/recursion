"""Tests for the code-mode widget bridge onto the live S1 surface IR (gui/codemode_bridge.py)."""

from __future__ import annotations

import unittest

from recursion_core.gui.codemode import run_cell
from recursion_core.gui.codemode_bridge import WidgetBridge
from recursion_core.gui.surface_ir import ActionBinding, SurfaceAuthority, admit_document, document_digest
from recursion_core.plugin_host.polyglot_abi import HostGrant

HUMAN = "human-1"
RUN = "run-1"
SHIP = ActionBinding("ship", "deploy.release", ("deploy.write",))
SET_PARTY = ActionBinding("book", "booking.create", ("calendar.write",))


def table_kit():
    return {"kind": "table", "id": "routes", "title": "Ways to the venue",
            "columns": [{"id": "mode", "label": "Mode", "kind": "text"},
                        {"id": "fare", "label": "Fare", "kind": "number"}],
            "rows": [{"id": "walk", "cells": ["Walk", 0], "provenance": "https://transit.example.org/walk"},
                     {"id": "bus", "cells": ["Bus 12", 2.5], "provenance": "https://transit.example.org/bus"}],
            "sort_key": "fare"}


def metric_kit():
    return {"kind": "metric", "id": "seats", "title": "Open seats by hour", "unit": "seats",
            "points": [{"label": "09:00", "value": 12}, {"label": "10:00", "value": None}]}


def diff_kit(**extra):
    return {"kind": "diff", "id": "change", "title": "Release changes", "added_lines": 3, "removed_lines": 1,
            "reversibility": "reversible", "actions": [{"action_id": "ship", "label": "Ship it"}], **extra}


class Spy:
    """Counts ``emit`` calls on one authority without changing what they do."""

    def __init__(self, auth):
        self.calls = 0
        self._emit = auth.emit
        auth.emit = self

    def __call__(self, *args, **kwargs):
        self.calls += 1
        return self._emit(*args, **kwargs)


def authority():
    return SurfaceAuthority(allowed_capabilities=("deploy.write", "calendar.write"), max_surfaces=8)


def publish(bridge, kit, **kw):
    kw.setdefault("run_id", RUN)
    kw.setdefault("human", HUMAN)
    kw.setdefault("expected_reuse", 3)
    return bridge.publish(kit, **kw)


class BridgeTests(unittest.TestCase):
    def test_approval_malformed_fields_refused(self):
        auth = authority()
        bridge = WidgetBridge(auth)
        for fields in ({"actions": None}, {"actions": {}}, {"actions": [None]},
                       {"actions": [{"action_id": None, "label": "Go"}]},
                       {"actions": [{"action_id": "go"}]}, {"actions": [{"action_id": "go", "label": 1}]},
                       {"title": None}, {"summary": []}, {"id": 3}, {"live": "invalid"},
                       {"added_lines": True}, {"removed_lines": -1}, {"reversibility": []},
                       {"controls": None}, {"controls": [None]}, {"unknown": "field"}):
            reply = publish(bridge, {"kind": "approval", **fields})
            self.assertEqual((reply["status"], reply["reason"]), ("INVALID", "WIDGET_SHAPE"), fields)
        self.assertEqual(publish(bridge, {"kind": "approval"})["status"], "S0_APPROVAL_REQUESTED")
        self.assertEqual(auth.inspect()["surfaces"], [])

    def test_bridge_maps_to_live_archetypes(self):
        auth = authority()
        bridge = WidgetBridge(auth)
        for kit, archetype in ((table_kit(), "ComparisonTable"), (metric_kit(), "DataChart"),
                               (diff_kit(), "DiffAndFormCard")):
            reply = publish(bridge, kit)
            self.assertEqual((reply["status"], reply["archetype"]), ("OK", archetype))
            doc = auth._surfaces[reply["surface_id"]].doc
            self.assertEqual(admit_document(doc), doc)
            self.assertEqual(document_digest(doc), reply["digest"])
            self.assertEqual(doc["widgets"][0]["type"], archetype)
        chart = auth._surfaces["s2"].doc["widgets"][0]
        self.assertEqual((chart["baseline_zero"], chart["axis_break_shown"]), (True, False))
        form = auth._surfaces["s3"].doc["widgets"][0]
        self.assertEqual((form["controls"], form["actions"]), ([], []))
        bound = publish(bridge, diff_kit(), run_grant=("deploy.write",), bindings=(SHIP,))
        form = auth._surfaces[bound["surface_id"]].doc["widgets"][0]
        self.assertEqual([(a["action_id"], a["label"]) for a in form["actions"]], [("ship", "Ship it")])
        self.assertEqual(auth.operate(bound["surface_id"], 1, "ship")["status"], "APPROVAL_REQUIRED")
        outcome = run_cell(f"emit_widget({table_kit()!r})\nresult = 'shown'", {},
                           grant=HostGrant(capabilities=("widget.comparisontable",)), tools={})
        self.assertIsNone(outcome.refused)
        self.assertEqual(publish(bridge, outcome.widget)["archetype"], "ComparisonTable")
        self.assertEqual(publish(bridge, {"kind": "script"})["reason"], "UNKNOWN_KIND")
        self.assertEqual(publish(bridge, dict(table_kit(), title="<b>x</b>"))["reason"], "WIDGET_SHAPE")

    def test_bridge_progress_degrades_to_prose(self):
        auth = authority()
        spy = Spy(auth)
        reply = publish(WidgetBridge(auth), {"kind": "progress", "title": "Indexing\x1b[31m", "done": 3,
                                             "total": 10, "unit": "files"})
        self.assertEqual((reply["status"], reply["reason"]), ("DEGRADED_TO_PROSE", "PROGRESS_KIND"))
        self.assertIn("3 of 10 files", reply["prose"])
        self.assertNotIn("\x1b", reply["prose"])
        self.assertEqual(spy.calls, 0)
        self.assertEqual(auth.inspect()["surfaces"], [])

    def test_bridge_approval_never_emits_s1(self):
        auth = authority()
        spy = Spy(auth)
        kit = diff_kit(kind="approval", summary="Release 1.2 to the\x07 fleet")
        reply = publish(WidgetBridge(auth), kit, run_grant=("deploy.write",), bindings=(SHIP,))
        self.assertEqual(reply["status"], "S0_APPROVAL_REQUESTED")
        self.assertEqual((reply["surface_id"], reply["owner"]), (None, "host"))
        self.assertEqual(reply["request"]["action_ids"], ["ship"])
        self.assertNotIn("\x07", reply["request"]["summary"])
        self.assertEqual(spy.calls, 0)
        self.assertEqual(auth.inspect()["surfaces"], [])

    def test_bridge_stale_rev_resync(self):
        auth = authority()
        bridge = WidgetBridge(auth)
        party = {"type": "stepper", "id": "party", "label": "Party size", "action_id": "set_party",
                 "min": 1, "max": 9, "step": 1, "value": 2}
        kit = {"kind": "diff", "id": "booking", "title": "Booking changes", "added_lines": 1,
               "removed_lines": 0, "controls": [party], "actions": [{"action_id": "book", "label": "Book seats"}]}
        reply = publish(bridge, kit, run_grant=("calendar.write",), bindings=(SET_PARTY,))
        sid = reply["surface_id"]
        rev = reply["state_rev"]
        for i in range(300):
            edit = auth.user_delta(sid, rev, "party", 3 + i % 2, human=HUMAN)
            self.assertEqual(edit["status"], "OK")
            rev = edit["state_rev"]
        before = auth.read(sid)
        stale = bridge.operate(sid, 1, "set_party", 5)
        self.assertEqual((stale["status"], stale["state_rev"]), ("RESYNC_REQUIRED", before["state_rev"]))
        self.assertEqual([(d["path"], d["value"]) for d in stale["conflict"]],
                         [("/leaves/party", before["leaves"]["party"])])
        self.assertEqual(auth.read(sid), before)
        self.assertEqual(bridge.operate(sid, rev, "set_party", 5)["status"], "OK")

    def test_bridge_after_stop_refused(self):
        auth = authority()
        bridge = WidgetBridge(auth)
        self.assertEqual(publish(bridge, table_kit())["status"], "OK")
        spy = Spy(auth)
        epoch = auth.stop()
        before = auth.inspect()
        for kit in (table_kit(), metric_kit(), diff_kit(), diff_kit(kind="approval"),
                    {"kind": "progress", "done": 1, "total": 2}):
            reply = publish(bridge, kit)
            self.assertEqual(reply["status"], "STOPPED")
            self.assertEqual((reply.get("reason"), reply.get("stop_epoch"), reply.get("surface_id")),
                             ("STOP_EPOCH", epoch, None))
        self.assertEqual(spy.calls, 0)
        self.assertEqual(auth.inspect(), before)
        self.assertEqual(bridge.operate("s1", 1, "sort_mode").get("reason"), "STOP_EPOCH")


if __name__ == "__main__":
    unittest.main()
